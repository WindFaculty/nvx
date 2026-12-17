use std::error::Error as _;
use std::io;

use super::*;
use crate::host::session::tests::{
    MAPS, PING, RESOURCES, SERVICE, STOP, attached_recording, deadline, encode, outer, ready,
    ready_frame, resources_frame, resources_v2_frame, responding, service_exited,
    service_ready_frame, service_running,
};
use crate::protocol::OUTER_RESET;
use crate::protocol::v2::Frame;

/// Returns the acknowledgement of a request: `STOPPED` for a stop, and an empty `READY` otherwise.
fn acknowledged(kind: u8, request_id: u64) -> Vec<u8> {
    if kind == STOP {
        encode(request_id, Frame::Stopped)
    } else {
        ready_frame(request_id, &[])
    }
}

#[test]
fn an_agent_pings_maps_and_stops_through_the_guest_agent() {
    let (session, requests) = attached_recording(acknowledged);
    let mut agent = Agent::from_session(session);
    let maps = [HostMap {
        source: "0".to_owned(),
        target: "/work".to_owned(),
        read_only: true,
    }];
    agent.ping(deadline()).unwrap();
    agent.map_host_paths(&maps, deadline()).unwrap();
    agent.stop(deadline()).unwrap();
    let requests = requests.lock().unwrap();
    let kinds: Vec<u8> = requests.iter().map(|(kind, _)| *kind).collect();
    assert_eq!(kinds, [PING, MAPS, STOP]);
    // A `MAPS` payload starts with the index of its first entry and the count of its entries.
    assert_eq!(requests[1].1[..8], [0, 0, 0, 0, 1, 0, 0, 0]);
}

#[test]
fn an_agent_reads_and_sets_guest_resources_through_the_guest_agent() {
    let (session, requests) = responding(Box::new(|kind, id| match kind {
        RESOURCES => vec![resources_frame(id, 3, 8, 131_072, 65_536)],
        _ => Vec::new(),
    }));
    let mut agent = Agent::from_session(session);
    let state = agent
        .set_resources(&ResourceRequest::new(Some(3)), deadline())
        .unwrap();
    assert_eq!(
        state,
        ResourceState {
            online_cpus: 3,
            possible_cpus: 8,
            mem_total_kib: 131_072,
            mem_available_kib: 65_536,
            memory_block_size: None,
            hotplugged_blocks_online: None,
        }
    );
    let state = agent
        .set_resources(&ResourceRequest::default(), deadline())
        .unwrap();
    assert_eq!(state.online_cpus, 3);
    assert_eq!(
        *requests.lock().unwrap(),
        [
            (RESOURCES, vec![1, 0, 0, 0, 3, 0, 0, 0]),
            (RESOURCES, vec![1, 0, 0, 0, 0, 0, 0, 0]),
        ]
    );
}

#[test]
fn an_agent_sends_memory_changes_and_reports_the_hotplugged_state() {
    let (session, requests) = responding(Box::new(|kind, id| match kind {
        RESOURCES => vec![resources_v2_frame(
            id,
            3,
            8,
            131_072,
            65_536,
            0x0800_0000,
            2,
        )],
        _ => Vec::new(),
    }));
    let mut agent = Agent::from_session(session);
    let state = agent
        .set_resources(
            &ResourceRequest::new(Some(3)).with_memory(MemoryChange::new(
                0x8000_0000,
                0x0800_0000,
                MemoryAction::Add,
            )),
            deadline(),
        )
        .unwrap();
    assert_eq!(
        state,
        ResourceState {
            online_cpus: 3,
            possible_cpus: 8,
            mem_total_kib: 131_072,
            mem_available_kib: 65_536,
            memory_block_size: Some(0x0800_0000),
            hotplugged_blocks_online: Some(2),
        }
    );
    let expected = [
        &2u16.to_le_bytes()[..],
        &0u16.to_le_bytes(),
        &3u32.to_le_bytes(),
        &0x8000_0000u64.to_le_bytes(),
        &0x0800_0000u64.to_le_bytes(),
        &[1, 0, 0, 0, 0, 0, 0, 0][..],
    ]
    .concat();
    assert_eq!(*requests.lock().unwrap(), [(RESOURCES, expected)]);
}

#[test]
fn an_agent_starts_and_stops_bringing_up_services_through_the_guest_agent() {
    let running = service_running("svc", 42, 1234);
    let reply = running.clone();
    let (session, requests) = responding(Box::new(move |kind, id| match kind {
        SERVICE => vec![service_ready_frame(
            id,
            protocol::SERVICE_OP_START,
            &protocol::ServiceReplyPayload::State(reply.clone()),
        )],
        _ => Vec::new(),
    }));
    let mut agent = Agent::from_session(session);
    let spec = ServiceSpec::new("svc", "sleep 30")
        .with_cwd("/tmp")
        .with_env("A", "b=c")
        .with_shared_namespaces();
    let state = agent.start_service(&spec, deadline()).unwrap();
    assert_eq!(
        state,
        ServiceState {
            name: "svc".to_owned(),
            running: true,
            pid: Some(42),
            exit_code: None,
            signal: None,
        }
    );
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].0, SERVICE);
    assert_eq!(
        protocol::decode_service_request(&requests[0].1).unwrap(),
        protocol::ServiceRequestPayload::Start {
            name: "svc".to_owned(),
            command: "sleep 30".to_owned(),
            cwd: Some("/tmp".to_owned()),
            env: vec![("A".to_owned(), "b=c".to_owned())],
            shared_namespaces: true,
        }
    );
    drop(requests);

    let exited = service_exited("svc", None, Some(15));
    let reply = exited.clone();
    let (session, requests) = responding(Box::new(move |kind, id| match kind {
        SERVICE => vec![service_ready_frame(
            id,
            protocol::SERVICE_OP_STOP,
            &protocol::ServiceReplyPayload::State(reply.clone()),
        )],
        _ => Vec::new(),
    }));
    let mut agent = Agent::from_session(session);
    let state = agent
        .stop_service("svc", Duration::from_millis(250), deadline())
        .unwrap();
    assert_eq!(
        state,
        ServiceState {
            name: "svc".to_owned(),
            running: false,
            pid: None,
            exit_code: None,
            signal: Some(15),
        }
    );
    assert_eq!(
        protocol::decode_service_request(&requests.lock().unwrap()[0].1).unwrap(),
        protocol::ServiceRequestPayload::Stop {
            name: "svc".to_owned(),
            grace_ms: 250,
        }
    );
}

#[test]
fn an_agent_lists_services_and_reads_chunked_logs_through_the_guest_agent() {
    let listed = vec![
        service_running("a", 7, 99),
        service_exited("b", Some(7), None),
    ];
    let reply = listed.clone();
    let (session, requests) = responding(Box::new(move |kind, id| match kind {
        SERVICE => vec![service_ready_frame(
            id,
            protocol::SERVICE_OP_LIST,
            &protocol::ServiceReplyPayload::List(reply.clone()),
        )],
        _ => Vec::new(),
    }));
    let mut agent = Agent::from_session(session);
    assert_eq!(
        agent.services(deadline()).unwrap(),
        vec![
            ServiceState {
                name: "a".to_owned(),
                running: true,
                pid: Some(7),
                exit_code: None,
                signal: None,
            },
            ServiceState {
                name: "b".to_owned(),
                running: false,
                pid: None,
                exit_code: Some(7),
                signal: None,
            },
        ]
    );
    assert_eq!(
        protocol::decode_service_request(&requests.lock().unwrap()[0].1).unwrap(),
        protocol::ServiceRequestPayload::List
    );

    let (session, requests) = responding(Box::new(move |kind, id| match kind {
        SERVICE => vec![
            service_ready_frame(
                id,
                protocol::SERVICE_OP_LOG,
                &protocol::ServiceReplyPayload::Log {
                    total_len: 5,
                    offset: 0,
                    bytes: b"he".to_vec(),
                },
            ),
            service_ready_frame(
                id,
                protocol::SERVICE_OP_LOG,
                &protocol::ServiceReplyPayload::Log {
                    total_len: 5,
                    offset: 2,
                    bytes: b"llo".to_vec(),
                },
            ),
        ],
        _ => Vec::new(),
    }));
    let mut agent = Agent::from_session(session);
    assert_eq!(agent.service_log("a", 5, deadline()).unwrap(), b"hello");
    assert_eq!(
        protocol::decode_service_request(&requests.lock().unwrap()[0].1).unwrap(),
        protocol::ServiceRequestPayload::Log {
            name: "a".to_owned(),
            max_bytes: 5,
        }
    );
}

#[test]
fn refused_and_invalid_service_requests_report_their_categories_or_send_nothing() {
    let (session, _) = responding(Box::new(|kind, id| match kind {
        SERVICE => vec![encode(
            id,
            Frame::Error {
                status: 28,
                category: b"service-limit",
            },
        )],
        _ => Vec::new(),
    }));
    let mut agent = Agent::from_session(session);
    let error = agent
        .start_service(&ServiceSpec::new("svc", "true"), deadline())
        .unwrap_err();
    assert_eq!(error.kind(), crate::host::agent::AgentErrorKind::Protocol);
    assert_eq!(
        error.to_string(),
        "the guest agent did not apply the service request: service-limit (status 28)"
    );

    let (session, _) = responding(Box::new(|kind, id| match kind {
        SERVICE => vec![encode(id, Frame::Busy)],
        _ => Vec::new(),
    }));
    let mut agent = Agent::from_session(session);
    let error = agent.services(deadline()).unwrap_err();
    assert_eq!(error.kind(), crate::host::agent::AgentErrorKind::Protocol);
    assert_eq!(
        error.to_string(),
        "the guest agent did not apply the service request: busy (status 16)"
    );

    let (session, requests) = responding(Box::new(|kind, id| match kind {
        PING => vec![ready_frame(id, &[])],
        _ => Vec::new(),
    }));
    let mut agent = Agent::from_session(session);
    let error = agent
        .start_service(&ServiceSpec::new("Bad", "true"), deadline())
        .unwrap_err();
    assert_eq!(
        error.kind(),
        crate::host::agent::AgentErrorKind::InvalidRequest
    );
    let error = agent
        .service_log("svc", 1024 * 1024 + 1, deadline())
        .unwrap_err();
    assert_eq!(
        error.kind(),
        crate::host::agent::AgentErrorKind::InvalidRequest
    );
    assert!(requests.lock().unwrap().is_empty());
    agent.ping(deadline()).unwrap();
}

#[test]
fn a_refused_resources_request_is_a_protocol_error() {
    let (session, _) = responding(Box::new(|kind, id| match kind {
        RESOURCES => vec![encode(
            id,
            Frame::Error {
                status: 22,
                category: b"invalid-request",
            },
        )],
        _ => Vec::new(),
    }));
    let mut agent = Agent::from_session(session);
    let error = agent
        .set_resources(&ResourceRequest::new(Some(9)), deadline())
        .unwrap_err();
    assert_eq!(error.kind(), AgentErrorKind::Protocol);
    assert_eq!(
        error.to_string(),
        "the guest agent did not apply the resources request: invalid-request (status 22)"
    );
}

#[test]
fn the_connection_returns_where_the_agent_left_the_stream() {
    let (session, requests) = attached_recording(acknowledged);
    let mut agent = Agent::from_session(session);
    agent.ping(deadline()).unwrap();
    let mut connection = agent.into_connection();
    connection
        .send(&encode(7, Frame::Ping), Some(deadline()))
        .unwrap();
    let reply = connection.receive(Some(deadline())).unwrap();
    assert_eq!(reply, ready_frame(7, &[]));
    Agent::new(connection).ping(deadline()).unwrap();
    assert_eq!(requests.lock().unwrap().len(), 3);
}

#[test]
fn failures_end_the_agent_and_the_loss_of_the_session_is_told_apart() {
    let (session, wire) = ready();
    wire.close();
    let mut agent = Agent::from_session(session);
    let error = agent.ping(deadline()).unwrap_err();
    assert_eq!(error.kind(), AgentErrorKind::Closed);
    assert!(error.is_lost());
    let error = agent.ping(deadline()).unwrap_err();
    assert_eq!(error.kind(), AgentErrorKind::Ended);
    assert!(!error.is_lost());
    assert_eq!(
        agent.stop(deadline()).unwrap_err().kind(),
        AgentErrorKind::Ended
    );
    assert_eq!(
        agent.map_host_paths(&[], deadline()).unwrap_err().kind(),
        AgentErrorKind::Ended
    );

    let (session, wire) = ready();
    wire.supply(&[outer(OUTER_RESET, 2, 1, &[])]);
    let mut agent = Agent::from_session(session);
    let error = agent.ping(deadline()).unwrap_err();
    assert_eq!(error.kind(), AgentErrorKind::Reset);
    assert!(error.is_lost());
    assert_eq!(
        agent.map_host_paths(&[], deadline()).unwrap_err().kind(),
        AgentErrorKind::Ended
    );

    let (session, _wire) = ready();
    let error = Agent::from_session(session)
        .ping(Instant::now())
        .unwrap_err();
    assert_eq!(error.kind(), AgentErrorKind::TimedOut);
    assert!(!error.is_lost());

    let (session, _requests) = attached_recording(|_, id| encode(id, Frame::Busy));
    let error = Agent::from_session(session).ping(deadline()).unwrap_err();
    assert_eq!(error.kind(), AgentErrorKind::Protocol);
    assert!(!error.is_lost());
    assert_eq!(
        error.to_string(),
        "the guest agent did not acknowledge readiness"
    );
}

#[test]
fn the_ready_of_a_restored_clone_is_refused_and_leaves_the_stream_usable() {
    // A restored clone's READY reports its restore, which an agent does not interpret, and which a
    // ping that took the READY for a plain acknowledgement would discard.
    fn restored(kind: u8, request_id: u64) -> Vec<u8> {
        if kind == STOP {
            encode(request_id, Frame::Stopped)
        } else {
            ready_frame(request_id, b"report")
        }
    }
    let (session, requests) = attached_recording(restored);
    let mut agent = Agent::from_session(session);
    let error = agent.ping(deadline()).unwrap_err();
    assert_eq!(error.kind(), AgentErrorKind::Protocol);
    assert!(!error.is_lost());
    assert_eq!(
        error.to_string(),
        "the guest agent did not acknowledge readiness"
    );
    agent.stop(deadline()).unwrap();
    let kinds: Vec<u8> = requests
        .lock()
        .unwrap()
        .iter()
        .map(|(kind, _)| *kind)
        .collect();
    assert_eq!(kinds, [PING, STOP]);
}

#[test]
fn a_table_that_the_protocol_cannot_carry_sends_nothing_and_leaves_the_agent_usable() {
    let (session, requests) = attached_recording(acknowledged);
    let mut agent = Agent::from_session(session);
    let error = agent.map_host_paths(&[], deadline()).unwrap_err();
    assert_eq!(error.kind(), AgentErrorKind::InvalidRequest);
    assert!(requests.lock().unwrap().is_empty());
    agent.ping(deadline()).unwrap();
    assert_eq!(requests.lock().unwrap().len(), 1);
    assert_eq!(
        Error::from(error).kind(),
        ErrorKind::Unsupported,
        "a request that NVX cannot represent is unsupported"
    );
}

#[test]
fn an_agent_may_move_to_the_thread_that_blocks_on_it() {
    fn is_send<T: Send>() {}
    is_send::<Agent>();
}

#[test]
fn session_failures_keep_their_kind_and_the_loss_of_the_session_is_told_apart() {
    for (error, kind, lost) in [
        (SessionError::TimedOut, AgentErrorKind::TimedOut, false),
        (SessionError::Closed, AgentErrorKind::Closed, true),
        (SessionError::Reset, AgentErrorKind::Reset, true),
        (SessionError::ProcessExited, AgentErrorKind::Exited, false),
        (
            SessionError::Protocol("refused".to_owned()),
            AgentErrorKind::Protocol,
            false,
        ),
        (
            SessionError::AuthenticationFailed,
            AgentErrorKind::Protocol,
            false,
        ),
    ] {
        let error = AgentError::from(error);
        assert_eq!(error.kind(), kind, "{error}");
        assert_eq!(error.is_lost(), lost, "{error}");
    }
}

#[test]
fn a_broken_stream_is_a_loss_and_other_host_failures_are_not() {
    for (error, expected) in [
        (
            SessionError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the stream failed",
            )),
            (AgentErrorKind::Closed, io::ErrorKind::BrokenPipe),
        ),
        (
            SessionError::Io(io::Error::new(io::ErrorKind::PermissionDenied, "denied")),
            (AgentErrorKind::Io, io::ErrorKind::PermissionDenied),
        ),
        (
            SessionError::Refused(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "another peer",
            )),
            (AgentErrorKind::Protocol, io::ErrorKind::PermissionDenied),
        ),
    ] {
        let error = AgentError::from(error);
        assert_eq!(error.kind(), expected.0);
        let source = error.source().unwrap().downcast_ref::<io::Error>().unwrap();
        assert_eq!(source.kind(), expected.1);
    }
}

#[test]
fn an_error_converts_into_the_crate_s_error_with_the_agent_error_as_its_source() {
    for (session, expected) in [
        (SessionError::TimedOut, ErrorKind::TimedOut),
        (SessionError::Reset, ErrorKind::Protocol),
        (SessionError::ProcessExited, ErrorKind::Exited),
        (
            SessionError::Io(io::Error::other("the host failed")),
            ErrorKind::Io,
        ),
    ] {
        let message = session.to_string();
        let error = Error::from(AgentError::from(session));
        assert_eq!(error.kind(), expected);
        assert_eq!(error.message(), message);
        assert!(error.source().unwrap().is::<AgentError>());
    }
}
