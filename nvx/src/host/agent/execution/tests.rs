use std::collections::VecDeque;
use std::io;
use std::mem;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::*;
use crate::host::agent::{Abandoned, Workload};
use crate::host::platform::Transport;
use crate::host::session::ControlSession;
use crate::host::session::tests::{
    CANCEL, EXEC, MAPS, PING, RESOURCES, Requests, SERVICE, STDIN, STDIN_END, STOP, deadline,
    encode, host_records, outer, ready, ready_frame, resources_activation, responding,
    service_ready_frame, service_running,
};
use crate::protocol::v2::Frame;
use crate::protocol::{self, CAPABILITY_LEN, HostMap, OUTER_DATA, OUTER_READY};
use crate::{Error, ErrorKind};

/// Returns the kinds of the requests that the guest agent received.
fn kinds(requests: &Requests) -> Vec<u8> {
    let requests = requests.lock().unwrap();
    requests.iter().map(|(kind, _)| *kind).collect()
}

/// Returns the `EXIT` of a workload that a cancellation ended.
fn cancelled(request_id: u64) -> Vec<u8> {
    encode(
        request_id,
        Frame::Exit {
            status: 137,
            outcome: v2::Outcome::Cancelled,
        },
    )
}

#[test]
fn a_resources_reply_during_an_execution_is_its_own_event() {
    let (session, wire) = ready();
    let mut agent = Agent::from_session(session);
    let mut execution = agent
        .exec(&Workload::new(["/bin/cat"]), deadline())
        .unwrap();
    let exec_id = execution.request_id;
    execution
        .request_resources(&ResourceRequest::new(Some(3)), deadline())
        .unwrap();
    let records = host_records(&wire.output());
    assert_eq!(records.len(), 3);
    let frame = &records[2].2;
    assert_eq!(frame[5], RESOURCES);
    let (resources_id, _) = Frame::decode(frame).unwrap();
    assert_ne!(resources_id, exec_id);
    assert_eq!(&frame[24..], &[1, 0, 0, 0, 3, 0, 0, 0]);
    wire.supply(&[outer(
        OUTER_DATA,
        1,
        1,
        &ready_frame(resources_id, &resources_activation(3, 8, 131_072, 65_536)),
    )]);
    assert_eq!(
        execution.next_event(Some(deadline())).unwrap(),
        ExecEvent::Resources(Ok(ResourceState {
            online_cpus: 3,
            possible_cpus: 8,
            mem_total_kib: 131_072,
            mem_available_kib: 65_536,
            memory_block_size: None,
            hotplugged_blocks_online: None,
        }))
    );
    wire.supply(&[outer(
        OUTER_DATA,
        1,
        2,
        &encode(
            exec_id,
            Frame::Exit {
                status: 0,
                outcome: v2::Outcome::Exit,
            },
        ),
    )]);
    assert_eq!(
        execution.next_event(Some(deadline())).unwrap(),
        ExecEvent::Exit {
            outcome: Outcome::Exit,
            status: 0,
        }
    );
    assert_eq!(
        execution
            .request_resources(&ResourceRequest::new(None), deadline())
            .unwrap_err()
            .kind(),
        AgentErrorKind::Finished
    );
}

#[test]
fn a_service_request_during_an_execution_is_its_own_event() {
    let (session, wire) = ready();
    let mut agent = Agent::from_session(session);
    let mut execution = agent
        .exec(&Workload::new(["/bin/cat"]), deadline())
        .unwrap();
    let exec_id = execution.request_id;
    execution
        .request_service(ServiceRequest::list(), deadline())
        .unwrap();
    let records = host_records(&wire.output());
    assert_eq!(records.len(), 3);
    let frame = &records[2].2;
    assert_eq!(frame[5], SERVICE);
    let (service_id, _) = Frame::decode(frame).unwrap();
    assert_ne!(service_id, exec_id);
    assert_eq!(&frame[24..], protocol::encode_service_list());
    wire.supply(&[outer(
        OUTER_DATA,
        1,
        1,
        &service_ready_frame(
            service_id,
            protocol::SERVICE_OP_LIST,
            &protocol::ServiceReplyPayload::List(vec![service_running("svc", 9, 1)]),
        ),
    )]);
    assert_eq!(
        execution.next_event(Some(deadline())).unwrap(),
        ExecEvent::Service(Ok(ServiceReply::States(vec![super::super::ServiceState {
            name: "svc".to_owned(),
            running: true,
            pid: Some(9),
            exit_code: None,
            signal: None,
        }])))
    );

    execution
        .request_service(
            ServiceRequest::start(super::super::ServiceSpec::new("svc", "sleep 1")),
            deadline(),
        )
        .unwrap();
    let records = host_records(&wire.output());
    let (busy_id, _) = Frame::decode(&records.last().unwrap().2).unwrap();
    wire.supply(&[outer(OUTER_DATA, 1, 2, &encode(busy_id, Frame::Busy))]);
    assert_eq!(
        execution.next_event(Some(deadline())).unwrap(),
        ExecEvent::Service(Err(ServiceRejected::new(16, "busy")))
    );

    wire.supply(&[outer(
        OUTER_DATA,
        1,
        3,
        &encode(
            exec_id,
            Frame::Exit {
                status: 0,
                outcome: v2::Outcome::Exit,
            },
        ),
    )]);
    assert_eq!(
        execution.next_event(Some(deadline())).unwrap(),
        ExecEvent::Exit {
            outcome: Outcome::Exit,
            status: 0,
        }
    );
    assert_eq!(
        execution
            .request_service(ServiceRequest::list(), deadline())
            .unwrap_err()
            .kind(),
        AgentErrorKind::Finished
    );
}

#[test]
fn a_service_reply_that_arrives_after_the_exit_is_discarded_before_the_next_call() {
    let (session, requests) = responding(Box::new(|kind, id| match kind {
        EXEC => vec![encode(
            id,
            Frame::Exit {
                status: 0,
                outcome: v2::Outcome::Exit,
            },
        )],
        SERVICE => vec![service_ready_frame(
            id,
            protocol::SERVICE_OP_LIST,
            &protocol::ServiceReplyPayload::List(Vec::new()),
        )],
        _ => vec![ready_frame(id, &[])],
    }));
    let mut agent = Agent::from_session(session);
    let mut execution = agent
        .exec(&Workload::new(["/bin/true"]), deadline())
        .unwrap();
    execution
        .request_service(ServiceRequest::list(), deadline())
        .unwrap();
    assert_eq!(
        execution.next_event(Some(deadline())).unwrap(),
        ExecEvent::Exit {
            outcome: Outcome::Exit,
            status: 0,
        }
    );
    drop(execution);
    agent.ping(deadline()).unwrap();
    assert_eq!(kinds(&requests), [EXEC, SERVICE, PING]);
}

#[test]
fn a_resources_reply_that_arrives_after_the_exit_is_discarded_before_the_next_call() {
    let (session, requests) = responding(Box::new(|kind, id| match kind {
        EXEC => vec![encode(
            id,
            Frame::Exit {
                status: 0,
                outcome: v2::Outcome::Exit,
            },
        )],
        RESOURCES => vec![ready_frame(
            id,
            &resources_activation(4, 8, 131_072, 65_536),
        )],
        _ => vec![ready_frame(id, &[])],
    }));
    let mut agent = Agent::from_session(session);
    let mut execution = agent
        .exec(&Workload::new(["/bin/true"]), deadline())
        .unwrap();
    execution
        .request_resources(&ResourceRequest::new(Some(4)), deadline())
        .unwrap();
    assert_eq!(
        execution.next_event(Some(deadline())).unwrap(),
        ExecEvent::Exit {
            outcome: Outcome::Exit,
            status: 0,
        }
    );
    drop(execution);
    agent.ping(deadline()).unwrap();
    assert_eq!(kinds(&requests), [EXEC, RESOURCES, PING]);
}

#[test]
fn an_execution_streams_its_events_until_the_exit_and_then_refuses_calls() {
    let (session, requests) = responding(Box::new(|kind, id| match kind {
        EXEC => vec![
            encode(id, Frame::Stdout(b"hi")),
            encode(id, Frame::Stderr(b"warn")),
            encode(
                id,
                Frame::Exit {
                    status: 3,
                    outcome: v2::Outcome::Exit,
                },
            ),
        ],
        _ => vec![ready_frame(id, &[])],
    }));
    let mut agent = Agent::from_session(session);
    let workload = Workload::new(["/bin/echo", "hi"]);
    let mut execution = agent.exec(&workload, deadline()).unwrap();
    let events: Vec<_> = (0..3)
        .map(|_| execution.next_event(Some(deadline())).unwrap())
        .collect();
    assert_eq!(
        events,
        [
            ExecEvent::Stdout(b"hi".to_vec()),
            ExecEvent::Stderr(b"warn".to_vec()),
            ExecEvent::Exit {
                outcome: Outcome::Exit,
                status: 3
            },
        ]
    );
    let errors = [
        execution.next_event(Some(deadline())).unwrap_err(),
        execution.send_stdin(b"x", deadline()).unwrap_err(),
        execution.close_stdin(deadline()).unwrap_err(),
    ];
    for error in errors {
        assert_eq!(error.kind(), AgentErrorKind::Finished);
        assert_eq!(Error::from(error).kind(), ErrorKind::Unsupported);
    }
    // A cancellation after the end succeeds, sends nothing, and the agent has nothing to settle.
    execution.cancel(deadline()).unwrap();
    drop(execution);
    agent.ping(deadline()).unwrap();
    assert_eq!(kinds(&requests), [EXEC, PING]);
    assert_eq!(requests.lock().unwrap()[0].1, workload.encode().unwrap());
}

#[test]
fn every_outcome_and_a_rejection_end_the_execution() {
    for (outcome, expected) in [
        (v2::Outcome::Exit, Outcome::Exit),
        (v2::Outcome::Signal, Outcome::Signal),
        (v2::Outcome::Timeout, Outcome::Timeout),
        (v2::Outcome::Cancelled, Outcome::Cancelled),
        (v2::Outcome::OutOfMemory, Outcome::OutOfMemory),
        (v2::Outcome::Failed, Outcome::Failed),
    ] {
        let (session, _) = responding(Box::new(move |_, id| {
            vec![encode(id, Frame::Exit { status: 9, outcome })]
        }));
        let mut agent = Agent::from_session(session);
        let mut execution = agent
            .exec(&Workload::new(["/bin/true"]), deadline())
            .unwrap();
        assert_eq!(
            execution.next_event(Some(deadline())).unwrap(),
            ExecEvent::Exit {
                outcome: expected,
                status: 9
            }
        );
    }
    let (session, _) = responding(Box::new(|_, id| {
        vec![encode(
            id,
            Frame::Error {
                status: 2,
                category: b"cwd-failed",
            },
        )]
    }));
    let mut agent = Agent::from_session(session);
    let mut execution = agent
        .exec(&Workload::new(["/bin/pwd"]), deadline())
        .unwrap();
    assert_eq!(
        execution.next_event(Some(deadline())).unwrap(),
        ExecEvent::Rejected {
            status: 2,
            category: "cwd-failed".to_owned()
        }
    );
    let error = execution.next_event(Some(deadline())).unwrap_err();
    assert_eq!(error.kind(), AgentErrorKind::Finished);
}

#[test]
fn a_workload_that_cannot_be_encoded_sends_nothing_and_leaves_the_agent_usable() {
    let (session, requests) = responding(Box::new(|_, id| vec![ready_frame(id, &[])]));
    let mut agent = Agent::from_session(session);
    let error = agent
        .exec(&Workload::new(Vec::<String>::new()), deadline())
        .unwrap_err();
    assert_eq!(error.kind(), AgentErrorKind::InvalidRequest);
    assert!(requests.lock().unwrap().is_empty());
    agent.ping(deadline()).unwrap();
}

#[test]
fn an_ended_agent_refuses_a_workload_before_validating_it() {
    let (session, wire) = ready();
    wire.close();
    let mut agent = Agent::from_session(session);
    assert_eq!(
        agent.ping(deadline()).unwrap_err().kind(),
        AgentErrorKind::Closed
    );
    let error = agent
        .exec(&Workload::new(Vec::<String>::new()), deadline())
        .unwrap_err();
    assert_eq!(error.kind(), AgentErrorKind::Ended);
}

#[test]
fn standard_input_fills_the_window_and_goes_on_once_the_guest_agent_acknowledges_it() {
    // The guest agent acknowledges each request of standard input with a byte.
    let (session, requests) = responding(Box::new(|kind, id| match kind {
        STDIN => vec![encode(id, Frame::StdinAck(1))],
        _ => Vec::new(),
    }));
    let mut agent = Agent::from_session(session);
    let mut execution = agent
        .exec(&Workload::new(["/bin/cat"]), deadline())
        .unwrap();
    let window = v2::STDIN_WINDOW as usize;
    let data = vec![b'x'; window + 100];
    let mut sent = 0;
    loop {
        let count = execution.send_stdin(&data[sent..], deadline()).unwrap();
        if count == 0 {
            break;
        }
        sent += count;
    }
    assert_eq!(sent, window);
    assert_eq!(
        execution.next_event(Some(deadline())).unwrap(),
        ExecEvent::StdinAcknowledged(1)
    );
    assert_eq!(execution.send_stdin(&data[sent..], deadline()).unwrap(), 1);
    assert_eq!(execution.send_stdin(b"", deadline()).unwrap(), 0);

    execution.close_stdin(deadline()).unwrap();
    execution.close_stdin(deadline()).unwrap();
    let error = execution.send_stdin(b"x", deadline()).unwrap_err();
    assert_eq!(error.kind(), AgentErrorKind::InvalidRequest);
    let closes = kinds(&requests)
        .into_iter()
        .filter(|&kind| kind == STDIN_END)
        .count();
    assert_eq!(closes, 1);
}

#[test]
fn a_poll_that_times_out_leaves_the_execution_running() {
    let (session, wire) = ready();
    let mut agent = Agent::from_session(session);
    let mut execution = agent
        .exec(&Workload::new(["/bin/cat"]), deadline())
        .unwrap();
    let soon = Instant::now() + Duration::from_millis(10);
    let error = execution.next_event(Some(soon)).unwrap_err();
    assert_eq!(error.kind(), AgentErrorKind::TimedOut);
    let frame = encode(execution.request_id, Frame::Stdout(b"late"));
    wire.supply(&[outer(OUTER_DATA, 1, 1, &frame)]);
    assert_eq!(
        execution.next_event(Some(deadline())).unwrap(),
        ExecEvent::Stdout(b"late".to_vec())
    );
}

#[test]
fn dropping_a_running_execution_cancels_it_and_the_next_call_discards_what_remains() {
    let (session, requests) = responding(Box::new(|kind, id| match kind {
        EXEC => vec![encode(id, Frame::Stdout(b"partial"))],
        CANCEL => vec![encode(id, Frame::Stderr(b"late")), cancelled(id)],
        _ => vec![ready_frame(id, &[])],
    }));
    let mut agent = Agent::from_session(session);
    drop(
        agent
            .exec(&Workload::new(["/bin/sleep", "60"]), deadline())
            .unwrap(),
    );
    assert_eq!(kinds(&requests), [EXEC, CANCEL]);
    assert!(agent.abandoned.is_some());
    agent.ping(deadline()).unwrap();
    assert!(agent.abandoned.is_none());
    assert_eq!(kinds(&requests), [EXEC, CANCEL, PING]);
}

#[test]
fn a_cancelled_execution_ends_as_cancelled_and_its_drop_asks_for_no_second_cancellation() {
    let (session, requests) = responding(Box::new(|kind, id| match kind {
        EXEC => Vec::new(),
        CANCEL => vec![cancelled(id)],
        _ => vec![ready_frame(id, &[])],
    }));
    let mut agent = Agent::from_session(session);
    let workload = Workload::new(["/bin/sleep", "60"]);
    let mut execution = agent.exec(&workload, deadline()).unwrap();
    execution.cancel(deadline()).unwrap();
    assert_eq!(
        execution.next_event(Some(deadline())).unwrap(),
        ExecEvent::Exit {
            outcome: Outcome::Cancelled,
            status: 137
        }
    );
    drop(execution);
    // The execution that went on unread is settled by the next call, without another cancellation.
    let mut execution = agent.exec(&workload, deadline()).unwrap();
    execution.cancel(deadline()).unwrap();
    drop(execution);
    agent.ping(deadline()).unwrap();
    assert_eq!(kinds(&requests), [EXEC, CANCEL, EXEC, CANCEL, PING]);
}

#[test]
fn an_abandoned_execution_stays_abandoned_until_the_guest_agent_reports_its_end() {
    let (session, wire) = ready();
    let mut agent = Agent::from_session(session);
    let execution = agent
        .exec(&Workload::new(["/bin/cat"]), deadline())
        .unwrap();
    let request_id = execution.request_id;
    drop(execution);
    let soon = Instant::now() + Duration::from_millis(10);
    assert_eq!(
        agent.ping(soon).unwrap_err().kind(),
        AgentErrorKind::TimedOut
    );
    assert!(agent.abandoned.is_some());
    wire.supply(&[outer(OUTER_DATA, 1, 1, &cancelled(request_id))]);
    agent.settle(deadline()).unwrap();
    assert!(agent.abandoned.is_none());
}

#[test]
fn a_cancellation_that_the_drop_could_not_send_goes_out_with_the_next_call() {
    let (session, requests) = responding(Box::new(|kind, id| match kind {
        EXEC => Vec::new(),
        CANCEL => vec![cancelled(id)],
        _ => vec![ready_frame(id, &[])],
    }));
    let mut agent = Agent::from_session(session);
    let execution = agent
        .exec(&Workload::new(["/bin/cat"]), deadline())
        .unwrap();
    let request_id = execution.request_id;
    mem::forget(execution);
    agent.abandoned = Some(Abandoned {
        request_id,
        cancel_sent: false,
    });
    agent.ping(deadline()).unwrap();
    assert_eq!(kinds(&requests), [EXEC, CANCEL, PING]);
}

/// Transport of a guest whose stream the test can fill, so that each write times out, as one
/// does under backpressure.
struct Stalling {
    /// Bytes for the host to read.
    input: VecDeque<u8>,
    /// Whether the stream is full.
    stalled: Arc<AtomicBool>,
}

impl Transport for Stalling {
    fn read(&mut self, buffer: &mut [u8], _timeout: Option<Duration>) -> io::Result<usize> {
        if self.input.is_empty() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let count = buffer.len().min(self.input.len());
        for byte in &mut buffer[..count] {
            *byte = self.input.pop_front().unwrap();
        }
        Ok(count)
    }

    fn write_all(&mut self, _data: &[u8], _timeout: Option<Duration>) -> io::Result<()> {
        if self.stalled.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
}

#[test]
fn a_cancellation_that_the_drop_cannot_send_in_time_ends_the_agent() {
    let stalled = Arc::new(AtomicBool::new(false));
    let guest = Stalling {
        input: outer(OUTER_READY, 1, 0, &[]).into(),
        stalled: Arc::clone(&stalled),
    };
    let session =
        ControlSession::attach(Box::new(guest), &[1; CAPABILITY_LEN], deadline()).unwrap();
    let mut agent = Agent::from_session(session);
    let execution = agent
        .exec(&Workload::new(["/bin/sleep", "60"]), deadline())
        .unwrap();
    stalled.store(true, Ordering::SeqCst);
    drop(execution);
    assert!(matches!(
        agent.abandoned,
        Some(Abandoned {
            cancel_sent: false,
            ..
        })
    ));
    // The write that timed out may have sent half a record, so the stream carries no other.
    assert_eq!(
        agent.ping(deadline()).unwrap_err().kind(),
        AgentErrorKind::Ended
    );
    assert_eq!(
        agent.stop(deadline()).unwrap_err().kind(),
        AgentErrorKind::Ended
    );
}

#[test]
fn a_stop_does_not_wait_for_an_abandoned_execution() {
    let (session, requests) = responding(Box::new(|kind, id| match kind {
        STOP => vec![encode(id, Frame::Stopped)],
        _ => Vec::new(),
    }));
    let mut agent = Agent::from_session(session);
    drop(
        agent
            .exec(&Workload::new(["/bin/cat"]), deadline())
            .unwrap(),
    );
    agent.stop(deadline()).unwrap();
    assert_eq!(kinds(&requests), [EXEC, CANCEL, STOP]);
}

#[test]
fn a_map_and_an_exec_settle_an_abandoned_execution_before_they_send_anything() {
    let (session, requests) = responding(Box::new(|kind, id| match kind {
        EXEC => Vec::new(),
        CANCEL => vec![cancelled(id)],
        _ => vec![ready_frame(id, &[])],
    }));
    let mut agent = Agent::from_session(session);
    let workload = Workload::new(["/bin/cat"]);
    let maps = [HostMap {
        source: "0".to_owned(),
        target: "/work".to_owned(),
        read_only: false,
    }];
    drop(agent.exec(&workload, deadline()).unwrap());
    agent.map_host_paths(&maps, deadline()).unwrap();
    assert!(agent.abandoned.is_none());
    assert_eq!(kinds(&requests), [EXEC, CANCEL, MAPS]);
    drop(agent.exec(&workload, deadline()).unwrap());
    let execution = agent.exec(&workload, deadline()).unwrap();
    assert_eq!(kinds(&requests), [EXEC, CANCEL, MAPS, EXEC, CANCEL, EXEC]);
    mem::forget(execution);
}
