use std::fs;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use super::codec;
use super::socket::{Listener, Socket, leave_stale_socket};
use super::*;
use crate::ErrorKind;

/// Encodes a protobuf varint for the test server.
fn varint(out: &mut Vec<u8>, mut value: u64) {
    while value > 0x7f {
        out.push((value & 0x7f) as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Encodes a length-delimited protobuf field for the test server.
fn bytes_field(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    varint(out, u64::from(field) << 3 | 2);
    varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// Encodes a varint protobuf field for the test server.
fn varint_field(out: &mut Vec<u8>, field: u32, value: u64) {
    varint(out, u64::from(field) << 3);
    varint(out, value);
}

/// Encodes a `MemoryState` message.
fn memory_state_bytes(state: MemoryState) -> Vec<u8> {
    let mut out = Vec::new();
    varint_field(&mut out, 1, state.capacity_bytes);
    varint_field(&mut out, 2, state.active_bytes);
    varint_field(&mut out, 3, state.plugged_bytes);
    out
}

/// Encodes a successful `mesh_rpc` response for `state`.
fn memory_response(state: MemoryState) -> Vec<u8> {
    let mut out = Vec::new();
    bytes_field(&mut out, 2, &memory_state_bytes(state));
    out
}

/// Encodes a `mesh_rpc` status response.
fn status_response(code: i32, message: &str) -> Vec<u8> {
    let mut status = Vec::new();
    varint_field(&mut status, 1, code as u64);
    bytes_field(&mut status, 2, message.as_bytes());
    let mut out = Vec::new();
    bytes_field(&mut out, 1, &status);
    out
}

/// Reads a protobuf varint from `data` at `offset`.
fn take_varint(data: &[u8], offset: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = data[*offset];
        *offset += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
}

/// Reads a `mesh_rpc` request from `stream` and returns its service, method, payload, and timeout.
fn read_request(stream: &mut Socket, deadline: Instant) -> (String, String, Vec<u8>, u64) {
    let mut header = [0u8; 10];
    read_server_exact(stream, &mut header, deadline);
    let length = u32::from_be_bytes(header[0..4].try_into().unwrap()) as usize;
    assert_eq!(&header[4..8], &[0, 0, 0, 1]);
    assert_eq!(header[8], codec::MESSAGE_TYPE_REQUEST);
    assert_eq!(header[9], 0);
    let mut payload = vec![0u8; length];
    read_server_exact(stream, &mut payload, deadline);
    let mut offset = 0;
    let mut service = String::new();
    let mut method = String::new();
    let mut data = Vec::new();
    let mut timeout = 0;
    while offset < payload.len() {
        let key = take_varint(&payload, &mut offset);
        let field = (key >> 3) as u32;
        let wire = (key & 7) as u8;
        match (field, wire) {
            (1, 2) | (2, 2) | (3, 2) => {
                let length = take_varint(&payload, &mut offset) as usize;
                let bytes = payload[offset..offset + length].to_vec();
                offset += length;
                match field {
                    1 => service = String::from_utf8(bytes).unwrap(),
                    2 => method = String::from_utf8(bytes).unwrap(),
                    _ => data = bytes,
                }
            }
            (4, 0) => timeout = take_varint(&payload, &mut offset),
            _ => panic!("unexpected request field {field} wire {wire}"),
        }
    }
    (service, method, data, timeout)
}

/// Reads exactly `buffer.len()` bytes from the server stream.
fn read_server_exact(stream: &mut Socket, buffer: &mut [u8], deadline: Instant) {
    let mut offset = 0;
    while offset < buffer.len() {
        let count = stream.read(&mut buffer[offset..], deadline).unwrap();
        assert_ne!(count, 0, "request ended early");
        offset += count;
    }
}

/// Writes one `ttrpc` response payload.
fn write_response(stream: &mut Socket, payload: &[u8], deadline: Instant) {
    let mut message = Vec::with_capacity(10 + payload.len());
    message.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    message.extend_from_slice(&1u32.to_be_bytes());
    message.push(codec::MESSAGE_TYPE_RESPONSE);
    message.push(0);
    message.extend_from_slice(payload);
    stream.write_all(&message, deadline).unwrap();
}

/// One gibibyte.
const GIB: u64 = 1 << 30;

/// Returns a memory layout of `active` bytes active RAM and `capacity` bytes capacity, both in
/// GiB, with all expansion bytes plugged.
fn memory_layout(active: u64, capacity: u64) -> MemoryState {
    MemoryState {
        capacity_bytes: capacity * GIB,
        active_bytes: active * GIB,
        plugged_bytes: (capacity - active) * GIB,
    }
}

#[test]
fn expansion_ranges_follow_the_ram_layout_around_the_mmio_aperture() {
    // Active RAM from 2 GiB fills low RAM to 3 GiB, then continues at 4 GiB.
    let state = memory_layout(2, 4);
    assert_eq!(
        expansion_ranges(state, 0, 2 * GIB),
        vec![(0x8000_0000, GIB), (0x1_0000_0000, GIB)]
    );
    // A slice of the expansion region crosses the aperture too.
    assert_eq!(
        expansion_ranges(state, GIB / 2, 3 * GIB / 2),
        vec![(0xA000_0000, GIB / 2), (0x1_0000_0000, GIB / 2)]
    );
    // Active RAM of 3 GiB fills low RAM exactly; expansion starts at 4 GiB.
    let state = memory_layout(3, 4);
    assert_eq!(expansion_ranges(state, 0, GIB), vec![(0x1_0000_0000, GIB)]);
    // Active RAM of 4 GiB occupies [0, 3 GiB) and [4 GiB, 5 GiB); expansion starts at 5 GiB.
    let state = memory_layout(4, 6);
    assert_eq!(
        expansion_ranges(state, 0, 2 * GIB),
        vec![(0x1_4000_0000, 2 * GIB)]
    );
    // A layout entirely below the aperture stays contiguous.
    let state = memory_layout(1, 2);
    assert_eq!(expansion_ranges(state, 0, GIB), vec![(0x4000_0000, GIB)]);
    // An empty range, or one beyond the capacity, produces no ranges.
    let state = memory_layout(2, 4);
    assert!(expansion_ranges(state, GIB, GIB).is_empty());
    assert!(expansion_ranges(state, 2 * GIB, 3 * GIB).is_empty());
}

#[test]
fn request_encoding_matches_mesh_rpc() {
    let request = codec::encode_request("s", "m", b"p", 5);
    assert_eq!(request, b"\x0a\x01s\x12\x01m\x1a\x01p\x20\x05");
    let request = codec::encode_request("vmservice.VM", "QueryMemory", &[], 0);
    assert_eq!(request, b"\x0a\x0cvmservice.VM\x12\x0bQueryMemory");
    assert_eq!(
        codec::encode_message(1, codec::MESSAGE_TYPE_REQUEST, &[1, 2]),
        b"\x00\x00\x00\x02\x00\x00\x00\x01\x01\x00\x01\x02"
    );
    assert_eq!(
        codec::encode_set_expansion_plugged_request(128 << 20),
        b"\x08\x80\x80\x80\x40"
    );
    assert!(codec::encode_set_expansion_plugged_request(0).is_empty());
}

#[test]
fn response_and_header_decoding_matches_mesh_rpc() {
    let state = MemoryState {
        capacity_bytes: 512,
        active_bytes: 256,
        plugged_bytes: 128,
    };
    let response = memory_response(state);
    let codec::Reply::Payload(payload) = codec::decode_response(&response).unwrap() else {
        panic!("expected a payload");
    };
    assert_eq!(codec::decode_memory_state(payload).unwrap(), state);

    let response = status_response(9, "denied");
    let codec::Reply::Status(status) = codec::decode_response(&response).unwrap() else {
        panic!("expected a status");
    };
    assert_eq!(status.code, 9);
    assert_eq!(status.message, "denied");

    let mut with_unknown = memory_state_bytes(state);
    varint_field(&mut with_unknown, 99, 7);
    with_unknown.extend_from_slice(&[0x45, 1, 2, 3, 4]);
    assert_eq!(codec::decode_memory_state(&with_unknown).unwrap(), state);

    assert!(codec::decode_response(&[]).is_err());
    assert!(codec::decode_memory_state(&[0x08, 0x80]).is_err());
    let header = [0, 0, 0, 1, 0, 0, 0, 1, 2, 0];
    assert_eq!(codec::decode_header(&header).unwrap(), 1);
    let mut wrong_stream = header;
    wrong_stream[7] = 3;
    assert!(codec::decode_header(&wrong_stream).is_err());
    let mut wrong_type = header;
    wrong_type[8] = 1;
    assert!(codec::decode_header(&wrong_type).is_err());
    let mut too_long = header;
    too_long[0] = 0xff;
    too_long[1] = 0xff;
    too_long[2] = 0xff;
    assert!(codec::decode_header(&too_long).is_err());
}

/// Encodes a `mesh_rpc` response payload with an empty body.
fn empty_payload_response() -> Vec<u8> {
    let mut out = Vec::new();
    bytes_field(&mut out, 2, &[]);
    out
}

#[test]
fn set_expansion_plugged_queries_the_state_when_the_reply_has_no_body() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("openvmm-mgmt.sock");
    let listener = Listener::bind(&path).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let state = MemoryState {
        capacity_bytes: 1024,
        active_bytes: 512,
        plugged_bytes: 256,
    };
    let server = thread::spawn(move || {
        for empty in [empty_payload_response(), status_response(0, "")] {
            let mut stream = listener.accept(deadline).unwrap();
            let (_, method, _, _) = read_request(&mut stream, deadline);
            assert_eq!(method, "SetExpansionPlugged");
            write_response(&mut stream, &empty, deadline);
            drop(stream);

            let mut stream = listener.accept(deadline).unwrap();
            let (_, method, _, _) = read_request(&mut stream, deadline);
            assert_eq!(method, "QueryMemory");
            write_response(&mut stream, &memory_response(state), deadline);
            drop(stream);
        }
        let mut stream = listener.accept(deadline).unwrap();
        let (_, method, _, _) = read_request(&mut stream, deadline);
        assert_eq!(method, "SetExpansionPlugged");
        write_response(
            &mut stream,
            &memory_response(MemoryState::default()),
            deadline,
        );
        drop(stream);

        let mut stream = listener.accept(deadline).unwrap();
        let (_, method, _, _) = read_request(&mut stream, deadline);
        assert_eq!(method, "QueryMemory");
        write_response(&mut stream, &memory_response(state), deadline);
    });
    for _ in 0..2 {
        assert_eq!(set_expansion_plugged(&path, 256, deadline).unwrap(), state);
    }
    assert_eq!(set_expansion_plugged(&path, 256, deadline).unwrap(), state);
    server.join().unwrap();
}

#[test]
fn query_memory_never_returns_a_zero_capacity_state() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("openvmm-mgmt.sock");
    let listener = Listener::bind(&path).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let server = thread::spawn(move || {
        for payload in [empty_payload_response(), status_response(0, "")] {
            let mut stream = listener.accept(deadline).unwrap();
            let (_, method, _, _) = read_request(&mut stream, deadline);
            assert_eq!(method, "QueryMemory");
            write_response(&mut stream, &payload, deadline);
        }
    });
    for _ in 0..2 {
        let error = query_memory(&path, deadline).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Protocol, "{error}");
    }
    server.join().unwrap();
}

#[test]
fn loopback_server_answers_memory_calls_and_status_errors() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("openvmm-mgmt.sock");
    let listener = Listener::bind(&path).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let server = thread::spawn(move || {
        let mut stream = listener.accept(deadline).unwrap();
        let (service, method, payload, timeout) = read_request(&mut stream, deadline);
        assert_eq!(service, "vmservice.VM");
        assert_eq!(method, "QueryMemory");
        assert!(payload.is_empty());
        assert_ne!(timeout, 0);
        write_response(
            &mut stream,
            &memory_response(MemoryState {
                capacity_bytes: 512,
                active_bytes: 256,
                plugged_bytes: 0,
            }),
            deadline,
        );
        drop(stream);

        let mut stream = listener.accept(deadline).unwrap();
        let (service, method, payload, _) = read_request(&mut stream, deadline);
        assert_eq!(service, "vmservice.VM");
        assert_eq!(method, "SetExpansionPlugged");
        assert_eq!(payload, b"\x08\x80\x01");
        write_response(
            &mut stream,
            &memory_response(MemoryState {
                capacity_bytes: 512,
                active_bytes: 256,
                plugged_bytes: 128,
            }),
            deadline,
        );
        drop(stream);

        let mut stream = listener.accept(deadline).unwrap();
        let (_, method, _, _) = read_request(&mut stream, deadline);
        assert_eq!(method, "QueryMemory");
        write_response(
            &mut stream,
            &status_response(9, "memory plug refused"),
            deadline,
        );
    });
    assert_eq!(
        query_memory(&path, deadline).unwrap(),
        MemoryState {
            capacity_bytes: 512,
            active_bytes: 256,
            plugged_bytes: 0,
        }
    );
    assert_eq!(
        set_expansion_plugged(&path, 128, deadline).unwrap(),
        MemoryState {
            capacity_bytes: 512,
            active_bytes: 256,
            plugged_bytes: 128,
        }
    );
    let error = query_memory(&path, deadline).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Protocol);
    assert!(error.to_string().contains("status 9"), "{error}");
    assert!(error.to_string().contains("memory plug refused"), "{error}");
    server.join().unwrap();
}

#[test]
fn calls_time_out_at_their_deadline() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("openvmm-mgmt.sock");
    let listener = Listener::bind(&path).unwrap();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let stream = listener.accept(deadline).unwrap();
        thread::sleep(Duration::from_millis(300));
        drop(stream);
    });
    let started = Instant::now();
    let error = query_memory(&path, Instant::now() + Duration::from_millis(50)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TimedOut, "{error}");
    assert!(started.elapsed() < Duration::from_secs(2));
    server.join().unwrap();

    let missing = Path::new("/missing-openvmm-management-socket");
    let started = Instant::now();
    let error = query_memory(missing, Instant::now() + Duration::from_millis(50)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TimedOut, "{error}");
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn socket_path_checks_and_vsock_path_convention() {
    let long = PathBuf::from(format!("/{}", "a".repeat(200)));
    let error = query_memory(&long, Instant::now() + Duration::from_secs(1)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    assert!(error.to_string().contains("108"), "{error}");

    assert_eq!(
        vsock_host_path(Path::new("/tmp/vsock"), 42),
        PathBuf::from("/tmp/vsock_42")
    );
    assert_eq!(
        vsock_host_path(Path::new(r"C:\vm\vsock.sock"), 7),
        PathBuf::from(r"C:\vm\vsock.sock_7")
    );
}

#[test]
fn listener_exchanges_a_mebibyte_both_ways() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("exchange.sock");
    let listener = UnixListener::bind(&path).unwrap();
    assert_eq!(listener.local_path(), path.as_path());
    assert!(fs::symlink_metadata(&path).is_ok());

    let payload: Vec<u8> = (0..1024 * 1024).map(|index| (index % 251) as u8).collect();
    let deadline = Instant::now() + Duration::from_secs(15);
    let client_path = path.clone();
    let client_payload = payload.clone();
    let client = thread::spawn(move || {
        let mut stream = UnixStream::connect(&client_path, deadline).unwrap();
        stream.write_all(&client_payload).unwrap();
        let mut reply = vec![0u8; client_payload.len()];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(reply, client_payload);
        stream.shutdown(Shutdown::Write).unwrap();
    });
    let mut server = listener
        .accept_timeout(Duration::from_secs(15))
        .unwrap()
        .expect("a connection arrived");
    let mut received = vec![0u8; payload.len()];
    server.read_exact(&mut received).unwrap();
    assert_eq!(received, payload);
    server.write_all(&received).unwrap();
    let mut end = [0u8; 1];
    assert_eq!(server.read(&mut end).unwrap(), 0);
    client.join().unwrap();
    drop(listener);
    assert!(fs::symlink_metadata(&path).is_err());
}

#[test]
fn accept_timeout_returns_none_when_no_connection_arrives() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("timeout.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let started = Instant::now();
    assert!(
        listener
            .accept_timeout(Duration::from_millis(50))
            .unwrap()
            .is_none()
    );
    assert!(started.elapsed() < Duration::from_secs(2));

    let _client = UnixStream::connect(&path, Instant::now() + Duration::from_secs(5)).unwrap();
    assert!(listener.accept_timeout(Duration::ZERO).unwrap().is_some());
}

#[test]
fn bind_replaces_a_stale_socket_and_drop_removes_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("stale.sock");
    leave_stale_socket(&path).unwrap();
    assert!(
        fs::symlink_metadata(&path).is_ok(),
        "the stale socket file was not created"
    );
    let listener = UnixListener::bind(&path).unwrap();
    assert_eq!(listener.local_path(), path.as_path());
    assert!(fs::symlink_metadata(&path).is_ok());
    drop(listener);
    assert!(fs::symlink_metadata(&path).is_err());
}

#[test]
fn bind_refuses_a_regular_file_without_removing_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("file.sock");
    fs::write(&path, b"keep me").unwrap();
    let error = UnixListener::bind(&path).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    assert!(error.to_string().contains("not a socket"), "{error}");
    assert_eq!(fs::read(&path).unwrap(), b"keep me");
}

#[test]
fn dropping_a_rebound_listener_keeps_the_new_socket() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("rebind.sock");
    let first = UnixListener::bind(&path).unwrap();
    let second = UnixListener::bind(&path).unwrap();
    drop(first);
    assert!(fs::symlink_metadata(&path).is_ok());
    let deadline = Instant::now() + Duration::from_secs(5);
    let client_path = path.clone();
    let client = thread::spawn(move || UnixStream::connect(&client_path, deadline).unwrap());
    assert!(
        second
            .accept_timeout(Duration::from_secs(5))
            .unwrap()
            .is_some()
    );
    client.join().unwrap();
    drop(second);
    assert!(fs::symlink_metadata(&path).is_err());
}

#[cfg(unix)]
#[test]
fn bound_sockets_are_private_to_their_owner() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private.sock");
    let listener = UnixListener::bind(&path).unwrap();
    assert_eq!(
        fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    drop(listener);
}

#[test]
fn connect_to_a_missing_or_closed_listener_fails_before_the_deadline() {
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("missing.sock");
    let started = Instant::now();
    let error = UnixStream::connect(&missing, Instant::now() + Duration::from_secs(5)).unwrap_err();
    assert_ne!(error.kind(), std::io::ErrorKind::TimedOut, "{error}");
    assert!(started.elapsed() < Duration::from_secs(2));

    let stale = directory.path().join("stale.sock");
    leave_stale_socket(&stale).unwrap();
    let started = Instant::now();
    let error = UnixStream::connect(&stale, Instant::now() + Duration::from_secs(5)).unwrap_err();
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::ConnectionRefused,
        "{error}"
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn cloned_streams_read_and_write_in_parallel() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("clone.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let payload: Vec<u8> = (0..512 * 1024).map(|index| (index % 239) as u8).collect();
    let server_payload = payload.clone();
    let length = payload.len();
    let server = thread::spawn(move || {
        let mut stream = listener
            .accept_timeout(Duration::from_secs(15))
            .unwrap()
            .expect("a connection arrived");
        let mut writer = stream.try_clone().unwrap();
        let write_thread = thread::spawn(move || {
            writer.write_all(&server_payload).unwrap();
        });
        let mut received = vec![0u8; length];
        stream.read_exact(&mut received).unwrap();
        write_thread.join().unwrap();
        received
    });

    let mut client = UnixStream::connect(&path, Instant::now() + Duration::from_secs(15)).unwrap();
    let mut writer = client.try_clone().unwrap();
    let length = payload.len();
    let read_thread = thread::spawn(move || {
        let mut received = vec![0u8; length];
        client.read_exact(&mut received).unwrap();
        received
    });
    writer.write_all(&payload).unwrap();
    let from_server = server.join().unwrap();
    let from_client = read_thread.join().unwrap();
    assert_eq!(from_client, payload);
    assert_eq!(from_server, payload);
    assert!(fs::symlink_metadata(&path).is_err());
}

#[test]
fn read_timeout_expires_and_zero_timeout_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("timeout_stream.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let client_path = path.clone();
    let client = thread::spawn(move || {
        UnixStream::connect(&client_path, Instant::now() + Duration::from_secs(5)).unwrap()
    });
    let mut server = listener
        .accept_timeout(Duration::from_secs(5))
        .unwrap()
        .expect("a connection arrived");
    let client = client.join().unwrap();

    assert!(server.set_read_timeout(Some(Duration::ZERO)).is_err());
    assert!(server.set_write_timeout(Some(Duration::ZERO)).is_err());
    assert!(server.set_write_timeout(None).is_ok());
    server
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let started = Instant::now();
    let error = server.read(&mut [0u8; 16]).unwrap_err();
    assert!(
        matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
        "{error}"
    );
    assert!(started.elapsed() < Duration::from_secs(2));

    server.set_read_timeout(None).unwrap();
    drop(client);
    assert_eq!(server.read(&mut [0u8; 16]).unwrap(), 0);
}

#[test]
fn vsock_listen_binds_the_port_path() {
    let directory = tempfile::tempdir().unwrap();
    let base = directory.path().join("vsock.sock");
    let listener = vsock_listen(&base, 4242).unwrap();
    assert_eq!(
        listener.local_path(),
        vsock_host_path(&base, 4242).as_path()
    );
    assert_eq!(
        listener.local_path(),
        directory.path().join("vsock.sock_4242")
    );
    let _client = UnixStream::connect(
        listener.local_path(),
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap();
    assert!(
        listener
            .accept_timeout(Duration::from_secs(5))
            .unwrap()
            .is_some()
    );
    // The final listener path, including the port suffix, must fit an AF_UNIX address.
    let long = directory.path().join("b".repeat(100));
    let error = vsock_listen(&long, 4294967295).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    assert!(error.to_string().contains("108"), "{error}");
    assert!(error.to_string().contains("_4294967295"), "{error}");
}

#[test]
fn path_longer_than_107_bytes_is_refused_clearly() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("a".repeat(120));
    let error = UnixListener::bind(&path).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    assert!(error.to_string().contains("108"), "{error}");
    assert!(error.to_string().contains("107"), "{error}");

    let error = UnixStream::connect(&path, Instant::now() + Duration::from_secs(1)).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{error}");
    assert!(error.to_string().contains("108"), "{error}");
}
