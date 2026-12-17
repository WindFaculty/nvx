//! A minimal client of OpenVMM's management `ttrpc` endpoint and its memory-expansion RPCs, and
//! blocking AF_UNIX sockets for the host side of a guest's vsock connections.
//!
//! OpenVMM's management server exposes the `vmservice.VM` service over `ttrpc` on a Unix-domain
//! socket, which a VM's `--microvm-management <socket>` option selects. This module speaks
//! the `ttrpc` framing and the protobuf messages of `QueryMemory` and `SetExpansionPlugged`
//! directly, without a protobuf or `ttrpc` dependency.
//!
//! Every call connects, sends one request, reads one response and closes the connection within
//! its deadline. An error status from the server becomes an [`Error`] whose message names the
//! server's status code and message. [`MemoryState`] reports the VM's memory layout.
//!
//! With `virtio-vsock` enabled, OpenVMM relays a guest connection to host port `P` to the host
//! AF_UNIX socket at [`vsock_host_path`], which the host binds with [`vsock_listen`] before the
//! guest connects. [`UnixListener`] accepts connections with a timeout so that its thread can
//! check for cancellation, and [`UnixStream`] reads and writes on the same connection from
//! separate threads.

mod codec;
mod socket;

use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::{Error, Result};
pub use socket::{UnixListener, UnixStream};

/// The `mesh_rpc` service name of OpenVMM's `vmservice.VM`.
const SERVICE: &str = "vmservice.VM";
/// The odd stream ID of the one request that each connection carries.
const STREAM_ID: u32 = 1;
/// The largest AF_UNIX path, including its terminating NUL.
const SOCKET_PATH_SIZE: usize = 108;
/// How long the client waits between connection attempts while the endpoint is not ready.
const RETRY_PAUSE: Duration = Duration::from_millis(10);
/// The end of low RAM, where the fixed MMIO aperture starts: 3 GiB.
const LOW_RAM_END: u64 = 3 << 30;
/// The start of high RAM, after the fixed MMIO aperture: 4 GiB.
const HIGH_RAM_START: u64 = 4 << 30;

/// The memory layout that OpenVMM's management server reports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct MemoryState {
    /// The total configured RAM capacity, in bytes: active RAM plus the expansion region.
    pub capacity_bytes: u64,
    /// The guest-visible active RAM at boot, in bytes.
    pub active_bytes: u64,
    /// The plugged bytes of the expansion region beyond active RAM.
    pub plugged_bytes: u64,
}

/// Queries the memory layout of the VM behind the management `ttrpc` socket `socket`, by
/// `deadline`.
///
/// Retries connecting while the socket is absent or refuses the connection, until `deadline`.
/// Fails with [`ErrorKind::TimedOut`](crate::ErrorKind::TimedOut) when the deadline passes, with
/// [`ErrorKind::Unsupported`](crate::ErrorKind::Unsupported) for a socket path that does not fit
/// an AF_UNIX address, and with [`ErrorKind::Protocol`](crate::ErrorKind::Protocol) for a
/// malformed response or an error status from the server, whose message keeps the server's status
/// code and message. Other host failures have [`ErrorKind::Io`](crate::ErrorKind::Io), retaining
/// their source.
pub fn query_memory(socket: &Path, deadline: Instant) -> Result<MemoryState> {
    let payload = call(socket, "QueryMemory", &[], deadline)?
        .filter(|payload| !payload.is_empty())
        .ok_or_else(|| {
            Error::protocol("the management endpoint returned an empty QueryMemory response")
        })?;
    decode_memory_state(&payload)
}

/// Decodes a management response payload as a nonempty `MemoryState`.
fn decode_memory_state(payload: &[u8]) -> Result<MemoryState> {
    let state = codec::decode_memory_state(payload).map_err(|error| {
        Error::protocol(format!(
            "the management endpoint returned an invalid MemoryState: {error}"
        ))
    })?;
    if state.capacity_bytes == 0 {
        return Err(Error::protocol(
            "the management endpoint returned a MemoryState with zero capacity",
        ));
    }
    Ok(state)
}

/// Sets the plugged size of the VM's memory expansion region behind the management `ttrpc`
/// socket `socket` to `bytes`, and returns the resulting memory layout, by `deadline`.
///
/// `bytes` is a multiple of the 128-MiB memory block size and at most the expansion capacity
/// above active RAM, which the server checks and reports as a status error.
///
/// A reply with no body, or with a success status, queries the resulting layout with
/// [`query_memory`]. Never returns a zero-capacity state as valid.
///
/// Fails as [`query_memory`] does.
pub fn set_expansion_plugged(socket: &Path, bytes: u64, deadline: Instant) -> Result<MemoryState> {
    let payload = codec::encode_set_expansion_plugged_request(bytes);
    let reply = call(socket, "SetExpansionPlugged", &payload, deadline)?;
    let Some(reply) = reply.filter(|payload| !payload.is_empty()) else {
        return query_memory(socket, deadline);
    };
    let state = codec::decode_memory_state(&reply).map_err(|error| {
        Error::protocol(format!(
            "the management endpoint returned an invalid MemoryState: {error}"
        ))
    })?;
    if state.capacity_bytes == 0 {
        return query_memory(socket, deadline);
    }
    Ok(state)
}

/// Returns the guest physical address ranges of the memory expansion bytes `[from, to)` of
/// `state`, where `from` and `to` are byte offsets from the start of the expansion region:
/// `state.plugged_bytes` plugged bytes are its first `plugged_bytes` bytes.
///
/// The expansion region begins at `state.active_bytes` when the active RAM ends below 3 GiB,
/// runs to the MMIO aperture at 3 GiB, and continues at 4 GiB. When the active RAM reaches
/// 3 GiB or more, the boot RAM occupies `[0, 3 GiB)` and `[4 GiB, 4 GiB + active - 3 GiB)`, and
/// the expansion region begins right after its high part. The range is clamped to the expansion
/// capacity `capacity_bytes - active_bytes`; pieces that cross the aperture are split.
pub fn expansion_ranges(state: MemoryState, from: u64, to: u64) -> Vec<(u64, u64)> {
    let expansion = state.capacity_bytes.saturating_sub(state.active_bytes);
    let from = from.min(to).min(expansion);
    let to = to.min(expansion);
    if from >= to {
        return Vec::new();
    }
    let active = state.active_bytes;
    let mut ranges = Vec::new();
    if active < LOW_RAM_END {
        let low_capacity = LOW_RAM_END - active;
        let low_size = expansion.min(low_capacity);
        let end = to.min(low_size);
        if from < end
            && let Some(base) = active.checked_add(from)
        {
            ranges.push((base, end - from));
        }
        if expansion > low_capacity {
            let start = from.max(low_capacity);
            if start < to
                && let Some(base) = HIGH_RAM_START.checked_add(start - low_capacity)
            {
                ranges.push((base, to - start));
            }
        }
    } else if let Some(boot_high) = active.checked_sub(LOW_RAM_END)
        && let Some(base) = HIGH_RAM_START
            .checked_add(boot_high)
            .and_then(|base| base.checked_add(from))
    {
        ranges.push((base, to - from));
    }
    ranges
}

/// Returns the host AF_UNIX path at which OpenVMM's virtio-vsock relay first looks for the host
/// listener of guest port `port`: `base` with `_<port>` appended.
///
/// The relay tries this path first, and falls back to `base` followed by the port's hvsocket
/// service ID only if this path does not exist.
pub fn vsock_host_path(base: &Path, port: u32) -> PathBuf {
    let mut path = base.as_os_str().to_os_string();
    path.push(format!("_{port}"));
    PathBuf::from(path)
}

/// Binds the host AF_UNIX listener for guest vsock port `port`, at the path that
/// [`vsock_host_path`] names for `base`.
///
/// OpenVMM's virtio-vsock relay connects each guest connection to host port `port` to this path,
/// so the caller must bind the listener before the guest connects. An existing stale socket
/// file at the path is replaced; a file that is not a socket is refused.
///
/// The listener has no authentication of its own: its security rests on the access control list
/// of the private VM directory that holds the path, which only the VM's owner may enter. Fails
/// as [`UnixListener::bind`] does, including
/// [`ErrorKind::Unsupported`](crate::ErrorKind::Unsupported) when the path does not fit an
/// AF_UNIX address.
pub fn vsock_listen(base: &Path, port: u32) -> Result<UnixListener> {
    UnixListener::bind(&vsock_host_path(base, port))
}

/// Checks that `socket` fits an AF_UNIX address and OpenVMM's string option.
fn check_socket_path(socket: &Path) -> Result<()> {
    let Some(text) = socket.to_str() else {
        return Err(Error::unsupported(
            "the management socket path is not valid Unicode",
        ));
    };
    if text.is_empty() {
        return Err(Error::unsupported(
            "the management socket path must not be empty",
        ));
    }
    if text.as_bytes().contains(&0) {
        return Err(Error::unsupported(
            "the management socket path must not hold a NUL",
        ));
    }
    if text.len() >= SOCKET_PATH_SIZE {
        return Err(Error::unsupported(format!(
            "the management socket path {text} must be shorter than {SOCKET_PATH_SIZE} bytes \
             including its terminating NUL"
        )));
    }
    Ok(())
}

/// Sends one management RPC on a fresh connection and returns its response payload, or `None`
/// for a success status without a body.
fn call(socket: &Path, method: &str, payload: &[u8], deadline: Instant) -> Result<Option<Vec<u8>>> {
    check_socket_path(socket)?;
    if Instant::now() >= deadline {
        return Err(Error::timed_out("the management RPC timed out"));
    }
    let mut stream = connect(socket, deadline)?;
    let timeout_nano = deadline
        .saturating_duration_since(Instant::now())
        .as_nanos()
        .min(u128::from(u64::MAX)) as u64;
    let request = codec::encode_request(SERVICE, method, payload, timeout_nano);
    let message = codec::encode_message(STREAM_ID, codec::MESSAGE_TYPE_REQUEST, &request);
    stream
        .write_all(&message, deadline)
        .map_err(|error| transport_error("write the request to", socket, error))?;
    let mut header = [0u8; codec::HEADER_LEN];
    read_exact(&mut stream, &mut header, socket, deadline)?;
    let length = codec::decode_header(&header)
        .map_err(|error| Error::protocol(format!("malformed management response: {error}")))?;
    let mut response = vec![0u8; length];
    read_exact(&mut stream, &mut response, socket, deadline)?;
    match codec::decode_response(&response)
        .map_err(|error| Error::protocol(format!("malformed management response: {error}")))?
    {
        codec::Reply::Payload(payload) => Ok(Some(payload.to_vec())),
        codec::Reply::Status(status) if status.code == 0 => Ok(None),
        codec::Reply::Status(status) => Err(Error::protocol(format!(
            "OpenVMM management RPC {method} failed with status {}: {}",
            status.code, status.message
        ))),
    }
}

/// Connects to the management endpoint, retrying while it is absent until `deadline`.
fn connect(socket: &Path, deadline: Instant) -> Result<socket::Socket> {
    loop {
        match socket::Socket::connect(socket, deadline) {
            Ok(stream) => return Ok(stream),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                return Err(Error::timed_out(format!(
                    "the management RPC timed out connecting to {}",
                    socket.display()
                ))
                .with_source(error));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                ) =>
            {
                let now = Instant::now();
                if now >= deadline {
                    return Err(Error::timed_out(format!(
                        "the management RPC timed out connecting to {}",
                        socket.display()
                    ))
                    .with_source(error));
                }
                thread::sleep(RETRY_PAUSE.min(deadline.saturating_duration_since(now)));
            }
            Err(error) => {
                return Err(Error::host_io(
                    format!(
                        "cannot connect to the management socket {}",
                        socket.display()
                    ),
                    error,
                ));
            }
        }
    }
}

/// Reads exactly `buffer.len()` bytes, or fails at `deadline` or end of stream.
fn read_exact(
    stream: &mut socket::Socket,
    buffer: &mut [u8],
    socket: &Path,
    deadline: Instant,
) -> Result<()> {
    let mut offset = 0;
    while offset < buffer.len() {
        match stream.read(&mut buffer[offset..], deadline) {
            Ok(0) => {
                return Err(Error::protocol(
                    "the management endpoint closed the connection before its response completed",
                ));
            }
            Ok(count) => offset += count,
            Err(error) => return Err(transport_error("read the response from", socket, error)),
        }
    }
    Ok(())
}

/// Converts a socket I/O failure into an [`Error`].
fn transport_error(action: &str, socket: &Path, error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::TimedOut {
        Error::timed_out(format!(
            "the management RPC timed out while it tried to {action} {}",
            socket.display()
        ))
        .with_source(error)
    } else {
        Error::host_io(
            format!("cannot {action} the management socket {}", socket.display()),
            error,
        )
    }
}

#[cfg(test)]
mod tests;
