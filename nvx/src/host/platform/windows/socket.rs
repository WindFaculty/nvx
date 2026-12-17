//! Minimal Windows AF_UNIX stream sockets for host processes.

use std::fs;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Networking::WinSock::{
    AF_UNIX, FD_SET, FIONBIO, INVALID_SOCKET, SD_BOTH, SD_RECEIVE, SD_SEND, SO_ERROR, SOCK_STREAM,
    SOCKADDR, SOCKADDR_UN, SOCKET, SOCKET_ERROR, SOL_SOCKET, TIMEVAL, WINSOCK_SHUTDOWN_HOW,
    WSA_FLAG_NO_HANDLE_INHERIT, WSADATA, WSADuplicateSocketW, WSAEACCES, WSAEADDRINUSE,
    WSAEAFNOSUPPORT, WSAEALREADY, WSAECONNABORTED, WSAECONNREFUSED, WSAECONNRESET, WSAEINPROGRESS,
    WSAEINTR, WSAEINVAL, WSAENAMETOOLONG, WSAENOBUFS, WSAENOTCONN, WSAESHUTDOWN, WSAETIMEDOUT,
    WSAEWOULDBLOCK, WSAGetLastError, WSAPROTOCOL_INFOW, WSASocketW, WSAStartup, accept, bind,
    closesocket, connect, getsockopt, ioctlsocket, listen, recv, select, send,
    shutdown as winsock_shutdown,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FindClose, FindFirstFileW, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::Threading::GetCurrentProcessId;

use super::wide_path;

/// The largest `sun_path` of a Unix socket address, including its terminating NUL.
const SOCKET_PATH_SIZE: usize = 108;

/// The Winsock startup version, 2.2.
const WINSOCK_VERSION: u16 = 0x0202;

/// The Winsock error code for a missing file, which Windows reports for an absent AF_UNIX
/// socket.
const WSAENOENT: i32 = 10002;

/// Windows' file system reparse tag for an AF_UNIX socket path.
const IO_REPARSE_TAG_AF_UNIX: u32 = 0x8000_0023;

/// The stored timeout that waits without a limit.
const NO_TIMEOUT: u64 = u64::MAX;

/// Starts Winsock once for the process.
fn startup() -> io::Result<()> {
    static STARTED: OnceLock<Result<(), i32>> = OnceLock::new();
    match STARTED.get_or_init(|| {
        let mut data = WSADATA::default();
        // SAFETY: `data` is valid for the duration of the call, and WSAStartup is thread-safe.
        let result = unsafe { WSAStartup(WINSOCK_VERSION, &mut data) };
        if result == 0 { Ok(()) } else { Err(result) }
    }) {
        Ok(()) => Ok(()),
        Err(code) => Err(wsa_error(*code)),
    }
}

/// Returns the last Winsock error.
fn last_error() -> io::Error {
    // SAFETY: WSAGetLastError has no preconditions.
    wsa_error(unsafe { WSAGetLastError() })
}

/// Converts a Winsock error code into an [`io::Error`].
fn wsa_error(code: i32) -> io::Error {
    let kind = match code {
        WSAEWOULDBLOCK => io::ErrorKind::WouldBlock,
        WSAETIMEDOUT => io::ErrorKind::TimedOut,
        WSAECONNREFUSED => io::ErrorKind::ConnectionRefused,
        WSAECONNRESET => io::ErrorKind::ConnectionReset,
        WSAECONNABORTED => io::ErrorKind::ConnectionAborted,
        WSAESHUTDOWN | WSAENOTCONN => io::ErrorKind::NotConnected,
        WSAEADDRINUSE => io::ErrorKind::AddrInUse,
        WSAEACCES => io::ErrorKind::PermissionDenied,
        WSAEINTR => io::ErrorKind::Interrupted,
        WSAEINVAL | WSAEAFNOSUPPORT | WSAENAMETOOLONG => io::ErrorKind::InvalidInput,
        WSAENOBUFS => io::ErrorKind::OutOfMemory,
        WSAENOENT => io::ErrorKind::NotFound,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, format!("Winsock error {code}"))
}

/// Returns the timeout error of a socket whose deadline passed.
fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the socket deadline passed")
}

/// Returns the time left until `deadline`, or a timeout error once it passed.
fn time_left(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(timed_out)
}

/// Makes `socket` nonblocking, which lets its waits use `select`.
fn set_nonblocking(socket: SOCKET) -> io::Result<()> {
    let mut nonblocking: u32 = 1;
    // SAFETY: `socket` is open and `nonblocking` is valid for the call.
    if unsafe { ioctlsocket(socket, FIONBIO, &mut nonblocking) } == SOCKET_ERROR {
        return Err(last_error());
    }
    Ok(())
}

/// Returns a fresh, nonblocking, non-inheritable AF_UNIX stream socket.
fn open_socket() -> io::Result<SOCKET> {
    startup()?;
    // SAFETY: AF_UNIX and SOCK_STREAM are valid Winsock constants, protocol 0 chooses the
    // protocol, and a null protocol info asks for a fresh socket.
    let socket = unsafe {
        WSASocketW(
            AF_UNIX as i32,
            SOCK_STREAM,
            0,
            ptr::null(),
            0,
            WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if socket == INVALID_SOCKET {
        return Err(last_error());
    }
    if let Err(error) = set_nonblocking(socket) {
        // SAFETY: `socket` is open and owned by this function.
        unsafe { closesocket(socket) };
        return Err(error);
    }
    Ok(socket)
}

/// Encodes a socket timeout for storage in an atomic.
fn encode_timeout(timeout: Option<Duration>) -> u64 {
    match timeout {
        None => NO_TIMEOUT,
        Some(timeout) => u64::try_from(timeout.as_nanos()).unwrap_or(NO_TIMEOUT - 1),
    }
}

/// Decodes a timeout that [`encode_timeout`] stored.
fn decode_timeout(value: u64) -> Option<Duration> {
    if value == NO_TIMEOUT {
        None
    } else {
        Some(Duration::from_nanos(value))
    }
}

/// Returns the deadline of an operation with `value` as its encoded timeout.
fn deadline_after(value: u64) -> Option<Instant> {
    decode_timeout(value).and_then(|timeout| Instant::now().checked_add(timeout))
}

/// Encodes `path` as a `SOCKADDR_UN` and its byte length for Winsock.
fn address(path: &Path) -> io::Result<(SOCKADDR_UN, i32)> {
    let text = path.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "an AF_UNIX socket path must be valid Unicode",
        )
    })?;
    let bytes = text.as_bytes();
    if bytes.len() >= SOCKET_PATH_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "an AF_UNIX socket path must be shorter than {SOCKET_PATH_SIZE} bytes including \
                 its terminating NUL"
            ),
        ));
    }
    let mut address = SOCKADDR_UN {
        sun_family: AF_UNIX,
        sun_path: [0; SOCKET_PATH_SIZE],
    };
    for (index, &byte) in bytes.iter().enumerate() {
        address.sun_path[index] = byte as i8;
    }
    let length = std::mem::offset_of!(SOCKADDR_UN, sun_path) + bytes.len() + 1;
    let length = i32::try_from(length).map_err(|_| io::Error::other("socket address too long"))?;
    Ok((address, length))
}

/// Returns the `TIMEVAL` that bounds a wait of `remaining`.
fn timeval(remaining: Duration) -> TIMEVAL {
    let micros = remaining.as_micros().max(1);
    TIMEVAL {
        tv_sec: (micros / 1_000_000).min(i32::MAX as u128) as i32,
        tv_usec: (micros % 1_000_000) as i32,
    }
}

/// What a wait on a socket waits for.
#[derive(Clone, Copy)]
enum Interest {
    /// Readability.
    Read,
    /// Writability.
    Write,
    /// A nonblocking connection's completion, which Winsock reports as writability or an
    /// exception.
    Connect,
}

/// Waits until `socket` is ready for `interest` and returns `true`, or returns `false` once
/// `deadline` passes (`None` waits without a limit).
fn wait(socket: SOCKET, interest: Interest, deadline: Option<Instant>) -> io::Result<bool> {
    loop {
        let timeout = match deadline {
            Some(deadline) => {
                let now = Instant::now();
                if now >= deadline {
                    return Ok(false);
                }
                Some(timeval(deadline.saturating_duration_since(now)))
            }
            None => None,
        };
        let timeout_pointer = timeout
            .as_ref()
            .map_or(ptr::null(), |timeout| timeout as *const TIMEVAL);
        let mut read = FD_SET::default();
        let mut write = FD_SET::default();
        let mut except = FD_SET::default();
        let (read_pointer, write_pointer, except_pointer) = match interest {
            Interest::Read => {
                read.fd_count = 1;
                read.fd_array[0] = socket;
                (&mut read as *mut FD_SET, ptr::null_mut(), ptr::null_mut())
            }
            Interest::Write => {
                write.fd_count = 1;
                write.fd_array[0] = socket;
                (ptr::null_mut(), &mut write as *mut FD_SET, ptr::null_mut())
            }
            Interest::Connect => {
                write.fd_count = 1;
                write.fd_array[0] = socket;
                except.fd_count = 1;
                except.fd_array[0] = socket;
                (
                    ptr::null_mut(),
                    &mut write as *mut FD_SET,
                    &mut except as *mut FD_SET,
                )
            }
        };
        // SAFETY: the descriptor sets hold `socket`, and the timeout pointer is valid for the
        // call.
        let result = unsafe {
            select(
                0,
                read_pointer,
                write_pointer,
                except_pointer,
                timeout_pointer,
            )
        };
        if result > 0 {
            return Ok(true);
        }
        if result == 0 {
            return Ok(false);
        }
        let error = last_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Returns whether the entry at `path` is an AF_UNIX socket: `None` if the path is absent,
/// `Some(true)` for a socket, and `Some(false)` for another file, directory, or link.
fn existing_socket(path: &Path) -> io::Result<Option<bool>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Ok(Some(false));
    }
    let name = wide_path(path)?;
    let mut data = WIN32_FIND_DATAW::default();
    // SAFETY: `name` is NUL-terminated UTF-16 and `data` is valid for the output.
    let handle = unsafe { FindFirstFileW(name.as_ptr(), &mut data) };
    if handle == INVALID_HANDLE_VALUE {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(error);
    }
    // SAFETY: `handle` was returned by FindFirstFileW and is open.
    unsafe { FindClose(handle) };
    Ok(Some(
        data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            && data.dwReserved0 == IO_REPARSE_TAG_AF_UNIX,
    ))
}

/// Returns the volume serial number and 64-bit file index of the entry at `path`, opening it as
/// itself with no access rights and without following links or reparse points, or `None` when the
/// path is absent.
fn socket_identity(path: &Path) -> io::Result<Option<(u64, u64)>> {
    let file = match fs::OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let handle = file.as_raw_handle() as HANDLE;
    let information = super::identity::handle_information(handle)?;
    Ok(Some((
        u64::from(information.dwVolumeSerialNumber),
        crate::host::seal::join_dwords(information.nFileIndexHigh, information.nFileIndexLow),
    )))
}

/// A connected Windows AF_UNIX stream socket.
#[derive(Debug)]
pub(crate) struct UnixStream {
    /// The connected Winsock socket.
    socket: SOCKET,
    /// The encoded timeout of each read.
    read_timeout_ns: AtomicU64,
    /// The encoded timeout of each write.
    write_timeout_ns: AtomicU64,
}

impl UnixStream {
    /// Returns a stream over the fresh, connected `socket`.
    fn new(socket: SOCKET) -> Self {
        Self {
            socket,
            read_timeout_ns: AtomicU64::new(NO_TIMEOUT),
            write_timeout_ns: AtomicU64::new(NO_TIMEOUT),
        }
    }

    /// Connects to the AF_UNIX listener at `path`, waiting until `deadline`.
    pub(crate) fn connect(path: &Path, deadline: Instant) -> io::Result<Self> {
        time_left(deadline)?;
        let (address, length) = address(path)?;
        let socket = open_socket()?;
        // SAFETY: `address` is a valid `SOCKADDR_UN` of `length` bytes and `socket` is open.
        let result = unsafe {
            connect(
                socket,
                &address as *const SOCKADDR_UN as *const SOCKADDR,
                length,
            )
        };
        if result == SOCKET_ERROR {
            let code = unsafe { WSAGetLastError() };
            if !matches!(code, WSAEWOULDBLOCK | WSAEINPROGRESS | WSAEALREADY) {
                // SAFETY: `socket` is open and owned by this function.
                unsafe { closesocket(socket) };
                return Err(wsa_error(code));
            }
            match wait(socket, Interest::Connect, Some(deadline)) {
                Ok(true) => {}
                Ok(false) => {
                    // SAFETY: `socket` is open and owned by this function.
                    unsafe { closesocket(socket) };
                    return Err(timed_out());
                }
                Err(error) => {
                    // SAFETY: `socket` is open and owned by this function.
                    unsafe { closesocket(socket) };
                    return Err(error);
                }
            }
            let mut option: i32 = 0;
            let mut option_len = std::mem::size_of::<i32>() as i32;
            // SAFETY: the buffer and length pointers are valid for the socket option query.
            let result = unsafe {
                getsockopt(
                    socket,
                    SOL_SOCKET,
                    SO_ERROR,
                    &mut option as *mut i32 as *mut u8,
                    &mut option_len,
                )
            };
            if result == SOCKET_ERROR {
                let error = last_error();
                // SAFETY: `socket` is open and owned by this function.
                unsafe { closesocket(socket) };
                return Err(error);
            }
            if option != 0 {
                // SAFETY: `socket` is open and owned by this function.
                unsafe { closesocket(socket) };
                return Err(wsa_error(option));
            }
        }
        Ok(Self::new(socket))
    }

    /// Duplicates the socket handle for the same connection.
    pub(crate) fn try_clone(&self) -> io::Result<Self> {
        let mut info = WSAPROTOCOL_INFOW::default();
        // SAFETY: `info` is valid for the output and the socket is open.
        if unsafe { WSADuplicateSocketW(self.socket, GetCurrentProcessId(), &mut info) }
            == SOCKET_ERROR
        {
            return Err(last_error());
        }
        // SAFETY: `info` was filled by WSADuplicateSocketW for this process.
        let socket = unsafe {
            WSASocketW(
                AF_UNIX as i32,
                SOCK_STREAM,
                0,
                &info,
                0,
                WSA_FLAG_NO_HANDLE_INHERIT,
            )
        };
        if socket == INVALID_SOCKET {
            return Err(last_error());
        }
        if let Err(error) = set_nonblocking(socket) {
            // SAFETY: `socket` is open and owned by this function.
            unsafe { closesocket(socket) };
            return Err(error);
        }
        Ok(Self {
            socket,
            read_timeout_ns: AtomicU64::new(self.read_timeout_ns.load(Ordering::Relaxed)),
            write_timeout_ns: AtomicU64::new(self.write_timeout_ns.load(Ordering::Relaxed)),
        })
    }

    /// Shuts down the selected directions of the stream.
    pub(crate) fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        let how: WINSOCK_SHUTDOWN_HOW = match how {
            Shutdown::Read => SD_RECEIVE,
            Shutdown::Write => SD_SEND,
            Shutdown::Both => SD_BOTH,
        };
        // SAFETY: the socket is open and `how` is a valid Winsock shutdown value.
        if unsafe { winsock_shutdown(self.socket, how) } == SOCKET_ERROR {
            return Err(last_error());
        }
        Ok(())
    }

    /// Sets the timeout of each read.
    pub(crate) fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.read_timeout_ns
            .store(encode_timeout(timeout), Ordering::Relaxed);
        Ok(())
    }

    /// Sets the timeout of each write.
    pub(crate) fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.write_timeout_ns
            .store(encode_timeout(timeout), Ordering::Relaxed);
        Ok(())
    }
}

impl Read for UnixStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let deadline = deadline_after(self.read_timeout_ns.load(Ordering::Relaxed));
        loop {
            let length = i32::try_from(buffer.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "buffer too long"))?;
            // SAFETY: `buffer` is valid for `length` bytes and the socket is open.
            let result = unsafe { recv(self.socket, buffer.as_mut_ptr(), length, 0) };
            if result >= 0 {
                return Ok(result as usize);
            }
            let code = unsafe { WSAGetLastError() };
            match code {
                WSAEWOULDBLOCK => {
                    if !wait(self.socket, Interest::Read, deadline)? {
                        return Err(timed_out());
                    }
                }
                WSAEINTR => {}
                _ => return Err(wsa_error(code)),
            }
        }
    }
}

impl Write for UnixStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let deadline = deadline_after(self.write_timeout_ns.load(Ordering::Relaxed));
        loop {
            let length = buffer.len().min(i32::MAX as usize);
            // SAFETY: `buffer` is valid for `length` bytes and the socket is open.
            let result = unsafe { send(self.socket, buffer.as_ptr(), length as i32, 0) };
            if result >= 0 {
                return Ok(result as usize);
            }
            let code = unsafe { WSAGetLastError() };
            match code {
                WSAEWOULDBLOCK => {
                    if !wait(self.socket, Interest::Write, deadline)? {
                        return Err(timed_out());
                    }
                }
                WSAEINTR => {}
                _ => return Err(wsa_error(code)),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for UnixStream {
    fn drop(&mut self) {
        // SAFETY: `self.socket` is open and owned by this value.
        unsafe { closesocket(self.socket) };
    }
}

/// A Windows AF_UNIX listener.
///
/// Its security rests on the access control list of the directory that holds the socket, which
/// only the VM's owner may enter.
#[derive(Debug)]
pub(crate) struct UnixListener {
    /// The listening Winsock socket.
    socket: SOCKET,
    /// The absolute socket file to remove when the listener closes.
    path: PathBuf,
    /// The volume serial number and file index of the socket file that this listener bound.
    identity: (u64, u64),
}

impl UnixListener {
    /// Binds the AF_UNIX listener at `path`, replacing an old socket file there.
    pub(crate) fn bind(path: &Path) -> io::Result<Self> {
        let path = std::path::absolute(path)?;
        match existing_socket(&path)? {
            None => {}
            Some(true) => match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            },
            Some(false) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} exists and is not an AF_UNIX socket", path.display()),
                ));
            }
        }
        let (address, length) = address(&path)?;
        let socket = open_socket()?;
        // SAFETY: `address` is a valid `SOCKADDR_UN` of `length` bytes and `socket` is open.
        if unsafe {
            bind(
                socket,
                &address as *const SOCKADDR_UN as *const SOCKADDR,
                length,
            )
        } == SOCKET_ERROR
        {
            let error = last_error();
            // SAFETY: `socket` is open and owned by this function.
            unsafe { closesocket(socket) };
            return Err(error);
        }
        // SAFETY: `socket` is bound and open.
        if unsafe { listen(socket, 16) } == SOCKET_ERROR {
            let error = last_error();
            // SAFETY: `socket` is open and owned by this function.
            unsafe { closesocket(socket) };
            let _ = fs::remove_file(&path);
            return Err(error);
        }
        let identity = match socket_identity(&path) {
            Ok(Some(identity)) => identity,
            Ok(None) => {
                // SAFETY: `socket` is open and owned by this function.
                unsafe { closesocket(socket) };
                let _ = fs::remove_file(&path);
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{} disappeared after binding", path.display()),
                ));
            }
            Err(error) => {
                // SAFETY: `socket` is open and owned by this function.
                unsafe { closesocket(socket) };
                let _ = fs::remove_file(&path);
                return Err(error);
            }
        };
        Ok(Self {
            socket,
            path,
            identity,
        })
    }

    /// Accepts one connection, waiting at most `timeout` and returning `None` if it passes.
    pub(crate) fn accept_timeout(&self, timeout: Duration) -> io::Result<Option<UnixStream>> {
        let deadline = Instant::now().checked_add(timeout);
        loop {
            // SAFETY: `self.socket` is a listening socket and the address arguments are optional.
            let socket = unsafe { accept(self.socket, ptr::null_mut(), ptr::null_mut()) };
            if socket != INVALID_SOCKET {
                if let Err(error) = set_nonblocking(socket) {
                    // SAFETY: `socket` is open and owned by this function.
                    unsafe { closesocket(socket) };
                    return Err(error);
                }
                return Ok(Some(UnixStream::new(socket)));
            }
            let code = unsafe { WSAGetLastError() };
            match code {
                WSAEWOULDBLOCK => {}
                WSAEINTR => continue,
                _ => return Err(wsa_error(code)),
            }
            if !wait(self.socket, Interest::Read, deadline)? {
                return Ok(None);
            }
        }
    }

    /// Returns the path at which the listener is bound.
    pub(crate) fn local_path(&self) -> &Path {
        &self.path
    }
}

impl Drop for UnixListener {
    fn drop(&mut self) {
        // SAFETY: `self.socket` is open and owned by this value.
        unsafe { closesocket(self.socket) };
        // Remove the socket only if it is still the socket this listener bound.
        if let Ok(Some(true)) = existing_socket(&self.path)
            && socket_identity(&self.path).is_ok_and(|identity| identity == Some(self.identity))
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Leaves a stale AF_UNIX socket file at `path` for the rebind tests.
#[cfg(test)]
pub(crate) fn leave_stale_socket(path: &Path) -> io::Result<()> {
    let (address, length) = address(path)?;
    let socket = open_socket()?;
    // SAFETY: `address` is a valid `SOCKADDR_UN` of `length` bytes and `socket` is open.
    if unsafe {
        bind(
            socket,
            &address as *const SOCKADDR_UN as *const SOCKADDR,
            length,
        )
    } == SOCKET_ERROR
    {
        let error = last_error();
        // SAFETY: `socket` is open and owned by this function.
        unsafe { closesocket(socket) };
        return Err(error);
    }
    // SAFETY: `socket` is bound and open.
    let listened = unsafe { listen(socket, 1) } != SOCKET_ERROR;
    let error = last_error();
    // SAFETY: `socket` is open and owned by this function.
    unsafe { closesocket(socket) };
    if listened { Ok(()) } else { Err(error) }
}
