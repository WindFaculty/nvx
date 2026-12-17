//! Blocking AF_UNIX stream sockets for host endpoints, and the deadline-bound streams of the
//! management client.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::path::Path;
use std::time::{Duration, Instant};

use super::SOCKET_PATH_SIZE;
use crate::{Error, Result};

/// Returns the time left until `deadline`, or a timeout error once it passed.
fn time_left(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "the socket deadline passed"))
}

/// Returns a timeout error.
fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the socket deadline passed")
}

/// Returns why `path` is not a usable AF_UNIX socket address, if it is not.
fn path_problem(path: &Path) -> Option<String> {
    let Some(text) = path.to_str() else {
        return Some("the AF_UNIX socket path is not valid Unicode".to_owned());
    };
    if text.is_empty() {
        return Some("the AF_UNIX socket path must not be empty".to_owned());
    }
    if text.as_bytes().contains(&0) {
        return Some("the AF_UNIX socket path must not hold a NUL".to_owned());
    }
    if text.len() >= SOCKET_PATH_SIZE {
        return Some(format!(
            "the AF_UNIX socket path {text} must be shorter than {SOCKET_PATH_SIZE} bytes \
             including its terminating NUL, so at most {} bytes",
            SOCKET_PATH_SIZE - 1
        ));
    }
    None
}

/// Checks that `timeout` is a timeout that the socket accepts.
fn check_timeout(timeout: Option<Duration>) -> io::Result<()> {
    if timeout == Some(Duration::ZERO) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "an AF_UNIX socket timeout must be nonzero",
        ));
    }
    Ok(())
}

/// A blocking AF_UNIX listener for a host socket, such as the host side of a guest vsock port.
///
/// [`vsock_listen`](super::vsock_listen) binds a listener at the host path of a guest vsock
/// port, which OpenVMM's virtio-vsock relay connects to. The caller binds the listener before
/// the guest connects, and calls [`accept_timeout`](Self::accept_timeout) in a loop so that it
/// can check for cancellation between waits.
///
/// The socket has no authentication of its own: on Unix it is created with mode 0600, and on
/// Windows its security rests on the access control list of the private directory that holds its
/// path, which only the VM's owner may enter.
///
/// Dropping the listener removes the socket file that [`bind`](Self::bind) created, unless
/// another listener has since replaced it.
#[derive(Debug)]
pub struct UnixListener {
    /// The platform listener.
    inner: imp::UnixListener,
}

impl UnixListener {
    /// Binds an AF_UNIX listener at `path`.
    ///
    /// Replaces an existing socket file at `path`, such as one that an earlier listener left,
    /// with a fresh listener. Fails without touching the entry when `path` exists and is not a
    /// socket, and with [`ErrorKind::Unsupported`](crate::ErrorKind::Unsupported) when `path`
    /// is not valid Unicode, is empty, holds a NUL, or is 108 bytes or longer including its
    /// terminating NUL.
    ///
    /// Bind the listener before a guest connects to the port that the path serves. On Unix the
    /// socket has mode 0600; on Windows its security rests on the access control list of the
    /// private directory that holds the path. The returned listener removes its socket file when
    /// it is dropped, unless another listener has replaced it at the same path.
    pub fn bind(path: &Path) -> Result<Self> {
        if let Some(problem) = path_problem(path) {
            return Err(Error::unsupported(problem));
        }
        let inner = imp::UnixListener::bind(path).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                Error::unsupported(format!(
                    "cannot bind the AF_UNIX socket {}: it exists and is not a socket",
                    path.display()
                ))
                .with_source(error)
            } else {
                Error::host_io(
                    format!("cannot bind the AF_UNIX socket {}", path.display()),
                    error,
                )
            }
        })?;
        Ok(Self { inner })
    }

    /// Waits at most `timeout` for a connection and returns it, or returns `None` once `timeout`
    /// passes so that the caller can check for cancellation and call again.
    ///
    /// A connection that arrives after the timeout stays queued for a later call. Fails with
    /// [`ErrorKind::Io`](crate::ErrorKind::Io) when accepting fails.
    pub fn accept_timeout(&self, timeout: Duration) -> Result<Option<UnixStream>> {
        self.inner
            .accept_timeout(timeout)
            .map(|stream| stream.map(|inner| UnixStream { inner }))
            .map_err(|error| {
                Error::host_io(
                    format!(
                        "cannot accept a connection on the AF_UNIX socket {}",
                        self.local_path().display()
                    ),
                    error,
                )
            })
    }

    /// Returns the path at which the listener is bound.
    pub fn local_path(&self) -> &Path {
        self.inner.local_path()
    }
}

/// A connected blocking AF_UNIX stream socket, such as one accepted by [`UnixListener`].
///
/// Reads and writes block. [`set_read_timeout`](Self::set_read_timeout) and
/// [`set_write_timeout`](Self::set_write_timeout) bound each wait, and
/// [`try_clone`](Self::try_clone) duplicates the connection so that one thread can read while
/// another writes. [`shutdown`](Self::shutdown) ends one or both directions of the stream.
///
/// The security of a stream is that of the listener that accepted it: the access control list
/// of the private VM directory that holds the socket path.
#[derive(Debug)]
pub struct UnixStream {
    /// The platform stream.
    inner: imp::UnixStream,
}

impl UnixStream {
    /// Connects to the AF_UNIX listener at `path` within `deadline`.
    ///
    /// Fails with [`io::ErrorKind::TimedOut`] once `deadline` passes before the connection is
    /// established, and with [`io::ErrorKind::InvalidInput`] for a path that cannot be an
    /// AF_UNIX socket address, such as one 108 bytes or longer including its terminating NUL.
    pub fn connect(path: &Path, deadline: Instant) -> io::Result<Self> {
        if let Some(problem) = path_problem(path) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, problem));
        }
        Ok(Self {
            inner: imp::UnixStream::connect(path, deadline)?,
        })
    }

    /// Duplicates this stream's handle, sharing the same connection, so that one clone can read
    /// while another writes on a separate thread.
    ///
    /// The clone starts with the same read and write timeouts as this stream.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            inner: self.inner.try_clone()?,
        })
    }

    /// Shuts down the read, write, or both directions of the stream, as [`Shutdown`] selects.
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.inner.shutdown(how)
    }

    /// Sets the timeout of each read, or `None` to wait without a time limit.
    ///
    /// A zero timeout fails with [`io::ErrorKind::InvalidInput`]. A read that times out returns
    /// an error of [`io::ErrorKind::WouldBlock`] or [`io::ErrorKind::TimedOut`], as
    /// [`Read::read`] allows.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        check_timeout(timeout)?;
        self.inner.set_read_timeout(timeout)
    }

    /// Sets the timeout of each write, or `None` to wait without a time limit.
    ///
    /// A zero timeout fails with [`io::ErrorKind::InvalidInput`]. A write that times out returns
    /// an error of [`io::ErrorKind::WouldBlock`] or [`io::ErrorKind::TimedOut`], as
    /// [`Write::write`] allows.
    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        check_timeout(timeout)?;
        self.inner.set_write_timeout(timeout)
    }
}

impl Read for UnixStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        Read::read(&mut self.inner, buffer)
    }
}

impl Write for UnixStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        Write::write(&mut self.inner, buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        Write::flush(&mut self.inner)
    }
}

/// A connected AF_UNIX stream socket with deadlines, for the management client's calls.
#[derive(Debug)]
pub(in crate::host::vmm) struct Socket {
    /// The stream whose reads and writes a deadline bounds.
    stream: UnixStream,
}

impl Socket {
    /// Connects to the AF_UNIX listener at `path`, waiting until `deadline`.
    pub(in crate::host::vmm) fn connect(path: &Path, deadline: Instant) -> io::Result<Self> {
        Ok(Self {
            stream: UnixStream::connect(path, deadline)?,
        })
    }

    /// Reads at least one byte into `buffer`, waiting at most until `deadline`.
    pub(in crate::host::vmm) fn read(
        &mut self,
        buffer: &mut [u8],
        deadline: Instant,
    ) -> io::Result<usize> {
        loop {
            let remaining = time_left(deadline)?;
            self.stream.set_read_timeout(Some(remaining))?;
            match self.stream.read(buffer) {
                Ok(count) => return Ok(count),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(timed_out());
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Writes all of `data`, waiting at most until `deadline`.
    pub(in crate::host::vmm) fn write_all(
        &mut self,
        mut data: &[u8],
        deadline: Instant,
    ) -> io::Result<()> {
        while !data.is_empty() {
            let remaining = time_left(deadline)?;
            self.stream.set_write_timeout(Some(remaining))?;
            match self.stream.write(data) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "the socket accepted no bytes",
                    ));
                }
                Ok(count) => data = &data[count..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(timed_out());
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

/// A loopback AF_UNIX listener for the management client's tests.
#[cfg(test)]
#[derive(Debug)]
pub(in crate::host::vmm) struct Listener {
    /// The public listener that the test server accepts on.
    inner: UnixListener,
}

#[cfg(test)]
impl Listener {
    /// Binds the AF_UNIX listener at `path`.
    pub(in crate::host::vmm) fn bind(path: &Path) -> io::Result<Self> {
        UnixListener::bind(path)
            .map(|inner| Self { inner })
            .map_err(io::Error::other)
    }

    /// Accepts one connection, waiting at most until `deadline`.
    pub(in crate::host::vmm) fn accept(&self, deadline: Instant) -> io::Result<Socket> {
        let timeout = time_left(deadline)?;
        match self.inner.accept_timeout(timeout) {
            Ok(Some(stream)) => Ok(Socket { stream }),
            Ok(None) => Err(timed_out()),
            Err(error) => Err(io::Error::other(error)),
        }
    }
}

/// Leaves a stale AF_UNIX socket file at `path` for the rebind tests.
#[cfg(test)]
pub(in crate::host::vmm) fn leave_stale_socket(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let _ = std::os::unix::net::UnixListener::bind(path)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        crate::host::platform::leave_stale_socket(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "AF_UNIX sockets are supported on Linux and Windows hosts only",
        ))
    }
}

#[cfg(unix)]
/// The Unix implementation of the AF_UNIX listener and streams.
mod imp {
    use std::fs;
    use std::io::{self, Read, Write};
    use std::net::Shutdown;
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};
    use std::path::{Path, PathBuf};
    use std::thread;
    use std::time::{Duration, Instant};

    use nix::errno::Errno;
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use nix::sys::socket::sockopt::SocketError;
    use nix::sys::socket::{
        AddressFamily, SockFlag, SockType, UnixAddr, connect, getsockopt, socket,
    };

    use super::{SOCKET_PATH_SIZE, path_problem, time_left, timed_out};

    /// The delay between polls for a connection of a timed accept.
    const ACCEPT_POLL: Duration = Duration::from_millis(2);

    /// Returns whether `path` is absent, a socket, or another entry.
    fn existing_socket(path: &Path) -> io::Result<Option<bool>> {
        match fs::symlink_metadata(path) {
            Ok(metadata) => Ok(Some(metadata.file_type().is_socket())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Returns the device and inode identity of the socket at `path`.
    fn socket_identity(path: &Path) -> io::Result<(u64, u64)> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_socket() {
            return Err(io::Error::other(format!(
                "{} is not an AF_UNIX socket",
                path.display()
            )));
        }
        Ok((metadata.dev(), metadata.ino()))
    }

    /// Sets the socket `path` to mode 0600, whatever the umask.
    fn set_socket_mode(path: &Path) -> io::Result<()> {
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(crate::host::platform::PRIVATE_FILE_MODE),
        )
    }

    /// An AF_UNIX listener that removes its socket file when dropped.
    #[derive(Debug)]
    pub(super) struct UnixListener {
        /// The standard library listener.
        inner: StdUnixListener,
        /// The absolute path at which the listener is bound.
        path: PathBuf,
        /// The device and inode of the socket file that this listener created.
        identity: (u64, u64),
    }

    impl UnixListener {
        /// Binds the AF_UNIX listener at `path`, replacing an old socket file there.
        pub(super) fn bind(path: &Path) -> io::Result<Self> {
            let path = crate::host::paths::absolute(path)?;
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
            let inner = StdUnixListener::bind(&path)?;
            let setup = inner
                .set_nonblocking(true)
                .and_then(|()| set_socket_mode(&path))
                .and_then(|()| socket_identity(&path));
            let identity = match setup {
                Ok(identity) => identity,
                Err(error) => {
                    drop(inner);
                    let _ = fs::remove_file(&path);
                    return Err(error);
                }
            };
            Ok(Self {
                inner,
                path,
                identity,
            })
        }

        /// Accepts one connection, waiting at most `timeout` and returning `None` if it passes.
        pub(super) fn accept_timeout(&self, timeout: Duration) -> io::Result<Option<UnixStream>> {
            let deadline = Instant::now().checked_add(timeout);
            loop {
                match self.inner.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false)?;
                        return Ok(Some(UnixStream { inner: stream }));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                }
                let now = Instant::now();
                let Some(deadline) = deadline else {
                    thread::sleep(ACCEPT_POLL);
                    continue;
                };
                if now >= deadline {
                    return Ok(None);
                }
                thread::sleep(ACCEPT_POLL.min(deadline.saturating_duration_since(now)));
            }
        }

        /// Returns the path at which the listener is bound.
        pub(super) fn local_path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for UnixListener {
        fn drop(&mut self) {
            // Remove the socket only if it is still the one this listener created.
            if let Ok(Some(true)) = existing_socket(&self.path)
                && socket_identity(&self.path).is_ok_and(|identity| identity == self.identity)
            {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    /// A connected AF_UNIX stream.
    #[derive(Debug)]
    pub(super) struct UnixStream {
        /// The standard library stream.
        inner: StdUnixStream,
    }

    impl UnixStream {
        /// Connects to the AF_UNIX listener at `path` before `deadline`.
        pub(super) fn connect(path: &Path, deadline: Instant) -> io::Result<Self> {
            if let Some(problem) = path_problem(path) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, problem));
            }
            time_left(deadline)?;
            let address = UnixAddr::new(path).map_err(|error| match error {
                Errno::ENAMETOOLONG => io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "the AF_UNIX socket path must be shorter than {SOCKET_PATH_SIZE} bytes \
                         including its terminating NUL"
                    ),
                ),
                error => io::Error::from(error),
            })?;
            let socket = socket(
                AddressFamily::Unix,
                SockType::Stream,
                SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
                None,
            )?;
            match connect(socket.as_raw_fd(), &address) {
                Ok(()) => {}
                Err(Errno::EINPROGRESS | Errno::EAGAIN) => {
                    loop {
                        let remaining = time_left(deadline)?;
                        let millis = remaining.as_nanos().div_ceil(1_000_000);
                        let timeout = u64::try_from(millis)
                            .ok()
                            .and_then(|millis| PollTimeout::try_from(millis).ok())
                            .unwrap_or(PollTimeout::MAX);
                        let mut descriptors = [PollFd::new(
                            socket.as_fd(),
                            PollFlags::POLLOUT | PollFlags::POLLERR | PollFlags::POLLHUP,
                        )];
                        match poll(&mut descriptors, timeout) {
                            Ok(0) => return Err(timed_out()),
                            Ok(_) => {
                                let events = descriptors[0].revents().unwrap_or(PollFlags::empty());
                                if events.intersects(
                                    PollFlags::POLLOUT | PollFlags::POLLERR | PollFlags::POLLHUP,
                                ) {
                                    break;
                                }
                            }
                            Err(Errno::EINTR) => {}
                            Err(error) => return Err(io::Error::from(error)),
                        }
                    }
                    let error = getsockopt(&socket, SocketError)?;
                    if error != 0 {
                        return Err(io::Error::from_raw_os_error(error));
                    }
                }
                Err(error) => return Err(io::Error::from(error)),
            }
            let stream = StdUnixStream::from(socket);
            stream.set_nonblocking(false)?;
            Ok(Self { inner: stream })
        }

        /// Duplicates the stream's descriptor for the same connection.
        pub(super) fn try_clone(&self) -> io::Result<Self> {
            Ok(Self {
                inner: self.inner.try_clone()?,
            })
        }

        /// Shuts down the selected directions of the stream.
        pub(super) fn shutdown(&self, how: Shutdown) -> io::Result<()> {
            self.inner.shutdown(how)
        }

        /// Sets the timeout of each read.
        pub(super) fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            self.inner.set_read_timeout(timeout)
        }

        /// Sets the timeout of each write.
        pub(super) fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            self.inner.set_write_timeout(timeout)
        }
    }

    impl Read for UnixStream {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.inner.read(buffer)
        }
    }

    impl Write for UnixStream {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.inner.write(buffer)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }
}

#[cfg(windows)]
/// The Windows implementation of the AF_UNIX listener and streams.
mod imp {
    pub(super) use crate::host::platform::{UnixListener, UnixStream};
}

#[cfg(not(any(unix, windows)))]
/// The unsupported-host implementation of the AF_UNIX listener and streams.
mod imp {
    use std::io::{self, Read, Write};
    use std::net::Shutdown;
    use std::path::Path;
    use std::time::{Duration, Instant};

    /// Returns the error of unsupported hosts.
    fn unsupported() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "AF_UNIX sockets are supported on Linux and Windows hosts only",
        )
    }

    /// An AF_UNIX listener, which unsupported hosts never bind.
    #[derive(Debug)]
    pub(super) struct UnixListener;

    impl UnixListener {
        /// Fails on unsupported hosts.
        pub(super) fn bind(_path: &Path) -> io::Result<Self> {
            Err(unsupported())
        }

        /// Fails on unsupported hosts.
        pub(super) fn accept_timeout(&self, _timeout: Duration) -> io::Result<Option<UnixStream>> {
            Err(unsupported())
        }

        /// Returns the path at which the listener would be bound.
        pub(super) fn local_path(&self) -> &Path {
            Path::new("")
        }
    }

    /// A connected AF_UNIX stream, which unsupported hosts never connect.
    #[derive(Debug)]
    pub(super) struct UnixStream;

    impl UnixStream {
        /// Fails on unsupported hosts.
        pub(super) fn connect(_path: &Path, _deadline: Instant) -> io::Result<Self> {
            Err(unsupported())
        }

        /// Fails on unsupported hosts.
        pub(super) fn try_clone(&self) -> io::Result<Self> {
            Err(unsupported())
        }

        /// Fails on unsupported hosts.
        pub(super) fn shutdown(&self, _how: Shutdown) -> io::Result<()> {
            Err(unsupported())
        }

        /// Fails on unsupported hosts.
        pub(super) fn set_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
            Err(unsupported())
        }

        /// Fails on unsupported hosts.
        pub(super) fn set_write_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
            Err(unsupported())
        }
    }

    impl Read for UnixStream {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(unsupported())
        }
    }

    impl Write for UnixStream {
        fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
            Err(unsupported())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(unsupported())
        }
    }
}
