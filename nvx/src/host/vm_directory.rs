//! A caller-owned private VM directory and its fixed output files and endpoints, including
//! the management ttrpc socket and the virtio-vsock relay's base path.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::hex::hex;
use crate::host::paths::{absolute, normalized};
#[cfg(not(windows))]
use crate::host::platform::{check_store_dir as check_dir, create_store_dir as create_dir};
#[cfg(windows)]
use crate::host::platform::{check_vm_dir as check_dir, create_vm_dir as create_dir};
use crate::{Error, Result};

/// OpenVMM's log of a launch.
pub(super) const LOG: &str = "openvmm.log";
/// OpenVMM's outcome report of a launch.
pub(super) const OUTCOME: &str = "outcome.json";
/// The control socket on Linux.
pub(super) const CONTROL: &str = "control.sock";
/// The guest's boot-console socket on Linux.
pub(super) const CONSOLE: &str = "console.sock";
/// The restore-ready socket on Linux.
pub(super) const RESTORE_READY: &str = "restore-ready.sock";
/// OpenVMM's management ttrpc socket, named on every host.
pub(super) const MANAGEMENT: &str = "openvmm-mgmt.sock";
/// The base path of OpenVMM's virtio-vsock relay, named on every host.
pub(super) const VSOCK: &str = "vsock.sock";
/// The size in bytes of the path of a Unix socket's address, `sun_path`, which ends with a NUL:
/// OpenVMM takes a socket whose path is shorter.
pub(super) const SOCKET_PATH_SIZE: usize = 108;
/// The longest suffix that a guest vsock port appends to its host socket base path:
/// `_4294967295`.
pub(super) const VSOCK_PORT_SUFFIX_MAX: usize = 11;
/// The longest virtio-vsock base path in bytes, reserving room for the longest port suffix so
/// that every `<base>_<port>` stays shorter than [`SOCKET_PATH_SIZE`] bytes including its
/// terminating NUL.
pub(super) const VSOCK_BASE_MAX: usize = SOCKET_PATH_SIZE - 1 - VSOCK_PORT_SUFFIX_MAX;
/// Number of lowercase hexadecimal digits in a VM's socket name within a socket directory.
const SOCKET_ID_HEX_LEN: usize = 16;
/// The management socket's file name suffix in a socket directory.
const MANAGEMENT_SOCKET_SUFFIX: &str = ".m.sock";
/// The virtio-vsock base path's file name suffix in a socket directory.
const VSOCK_SOCKET_SUFFIX: &str = ".v";
/// The prefix OpenVMM requires of its Windows console pipes.
const OPENVMM_PIPE: &str = "openvmm-microvm";
/// The prefix of a Windows restore-ready pipe.
const RESTORE_READY_PIPE: &str = "nvx-restore-ready";

/// The directory of a VM, which its caller creates and owns, private to the current user.
///
/// The library reserves the fixed names of its launch and snapshot files and endpoints, and
/// every name that starts with `.openvmm`; the caller may add files under other names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmDir {
    /// The directory's absolute path.
    path: PathBuf,
}

impl VmDir {
    /// Opens an existing directory private to the current user, as [`create_private_dir`] makes
    /// it. A relative path names a directory from the current directory. Changes nothing.
    ///
    /// Fails with [`ErrorKind::Io`](crate::ErrorKind::Io) if the directory is not private or
    /// cannot be read, as when it does not exist.
    pub fn open(path: &Path) -> Result<Self> {
        // A trailing separator or `/.` would make the OS follow a final symbolic link before
        // applying the platform's no-follow check. Keep `..` components unresolved.
        let path = absolute(&normalized(path)).map_err(|error| io_error("open", path, error))?;
        let problem = check_dir(&path).map_err(|error| io_error("open", &path, error))?;
        check_privacy(&path, problem)?;
        Ok(Self { path })
    }

    /// Returns the directory as an absolute path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns a launch's outputs, with a boot-console endpoint if requested. Creates nothing.
    pub(crate) fn outputs(&self, console: bool) -> Result<VmOutputs> {
        Ok(VmOutputs {
            log: self.path.join(LOG),
            outcome: self.path.join(OUTCOME),
            endpoint: self.endpoint(CONTROL, OPENVMM_PIPE)?,
            console: console
                .then(|| self.endpoint(CONSOLE, OPENVMM_PIPE))
                .transpose()?,
            management: None,
            vsock: None,
        })
    }

    /// Returns the management ttrpc socket in the VM directory, or in `socket_directory` under a
    /// short name unique to this VM.
    pub(crate) fn management_socket(&self, socket_directory: Option<&Path>) -> PathBuf {
        socket_paths(&self.path, socket_directory).0
    }

    /// Returns the base path of the virtio-vsock relay in the VM directory, or in
    /// `socket_directory` under a short name unique to this VM.
    pub(crate) fn vsock_base(&self, socket_directory: Option<&Path>) -> PathBuf {
        socket_paths(&self.path, socket_directory).1
    }

    /// Returns a restore-ready endpoint without listening on it.
    pub(crate) fn restore_ready_endpoint(&self) -> Result<String> {
        self.endpoint(RESTORE_READY, RESTORE_READY_PIPE)
    }

    /// Returns the Linux socket `name` or a fresh Windows pipe with the prefix `pipe`.
    fn endpoint(&self, name: &str, pipe: &str) -> Result<String> {
        if cfg!(windows) {
            /// A 128-bit random suffix makes collisions between fresh Windows pipe names unlikely.
            const PIPE_NAME_RANDOM_BYTES: usize = 16;
            let mut bytes = [0u8; PIPE_NAME_RANDOM_BYTES];
            getrandom::fill(&mut bytes)
                .map_err(|error| Error::io("cannot draw the name of a pipe").with_source(error))?;
            let suffix = hex(&bytes);
            return Ok(format!("//./pipe/{pipe}-{suffix}"));
        }
        socket(&self.path, name)
    }
}

/// Returns the path of the socket `name` in the VM directory `dir`, as text, which OpenVMM's
/// endpoints must be.
fn socket(dir: &Path, name: &str) -> Result<String> {
    dir.join(name).into_os_string().into_string().map_err(|_| {
        Error::unsupported(format!(
            "the VM directory {} is not valid Unicode, which OpenVMM's endpoints must be",
            dir.display()
        ))
    })
}

/// Returns the management socket path and virtio-vsock base path of the VM in `vm_dir`.
///
/// Without a `socket_directory`, both names are fixed in `vm_dir`: `openvmm-mgmt.sock` and
/// `vsock.sock`. With one, their names start with [`socket_id`] and end with `.m.sock` and `.v`,
/// so that they fit an AF_UNIX address even when `vm_dir` is deep.
pub(super) fn socket_paths(vm_dir: &Path, socket_directory: Option<&Path>) -> (PathBuf, PathBuf) {
    match socket_directory {
        None => (vm_dir.join(MANAGEMENT), vm_dir.join(VSOCK)),
        Some(directory) => {
            let id = socket_id(vm_dir);
            (
                directory.join(format!("{id}{MANAGEMENT_SOCKET_SUFFIX}")),
                directory.join(format!("{id}{VSOCK_SOCKET_SUFFIX}")),
            )
        }
    }
}

/// Returns the short identifier of the VM in `vm_dir`: 16 lowercase hexadecimal digits of the
/// SHA-256 digest of its path.
fn socket_id(vm_dir: &Path) -> String {
    let mut digest = Sha256::new();
    digest.update(vm_dir.as_os_str().as_encoded_bytes());
    let digest = digest.finalize();
    hex(&digest[..SOCKET_ID_HEX_LEN / 2])
}

/// Checks that `directory` can hold the management socket or virtio-vsock base path of a VM
/// whose `management` or `vsock` endpoint is enabled. Fails with a clear error naming the
/// directory and the path limit when a derived socket path would not fit.
pub(super) fn check_socket_directory(
    directory: &Path,
    management: bool,
    vsock: bool,
) -> Result<()> {
    if !management && !vsock {
        return Ok(());
    }
    let Some(text) = directory.to_str() else {
        return Err(Error::unsupported(format!(
            "the socket directory {} is not valid Unicode, which OpenVMM's endpoints must be",
            directory.display()
        )));
    };
    if text.is_empty() {
        return Err(Error::unsupported("the socket directory must not be empty"));
    }
    if text.as_bytes().contains(&0) {
        return Err(Error::unsupported(
            "the socket directory must not hold a NUL",
        ));
    }
    let id = "0".repeat(SOCKET_ID_HEX_LEN);
    let separator = std::path::MAIN_SEPARATOR;
    let checks = [
        (
            management,
            format!("{id}{MANAGEMENT_SOCKET_SUFFIX}"),
            "management socket",
            SOCKET_PATH_SIZE - 1,
            format!("<id>{MANAGEMENT_SOCKET_SUFFIX}"),
            format!("must be shorter than {SOCKET_PATH_SIZE} bytes including its terminating NUL"),
        ),
        (
            vsock,
            format!("{id}{VSOCK_SOCKET_SUFFIX}"),
            "virtio-vsock base path",
            VSOCK_BASE_MAX,
            format!("<id>{VSOCK_SOCKET_SUFFIX}"),
            format!(
                "must be at most {VSOCK_BASE_MAX} bytes so that <base>_<port> stays shorter than \
                 {SOCKET_PATH_SIZE} bytes including its terminating NUL"
            ),
        ),
    ];
    for (enabled, name, description, max_len, pattern, limit) in checks {
        if !enabled {
            continue;
        }
        let path = directory.join(&name);
        let Some(path_text) = path.to_str() else {
            return Err(Error::unsupported(format!(
                "the {description} {} is not valid Unicode, which OpenVMM's endpoints must be",
                path.display()
            )));
        };
        if path_text.len() > max_len {
            let extra = path_text.len() - text.len();
            let max_directory = max_len.saturating_sub(extra);
            return Err(Error::unsupported(format!(
                "the socket directory {text} is too long for the {description}: its path \
                 {text}{separator}{pattern} {limit}, so the directory path may be at most \
                 {max_directory} bytes, not {}",
                text.len()
            )));
        }
    }
    Ok(())
}

/// Creates the socket directory `path` if it does not exist: on Unix with mode 0700, whatever
/// the umask, and on Windows by inheriting its parent's access control list. An existing
/// directory is left unchanged; an existing entry that is not a directory is refused.
pub(crate) fn create_socket_directory(path: &Path) -> Result<()> {
    let io_error = |error| {
        Error::io(format!(
            "cannot create the socket directory {}",
            path.display()
        ))
        .with_source(error)
    };
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => return Ok(()),
        Ok(_) => {
            return Err(Error::io(format!(
                "the socket directory {} is not a plain directory",
                path.display()
            )));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error(error)),
    }
    let result = create_missing_socket_directory(path);
    result.map_err(io_error)
}

/// Creates `path`, which was absent, and sets its private mode where the host has one.
fn create_missing_socket_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        match builder.create(path) {
            Ok(()) => {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
                return Ok(());
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    #[cfg(not(unix))]
    {
        match fs::create_dir_all(path) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the socket directory path is not a directory",
        )),
        Err(error) => Err(error),
    }
}

/// Returns the management socket text `path`, or fails if OpenVMM's AF_UNIX listener could not
/// take it: it must be valid Unicode and shorter than [`SOCKET_PATH_SIZE`] bytes including its
/// terminating NUL.
pub(super) fn management_socket_text(path: &Path) -> Result<String> {
    socket_text(path, "management socket")
}

/// Returns the text of the virtio-vsock base path `path`, or fails if OpenVMM's AF_UNIX listener
/// could not take any of its port paths: it must be valid Unicode and at most
/// [`VSOCK_BASE_MAX`] bytes, so that `<base>_<port>` stays shorter than [`SOCKET_PATH_SIZE`]
/// bytes including its terminating NUL.
pub(super) fn vsock_base_text(path: &Path) -> Result<String> {
    let text = socket_text(path, "virtio-vsock base path")?;
    if text.len() > VSOCK_BASE_MAX {
        return Err(Error::unsupported(format!(
            "the virtio-vsock base path {text} must be at most {VSOCK_BASE_MAX} bytes so that \
             <base>_<port> stays shorter than {SOCKET_PATH_SIZE} bytes including its terminating \
             NUL; it is {} bytes",
            text.len()
        )));
    }
    Ok(text)
}

/// Returns `path` as text after checking that an OpenVMM AF_UNIX socket path can name it.
fn socket_text(path: &Path, description: &str) -> Result<String> {
    let Some(text) = path.to_str() else {
        return Err(Error::unsupported(format!(
            "the {description} {} is not valid Unicode, which OpenVMM's endpoints must be",
            path.display()
        )));
    };
    if text.len() >= SOCKET_PATH_SIZE {
        return Err(Error::unsupported(format!(
            "the {description} {text} must be shorter than {SOCKET_PATH_SIZE} bytes including \
             its terminating NUL"
        )));
    }
    Ok(text.to_owned())
}

/// Refuses, on hosts other than Windows, the VM directory `dir` if OpenVMM could not take a socket
/// that a launch in it listens on: `control.sock`, `console.sock` if the launch listens on its
/// boot console, and `restore-ready.sock` if it restores. A socket's path must be shorter than
/// [`SOCKET_PATH_SIZE`] bytes and hold no `,` or `=`, which OpenVMM's listener options take for
/// delimiters. The directory need not exist yet. Windows, whose endpoints are named pipes, takes
/// any.
///
/// Fails with [`ErrorKind::Unsupported`](crate::ErrorKind::Unsupported).
pub(super) fn check_sockets(dir: &Path, console: bool, restore: bool) -> Result<()> {
    if cfg!(windows) {
        return Ok(());
    }
    let names = std::iter::once(CONTROL)
        .chain(console.then_some(CONSOLE))
        .chain(restore.then_some(RESTORE_READY));
    for name in names {
        let endpoint = socket(dir, name)?;
        if endpoint.len() >= SOCKET_PATH_SIZE || endpoint.contains([',', '=']) {
            return Err(Error::unsupported(format!(
                "the VM socket {endpoint} must be shorter than {SOCKET_PATH_SIZE} bytes and hold \
                 no ',' or '='",
            )));
        }
    }
    Ok(())
}

/// Creates a VM directory private to the current user, or checks an existing one without
/// changing it. The parent must exist.
///
/// On Linux, a new directory has mode 0700, whatever the umask and its parent's setgid bit. On
/// Windows, it belongs to the user, and its protected access control list allows the user alone
/// full access, which the files and directories created in it inherit.
///
/// Fails with [`ErrorKind::Io`](crate::ErrorKind::Io) if an existing directory is not private or
/// the directory cannot be created or read.
pub fn create_private_dir(path: &Path) -> Result<()> {
    let path = normalized(path);
    let problem = create_dir(&path).map_err(|error| io_error("create", &path, error))?;
    check_privacy(&path, problem)
}

/// A launch's output files and endpoints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmOutputs {
    /// OpenVMM's log, `openvmm.log` in the VM directory.
    pub log: PathBuf,
    /// OpenVMM's outcome report, `outcome.json` in the VM directory.
    pub outcome: PathBuf,
    /// The control endpoint: `control.sock` in the VM directory on Linux, or on Windows a fresh
    /// named pipe, `//./pipe/openvmm-microvm-` and 32 random lowercase hexadecimal digits.
    pub endpoint: String,
    /// The boot-console endpoint, if requested: `console.sock` in the VM directory on Linux, or
    /// on Windows another fresh `//./pipe/openvmm-microvm-` pipe.
    pub console: Option<String>,
    /// The management ttrpc socket, `openvmm-mgmt.sock` in the VM directory, or `<id>.m.sock` in
    /// the configured socket directory, if the VM's configuration enabled
    /// [`VmConfig::management`](crate::host::config::VmConfig::management).
    pub management: Option<PathBuf>,
    /// The base path of the virtio-vsock relay, `vsock.sock` in the VM directory, or `<id>.v` in
    /// the configured socket directory, if the VM's configuration enabled
    /// [`VmConfig::vsock`](crate::host::config::VmConfig::vsock).
    pub vsock: Option<PathBuf>,
}

/// Retains the host's I/O failure, or classifies an unsupported host as unavailable.
pub(super) fn io_error(action: &str, path: &Path, error: io::Error) -> Error {
    Error::host_io(
        format!("cannot {action} the VM directory {}", path.display()),
        error,
    )
}

/// Reports why an existing VM directory is not private without changing its permissions.
fn check_privacy(path: &Path, problem: Option<String>) -> Result<()> {
    problem.map_or(Ok(()), |problem| {
        Err(Error::io(format!(
            "the VM directory {} {problem}",
            path.display()
        )))
    })
}

#[cfg(test)]
pub(super) mod tests;
