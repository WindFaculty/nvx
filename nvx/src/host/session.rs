//! Host side of an authenticated control session with a sandbox's guest agent: version 2 of NVX's
//! control protocol, `NVXC`, over the host's role of the shared NVXS session, [`HostConnection`].
//!
//! Every exchange checks that the guest agent's `READY` carries the protocol version, and the
//! session sends no `FEATURES`, which version 2 does not have. An execution streams: the host
//! sends its standard input under the window of [`STDIN_WINDOW`] bytes that the guest agent has
//! not acknowledged, ends it explicitly, and receives its output without a total cap.
// The agent client takes up the session's calls as it grows; the CLI uses all of them already.
#![cfg_attr(
    not(feature = "cli"),
    allow(
        dead_code,
        reason = "the agent client takes up the calls of the session in later changes"
    )
)]

use std::fmt;
use std::io;
use std::time::{Duration, Instant};

use super::process::{BootId, ProcessRef};
use super::transport::{self, HostConnection, HostConnectionError, Transport};
use crate::protocol::nvxs::{self, RecordError, RecordType};
use crate::protocol::v2::{self, Frame, Outcome, STDIN_WINDOW};
use crate::protocol::{self, CAPABILITY_LEN, HostMap, OUTER_MAX_PAYLOAD, ProtocolError};
use crate::{Error, ErrorKind};

/// Failure of a control session.
#[derive(Debug)]
pub(crate) enum SessionError {
    /// The deadline passed.
    TimedOut,
    /// The OpenVMM process exited.
    ProcessExited,
    /// The endpoint closed the stream.
    Closed,
    /// OpenVMM reset the session.
    Reset,
    /// OpenVMM rejected the capability.
    AuthenticationFailed,
    /// The endpoint cannot be used, for example because another process serves it.
    Refused(io::Error),
    /// The peer violated the protocol.
    Protocol(String),
    /// A restored guest refused the request for its Ready as an unsupported operation, as a guest
    /// that takes its guest-restore record otherwise than from its restore packet does.
    #[cfg(feature = "cli")]
    IncompatibleGuest,
    /// An I/O error occurred.
    Io(io::Error),
}

impl fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimedOut => formatter.write_str("the control operation timed out"),
            Self::ProcessExited => formatter.write_str("the OpenVMM process exited"),
            Self::Closed => formatter.write_str("the control endpoint closed the session"),
            Self::Reset => formatter.write_str("the control session was reset"),
            Self::AuthenticationFailed => {
                formatter.write_str("the control endpoint rejected the sandbox capability")
            }
            Self::Refused(error) => write!(formatter, "the control endpoint was refused: {error}"),
            Self::Protocol(message) => formatter.write_str(message),
            #[cfg(feature = "cli")]
            Self::IncompatibleGuest => formatter.write_str(
                "the restored guest refused the request for its Ready, as a guest that takes its \
                 guest-restore record otherwise than from its restore packet does: use a guest \
                 that takes it from the packet, such as the one of this build's release, and \
                 capture the snapshot again",
            ),
            Self::Io(error) => write!(formatter, "control I/O failed: {error}"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<ProtocolError> for SessionError {
    fn from(error: ProtocolError) -> Self {
        Self::Protocol(error.into_message())
    }
}

impl From<io::Error> for SessionError {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::TimedOut {
            Self::TimedOut
        } else {
            Self::Io(error)
        }
    }
}

/// Connects to the control endpoint of OpenVMM process `pid`, retrying until `deadline` while
/// the endpoint is not yet available and the process is still alive.
pub(crate) fn connect(
    endpoint: &str,
    pid: u32,
    start_time: u64,
    deadline: Instant,
) -> Result<Box<dyn Transport>, SessionError> {
    let reference = ProcessRef {
        pid,
        start_time,
        boot: BootId::current()?,
    };
    transport::connect_verified(endpoint, &reference, deadline).map_err(connect_failure)
}

/// Preserves the existing error type for callers of the temporary endpoint wrapper.
fn connect_failure(error: Error) -> SessionError {
    let (kind, message, source) = error.into_parts();
    match kind {
        ErrorKind::TimedOut => SessionError::TimedOut,
        ErrorKind::Exited => SessionError::ProcessExited,
        _ => {
            let Some(source) = source else {
                return SessionError::Protocol(message);
            };
            match source.downcast::<io::Error>() {
                Ok(error)
                    if kind == ErrorKind::Protocol
                        && error.kind() == io::ErrorKind::PermissionDenied =>
                {
                    SessionError::Refused(*error)
                }
                Ok(error) => SessionError::Io(*error),
                Err(source) => SessionError::Io(io::Error::other(source)),
            }
        }
    }
}

/// The memory change that a resources request asks the guest to apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemoryAction {
    /// Add the blocks of the range and bring them online.
    Add,
    /// Take the blocks of the range offline and remove them.
    Remove,
}

/// A guest physical memory range and the action to apply to its blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MemoryChange {
    /// The first guest physical address of the range.
    pub base: u64,
    /// The length of the range in bytes.
    pub size: u64,
    /// What to do with the range's blocks.
    pub action: MemoryAction,
}

impl MemoryChange {
    /// Returns the change of the guest physical range `[base, base + size)` with `action`.
    pub const fn new(base: u64, size: u64, action: MemoryAction) -> Self {
        Self { base, size, action }
    }
}

/// A request to change how many CPUs the guest keeps online, to change a guest physical memory
/// range, or to read its resources.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResourceRequest {
    /// The number of CPUs to keep online, or `None` to read the guest's resources without
    /// changing them. The wire format has no other way to say "read", so `Some(0)` reads too.
    pub online_cpus: Option<u32>,
    /// The memory range to add and online or to take offline and remove, or `None` to leave the
    /// guest's memory alone.
    pub memory: Option<MemoryChange>,
}

impl ResourceRequest {
    /// Returns a request to keep `online_cpus` CPUs online, or to read the guest's resources
    /// without changing them for `None`.
    pub const fn new(online_cpus: Option<u32>) -> Self {
        Self {
            online_cpus,
            memory: None,
        }
    }

    /// Returns this request with the memory change `memory` added.
    pub const fn with_memory(mut self, memory: MemoryChange) -> Self {
        self.memory = Some(memory);
        self
    }
}

/// The guest's resources, as the guest agent reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResourceState {
    /// The number of CPUs that are online now.
    pub online_cpus: u32,
    /// The number of CPUs that the guest can have online.
    pub possible_cpus: u32,
    /// The guest's total memory, in KiB.
    pub mem_total_kib: u64,
    /// The guest's available memory, in KiB.
    pub mem_available_kib: u64,
    /// The guest's memory block size, in bytes, as a version 2 reply reports it.
    pub memory_block_size: Option<u64>,
    /// The number of online memory blocks beyond the guest's boot memory, as a version 2 reply
    /// reports it.
    pub hotplugged_blocks_online: Option<u32>,
}

impl ResourceState {
    /// Returns the state with `online_cpus` of the guest's `possible_cpus` CPUs online and the
    /// given total and available memory, in KiB.
    pub const fn new(
        online_cpus: u32,
        possible_cpus: u32,
        mem_total_kib: u64,
        mem_available_kib: u64,
    ) -> Self {
        Self {
            online_cpus,
            possible_cpus,
            mem_total_kib,
            mem_available_kib,
            memory_block_size: None,
            hotplugged_blocks_online: None,
        }
    }
}

/// A resources request that the guest agent refused while an execution runs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResourceRejected {
    /// The guest's error number.
    pub status: i32,
    /// The error category, such as `invalid-request` or `resources-failed` (with `:<blocks>`
    /// appended when a memory removal stopped after that many blocks), truncated to 64
    /// characters.
    pub category: String,
}

impl ResourceRejected {
    /// Returns a refusal with `status` and `category`.
    pub fn new(status: i32, category: impl Into<String>) -> Self {
        Self {
            status,
            category: category.into(),
        }
    }
}

/// A background service that a [`ServiceSpec`] describes: a name, a shell command, an optional
/// working directory, and extra environment entries.
///
/// The guest agent runs the command with `/bin/sh -c`, in the workload's identity and namespaces,
/// with its own `service-<name>` cgroup and a 1 MiB ring log of standard output and error. With
/// [`shared_namespaces`](ServiceSpec::shared_namespaces), the service instead runs in the guest's
/// own PID, UTS and mount namespaces, like an execution that does not isolate, so its processes
/// see the guest's `/proc` and mount tree; its `service-<name>` cgroup is still its own, so
/// stopping it kills every descendant through the cgroup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceSpec {
    /// Service name: 1 to 32 bytes of `[a-z0-9-]`.
    pub name: String,
    /// The shell command that `/bin/sh -c` runs.
    pub command: String,
    /// The absolute guest working directory, or `None` for `/`.
    pub cwd: Option<String>,
    /// Extra environment entries layered over the guest agent's workload defaults.
    pub env: Vec<(String, String)>,
    /// Whether the service shares the guest's PID, UTS and mount namespaces instead of running in
    /// private ones; false by default, which isolates the service. Either way, its
    /// `service-<name>` cgroup stays separate and owns its whole process tree.
    pub shared_namespaces: bool,
}

impl ServiceSpec {
    /// Returns a service spec that runs `command` with `/bin/sh -c` from `/` in the agent's
    /// default environment.
    pub fn new(name: impl Into<String>, command: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            command: command.into(),
            cwd: None,
            env: Vec::new(),
            shared_namespaces: false,
        }
    }

    /// Returns this spec with working directory `cwd`.
    pub fn with_cwd(mut self, cwd: impl Into<String>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    /// Returns this spec with one more environment entry.
    pub fn with_env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((name.into(), value.into()));
        self
    }

    /// Returns this spec with `env` added to its environment entries.
    pub fn with_envs(mut self, env: impl IntoIterator<Item = (String, String)>) -> Self {
        self.env.extend(env);
        self
    }

    /// Returns this spec whose service shares the guest's PID, UTS and mount namespaces instead
    /// of running in private ones. The service still gets its own `service-<name>` cgroup, so
    /// stopping it kills its whole process tree and never an execution or the agent.
    pub fn with_shared_namespaces(mut self) -> Self {
        self.shared_namespaces = true;
        self
    }
}

/// A service's state, as the guest agent reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceState {
    /// The service's name.
    pub name: String,
    /// Whether the service's process runs.
    pub running: bool,
    /// The process ID while it runs.
    pub pid: Option<u32>,
    /// The exit code when the process exited normally.
    pub exit_code: Option<i32>,
    /// The signal number when a signal ended the process.
    pub signal: Option<i32>,
}

/// A service request that a program may send to the guest agent, directly while it is idle or
/// through [`Execution::request_service`](super::agent::Execution::request_service) while a
/// workload runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceRequest {
    /// Start a service with this specification.
    Start(ServiceSpec),
    /// Stop the named service, sending `SIGTERM`, then `SIGKILL` after `grace`.
    Stop {
        /// The service name.
        name: String,
        /// Grace between `SIGTERM` and `SIGKILL`; [`Duration::ZERO`] selects the guest agent's
        /// default of 5 seconds.
        grace: Duration,
    },
    /// List every service that the guest agent manages.
    List,
    /// Read the last `max_bytes` of the named service's ring log, at most 1 MiB.
    Log {
        /// The service name.
        name: String,
        /// Maximum bytes to return.
        max_bytes: u32,
    },
}

impl ServiceRequest {
    /// Returns a request to start `spec`.
    pub const fn start(spec: ServiceSpec) -> Self {
        Self::Start(spec)
    }

    /// Returns a request to stop `name` after `grace` between `SIGTERM` and `SIGKILL`.
    pub fn stop(name: impl Into<String>, grace: Duration) -> Self {
        Self::Stop {
            name: name.into(),
            grace,
        }
    }

    /// Returns a request to list all services.
    pub const fn list() -> Self {
        Self::List
    }

    /// Returns a request to read at most `max_bytes` of the log of `name`.
    pub fn log(name: impl Into<String>, max_bytes: u32) -> Self {
        Self::Log {
            name: name.into(),
            max_bytes,
        }
    }
}

/// The guest agent's reply to a [`ServiceRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceReply {
    /// The state of one service, answering start or stop.
    State(ServiceState),
    /// All managed services, answering list.
    States(Vec<ServiceState>),
    /// The requested bytes of a service's log, answering log.
    Log(Vec<u8>),
}

/// A service request that the guest agent refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServiceRejected {
    /// The guest's error number.
    pub status: i32,
    /// The error category, such as `invalid-request`, `service-exists`, `service-limit`,
    /// `service-not-found`, `service-failed`, or `busy`, truncated to 64 characters.
    pub category: String,
}

impl ServiceRejected {
    /// Returns a refusal with `status` and `category`.
    pub fn new(status: i32, category: impl Into<String>) -> Self {
        Self {
            status,
            category: category.into(),
        }
    }
}

/// Event observed while an execution runs.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ExecEvent {
    /// A chunk of the workload's standard output.
    Stdout(Vec<u8>),
    /// A chunk of the workload's standard error.
    Stderr(Vec<u8>),
    /// The guest agent wrote this many more bytes of the standard input into the workload's,
    /// which leave the window.
    Acknowledged(u32),
    /// The guest agent answered a resources request: the guest's state, or its refusal.
    Resources(Result<ResourceState, ResourceRejected>),
    /// The guest agent answered a service request: its reply, or its refusal.
    Service(Result<ServiceReply, ServiceRejected>),
    /// The workload ended.
    Exit {
        /// How it ended.
        category: Outcome,
        /// Its exit status, 128 plus the signal number for [`Outcome::Signal`].
        status: i32,
    },
    /// The guest agent refused the workload, and nothing of it runs any longer.
    Rejected {
        /// The guest's error number.
        status: i32,
        /// The error category, such as `launch-failed`, truncated to 64 characters.
        category: String,
    },
}

/// Authenticated control session: `NVXC` frames of version 2, each in one DATA record of the
/// host's NVXS connection to OpenVMM's broker.
///
/// Received bytes are buffered until a whole record is available, so a read that times out
/// loses nothing and callers can poll with short deadlines. A read whose deadline has passed
/// times out without reading, however much the guest sent, so output that keeps arriving cannot
/// hold a caller past its deadline. A failure that leaves the stream unusable, such as a reset or
/// a record that the protocol does not allow, ends the session, and later calls fail.
pub(crate) struct ControlSession {
    /// The host's NVXS connection to OpenVMM's control endpoint.
    pub(crate) connection: HostConnection,
    /// The bytes of the running execution's standard input that the host sent and the guest agent
    /// has not acknowledged, at most [`STDIN_WINDOW`].
    unacknowledged: u32,
    /// Request IDs of resources requests whose replies have not arrived yet.
    resource_requests: Vec<u64>,
    /// Service requests whose replies have not arrived yet.
    service_requests: Vec<PendingService>,
}

/// A service request sent while an execution runs whose reply has not arrived yet.
struct PendingService {
    /// The request ID that its reply carries.
    request_id: u64,
    /// The collector of one or more reply frames.
    collector: ServiceCollector,
}

/// Collects the one or more `READY` frames of a service reply.
struct ServiceCollector {
    /// The operation that the reply must echo.
    op: u16,
    /// The requested log bound, for a log request.
    max_bytes: Option<u32>,
    /// The log accumulated so far, with its total length.
    log: Option<(u32, Vec<u8>)>,
}

/// One decoded service reply frame, either complete or waiting for more log chunks.
type CollectedService = Option<Result<ServiceReply, ServiceRejected>>;

impl ServiceCollector {
    /// Returns a collector for the reply of operation `op`.
    fn new(op: u16, max_bytes: Option<u32>) -> Self {
        Self {
            op,
            max_bytes,
            log: None,
        }
    }

    /// Processes one reply frame, returning the complete reply or refusal when the request is
    /// answered, or `None` while a log reply awaits more frames.
    fn frame(&mut self, frame: Frame<'_>) -> Result<CollectedService, SessionError> {
        match frame {
            Frame::Error { status, category } => Ok(Some(Err(ServiceRejected {
                status,
                category: error_category(category),
            }))),
            // A guest agent that predates service requests refuses one that arrives while an
            // execution runs as it refuses any other request then.
            Frame::Busy => Ok(Some(Err(ServiceRejected {
                status: 16, // EBUSY
                category: "busy".to_owned(),
            }))),
            Frame::Ready {
                version: v2::VERSION,
                activation,
            } => {
                let (op, reply) = protocol::decode_service_reply(activation).map_err(|error| {
                    SessionError::Protocol(format!(
                        "the guest agent's service reply is invalid: {error}"
                    ))
                })?;
                if op != self.op {
                    return Err(SessionError::Protocol(
                        "the guest agent returned an invalid service response".to_owned(),
                    ));
                }
                match reply {
                    protocol::ServiceReplyPayload::State(entry)
                        if matches!(op, protocol::SERVICE_OP_START | protocol::SERVICE_OP_STOP) =>
                    {
                        Ok(Some(Ok(ServiceReply::State(service_state(entry)))))
                    }
                    protocol::ServiceReplyPayload::List(entries)
                        if op == protocol::SERVICE_OP_LIST =>
                    {
                        Ok(Some(Ok(ServiceReply::States(
                            entries.into_iter().map(service_state).collect(),
                        ))))
                    }
                    protocol::ServiceReplyPayload::Log {
                        total_len,
                        offset,
                        bytes,
                    } if op == protocol::SERVICE_OP_LOG => {
                        if self.max_bytes.is_some_and(|max| total_len > max) {
                            return Err(SessionError::Protocol(
                                "the guest agent's service reply is invalid: the log exceeds the \
                                 requested length"
                                    .to_owned(),
                            ));
                        }
                        let (expected_total, accumulated) = match &mut self.log {
                            Some((total, accumulated)) => (*total, accumulated),
                            None => {
                                if offset != 0 {
                                    return Err(SessionError::Protocol(
                                        "the guest agent's service reply is invalid: the log \
                                         starts past its beginning"
                                            .to_owned(),
                                    ));
                                }
                                self.log = Some((total_len, Vec::new()));
                                let (total, accumulated) =
                                    self.log.as_mut().expect("the log entry was just created");
                                (*total, accumulated)
                            }
                        };
                        if expected_total != total_len
                            || usize::try_from(offset).ok() != Some(accumulated.len())
                        {
                            return Err(SessionError::Protocol(
                                "the guest agent's service reply is invalid: the log chunks are \
                                 not contiguous"
                                    .to_owned(),
                            ));
                        }
                        accumulated.extend_from_slice(&bytes);
                        if accumulated.len() == usize::try_from(total_len).unwrap_or(usize::MAX) {
                            let (_, bytes) = self.log.take().expect("the log entry is present");
                            Ok(Some(Ok(ServiceReply::Log(bytes))))
                        } else {
                            Ok(None)
                        }
                    }
                    _ => Err(SessionError::Protocol(
                        "the guest agent returned an invalid service response".to_owned(),
                    )),
                }
            }
            Frame::Ready { version, .. } => Err(SessionError::Protocol(format!(
                "the guest agent speaks NVXC version {version}, not version {}",
                v2::VERSION
            ))),
            _ => Err(SessionError::Protocol(
                "the guest agent returned an invalid service response".to_owned(),
            )),
        }
    }
}

/// Converts a protocol service entry into the public service state.
fn service_state(entry: protocol::ServiceEntry) -> ServiceState {
    match entry.status {
        protocol::ServiceStatus::Running { pid, .. } => ServiceState {
            name: entry.name,
            running: true,
            pid: Some(pid),
            exit_code: None,
            signal: None,
        },
        protocol::ServiceStatus::Exited { exit_code, signal } => ServiceState {
            name: entry.name,
            running: false,
            pid: None,
            exit_code,
            signal,
        },
    }
}

/// Encodes a public service request into its operation code and payload, with the log bound when
/// the request is a log request.
pub(crate) fn encode_service(
    request: &ServiceRequest,
) -> Result<(u16, Vec<u8>, Option<u32>), ProtocolError> {
    match request {
        ServiceRequest::Start(spec) => Ok((
            protocol::SERVICE_OP_START,
            protocol::encode_service_start(
                &spec.name,
                &spec.command,
                spec.cwd.as_deref(),
                &spec.env,
                spec.shared_namespaces,
            )?,
            None,
        )),
        ServiceRequest::Stop { name, grace } => {
            let grace_ms = u32::try_from(grace.as_millis()).unwrap_or(u32::MAX);
            Ok((
                protocol::SERVICE_OP_STOP,
                protocol::encode_service_stop(name, grace_ms)?,
                None,
            ))
        }
        ServiceRequest::List => Ok((
            protocol::SERVICE_OP_LIST,
            protocol::encode_service_list().to_vec(),
            None,
        )),
        ServiceRequest::Log { name, max_bytes } => Ok((
            protocol::SERVICE_OP_LOG,
            protocol::encode_service_log(name, *max_bytes)?,
            Some(*max_bytes),
        )),
    }
}

impl From<HostConnection> for ControlSession {
    fn from(connection: HostConnection) -> Self {
        Self {
            connection,
            unacknowledged: 0,
            resource_requests: Vec::new(),
            service_requests: Vec::new(),
        }
    }
}

impl ControlSession {
    /// Authenticates with the capability OpenVMM received at launch, and waits until `deadline`
    /// while OpenVMM's broker waits for the guest to acknowledge the session.
    pub(crate) fn attach(
        transport: Box<dyn Transport>,
        capability: &[u8; CAPABILITY_LEN],
        deadline: Instant,
    ) -> Result<Self, SessionError> {
        let connection = HostConnection::attach(transport, capability, deadline)
            .map_err(|error| connection_failure(error, Stage::Attach))?;
        Ok(connection.into())
    }

    /// Waits until the guest agent acknowledges readiness.
    pub(crate) fn ping(&mut self, deadline: Instant) -> Result<(), SessionError> {
        self.acknowledged(Frame::Ping, "readiness", deadline)
            .map(|_| ())
    }

    /// Asks nvx-init to capture the VM, killing its executions first when requested, and returns
    /// the request's ID, which [`capture_report`](Self::capture_report) takes.
    #[cfg(feature = "cli")]
    pub(crate) fn capture(
        &mut self,
        kill_executions: bool,
        deadline: Instant,
    ) -> Result<u64, SessionError> {
        let payload = protocol::encode_capture_payload(kill_executions);
        self.acknowledged(Frame::Capture(&payload), "capture", deadline)
    }

    /// Waits until `deadline` for the guest agent's report that the capture `request_id`, which it
    /// acknowledged, took no snapshot, and fails with that report as a protocol error.
    ///
    /// The guest agent reports on this session when OpenVMM refused or rolled back the capture,
    /// and the guest runs on. A capture that took its snapshot ends the VM, and so the session,
    /// without a report. Returns once `deadline` passes without one.
    #[cfg(feature = "cli")]
    pub(crate) fn capture_report(
        &mut self,
        request_id: u64,
        deadline: Instant,
    ) -> Result<(), SessionError> {
        let report = match self.reply(request_id, Some(deadline)) {
            Err(SessionError::TimedOut) => return Ok(()),
            report => report?,
        };
        Err(SessionError::Protocol(match Frame::decode(&report)?.1 {
            Frame::Error { status, category } => format!(
                "the guest agent captured no snapshot: {} (status {status})",
                error_category(category)
            ),
            _ => "the guest agent returned an invalid capture report".to_owned(),
        }))
    }

    /// Asks a restored clone for its Ready, with a `PING`, and returns the guest restore that the
    /// guest's Ready reports.
    ///
    /// A guest that refuses the request as an unsupported operation takes its guest-restore record
    /// otherwise than from its restore packet, as a guest that awaits an activate request does,
    /// which fails with [`SessionError::IncompatibleGuest`].
    #[cfg(feature = "cli")]
    pub(crate) fn ready(
        &mut self,
        deadline: Instant,
    ) -> Result<crate::guest_restore::GuestRestoreReady, SessionError> {
        let request_id = request_id()?;
        self.send(request_id, Frame::Ping, Some(deadline))?;
        let reply = self.reply(request_id, Some(deadline))?;
        let frame = Frame::decode(&reply)?.1;
        if let Frame::Error { category, .. } = frame
            && category == protocol::UNSUPPORTED_OPERATION
        {
            return Err(SessionError::IncompatibleGuest);
        }
        let ready = ready(frame)?
            .filter(|ready| !ready.is_empty())
            .ok_or_else(|| {
                SessionError::Protocol(
                    "the guest agent did not report a restored clone's Ready".to_owned(),
                )
            })?;
        crate::guest_restore::GuestRestoreReady::decode(ready).map_err(|error| {
            SessionError::Protocol(format!("the guest's Ready is invalid: {error}"))
        })
    }

    /// Hands the guest agent the host mapping table, in as many requests as it takes, and waits
    /// until it has mounted every entry.
    pub(crate) fn map_host_paths(
        &mut self,
        maps: &[HostMap],
        deadline: Instant,
    ) -> Result<(), SessionError> {
        for payload in protocol::encode_maps_payloads(maps, v2::MAX_PAYLOAD)? {
            let request_id = request_id()?;
            self.send(request_id, Frame::Maps(&payload), Some(deadline))?;
            let reply = self.reply(request_id, Some(deadline))?;
            match Frame::decode(&reply)?.1 {
                Frame::Error { status, category }
                    if category == protocol::MAPPING_FAILED.as_bytes() =>
                {
                    return Err(SessionError::Protocol(format!(
                        "the guest agent could not mount a mapped host path (error {status})"
                    )));
                }
                Frame::Error { status, category } => {
                    let category = error_category(category);
                    return Err(SessionError::Protocol(format!(
                        "the guest agent did not mount the host paths: {category} (status \
                         {status})"
                    )));
                }
                frame if ready(frame)?.is_some_and(<[u8]>::is_empty) => {}
                _ => {
                    return Err(SessionError::Protocol(
                        "the guest agent returned an invalid host mapping response".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Starts the workload that the `EXEC` payload `payload` describes as the execution of
    /// `request_id`, which its events repeat, with none of its standard input in the window.
    pub(crate) fn start_exec(
        &mut self,
        request_id: u64,
        payload: &[u8],
        deadline: Instant,
    ) -> Result<(), SessionError> {
        self.unacknowledged = 0;
        self.send(request_id, Frame::Exec(payload), Some(deadline))
    }

    /// Sends the next bytes of `data` that the window takes, at most what one frame holds, as
    /// standard input of the execution of `request_id`, and returns how many it sent: none
    /// while the guest agent has not acknowledged [`STDIN_WINDOW`] bytes.
    pub(crate) fn send_stdin(
        &mut self,
        request_id: u64,
        data: &[u8],
        deadline: Instant,
    ) -> Result<usize, SessionError> {
        let room = (STDIN_WINDOW - self.unacknowledged) as usize;
        let chunk = &data[..data.len().min(room).min(v2::MAX_PAYLOAD)];
        if !chunk.is_empty() {
            self.send(request_id, Frame::Stdin(chunk), Some(deadline))?;
            self.unacknowledged += chunk.len() as u32;
        }
        Ok(chunk.len())
    }

    /// Ends the standard input of the execution of `request_id` after the bytes that it sent.
    pub(crate) fn close_stdin(
        &mut self,
        request_id: u64,
        deadline: Instant,
    ) -> Result<(), SessionError> {
        self.send(request_id, Frame::StdinEnd, Some(deadline))
    }

    /// Reads the next event of the workload started with `request_id`, or the reply of a
    /// resources or service request that [`request_resources`](Self::request_resources) or
    /// [`request_service`](Self::request_service) sent while it runs.
    pub(crate) fn next_exec_event(
        &mut self,
        request_id: u64,
        deadline: Option<Instant>,
    ) -> Result<ExecEvent, SessionError> {
        loop {
            let reply = self.receive(deadline)?;
            let (id, frame) = Frame::decode(&reply)?;
            if id != request_id {
                if self.take_resource_request(id) {
                    return resource_result(frame).map(ExecEvent::Resources);
                }
                if let Some(index) = self
                    .service_requests
                    .iter()
                    .position(|pending| pending.request_id == id)
                {
                    let outcome = self.service_requests[index].collector.frame(frame)?;
                    if let Some(outcome) = outcome {
                        self.service_requests.remove(index);
                        return Ok(ExecEvent::Service(outcome));
                    }
                    continue;
                }
                return Err(SessionError::Protocol(
                    "the guest agent returned a mismatched request ID".to_owned(),
                ));
            }
            return Ok(match frame {
                Frame::Stdout(data) => ExecEvent::Stdout(data.to_vec()),
                Frame::Stderr(data) => ExecEvent::Stderr(data.to_vec()),
                Frame::StdinAck(count) => {
                    self.unacknowledged =
                        self.unacknowledged.checked_sub(count).ok_or_else(|| {
                            SessionError::Protocol(
                                "the guest agent acknowledged standard input that it did not \
                                 receive"
                                    .to_owned(),
                            )
                        })?;
                    ExecEvent::Acknowledged(count)
                }
                Frame::Exit { status, outcome } => ExecEvent::Exit {
                    category: outcome,
                    status,
                },
                Frame::Error { status, category } => ExecEvent::Rejected {
                    status,
                    category: error_category(category),
                },
                _ => {
                    return Err(SessionError::Protocol(
                        "the guest agent returned an invalid exec response".to_owned(),
                    ));
                }
            });
        }
    }

    /// Sends a service request with a fresh request ID and waits until `deadline` for the guest
    /// agent's complete reply, applying it while no execution runs.
    pub(crate) fn service(
        &mut self,
        op: u16,
        payload: &[u8],
        max_bytes: Option<u32>,
        deadline: Instant,
    ) -> Result<ServiceReply, SessionError> {
        let request_id = request_id()?;
        self.send(request_id, Frame::Service(payload), Some(deadline))?;
        let mut collector = ServiceCollector::new(op, max_bytes);
        loop {
            let record = self.reply(request_id, Some(deadline))?;
            let frame = Frame::decode(&record)?.1;
            match collector.frame(frame)? {
                Some(Ok(reply)) => return Ok(reply),
                Some(Err(rejected)) => {
                    return Err(SessionError::Protocol(format!(
                        "the guest agent did not apply the service request: {} (status {})",
                        rejected.category, rejected.status
                    )));
                }
                None => {}
            }
        }
    }

    /// Sends a service request with a fresh request ID without waiting for its reply, which
    /// [`next_exec_event`](Self::next_exec_event) reports while an execution runs.
    pub(crate) fn request_service(
        &mut self,
        op: u16,
        payload: &[u8],
        max_bytes: Option<u32>,
        deadline: Instant,
    ) -> Result<(), SessionError> {
        let request_id = request_id()?;
        self.send(request_id, Frame::Service(payload), Some(deadline))?;
        self.service_requests.push(PendingService {
            request_id,
            collector: ServiceCollector::new(op, max_bytes),
        });
        Ok(())
    }

    /// Returns whether a service request awaits a reply.
    pub(crate) fn has_pending_services(&self) -> bool {
        !self.service_requests.is_empty()
    }

    /// Sends a resources request with a fresh request ID and waits until `deadline` for the
    /// guest agent's reply, which it applies while no execution runs.
    pub(crate) fn set_resources(
        &mut self,
        request: &ResourceRequest,
        deadline: Instant,
    ) -> Result<ResourceState, SessionError> {
        let request_id = request_id()?;
        let payload = resources_payload(request);
        self.send(request_id, Frame::Resources(&payload), Some(deadline))?;
        let reply = self.reply(request_id, Some(deadline))?;
        match resource_result(Frame::decode(&reply)?.1)? {
            Ok(state) => Ok(state),
            Err(rejected) => Err(SessionError::Protocol(format!(
                "the guest agent did not apply the resources request: {} (status {})",
                rejected.category, rejected.status
            ))),
        }
    }

    /// Sends a resources request with a fresh request ID without waiting for its reply, which
    /// [`next_exec_event`](Self::next_exec_event) reports while an execution runs.
    pub(crate) fn request_resources(
        &mut self,
        request: &ResourceRequest,
        deadline: Instant,
    ) -> Result<(), SessionError> {
        let request_id = request_id()?;
        let payload = resources_payload(request);
        self.send(request_id, Frame::Resources(&payload), Some(deadline))?;
        self.resource_requests.push(request_id);
        Ok(())
    }

    /// Returns whether a resources request awaits a reply.
    pub(crate) fn has_pending_resources(&self) -> bool {
        !self.resource_requests.is_empty()
    }

    /// Discards the replies of the resources and service requests that have not arrived yet,
    /// whose execution ended first, so that they do not answer the next request.
    pub(crate) fn discard_pending(&mut self, deadline: Instant) -> Result<(), SessionError> {
        while !self.resource_requests.is_empty() || !self.service_requests.is_empty() {
            let record = self.receive(Some(deadline))?;
            let (id, frame) = Frame::decode(&record)?;
            if self.take_resource_request(id) {
                let _ = resource_result(frame)?;
                continue;
            }
            if let Some(index) = self
                .service_requests
                .iter()
                .position(|pending| pending.request_id == id)
            {
                let outcome = self.service_requests[index].collector.frame(frame)?;
                if outcome.is_some() {
                    self.service_requests.remove(index);
                }
                continue;
            }
            return Err(SessionError::Protocol(
                "the guest agent returned a mismatched request ID".to_owned(),
            ));
        }
        Ok(())
    }

    /// Removes and returns whether `id` names a resources request that awaits a reply.
    fn take_resource_request(&mut self, id: u64) -> bool {
        let Some(index) = self
            .resource_requests
            .iter()
            .position(|&pending| pending == id)
        else {
            return false;
        };
        self.resource_requests.remove(index);
        true
    }

    /// Asks the guest agent to terminate the workload started with `request_id`.
    ///
    /// The guest reports the workload's outcome as a regular exec event, with the cancelled
    /// category if the request arrived before the workload exited. A request for a workload that
    /// already finished is ignored.
    pub(crate) fn cancel_exec(
        &mut self,
        request_id: u64,
        deadline: Instant,
    ) -> Result<(), SessionError> {
        self.send(request_id, Frame::Cancel, Some(deadline))
    }

    /// Asks the guest agent to shut the VM down, which first ends an execution that runs: the
    /// frames of that execution, and the replies of resources and service requests it sent,
    /// which come before the acknowledgement, are skipped.
    pub(crate) fn stop(&mut self, deadline: Instant) -> Result<(), SessionError> {
        let request_id = request_id()?;
        self.send(request_id, Frame::Stop, Some(deadline))?;
        loop {
            let record = self.receive(Some(deadline))?;
            let (id, frame) = Frame::decode(&record)?;
            if id == request_id && frame == Frame::Stopped {
                return Ok(());
            }
            if id != request_id && self.take_resource_request(id) {
                let _ = resource_result(frame)?;
                continue;
            }
            if id != request_id
                && let Some(index) = self
                    .service_requests
                    .iter()
                    .position(|pending| pending.request_id == id)
            {
                let outcome = self.service_requests[index].collector.frame(frame)?;
                if outcome.is_some() {
                    self.service_requests.remove(index);
                }
                continue;
            }
            match frame {
                Frame::Stdout(_)
                | Frame::Stderr(_)
                | Frame::StdinAck(_)
                | Frame::Exit { .. }
                | Frame::Error { .. }
                    if id != request_id => {}
                _ => {
                    return Err(SessionError::Protocol(
                        "the guest agent did not acknowledge stop".to_owned(),
                    ));
                }
            }
        }
    }

    /// Encodes `frame` with `request_id`, and sends it in the next DATA record, which the guest
    /// agent takes as one frame.
    fn send(
        &mut self,
        request_id: u64,
        frame: Frame<'_>,
        deadline: Option<Instant>,
    ) -> Result<(), SessionError> {
        let frame = frame.encode(request_id)?;
        self.connection
            .send(&frame, deadline)
            .map_err(|error| connection_failure(error, Stage::Data))
    }

    /// Returns the payload of the next DATA record: the bytes of the guest agent's next frame.
    ///
    /// Once `deadline` has passed, it times out without reading. The connection would still
    /// return what arrived, so a guest that keeps sending would otherwise hold a caller that
    /// receives until it times out past the deadline that bounds its operation.
    fn receive(&mut self, deadline: Option<Instant>) -> Result<Vec<u8>, SessionError> {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(SessionError::TimedOut);
        }
        self.connection
            .receive(deadline)
            .map_err(|error| connection_failure(error, Stage::Data))
    }

    /// Returns the bytes of the next frame, which must answer `request_id`.
    fn reply(
        &mut self,
        request_id: u64,
        deadline: Option<Instant>,
    ) -> Result<Vec<u8>, SessionError> {
        let record = self.receive(deadline)?;
        if Frame::decode(&record)?.0 != request_id {
            return Err(SessionError::Protocol(
                "the guest agent returned a mismatched request ID".to_owned(),
            ));
        }
        Ok(record)
    }

    /// Sends `request` and waits until the guest agent acknowledges `what` with a `READY` of its
    /// request ID that carries nothing but the protocol version, and returns that request ID.
    fn acknowledged(
        &mut self,
        request: Frame<'_>,
        what: &str,
        deadline: Instant,
    ) -> Result<u64, SessionError> {
        let request_id = request_id()?;
        self.send(request_id, request, Some(deadline))?;
        let reply = self.receive(Some(deadline))?;
        match Frame::decode(&reply)? {
            (id, frame) if id == request_id && ready(frame)?.is_some_and(<[u8]>::is_empty) => {
                Ok(request_id)
            }
            _ => Err(SessionError::Protocol(format!(
                "the guest agent did not acknowledge {what}"
            ))),
        }
    }
}

/// Returns what a `READY` reports about a guest restore, once it checked that the `READY` carries
/// the protocol version, or `None` for another frame.
fn ready(frame: Frame<'_>) -> Result<Option<&[u8]>, SessionError> {
    match frame {
        Frame::Ready {
            version: v2::VERSION,
            activation,
        } => Ok(Some(activation)),
        Frame::Ready { version, .. } => Err(SessionError::Protocol(format!(
            "the guest agent speaks NVXC version {version}, not version {}",
            v2::VERSION
        ))),
        _ => Ok(None),
    }
}

/// Stage of a control session at which a failure arrived, which names a protocol violation.
#[derive(Clone, Copy)]
enum Stage {
    /// The host attaches.
    Attach,
    /// Application frames flow.
    Data,
}

/// Converts a failure of the host's NVXS connection at `stage` into the session's failure.
///
/// A violation keeps the message of the check that it fails: a malformed or oversized header, a
/// payload in WAIT or READY, an empty DATA record, which carries no frame, and otherwise an
/// invalid attach response or data record. A stream that ends inside a record has closed.
fn connection_failure(error: HostConnectionError, stage: Stage) -> SessionError {
    let violation = match error {
        HostConnectionError::TimedOut => return SessionError::TimedOut,
        HostConnectionError::Closed => return SessionError::Closed,
        HostConnectionError::Rejected(_) => return SessionError::AuthenticationFailed,
        HostConnectionError::Reset(_) => return SessionError::Reset,
        HostConnectionError::Io(error) => return error.into(),
        HostConnectionError::Ended => {
            return SessionError::Protocol(
                "the control session ended after an earlier failure".to_owned(),
            );
        }
        HostConnectionError::Protocol(violation) => violation,
    };
    let message = match (violation, stage) {
        (nvxs::SessionError::Truncated { .. }, _) => return SessionError::Closed,
        (
            nvxs::SessionError::Record(
                RecordError::Magic(_) | RecordError::Version(_) | RecordError::Flags(_),
            ),
            _,
        ) => "control endpoint returned an invalid outer record",
        (nvxs::SessionError::Record(RecordError::Length { length, .. }), _)
            if length > OUTER_MAX_PAYLOAD =>
        {
            "control endpoint returned an oversized outer record"
        }
        (
            nvxs::SessionError::Record(RecordError::Length {
                record_type: RecordType::Wait | RecordType::Ready,
                ..
            }),
            Stage::Attach,
        ) => "control attach response carried a payload",
        (
            nvxs::SessionError::Record(RecordError::Length {
                record_type: RecordType::Data,
                length: 0,
            }),
            Stage::Data,
        ) => "control endpoint returned a truncated application frame",
        (_, Stage::Attach) => "control endpoint returned an invalid attach response",
        (_, Stage::Data) => "control endpoint returned an invalid data record",
    };
    SessionError::Protocol(message.to_owned())
}

/// Returns the result that a resources reply frame carries: the guest's state, or its refusal.
fn resource_result(
    frame: Frame<'_>,
) -> Result<Result<ResourceState, ResourceRejected>, SessionError> {
    match frame {
        Frame::Ready {
            version: v2::VERSION,
            activation,
        } => {
            let reply = protocol::decode_resources_reply(activation).map_err(|error| {
                SessionError::Protocol(format!(
                    "the guest agent's resources reply is invalid: {error}"
                ))
            })?;
            Ok(Ok(ResourceState {
                online_cpus: reply.online_cpus,
                possible_cpus: reply.possible_cpus,
                mem_total_kib: reply.mem_total_kib,
                mem_available_kib: reply.mem_available_kib,
                memory_block_size: reply.memory_block_size,
                hotplugged_blocks_online: reply.hotplugged_blocks_online,
            }))
        }
        Frame::Ready { version, .. } => Err(SessionError::Protocol(format!(
            "the guest agent speaks NVXC version {version}, not version {}",
            v2::VERSION
        ))),
        Frame::Error { status, category } => Ok(Err(ResourceRejected {
            status,
            category: error_category(category),
        })),
        // A guest agent that predates resources requests refuses one that arrives while an
        // execution runs as it refuses any other request then.
        Frame::Busy => Ok(Err(ResourceRejected {
            status: 16, // EBUSY
            category: "busy".to_owned(),
        })),
        _ => Err(SessionError::Protocol(
            "the guest agent returned an invalid resources response".to_owned(),
        )),
    }
}

/// Returns the `APP_RESOURCES` request payload for `request`: version 1 when it changes no memory,
/// and version 2 with its memory range and action otherwise.
fn resources_payload(request: &ResourceRequest) -> Vec<u8> {
    let online_cpus = request.online_cpus.unwrap_or(0);
    match request.memory {
        None => protocol::encode_resources_request(online_cpus).to_vec(),
        Some(memory) => {
            let action = match memory.action {
                MemoryAction::Add => protocol::ResourcesMemoryAction::Add,
                MemoryAction::Remove => protocol::ResourcesMemoryAction::Remove,
            };
            protocol::encode_resources_request_v2(online_cpus, memory.base, memory.size, action)
                .to_vec()
        }
    }
}

/// Returns the error category that the payload of an `APP_ERROR` response names, truncated to 64
/// characters.
fn error_category(payload: &[u8]) -> String {
    /// Bounds guest-supplied category text in rejection events and diagnostics, not wire bytes.
    const MAX_ERROR_CATEGORY_CHARS: usize = 64;
    String::from_utf8_lossy(payload)
        .chars()
        .take(MAX_ERROR_CATEGORY_CHARS)
        .collect()
}

/// Generates a random nonzero request identifier.
pub(crate) fn request_id() -> Result<u64, SessionError> {
    loop {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).map_err(|error| SessionError::Io(io::Error::other(error)))?;
        let value = u64::from_le_bytes(bytes);
        if value != 0 {
            return Ok(value);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
