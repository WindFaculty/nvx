//! Background services that the guest agent launches through the workload path, outside the
//! single execution slot.
//!
//! Each service runs `/bin/sh -c COMMAND` with the workload's credentials, environment, root and,
//! unless it shares the guest's namespaces, private PID, UTS and mount namespaces, in its own
//! `service-<name>-<generation>` cgroup. Because an isolated leader is PID 1 of a private PID
//! namespace and the kernel ignores an unhandled `SIGTERM` for PID 1, a small wrapper shell
//! carries the command and forwards termination signals to its process group, exiting with 143.
//! The plain-process core makes the leader a process group leader in both modes, so the wrapper's
//! `kill -TERM 0` reaches only the service's process group, never an execution or the agent; a
//! descendant that leaves the group remains in the service's cgroup. A shared service runs in the
//! guest's own namespaces, so its processes see the guest's `/proc` and mount tree. The wrapper has
//! no standard input, and its standard output and error append to a 1 MiB ring log. The agent
//! manages at most eight services, reaps their leaders without restarting them, and stops one with
//! `SIGTERM` to its cgroup and process group, then `SIGKILL` after a grace of 5 seconds by default;
//! retiring its cgroup kills any remaining descendant.
//!
//! `APP_SERVICE` requests are served while the agent is idle and while an execution runs. A
//! capture request is refused with `service-running` while any service runs, and the agent kills
//! every service when it shuts down.

use std::collections::VecDeque;
use std::os::fd::BorrowedFd;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::time::{Duration, Instant};

use crate::guest::init::{Event as ExecEvent, Exec, StartFailure};
use crate::guest::sys::{self, Errno};
use crate::protocol::{
    APP_READY, GuestExecPayload, INVALID_REQUEST, SERVICE_DEFAULT_GRACE_MS, SERVICE_EXISTS,
    SERVICE_FAILED, SERVICE_LIMIT, SERVICE_MAX_COMMAND_BYTES, SERVICE_MAX_CWD_BYTES,
    SERVICE_MAX_ENV, SERVICE_MAX_ENV_KEY_BYTES, SERVICE_MAX_ENV_VALUE_BYTES, SERVICE_MAX_LOG_BYTES,
    SERVICE_MAX_LOG_CHUNK, SERVICE_MAX_SERVICES, SERVICE_NOT_FOUND, SERVICE_OP_LIST,
    SERVICE_OP_LOG, SERVICE_OP_START, SERVICE_OP_STOP, ServiceEntry, ServiceReplyPayload,
    ServiceRequestPayload, ServiceStatus, decode_service_request, encode_service_reply,
    valid_service_name,
};

use super::AgentConfig;
use super::cgroup::ExecutionCgroup;
use super::exec::{self, EnvironmentFailure, POLL_INTERVAL_MS};
use super::launch;
use super::seam::System;
use super::session::Session;

/// Bytes read from a service output descriptor in one step.
const OUTPUT_CHUNK_BYTES: usize = 32 * 1024;
/// Most output chunks drained from one service in one turn.
const MAX_OUTPUT_CHUNKS: usize = 16;
/// Time that shutdown waits for killed services to be collected.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(5);
/// Time that a failed start waits for its killed child to be collected before returning.
const FAILED_START_WAIT: Duration = Duration::from_secs(1);
/// Errors other than busy that retiring a leaf tolerates before dropping it.
const MAX_RETIRE_FAILURES: u32 = 3;
/// The `/bin/sh -c` script that makes a service forward termination signals.
///
/// PID 1 of a private PID namespace ignores an unhandled `SIGTERM`, so the wrapper traps
/// termination signals, signals its process group and exits with 143. The command reaches the
/// inner shell as `$1`, so it needs no quoting, and `wait` returns the command's own exit status
/// for a normal exit. The trap first ignores the signals it forwards: `kill -TERM 0` also reaches
/// the wrapper, and dash would otherwise run the trap again inside itself until its stack
/// overflows (the service then ends with `SIGSEGV`). The leader always leads its own process
/// group, even in a shared-namespace service, so `0` names only the service's group: an
/// execution, the agent and other services are never signalled, and descendants that leave the
/// group are ended through the service's cgroup.
const SERVICE_WRAPPER: &str = "trap 'trap \"\" TERM INT HUP; kill -TERM 0 2>/dev/null; exit 143' TERM INT HUP; /bin/sh -c \"$1\" & wait $!";

/// The ring log of one service's standard output and error, capped at 1 MiB.
#[derive(Debug, Default)]
struct RingLog {
    /// The retained bytes, oldest first.
    bytes: VecDeque<u8>,
}

impl RingLog {
    /// Appends `data`, discarding the oldest bytes beyond the 1 MiB limit.
    fn append(&mut self, data: &[u8]) {
        let limit = SERVICE_MAX_LOG_BYTES as usize;
        if data.len() >= limit {
            self.bytes.clear();
            self.bytes
                .extend(data[data.len() - limit..].iter().copied());
            return;
        }
        let overflow = (self.bytes.len() + data.len()).saturating_sub(limit);
        for _ in 0..overflow.min(self.bytes.len()) {
            self.bytes.pop_front();
        }
        self.bytes.extend(data.iter().copied());
    }

    /// Returns at most the newest `max_bytes` bytes.
    fn tail(&self, max_bytes: usize) -> Vec<u8> {
        let take = max_bytes.min(self.bytes.len());
        self.bytes
            .iter()
            .skip(self.bytes.len() - take)
            .copied()
            .collect()
    }
}

/// Why a service operation did not produce its reply.
#[derive(Debug)]
enum ServiceError {
    /// The request asked for something invalid, such as a bad name.
    Invalid,
    /// A running service already has the requested name.
    Exists,
    /// The agent already manages its limit of services.
    Limit,
    /// No service has the requested name.
    NotFound,
    /// Starting or supervising the service failed with this error number.
    Failed(Errno),
    /// Starting the service failed with this error number, and may still own a child whose status
    /// the caller must settle.
    FailedStart {
        /// The error number of the failed start.
        error: Errno,
        /// The failed start, which may still own a child.
        failure: StartFailure,
    },
}

/// One background service tracked by the agent.
struct Service {
    /// The service's name.
    name: String,
    /// Its running or exited state.
    status: ServiceStatus,
    /// Its process while it runs or its pipes still drain.
    exec: Option<Exec>,
    /// Its dedicated cgroup until that cgroup is retired.
    cgroup: Option<Box<dyn ExecutionCgroup>>,
    /// The ring log of its output.
    log: RingLog,
    /// When a pending stop must escalate to `SIGKILL`.
    stop_deadline: Option<Instant>,
    /// Stop request IDs whose replies wait for the service to exit.
    pending_stops: Vec<u64>,
}

impl Service {
    /// Returns whether the service's leader is still running.
    fn is_running(&self) -> bool {
        matches!(self.status, ServiceStatus::Running { .. })
    }

    /// Returns the protocol entry that reports this service's state.
    fn entry(&self) -> ServiceEntry {
        ServiceEntry {
            name: self.name.clone(),
            status: self.status,
        }
    }
}

/// A killed cgroup that the kernel still reported busy when retirement attempted removal.
struct RetiringCgroup {
    /// The cgroup whose leaf still exists.
    cgroup: Box<dyn ExecutionCgroup>,
    /// Errors other than busy seen while removing the leaf, bounding permanent failures.
    failures: u32,
}

/// The guest agent's background services.
pub(crate) struct Services {
    /// Managed services, in insertion order.
    entries: Vec<Service>,
    /// Killed cgroups that the kernel still reported busy when retirement attempted removal.
    retiring: Vec<RetiringCgroup>,
    /// Stop replies of entries removed while their stops still waited, in order.
    detached_stops: Vec<(u64, ServiceEntry)>,
    /// Generation of the next service leaf, keeping leaves of replaced services distinct.
    next_generation: u64,
}

impl Services {
    /// Creates an empty service manager.
    pub(crate) fn new() -> Self {
        Self {
            entries: Vec::new(),
            retiring: Vec::new(),
            detached_stops: Vec::new(),
            next_generation: 0,
        }
    }

    /// Returns whether any service is running or stopping.
    pub(crate) fn has_running(&self) -> bool {
        self.entries.iter().any(Service::is_running)
    }

    /// Returns whether any service, output pipe, pending stop reply, or retiring cgroup still
    /// needs the agent's attention.
    pub(crate) fn has_active(&self) -> bool {
        self.has_running()
            || !self.retiring.is_empty()
            || !self.detached_stops.is_empty()
            || self.entries.iter().any(|service| {
                service.exec.is_some()
                    || service.cgroup.is_some()
                    || !service.pending_stops.is_empty()
            })
    }

    /// Returns the output descriptors of the running services that the agent polls.
    pub(crate) fn descriptors(&self) -> Vec<BorrowedFd<'_>> {
        self.entries
            .iter()
            .filter_map(|service| service.exec.as_ref())
            .flat_map(|exec| exec.descriptors().map(|(_, fd)| fd))
            .collect()
    }

    /// Routes a child status collected by the agent's sole collector to its service.
    pub(crate) fn observe(&mut self, id: u32, status: ExitStatus) {
        let Some(service) = self
            .entries
            .iter_mut()
            .find(|service| service.exec.as_ref().is_some_and(|exec| exec.id() == id))
        else {
            return;
        };
        let matched = service
            .exec
            .as_mut()
            .is_some_and(|exec| exec.observe(id, status));
        if matched && service.is_running() {
            service.status = ServiceStatus::Exited {
                exit_code: status.code(),
                signal: status.signal(),
            };
            service.stop_deadline = None;
        }
    }

    /// Starts a service from the decoded request fields.
    #[allow(clippy::too_many_arguments)]
    fn start(
        &mut self,
        system: &mut impl System,
        config: &AgentConfig,
        name: &str,
        command: &str,
        cwd: Option<&str>,
        env: &[(String, String)],
        shared_namespaces: bool,
    ) -> Result<ServiceEntry, ServiceError> {
        self.validate_start(name, command, cwd, env)?;
        if let Some(index) = self.entries.iter().position(|service| service.name == name) {
            if self.entries[index].is_running() {
                return Err(ServiceError::Exists);
            }
            let old = self.entries.remove(index);
            self.retire_entry(old);
        }
        if self.entries.len() >= SERVICE_MAX_SERVICES {
            let Some(index) = self
                .entries
                .iter()
                .position(|service| !service.is_running())
            else {
                return Err(ServiceError::Limit);
            };
            let old = self.entries.remove(index);
            self.retire_entry(old);
        }

        let entries: Vec<Vec<u8>> = env
            .iter()
            .map(|(key, value)| format!("{key}={value}").into_bytes())
            .collect();
        let execution = GuestExecPayload {
            timeout_ms: 0,
            argv: vec![
                b"/bin/sh".to_vec(),
                b"-c".to_vec(),
                SERVICE_WRAPPER.as_bytes().to_vec(),
                b"nvx-service".to_vec(),
                command.as_bytes().to_vec(),
            ],
            cwd: cwd.map(|cwd| cwd.as_bytes().to_vec()),
            environment: (!entries.is_empty()).then_some(entries),
            inherit_default_env: true,
            isolate: !shared_namespaces,
            limits: Default::default(),
        };
        if let Err(failure) = exec::validate_launch_environment(system, config, &execution) {
            let error = match failure {
                EnvironmentFailure::Child(error, _) | EnvironmentFailure::Launch(error) => error,
            };
            super::diagnostics::error(system, "service-launch", error as i32);
            return Err(ServiceError::Failed(error));
        }
        self.next_generation = self.next_generation.wrapping_add(1);
        let leaf = format!("{name}-{}", self.next_generation);
        let cgroup = match system.prepare_service_cgroup(&leaf) {
            Ok(cgroup) => cgroup,
            Err(error) => {
                super::diagnostics::error(system, "service-cgroup", error as i32);
                return Err(ServiceError::Failed(error));
            }
        };
        let mut request = match launch::direct_request(config, &execution) {
            Ok(request) => request,
            Err(error) => {
                super::diagnostics::error(system, "service-launch", error as i32);
                self.retire_cgroup(cgroup);
                return Err(ServiceError::Failed(error));
            }
        };
        let directory = match cgroup.directory() {
            Ok(directory) => directory,
            Err(error) => {
                super::diagnostics::error(system, "service-cgroup", error as i32);
                self.retire_cgroup(cgroup);
                return Err(ServiceError::Failed(error));
            }
        };
        request.input = false;
        request.isolate = !shared_namespaces;
        request.cgroup = Some(directory);
        let exec = match system.start_direct(request) {
            Ok(exec) => exec,
            Err(failure) => {
                let error = sys::errno_of(&failure.error);
                super::diagnostics::error(system, "service-launch", error as i32);
                if let Some(cleanup) = failure.cleanup {
                    super::diagnostics::error(system, "service-kill", cleanup as i32);
                }
                if let Some(process) = failure.process {
                    let _ = sys::kill_process(process);
                }
                self.retire_cgroup(cgroup);
                return Err(ServiceError::FailedStart { error, failure });
            }
        };
        let started_at_ms = sys::monotonic_ms().unwrap_or(0);
        let status = ServiceStatus::Running {
            pid: exec.id(),
            started_at_ms,
        };
        let entry = ServiceEntry {
            name: name.to_owned(),
            status,
        };
        self.entries.push(Service {
            name: name.to_owned(),
            status,
            exec: Some(exec),
            cgroup: Some(cgroup),
            log: RingLog::default(),
            stop_deadline: None,
            pending_stops: Vec::new(),
        });
        Ok(entry)
    }

    /// Checks the fields of a start request before any system operation.
    fn validate_start(
        &self,
        name: &str,
        command: &str,
        cwd: Option<&str>,
        env: &[(String, String)],
    ) -> Result<(), ServiceError> {
        if !valid_service_name(name.as_bytes()) {
            return Err(ServiceError::Invalid);
        }
        if command.is_empty() || command.len() > SERVICE_MAX_COMMAND_BYTES || command.contains('\0')
        {
            return Err(ServiceError::Invalid);
        }
        if let Some(cwd) = cwd
            && (!cwd.starts_with('/') || cwd.len() > SERVICE_MAX_CWD_BYTES || cwd.contains('\0'))
        {
            return Err(ServiceError::Invalid);
        }
        if env.len() > SERVICE_MAX_ENV {
            return Err(ServiceError::Invalid);
        }
        let mut names = std::collections::BTreeSet::new();
        for (key, value) in env {
            if key.is_empty()
                || key.contains('=')
                || key.len() > SERVICE_MAX_ENV_KEY_BYTES
                || key.contains('\0')
                || value.len() > SERVICE_MAX_ENV_VALUE_BYTES
                || value.contains('\0')
                || !names.insert(key.as_str())
            {
                return Err(ServiceError::Invalid);
            }
        }
        Ok(())
    }

    /// Stops the named service: sends `SIGTERM` to its cgroup and process group, schedules
    /// `SIGKILL` after `grace_ms`, and returns the immediate reply for an already exited service
    /// or `None` when the reply waits for the process to exit.
    fn stop(
        &mut self,
        name: &str,
        grace_ms: u32,
        request_id: u64,
        now: Instant,
    ) -> Result<Option<ServiceEntry>, ServiceError> {
        if !valid_service_name(name.as_bytes()) {
            return Err(ServiceError::Invalid);
        }
        let grace = if grace_ms == 0 {
            SERVICE_DEFAULT_GRACE_MS
        } else {
            grace_ms
        };
        let deadline = now
            .checked_add(Duration::from_millis(u64::from(grace)))
            .unwrap_or(now);
        let Some(service) = self.entries.iter_mut().find(|service| service.name == name) else {
            return Err(ServiceError::NotFound);
        };
        if !service.is_running() {
            return Ok(Some(service.entry()));
        }
        if service.stop_deadline.is_none() {
            if let Some(exec) = &service.exec {
                let _ = exec.signal_group(sys::Signal::SIGTERM as i32);
            }
            if let Some(cgroup) = &service.cgroup {
                let _ = cgroup.signal(sys::Signal::SIGTERM as i32);
            }
        }
        service.stop_deadline = Some(
            service
                .stop_deadline
                .map_or(deadline, |current| current.min(deadline)),
        );
        service.pending_stops.push(request_id);
        Ok(None)
    }

    /// Returns the state of every managed service.
    fn list(&self) -> Vec<ServiceEntry> {
        self.entries.iter().map(Service::entry).collect()
    }

    /// Returns at most `max_bytes` of the newest log bytes of the named service.
    fn log(&self, name: &str, max_bytes: u32) -> Result<Vec<u8>, ServiceError> {
        if !valid_service_name(name.as_bytes()) {
            return Err(ServiceError::Invalid);
        }
        let Some(service) = self.entries.iter().find(|service| service.name == name) else {
            return Err(ServiceError::NotFound);
        };
        Ok(service.log.tail(max_bytes as usize))
    }

    /// Drains output from running services and records their ended state.
    fn pump(&mut self, system: &mut impl System) {
        for service in &mut self.entries {
            let Some(mut exec) = service.exec.take() else {
                continue;
            };
            let mut buffer = [0u8; OUTPUT_CHUNK_BYTES];
            let mut finished = false;
            for _ in 0..MAX_OUTPUT_CHUNKS {
                match exec.next_event(&mut buffer) {
                    Ok(Some(ExecEvent::Output(_, bytes))) => service.log.append(bytes),
                    Ok(Some(ExecEvent::Launch(report))) => {
                        if let Ok(Some(failure)) = report {
                            super::diagnostics::error(system, "service-launch", failure.error);
                        }
                    }
                    Ok(Some(ExecEvent::Ended(status))) => {
                        if service.is_running() {
                            service.status = ServiceStatus::Exited {
                                exit_code: status.code(),
                                signal: status.signal(),
                            };
                        }
                        finished = true;
                        break;
                    }
                    Ok(Some(ExecEvent::KillFailed(_, error))) => {
                        super::diagnostics::error(
                            system,
                            "service-kill",
                            sys::errno_of(&error) as i32,
                        );
                    }
                    Ok(Some(ExecEvent::Closed | ExecEvent::ReadFailed)) => {}
                    Ok(None) => break,
                    Err(error) => {
                        super::diagnostics::error(
                            system,
                            "service-wait",
                            sys::errno_of(&error) as i32,
                        );
                        if service.is_running() {
                            service.status = ServiceStatus::Exited {
                                exit_code: None,
                                signal: None,
                            };
                        }
                        finished = true;
                        break;
                    }
                }
            }
            if !finished {
                service.exec = Some(exec);
            }
        }
    }

    /// Escalates every stop whose grace expired to `SIGKILL`.
    fn expire_stops(&mut self, now: Instant) {
        for service in &mut self.entries {
            if service
                .stop_deadline
                .is_some_and(|deadline| now >= deadline)
                && service.is_running()
            {
                if let Some(exec) = &mut service.exec {
                    exec.end();
                }
                if let Some(cgroup) = &service.cgroup {
                    let _ = cgroup.kill();
                }
                service.stop_deadline = None;
            }
        }
    }

    /// Removes the cgroups of services that ended and released their processes, retrying busy
    /// leaves.
    fn retire_service_cgroups(&mut self) {
        let mut finished = Vec::new();
        for service in &mut self.entries {
            if !service.is_running()
                && service.exec.is_none()
                && let Some(cgroup) = service.cgroup.take()
            {
                finished.push(cgroup);
            }
        }
        for cgroup in finished {
            self.retire_cgroup(cgroup);
        }
    }

    /// Attempts to remove `cgroup`, killing it first if needed, and retains it for a later retry
    /// if it is still busy.
    fn retire_cgroup(&mut self, mut cgroup: Box<dyn ExecutionCgroup>) {
        match cgroup.remove_if_empty() {
            Ok(true) | Err(Errno::ENOENT) => return,
            _ => {}
        }
        let _ = cgroup.kill();
        match cgroup.remove_if_empty() {
            Ok(true) | Err(Errno::ENOENT) => return,
            _ => {}
        }
        self.retiring.push(RetiringCgroup {
            cgroup,
            failures: 0,
        });
    }

    /// Retries removal of cgroups left busy by an earlier turn.
    fn retire_retiring(&mut self) {
        let mut index = 0;
        while index < self.retiring.len() {
            let entry = &mut self.retiring[index];
            let removed = match entry.cgroup.remove_if_empty() {
                Ok(true) | Err(Errno::ENOENT) => true,
                Ok(false) => {
                    let _ = entry.cgroup.kill();
                    match entry.cgroup.remove_if_empty() {
                        Ok(true) | Err(Errno::ENOENT) => true,
                        Ok(false) => false,
                        Err(_) => {
                            entry.failures = entry.failures.saturating_add(1);
                            entry.failures >= MAX_RETIRE_FAILURES
                        }
                    }
                }
                Err(_) => {
                    entry.failures = entry.failures.saturating_add(1);
                    entry.failures >= MAX_RETIRE_FAILURES
                }
            };
            if removed {
                self.retiring.remove(index);
            } else {
                index += 1;
            }
        }
    }

    /// Detaches the cgroup of a replaced or evicted service and keeps any stop replies it still
    /// owes with its final state.
    fn retire_entry(&mut self, mut service: Service) {
        if !service.pending_stops.is_empty() {
            let entry = service.entry();
            for request_id in service.pending_stops.drain(..) {
                self.detached_stops.push((request_id, entry.clone()));
            }
        }
        if let Some(cgroup) = service.cgroup.take() {
            self.retire_cgroup(cgroup);
        }
    }

    /// Collects a failed service start's child without blocking indefinitely, polling the session's
    /// collector as the execution's failed-start settlement does.
    fn settle_failed_start(
        &mut self,
        system: &mut impl System,
        session: &Session,
        failure: &StartFailure,
    ) -> Result<(), Errno> {
        let Some(process) = failure.process else {
            return Ok(());
        };
        if session.retiring() {
            return Ok(());
        }
        let watched = process.raw().unsigned_abs();
        let deadline = Instant::now() + FAILED_START_WAIT;
        loop {
            let mut settled = false;
            session.collect(|id, status| {
                if id == watched {
                    settled |= status.code().is_some() || status.signal().is_some();
                } else {
                    self.observe(id, status);
                }
            })?;
            if settled {
                break;
            }
            if !failure.is_pending()? {
                super::diagnostics::error(system, "service-wait", Errno::ECHILD as i32);
                break;
            }
            if Instant::now() >= deadline {
                super::diagnostics::error(system, "service-wait", Errno::ETIMEDOUT as i32);
                break;
            }
            match sys::readable_or_hung_up(&[], POLL_INTERVAL_MS) {
                Ok(_) | Err(Errno::EINTR) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Takes every deferred stop reply whose service has exited and released its cgroup.
    fn take_stop_replies(&mut self) -> Vec<(u64, ServiceEntry)> {
        let mut replies = std::mem::take(&mut self.detached_stops);
        for service in &mut self.entries {
            if !service.is_running()
                && service.exec.is_none()
                && service.cgroup.is_none()
                && !service.pending_stops.is_empty()
            {
                let entry = service.entry();
                for request_id in service.pending_stops.drain(..) {
                    replies.push((request_id, entry.clone()));
                }
            }
        }
        replies
    }

    /// Advances every service's output, stop deadlines, cgroup retirement, and deferred replies.
    pub(crate) fn advance(
        &mut self,
        system: &mut impl System,
        session: &mut Session,
        now: Instant,
    ) -> Result<(), Errno> {
        self.pump(system);
        self.expire_stops(now);
        self.pump(system);
        self.retire_service_cgroups();
        self.retire_retiring();
        for (request_id, entry) in self.take_stop_replies() {
            let payload = encode_service_reply(SERVICE_OP_STOP, &ServiceReplyPayload::State(entry))
                .map_err(|_| Errno::EIO)?;
            session.send_app(APP_READY, request_id, 0, &payload)?;
        }
        Ok(())
    }

    /// Collects the agent's children, routes service statuses, and advances the services.
    pub(crate) fn tick(
        &mut self,
        system: &mut impl System,
        session: &mut Session,
        now: Instant,
    ) -> Result<(), Errno> {
        session.collect(|id, status| self.observe(id, status))?;
        self.advance(system, session, now)
    }

    /// Sends `SIGKILL` to every running service.
    pub(crate) fn kill_all(&mut self, _system: &mut impl System) {
        for service in &mut self.entries {
            if service.is_running() {
                if let Some(exec) = &mut service.exec {
                    exec.end();
                }
                if let Some(cgroup) = &service.cgroup {
                    let _ = cgroup.kill();
                }
            }
        }
    }

    /// Kills every service and collects what it can before the agent or VM stops.
    pub(crate) fn shutdown(&mut self, system: &mut impl System, session: &mut Session) {
        self.kill_all(system);
        let deadline = Instant::now() + SHUTDOWN_WAIT;
        loop {
            let _ = session.collect(|id, status| self.observe(id, status));
            self.pump(system);
            self.retire_service_cgroups();
            self.retire_retiring();
            if !self
                .entries
                .iter()
                .any(|service| service.is_running() || service.exec.is_some())
            {
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            let _ = sys::readable_or_hung_up(&[], 5);
        }
        self.detached_stops.clear();
        for service in &mut self.entries {
            service.pending_stops.clear();
            service.exec = None;
            if let Some(mut cgroup) = service.cgroup.take() {
                let _ = cgroup.kill();
                let _ = cgroup.remove_if_empty();
            }
        }
    }
}

/// Decodes and serves the `APP_SERVICE` request of `request_id`, sending its reply or error on
/// `session`.
pub(crate) fn serve(
    system: &mut impl System,
    session: &mut Session,
    config: &AgentConfig,
    services: &mut Services,
    request_id: u64,
    payload: &[u8],
) -> Result<(), Errno> {
    let Ok(request) = decode_service_request(payload) else {
        return session.send_error(request_id, Errno::EINVAL as i32, INVALID_REQUEST);
    };
    services.pump(system);
    match request {
        ServiceRequestPayload::Start {
            name,
            command,
            cwd,
            env,
            shared_namespaces,
        } => match services.start(
            system,
            config,
            &name,
            &command,
            cwd.as_deref(),
            &env,
            shared_namespaces,
        ) {
            Ok(entry) => {
                let reply =
                    encode_service_reply(SERVICE_OP_START, &ServiceReplyPayload::State(entry))
                        .map_err(|_| Errno::EIO)?;
                session.send_app(APP_READY, request_id, 0, &reply)
            }
            Err(ServiceError::FailedStart { error, failure }) => {
                services.settle_failed_start(system, &*session, &failure)?;
                send_service_error(session, request_id, ServiceError::Failed(error))
            }
            Err(error) => send_service_error(session, request_id, error),
        },
        ServiceRequestPayload::Stop { name, grace_ms } => {
            match services.stop(&name, grace_ms, request_id, Instant::now()) {
                Ok(Some(entry)) => {
                    let reply =
                        encode_service_reply(SERVICE_OP_STOP, &ServiceReplyPayload::State(entry))
                            .map_err(|_| Errno::EIO)?;
                    session.send_app(APP_READY, request_id, 0, &reply)
                }
                Ok(None) => Ok(()),
                Err(error) => send_service_error(session, request_id, error),
            }
        }
        ServiceRequestPayload::List => {
            let reply =
                encode_service_reply(SERVICE_OP_LIST, &ServiceReplyPayload::List(services.list()))
                    .map_err(|_| Errno::EIO)?;
            session.send_app(APP_READY, request_id, 0, &reply)
        }
        ServiceRequestPayload::Log { name, max_bytes } => {
            let bytes = match services.log(&name, max_bytes) {
                Ok(bytes) => bytes,
                Err(error) => return send_service_error(session, request_id, error),
            };
            send_log(session, request_id, &bytes)
        }
    }
}

/// Sends a service log as one or more `READY` chunks of at most [`SERVICE_MAX_LOG_CHUNK`] bytes.
fn send_log(session: &mut Session, request_id: u64, bytes: &[u8]) -> Result<(), Errno> {
    let total = u32::try_from(bytes.len()).map_err(|_| Errno::EOVERFLOW)?;
    if total == 0 {
        let reply = encode_service_reply(
            SERVICE_OP_LOG,
            &ServiceReplyPayload::Log {
                total_len: 0,
                offset: 0,
                bytes: Vec::new(),
            },
        )
        .map_err(|_| Errno::EIO)?;
        return session.send_app(APP_READY, request_id, 0, &reply);
    }
    let mut offset = 0usize;
    while offset < bytes.len() {
        let end = (offset + SERVICE_MAX_LOG_CHUNK).min(bytes.len());
        let reply = encode_service_reply(
            SERVICE_OP_LOG,
            &ServiceReplyPayload::Log {
                total_len: total,
                offset: u32::try_from(offset).map_err(|_| Errno::EOVERFLOW)?,
                bytes: bytes[offset..end].to_vec(),
            },
        )
        .map_err(|_| Errno::EIO)?;
        session.send_app(APP_READY, request_id, 0, &reply)?;
        offset = end;
    }
    Ok(())
}

/// Sends the `APP_ERROR` reply for a service failure.
fn send_service_error(
    session: &mut Session,
    request_id: u64,
    error: ServiceError,
) -> Result<(), Errno> {
    let (status, category) = match error {
        ServiceError::Invalid => (Errno::EINVAL as i32, INVALID_REQUEST),
        ServiceError::Exists => (Errno::EEXIST as i32, SERVICE_EXISTS),
        ServiceError::Limit => (Errno::ENOSPC as i32, SERVICE_LIMIT),
        ServiceError::NotFound => (Errno::ENOENT as i32, SERVICE_NOT_FOUND),
        ServiceError::Failed(error) | ServiceError::FailedStart { error, .. } => {
            (error as i32, SERVICE_FAILED)
        }
    };
    session.send_error(request_id, status, category)
}

#[cfg(test)]
mod tests;
