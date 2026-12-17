use std::ffi::CString;
use std::time::Instant;

use crate::guest::init::Runtime;
use crate::guest::mappings::{Mapper, MappingTable, SourceRoot};
use crate::guest::sys::{self, Errno, FileDescriptor};
use crate::protocol::{
    self, APP_CANCEL, APP_CAPTURE, APP_EXEC, APP_MAPS, APP_PING, APP_READY, APP_RESOURCES,
    APP_SERVICE, APP_STOP, APP_STOPPED, INVALID_REQUEST, MAPPINGS_INCOMPLETE, SERVICE_RUNNING,
    UNSUPPORTED_OPERATION,
};

use super::diagnostics;
use super::mappings::{HostMappings, MappingError};
use super::seam::{Paths, RealSystem, System};
use super::service::{self, Services};
use super::session::{Event, ReceiveFailure, Request, Session};
use super::{AgentConfig, exec, launch, resources, tty};

impl AgentConfig {
    /// Takes a layered cold boot's CLI identity and its already-resolved account defaults.
    pub(crate) fn layered(
        command_line: &[u8],
        user: CString,
        home: CString,
    ) -> Result<Self, Errno> {
        let mut identities = crate::protocol::cmdline::init_tokens(command_line)
            .filter(|token| token.name == b"nvx_identity")
            .filter_map(|token| token.value);
        let identity = identities.next().ok_or(Errno::EINVAL)?;
        let mut ids = identity.split(|&byte| byte == b':');
        let (Some(uid), Some(gid), None) = (ids.next(), ids.next(), ids.next()) else {
            return Err(Errno::EINVAL);
        };
        if identities.next().is_some() {
            return Err(Errno::EINVAL);
        }
        // Opt-in root mode: at most one `nvx_workload_root=1`, beside exactly `0:0`.
        let mut roots = crate::protocol::cmdline::init_tokens(command_line)
            .filter(|token| token.name == b"nvx_workload_root");
        let root_workload = match roots.next() {
            None => false,
            Some(token) if token.value == Some(b"1") && roots.next().is_none() => true,
            _ => return Err(Errno::EINVAL),
        };
        if root_workload {
            if launch::parse_id_root(uid)? != 0 || launch::parse_id_root(gid)? != 0 {
                return Err(Errno::EINVAL);
            }
        } else {
            launch::parse_id(uid)?;
            launch::parse_id(gid)?;
        }
        Ok(Self {
            uid: sys::c_string(uid)?,
            gid: sys::c_string(gid)?,
            root_workload,
            user,
            home,
            restored_proxy: None,
        })
    }

    /// Serves an initialized layered root, returning shutdown to its init owner.
    pub(crate) fn serve_layered(
        &self,
        runtime: &mut Runtime,
        control: FileDescriptor,
        (table, mapper, export): (MappingTable, Mapper, Option<SourceRoot>),
    ) -> Result<u8, String> {
        let mappings = HostMappings::layered(table, mapper, export)
            .map_err(|error| format!("invalid layered mappings: {}", error.desc()))?;
        self.serve_init(runtime, control, mappings, false)
    }

    /// The Fresh loop has no root, mapper, account resolution or workload admission.
    pub(crate) fn serve_capture(
        runtime: &mut Runtime,
        control: FileDescriptor,
    ) -> Result<u8, String> {
        let config = Self {
            uid: c"0".to_owned(),
            gid: c"0".to_owned(),
            root_workload: false,
            user: c"".to_owned(),
            home: c"".to_owned(),
            restored_proxy: None,
        };
        config.serve_init(runtime, control, HostMappings::default(), true)
    }

    /// Borrows the one init runtime for either boot entry and returns its actual exit status: a
    /// failed restored activation, which its diagnostics named, ends the VM with the status of its
    /// class.
    fn serve_init(
        &self,
        runtime: &mut Runtime,
        control: FileDescriptor,
        mut mappings: HostMappings,
        fresh: bool,
    ) -> Result<u8, String> {
        let capture = runtime.capture(fresh);
        let mut system = RealSystem::new(Paths::default());
        let mut session = Session::with_runtime(control, runtime)?.with_capture(capture);
        run(&mut system, &mut session, self, &mut mappings)
            .map(|Outcome::Stopped| session.capture_status().unwrap_or_default())
            .or_else(|error| match session.runtime_failure() {
                Some(failure) => Err(failure),
                None => session
                    .activation_status()
                    .ok_or_else(|| format!("control session failed: {}", error.desc())),
            })
    }
}

/// Preserves the existing receive-stage diagnostic for a restored capture's RESET.
pub(crate) fn report_failure_for_capture(failure: ReceiveFailure) -> Errno {
    report_failure(&mut RealSystem::new(Paths::default()), failure)
}

/// Terminal outcome of the long-lived dispatch loop.
#[derive(Debug)]
pub(crate) enum Outcome {
    /// The host requested STOP, or init accepted an orderly termination.
    Stopped,
}

/// Serves control requests until STOP or a fatal session error.
///
/// The control descriptor is nonblocking, so that the session's send queue never waits for the
/// console while an execution of NVXC version 2 runs.
pub(crate) fn run(
    system: &mut impl System,
    session: &mut Session,
    config: &AgentConfig,
    mappings: &mut HostMappings,
) -> Result<Outcome, Errno> {
    if session.stopping() {
        return Ok(Outcome::Stopped);
    }
    session.descriptor().set_nonblocking()?;
    if let Err(error) = session.send_attach() {
        return if session.stopping() {
            Ok(Outcome::Stopped)
        } else {
            Err(error)
        };
    }
    if !session.rootless() {
        // Mount the agent's own writable sysfs before any host mapping can take its path.
        let _ = system.writable_sysfs();
    }
    let mut restored = None;
    let mut boot_memory = resources::BootMemory::default();
    let mut services = Services::new();
    let mut outcome = Ok(Outcome::Stopped);
    loop {
        if services.has_active() {
            loop {
                let control_ready = {
                    let mut descriptors = vec![(session.descriptor().borrowed(), false)];
                    descriptors.extend(
                        services
                            .descriptors()
                            .into_iter()
                            .map(|descriptor| (descriptor, false)),
                    );
                    match crate::guest::sys::ready(&descriptors, 25) {
                        Ok(ready) => ready[0],
                        Err(Errno::EINTR) => continue,
                        Err(error) => {
                            outcome = Err(error);
                            break;
                        }
                    }
                };
                if control_ready {
                    break;
                }
                if let Err(error) = services.tick(system, session, Instant::now()) {
                    if session.stopping() {
                        outcome = Ok(Outcome::Stopped);
                    } else {
                        diagnostics::error(system, "data", error as i32);
                        outcome = Err(error);
                    }
                    break;
                }
            }
            if outcome.is_err() || matches!(outcome, Ok(Outcome::Stopped)) && session.stopping() {
                break;
            }
            if session.stopping() {
                outcome = Ok(Outcome::Stopped);
                break;
            }
        }
        let payload = match session.next_event() {
            Ok(Event::Reset) => {
                if let Err(error) = session.acknowledge() {
                    if session.stopping() {
                        outcome = Ok(Outcome::Stopped);
                        break;
                    }
                    diagnostics::error(system, "reset-ack", error as i32);
                    outcome = Err(error);
                    break;
                }
                continue;
            }
            Ok(Event::Data(payload)) => payload,
            Err(_) if session.stopping() => {
                outcome = Ok(Outcome::Stopped);
                break;
            }
            Err(failure) => {
                outcome = Err(report_failure(system, failure));
                break;
            }
        };
        if let Err(error) = services.tick(system, session, Instant::now()) {
            if session.stopping() {
                outcome = Ok(Outcome::Stopped);
            } else {
                diagnostics::error(system, "data", error as i32);
                outcome = Err(error);
            }
            break;
        }
        // As in the C agent, a DATA record that fails also reports the `data` stage, after any
        // more specific stage. Its status is the error that ends the session, which
        // `control-session` reports too: `EPROTO` where C's `errno` was incidental, as after a
        // validation failure.
        match handle_data(
            system,
            session,
            config,
            &mut restored,
            mappings,
            &mut boot_memory,
            &mut services,
            &payload,
        ) {
            Ok(Some(returned)) => {
                outcome = Ok(returned);
                break;
            }
            Ok(None) => {}
            Err(_) if session.stopping() => {
                outcome = Ok(Outcome::Stopped);
                break;
            }
            Err(error) => {
                diagnostics::error(system, "data", error as i32);
                outcome = Err(error);
                break;
            }
        }
    }
    services.shutdown(system, session);
    outcome
}

/// Reports a record from the broker that ended the session at the C agent's stage, and returns
/// the error that ends the session.
fn report_failure(system: &mut impl System, failure: ReceiveFailure) -> Errno {
    match failure {
        ReceiveFailure::Read(error) => {
            diagnostics::error(system, "outer-read", error as i32);
            error
        }
        ReceiveFailure::Type(code) => {
            diagnostics::error(system, "outer-type", i32::from(code));
            Errno::EPROTO
        }
        ReceiveFailure::Reset => {
            diagnostics::error(system, "reset-ack", Errno::EPROTO as i32);
            Errno::EPROTO
        }
        ReceiveFailure::Data(failure) => {
            diagnostics::error(system, failure.kind.stage(), failure.status);
            let error = failure.into_error();
            diagnostics::error(system, "data", error as i32);
            error
        }
    }
}

/// Decodes the NVXC request of one DATA payload and serves it, returning the outcome that ends
/// the session, if any.
#[allow(clippy::too_many_arguments)]
fn handle_data(
    system: &mut impl System,
    session: &mut Session,
    config: &AgentConfig,
    restored: &mut Option<AgentConfig>,
    mappings: &mut HostMappings,
    boot_memory: &mut resources::BootMemory,
    services: &mut Services,
    payload: &[u8],
) -> Result<Option<Outcome>, Errno> {
    let request = match session.accept_request(payload) {
        Ok(Request::App(request)) => request,
        // The input of an execution that ended takes no more bytes.
        Ok(Request::Stdin(..)) => return Ok(None),
        Err(failure) => {
            diagnostics::error(system, failure.kind.stage(), failure.status);
            return Err(failure.into_error());
        }
    };
    if request.kind == APP_PING && session.has_restored() {
        // The host's request for a restored clone's Ready, which carries what its guest restore
        // established, once the record of its restore packet applied.
        if request.payload.is_empty() {
            session.ready(request)?;
        } else {
            diagnostics::error(system, "ping-payload", request.payload.len() as i32);
            session.send_error(request.request_id, Errno::EINVAL as i32, INVALID_REQUEST)?;
        }
        return Ok(None);
    }
    if session.rootless() && !matches!(request.kind, APP_CAPTURE | APP_STOP) {
        session.send_error(
            request.request_id,
            Errno::ENOTSUP as i32,
            "unsupported-operation",
        )?;
        return Ok(None);
    }
    let config = restored.as_ref().unwrap_or(config);
    match request.kind {
        APP_CAPTURE => {
            if services.has_running() {
                session.send_error(request.request_id, Errno::EBUSY as i32, SERVICE_RUNNING)?;
            } else if session.queue_capture(request, false)? {
                return finish_capture(session, restored, mappings);
            }
        }
        APP_PING => {
            if request.payload.is_empty() {
                session
                    .send_app(APP_READY, request.request_id, 0, &[])
                    .inspect_err(|error| {
                        diagnostics::error(system, "ping-ready", *error as i32);
                    })?;
            } else {
                diagnostics::error(system, "ping-payload", request.payload.len() as i32);
                session.send_error(request.request_id, Errno::EINVAL as i32, INVALID_REQUEST)?;
            }
        }
        APP_EXEC => {
            if session.retiring() {
                session.send_error(request.request_id, Errno::EBUSY as i32, protocol::BUSY)?;
                return Ok(None);
            }
            if !mappings.table.is_complete() {
                session.send_error(
                    request.request_id,
                    Errno::EAGAIN as i32,
                    MAPPINGS_INCOMPLETE,
                )?;
                return Ok(None);
            }
            let execution = match protocol::decode_guest_exec_payload(request.payload) {
                Ok(execution) => execution,
                Err(_) => {
                    session.send_error(
                        request.request_id,
                        Errno::EINVAL as i32,
                        INVALID_REQUEST,
                    )?;
                    return Ok(None);
                }
            };
            session.start_activation()?;
            let mut stop = None;
            exec::run(
                system,
                session,
                config,
                request.request_id,
                &execution,
                &mut stop,
                boot_memory,
                services,
            )?;
            if let Some(request_id) = stop {
                services.shutdown(system, session);
                return stopped(system, session, request_id);
            }
            if session.capture_pending() {
                return finish_capture(session, restored, mappings);
            }
        }
        APP_CANCEL => {
            // The targeted workload has already reported its outcome.
        }
        APP_RESOURCES => resources::serve(
            system,
            session,
            boot_memory,
            request.request_id,
            request.payload,
        )?,
        APP_SERVICE => {
            if !mappings.table.is_complete() {
                session.send_error(
                    request.request_id,
                    Errno::EAGAIN as i32,
                    MAPPINGS_INCOMPLETE,
                )?;
                return Ok(None);
            }
            service::serve(
                system,
                session,
                config,
                services,
                request.request_id,
                request.payload,
            )?;
        }
        APP_MAPS => match super::mappings::apply_request(system, mappings, request.payload) {
            Ok(()) => session.send_app(APP_READY, request.request_id, 0, &[])?,
            Err(MappingError::Invalid) => {
                session.send_error(request.request_id, Errno::EINVAL as i32, INVALID_REQUEST)?
            }
            Err(MappingError::Mount { status, entry }) => {
                diagnostics::mapping_error(system, status, entry);
                session.send_error(request.request_id, status, protocol::MAPPING_FAILED)?;
            }
        },
        APP_STOP => {
            if !request.payload.is_empty() {
                return Err(Errno::EPROTO);
            }
            services.shutdown(system, session);
            return stopped(system, session, request.request_id);
        }
        _ => session.send_error(
            request.request_id,
            Errno::ENOTSUP as i32,
            std::str::from_utf8(UNSUPPORTED_OPERATION).expect("the category is ASCII"),
        )?,
    }
    Ok(None)
}

/// Captures the VM once the session acknowledged the capture request, and, in a clone that a
/// restore of the capture started, applies the record of its restore packet at once, before the
/// host asks for Ready, which keeps the clone's space and the account of its mapping table.
fn finish_capture(
    session: &mut Session,
    restored: &mut Option<AgentConfig>,
    mappings: &mut HostMappings,
) -> Result<Option<Outcome>, Errno> {
    let outcome = session.finish_capture()?;
    if outcome.is_none()
        && let Some(handoff) = session.activate()?
    {
        *mappings = HostMappings::layered(handoff.table, handoff.mapper, handoff.export)?;
        *restored = Some(AgentConfig {
            uid: CString::new(handoff.workload.uid.to_string()).expect("decimal UID"),
            gid: CString::new(handoff.workload.gid.to_string()).expect("decimal GID"),
            root_workload: false,
            user: handoff.user,
            home: handoff.home,
            restored_proxy: Some(handoff.proxy),
        });
    }
    Ok(outcome)
}

/// Acknowledges the `STOP` of `request_id`, and drains the control terminal before the session
/// ends.
fn stopped(
    system: &mut impl System,
    session: &mut Session,
    request_id: u64,
) -> Result<Option<Outcome>, Errno> {
    session.send_app(APP_STOPPED, request_id, 0, &[])?;
    tty::drain(system, session.descriptor());
    Ok(Some(Outcome::Stopped))
}

#[cfg(all(test, feature = "cli"))]
mod tests;
