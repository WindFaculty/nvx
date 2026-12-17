use std::os::unix::process::ExitStatusExt;
use std::thread;
use std::time::{Duration, Instant};

use crate::guest::init::{self, Exec, ExecRequest, StartFailure};
use crate::guest::managed_agent::seam::Paths;
use crate::guest::managed_agent::seam::tests::TestSystem;
use crate::guest::managed_agent::tests::isolate_process_test;
use crate::guest::sys::{self, ProcessId};

use super::*;

fn config() -> AgentConfig {
    AgentConfig {
        uid: c"1000".to_owned(),
        gid: c"1000".to_owned(),
        user: c"workload".to_owned(),
        home: c"/home/workload".to_owned(),
        restored_proxy: None,
        root_workload: false,
    }
}

thread_local! {
    /// Whether the last service start asked for isolated namespaces.
    static LAST_SERVICE_ISOLATE: std::cell::Cell<Option<bool>> =
        const { std::cell::Cell::new(None) };
}

fn start_service_process(mut request: ExecRequest) -> Result<Exec, StartFailure> {
    assert!(!request.input, "a service must not stream standard input");
    LAST_SERVICE_ISOLATE.set(Some(request.isolate));
    // The test's fake cgroup directory is not a real cgroup, and an unprivileged test process
    // cannot enter new namespaces.
    request.cgroup = None;
    request.isolate = false;
    init::Exec::start_simulated(request, None)
}

fn take_service_isolate() -> Option<bool> {
    LAST_SERVICE_ISOLATE.take()
}

fn test_system() -> TestSystem {
    let mut system = TestSystem::new(Paths::default());
    system.direct_starter = Some(start_service_process);
    system
}

fn start(
    services: &mut Services,
    system: &mut TestSystem,
    name: &str,
    command: &str,
    env: &[(&str, &str)],
) -> Result<ServiceEntry, ServiceError> {
    start_with_shared(services, system, name, command, env, false)
}

fn start_shared(
    services: &mut Services,
    system: &mut TestSystem,
    name: &str,
    command: &str,
    env: &[(&str, &str)],
) -> Result<ServiceEntry, ServiceError> {
    start_with_shared(services, system, name, command, env, true)
}

fn start_with_shared(
    services: &mut Services,
    system: &mut TestSystem,
    name: &str,
    command: &str,
    env: &[(&str, &str)],
    shared_namespaces: bool,
) -> Result<ServiceEntry, ServiceError> {
    let env: Vec<(String, String)> = env
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    services.start(
        system,
        &config(),
        name,
        command,
        None,
        &env,
        shared_namespaces,
    )
}

fn reap(services: &mut Services, system: &mut TestSystem) {
    while let Some(reaped) = sys::reap_any_nonblocking() {
        services.observe(
            reaped.process.raw().unsigned_abs(),
            ExitStatus::from_raw(reaped.wait_status),
        );
    }
    services.pump(system);
}

fn cleanup(services: &mut Services, system: &mut TestSystem) {
    services.kill_all(system);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        reap(services, system);
        services.retire_service_cgroups();
        services.retire_retiring();
        if services
            .entries
            .iter()
            .all(|service| !service.is_running() && service.exec.is_none())
        {
            return;
        }
        assert!(Instant::now() < deadline, "a killed service did not exit");
        thread::sleep(Duration::from_millis(5));
    }
}

fn is_running(status: ServiceStatus) -> bool {
    matches!(status, ServiceStatus::Running { .. })
}

fn wait_until(mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ready() {
        assert!(Instant::now() < deadline, "the service made no progress");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_ring_log_keeps_the_newest_bytes_and_truncates_the_oldest() {
    let mut log = RingLog::default();
    log.append(b"hello");
    assert_eq!(log.tail(10), b"hello");
    assert_eq!(log.tail(2), b"lo");
    log.append(&vec![b'x'; SERVICE_MAX_LOG_BYTES as usize]);
    assert_eq!(log.tail(4), b"xxxx");
    log.append(b"tail");
    assert_eq!(log.tail(8), b"xxxxtail");
    assert!(
        log.bytes.len() <= SERVICE_MAX_LOG_BYTES as usize,
        "ring log exceeds 1 MiB"
    );
}

#[test]
fn starting_a_service_lists_it_running() {
    if isolate_process_test(
        "NVX_SERVICE_START_CHILD",
        "guest::managed_agent::service::tests::starting_a_service_lists_it_running",
    ) {
        return;
    }
    let mut system = test_system();
    let mut services = Services::new();
    let entry = start(&mut services, &mut system, "svc", "sleep 30", &[]).unwrap();
    assert_eq!(
        take_service_isolate(),
        Some(true),
        "a default service isolates its namespaces"
    );
    let ServiceStatus::Running { pid, .. } = entry.status else {
        panic!("the new service is not running: {entry:?}");
    };
    assert!(pid > 0);
    assert_eq!(entry.name, "svc");
    let listed = services.list();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0], entry);
    assert!(services.has_running());
    assert!(
        system
            .service_cgroup_events
            .lock()
            .unwrap()
            .iter()
            .any(|(name, operation)| name.starts_with("svc-") && operation == "prepare")
    );
    cleanup(&mut services, &mut system);
    assert!(!services.has_running());
}

#[test]
fn service_output_appends_to_its_ring_log() {
    if isolate_process_test(
        "NVX_SERVICE_LOG_CHILD",
        "guest::managed_agent::service::tests::service_output_appends_to_its_ring_log",
    ) {
        return;
    }
    let mut system = test_system();
    let mut services = Services::new();
    start(
        &mut services,
        &mut system,
        "svc",
        "printf out; printf err >&2; sleep 30",
        &[],
    )
    .unwrap();
    wait_until(|| {
        reap(&mut services, &mut system);
        let log = services.log("svc", 1024).unwrap();
        log.windows(3).any(|window| window == b"out")
            && log.windows(3).any(|window| window == b"err")
    });
    let log = services.log("svc", 1024).unwrap();
    assert!(log.windows(3).any(|window| window == b"out"));
    assert!(log.windows(3).any(|window| window == b"err"));
    assert_eq!(services.log("svc", 2).unwrap().len(), 2);
    assert!(matches!(
        services.log("missing", 10),
        Err(ServiceError::NotFound)
    ));
    cleanup(&mut services, &mut system);
}

#[test]
fn stop_sigterm_ends_the_wrapper_with_143_and_leaves_no_orphan() {
    if isolate_process_test(
        "NVX_SERVICE_STOP_CHILD",
        "guest::managed_agent::service::tests::stop_sigterm_ends_the_wrapper_with_143_and_leaves_no_orphan",
    ) {
        return;
    }
    let temporary = tempfile::tempdir().unwrap();
    let marker = temporary.path().join("term");
    let marker = marker.to_str().unwrap();
    let ready_path = temporary.path().join("ready");
    let ready = ready_path.to_str().unwrap();
    let child_path = temporary.path().join("child");
    let child = child_path.to_str().unwrap();
    let mut system = test_system();
    let mut services = Services::new();
    // The inner shell traps SIGTERM and stays alive, as PID 1 of a PID namespace did before the
    // wrapper: the wrapper must still end the service on stop, and the process group must not
    // leave the background child behind.
    let entry = start(
        &mut services,
        &mut system,
        "svc",
        "trap 'printf term > \"$MARKER\"; while :; do sleep 1; done' TERM; \
         printf ready > \"$READY\"; sleep 30 & printf '%s' \"$!\" > \"$CHILD\"; \
         while :; do sleep 1; done",
        &[("MARKER", marker), ("READY", ready), ("CHILD", child)],
    )
    .unwrap();
    let ServiceStatus::Running { .. } = entry.status else {
        panic!("the service did not start");
    };
    wait_until(|| ready_path.exists() && child_path.exists());
    let child_pid = std::fs::read_to_string(&child_path)
        .unwrap()
        .parse::<i64>()
        .unwrap();
    let child = ProcessId::from_positive(child_pid).unwrap();
    let started = Instant::now();
    assert!(matches!(services.stop("svc", 5_000, 7, started), Ok(None)));
    wait_until(|| {
        reap(&mut services, &mut system);
        services.retire_service_cgroups();
        services.retire_retiring();
        services
            .entries
            .iter()
            .all(|service| service.exec.is_none())
    });
    let status = services.list()[0].status;
    assert!(
        matches!(
            status,
            ServiceStatus::Exited {
                exit_code: Some(143),
                ..
            } | ServiceStatus::Exited {
                signal: Some(15),
                ..
            }
        ),
        "{status:?}"
    );
    assert!(
        services.entries.iter().all(|service| !service.is_running()),
        "the service still runs"
    );
    let events = system.service_cgroup_events.lock().unwrap().clone();
    assert!(
        events
            .iter()
            .any(|(name, operation)| name.starts_with("svc-") && operation == "signal:15"),
        "{events:?}"
    );
    let replies = services.take_stop_replies();
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].0, 7);
    assert_eq!(replies[0].1.name, "svc");
    assert!(!is_running(replies[0].1.status));
    wait_until(|| {
        reap(&mut services, &mut system);
        !ProcessId::live_userspace().unwrap().contains(&child)
    });
    cleanup(&mut services, &mut system);
}

#[test]
fn a_service_that_exits_itself_reports_its_exit_code() {
    if isolate_process_test(
        "NVX_SERVICE_EXIT_CHILD",
        "guest::managed_agent::service::tests::a_service_that_exits_itself_reports_its_exit_code",
    ) {
        return;
    }
    let mut system = test_system();
    let mut services = Services::new();
    let entry = start(&mut services, &mut system, "svc", "exit 7", &[]).unwrap();
    let ServiceStatus::Running { pid, .. } = entry.status else {
        panic!("the service did not start");
    };
    wait_until(|| {
        reap(&mut services, &mut system);
        !is_running(services.list()[0].status)
    });
    assert_eq!(
        services.list()[0].status,
        ServiceStatus::Exited {
            exit_code: Some(7),
            signal: None,
        }
    );
    let process = ProcessId::from_positive(i64::from(pid)).unwrap();
    assert!(!process.is_unreaped().unwrap(), "the leader is a zombie");
    cleanup(&mut services, &mut system);
}

#[test]
fn the_agent_limits_services_and_refuses_bad_duplicate_and_missing_names() {
    if isolate_process_test(
        "NVX_SERVICE_LIMITS_CHILD",
        "guest::managed_agent::service::tests::the_agent_limits_services_and_refuses_bad_duplicate_and_missing_names",
    ) {
        return;
    }
    let mut system = test_system();
    let mut services = Services::new();
    let long = "a".repeat(33);
    for name in ["", "Bad", "under_score", long.as_str()] {
        assert!(
            matches!(
                start(&mut services, &mut system, name, "true", &[]),
                Err(ServiceError::Invalid)
            ),
            "{name:?}"
        );
    }
    assert!(matches!(
        services.stop("missing", 0, 1, Instant::now()),
        Err(ServiceError::NotFound)
    ));
    for index in 0..SERVICE_MAX_SERVICES {
        let name = format!("svc-{index}");
        start(&mut services, &mut system, &name, "sleep 30", &[]).unwrap();
    }
    assert!(matches!(
        start(&mut services, &mut system, "svc-8", "sleep 30", &[]),
        Err(ServiceError::Limit)
    ));
    assert!(matches!(
        start(&mut services, &mut system, "svc-0", "sleep 30", &[]),
        Err(ServiceError::Exists)
    ));
    cleanup(&mut services, &mut system);
    // An exited service can be started again under the same name.
    start(&mut services, &mut system, "again", "exit 3", &[]).unwrap();
    wait_until(|| {
        reap(&mut services, &mut system);
        services
            .list()
            .iter()
            .find(|entry| entry.name == "again")
            .is_some_and(|entry| !is_running(entry.status))
    });
    assert!(start(&mut services, &mut system, "again", "sleep 30", &[]).is_ok());
    cleanup(&mut services, &mut system);
}

#[test]
fn restarting_a_service_leaves_the_busy_old_leaf_to_retire_alone() {
    if isolate_process_test(
        "NVX_SERVICE_RESTART_BUSY_CHILD",
        "guest::managed_agent::service::tests::restarting_a_service_leaves_the_busy_old_leaf_to_retire_alone",
    ) {
        return;
    }
    let mut system = test_system();
    let mut services = Services::new();
    start(&mut services, &mut system, "svc", "sleep 30", &[]).unwrap();
    let old_leaf = system.service_cgroup_events.lock().unwrap()[0].0.clone();
    system
        .service_cgroup_busy
        .lock()
        .unwrap()
        .insert(old_leaf.clone());
    assert!(matches!(
        services.stop("svc", 5_000, 7, Instant::now()),
        Ok(None)
    ));
    wait_until(|| {
        reap(&mut services, &mut system);
        services
            .entries
            .iter()
            .all(|service| !service.is_running() && service.exec.is_none())
    });
    services.retire_service_cgroups();
    assert!(services.entries[0].cgroup.is_none());
    assert_eq!(services.retiring.len(), 1);
    // A new service of the same name gets its own leaf; retiring the old busy leaf must not kill
    // it.
    start(&mut services, &mut system, "svc", "sleep 30", &[]).unwrap();
    services.retire_retiring();
    assert!(services.entries[0].is_running());
    assert!(services.entries[0].cgroup.is_some());
    let events = system.service_cgroup_events.lock().unwrap().clone();
    let leaves: Vec<_> = events
        .iter()
        .filter(|(_, operation)| operation == "prepare")
        .map(|(name, _)| name.clone())
        .collect();
    assert_eq!(leaves.len(), 2);
    assert_ne!(leaves[0], leaves[1]);
    assert!(
        !events
            .iter()
            .any(|(name, operation)| name == &leaves[1] && operation == "kill"),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .any(|(name, operation)| name == &old_leaf && operation == "kill"),
        "{events:?}"
    );
    system.service_cgroup_busy.lock().unwrap().clear();
    services.retire_retiring();
    assert!(services.retiring.is_empty());
    cleanup(&mut services, &mut system);
}

#[test]
fn replacing_an_exited_service_answers_its_pending_stop() {
    if isolate_process_test(
        "NVX_SERVICE_PENDING_STOP_CHILD",
        "guest::managed_agent::service::tests::replacing_an_exited_service_answers_its_pending_stop",
    ) {
        return;
    }
    let mut system = test_system();
    let mut services = Services::new();
    start(&mut services, &mut system, "svc", "sleep 30", &[]).unwrap();
    assert!(matches!(
        services.stop("svc", 5_000, 7, Instant::now()),
        Ok(None)
    ));
    wait_until(|| {
        reap(&mut services, &mut system);
        services
            .entries
            .iter()
            .all(|service| !service.is_running() && service.exec.is_none())
    });
    start(&mut services, &mut system, "svc", "sleep 30", &[]).unwrap();
    let replies = services.take_stop_replies();
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].0, 7);
    assert_eq!(replies[0].1.name, "svc");
    assert!(!is_running(replies[0].1.status));
    assert!(services.entries[0].is_running());
    cleanup(&mut services, &mut system);
}

/// A fake service cgroup whose removal returns the result of its function.
struct FixedCgroup {
    /// What `remove_if_empty` returns.
    result: fn() -> Result<bool, Errno>,
    /// Number of times `kill` ran.
    kills: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl ExecutionCgroup for FixedCgroup {
    fn directory(&self) -> Result<crate::guest::sys::FileDescriptor, Errno> {
        Err(Errno::ENOSYS)
    }

    fn oom_killed(&self) -> Result<bool, Errno> {
        Ok(false)
    }

    fn kill(&self) -> Result<(), Errno> {
        self.kills
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    fn signal(&self, _signal: i32) -> Result<(), Errno> {
        Ok(())
    }

    fn remove_if_empty(&mut self) -> Result<bool, Errno> {
        (self.result)()
    }
}

fn fixed_cgroup(result: fn() -> Result<bool, Errno>) -> Box<dyn ExecutionCgroup> {
    Box::new(FixedCgroup {
        result,
        kills: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    })
}

#[test]
fn a_vanished_service_cgroup_is_dropped_from_retiring() {
    let mut services = Services::new();
    services.retiring.push(RetiringCgroup {
        cgroup: fixed_cgroup(|| Err(Errno::ENOENT)),
        failures: 0,
    });
    services.retire_retiring();
    assert!(services.retiring.is_empty());
    assert!(!services.has_active());
}

#[test]
fn permanent_service_cgroup_errors_stop_retiring_after_a_limit() {
    let mut services = Services::new();
    services.retire_cgroup(fixed_cgroup(|| Err(Errno::EIO)));
    assert_eq!(services.retiring.len(), 1);
    for _ in 0..MAX_RETIRE_FAILURES {
        services.retire_retiring();
    }
    assert!(services.retiring.is_empty());
    assert!(!services.has_active());
}

#[test]
fn a_shared_service_runs_in_the_agents_pid_namespace() {
    if isolate_process_test(
        "NVX_SERVICE_SHARED_NS_CHILD",
        "guest::managed_agent::service::tests::a_shared_service_runs_in_the_agents_pid_namespace",
    ) {
        return;
    }
    let temporary = tempfile::tempdir().unwrap();
    let out_path = temporary.path().join("ns");
    let out = out_path.to_str().unwrap();
    let mut system = test_system();
    let mut services = Services::new();
    let entry = start_shared(
        &mut services,
        &mut system,
        "svc",
        "readlink /proc/self/ns/pid > \"$OUT\"; sleep 30",
        &[("OUT", out)],
    )
    .unwrap();
    assert_eq!(
        take_service_isolate(),
        Some(false),
        "a shared service does not isolate its namespaces"
    );
    assert!(is_running(entry.status));
    wait_until(|| std::fs::read_to_string(&out_path).is_ok_and(|text| !text.trim().is_empty()));
    let service_namespace = std::fs::read_to_string(&out_path).unwrap();
    let agent_namespace = std::fs::read_link("/proc/self/ns/pid").unwrap();
    assert_eq!(
        service_namespace.trim(),
        agent_namespace.to_string_lossy(),
        "the shared service is not in the agent's PID namespace"
    );
    cleanup(&mut services, &mut system);
}

#[test]
fn stopping_a_shared_service_kills_its_descendants_and_spares_outside_processes() {
    if isolate_process_test(
        "NVX_SERVICE_SHARED_STOP_CHILD",
        "guest::managed_agent::service::tests::stopping_a_shared_service_kills_its_descendants_and_spares_outside_processes",
    ) {
        return;
    }
    let temporary = tempfile::tempdir().unwrap();
    let ready_path = temporary.path().join("ready");
    let ready = ready_path.to_str().unwrap();
    let child_path = temporary.path().join("child");
    let child = child_path.to_str().unwrap();
    let mut outside = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg("exec sleep 30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut system = test_system();
    let mut services = Services::new();
    start_shared(
        &mut services,
        &mut system,
        "svc",
        "sleep 30 & printf '%s' \"$!\" > \"$CHILD\"; printf ready > \"$READY\"; \
         while :; do sleep 1; done",
        &[("READY", ready), ("CHILD", child)],
    )
    .unwrap();
    assert_eq!(
        take_service_isolate(),
        Some(false),
        "a shared service does not isolate its namespaces"
    );
    wait_until(|| {
        ready_path.exists()
            && child_path
                .metadata()
                .is_ok_and(|metadata| metadata.len() > 0)
    });
    let child_pid = std::fs::read_to_string(&child_path)
        .unwrap()
        .parse::<i64>()
        .unwrap();
    let child = ProcessId::from_positive(child_pid).unwrap();
    assert!(matches!(
        services.stop("svc", 5_000, 7, Instant::now()),
        Ok(None)
    ));
    wait_until(|| {
        reap(&mut services, &mut system);
        services
            .entries
            .iter()
            .all(|service| service.exec.is_none())
    });
    wait_until(|| {
        reap(&mut services, &mut system);
        !ProcessId::live_userspace().unwrap().contains(&child)
    });
    let events = system.service_cgroup_events.lock().unwrap().clone();
    assert!(
        events
            .iter()
            .any(|(name, operation)| name.starts_with("svc-") && operation == "signal:15"),
        "{events:?}"
    );
    assert!(
        outside.try_wait().unwrap().is_none(),
        "stopping the shared service killed a process outside it"
    );
    let _ = outside.kill();
    let _ = outside.wait();
    cleanup(&mut services, &mut system);
}

#[test]
fn a_service_cgroup_failure_is_reported_as_service_failed() {
    if isolate_process_test(
        "NVX_SERVICE_CGROUP_FAILURE_CHILD",
        "guest::managed_agent::service::tests::a_service_cgroup_failure_is_reported_as_service_failed",
    ) {
        return;
    }
    let mut system = test_system();
    system.service_cgroup_failure = Some(Errno::EIO);
    let mut services = Services::new();
    let error = start(&mut services, &mut system, "svc", "true", &[]).unwrap_err();
    assert!(matches!(error, ServiceError::Failed(Errno::EIO)));
    assert!(!services.has_running());
    assert!(
        String::from_utf8_lossy(&system.diagnostics)
            .contains("NVX-MANAGED-ERROR: stage=service-cgroup")
    );
}
