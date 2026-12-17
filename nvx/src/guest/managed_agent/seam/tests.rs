use super::*;

pub(crate) use crate::guest::root::tests::attach_calls;

/// One recorded `exec`: the path, the arguments, and the environment if it had one.
pub(crate) type RecordedExec = (Vec<u8>, Vec<Vec<u8>>, Option<Vec<Vec<u8>>>);

/// A callback run after a write, with the path and the bytes written.
pub(crate) type AfterWrite = Box<dyn FnMut(&std::path::Path, &[u8]) + Send>;

pub(crate) struct TestSystem {
    pub(crate) paths: Paths,
    /// The root operations' fake kernel, through which the host mapping table's mapper works in
    /// the test's temporary directories, and which records its mounts.
    pub(crate) kernel: crate::guest::root::tests::FakeKernel,
    pub(crate) diagnostics: Vec<u8>,
    pub(crate) fail_environment: Option<Vec<u8>>,
    pub(crate) execs: Vec<RecordedExec>,
    pub(crate) spawn_calls: usize,
    pub(crate) cgroup: Option<Box<dyn ExecutionCgroup>>,
    pub(crate) direct_starter:
        Option<fn(init::ExecRequest) -> Result<init::Exec, init::StartFailure>>,
    pub(crate) tty_configured: usize,
    pub(crate) tty_drained: usize,
    /// Writes that fail once, each with its path, the exact bytes written, and its error.
    pub(crate) write_failures: Vec<(std::path::PathBuf, Vec<u8>, Errno)>,
    /// Operations of the fake service cgroups, in order: `(service, operation)`.
    pub(crate) service_cgroup_events: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
    /// The fake service leaves whose `remove_if_empty` reports busy.
    pub(crate) service_cgroup_busy:
        std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
    /// The error that the next service cgroup preparation returns.
    pub(crate) service_cgroup_failure: Option<Errno>,
    /// A callback that runs after each successful write, with the path and the bytes written.
    pub(crate) after_write: Option<AfterWrite>,
}

/// A fake service cgroup that records its kernel operations and retires as empty unless the test
/// marked its leaf busy.
pub(crate) struct TestServiceCgroup {
    /// The service leaf suffix, without the `service-` prefix.
    name: String,
    /// The shared operation log of the test's system.
    events: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
    /// The leaves that the test's system reports busy.
    busy: std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
}

impl ExecutionCgroup for TestServiceCgroup {
    fn directory(&self) -> Result<FileDescriptor, Errno> {
        let directory = std::fs::File::open(".").map_err(|error| sys::errno_of(&error))?;
        Ok(FileDescriptor::from_owned(directory.into()))
    }

    fn oom_killed(&self) -> Result<bool, Errno> {
        Ok(false)
    }

    fn kill(&self) -> Result<(), Errno> {
        self.events
            .lock()
            .unwrap()
            .push((self.name.clone(), "kill".to_owned()));
        Ok(())
    }

    fn signal(&self, signal: i32) -> Result<(), Errno> {
        self.events
            .lock()
            .unwrap()
            .push((self.name.clone(), format!("signal:{signal}")));
        Ok(())
    }

    fn remove_if_empty(&mut self) -> Result<bool, Errno> {
        let busy = self.busy.lock().unwrap().contains(&self.name);
        self.events
            .lock()
            .unwrap()
            .push((self.name.clone(), "remove".to_owned()));
        Ok(!busy)
    }
}

impl TestSystem {
    pub(crate) fn new(paths: Paths) -> Self {
        Self {
            paths,
            kernel: crate::guest::root::tests::FakeKernel::default(),
            diagnostics: Vec::new(),
            fail_environment: None,
            execs: Vec::new(),
            spawn_calls: 0,
            cgroup: None,
            direct_starter: None,
            tty_configured: 0,
            tty_drained: 0,
            write_failures: Vec::new(),
            service_cgroup_events: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            service_cgroup_busy: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::BTreeSet::new(),
            )),
            service_cgroup_failure: None,
            after_write: None,
        }
    }

    /// Makes the next write of exactly `bytes` to `path` fail with `error`.
    pub(crate) fn fail_write(&mut self, path: std::path::PathBuf, bytes: &[u8], error: Errno) {
        self.write_failures.push((path, bytes.to_vec(), error));
    }

    /// Simulates the kernel's memory probe: a write of a physical address to a `probe` file
    /// creates the block's `memoryN` directory with its state file `offline`, unless the fixture
    /// has it.
    fn memory_probed(&self, path: &std::path::Path, bytes: &[u8]) -> Result<(), Errno> {
        let Some(memory) = path.parent() else {
            return Ok(());
        };
        let Some(block_size) = std::fs::read(memory.join("block_size_bytes"))
            .ok()
            .and_then(|text| {
                let text = text.strip_suffix(b"\n").unwrap_or(&text);
                crate::guest::parse::parse_hexadecimal(text)
            })
            .filter(|&size| size != 0)
        else {
            return Ok(());
        };
        let text = bytes.strip_suffix(b"\n").unwrap_or(bytes);
        let Ok(text) = std::str::from_utf8(text) else {
            return Ok(());
        };
        let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) else {
            return Ok(());
        };
        let Ok(address) = u64::from_str_radix(hex, 16) else {
            return Ok(());
        };
        let Some(block) = address.checked_div(block_size) else {
            return Ok(());
        };
        let directory = memory.join(format!("memory{block}"));
        if !directory.join("state").exists() {
            std::fs::create_dir_all(&directory)
                .map_err(|error| crate::guest::sys::errno_of(&error))?;
            std::fs::write(directory.join("state"), b"offline\n")
                .map_err(|error| crate::guest::sys::errno_of(&error))?;
        }
        Ok(())
    }

    /// Returns a direct agent's system, and a new temporary directory that the caller keeps.
    #[cfg(feature = "cli")]
    pub(crate) fn with_direct() -> (tempfile::TempDir, Self) {
        (tempfile::tempdir().unwrap(), Self::new(Paths::default()))
    }

    /// Returns a system whose host-filesystem export, in a new temporary directory that the
    /// caller keeps, holds child `0`, with the directory `src` and the file `notes.txt`, and the
    /// empty child `1`.
    pub(crate) fn with_host_export() -> (tempfile::TempDir, Self) {
        let temporary = tempfile::tempdir().unwrap();
        let hostfs = temporary.path().join("hostfs");
        std::fs::create_dir_all(hostfs.join("root/0/src")).unwrap();
        std::fs::write(hostfs.join("root/0/notes.txt"), b"notes").unwrap();
        std::fs::create_dir(hostfs.join("root/1")).unwrap();
        let paths = Paths {
            hostfs_dir: hostfs,
            ..Paths::default()
        };
        (temporary, Self::new(paths))
    }
}

impl System for TestSystem {
    fn prepare_cgroup(
        &mut self,
        limits: ResourceLimits,
    ) -> Result<Option<Box<dyn ExecutionCgroup>>, Errno> {
        if limits == ResourceLimits::default() {
            Ok(None)
        } else {
            self.cgroup.take().map(Some).ok_or(Errno::ENOTSUP)
        }
    }

    fn prepare_service_cgroup(&mut self, name: &str) -> Result<Box<dyn ExecutionCgroup>, Errno> {
        if let Some(error) = self.service_cgroup_failure.take() {
            return Err(error);
        }
        self.service_cgroup_events
            .lock()
            .unwrap()
            .push((name.to_owned(), "prepare".to_owned()));
        Ok(Box::new(TestServiceCgroup {
            name: name.to_owned(),
            events: std::sync::Arc::clone(&self.service_cgroup_events),
            busy: std::sync::Arc::clone(&self.service_cgroup_busy),
        }))
    }

    fn paths(&self) -> &Paths {
        &self.paths
    }

    fn kernel(&mut self) -> &mut dyn MappingKernel {
        &mut self.kernel
    }

    fn chown(&mut self, _path: &CStr, _uid: u32, _gid: u32) -> Result<(), Errno> {
        Ok(())
    }

    fn chmod(&mut self, _path: &CStr, _mode: Mode) -> Result<(), Errno> {
        Ok(())
    }

    fn configure_tty(&mut self, _descriptor: &FileDescriptor) -> Result<(), Errno> {
        self.tty_configured += 1;
        Ok(())
    }

    fn drain_tty(&mut self, _descriptor: &FileDescriptor) -> Result<(), Errno> {
        self.tty_drained += 1;
        Ok(())
    }

    fn write_diagnostic(&mut self, message: &[u8]) -> Result<(), Errno> {
        self.diagnostics.extend_from_slice(message);
        Ok(())
    }

    fn validate_environment(&mut self, name: &CStr, _value: &CStr) -> Result<(), Errno> {
        if self
            .fail_environment
            .as_deref()
            .is_some_and(|failure| failure == name.to_bytes())
        {
            Err(Errno::ENOMEM)
        } else {
            Ok(())
        }
    }

    fn write_file(&mut self, path: &std::path::Path, bytes: &[u8]) -> Result<(), Errno> {
        if let Some(index) =
            self.write_failures
                .iter()
                .position(|(failed_path, failed_bytes, _)| {
                    failed_path == path && failed_bytes.as_slice() == bytes
                })
        {
            let (_, _, error) = self.write_failures.remove(index);
            return Err(error);
        }
        std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .and_then(|mut file| std::io::Write::write_all(&mut file, bytes))
            .map_err(|error| crate::guest::sys::errno_of(&error))?;
        if path.file_name().is_some_and(|name| name == "probe") {
            self.memory_probed(path, bytes)?;
        }
        if let Some(after) = &mut self.after_write {
            after(path, bytes);
        }
        Ok(())
    }

    fn exec(
        &mut self,
        path: &CStr,
        arguments: &[CString],
        environment: Option<&[CString]>,
    ) -> Result<(), Errno> {
        let bytes = |strings: &[CString]| {
            strings
                .iter()
                .map(|string| string.as_bytes().to_vec())
                .collect::<Vec<_>>()
        };
        self.execs.push((
            path.to_bytes().to_vec(),
            bytes(arguments),
            environment.map(bytes),
        ));
        Ok(())
    }

    fn start_direct(
        &mut self,
        request: init::ExecRequest,
    ) -> Result<init::Exec, init::StartFailure> {
        self.spawn_calls += 1;
        match self.direct_starter {
            Some(start) => start(request),
            None => Err(Errno::ENOSYS.into()),
        }
    }
}

/// Starts a native direct workload as the privileged agent does, without privileges: the child's
/// credential calls are replaced and succeed, and it enters the working directory with the test's
/// own credentials.
#[cfg(feature = "cli")]
pub(crate) fn start_as_privileged(
    request: init::ExecRequest,
) -> Result<init::Exec, init::StartFailure> {
    init::Exec::start_simulated(request, None)
}

/// Starts a native direct workload whose simulated identity stage fails with `EPERM`.
#[cfg(feature = "cli")]
pub(crate) fn start_with_failing_credentials(
    request: init::ExecRequest,
) -> Result<init::Exec, init::StartFailure> {
    init::Exec::start_simulated(request, Some(Errno::EPERM))
}
