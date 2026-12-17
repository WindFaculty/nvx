use std::fs;

use super::*;
use crate::ErrorKind;

fn is_fresh_pipe(endpoint: &str, prefix: &str) -> bool {
    endpoint
        .strip_prefix(&format!("//./pipe/{prefix}-"))
        .is_some_and(|digits| {
            digits.len() == 32
                && digits
                    .bytes()
                    .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
        })
}

pub(in crate::host) fn vm_dir() -> (tempfile::TempDir, VmDir) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("vm");
    create_private_dir(&path).unwrap();
    let vm = VmDir::open(&path).unwrap();
    (directory, vm)
}

#[cfg(target_os = "linux")]
#[test]
fn a_vm_directory_is_created_with_mode_700_for_the_current_user_whatever_the_umask() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::thread;

    let directory = tempfile::tempdir().unwrap();
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    let parent = directory.path().join("setgid");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o2700)).unwrap();
    let path = parent.join("vm");
    thread::scope(|scope| {
        scope
            .spawn(|| {
                nix::sched::unshare(nix::sched::CloneFlags::CLONE_FS).unwrap();
                nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o277));
                create_private_dir(&path)
            })
            .join()
            .unwrap()
    })
    .unwrap();
    assert_eq!(mode(&path), 0o700);
    assert_eq!(
        fs::metadata(&path).unwrap().uid(),
        nix::unistd::Uid::effective().as_raw()
    );
    assert_eq!(VmDir::open(&path).unwrap().path(), path);
    create_private_dir(&path).unwrap();
    assert_eq!(mode(&path), 0o700);
}

#[cfg(target_os = "linux")]
#[test]
fn an_existing_directory_that_is_not_private_is_refused_and_left_unchanged() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use nix::sys::stat::Mode;
    use nix::unistd::Uid;

    use crate::host::platform;

    let directory = tempfile::tempdir().unwrap();
    let mode = |path: &Path| fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777;
    let set_mode = |path: &Path, mode: u32| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    let refused = |path: &Path, problem: &str| {
        for error in [
            create_private_dir(path).unwrap_err(),
            VmDir::open(path).unwrap_err(),
        ] {
            assert_eq!(error.kind(), ErrorKind::Io, "{error}");
            assert_eq!(
                error.to_string(),
                format!("the VM directory {} {problem}", path.display())
            );
        }
    };
    let path = directory.path().join("vm");
    fs::create_dir(&path).unwrap();
    for shared in [0o750, 0o705, 0o770] {
        set_mode(&path, shared);
        refused(
            &path,
            &format!("is accessible to other users (mode {shared:03o})"),
        );
        assert_eq!(mode(&path), shared);
    }
    for other in [0o2700, 0o1700, 0o500] {
        set_mode(&path, other);
        refused(
            &path,
            &format!(
                "has mode {other:03o}, not the mode 700 that the directory of a control socket \
                 must have"
            ),
        );
        assert_eq!(mode(&path), other);
    }
    assert_eq!(
        platform::tests::store_dir_problem(Uid::from_raw(1001), Mode::S_IRWXU, Uid::from_raw(1000)),
        Some("belongs to user 1001, not to the current user 1000".to_owned())
    );
    set_mode(&path, 0o700);
    let link = directory.path().join("link");
    symlink(&path, &link).unwrap();
    refused(&link, "is not a plain directory");
    let file = directory.path().join("file");
    fs::write(&file, b"").unwrap();
    refused(&file, "is not a plain directory");
}

#[cfg(target_os = "linux")]
#[test]
fn trailing_separators_and_current_directory_suffixes_do_not_hide_a_symbolic_link() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let (directory, vm) = vm_dir();
    let link = directory.path().join("link");
    symlink(vm.path(), &link).unwrap();
    for suffix in ["/", "/.", "/./", "//.//"] {
        let suffixed = |path: &Path| {
            let mut name = path.as_os_str().to_os_string();
            name.push(suffix);
            PathBuf::from(name)
        };
        let path = suffixed(&link);
        for error in [
            create_private_dir(&path).unwrap_err(),
            VmDir::open(&path).unwrap_err(),
        ] {
            assert_eq!(error.kind(), ErrorKind::Io, "{error}");
            assert_eq!(
                error.to_string(),
                format!(
                    "the VM directory {} is not a plain directory",
                    link.display()
                )
            );
        }
        let private = suffixed(vm.path());
        create_private_dir(&private).unwrap();
        assert_eq!(VmDir::open(&private).unwrap().path(), vm.path());
    }
    assert_eq!(
        fs::metadata(vm.path()).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    assert!(fs::symlink_metadata(link).unwrap().file_type().is_symlink());
    assert_eq!(fs::read_dir(vm.path()).unwrap().count(), 0);
}

#[cfg(windows)]
#[test]
fn a_vm_directory_is_created_owner_only_and_protected_under_a_permissive_parent() {
    use crate::host::platform;

    let directory = tempfile::tempdir().unwrap();
    platform::tests::set_access(directory.path(), "D:(A;OICI;FA;;;WD)").unwrap();
    let path = directory.path().join("vm");
    create_private_dir(&path).unwrap();
    let sid = platform::tests::user_sid();
    let private = format!("O:{sid}D:P(A;OICI;FA;;;{sid})");
    assert_eq!(platform::tests::access(&path).unwrap(), private);
    assert_eq!(VmDir::open(&path).unwrap().path(), path);
    create_private_dir(&path).unwrap();
    assert_eq!(platform::tests::access(&path).unwrap(), private);
}

#[cfg(windows)]
#[test]
fn existing_vm_directories_that_grant_others_or_inherit_are_refused_and_left_unchanged() {
    use crate::host::platform;

    let directory = tempfile::tempdir().unwrap();
    let sid = platform::tests::user_sid();
    let refused = |path: &Path, problem: &str| {
        let access = platform::tests::access(path).unwrap();
        for error in [
            create_private_dir(path).unwrap_err(),
            VmDir::open(path).unwrap_err(),
        ] {
            assert_eq!(error.kind(), ErrorKind::Io, "{error}");
            assert_eq!(
                error.to_string(),
                format!("the VM directory {} {problem}", path.display())
            );
        }
        assert_eq!(platform::tests::access(path).unwrap(), access);
    };
    let path = directory.path().join("vm");
    create_private_dir(&path).unwrap();
    let full = format!("(A;OICI;FA;;;{sid})");
    for other in ["SY", "BA", "OW"] {
        platform::tests::set_access(&path, &format!("D:P{full}(A;OICI;FA;;;{other})")).unwrap();
        #[cfg(feature = "cli")]
        assert_eq!(platform::check_store_dir(&path).unwrap(), None, "{other}");
        refused(&path, "allows others than the current user");
    }
    platform::tests::set_access(&path, "D:P(A;OICI;FA;;;WD)").unwrap();
    refused(&path, "allows others than the current user");
    for list in [
        format!("D:P(A;OICI;FR;;;{sid})"),
        format!("D:P(A;;FA;;;{sid})"),
        format!("D:P(A;OICINP;FA;;;{sid})"),
    ] {
        platform::tests::set_access(&path, &list).unwrap();
        refused(
            &path,
            "does not allow the current user full access that the files and directories \
             created in it inherit",
        );
    }
    platform::tests::set_access(&path, &format!("D:P(D;;WO;;;{sid}){full}")).unwrap();
    refused(
        &path,
        "has an access control entry of type 1, not one that allows access",
    );
    platform::tests::set_access(&path, &format!("D:P{full}")).unwrap();
    let inheriting = path.join("inheriting");
    fs::create_dir(&inheriting).unwrap();
    #[cfg(feature = "cli")]
    assert_eq!(platform::check_store_dir(&inheriting).unwrap(), None);
    let owned = platform::tests::access(&inheriting)
        .unwrap()
        .starts_with(&format!("O:{sid}D:"));
    refused(
        &inheriting,
        if owned {
            "inherits access control entries from its parent"
        } else {
            "belongs to another user"
        },
    );
    let file = directory.path().join("file");
    fs::write(&file, b"").unwrap();
    refused(&file, "is not a plain directory");
}

#[test]
fn a_vm_directory_that_cannot_be_opened_or_created_fails_with_the_hosts_error() {
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("missing");
    let relative = Path::new("missing-vm-directory");
    for (error, action, path) in [
        (VmDir::open(&missing).unwrap_err(), "open", missing.clone()),
        (
            create_private_dir(&missing.join("vm")).unwrap_err(),
            "create",
            missing.join("vm"),
        ),
        (
            VmDir::open(relative).unwrap_err(),
            "open",
            std::env::current_dir().unwrap().join(relative),
        ),
    ] {
        assert_eq!(error.kind(), ErrorKind::Io, "{error}");
        assert_eq!(
            error.to_string(),
            format!("cannot {action} the VM directory {}", path.display())
        );
        let source = std::error::Error::source(&error).unwrap();
        let source = source.downcast_ref::<io::Error>().unwrap();
        assert_eq!(source.kind(), io::ErrorKind::NotFound, "{source}");
    }
}

#[test]
fn outputs_name_the_vm_directorys_files_and_endpoints() {
    let (_directory, vm) = vm_dir();
    let outputs = vm.outputs(false).unwrap();
    assert_eq!(outputs.log, vm.path().join("openvmm.log"));
    assert_eq!(outputs.outcome, vm.path().join("outcome.json"));
    assert_eq!(outputs.console, None);
    assert_eq!(outputs.management, None);
    assert_eq!(outputs.vsock, None);
    assert_eq!(
        vm.management_socket(None),
        vm.path().join("openvmm-mgmt.sock")
    );
    assert_eq!(vm.vsock_base(None), vm.path().join("vsock.sock"));
    let with_console = vm.outputs(true).unwrap();
    assert_eq!(
        (&with_console.log, &with_console.outcome),
        (&outputs.log, &outputs.outcome)
    );
    let console = with_console.console.as_deref().unwrap();
    if cfg!(windows) {
        for endpoint in [outputs.endpoint.as_str(), &with_console.endpoint, console] {
            assert!(is_fresh_pipe(endpoint, "openvmm-microvm"), "{endpoint}");
        }
        assert_ne!(outputs.endpoint, with_console.endpoint);
        assert_ne!(with_console.endpoint, console);
    } else {
        let socket = |name: &str| vm.path().join(name).into_os_string().into_string().unwrap();
        assert_eq!(outputs.endpoint, socket("control.sock"));
        assert_eq!(with_console.endpoint, outputs.endpoint);
        assert_eq!(console, socket("console.sock"));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn the_endpoints_of_a_vm_directory_that_is_not_unicode_are_refused() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(OsStr::from_bytes(b"vm-\xff"));
    create_private_dir(&path).unwrap();
    let vm = VmDir::open(&path).unwrap();
    for error in [
        vm.outputs(false).unwrap_err(),
        vm.restore_ready_endpoint().unwrap_err(),
    ] {
        assert_eq!(error.kind(), ErrorKind::Unsupported, "{error}");
        assert_eq!(
            error.to_string(),
            format!(
                "the VM directory {} is not valid Unicode, which OpenVMM's endpoints must be",
                path.display()
            )
        );
    }
}

#[test]
fn management_and_vsock_paths_fit_openvmms_unix_socket_rules() {
    let ok = |path: &Path| {
        let path = management_socket_text(path).unwrap();
        assert!(path.len() < SOCKET_PATH_SIZE);
    };
    ok(Path::new("openvmm-mgmt.sock"));
    ok(Path::new("vsock.sock"));
    // The management socket is passed with --microvm-management, which has no delimiters.
    ok(Path::new("/vm,one=two/openvmm-mgmt.sock"));
    let long = PathBuf::from(format!("/{}", "d".repeat(100))).join("openvmm-mgmt.sock");
    let error = management_socket_text(&long).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    assert!(error.to_string().contains("108"), "{error}");
    assert!(error.to_string().contains("management socket"), "{error}");
    let error = vsock_base_text(&long.with_file_name("vsock.sock")).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    assert!(error.to_string().contains("108"), "{error}");
    assert!(
        error.to_string().contains("virtio-vsock base path"),
        "{error}"
    );
    // A virtio-vsock base path reserves room for the longest port suffix, `_4294967295`, so the
    // listener path `<base>_<port>` stays shorter than 108 bytes including its terminating NUL.
    let base = |len: usize| PathBuf::from("v".repeat(len));
    assert!(vsock_base_text(&base(VSOCK_BASE_MAX)).is_ok());
    let error = vsock_base_text(&base(VSOCK_BASE_MAX + 1)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    assert!(error.to_string().contains("108"), "{error}");
    assert!(error.to_string().contains("96"), "{error}");
}

#[test]
fn socket_directory_names_are_short_and_unique_per_vm() {
    let (_directory, first) = vm_dir();
    let (_other_directory, second) = vm_dir();
    let temporary = tempfile::tempdir().unwrap();
    let sockets = temporary.path().join("sockets");
    for vm in [&first, &second] {
        let management = vm.management_socket(Some(&sockets));
        let vsock = vm.vsock_base(Some(&sockets));
        assert_eq!(management.parent(), Some(sockets.as_path()));
        assert_eq!(vsock.parent(), Some(sockets.as_path()));
        let name = management.file_name().unwrap().to_str().unwrap();
        let id = name.strip_suffix(".m.sock").unwrap();
        assert_eq!(id.len(), 16);
        assert!(
            id.bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        );
        assert_eq!(
            vsock.file_name().unwrap().to_str().unwrap(),
            format!("{id}.v")
        );
        assert_eq!(management, vm.management_socket(Some(&sockets)));
        let canonical = sockets.join(format!("{id}.m.sock"));
        assert!(canonical.to_str().unwrap().len() < SOCKET_PATH_SIZE);
    }
    assert_ne!(
        first.management_socket(Some(&sockets)).file_name(),
        second.management_socket(Some(&sockets)).file_name()
    );
    assert_ne!(
        first.vsock_base(Some(&sockets)).file_name(),
        second.vsock_base(Some(&sockets)).file_name()
    );
}

#[test]
fn socket_directory_must_leave_room_for_the_short_socket_names() {
    let directory = |len: usize| PathBuf::from("d".repeat(len));
    let management_max =
        SOCKET_PATH_SIZE - 1 - (SOCKET_ID_HEX_LEN + MANAGEMENT_SOCKET_SUFFIX.len()) - 1;
    let vsock_max = VSOCK_BASE_MAX - (SOCKET_ID_HEX_LEN + VSOCK_SOCKET_SUFFIX.len()) - 1;
    assert!(check_socket_directory(&directory(management_max), true, false).is_ok());
    let error = check_socket_directory(&directory(management_max + 1), true, false).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    assert!(error.to_string().contains("management socket"), "{error}");
    assert!(error.to_string().contains("108"), "{error}");
    assert!(
        error.to_string().contains(&"d".repeat(management_max + 1)),
        "{error}"
    );
    assert!(check_socket_directory(&directory(vsock_max), false, true).is_ok());
    let error = check_socket_directory(&directory(vsock_max + 1), false, true).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    assert!(
        error.to_string().contains("virtio-vsock base path"),
        "{error}"
    );
    assert!(error.to_string().contains("108"), "{error}");
}

#[test]
fn creating_a_socket_directory_makes_it_when_absent_and_refuses_other_entries() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("nested").join("sockets");
    create_socket_directory(&path).unwrap();
    assert!(fs::metadata(&path).unwrap().is_dir());
    create_socket_directory(&path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    let file = temporary.path().join("file");
    fs::write(&file, b"").unwrap();
    let error = create_socket_directory(&file).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Io, "{error}");
    assert!(
        error.to_string().contains("not a plain directory"),
        "{error}"
    );
}

#[cfg(windows)]
#[test]
fn a_new_socket_directory_inherits_its_parents_access_control_list() {
    use crate::host::platform;

    let temporary = tempfile::tempdir().unwrap();
    platform::tests::set_access(temporary.path(), "D:(A;OICI;FA;;;WD)").unwrap();
    let path = temporary.path().join("sockets");
    create_socket_directory(&path).unwrap();
    let access = platform::tests::access(&path).unwrap();
    assert!(
        !access.starts_with("D:P") && access.contains(";FA;;;WD)"),
        "{access}"
    );
}

#[test]
fn a_restore_ready_endpoint_is_the_reserved_socket_or_a_fresh_pipe() {
    let (_directory, vm) = vm_dir();
    let first = vm.restore_ready_endpoint().unwrap();
    let second = vm.restore_ready_endpoint().unwrap();
    if cfg!(windows) {
        for endpoint in [&first, &second] {
            assert!(is_fresh_pipe(endpoint, "nvx-restore-ready"), "{endpoint}");
        }
        assert_ne!(first, second);
        let error = fs::File::open(first.replace('/', "\\")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
    } else {
        let socket = vm.path().join("restore-ready.sock");
        assert_eq!(first, socket.into_os_string().into_string().unwrap());
        assert_eq!(second, first);
    }
}

#[test]
fn creating_and_opening_a_vm_directory_writes_no_capability_file_or_output() {
    let (directory, vm) = vm_dir();
    create_private_dir(vm.path()).unwrap();
    VmDir::open(vm.path()).unwrap();
    vm.outputs(true).unwrap();
    vm.restore_ready_endpoint().unwrap();
    assert_eq!(fs::read_dir(vm.path()).unwrap().count(), 0);
    let entries: Vec<_> = fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(entries, ["vm"]);
}
