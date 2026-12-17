use std::fs;
use std::path::Path;

use super::super::seam::Paths;
use super::super::seam::tests::TestSystem;
use super::*;

/// The memory block size of the tests' fake sysfs, 128 MiB.
pub(crate) const BLOCK: u64 = 128 << 20;
/// The first memory block past the tests' boot memory, at 2 GiB.
pub(crate) const BASE: u64 = 0x8000_0000;

/// Creates a fake sysfs below `root` with the CPU lists `possible` and `online`, each CPU of
/// `states` with its online file, and a `/proc/meminfo` with 128 MiB total and 64 MiB available.
pub(crate) fn fixture(
    root: &Path,
    possible: &str,
    online: &str,
    states: &[(u32, &str)],
) -> TestSystem {
    let directory = root.join("sys/devices/system/cpu");
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join("possible"), format!("{possible}\n")).unwrap();
    fs::write(directory.join("online"), format!("{online}\n")).unwrap();
    for &(cpu, state) in states {
        let cpu_directory = directory.join(format!("cpu{cpu}"));
        fs::create_dir_all(&cpu_directory).unwrap();
        fs::write(cpu_directory.join("online"), format!("{state}\n")).unwrap();
    }
    let meminfo = root.join("proc/meminfo");
    fs::create_dir_all(meminfo.parent().unwrap()).unwrap();
    fs::write(
        &meminfo,
        b"MemTotal:       131072 kB\nMemAvailable:    65536 kB\n",
    )
    .unwrap();
    TestSystem::new(Paths {
        resources_sysfs: root.join("sys"),
        proc_meminfo: meminfo,
        ..Paths::default()
    })
}

/// Creates the fake memory block directory in the fake sysfs below `root`, with a 128-MiB block
/// size, an empty probe file, and each block of `blocks` with its state.
pub(crate) fn memory_fixture(root: &Path, blocks: &[(u64, &str)]) {
    let directory = root.join("sys/devices/system/memory");
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join("block_size_bytes"), b"8000000\n").unwrap();
    fs::write(directory.join("probe"), b"").unwrap();
    for &(block, state) in blocks {
        let block_directory = directory.join(format!("memory{block}"));
        fs::create_dir_all(&block_directory).unwrap();
        fs::write(block_directory.join("state"), format!("{state}\n")).unwrap();
    }
}

/// Returns the online file contents of `cpu` in the fake sysfs below `root`.
pub(crate) fn online_state(root: &Path, cpu: u32) -> String {
    fs::read_to_string(
        root.join("sys/devices/system/cpu")
            .join(format!("cpu{cpu}"))
            .join("online"),
    )
    .unwrap()
}

/// Returns the state of memory block `block` in the fake sysfs below `root`.
fn memory_state(root: &Path, block: u64) -> String {
    fs::read_to_string(
        root.join("sys/devices/system/memory")
            .join(format!("memory{block}"))
            .join("state"),
    )
    .unwrap()
    .trim()
    .to_owned()
}

/// Returns a version 1 resources request asking for `online_cpus` CPUs.
fn version_one(online_cpus: u32) -> ResourcesRequest {
    ResourcesRequest {
        version: 1,
        online_cpus,
        memory_base: 0,
        memory_size: 0,
        memory_action: None,
    }
}

/// Returns a version 2 resources request changing `online_cpus` CPUs and the memory range
/// `[base, base + size)` with `action`.
fn version_two(
    online_cpus: u32,
    base: u64,
    size: u64,
    action: Option<ResourcesMemoryAction>,
) -> ResourcesRequest {
    ResourcesRequest {
        version: RESOURCES_VERSION_2,
        online_cpus,
        memory_base: base,
        memory_size: size,
        memory_action: action,
    }
}

/// Applies the version 1 request for `online_cpus` CPUs with fresh boot memory.
fn apply_version_one(
    system: &mut impl System,
    online_cpus: u32,
) -> Result<ResourcesReply, ResourceError> {
    apply(system, &mut BootMemory::default(), version_one(online_cpus))
}

#[test]
fn cpu_lists_and_meminfo_parse_their_kernel_text() {
    assert_eq!(parse_cpu_list(b"0\n"), Some(vec![0]));
    assert_eq!(parse_cpu_list(b"0-3\n"), Some(vec![0, 1, 2, 3]));
    assert_eq!(parse_cpu_list(b"0,2-3"), Some(vec![0, 2, 3]));
    for text in [
        b"".as_slice(),
        b"\n",
        b"0-",
        b"-1",
        b"3-1",
        b"0-1,2,1",
        b"1,1",
        b"0 1",
        b"0-4097",
        b"0,",
    ] {
        assert_eq!(parse_cpu_list(text), None, "{text:?}");
    }
    assert_eq!(
        parse_meminfo(b"MemTotal:       131072 kB\nMemAvailable:    65536 kB\n"),
        Some((131_072, 65_536))
    );
    assert_eq!(
        parse_meminfo(b"MemTotal: 1 kB\nMemAvailable: 2 kB\n"),
        Some((1, 2))
    );
    for text in [
        b"".as_slice(),
        b"MemTotal: 1 kB\n",
        b"MemTotal: 1 MB\nMemAvailable: 2 kB\n",
        b"MemTotal: x kB\nMemAvailable: 2 kB\n",
    ] {
        assert_eq!(parse_meminfo(text), None, "{text:?}");
    }
}

#[test]
fn the_reply_reports_memory_read_after_the_request_changes() {
    let temporary = tempfile::tempdir().unwrap();
    let mut system = fixture(
        temporary.path(),
        "0-3",
        "0-3",
        &[(1, "1"), (2, "1"), (3, "1")],
    );
    let meminfo = temporary.path().join("proc/meminfo");
    let updated = meminfo.clone();
    system.after_write = Some(Box::new(move |path, _| {
        if path.ends_with("cpu1/online") {
            fs::write(
                &updated,
                b"MemTotal:       262144 kB\nMemAvailable:   131072 kB\n",
            )
            .unwrap();
        }
    }));
    let reply = apply_version_one(&mut system, 1).unwrap();
    assert_eq!(reply.mem_total_kib, 262_144);
    assert_eq!(reply.mem_available_kib, 131_072);
}

#[test]
fn a_read_only_request_reports_the_online_and_possible_cpus_and_memory() {
    let temporary = tempfile::tempdir().unwrap();
    let mut system = fixture(temporary.path(), "0-7", "0-2", &[(1, "1"), (2, "1")]);
    assert_eq!(
        apply_version_one(&mut system, 0).unwrap(),
        ResourcesReply {
            online_cpus: 3,
            possible_cpus: 8,
            mem_total_kib: 131_072,
            mem_available_kib: 65_536,
            memory_block_size: None,
            hotplugged_blocks_online: None,
        }
    );
}

#[test]
fn lowering_takes_cpus_offline_from_the_highest_down_and_raises_from_the_lowest_up() {
    let temporary = tempfile::tempdir().unwrap();
    // CPU 0 has no online file, as on Linux, and is never written.
    let mut system = fixture(
        temporary.path(),
        "0-3",
        "0-3",
        &[(1, "1"), (2, "1"), (3, "1")],
    );
    assert_eq!(apply_version_one(&mut system, 1).unwrap().online_cpus, 1);
    assert_eq!(online_state(temporary.path(), 1), "0\n");
    assert_eq!(online_state(temporary.path(), 2), "0\n");
    assert_eq!(online_state(temporary.path(), 3), "0\n");

    let mut system = fixture(
        temporary.path(),
        "0-3",
        "0-3",
        &[(1, "1"), (2, "1"), (3, "1")],
    );
    assert_eq!(apply_version_one(&mut system, 3).unwrap().online_cpus, 3);
    assert_eq!(online_state(temporary.path(), 1), "1\n");
    assert_eq!(online_state(temporary.path(), 2), "1\n");
    assert_eq!(online_state(temporary.path(), 3), "0\n");
}

#[test]
fn cpus_already_in_their_target_state_are_skipped() {
    let temporary = tempfile::tempdir().unwrap();
    // The online list already includes CPU 1, whose online file is absent: the agent must not
    // write it. Raising to three brings only CPU 2 online; CPU 3, which the online list does
    // not name, is past the target and is left as it is.
    let mut system = fixture(
        temporary.path(),
        "0-3",
        "0-1",
        &[(2, "0"), (3, "untouched")],
    );
    assert_eq!(apply_version_one(&mut system, 3).unwrap().online_cpus, 3);
    assert_eq!(online_state(temporary.path(), 2), "1\n");
    assert_eq!(online_state(temporary.path(), 3), "untouched\n");
}

#[test]
fn offline_happens_from_the_highest_down_and_online_from_the_lowest_up() {
    let temporary = tempfile::tempdir().unwrap();
    // Removing CPU 1's online file makes the offline of CPU 2 and CPU 3 succeed first, and the
    // offline of CPU 1 fail then: descending order changed the higher CPUs before failing.
    let mut system = fixture(temporary.path(), "0-3", "0-3", &[(2, "1"), (3, "1")]);
    assert!(matches!(
        apply_version_one(&mut system, 1),
        Err(ResourceError::Failed(Errno::ENOENT))
    ));
    assert_eq!(online_state(temporary.path(), 2), "0\n");
    assert_eq!(online_state(temporary.path(), 3), "0\n");

    // Removing CPU 2's online file makes the online of CPU 1 succeed first, and the online of
    // CPU 2 fail then: ascending order changed the lower CPU before failing.
    let temporary = tempfile::tempdir().unwrap();
    let mut system = fixture(temporary.path(), "0-3", "0", &[(1, "0"), (3, "0")]);
    assert!(matches!(
        apply_version_one(&mut system, 3),
        Err(ResourceError::Failed(Errno::ENOENT))
    ));
    assert_eq!(online_state(temporary.path(), 1), "1\n");
    assert_eq!(online_state(temporary.path(), 3), "0\n");
}

#[test]
fn requests_beyond_the_possible_cpus_are_invalid() {
    let temporary = tempfile::tempdir().unwrap();
    let mut system = fixture(
        temporary.path(),
        "0-3",
        "0-3",
        &[(1, "1"), (2, "1"), (3, "1")],
    );
    assert!(matches!(
        apply_version_one(&mut system, 5),
        Err(ResourceError::Invalid)
    ));
    assert!(matches!(
        apply_version_one(&mut system, u32::MAX),
        Err(ResourceError::Invalid)
    ));
    assert_eq!(apply_version_one(&mut system, 4).unwrap().online_cpus, 4);
    assert_eq!(apply_version_one(&mut system, 1).unwrap().online_cpus, 1);
}

#[test]
fn unreadable_or_malformed_guest_files_fail_the_request() {
    let temporary = tempfile::tempdir().unwrap();
    let mut system = fixture(temporary.path(), "0-1", "0-1", &[(1, "1")]);
    fs::write(temporary.path().join("proc/meminfo"), b"no memory\n").unwrap();
    assert!(matches!(
        apply_version_one(&mut system, 0),
        Err(ResourceError::Failed(Errno::EIO))
    ));
    fs::write(
        temporary.path().join("proc/meminfo"),
        b"MemTotal: 1 kB\nMemAvailable: 2 kB\n",
    )
    .unwrap();
    fs::write(
        temporary.path().join("sys/devices/system/cpu/possible"),
        b"bad\n",
    )
    .unwrap();
    assert!(matches!(
        apply_version_one(&mut system, 0),
        Err(ResourceError::Failed(Errno::EIO))
    ));
    fs::write(
        temporary.path().join("sys/devices/system/cpu/possible"),
        b"0-1\n",
    )
    .unwrap();
    fs::remove_file(temporary.path().join("sys/devices/system/cpu/online")).unwrap();
    assert!(matches!(
        apply_version_one(&mut system, 0),
        Err(ResourceError::Failed(Errno::ENOENT))
    ));
}

#[test]
fn adding_new_blocks_probes_them_and_brings_them_online() {
    let temporary = tempfile::tempdir().unwrap();
    let mut system = fixture(temporary.path(), "0-7", "0-2", &[(1, "1"), (2, "1")]);
    memory_fixture(temporary.path(), &[(0, "online")]);
    let mut boot = BootMemory::default();
    let reply = apply(
        &mut system,
        &mut boot,
        version_two(0, BASE, BLOCK, Some(ResourcesMemoryAction::Add)),
    )
    .unwrap();
    assert_eq!(
        reply,
        ResourcesReply {
            online_cpus: 3,
            possible_cpus: 8,
            mem_total_kib: 131_072,
            mem_available_kib: 65_536,
            memory_block_size: Some(BLOCK),
            hotplugged_blocks_online: Some(1),
        }
    );
    assert_eq!(
        fs::read_to_string(temporary.path().join("sys/devices/system/memory/probe")).unwrap(),
        "0x80000000\n"
    );
    assert_eq!(memory_state(temporary.path(), 16), "online_movable");
    assert!(boot.blocks.as_ref().unwrap().contains(&0));
    assert!(!boot.blocks.as_ref().unwrap().contains(&16));
}

#[test]
fn offline_blocks_online_movable_or_fall_back_to_online() {
    let temporary = tempfile::tempdir().unwrap();
    let mut system = fixture(temporary.path(), "0-7", "0-2", &[(1, "1"), (2, "1")]);
    memory_fixture(
        temporary.path(),
        &[(0, "online"), (16, "offline"), (17, "offline")],
    );
    let state16 = temporary
        .path()
        .join("sys/devices/system/memory/memory16/state");
    system.fail_write(state16, b"online_movable\n", Errno::EIO);
    let mut boot = BootMemory::default();
    let reply = apply(
        &mut system,
        &mut boot,
        version_two(0, BASE, 2 * BLOCK, Some(ResourcesMemoryAction::Add)),
    )
    .unwrap();
    assert_eq!(memory_state(temporary.path(), 16), "online");
    assert_eq!(memory_state(temporary.path(), 17), "online_movable");
    assert_eq!(reply.memory_block_size, Some(BLOCK));
    assert_eq!(reply.hotplugged_blocks_online, Some(2));
    assert_eq!(
        fs::read(temporary.path().join("sys/devices/system/memory/probe")).unwrap(),
        b""
    );
}

#[test]
fn adding_blocks_that_are_already_online_is_idempotent() {
    let temporary = tempfile::tempdir().unwrap();
    let mut system = fixture(temporary.path(), "0-7", "0-2", &[(1, "1"), (2, "1")]);
    memory_fixture(temporary.path(), &[(0, "online")]);
    let mut boot = BootMemory::default();
    let request = version_two(0, BASE, BLOCK, Some(ResourcesMemoryAction::Add));
    let reply = apply(&mut system, &mut boot, request).unwrap();
    assert_eq!(reply.hotplugged_blocks_online, Some(1));
    // The second request leaves an already-online block in its online state, and writes no
    // probe address.
    fs::write(
        temporary
            .path()
            .join("sys/devices/system/memory/memory16/state"),
        b"online_kernel\n",
    )
    .unwrap();
    fs::write(
        temporary.path().join("sys/devices/system/memory/probe"),
        b"",
    )
    .unwrap();
    let reply = apply(&mut system, &mut boot, request).unwrap();
    assert_eq!(memory_state(temporary.path(), 16), "online_kernel");
    assert_eq!(reply.hotplugged_blocks_online, Some(1));
    assert_eq!(
        fs::read(temporary.path().join("sys/devices/system/memory/probe")).unwrap(),
        b""
    );
}

#[test]
fn removing_blocks_goes_from_the_highest_down_and_stops_on_failure() {
    let temporary = tempfile::tempdir().unwrap();
    let mut system = fixture(temporary.path(), "0-7", "0-2", &[(1, "1"), (2, "1")]);
    memory_fixture(temporary.path(), &[(0, "online")]);
    let mut boot = BootMemory::default();
    apply(
        &mut system,
        &mut boot,
        version_two(0, BASE, 3 * BLOCK, Some(ResourcesMemoryAction::Add)),
    )
    .unwrap();
    // Block 17 is missing its state file, so taking the range offline fails there after block 18
    // was taken offline; block 16 is left alone.
    fs::remove_file(
        temporary
            .path()
            .join("sys/devices/system/memory/memory17/state"),
    )
    .unwrap();
    assert!(matches!(
        apply(
            &mut system,
            &mut boot,
            version_two(0, BASE, 3 * BLOCK, Some(ResourcesMemoryAction::Remove)),
        ),
        Err(ResourceError::RemoveFailed {
            error: Errno::ENOENT,
            processed: 1,
        })
    ));
    assert_eq!(memory_state(temporary.path(), 18), "offline");
    assert_eq!(memory_state(temporary.path(), 16), "online_movable");
}

#[test]
fn requests_touching_boot_memory_are_refused() {
    let temporary = tempfile::tempdir().unwrap();
    let mut system = fixture(temporary.path(), "0-7", "0-2", &[(1, "1"), (2, "1")]);
    memory_fixture(temporary.path(), &[(0, "online")]);
    let mut boot = BootMemory::default();
    for action in [ResourcesMemoryAction::Add, ResourcesMemoryAction::Remove] {
        assert!(matches!(
            apply(
                &mut system,
                &mut boot,
                version_two(0, 0, BLOCK, Some(action)),
            ),
            Err(ResourceError::Invalid)
        ));
        assert!(matches!(
            apply(
                &mut system,
                &mut boot,
                version_two(0, 0, 2 * BLOCK, Some(action)),
            ),
            Err(ResourceError::Invalid)
        ));
    }
    assert_eq!(memory_state(temporary.path(), 0), "online");
    assert_eq!(
        fs::read(temporary.path().join("sys/devices/system/memory/probe")).unwrap(),
        b""
    );
}

#[test]
fn misaligned_or_overflowing_memory_ranges_are_invalid() {
    let temporary = tempfile::tempdir().unwrap();
    let mut system = fixture(temporary.path(), "0-7", "0-2", &[(1, "1"), (2, "1")]);
    memory_fixture(temporary.path(), &[(0, "online")]);
    let mut boot = BootMemory::default();
    for (base, size) in [
        (BASE + 1, BLOCK),
        (BASE, BLOCK + 1),
        (!(BLOCK - 1), BLOCK),
        (BASE, !(BLOCK - 1)),
    ] {
        assert!(
            matches!(
                apply(
                    &mut system,
                    &mut boot,
                    version_two(0, base, size, Some(ResourcesMemoryAction::Add)),
                ),
                Err(ResourceError::Invalid)
            ),
            "{base:#x} {size:#x}"
        );
    }
    // A version 2 request without a memory action still reports the memory block size and the
    // hotplugged block count.
    let reply = apply(&mut system, &mut boot, version_two(0, 0, 0, None)).unwrap();
    assert_eq!(reply.memory_block_size, Some(BLOCK));
    assert_eq!(reply.hotplugged_blocks_online, Some(0));
}
