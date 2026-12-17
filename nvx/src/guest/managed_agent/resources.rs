//! The guest's online CPUs and memory, which `APP_RESOURCES` requests report and change.
//!
//! The agent reads the possible and online CPU lists, and each CPU's online state, from a
//! writable sysfs of its own, which it mounts once below its runtime directory when the guest's
//! `/sys` is read-only, as the layered root mounts it. CPU 0 never goes offline; lowering the
//! CPU count takes CPUs offline from the highest down, and raising it brings CPUs online from the
//! lowest up, skipping the CPUs that already have the state that the request asks for. The
//! online CPU count must be between 1 and the possible CPUs inclusive, where 0 reads the state
//! without changing it. Memory totals come from `/proc/meminfo`, read after the request's
//! changes.
//!
//! A version 2 request can also add and online or offline and remove a range of the guest's
//! memory blocks, whose size the kernel reports in sysfs. Adding a missing block writes its
//! physical address to the kernel's `probe` file, and brings an offline block online with
//! `online_movable`, falling back to `online`. Removing takes the range's blocks offline from the
//! highest block down, stopping at the first failure so that the host keeps the pages of any
//! block the guest could not take offline. The agent records the memory blocks that were online
//! when it started serving version 2 requests, and refuses any request that touches one of
//! them, since they belong to the RAM that the guest booted with.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::guest::parse::{parse_decimal, parse_hexadecimal};
use crate::guest::sys::{self, Errno};
use crate::protocol::{
    APP_READY, INVALID_REQUEST, RESOURCES_FAILED, RESOURCES_VERSION_2, ResourcesMemoryAction,
    ResourcesReply, ResourcesRequest, decode_resources_request, encode_resources_reply,
};

use super::seam::System;
use super::session::Session;

/// The CPUs, below sysfs.
const CPUS: &str = "devices/system/cpu";
/// The CPU list of the CPUs that the guest can have online, below the CPUs directory.
const POSSIBLE_CPUS: &str = "possible";
/// The CPU list of the CPUs that are online, below the CPUs directory.
const ONLINE_CPUS: &str = "online";
/// The state of a CPU, `1` or `0`, in the CPU's directory.
const CPU_ONLINE: &str = "online";
/// The largest number of CPUs the agent accepts, which bounds a malformed CPU list.
const MAX_CPUS: u32 = 4096;
/// The memory blocks, below sysfs.
const MEMORY: &str = "devices/system/memory";
/// The memory block size, which the kernel writes in hexadecimal, in the memory directory.
const BLOCK_SIZE_FILE: &str = "block_size_bytes";
/// The file to which a physical address is written to add the memory block that starts at it.
const PROBE_FILE: &str = "probe";
/// The prefix of the name of a memory block's directory, which the block's number follows.
const MEMORY_BLOCK_PREFIX: &str = "memory";
/// The state of a memory block, such as `online` or `offline`, in the block's directory.
const STATE_FILE: &str = "state";
/// The prefix of a memory block state that is online, whether `online`, `online_movable`, or
/// `online_kernel`.
const ONLINE_STATE_PREFIX: &[u8] = b"online";

/// The memory blocks that were online when the agent first served a version 2 request, which no
/// request may change, since they belong to the RAM that the guest booted with.
#[derive(Debug, Default)]
pub(crate) struct BootMemory {
    /// The boot blocks that were online, once a version 2 request recorded them.
    blocks: Option<BTreeSet<u64>>,
}

impl BootMemory {
    /// Returns the boot blocks that were online, recording them from the kernel's memory
    /// directory `directory` on the first call.
    fn blocks(
        &mut self,
        system: &mut impl System,
        directory: &Path,
    ) -> Result<&BTreeSet<u64>, ResourceError> {
        if self.blocks.is_none() {
            let mut blocks = BTreeSet::new();
            for block in memory_blocks(directory)? {
                match read_memory_state(system, directory, block) {
                    Ok(state) if is_online(&state) => {
                        blocks.insert(block);
                    }
                    Ok(_) | Err(Errno::ENOENT) => {}
                    Err(error) => return Err(ResourceError::Failed(error)),
                }
            }
            self.blocks = Some(blocks);
        }
        Ok(self
            .blocks
            .as_ref()
            .expect("the boot blocks were just recorded"))
    }
}

/// Why a resources request did not produce a state.
#[derive(Debug)]
enum ResourceError {
    /// The request asks for something the guest cannot do, such as more CPUs than possible or a
    /// memory range that is misaligned or touches the guest's boot memory.
    Invalid,
    /// Reading or writing the guest's state failed with this error number.
    Failed(Errno),
    /// Taking memory blocks offline stopped after `processed` blocks, with the error that stopped
    /// it. The blocks above the failed block are offline; the failed block and those below it
    /// stay as they were.
    RemoveFailed {
        /// The error number.
        error: Errno,
        /// The number of blocks, from the highest down, that were taken offline before the
        /// failure.
        processed: u64,
    },
}

/// Decodes and serves the `APP_RESOURCES` request of `request_id`, sending its reply on
/// `session`.
pub(crate) fn serve(
    system: &mut impl System,
    session: &mut Session,
    boot_memory: &mut BootMemory,
    request_id: u64,
    payload: &[u8],
) -> Result<(), Errno> {
    let Ok(request) = decode_resources_request(payload) else {
        return session.send_error(request_id, Errno::EINVAL as i32, INVALID_REQUEST);
    };
    match apply(system, boot_memory, request) {
        Ok(reply) => {
            let reply = encode_resources_reply(&reply);
            session.send_app(APP_READY, request_id, 0, &reply)
        }
        Err(ResourceError::Invalid) => {
            session.send_error(request_id, Errno::EINVAL as i32, INVALID_REQUEST)
        }
        Err(ResourceError::Failed(error)) => {
            session.send_error(request_id, error as i32, RESOURCES_FAILED)
        }
        Err(ResourceError::RemoveFailed { error, processed }) => session.send_error(
            request_id,
            error as i32,
            &format!("{RESOURCES_FAILED}:{processed}"),
        ),
    }
}

/// Reads the guest's resources, brings the first `online_cpus` possible CPUs online when it is
/// not zero, applies the memory change of a version 2 request, and returns the state.
fn apply(
    system: &mut impl System,
    boot_memory: &mut BootMemory,
    request: ResourcesRequest,
) -> Result<ResourcesReply, ResourceError> {
    let root = system.writable_sysfs().map_err(ResourceError::Failed)?;
    let directory = root.join(CPUS);
    let possible = read_cpu_list(system, &directory.join(POSSIBLE_CPUS))?;
    let possible_cpus =
        u32::try_from(possible.len()).map_err(|_| ResourceError::Failed(Errno::EIO))?;
    if request.online_cpus > possible_cpus {
        return Err(ResourceError::Invalid);
    }
    let online = read_cpu_list(system, &directory.join(ONLINE_CPUS))?;
    let online_reported =
        u32::try_from(online.len()).map_err(|_| ResourceError::Failed(Errno::EIO))?;

    let mut memory = None;
    if request.version == RESOURCES_VERSION_2 {
        let memory_directory = root.join(MEMORY);
        let block_size = read_block_size(system, &memory_directory)?;
        let (first, end) =
            memory_block_range(request.memory_base, request.memory_size, block_size)?;
        if request.memory_action.is_some() {
            let boot = boot_memory.blocks(system, &memory_directory)?;
            if boot.range(first..end).next().is_some() {
                return Err(ResourceError::Invalid);
            }
        }
        memory = Some((block_size, memory_directory, first, end));
    }

    if request.online_cpus != 0 {
        for (index, &cpu) in possible.iter().enumerate().rev() {
            if index >= request.online_cpus as usize
                && cpu != 0
                && online.binary_search(&cpu).is_ok()
            {
                write_cpu(system, &directory, cpu, b"0\n")?;
            }
        }
        for (index, &cpu) in possible.iter().enumerate() {
            if index < request.online_cpus as usize
                && cpu != 0
                && online.binary_search(&cpu).is_err()
            {
                write_cpu(system, &directory, cpu, b"1\n")?;
            }
        }
    }

    if let Some((block_size, memory_directory, first, end)) = &memory {
        match request.memory_action {
            Some(ResourcesMemoryAction::Add) => {
                for block in *first..*end {
                    add_memory_block(system, memory_directory, *block_size, block)?;
                }
            }
            Some(ResourcesMemoryAction::Remove) => {
                remove_memory_blocks(system, memory_directory, *first, *end)?;
            }
            None => {}
        }
    }

    let meminfo = system.paths().proc_meminfo.clone();
    let (mem_total_kib, mem_available_kib) = read_meminfo(system, &meminfo)?;

    let (memory_block_size, hotplugged_blocks_online) =
        if let Some((block_size, memory_directory, _, _)) = &memory {
            let boot = boot_memory.blocks(system, memory_directory)?;
            let online = online_hotplugged_blocks(system, memory_directory, boot)?;
            (Some(*block_size), Some(online))
        } else {
            (None, None)
        };
    Ok(ResourcesReply {
        online_cpus: if request.online_cpus == 0 {
            online_reported
        } else {
            request.online_cpus
        },
        possible_cpus,
        mem_total_kib,
        mem_available_kib,
        memory_block_size,
        hotplugged_blocks_online,
    })
}

/// Reads the kernel's memory block size, in bytes, from the memory directory `directory`.
fn read_block_size(system: &mut impl System, directory: &Path) -> Result<u64, ResourceError> {
    let text = system
        .read_file(&directory.join(BLOCK_SIZE_FILE))
        .map_err(ResourceError::Failed)?;
    let text = text.strip_suffix(b"\n").unwrap_or(&text);
    parse_hexadecimal(text)
        .filter(|&size| size != 0)
        .ok_or(ResourceError::Failed(Errno::EIO))
}

/// Checks that `base` and `size` are multiples of `block_size` and that the range does not
/// overflow, and returns its first block and the block after its last.
fn memory_block_range(base: u64, size: u64, block_size: u64) -> Result<(u64, u64), ResourceError> {
    if !base.is_multiple_of(block_size) || !size.is_multiple_of(block_size) {
        return Err(ResourceError::Invalid);
    }
    let end = base.checked_add(size).ok_or(ResourceError::Invalid)?;
    Ok((base / block_size, end / block_size))
}

/// Returns the numbers of the memory blocks that the memory directory `directory` holds.
fn memory_blocks(directory: &Path) -> Result<BTreeSet<u64>, ResourceError> {
    let entries =
        fs::read_dir(directory).map_err(|error| ResourceError::Failed(sys::errno_of(&error)))?;
    let mut blocks = BTreeSet::new();
    for entry in entries {
        let entry = entry.map_err(|error| ResourceError::Failed(sys::errno_of(&error)))?;
        let name = entry.file_name();
        if let Some(block) = name
            .as_os_str()
            .as_bytes()
            .strip_prefix(MEMORY_BLOCK_PREFIX.as_bytes())
            .and_then(parse_decimal)
        {
            blocks.insert(block);
        }
    }
    Ok(blocks)
}

/// Reads the state of the memory block `block` in `directory`.
fn read_memory_state(
    system: &mut impl System,
    directory: &Path,
    block: u64,
) -> Result<Vec<u8>, Errno> {
    let path = directory
        .join(format!("{MEMORY_BLOCK_PREFIX}{block}"))
        .join(STATE_FILE);
    system.read_file(&path)
}

/// Returns whether the memory block state `state` is online: `online`, `online_movable`, or
/// `online_kernel`.
fn is_online(state: &[u8]) -> bool {
    state
        .strip_suffix(b"\n")
        .unwrap_or(state)
        .starts_with(ONLINE_STATE_PREFIX)
}

/// Adds the memory block `block` of `block_size` bytes from `directory`: probes it if the kernel
/// does not have it, then onlines it with `online_movable`, falling back to `online` if that
/// fails. A block that is already online is left alone.
fn add_memory_block(
    system: &mut impl System,
    directory: &Path,
    block_size: u64,
    block: u64,
) -> Result<(), ResourceError> {
    let address = block
        .checked_mul(block_size)
        .ok_or(ResourceError::Invalid)?;
    let state_path = directory
        .join(format!("{MEMORY_BLOCK_PREFIX}{block}"))
        .join(STATE_FILE);
    let state = match system.read_file(&state_path) {
        Ok(state) => state,
        Err(Errno::ENOENT) => {
            system
                .write_file(
                    &directory.join(PROBE_FILE),
                    format!("{address:#x}\n").as_bytes(),
                )
                .map_err(ResourceError::Failed)?;
            system
                .read_file(&state_path)
                .map_err(ResourceError::Failed)?
        }
        Err(error) => return Err(ResourceError::Failed(error)),
    };
    if !is_online(&state)
        && system.write_file(&state_path, b"online_movable\n").is_err()
        && let Err(error) = system.write_file(&state_path, b"online\n")
    {
        return Err(ResourceError::Failed(error));
    }
    Ok(())
}

/// Takes the memory blocks from `first` up to `end` offline from the highest down, stopping at
/// the first failure and reporting how many blocks were taken offline before it.
fn remove_memory_blocks(
    system: &mut impl System,
    directory: &Path,
    first: u64,
    end: u64,
) -> Result<(), ResourceError> {
    for (processed, block) in (first..end).rev().enumerate() {
        let path = directory
            .join(format!("{MEMORY_BLOCK_PREFIX}{block}"))
            .join(STATE_FILE);
        if let Err(error) = system.write_file(&path, b"offline\n") {
            return Err(ResourceError::RemoveFailed {
                error,
                processed: processed as u64,
            });
        }
    }
    Ok(())
}

/// Returns the number of the guest's memory blocks that are online beyond the boot blocks.
fn online_hotplugged_blocks(
    system: &mut impl System,
    directory: &Path,
    boot: &BTreeSet<u64>,
) -> Result<u32, ResourceError> {
    let mut online = 0_u32;
    for block in memory_blocks(directory)? {
        if boot.contains(&block) {
            continue;
        }
        match read_memory_state(system, directory, block) {
            Ok(state) if is_online(&state) => {
                online = online
                    .checked_add(1)
                    .ok_or(ResourceError::Failed(Errno::EIO))?;
            }
            Ok(_) | Err(Errno::ENOENT) => {}
            Err(error) => return Err(ResourceError::Failed(error)),
        }
    }
    Ok(online)
}

/// Reads and parses the CPU list at `path`.
fn read_cpu_list(system: &mut impl System, path: &Path) -> Result<Vec<u32>, ResourceError> {
    let text = system.read_file(path).map_err(ResourceError::Failed)?;
    parse_cpu_list(&text).ok_or(ResourceError::Failed(Errno::EIO))
}

/// Parses a kernel CPU list, such as `0-7` or `0,2-3`, into ascending CPU numbers.
fn parse_cpu_list(text: &[u8]) -> Option<Vec<u32>> {
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    if text.is_empty() {
        return None;
    }
    let mut cpus = Vec::new();
    for part in text.split(|&byte| byte == b',') {
        let (first, last) = match part.iter().position(|&byte| byte == b'-') {
            Some(dash) => {
                let first = parse_decimal(&part[..dash])?;
                let last = parse_decimal(&part[dash + 1..])?;
                if first > last {
                    return None;
                }
                (first, last)
            }
            None => {
                let cpu = parse_decimal(part)?;
                (cpu, cpu)
            }
        };
        if last > u64::from(MAX_CPUS) {
            return None;
        }
        for cpu in first..=last {
            let cpu = u32::try_from(cpu).ok()?;
            if cpus.last().is_some_and(|&previous| cpu <= previous) {
                return None;
            }
            cpus.push(cpu);
            if cpus.len() > MAX_CPUS as usize {
                return None;
            }
        }
    }
    Some(cpus)
}

/// Reads `/proc/meminfo` at `path`, and returns its total and available memory in KiB.
fn read_meminfo(system: &mut impl System, path: &Path) -> Result<(u64, u64), ResourceError> {
    let text = system.read_file(path).map_err(ResourceError::Failed)?;
    parse_meminfo(&text).ok_or(ResourceError::Failed(Errno::EIO))
}

/// Returns the total and available memory of `meminfo`, in KiB.
fn parse_meminfo(text: &[u8]) -> Option<(u64, u64)> {
    let mut total = None;
    let mut available = None;
    for line in text.split(|&byte| byte == b'\n') {
        if let Some(value) = line.strip_prefix(b"MemTotal:") {
            total = parse_meminfo_kib(value);
        } else if let Some(value) = line.strip_prefix(b"MemAvailable:") {
            available = parse_meminfo_kib(value);
        }
    }
    Some((total?, available?))
}

/// Parses the `<number> kB` that follows a `/proc/meminfo` key.
fn parse_meminfo_kib(value: &[u8]) -> Option<u64> {
    let mut fields = value
        .split(|byte: &u8| byte.is_ascii_whitespace())
        .filter(|field| !field.is_empty());
    let number = fields.next()?;
    let unit = fields.next()?;
    if unit != b"kB" || fields.next().is_some() {
        return None;
    }
    parse_decimal(number)
}

/// Writes `value` to the online file of `cpu`, below the CPUs directory `directory`.
fn write_cpu(
    system: &mut impl System,
    directory: &Path,
    cpu: u32,
    value: &[u8],
) -> Result<(), ResourceError> {
    let path = directory.join(format!("cpu{cpu}")).join(CPU_ONLINE);
    system
        .write_file(&path, value)
        .map_err(ResourceError::Failed)
}

#[cfg(test)]
pub(crate) mod tests;
