//! Application frames (magic `NVXC`), which outer data records carry between the host client and
//! the guest agent.
//!
//! A frame is a 24-byte header (the magic, the version, the frame kind, two zero flags bytes, the
//! request ID, a status, and the payload length) followed by the payload. Responses repeat the ID
//! of their request. `v2` holds version 2, NVXC's only version, which carries every control path
//! and streams an execution's standard input, output and error. This module holds the codes of
//! its kinds and its error categories, with which NVX's guest agents and the fake OpenVMM serve
//! it, the payloads of the capture, resources, and service requests, and the activation record
//! that NVX's host hands a restored clone in its restore packet.

#[cfg(any(
    feature = "agent",
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
use super::array;
#[cfg(any(
    feature = "agent",
    feature = "cli",
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
use super::{ProtocolError, violation};
#[cfg(any(
    feature = "cli",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
use crate::guest_restore::GuestRestoreRecord;

#[cfg(any(
    feature = "cli",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
use self::workload::{WORKLOAD_IDS, WorkloadIdentity};

/// Shared identity data.
#[cfg(any(
    feature = "cli",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) mod workload {
    use std::ops::RangeInclusive;

    /// The user and group IDs that a workload may run as: not root, and not `-1` as `(uid_t)-1`
    /// and `(gid_t)-1`, which `setresuid` and `setresgid` read as "leave unchanged", so that
    /// accepting it would leave the workload's user or group root's.
    pub(crate) const WORKLOAD_IDS: RangeInclusive<u32> = 1..=u32::MAX - 1;

    /// The identity that workloads run as: a user and group ID in [`WORKLOAD_IDS`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct WorkloadIdentity {
        /// User ID.
        pub(crate) uid: u32,
        /// Primary group ID.
        pub(crate) gid: u32,
        /// Whether the guest creates an account for the IDs if its image lacks a usable one,
        /// replacing an image account for the UID whose primary group or home does not fit.
        pub(crate) create_account: bool,
    }
}

#[cfg(any(
    feature = "agent",
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) mod v2;

/// Length of an application frame header.
#[cfg(any(
    feature = "agent",
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const APP_HEADER_LEN: usize = 24;

/// Request that the guest agent acknowledge readiness with [`APP_READY`].
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const APP_PING: u8 = 1;
/// Request that the guest agent run a workload; the payload is an `EXEC` payload.
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const APP_EXEC: u8 = 2;
/// Request that the guest agent shut the VM down, which it acknowledges with [`APP_STOPPED`].
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const APP_STOP: u8 = 3;
/// Request that the guest agent terminate the workload of the request with the frame's ID.
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const APP_CANCEL: u8 = 4;
/// Request that the guest agent mount entries of the host mapping table; the payload is a `MAPS`
/// payload.
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const APP_MAPS: u8 = 6;
/// Request that nvx-init capture the VM after optionally killing its executions.
#[cfg(all(feature = "guest", target_os = "linux", target_arch = "x86_64"))]
pub(crate) const APP_CAPTURE: u8 = 7;
/// Request that the guest agent report the guest's resources, and optionally change how many of
/// its CPUs are online; the payload is a `RESOURCES` payload. Kind 5 stays unassigned.
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const APP_RESOURCES: u8 = 8;
/// Request that the guest agent start, stop, list, or read the log of a background service; the
/// payload is a `SERVICE` payload. Kind 9 and 10 are version 2's `STDIN` and `STDIN_END`, so the
/// next free request kind is 11.
#[cfg(any(
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const APP_SERVICE: u8 = 11;
/// Response that acknowledges a request.
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const APP_READY: u8 = 0x81;
/// Response that carries a chunk of a workload's standard output.
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const APP_STDOUT: u8 = 0x82;
/// Response that carries a chunk of a workload's standard error.
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const APP_STDERR: u8 = 0x83;
/// Response that ends a workload: the status is its exit status, and the payload how it ended,
/// as [`v2::Outcome`] names it.
#[cfg(all(feature = "guest", target_os = "linux", target_arch = "x86_64"))]
pub(crate) const APP_EXIT: u8 = 0x84;
/// Response that acknowledges [`APP_STOP`].
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const APP_STOPPED: u8 = 0x85;
/// Response that refuses a request: the status is an error number, and the payload an error
/// category such as [`LAUNCH_FAILED`].
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const APP_ERROR: u8 = 0xff;

/// Error category with which a guest agent refuses a request kind that it does not know, or one
/// that its state does not take.
#[cfg(any(
    feature = "cli",
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const UNSUPPORTED_OPERATION: &[u8] = b"unsupported-operation";
/// Error category with which a guest agent refuses a malformed request.
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const INVALID_REQUEST: &str = "invalid-request";
/// Error category with which a guest agent refuses a request while a workload runs.
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const BUSY: &str = "busy";
/// Error category with which a guest agent reports a workload that it could not launch.
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const LAUNCH_FAILED: &str = "launch-failed";
/// Error category with which a guest agent reports a working directory that the workload cannot
/// enter. The status is the guest's error number, and nothing of the workload ran.
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const CWD_FAILED: &str = "cwd-failed";
/// Error category with which a guest agent refuses a workload until it has applied every host
/// mapping that the kernel command line announced.
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const MAPPINGS_INCOMPLETE: &str = "mappings-incomplete";
/// Error category with which a guest agent reports a host mapping that it could not apply. The
/// status is the guest's error number.
#[cfg(any(
    feature = "agent",
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const MAPPING_FAILED: &str = "mapping-failed";
/// Error category with which a guest agent reports that it could not change the guest's online
/// CPUs or memory or read its resources. The status is the guest's error number; the state may
/// have changed partially, and a later read reports it. A memory removal that stopped after
/// `blocks` blocks appends `:<blocks>` to the category.
#[cfg(all(feature = "guest", target_os = "linux", target_arch = "x86_64"))]
pub(crate) const RESOURCES_FAILED: &str = "resources-failed";
/// Error category with which a guest agent refuses a service name that a running service has.
#[cfg(any(
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_EXISTS: &str = "service-exists";
/// Error category with which a guest agent refuses a service beyond its limit of
/// [`SERVICE_MAX_SERVICES`] services.
#[cfg(any(
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_LIMIT: &str = "service-limit";
/// Error category with which a guest agent reports that no service has the requested name.
#[cfg(any(
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_NOT_FOUND: &str = "service-not-found";
/// Error category with which a guest agent reports that it could not start or supervise a
/// service. The status is the guest's error number.
#[cfg(any(
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_FAILED: &str = "service-failed";
/// Error category with which a guest agent refuses a capture while a service runs.
#[cfg(any(
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_RUNNING: &str = "service-running";

/// Decoded application frame.
#[cfg(all(feature = "guest", target_os = "linux", target_arch = "x86_64"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AppFrame<'a> {
    /// One of the `APP_*` frame kinds.
    pub(crate) kind: u8,
    /// ID of the request, which its responses repeat.
    pub(crate) request_id: u64,
    /// Status of a response; zero in requests.
    pub(crate) status: i32,
    /// Payload that follows the header.
    pub(crate) payload: &'a [u8],
}

/// Encodes the capture request's flag as one byte, 0 or 1.
#[cfg(feature = "cli")]
pub(crate) fn encode_capture_payload(kill_executions: bool) -> [u8; 1] {
    [u8::from(kill_executions)]
}

/// Decodes the capture request's sole kill-executions flag.
#[cfg(all(feature = "guest", target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn decode_capture_payload(payload: &[u8]) -> Result<bool, ProtocolError> {
    match payload {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(violation(
            "the capture request must contain one kill-executions flag",
        )),
    }
}

/// Version 1 of the resources request and reply payloads, whose request carries only the online
/// CPUs and whose reply adds the possible CPUs and memory.
#[cfg(any(
    feature = "agent",
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const RESOURCES_VERSION_1: u16 = 1;

/// Version 2 of the resources request and reply payloads, which adds a memory change to the
/// request and the memory block size and count of hotplugged online blocks to the reply.
#[cfg(any(
    feature = "agent",
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const RESOURCES_VERSION_2: u16 = 2;

/// Length in bytes of a version 1 resources request payload: the version, the flags, and the
/// online CPUs.
#[cfg(any(
    feature = "agent",
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const RESOURCES_REQUEST_LEN: usize = 8;

/// Length in bytes of a version 2 resources request payload: version 1's fields, a memory base
/// and size, a memory action, and reserved bytes.
#[cfg(any(
    feature = "agent",
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const RESOURCES_REQUEST_V2_LEN: usize = 32;

/// Length in bytes of a version 1 resources reply payload: the version, the flags, the online and
/// possible CPUs, and the total and available memory.
#[cfg(any(
    feature = "agent",
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const RESOURCES_REPLY_LEN: usize = 28;

/// Length in bytes of a version 2 resources reply payload, which appends the guest's memory block
/// size and the number of online blocks beyond the boot memory.
#[cfg(any(
    feature = "agent",
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const RESOURCES_REPLY_V2_LEN: usize = 40;

/// The memory change that a version 2 resources request asks for.
#[cfg(any(
    feature = "agent",
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResourcesMemoryAction {
    /// Add the blocks of the range and bring them online.
    Add,
    /// Take the blocks of the range offline and remove them.
    Remove,
}

/// A decoded resources request.
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResourcesRequest {
    /// The payload version, 1 or 2.
    pub(crate) version: u16,
    /// The online CPUs requested, where zero reads the resources without changing them.
    pub(crate) online_cpus: u32,
    /// The first guest physical address of the memory range, zero for version 1 and for a
    /// version 2 request without a memory action.
    pub(crate) memory_base: u64,
    /// The length of the memory range in bytes, zero for version 1 and for a version 2 request
    /// without a memory action.
    pub(crate) memory_size: u64,
    /// The memory action of a version 2 request, or `None`.
    pub(crate) memory_action: Option<ResourcesMemoryAction>,
}

/// The guest's resources that a successful `APP_RESOURCES` request reports.
#[cfg(any(
    feature = "agent",
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResourcesReply {
    /// The number of CPUs that are online now.
    pub(crate) online_cpus: u32,
    /// The number of CPUs that the guest can have online.
    pub(crate) possible_cpus: u32,
    /// The guest's total memory, in KiB.
    pub(crate) mem_total_kib: u64,
    /// The guest's available memory, in KiB.
    pub(crate) mem_available_kib: u64,
    /// The guest's memory block size, in bytes, in a version 2 reply.
    pub(crate) memory_block_size: Option<u64>,
    /// The number of online memory blocks beyond the guest's boot memory, in a version 2 reply.
    pub(crate) hotplugged_blocks_online: Option<u32>,
}

/// Positions of the fields of the resources payloads, which the payload codecs share.
#[cfg(any(
    feature = "agent",
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
mod resources_field {
    use std::ops::Range;

    /// Bytes of the payload version, a little-endian `u16`.
    pub(super) const VERSION: Range<usize> = 0..2;
    /// Bytes of the payload flags, a little-endian `u16` that must be zero.
    pub(super) const FLAGS: Range<usize> = 2..4;
    /// Bytes of the online CPUs, a little-endian `u32`.
    pub(super) const ONLINE_CPUS: Range<usize> = 4..8;
    /// Bytes of the possible CPUs of a reply, a little-endian `u32`.
    pub(super) const POSSIBLE_CPUS: Range<usize> = 8..12;
    /// Bytes of the total memory of a reply, a little-endian `u64` in KiB.
    pub(super) const MEM_TOTAL_KIB: Range<usize> = 12..20;
    /// Bytes of the available memory of a reply, a little-endian `u64` in KiB.
    pub(super) const MEM_AVAILABLE_KIB: Range<usize> = 20..28;
    /// Bytes of the memory base of a version 2 request, a little-endian `u64` guest physical
    /// address.
    pub(super) const MEMORY_BASE: Range<usize> = 8..16;
    /// Bytes of the memory size of a version 2 request, a little-endian `u64` in bytes.
    pub(super) const MEMORY_SIZE: Range<usize> = 16..24;
    /// Byte of the memory action of a version 2 request: 0 none, 1 add and online, 2 offline and
    /// remove.
    pub(super) const MEMORY_ACTION: usize = 24;
    /// Bytes of the reserved fields of a version 2 request, which must be zero.
    pub(super) const MEMORY_RESERVED: Range<usize> = 25..32;
    /// Bytes of the memory block size of a version 2 reply, a little-endian `u64` in bytes.
    pub(super) const MEMORY_BLOCK_SIZE: Range<usize> = 28..36;
    /// Bytes of the count of hotplugged online blocks of a version 2 reply, a little-endian `u32`.
    pub(super) const HOTPLUGGED_BLOCKS_ONLINE: Range<usize> = 36..40;
}

// The fields tile the request and reply in order, and each range holds exactly the bytes of its
// field's type, so that the payloads' slices and `array`'s copies always fit.
#[cfg(any(
    feature = "agent",
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
const _: () = {
    assert!(resources_field::VERSION.start == 0);
    assert!(resources_field::VERSION.end == resources_field::FLAGS.start);
    assert!(resources_field::FLAGS.end == resources_field::ONLINE_CPUS.start);
    assert!(resources_field::ONLINE_CPUS.end == RESOURCES_REQUEST_LEN);
    assert!(RESOURCES_REQUEST_LEN == resources_field::POSSIBLE_CPUS.start);
    assert!(resources_field::POSSIBLE_CPUS.end == resources_field::MEM_TOTAL_KIB.start);
    assert!(resources_field::MEM_TOTAL_KIB.end == resources_field::MEM_AVAILABLE_KIB.start);
    assert!(resources_field::MEM_AVAILABLE_KIB.end == RESOURCES_REPLY_LEN);
    assert!(resources_field::MEMORY_BASE.start == RESOURCES_REQUEST_LEN);
    assert!(resources_field::MEMORY_BASE.end == resources_field::MEMORY_SIZE.start);
    assert!(resources_field::MEMORY_SIZE.end == resources_field::MEMORY_ACTION);
    assert!(resources_field::MEMORY_ACTION + 1 == resources_field::MEMORY_RESERVED.start);
    assert!(resources_field::MEMORY_RESERVED.end == RESOURCES_REQUEST_V2_LEN);
    assert!(resources_field::MEMORY_BLOCK_SIZE.start == RESOURCES_REPLY_LEN);
    assert!(
        resources_field::MEMORY_BLOCK_SIZE.end == resources_field::HOTPLUGGED_BLOCKS_ONLINE.start
    );
    assert!(resources_field::HOTPLUGGED_BLOCKS_ONLINE.end == RESOURCES_REPLY_V2_LEN);
    assert!(resources_field::VERSION.end - resources_field::VERSION.start == size_of::<u16>());
    assert!(resources_field::FLAGS.end - resources_field::FLAGS.start == size_of::<u16>());
    assert!(
        resources_field::ONLINE_CPUS.end - resources_field::ONLINE_CPUS.start == size_of::<u32>()
    );
    assert!(
        resources_field::POSSIBLE_CPUS.end - resources_field::POSSIBLE_CPUS.start
            == size_of::<u32>()
    );
    assert!(
        resources_field::MEM_TOTAL_KIB.end - resources_field::MEM_TOTAL_KIB.start
            == size_of::<u64>()
    );
    assert!(
        resources_field::MEM_AVAILABLE_KIB.end - resources_field::MEM_AVAILABLE_KIB.start
            == size_of::<u64>()
    );
    assert!(
        resources_field::MEMORY_BASE.end - resources_field::MEMORY_BASE.start == size_of::<u64>()
    );
    assert!(
        resources_field::MEMORY_SIZE.end - resources_field::MEMORY_SIZE.start == size_of::<u64>()
    );
    assert!(resources_field::MEMORY_RESERVED.end - resources_field::MEMORY_RESERVED.start == 7);
    assert!(
        resources_field::MEMORY_BLOCK_SIZE.end - resources_field::MEMORY_BLOCK_SIZE.start
            == size_of::<u64>()
    );
    assert!(
        resources_field::HOTPLUGGED_BLOCKS_ONLINE.end
            - resources_field::HOTPLUGGED_BLOCKS_ONLINE.start
            == size_of::<u32>()
    );
};

/// Encodes a version 1 resources request payload: zero flags and `online_cpus`, whose zero asks
/// the guest agent to report its resources without changing them.
#[cfg(feature = "agent")]
pub(crate) fn encode_resources_request(online_cpus: u32) -> [u8; RESOURCES_REQUEST_LEN] {
    let mut payload = [0; RESOURCES_REQUEST_LEN];
    payload[resources_field::VERSION].copy_from_slice(&RESOURCES_VERSION_1.to_le_bytes());
    payload[resources_field::ONLINE_CPUS].copy_from_slice(&online_cpus.to_le_bytes());
    payload
}

/// Encodes a version 2 resources request payload: zero flags, `online_cpus`, and the memory range
/// `[base, base + size)` with `action`.
#[cfg(feature = "agent")]
pub(crate) fn encode_resources_request_v2(
    online_cpus: u32,
    base: u64,
    size: u64,
    action: ResourcesMemoryAction,
) -> [u8; RESOURCES_REQUEST_V2_LEN] {
    let mut payload = [0; RESOURCES_REQUEST_V2_LEN];
    payload[resources_field::VERSION].copy_from_slice(&RESOURCES_VERSION_2.to_le_bytes());
    payload[resources_field::ONLINE_CPUS].copy_from_slice(&online_cpus.to_le_bytes());
    payload[resources_field::MEMORY_BASE].copy_from_slice(&base.to_le_bytes());
    payload[resources_field::MEMORY_SIZE].copy_from_slice(&size.to_le_bytes());
    payload[resources_field::MEMORY_ACTION] = match action {
        ResourcesMemoryAction::Add => 1,
        ResourcesMemoryAction::Remove => 2,
    };
    payload
}

/// Decodes a resources request payload of version 1 or 2.
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) fn decode_resources_request(payload: &[u8]) -> Result<ResourcesRequest, ProtocolError> {
    match payload.len() {
        RESOURCES_REQUEST_LEN => {
            check_resources_header(payload, RESOURCES_VERSION_1)?;
            Ok(ResourcesRequest {
                version: RESOURCES_VERSION_1,
                online_cpus: u32::from_le_bytes(array(&payload[resources_field::ONLINE_CPUS])),
                memory_base: 0,
                memory_size: 0,
                memory_action: None,
            })
        }
        RESOURCES_REQUEST_V2_LEN => {
            check_resources_header(payload, RESOURCES_VERSION_2)?;
            if payload[resources_field::MEMORY_RESERVED] != [0; 7] {
                return Err(violation(
                    "the resources request has nonzero reserved bytes",
                ));
            }
            let action = match payload[resources_field::MEMORY_ACTION] {
                0 => None,
                1 => Some(ResourcesMemoryAction::Add),
                2 => Some(ResourcesMemoryAction::Remove),
                _ => {
                    return Err(violation(
                        "the resources request has an unknown memory action",
                    ));
                }
            };
            Ok(ResourcesRequest {
                version: RESOURCES_VERSION_2,
                online_cpus: u32::from_le_bytes(array(&payload[resources_field::ONLINE_CPUS])),
                memory_base: u64::from_le_bytes(array(&payload[resources_field::MEMORY_BASE])),
                memory_size: u64::from_le_bytes(array(&payload[resources_field::MEMORY_SIZE])),
                memory_action: action,
            })
        }
        _ => Err(violation("the resources request must be 8 or 32 bytes")),
    }
}

/// Encodes a successful resources reply payload: version 2 when the reply reports its optional
/// memory fields, and version 1 otherwise.
#[cfg(any(
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) fn encode_resources_reply(reply: &ResourcesReply) -> Vec<u8> {
    let version_2 = reply.memory_block_size.zip(reply.hotplugged_blocks_online);
    let mut payload = vec![
        0;
        if version_2.is_some() {
            RESOURCES_REPLY_V2_LEN
        } else {
            RESOURCES_REPLY_LEN
        }
    ];
    let version = if version_2.is_some() {
        RESOURCES_VERSION_2
    } else {
        RESOURCES_VERSION_1
    };
    payload[resources_field::VERSION].copy_from_slice(&version.to_le_bytes());
    payload[resources_field::ONLINE_CPUS].copy_from_slice(&reply.online_cpus.to_le_bytes());
    payload[resources_field::POSSIBLE_CPUS].copy_from_slice(&reply.possible_cpus.to_le_bytes());
    payload[resources_field::MEM_TOTAL_KIB].copy_from_slice(&reply.mem_total_kib.to_le_bytes());
    payload[resources_field::MEM_AVAILABLE_KIB]
        .copy_from_slice(&reply.mem_available_kib.to_le_bytes());
    if let Some((memory_block_size, hotplugged_blocks_online)) = version_2 {
        payload[resources_field::MEMORY_BLOCK_SIZE]
            .copy_from_slice(&memory_block_size.to_le_bytes());
        payload[resources_field::HOTPLUGGED_BLOCKS_ONLINE]
            .copy_from_slice(&hotplugged_blocks_online.to_le_bytes());
    }
    payload
}

/// Decodes a successful resources reply payload of version 1 or 2.
#[cfg(feature = "agent")]
pub(crate) fn decode_resources_reply(payload: &[u8]) -> Result<ResourcesReply, ProtocolError> {
    let (version, memory_block_size, hotplugged_blocks_online) = match payload.len() {
        RESOURCES_REPLY_LEN => (RESOURCES_VERSION_1, None, None),
        RESOURCES_REPLY_V2_LEN => (
            RESOURCES_VERSION_2,
            Some(u64::from_le_bytes(array(
                &payload[resources_field::MEMORY_BLOCK_SIZE],
            ))),
            Some(u32::from_le_bytes(array(
                &payload[resources_field::HOTPLUGGED_BLOCKS_ONLINE],
            ))),
        ),
        _ => return Err(violation("the resources reply must be 28 or 40 bytes")),
    };
    check_resources_header(payload, version)?;
    Ok(ResourcesReply {
        online_cpus: u32::from_le_bytes(array(&payload[resources_field::ONLINE_CPUS])),
        possible_cpus: u32::from_le_bytes(array(&payload[resources_field::POSSIBLE_CPUS])),
        mem_total_kib: u64::from_le_bytes(array(&payload[resources_field::MEM_TOTAL_KIB])),
        mem_available_kib: u64::from_le_bytes(array(&payload[resources_field::MEM_AVAILABLE_KIB])),
        memory_block_size,
        hotplugged_blocks_online,
    })
}

/// Checks the version and flags that every resources payload carries.
#[cfg(any(
    feature = "agent",
    feature = "testing",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
fn check_resources_header(payload: &[u8], version: u16) -> Result<(), ProtocolError> {
    let actual = u16::from_le_bytes(array(&payload[resources_field::VERSION]));
    if actual != version {
        return Err(violation(format!(
            "the resources payload has version {actual}, not {version}"
        )));
    }
    if payload[resources_field::FLAGS] != [0, 0] {
        return Err(violation("the resources payload has nonzero flags"));
    }
    Ok(())
}

/// Version of the service request and reply payloads.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_VERSION_1: u16 = 1;

/// Operation code of a service start request.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_OP_START: u16 = 1;
/// Operation code of a service stop request.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_OP_STOP: u16 = 2;
/// Operation code of a service list request.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_OP_LIST: u16 = 3;
/// Operation code of a service log request.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_OP_LOG: u16 = 4;

/// Bit 0 of the optional start flags: the service shares the guest's PID, UTS and mount
/// namespaces instead of running in private ones.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_FLAG_SHARED_NAMESPACES: u16 = 1 << 0;

/// Every bit that a service start request's flags may set.
#[cfg(any(
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
const SERVICE_FLAGS_KNOWN: u16 = SERVICE_FLAG_SHARED_NAMESPACES;

/// Most services that the guest agent manages at one time.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_MAX_SERVICES: usize = 8;
/// Largest service name in bytes. A name is 1 to this many bytes of `[a-z0-9-]`.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_MAX_NAME_BYTES: usize = 32;
/// Largest service command in bytes.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_MAX_COMMAND_BYTES: usize = 4096;
/// Largest service working directory in bytes.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_MAX_CWD_BYTES: usize = 4096;
/// Largest number of extra environment entries of one service.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_MAX_ENV: usize = 64;
/// Largest service environment key in bytes.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_MAX_ENV_KEY_BYTES: usize = 1024;
/// Largest service environment value in bytes.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_MAX_ENV_VALUE_BYTES: usize = 4096;
/// Largest service log ring and log reply in bytes, 1 MiB.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_MAX_LOG_BYTES: u32 = 1024 * 1024;
/// Largest bytes of a service log carried by one reply frame.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_MAX_LOG_CHUNK: usize = super::OUTER_MAX_PAYLOAD - APP_HEADER_LEN - 12;
/// Stop grace in milliseconds when a stop request carries zero.
#[cfg(any(
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const SERVICE_DEFAULT_GRACE_MS: u32 = 5_000;

/// Returns whether `name` is a valid service name: 1 to [`SERVICE_MAX_NAME_BYTES`] bytes of
/// ASCII lowercase letters, digits, and `-`.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) fn valid_service_name(name: &[u8]) -> bool {
    (1..=SERVICE_MAX_NAME_BYTES).contains(&name.len())
        && name
            .iter()
            .all(|&byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// One service's state, as the wire carries it.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceEntry {
    /// The service's name.
    pub(crate) name: String,
    /// Whether it runs or how it ended.
    pub(crate) status: ServiceStatus,
}

/// The running or ended state of a service.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceStatus {
    /// The service runs as `pid`, which started at `started_at_ms`, in monotonic milliseconds.
    Running {
        /// The service leader's process ID.
        pid: u32,
        /// The monotonic start time in milliseconds.
        started_at_ms: u64,
    },
    /// The service ended with `exit_code` or signal `signal`, whichever one is present.
    Exited {
        /// The exit code, when the process exited normally.
        exit_code: Option<i32>,
        /// The signal number, when a signal ended the process.
        signal: Option<i32>,
    },
}

/// A decoded service request payload.
#[cfg(any(
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ServiceRequestPayload {
    /// Start a service.
    Start {
        /// Service name.
        name: String,
        /// Command run by `/bin/sh -c`.
        command: String,
        /// Optional absolute working directory.
        cwd: Option<String>,
        /// Extra environment entries layered over the agent's defaults.
        env: Vec<(String, String)>,
        /// Whether the service shares the guest's PID, UTS and mount namespaces.
        shared_namespaces: bool,
    },
    /// Stop a service.
    Stop {
        /// Service name.
        name: String,
        /// Grace in milliseconds, zero for the default.
        grace_ms: u32,
    },
    /// List all services.
    List,
    /// Read a service's ring log.
    Log {
        /// Service name.
        name: String,
        /// Maximum bytes to return.
        max_bytes: u32,
    },
}

/// A decoded service reply payload.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ServiceReplyPayload {
    /// The state of one service, answering start or stop.
    State(ServiceEntry),
    /// The states of all services, answering list.
    List(Vec<ServiceEntry>),
    /// A chunk of a service log, answering log.
    Log {
        /// Total bytes of the whole reply.
        total_len: u32,
        /// Offset of this chunk in the whole reply.
        offset: u32,
        /// The bytes of this chunk.
        bytes: Vec<u8>,
    },
}

/// Encodes a service start request. A start that asks for shared namespaces appends a `u16` flags
/// field after its environment entries; an isolated start appends nothing, so its payload is the
/// earlier encoding byte for byte.
#[cfg(feature = "agent")]
pub(crate) fn encode_service_start(
    name: &str,
    command: &str,
    cwd: Option<&str>,
    env: &[(String, String)],
    shared_namespaces: bool,
) -> Result<Vec<u8>, ProtocolError> {
    check_service_start(name, command, cwd, env)?;
    let env_len =
        u16::try_from(env.len()).map_err(|_| violation("too many service environment entries"))?;
    let mut payload = Vec::new();
    push_service_u16(&mut payload, SERVICE_VERSION_1);
    push_service_u16(&mut payload, SERVICE_OP_START);
    push_service_str(&mut payload, name, SERVICE_MAX_NAME_BYTES, "service name")?;
    push_service_str(
        &mut payload,
        command,
        SERVICE_MAX_COMMAND_BYTES,
        "service command",
    )?;
    push_service_str(
        &mut payload,
        cwd.unwrap_or_default(),
        SERVICE_MAX_CWD_BYTES,
        "service working directory",
    )?;
    push_service_u16(&mut payload, env_len);
    for (key, value) in env {
        push_service_str(
            &mut payload,
            key,
            SERVICE_MAX_ENV_KEY_BYTES,
            "service environment key",
        )?;
        push_service_str(
            &mut payload,
            value,
            SERVICE_MAX_ENV_VALUE_BYTES,
            "service environment value",
        )?;
    }
    if shared_namespaces {
        push_service_u16(&mut payload, SERVICE_FLAG_SHARED_NAMESPACES);
    }
    check_service_payload(&payload)?;
    Ok(payload)
}

/// Encodes a service stop request.
#[cfg(feature = "agent")]
pub(crate) fn encode_service_stop(name: &str, grace_ms: u32) -> Result<Vec<u8>, ProtocolError> {
    if !valid_service_name(name.as_bytes()) {
        return Err(violation("the service name is invalid"));
    }
    let mut payload = Vec::new();
    push_service_u16(&mut payload, SERVICE_VERSION_1);
    push_service_u16(&mut payload, SERVICE_OP_STOP);
    push_service_str(&mut payload, name, SERVICE_MAX_NAME_BYTES, "service name")?;
    payload.extend_from_slice(&grace_ms.to_le_bytes());
    check_service_payload(&payload)?;
    Ok(payload)
}

/// Encodes a service list request.
#[cfg(feature = "agent")]
pub(crate) fn encode_service_list() -> [u8; 4] {
    let mut payload = [0; 4];
    payload[0..2].copy_from_slice(&SERVICE_VERSION_1.to_le_bytes());
    payload[2..4].copy_from_slice(&SERVICE_OP_LIST.to_le_bytes());
    payload
}

/// Encodes a service log request.
#[cfg(feature = "agent")]
pub(crate) fn encode_service_log(name: &str, max_bytes: u32) -> Result<Vec<u8>, ProtocolError> {
    if !valid_service_name(name.as_bytes()) {
        return Err(violation("the service name is invalid"));
    }
    if max_bytes > SERVICE_MAX_LOG_BYTES {
        return Err(violation(format!(
            "the service log request asks for more than {SERVICE_MAX_LOG_BYTES} bytes"
        )));
    }
    let mut payload = Vec::new();
    push_service_u16(&mut payload, SERVICE_VERSION_1);
    push_service_u16(&mut payload, SERVICE_OP_LOG);
    push_service_str(&mut payload, name, SERVICE_MAX_NAME_BYTES, "service name")?;
    payload.extend_from_slice(&max_bytes.to_le_bytes());
    check_service_payload(&payload)?;
    Ok(payload)
}

/// Decodes a service request payload.
#[cfg(any(
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) fn decode_service_request(
    payload: &[u8],
) -> Result<ServiceRequestPayload, ProtocolError> {
    let mut input = ServiceInput::new(payload);
    if input.u16()? != SERVICE_VERSION_1 {
        return Err(violation("the service request has an unsupported version"));
    }
    let op = input.u16()?;
    let decoded = match op {
        SERVICE_OP_START => {
            let name = input.service_name()?;
            let command = input.string(SERVICE_MAX_COMMAND_BYTES, "service command")?;
            if command.is_empty() {
                return Err(violation("the service command must not be empty"));
            }
            let cwd = input.string(SERVICE_MAX_CWD_BYTES, "service working directory")?;
            if !cwd.is_empty() && !cwd.starts_with('/') {
                return Err(violation(
                    "the service working directory must be an absolute guest path",
                ));
            }
            let cwd = (!cwd.is_empty()).then_some(cwd);
            let count = usize::from(input.u16()?);
            if count > SERVICE_MAX_ENV {
                return Err(violation("too many service environment entries"));
            }
            let mut env = Vec::with_capacity(count);
            let mut names = std::collections::BTreeSet::new();
            for _ in 0..count {
                let key = input.string(SERVICE_MAX_ENV_KEY_BYTES, "service environment key")?;
                if key.is_empty() || key.contains('=') {
                    return Err(violation(
                        "service environment keys must not be empty or contain '='",
                    ));
                }
                if !names.insert(key.clone()) {
                    return Err(violation("service environment keys must be unique"));
                }
                let value =
                    input.string(SERVICE_MAX_ENV_VALUE_BYTES, "service environment value")?;
                env.push((key, value));
            }
            let shared_namespaces = match input.remaining() {
                0 => false,
                2 => {
                    let flags = input.u16()?;
                    if flags & !SERVICE_FLAGS_KNOWN != 0 {
                        return Err(violation("the service start request has unknown flags"));
                    }
                    flags & SERVICE_FLAG_SHARED_NAMESPACES != 0
                }
                _ => return Err(violation("the service payload has trailing bytes")),
            };
            input.finished()?;
            ServiceRequestPayload::Start {
                name,
                command,
                cwd,
                env,
                shared_namespaces,
            }
        }
        SERVICE_OP_STOP => {
            let name = input.service_name()?;
            let grace_ms = input.u32()?;
            input.finished()?;
            ServiceRequestPayload::Stop { name, grace_ms }
        }
        SERVICE_OP_LIST => {
            input.finished()?;
            ServiceRequestPayload::List
        }
        SERVICE_OP_LOG => {
            let name = input.service_name()?;
            let max_bytes = input.u32()?;
            if max_bytes > SERVICE_MAX_LOG_BYTES {
                return Err(violation(format!(
                    "the service log request asks for more than {SERVICE_MAX_LOG_BYTES} bytes"
                )));
            }
            input.finished()?;
            ServiceRequestPayload::Log { name, max_bytes }
        }
        _ => return Err(violation("the service request has an unknown operation")),
    };
    Ok(decoded)
}

/// Encodes a service reply payload for operation `op`.
#[cfg(any(
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) fn encode_service_reply(
    op: u16,
    reply: &ServiceReplyPayload,
) -> Result<Vec<u8>, ProtocolError> {
    let mut payload = Vec::new();
    push_service_u16(&mut payload, SERVICE_VERSION_1);
    push_service_u16(&mut payload, op);
    match (op, reply) {
        (SERVICE_OP_START | SERVICE_OP_STOP, ServiceReplyPayload::State(entry)) => {
            encode_service_entry(&mut payload, entry)?;
        }
        (SERVICE_OP_LIST, ServiceReplyPayload::List(entries)) => {
            if entries.len() > SERVICE_MAX_SERVICES {
                return Err(violation("a service list carries more than its limit"));
            }
            let count = u32::try_from(entries.len())
                .map_err(|_| violation("too many services in a list"))?;
            payload.extend_from_slice(&count.to_le_bytes());
            for entry in entries {
                encode_service_entry(&mut payload, entry)?;
            }
        }
        (
            SERVICE_OP_LOG,
            ServiceReplyPayload::Log {
                total_len,
                offset,
                bytes,
            },
        ) => {
            if *total_len > SERVICE_MAX_LOG_BYTES
                || *offset > *total_len
                || bytes.len() > SERVICE_MAX_LOG_CHUNK
                || offset
                    .checked_add(u32::try_from(bytes.len()).unwrap_or(u32::MAX))
                    .is_none_or(|end| end > *total_len)
                || (*total_len == 0 && (*offset != 0 || !bytes.is_empty()))
                || (*total_len != 0 && (bytes.is_empty() || *offset >= *total_len))
            {
                return Err(violation("the service log reply chunk is invalid"));
            }
            payload.extend_from_slice(&total_len.to_le_bytes());
            payload.extend_from_slice(&offset.to_le_bytes());
            payload.extend_from_slice(bytes);
        }
        _ => return Err(violation("the service reply does not match its operation")),
    }
    check_service_payload(&payload)?;
    Ok(payload)
}

/// Decodes a service reply payload, returning its operation with it.
#[cfg(feature = "agent")]
pub(crate) fn decode_service_reply(
    payload: &[u8],
) -> Result<(u16, ServiceReplyPayload), ProtocolError> {
    let mut input = ServiceInput::new(payload);
    if input.u16()? != SERVICE_VERSION_1 {
        return Err(violation("the service reply has an unsupported version"));
    }
    let op = input.u16()?;
    let reply = match op {
        SERVICE_OP_START | SERVICE_OP_STOP => ServiceReplyPayload::State(input.service_entry()?),
        SERVICE_OP_LIST => {
            let count = usize::try_from(input.u32()?)
                .map_err(|_| violation("a service list carries more than its limit"))?;
            if count > SERVICE_MAX_SERVICES {
                return Err(violation("a service list carries more than its limit"));
            }
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                entries.push(input.service_entry()?);
            }
            ServiceReplyPayload::List(entries)
        }
        SERVICE_OP_LOG => {
            let total_len = input.u32()?;
            let offset = input.u32()?;
            if total_len > SERVICE_MAX_LOG_BYTES || offset > total_len {
                return Err(violation("the service log reply chunk is invalid"));
            }
            let bytes = input.take_rest();
            if bytes.len() > SERVICE_MAX_LOG_CHUNK
                || offset
                    .checked_add(u32::try_from(bytes.len()).unwrap_or(u32::MAX))
                    .is_none_or(|end| end > total_len)
                || (total_len == 0 && (offset != 0 || !bytes.is_empty()))
                || (total_len != 0 && (bytes.is_empty() || offset >= total_len))
            {
                return Err(violation("the service log reply chunk is invalid"));
            }
            ServiceReplyPayload::Log {
                total_len,
                offset,
                bytes,
            }
        }
        _ => return Err(violation("the service reply has an unknown operation")),
    };
    input.finished()?;
    Ok((op, reply))
}

/// Checks a service start request's text fields.
#[cfg(feature = "agent")]
fn check_service_start(
    name: &str,
    command: &str,
    cwd: Option<&str>,
    env: &[(String, String)],
) -> Result<(), ProtocolError> {
    if !valid_service_name(name.as_bytes()) {
        return Err(violation("the service name is invalid"));
    }
    if command.is_empty() || command.len() > SERVICE_MAX_COMMAND_BYTES || command.contains('\0') {
        return Err(violation(format!(
            "the service command must be 1 to {SERVICE_MAX_COMMAND_BYTES} bytes without NUL characters"
        )));
    }
    if let Some(cwd) = cwd
        && (!cwd.starts_with('/') || cwd.len() > SERVICE_MAX_CWD_BYTES || cwd.contains('\0'))
    {
        return Err(violation(format!(
            "the service working directory must be an absolute path of at most \
             {SERVICE_MAX_CWD_BYTES} bytes without NUL characters"
        )));
    }
    if env.len() > SERVICE_MAX_ENV {
        return Err(violation(format!(
            "a service takes at most {SERVICE_MAX_ENV} environment entries"
        )));
    }
    let mut names = std::collections::BTreeSet::new();
    for (key, value) in env {
        if key.is_empty()
            || key.contains('=')
            || key.len() > SERVICE_MAX_ENV_KEY_BYTES
            || key.contains('\0')
        {
            return Err(violation(format!(
                "service environment keys must be 1 to {SERVICE_MAX_ENV_KEY_BYTES} bytes \
                 without '=' or NUL characters"
            )));
        }
        if value.len() > SERVICE_MAX_ENV_VALUE_BYTES || value.contains('\0') {
            return Err(violation(format!(
                "service environment values must be at most {SERVICE_MAX_ENV_VALUE_BYTES} bytes \
                 without NUL characters"
            )));
        }
        if !names.insert(key.as_str()) {
            return Err(violation("service environment keys must be unique"));
        }
    }
    Ok(())
}

/// Appends a little-endian `u16`.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
fn push_service_u16(payload: &mut Vec<u8>, value: u16) {
    payload.extend_from_slice(&value.to_le_bytes());
}

/// Appends a length-prefixed string after checking its bound.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
fn push_service_str(
    payload: &mut Vec<u8>,
    text: &str,
    limit: usize,
    what: &str,
) -> Result<(), ProtocolError> {
    let bytes = text.as_bytes();
    if bytes.len() > limit || bytes.contains(&0) {
        return Err(violation(format!(
            "{what} must be at most {limit} bytes without NUL characters"
        )));
    }
    let length = u32::try_from(bytes.len())
        .map_err(|_| violation(format!("{what} is too long for the wire")))?;
    payload.extend_from_slice(&length.to_le_bytes());
    payload.extend_from_slice(bytes);
    Ok(())
}

/// Checks that a service payload fits one outer data record.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
fn check_service_payload(payload: &[u8]) -> Result<(), ProtocolError> {
    if APP_HEADER_LEN + payload.len() > super::OUTER_MAX_PAYLOAD {
        return Err(violation(
            "the service payload exceeds the control protocol limit",
        ));
    }
    Ok(())
}

/// Encodes one service state entry.
#[cfg(any(
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
fn encode_service_entry(payload: &mut Vec<u8>, entry: &ServiceEntry) -> Result<(), ProtocolError> {
    if !valid_service_name(entry.name.as_bytes()) {
        return Err(violation("the service reply has an invalid service name"));
    }
    push_service_str(payload, &entry.name, SERVICE_MAX_NAME_BYTES, "service name")?;
    match entry.status {
        ServiceStatus::Running { pid, started_at_ms } => {
            if pid == 0 {
                return Err(violation("a running service must have a process ID"));
            }
            payload.push(1);
            payload.extend_from_slice(&pid.to_le_bytes());
            payload.extend_from_slice(&started_at_ms.to_le_bytes());
            payload.extend_from_slice(&0i32.to_le_bytes());
            payload.extend_from_slice(&0i32.to_le_bytes());
        }
        ServiceStatus::Exited { exit_code, signal } => {
            if exit_code.is_some() && signal.is_some() {
                return Err(violation(
                    "an exited service must carry an exit code or a signal, not both",
                ));
            }
            if signal.is_some_and(|signal| !(1..=64).contains(&signal)) {
                return Err(violation("the service signal number is invalid"));
            }
            let mut flags = 0_u8;
            if exit_code.is_some() {
                flags |= 1 << 1;
            }
            if signal.is_some() {
                flags |= 1 << 2;
            }
            payload.push(flags);
            payload.extend_from_slice(&0u32.to_le_bytes());
            payload.extend_from_slice(&0u64.to_le_bytes());
            payload.extend_from_slice(&exit_code.unwrap_or(0).to_le_bytes());
            payload.extend_from_slice(&signal.unwrap_or(0).to_le_bytes());
        }
    }
    Ok(())
}

/// Reads fields of service payloads without panicking on short or malformed input.
#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
struct ServiceInput<'a> {
    /// Bytes that remain.
    bytes: &'a [u8],
    /// Offset of the next unread byte.
    offset: usize,
}

#[cfg(any(
    feature = "agent",
    test,
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
impl<'a> ServiceInput<'a> {
    /// Starts at the beginning of `payload`.
    fn new(payload: &'a [u8]) -> Self {
        Self {
            bytes: payload,
            offset: 0,
        }
    }

    /// Reads a little-endian `u16`.
    fn u16(&mut self) -> Result<u16, ProtocolError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes(array(bytes)))
    }

    /// Reads a little-endian `u32`.
    fn u32(&mut self) -> Result<u32, ProtocolError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes(array(bytes)))
    }

    /// Reads a little-endian `i32`.
    #[cfg(any(feature = "agent", test))]
    fn i32(&mut self) -> Result<i32, ProtocolError> {
        let bytes = self.take(4)?;
        Ok(i32::from_le_bytes(array(bytes)))
    }

    /// Reads a little-endian `u64`.
    #[cfg(any(feature = "agent", test))]
    fn u64(&mut self) -> Result<u64, ProtocolError> {
        let bytes = self.take(8)?;
        Ok(u64::from_le_bytes(array(bytes)))
    }

    /// Takes `count` bytes, or fails as truncated.
    fn take(&mut self, count: usize) -> Result<&'a [u8], ProtocolError> {
        let end = self
            .offset
            .checked_add(count)
            .ok_or_else(|| violation("the service payload is truncated"))?;
        let bytes = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| violation("the service payload is truncated"))?;
        self.offset = end;
        Ok(bytes)
    }

    /// Reads a length-prefixed UTF-8 string bounded by `limit`.
    fn string(&mut self, limit: usize, what: &str) -> Result<String, ProtocolError> {
        let length = usize::try_from(self.u32()?)
            .map_err(|_| violation(format!("{what} is longer than the {limit}-byte bound")))?;
        if length > limit {
            return Err(violation(format!(
                "{what} is longer than the {limit}-byte bound"
            )));
        }
        let bytes = self.take(length)?;
        if bytes.contains(&0) {
            return Err(violation(format!("{what} contains a NUL character")));
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| violation(format!("{what} is not valid UTF-8")))?;
        Ok(text.to_owned())
    }

    /// Reads and checks a service name.
    fn service_name(&mut self) -> Result<String, ProtocolError> {
        let name = self.string(SERVICE_MAX_NAME_BYTES, "service name")?;
        if !valid_service_name(name.as_bytes()) {
            return Err(violation("the service name is invalid"));
        }
        Ok(name)
    }

    /// Reads one service state entry.
    #[cfg(any(feature = "agent", test))]
    fn service_entry(&mut self) -> Result<ServiceEntry, ProtocolError> {
        let name = self.service_name()?;
        let flags = self.take(1)?[0];
        if flags & !0b111 != 0 {
            return Err(violation("the service state has unknown flags"));
        }
        let pid = self.u32()?;
        let started_at_ms = self.u64()?;
        let exit_code = self.i32()?;
        let signal = self.i32()?;
        let running = flags & 1 != 0;
        let has_exit_code = flags & (1 << 1) != 0;
        let has_signal = flags & (1 << 2) != 0;
        if running {
            if pid == 0 || has_exit_code || has_signal || exit_code != 0 || signal != 0 {
                return Err(violation("the running service state is inconsistent"));
            }
            Ok(ServiceEntry {
                name,
                status: ServiceStatus::Running { pid, started_at_ms },
            })
        } else {
            if pid != 0 || started_at_ms != 0 || (has_exit_code && has_signal) {
                return Err(violation("the exited service state is inconsistent"));
            }
            if (!has_exit_code && exit_code != 0) || (!has_signal && signal != 0) {
                return Err(violation("the exited service state is inconsistent"));
            }
            if has_signal && !(1..=64).contains(&signal) {
                return Err(violation("the service signal number is invalid"));
            }
            Ok(ServiceEntry {
                name,
                status: ServiceStatus::Exited {
                    exit_code: has_exit_code.then_some(exit_code),
                    signal: has_signal.then_some(signal),
                },
            })
        }
    }

    /// Returns the number of bytes that remain unread.
    #[cfg(any(
        test,
        all(feature = "guest", target_os = "linux", target_arch = "x86_64")
    ))]
    fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    /// Takes the remaining bytes.
    #[cfg(any(feature = "agent", test))]
    fn take_rest(&mut self) -> Vec<u8> {
        let bytes = self.bytes.get(self.offset..).unwrap_or_default().to_vec();
        self.offset = self.bytes.len();
        bytes
    }

    /// Fails unless every byte was read.
    fn finished(&self) -> Result<(), ProtocolError> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(violation("the service payload has trailing bytes"))
        }
    }
}

/// The bytes of the workload identity that begins NVX's activation record: the UID and the GID,
/// each a little-endian `u32`, and the account-creation flag.
#[cfg(any(
    feature = "cli",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
pub(crate) const ACTIVATION_IDENTITY_LEN: usize = 9;

/// Positions of the fields of the workload identity that begins NVX's activation record, which
/// the format lays out in this order, with no padding, and which [`encode_activation_record`] and
/// [`decode_activation_record`] share.
#[cfg(any(
    feature = "cli",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
mod field {
    use std::ops::Range;

    /// Bytes of the UID, a little-endian `u32`.
    pub(super) const UID: Range<usize> = 0..4;
    /// Bytes of the GID, a little-endian `u32`.
    pub(super) const GID: Range<usize> = 4..8;
    /// Byte of the account-creation flag, exactly 0 or 1, which ends the identity.
    pub(super) const CREATE_ACCOUNT: usize = 8;
}

// The fields tile the identity in order, and each range holds exactly the bytes of its field's
// type, so that the identity's slices and `array`'s copies always fit.
#[cfg(any(
    feature = "cli",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
const _: () = {
    assert!(field::UID.start == 0);
    assert!(field::UID.end == field::GID.start);
    assert!(field::GID.end == field::CREATE_ACCOUNT);
    assert!(field::CREATE_ACCOUNT + 1 == ACTIVATION_IDENTITY_LEN);
    assert!(field::UID.end - field::UID.start == size_of::<u32>());
    assert!(field::GID.end - field::GID.start == size_of::<u32>());
};

/// Encodes the activation record that NVX's host hands a restored clone in its restore packet:
/// the persistent workload identity, then the existing guest-restore record.
///
/// The prefix is the UID and GID as little-endian `u32`s, then the account-creation flag as
/// exactly 0 or 1. The remainder is the guest-restore record's unchanged encoding.
#[cfg(feature = "cli")]
pub(crate) fn encode_activation_record(
    record: &GuestRestoreRecord,
    workload: &WorkloadIdentity,
) -> Result<Vec<u8>, ProtocolError> {
    check_workload_identity(workload)?;
    let mut identity = [0; ACTIVATION_IDENTITY_LEN];
    identity[field::UID].copy_from_slice(&workload.uid.to_le_bytes());
    identity[field::GID].copy_from_slice(&workload.gid.to_le_bytes());
    identity[field::CREATE_ACCOUNT] = u8::from(workload.create_account);
    let record = record.encode();
    let mut payload = Vec::with_capacity(ACTIVATION_IDENTITY_LEN + record.len());
    payload.extend_from_slice(&identity);
    payload.extend_from_slice(&record);
    Ok(payload)
}

/// Decodes NVX's activation record: the persistent workload identity and the guest-restore record
/// that follows it.
#[cfg(all(feature = "guest", target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn decode_activation_record(
    payload: &[u8],
) -> Result<(GuestRestoreRecord, WorkloadIdentity), ProtocolError> {
    let prefix = payload
        .get(..ACTIVATION_IDENTITY_LEN)
        .ok_or_else(|| violation("the activation record is truncated"))?;
    let workload = WorkloadIdentity {
        uid: u32::from_le_bytes(array(&prefix[field::UID])),
        gid: u32::from_le_bytes(array(&prefix[field::GID])),
        create_account: match prefix[field::CREATE_ACCOUNT] {
            0 => false,
            1 => true,
            _ => {
                return Err(violation(
                    "the activation record has an invalid account flag",
                ));
            }
        },
    };
    check_workload_identity(&workload)?;
    let record = GuestRestoreRecord::decode(&payload[ACTIVATION_IDENTITY_LEN..])
        .map_err(|error| violation(format!("invalid guest-restore record: {error}")))?;
    Ok((record, workload))
}

/// Checks that the workload's UID and GID both lie in [`WORKLOAD_IDS`].
#[cfg(any(
    feature = "cli",
    all(feature = "guest", target_os = "linux", target_arch = "x86_64")
))]
fn check_workload_identity(workload: &WorkloadIdentity) -> Result<(), ProtocolError> {
    if !WORKLOAD_IDS.contains(&workload.uid) || !WORKLOAD_IDS.contains(&workload.gid) {
        return Err(violation(
            "activation workload requires a non-root UID and GID below u32::MAX",
        ));
    }
    Ok(())
}
