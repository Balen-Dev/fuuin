//! Guest-reported evidence: what the in-guest helper streams over vsock.
//!
//! The helper connects to host CID 2, port [`VSOCK_PORT`]; Firecracker
//! hands that connection to the Unix socket `<uds_path>_5100` inside the
//! jail, where [`listener::GuestChannel`] listens. Each line is parsed
//! ([`lines`]), rewritten with the host's receive time and appended to its
//! stream's file ([`writer`]). Everything here came from inside the guest,
//! so it is [`GUEST_REPORTED`], bounded, and never trusted.

pub mod hooks;
pub mod lines;
pub mod listener;
pub mod summary;
pub mod writer;

pub use hooks::GuestHandle;
pub use listener::GuestChannel;
pub use summary::GuestSummary;

/// The vsock port the helper connects to on the host (CID 2).
pub const VSOCK_PORT: u32 = 5100;
/// The guest's vsock context id.
pub const GUEST_CID: u32 = 3;
/// The folder in the chroot holding the vsock sockets, owned by the jail
/// uid (see [`VSOCK_UDS`]).
pub const VSOCK_DIR: &str = "vsock";
/// Firecracker's vsock `uds_path`, chroot-relative. Firecracker binds its
/// own listener there as the jail uid, so it lives in [`VSOCK_DIR`], which
/// the jail uid owns, whoever owns the chroot root.
pub const VSOCK_UDS: &str = "/vsock/v.sock";
/// The socket Firecracker connects the guest's port to, relative to
/// [`VSOCK_DIR`] (`<uds_path>_<port>`).
pub const VSOCK_LISTEN_NAME: &str = "v.sock_5100";

/// `source` of every file written from the helper's lines.
pub const GUEST_REPORTED: &str = "guest-reported";

/// Process events (`proc` lines).
pub const PROCESSES_FILE: &str = "processes.jsonl";
/// File-system events (`file` lines).
pub const FILE_EVENTS_FILE: &str = "file_events.jsonl";
/// Traced syscalls (`sys` lines).
pub const SYSCALLS_FILE: &str = "syscalls.jsonl";
/// The channel's own summary (`GuestSummary`).
pub const GUEST_JSON_FILE: &str = "guest.json";
/// Every file written from the guest's lines or about them: these are
/// [`GUEST_REPORTED`] in `meta.json`.
pub const GUEST_FILES: [&str; 5] = [
    PROCESSES_FILE,
    FILE_EVENTS_FILE,
    SYSCALLS_FILE,
    KALLSYMS_FILE,
    GUEST_JSON_FILE,
];
/// The guest's `/proc/kallsyms` text (`ksym` lines), not JSON: the
/// chunks' bytes, concatenated as sent.
pub const KALLSYMS_FILE: &str = "kallsyms.txt";
