//! What the guest channel saw over a session, for `guest.json` and notes
//! (written in a later step). Plain data: counts and state only.

use super::writer::{Counts, Gap};
use std::collections::BTreeMap;

/// Most connections kept in detail; [`GuestSummary::reconnects`] still
/// counts them all.
pub const MAX_CONNECTIONS: usize = 256;
/// Most distinct unknown `ctl` events kept.
pub const MAX_UNKNOWN_CTL: usize = 32;
/// Most notes kept.
pub const MAX_NOTES: usize = 64;

/// One accepted connection on the vsock socket (unix seconds).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Connection {
    pub connected: i64,
    pub disconnected: Option<i64>,
    /// The protocol version of its hello; `None` if none came.
    pub version: Option<u32>,
}

/// The last heartbeat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Heartbeat {
    /// Host receive time, unix seconds.
    pub at: i64,
    pub uptime_s: u64,
    /// Lines the helper still held for resending.
    pub queued: u64,
}

/// `ctl` lines the guest sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtlCounts {
    pub shutdown: u64,
    pub synced: u64,
    /// Lines the helper's ring dropped, summed per stream (`gap` lines).
    pub gap: BTreeMap<String, u64>,
    /// Kernel-side loss reports per stream (`overflow` lines).
    pub overflow: BTreeMap<String, u64>,
    /// Streams whose capture could not start (`unavailable`), once each.
    pub unavailable: Vec<String>,
    /// Events this host does not know, once each.
    pub unknown: Vec<String>,
}

/// Everything the channel recorded; returned by `GuestChannel::finish`.
#[derive(Clone, Debug, Default)]
pub struct GuestSummary {
    pub connections: Vec<Connection>,
    /// Connections after the first (all of them, past [`MAX_CONNECTIONS`]).
    pub reconnects: u64,
    /// The helper's version from its last v1 hello.
    pub helper: Option<String>,
    /// The guest boot time from its last v1 hello (guest clock).
    pub boot: Option<String>,
    pub last_heartbeat: Option<Heartbeat>,
    /// Lines written per stream (`ksym`: lines, including the end marker).
    pub counts: Counts,
    /// Last `n` taken per stream.
    pub seen: Counts,
    pub duplicates: u64,
    pub gaps: Vec<Gap>,
    pub gaps_dropped: u64,
    /// Streams whose file hit its cap.
    pub capped: Vec<&'static str>,
    pub capped_lines: u64,
    pub bad_lines: u64,
    /// Connections closed for too many bad lines.
    pub bad_line_closes: u64,
    pub failed_lines: u64,
    /// The first create or write error in the evidence folder.
    pub write_error: Option<String>,
    pub ksym_done: bool,
    pub ctl: CtlCounts,
    /// Things worth telling the analyst (wrong version, closed connections).
    pub notes: Vec<String>,
}

impl GuestSummary {
    pub(crate) fn note(&mut self, n: String) {
        if self.notes.len() < MAX_NOTES && !self.notes.contains(&n) {
            self.notes.push(n);
        }
    }
}
