//! What the guest channel saw over a session: written as `guest.json` and
//! turned into notes for `meta.json`. Plain data: counts and state only.

use super::GUEST_JSON_FILE;
use super::hooks::{SYNC_TIMEOUT, ShutdownRecord, SyncOutcome};
use super::writer::{Caps, Counts, Gap};
use crate::clock::rfc3339_utc;
use crate::sandbox::runner::evidence::Evidence;
use crate::sandbox::runner::evidence::memory::symbols::{KernelMap, parse_kallsyms_line};
use serde::Serialize;
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;

/// Most connections kept in detail; [`GuestSummary::reconnects`] still
/// counts them all.
pub const MAX_CONNECTIONS: usize = 256;
/// Most distinct unknown `ctl` events kept.
pub const MAX_UNKNOWN_CTL: usize = 32;
/// Most notes kept.
pub const MAX_NOTES: usize = 64;
/// Most `degraded` mounts and boot ids kept.
pub const MAX_DEGRADED: usize = 16;
pub const MAX_BOOTS: usize = 16;
/// Most tamper entries kept; [`GuestSummary::rejected`] still counts all.
pub const MAX_TAMPER: usize = 16;
/// Most audit tamper entries kept, apart from [`MAX_TAMPER`] so that
/// connection spam cannot crowd them out;
/// [`GuestSummary::audit_tamper_events`] still counts all.
pub const MAX_AUDIT_TAMPER: usize = 16;
/// Longest `degraded` text kept, in bytes.
pub const MAX_DEGRADED_LEN: usize = 256;
/// A helper whose connection closed more than this long before the end,
/// with no reconnect, died (a shutdown closes it only just before).
pub const DEATH_GRACE_S: i64 = 15;

/// A guest whose last heartbeat is older than this at detach went quiet.
pub const QUIET_S: i64 = 15;
/// A helper that has not connected this long after the login line never
/// connected; sooner, its absence is not judged.
pub const NEVER_CONNECTED_AFTER_LOGIN_S: i64 = 30;
/// The `meta.json` note for a helper that never connected.
pub const NEVER_CONNECTED_NOTE: &str = "the guest helper never connected";

/// Most mismatched symbols listed in `guest.json.kallsyms.examples`.
pub const MAX_KSYM_EXAMPLES: usize = 20;

/// How the guest's `/proc/kallsyms` compares with the embedded kernel map.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum KallsymsStatus {
    /// Every embedded code symbol is in the guest at the same address.
    Match,
    /// Some embedded code symbol is absent or at another address.
    Mismatch,
    /// Every guest address is zero (`kptr_restrict`, or a non-root reader).
    Hidden,
    /// No kallsyms text arrived.
    Missing,
    /// Text arrived, but not one line of it is a kallsyms line.
    Unparsed,
    /// The dump has a hole or no end: no `done` line, a gap in its line
    /// numbers, or the host's size cap was hit.
    Incomplete,
}

/// One embedded symbol the guest does not have where the map says.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KsymExample {
    /// From the embedded map, never from the guest.
    pub name: String,
    /// `0x…` address in the embedded map.
    pub embedded: String,
    /// Where the guest has the name instead: its first address for the
    /// name that is not one of the name's embedded addresses. `None` when
    /// it is simply missing (no such address; a name the map lists at
    /// several addresses may still sit at another of them).
    pub guest: Option<String>,
}

/// `guest.json.kallsyms`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Kallsyms {
    pub status: KallsymsStatus,
    /// Kallsyms lines received (every type, not only code).
    pub symbols: u64,
    /// Embedded code symbols the guest lacks at their address.
    pub mismatched: u64,
    /// The first [`MAX_KSYM_EXAMPLES`] of them, in address order.
    pub examples: Vec<KsymExample>,
}

/// Compares the guest's kallsyms text with `embedded`: for every code
/// symbol in the embedded map, whether the guest lists the same name at
/// the same address. Says nothing about completeness (see
/// [`GuestSummary::judge_kallsyms`]).
pub fn compare_kallsyms(guest_text: &str, embedded: &KernelMap) -> Kallsyms {
    let mut k = Kallsyms {
        status: KallsymsStatus::Missing,
        symbols: 0,
        mismatched: 0,
        examples: Vec::new(),
    };
    if guest_text.trim().is_empty() {
        return k;
    }
    // The text is at most the writer's kallsyms cap, so these stay bounded.
    let mut at: HashSet<(u64, &str)> = HashSet::new();
    // Every guest address per name, in text order.
    let mut by_name: HashMap<&str, Vec<u64>> = HashMap::new();
    let mut nonzero = false;
    for line in guest_text.lines() {
        let Some((addr, _, name)) = parse_kallsyms_line(line) else {
            continue;
        };
        k.symbols += 1;
        nonzero |= addr != 0;
        at.insert((addr, name));
        by_name.entry(name).or_default().push(addr);
    }
    if k.symbols == 0 {
        k.status = KallsymsStatus::Unparsed;
        return k;
    }
    if !nonzero {
        k.status = KallsymsStatus::Hidden;
        return k;
    }
    let embedded_at: HashSet<(u64, &str)> = embedded
        .symbols()
        .iter()
        .map(|(a, n)| (*a, n.as_str()))
        .collect();
    for (addr, name) in embedded.symbols() {
        if at.contains(&(*addr, name.as_str())) {
            continue;
        }
        k.mismatched += 1;
        if k.examples.len() < MAX_KSYM_EXAMPLES {
            k.examples.push(KsymExample {
                name: name.clone(),
                embedded: format!("{addr:#018x}"),
                guest: moved_to(&by_name, &embedded_at, name).map(|a| format!("{a:#018x}")),
            });
        }
    }
    k.status = if k.mismatched == 0 {
        KallsymsStatus::Match
    } else {
        KallsymsStatus::Mismatch
    };
    k
}

/// The first address the guest gives `name` that is not one of the name's
/// embedded addresses (see [`KsymExample::guest`]).
fn moved_to(
    by_name: &HashMap<&str, Vec<u64>>,
    embedded_at: &HashSet<(u64, &str)>,
    name: &str,
) -> Option<u64> {
    by_name
        .get(name)?
        .iter()
        .copied()
        .find(|&a| !embedded_at.contains(&(a, name)))
}

/// "1 symbol", "N symbols".
fn symbols_n(n: u64) -> String {
    if n == 1 {
        "1 symbol".into()
    } else {
        format!("{n} symbols")
    }
}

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
    /// Kernel-side loss reports per stream (`overflow` lines: a fanotify
    /// queue overflow, a connector `ENOBUFS`), one per line. The sys
    /// stream's are kept apart in [`CtlCounts::audit_lost`].
    pub overflow: BTreeMap<String, u64>,
    /// Audit records the kernel lost (the `count` of the sys stream's
    /// `overflow` lines, a delta of the kernel's `lost` counter).
    pub audit_lost: u64,
    /// Events the helper dropped half-assembled (`incomplete` lines: audit
    /// records whose `EOE` never came), summed per stream.
    pub incomplete: BTreeMap<String, u64>,
    /// Streams whose capture could not start (`unavailable`), once each.
    pub unavailable: Vec<String>,
    /// The guest kernel refused the audit rules for its 32-bit compat ABI
    /// (`compat_unavailable`, x86_64 only): `syscalls.jsonl` has the 64-bit
    /// calls but none made through `int 0x80` or by a 32-bit ELF.
    pub compat_unavailable: bool,
    /// What a `degraded` line named (a mount), once each.
    pub degraded: Vec<String>,
    /// Events this host does not know, once each.
    pub unknown: Vec<String>,
}

/// Everything the channel recorded; returned by `GuestChannel::finish`.
#[derive(Clone, Debug, Default)]
pub struct GuestSummary {
    pub connections: Vec<Connection>,
    /// Connections after the first (all of them, past [`MAX_CONNECTIONS`]).
    pub reconnects: u64,
    /// Reconnects that came after a memory checkpoint (whose snapshot
    /// resets the channel) with no other reconnect in between.
    pub reconnects_after_checkpoint: u64,
    /// The helper's version from its last v1 hello.
    pub helper: Option<String>,
    /// The helper start id from its last v1 hello (random hex).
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
    /// `capped_lines` per stream: what each capped stream lost for good.
    pub capped_dropped: Counts,
    pub bad_lines: u64,
    /// Connections closed for too many bad lines.
    pub bad_line_closes: u64,
    pub failed_lines: u64,
    /// The first create or write error in the evidence folder.
    pub write_error: Option<String>,
    pub ksym_done: bool,
    /// The kallsyms comparison; `None` when it never ran.
    pub kallsyms: Option<Kallsyms>,
    pub ctl: CtlCounts,
    /// Things worth telling the analyst (wrong version, closed connections).
    pub notes: Vec<String>,
    /// Distinct boot ids from v1 hellos, in order (at most
    /// [`MAX_BOOTS`]); more than one means the helper restarted.
    pub boots: Vec<String>,
    /// A connection was still open when the channel finished.
    pub ended_connected: bool,
    /// When a connection last closed (unix seconds), kept apart from
    /// `connections` so it holds past [`MAX_CONNECTIONS`].
    pub last_close: Option<i64>,
    /// When the channel finished (unix seconds).
    pub finished: Option<i64>,
    /// The writer's per-file limits, for the cap notes.
    pub caps: Caps,
    /// Why the channel never ran (set up failed, vsock refused).
    pub absent: Option<String>,
    /// Connections refused before they could replace the current one
    /// (wrong or missing key, garbage, timed out or evicted; all of them,
    /// past [`MAX_TAMPER`]). A restarted helper cannot re-authenticate (its
    /// key is read once), so it shows here, with no new connection.
    pub rejected: u64,
    /// Signs of tampering with the channel, oldest first (at most
    /// [`MAX_TAMPER`]); never carries guest-sent text.
    pub tamper: Vec<String>,
    /// Signs of tampering with the guest's audit settings, oldest first (at
    /// most [`MAX_AUDIT_TAMPER`]); written after `tamper` in `guest.json`.
    pub audit_tamper: Vec<String>,
    /// Every audit tamper line received, kept or not.
    pub audit_tamper_events: u64,
    /// The helper's shutdown request and its checkpoint; set by the runner.
    pub shutdown: Option<ShutdownRecord>,
    /// How the sync at detach went; set by the runner.
    pub sync_at_detach: Option<SyncOutcome>,
    /// When the console showed the guest's login line (unix seconds); set
    /// by the runner, `None` when no login was seen.
    pub login: Option<i64>,
}

/// The note for a sync at detach that timed out (the runner shows it on
/// the rail as it happens; `notes` repeats it for `meta.json`).
pub fn sync_timed_out_note() -> String {
    format!(
        "guest sync at detach timed out after {} s",
        SYNC_TIMEOUT.as_secs()
    )
}

impl GuestSummary {
    /// A session whose channel never ran: `reason` says why.
    pub fn absent(reason: String) -> GuestSummary {
        GuestSummary {
            absent: Some(reason),
            ..Default::default()
        }
    }

    pub(crate) fn note(&mut self, n: String) {
        if self.notes.len() < MAX_NOTES && !self.notes.contains(&n) {
            self.notes.push(n);
        }
    }

    /// Sets [`GuestSummary::kallsyms`] from the `ksym` text received:
    /// [`compare_kallsyms`], then `incomplete` instead of `match` or
    /// `mismatch` when the dump has a hole or no end.
    pub fn judge_kallsyms(&mut self, text: &str, embedded: &KernelMap) {
        let mut k = compare_kallsyms(text, embedded);
        if matches!(k.status, KallsymsStatus::Match | KallsymsStatus::Mismatch)
            && !self.ksym_whole()
        {
            k.status = KallsymsStatus::Incomplete;
        }
        self.kallsyms = Some(k);
    }

    /// The `ksym` dump ended (`done`) with no hole: one helper boot only
    /// (a second boot's numbering restarts, so its tail would splice onto
    /// the first dump), not capped, no gap in its line numbers (a dropped
    /// gap record may have been one), no ring drop reported by the helper.
    fn ksym_whole(&self) -> bool {
        self.ksym_done
            && self.boots.len() <= 1
            && !self.capped.contains(&"ksym")
            && !self.gaps.iter().any(|g| g.stream == "ksym")
            && self.gaps_dropped == 0
            && self.ctl.gap.get("ksym").copied().unwrap_or(0) == 0
    }

    /// Records a `ctl` line about the guest's audit settings, received at
    /// `at` (unix seconds, host clock), as a [`GuestSummary::audit_tamper`]
    /// entry (which `guest.json` lists under `tamper`); `notes` adds one note
    /// per entry, and one for those past the bound. Returns false (nothing recorded) for any other event, or
    /// a value that is not a number: the entry is rebuilt from known words
    /// and numbers only, never guest text.
    pub(crate) fn audit_ctl(&mut self, event: &str, count: Option<u64>, at: i64) -> bool {
        let num = |v: &str| v.parse::<u32>().ok();
        let what = match event {
            "audit_taken" | "audit_reset" => event.to_string(),
            "audit_tampered:remove_rule" => {
                format!("{event} count={}", count.unwrap_or(1))
            }
            e => match e.strip_prefix("audit_tampered:") {
                Some(rest) => match rest.split_once('=') {
                    Some((k @ ("enabled" | "failure"), v)) => match num(v) {
                        Some(v) => format!("audit_tampered:{k}={v}"),
                        None => return false,
                    },
                    _ => return false,
                },
                None => return false,
            },
        };
        self.audit_tamper_events = self.audit_tamper_events.saturating_add(1);
        if self.audit_tamper.len() < MAX_AUDIT_TAMPER {
            self.audit_tamper
                .push(format!("{what} at {}", rfc3339_utc(at)));
        }
        true
    }

    /// Syscall events lost in the guest: `(ring, incomplete, audit_lost)`.
    /// Ring drops are sample-tree lines; the other two count every audited
    /// event, so they can include processes outside the sample tree.
    fn syscall_loss(&self) -> (u64, u64, u64) {
        let get = |m: &BTreeMap<String, u64>| m.get("sys").copied().unwrap_or(0);
        (
            get(&self.ctl.gap),
            get(&self.ctl.incomplete),
            self.ctl.audit_lost,
        )
    }

    /// Ends observation of a running guest at `t` (unix seconds) when that
    /// is before [`GuestSummary::finished`]: the channel finishes only after
    /// the detach sync and the final checkpoint, which keeps the guest
    /// paused, so `silent_s` and the death note are measured from here.
    pub fn observed_until(&mut self, t: i64) {
        self.finished = Some(self.finished.map_or(t, |f| f.min(t)));
    }

    /// The last heartbeat's time, if it is more than [`QUIET_S`] older
    /// than `detached` (unix seconds): the guest may have frozen.
    pub fn quiet_since(&self, detached: i64) -> Option<i64> {
        let hb = self.last_heartbeat?;
        (detached - hb.at > QUIET_S).then_some(hb.at)
    }

    /// The note for a guest that went quiet (see
    /// [`GuestSummary::quiet_since`]) with a kernel panic on its console.
    pub fn note_kernel_panic(&mut self, quiet_since: i64) {
        self.note(format!(
            "the guest stopped responding at {}; the console shows a kernel panic",
            rfc3339_utc(quiet_since)
        ));
    }

    fn never_connected(&self) -> bool {
        self.connections.is_empty() && self.reconnects == 0
    }

    /// The last close time, unless a connection was open at the end.
    fn last_disconnect(&self) -> Option<i64> {
        if self.ended_connected {
            return None;
        }
        self.last_close
    }

    /// `guest.json`, as a JSON value.
    pub fn to_json(&self) -> serde_json::Value {
        let helper = (self.helper.is_some()
            || self.connections.iter().any(|c| c.version.is_some()))
        .then(|| {
            let protocol = self.connections.iter().rev().find_map(|c| c.version);
            json!({ "version": self.helper, "protocol": protocol, "boot": self.boot })
        });
        let gap = |s: &str| self.ctl.gap.get(s).copied().unwrap_or(0);
        let absent = self.absent.clone().or_else(|| {
            self.never_connected()
                .then(|| "the helper never connected".to_string())
        });
        let (ring, incomplete, audit_lost) = self.syscall_loss();
        let silent_s = match (self.last_heartbeat, self.finished) {
            (Some(hb), Some(end)) => Some((end - hb.at).max(0)),
            _ => None,
        };
        json!({
            "helper": helper,
            // The guest runs on the host's architecture; this names the
            // syscall table behind `syscalls.jsonl`.
            "arch": std::env::consts::ARCH,
            "connected": self.connections.first().map(|c| rfc3339_utc(c.connected)),
            "disconnected": self.last_disconnect().map(rfc3339_utc),
            "reconnects": self.reconnects,
            "reconnects_after_checkpoint": self.reconnects_after_checkpoint,
            "last_heartbeat": self.last_heartbeat.map(|h| rfc3339_utc(h.at)),
            "silent_s": silent_s,
            "lines": {
                "processes": self.counts.proc,
                "file_events": self.counts.file,
                "syscalls": self.counts.sys,
            },
            "dropped": {
                "proc": gap("proc"), "file": gap("file"), "ksym": gap("ksym"),
                "syscalls": ring.saturating_add(incomplete).saturating_add(audit_lost),
            },
            "syscall_loss": { "ring": ring, "incomplete": incomplete, "audit_lost": audit_lost },
            "capped": self.capped,
            "capped_dropped": self.capped_dropped,
            "bad_lines": self.bad_lines,
            "gaps": self.gaps,
            "rejected": self.rejected,
            "tamper": self.tamper.iter().chain(&self.audit_tamper).collect::<Vec<_>>(),
            "audit_tamper_events": self.audit_tamper_events,
            "overflow": self.ctl.overflow.values().fold(0u64, |a, b| a.saturating_add(*b)),
            "overflow_streams": self.ctl.overflow.keys().collect::<Vec<_>>(),
            "unavailable": self.ctl.unavailable,
            "compat_unavailable": self.ctl.compat_unavailable,
            "degraded": self.ctl.degraded,
            "kallsyms": self.kallsyms,
            "shutdown": self.shutdown.as_ref().map(|s| json!({
                "requested": rfc3339_utc(s.requested),
                "checkpoint": s.checkpoint,
            })),
            "sync_at_detach": self.sync_at_detach.map(SyncOutcome::as_str),
            "absent": absent,
        })
    }

    /// Writes `guest.json` into the evidence folder.
    pub fn write(&self, ev: &Evidence) -> io::Result<()> {
        let mut body = serde_json::to_vec_pretty(&self.to_json()).map_err(io::Error::other)?;
        body.push(b'\n');
        ev.write_atomic(GUEST_JSON_FILE, &body)
    }

    /// Short notes for `meta.json`. They can carry guest-sent text (a
    /// mount name): sanitize before showing.
    pub fn notes(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut add = |n: String| {
            if !out.contains(&n) {
                out.push(n);
            }
        };
        // A channel that never ran was already noted with its reason.
        if self.absent.is_some() {
            return out;
        }
        if self.never_connected() {
            match (self.login, self.finished) {
                (Some(l), Some(end)) if end - l >= NEVER_CONNECTED_AFTER_LOGIN_S => {
                    add(NEVER_CONNECTED_NOTE.into());
                }
                // Logged in, but too recently to judge.
                (Some(_), _) => {}
                // No login line: the guest never got that far, or nothing
                // watched the console for one.
                (None, _) => add(format!(
                    "{NEVER_CONNECTED_NOTE} (no console login was seen)"
                )),
            }
        }
        if let (Some(t), Some(end)) = (self.last_disconnect(), self.finished)
            && end - t > DEATH_GRACE_S
        {
            add(format!(
                "the guest helper disconnected at {} and did not come back",
                rfc3339_utc(t)
            ));
        }
        if self.rejected > 0 {
            add(format!(
                "{} connection(s) to the guest channel did not authenticate",
                self.rejected
            ));
        }
        if self.boots.len() > 1 {
            add("the guest helper restarted during the session; some lines may be missing".into());
        }
        for &s in &self.capped {
            add(match s {
                "proc" => format!("guest proc lines capped at {}", self.caps.proc),
                "file" => format!("guest file lines capped at {}", self.caps.file),
                "sys" => format!("guest sys lines capped at {}", self.caps.sys),
                _ => format!("guest kallsyms capped at {} bytes", self.caps.ksym_bytes),
            });
        }
        // A helper that never connected already has its note.
        if let Some(k) = self.kallsyms.as_ref().filter(|_| !self.never_connected()) {
            let n = k.mismatched;
            match k.status {
                KallsymsStatus::Match => {}
                KallsymsStatus::Mismatch => {
                    add(format!("guest kallsyms: mismatch at {}", symbols_n(n)))
                }
                KallsymsStatus::Hidden => {
                    add("guest kallsyms: hidden (every address is zero)".into())
                }
                KallsymsStatus::Missing => add("guest kallsyms: missing".into()),
                KallsymsStatus::Unparsed => add("guest kallsyms: unparsed".into()),
                KallsymsStatus::Incomplete if n > 0 => add(format!(
                    "guest kallsyms: incomplete (mismatch at {} in what arrived)",
                    symbols_n(n)
                )),
                KallsymsStatus::Incomplete => add("guest kallsyms: incomplete".into()),
            }
        }
        let (ring, incomplete, audit_lost) = self.syscall_loss();
        let lost = ring.saturating_add(incomplete).saturating_add(audit_lost);
        if lost > 0 {
            add(format!(
                "guest syscall trace lost {lost} event(s) in the guest (ring {ring}, incomplete {incomplete}, audit backlog {audit_lost}; the last two are guest-wide and may include non-sample events)"
            ));
        }
        for e in &self.audit_tamper {
            add(format!(
                "guest audit tampered with: {e}; the syscall trace may be incomplete"
            ));
        }
        let more = self
            .audit_tamper_events
            .saturating_sub(self.audit_tamper.len() as u64);
        if more > 0 {
            add(format!(
                "guest audit tampered with {more} more time(s); the syscall trace may be incomplete"
            ));
        }
        if self.bad_lines > 0 {
            add(format!(
                "the guest helper sent {} bad line(s) (over the 64 KiB line limit or not a known shape); they were dropped",
                self.bad_lines
            ));
        }
        for stream in ["proc", "file"] {
            let missing = self
                .gaps
                .iter()
                .filter(|g| g.stream == stream)
                .map(|g| g.to.saturating_sub(g.from).saturating_add(1))
                .fold(0u64, u64::saturating_add);
            let reported = self.ctl.gap.get(stream).copied().unwrap_or(0);
            if missing > 0 || reported > 0 {
                add(format!(
                    "guest {stream} lines missing: {missing} never arrived, the helper reported dropping {reported}; see guest.json gaps"
                ));
            }
        }
        if self.gaps_dropped > 0 {
            add(format!(
                "{} more guest line gap(s) not listed in guest.json",
                self.gaps_dropped
            ));
        }
        for (stream, n) in &self.ctl.overflow {
            add(format!(
                "guest {stream} capture overflowed in the guest kernel {n} time(s); events were lost"
            ));
        }
        if self.sync_at_detach == Some(SyncOutcome::TimedOut) {
            add(sync_timed_out_note());
        }
        for n in &self.notes {
            add(n.clone());
        }
        for s in &self.ctl.unavailable {
            add(format!("guest {s} capture unavailable"));
        }
        if self.ctl.compat_unavailable {
            add("guest sys capture of the 32-bit ABI unavailable: the kernel refused its audit rules, so syscalls made through int 0x80 or by a 32-bit ELF are not in syscalls.jsonl".to_string());
        }
        for d in &self.ctl.degraded {
            add(match d.strip_suffix(":unwatched") {
                Some(m) => format!("guest file capture is not watching {m}"),
                None => format!(
                    "guest file capture on {d} sees modifications only (no create/delete/rename)"
                ),
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        FILE_EVENTS_FILE, GUEST_JSON_FILE, GuestChannel, KALLSYMS_FILE, PROCESSES_FILE,
        SYSCALLS_FILE,
    };
    use super::*;
    use crate::sandbox::runner::evidence::{Evidence, EvidenceSpec};
    use std::fs;

    const T0: i64 = 1_795_000_000;

    fn connected() -> GuestSummary {
        let mut s = GuestSummary {
            connections: vec![
                Connection {
                    connected: T0,
                    disconnected: Some(T0 + 10),
                    version: Some(1),
                },
                Connection {
                    connected: T0 + 12,
                    disconnected: Some(T0 + 100),
                    version: Some(1),
                },
            ],
            reconnects: 1,
            helper: Some("0.1.0".into()),
            boot: Some("2026-11-23T10:00:00Z".into()),
            boots: vec!["2026-11-23T10:00:00Z".into()],
            last_heartbeat: Some(Heartbeat {
                at: T0 + 95,
                uptime_s: 90,
                queued: 0,
            }),
            counts: Counts {
                proc: 3,
                file: 5,
                sys: 0,
                ksym: 0,
            },
            gaps: vec![Gap {
                stream: "proc",
                from: 2,
                to: 3,
            }],
            capped: vec!["file"],
            capped_dropped: Counts {
                file: 7,
                ..Counts::default()
            },
            bad_lines: 2,
            ended_connected: true,
            last_close: Some(T0 + 100),
            finished: Some(T0 + 100),
            ..Default::default()
        };
        s.ctl.gap.insert("file".into(), 4);
        s.ctl.gap.insert("proc".into(), 1);
        s.ctl.overflow.insert("file".into(), 2);
        s.ctl.overflow.insert("proc".into(), 1);
        s.ctl.unavailable.push("sys".into());
        s.ctl.degraded.push("/run".into());
        s
    }

    #[test]
    fn guest_json_shape_when_connected() {
        let j = connected().to_json();
        assert_eq!(j["helper"]["version"], "0.1.0");
        assert_eq!(j["helper"]["protocol"], 1);
        assert_eq!(j["helper"]["boot"], "2026-11-23T10:00:00Z");
        assert_eq!(
            j["arch"],
            std::env::consts::ARCH,
            "the guest's architecture is the host's"
        );
        assert_eq!(j["connected"], crate::clock::rfc3339_utc(T0));
        assert!(j["disconnected"].is_null(), "ended connected");
        assert_eq!(j["reconnects"], 1);
        assert_eq!(j["last_heartbeat"], crate::clock::rfc3339_utc(T0 + 95));
        assert_eq!(j["silent_s"], 5);
        assert_eq!(
            j["lines"],
            serde_json::json!({"processes": 3, "file_events": 5, "syscalls": 0})
        );
        assert_eq!(
            j["dropped"],
            serde_json::json!({"proc": 1, "file": 4, "ksym": 0, "syscalls": 0})
        );
        assert_eq!(j["capped"], serde_json::json!(["file"]));
        assert_eq!(
            j["capped_dropped"],
            serde_json::json!({"proc": 0, "file": 7, "sys": 0, "ksym": 0})
        );
        assert_eq!(j["bad_lines"], 2);
        assert_eq!(
            j["gaps"],
            serde_json::json!([{"stream": "proc", "from": 2, "to": 3}])
        );
        assert_eq!(j["tamper"], serde_json::json!([]));
        assert_eq!(j["rejected"], 0);
        assert!(
            !connected()
                .notes()
                .iter()
                .any(|n| n.contains("did not authenticate"))
        );
        let mut r = connected();
        r.rejected = 3;
        r.tamper.push("unauthenticated connection at T".into());
        let j = r.to_json();
        assert_eq!(j["rejected"], 3);
        assert_eq!(
            j["tamper"],
            serde_json::json!(["unauthenticated connection at T"])
        );
        assert!(
            r.notes()
                .contains(&"3 connection(s) to the guest channel did not authenticate".to_string())
        );
        assert_eq!(j["overflow"], 3);
        assert_eq!(j["overflow_streams"], serde_json::json!(["file", "proc"]));
        assert_eq!(j["unavailable"], serde_json::json!(["sys"]));
        assert_eq!(j["compat_unavailable"], false);
        assert_eq!(j["degraded"], serde_json::json!(["/run"]));
        for k in ["kallsyms", "shutdown", "sync_at_detach", "absent"] {
            assert!(j.get(k).is_some_and(|v| v.is_null()), "{k} is null");
        }
        // Ended disconnected: the last disconnect time.
        let mut s = connected();
        s.ended_connected = false;
        assert_eq!(
            s.to_json()["disconnected"],
            crate::clock::rfc3339_utc(T0 + 100)
        );
    }

    #[test]
    fn absent_when_never_connected() {
        if crate::sandbox::runner::evidence::memory::symbols::embedded_is_placeholder() {
            eprintln!("skipped: this host's kernel map is a placeholder (it adds a kallsyms note)");
            return;
        }
        let base = std::env::temp_dir().join(format!("fg-abs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ev = Evidence::create(&EvidenceSpec {
            dir: base.clone(),
            name: "s".into(),
            owner: None,
        })
        .unwrap();
        let ch = GuestChannel::start(&ev, &base.join("v.sock_5100"), None, None).unwrap();
        let sum = ch.finish();
        sum.write(&ev).unwrap();
        let text = fs::read_to_string(ev.dir().join(GUEST_JSON_FILE)).unwrap();
        assert!(text.ends_with("}\n"));
        let j: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(j["absent"], "the helper never connected");
        assert!(j["helper"].is_null());
        assert!(j["connected"].is_null());
        for f in [
            PROCESSES_FILE,
            FILE_EVENTS_FILE,
            SYSCALLS_FILE,
            KALLSYMS_FILE,
        ] {
            assert!(!ev.dir().join(f).exists(), "{f} not created");
        }
        assert_eq!(
            sum.notes(),
            ["the guest helper never connected (no console login was seen)"]
        );

        // Setup failed: the reason, and no note of its own (the runner
        // already made one).
        let s = GuestSummary::absent("guest activity capture unavailable: x".into());
        assert_eq!(
            s.to_json()["absent"],
            "guest activity capture unavailable: x"
        );
        assert!(s.notes().is_empty());
        drop(ev);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn notes_name_death_and_caps() {
        let mut s = connected();
        assert!(
            !s.notes().iter().any(|n| n.contains("did not come back")),
            "still connected at the end"
        );
        // Closed 20 s before the end, no reconnect: died.
        s.ended_connected = false;
        s.last_close = Some(T0 + 80);
        let notes = s.notes();
        assert!(notes.contains(&format!(
            "the guest helper disconnected at {} and did not come back",
            crate::clock::rfc3339_utc(T0 + 80)
        )));
        assert!(notes.contains(&format!(
            "guest file lines capped at {}",
            Caps::default().file
        )));
        assert!(notes.contains(&"guest sys capture unavailable".to_string()));
        assert!(
            notes.contains(
                &"guest file capture on /run sees modifications only (no create/delete/rename)"
                    .to_string()
            )
        );
        s.ctl.degraded.push("/dev/shm:unwatched".into());
        assert!(
            s.notes()
                .contains(&"guest file capture is not watching /dev/shm".to_string())
        );
        s.ctl.compat_unavailable = true;
        assert!(s.to_json()["compat_unavailable"] == true);
        assert!(
            s.notes()
                .iter()
                .any(|n| n.starts_with("guest sys capture of the 32-bit ABI unavailable"))
        );
        // The last close counts even when `connections` is full.
        s.connections.clear();
        s.reconnects = 300;
        assert!(s.notes().iter().any(|n| n.contains("did not come back")));
        assert_eq!(
            s.to_json()["disconnected"],
            crate::clock::rfc3339_utc(T0 + 80)
        );
        // Closed within 15 s of the end: an ordinary shutdown.
        s.last_close = Some(T0 + 90);
        assert!(!s.notes().iter().any(|n| n.contains("did not come back")));
        // The channel's own notes come through.
        let mut f = GuestSummary {
            connections: vec![Connection {
                connected: T0,
                disconnected: None,
                version: Some(1),
            }],
            ended_connected: true,
            finished: Some(T0 + 5),
            ..Default::default()
        };
        f.note("x".into());
        let notes = f.notes();
        assert!(notes.contains(&"x".to_string()));
    }

    /// An arm64-style map: three code symbols.
    const KMAP: &str = "# iomem\n\
  80200000-813bffff : Kernel code\n\
  816a0000-8185ffff : Kernel data\n\
# kallsyms\n\
ffff800008010000 T _stext\n\
ffff800008010040 t foo\n\
ffff800008010100 T bar\n";

    /// The same kernel's kallsyms as the guest shows it, data symbol and
    /// all.
    const GUEST_KSYMS: &str = "ffff800008010000 T _stext\n\
ffff800008010040 t foo\n\
ffff800008010100 T bar\n\
ffff800009000000 D some_data\n";

    fn kmap() -> KernelMap {
        KernelMap::parse(KMAP).unwrap()
    }

    /// A summary whose `ksym` stream ended cleanly.
    fn ksym_complete() -> GuestSummary {
        let mut s = connected();
        s.seen.ksym = 3;
        s.counts.ksym = 3;
        s.ksym_done = true;
        s
    }

    #[test]
    fn kallsyms_match() {
        let k = compare_kallsyms(GUEST_KSYMS, &kmap());
        assert_eq!(k.status, KallsymsStatus::Match);
        assert_eq!(k.symbols, 4);
        assert_eq!(k.mismatched, 0);
        assert!(k.examples.is_empty());

        let mut s = ksym_complete();
        s.judge_kallsyms(GUEST_KSYMS, &kmap());
        let j = s.to_json();
        assert_eq!(
            j["kallsyms"],
            serde_json::json!({"status": "match", "symbols": 4, "mismatched": 0, "examples": []})
        );
        assert!(!s.notes().iter().any(|n| n.contains("kallsyms")));
    }

    #[test]
    fn kallsyms_mismatch_lists_examples() {
        // `bar` moved, `foo` gone.
        let guest = "ffff800008010000 T _stext\nffff800008010200 T bar\n";
        let k = compare_kallsyms(guest, &kmap());
        assert_eq!(k.status, KallsymsStatus::Mismatch);
        assert_eq!(k.symbols, 2);
        assert_eq!(k.mismatched, 2);
        assert_eq!(
            k.examples,
            [
                KsymExample {
                    name: "foo".into(),
                    embedded: "0xffff800008010040".into(),
                    guest: None,
                },
                KsymExample {
                    name: "bar".into(),
                    embedded: "0xffff800008010100".into(),
                    guest: Some("0xffff800008010200".into()),
                },
            ]
        );
        let mut s = ksym_complete();
        s.judge_kallsyms(guest, &kmap());
        assert_eq!(s.to_json()["kallsyms"]["status"], "mismatch");
        assert!(
            s.notes()
                .contains(&"guest kallsyms: mismatch at 2 symbols".to_string())
        );

        // A whole other kernel: every symbol slid; examples stop at 20.
        let mut map = String::from(KMAP);
        let mut slid = String::new();
        for i in 0..30u64 {
            let a = 0xffff_8000_0801_1000 + i * 0x10;
            map.push_str(&format!("{a:016x} t f{i}\n"));
            slid.push_str(&format!("{:016x} t f{i}\n", a + 0x20_0000));
        }
        let k = compare_kallsyms(&slid, &KernelMap::parse(&map).unwrap());
        assert_eq!(k.status, KallsymsStatus::Mismatch);
        assert_eq!(k.mismatched, 33);
        assert_eq!(k.examples.len(), MAX_KSYM_EXAMPLES);
        assert_eq!(k.examples[0].name, "_stext");
    }

    #[test]
    fn kallsyms_example_shows_a_move_not_a_twin() {
        // `show` sits at two addresses in the map (two static functions).
        let map = format!("{KMAP}ffff800008010200 t show\nffff800008010300 t show\n");
        let map = KernelMap::parse(&map).unwrap();
        let base = "ffff800008010000 T _stext\nffff800008010040 t foo\nffff800008010100 T bar\n";
        // The guest has only the first: the second is missing, not moved.
        let k = compare_kallsyms(&format!("{base}ffff800008010200 t show\n"), &map);
        assert_eq!(k.mismatched, 1);
        assert_eq!(k.examples[0].embedded, "0xffff800008010300");
        assert_eq!(k.examples[0].guest, None);
        // The first, plus one elsewhere: that one is where it moved.
        let guest = format!("{base}ffff800008010200 t show\nffff800008090000 t show\n");
        let k = compare_kallsyms(&guest, &map);
        assert_eq!(k.mismatched, 1);
        assert_eq!(k.examples[0].guest.as_deref(), Some("0xffff800008090000"));
        // One mismatch: singular.
        let mut s = ksym_complete();
        s.judge_kallsyms(&guest, &map);
        assert!(
            s.notes()
                .contains(&"guest kallsyms: mismatch at 1 symbol".to_string())
        );
    }

    #[test]
    fn kallsyms_hidden_when_all_zero() {
        let hidden: String = GUEST_KSYMS
            .lines()
            .map(|l| format!("0000000000000000{}\n", &l[16..]))
            .collect();
        assert!(hidden.starts_with("0000000000000000 T _stext"));
        let k = compare_kallsyms(&hidden, &kmap());
        assert_eq!(k.status, KallsymsStatus::Hidden);
        assert_eq!(k.symbols, 4);
        let mut s = ksym_complete();
        s.judge_kallsyms(&hidden, &kmap());
        assert_eq!(s.to_json()["kallsyms"]["status"], "hidden");
        assert!(
            s.notes()
                .iter()
                .any(|n| n.starts_with("guest kallsyms: hidden"))
        );
    }

    #[test]
    fn kallsyms_incomplete_without_done() {
        let judged = |s: &mut GuestSummary| {
            s.judge_kallsyms(GUEST_KSYMS, &kmap());
            s.kallsyms.clone().unwrap().status
        };
        let mut s = ksym_complete();
        assert_eq!(judged(&mut s), KallsymsStatus::Match);
        // No `done`.
        let mut s = ksym_complete();
        s.ksym_done = false;
        assert_eq!(judged(&mut s), KallsymsStatus::Incomplete);
        assert!(
            s.notes()
                .contains(&"guest kallsyms: incomplete".to_string())
        );
        // Capped.
        let mut s = ksym_complete();
        s.capped.push("ksym");
        assert_eq!(judged(&mut s), KallsymsStatus::Incomplete);
        // A hole in the line numbers, seen by the host or reported by the
        // helper's ring.
        let mut s = ksym_complete();
        s.gaps.push(Gap {
            stream: "ksym",
            from: 2,
            to: 2,
        });
        assert_eq!(judged(&mut s), KallsymsStatus::Incomplete);
        let mut s = ksym_complete();
        s.ctl.gap.insert("ksym".into(), 1);
        assert_eq!(judged(&mut s), KallsymsStatus::Incomplete);
        let mut s = ksym_complete();
        s.gaps_dropped = 1;
        assert_eq!(judged(&mut s), KallsymsStatus::Incomplete);
        // A second helper boot: its lines restart at 1, so a whole-looking
        // stream may be two reads spliced together.
        let mut s = ksym_complete();
        s.boots.push("2026-11-23T10:05:00Z".into());
        assert_eq!(judged(&mut s), KallsymsStatus::Incomplete);
        // A ring drop shows in `dropped` too.
        let mut s = ksym_complete();
        s.ctl.gap.insert("ksym".into(), 2);
        assert_eq!(s.to_json()["dropped"]["ksym"], 2);
        // Mismatches in a partial dump still count, and the note says so.
        let mut s = ksym_complete();
        s.ksym_done = false;
        s.judge_kallsyms("ffff800008010000 T _stext\n", &kmap());
        let k = s.kallsyms.clone().unwrap();
        assert_eq!(k.status, KallsymsStatus::Incomplete);
        assert_eq!(k.mismatched, 2);
        assert!(s.notes().contains(
            &"guest kallsyms: incomplete (mismatch at 2 symbols in what arrived)".to_string()
        ));
    }

    #[test]
    fn kallsyms_missing_and_unparsed() {
        // Nothing on the stream.
        let mut s = connected();
        s.judge_kallsyms("", &kmap());
        assert_eq!(s.kallsyms.clone().unwrap().status, KallsymsStatus::Missing);
        assert!(s.notes().contains(&"guest kallsyms: missing".to_string()));
        // Text that is not kallsyms.
        let k = compare_kallsyms("hello\nworld wide web\n", &kmap());
        assert_eq!(k.status, KallsymsStatus::Unparsed);
        assert_eq!(k.symbols, 0);
        let mut s = ksym_complete();
        s.judge_kallsyms("hello\n", &kmap());
        assert!(s.notes().contains(&"guest kallsyms: unparsed".to_string()));
        // A helper that never connected has its own note, not this one.
        let mut s = GuestSummary::default();
        s.judge_kallsyms("", &kmap());
        assert_eq!(s.to_json()["kallsyms"]["status"], "missing");
        assert_eq!(
            s.notes(),
            ["the guest helper never connected (no console login was seen)"]
        );
    }

    #[test]
    fn shutdown_sync_and_a_quiet_guest() {
        let mut s = connected();
        s.shutdown = Some(ShutdownRecord {
            requested: T0 + 90,
            checkpoint: "done".into(),
        });
        s.sync_at_detach = Some(SyncOutcome::TimedOut);
        let j = s.to_json();
        assert_eq!(
            j["shutdown"],
            serde_json::json!({"requested": rfc3339_utc(T0 + 90), "checkpoint": "done"})
        );
        assert_eq!(j["sync_at_detach"], "timed out");
        assert!(
            s.notes()
                .contains(&"guest sync at detach timed out after 5 s".to_string())
        );
        s.sync_at_detach = Some(SyncOutcome::Done);
        assert!(!s.notes().iter().any(|n| n.contains("sync")));
        // Last heartbeat at T0 + 95: quiet only past 15 s.
        assert_eq!(s.quiet_since(T0 + 110), None);
        assert_eq!(s.quiet_since(T0 + 111), Some(T0 + 95));
        s.note_kernel_panic(T0 + 95);
        assert!(s.notes().contains(&format!(
            "the guest stopped responding at {}; the console shows a kernel panic",
            rfc3339_utc(T0 + 95)
        )));
        assert_eq!(GuestSummary::default().quiet_since(T0), None);
    }

    #[test]
    fn silence_and_death_are_measured_from_the_detach_not_the_finish() {
        // Detach at T0 + 97, 2 s after the last heartbeat; the helper's
        // connection closed at T0 + 90 (a poweroff the analyst detached
        // from). The sync and a long paused final checkpoint put the
        // channel's own finish at T0 + 120.
        let mut s = connected();
        s.ended_connected = false;
        s.last_close = Some(T0 + 90);
        s.finished = Some(T0 + 120);
        assert_eq!(s.to_json()["silent_s"], 25);
        assert!(s.notes().iter().any(|n| n.contains("did not come back")));
        s.observed_until(T0 + 97);
        assert_eq!(s.to_json()["silent_s"], 2);
        assert!(!s.notes().iter().any(|n| n.contains("did not come back")));
        // Never moved later.
        s.observed_until(T0 + 200);
        assert_eq!(s.finished, Some(T0 + 97));
    }

    #[test]
    fn notes_flag_helper_restart() {
        let mut s = connected();
        let restart = "the guest helper restarted during the session; some lines may be missing";
        assert!(!s.notes().iter().any(|n| n == restart));
        s.boots.push("2026-11-23T10:05:00Z".into());
        assert!(s.notes().iter().any(|n| n == restart));
    }

    #[test]
    fn audit_taken_is_a_tamper_note() {
        let mut s = connected();
        assert!(s.audit_ctl("audit_taken", None, T0 + 30));
        let t = rfc3339_utc(T0 + 30);
        let j = s.to_json();
        assert_eq!(
            j["tamper"],
            serde_json::json!([format!("audit_taken at {t}")])
        );
        assert!(s.notes().contains(&format!(
            "guest audit tampered with: audit_taken at {t}; the syscall trace may be incomplete"
        )));
        // The other audit changes, each with its value, never guest text.
        assert!(s.audit_ctl("audit_reset", None, T0 + 31));
        assert!(s.audit_ctl("audit_tampered:enabled=0", None, T0 + 32));
        assert!(s.audit_ctl("audit_tampered:failure=2", None, T0 + 33));
        assert!(s.audit_ctl("audit_tampered:remove_rule", Some(2), T0 + 34));
        let tamper = s.to_json()["tamper"].clone();
        assert_eq!(
            tamper,
            serde_json::json!([
                format!("audit_taken at {t}"),
                format!("audit_reset at {}", rfc3339_utc(T0 + 31)),
                format!("audit_tampered:enabled=0 at {}", rfc3339_utc(T0 + 32)),
                format!("audit_tampered:failure=2 at {}", rfc3339_utc(T0 + 33)),
                format!(
                    "audit_tampered:remove_rule count=2 at {}",
                    rfc3339_utc(T0 + 34)
                ),
            ])
        );
        // A value that is not a number, or another event: not audit tamper.
        assert!(!s.audit_ctl("audit_tampered:enabled=<script>", None, T0));
        assert!(!s.audit_ctl("audit_tampered:other", None, T0));
        assert!(!s.audit_ctl("overflow", None, T0));
        assert_eq!(s.audit_tamper.len(), 5);
        assert!(s.tamper.is_empty(), "connection entries are kept apart");
        // Bounded on its own, and counted past the bound with a note.
        for i in 0..40 {
            s.audit_ctl("audit_taken", None, T0 + 40 + i);
        }
        assert_eq!(s.audit_tamper.len(), MAX_AUDIT_TAMPER);
        assert_eq!(s.audit_tamper_events, 45);
        assert_eq!(s.to_json()["audit_tamper_events"], 45);
        assert!(
            s.notes().contains(
                &"guest audit tampered with 29 more time(s); the syscall trace may be incomplete"
                    .to_string()
            )
        );
    }

    #[test]
    fn connection_spam_cannot_hide_audit_tamper() {
        let mut s = connected();
        // 20 unauthenticated connections fill the connection bound first.
        for i in 0..20 {
            s.rejected += 1;
            if s.tamper.len() < MAX_TAMPER {
                s.tamper.push(format!("unauthenticated connection at {i}"));
            }
        }
        assert_eq!(s.tamper.len(), MAX_TAMPER);
        assert!(s.audit_ctl("audit_taken", None, T0 + 50));
        let entry = format!("audit_taken at {}", rfc3339_utc(T0 + 50));
        let tamper = s.to_json()["tamper"].clone();
        let tamper = tamper.as_array().unwrap();
        assert_eq!(tamper.len(), MAX_TAMPER + 1);
        assert_eq!(tamper[MAX_TAMPER], entry.as_str());
        assert!(s.notes().contains(&format!(
            "guest audit tampered with: {entry}; the syscall trace may be incomplete"
        )));
        // Notes from elsewhere filling the note list do not hide it either.
        for i in 0..(MAX_NOTES + 5) {
            s.note(format!("filler {i}"));
        }
        assert!(s.notes().iter().any(|n| n.contains(&entry)));
    }

    #[test]
    fn syscall_losses_are_counted_and_noted() {
        let mut s = connected();
        let j = s.to_json();
        assert_eq!(j["dropped"]["syscalls"], 0);
        assert!(!s.notes().iter().any(|n| n.contains("syscall trace lost")));
        s.ctl.gap.insert("sys".into(), 3);
        s.ctl.incomplete.insert("sys".into(), 2);
        s.ctl.audit_lost = 5;
        let j = s.to_json();
        assert!(j["dropped"].get("sys").is_none(), "one syscall total only");
        assert_eq!(j["dropped"]["syscalls"], 10);
        // Audit's lost records are not fanotify overflow.
        assert_eq!(j["overflow"], connected().to_json()["overflow"]);
        assert_eq!(
            j["syscall_loss"],
            serde_json::json!({"ring": 3, "incomplete": 2, "audit_lost": 5})
        );
        assert!(s.notes().contains(
            &"guest syscall trace lost 10 event(s) in the guest (ring 3, incomplete 2, audit backlog 5; the last two are guest-wide and may include non-sample events)"
                .to_string()
        ));
    }

    #[test]
    fn never_connected_is_noted_only_30_s_after_login() {
        let at = |login: Option<i64>, end: i64| GuestSummary {
            login,
            finished: Some(end),
            ..Default::default()
        };
        assert!(
            at(Some(T0), T0 + 29).notes().is_empty(),
            "too soon to judge"
        );
        assert_eq!(at(Some(T0), T0 + 30).notes(), [NEVER_CONNECTED_NOTE]);
        assert_eq!(
            at(None, T0 + 5).notes(),
            ["the guest helper never connected (no console login was seen)"]
        );
        // guest.json records the absence either way.
        assert_eq!(
            at(Some(T0), T0 + 1).to_json()["absent"],
            "the helper never connected"
        );
        // A helper that did connect gets no such note.
        let mut c = connected();
        c.login = Some(T0 - 100);
        assert!(!c.notes().iter().any(|n| n.contains("never connected")));
    }

    #[test]
    fn bad_lines_gaps_and_overflow_are_noted() {
        let notes = connected().notes();
        let has = |want: &str| notes.iter().any(|n| n == want);
        assert!(has(
            "the guest helper sent 2 bad line(s) (over the 64 KiB line limit or not a known shape); they were dropped"
        ));
        assert!(has(
            "guest proc lines missing: 2 never arrived, the helper reported dropping 1; see guest.json gaps"
        ));
        assert!(has(
            "guest file lines missing: 0 never arrived, the helper reported dropping 4; see guest.json gaps"
        ));
        assert!(has(
            "guest file capture overflowed in the guest kernel 2 time(s); events were lost"
        ));
        assert!(has(
            "guest proc capture overflowed in the guest kernel 1 time(s); events were lost"
        ));
        let mut s = connected();
        s.gaps_dropped = 3;
        assert!(
            s.notes()
                .contains(&"3 more guest line gap(s) not listed in guest.json".to_string())
        );
        // None of them for a clean session.
        let mut clean = connected();
        clean.bad_lines = 0;
        clean.gaps.clear();
        clean.ctl.gap.clear();
        clean.ctl.overflow.clear();
        assert!(!clean.notes().iter().any(|n| n.contains("bad line")
            || n.contains("lines missing")
            || n.contains("overflowed")));
    }
}
