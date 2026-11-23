//! What the guest channel saw over a session: written as `guest.json` and
//! turned into notes for `meta.json`. Plain data: counts and state only.

use super::GUEST_JSON_FILE;
use super::writer::{Caps, Counts, Gap};
use crate::clock::rfc3339_utc;
use crate::sandbox::runner::evidence::Evidence;
use serde_json::json;
use std::collections::BTreeMap;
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
/// Longest `degraded` text kept, in bytes.
pub const MAX_DEGRADED_LEN: usize = 256;
/// A helper whose connection closed more than this long before the end,
/// with no reconnect, died (a shutdown closes it only just before).
pub const DEATH_GRACE_S: i64 = 15;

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

    /// `guest.json`, as a JSON value. Fields filled by later slices
    /// (`kallsyms`, `shutdown`, `sync_at_detach`) are empty.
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
        let silent_s = match (self.last_heartbeat, self.finished) {
            (Some(hb), Some(end)) => Some((end - hb.at).max(0)),
            _ => None,
        };
        json!({
            "helper": helper,
            "connected": self.connections.first().map(|c| rfc3339_utc(c.connected)),
            "disconnected": self.last_disconnect().map(rfc3339_utc),
            "reconnects": self.reconnects,
            "last_heartbeat": self.last_heartbeat.map(|h| rfc3339_utc(h.at)),
            "silent_s": silent_s,
            "lines": {
                "processes": self.counts.proc,
                "file_events": self.counts.file,
                "syscalls": self.counts.sys,
            },
            "dropped": { "proc": gap("proc"), "file": gap("file"), "sys": gap("sys") },
            "capped": self.capped,
            "bad_lines": self.bad_lines,
            "gaps": self.gaps,
            "rejected": self.rejected,
            "tamper": self.tamper,
            "overflow": self.ctl.overflow.values().sum::<u64>(),
            "overflow_streams": self.ctl.overflow.keys().collect::<Vec<_>>(),
            "unavailable": self.ctl.unavailable,
            "degraded": self.ctl.degraded,
            "kallsyms": null,
            "shutdown": null,
            "sync_at_detach": null,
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
            add("the guest helper never connected".into());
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
        for n in &self.notes {
            add(n.clone());
        }
        for s in &self.ctl.unavailable {
            add(format!("guest {s} capture unavailable"));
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
            serde_json::json!({"proc": 1, "file": 4, "sys": 0})
        );
        assert_eq!(j["capped"], serde_json::json!(["file"]));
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
        assert_eq!(sum.notes(), ["the guest helper never connected"]);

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

    #[test]
    fn notes_flag_helper_restart() {
        let mut s = connected();
        let restart = "the guest helper restarted during the session; some lines may be missing";
        assert!(!s.notes().iter().any(|n| n == restart));
        s.boots.push("2026-11-23T10:05:00Z".into());
        assert!(s.notes().iter().any(|n| n == restart));
    }
}
