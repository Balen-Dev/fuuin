//! Signs: rules over a session's evidence, each fired, clear, noted or not
//! checked, in a fixed order so the page can show what was checked.

use crate::report::folder::{CoverageStatus, Folder};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

mod disk;
mod guest;

pub use disk::{HOUSEKEEPING, is_housekeeping};
use disk::{hidden_files, log_deleted, new_executables, persistence, system_binaries};

/// What a rule found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The rule matched.
    Fired,
    /// The check ran and found nothing.
    Clear,
    /// Shown with its detail; not counted as fired.
    Noted,
    /// The evidence was absent or unreadable; the reason is in the note.
    NotChecked,
}

/// A MITRE ATT&CK technique.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Attack {
    pub id: &'static str,
    pub name: &'static str,
}

/// One rule's result, as `report.json.signs` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Sign {
    pub id: &'static str,
    pub title: &'static str,
    pub section: &'static str,
    pub status: Status,
    pub detail: String,
    /// The file(s) the rule read.
    pub evidence: Vec<&'static str>,
    pub source: &'static str,
    pub attack: Vec<Attack>,
    pub note: Option<String>,
}

const HOST: &str = "host-observed";
/// The source of a sign read from the guest helper's files.
pub const GUEST: &str = "guest-reported";
/// How a coverage note for a file over the size cap starts.
pub const TOO_LARGE: &str = "too large";
/// Why the kernel signs did not run when only the login checkpoint exists.
const LOGIN_ONLY: &str = "only the login baseline was taken; nothing was compared";

const ROOTKIT: Attack = Attack {
    id: "T1014",
    name: "Rootkit",
};
const SHUTDOWN: Attack = Attack {
    id: "T1529",
    name: "System Shutdown/Reboot",
};

impl Sign {
    /// A host-observed sign with `status` and nothing else filled in.
    fn new(id: &'static str, title: &'static str, section: &'static str, status: Status) -> Sign {
        Sign {
            id,
            title,
            section,
            status,
            detail: String::new(),
            evidence: Vec::new(),
            source: HOST,
            attack: Vec::new(),
            note: None,
        }
    }

    /// A guest-reported sign with `status` and nothing else filled in.
    fn guest(id: &'static str, title: &'static str, section: &'static str, status: Status) -> Sign {
        let mut s = Sign::new(id, title, section, status);
        s.source = GUEST;
        s
    }

    fn evidence(mut self, files: &[&'static str]) -> Sign {
        self.evidence = files.to_vec();
        self
    }

    fn attack(mut self, attack: Vec<Attack>) -> Sign {
        self.attack = attack;
        self
    }

    fn detail(mut self, detail: impl Into<String>) -> Sign {
        self.detail = detail.into();
        self
    }

    fn note(mut self, note: Option<String>) -> Sign {
        self.note = note;
        self
    }
}

/// Whether a connection to `dst` stays inside the sandbox: the session
/// range `172.16.0.0/12`, multicast, broadcast, link-local, loopback and
/// `0.0.0.0` (or `::`); an IPv4-mapped IPv6 address is judged as its IPv4
/// address. `None` when `dst` is not an IP address.
pub fn is_local_destination(dst: &str) -> Option<bool> {
    if let Ok(ip) = dst.parse::<Ipv4Addr>() {
        let o = ip.octets();
        return Some(
            (o[0] == 172 && (16..=31).contains(&o[1]))
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_link_local()
                || ip.is_loopback()
                || ip.is_unspecified(),
        );
    }
    if let Ok(ip) = dst.parse::<Ipv6Addr>() {
        if let Some(v4) = ip.to_ipv4_mapped() {
            return is_local_destination(&v4.to_string());
        }
        let first = ip.segments()[0];
        return Some(
            ip.is_multicast()
                || first & 0xffc0 == 0xfe80
                || ip.is_loopback()
                || ip.is_unspecified(),
        );
    }
    None
}

/// Whether the sample was seen to run: some command in the transcript
/// mentions `/sample` or the sample's file name (listing the folder
/// counts), or the guest helper saw a sample-tree process start.
pub fn sample_ran(f: &Folder) -> bool {
    !sample_ran_by(f).is_empty()
}

/// Which evidence showed the sample run: `"transcript"` when a typed
/// command ran or listed it, `"processes"` when the guest helper saw a
/// sample-tree process start. Empty when neither did.
///
/// A command logged with `"source": "shown"` was read from a row the guest
/// drew, so it does not count: a guest can draw `/sample` on any edited
/// line. Older records without `source` still count.
pub fn sample_ran_by(f: &Folder) -> Vec<&'static str> {
    let name = f.meta.sample.name.as_str();
    let typed = f.commands.iter().flatten().any(|line| {
        line["source"] != "shown"
            && line["cmd"].as_str().is_some_and(|cmd| {
                cmd.contains("/sample") || (!name.is_empty() && cmd.contains(name))
            })
    });
    let seen = f
        .processes
        .iter()
        .flat_map(|p| &p.rows)
        .any(|line| line["event"] == "start" && line["sample"] == true);
    let mut by = Vec::new();
    if typed {
        by.push("transcript");
    }
    if seen {
        by.push("processes");
    }
    by
}

/// Every sign, in the fixed order the report lists them.
pub fn signs(f: &Folder) -> Vec<Sign> {
    let rules: [fn(&Folder) -> Sign; 12] = [
        kernel_modified,
        kernel_self_patch,
        final_check_missed,
        unexpected_end,
        outbound_attempts,
        dns_queries,
        persistence,
        system_binaries,
        new_executables,
        hidden_files,
        log_deleted,
        vt_detections,
    ];
    rules
        .iter()
        .map(|rule| rule(f))
        .chain(guest::guest_signs(f))
        .collect()
}

/// The size in a coverage note `too large (N bytes)`, when `file` was not
/// read because it is over the cap.
fn too_large(f: &Folder, file: &str) -> Option<String> {
    let note = f
        .coverage
        .iter()
        .find(|c| c.file == file && c.status == CoverageStatus::Unreadable)?
        .note
        .as_deref()?;
    let rest = note.strip_prefix(TOO_LARGE)?;
    Some(
        rest.trim_start()
            .strip_prefix('(')
            .and_then(|r| r.strip_suffix(')'))
            .unwrap_or("size unknown")
            .to_string(),
    )
}

/// Why an optional file's rules did not run: its coverage note.
fn not_read(f: &Folder, file: &str) -> String {
    f.coverage
        .iter()
        .find(|c| c.file == file)
        .and_then(|c| c.note.clone())
        .unwrap_or_else(|| "not written".to_string())
}

fn plural(n: usize, word: &str) -> String {
    if n == 1 {
        format!("1 {word}")
    } else {
        format!("{n} {word}s")
    }
}

/// Up to five items joined, with how many more were left out.
fn some_of(items: &[&str]) -> String {
    let mut out = items.iter().take(5).copied().collect::<Vec<_>>().join(", ");
    if items.len() > 5 {
        out.push_str(&format!(" and {} more", items.len() - 5));
    }
    out
}

// ---- memory ----

/// The index in `memory.json.checkpoints` of the last checkpoint that was
/// not skipped; `None` when the whole check or every checkpoint was
/// skipped.
pub fn last_checkpoint_index(mem: &Value) -> Option<usize> {
    if mem["skipped"].is_string() {
        return None;
    }
    mem["checkpoints"]
        .as_array()?
        .iter()
        .rposition(|c| c["skipped"].is_null())
}

/// `memory.json`, or why the memory signs cannot read it: missing,
/// unreadable or skipped as a whole.
fn memory(f: &Folder) -> Result<&Value, String> {
    let Some(mem) = &f.memory else {
        return Err(not_read(f, "memory.json"));
    };
    if let Some(why) = mem["skipped"].as_str() {
        return Err(why.to_string());
    }
    Ok(mem)
}

/// The last checkpoint that compared kernel memory against the login
/// baseline, or why there is none: the login checkpoint alone compares
/// nothing.
fn compared_checkpoint(f: &Folder) -> Result<&Value, String> {
    let mem = memory(f)?;
    let cp = last_checkpoint_index(mem)
        .map(|i| &mem["checkpoints"][i])
        .ok_or_else(|| "no checkpoint completed".to_string())?;
    if cp["trigger"] == "login" {
        return Err(LOGIN_ONLY.to_string());
    }
    Ok(cp)
}

fn memory_sign(
    id: &'static str,
    title: &'static str,
    status: Status,
    evidence: &[&'static str],
) -> Sign {
    Sign::new(id, title, "memory", status)
        .evidence(evidence)
        .attack(vec![ROOTKIT])
}

fn findings(checkpoint: &Value) -> &[Value] {
    checkpoint["findings"].as_array().map_or(&[], |v| v)
}

fn kernel_modified(f: &Folder) -> Sign {
    let sign = |status| {
        memory_sign(
            "kernel_modified",
            "Kernel code was changed",
            status,
            &["memory.json"],
        )
    };
    let cp = match compared_checkpoint(f) {
        Err(why) => return sign(Status::NotChecked).note(Some(why)),
        Ok(cp) => cp,
    };
    let modified = cp["kernel_modified"].as_bool() == Some(true);
    let trigger = cp["trigger"].as_str().unwrap_or("a checkpoint");
    let count = plural(findings(cp).len(), "finding");
    let detail = if !modified {
        format!("kernel code unchanged at {trigger}")
    } else if let Some(first) = findings(cp).iter().find(|x| x["class"] == "modified") {
        format!(
            "{}+0x{:x} ({} bytes), {count} at {trigger}",
            first["symbol"].as_str().unwrap_or("?"),
            first["offset"].as_u64().unwrap_or(0),
            first["length"].as_u64().unwrap_or(0),
        )
    } else {
        format!("{count} at {trigger}")
    };
    let gap = f.memory.as_ref().is_some_and(|m| m["tracking_gap"] == true);
    let skipped_after = skipped_after_compared(f);
    let uncompared = match (gap, skipped_after) {
        (true, _) => Some(
            "an earlier snapshot was lost; pages written before it were not compared".to_string(),
        ),
        (false, Some(n)) => Some(format!(
            "{} after it {} skipped, so changes made later were not compared",
            plural(n, "checkpoint"),
            if n == 1 { "was" } else { "were" }
        )),
        (false, None) => None,
    };
    // A kernel page back to its login bytes was written after login: a
    // patch undone before a checkpoint compares equal and leaves no
    // finding, so this is the only trace of it. The kernel's own patching
    // can also toggle a site and back, hence Noted, not Fired.
    let put_back = restored_pages(f).map(|(n, at)| {
        format!(
            "{} of kernel code or rodata {} written and put back to the login bytes (first seen at {at}); a change made and undone between checkpoints is not compared",
            plural(n, "page"),
            if n == 1 { "was" } else { "were" }
        )
    });
    let notes: Vec<String> = [uncompared, put_back].into_iter().flatten().collect();
    let note = (!notes.is_empty()).then(|| notes.join("; "));
    // "Unchanged" is only proven when nothing went uncompared.
    let status = if modified {
        Status::Fired
    } else if note.is_some() {
        Status::Noted
    } else {
        Status::Clear
    };
    sign(status).detail(detail).note(note)
}

/// Distinct restored pages over every compared checkpoint (a page put
/// back at several checkpoints counts once), and the trigger of the first
/// checkpoint that listed one; `None` when none did.
fn restored_pages(f: &Folder) -> Option<(usize, String)> {
    let mem = f.memory.as_ref()?;
    let mut pages = std::collections::BTreeSet::new();
    let mut first = None;
    for c in mem["checkpoints"].as_array()? {
        let Some(list) = c["restored"].as_array() else {
            continue;
        };
        if list.is_empty() || !c["skipped"].is_null() {
            continue;
        }
        pages.extend(list.iter().map(|a| a.as_str().unwrap_or_default()));
        first.get_or_insert_with(|| c["trigger"].as_str().unwrap_or("a checkpoint").to_string());
    }
    Some((pages.len(), first?))
}

/// How many checkpoints after the last compared one were skipped, if any.
fn skipped_after_compared(f: &Folder) -> Option<usize> {
    let mem = f.memory.as_ref()?;
    let last = last_checkpoint_index(mem)?;
    let n = mem["checkpoints"]
        .as_array()?
        .iter()
        .skip(last + 1)
        .filter(|c| !c["skipped"].is_null())
        .count();
    (n > 0).then_some(n)
}

fn kernel_self_patch(f: &Folder) -> Sign {
    let (id, title) = ("kernel_self_patch", "Kernel self-patches only");
    let cp = match compared_checkpoint(f) {
        Err(why) => {
            return memory_sign(id, title, Status::NotChecked, &["memory.json"]).note(Some(why));
        }
        Ok(cp) => cp,
    };
    let found = findings(cp);
    if found.is_empty() || found.iter().any(|x| x["class"] != "self_patch") {
        return memory_sign(id, title, Status::Clear, &["memory.json"])
            .detail("no finding is a self-patch alone");
    }
    let first = &found[0];
    let verified = f
        .memory
        .as_ref()
        .is_some_and(|m| m["patch_sites"].is_object());
    let what = if verified {
        "at the kernel's own jump label or static call sites, in a form the kernel could write there; a guest with kernel write could still have flipped a static key or pointed a static call at another function"
    } else {
        "patch-shaped changes; the kernel's patch sites were not available, so these are not verified to be the kernel's own patching"
    };
    memory_sign(id, title, Status::Noted, &["memory.json"]).detail(format!(
        "{}, such as {}+0x{:x}: {what}",
        plural(found.len(), "self-patch"),
        first["symbol"].as_str().unwrap_or("?"),
        first["offset"].as_u64().unwrap_or(0),
    ))
}

fn final_check_missed(f: &Folder) -> Sign {
    let (id, title) = ("final_check_missed", "Final memory check was missed");
    let evidence = &["memory.json", "meta.json"];
    let sign = |status| memory_sign(id, title, status, evidence).attack(vec![SHUTDOWN]);
    // Gated on the record alone: a missed final check is evidence however
    // many checkpoints completed.
    let mem = match memory(f) {
        Err(why) => return sign(Status::NotChecked).note(Some(why)),
        Ok(mem) => mem,
    };
    let final_check = mem["final_check"].as_str();
    let missed = final_check.filter(|s| s.starts_with("missed"));
    match (missed, &f.meta.end) {
        (Some(why), Some(end)) if end.unexpected => sign(Status::Fired).detail(why),
        // A normal end with the final check missed means it was skipped:
        // what the guest did since the last compared checkpoint is unknown.
        (Some(why), Some(_)) => sign(Status::Noted).detail(why),
        (Some(_), None) => {
            sign(Status::Clear).detail("final check missed; the session has no end record")
        }
        (None, _) => sign(Status::Clear).detail("the final check ran"),
    }
}

// ---- session ----

fn unexpected_end(f: &Folder) -> Sign {
    let sign = |status| {
        Sign::new(
            "unexpected_end",
            "Session ended unexpectedly",
            "session",
            status,
        )
        .evidence(&["meta.json"])
    };
    let Some(end) = &f.meta.end else {
        return sign(Status::NotChecked).note(Some("meta.json records no end".to_string()));
    };
    if !end.unexpected {
        return sign(Status::Clear).detail(format!("ended: {}", end.reason));
    }
    let attack = if end.reason == "guest_exited" {
        vec![SHUTDOWN]
    } else {
        Vec::new()
    };
    let detail = if end.detail.is_empty() {
        end.reason.clone()
    } else {
        format!("{}: {}", end.reason, end.detail)
    };
    sign(Status::Fired).attack(attack).detail(detail)
}

// ---- network ----

/// Distinct strings in the order first seen.
#[derive(Default)]
struct Distinct<'a> {
    items: Vec<&'a str>,
    seen: HashSet<&'a str>,
}

impl<'a> Distinct<'a> {
    fn add(&mut self, s: &'a str) {
        if self.seen.insert(s) {
            self.items.push(s);
        }
    }
}

/// The detail of a network sign whose file was too large to read: so much
/// recorded traffic is itself network activity.
fn too_large_detail(file: &str, size: &str) -> String {
    format!("{file} is too large to read in full ({size}); treated as network activity")
}

fn outbound_attempts(f: &Folder) -> Sign {
    let sign = |status| {
        Sign::new(
            "outbound_attempts",
            "Tried to reach the outside",
            "network",
            status,
        )
        .evidence(&["connections.json"])
        .attack(vec![Attack {
            id: "T1071",
            name: "Application Layer Protocol",
        }])
    };
    let Some(conns) = &f.connections else {
        if let Some(size) = too_large(f, "connections.json") {
            return sign(Status::Fired).detail(too_large_detail("connections.json", &size));
        }
        return sign(Status::NotChecked).note(Some(not_read(f, "connections.json")));
    };
    let mut outside = Distinct::default();
    let mut unparsed = Distinct::default();
    for c in conns["connections"].as_array().into_iter().flatten() {
        let dst = c["dst"].as_str().unwrap_or("");
        match is_local_destination(dst) {
            Some(true) => {}
            Some(false) => outside.add(dst),
            None => unparsed.add(dst),
        }
    }
    let lost = capture_lost(conns);
    let note = [
        (!unparsed.items.is_empty())
            .then(|| format!("{} destination(s) not parsed", unparsed.items.len())),
        lost.clone(),
    ]
    .into_iter()
    .flatten()
    .reduce(|a, b| format!("{a}; {b}"));
    if outside.items.is_empty() {
        // Nothing seen is only "nothing" when every packet was read.
        let status = if lost.is_some() {
            Status::Noted
        } else {
            Status::Clear
        };
        return sign(status)
            .detail("no destination outside the sandbox in the packets read")
            .note(note);
    }
    let net = if f.meta.settings.net == "off" {
        "off"
    } else {
        "on"
    };
    sign(Status::Fired)
        .detail(format!(
            "{} destination(s) with network {net}",
            outside.items.len()
        ))
        .note(note)
}

/// Why some packets were never read, from `dns.json` or
/// `connections.json` (`complete: false`). Files without the field predate
/// it and count as complete.
fn capture_lost(v: &Value) -> Option<String> {
    (v["complete"] == false).then(|| {
        format!(
            "packets were lost: {}",
            v["lost"].as_str().unwrap_or("the capture is incomplete")
        )
    })
}

fn dns_queries(f: &Folder) -> Sign {
    let sign = |status| {
        Sign::new("dns_queries", "Looked up DNS names", "network", status)
            .evidence(&["dns.json"])
            .attack(vec![Attack {
                id: "T1071.004",
                name: "DNS",
            }])
    };
    let Some(dns) = &f.dns else {
        if let Some(size) = too_large(f, "dns.json") {
            return sign(Status::Fired).detail(too_large_detail("dns.json", &size));
        }
        return sign(Status::NotChecked).note(Some(not_read(f, "dns.json")));
    };
    let queries = dns["queries"].as_array().map_or(&[][..], |v| v);
    let mut names = Distinct::default();
    for q in queries {
        names.add(q["name"].as_str().unwrap_or("?"));
    }
    let names = names.items;
    let lost = capture_lost(dns);
    if names.is_empty() {
        let status = if lost.is_some() {
            Status::Noted
        } else {
            Status::Clear
        };
        return sign(status)
            .detail("no query in the packets read")
            .note(lost);
    }
    sign(Status::Fired).note(lost).detail(format!(
        "{}: {}",
        if queries.len() == 1 {
            "1 query".to_string()
        } else {
            format!("{} queries", queries.len())
        },
        some_of(&names)
    ))
}

// ---- virustotal ----

fn vt_detections(f: &Folder) -> Sign {
    let sign = |status| {
        let mut s = Sign::new(
            "vt_detections",
            "Flagged by VirusTotal",
            "virustotal",
            status,
        )
        .evidence(&["virustotal.json"]);
        s.source = "virustotal";
        s
    };
    let Some(vt) = &f.virustotal else {
        return sign(Status::NotChecked).note(Some(not_read(f, crate::report::VT_NAME)));
    };
    if vt["sha256"].as_str() != Some(f.meta.sample.sha256.as_str()) {
        return sign(Status::NotChecked).note(Some("virustotal.json is for another file".into()));
    }
    let malformed = || sign(Status::NotChecked).note(Some("virustotal.json is malformed".into()));
    match vt["found"].as_bool() {
        None => return malformed(),
        Some(false) => {
            return sign(Status::Noted).detail("not known to VirusTotal: a fresh or private file");
        }
        Some(true) if !vt["report"].is_object() => return malformed(),
        Some(true) => {}
    }
    let report = &vt["report"];
    let count = |k: &str| report[k].as_u64().unwrap_or(0);
    let (malicious, suspicious, total) = (
        count("malicious"),
        count("suspicious"),
        count("total_engines"),
    );
    if malicious == 0 && suspicious == 0 {
        return sign(Status::Clear).detail(format!("0 of {total} engines"));
    }
    sign(Status::Fired).detail(format!(
        "{malicious} of {total} engines say malicious, {suspicious} suspicious"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::fixture;
    use crate::report::folder::{MAX_JSON_BYTES, read_folder};
    use serde_json::{Value, json};
    use std::fs;
    use std::path::Path;

    pub(super) fn by_id<'a>(signs: &'a [Sign], id: &str) -> &'a Sign {
        signs.iter().find(|s| s.id == id).unwrap()
    }

    /// Rewrites `dir/file` as JSON after `change` edits it.
    pub(super) fn edit(dir: &Path, file: &str, change: impl FnOnce(&mut Value)) {
        let path = dir.join(file);
        let mut v: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        change(&mut v);
        fs::write(&path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
    }

    pub(super) fn signs_of(dir: &Path) -> Vec<Sign> {
        signs(&read_folder(dir).unwrap())
    }

    #[test]
    fn busy_fixture_fires_every_sign() {
        let dir = fixture("busy");
        let s = signs_of(&dir);
        let ids: Vec<&str> = s.iter().map(|s| s.id).collect();
        assert_eq!(
            ids,
            [
                "kernel_modified",
                "kernel_self_patch",
                "final_check_missed",
                "unexpected_end",
                "outbound_attempts",
                "dns_queries",
                "persistence",
                "system_binaries",
                "new_executables",
                "hidden_files",
                "log_deleted",
                "vt_detections",
                "spawned_shell",
                "process_tree",
                "gained_root",
                "guest_persistence",
                "deleted_itself",
                "process_injection",
                "kernel_module",
                "mounts",
                "raw_sockets",
                "kernel_interfaces",
                "fileless_code",
                "guest_outbound",
                "kallsyms_mismatch",
                "helper_died",
                "audit_tampered",
                "trace_gaps"
            ]
        );
        for sign in s.iter().filter(|s| s.source != GUEST) {
            let want = if sign.id == "kernel_self_patch" {
                Status::Clear
            } else {
                Status::Fired
            };
            assert_eq!(sign.status, want, "{sign:?}");
            let source = if sign.id == "vt_detections" {
                "virustotal"
            } else {
                "host-observed"
            };
            assert_eq!(sign.source, source);
        }
        let km = by_id(&s, "kernel_modified");
        assert_eq!(km.status, Status::Fired);
        assert_eq!(
            km.detail,
            "some_function+0x40 (8 bytes), 2 findings at detach"
        );
        assert!(km.note.as_deref().unwrap().contains("snapshot was lost"));
        assert_eq!(
            km.attack,
            [Attack {
                id: "T1014",
                name: "Rootkit"
            }]
        );
        let out = by_id(&s, "outbound_attempts");
        assert!(out.detail.starts_with("1 destination"), "{out:?}");
        assert!(out.detail.ends_with("with network off"), "{out:?}");
        assert_eq!(out.note.as_deref(), Some("1 destination(s) not parsed"));
        assert_eq!(
            by_id(&s, "dns_queries").detail,
            "3 queries: c2.example.net, update.example.org, x</script><!--\u{2028}\u{202E}\0.example"
        );
        let p = by_id(&s, "persistence");
        let ids: Vec<&str> = p.attack.iter().map(|a| a.id).collect();
        assert!(
            ids.contains(&"T1053.003") && ids.contains(&"T1574.006"),
            "{ids:?}"
        );
        assert_eq!(by_id(&s, "unexpected_end").attack[0].id, "T1529");
        assert_eq!(
            by_id(&s, "final_check_missed").evidence,
            ["memory.json", "meta.json"]
        );
        assert!(sample_ran(&read_folder(&dir).unwrap()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clean_fixture_fires_nothing() {
        let dir = fixture("clean");
        let s = signs_of(&dir);
        assert_eq!(s.len(), 28);
        for sign in &s {
            assert!(
                matches!(sign.status, Status::Clear | Status::NotChecked),
                "{sign:?}"
            );
        }
        let km = by_id(&s, "kernel_modified");
        assert_eq!(km.status, Status::NotChecked);
        assert_eq!(km.note.as_deref(), Some("memory check was off"));
        let vt = by_id(&s, "vt_detections");
        assert_eq!(vt.status, Status::NotChecked);
        assert_eq!(vt.note.as_deref(), Some("not checked in this run"));
        assert_eq!(by_id(&s, "unexpected_end").status, Status::Clear);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sample_ran_rules() {
        let busy = fixture("busy");
        assert!(sample_ran(&read_folder(&busy).unwrap()));
        let clean = fixture("clean");
        assert!(sample_ran(&read_folder(&clean).unwrap()));
        let commands = clean.join("commands.jsonl");
        fs::write(
            &commands,
            "{\"cmd\":\"whoami\"}\n{\"event\":\"detached\"}\n",
        )
        .unwrap();
        assert!(!sample_ran(&read_folder(&clean).unwrap()));
        fs::write(&commands, "{\"cmd\":\"./report.pdf\"}\n").unwrap();
        assert!(sample_ran(&read_folder(&clean).unwrap()));
        fs::remove_file(&commands).unwrap();
        assert!(!sample_ran(&read_folder(&clean).unwrap()));
        let _ = fs::remove_dir_all(&busy);
        let _ = fs::remove_dir_all(&clean);
    }

    #[test]
    fn locality_of_destinations() {
        for (d, want) in [
            ("172.16.3.1", Some(true)),
            ("172.31.255.254", Some(true)),
            ("172.32.0.1", Some(false)),
            ("224.0.0.251", Some(true)),
            ("255.255.255.255", Some(true)),
            ("169.254.1.1", Some(true)),
            ("127.0.0.1", Some(true)),
            ("0.0.0.0", Some(true)),
            ("93.184.216.34", Some(false)),
            ("ff02::1", Some(true)),
            ("fe80::1", Some(true)),
            ("::1", Some(true)),
            ("2606:4700::1111", Some(false)),
            ("::", Some(true)),
            ("::ffff:172.16.3.1", Some(true)),
            ("::ffff:93.184.216.34", Some(false)),
            ("nope", None),
            ("", None),
        ] {
            assert_eq!(is_local_destination(d), want, "{d}");
        }
    }

    #[test]
    fn memory_rules() {
        let memory = ["kernel_modified", "kernel_self_patch", "final_check_missed"];
        let dir = fixture("busy");
        edit(&dir, "memory.json", |v| {
            for c in v["checkpoints"].as_array_mut().unwrap() {
                c["skipped"] = json!("the guest was not paused");
            }
        });
        let s = signs_of(&dir);
        for id in ["kernel_modified", "kernel_self_patch"] {
            let sign = by_id(&s, id);
            assert_eq!(sign.status, Status::NotChecked, "{id}");
            assert_eq!(
                sign.note.as_deref(),
                Some("no checkpoint completed"),
                "{id}"
            );
        }
        // The final check needs no completed checkpoint, only its record.
        assert_eq!(by_id(&s, "final_check_missed").status, Status::Fired);
        edit(&dir, "memory.json", |v| {
            v["skipped"] = json!("kernel symbols did not match");
        });
        let s = signs_of(&dir);
        for id in memory {
            let note = by_id(&s, id).note.clone();
            assert_eq!(
                note.as_deref(),
                Some("kernel symbols did not match"),
                "{id}"
            );
        }
        let _ = fs::remove_dir_all(&dir);

        let dir = fixture("busy");
        edit(&dir, "memory.json", |v| {
            let last = &mut v["checkpoints"][1];
            last["kernel_modified"] = json!(false);
            last["findings"].as_array_mut().unwrap().remove(0);
            v["tracking_gap"] = json!(false);
        });
        let s = signs_of(&dir);
        assert_eq!(by_id(&s, "kernel_self_patch").status, Status::Noted);
        let km = by_id(&s, "kernel_modified");
        assert_eq!((km.status, &km.note), (Status::Clear, &None));
        assert!(
            by_id(&s, "kernel_self_patch")
                .detail
                .contains("not verified"),
            "no patch_sites in memory.json"
        );
        edit(&dir, "memory.json", |v| {
            v["patch_sites"] = json!({"jump_labels": 2666, "static_calls": 0});
        });
        let s = signs_of(&dir);
        assert!(by_id(&s, "kernel_self_patch").detail.contains("jump label"));
        // A later checkpoint that was skipped: "unchanged" is not proven.
        edit(&dir, "memory.json", |v| {
            let mut later = v["checkpoints"][1].clone();
            later["trigger"] = json!("interval");
            later["skipped"] = json!("not enough session memory (2560 MB)");
            v["checkpoints"].as_array_mut().unwrap().push(later);
        });
        let s = signs_of(&dir);
        let km = by_id(&s, "kernel_modified");
        assert_eq!(km.status, Status::Noted);
        assert!(
            km.note
                .as_deref()
                .unwrap()
                .contains("1 checkpoint after it was skipped")
        );
        edit(&dir, "memory.json", |v| {
            v["checkpoints"].as_array_mut().unwrap().pop();
            v["tracking_gap"] = json!(true);
        });
        assert_eq!(
            by_id(&signs_of(&dir), "kernel_modified").status,
            Status::Noted
        );
        // A page written and put back: Noted, with the gap's note kept.
        edit(&dir, "memory.json", |v| {
            v["checkpoints"][1]["restored"] = json!(["0xffffffff81001000"]);
        });
        let s = signs_of(&dir);
        let km = by_id(&s, "kernel_modified");
        assert_eq!(km.status, Status::Noted);
        let note = km.note.as_deref().unwrap();
        assert!(note.starts_with("an earlier snapshot was lost; "), "{note}");
        assert!(
            note.contains("1 page of kernel code or rodata was written and put back"),
            "{note}"
        );
        edit(&dir, "memory.json", |v| {
            v["tracking_gap"] = json!(false);
            v["checkpoints"][1]["restored"] = json!(["0x1000", "0x2000"]);
        });
        let s = signs_of(&dir);
        let km = by_id(&s, "kernel_modified");
        assert_eq!(km.status, Status::Noted);
        assert!(
            km.note.as_deref().unwrap().starts_with(
                "2 pages of kernel code or rodata were written and put back to the login bytes (first seen at detach)"
            ),
            "{:?}",
            km.note
        );
        // A page put back at two checkpoints is one page, first seen at the
        // earlier one.
        edit(&dir, "memory.json", |v| {
            let mut earlier = v["checkpoints"][1].clone();
            earlier["trigger"] = json!("interval");
            earlier["restored"] = json!(["0x1000"]);
            v["checkpoints"].as_array_mut().unwrap().insert(1, earlier);
        });
        let s = signs_of(&dir);
        assert!(
            by_id(&s, "kernel_modified").note.as_deref().unwrap().starts_with(
                "2 pages of kernel code or rodata were written and put back to the login bytes (first seen at interval)"
            ),
            "{:?}",
            by_id(&s, "kernel_modified").note
        );
        edit(&dir, "memory.json", |v| {
            v["checkpoints"].as_array_mut().unwrap().remove(1);
        });
        // Still Fired when the kernel is modified now.
        edit(&dir, "memory.json", |v| {
            v["checkpoints"][1]["kernel_modified"] = json!(true);
        });
        assert_eq!(
            by_id(&signs_of(&dir), "kernel_modified").status,
            Status::Fired
        );
        edit(&dir, "memory.json", |v| {
            v["checkpoints"][1]["kernel_modified"] = json!(false);
            v["checkpoints"][1]["restored"] = json!([]);
            v["tracking_gap"] = json!(true);
        });
        edit(&dir, "meta.json", |v| v["end"]["unexpected"] = json!(false));
        let s = signs_of(&dir);
        // Missed although the session ended normally: the check was skipped.
        assert_eq!(by_id(&s, "final_check_missed").status, Status::Noted);
        assert_eq!(by_id(&s, "unexpected_end").status, Status::Clear);
        edit(&dir, "meta.json", |v| v["end"] = json!(null));
        let s = signs_of(&dir);
        let fc = by_id(&s, "final_check_missed");
        assert_eq!(
            (fc.status, fc.detail.as_str()),
            (
                Status::Clear,
                "final check missed; the session has no end record"
            )
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn login_only_memory_compared_nothing() {
        let dir = fixture("busy");
        edit(&dir, "memory.json", |v| {
            v["checkpoints"].as_array_mut().unwrap().truncate(1);
            assert_eq!(v["checkpoints"][0]["trigger"], "login");
            assert_eq!(
                v["final_check"],
                "missed: the guest shut down before the final check"
            );
        });
        let s = signs_of(&dir);
        for id in ["kernel_modified", "kernel_self_patch"] {
            let sign = by_id(&s, id);
            assert_eq!(
                (sign.status, sign.note.as_deref()),
                (
                    Status::NotChecked,
                    Some("only the login baseline was taken; nothing was compared")
                ),
                "{id}"
            );
        }
        assert_eq!(by_id(&s, "final_check_missed").status, Status::Fired);
        assert_eq!(by_id(&s, "unexpected_end").status, Status::Fired);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A capture whose ring wrapped past what the head capture kept: an
    /// empty list no longer reads as Clear.
    #[test]
    fn incomplete_capture_is_not_clear() {
        let dir = fixture("clean");
        for name in ["connections.json", "dns.json"] {
            edit(&dir, name, |v| {
                v["complete"] = json!(false);
                v["lost"] = json!("the capture ring wrapped");
            });
        }
        let s = signs_of(&dir);
        for id in ["outbound_attempts", "dns_queries"] {
            let sign = by_id(&s, id);
            assert_eq!(sign.status, Status::Noted, "{id}");
            assert!(
                sign.note
                    .as_deref()
                    .unwrap()
                    .contains("the capture ring wrapped"),
                "{id}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn too_large_network_files_fire() {
        let dir = fixture("clean");
        let len = MAX_JSON_BYTES + 1;
        for name in ["connections.json", "dns.json", "filesystem.json"] {
            fs::File::create(dir.join(name))
                .unwrap()
                .set_len(len)
                .unwrap();
        }
        let s = signs_of(&dir);
        let out = by_id(&s, "outbound_attempts");
        assert_eq!((out.status, out.source), (Status::Fired, "host-observed"));
        assert_eq!(
            out.detail,
            format!(
                "connections.json is too large to read in full ({len} bytes); treated as network activity"
            )
        );
        let dns = by_id(&s, "dns_queries");
        assert_eq!(dns.status, Status::Fired);
        assert_eq!(
            dns.detail,
            format!(
                "dns.json is too large to read in full ({len} bytes); treated as network activity"
            )
        );
        for sign in s.iter().filter(|s| s.section == "disk") {
            assert_eq!(sign.status, Status::NotChecked, "{sign:?}");
            assert_eq!(
                sign.note.as_deref(),
                Some(format!("too large ({len} bytes)").as_str())
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn outbound_with_network_on() {
        let dir = fixture("busy");
        edit(&dir, "meta.json", |v| v["settings"]["net"] = json!("on"));
        let out = by_id(&signs_of(&dir), "outbound_attempts").clone();
        assert_eq!(out.status, Status::Fired);
        assert_eq!(out.detail, "1 destination(s) with network on");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vt_rules() {
        let dir = fixture("busy");
        let vt = |change: &dyn Fn(&mut Value)| {
            edit(&dir, "virustotal.json", change);
            by_id(&signs_of(&dir), "vt_detections").clone()
        };
        let set = |m: u64, s: u64| {
            move |v: &mut Value| {
                v["report"]["malicious"] = json!(m);
                v["report"]["suspicious"] = json!(s);
                v["report"]["total_engines"] = json!(60);
            }
        };
        let s = vt(&set(5, 0));
        assert_eq!(s.status, Status::Fired);
        let s = vt(&set(1, 0));
        assert_eq!(s.status, Status::Fired);
        let s = vt(&set(0, 2));
        assert_eq!(s.status, Status::Fired);
        let s = vt(&set(0, 0));
        assert_eq!(
            (s.status, s.detail.as_str()),
            (Status::Clear, "0 of 60 engines")
        );
        let s = vt(&|v: &mut Value| v["found"] = json!(false));
        assert_eq!(s.status, Status::Noted);
        assert_eq!(s.detail, "not known to VirusTotal: a fresh or private file");
        let malformed = Some("virustotal.json is malformed");
        let s = vt(&|v: &mut Value| {
            v.as_object_mut().unwrap().remove("found");
        });
        assert_eq!(
            (s.status, s.note.as_deref()),
            (Status::NotChecked, malformed)
        );
        let s = vt(&|v: &mut Value| {
            v["found"] = json!(true);
            v["report"] = json!(null);
        });
        assert_eq!(
            (s.status, s.note.as_deref()),
            (Status::NotChecked, malformed)
        );
        let s = vt(&|v: &mut Value| v["sha256"] = json!("cd".repeat(32)));
        assert_eq!(s.status, Status::NotChecked);
        assert!(s.note.as_deref().unwrap().contains("another file"));
        let _ = fs::remove_dir_all(&dir);
    }
}
