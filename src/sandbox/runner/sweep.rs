//! Startup sweep: removes what crashed sessions left behind.
//!
//! Runs as root, first thing in every session. Liveness: a session id is
//! live while its `/run/fuuin/<id>.lock` is held, or while its own jailer
//! or Firecracker still runs ([`session::is_live`]). A process counts as
//! that only when it runs the root-owned jailer as root, or the session's
//! chroot copy of Firecracker as the jail uid ([`session::vouched_id`]):
//! any user can put `--id <id>` on a command line, and must not be able
//! to keep a dead session's RAM or tap alive that way. Only dead ids are
//! touched.
//! In order: dead session mounts, dead taps with their firewall rules,
//! `ip_forward` once no tap remains, dead jailer cgroups, stale `/dev/shm`
//! staging and password entries. Every removal is one note; every failure
//! is a note too, and the sweep carries on.

use super::net::{self, FORWARD_MARKER};
use super::session::{self, SESSION_ROOT};
use super::{PASSWORD_PREFIX, STAGING_PREFIX};
use std::fs;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const SYS_CLASS_NET: &str = "/sys/class/net";
const CGROUP_FC: &str = "/sys/fs/cgroup/firecracker";
const SHM: &str = "/dev/shm";
/// `/dev/shm` staging and password entries older than this are swept.
const SHM_MAX_AGE_SECS: u64 = 3600;

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `(tap, 6-hex prefix)` for each name of the form `fc-[0-9a-f]{6}`.
pub fn tap_ids(sys_class_net: &[String]) -> Vec<(String, String)> {
    sys_class_net
        .iter()
        .filter_map(|n| {
            let tag = n.strip_prefix("fc-")?;
            is_hex(tag, 6).then(|| (n.clone(), tag.to_string()))
        })
        .collect()
}

/// The 12-hex session ids among the names under `/run/fuuin`.
pub fn session_ids(run_fuuin: &[String]) -> Vec<String> {
    run_fuuin
        .iter()
        .filter(|n| is_hex(n, 12))
        .cloned()
        .collect()
}

/// Splits one `iptables -S` line into words, honouring the double quotes
/// iptables puts around arguments with spaces (comments).
fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut any = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            '\\' if quoted => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            c if c.is_whitespace() && !quoted => {
                if any {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any {
        out.push(cur);
    }
    out
}

/// `-A <chain> <rest…>` lines of `iptables -S` output, as words, with
/// the predicate applied to the words after the chain.
fn append_rules(text: &str, keep: impl Fn(&[String]) -> bool) -> Vec<Vec<String>> {
    text.lines()
        .filter_map(|l| {
            let w = words(l);
            (w.len() >= 2 && w[0] == "-A" && keep(&w[2..])).then(|| {
                let mut v = Vec::with_capacity(w.len());
                v.push("-D".to_string());
                v.extend(w.into_iter().skip(1));
                v
            })
        })
        .collect()
}

fn has_pair(w: &[String], flag: &str, value: &str) -> bool {
    w.windows(2).any(|p| p[0] == flag && p[1] == value)
}

/// Every rule in `iptables -S` output that names `tap` with `-i` or `-o`,
/// as the argv that deletes it: `["-D", <chain>, <rest…>]`.
pub fn rules_naming_tap(iptables_s: &str, tap: &str) -> Vec<Vec<String>> {
    append_rules(iptables_s, |w| {
        has_pair(w, "-i", tap) || has_pair(w, "-o", tap)
    })
}

/// Every MASQUERADE rule for source `subnet` in `iptables -t nat -S`
/// output, as `-D` argv (to run with `-t nat`).
pub fn masquerade_rules(nat_s: &str, subnet: &str) -> Vec<Vec<String>> {
    append_rules(nat_s, |w| {
        has_pair(w, "-s", subnet) && has_pair(w, "-j", "MASQUERADE")
    })
}

/// A session subnet as the runner makes them: `172.16.<1..=254>.0/30`.
pub fn valid_subnet(subnet: &str) -> bool {
    subnet
        .strip_prefix("172.16.")
        .and_then(|r| r.strip_suffix(".0/30"))
        .and_then(|x| x.parse::<u8>().ok())
        .is_some_and(|x| (1..=254).contains(&x))
}

/// The session subnet from `ip -o -4 addr show dev <tap>` output.
pub fn subnet_of_tap(ip_addr: &str) -> Option<String> {
    let x = *net::used_octets(ip_addr).first()?;
    Some(format!("172.16.{x}.0/30"))
}

/// A `/dev/shm` entry the fronts create, last modified over an hour
/// before `now` (seconds since the epoch).
pub fn is_stale_shm(name: &str, mtime: u64, now: u64) -> bool {
    let ours = [STAGING_PREFIX, PASSWORD_PREFIX]
        .iter()
        .any(|p| name.len() > p.len() && name.starts_with(p));
    ours && now
        .checked_sub(mtime)
        .is_some_and(|age| age > SHM_MAX_AGE_SECS)
}

/// Whether the tap with id prefix `prefix` belongs to a live session: a
/// session dir with that prefix decides; without one, a running jailer or
/// Firecracker of Fuuin's ([`session::proc_ids`]) whose `--id` starts
/// with it keeps the tap.
pub fn tap_is_live(
    prefix: &str,
    sessions: &[String],
    live: &dyn Fn(&str) -> bool,
    proc_ids: &[String],
) -> bool {
    let mut matching = sessions
        .iter()
        .filter(|id| id.starts_with(prefix))
        .peekable();
    if matching.peek().is_some() {
        matching.any(|id| live(id))
    } else {
        proc_ids.iter().any(|id| id.starts_with(prefix))
    }
}

fn names_in(dir: &str) -> Vec<String> {
    fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Mount points listed in `/proc/self/mounts` text.
fn mount_points(mounts: &str) -> Vec<String> {
    mounts
        .lines()
        .filter_map(|l| l.split_whitespace().nth(1).map(str::to_string))
        .collect()
}

fn is_mounted(path: &Path) -> bool {
    let text = fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    let p = path.to_string_lossy();
    mount_points(&text).iter().any(|m| *m == p)
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

/// Step 1: unmount and remove `/run/fuuin/<id>` for dead ids, with their
/// lock files.
fn sweep_mounts(live: &dyn Fn(&str) -> bool, notes: &mut Vec<String>) {
    let root = Path::new(SESSION_ROOT);
    for id in session_ids(&names_in(SESSION_ROOT)) {
        if live(&id) {
            continue;
        }
        let dir = root.join(&id);
        if is_mounted(&dir) {
            let plain =
                session::run_quiet(std::process::Command::new("umount").arg(&dir), "unmount");
            let done = plain.or_else(|_| {
                session::run_quiet(
                    std::process::Command::new("umount").arg("-l").arg(&dir),
                    "unmount",
                )
            });
            if let Err(e) = done {
                notes.push(format!("could not remove leftover session {id}: {e}"));
                continue;
            }
        }
        match fs::remove_dir(&dir) {
            Ok(()) => notes.push(format!("unmounted leftover session {id}")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                notes.push(format!("could not remove leftover session {id}: {e}"));
                continue;
            }
        }
        if let Err(e) = remove_if_present(&session::lock_path(&id)) {
            notes.push(format!("could not remove {id}.lock: {e}"));
        }
    }
    // Lock files of dead sessions whose directory is already gone.
    for name in names_in(SESSION_ROOT) {
        if let Some(id) = name.strip_suffix(".lock")
            && is_hex(id, 12)
            && !root.join(id).exists()
            && !live(id)
            && let Err(e) = remove_if_present(&root.join(&name))
        {
            notes.push(format!("could not remove {name}: {e}"));
        }
    }
}

/// The subnet of a dead tap: its address, else its session's `.net` note.
fn dead_tap_subnet(tap: &str, prefix: &str) -> Option<String> {
    if let Ok(out) = net::host_out(&["ip", "-o", "-4", "addr", "show", "dev", tap])
        && let Some(s) = subnet_of_tap(&out)
    {
        return Some(s);
    }
    names_in(SESSION_ROOT).iter().find_map(|n| {
        let id = n.strip_suffix(".net")?;
        if !(is_hex(id, 12) && id.starts_with(prefix)) {
            return None;
        }
        let text = fs::read_to_string(Path::new(SESSION_ROOT).join(n)).ok()?;
        let (t, subnet, _) = net::parse_net_note(&text)?;
        (t == tap).then_some(subnet)
    })
}

/// Deletes the rules `list` finds in `tool -t table -S`; returns how many
/// went. `quiet_listing` hides a listing failure (ip6tables nat is often
/// absent).
fn delete_rules(
    tool: &str,
    table: &str,
    list: &dyn Fn(&str) -> Vec<Vec<String>>,
    quiet_listing: bool,
    notes: &mut Vec<String>,
) -> usize {
    let text = match net::host_out(&[tool, "-w", "-t", table, "-S"]) {
        Ok(t) => t,
        Err(e) => {
            if !quiet_listing {
                notes.push(format!("could not list {tool} {table} rules: {e}"));
            }
            return 0;
        }
    };
    let mut n = 0;
    for rule in list(&text) {
        let mut argv = net::argv(&[tool, "-w", "-t", table]);
        argv.extend(rule);
        match net::host(&argv) {
            Ok(()) => n += 1,
            Err(e) => notes.push(format!("could not remove {}: {e}", argv.join(" "))),
        }
    }
    n
}

/// Tables a dead tap's rules are looked for in: every table `rules_for`
/// writes to.
pub(crate) const SWEPT_TABLES: [&str; 3] = ["filter", "nat", "raw"];

/// Step 2: delete dead taps, then their firewall rules and NAT.
fn sweep_taps(live: &dyn Fn(&str) -> bool, notes: &mut Vec<String>) {
    let taps = tap_ids(&names_in(SYS_CLASS_NET));
    if taps.is_empty() {
        return;
    }
    let sessions = session_ids(&names_in(SESSION_ROOT));
    let procs = session::proc_ids();
    for (tap, prefix) in taps {
        if tap_is_live(&prefix, &sessions, live, &procs) {
            continue;
        }
        let subnet = dead_tap_subnet(&tap, &prefix);
        if let Err(e) = net::host(&net::argv(&["ip", "link", "del", "dev", &tap])) {
            // Fail closed: the rules keep isolating whatever is attached.
            notes.push(format!("could not remove {tap}: {e}"));
            continue;
        }
        notes.push(format!("swept leftover tap {tap}"));
        let mut removed = 0;
        for tool in ["iptables", "ip6tables"] {
            // raw holds the tap's PREROUTING DROPs; a leftover one would
            // silently cut off a later session whose tap gets the same name.
            for table in SWEPT_TABLES {
                removed += delete_rules(
                    tool,
                    table,
                    &|t| rules_naming_tap(t, &tap),
                    tool == "ip6tables" || table == "raw",
                    notes,
                );
            }
        }
        if let Some(subnet) = subnet.filter(|s| valid_subnet(s)) {
            removed += delete_rules(
                "iptables",
                "nat",
                &|t| masquerade_rules(t, &subnet),
                false,
                notes,
            );
        }
        if removed > 0 {
            notes.push(format!(
                "removed {removed} leftover firewall rules for {tap}"
            ));
        }
        for n in names_in(SESSION_ROOT) {
            if let Some(id) = n.strip_suffix(".net")
                && is_hex(id, 12)
                && id.starts_with(&prefix)
                && !live(id)
                && let Err(e) = remove_if_present(&Path::new(SESSION_ROOT).join(&n))
            {
                notes.push(format!("could not remove {n}: {e}"));
            }
        }
    }
}

/// Step 3: hand `ip_forward` back once no `fc-*` tap remains.
fn sweep_forward(notes: &mut Vec<String>) {
    let any_tap = names_in(SYS_CLASS_NET).iter().any(|n| n.starts_with("fc-"));
    if any_tap || !Path::new(FORWARD_MARKER).exists() {
        return;
    }
    match net::restore_forward_from_marker() {
        Ok(()) => notes.push("restored ip_forward".to_string()),
        Err(e) => notes.push(format!("could not restore ip_forward: {e}")),
    }
}

/// Step 4: jailer cgroups of dead sessions.
fn sweep_cgroups(live: &dyn Fn(&str) -> bool, notes: &mut Vec<String>) {
    for id in session_ids(&names_in(CGROUP_FC)) {
        if live(&id) {
            continue;
        }
        match fs::remove_dir(Path::new(CGROUP_FC).join(&id)) {
            Ok(()) => notes.push(format!("removed leftover cgroup {id}")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => notes.push(format!("could not remove cgroup {id}: {e}")),
        }
    }
}

/// Step 5: staging dirs and password files over an hour old.
fn sweep_shm(notes: &mut Vec<String>) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for name in names_in(SHM) {
        let path = Path::new(SHM).join(&name);
        // Never follows a symlink: the link itself is what goes.
        let Ok(md) = fs::symlink_metadata(&path) else {
            continue;
        };
        let mtime = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(now);
        if !is_stale_shm(&name, mtime, now) {
            continue;
        }
        let r = if md.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
        match r {
            Ok(()) => notes.push(format!("removed leftover {}", path.display())),
            Err(e) => notes.push(format!("could not remove {}: {e}", path.display())),
        }
    }
}

/// Runs the sweep (see the module docs) and returns one note per removal
/// or failure; nothing when there was nothing to sweep. Never fails.
/// Notes may carry `/dev/shm` names anyone could choose: sanitize before
/// printing.
pub fn sweep(live: &dyn Fn(&str) -> bool) -> Vec<String> {
    let mut notes = Vec::new();
    sweep_mounts(live, &mut notes);
    sweep_taps(live, &mut notes);
    sweep_forward(&mut notes);
    sweep_cgroups(live, &mut notes);
    sweep_shm(&mut notes);
    notes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn tap_and_session_ids() {
        let net = s(&[
            "lo",
            "eth0",
            "fc-a1b2c3",
            "fc-A1B2C3",
            "fc-a1b2c",
            "fc-a1b2c3d",
            "fc-00ff0g",
            "fc-00ff00",
        ]);
        assert_eq!(
            tap_ids(&net),
            vec![
                ("fc-a1b2c3".to_string(), "a1b2c3".to_string()),
                ("fc-00ff00".to_string(), "00ff00".to_string()),
            ]
        );
        let run = s(&[
            "a1b2c3d4e5f6",
            "a1b2c3d4e5f6.lock",
            "a1b2c3d4e5f6.net",
            "ip_forward.orig",
            "A1B2C3D4E5F6",
            "a1b2c3d4e5f",
            "0123456789abc",
        ]);
        assert_eq!(session_ids(&run), s(&["a1b2c3d4e5f6"]));
    }

    const FILTER: &str = "\
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-N DOCKER
-A INPUT -i fc-a1b2c3 -j DROP
-A INPUT -i fc-00ff00 -j DROP
-A FORWARD -i fc-a1b2c3 -d 172.16.0.0/12 -j DROP
-A FORWARD -i eth0 -o fc-a1b2c3 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A FORWARD -i fc-a1b2c3x -j DROP
-A FORWARD -i fc-00ff00 -o eth0 -j ACCEPT
-A FORWARD -m comment --comment \"keep fc-a1b2c3 out\" -j ACCEPT
-A DOCKER -o fc-a1b2c3 -j DROP
";

    #[test]
    fn parse_rules() {
        let got = rules_naming_tap(FILTER, "fc-a1b2c3");
        assert_eq!(
            got,
            vec![
                s(&["-D", "INPUT", "-i", "fc-a1b2c3", "-j", "DROP"]),
                s(&[
                    "-D",
                    "FORWARD",
                    "-i",
                    "fc-a1b2c3",
                    "-d",
                    "172.16.0.0/12",
                    "-j",
                    "DROP"
                ]),
                s(&[
                    "-D",
                    "FORWARD",
                    "-i",
                    "eth0",
                    "-o",
                    "fc-a1b2c3",
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "RELATED,ESTABLISHED",
                    "-j",
                    "ACCEPT",
                ]),
                s(&["-D", "DOCKER", "-o", "fc-a1b2c3", "-j", "DROP"]),
            ]
        );
        assert_eq!(
            rules_naming_tap(FILTER, "fc-00ff00"),
            vec![
                s(&["-D", "INPUT", "-i", "fc-00ff00", "-j", "DROP"]),
                s(&[
                    "-D",
                    "FORWARD",
                    "-i",
                    "fc-00ff00",
                    "-o",
                    "eth0",
                    "-j",
                    "ACCEPT"
                ]),
            ]
        );
        assert!(rules_naming_tap(FILTER, "fc-123456").is_empty());
    }

    #[test]
    fn masquerade_parse() {
        let nat = "\
-P PREROUTING ACCEPT
-P POSTROUTING ACCEPT
-A POSTROUTING -s 172.16.33.0/30 -o eth0 -j MASQUERADE
-A POSTROUTING -s 172.16.34.0/30 -o eth0 -j MASQUERADE
-A POSTROUTING -s 172.16.33.0/30 -o eth0 -j ACCEPT
-A POSTROUTING -s 172.16.33.0/300 -o eth0 -j MASQUERADE
";
        assert_eq!(
            masquerade_rules(nat, "172.16.33.0/30"),
            vec![s(&[
                "-D",
                "POSTROUTING",
                "-s",
                "172.16.33.0/30",
                "-o",
                "eth0",
                "-j",
                "MASQUERADE"
            ])]
        );
        assert!(masquerade_rules(nat, "172.16.99.0/30").is_empty());
    }

    #[test]
    fn subnet_from_tap_address() {
        assert_eq!(
            subnet_of_tap("7: fc-a1b2c3    inet 172.16.33.1/30 scope global fc-a1b2c3\n"),
            Some("172.16.33.0/30".to_string())
        );
        assert_eq!(subnet_of_tap(""), None);
        assert!(valid_subnet("172.16.33.0/30"));
        assert!(!valid_subnet("172.16.33.0/24"));
        assert!(!valid_subnet("10.0.0.0/30"));
        assert!(!valid_subnet("172.16.256.0/30"));
    }

    #[test]
    fn mounts_parse() {
        let m = "tmpfs /run/fuuin/a1b2c3d4e5f6 tmpfs rw,mode=700 0 0\nproc /proc proc rw 0 0\n";
        assert_eq!(mount_points(m), s(&["/run/fuuin/a1b2c3d4e5f6", "/proc"]));
    }

    #[test]
    fn stale_shm_entries() {
        let hour = 3600;
        let now = 10 * hour;
        assert!(is_stale_shm("fuuin-stage-ab12", now - hour - 1, now));
        assert!(is_stale_shm("fuuin-pw-cd34", now - 2 * hour, now));
        assert!(!is_stale_shm("fuuin-stage-ab12", now - 60, now));
        assert!(!is_stale_shm("fuuin-stage-", now - 2 * hour, now));
        assert!(!is_stale_shm("other", now - 2 * hour, now));
        // A clock that went backwards never makes anything stale.
        assert!(!is_stale_shm("fuuin-pw-x", now + 60, now));
    }

    #[test]
    fn tap_liveness_by_prefix() {
        let sessions = s(&["a1b2c3d4e5f6", "00ff00aaaaaa"]);
        let live = |id: &str| id == "a1b2c3d4e5f6";
        // Matching session dir decides.
        assert!(tap_is_live("a1b2c3", &sessions, &live, &[]));
        assert!(!tap_is_live("00ff00", &sessions, &live, &[]));
        // No session dir: the process scan decides.
        assert!(!tap_is_live("123456", &sessions, &live, &[]));
        assert!(tap_is_live(
            "123456",
            &sessions,
            &live,
            &s(&["123456abcdef"])
        ));
    }
}
