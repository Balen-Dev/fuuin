//! The guest-reported rules over the guest helper's files: processes, file
//! events, syscalls, the kallsyms dump and the channel summary.
//!
//! Process and file rules read only lines with `sample: true`; syscall
//! rules read every line (the trace is the sample tree only). [`Facts`]
//! walks each trace once and every rule reads what it gathered.

use super::disk::persistence_technique;
use super::{
    Attack, Distinct, ROOTKIT, SHUTDOWN, Sign, Status, is_local_destination, not_read, plural,
    some_of,
};
use crate::report::folder::{Completeness, Folder, HelperState, KallsymsCheck, capped_dropped};
use crate::sandbox::runner::evidence::guest::summary::KallsymsStatus;
use crate::sandbox::runner::evidence::memory::symbols;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

/// Shell program names, matched exactly.
pub const SHELLS: &[&str] = &["sh", "ash", "dash", "bash", "zsh", "ksh"];
/// Interpreter program names, matched exactly except for the
/// [`VERSIONED`] ones.
pub const INTERPRETERS: &[&str] = &[
    "python", "perl", "ruby", "php", "node", "lua", "tclsh", "awk", "gawk",
];
/// Interpreters matched as prefixes, for versioned names (`python3.11`,
/// `lua5.4`).
const VERSIONED: &[&str] = &["python", "lua"];

const PROCESSES: &str = "processes.jsonl";
const FILE_EVENTS: &str = "file_events.jsonl";
const SYSCALLS: &str = "syscalls.jsonl";
const KALLSYMS: &str = "kallsyms.txt";
const GUEST_JSON: &str = "guest.json";

/// Syscalls the rules keep the lines of; every other one is only counted.
const KEPT: &[&str] = &[
    "ptrace",
    "process_vm_writev",
    "init_module",
    "finit_module",
    "mount",
    "umount2",
    "bpf",
    "perf_event_open",
    "kexec_load",
    "reboot",
    "memfd_create",
    "mprotect",
];

/// How far `process_tree` follows `ppid` links from one process.
const MAX_DEPTH_STEPS: usize = 1_000;

/// The host's head caps per `guest.json` stream, as `trace_gaps` words
/// them (the runner's `writer::Caps`; the three event heads also share a
/// 384 MiB budget).
const CAPS: &[(&str, &str)] = &[
    ("proc", "50,000 lines or 160 MiB"),
    ("file", "200,000 lines or 160 MiB"),
    ("sys", "200,000 lines or 160 MiB"),
    ("ksym", "8 MiB"),
];

/// Streams whose cap, once reached, means events in the middle of the run
/// were dropped: a guest can flood one on purpose to hide what follows.
const EVENT_STREAMS: [&str; 3] = ["proc", "file", "sys"];

const fn attack(id: &'static str, name: &'static str) -> Attack {
    Attack { id, name }
}

const UNIX_SHELL: Attack = attack("T1059.004", "Unix Shell");
const PYTHON: Attack = attack("T1059.006", "Python");
const ELEVATION: Attack = attack("T1548", "Abuse Elevation Control Mechanism");
const FILE_DELETION: Attack = attack("T1070.004", "File Deletion");
const PTRACE: Attack = attack("T1055.008", "Ptrace System Calls");
const KERNEL_MODULES: Attack = attack("T1547.006", "Kernel Modules and Extensions");
const SNIFFING: Attack = attack("T1040", "Network Sniffing");
const REFLECTIVE: Attack = attack("T1620", "Reflective Code Loading");
const APP_PROTOCOL: Attack = attack("T1071", "Application Layer Protocol");
const DISABLE_TOOLS: Attack = attack("T1562.001", "Disable or Modify Tools");
const INDICATOR_BLOCKING: Attack = attack("T1562.006", "Indicator Blocking");

/// The part of `path` after its last `/`.
fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// `cmd[0]` when `cmd` is a non-empty array whose first word is a string.
fn cmd0(line: &Value) -> Option<&str> {
    line["cmd"].as_array()?.first()?.as_str()
}

/// The program a process line runs: the base name of `cmd[0]` when `cmd`
/// is non-empty, else of `exe`.
pub fn program_name(line: &Value) -> &str {
    match cmd0(line) {
        Some(c) => base_name(c),
        None => base_name(line["exe"].as_str().unwrap_or("")),
    }
}

fn is_shell_or_interpreter(name: &str) -> bool {
    SHELLS.contains(&name)
        || INTERPRETERS.contains(&name)
        || VERSIONED.iter().any(|p| name.starts_with(p))
}

/// The shell or interpreter a process line runs, by the base name of
/// `cmd[0]` or else of `exe` (`busybox` running `sh` counts as `sh`).
fn runs_shell_or_interpreter(line: &Value) -> Option<&str> {
    let exe = base_name(line["exe"].as_str().unwrap_or(""));
    [program_name(line), exe]
        .into_iter()
        .find(|n| is_shell_or_interpreter(n))
}

/// A hex argument (`0x…`) as a number; `None` when it is not one.
fn hex_arg(line: &Value, i: usize) -> Option<u64> {
    let s = line["args"].as_array()?.get(i)?.as_str()?;
    u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()
}

fn succeeded(line: &Value) -> bool {
    line["success"].as_bool() == Some(true)
}

/// "1 process", "N processes".
fn processes(n: usize) -> String {
    if n == 1 {
        "1 process".to_string()
    } else {
        format!("{n} processes")
    }
}

fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// What every guest rule needs, gathered in one pass over each trace.
#[derive(Default)]
struct Facts<'a> {
    /// Sample-tree `start` lines, in order.
    starts: Vec<&'a Value>,
    /// The `from_uid` of each sample-tree `setuid` to uid 0 (`None` when
    /// the helper did not know it).
    to_root: Vec<Option<u64>>,
    /// Pids with a sample-tree `exit`.
    exited: HashSet<i64>,
    /// Paths of sample-tree writes to persistence locations.
    persisted: Distinct<'a>,
    /// Sample-tree deletes (or renames away) of the sample's own files.
    deleted: Distinct<'a>,
    /// Lines of the [`KEPT`] syscalls, by name.
    kept: HashMap<&'a str, Vec<&'a Value>>,
    /// Raw and packet sockets.
    raw_sockets: usize,
    /// Outbound destinations, the calls to them and whether any succeeded.
    outbound: Distinct<'a>,
    outbound_calls: usize,
    outbound_ok: bool,
}

impl<'a> Facts<'a> {
    fn new(f: &'a Folder) -> Facts<'a> {
        let mut facts = Facts::default();
        let sample = |line: &&Value| line["sample"] == true;
        let mut exes: HashSet<&str> = HashSet::new();
        for line in f.processes.iter().flat_map(|l| &l.rows).filter(sample) {
            match line["event"].as_str() {
                Some("start") => {
                    facts.starts.push(line);
                    if let Some(exe) = line["exe"].as_str() {
                        exes.insert(exe);
                    }
                }
                Some("setuid") if line["uid"].as_u64() == Some(0) => {
                    facts.to_root.push(line["from_uid"].as_u64());
                }
                Some("exit") => {
                    if let Some(pid) = line["pid"].as_i64() {
                        facts.exited.insert(pid);
                    }
                }
                _ => {}
            }
        }
        let own = |p: &str| p.starts_with("/sample/") || exes.contains(p);
        for line in f.file_events.iter().flat_map(|l| &l.rows).filter(sample) {
            let path = line["path"].as_str();
            match line["event"].as_str() {
                Some("create" | "modify" | "close_write" | "rename" | "attrib") => {
                    if let Some(p) = path.filter(|p| persistence_technique(p).is_some()) {
                        facts.persisted.add(p);
                    }
                    if line["event"] == "rename"
                        && let Some(old) = line["old_path"].as_str().filter(|p| own(p))
                    {
                        facts.deleted.add(old);
                    }
                }
                Some("delete") => {
                    if let Some(p) = path.filter(|p| own(p)) {
                        facts.deleted.add(p);
                    }
                }
                _ => {}
            }
        }
        for line in f.syscalls.iter().flat_map(|l| &l.rows) {
            let Some(name) = line["syscall"].as_str() else {
                continue;
            };
            match name {
                "socket" => {
                    let packet = hex_arg(line, 0) == Some(17);
                    let raw = hex_arg(line, 1).is_some_and(|t| t & 0xf == 3);
                    if packet || raw {
                        facts.raw_sockets += 1;
                    }
                }
                "connect" | "sendto" => {
                    let sa = &line["sockaddr"];
                    let inet = matches!(sa["family"].as_str(), Some("inet" | "inet6"));
                    if let Some(addr) = sa["addr"].as_str().filter(|_| inet)
                        && is_local_destination(addr) == Some(false)
                    {
                        facts.outbound.add(addr);
                        facts.outbound_calls += 1;
                        facts.outbound_ok |= succeeded(line);
                    }
                }
                _ if KEPT.contains(&name) => facts.kept.entry(name).or_default().push(line),
                _ => {}
            }
        }
        facts
    }

    /// The kept lines of the syscalls `names`, in the order given.
    fn calls(&self, names: &[&str]) -> Vec<&'a Value> {
        names
            .iter()
            .flat_map(|n| self.kept.get(n).into_iter().flatten().copied())
            .collect()
    }
}

/// The sixteen guest-reported signs, in the report's order.
pub(super) fn guest_signs(f: &Folder) -> Vec<Sign> {
    let facts = Facts::new(f);
    let rules: [fn(&Folder, &Facts) -> Sign; 16] = [
        spawned_shell,
        process_tree,
        gained_root,
        guest_persistence,
        deleted_itself,
        process_injection,
        kernel_module,
        mounts,
        raw_sockets,
        kernel_interfaces,
        fileless_code,
        guest_outbound,
        kallsyms_mismatch,
        helper_died,
        audit_tampered,
        trace_gaps,
    ];
    rules.iter().map(|rule| rule(f, &facts)).collect()
}

/// A guest sign reading `evidence`, its first file the one whose absence
/// leaves it not checked.
fn sign(
    id: &'static str,
    title: &'static str,
    section: &'static str,
    evidence: &[&'static str],
    status: Status,
) -> Sign {
    Sign::guest(id, title, section, status).evidence(evidence)
}

// ---- processes ----

fn spawned_shell(f: &Folder, facts: &Facts) -> Sign {
    let s = |status| {
        sign(
            "spawned_shell",
            "Spawned a shell or interpreter",
            "processes",
            &[PROCESSES],
            status,
        )
    };
    if f.processes.is_none() {
        return s(Status::NotChecked)
            .attack(vec![UNIX_SHELL])
            .note(Some(not_read(f, PROCESSES)));
    }
    let mut pids: HashSet<Option<i64>> = HashSet::new();
    let mut lines = 0;
    let matched: Vec<&str> = facts
        .starts
        .iter()
        .filter_map(|l| {
            let name = runs_shell_or_interpreter(l)?;
            // A line without a pid counts as a process of its own.
            match l["pid"].as_i64() {
                Some(pid) => {
                    pids.insert(Some(pid));
                }
                None => lines += 1,
            }
            Some(name)
        })
        .collect();
    let python = matched.iter().any(|n| n.starts_with("python"));
    let attack = if python {
        vec![UNIX_SHELL, PYTHON]
    } else {
        vec![UNIX_SHELL]
    };
    if matched.is_empty() {
        return s(Status::Clear)
            .attack(attack)
            .detail("no shell or interpreter started");
    }
    let mut names = Distinct::default();
    for n in &matched {
        names.add(n);
    }
    s(Status::Fired).attack(attack).detail(format!(
        "{}: {}",
        processes(pids.len() + lines),
        some_of(&names.items)
    ))
}

/// The longest `ppid` chain among the processes in `parent` (pid to
/// ppid), a root being depth 1.
fn tree_depth(parent: &HashMap<i64, i64>) -> usize {
    let mut depth: HashMap<i64, usize> = HashMap::new();
    let mut max = 0;
    for &pid in parent.keys() {
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = pid;
        let above = loop {
            if let Some(&d) = depth.get(&cur) {
                break d;
            }
            if chain.len() >= MAX_DEPTH_STEPS {
                break 0;
            }
            chain.push(cur);
            seen.insert(cur);
            // A parent already on the chain is a cycle: `cur` is its root.
            match parent.get(&cur) {
                Some(&pp) if parent.contains_key(&pp) && !seen.contains(&pp) => cur = pp,
                _ => break 0,
            }
        };
        for (i, p) in chain.iter().rev().enumerate() {
            depth.entry(*p).or_insert(above + i + 1);
        }
        max = max.max(above + chain.len());
    }
    max
}

fn process_tree(f: &Folder, facts: &Facts) -> Sign {
    let s = |status| {
        sign(
            "process_tree",
            "Started many processes",
            "processes",
            &[PROCESSES],
            status,
        )
    };
    if f.processes.is_none() {
        return s(Status::NotChecked).note(Some(not_read(f, PROCESSES)));
    }
    let mut parent: HashMap<i64, i64> = HashMap::new();
    for line in &facts.starts {
        if let Some(pid) = line["pid"].as_i64() {
            parent
                .entry(pid)
                .or_insert(line["ppid"].as_i64().unwrap_or(-1));
        }
    }
    let count = parent.len();
    let depth = tree_depth(&parent);
    let running = parent.keys().filter(|p| !facts.exited.contains(p)).count();
    let status = if count >= 10 || depth >= 4 {
        Status::Fired
    } else {
        Status::Clear
    };
    s(status).detail(format!(
        "{}, depth {depth}, {running} still running at the end",
        processes(count)
    ))
}

fn gained_root(f: &Folder, facts: &Facts) -> Sign {
    let s = |status| {
        sign(
            "gained_root",
            "Gained root",
            "processes",
            &[PROCESSES],
            status,
        )
        .attack(vec![ELEVATION])
    };
    if f.processes.is_none() {
        return s(Status::NotChecked).note(Some(not_read(f, PROCESSES)));
    }
    let mut from = Distinct::default();
    let froms: Vec<String> = facts
        .to_root
        .iter()
        .flatten()
        .filter(|&&u| u != 0)
        .map(|u| u.to_string())
        .collect();
    for u in &froms {
        from.add(u);
    }
    if !froms.is_empty() {
        let from = some_of(&from.items);
        return s(Status::Fired).detail(if froms.len() == 1 {
            format!("uid {from} became 0")
        } else {
            format!("{} changes to uid 0, from uid {from}", froms.len())
        });
    }
    if facts.to_root.iter().any(Option::is_none) {
        return s(Status::Noted).detail("uid became 0; the previous uid is unknown");
    }
    s(Status::Clear).detail("no process gained root")
}

// ---- file events ----

fn guest_persistence(f: &Folder, facts: &Facts) -> Sign {
    let s = |status| {
        sign(
            "guest_persistence",
            "Wrote to a persistence location (guest-reported)",
            "file_events",
            &[FILE_EVENTS],
            status,
        )
    };
    if f.file_events.is_none() {
        return s(Status::NotChecked).note(Some(not_read(f, FILE_EVENTS)));
    }
    let paths = &facts.persisted.items;
    if paths.is_empty() {
        return s(Status::Clear).detail("no matching path");
    }
    let mut attack: Vec<Attack> = Vec::new();
    for a in paths.iter().filter_map(|p| persistence_technique(p)) {
        if !attack.contains(&a) {
            attack.push(a);
        }
    }
    s(Status::Fired).attack(attack).detail(format!(
        "{}: {}",
        plural(paths.len(), "path"),
        some_of(paths)
    ))
}

fn deleted_itself(f: &Folder, facts: &Facts) -> Sign {
    let s = |status| {
        sign(
            "deleted_itself",
            "Deleted its own file",
            "file_events",
            &[FILE_EVENTS, PROCESSES],
            status,
        )
        .attack(vec![FILE_DELETION])
    };
    if f.file_events.is_none() {
        return s(Status::NotChecked).note(Some(not_read(f, FILE_EVENTS)));
    }
    let paths = &facts.deleted.items;
    if paths.is_empty() {
        return s(Status::Clear).detail("no own file deleted");
    }
    s(Status::Fired).detail(format!(
        "{}: {}",
        plural(paths.len(), "path"),
        some_of(paths)
    ))
}

// ---- syscalls ----

/// A syscall sign: not checked without `syscalls.jsonl`, else `rule`.
fn syscall_sign(
    f: &Folder,
    id: &'static str,
    title: &'static str,
    attack: Vec<Attack>,
    rule: impl FnOnce(Sign, Sign) -> Sign,
) -> Sign {
    let s = |status| sign(id, title, "syscalls", &[SYSCALLS], status).attack(attack.clone());
    if f.syscalls.is_none() {
        return s(Status::NotChecked).note(Some(not_read(f, SYSCALLS)));
    }
    rule(s(Status::Fired), s(Status::Clear))
}

/// `, all failed` when no call succeeded, else `, N succeeded`.
fn outcome(calls: &[&Value]) -> String {
    match calls.iter().filter(|l| succeeded(l)).count() {
        0 => ", all failed".to_string(),
        n => format!(", {n} succeeded"),
    }
}

fn process_injection(f: &Folder, facts: &Facts) -> Sign {
    let calls = facts.calls(&["ptrace", "process_vm_writev"]);
    syscall_sign(
        f,
        "process_injection",
        "Traced or wrote another process",
        vec![PTRACE],
        |fired, clear| {
            if calls.is_empty() {
                return clear.detail("no ptrace or process_vm_writev");
            }
            let mut names = Distinct::default();
            for c in &calls {
                names.add(c["syscall"].as_str().unwrap_or("?"));
            }
            fired.detail(format!(
                "{}: {}{}",
                plural(calls.len(), "call"),
                some_of(&names.items),
                outcome(&calls)
            ))
        },
    )
}

fn kernel_module(f: &Folder, facts: &Facts) -> Sign {
    let calls = facts.calls(&["init_module", "finit_module"]);
    syscall_sign(
        f,
        "kernel_module",
        "Tried to load a kernel module",
        vec![KERNEL_MODULES],
        |fired, clear| {
            if calls.is_empty() {
                return clear.detail("no init_module or finit_module");
            }
            let mut detail = format!("{}{}", plural(calls.len(), "call"), outcome(&calls));
            if !calls.iter().any(|l| succeeded(l)) {
                detail.push_str(" (the pinned kernel has no module support)");
            }
            fired.detail(detail)
        },
    )
}

fn mounts(f: &Folder, facts: &Facts) -> Sign {
    let calls = facts.calls(&["mount", "umount2"]);
    syscall_sign(
        f,
        "mounts",
        "Mounted or unmounted filesystems",
        Vec::new(),
        |fired, clear| {
            if calls.is_empty() {
                return clear.detail("no mount or umount2");
            }
            let mut paths = Distinct::default();
            for c in &calls {
                if let Some(p) = c["paths"].as_array().and_then(|p| p.first()?.as_str()) {
                    paths.add(p);
                }
            }
            let count = plural(calls.len(), "call");
            fired.detail(if paths.items.is_empty() {
                count
            } else {
                format!("{count}: {}", some_of(&paths.items))
            })
        },
    )
}

fn raw_sockets(f: &Folder, facts: &Facts) -> Sign {
    syscall_sign(
        f,
        "raw_sockets",
        "Opened raw or packet sockets",
        vec![SNIFFING],
        |fired, clear| match facts.raw_sockets {
            0 => clear.detail("no raw or packet socket"),
            n => fired.detail(plural(n, "socket")),
        },
    )
}

fn kernel_interfaces(f: &Folder, facts: &Facts) -> Sign {
    let names = ["bpf", "perf_event_open", "kexec_load", "reboot"];
    let calls = facts.calls(&names);
    let rebooted = facts
        .kept
        .get("reboot")
        .is_some_and(|c| c.iter().any(|l| succeeded(l)));
    syscall_sign(
        f,
        "kernel_interfaces",
        "Used kernel-facing calls",
        if rebooted { vec![SHUTDOWN] } else { Vec::new() },
        |fired, clear| {
            if calls.is_empty() {
                return clear.detail("no bpf, perf_event_open, kexec_load or reboot");
            }
            let parts: Vec<String> = names
                .iter()
                .filter_map(|n| {
                    let c = facts.kept.get(n)?;
                    let ok = c.iter().filter(|l| succeeded(l)).count();
                    Some(format!("{n}: {}, {ok} succeeded", plural(c.len(), "call")))
                })
                .collect();
            fired.detail(parts.join("; "))
        },
    )
}

fn fileless_code(f: &Folder, facts: &Facts) -> Sign {
    let memfd = facts.calls(&["memfd_create"]).len();
    let mprotect = facts.calls(&["mprotect"]).len();
    syscall_sign(
        f,
        "fileless_code",
        "Ran code from memory",
        vec![REFLECTIVE],
        |fired, clear| {
            if memfd > 0 {
                fired.detail(format!("memfd_create: {}", plural(memfd, "call")))
            } else if mprotect > 0 {
                fired.detail(format!(
                    "mprotect with PROT_EXEC: {}",
                    plural(mprotect, "call")
                ))
            } else {
                clear.detail("no memfd_create or executable mprotect")
            }
        },
    )
}

fn guest_outbound(f: &Folder, facts: &Facts) -> Sign {
    syscall_sign(
        f,
        "guest_outbound",
        "Tried to connect out (guest-reported)",
        vec![APP_PROTOCOL],
        |fired, clear| {
            let dests = &facts.outbound.items;
            if dests.is_empty() {
                return clear.detail("no destination outside the sandbox");
            }
            let mut detail = format!("{}: {}", plural(dests.len(), "destination"), some_of(dests));
            if facts.outbound_calls > 0 && !facts.outbound_ok {
                detail.push_str(", all failed");
            }
            fired.detail(detail)
        },
    )
}

// ---- memory ----

/// `N of 42,707 code symbols missing or moved (M moved), e.g. …`.
fn kallsyms_detail(k: &KallsymsCheck) -> String {
    let total = symbols::embedded()
        .map(|m| format!(" of {}", thousands(m.symbols().len() as u64)))
        .unwrap_or_default();
    let mut detail = format!(
        "{}{total} code symbols missing or moved ({} moved)",
        thousands(k.mismatched),
        thousands(k.moved)
    );
    // A moved symbol says more than a missing one, so prefer it.
    let moved = k.examples.iter().find(|e| e.guest.is_some());
    let example = match moved.or(k.first_moved.as_ref()) {
        Some(e) if k.moved > 0 => Some(e),
        _ => k.examples.first(),
    };
    if let Some(e) = example {
        detail.push_str(&match &e.guest {
            Some(g) => format!(", e.g. {} {} → {g}", e.name, e.embedded),
            None => format!(", e.g. {} {} (missing)", e.name, e.embedded),
        });
    }
    detail
}

fn kallsyms_mismatch(f: &Folder, _: &Facts) -> Sign {
    let s = |status| {
        sign(
            "kallsyms_mismatch",
            "Guest kernel symbols differ from the pinned kernel",
            "memory",
            &[KALLSYMS, GUEST_JSON],
            status,
        )
        .attack(vec![ROOTKIT])
    };
    let Some(k) = &f.kallsyms else {
        return s(Status::NotChecked).note(Some(not_read(f, KALLSYMS)));
    };
    let unsure = || {
        if k.moved > 0 {
            s(Status::Fired).detail(kallsyms_detail(k))
        } else {
            s(Status::Noted).detail(format!(
                "the dump is not whole; {} missing, none moved",
                if k.mismatched == 1 {
                    "1 symbol".to_string()
                } else {
                    format!("{} symbols", thousands(k.mismatched))
                }
            ))
        }
    };
    match k.status {
        KallsymsStatus::Match => {
            s(Status::Clear).detail("every code symbol is where the pinned kernel has it")
        }
        KallsymsStatus::Mismatch if k.completeness == Completeness::Whole => {
            s(Status::Fired).detail(kallsyms_detail(k))
        }
        KallsymsStatus::Mismatch | KallsymsStatus::Incomplete => unsure(),
        KallsymsStatus::Hidden => s(Status::Noted).detail(
            "every address is zero: kptr_restrict was raised before the helper read the table",
        ),
        KallsymsStatus::Unparsed => {
            s(Status::Noted).detail("the text arrived, but not one line of it is a kallsyms line")
        }
        KallsymsStatus::Missing => {
            s(Status::NotChecked).note(Some("no kallsyms text arrived".to_string()))
        }
    }
}

// ---- guest channel ----

fn guest_sign(id: &'static str, title: &'static str, status: Status) -> Sign {
    sign(id, title, "guest", &[GUEST_JSON], status)
}

fn helper_died(f: &Folder, _: &Facts) -> Sign {
    let s = |status| {
        guest_sign("helper_died", "Guest helper stopped reporting", status)
            .attack(vec![DISABLE_TOOLS])
    };
    match &f.helper {
        HelperState::Unknown => s(Status::NotChecked).note(Some(not_read(f, GUEST_JSON))),
        HelperState::Died { at } => {
            s(Status::Fired).detail(format!("disconnected at {at} and did not come back"))
        }
        HelperState::Silent { at } => s(Status::Noted).detail(format!(
            "disconnected at {at} and did not answer the sync at detach"
        )),
        HelperState::Absent { reason } => {
            s(Status::Noted).detail(format!("the helper never connected: {reason}"))
        }
        HelperState::Connected => {
            let disconnected = f
                .guest
                .as_ref()
                .is_some_and(|g| g["disconnected"].is_string());
            let guest_ended = f
                .meta
                .end
                .as_ref()
                .is_some_and(|e| e.reason != "detached" && e.reason != "signal");
            s(Status::Clear).detail(if disconnected && guest_ended {
                "the guest closed the channel itself"
            } else {
                "the helper was connected at the end"
            })
        }
    }
}

/// How the runner's `reject()` starts the tamper entry it writes for a
/// connection that did not authenticate.
const UNAUTHENTICATED: &str = "unauthenticated connection at ";

fn audit_tampered(f: &Folder, _: &Facts) -> Sign {
    let s = |status| {
        guest_sign(
            "audit_tampered",
            "Guest audit or channel was tampered with",
            status,
        )
        .attack(vec![INDICATOR_BLOCKING])
    };
    let Some(g) = &f.guest else {
        return s(Status::NotChecked).note(Some(not_read(f, GUEST_JSON)));
    };
    // The runner writes one `unauthenticated connection at …` entry per
    // rejected connection; a restarted helper cannot re-authenticate, so
    // those alone are noted, never strong.
    let (unauthenticated, tamper): (Vec<&str>, Vec<&str>) = g["tamper"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .partition(|t| t.starts_with(UNAUTHENTICATED));
    let events = g["audit_tamper_events"].as_u64().unwrap_or(0);
    if !tamper.is_empty() {
        return s(Status::Fired).detail(some_of(&tamper));
    }
    if events > 0 {
        return s(Status::Fired).detail(format!(
            "{} audit tamper event{}",
            events,
            if events == 1 { "" } else { "s" }
        ));
    }
    match g["rejected"]
        .as_u64()
        .unwrap_or(0)
        .max(unauthenticated.len() as u64)
    {
        0 => s(Status::Clear).detail("no tampering reported"),
        n => s(Status::Noted).detail(format!(
            "{} did not authenticate: a restarted helper or a forged client",
            plural(n as usize, "connection")
        )),
    }
}

/// A non-negative count in `v`, or 0.
fn count(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}

fn trace_gaps(f: &Folder, _: &Facts) -> Sign {
    let s = |status| guest_sign("trace_gaps", "Guest trace has holes", status);
    let Some(g) = &f.guest else {
        return s(Status::NotChecked).note(Some(not_read(f, GUEST_JSON)));
    };
    let n = |n: u64, word: &str| plural(n as usize, word);
    let mut parts = Vec::new();
    let loss: u64 = g["syscall_loss"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(_, v)| count(v))
        .fold(0, u64::saturating_add);
    let lost = count(&g["dropped"]["syscalls"]).max(loss);
    if lost > 0 {
        parts.push(format!("{} lost in the guest", n(lost, "syscall event")));
    }
    for (stream, v) in g["dropped"].as_object().into_iter().flatten() {
        if stream != "syscalls" && count(v) > 0 {
            parts.push(format!(
                "{} dropped",
                n(count(v), &format!("{stream} line"))
            ));
        }
    }
    let mut flooded = false;
    for stream in g["capped"].as_array().into_iter().flatten() {
        let stream = stream.as_str().unwrap_or("?");
        let cap = CAPS
            .iter()
            .find(|(s, _)| *s == stream)
            .map_or(String::new(), |(_, cap)| format!(" at {cap}"));
        if !EVENT_STREAMS.contains(&stream) {
            parts.push(format!("{stream} capped{cap}"));
            continue;
        }
        // A head that filled loses nothing while every later line fits
        // in the tail. A folder without the count may have lost some.
        let dropped = capped_dropped(g, stream);
        flooded |= dropped != Some(0);
        parts.push(match dropped {
            Some(0) => format!("{stream} head full{cap}, the tail kept the rest"),
            Some(d) => format!(
                "{stream} capped{cap}, {} lost between head and tail",
                n(d, "line")
            ),
            None => format!("{stream} capped{cap}"),
        });
    }
    let gaps = g["gaps"]
        .as_array()
        .map_or(count(&g["gaps"]), |a| a.len() as u64);
    if gaps > 0 {
        parts.push(n(gaps, "gap"));
    }
    if count(&g["bad_lines"]) > 0 {
        parts.push(n(count(&g["bad_lines"]), "bad line"));
    }
    if count(&g["overflow"]) > 0 {
        parts.push(n(count(&g["overflow"]), "overflow report"));
    }
    if g["sync_at_detach"] == "timed out" {
        parts.push("the sync at detach timed out".to_string());
    }
    for stream in g["unavailable"].as_array().into_iter().flatten() {
        parts.push(format!(
            "{} capture unavailable",
            stream.as_str().unwrap_or("?")
        ));
    }
    if g["compat_unavailable"] == true {
        parts.push("sys capture of the 32-bit ABI unavailable".to_string());
    }
    if parts.is_empty() {
        return s(Status::Clear).detail("every line arrived");
    }
    // A capped event stream lost the events between its head and its
    // tail. Any process in the guest can cause that with a burst of cheap
    // events just before its payload, so it fires rather than being noted.
    if flooded {
        return s(Status::Fired)
            .attack(vec![INDICATOR_BLOCKING])
            .detail(format!(
                "{}; events between the first and last lines were dropped",
                parts.join(", ")
            ));
    }
    s(Status::Noted).detail(parts.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::fixture;
    use crate::report::folder::{MAX_JSON_BYTES, read_folder};
    use crate::report::signs::tests::{by_id, edit, signs_of};
    use crate::report::signs::{Attack, GUEST, Sign, Status};
    use crate::report::summary;
    use crate::sandbox::runner::evidence::memory::symbols::EMBEDDED;
    use serde_json::{Value, json};
    use std::fs;
    use std::path::Path;
    use std::time::{Duration, Instant};

    const IDS: [&str; 16] = [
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
        "trace_gaps",
    ];

    /// Writes `lines` to `dir/file`, one JSON object per line.
    fn jsonl(dir: &Path, file: &str, lines: &[Value]) {
        let mut s = String::new();
        for l in lines {
            s.push_str(&serde_json::to_string(l).unwrap());
            s.push('\n');
        }
        fs::write(dir.join(file), s).unwrap();
    }

    fn start(pid: i64, ppid: i64, exe: &str, cmd: &[&str]) -> Value {
        json!({"event": "start", "pid": pid, "ppid": ppid, "uid": 1000, "exe": exe,
               "cmd": cmd, "cwd": "/", "sample": true})
    }

    fn call(name: &str, args: &[&str], success: bool, sockaddr: Value) -> Value {
        json!({"pid": 500, "ppid": 388, "uid": 1000, "exe": "/sample/x", "syscall": name,
               "args": args, "success": success, "paths": [], "sockaddr": sockaddr})
    }

    fn file_event(event: &str, path: &str, sample: bool) -> Value {
        json!({"event": event, "path": path, "kind": "file", "pid": 500, "sample": sample})
    }

    fn sign_of(dir: &Path, id: &str) -> Sign {
        by_id(&signs_of(dir), id).clone()
    }

    fn attack_ids(s: &Sign) -> Vec<&'static str> {
        s.attack.iter().map(|a| a.id).collect()
    }

    #[test]
    fn guest_fixture_fires_every_guest_sign() {
        if crate::sandbox::runner::evidence::memory::symbols::embedded_is_placeholder() {
            eprintln!("skipped: this host's kernel map is a placeholder");
            return;
        }
        let dir = fixture("guest");
        let s = signs_of(&dir);
        let after: Vec<&str> = s
            .iter()
            .skip_while(|s| s.id != "vt_detections")
            .skip(1)
            .map(|s| s.id)
            .collect();
        assert_eq!(after, IDS);
        for id in IDS.iter() {
            let sign = by_id(&s, id);
            assert_eq!(sign.source, "guest-reported", "{id}");
            // `trace_gaps` fires too: the fixture's proc stream is capped.
            assert_eq!(sign.status, Status::Fired, "{sign:?}");
        }
        assert_eq!(
            by_id(&s, "spawned_shell").detail,
            "2 processes: sh, python3"
        );
        let tree = by_id(&s, "process_tree");
        assert_eq!(
            tree.detail,
            "12 processes, depth 5, 11 still running at the end"
        );
        assert_eq!(attack_ids(by_id(&s, "gained_root")), ["T1548"]);
        let p = attack_ids(by_id(&s, "guest_persistence"));
        assert!(
            p.contains(&"T1053.003") && p.contains(&"T1098.004"),
            "{p:?}"
        );
        let d = &by_id(&s, "deleted_itself").detail;
        assert!(
            d.contains("/sample/evil.bin") && d.contains("/tmp/u"),
            "{d}"
        );
        let km = &by_id(&s, "kernel_module").detail;
        assert!(km.contains("all failed"), "{km}");
        assert_eq!(by_id(&s, "raw_sockets").detail, "1 socket");
        assert_eq!(
            by_id(&s, "guest_outbound").detail,
            "1 destination: 93.184.216.34, all failed"
        );
        let total = thousands(symbols::embedded().unwrap().symbols().len() as u64);
        // The example is the moved symbol, not the first missing one.
        let k = &by_id(&s, "kallsyms_mismatch").detail;
        let head = format!("{total} of {total} code symbols missing or moved (1 moved), ");
        assert!(k.starts_with(&format!("{head}e.g. commit_creds 0x")), "{k}");
        assert!(k.ends_with(" → 0xffff800008070d60"), "{k}");
        assert_eq!(
            by_id(&s, "helper_died").detail,
            "disconnected at 2026-11-21T20:30:50Z and did not come back"
        );
        let a = &by_id(&s, "audit_tampered").detail;
        assert!(a.contains("audit_tampered:enabled=0"), "{a}");
        assert_eq!(
            by_id(&s, "trace_gaps").detail,
            "312 syscall events lost in the guest, 2 proc lines dropped, \
             proc capped at 50,000 lines or 160 MiB, 12 lines lost between head and tail, \
             1 gap, 1 bad line; \
             events between the first and last lines were dropped"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guest_clean_fixture_is_clear() {
        if crate::sandbox::runner::evidence::memory::symbols::embedded_is_placeholder() {
            eprintln!("skipped: this host's kernel map is a placeholder");
            return;
        }
        let dir = fixture("guest-clean");
        let s = signs_of(&dir);
        for id in IDS {
            let sign = by_id(&s, id);
            if id == "kallsyms_mismatch" {
                assert_eq!(sign.status, Status::NotChecked, "{sign:?}");
            } else {
                assert_eq!(sign.status, Status::Clear, "{sign:?}");
            }
        }
        // guest.json says 42,707 kallsyms lines arrived, so the missing
        // file was simply not written.
        let k = by_id(&s, "kallsyms_mismatch");
        assert_eq!(k.note.as_deref(), Some("not written"));
        assert_eq!(
            by_id(&s, "process_tree").detail,
            "1 process, depth 1, 0 still running at the end"
        );
        edit(&dir, "guest.json", |v| v["kallsyms"]["symbols"] = json!(0));
        let k = sign_of(&dir, "kallsyms_mismatch");
        assert_eq!(
            (k.status, k.note.as_deref()),
            (
                Status::NotChecked,
                Some("the helper sent no kallsyms lines")
            )
        );
        fs::write(dir.join("kallsyms.txt"), EMBEDDED).unwrap();
        let k = sign_of(&dir, "kallsyms_mismatch");
        assert_eq!(k.status, Status::Clear, "{k:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn busy_fixture_guest_signs_are_not_checked() {
        let dir = fixture("busy");
        let s = signs_of(&dir);
        for id in IDS {
            let sign = by_id(&s, id);
            assert_eq!(sign.source, GUEST);
            assert_eq!(
                (sign.status, sign.note.as_deref()),
                (
                    Status::NotChecked,
                    Some("not written: no guest helper evidence in this session")
                ),
                "{id}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_and_interpreter_names() {
        let busybox = json!({"cmd": ["sh", "-c"], "exe": "/bin/busybox"});
        assert_eq!(program_name(&busybox), "sh");
        let python = json!({"cmd": [], "exe": "/usr/bin/python3.11"});
        assert_eq!(program_name(&python), "python3.11");
        assert!(runs_shell_or_interpreter(&python).is_some());
        let node = json!({"cmd": ["/opt/nodejs/node"], "exe": "/opt/nodejs/node"});
        assert_eq!(runs_shell_or_interpreter(&node), Some("node"));
        let helper = json!({"cmd": ["shell-helper"], "exe": "/usr/bin/shell-helper"});
        assert_eq!(runs_shell_or_interpreter(&helper), None);
        // Only python* and lua* are wildcards; the rest match exactly.
        for name in ["nodemon", "php-fpm", "awkward", "perl5"] {
            let line = json!({"cmd": [name], "exe": format!("/usr/bin/{name}")});
            assert_eq!(runs_shell_or_interpreter(&line), None, "{name}");
        }
        let lua = json!({"cmd": ["lua5.4"], "exe": "/usr/bin/lua5.4"});
        assert_eq!(runs_shell_or_interpreter(&lua), Some("lua5.4"));
        // A shell exe whose cmd[0] is another word still counts.
        let dash = json!({"cmd": ["-dash"], "exe": "/bin/dash"});
        assert_eq!(runs_shell_or_interpreter(&dash), Some("dash"));
        assert!(SHELLS.contains(&"ash") && INTERPRETERS.contains(&"gawk"));

        let dir = fixture("guest-clean");
        let mut sh = start(600, 388, "/bin/sh", &["sh"]);
        sh["sample"] = json!(false);
        jsonl(&dir, "processes.jsonl", &[sh]);
        assert_eq!(sign_of(&dir, "spawned_shell").status, Status::Clear);
        jsonl(
            &dir,
            "processes.jsonl",
            &[start(600, 388, "/usr/bin/perl", &["perl", "-e", "1"])],
        );
        let s = sign_of(&dir, "spawned_shell");
        assert_eq!(
            (s.status, s.detail.as_str()),
            (Status::Fired, "1 process: perl")
        );
        assert_eq!(attack_ids(&s), ["T1059.004"]);
        jsonl(
            &dir,
            "processes.jsonl",
            &[start(600, 388, "/usr/bin/python3", &["python3"])],
        );
        assert_eq!(
            attack_ids(&sign_of(&dir, "spawned_shell")),
            ["T1059.004", "T1059.006"]
        );
        // One pid that runs sh and then execs python3 is one process.
        jsonl(
            &dir,
            "processes.jsonl",
            &[
                start(600, 388, "/bin/sh", &["sh", "-c", "exec python3"]),
                start(600, 388, "/usr/bin/python3", &["python3"]),
            ],
        );
        assert_eq!(
            sign_of(&dir, "spawned_shell").detail,
            "1 process: sh, python3"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn process_tree_thresholds() {
        let dir = fixture("guest-clean");
        let tree = |lines: &[Value]| {
            jsonl(&dir, "processes.jsonl", lines);
            sign_of(&dir, "process_tree")
        };
        let flat = |children: i64| {
            let mut v = vec![start(100, 1, "/sample/x", &["x"])];
            for c in 0..children {
                v.push(start(200 + c, 100, "/tmp/c", &["c"]));
            }
            v
        };
        let s = tree(&flat(8));
        assert_eq!(
            (s.status, s.detail.as_str()),
            (
                Status::Clear,
                "9 processes, depth 2, 9 still running at the end"
            )
        );
        let s = tree(&flat(9));
        assert_eq!(s.status, Status::Fired);
        assert_eq!(
            s.detail,
            "10 processes, depth 2, 10 still running at the end"
        );
        let chain = |n: i64| {
            (0..n)
                .map(|i| start(100 + i, if i == 0 { 1 } else { 99 + i }, "/tmp/c", &["c"]))
                .collect::<Vec<_>>()
        };
        let s = tree(&chain(3));
        assert_eq!(
            (s.status, s.detail.as_str()),
            (
                Status::Clear,
                "3 processes, depth 3, 3 still running at the end"
            )
        );
        let s = tree(&chain(4));
        assert_eq!(s.status, Status::Fired);
        assert_eq!(s.detail, "4 processes, depth 4, 4 still running at the end");
        // A pid that execs twice counts once; an exit stops it running.
        let mut lines = chain(2);
        lines.push(start(101, 100, "/tmp/d", &["d"]));
        lines.push(
            json!({"event": "exit", "pid": 101, "ppid": 100, "exe": "/tmp/d",
                          "cmd": [], "code": 0, "signal": null, "sample": true}),
        );
        let s = tree(&lines);
        assert_eq!(s.detail, "2 processes, depth 2, 1 still running at the end");
        // A ppid cycle neither hangs nor deepens: it counts as a chain of 2.
        let s = tree(&[start(1, 2, "/a", &["a"]), start(2, 1, "/b", &["b"])]);
        assert_eq!(
            (s.status, s.detail.as_str()),
            (
                Status::Clear,
                "2 processes, depth 2, 2 still running at the end"
            )
        );
        // A process that is its own parent is a root.
        let s = tree(&[start(7, 7, "/a", &["a"])]);
        assert_eq!(s.detail, "1 process, depth 1, 1 still running at the end");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gained_root_rules() {
        let dir = fixture("guest-clean");
        let root = |from: Option<Value>, uid: u64| {
            let mut line = json!({"event": "setuid", "pid": 500, "ppid": 388, "uid": uid,
                                  "exe": "/sample/x", "cmd": [], "cwd": "", "sample": true});
            if let Some(f) = from {
                line["from_uid"] = f;
            }
            jsonl(&dir, "processes.jsonl", &[line]);
            sign_of(&dir, "gained_root")
        };
        let s = root(Some(json!(1000)), 0);
        assert_eq!(s.status, Status::Fired);
        assert_eq!(attack_ids(&s), ["T1548"]);
        assert_eq!(s.detail, "uid 1000 became 0");
        let s = root(None, 0);
        assert_eq!(
            (s.status, s.detail.as_str()),
            (Status::Noted, "uid became 0; the previous uid is unknown")
        );
        assert_eq!(root(Some(json!(0)), 0).status, Status::Clear);
        assert_eq!(root(Some(json!(0)), 1000).status, Status::Clear);
        assert_eq!(root(Some(json!(1)), 1000).status, Status::Clear);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_rules() {
        let dir = fixture("guest-clean");
        let events = |lines: &[Value]| {
            jsonl(&dir, "file_events.jsonl", lines);
            signs_of(&dir)
        };
        let s = events(&[file_event("close_write", "/etc/ld.so.preload", true)]);
        let p = by_id(&s, "guest_persistence");
        assert_eq!(p.status, Status::Fired);
        assert_eq!(attack_ids(p), ["T1574.006"]);
        assert_eq!(p.detail, "1 path: /etc/ld.so.preload");
        let s = events(&[file_event("close_write", "/etc/ld.so.preload", false)]);
        assert_eq!(by_id(&s, "guest_persistence").status, Status::Clear);
        // A delete of a persistence path is not a write to it.
        let s = events(&[file_event("delete", "/etc/ld.so.preload", true)]);
        assert_eq!(by_id(&s, "guest_persistence").status, Status::Clear);

        jsonl(
            &dir,
            "processes.jsonl",
            &[start(500, 388, "/tmp/u", &["/tmp/u"])],
        );
        let s = events(&[file_event("delete", "/tmp/u", true)]);
        let d = by_id(&s, "deleted_itself");
        assert_eq!(
            (d.status, d.detail.as_str()),
            (Status::Fired, "1 path: /tmp/u")
        );
        assert_eq!(attack_ids(d), ["T1070.004"]);
        let s = events(&[file_event("delete", "/tmp/other", true)]);
        assert_eq!(by_id(&s, "deleted_itself").status, Status::Clear);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn syscall_rules() {
        let dir = fixture("guest-clean");
        let calls = |lines: &[Value]| {
            jsonl(&dir, "syscalls.jsonl", lines);
            signs_of(&dir)
        };
        let null = Value::Null;
        let socket = |a: &str, b: &str| call("socket", &[a, b, "0x0", "0x0"], true, Value::Null);
        let s = calls(&[socket("0x2", "0x1")]);
        assert_eq!(by_id(&s, "raw_sockets").status, Status::Clear);
        let s = calls(&[socket("0x2", "0x3")]);
        assert_eq!(by_id(&s, "raw_sockets").status, Status::Fired);
        // SOCK_RAW with SOCK_CLOEXEC set in the upper bits.
        let s = calls(&[socket("0x2", "0x80003")]);
        assert_eq!(by_id(&s, "raw_sockets").status, Status::Fired);
        let s = calls(&[socket("0x11", "0x1"), socket("0x11", "0x2")]);
        let r = by_id(&s, "raw_sockets");
        assert_eq!((r.status, r.detail.as_str()), (Status::Fired, "2 sockets"));

        let s = calls(&[call(
            "mprotect",
            &["0x0", "0x1000", "0x5"],
            true,
            null.clone(),
        )]);
        let fc = by_id(&s, "fileless_code");
        assert_eq!(fc.status, Status::Fired);
        let s = calls(&[
            call("mprotect", &[], true, null.clone()),
            call("memfd_create", &[], true, null.clone()),
        ]);
        let fc = by_id(&s, "fileless_code");
        assert_eq!(fc.status, Status::Fired);
        assert_eq!(
            fc.attack,
            [Attack {
                id: "T1620",
                name: "Reflective Code Loading"
            }]
        );

        let s = calls(&[call("reboot", &[], true, null.clone())]);
        let k = by_id(&s, "kernel_interfaces");
        assert_eq!(k.status, Status::Fired);
        assert_eq!(attack_ids(k), ["T1529"]);
        let s = calls(&[call("reboot", &[], false, null.clone())]);
        assert!(by_id(&s, "kernel_interfaces").attack.is_empty());
        let s = calls(&[call("bpf", &[], true, null.clone())]);
        let k = by_id(&s, "kernel_interfaces");
        assert_eq!(k.status, Status::Fired);
        assert!(k.attack.is_empty());
        assert_eq!(k.detail, "bpf: 1 call, 1 succeeded");

        let s = calls(&[
            call("ptrace", &[], true, null.clone()),
            call("process_vm_writev", &[], false, null.clone()),
        ]);
        let p = by_id(&s, "process_injection");
        assert_eq!(p.status, Status::Fired);
        assert_eq!(p.detail, "2 calls: ptrace, process_vm_writev, 1 succeeded");
        assert_eq!(attack_ids(p), ["T1055.008"]);

        let s = calls(&[call("init_module", &[], true, null.clone())]);
        assert_eq!(by_id(&s, "kernel_module").detail, "1 call, 1 succeeded");

        let mut m = call("mount", &[], true, null.clone());
        m["paths"] = json!(["/mnt/x"]);
        let s = calls(&[m, call("umount2", &[], false, null.clone())]);
        let m = by_id(&s, "mounts");
        assert_eq!(
            (m.status, m.detail.as_str()),
            (Status::Fired, "2 calls: /mnt/x")
        );

        let inet = |addr: &str, family: &str| json!({"family": family, "addr": addr, "port": 443});
        let s = calls(&[call("connect", &[], true, inet("172.16.3.1", "inet"))]);
        assert_eq!(by_id(&s, "guest_outbound").status, Status::Clear);
        let s = calls(&[
            call("connect", &[], true, inet("2606:4700::1111", "inet6")),
            call("sendto", &[], false, inet("2606:4700::1111", "inet6")),
        ]);
        let o = by_id(&s, "guest_outbound");
        assert_eq!(
            (o.status, o.detail.as_str()),
            (Status::Fired, "1 destination: 2606:4700::1111")
        );
        assert_eq!(attack_ids(o), ["T1071"]);

        let s = calls(&[]);
        for id in &IDS[5..12] {
            assert_eq!(by_id(&s, id).status, Status::Clear, "{id}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_syscall_lines_do_not_panic() {
        let dir = fixture("guest-clean");
        jsonl(
            &dir,
            "syscalls.jsonl",
            &[
                json!({"syscall": "socket", "args": ["zz"]}),
                json!({"syscall": "socket", "args": "x"}),
                json!({"syscall": "socket", "args": [1, null]}),
                json!({"syscall": "connect", "sockaddr": {}}),
                json!({"syscall": "connect", "sockaddr": {"family": "inet"}}),
                json!({"syscall": "sendto", "sockaddr": {"family": "inet", "addr": 7}}),
                json!({"syscall": "mount", "paths": 7}),
                json!({"syscall": 7}),
                json!({"args": ["0x11"]}),
                json!([1, 2]),
                json!("text"),
            ],
        );
        jsonl(
            &dir,
            "processes.jsonl",
            &[
                json!({"event": "start", "pid": "x", "cmd": "sh", "sample": true}),
                json!({"event": "setuid", "uid": "0", "sample": true}),
                json!(null),
            ],
        );
        jsonl(
            &dir,
            "file_events.jsonl",
            &[json!({"event": "rename", "path": 1, "old_path": null, "sample": true})],
        );
        let s = signs_of(&dir);
        assert_eq!(s.len(), 28);
        assert_eq!(by_id(&s, "raw_sockets").status, Status::Clear);
        assert_eq!(by_id(&s, "guest_outbound").status, Status::Clear);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn kallsyms_mismatch_rules() {
        if crate::sandbox::runner::evidence::memory::symbols::embedded_is_placeholder() {
            eprintln!("skipped: this host's kernel map is a placeholder");
            return;
        }
        let dir = fixture("guest");
        let k = sign_of(&dir, "kallsyms_mismatch");
        assert_eq!(k.status, Status::Fired);
        assert_eq!(attack_ids(&k), ["T1014"]);
        assert_eq!(k.section, "memory");
        // The fixture's dump, called incomplete: one symbol moved, so fired.
        edit(&dir, "guest.json", |v| {
            v["kallsyms"]["status"] = json!("incomplete")
        });
        assert_eq!(sign_of(&dir, "kallsyms_mismatch").status, Status::Fired);
        // A whole part of the real table: missing only, nothing moved.
        let part: String = EMBEDDED
            .split_once("# kallsyms\n")
            .unwrap()
            .1
            .lines()
            .take(100)
            .map(|l| format!("{l}\n"))
            .collect();
        fs::write(dir.join("kallsyms.txt"), &part).unwrap();
        let k = sign_of(&dir, "kallsyms_mismatch");
        assert_eq!(k.status, Status::Noted, "{k:?}");
        assert!(k.detail.starts_with("the dump is not whole"), "{k:?}");
        assert!(k.detail.ends_with("symbols missing, none moved"), "{k:?}");
        // No completeness in guest.json, nothing moved: noted.
        edit(&dir, "guest.json", |v| {
            v.as_object_mut().unwrap().remove("kallsyms");
        });
        assert_eq!(sign_of(&dir, "kallsyms_mismatch").status, Status::Noted);
        // No completeness, one moved: fired.
        fs::copy(
            Path::new(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/report/fixtures/guest/kallsyms.txt"
            )),
            dir.join("kallsyms.txt"),
        )
        .unwrap();
        assert_eq!(sign_of(&dir, "kallsyms_mismatch").status, Status::Fired);
        fs::write(
            dir.join("kallsyms.txt"),
            "0000000000000000 T commit_creds\n0000000000000000 T _stext\n",
        )
        .unwrap();
        let k = sign_of(&dir, "kallsyms_mismatch");
        assert_eq!(
            (k.status, k.detail.as_str()),
            (
                Status::Noted,
                "every address is zero: kptr_restrict was raised before the helper read the table"
            )
        );
        fs::write(dir.join("kallsyms.txt"), "not kallsyms at all\n").unwrap();
        assert_eq!(sign_of(&dir, "kallsyms_mismatch").status, Status::Noted);
        fs::write(dir.join("kallsyms.txt"), "").unwrap();
        assert_eq!(
            sign_of(&dir, "kallsyms_mismatch").status,
            Status::NotChecked
        );
        fs::write(dir.join("kallsyms.txt"), EMBEDDED).unwrap();
        assert_eq!(sign_of(&dir, "kallsyms_mismatch").status, Status::Clear);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn helper_died_rules() {
        let dir = fixture("guest");
        let h = sign_of(&dir, "helper_died");
        assert_eq!(
            (h.status, h.detail.as_str()),
            (
                Status::Fired,
                "disconnected at 2026-11-21T20:30:50Z and did not come back"
            )
        );
        assert_eq!(attack_ids(&h), ["T1562.001"]);
        edit(&dir, "guest.json", |v| v["sync_at_detach"] = json!("done"));
        assert_eq!(sign_of(&dir, "helper_died").status, Status::Clear);
        edit(&dir, "guest.json", |v| {
            v["sync_at_detach"] = json!("timed out")
        });
        let h = sign_of(&dir, "helper_died");
        assert_eq!(h.status, Status::Noted);
        assert!(
            h.detail.contains("did not answer the sync at detach"),
            "{h:?}"
        );
        edit(&dir, "meta.json", |v| {
            v["end"] = json!({"reason": "guest_exited", "unexpected": true, "detail": ""});
        });
        let h = sign_of(&dir, "helper_died");
        assert_eq!(
            (h.status, h.detail.as_str()),
            (Status::Clear, "the guest closed the channel itself")
        );
        edit(&dir, "guest.json", |v| {
            v["absent"] = json!("the helper did not connect within 30 s of login");
        });
        let h = sign_of(&dir, "helper_died");
        assert_eq!(h.status, Status::Noted);
        assert!(h.detail.starts_with("the helper never connected"), "{h:?}");
        fs::remove_file(dir.join("guest.json")).unwrap();
        let h = sign_of(&dir, "helper_died");
        assert_eq!(h.status, Status::NotChecked);
        assert_eq!(
            h.note.as_deref(),
            Some("not written: no guest helper evidence in this session")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_tampered_rules() {
        let dir = fixture("guest");
        let a = sign_of(&dir, "audit_tampered");
        assert_eq!(a.status, Status::Fired);
        assert_eq!(attack_ids(&a), ["T1562.006"]);
        // The detail lists only real tamper entries, never the runner's
        // unauthenticated-connection lines.
        assert_eq!(a.detail, "audit_tampered:enabled=0 at 2026-11-21T20:30:50Z");
        // What the runner writes for a rejected connection alone.
        edit(&dir, "guest.json", |v| {
            v["tamper"] = json!(["unauthenticated connection at 2026-11-21T20:30:30Z"]);
            v["audit_tamper_events"] = json!(0);
            v["rejected"] = json!(1);
        });
        let a = sign_of(&dir, "audit_tampered");
        assert_eq!(
            (a.status, a.detail.as_str()),
            (
                Status::Noted,
                "1 connection did not authenticate: a restarted helper or a forged client"
            )
        );
        // Rejected counted, the entries cut by the runner's cap: still noted.
        edit(&dir, "guest.json", |v| {
            v["tamper"] = json!([]);
            v["rejected"] = json!(3);
        });
        let a = sign_of(&dir, "audit_tampered");
        assert_eq!(a.status, Status::Noted);
        assert!(a.detail.starts_with("3 connections did not"), "{a:?}");
        // A real entry beside the unauthenticated ones fires, and only it
        // is in the detail.
        edit(&dir, "guest.json", |v| {
            v["tamper"] = json!([
                "unauthenticated connection at 2026-11-21T20:30:30Z",
                "audit rules changed",
            ]);
        });
        let a = sign_of(&dir, "audit_tampered");
        assert_eq!(
            (a.status, a.detail.as_str()),
            (Status::Fired, "audit rules changed")
        );
        // Audit tamper events alone fire.
        edit(&dir, "guest.json", |v| {
            v["tamper"] = json!(["unauthenticated connection at 2026-11-21T20:30:30Z"]);
            v["audit_tamper_events"] = json!(2);
        });
        let a = sign_of(&dir, "audit_tampered");
        assert_eq!(
            (a.status, a.detail.as_str()),
            (Status::Fired, "2 audit tamper events")
        );
        edit(&dir, "guest.json", |v| {
            v["tamper"] = json!([]);
            v["audit_tamper_events"] = json!(0);
            v["rejected"] = json!(0);
        });
        assert_eq!(sign_of(&dir, "audit_tampered").status, Status::Clear);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn trace_gaps_rules() {
        let dir = fixture("guest");
        let t = sign_of(&dir, "trace_gaps");
        // A capped event stream can hide what came after a flood: fired.
        assert_eq!(t.status, Status::Fired);
        assert!(
            t.detail.contains(
                "proc capped at 50,000 lines or 160 MiB, 12 lines lost between head and tail"
            ),
            "{t:?}"
        );
        assert!(t.detail.contains("1 bad line"), "{t:?}");
        assert_eq!(t.attack, vec![INDICATOR_BLOCKING]);
        // Only kallsyms capped: noted (its own sign judges the text).
        edit(&dir, "guest.json", |v| {
            v["capped"] = json!(["ksym"]);
            v["syscall_loss"] = json!({});
            v["dropped"] = json!({});
            v["gaps"] = json!([]);
            v["bad_lines"] = json!(0);
        });
        let t = sign_of(&dir, "trace_gaps");
        assert_eq!(
            (t.status, t.detail.as_str()),
            (Status::Noted, "ksym capped at 8 MiB")
        );
        for stream in ["file", "sys"] {
            edit(&dir, "guest.json", |v| {
                v["capped"] = json!([stream]);
                v["capped_dropped"][stream] = json!(1);
            });
            assert_eq!(sign_of(&dir, "trace_gaps").status, Status::Fired);
            // A head that filled while the tail kept every later line lost
            // nothing: noted, with no claim of dropped events.
            edit(&dir, "guest.json", |v| {
                v["capped_dropped"][stream] = json!(0)
            });
            let t = sign_of(&dir, "trace_gaps");
            assert_eq!(t.status, Status::Noted, "{t:?}");
            assert!(t.attack.is_empty(), "{t:?}");
            assert!(
                t.detail.starts_with(&format!("{stream} head full at "))
                    && t.detail.ends_with(", the tail kept the rest")
                    && !t.detail.contains("dropped"),
                "{t:?}"
            );
        }
        // A folder written before the count was kept may have lost some.
        edit(&dir, "guest.json", |v| {
            v["capped"] = json!(["sys"]);
            v.as_object_mut().unwrap().remove("capped_dropped");
        });
        let t = sign_of(&dir, "trace_gaps");
        assert_eq!(t.status, Status::Fired);
        assert!(t.detail.contains("were dropped"), "{t:?}");
        let dir2 = fixture("guest-clean");
        let t = sign_of(&dir2, "trace_gaps");
        assert_eq!(
            (t.status, t.detail.as_str()),
            (Status::Clear, "every line arrived")
        );
        edit(&dir2, "guest.json", |v| {
            v["sync_at_detach"] = json!("timed out")
        });
        assert_eq!(sign_of(&dir2, "trace_gaps").status, Status::Noted);
        // A stream whose capture never started is a hole too.
        edit(&dir2, "guest.json", |v| {
            v["sync_at_detach"] = json!("done");
            v["unavailable"] = json!(["sys", "file"]);
        });
        let t = sign_of(&dir2, "trace_gaps");
        assert_eq!(
            (t.status, t.detail.as_str()),
            (
                Status::Noted,
                "sys capture unavailable, file capture unavailable"
            )
        );
        // The x86_64 guest kernel refusing the 32-bit compat rules is one.
        edit(&dir2, "guest.json", |v| {
            v["unavailable"] = json!([]);
            v["compat_unavailable"] = json!(true);
        });
        let t = sign_of(&dir2, "trace_gaps");
        assert_eq!(
            (t.status, t.detail.as_str()),
            (Status::Noted, "sys capture of the 32-bit ABI unavailable")
        );
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn sample_ran_from_processes() {
        let dir = fixture("guest-clean");
        fs::remove_file(dir.join("commands.jsonl")).unwrap();
        assert!(crate::report::signs::sample_ran(
            &read_folder(&dir).unwrap()
        ));
        fs::remove_file(dir.join("processes.jsonl")).unwrap();
        assert!(!crate::report::signs::sample_ran(
            &read_folder(&dir).unwrap()
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn too_large_traces_leave_signs_not_checked_and_inconclusive() {
        let dir = fixture("guest-clean");
        let len = MAX_JSON_BYTES + 1;
        for name in ["processes.jsonl", "file_events.jsonl", "syscalls.jsonl"] {
            fs::File::create(dir.join(name))
                .unwrap()
                .set_len(len)
                .unwrap();
        }
        let s = signs_of(&dir);
        for id in &IDS[..12] {
            let sign = by_id(&s, id);
            assert_eq!(sign.status, Status::NotChecked, "{id}");
            assert_eq!(
                sign.note.as_deref(),
                Some(format!("too large ({len} bytes)").as_str()),
                "{id}"
            );
        }
        // The transcript still shows the sample run, so the too-large
        // traces, not a dormant sample, make it Inconclusive.
        let v = summary::build(&read_folder(&dir).unwrap(), 0).summary;
        assert!(v.inconclusive, "{v:?}");
        assert!(v.text.contains("3 evidence file(s)"), "{v:?}");
        // Without the transcript the sample was not seen to run at all.
        fs::remove_file(dir.join("commands.jsonl")).unwrap();
        let v = summary::build(&read_folder(&dir).unwrap(), 0).summary;
        assert!(v.inconclusive, "{v:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn twenty_thousand_syscalls_score_in_time() {
        let dir = fixture("guest-clean");
        let line = call(
            "openat",
            &["0xffffff9c", "0xaaaab000", "0x241", "0x1a4"],
            true,
            Value::Null,
        );
        let lines = vec![line; 20_000];
        jsonl(&dir, "syscalls.jsonl", &lines);
        let f = read_folder(&dir).unwrap();
        let t = Instant::now();
        let s = guest_signs(&f);
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
        assert_eq!(s.len(), 16);
        let _ = fs::remove_dir_all(&dir);
    }
}
