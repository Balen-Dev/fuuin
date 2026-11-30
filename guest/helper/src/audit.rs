//! The syscall thread: the kernel audit subsystem over `NETLINK_AUDIT`,
//! turned into one `sys` line per syscall of the sample's process tree.
//!
//! The thread registers as the audit daemon (`AUDIT_SET` with its own pid),
//! installs syscall-exit rules for [`SYSCALLS`] (and, on x86_64, for
//! [`SYSCALLS_I386`], the kernel's 32-bit compat ABI), and receives each event as
//! a series of text records sharing a serial: `SYSCALL`, then any of
//! `EXECVE`, `CWD`, `PATH`, `SOCKADDR`, `PROCTITLE`, and `EOE` last. The
//! record type is the `nlmsg_type`; the payload is
//! `audit(<sec>.<ms>:<serial>): key=value ...`. String values the kernel
//! deems unsafe (a space, a quote, a control or non-ASCII byte) arrive as
//! unquoted hex, safe ones in double quotes (see [`unhex`]).
//!
//! Wire layouts (include/uapi/linux/audit.h, kernel 6.1, native-endian,
//! checked against the uapi headers of the check.sh toolchain image):
//!
//! `struct audit_status` (44 bytes, 11 x u32): `mask @0, enabled @4,
//! failure @8, pid @12, rate_limit @16, backlog_limit @20, lost @24,
//! backlog @28, version|feature_bitmap @32, backlog_wait_time @36,
//! backlog_wait_time_actual @40`.
//!
//! `struct audit_rule_data` (1040 bytes plus `buflen` string bytes, none
//! here): `u32 flags @0` (the filter list, `AUDIT_FILTER_EXIT`), `u32
//! action @4`, `u32 field_count @8`, `u32 mask[64] @12` (syscall bitmap,
//! bit `nr % 32` of word `nr / 32`), `u32 fields[64] @268`, `u32
//! values[64] @524`, `u32 fieldflags[64] @780` (the operator), `u32 buflen
//! @1036`.
//!
//! Requests carry `NLM_F_REQUEST | NLM_F_ACK`; the kernel answers each with
//! an `NLMSG_ERROR` (`i32 error @0`, then the request's `nlmsghdr`, whose
//! `nlmsg_seq` is at @12). An `AUDIT_GET` is answered with an `AUDIT_GET`
//! message carrying an `audit_status`.
//!
//! Netlink port ids are per protocol, so this socket (kernel-assigned port,
//! like the connector's) cannot collide with the process thread's.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::time::{Duration, Instant};

use crate::clock;
use crate::procs::is_ours;
use crate::proto::{
    self, CtlLine, MAX_FIELD, MAX_LINE_BYTES, Out, Sockaddr, Stream, SysLine, cut, pop_by_size,
};
use crate::tree::Pids;

/// The traced syscalls and their aarch64 numbers (include/uapi/asm-generic/
/// unistd.h, as generated into arm64's unistd_64.h). aarch64 has no `open`,
/// `unlink`, `rename`, `chmod` or `fork`: the `at` forms are the real ones.
/// `mprotect` is only traced with `PROT_EXEC` in its protection argument.
pub const SYSCALLS_AARCH64: &[(&str, u32)] = &[
    // Process.
    ("execve", 221),
    ("execveat", 281),
    ("ptrace", 117),
    ("kill", 129),
    ("tkill", 130),
    ("prctl", 167),
    ("setuid", 146),
    ("setgid", 144),
    ("setresuid", 147),
    ("setresgid", 149),
    ("setsid", 157),
    // Files.
    ("openat", 56),
    ("openat2", 437),
    ("unlinkat", 35),
    ("renameat", 38),
    ("renameat2", 276),
    ("linkat", 37),
    ("symlinkat", 36),
    ("fchmodat", 53),
    ("fchownat", 54),
    ("mount", 40),
    ("umount2", 39),
    ("memfd_create", 279),
    ("truncate", 45),
    ("ftruncate", 46),
    // Network.
    ("socket", 198),
    ("connect", 203),
    ("bind", 200),
    ("listen", 201),
    ("accept4", 242),
    ("sendto", 206),
    ("sendmsg", 211),
    // Kernel-facing.
    ("init_module", 105),
    ("finit_module", 273),
    ("bpf", 280),
    ("perf_event_open", 241),
    ("kexec_load", 104),
    ("reboot", 142),
    ("mprotect", 226),
    ("process_vm_writev", 271),
];

/// The traced syscalls and their x86_64 numbers (arch/x86/entry/syscalls/
/// syscall_64.tbl, kernel 6.1): the aarch64 set plus the legacy calls x86_64
/// still has (`open`, `unlink`, `fork` and the like, which an old libc or a
/// hand-written sample uses next to the `at` forms) and `accept`. These are
/// the numbers of the 64-bit ABI (`AUDIT_ARCH_X86_64`). The same kernel's
/// 32-bit compat ABI has its own in [`SYSCALLS_I386`], and an x86_64 helper
/// loads one rule pair for each ABI.
pub const SYSCALLS_X86_64: &[(&str, u32)] = &[
    // Process.
    ("execve", 59),
    ("execveat", 322),
    ("ptrace", 101),
    ("kill", 62),
    ("tkill", 200),
    ("prctl", 157),
    ("setuid", 105),
    ("setgid", 106),
    ("setresuid", 117),
    ("setresgid", 119),
    ("setsid", 112),
    ("fork", 57),
    ("vfork", 58),
    // Files.
    ("open", 2),
    ("openat", 257),
    ("openat2", 437),
    ("creat", 85),
    ("unlink", 87),
    ("unlinkat", 263),
    ("rename", 82),
    ("renameat", 264),
    ("renameat2", 316),
    ("link", 86),
    ("linkat", 265),
    ("symlink", 88),
    ("symlinkat", 266),
    ("chmod", 90),
    ("fchmodat", 268),
    ("chown", 92),
    ("fchownat", 260),
    ("mkdir", 83),
    ("rmdir", 84),
    ("access", 21),
    ("readlink", 89),
    ("mknod", 133),
    ("mount", 165),
    ("umount2", 166),
    ("memfd_create", 319),
    ("truncate", 76),
    ("ftruncate", 77),
    // Network.
    ("socket", 41),
    ("connect", 42),
    ("bind", 49),
    ("listen", 50),
    ("accept", 43),
    ("accept4", 288),
    ("sendto", 44),
    ("sendmsg", 46),
    // Kernel-facing.
    ("init_module", 175),
    ("finit_module", 313),
    ("bpf", 321),
    ("perf_event_open", 298),
    ("kexec_load", 246),
    ("reboot", 169),
    ("mprotect", 10),
    ("process_vm_writev", 311),
];

/// The traced syscalls under the x86_64 kernel's 32-bit compat ABI
/// (`AUDIT_ARCH_I386`: `int 0x80` from any process, or a 32-bit ELF), with
/// their i386 numbers (arch/x86/entry/syscalls/syscall_32.tbl, kernel 6.1).
/// The names of [`SYSCALLS_X86_64`] where i386 has them, plus what i386
/// does differently. The uid and gid calls exist in a 16-bit form (`setuid`
/// 23, what a hand-written sample uses) and a 32-bit form (`setuid32` 213,
/// what a libc uses), likewise `setgid`, `setresuid`, `setresgid`, `chown`
/// and `lchown`. `truncate64` and `ftruncate64` take a 64-bit length next
/// to `truncate` and `ftruncate`. `socketcall` (102) multiplexes every
/// socket call (the sub-call is `a0`, `SYS_CONNECT` is 3) and was the only
/// way to make one before kernel 4.3 gave i386 the direct `socket`,
/// `connect`, `bind`, `listen`, `accept4`, `sendto` and `sendmsg`, so a
/// libc may use either. i386 has no `accept`: it goes through `socketcall`
/// or `accept4`. Loaded on x86_64 only, unused on aarch64.
pub const SYSCALLS_I386: &[(&str, u32)] = &[
    // Process.
    ("execve", 11),
    ("execveat", 358),
    ("ptrace", 26),
    ("kill", 37),
    ("tkill", 238),
    ("prctl", 172),
    ("setuid", 23),
    ("setuid32", 213),
    ("setgid", 46),
    ("setgid32", 214),
    ("setresuid", 164),
    ("setresuid32", 208),
    ("setresgid", 170),
    ("setresgid32", 210),
    ("setsid", 66),
    ("fork", 2),
    ("vfork", 190),
    // Files.
    ("open", 5),
    ("openat", 295),
    ("openat2", 437),
    ("creat", 8),
    ("unlink", 10),
    ("unlinkat", 301),
    ("rename", 38),
    ("renameat", 302),
    ("renameat2", 353),
    ("link", 9),
    ("linkat", 303),
    ("symlink", 83),
    ("symlinkat", 304),
    ("chmod", 15),
    ("fchmodat", 306),
    ("chown", 182),
    ("chown32", 212),
    ("lchown", 16),
    ("lchown32", 198),
    ("fchownat", 298),
    ("mkdir", 39),
    ("rmdir", 40),
    ("access", 33),
    ("readlink", 85),
    ("mknod", 14),
    ("mount", 21),
    ("umount2", 52),
    ("memfd_create", 356),
    ("truncate", 92),
    ("truncate64", 193),
    ("ftruncate", 93),
    ("ftruncate64", 194),
    // Network.
    ("socket", 359),
    ("socketcall", 102),
    ("connect", 362),
    ("bind", 361),
    ("listen", 363),
    ("accept4", 364),
    ("sendto", 369),
    ("sendmsg", 370),
    // Kernel-facing.
    ("init_module", 128),
    ("finit_module", 350),
    ("bpf", 357),
    ("perf_event_open", 336),
    ("kexec_load", 283),
    ("reboot", 88),
    ("mprotect", 125),
    ("process_vm_writev", 348),
];

/// The table of the architecture this helper is built for: the guest runs
/// on the host's architecture, so the helper traces its own.
pub const SYSCALLS: &[(&str, u32)] = if cfg!(target_arch = "x86_64") {
    SYSCALLS_X86_64
} else {
    SYSCALLS_AARCH64
};

/// Name of the architecture whose table and audit arch value are built in.
#[cfg_attr(not(test), allow(dead_code))]
pub const ARCH: &str = if cfg!(target_arch = "x86_64") {
    "x86_64"
} else {
    "aarch64"
};

const NR_MPROTECT: u32 = if cfg!(target_arch = "x86_64") {
    10
} else {
    226
};
/// `mprotect` under the 32-bit compat ABI ([`SYSCALLS_I386`]).
const NR_MPROTECT_I386: u32 = 125;
/// `PROT_EXEC` (asm-generic/mman-common.h).
const PROT_EXEC: u32 = 0x4;

/// Netlink message types (audit.h).
const AUDIT_GET: u16 = 1000;
const AUDIT_SET: u16 = 1001;
const AUDIT_ADD_RULE: u16 = 1011;
pub const AUDIT_SYSCALL: u16 = 1300;
pub const AUDIT_PATH: u16 = 1302;
pub const AUDIT_CONFIG_CHANGE: u16 = 1305;
/// Records start here: 1100..1199 user messages, 1300 and up kernel
/// events. Lower types are request replies.
const FIRST_RECORD_TYPE: u16 = 1100;
pub const AUDIT_SOCKADDR: u16 = 1306;
pub const AUDIT_CWD: u16 = 1307;
pub const AUDIT_EXECVE: u16 = 1309;
pub const AUDIT_EOE: u16 = 1320;
#[cfg_attr(not(test), allow(dead_code))] // the auditd log form, for fixtures
pub const AUDIT_PROCTITLE: u16 = 1327;

/// Record type names as auditd logs them (`type=NAME`), for fixtures.
#[cfg_attr(not(test), allow(dead_code))] // the auditd log form, for fixtures
const RECORD_NAMES: [(&str, u16); 7] = [
    ("SYSCALL", AUDIT_SYSCALL),
    ("PATH", AUDIT_PATH),
    ("SOCKADDR", AUDIT_SOCKADDR),
    ("CWD", AUDIT_CWD),
    ("EXECVE", AUDIT_EXECVE),
    ("EOE", AUDIT_EOE),
    ("PROCTITLE", AUDIT_PROCTITLE),
];

/// `audit_status.mask` bits.
const AUDIT_STATUS_ENABLED: u32 = 0x0001;
const AUDIT_STATUS_FAILURE: u32 = 0x0002;
const AUDIT_STATUS_PID: u32 = 0x0004;
const AUDIT_STATUS_BACKLOG_LIMIT: u32 = 0x0010;
const AUDIT_STATUS_BACKLOG_WAIT_TIME: u32 = 0x0020;
/// `failure`: silent (no printk, no panic).
const AUDIT_FAIL_SILENT: u32 = 0;
/// Audit's own queue of records not yet read.
const BACKLOG_LIMIT: u32 = 8192;

/// Rule constants.
const AUDIT_FILTER_EXIT: u32 = 0x04;
const AUDIT_ALWAYS: u32 = 2;
const AUDIT_ARCH: u32 = 11;
const AUDIT_ARG2: u32 = 202;
const AUDIT_EQUAL: u32 = 0x4000_0000;
const AUDIT_BIT_MASK: u32 = 0x0800_0000;
/// The audit arch values a `SYSCALL` record carries in `arch=` and a rule
/// matches with `AUDIT_ARCH`: `EM_AARCH64 (183) | __AUDIT_ARCH_64BIT |
/// __AUDIT_ARCH_LE`, `EM_X86_64 (62) | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`
/// and, for the x86_64 kernel's 32-bit compat ABI, `EM_386 (3) |
/// __AUDIT_ARCH_LE` (no 64-bit bit).
const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const AUDIT_ARCH_I386: u32 = 0x4000_0003;
/// The audit arch value of this helper's own architecture.
const AUDIT_ARCH_NATIVE: u32 = if cfg!(target_arch = "x86_64") {
    AUDIT_ARCH_X86_64
} else {
    AUDIT_ARCH_AARCH64
};
const AUDIT_BITMASK_SIZE: usize = 64;
const AUDIT_MAX_FIELDS: usize = 64;
/// `sizeof(struct audit_status)` and `sizeof(struct audit_rule_data)`.
const STATUS_LEN: usize = 44;
const RULE_LEN: usize = 12 + 4 * AUDIT_BITMASK_SIZE + 3 * 4 * AUDIT_MAX_FIELDS + 4;

/// How long an event's records are held waiting for its `EOE`, and how long
/// a finished event waits for the process thread to place its pid.
pub const HOLD: Duration = Duration::from_secs(1);
/// Bounds, so a flood cannot grow the thread without limit.
const MAX_OPEN: usize = 4096;
/// `EXECVE` record text kept per event (field names and values); later
/// `EXECVE` records are dropped and the line marked `truncated`. The
/// other record types are never dropped for size: the kernel sends one
/// `SYSCALL`, `CWD` and `SOCKADDR` each and a few `PATH`s per event, so
/// only a duplicate (never from the kernel) or a `PATH` past
/// [`MAX_PATHS`] is refused, to keep memory bounded.
const MAX_EXECVE_BYTES: usize = 64 * 1024;
/// `PATH` records kept per event; far above what one syscall produces.
const MAX_PATHS: usize = 256;
const MAX_WAITING: usize = 8192;
/// `argv` limits, so the line stays well inside the host's 64 KiB line
/// and is not cut silently by its 256-item and 4096-byte field limits:
/// arguments kept, bytes per argument, and JSON bytes for all of them.
const MAX_ARGV: usize = 256;
const MAX_ARG_BYTES: usize = 4096;
const MAX_ARGV_JSON: usize = 24 * 1024;
/// A record type no kernel record has: the assembler's mark that it
/// dropped `EXECVE` records of the event.
const MARK_ARGV_TRUNCATED: u16 = u16::MAX;

/// The ABI an audit arch value names, with its table: `x86_64`, `i386`
/// (the x86_64 kernel's 32-bit compat ABI) or `aarch64`. Any other value
/// is an ABI this helper does not trace.
fn abi_of(arch: u32) -> Option<(&'static str, &'static [(&'static str, u32)])> {
    match arch {
        AUDIT_ARCH_X86_64 => Some(("x86_64", SYSCALLS_X86_64)),
        AUDIT_ARCH_I386 => Some(("i386", SYSCALLS_I386)),
        AUDIT_ARCH_AARCH64 => Some(("aarch64", SYSCALLS_AARCH64)),
        _ => None,
    }
}

/// The name of syscall number `nr` under the ABI `arch` (a `SYSCALL`
/// record's `arch=`), from that ABI's table only: a 64-bit number is never
/// named with the 32-bit table, nor the reverse.
fn name_of(arch: u32, nr: u32) -> Option<&'static str> {
    abi_of(arch)?
        .1
        .iter()
        .find(|&&(_, n)| n == nr)
        .map(|&(s, _)| s)
}

/// One audit record: its type, serial and raw `key=value` fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Record {
    pub ty: u16,
    /// 0 when the text had no `audit(...)` stamp.
    pub serial: u64,
    fields: Vec<(String, String)>,
}

impl Record {
    /// A field's raw value (quotes or hex left as the kernel wrote them).
    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn num<T: FromStr>(&self, key: &str) -> Option<T> {
        self.get(key)?.parse().ok()
    }
}

#[cfg_attr(not(test), allow(dead_code))] // the auditd log form, for fixtures
fn type_by_name(name: &str) -> u16 {
    RECORD_NAMES
        .iter()
        .find(|&&(n, _)| n == name)
        .map(|&(_, t)| t)
        .or_else(|| {
            name.strip_prefix("UNKNOWN[")?
                .strip_suffix(']')?
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

/// Parses one record as auditd logs it: `type=NAME msg=audit(...): ...`.
/// Without the `type=` prefix the text is taken as a bare payload of type 0.
#[cfg_attr(not(test), allow(dead_code))] // the auditd log form, for fixtures
pub fn parse_record(line: &str) -> Record {
    let line = line.trim();
    match line.strip_prefix("type=") {
        Some(rest) => {
            let (name, after) = rest.split_once(' ').unwrap_or((rest, ""));
            let after = after.trim_start();
            parse_payload(
                type_by_name(name),
                after.strip_prefix("msg=").unwrap_or(after),
            )
        }
        None => parse_payload(0, line),
    }
}

/// Parses a record payload as the kernel sends it over netlink (`ty` is the
/// `nlmsg_type`): `audit(<sec>.<ms>:<serial>): key=value ...`, possibly
/// NUL-terminated. Junk gives a record with serial 0 and no fields.
pub fn parse_payload(ty: u16, text: &str) -> Record {
    let text = text.trim_end_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    let mut rec = Record {
        ty,
        ..Record::default()
    };
    let Some((stamp, body)) = text.strip_prefix("audit(").and_then(|r| r.split_once("):")) else {
        return rec;
    };
    rec.serial = stamp
        .rsplit_once(':')
        .and_then(|(_, s)| s.parse().ok())
        .unwrap_or(0);
    rec.fields = body
        .split_ascii_whitespace()
        .filter_map(|t| t.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    rec
}

/// Strict hex to bytes; `None` unless every pair is a hex byte.
fn hex_bytes(h: &str) -> Option<Vec<u8>> {
    if !h.len().is_multiple_of(2) || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).ok())
        .collect()
}

/// A string field's bytes: `"text"` is the text, unquoted hex is decoded,
/// anything else (`(null)`, a number) is returned as is.
fn unhex_bytes(v: &str) -> Vec<u8> {
    if let Some(inner) = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner.as_bytes().to_vec();
    }
    if !v.is_empty()
        && let Some(b) = hex_bytes(v)
    {
        return b;
    }
    v.as_bytes().to_vec()
}

/// A string field (`name=`, `comm=`, `exe=`, `cwd=`, `proctitle=`, an
/// `EXECVE` argument) as text; invalid UTF-8 is replaced.
pub fn unhex(v: &str) -> String {
    String::from_utf8_lossy(&unhex_bytes(v)).into_owned()
}

/// Decodes a `SOCKADDR` record's `saddr=` (hex of the `struct sockaddr`
/// the syscall was given). The family is little-endian (the guest is
/// aarch64 LE); ports are network order. Short or junk input keeps what it
/// can and never panics.
pub fn decode_sockaddr(hex: &str) -> Sockaddr {
    let b = hex_bytes(hex).unwrap_or_default();
    let fam = if b.len() >= 2 {
        u16::from_le_bytes([b[0], b[1]])
    } else {
        0
    };
    let mut sa = Sockaddr {
        family: fam.to_string(),
        addr: None,
        port: None,
        path: None,
    };
    let port = |b: &[u8]| u16::from_be_bytes([b[2], b[3]]);
    match fam as i32 {
        libc::AF_INET => {
            sa.family = "inet".into();
            if b.len() >= 8 {
                sa.port = Some(port(&b));
                sa.addr = Some(Ipv4Addr::new(b[4], b[5], b[6], b[7]).to_string());
            }
        }
        libc::AF_INET6 => {
            sa.family = "inet6".into();
            if let Some(a) = b.get(8..24).and_then(|s| <[u8; 16]>::try_from(s).ok()) {
                sa.port = Some(port(&b));
                sa.addr = Some(Ipv6Addr::from(a).to_string());
            }
        }
        libc::AF_UNIX => {
            sa.family = "unix".into();
            let p = &b[2..];
            sa.path = match p.split_first() {
                // Abstract: a leading NUL, the name is the rest (not
                // NUL-terminated).
                Some((0, name)) => {
                    let end = name.iter().rposition(|&c| c != 0).map_or(0, |i| i + 1);
                    Some(format!("@{}", String::from_utf8_lossy(&name[..end])))
                }
                Some(_) => {
                    let end = p.iter().position(|&c| c == 0).unwrap_or(p.len());
                    Some(String::from_utf8_lossy(&p[..end]).into_owned())
                }
                // Unnamed.
                None => None,
            };
        }
        _ => {}
    }
    sa
}

/// The records of one audit event, gathered by serial.
pub struct Event {
    records: Vec<Record>,
    first: Instant,
    /// `EXECVE` text kept so far, against [`MAX_EXECVE_BYTES`].
    execve_bytes: usize,
    /// `EXECVE` records were dropped.
    argv_truncated: bool,
}

impl Event {
    /// Builds the `sys` line from an event's records (`guest_t` and `n` are
    /// filled at send time). `None` without a `SYSCALL` record.
    pub fn assemble(records: &[Record]) -> Option<SysLine> {
        let sys = records.iter().find(|r| r.ty == AUDIT_SYSCALL)?;
        let nr = sys.num("syscall").unwrap_or(0);
        // `arch=` is the audit arch value in hex (`c00000b7`, `40000003`).
        let arch = sys
            .get("arch")
            .and_then(|a| u32::from_str_radix(a, 16).ok())
            .unwrap_or(0);
        let name = name_of(arch, nr);
        let of = |ty: u16, key: &str| records.iter().find(|r| r.ty == ty)?.get(key);
        let mut line = SysLine {
            guest_t: String::new(),
            n: 0,
            pid: sys.num("pid").unwrap_or(0),
            ppid: sys.num("ppid").unwrap_or(0),
            uid: sys.num("uid").unwrap_or(0),
            comm: sys.get("comm").map(unhex).unwrap_or_default(),
            exe: sys.get("exe").map(unhex).unwrap_or_default(),
            syscall: name.map_or_else(|| nr.to_string(), String::from),
            nr,
            // An ABI this helper does not trace keeps the kernel's hex.
            abi: abi_of(arch).map_or_else(
                || sys.get("arch").unwrap_or("").to_string(),
                |(abi, _)| abi.to_string(),
            ),
            args: (0..4)
                .map(|i| format!("0x{}", sys.get(&format!("a{i}")).unwrap_or("0")))
                .collect(),
            ret: sys.num("exit").unwrap_or(0),
            success: sys.get("success") == Some("yes"),
            cwd: of(AUDIT_CWD, "cwd").map(unhex).unwrap_or_default(),
            paths: paths(records),
            sockaddr: of(AUDIT_SOCKADDR, "saddr").map(decode_sockaddr),
            argv: None,
            truncated: false,
        };
        if matches!(name, Some("execve" | "execveat")) {
            if let Some((a, cut)) = argv(records) {
                line.argv = Some(a);
                line.truncated = cut;
            }
            line.truncated |= records.iter().any(|r| r.ty == MARK_ARGV_TRUNCATED);
        }
        bound(&mut line);
        Some(line)
    }
}

/// Most `paths` kept (the host keeps 256; one syscall names a few).
const MAX_PATH_ITEMS: usize = 256;
/// `paths` kept once the line is over [`MAX_LINE_BYTES`].
const MAX_PATH_ITEMS_OVER: usize = 16;

fn encoded_len(line: &SysLine) -> usize {
    proto::encode(&Out::Sys(line.clone())).len()
}

/// Bounds every variable-length field and then the encoded line, marking
/// `truncated` on any cut. Every field is cut to [`MAX_FIELD`] bytes and
/// `paths` to [`MAX_PATH_ITEMS`], so the host never cuts silently. A line
/// still over [`MAX_LINE_BYTES`] (escaping makes a control byte six bytes
/// of JSON) then loses `argv` entries from the end (by encoded size,
/// measured once; a lone first entry is cut instead), keeps [`MAX_PATH_ITEMS_OVER`] paths, and finally has
/// its longest string field halved until it fits. The line is re-encoded
/// a bounded number of times, never once per `argv` entry.
fn bound(line: &mut SysLine) {
    let mut t = false;
    t |= cut(&mut line.comm, MAX_FIELD);
    t |= cut(&mut line.exe, MAX_FIELD);
    t |= cut(&mut line.cwd, MAX_FIELD);
    if line.paths.len() > MAX_PATH_ITEMS {
        line.paths.truncate(MAX_PATH_ITEMS);
        t = true;
    }
    for p in &mut line.paths {
        t |= cut(p, MAX_FIELD);
    }
    if let Some(p) = line.sockaddr.as_mut().and_then(|sa| sa.path.as_mut()) {
        t |= cut(p, MAX_FIELD);
    }
    if let Some(a) = line.argv.as_mut() {
        for x in a.iter_mut() {
            t |= cut(x, MAX_FIELD);
        }
    }
    let over = encoded_len(line).saturating_sub(MAX_LINE_BYTES);
    if over > 0
        && let Some(a) = line.argv.as_mut()
    {
        t = true;
        pop_by_size(a, over);
    }
    while encoded_len(line) > MAX_LINE_BYTES {
        t = true;
        if let Some(a) = line.argv.as_mut().filter(|a| !a.is_empty()) {
            // Only the miscounted last comma can leave one entry too many.
            a.pop();
            continue;
        }
        if line.paths.len() > MAX_PATH_ITEMS_OVER {
            line.paths.truncate(MAX_PATH_ITEMS_OVER);
            continue;
        }
        let longest = std::iter::once(&mut line.comm)
            .chain(std::iter::once(&mut line.exe))
            .chain(std::iter::once(&mut line.cwd))
            .chain(line.paths.iter_mut())
            .max_by_key(|s| s.len());
        match longest {
            Some(s) if !s.is_empty() => {
                let half = s.len() / 2;
                cut(s, half);
            }
            // Nothing left to cut (cannot happen: the fixed fields are small).
            _ => break,
        }
    }
    line.truncated |= t;
}

/// The `PATH` names in item order. A `nametype=PARENT` item (the directory
/// of a created, deleted or renamed name) is left out when the event names
/// anything else; unnamed items (`name=(null)`) are skipped.
fn paths(records: &[Record]) -> Vec<String> {
    let mut items: Vec<(u32, bool, String)> = records
        .iter()
        .filter(|r| r.ty == AUDIT_PATH)
        .filter_map(|r| {
            let name = r.get("name").filter(|&n| n != "(null)")?;
            Some((
                r.num("item").unwrap_or(u32::MAX),
                r.get("nametype") == Some("PARENT"),
                unhex(name),
            ))
        })
        .collect();
    items.sort_by_key(|i| i.0);
    let named = items.iter().any(|i| !i.1);
    items
        .into_iter()
        .filter(|i| !named || !i.1)
        .map(|i| i.2)
        .collect()
}

/// The arguments from the `EXECVE` record(s): `argc`, then `aN=` each, or
/// for a long one `aN_len=` and chunks `aN[k]=` (possibly spread over
/// several records), each chunk quoted or hex on its own. The second value
/// says the list was cut: past [`MAX_ARGV`] arguments, an argument past
/// [`MAX_ARG_BYTES`], [`MAX_ARGV_JSON`] bytes in all, or an argument the
/// records do not carry.
fn argv(records: &[Record]) -> Option<(Vec<String>, bool)> {
    let mut any = false;
    let mut argc: Option<usize> = None;
    let mut whole: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    let mut chunks: BTreeMap<(usize, usize), Vec<u8>> = BTreeMap::new();
    for r in records.iter().filter(|r| r.ty == AUDIT_EXECVE) {
        any = true;
        for (k, v) in &r.fields {
            if k == "argc" {
                argc = v.parse().ok();
                continue;
            }
            let Some(rest) = k.strip_prefix('a') else {
                continue;
            };
            if let Some((i, c)) = rest.strip_suffix(']').and_then(|s| s.split_once('[')) {
                if let (Ok(i), Ok(c)) = (i.parse(), c.parse()) {
                    chunks.insert((i, c), unhex_bytes(v));
                }
            } else if let Ok(i) = rest.parse() {
                whole.insert(i, unhex_bytes(v));
            }
            // `aN_len` parses as neither and is skipped.
        }
    }
    if !any {
        return None;
    }
    let seen = whole
        .keys()
        .chain(chunks.keys().map(|(i, _)| i))
        .max()
        .map_or(0, |m| m + 1);
    let total = argc.unwrap_or(seen);
    let mut cut = total > MAX_ARGV;
    let mut out = Vec::new();
    let mut json = 0usize;
    for i in 0..total.min(MAX_ARGV) {
        let b = match whole.remove(&i) {
            Some(b) => b,
            None => {
                let c: Vec<u8> = chunks
                    .range((i, 0)..(i + 1, 0))
                    .flat_map(|(_, b)| b.iter().copied())
                    .collect();
                if c.is_empty() && !chunks.contains_key(&(i, 0)) {
                    // Not in the records kept (an empty argument is `aN=""`).
                    cut = true;
                }
                c
            }
        };
        let mut a = String::from_utf8_lossy(&b).into_owned();
        if a.len() > MAX_ARG_BYTES {
            let mut end = MAX_ARG_BYTES;
            while !a.is_char_boundary(end) {
                end -= 1;
            }
            a.truncate(end);
            cut = true;
        }
        let cost = serde_json::to_string(&a).map_or(a.len(), |j| j.len()) + 1;
        if json + cost > MAX_ARGV_JSON {
            cut = true;
            break;
        }
        json += cost;
        out.push(a);
    }
    Some((out, cut))
}

/// `mprotect` is wanted only with `PROT_EXEC` (also filtered by the rule;
/// this covers the fallback rule without the argument field).
pub fn wanted(line: &SysLine) -> bool {
    line.syscall != "mprotect"
        || line
            .args
            .get(2)
            .and_then(|a| u64::from_str_radix(a.trim_start_matches("0x"), 16).ok())
            .is_some_and(|p| p & u64::from(PROT_EXEC) != 0)
}

/// Gathers records by serial until the event's `EOE`. An event without its
/// `EOE` after [`HOLD`] is dropped; those that had a `SYSCALL` are counted.
pub struct Assembler {
    open: HashMap<u64, Event>,
    /// Serials by first arrival; entries already finished are skipped.
    order: VecDeque<u64>,
    incomplete: u64,
}

impl Assembler {
    pub fn new() -> Self {
        Assembler {
            open: HashMap::new(),
            order: VecDeque::new(),
            incomplete: 0,
        }
    }

    /// Adds one record; on `EOE` returns the finished event's records.
    /// Record types not used for the line are ignored.
    pub fn push(&mut self, rec: Record, now: Instant) -> Option<Vec<Record>> {
        if rec.serial == 0 {
            return None;
        }
        if rec.ty == AUDIT_EOE {
            return self.open.remove(&rec.serial).map(|mut e| {
                if e.argv_truncated {
                    e.records.push(Record {
                        ty: MARK_ARGV_TRUNCATED,
                        serial: rec.serial,
                        fields: Vec::new(),
                    });
                }
                e.records
            });
        }
        if !matches!(
            rec.ty,
            AUDIT_SYSCALL | AUDIT_PATH | AUDIT_SOCKADDR | AUDIT_CWD | AUDIT_EXECVE
        ) {
            return None;
        }
        if !self.open.contains_key(&rec.serial) {
            if self.open.len() >= MAX_OPEN {
                self.evict_oldest();
            }
            self.order.push_back(rec.serial);
        }
        let ev = self.open.entry(rec.serial).or_insert_with(|| Event {
            records: Vec::new(),
            first: now,
            execve_bytes: 0,
            argv_truncated: false,
        });
        match rec.ty {
            AUDIT_EXECVE => {
                let size: usize = rec.fields.iter().map(|(k, v)| k.len() + v.len() + 2).sum();
                if ev.argv_truncated || ev.execve_bytes + size > MAX_EXECVE_BYTES {
                    ev.argv_truncated = true;
                    return None;
                }
                ev.execve_bytes += size;
            }
            AUDIT_PATH => {
                if ev.records.iter().filter(|r| r.ty == AUDIT_PATH).count() >= MAX_PATHS {
                    return None;
                }
            }
            // One each per event from the kernel: a second is not the kernel's.
            ty if ev.records.iter().any(|r| r.ty == ty) => return None,
            _ => {}
        }
        ev.records.push(rec);
        None
    }

    /// Drops events held longer than [`HOLD`] without their `EOE`.
    pub fn expire(&mut self, now: Instant) {
        if self.open.is_empty() {
            self.order.clear();
            return;
        }
        while let Some(&s) = self.order.front() {
            match self.open.get(&s) {
                Some(e) if now.saturating_duration_since(e.first) < HOLD => break,
                Some(_) => {
                    self.order.pop_front();
                    self.drop_open(s);
                }
                None => {
                    self.order.pop_front();
                }
            }
        }
    }

    /// Incomplete events dropped since the last call.
    pub fn take_incomplete(&mut self) -> u64 {
        std::mem::take(&mut self.incomplete)
    }

    fn evict_oldest(&mut self) {
        while let Some(s) = self.order.pop_front() {
            if self.open.contains_key(&s) {
                self.drop_open(s);
                return;
            }
        }
    }

    fn drop_open(&mut self, serial: u64) {
        if let Some(e) = self.open.remove(&serial)
            && e.records.iter().any(|r| r.ty == AUDIT_SYSCALL)
        {
            self.incomplete += 1;
        }
    }
}

/// What to do with a finished event, given the pid tree.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Keep,
    Drop,
    /// The process thread may not have caught up yet: ask again later.
    Wait,
}

/// Keeps events whose pid is in the sample tree; never the helper or its
/// children. An unknown pid (its fork not yet seen) is kept at once if its
/// parent is a sample, else it waits. A successful exec whose new image the
/// tree has not recorded yet waits too (the exec may make it a sample).
///
/// A process that has exited (and left the tree) is judged by its exit
/// record for [`crate::tree::EXITED_TTL`]: audit events lag the connector,
/// so a short-lived sample is usually gone before its events are decided.
///
/// An exit record only speaks for this event when its parent matches the
/// event's: otherwise it belongs to an earlier process that had the same
/// pid, and is ignored. Whatever the record says, an event whose parent is
/// a sample (live or exited) is never dropped: it is kept, or waits.
pub fn verdict(pids: &Pids, line: &SysLine, self_pid: u32, now: Instant) -> Verdict {
    let gone = pids.exited(line.pid, now).filter(|e| e.ppid == line.ppid);
    if line.pid == self_pid || line.ppid == self_pid || is_ours(pids, line.pid, self_pid) {
        return Verdict::Drop;
    }
    let exec = matches!(line.syscall.as_str(), "execve" | "execveat");
    // The event's own exit record vouches for it only with the same parent,
    // or after the re-parenting to init that follows a parent's exit.
    // Accepted limit: a pid reused within the TTL, before its fork is seen,
    // by a child of the exited sample's parent (or of init) still matches.
    let own_sample = pids.is_sample(line.pid)
        || pids
            .exited(line.pid, now)
            .is_some_and(|e| e.sample && (e.ppid == line.ppid || line.ppid == 1));
    if own_sample {
        return Verdict::Keep;
    }
    // The parent's record has no parent to check against: taken as is.
    let parent_sample =
        pids.is_sample(line.ppid) || pids.exited(line.ppid, now).is_some_and(|e| e.sample);
    match pids.exe(line.pid).or(gone.map(|e| e.exe.as_str())) {
        None if parent_sample => Verdict::Keep,
        None => Verdict::Wait,
        Some(exe) if exec && line.success && exe != line.exe => Verdict::Wait,
        Some(_) if parent_sample => Verdict::Keep,
        Some(_) => Verdict::Drop,
    }
}

/// Finished events in arrival order, released through [`verdict`]. A
/// waiting event holds the ones behind it (so order is kept) for at most
/// [`HOLD`], then is dropped.
pub struct Filter {
    queue: VecDeque<(SysLine, Instant)>,
    self_pid: u32,
}

impl Filter {
    pub fn new(self_pid: u32) -> Self {
        Filter {
            queue: VecDeque::new(),
            self_pid,
        }
    }

    pub fn push(&mut self, line: SysLine, now: Instant) {
        self.queue.push_back((line, now));
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// The lines to send now.
    pub fn drain(&mut self, pids: &Pids, now: Instant) -> Vec<SysLine> {
        let mut out = Vec::new();
        while let Some((line, at)) = self.queue.front() {
            let forced =
                self.queue.len() > MAX_WAITING || now.saturating_duration_since(*at) >= HOLD;
            match verdict(pids, line, self.self_pid, now) {
                Verdict::Wait if !forced => break,
                Verdict::Keep => {
                    if let Some((l, _)) = self.queue.pop_front() {
                        out.push(l);
                    }
                }
                _ => {
                    self.queue.pop_front();
                }
            }
        }
        out
    }
}

/// The audit settings the helper relies on, as `AUDIT_GET` reports them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Health {
    pub pid: u32,
    pub enabled: u32,
    pub failure: u32,
}

impl Health {
    /// `pid @12`, `enabled @4`, `failure @8` of an `audit_status`.
    fn parse(p: &[u8]) -> Option<Health> {
        Some(Health {
            pid: u32_at(p, 12)?,
            enabled: u32_at(p, 4)?,
            failure: u32_at(p, 8)?,
        })
    }
}

/// A departure from the helper's settings, each answered with one restore
/// attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    /// Another process holds the audit socket: `audit_taken`.
    Taken,
    /// No one does (the kernel dropped the connection): `audit_reset`.
    Reset,
    /// `enabled` is no longer 1 (0 off, 2 locked).
    Enabled(u32),
    /// `failure` is no longer silent (1 printk, 2 panic).
    Failure(u32),
}

impl Change {
    /// The `ctl` event. Tampering beyond the socket uses the
    /// `audit_tampered:<what>` form (like `degraded:<mount>`), since the line
    /// has no detail field.
    pub fn event(&self) -> String {
        match self {
            Change::Taken => "audit_taken".into(),
            Change::Reset => "audit_reset".into(),
            Change::Enabled(v) => format!("audit_tampered:enabled={v}"),
            Change::Failure(v) => format!("audit_tampered:failure={v}"),
        }
    }
}

/// Watches the reported settings. Each field is compared with the last
/// report: a change away from the helper's value is returned once, so a
/// failed restore is not retried until that field changes again.
pub struct Guard {
    self_pid: u32,
    last: Health,
}

impl Guard {
    pub fn new(self_pid: u32) -> Self {
        Guard {
            self_pid,
            last: Health {
                pid: self_pid,
                enabled: 1,
                failure: AUDIT_FAIL_SILENT,
            },
        }
    }

    pub fn observe(&mut self, h: Health) -> Vec<Change> {
        let mut out = Vec::new();
        if h.pid != self.last.pid && h.pid != self.self_pid {
            out.push(if h.pid == 0 {
                Change::Reset
            } else {
                Change::Taken
            });
        }
        if h.enabled != self.last.enabled && h.enabled != 1 {
            out.push(Change::Enabled(h.enabled));
        }
        if h.failure != self.last.failure && h.failure != AUDIT_FAIL_SILENT {
            out.push(Change::Failure(h.failure));
        }
        self.last = h;
        out
    }
}

/// A `CONFIG_CHANGE` record saying a rule was removed (`op=remove_rule`).
/// The kernel logs one per removed rule while audit is enabled.
pub fn rule_removed(rec: &Record) -> bool {
    rec.ty == AUDIT_CONFIG_CHANGE && rec.get("op") == Some("remove_rule")
}

/// The `remove_rule` count to report for one check, given the removals the
/// kernel logged since the last check and the rules the check found missing
/// and re-installed. Both describe the same deletions when audit was on, so
/// the larger is reported, once; re-installed rules alone (deleted while
/// audit was off, so never logged) are reported too. The helper's own
/// re-installs are found present on the next check and add nothing.
pub fn removal_report(logged: u64, reinstalled: u64) -> Option<u64> {
    Some(logged.max(reinstalled)).filter(|&n| n > 0)
}

/// Splits one received audit datagram into `(type, payload)` messages.
///
/// Replies (`NLMSG_ERROR`, `AUDIT_GET`, anything below the record range)
/// are framed by `nlmsg_len` as usual and may share a datagram. Records
/// (types 1100 and up) are not: for the unicast to auditd, the kernel sets
/// `nlmsg_len = skb->len - NLMSG_HDRLEN` (kernel/audit.c `__audit_log_end`,
/// the "length quirk" auditd relies on; only the multicast copy is
/// corrected), i.e. the payload length without the header, and sends one
/// record per datagram. So a record's payload is the rest of the datagram,
/// which holds under either convention; trailing NULs and padding are
/// trimmed by the parser.
pub fn frame(buf: &[u8]) -> Vec<(u16, &[u8])> {
    const HDR: usize = crate::nl::NLMSG_HDRLEN;
    let mut out = Vec::new();
    let mut off = 0;
    while off + HDR <= buf.len() {
        let len = u32_at(buf, off).unwrap_or(0) as usize;
        let ty = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        if ty >= FIRST_RECORD_TYPE {
            out.push((ty, &buf[off + HDR..]));
            break;
        }
        if len < HDR || off + len > buf.len() {
            break;
        }
        out.push((ty, &buf[off + HDR..off + len]));
        off += crate::nl::align(len);
    }
    out
}

/// An `audit_status` request; fields outside `mask` are ignored by the kernel.
#[derive(Default)]
struct Status {
    mask: u32,
    enabled: u32,
    failure: u32,
    pid: u32,
    backlog_limit: u32,
    backlog_wait_time: u32,
}

impl Status {
    fn bytes(&self) -> Vec<u8> {
        let mut w = [0u32; STATUS_LEN / 4];
        w[0] = self.mask;
        w[1] = self.enabled;
        w[2] = self.failure;
        w[3] = self.pid;
        w[5] = self.backlog_limit;
        w[9] = self.backlog_wait_time;
        w.iter().flat_map(|v| v.to_ne_bytes()).collect()
    }
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

/// An `audit_rule_data` for the exit filter, always-audit, matching the
/// syscalls `nrs` and every `(field, operator, value)` in `fields`.
fn rule(nrs: &[u32], fields: &[(u32, u32, u32)]) -> Vec<u8> {
    let mut w = vec![0u32; RULE_LEN / 4];
    let (mask, fld, val, ops) = (
        3,
        3 + AUDIT_BITMASK_SIZE,
        3 + 2 * AUDIT_BITMASK_SIZE,
        3 + 3 * AUDIT_BITMASK_SIZE,
    );
    w[0] = AUDIT_FILTER_EXIT;
    w[1] = AUDIT_ALWAYS;
    let fields = &fields[..fields.len().min(AUDIT_MAX_FIELDS)];
    w[2] = fields.len() as u32;
    for &nr in nrs {
        let word = nr as usize / 32;
        if word < AUDIT_BITMASK_SIZE {
            w[mask + word] |= 1 << (nr % 32);
        }
    }
    for (i, &(f, op, v)) in fields.iter().enumerate() {
        w[fld + i] = f;
        w[val + i] = v;
        w[ops + i] = op;
    }
    // `buflen` (the last word) stays 0: no string fields.
    w.iter().flat_map(|v| v.to_ne_bytes()).collect()
}

/// The arch field of a rule: every rule matches exactly one ABI, this
/// helper's own or (on x86_64) the 32-bit compat ABI.
const ARCH_FIELD: (u32, u32, u32) = (AUDIT_ARCH, AUDIT_EQUAL, AUDIT_ARCH_NATIVE);
const ARCH_FIELD_I386: (u32, u32, u32) = (AUDIT_ARCH, AUDIT_EQUAL, AUDIT_ARCH_I386);

/// Every traced syscall of `table` but its `mprotect` (`nr_mprotect`), for
/// the one ABI `arch` names.
fn main_rule_for(table: &[(&str, u32)], arch: (u32, u32, u32), nr_mprotect: u32) -> Vec<u8> {
    let nrs: Vec<u32> = table
        .iter()
        .map(|&(_, n)| n)
        .filter(|&n| n != nr_mprotect)
        .collect();
    rule(&nrs, &[arch])
}

/// `mprotect` (`nr_mprotect`) under the ABI `arch` names, with `a2 &
/// PROT_EXEC` when `exec_only`.
fn mprotect_rule_for(arch: (u32, u32, u32), nr_mprotect: u32, exec_only: bool) -> Vec<u8> {
    if exec_only {
        rule(
            &[nr_mprotect],
            &[arch, (AUDIT_ARG2, AUDIT_BIT_MASK, PROT_EXEC)],
        )
    } else {
        rule(&[nr_mprotect], &[arch])
    }
}

/// Every traced syscall but `mprotect`, this helper's own ABI.
fn main_rule() -> Vec<u8> {
    main_rule_for(SYSCALLS, ARCH_FIELD, NR_MPROTECT)
}

/// `mprotect` of this helper's own ABI.
fn mprotect_rule(exec_only: bool) -> Vec<u8> {
    mprotect_rule_for(ARCH_FIELD, NR_MPROTECT, exec_only)
}

/// The same pair for the 32-bit compat ABI, loaded on x86_64 only: the
/// 64-bit rules are unchanged by it.
fn main_rule_i386() -> Vec<u8> {
    main_rule_for(SYSCALLS_I386, ARCH_FIELD_I386, NR_MPROTECT_I386)
}

fn mprotect_rule_i386(exec_only: bool) -> Vec<u8> {
    mprotect_rule_for(ARCH_FIELD_I386, NR_MPROTECT_I386, exec_only)
}

/// `(error, seq)` of an `NLMSG_ERROR` payload.
fn parse_ack(p: &[u8]) -> Option<(i32, u32)> {
    let err = i32::from_ne_bytes(p.get(0..4)?.try_into().ok()?);
    Some((err, u32_at(p, 4 + 8)?))
}

/// The messages of a datagram from netlink port `from`: none unless it came
/// from the kernel (port 0). Only a `CAP_NET_ADMIN` process can unicast to
/// the audit daemon's port, but a forged record or ack is refused anyway.
fn from_kernel(buf: &[u8], from: u32) -> Vec<(u16, &[u8])> {
    if crate::nl::from_kernel(from) {
        frame(buf)
    } else {
        Vec::new()
    }
}

/// A `sys` body for `Outbox::send`: stamped now, `"n":0`, no newline.
fn body(mut line: SysLine) -> String {
    line.guest_t = clock::guest_now();
    line.n = 0;
    let mut s = proto::encode(&Out::Sys(line));
    s.pop();
    s
}

/// A `ctl` line about the sys stream.
fn ctl(event: &str, count: Option<u64>) -> Out {
    Out::Ctl(CtlLine {
        event: event.into(),
        stream: Some(Stream::Sys.name().into()),
        count,
        at: clock::guest_now(),
    })
}

pub use sys::run;

/// The kernel side: the socket, the requests and the read loop.
mod sys {
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use super::*;
    use crate::nl;
    use crate::procs::{UNAVAILABLE_REPORT_WINDOW, report_unavailable};
    use crate::sender::Outbox;

    /// `NETLINK_AUDIT` (netlink.h).
    const NETLINK_AUDIT: i32 = 9;
    const RCVBUF_BYTES: usize = 8 << 20;
    /// Also how often held events are re-decided when nothing arrives.
    const RECV_TIMEOUT: Duration = Duration::from_millis(100);
    const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
    const CHECK_EVERY: Duration = Duration::from_secs(5);
    /// `ctl` lines kept while the host is not connected.
    const MAX_NOTICES: usize = 64;

    struct Loop {
        sock: nl::Socket,
        outbox: Arc<Outbox>,
        pids: Arc<Mutex<Pids>>,
        seq: u32,
        buf: Vec<u8>,
        asm: Assembler,
        filter: Filter,
        guard: Guard,
        last_lost: Option<u32>,
        /// Settings to restore, one attempt each.
        restore: Vec<Change>,
        /// `remove_rule` records since the last check.
        rules_removed: u64,
        /// The kernel refused the 32-bit compat rule pair (reported once,
        /// not retried).
        compat_refused: bool,
        notices: Vec<Out>,
    }

    fn transient(e: &io::Error) -> bool {
        matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
        )
    }

    impl Loop {
        fn notice(&mut self, out: Out) {
            if self.notices.len() < MAX_NOTICES {
                self.notices.push(out);
            }
        }

        fn flush_notices(&mut self) {
            if !self.notices.is_empty() && self.outbox.connected() {
                for n in self.notices.drain(..) {
                    self.outbox.send_raw(n);
                }
            }
        }

        fn send(&mut self, ty: u16, flags: u16, payload: &[u8]) -> io::Result<u32> {
            self.seq = self.seq.wrapping_add(1).max(1);
            let msg = nl::message_with_flags(ty, flags, self.seq, 0, payload);
            self.sock.send(&msg)?;
            Ok(self.seq)
        }

        /// One receive: handles every message; returns the error code of
        /// an ack for `want` (0 never matches) if one came.
        fn pump(&mut self, want: u32) -> io::Result<Option<i32>> {
            let mut buf = std::mem::take(&mut self.buf);
            let res = match self.sock.recv_from(&mut buf) {
                Ok((n, from)) => {
                    let now = Instant::now();
                    let mut got = None;
                    for (ty, p) in from_kernel(&buf[..n], from) {
                        if ty == nl::NLMSG_ERROR {
                            if let Some((err, seq)) = parse_ack(p)
                                && want != 0
                                && seq == want
                            {
                                got = Some(err);
                            }
                        } else {
                            self.handle(ty, p, now);
                        }
                    }
                    Ok(got)
                }
                // kauditd waits for room before unicasting a record, so this
                // is a dropped ack or reply, not lost records (those show in
                // the `lost` counter): a pending request just times out.
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => Ok(None),
                Err(e) if transient(&e) => Ok(None),
                Err(e) => Err(e),
            };
            self.buf = buf;
            res
        }

        /// Sends a request and waits for its ack, handling whatever else
        /// arrives meanwhile.
        fn request(&mut self, ty: u16, payload: &[u8]) -> io::Result<()> {
            let seq = self.send(ty, nl::NLM_F_REQUEST | nl::NLM_F_ACK, payload)?;
            let deadline = Instant::now() + REQUEST_TIMEOUT;
            while Instant::now() < deadline {
                match self.pump(seq)? {
                    Some(0) => return Ok(()),
                    Some(err) => return Err(io::Error::from_raw_os_error(-err)),
                    None => {}
                }
            }
            Err(io::ErrorKind::TimedOut.into())
        }

        fn handle(&mut self, ty: u16, p: &[u8], now: Instant) {
            match ty {
                AUDIT_GET => self.on_status(p),
                AUDIT_SYSCALL | AUDIT_PATH | AUDIT_SOCKADDR | AUDIT_CWD | AUDIT_EXECVE
                | AUDIT_EOE => {
                    let rec = parse_payload(ty, &String::from_utf8_lossy(p));
                    if let Some(recs) = self.asm.push(rec, now)
                        && let Some(line) = Event::assemble(&recs)
                        && wanted(&line)
                    {
                        self.filter.push(line, now);
                    }
                }
                AUDIT_CONFIG_CHANGE
                    if rule_removed(&parse_payload(ty, &String::from_utf8_lossy(p))) =>
                {
                    self.rules_removed += 1;
                }
                _ => {}
            }
        }

        fn on_status(&mut self, p: &[u8]) {
            let Some(h) = Health::parse(p) else {
                return;
            };
            if let Some(lost) = u32_at(p, 24) {
                if let Some(prev) = self.last_lost
                    && lost > prev
                {
                    self.notice(ctl("overflow", Some(u64::from(lost - prev))));
                }
                self.last_lost = Some(lost);
            }
            for c in self.guard.observe(h) {
                self.notice(ctl(&c.event(), None));
                self.restore.push(c);
            }
        }

        /// Expires held records and sends the lines now decided.
        fn flush(&mut self, now: Instant) {
            self.asm.expire(now);
            if self.filter.is_empty() {
                return;
            }
            let lines = {
                let p = self.pids.lock().unwrap_or_else(|e| e.into_inner());
                self.filter.drain(&p, now)
            };
            for l in lines {
                self.outbox.send(Stream::Sys, body(l));
            }
        }

        /// Turns audit off (best effort) before the socket goes away, so the
        /// kernel does not fall back to logging records to the console.
        fn disable(&mut self) {
            let _ = self.request(
                AUDIT_SET,
                &Status {
                    mask: AUDIT_STATUS_ENABLED,
                    enabled: 0,
                    ..Status::default()
                }
                .bytes(),
            );
        }

        fn start(outbox: &Arc<Outbox>, pids: &Arc<Mutex<Pids>>, self_pid: u32) -> io::Result<Loop> {
            let sock = nl::Socket::open(NETLINK_AUDIT)?;
            sock.bind(0)?;
            // Best effort: a smaller buffer only makes overflow likelier.
            let _ = sock.set_recv_buffer(RCVBUF_BYTES);
            sock.set_recv_timeout(RECV_TIMEOUT)?;
            let mut lp = Loop {
                sock,
                outbox: Arc::clone(outbox),
                pids: Arc::clone(pids),
                seq: 0,
                buf: vec![0u8; 64 * 1024],
                asm: Assembler::new(),
                filter: Filter::new(self_pid),
                guard: Guard::new(self_pid),
                last_lost: None,
                restore: Vec::new(),
                rules_removed: 0,
                compat_refused: false,
                notices: Vec::new(),
            };
            lp.request(
                AUDIT_SET,
                &Status {
                    mask: AUDIT_STATUS_ENABLED
                        | AUDIT_STATUS_FAILURE
                        | AUDIT_STATUS_PID
                        | AUDIT_STATUS_BACKLOG_LIMIT,
                    enabled: 1,
                    failure: AUDIT_FAIL_SILENT,
                    pid: self_pid,
                    backlog_limit: BACKLOG_LIMIT,
                    ..Status::default()
                }
                .bytes(),
            )?;
            // Best effort: with no wait, a full backlog drops records (they
            // are counted as lost) instead of stalling the audited task for
            // up to the default 60 s per record.
            let _ = lp.request(
                AUDIT_SET,
                &Status {
                    mask: AUDIT_STATUS_BACKLOG_WAIT_TIME,
                    backlog_wait_time: 0,
                    ..Status::default()
                }
                .bytes(),
            );
            if let Err(e) = lp.add_rules() {
                lp.disable();
                return Err(e);
            }
            Ok(lp)
        }

        /// Installs the rules; one already there (EEXIST) counts as added.
        /// Returns how many were newly installed (not already there). The
        /// native pair must load. On x86_64 the 32-bit compat pair is
        /// loaded after it. A kernel that refuses that pair is reported
        /// once (`ctl{event:"compat_unavailable"}`) and the native trace
        /// goes on without it.
        fn add_rules(&mut self) -> io::Result<u64> {
            let mut added = self.add_pair(&main_rule(), mprotect_rule)?;
            if cfg!(target_arch = "x86_64") && !self.compat_refused {
                match self.add_pair(&main_rule_i386(), mprotect_rule_i386) {
                    Ok(n) => added += n,
                    Err(_) => {
                        self.compat_refused = true;
                        self.notice(ctl("compat_unavailable", None));
                    }
                }
            }
            Ok(added)
        }

        /// One ABI's pair: `main`, then `mprotect` with the argument filter
        /// when the kernel takes it. Otherwise all mprotects of that ABI are
        /// audited and `wanted` filters them.
        fn add_pair(&mut self, main: &[u8], mprotect: fn(bool) -> Vec<u8>) -> io::Result<u64> {
            let exists = |e: &io::Error| e.raw_os_error() == Some(libc::EEXIST);
            let mut added = 0;
            match self.request(AUDIT_ADD_RULE, main) {
                Ok(()) => added += 1,
                Err(e) if !exists(&e) => return Err(e),
                Err(_) => {}
            }
            match self.request(AUDIT_ADD_RULE, &mprotect(true)) {
                Ok(()) => added += 1,
                Err(e) if exists(&e) => {}
                Err(_) => {
                    if self.request(AUDIT_ADD_RULE, &mprotect(false)).is_ok() {
                        added += 1;
                    }
                }
            }
            Ok(added)
        }

        /// One attempt to undo a change; the kernel refuses while another
        /// holder's socket is alive, or when audit is locked.
        fn restore(&mut self, c: &Change, self_pid: u32) {
            let st = match c {
                Change::Taken | Change::Reset => Status {
                    mask: AUDIT_STATUS_PID,
                    pid: self_pid,
                    ..Status::default()
                },
                Change::Enabled(_) => Status {
                    mask: AUDIT_STATUS_ENABLED,
                    enabled: 1,
                    ..Status::default()
                },
                Change::Failure(_) => Status {
                    mask: AUDIT_STATUS_FAILURE,
                    failure: AUDIT_FAIL_SILENT,
                    ..Status::default()
                },
            };
            let _ = self.request(AUDIT_SET, &st.bytes());
        }
    }

    /// The syscall thread. If the audit socket cannot be opened or taken, or
    /// the rules refused, it reports `ctl{event:"unavailable",stream:"sys"}`
    /// and returns. Also returns once `stop` is set (only tests set it; at
    /// guest shutdown the thread runs until poweroff).
    pub fn run(
        outbox: Arc<Outbox>,
        pids: Arc<Mutex<Pids>>,
        self_pid: u32,
        stop: Arc<AtomicBool>,
        mut ready: crate::ready::Ready,
    ) {
        let started = Loop::start(&outbox, &pids, self_pid);
        // The rules are in (or refused): syscalls from here on are seen.
        ready.done();
        let Ok(mut lp) = started else {
            report_unavailable(&outbox, &stop, UNAVAILABLE_REPORT_WINDOW, Stream::Sys);
            return;
        };
        let mut next_check = Instant::now();
        while !stop.load(Ordering::SeqCst) {
            if lp.pump(0).is_err() {
                std::thread::sleep(Duration::from_millis(50));
            }
            let now = Instant::now();
            lp.flush(now);
            for c in std::mem::take(&mut lp.restore) {
                lp.restore(&c, self_pid);
            }
            if now >= next_check {
                next_check = now + CHECK_EVERY;
                // The rules are re-installed on every check: a deletion made
                // while audit was off is never logged, so a rule found
                // missing is reported even without a `remove_rule` record.
                let logged = std::mem::take(&mut lp.rules_removed);
                let reinstalled = lp.add_rules().unwrap_or(0);
                if let Some(n) = removal_report(logged, reinstalled) {
                    lp.notice(ctl("audit_tampered:remove_rule", Some(n)));
                }
                let _ = lp.send(AUDIT_GET, nl::NLM_F_REQUEST, &[]);
                let n = lp.asm.take_incomplete();
                if n > 0 {
                    lp.notice(ctl("incomplete", Some(n)));
                }
            }
            lp.flush_notices();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// An `openat(O_WRONLY|O_CREAT|O_TRUNC)` of `/tmp/x` by the sample, as
    /// auditd logs it (aarch64, kernel 6.1).
    const OPENAT: &[&str] = &[
        "type=SYSCALL msg=audit(1795269731.120:2041): arch=c00000b7 syscall=56 success=yes exit=3 a0=ffffff9c a1=aaaae2f0 a2=241 a3=1b6 items=2 ppid=388 pid=412 auid=4294967295 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=ttyS0 ses=4294967295 comm=\"hello-elf\" exe=\"/sample/hello-elf\" key=(null)",
        "type=CWD msg=audit(1795269731.120:2041): cwd=\"/home/alice\"",
        "type=PATH msg=audit(1795269731.120:2041): item=0 name=\"/tmp/\" inode=2 dev=00:1a mode=041777 ouid=0 ogid=0 rdev=00:00 nametype=PARENT cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0",
        "type=PATH msg=audit(1795269731.120:2041): item=1 name=\"/tmp/x\" inode=14 dev=00:1a mode=0100644 ouid=1000 ogid=1000 rdev=00:00 nametype=CREATE cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0",
        "type=PROCTITLE msg=audit(1795269731.120:2041): proctitle=2F73616D706C652F68656C6C6F2D656C66",
        "type=EOE msg=audit(1795269731.120:2041): ",
    ];

    /// A refused `connect` to 93.184.216.34:443.
    const CONNECT: &[&str] = &[
        "type=SYSCALL msg=audit(1795269731.480:2050): arch=c00000b7 syscall=203 success=no exit=-111 a0=3 a1=aaaae300 a2=10 a3=0 items=0 ppid=388 pid=412 auid=4294967295 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=ttyS0 ses=4294967295 comm=\"hello-elf\" exe=\"/sample/hello-elf\" key=(null)",
        "type=SOCKADDR msg=audit(1795269731.480:2050): saddr=020001BB5DB8D8220000000000000000",
        "type=PROCTITLE msg=audit(1795269731.480:2050): proctitle=2F73616D706C652F68656C6C6F2D656C66",
        "type=EOE msg=audit(1795269731.480:2050): ",
    ];

    /// `sh -c 'echo hi'` exec'd by the sample; the third argument has a
    /// space, so the kernel hex-encodes it.
    const EXECVE: &[&str] = &[
        "type=SYSCALL msg=audit(1795269732.001:2060): arch=c00000b7 syscall=221 success=yes exit=0 a0=aaaaf1c0 a1=aaaaf1e0 a2=ffffd2a8 a3=0 items=2 ppid=412 pid=413 auid=4294967295 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=ttyS0 ses=4294967295 comm=\"sh\" exe=\"/bin/busybox\" key=(null)",
        "type=EXECVE msg=audit(1795269732.001:2060): argc=3 a0=\"/bin/sh\" a1=\"-c\" a2=6563686F206869",
        "type=CWD msg=audit(1795269732.001:2060): cwd=\"/home/alice\"",
        "type=PATH msg=audit(1795269732.001:2060): item=0 name=\"/bin/sh\" inode=301 dev=fe:00 mode=0120777 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0",
        "type=PATH msg=audit(1795269732.001:2060): item=1 name=\"/lib/ld-musl-aarch64.so.1\" inode=120 dev=fe:00 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0",
        "type=EOE msg=audit(1795269732.001:2060): ",
    ];

    /// The host's audit arch value as the kernel prints it.
    fn native_arch() -> String {
        format!("{AUDIT_ARCH_NATIVE:x}")
    }

    /// A fixture written with aarch64 numbers (`arch=c00000b7 syscall=56`)
    /// rewritten with this host's: the tests then pass on either
    /// architecture, each against its own table.
    fn native(text: &str) -> String {
        let mut out = text.replace("arch=c00000b7", &format!("arch={}", native_arch()));
        let host = |name: &str| SYSCALLS.iter().find(|(s, _)| *s == name).map(|&(_, n)| n);
        for &(name, a64) in SYSCALLS_AARCH64 {
            let from = format!("syscall={a64} ");
            if out.contains(&from) {
                let to = format!("syscall={} ", host(name).expect(name));
                out = out.replace(&from, &to);
            }
        }
        out
    }

    /// The host's number of a traced syscall name.
    fn nr_of(name: &str) -> u32 {
        SYSCALLS
            .iter()
            .find(|(s, _)| *s == name)
            .map(|&(_, n)| n)
            .expect(name)
    }

    fn records(lines: &[&str]) -> Vec<Record> {
        lines.iter().map(|l| parse_record(&native(l))).collect()
    }

    fn line_of(lines: &[&str]) -> SysLine {
        line(lines)
    }

    fn line(lines: &[&str]) -> SysLine {
        Event::assemble(&records(lines)).expect("a SYSCALL record")
    }

    #[test]
    fn parses_syscall_and_path_records() {
        let r = parse_record(OPENAT[0]);
        assert_eq!(r.ty, AUDIT_SYSCALL);
        assert_eq!(r.serial, 2041);
        assert_eq!(r.get("arch"), Some("c00000b7"));
        assert_eq!(
            parse_record(&native(OPENAT[0])).get("arch").unwrap(),
            native_arch()
        );
        assert_eq!(parse_record(OPENAT[5]).ty, AUDIT_EOE);
        // The netlink form: the type is the nlmsg_type, the text has no prefix.
        let raw = OPENAT[1].split_once("msg=").unwrap().1;
        let r = parse_payload(AUDIT_CWD, &format!("{raw}\0"));
        assert_eq!((r.ty, r.serial), (AUDIT_CWD, 2041));
        assert_eq!(r.get("cwd"), Some("\"/home/alice\""));

        let l = line(OPENAT);
        assert_eq!(l.syscall, "openat");
        assert_eq!(l.nr, nr_of("openat"));
        assert_eq!(l.abi, ARCH, "the native ABI, from the record's arch");
        assert_eq!(l.args, ["0xffffff9c", "0xaaaae2f0", "0x241", "0x1b6"]);
        assert_eq!(l.ret, 3);
        assert!(l.success);
        assert_eq!((l.pid, l.ppid, l.uid), (412, 388, 1000));
        assert_eq!(l.comm, "hello-elf");
        assert_eq!(l.exe, "/sample/hello-elf");
        assert_eq!(l.cwd, "/home/alice");
        assert_eq!(l.paths, ["/tmp/x"], "the PARENT item is left out");
        assert!(l.sockaddr.is_none());
        assert!(l.argv.is_none());
        // No SYSCALL record: nothing to say.
        assert!(Event::assemble(&records(&OPENAT[1..])).is_none());
    }

    #[test]
    fn execve_fills_argv() {
        let l = line(EXECVE);
        assert_eq!(l.syscall, "execve");
        assert_eq!(l.nr, nr_of("execve"));
        assert_eq!(
            l.argv.as_deref(),
            Some(&["/bin/sh".to_string(), "-c".into(), "echo hi".into()][..])
        );
        assert_eq!(l.paths, ["/bin/sh", "/lib/ld-musl-aarch64.so.1"]);
        // A long argument arrives in chunks (`aN_len`, `aN[k]`), possibly
        // over several EXECVE records.
        let mut chunked = EXECVE.to_vec();
        chunked[1] = "type=EXECVE msg=audit(1795269732.001:2060): argc=2 a0=\"/bin/echo\" a1_len=10 a1[0]=\"abcde\"";
        chunked.insert(
            2,
            "type=EXECVE msg=audit(1795269732.001:2060): a1[1]=6667206869",
        );
        let l = line(&chunked);
        assert_eq!(
            l.argv.as_deref(),
            Some(&["/bin/echo".to_string(), "abcdefg hi".into()][..])
        );
        // A failed execve has no EXECVE record: argv stays null.
        let failed = [EXECVE[0].replace("success=yes exit=0", "success=no exit=-2")];
        let l = line(&[failed[0].as_str()]);
        assert!(!l.success);
        assert_eq!(l.ret, -2);
        assert!(l.argv.is_none());
    }

    #[test]
    fn path_names_are_unhexed() {
        let mut ev = OPENAT.to_vec();
        ev[3] = "type=PATH msg=audit(1795269731.120:2041): item=1 name=2F746D702F6D792066696C65 inode=14 dev=00:1a mode=0100644 ouid=1000 ogid=1000 rdev=00:00 nametype=CREATE cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0";
        assert_eq!(line(&ev).paths, ["/tmp/my file"]);
        assert_eq!(unhex("\"/etc/passwd\""), "/etc/passwd");
        assert_eq!(unhex("2F746D702F6D792066696C65"), "/tmp/my file");
        assert_eq!(unhex("(null)"), "(null)");
        // A comm with a space is hex too.
        let mut ev = OPENAT.to_vec();
        let sys = OPENAT[0].replace("comm=\"hello-elf\"", "comm=6120622063");
        ev[0] = &sys;
        assert_eq!(line(&ev).comm, "a b c");
        // An unnamed PATH (`name=(null)`) is skipped.
        let mut ev = OPENAT.to_vec();
        ev[3] = "type=PATH msg=audit(1795269731.120:2041): item=1 name=(null) inode=14 dev=00:1a mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL";
        assert_eq!(line(&ev).paths, ["/tmp/"], "only the parent is left");
    }

    #[test]
    fn connect_decodes_sockaddr() {
        let l = line(CONNECT);
        assert_eq!(l.syscall, "connect");
        assert_eq!(l.nr, nr_of("connect"));
        assert_eq!(l.ret, -111);
        assert!(!l.success);
        let sa = l.sockaddr.expect("sockaddr");
        assert_eq!(sa.family, "inet");
        assert_eq!(sa.addr.as_deref(), Some("93.184.216.34"));
        assert_eq!(sa.port, Some(443));
        assert!(sa.path.is_none());

        // AF_INET6 [2001:db8::1]:8080.
        let sa = decode_sockaddr("0A001F900000000020010DB8000000000000000000000001");
        assert_eq!(sa.family, "inet6");
        assert_eq!(sa.addr.as_deref(), Some("2001:db8::1"));
        assert_eq!(sa.port, Some(8080));
        // AF_UNIX /run/x.sock, NUL-terminated; and an abstract one.
        let sa = decode_sockaddr("01002F72756E2F782E736F636B00");
        assert_eq!(sa.family, "unix");
        assert_eq!(sa.path.as_deref(), Some("/run/x.sock"));
        assert!(sa.addr.is_none() && sa.port.is_none());
        let sa = decode_sockaddr("0100006162");
        assert_eq!(sa.path.as_deref(), Some("@ab"));
        // AF_NETLINK (16): the numeric family.
        assert_eq!(decode_sockaddr("1000000000000000").family, "16");
        // Truncated or junk input never panics.
        assert_eq!(decode_sockaddr("02").family, "0");
        assert_eq!(decode_sockaddr("0200").family, "inet");
        assert!(decode_sockaddr("0200").addr.is_none());
        let _ = decode_sockaddr("zz");
    }

    #[test]
    fn only_sample_tree_events_are_kept() {
        const SELF: u32 = 50;
        let mut pids = Pids::new();
        pids.insert(SELF, 1, "/usr/sbin/sysmond".into(), false);
        pids.insert(388, 1, "/bin/busybox".into(), false);
        pids.insert(412, 388, "/sample/hello-elf".into(), true);
        pids.insert(300, 1, "/bin/busybox".into(), false);
        pids.insert(60, SELF, "/bin/sync".into(), false);

        let t0 = Instant::now();
        let mut f = Filter::new(SELF);
        let ev = |pid: u32, ppid: u32| {
            let s = OPENAT[0].replace("ppid=388 pid=412", &format!("ppid={ppid} pid={pid}"));
            line(&[s.as_str()])
        };
        f.push(ev(412, 388), t0); // sample: kept
        f.push(ev(300, 1), t0); // known, not sample: dropped
        f.push(ev(SELF, 1), t0); // the helper itself: dropped
        f.push(ev(60, SELF), t0); // the helper's child: dropped
        let out = f.drain(&pids, t0);
        assert_eq!(out.iter().map(|l| l.pid).collect::<Vec<_>>(), [412]);
        assert_eq!(f.len(), 0);

        // An unknown pid whose parent is a sample is kept at once; one with
        // an unknown or non-sample parent waits for the process thread.
        f.push(ev(414, 412), t0);
        f.push(ev(415, 999), t0);
        f.push(ev(412, 388), t0);
        let out = f.drain(&pids, t0);
        assert_eq!(out.iter().map(|l| l.pid).collect::<Vec<_>>(), [414]);
        assert_eq!(f.len(), 2, "415 holds the queue, in order");
        // The process thread catches up: 415 is a sample child after all.
        pids.insert(415, 412, "/sample/hello-elf".into(), true);
        let out = f.drain(&pids, t0);
        assert_eq!(out.iter().map(|l| l.pid).collect::<Vec<_>>(), [415, 412]);

        // Never resolved: dropped once the hold is over.
        f.push(ev(416, 999), t0);
        assert!(f.drain(&pids, t0 + Duration::from_millis(500)).is_empty());
        assert_eq!(f.len(), 1);
        assert!(f.drain(&pids, t0 + HOLD).is_empty());
        assert_eq!(f.len(), 0);

        // An execve by a known non-sample waits until the process thread has
        // seen the exec (the tree's exe matches the record's), then decides.
        let exec = |exe: &str| {
            let s = EXECVE[0]
                .replace("ppid=412 pid=413", "ppid=1 pid=300")
                .replace("exe=\"/bin/busybox\"", &format!("exe=\"{exe}\""));
            line(&[s.as_str()])
        };
        f.push(exec("/bin/busybox"), t0);
        assert!(
            f.drain(&pids, t0).is_empty(),
            "tree already shows the new image"
        );
        assert_eq!(f.len(), 0);
        f.push(exec("/tmp/dropper"), t0);
        assert!(f.drain(&pids, t0).is_empty());
        assert_eq!(f.len(), 1, "held until the process thread sees the exec");
        pids.insert(300, 1, "/tmp/dropper".into(), true); // the exec made it a sample
        let out = f.drain(&pids, t0);
        assert_eq!(out.iter().map(|l| l.pid).collect::<Vec<_>>(), [300]);
    }

    #[test]
    fn exited_sample_events_are_still_kept() {
        const SELF: u32 = 50;
        let t0 = Instant::now();
        let mut pids = Pids::new();
        pids.insert(388, 1, "/bin/busybox".into(), false);
        // The shell's child, then its exec of the sample: the process thread
        // marks it, then it exits, all before the audit thread decides.
        pids.insert(413, 388, "/bin/busybox".into(), false);
        pids.insert(413, 388, "/sample/hello-elf".into(), true);
        pids.remove_at(413, t0);
        // Its child, also gone (re-parented to 1 in the record).
        pids.insert(414, 413, "/sample/hello-elf".into(), true);
        pids.remove_at(414, t0);
        assert!(!pids.is_sample(413), "the tree itself has forgotten");

        let exec = {
            let s = EXECVE[0].replace("exe=\"/bin/busybox\"", "exe=\"/sample/hello-elf\"");
            let s = s.replace("ppid=412 pid=413", "ppid=388 pid=413");
            line(&[s.as_str()])
        };
        let write = {
            let s = OPENAT[0].replace("ppid=388 pid=412", "ppid=1 pid=414");
            line(&[s.as_str()])
        };
        let mut f = Filter::new(SELF);
        f.push(exec.clone(), t0);
        f.push(write.clone(), t0);
        let later = t0 + Duration::from_millis(400);
        let out = f.drain(&pids, later);
        assert_eq!(out.iter().map(|l| l.pid).collect::<Vec<_>>(), [413, 414]);
        assert_eq!(out[0].syscall, "execve");

        // The exit record vouches whatever exe the record shows: a
        // self-deleted binary (" (deleted)"), and a sample whose exe the
        // process thread never read (empty).
        let deleted = line(&[OPENAT[0]
            .replace("ppid=388 pid=412", "ppid=1 pid=414")
            .replace(
                "exe=\"/sample/hello-elf\"",
                "exe=2F73616D706C652F68656C6C6F2D656C66202864656C6574656429",
            )
            .as_str()]);
        assert_eq!(deleted.exe, "/sample/hello-elf (deleted)");
        pids.insert(415, 388, String::new(), true);
        pids.remove_at(415, t0);
        let unread = line(&[OPENAT[0]
            .replace("ppid=388 pid=412", "ppid=388 pid=415")
            .as_str()]);
        f.push(deleted, t0);
        f.push(unread, t0);
        let out = f.drain(&pids, later);
        assert_eq!(out.iter().map(|l| l.pid).collect::<Vec<_>>(), [414, 415]);

        // An exited non-sample is dropped at once, not held.
        pids.insert(500, 388, "/bin/ls".into(), false);
        pids.remove_at(500, t0);
        let ls = line(&[OPENAT[0]
            .replace("ppid=388 pid=412", "ppid=388 pid=500")
            .as_str()]);
        f.push(ls, t0);
        assert!(f.drain(&pids, later).is_empty());
        assert_eq!(f.len(), 0);

        // After the exit record ages out the pid is unknown again: held,
        // then dropped.
        f.push(exec, t0);
        let late = t0 + crate::tree::EXITED_TTL;
        assert!(f.drain(&pids, late).is_empty());
        assert_eq!(f.len(), 0, "held past HOLD since t0, so dropped");
    }

    #[test]
    fn x86_64_table_has_the_legacy_calls() {
        let nr = |n: &str| {
            SYSCALLS_X86_64
                .iter()
                .find(|(s, _)| *s == n)
                .map(|&(_, nr)| nr)
        };
        // Spot checks against arch/x86/entry/syscalls/syscall_64.tbl (v6.1).
        assert_eq!(nr("open"), Some(2));
        assert_eq!(nr("unlink"), Some(87));
        assert_eq!(nr("fork"), Some(57));
        assert_eq!(nr("vfork"), Some(58));
        assert_eq!(nr("execve"), Some(59));
        assert_eq!(nr("execveat"), Some(322));
        assert_eq!(nr("mprotect"), Some(10));
        assert_eq!(nr("accept"), Some(43));
        assert_eq!(nr("openat"), Some(257));
        assert_eq!(nr("openat2"), Some(437));
        assert_eq!(nr("process_vm_writev"), Some(311));
        for legacy in [
            "open", "creat", "unlink", "rename", "link", "symlink", "chmod", "chown", "mkdir",
            "rmdir", "access", "readlink", "mknod", "fork", "vfork", "accept",
        ] {
            assert!(nr(legacy).is_some(), "{legacy} is traced on x86_64");
        }
        // Every aarch64 call is traced on x86_64 too.
        for &(name, _) in SYSCALLS_AARCH64 {
            assert!(nr(name).is_some(), "{name} is in the x86_64 table");
        }
        assert_eq!(SYSCALLS_X86_64.len(), 56, "40 shared, 15 legacy, accept");
        let mut seen = std::collections::HashSet::new();
        for &(name, n) in SYSCALLS_X86_64 {
            assert!(seen.insert(n), "duplicate number for {name}");
            assert!(n < 64 * 32, "{name} fits the rule bitmap");
        }
    }

    #[test]
    fn name_of_is_keyed_by_the_records_arch() {
        const X86_64: u32 = 0xC000_003E;
        const I386: u32 = 0x4000_0003;
        const AARCH64: u32 = 0xC000_00B7;
        // execve is 59, 11 and 221; each number names it under its own ABI
        // only (59 is oldolduname on i386 and pipe2 on aarch64, 11 is
        // munmap on x86_64, 221 is fadvise64 on i386 and x86_64).
        assert_eq!(name_of(X86_64, 59), Some("execve"));
        assert_eq!(name_of(I386, 11), Some("execve"));
        assert_eq!(name_of(AARCH64, 221), Some("execve"));
        assert_eq!(name_of(X86_64, 11), None);
        assert_eq!(name_of(X86_64, 221), None);
        assert_eq!(name_of(I386, 59), None);
        assert_eq!(name_of(I386, 221), None);
        assert_eq!(name_of(AARCH64, 59), None);
        assert_eq!(name_of(AARCH64, 11), None);
        // mprotect: 10, 125, 226.
        assert_eq!(name_of(X86_64, 10), Some("mprotect"));
        assert_eq!(name_of(I386, 125), Some("mprotect"));
        assert_eq!(name_of(AARCH64, 226), Some("mprotect"));
        assert_eq!(name_of(I386, 10), Some("unlink"), "10 is unlink there");
        assert_eq!(name_of(AARCH64, 10), None);
        // open exists on x86_64 (2) and i386 (5), never on aarch64.
        assert_eq!(name_of(X86_64, 2), Some("open"));
        assert_eq!(name_of(I386, 5), Some("open"));
        assert_eq!(name_of(AARCH64, 2), None, "no io_setup in the table");
        assert_eq!(name_of(I386, 102), Some("socketcall"));
        // An ABI this helper does not trace (here arm, EM_ARM 40) names
        // nothing, whatever the number.
        assert_eq!(name_of(0x4000_0028, 11), None);
        assert_eq!(name_of(0, 11), None);
        assert_eq!(name_of(X86_64, u32::MAX), None);
        assert_eq!(abi_of(X86_64).map(|a| a.0), Some("x86_64"));
        assert_eq!(abi_of(I386).map(|a| a.0), Some("i386"));
        assert_eq!(abi_of(AARCH64).map(|a| a.0), Some("aarch64"));
        assert_eq!(abi_of(0x4000_0028), None);
        // The native values follow the build.
        assert_eq!(ARCH, std::env::consts::ARCH);
        assert_eq!(abi_of(AUDIT_ARCH_NATIVE).map(|a| a.0), Some(ARCH));
        assert_eq!(name_of(AUDIT_ARCH_NATIVE, NR_MPROTECT), Some("mprotect"));
        if cfg!(target_arch = "x86_64") {
            assert_eq!(SYSCALLS.len(), SYSCALLS_X86_64.len());
            assert_eq!((AUDIT_ARCH_NATIVE, NR_MPROTECT), (X86_64, 10));
        } else {
            assert_eq!(SYSCALLS.len(), SYSCALLS_AARCH64.len());
            assert_eq!((AUDIT_ARCH_NATIVE, NR_MPROTECT), (AARCH64, 226));
        }
        assert_eq!((AUDIT_ARCH_I386, NR_MPROTECT_I386), (I386, 125));
    }

    #[test]
    fn i386_table_follows_syscall_32_tbl() {
        let nr = |n: &str| {
            SYSCALLS_I386
                .iter()
                .find(|(s, _)| *s == n)
                .map(|&(_, nr)| nr)
        };
        // Spot checks against arch/x86/entry/syscalls/syscall_32.tbl (v6.1).
        assert_eq!(nr("execve"), Some(11));
        assert_eq!(nr("open"), Some(5));
        assert_eq!(nr("openat"), Some(295));
        assert_eq!(nr("unlink"), Some(10));
        assert_eq!(nr("fork"), Some(2));
        assert_eq!(nr("mprotect"), Some(125));
        assert_eq!(nr("socketcall"), Some(102));
        assert_eq!(nr("connect"), Some(362));
        assert_eq!(nr("execveat"), Some(358));
        assert_eq!(nr("openat2"), Some(437));
        // Both uid forms, and the 64-bit length forms.
        assert_eq!((nr("setuid"), nr("setuid32")), (Some(23), Some(213)));
        assert_eq!((nr("setgid"), nr("setgid32")), (Some(46), Some(214)));
        assert_eq!((nr("setresuid"), nr("setresuid32")), (Some(164), Some(208)));
        assert_eq!((nr("setresgid"), nr("setresgid32")), (Some(170), Some(210)));
        assert_eq!((nr("chown"), nr("chown32")), (Some(182), Some(212)));
        assert_eq!((nr("lchown"), nr("lchown32")), (Some(16), Some(198)));
        assert_eq!((nr("truncate"), nr("truncate64")), (Some(92), Some(193)));
        assert_eq!((nr("ftruncate"), nr("ftruncate64")), (Some(93), Some(194)));
        // i386 has no accept; every other x86_64 name is there.
        assert_eq!(nr("accept"), None);
        for &(name, _) in SYSCALLS_X86_64 {
            assert!(
                name == "accept" || nr(name).is_some(),
                "{name} is traced on i386"
            );
        }
        let extra: Vec<&str> = SYSCALLS_I386
            .iter()
            .map(|&(s, _)| s)
            .filter(|s| !SYSCALLS_X86_64.iter().any(|(x, _)| x == s))
            .collect();
        assert_eq!(
            extra,
            [
                "setuid32",
                "setgid32",
                "setresuid32",
                "setresgid32",
                "chown32",
                "lchown",
                "lchown32",
                "truncate64",
                "ftruncate64",
                "socketcall",
            ]
        );
        assert_eq!(SYSCALLS_I386.len(), SYSCALLS_X86_64.len() - 1 + 10);
        assert_eq!(SYSCALLS_I386.len(), 65);
        let mut seen = std::collections::HashSet::new();
        for &(name, n) in SYSCALLS_I386 {
            assert!(seen.insert(n), "duplicate number for {name}");
            assert!(n < 64 * 32, "{name} fits the rule bitmap");
        }
    }

    /// `execve("/bin/sh")` made through `int 0x80` on the x86_64 guest: the
    /// kernel reports it with the compat arch and the i386 number.
    const COMPAT_EXECVE: &[&str] = &[
        "type=SYSCALL msg=audit(1795269733.010:2070): arch=40000003 syscall=11 success=yes exit=0 a0=80490a0 a1=80490b0 a2=0 a3=0 items=2 ppid=412 pid=414 auid=4294967295 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=ttyS0 ses=4294967295 comm=\"sh\" exe=\"/bin/busybox\" key=(null)",
        "type=EXECVE msg=audit(1795269733.010:2070): argc=1 a0=\"/bin/sh\"",
        "type=CWD msg=audit(1795269733.010:2070): cwd=\"/home/alice\"",
        "type=PATH msg=audit(1795269733.010:2070): item=0 name=\"/bin/sh\" inode=301 dev=fe:00 mode=0120777 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0",
        "type=PATH msg=audit(1795269733.010:2070): item=1 name=\"/lib/ld-musl-x86_64.so.1\" inode=120 dev=fe:00 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0",
        "type=EOE msg=audit(1795269733.010:2070): ",
    ];

    #[test]
    fn a_compat_record_is_named_from_the_i386_table() {
        // Parsed as written: no rewrite to the native ABI.
        let recs: Vec<Record> = COMPAT_EXECVE.iter().map(|l| parse_record(l)).collect();
        let l = Event::assemble(&recs).unwrap();
        assert_eq!(l.abi, "i386");
        assert_eq!((l.syscall.as_str(), l.nr), ("execve", 11));
        assert_eq!(l.argv.as_deref(), Some(&["/bin/sh".to_string()][..]));
        assert_eq!(l.paths, ["/bin/sh", "/lib/ld-musl-x86_64.so.1"]);
        assert!(!wanted(&SysLine {
            syscall: "mprotect".into(),
            nr: 125,
            abi: "i386".into(),
            args: ["0x8048000", "0x1000", "0x3", "0x0"]
                .map(String::from)
                .to_vec(),
            ..l.clone()
        }));
        let encoded = proto::encode(&Out::Sys(l));
        assert!(encoded.contains("\"syscall\":\"execve\",\"nr\":11,\"abi\":\"i386\",\"args\""));
        // The same number under the native ABI is not execve (munmap on
        // x86_64, nothing traced on aarch64), so it is left as a number.
        let native = COMPAT_EXECVE[0].replace("arch=40000003", &format!("arch={}", native_arch()));
        let mut recs = recs;
        recs[0] = parse_record(&native);
        let l = Event::assemble(&recs).unwrap();
        assert_eq!((l.syscall.as_str(), l.nr, l.abi.as_str()), ("11", 11, ARCH));
        assert_eq!(l.argv, None, "not an execve, so no argv");
        // An ABI this helper does not trace (arm): number and raw arch kept.
        let other = COMPAT_EXECVE[0].replace("arch=40000003", "arch=40000028");
        recs[0] = parse_record(&other);
        let l = Event::assemble(&recs).unwrap();
        assert_eq!((l.syscall.as_str(), l.abi.as_str()), ("11", "40000028"));
    }

    #[test]
    fn aarch64_has_no_open_only_openat() {
        let nr = |n: &str| {
            SYSCALLS_AARCH64
                .iter()
                .find(|(s, _)| *s == n)
                .map(|&(_, nr)| nr)
        };
        assert_eq!(nr("openat"), Some(56));
        assert_eq!(nr("openat2"), Some(437));
        for gone in ["open", "unlink", "rename", "chmod", "fork", "creat"] {
            assert_eq!(nr(gone), None, "{gone}");
        }
        // Spot checks against asm-generic/unistd.h (arm64 unistd_64.h).
        assert_eq!(nr("execve"), Some(221));
        assert_eq!(nr("connect"), Some(203));
        assert_eq!(nr("mprotect"), Some(226));
        assert_eq!(nr("renameat"), Some(38));
        assert_eq!(SYSCALLS_AARCH64.len(), 40, "the spec's set");
        let mut seen = std::collections::HashSet::new();
        for &(name, n) in SYSCALLS_AARCH64 {
            assert!(seen.insert(n), "duplicate number for {name}");
            assert!(n < 64 * 32, "{name} fits the rule bitmap");
        }
    }

    #[test]
    fn assembler_groups_by_serial_and_drops_incomplete() {
        let t0 = Instant::now();
        let mut a = Assembler::new();
        // Two events interleaved; each comes out on its own EOE.
        let (open, conn) = (records(OPENAT), records(CONNECT));
        assert!(a.push(open[0].clone(), t0).is_none());
        assert!(a.push(conn[0].clone(), t0).is_none());
        for r in &conn[1..3] {
            assert!(a.push(r.clone(), t0).is_none());
        }
        let got = a.push(conn[3].clone(), t0).expect("connect done");
        assert_eq!(got.len(), 2, "SYSCALL and SOCKADDR; PROCTITLE is not kept");
        assert_eq!(Event::assemble(&got).unwrap().syscall, "connect");
        for r in &open[1..5] {
            assert!(a.push(r.clone(), t0).is_none());
        }
        let got = a.push(open[5].clone(), t0).expect("openat done");
        assert_eq!(Event::assemble(&got).unwrap().paths, ["/tmp/x"]);
        // An EOE for nothing open, junk and an unrelated type: nothing.
        assert!(a.push(open[5].clone(), t0).is_none());
        assert!(a.push(parse_record("garbage"), t0).is_none());
        assert!(
            a.push(parse_payload(1305, "audit(1.0:9): op=set"), t0)
                .is_none()
        );
        // A SYSCALL whose EOE never comes is dropped after HOLD and counted;
        // records without a SYSCALL go uncounted.
        a.push(open[0].clone(), t0);
        a.push(conn[1].clone(), t0);
        a.expire(t0 + Duration::from_millis(900));
        assert_eq!(a.take_incomplete(), 0);
        a.expire(t0 + HOLD);
        assert_eq!(a.take_incomplete(), 1);
        assert_eq!(a.take_incomplete(), 0);
        assert!(a.push(open[5].clone(), t0 + HOLD).is_none(), "already gone");
    }

    #[test]
    fn only_kernel_datagrams_are_read() {
        // An ack, then a record (a record runs to the end of the datagram).
        let mut buf = crate::nl::message(crate::nl::NLMSG_ERROR, 0, 0, &[0u8; 20]);
        buf.extend(crate::nl::message(AUDIT_EOE, 0, 0, b"audit(1.0:5): "));
        assert_eq!(from_kernel(&buf, 0).len(), 2, "port 0 is the kernel");
        // Another process's port (a forged record or ack), or an address
        // that was not netlink at all: nothing is read.
        assert!(from_kernel(&buf, 4242).is_empty());
        assert!(from_kernel(&buf, u32::MAX).is_empty());
    }

    #[test]
    fn a_stale_exit_record_does_not_drop_a_sample_child() {
        const SELF: u32 = 50;
        let t0 = Instant::now();
        let mut pids = Pids::new();
        pids.insert(388, 1, "/bin/busybox".into(), false);
        pids.insert(412, 388, "/sample/hello-elf".into(), true);
        // An earlier, non-sample process with pid 600 (the shell's child).
        pids.insert(600, 388, "/bin/ls".into(), false);
        pids.remove_at(600, t0);
        // Pid 600 is reused by the sample's child before its fork is seen.
        let ev = |pid: u32, ppid: u32| {
            let s = OPENAT[0].replace("ppid=388 pid=412", &format!("ppid={ppid} pid={pid}"));
            line(&[s.as_str()])
        };
        assert_eq!(verdict(&pids, &ev(600, 412), SELF, t0), Verdict::Keep);
        // The same record still drops the process it belongs to.
        assert_eq!(verdict(&pids, &ev(600, 388), SELF, t0), Verdict::Drop);
        // A different parent that is not a sample: the record is ignored and
        // the event waits for the process thread instead of being dropped.
        assert_eq!(verdict(&pids, &ev(600, 999), SELF, t0), Verdict::Wait);
        // A parent that exited as a sample counts as a sample parent too.
        pids.insert(413, 412, "/sample/hello-elf".into(), true);
        pids.remove_at(413, t0);
        pids.insert(601, 413, "/bin/busybox".into(), false);
        assert_eq!(verdict(&pids, &ev(601, 413), SELF, t0), Verdict::Keep);
        // The helper's own children stay dropped.
        assert_eq!(verdict(&pids, &ev(602, SELF), SELF, t0), Verdict::Drop);
        // An exited sample's record does not vouch for a reused pid under
        // another, non-sample parent: it waits instead of being kept.
        pids.insert(700, 412, "/sample/hello-elf".into(), true);
        pids.remove_at(700, t0);
        assert_eq!(verdict(&pids, &ev(700, 388), SELF, t0), Verdict::Wait);
        // Same parent, or re-parented to init after its parent died: kept.
        assert_eq!(verdict(&pids, &ev(700, 412), SELF, t0), Verdict::Keep);
        assert_eq!(verdict(&pids, &ev(700, 1), SELF, t0), Verdict::Keep);
    }

    #[test]
    fn a_huge_argv_never_pushes_out_the_other_records() {
        let t0 = Instant::now();
        let mut a = Assembler::new();
        let rec = |ty: u16, body: &str| parse_payload(ty, &format!("audit(1.0:77): {body}"));
        a.push(rec(AUDIT_SYSCALL, &native("arch=c00000b7 syscall=221 success=yes exit=0 a0=1 a1=2 a2=3 a3=0 items=1 ppid=388 pid=412 uid=1000 comm=\"x\" exe=\"/sample/x\"")), t0);
        // 300 records of 1 KiB arguments: well past the record and byte caps.
        let arg = "a".repeat(1000);
        a.push(rec(AUDIT_EXECVE, &format!("argc=300 a0=\"{arg}\"")), t0);
        for i in 1..300 {
            a.push(rec(AUDIT_EXECVE, &format!("a{i}=\"{arg}\"")), t0);
        }
        a.push(rec(AUDIT_CWD, "cwd=\"/home/alice\""), t0);
        a.push(
            rec(AUDIT_PATH, "item=0 name=\"/sample/x\" nametype=NORMAL"),
            t0,
        );
        a.push(
            rec(AUDIT_SOCKADDR, "saddr=020001BB5DB8D8220000000000000000"),
            t0,
        );
        // A second CWD is not the kernel's: ignored.
        a.push(rec(AUDIT_CWD, "cwd=\"/elsewhere\""), t0);
        let done = a.push(rec(AUDIT_EOE, ""), t0).expect("EOE closed it");
        let execve = done.iter().filter(|r| r.ty == AUDIT_EXECVE).count();
        assert!(execve < 300 && execve > 0, "{execve} EXECVE records kept");
        let l = Event::assemble(&done).unwrap();
        assert_eq!(l.cwd, "/home/alice");
        assert_eq!(l.paths, ["/sample/x"]);
        assert_eq!(l.sockaddr.as_ref().map(|s| s.port), Some(Some(443)));
        assert!(l.truncated);
        let argv = l.argv.as_ref().unwrap();
        assert!(!argv.is_empty() && argv.len() < 300);
        let json = proto::encode(&Out::Sys(l.clone()));
        assert!(json.len() < 48 * 1024, "the line fits the host's 64 KiB");
        assert!(json.contains("\"truncated\":true"));
    }

    #[test]
    fn the_largest_event_still_fits_the_host_line() {
        // Every string the kernel can send, as long as the records allow and
        // made of control bytes (six bytes each once JSON-escaped).
        let ctl = |n: usize| "01".repeat(n);
        let rec = |ty: u16, body: String| parse_payload(ty, &format!("audit(1.0:9): {body}"));
        let mut recs = vec![rec(
            AUDIT_SYSCALL,
            native(&format!(
                "arch=c00000b7 syscall=221 success=yes exit=0 a0=1 a1=2 a2=3 a3=0 items=8 ppid=1 pid=7 uid=0 comm={} exe={}",
                ctl(64),
                ctl(8192)
            )),
        )];
        recs.push(rec(AUDIT_CWD, format!("cwd={}", ctl(8192))));
        for i in 0..MAX_PATH_ITEMS + 4 {
            recs.push(rec(
                AUDIT_PATH,
                format!("item={i} name={} nametype=NORMAL", ctl(8192)),
            ));
        }
        recs.push(rec(
            AUDIT_SOCKADDR,
            format!("saddr=0100{}", "41".repeat(200)),
        ));
        let args: Vec<String> = (0..300).map(|i| format!("a{i}={}", ctl(5000))).collect();
        recs.push(rec(AUDIT_EXECVE, format!("argc=300 {}", args.join(" "))));
        let mut l = Event::assemble(&recs).unwrap();
        assert!(l.truncated);
        assert!(l.exe.len() <= MAX_FIELD && l.cwd.len() <= MAX_FIELD);
        assert!(l.paths.iter().all(|p| p.len() <= MAX_FIELD));
        assert!(l.paths.len() <= MAX_PATH_ITEMS);
        // As sent: a full timestamp and the largest sequence number.
        l.guest_t = "2026-11-25T00:00:00.000000000Z".into();
        l.n = u64::MAX;
        let line = proto::encode(&Out::Sys(l));
        assert!(line.len() < 64 * 1024, "{} bytes", line.len());
        assert!(line.contains("\"truncated\":true"));
        // A short field is never cut, and an ordinary line is not marked.
        let ok = line_of(OPENAT);
        assert!(!ok.truncated);
        assert!(!proto::encode(&Out::Sys(ok)).contains("truncated"));
    }

    #[test]
    fn long_fields_are_cut_to_the_host_field_limit_and_marked() {
        let long = "2F".repeat(MAX_FIELD + 100);
        let s = OPENAT[1].replace("cwd=\"/home/alice\"", &format!("cwd={long}"));
        let l = line(&[OPENAT[0], s.as_str(), OPENAT[3]]);
        assert_eq!(l.cwd.len(), MAX_FIELD);
        assert!(l.truncated);
        assert_eq!(l.paths, ["/tmp/x"], "the other fields are untouched");
    }

    #[test]
    fn argv_is_cut_and_marked_by_count_and_size() {
        let exec = |args: &str| {
            let sys = EXECVE[0];
            let rec = format!("type=EXECVE msg=audit(1795269732.001:2060): {args}");
            line(&[sys, rec.as_str(), EXECVE[5]])
        };
        // A normal argv: not marked, and the key is absent from the line.
        let l = exec("argc=2 a0=\"ls\" a1=\"-l\"");
        assert_eq!(
            l.argv.as_deref(),
            Some(&["ls".to_string(), "-l".to_string()][..])
        );
        assert!(!l.truncated);
        assert!(!proto::encode(&Out::Sys(l)).contains("truncated"));
        // More arguments than kept.
        let many: Vec<String> = (0..300).map(|i| format!("a{i}=\"x\"")).collect();
        let l = exec(&format!("argc=300 {}", many.join(" ")));
        assert_eq!(l.argv.as_ref().unwrap().len(), MAX_ARGV);
        assert!(l.truncated);
        // One argument longer than a field the host keeps.
        let l = exec(&format!("argc=1 a0=\"{}\"", "b".repeat(MAX_ARG_BYTES + 10)));
        assert_eq!(l.argv.as_ref().unwrap()[0].len(), MAX_ARG_BYTES);
        assert!(l.truncated);
        // argc says 3, the records carry 2.
        let l = exec("argc=3 a0=\"a\" a1=\"b\"");
        assert!(l.truncated);
    }

    #[test]
    fn mprotect_needs_prot_exec() {
        let ev = |a2: &str| {
            let s = OPENAT[0]
                .replace("syscall=56", "syscall=226")
                .replace("a2=241", &format!("a2={a2}"));
            line(&[s.as_str()])
        };
        let rx = ev("5");
        assert_eq!(rx.syscall, "mprotect");
        assert!(wanted(&rx));
        assert!(!wanted(&ev("3")), "PROT_READ|PROT_WRITE");
        assert!(wanted(&line(OPENAT)), "other syscalls pass");
    }

    #[test]
    fn guard_reports_each_change_once() {
        let h = |pid, enabled, failure| Health {
            pid,
            enabled,
            failure,
        };
        let mut g = Guard::new(50);
        assert!(g.observe(h(50, 1, 0)).is_empty());
        assert_eq!(g.observe(h(777, 1, 0)), [Change::Taken]);
        assert!(
            g.observe(h(777, 1, 0)).is_empty(),
            "same holder: no second report or attempt"
        );
        assert_eq!(
            g.observe(h(0, 1, 0)),
            [Change::Reset],
            "nobody holds it: a reset, not a taking"
        );
        assert!(g.observe(h(50, 1, 0)).is_empty(), "back with the helper");
        assert_eq!(g.observe(h(778, 1, 0)), [Change::Taken]);
        // Turned off, then left off: one report. Then locked.
        let mut g = Guard::new(50);
        assert_eq!(g.observe(h(50, 0, 0)), [Change::Enabled(0)]);
        assert!(g.observe(h(50, 0, 0)).is_empty());
        assert_eq!(g.observe(h(50, 2, 0)), [Change::Enabled(2)]);
        assert!(g.observe(h(50, 1, 0)).is_empty(), "restored");
        // Failure mode raised to panic, together with a taking.
        assert_eq!(g.observe(h(9, 1, 2)), [Change::Taken, Change::Failure(2)]);
        assert_eq!(Change::Taken.event(), "audit_taken");
        assert_eq!(Change::Reset.event(), "audit_reset");
        assert_eq!(Change::Enabled(0).event(), "audit_tampered:enabled=0");
        assert_eq!(Change::Failure(2).event(), "audit_tampered:failure=2");

        // The AUDIT_GET reply carries them at @12, @4, @8.
        let st = Status {
            mask: 0,
            enabled: 2,
            failure: 1,
            pid: 77,
            backlog_limit: 0,
            backlog_wait_time: 0,
        }
        .bytes();
        assert_eq!(Health::parse(&st), Some(h(77, 2, 1)));
        assert_eq!(Health::parse(&st[..12]), None);
    }

    #[test]
    fn rule_removals_are_reported_once_per_check() {
        assert_eq!(removal_report(0, 0), None, "nothing happened");
        assert_eq!(
            removal_report(2, 2),
            Some(2),
            "logged and re-installed: the same deletions, one count"
        );
        assert_eq!(
            removal_report(0, 2),
            Some(2),
            "deleted while audit was off: found missing all the same"
        );
        assert_eq!(removal_report(3, 0), Some(3), "re-install refused");
        // The next check finds our re-installed rules present: nothing more.
        assert_eq!(removal_report(0, 0), None);
    }

    #[test]
    fn config_change_rule_removal_is_seen() {
        let del = parse_payload(
            AUDIT_CONFIG_CHANGE,
            "audit(1795269740.002:2101): auid=4294967295 ses=4294967295 subj=unconfined op=remove_rule key=(null) list=4 res=1",
        );
        assert!(rule_removed(&del));
        let add = parse_payload(
            AUDIT_CONFIG_CHANGE,
            "audit(1795269740.002:2101): auid=4294967295 ses=4294967295 op=add_rule key=(null) list=4 res=1",
        );
        assert!(!rule_removed(&add));
        let set = parse_payload(
            AUDIT_CONFIG_CHANGE,
            "audit(1795269740.003:2102): op=set audit_enabled=0 old=1 auid=4294967295 ses=4294967295 res=1",
        );
        assert!(!rule_removed(&set));
    }

    /// One record as the kernel unicasts it to auditd: the header's
    /// `nlmsg_len` is the payload length only (`quirk`), or, as a corrected
    /// kernel would send it, header included and padded to 4.
    fn datagram(ty: u16, text: &str, quirk: bool) -> Vec<u8> {
        let payload = text.as_bytes();
        let len = if quirk {
            payload.len()
        } else {
            16 + payload.len()
        };
        let mut b = (len as u32).to_ne_bytes().to_vec();
        b.extend(ty.to_ne_bytes());
        b.extend(0u16.to_ne_bytes());
        b.extend(0u32.to_ne_bytes());
        b.extend(0u32.to_ne_bytes());
        b.extend(payload);
        if !quirk {
            b.resize(crate::nl::align(b.len()), 0);
        }
        b
    }

    #[test]
    fn records_are_framed_by_datagram_size() {
        for quirk in [true, false] {
            let mut a = Assembler::new();
            let t0 = Instant::now();
            let mut done = None;
            for l in OPENAT {
                let r = parse_record(l);
                let text = l.split_once("msg=").unwrap().1;
                let dg = datagram(r.ty, text, quirk);
                let msgs = frame(&dg);
                assert_eq!(msgs.len(), 1, "one record per datagram");
                let (ty, p) = msgs[0];
                assert_eq!(ty, r.ty);
                let rec = parse_payload(ty, &String::from_utf8_lossy(p));
                assert_eq!(rec, r, "quirk={quirk}: the whole record survives");
                done = a.push(rec, t0).or(done);
            }
            let l = Event::assemble(&done.expect("EOE closed the event")).unwrap();
            assert_eq!(l.exe, "/sample/hello-elf", "quirk={quirk}");
            assert_eq!(l.cwd, "/home/alice");
            assert_eq!(l.paths, ["/tmp/x"]);
        }
        // A minimal EOE keeps its serial (read as a full length, the quirk
        // would leave too little text for the stamp).
        let dg = datagram(AUDIT_EOE, "audit(1.0:7): ", true);
        assert_eq!(
            parse_payload(AUDIT_EOE, &String::from_utf8_lossy(frame(&dg)[0].1)).serial,
            7
        );
    }

    #[test]
    fn replies_are_framed_by_nlmsg_len() {
        // An AUDIT_GET reply and an ack in one datagram, correctly framed.
        let st = Status {
            mask: 0,
            enabled: 1,
            failure: 0,
            pid: 50,
            backlog_limit: 8192,
            backlog_wait_time: 0,
        }
        .bytes();
        let mut dg = crate::nl::message(AUDIT_GET, 3, 0, &st);
        let mut ack = 0i32.to_ne_bytes().to_vec();
        ack.extend(crate::nl::message(AUDIT_SET, 4, 0, &[]));
        dg.extend(crate::nl::message(crate::nl::NLMSG_ERROR, 4, 0, &ack));
        let msgs = frame(&dg);
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].0, AUDIT_GET);
        assert_eq!(Health::parse(msgs[0].1).unwrap().pid, 50);
        assert_eq!(msgs[1].0, crate::nl::NLMSG_ERROR);
        assert_eq!(parse_ack(msgs[1].1), Some((0, 4)));
        // Truncated junk: nothing, no panic.
        assert!(frame(&dg[..10]).is_empty());
        let mut bad = dg.clone();
        bad[0..4].copy_from_slice(&9999u32.to_ne_bytes());
        assert!(frame(&bad).is_empty());
    }

    fn word(b: &[u8], i: usize) -> u32 {
        u32::from_ne_bytes(b[i * 4..i * 4 + 4].try_into().unwrap())
    }

    #[test]
    fn rule_and_status_layouts() {
        let r = main_rule();
        assert_eq!(r.len(), 1040, "sizeof(struct audit_rule_data)");
        assert_eq!(word(&r, 0), 0x04, "AUDIT_FILTER_EXIT");
        assert_eq!(word(&r, 1), 2, "AUDIT_ALWAYS");
        assert_eq!(word(&r, 2), 1, "one field");
        // Each number sets bit (nr % 32) of word (nr / 32) of the mask, as
        // AUDIT_BIT/AUDIT_WORD lay it out: openat is 56 (word 1, bit 24) on
        // aarch64 and 257 (word 8, bit 1) on x86_64.
        let set = |nr: u32| word(&r, 3 + (nr / 32) as usize) & (1 << (nr % 32)) != 0;
        assert!(set(nr_of("openat")));
        assert!(set(nr_of("openat2")));
        assert!(set(nr_of("execve")));
        // mprotect has its own rule.
        assert!(!set(NR_MPROTECT));
        let bits: u32 = (0..64).map(|i| word(&r, 3 + i).count_ones()).sum();
        assert_eq!(bits as usize, SYSCALLS.len() - 1);
        assert_eq!(word(&r, 67), 11, "fields[0] = AUDIT_ARCH @268");
        assert_eq!(word(&r, 131), AUDIT_ARCH_NATIVE, "values[0] @524");
        assert_eq!(
            word(&r, 195),
            0x4000_0000,
            "fieldflags[0] = AUDIT_EQUAL @780"
        );
        assert_eq!(word(&r, 259), 0, "buflen @1036");

        let m = mprotect_rule(true);
        assert_eq!(word(&m, 2), 2);
        assert_eq!(
            word(&m, 3 + (NR_MPROTECT / 32) as usize),
            1 << (NR_MPROTECT % 32)
        );
        assert_eq!(
            (word(&m, 68), word(&m, 132), word(&m, 196)),
            (202, 4, 0x0800_0000),
            "a2 & PROT_EXEC"
        );
        assert_eq!(word(&mprotect_rule(false), 2), 1);

        // The 32-bit compat pair: same layout, AUDIT_ARCH_I386, the i386
        // bitmap. execve 11 is word 0 bit 11, socketcall 102 is word 3 bit
        // 6, mprotect 125 is word 3 bit 29 and has its own rule.
        let c = main_rule_i386();
        assert_eq!(c.len(), 1040);
        assert_eq!((word(&c, 0), word(&c, 1), word(&c, 2)), (0x04, 2, 1));
        let set = |nr: u32| word(&c, 3 + (nr / 32) as usize) & (1 << (nr % 32)) != 0;
        assert!(set(11) && set(102) && set(5) && set(295) && set(437));
        assert!(!set(125));
        let bits: u32 = (0..64).map(|i| word(&c, 3 + i).count_ones()).sum();
        assert_eq!(bits as usize, SYSCALLS_I386.len() - 1);
        assert_eq!(word(&c, 67), 11, "fields[0] = AUDIT_ARCH");
        assert_eq!(word(&c, 131), 0x4000_0003, "values[0] = AUDIT_ARCH_I386");
        assert_eq!(word(&c, 195), 0x4000_0000, "fieldflags[0] = AUDIT_EQUAL");
        assert_eq!(word(&c, 259), 0, "buflen");
        let m = mprotect_rule_i386(true);
        assert_eq!(word(&m, 2), 2);
        assert_eq!(word(&m, 3 + 3), 1 << 29);
        assert_eq!(word(&m, 131), 0x4000_0003);
        assert_eq!(
            (word(&m, 68), word(&m, 132), word(&m, 196)),
            (202, 4, 0x0800_0000),
            "a2 & PROT_EXEC"
        );
        assert_eq!(word(&mprotect_rule_i386(false), 2), 1);
        // The native rules do not change with it.
        assert_eq!(
            main_rule(),
            main_rule_for(SYSCALLS, ARCH_FIELD, NR_MPROTECT)
        );
        assert_ne!(main_rule(), c);

        let s = Status {
            mask: 0x17,
            enabled: 1,
            failure: 0,
            pid: 50,
            backlog_limit: 8192,
            backlog_wait_time: 0,
        }
        .bytes();
        assert_eq!(s.len(), 44, "sizeof(struct audit_status)");
        assert_eq!(
            (word(&s, 0), word(&s, 1), word(&s, 3), word(&s, 5)),
            (0x17, 1, 50, 8192)
        );
        // The GET reply is read at the same offsets.
        assert_eq!(u32_at(&s, 12), Some(50));
        assert_eq!(u32_at(&s, 42), None);

        // An NLMSG_ERROR payload: error, then the request header (seq @12).
        let mut ack = (-17i32).to_ne_bytes().to_vec();
        ack.extend(crate::nl::message(AUDIT_ADD_RULE, 9, 0, &[]));
        assert_eq!(parse_ack(&ack), Some((-17, 9)));
        assert_eq!(parse_ack(&ack[..10]), None);
    }
}
