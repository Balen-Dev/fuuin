//! Typed lines from the guest helper (`s`-tagged JSON, one per line).
//!
//! These mirror the helper's `proto::Out` shapes field for field, in the
//! same order, so a line re-serialized here keeps the guest's field order.
//! The guest is hostile: unknown fields are ignored, every string is cut
//! to [`MAX_STR`] bytes, every list to [`MAX_LIST`] items, and anything
//! that does not fit a known shape is a bad line, never a panic.

use serde::de::{Deserializer, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Longest line read from the guest, newline excluded.
pub const MAX_LINE: usize = 64 * 1024;
/// Longest string field kept, in bytes; longer ones are cut.
pub const MAX_STR: usize = 4096;
/// Most items kept from a list field (`cmd`, `args`, `paths`, `argv`).
pub const MAX_LIST: usize = 256;

/// A string cut to at most `N` bytes, on a character boundary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Capped<const N: usize>(String);

/// An ordinary capped string field.
pub type Str = Capped<MAX_STR>;

impl<const N: usize> Capped<N> {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl<'de, const N: usize> Deserialize<'de> for Capped<N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut s = String::deserialize(d)?;
        if s.len() > N {
            let mut end = N;
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            s.truncate(end);
        }
        Ok(Capped(s))
    }
}

/// A list of strings, at most [`MAX_LIST`] kept; the rest are skipped.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct StrList(Vec<Str>);

impl StrList {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(Capped::as_str)
    }
}

impl<'de> Deserialize<'de> for StrList {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = StrList;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a list of strings")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<StrList, A::Error> {
                let mut out = Vec::new();
                while out.len() < MAX_LIST {
                    match seq.next_element::<Str>()? {
                        Some(s) => out.push(s),
                        None => return Ok(StrList(out)),
                    }
                }
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(StrList(out))
            }
        }
        d.deserialize_seq(V)
    }
}

/// Keeps "absent" apart from an explicit `null`: `None` when the field is
/// missing, `Some(None)` for `null`. Used with `skip_serializing_if`, so
/// an `exit` line keeps its `"signal":null` and a `start` line stays
/// without one.
fn present<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

/// The four numbered streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Proc,
    File,
    Sys,
    Ksym,
}

impl Stream {
    pub const ALL: [Stream; 4] = [Stream::Proc, Stream::File, Stream::Sys, Stream::Ksym];

    pub fn name(self) -> &'static str {
        match self {
            Stream::Proc => "proc",
            Stream::File => "file",
            Stream::Sys => "sys",
            Stream::Ksym => "ksym",
        }
    }

    pub fn index(self) -> usize {
        match self {
            Stream::Proc => 0,
            Stream::File => 1,
            Stream::Sys => 2,
            Stream::Ksym => 3,
        }
    }

    pub fn from_name(s: &str) -> Option<Stream> {
        Stream::ALL.into_iter().find(|x| x.name() == s)
    }
}

/// The helper's first line on every connection.
#[derive(Clone, Debug, Deserialize)]
pub struct Hello {
    pub v: u32,
    #[serde(default)]
    pub helper: Str,
    #[serde(default)]
    pub boot: Str,
    /// The session key the helper read from its rootfs; `None` if absent.
    #[serde(default)]
    pub key: Option<HelloKey>,
}

/// A hello's `key`: a secret, so its `Debug` never shows it.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct HelloKey(Str);

impl HelloKey {
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_str().as_bytes()
    }
}

impl fmt::Debug for HelloKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HelloKey(..)")
    }
}

/// A process event (`proc`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProcRec {
    pub guest_t: Str,
    pub n: u64,
    pub event: Str,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub exe: Str,
    pub cmd: StrList,
    pub cwd: Str,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub code: Option<Option<i32>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub signal: Option<Option<i32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_uid: Option<u32>,
    pub sample: bool,
    /// Only on a line the helper cut to keep it under the line limit
    /// (`exe`, `cwd` or a `cmd` word over 4096 bytes, or `cmd` shortened);
    /// absent otherwise, and on lines from older helpers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
}

/// A file-system event (`file`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FileRec {
    pub guest_t: Str,
    pub n: u64,
    pub event: Str,
    pub path: Str,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<Str>,
    pub kind: Str,
    #[serde(default)]
    pub pid: Option<u32>,
    pub sample: bool,
    /// Only on a line whose `path` or `old_path` the helper cut to 4096
    /// bytes; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
}

/// A socket address attached to a syscall.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Sockaddr {
    pub family: Str,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<Str>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<Str>,
}

/// A traced syscall (`sys`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SysRec {
    pub guest_t: Str,
    pub n: u64,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub comm: Str,
    pub exe: Str,
    pub syscall: Str,
    pub nr: u32,
    /// The ABI `nr` and `syscall` belong to (`x86_64`, `i386` for the
    /// x86_64 kernel's 32-bit compat ABI, or `aarch64`); absent on lines
    /// from older helpers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi: Option<Str>,
    pub args: StrList,
    pub ret: i64,
    pub success: bool,
    pub cwd: Str,
    pub paths: StrList,
    #[serde(default)]
    pub sockaddr: Option<Sockaddr>,
    #[serde(default)]
    pub argv: Option<StrList>,
    /// Only on a line the helper cut to keep it bounded (`argv`, a string
    /// field over 4096 bytes, or `paths`); absent otherwise, and on lines
    /// from older helpers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
}

/// Kernel-symbol text (`ksym`); `done` marks the end of a dump.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct KsymRec {
    pub guest_t: Str,
    pub n: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<Capped<MAX_LINE>>,
    #[serde(default)]
    pub done: bool,
}

/// A heartbeat (`hb`).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub struct Hb {
    pub uptime_s: u64,
    pub queued: u64,
}

/// A control line (`ctl`): `shutdown`, `synced`, `gap`, `overflow`,
/// `unavailable`, or one this host does not know yet.
#[derive(Clone, Debug, Deserialize)]
pub struct Ctl {
    pub event: Str,
    #[serde(default)]
    pub stream: Option<Str>,
    #[serde(default)]
    pub count: Option<u64>,
    #[serde(default)]
    pub at: Str,
}

/// One parsed guest line.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "s", rename_all = "lowercase")]
pub enum Parsed {
    Hello(Hello),
    Proc(ProcRec),
    File(FileRec),
    Sys(SysRec),
    Ksym(KsymRec),
    Hb(Hb),
    Ctl(Ctl),
}

/// A numbered stream line, as written to the evidence folder.
#[derive(Clone, Debug)]
pub enum Record {
    Proc(ProcRec),
    File(FileRec),
    Sys(SysRec),
    Ksym(KsymRec),
}

impl Record {
    pub fn stream(&self) -> Stream {
        match self {
            Record::Proc(_) => Stream::Proc,
            Record::File(_) => Stream::File,
            Record::Sys(_) => Stream::Sys,
            Record::Ksym(_) => Stream::Ksym,
        }
    }

    pub fn n(&self) -> u64 {
        match self {
            Record::Proc(r) => r.n,
            Record::File(r) => r.n,
            Record::Sys(r) => r.n,
            Record::Ksym(r) => r.n,
        }
    }
}

impl Parsed {
    /// The stream record; `None` for hello, hb and ctl lines.
    pub fn into_record(self) -> Option<Record> {
        match self {
            Parsed::Proc(r) => Some(Record::Proc(r)),
            Parsed::File(r) => Some(Record::File(r)),
            Parsed::Sys(r) => Some(Record::Sys(r)),
            Parsed::Ksym(r) => Some(Record::Ksym(r)),
            Parsed::Hello(_) | Parsed::Hb(_) | Parsed::Ctl(_) => None,
        }
    }
}

/// A line that is not one of the known shapes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadLine;

/// Parses one guest line (without or with its trailing newline).
pub fn parse_line(line: &str) -> Result<Parsed, BadLine> {
    let line = line.trim_end_matches(['\n', '\r']);
    if line.len() > MAX_LINE {
        return Err(BadLine);
    }
    serde_json::from_str(line).map_err(|_| BadLine)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROC: &str = r#"{"s":"proc","guest_t":"2026-11-23T10:00:00Z","n":7,"event":"start","pid":42,"ppid":1,"uid":0,"gid":0,"exe":"/bin/sh","cmd":["sh","-c","id"],"cwd":"/root","sample":true}"#;

    #[test]
    fn parses_proc_start() {
        let Ok(Parsed::Proc(p)) = parse_line(PROC) else {
            panic!("not a proc line");
        };
        assert_eq!(p.n, 7);
        assert_eq!(p.guest_t.as_str(), "2026-11-23T10:00:00Z");
        assert_eq!(p.event.as_str(), "start");
        assert_eq!(p.pid, 42);
        assert_eq!(p.cmd.len(), 3);
        assert!(p.sample);
        assert!(p.code.is_none() && p.signal.is_none());
    }

    #[test]
    fn caps_long_strings() {
        let long = "a".repeat(MAX_STR * 3);
        let line = PROC.replace("/bin/sh", &long);
        let Ok(Parsed::Proc(p)) = parse_line(&line) else {
            panic!("not a proc line");
        };
        assert_eq!(p.exe.as_str().len(), MAX_STR);
        let many = format!(
            r#"{{"s":"proc","guest_t":"T","n":1,"event":"start","pid":1,"ppid":0,"uid":0,"gid":0,"exe":"x","cmd":[{}],"cwd":"/","sample":true}}"#,
            vec!["\"a\""; MAX_LIST + 10].join(",")
        );
        let Ok(Parsed::Proc(p)) = parse_line(&many) else {
            panic!("not a proc line");
        };
        assert_eq!(p.cmd.len(), MAX_LIST);
        // A multibyte character is never split.
        let wide = PROC.replace("/bin/sh", &"é".repeat(MAX_STR));
        let Ok(Parsed::Proc(p)) = parse_line(&wide) else {
            panic!("not a proc line");
        };
        assert!(p.exe.as_str().len() <= MAX_STR);
    }

    #[test]
    fn sys_abi_is_kept_and_optional() {
        const SYS: &str = r#"{"s":"sys","guest_t":"T","n":3,"pid":414,"ppid":412,"uid":1000,"comm":"sh","exe":"/bin/busybox","syscall":"execve","nr":11,"abi":"i386","args":["0x80490a0","0x80490b0","0x0","0x0"],"ret":0,"success":true,"cwd":"/home/alice","paths":["/bin/sh"],"sockaddr":null,"argv":["/bin/sh"]}"#;
        let Ok(Parsed::Sys(r)) = parse_line(SYS) else {
            panic!("not a sys line");
        };
        assert_eq!(r.abi.as_ref().map(|a| a.as_str()), Some("i386"));
        assert_eq!((r.nr, r.syscall.as_str()), (11, "execve"));
        let out = serde_json::to_string(&r).unwrap();
        assert!(out.contains(r#""nr":11,"abi":"i386","args""#), "{out}");
        // An older helper's line has no abi and gets none written.
        let old = SYS.replace(r#""abi":"i386","#, "");
        let Ok(Parsed::Sys(r)) = parse_line(&old) else {
            panic!("not a sys line");
        };
        assert!(r.abi.is_none());
        assert!(!serde_json::to_string(&r).unwrap().contains("abi"));
    }

    #[test]
    fn ignores_unknown_fields() {
        let line = PROC.replace("\"sample\":true", "\"sample\":true,\"zzz\":{\"a\":[1]}");
        assert!(matches!(parse_line(&line), Ok(Parsed::Proc(_))));
        let hb = parse_line(r#"{"s":"hb","uptime_s":5,"queued":2,"new":1}"#);
        assert!(matches!(
            hb,
            Ok(Parsed::Hb(Hb {
                uptime_s: 5,
                queued: 2
            }))
        ));
        let ctl = parse_line(r#"{"s":"ctl","event":"gap","stream":"proc","count":4,"at":"T"}"#);
        let Ok(Parsed::Ctl(c)) = ctl else {
            panic!("not ctl")
        };
        assert_eq!(c.event.as_str(), "gap");
        assert_eq!(c.count, Some(4));
        let Ok(Parsed::Hello(h)) =
            parse_line(r#"{"s":"hello","v":1,"helper":"0.1.0","boot":"B","x":2}"#)
        else {
            panic!("not hello")
        };
        assert_eq!(h.v, 1);
        assert!(h.key.is_none());
        let Ok(Parsed::Hello(h)) =
            parse_line(r#"{"s":"hello","v":1,"helper":"0.1.0","boot":"B","key":"abc123"}"#)
        else {
            panic!("not hello")
        };
        let key = h.key.expect("key");
        assert_eq!(key.as_bytes(), b"abc123");
        assert!(
            !format!("{key:?}").contains("abc123"),
            "Debug shows the key"
        );
    }

    #[test]
    fn rejects_non_json() {
        assert!(parse_line("not json").is_err());
        assert!(parse_line("").is_err());
        assert!(parse_line(r#"{"s":"nope","n":1}"#).is_err());
        assert!(parse_line(r#"{"guest_t":"T","n":1}"#).is_err());
        // A stream line without its number is refused.
        assert!(parse_line(r#"{"s":"proc","guest_t":"T","event":"start"}"#).is_err());
        assert!(parse_line("[1,2]").is_err());
    }
}
