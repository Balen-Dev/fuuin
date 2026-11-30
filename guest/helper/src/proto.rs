//! Wire protocol between the guest helper and the host: newline-delimited JSON.

use serde::{Deserialize, Serialize};

/// Wire protocol version sent in the hello.
pub const PROTOCOL_VERSION: u32 = 1;

/// The four event streams, each numbered and acked independently.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Proc,
    File,
    Sys,
    Ksym,
}

impl Stream {
    pub fn name(self) -> &'static str {
        match self {
            Stream::Proc => "proc",
            Stream::File => "file",
            Stream::Sys => "sys",
            Stream::Ksym => "ksym",
        }
    }
}

/// A process event. `guest_t` then `n` are always the first two fields.
#[derive(Clone, Debug)]
pub struct ProcLine {
    pub guest_t: String,
    pub n: u64,
    /// `start`, `exit` or `setuid`.
    pub event: String,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub exe: String,
    pub cmd: Vec<String>,
    pub cwd: String,
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub from_uid: Option<u32>,
    pub sample: bool,
    /// Set when a field was cut to keep the encoded line under the host's
    /// line limit; serialized (as `true`) only then.
    pub truncated: bool,
}

impl Serialize for ProcLine {
    /// `code` and `signal` are always present on `exit` (explicit `null`
    /// included) and absent on every other event; `from_uid` only when set.
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = ser.serialize_struct("ProcLine", 14)?;
        st.serialize_field("guest_t", &self.guest_t)?;
        st.serialize_field("n", &self.n)?;
        st.serialize_field("event", &self.event)?;
        st.serialize_field("pid", &self.pid)?;
        st.serialize_field("ppid", &self.ppid)?;
        st.serialize_field("uid", &self.uid)?;
        st.serialize_field("gid", &self.gid)?;
        st.serialize_field("exe", &self.exe)?;
        st.serialize_field("cmd", &self.cmd)?;
        st.serialize_field("cwd", &self.cwd)?;
        if self.event == "exit" {
            st.serialize_field("code", &self.code)?;
            st.serialize_field("signal", &self.signal)?;
        } else {
            if self.code.is_some() {
                st.serialize_field("code", &self.code)?;
            }
            if self.signal.is_some() {
                st.serialize_field("signal", &self.signal)?;
            }
        }
        if self.from_uid.is_some() {
            st.serialize_field("from_uid", &self.from_uid)?;
        }
        st.serialize_field("sample", &self.sample)?;
        if self.truncated {
            st.serialize_field("truncated", &true)?;
        }
        st.end()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileEventKind {
    Create,
    Modify,
    CloseWrite,
    Delete,
    Rename,
    Attrib,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FileKind {
    File,
    Dir,
}

/// A filesystem event. `pid` is always present (`null` when unknown).
#[derive(Clone, Debug, Serialize)]
pub struct FileLine {
    pub guest_t: String,
    pub n: u64,
    pub event: FileEventKind,
    pub path: String,
    /// Present only on `rename`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    pub kind: FileKind,
    pub pid: Option<u32>,
    pub sample: bool,
    /// Present (and `true`) only when `path` or `old_path` was cut to the
    /// host's field limit.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

/// A socket address attached to a syscall.
#[derive(Clone, Debug, Serialize)]
pub struct Sockaddr {
    pub family: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// A traced syscall. `sockaddr` and `argv` are always present (`null` when none).
#[derive(Clone, Debug, Serialize)]
pub struct SysLine {
    pub guest_t: String,
    pub n: u64,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub comm: String,
    pub exe: String,
    pub syscall: String,
    pub nr: u32,
    /// The ABI the call was made through, which `nr` and `syscall` belong
    /// to: `x86_64`, `i386` (the x86_64 kernel's 32-bit compat ABI) or
    /// `aarch64`.
    pub abi: String,
    pub args: Vec<String>,
    pub ret: i64,
    pub success: bool,
    pub cwd: String,
    pub paths: Vec<String>,
    pub sockaddr: Option<Sockaddr>,
    pub argv: Option<Vec<String>>,
    /// Present (and `true`) only when a field of the line was cut to keep it
    /// bounded: `argv` (too many arguments or bytes, or `EXECVE` records
    /// past the assembler's cap), or `comm`, `exe`, `cwd`, a `paths` entry
    /// or `sockaddr.path` longer than 4096 bytes, or `paths` or `argv`
    /// shortened so the encoded line stays under the host's line limit.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

/// A kernel-symbol line; `done` marks the end of a dump.
#[derive(Clone, Debug, Serialize)]
pub struct KsymLine {
    pub guest_t: String,
    pub n: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    pub done: bool,
}

/// A control line about a stream (for example a gap after ring overflow).
#[derive(Clone, Debug, Serialize)]
pub struct CtlLine {
    pub event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    pub at: String,
}

/// The hello's session key. Serialized as the plain string; its `Debug`
/// never shows it.
#[derive(Clone, Serialize)]
#[serde(transparent)]
pub struct HelloKey(pub String);

impl std::fmt::Debug for HelloKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Helper to host.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "s", rename_all = "lowercase")]
pub enum Out {
    Hello {
        v: u32,
        helper: String,
        boot: String,
        /// The session key from the rootfs; omitted when there is none.
        #[serde(skip_serializing_if = "Option::is_none")]
        key: Option<HelloKey>,
    },
    Proc(ProcLine),
    File(FileLine),
    Sys(SysLine),
    Ksym(KsymLine),
    Hb {
        uptime_s: u64,
        queued: u64,
    },
    Ctl(CtlLine),
}

/// Last line number the host has seen per stream.
#[derive(Clone, Copy, Debug, Default, Deserialize)]
pub struct Seen {
    #[serde(default)]
    pub proc: u64,
    #[serde(default)]
    pub file: u64,
    #[serde(default)]
    pub sys: u64,
    #[serde(default)]
    pub ksym: u64,
}

impl Seen {
    pub fn get(&self, s: Stream) -> u64 {
        match s {
            Stream::Proc => self.proc,
            Stream::File => self.file,
            Stream::Sys => self.sys,
            Stream::Ksym => self.ksym,
        }
    }
}

/// Host to helper.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "c", rename_all = "lowercase")]
pub enum In {
    Hello {
        seen: Seen,
    },
    Ack {
        #[serde(default)]
        seen: Option<Seen>,
        #[serde(default)]
        what: Option<String>,
    },
    Sync,
}

/// Serializes one line, `\n`-terminated.
/// Longest string field kept, in bytes: the host's own field limit.
pub const MAX_FIELD: usize = 4096;
/// The encoded line's budget, under the host's 64 KiB line limit with room
/// for the `guest_t` and `n` filled in at send time.
pub const MAX_LINE_BYTES: usize = 60 * 1024;

/// Cuts `s` to at most `max` bytes on a character boundary; true if cut.
pub fn cut(s: &mut String, max: usize) -> bool {
    if s.len() <= max {
        return false;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    true
}

/// Bytes `b` takes inside a JSON string, escaped the way `serde_json`
/// escapes it (a control byte without a short form takes six).
fn escaped_len(b: u8) -> usize {
    match b {
        b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 2,
        0..=0x1f => 6,
        _ => 1,
    }
}

/// The length of `s` as a JSON string, quotes included.
pub fn json_str_len(s: &str) -> usize {
    2 + s.bytes().map(escaped_len).sum::<usize>()
}

/// Cuts `s` on a character boundary so it takes at most `max` bytes as a
/// JSON string, quotes included; true if cut.
pub fn cut_encoded(s: &mut String, max: usize) -> bool {
    if json_str_len(s) <= max {
        return false;
    }
    let mut used = 2;
    let mut end = 0;
    for (i, c) in s.char_indices() {
        let w: usize = s[i..i + c.len_utf8()].bytes().map(escaped_len).sum();
        if used + w > max {
            break;
        }
        used += w;
        end = i + c.len_utf8();
    }
    s.truncate(end);
    true
}

/// Removes about `over` encoded bytes from the end of `list`, measured
/// once: whole entries (each with its separating comma) while more than
/// one is left, then the first entry is cut rather than dropped, so a
/// command keeps its name. Returns what is left of `over` (non-zero only
/// once the list is empty); the caller re-measures, since the last comma
/// may be counted once too often.
pub fn pop_by_size(list: &mut Vec<String>, mut over: usize) -> usize {
    while over > 0 {
        match list.len() {
            0 => break,
            1 => {
                let size = json_str_len(&list[0]);
                if over + 2 >= size {
                    list.clear();
                    return over.saturating_sub(size);
                }
                cut_encoded(&mut list[0], size - over);
                return 0;
            }
            _ => {
                let x = list.pop().unwrap_or_default();
                over = over.saturating_sub(json_str_len(&x) + 1);
            }
        }
    }
    over
}

pub fn encode(out: &Out) -> String {
    let mut s = serde_json::to_string(out).unwrap_or_default();
    s.push('\n');
    s
}

/// Parses one host line; junk and unknown commands give `None`.
pub fn decode(line: &str) -> Option<In> {
    serde_json::from_str(line.trim()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc_line(event: &str, code: Option<i32>, signal: Option<i32>) -> ProcLine {
        ProcLine {
            guest_t: "2026-11-23T10:00:00Z".into(),
            n: 7,
            event: event.into(),
            pid: 42,
            ppid: 1,
            uid: 0,
            gid: 0,
            exe: "/bin/sh".into(),
            cmd: vec!["sh".into(), "-c".into(), "id".into()],
            cwd: "/root".into(),
            code,
            signal,
            from_uid: None,
            sample: true,
            truncated: false,
        }
    }

    #[test]
    fn hello_line_shape() {
        let out = Out::Hello {
            v: PROTOCOL_VERSION,
            helper: "0.1.0".into(),
            boot: "2026-11-23T10:00:00Z".into(),
            key: Some(HelloKey("ab12".into())),
        };
        assert_eq!(
            encode(&out),
            "{\"s\":\"hello\",\"v\":1,\"helper\":\"0.1.0\",\"boot\":\"2026-11-23T10:00:00Z\",\"key\":\"ab12\"}\n"
        );
        let shown = format!("{out:?}");
        assert!(!shown.contains("ab12"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }

    #[test]
    fn hello_line_shape_without_key() {
        let out = Out::Hello {
            v: PROTOCOL_VERSION,
            helper: "0.1.0".into(),
            boot: "2026-11-23T10:00:00Z".into(),
            key: None,
        };
        assert_eq!(
            encode(&out),
            "{\"s\":\"hello\",\"v\":1,\"helper\":\"0.1.0\",\"boot\":\"2026-11-23T10:00:00Z\"}\n"
        );
    }

    #[test]
    fn proc_start_line_has_guest_t_and_n_first() {
        let s = encode(&Out::Proc(proc_line("start", None, None)));
        assert!(
            s.starts_with(
                "{\"s\":\"proc\",\"guest_t\":\"2026-11-23T10:00:00Z\",\"n\":7,\"event\":\"start\""
            ),
            "{s}"
        );
        assert!(s.contains("\"sample\":true"));
        assert!(!s.contains("\"code\""));
        assert!(!s.contains("\"signal\""));
        assert!(s.ends_with("}\n"));
    }

    #[test]
    fn exit_line_keeps_null_signal() {
        let s = encode(&Out::Proc(proc_line("exit", Some(0), None)));
        assert!(s.contains("\"code\":0,\"signal\":null"), "{s}");
    }

    #[test]
    fn decodes_host_hello_ack_and_sync() {
        let hello = decode(r#"{"c":"hello","seen":{"proc":3,"file":2,"sys":1,"ksym":0}}"#).unwrap();
        match hello {
            In::Hello { seen } => {
                assert_eq!(seen.get(Stream::Proc), 3);
                assert_eq!(seen.get(Stream::File), 2);
                assert_eq!(seen.get(Stream::Sys), 1);
                assert_eq!(seen.get(Stream::Ksym), 0);
            }
            other => panic!("{other:?}"),
        }
        let ack = decode(r#"{"c":"ack","seen":{"proc":9,"file":0,"sys":0,"ksym":0},"what":"x"}"#)
            .unwrap();
        match ack {
            In::Ack { seen, what } => {
                assert_eq!(seen.unwrap().get(Stream::Proc), 9);
                assert_eq!(what.as_deref(), Some("x"));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(decode(r#"{"c":"sync"}"#), Some(In::Sync)));
        assert!(decode("not json").is_none());
        assert!(decode(r#"{"c":"bogus"}"#).is_none());
    }

    #[test]
    fn file_create_line_shape() {
        let s = encode(&Out::File(FileLine {
            guest_t: "T".into(),
            n: 1,
            event: FileEventKind::Create,
            path: "/tmp/x".into(),
            old_path: None,
            kind: FileKind::File,
            pid: Some(412),
            sample: true,
            truncated: false,
        }));
        assert_eq!(
            s,
            "{\"s\":\"file\",\"guest_t\":\"T\",\"n\":1,\"event\":\"create\",\"path\":\"/tmp/x\",\"kind\":\"file\",\"pid\":412,\"sample\":true}\n"
        );
        let r = encode(&Out::File(FileLine {
            guest_t: "T".into(),
            n: 2,
            event: FileEventKind::Rename,
            path: "/tmp/y".into(),
            old_path: Some("/tmp/x".into()),
            kind: FileKind::File,
            pid: None,
            sample: true,
            truncated: false,
        }));
        assert!(
            r.contains(
                "\"path\":\"/tmp/y\",\"old_path\":\"/tmp/x\",\"kind\":\"file\",\"pid\":null"
            ),
            "{r}"
        );
        let c = encode(&Out::File(FileLine {
            guest_t: "T".into(),
            n: 3,
            event: FileEventKind::CloseWrite,
            path: "/d".into(),
            old_path: None,
            kind: FileKind::Dir,
            pid: None,
            sample: false,
            truncated: false,
        }));
        assert!(c.contains("\"event\":\"close_write\"") && c.contains("\"kind\":\"dir\""));
    }

    #[test]
    fn sys_openat_line_shape() {
        let s = encode(&Out::Sys(SysLine {
            guest_t: "T".into(),
            n: 1,
            pid: 412,
            ppid: 388,
            uid: 1000,
            comm: "hello-elf".into(),
            exe: "/sample/hello-elf".into(),
            syscall: "openat".into(),
            nr: 56,
            abi: "aarch64".into(),
            args: ["0xffffff9c", "0xaaaae2f0", "0x241", "0x1b6"]
                .map(String::from)
                .to_vec(),
            ret: 3,
            success: true,
            cwd: "/home/alice".into(),
            paths: vec!["/tmp/x".into()],
            sockaddr: None,
            argv: None,
            truncated: false,
        }));
        assert_eq!(
            s,
            "{\"s\":\"sys\",\"guest_t\":\"T\",\"n\":1,\"pid\":412,\"ppid\":388,\"uid\":1000,\"comm\":\"hello-elf\",\"exe\":\"/sample/hello-elf\",\"syscall\":\"openat\",\"nr\":56,\"abi\":\"aarch64\",\"args\":[\"0xffffff9c\",\"0xaaaae2f0\",\"0x241\",\"0x1b6\"],\"ret\":3,\"success\":true,\"cwd\":\"/home/alice\",\"paths\":[\"/tmp/x\"],\"sockaddr\":null,\"argv\":null}\n"
        );
        let sa = serde_json::to_string(&Sockaddr {
            family: "inet".into(),
            addr: Some("1.2.3.4".into()),
            port: Some(80),
            path: None,
        })
        .unwrap();
        assert_eq!(sa, "{\"family\":\"inet\",\"addr\":\"1.2.3.4\",\"port\":80}");
    }

    #[test]
    fn json_str_len_matches_serde_json() {
        let all: String = (0u8..0x80).map(char::from).collect();
        for s in [
            "",
            "abc",
            "\u{1}\u{1f}\"\\\n\r\t\u{8}\u{c}\u{7f}",
            "é€😀",
            all.as_str(),
        ] {
            assert_eq!(
                json_str_len(s),
                serde_json::to_string(s).unwrap().len(),
                "{s:?}"
            );
        }
    }

    #[test]
    fn cut_encoded_keeps_whole_chars_within_the_budget() {
        let mut s = "\u{1}a\u{1}é".to_string();
        assert!(!cut_encoded(&mut s, 100));
        assert!(cut_encoded(&mut s, 2 + 6 + 1 + 5));
        assert_eq!(s, "\u{1}a");
        let mut s = "é".to_string();
        assert!(cut_encoded(&mut s, 3));
        assert_eq!(s, "", "never half a character");
    }

    #[test]
    fn pop_by_size_drops_from_the_end_and_cuts_the_first() {
        let mut l: Vec<String> = vec!["a".repeat(10), "b".repeat(10), "c".repeat(10)];
        // Removing 13 bytes takes the last entry and its comma.
        assert_eq!(pop_by_size(&mut l, 13), 0);
        assert_eq!(l.len(), 2);
        // A lone first entry is cut, not dropped.
        let mut l = vec!["a".repeat(100)];
        assert_eq!(pop_by_size(&mut l, 50), 0);
        assert_eq!(json_str_len(&l[0]), 102 - 50);
        // Asking for more than there is empties the list.
        let mut l = vec!["a".repeat(10)];
        assert_eq!(pop_by_size(&mut l, 50), 38);
        assert!(l.is_empty());
    }
}
