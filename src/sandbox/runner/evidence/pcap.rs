//! The session's packet capture: `tcpdump` on the guest's tap, written
//! into the evidence folder as a ring of [`RING_FILES`] files of 512 MB
//! (`capture.pcap0` … `capture.pcap3`; once all are full the oldest is
//! overwritten).
//!
//! A ring keeps the newest packets, so a guest that sends 2 GB of junk can
//! push its first DNS lookups and connections out of it. A second capture,
//! [`HEAD_FILE`], keeps the oldest instead: the first [`HEAD_PACKETS`] IPv4
//! packets other than bulk TCP data (see [`HEAD_FILTER`]), never rotated.
//! Flooding fills it, but cannot erase what it already holds.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

/// The name passed to `-w`; with `-W`, tcpdump appends 0, 1, … to it.
pub const CAPTURE_FILE: &str = "capture.pcap";
/// `tcpdump`'s own output.
pub const LOG_FILE: &str = "tcpdump.log";
/// Files in the capture ring (`-W`).
pub const RING_FILES: u32 = 4;
/// The never-rotated capture of the first conversation-opening packets.
pub const HEAD_FILE: &str = "capture-head.pcap";
/// Packets [`HEAD_FILE`] keeps (`-c`); tcpdump exits once it has them.
pub const HEAD_PACKETS: u32 = 100_000;
/// Bytes kept per packet in [`HEAD_FILE`]: a full Ethernet frame.
const HEAD_SNAPLEN: &str = "1600";
/// Every IPv4 packet except TCP segments with none of SYN, FIN and RST set
/// outside port 53: UDP, ICMP and every other protocol, DNS over TCP whole,
/// and the packets that open and close TCP connections. Bulk TCP data is
/// left to the ring.
const HEAD_FILTER: &str =
    "ip and not (tcp and tcp[tcpflags] & (tcp-syn|tcp-fin|tcp-rst) == 0 and not port 53)";

/// `tcpdump -i <tap> -U -Z <run_as> -s 0 -C 512 -W 4 -w <file>`:
/// packet-buffered, privileges dropped to `run_as` (the evidence folder's
/// owner, or root for the VM's root-owned folder) before any file is
/// opened, full packets, a ring of four 512 MB files.
pub fn tcpdump_args(tap: &str, file: &Path, run_as: &str) -> Vec<String> {
    let ring = RING_FILES.to_string();
    [
        "-i", tap, "-U", "-Z", run_as, "-s", "0", "-C", "512", "-W", &ring, "-w",
    ]
    .iter()
    .map(|s| s.to_string())
    .chain([file.to_string_lossy().into_owned()])
    .collect()
}

/// `tcpdump -i <tap> -U -Z <run_as> -s 1600 -c 100000 -w <file> <filter>`:
/// the head capture (see [`HEAD_FILE`]).
pub fn head_args(tap: &str, file: &Path, run_as: &str) -> Vec<String> {
    let count = HEAD_PACKETS.to_string();
    [
        "-i",
        tap,
        "-U",
        "-Z",
        run_as,
        "-s",
        HEAD_SNAPLEN,
        "-c",
        &count,
        "-w",
    ]
    .iter()
    .map(|s| s.to_string())
    .chain([file.to_string_lossy().into_owned(), HEAD_FILTER.to_string()])
    .collect()
}

/// The user name of `uid` (for `tcpdump -Z`), `None` if it has none.
pub fn user_name(uid: u32) -> Option<String> {
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: `pwd` is plain data getpwuid_r fills in; `buf` outlives every
    // pointer it stores there, and we copy the name out before returning.
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = libc::getpwuid_r(
            uid as libc::uid_t,
            &mut pwd,
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        );
        if rc != 0 || result.is_null() || pwd.pw_name.is_null() {
            return None;
        }
        let name = std::ffi::CStr::from_ptr(pwd.pw_name)
            .to_str()
            .ok()?
            .to_string();
        (!name.is_empty()).then_some(name)
    }
}

/// Whether `tcpdump` is in the runner's fixed system PATH
/// ([`SYSTEM_PATH`](crate::sandbox::runner::SYSTEM_PATH)), the same
/// directories the root runner starts it from. The inherited PATH is never
/// searched: a user-writable entry there must not decide what root runs.
pub fn tcpdump_available() -> bool {
    tool_in(crate::sandbox::runner::SYSTEM_PATH, "tcpdump")
}

/// Whether a file named `tool` sits in one of the `:`-separated
/// directories of `path`.
fn tool_in(path: &str, tool: &str) -> bool {
    std::env::split_paths(path).any(|dir| dir.join(tool).is_file())
}

/// A running `tcpdump`. Dropping it without [`Capture::stop`] kills it.
#[derive(Debug)]
pub struct Capture {
    child: Child,
    file: PathBuf,
    /// The head capture, or why it did not start.
    head: Result<Child, String>,
}

/// Starts `tcpdump` on `tap` writing the ring at `file` as `run_as`, with
/// its stdout and stderr going to `log`. Fails if it is gone 200 ms later
/// (no such interface, unwritable file).
pub fn start(tap: &str, file: &Path, run_as: &str, log: File) -> io::Result<Capture> {
    let head_file = file.with_file_name(HEAD_FILE);
    let head = log
        .try_clone()
        .and_then(|out| Ok((out.try_clone()?, out)))
        .and_then(|(out, err)| {
            Command::new("tcpdump")
                .args(head_args(tap, &head_file, run_as))
                .stdin(Stdio::null())
                .stdout(out)
                .stderr(err)
                .spawn()
        })
        .map_err(|e| e.to_string());
    let child = Command::new("tcpdump")
        .args(tcpdump_args(tap, file, run_as))
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()?;
    let mut c = Capture {
        child,
        file: file.to_path_buf(),
        head,
    };
    sleep(Duration::from_millis(200));
    if let Ok(h) = &mut c.head
        && let Ok(Some(status)) = h.try_wait()
    {
        c.head = Err(format!("tcpdump exited: {status}"));
    }
    match c.child.try_wait()? {
        None => Ok(c),
        Some(status) => Err(io::Error::other(format!("tcpdump exited: {status}"))),
    }
}

impl Capture {
    /// The first capture file.
    pub fn file(&self) -> &Path {
        &self.file
    }

    /// `Some(status)` if `tcpdump` has already exited.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    /// Why the head capture is missing, if it never started.
    pub fn head_error(&self) -> Option<&str> {
        self.head.as_ref().err().map(String::as_str)
    }

    /// SIGINT (tcpdump flushes and exits), up to 5 s, then SIGKILL; the
    /// head capture too, if it is still running. Returns the ring's status
    /// and why the head capture is incomplete, if it ended on its own with
    /// an error (it ends with success once it holds [`HEAD_PACKETS`]).
    pub fn stop(mut self) -> (io::Result<ExitStatus>, Option<String>) {
        let head = match &mut self.head {
            Ok(h) => match h.try_wait() {
                Ok(Some(st)) if !st.success() => Some(format!("head capture ended early: {st}")),
                Ok(_) => stop_child(h)
                    .err()
                    .map(|e| format!("could not stop the head capture: {e}")),
                Err(e) => Some(format!("head capture state unknown: {e}")),
            },
            Err(_) => None,
        };
        (stop_child(&mut self.child), head)
    }
}

fn stop_child(child: &mut Child) -> io::Result<ExitStatus> {
    if let Some(status) = child.try_wait()? {
        return Ok(status);
    }
    signal(child, libc::SIGINT);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        sleep(Duration::from_millis(50));
    }
    child.kill()?;
    child.wait()
}

impl Drop for Capture {
    fn drop(&mut self) {
        let head = self.head.as_mut().ok();
        for c in std::iter::once(&mut self.child).chain(head) {
            if let Ok(None) = c.try_wait() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
}

fn signal(child: &Child, sig: libc::c_int) {
    if let Ok(pid) = libc::pid_t::try_from(child.id()) {
        // SAFETY: plain syscall on our own, not yet reaped, child.
        unsafe {
            libc::kill(pid, sig);
        }
    }
}

/// The ring's files in `dir` (`capture.pcap0` … `capture.pcap3`), oldest
/// first by modification time (ties by number), so packets are read in the
/// order they were captured even after the ring wrapped. Anything there
/// that is not a regular file is skipped.
pub fn rotated_files(dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<(std::time::SystemTime, u32, PathBuf)> = (0..RING_FILES)
        .filter_map(|n| {
            let p = dir.join(format!("{CAPTURE_FILE}{n}"));
            // `symlink_metadata`: a planted symlink is skipped, never followed.
            let md = std::fs::symlink_metadata(&p).ok()?;
            md.is_file()
                .then(|| (md.modified().unwrap_or(std::time::UNIX_EPOCH), n, p))
        })
        .collect();
    found.sort();
    found.into_iter().map(|(_, _, p)| p).collect()
}

/// The ring may have wrapped and overwritten its first packets: every file
/// of the ring exists, or its oldest is not `capture.pcap0`. File names and
/// times cannot tell more: in the second and later rounds the files are in
/// name order again while the last one is written.
pub fn ring_may_have_wrapped(files: &[PathBuf]) -> bool {
    let first = format!("{CAPTURE_FILE}0");
    files.len() >= RING_FILES as usize
        || (files.len() >= 2
            && files[0].file_name().and_then(|n| n.to_str()) != Some(first.as_str()))
}

/// The note for a capture that filled more than one file of the ring, if
/// any: `files` is [`rotated_files`]' answer.
pub fn rollover_note(files: &[PathBuf]) -> Option<String> {
    if files.len() < 2 {
        return None;
    }
    Some(if ring_may_have_wrapped(files) {
        "packet capture filled its ring; the oldest packets may have been overwritten".to_string()
    } else {
        format!("packet capture rolled over into {} files", files.len())
    })
}

/// Packets tcpdump reported as dropped by the kernel in its log text
/// (`N packets dropped by kernel`, one line per tcpdump that exited).
pub fn kernel_drops(log: &str) -> u64 {
    log.lines()
        .filter_map(|l| l.trim().strip_suffix(" packets dropped by kernel"))
        .filter_map(|n| n.trim().parse::<u64>().ok())
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcpdump_is_looked_up_only_in_system_dirs() {
        assert_eq!(
            crate::sandbox::runner::SYSTEM_PATH,
            "/usr/sbin:/usr/bin:/sbin:/bin"
        );
        let dir = std::env::temp_dir().join(format!("fuuin-pcap-path-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("tcpdump"), b"").unwrap();
        let planted = dir.to_str().unwrap();
        assert!(tool_in(planted, "tcpdump"));
        assert!(tool_in(&format!("/nonexistent:{planted}"), "tcpdump"));
        // The fixed list never contains the planted directory, whatever
        // the inherited PATH holds.
        assert!(!std::env::split_paths(crate::sandbox::runner::SYSTEM_PATH).any(|d| d == dir));
        assert!(!tool_in(
            crate::sandbox::runner::SYSTEM_PATH,
            "fuuin-no-such-tool"
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tcpdump_args_exact() {
        let expect = |who: &str| {
            [
                "-i",
                "fc-tap-ab12",
                "-U",
                "-Z",
                who,
                "-s",
                "0",
                "-C",
                "512",
                "-W",
                "4",
                "-w",
                "/var/lib/fuuin/sessions/x/capture.pcap",
            ]
            .map(String::from)
            .to_vec()
        };
        let file = Path::new("/var/lib/fuuin/sessions/x/capture.pcap");
        assert_eq!(tcpdump_args("fc-tap-ab12", file, "root"), expect("root"));
        assert_eq!(tcpdump_args("fc-tap-ab12", file, "alice"), expect("alice"));
    }

    #[test]
    fn user_name_of_root_and_of_nobody_known() {
        assert_eq!(user_name(0).as_deref(), Some("root"));
        assert_eq!(user_name(u32::MAX - 7), None);
    }

    fn names(files: &[PathBuf]) -> Vec<String> {
        files
            .iter()
            .map(|p| p.file_name().unwrap().to_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn rotated_files_oldest_first() {
        let dir = std::env::temp_dir().join(format!("fuuin-rot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(rotated_files(&dir).is_empty());
        let t = std::time::SystemTime::now();
        let put = |n: &str, age: u64| {
            std::fs::write(dir.join(n), b"").unwrap();
            std::fs::File::options()
                .write(true)
                .open(dir.join(n))
                .unwrap()
                .set_modified(t - std::time::Duration::from_secs(age))
                .unwrap();
        };
        // Not part of the ring: ignored.
        put("capture.pcap", 100);
        put("capture.pcap4", 100);
        put("capture.pcap0", 30);
        assert_eq!(names(&rotated_files(&dir)), ["capture.pcap0"]);
        assert_eq!(rollover_note(&rotated_files(&dir)), None);
        put("capture.pcap1", 20);
        assert_eq!(
            names(&rotated_files(&dir)),
            ["capture.pcap0", "capture.pcap1"]
        );
        assert_eq!(
            rollover_note(&rotated_files(&dir)).as_deref(),
            Some("packet capture rolled over into 2 files")
        );
        // The ring wrapped: 0 was rewritten after 3.
        put("capture.pcap2", 15);
        put("capture.pcap3", 10);
        put("capture.pcap0", 5);
        assert_eq!(
            names(&rotated_files(&dir)),
            [
                "capture.pcap1",
                "capture.pcap2",
                "capture.pcap3",
                "capture.pcap0"
            ]
        );
        assert_eq!(
            rollover_note(&rotated_files(&dir)).as_deref(),
            Some("packet capture filled its ring; the oldest packets may have been overwritten")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn head_args_exact() {
        let args = head_args("fc-tap-ab12", Path::new("/s/x/capture-head.pcap"), "alice");
        assert_eq!(
            args,
            [
                "-i",
                "fc-tap-ab12",
                "-U",
                "-Z",
                "alice",
                "-s",
                "1600",
                "-c",
                "100000",
                "-w",
                "/s/x/capture-head.pcap",
                HEAD_FILTER,
            ]
            .map(String::from)
        );
    }

    #[test]
    fn ring_may_have_wrapped_when_full_or_out_of_order() {
        let p = |n: u32| PathBuf::from(format!("/d/{CAPTURE_FILE}{n}"));
        assert!(!ring_may_have_wrapped(&[p(0)]));
        assert!(!ring_may_have_wrapped(&[p(0), p(1), p(2)]));
        assert!(ring_may_have_wrapped(&[p(1), p(2), p(3), p(0)]));
        assert!(ring_may_have_wrapped(&[p(2), p(0), p(1)]));
        // Second round, while capture.pcap3 is written again: name order.
        assert!(ring_may_have_wrapped(&[p(0), p(1), p(2), p(3)]));
    }

    #[test]
    fn kernel_drops_are_summed_from_the_log() {
        let log = "tcpdump: listening on fc-x\n12 packets captured\n14 packets received by filter\n2 packets dropped by kernel\n5 packets captured\n0 packets dropped by kernel\n";
        assert_eq!(kernel_drops(log), 2);
        assert_eq!(
            kernel_drops("7 packets dropped by kernel\n3 packets dropped by kernel"),
            10
        );
        assert_eq!(kernel_drops(""), 0);
    }
}
