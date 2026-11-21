//! The session's packet capture: `tcpdump` on the guest's tap, written
//! into the evidence folder as a ring of [`RING_FILES`] files of 512 MB
//! (`capture.pcap0` … `capture.pcap3`; once all are full the oldest is
//! overwritten).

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

/// Whether `tcpdump` is on `PATH`.
pub fn tcpdump_available() -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| dir.join("tcpdump").is_file())
}

/// A running `tcpdump`. Dropping it without [`Capture::stop`] kills it.
#[derive(Debug)]
pub struct Capture {
    child: Child,
    file: PathBuf,
}

/// Starts `tcpdump` on `tap` writing the ring at `file` as `run_as`, with
/// its stdout and stderr going to `log`. Fails if it is gone 200 ms later
/// (no such interface, unwritable file).
pub fn start(tap: &str, file: &Path, run_as: &str, log: File) -> io::Result<Capture> {
    let child = Command::new("tcpdump")
        .args(tcpdump_args(tap, file, run_as))
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()?;
    let mut c = Capture {
        child,
        file: file.to_path_buf(),
    };
    sleep(Duration::from_millis(200));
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

    /// SIGINT (tcpdump flushes and exits), up to 5 s, then SIGKILL.
    pub fn stop(mut self) -> io::Result<ExitStatus> {
        if let Some(status) = self.child.try_wait()? {
            return Ok(status);
        }
        signal(&self.child, libc::SIGINT);
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            sleep(Duration::from_millis(50));
        }
        self.child.kill()?;
        self.child.wait()
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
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

/// The note for a capture that filled more than one file of the ring, if
/// any: `files` is [`rotated_files`]' answer. The ring wrapped (its oldest
/// packets were overwritten) when the oldest file is not `capture.pcap0`.
pub fn rollover_note(files: &[PathBuf]) -> Option<String> {
    if files.len() < 2 {
        return None;
    }
    let first = format!("{CAPTURE_FILE}0");
    let wrapped = files[0].file_name().and_then(|n| n.to_str()) != Some(first.as_str());
    Some(if wrapped {
        "packet capture rolled over; oldest packets were overwritten".to_string()
    } else {
        format!("packet capture rolled over into {} files", files.len())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
            Some("packet capture rolled over; oldest packets were overwritten")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
