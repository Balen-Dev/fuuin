//! End to end on the Mac: `fuuin --sandbox` drives Lima, boots a MicroVM,
//! bridges the console, detaches, and leaves nothing behind. `#[ignore]`d.
//!
//! Needs the `fuuin` Lima VM set up by `scripts/install-macos.sh` (running or
//! stopped), with the runner installed from this same source and the guest
//! assets in the runner's cache dir (`/var/cache/fuuin`). Run:
//!   cargo test --test sandbox_e2e -- --ignored --nocapture
//!
//! The front runs under a pseudo-terminal (`forkpty`) so the session sees a
//! real TTY end to end: front, `limactl shell`, ssh, sudo, runner, bridge.

#![cfg(target_os = "macos")]

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// A 166-byte static aarch64 ELF: write(1, "sample-ran-ok\n", 14); exit(0).
fn tiny_elf() -> Vec<u8> {
    const MSG: &[u8] = b"sample-ran-ok\n";
    let code: [u32; 8] = [
        0xd280_0020,                             // movz x0, #1
        0x1000_00e1,                             // adr  x1, msg (+28)
        0xd280_0002 | ((MSG.len() as u32) << 5), // movz x2, #len
        0xd280_0808,                             // movz x8, #64 (write)
        0xd400_0001,                             // svc  #0
        0xd280_0000,                             // movz x0, #0
        0xd280_0ba8,                             // movz x8, #93 (exit)
        0xd400_0001,                             // svc  #0
    ];
    let base: u64 = 0x40_0000;
    let entry_off: u64 = 64 + 56;
    let total = entry_off + 32 + MSG.len() as u64;
    let mut e = Vec::new();
    e.extend_from_slice(b"\x7fELF\x02\x01\x01\0");
    e.extend_from_slice(&[0; 8]);
    e.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    e.extend_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    e.extend_from_slice(&1u32.to_le_bytes());
    e.extend_from_slice(&(base + entry_off).to_le_bytes()); // e_entry
    e.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
    e.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
    e.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    e.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    e.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
    e.extend_from_slice(&1u16.to_le_bytes()); // e_phnum
    e.extend_from_slice(&[0; 6]); // shentsize, shnum, shstrndx
    // PT_LOAD, R+X, whole file
    e.extend_from_slice(&1u32.to_le_bytes());
    e.extend_from_slice(&5u32.to_le_bytes());
    e.extend_from_slice(&0u64.to_le_bytes());
    e.extend_from_slice(&base.to_le_bytes());
    e.extend_from_slice(&base.to_le_bytes());
    e.extend_from_slice(&total.to_le_bytes());
    e.extend_from_slice(&total.to_le_bytes());
    e.extend_from_slice(&0x1000u64.to_le_bytes());
    for w in code {
        e.extend_from_slice(&w.to_le_bytes());
    }
    e.extend_from_slice(MSG);
    assert_eq!(e.len() as u64, total);
    e
}

/// A child process attached to the slave side of a fresh pty.
struct PtyChild {
    pid: libc::pid_t,
    master: libc::c_int,
    log: Vec<u8>,
    status: Option<libc::c_int>,
}

impl PtyChild {
    /// Spawns `program` with `env` set and the variables in `unset` removed.
    fn spawn(program: &Path, args: &[&str], env: &[(&str, &str)], unset: &[&str]) -> PtyChild {
        let prog = CString::new(program.as_os_str().as_bytes()).unwrap();
        let mut argv: Vec<CString> = vec![prog.clone()];
        argv.extend(args.iter().map(|a| CString::new(*a).unwrap()));
        let mut argv_p: Vec<*const libc::c_char> = argv.iter().map(|c| c.as_ptr()).collect();
        argv_p.push(std::ptr::null());
        let envs: Vec<(CString, CString)> = env
            .iter()
            .map(|(k, v)| (CString::new(*k).unwrap(), CString::new(*v).unwrap()))
            .collect();
        let unset: Vec<CString> = unset.iter().map(|k| CString::new(*k).unwrap()).collect();

        let mut ws = libc::winsize {
            ws_row: 40,
            ws_col: 120,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let mut master: libc::c_int = -1;
        // SAFETY: forkpty with a valid winsize; the child only calls
        // async-signal-safe functions (setenv is fine in a fresh
        // single-threaded image for our purposes) before execv.
        let pid = unsafe {
            libc::forkpty(
                &mut master,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut ws,
            )
        };
        assert!(
            pid >= 0,
            "forkpty failed: {}",
            std::io::Error::last_os_error()
        );
        if pid == 0 {
            unsafe {
                for (k, v) in &envs {
                    libc::setenv(k.as_ptr(), v.as_ptr(), 1);
                }
                for k in &unset {
                    libc::unsetenv(k.as_ptr());
                }
                libc::execv(prog.as_ptr(), argv_p.as_ptr());
                libc::_exit(127);
            }
        }
        PtyChild {
            pid,
            master,
            log: Vec::new(),
            status: None,
        }
    }

    /// Reads what is available within `timeout`; reaps the child on EOF.
    fn pump(&mut self, timeout: Duration) {
        let mut pfd = libc::pollfd {
            fd: self.master,
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = timeout.as_millis() as libc::c_int;
        // SAFETY: one valid pollfd.
        let n = unsafe { libc::poll(&mut pfd, 1, ms) };
        if n > 0 {
            let mut buf = [0u8; 4096];
            // SAFETY: reading into a stack buffer of the given length.
            let r = unsafe { libc::read(self.master, buf.as_mut_ptr().cast(), buf.len()) };
            if r > 0 {
                self.log.extend_from_slice(&buf[..r as usize]);
            }
        }
        self.try_reap();
    }

    fn try_reap(&mut self) {
        if self.status.is_some() {
            return;
        }
        let mut st: libc::c_int = 0;
        // SAFETY: waitpid on our own child, non-blocking.
        let r = unsafe { libc::waitpid(self.pid, &mut st, libc::WNOHANG) };
        if r == self.pid {
            self.status = Some(st);
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.log).into_owned()
    }

    fn wait_for(&mut self, what: &str, after: usize, timeout: Duration) -> usize {
        let deadline = Instant::now() + timeout;
        loop {
            let t = self.text();
            if let Some(i) = t.get(after..).and_then(|s| s.find(what)) {
                return after + i + what.len();
            }
            assert!(
                Instant::now() < deadline && self.status.is_none(),
                "did not see {what:?} (status {:?}); transcript:\n{}",
                self.status,
                strip_ansi(&t)
            );
            self.pump(Duration::from_millis(200));
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        // SAFETY: writing a byte slice to our pty master.
        let n = unsafe { libc::write(self.master, bytes.as_ptr().cast(), bytes.len()) };
        assert_eq!(n as usize, bytes.len());
    }

    fn wait_exit(&mut self, timeout: Duration) -> libc::c_int {
        let deadline = Instant::now() + timeout;
        while self.status.is_none() {
            assert!(
                Instant::now() < deadline,
                "front did not exit; transcript:\n{}",
                strip_ansi(&self.text())
            );
            self.pump(Duration::from_millis(200));
        }
        // Drain whatever is left after the exit.
        for _ in 0..10 {
            self.pump(Duration::from_millis(50));
        }
        let st = self.status.unwrap();
        assert!(libc::WIFEXITED(st), "front did not exit normally: {st}");
        libc::WEXITSTATUS(st)
    }
}

impl Drop for PtyChild {
    fn drop(&mut self) {
        if self.status.is_none() {
            // SAFETY: signalling and reaping our own child.
            unsafe {
                libc::kill(self.pid, libc::SIGTERM);
                let mut st = 0;
                libc::waitpid(self.pid, &mut st, 0);
            }
        }
        // SAFETY: closing the fd we own.
        unsafe { libc::close(self.master) };
    }
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\x1b' {
            if it.peek() == Some(&'[') {
                it.next();
                for d in it.by_ref() {
                    if ('@'..='~').contains(&d) {
                        break;
                    }
                }
            }
            continue;
        }
        if c != '\r' {
            out.push(c);
        }
    }
    out
}

fn in_vm(script: &str) -> String {
    let out = Command::new("limactl")
        .args(["shell", "--workdir", "/", "fuuin", "--", "sh", "-c", script])
        .output()
        .expect("limactl shell");
    assert!(out.status.success(), "{script}: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn scratch() -> PathBuf {
    let d = std::env::temp_dir().join(format!("fuuin-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
#[ignore = "needs the fuuin Lima VM, KVM and the runner installed; see module docs"]
fn sandbox_end_to_end_no_net() {
    let dir = scratch();
    let sample = dir.join("hello-elf");
    std::fs::write(&sample, tiny_elf()).unwrap();

    let mut front = PtyChild::spawn(
        Path::new(env!("CARGO_BIN_EXE_fuuin")),
        &[
            "--sandbox",
            sample.to_str().unwrap(),
            "--no-net",
            "--root-password",
            "e2e-root-pw",
            "--hostname",
            "web-07",
        ],
        &[("FUUIN_PLAIN", "1")],
        &[],
    );

    let at = front.wait_for("Ctrl-]", 0, Duration::from_secs(240));
    let at = front.wait_for("web-07:~$ ", at, Duration::from_secs(120));
    front.send(b"/sample/hello-elf; echo E2E-$((6*7))\r");
    let at = front.wait_for("sample-ran-ok", at, Duration::from_secs(30));
    let at = front.wait_for("E2E-42", at, Duration::from_secs(30));
    front.send(b"\x1d\x1d\x1d");
    let code = front.wait_exit(Duration::from_secs(60));
    let transcript = strip_ansi(&front.text());
    println!("----- transcript -----\n{transcript}\n----- end -----");
    let _ = at;

    assert_eq!(code, 0, "front exit code");
    // Quiet by default: a spinner line instead of the kernel's boot log.
    assert!(transcript.contains("Booting guest"), "boot spinner line");
    assert!(
        !transcript.contains("Booting Linux"),
        "kernel log shown without --verbose"
    );
    assert!(
        transcript.contains("(automatic login)"),
        "login line hidden"
    );
    assert!(transcript.contains("Detached from the guest console."));
    assert!(transcript.contains("Session ended"), "teardown panel");
    assert!(transcript.contains("never uploaded"));
    assert!(transcript.contains("limactl stop fuuin"), "stop hint");
    assert!(!transcript.contains("e2e-root-pw"), "password echoed");
    assert_no_leftovers();

    // The same run in guided mode: FUUIN_PLAIN unset, so the rail is drawn.
    let mut front = PtyChild::spawn(
        Path::new(env!("CARGO_BIN_EXE_fuuin")),
        &[
            "--sandbox",
            sample.to_str().unwrap(),
            "--no-net",
            "--root-password",
            "x",
        ],
        &[("TERM", "xterm-256color")],
        &["FUUIN_PLAIN", "NO_COLOR"],
    );
    let at = front.wait_for("Settings", 0, Duration::from_secs(60));
    front.send(b"\r"); // Use defaults
    let at = front.wait_for("Booting guest", at, Duration::from_secs(240));
    let at = front.wait_for(":~$ ", at, Duration::from_secs(120));
    front.send(b"\x1d\x1d\x1d");
    let at = front.wait_for("What next?", at, Duration::from_secs(60));
    // Let the prompt finish drawing before Esc, so it is not read as part
    // of an escape sequence.
    for _ in 0..5 {
        front.pump(Duration::from_millis(100));
    }
    front.send(b"\x1b");
    let code = front.wait_exit(Duration::from_secs(30));
    let transcript = strip_ansi(&front.text());
    println!("----- rail transcript -----\n{transcript}\n----- end -----");
    let _ = at;

    assert_eq!(code, 0, "guided front exit code");
    assert!(transcript.contains("◇  Which file?"), "prefilled file step");
    assert!(transcript.contains("✓ Booting guest"), "boot phase line");
    assert!(transcript.contains("Sandbox session ended"), "end header");
    assert!(transcript.contains("└  done"), "outro");
    assert!(
        !transcript.contains("Booting Linux"),
        "kernel log shown without --verbose"
    );
    assert_no_leftovers();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Nothing of a session is left in the VM: mounts, session dirs, VMM
/// processes or shared memory.
fn assert_no_leftovers() {
    let left = in_vm(
        "echo mounts:; grep /run/fuuin /proc/mounts || true; \
         echo sessions:; sudo ls -A /run/fuuin 2>/dev/null || true; \
         echo procs:; pgrep -a 'firecracker|jailer' || true; \
         echo shm:; ls -A /dev/shm | grep '^fuuin-' || true; \
         echo end",
    );
    println!("----- post-run checks -----\n{left}----- end -----");
    assert_eq!(
        left.split_whitespace().collect::<Vec<_>>(),
        ["mounts:", "sessions:", "procs:", "shm:", "end"],
        "leftovers in the VM"
    );
}
