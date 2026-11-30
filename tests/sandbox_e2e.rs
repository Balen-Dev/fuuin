//! End to end: `fuuin --sandbox` boots a MicroVM (through Lima on the Mac,
//! under `sudo` on Linux), bridges the console, ends the session, saves its
//! evidence folder, and leaves nothing behind on the Linux host. `#[ignore]`d.
//! Runs on either guest architecture: the sample binary and the expected
//! syscall number and kernel map name follow the host (`tests/common/mod.rs`).
//!
//! Runs: plain and guided sessions that detach (expected end, exit 0), and a
//! plain one with `--memory-check end`; one where the analyst powers the guest
//! off (expected, exit 0), and the same with `--memory-check end`; one where
//! Firecracker is killed from inside the VM (unexpected, exit 3). Each run
//! sets `FUUIN_HOME` to a fresh temporary folder, removed afterwards, so
//! `~/.config/fuuin` is never touched. The tests take a lock and run one at
//! a time: they share the VM, and one of them kills Firecracker there.
//!
//! A plain detach run with the development guest image checks the guest
//! helper end to end: `processes.jsonl` has the sample's start,
//! `file_events.jsonl` a file the console created, and `guest.json` a
//! connected, untampered channel, the guest's kallsyms matching the
//! built-in map, and a sync at detach; `syscalls.jsonl` has the sample's
//! `execve` from kernel audit, with no syscall loss in the guest. A memory-check run where the guest
//! powers itself off (a line that is not a typed shutdown command) checks
//! the helper's shutdown request: a `guest_shutdown` checkpoint, recorded in
//! `memory.json` and `guest.json`.
//!
//! Every run also checks the derived report: `report.json` has a verdict band
//! and all twenty-eight signs, and `report.html` names the session folder. The
//! memory-check runs expect `kernel_modified` and `helper_died` clear (the
//! detach checkpoint resets the guest channel after the sync, and a guest
//! shutdown closes it: neither is a death); the killed run expects
//! `unexpected_end` fired. The guest-helper run expects the guest signs
//! `spawned_shell`, `kallsyms_mismatch`, `helper_died`, `audit_tampered` and
//! `trace_gaps` clear, and `report.html` to embed a trace row whose `exe` is
//! the sample. The `helper_died` checks in the memory-check detach run (in
//! `sandbox_end_to_end_no_net`) and the memory-check shutdown run need the
//! helper image too, as the guest-helper run does: a rootfs without the
//! helper gives `absent`, so the sign is `noted`.
//!
//! Needs the `fuuin` Lima VM set up by `scripts/install-macos.sh` (running or
//! stopped), with the runner and `tcpdump` installed from this same source and
//! the guest assets in the VM's cache dir (`/var/cache/fuuin` inside the VM;
//! on macOS the guest images never leave the VM). Run:
//!   cargo test --test sandbox_e2e -- --ignored --nocapture
//!
//! The kernel symbol map is compiled into the binary, so the memory-check
//! runs always get a real verdict; `memory.json` names the map in `symbols`.
//! For an offline VM, put the three downloaded artifacts (kernel, rootfs,
//! persona pack) in a directory inside the VM and run with its path in the
//! environment, which the front passes on to the runner:
//!   FUUIN_ASSET_DIR=/path/in/the/vm cargo test --test sandbox_e2e -- --ignored --nocapture
//!
//! The guest helper ships in a rootfs newer than the published one: until
//! it is released, build it (`guest/build-rootfs.sh`), copy it with the
//! kernel and persona pack into that directory, and pass its SHA-256 too
//! (the runs then carry the `development guest image` note):
//!   FUUIN_ASSET_DIR=/path/in/the/vm FUUIN_DEV_ROOTFS_SHA256=<sha256> \
//!     cargo test --test sandbox_e2e -- --ignored --nocapture
//!
//! On Linux the same tests run natively: the Linux host is the machine
//! itself, `on_host` runs its scripts with a local shell, and `sudo` must
//! not prompt (run `sudo -v` first, or use a passwordless sudo as on CI).
//! `scripts/run-sandbox-tests.sh` runs them with the right environment.
//!
//! The front runs under a pseudo-terminal (`forkpty`) so the session sees a
//! real TTY end to end: front, `limactl shell`, ssh, sudo, runner, bridge.

#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde_json::Value;

mod common;
use common::{EXECVE_NR, MAP_NAME, tiny_elf};

#[test]
fn tiny_elf_is_a_static_elf_of_this_architecture() {
    common::assert_tiny_elf_is_native();
}

/// The 32-bit sample of the i386 test is what its comment says.
#[test]
fn i386_sample_is_a_32_bit_elf() {
    common::assert_tiny_elf_i386();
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
        // single-threaded image for our purposes) before execv. The raw
        // pointer suits both libc signatures (`*mut` on macOS, `*const` on
        // Linux).
        let pid = unsafe {
            libc::forkpty(
                &mut master,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw mut ws,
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

/// Runs `script` on the Linux host: inside the Lima VM on the Mac, with a
/// local shell on Linux (the scripts use `sudo` for the root parts).
fn on_host(script: &str) -> String {
    let out = if cfg!(target_os = "macos") {
        Command::new("limactl")
            .args(["shell", "--workdir", "/", "fuuin", "--", "sh", "-c", script])
            .output()
            .expect("limactl shell")
    } else {
        Command::new("sh")
            .args(["-c", script])
            .current_dir("/")
            .output()
            .expect("sh -c")
    };
    assert!(out.status.success(), "{script}: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// One session on the Linux host at a time (see the module docs).
static VM: Mutex<()> = Mutex::new(());

fn vm_lock() -> MutexGuard<'static, ()> {
    VM.lock().unwrap_or_else(|e| e.into_inner())
}

/// A temporary folder for one test, removed when dropped. A failing test
/// keeps it, so its session evidence can be read afterwards.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Scratch {
        let d = std::env::temp_dir().join(format!("fuuin-e2e-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Scratch(d)
    }

    /// The sample, written into this folder.
    fn sample(&self) -> PathBuf {
        let sample = self.0.join("hello-elf");
        std::fs::write(&sample, tiny_elf()).unwrap();
        sample
    }

    /// A fresh, empty `FUUIN_HOME` for one run.
    fn home(&self, run: &str) -> PathBuf {
        let h = self.0.join(format!("home-{run}"));
        std::fs::create_dir_all(&h).unwrap();
        h
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("kept the failed test's folder: {}", self.0.display());
            return;
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fuuin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_fuuin"))
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// `FUUIN_ASSET_DIR` and `FUUIN_DEV_ROOTFS_SHA256` from the test's own
/// environment, to pass on to the front (see the module docs).
fn asset_env() -> Vec<(&'static str, String)> {
    ["FUUIN_ASSET_DIR", "FUUIN_DEV_ROOTFS_SHA256"]
        .into_iter()
        .filter_map(|k| std::env::var(k).ok().map(|v| (k, v)))
        .collect()
}

/// A plain-mode sandbox run of `sample` with `home` as `FUUIN_HOME`; the
/// asset variables are passed on.
fn spawn_plain(sample: &Path, home: &Path) -> PtyChild {
    let assets = asset_env();
    let mut env = vec![("FUUIN_PLAIN", "1"), ("FUUIN_HOME", s(home))];
    env.extend(assets.iter().map(|(k, v)| (*k, v.as_str())));
    PtyChild::spawn(
        fuuin(),
        &[
            "--sandbox",
            s(sample),
            "--no-net",
            "--root-password",
            "e2e-root-pw",
            "--hostname",
            "web-07",
        ],
        &env,
        &[],
    )
}

/// A plain-mode run with `--memory-check end`; the asset variables are
/// passed on.
fn spawn_memory(sample: &Path, home: &Path) -> PtyChild {
    let assets = asset_env();
    let mut env = vec![("FUUIN_PLAIN", "1"), ("FUUIN_HOME", s(home))];
    env.extend(assets.iter().map(|(k, v)| (*k, v.as_str())));
    PtyChild::spawn(
        fuuin(),
        &[
            "--sandbox",
            s(sample),
            "--no-net",
            "--root-password",
            "e2e-root-pw",
            "--hostname",
            "web-07",
            "--memory-check",
            "end",
        ],
        &env,
        &[],
    )
}

/// Checks `memory.json` of a session run with `--memory-check end` and
/// returns its checkpoints.
fn assert_memory_json(session: &Path) -> Vec<Value> {
    let mem = read_json(&session.join("memory.json"));
    assert_eq!(mem["mode"], "end", "memory.json mode");
    assert_eq!(mem["final_check"], "done", "memory.json final_check");
    let cps = mem["checkpoints"].as_array().expect("checkpoints").clone();
    assert!(cps.len() >= 2, "login and final checkpoints: {cps:?}");
    for c in &cps {
        let trigger = c["trigger"].as_str().expect("trigger");
        assert!(
            ["login", "interval", "detach", "shutdown", "guest_shutdown"].contains(&trigger),
            "trigger {trigger}"
        );
    }
    assert_eq!(cps[0]["trigger"], "login", "first checkpoint");
    assert_eq!(mem["tracking_gap"], false, "memory.json tracking_gap");
    assert!(mem.get("skipped").is_none(), "memory check skipped: {mem}");
    // Both the login and the final checkpoint must have been analysed: a
    // memory check that never ran cannot pass.
    let first = &cps[0];
    assert!(
        first["skipped"].is_null(),
        "login checkpoint skipped: {first}"
    );
    let last = cps.last().unwrap();
    assert!(
        last["skipped"].is_null(),
        "final checkpoint skipped: {last}"
    );
    // The embedded symbol map classifies the findings: a clean session is clean.
    let symbols = mem["symbols"].as_str().expect("memory.json symbols");
    assert!(
        symbols.starts_with(&format!("{MAP_NAME} sha256=")),
        "symbols: {symbols}"
    );
    assert_eq!(last["kernel_modified"], false, "kernel_modified: {last}");
    cps
}

fn read_json(path: &Path) -> Value {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn read_text(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    String::from_utf8_lossy(&bytes).into_owned()
}

/// The commands logged in `commands.jsonl`; every line must be JSON.
fn logged_commands(session: &Path) -> Vec<String> {
    read_text(&session.join("commands.jsonl"))
        .lines()
        .map(|l| {
            serde_json::from_str::<Value>(l)
                .unwrap_or_else(|e| panic!("commands.jsonl line {l:?}: {e}"))
        })
        .filter_map(|v| v["cmd"].as_str().map(str::to_owned))
        .collect()
}

/// The one session folder a run left under `<home>/sessions`, checked for
/// what every session must hold. Returns the folder and its `meta.json`.
fn the_session(home: &Path) -> (PathBuf, Value) {
    let root = home.join("sessions");
    let mut names: Vec<String> = std::fs::read_dir(&root)
        .unwrap_or_else(|e| panic!("{}: {e}", root.display()))
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names.len(), 1, "exactly one session folder: {names:?}");
    let name = &names[0];
    assert!(name.starts_with("fuuin_hello-elf_"), "folder name {name}");
    assert!(!name.ends_with(".partial"), "export not finished: {name}");
    let dir = root.join(name);
    println!("----- session folder: {} -----", dir.display());
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700, "session folder mode");

    let sample = tiny_elf();
    let mut files: Vec<String> = Vec::new();
    for e in std::fs::read_dir(&dir).unwrap() {
        let e = e.unwrap();
        let f = e.file_name().to_string_lossy().into_owned();
        assert!(e.file_type().unwrap().is_file(), "{f} is not a plain file");
        assert_eq!(mode(&e.path()), 0o600, "{f} mode");
        assert_ne!(
            std::fs::read(e.path()).unwrap(),
            sample,
            "{f} is the sample"
        );
        files.push(f);
    }
    files.sort();
    println!("files: {files:?}");
    for f in [
        "console.log",
        "commands.jsonl",
        "capture.pcap0",
        "dns.json",
        "connections.json",
        "filesystem.json",
        "guest.json",
        "meta.json",
        "report.html",
        "report.json",
    ] {
        assert!(files.iter().any(|x| x == f), "{f} missing: {files:?}");
    }
    assert!(!files.iter().any(|f| f.ends_with(".lock")), "lock exported");

    logged_commands(&dir);
    let pcap = std::fs::read(dir.join("capture.pcap0")).unwrap();
    assert!(pcap.len() >= 24, "pcap header: {} bytes", pcap.len());
    let magic = u32::from_le_bytes(pcap[..4].try_into().unwrap());
    assert!(
        [0xa1b2_c3d4, 0xd4c3_b2a1, 0xa1b2_3c4d, 0x4d3c_b2a1].contains(&magic),
        "pcap magic {magic:#x}"
    );
    assert!(
        read_json(&dir.join("dns.json"))["queries"].is_array(),
        "dns.json queries"
    );
    assert!(
        read_json(&dir.join("connections.json"))["connections"].is_array(),
        "connections.json connections"
    );
    assert!(
        read_json(&dir.join("filesystem.json"))["summary"].is_object(),
        "filesystem.json summary"
    );

    let meta = read_json(&dir.join("meta.json"));
    let listed = meta["files"].as_object().expect("meta.json files");
    assert!(!listed.is_empty(), "meta.json lists no files");
    for (f, info) in listed {
        let source = if GUEST_FILES.contains(&f.as_str()) {
            "guest-reported"
        } else {
            "host-observed"
        };
        assert_eq!(info["source"], source, "{f} source");
        assert!(
            ["text", "jsonl", "json", "pcap"].contains(&info["format"].as_str().unwrap_or("")),
            "{f} format {}",
            info["format"]
        );
        assert!(dir.join(f).is_file(), "{f} listed but not exported");
    }

    let report = read_json(&dir.join("report.json"));
    let band = report["verdict"]["band"].as_str().unwrap_or("");
    assert!(
        ["none", "low", "medium", "high", "critical", "inconclusive"].contains(&band),
        "report.json verdict.band {}",
        report["verdict"]["band"]
    );
    let signs = report["signs"].as_array().expect("report.json signs");
    assert_eq!(signs.len(), 28, "report.json signs");
    println!("verdict: {}", report["verdict"]["summary"]);
    assert!(
        read_text(&dir.join("report.html")).contains(name.as_str()),
        "report.html names the session folder {name}"
    );
    (dir, meta)
}

/// Files written from what the guest helper reported (`guest-reported`).
const GUEST_FILES: [&str; 5] = [
    "processes.jsonl",
    "file_events.jsonl",
    "syscalls.jsonl",
    "kallsyms.txt",
    "guest.json",
];

/// The lines of a JSONL file; every line must be JSON.
fn jsonl(path: &Path) -> Vec<Value> {
    read_text(path)
        .lines()
        .map(|l| {
            serde_json::from_str::<Value>(l)
                .unwrap_or_else(|e| panic!("{} line {l:?}: {e}", path.display()))
        })
        .collect()
}

/// The `status` of the sign `id` in the session's `report.json`.
fn sign_status(session: &Path, id: &str) -> String {
    let report = read_json(&session.join("report.json"));
    let signs = report["signs"].as_array().expect("report.json signs");
    let sign = signs
        .iter()
        .find(|s| s["id"] == id)
        .unwrap_or_else(|| panic!("no sign {id} in report.json"));
    sign["status"].as_str().unwrap_or("").to_owned()
}

/// `meta.json`'s `end.reason` and `end.unexpected`.
fn end_of(meta: &Value) -> (&str, bool) {
    let end = &meta["end"];
    (
        end["reason"].as_str().expect("end.reason"),
        end["unexpected"].as_bool().expect("end.unexpected"),
    )
}

#[test]
#[ignore = "needs KVM, Firecracker and the guest assets (the Lima VM on the Mac); see module docs"]
fn sandbox_end_to_end_no_net() {
    let _vm = vm_lock();
    let scratch = Scratch::new("detach");
    let sample = scratch.sample();
    let home = scratch.home("plain");

    let mut front = spawn_plain(&sample, &home);
    let at = front.wait_for("Ctrl-]", 0, Duration::from_secs(240));
    let at = front.wait_for("web-07:~$ ", at, Duration::from_secs(120));
    front.send(b"/sample/hello-elf; echo E2E-$((6*7))\r");
    let at = front.wait_for("sample-ran-ok", at, Duration::from_secs(30));
    let at = front.wait_for("E2E-42", at, Duration::from_secs(30));
    front.send(b"\x1d\x1d\x1d");
    let code = front.wait_exit(Duration::from_secs(120));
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
    assert!(
        transcript.contains("Evidence from the session was saved to"),
        "saved-folder line"
    );
    if cfg!(target_os = "macos") {
        assert!(transcript.contains("limactl stop fuuin"), "stop hint");
    }
    assert!(!transcript.contains("e2e-root-pw"), "password echoed");
    assert_no_leftovers();

    let (session, meta) = the_session(&home);
    assert!(
        read_text(&session.join("console.log")).contains("sample-ran-ok"),
        "console.log has the sample's output"
    );
    let cmds = logged_commands(&session);
    assert!(
        cmds.iter().any(|c| c.contains("/sample/hello-elf")),
        "commands.jsonl has the sample's command: {cmds:?}"
    );
    assert_eq!(end_of(&meta), ("detached", false), "meta.json end");
    for f in ["console.log", "commands.jsonl", "meta.json"] {
        assert!(
            !read_text(&session.join(f)).contains("e2e-root-pw"),
            "password in {f}"
        );
    }

    // The flags find the same folder through FUUIN_HOME.
    let out = Command::new(fuuin())
        .arg("--sessions")
        .env("FUUIN_HOME", &home)
        .output()
        .expect("fuuin --sessions");
    assert!(out.status.success(), "--sessions: {out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .collect::<Vec<_>>(),
        [s(&session)],
        "--sessions output"
    );
    let out = Command::new(fuuin())
        .arg("--session-dir")
        .env("FUUIN_HOME", &home)
        .output()
        .expect("fuuin --session-dir");
    assert!(out.status.success(), "--session-dir: {out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim_end(),
        s(&home.join("sessions")),
        "--session-dir output"
    );

    // The same run in guided mode: FUUIN_PLAIN unset, so the rail is drawn.
    let home = scratch.home("guided");
    let mut front = PtyChild::spawn(
        fuuin(),
        &["--sandbox", s(&sample), "--no-net", "--root-password", "x"],
        &[("TERM", "xterm-256color"), ("FUUIN_HOME", s(&home))],
        &["FUUIN_PLAIN", "NO_COLOR"],
    );
    let at = front.wait_for("Settings", 0, Duration::from_secs(60));
    front.send(b"\r"); // Use defaults
    let at = front.wait_for("Booting guest", at, Duration::from_secs(240));
    let at = front.wait_for(":~$ ", at, Duration::from_secs(120));
    front.send(b"\x1d\x1d\x1d");
    let at = front.wait_for("What next?", at, Duration::from_secs(120));
    // Let the prompt finish drawing before Esc, so it is not read as part
    // of an escape sequence. Esc, not Enter: the first item, "Go to the
    // session folder", would start a shell.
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
    assert!(
        transcript.contains("Evidence from the session was saved to"),
        "saved-folder note"
    );
    assert!(
        transcript.contains("Go to the session folder"),
        "What next? offers the session folder"
    );
    assert!(transcript.contains("└  done"), "outro");
    assert!(
        !transcript.contains("Booting Linux"),
        "kernel log shown without --verbose"
    );
    assert_no_leftovers();
    let (_, meta) = the_session(&home);
    assert_eq!(end_of(&meta), ("detached", false), "guided meta.json end");

    // A plain run with the memory check: login and detach checkpoints.
    let home = scratch.home("memory");
    let mut front = spawn_memory(&sample, &home);
    let at = front.wait_for("web-07:~$ ", 0, Duration::from_secs(480));
    front.send(b"/sample/hello-elf\r");
    let at = front.wait_for("sample-ran-ok", at, Duration::from_secs(30));
    front.send(b"\x1d\x1d\x1d");
    let code = front.wait_exit(Duration::from_secs(300));
    let transcript = strip_ansi(&front.text());
    println!("----- memory transcript -----\n{transcript}\n----- end -----");
    let _ = at;

    assert_eq!(code, 0, "memory-check front exit code");
    assert!(
        transcript.contains("Memory check"),
        "a Memory check line in the transcript"
    );
    assert_no_leftovers();
    let (session, meta) = the_session(&home);
    assert_eq!(end_of(&meta), ("detached", false), "memory meta.json end");
    let cps = assert_memory_json(&session);
    assert_eq!(cps.len(), 2, "login and detach: {cps:?}");
    assert_eq!(cps[1]["trigger"], "detach", "last checkpoint");
    assert_eq!(sign_status(&session, "kernel_modified"), "clear");
    // The detach checkpoint resets the guest channel after the sync: not a
    // death.
    assert_eq!(sign_status(&session, "helper_died"), "clear");
}

/// The guest helper streams the sample's process and a file the console
/// created, over an authenticated channel. Needs a rootfs with the helper:
/// run with `FUUIN_ASSET_DIR` and `FUUIN_DEV_ROOTFS_SHA256` until one is
/// published (see the module docs).
#[test]
#[ignore = "needs KVM, Firecracker and the guest assets (the Lima VM on the Mac); see module docs"]
fn sandbox_end_to_end_guest_helper() {
    let _vm = vm_lock();
    let scratch = Scratch::new("guest");
    let sample = scratch.sample();
    let home = scratch.home("guest");

    let mut front = spawn_plain(&sample, &home);
    let at = front.wait_for("web-07:~$ ", 0, Duration::from_secs(360));
    front.send(b"/sample/hello-elf; touch /tmp/e2e-marker /dev/shm/e2e-shm; echo E2E-$((6*7))\r");
    let at = front.wait_for("sample-ran-ok", at, Duration::from_secs(30));
    front.wait_for("E2E-42", at, Duration::from_secs(30));
    // Give the helper time to send the events, and a heartbeat (every 5 s),
    // before the session ends: a detach does not wait for it. A deadline,
    // since `pump` returns early whenever the console has output.
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        front.pump(deadline.saturating_duration_since(Instant::now()));
    }
    front.send(b"\x1d\x1d\x1d");
    let code = front.wait_exit(Duration::from_secs(120));
    let transcript = strip_ansi(&front.text());
    println!("----- guest transcript -----\n{transcript}\n----- end -----");

    assert_eq!(code, 0, "front exit code");
    assert_no_leftovers();
    let (session, meta) = the_session(&home);
    assert_eq!(end_of(&meta), ("detached", false), "meta.json end");
    for f in [
        "processes.jsonl",
        "file_events.jsonl",
        "syscalls.jsonl",
        "guest.json",
    ] {
        assert!(session.join(f).is_file(), "{f} missing");
        assert_eq!(
            meta["files"][f]["source"], "guest-reported",
            "meta.json {f} source"
        );
    }

    // The channel connected, authenticated and was not tampered with; a
    // session that ran without the helper is not a pass.
    let notes: Vec<&str> = meta["notes"]
        .as_array()
        .expect("meta.json notes")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    println!("notes: {notes:?}");
    for n in &notes {
        assert!(
            !n.contains("guest activity capture unavailable")
                && !n.contains("never connected")
                && !n.contains("did not authenticate"),
            "guest channel note: {n}"
        );
    }
    if std::env::var_os("FUUIN_DEV_ROOTFS_SHA256").is_some() {
        // Whitespace-insensitive: the note can wrap at the terminal width.
        let flat: String = transcript.split_whitespace().collect();
        assert!(
            flat.contains("developmentguestimage"),
            "development guest image note"
        );
    }
    let guest = read_json(&session.join("guest.json"));
    println!("guest.json: {guest:#}");
    assert!(guest["connected"].is_string(), "guest.json connected");
    assert!(guest["absent"].is_null(), "guest.json absent");
    assert_eq!(guest["rejected"], 0, "guest.json rejected");
    assert_eq!(guest["tamper"], serde_json::json!([]), "guest.json tamper");
    assert!(guest["helper"]["version"].is_string(), "guest.json helper");
    assert!(
        guest["last_heartbeat"].is_string(),
        "guest.json last_heartbeat"
    );
    assert_eq!(guest["bad_lines"], 0, "guest.json bad_lines");
    assert_eq!(guest["gaps"], serde_json::json!([]), "guest.json gaps");
    // The syscall trace lost nothing in the guest on a quiet run.
    assert_eq!(
        guest["dropped"]["syscalls"], 0,
        "guest.json dropped.syscalls: {}",
        guest["syscall_loss"]
    );
    assert!(
        guest["lines"]["syscalls"].as_u64().unwrap_or(0) > 0,
        "guest.json lines.syscalls"
    );
    assert_eq!(
        guest["unavailable"],
        serde_json::json!([]),
        "guest.json unavailable"
    );
    // On the pinned 6.1 kernel every watched mount takes a filesystem mark,
    // tmpfs (/run, /dev/shm) included, so nothing is degraded.
    assert_eq!(
        guest["degraded"],
        serde_json::json!([]),
        "guest.json degraded"
    );
    // The helper was still connected at detach and answered the sync; the
    // guest never asked to shut down.
    assert_eq!(guest["sync_at_detach"], "done", "guest.json sync_at_detach");
    assert!(guest["shutdown"].is_null(), "guest.json shutdown");
    assert_kallsyms_match(&session, &meta, &guest);

    // The guest signs over a clean run: the sample is one static binary
    // (no shell or interpreter in its tree), the kernel table matches, the
    // helper was there at the end, untampered, and every line arrived.
    for id in [
        "spawned_shell",
        "kallsyms_mismatch",
        "helper_died",
        "audit_tampered",
        "trace_gaps",
    ] {
        assert_eq!(sign_status(&session, id), "clear", "sign {id}");
    }
    // The embedded console and command lines hold the typed path too; an
    // `exe` field only comes from the processes and syscalls rows.
    assert!(
        read_text(&session.join("report.html")).contains(r#""exe":"/sample/hello-elf""#),
        "report.html embeds a trace row with exe /sample/hello-elf"
    );

    let procs = jsonl(&session.join("processes.jsonl"));
    let start = procs
        .iter()
        .find(|p| p["event"] == "start" && p["exe"] == "/sample/hello-elf")
        .unwrap_or_else(|| panic!("no start of /sample/hello-elf: {procs:#?}"));
    println!("processes.jsonl: {start}");
    assert_eq!(start["sample"], true, "the sample's start is sample:true");
    // A proc line has no `kind`; a start carries no exit status. The helper
    // reads `cmd` from /proc after the exec event, and this sample exits
    // within microseconds, so on a fast host it can already be gone: `cmd`
    // is then empty, never wrong. The execve line of the syscall trace
    // carries the argv either way (asserted below).
    let cmd = &start["cmd"];
    assert!(
        *cmd == serde_json::json!(["/sample/hello-elf"]) || *cmd == serde_json::json!([]),
        "start cmd: {cmd}"
    );
    for k in ["kind", "code", "signal"] {
        assert!(start.get(k).is_none(), "start line has {k}: {start}");
    }

    // The kernel audit trace has the sample's own execve, with every field
    // of the line format.
    assert_eq!(
        meta["files"]["syscalls.jsonl"]["accuracy"],
        "sample process tree only; see guest.json for caps and gaps",
        "meta.json syscalls.jsonl accuracy"
    );
    let sys = jsonl(&session.join("syscalls.jsonl"));
    let exec = sys
        .iter()
        .find(|l| l["syscall"] == "execve" && l["exe"] == "/sample/hello-elf")
        .unwrap_or_else(|| panic!("no execve of /sample/hello-elf: {sys:#?}"));
    println!("syscalls.jsonl: {exec}");
    // `Value` sorts its keys: the order is checked on the raw line.
    let raw = read_text(&session.join("syscalls.jsonl"));
    let raw = raw
        .lines()
        .find(|l| l.contains(&format!("\"n\":{},", exec["n"])))
        .expect("the execve line");
    let order = [
        "t", "guest_t", "n", "pid", "ppid", "uid", "comm", "exe", "syscall", "nr", "args", "ret",
        "success", "cwd", "paths", "sockaddr", "argv",
    ];
    let at: Vec<usize> = order
        .iter()
        .map(|k| {
            raw.find(&format!("\"{k}\":"))
                .unwrap_or_else(|| panic!("no {k} in {raw}"))
        })
        .collect();
    assert!(
        raw.starts_with("{\"t\":") && at.windows(2).all(|w| w[0] < w[1]),
        "syscalls.jsonl field order: {raw}"
    );
    // `abi` sits between `nr` and `args` and names the native ABI (the
    // sample is a native ELF). A guest built before the helper wrote it
    // has no `abi`; that is noted, not failed, until every guest release
    // carries the new helper.
    match raw.find("\"abi\":") {
        Some(abi) => {
            assert!(
                at[9] < abi && abi < at[10],
                "abi after nr, before args: {raw}"
            );
            assert_eq!(
                exec["abi"],
                std::env::consts::ARCH,
                "abi of a native sample"
            );
        }
        None => println!("note: this guest's helper writes no abi field (older helper)"),
    }
    assert_eq!(exec["nr"], EXECVE_NR, "execve nr of this architecture");
    assert_eq!(exec["ret"], 0, "execve ret");
    assert_eq!(exec["success"], true, "execve success");
    assert_eq!(exec["comm"], "hello-elf", "execve comm");
    assert_eq!(exec["pid"], start["pid"], "execve pid is the sample's");
    assert_eq!(
        exec["argv"],
        serde_json::json!(["/sample/hello-elf"]),
        "execve argv"
    );
    assert!(exec["sockaddr"].is_null(), "execve sockaddr");
    assert!(
        exec["args"].as_array().is_some_and(|a| !a.is_empty()),
        "execve args"
    );
    assert!(
        exec["cwd"]
            .as_str()
            .is_some_and(|c| c.starts_with("/home/")),
        "execve cwd: {exec}"
    );
    assert!(
        exec["paths"]
            .as_array()
            .is_some_and(|p| p.iter().any(|x| x == "/sample/hello-elf")),
        "execve paths: {exec}"
    );
    assert!(exec.get("truncated").is_none(), "execve truncated: {exec}");

    let files = jsonl(&session.join("file_events.jsonl"));
    // Only the sample tree is traced. `touch` (the shell's child) did an
    // `openat` that creates /tmp/e2e-marker, a traced syscall, so its
    // absence shows the filter at work; and every line is from a process
    // `processes.jsonl` marks as a sample.
    let toucher = files
        .iter()
        .find(|f| f["event"] == "create" && f["path"] == "/tmp/e2e-marker")
        .and_then(|f| f["pid"].as_u64());
    let sample_pids: Vec<u64> = procs
        .iter()
        .filter(|p| p["sample"] == true)
        .filter_map(|p| p["pid"].as_u64())
        .collect();
    for l in &sys {
        assert!(
            l["pid"].as_u64().is_some_and(|p| sample_pids.contains(&p)),
            "a non-sample process was traced: {l}"
        );
        assert_ne!(l["pid"].as_u64(), toucher, "touch was traced: {l}");
        assert!(
            !l["paths"]
                .as_array()
                .is_some_and(|p| p.iter().any(|x| x == "/tmp/e2e-marker")),
            "touch's openat was traced: {l}"
        );
    }

    let created = files
        .iter()
        .find(|f| f["event"] == "create" && f["path"] == "/tmp/e2e-marker")
        .unwrap_or_else(|| panic!("no create of /tmp/e2e-marker: {files:#?}"));
    println!("file_events.jsonl: {created}");
    assert_eq!(created["kind"], "file", "create kind");
    // `touch` is the shell's child, not the sample's.
    assert_eq!(created["sample"], false, "create sample");

    // /dev/shm is tmpfs and still watched in full.
    let shm = files
        .iter()
        .find(|f| f["event"] == "create" && f["path"] == "/dev/shm/e2e-shm");
    if let Some(l) = shm {
        println!("file_events.jsonl: {l}");
    }
    assert!(shm.is_some(), "no create of /dev/shm/e2e-shm: {files:#?}");
}

/// A shutdown the analyst typed is an expected end: exit 0, not 3.
#[test]
#[ignore = "needs KVM, Firecracker and the guest assets (the Lima VM on the Mac); see module docs"]
fn sandbox_end_to_end_poweroff_is_expected() {
    let _vm = vm_lock();
    let scratch = Scratch::new("poweroff");
    let sample = scratch.sample();
    let home = scratch.home("poweroff");

    let mut front = spawn_plain(&sample, &home);
    let at = front.wait_for("web-07:~$ ", 0, Duration::from_secs(360));
    front.send(b"/sample/hello-elf\r");
    let at = front.wait_for("sample-ran-ok", at, Duration::from_secs(30));
    // The console user is not root and the guest has no sudo: become root
    // first. The password is typed at a hidden prompt and must not be logged.
    front.send(b"su -\r");
    let at = front.wait_for("assword:", at, Duration::from_secs(30));
    front.send(b"e2e-root-pw\r");
    let at = front.wait_for(":~# ", at, Duration::from_secs(30));
    front.send(b"poweroff\r");
    let code = front.wait_exit(Duration::from_secs(120));
    let transcript = strip_ansi(&front.text());
    println!("----- poweroff transcript -----\n{transcript}\n----- end -----");
    let _ = at;

    assert_eq!(code, 0, "a typed poweroff is an expected end");
    assert!(
        !transcript.contains("Session ended unexpectedly"),
        "no unexpected-end alert"
    );
    assert!(
        transcript.contains("Evidence from the session was saved to"),
        "saved-folder line"
    );
    assert_no_leftovers();

    let (session, meta) = the_session(&home);
    assert_eq!(end_of(&meta), ("guest_exited", false), "meta.json end");
    let cmds = logged_commands(&session);
    assert_eq!(
        cmds.last().map(String::as_str),
        Some("poweroff"),
        "last logged command: {cmds:?}"
    );
    for f in ["console.log", "commands.jsonl", "meta.json"] {
        assert!(
            !read_text(&session.join(f)).contains("e2e-root-pw"),
            "hidden-prompt input in {f}"
        );
    }
}

/// A typed poweroff with the memory check on: the final checkpoint runs at
/// shutdown, before the guest is gone.
#[test]
#[ignore = "needs KVM, Firecracker and the guest assets (the Lima VM on the Mac); see module docs"]
fn sandbox_end_to_end_memory_check_at_shutdown() {
    let _vm = vm_lock();
    let scratch = Scratch::new("memshutdown");
    let sample = scratch.sample();
    let home = scratch.home("memshutdown");

    let mut front = spawn_memory(&sample, &home);
    let at = front.wait_for("web-07:~$ ", 0, Duration::from_secs(480));
    front.send(b"su -\r");
    let at = front.wait_for("assword:", at, Duration::from_secs(30));
    front.send(b"e2e-root-pw\r");
    let at = front.wait_for(":~# ", at, Duration::from_secs(30));
    front.send(b"poweroff\r");
    let code = front.wait_exit(Duration::from_secs(300));
    let transcript = strip_ansi(&front.text());
    println!("----- memory poweroff transcript -----\n{transcript}\n----- end -----");
    let _ = at;

    assert_eq!(code, 0, "a typed poweroff is an expected end");
    assert!(transcript.contains("Memory check"), "a Memory check line");
    assert_no_leftovers();
    let (session, meta) = the_session(&home);
    assert_eq!(end_of(&meta), ("guest_exited", false), "meta.json end");
    let cps = assert_memory_json(&session);
    assert_eq!(
        cps.last().unwrap()["trigger"],
        "shutdown",
        "last checkpoint: {cps:?}"
    );
    assert_eq!(sign_status(&session, "kernel_modified"), "clear");
    // A guest shutdown closes the channel itself: not a death.
    assert_eq!(sign_status(&session, "helper_died"), "clear");
    // The helper's own request from init's shutdown path comes after the
    // typed command's checkpoint, which already covers it. That checkpoint
    // also resets the guest channel, so the request often never gets
    // through (`null`); when it does, it is skipped.
    let guest = read_json(&session.join("guest.json"));
    println!("guest.json: {guest:#}");
    println!("notes: {}", meta["notes"]);
    let shutdown = &guest["shutdown"];
    assert!(
        shutdown.is_null()
            || (shutdown["requested"].is_string()
                && shutdown["checkpoint"] == "skipped: shutdown checkpoint already taken"),
        "guest.json shutdown: {shutdown}"
    );
}

/// The guest powers itself off with the memory check on, from a line that
/// is not a typed shutdown command (as a sample would): the helper asks the
/// host for a last checkpoint (`guest_shutdown`) before the guest goes down.
/// The host did not see a shutdown typed, so the end is unexpected (exit 3).
/// Needs a rootfs with the helper (see the module docs).
#[test]
#[ignore = "needs KVM, Firecracker and the guest assets (the Lima VM on the Mac); see module docs"]
fn sandbox_end_to_end_guest_shutdown_checkpoint() {
    let _vm = vm_lock();
    let scratch = Scratch::new("guestshutdown");
    let sample = scratch.sample();
    let home = scratch.home("guestshutdown");

    let mut front = spawn_memory(&sample, &home);
    let at = front.wait_for("web-07:~$ ", 0, Duration::from_secs(480));
    front.send(b"/sample/hello-elf\r");
    let at = front.wait_for("sample-ran-ok", at, Duration::from_secs(30));
    front.send(b"su -\r");
    let at = front.wait_for("assword:", at, Duration::from_secs(30));
    front.send(b"e2e-root-pw\r");
    let at = front.wait_for(":~# ", at, Duration::from_secs(30));
    // `sleep` first: not a shutdown command, so no host `shutdown`
    // checkpoint; init's shutdown path makes the helper ask instead.
    front.send(b"sleep 1; poweroff\r");
    let code = front.wait_exit(Duration::from_secs(300));
    let transcript = strip_ansi(&front.text());
    println!("----- guest shutdown transcript -----\n{transcript}\n----- end -----");
    let _ = at;

    assert_eq!(code, 3, "a shutdown not typed as one is an unexpected end");
    assert!(transcript.contains("Memory check"), "a Memory check line");
    assert_no_leftovers();
    let (session, meta) = the_session(&home);
    assert_eq!(end_of(&meta), ("guest_exited", true), "meta.json end");

    let cps = assert_memory_json(&session);
    assert_eq!(
        cps.last().unwrap()["trigger"],
        "guest_shutdown",
        "last checkpoint: {cps:?}"
    );
    assert!(
        !cps.iter().any(|c| c["trigger"] == "shutdown"),
        "no typed-shutdown checkpoint: {cps:?}"
    );
    assert_eq!(sign_status(&session, "kernel_modified"), "clear");
    // The guest powered itself off: it closed the channel itself, not a
    // death.
    assert_eq!(sign_status(&session, "helper_died"), "clear");

    let guest = read_json(&session.join("guest.json"));
    println!("guest.json: {guest:#}");
    println!("notes: {}", meta["notes"]);
    assert!(guest["connected"].is_string(), "guest.json connected");
    assert_eq!(guest["rejected"], 0, "guest.json rejected");
    assert_eq!(guest["tamper"], serde_json::json!([]), "guest.json tamper");
    assert!(
        guest["shutdown"]["requested"].is_string(),
        "guest.json shutdown.requested: {}",
        guest["shutdown"]
    );
    assert_eq!(
        guest["shutdown"]["checkpoint"], "done",
        "guest.json shutdown.checkpoint"
    );
    // The checkpoint resets the channel; the held ack reaches the helper
    // when it reconnects, so the guest goes down at once instead of after
    // the helper's 20 s ack timeout.
    let requested = rfc3339_secs(guest["shutdown"]["requested"].as_str().unwrap());
    let gone = rfc3339_secs(
        guest["disconnected"]
            .as_str()
            .expect("guest.json disconnected"),
    );
    println!(
        "guest went down {} s after its shutdown request",
        gone - requested
    );
    assert!(
        gone - requested < 10,
        "guest went down {} s after its shutdown request",
        gone - requested
    );
    assert!(
        guest["reconnects_after_checkpoint"].as_u64().unwrap_or(0) >= 1,
        "guest.json reconnects_after_checkpoint: {}",
        guest["reconnects_after_checkpoint"]
    );
    // The guest powered itself off: the helper is gone by the detach sync.
    assert_eq!(
        guest["sync_at_detach"], "not connected",
        "guest.json sync_at_detach"
    );
    assert_kallsyms_match(&session, &meta, &guest);
}

/// Unix seconds of an RFC 3339 UTC time as fuuin writes it
/// (`YYYY-MM-DDTHH:MM:SSZ`).
fn rfc3339_secs(t: &str) -> i64 {
    let n = |r: std::ops::Range<usize>| -> i64 {
        t.get(r)
            .and_then(|x| x.parse().ok())
            .unwrap_or_else(|| panic!("time {t:?}"))
    };
    let (y, m, d) = (n(0..4), n(5..7), n(8..10));
    // Days from civil (Howard Hinnant).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + n(11..13) * 3600 + n(14..16) * 60 + n(17..19)
}

/// `kallsyms.txt` was exported as guest-reported, and `guest.json` says it
/// matches the kernel map built into `fuuin`.
fn assert_kallsyms_match(session: &Path, meta: &Value, guest: &Value) {
    assert!(
        session.join("kallsyms.txt").is_file(),
        "kallsyms.txt missing"
    );
    assert_eq!(
        meta["files"]["kallsyms.txt"]["source"], "guest-reported",
        "meta.json kallsyms.txt source"
    );
    let k = &guest["kallsyms"];
    println!(
        "guest.json kallsyms: status {} symbols {} mismatched {}",
        k["status"], k["symbols"], k["mismatched"]
    );
    assert_eq!(k["status"], "match", "guest.json kallsyms: {k}");
    assert!(
        k["symbols"].as_u64().unwrap_or(0) > 0,
        "guest.json kallsyms.symbols: {k}"
    );
}

/// Firecracker dying under the session is an unexpected end: exit 3.
#[test]
#[ignore = "needs KVM, Firecracker and the guest assets (the Lima VM on the Mac); see module docs"]
fn sandbox_end_to_end_killed_firecracker_is_unexpected() {
    let _vm = vm_lock();
    let scratch = Scratch::new("kill");
    let sample = scratch.sample();
    let home = scratch.home("kill");

    let mut front = spawn_plain(&sample, &home);
    let at = front.wait_for("web-07:~$ ", 0, Duration::from_secs(360));
    front.send(b"/sample/hello-elf\r");
    let at = front.wait_for("sample-ran-ok", at, Duration::from_secs(30));
    // Anchored on the process name, so the pattern does not also match the
    // `sudo`/`sh -c` command lines that carry it.
    on_host("sudo pkill -f '^[^ ]*firecracker --id'");
    let code = front.wait_exit(Duration::from_secs(120));
    let transcript = strip_ansi(&front.text());
    println!("----- kill transcript -----\n{transcript}\n----- end -----");
    let _ = at;

    assert_eq!(code, 3, "an unexpected end exits 3");
    assert_eq!(
        transcript.matches("Session ended unexpectedly").count(),
        1,
        "unexpected-end alert, shown once (by the front)"
    );
    assert!(
        transcript.contains("treat this sample as hostile"),
        "unexpected-end hint"
    );
    assert_no_leftovers();

    let (session, meta) = the_session(&home);
    let (reason, unexpected) = end_of(&meta);
    assert!(unexpected, "meta.json end.unexpected (reason {reason})");
    assert!(
        ["error", "guest_exited"].contains(&reason),
        "meta.json end.reason {reason}"
    );
    assert_eq!(sign_status(&session, "unexpected_end"), "fired");
}

/// Nothing of a session is left on the Linux host: mounts, session dirs,
/// VMM processes, shared memory, or (in the Lima VM, whose runner exports
/// to the Mac) an evidence folder that was not exported.
fn assert_no_leftovers() {
    let evidence = if cfg!(target_os = "macos") {
        "echo evidence:; sudo ls -A /var/lib/fuuin/sessions 2>/dev/null || true; "
    } else {
        "echo evidence:; "
    };
    let left = on_host(&format!(
        "echo mounts:; grep /run/fuuin /proc/mounts || true; \
         echo sessions:; sudo ls -A /run/fuuin 2>/dev/null || true; \
         echo procs:; pgrep -a 'firecracker|jailer' || true; \
         echo shm:; ls -A /dev/shm | grep '^fuuin-' || true; \
         {evidence}echo end",
    ));
    println!("----- post-run checks -----\n{left}----- end -----");
    assert_eq!(
        left.split_whitespace().collect::<Vec<_>>(),
        ["mounts:", "sessions:", "procs:", "shm:", "evidence:", "end"],
        "leftovers on the Linux host"
    );
}

/// A 32-bit program on an x86_64 guest calls the kernel through `int 0x80`,
/// under the i386 ABI with its own syscall numbers. The helper traces it
/// with a second pair of audit rules and names the calls from the i386
/// table.
#[cfg(target_arch = "x86_64")]
#[test]
#[ignore = "needs KVM, Firecracker and the guest assets on an x86_64 host; see module docs"]
fn sandbox_end_to_end_i386_sample() {
    let _vm = vm_lock();
    let scratch = Scratch::new("i386");
    // The session folder is named after the sample file.
    let sample = scratch.0.join("hello-elf");
    std::fs::write(&sample, common::tiny_elf_i386()).unwrap();
    let home = scratch.home("i386");

    let mut front = spawn_plain(&sample, &home);
    let at = front.wait_for("web-07:~$ ", 0, Duration::from_secs(360));
    front.send(b"/sample/hello-elf\r");
    front.wait_for("i386-sample-ran", at, Duration::from_secs(30));
    // Time for the audit events to be judged and sent (see the guest
    // helper test).
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        front.pump(deadline.saturating_duration_since(Instant::now()));
    }
    front.send(b"\x1d\x1d\x1d");
    let code = front.wait_exit(Duration::from_secs(120));
    let transcript = strip_ansi(&front.text());
    println!("----- i386 transcript -----\n{transcript}\n----- end -----");
    assert_eq!(code, 0, "front exit code");
    assert_no_leftovers();

    let (session, _meta) = the_session(&home);
    let guest = read_json(&session.join("guest.json"));
    assert_eq!(
        guest["compat_unavailable"], false,
        "the kernel took the 32-bit rules: {guest:#}"
    );
    let sys = jsonl(&session.join("syscalls.jsonl"));
    let mkdir = sys
        .iter()
        .find(|l| l["abi"] == "i386" && l["syscall"] == "mkdir")
        .unwrap_or_else(|| panic!("no i386 mkdir line: {sys:#?}"));
    println!("syscalls.jsonl: {mkdir}");
    assert_eq!(mkdir["nr"], 39, "mkdir's i386 number");
    assert_eq!(mkdir["exe"], "/sample/hello-elf");
    assert_eq!(mkdir["success"], true);
    assert_eq!(mkdir["paths"][0], "/tmp/i386-was-here");
}
