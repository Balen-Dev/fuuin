//! Boots a real MicroVM. Linux only, root only, `#[ignore]`d.
//!
//! Run inside the Lima VM as root with the guest assets available:
//!   FUUIN_ASSET_DIR=<dir with vmlinux-aarch64, rootfs-aarch64.ext4>
//!   FUUIN_ROOT_PASSWORD=<anything>
//!   <test binary> --ignored boots_and_runs_sample --nocapture
//!
//! `boots_and_runs_sample` captures the serial console through raw pipes
//! (`Console::Piped`): a reader thread collects everything the guest prints,
//! and the test types commands into the autologin shell.
//!
//! `detach_and_sigint_teardown` drives the real console bridge through a
//! pseudo-terminal (`Console::Bridged`), so raw mode, the escape filter, the
//! detach sequence and the signal path are all exercised. Run the tests one
//! at a time (`--test-threads=1`): each asserts no other session exists.

#![cfg(target_os = "linux")]

use fuuin::cli::NetChoice;
use fuuin::sandbox::runner::console::ExitReason;
use fuuin::sandbox::runner::{Console, RunOpts, install_stop_handlers, run_session, run_with};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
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

fn session_mounts() -> String {
    std::fs::read_to_string("/proc/mounts")
        .unwrap()
        .lines()
        .filter(|l| l.contains("/run/fuuin"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn wait_for<T>(
    buf: &Mutex<Vec<u8>>,
    needle: &str,
    limit: Duration,
    runner: &std::thread::JoinHandle<T>,
) -> bool {
    let start = Instant::now();
    while start.elapsed() < limit && !runner.is_finished() {
        if String::from_utf8_lossy(&buf.lock().unwrap()).contains(needle) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    false
}

#[test]
#[ignore = "boots a MicroVM; run as root inside the Lima VM"]
fn boots_and_runs_sample() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "must run as root");
    assert!(std::env::var_os("FUUIN_ROOT_PASSWORD").is_some());
    assert!(session_mounts().is_empty(), "stale session mounts present");

    let dir = std::env::temp_dir().join(format!("sbx-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sample = dir.join("hello-elf");
    std::fs::write(&sample, tiny_elf()).unwrap();

    let serial = Arc::new(Mutex::new(Vec::<u8>::new()));
    let stdin_slot = Arc::new(Mutex::new(None));
    let (s2, i2) = (serial.clone(), stdin_slot.clone());
    let console = Console::Piped(Box::new(move |stdin, mut stdout| {
        *i2.lock().unwrap() = Some(stdin);
        std::thread::spawn(move || {
            let mut b = [0u8; 4096];
            while let Ok(n) = stdout.read(&mut b) {
                if n == 0 {
                    break;
                }
                s2.lock().unwrap().extend_from_slice(&b[..n]);
            }
        });
    }));

    static STOP: AtomicBool = AtomicBool::new(false);
    let opts = RunOpts {
        sample: sample.clone(),
        net: NetChoice::Off,
        user: None,
        hostname: None,
        lived_in: false,
        cpus: 2,
        mem_mib: 1024,
        disk_gib: 4,
    };
    let runner = std::thread::spawn(move || run_with(opts, console, &STOP));

    let booted = wait_for(
        &serial,
        "(automatic login)",
        Duration::from_secs(90),
        &runner,
    );
    let mut ran = false;
    let mut su_ok = false;
    if booted {
        std::thread::sleep(Duration::from_secs(2));
        if let Some(stdin) = stdin_slot.lock().unwrap().as_mut() {
            stdin
                .write_all(
                    b"id; cat /etc/hostname; ls -l /sample; /sample/hello-elf; \
                      grep -c fuuin /proc/cmdline; echo END-OF-CHECK\n",
                )
                .unwrap();
        }
        ran = wait_for(&serial, "sample-ran-ok", Duration::from_secs(20), &runner);
        wait_for(
            &serial,
            "END-OF-CHECK\r\n",
            Duration::from_secs(10),
            &runner,
        );
        // The root password set via chpasswd must work for su.
        if let Some(stdin) = stdin_slot.lock().unwrap().as_mut() {
            stdin
                .write_all(b"su -c 'echo SU-$((40+2))' root\n")
                .unwrap();
        }
        if wait_for(&serial, "Password:", Duration::from_secs(10), &runner) {
            let pw = std::env::var("FUUIN_ROOT_PASSWORD").unwrap();
            if let Some(stdin) = stdin_slot.lock().unwrap().as_mut() {
                stdin.write_all(format!("{pw}\n").as_bytes()).unwrap();
            }
            su_ok = wait_for(&serial, "SU-42", Duration::from_secs(15), &runner);
        }
    }
    let mid_mounts = session_mounts();

    STOP.store(true, Ordering::SeqCst);
    let code = runner.join().expect("runner thread panicked");
    let log = String::from_utf8_lossy(&serial.lock().unwrap()).into_owned();
    std::fs::write(dir.join("serial.log"), &log).unwrap();
    println!("----- serial log -----\n{log}\n----- end serial log -----");
    println!("session mounts while running:\n{mid_mounts}");
    let after = session_mounts();
    println!("session mounts after teardown: {after:?}");

    assert!(booted, "guest never reached the autologin console");
    assert!(log.contains("login:"), "no login prompt seen");
    assert!(ran, "sample did not run in the guest");
    assert!(su_ok, "su with the configured root password failed");
    let pw = std::env::var("FUUIN_ROOT_PASSWORD").unwrap();
    assert!(
        !log.contains(&pw),
        "root password leaked onto the serial console"
    );
    assert!(
        mid_mounts.contains("tmpfs"),
        "session tmpfs was not mounted"
    );
    assert!(after.is_empty(), "session tmpfs still mounted: {after}");
    let leftovers: Vec<_> = std::fs::read_dir("/run/fuuin")
        .map(|d| d.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    assert!(leftovers.is_empty(), "session dirs left: {leftovers:?}");
    let cgroups: Vec<_> = std::fs::read_dir(Path::new("/sys/fs/cgroup/firecracker"))
        .map(|d| {
            d.flatten()
                .filter(|e| e.path().is_dir())
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default();
    assert!(cgroups.is_empty(), "jailer cgroups left: {cgroups:?}");
    assert_eq!(
        format!("{code:?}"),
        format!("{:?}", std::process::ExitCode::SUCCESS)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A pseudo-terminal pair: (master, slave).
fn open_pty() -> (OwnedFd, OwnedFd) {
    // SAFETY: standard posix_openpt/grantpt/unlockpt/ptsname_r sequence;
    // every returned fd is checked and wrapped exactly once.
    unsafe {
        let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(m >= 0, "posix_openpt");
        assert_eq!(libc::grantpt(m), 0);
        assert_eq!(libc::unlockpt(m), 0);
        let mut name = [0 as libc::c_char; 128];
        assert_eq!(libc::ptsname_r(m, name.as_mut_ptr(), name.len()), 0);
        let s = libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
        assert!(s >= 0, "open pty slave");
        (OwnedFd::from_raw_fd(m), OwnedFd::from_raw_fd(s))
    }
}

fn lflag(fd: &OwnedFd) -> libc::tcflag_t {
    // SAFETY: tcgetattr into a zeroed termios on a valid fd.
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(fd.as_raw_fd(), &mut t), 0);
        t.c_lflag
    }
}

fn sandbox_opts(sample: &Path, user: Option<&str>) -> RunOpts {
    RunOpts {
        sample: sample.to_path_buf(),
        net: NetChoice::Off,
        user: user.map(str::to_string),
        hostname: None,
        lived_in: false,
        cpus: 2,
        mem_mib: 1024,
        disk_gib: 4,
    }
}

/// No tmpfs, session dir, jailer cgroup, or firecracker process remains.
fn assert_clean(what: &str) {
    let mounts = session_mounts();
    assert!(
        mounts.is_empty(),
        "{what}: session tmpfs still mounted: {mounts}"
    );
    let leftovers: Vec<_> = std::fs::read_dir("/run/fuuin")
        .map(|d| d.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    assert!(
        leftovers.is_empty(),
        "{what}: session dirs left: {leftovers:?}"
    );
    let cgroups: Vec<_> = std::fs::read_dir(Path::new("/sys/fs/cgroup/firecracker"))
        .map(|d| {
            d.flatten()
                .filter(|e| e.path().is_dir())
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default();
    assert!(
        cgroups.is_empty(),
        "{what}: jailer cgroups left: {cgroups:?}"
    );
    let fc = std::process::Command::new("pgrep")
        .args(["-x", "firecracker"])
        .output()
        .unwrap();
    assert!(
        !fc.status.success(),
        "{what}: firecracker still running: {}",
        String::from_utf8_lossy(&fc.stdout)
    );
    println!("{what}: clean (no /run/fuuin mount, no session dir, no cgroup, no firecracker)");
}

/// One session on a pty. `drive` gets the pty master writer, the captured
/// terminal output, the pty slave (for termios checks) and the runner handle,
/// and must end the session; returns the runner's result and the output.
fn pty_session(
    sample: &Path,
    stop: &'static AtomicBool,
    drive: impl FnOnce(
        &mut File,
        &Mutex<Vec<u8>>,
        &OwnedFd,
        &std::thread::JoinHandle<Result<ExitReason, ()>>,
    ),
) -> (Result<ExitReason, ()>, String) {
    let (master, slave) = open_pty();
    let probe = slave.try_clone().unwrap();
    let cooked = lflag(&probe);
    assert!(cooked & libc::ICANON != 0, "pty should start cooked");
    let console = Console::Bridged {
        input: slave.try_clone().unwrap(),
        output: slave,
    };
    let screen = Arc::new(Mutex::new(Vec::<u8>::new()));
    let mut reader = File::from(master.try_clone().unwrap());
    let s2 = screen.clone();
    std::thread::spawn(move || {
        let mut b = [0u8; 4096];
        while let Ok(n) = reader.read(&mut b) {
            if n == 0 {
                break;
            }
            s2.lock().unwrap().extend_from_slice(&b[..n]);
        }
    });
    let mut writer = File::from(master);
    let opts = sandbox_opts(sample, None);
    let runner = std::thread::spawn(move || run_session(opts, console, stop));
    drive(&mut writer, &screen, &probe, &runner);
    let result = runner.join().expect("runner thread panicked");
    assert_eq!(
        lflag(&probe),
        cooked,
        "terminal settings not restored after the bridge"
    );
    println!("terminal restored to cooked mode (lflag {cooked:#x})");
    let out = String::from_utf8_lossy(&screen.lock().unwrap()).into_owned();
    (result, out)
}

fn excerpt(log: &str, from: &str) -> String {
    let i = log.rfind(from).unwrap_or(0);
    log[i..]
        .escape_debug()
        .to_string()
        .replace("\\r\\n", "\n")
        .replace("\\n", "\n")
}

#[test]
#[ignore = "boots two MicroVMs; run as root inside the Lima VM"]
fn detach_and_sigint_teardown() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "must run as root");
    assert!(std::env::var_os("FUUIN_ROOT_PASSWORD").is_some());
    assert!(session_mounts().is_empty(), "stale session mounts present");
    let dir = std::env::temp_dir().join(format!("sbx-detach-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sample = dir.join("hello-elf");
    std::fs::write(&sample, tiny_elf()).unwrap();

    // Run 1: a command through the bridge, a hostile escape probe, detach.
    static NO_STOP: AtomicBool = AtomicBool::new(false);
    let mut raw_during = None;
    let (result, log) = pty_session(&sample, &NO_STOP, |w, screen, probe, runner| {
        assert!(
            wait_for(screen, "(automatic login)", Duration::from_secs(90), runner),
            "guest never reached the autologin console"
        );
        std::thread::sleep(Duration::from_secs(2));
        raw_during = Some(lflag(probe));
        w.write_all(b"echo $((6*7))-MARK\r").unwrap();
        assert!(wait_for(screen, "42-MARK", Duration::from_secs(15), runner));
        w.write_all(
            b"printf '\\033]52;c;ZXZpbA==\\007\\033]0;ev\\151l-title\\007\\033[6n\\033[c\
              \\033[31mRED\\033[0m-PROBE-%s\\n' ok\r",
        )
        .unwrap();
        assert!(wait_for(
            screen,
            "-PROBE-ok",
            Duration::from_secs(15),
            runner
        ));
        std::thread::sleep(Duration::from_millis(500));
        w.write_all(&[0x1d, 0x1d, 0x1d]).unwrap();
        let start = Instant::now();
        while !runner.is_finished() && start.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    std::fs::write(dir.join("detach.log"), &log).unwrap();
    println!(
        "----- detach run, from the command -----\n{}\n-----",
        excerpt(&log, "echo $((6*7))")
    );
    let raw_during = raw_during.expect("never attached");
    assert_eq!(
        raw_during & libc::ICANON,
        0,
        "pty was not in raw mode while attached"
    );
    assert_eq!(raw_during & libc::ISIG, 0, "ISIG still on while attached");
    assert_eq!(result, Ok(ExitReason::Detached));
    assert!(
        log.contains("\x1b[31mRED\x1b[0m-PROBE-ok"),
        "SGR did not pass"
    );
    assert!(!log.contains("\x1b]"), "an OSC reached the terminal");
    assert!(
        !log.contains("\x1b[6n"),
        "a DSR request reached the terminal"
    );
    assert!(!log.contains("\x1b[c"), "a DA request reached the terminal");
    assert!(!log.contains("evil-title"), "window title text leaked");
    assert_clean("after detach");

    // Run 2: Ctrl-C typed at the terminal goes to the guest; SIGINT sent to
    // the runner process ends the session with a full teardown.
    let stop = install_stop_handlers();
    let (result, log) = pty_session(&sample, stop, |w, screen, _probe, runner| {
        assert!(
            wait_for(screen, "(automatic login)", Duration::from_secs(90), runner),
            "guest never reached the autologin console (run 2)"
        );
        std::thread::sleep(Duration::from_secs(2));
        w.write_all(b"sleep 30\r").unwrap();
        std::thread::sleep(Duration::from_secs(1));
        w.write_all(&[0x03]).unwrap();
        w.write_all(b"echo AFTER-$((1+1))-CTRL-C\r").unwrap();
        assert!(
            wait_for(screen, "AFTER-2-CTRL-C", Duration::from_secs(10), runner),
            "Ctrl-C did not reach the guest shell"
        );
        assert!(!runner.is_finished(), "a typed Ctrl-C ended the session");
        assert!(
            !stop.load(Ordering::SeqCst),
            "typed Ctrl-C set the stop flag"
        );
        // SAFETY: kill(2) on our own pid; the installed handler sets a flag.
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGINT) }, 0);
        let start = Instant::now();
        while !runner.is_finished() && start.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    std::fs::write(dir.join("sigint.log"), &log).unwrap();
    println!(
        "----- SIGINT run, from the command -----\n{}\n-----",
        excerpt(&log, "sleep 30")
    );
    assert_eq!(result, Ok(ExitReason::Signal));
    assert_clean("after SIGINT");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "prepares a guest image; run as root inside the Lima VM"]
fn rejects_system_account_user() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "must run as root");
    assert!(session_mounts().is_empty(), "stale session mounts present");
    let dir = std::env::temp_dir().join(format!("sbx-user-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sample = dir.join("hello-elf");
    std::fs::write(&sample, tiny_elf()).unwrap();
    static STOP: AtomicBool = AtomicBool::new(false);
    for user in ["root", "daemon"] {
        let r = run_session(
            sandbox_opts(&sample, Some(user)),
            Console::Piped(Box::new(|_, _| {})),
            &STOP,
        );
        assert_eq!(r, Err(()), "--user {user} was accepted");
        assert_clean(&format!("after rejecting --user {user}"));
    }
    let _ = std::fs::remove_dir_all(&dir);
}
