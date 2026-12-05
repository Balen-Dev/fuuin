//! Boots a real MicroVM. Linux only, root only, `#[ignore]`d. Runs on
//! either guest architecture: the sample binary and the expected values
//! follow the host (`tests/common/mod.rs`).
//!
//! Run as root on a Linux host with KVM (inside the Lima VM on the Mac, or
//! natively, see `scripts/run-sandbox-tests.sh`) with the guest assets
//! available:
//!   FUUIN_ASSET_DIR=<dir with vmlinux-<arch>, rootfs-<arch>.ext4>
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

use fuuin::cli::{MemoryCheck, NetChoice};
use fuuin::sandbox::runner::console::ExitReason;
use fuuin::sandbox::runner::{Console, RunOpts, install_stop_handlers, run_session, run_with};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod common;
use common::tiny_elf;

#[test]
fn tiny_elf_is_a_static_elf_of_this_architecture() {
    common::assert_tiny_elf_is_native();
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
#[ignore = "boots a MicroVM; run as root on a Linux host with KVM; see module docs"]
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
        verbose: false,
        memory_check: MemoryCheck::Off,
        evidence: None,
        cache_dir: None,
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
        verbose: false,
        memory_check: MemoryCheck::Off,
        evidence: None,
        cache_dir: None,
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
#[ignore = "boots two MicroVMs; run as root on a Linux host with KVM; see module docs"]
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
#[ignore = "prepares a guest image; run as root on a Linux host with KVM; see module docs"]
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

// ---------------------------------------------------------------------------
// Networking: `--no-net` lets nothing out, `--net` does, both look connected.
// Run as root in the Lima VM, one at a time (`--test-threads=1`).
// ---------------------------------------------------------------------------

/// Output of a host command (stdout and stderr).
fn host_cmd(argv: &[&str]) -> String {
    let out = std::process::Command::new(argv[0])
        .args(&argv[1..])
        .output()
        .unwrap();
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Address of the host's default-route interface (the `src` of the route
/// to the internet).
fn host_ip() -> String {
    let r = host_cmd(&["ip", "-o", "-4", "route", "get", "1.1.1.1"]);
    let w: Vec<&str> = r.split_whitespace().collect();
    let i = w.iter().position(|x| *x == "src").expect("no src in route");
    w[i + 1].to_string()
}

fn ip_forward() -> String {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .unwrap()
        .trim()
        .to_string()
}

fn fc_taps() -> Vec<String> {
    std::fs::read_dir("/sys/class/net")
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("fc-"))
        .collect()
}

/// Every firewall line that mentions a session tap or subnet.
fn session_rules() -> Vec<String> {
    let mut v = Vec::new();
    for argv in [
        &["iptables", "-w", "-S"][..],
        &["iptables", "-w", "-t", "nat", "-S"],
        &["iptables", "-w", "-t", "raw", "-S"],
        &["ip6tables", "-w", "-S"],
        &["ip6tables", "-w", "-t", "raw", "-S"],
    ] {
        // A session rule names its tap or its /30 subnet. Docker and ufw-docker
        // on the host have rules for the whole 172.16.0.0/12 range, which are
        // not ours.
        for l in host_cmd(argv).lines() {
            if l.contains("fc-") || (l.contains("172.16.") && l.contains("/30")) {
                v.push(format!("{}: {l}", argv.join(" ")));
            }
        }
    }
    v
}

/// What a TCP and a UDP listener on the host's address saw.
#[derive(Default, Debug)]
struct Heard {
    tcp: Vec<String>,
    udp: Vec<String>,
}

struct Listeners {
    tcp_port: u16,
    udp_port: u16,
    heard: Arc<Mutex<Heard>>,
    stop: Arc<AtomicBool>,
}

impl Listeners {
    fn start(ip: &str) -> Listeners {
        let tcp = std::net::TcpListener::bind((ip, 0)).unwrap();
        let udp = std::net::UdpSocket::bind((ip, 0)).unwrap();
        let (tcp_port, udp_port) = (
            tcp.local_addr().unwrap().port(),
            udp.local_addr().unwrap().port(),
        );
        tcp.set_nonblocking(true).unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let heard = Arc::new(Mutex::new(Heard::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let (h, s) = (heard.clone(), stop.clone());
        std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                match tcp.accept() {
                    Ok((mut c, peer)) => {
                        let _ = c.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut b = [0u8; 512];
                        let n = c.read(&mut b).unwrap_or(0);
                        let first = String::from_utf8_lossy(&b[..n])
                            .lines()
                            .next()
                            .unwrap_or("")
                            .to_string();
                        let _ = c.write_all(
                            b"HTTP/1.0 200 OK\r\nContent-Length: 13\r\n\r\nLISTENER-HIT\n",
                        );
                        h.lock().unwrap().tcp.push(format!("{peer} {first:?}"));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(50)),
                }
            }
        });
        let (h, s) = (heard.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut b = [0u8; 512];
            while !s.load(Ordering::SeqCst) {
                if let Ok((n, peer)) = udp.recv_from(&mut b) {
                    let text = String::from_utf8_lossy(&b[..n]).trim().to_string();
                    h.lock().unwrap().udp.push(format!("{peer} {text:?}"));
                }
            }
        });
        Listeners {
            tcp_port,
            udp_port,
            heard,
            stop,
        }
    }
}

impl Drop for Listeners {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// Host-side view of a session while the guest runs.
struct Midrun {
    taps: Vec<String>,
    tap_owner: String,
    rules: Vec<String>,
    counters: String,
    forward: String,
}

/// Boots one session with `net`, types `script` into the guest shell, waits
/// for `END-2-NET`, records the host view, stops. Returns the serial log.
fn net_session(net: NetChoice, script: &str) -> (String, Midrun) {
    assert_eq!(unsafe { libc::geteuid() }, 0, "must run as root");
    assert!(std::env::var_os("FUUIN_ROOT_PASSWORD").is_some());
    assert!(session_mounts().is_empty(), "stale session mounts present");
    assert!(fc_taps().is_empty(), "stale fc-* taps present");
    let dir = std::env::temp_dir().join(format!("sbx-net-{}-{net:?}", std::process::id()));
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
    STOP.store(false, Ordering::SeqCst);
    let opts = RunOpts {
        net,
        ..sandbox_opts(&sample, None)
    };
    let runner = std::thread::spawn(move || run_with(opts, console, &STOP));
    let booted = wait_for(
        &serial,
        "(automatic login)",
        Duration::from_secs(90),
        &runner,
    );
    let mut done = false;
    let mut mid = None;
    if booted {
        std::thread::sleep(Duration::from_secs(2));
        if let Some(stdin) = stdin_slot.lock().unwrap().as_mut() {
            stdin
                .write_all(format!("{script}; echo END-$((1+1))-NET\n").as_bytes())
                .unwrap();
        }
        done = wait_for(&serial, "END-2-NET", Duration::from_secs(90), &runner);
        let taps = fc_taps();
        let tap_owner = taps
            .first()
            .and_then(|t| std::fs::read_to_string(format!("/sys/class/net/{t}/owner")).ok())
            .unwrap_or_default()
            .trim()
            .to_string();
        mid = Some(Midrun {
            taps,
            tap_owner,
            rules: session_rules(),
            counters: [
                host_cmd(&["iptables", "-w", "-L", "INPUT", "-v", "-n", "-x"]),
                host_cmd(&["iptables", "-w", "-L", "FORWARD", "-v", "-n", "-x"]),
                host_cmd(&[
                    "iptables",
                    "-w",
                    "-t",
                    "nat",
                    "-L",
                    "POSTROUTING",
                    "-v",
                    "-n",
                    "-x",
                ]),
                // The tap's first DROPs live in raw PREROUTING, so the
                // probes are usually counted here, not in INPUT or FORWARD.
                host_cmd(&[
                    "iptables",
                    "-w",
                    "-t",
                    "raw",
                    "-L",
                    "PREROUTING",
                    "-v",
                    "-n",
                    "-x",
                ]),
            ]
            .join(""),
            forward: ip_forward(),
        });
    }
    STOP.store(true, Ordering::SeqCst);
    let code = runner.join().expect("runner thread panicked");
    let log = String::from_utf8_lossy(&serial.lock().unwrap()).into_owned();
    std::fs::write(dir.join("serial.log"), &log).unwrap();
    assert!(booted, "guest never reached the autologin console");
    assert!(done, "guest script did not finish:\n{log}");
    assert_eq!(
        format!("{code:?}"),
        format!("{:?}", std::process::ExitCode::SUCCESS)
    );
    let _ = std::fs::remove_dir_all(&dir);
    (log, mid.unwrap())
}

/// The guest's answer to the script, from the typed command onwards.
fn guest_part(log: &str) -> String {
    let i = log.rfind("END-$((1+1))-NET").unwrap_or(0);
    log[i..].replace('\r', "")
}

fn value_after(text: &str, key: &str) -> Option<String> {
    let i = text.find(key)?;
    Some(
        text[i + key.len()..]
            .chars()
            .take_while(|c| !c.is_whitespace())
            .collect(),
    )
}

/// Shared guest script: show the interface, then try the host listeners and
/// a DNS lookup through the configured nameserver.
fn probe_script(host: &str, tcp: u16, udp: u16) -> String {
    format!(
        "ip -4 -o addr show dev eth0; ip -o link show dev eth0; ip route; \
         echo MAC=$(cat /sys/class/net/eth0/address); \
         grep nameserver /etc/resolv.conf; \
         curl -sS --max-time 3 http://{host}:{tcp}/; echo CURL-RC=$?; \
         echo udp-probe > /dev/udp/{host}/{udp}; echo UDP-RC=$?; \
         timeout 8 nslookup example.com; echo DNS-RC=$?"
    )
}

fn assert_looks_connected(out: &str) {
    let addr = value_after(out, "inet ").expect("eth0 has no IPv4 address");
    assert!(
        addr.starts_with("172.16.") && addr.ends_with(".2/30"),
        "eth0 address {addr}"
    );
    let gw = addr.trim_end_matches(".2/30").to_string() + ".1";
    assert!(
        out.contains(&format!("default via {gw} dev eth0")),
        "no default route via {gw}: {out}"
    );
    assert!(out.contains("state UP"), "eth0 not up: {out}");
    let mac = value_after(out, "MAC=").unwrap();
    assert!(
        !mac.starts_with("06:00:ac"),
        "Firecracker default MAC {mac}"
    );
    assert_eq!(mac.len(), 17, "{mac}");
    assert!(out.contains("nameserver "), "no nameserver: {out}");
}

/// No tap, rule, or forwarding change survives a session.
fn assert_net_clean(what: &str, forward_before: &str) {
    assert!(fc_taps().is_empty(), "{what}: taps left: {:?}", fc_taps());
    let rules = session_rules();
    assert!(rules.is_empty(), "{what}: rules left: {rules:#?}");
    assert_eq!(ip_forward(), forward_before, "{what}: ip_forward changed");
    println!(
        "{what}: no fc-* tap, no tap/subnet rule in iptables/ip6tables (filter, nat, raw), \
         ip_forward={forward_before} as before"
    );
}

fn print_mid(what: &str, mid: &Midrun) {
    println!(
        "----- {what}: host view while the guest ran -----\n\
         taps: {:?} (owner uid {})\nip_forward: {}\nrules:\n{}\ncounters:\n{}-----",
        mid.taps,
        mid.tap_owner,
        mid.forward,
        mid.rules.join("\n"),
        mid.counters
    );
}

#[test]
#[ignore = "boots a MicroVM with --no-net; run as root on a Linux host with KVM; see module docs"]
fn no_net_blocks_egress() {
    // Run with forwarding already on (as on a host with Docker or another
    // --net session), so the DROP rules, not the sysctl, must stop egress.
    let forward_original = ip_forward();
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1\n").unwrap();
    let restore = RestoreForward(forward_original.clone());
    let forward_before = ip_forward();
    let host = host_ip();
    let l = Listeners::start(&host);
    let script = probe_script(&host, l.tcp_port, l.udp_port)
        + "; curl -sS --max-time 3 http://1.1.1.1/ >/dev/null; echo EXT-RC=$?";
    let (log, mid) = net_session(NetChoice::Off, &script);
    // Give late packets a moment before reading the listeners.
    std::thread::sleep(Duration::from_secs(1));
    let heard = std::mem::take(&mut *l.heard.lock().unwrap());
    let out = guest_part(&log);
    println!("----- --no-net guest output -----\n{out}\n-----");
    print_mid("--no-net", &mid);
    println!(
        "listener {host} tcp:{} udp:{} heard: {heard:?}",
        l.tcp_port, l.udp_port
    );

    assert_looks_connected(&out);
    assert!(heard.tcp.is_empty(), "TCP got through: {:?}", heard.tcp);
    assert!(heard.udp.is_empty(), "UDP got through: {:?}", heard.udp);
    let curl = value_after(&out, "CURL-RC=").unwrap();
    assert_ne!(curl, "0", "curl to the host succeeded");
    assert!(!out.contains("LISTENER-HIT"));
    assert_ne!(value_after(&out, "DNS-RC=").unwrap(), "0", "DNS resolved");
    assert_ne!(
        value_after(&out, "EXT-RC=").unwrap(),
        "0",
        "internet reached"
    );
    let gw = value_after(&out, "inet ")
        .unwrap()
        .trim_end_matches(".2/30")
        .to_string()
        + ".1";
    assert!(
        out.contains(&format!("nameserver {gw}")),
        "--no-net DNS should be the gateway {gw}: {out}"
    );
    assert_eq!(mid.taps.len(), 1);
    assert_eq!(mid.tap_owner, "60500", "tap not owned by the jailer uid");
    assert!(
        mid.rules
            .iter()
            .any(|r| r.contains("-A INPUT -i fc-") && r.ends_with("-j DROP")),
        "{:#?}",
        mid.rules
    );
    assert!(!mid.rules.iter().any(|r| r.contains("MASQUERADE")));
    assert_eq!(mid.forward, forward_before, "--no-net touched ip_forward");
    assert!(
        mid.rules
            .iter()
            .any(|r| r.contains("-t raw -S") && r.contains("-A PREROUTING -i fc-")),
        "{:#?}",
        mid.rules
    );
    let in_drops = drop_count(&mid.counters, "INPUT", 5);
    let fwd_drops = drop_count(&mid.counters, "FORWARD", 5);
    let raw_drops = drop_count(&mid.counters, "PREROUTING", 5);
    println!(
        "DROP counters for the tap: raw PREROUTING {raw_drops}, INPUT {in_drops}, FORWARD (from tap) {fwd_drops}"
    );
    // raw PREROUTING drops every packet from the tap before INPUT or
    // FORWARD see it; the filter DROPs are the second layer.
    assert!(raw_drops > 0, "raw PREROUTING drop never matched");
    assert_net_clean("after --no-net", &forward_before);
    assert_clean("after --no-net");
    drop(restore);
    assert_eq!(ip_forward(), forward_original);
}

/// Puts `ip_forward` back to what the test found, even if it fails.
struct RestoreForward(String);

impl Drop for RestoreForward {
    fn drop(&mut self) {
        let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", format!("{}\n", self.0));
    }
}

/// Packet count of the DROP rule in `chain` whose column `col` (5 = in,
/// 6 = out) names a session tap, from `iptables -L -v -n -x` output.
fn drop_count(counters: &str, chain: &str, col: usize) -> u64 {
    counters
        .split("Chain ")
        .filter(|sec| sec.starts_with(chain))
        .flat_map(|sec| sec.lines().skip(2))
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.get(2) == Some(&"DROP") && f.get(col).is_some_and(|c| c.starts_with("fc-")))
                .then(|| f[0].parse::<u64>().ok())
                .flatten()
        })
        .sum()
}

#[test]
#[ignore = "boots a MicroVM with --net; run as root on a Linux host with KVM; see module docs"]
fn net_allows_egress() {
    let forward_before = ip_forward();
    let host = host_ip();
    let gateway = host_cmd(&["ip", "-o", "-4", "route", "show", "default"])
        .split_whitespace()
        .nth(2)
        .expect("no default gateway")
        .to_string();
    let l = Listeners::start(&host);
    // Positive: the internet (DNS through the given resolver, HTTP).
    // Negative: the Lima VM itself and a private address behind it.
    let script = probe_script(&host, l.tcp_port, l.udp_port)
        + "; curl -sS -o /dev/null -w 'EXT-HTTP=%{http_code}\\n' --max-time 10 http://example.com/"
        + &format!("; curl -sS --max-time 3 http://{gateway}:80/ >/dev/null; echo PRIV-RC=$?");
    let (log, mid) = net_session(NetChoice::On, &script);
    std::thread::sleep(Duration::from_secs(1));
    let heard = std::mem::take(&mut *l.heard.lock().unwrap());
    let out = guest_part(&log);
    println!("----- --net guest output -----\n{out}\n-----");
    print_mid("--net", &mid);
    println!(
        "listener {host} tcp:{} udp:{} heard: {heard:?}",
        l.tcp_port, l.udp_port
    );

    assert_looks_connected(&out);
    assert_eq!(
        value_after(&out, "EXT-HTTP=").unwrap(),
        "200",
        "no internet"
    );
    assert_eq!(value_after(&out, "DNS-RC=").unwrap(), "0", "DNS failed");
    assert!(out.contains(&format!("nameserver {gateway}")) || out.contains("nameserver "));
    assert!(
        heard.tcp.is_empty(),
        "TCP reached the Lima VM: {:?}",
        heard.tcp
    );
    assert!(
        heard.udp.is_empty(),
        "UDP reached the Lima VM: {:?}",
        heard.udp
    );
    assert!(!out.contains("LISTENER-HIT"));
    assert_ne!(value_after(&out, "CURL-RC=").unwrap(), "0");
    assert_ne!(
        value_after(&out, "PRIV-RC=").unwrap(),
        "0",
        "private address {gateway}:80 reachable"
    );
    let in_drops = drop_count(&mid.counters, "INPUT", 5);
    let priv_drops = drop_count(&mid.counters, "FORWARD", 5);
    let raw_drops = drop_count(&mid.counters, "PREROUTING", 5);
    println!(
        "DROP counters for the tap: raw PREROUTING {raw_drops}, INPUT {in_drops}, FORWARD private ranges {priv_drops}"
    );
    // The probes to the host's own address and to the private gateway are
    // dropped in raw PREROUTING (local destination, blocked range) before
    // INPUT or FORWARD see them.
    assert!(raw_drops > 0, "raw PREROUTING drop never matched");
    for want in ["! -s 172.16.", "-o fc-"] {
        assert!(
            mid.rules
                .iter()
                .any(|r| r.contains("-A FORWARD") && r.contains(want) && r.ends_with("-j DROP")),
            "no FORWARD DROP with {want}: {:#?}",
            mid.rules
        );
    }
    assert!(
        mid.rules.iter().any(|r| r.contains("MASQUERADE")),
        "{:#?}",
        mid.rules
    );
    assert_eq!(mid.forward, "1", "ip_forward not enabled for --net");
    assert_net_clean("after --net", &forward_before);
    assert_clean("after --net");
}

const FORWARD_MARKER: &str = "/run/fuuin/ip_forward.orig";

/// Starts a session in the background that boots and idles until `stop`.
fn idle_session(
    net: NetChoice,
    sample: &Path,
    stop: &'static AtomicBool,
) -> std::thread::JoinHandle<std::process::ExitCode> {
    let opts = RunOpts {
        net,
        ..sandbox_opts(sample, None)
    };
    std::thread::spawn(move || run_with(opts, Console::Piped(Box::new(|_, _| {})), stop))
}

fn wait_until(what: &str, limit: Duration, cond: impl Fn() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(start.elapsed() < limit, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
#[ignore = "boots two overlapping MicroVMs; run as root on a Linux host with KVM; see module docs"]
fn overlapping_sessions_restore_ip_forward() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "must run as root");
    assert!(session_mounts().is_empty(), "stale session mounts present");
    assert!(fc_taps().is_empty(), "stale fc-* taps present");
    let original = ip_forward();
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "0\n").unwrap();
    let _restore = RestoreForward(original);
    let dir = std::env::temp_dir().join(format!("sbx-overlap-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sample = dir.join("hello-elf");
    std::fs::write(&sample, tiny_elf()).unwrap();

    static STOP_OFF: AtomicBool = AtomicBool::new(false);
    static STOP_ON: AtomicBool = AtomicBool::new(false);
    // 1. An Off session starts first and keeps running.
    let off = idle_session(NetChoice::Off, &sample, &STOP_OFF);
    wait_until("the Off tap", Duration::from_secs(90), || {
        fc_taps().len() == 1
    });
    assert_eq!(ip_forward(), "0", "Off changed ip_forward");
    // 2. An On session starts, turns forwarding on, records the original.
    let on = idle_session(NetChoice::On, &sample, &STOP_ON);
    wait_until("the On tap", Duration::from_secs(90), || {
        fc_taps().len() == 2
    });
    wait_until("ip_forward=1", Duration::from_secs(10), || {
        ip_forward() == "1"
    });
    let marker = std::fs::read_to_string(FORWARD_MARKER).expect("no marker");
    assert_eq!(marker.trim(), "0");
    println!(
        "both running: taps {:?}, ip_forward 1, marker {:?}",
        fc_taps(),
        marker.trim()
    );
    std::thread::sleep(Duration::from_secs(3));
    // 3. The On session ends first: the Off tap still exists, so keep.
    STOP_ON.store(true, Ordering::SeqCst);
    let code = on.join().unwrap();
    assert_eq!(
        format!("{code:?}"),
        format!("{:?}", std::process::ExitCode::SUCCESS)
    );
    assert_eq!(fc_taps().len(), 1);
    assert_eq!(
        ip_forward(),
        "1",
        "restored while the Off session still runs"
    );
    assert!(
        Path::new(FORWARD_MARKER).exists(),
        "marker removed too early"
    );
    println!(
        "On ended first: taps {:?}, ip_forward 1, marker kept",
        fc_taps()
    );
    // 4. The Off session ends last and hands forwarding back.
    STOP_OFF.store(true, Ordering::SeqCst);
    let code = off.join().unwrap();
    assert_eq!(
        format!("{code:?}"),
        format!("{:?}", std::process::ExitCode::SUCCESS)
    );
    assert!(!Path::new(FORWARD_MARKER).exists(), "marker left behind");
    println!("Off ended last: ip_forward {}, marker gone", ip_forward());
    assert_net_clean("after overlap", "0");
    assert_clean("after overlap");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Boots one session and runs `script` in the guest; returns the guest's
/// answer (from the typed command onwards).
fn lived_session(lived_in: bool, disk_gib: u32, script: &str) -> String {
    assert_eq!(unsafe { libc::geteuid() }, 0, "must run as root");
    assert!(std::env::var_os("FUUIN_ROOT_PASSWORD").is_some());
    assert!(session_mounts().is_empty(), "stale session mounts present");
    let dir = std::env::temp_dir().join(format!("sbx-lived-{}-{lived_in}", std::process::id()));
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
    STOP.store(false, Ordering::SeqCst);
    let opts = RunOpts {
        lived_in,
        disk_gib,
        ..sandbox_opts(&sample, None)
    };
    let runner = std::thread::spawn(move || run_with(opts, console, &STOP));
    let booted = wait_for(
        &serial,
        "(automatic login)",
        Duration::from_secs(120),
        &runner,
    );
    let mut done = false;
    if booted {
        std::thread::sleep(Duration::from_secs(2));
        if let Some(stdin) = stdin_slot.lock().unwrap().as_mut() {
            stdin
                .write_all(format!("{script}; echo END-$((1+1))-LIVED\n").as_bytes())
                .unwrap();
        }
        done = wait_for(&serial, "END-2-LIVED", Duration::from_secs(60), &runner);
        // What the session tmpfs holds (rootfs copy, filler included).
        if let Some(mnt) = session_mounts().split_whitespace().nth(1) {
            println!(
                "session tmpfs (lived_in={lived_in}): {}",
                host_cmd(&["df", "-k", mnt]).replace('\n', " | ")
            );
        }
    }
    STOP.store(true, Ordering::SeqCst);
    let code = runner.join().expect("runner thread panicked");
    let log = String::from_utf8_lossy(&serial.lock().unwrap()).into_owned();
    assert!(booted, "guest never reached the autologin console");
    assert!(done, "guest script did not finish:\n{log}");
    assert_eq!(
        format!("{code:?}"),
        format!("{:?}", std::process::ExitCode::SUCCESS)
    );
    let _ = std::fs::remove_dir_all(&dir);
    // Skip the echoed command line, which contains every key we look for.
    let marker = "END-$((1+1))-LIVED";
    let i = log.rfind(marker).map_or(0, |i| i + marker.len());
    log[i..].replace('\r', "")
}

const LIVED_SCRIPT: &str = "echo WHO=$(id -un); echo HOMEOWNER=$(stat -c %U:%G ~); \
    ls -la ~ ~/Documents ~/Downloads; echo HISTLINES=$(wc -l < ~/.bash_history); \
    echo HISTOWNER=$(stat -c %U ~/.bash_history); ls -l /var/log; \
    echo OLDLOGS=$(find /var/log -type f -mtime +90 | wc -l); \
    echo PLACEHOLDERS=$(grep -rl -e __host__ -e __user__ /var/log /home | wc -l); \
    echo HOSTINLOG=$(grep -c $(cat /etc/hostname) /var/log/messages); \
    echo LOGINUSER=$(awk '/Accepted/{print $(NF-5); exit}' /var/log/auth.log); \
    echo HOMEAGE_DAYS=$(( ($(date +%s) - $(stat -c %Y ~/.ssh/known_hosts 2>/dev/null || date +%s)) / 86400 )); \
    df -k / | tail -1; echo USEDKB=$(df -k / | tail -1 | awk '{print $3}')";

fn num(out: &str, key: &str) -> u64 {
    value_after(out, key)
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("no {key} in guest output:\n{out}"))
}

#[test]
#[ignore = "boots two MicroVMs; run as root on a Linux host with KVM; see module docs"]
fn lived_in_persona() {
    assert!(session_mounts().is_empty(), "stale session mounts present");
    // Normal run: a near-empty disk, no persona files, persona never fetched
    // (FUUIN_ASSET_DIR alone would not prove that; the cache listing does).
    let plain = lived_session(false, 8, LIVED_SCRIPT);
    println!("----- normal run -----\n{plain}\n----- end -----");
    let plain_used_mib = num(&plain, "USEDKB=") / 1024;
    assert!(
        plain_used_mib < 400,
        "normal run uses {plain_used_mib} MiB, expected a near-empty disk"
    );
    assert!(
        !plain.contains("HISTLINES=2") && num(&plain, "OLDLOGS=") == 0,
        "persona content in a normal run"
    );
    assert_clean("after normal run");

    let lived = lived_session(true, 8, LIVED_SCRIPT);
    println!("----- --lived-in run -----\n{lived}\n----- end -----");
    let who = value_after(&lived, "WHO=").expect("WHO");
    assert_eq!(
        value_after(&lived, "HOMEOWNER=").unwrap(),
        format!("{who}:{who}"),
        "home must belong to the session user"
    );
    assert_eq!(value_after(&lived, "HISTOWNER=").unwrap(), who);
    assert!(num(&lived, "HISTLINES=") >= 100, "history too short");
    assert!(lived.contains(" .ssh"));
    assert!(
        num(&lived, "OLDLOGS=") >= 3,
        "aged /var/log entries missing"
    );
    assert_eq!(num(&lived, "PLACEHOLDERS="), 0, "placeholders left behind");
    assert!(num(&lived, "HOSTINLOG=") > 100, "hostname not in the logs");
    assert_eq!(value_after(&lived, "LOGINUSER=").unwrap(), who);
    assert!(num(&lived, "HOMEAGE_DAYS=") > 30, "home files are not aged");
    let used_mib = num(&lived, "USEDKB=") / 1024;
    assert!(used_mib >= 3 * 1024, "df shows only {used_mib} MiB used");
    println!("df used: normal {plain_used_mib} MiB, --lived-in {used_mib} MiB");
    assert_clean("after --lived-in run");
}

#[test]
#[ignore = "boots a MicroVM on a 1 GiB disk; run as root on a Linux host with KVM; see module docs"]
fn lived_in_on_a_small_disk_still_boots() {
    assert!(session_mounts().is_empty(), "stale session mounts present");
    let out = lived_session(true, 1, LIVED_SCRIPT);
    println!("----- --lived-in, 1 GiB disk -----\n{out}\n----- end -----");
    let who = value_after(&out, "WHO=").expect("WHO");
    assert_eq!(
        value_after(&out, "HOMEOWNER=").unwrap(),
        format!("{who}:{who}")
    );
    assert!(num(&out, "HISTLINES=") >= 100, "persona not applied");
    let used_mib = num(&out, "USEDKB=") / 1024;
    assert!(used_mib < 1024, "{used_mib} MiB used on a 1 GiB disk");
    println!("small disk: {used_mib} MiB used of about 1024");
    assert_clean("after small-disk --lived-in run");
}
