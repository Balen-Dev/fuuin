//! Boots a real MicroVM. Linux only, root only, `#[ignore]`d.
//!
//! Run inside the Lima VM as root with the guest assets available:
//!   FUUIN_ASSET_DIR=<dir with vmlinux-aarch64, rootfs-aarch64.ext4>
//!   FUUIN_ROOT_PASSWORD=<anything>
//!   <test binary> --ignored boots_and_runs_sample --nocapture
//!
//! The serial console is captured through pipes (`Console::Piped`) instead
//! of being inherited: a reader thread collects everything the guest prints,
//! and the test types commands into the autologin shell.

#![cfg(target_os = "linux")]

use fuuin::cli::NetChoice;
use fuuin::sandbox::runner::{Console, RunOpts, run_with};
use std::io::{Read, Write};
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

fn wait_for(
    buf: &Mutex<Vec<u8>>,
    needle: &str,
    limit: Duration,
    runner: &std::thread::JoinHandle<std::process::ExitCode>,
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
