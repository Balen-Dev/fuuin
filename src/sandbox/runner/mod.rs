//! Linux-side sandbox runner: guest assets and MicroVM orchestration.
//!
//! [`run`] performs one sandbox session: assets, RAM-backed session tmpfs,
//! per-session rootfs copy, sample disk, jailed Firecracker, boot. It then
//! attaches the analyst's terminal to the guest console through
//! [`console::bridge`] and, when they detach, the guest exits, or a signal
//! arrives, tears everything down. Teardown runs on every path: explicit
//! calls on normal returns, `Drop` guards (Firecracker, then the session
//! tmpfs) on early returns and panics, and a SIGINT/SIGTERM/SIGHUP handler
//! that only sets a flag the bridge polls.

pub mod assets;
pub mod console;
pub mod disk;
pub mod firecracker;
pub mod net;
pub mod rootfs;
pub mod session;

use crate::cli::NetChoice;
use crate::persona;
use crate::ui::{Phase, error_panel, note};
use clap::Parser;
use console::ExitReason;
use firecracker::{ConsoleIo, Firecracker, JailSpec, VmConfig};
use session::Session;
use std::fs;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, ChildStdout, ExitCode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Environment variable carrying the guest root password into the runner.
pub const ROOT_PASSWORD_ENV: &str = "FUUIN_ROOT_PASSWORD";

const JAILER_BIN: &str = "/usr/local/bin/jailer";
const FIRECRACKER_BIN: &str = "/usr/local/bin/firecracker";

/// Options for one sandbox session.
#[derive(Debug, Clone)]
pub struct RunOpts {
    pub sample: PathBuf,
    pub net: NetChoice,
    pub user: Option<String>,
    pub hostname: Option<String>,
    pub lived_in: bool,
    pub cpus: u32,
    pub mem_mib: u32,
    pub disk_gib: u32,
    /// Full kernel boot log on the console instead of a spinner.
    pub verbose: bool,
}

/// Arguments of the hidden `fuuin __run-sandbox` command: what the front
/// passes to the runner. The root password never appears here, only the
/// path of a 0600 file in `/dev/shm` that the runner reads and unlinks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerArgs {
    pub sample: PathBuf,
    pub net: NetChoice,
    pub password_file: PathBuf,
    pub user: Option<String>,
    pub hostname: Option<String>,
    pub lived_in: bool,
    pub cpus: u32,
    pub mem_mib: u32,
    pub disk_gib: u32,
    pub verbose: bool,
    pub rail: bool,
}

impl RunnerArgs {
    /// Parses the arguments that follow `__run-sandbox`.
    pub fn parse(args: &[String]) -> Result<RunnerArgs, clap::Error> {
        let r = RawRunnerArgs::try_parse_from(args)?;
        Ok(RunnerArgs {
            sample: r.sample,
            net: r.net,
            password_file: r.password_file,
            user: r.user,
            hostname: r.hostname,
            lived_in: r.lived_in,
            cpus: r.cpus,
            mem_mib: r.mem,
            disk_gib: r.disk,
            verbose: r.verbose,
            rail: r.rail,
        })
    }

    /// The argument list [`RunnerArgs::parse`] accepts back.
    pub fn to_args(&self) -> Vec<String> {
        let mut a = vec![
            "--sample".to_string(),
            self.sample.to_string_lossy().into_owned(),
            "--net".to_string(),
            match self.net {
                NetChoice::On => "on",
                NetChoice::Off => "off",
            }
            .to_string(),
            "--password-file".to_string(),
            self.password_file.to_string_lossy().into_owned(),
        ];
        if let Some(u) = &self.user {
            a.extend(["--user".to_string(), u.clone()]);
        }
        if let Some(h) = &self.hostname {
            a.extend(["--hostname".to_string(), h.clone()]);
        }
        if self.lived_in {
            a.push("--lived-in".to_string());
        }
        a.extend([
            "--cpus".to_string(),
            self.cpus.to_string(),
            "--mem".to_string(),
            self.mem_mib.to_string(),
            "--disk".to_string(),
            self.disk_gib.to_string(),
        ]);
        if self.verbose {
            a.push("--verbose".to_string());
        }
        if self.rail {
            a.push("--rail".to_string());
        }
        a
    }

    /// The session options, without the password file.
    pub fn opts(&self) -> RunOpts {
        RunOpts {
            sample: self.sample.clone(),
            net: self.net,
            user: self.user.clone(),
            hostname: self.hostname.clone(),
            lived_in: self.lived_in,
            cpus: self.cpus,
            mem_mib: self.mem_mib,
            disk_gib: self.disk_gib,
            verbose: self.verbose,
        }
    }
}

#[derive(clap::Parser, Debug)]
#[command(name = "fuuin __run-sandbox", no_binary_name = true)]
struct RawRunnerArgs {
    #[arg(long, value_name = "PATH")]
    sample: PathBuf,
    #[arg(long, value_enum)]
    net: NetChoice,
    #[arg(long, value_name = "PATH")]
    password_file: PathBuf,
    #[arg(long, value_name = "NAME")]
    user: Option<String>,
    #[arg(long, value_name = "NAME")]
    hostname: Option<String>,
    #[arg(long)]
    lived_in: bool,
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
    cpus: u32,
    #[arg(long, value_name = "MIB", value_parser = clap::value_parser!(u32).range(1..))]
    mem: u32,
    #[arg(long, value_name = "GIB", value_parser = clap::value_parser!(u32).range(1..))]
    disk: u32,
    #[arg(long)]
    verbose: bool,
    #[arg(long)]
    rail: bool,
}

/// Where the front puts the password file, and its name prefix.
pub const PASSWORD_DIR: &str = "/dev/shm";
pub const PASSWORD_PREFIX: &str = "fuuin-pw-";

/// Reads the root password from `path` and unlinks the file straight away,
/// whether or not the read worked. Only a file directly under `/dev/shm`
/// named `fuuin-pw-*` is accepted (and only such a path is ever unlinked);
/// it is opened without following symlinks and must be a regular file with
/// mode 0600. One trailing newline is dropped.
pub fn take_password_file(path: &Path) -> io::Result<String> {
    take_password_file_in(Path::new(PASSWORD_DIR), path)
}

fn take_password_file_in(dir: &Path, path: &Path) -> io::Result<String> {
    let named_ok = path.parent() == Some(dir)
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(PASSWORD_PREFIX) && n.len() > PASSWORD_PREFIX.len());
    if !named_ok {
        return Err(io::Error::other(format!(
            "{} is not a password file the front created ({}/{}*)",
            path.display(),
            dir.display(),
            PASSWORD_PREFIX
        )));
    }
    let read = read_private_file(path);
    let removed = fs::remove_file(path);
    let mut pw = read?;
    removed?;
    if pw.ends_with('\n') {
        pw.pop();
    }
    Ok(pw)
}

/// Opens `path` with `O_NOFOLLOW | O_NONBLOCK` (no symlink, no FIFO hang)
/// and reads it only if `fstat` shows a regular file with mode 0600.
fn read_private_file(path: &Path) -> io::Result<String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = f.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::other(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.mode() & 0o7777 != 0o600 {
        return Err(io::Error::other(format!(
            "{} has mode {:o}, not 600",
            path.display(),
            meta.mode() & 0o7777
        )));
    }
    let mut s = String::new();
    f.read_to_string(&mut s)?;
    Ok(s)
}

/// Prefix of the RAM staging dirs the macOS front creates under `/dev/shm`.
pub const STAGING_PREFIX: &str = "fuuin-stage-";

/// The staging dir holding `sample` when the front copied it into
/// `/dev/shm/fuuin-stage-*/`; `None` for a sample the runner must not move
/// (the analyst's own file on native Linux).
pub fn staging_dir_of(sample: &Path) -> Option<&Path> {
    let dir = sample.parent()?;
    let name = dir.file_name()?.to_str()?;
    (dir.parent() == Some(Path::new("/dev/shm"))
        && name.starts_with(STAGING_PREFIX)
        && name.len() > STAGING_PREFIX.len())
    .then_some(dir)
}

/// Entry point of `fuuin __run-sandbox`: parse, take the password from its
/// file, run the session attached to this terminal.
pub fn run_cli(args: &[String]) -> ExitCode {
    let parsed = match RunnerArgs::parse(args) {
        Ok(a) => a,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(2);
        }
    };
    let password = match take_password_file(&parsed.password_file) {
        Ok(p) => p,
        Err(e) => {
            error_panel(
                format!("could not read the root password file: {e}"),
                "Run the sandbox through `fuuin --sandbox`, which writes this file.",
            );
            return ExitCode::FAILURE;
        }
    };
    if parsed.rail && !crate::ui::is_plain() {
        crate::ui::set_look(crate::ui::Look::Rail);
    }
    let stop = install_stop_handlers();
    match session_main(parsed.opts(), Some(password), Console::Inherit, stop) {
        Ok(_) => ExitCode::SUCCESS,
        Err(()) => ExitCode::FAILURE,
    }
}

/// How the guest serial console is wired for [`run_with`].
pub enum Console {
    /// Bridge the runner's own stdin/stdout (raw mode if a terminal).
    Inherit,
    /// Bridge these host-side fds instead of stdin/stdout (raw mode if
    /// `input` is a terminal). Tests pass a pseudo-terminal here.
    Bridged { input: OwnedFd, output: OwnedFd },
    /// No bridge: Firecracker's raw pipes go to this callback right after
    /// boot, and the runner waits for Firecracker to exit or the stop flag.
    Piped(Box<dyn FnOnce(ChildStdin, ChildStdout) + Send>),
}

static SIGNALLED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    // Async-signal-safe: a single lock-free atomic store, nothing else.
    SIGNALLED.store(true, Ordering::SeqCst);
}

/// Installs SIGINT/SIGTERM/SIGHUP handlers that only set a stop flag, and
/// returns that flag (cleared). The bridge and the wait loop poll it, so a
/// signal leads to an orderly teardown rather than an abrupt exit.
pub fn install_stop_handlers() -> &'static AtomicBool {
    SIGNALLED.store(false, Ordering::SeqCst);
    let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: a zeroed sigaction with an empty mask and a handler that
        // only stores to an atomic. No SA_RESTART, so blocking calls return
        // EINTR and the flag is seen promptly.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handler;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = 0;
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
    &SIGNALLED
}

/// Runs one sandbox session attached to the runner's terminal. The root
/// password comes from `FUUIN_ROOT_PASSWORD`. Returns when the analyst
/// detaches, Firecracker exits, or the runner receives SIGINT/SIGTERM/SIGHUP;
/// teardown always runs.
pub fn run(opts: RunOpts) -> ExitCode {
    let stop = install_stop_handlers();
    run_with(opts, Console::Inherit, stop)
}

/// [`run`] with an injectable console and stop flag (used by tests).
pub fn run_with(opts: RunOpts, console: Console, stop: &AtomicBool) -> ExitCode {
    match run_session(opts, console, stop) {
        Ok(_) => ExitCode::SUCCESS,
        Err(()) => ExitCode::FAILURE,
    }
}

/// [`run_with`], reporting why the console session ended. `Err` means a
/// step failed (already reported to the user); teardown has run either way.
#[allow(clippy::result_unit_err)]
pub fn run_session(opts: RunOpts, console: Console, stop: &AtomicBool) -> Result<ExitReason, ()> {
    session_main(opts, None, console, stop)
}

/// Runs `f` inside a progress phase; on error shows `what_to_do`.
fn step<T>(label: &str, what_to_do: &str, f: impl FnOnce() -> io::Result<T>) -> Result<T, ()> {
    let p = Phase::start(label);
    match f() {
        Ok(v) => {
            p.ok();
            Ok(v)
        }
        Err(e) => {
            p.fail(e.to_string(), what_to_do);
            Err(())
        }
    }
}

fn pick_name(
    given: Option<String>,
    random: fn() -> String,
    valid: fn(&str) -> bool,
    what: &str,
) -> Result<String, ()> {
    match given {
        None => Ok(random()),
        Some(n) if valid(&n) => {
            if persona::is_blocklisted(&n) {
                note(format!(
                    "{what} {n:?} looks like an analysis machine; samples may notice"
                ));
            }
            Ok(n)
        }
        Some(n) => {
            error_panel(
                format!("{what} {n:?} is not valid"),
                format!("Use lowercase letters, digits and dashes for the {what}."),
            );
            Err(())
        }
    }
}

/// `password` is the one read from `--password-file`; `None` falls back to
/// `FUUIN_ROOT_PASSWORD` (the library and test entry points).
fn session_main(
    mut opts: RunOpts,
    password: Option<String>,
    console: Console,
    stop: &AtomicBool,
) -> Result<ExitReason, ()> {
    let password = match password.or_else(|| std::env::var(ROOT_PASSWORD_ENV).ok()) {
        Some(p) if rootfs::valid_password(&p) => p,
        _ => {
            error_panel(
                "no usable root password for the sandbox",
                format!(
                    "Use a non-empty single-line password (--root-password, or \
                     {ROOT_PASSWORD_ENV} for the library entry point)."
                ),
            );
            return Err(());
        }
    };
    let user = pick_name(
        opts.user.clone(),
        persona::random_user,
        rootfs::valid_username,
        "user name",
    )?;
    let hostname = pick_name(
        opts.hostname.clone(),
        persona::random_hostname,
        rootfs::valid_hostname,
        "hostname",
    )?;
    if !opts.sample.is_file() {
        error_panel(
            format!("sample {} is not a readable file", opts.sample.display()),
            "Pass the path of the file to analyse.",
        );
        return Err(());
    }

    step(
        "Checking Firecracker",
        "Install firecracker and jailer into /usr/local/bin (see the install script).",
        || {
            firecracker::require_binary(Path::new(JAILER_BIN))?;
            firecracker::require_binary(Path::new(FIRECRACKER_BIN))
        },
    )?;

    let dl = assets::downloader_from_env();
    let assets = step(
        "Preparing guest image",
        "Check network access to the release, or set FUUIN_ASSET_DIR.",
        || {
            assets::ensure_assets(
                std::env::consts::ARCH,
                opts.lived_in,
                &assets::default_cache_dir(),
                dl.as_ref(),
            )
        },
    )?;

    let budget = step(
        "Sizing session memory",
        "Give the Linux VM more RAM or lower --mem.",
        || {
            let host = session::host_mem_mib()?;
            session::session_budget_mib(host, u64::from(opts.mem_mib), session::host_headroom_mib())
                .ok_or_else(|| {
                    io::Error::other(format!(
                        "{host} MiB RAM cannot hold a {} MiB guest plus a session",
                        opts.mem_mib
                    ))
                })
        },
    )?;

    let mut sess = step(
        "Creating RAM-backed session",
        "Run the runner as root on a Linux host with tmpfs.",
        || Session::create(budget),
    )?;

    let staged = staging_dir_of(&opts.sample).map(Path::to_path_buf);
    if let Some(stage) = staged {
        let moved = step(
            "Moving sample into session",
            "Check free RAM in the Linux VM.",
            || {
                let name = disk::sample_file_name(&opts.sample)?;
                let dir = sess.dir().join("sample");
                fs::create_dir(&dir)?;
                let dest = dir.join(name);
                fs::copy(&opts.sample, &dest)?;
                fs::remove_dir_all(&stage)?;
                Ok(dest)
            },
        );
        match moved {
            Ok(dest) => opts.sample = dest,
            Err(()) => {
                let _ = sess.teardown();
                return Err(());
            }
        }
    }

    let result = boot_and_attach(
        &opts, &sess, &assets, &password, &user, &hostname, console, stop,
    );
    drop(password);

    let torn = step(
        "Tearing down session",
        "Check `mount | grep /run/fuuin` and unmount leftovers by hand.",
        || sess.teardown(),
    );
    torn.and(result)
}

#[allow(clippy::too_many_arguments)]
fn boot_and_attach(
    opts: &RunOpts,
    sess: &Session,
    assets: &assets::Assets,
    password: &str,
    user: &str,
    hostname: &str,
    console: Console,
    stop: &AtomicBool,
) -> Result<ExitReason, ()> {
    let work = sess.dir().join("work");
    let kernel = work.join("vmlinux");
    let rootfs_img = work.join("rootfs.ext4");
    let data_img = work.join("data.ext4");

    step(
        "Copying guest root filesystem",
        "Check free RAM in the Linux VM and e2fsprogs being installed.",
        || {
            fs::create_dir(&work)?;
            fs::copy(&assets.kernel, &kernel)?;
            rootfs::copy_rootfs(&assets.rootfs, &rootfs_img, opts.disk_gib)
        },
    )?;
    step(
        "Personalising guest",
        "Follow the message above; otherwise check that shadow (useradd, chpasswd) \
         and e2fsprogs (tune2fs) are installed on the Linux host.",
        || {
            rootfs::prepare_rootfs(
                &rootfs_img,
                password,
                user,
                hostname,
                opts.lived_in,
                assets.persona.as_deref(),
            )
        },
    )?;
    step(
        "Building sample disk",
        "Check that e2fsprogs (mkfs.ext4) is installed on the Linux host.",
        || disk::build_sample_disk(&opts.sample, &data_img),
    )?;
    // Declared before Firecracker, so on an early return Firecracker is
    // dropped (stopped) first and the tap and rules go after it.
    let mut netdev = step(
        match opts.net {
            NetChoice::On => "Connecting guest network (internet allowed)",
            NetChoice::Off => "Connecting guest network (no internet)",
        },
        "Check that iproute2 and iptables are installed and the runner is root.",
        || net::setup_net(sess.id(), opts.net),
    )?;

    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let vm = VmConfig {
        cpus: opts.cpus,
        mem_mib: opts.mem_mib,
        kernel,
        rootfs: rootfs_img,
        sample_disk: Some(data_img),
        boot_args: firecracker::boot_args(
            firecracker::host_timezone().as_deref(),
            epoch,
            netdev.guest(),
            !opts.verbose,
        ),
        net: Some(firecracker::NetIface {
            tap: netdev.tap().to_string(),
            mac: netdev.mac().to_string(),
        }),
    };
    let jail = JailSpec {
        id: sess.id().to_string(),
        chroot_base: sess.dir().join("jail"),
        uid: firecracker::JAIL_UID,
        gid: firecracker::JAIL_GID,
        jailer_bin: PathBuf::from(JAILER_BIN),
        firecracker_bin: PathBuf::from(FIRECRACKER_BIN),
    };
    let mut fc = step(
        "Starting MicroVM",
        "Check /dev/kvm, cgroup v2, and that the jailer runs as root.",
        || {
            let fc = Firecracker::launch_jailed(&jail, &vm, ConsoleIo::Piped)?;
            fc.instance_start()?;
            Ok(fc)
        },
    )?;

    let attached = match console {
        Console::Piped(hand) => {
            let c = fc.child_mut();
            if let (Some(i), Some(o)) = (c.stdin.take(), c.stdout.take()) {
                hand(i, o);
            }
            Ok(wait_for_exit(&mut fc, stop))
        }
        Console::Inherit => attach(
            &mut fc,
            io::stdin().as_fd(),
            io::stdout().as_fd(),
            stop,
            opts.verbose,
        ),
        Console::Bridged { input, output } => {
            attach(&mut fc, input.as_fd(), output.as_fd(), stop, opts.verbose)
        }
    };
    let stopped = step(
        "Stopping MicroVM",
        "Kill the leftover firecracker process by hand.",
        || fc.stop(Duration::from_secs(3)),
    );
    // Fail closed: if Firecracker may still be running, the tap is removed
    // but its isolation rules stay, and the error lists them.
    let vm_stopped = stopped.is_ok();
    let unplugged = step(
        "Removing guest network",
        "Follow the commands above once no firecracker process remains.",
        || netdev.teardown(vm_stopped),
    );
    let stopped = stopped.and(unplugged);
    match attached {
        Ok(reason) => stopped.map(|()| reason),
        Err(e) => {
            error_panel(
                format!("console bridge failed: {e}"),
                "The session was torn down. Check that the runner has a terminal.",
            );
            Err(())
        }
    }
}

const ATTACH_HINT: &str = "Attached to the guest console. Press Ctrl-] three times within two \
     seconds to detach and end the session. Ctrl-C goes to the guest.";
const SHORT_ATTACH_HINT: &str = "Ctrl-] three times ends the session · Ctrl-C goes to the guest";

/// Banner, bridge, and a closing note saying why the console ended.
fn attach(
    fc: &mut Firecracker,
    input: std::os::fd::BorrowedFd<'_>,
    output: std::os::fd::BorrowedFd<'_>,
    stop: &AtomicBool,
    verbose: bool,
) -> io::Result<ExitReason> {
    let boot = if verbose {
        note(ATTACH_HINT);
        None
    } else {
        // The hint comes after the spinner, right above the prompt.
        Some(console::BootScreen::new(
            crate::ui::look(),
            SHORT_ATTACH_HINT,
            std::time::Instant::now(),
        ))
    };
    let reason = console::bridge(fc, input, output, stop, boot);
    // The terminal is back in cooked mode; start on a clean line.
    println!();
    if let Ok(r) = &reason {
        note(match r {
            ExitReason::Detached => "Detached from the guest console.",
            ExitReason::GuestExited => "The guest shut down.",
            ExitReason::Signal => "Interrupted; ending the session.",
        });
    }
    reason
}

/// Without a bridge: waits for Firecracker to exit or the stop flag.
fn wait_for_exit(fc: &mut Firecracker, stop: &AtomicBool) -> ExitReason {
    loop {
        if !matches!(fc.try_wait(), Ok(None)) {
            return ExitReason::GuestExited;
        }
        if stop.load(Ordering::SeqCst) {
            return ExitReason::Signal;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full() -> RunnerArgs {
        RunnerArgs {
            sample: PathBuf::from("/dev/shm/fuuin-stage-ab12/hello elf"),
            net: NetChoice::On,
            password_file: PathBuf::from("/dev/shm/fuuin-pw-cd34"),
            user: Some("alice".into()),
            hostname: Some("web-02".into()),
            lived_in: true,
            cpus: 4,
            mem_mib: 4096,
            disk_gib: 16,
            verbose: true,
            rail: true,
        }
    }

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn runner_args_round_trip_full() {
        let a = full();
        assert_eq!(RunnerArgs::parse(&a.to_args()).unwrap(), a);
    }

    #[test]
    fn runner_args_round_trip_rail() {
        let a = full();
        let args = a.to_args();
        assert!(args.iter().any(|s| s == "--rail"));
        assert_eq!(RunnerArgs::parse(&args).unwrap(), a);
        let m = RunnerArgs {
            rail: false,
            ..full()
        };
        assert!(!m.to_args().iter().any(|s| s == "--rail"));
    }

    #[test]
    fn runner_args_round_trip_minimal() {
        let a = RunnerArgs {
            net: NetChoice::Off,
            user: None,
            hostname: None,
            lived_in: false,
            verbose: false,
            rail: false,
            ..full()
        };
        let args = a.to_args();
        assert!(
            !args
                .iter()
                .any(|s| s == "--user" || s == "--lived-in" || s == "--verbose")
        );
        assert_eq!(RunnerArgs::parse(&args).unwrap(), a);
    }

    #[test]
    fn runner_args_parse_explicit() {
        let a = RunnerArgs::parse(&strs(&[
            "--sample",
            "/s/x",
            "--net",
            "off",
            "--password-file",
            "/dev/shm/p",
            "--cpus",
            "2",
            "--mem",
            "2048",
            "--disk",
            "16",
        ]))
        .unwrap();
        assert_eq!(a.net, NetChoice::Off);
        assert_eq!((a.cpus, a.mem_mib, a.disk_gib), (2, 2048, 16));
        assert_eq!(a.password_file, PathBuf::from("/dev/shm/p"));
    }

    #[test]
    fn runner_args_require_password_file_and_sizes() {
        assert!(RunnerArgs::parse(&strs(&["--sample", "/s", "--net", "off"])).is_err());
        assert!(
            RunnerArgs::parse(&strs(&[
                "--sample",
                "/s",
                "--net",
                "maybe",
                "--password-file",
                "/p",
                "--cpus",
                "2",
                "--mem",
                "2048",
                "--disk",
                "16",
            ]))
            .is_err()
        );
    }

    #[test]
    fn staging_dir_only_for_front_staging() {
        let p = Path::new("/dev/shm/fuuin-stage-Ab12/hello");
        assert_eq!(
            staging_dir_of(p),
            Some(Path::new("/dev/shm/fuuin-stage-Ab12"))
        );
        for other in [
            "/home/u/hello",
            "/dev/shm/hello",
            "/dev/shm/fuuin-stage-/hello",
            "/dev/shm/other-dir/hello",
            "/dev/shm/x/fuuin-stage-a/hello",
            "/tmp/fuuin-stage-a/hello",
        ] {
            assert_eq!(staging_dir_of(Path::new(other)), None, "{other}");
        }
    }

    /// A private scratch dir standing in for `/dev/shm`.
    fn shm(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pwtest-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir(&d).unwrap();
        d
    }

    fn write_mode(p: &Path, body: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::write(p, body).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn password_file_is_read_and_unlinked() {
        let d = shm("ok");
        let p = d.join("fuuin-pw-AbC123");
        write_mode(&p, "s3cret\n", 0o600);
        assert_eq!(take_password_file_in(&d, &p).unwrap(), "s3cret");
        assert!(!p.exists());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn password_file_wrong_mode_refused_and_unlinked() {
        let d = shm("mode");
        let p = d.join("fuuin-pw-AbC123");
        write_mode(&p, "s3cret", 0o644);
        assert!(take_password_file_in(&d, &p).is_err());
        assert!(!p.exists(), "our own file must still be removed");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn password_file_outside_shm_is_never_touched() {
        let d = shm("outside");
        let sub = d.join("sub");
        fs::create_dir(&sub).unwrap();
        let other = std::env::temp_dir().join(format!("pwtest-{}-x", std::process::id()));
        fs::create_dir_all(&other).unwrap();
        let cases = [
            d.join("other-name"),
            d.join("fuuin-pw-"),
            sub.join("fuuin-pw-AbC123"),
            other.join("fuuin-pw-AbC123"),
        ];
        for p in &cases {
            write_mode(p, "x", 0o600);
            assert!(take_password_file_in(&d, p).is_err(), "{}", p.display());
            assert!(p.exists(), "{} was unlinked", p.display());
        }
        let dotted = d.join("sub").join("..").join("fuuin-pw-dotdot");
        write_mode(&d.join("fuuin-pw-dotdot"), "x", 0o600);
        assert!(take_password_file_in(&d, &dotted).is_err());
        assert!(d.join("fuuin-pw-dotdot").exists());
        fs::remove_dir_all(&d).unwrap();
        fs::remove_dir_all(&other).unwrap();
    }

    #[test]
    fn password_symlink_refused_target_untouched() {
        let d = shm("link");
        let target = d.join("target");
        write_mode(&target, "x", 0o600);
        let link = d.join("fuuin-pw-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(take_password_file_in(&d, &link).is_err());
        assert!(fs::symlink_metadata(&link).is_err(), "link left behind");
        assert_eq!(fs::read_to_string(&target).unwrap(), "x");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn password_fifo_refused_without_blocking() {
        let d = shm("fifo");
        let p = d.join("fuuin-pw-fifo");
        let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
        // SAFETY: mkfifo on a NUL-terminated path in our own scratch dir.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(take_password_file_in(&d, &p).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn missing_password_file_errors() {
        let d = shm("missing");
        assert!(take_password_file_in(&d, &d.join("fuuin-pw-none")).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn runner_args_to_opts() {
        let o = full().opts();
        assert_eq!(o.sample, full().sample);
        assert_eq!((o.cpus, o.mem_mib, o.disk_gib), (4, 4096, 16));
        assert!(o.lived_in);
        assert_eq!(o.user.as_deref(), Some("alice"));
    }
}
