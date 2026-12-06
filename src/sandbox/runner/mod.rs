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
pub mod evidence;
pub mod firecracker;
pub mod ksyms;
pub mod net;
pub mod rootfs;
pub mod session;
pub mod sweep;

use crate::cli::{MemoryCheck, NetChoice};
use crate::persona;
use crate::ui::{Phase, error_panel, note};
use clap::Parser;
use console::ExitReason;
pub use evidence::meta::UNEXPECTED_END_EXIT;
use evidence::meta::{EndMeta, classify_end};
use firecracker::{ConsoleIo, Firecracker, JailSpec, VmConfig};
use session::Session;
use std::fs;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, ChildStdout, ExitCode, ExitStatus};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
    /// Whether and when to compare guest kernel memory with its login state.
    pub memory_check: MemoryCheck,
    /// Where to write the session's evidence folder; `None` writes none.
    pub evidence: Option<evidence::EvidenceSpec>,
    /// Guest-image cache; `None` uses [`assets::default_cache_dir`].
    pub cache_dir: Option<PathBuf>,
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
    pub memory_check: MemoryCheck,
    pub rail: bool,
    pub evidence_dir: Option<PathBuf>,
    pub session_name: Option<String>,
    pub owner: Option<(u32, u32)>,
    pub cache_dir: Option<PathBuf>,
}

impl RunnerArgs {
    /// Parses the arguments that follow `__run-sandbox`.
    pub fn parse(args: &[String]) -> Result<RunnerArgs, clap::Error> {
        let r = RawRunnerArgs::try_parse_from(args)?;
        let bad = |msg: &str| clap::Error::raw(clap::error::ErrorKind::ValueValidation, msg);
        if let Some(n) = &r.session_name
            && !crate::home::is_session_name(n)
        {
            return Err(bad(&format!(
                "--session-name {n:?} is not a session name\n"
            )));
        }
        if r.cache_dir.as_ref().is_some_and(|d| !d.is_absolute()) {
            return Err(bad("--cache-dir must be an absolute path\n"));
        }
        if r.evidence_dir.is_some() && r.session_name.is_none() {
            return Err(bad("--evidence-dir needs --session-name\n"));
        }
        // A named cache is the user's own folder, only ever touched as the
        // user; without an owner it would be touched as root.
        if r.cache_dir.is_some() && r.owner.is_none() {
            return Err(bad("--cache-dir needs --owner\n"));
        }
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
            memory_check: r.memory_check,
            rail: r.rail,
            evidence_dir: r.evidence_dir,
            session_name: r.session_name,
            owner: r.owner,
            cache_dir: r.cache_dir,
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
        if self.memory_check != MemoryCheck::Off {
            a.extend(["--memory-check".to_string(), self.memory_check.to_string()]);
        }
        if self.rail {
            a.push("--rail".to_string());
        }
        if let Some(d) = &self.evidence_dir {
            a.extend([
                "--evidence-dir".to_string(),
                d.to_string_lossy().into_owned(),
            ]);
        }
        if let Some(n) = &self.session_name {
            a.extend(["--session-name".to_string(), n.clone()]);
        }
        if let Some((uid, gid)) = self.owner {
            a.extend(["--owner".to_string(), format!("{uid}:{gid}")]);
        }
        if let Some(d) = &self.cache_dir {
            a.extend(["--cache-dir".to_string(), d.to_string_lossy().into_owned()]);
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
            memory_check: self.memory_check,
            evidence: match (&self.evidence_dir, &self.session_name) {
                (Some(dir), Some(name)) => Some(evidence::EvidenceSpec {
                    dir: dir.clone(),
                    name: name.clone(),
                    owner: self.owner,
                }),
                _ => None,
            },
            cache_dir: self.cache_dir.clone(),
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
    #[arg(long, value_name = "MODE", value_parser = clap::value_parser!(MemoryCheck), default_value = "off")]
    memory_check: MemoryCheck,
    #[arg(long)]
    rail: bool,
    #[arg(long, value_name = "PATH")]
    evidence_dir: Option<PathBuf>,
    #[arg(long, value_name = "NAME")]
    session_name: Option<String>,
    #[arg(long, value_name = "UID:GID", value_parser = parse_owner)]
    owner: Option<(u32, u32)>,
    #[arg(long, value_name = "PATH")]
    cache_dir: Option<PathBuf>,
}

fn parse_owner(s: &str) -> Result<(u32, u32), String> {
    let (u, g) = s.split_once(':').ok_or("expected uid:gid")?;
    Ok((
        u.parse().map_err(|_| "uid is not a number")?,
        g.parse().map_err(|_| "gid is not a number")?,
    ))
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

/// The only PATH the root runner searches: root-owned system directories.
pub const SYSTEM_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// Sets PATH to [`SYSTEM_PATH`]. The root entry points (`__run-sandbox`
/// and `__kernel-symbols`) start mount, tcpdump, debugfs, useradd and
/// other tools by bare name. Without sudo's secure_path the caller's PATH
/// reaches the process, and a directory the user can write early in it
/// would turn a planted `mount` into root code.
///
/// # Safety
///
/// Call it only while no other thread exists (first thing in a root entry
/// point, after main has only parsed arguments), since another thread
/// could be reading the environment.
pub unsafe fn pin_system_path() {
    // SAFETY: the caller guarantees no other thread is running.
    unsafe { std::env::set_var("PATH", SYSTEM_PATH) };
}

/// Entry point of `fuuin __run-sandbox`: pin PATH, parse, take the
/// password from its file, run the session attached to this terminal.
pub fn run_cli(args: &[String]) -> ExitCode {
    // SAFETY: this is the first thing the `__run-sandbox` entry does,
    // before any thread is started (main has only parsed arguments), so no
    // other thread can be reading the environment.
    unsafe { pin_system_path() };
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
    let front_alerts = parsed.evidence_dir.is_some();
    exit_code(&session_main(
        parsed.opts(),
        Some(password),
        Console::Inherit,
        stop,
        front_alerts,
        None,
    ))
}

/// Failure for a failed step, [`UNEXPECTED_END_EXIT`] for an unexpected
/// end, success otherwise.
fn exit_code(r: &Result<(ExitReason, Option<EndMeta>), ()>) -> ExitCode {
    match r {
        Ok((_, Some(end))) if end.unexpected => ExitCode::from(UNEXPECTED_END_EXIT),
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
/// Every stop signal received, never reset. A step that runs after the
/// session already ended on a signal (the disk comparison) stops only on
/// a signal that arrives after it started.
static SIGNALS: AtomicU64 = AtomicU64::new(0);

extern "C" fn on_signal(_: libc::c_int) {
    // Async-signal-safe: lock-free atomic operations, nothing else.
    SIGNALS.fetch_add(1, Ordering::SeqCst);
    SIGNALLED.store(true, Ordering::SeqCst);
}

/// How many stop signals the runner has received so far.
pub fn signal_count() -> u64 {
    SIGNALS.load(Ordering::SeqCst)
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
    exit_code(&run_session_meta(opts, console, stop))
}

/// [`run_with`], reporting why the console session ended. `Err` means a
/// step failed (already reported to the user); teardown has run either way.
#[allow(clippy::result_unit_err)]
pub fn run_session(opts: RunOpts, console: Console, stop: &AtomicBool) -> Result<ExitReason, ()> {
    run_session_meta(opts, console, stop).map(|(reason, _)| reason)
}

/// [`run_session`], also returning the `end` block written to `meta.json`
/// (`None` without an evidence folder).
#[allow(clippy::result_unit_err)]
pub fn run_session_meta(
    opts: RunOpts,
    console: Console,
    stop: &AtomicBool,
) -> Result<(ExitReason, Option<EndMeta>), ()> {
    session_main(opts, None, console, stop, false, None)
}

/// A writable scratch drive for the guest (`/dev/vdc`): a zero-filled
/// image of `size` bytes in the session tmpfs. After Firecracker stopped,
/// and before the session tmpfs goes, its bytes are read into `contents`.
#[derive(Debug, Default)]
pub(crate) struct Scratch {
    pub size: u64,
    pub contents: Option<Vec<u8>>,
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
/// `front_alerts`: the front shows the unexpected-end alert, not the runner.
/// `scratch`: attach a writable scratch drive and read it back after the VM
/// stopped (`__kernel-symbols`).
fn session_main(
    mut opts: RunOpts,
    password: Option<String>,
    console: Console,
    stop: &AtomicBool,
    front_alerts: bool,
    scratch: Option<&mut Scratch>,
) -> Result<(ExitReason, Option<EndMeta>), ()> {
    // Leftovers of crashed sessions first; only ids proven dead (no held
    // lock, no process) are touched, so a session running in another
    // terminal is never swept.
    for n in sweep::sweep(&session::is_live) {
        note(crate::ui::report::sanitize(&n));
    }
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
        "Install firecracker and jailer into /usr/local/bin (see the install script). \
         Firecracker runs as uid/gid 60500: no user, group or other process may use them.",
        || {
            firecracker::require_binary(Path::new(JAILER_BIN))?;
            firecracker::require_binary(Path::new(FIRECRACKER_BIN))?;
            firecracker::require_jail_ids_free(firecracker::JAIL_UID, firecracker::JAIL_GID)
        },
    )?;
    // The capture is part of the evidence; without an evidence folder there
    // is nothing to capture into.
    if opts.evidence.is_some() {
        step(
            "Checking tcpdump",
            "Install tcpdump (rerun scripts/install-macos.sh or scripts/install-linux.sh).",
            || {
                if evidence::pcap::tcpdump_available() {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "tcpdump not found on PATH",
                    ))
                }
            },
        )?;
    }

    let cache_dir = opts
        .cache_dir
        .clone()
        .unwrap_or_else(assets::default_cache_dir);
    // A cache the front named (the user's own, on Linux) is read and written
    // only as the invoking user (`assets::AsOwner`), so nothing in it can
    // steer root; the VM's cache stays root's.
    let cache_owner = opts
        .cache_dir
        .as_ref()
        .and(opts.evidence.as_ref())
        .and_then(|e| e.owner);
    let dl = assets::downloader_from_env(cache_owner);
    let legacy = Path::new(assets::SYSTEM_CACHE_DIR);
    let assets = step(
        "Preparing guest image",
        "Check network access to the release, or set FUUIN_ASSET_DIR.",
        || {
            assets::ensure_assets(
                std::env::consts::ARCH,
                opts.lived_in,
                &cache_dir,
                Some(legacy).filter(|l| *l != cache_dir),
                cache_owner,
                dl.as_ref(),
            )
        },
    )?;
    for n in &assets.notes {
        note(crate::ui::report::sanitize(n));
    }

    let budget = step(
        "Sizing session memory",
        "Give the Linux VM more RAM or lower --mem.",
        || {
            let host = session::host_available_mib()?;
            let total = session::session_budget_mib(
                host,
                u64::from(opts.mem_mib),
                session::host_headroom_mib(),
            )
            .ok_or_else(|| {
                io::Error::other(format!(
                    "{host} MiB of available RAM cannot hold a {} MiB guest plus a session",
                    opts.mem_mib
                ))
            })?;
            // The memory check's snapshot space comes out of the same
            // budget (it is only mounted under these conditions; see
            // `boot_and_attach`).
            let want_snap = opts.memory_check != MemoryCheck::Off
                && opts.evidence.is_some()
                && !matches!(console, Console::Piped(_));
            Ok(session::split_budget(
                total,
                u64::from(opts.mem_mib),
                want_snap,
            ))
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

    let evidence = match &opts.evidence {
        None => None,
        Some(spec) => {
            let made = step(
                "Opening evidence folder",
                "Check that the sessions folder exists and is writable by root.",
                || {
                    let ev = evidence::Evidence::create(spec)?;
                    let size = fs::metadata(&opts.sample)?.len();
                    let sha256 = crate::hash::sha256_file(&opts.sample)?;
                    let m = evidence::meta::Meta {
                        fuuin_version: crate::fuuin_version().to_string(),
                        arch: std::env::consts::ARCH.to_string(),
                        session_id: sess.id().to_string(),
                        name: spec.name.clone(),
                        sample: evidence::meta::SampleMeta {
                            name: disk::sample_file_name(&opts.sample)?,
                            sha256,
                            size,
                        },
                        started: crate::clock::rfc3339_utc(crate::clock::now_secs()),
                        ended: None,
                        settings: evidence::meta::SettingsMeta {
                            net: match opts.net {
                                NetChoice::On => "on",
                                NetChoice::Off => "off",
                            }
                            .to_string(),
                            user: user.clone(),
                            hostname: hostname.clone(),
                            lived_in: opts.lived_in,
                            cpus: opts.cpus,
                            mem_mib: opts.mem_mib,
                            disk_gib: opts.disk_gib,
                            memory_check: opts.memory_check.to_string(),
                        },
                        end: None,
                        files: Default::default(),
                        notes: Vec::new(),
                    };
                    ev.write_meta(&m)?;
                    Ok((ev, m))
                },
            );
            match made {
                Ok(v) => Some(v),
                Err(()) => {
                    let _ = sess.teardown();
                    return Err(());
                }
            }
        }
    };

    let mut notes: Vec<String> = Vec::new();
    // A folder made with a development image says so later too.
    if assets.notes.iter().any(|n| n == assets::DEV_IMAGE_NOTE) {
        notes.push(assets::DEV_IMAGE_NOTE.to_string());
    }
    let result = boot_and_attach(
        &opts,
        &mut sess,
        &assets,
        &password,
        &user,
        &hostname,
        console,
        stop,
        evidence.as_ref().map(|(ev, _)| ev),
        &mut notes,
        scratch,
    );
    drop(password);

    let torn = step(
        "Tearing down session",
        "Check `mount | grep /run/fuuin` and unmount leftovers by hand.",
        || sess.teardown(),
    );
    // Only a session with evidence has a transcript to tell an expected
    // guest shutdown (after a shutdown command) from an unexpected one.
    let end = match (&result, &evidence) {
        (Ok((reason, fc_status, last)), Some(_)) => {
            Some(classify_end(*reason, *fc_status, last.as_deref()))
        }
        _ => None,
    };
    if let Some((ev, mut m)) = evidence {
        m.ended = Some(crate::clock::rfc3339_utc(crate::clock::now_secs()));
        m.notes.extend(notes);
        m.files = evidence::meta::files_meta(ev.file_sizes());
        m.end = Some(end.clone().unwrap_or_else(|| EndMeta {
            reason: "error".to_string(),
            unexpected: false,
            detail: String::new(),
        }));
        if let Err(e) = ev.write_meta(&m) {
            note(format!("could not finish meta.json: {e}"));
        }
    }
    // Started by the front with an evidence folder, the front shows the
    // alert itself after saving the folder; only direct (library) use
    // shows it here.
    if let Some(e) = end.as_ref().filter(|e| e.unexpected && !front_alerts) {
        error_panel(
            format!(
                "Session ended unexpectedly: {}",
                crate::ui::report::sanitize(&e.detail)
            ),
            "Evidence was saved; treat this sample as hostile.",
        );
    }
    torn.and(result.map(|(reason, _, _)| (reason, end)))
}

#[allow(clippy::too_many_arguments)]
fn boot_and_attach(
    opts: &RunOpts,
    sess: &mut Session,
    assets: &assets::Assets,
    password: &str,
    user: &str,
    hostname: &str,
    console: Console,
    stop: &AtomicBool,
    evidence: Option<&evidence::Evidence>,
    notes: &mut Vec<String>,
    scratch: Option<&mut Scratch>,
) -> Result<(ExitReason, Option<ExitStatus>, Option<String>), ()> {
    let work = sess.dir().join("work");
    let kernel = work.join("vmlinux");
    let rootfs_img = work.join("rootfs.ext4");
    let persona_tar = work.join("persona.tar");
    let data_img = work.join("data.ext4");

    // The cache may be the user's own folder, so each artifact is verified
    // again after it is copied into the root-owned session: what boots is
    // exactly what the manifest pins, whatever happened in the cache since.
    let mut disk_gib: Option<u32> = None;
    let persona = step(
        "Copying guest root filesystem",
        "Check free RAM in the Linux VM and e2fsprogs being installed; \
         a checksum mismatch means the cache changed, so run again.",
        || {
            fs::create_dir(&work)?;
            // Cache files are opened as the owner, without following
            // symlinks, and copied from the open file as root.
            assets::copy_out(&assets.kernel, &kernel, assets.owner)?;
            assets::verify_file(&kernel, assets.kernel_sha256)?;
            rootfs::copy_sparse(
                assets::open_cached(&assets.rootfs, assets.owner)?,
                &rootfs_img,
            )?;
            assets::verify_file(&rootfs_img, assets.rootfs_sha256)?;
            // The disk the guest sees is cut to what the session tmpfs
            // can back, so it is never promised RAM the budget lacks.
            let base = fs::metadata(&rootfs_img)?.len();
            disk_gib = session::disk_gib_for(opts.disk_gib, sess.size_mib(), base);
            if let Some(gib) = disk_gib {
                rootfs::grow(&rootfs_img, gib)?;
            }
            match (&assets.persona, assets.persona_sha256) {
                (Some(src), Some(sha256)) => {
                    assets::copy_out(src, &persona_tar, assets.owner)?;
                    assets::verify_file(&persona_tar, sha256)?;
                    Ok(Some(persona_tar.clone()))
                }
                _ => Ok(None),
            }
        },
    )?;
    if disk_gib != Some(opts.disk_gib) {
        let n = format!(
            "the guest disk is {} instead of {} GiB: that is what the session's RAM budget \
             ({} MiB) can hold",
            disk_gib.map_or("its base size".to_string(), |g| format!("{g} GiB")),
            opts.disk_gib,
            sess.size_mib()
        );
        note(&n);
        notes.push(n);
    }
    // The guest helper's per-session key: written into the rootfs copy for
    // the helper (root, started before any login) to read and unlink, and
    // required on its hello, so no other guest process can take over the
    // channel. Only when the channel will run. A secret: never printed,
    // logged or written to the evidence folder.
    let helper_key = evidence.map(|_| crate::persona::random_hex(64));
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
                persona.as_deref(),
                helper_key.as_deref(),
            )
        },
    )?;
    // The disk baseline is evidence; without an evidence folder it is
    // skipped. A failure is a note and the session goes on.
    let baseline = evidence.and_then(|_| {
        disk_step("Recording disk baseline", notes, |n| {
            // The helper removes its key file at start; not a deletion.
            evidence::fsdiff::manifest(&rootfs_img, n, evidence::fsdiff::Cancel::on_signal())
                .map(evidence::fsdiff::forget_helper_key)
        })
    });
    let rootfs_path = rootfs_img.clone();
    step(
        "Building sample disk",
        "Check that e2fsprogs (mkfs.ext4) is installed on the Linux host.",
        || disk::build_sample_disk(&opts.sample, &data_img),
    )?;
    // Zero-filled (sparse) in the session tmpfs, so it goes with the session.
    let scratch_img = match scratch.as_deref() {
        None => None,
        Some(sc) => Some(step(
            "Creating scratch disk",
            "Check free RAM in the Linux VM.",
            || {
                let p = work.join("scratch.img");
                fs::File::create(&p)?.set_len(sc.size)?;
                Ok(p)
            },
        )?),
    };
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
    // Declared after the network, so on an early return it is dropped
    // (killed) before the tap goes. A capture that cannot start is a note,
    // never the end of the session.
    let mut capture = evidence.and_then(|ev| match start_capture(ev, netdev.tap()) {
        Ok(c) => Some(c),
        Err(e) => {
            let n = format!("packet capture unavailable: {e}");
            note(&n);
            notes.push(n);
            None
        }
    });

    // Firecracker's cgroup may hold the guest's RAM plus everything it can
    // write into the session and snapshot tmpfs (those pages are charged
    // to it), and no more: the whole session stays inside its budget even
    // after a VMM escape.
    let cgroup_support = firecracker::CgroupSupport::probe();
    for n in firecracker::cgroup_notes(cgroup_support) {
        note(&n);
        notes.push(n);
    }
    let jail = JailSpec {
        id: sess.id().to_string(),
        chroot_base: sess.dir().join(session::JAIL_DIR),
        uid: firecracker::JAIL_UID,
        gid: firecracker::JAIL_GID,
        jailer_bin: PathBuf::from(JAILER_BIN),
        firecracker_bin: PathBuf::from(FIRECRACKER_BIN),
        cgroup: firecracker::cgroup_limits(
            cgroup_support,
            u64::from(opts.mem_mib)
                + sess.size_mib()
                + sess.snap_mib().unwrap_or(0)
                + firecracker::VMM_OVERHEAD_MIB,
            opts.cpus.saturating_add(firecracker::PIDS_SLACK),
        ),
        // No file it writes can be larger than everything the session
        // holds: the guest's RAM (a memory snapshot) plus both tmpfs.
        // Raised to the disk images' sizes in `launch_jailed`.
        fsize: Some(
            (u64::from(opts.mem_mib) + sess.size_mib() + sess.snap_mib().unwrap_or(0))
                * 1024
                * 1024,
        ),
    };
    // The memory check needs an evidence folder for memory.json and its
    // own capped tmpfs inside the jail for the snapshot files. Mounted
    // before the jailer starts, so it is in the jail's mount namespace.
    // A piped console has no bridge to see the login line, so there is no
    // point at which the baseline could be taken after boot.
    let snap = match (opts.memory_check, evidence) {
        (MemoryCheck::Off, _) => None,
        (_, None) => {
            memory_skipped(
                "there is no evidence folder to write memory.json into",
                opts.memory_check,
                None,
                notes,
            );
            None
        }
        (_, Some(ev)) if matches!(console, Console::Piped(_)) => {
            memory_skipped(
                "memory check is not supported on a piped console",
                opts.memory_check,
                Some(ev),
                notes,
            );
            None
        }
        // Set aside from the budget when the session was sized.
        (_, Some(ev)) => match sess.snap_mib() {
            None => {
                memory_skipped(
                    "not enough session memory for snapshots",
                    opts.memory_check,
                    Some(ev),
                    notes,
                );
                None
            }
            Some(cap) => {
                let root = jail.chroot_root();
                let mounted = fs::create_dir_all(&root)
                    .and_then(|()| session::mount_snap(&root, cap, jail.uid, jail.gid));
                match mounted {
                    Ok(dir) => {
                        sess.track_mount(dir.clone());
                        Some((dir, cap))
                    }
                    Err(e) => {
                        memory_skipped(
                            &format!("could not mount the snapshot space: {e}"),
                            opts.memory_check,
                            Some(ev),
                            notes,
                        );
                        None
                    }
                }
            }
        },
    };
    // The Image is read now, before the jailed Firecracker (which owns the
    // hard link to it) runs: the baseline never depends on what the jail
    // could have touched. It is the session copy, verified after copying.
    let snap = snap.and_then(|(dir, cap)| match fs::read(&kernel) {
        Ok(image) => Some((dir, cap, image)),
        Err(e) => {
            memory_skipped(
                &format!("could not read the kernel image: {e}"),
                opts.memory_check,
                evidence,
                notes,
            );
            None
        }
    });
    let memory_on = snap.is_some();
    // The guest helper's channel: a socket in the jail that Firecracker
    // connects the guest's vsock port to. Only with an evidence folder to
    // write into; one that cannot be set up is a note, and the guest then
    // runs without the vsock device (its helper retries quietly).
    // Why there is no channel, for `guest.json`.
    let mut guest_absent: Option<String> = None;
    let guest =
        evidence.and_then(
            |ev| match start_guest_channel(ev, &jail, helper_key.as_deref()) {
                Ok(ch) => Some(ch),
                Err(e) => {
                    let n = format!("guest activity capture unavailable: {e}");
                    note(&n);
                    guest_absent = Some(n.clone());
                    notes.push(n);
                    None
                }
            },
        );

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
        scratch_disk: scratch_img.clone(),
        boot_args: firecracker::boot_args(
            firecracker::host_timezone().as_deref(),
            epoch,
            netdev.guest(),
            !opts.verbose,
            memory_on,
        ),
        track_dirty_pages: memory_on,
        net: Some(firecracker::NetIface {
            tap: netdev.tap().to_string(),
            mac: netdev.mac().to_string(),
        }),
        vsock: guest.as_ref().map(|_| firecracker::VsockSpec {
            guest_cid: evidence::guest::GUEST_CID,
            uds_path: evidence::guest::VSOCK_UDS.into(),
        }),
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
    // Firecracker refused the vsock device: the VM runs without it, so the
    // channel has nothing to listen for.
    let guest = match (guest, fc.vsock_error()) {
        (Some(ch), Some(e)) => {
            let n = format!("guest activity capture unavailable: {}", one_line_note(e));
            note(&n);
            guest_absent = Some(n.clone());
            notes.push(n);
            let _ = ch.finish();
            None
        }
        (guest, _) => guest,
    };

    // The checkpointer holds its own API handle, so the console bridge can
    // hold `&mut fc` meanwhile.
    let fc_api = fc.api();
    let mut memory = match (snap, evidence) {
        (Some((dir, cap, image)), Some(_)) => {
            Some(start_memory_check(opts, image, &fc_api, dir, cap, notes))
        }
        _ => None,
    };
    // The login, interval and shutdown checkpoints run from the console
    // bridge; the hooks hold the checkpointer until the bridge returns.
    let memory_hooks = match (memory.as_mut(), evidence) {
        (Some(cp), Some(ev)) => Some(evidence::memory::checkpoint::MemoryHooks::new(
            cp,
            ev,
            evidence::memory::checkpoint::MemoryHooks::interval_of(opts.memory_check),
            crate::ui::look(),
        )),
        _ => None,
    };
    // The guest helper's requests (its shutdown checkpoint) are answered
    // from the bridge too, so the hooks run whenever either is on.
    let guest_handle = guest.as_ref().map(evidence::guest::GuestChannel::handle);
    let fc_pid = fc.pid();
    let mut hooks = if memory_hooks.is_some() || guest_handle.is_some() {
        Some(evidence::guest::hooks::GuestHooks::new(
            memory_hooks,
            guest_handle.clone().unwrap_or_default(),
            Box::new(move || pid_alive(fc_pid)),
        ))
    } else {
        None
    };

    // A transcript that cannot be opened is noted, not fatal: the rest of
    // the evidence is still worth having.
    let mut transcript = evidence.and_then(|ev| match evidence::transcript::Transcript::open(ev) {
        Ok(t) => Some(t),
        Err(e) => {
            note(format!("could not open the console transcript: {e}"));
            None
        }
    });
    // A firewall reload or flush mid-session ends it (`net::while_isolated`).
    let (attached, isolation) = net::while_isolated(&netdev, stop, || match console {
        Console::Piped(hand) => {
            // No memory check here (skipped above): no bridge sees the
            // login line, so there would be no baseline after boot.
            let c = fc.child_mut();
            if let (Some(i), Some(o)) = (c.stdin.take(), c.stdout.take()) {
                hand(i, o);
            } else {
                // Nothing drives the guest: do not wait on it unbounded.
                stop.store(true, Ordering::SeqCst);
            }
            Ok(wait_for_exit(&mut fc, stop))
        }
        Console::Inherit => attach(
            &mut fc,
            io::stdin().as_fd(),
            io::stdout().as_fd(),
            stop,
            opts.verbose,
            transcript
                .as_mut()
                .map(|t| t as &mut dyn console::ConsoleSink),
            hooks.as_mut().map(|h| h as &mut dyn console::ConsoleHooks),
        ),
        Console::Bridged { input, output } => attach(
            &mut fc,
            input.as_fd(),
            output.as_fd(),
            stop,
            opts.verbose,
            transcript
                .as_mut()
                .map(|t| t as &mut dyn console::ConsoleSink),
            hooks.as_mut().map(|h| h as &mut dyn console::ConsoleHooks),
        ),
    });
    if let Some(n) = isolation {
        // Killed before anything else: the sync, the final memory check
        // and a polite stop would let the unisolated guest run on for
        // several seconds. The checkpoints already taken stand.
        if let Err(e) = fc.kill() {
            note(format!(
                "could not kill the VM after isolation was lost: {e}"
            ));
        }
        error_panel(&n, "Look for a firewall reload or flush on the host.");
        notes.push(n);
    }
    // When the console ended: how long the guest had been silent then.
    let detached_at = crate::clock::now_secs();
    let hooked = hooks
        .map(evidence::guest::hooks::GuestHooks::finish)
        .unwrap_or_default();
    // Lines whose echo came without a trailing newline (a `poweroff` the
    // guest acted on at once) are settled now, before the last command is
    // read.
    if let Some(t) = transcript.as_mut() {
        t.finish();
    }
    if let Some(e) = transcript.as_mut().and_then(|t| t.take_error()) {
        note(format!("the console transcript is incomplete: {e}"));
    }
    if let Some(n) = transcript.as_ref().and_then(|t| t.cap_note()) {
        note(&n);
        notes.push(n);
    }
    let last_command = transcript.as_ref().and_then(|t| t.last_command());
    // Firecracker's own status if it exited by itself (before `stop`), and
    // when it was seen gone: the bridge ends as soon as it exits.
    let fc_status = fc.try_wait().ok().flatten();
    let mut fc_gone_at = fc_status.map(|_| detached_at);
    // Before the final checkpoint: the helper syncs the guest disk and
    // sends what it still holds; once it answers, every line it sent
    // before is written. A guest that is gone, or a helper that never
    // connected, is not asked.
    let synced = guest_handle.as_ref().map(|h| {
        if fc_status.is_some() || !h.worth_syncing() {
            return evidence::guest::hooks::SyncOutcome::NotConnected;
        }
        let spinner = Phase::start("Syncing guest disk");
        let r = h.sync_at_detach(evidence::guest::hooks::SYNC_TIMEOUT);
        drop(spinner);
        if r == evidence::guest::hooks::SyncOutcome::TimedOut {
            note(evidence::guest::summary::sync_timed_out_note());
        }
        r
    });
    // The guest runs no more after this: the final checkpoint pauses it.
    // The helper's silence and death are judged up to here.
    let observed_until = crate::clock::now_secs();
    // The guest may have powered off during the sync (a shutdown acked
    // there releases init): look again before choosing the final check.
    let fc_status = fc_status.or_else(|| fc.try_wait().ok().flatten());
    if fc_status.is_some() {
        fc_gone_at.get_or_insert(observed_until);
    }
    // A shutdown request first seen during the sync was acked there; the
    // detach checkpoint below stands in for its own.
    let shutdown = hooked.shutdown.or_else(|| {
        guest_handle
            .as_ref()
            .filter(|h| h.take_shutdown_seen())
            .map(|_| evidence::guest::hooks::ShutdownRecord {
                requested: crate::clock::now_secs(),
                checkpoint: if memory.is_some() {
                    evidence::guest::hooks::CHECKPOINT_AT_DETACH
                } else {
                    evidence::guest::hooks::CHECKPOINT_NOT_NEEDED
                }
                .to_string(),
            })
    });
    // The final memory checkpoint, on the paused guest, while Firecracker
    // is alive; its line is shown after `Stopping MicroVM`.
    // After a `shutdown` checkpoint the final check is done; a guest that
    // then went down needs no other (and says nothing more), one still
    // running gets the detach checkpoint anyway. The guest's own
    // `guest_shutdown` checkpoint counts only if Firecracker exited within
    // 30 s of it: the guest chose when to ask. The pause can take a
    // while: a spinner shows meanwhile, the line follows `Stopping MicroVM`.
    let memory_line = memory.as_mut().and_then(|cp| {
        let look = crate::ui::look();
        let shut_down_before = || {
            evidence::memory::checkpoint::skipped_line(
                "the guest shut down before the final check",
                look,
            )
        };
        if fc_status.is_none() {
            let spinner = Phase::start("Memory check");
            let e = cp.final_checkpoint(crate::clock::now_secs());
            drop(spinner);
            report_resume_failure(cp, notes);
            Some(evidence::memory::checkpoint::rail_line(&e, look))
        } else if hooked.memory.shutdown_checked {
            let gone = fc_gone_at.unwrap_or(observed_until);
            // A skipped checkpoint already left `missed: <why>`.
            let ran = hooked
                .memory
                .overran_guest_shutdown(gone)
                .filter(|_| cp.log().final_check == evidence::memory::checkpoint::FINAL_DONE)?;
            cp.set_final_check(evidence::memory::checkpoint::FINAL_MISSED);
            let n = format!(
                "the guest ran {ran} s past its own shutdown checkpoint (more than {} s), so that checkpoint does not count as the final memory check",
                evidence::memory::checkpoint::GUEST_SHUTDOWN_GRACE_S
            );
            note(&n);
            notes.push(n);
            Some(shut_down_before())
        } else {
            Some(shut_down_before())
        }
    });
    if let (Some(cp), Some(ev)) = (memory.as_ref(), evidence) {
        write_memory_json(cp, ev, notes);
    }
    drop(memory);
    // What the guest helper reported, written as `guest.json`; with no
    // channel, why. The channel stops only now, so lines sent during the
    // sync are written. Its notes go into `meta.json`; failing to write it
    // is only a note.
    let guest_summary = match guest {
        Some(ch) => {
            let mut sum = ch.finish();
            sum.observed_until(observed_until);
            sum.shutdown = shutdown;
            sum.sync_at_detach = synced;
            sum.login = hooked.login;
            // A guest that went quiet with a kernel panic on its console
            // (`end.reason` stays `detached`; the report may weigh it).
            if let Some(t) = sum.quiet_since(detached_at)
                && transcript
                    .as_ref()
                    .is_some_and(|tr| tr.tail_contains("Kernel panic", 4096))
            {
                sum.note_kernel_panic(t);
            }
            Some(sum)
        }
        None => guest_absent.map(evidence::guest::GuestSummary::absent),
    };
    if let (Some(ev), Some(sum)) = (evidence, &guest_summary) {
        // On the rail too (sanitized), except the sync timeout, which was
        // shown as it happened.
        let sync_note = evidence::guest::summary::sync_timed_out_note();
        for n in sum.notes() {
            let n = one_line_note(&n);
            if n != sync_note {
                note(&n);
            }
            notes.push(n);
        }
        if let Err(e) = sum.write(ev) {
            let n = format!("could not write guest.json: {e}");
            note(&n);
            notes.push(n);
        }
    }
    notes.extend(hooked.memory.notes);
    let stopped = step(
        "Stopping MicroVM",
        "Kill the leftover firecracker process by hand.",
        || fc.stop(Duration::from_secs(3)),
    );
    if let Some(line) = memory_line {
        println!("{line}");
    }
    // Read only from a VM that is known to be gone: the bytes are final.
    if let (Some(sc), Some(img), Ok(())) = (scratch, &scratch_img, &stopped) {
        match fs::read(img) {
            Ok(bytes) => sc.contents = Some(bytes),
            Err(e) => note(format!("could not read the scratch disk: {e}")),
        }
    }
    // The disk comparison runs before the capture is summarised: the
    // capture holds whatever the guest chose to send, so however that goes,
    // filesystem.json is already written.
    if let (Some(ev), Some(before)) = (evidence, baseline.as_ref()) {
        disk_step("Comparing guest disk", notes, |n| {
            if stopped.is_err() {
                return Err(io::Error::other("the MicroVM may still be running"));
            }
            compare_disk(ev, &rootfs_path, before, n)
        });
    }
    if let (Some(ev), Some(cap)) = (evidence, capture.take()) {
        finish_capture(ev, cap, &netdev.guest().addr, notes);
    }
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
        Ok(reason) => stopped.map(|()| (reason, fc_status, last_command)),
        Err(e) => {
            error_panel(
                format!("console bridge failed: {e}"),
                "The session was torn down. Check that the runner has a terminal.",
            );
            Err(())
        }
    }
}

/// Whether process `pid` is still running (signal 0 reaches it). A zombie
/// still counts: the bridge reaps Firecracker within one loop, and a
/// checkpoint against a dead API socket fails and is skipped anyway.
fn pid_alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: kill with signal 0 sends nothing; it only checks the pid.
    let r = unsafe { libc::kill(pid, 0) };
    r == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// An error for a note: its first line, without control or bidi
/// characters (Firecracker's log tail can quote guest-influenced text),
/// at most 300 characters.
fn one_line_note(e: &str) -> String {
    let first = e.lines().next().unwrap_or("").trim();
    let mut s: String = crate::ui::report::sanitize(first)
        .chars()
        .take(300)
        .collect();
    if first.chars().count() > 300 {
        s.push('…');
    }
    s
}

/// Binds the guest channel's socket where the jailed Firecracker will look
/// for it (`<chroot>/vsock/v.sock_5100`), owned by the jail's uid/gid, 0600.
///
/// The `vsock` folder exists because Firecracker, running as the jail uid,
/// creates its own listener at `uds_path` (`/vsock/v.sock`): that needs a
/// folder the jail uid can write to, and the chroot root's owner is the
/// jailer's business. So the folder is the jail uid's (0700); the runner,
/// as root, binds the host listener in it. Made before the jailer starts;
/// the snapshot tmpfs goes at `<chroot>/snap`, so it never hides it.
fn start_guest_channel(
    ev: &evidence::Evidence,
    jail: &JailSpec,
    key: Option<&str>,
) -> io::Result<evidence::guest::GuestChannel> {
    use std::os::unix::fs::{PermissionsExt, lchown};
    let dir = jail.chroot_root().join(evidence::guest::VSOCK_DIR);
    fs::create_dir_all(&dir)?;
    if !fs::symlink_metadata(&dir)?.is_dir() {
        return Err(io::Error::other(format!(
            "{} is not a folder",
            dir.display()
        )));
    }
    lchown(&dir, Some(jail.uid), Some(jail.gid))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    evidence::guest::GuestChannel::start(
        ev,
        &dir.join(evidence::guest::VSOCK_LISTEN_NAME),
        Some((jail.uid, jail.gid)),
        key,
    )
}

/// A memory check that cannot run at all: a yellow line, a note, and (with
/// an evidence folder) a `memory.json` that says why.
fn memory_skipped(
    reason: &str,
    mode: MemoryCheck,
    ev: Option<&evidence::Evidence>,
    notes: &mut Vec<String>,
) {
    println!(
        "{}",
        evidence::memory::checkpoint::skipped_line(reason, crate::ui::look())
    );
    notes.push(format!("memory check skipped: {reason}"));
    if let Some(ev) = ev
        && let Err(e) = evidence::memory::checkpoint::MemoryJson::skipped(mode, reason).write(ev)
    {
        let n = format!("could not write memory.json: {e}");
        note(&n);
        notes.push(n);
    }
}

/// Note recorded when the memory check runs without a kernel symbol map.
const NO_SYMBOLS_NOTE: &str = "kernel symbol map unavailable: findings carry addresses only";

/// The console form of [`NO_SYMBOLS_NOTE`], with the parse error sanitized.
fn no_symbols_console_note(err: &str) -> String {
    format!(
        "kernel symbol map unavailable ({}): findings carry addresses only",
        crate::ui::report::sanitize(err)
    )
}

/// Builds the checkpointer from the kernel image bytes (laid out as guest
/// RAM holds them, see `memory::image`) and the embedded symbol map. A
/// map that does not parse (not expected: a unit test pins the embedded
/// text) is a note, and the check runs without it; so is an image whose
/// layout cannot be read, and the baseline then has only the login pages.
fn start_memory_check<'a>(
    opts: &RunOpts,
    image: Vec<u8>,
    api: &'a firecracker::FcApi,
    snap_dir: PathBuf,
    cap_mib: u64,
    notes: &mut Vec<String>,
) -> evidence::memory::checkpoint::Checkpointer<'a> {
    use evidence::memory::{checkpoint::Checkpointer, image, sites, sparse, symbols};
    let file = image;
    let (image_load_gpa, image) = match image::flatten(&file) {
        Ok(laid_out) => laid_out,
        Err(e) => {
            let msg = format!("kernel image not usable as the memory baseline: {e}");
            note(crate::ui::report::sanitize(&msg));
            notes.push(msg);
            (evidence::memory::checkpoint::IMAGE_LOAD_GPA, Vec::new())
        }
    };
    let (map, label) = match symbols::embedded() {
        Ok(m) => (Some(m), Some(symbols::embedded_label())),
        Err(e) => {
            note(no_symbols_console_note(&e));
            notes.push(NO_SYMBOLS_NOTE.to_string());
            (None, None)
        }
    };
    let patch_sites = if image.is_empty() {
        None
    } else {
        match sites::PatchSites::find(sparse::HOST, &file, image_load_gpa, &image) {
            Ok(s) => Some(s),
            Err(e) => {
                let msg = format!(
                    "kernel patch sites not found, so kernel self-patches are judged by their shape alone: {e}"
                );
                note(crate::ui::report::sanitize(&msg));
                notes.push(msg);
                None
            }
        }
    };
    drop(file);
    let mut cp = Checkpointer::new(
        api,
        snap_dir,
        cap_mib << 20,
        u64::from(opts.mem_mib) << 20,
        (image_load_gpa, image),
        map,
        opts.memory_check,
    );
    cp.set_symbols(label);
    cp.set_patch_sites(patch_sites);
    cp
}

/// A guest left paused by a checkpoint (resume failed twice): a red panel
/// and a `meta.json` note. The console hooks report it the same way
/// (`MemoryHooks`).
fn report_resume_failure(
    cp: &mut evidence::memory::checkpoint::Checkpointer<'_>,
    notes: &mut Vec<String>,
) {
    if let Some(err) = cp.take_resume_error() {
        let msg =
            evidence::memory::checkpoint::resume_failed_message(&crate::ui::report::sanitize(&err));
        error_panel(&msg, evidence::memory::checkpoint::RESUME_HINT);
        notes.push(msg);
    }
}

/// Rewrites `memory.json`; a failure is a note, never the end of the session.
fn write_memory_json(
    cp: &evidence::memory::checkpoint::Checkpointer<'_>,
    ev: &evidence::Evidence,
    notes: &mut Vec<String>,
) {
    if let Err(e) = cp.log().write(ev) {
        let n = format!("could not write memory.json: {e}");
        note(&n);
        notes.push(n);
    }
}

/// Starts tcpdump as the folder's owner (root for the VM's root-owned
/// folder): it drops to that user before opening any capture file, so the
/// ring files are born the owner's and a path planted in the folder can
/// only reach what the owner could. An owner with no user name gets no
/// capture rather than one running as root.
fn start_capture(ev: &evidence::Evidence, tap: &str) -> io::Result<evidence::pcap::Capture> {
    let run_as = match ev.owner() {
        None => "root".to_string(),
        Some((uid, _)) => evidence::pcap::user_name(uid).ok_or_else(|| {
            io::Error::other(format!("uid {uid} has no user name for tcpdump to run as"))
        })?,
    };
    let log = ev.create_file(evidence::pcap::LOG_FILE)?;
    evidence::pcap::start(
        tap,
        &ev.dir().join(evidence::pcap::CAPTURE_FILE),
        &run_as,
        log,
    )
}

/// Stops the capture and writes `dns.json` and `connections.json` from
/// every rotated file. Problems become notes; none ends the session.
fn finish_capture(
    ev: &evidence::Evidence,
    mut cap: evidence::pcap::Capture,
    guest_addr: &str,
    notes: &mut Vec<String>,
) {
    let mut add = |n: String| {
        note(&n);
        notes.push(n);
    };
    // Every reason some packets were never read: each makes the network
    // evidence incomplete, so its signs cannot read Clear.
    let mut lost: Vec<String> = Vec::new();
    match cap.try_wait() {
        Ok(Some(status)) => lost.push(format!("packet capture stopped early: {status}")),
        Ok(None) => {}
        Err(e) => lost.push(format!("packet capture stopped early: {e}")),
    }
    let head_error = cap.head_error().map(str::to_string);
    if let Some(e) = &head_error {
        add(format!("head packet capture unavailable: {e}"));
    }
    let (stopped, head_problem) = cap.stop();
    if let Err(e) = stopped {
        add(format!("could not stop the packet capture: {e}"));
    }
    let log_path = ev.dir().join(evidence::pcap::LOG_FILE);
    let drops = ev
        .read(&log_path)
        .map(|b| evidence::pcap::kernel_drops(&String::from_utf8_lossy(&b)))
        .unwrap_or(0);
    if drops > 0 {
        lost.push(format!(
            "the kernel dropped {drops} packets before tcpdump read them"
        ));
    }
    // With its prefix: the parser tells the host's end of the subnet from
    // a source address the guest made up.
    let mut parser = evidence::dns::PcapParser::new(guest_addr);
    let files = evidence::pcap::rotated_files(ev.dir());
    if let Some(n) = evidence::pcap::rollover_note(&files) {
        add(n);
    }
    let head_path = ev.dir().join(evidence::pcap::HEAD_FILE);
    let head_exists = fs::symlink_metadata(&head_path).is_ok_and(|m| m.is_file());
    if head_exists && let Err(e) = ev.adopt(&head_path) {
        add(format!(
            "could not make {} private: {e}",
            head_path.display()
        ));
    }
    // The head capture supplies the packets captured before the ring's
    // oldest surviving one. Once the ring may have wrapped, bulk TCP data
    // from before that point is gone whatever the head holds.
    let wrapped = evidence::pcap::ring_may_have_wrapped(&files);
    if wrapped {
        lost.push(
            "the capture ring filled, so its oldest packets may have been overwritten; \
             from before its oldest packet only the head capture (all but bulk TCP data) was read"
                .to_string(),
        );
        if let Some(p) = &head_problem {
            lost.push(p.clone());
        }
    }
    let mut fed_head = false;
    for (i, f) in files.iter().enumerate() {
        if let Err(e) = ev.adopt(f) {
            add(format!("could not make {} private: {e}", f.display()));
        }
        // Each rotation is up to 512 MB: read it in pieces, never whole.
        let mut fed = || {
            if i == 0 {
                let cutoff = evidence::dns::first_packet_from(open_capture(ev, f)?)?;
                lost.extend(feed_head(
                    ev,
                    &head_path,
                    head_exists,
                    cutoff,
                    wrapped,
                    &mut parser,
                ));
                fed_head = true;
            }
            parser.feed_from(open_capture(ev, f)?, None)
        };
        if let Err(e) = fed() {
            add(format!("could not read {}: {e}", f.display()));
            lost.push(format!("{} could not be read", f.display()));
        }
    }
    if !fed_head {
        // No ring file was read: the head capture is all there is.
        lost.extend(feed_head(
            ev,
            &head_path,
            head_exists,
            None,
            wrapped,
            &mut parser,
        ));
    }
    let mut summary = parser.finish();
    // The parser's own reason: a record cap was reached.
    lost.extend(summary.lost.take());
    let lost = (!lost.is_empty()).then(|| lost.join("; "));
    if let Some(why) = &lost {
        add(format!("network evidence incomplete: {why}"));
    }
    summary.lost = lost;
    type WriteJson = fn(&evidence::dns::PcapSummary, io::BufWriter<fs::File>) -> io::Result<()>;
    let outputs: [(&str, WriteJson); 2] = [
        ("dns.json", |s, w| evidence::dns::write_dns_json(s, w)),
        ("connections.json", |s, w| {
            evidence::dns::write_connections_json(s, w)
        }),
    ];
    for (name, write) in outputs {
        // Streamed into the file: no second copy of the records in memory.
        let written = ev
            .create_file(name)
            .and_then(|f| write(&summary, io::BufWriter::new(f)));
        if let Err(e) = written {
            add(format!("could not write {name}: {e}"));
        }
    }
}

/// A capture file opened for reading in pieces.
fn open_capture(ev: &evidence::Evidence, path: &Path) -> io::Result<io::BufReader<fs::File>> {
    Ok(io::BufReader::with_capacity(1 << 20, ev.open(path)?))
}

/// Feeds the head capture's packets from before `cutoff` (the oldest
/// packet left in the ring; `None` when the ring holds none, and then every
/// head packet is fed). Returns why some packets were never read: the head
/// capture is missing or unreadable while the ring `wrapped`, or it filled
/// up before the ring's oldest packet, so the packets between the two are
/// gone.
fn feed_head(
    ev: &evidence::Evidence,
    head: &Path,
    exists: bool,
    cutoff: Option<i64>,
    wrapped: bool,
    parser: &mut evidence::dns::PcapParser,
) -> Option<String> {
    use evidence::pcap::{HEAD_FILE, HEAD_PACKETS};
    if !exists {
        return wrapped.then(|| format!("there is no {HEAD_FILE}"));
    }
    // Two passes, each in pieces: the packets before the cutoff, then the
    // span of the whole file.
    let read = open_capture(ev, head)
        .and_then(|r| parser.feed_from(r, cutoff))
        .and_then(|()| evidence::dns::packet_span_from(open_capture(ev, head)?));
    let span = match read {
        Ok(span) => span,
        Err(e) => return wrapped.then(|| format!("{HEAD_FILE} could not be read: {e}")),
    };
    let full = span.is_some_and(|(_, _, n)| n >= u64::from(HEAD_PACKETS));
    let reaches = match (span, cutoff) {
        (Some((_, last, _)), Some(c)) => last >= c,
        _ => false,
    };
    (full && !reaches).then(|| {
        format!(
            "{HEAD_FILE} filled up ({HEAD_PACKETS} packets) before the ring's oldest packet; packets in between were never read"
        )
    })
}

/// A disk-evidence step: a failure is shown, becomes a note in
/// `meta.json`, and never ends the session.
fn disk_step<T>(
    label: &str,
    notes: &mut Vec<String>,
    f: impl FnOnce(&mut Vec<String>) -> io::Result<T>,
) -> Option<T> {
    let p = Phase::start(label);
    match f(notes) {
        Ok(v) => {
            p.ok();
            Some(v)
        }
        Err(e) => {
            let msg = crate::ui::report::sanitize(&e.to_string());
            p.fail(
                &msg,
                "The session goes on; filesystem.json is left out of the evidence.",
            );
            notes.push(format!("disk comparison unavailable: {msg}"));
            None
        }
    }
}

/// Repairs the stopped guest's disk copy, compares it with `before`, and
/// writes `filesystem.json`.
fn compare_disk(
    ev: &evidence::Evidence,
    image: &Path,
    before: &evidence::fsdiff::Manifest,
    notes: &mut Vec<String>,
) -> io::Result<()> {
    use evidence::fsdiff;
    // A signal that ended the session does not count, only a later one.
    let cancel = fsdiff::Cancel::on_signal();
    fsdiff::repair(image, cancel)?;
    let after = fsdiff::manifest(image, notes, cancel)?;
    let mut diff = fsdiff::diff(before, &after);
    let mut hashes = std::collections::BTreeMap::new();
    fsdiff::hash_added(image, &mut diff, &mut hashes, cancel);
    let body = fsdiff::render_json(&diff, &hashes, fsdiff::ACCURACY);
    let mut f = ev.create_file(fsdiff::FILE_NAME)?;
    io::Write::write_all(&mut f, body.as_bytes())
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
    sink: Option<&mut dyn console::ConsoleSink>,
    hooks: Option<&mut dyn console::ConsoleHooks>,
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
    let reason = console::bridge(fc, input, output, stop, boot, sink, hooks);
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

    /// Set in the child test process that [`root_entries_pin_path`]
    /// starts; names the entry point to call.
    const PIN_CHILD_ENV: &str = "FUUIN_TEST_PIN_PATH_ENTRY";

    /// Child half of [`root_entries_pin_path`]: does nothing in a normal
    /// test run. In the child (one test, one thread) it calls the named
    /// root entry point with arguments it refuses before doing any work,
    /// then prints the PATH it was left with.
    #[test]
    fn pin_path_child() {
        let Ok(entry) = std::env::var(PIN_CHILD_ENV) else {
            return;
        };
        let code = match entry.as_str() {
            "run-sandbox" => run_cli(&[]),
            "kernel-symbols" => ksyms::run_cli(&[]),
            other => panic!("unknown entry {other}"),
        };
        assert_eq!(code, ExitCode::from(2));
        println!("PINNED-PATH={}", std::env::var("PATH").unwrap_or_default());
    }

    /// Both root entry points pin PATH to the system directories before
    /// anything else, whatever PATH the caller passed in. Runs each entry
    /// in a child test process so the environment of this one is not
    /// changed under other tests.
    #[test]
    fn root_entries_pin_path() {
        let exe = std::env::current_exe().unwrap();
        for entry in ["run-sandbox", "kernel-symbols"] {
            let out = std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "sandbox::runner::tests::pin_path_child",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(PIN_CHILD_ENV, entry)
                .env("PATH", "/home/someone/.local/bin:/usr/bin:/bin")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success(), "{entry}: {stdout}");
            assert!(
                stdout.contains(&format!("PINNED-PATH={SYSTEM_PATH}\n")),
                "{entry}: {stdout}"
            );
        }
    }

    /// The refusals come before any chown, so this runs unprivileged; the
    /// chown to the jail uid on success needs root and is not tested here.
    #[test]
    fn guest_channel_refuses_a_planted_vsock_folder() {
        let base = std::env::temp_dir().join(format!("fg-jail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ev = evidence::Evidence::create(&evidence::EvidenceSpec {
            dir: base.join("ev"),
            name: "s".into(),
            owner: None,
        })
        .unwrap();
        let jail = JailSpec {
            id: "x".into(),
            chroot_base: base.join("jail"),
            uid: firecracker::JAIL_UID,
            gid: firecracker::JAIL_GID,
            jailer_bin: PathBuf::from("/nonexistent"),
            firecracker_bin: PathBuf::from("/nonexistent"),
            cgroup: Vec::new(),
            fsize: None,
        };
        let root = jail.chroot_root();
        fs::create_dir_all(&root).unwrap();
        let vsock = root.join(evidence::guest::VSOCK_DIR);

        // A symlink to a folder elsewhere: never followed into.
        let elsewhere = base.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &vsock).unwrap();
        assert!(start_guest_channel(&ev, &jail, None).is_err());
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);

        // A regular file there.
        fs::remove_file(&vsock).unwrap();
        fs::write(&vsock, b"x").unwrap();
        assert!(start_guest_channel(&ev, &jail, None).is_err());
        assert_eq!(fs::read(&vsock).unwrap(), b"x");

        drop(ev);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn one_line_note_is_one_clean_line() {
        assert_eq!(
            one_line_note("bind failed\nFirecracker log:\nmore"),
            "bind failed"
        );
        assert_eq!(one_line_note("a\u{1b}[2Jb"), "a\u{fffd}[2Jb");
        let long = one_line_note(&"y".repeat(1000));
        assert_eq!(long.chars().count(), 301);
    }

    #[test]
    fn no_symbols_console_note_carries_the_sanitized_reason() {
        assert_eq!(
            no_symbols_console_note("bad map"),
            "kernel symbol map unavailable (bad map): findings carry addresses only"
        );
        let n = no_symbols_console_note("bad\x1b[2J\u{202E}name");
        assert_eq!(
            n,
            "kernel symbol map unavailable (bad\u{FFFD}[2J\u{FFFD}name): findings carry addresses only"
        );
    }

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
            memory_check: crate::cli::MemoryCheck::Off,
            rail: true,
            evidence_dir: Some(PathBuf::from("/var/lib/fuuin/sessions")),
            session_name: Some("fuuin_hello_2026-11-21_10-00-00".into()),
            owner: Some((501, 20)),
            cache_dir: Some(PathBuf::from("/home/u/.config/fuuin/cache")),
        }
    }

    #[test]
    fn runner_args_round_trip_evidence() {
        let a = full();
        let args = a.to_args();
        assert!(args.windows(2).any(|w| w == ["--owner", "501:20"]));
        assert_eq!(RunnerArgs::parse(&args).unwrap(), a);
        let o = a.opts().evidence.unwrap();
        assert_eq!(o.owner, Some((501, 20)));
        assert_eq!(o.name, "fuuin_hello_2026-11-21_10-00-00");
        let bad = RunnerArgs {
            session_name: Some("../evil".into()),
            ..full()
        };
        assert!(RunnerArgs::parse(&bad.to_args()).is_err());
        let no_name = RunnerArgs {
            session_name: None,
            ..full()
        };
        assert!(RunnerArgs::parse(&no_name.to_args()).is_err());
    }

    #[test]
    fn cache_dir_needs_an_owner() {
        let no_owner = RunnerArgs {
            owner: None,
            ..full()
        };
        let e = RunnerArgs::parse(&no_owner.to_args()).unwrap_err();
        assert!(e.to_string().contains("--cache-dir needs --owner"), "{e}");
        // The macOS front passes neither.
        let neither = RunnerArgs {
            owner: None,
            cache_dir: None,
            ..full()
        };
        assert_eq!(RunnerArgs::parse(&neither.to_args()).unwrap(), neither);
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
    fn runner_args_round_trip_memory_check() {
        use crate::cli::MemoryCheck;
        for mc in [
            MemoryCheck::Off,
            MemoryCheck::End,
            MemoryCheck::Every(5),
            MemoryCheck::Every(120),
        ] {
            let a = RunnerArgs {
                memory_check: mc,
                ..full()
            };
            let args = a.to_args();
            assert_eq!(
                args.iter().any(|s| s == "--memory-check"),
                mc != MemoryCheck::Off,
                "{args:?}"
            );
            let back = RunnerArgs::parse(&args).unwrap();
            assert_eq!(back, a);
            assert_eq!(back.opts().memory_check, mc);
        }
        let mut args = full().to_args();
        args.extend(["--memory-check".to_string(), "every=0".to_string()]);
        assert!(RunnerArgs::parse(&args).is_err());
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
    fn exit_code_for_unexpected_end_is_3() {
        let dbg = |c: ExitCode| format!("{c:?}");
        let end = |unexpected| EndMeta {
            reason: "guest_exited".into(),
            unexpected,
            detail: String::new(),
        };
        assert_eq!(
            dbg(exit_code(&Ok((ExitReason::GuestExited, Some(end(true)))))),
            dbg(ExitCode::from(3))
        );
        assert_eq!(
            dbg(exit_code(&Ok((ExitReason::GuestExited, Some(end(false)))))),
            dbg(ExitCode::SUCCESS)
        );
        assert_eq!(
            dbg(exit_code(&Ok((ExitReason::Detached, None)))),
            dbg(ExitCode::SUCCESS)
        );
        assert_eq!(dbg(exit_code(&Err(()))), dbg(ExitCode::FAILURE));
    }

    #[test]
    fn runner_args_to_opts() {
        let o = full().opts();
        assert_eq!(o.sample, full().sample);
        assert_eq!((o.cpus, o.mem_mib, o.disk_gib), (4, 4096, 16));
        assert!(o.lived_in);
        assert_eq!(o.user.as_deref(), Some("alice"));
    }

    /// A pcap file of TCP SYNs from the guest 172.16.33.2 to 1.2.3.4, one
    /// per (seconds, destination port).
    fn syn_pcap(packets: &[(u32, u16)]) -> Vec<u8> {
        let mut out = Vec::new();
        for w in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, 1] {
            out.extend_from_slice(&w.to_le_bytes());
        }
        for &(sec, port) in packets {
            let mut f = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x08, 0x00];
            f.extend_from_slice(&[0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, 6, 0, 0]);
            f.extend_from_slice(&[172, 16, 33, 2, 1, 2, 3, 4]);
            f.extend_from_slice(&40000u16.to_be_bytes());
            f.extend_from_slice(&port.to_be_bytes());
            f.extend_from_slice(&[0; 8]);
            f.extend_from_slice(&[0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]);
            for w in [sec, 0, f.len() as u32, f.len() as u32] {
                out.extend_from_slice(&w.to_le_bytes());
            }
            out.extend_from_slice(&f);
        }
        out
    }

    /// The head capture is read through the evidence folder in pieces:
    /// only its packets before the cutoff are fed, and its span still
    /// covers the whole file.
    #[test]
    fn head_capture_is_streamed_up_to_the_cutoff() {
        let base = std::env::temp_dir().join(format!("fg-head-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ev = evidence::Evidence::create(&evidence::EvidenceSpec {
            dir: base.clone(),
            name: "fuuin_x_2026-12-05_10-00-00".into(),
            owner: None,
        })
        .unwrap();
        let head = ev.dir().join(evidence::pcap::HEAD_FILE);
        fs::write(&head, syn_pcap(&[(100, 1), (101, 2), (102, 3)])).unwrap();
        let ring = ev.dir().join("capture.pcap0");
        fs::write(&ring, syn_pcap(&[(101, 2)])).unwrap();
        let cutoff = evidence::dns::first_packet_from(open_capture(&ev, &ring).unwrap()).unwrap();
        assert_eq!(cutoff, Some(101_000_000));

        let mut parser = evidence::dns::PcapParser::new("172.16.33.2/30");
        let lost = feed_head(&ev, &head, true, cutoff, true, &mut parser);
        assert_eq!(lost, None, "the head reaches past the cutoff");
        let s = parser.finish();
        let ports: Vec<u16> = s.connections.iter().map(|c| c.port).collect();
        assert_eq!(ports, vec![1]);

        // A missing head while the ring wrapped is a reason, not a panic.
        let mut parser = evidence::dns::PcapParser::new("172.16.33.2/30");
        let gone = ev.dir().join("missing.pcap");
        let lost = feed_head(&ev, &gone, true, cutoff, true, &mut parser).unwrap();
        assert!(lost.contains("could not be read"), "{lost}");
        drop(ev);
        let _ = fs::remove_dir_all(&base);
    }
}
