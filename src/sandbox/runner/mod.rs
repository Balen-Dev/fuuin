//! Linux-side sandbox runner: guest assets and MicroVM orchestration.
//!
//! [`run`] performs one sandbox session: assets, RAM-backed session tmpfs,
//! per-session rootfs copy, sample disk, jailed Firecracker, boot. It then
//! waits for Firecracker to exit and tears everything down on every path.

pub mod assets;
pub mod disk;
pub mod firecracker;
pub mod rootfs;
pub mod session;

use crate::cli::NetChoice;
use crate::persona;
use crate::ui::{Phase, error_panel, note};
use firecracker::{ConsoleIo, Firecracker, JailSpec, VmConfig};
use session::Session;
use std::fs;
use std::io;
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
}

/// How the guest serial console is wired for [`run_with`].
pub enum Console {
    /// Firecracker inherits the runner's stdin/stdout.
    Inherit,
    /// Firecracker gets pipes, handed to this callback right after boot.
    Piped(Box<dyn FnOnce(ChildStdin, ChildStdout) + Send>),
}

static SIGNALLED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    SIGNALLED.store(true, Ordering::SeqCst);
}

/// Runs one sandbox session with the console inherited. The root password
/// comes from `FUUIN_ROOT_PASSWORD`. Returns when Firecracker exits or the
/// runner receives SIGINT/SIGTERM/SIGHUP; teardown always runs.
pub fn run(opts: RunOpts) -> ExitCode {
    let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: the handler only stores to an atomic, which is signal-safe.
    unsafe {
        libc::signal(libc::SIGINT, handler);
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGHUP, handler);
    }
    run_with(opts, Console::Inherit, &SIGNALLED)
}

/// [`run`] with an injectable console and stop flag (used by tests).
pub fn run_with(opts: RunOpts, console: Console, stop: &AtomicBool) -> ExitCode {
    match session_main(opts, console, stop) {
        Ok(()) => ExitCode::SUCCESS,
        Err(()) => ExitCode::FAILURE,
    }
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

fn session_main(opts: RunOpts, console: Console, stop: &AtomicBool) -> Result<(), ()> {
    let password = match std::env::var(ROOT_PASSWORD_ENV) {
        Ok(p) if rootfs::valid_password(&p) => p,
        _ => {
            error_panel(
                "no usable root password for the sandbox",
                format!("Set {ROOT_PASSWORD_ENV} to a non-empty single-line password."),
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
    if opts.net == NetChoice::On {
        note("networking is not wired up yet; the guest boots without a network");
    }
    if opts.lived_in {
        note("--lived-in is accepted but the persona pack is not applied yet");
    }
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
                false,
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

    let result = boot_and_wait(
        &opts, &sess, &assets, &password, &user, &hostname, console, stop,
    );
    drop(password);

    let torn = step(
        "Tearing down session",
        "Check `mount | grep /run/fuuin` and unmount leftovers by hand.",
        || sess.teardown(),
    );
    result.and(torn)
}

#[allow(clippy::too_many_arguments)]
fn boot_and_wait(
    opts: &RunOpts,
    sess: &Session,
    assets: &assets::Assets,
    password: &str,
    user: &str,
    hostname: &str,
    console: Console,
    stop: &AtomicBool,
) -> Result<(), ()> {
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
        "Check that shadow (useradd, chpasswd) is installed on the Linux host.",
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
        boot_args: firecracker::boot_args(firecracker::host_timezone().as_deref(), epoch),
    };
    let jail = JailSpec {
        id: sess.id().to_string(),
        chroot_base: sess.dir().join("jail"),
        uid: firecracker::JAIL_UID,
        gid: firecracker::JAIL_GID,
        jailer_bin: PathBuf::from(JAILER_BIN),
        firecracker_bin: PathBuf::from(FIRECRACKER_BIN),
    };
    let io_mode = match console {
        Console::Inherit => ConsoleIo::Inherit,
        Console::Piped(_) => ConsoleIo::Piped,
    };
    let mut fc = step(
        "Starting MicroVM",
        "Check /dev/kvm, cgroup v2, and that the jailer runs as root.",
        || {
            let fc = Firecracker::launch_jailed(&jail, &vm, io_mode)?;
            fc.instance_start()?;
            Ok(fc)
        },
    )?;
    if let Console::Piped(hand) = console {
        let c = fc.child_mut();
        if let (Some(i), Some(o)) = (c.stdin.take(), c.stdout.take()) {
            hand(i, o);
        }
    }

    loop {
        match fc.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {}
            Err(_) => break,
        }
        if stop.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    step(
        "Stopping MicroVM",
        "Kill the leftover firecracker process by hand.",
        || fc.stop(Duration::from_secs(3)),
    )
}
