//! Sandbox front: the analyst-facing side of `fuuin --sandbox`.
//!
//! On macOS the front drives the `fuuin` Lima VM: it starts it if stopped,
//! checks the runner's version, copies the sample into a RAM staging dir,
//! writes the root password into a 0600 file in the VM's `/dev/shm` over ssh
//! stdin, and then attaches this terminal to `sudo fuuin __run-sandbox`. On
//! native Linux there is no Lima layer: the same steps run locally (sample
//! staged in `/dev/shm`, password in a 0600 `/dev/shm` file) and the front
//! re-executes the installed runner under `sudo` on the same machine. The
//! password never appears on any command line or in `sudo`'s environment.

use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, ExitStatus};
use std::time::{Duration, Instant};

use crate::cli::NetChoice;
use crate::doctor::{Platform, current_platform};
use crate::sandbox::lima::{self, INSTANCE, LimaState};
use crate::sandbox::runner::{
    PASSWORD_DIR, PASSWORD_PREFIX, RunnerArgs, STAGING_PREFIX, install_stop_handlers, rootfs,
};
use crate::ui::rail::{self, Tone};
use crate::ui::{self, Phase, error_panel, note};

/// Path of the runner inside the Lima VM.
const VM_RUNNER: &str = "/usr/local/bin/fuuin";
const INSTALL_HINT: &str = "Run scripts/install-macos.sh to set up the Linux VM and runner.";
/// Path of the installed runner on a native Linux host.
const NATIVE_RUNNER: &str = "/usr/local/bin/fuuin";
const INSTALL_HINT_LINUX: &str =
    "Run scripts/install-linux.sh to install Firecracker and the runner.";

/// Which front flow a platform uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    /// Drive the `fuuin` Lima VM (macOS).
    Lima,
    /// Same machine, no Lima (Linux with KVM).
    Native,
    Unsupported,
}

fn flow_for(platform: Platform) -> Flow {
    match platform {
        Platform::MacOs => Flow::Lima,
        Platform::Linux => Flow::Native,
        Platform::Unsupported => Flow::Unsupported,
    }
}

/// MicroVM resources the front asks the runner for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resources {
    pub cpus: u32,
    pub mem_mib: u32,
    pub disk_gib: u32,
}

/// Parses a size such as `2G`, `2048M` or `16GiB` into MiB.
pub fn parse_size_mib(s: &str) -> Result<u64, String> {
    let t = s.trim();
    let digits = t.chars().take_while(|c| c.is_ascii_digit()).count();
    let (num, unit) = t.split_at(digits);
    let mult = match unit.to_ascii_lowercase().as_str() {
        "m" | "mb" | "mib" => 1,
        "g" | "gb" | "gib" => 1024,
        _ => {
            return Err(format!(
                "{s:?} is not a size; use a number with M or G, like 2048M or 2G"
            ));
        }
    };
    let n: u64 = num
        .parse()
        .map_err(|_| format!("{s:?} is not a size; use a number with M or G, like 2G"))?;
    match n.checked_mul(mult) {
        Some(0) => Err(format!("{s:?} is zero")),
        Some(v) => Ok(v),
        None => Err(format!("{s:?} is too large")),
    }
}

/// Defaults from the host's core count and physical memory in bytes:
/// 2 vCPUs / 2 GiB, or 4 / 4 GiB on hosts with 8+ cores and 16+ GiB.
pub fn default_resources(cores: u64, mem_bytes: u64) -> Resources {
    let big = cores >= 8 && mem_bytes >= 16 * 1024 * 1024 * 1024;
    let (cpus, mem_mib) = if big { (4, 4096) } else { (2, 2048) };
    Resources {
        cpus,
        mem_mib,
        disk_gib: 16,
    }
}

const MIN_MEM_MIB: u64 = 256;

/// Applies `--cpus`, `--mem` and `--disk` overrides to `defaults`.
pub fn resolve_resources(
    defaults: Resources,
    cpus: Option<u32>,
    mem: Option<&str>,
    disk: Option<&str>,
) -> Result<Resources, String> {
    let mut r = defaults;
    if let Some(c) = cpus {
        if c == 0 {
            return Err("--cpus must be at least 1".into());
        }
        r.cpus = c;
    }
    if let Some(m) = mem {
        let mib = parse_size_mib(m).map_err(|e| format!("--mem: {e}"))?;
        if mib < MIN_MEM_MIB {
            return Err(format!("--mem must be at least {MIN_MEM_MIB}M"));
        }
        r.mem_mib = u32::try_from(mib).map_err(|_| "--mem is too large".to_string())?;
    }
    if let Some(d) = disk {
        let mib = parse_size_mib(d).map_err(|e| format!("--disk: {e}"))?;
        if mib % 1024 != 0 {
            return Err("--disk must be a whole number of GiB, like 16G".into());
        }
        r.disk_gib = u32::try_from(mib / 1024).map_err(|_| "--disk is too large".to_string())?;
    }
    Ok(r)
}

/// The file name the sample gets in the VM staging dir: characters outside
/// `[A-Za-z0-9._+-]` become `_`, a leading `-` too, and a name with nothing
/// usable becomes `sample`.
pub fn staged_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._+-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.starts_with('-') {
        out.replace_range(0..1, "_");
    }
    if out.chars().all(|c| c == '.') {
        return "sample".into();
    }
    out
}

/// What `fuuin --sandbox` was asked to do.
#[derive(Debug, Clone)]
pub struct SandboxRequest {
    pub file: PathBuf,
    pub net: Option<NetChoice>,
    pub root_password: Option<String>,
    pub user: Option<String>,
    pub hostname: Option<String>,
    pub lived_in: bool,
    pub cpus: Option<u32>,
    pub mem: Option<String>,
    pub disk: Option<String>,
    /// Show the full boot log instead of a spinner.
    pub verbose: bool,
}

/// The questions a sandbox run may need answered. The classic front asks
/// net and password with today's prompts; guided mode brings its own.
/// `Err(())` means the run stops: the implementation has already told the
/// user why (an error panel or the user leaving), as elsewhere in the front.
#[allow(clippy::result_unit_err)]
pub trait SandboxQuestions {
    /// May fill in settings (`cpus`, `mem`, `user`, ...) on `req` before the
    /// resources are resolved. `defaults` are this host's defaults.
    fn settings(&mut self, req: &mut SandboxRequest, defaults: Resources) -> Result<(), ()>;
    fn net(&mut self, given: Option<NetChoice>) -> Result<NetChoice, ()>;
    fn password(&mut self, given: Option<&str>) -> Result<String, ()>;
}

/// Today's questions: no settings step, `choose_net`, `choose_password`.
pub struct ClassicQuestions;

impl SandboxQuestions for ClassicQuestions {
    fn settings(&mut self, _req: &mut SandboxRequest, _defaults: Resources) -> Result<(), ()> {
        Ok(())
    }
    fn net(&mut self, given: Option<NetChoice>) -> Result<NetChoice, ()> {
        choose_net(given)
    }
    fn password(&mut self, given: Option<&str>) -> Result<String, ()> {
        choose_password(given)
    }
}

/// How a sandbox run ended.
#[derive(Debug)]
pub struct SandboxOutcome {
    pub code: ExitCode,
    /// How long the runner (the session itself) ran; zero if it never ran.
    pub elapsed: Duration,
    /// True when the runner exited 0, which means it tore down cleanly.
    pub clean: bool,
}

impl SandboxOutcome {
    fn failed() -> Self {
        SandboxOutcome {
            code: ExitCode::FAILURE,
            elapsed: Duration::ZERO,
            clean: false,
        }
    }
}

/// `fuuin --sandbox`: runs one session and returns the runner's exit code.
pub fn run_sandbox(req: SandboxRequest) -> ExitCode {
    ui::banner();
    run_sandbox_with(&req, &mut ClassicQuestions).code
}

/// Runs one sandbox session, asking `q` for settings, net and password.
pub fn run_sandbox_with(req: &SandboxRequest, q: &mut dyn SandboxQuestions) -> SandboxOutcome {
    let result = match flow_for(current_platform()) {
        Flow::Lima => run_macos(req, q),
        Flow::Native => run_linux(req, q),
        Flow::Unsupported => {
            error_panel(
                "sandbox mode is not supported on this platform",
                "It needs an Apple Silicon Mac with macOS 15+ or Linux with KVM. \
                 Hash checks (fuuin --check FILE) work everywhere.",
            );
            Err(())
        }
    };
    result.unwrap_or_else(|()| SandboxOutcome::failed())
}

/// First shared step: the sample must be a readable file.
fn prepare_sample(req: &SandboxRequest) -> Result<PathBuf, ()> {
    match fs::canonicalize(&req.file) {
        Ok(p) if p.is_file() => Ok(p),
        _ => {
            error_panel(
                format!(
                    "{} is not a readable file",
                    crate::ui::report::sanitize(&req.file.display().to_string())
                ),
                "Pass the path of the sample to analyse.",
            );
            Err(())
        }
    }
}

/// This host's default MicroVM resources.
fn host_defaults() -> Resources {
    let (cores, mem) = host_cores_and_mem();
    default_resources(cores, mem)
}

/// Asks `q` for settings on a copy of `req`, then resolves the resources.
fn settle(
    req: &SandboxRequest,
    q: &mut dyn SandboxQuestions,
) -> Result<(SandboxRequest, Resources), ()> {
    let defaults = host_defaults();
    let mut req = req.clone();
    q.settings(&mut req, defaults)?;
    let res = resolve_resources(defaults, req.cpus, req.mem.as_deref(), req.disk.as_deref())
        .map_err(|e| error_panel(e, "Fix the flag; sizes look like 2048M or 2G."))?;
    Ok((req, res))
}

/// Host core count and physical memory in bytes; zeros when unknown.
fn host_cores_and_mem() -> (u64, u64) {
    if cfg!(target_os = "macos") {
        let get = |k: &str| -> u64 {
            Command::new("sysctl")
                .args(["-n", k])
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0)
        };
        (get("hw.ncpu"), get("hw.memsize"))
    } else {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get() as u64)
            .unwrap_or(0);
        let mem = fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|m| crate::sandbox::runner::session::parse_meminfo_total_mib(&m))
            .map(|mib| mib * 1024 * 1024)
            .unwrap_or(0);
        (cores, mem)
    }
}

/// `--net`/`--no-net`, else a prompt on a terminal, else off.
fn choose_net(given: Option<NetChoice>) -> Result<NetChoice, ()> {
    if let Some(n) = given {
        return Ok(n);
    }
    if !io::stdin().is_terminal() {
        note("No --net or --no-net and no terminal to ask on; the sandbox gets no network.");
        return Ok(NetChoice::Off);
    }
    note(
        "With network the sample can reach its servers and show more behaviour, \
         but it talks to the internet from your connection.",
    );
    dialoguer::Confirm::new()
        .with_prompt("Allow the sandbox to reach the internet?")
        .default(false)
        .interact()
        .map(|yes| if yes { NetChoice::On } else { NetChoice::Off })
        .map_err(|e| error_panel(format!("prompt failed: {e}"), "Pass --net or --no-net."))
}

/// `--root-password`, else a hidden prompt asked twice.
fn choose_password(given: Option<&str>) -> Result<String, ()> {
    const RULE: &str = "Use a non-empty password on a single line.";
    if let Some(p) = given {
        if rootfs::valid_password(p) {
            return Ok(p.to_string());
        }
        error_panel("--root-password is empty or spans lines", RULE);
        return Err(());
    }
    if !io::stdin().is_terminal() {
        error_panel(
            "no root password and no terminal to ask on",
            "Pass --root-password, or run from a terminal.",
        );
        return Err(());
    }
    dialoguer::Password::new()
        .with_prompt("Root password for the sandbox (used for su inside it)")
        .with_confirmation("Repeat the password", "The passwords did not match.")
        .validate_with(|p: &String| {
            if rootfs::valid_password(p) {
                Ok(())
            } else {
                Err(RULE)
            }
        })
        .interact()
        .map_err(|e| error_panel(format!("prompt failed: {e}"), "Pass --root-password."))
}

/// The `__run-sandbox` argument list, shared by both platform flows.
fn runner_args(
    req: &SandboxRequest,
    net: NetChoice,
    res: Resources,
    sample: PathBuf,
    password_file: PathBuf,
) -> Vec<String> {
    RunnerArgs {
        sample,
        net,
        password_file,
        user: req.user.clone(),
        hostname: req.hostname.clone(),
        lived_in: req.lived_in,
        cpus: res.cpus,
        mem_mib: res.mem_mib,
        disk_gib: res.disk_gib,
        verbose: req.verbose,
        rail: ui::is_rail(),
    }
    .to_args()
}

/// Ok when the runner reports the same version as this front.
fn check_runner_version(reported: &str) -> io::Result<()> {
    if reported == crate::fuuin_version() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "runner is {reported:?}, this front is {:?}",
            crate::fuuin_version()
        )))
    }
}

fn exit_code_of(status: ExitStatus) -> ExitCode {
    match status.code() {
        Some(c) => ExitCode::from(u8::try_from(c).unwrap_or(1)),
        None => ExitCode::FAILURE,
    }
}

fn teardown_panel() {
    let lines: Vec<String> = TEARDOWN_LINES.iter().map(|l| l.to_string()).collect();
    ui::success_panel("Session ended", &lines);
}

/// `sudo` flag that keeps the analyst's plain-output choice for the runner.
const PRESERVE_ENV: &str = "--preserve-env=FUUIN_PLAIN,NO_COLOR,FUUIN_ASSET_DIR,XDG_CACHE_HOME";

/// Start of the runner command inside the Lima VM. The ssh session does not
/// carry the Mac's environment, so the plain-output variables that are set
/// here are re-set with `env` (fixed values only) before `sudo` keeps them.
fn vm_runner_prefix(no_color: bool, plain: Option<&str>) -> Vec<String> {
    let mut env = Vec::new();
    if no_color {
        env.push("NO_COLOR=1");
    }
    if plain == Some("1") {
        env.push("FUUIN_PLAIN=1");
    }
    let mut v: Vec<String> = Vec::new();
    if !env.is_empty() {
        v.push("env".into());
        v.extend(env.iter().map(|e| e.to_string()));
    }
    v.extend(["sudo".to_string(), PRESERVE_ENV.to_string()]);
    v
}

/// Writes stdin into the file named by `$1`; the path is an argument, never
/// part of the script text.
fn pw_write_argv(path: &str) -> Vec<String> {
    ["sh", "-c", "cat > \"$1\"", "sh", path]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

fn detach_note() {
    note("Detach with Ctrl-] pressed three times within two seconds; that ends the session.");
}

/// Files the front created inside the VM; removed on drop if still there.
#[derive(Default)]
struct VmScratch {
    paths: Vec<String>,
}

impl Drop for VmScratch {
    fn drop(&mut self) {
        if self.paths.is_empty() {
            return;
        }
        let mut argv = vec!["rm", "-rf", "--"];
        argv.extend(self.paths.iter().map(String::as_str));
        let _ = lima::shell(INSTANCE, &argv);
    }
}

fn vm_out(out: io::Result<std::process::Output>, what: &str) -> io::Result<String> {
    let out = out?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "{what} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn phase<T>(label: &str, what_to_do: &str, f: impl FnOnce() -> io::Result<T>) -> Result<T, ()> {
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

fn run_macos(req: &SandboxRequest, q: &mut dyn SandboxQuestions) -> Result<SandboxOutcome, ()> {
    let sample = prepare_sample(req)?;
    if sample.to_string_lossy().contains(':') {
        error_panel(
            format!(
                "{} contains ':', which limactl copy cannot handle",
                crate::ui::report::sanitize(&sample.display().to_string())
            ),
            "Copy or rename the sample to a path without ':' and try again.",
        );
        return Err(());
    }
    let state = lima::instance_state(INSTANCE).map_err(|e| {
        error_panel(
            format!("could not query Lima: {e}"),
            "Install Lima (brew install lima) or run scripts/install-macos.sh.",
        )
    })?;
    match state {
        LimaState::Running | LimaState::Stopped => {}
        LimaState::Missing => {
            error_panel("the Lima VM \"fuuin\" does not exist", INSTALL_HINT);
            return Err(());
        }
        LimaState::Other(s) => {
            error_panel(
                format!("the Lima VM \"fuuin\" is in state {s:?}"),
                "Check `limactl list`; `limactl stop fuuin` and try again, \
                 or rerun scripts/install-macos.sh.",
            );
            return Err(());
        }
    }
    let (req, res) = settle(req, q)?;
    let req = &req;
    let net = q.net(req.net)?;
    let password = q.password(req.root_password.as_deref())?;

    if state == LimaState::Stopped {
        phase(
            "Starting Linux VM",
            "Check `limactl list` and the Lima logs in ~/.lima/fuuin.",
            || lima::start(INSTANCE, req.verbose),
        )?;
    }
    phase("Checking runner version", INSTALL_HINT, || {
        let v = vm_out(
            lima::shell(INSTANCE, &[VM_RUNNER, "__version"]),
            "fuuin __version",
        )?;
        check_runner_version(&v)
    })?;

    // From here files exist in the VM: let SIGINT/SIGTERM/SIGHUP end the
    // current child instead of this process, so the cleanup below runs.
    install_stop_handlers();
    let mut scratch = VmScratch::default();
    let name = staged_name(
        &sample
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
    );
    let vm_sample = phase(
        "Copying sample into the Linux VM",
        "Check that the Linux VM is running and has free RAM.",
        || {
            let tmpl = format!("/dev/shm/{STAGING_PREFIX}XXXXXXXX");
            let dir = vm_out(lima::shell(INSTANCE, &["mktemp", "-d", &tmpl]), "mktemp")?;
            if !dir.starts_with(&format!("/dev/shm/{STAGING_PREFIX}")) {
                return Err(io::Error::other(format!("unexpected staging dir {dir:?}")));
            }
            scratch.paths.push(dir.clone());
            let dest = format!("{dir}/{name}");
            lima::copy(INSTANCE, &sample, &dest)?;
            Ok(dest)
        },
    )?;
    let pw_file = phase(
        "Handing over root password",
        "Check that the Linux VM is running.",
        || {
            // Two steps: create (mktemp: O_EXCL, mode 0600) and register
            // the file for cleanup first, then pipe the password into it,
            // so a failure in between can never leave an untracked file.
            let tmpl = format!("{PASSWORD_DIR}/{PASSWORD_PREFIX}XXXXXXXX");
            let f = vm_out(
                lima::shell(INSTANCE, &["mktemp", &tmpl]),
                "creating the password file",
            )?;
            if !f.starts_with(&format!("{PASSWORD_DIR}/{PASSWORD_PREFIX}")) {
                return Err(io::Error::other(format!("unexpected password file {f:?}")));
            }
            scratch.paths.push(f.clone());
            let argv = pw_write_argv(&f);
            let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
            vm_out(
                lima::shell_with_stdin(INSTANCE, &argv, password.as_bytes()),
                "writing the password file",
            )?;
            Ok(f)
        },
    )?;
    drop(password);

    let args = runner_args(
        req,
        net,
        res,
        PathBuf::from(vm_sample),
        PathBuf::from(pw_file),
    );
    let prefix = vm_runner_prefix(
        std::env::var_os("NO_COLOR").is_some(),
        std::env::var("FUUIN_PLAIN").ok().as_deref(),
    );
    let mut argv: Vec<&str> = prefix.iter().map(String::as_str).collect();
    argv.extend([VM_RUNNER, "__run-sandbox"]);
    argv.extend(args.iter().map(String::as_str));

    if req.verbose {
        detach_note();
    }
    let started = Instant::now();
    let status = lima::shell_interactive(INSTANCE, &argv);
    let elapsed = started.elapsed();
    drop(scratch);
    let outcome = finish(status, elapsed);
    note("The Linux VM is left running for the next session. Stop it with: limactl stop fuuin");
    Ok(outcome)
}

/// How the runner ended, with today's error text when it did not end well.
enum Ended {
    Clean,
    Failed { msg: String, hint: String },
}

const TEARDOWN_LINES: [&str; 3] = [
    "The file was never uploaded anywhere.",
    "The MicroVM was destroyed and its RAM-backed session unmounted.",
    "Nothing from the session was retained.",
];

/// The rail's closing step for a session: green with the teardown lines, or
/// red with today's error message and hint.
fn render_rail_finish(ended: &Ended, elapsed: Duration) -> String {
    match ended {
        Ended::Clean => {
            let mut out = rail::header(
                &format!(
                    "Sandbox session ended ({} · torn down cleanly)",
                    rail::fmt_elapsed(elapsed)
                ),
                Tone::Good,
            );
            for l in TEARDOWN_LINES {
                out.push('\n');
                out.push_str(&rail::note(l));
            }
            out
        }
        Ended::Failed { msg, hint } => rail::error(
            "Sandbox session ended with an error",
            &format!("{msg}\n{hint}"),
        ),
    }
}

/// After the runner: teardown panel on success, an error otherwise.
fn finish(status: io::Result<ExitStatus>, elapsed: Duration) -> SandboxOutcome {
    let (ended, code) = match status {
        Ok(s) if s.success() => (Ended::Clean, ExitCode::SUCCESS),
        Ok(s) => (
            Ended::Failed {
                msg: format!("the sandbox runner exited with {s}"),
                hint: "See the messages above; the runner tears its session down on every exit."
                    .into(),
            },
            exit_code_of(s),
        ),
        Err(e) => (
            Ended::Failed {
                msg: format!("could not start the runner: {e}"),
                hint: INSTALL_HINT.into(),
            },
            ExitCode::FAILURE,
        ),
    };
    let clean = matches!(ended, Ended::Clean);
    if ui::is_rail() {
        match ended {
            Ended::Clean => println!("{}", render_rail_finish(&ended, elapsed)),
            Ended::Failed { .. } => eprintln!("{}", render_rail_finish(&ended, elapsed)),
        }
    } else {
        match ended {
            Ended::Clean => teardown_panel(),
            Ended::Failed { msg, hint } => error_panel(msg, hint),
        }
    }
    SandboxOutcome {
        code,
        elapsed,
        clean,
    }
}

/// Full argv (starting with `sudo`) that runs the installed runner on this
/// host. The environment is inherited, so the plain-output variables only
/// need `sudo` to keep them.
fn native_runner_argv(args: &[String]) -> Vec<String> {
    let mut v = vec![
        "sudo".to_string(),
        PRESERVE_ENV.to_string(),
        NATIVE_RUNNER.to_string(),
        "__run-sandbox".to_string(),
    ];
    v.extend(args.iter().cloned());
    v
}

/// Files and dirs the native front created in `/dev/shm`; removed on drop if
/// still there (the runner normally consumes them first).
#[derive(Default)]
struct LocalScratch {
    paths: Vec<PathBuf>,
}

impl Drop for LocalScratch {
    fn drop(&mut self) {
        for p in &self.paths {
            let _ = fs::remove_dir_all(p).or_else(|_| fs::remove_file(p));
        }
    }
}

/// Creates a private (0700, random name) staging dir under `base` and copies
/// `sample` into it as `name`. Returns `(dir, staged file)`. The dir is
/// removed again if the copy fails.
fn stage_sample_in(base: &Path, sample: &Path, name: &str) -> io::Result<(PathBuf, PathBuf)> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = base.join(format!("{STAGING_PREFIX}{}", crate::persona::random_hex(8)));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let dest = dir.join(name);
    if let Err(e) = fs::copy(sample, &dest) {
        let _ = fs::remove_dir_all(&dir);
        return Err(e);
    }
    Ok((dir, dest))
}

/// Native Linux: no Lima. Stage the sample and password in `/dev/shm`, then
/// re-exec the installed runner under `sudo` on this host.
fn run_linux(req: &SandboxRequest, q: &mut dyn SandboxQuestions) -> Result<SandboxOutcome, ()> {
    let sample = prepare_sample(req)?;
    let (req, res) = settle(req, q)?;
    let req = &req;
    let net = q.net(req.net)?;
    let password = q.password(req.root_password.as_deref())?;

    phase("Checking runner version", INSTALL_HINT_LINUX, || {
        let v = vm_out(
            Command::new(NATIVE_RUNNER).arg("__version").output(),
            "fuuin __version",
        )?;
        check_runner_version(&v)
    })?;

    // From here files exist in /dev/shm: let signals end the current child
    // instead of this process, so the cleanup below runs.
    install_stop_handlers();
    let mut scratch = LocalScratch::default();
    let name = staged_name(
        &sample
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
    );
    let staged = phase(
        "Staging sample in RAM",
        "Check that /dev/shm is a writable tmpfs with free space.",
        || {
            let (dir, dest) = stage_sample_in(Path::new(PASSWORD_DIR), &sample, &name)?;
            scratch.paths.push(dir);
            Ok(dest)
        },
    )?;
    let pw_file = phase(
        "Handing over root password",
        "Check that /dev/shm is a writable tmpfs.",
        || {
            let f = write_local_password_in(Path::new(PASSWORD_DIR), &password)?;
            scratch.paths.push(f.clone());
            Ok(f)
        },
    )?;
    drop(password);

    let args = runner_args(req, net, res, staged, pw_file);
    let argv = native_runner_argv(&args);
    if req.verbose {
        detach_note();
    }
    let started = Instant::now();
    let status = Command::new(&argv[0]).args(&argv[1..]).status();
    let elapsed = started.elapsed();
    drop(scratch);
    Ok(finish(status, elapsed))
}

/// Writes `password` to a new 0600 `fuuin-pw-*` file under `dir`.
fn write_local_password_in(dir: &Path, password: &str) -> io::Result<PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = dir.join(format!(
        "{PASSWORD_PREFIX}{}",
        crate::persona::random_hex(16)
    ));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    if let Err(e) = f.write_all(password.as_bytes()) {
        let _ = fs::remove_file(&path);
        return Err(e);
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn vm_runner_prefix_forwards_plain_choice() {
        assert_eq!(vm_runner_prefix(false, None), ["sudo", PRESERVE_ENV]);
        assert_eq!(
            vm_runner_prefix(true, Some("1")),
            ["env", "NO_COLOR=1", "FUUIN_PLAIN=1", "sudo", PRESERVE_ENV]
        );
        assert_eq!(
            vm_runner_prefix(true, Some("$(evil)")),
            ["env", "NO_COLOR=1", "sudo", PRESERVE_ENV]
        );
        assert_eq!(
            vm_runner_prefix(false, Some("1")),
            ["env", "FUUIN_PLAIN=1", "sudo", PRESERVE_ENV]
        );
    }

    #[test]
    fn password_write_takes_path_as_argument() {
        let p = "/dev/shm/fuuin-pw-AbC12345";
        let a = pw_write_argv(p);
        assert_eq!(a[0], "sh");
        assert_eq!(a[1], "-c");
        assert!(a[2].contains("cat > \"$1\""), "{a:?}");
        assert!(!a[2].contains(p));
        assert_eq!(a.last().map(String::as_str), Some(p));
    }

    #[test]
    fn size_parser_accepts_units() {
        assert_eq!(parse_size_mib("2G"), Ok(2048));
        assert_eq!(parse_size_mib("2048M"), Ok(2048));
        assert_eq!(parse_size_mib("16G"), Ok(16384));
        assert_eq!(parse_size_mib("16g"), Ok(16384));
        assert_eq!(parse_size_mib("512MiB"), Ok(512));
        assert_eq!(parse_size_mib("1GB"), Ok(1024));
        assert_eq!(parse_size_mib(" 4G "), Ok(4096));
    }

    #[test]
    fn size_parser_rejects_bad_input() {
        for bad in [
            "",
            "G",
            "2",
            "2T",
            "-1G",
            "1.5G",
            "abcM",
            "0G",
            "99999999999999999999G",
        ] {
            assert!(parse_size_mib(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn defaults_small_host() {
        let small = Resources {
            cpus: 2,
            mem_mib: 2048,
            disk_gib: 16,
        };
        assert_eq!(default_resources(4, 8 * GIB), small);
        assert_eq!(default_resources(8, 8 * GIB), small);
        assert_eq!(default_resources(4, 32 * GIB), small);
        assert_eq!(default_resources(7, 16 * GIB), small);
    }

    #[test]
    fn defaults_big_host() {
        let big = Resources {
            cpus: 4,
            mem_mib: 4096,
            disk_gib: 16,
        };
        assert_eq!(default_resources(8, 16 * GIB), big);
        assert_eq!(default_resources(12, 24 * GIB), big);
    }

    #[test]
    fn overrides_apply() {
        let d = default_resources(4, 8 * GIB);
        let r = resolve_resources(d, Some(3), Some("1G"), Some("8G")).unwrap();
        assert_eq!(
            r,
            Resources {
                cpus: 3,
                mem_mib: 1024,
                disk_gib: 8
            }
        );
        assert_eq!(resolve_resources(d, None, None, None).unwrap(), d);
    }

    #[test]
    fn overrides_rejected() {
        let d = default_resources(4, 8 * GIB);
        assert!(resolve_resources(d, Some(0), None, None).is_err());
        assert!(resolve_resources(d, None, Some("64M"), None).is_err());
        assert!(resolve_resources(d, None, None, Some("1500M")).is_err());
        assert!(resolve_resources(d, None, None, Some("512M")).is_err());
        assert!(resolve_resources(d, None, Some("nope"), None).is_err());
    }

    #[test]
    fn staged_names_are_shell_and_scp_safe() {
        assert_eq!(staged_name("hello-elf"), "hello-elf");
        assert_eq!(staged_name("a b'c$d.bin"), "a_b_c_d.bin");
        assert_eq!(staged_name("..."), "sample");
        assert_eq!(staged_name(""), "sample");
        assert_eq!(staged_name("-rf"), "_rf");
    }

    #[test]
    fn flow_selection_by_platform() {
        assert_eq!(flow_for(Platform::MacOs), Flow::Lima);
        assert_eq!(flow_for(Platform::Linux), Flow::Native);
        assert_eq!(flow_for(Platform::Unsupported), Flow::Unsupported);
        // The platform this binary was built for picks its own flow, and
        // only macOS ever touches Lima.
        let here = flow_for(current_platform());
        if cfg!(target_os = "linux") {
            assert_eq!(here, Flow::Native);
        }
        if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            assert_eq!(here, Flow::Lima);
        }
    }

    #[test]
    fn native_argv_runs_installed_runner_under_sudo() {
        let a = native_runner_argv(&["--sample".into(), "/dev/shm/fuuin-stage-x/s".into()]);
        assert_eq!(
            a,
            [
                "sudo",
                PRESERVE_ENV,
                "/usr/local/bin/fuuin",
                "__run-sandbox",
                "--sample",
                "/dev/shm/fuuin-stage-x/s"
            ]
        );
        assert_eq!(
            PRESERVE_ENV,
            "--preserve-env=FUUIN_PLAIN,NO_COLOR,FUUIN_ASSET_DIR,XDG_CACHE_HOME"
        );
    }

    #[test]
    fn runner_args_roundtrip_and_never_hold_the_password() {
        let req = SandboxRequest {
            file: PathBuf::from("x"),
            net: None,
            root_password: Some("hunter2-secret".into()),
            user: Some("bob".into()),
            hostname: None,
            lived_in: true,
            cpus: None,
            mem: None,
            disk: None,
            verbose: true,
        };
        let res = default_resources(4, 8 * GIB);
        let args = runner_args(
            &req,
            NetChoice::On,
            res,
            PathBuf::from("/dev/shm/fuuin-stage-a/s"),
            PathBuf::from("/dev/shm/fuuin-pw-b"),
        );
        assert!(args.iter().all(|a| !a.contains("hunter2")));
        let back = RunnerArgs::parse(&args).unwrap();
        assert_eq!(back.net, NetChoice::On);
        assert_eq!(back.user.as_deref(), Some("bob"));
        assert!(back.lived_in);
        assert_eq!(back.cpus, 2);
        assert_eq!(back.password_file, PathBuf::from("/dev/shm/fuuin-pw-b"));
    }

    /// Records which questions were asked, in order.
    #[derive(Default)]
    struct Recorder {
        asked: Vec<&'static str>,
    }

    impl SandboxQuestions for Recorder {
        fn settings(&mut self, _req: &mut SandboxRequest, _d: Resources) -> Result<(), ()> {
            self.asked.push("settings");
            Ok(())
        }
        fn net(&mut self, _given: Option<NetChoice>) -> Result<NetChoice, ()> {
            self.asked.push("net");
            Err(())
        }
        fn password(&mut self, _given: Option<&str>) -> Result<String, ()> {
            self.asked.push("password");
            Err(())
        }
    }

    fn bare_request(file: PathBuf) -> SandboxRequest {
        SandboxRequest {
            file,
            net: None,
            root_password: None,
            user: None,
            hostname: None,
            lived_in: false,
            cpus: None,
            mem: None,
            disk: None,
            verbose: false,
        }
    }

    #[test]
    fn unreadable_sample_fails_before_any_question() {
        let mut q = Recorder::default();
        let req = bare_request(PathBuf::from("/nonexistent/fuuin-front-test/sample"));
        let out = run_sandbox_with(&req, &mut q);
        assert_eq!(out.code, ExitCode::FAILURE);
        assert!(!out.clean);
        assert!(q.asked.is_empty(), "{:?}", q.asked);
    }

    #[test]
    fn classic_questions_pass_given_answers_through() {
        let mut q = ClassicQuestions;
        let mut req = bare_request(PathBuf::from("x"));
        let before = req.clone();
        q.settings(&mut req, default_resources(4, 8 * GIB)).unwrap();
        assert_eq!(format!("{req:?}"), format!("{before:?}"));
        assert_eq!(q.net(Some(NetChoice::On)), Ok(NetChoice::On));
        assert_eq!(q.net(Some(NetChoice::Off)), Ok(NetChoice::Off));
        assert_eq!(q.password(Some("pw")), Ok("pw".to_string()));
        assert!(q.password(Some("a\nb")).is_err());
    }

    #[test]
    fn rail_finish_clean_and_failed() {
        let ok =
            console::strip_ansi_codes(&render_rail_finish(&Ended::Clean, Duration::from_secs(252)))
                .to_string();
        assert_eq!(
            ok,
            "◇  Sandbox session ended (4m 12s · torn down cleanly)\n\
             │  The file was never uploaded anywhere.\n\
             │  The MicroVM was destroyed and its RAM-backed session unmounted.\n\
             │  Nothing from the session was retained."
        );
        let bad = console::strip_ansi_codes(&render_rail_finish(
            &Ended::Failed {
                msg: "the sandbox runner exited with exit status: 3".into(),
                hint: "See the messages above.".into(),
            },
            Duration::from_secs(3),
        ))
        .to_string();
        assert_eq!(
            bad,
            "■  Sandbox session ended with an error\n\
             │  the sandbox runner exited with exit status: 3\n\
             │  See the messages above."
        );
    }

    #[test]
    fn runner_version_must_match() {
        assert!(check_runner_version(crate::fuuin_version()).is_ok());
        assert!(check_runner_version("0.0.0-other").is_err());
    }

    /// A private scratch dir standing in for `/dev/shm`.
    fn scratch_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fronttest-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir(&d).unwrap();
        d
    }

    #[test]
    fn staging_is_private_and_recognised_by_the_runner() {
        use std::os::unix::fs::PermissionsExt;
        let base = scratch_dir("stage");
        let src = base.join("orig.bin");
        fs::write(&src, b"payload").unwrap();
        let (dir, dest) = stage_sample_in(&base, &src, "orig.bin").unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"payload");
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(
            dir.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with(STAGING_PREFIX)
        );
        // Missing source: no leftover dir.
        let before = fs::read_dir(&base).unwrap().count();
        assert!(stage_sample_in(&base, &base.join("nope"), "n").is_err());
        assert_eq!(fs::read_dir(&base).unwrap().count(), before);
        let mut sc = LocalScratch::default();
        sc.paths.push(dir.clone());
        drop(sc);
        assert!(!dir.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn local_password_file_is_0600_and_fresh() {
        use std::os::unix::fs::PermissionsExt;
        let base = scratch_dir("pw");
        let f = write_local_password_in(&base, "s3cret").unwrap();
        assert_eq!(fs::read_to_string(&f).unwrap(), "s3cret");
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(
            f.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with(PASSWORD_PREFIX)
        );
        let g = write_local_password_in(&base, "s3cret").unwrap();
        assert_ne!(f, g);
        let _ = fs::remove_dir_all(&base);
    }
}
