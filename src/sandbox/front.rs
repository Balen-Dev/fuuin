//! Sandbox front: the analyst-facing side of `fuuin --sandbox`.
//!
//! On macOS the front drives the `fuuin` Lima VM: it starts it if stopped,
//! checks the runner's version, copies the sample into a RAM staging dir,
//! writes the root password into a 0600 file in the VM's `/dev/shm` over ssh
//! stdin, and then attaches this terminal to `sudo fuuin __run-sandbox`. On
//! native Linux there is no Lima layer: the same steps run locally (sample
//! staged in `/dev/shm`, password in a 0600 `/dev/shm` file) and the front
//! re-executes the installed runner under `sudo` on the same machine. The
//! password never appears on the runner's command line or in `sudo`'s
//! environment. Only the discouraged `--root-password` flag puts it on this
//! front's own command line, for as long as the front runs; the prompt and
//! `--root-password-file` keep it off every command line.

use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, ExitStatus};
use std::time::{Duration, Instant};

use crate::cli::{MemoryCheck, NetChoice};
use crate::doctor::{Platform, current_platform};
use crate::sandbox::export::{self, VM_SESSIONS};
use crate::sandbox::lima::{self, INSTANCE, LimaState};
use crate::sandbox::runner::evidence::meta::{EndMeta, read_end};
use crate::sandbox::runner::{
    PASSWORD_DIR, PASSWORD_PREFIX, RunnerArgs, STAGING_PREFIX, UNEXPECTED_END_EXIT,
    install_stop_handlers, rootfs,
};
use crate::ui::rail::{self, Tone};
use crate::ui::report::sanitize;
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
    /// `None` when `--memory-check` was not given; the runner then uses off.
    pub memory_check: Option<MemoryCheck>,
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
    /// Linux only: may this run turn on IPv4 forwarding (it is off)?
    fn allow_forwarding(&mut self) -> Result<bool, ()> {
        Ok(true)
    }
}

/// The question asked before turning IPv4 forwarding on.
pub const FORWARD_PROMPT: &str = "Allow IPv4 forwarding on this host for this session? It is turned off again when the session ends.";

fn choose_forwarding() -> Result<bool, ()> {
    if !io::stdin().is_terminal() {
        note("No terminal to ask on; turning IPv4 forwarding on for this session.");
        return Ok(true);
    }
    dialoguer::Confirm::new()
        .with_prompt(FORWARD_PROMPT)
        .default(false)
        .interact()
        .map_err(|e| error_panel(format!("prompt failed: {e}"), "Pass --no-net."))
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
    fn allow_forwarding(&mut self) -> Result<bool, ()> {
        choose_forwarding()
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
    /// The saved session folder on this host, if there is one.
    pub evidence: Option<PathBuf>,
}

impl SandboxOutcome {
    fn failed() -> Self {
        SandboxOutcome {
            code: ExitCode::FAILURE,
            elapsed: Duration::ZERO,
            clean: false,
            evidence: None,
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

/// The question for the guest root password, here and in guided mode. It
/// warns that the sample can read the password, so a reused real one
/// would leak.
pub const ROOT_PASSWORD_PROMPT: &str = "Root password for the sandbox (used for su inside it, \
     and readable by the sample, so never reuse a real one)";

/// `--root-password` or `--root-password-file`, else a hidden prompt asked
/// twice.
fn choose_password(given: Option<&str>) -> Result<String, ()> {
    const RULE: &str = "Use a non-empty password on a single line.";
    if let Some(p) = given {
        if rootfs::valid_password(p) {
            return Ok(p.to_string());
        }
        error_panel("the given root password is empty or spans lines", RULE);
        return Err(());
    }
    if !io::stdin().is_terminal() {
        error_panel(
            "no root password and no terminal to ask on",
            "Pass --root-password-file, or run from a terminal.",
        );
        return Err(());
    }
    dialoguer::Password::new()
        .with_prompt(ROOT_PASSWORD_PROMPT)
        .with_confirmation("Repeat the password", "The passwords did not match.")
        .validate_with(|p: &String| {
            if rootfs::valid_password(p) {
                Ok(())
            } else {
                Err(RULE)
            }
        })
        .interact()
        .map_err(|e| error_panel(format!("prompt failed: {e}"), "Pass --root-password-file."))
}

/// Where the runner writes the session's evidence.
struct EvidenceTarget {
    dir: PathBuf,
    name: String,
    owner: Option<(u32, u32)>,
}

/// The `__run-sandbox` argument list, shared by both platform flows.
fn runner_args(
    req: &SandboxRequest,
    net: NetChoice,
    res: Resources,
    sample: PathBuf,
    password_file: PathBuf,
    evidence: EvidenceTarget,
    cache_dir: Option<PathBuf>,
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
        memory_check: req.memory_check.unwrap_or(MemoryCheck::Off),
        rail: ui::is_rail(),
        evidence_dir: Some(evidence.dir),
        session_name: Some(evidence.name),
        owner: evidence.owner,
        cache_dir,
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

fn teardown_panel(folder: Option<&str>, report_lines: &[String]) {
    let mut lines = teardown_lines(folder);
    lines.extend(report_lines.iter().cloned());
    ui::success_panel("Session ended", &lines);
}

/// The local sessions folder, created (0700) if missing.
fn prepare_sessions_dir() -> Result<PathBuf, ()> {
    let dir = crate::home::sessions_dir().map_err(|e| {
        error_panel(
            format!("no folder for session evidence: {e}"),
            "Set HOME, or FUUIN_HOME to an absolute path.",
        )
    })?;
    export::ensure_private_dir(&dir).map_err(|e| {
        error_panel(
            format!(
                "could not use {}: {e}",
                sanitize(&dir.display().to_string())
            ),
            PRIVATE_DIR_HINT,
        )
    })?;
    Ok(dir)
}

/// The user's guest-image cache on Linux, created (as the user) if missing:
/// `$XDG_CACHE_HOME/fuuin` when set, else `<FUUIN_HOME or ~/.config/fuuin>/cache`.
fn prepare_cache_dir() -> Result<PathBuf, ()> {
    let fuuin_home = crate::home::fuuin_home().map_err(|e| {
        error_panel(
            format!("no folder for the guest-image cache: {e}"),
            "Set HOME, or FUUIN_HOME to an absolute path.",
        )
    })?;
    let xdg = std::env::var("XDG_CACHE_HOME").ok();
    let home = std::env::var("HOME").ok();
    let dir = crate::sandbox::runner::assets::cache_dir_for(
        false,
        xdg.as_deref(),
        home.as_deref(),
        Some(&fuuin_home),
    );
    // Same owner and mode rules as the sessions folder: the root runner
    // reads guest images from here.
    export::ensure_private_dir(&dir).map_err(|e| {
        error_panel(
            format!(
                "could not use {}: {e}",
                sanitize(&dir.display().to_string())
            ),
            PRIVATE_DIR_HINT,
        )
    })?;
    Ok(dir)
}

/// What to do when a Fuuin folder cannot be created or is not private.
const PRIVATE_DIR_HINT: &str = "Use a folder you own that only you can write to (chmod go-w), \
     or set FUUIN_HOME to one.";

/// This session's folder name: from the sample's file name and the local
/// time, with a `-N` suffix if a folder of that name already exists.
fn new_session_name(sample: &Path, sessions: &Path) -> Result<String, ()> {
    let file = sample
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (date, time) = crate::clock::local_date_time(crate::clock::now_secs());
    let base = crate::home::session_name(&file, &date, &time);
    let name = crate::home::unique_dir(sessions, &base)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if crate::home::is_session_name(&name) {
        Ok(name)
    } else {
        error_panel(
            "could not name the session folder",
            "Rename the sample to a simpler name and try again.",
        );
        Err(())
    }
}

/// The note for a recovered session `name` saved at `dest`. When the name
/// was already taken locally the existing folder was kept, and the note
/// says so: the VM named a session this machine already has, which a
/// normal run never does.
fn recovered_text(name: &str, dest: &Path) -> String {
    let saved = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if saved == name {
        format!("Recovered 1 unsaved session: {}", sanitize(name))
    } else {
        format!(
            "Recovered 1 unsaved session as {}: a local session named {} already exists and was \
             left untouched. Compare the two before trusting the recovered copy.",
            sanitize(&saved),
            sanitize(name)
        )
    }
}

/// Exports every session folder left in the VM by an earlier run, with one
/// note per folder.
fn recover_with_notes() {
    for (raw, r) in export::recover_unsaved() {
        let name = sanitize(&raw);
        match r {
            Ok(dest) => note(recovered_text(&raw, &dest)),
            Err(e) if export::is_busy(&e) => {
                note(format!("Skipped {name}: another fuuin is saving it."))
            }
            Err(e) if name.is_empty() => note(format!(
                "Could not look for unsaved sessions in the Linux VM: {e}"
            )),
            Err(e) => note(format!(
                "Could not recover {name}: {e}. It stays in the Linux VM at {VM_SESSIONS}/{name}."
            )),
        }
    }
}

/// After the runner (macOS): copies the session folder out of the VM. A
/// failure is shown as a failed step and leaves the folder in the VM.
/// Another fuuin saving the same folder (its recovery) is a note, not a
/// failure.
fn save_vm_evidence(name: &str) -> Option<PathBuf> {
    if matches!(export::exists_in_vm(name), Ok(false)) {
        return None;
    }
    let saved = phase(
        "Saving session evidence",
        &format!(
            "It stays in the Linux VM at {VM_SESSIONS}/{name}; the next session \
             or fuuin --doctor saves it."
        ),
        || match export::export_session(name) {
            Err(e) if export::is_busy(&e) => Ok(None),
            r => r.map(Some),
        },
    );
    match saved {
        Ok(Some(dest)) => Some(dest),
        Ok(None) => {
            note(format!(
                "Another fuuin is saving this session's evidence; it lands in {}.",
                crate::home::sessions_dir()
                    .map(|d| sanitize(&d.join(name).display().to_string()))
                    .unwrap_or_else(|_| "the sessions folder".into())
            ));
            None
        }
        Err(()) => None,
    }
}

/// `sudo` flag that keeps the analyst's plain-output choice, and the
/// front's terminal encoding decision, for the runner.
const PRESERVE_ENV: &str = "--preserve-env=FUUIN_PLAIN,NO_COLOR,FUUIN_ASSET_DIR,FUUIN_DEV_ROOTFS_SHA256,XDG_CACHE_HOME,FUUIN_TERM_UTF8";

/// `FUUIN_TERM_UTF8=1` or `=0`: whether the analyst's terminal decodes
/// UTF-8, from this unprivileged process's locale. The runner cannot tell
/// on its own: `limactl shell` does not carry the Mac's locale, and `sudo`
/// may drop `LANG` or have PAM set the system default instead.
fn term_utf8_assignment(utf8: bool) -> String {
    format!(
        "{}={}",
        crate::sandbox::runner::console::TERM_UTF8_ENV,
        u8::from(utf8)
    )
}

/// Whether this process's locale says the terminal decodes UTF-8.
fn front_term_utf8() -> bool {
    crate::sandbox::runner::console::locale_is_utf8(|k| std::env::var(k).ok())
}

/// Why a `FUUIN_ASSET_DIR` the front cannot pass into the VM is refused.
const ASSET_DIR_ERROR: &str =
    "FUUIN_ASSET_DIR must be an absolute path of plain characters (letters, digits, . _ / -)";

/// Why a `FUUIN_DEV_ROOTFS_SHA256` the front cannot pass into the VM is refused.
const DEV_ROOTFS_ERROR: &str =
    "FUUIN_DEV_ROOTFS_SHA256 must be 64 lowercase hexadecimal characters (a SHA-256)";

/// Whether `h` is a SHA-256 in lowercase hex, safe on a remote command line.
fn plain_sha256(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `dir` can be placed on the remote shell's command line as is:
/// absolute, and only `[A-Za-z0-9._/-]`.
fn plain_asset_dir(dir: &str) -> bool {
    dir.starts_with('/')
        && dir
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}

/// Start of the runner command inside the Lima VM. The ssh session does not
/// carry the Mac's environment, so the plain-output variables that are set
/// here are re-set with `env` (fixed values only), and the Mac's
/// `FUUIN_ASSET_DIR` is passed on when it is a plain absolute path, before
/// `sudo` keeps them, as is `FUUIN_DEV_ROOTFS_SHA256` when it is 64
/// lowercase hex. Any other value of either is an error: the command line is
/// interpreted by a remote shell. The terminal encoding decision
/// ([`term_utf8_assignment`]) is always passed.
fn vm_runner_prefix(
    term_utf8: bool,
    no_color: bool,
    plain: Option<&str>,
    asset_dir: Option<&str>,
    dev_rootfs_sha256: Option<&str>,
) -> Result<Vec<String>, &'static str> {
    let mut env: Vec<String> = vec![term_utf8_assignment(term_utf8)];
    if no_color {
        env.push("NO_COLOR=1".into());
    }
    if plain == Some("1") {
        env.push("FUUIN_PLAIN=1".into());
    }
    if let Some(dir) = asset_dir {
        if !plain_asset_dir(dir) {
            return Err(ASSET_DIR_ERROR);
        }
        env.push(format!("FUUIN_ASSET_DIR={dir}"));
    }
    if let Some(hash) = dev_rootfs_sha256 {
        if !plain_sha256(hash) {
            return Err(DEV_ROOTFS_ERROR);
        }
        env.push(format!("FUUIN_DEV_ROOTFS_SHA256={hash}"));
    }
    let mut v: Vec<String> = vec!["env".into()];
    v.extend(env);
    v.extend(["sudo".to_string(), PRESERVE_ENV.to_string()]);
    Ok(v)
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

/// `fuuin __harden-lima`: bring the Lima VM to the isolation settings of
/// lima/fuuin.yaml, restarting it when a setting has to change.
pub fn run_harden_lima() -> std::process::ExitCode {
    match lima::harden(INSTANCE) {
        Ok(before) if before.is_empty() => {
            println!("Lima VM \"{INSTANCE}\": isolation settings already in place");
            std::process::ExitCode::SUCCESS
        }
        Ok(before) => {
            println!(
                "Lima VM \"{INSTANCE}\": isolation settings updated (was: {})",
                crate::ui::report::sanitize(&before.join(", "))
            );
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {}", crate::ui::report::sanitize(&e.to_string()));
            std::process::ExitCode::FAILURE
        }
    }
}

fn run_macos(req: &SandboxRequest, q: &mut dyn SandboxQuestions) -> Result<SandboxOutcome, ()> {
    let asset_dir = std::env::var_os("FUUIN_ASSET_DIR").map(|d| d.to_string_lossy().into_owned());
    let dev_rootfs =
        std::env::var_os("FUUIN_DEV_ROOTFS_SHA256").map(|d| d.to_string_lossy().into_owned());
    let prefix = vm_runner_prefix(
        front_term_utf8(),
        std::env::var_os("NO_COLOR").is_some(),
        std::env::var("FUUIN_PLAIN").ok().as_deref(),
        asset_dir.as_deref(),
        dev_rootfs.as_deref(),
    )
    .map_err(|e| {
        error_panel(
            e,
            "Unset FUUIN_ASSET_DIR, or set it to the artifacts directory's path inside the Linux VM; \
             set FUUIN_DEV_ROOTFS_SHA256 to the image's SHA-256 in lowercase hex, or unset it.",
        )
    })?;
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
    // Lima merges global config into every instance, and VMs made from an
    // older lima/fuuin.yaml lack the port forward rule, so the settings that
    // keep the VM apart from the Mac are read back from Lima every time.
    match lima::isolation_check(INSTANCE) {
        Ok(p) if p.is_empty() => {}
        Ok(p) => {
            error_panel(
                format!(
                    "the Lima VM \"fuuin\" is open to the Mac: {}",
                    crate::ui::report::sanitize(&p.join(", "))
                ),
                "Rerun scripts/install-macos.sh, which updates the VM's settings.",
            );
            return Err(());
        }
        Err(e) => {
            error_panel(
                format!("could not read the Lima VM's settings: {e}"),
                "Check `limactl list --json`, or rerun scripts/install-macos.sh.",
            );
            return Err(());
        }
    }
    let sessions = prepare_sessions_dir()?;
    // A stopped VM is recovered from once it has been started below.
    if state == LimaState::Running {
        recover_with_notes();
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
        recover_with_notes();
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

    let session = new_session_name(&sample, &sessions)?;
    let args = runner_args(
        req,
        net,
        res,
        PathBuf::from(vm_sample),
        PathBuf::from(pw_file),
        EvidenceTarget {
            dir: PathBuf::from(VM_SESSIONS),
            name: session.clone(),
            owner: None,
        },
        None,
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
    let evidence = save_vm_evidence(&session);
    let end = evidence.as_deref().and_then(read_end);
    let report = evidence.as_deref().map(crate::report::generate);
    let outcome = finish(status, elapsed, evidence, end, report);
    note("The Linux VM is left running for the next session. Stop it with: limactl stop fuuin");
    Ok(outcome)
}

/// How the runner ended, with today's error text when it failed.
enum Ended {
    /// `folder` is the saved session folder, already sanitized.
    Clean {
        folder: Option<String>,
    },
    Unexpected {
        detail: String,
        folder: Option<String>,
    },
    Failed {
        msg: String,
        hint: String,
    },
}

/// The closing lines of a clean session; `{folder}` is the saved folder.
const TEARDOWN_LINES: [&str; 3] = [
    "The sample was never uploaded or copied out.",
    "Evidence from the session was saved to {folder}.",
    "The MicroVM and its RAM-backed session were destroyed; nothing else was kept.",
];

/// The middle line when no folder could be saved on this host.
const NOT_SAVED_LINE: &str = "Evidence from the session could not be saved here; see above.";

const UNEXPECTED_HINT: &str = "Evidence was saved; treat this sample as hostile.";

fn teardown_lines(folder: Option<&str>) -> Vec<String> {
    TEARDOWN_LINES
        .iter()
        .map(|l| match (l.contains("{folder}"), folder) {
            (false, _) => l.to_string(),
            (true, Some(f)) => l.replace("{folder}", f),
            (true, None) => NOT_SAVED_LINE.to_string(),
        })
        .collect()
}

/// The lines telling the analyst where the session's report went, or why
/// it could not be written; empty when no evidence folder was saved.
fn report_lines(r: Option<&io::Result<crate::report::Generated>>) -> Vec<String> {
    match r {
        Some(Ok(g)) => vec![
            format!("Report: {}", sanitize(&g.html.display().to_string())),
            sanitize(&g.summary.text),
        ],
        Some(Err(e)) => vec![format!(
            "The report could not be written: {}",
            sanitize(&e.to_string())
        )],
        None => Vec::new(),
    }
}

/// The unexpected-end alert's message and hint; the report lines follow
/// the `Saved to` line, one per line.
fn unexpected_text(
    detail: &str,
    folder: Option<&str>,
    report_lines: &[String],
) -> (String, String) {
    let msg = format!("Session ended unexpectedly: {detail}");
    let mut hint = match folder {
        Some(f) => format!("{UNEXPECTED_HINT}\nSaved to {f}"),
        None => UNEXPECTED_HINT.to_string(),
    };
    for l in report_lines {
        hint.push('\n');
        hint.push_str(l);
    }
    (msg, hint)
}

/// The rail's closing step for a session: green with the teardown lines, or
/// red with the unexpected-end alert or today's error message and hint.
/// `report_lines` follow the teardown lines or the unexpected alert's hint;
/// a failed ending does not show them.
fn render_rail_finish(ended: &Ended, elapsed: Duration, report_lines: &[String]) -> String {
    match ended {
        Ended::Clean { folder } => {
            let mut out = rail::header(
                &format!(
                    "Sandbox session ended ({} · torn down cleanly)",
                    rail::fmt_elapsed(elapsed)
                ),
                Tone::Good,
            );
            for l in teardown_lines(folder.as_deref()).iter().chain(report_lines) {
                out.push('\n');
                out.push_str(&rail::note(l));
            }
            out
        }
        Ended::Unexpected { detail, folder } => {
            let (msg, hint) = unexpected_text(detail, folder.as_deref(), report_lines);
            rail::error(&msg, &hint)
        }
        Ended::Failed { msg, hint } => rail::error(
            "Sandbox session ended with an error",
            &format!("{msg}\n{hint}"),
        ),
    }
}

/// Classifies the runner's ending: its exit status 3 or an `unexpected`
/// end in `meta.json` is an unexpected end.
fn ended_of(
    status: &io::Result<ExitStatus>,
    evidence: Option<&Path>,
    end: Option<&EndMeta>,
) -> Ended {
    let folder = evidence.map(|p| sanitize(&p.display().to_string()));
    let status = match status {
        Ok(s) => *s,
        Err(e) => {
            return Ended::Failed {
                msg: format!("could not start the runner: {e}"),
                hint: INSTALL_HINT.into(),
            };
        }
    };
    if status.code() == Some(i32::from(UNEXPECTED_END_EXIT)) || end.is_some_and(|e| e.unexpected) {
        let detail = end
            .map(|e| sanitize(&e.detail))
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| "the runner reported an unexpected end".into());
        return Ended::Unexpected { detail, folder };
    }
    if status.success() {
        return Ended::Clean { folder };
    }
    Ended::Failed {
        msg: format!("the sandbox runner exited with {status}"),
        hint: "See the messages above; the runner tears its session down on every exit.".into(),
    }
}

/// After the runner: teardown panel on success, the unexpected-end alert
/// (exit code 3), or an error otherwise. `report` is the outcome of writing
/// the session's report; it adds lines to the ending but never changes the
/// exit code.
fn finish(
    status: io::Result<ExitStatus>,
    elapsed: Duration,
    evidence: Option<PathBuf>,
    end: Option<EndMeta>,
    report: Option<io::Result<crate::report::Generated>>,
) -> SandboxOutcome {
    let ended = ended_of(&status, evidence.as_deref(), end.as_ref());
    let report_lines = report_lines(report.as_ref());
    let code = match (&ended, &status) {
        (Ended::Clean { .. }, _) => ExitCode::SUCCESS,
        (Ended::Unexpected { .. }, _) => ExitCode::from(UNEXPECTED_END_EXIT),
        (Ended::Failed { .. }, Ok(s)) => exit_code_of(*s),
        (Ended::Failed { .. }, Err(_)) => ExitCode::FAILURE,
    };
    let clean = matches!(ended, Ended::Clean { .. });
    if ui::is_rail() {
        match ended {
            Ended::Clean { .. } => {
                println!("{}", render_rail_finish(&ended, elapsed, &report_lines));
            }
            _ => eprintln!("{}", render_rail_finish(&ended, elapsed, &report_lines)),
        }
    } else {
        match ended {
            Ended::Clean { folder } => teardown_panel(folder.as_deref(), &report_lines),
            Ended::Unexpected { detail, folder } => {
                let (msg, hint) = unexpected_text(&detail, folder.as_deref(), &report_lines);
                error_panel(msg, hint);
            }
            Ended::Failed { msg, hint } => error_panel(msg, hint),
        }
    }
    SandboxOutcome {
        code,
        elapsed,
        clean,
        evidence,
    }
}

/// Full argv (starting with `env`, then `sudo`) that runs the installed
/// runner on this host. The environment is inherited, so the plain-output
/// variables only need `sudo` to keep them; the terminal encoding decision
/// ([`term_utf8_assignment`]) is set explicitly, so a stray value in the
/// analyst's environment does not stand in for it.
fn native_runner_argv(term_utf8: bool, args: &[String]) -> Vec<String> {
    let mut v = vec![
        "env".to_string(),
        term_utf8_assignment(term_utf8),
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
    let open = crate::doctor::open_windows_drives();
    if !open.is_empty() {
        note(format!(
            "WSL2: {} open to every Linux user, so code that escaped the sandbox could reach your Windows files; scripts/install-linux.sh closes them",
            open.join(", ")
        ));
    }
    let sessions = prepare_sessions_dir()?;
    let cache = prepare_cache_dir()?;
    let (req, res) = settle(req, q)?;
    let req = &req;
    let net = q.net(req.net)?;
    if net == NetChoice::On {
        // The runner inserts its own FORWARD rules above UFW's chains, so the
        // session's traffic passes whatever UFW's forward policy is. Never
        // ask for the global policy to be opened: that would outlive the
        // session and route for every interface on the host.
        if crate::distro::ufw_state_on_host() == crate::distro::UfwState::Drop {
            note(crate::doctor::UFW_DROP_NOTE);
        }
        let forwarding_off = fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .map(|v| v.trim() == "0")
            .unwrap_or(false);
        if forwarding_off && !q.allow_forwarding()? {
            note("Forwarding was not allowed; run again with --no-net or allow it.");
            return Err(());
        }
    }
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

    let session = new_session_name(&sample, &sessions)?;
    // SAFETY: getuid/getgid cannot fail and touch no memory.
    let owner = unsafe { (libc::getuid(), libc::getgid()) };
    let args = runner_args(
        req,
        net,
        res,
        staged,
        pw_file,
        EvidenceTarget {
            dir: sessions.clone(),
            name: session.clone(),
            owner: Some(owner),
        },
        Some(cache),
    );
    let argv = native_runner_argv(front_term_utf8(), &args);
    if req.verbose {
        detach_note();
    }
    let started = Instant::now();
    let status = Command::new(&argv[0]).args(&argv[1..]).status();
    let elapsed = started.elapsed();
    drop(scratch);
    let folder = sessions.join(&session);
    let evidence = folder.is_dir().then_some(folder);
    let end = evidence.as_deref().and_then(read_end);
    let report = evidence.as_deref().map(crate::report::generate);
    Ok(finish(status, elapsed, evidence, end, report))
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
        assert_eq!(
            vm_runner_prefix(true, false, None, None, None).unwrap(),
            ["env", "FUUIN_TERM_UTF8=1", "sudo", PRESERVE_ENV]
        );
        assert_eq!(
            vm_runner_prefix(true, true, Some("1"), None, None).unwrap(),
            [
                "env",
                "FUUIN_TERM_UTF8=1",
                "NO_COLOR=1",
                "FUUIN_PLAIN=1",
                "sudo",
                PRESERVE_ENV
            ]
        );
        assert_eq!(
            vm_runner_prefix(true, true, Some("$(evil)"), None, None).unwrap(),
            [
                "env",
                "FUUIN_TERM_UTF8=1",
                "NO_COLOR=1",
                "sudo",
                PRESERVE_ENV
            ]
        );
        assert_eq!(
            vm_runner_prefix(true, false, Some("1"), None, None).unwrap(),
            [
                "env",
                "FUUIN_TERM_UTF8=1",
                "FUUIN_PLAIN=1",
                "sudo",
                PRESERVE_ENV
            ]
        );
    }

    #[test]
    fn runner_gets_the_front_terminal_encoding() {
        // The VM's or root's own locale (C.UTF-8 from pam_env, or none)
        // never decides it: the front passes its own and sudo keeps it.
        assert_eq!(
            vm_runner_prefix(false, false, None, None, None).unwrap(),
            ["env", "FUUIN_TERM_UTF8=0", "sudo", PRESERVE_ENV]
        );
        assert_eq!(
            native_runner_argv(false, &[])[..3],
            ["env", "FUUIN_TERM_UTF8=0", "sudo"]
        );
        assert!(PRESERVE_ENV.ends_with(",FUUIN_TERM_UTF8"));
        assert_eq!(
            crate::sandbox::runner::console::TERM_UTF8_ENV,
            "FUUIN_TERM_UTF8"
        );
        // What the runner then decides, whatever its own locale says.
        let lima = |k: &str| match k {
            "FUUIN_TERM_UTF8" => Some("0".to_string()),
            "LANG" => Some("C.UTF-8".to_string()),
            _ => None,
        };
        assert!(!crate::sandbox::runner::console::terminal_is_utf8(lima));
    }

    #[test]
    fn vm_runner_prefix_forwards_a_plain_asset_dir() {
        assert_eq!(
            vm_runner_prefix(
                true,
                false,
                None,
                Some("/home/u.guest/guest-assets_1"),
                None
            )
            .unwrap(),
            [
                "env",
                "FUUIN_TERM_UTF8=1",
                "FUUIN_ASSET_DIR=/home/u.guest/guest-assets_1",
                "sudo",
                PRESERVE_ENV
            ]
        );
        assert_eq!(
            vm_runner_prefix(true, true, Some("1"), Some("/a"), None).unwrap(),
            [
                "env",
                "FUUIN_TERM_UTF8=1",
                "NO_COLOR=1",
                "FUUIN_PLAIN=1",
                "FUUIN_ASSET_DIR=/a",
                "sudo",
                PRESERVE_ENV
            ]
        );
    }

    #[test]
    fn vm_runner_prefix_rejects_unsafe_asset_dirs() {
        for bad in [
            "/tmp/a b",
            "$(x)",
            "/tmp/$(x)",
            "relative/dir",
            "",
            "/tmp/`x`",
            "/tmp/a;b",
            "/tmp/'a'",
            "/tmp/a\nb",
        ] {
            let e = vm_runner_prefix(true, false, None, Some(bad), None).unwrap_err();
            assert_eq!(e, ASSET_DIR_ERROR, "{bad:?}");
        }
    }

    #[test]
    fn dev_rootfs_sha256_is_passed_through() {
        let h = "0123456789abcdef".repeat(4);
        assert_eq!(
            vm_runner_prefix(true, false, None, Some("/a"), Some(&h)).unwrap(),
            [
                "env",
                "FUUIN_TERM_UTF8=1",
                "FUUIN_ASSET_DIR=/a",
                &format!("FUUIN_DEV_ROOTFS_SHA256={h}"),
                "sudo",
                PRESERVE_ENV
            ]
        );
    }

    #[test]
    fn non_hex_dev_hash_is_refused() {
        let long = "a".repeat(65);
        let upper = "A".repeat(64);
        for bad in [
            "",
            "abc",
            "$(x)",
            "g".repeat(64).as_str(),
            long.as_str(),
            upper.as_str(),
            "a b",
        ] {
            let e = vm_runner_prefix(true, false, None, Some("/a"), Some(bad)).unwrap_err();
            assert_eq!(e, DEV_ROOTFS_ERROR, "{bad:?}");
        }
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
        let a = native_runner_argv(
            true,
            &["--sample".into(), "/dev/shm/fuuin-stage-x/s".into()],
        );
        assert_eq!(
            a,
            [
                "env",
                "FUUIN_TERM_UTF8=1",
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
            "--preserve-env=FUUIN_PLAIN,NO_COLOR,FUUIN_ASSET_DIR,FUUIN_DEV_ROOTFS_SHA256,XDG_CACHE_HOME,FUUIN_TERM_UTF8"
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
            memory_check: Some(crate::cli::MemoryCheck::Every(5)),
        };
        let res = default_resources(4, 8 * GIB);
        let args = runner_args(
            &req,
            NetChoice::On,
            res,
            PathBuf::from("/dev/shm/fuuin-stage-a/s"),
            PathBuf::from("/dev/shm/fuuin-pw-b"),
            EvidenceTarget {
                dir: PathBuf::from(VM_SESSIONS),
                name: "fuuin_x_2026-11-21_10-00-00".into(),
                owner: None,
            },
            None,
        );
        assert!(args.iter().all(|a| !a.contains("hunter2")));
        let back = RunnerArgs::parse(&args).unwrap();
        assert_eq!(back.net, NetChoice::On);
        assert_eq!(back.user.as_deref(), Some("bob"));
        assert!(back.lived_in);
        assert_eq!(back.cpus, 2);
        assert_eq!(back.password_file, PathBuf::from("/dev/shm/fuuin-pw-b"));
        assert_eq!(back.evidence_dir, Some(PathBuf::from(VM_SESSIONS)));
        assert_eq!(
            back.session_name.as_deref(),
            Some("fuuin_x_2026-11-21_10-00-00")
        );
        assert_eq!(back.owner, None);
        assert_eq!(back.cache_dir, None);
        assert_eq!(back.memory_check, crate::cli::MemoryCheck::Every(5));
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
            memory_check: None,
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

    fn sample_generated() -> crate::report::Generated {
        use crate::report::summary::Summary;
        crate::report::Generated {
            html: PathBuf::from("/s/report.html"),
            json: PathBuf::from("/s/report.json"),
            summary: Summary {
                fired: 3,
                not_run: 2,
                inconclusive: false,
                text: "3 signs fired, 2 checks did not run".into(),
            },
        }
    }

    #[test]
    fn report_lines_shapes() {
        assert_eq!(
            report_lines(Some(&Ok(sample_generated()))),
            vec![
                "Report: /s/report.html".to_string(),
                "3 signs fired, 2 checks did not run".to_string(),
            ]
        );
        assert_eq!(
            report_lines(Some(&Err(io::Error::other("disk full")))),
            vec!["The report could not be written: disk full".to_string()]
        );
        assert!(report_lines(None).is_empty());
    }

    #[test]
    fn rail_finish_clean_and_failed() {
        let clean = Ended::Clean {
            folder: Some("/h/.config/fuuin/sessions/fuuin_x_2026-11-21_10-00-00".into()),
        };
        let ok =
            console::strip_ansi_codes(&render_rail_finish(&clean, Duration::from_secs(252), &[]))
                .to_string();
        assert_eq!(
            ok,
            "◇  Sandbox session ended (4m 12s · torn down cleanly)\n\
             │  The sample was never uploaded or copied out.\n\
             │  Evidence from the session was saved to /h/.config/fuuin/sessions/fuuin_x_2026-11-21_10-00-00.\n\
             │  The MicroVM and its RAM-backed session were destroyed; nothing else was kept."
        );
        let lines = report_lines(Some(&Ok(sample_generated())));
        let with_report = console::strip_ansi_codes(&render_rail_finish(
            &clean,
            Duration::from_secs(252),
            &lines,
        ))
        .to_string();
        assert_eq!(
            with_report,
            format!("{ok}\n│  Report: /s/report.html\n│  3 signs fired, 2 checks did not run")
        );
        let unsaved = teardown_lines(None);
        assert_eq!(unsaved[1], NOT_SAVED_LINE);
        let bad = console::strip_ansi_codes(&render_rail_finish(
            &Ended::Failed {
                msg: "the sandbox runner exited with exit status: 3".into(),
                hint: "See the messages above.".into(),
            },
            Duration::from_secs(3),
            &lines,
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
    fn finish_unexpected_is_code_3() {
        use std::os::unix::process::ExitStatusExt;
        let end = EndMeta {
            reason: "guest_exited".into(),
            unexpected: true,
            detail: "the guest shut down without a detach".into(),
        };
        let folder = PathBuf::from("/home/a/.config/fuuin/sessions/fuuin_x_2026-11-21_10-00-00");
        let out = finish(
            Ok(ExitStatus::from_raw(3 << 8)),
            Duration::from_secs(9),
            Some(folder.clone()),
            Some(end.clone()),
            Some(Err(io::Error::other("disk full"))),
        );
        assert_eq!(out.code, ExitCode::from(3));
        assert!(!out.clean);
        assert_eq!(out.evidence.as_deref(), Some(folder.as_path()));
        let ended = ended_of(&Ok(ExitStatus::from_raw(3 << 8)), Some(&folder), Some(&end));
        let text =
            console::strip_ansi_codes(&render_rail_finish(&ended, Duration::from_secs(9), &[]))
                .to_string();
        assert_eq!(
            text,
            "■  Session ended unexpectedly: the guest shut down without a detach\n\
             │  Evidence was saved; treat this sample as hostile.\n\
             │  Saved to /home/a/.config/fuuin/sessions/fuuin_x_2026-11-21_10-00-00"
        );
        let err_lines = report_lines(Some(&Err(io::Error::other("disk full"))));
        let with_err = console::strip_ansi_codes(&render_rail_finish(
            &ended,
            Duration::from_secs(9),
            &err_lines,
        ))
        .to_string();
        assert_eq!(
            with_err,
            format!("{text}\n│  The report could not be written: disk full")
        );
        // Exit 3 alone (no meta.json) is still an unexpected end.
        let out = finish(
            Ok(ExitStatus::from_raw(3 << 8)),
            Duration::ZERO,
            None,
            None,
            None,
        );
        assert_eq!(out.code, ExitCode::from(3));
        // `end.unexpected` alone too.
        let e = ended_of(&Ok(ExitStatus::from_raw(0)), None, Some(&end));
        assert!(matches!(e, Ended::Unexpected { .. }));
        // Other failures keep the old ending.
        let e = ended_of(&Ok(ExitStatus::from_raw(1 << 8)), None, None);
        assert!(matches!(e, Ended::Failed { .. }));
    }

    #[test]
    fn recovered_note_says_when_the_local_folder_was_kept() {
        let name = "fuuin_x_2026-11-21_10-00-00";
        let same = recovered_text(name, &Path::new("/s").join(name));
        assert_eq!(same, format!("Recovered 1 unsaved session: {name}"));
        let beside = recovered_text(name, &Path::new("/s").join(format!("{name}-2")));
        assert!(beside.contains(&format!("as {name}-2")), "{beside}");
        assert!(
            beside.contains("already exists and was left untouched"),
            "{beside}"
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
