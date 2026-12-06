//! Command-line definition and mode selection.

use clap::{ArgGroup, CommandFactory, Parser, Subcommand};
use std::ffi::OsString;
use std::path::PathBuf;

/// Whether the sandboxed guest gets network access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum NetChoice {
    On,
    Off,
}

/// When the sandbox compares the guest's kernel memory with its login state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryCheck {
    /// No check (the default).
    Off,
    /// One check, when the session ends.
    End,
    /// A checkpoint every N minutes (1..=120), plus one at the end.
    Every(u32),
}

const MEMORY_CHECK_RULE: &str = "use off, end, or every=<N> with N from 1 to 120 minutes";

impl std::str::FromStr for MemoryCheck {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "off" => Ok(MemoryCheck::Off),
            "end" => Ok(MemoryCheck::End),
            _ => match s.strip_prefix("every=").map(str::parse::<u32>) {
                Some(Ok(n)) if (1..=120).contains(&n) => Ok(MemoryCheck::Every(n)),
                _ => Err(format!("{s:?} is not a memory check: {MEMORY_CHECK_RULE}")),
            },
        }
    }
}

impl std::fmt::Display for MemoryCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MemoryCheck::Off => f.write_str("off"),
            MemoryCheck::End => f.write_str("end"),
            MemoryCheck::Every(n) => write!(f, "every={n}"),
        }
    }
}

impl MemoryCheck {
    /// The words used in the settings summary.
    pub fn summary_word(&self) -> String {
        match self {
            MemoryCheck::Off => "no memory check".to_string(),
            MemoryCheck::End => "memory check at end".to_string(),
            MemoryCheck::Every(n) => format!("every {n} min"),
        }
    }
}

/// The operation selected on the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Check {
        file: PathBuf,
        vt_key: Option<String>,
        json: bool,
    },
    Sandbox {
        file: PathBuf,
        /// `None` when neither `--net` nor `--no-net` was given (prompt).
        net: Option<NetChoice>,
        root_password: Option<String>,
        user: Option<String>,
        hostname: Option<String>,
        lived_in: bool,
        cpus: Option<u32>,
        mem: Option<String>,
        disk: Option<String>,
        verbose: bool,
        /// `None` when `--memory-check` was not given (guided mode asks).
        memory_check: Option<MemoryCheck>,
    },
    Doctor,
    /// `--report`: write report.html and report.json into a session folder.
    Report(PathBuf),
    /// `--sessions`: print each saved session folder, newest first.
    Sessions,
    /// `--session-dir`: print the folder sessions are saved in.
    SessionDir,
    /// No `--check`, `--sandbox` or `--doctor`: the guided menu when the
    /// TTY gate passes, else today's missing-arguments error.
    Menu,
    RunSandbox(Vec<String>),
    /// `__kernel-symbols <out>`: produce the kernel map artifact.
    KernelSymbols(Vec<String>),
    Version,
    /// `__harden-lima`: bring the macOS Lima VM to the isolation settings
    /// of `lima/fuuin.yaml` (run by scripts/install-macos.sh).
    HardenLima,
}

#[derive(Parser, Debug)]
#[command(
    name = "fuuin",
    version,
    about = "Private local malware analysis: VirusTotal hash lookup and a Firecracker MicroVM sandbox",
    long_about = "Private local malware analysis.\n\n\
        --check looks up a file's SHA-256 on VirusTotal (the file is never uploaded) and works for any file.\n\
        --sandbox opens any file inside a Linux Firecracker MicroVM.",
    group(ArgGroup::new("mode").required(false).multiple(false).args(["check", "sandbox", "report", "doctor", "sessions", "session_dir"])),
    subcommand_negates_reqs = true,
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(subcommand)]
    hidden: Option<Hidden>,

    /// Hash FILE and look it up on VirusTotal (any file type)
    #[arg(long, value_name = "FILE")]
    check: Option<PathBuf>,
    /// Open FILE in a disposable MicroVM sandbox (any file type)
    #[arg(long, value_name = "FILE")]
    sandbox: Option<PathBuf>,
    /// Write report.html and report.json for a saved session folder
    #[arg(long, value_name = "FOLDER")]
    report: Option<PathBuf>,
    /// Check that the host can run the sandbox
    #[arg(long)]
    doctor: bool,
    /// Print each saved session folder, newest first
    #[arg(long)]
    sessions: bool,
    /// Print the folder sessions are saved in
    #[arg(long)]
    session_dir: bool,

    /// VirusTotal API key (with --check). Discouraged: visible to other
    /// users in `ps` and kept in shell history. Prefer FUUIN_VT_API_KEY,
    /// the hidden prompt, or --vt-key-file
    #[arg(long, value_name = "KEY", conflicts_with_all = ["sandbox", "report", "doctor", "sessions", "session_dir"])]
    vt_key: Option<String>,
    /// Read the VirusTotal API key from FILE, or from stdin when FILE is -
    /// (with --check)
    #[arg(long, value_name = "FILE", conflicts_with_all = ["sandbox", "report", "doctor", "sessions", "session_dir", "vt_key"])]
    vt_key_file: Option<PathBuf>,
    /// Emit JSON output (with --check)
    #[arg(long, conflicts_with_all = ["sandbox", "report", "doctor", "sessions", "session_dir"])]
    json: bool,

    /// Allow guest network access (with --sandbox)
    #[arg(long, conflicts_with_all = ["check", "report", "doctor", "sessions", "session_dir", "no_net"])]
    net: bool,
    /// Deny guest network access (with --sandbox; asked if neither is given)
    #[arg(long, conflicts_with_all = ["check", "report", "doctor", "sessions", "session_dir"])]
    no_net: bool,
    /// Guest root password (with --sandbox). Discouraged: visible to other
    /// users in `ps` and kept in shell history. Leave it out to be prompted,
    /// or use --root-password-file
    #[arg(long, value_name = "PW", conflicts_with_all = ["check", "report", "doctor", "sessions", "session_dir"])]
    root_password: Option<String>,
    /// Read the guest root password from FILE, or from stdin when FILE is -
    /// (with --sandbox)
    #[arg(long, value_name = "FILE", conflicts_with_all = ["check", "report", "doctor", "sessions", "session_dir", "root_password"])]
    root_password_file: Option<PathBuf>,
    /// Guest user name (with --sandbox)
    #[arg(long, value_name = "NAME", conflicts_with_all = ["check", "report", "doctor", "sessions", "session_dir"])]
    user: Option<String>,
    /// Guest hostname (with --sandbox)
    #[arg(long, value_name = "NAME", conflicts_with_all = ["check", "report", "doctor", "sessions", "session_dir"])]
    hostname: Option<String>,
    /// Populate the guest with lived-in user artifacts (with --sandbox)
    #[arg(long, conflicts_with_all = ["check", "report", "doctor", "sessions", "session_dir"])]
    lived_in: bool,
    /// Guest vCPU count (with --sandbox)
    #[arg(long, value_name = "N", conflicts_with_all = ["check", "report", "doctor", "sessions", "session_dir"])]
    cpus: Option<u32>,
    /// Guest memory size, e.g. 512M (with --sandbox)
    #[arg(long, value_name = "SIZE", conflicts_with_all = ["check", "report", "doctor", "sessions", "session_dir"])]
    mem: Option<String>,
    /// Guest disk size, e.g. 2G (with --sandbox)
    #[arg(long, value_name = "SIZE", conflicts_with_all = ["check", "report", "doctor", "sessions", "session_dir"])]
    disk: Option<String>,
    /// Show the guest's full boot log, for debugging (with --sandbox)
    #[arg(long, conflicts_with_all = ["check", "report", "doctor", "sessions", "session_dir"])]
    verbose: bool,
    /// Compare guest kernel memory before and after: off, end, or every=<MINUTES>
    /// (with --sandbox)
    #[arg(long, value_name = "MODE", value_parser = clap::value_parser!(MemoryCheck), conflicts_with_all = ["check", "report", "doctor", "sessions", "session_dir"])]
    memory_check: Option<MemoryCheck>,
}

#[derive(Subcommand, Debug)]
enum Hidden {
    /// Internal: run inside the sandbox launcher
    #[command(name = "__run-sandbox", hide = true)]
    RunSandbox {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Internal: dump the guest kernel's symbol map
    #[command(name = "__kernel-symbols", hide = true)]
    KernelSymbols {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Internal: print the bare version
    #[command(name = "__version", hide = true)]
    Version,
    /// Internal: apply the Lima VM isolation settings (macOS installer)
    #[command(name = "__harden-lima", hide = true)]
    HardenLima,
}

impl From<Cli> for Mode {
    fn from(c: Cli) -> Mode {
        match c.hidden {
            Some(Hidden::RunSandbox { args }) => return Mode::RunSandbox(args),
            Some(Hidden::KernelSymbols { args }) => return Mode::KernelSymbols(args),
            Some(Hidden::Version) => return Mode::Version,
            Some(Hidden::HardenLima) => return Mode::HardenLima,
            None => {}
        }
        if let Some(file) = c.check {
            Mode::Check {
                file,
                vt_key: c.vt_key,
                json: c.json,
            }
        } else if let Some(file) = c.sandbox {
            Mode::Sandbox {
                file,
                net: match (c.net, c.no_net) {
                    (true, _) => Some(NetChoice::On),
                    (_, true) => Some(NetChoice::Off),
                    _ => None,
                },
                root_password: c.root_password,
                user: c.user,
                hostname: c.hostname,
                lived_in: c.lived_in,
                cpus: c.cpus,
                mem: c.mem,
                disk: c.disk,
                verbose: c.verbose,
                memory_check: c.memory_check,
            }
        } else if let Some(dir) = c.report {
            Mode::Report(dir)
        } else if c.doctor {
            Mode::Doctor
        } else if c.sessions {
            Mode::Sessions
        } else if c.session_dir {
            Mode::SessionDir
        } else {
            Mode::Menu
        }
    }
}

/// Most bytes read from a `--vt-key-file` or `--root-password-file`. A key
/// or password is a short line; anything larger is the wrong file.
const MAX_SECRET_BYTES: u64 = 4096;

/// The secret in `r`: at most [`MAX_SECRET_BYTES`], valid UTF-8, with one
/// trailing line ending removed (`echo pw > file` and a line typed on
/// stdin both end in one). Everything else is kept as it is, so the
/// existing rules (a single non-empty line for the root password, trimmed
/// for the VirusTotal key) still decide what is valid.
fn read_secret_from(r: impl std::io::Read) -> std::io::Result<String> {
    use std::io::Read;
    let mut buf = Vec::new();
    r.take(MAX_SECRET_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_SECRET_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("longer than {MAX_SECRET_BYTES} bytes"),
        ));
    }
    let mut s = String::from_utf8(buf)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "not UTF-8 text"))?;
    if s.ends_with('\n') {
        s.pop();
        if s.ends_with('\r') {
            s.pop();
        }
    }
    Ok(s)
}

/// Reads a secret from `path`, or from stdin when `path` is `-`. A secret
/// read this way stays off this process's command line, where other local
/// users can read it with `ps`, and out of shell history.
fn read_secret(path: &std::path::Path, flag: &str) -> Result<String, clap::Error> {
    use std::io::IsTerminal;
    let stdin_tty = path.as_os_str() == "-" && std::io::stdin().is_terminal();
    match read_secret_at(path, stdin_tty) {
        Ok((secret, None)) => Ok(secret),
        Ok((secret, Some(mode))) => {
            eprintln!(
                "warning: {flag} {}: other users can read this file (mode {mode:o}); \
                 make it private with chmod 600",
                crate::ui::report::sanitize(&path.display().to_string())
            );
            Ok(secret)
        }
        Err(e) => Err(Cli::command().error(
            clap::error::ErrorKind::Io,
            format!("{flag} {}: {e}", path.display()),
        )),
    }
}

/// The secret at `path` (`-` is stdin), and the file's mode when it is a
/// regular file that its group or others can read. Stdin that is a
/// terminal (`stdin_tty`) is refused: what is typed there is shown on the
/// screen and kept in the scrollback.
fn read_secret_at(
    path: &std::path::Path,
    stdin_tty: bool,
) -> std::io::Result<(String, Option<u32>)> {
    use std::os::unix::fs::PermissionsExt;
    if path.as_os_str() == "-" {
        if stdin_tty {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "stdin is a terminal, which would show the secret as it is typed; \
                 pipe it in, or name a private file instead of -",
            ));
        }
        return Ok((read_secret_from(std::io::stdin().lock())?, None));
    }
    let f = std::fs::File::open(path)?;
    let md = f.metadata()?;
    let mode = md.permissions().mode() & 0o7777;
    let shared = (md.is_file() && mode & 0o077 != 0).then_some(mode);
    Ok((read_secret_from(f)?, shared))
}

/// Moves the secrets named by `--vt-key-file` and `--root-password-file`
/// into the fields the plain flags fill. Clap has already refused giving
/// both forms of one secret.
fn resolve_secret_files(c: &mut Cli) -> Result<(), clap::Error> {
    if let Some(p) = c.vt_key_file.take() {
        c.vt_key = Some(read_secret(&p, "--vt-key-file")?);
    }
    if let Some(p) = c.root_password_file.take() {
        c.root_password = Some(read_secret(&p, "--root-password-file")?);
    }
    Ok(())
}

/// Clap's "required arguments were not provided" error for the
/// `--check|--sandbox|--doctor` group, exactly as it was when the group was
/// required, for the argument list `args` (first item is the program name).
fn required_mode_error<I, T>(args: I) -> clap::Error
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    match Cli::command()
        .mut_group("mode", |g| g.required(true))
        .try_get_matches_from(args)
    {
        Err(e) => e,
        Ok(_) => Cli::command().error(
            clap::error::ErrorKind::MissingRequiredArgument,
            "one of --check, --sandbox or --doctor is required",
        ),
    }
}

/// The error plain `fuuin` gave before the menu existed, with the usage line
/// naming this process the way clap did.
pub fn missing_mode_error() -> clap::Error {
    required_mode_error(std::env::args_os().take(1))
}

/// Parse the process arguments.
pub fn parse() -> Result<Mode, clap::Error> {
    parse_from(std::env::args_os())
}

/// Parse an explicit argument list (first item is the program name).
///
/// `Mode::Menu` only when nothing follows the program name. Any other
/// argument list without `--check`, `--sandbox` or `--doctor` (say
/// `fuuin --json`) is clap's required-group error for that list, as before
/// the menu existed.
pub fn parse_from<I, T>(args: I) -> Result<Mode, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let mut cli = Cli::try_parse_from(&args)?;
    // Only a mode that uses the secret reads it: `--vt-key-file -` with no
    // mode is the required-arguments error below, not a read of stdin.
    if cli.check.is_some() || cli.sandbox.is_some() {
        resolve_secret_files(&mut cli)?;
    }
    match Mode::from(cli) {
        Mode::Menu if args.len() > 1 => Err(required_mode_error(&args)),
        m => Ok(m),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn p(args: &[&str]) -> Result<Mode, clap::Error> {
        parse_from(std::iter::once("fuuin").chain(args.iter().copied()))
    }

    #[test]
    fn check_mode() {
        assert_eq!(
            p(&["--check", "f"]).unwrap(),
            Mode::Check {
                file: PathBuf::from("f"),
                vt_key: None,
                json: false
            }
        );
    }

    fn secret_file(tag: &str, body: &[u8]) -> PathBuf {
        let p = std::env::temp_dir().join(format!("fuuin-cli-{tag}-{}", std::process::id()));
        std::fs::write(&p, body).unwrap();
        p
    }

    #[test]
    fn secret_reader_strips_one_line_ending_and_caps_size() {
        let r = |b: &[u8]| read_secret_from(b);
        assert_eq!(r(b"key\n").unwrap(), "key");
        assert_eq!(r(b"key\r\n").unwrap(), "key");
        assert_eq!(r(b"key").unwrap(), "key");
        // Only one line ending goes; a second line stays for the caller
        // to refuse.
        assert_eq!(r(b"a\nb\n").unwrap(), "a\nb");
        assert_eq!(r(b"pw \n\n").unwrap(), "pw \n");
        assert!(r(&[0xff, 0xfe]).is_err());
        assert!(r(&vec![b'a'; MAX_SECRET_BYTES as usize]).is_ok());
        assert!(r(&vec![b'a'; MAX_SECRET_BYTES as usize + 1]).is_err());
    }

    #[test]
    fn secret_from_terminal_stdin_is_refused() {
        let e = read_secret_at(std::path::Path::new("-"), true).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
        assert!(e.to_string().contains("stdin is a terminal"), "{e}");
    }

    #[test]
    fn secret_file_readable_by_others_is_reported() {
        use std::os::unix::fs::PermissionsExt;
        let f = secret_file("mode", b"pw\n");
        for (mode, shared) in [
            (0o600, None),
            (0o400, None),
            (0o644, Some(0o644)),
            (0o640, Some(0o640)),
            (0o604, Some(0o604)),
        ] {
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
            // A terminal on stdin does not matter for a named file.
            let (s, got) = read_secret_at(&f, true).unwrap();
            assert_eq!(s, "pw");
            assert_eq!(got, shared, "{mode:o}");
        }
        std::fs::remove_file(&f).unwrap();
    }

    #[test]
    fn vt_key_file_fills_the_key() {
        let f = secret_file("vt", b"file-key\n");
        let fs = f.to_str().unwrap();
        assert_eq!(
            p(&["--check", "x", "--vt-key-file", fs]).unwrap(),
            Mode::Check {
                file: PathBuf::from("x"),
                vt_key: Some("file-key".into()),
                json: false
            }
        );
        assert!(p(&["--check", "x", "--vt-key-file", fs, "--vt-key", "k"]).is_err());
        assert!(p(&["--sandbox", "x", "--vt-key-file", fs]).is_err());
        let missing = f.with_extension("missing");
        let e = p(&["--check", "x", "--vt-key-file", missing.to_str().unwrap()]).unwrap_err();
        assert_eq!(e.kind(), clap::error::ErrorKind::Io);
        std::fs::remove_file(&f).unwrap();
    }

    #[test]
    fn root_password_file_fills_the_password() {
        let f = secret_file("pw", b"s3cret pw\n");
        let fs = f.to_str().unwrap();
        match p(&["--sandbox", "x", "--root-password-file", fs]).unwrap() {
            Mode::Sandbox { root_password, .. } => {
                assert_eq!(root_password.as_deref(), Some("s3cret pw"))
            }
            m => panic!("{m:?}"),
        }
        assert!(
            p(&[
                "--sandbox",
                "x",
                "--root-password-file",
                fs,
                "--root-password",
                "y"
            ])
            .is_err()
        );
        assert!(p(&["--check", "x", "--root-password-file", fs]).is_err());
        std::fs::remove_file(&f).unwrap();
    }

    #[test]
    fn secret_file_flags_without_a_mode_read_nothing() {
        // No mode: the required-arguments error, and stdin is never read.
        for args in [&["--vt-key-file", "-"][..], &["--root-password-file", "-"]] {
            let e = p(args).unwrap_err();
            assert_eq!(e.kind(), clap::error::ErrorKind::MissingRequiredArgument);
        }
    }

    #[test]
    fn secret_flags_warn_in_help() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("--vt-key-file"), "{help}");
        assert!(help.contains("--root-password-file"), "{help}");
        assert_eq!(help.matches("Discouraged: visible to other").count(), 2);
    }

    #[test]
    fn sandbox_no_net() {
        match p(&["--sandbox", "f", "--no-net"]).unwrap() {
            Mode::Sandbox { net, .. } => assert_eq!(net, Some(NetChoice::Off)),
            m => panic!("{m:?}"),
        }
    }

    #[test]
    fn memory_check_parses_and_prints() {
        for (text, want) in [
            ("off", MemoryCheck::Off),
            ("end", MemoryCheck::End),
            ("every=5", MemoryCheck::Every(5)),
            ("every=120", MemoryCheck::Every(120)),
        ] {
            let got: MemoryCheck = text.parse().unwrap();
            assert_eq!(got, want);
            assert_eq!(got.to_string(), text);
        }
        for bad in ["every=0", "every=121", "every=", "every=x", "later", ""] {
            assert!(bad.parse::<MemoryCheck>().is_err(), "{bad:?} parsed");
        }
        let e = "every=0".parse::<MemoryCheck>().unwrap_err();
        assert!(e.contains("1 to 120"), "{e}");
        assert_eq!(MemoryCheck::Off.summary_word(), "no memory check");
        assert_eq!(MemoryCheck::End.summary_word(), "memory check at end");
        assert_eq!(MemoryCheck::Every(7).summary_word(), "every 7 min");
    }

    #[test]
    fn memory_check_flag_reaches_the_sandbox_mode() {
        match p(&["--sandbox", "f", "--memory-check", "every=3"]).unwrap() {
            Mode::Sandbox { memory_check, .. } => {
                assert_eq!(memory_check, Some(MemoryCheck::Every(3)))
            }
            m => panic!("{m:?}"),
        }
        match p(&["--sandbox", "f"]).unwrap() {
            Mode::Sandbox { memory_check, .. } => assert_eq!(memory_check, None),
            m => panic!("{m:?}"),
        }
        assert!(p(&["--check", "f", "--memory-check", "end"]).is_err());
        assert!(p(&["--sandbox", "f", "--memory-check", "later"]).is_err());
    }

    #[test]
    fn sandbox_default_net_unset() {
        match p(&["--sandbox", "f"]).unwrap() {
            Mode::Sandbox { net, .. } => assert_eq!(net, None),
            m => panic!("{m:?}"),
        }
    }

    #[test]
    fn sandbox_net_on() {
        match p(&["--sandbox", "f", "--net"]).unwrap() {
            Mode::Sandbox { net, .. } => assert_eq!(net, Some(NetChoice::On)),
            m => panic!("{m:?}"),
        }
    }

    #[test]
    fn check_and_sandbox_conflict() {
        assert!(p(&["--check", "f", "--sandbox", "f"]).is_err());
    }

    #[test]
    fn net_and_no_net_conflict() {
        assert!(p(&["--sandbox", "f", "--net", "--no-net"]).is_err());
    }

    #[test]
    fn unknown_flag_errors() {
        assert!(p(&["--check", "f", "--bogus"]).is_err());
    }

    #[test]
    fn sandbox_flag_with_check_errors() {
        assert!(p(&["--check", "f", "--lived-in"]).is_err());
    }

    #[test]
    fn check_flag_with_sandbox_errors() {
        assert!(p(&["--sandbox", "f", "--json"]).is_err());
    }

    #[test]
    fn doctor_and_hidden() {
        assert_eq!(p(&["--doctor"]).unwrap(), Mode::Doctor);
        assert_eq!(p(&["__version"]).unwrap(), Mode::Version);
        assert_eq!(p(&["__harden-lima"]).unwrap(), Mode::HardenLima);
        assert_eq!(
            p(&["__run-sandbox", "a", "--b"]).unwrap(),
            Mode::RunSandbox(vec!["a".into(), "--b".into()])
        );
        assert_eq!(
            p(&["__kernel-symbols", "/tmp/k.txt"]).unwrap(),
            Mode::KernelSymbols(vec!["/tmp/k.txt".into()])
        );
    }

    #[test]
    fn sessions_flags() {
        assert_eq!(p(&["--sessions"]).unwrap(), Mode::Sessions);
        assert_eq!(p(&["--session-dir"]).unwrap(), Mode::SessionDir);
        for args in [
            &["--sessions", "--session-dir"][..],
            &["--sessions", "--doctor"],
            &["--session-dir", "--check", "f"],
            &["--sessions", "--sandbox", "f"],
            &["--sessions", "--json"],
            &["--session-dir", "--net"],
        ] {
            assert!(p(args).is_err(), "{args:?} parsed");
        }
    }

    #[test]
    fn report_flag() {
        assert_eq!(
            p(&["--report", "/x"]).unwrap(),
            Mode::Report(PathBuf::from("/x"))
        );
        for args in [
            &["--report", "/x", "--sandbox", "f"][..],
            &["--report", "/x", "--json"],
            &["--report", "/x", "--sessions"],
            &["--report", "/x", "--net"],
            &["--report", "/x", "--check", "f"],
            &["--report", "/x", "--doctor"],
            &["--report", "/x", "--vt-key", "k"],
            &["--report", "/x", "--verbose"],
            &["--report", "/x", "--memory-check", "end"],
        ] {
            assert!(p(args).is_err(), "{args:?} parsed");
        }
    }

    #[test]
    fn no_mode_parses_to_menu() {
        assert_eq!(p(&[]).unwrap(), Mode::Menu);
    }

    #[test]
    fn flags_without_a_mode_are_todays_required_arguments_error() {
        for args in [
            &["--json"][..],
            &["--net"],
            &["--cpus", "4"],
            &["--vt-key", "k"],
        ] {
            let e = p(args).expect_err(&format!("{args:?} parsed"));
            assert_eq!(
                e.kind(),
                clap::error::ErrorKind::MissingRequiredArgument,
                "{args:?}"
            );
        }
        // The usage line echoes the given flags, as clap did before.
        let text = p(&["--json"]).unwrap_err().render().to_string();
        assert!(
            text.contains("required arguments were not provided"),
            "{text}"
        );
        assert!(text.contains("--json"), "{text}");
    }

    #[test]
    fn missing_mode_error_is_todays_required_arguments_error() {
        let e = missing_mode_error();
        assert_eq!(e.kind(), clap::error::ErrorKind::MissingRequiredArgument);
        let text = e.render().to_string();
        assert!(
            text.contains("required arguments were not provided"),
            "{text}"
        );
        assert!(text.contains("--check <FILE>"), "{text}");
        assert!(text.contains("--doctor"), "{text}");
    }

    #[test]
    fn sandbox_help_says_any_file() {
        use clap::CommandFactory;
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("any file type"), "{help}");
        assert!(!help.contains("Linux ELF"), "{help}");
        assert!(
            help.contains("--sandbox opens any file inside a Linux Firecracker MicroVM."),
            "{help}"
        );
    }
}
