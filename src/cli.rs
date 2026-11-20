//! Command-line definition and mode selection.

use clap::{ArgGroup, Parser, Subcommand};
use std::ffi::OsString;
use std::path::PathBuf;

/// Whether the sandboxed guest gets network access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum NetChoice {
    On,
    Off,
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
    },
    Doctor,
    RunSandbox(Vec<String>),
    Version,
}

#[derive(Parser, Debug)]
#[command(
    name = "fuuin",
    version,
    about = "Private local malware analysis: VirusTotal hash lookup and a Firecracker MicroVM sandbox",
    long_about = "Private local malware analysis.\n\n\
        --check looks up a file's SHA-256 on VirusTotal (the file is never uploaded) and works for any file.\n\
        --sandbox runs a sample inside a Firecracker MicroVM. Sandbox scope: Linux ELF samples of the host architecture only.",
    group(ArgGroup::new("mode").required(true).multiple(false).args(["check", "sandbox", "doctor"])),
    subcommand_negates_reqs = true,
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(subcommand)]
    hidden: Option<Hidden>,

    /// Hash FILE and look it up on VirusTotal (any file type)
    #[arg(long, value_name = "FILE")]
    check: Option<PathBuf>,
    /// Detonate FILE in a MicroVM sandbox (Linux ELF, host architecture only)
    #[arg(long, value_name = "FILE")]
    sandbox: Option<PathBuf>,
    /// Check that the host can run the sandbox
    #[arg(long)]
    doctor: bool,

    /// VirusTotal API key (with --check)
    #[arg(long, value_name = "KEY", conflicts_with_all = ["sandbox", "doctor"])]
    vt_key: Option<String>,
    /// Emit JSON output (with --check)
    #[arg(long, conflicts_with_all = ["sandbox", "doctor"])]
    json: bool,

    /// Allow guest network access (with --sandbox)
    #[arg(long, conflicts_with_all = ["check", "doctor", "no_net"])]
    net: bool,
    /// Deny guest network access (with --sandbox; asked if neither is given)
    #[arg(long, conflicts_with_all = ["check", "doctor"])]
    no_net: bool,
    /// Guest root password (with --sandbox). Visible to other users in `ps`
    /// and kept in shell history; leave it out to be prompted, which is safer
    #[arg(long, value_name = "PW", conflicts_with_all = ["check", "doctor"])]
    root_password: Option<String>,
    /// Guest user name (with --sandbox)
    #[arg(long, value_name = "NAME", conflicts_with_all = ["check", "doctor"])]
    user: Option<String>,
    /// Guest hostname (with --sandbox)
    #[arg(long, value_name = "NAME", conflicts_with_all = ["check", "doctor"])]
    hostname: Option<String>,
    /// Populate the guest with lived-in user artifacts (with --sandbox)
    #[arg(long, conflicts_with_all = ["check", "doctor"])]
    lived_in: bool,
    /// Guest vCPU count (with --sandbox)
    #[arg(long, value_name = "N", conflicts_with_all = ["check", "doctor"])]
    cpus: Option<u32>,
    /// Guest memory size, e.g. 512M (with --sandbox)
    #[arg(long, value_name = "SIZE", conflicts_with_all = ["check", "doctor"])]
    mem: Option<String>,
    /// Guest disk size, e.g. 2G (with --sandbox)
    #[arg(long, value_name = "SIZE", conflicts_with_all = ["check", "doctor"])]
    disk: Option<String>,
}

#[derive(Subcommand, Debug)]
enum Hidden {
    /// Internal: run inside the sandbox launcher
    #[command(name = "__run-sandbox", hide = true)]
    RunSandbox {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Internal: print the bare version
    #[command(name = "__version", hide = true)]
    Version,
}

impl From<Cli> for Mode {
    fn from(c: Cli) -> Mode {
        match c.hidden {
            Some(Hidden::RunSandbox { args }) => return Mode::RunSandbox(args),
            Some(Hidden::Version) => return Mode::Version,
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
            }
        } else {
            Mode::Doctor
        }
    }
}

/// Parse the process arguments.
pub fn parse() -> Result<Mode, clap::Error> {
    parse_from(std::env::args_os())
}

/// Parse an explicit argument list (first item is the program name).
pub fn parse_from<I, T>(args: I) -> Result<Mode, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    Cli::try_parse_from(args).map(Mode::from)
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

    #[test]
    fn sandbox_no_net() {
        match p(&["--sandbox", "f", "--no-net"]).unwrap() {
            Mode::Sandbox { net, .. } => assert_eq!(net, Some(NetChoice::Off)),
            m => panic!("{m:?}"),
        }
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
        assert_eq!(
            p(&["__run-sandbox", "a", "--b"]).unwrap(),
            Mode::RunSandbox(vec!["a".into(), "--b".into()])
        );
    }

    #[test]
    fn nothing_given_errors() {
        assert!(p(&[]).is_err());
    }
}
