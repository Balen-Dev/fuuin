//! Linux distribution detection, package names and install commands for the
//! tools the sandbox runner needs, plus the UFW forward-policy reading.

use std::ffi::OsStr;
use std::path::PathBuf;

/// The `ID` and `ID_LIKE` of `/etc/os-release`, lowercased.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Distro {
    pub id: String,
    pub like: Vec<String>,
}

fn unquote(v: &str) -> String {
    v.trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .to_lowercase()
}

/// Parses the text of an os-release file.
pub fn parse_os_release(text: &str) -> Distro {
    let mut id = String::new();
    let mut like = Vec::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("ID=") {
            id = unquote(v);
        } else if let Some(v) = line.strip_prefix("ID_LIKE=") {
            like = unquote(v).split_whitespace().map(String::from).collect();
        }
    }
    Distro { id, like }
}

/// The running distribution, from `/etc/os-release`.
pub fn detect() -> Option<Distro> {
    std::fs::read_to_string("/etc/os-release")
        .ok()
        .map(|t| parse_os_release(&t))
}

/// A package the runner needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pkg {
    Iptables,
    Iproute2,
    E2fsprogs,
    Tcpdump,
    UtilLinux,
    Curl,
    Sudo,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Debian,
    Arch,
    Fedora,
    Suse,
    Alpine,
}

fn family_of(id: &str) -> Option<Family> {
    match id {
        "debian" | "ubuntu" => Some(Family::Debian),
        "arch" => Some(Family::Arch),
        "fedora" | "rhel" | "centos" => Some(Family::Fedora),
        "opensuse" | "opensuse-leap" | "opensuse-tumbleweed" | "sles" | "suse" => {
            Some(Family::Suse)
        }
        "alpine" => Some(Family::Alpine),
        _ => None,
    }
}

fn family(d: &Distro) -> Option<Family> {
    family_of(&d.id).or_else(|| d.like.iter().find_map(|l| family_of(l)))
}

/// The distro's package name for `p`.
pub fn package_name(d: &Distro, p: Pkg) -> &'static str {
    match p {
        Pkg::Iproute2 => match family(d) {
            Some(Family::Fedora) => "iproute",
            _ => "iproute2",
        },
        Pkg::Iptables => "iptables",
        Pkg::E2fsprogs => "e2fsprogs",
        Pkg::Tcpdump => "tcpdump",
        Pkg::UtilLinux => "util-linux",
        Pkg::Curl => "curl",
        Pkg::Sudo => "sudo",
    }
}

/// The command that installs `pkgs`, or `None` for an unknown distro.
pub fn install_command(d: &Distro, pkgs: &[Pkg]) -> Option<String> {
    let prefix = match family(d)? {
        Family::Debian => "sudo apt install",
        Family::Arch => "sudo pacman -S",
        Family::Fedora => "sudo dnf install",
        Family::Suse => "sudo zypper install",
        Family::Alpine => "sudo apk add",
    };
    let names: Vec<&str> = pkgs.iter().map(|p| package_name(d, *p)).collect();
    Some(format!("{prefix} {}", names.join(" ")))
}

/// The tools the runner calls and the package that provides each.
pub const RUNNER_TOOLS: &[(&str, Pkg)] = &[
    ("ip", Pkg::Iproute2),
    ("iptables", Pkg::Iptables),
    ("mkfs.ext4", Pkg::E2fsprogs),
    ("debugfs", Pkg::E2fsprogs),
    ("e2fsck", Pkg::E2fsprogs),
    ("tcpdump", Pkg::Tcpdump),
    ("mount", Pkg::UtilLinux),
    ("flock", Pkg::UtilLinux),
];

/// Packages whose tools are absent, deduplicated, in table order.
pub fn missing(tools: &[(&str, Pkg)], exists: &dyn Fn(&str) -> bool) -> Vec<Pkg> {
    let mut out = Vec::new();
    for (tool, pkg) in tools {
        if !exists(tool) && !out.contains(pkg) {
            out.push(*pkg);
        }
    }
    out
}

/// Oldest e2fsprogs whose `debugfs` and `e2fsck` may parse a disk image the
/// guest wrote. The disk comparison reads a fully guest-controlled ext4
/// image as root, so older libext2fs releases (with their known bugs on
/// crafted images) are refused rather than trusted.
pub const E2FSPROGS_MIN: (u32, u32, u32) = (1, 47, 0);

/// The libext2fs version in `debugfs -V` or `e2fsck -V` output (both print
/// to stderr): the `Using EXT2FS Library version X.Y.Z` line, else the
/// tool's own `debugfs X.Y.Z (date)` first line. The library is what
/// parses the image, so it wins when both are present.
pub fn parse_e2fsprogs_version(text: &str) -> Option<(u32, u32, u32)> {
    fn triple(s: &str) -> Option<(u32, u32, u32)> {
        let s = s.trim().trim_end_matches(',');
        let mut it = s.splitn(3, '.');
        let major = it.next()?.parse().ok()?;
        let minor = it.next()?.parse().ok()?;
        // A patch level is optional (`1.47`), and may carry a suffix such
        // as `1.47.0-rc1` that does not change the release it belongs to.
        let patch = match it.next() {
            None => 0,
            Some(p) => {
                let digits: String = p.chars().take_while(char::is_ascii_digit).collect();
                digits.parse().ok()?
            }
        };
        Some((major, minor, patch))
    }
    let lib = text.lines().find_map(|l| {
        l.trim()
            .strip_prefix("Using EXT2FS Library version ")
            .and_then(|v| triple(v.split_whitespace().next()?))
    });
    lib.or_else(|| {
        text.lines().find_map(|l| {
            let mut t = l.split_whitespace();
            matches!(t.next(), Some("debugfs" | "e2fsck"))
                .then(|| triple(t.next()?))
                .flatten()
        })
    })
}

/// `Ok(version)` when `debugfs -V` output shows e2fsprogs at least
/// [`E2FSPROGS_MIN`], else the reason it is refused.
pub fn e2fsprogs_check(version_output: &str) -> Result<String, String> {
    let (a, b, c) = E2FSPROGS_MIN;
    match parse_e2fsprogs_version(version_output) {
        None => Err("could not read the e2fsprogs version from debugfs -V".into()),
        Some(v) if v < E2FSPROGS_MIN => Err(format!(
            "e2fsprogs {}.{}.{} is older than {a}.{b}.{c}",
            v.0, v.1, v.2
        )),
        Some(v) => Ok(format!("{}.{}.{}", v.0, v.1, v.2)),
    }
}

/// The first file named `tool` in the `:`-separated directories of
/// `path`, as a shell would find it.
pub fn find_tool(path: &OsStr, tool: &str) -> Option<PathBuf> {
    std::env::split_paths(path)
        .map(|dir| dir.join(tool))
        .find(|p| p.is_file())
}

/// [`e2fsprogs_check`] on this machine's `debugfs -V`, with `debugfs`
/// looked up in the runner's fixed
/// [`SYSTEM_PATH`](crate::sandbox::runner::SYSTEM_PATH), so the doctor
/// checks the same copy the runner will use, whatever the caller's PATH.
pub fn e2fsprogs_on_host() -> Result<String, String> {
    e2fsprogs_in(OsStr::new(crate::sandbox::runner::SYSTEM_PATH))
}

/// [`e2fsprogs_check`] on the `debugfs` found first in `path`, run with
/// `path` as its PATH.
pub fn e2fsprogs_in(path: &OsStr) -> Result<String, String> {
    let debugfs = find_tool(path, "debugfs").ok_or_else(|| {
        format!(
            "debugfs is not in {} (the only directories the runner searches)",
            path.to_string_lossy()
        )
    })?;
    let out = std::process::Command::new(&debugfs)
        .arg("-V")
        .env("PATH", path)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("{} -V could not run: {e}", debugfs.display()))?;
    let mut text = String::from_utf8_lossy(&out.stderr).into_owned();
    text.push('\n');
    text.push_str(&String::from_utf8_lossy(&out.stdout));
    e2fsprogs_check(&text)
}

/// What UFW would do with forwarded packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UfwState {
    Inactive,
    Accept,
    Drop,
    Unknown,
}

fn conf_value(text: &str, key: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.strip_prefix(key)?.strip_prefix('='))
        .next_back()
        .map(|v| v.trim().trim_matches('"').to_ascii_uppercase())
}

/// Reads `ufw.conf` and `/etc/default/ufw` contents.
pub fn ufw_state(ufw_conf: Option<&str>, default_ufw: Option<&str>) -> UfwState {
    let enabled = ufw_conf
        .and_then(|t| conf_value(t, "ENABLED"))
        .is_some_and(|v| v == "YES");
    if !enabled {
        return UfwState::Inactive;
    }
    match default_ufw
        .and_then(|t| conf_value(t, "DEFAULT_FORWARD_POLICY"))
        .as_deref()
    {
        Some("DROP") => UfwState::Drop,
        Some("ACCEPT") => UfwState::Accept,
        _ => UfwState::Unknown,
    }
}

/// UFW state of this host; absent files mean inactive.
pub fn ufw_state_on_host() -> UfwState {
    let conf = std::fs::read_to_string("/etc/ufw/ufw.conf").ok();
    let default = std::fs::read_to_string("/etc/default/ufw").ok();
    ufw_state(conf.as_deref(), default.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_release_and_install_commands() {
        let ubuntu = parse_os_release("NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n");
        assert_eq!(ubuntu.id, "ubuntu");
        assert_eq!(
            install_command(&ubuntu, &[Pkg::Tcpdump, Pkg::E2fsprogs]).as_deref(),
            Some("sudo apt install tcpdump e2fsprogs")
        );
        let pop = parse_os_release("ID=pop\nID_LIKE=\"ubuntu debian\"\n");
        assert_eq!(pop.like, ["ubuntu", "debian"]);
        assert!(
            install_command(&pop, &[Pkg::Curl])
                .unwrap()
                .starts_with("sudo apt install")
        );
        let fedora = parse_os_release("ID=fedora\n");
        assert_eq!(
            install_command(&fedora, &[Pkg::Iproute2]).as_deref(),
            Some("sudo dnf install iproute")
        );
        assert_eq!(package_name(&fedora, Pkg::Iproute2), "iproute");
        assert_eq!(package_name(&ubuntu, Pkg::Iproute2), "iproute2");
        let alpine = parse_os_release("ID=alpine\n");
        assert_eq!(
            install_command(&alpine, &[Pkg::Sudo]).as_deref(),
            Some("sudo apk add sudo")
        );
        let arch = parse_os_release("ID=arch\n");
        assert!(
            install_command(&arch, &[Pkg::Sudo])
                .unwrap()
                .starts_with("sudo pacman -S")
        );
        let suse = parse_os_release("ID=opensuse-leap\nID_LIKE=\"suse opensuse\"\n");
        assert!(
            install_command(&suse, &[Pkg::Sudo])
                .unwrap()
                .starts_with("sudo zypper install")
        );
        let nix = parse_os_release("ID=nixos\n");
        assert_eq!(install_command(&nix, &[Pkg::Curl]), None);
    }

    #[test]
    fn missing_dedupes() {
        let exists = |t: &str| t != "debugfs" && t != "e2fsck";
        assert_eq!(missing(RUNNER_TOOLS, &exists), vec![Pkg::E2fsprogs]);
        assert!(missing(RUNNER_TOOLS, &|_| true).is_empty());
    }

    #[test]
    fn e2fsprogs_versions() {
        // Ubuntu 24.04 (the Lima VM) and Homebrew, as printed to stderr.
        let noble = "debugfs 1.47.0 (5-Feb-2023)\n\tUsing EXT2FS Library version 1.47.0\n";
        assert_eq!(parse_e2fsprogs_version(noble), Some((1, 47, 0)));
        assert_eq!(e2fsprogs_check(noble), Ok("1.47.0".into()));
        let fsck =
            "e2fsck 1.47.4 (6-Mar-2025)\n\tUsing EXT2FS Library version 1.47.4, 6-Mar-2025\n";
        assert_eq!(parse_e2fsprogs_version(fsck), Some((1, 47, 4)));
        // Ubuntu 22.04 ships 1.46.5: refused.
        let jammy = "debugfs 1.46.5 (30-Dec-2021)\n\tUsing EXT2FS Library version 1.46.5\n";
        assert_eq!(
            e2fsprogs_check(jammy),
            Err("e2fsprogs 1.46.5 is older than 1.47.0".into())
        );
        // The library version wins over the tool's own.
        let mixed = "debugfs 1.47.1 (x)\n\tUsing EXT2FS Library version 1.46.6\n";
        assert!(e2fsprogs_check(mixed).is_err());
        assert_eq!(
            parse_e2fsprogs_version("debugfs 1.48 (x)\n"),
            Some((1, 48, 0))
        );
        assert_eq!(
            parse_e2fsprogs_version("debugfs 1.47.2-rc1 (x)\n"),
            Some((1, 47, 2))
        );
        assert_eq!(parse_e2fsprogs_version("debugfs: not found\n"), None);
        assert!(e2fsprogs_check("").is_err());
        assert!(e2fsprogs_check("debugfs 2.0.0 (x)").is_ok());
    }

    /// `debugfs` is found and run only in the given directories, with them
    /// as its PATH; the caller's PATH plays no part.
    #[test]
    fn e2fsprogs_is_checked_on_the_given_path_only() {
        use std::os::unix::fs::PermissionsExt;
        use std::path::Path;
        let base = std::env::temp_dir().join(format!("fuuin-e2fs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (old, new, wrong, empty) = (
            base.join("old"),
            base.join("new"),
            base.join("wrong"),
            base.join("empty"),
        );
        for d in [&old, &new, &wrong, &empty] {
            std::fs::create_dir_all(d).unwrap();
        }
        // Each fake fails unless its PATH is exactly `path`.
        let fake = |dir: &Path, path: &str, version: &str| {
            let f = dir.join("debugfs");
            std::fs::write(
                &f,
                format!(
                    "#!/bin/sh\n[ \"$PATH\" = '{path}' ] || exit 1\necho 'debugfs {version} (x)' >&2\n"
                ),
            )
            .unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        let first_old = format!("{}:{}", old.display(), new.display());
        let first_new = format!("{}:{}", new.display(), old.display());
        let first_wrong = format!("{}:{}", wrong.display(), new.display());
        fake(&old, &first_old, "1.46.5");
        fake(&new, &first_new, "1.47.1");
        fake(&wrong, "elsewhere", "1.47.1");
        // A file just written can be busy for a moment while another
        // test's child still holds its fd from before exec.
        let check = |path: &str| {
            for _ in 0..50 {
                match e2fsprogs_in(OsStr::new(path)) {
                    Err(e) if e.contains("busy") => {
                        std::thread::sleep(std::time::Duration::from_millis(20))
                    }
                    r => return r,
                }
            }
            e2fsprogs_in(OsStr::new(path))
        };
        assert_eq!(
            check(&first_old),
            Err("e2fsprogs 1.46.5 is older than 1.47.0".into())
        );
        assert_eq!(check(&first_new), Ok("1.47.1".into()));
        // Run with another PATH than the list it was found in, it fails.
        assert!(check(&first_wrong).is_err());
        assert_eq!(
            find_tool(OsStr::new(&first_new), "debugfs"),
            Some(new.join("debugfs"))
        );
        let none = e2fsprogs_in(empty.as_os_str()).unwrap_err();
        assert!(none.contains("debugfs is not in"), "{none}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn ufw_rules() {
        let on = "ENABLED=yes\n";
        assert_eq!(ufw_state(None, None), UfwState::Inactive);
        assert_eq!(
            ufw_state(
                Some("ENABLED=no\n"),
                Some("DEFAULT_FORWARD_POLICY=\"DROP\"")
            ),
            UfwState::Inactive
        );
        assert_eq!(
            ufw_state(Some(on), Some("DEFAULT_FORWARD_POLICY=\"DROP\"\n")),
            UfwState::Drop
        );
        assert_eq!(
            ufw_state(Some(on), Some("# x\nDEFAULT_FORWARD_POLICY=\"ACCEPT\"\n")),
            UfwState::Accept
        );
        assert_eq!(ufw_state(Some(on), Some("IPV6=yes\n")), UfwState::Unknown);
    }
}
