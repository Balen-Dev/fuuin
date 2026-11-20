//! Per-session rootfs: sparse copy of the base image, grown and personalised.
//!
//! The root password reaches external commands only over stdin (`chpasswd`)
//! and lands in the guest's `/etc/shadow` as a SHA-512 crypt hash, which the
//! Alpine guest's musl `crypt` understands. It never touches argv, the
//! environment of a child, or the kernel command line.

use super::session::run_quiet;
use crate::persona::random_hex;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Console user names: lowercase POSIX-ish, at most 32 characters.
pub fn valid_username(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

/// Hostname: one DNS label, lowercase letters, digits, inner dashes.
pub fn valid_hostname(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Root password: non-empty, no line breaks or NUL (it is fed to `chpasswd`
/// as one `root:<password>` line).
pub fn valid_password(pw: &str) -> bool {
    !pw.is_empty() && !pw.contains(['\n', '\r', '\0'])
}

/// Sparse-copies `base` to `dest`, grows it to `disk_gib` GiB, and resizes
/// the ext4 filesystem to fill it.
pub fn copy_rootfs(base: &Path, dest: &Path, disk_gib: u32) -> io::Result<()> {
    run_quiet(
        Command::new("cp")
            .arg("--sparse=always")
            .arg(base)
            .arg(dest),
        "copy base rootfs",
    )?;
    run_quiet(
        Command::new("truncate")
            .arg("-s")
            .arg(format!("{disk_gib}G"))
            .arg(dest),
        "grow rootfs copy",
    )?;
    // resize2fs insists on a fresh check; -p fixes only safe things and
    // exits 1 when it did, which is still fine.
    let fsck = Command::new("e2fsck")
        .arg("-fp")
        .arg(dest)
        .env_remove(super::ROOT_PASSWORD_ENV)
        .output()?;
    if !matches!(fsck.status.code(), Some(0 | 1)) {
        return Err(io::Error::other(format!(
            "e2fsck on rootfs copy failed: {}",
            String::from_utf8_lossy(&fsck.stderr).trim()
        )));
    }
    run_quiet(Command::new("resize2fs").arg(dest), "resize rootfs")
}

/// Loop-mount guard: unmounts and removes the mountpoint on drop.
struct LoopMount {
    dir: PathBuf,
    mounted: bool,
}

impl LoopMount {
    fn mount(img: &Path, dir: PathBuf) -> io::Result<LoopMount> {
        fs::create_dir_all(&dir)?;
        let mut m = LoopMount {
            dir,
            mounted: false,
        };
        run_quiet(
            Command::new("mount")
                .args(["-o", "loop,nosuid,nodev"])
                .arg(img)
                .arg(&m.dir),
            "loop-mount rootfs copy",
        )?;
        m.mounted = true;
        Ok(m)
    }

    fn unmount(&mut self) -> io::Result<()> {
        if self.mounted {
            run_quiet(Command::new("umount").arg(&self.dir), "unmount rootfs copy")?;
            self.mounted = false;
        }
        let _ = fs::remove_dir(&self.dir);
        Ok(())
    }
}

impl Drop for LoopMount {
    fn drop(&mut self) {
        if self.mounted {
            let _ = Command::new("umount").arg("-l").arg(&self.dir).output();
            self.mounted = false;
        }
        let _ = fs::remove_dir(&self.dir);
    }
}

/// Personalises the rootfs copy at `img` before boot: root password, console
/// user, hostname, fresh machine-id. `lived_in`/`persona` are accepted for
/// the persona pack, which a later task applies.
pub fn prepare_rootfs(
    img: &Path,
    root_pw: &str,
    user: &str,
    hostname: &str,
    _lived_in: bool,
    _persona: Option<&Path>,
) -> io::Result<()> {
    if !valid_password(root_pw) {
        return Err(io::Error::other(
            "root password is empty or has a line break",
        ));
    }
    if !valid_username(user) {
        return Err(io::Error::other(format!("invalid user name {user:?}")));
    }
    if !valid_hostname(hostname) {
        return Err(io::Error::other(format!("invalid hostname {hostname:?}")));
    }
    let mut mnt_name = img.as_os_str().to_owned();
    mnt_name.push(".mnt");
    let mut m = LoopMount::mount(img, PathBuf::from(mnt_name))?;
    let root = m.dir.clone();

    let passwd = fs::read_to_string(root.join("etc/passwd"))?;
    let exists = passwd.lines().any(|l| l.split(':').next() == Some(user));
    if !exists {
        run_quiet(
            Command::new("useradd")
                .arg("-R")
                .arg(&root)
                .args(["-m", "-s", "/bin/bash", "--"])
                .arg(user),
            "create console user",
        )?;
    }
    set_root_password(&root, root_pw)?;

    let etc = root.join("etc");
    fs::write(etc.join("hostname"), format!("{hostname}\n"))?;
    let hosts = fs::read_to_string(etc.join("hosts")).unwrap_or_default();
    if !hosts
        .lines()
        .any(|l| l.split_whitespace().nth(1) == Some(hostname))
    {
        let mut h = hosts;
        if !h.is_empty() && !h.ends_with('\n') {
            h.push('\n');
        }
        h.push_str(&format!("127.0.1.1\t{hostname}\n"));
        fs::write(etc.join("hosts"), h)?;
    }
    fs::create_dir_all(etc.join("default"))?;
    fs::write(etc.join("default/console"), format!("USER={user}\n"))?;
    fs::write(etc.join("machine-id"), format!("{}\n", random_hex(32)))?;

    m.unmount()
}

/// Feeds `root:<pw>` to `chpasswd -R <root> -c SHA512` over stdin.
fn set_root_password(root: &Path, pw: &str) -> io::Result<()> {
    let mut child = Command::new("chpasswd")
        .arg("-R")
        .arg(root)
        .args(["-c", "SHA512"])
        .env_remove(super::ROOT_PASSWORD_ENV)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        let mut line = String::with_capacity(pw.len() + 6);
        line.push_str("root:");
        line.push_str(pw);
        line.push('\n');
        let res = stdin.write_all(line.as_bytes());
        // Best effort: do not leave the plaintext lying in our heap.
        // SAFETY: overwriting with zero bytes keeps the String valid UTF-8.
        unsafe { line.as_bytes_mut().fill(0) };
        res?;
    }
    let out = child.wait_with_output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "chpasswd failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames() {
        for ok in ["ubuntu", "deploy", "ec2-user", "j_doe", "a1"] {
            assert!(valid_username(ok), "{ok}");
        }
        for bad in [
            "",
            "-rf",
            "Root",
            "a b",
            "x:y",
            "1abc",
            &"a".repeat(33),
            "ä",
        ] {
            assert!(!valid_username(bad), "{bad}");
        }
    }

    #[test]
    fn hostnames() {
        for ok in ["web-02", "db7", "srv-prod-1"] {
            assert!(valid_hostname(ok), "{ok}");
        }
        for bad in ["", "-web", "web-", "Web", "a.b", "a b", &"a".repeat(64)] {
            assert!(!valid_hostname(bad), "{bad}");
        }
    }

    #[test]
    fn passwords() {
        assert!(valid_password("correct horse:battery"));
        assert!(!valid_password(""));
        assert!(!valid_password("a\nb"));
        assert!(!valid_password("a\rb"));
        assert!(!valid_password("a\0b"));
    }
}
