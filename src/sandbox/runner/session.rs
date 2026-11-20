//! RAM-backed session directory: a private tmpfs under `/run/fuuin/<id>`.
//!
//! Everything belonging to one sandbox session (rootfs copy, sample disk,
//! jailer chroot) lives in this tmpfs, so unmounting it frees every byte at
//! once and nothing ever reaches a physical disk.

use crate::persona::random_hex;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Parent of all session directories.
pub const SESSION_ROOT: &str = "/run/fuuin";
/// Headroom left to the Lima VM's own Ubuntu when sizing the tmpfs.
pub const LIMA_HEADROOM_MIB: u64 = 1024;
/// Headroom left to a native Linux host when sizing the tmpfs.
pub const NATIVE_HEADROOM_MIB: u64 = 2048;
/// Smallest tmpfs worth starting a session with (base rootfs plus slack).
pub const MIN_SESSION_MIB: u64 = 768;

/// Session tmpfs budget: host RAM minus MicroVM RAM minus headroom.
///
/// `None` when the result is below [`MIN_SESSION_MIB`].
pub fn session_budget_mib(host_mem_mib: u64, vm_mem_mib: u64, headroom_mib: u64) -> Option<u64> {
    let budget = host_mem_mib
        .checked_sub(vm_mem_mib)?
        .checked_sub(headroom_mib)?;
    (budget >= MIN_SESSION_MIB).then_some(budget)
}

/// `MemTotal` from `/proc/meminfo` text, in MiB.
pub fn parse_meminfo_total_mib(meminfo: &str) -> Option<u64> {
    let line = meminfo.lines().find(|l| l.starts_with("MemTotal:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib / 1024)
}

/// Headroom for this host: Lima guests carry a cidata mount.
pub fn host_headroom_mib() -> u64 {
    if Path::new("/mnt/lima-cidata").exists() {
        LIMA_HEADROOM_MIB
    } else {
        NATIVE_HEADROOM_MIB
    }
}

/// Total RAM of this host in MiB.
pub fn host_mem_mib() -> io::Result<u64> {
    let text = fs::read_to_string("/proc/meminfo")?;
    parse_meminfo_total_mib(&text)
        .ok_or_else(|| io::Error::other("could not read MemTotal from /proc/meminfo"))
}

/// A mounted session tmpfs. Unmounted by [`Session::teardown`] or on drop.
#[derive(Debug)]
pub struct Session {
    id: String,
    dir: PathBuf,
    mounted: bool,
    dir_exists: bool,
}

impl Session {
    /// Creates `/run/fuuin/<id>` and mounts a `mode=0700` tmpfs of `size_mib`.
    pub fn create(size_mib: u64) -> io::Result<Session> {
        let mut root = fs::DirBuilder::new();
        root.recursive(true).mode(0o700);
        root.create(SESSION_ROOT)?;
        fs::set_permissions(SESSION_ROOT, fs::Permissions::from_mode(0o700))?;

        let id = random_hex(12);
        let dir = Path::new(SESSION_ROOT).join(&id);
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let mut s = Session {
            id,
            dir,
            mounted: false,
            dir_exists: true,
        };
        run_quiet(
            Command::new("mount")
                .args(["-t", "tmpfs", "-o"])
                .arg(format!("mode=0700,size={size_mib}m"))
                .arg("tmpfs")
                .arg(&s.dir),
            "mount session tmpfs",
        )?;
        s.mounted = true;
        Ok(s)
    }

    /// The 12-hex-character session id.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The mounted session directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Unmounts the tmpfs and removes the directory. Safe to call repeatedly.
    pub fn teardown(&mut self) -> io::Result<()> {
        if self.mounted {
            let plain = run_quiet(
                Command::new("umount").arg(&self.dir),
                "unmount session tmpfs",
            );
            if plain.is_err() {
                // Something still holds it open; detach it so RAM is freed
                // as soon as the last user goes away.
                run_quiet(
                    Command::new("umount").arg("-l").arg(&self.dir),
                    "unmount session tmpfs",
                )?;
            }
            self.mounted = false;
        }
        if self.dir_exists {
            match fs::remove_dir(&self.dir) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            self.dir_exists = false;
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.teardown();
    }
}

/// Runs `cmd`, mapping a non-zero exit to an error carrying its stderr.
pub(crate) fn run_quiet(cmd: &mut Command, what: &str) -> io::Result<()> {
    cmd.env_remove(super::ROOT_PASSWORD_ENV);
    let out = cmd.output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{what} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024;

    #[test]
    fn budget_matches_spec_worked_example() {
        // 12 GiB Lima VM, 2 GiB MicroVM, 1 GiB headroom: about 9 GiB.
        assert_eq!(
            session_budget_mib(12 * GIB, 2 * GIB, LIMA_HEADROOM_MIB),
            Some(9 * GIB)
        );
        // Native: 2 GiB headroom.
        assert_eq!(
            session_budget_mib(16 * GIB, 4 * GIB, NATIVE_HEADROOM_MIB),
            Some(10 * GIB)
        );
    }

    #[test]
    fn budget_refuses_when_too_small() {
        assert_eq!(
            session_budget_mib(4 * GIB, 4 * GIB, LIMA_HEADROOM_MIB),
            None
        );
        assert_eq!(session_budget_mib(GIB, 4 * GIB, LIMA_HEADROOM_MIB), None);
        assert_eq!(
            session_budget_mib(3 * GIB + 767, 2 * GIB, LIMA_HEADROOM_MIB),
            None
        );
        assert_eq!(
            session_budget_mib(3 * GIB + 768, 2 * GIB, LIMA_HEADROOM_MIB),
            Some(768)
        );
    }

    #[test]
    fn meminfo_parse() {
        let text = "MemTotal:       12219392 kB\nMemFree:        10701020 kB\n";
        assert_eq!(parse_meminfo_total_mib(text), Some(11933));
        assert_eq!(parse_meminfo_total_mib("MemFree: 1 kB\n"), None);
    }
}
