//! Read-only sample disk: a small ext4 image holding just the sample.
//!
//! The guest mounts `/dev/vdb` read-only at `/sample`, so the image root holds
//! the file directly and the analyst sees `/sample/<original-name>`.

use super::session::run_quiet;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const MIB: u64 = 1024 * 1024;
/// Smallest sample disk, per the design.
pub const MIN_SAMPLE_DISK: u64 = 4 * MIB;

/// Image size for a sample of `sample_len` bytes: the sample plus a quarter
/// for ext4 metadata plus 2 MiB, at least 4 MiB, rounded up to whole MiB.
pub fn sample_disk_size_bytes(sample_len: u64) -> u64 {
    let want = sample_len + sample_len / 4 + 2 * MIB;
    want.div_ceil(MIB).saturating_mul(MIB).max(MIN_SAMPLE_DISK)
}

/// The name the sample keeps inside the guest.
pub fn sample_file_name(sample: &Path) -> io::Result<String> {
    let name = sample
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| {
            io::Error::other(format!(
                "sample path {} has no usable UTF-8 file name",
                sample.display()
            ))
        })?;
    Ok(name.to_string())
}

/// Builds `dest` as an ext4 image whose root holds a copy of `sample`.
///
/// Runs `mkfs.ext4 -d` (no mounts needed). The staging copy is removed.
pub fn build_sample_disk(sample: &Path, dest: &Path) -> io::Result<PathBuf> {
    let name = sample_file_name(sample)?;
    let len = fs::metadata(sample)?.len();

    let mut staging_name = dest.as_os_str().to_owned();
    staging_name.push(".d");
    let staging = PathBuf::from(staging_name);
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir(&staging)?;
    let result = (|| {
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o755))?;
        let inner = staging.join(&name);
        fs::copy(sample, &inner)?;
        // Readable and runnable by the unprivileged console user.
        fs::set_permissions(&inner, fs::Permissions::from_mode(0o555))?;

        let f = fs::File::create(dest)?;
        f.set_len(sample_disk_size_bytes(len))?;
        drop(f);
        run_quiet(
            Command::new("mkfs.ext4")
                .args(["-q", "-F", "-m", "0", "-O", "^has_journal"])
                .args(["-E", "root_owner=0:0", "-d"])
                .arg(&staging)
                .arg(dest),
            "mkfs.ext4 for the sample disk",
        )
    })();
    let _ = fs::remove_dir_all(&staging);
    result?;
    Ok(dest.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_size_floor_and_growth() {
        assert_eq!(sample_disk_size_bytes(0), MIN_SAMPLE_DISK);
        assert_eq!(sample_disk_size_bytes(100), MIN_SAMPLE_DISK);
        // 8 MiB sample: 8 + 2 + 2 = 12 MiB.
        assert_eq!(sample_disk_size_bytes(8 * MIB), 12 * MIB);
        // Rounded up to whole MiB.
        assert_eq!(sample_disk_size_bytes(8 * MIB + 1), 13 * MIB);
        assert!(sample_disk_size_bytes(100 * MIB) > 100 * MIB);
    }

    #[test]
    fn file_name_rules() {
        assert_eq!(
            sample_file_name(Path::new("/x/y/evil.bin")).unwrap(),
            "evil.bin"
        );
        assert!(sample_file_name(Path::new("/")).is_err());
    }
}
