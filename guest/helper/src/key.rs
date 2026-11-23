//! The per-session key the host writes into the guest's rootfs. The daemon
//! reads it once at start (before the console login exists, so no user can
//! race it), removes the file, and puts it in every hello: the host takes
//! no connection without it, so another process in the guest cannot pose
//! as the helper. Never logged.

use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Where the host puts the key.
pub const KEY_PATH: &str = "/etc/sysmond.key";
/// Most bytes read from the key file.
const MAX_KEY_FILE: u64 = 256;
/// A key is this many lowercase hex characters (32 bytes).
const KEY_LEN: usize = 64;

/// Reads the key at `path` (at most 256 bytes, without following a
/// symlink), trims it and keeps it only if it is exactly 64 lowercase hex
/// characters. The file is unlinked whatever it held. Missing, unreadable
/// or invalid: `None`.
///
/// Read once: a helper restarted later in the session finds no key, so the
/// host refuses its hellos. That is the price of a key no later process
/// can read. It shows in `guest.json` as `rejected` rising with no new
/// connection (and the reconnect retries go on quietly).
pub fn take_key(path: &Path) -> Option<String> {
    let bytes = read_capped(path);
    // Unlinked whatever it held: a bad key is no use, and a good one is
    // only needed once.
    let _ = fs::remove_file(path);
    let text = String::from_utf8(bytes?).ok()?;
    let key = text.trim();
    let valid = key.len() == KEY_LEN && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    valid.then(|| key.to_string())
}

/// Up to [`MAX_KEY_FILE`] bytes of the regular file at `path`, never
/// following a symlink or blocking on a FIFO.
fn read_capped(path: &Path) -> Option<Vec<u8>> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.take(MAX_KEY_FILE).read_to_end(&mut buf).ok()?;
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn path(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("sysmond-{}-key-{tag}", std::process::id()));
        let _ = fs::remove_file(&p);
        p
    }

    #[test]
    fn take_key_reads_trims_and_unlinks() {
        let p = path("ok");
        fs::write(&p, format!("  {KEY}\n")).unwrap();
        assert_eq!(take_key(&p).as_deref(), Some(KEY));
        assert!(!p.exists(), "key file left behind");
        // Read once: a second call finds nothing.
        assert_eq!(take_key(&p), None);
    }

    #[test]
    fn take_key_rejects_non_hex_and_still_unlinks() {
        let upper = KEY.to_uppercase();
        let long = format!("{KEY}0");
        let short = &KEY[..63];
        let spaced = format!("{} {}", &KEY[..32], &KEY[32..63]);
        let huge = "a".repeat(1000);
        let bad = [
            "",
            "zz",
            upper.as_str(),
            long.as_str(),
            short,
            spaced.as_str(),
            huge.as_str(),
        ];
        for (i, body) in bad.iter().enumerate() {
            let p = path(&format!("bad{i}"));
            fs::write(&p, body).unwrap();
            assert_eq!(take_key(&p), None, "{body:?} accepted");
            assert!(!p.exists(), "{body:?}: file left behind");
        }
        // Invalid UTF-8.
        let p = path("bin");
        fs::write(&p, [0xffu8; 64]).unwrap();
        assert_eq!(take_key(&p), None);
        assert!(!p.exists());
        // A symlink is not followed; the link goes, its target stays.
        let target = path("target");
        fs::write(&target, KEY).unwrap();
        let p = path("link");
        std::os::unix::fs::symlink(&target, &p).unwrap();
        assert_eq!(take_key(&p), None);
        assert!(fs::symlink_metadata(&p).is_err(), "link left behind");
        assert_eq!(fs::read_to_string(&target).unwrap(), KEY);
        let _ = fs::remove_file(&target);
    }

    #[test]
    fn take_key_missing_is_none() {
        assert_eq!(take_key(&path("missing")), None);
    }
}
