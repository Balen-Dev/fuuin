//! Where Fuuin keeps its per-user files, and how session folders are named.

use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::sandbox::front::staged_name;

/// `FUUIN_HOME` if absolute, else `<home>/.config/fuuin`, else `None`.
pub fn home_dir_from(fuuin_home: Option<&str>, home: Option<&str>) -> Option<PathBuf> {
    if let Some(p) = fuuin_home.map(Path::new).filter(|p| p.is_absolute()) {
        return Some(p.to_path_buf());
    }
    home.filter(|h| !h.is_empty())
        .map(|h| Path::new(h).join(".config").join("fuuin"))
}

/// Fuuin's root folder, from `FUUIN_HOME` or `HOME`.
pub fn fuuin_home() -> io::Result<PathBuf> {
    home_dir_from(
        std::env::var("FUUIN_HOME").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
    )
    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set"))
}

/// `<home>/sessions`; not created here.
pub fn sessions_dir() -> io::Result<PathBuf> {
    Ok(fuuin_home()?.join("sessions"))
}

/// `<home>/cache`; not created here.
pub fn cache_dir() -> io::Result<PathBuf> {
    Ok(fuuin_home()?.join("cache"))
}

/// `fuuin_<staged file name, at most 64 chars>_<date>_<time>`.
pub fn session_name(file_name: &str, date: &str, time: &str) -> String {
    let staged: String = staged_name(file_name).chars().take(64).collect();
    format!("fuuin_{staged}_{date}_{time}")
}

fn digits(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_digit())
}

/// Whether `s` is `fuuin_<file>_<YYYY-MM-DD>_<HH-MM-SS>` with an optional `-N`
/// collision suffix. The file part is what `staged_name` can produce, so
/// `_` is allowed in it; separators and anything else are not.
pub fn is_session_name(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("fuuin_") else {
        return false;
    };
    // Optional `-N` suffix after the time: the time itself is `HH-MM-SS`.
    let (body, suffix) = match rest.rsplit_once('_') {
        Some((_, tail)) => {
            let mut parts = tail.splitn(4, '-');
            let _ = parts.next();
            let _ = parts.next();
            let _ = parts.next();
            (tail, parts.next())
        }
        None => return false,
    };
    if suffix.is_some_and(|x| x.is_empty() || !x.bytes().all(|b| b.is_ascii_digit())) {
        return false;
    }
    let time_len = if suffix.is_some() {
        body.len() - suffix.map_or(0, str::len) - 1
    } else {
        body.len()
    };
    let time = &body[..time_len];
    let tparts: Vec<&str> = time.split('-').collect();
    if tparts.len() != 3 || !tparts.iter().all(|p| digits(p, 2)) {
        return false;
    }
    let before_time = &rest[..rest.len() - body.len() - 1];
    let Some((file, date)) = before_time.rsplit_once('_') else {
        return false;
    };
    let dparts: Vec<&str> = date.split('-').collect();
    if dparts.len() != 3 || !digits(dparts[0], 4) || !digits(dparts[1], 2) || !digits(dparts[2], 2)
    {
        return false;
    }
    !file.is_empty()
        && file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b) || b == b'_')
}

/// A session name without its `-N` collision suffix, if it has one:
/// `fuuin_x_<date>_10-00-00-2` gives `fuuin_x_<date>_10-00-00`.
pub fn session_base(name: &str) -> &str {
    match name.rsplit_once('_') {
        // The time is `HH-MM-SS`; a fourth `-` part is the suffix.
        Some((_, tail)) if tail.matches('-').count() == 3 => {
            name.rsplit_once('-').map_or(name, |(head, _)| head)
        }
        _ => name,
    }
}

/// `name` under `parent`, else `name-2`, `name-3`, ... whichever is free.
pub fn unique_dir(parent: &Path, name: &str) -> PathBuf {
    let first = parent.join(name);
    if !first.exists() {
        return first;
    }
    (2u32..)
        .map(|n| parent.join(format!("{name}-{n}")))
        .find(|p| !p.exists())
        .expect("an unused suffix exists")
}

/// One saved session folder.
#[derive(Debug, Clone)]
pub struct SessionEntry {
    pub name: String,
    pub path: PathBuf,
    pub modified: SystemTime,
}

/// The session folder `entry` names, if it is one. An entry that cannot be
/// read (gone since the listing, no permission) is skipped, not an error.
fn session_entry(entry: io::Result<std::fs::DirEntry>) -> Option<SessionEntry> {
    let entry = entry.ok()?;
    let name = entry.file_name().to_str()?.to_owned();
    if !is_session_name(&name) {
        return None;
    }
    let meta = entry.metadata().ok()?;
    if !meta.is_dir() {
        return None;
    }
    Some(SessionEntry {
        name,
        path: entry.path(),
        modified: meta.modified().ok()?,
    })
}

/// Session folders in `dir`, newest first; a missing `dir` is an empty
/// list, and an entry that cannot be read is left out.
pub fn list_sessions(dir: &Path) -> io::Result<Vec<SessionEntry>> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out: Vec<SessionEntry> = rd.filter_map(session_entry).collect();
    out.sort_by(|a, b| {
        b.modified
            .cmp(&a.modified)
            .then_with(|| b.name.cmp(&a.name))
    });
    Ok(out)
}

/// `fuuin --sessions` (`list`) or `--session-dir`: plain lines on stdout,
/// exit 0; `error: <why>` on stderr and exit 1 when the home folder cannot
/// be resolved or the sessions folder cannot be read.
pub fn run_sessions_flag(list: bool) -> std::process::ExitCode {
    use std::io::Write;
    let result = sessions_dir().and_then(|dir| {
        let mut out = std::io::stdout().lock();
        if list {
            for e in list_sessions(&dir)? {
                writeln!(out, "{}", e.path.display())?;
            }
        } else {
            writeln!(out, "{}", dir.display())?;
        }
        out.flush()
    });
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("fuuin-home-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn home_rules() {
        assert_eq!(home_dir_from(Some("/x"), Some("/h")), Some("/x".into()));
        assert_eq!(
            home_dir_from(Some("rel"), Some("/h")),
            Some("/h/.config/fuuin".into())
        );
        assert_eq!(home_dir_from(None, None), None);
    }

    #[test]
    fn session_names_are_safe() {
        let n = session_name("../../x", "2026-11-21", "14-02-11");
        assert_eq!(n, "fuuin_.._.._x_2026-11-21_14-02-11");
        assert!(is_session_name(&n) && !n.contains('/'));
        let long = session_name(&"a".repeat(300), "2026-11-21", "14-02-11");
        assert!(is_session_name(&long));
        assert!(long.len() < 100);
        assert!(is_session_name("fuuin_x_2026-11-21_14-02-11-2"));
        for bad in [
            "fuuin_x_2026-11-21_14-02-11/..",
            "../fuuin_x_2026-11-21_14-02-11",
            "fuuin__2026-11-21_14-02-11",
            "x",
        ] {
            assert!(!is_session_name(bad), "{bad}");
        }
    }

    #[test]
    fn session_base_strips_only_the_collision_suffix() {
        let plain = "fuuin_x_2026-11-21_14-02-11";
        assert_eq!(session_base(plain), plain);
        assert_eq!(session_base("fuuin_x_2026-11-21_14-02-11-2"), plain);
        assert_eq!(session_base("fuuin_x_2026-11-21_14-02-11-17"), plain);
        assert_eq!(
            session_base("fuuin_a-b_2026-11-21_14-02-11"),
            "fuuin_a-b_2026-11-21_14-02-11"
        );
        assert_eq!(session_base("x"), "x");
    }

    #[test]
    fn unique_dir_adds_suffixes() {
        let d = scratch("unique");
        assert_eq!(unique_dir(&d, "a"), d.join("a"));
        std::fs::create_dir(d.join("a")).unwrap();
        assert_eq!(unique_dir(&d, "a"), d.join("a-2"));
        std::fs::create_dir(d.join("a-2")).unwrap();
        assert_eq!(unique_dir(&d, "a"), d.join("a-3"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn list_sessions_newest_first_and_filters() {
        let d = scratch("list");
        let old = "fuuin_old_2026-11-20_10-00-00";
        let new = "fuuin_new_2026-11-21_10-00-00";
        for n in [old, new, "junk"] {
            std::fs::create_dir(d.join(n)).unwrap();
        }
        std::fs::write(d.join("fuuin_file_2026-11-21_10-00-00"), b"").unwrap();
        let t = std::time::SystemTime::now();
        let set = |n: &str, t: std::time::SystemTime| {
            std::fs::File::open(d.join(n))
                .unwrap()
                .set_modified(t)
                .unwrap();
        };
        set(old, t - std::time::Duration::from_secs(3600));
        set(new, t);
        let got = list_sessions(&d).unwrap();
        let names: Vec<&str> = got.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, [new, old]);
        assert_eq!(got[0].path, d.join(new));
        assert!(list_sessions(&d.join("missing")).unwrap().is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn unreadable_entries_are_skipped_not_fatal() {
        assert!(session_entry(Err(io::Error::other("bad entry"))).is_none());
        let d = scratch("skip");
        let good = "fuuin_good_2026-11-21_10-00-00";
        std::fs::create_dir(d.join(good)).unwrap();
        // A session-named symlink to nothing and a session-named file.
        std::os::unix::fs::symlink(d.join("gone"), d.join("fuuin_dangling_2026-11-21_10-00-00"))
            .unwrap();
        std::fs::write(d.join("fuuin_file_2026-11-21_10-00-00"), b"").unwrap();
        let rd: Vec<_> = std::fs::read_dir(&d).unwrap().collect();
        // An entry removed between the listing and its metadata.
        std::fs::remove_dir(d.join(good)).unwrap();
        assert!(rd.into_iter().filter_map(session_entry).next().is_none());
        std::fs::create_dir(d.join(good)).unwrap();
        let names: Vec<String> = list_sessions(&d)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names, [good]);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
