//! File-path input helpers: drag-and-drop normalisation, validation, completion.

use std::path::{Path, PathBuf};

/// Cleans a path as pasted or dropped into a terminal.
pub fn normalize_dropped_path(raw: &str, home: &Path) -> PathBuf {
    let t = raw.trim();
    let b = t.as_bytes();
    let s = if b.len() >= 2 && (b[0] == b'\'' || b[0] == b'"') && b[b.len() - 1] == b[0] {
        t[1..t.len() - 1].to_string()
    } else {
        let mut out = String::with_capacity(t.len());
        let mut chars = t.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some(n) => out.push(n),
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        out
    };
    expand_home(&s, home)
}

fn expand_home(s: &str, home: &Path) -> PathBuf {
    match s.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => PathBuf::from(s),
    }
}

pub fn validate_file(p: &Path) -> Result<(), String> {
    let meta = std::fs::metadata(p).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("{} does not exist", p.display())
        } else {
            format!("{} cannot be read", p.display())
        }
    })?;
    if meta.is_dir() {
        return Err(format!("{} is a folder; choose a file", p.display()));
    }
    // A FIFO or device would block or never end on open/read, so it is
    // rejected before anything opens it.
    if !meta.is_file() {
        return Err(format!(
            "{} is not a regular file; choose a file",
            p.display()
        ));
    }
    std::fs::File::open(p).map_err(|_| format!("{} cannot be read", p.display()))?;
    Ok(())
}

/// Entries of the query's parent directory starting with its last component.
pub fn complete_path(query: &str, home: &Path) -> Vec<String> {
    let (dir_part, prefix) = match query.rfind('/') {
        Some(i) => (&query[..=i], &query[i + 1..]),
        None => ("", query),
    };
    let lookup = if dir_part.is_empty() {
        PathBuf::from(".")
    } else {
        expand_home(dir_part, home)
    };
    let Ok(rd) = std::fs::read_dir(&lookup) else {
        return Vec::new();
    };
    let show_hidden = prefix.starts_with('.');
    let mut out: Vec<String> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.starts_with(prefix) || (name.starts_with('.') && !show_hidden) {
                return None;
            }
            let is_dir = e.path().is_dir();
            Some(format!("{dir_part}{name}{}", if is_dir { "/" } else { "" }))
        })
        .collect();
    out.sort();
    out.truncate(20);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("fuuin-fi-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn normalizes_dropped_paths() {
        let home = Path::new("/Users/x");
        let n = |s: &str| normalize_dropped_path(s, home);
        assert_eq!(
            n("'/Users/x/My File.bin'"),
            PathBuf::from("/Users/x/My File.bin")
        );
        assert_eq!(
            n("/Users/x/My\\ File.bin "),
            PathBuf::from("/Users/x/My File.bin")
        );
        assert_eq!(n("\"/a b\""), PathBuf::from("/a b"));
        assert_eq!(n("~/f"), PathBuf::from("/Users/x/f"));
        assert_eq!(n("'/it\\'s'"), PathBuf::from("/it\\'s"));
    }

    #[test]
    fn validate_file_messages() {
        let d = tmp("v");
        let e = validate_file(&d).unwrap_err();
        assert_eq!(e, format!("{} is a folder; choose a file", d.display()));
        let m = d.join("nope");
        assert_eq!(
            validate_file(&m).unwrap_err(),
            format!("{} does not exist", m.display())
        );
        let f = d.join("f");
        std::fs::write(&f, b"x").unwrap();
        assert!(validate_file(&f).is_ok());
    }

    #[test]
    fn validate_file_rejects_fifo_without_opening_it() {
        use std::os::unix::ffi::OsStrExt;
        let d = tmp("fifo");
        let f = d.join("pipe");
        let c = std::ffi::CString::new(f.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path for the call's duration.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        // Opening a FIFO with no writer would block; this must return at once.
        assert_eq!(
            validate_file(&f).unwrap_err(),
            format!("{} is not a regular file; choose a file", f.display())
        );
    }

    #[test]
    fn validate_file_rejects_device() {
        let p = Path::new("/dev/null");
        assert_eq!(
            validate_file(p).unwrap_err(),
            "/dev/null is not a regular file; choose a file"
        );
    }

    #[test]
    fn complete_path_lists_matches() {
        let d = tmp("c");
        let p = d.as_path();
        std::fs::write(p.join("alpha.bin"), b"").unwrap();
        std::fs::create_dir(p.join("alps")).unwrap();
        std::fs::write(p.join("beta"), b"").unwrap();
        std::fs::write(p.join(".alhidden"), b"").unwrap();
        let q = format!("{}/al", p.display());
        let got = complete_path(&q, Path::new("/nohome"));
        assert_eq!(
            got,
            vec![
                format!("{}/alpha.bin", p.display()),
                format!("{}/alps/", p.display())
            ]
        );
    }
}
