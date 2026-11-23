//! The sample rule: a process is "the sample" if it runs something not in the
//! clean boot image, i.e. a file under `/sample/` or one whose inode change
//! time is at or after boot.
//!
//! ctime, not mtime: `cp -p` and `touch -d` can backdate mtime, but setting
//! mtime itself bumps ctime and user space cannot set ctime.
use std::ffi::CString;
use std::path::Path;

const SAMPLE_PREFIX: &str = "/sample/";
/// At most this many argv words are examined per exec.
const MAX_ARGV_CHECKED: usize = 64;

pub struct Rule {
    boot_ctime: i64,
}

impl Rule {
    /// `boot_ctime` (seconds) is captured once at daemon start.
    pub fn new(boot_ctime: i64) -> Self {
        Rule { boot_ctime }
    }

    pub fn is_new_file(&self, path: &str) -> bool {
        if path.starts_with(SAMPLE_PREFIX) {
            return true;
        }
        let Ok(c) = CString::new(path) else {
            return false;
        };
        // SAFETY: an all-zero `stat` is a valid value for this plain C struct.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `c` is a valid NUL-terminated path and `st` is a valid out-pointer.
        // `stat` follows symlinks: the target's ctime is what matters, the link
        // itself is trivially fresh. A dangling link is a stat error.
        if unsafe { libc::stat(c.as_ptr(), &mut st) } != 0 {
            return false;
        }
        // Directories' ctime moves whenever an entry is created in them, so
        // only regular files (after following links) count (an analyst's `ls .` is not the sample).
        (st.st_mode & libc::S_IFMT) == libc::S_IFREG && st.st_ctime >= self.boot_ctime
    }

    /// The exe is new, or an argv word (after argv[0]) names an existing new
    /// file, e.g. `python3 /tmp/x.py`. Relative words are resolved against
    /// `cwd` (the target process's working directory); without one they are
    /// skipped, since the helper's own cwd means nothing for the target.
    pub fn exec_is_sample(&self, exe: &str, cmd: &[String], cwd: Option<&Path>) -> bool {
        if self.is_new_file(exe) {
            return true;
        }
        cmd.iter()
            .skip(1)
            .take(MAX_ARGV_CHECKED)
            .filter(|w| !w.is_empty() && !w.starts_with('-'))
            .any(|w| {
                if w.starts_with('/') {
                    self.is_new_file(w)
                } else if let Some(dir) = cwd {
                    dir.join(w).to_str().is_some_and(|p| self.is_new_file(p))
                } else {
                    false
                }
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    fn tmpfile(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("sysmond-{}-{name}", std::process::id()));
        std::fs::write(&p, b"x").unwrap();
        p
    }

    fn ctime_of(p: &std::path::Path) -> i64 {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(p).unwrap().ctime()
    }

    #[test]
    fn sample_rule_uses_ctime_not_mtime() {
        let p = tmpfile("ctime");
        let c = CString::new(p.as_os_str().as_bytes()).unwrap();
        // Backdate atime and mtime to 1970; ctime must still move to now.
        let times = [
            libc::timespec {
                tv_sec: 1,
                tv_nsec: 0,
            },
            libc::timespec {
                tv_sec: 1,
                tv_nsec: 0,
            },
        ];
        // SAFETY: c is a valid NUL-terminated path and times points to two timespecs.
        let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0) };
        assert_eq!(rc, 0);
        let ct = ctime_of(&p);
        let path = p.to_str().unwrap();
        assert!(Rule::new(ct).is_new_file(path));
        assert!(!Rule::new(ct + 1).is_new_file(path));
        std::fs::remove_file(&p).unwrap();
        assert!(!Rule::new(0).is_new_file(path), "gone file is not new");
    }

    #[test]
    fn path_under_sample_is_always_new() {
        let r = Rule::new(i64::MAX);
        assert!(r.is_new_file("/sample/does-not-exist/run"));
        assert!(!r.is_new_file("/samples/x"));
    }

    #[test]
    fn exec_is_sample_when_argv_names_new_file() {
        let new = tmpfile("x.py");
        let newp = new.to_str().unwrap().to_string();
        let ct = ctime_of(&new);
        let r = Rule::new(ct);
        let old = Rule::new(ct + 1);
        let cmd = vec!["python3".to_string(), newp.clone()];
        assert!(r.exec_is_sample("/usr/bin/python3", &cmd, None));
        assert!(!old.exec_is_sample("/usr/bin/python3", &cmd, None));
        // Both old: a real existing file with boot_ctime just past its ctime.
        let me = std::env::current_exe().unwrap();
        let mep = me.to_str().unwrap().to_string();
        let cmd2 = vec!["python3".to_string(), mep.clone()];
        let past = Rule::new(ctime_of(&me) + 1);
        assert!(!past.exec_is_sample(&mep, &cmd2, None));
        // The exe itself being new is enough.
        assert!(r.exec_is_sample(&newp, &["x".to_string()], None));
        std::fs::remove_file(&new).unwrap();
    }

    #[test]
    fn relative_argv_resolves_against_cwd() {
        let dir = std::env::temp_dir().join(format!("sysmond-{}-cwd", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("x.py");
        std::fs::write(&f, b"x").unwrap();
        let r = Rule::new(ctime_of(&f));
        let bare = vec!["python3".to_string(), "x.py".to_string()];
        let dot = vec!["python3".to_string(), "./x.py".to_string()];
        let flag = vec!["python3".to_string(), "-x.py".to_string()];
        assert!(r.exec_is_sample("/bin/sh", &bare, Some(&dir)));
        assert!(r.exec_is_sample("/bin/sh", &dot, Some(&dir)));
        assert!(!r.exec_is_sample("/bin/sh", &bare, None));
        assert!(!r.exec_is_sample("/bin/sh", &flag, Some(&dir)));
        let past = Rule::new(ctime_of(&f) + 1);
        assert!(!past.exec_is_sample("/bin/sh", &bare, Some(&dir)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn directory_argv_is_not_sample() {
        let dir = std::env::temp_dir().join(format!("sysmond-{}-dir", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let r = Rule::new(ctime_of(&dir));
        let d = dir.to_str().unwrap().to_string();
        assert!(!r.is_new_file(&d));
        let abs = vec!["ls".to_string(), d];
        assert!(!r.exec_is_sample("/bin/sh", &abs, None));
        let dot = vec!["ls".to_string(), ".".to_string(), "..".to_string()];
        assert!(!r.exec_is_sample("/bin/sh", &dot, Some(&dir)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn symlink_to_new_file_is_sample() {
        let f = tmpfile("link-target");
        let l = std::env::temp_dir().join(format!("sysmond-{}-link.py", std::process::id()));
        let _ = std::fs::remove_file(&l);
        std::os::unix::fs::symlink(&f, &l).unwrap();
        let r = Rule::new(ctime_of(&f));
        let lp = l.to_str().unwrap().to_string();
        assert!(r.is_new_file(&lp));
        let cmd = vec!["python3".to_string(), lp];
        assert!(r.exec_is_sample("/bin/sh", &cmd, None));
        // Dangling link: stat fails, not new.
        std::fs::remove_file(&f).unwrap();
        assert!(!r.is_new_file(l.to_str().unwrap()));
        std::fs::remove_file(&l).unwrap();
    }

    #[test]
    fn symlink_to_old_file_is_not_sample() {
        let me = std::env::current_exe().unwrap();
        let l = std::env::temp_dir().join(format!("sysmond-{}-oldlink", std::process::id()));
        let _ = std::fs::remove_file(&l);
        std::os::unix::fs::symlink(&me, &l).unwrap();
        // The link itself is fresh; only the target's ctime counts.
        let r = Rule::new(ctime_of(&me) + 1);
        assert!(!r.is_new_file(l.to_str().unwrap()));
        std::fs::remove_file(&l).unwrap();
    }
}
