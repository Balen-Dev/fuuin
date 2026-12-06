//! The disk rules over `filesystem.json`, and the guest housekeeping they
//! skip.

use super::{Attack, Sign, Status, not_read, plural, some_of};
use crate::report::folder::Folder;
use serde_json::Value;

/// Paths the disk rules skip as the guest's own boot and the analyst's
/// shell history, as the page shows them. `/prefix/*` is anything under
/// `/prefix`; any other pattern is one path whose components may hold a
/// `*` (so `/home/*/.bash_history` is a history file directly in a home
/// directory, nowhere else). Whatever the pattern, an executable file
/// that was added or changed is never skipped (no boot or history file
/// needs an exec bit), and under `/var/log` a deletion or a file that
/// shrank is kept for `log_deleted`.
pub const HOUSEKEEPING: &[&str] = &[
    "/etc/localtime",
    "/etc/timezone",
    "/etc/resolv.conf",
    "/etc/hostname",
    "/etc/machine-id",
    "/run/*",
    "/var/log/*",
    "/root/.ash_history",
    "/root/.bash_history",
    "/root/.sh_history",
    "/root/.lesshst",
    "/home/*/.ash_history",
    "/home/*/.bash_history",
    "/home/*/.sh_history",
    "/home/*/.lesshst",
];

/// Whether `path` matches an entry of [`HOUSEKEEPING`] by path alone.
pub fn is_housekeeping(path: &str) -> bool {
    HOUSEKEEPING.iter().any(|pat| {
        if let Some(prefix) = pat.strip_suffix("/*") {
            path.strip_prefix(prefix)
                .is_some_and(|r| r.starts_with('/'))
        } else {
            pat.split('/').count() == path.split('/').count() && matches_location(pat, path)
        }
    })
}

/// One entry of `filesystem.json.changes` the disk rules look at.
struct Change<'a> {
    change: &'a str,
    path: &'a str,
    kind: &'a str,
    mode: u32,
    size: u64,
    /// The baseline size of a modified file whose size changed.
    size_before: Option<u64>,
}

impl Change<'_> {
    fn executable_file(&self) -> bool {
        self.kind == "file" && self.mode & 0o111 != 0
    }

    /// A modified file that is now smaller than it was.
    fn shrank(&self) -> bool {
        self.change == "modified" && self.size_before.is_some_and(|b| self.size < b)
    }

    /// Whether the disk rules skip this change as housekeeping.
    fn housekeeping(&self) -> bool {
        if !is_housekeeping(self.path) {
            return false;
        }
        if self.change != "deleted" && self.executable_file() {
            return false;
        }
        !(under(self.path, "/var/log") && (self.change == "deleted" || self.shrank()))
    }
}

/// The changes the disk rules consider: everything but housekeeping.
fn changes(fs: &Value) -> Vec<Change<'_>> {
    fs["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| Change {
            change: c["change"].as_str().unwrap_or(""),
            path: c["path"].as_str().unwrap_or(""),
            kind: c["kind"].as_str().unwrap_or(""),
            mode: c["mode"]
                .as_str()
                .and_then(|m| u32::from_str_radix(m, 8).ok())
                .unwrap_or(0),
            size: c["size"].as_u64().unwrap_or(0),
            size_before: c["size_before"].as_u64(),
        })
        .filter(|c| !c.housekeeping())
        .collect()
}

/// The paths `filesystem.json` says could not be compared.
fn skipped(fs: &Value) -> Vec<&str> {
    fs["skipped"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|s| s["path"].as_str().unwrap_or("?"))
        .collect()
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Whether `path` is `dir` or below it.
fn under(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|r| r.is_empty() || r.starts_with('/'))
}

/// Whether one path component matches a pattern with at most one `*`.
fn component_matches(pat: &str, s: &str) -> bool {
    match pat.split_once('*') {
        Some((pre, post)) => {
            s.len() >= pre.len() + post.len() && s.starts_with(pre) && s.ends_with(post)
        }
        None => pat == s,
    }
}

/// Whether `path` is the location `pat` (components may hold a `*`) or
/// below it.
fn matches_location(pat: &str, path: &str) -> bool {
    let mut parts = path.split('/');
    pat.split('/')
        .all(|p| parts.next().is_some_and(|s| component_matches(p, s)))
}

const CRON: Attack = Attack {
    id: "T1053.003",
    name: "Cron",
};
const SYSTEMD: Attack = Attack {
    id: "T1543.002",
    name: "Systemd Service",
};
const BOOT: Attack = Attack {
    id: "T1037",
    name: "Boot or Logon Initialization Scripts",
};
const PRELOAD: Attack = Attack {
    id: "T1574.006",
    name: "Dynamic Linker Hijacking",
};
const SSH: Attack = Attack {
    id: "T1098.004",
    name: "SSH Authorized Keys",
};
const SHELL: Attack = Attack {
    id: "T1546.004",
    name: "Unix Shell Configuration Modification",
};
const ACCOUNT: Attack = Attack {
    id: "T1136.001",
    name: "Create Local Account",
};

/// Persistence locations and the technique each one stands for.
const PERSISTENCE: &[(&str, Attack)] = &[
    ("/etc/cron*", CRON),
    ("/var/spool/cron", CRON),
    ("/etc/systemd", SYSTEMD),
    ("/lib/systemd/system", SYSTEMD),
    ("/usr/lib/systemd/system", SYSTEMD),
    ("/etc/init.d", BOOT),
    ("/etc/rc*.d", BOOT),
    ("/etc/ld.so.preload", PRELOAD),
    ("/root/.ssh", SSH),
    ("/home/*/.ssh", SSH),
    ("/etc/profile*", SHELL),
    ("/etc/bash.bashrc", SHELL),
    ("/etc/passwd", ACCOUNT),
    ("/etc/shadow", ACCOUNT),
    ("/etc/sudoers*", ACCOUNT),
];

/// The technique for a persistence location `path` is in, if any.
pub(super) fn persistence_technique(path: &str) -> Option<Attack> {
    if matches!(file_name(path), ".bashrc" | ".profile") {
        return Some(SHELL);
    }
    PERSISTENCE
        .iter()
        .find(|(pat, _)| matches_location(pat, path))
        .map(|(_, attack)| attack.clone())
}

/// Where system programs and libraries live.
const SYSTEM_DIRS: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/lib*",
    "/usr/lib*",
    "/boot",
];

fn in_system_dir(path: &str) -> bool {
    SYSTEM_DIRS.iter().any(|d| matches_location(d, path))
}

/// A disk sign over the changes `pick` selects; `attack` names the
/// techniques for the picked paths.
fn disk_sign(
    f: &Folder,
    id: &'static str,
    title: &'static str,
    pick: impl Fn(&Change) -> bool,
    attack: impl Fn(&[&str]) -> Vec<Attack>,
) -> Sign {
    let sign = |status| Sign::new(id, title, "disk", status).evidence(&["filesystem.json"]);
    let Some(fs) = &f.filesystem else {
        return sign(Status::NotChecked)
            .attack(attack(&[]))
            .note(Some(not_read(f, "filesystem.json")));
    };
    let paths: Vec<&str> = changes(fs)
        .iter()
        .filter(|c| pick(c))
        .map(|c| c.path)
        .collect();
    if paths.is_empty() {
        // A directory the comparison could not list may hold exactly what
        // this sign looks for, so finding nothing is not a clear result.
        let skipped = skipped(fs);
        if !skipped.is_empty() {
            return sign(Status::NotChecked)
                .attack(attack(&[]))
                .note(Some(format!(
                    "the disk comparison could not compare {}: {}",
                    plural(skipped.len(), "path"),
                    some_of(&skipped)
                )));
        }
        return sign(Status::Clear)
            .attack(attack(&[]))
            .detail("no matching path");
    }
    sign(Status::Fired).attack(attack(&paths)).detail(format!(
        "{}: {}",
        plural(paths.len(), "path"),
        some_of(&paths)
    ))
}

fn fixed(attack: Attack) -> impl Fn(&[&str]) -> Vec<Attack> {
    move |_| vec![attack.clone()]
}

pub(super) fn persistence(f: &Folder) -> Sign {
    disk_sign(
        f,
        "persistence",
        "Added a persistence hook",
        |c| c.change != "deleted" && persistence_technique(c.path).is_some(),
        |paths| {
            let mut out: Vec<Attack> = Vec::new();
            for a in paths.iter().filter_map(|p| persistence_technique(p)) {
                if !out.contains(&a) {
                    out.push(a);
                }
            }
            out
        },
    )
}

pub(super) fn system_binaries(f: &Folder) -> Sign {
    disk_sign(
        f,
        "system_binaries",
        "Changed system programs",
        // A persistence path (a systemd unit under `/lib`) counts there only.
        |c| {
            c.change != "deleted"
                && c.kind == "file"
                && in_system_dir(c.path)
                && persistence_technique(c.path).is_none()
        },
        fixed(Attack {
            id: "T1554",
            name: "Compromise Host Software Binary",
        }),
    )
}

pub(super) fn new_executables(f: &Folder) -> Sign {
    disk_sign(
        f,
        "new_executables",
        "Dropped new executables",
        |c| {
            c.change == "added" && c.kind == "file" && c.mode & 0o111 != 0 && !in_system_dir(c.path)
        },
        fixed(Attack {
            id: "T1105",
            name: "Ingress Tool Transfer",
        }),
    )
}

pub(super) fn hidden_files(f: &Folder) -> Sign {
    disk_sign(
        f,
        "hidden_files",
        "Created hidden files",
        |c| {
            c.change == "added"
                && c.path.split('/').any(|part| part.starts_with('.'))
                && persistence_technique(c.path).is_none()
        },
        fixed(Attack {
            id: "T1564.001",
            name: "Hidden Files and Directories",
        }),
    )
}

pub(super) fn log_deleted(f: &Folder) -> Sign {
    disk_sign(
        f,
        "log_deleted",
        "Deleted or emptied logs",
        // Truncating a log in place (`: > auth.log`) wipes it as surely
        // as deleting it.
        |c| {
            under(c.path, "/var/log")
                && c.path != "/var/log"
                && (c.change == "deleted" || (c.kind == "file" && c.shrank()))
        },
        fixed(Attack {
            id: "T1070.002",
            name: "Clear Linux or Mac System Logs",
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::fixture;
    use crate::report::folder::read_folder;
    use crate::report::signs::signs;
    use crate::report::signs::tests::{by_id, edit, signs_of};
    use serde_json::json;
    use std::fs;
    use std::time::{Duration, Instant};

    /// The disk signs for a clean folder whose only changes are `changes`.
    fn disk_signs(changes: Value) -> Vec<Sign> {
        let dir = fixture("clean");
        edit(&dir, "filesystem.json", |v| v["changes"] = changes);
        let out = signs_of(&dir)
            .into_iter()
            .filter(|s| s.section == "disk")
            .collect();
        let _ = fs::remove_dir_all(&dir);
        out
    }

    fn fired(signs: &[Sign]) -> Vec<&'static str> {
        signs
            .iter()
            .filter(|s| s.status == Status::Fired)
            .map(|s| s.id)
            .collect()
    }

    fn change(change: &str, path: &str, mode: &str) -> Value {
        json!({"change": change, "path": path, "kind": "file", "size": 1, "mode": mode})
    }

    #[test]
    fn housekeeping_and_disk_rules() {
        for p in [
            "/etc/localtime",
            "/etc/timezone",
            "/etc/resolv.conf",
            "/run/mount",
            "/run/x/y",
            "/root/.ash_history",
            "/home/a/.bash_history",
        ] {
            assert!(is_housekeeping(p), "{p}");
        }
        for p in ["/etc/cron.d/x", "/etc/profile.d/x.sh"] {
            assert!(!is_housekeeping(p), "{p}");
        }
        let s = disk_signs(json!([change("modified", "/var/log/auth.log", "0640")]));
        assert_eq!(fired(&s), Vec::<&str>::new());
        let s = disk_signs(json!([change("deleted", "/var/log/auth.log", "0640")]));
        assert_eq!(fired(&s), ["log_deleted"]);
        let s = disk_signs(json!([change("modified", "/etc/passwd", "0644")]));
        assert_eq!(fired(&s), ["persistence"]);
        let p = by_id(&s, "persistence");
        assert_eq!(
            p.attack,
            [Attack {
                id: "T1136.001",
                name: "Create Local Account"
            }]
        );
        let s = disk_signs(json!([change("added", "/opt/x", "0644")]));
        assert_eq!(fired(&s), Vec::<&str>::new());
        let s = disk_signs(json!([change("added", "/opt/x", "0755")]));
        assert_eq!(fired(&s), ["new_executables"]);
        let s = disk_signs(json!([change("added", "/usr/bin/x", "0755")]));
        assert_eq!(fired(&s), ["system_binaries"]);
        let s = disk_signs(json!([change("added", "/home/a/.bashrc", "0644")]));
        assert_eq!(fired(&s), ["persistence"]);
        let s = disk_signs(json!([change(
            "added",
            "/home/a/.ssh/authorized_keys",
            "0600"
        )]));
        assert_eq!(by_id(&s, "persistence").attack[0].id, "T1098.004");
        assert_eq!(by_id(&s, "hidden_files").status, Status::Clear);
        let s = disk_signs(json!([change(
            "added",
            "/lib/systemd/system/x.service",
            "0644"
        )]));
        assert_eq!(fired(&s), ["persistence"]);
        let s = disk_signs(json!([change("added", "/var/tmp/.x", "0644")]));
        assert_eq!(fired(&s), ["hidden_files"]);
    }

    #[test]
    fn housekeeping_never_hides_executables_or_log_wiping() {
        // History names count only directly in a home directory.
        for p in [
            "/usr/local/bin/.bash_history",
            "/tmp/.sh_history",
            "/opt/x/.lesshst",
            "/home/a/x/.bash_history",
            "/root/x/.ash_history",
        ] {
            assert!(!is_housekeeping(p), "{p}");
        }
        assert!(is_housekeeping("/root/.lesshst"));
        let s = disk_signs(json!([change(
            "added",
            "/usr/local/bin/.bash_history",
            "0755"
        )]));
        assert_eq!(fired(&s), ["system_binaries", "hidden_files"]);
        let s = disk_signs(json!([change("added", "/tmp/.sh_history", "0644")]));
        assert_eq!(fired(&s), ["hidden_files"]);
        // At a housekeeping path, an executable still counts.
        let s = disk_signs(json!([change("added", "/root/.bash_history", "0755")]));
        assert_eq!(fired(&s), ["new_executables", "hidden_files"]);
        let s = disk_signs(json!([change("added", "/root/.bash_history", "0600")]));
        assert_eq!(fired(&s), Vec::<&str>::new());
        let s = disk_signs(json!([change("added", "/var/log/updater", "0755")]));
        assert_eq!(fired(&s), ["new_executables"]);
        let s = disk_signs(json!([change("added", "/run/x", "0700")]));
        assert_eq!(fired(&s), ["new_executables"]);
        // A log emptied in place is wiped as surely as a deleted one; a
        // log that grew is the guest's own logging.
        let shrunk = |before: u64, after: u64| {
            json!({"change": "modified", "path": "/var/log/auth.log", "kind": "file",
                   "size": after, "size_before": before, "mode": "0640",
                   "changed": ["size", "mtime"]})
        };
        let s = disk_signs(json!([shrunk(4096, 0)]));
        assert_eq!(fired(&s), ["log_deleted"]);
        assert_eq!(by_id(&s, "log_deleted").title, "Deleted or emptied logs");
        let s = disk_signs(json!([shrunk(10, 4096)]));
        assert_eq!(fired(&s), Vec::<&str>::new());
    }

    #[test]
    fn skipped_directories_leave_the_disk_signs_not_checked() {
        let dir = fixture("clean");
        edit(&dir, "filesystem.json", |v| {
            v["skipped"] = json!([{"path": "/etc/systemd/system",
                "reason": "its listing holds lines that are not directory entries"}]);
            v["changes"] = json!([change("added", "/opt/x", "0755")]);
        });
        let s: Vec<Sign> = signs_of(&dir)
            .into_iter()
            .filter(|s| s.section == "disk")
            .collect();
        let _ = fs::remove_dir_all(&dir);
        // What was seen still fires; nothing seen is not a clear result.
        assert_eq!(fired(&s), ["new_executables"]);
        for sign in s.iter().filter(|s| s.id != "new_executables") {
            assert_eq!(sign.status, Status::NotChecked, "{sign:?}");
            let note = sign.note.as_deref().unwrap();
            assert!(note.contains("/etc/systemd/system"), "{note}");
        }
    }

    #[test]
    fn fsdiff_hashes_what_the_signs_watch() {
        use crate::sandbox::runner::evidence::fsdiff::{
            CONTENT_PERSISTENCE, CONTENT_SYSTEM, content_watched,
        };
        let persistence: Vec<&str> = PERSISTENCE.iter().map(|(p, _)| *p).collect();
        assert_eq!(persistence, CONTENT_PERSISTENCE);
        assert_eq!(SYSTEM_DIRS, CONTENT_SYSTEM);
        for p in [
            "/home/a/.bashrc",
            "/root/.profile",
            "/usr/bin/x",
            "/etc/passwd",
        ] {
            assert!(persistence_technique(p).is_some() || in_system_dir(p));
            assert!(content_watched(p), "{p}");
        }
    }

    #[test]
    fn five_thousand_changes_score_in_time() {
        let changes: Vec<Value> = (0..5000)
            .map(|i| change("added", &format!("/opt/app/f{i}"), "0644"))
            .collect();
        let dir = fixture("clean");
        edit(&dir, "filesystem.json", |v| v["changes"] = json!(changes));
        let f = read_folder(&dir).unwrap();
        let start = Instant::now();
        let s = signs(&f);
        assert!(start.elapsed() < Duration::from_secs(1));
        for sign in s.iter().filter(|s| s.section == "disk") {
            assert_eq!(sign.status, Status::Clear, "{sign:?}");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
