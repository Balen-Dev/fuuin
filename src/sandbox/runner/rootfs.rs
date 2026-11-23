//! Per-session rootfs: sparse copy of the base image, grown and personalised.
//!
//! The root password reaches external commands only over stdin (`chpasswd`)
//! and lands in the guest's `/etc/shadow` as a SHA-512 crypt hash, which the
//! Alpine guest's musl `crypt` understands. It never touches argv, the
//! environment of a child, or the kernel command line.

use super::session::run_quiet;
use crate::persona::random_hex;
use crate::ui::note;
use sha2::Digest;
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

/// Checks that `user`, if already present in the image's `/etc/passwd`
/// text, is an ordinary login account (uid >= 1000, a real shell). A missing
/// user is fine; it gets created. The error names the fix.
pub fn check_existing_user(passwd: &str, user: &str) -> Result<(), String> {
    let Some(entry) = passwd.lines().find(|l| l.split(':').next() == Some(user)) else {
        return Ok(());
    };
    let fields: Vec<&str> = entry.split(':').collect();
    let uid: Option<u32> = fields.get(2).and_then(|u| u.parse().ok());
    let shell = fields.get(6).copied().unwrap_or("");
    let no_login = shell.is_empty()
        || shell.ends_with("/nologin")
        || shell.ends_with("/false")
        || shell.ends_with("/sync");
    match uid {
        Some(u) if u >= 1000 && !no_login => Ok(()),
        _ => Err(format!(
            "{user:?} is a system account in the guest image (uid {}, shell {shell:?}) \
             and cannot be the console user; pass a different --user, or omit \
             --user for a random ordinary name",
            fields.get(2).copied().unwrap_or("?"),
        )),
    }
}

/// Sparse-copies the open base image `src` into a new file `dest` (never
/// following or replacing anything there): all-zero 64 KiB blocks become
/// holes. Reading from the already-open file means the cache path is not
/// looked up again. The copy is verified before [`grow`].
pub fn copy_sparse(mut src: fs::File, dest: &Path) -> io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::fs::OpenOptionsExt;
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(dest)?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut len: u64 = 0;
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buf[..n].iter().all(|b| *b == 0) {
            out.seek(SeekFrom::Current(n as i64))?;
        } else {
            out.write_all(&buf[..n])?;
        }
        len += n as u64;
    }
    out.set_len(len)
}

/// Grows the image at `dest` to `disk_gib` GiB and resizes the ext4
/// filesystem to fill it.
pub fn grow(dest: &Path, disk_gib: u32) -> io::Result<()> {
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
            let _ = run_quiet(
                Command::new("umount").arg("-l").arg(&self.dir),
                "lazy-unmount rootfs copy",
            );
            self.mounted = false;
        }
        let _ = fs::remove_dir(&self.dir);
    }
}

/// Directory in the persona tar that holds the home contents. The console
/// user's name is chosen per session, so the tar uses this placeholder and
/// the runner renames it.
pub const PERSONA_USER_DIR: &str = "__user__";
/// Placeholder for the session hostname inside persona log text.
pub const PERSONA_HOST_TOKEN: &str = "__host__";
/// Binary logs that must not get a text replacement (the length of the user
/// name changes the layout); wtmp is patched record by record instead.
const BINARY_LOGS: [&str; 3] = ["wtmp", "btmp", "lastlog"];
/// Size of one `struct utmp` record (glibc and musl, 64-bit).
const UTMP_SIZE: usize = 384;
/// Offset and size of `ut_user` inside a utmp record.
const UTMP_USER: std::ops::Range<usize> = 44..76;
/// Upper bound for the `fallocate` filler.
const FILLER_MAX_BYTES: u64 = 4 << 30;

/// One step of laying the persona over the mounted root. Paths are relative
/// to the mount point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Move `from` onto `to`, merging into `to` when it already exists.
    MergeDir { from: PathBuf, to: PathBuf },
    /// `chown` (not following symlinks).
    Chown {
        path: PathBuf,
        uid: u32,
        gid: u32,
        recursive: bool,
    },
    /// Set the mtime to `days_ago` days before now.
    Touch { path: PathBuf, days_ago: u32 },
    /// Replace the user and host placeholders in every regular text file
    /// under `dir`, keeping each file's mtime.
    Subst {
        dir: PathBuf,
        user: String,
        hostname: String,
    },
    /// Replace the user placeholder in each wtmp record's `ut_user` field.
    PatchUtmp { path: PathBuf, user: String },
    /// Move the pack's lastlog record (written for uid 1000) to `uid`.
    Lastlog { path: PathBuf, uid: u32 },
}

/// What must happen after the persona tar is extracted: rename the home
/// placeholder to the session user, hand it to that user's uid/gid, age the
/// home directory itself, and write the session user and hostname into the
/// logs.
pub fn persona_apply_plan(user: &str, uid: u32, gid: u32, hostname: &str) -> Vec<Action> {
    let home = PathBuf::from("home").join(user);
    vec![
        Action::MergeDir {
            from: PathBuf::from("home").join(PERSONA_USER_DIR),
            to: home.clone(),
        },
        Action::Chown {
            path: home.clone(),
            uid,
            gid,
            recursive: true,
        },
        Action::Touch {
            path: home,
            days_ago: 3,
        },
        Action::Subst {
            dir: PathBuf::from("var/log"),
            user: user.to_string(),
            hostname: hostname.to_string(),
        },
        Action::PatchUtmp {
            path: PathBuf::from("var/log/wtmp"),
            user: user.to_string(),
        },
        Action::Lastlog {
            path: PathBuf::from("var/log/lastlog"),
            uid,
        },
    ]
}

/// A `fallocate`d filler file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filler {
    pub path: PathBuf,
    pub bytes: u64,
    pub age_days: u32,
}

/// Free space the filler always leaves untouched for the guest itself.
const FILLER_RESERVE_BYTES: u64 = 256 << 20;

/// Filler files that bring used space to a believable level: 4 GiB, or half
/// of the filesystem when that is smaller, and never more than the free
/// space minus a reserve. A small or full disk gets a smaller (or empty)
/// plan, not an error. Sizes are whole MiB.
pub fn filler_plan(fs_total_bytes: u64, fs_free_bytes: u64) -> Vec<Filler> {
    filler_plan_capped(fs_total_bytes, fs_free_bytes, u64::MAX)
}

/// Extra free space the RAM-backed session tmpfs must keep after the filler,
/// for the sample disk and the guest's runtime.
const SESSION_RESERVE_BYTES: u64 = 512 << 20;

/// Like [`filler_plan`], also capped by the session tmpfs's current free
/// space minus [`SESSION_RESERVE_BYTES`]: the guest disk image lives in that
/// tmpfs, so `fallocate` into it consumes real RAM.
pub fn filler_plan_capped(
    fs_total_bytes: u64,
    fs_free_bytes: u64,
    session_free_bytes: u64,
) -> Vec<Filler> {
    const MIB: u64 = 1 << 20;
    let target = FILLER_MAX_BYTES
        .min(fs_total_bytes / 2)
        .min(fs_free_bytes.saturating_sub(FILLER_RESERVE_BYTES))
        .min(session_free_bytes.saturating_sub(SESSION_RESERVE_BYTES));
    let parts: [(&str, u64, u32); 4] = [
        ("var/backups/site-weekly.tar.gz", 35, 41),
        ("var/backups/db-dump.sql.gz", 25, 12),
        ("srv/archive/logs-archive.tar", 25, 203),
        ("srv/archive/export.csv.bz2", 15, 118),
    ];
    parts
        .iter()
        .map(|(p, pct, age)| Filler {
            path: PathBuf::from(p),
            bytes: target / 100 * pct / MIB * MIB,
            age_days: *age,
        })
        .filter(|f| f.bytes > 0)
        .collect()
}

/// Reads the persona archive structurally (header bytes, not shell output)
/// and rejects it unless every entry is a regular file or a directory with a
/// relative path that has no `..` component and starts in one of the
/// expected top-level directories. Symlinks, hardlinks, devices, fifos and
/// anything else reject the whole archive. Returns the member paths.
pub fn validate_persona_archive<R: io::Read>(reader: R) -> Result<Vec<String>, String> {
    use std::path::Component;
    use tar::EntryType;
    const ALLOWED: [&str; 4] = ["home", "var", "srv", "root"];
    fn check_path(p: &Path, what: &str) -> Result<String, String> {
        let shown = p.display().to_string();
        let mut top = None;
        for c in p.components() {
            match c {
                Component::Normal(n) => {
                    top.get_or_insert_with(|| n.to_string_lossy().into_owned());
                }
                Component::CurDir => {}
                _ => return Err(format!("persona pack {what} {shown:?} escapes the root")),
            }
        }
        match top {
            Some(t) if ALLOWED.contains(&t.as_str()) => Ok(shown),
            _ => Err(format!(
                "persona pack {what} {shown:?} is outside {ALLOWED:?}"
            )),
        }
    }
    let mut archive = tar::Archive::new(reader);
    let mut names = Vec::new();
    let entries = archive
        .entries()
        .map_err(|e| format!("cannot read persona pack: {e}"))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("cannot read persona pack: {e}"))?;
        // GNU tar and this crate disagree on some pax keys (for example
        // GNU.sparse.name), so a pax-carried name could differ between what
        // we validate and what tar extracts. The pack never needs pax.
        match entry.pax_extensions() {
            Ok(None) => {}
            Ok(Some(_)) => {
                return Err("persona pack carries pax extensions, which are not allowed".into());
            }
            Err(e) => return Err(format!("persona pack has bad pax data: {e}")),
        }
        let kind = entry.header().entry_type();
        let path = entry
            .path()
            .map_err(|e| format!("persona pack entry has a bad path: {e}"))?
            .into_owned();
        if !matches!(
            kind,
            EntryType::Regular | EntryType::GNUSparse | EntryType::Directory
        ) {
            return Err(format!(
                "persona pack has a non-file entry ({kind:?} {:?}); only regular files and directories are allowed",
                path.display().to_string()
            ));
        }
        if let Some(link) = entry
            .link_name()
            .map_err(|e| format!("persona pack entry has a bad link name: {e}"))?
        {
            check_path(&link, "link target")?;
        }
        names.push(check_path(&path, "member")?);
    }
    if names.is_empty() {
        return Err("persona pack is empty".into());
    }
    Ok(names)
}

/// First member whose path, or any parent below `root`, is already a symlink
/// in the destination; extracting through it could write outside the image.
pub fn first_symlink_in_dest(root: &Path, names: &[String]) -> Option<PathBuf> {
    for name in names {
        let mut p = root.to_path_buf();
        for c in Path::new(name).components() {
            p.push(c);
            if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
                return Some(p);
            }
        }
    }
    None
}

/// uid and gid of `user` in `/etc/passwd` text.
pub fn lookup_ids(passwd: &str, user: &str) -> Option<(u32, u32)> {
    let f: Vec<&str> = passwd
        .lines()
        .find(|l| l.split(':').next() == Some(user))?
        .split(':')
        .collect();
    Some((f.get(2)?.parse().ok()?, f.get(3)?.parse().ok()?))
}

/// Moves `from` to `to`; when `to` exists, entries are merged, with files in
/// `from` replacing same-named files in `to`.
pub fn merge_dir(from: &Path, to: &Path) -> io::Result<()> {
    if !to.exists() {
        return fs::rename(from, to);
    }
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let dst = to.join(entry.file_name());
        let src = entry.path();
        let src_is_dir = entry.file_type()?.is_dir();
        match fs::symlink_metadata(&dst) {
            Ok(m) if m.is_dir() && src_is_dir => merge_dir(&src, &dst)?,
            Ok(m) => {
                if m.is_dir() {
                    fs::remove_dir_all(&dst)?;
                } else {
                    fs::remove_file(&dst)?;
                }
                fs::rename(&src, &dst)?;
            }
            Err(_) => fs::rename(&src, &dst)?,
        }
    }
    fs::remove_dir(from)
}

/// Replaces each `(needle, with)` pair in every regular text file under
/// `dir`, keeping mtimes. Symlinks are not followed; binary logs are skipped.
pub fn subst_in_tree(dir: &Path, pairs: &[(&str, &str)]) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        let path = entry.path();
        if ft.is_dir() {
            subst_in_tree(&path, pairs)?;
        } else if ft.is_file() {
            let name = entry.file_name();
            if BINARY_LOGS.iter().any(|b| name == *b) {
                continue;
            }
            let data = fs::read(&path)?;
            let out = replace_all(&data, pairs);
            if out == data {
                continue;
            }
            let mtime = fs::metadata(&path)?.modified()?;
            fs::write(&path, out)?;
            fs::File::options()
                .write(true)
                .open(&path)?
                .set_modified(mtime)?;
        }
    }
    Ok(())
}

fn replace_all(data: &[u8], pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    'outer: while i < data.len() {
        for (needle, with) in pairs {
            if data[i..].starts_with(needle.as_bytes()) {
                out.extend_from_slice(with.as_bytes());
                i += needle.len();
                continue 'outer;
            }
        }
        out.push(data[i]);
        i += 1;
    }
    out
}

/// Writes `user` into the `ut_user` field of every utmp record in `data`
/// whose user is the persona placeholder (NUL padded, truncated to 31 bytes).
pub fn patch_utmp_user(data: &mut [u8], user: &str) {
    for at in (0..data.len() / UTMP_SIZE).map(|i| i * UTMP_SIZE) {
        let field = &mut data[at + UTMP_USER.start..at + UTMP_USER.end];
        let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
        if &field[..end] == PERSONA_USER_DIR.as_bytes() {
            field.fill(0);
            let n = user.len().min(field.len() - 1);
            field[..n].copy_from_slice(&user.as_bytes()[..n]);
        }
    }
}

/// Size of one `struct lastlog` record, and the uid the pack writes it for.
const LASTLOG_SIZE: usize = 292;
const LASTLOG_PACK_UID: u32 = 1000;
const LASTLOG_MAX_UID: u32 = 1 << 20;

/// Copies the record the pack wrote for uid 1000 to `uid`'s slot (growing
/// the file, sparsely, when needed) and clears the old slot.
pub fn relocate_lastlog(data: &mut Vec<u8>, uid: u32) {
    if uid == LASTLOG_PACK_UID || uid == 0 || uid > LASTLOG_MAX_UID {
        return;
    }
    let from = LASTLOG_PACK_UID as usize * LASTLOG_SIZE;
    if data.len() < from + LASTLOG_SIZE {
        return;
    }
    let rec = data[from..from + LASTLOG_SIZE].to_vec();
    data[from..from + LASTLOG_SIZE].fill(0);
    let to = uid as usize * LASTLOG_SIZE;
    if data.len() < to + LASTLOG_SIZE {
        data.resize(to + LASTLOG_SIZE, 0);
    }
    data[to..to + LASTLOG_SIZE].copy_from_slice(&rec);
}

fn patch_lastlog_file(path: &Path, uid: u32) -> io::Result<()> {
    let mut data = fs::read(path)?;
    relocate_lastlog(&mut data, uid);
    let mtime = fs::metadata(path)?.modified()?;
    fs::write(path, data)?;
    fs::File::options()
        .write(true)
        .open(path)?
        .set_modified(mtime)
}

fn patch_utmp_file(path: &Path, user: &str) -> io::Result<()> {
    let mut data = fs::read(path)?;
    patch_utmp_user(&mut data, user);
    let mtime = fs::metadata(path)?.modified()?;
    fs::write(path, data)?;
    fs::File::options()
        .write(true)
        .open(path)?
        .set_modified(mtime)
}

fn run_action(root: &Path, a: &Action) -> io::Result<()> {
    match a {
        Action::MergeDir { from, to } => merge_dir(&root.join(from), &root.join(to)),
        Action::Chown {
            path,
            uid,
            gid,
            recursive,
        } => {
            let mut c = Command::new("chown");
            c.arg("-h");
            if *recursive {
                c.arg("-R");
            }
            c.arg(format!("{uid}:{gid}")).arg(root.join(path));
            run_quiet(&mut c, "chown persona files")
        }
        Action::Touch { path, days_ago } => touch_aged(&root.join(path), *days_ago),
        Action::Subst {
            dir,
            user,
            hostname,
        } => subst_in_tree(
            &root.join(dir),
            &[
                (PERSONA_HOST_TOKEN, hostname.as_str()),
                (PERSONA_USER_DIR, user.as_str()),
            ],
        ),
        Action::PatchUtmp { path, user } => patch_utmp_file(&root.join(path), user),
        Action::Lastlog { path, uid } => patch_lastlog_file(&root.join(path), *uid),
    }
}

fn touch_aged(path: &Path, days_ago: u32) -> io::Result<()> {
    run_quiet(
        Command::new("touch")
            .arg("-h")
            .arg("-d")
            .arg(format!("{days_ago} days ago"))
            .arg(path),
        "age persona file",
    )
}

/// Total and available size of the filesystem mounted at `dir`, in bytes.
fn fs_space(dir: &Path) -> io::Result<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("mount path has a NUL"))?;
    // SAFETY: statvfs writes into a zeroed struct we own; `c` is NUL-terminated.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)]
    Ok((
        st.f_blocks as u64 * st.f_frsize as u64,
        st.f_bavail as u64 * st.f_frsize as u64,
    ))
}

/// Lays the persona pack over the mounted root at `root`: extracts the tar
/// (mtimes kept), renames and chowns the home, fills in the hostname, then
/// `fallocate`s the filler files.
///
/// The pack is read into memory once. Its SHA-256 is checked against
/// `expected_sha256`, the same bytes are validated, and the same bytes are
/// piped to `tar -x`, so nothing can change between check and use. Validation
/// (the Rust `tar` crate) and extraction (the host's GNU tar) are different
/// implementations; the hash recheck and the rejection of pax extensions are
/// what keep them from disagreeing about names or entry types.
fn apply_persona(
    root: &Path,
    tar: &Path,
    expected_sha256: &str,
    user: &str,
    hostname: &str,
    session_dir: &Path,
) -> io::Result<()> {
    if user == PERSONA_USER_DIR {
        return Err(io::Error::other(format!(
            "user name {user:?} collides with the persona pack placeholder; pass a different --user"
        )));
    }
    const MAX_PACK_BYTES: u64 = 64 << 20;
    let file = fs::File::open(tar)?;
    if file.metadata()?.len() > MAX_PACK_BYTES {
        return Err(io::Error::other("persona pack is unexpectedly large"));
    }
    let mut bytes = Vec::new();
    io::Read::read_to_end(&mut io::Read::take(file, MAX_PACK_BYTES + 1), &mut bytes)?;
    let actual = format!("{:x}", sha2::Sha256::digest(&bytes));
    if actual != expected_sha256 {
        return Err(io::Error::other(format!(
            "persona pack {} changed before extraction: expected sha256 {expected_sha256}, got {actual}",
            tar.display()
        )));
    }
    let names = validate_persona_archive(&bytes[..]).map_err(io::Error::other)?;
    if let Some(p) = first_symlink_in_dest(root, &names) {
        return Err(io::Error::other(format!(
            "refusing to extract the persona pack through the symlink {}",
            p.display()
        )));
    }
    extract_pack(root, &bytes)?;
    let passwd = fs::read_to_string(root.join("etc/passwd"))?;
    let (uid, gid) = lookup_ids(&passwd, user)
        .ok_or_else(|| io::Error::other(format!("user {user:?} missing after creation")))?;
    for a in persona_apply_plan(user, uid, gid, hostname) {
        run_action(root, &a)?;
    }
    // The filler is cosmetic: anything that goes wrong here is a note, and
    // the session carries on with less inflation.
    let (total, free) = match fs_space(root) {
        Ok(v) => v,
        Err(e) => {
            note(format!("persona disk filler skipped: {e}"));
            return Ok(());
        }
    };
    // The image sits in the RAM-backed session tmpfs; cap by its real free space.
    let session_free = match fs_space(session_dir) {
        Ok((_, f)) => f,
        Err(e) => {
            note(format!("persona disk filler skipped: {e}"));
            return Ok(());
        }
    };
    let plan = filler_plan_capped(total, free, session_free);
    if plan.is_empty() {
        note("persona disk filler skipped: not enough free space on the guest disk");
    }
    for f in plan {
        let path = root.join(&f.path);
        let res = (|| -> io::Result<()> {
            if let Some(dir) = path.parent() {
                fs::create_dir_all(dir)?;
            }
            run_quiet(
                Command::new("fallocate")
                    .arg("-l")
                    .arg(f.bytes.to_string())
                    .arg(&path),
                "allocate persona filler",
            )?;
            touch_aged(&path, f.age_days)
        })();
        if let Err(e) = res {
            let _ = fs::remove_file(&path);
            note(format!("persona filler {} skipped: {e}", f.path.display()));
        }
    }
    // Writing files bumped the parent directories' mtimes; age them back.
    for (dir, days) in [("var/backups", 12), ("srv/archive", 118)] {
        if let Err(e) = touch_aged(&root.join(dir), days) {
            note(format!("could not age {dir}: {e}"));
        }
    }
    Ok(())
}

/// Runs `tar -x` on `root`, feeding it `bytes` on stdin.
fn extract_pack(root: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut child = Command::new("tar")
        .args(["-xpf", "-", "-C"])
        .arg(root)
        .args(["--same-owner", "--numeric-owner", "--no-overwrite-dir"])
        .env_remove(super::ROOT_PASSWORD_ENV)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    // A write error (tar exited early) shows up in the exit status below.
    let _ = stdin.write_all(bytes);
    drop(stdin);
    let out = child.wait_with_output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "extract persona pack failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// Personalises the rootfs copy at `img` before boot: root password, console
/// user, hostname, fresh machine-id and, with `helper_key`, the guest
/// helper's session key. With `lived_in`, the persona tar at `persona` is
/// laid over the root as well.
pub fn prepare_rootfs(
    img: &Path,
    root_pw: &str,
    user: &str,
    hostname: &str,
    lived_in: bool,
    persona: Option<&Path>,
    helper_key: Option<&str>,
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
    // The key must be root's alone in the guest, and only root can chown it.
    // SAFETY: geteuid has no preconditions and cannot fail.
    if helper_key.is_some() && unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::other(
            "writing the guest helper key needs root (to own it as 0:0)",
        ));
    }
    let mut mnt_name = img.as_os_str().to_owned();
    mnt_name.push(".mnt");
    let mut m = LoopMount::mount(img, PathBuf::from(mnt_name))?;
    let root = m.dir.clone();

    let passwd = fs::read_to_string(root.join("etc/passwd"))?;
    check_existing_user(&passwd, user).map_err(io::Error::other)?;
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
    if lived_in {
        let tar = persona.ok_or_else(|| io::Error::other("--lived-in needs the persona pack"))?;
        let expected = super::assets::manifest_for(std::env::consts::ARCH)
            .and_then(|m| m.persona.as_ref())
            .map(|p| p.sha256)
            .ok_or_else(|| io::Error::other("no persona pack is pinned for this architecture"))?;
        apply_persona(
            &root,
            tar,
            expected,
            user,
            hostname,
            img.parent().unwrap_or(Path::new("/")),
        )?;
    }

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
    if let Some(key) = helper_key {
        write_helper_key(&root, key)?;
    }

    m.unmount()?;
    // The superblock records where it was last mounted; make that the
    // guest's own `/` instead of this host's session path.
    run_quiet(
        Command::new("tune2fs").args(["-M", "/"]).arg(img),
        "reset rootfs last-mounted path",
    )
}

/// Where the guest helper finds its session key, relative to the root.
pub const HELPER_KEY_FILE: &str = "etc/sysmond.key";

/// Writes `key` (64 lowercase hex characters) and a newline to
/// `<root>/etc/sysmond.key`, 0600, owned by 0:0 when running as root. A
/// stale regular file there is replaced; anything else (a symlink, a
/// folder) is refused and left alone, and the new file is created with
/// `O_EXCL | O_NOFOLLOW`, so the write never lands outside the image. The
/// key never appears in an error.
pub fn write_helper_key(root: &Path, key: &str) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, fchown};
    if key.len() != 64 || !key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(io::Error::other(
            "the guest helper key is not 64 lowercase hex characters",
        ));
    }
    let etc = root.join("etc");
    if !fs::symlink_metadata(&etc)?.is_dir() {
        return Err(io::Error::other(format!(
            "{} is not a folder",
            etc.display()
        )));
    }
    let path = root.join(HELPER_KEY_FILE);
    match fs::symlink_metadata(&path) {
        Ok(md) if md.file_type().is_file() => fs::remove_file(&path)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a regular file", path.display()),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&path)?;
    // The umask can only narrow 0600; set it exactly anyway.
    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        fchown(&f, Some(0), Some(0))?;
    }
    let mut line = String::with_capacity(key.len() + 1);
    line.push_str(key);
    line.push('\n');
    f.write_all(line.as_bytes())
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
    fn write_helper_key_writes_0600_and_refuses_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("fuuin-hkey-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let root = d.join("root");
        fs::create_dir_all(root.join("etc")).unwrap();
        let key = "a1".repeat(32);
        let path = root.join(HELPER_KEY_FILE);

        write_helper_key(&root, &key).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("{key}\n"));
        let md = fs::symlink_metadata(&path).unwrap();
        assert!(md.file_type().is_file());
        assert_eq!(md.permissions().mode() & 0o777, 0o600);
        // A stale regular file is replaced.
        let key2 = "b2".repeat(32);
        write_helper_key(&root, &key2).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("{key2}\n"));

        // A planted symlink is refused; its target is untouched.
        fs::remove_file(&path).unwrap();
        let target = d.join("target");
        fs::write(&target, b"keep").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let e = write_helper_key(&root, &key).unwrap_err();
        assert!(!e.to_string().contains(&key), "error shows the key: {e}");
        assert!(
            fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o644
        );

        // A folder there is refused too; a bad key never gets written.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(write_helper_key(&root, &key).is_err());
        fs::remove_dir(&path).unwrap();
        for bad in [
            "",
            "abc",
            &key.to_uppercase(),
            &format!("{key}\n"),
            &"g".repeat(64),
        ] {
            let e = write_helper_key(&root, bad).unwrap_err();
            assert!(!e.to_string().contains(&key));
            assert!(!path.exists(), "{bad:?} was written");
        }
        // A symlinked etc is not followed either.
        let other = d.join("other-etc");
        fs::create_dir(&other).unwrap();
        let root2 = d.join("root2");
        fs::create_dir(&root2).unwrap();
        std::os::unix::fs::symlink(&other, root2.join("etc")).unwrap();
        assert!(write_helper_key(&root2, &key).is_err());
        assert_eq!(fs::read_dir(&other).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn copy_sparse_keeps_bytes_and_holes() {
        let d = std::env::temp_dir().join(format!("fuuin-sparse-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let src = d.join("src");
        let mut bytes = vec![0u8; 300 * 1024];
        bytes[..5].copy_from_slice(b"start");
        bytes[200 * 1024..200 * 1024 + 3].copy_from_slice(b"mid");
        fs::write(&src, &bytes).unwrap();
        copy_sparse(fs::File::open(&src).unwrap(), &d.join("dst")).unwrap();
        assert_eq!(fs::read(d.join("dst")).unwrap(), bytes);
        // Trailing zeros still count towards the length.
        let tail = d.join("tail");
        fs::write(&tail, [1u8, 0, 0, 0]).unwrap();
        copy_sparse(fs::File::open(&tail).unwrap(), &d.join("tail2")).unwrap();
        assert_eq!(fs::read(d.join("tail2")).unwrap(), [1u8, 0, 0, 0]);
        assert!(copy_sparse(fs::File::open(&src).unwrap(), &d.join("dst")).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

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
    fn existing_user_check() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      daemon:x:2:2:daemon:/sbin:/sbin/nologin\n\
                      nobody:x:65534:65534:nobody:/:/usr/sbin/nologin\n\
                      sync:x:5:0:sync:/sbin:/bin/sync\n\
                      ghost:x:1001:1001::/home/ghost:/bin/false\n\
                      kevin:x:1000:1000::/home/kevin:/bin/bash\n";
        assert_eq!(check_existing_user(passwd, "laura"), Ok(()));
        assert_eq!(check_existing_user(passwd, "kevin"), Ok(()));
        for bad in ["root", "daemon", "sync", "nobody", "ghost"] {
            let e = check_existing_user(passwd, bad).unwrap_err();
            assert!(e.contains(bad), "{e}");
            assert!(e.contains("--user"), "{e}");
        }
        // A prefix match is not a match.
        assert_eq!(check_existing_user(passwd, "roo"), Ok(()));
    }

    #[test]
    fn passwords() {
        assert!(valid_password("correct horse:battery"));
        assert!(!valid_password(""));
        assert!(!valid_password("a\nb"));
        assert!(!valid_password("a\rb"));
        assert!(!valid_password("a\0b"));
    }

    #[test]
    fn persona_plan_renames_and_chowns_home() {
        let plan = persona_apply_plan("laura", 1000, 1001, "web-02");
        assert_eq!(
            plan[0],
            Action::MergeDir {
                from: PathBuf::from("home/__user__"),
                to: PathBuf::from("home/laura"),
            }
        );
        assert!(plan.contains(&Action::Chown {
            path: PathBuf::from("home/laura"),
            uid: 1000,
            gid: 1001,
            recursive: true,
        }));
        assert!(plan.contains(&Action::Subst {
            dir: PathBuf::from("var/log"),
            user: "laura".into(),
            hostname: "web-02".into(),
        }));
        assert!(plan.contains(&Action::Lastlog {
            path: PathBuf::from("var/log/lastlog"),
            uid: 1000,
        }));
        assert!(plan.contains(&Action::PatchUtmp {
            path: PathBuf::from("var/log/wtmp"),
            user: "laura".into(),
        }));
        // The rename comes before the chown that targets the new name.
        let rename = plan
            .iter()
            .position(|a| matches!(a, Action::MergeDir { .. }))
            .unwrap();
        let chown = plan
            .iter()
            .position(|a| matches!(a, Action::Chown { .. }))
            .unwrap();
        assert!(rename < chown);
        assert!(
            !format!("{:?}", &plan[1..]).contains("__user__"),
            "{plan:?}"
        );
    }

    #[test]
    fn filler_scales_and_is_capped() {
        let big: u64 = filler_plan(16 << 30, 15 << 30)
            .iter()
            .map(|f| f.bytes)
            .sum();
        assert!((3 << 30..=4 << 30).contains(&big), "{big}");
        let small: u64 = filler_plan(2 << 30, 1 << 30).iter().map(|f| f.bytes).sum();
        assert!(small <= 1 << 30, "{small}");
        assert!(filler_plan(0, 0).is_empty());
        for f in filler_plan(8 << 30, 7 << 30) {
            assert_eq!(f.bytes % (1 << 20), 0);
            assert!(f.path.is_relative() && f.age_days > 0);
        }
    }

    #[test]
    fn filler_never_exceeds_free_space_and_never_errors() {
        // Plenty of total size but little free space: smaller plan.
        let tight: u64 = filler_plan(16 << 30, 1 << 30).iter().map(|f| f.bytes).sum();
        assert!(tight <= (1 << 30) - FILLER_RESERVE_BYTES, "{tight}");
        // Free space at or below the reserve: empty plan.
        assert!(filler_plan(16 << 30, FILLER_RESERVE_BYTES).is_empty());
        assert!(filler_plan(16 << 30, 0).is_empty());
        assert!(filler_plan(4 << 30, 100 << 20).is_empty());
        // Monotone in the free space.
        let sum = |free: u64| {
            filler_plan(16 << 30, free)
                .iter()
                .map(|f| f.bytes)
                .sum::<u64>()
        };
        assert!(sum(2 << 30) <= sum(3 << 30));
    }

    use tar::EntryType;

    /// Raw tar bytes with full control over type, name and link name
    /// (`tar::Header::set_path` would refuse `..` and absolute paths).
    fn tar_bytes(entries: &[(EntryType, &str, Option<&str>, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (kind, name, link, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
            if let Some(l) = link {
                h.as_old_mut().linkname[..l.len()].copy_from_slice(l.as_bytes());
            }
            h.set_entry_type(*kind);
            h.set_mode(0o644);
            h.set_size(data.len() as u64);
            h.set_cksum();
            out.extend_from_slice(h.as_bytes());
            out.extend_from_slice(data);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.extend_from_slice(&[0u8; 1024]);
        out
    }

    type Ent = (EntryType, &'static str, Option<&'static str>, &'static [u8]);

    fn good() -> Vec<Ent> {
        vec![
            (EntryType::Directory, "home/__user__/", None, b""),
            (
                EntryType::Regular,
                "home/__user__/.bash_history",
                None,
                b"ls\n",
            ),
            (
                EntryType::Regular,
                "srv/archive/a file with spaces.txt",
                None,
                b"x",
            ),
        ]
    }

    #[test]
    fn archive_validation_accepts_a_plain_pack() {
        let names = validate_persona_archive(&tar_bytes(&good())[..]).unwrap();
        assert_eq!(
            names,
            [
                "home/__user__/",
                "home/__user__/.bash_history",
                "srv/archive/a file with spaces.txt"
            ]
        );
        // Names with newlines or odd characters are just names.
        let mut odd = good();
        odd.push((EntryType::Regular, "var/log/a\n-rwxr-xr-x\nb", None, b""));
        assert!(validate_persona_archive(&tar_bytes(&odd)[..]).is_ok());
        assert!(validate_persona_archive(&tar_bytes(&[])[..]).is_err());
    }

    #[test]
    fn archive_validation_rejects_bad_entries() {
        let bad: [(&str, Ent); 7] = [
            (
                "symlink",
                (
                    EntryType::Symlink,
                    "var/log/messages",
                    Some("/etc/shadow"),
                    b"",
                ),
            ),
            (
                "symlink ..",
                (
                    EntryType::Symlink,
                    "home/__user__/x",
                    Some("../../etc/passwd"),
                    b"",
                ),
            ),
            (
                "hardlink",
                (EntryType::Link, "var/log/wtmp", Some("etc/shadow"), b""),
            ),
            ("char device", (EntryType::Char, "var/log/null", None, b"")),
            ("block device", (EntryType::Block, "var/log/sda", None, b"")),
            ("fifo", (EntryType::Fifo, "var/log/pipe", None, b"")),
            ("dotdot path", (EntryType::Regular, "../escape", None, b"x")),
        ];
        for (what, entry) in bad {
            let mut v = good();
            v.push(entry);
            assert!(
                validate_persona_archive(&tar_bytes(&v)[..]).is_err(),
                "{what} was accepted"
            );
        }
        for (what, name) in [
            ("absolute", "/etc/passwd"),
            ("nested dotdot", "home/../../etc/shadow"),
            ("outside roots", "etc/shadow"),
        ] {
            let mut v = good();
            v.push((EntryType::Regular, name, None, b"x"));
            assert!(
                validate_persona_archive(&tar_bytes(&v)[..]).is_err(),
                "{what} was accepted"
            );
        }
        // A bad entry first is rejected just the same.
        let v = vec![(EntryType::Symlink, "var/x", Some("y"), &b""[..])];
        assert!(validate_persona_archive(&tar_bytes(&v)[..]).is_err());
    }

    #[test]
    fn archive_validation_rejects_pax_extensions() {
        // A benign-looking regular file preceded by a pax extended header
        // that carries a different name (the GNU.sparse.name differential).
        let mut pax_data = Vec::new();
        let rec = "GNU.sparse.name=etc/cron.d/evil";
        // "<len> key=value\n" where len counts the whole record.
        let len = rec.len() + 4; // two digits, a space and the newline
        pax_data.extend_from_slice(format!("{len} {rec}\n").as_bytes());
        let mut bytes = tar_bytes(&[(EntryType::XHeader, "PaxHeader/x", None, &pax_data)]);
        bytes.truncate(bytes.len() - 1024);
        bytes.extend(tar_bytes(&[(
            EntryType::Regular,
            "home/__user__/ok",
            None,
            b"x",
        )]));
        let err = validate_persona_archive(&bytes[..]).unwrap_err();
        assert!(err.contains("pax extensions"), "{err}");
        // The same file without the pax header passes.
        let plain = tar_bytes(&[(EntryType::Regular, "home/__user__/ok", None, b"x")]);
        assert!(validate_persona_archive(&plain[..]).is_ok());
        // A global pax header is rejected too (type check).
        let g = tar_bytes(&[(
            EntryType::XGlobalHeader,
            "pax_global_header",
            None,
            &pax_data,
        )]);
        assert!(validate_persona_archive(&g[..]).is_err());
    }

    #[test]
    fn filler_capped_by_session_tmpfs_free_space() {
        let sum = |session_free: u64| {
            filler_plan_capped(16 << 30, 15 << 30, session_free)
                .iter()
                .map(|f| f.bytes)
                .sum::<u64>()
        };
        for sf in [0, 512 << 20, 1 << 30, 2 << 30, 3 << 30, 100 << 30] {
            let s = sum(sf);
            assert!(s <= sf.saturating_sub(SESSION_RESERVE_BYTES), "{sf}: {s}");
        }
        assert_eq!(sum(SESSION_RESERVE_BYTES), 0);
        assert!(sum(2 << 30) > 0);
    }

    #[test]
    fn pack_with_wrong_sha256_is_not_extracted() {
        let d = std::env::temp_dir().join(format!("fuuin-sha-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("root")).unwrap();
        let pack = d.join("p.tar");
        fs::write(&pack, tar_bytes(&good())).unwrap();
        let err =
            apply_persona(&d.join("root"), &pack, &"0".repeat(64), "bob", "h", &d).unwrap_err();
        assert!(
            err.to_string().contains("changed before extraction"),
            "{err}"
        );
        assert!(!d.join("root/home").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn destination_symlinks_are_detected() {
        let d = std::env::temp_dir().join(format!("fuuin-symdest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("var")).unwrap();
        fs::create_dir_all(d.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink("../elsewhere", d.join("var/log")).unwrap();
        let names = vec!["var/log/messages".to_string()];
        assert_eq!(first_symlink_in_dest(&d, &names), Some(d.join("var/log")));
        fs::remove_file(d.join("var/log")).unwrap();
        fs::create_dir(d.join("var/log")).unwrap();
        assert_eq!(first_symlink_in_dest(&d, &names), None);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn lastlog_record_moves_to_the_session_uid() {
        let mut data = vec![0u8; 1001 * LASTLOG_SIZE];
        data[1000 * LASTLOG_SIZE..1000 * LASTLOG_SIZE + 4].copy_from_slice(&[7, 7, 7, 7]);
        let mut same = data.clone();
        relocate_lastlog(&mut same, 1000);
        assert_eq!(same, data);
        relocate_lastlog(&mut data, 1002);
        assert_eq!(data.len(), 1003 * LASTLOG_SIZE);
        assert_eq!(
            &data[1002 * LASTLOG_SIZE..1002 * LASTLOG_SIZE + 4],
            &[7, 7, 7, 7]
        );
        assert!(
            data[1000 * LASTLOG_SIZE..1001 * LASTLOG_SIZE]
                .iter()
                .all(|b| *b == 0)
        );
    }

    #[test]
    fn utmp_user_is_patched_in_place() {
        let mut data = vec![0u8; UTMP_SIZE * 3];
        for (i, who) in ["__user__", "", "other"].iter().enumerate() {
            let at = i * UTMP_SIZE + UTMP_USER.start;
            data[at..at + who.len()].copy_from_slice(who.as_bytes());
        }
        let before = data.len();
        patch_utmp_user(&mut data, "laura");
        assert_eq!(data.len(), before);
        let user = |i: usize| {
            let f = &data[i * UTMP_SIZE + UTMP_USER.start..i * UTMP_SIZE + UTMP_USER.end];
            String::from_utf8_lossy(f)
                .trim_end_matches('\0')
                .to_string()
        };
        assert_eq!(user(0), "laura");
        assert_eq!(user(1), "");
        assert_eq!(user(2), "other");
    }

    #[test]
    fn ids_from_passwd() {
        let p = "root:x:0:0::/root:/bin/bash\nlaura:x:1000:1001::/home/laura:/bin/bash\n";
        assert_eq!(lookup_ids(p, "laura"), Some((1000, 1001)));
        assert_eq!(lookup_ids(p, "lau"), None);
    }

    #[test]
    fn merge_and_subst_on_disk() {
        let d = std::env::temp_dir().join(format!("fuuin-merge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("home/__user__/docs")).unwrap();
        fs::create_dir_all(d.join("home/laura/docs")).unwrap();
        fs::write(d.join("home/__user__/.bash_history"), "ls\n").unwrap();
        fs::write(d.join("home/__user__/docs/a.txt"), "a").unwrap();
        fs::write(d.join("home/laura/.bash_history"), "old").unwrap();
        fs::write(d.join("home/laura/.profile"), "keep").unwrap();
        merge_dir(&d.join("home/__user__"), &d.join("home/laura")).unwrap();
        assert!(!d.join("home/__user__").exists());
        assert_eq!(
            fs::read_to_string(d.join("home/laura/.bash_history")).unwrap(),
            "ls\n"
        );
        assert_eq!(
            fs::read_to_string(d.join("home/laura/.profile")).unwrap(),
            "keep"
        );
        assert!(d.join("home/laura/docs/a.txt").exists());

        fs::create_dir_all(d.join("var/log")).unwrap();
        let log = d.join("var/log/messages");
        fs::write(&log, "Mar  2 09:14:22 __host__ cron: x\nbin\0__host__\n").unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(86400 * 90);
        fs::File::options()
            .write(true)
            .open(&log)
            .unwrap()
            .set_modified(old)
            .unwrap();
        fs::write(d.join("var/log/wtmp"), b"__user__ keep").unwrap();
        fs::write(&log, "Mar  2 __host__ sshd: for __user__\n").unwrap();
        fs::File::options()
            .write(true)
            .open(&log)
            .unwrap()
            .set_modified(old)
            .unwrap();
        subst_in_tree(
            &d.join("var/log"),
            &[(PERSONA_HOST_TOKEN, "web-02"), (PERSONA_USER_DIR, "laura")],
        )
        .unwrap();
        let got = fs::read(&log).unwrap();
        assert_eq!(got, b"Mar  2 web-02 sshd: for laura\n");
        assert_eq!(fs::read(d.join("var/log/wtmp")).unwrap(), b"__user__ keep");
        let diff = old.duration_since(fs::metadata(&log).unwrap().modified().unwrap());
        assert!(
            diff.map(|x| x.as_secs() < 2).unwrap_or(true),
            "mtime changed"
        );
        let _ = fs::remove_dir_all(&d);
    }
}
