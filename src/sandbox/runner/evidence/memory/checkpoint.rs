//! Memory checkpoints: pause the guest, write a diff snapshot into the
//! capped snapshot tmpfs, resume, analyse the sparse file, delete it.
//!
//! The login checkpoint turns the kernel pages written during boot into the
//! baseline; every later checkpoint folds the kernel code/rodata pages it
//! saw into [`State`] and compares the whole state with that baseline, so
//! findings are cumulative. A checkpoint that fails is recorded as
//! `skipped` and never ends the session; the guest is resumed on every
//! error path once it may have been paused.

use super::diff::{self, Baseline, Class, Finding, PageCounts, State};
use super::sites::{PatchSites, SitesSummary};
use super::sparse::{self, PAGE};
use super::symbols::{KernelMap, Region};
use crate::cli::MemoryCheck;
use crate::sandbox::runner::evidence::Evidence;
use crate::ui::Look;
use owo_colors::OwoColorize;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// The pause/snapshot/resume calls a checkpoint needs; implemented by
/// Firecracker's API and by test fakes.
pub trait SnapshotApi {
    fn pause(&self) -> io::Result<()>;
    fn resume(&self) -> io::Result<()>;
    /// A Diff snapshot; paths are chroot-relative.
    fn snapshot_diff(&self, mem: &str, state: &str) -> io::Result<()>;
}

/// Guest physical address the kernel image is loaded at. Per architecture:
/// the arm64 Image goes to `DRAM_MEM_START` plus 2 MiB (`text_offset` 0),
/// the x86_64 vmlinux to the `p_paddr` of its first `PT_LOAD` (16 MiB).
pub const IMAGE_LOAD_GPA: u64 = if cfg!(target_arch = "x86_64") {
    0x100_0000
} else {
    0x8020_0000
};
/// Snapshot files as Firecracker sees them inside its chroot.
pub const SNAP_MEM: &str = "/snap/mem";
pub const SNAP_STATE: &str = "/snap/state";
/// The evidence file.
pub const FILE_NAME: &str = "memory.json";
/// Free space the snapshot tmpfs must have before the guest is paused.
pub const HEADROOM_BYTES: u64 = 64 << 20;
/// Most data pages listed per checkpoint.
const MAX_DATA_PAGES: usize = 500;

pub const FINAL_DONE: &str = "done";
pub const FINAL_MISSED: &str = "missed: the guest shut down before the final check";
/// Why a snapshot file the jail could have replaced is not read.
pub const NOT_REGULAR: &str = "snapshot file is not a regular file of the expected size";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DataPage {
    pub symbol: String,
    pub address: String,
}

/// One checkpoint in `memory.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Entry {
    pub t: String,
    pub trigger: String,
    pub pause_ms: u64,
    /// Pages written since the previous checkpoint, by region.
    pub pages: PageCounts,
    /// Kernel code or rodata differs from login (self-patches excepted).
    pub kernel_modified: bool,
    /// Every difference from the login state now (cumulative).
    pub findings: Vec<Finding>,
    /// Kernel code/rodata pages put back: back to their login bytes after
    /// differing at the previous checkpoint or being written since it, or
    /// written since it and holding the same bytes as then (changed and
    /// put back between two checkpoints, even on a page that still differs
    /// from login).
    pub restored: Vec<String>,
    pub data_pages: Vec<DataPage>,
    pub skipped: Option<String>,
    /// For the rail line: self-patch sites (findings may be capped).
    #[serde(skip)]
    pub self_patch_sites: usize,
    /// For the rail line: every difference, cut ones included.
    #[serde(skip)]
    pub changes: usize,
    /// For the rail line: whether a symbol map classified the findings.
    #[serde(skip)]
    pub regions_known: bool,
    /// The guest could not be resumed (after one retry); the runner reports
    /// it loudly and in `meta.json` notes.
    #[serde(skip)]
    pub resume_error: Option<String>,
    /// For the rail line: the trigger of the latest checkpoint whose
    /// snapshot was lost (pages written before it were never analysed).
    #[serde(skip)]
    pub gap_since: Option<String>,
}

/// `memory.json`.
#[derive(Debug, Clone, Serialize)]
pub struct MemoryJson {
    pub mode: String,
    pub symbols: Option<String>,
    pub final_check: String,
    /// A post-login snapshot was lost after the guest was paused: its pages
    /// may never have been analysed.
    pub tracking_gap: bool,
    /// The kernel's own patch sites the self-patch class was checked
    /// against; `null` when they were not found, so a self-patch is only
    /// an instruction pattern.
    pub patch_sites: Option<SitesSummary>,
    /// Why the memory check did not run at all (set before boot).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
    pub checkpoints: Vec<Entry>,
}

impl MemoryJson {
    /// An empty log. `final_check` says "missed" until the final checkpoint
    /// runs, so a session that dies first keeps the truth on disk.
    pub fn new(mode: MemoryCheck) -> MemoryJson {
        MemoryJson {
            mode: mode.to_string(),
            symbols: None,
            final_check: FINAL_MISSED.to_string(),
            tracking_gap: false,
            patch_sites: None,
            skipped: None,
            checkpoints: Vec::new(),
        }
    }

    /// The log of a memory check that was skipped before boot: no
    /// checkpoints, no map, the final check missed for `reason`.
    pub fn skipped(mode: MemoryCheck, reason: &str) -> MemoryJson {
        MemoryJson {
            final_check: format!("missed: {reason}"),
            skipped: Some(reason.to_string()),
            ..MemoryJson::new(mode)
        }
    }

    /// Writes `memory.json` atomically into the evidence folder.
    pub fn write(&self, ev: &Evidence) -> io::Result<()> {
        let mut body = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        body.push(b'\n');
        ev.write_atomic(FILE_NAME, &body)
    }
}

/// Written pages and the bytes of those kept, from one snapshot.
type Diff = (Vec<u64>, BTreeMap<u64, [u8; 4096]>);

/// Finds the written pages (file offsets) of a snapshot memory file.
pub type PageFinder = fn(&File) -> io::Result<Vec<u64>>;

/// The written pages of a sparse diff snapshot: its data extents.
pub fn sparse_pages(f: &File) -> io::Result<Vec<u64>> {
    Ok(sparse::written_pages(&sparse::data_extents(f)?))
}

/// Runs checkpoints against one guest and keeps the cumulative state.
pub struct Checkpointer<'a> {
    api: &'a dyn SnapshotApi,
    finder: PageFinder,
    snap_dir: PathBuf,
    cap_bytes: u64,
    /// Guest RAM size: the exact length of a snapshot memory file.
    ram_bytes: u64,
    /// The Image until the login checkpoint turns it into the baseline.
    /// Guest physical address of `image[0]` (see `image::flatten`).
    image_load_gpa: u64,
    image: Vec<u8>,
    map: Option<KernelMap>,
    /// Where the kernel patches itself (see `sites`).
    sites: Option<PatchSites>,
    baseline: Option<Baseline>,
    /// Why there is no baseline, once the login checkpoint failed.
    no_baseline: Option<String>,
    state: State,
    /// Pages that differed from the baseline at the previous checkpoint.
    differing: BTreeSet<u64>,
    log: MemoryJson,
    /// The latest resume failure not yet taken by the caller.
    resume_error: Option<String>,
    /// Trigger of the latest post-login checkpoint whose snapshot was lost
    /// after the guest was paused (see [`MemoryJson::tracking_gap`]).
    gap: Option<String>,
    /// Called once a diff snapshot was attempted on the paused guest,
    /// before it resumes: the snapshot resets the guest's vsock channel.
    on_snapshot: Option<Box<dyn Fn() + 'a>>,
}

/// The loud message for a guest left paused by a checkpoint.
pub fn resume_failed_message(err: &str) -> String {
    format!(
        "the guest could not be resumed after the memory checkpoint: {err}; \
         the console may be frozen — detach to end the session"
    )
}

/// What one snapshot attempt did.
struct Taken {
    pause_ms: u64,
    /// `Err`: no usable snapshot (the reason becomes `skipped`).
    snapshot: Result<(), String>,
    /// A resume that failed twice; reported apart from the analysis.
    resume_error: Option<String>,
    /// The guest was paused and the snapshot then failed, for any reason
    /// (running out of space while writing included): Firecracker may have
    /// written part of the diff and reset its dirty tracking anyway. A
    /// guest that fills the snapshot space on purpose must not make later
    /// checkpoints look gap-free.
    lost: bool,
}

impl<'a> Checkpointer<'a> {
    /// `snap_dir` is the host path of `<chroot>/snap`; `cap_bytes` its size;
    /// `ram_bytes` the guest RAM size; `image` the kernel image as guest
    /// RAM holds it and the guest physical address of its first byte.
    pub fn new(
        api: &'a dyn SnapshotApi,
        snap_dir: PathBuf,
        cap_bytes: u64,
        ram_bytes: u64,
        image: (u64, Vec<u8>),
        map: Option<KernelMap>,
        mode: MemoryCheck,
    ) -> Checkpointer<'a> {
        let (image_load_gpa, image) = image;
        Checkpointer {
            api,
            finder: sparse_pages,
            snap_dir,
            cap_bytes,
            ram_bytes,
            image_load_gpa,
            image,
            map,
            sites: None,
            baseline: None,
            no_baseline: None,
            state: State::default(),
            differing: BTreeSet::new(),
            log: MemoryJson::new(mode),
            resume_error: None,
            gap: None,
            on_snapshot: None,
        }
    }

    /// Sets what to call after each attempted snapshot (see `on_snapshot`).
    pub fn set_on_snapshot(&mut self, f: Box<dyn Fn() + 'a>) {
        self.on_snapshot = Some(f);
    }

    /// Replaces how written pages are found (tests on filesystems that do
    /// not keep small files sparse).
    #[cfg(test)]
    fn with_page_finder(mut self, finder: PageFinder) -> Self {
        self.finder = finder;
        self
    }

    /// A resume failure since the last call, for the caller (runner or
    /// console hooks) to show and record; `None` when the guest runs.
    pub fn take_resume_error(&mut self) -> Option<String> {
        self.resume_error.take()
    }

    /// The log so far, as `memory.json` writes it.
    pub fn log(&self) -> &MemoryJson {
        &self.log
    }

    /// The kernel's patch sites (`None`: not found; self-patches are then
    /// judged by their shape alone, and `memory.json` says so).
    pub fn set_patch_sites(&mut self, sites: Option<PatchSites>) {
        self.log.patch_sites = sites.as_ref().map(PatchSites::summary);
        self.sites = sites;
    }

    /// The symbol map's identity for `memory.json` (`None`: no map).
    pub fn set_symbols(&mut self, symbols: Option<String>) {
        self.log.symbols = symbols;
    }

    pub fn set_final_check(&mut self, s: &str) {
        self.log.final_check = s.to_string();
    }

    fn cap_mb(&self) -> u64 {
        self.cap_bytes >> 20
    }

    fn no_space(&self) -> String {
        format!("not enough session memory ({} MB)", self.cap_mb())
    }

    /// Physical span of the pages read into memory: the kernel image's
    /// regions with a map, else the whole Image.
    fn kernel_span(&self, image_len: u64) -> (u64, u64) {
        match &self.map {
            Some(m) => m.kernel_bounds(),
            None => (
                self.image_load_gpa,
                self.image_load_gpa + image_len.max(1).div_ceil(PAGE) * PAGE - 1,
            ),
        }
    }

    /// Space check, pause, diff snapshot, resume (if `resume`, and always
    /// after an error). A resume that fails is retried once.
    fn snapshot(&self, resume: bool) -> Taken {
        let early = |r: String| Taken {
            pause_ms: 0,
            snapshot: Err(r),
            resume_error: None,
            lost: false,
        };
        match free_bytes(&self.snap_dir) {
            Ok(free) if free >= HEADROOM_BYTES => {}
            Ok(_) => return early(self.no_space()),
            Err(e) => return early(format!("snapshot space unavailable: {e}")),
        }
        let start = Instant::now();
        let mut lost = false;
        let snapshot = match self.api.pause() {
            Err(e) => Err(format!("could not pause the guest: {e}")),
            Ok(()) => {
                let r = self.api.snapshot_diff(SNAP_MEM, SNAP_STATE).map_err(|e| {
                    lost = true;
                    self.snapshot_error(&e)
                });
                // Still paused: the guest cannot reconnect before this.
                if let Some(f) = &self.on_snapshot {
                    f();
                }
                r
            }
        };
        let resume_error = if resume || snapshot.is_err() {
            self.api
                .resume()
                .or_else(|_| self.api.resume())
                .err()
                .map(|e| e.to_string())
        } else {
            None
        };
        Taken {
            pause_ms: start.elapsed().as_millis() as u64,
            snapshot,
            resume_error,
            lost,
        }
    }

    fn snapshot_error(&self, e: &io::Error) -> String {
        if is_no_space(e) {
            self.no_space()
        } else {
            format!("snapshot failed: {e}")
        }
    }

    fn remove_files(&self) {
        for name in ["mem", "state"] {
            let _ = std::fs::remove_file(self.snap_dir.join(name));
        }
    }

    /// The written pages of the snapshot, and the bytes of those `keep`
    /// selects. Reads page by page; never the whole file.
    fn read_diff(&self, keep: impl Fn(u64) -> bool) -> Result<Diff, String> {
        let f = open_snapshot(&self.snap_dir.join("mem"), self.ram_bytes)?;
        // No size check here: Firecracker has already reset its dirty
        // tracking, so a snapshot that was written is always analysed. A
        // diff too big for the cap fails earlier, inside the snapshot.
        let offsets = (self.finder)(&f).map_err(|e| format!("could not read the snapshot: {e}"))?;
        let gpas: Vec<u64> = offsets.into_iter().map(sparse::gpa_of).collect();
        let mut pages = BTreeMap::new();
        for &g in gpas.iter().filter(|g| keep(**g)) {
            let off = sparse::offset_of(g).ok_or_else(|| {
                format!("could not read the snapshot: page {g:#x} is outside guest RAM")
            })?;
            let p = sparse::read_page(&f, off)
                .map_err(|e| format!("could not read the snapshot: {e}"))?;
            pages.insert(g, p);
        }
        Ok((gpas, pages))
    }

    fn entry(&self, trigger: &str, now: i64, pause_ms: u64) -> Entry {
        Entry {
            t: crate::clock::rfc3339_utc(now),
            trigger: trigger.to_string(),
            pause_ms,
            pages: PageCounts::default(),
            kernel_modified: false,
            findings: Vec::new(),
            restored: Vec::new(),
            data_pages: Vec::new(),
            skipped: None,
            self_patch_sites: 0,
            changes: 0,
            regions_known: self.map.is_some(),
            resume_error: None,
            gap_since: None,
        }
    }

    /// A new entry for `taken`, its resume failure kept for the caller.
    fn taken_entry(&mut self, trigger: &str, now: i64, taken: &Taken) -> Entry {
        let mut e = self.entry(trigger, now, taken.pause_ms);
        if let Some(r) = &taken.resume_error {
            e.resume_error = Some(r.clone());
            self.resume_error = Some(r.clone());
        }
        e
    }

    fn record(&mut self, e: Entry) -> Entry {
        self.log.checkpoints.push(e.clone());
        e
    }

    /// The login reset: the kernel pages written during boot become the
    /// baseline (with the Image for every other page).
    pub fn login(&mut self, now: i64) -> Entry {
        let taken = self.snapshot(true);
        let mut e = self.taken_entry("login", now, &taken);
        let span = self.kernel_span(self.image.len() as u64);
        let read = match taken.snapshot {
            Ok(()) => self.read_diff(|g| g >= span.0 && g <= span.1),
            Err(r) => Err(r),
        };
        self.remove_files();
        match read {
            Ok((gpas, login_pages)) => {
                e.pages = diff::count_pages(&gpas, self.map.as_ref());
                let image = std::mem::take(&mut self.image);
                self.baseline = Some(Baseline::from_image_and_login(
                    &image,
                    self.image_load_gpa,
                    &login_pages,
                    self.map.as_ref(),
                ));
            }
            Err(r) => {
                self.no_baseline = Some(r.clone());
                e.skipped = Some(r);
            }
        }
        self.record(e)
    }

    /// One checkpoint: `trigger` is `interval`, `detach`, `shutdown` (a
    /// typed shutdown command) or `guest_shutdown` (the guest helper's
    /// request from init's shutdown path);
    /// `resume: false` leaves the guest paused (detach).
    pub fn checkpoint(&mut self, trigger: &str, now: i64, resume: bool) -> Entry {
        if self.baseline.is_none() {
            let mut e = self.entry(trigger, now, 0);
            e.skipped = Some(match &self.no_baseline {
                Some(r) => format!("no login baseline ({r})"),
                None => "no login baseline (the guest never reached its login)".to_string(),
            });
            return self.record(e);
        }
        let taken = self.snapshot(resume);
        let mut e = self.taken_entry(trigger, now, &taken);
        // Lost: the guest was paused and nothing was analysed, while
        // Firecracker may have reset its dirty tracking (a confirmed lack
        // of space excepted).
        let mut lost = taken.lost;
        let read = match taken.snapshot {
            Ok(()) => {
                let base = self.baseline.as_ref().expect("checked above");
                let r = self.read_diff(|g| base.page(g).is_some());
                lost = r.is_err();
                r
            }
            Err(r) => Err(r),
        };
        self.remove_files();
        let (gpas, kernel_pages) = match read {
            Ok(v) => v,
            Err(r) => {
                if lost {
                    self.gap = Some(trigger.to_string());
                    self.log.tracking_gap = true;
                }
                e.skipped = Some(r);
                return self.record(e);
            }
        };
        e.gap_since = self.gap.clone();
        let map = self.map.as_ref();
        e.pages = diff::count_pages(&gpas, map);
        if let Some(m) = map {
            e.data_pages = gpas
                .iter()
                .filter(|g| matches!(m.region(**g), Region::Data | Region::Bss))
                .take(MAX_DATA_PAGES)
                .map(|&g| DataPage {
                    symbol: m.describe(g),
                    address: diff::address(g, map),
                })
                .collect();
        }
        let written: BTreeSet<u64> = kernel_pages.keys().copied().collect();
        // Rewritten: written since the previous checkpoint yet holding the
        // bytes it held then. The kernel writes its text only to patch it,
        // so such a page was changed and put back, even when a lasting
        // change elsewhere on it still differs from login.
        let base = self.baseline.as_ref().expect("checked above");
        let rewritten: BTreeSet<u64> = kernel_pages
            .iter()
            .filter(|(g, p)| self.state.pages.get(*g).or_else(|| base.page(**g)) == Some(*p))
            .map(|(g, _)| *g)
            .collect();
        self.state.pages.extend(kernel_pages);
        let r = diff::compare(base, &self.state, map, self.sites.as_ref());
        let now_differing: BTreeSet<u64> = self
            .state
            .pages
            .iter()
            .filter(|(g, cur)| base.page(**g).is_some_and(|b| b != *cur))
            .map(|(g, _)| *g)
            .collect();
        // Restored: back to the login bytes now, and either differing at
        // the previous checkpoint or written since it. The second case is a
        // patch made and undone between two checkpoints: the comparison
        // alone never sees it, but the page was dirtied and holds its login
        // bytes again, so kernel text was written and put back. A rewritten
        // page is the same trace on a page that still differs from login
        // for another reason (a lasting self-patch, say).
        let back: BTreeSet<u64> = self
            .differing
            .union(&written)
            .filter(|g| !now_differing.contains(g))
            .copied()
            .collect();
        e.restored = back
            .union(&rewritten)
            .map(|&g| diff::address(g, map))
            .collect();
        self.differing = now_differing;
        e.kernel_modified = r.any_modified;
        e.self_patch_sites = r.self_patch_sites;
        e.changes = r.total;
        e.findings = r.findings;
        self.record(e)
    }

    /// The detach checkpoint (the guest stays paused). `final_check` is
    /// `done` only when it was analysed, else `missed: <why it was skipped>`.
    pub fn final_checkpoint(&mut self, now: i64) -> Entry {
        let e = self.checkpoint("detach", now, false);
        match &e.skipped {
            None => self.set_final_check(FINAL_DONE),
            Some(r) => self.set_final_check(&format!("missed: {r}")),
        }
        e
    }
}

fn is_no_space(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::ENOSPC) || e.to_string().contains("No space left on device")
}

/// Opens the snapshot memory file, which lives in a folder the jailed
/// Firecracker owns: never through a symlink, never blocking on a FIFO, and
/// only a regular file exactly `ram_bytes` long. The returned file reads
/// blocking again.
pub fn open_snapshot(path: &std::path::Path, ram_bytes: u64) -> Result<File, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                NOT_REGULAR.to_string()
            } else {
                format!("could not open the snapshot: {e}")
            }
        })?;
    let meta = f
        .metadata()
        .map_err(|e| format!("could not open the snapshot: {e}"))?;
    if !meta.is_file() || meta.len() != ram_bytes {
        return Err(NOT_REGULAR.to_string());
    }
    let fd = f.as_raw_fd();
    // SAFETY: fcntl on a descriptor this function owns; no memory is passed.
    let cleared = unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        flags >= 0 && libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) == 0
    };
    if !cleared {
        return Err(format!(
            "could not open the snapshot: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(f)
}

/// Bytes free in the filesystem holding `dir`.
#[allow(clippy::useless_conversion)] // the field types differ by platform
fn free_bytes(dir: &std::path::Path) -> io::Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).map_err(io::Error::other)?;
    // SAFETY: statvfs fills the zeroed struct we pass; the path is a valid C string.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(u64::from(st.f_bavail).saturating_mul(u64::from(st.f_frsize)))
}

/// `48523` → `48,523`.
fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{} {}", thousands(n), if n == 1 { one } else { many })
}

#[derive(Clone, Copy, PartialEq)]
enum Tone {
    Ok,
    Warn,
    Fail,
}

/// The rail line for a checkpoint: green when the kernel is unchanged,
/// yellow for self-patches, a skip or an unclassified change, red when
/// kernel code or rodata was modified.
pub fn rail_line(entry: &Entry, look: Look) -> String {
    let (tone, text) = if let Some(r) = &entry.skipped {
        return skipped_line(r, look);
    } else if !entry.regions_known && entry.changes > 0 {
        (
            Tone::Warn,
            format!(
                "Memory check: {} in the kernel image span (no symbol map; regions unknown)",
                plural(entry.changes as u64, "change", "changes")
            ),
        )
    } else if entry.kernel_modified {
        let first = entry
            .findings
            .iter()
            .find(|f| f.class == Class::Modified && !f.address.is_empty());
        let text = match first {
            Some(f) => format!(
                "Memory check: {} modified at {}+{:#x} ({})",
                if f.region == Region::Rodata {
                    "kernel read-only data"
                } else {
                    "kernel code"
                },
                f.symbol,
                f.offset,
                plural(f.length, "byte", "bytes")
            ),
            None => format!(
                "Memory check: kernel code modified ({})",
                plural(entry.changes as u64, "change", "changes")
            ),
        };
        (Tone::Fail, text)
    } else if entry.self_patch_sites > 0 {
        let at = entry
            .findings
            .iter()
            .find(|f| f.class == Class::SelfPatch && !f.address.is_empty())
            .map(|f| format!(" at {}+{:#x}", f.symbol, f.offset))
            .unwrap_or_default();
        (
            Tone::Warn,
            format!(
                "Memory check: kernel self-patch{at} ({})",
                plural(entry.self_patch_sites as u64, "site", "sites")
            ),
        )
    } else if let Some(since) = &entry.gap_since {
        (
            Tone::Warn,
            format!(
                "Memory check: kernel unchanged since {since} · an earlier snapshot was lost · {} written (user space)",
                plural(entry.pages.other, "page", "pages")
            ),
        )
    } else {
        (
            Tone::Ok,
            format!(
                "Memory check  kernel unchanged · {} written (user space)",
                plural(entry.pages.other, "page", "pages")
            ),
        )
    };
    render(look, tone, text)
}

/// The yellow `Memory check skipped: <reason>` line.
pub fn skipped_line(reason: &str, look: Look) -> String {
    render(look, Tone::Warn, format!("Memory check skipped: {reason}"))
}

fn render(look: Look, tone: Tone, text: String) -> String {
    match (look, tone) {
        (Look::Plain, Tone::Ok) => format!("[ok] {text}"),
        (Look::Plain, Tone::Warn) => format!("[warn] {text}"),
        (Look::Plain, Tone::Fail) => format!("[fail] {text}"),
        (Look::Styled, Tone::Ok) => format!("{} {}", "✔".green(), text.green()),
        (Look::Styled, Tone::Warn) => format!("{} {}", "⚠".yellow(), text.yellow()),
        (Look::Styled, Tone::Fail) => format!("{}", format!("■ {text}").red()),
        (Look::Rail, Tone::Ok) => {
            let (label, detail) = text.split_once("  ").unwrap_or((&text, ""));
            format!(
                "{}  {} {label}  {}",
                "│".dimmed(),
                "✓".green(),
                detail.dimmed()
            )
        }
        (Look::Rail, Tone::Warn) => crate::ui::rail::warn(&text),
        (Look::Rail, Tone::Fail) => format!("{}  {}", "│".dimmed(), format!("■ {text}").red()),
    }
}

/// The console hooks of a memory check: the login checkpoint when the
/// guest reaches its login line, `interval` checkpoints, and a `shutdown`
/// checkpoint just before a typed shutdown command reaches the guest.
/// Every checkpoint rewrites `memory.json`. The bridge is in raw mode, so
/// lines come back with `\r\n` ends; notes for `meta.json` are kept for
/// [`MemoryHooks::finish`].
pub struct MemoryHooks<'c, 'a> {
    cp: &'c mut Checkpointer<'a>,
    ev: &'c Evidence,
    /// The `every=N` interval the analyst asked for.
    every: Option<Duration>,
    /// Time to the next `interval` checkpoint: `every` less a random
    /// jitter, drawn again whenever the console restarts its interval.
    interval: Option<Duration>,
    look: Look,
    clock: fn() -> i64,
    random: fn() -> u64,
    shutdown_checked: bool,
    /// When the standing shutdown checkpoint ended, if the guest asked
    /// for it (`guest_shutdown`).
    guest_shutdown_at: Option<i64>,
    notes: Vec<String>,
}

/// Longest Firecracker may keep running after the guest's own
/// `guest_shutdown` checkpoint for that checkpoint to stand as the final
/// check: init's 25 s bound on the flush, plus unmount and reboot. The
/// guest chose when to ask, so a guest that runs on past it could change
/// the kernel unseen.
pub const GUEST_SHUTDOWN_GRACE_S: i64 = 30;

/// Most an `interval` checkpoint comes early, in percent of the interval.
/// A fixed period lets a guest that saw one checkpoint (its helper's vsock
/// channel resets, its clock jumps) undo a kernel patch just before the
/// next and redo it just after. With up to 20 % drawn at random each time
/// it cannot know when the next one comes within that window; checkpoints
/// still never come later than `every=N` promises.
pub const JITTER_PERCENT: u32 = 20;

/// `every` shortened by up to [`JITTER_PERCENT`], scaled by `r` (uniform
/// over `u64`).
pub fn jittered(every: Duration, r: u64) -> Duration {
    let max = every.as_nanos() * u128::from(JITTER_PERCENT) / 100;
    let early = (max * u128::from(r)) >> 64;
    every.saturating_sub(Duration::from_nanos(
        u64::try_from(early).unwrap_or(u64::MAX),
    ))
}

/// What the hooks leave for the runner once the console has ended.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HooksOutcome {
    /// A `shutdown` checkpoint ran and the guest saw no Enter or tick
    /// after it (`final_check` is `done`).
    pub shutdown_checked: bool,
    /// When that checkpoint ended (unix seconds), if it was the guest's
    /// own `guest_shutdown` (not a typed shutdown).
    pub guest_shutdown_at: Option<i64>,
    /// Notes for `meta.json`.
    pub notes: Vec<String>,
}

impl HooksOutcome {
    /// For a guest whose Firecracker exited by itself, seen gone at
    /// `exited_at` (unix seconds): `None` when the shutdown checkpoint
    /// stands as the final check (a typed shutdown's always does; the
    /// guest's own only when Firecracker exited within
    /// [`GUEST_SHUTDOWN_GRACE_S`] of it), else how many seconds the guest
    /// ran past its `guest_shutdown` checkpoint.
    pub fn overran_guest_shutdown(&self, exited_at: i64) -> Option<i64> {
        let at = self.guest_shutdown_at.filter(|_| self.shutdown_checked)?;
        let ran = exited_at.saturating_sub(at);
        (ran > GUEST_SHUTDOWN_GRACE_S).then_some(ran)
    }
}

impl<'c, 'a> MemoryHooks<'c, 'a> {
    /// `interval`: time between `interval` checkpoints (`None`: none).
    pub fn new(
        cp: &'c mut Checkpointer<'a>,
        ev: &'c Evidence,
        interval: Option<Duration>,
        look: Look,
    ) -> MemoryHooks<'c, 'a> {
        let random: fn() -> u64 = crate::persona::random_u64;
        MemoryHooks {
            cp,
            ev,
            every: interval,
            interval: interval.map(|d| jittered(d, random())),
            look,
            clock: crate::clock::now_secs,
            random,
            shutdown_checked: false,
            guest_shutdown_at: None,
            notes: Vec::new(),
        }
    }

    /// The interval of a memory-check mode: `every=N` is N minutes.
    pub fn interval_of(mode: MemoryCheck) -> Option<Duration> {
        match mode {
            MemoryCheck::Every(n) => Some(Duration::from_secs(u64::from(n) * 60)),
            MemoryCheck::Off | MemoryCheck::End => None,
        }
    }

    /// Draws the time to the next `interval` checkpoint. Called wherever
    /// the console restarts its interval (login, a tick, a shutdown
    /// checkpoint), since it reads [`ConsoleHooks::interval`] against the
    /// time of that restart.
    ///
    /// [`ConsoleHooks::interval`]: crate::sandbox::runner::console::ConsoleHooks::interval
    fn redraw_interval(&mut self) {
        self.interval = self.every.map(|d| jittered(d, (self.random)()));
    }

    /// See [`Checkpointer::set_on_snapshot`].
    pub fn set_on_snapshot(&mut self, f: Box<dyn Fn() + 'a>) {
        self.cp.set_on_snapshot(f);
    }

    /// Ends the hooks, giving the checkpointer back to the runner.
    pub fn finish(self) -> HooksOutcome {
        HooksOutcome {
            shutdown_checked: self.shutdown_checked,
            guest_shutdown_at: self.guest_shutdown_at.filter(|_| self.shutdown_checked),
            notes: self.notes,
        }
    }

    /// A shutdown checkpoint's "done" is provisional: the guest is still
    /// running at the next Enter or tick (a `shutdown -c`, a failed `sudo
    /// reboot`), so the final check is missed again until a later one.
    fn revoke_shutdown_check(&mut self) {
        self.guest_shutdown_at = None;
        if std::mem::take(&mut self.shutdown_checked) {
            self.cp.set_final_check(FINAL_MISSED);
            self.write_log();
        }
    }

    fn write_log(&mut self) {
        if let Err(e) = self.cp.log().write(self.ev) {
            self.notes.push(format!("could not write memory.json: {e}"));
        }
    }

    /// After a checkpoint: `memory.json`, then the entry's line (if
    /// `show`) and a resume failure, as raw-mode text.
    fn after(&mut self, e: &Entry, show: bool) -> Vec<u8> {
        let mut out = String::new();
        if show {
            out.push_str(&rail_line(e, self.look));
            out.push('\n');
        }
        if let Some(err) = self.cp.take_resume_error() {
            let msg = resume_failed_message(&crate::ui::report::sanitize(&err));
            out.push_str(&error_text(self.look, &msg, RESUME_HINT));
            out.push('\n');
            self.notes.push(msg);
        }
        self.write_log();
        out.replace('\n', "\r\n").into_bytes()
    }
}

impl MemoryHooks<'_, '_> {
    /// A checkpoint just before the guest goes down (`trigger` is
    /// `shutdown` or `guest_shutdown`): `final_check` is `done` unless it
    /// was skipped, provisionally (see `revoke_shutdown_check`). Returns
    /// the rail text and the entry.
    fn shutdown_checkpoint(&mut self, trigger: &str) -> (Vec<u8>, Entry) {
        let e = self.cp.checkpoint(trigger, (self.clock)(), true);
        match &e.skipped {
            None => self.cp.set_final_check(FINAL_DONE),
            Some(r) => self.cp.set_final_check(&format!("missed: {r}")),
        }
        self.shutdown_checked = true;
        // The console restarts its interval after this checkpoint.
        self.redraw_interval();
        // Timed when the checkpoint ends: the guest runs on from there.
        self.guest_shutdown_at = (trigger == "guest_shutdown").then(|| (self.clock)());
        (self.after(&e, true), e)
    }

    /// The guest helper's shutdown request (init's shutdown path): a
    /// `guest_shutdown` checkpoint, as for a typed shutdown, unless a
    /// shutdown checkpoint already covers it (one was analysed and no Enter
    /// or tick came since). Returns the rail text and, for
    /// `guest.json.shutdown.checkpoint`, `done` or `skipped: <why>`.
    pub fn guest_shutdown(&mut self) -> (Vec<u8>, String) {
        if self.shutdown_checked && self.cp.log().final_check == FINAL_DONE {
            return (
                Vec::new(),
                crate::sandbox::runner::evidence::guest::hooks::CHECKPOINT_ALREADY_TAKEN.into(),
            );
        }
        let (out, e) = self.shutdown_checkpoint("guest_shutdown");
        let result = match e.skipped {
            None => "done".to_string(),
            Some(r) => format!("skipped: {r}"),
        };
        (out, result)
    }
}

/// What to do after a failed resume, under its red message.
pub const RESUME_HINT: &str = "The memory check goes on; the evidence so far is kept.";

/// A red error panel's text in `look`, as `error_panel` prints it.
fn error_text(look: Look, msg: &str, hint: &str) -> String {
    match look {
        Look::Rail => crate::ui::rail::error(msg, hint),
        Look::Plain => crate::ui::render_error_panel(true, msg, hint),
        Look::Styled => crate::ui::render_error_panel(false, msg, hint),
    }
}

impl crate::sandbox::runner::console::ConsoleHooks for MemoryHooks<'_, '_> {
    fn interval(&self) -> Option<Duration> {
        self.interval
    }

    /// The login checkpoint; a line only when it was skipped.
    fn on_login(&mut self) -> Vec<u8> {
        let e = self.cp.login((self.clock)());
        self.redraw_interval();
        self.after(&e, e.skipped.is_some())
    }

    fn on_tick(&mut self, _now: Instant) -> Vec<u8> {
        self.revoke_shutdown_check();
        let e = self.cp.checkpoint("interval", (self.clock)(), true);
        self.redraw_interval();
        self.after(&e, true)
    }

    fn on_enter(&mut self) -> Vec<u8> {
        self.revoke_shutdown_check();
        Vec::new()
    }

    fn on_shutdown_command(&mut self) -> Vec<u8> {
        self.shutdown_checkpoint("shutdown").0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::MemoryCheck;
    use crate::sandbox::runner::evidence::memory::symbols::KernelMap;
    use std::cell::{Cell, RefCell};
    use std::io;
    use std::os::unix::fs::FileExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};

    /// The kernel image is at this host's load address (`LOAD`): code
    /// `LOAD..+0x4000`, rodata `+0x4000..+0x6000`, data `+0x6000..+0x7000`,
    /// bss `+0x7000..+0x8000`, so the fixtures hold on either architecture.
    fn map_text() -> String {
        format!(
            "# iomem\n\
{ram:08x}-{ram_end:08x} : System RAM\n\
  {c0:08x}-{c1:08x} : Kernel code\n\
  {r0:08x}-{r1:08x} : Kernel rodata\n\
  {d0:08x}-{d1:08x} : Kernel data\n\
  {b0:08x}-{b1:08x} : Kernel bss\n\
# kallsyms\n\
{va:016x} T _text\n\
{va:016x} T _stext\n\
{foo:016x} t foo\n\
{bar:016x} T bar\n",
            ram = sparse::GPA_BASE,
            ram_end = LOAD - 1,
            c0 = LOAD,
            c1 = LOAD + 0x3fff,
            r0 = LOAD + 0x4000,
            r1 = LOAD + 0x5fff,
            d0 = LOAD + 0x6000,
            d1 = LOAD + 0x6fff,
            b0 = LOAD + 0x7000,
            b1 = LOAD + 0x7fff,
            va = VA,
            foo = VA + 0x30,
            bar = VA + 0x1000,
        )
    }

    const LOAD: u64 = IMAGE_LOAD_GPA;
    const VA: u64 = 0xffff_8000_0801_0000;
    const MIB: u64 = 1 << 20;
    /// Guest RAM of the fake: through 4 MiB past 0x8000_0000, the addresses
    /// the fixtures use, whatever the host's layout puts before it (the
    /// snapshot file is sparse, so the size costs nothing).
    const RAM: u64 = file_offset(0x8000_0000) + 4 * MIB;

    /// Memory file offset of a fixture address on this host.
    const fn file_offset(gpa: u64) -> u64 {
        match sparse::HOST {
            sparse::Arch::Aarch64 => gpa - 0x8000_0000,
            sparse::Arch::X86_64 => gpa,
        }
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Stage {
        Pause,
        Snapshot,
        Resume,
    }

    /// What a hostile jail leaves at `mem` instead of the snapshot.
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Plant {
        Fifo,
        /// A symlink to a regular file of the right size.
        Symlink,
        /// A regular file one page short.
        Short,
    }

    /// Stands in for Firecracker: each diff writes the queued pages into a
    /// sparse `mem` file of guest-RAM size in the snapshot folder.
    struct FakeApi {
        dir: PathBuf,
        next: RefCell<Vec<(u64, Vec<u8>)>>,
        /// The stage that fails, and how many more times it does.
        fail: Cell<Option<(Stage, u32)>>,
        /// Space in the fake's snapshot tmpfs: a diff writing more fails
        /// with ENOSPC, as Firecracker does on a full tmpfs.
        space: Cell<Option<u64>>,
        /// Replaces the next `mem` written.
        plant: Cell<Option<Plant>>,
        calls: RefCell<Vec<Stage>>,
    }

    impl FakeApi {
        fn queue(&self, gpa: u64, bytes: Vec<u8>) {
            self.next.borrow_mut().push((gpa, bytes));
        }
        fn calls(&self) -> Vec<Stage> {
            self.calls.take()
        }
        fn fail(&self, s: Stage, times: u32) {
            self.fail.set(Some((s, times)));
        }
        fn step(&self, s: Stage) -> io::Result<()> {
            self.calls.borrow_mut().push(s);
            if let Some((f, n)) = self.fail.get()
                && f == s
            {
                self.fail.set((n > 1).then_some((f, n - 1)));
                return Err(io::Error::other(format!("{s:?} failed")));
            }
            Ok(())
        }
    }

    impl SnapshotApi for FakeApi {
        fn pause(&self) -> io::Result<()> {
            self.step(Stage::Pause)
        }
        fn resume(&self) -> io::Result<()> {
            self.step(Stage::Resume)
        }
        fn snapshot_diff(&self, mem: &str, state: &str) -> io::Result<()> {
            assert_eq!((mem, state), ("/snap/mem", "/snap/state"));
            let writes = self.next.take();
            self.step(Stage::Snapshot)?;
            let f = std::fs::File::create(self.dir.join("mem"))?;
            f.set_len(RAM)?;
            let mut used = 0u64;
            for (gpa, bytes) in writes {
                used += bytes.len() as u64;
                if self.space.get().is_some_and(|cap| used > cap) {
                    return Err(io::Error::from_raw_os_error(libc::ENOSPC));
                }
                f.write_all_at(&bytes, file_offset(gpa))?;
            }
            f.sync_all()?;
            drop(f);
            let mem = self.dir.join("mem");
            match self.plant.take() {
                None => {}
                Some(Plant::Fifo) => {
                    std::fs::remove_file(&mem)?;
                    let c = std::ffi::CString::new(mem.to_str().unwrap()).unwrap();
                    // SAFETY: a valid C string path; mkfifo touches nothing else.
                    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
                }
                Some(Plant::Symlink) => {
                    let target = self.dir.join("elsewhere");
                    std::fs::rename(&mem, &target)?;
                    std::os::unix::fs::symlink(&target, &mem)?;
                }
                Some(Plant::Short) => {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(&mem)?
                        .set_len(RAM - 4096)?;
                }
            }
            std::fs::write(self.dir.join("state"), b"state")
        }
    }

    static N: AtomicU32 = AtomicU32::new(0);

    fn fake() -> FakeApi {
        let dir = std::env::temp_dir().join(format!(
            "fuuin-ckpt-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        FakeApi {
            dir,
            next: RefCell::new(Vec::new()),
            fail: Cell::new(None),
            space: Cell::new(None),
            plant: Cell::new(None),
            calls: RefCell::new(Vec::new()),
        }
    }

    /// Page `n` of the Image is filled with byte `n + 1`.
    fn image() -> Vec<u8> {
        (0..6 * 4096).map(|i| (i / 4096) as u8 + 1).collect()
    }

    fn map() -> Option<KernelMap> {
        Some(KernelMap::parse(&map_text()).unwrap())
    }

    /// Linux keeps the fake's file sparse, so the real walk is tested
    /// there; APFS reports small files as all data, so elsewhere the fake's
    /// pages (never all zero) are found by their content.
    #[cfg(target_os = "linux")]
    const FINDER: PageFinder = sparse_pages;
    #[cfg(not(target_os = "linux"))]
    const FINDER: PageFinder = nonzero_pages;

    #[cfg_attr(target_os = "linux", allow(dead_code))]
    fn nonzero_pages(f: &std::fs::File) -> io::Result<Vec<u64>> {
        let len = f.metadata()?.len();
        let mut out = Vec::new();
        let mut off = 0;
        while off < len {
            if crate::sandbox::runner::evidence::memory::sparse::read_page(f, off)?
                .iter()
                .any(|b| *b != 0)
            {
                out.push(off);
            }
            off += 4096;
        }
        Ok(out)
    }

    fn with(api: &FakeApi, cap: u64, img: Vec<u8>, map: Option<KernelMap>) -> Checkpointer<'_> {
        Checkpointer::new(
            api,
            api.dir.clone(),
            cap,
            RAM,
            (LOAD, img),
            map,
            MemoryCheck::End,
        )
        .with_page_finder(FINDER)
    }

    fn cp(api: &FakeApi, cap: u64) -> Checkpointer<'_> {
        with(api, cap, image(), map())
    }

    fn no_snapshot_files(dir: &Path) {
        assert!(!dir.join("mem").exists(), "mem left behind");
        assert!(!dir.join("state").exists(), "state left behind");
    }

    #[test]
    fn memory_hooks_checkpoint_write_json_and_flag_shutdown() {
        use crate::sandbox::runner::console::ConsoleHooks;
        use crate::sandbox::runner::evidence::EvidenceSpec;
        let api = fake();
        let base = api.dir.join("ev");
        let ev = Evidence::create(&EvidenceSpec {
            dir: base.clone(),
            name: "fuuin_x_2026-11-21_10-00-00".into(),
            owner: None,
        })
        .unwrap();
        let mut c = cp(&api, 64 * MIB);
        let read = |ev: &Evidence| -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(ev.dir().join(FILE_NAME)).unwrap()).unwrap()
        };
        {
            let mut h = MemoryHooks::new(&mut c, &ev, Some(Duration::from_secs(60)), Look::Plain);
            h.clock = || 1_700_000_000;
            let i = h.interval().unwrap();
            assert!(
                i > Duration::from_secs(47) && i <= Duration::from_secs(60),
                "{i:?}"
            );
            // A clean login shows nothing.
            assert!(h.on_login().is_empty());
            assert_eq!(read(&ev)["checkpoints"][0]["trigger"], "login");
            let tick = String::from_utf8(h.on_tick(Instant::now())).unwrap();
            assert!(
                tick.starts_with("[ok] Memory check  kernel unchanged"),
                "{tick:?}"
            );
            assert!(tick.ends_with("\r\n"), "{tick:?}");
            // A resume that fails twice is a red line and a note.
            api.fail(Stage::Resume, 2);
            let shut = String::from_utf8(h.on_shutdown_command()).unwrap();
            assert!(shut.starts_with("[ok] Memory check"), "{shut:?}");
            assert!(
                shut.contains("\r\nerror: the guest could not be resumed"),
                "{shut:?}"
            );
            assert!(!shut.replace("\r\n", "").contains('\n'), "{shut:?}");
            let out = h.finish();
            assert!(out.shutdown_checked);
            assert_eq!(out.notes.len(), 1);
            assert!(out.notes[0].starts_with("the guest could not be resumed"));
        }
        let j = read(&ev);
        assert_eq!(j["final_check"], FINAL_DONE);
        assert_eq!(j["checkpoints"][1]["trigger"], "interval");
        assert_eq!(j["checkpoints"][2]["trigger"], "shutdown");
        // The checkpointer is the runner's again.
        assert_eq!(c.log().checkpoints.len(), 3);
        assert_eq!(
            MemoryHooks::interval_of(MemoryCheck::Every(5)),
            Some(Duration::from_secs(300))
        );
        assert_eq!(MemoryHooks::interval_of(MemoryCheck::End), None);
        // Each restart of the interval draws a new jitter.
        {
            let mut h = MemoryHooks::new(&mut c, &ev, Some(Duration::from_secs(100)), Look::Plain);
            h.clock = || 1_700_000_000;
            h.random = || 1 << 62;
            h.on_tick(Instant::now());
            assert_eq!(h.interval(), Some(Duration::from_secs(95)));
            h.random = || 0;
            h.on_shutdown_command();
            assert_eq!(h.interval(), Some(Duration::from_secs(100)));
            h.random = || 1 << 63;
            h.on_tick(Instant::now());
            assert_eq!(h.interval(), Some(Duration::from_secs(90)));
            let mut none = MemoryHooks::new(&mut *h.cp, &ev, None, Look::Plain);
            none.redraw_interval();
            assert_eq!(none.interval(), None);
        }
        drop(ev);
        let _ = std::fs::remove_dir_all(&api.dir);
    }

    #[test]
    fn login_builds_baseline_and_counts() {
        let api = fake();
        let mut c = cp(&api, 64 * MIB);
        api.queue(LOAD + 0x1000, vec![0xaa; 4096]); // code, patched at boot
        api.queue(LOAD + 0x6000, vec![7; 4096]); // data
        api.queue(0x8000_0000, vec![1; 4096]); // other
        let e = c.login(1_700_000_000);
        assert_eq!(e.trigger, "login");
        assert_eq!(e.skipped, None);
        assert_eq!(
            e.pages,
            PageCounts {
                code: 1,
                rodata: 0,
                data: 1,
                other: 1
            }
        );
        assert!(e.findings.is_empty());
        assert!(!e.kernel_modified);
        assert_eq!(e.t, "2023-11-14T22:13:20Z");
        assert_eq!(
            api.calls(),
            vec![Stage::Pause, Stage::Snapshot, Stage::Resume]
        );
        no_snapshot_files(&api.dir);

        // The boot-patched page is the baseline now: writing it again with
        // the same bytes is no change, while the Image page beside it is.
        api.queue(LOAD + 0x1000, vec![0xaa; 4096]);
        let e = c.checkpoint("interval", 1_700_000_060, true);
        assert_eq!(e.skipped, None);
        assert!(e.findings.is_empty(), "{:#?}", e.findings);
        assert!(!e.kernel_modified);
        assert_eq!(e.pages.code, 1);
        assert_eq!(c.log().checkpoints.len(), 2);
    }

    #[test]
    fn guest_is_resumed_after_a_failed_snapshot() {
        let api = fake();
        let mut c = cp(&api, 64 * MIB);
        c.login(0);
        api.calls();
        api.fail(Stage::Snapshot, 1);
        let e = c.checkpoint("interval", 1, true);
        assert_eq!(
            api.calls(),
            vec![Stage::Pause, Stage::Snapshot, Stage::Resume]
        );
        let why = e.skipped.expect("skipped");
        assert!(why.contains("Snapshot failed"), "{why}");
        no_snapshot_files(&api.dir);

        // A failed pause is resumed too, and nothing is snapshotted.
        api.fail(Stage::Pause, 1);
        let e = c.checkpoint("interval", 2, true);
        assert!(e.skipped.is_some());
        assert_eq!(api.calls(), vec![Stage::Pause, Stage::Resume]);

        assert_eq!(c.take_resume_error(), None);
    }

    #[test]
    fn resume_failure_still_analyses_and_is_loud() {
        let api = fake();
        let mut c = cp(&api, 64 * MIB);
        c.login(0);
        api.calls();
        let mut page = vec![1u8; 4096];
        page[0x40] = 9;
        api.queue(LOAD, page);
        api.queue(0x8000_1000, vec![5; 4096]);
        api.fail(Stage::Resume, 2);
        let e = c.checkpoint("interval", 1, true);
        assert_eq!(
            api.calls(),
            vec![Stage::Pause, Stage::Snapshot, Stage::Resume, Stage::Resume]
        );
        assert_eq!(e.skipped, None, "the snapshot is analysed");
        assert!(e.kernel_modified);
        assert_eq!(e.findings.len(), 1);
        assert_eq!(e.pages.other, 1);
        let err = e.resume_error.clone().expect("resume error on the entry");
        assert!(err.contains("Resume failed"), "{err}");
        assert_eq!(c.take_resume_error(), Some(err.clone()));
        assert_eq!(c.take_resume_error(), None, "taken once");
        let msg = resume_failed_message(&err);
        assert!(msg.starts_with("the guest could not be resumed after the memory checkpoint: "));
        assert!(msg.ends_with("the console may be frozen — detach to end the session"));
        no_snapshot_files(&api.dir);
    }

    #[test]
    fn resume_retry_succeeds() {
        let api = fake();
        let mut c = cp(&api, 64 * MIB);
        c.login(0);
        api.calls();
        api.fail(Stage::Resume, 1);
        let e = c.checkpoint("interval", 1, true);
        assert_eq!(
            api.calls(),
            vec![Stage::Pause, Stage::Snapshot, Stage::Resume, Stage::Resume]
        );
        assert_eq!(e.skipped, None);
        assert_eq!(e.resume_error, None);
        assert_eq!(c.take_resume_error(), None);
    }

    #[test]
    fn oversized_checkpoint_is_skipped_not_fatal() {
        let api = fake();
        let mut c = cp(&api, MIB);
        c.login(0);
        api.space.set(Some(MIB));
        for i in 0..512u64 {
            api.queue(0x8010_0000 + i * 4096, vec![3; 4096]); // 2 MiB of RAM
        }
        let e = c.checkpoint("interval", 1, true);
        let why = e.skipped.expect("skipped");
        assert!(why.contains("not enough session memory (1 MB)"), "{why}");
        assert_eq!(e.resume_error, None);
        no_snapshot_files(&api.dir);
        assert_eq!(api.calls().last(), Some(&Stage::Resume), "guest resumed");

        api.queue(LOAD, vec![9; 4096]);
        let e = c.checkpoint("interval", 2, true);
        assert_eq!(e.skipped, None);
        assert!(e.kernel_modified);
        assert_eq!(
            api.calls(),
            vec![Stage::Pause, Stage::Snapshot, Stage::Resume]
        );
    }

    #[test]
    fn large_successful_diff_is_analysed() {
        // 2 MiB written against a 1 MiB cap, but the snapshot succeeded:
        // Firecracker has reset its tracking, so it must be analysed.
        let api = fake();
        let mut c = cp(&api, MIB);
        c.login(0);
        for i in 0..512u64 {
            api.queue(0x8000_0000 + i * 4096, vec![3; 4096]); // below the kernel
        }
        let mut page = vec![1u8; 4096];
        page[0x40] = 9;
        api.queue(LOAD, page);
        let e = c.checkpoint("interval", 1, true);
        assert_eq!(e.skipped, None);
        assert!(e.kernel_modified);
        assert_eq!(e.pages.other, 512);
        assert_eq!(e.pages.code, 1);
        no_snapshot_files(&api.dir);
    }

    #[test]
    fn detach_does_not_resume() {
        let api = fake();
        let mut c = cp(&api, 64 * MIB);
        c.login(0);
        api.calls();
        let e = c.checkpoint("detach", 1, false);
        assert_eq!(e.skipped, None);
        assert_eq!(e.trigger, "detach");
        assert_eq!(api.calls(), vec![Stage::Pause, Stage::Snapshot]);
        no_snapshot_files(&api.dir);
    }

    #[test]
    fn findings_are_cumulative_across_checkpoints() {
        let api = fake();
        let mut c = cp(&api, 64 * MIB);
        c.login(0);
        let mut page = vec![1u8; 4096];
        page[0x40..0x48].fill(9);
        api.queue(LOAD, page);
        let e1 = c.checkpoint("interval", 1, true);
        assert!(e1.kernel_modified);
        assert_eq!(e1.findings.len(), 1);
        assert_eq!(e1.findings[0].symbol, "foo");
        assert_eq!(e1.findings[0].offset, 0x10);
        assert!(e1.restored.is_empty());

        api.queue(0x8000_1000, vec![5; 4096]); // user space only
        let e2 = c.checkpoint("interval", 2, true);
        assert!(e2.kernel_modified, "still modified");
        assert_eq!(e2.findings, e1.findings);
        assert_eq!(e2.pages.code, 0);
        assert_eq!(e2.pages.other, 1);

        api.queue(LOAD, vec![1u8; 4096]); // back to the Image bytes
        api.queue(LOAD + 0x2000, vec![3u8; 4096]); // written, holds its login bytes
        let e3 = c.checkpoint("detach", 3, false);
        assert!(!e3.kernel_modified);
        assert!(e3.findings.is_empty(), "{:#?}", e3.findings);
        assert_eq!(
            e3.restored,
            vec![format!("{VA:#x}"), format!("{:#x}", VA + 0x2000)]
        );
    }

    #[test]
    fn interval_jitter_is_bounded() {
        let every = Duration::from_secs(120 * 60);
        assert_eq!(jittered(every, 0), every);
        let least = jittered(every, u64::MAX);
        let floor = every * (100 - JITTER_PERCENT) / 100;
        assert!(least >= floor && least < floor + Duration::from_micros(1));
        for _ in 0..100 {
            let d = jittered(every, crate::persona::random_u64());
            assert!(d >= floor && d <= every, "{d:?}");
        }
        assert_eq!(jittered(Duration::ZERO, u64::MAX), Duration::ZERO);
    }

    #[test]
    fn a_patch_undone_between_checkpoints_is_restored() {
        let api = fake();
        let mut c = cp(&api, 64 * MIB);
        c.login(0);
        // Patched and put back before the checkpoint: the page was written
        // and equals its login bytes, so no finding, but it is listed.
        api.queue(LOAD + 0x1000, vec![2u8; 4096]);
        let e = c.checkpoint("interval", 1, true);
        assert!(!e.kernel_modified);
        assert!(e.findings.is_empty());
        assert_eq!(e.restored, vec![format!("{:#x}", VA + 0x1000)]);
        // Not written again: listed once, not at every later checkpoint.
        api.queue(0x8000_1000, vec![5; 4096]);
        let e = c.checkpoint("interval", 2, true);
        assert!(e.restored.is_empty());
    }

    #[test]
    fn data_pages_are_listed_by_symbol() {
        let api = fake();
        let mut c = cp(&api, 64 * MIB);
        c.login(0);
        api.queue(LOAD + 0x6000, vec![1; 4096]);
        api.queue(LOAD + 0x7000, vec![1; 4096]);
        let e = c.checkpoint("interval", 1, true);
        assert_eq!(e.data_pages.len(), 2);
        assert_eq!(e.data_pages[0].symbol, "data+0x0");
        assert_eq!(e.data_pages[0].address, format!("{:#x}", VA + 0x6000));
        assert_eq!(e.data_pages[1].symbol, "bss+0x0");
    }

    #[test]
    fn checkpoint_without_login_is_skipped() {
        let api = fake();
        let mut c = cp(&api, 64 * MIB);
        let e = c.checkpoint("detach", 1, false);
        assert!(e.skipped.unwrap().contains("login"));
        assert!(api.calls().is_empty(), "the guest is never paused");
    }

    #[test]
    fn without_a_map_changes_are_counted_in_the_image_span() {
        let api = fake();
        let mut c = with(&api, 64 * MIB, image(), None);
        c.login(0);
        let mut page = vec![5u8; 4096];
        page[100] = 0;
        api.queue(LOAD + 0x4000, page);
        let e = c.checkpoint("detach", 1, false);
        assert!(e.kernel_modified);
        assert_eq!(e.pages.other, 1);
        let line = rail_line(&e, Look::Plain);
        assert_eq!(
            line,
            "[warn] Memory check: 1 change in the kernel image span (no symbol map; regions unknown)"
        );
        assert_eq!(c.log().symbols, None);
    }

    #[test]
    fn memory_json_shape() {
        let api = fake();
        let mut c = cp(&api, 64 * MIB);
        c.set_symbols(Some("kernel-symbols-aarch64.txt sha256=abc".into()));
        c.login(0);
        let mut page = vec![1u8; 4096];
        page[0x40] = 9;
        api.queue(LOAD, page);
        c.checkpoint("detach", 1, false);
        c.set_final_check(FINAL_DONE);
        let v: serde_json::Value = serde_json::to_value(c.log()).unwrap();
        assert_eq!(v["mode"], "end");
        assert_eq!(v["final_check"], "done");
        assert_eq!(v["symbols"], "kernel-symbols-aarch64.txt sha256=abc");
        let cps = v["checkpoints"].as_array().unwrap();
        assert_eq!(cps.len(), 2);
        assert_eq!(cps[0]["trigger"], "login");
        assert_eq!(cps[1]["kernel_modified"], true);
        assert_eq!(cps[1]["findings"][0]["class"], "modified");
        assert_eq!(cps[1]["pages"]["code"], 1);
        assert!(cps[1]["skipped"].is_null());
        assert_eq!(v["tracking_gap"], false);
        assert!(
            v.get("skipped").is_none(),
            "only for a check that never ran"
        );
        for key in ["t", "pause_ms", "restored", "data_pages"] {
            assert!(cps[1].get(key).is_some(), "{key}");
        }
        assert_eq!(cps[1].as_object().unwrap().len(), 9, "{}", cps[1]);
        let text = serde_json::to_string_pretty(c.log()).unwrap();
        let back: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(back, v);
        assert_eq!(
            MemoryJson::new(MemoryCheck::Every(5)).final_check,
            FINAL_MISSED
        );
    }

    #[test]
    fn rail_lines() {
        let api = fake();
        let mut c = cp(&api, 64 * MIB);
        c.login(0);
        api.queue(0x8000_1000, vec![5; 4096]);
        let ok = c.checkpoint("interval", 1, true);
        assert_eq!(
            rail_line(&ok, Look::Plain),
            "[ok] Memory check  kernel unchanged · 1 page written (user space)"
        );
        let mut many = ok.clone();
        many.pages.other = 48_523;
        assert_eq!(
            console::strip_ansi_codes(&rail_line(&many, Look::Rail)),
            "│  ✓ Memory check  kernel unchanged · 48,523 pages written (user space)"
        );

        let mut bad = vec![1u8; 4096];
        bad[0x40..0x48].fill(9);
        api.queue(LOAD, bad);
        let red = c.checkpoint("detach", 4, false);
        assert_eq!(
            rail_line(&red, Look::Plain),
            "[fail] Memory check: kernel code modified at foo+0x10 (8 bytes)"
        );
        assert_eq!(
            console::strip_ansi_codes(&rail_line(&red, Look::Rail)),
            "│  ■ Memory check: kernel code modified at foo+0x10 (8 bytes)"
        );

        let mut skipped = ok.clone();
        skipped.skipped = Some("not enough session memory (88 MB)".into());
        assert_eq!(
            rail_line(&skipped, Look::Plain),
            "[warn] Memory check skipped: not enough session memory (88 MB)"
        );
    }

    #[test]
    fn self_patch_is_yellow() {
        // An image whose code page 1 has a NOP at 0x30 (`bar+0x30`) that the
        // kernel flips to a branch: arm64 NOP/B, or x86 5-byte NOP/jmp, as
        // the host's classifier expects.
        let (nop, branch): (&[u8], &[u8]) = match sparse::HOST {
            sparse::Arch::Aarch64 => (&[0x1f, 0x20, 0x03, 0xd5], &[0x10, 0, 0, 0x14]),
            sparse::Arch::X86_64 => (&[0x0f, 0x1f, 0x44, 0, 0], &[0xe9, 0x00, 0x01, 0, 0]),
        };
        let api = fake();
        let mut img = image();
        img[0x1030..0x1030 + nop.len()].copy_from_slice(nop);
        let mut c = with(&api, 64 * MIB, img.clone(), map());
        c.login(0);
        let mut page = img[0x1000..0x2000].to_vec();
        page[0x30..0x30 + branch.len()].copy_from_slice(branch);
        api.queue(LOAD + 0x1000, page);
        let e = c.checkpoint("interval", 1, true);
        assert!(!e.kernel_modified);
        assert_eq!(
            rail_line(&e, Look::Plain),
            "[warn] Memory check: kernel self-patch at bar+0x30 (1 site)"
        );
    }

    #[test]
    fn a_patch_undone_on_a_self_patched_page_is_restored() {
        // Page 1 keeps a lasting self-patch from the first checkpoint; at
        // the second it is written again and holds the same bytes (a hook
        // made and undone before the checkpoint), so it is listed although
        // it still differs from login.
        let (nop, branch): (&[u8], &[u8]) = match sparse::HOST {
            sparse::Arch::Aarch64 => (&[0x1f, 0x20, 0x03, 0xd5], &[0x10, 0, 0, 0x14]),
            sparse::Arch::X86_64 => (&[0x0f, 0x1f, 0x44, 0, 0], &[0xe9, 0x00, 0x01, 0, 0]),
        };
        let api = fake();
        let mut img = image();
        img[0x1030..0x1030 + nop.len()].copy_from_slice(nop);
        let mut c = with(&api, 64 * MIB, img.clone(), map());
        c.login(0);
        let mut page = img[0x1000..0x2000].to_vec();
        page[0x30..0x30 + branch.len()].copy_from_slice(branch);
        api.queue(LOAD + 0x1000, page.clone());
        let e = c.checkpoint("interval", 1, true);
        assert!(!e.kernel_modified);
        assert_eq!(e.self_patch_sites, 1);
        assert!(e.restored.is_empty(), "a new change is not put back");

        api.queue(LOAD + 0x1000, page.clone());
        let e = c.checkpoint("interval", 2, true);
        assert!(!e.kernel_modified);
        assert_eq!(e.self_patch_sites, 1);
        assert_eq!(e.restored, vec![format!("{:#x}", VA + 0x1000)]);

        // Written with different bytes again: a new change, not put back.
        let mut other = page.clone();
        other[0x80] ^= 0xff;
        api.queue(LOAD + 0x1000, other);
        let e = c.checkpoint("interval", 3, true);
        assert!(e.kernel_modified);
        assert!(e.restored.is_empty(), "{:?}", e.restored);
    }

    fn evidence(api: &FakeApi) -> Evidence {
        use crate::sandbox::runner::evidence::EvidenceSpec;
        Evidence::create(&EvidenceSpec {
            dir: api.dir.join("ev"),
            name: "fuuin_x_2026-11-21_10-00-00".into(),
            owner: None,
        })
        .unwrap()
    }

    fn read_json(ev: &Evidence) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(ev.dir().join(FILE_NAME)).unwrap()).unwrap()
    }

    #[test]
    fn shutdown_check_is_revoked_by_a_later_tick_or_enter() {
        use crate::sandbox::runner::console::ConsoleHooks;
        let api = fake();
        let ev = evidence(&api);
        let mut c = cp(&api, 64 * MIB);
        {
            let mut h = MemoryHooks::new(&mut c, &ev, Some(Duration::from_secs(60)), Look::Plain);
            h.on_login();
            // `shutdown -h +5`: the guest keeps running, the next tick sees it.
            h.on_shutdown_command();
            assert_eq!(read_json(&ev)["final_check"], FINAL_DONE);
            h.on_tick(Instant::now());
            assert_eq!(read_json(&ev)["final_check"], FINAL_MISSED);
            // `shutdown -c` typed next: an Enter revokes it too.
            h.on_shutdown_command();
            assert!(h.on_enter().is_empty());
            assert_eq!(read_json(&ev)["final_check"], FINAL_MISSED);
            // An Enter with no shutdown before it changes nothing.
            h.on_enter();
            h.on_shutdown_command();
            let out = h.finish();
            assert!(out.shutdown_checked);
        }
        assert_eq!(c.log().final_check, FINAL_DONE);
        // Still running after the shutdown: the detach checkpoint decides.
        let e = c.final_checkpoint(10);
        assert_eq!(e.skipped, None);
        assert_eq!(c.log().final_check, FINAL_DONE);
        drop(ev);
        let _ = std::fs::remove_dir_all(&api.dir);
    }

    /// A guest handle on one end of a socket pair, its hello sent, and a
    /// reader on the other end standing in for the helper.
    fn guest_pair() -> (
        crate::sandbox::runner::evidence::guest::GuestHandle,
        std::io::BufReader<std::os::unix::net::UnixStream>,
    ) {
        let (host, guest) = std::os::unix::net::UnixStream::pair().unwrap();
        guest
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let h = crate::sandbox::runner::evidence::guest::GuestHandle::default();
        h.install(1, Some(host));
        h.state().hello_sent = true;
        h.state().boot = Some(GUEST_BOOT.into());
        (h, std::io::BufReader::new(guest))
    }

    const GUEST_BOOT: &str = "2026-11-24T10:00:00Z";

    /// Which `guest_shutdown` results hold the ack, and which checkpoints
    /// count as resetting the channel: only those that took a snapshot.
    #[test]
    fn only_a_snapshot_holds_the_shutdown_ack_and_marks_a_reset() {
        use crate::sandbox::runner::console::ConsoleHooks;
        use crate::sandbox::runner::evidence::guest::hooks::{GuestHooks, PendingAck};
        let api = fake();
        let ev = evidence(&api);
        let held =
            |h: &crate::sandbox::runner::evidence::guest::GuestHandle| h.state().pending_ack.take();
        let reset = |h: &crate::sandbox::runner::evidence::guest::GuestHandle| {
            std::mem::take(&mut h.state().checkpoint_since)
        };

        // No baseline: an interval tick and the request are skipped before
        // any pause. No reset, nothing held.
        let mut c = cp(&api, 64 * MIB);
        let (handle, mut peer) = guest_pair();
        {
            let m = MemoryHooks::new(&mut c, &ev, Some(Duration::from_secs(60)), Look::Plain);
            let mut h = GuestHooks::new(Some(m), handle.clone(), Box::new(|| true));
            h.on_tick(Instant::now());
            assert!(!reset(&handle), "a skipped tick is not a reset");
            handle.state().push_event("shutdown");
            h.on_poll();
            assert!(read_line(&mut peer).contains("shutdown"));
            assert!(held(&handle).is_none(), "skipped: not held");
            assert!(!reset(&handle));
            assert_eq!(handle.snapshots(), 0);
            let sd = h.finish().shutdown.unwrap();
            assert!(sd.checkpoint.starts_with("skipped: no login baseline"));
        }
        assert!(api.calls().is_empty(), "never paused");

        // Login, then the request: `done`, a snapshot, held for the boot
        // that asked, already written to connection 1.
        let mut c = cp(&api, 64 * MIB);
        let (handle, mut peer) = guest_pair();
        {
            let m = MemoryHooks::new(&mut c, &ev, None, Look::Plain);
            let mut h = GuestHooks::new(Some(m), handle.clone(), Box::new(|| true));
            h.on_login();
            assert!(reset(&handle), "the login snapshot resets the channel");
            handle.state().push_event("shutdown");
            h.on_poll();
            assert!(read_line(&mut peer).contains("shutdown"));
            assert_eq!(
                held(&handle),
                Some(PendingAck {
                    boot: GUEST_BOOT.into(),
                    sent_on: 1
                })
            );
            assert!(reset(&handle));
            assert_eq!(handle.snapshots(), 2);
            // Already taken: no snapshot, not held.
            handle.state().push_event("shutdown");
            h.on_poll();
            assert!(read_line(&mut peer).contains("shutdown"));
            assert!(held(&handle).is_none(), "already taken: not held");
            assert!(!reset(&handle));
            assert_eq!(h.finish().shutdown.unwrap().checkpoint, "done");
        }
        api.calls();

        // Firecracker gone: no snapshot, not held.
        let mut c = cp(&api, 64 * MIB);
        let (handle, mut peer) = guest_pair();
        {
            let m = MemoryHooks::new(&mut c, &ev, None, Look::Plain);
            let mut h = GuestHooks::new(Some(m), handle.clone(), Box::new(|| false));
            handle.state().push_event("shutdown");
            h.on_poll();
            assert!(read_line(&mut peer).contains("shutdown"));
            assert!(held(&handle).is_none(), "no VM: not held");
            assert!(!reset(&handle));
        }
        drop(ev);
        let _ = std::fs::remove_dir_all(&api.dir);
    }

    fn read_line(r: &mut std::io::BufReader<std::os::unix::net::UnixStream>) -> String {
        use std::io::BufRead;
        let mut l = String::new();
        r.read_line(&mut l).unwrap();
        l
    }

    #[test]
    fn guest_shutdown_trigger_sets_final_done() {
        use crate::sandbox::runner::console::ConsoleHooks;
        use crate::sandbox::runner::evidence::guest::hooks::GuestHooks;
        let api = fake();
        let ev = evidence(&api);
        let mut c = cp(&api, 64 * MIB);
        let (handle, mut peer) = guest_pair();
        {
            let mut m = MemoryHooks::new(&mut c, &ev, Some(Duration::from_secs(60)), Look::Plain);
            m.clock = || 1_700_000_000;
            let mut h = GuestHooks::new(Some(m), handle.clone(), Box::new(|| true));
            h.on_login();
            assert_eq!(read_json(&ev)["final_check"], FINAL_MISSED);
            handle.state().push_event("shutdown");
            let out = String::from_utf8(h.on_poll()).unwrap();
            assert!(out.starts_with("[ok] Memory check"), "{out:?}");
            assert!(out.ends_with("\r\n"), "{out:?}");
            assert_eq!(
                read_line(&mut peer).trim(),
                r#"{"c":"ack","what":"shutdown"}"#
            );
            assert_eq!(read_json(&ev)["final_check"], FINAL_DONE);
            // A second request with nothing in between: no second pause.
            assert!(!api.calls().is_empty(), "the first one paused the guest");
            handle.state().push_event("shutdown");
            assert!(h.on_poll().is_empty());
            assert!(api.calls().is_empty(), "no second checkpoint");
            assert_eq!(
                read_line(&mut peer).trim(),
                r#"{"c":"ack","what":"shutdown"}"#
            );
            let out = h.finish();
            assert!(out.memory.shutdown_checked);
            assert_eq!(out.memory.guest_shutdown_at, Some(1_700_000_000));
            let sd = out.shutdown.unwrap();
            assert_eq!(sd.checkpoint, "done");
        }
        assert_eq!(c.log().final_check, FINAL_DONE);
        assert_eq!(c.log().checkpoints[1].trigger, "guest_shutdown");
        assert_eq!(c.log().checkpoints.len(), 2);
        drop(ev);
        let _ = std::fs::remove_dir_all(&api.dir);
    }

    #[test]
    fn a_guest_shutdown_check_stands_only_if_firecracker_exits_within_30_s() {
        let at = 1_700_000_000;
        let guest = HooksOutcome {
            shutdown_checked: true,
            guest_shutdown_at: Some(at),
            notes: Vec::new(),
        };
        assert_eq!(guest.overran_guest_shutdown(at), None);
        assert_eq!(
            guest.overran_guest_shutdown(at + GUEST_SHUTDOWN_GRACE_S),
            None
        );
        assert_eq!(
            guest.overran_guest_shutdown(at + GUEST_SHUTDOWN_GRACE_S + 1),
            Some(31)
        );
        assert_eq!(guest.overran_guest_shutdown(at + 600), Some(600));
        // A clock step backwards is not an overrun.
        assert_eq!(guest.overran_guest_shutdown(at - 5), None);
        // A typed shutdown's checkpoint always stands.
        let typed = HooksOutcome {
            shutdown_checked: true,
            guest_shutdown_at: None,
            notes: Vec::new(),
        };
        assert_eq!(typed.overran_guest_shutdown(at + 600), None);
        // No standing shutdown checkpoint: nothing to judge.
        assert_eq!(HooksOutcome::default().overran_guest_shutdown(at), None);
    }

    #[test]
    fn a_typed_shutdown_or_an_enter_clears_the_guest_shutdown_time() {
        use crate::sandbox::runner::console::ConsoleHooks;
        use crate::sandbox::runner::evidence::guest::hooks::GuestHooks;
        let api = fake();
        let ev = evidence(&api);
        let (handle, mut peer) = guest_pair();
        // The guest's checkpoint, then an Enter: revoked, no time kept.
        let mut c = cp(&api, 64 * MIB);
        {
            let m = MemoryHooks::new(&mut c, &ev, None, Look::Plain);
            let mut h = GuestHooks::new(Some(m), handle.clone(), Box::new(|| true));
            h.on_login();
            handle.state().push_event("shutdown");
            h.on_poll();
            read_line(&mut peer);
            h.on_enter();
            let out = h.finish().memory;
            assert!(!out.shutdown_checked);
            assert_eq!(out.guest_shutdown_at, None);
        }
        // The guest's checkpoint, then a typed shutdown: the typed one stands.
        let mut c = cp(&api, 64 * MIB);
        {
            let m = MemoryHooks::new(&mut c, &ev, None, Look::Plain);
            let mut h = GuestHooks::new(Some(m), handle.clone(), Box::new(|| true));
            h.on_login();
            handle.state().push_event("shutdown");
            h.on_poll();
            read_line(&mut peer);
            h.on_shutdown_command();
            let out = h.finish().memory;
            assert!(out.shutdown_checked);
            assert_eq!(out.guest_shutdown_at, None);
        }
        drop(ev);
        let _ = std::fs::remove_dir_all(&api.dir);
    }

    #[test]
    fn guest_shutdown_after_a_typed_shutdown_is_skipped() {
        use crate::sandbox::runner::console::ConsoleHooks;
        use crate::sandbox::runner::evidence::guest::hooks::GuestHooks;
        let api = fake();
        let ev = evidence(&api);
        let mut c = cp(&api, 64 * MIB);
        let (handle, mut peer) = guest_pair();
        {
            let m = MemoryHooks::new(&mut c, &ev, None, Look::Plain);
            let mut h = GuestHooks::new(Some(m), handle.clone(), Box::new(|| true));
            h.on_login();
            h.on_shutdown_command();
            handle.state().push_event("shutdown");
            assert!(h.on_poll().is_empty());
            assert!(read_line(&mut peer).contains("shutdown"));
            let sd = h.finish().shutdown.unwrap();
            assert_eq!(sd.checkpoint, "skipped: shutdown checkpoint already taken");
        }
        assert_eq!(c.log().checkpoints.len(), 2);
        assert_eq!(c.log().final_check, FINAL_DONE);
        // An Enter in between: the guest shutdown runs its own.
        let mut c = cp(&api, 64 * MIB);
        {
            let m = MemoryHooks::new(&mut c, &ev, None, Look::Plain);
            let mut h = GuestHooks::new(Some(m), handle.clone(), Box::new(|| true));
            h.on_login();
            h.on_shutdown_command();
            h.on_enter();
            handle.state().push_event("shutdown");
            assert!(!h.on_poll().is_empty());
            read_line(&mut peer);
            assert_eq!(h.finish().shutdown.unwrap().checkpoint, "done");
        }
        assert_eq!(c.log().checkpoints.len(), 3);
        drop(ev);
        let _ = std::fs::remove_dir_all(&api.dir);
    }

    #[test]
    fn guest_shutdown_before_login_is_skipped_and_acked() {
        use crate::sandbox::runner::console::ConsoleHooks;
        use crate::sandbox::runner::evidence::guest::hooks::GuestHooks;
        let api = fake();
        let ev = evidence(&api);
        let mut c = cp(&api, 64 * MIB);
        let (handle, mut peer) = guest_pair();
        {
            let m = MemoryHooks::new(&mut c, &ev, None, Look::Plain);
            let mut h = GuestHooks::new(Some(m), handle.clone(), Box::new(|| true));
            handle.state().push_event("shutdown");
            let out = String::from_utf8(h.on_poll()).unwrap();
            assert!(out.contains("Memory check skipped"), "{out:?}");
            assert_eq!(
                read_line(&mut peer).trim(),
                r#"{"c":"ack","what":"shutdown"}"#
            );
            let sd = h.finish().shutdown.unwrap();
            assert!(
                sd.checkpoint.starts_with("skipped: no login baseline"),
                "{}",
                sd.checkpoint
            );
        }
        let e = &c.log().checkpoints[0];
        assert_eq!(e.trigger, "guest_shutdown");
        assert!(e.skipped.is_some());
        assert!(c.log().final_check.starts_with("missed: "));
        assert!(api.calls().is_empty(), "the guest is never paused");
        drop(ev);
        let _ = std::fs::remove_dir_all(&api.dir);
    }

    #[test]
    fn guest_shutdown_with_firecracker_gone_acks_without_a_checkpoint() {
        use crate::sandbox::runner::console::ConsoleHooks;
        use crate::sandbox::runner::evidence::guest::hooks::GuestHooks;
        let api = fake();
        let ev = evidence(&api);
        let mut c = cp(&api, 64 * MIB);
        let (handle, mut peer) = guest_pair();
        {
            let m = MemoryHooks::new(&mut c, &ev, None, Look::Plain);
            let mut h = GuestHooks::new(Some(m), handle.clone(), Box::new(|| false));
            h.on_login();
            handle.state().push_event("shutdown");
            assert!(h.on_poll().is_empty());
            assert!(read_line(&mut peer).contains("shutdown"));
            let sd = h.finish().shutdown.unwrap();
            assert_eq!(sd.checkpoint, "skipped: Firecracker is not running");
        }
        assert_eq!(c.log().checkpoints.len(), 1, "login only");
        drop(ev);
        let _ = std::fs::remove_dir_all(&api.dir);
    }

    #[test]
    fn final_check_is_done_only_when_analysed() {
        let api = fake();
        let mut c = cp(&api, 64 * MIB);
        let e = c.final_checkpoint(1);
        let why = e.skipped.expect("no login baseline");
        assert_eq!(c.log().final_check, format!("missed: {why}"));
        assert!(c.log().final_check.starts_with("missed: no login baseline"));

        let api = fake();
        let mut c = cp(&api, 64 * MIB);
        c.login(0);
        api.fail(Stage::Snapshot, 1);
        let e = c.final_checkpoint(1);
        assert!(e.skipped.is_some());
        assert!(c.log().final_check.starts_with("missed: snapshot failed"));

        c.final_checkpoint(2);
        assert_eq!(c.log().final_check, FINAL_DONE);
    }

    #[test]
    fn lost_snapshot_makes_a_later_clean_line_yellow() {
        let api = fake();
        let mut c = cp(&api, 64 * MIB);
        c.login(0);
        // A timeout after the pause: Firecracker may have reset its tracking.
        api.fail(Stage::Snapshot, 1);
        let lost = c.checkpoint("interval", 1, true);
        assert!(lost.skipped.is_some());
        assert!(c.log().tracking_gap);
        api.queue(0x8000_1000, vec![5; 4096]);
        let e = c.checkpoint("interval", 2, true);
        assert_eq!(e.skipped, None);
        assert_eq!(
            rail_line(&e, Look::Plain),
            "[warn] Memory check: kernel unchanged since interval · an earlier snapshot was lost · 1 page written (user space)"
        );
        // Red lines are unaffected.
        let mut bad = vec![1u8; 4096];
        bad[0x40] = 9;
        api.queue(LOAD, bad);
        let red = c.checkpoint("detach", 3, false);
        assert!(
            rail_line(&red, Look::Plain).starts_with("[fail] Memory check: kernel code modified")
        );
        let v = serde_json::to_value(c.log()).unwrap();
        assert_eq!(v["tracking_gap"], true);
    }

    #[test]
    fn no_space_while_paused_is_a_gap_and_a_failed_pause_is_not() {
        let api = fake();
        let mut c = cp(&api, MIB);
        c.login(0);
        api.space.set(Some(MIB));
        for i in 0..512u64 {
            api.queue(0x8010_0000 + i * 4096, vec![3; 4096]);
        }
        let e = c.checkpoint("interval", 1, true);
        assert!(e.skipped.unwrap().contains("not enough session memory"));
        // The diff ran out of space while the guest was paused: what it held
        // may never be analysed.
        assert!(c.log().tracking_gap);
        let e = c.checkpoint("interval", 2, true);
        assert!(rail_line(&e, Look::Plain).contains("an earlier snapshot was lost"));

        // A pause that fails leaves the dirty tracking alone: no gap.
        let api = fake();
        let mut c = cp(&api, MIB);
        c.login(0);
        api.fail(Stage::Pause, 1);
        assert!(c.checkpoint("interval", 1, true).skipped.is_some());
        assert!(!c.log().tracking_gap);
        let e = c.checkpoint("interval", 2, true);
        assert!(rail_line(&e, Look::Plain).starts_with("[ok] Memory check  kernel unchanged"));
    }

    #[test]
    fn planted_snapshot_files_are_refused_and_the_guest_resumed() {
        for plant in [Plant::Fifo, Plant::Symlink, Plant::Short] {
            let api = fake();
            let mut c = cp(&api, 64 * MIB);
            c.login(0);
            api.calls();
            api.plant.set(Some(plant));
            let e = c.checkpoint("interval", 1, true);
            assert_eq!(e.skipped.as_deref(), Some(NOT_REGULAR), "{plant:?}");
            assert_eq!(
                api.calls(),
                vec![Stage::Pause, Stage::Snapshot, Stage::Resume],
                "{plant:?}"
            );
            assert!(c.log().tracking_gap, "{plant:?}");
            assert!(std::fs::symlink_metadata(api.dir.join("mem")).is_err());
            let _ = std::fs::remove_dir_all(&api.dir);
        }
    }

    #[test]
    fn open_snapshot_accepts_only_a_regular_file_of_ram_size() {
        let api = fake();
        let p = api.dir.join("mem");
        std::fs::File::create(&p).unwrap().set_len(RAM).unwrap();
        let f = open_snapshot(&p, RAM).unwrap();
        // Blocking again for the reads that follow.
        use std::os::fd::AsRawFd;
        // SAFETY: F_GETFL on an open descriptor.
        let flags = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(flags & libc::O_NONBLOCK, 0);
        assert_eq!(open_snapshot(&p, RAM + 1).unwrap_err(), NOT_REGULAR);
        assert!(
            open_snapshot(&api.dir.join("none"), RAM)
                .unwrap_err()
                .starts_with("could not open the snapshot")
        );
        let _ = std::fs::remove_dir_all(&api.dir);
    }

    #[test]
    fn skipped_memory_json_shape() {
        let api = fake();
        let ev = evidence(&api);
        MemoryJson::skipped(
            MemoryCheck::End,
            "memory check is not supported on a piped console",
        )
        .write(&ev)
        .unwrap();
        let v = read_json(&ev);
        assert_eq!(v["mode"], "end");
        assert!(v["symbols"].is_null());
        assert_eq!(
            v["final_check"],
            "missed: memory check is not supported on a piped console"
        );
        assert_eq!(v["tracking_gap"], false);
        assert_eq!(
            v["skipped"],
            "memory check is not supported on a piped console"
        );
        assert_eq!(v["checkpoints"], serde_json::json!([]));
        assert!(v["patch_sites"].is_null());
        assert_eq!(v.as_object().unwrap().len(), 7, "{v}");
        drop(ev);
        let _ = std::fs::remove_dir_all(&api.dir);
    }

    #[test]
    fn snap_cap_rules() {
        use crate::sandbox::runner::session::snap_cap_mib;
        assert_eq!(snap_cap_mib(3072, 4096), Some(2560));
        assert_eq!(snap_cap_mib(600, 4096), Some(88));
        assert_eq!(snap_cap_mib(500, 4096), None);
        assert_eq!(snap_cap_mib(8192, 1024), Some(1024));
        assert_eq!(snap_cap_mib(575, 4096), None);
        assert_eq!(snap_cap_mib(576, 4096), Some(64));
    }
}
