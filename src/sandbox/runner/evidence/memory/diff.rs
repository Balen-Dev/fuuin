//! Baseline of kernel code/rodata pages and the comparison against it.
//!
//! The baseline is the kernel's state at login: a page the kernel wrote
//! during boot is taken from the login snapshot, every other page from the
//! pristine Image file. Findings are cumulative: every code/rodata page
//! written since login is compared with its baseline page.

use super::sites::{self, PatchSites, Site};
use super::sparse::{Arch, HOST, PAGE};
use super::symbols::{KernelMap, Region};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write;

const MAX_FINDINGS: usize = 500;
/// Most `Modified` runs one page reports before they are merged into one
/// finding for the page.
const MAX_PAGE_MODIFIED: usize = 64;
const HEX_BYTES: usize = 16;
const NOP: u32 = 0xd503_201f;

/// Inclusive page-aligned physical range of baseline pages.
type Span = (u64, u64);

/// The pages that make up a baseline: kernel code and rodata, or (without a
/// map) the whole Image span.
fn spans(image_len: u64, image_load_gpa: u64, map: Option<&KernelMap>) -> Vec<Span> {
    let Some(map) = map else {
        if image_len == 0 {
            return Vec::new();
        }
        let last = image_load_gpa + (image_len - 1) / PAGE * PAGE;
        return vec![(image_load_gpa, last)];
    };
    let (lo, hi) = map.kernel_bounds();
    let mut out: Vec<Span> = Vec::new();
    let mut gpa = lo / PAGE * PAGE;
    while gpa <= hi {
        let kernel_ro = |a: u64| matches!(map.region(a), Region::Code | Region::Rodata);
        if kernel_ro(gpa) || kernel_ro(gpa + PAGE - 1) {
            match out.last_mut() {
                Some(last) if last.1 + PAGE == gpa => last.1 = gpa,
                _ => out.push((gpa, gpa)),
            }
        }
        gpa += PAGE;
    }
    out
}

pub struct Baseline {
    spans: Vec<Span>,
    image_load_gpa: u64,
    /// Image bytes from `image_load_gpa`, zero-padded to the last span page.
    image: Vec<u8>,
    login: BTreeMap<u64, [u8; 4096]>,
}

impl Baseline {
    pub fn from_image_and_login(
        image: &[u8],
        image_load_gpa: u64,
        login_pages: &BTreeMap<u64, [u8; 4096]>,
        map: Option<&KernelMap>,
    ) -> Baseline {
        let spans = spans(image.len() as u64, image_load_gpa, map);
        let end = spans
            .iter()
            .map(|s| s.1 + PAGE)
            .max()
            .unwrap_or(image_load_gpa)
            .saturating_sub(image_load_gpa) as usize;
        let mut img = image[..image.len().min(end)].to_vec();
        img.resize(end, 0);
        let in_spans = |g: u64| spans.iter().any(|s| g >= s.0 && g <= s.1);
        let login = login_pages
            .iter()
            .filter(|(g, _)| g.is_multiple_of(PAGE) && in_spans(**g))
            .map(|(g, p)| (*g, *p))
            .collect();
        Baseline {
            spans,
            image_load_gpa,
            image: img,
            login,
        }
    }

    pub fn page(&self, gpa: u64) -> Option<&[u8; 4096]> {
        if !gpa.is_multiple_of(PAGE) || !self.spans.iter().any(|s| gpa >= s.0 && gpa <= s.1) {
            return None;
        }
        if let Some(p) = self.login.get(&gpa) {
            return Some(p);
        }
        let off = gpa.checked_sub(self.image_load_gpa)? as usize;
        self.image.get(off..off + PAGE as usize)?.try_into().ok()
    }
}

/// Current bytes of every kernel code/rodata page written since login.
#[derive(Default)]
pub struct State {
    pub pages: BTreeMap<u64, [u8; 4096]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    Modified,
    SelfPatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub region: Region,
    pub class: Class,
    pub symbol: String,
    pub offset: u64,
    pub address: String,
    pub length: u64,
    pub before: String,
    pub after: String,
}

fn word(b: &[u8]) -> Option<u32> {
    <[u8; 4]>::try_from(b).ok().map(u32::from_le_bytes)
}

fn is_b(insn: u32) -> bool {
    insn & 0xfc00_0000 == 0x1400_0000
}

fn is_nop_or_b(insn: u32) -> bool {
    insn == NOP || is_b(insn)
}

/// Where an unconditional `B` at virtual address `pc` jumps:
/// `pc + sign_extend(imm26) * 4`.
fn b_target(insn: u32, pc: u64) -> Option<u64> {
    let imm = ((insn & 0x03ff_ffff) << 6) as i32 >> 6;
    pc.checked_add_signed(i64::from(imm) * 4)
}

/// The kernel's own patching (jump labels, static keys): exactly one
/// aligned instruction. With a map (`at`: the map and the word's physical
/// address) it must flip a NOP to a `B` or a `B` to a NOP, and that `B`
/// must jump inside kernel code. Without a map, old and new need only each
/// be a NOP or an unconditional `B`.
pub fn is_self_patch(old: &[u8], new: &[u8], at: Option<(&KernelMap, u64)>) -> bool {
    let (Some(old), Some(new)) = (word(old), word(new)) else {
        return false;
    };
    let Some((map, gpa)) = at else {
        return is_nop_or_b(old) && is_nop_or_b(new);
    };
    if !gpa.is_multiple_of(4) {
        return false;
    }
    let branch = match (old == NOP, new == NOP) {
        (true, false) if is_b(new) => new,
        (false, true) if is_b(old) => old,
        _ => return false,
    };
    map.phys_to_virt(gpa)
        .and_then(|pc| b_target(branch, pc))
        .and_then(|t| map.virt_to_phys(t))
        .is_some_and(|t| map.region(t) == Region::Code)
}

/// One x86 instruction the kernel rewrites at run time (jump labels,
/// static calls, static call returns), and where a branch goes relative
/// to the next instruction.
enum X86Patch {
    Nop,
    Ret,
    Branch(i64),
}

/// 5-byte NOP, 2-byte NOP, `ret` padded with `int3`, `jmp rel32`,
/// `call rel32`, `jmp rel8`.
fn x86_patch(bytes: &[u8]) -> Option<X86Patch> {
    match *bytes {
        [0x0f, 0x1f, 0x44, 0x00, 0x00] | [0x66, 0x90] => Some(X86Patch::Nop),
        [0xc3, 0xcc, 0xcc, 0xcc, 0xcc] => Some(X86Patch::Ret),
        [0xe9 | 0xe8, a, b, c, d] => Some(X86Patch::Branch(i64::from(i32::from_le_bytes([
            a, b, c, d,
        ])))),
        [0xeb, r] => Some(X86Patch::Branch(i64::from(r as i8))),
        _ => None,
    }
}

/// The x86_64 kernel's own patching: one 5-byte or 2-byte instruction
/// (`old` and `new` are the whole instruction) that flips between a NOP,
/// a `jmp`, a `call` or a padded `ret`. With a map (`at`: the map and the
/// instruction's physical address) the instruction must lie in kernel
/// code and every branch among the two must land in kernel code.
pub fn is_self_patch_x86(old: &[u8], new: &[u8], at: Option<(&KernelMap, u64)>) -> bool {
    if old.len() != new.len() || !matches!(old.len(), 2 | 5) {
        return false;
    }
    let (Some(o), Some(n)) = (x86_patch(old), x86_patch(new)) else {
        return false;
    };
    let Some((map, gpa)) = at else {
        return true;
    };
    if map.region(gpa) != Region::Code {
        return false;
    }
    let Some(pc) = map.phys_to_virt(gpa) else {
        return false;
    };
    let next = pc.wrapping_add(old.len() as u64);
    [o, n].iter().all(|p| match p {
        X86Patch::Branch(rel) => next
            .checked_add_signed(*rel)
            .and_then(|t| map.virt_to_phys(t))
            .is_some_and(|t| map.region(t) == Region::Code),
        X86Patch::Nop | X86Patch::Ret => true,
    })
}

/// An arm64 change at a jump label site: both words are a NOP or the
/// site's own `B` to its target, and they differ.
fn a64_site_patch(old: &[u8], new: &[u8], gpa: u64, sites: &PatchSites) -> bool {
    let (Some(o), Some(n)) = (word(old), word(new)) else {
        return false;
    };
    let Some(Site::Jump(target)) = sites.at(gpa) else {
        return false;
    };
    let ok = |w: u32| w == NOP || (is_b(w) && b_target(w, gpa) == Some(target));
    o != n && ok(o) && ok(n)
}

/// A call or jump target that starts a kernel function. Without a map
/// there is no way to tell, and any target passes.
fn function_start(target: u64, map: Option<&KernelMap>) -> bool {
    map.is_none_or(|m| m.region(target) == Region::Code && m.is_symbol_start(target))
}

/// One x86 instruction (`insn`, at `gpa`) in a form the kernel writes at
/// `site`: a NOP or the jump to its target at a jump label; a NOP, a
/// padded `ret`, `xor %eax,%eax`, or a call or jump to the start of a
/// kernel function at a static call site or trampoline.
fn x86_site_form(insn: &[u8], gpa: u64, site: Site, map: Option<&KernelMap>) -> bool {
    match site {
        Site::Jump(target) => {
            insn == sites::NOP5
                || insn == sites::NOP2
                || sites::x86_jmp_to(insn, gpa as usize, target as usize)
        }
        Site::Call => match insn {
            [0xe8 | 0xe9, a, b, c, d] => {
                let rel = i64::from(i32::from_le_bytes([*a, *b, *c, *d]));
                (gpa + 5)
                    .checked_add_signed(rel)
                    .is_some_and(|t| function_start(t, map))
            }
            i => i == sites::NOP5 || i == sites::RET5 || i == sites::XOR5,
        },
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes.iter().take(HEX_BYTES) {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// A physical address as reported: virtual with a map, else physical.
pub fn address(gpa: u64, map: Option<&KernelMap>) -> String {
    let a = map.and_then(|m| m.phys_to_virt(gpa)).unwrap_or(gpa);
    format!("{a:#x}")
}

fn symbol(gpa: u64, map: Option<&KernelMap>) -> (String, u64) {
    let Some(map) = map else {
        return (format!("{gpa:#x}"), 0);
    };
    let d = map.describe(gpa);
    match d.rsplit_once("+0x") {
        Some((name, off)) => match u64::from_str_radix(off, 16) {
            Ok(off) => (name.to_string(), off),
            Err(_) => (d, 0),
        },
        None => (d, 0),
    }
}

fn finding(gpa: u64, class: Class, old: &[u8], new: &[u8], map: Option<&KernelMap>) -> Finding {
    let (symbol, offset) = symbol(gpa, map);
    Finding {
        region: map.map_or(Region::Other, |m| m.region(gpa)),
        class,
        symbol,
        offset,
        address: address(gpa, map),
        length: old.len() as u64,
        before: hex(old),
        after: hex(new),
    }
}

/// One difference on a page before it becomes a [`Finding`]: the bytes
/// `start..end` of the page. Kept this small so every page can be
/// classified in full while only the findings that are reported get their
/// strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Hit {
    start: usize,
    end: usize,
    class: Class,
}

impl Hit {
    fn finding(
        &self,
        gpa: u64,
        old: &[u8; 4096],
        new: &[u8; 4096],
        map: Option<&KernelMap>,
    ) -> Finding {
        let (s, e) = (self.start, self.end);
        finding(gpa + s as u64, self.class, &old[s..e], &new[s..e], map)
    }
}

/// Maximal runs `[start, end)` of differing bytes.
fn runs(old: &[u8; 4096], new: &[u8; 4096]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < old.len() {
        if old[i] == new[i] {
            i += 1;
            continue;
        }
        let start = i;
        while i < old.len() && old[i] != new[i] {
            i += 1;
        }
        out.push((start, i));
    }
    out
}

/// Findings for one page. On aarch64 a run in code (or anywhere without a
/// map) whose aligned instruction words are all self-patches yields one
/// self-patch per word (so a NOP/B pair sharing a byte is still one
/// instruction). On x86_64, whose instructions are not aligned, a run that
/// fits inside one 5-byte or 2-byte instruction the kernel patches (see
/// [`is_self_patch_x86`]) is one self-patch of that length. Any other run
/// is one `Modified` finding.
pub fn page_findings_for(
    arch: Arch,
    gpa: u64,
    old: &[u8; 4096],
    new: &[u8; 4096],
    map: Option<&KernelMap>,
    out: &mut Vec<(u64, Finding)>,
) {
    page_findings_with(arch, gpa, old, new, map, None, out)
}

/// [`page_findings_for`] checked against the kernel's patch sites: with
/// `sites`, only a change at a listed site, in a form the kernel writes
/// there, is a self-patch. Without them the shape alone decides (see
/// [`is_self_patch`] and [`is_self_patch_x86`]), and `memory.json` says the
/// sites were not checked.
pub fn page_findings_with(
    arch: Arch,
    gpa: u64,
    old: &[u8; 4096],
    new: &[u8; 4096],
    map: Option<&KernelMap>,
    sites: Option<&PatchSites>,
    out: &mut Vec<(u64, Finding)>,
) {
    for h in page_hits(arch, gpa, old, new, map, sites) {
        out.push((gpa + h.start as u64, h.finding(gpa, old, new, map)));
    }
}

/// The differences of one page, in the order they are found (see
/// [`page_findings_with`]).
fn page_hits(
    arch: Arch,
    gpa: u64,
    old: &[u8; 4096],
    new: &[u8; 4096],
    map: Option<&KernelMap>,
    sites: Option<&PatchSites>,
) -> Vec<Hit> {
    let mut out = Vec::new();
    if arch == Arch::X86_64 {
        page_hits_x86(gpa, old, new, map, sites, &mut out);
        return out;
    }
    // End of the last word already reported as a self-patch: a flip whose
    // middle byte is unchanged splits into two runs in the same word.
    let mut patched_end = 0;
    for (s, e) in runs(old, new) {
        let start = gpa + s as u64;
        let patchable = map.is_none_or(|m| m.region(start) == Region::Code);
        if patchable {
            let (ws, we) = ((s / 4 * 4).max(patched_end), e.div_ceil(4) * 4);
            if ws >= we {
                continue;
            }
            let all = (ws..we).step_by(4).all(|w| {
                let g = gpa + w as u64;
                match sites {
                    Some(st) => a64_site_patch(&old[w..w + 4], &new[w..w + 4], g, st),
                    None => is_self_patch(&old[w..w + 4], &new[w..w + 4], map.map(|m| (m, g))),
                }
            });
            if all {
                for w in (ws..we).step_by(4) {
                    out.push(Hit {
                        start: w,
                        end: w + 4,
                        class: Class::SelfPatch,
                    });
                }
                patched_end = we;
                continue;
            }
        }
        out.push(Hit {
            start: s,
            end: e,
            class: Class::Modified,
        });
    }
    out
}

fn page_hits_x86(
    gpa: u64,
    old: &[u8; 4096],
    new: &[u8; 4096],
    map: Option<&KernelMap>,
    sites: Option<&PatchSites>,
    out: &mut Vec<Hit>,
) {
    // End of the last instruction reported as a self-patch: a flip whose
    // middle bytes are unchanged splits into runs inside one instruction.
    let mut patched_end = 0;
    for (s, e) in runs(old, new) {
        // A run that starts inside an instruction already reported as a
        // self-patch is checked from that instruction's end on, so bytes
        // past it are never hidden behind it.
        let s = s.max(patched_end);
        if s >= e {
            continue;
        }
        let start = gpa + s as u64;
        let patchable = map.is_none_or(|m| m.region(start) == Region::Code);
        if patchable {
            // The instruction may start up to len - 1 bytes before the run
            // (a retargeted call keeps its opcode byte).
            let window = if let Some(st) = sites {
                let lo = gpa + s.saturating_sub(4) as u64;
                st.starting_in(lo, gpa + s as u64)
                    .into_iter()
                    .find_map(|(g, site)| {
                        let w = (g - gpa) as usize;
                        let lens: &[usize] = match site {
                            Site::Jump(_) => &[5, 2],
                            Site::Call => &[5],
                        };
                        lens.iter()
                            .copied()
                            .find(|&len| {
                                w >= patched_end
                                    && e <= w + len
                                    && w + len <= old.len()
                                    && old[w..w + len] != new[w..w + len]
                                    && x86_site_form(&old[w..w + len], g, site, map)
                                    && x86_site_form(&new[w..w + len], g, site, map)
                            })
                            .map(|len| (w, len))
                    })
            } else {
                [5usize, 2].into_iter().find_map(|len| {
                    (s.saturating_sub(len - 1)..=s)
                        .filter(|&w| w >= patched_end && e <= w + len && w + len <= old.len())
                        .find(|&w| {
                            let at = map.map(|m| (m, gpa + w as u64));
                            is_self_patch_x86(&old[w..w + len], &new[w..w + len], at)
                        })
                        .map(|w| (w, len))
                })
            };
            if let Some((w, len)) = window {
                out.push(Hit {
                    start: w,
                    end: w + len,
                    class: Class::SelfPatch,
                });
                patched_end = w + len;
                continue;
            }
        }
        out.push(Hit {
            start: s,
            end: e,
            class: Class::Modified,
        });
    }
}

/// Replaces the `Modified` hits of a page with one `Modified` hit from the
/// first one's start to the last one's end, when there are more than
/// [`MAX_PAGE_MODIFIED`]. Such a page was rewritten, not patched at a few
/// places, and one finding says so without filling the report with runs.
/// Self-patches are kept, so their count stays exact. `hits` is sorted by
/// start and stays so.
fn collapse_modified(hits: &mut Vec<Hit>) {
    let modified = || hits.iter().filter(|h| h.class == Class::Modified);
    if modified().count() <= MAX_PAGE_MODIFIED {
        return;
    }
    let start = modified().map(|h| h.start).min().expect("counted above");
    let end = modified().map(|h| h.end).max().expect("counted above");
    hits.retain(|h| h.class != Class::Modified);
    let at = hits.partition_point(|h| h.start < start);
    hits.insert(
        at,
        Hit {
            start,
            end,
            class: Class::Modified,
        },
    );
}

/// The outcome of a comparison. The verdict fields cover every finding,
/// including those cut by the cap. A page with more than
/// [`MAX_PAGE_MODIFIED`] modified runs counts as one finding (see
/// [`collapse_modified`]).
#[derive(Debug)]
pub struct CompareResult {
    /// Sorted by address, capped at 500 plus a final `… and N more` whose
    /// class is the worst among the cut findings.
    pub findings: Vec<Finding>,
    /// Addresses of written pages that equal their baseline.
    pub restored: Vec<String>,
    pub any_modified: bool,
    pub self_patch_sites: usize,
    pub total: usize,
}

/// Compare every written page with its baseline, for this host's guest.
pub fn compare(
    baseline: &Baseline,
    state: &State,
    map: Option<&KernelMap>,
    sites: Option<&PatchSites>,
) -> CompareResult {
    compare_with(HOST, baseline, state, map, sites)
}

/// [`compare`] with the self patch classifier of `arch`.
pub fn compare_for(
    arch: Arch,
    baseline: &Baseline,
    state: &State,
    map: Option<&KernelMap>,
) -> CompareResult {
    compare_with(arch, baseline, state, map, None)
}

/// [`compare_for`] with the kernel's patch sites (see [`page_findings_with`]).
pub fn compare_with(
    arch: Arch,
    baseline: &Baseline,
    state: &State,
    map: Option<&KernelMap>,
    sites: Option<&PatchSites>,
) -> CompareResult {
    // Findings are counted as they are found, and only the first
    // MAX_FINDINGS are turned into `Finding`s with their strings: a guest
    // with kernel write can make every other byte of kernel text differ,
    // millions of runs, and building them all before the cap took
    // gigabytes. Pages come in address order and each page's hits are
    // sorted, so the kept ones are the lowest addresses, as before.
    let mut findings: Vec<Finding> = Vec::new();
    let mut restored = Vec::new();
    let mut total = 0;
    let mut any_modified = false;
    let mut self_patch_sites = 0;
    let mut cut_modified = false;
    for (&gpa, cur) in &state.pages {
        let Some(base) = baseline.page(gpa) else {
            continue;
        };
        if base == cur {
            restored.push(address(gpa, map));
            continue;
        }
        let mut hits = page_hits(arch, gpa, base, cur, map, sites);
        hits.sort_by_key(|h| h.start);
        collapse_modified(&mut hits);
        for h in hits {
            total += 1;
            match h.class {
                Class::Modified => any_modified = true,
                Class::SelfPatch => self_patch_sites += 1,
            }
            if findings.len() < MAX_FINDINGS {
                findings.push(h.finding(gpa, base, cur, map));
            } else if h.class == Class::Modified {
                cut_modified = true;
            }
        }
    }
    let cut_class = if cut_modified {
        Class::Modified
    } else {
        Class::SelfPatch
    };
    if total > MAX_FINDINGS {
        findings.push(Finding {
            region: Region::Other,
            class: cut_class,
            symbol: format!("… and {} more", total - MAX_FINDINGS),
            offset: 0,
            address: String::new(),
            length: 0,
            before: String::new(),
            after: String::new(),
        });
    }
    CompareResult {
        findings,
        restored,
        any_modified,
        self_patch_sites,
        total,
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PageCounts {
    pub code: u64,
    pub rodata: u64,
    pub data: u64,
    pub other: u64,
}

/// Pages per region; kernel bss counts as data, and everything is `other`
/// without a map.
pub fn count_pages(gpas: &[u64], map: Option<&KernelMap>) -> PageCounts {
    let mut c = PageCounts::default();
    for &g in gpas {
        match map.map_or(Region::Other, |m| m.region(g)) {
            Region::Code => c.code += 1,
            Region::Rodata => c.rodata += 1,
            Region::Data | Region::Bss => c.data += 1,
            Region::Other => c.other += 1,
        }
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    // Code 0x80200000-0x80203fff, rodata 0x80204000-0x80205fff,
    // data 0x80206000-0x80206fff, bss 0x80207000-0x80207fff.
    const MAP: &str = "# iomem\n\
80000000-801fffff : System RAM\n\
  80200000-80203fff : Kernel code\n\
  80204000-80205fff : Kernel rodata\n\
  80206000-80206fff : Kernel data\n\
  80207000-80207fff : Kernel bss\n\
# kallsyms\n\
ffff800008010000 T _text\n\
ffff800008010000 T _stext\n\
ffff800008010030 t foo\n\
ffff800008011000 T bar\n";

    const LOAD: u64 = 0x8020_0000;
    const VA: u64 = 0xffff_8000_0801_0000;
    const NOP: [u8; 4] = [0x1f, 0x20, 0x03, 0xd5];
    const B: [u8; 4] = [0x10, 0x00, 0x00, 0x14];

    fn map() -> KernelMap {
        KernelMap::parse(MAP).unwrap()
    }

    /// An image whose page `n` is filled with byte `n + 1`, `pages` long,
    /// with the last page cut short by 100 bytes.
    fn image(pages: usize) -> Vec<u8> {
        let mut v: Vec<u8> = (0..pages * 4096).map(|i| (i / 4096) as u8 + 1).collect();
        v.truncate(v.len() - 100);
        v
    }

    /// `compare` follows the host; the arm64 fixtures below ask for the
    /// aarch64 classifier explicitly so they hold on an x86_64 host too.
    #[test]
    fn compare_uses_the_host_classifier() {
        let m = map();
        let mut old = [0u8; 4096];
        let mut new = [0u8; 4096];
        old[0x30..0x34].copy_from_slice(&NOP);
        new[0x30..0x34].copy_from_slice(&B);
        let mut out = Vec::new();
        page_findings_for(HOST, LOAD, &old, &new, Some(&m), &mut out);
        let expect = if HOST == Arch::Aarch64 {
            Class::SelfPatch
        } else {
            Class::Modified
        };
        assert_eq!(out[0].1.class, expect);
    }

    #[test]
    fn baseline_prefers_login_page_over_image() {
        let m = map();
        let img = image(6);
        let mut login = BTreeMap::new();
        login.insert(LOAD + 0x1000, [0xaa; 4096]);
        login.insert(LOAD + 0x6000, [0xbb; 4096]); // data: not stored
        let b = Baseline::from_image_and_login(&img, LOAD, &login, Some(&m));
        assert_eq!(b.page(LOAD), Some(&[1u8; 4096]));
        assert_eq!(b.page(LOAD + 0x1000), Some(&[0xaa; 4096]));
        assert_eq!(b.page(LOAD + 0x4000), Some(&[5u8; 4096])); // rodata
        let last = b.page(LOAD + 0x5000).unwrap();
        assert_eq!(last[..3996], [6u8; 3996]);
        assert_eq!(last[3996..], [0u8; 100]); // beyond the image: zero
        assert_eq!(b.page(LOAD + 0x6000), None);
        assert_eq!(b.page(LOAD + 0x7000), None);
        assert_eq!(b.page(0x9000_0000), None);
    }

    #[test]
    fn self_patch_rule_without_a_map() {
        let b2 = [0xff, 0xff, 0xff, 0x17]; // B backwards
        assert!(is_self_patch(&NOP, &B, None));
        assert!(is_self_patch(&B, &NOP, None));
        assert!(is_self_patch(&B, &b2, None));
        assert!(!is_self_patch(&NOP, &[0, 0, 0, 0], None));
        assert!(!is_self_patch(&[0x00, 0x00, 0x00, 0x94], &NOP, None)); // BL
        assert!(!is_self_patch(&[NOP, NOP].concat(), &[B, B].concat(), None));
    }

    #[test]
    fn self_patch_rule_with_a_map() {
        let m = map();
        let at = |gpa: u64| Some((&m, gpa));
        // B +0x40 from the first code page: still in code.
        assert!(is_self_patch(&NOP, &B, at(LOAD)), "NOP→B into code");
        assert!(is_self_patch(&B, &NOP, at(LOAD)), "B→NOP into code");
        // B −4 from the start of code: before it.
        let back = [0xff, 0xff, 0xff, 0x17];
        assert!(!is_self_patch(&NOP, &back, at(LOAD)), "NOP→B outside");
        assert!(is_self_patch(&NOP, &back, at(LOAD + 8)));
        // B +0x40 from the last code word: into rodata.
        assert!(!is_self_patch(&NOP, &B, at(LOAD + 0x3ffc)), "into rodata");
        assert!(!is_self_patch(&B, &NOP, at(LOAD + 0x3ffc)));
        // B → B (an inline hook retargeting a branch) is not the kernel's.
        let b8 = [0x08, 0x00, 0x00, 0x14];
        assert!(!is_self_patch(&B, &b8, at(LOAD)), "B→B");
        assert!(!is_self_patch(&NOP, &NOP, at(LOAD)));
        assert!(!is_self_patch(&NOP, &[0x00, 0x00, 0x00, 0x94], at(LOAD))); // BL
        assert!(!is_self_patch(&NOP, &B, at(LOAD + 2)), "unaligned");
        assert!(!is_self_patch(&NOP, &B, at(0x9000_0000)), "outside the map");
        assert_eq!(b_target(u32::from_le_bytes(back), 0x1000), Some(0xffc));
        assert_eq!(b_target(u32::from_le_bytes(B), 0x1000), Some(0x1040));
    }

    const NOP5: [u8; 5] = [0x0f, 0x1f, 0x44, 0x00, 0x00];
    const NOP2: [u8; 2] = [0x66, 0x90];
    const RET5: [u8; 5] = [0xc3, 0xcc, 0xcc, 0xcc, 0xcc];

    fn jmp(rel: i32) -> [u8; 5] {
        let r = rel.to_le_bytes();
        [0xe9, r[0], r[1], r[2], r[3]]
    }

    fn call(rel: i32) -> [u8; 5] {
        let r = rel.to_le_bytes();
        [0xe8, r[0], r[1], r[2], r[3]]
    }

    #[test]
    fn x86_self_patch_rule_without_a_map() {
        assert!(is_self_patch_x86(&NOP5, &jmp(0x100), None));
        assert!(is_self_patch_x86(&jmp(-0x100), &NOP5, None));
        assert!(is_self_patch_x86(&call(0x40), &jmp(0x40), None));
        assert!(is_self_patch_x86(&NOP5, &RET5, None));
        assert!(is_self_patch_x86(&NOP2, &[0xeb, 0x10], None));
        assert!(is_self_patch_x86(&[0xeb, 0xf0], &NOP2, None));
        assert!(!is_self_patch_x86(
            &NOP5,
            &[0x90, 0x90, 0x90, 0x90, 0x90],
            None
        ));
        assert!(!is_self_patch_x86(&NOP5, &[0xcc; 5], None));
        assert!(!is_self_patch_x86(&NOP2, &[0xcd, 0x80], None));
        assert!(!is_self_patch_x86(&NOP5[..4], &jmp(1)[..4], None));
        assert!(!is_self_patch_x86(&[0u8; 3], &[1u8; 3], None));
    }

    #[test]
    fn x86_self_patch_rule_with_a_map() {
        let m = map();
        let at = LOAD + 0x100;
        // jmp from code into code: pc + 5 + rel lands in Kernel code.
        assert!(is_self_patch_x86(&NOP5, &jmp(0x100), Some((&m, at))));
        assert!(is_self_patch_x86(&call(0x100), &NOP5, Some((&m, at))));
        assert!(is_self_patch_x86(&NOP2, &[0xeb, 0x10], Some((&m, at))));
        // jmp into data (code is LOAD..+0x4000, data from +0x6000).
        assert!(!is_self_patch_x86(&NOP5, &jmp(0x6000), Some((&m, at))));
        // A short jump landing outside kernel code.
        assert!(!is_self_patch_x86(
            &NOP2,
            &[0xeb, 0x10],
            Some((&m, LOAD + 0x3ff0))
        ));
        // A ret needs no target.
        assert!(is_self_patch_x86(&call(0x100), &RET5, Some((&m, at))));
        // Outside kernel code it is never self patching.
        assert!(!is_self_patch_x86(
            &NOP5,
            &jmp(0x10),
            Some((&m, LOAD + 0x6100))
        ));
    }

    #[test]
    fn x86_page_findings_classify_runs() {
        let m = map();
        let mut old = [0u8; 4096];
        let mut new = [0u8; 4096];
        old[0x10..0x15].copy_from_slice(&NOP5);
        new[0x10..0x15].copy_from_slice(&jmp(0x100));
        old[0x40..0x42].copy_from_slice(&NOP2);
        new[0x40..0x42].copy_from_slice(&[0xeb, 0x08]);
        old[0x80..0x83].copy_from_slice(&[1, 2, 3]);
        new[0x80..0x83].copy_from_slice(&[4, 5, 6]);
        let mut out = Vec::new();
        page_findings_for(Arch::X86_64, LOAD, &old, &new, Some(&m), &mut out);
        let classes: Vec<(u64, Class, u64)> =
            out.iter().map(|(g, f)| (*g, f.class, f.length)).collect();
        assert_eq!(
            classes,
            vec![
                (LOAD + 0x10, Class::SelfPatch, 5),
                (LOAD + 0x40, Class::SelfPatch, 2),
                (LOAD + 0x80, Class::Modified, 3),
            ]
        );
        assert_eq!(out[0].1.before, "0f1f440000");
        assert_eq!(out[0].1.after, "e900010000");
        // The aarch64 classifier sees none of these as self patching.
        let mut out = Vec::new();
        page_findings_for(Arch::Aarch64, LOAD, &old, &new, Some(&m), &mut out);
        assert!(out.iter().all(|(_, f)| f.class == Class::Modified));
    }

    #[test]
    fn hook_shaped_flips_are_modified() {
        let m = map();
        let img = image(6);
        let mut base = [1u8; 4096];
        base[0..4].copy_from_slice(&B);
        base[8..12].copy_from_slice(&NOP);
        let mut login = BTreeMap::new();
        login.insert(LOAD + 0x3000, base);
        let b = Baseline::from_image_and_login(&img, LOAD, &login, Some(&m));
        let mut cur = base;
        cur[0..4].copy_from_slice(&[0x20, 0x00, 0x00, 0x14]); // B → B
        cur[8..12].copy_from_slice(&[0x00, 0x08, 0x00, 0x14]); // NOP → B +0x2000: rodata
        let mut state = State::default();
        state.pages.insert(LOAD + 0x3000, cur);
        let r = compare_for(Arch::Aarch64, &b, &state, Some(&m));
        assert!(r.any_modified);
        assert_eq!(r.self_patch_sites, 0);
        assert!(
            r.findings.iter().all(|f| f.class == Class::Modified),
            "{:#?}",
            r.findings
        );
    }

    #[test]
    fn compare_finds_and_classifies() {
        let m = map();
        let img = image(6);
        let mut base0 = [1u8; 4096];
        base0[128..132].copy_from_slice(&NOP);
        let mut login = BTreeMap::new();
        login.insert(LOAD + 0x1000, base0);
        let b = Baseline::from_image_and_login(&img, LOAD, &login, Some(&m));

        let mut state = State::default();
        let mut p0 = [1u8; 4096];
        p0[64..72].copy_from_slice(&[9, 9, 9, 9, 9, 9, 9, 9]);
        state.pages.insert(LOAD, p0);
        let mut p1 = base0;
        p1[128..132].copy_from_slice(&B);
        state.pages.insert(LOAD + 0x1000, p1);
        let mut r = [5u8; 4096];
        r[0..4].copy_from_slice(&[0x1f, 0x20, 0x03, 0xd5]);
        r[0] = 7;
        state.pages.insert(LOAD + 0x4000, r);

        let CompareResult {
            findings: f,
            restored,
            ..
        } = compare_for(Arch::Aarch64, &b, &state, Some(&m));
        assert!(restored.is_empty(), "{restored:?}");
        assert_eq!(f.len(), 3, "{f:#?}");
        assert_eq!(
            f[0],
            Finding {
                region: Region::Code,
                class: Class::Modified,
                symbol: "foo".into(),
                offset: 0x10,
                address: format!("{:#x}", VA + 64),
                length: 8,
                before: "0101010101010101".into(),
                after: "0909090909090909".into(),
            }
        );
        assert_eq!(f[1].class, Class::SelfPatch);
        assert_eq!(f[1].region, Region::Code);
        assert_eq!(f[1].symbol, "bar");
        assert_eq!(f[1].offset, 128);
        assert_eq!(f[1].length, 4);
        assert_eq!(f[1].before, "1f2003d5");
        assert_eq!(f[1].after, "10000014");
        assert_eq!(f[2].region, Region::Rodata);
        assert_eq!(f[2].class, Class::Modified);
        assert_eq!(f[2].symbol, "rodata");
        assert_eq!(f[2].length, 4);
        let json = serde_json::to_value(&f[1]).unwrap();
        assert_eq!(json["class"], "self_patch");
        assert_eq!(json["region"], "code");
    }

    #[test]
    fn self_patch_with_a_byte_in_common_is_one_instruction() {
        let m = map();
        let img = image(6);
        let mut login = BTreeMap::new();
        let mut base = [1u8; 4096];
        base[8..12].copy_from_slice(&NOP);
        login.insert(LOAD, base);
        let b = Baseline::from_image_and_login(&img, LOAD, &login, Some(&m));
        let mut cur = base;
        cur[8..12].copy_from_slice(&[0x1f, 0x00, 0x00, 0x14]); // B, first byte equal
        let mut state = State::default();
        state.pages.insert(LOAD, cur);
        let f = compare_for(Arch::Aarch64, &b, &state, Some(&m)).findings;
        assert_eq!(f.len(), 1, "{f:#?}");
        assert_eq!(f[0].class, Class::SelfPatch);
        assert_eq!(f[0].address, format!("{:#x}", VA + 8));
        assert_eq!(f[0].length, 4);
    }

    #[test]
    fn restored_page_leaves_findings() {
        let m = map();
        let img = image(6);
        let b = Baseline::from_image_and_login(&img, LOAD, &BTreeMap::new(), Some(&m));
        let mut state = State::default();
        state.pages.insert(LOAD + 0x2000, [3u8; 4096]);
        let CompareResult {
            findings: f,
            restored,
            ..
        } = compare_for(Arch::Aarch64, &b, &state, Some(&m));
        assert!(f.is_empty(), "{f:#?}");
        assert_eq!(restored, vec![format!("{:#x}", VA + 0x2000)]);
    }

    #[test]
    fn findings_are_capped() {
        // Without a map the whole Image is the baseline: 20 pages, each
        // with MAX_PAGE_MODIFIED one-byte runs (not merged), 1280 in all.
        // A constant fill, so no changed word looks like a NOP or a branch.
        let img = vec![1u8; 20 * 4096];
        let b = Baseline::from_image_and_login(&img, LOAD, &BTreeMap::new(), None);
        let mut state = State::default();
        for i in 0..20u64 {
            let mut p = [1u8; 4096];
            for j in (0..MAX_PAGE_MODIFIED * 2).step_by(2) {
                p[j] = 0xee;
            }
            state.pages.insert(LOAD + i * 0x1000, p);
        }
        let r = compare_for(Arch::Aarch64, &b, &state, None);
        assert_eq!(
            (r.total, r.any_modified, r.self_patch_sites),
            (1280, true, 0)
        );
        let f = r.findings;
        assert_eq!(f.len(), 501);
        assert_eq!(f[500].symbol, "… and 780 more");
        assert_eq!(f[500].class, Class::Modified);
        assert_eq!(f[500].length, 0);
        assert_eq!(f[500].before, "");
        assert_eq!(f[500].after, "");
        assert_eq!(f[0].address, format!("{LOAD:#x}"));
        // 500 = 7 full pages of 64, then 52 into the eighth.
        assert_eq!(f[499].address, format!("{:#x}", LOAD + 7 * 0x1000 + 51 * 2));
    }

    #[test]
    fn a_page_of_many_modified_runs_is_one_finding() {
        let m = map();
        let img = image(6);
        let b = Baseline::from_image_and_login(&img, LOAD, &BTreeMap::new(), Some(&m));
        let mut state = State::default();
        // Every other byte differs: 2048 runs per page, 2 pages.
        for (i, n) in [(0u64, 1u8), (1, 2)] {
            let mut p = [n; 4096];
            for j in (0..4096).step_by(2) {
                p[j] = 0xee;
            }
            state.pages.insert(LOAD + i * 0x1000, p);
        }
        let r = compare_for(Arch::Aarch64, &b, &state, Some(&m));
        assert_eq!((r.total, r.any_modified, r.self_patch_sites), (2, true, 0));
        let f = r.findings;
        assert_eq!(f.len(), 2, "{f:#?}");
        assert_eq!(f[0].address, format!("{VA:#x}"));
        assert_eq!(f[0].class, Class::Modified);
        assert_eq!(f[0].length, 4095);
        assert_eq!(f[0].before, "01".repeat(HEX_BYTES));
        assert_eq!(f[0].after, "ee01".repeat(HEX_BYTES / 2));
        assert_eq!(f[1].address, format!("{:#x}", VA + 0x1000));
    }

    #[test]
    fn merging_keeps_self_patches_and_order() {
        let m = map();
        // Words 0..4 flip NOP to B (self-patches); then 65 one-byte
        // changes at the page's end, past them.
        let (b, mut state) = nops_flipped(4);
        let p = state.pages.get_mut(&LOAD).unwrap();
        for k in 0..=MAX_PAGE_MODIFIED {
            p[4095 - k * 8] ^= 0xff;
        }
        let r = compare_for(Arch::Aarch64, &b, &state, Some(&m));
        let got: Vec<Class> = r.findings.iter().map(|f| f.class).collect();
        assert_eq!(
            got,
            [&[Class::SelfPatch; 4][..], &[Class::Modified]].concat()
        );
        assert_eq!((r.total, r.self_patch_sites), (5, 4));
        let first = 4095 - MAX_PAGE_MODIFIED * 8;
        assert_eq!(r.findings[4].address, format!("{:#x}", VA + first as u64));
        assert_eq!(r.findings[4].length, (4096 - first) as u64);
        // One run fewer stays one finding per run.
        let (b, mut state) = nops_flipped(0);
        let p = state.pages.get_mut(&LOAD).unwrap();
        for k in 0..MAX_PAGE_MODIFIED {
            p[4095 - k * 8] ^= 0xff;
        }
        let r = compare_for(Arch::Aarch64, &b, &state, Some(&m));
        assert_eq!(r.total, MAX_PAGE_MODIFIED);
    }

    #[test]
    fn cut_findings_are_not_built() {
        // Many pages fully rewritten: memory and findings stay bounded,
        // and the verdict still counts them.
        let img = vec![1u8; 999 * 4096];
        let b = Baseline::from_image_and_login(&img, LOAD, &BTreeMap::new(), None);
        let mut state = State::default();
        for i in 0..999u64 {
            let mut p = [1u8; 4096];
            for j in (0..4096).step_by(2) {
                p[j] = 0xfe;
            }
            state.pages.insert(LOAD + i * 0x1000, p);
        }
        let r = compare_for(Arch::X86_64, &b, &state, None);
        assert_eq!(r.total, 999);
        assert!(r.any_modified);
        assert_eq!(r.findings.len(), 501);
        assert_eq!(r.findings[500].symbol, "… and 499 more");
        assert_eq!(r.findings[500].class, Class::Modified);
    }

    #[test]
    fn without_a_map_findings_are_physical() {
        let img = image(2);
        let b = Baseline::from_image_and_login(&img, LOAD, &BTreeMap::new(), None);
        assert_eq!(b.page(LOAD + 0x1000).unwrap()[..3996], [2u8; 3996]);
        assert_eq!(b.page(LOAD + 0x2000), None);
        let mut state = State::default();
        let mut p = [2u8; 4096];
        p[3996..].fill(0);
        p[4000] = 1;
        state.pages.insert(LOAD + 0x1000, p);
        let f = compare_for(Arch::Aarch64, &b, &state, None).findings;
        assert_eq!(f.len(), 1, "{f:#?}");
        assert_eq!(f[0].region, Region::Other);
        assert_eq!(f[0].class, Class::Modified);
        assert_eq!(f[0].address, "0x80201fa0");
        assert_eq!(f[0].before, "00");
        assert_eq!(f[0].after, "01");
    }

    #[test]
    fn nop_to_b_with_middle_byte_kept_is_one_finding() {
        // Without a map: a `B` keeping NOP's second byte jumps 32 KiB, past
        // the test map's 16 KiB of code.
        let img = image(6);
        let mut base = [1u8; 4096];
        base[8..12].copy_from_slice(&NOP);
        let mut login = BTreeMap::new();
        login.insert(LOAD, base);
        let b = Baseline::from_image_and_login(&img, LOAD, &login, None);
        let mut cur = base;
        cur[8..12].copy_from_slice(&[0x00, 0x20, 0x00, 0x14]);
        let mut state = State::default();
        state.pages.insert(LOAD, cur);
        let r = compare_for(Arch::Aarch64, &b, &state, None);
        assert_eq!(r.findings.len(), 1, "{:#?}", r.findings);
        assert_eq!(r.findings[0].class, Class::SelfPatch);
        assert_eq!(r.findings[0].before, "1f2003d5");
        assert_eq!(r.findings[0].after, "00200014");
        assert_eq!(r.self_patch_sites, 1);
    }

    /// Baseline page at `LOAD` of NOPs; state flips the first `n` words to B.
    fn nops_flipped(n: usize) -> (Baseline, State) {
        let m = map();
        let img = image(6);
        let base: [u8; 4096] = std::array::from_fn(|i| NOP[i % 4]);
        let mut login = BTreeMap::new();
        login.insert(LOAD, base);
        let b = Baseline::from_image_and_login(&img, LOAD, &login, Some(&m));
        let mut cur = base;
        for w in 0..n {
            cur[w * 4..w * 4 + 4].copy_from_slice(&B);
        }
        let mut state = State::default();
        state.pages.insert(LOAD, cur);
        (b, state)
    }

    #[test]
    fn many_self_patches_stay_self_patch_past_the_cap() {
        let m = map();
        let (b, state) = nops_flipped(600);
        let r = compare_for(Arch::Aarch64, &b, &state, Some(&m));
        assert!(!r.any_modified);
        assert_eq!(r.self_patch_sites, 600);
        assert_eq!(r.total, 600);
        assert_eq!(r.findings.len(), 501);
        assert_eq!(r.findings[500].symbol, "… and 100 more");
        assert_eq!(r.findings[500].class, Class::SelfPatch);
    }

    #[test]
    fn modified_after_the_cap_still_counts() {
        let m = map();
        let (b, mut state) = nops_flipped(500);
        let mut p = [2u8; 4096];
        p[10] = 9;
        state.pages.insert(LOAD + 0x1000, p);
        let r = compare_for(Arch::Aarch64, &b, &state, Some(&m));
        assert!(r.any_modified);
        assert_eq!(r.self_patch_sites, 500);
        assert_eq!(r.total, 501);
        assert_eq!(r.findings.len(), 501);
        assert!(
            r.findings[..500]
                .iter()
                .all(|f| f.class == Class::SelfPatch)
        );
        assert_eq!(r.findings[500].symbol, "… and 1 more");
        assert_eq!(r.findings[500].class, Class::Modified);
    }

    #[test]
    fn count_pages_by_region() {
        let m = map();
        let gpas = [
            LOAD,
            LOAD + 0x3000,
            LOAD + 0x4000,
            LOAD + 0x6000,
            LOAD + 0x7000,
            0x8000_0000,
            0x9000_0000,
        ];
        assert_eq!(
            count_pages(&gpas, Some(&m)),
            PageCounts {
                code: 2,
                rodata: 1,
                data: 2,
                other: 2
            }
        );
        assert_eq!(
            count_pages(&gpas, None),
            PageCounts {
                code: 0,
                rodata: 0,
                data: 0,
                other: 7
            }
        );
    }

    fn classes(
        arch: Arch,
        old: &[u8; 4096],
        new: &[u8; 4096],
        sites: &PatchSites,
    ) -> Vec<(u64, Class)> {
        let m = map();
        let mut out = Vec::new();
        page_findings_with(arch, LOAD, old, new, Some(&m), Some(sites), &mut out);
        out.into_iter().map(|(g, f)| (g - LOAD, f.class)).collect()
    }

    /// With the kernel's patch sites, a NOP/jump flip is a self-patch only
    /// at a jump label site, and only towards that site's own target. The
    /// same flip anywhere else, or to another target, is a modification.
    #[test]
    fn x86_sites_decide_jump_label_patches() {
        // Jump label at +0x100 whose target is +0x200 (jmp rel32 0xfb).
        let sites = PatchSites::from_parts(&[(LOAD + 0x100, LOAD + 0x200)], &[]);
        let mut old = [0u8; 4096];
        let mut new = [0u8; 4096];
        old[0x100..0x105].copy_from_slice(&NOP5);
        new[0x100..0x105].copy_from_slice(&jmp(0xfb));
        assert_eq!(
            classes(Arch::X86_64, &old, &new, &sites),
            vec![(0x100, Class::SelfPatch)]
        );
        // The same site jumping elsewhere.
        new[0x100..0x105].copy_from_slice(&jmp(0x2fb));
        assert_eq!(
            classes(Arch::X86_64, &old, &new, &sites),
            vec![(0x100, Class::Modified)]
        );
        // NOP to `ret` at a site that is no static call: modified.
        new[0x100..0x105].copy_from_slice(&RET5);
        assert_eq!(
            classes(Arch::X86_64, &old, &new, &sites),
            vec![(0x100, Class::Modified)]
        );
        // A function entry NOP turned into `ret`, with no site there.
        let mut old = [0u8; 4096];
        let mut new = [0u8; 4096];
        old[0x30..0x35].copy_from_slice(&NOP5);
        new[0x30..0x35].copy_from_slice(&RET5);
        assert_eq!(
            classes(Arch::X86_64, &old, &new, &sites),
            vec![(0x30, Class::Modified)]
        );
        // A call retargeted where no site is listed.
        old[0x30..0x35].copy_from_slice(&call(0x100));
        new[0x30..0x35].copy_from_slice(&call(0xfcb));
        assert_eq!(
            classes(Arch::X86_64, &old, &new, &sites),
            vec![(0x31, Class::Modified)]
        );
    }

    #[test]
    fn x86_sites_decide_static_call_patches() {
        // Static call site at +0x50: `bar` starts at +0x1000, `foo` at +0x30.
        let sites = PatchSites::from_parts(&[], &[LOAD + 0x50]);
        let mut old = [0u8; 4096];
        let mut new = [0u8; 4096];
        old[0x50..0x55].copy_from_slice(&call(0x1000 - 0x55));
        new[0x50..0x55].copy_from_slice(&call(0x30 - 0x55));
        assert_eq!(
            classes(Arch::X86_64, &old, &new, &sites),
            vec![(0x50, Class::SelfPatch)]
        );
        new[0x50..0x55].copy_from_slice(&RET5);
        assert_eq!(
            classes(Arch::X86_64, &old, &new, &sites),
            vec![(0x50, Class::SelfPatch)]
        );
        new[0x50..0x55].copy_from_slice(&sites::XOR5);
        assert_eq!(
            classes(Arch::X86_64, &old, &new, &sites),
            vec![(0x50, Class::SelfPatch)]
        );
        // Into the middle of a function: modified.
        new[0x50..0x55].copy_from_slice(&call(0x34 - 0x55));
        assert_eq!(
            classes(Arch::X86_64, &old, &new, &sites),
            vec![(0x51, Class::Modified)]
        );
    }

    #[test]
    fn x86_bytes_past_a_site_patch_are_reported() {
        // Jump label at +0x50 flipped from NOP5 to a jmp whose first rel32
        // byte equals the NOP's, so the flip splits into two runs, and the
        // second run goes on past the instruction into other code.
        let rel: i32 = 0x0101_101f;
        let target = LOAD + 0x55 + rel as u64;
        let sites = PatchSites::from_parts(&[(LOAD + 0x50, target)], &[]);
        let mut old = [0u8; 4096];
        let mut new = [0u8; 4096];
        old[0x50..0x55].copy_from_slice(&sites::NOP5);
        new[0x50..0x55].copy_from_slice(&jmp(rel));
        assert_eq!(new[0x51], old[0x51]);
        new[0x55..0x60].fill(0x90);
        assert_eq!(
            classes(Arch::X86_64, &old, &new, &sites),
            vec![(0x50, Class::SelfPatch), (0x55, Class::Modified)]
        );
    }

    #[test]
    fn arm64_sites_decide_jump_label_patches() {
        // Jump label at +0x30 whose target is +0x70 (B with imm 0x10).
        let sites = PatchSites::from_parts(&[(LOAD + 0x30, LOAD + 0x70)], &[]);
        let mut old = [0u8; 4096];
        let mut new = [0u8; 4096];
        old[0x30..0x34].copy_from_slice(&NOP);
        new[0x30..0x34].copy_from_slice(&B);
        assert_eq!(
            classes(Arch::Aarch64, &old, &new, &sites),
            vec![(0x30, Class::SelfPatch)]
        );
        // Same flip one word later, where no site is.
        let mut old = [0u8; 4096];
        let mut new = [0u8; 4096];
        old[0x34..0x38].copy_from_slice(&NOP);
        new[0x34..0x38].copy_from_slice(&B);
        assert_eq!(
            classes(Arch::Aarch64, &old, &new, &sites),
            vec![(0x34, Class::Modified)]
        );
        // At the site, but to another target.
        let mut old = [0u8; 4096];
        let mut new = [0u8; 4096];
        old[0x30..0x34].copy_from_slice(&NOP);
        new[0x30..0x34].copy_from_slice(&[0x08, 0x00, 0x00, 0x14]);
        assert_eq!(
            classes(Arch::Aarch64, &old, &new, &sites),
            vec![(0x30, Class::Modified)]
        );
    }
}
