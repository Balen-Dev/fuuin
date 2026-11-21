//! Baseline of kernel code/rodata pages and the comparison against it.
//!
//! The baseline is the kernel's state at login: a page the kernel wrote
//! during boot is taken from the login snapshot, every other page from the
//! pristine Image file. Findings are cumulative: every code/rodata page
//! written since login is compared with its baseline page.

use super::sparse::PAGE;
use super::symbols::{KernelMap, Region};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write;

const MAX_FINDINGS: usize = 500;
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

/// Findings for one page. A run in code (or anywhere without a map) whose
/// aligned instruction words are all self-patches yields one self-patch per
/// word (so a NOP/B pair sharing a byte is still one instruction); any other
/// run is one `Modified` finding.
fn page_findings(
    gpa: u64,
    old: &[u8; 4096],
    new: &[u8; 4096],
    map: Option<&KernelMap>,
    out: &mut Vec<(u64, Finding)>,
) {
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
                let at = map.map(|m| (m, gpa + w as u64));
                is_self_patch(&old[w..w + 4], &new[w..w + 4], at)
            });
            if all {
                for w in (ws..we).step_by(4) {
                    let g = gpa + w as u64;
                    let f = finding(g, Class::SelfPatch, &old[w..w + 4], &new[w..w + 4], map);
                    out.push((g, f));
                }
                patched_end = we;
                continue;
            }
        }
        out.push((
            start,
            finding(start, Class::Modified, &old[s..e], &new[s..e], map),
        ));
    }
}

/// The outcome of a comparison. The verdict fields cover every finding,
/// including those cut by the cap.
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

/// Compare every written page with its baseline.
pub fn compare(baseline: &Baseline, state: &State, map: Option<&KernelMap>) -> CompareResult {
    let mut found: Vec<(u64, Finding)> = Vec::new();
    let mut restored = Vec::new();
    for (&gpa, cur) in &state.pages {
        let Some(base) = baseline.page(gpa) else {
            continue;
        };
        if base == cur {
            restored.push(address(gpa, map));
            continue;
        }
        page_findings(gpa, base, cur, map, &mut found);
    }
    found.sort_by_key(|(gpa, _)| *gpa);
    let total = found.len();
    let any_modified = found.iter().any(|(_, f)| f.class == Class::Modified);
    let self_patch_sites = found
        .iter()
        .filter(|(_, f)| f.class == Class::SelfPatch)
        .count();
    let cut_class = if found
        .iter()
        .skip(MAX_FINDINGS)
        .any(|(_, f)| f.class == Class::Modified)
    {
        Class::Modified
    } else {
        Class::SelfPatch
    };
    let mut findings: Vec<Finding> = found
        .into_iter()
        .take(MAX_FINDINGS)
        .map(|(_, f)| f)
        .collect();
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
        let r = compare(&b, &state, Some(&m));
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
        } = compare(&b, &state, Some(&m));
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
        let f = compare(&b, &state, Some(&m)).findings;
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
        } = compare(&b, &state, Some(&m));
        assert!(f.is_empty(), "{f:#?}");
        assert_eq!(restored, vec![format!("{:#x}", VA + 0x2000)]);
    }

    #[test]
    fn findings_are_capped() {
        let m = map();
        let img = image(6);
        let b = Baseline::from_image_and_login(&img, LOAD, &BTreeMap::new(), Some(&m));
        let mut state = State::default();
        // Every other byte differs: 2048 ranges per page, 2 pages.
        for (i, n) in [(0u64, 1u8), (1, 2)] {
            let mut p = [n; 4096];
            for j in (0..4096).step_by(2) {
                p[j] = 0xee;
            }
            state.pages.insert(LOAD + i * 0x1000, p);
        }
        let f = compare(&b, &state, Some(&m)).findings;
        assert_eq!(f.len(), 501);
        assert_eq!(f[500].symbol, "… and 3596 more");
        assert_eq!(f[500].length, 0);
        assert_eq!(f[500].before, "");
        assert_eq!(f[500].after, "");
        assert_eq!(f[0].address, format!("{VA:#x}"));
        assert_eq!(f[499].address, format!("{:#x}", VA + 998));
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
        let f = compare(&b, &state, None).findings;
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
        let r = compare(&b, &state, None);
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
        let r = compare(&b, &state, Some(&m));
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
        let r = compare(&b, &state, Some(&m));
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
}
