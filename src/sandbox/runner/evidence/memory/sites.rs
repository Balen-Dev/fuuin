//! Where the guest kernel patches its own code at run time.
//!
//! After login the only legitimate writes to kernel text are the kernel's
//! own patching: jump labels (static keys) on both architectures, and
//! static calls on x86_64. Each happens at a site the kernel image lists,
//! so a change counts as a self-patch only at one of these sites, and only
//! in a form the kernel itself writes there. A change of the same shape
//! anywhere else is a modification.
//!
//! The sites come from the pinned kernel image, never from the guest:
//!
//! - Jump labels: the `__jump_table` array of `struct jump_entry { s32
//!   code; s32 target; long key; }`, whose two offsets are relative to
//!   their own field. The array is found by scanning the laid-out image
//!   for the longest run of 16-byte entries whose `code` holds, in the
//!   image, a NOP or a jump to exactly `target`. The arm64 `Image` has no
//!   symbol table, and the scan needs none. On both pinned kernels the run
//!   is the whole table (thousands of entries) and the next longest run is
//!   a handful, so a table below [`MIN_JUMP_ENTRIES`] is refused.
//! - Static calls (x86_64): the call sites from `__start_static_call_sites`
//!   to `__stop_static_call_sites` (`struct static_call_site { s32 addr;
//!   s32 key; }`) and the trampolines (`__SCT__*`), from the vmlinux ELF
//!   symbol table.

use super::sparse::Arch;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// Fewest entries a run must have to be taken as the jump table.
pub const MIN_JUMP_ENTRIES: usize = 256;
const JUMP_ENTRY: usize = 16;
const SITE_ENTRY: u64 = 8;
const MAX_SECTIONS: u64 = 512;
const MAX_SYMBOLS: u64 = 4_000_000;
const MAX_NAME: usize = 512;
const MAX_STATIC_CALL_SITES: u64 = 1 << 20;
const SHT_SYMTAB: u32 = 2;
const PT_LOAD: u32 = 1;

const A64_NOP: u32 = 0xd503_201f;
pub const NOP5: [u8; 5] = [0x0f, 0x1f, 0x44, 0x00, 0x00];
pub const NOP2: [u8; 2] = [0x66, 0x90];
/// `ret` padded with `int3`, as a static call trampoline returns.
pub const RET5: [u8; 5] = [0xc3, 0xcc, 0xcc, 0xcc, 0xcc];
/// `cs cs cs xor %eax,%eax`: a static call to `__static_call_return0`.
pub const XOR5: [u8; 5] = [0x2e, 0x2e, 0x2e, 0x31, 0xc0];

/// The patch sites of one kernel image, by guest physical address.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PatchSites {
    /// Jump label instruction -> its jump target.
    jumps: BTreeMap<u64, u64>,
    /// Static call sites and trampolines (x86_64).
    calls: BTreeSet<u64>,
}

/// How many sites were found, for `memory.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SitesSummary {
    pub jump_labels: usize,
    pub static_calls: usize,
}

/// What a site at an address is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Site {
    /// A jump label whose jump goes to this target.
    Jump(u64),
    /// A static call site or trampoline.
    Call,
}

impl PatchSites {
    /// Sites built directly (tests).
    #[cfg(test)]
    pub fn from_parts(jumps: &[(u64, u64)], calls: &[u64]) -> PatchSites {
        PatchSites {
            jumps: jumps.iter().copied().collect(),
            calls: calls.iter().copied().collect(),
        }
    }

    /// The sites of the kernel `file` (the pinned kernel as downloaded),
    /// laid out as `image` from `load_gpa` (see `image::flatten`). `Err`
    /// when the jump table is not found: the classifier then cannot tell
    /// the kernel's patching from anyone else's.
    pub fn find(
        arch: Arch,
        file: &[u8],
        load_gpa: u64,
        image: &[u8],
    ) -> Result<PatchSites, String> {
        let jumps = scan_jump_table(arch, image, load_gpa);
        if jumps.len() < MIN_JUMP_ENTRIES {
            return Err(format!(
                "the kernel image's jump table was not found ({} entries in the longest run)",
                jumps.len()
            ));
        }
        let calls = if arch == Arch::X86_64 {
            static_calls(file, load_gpa, image)?
        } else {
            BTreeSet::new()
        };
        Ok(PatchSites { jumps, calls })
    }

    pub fn summary(&self) -> SitesSummary {
        SitesSummary {
            jump_labels: self.jumps.len(),
            static_calls: self.calls.len(),
        }
    }

    /// The site starting exactly at `gpa`.
    pub fn at(&self, gpa: u64) -> Option<Site> {
        if let Some(t) = self.jumps.get(&gpa) {
            return Some(Site::Jump(*t));
        }
        self.calls.contains(&gpa).then_some(Site::Call)
    }

    /// Sites starting in `lo..=hi`, lowest first.
    pub fn starting_in(&self, lo: u64, hi: u64) -> Vec<(u64, Site)> {
        let mut v: Vec<(u64, Site)> = self
            .jumps
            .range(lo..=hi)
            .map(|(g, t)| (*g, Site::Jump(*t)))
            .chain(self.calls.range(lo..=hi).map(|g| (*g, Site::Call)))
            .collect();
        v.sort_by_key(|(g, _)| *g);
        v
    }
}

fn i32_at(b: &[u8], o: usize) -> Option<i64> {
    let w: [u8; 4] = b.get(o..o.checked_add(4)?)?.try_into().ok()?;
    Some(i64::from(i32::from_le_bytes(w)))
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    let w: [u8; 4] = b.get(o..o.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(w))
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    let w: [u8; 2] = b.get(o..o.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(w))
}

fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    let w: [u8; 8] = b.get(o..o.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(w))
}

/// `base + rel` as an offset inside a buffer of `len` bytes.
fn rel(base: usize, rel: i64, len: usize) -> Option<usize> {
    let t = i64::try_from(base).ok()?.checked_add(rel)?;
    let t = usize::try_from(t).ok()?;
    (t < len).then_some(t)
}

/// The arm64 `B` at offset `at` jumps to offset `to`.
fn a64_b_to(insn: u32, at: usize, to: usize) -> bool {
    if insn & 0xfc00_0000 != 0x1400_0000 {
        return false;
    }
    let imm = i64::from(((insn & 0x03ff_ffff) << 6) as i32 >> 6) * 4;
    rel(at, imm, usize::MAX) == Some(to)
}

/// The x86 `jmp` at the start of `insn` (located at offset `at`) jumps to
/// offset `to`: `jmp rel32` of 5 bytes or `jmp rel8` of 2.
pub fn x86_jmp_to(insn: &[u8], at: usize, to: usize) -> bool {
    match insn {
        [0xe9, a, b, c, d] => {
            let r = i64::from(i32::from_le_bytes([*a, *b, *c, *d]));
            rel(at + 5, r, usize::MAX) == Some(to)
        }
        [0xeb, r] => rel(at + 2, i64::from(*r as i8), usize::MAX) == Some(to),
        _ => false,
    }
}

/// One jump table entry at offset `o` of `image`: `(code, target)` when
/// the image holds, at `code`, a NOP or a jump to exactly `target`.
fn jump_entry(arch: Arch, image: &[u8], o: usize) -> Option<(usize, usize)> {
    let len = image.len();
    let code = rel(o, i32_at(image, o)?, len)?;
    let target = rel(o + 4, i32_at(image, o + 4)?, len)?;
    if code == target {
        return None;
    }
    let ok = match arch {
        Arch::Aarch64 => {
            code % 4 == 0 && target % 4 == 0 && {
                let insn = u32_at(image, code)?;
                insn == A64_NOP || a64_b_to(insn, code, target)
            }
        }
        Arch::X86_64 => {
            let five = image.get(code..code + 5);
            let two = image.get(code..code + 2);
            five == Some(&NOP5[..])
                || two == Some(&NOP2[..])
                || five.is_some_and(|i| x86_jmp_to(i, code, target))
                || two.is_some_and(|i| x86_jmp_to(i, code, target))
        }
    };
    ok.then_some((code, target))
}

/// The longest run of valid jump entries in `image` (8-byte aligned), as
/// instruction gpa -> target gpa.
fn scan_jump_table(arch: Arch, image: &[u8], load_gpa: u64) -> BTreeMap<u64, u64> {
    let mut best: (usize, usize) = (0, 0); // (start offset, entries)
    for phase in [0, 8] {
        let (mut start, mut run) = (0, 0);
        let mut o = phase;
        while o + JUMP_ENTRY <= image.len() {
            if jump_entry(arch, image, o).is_some() {
                if run == 0 {
                    start = o;
                }
                run += 1;
                if run > best.1 {
                    best = (start, run);
                }
            } else {
                run = 0;
            }
            o += JUMP_ENTRY;
        }
    }
    (0..best.1)
        .filter_map(|i| jump_entry(arch, image, best.0 + i * JUMP_ENTRY))
        .map(|(c, t)| (load_gpa + c as u64, load_gpa + t as u64))
        .collect()
}

/// `PT_LOAD` segments of an ELF64 as `(vaddr, paddr, memsz)`.
fn segments(file: &[u8]) -> Option<Vec<(u64, u64, u64)>> {
    let phoff = usize::try_from(u64_at(file, 32)?).ok()?;
    let (entsize, num) = (
        usize::from(u16_at(file, 54)?),
        usize::from(u16_at(file, 56)?),
    );
    if entsize != 56 || num > 64 {
        return None;
    }
    let mut v = Vec::new();
    for i in 0..num {
        let h = phoff.checked_add(i * 56)?;
        if u32_at(file, h)? != PT_LOAD {
            continue;
        }
        v.push((
            u64_at(file, h + 16)?,
            u64_at(file, h + 24)?,
            u64_at(file, h + 40)?,
        ));
    }
    Some(v)
}

/// A kernel virtual address as an offset into the laid-out image.
fn image_offset(segs: &[(u64, u64, u64)], va: u64, load_gpa: u64, len: u64) -> Option<u64> {
    let (v, p, _) = segs.iter().find(|(v, _, m)| va >= *v && va - v < *m)?;
    let off = (p + (va - v)).checked_sub(load_gpa)?;
    (off < len).then_some(off)
}

fn c_name(file: &[u8], at: usize) -> Option<&[u8]> {
    let tail = file.get(at..)?;
    let end = tail.iter().take(MAX_NAME).position(|&b| b == 0)?;
    Some(&tail[..end])
}

/// Static call sites and trampolines of an x86_64 vmlinux, as gpa.
fn static_calls(file: &[u8], load_gpa: u64, image: &[u8]) -> Result<BTreeSet<u64>, String> {
    let len = image.len() as u64;
    let bad = |what: &str| format!("the kernel image's {what} could not be read");
    if file.len() < 64 || &file[..4] != b"\x7fELF" {
        return Err(bad("ELF header"));
    }
    let segs = segments(file).ok_or_else(|| bad("program headers"))?;
    let shoff = u64_at(file, 40).ok_or_else(|| bad("section headers"))? as usize;
    let shentsize = u16_at(file, 58).ok_or_else(|| bad("section headers"))?;
    let shnum = u16_at(file, 60).ok_or_else(|| bad("section headers"))?;
    if shentsize != 64 || u64::from(shnum) > MAX_SECTIONS {
        return Err(bad("section headers"));
    }
    let sh = |i: usize, field: usize| -> Option<u64> {
        u64_at(file, shoff.checked_add(i * 64 + field)?)
    };
    let symtab = (0..usize::from(shnum))
        .find(|&i| u32_at(file, shoff + i * 64 + 4) == Some(SHT_SYMTAB))
        .ok_or_else(|| bad("symbol table"))?;
    let (off, size) = (sh(symtab, 24), sh(symtab, 32));
    let link = u32_at(file, shoff + symtab * 64 + 40).map(|l| l as usize);
    let (Some(off), Some(size), Some(link)) = (off, size, link) else {
        return Err(bad("symbol table"));
    };
    let strtab = sh(link, 24).ok_or_else(|| bad("string table"))? as usize;
    if size / 24 > MAX_SYMBOLS {
        return Err(bad("symbol table"));
    }
    let (mut start, mut stop) = (None, None);
    let mut out = BTreeSet::new();
    for i in 0..(size / 24) as usize {
        let e = (off as usize)
            .checked_add(i * 24)
            .ok_or_else(|| bad("symbol table"))?;
        let name_off = u32_at(file, e).ok_or_else(|| bad("symbol table"))? as usize;
        let value = u64_at(file, e + 8).ok_or_else(|| bad("symbol table"))?;
        let Some(name) = strtab.checked_add(name_off).and_then(|a| c_name(file, a)) else {
            continue;
        };
        match name {
            b"__start_static_call_sites" => start = Some(value),
            b"__stop_static_call_sites" => stop = Some(value),
            n if n.starts_with(b"__SCT__") => {
                if let Some(o) = image_offset(&segs, value, load_gpa, len) {
                    out.insert(load_gpa + o);
                }
            }
            _ => {}
        }
    }
    let (Some(start), Some(stop)) = (start, stop) else {
        return Err(bad("static call site list"));
    };
    let count = stop.saturating_sub(start) / SITE_ENTRY;
    if count > MAX_STATIC_CALL_SITES {
        return Err(bad("static call site list"));
    }
    for i in 0..count {
        let Some(at) = image_offset(&segs, start + i * SITE_ENTRY, load_gpa, len) else {
            continue;
        };
        let at = at as usize;
        if let Some(site) = i32_at(image, at).and_then(|r| rel(at, r, image.len())) {
            out.insert(load_gpa + site as u64);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put32(b: &mut [u8], o: usize, v: i32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// An arm64 image with `n` jump entries from offset 0x1000, each
    /// pointing at a NOP (even) or a `B` to its target (odd) in the text
    /// from offset 0x10000.
    fn arm_image(n: usize) -> Vec<u8> {
        let mut img = vec![0u8; 0x40000];
        for i in 0..n {
            let e = 0x1000 + i * 16;
            let code = 0x10000 + i * 8;
            let target = code + 4;
            put32(&mut img, e, (code - e) as i32);
            put32(&mut img, e + 4, (target - (e + 4)) as i32);
            let insn: u32 = if i % 2 == 0 { A64_NOP } else { 0x1400_0001 };
            img[code..code + 4].copy_from_slice(&insn.to_le_bytes());
        }
        img
    }

    #[test]
    fn finds_an_arm64_jump_table() {
        let img = arm_image(300);
        let s = PatchSites::find(Arch::Aarch64, &img, 0x8020_0000, &img).unwrap();
        assert_eq!(s.summary().jump_labels, 300);
        assert_eq!(s.summary().static_calls, 0);
        assert_eq!(s.at(0x8021_0000), Some(Site::Jump(0x8021_0004)));
        assert_eq!(s.at(0x8021_0004), None);
    }

    #[test]
    fn refuses_a_short_run() {
        let img = arm_image(MIN_JUMP_ENTRIES - 1);
        assert!(PatchSites::find(Arch::Aarch64, &img, 0, &img).is_err());
    }

    #[test]
    fn an_entry_whose_branch_misses_its_target_ends_the_run() {
        let mut img = arm_image(600);
        // Entry 301 (odd: a B) now jumps one instruction further.
        let code = 0x10000 + 301 * 8;
        img[code..code + 4].copy_from_slice(&0x1400_0002u32.to_le_bytes());
        let s = PatchSites::find(Arch::Aarch64, &img, 0, &img).unwrap();
        assert_eq!(s.summary().jump_labels, 301);
    }

    #[test]
    fn x86_jump_forms() {
        assert!(x86_jmp_to(&[0xe9, 0x10, 0, 0, 0], 100, 121));
        assert!(!x86_jmp_to(&[0xe9, 0x10, 0, 0, 0], 100, 120));
        assert!(x86_jmp_to(&[0xeb, 0xfe], 100, 100));
        assert!(!x86_jmp_to(&[0xe8, 0x10, 0, 0, 0], 100, 121));
    }

    #[test]
    fn starting_in_lists_both_kinds() {
        let s = PatchSites::from_parts(&[(10, 50)], &[12]);
        assert_eq!(
            s.starting_in(8, 12),
            vec![(10, Site::Jump(50)), (12, Site::Call)]
        );
        assert!(s.starting_in(13, 20).is_empty());
    }

    /// The pinned kernels, when fetched: the scan finds their whole jump
    /// table (2782 entries on x86_64, as `__start___jump_table` to
    /// `__stop___jump_table` in its symbol table says, 2666 on arm64) and
    /// the x86_64 static calls.
    #[test]
    fn pinned_kernels_have_their_sites_found() {
        for (arch, name, jumps) in [
            (Arch::X86_64, "vmlinux-x86_64", 2782),
            (Arch::Aarch64, "vmlinux-aarch64", 2666),
        ] {
            let path = format!("{}/guest/out/{name}", env!("CARGO_MANIFEST_DIR"));
            let Ok(file) = std::fs::read(&path) else {
                eprintln!("skipped: {path} is not fetched");
                continue;
            };
            let (load, img) = super::super::image::flatten(&file).unwrap();
            let load = if arch == Arch::Aarch64 {
                0x8020_0000
            } else {
                load
            };
            let s = PatchSites::find(arch, &file, load, &img).unwrap();
            assert_eq!(s.summary().jump_labels, jumps, "{name}");
            if arch == Arch::X86_64 {
                assert!(s.summary().static_calls > 1900, "{:?}", s.summary());
            }
        }
    }
}
