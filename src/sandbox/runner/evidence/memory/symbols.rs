//! Kernel map: where the guest kernel's regions and symbols are.
//!
//! The pinned artifact is text: a `# iomem` section (`/proc/iomem` lines)
//! and a `# kallsyms` section (`/proc/kallsyms` lines). The guest produced
//! it, so it is parsed as untrusted input with bounded work.
//!
//! `Kernel code` and `Kernel data` iomem lines are required; `Kernel
//! rodata` and `Kernel bss` are optional (x86 registers them, the arm64
//! guest kernel does not: its `Kernel code` runs from `_stext` through
//! `.rodata`, its `Kernel data` from `_sdata` through `.bss`). The
//! virtual-to-physical offset is `virt(_stext) − phys(Kernel code start)`.
//! Without a `Kernel rodata` line the code/rodata split comes from the
//! symbols that exist without `CONFIG_KALLSYMS_ALL`: `__start_rodata` and
//! `__end_rodata` if both are present, else `_etext`, else the whole
//! `Kernel code` range counts as code.

use super::sparse::GPA_BASE;
use serde::Serialize;

const MAX_LINES: usize = 2_000_000;
const MAX_LINE_BYTES: usize = 512;
/// Kernel regions must lie inside guest RAM's possible span from
/// [`GPA_BASE`] and be at most 1 GiB each.
const MAX_GPA_SPAN: u64 = 64 << 30;
const MAX_RANGE_BYTES: u64 = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Region {
    Code,
    Rodata,
    Data,
    Bss,
    Other,
}

/// Inclusive physical range.
type Range = (u64, u64);

#[derive(Debug)]
pub struct KernelMap {
    /// The `Kernel code` iomem range.
    kcode: Range,
    /// Kernel text: the whole `Kernel code` range, or its part before the
    /// read-only data.
    code: Range,
    rodata: Option<Range>,
    data: Range,
    bss: Option<Range>,
    /// virtual address of `_stext` minus the physical start of kernel code.
    voff: u64,
    /// Code symbols (`T`/`t`/`W`/`w`), sorted by address; a name may repeat
    /// at different addresses.
    syms: Vec<(u64, String)>,
}

fn hex(s: &str) -> Option<u64> {
    u64::from_str_radix(s, 16).ok()
}

fn contains(r: Range, a: u64) -> bool {
    a >= r.0 && a <= r.1
}

fn in_opt(r: Option<Range>, a: u64) -> bool {
    r.is_some_and(|r| contains(r, a))
}

/// A kernel iomem range must lie inside `base..base + 64 GiB` and be at
/// most 1 GiB long.
fn check_range(r: Range, what: &str, base: u64) -> Result<(), String> {
    let inside = r.0 >= base && r.1 < base + MAX_GPA_SPAN;
    if !inside || r.1 - r.0 >= MAX_RANGE_BYTES {
        return Err(format!(
            "kernel map's {what} range {:#x}-{:#x} is outside guest RAM or too long",
            r.0, r.1
        ));
    }
    Ok(())
}

/// One `/proc/kallsyms` line as `(address, type, name)`; `None` for a line
/// that is not one. Fields after the name (a module) are ignored.
pub fn parse_kallsyms_line(line: &str) -> Option<(u64, &str, &str)> {
    let mut f = line.split_whitespace();
    let (addr, ty, name) = (f.next()?, f.next()?, f.next()?);
    Some((hex(addr)?, ty, name))
}

/// Symbols the parser locates the regions with (first occurrence of each).
#[derive(Default)]
struct Anchors {
    stext: Option<u64>,
    etext: Option<u64>,
    start_rodata: Option<u64>,
    end_rodata: Option<u64>,
}

impl KernelMap {
    /// Parses a map of this host's guest layout (see [`GPA_BASE`]).
    pub fn parse(text: &str) -> Result<KernelMap, String> {
        Self::parse_with_base(text, GPA_BASE)
    }

    /// Parses a map whose kernel ranges must lie in guest RAM starting at
    /// `base`: 0 for an x86_64 guest, `0x8000_0000` for an aarch64 one.
    pub fn parse_with_base(text: &str, base: u64) -> Result<KernelMap, String> {
        #[derive(PartialEq)]
        enum Sec {
            None,
            Iomem,
            Kallsyms,
        }
        let mut sec = Sec::None;
        let (mut code, mut rodata, mut data, mut bss) = (None, None, None, None);
        let mut anchors = Anchors::default();
        let mut syms: Vec<(u64, String)> = Vec::new();
        for line in text.lines().take(MAX_LINES) {
            if line.len() > MAX_LINE_BYTES {
                continue;
            }
            let line = line.trim();
            if let Some(h) = line.strip_prefix('#') {
                match h.trim() {
                    "iomem" => sec = Sec::Iomem,
                    "kallsyms" => sec = Sec::Kallsyms,
                    _ => {}
                }
                continue;
            }
            match sec {
                Sec::None => {}
                Sec::Iomem => {
                    let Some((range, name)) = line.split_once(" : ") else {
                        continue;
                    };
                    let Some((a, b)) = range.split_once('-') else {
                        continue;
                    };
                    let (Some(a), Some(b)) = (hex(a), hex(b)) else {
                        continue;
                    };
                    if a > b {
                        continue;
                    }
                    let name = name.trim();
                    let slot = match name {
                        "Kernel code" => &mut code,
                        "Kernel rodata" => &mut rodata,
                        "Kernel data" => &mut data,
                        "Kernel bss" => &mut bss,
                        _ => continue,
                    };
                    if slot.is_none() {
                        check_range((a, b), name, base)?;
                        *slot = Some((a, b));
                    }
                }
                Sec::Kallsyms => {
                    let Some((addr, ty, name)) = parse_kallsyms_line(line) else {
                        continue;
                    };
                    let anchor = match name {
                        "_stext" => Some(&mut anchors.stext),
                        "_etext" => Some(&mut anchors.etext),
                        "__start_rodata" => Some(&mut anchors.start_rodata),
                        "__end_rodata" => Some(&mut anchors.end_rodata),
                        _ => None,
                    };
                    if let Some(a) = anchor {
                        a.get_or_insert(addr);
                    }
                    if matches!(ty, "T" | "t" | "W" | "w") {
                        syms.push((addr, name.to_string()));
                    }
                }
            }
        }
        let need =
            |v: Option<Range>, what: &str| v.ok_or(format!("kernel map has no {what} range"));
        let kcode = need(code, "Kernel code")?;
        let data = need(data, "Kernel data")?;
        let stext = anchors.stext.ok_or("kernel map has no _stext symbol")?;
        let voff = stext
            .checked_sub(kcode.0)
            .ok_or("kernel map's _stext lies below the Kernel code range")?;
        let (code, rodata) = match rodata {
            Some(r) => (kcode, Some(r)),
            None => split_code(kcode, voff, &anchors)?,
        };
        syms.sort_unstable();
        syms.dedup();
        Ok(KernelMap {
            kcode,
            code,
            rodata,
            data,
            bss,
            voff,
            syms,
        })
    }

    pub fn region(&self, gpa: u64) -> Region {
        if contains(self.code, gpa) {
            Region::Code
        } else if in_opt(self.rodata, gpa) {
            Region::Rodata
        } else if contains(self.data, gpa) {
            Region::Data
        } else if in_opt(self.bss, gpa) {
            Region::Bss
        } else {
            Region::Other
        }
    }

    /// Physical start and end (inclusive) of kernel code through bss.
    pub fn kernel_bounds(&self) -> (u64, u64) {
        let ranges = [Some(self.kcode), self.rodata, Some(self.data), self.bss];
        let lo = ranges.iter().flatten().map(|r| r.0).min().unwrap_or(0);
        let hi = ranges.iter().flatten().map(|r| r.1).max().unwrap_or(0);
        (lo, hi)
    }

    pub fn virt_to_phys(&self, va: u64) -> Option<u64> {
        let pa = va.checked_sub(self.voff)?;
        let (lo, hi) = self.kernel_bounds();
        (pa >= lo && pa <= hi).then_some(pa)
    }

    pub fn phys_to_virt(&self, pa: u64) -> Option<u64> {
        let (lo, hi) = self.kernel_bounds();
        if pa < lo || pa > hi {
            return None;
        }
        pa.checked_add(self.voff)
    }

    /// The code symbols (`T`/`t`/`W`/`w`) as `(address, name)`, sorted by
    /// address then name, without repeats.
    pub fn symbols(&self) -> &[(u64, String)] {
        &self.syms
    }

    /// A code symbol starts exactly at physical address `gpa`.
    pub fn is_symbol_start(&self, gpa: u64) -> bool {
        self.phys_to_virt(gpa)
            .is_some_and(|va| self.syms.binary_search_by_key(&va, |s| s.0).is_ok())
    }

    /// The code symbol at or before `va` and the offset into it.
    pub fn nearest_symbol(&self, va: u64) -> Option<(&str, u64)> {
        self.virt_to_phys(va)?;
        let i = self.syms.partition_point(|s| s.0 <= va);
        let (addr, name) = self.syms.get(i.checked_sub(1)?)?;
        Some((name.as_str(), va - addr))
    }

    /// `symbol+0x<off>`, or `code+0x<off>` etc. relative to the region start.
    pub fn describe(&self, gpa: u64) -> String {
        let region = self.region(gpa);
        if region == Region::Code
            && let Some(va) = self.phys_to_virt(gpa)
            && let Some((name, off)) = self.nearest_symbol(va)
        {
            return format!("{name}+{off:#x}");
        }
        let (label, range) = match region {
            Region::Code => ("code", Some(self.code)),
            Region::Rodata => ("rodata", self.rodata),
            Region::Data => ("data", Some(self.data)),
            Region::Bss => ("bss", self.bss),
            Region::Other => ("", None),
        };
        match range {
            Some(r) => format!("{label}+{:#x}", gpa - r.0),
            None => format!("{gpa:#x}"),
        }
    }
}

/// The code and read-only data parts of `kcode` when iomem has no `Kernel
/// rodata` line, from the anchor symbols (see the module comment). Every
/// derived bound must fall inside `kcode`.
fn split_code(kcode: Range, voff: u64, a: &Anchors) -> Result<(Range, Option<Range>), String> {
    // A bound is an exclusive end: it may sit one past the range.
    let phys = |va: u64, what: &str| -> Result<u64, String> {
        va.checked_sub(voff)
            .filter(|&pa| pa > kcode.0 && pa <= kcode.1.saturating_add(1))
            .ok_or(format!(
                "kernel map's {what} lies outside the Kernel code range"
            ))
    };
    let tail = |start: u64, end: u64| (start < end).then(|| (start, end - 1));
    if let (Some(s), Some(e)) = (a.start_rodata, a.end_rodata) {
        let s = phys(s, "__start_rodata")?;
        let e = phys(e, "__end_rodata")?;
        if e < s {
            return Err("kernel map's __end_rodata lies before __start_rodata".into());
        }
        return Ok(((kcode.0, s - 1), tail(s, e)));
    }
    if let Some(t) = a.etext {
        let t = phys(t, "_etext")?;
        return Ok(((kcode.0, t - 1), tail(t, kcode.1.saturating_add(1))));
    }
    Ok((kcode, None))
}

/// The aarch64 guest's kernel map (`guest/kernel-symbols-aarch64.txt`,
/// produced by `guest/make-kernel-symbols.sh`) and its pin from
/// `guest/PINNED.md`; a unit test checks the text against the pin.
pub const MAP_AARCH64: &str = include_str!("../../../../../guest/kernel-symbols-aarch64.txt");
pub const PIN_AARCH64: &str = "3957ab1c9ada5a37550407f861de3319f27e11eda91b44b091523cf8daa8079f";

/// The x86_64 guest's kernel map (`guest/kernel-symbols-x86_64.txt`,
/// produced by `guest/make-kernel-symbols-x86.sh` on an x86_64 Linux host
/// with KVM). Until that script has run the file is a placeholder (see
/// [`is_placeholder`]) and the pin is `None`; a unit test enforces that
/// the two agree.
pub const MAP_X86_64: &str = include_str!("../../../../../guest/kernel-symbols-x86_64.txt");
pub const PIN_X86_64: Option<&str> =
    Some("c041b8872fcf44d5d4441f98b161b885ea3092652f02678731bd4f2f577fe921");

/// First line prefix of a placeholder map file.
pub const PLACEHOLDER_MARK: &str = "# placeholder";

/// File name of this host's kernel map, as `memory.json` records it.
pub const EMBEDDED_NAME: &str = if cfg!(target_arch = "x86_64") {
    "kernel-symbols-x86_64.txt"
} else {
    "kernel-symbols-aarch64.txt"
};

/// SHA-256 pin of this host's map; `None` while the map is a placeholder.
pub const EMBEDDED_SHA256: Option<&str> = if cfg!(target_arch = "x86_64") {
    PIN_X86_64
} else {
    Some(PIN_AARCH64)
};

/// The kernel map of this host's guest, compiled into the binary. Both maps
/// are always compiled in so tests cover both on any host; the guest runs
/// on the host's architecture, which selects this one.
pub const EMBEDDED: &str = if cfg!(target_arch = "x86_64") {
    MAP_X86_64
} else {
    MAP_AARCH64
};

/// True for a map file that is only a placeholder (its first line starts
/// with [`PLACEHOLDER_MARK`]). A placeholder never parses as a map.
pub fn is_placeholder(text: &str) -> bool {
    text.lines()
        .next()
        .is_some_and(|l| l.trim_start().starts_with(PLACEHOLDER_MARK))
}

/// True when this host's embedded map is a placeholder.
pub fn embedded_is_placeholder() -> bool {
    is_placeholder(EMBEDDED)
}

/// Parses a map text for a guest whose RAM starts at `base`, refusing a
/// placeholder with a message that names the script to run.
pub fn embedded_from(text: &str, base: u64) -> Result<KernelMap, String> {
    if is_placeholder(text) {
        return Err(
            "the x86_64 kernel map is a placeholder: run guest/make-kernel-symbols-x86.sh \
             on an x86_64 Linux host with KVM"
                .to_string(),
        );
    }
    KernelMap::parse_with_base(text, base)
}

/// Parses this host's embedded map. It is pinned text, but it still goes
/// through the bounded parser; a placeholder is an error.
pub fn embedded() -> Result<KernelMap, String> {
    embedded_from(EMBEDDED, GPA_BASE)
}

/// `memory.json`'s `symbols` value for the embedded map: its file name and
/// the SHA-256 of the text actually compiled in (so a freshly generated,
/// not yet pinned map labels itself truthfully).
pub fn embedded_label() -> String {
    use sha2::{Digest, Sha256};
    let sha = format!("{:x}", Sha256::digest(EMBEDDED.as_bytes()));
    format!("{EMBEDDED_NAME} sha256={sha}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// x86-style: every region has its own iomem line.
    const MAP: &str = "# iomem\n\
80000000-801fffff : System RAM\n\
  80200000-813bffff : Kernel code\n\
  813c0000-8169ffff : Kernel rodata\n\
  816a0000-8185ffff : Kernel data\n\
  81860000-818fffff : Kernel bss\n\
# kallsyms\n\
ffff800008010000 T _text\n\
ffff800008010000 T _stext\n\
ffff800008010040 t foo\n\
ffff800008010100 T bar\n";

    const TEXT: u64 = 0xffff_8000_0801_0000;

    /// arm64 guest kernel: only `Kernel code` (from `_stext`, through
    /// rodata) and `Kernel data` (through bss); `_stext` is 64 KiB after
    /// `_text`.
    const ARM64: &str = "# iomem\n\
80000000-bfffffff : System RAM\n\
  80200000-81b0ffff : Kernel code\n\
  81b10000-81e7ffff : reserved\n\
  81e80000-8211ffff : Kernel data\n\
# kallsyms\n\
ffff800008000000 T _text\n\
ffff800008010000 T _stext\n\
ffff800008010040 t foo\n\
ffff800008010100 T show\n\
ffff800008020000 t show\n\
ffff800008020000 t show\n\
ffff800008e40000 T _etext\n\
ffff800008e50000 R __start_rodata\n\
ffff800009910000 R __end_rodata\n\
ffff800009c90000 D _sdata\n";

    const STEXT: u64 = 0xffff_8000_0801_0000;

    #[test]
    fn parses_minimal_map() {
        let m = KernelMap::parse(MAP).unwrap();
        assert_eq!(m.region(0x8020_0000), Region::Code);
        assert_eq!(m.region(0x813c_0000), Region::Rodata);
        assert_eq!(m.region(0x816a_0000), Region::Data);
        assert_eq!(m.region(0x8186_0000), Region::Bss);
        assert_eq!(m.region(0x8190_0000), Region::Other);
        assert_eq!(m.kernel_bounds(), (0x8020_0000, 0x818f_ffff));
        assert_eq!(m.virt_to_phys(TEXT), Some(0x8020_0000));
        assert_eq!(m.phys_to_virt(0x8020_0040), Some(TEXT + 0x40));
        assert_eq!(m.virt_to_phys(TEXT - 0x1000), None);
        assert_eq!(m.virt_to_phys(0), None);
        assert_eq!(m.phys_to_virt(u64::MAX), None);
        assert_eq!(m.nearest_symbol(TEXT + 0x48), Some(("foo", 8)));
        assert_eq!(m.nearest_symbol(TEXT + 0x100), Some(("bar", 0)));
        assert_eq!(m.describe(0x8020_0048), "foo+0x8");
        assert_eq!(m.describe(0x813c_0010), "rodata+0x10");
        assert_eq!(m.describe(0x9000_0000), "0x90000000");
    }

    #[test]
    fn parses_arm64_map_with_rodata_symbols() {
        let m = KernelMap::parse(ARM64).unwrap();
        assert_eq!(m.virt_to_phys(STEXT), Some(0x8020_0000));
        // `_text` lies below `Kernel code`: outside the kernel.
        assert_eq!(m.virt_to_phys(0xffff_8000_0800_0000), None);
        assert_eq!(m.region(0x8020_0000), Region::Code);
        assert_eq!(m.region(0x8103_ffff), Region::Code);
        assert_eq!(m.region(0x8104_0000), Region::Rodata);
        assert_eq!(m.region(0x81af_ffff), Region::Rodata);
        // After `__end_rodata`, still in `Kernel code`: neither.
        assert_eq!(m.region(0x81b0_0000), Region::Other);
        assert_eq!(m.region(0x81b1_0000), Region::Other);
        assert_eq!(m.region(0x81e8_0000), Region::Data);
        assert_eq!(m.region(0x8211_ffff), Region::Data);
        assert_eq!(m.region(0x8212_0000), Region::Other);
        assert_eq!(m.kernel_bounds(), (0x8020_0000, 0x8211_ffff));
        assert_eq!(m.virt_to_phys(0xffff_8000_09c9_0000), Some(0x81e8_0000));
        assert_eq!(m.nearest_symbol(STEXT + 0x48), Some(("foo", 8)));
        assert_eq!(m.describe(0x8020_0048), "foo+0x8");
        assert_eq!(m.describe(0x8104_0010), "rodata+0x10");
        assert_eq!(m.describe(0x81e8_0020), "data+0x20");
    }

    #[test]
    fn arm64_split_falls_back_to_etext_then_whole_code() {
        let no_rodata_syms: String = ARM64
            .lines()
            .filter(|l| !l.contains("_rodata"))
            .map(|l| format!("{l}\n"))
            .collect();
        let m = KernelMap::parse(&no_rodata_syms).unwrap();
        assert_eq!(m.region(0x8102_ffff), Region::Code);
        assert_eq!(m.region(0x8103_0000), Region::Rodata);
        assert_eq!(m.region(0x81b0_ffff), Region::Rodata);
        assert_eq!(m.describe(0x8103_0004), "rodata+0x4");

        let only_start = ARM64.replace("__end_rodata", "__other");
        let m = KernelMap::parse(&only_start).unwrap();
        assert_eq!(m.region(0x8103_0000), Region::Rodata, "uses _etext");

        let neither = no_rodata_syms.replace("_etext", "_other");
        let m = KernelMap::parse(&neither).unwrap();
        assert_eq!(m.region(0x8020_0000), Region::Code);
        assert_eq!(m.region(0x81b0_ffff), Region::Code);
        assert_eq!(m.describe(0x81b0_0000), "_other+0xad0000");
    }

    #[test]
    fn derived_bounds_outside_kernel_code_are_errors() {
        let far = ARM64.replace("ffff800008e40000 T _etext", "ffff800010000000 T _etext");
        let far: String = far
            .lines()
            .filter(|l| !l.contains("_rodata"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(KernelMap::parse(&far).unwrap_err().contains("_etext"));
        let below = ARM64.replace(
            "ffff800008e50000 R __start_rodata",
            "ffff800008000000 R __start_rodata",
        );
        assert!(
            KernelMap::parse(&below)
                .unwrap_err()
                .contains("__start_rodata")
        );
        let reversed = ARM64.replace(
            "ffff800009910000 R __end_rodata",
            "ffff800008e40000 R __end_rodata",
        );
        assert!(KernelMap::parse(&reversed).unwrap_err().contains("before"));
        let low_stext = ARM64.replace("ffff800008010000 T _stext", "0000000000001000 T _stext");
        assert!(KernelMap::parse(&low_stext).unwrap_err().contains("_stext"));
    }

    #[test]
    fn kernel_ranges_are_bounded() {
        let long = ARM64.replace(
            "81e80000-8211ffff : Kernel data",
            "81e80000-c1e80000 : Kernel data",
        );
        assert!(KernelMap::parse(&long).unwrap_err().contains("Kernel data"));
        let low = MAP.replace(
            "80200000-813bffff : Kernel code",
            "10200000-113bffff : Kernel code",
        );
        assert!(
            KernelMap::parse_with_base(&low, 0x8000_0000)
                .unwrap_err()
                .contains("Kernel code")
        );
        assert!(KernelMap::parse_with_base(&low, 0).is_ok());
        let high = MAP.replace(
            "81860000-818fffff : Kernel bss",
            "1081860000-10818fffff : Kernel bss",
        );
        assert!(KernelMap::parse(&high).unwrap_err().contains("Kernel bss"));
    }

    /// The shape of the x86_64 guest kernel (6.1.155, loaded at 16 MiB, RAM
    /// from 0): four iomem lines, `_text` and `_stext` at the same address.
    const X86: &str = "# iomem\n\
00001000-0009fbff : System RAM\n\
00100000-bfffffff : System RAM\n\
  01000000-01e01fff : Kernel code\n\
  02000000-02248fff : Kernel rodata\n\
  02400000-0252b0ff : Kernel data\n\
  027ea000-029fffff : Kernel bss\n\
# kallsyms\n\
ffffffff81000000 T _text\n\
ffffffff81000000 T _stext\n\
ffffffff81000040 T secondary_startup_64\n\
ffffffff81e00932 T _etext\n\
ffffffff82000000 D __start_rodata\n\
ffffffff82249000 D __end_rodata\n\
ffffffff82400000 D _sdata\n";

    #[test]
    fn x86_layout_with_four_iomem_lines_parses() {
        let m = KernelMap::parse_with_base(X86, 0).unwrap();
        assert_eq!(m.virt_to_phys(0xffff_ffff_8100_0000), Some(0x100_0000));
        assert_eq!(m.region(0x100_0000), Region::Code);
        assert_eq!(m.region(0x1e0_2000), Region::Other);
        assert_eq!(m.region(0x200_0000), Region::Rodata);
        assert_eq!(m.region(0x240_0000), Region::Data);
        assert_eq!(m.region(0x27e_a000), Region::Bss);
        assert_eq!(m.kernel_bounds(), (0x100_0000, 0x29f_ffff));
        let d = m.describe(0x100_0040);
        assert!(d.contains("secondary_startup_64"), "{d}");
        assert!(KernelMap::parse_with_base(X86, 0x8000_0000).is_err());
    }

    #[test]
    fn symbols_accessor_returns_sorted_pairs() {
        // Out of order, repeated, and with non-code types mixed in.
        let text = MAP.replace(
            "ffff800008010100 T bar\n",
            "ffff800008010100 T bar\nffff800008010080 W baz\nffff800008010040 t foo\n\
             ffff800008020000 D data_sym\nffff800008030000 r ro_sym\n",
        );
        let m = KernelMap::parse(&text).unwrap();
        let want: Vec<(u64, String)> = [
            (TEXT, "_stext"),
            (TEXT, "_text"),
            (TEXT + 0x40, "foo"),
            (TEXT + 0x80, "baz"),
            (TEXT + 0x100, "bar"),
        ]
        .into_iter()
        .map(|(a, n)| (a, n.to_string()))
        .collect();
        assert_eq!(m.symbols(), &want[..]);
    }

    #[test]
    fn kallsyms_line_reader() {
        assert_eq!(
            parse_kallsyms_line("ffff800008010000 T _stext"),
            Some((TEXT, "T", "_stext"))
        );
        // Module symbols carry a fourth field; the name is still the third.
        assert_eq!(
            parse_kallsyms_line("  0000000000000000 t foo\t[mod]"),
            Some((0, "t", "foo"))
        );
        for bad in ["", "zz T x", "ffff800008010000 T", "ffff800008010000"] {
            assert_eq!(parse_kallsyms_line(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn repeated_names_resolve_at_each_address() {
        let m = KernelMap::parse(ARM64).unwrap();
        assert_eq!(m.nearest_symbol(STEXT + 0x108), Some(("show", 8)));
        assert_eq!(m.nearest_symbol(STEXT + 0x1_0010), Some(("show", 0x10)));
        assert_eq!(m.syms.iter().filter(|s| s.1 == "show").count(), 2);
    }

    #[test]
    fn missing_required_parts_are_errors() {
        let no_stext = MAP.replace("_stext", "_other");
        let e = KernelMap::parse(&no_stext).unwrap_err();
        assert!(e.contains("_stext"), "{e}");
        let no_data = MAP.replace("Kernel data", "Something");
        assert!(
            KernelMap::parse(&no_data)
                .unwrap_err()
                .contains("Kernel data")
        );
        let no_code = ARM64.replace("Kernel code", "Something");
        assert!(
            KernelMap::parse(&no_code)
                .unwrap_err()
                .contains("Kernel code")
        );
        let no_bss = MAP.replace("Kernel bss", "Something");
        let m = KernelMap::parse(&no_bss).unwrap();
        assert_eq!(m.region(0x8186_0000), Region::Other);
        assert_eq!(m.kernel_bounds(), (0x8020_0000, 0x8185_ffff));
    }

    #[test]
    fn map_parser_survives_garbage() {
        let start = Instant::now();
        let mut x = 0x1234_5678_9abc_def0u64;
        let bytes: Vec<u8> = (0..200_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        let _ = KernelMap::parse(&String::from_utf8_lossy(&bytes));
        let long = format!("# kallsyms\n{}\n", "a".repeat(1_000_000));
        let _ = KernelMap::parse(&long);
        let mut big = String::from(MAP);
        big.push_str("ffffffffffffffff T last\n");
        for i in 0..100_000u64 {
            big.push_str(&format!("{:x} T foo\n", 0xffff_8000_0801_0200u64 + i % 7));
        }
        let m = KernelMap::parse(&big).unwrap();
        let _ = m.nearest_symbol(u64::MAX);
        let _ = m.describe(u64::MAX);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn x86_64_map_is_either_the_placeholder_or_pinned_and_real() {
        use sha2::{Digest, Sha256};
        if is_placeholder(MAP_X86_64) {
            assert!(PIN_X86_64.is_none(), "a placeholder map must not be pinned");
            assert!(embedded_from(MAP_X86_64, 0).is_err());
        } else {
            let pin = PIN_X86_64.expect("a real x86_64 map must be pinned (PIN_X86_64)");
            let sha = format!("{:x}", Sha256::digest(MAP_X86_64.as_bytes()));
            assert_eq!(sha, pin, "guest/kernel-symbols-x86_64.txt changed: re-pin");
            let m = KernelMap::parse_with_base(MAP_X86_64, 0).unwrap();
            // The x86_64 vmlinux loads at 16 MiB and `_stext` is `_text`.
            assert_eq!(m.virt_to_phys(0xffff_ffff_8100_0000), Some(0x100_0000));
            assert_eq!(m.region(0x100_0000), Region::Code);
        }
    }

    #[test]
    fn placeholder_is_never_a_map() {
        let text = "# placeholder: no map here\n# second line\n";
        assert!(is_placeholder(text));
        assert!(KernelMap::parse_with_base(text, 0).is_err());
        let err = embedded_from(text, 0).unwrap_err();
        assert!(err.contains("placeholder"), "{err}");
        assert!(err.contains("guest/make-kernel-symbols-x86.sh"), "{err}");
        assert!(!is_placeholder(MAP_AARCH64));
        assert!(!is_placeholder(""));
        assert!(!is_placeholder("# iomem\n"));
    }

    #[test]
    fn embedded_name_and_pin_follow_the_host() {
        assert_eq!(
            EMBEDDED_NAME,
            format!("kernel-symbols-{}.txt", std::env::consts::ARCH)
        );
        if cfg!(target_arch = "x86_64") {
            assert_eq!(EMBEDDED, MAP_X86_64);
            assert_eq!(EMBEDDED_SHA256, PIN_X86_64);
        } else {
            assert_eq!(EMBEDDED, MAP_AARCH64);
            assert_eq!(EMBEDDED_SHA256, Some(PIN_AARCH64));
        }
        assert_eq!(embedded_is_placeholder(), is_placeholder(EMBEDDED));
        assert_eq!(embedded().is_err(), embedded_is_placeholder());
    }

    #[test]
    fn embedded_label_is_the_text_hash_not_the_pin() {
        use sha2::{Digest, Sha256};
        let sha = format!("{:x}", Sha256::digest(EMBEDDED.as_bytes()));
        assert_eq!(embedded_label(), format!("{EMBEDDED_NAME} sha256={sha}"));
    }

    #[test]
    fn aarch64_map_matches_its_pin_and_parses() {
        use sha2::{Digest, Sha256};
        let sha = format!("{:x}", Sha256::digest(MAP_AARCH64.as_bytes()));
        assert_eq!(
            sha, PIN_AARCH64,
            "guest/kernel-symbols-aarch64.txt changed: re-pin"
        );
        let m = embedded_from(MAP_AARCH64, 0x8000_0000).unwrap();
        // The arm64 guest: `_stext` at the start of `Kernel code`, `_etext`
        // splitting code from rodata (no `__end_rodata` in its kallsyms).
        let (lo, hi) = m.kernel_bounds();
        assert_eq!(lo, 0x8021_0000);
        assert!(hi > lo);
        assert_eq!(m.region(0x8021_0000), Region::Code);
        // `_stext` shares its address with `efi_header_end`; either name, offset 0.
        let (name, off) = m.nearest_symbol(0xffff_8000_0801_0000).unwrap();
        assert!(name == "_stext" || name == "efi_header_end", "{name}");
        assert_eq!(off, 0);
        assert_eq!(m.virt_to_phys(0xffff_8000_0801_0000), Some(0x8021_0000));
        let etext = m.virt_to_phys(0xffff_8000_08b0_0000).unwrap();
        assert_eq!(m.region(etext - 4), Region::Code);
        assert_eq!(m.region(etext), Region::Rodata);
    }
}
