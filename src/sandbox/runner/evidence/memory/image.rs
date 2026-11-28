//! The kernel image as it sits in guest RAM. The arm64 `Image` is flat and
//! Firecracker copies it to [`IMAGE_LOAD_GPA`] as it is; the x86_64 kernel
//! is an ELF `vmlinux` whose `PT_LOAD` segments Firecracker places at their
//! physical addresses, so the file bytes must be laid out the same way
//! before they can stand as the baseline of kernel code and rodata pages.

use super::checkpoint::IMAGE_LOAD_GPA;

/// Most guest RAM a kernel image may span once laid out.
const MAX_SPAN: u64 = 512 << 20;
const MAX_PHDRS: u64 = 64;
const PHDR_LEN: u64 = 56;
const PT_LOAD: u32 = 1;

/// The image as guest RAM holds it: `(load_gpa, bytes)`. A file that is
/// not an ELF is the flat arm64 Image at [`IMAGE_LOAD_GPA`]. An ELF64 is
/// laid out from its lowest `PT_LOAD` physical address, each segment's
/// file bytes at its `p_paddr` and the rest of its `p_memsz` zero, as the
/// Firecracker loader does. The file is the pinned, hash-checked kernel,
/// but the headers are still bounds-checked.
pub fn flatten(file: &[u8]) -> Result<(u64, Vec<u8>), String> {
    if file.len() < 64 || &file[..4] != b"\x7fELF" {
        return Ok((IMAGE_LOAD_GPA, file.to_vec()));
    }
    if file[4] != 2 || file[5] != 1 {
        return Err("the kernel image is an ELF that is not 64-bit little-endian".to_string());
    }
    let u16_at = |o: usize| u16::from_le_bytes([file[o], file[o + 1]]);
    let u32_at = |o: u64| -> Result<u32, String> {
        let o = o as usize;
        file.get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or_else(|| "kernel image program headers run past the file".to_string())
    };
    let u64_at = |o: u64| -> Result<u64, String> {
        let o = o as usize;
        file.get(o..o + 8)
            .and_then(|b| <[u8; 8]>::try_from(b).ok())
            .map(u64::from_le_bytes)
            .ok_or_else(|| "kernel image program headers run past the file".to_string())
    };
    let phoff = u64_at(32)?;
    let (phentsize, phnum) = (u64::from(u16_at(54)), u64::from(u16_at(56)));
    if phentsize != PHDR_LEN || phnum == 0 || phnum > MAX_PHDRS {
        return Err(format!(
            "kernel image has {phnum} program headers of {phentsize} bytes; expected 1 to {MAX_PHDRS} of {PHDR_LEN}"
        ));
    }
    let mut segments: Vec<(u64, u64, u64, u64)> = Vec::new(); // (paddr, offset, filesz, memsz)
    for i in 0..phnum {
        let h = phoff
            .checked_add(i * PHDR_LEN)
            .ok_or("kernel image program header offset overflows")?;
        if u32_at(h)? != PT_LOAD {
            continue;
        }
        let (offset, paddr, filesz, memsz) = (
            u64_at(h + 8)?,
            u64_at(h + 24)?,
            u64_at(h + 32)?,
            u64_at(h + 40)?,
        );
        if filesz > memsz {
            return Err(format!(
                "kernel image segment at {paddr:#x} has filesz {filesz} above memsz {memsz}"
            ));
        }
        if memsz == 0 {
            continue;
        }
        let end = offset
            .checked_add(filesz)
            .ok_or("kernel image segment offset overflows")?;
        if end > file.len() as u64 {
            return Err(format!(
                "kernel image segment at {paddr:#x} runs past the file ({end} > {})",
                file.len()
            ));
        }
        segments.push((paddr, offset, filesz, memsz));
    }
    if segments.is_empty() {
        return Err("kernel image has no loadable segment".to_string());
    }
    let lo = segments.iter().map(|s| s.0).min().unwrap_or(0);
    let hi = segments
        .iter()
        .map(|s| s.0.checked_add(s.3))
        .collect::<Option<Vec<u64>>>()
        .and_then(|v| v.into_iter().max())
        .ok_or("kernel image segment end overflows")?;
    if hi - lo > MAX_SPAN {
        return Err(format!(
            "kernel image spans {} bytes of guest RAM, more than {MAX_SPAN}",
            hi - lo
        ));
    }
    let mut out = vec![0u8; (hi - lo) as usize];
    for (paddr, offset, filesz, _) in segments {
        let dst = (paddr - lo) as usize;
        let (offset, filesz) = (offset as usize, filesz as usize);
        out[dst..dst + filesz].copy_from_slice(&file[offset..offset + filesz]);
    }
    Ok((lo, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An ELF64 file with the given program headers, each `(p_type,
    /// p_offset, p_paddr, p_filesz, p_memsz)`, and `body` placed from file
    /// offset `body_at`.
    fn elf(phdrs: &[(u32, u64, u64, u64, u64)], body_at: usize, body: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(b"\x7fELF\x02\x01\x01\0");
        f.extend_from_slice(&[0; 8]);
        f.extend_from_slice(&2u16.to_le_bytes());
        f.extend_from_slice(&62u16.to_le_bytes());
        f.extend_from_slice(&1u32.to_le_bytes());
        f.extend_from_slice(&0u64.to_le_bytes()); // e_entry
        f.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
        f.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
        f.extend_from_slice(&0u32.to_le_bytes());
        f.extend_from_slice(&64u16.to_le_bytes());
        f.extend_from_slice(&56u16.to_le_bytes());
        f.extend_from_slice(&(phdrs.len() as u16).to_le_bytes());
        f.extend_from_slice(&[0; 6]);
        for &(ty, off, paddr, filesz, memsz) in phdrs {
            f.extend_from_slice(&ty.to_le_bytes());
            f.extend_from_slice(&5u32.to_le_bytes());
            f.extend_from_slice(&off.to_le_bytes());
            f.extend_from_slice(&0xffff_ffff_8100_0000u64.to_le_bytes()); // p_vaddr
            f.extend_from_slice(&paddr.to_le_bytes());
            f.extend_from_slice(&filesz.to_le_bytes());
            f.extend_from_slice(&memsz.to_le_bytes());
            f.extend_from_slice(&0x1000u64.to_le_bytes());
        }
        f.resize(body_at, 0);
        f.extend_from_slice(body);
        f
    }

    #[test]
    fn flat_image_is_returned_as_is() {
        let raw = b"\x00\x01not an elf at all";
        let (base, bytes) = flatten(raw).unwrap();
        assert_eq!(base, IMAGE_LOAD_GPA);
        assert_eq!(bytes, raw);
        assert_eq!(flatten(&[]).unwrap(), (IMAGE_LOAD_GPA, Vec::new()));
    }

    #[test]
    fn elf_segments_are_laid_out_by_physical_address() {
        // Segments out of order in the file, a PT_NOTE in between, a
        // zero-filled bss tail on the second one.
        let f = elf(
            &[
                (1, 0x203, 0x100_2000, 2, 0x10),
                (4, 0x200, 0x100_0000, 3, 3),
                (1, 0x200, 0x100_0000, 3, 3),
            ],
            0x200,
            b"abcxy",
        );
        let (base, bytes) = flatten(&f).unwrap();
        assert_eq!(base, 0x100_0000);
        assert_eq!(bytes.len(), 0x2010);
        assert_eq!(&bytes[..3], b"abc");
        assert!(bytes[3..0x2000].iter().all(|&b| b == 0));
        assert_eq!(&bytes[0x2000..0x2002], b"xy");
        assert!(bytes[0x2002..].iter().all(|&b| b == 0));
    }

    #[test]
    fn elf_with_bad_headers_is_an_error() {
        // No PT_LOAD at all.
        assert!(flatten(&elf(&[(4, 0x200, 0x100_0000, 1, 1)], 0x200, b"a")).is_err());
        // File size smaller than the segment claims.
        assert!(flatten(&elf(&[(1, 0x200, 0x100_0000, 100, 100)], 0x200, b"a")).is_err());
        // memsz below filesz.
        assert!(flatten(&elf(&[(1, 0x200, 0x100_0000, 2, 1)], 0x200, b"ab")).is_err());
        // A span past the limit.
        assert!(
            flatten(&elf(
                &[
                    (1, 0x200, 0x100_0000, 1, 1),
                    (1, 0x200, 0x100_0000 + (1 << 30), 1, 1)
                ],
                0x200,
                b"a"
            ))
            .is_err()
        );
        // Program headers past the end of the file.
        let mut short = elf(&[(1, 0x200, 0x100_0000, 1, 1)], 0x200, b"a");
        short.truncate(100);
        assert!(flatten(&short).is_err());
    }

    /// The pinned x86_64 kernel, when `guest/fetch-kernel.sh x86_64` has
    /// run: its first PT_LOAD sits at 16 MiB and the segments span to the
    /// end of bss.
    #[test]
    fn pinned_x86_64_vmlinux_flattens_to_its_load_address() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/guest/out/vmlinux-x86_64");
        let Ok(file) = std::fs::read(path) else {
            eprintln!("skipped: {path} is not fetched");
            return;
        };
        let (base, bytes) = flatten(&file).unwrap();
        assert_eq!(base, 0x100_0000);
        assert_eq!(bytes.len(), 0x1a2_c000);
        assert!(bytes[..16].iter().any(|&b| b != 0), "code at the start");
        assert_eq!(&bytes[0x1a2_c000 - 16..], &[0u8; 16], "bss at the end");
    }
}
