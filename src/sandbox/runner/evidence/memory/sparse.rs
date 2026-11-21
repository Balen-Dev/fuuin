//! Written pages of a Firecracker diff snapshot: a file pre-sized to guest
//! RAM with holes wherever nothing was written.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::os::unix::io::AsRawFd;

pub const PAGE: u64 = 4096;
/// Guest physical address of memory file offset 0.
pub const GPA_BASE: u64 = 0x8000_0000;

/// `(offset, len)` of every data extent, sorted and merged.
pub fn data_extents(file: &File) -> io::Result<Vec<(u64, u64)>> {
    let fd = file.as_raw_fd();
    let size = file.metadata()?.len() as i64;
    let mut out: Vec<(u64, u64)> = Vec::new();
    let mut pos: i64 = 0;
    while pos < size {
        // SAFETY: plain lseek on a descriptor we hold open.
        let start = unsafe { libc::lseek(fd, pos as libc::off_t, libc::SEEK_DATA) };
        if start < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENXIO) {
                break;
            }
            return Err(err);
        }
        let end = unsafe { libc::lseek(fd, start, libc::SEEK_HOLE) };
        if end < 0 {
            return Err(io::Error::last_os_error());
        }
        let end = (end as i64).min(size);
        if end <= start as i64 {
            break;
        }
        let (s, l) = (start as u64, (end - start as i64) as u64);
        match out.last_mut() {
            Some(last) if last.0 + last.1 >= s => last.1 = (s + l).max(last.0 + last.1) - last.0,
            _ => out.push((s, l)),
        }
        pos = end;
    }
    Ok(out)
}

/// Page-aligned offsets covered by any extent, sorted and deduplicated.
pub fn written_pages(extents: &[(u64, u64)]) -> Vec<u64> {
    let mut pages = Vec::new();
    for &(off, len) in extents {
        if len == 0 {
            continue;
        }
        let first = off / PAGE * PAGE;
        let last = (off + len - 1) / PAGE * PAGE;
        let mut p = first;
        while p <= last {
            pages.push(p);
            p += PAGE;
        }
    }
    pages.sort_unstable();
    pages.dedup();
    pages
}

pub fn read_page(file: &File, offset: u64) -> io::Result<[u8; 4096]> {
    let mut buf = [0u8; 4096];
    file.read_exact_at(&mut buf, offset)?;
    Ok(buf)
}

pub fn gpa_of(offset: u64) -> u64 {
    GPA_BASE + offset
}

pub fn offset_of(gpa: u64) -> Option<u64> {
    gpa.checked_sub(GPA_BASE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static N: AtomicU32 = AtomicU32::new(0);

    /// An open, already-unlinked sparse file of 64 MiB with the given writes.
    fn sparse(writes: &[(u64, Vec<u8>)]) -> ((), File) {
        let path = std::env::temp_dir().join(format!(
            "fuuin-sparse-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        f.set_len(64 << 20).unwrap();
        for (off, data) in writes {
            f.write_all_at(data, *off).unwrap();
        }
        f.sync_all().unwrap();
        ((), f)
    }

    #[test]
    fn extents_find_written_runs() {
        let (_t, f) = sparse(&[(8192, vec![1; 8]), (65536, vec![2; 4464])]);
        let pages = written_pages(&data_extents(&f).unwrap());
        // APFS allocates in coarse blocks, so it may report extra pages
        // around each write; the written pages are always present and the
        // rest of the file stays a hole.
        for want in [8192, 65536, 69632] {
            assert!(pages.contains(&want), "{want} missing from {pages:?}");
        }
        assert!(pages.len() <= 64, "{} pages: {pages:?}", pages.len());
        #[cfg(target_os = "linux")]
        assert_eq!(pages, vec![8192, 65536, 69632]);
    }

    #[test]
    fn zero_filled_page_counts_as_written() {
        let (_t, f) = sparse(&[(16384, vec![0; 4096])]);
        let pages = written_pages(&data_extents(&f).unwrap());
        assert!(pages.contains(&16384), "{pages:?}");
        assert_eq!(read_page(&f, 16384).unwrap(), [0u8; 4096]);
    }

    #[test]
    fn gpa_mapping() {
        assert_eq!(gpa_of(0x20_0000), 0x8020_0000);
        assert_eq!(offset_of(0x7fff_f000), None);
        assert_eq!(offset_of(0x8020_0000), Some(0x20_0000));
    }

    #[test]
    fn written_pages_merges_overlaps() {
        let pages = written_pages(&[(0, 5000), (4096, 4096), (4100, 10)]);
        assert_eq!(pages, vec![0, 4096]);
    }
}
