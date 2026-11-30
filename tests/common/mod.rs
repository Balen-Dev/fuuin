//! Shared by the sandbox test crates: the sample binary and the values that
//! follow the host architecture (the guest runs on it).

#![allow(dead_code)]

/// `execve`'s number in the guest's syscall table.
pub const EXECVE_NR: u64 = if cfg!(target_arch = "x86_64") {
    59
} else {
    221
};

/// The kernel map `memory.json` names in `symbols`.
pub const MAP_NAME: &str = if cfg!(target_arch = "x86_64") {
    "kernel-symbols-x86_64.txt"
} else {
    "kernel-symbols-aarch64.txt"
};

/// ELF `e_machine` of this architecture.
pub const E_MACHINE: u16 = if cfg!(target_arch = "x86_64") {
    62
} else {
    183
};

/// SHA-256 of [`tiny_elf`] on this architecture, so a change to the bytes
/// is noticed (the x86_64 one was checked to print its line under Docker).
pub const SAMPLE_SHA256: &str = if cfg!(target_arch = "x86_64") {
    "d1ac524d9693008c530aef768c657bd2d8c29dc0c2be9a36a824cc4a125a92ca"
} else {
    "595b4df9e9f24861683a4577749d391828895d5a46f068688db2ee526d0da3b2"
};

/// A tiny static 32-bit (i386) ELF, for an x86_64 guest: through `int 0x80`
/// it calls mkdir("/tmp/i386-was-here", 0755), write(1, "i386-sample-ran\n", 16)
/// and exit(0). `mkdir` is a traced call, number 39 in the i386 table.
pub fn tiny_elf_i386() -> Vec<u8> {
    const BASE: u32 = 0x0804_8000;
    const HEADERS: u32 = 52 + 32;
    const PATH: &[u8] = b"/tmp/i386-was-here\0";
    const MSG: &[u8] = b"i386-sample-ran\n";
    const CODE_LEN: u32 = 48;
    let path_at = BASE + HEADERS + CODE_LEN;
    let msg_at = path_at + PATH.len() as u32;
    let mut code: Vec<u8> = Vec::new();
    code.extend([0xb8, 39, 0, 0, 0]); // mov eax, 39 (mkdir)
    code.push(0xbb); // mov ebx, path
    code.extend(path_at.to_le_bytes());
    code.extend([0xb9, 0xed, 0x01, 0, 0]); // mov ecx, 0755
    code.extend([0xcd, 0x80]); // int 0x80
    code.extend([0xb8, 4, 0, 0, 0]); // mov eax, 4 (write)
    code.extend([0xbb, 1, 0, 0, 0]); // mov ebx, 1
    code.push(0xb9); // mov ecx, msg
    code.extend(msg_at.to_le_bytes());
    code.push(0xba); // mov edx, len
    code.extend((MSG.len() as u32).to_le_bytes());
    code.extend([0xcd, 0x80]); // int 0x80
    code.extend([0xb8, 1, 0, 0, 0]); // mov eax, 1 (exit)
    code.extend([0x31, 0xdb]); // xor ebx, ebx
    code.extend([0xcd, 0x80]); // int 0x80
    assert_eq!(code.len() as u32, CODE_LEN);
    let size = HEADERS + CODE_LEN + (PATH.len() + MSG.len()) as u32;
    let mut elf: Vec<u8> = Vec::new();
    // ELF32 header: little endian, executable, EM_386.
    elf.extend([0x7f, b'E', b'L', b'F', 1, 1, 1, 0]);
    elf.extend([0u8; 8]);
    elf.extend(2u16.to_le_bytes()); // e_type: ET_EXEC
    elf.extend(3u16.to_le_bytes()); // e_machine: EM_386
    elf.extend(1u32.to_le_bytes()); // e_version
    elf.extend((BASE + HEADERS).to_le_bytes()); // e_entry
    elf.extend(52u32.to_le_bytes()); // e_phoff
    elf.extend(0u32.to_le_bytes()); // e_shoff
    elf.extend(0u32.to_le_bytes()); // e_flags
    elf.extend(52u16.to_le_bytes()); // e_ehsize
    elf.extend(32u16.to_le_bytes()); // e_phentsize
    elf.extend(1u16.to_le_bytes()); // e_phnum
    elf.extend([0u8; 6]); // e_shentsize, e_shnum, e_shstrndx
    // One PT_LOAD segment covering the whole file, read and execute.
    elf.extend(1u32.to_le_bytes()); // p_type
    elf.extend(0u32.to_le_bytes()); // p_offset
    elf.extend(BASE.to_le_bytes()); // p_vaddr
    elf.extend(BASE.to_le_bytes()); // p_paddr
    elf.extend(size.to_le_bytes()); // p_filesz
    elf.extend(size.to_le_bytes()); // p_memsz
    elf.extend(5u32.to_le_bytes()); // p_flags: R + X
    elf.extend(0x1000u32.to_le_bytes()); // p_align
    assert_eq!(elf.len() as u32, HEADERS);
    elf.extend(code);
    elf.extend(PATH);
    elf.extend(MSG);
    elf
}

/// A tiny static ELF for the guest's architecture: write(1, "sample-ran-ok\n", 14); exit(0).
/// 166 bytes on aarch64, 167 on x86_64.
pub fn tiny_elf() -> Vec<u8> {
    const MSG: &[u8] = b"sample-ran-ok\n";
    #[rustfmt::skip]
    let code: Vec<u8> = if cfg!(target_arch = "x86_64") {
        vec![
            0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
            0x48, 0x8d, 0x35, 0x15, 0x00, 0x00, 0x00, // lea rsi, [rip+21] (msg)
            0xba, MSG.len() as u8, 0x00, 0x00, 0x00, // mov edx, len
            0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (write)
            0x0f, 0x05, // syscall
            0x31, 0xff, // xor edi, edi
            0xb8, 0x3c, 0x00, 0x00, 0x00, // mov eax, 60 (exit)
            0x0f, 0x05, // syscall
        ]
    } else {
        let words: [u32; 8] = [
            0xd280_0020,                             // movz x0, #1
            0x1000_00e1,                             // adr  x1, msg (+28)
            0xd280_0002 | ((MSG.len() as u32) << 5), // movz x2, #len
            0xd280_0808,                             // movz x8, #64 (write)
            0xd400_0001,                             // svc  #0
            0xd280_0000,                             // movz x0, #0
            0xd280_0ba8,                             // movz x8, #93 (exit)
            0xd400_0001,                             // svc  #0
        ];
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    };
    let base: u64 = 0x40_0000;
    let entry_off: u64 = 64 + 56;
    let total = entry_off + code.len() as u64 + MSG.len() as u64;
    let mut e = Vec::new();
    e.extend_from_slice(b"\x7fELF\x02\x01\x01\0");
    e.extend_from_slice(&[0; 8]);
    e.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    e.extend_from_slice(&E_MACHINE.to_le_bytes());
    e.extend_from_slice(&1u32.to_le_bytes());
    e.extend_from_slice(&(base + entry_off).to_le_bytes()); // e_entry
    e.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
    e.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
    e.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    e.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    e.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
    e.extend_from_slice(&1u16.to_le_bytes()); // e_phnum
    e.extend_from_slice(&[0; 6]); // shentsize, shnum, shstrndx
    // PT_LOAD, R+X, whole file
    e.extend_from_slice(&1u32.to_le_bytes());
    e.extend_from_slice(&5u32.to_le_bytes());
    e.extend_from_slice(&0u64.to_le_bytes());
    e.extend_from_slice(&base.to_le_bytes());
    e.extend_from_slice(&base.to_le_bytes());
    e.extend_from_slice(&total.to_le_bytes());
    e.extend_from_slice(&total.to_le_bytes());
    e.extend_from_slice(&0x1000u64.to_le_bytes());
    e.extend_from_slice(&code);
    e.extend_from_slice(MSG);
    assert_eq!(e.len() as u64, total);
    e
}

/// SHA-256 of [`tiny_elf_i386`] (checked to print its line and make its
/// directory in a linux/386 container).
pub const SAMPLE_I386_SHA256: &str =
    "e1dbbb567af70be151f332ae8e02d46b51294b87cf23eac1022941edebc263a9";

/// Checks the 32-bit sample is a static i386 ELF with the pinned length and
/// hash.
pub fn assert_tiny_elf_i386() {
    use sha2::{Digest, Sha256};
    let e = tiny_elf_i386();
    assert_eq!(&e[..4], b"\x7fELF");
    assert_eq!(e[4], 1, "ELFCLASS32");
    assert_eq!(e[5], 1, "little endian");
    assert_eq!(u16::from_le_bytes([e[16], e[17]]), 2, "ET_EXEC");
    assert_eq!(u16::from_le_bytes([e[18], e[19]]), 3, "EM_386");
    assert_eq!(e.len(), 167);
    let hex: String = Sha256::digest(&e)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(hex, SAMPLE_I386_SHA256);
}

/// Checks the sample is a 64-bit static ELF of this architecture with the
/// pinned length and hash.
pub fn assert_tiny_elf_is_native() {
    use sha2::{Digest, Sha256};
    let e = tiny_elf();
    assert_eq!(&e[..4], b"\x7fELF");
    assert_eq!(e[4], 2, "ELFCLASS64");
    assert_eq!(e[5], 1, "little endian");
    assert_eq!(u16::from_le_bytes([e[16], e[17]]), 2, "ET_EXEC");
    assert_eq!(u16::from_le_bytes([e[18], e[19]]), E_MACHINE);
    let want_len = if cfg!(target_arch = "x86_64") {
        167
    } else {
        166
    };
    assert_eq!(e.len(), want_len);
    assert_eq!(format!("{:x}", Sha256::digest(&e)), SAMPLE_SHA256);
}
