use fission_knowledge::{elf_linux_os, elf_linux_os_with_evidence};

#[test]
fn elf_os_requires_linux_evidence() {
    let mut header = [0u8; 16];
    header[..4].copy_from_slice(b"\x7fELF");
    header[4] = 2; // 64-bit
    header[5] = 1; // little-endian
    header[7] = 3; // ELFOSABI_LINUX
    assert_eq!(elf_linux_os(&header, None, []), Some("linux"));

    header[7] = 9; // FreeBSD
    assert_eq!(elf_linux_os(&header, None, []), None);

    header[7] = 0; // SYSV: ambiguous without a Linux ABI tag note
    assert_eq!(elf_linux_os(&header, None, []), None);
    let mut note = Vec::new();
    note.extend_from_slice(&4u32.to_le_bytes()); // namesz
    note.extend_from_slice(&16u32.to_le_bytes()); // descsz
    note.extend_from_slice(&1u32.to_le_bytes()); // NT_GNU_ABI_TAG
    note.extend_from_slice(b"GNU\0");
    note.extend_from_slice(&0u32.to_le_bytes()); // ELF_NOTE_OS_LINUX
    note.extend_from_slice(&3u32.to_le_bytes());
    note.extend_from_slice(&2u32.to_le_bytes());
    note.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(elf_linux_os(&header, Some(&note), []), Some("linux"));
    let mut freebsd_note = note.clone();
    freebsd_note[16..20].copy_from_slice(&3u32.to_le_bytes());
    header[7] = 0;
    assert_eq!(elf_linux_os(&header, Some(&freebsd_note), []), None);
    assert_eq!(elf_linux_os(b"not an elf", Some(&note), []), None);
}

#[test]
fn glibc_versions_identify_a_shared_library_as_linux() {
    // A shared library is SYSV and has no ABI tag note.
    let mut header = [0u8; 16];
    header[..4].copy_from_slice(b"\x7fELF");
    header[4] = 2; // 64-bit
    header[5] = 1; // little-endian
    let glibc = ["GLIBC_2.2.5", "GLIBC_2.14"];
    assert_eq!(elf_linux_os(&header, None, glibc), Some("linux"));

    // Another C library, or a library's own versions, are not evidence.
    let other = ["LIBC", "ZLIB_1.2.9", "GLIBCXX_3.4", "FBSD_1.0"];
    assert_eq!(elf_linux_os(&header, None, other), None);

    // A note that does not name Linux wins over the versions.
    assert_eq!(elf_linux_os(&header, Some(&[0; 32]), glibc), None);
    // So does another OSABI.
    header[7] = 9; // FreeBSD
    assert_eq!(elf_linux_os(&header, None, glibc), None);
    assert_eq!(elf_linux_os(b"not an elf", None, glibc), None);
}

fn elf_with_interpreter(interpreter: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 0x100 + interpreter.len() + 1];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2; // 64-bit
    bytes[5] = 1; // little-endian
    bytes[6] = 1; // EV_CURRENT
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    bytes[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    let ph = 64usize;
    bytes[ph..ph + 4].copy_from_slice(&3u32.to_le_bytes()); // PT_INTERP
    bytes[ph + 8..ph + 16].copy_from_slice(&0x100u64.to_le_bytes()); // p_offset
    let len = (interpreter.len() + 1) as u64;
    bytes[ph + 32..ph + 40].copy_from_slice(&len.to_le_bytes()); // p_filesz
    bytes[ph + 40..ph + 48].copy_from_slice(&len.to_le_bytes()); // p_memsz
    bytes[0x100..0x100 + interpreter.len()].copy_from_slice(interpreter);
    bytes
}

#[test]
fn musl_evidence_identifies_linux_only_positively() {
    let mut header = [0u8; 16];
    header[..4].copy_from_slice(b"\x7fELF");
    header[4] = 2; // 64-bit
    header[5] = 1; // little-endian
    header[7] = 0; // ELFOSABI_SYSV
    assert_eq!(elf_linux_os(&header, None, []), None);

    for interp in [
        b"/lib/ld-musl-x86_64.so.1".as_slice(),
        b"/lib/ld-musl-aarch64.so.1",
        b"/usr/lib/ld-musl-armhf.so.1",
    ] {
        let data = elf_with_interpreter(interp);
        assert_eq!(elf_linux_os(&data, None, []), Some("linux"), "{interp:?}");
    }
    for interp in [
        b"/lib64/ld-linux-x86-64.so.2".as_slice(),
        b"/lib/ld-musl-.so.1",
        b"ld-musl-x86_64.so.1",
        b"/lib/ld-musl-x86_64.so",
        b"/lib/ld-musl-x86_64.so.1/extra",
    ] {
        let data = elf_with_interpreter(interp);
        assert_eq!(elf_linux_os(&data, None, []), None, "{interp:?}");
    }

    // A note that does not name Linux still wins over a musl interpreter, and
    // another OSABI is not rescued by it either.
    let musl = elf_with_interpreter(b"/lib/ld-musl-x86_64.so.1");
    assert_eq!(elf_linux_os(&musl, Some(&[0; 32]), []), None);
    let mut freebsd = musl.clone();
    freebsd[7] = 9;
    assert_eq!(elf_linux_os(&freebsd, None, []), None);

    // Truncated program-header table fails closed.
    assert_eq!(elf_linux_os(&musl[..100], None, []), None);

    // Loader-collected musl markers are positive evidence for a SYSV static
    // image; the header alone is not.
    assert_eq!(elf_linux_os_with_evidence(&header, None, [], false), None);
    assert_eq!(
        elf_linux_os_with_evidence(&header, None, [], true),
        Some("linux")
    );
    assert_eq!(
        elf_linux_os_with_evidence(&header, Some(&[0; 32]), [], true),
        None
    );
    assert_eq!(
        elf_linux_os_with_evidence(b"not an elf", None, [], true),
        None
    );
    let mut freebsd_header = header;
    freebsd_header[7] = 9;
    assert_eq!(
        elf_linux_os_with_evidence(&freebsd_header, None, [], true),
        None
    );
}
