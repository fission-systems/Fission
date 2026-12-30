use fission_knowledge::{elf_is_linux_program, elf_linux_os, elf_linux_os_with_evidence};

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

const ET_REL: u16 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_NOTE: u32 = 4;

/// An ELF64 image of `kind` with one program header per segment.
fn elf64(kind: u16, osabi: u8, segments: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut bytes = vec![0u8; 64 + 56 * segments.len()];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4..8].copy_from_slice(&[2, 1, 1, osabi]); // 64-bit, little-endian, EV_CURRENT
    bytes[16..18].copy_from_slice(&kind.to_le_bytes());
    if !segments.is_empty() {
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    }
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    bytes[56..58].copy_from_slice(&(segments.len() as u16).to_le_bytes()); // e_phnum
    for (index, (kind, content)) in segments.iter().enumerate() {
        let header = 64 + 56 * index;
        let offset = bytes.len() as u64;
        bytes[header..header + 4].copy_from_slice(&kind.to_le_bytes());
        bytes[header + 8..header + 16].copy_from_slice(&offset.to_le_bytes());
        bytes[header + 32..header + 40].copy_from_slice(&(content.len() as u64).to_le_bytes());
        bytes[header + 48..header + 56].copy_from_slice(&4u64.to_le_bytes()); // p_align
        bytes.extend_from_slice(content);
    }
    bytes
}

fn note(owner: &str, kind: u32, desc: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(owner.len() as u32 + 1).to_le_bytes());
    bytes.extend_from_slice(&(desc.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&kind.to_le_bytes());
    bytes.extend_from_slice(owner.as_bytes());
    bytes.push(0);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes.extend_from_slice(desc);
    bytes
}

fn gnu_abi_tag(os: u8) -> Vec<u8> {
    note("GNU", 1, &[os, 0, 0, 0, 3, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0])
}

fn build_id() -> Vec<u8> {
    note("GNU", 3, &[0xab; 20])
}

/// A static program without a C library carries no evidence of Linux, and no
/// other system's mark either.
#[test]
fn an_unbranded_program_is_a_linux_one() {
    let load = (PT_LOAD, vec![0x90; 16]);
    for (what, image) in [
        ("static", elf64(ET_EXEC, 0, std::slice::from_ref(&load))),
        ("GNU OSABI", elf64(ET_EXEC, 3, std::slice::from_ref(&load))),
        ("static PIE", elf64(ET_DYN, 0, std::slice::from_ref(&load))),
        ("build ID", elf64(ET_EXEC, 0, &[(PT_NOTE, build_id())])),
        (
            "Linux ABI tag",
            elf64(
                ET_EXEC,
                0,
                &[(PT_NOTE, [build_id(), gnu_abi_tag(0)].concat())],
            ),
        ),
        (
            "Android",
            elf64(ET_DYN, 0, &[(PT_NOTE, note("Android", 1, &[29, 0, 0, 0]))]),
        ),
    ] {
        assert!(elf_is_linux_program(&image), "{what}");
    }
    for loader in [
        "/lib64/ld-linux-x86-64.so.2",
        "/nix/store/0-glibc/lib/ld-linux-x86-64.so.2",
        "/lib/ld-musl-x86_64.so.1",
        "/lib/ld64-uClibc.so.0",
        "/system/bin/linker64",
    ] {
        let image = elf64(
            ET_DYN,
            0,
            &[(PT_INTERP, [loader.as_bytes(), b"\0"].concat())],
        );
        assert!(elf_is_linux_program(&image), "{loader}");
    }
}

#[test]
fn a_program_that_names_another_system_is_not_a_linux_one() {
    let load = (PT_LOAD, vec![0x90; 16]);
    for osabi in [2, 6, 9, 12] {
        // NetBSD, Solaris, FreeBSD, OpenBSD
        let image = elf64(ET_EXEC, osabi, std::slice::from_ref(&load));
        assert!(!elf_is_linux_program(&image), "OSABI {osabi}");
    }
    for owner in ["FreeBSD", "NetBSD", "OpenBSD", "DragonFly"] {
        let mark = note(owner, 1, &[0, 0, 0, 0]);
        let image = elf64(ET_EXEC, 0, &[load.clone(), (PT_NOTE, mark.clone())]);
        assert!(!elf_is_linux_program(&image), "{owner}");
        // After another note, and in a second segment.
        let image = elf64(
            ET_EXEC,
            0,
            &[(PT_NOTE, [build_id(), mark.clone()].concat())],
        );
        assert!(!elf_is_linux_program(&image), "{owner} after a build ID");
        let image = elf64(ET_EXEC, 3, &[(PT_NOTE, build_id()), (PT_NOTE, mark)]);
        assert!(!elf_is_linux_program(&image), "{owner} in its own segment");
    }
    for os in [1, 3] {
        // Hurd, FreeBSD
        let image = elf64(ET_EXEC, 0, &[(PT_NOTE, gnu_abi_tag(os))]);
        assert!(!elf_is_linux_program(&image), "GNU ABI tag OS {os}");
    }
    for loader in [
        "/libexec/ld-elf.so.1",
        "/usr/libexec/ld.elf_so",
        "/usr/libexec/ld.so",
        "/lib/amd64/ld.so.1",
        "/lib/ld-x86-64.so.1",
        "",
    ] {
        let image = elf64(
            ET_DYN,
            0,
            &[(PT_INTERP, [loader.as_bytes(), b"\0"].concat())],
        );
        assert!(!elf_is_linux_program(&image), "{loader}");
    }
}

/// Nothing marks an object file for a system before it is linked, and an
/// image that cannot be read says nothing.
#[test]
fn an_image_that_cannot_say_is_not_a_linux_program() {
    let load = (PT_LOAD, vec![0x90; 16]);
    assert!(!elf_is_linux_program(&elf64(ET_REL, 0, &[])));
    assert!(!elf_is_linux_program(&elf64(ET_EXEC, 0, &[])));
    let image = elf64(ET_EXEC, 0, &[load, (PT_NOTE, build_id())]);
    assert!(elf_is_linux_program(&image));
    for cut in [0, 15, 63, 64 + 56, image.len() - 1] {
        assert!(!elf_is_linux_program(&image[..cut]), "cut at {cut}");
    }
    assert!(!elf_is_linux_program(b"MZ"));
}
