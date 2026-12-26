use std::path::Path;

use fission_kb::resolver::FunctionFingerprint;
use fission_knowledge::{
    BinaryTargetFacts, FKB_GENERATION_ENV, FissionKnowledge, c_consumer_context,
    consumer_context_from_binary_facts, elf_linux_os, elf_linux_os_with_evidence,
};

/// The function in the mini FKB generation with `operand` in its relocation
/// slot. It is long enough outside that slot for its bytes to identify it.
fn mini_function(operand: [u8; 4]) -> Vec<u8> {
    [
        &[0x55, 0x48, 0x89, 0xE5, 0xB8][..],
        &operand,
        &[0x83, 0xC0, 0x01].repeat(9),
        &[0x5D, 0xC3],
    ]
    .concat()
}

#[test]
fn recovers_fixture_function_layout_and_prototype() {
    let generation = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mini-generation");
    let knowledge = FissionKnowledge::open(&generation).unwrap();
    let context = c_consumer_context();
    let code = mini_function([0x2A, 0x00, 0x00, 0x00]);
    let matches = knowledge.identify_function_bytes(&code, &context).unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].symbol_name.as_deref(), Some("restored_fkb_name"));
    assert!(matches[0].dataset_id.ends_with("/O2"));
    assert!(matches[0].is_analysis_usable());
    let provenance = &matches[0].provenance;
    assert_eq!(provenance.entity_id, matches[0].entity_id);
    assert_eq!(provenance.generation_manifest_sha256.len(), 64);
    assert_eq!(provenance.claims.len(), 1);
    assert!(provenance.claims[0].claim_sha256.is_some());
    assert!(provenance.claims[0].record_sha256.is_some());
    assert!(!provenance.evidence_refs.is_empty());
    assert_eq!(provenance.trust.consumer_policy, "strong_hint");
    let resolution = knowledge
        .resolve_type("mini_struct", &context)
        .unwrap()
        .unwrap();
    assert_eq!(resolution.kind, "struct");
    assert_eq!(resolution.layouts[0].size, Some(16));
    assert_eq!(
        resolution.provenance.entity_id,
        resolution.structural_entity_id
    );
    assert_eq!(
        resolution.layouts[0].provenance.entity_id,
        resolution.layouts[0].entity_id
    );
    let prototype = knowledge
        .resolve_prototype("mini_add", &context)
        .unwrap()
        .unwrap();
    assert_eq!(
        prototype.layouts[0].return_type_canonical.as_deref(),
        Some("i32")
    );
    assert_eq!(prototype.layouts[0].parameters.len(), 1);
    assert_eq!(
        prototype.layouts[0].provenance.entity_id,
        prototype.layouts[0].entity_id
    );
}

#[test]
fn identifies_linked_function_bytes_via_relocation_normalization() {
    let generation = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mini-generation");
    let knowledge = FissionKnowledge::open(&generation).unwrap();
    let context = c_consumer_context();
    // Linked bytes: relocation slot 5..9 holds a resolved value instead of the
    // object-file bytes, so the raw hash differs but normalization matches.
    let linked = mini_function([0x3C, 0x12, 0x00, 0x00]);
    let matches = knowledge
        .identify_function_bytes(&linked, &context)
        .unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].symbol_name.as_deref(), Some("restored_fkb_name"));
    assert!(matches[0].is_analysis_usable());
    // Changing a non-relocation byte must not match.
    let mut wrong = linked;
    wrong[0] = 0;
    assert!(
        knowledge
            .identify_function_bytes(&wrong, &context)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn recovers_real_zlib_function_and_types_when_generation_configured() {
    let Ok(generation) = std::env::var(FKB_GENERATION_ENV) else {
        // Optional resource: the integration check runs when a generation is provided.
        return;
    };
    let knowledge = FissionKnowledge::open(Path::new(&generation)).unwrap();
    let context = c_consumer_context();
    let fingerprint = FunctionFingerprint {
        code_sha256: Some(
            "10835aeb5142a6adaffaff80d3a3464a40097c0c7971708564f72d690f094bc7".to_owned(),
        ),
        normalized_code_sha256: Some(
            "10835aeb5142a6adaffaff80d3a3464a40097c0c7971708564f72d690f094bc7".to_owned(),
        ),
        size: Some(330),
        symbol: None,
    };
    let matches = knowledge.identify_function(&fingerprint, &context).unwrap();
    let matched = matches
        .iter()
        .find(|candidate| {
            candidate.dataset_id.ends_with("/O2")
                && candidate.symbol_name.as_deref() == Some("_tr_align")
        })
        .expect("zlib _tr_align identified");
    assert_eq!(matched.trust.verification, "tested");
    assert_eq!(matched.trust.consumer_policy, "strong_hint");
    assert!(matched.is_analysis_usable());

    let resolution = knowledge
        .resolve_type("z_stream_s", &context)
        .unwrap()
        .expect("z_stream_s resolves");
    assert_eq!(resolution.kind, "struct");
    assert!(resolution.layouts.iter().any(|layout| {
        layout.dataset_id.ends_with("/O2")
            && layout.size == Some(112)
            && layout.is_analysis_usable()
    }));

    let proto = knowledge
        .resolve_prototype("adler32", &context)
        .unwrap()
        .expect("adler32 resolves");
    assert!(
        proto
            .layouts
            .iter()
            .any(|layout| layout.dataset_id.ends_with("/O2") && layout.is_analysis_usable())
    );
}

#[test]
fn consumer_context_is_derived_from_loaded_binary_facts() {
    let linux = consumer_context_from_binary_facts(&BinaryTargetFacts {
        format: "ELF64",
        arch_spec: "x86:LE:64:default",
        processor: Some("x86"),
        bitness: Some(64),
        endian: Some("LE"),
        abi: Some("gcc"),
        os: Some("linux"),
        language: Some("c"),
    })
    .expect("linux x86-64 context");
    assert_eq!(
        linux
            .languages
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["c"]
    );
    assert_eq!(linux.targets[0].architecture, "x86_64");
    assert_eq!(linux.targets[0].os, "linux");
    assert_eq!(linux.targets[0].binary_format, "elf");
    assert_eq!(linux.targets[0].data_model, "LP64");
    assert_eq!(linux.targets[0].abi_ref, "abi:sysv-amd64");

    // AArch64 Linux ELF uses the AAPCS64 target published for names images.
    for (processor, arch_spec, bitness, endian, abi) in [
        (
            Some("AARCH64"),
            "AARCH64:LE:64:v8A",
            Some(64),
            Some("LE"),
            "default",
        ),
        (Some("aarch64"), "AARCH64:LE:64:v8A", Some(64), None, "gcc"),
        (None, "AARCH64:LE:64:v8A", None, Some("little"), "clang"),
    ] {
        let aarch64 = consumer_context_from_binary_facts(&BinaryTargetFacts {
            format: "ELF64",
            arch_spec,
            processor,
            bitness,
            endian,
            abi: Some(abi),
            os: Some("linux"),
            language: Some("c"),
        })
        .unwrap_or_else(|| panic!("linux aarch64 context for {abi}"));
        assert_eq!(
            aarch64
                .languages
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["c"]
        );
        let target = &aarch64.targets[0];
        assert_eq!(target.architecture, "aarch64");
        assert_eq!(target.os, "linux");
        assert_eq!(target.binary_format, "elf");
        assert_eq!(target.endianness, "little");
        assert_eq!(target.pointer_width, 64);
        assert_eq!(target.data_model, "LP64");
        assert_eq!(target.abi_ref, "abi:aapcs64");
    }

    // Detection markers map to the canonical language names used by FKB
    // applicability. No positive marker still uses C consumer syntax.
    let linux_with_language = |language| {
        consumer_context_from_binary_facts(&BinaryTargetFacts {
            format: "ELF64",
            arch_spec: "x86:LE:64:default",
            processor: Some("x86"),
            bitness: Some(64),
            endian: Some("LE"),
            abi: Some("gcc"),
            os: Some("linux"),
            language,
        })
    };
    let no_marker = linux_with_language(None).expect("unmarked Linux program");
    assert_eq!(no_marker.languages.iter().collect::<Vec<_>>(), ["c"]);
    for (language, expected) in [
        (Some("c"), "c"),
        (Some("C"), "c"),
        (Some("C++"), "cpp"),
        (Some("cpp"), "cpp"),
        (Some("cpp_rtti"), "cpp"),
        (Some("Rust"), "rust"),
        (Some("rust"), "rust"),
        (Some("rust_vtable"), "rust"),
        (Some("Go"), "go"),
        (Some("go"), "go"),
        (Some("golang"), "go"),
    ] {
        let context = linux_with_language(language).expect("Linux language context");
        assert_eq!(
            context.languages.iter().collect::<Vec<_>>(),
            [expected],
            "{language:?}"
        );
    }
    for language in [
        "Swift",
        "swift",
        "objc",
        "Objective-C",
        "Python",
        "multi",
        "Delphi/C++ Builder",
    ] {
        assert!(
            linux_with_language(Some(language)).is_none(),
            "unsupported language marker must defer: {language}"
        );
    }

    // Windows x86-64 programs get the PE target for the same languages.
    let windows = |language| {
        consumer_context_from_binary_facts(&BinaryTargetFacts {
            format: "PE",
            arch_spec: "x86:LE:64:default",
            processor: Some("x86"),
            bitness: Some(64),
            endian: Some("LE"),
            abi: Some("windows"),
            os: Some("windows"),
            language,
        })
    };
    for (language, expected) in [
        (None, "c"),
        (Some("c"), "c"),
        (Some("C++"), "cpp"),
        (Some("cpp_rtti"), "cpp"),
        (Some("Rust"), "rust"),
        (Some("rust_vtable"), "rust"),
        (Some("Go"), "go"),
    ] {
        let context = windows(language).expect("windows x86-64 context");
        assert_eq!(context.languages.iter().collect::<Vec<_>>(), [expected]);
        let target = &context.targets[0];
        assert_eq!(target.os, "windows");
        assert_eq!(target.binary_format, "pe");
        assert_eq!(target.data_model, "LLP64");
        assert_eq!(target.abi_ref, "abi:ms-x64");
    }
    for language in ["Swift", "objc", "Python", "multi"] {
        assert!(windows(Some(language)).is_none(), "{language}");
    }

    // Fail closed on unsupported formats, unknown OS/ABI, and other targets.
    for facts in [
        BinaryTargetFacts {
            format: "PE",
            arch_spec: "x86:LE:32:default",
            processor: Some("x86"),
            bitness: Some(32),
            endian: Some("LE"),
            abi: Some("windows"),
            os: Some("windows"),
            language: Some("c"),
        },
        BinaryTargetFacts {
            format: "PE",
            arch_spec: "x86:LE:64:default",
            processor: Some("x86"),
            bitness: Some(64),
            endian: Some("LE"),
            abi: Some("windows"),
            os: None,
            language: Some("c"),
        },
        BinaryTargetFacts {
            format: "ELF64",
            arch_spec: "x86:LE:64:default",
            processor: Some("x86"),
            bitness: Some(64),
            endian: Some("LE"),
            abi: Some("gcc"),
            os: Some("freebsd"),
            language: Some("c"),
        },
        BinaryTargetFacts {
            format: "ELF64",
            arch_spec: "x86:LE:64:default",
            processor: Some("x86"),
            bitness: Some(64),
            endian: Some("LE"),
            abi: Some("gcc"),
            os: None,
            language: Some("c"),
        },
        BinaryTargetFacts {
            format: "ELF64",
            arch_spec: "x86:LE:64:default",
            processor: Some("x86"),
            bitness: Some(64),
            endian: Some("LE"),
            abi: None,
            os: Some("linux"),
            language: Some("c"),
        },
        BinaryTargetFacts {
            format: "ELF64",
            arch_spec: "x86:LE:64:default",
            processor: Some("x86"),
            bitness: Some(64),
            endian: Some("LE"),
            abi: Some("default"),
            os: Some("linux"),
            language: Some("c"),
        },
        BinaryTargetFacts {
            format: "PE",
            arch_spec: "AARCH64:LE:64:v8A",
            processor: Some("AARCH64"),
            bitness: Some(64),
            endian: Some("LE"),
            abi: Some("windows"),
            os: Some("windows"),
            language: Some("c"),
        },
        BinaryTargetFacts {
            format: "ELF64",
            arch_spec: "AARCH64:BE:64:v8A",
            processor: Some("AARCH64"),
            bitness: Some(64),
            endian: Some("BE"),
            abi: Some("default"),
            os: Some("linux"),
            language: Some("c"),
        },
        BinaryTargetFacts {
            format: "ELF64",
            arch_spec: "AARCH64:LE:32:ilp32",
            processor: Some("AARCH64"),
            bitness: Some(32),
            endian: Some("LE"),
            abi: Some("default"),
            os: Some("linux"),
            language: Some("c"),
        },
        BinaryTargetFacts {
            format: "ELF64",
            arch_spec: "AARCH64:LE:64:v8A",
            processor: Some("AARCH64"),
            bitness: Some(64),
            endian: Some("LE"),
            abi: Some("sysv-amd64"),
            os: Some("linux"),
            language: Some("c"),
        },
        BinaryTargetFacts {
            format: "ELF64",
            arch_spec: "AARCH64:LE:64:v8A",
            processor: Some("AARCH64"),
            bitness: Some(64),
            endian: Some("LE"),
            abi: None,
            os: Some("linux"),
            language: Some("c"),
        },
        BinaryTargetFacts {
            format: "ELF64",
            arch_spec: "RISCV:LE:64:RV64GC",
            processor: Some("RISCV"),
            bitness: Some(64),
            endian: Some("LE"),
            abi: Some("gcc"),
            os: Some("linux"),
            language: Some("c"),
        },
        BinaryTargetFacts {
            format: "ELF32",
            arch_spec: "ARM:LE:32:v8",
            processor: Some("ARM"),
            bitness: Some(32),
            endian: Some("LE"),
            abi: Some("gcc"),
            os: Some("linux"),
            language: Some("c"),
        },
    ] {
        assert!(
            consumer_context_from_binary_facts(&facts).is_none(),
            "must defer unsupported/unknown target: {facts:?}"
        );
    }
}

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
