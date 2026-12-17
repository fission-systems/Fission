use std::path::Path;

use fission_kb::resolver::FunctionFingerprint;
use fission_knowledge::{
    BinaryTargetFacts, FKB_GENERATION_ENV, FissionKnowledge, c_consumer_context,
    consumer_context_from_binary_facts,
};

#[test]
fn recovers_fixture_function_layout_and_prototype() {
    let generation = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mini-generation");
    let knowledge = FissionKnowledge::open(&generation).unwrap();
    let context = c_consumer_context();
    let code: [u8; 11] = [
        0x55, 0x48, 0x89, 0xE5, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0x5D, 0xC3,
    ];
    let matches = knowledge.identify_function_bytes(&code, &context).unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].symbol_name.as_deref(), Some("restored_fkb_name"));
    assert!(matches[0].dataset_id.ends_with("/O2"));
    assert!(matches[0].is_analysis_usable());
    let resolution = knowledge
        .resolve_type("mini_struct", &context)
        .unwrap()
        .unwrap();
    assert_eq!(resolution.kind, "struct");
    assert_eq!(resolution.layouts[0].size, Some(16));
    let prototype = knowledge
        .resolve_prototype("mini_add", &context)
        .unwrap()
        .unwrap();
    assert_eq!(
        prototype.layouts[0].return_type_canonical.as_deref(),
        Some("i32")
    );
    assert_eq!(prototype.layouts[0].parameters.len(), 1);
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
        abi: Some("sysv"),
    })
    .expect("linux x86-64 context");
    assert_eq!(linux.targets[0].architecture, "x86_64");
    assert_eq!(linux.targets[0].os, "linux");
    assert_eq!(linux.targets[0].binary_format, "elf");
    assert_eq!(linux.targets[0].data_model, "LP64");
    assert_eq!(linux.targets[0].abi_ref, "abi:sysv-amd64");

    let windows = consumer_context_from_binary_facts(&BinaryTargetFacts {
        format: "PE",
        arch_spec: "x86:LE:64:default",
        processor: Some("x86"),
        bitness: Some(64),
        endian: Some("LE"),
        abi: None,
    })
    .expect("windows x86-64 context");
    assert_eq!(windows.targets[0].os, "windows");
    assert_eq!(windows.targets[0].binary_format, "pe");
    assert_eq!(windows.targets[0].data_model, "LLP64");
    assert_eq!(windows.targets[0].abi_ref, "abi:ms-x64");

    let macos_arm = consumer_context_from_binary_facts(&BinaryTargetFacts {
        format: "Mach-O",
        arch_spec: "AARCH64:LE:64:v8A",
        processor: Some("AARCH64"),
        bitness: Some(64),
        endian: Some("LE"),
        abi: None,
    })
    .expect("macos arm64 context");
    assert_eq!(macos_arm.targets[0].architecture, "aarch64");
    assert_eq!(macos_arm.targets[0].os, "darwin");
    assert_eq!(macos_arm.targets[0].abi_ref, "abi:darwin-arm64");

    let arm32 = consumer_context_from_binary_facts(&BinaryTargetFacts {
        format: "ELF",
        arch_spec: "ARM:LE:32:v8",
        processor: Some("ARM"),
        bitness: Some(32),
        endian: Some("LE"),
        abi: None,
    })
    .expect("arm32 context");
    assert_eq!(arm32.targets[0].pointer_width, 32);
    assert_eq!(arm32.targets[0].data_model, "ILP32");
    assert_eq!(arm32.targets[0].abi_ref, "abi:aapcs32");

    let riscv = consumer_context_from_binary_facts(&BinaryTargetFacts {
        format: "ELF",
        arch_spec: "RISCV:LE:64:RV64GC",
        processor: Some("RISCV"),
        bitness: Some(64),
        endian: Some("LE"),
        abi: None,
    })
    .expect("riscv64 context");
    assert_eq!(riscv.targets[0].architecture, "riscv64");
    assert_eq!(riscv.targets[0].abi_ref, "abi:lp64d");

    // Unsupported/unknown target facts must defer FKB knowledge.
    assert!(
        consumer_context_from_binary_facts(&BinaryTargetFacts {
            format: "COFF",
            arch_spec: "",
            processor: None,
            bitness: None,
            endian: None,
            abi: None,
        })
        .is_none()
    );
    assert!(
        consumer_context_from_binary_facts(&BinaryTargetFacts {
            format: "ELF",
            arch_spec: "SPARC:BE:32:default",
            processor: Some("sparc"),
            bitness: Some(32),
            endian: Some("BE"),
            abi: None,
        })
        .is_none()
    );
}
