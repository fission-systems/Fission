//! Fail-closed extraction of FKB consumer target facts from a loaded binary.

use fission_knowledge::{
    BinaryTargetFacts, ConsumerContext, consumer_context_from_binary_facts, elf_linux_os,
};
use fission_loader::loader::LoadedBinary;

fn elf_note_abi_tag(binary: &LoadedBinary) -> Option<&[u8]> {
    let inner = binary.inner();
    let section = inner
        .sections
        .iter()
        .find(|section| section.name == ".note.ABI-tag")?;
    let start = usize::try_from(section.file_offset).ok()?;
    let size = usize::try_from(section.file_size).ok()?;
    let end = start.checked_add(size)?;
    inner.data.as_slice().get(start..end)
}

fn detected_language(binary: &LoadedBinary) -> Option<String> {
    if binary.go_version.is_some() {
        return Some("go".to_owned());
    }
    if let Some(language) = binary
        .identity_report
        .as_ref()
        .and_then(|report| report.summary.likely_language.as_deref())
    {
        return Some(language.to_owned());
    }
    binary
        .inferred_types
        .iter()
        .map(|ty| ty.source.as_str())
        .find(|source| {
            matches!(
                *source,
                "cpp_rtti" | "rust_vtable" | "go" | "objc" | "swift"
            )
        })
        .map(str::to_owned)
}

/// Return a ConsumerContext only when the loaded binary positively identifies
/// a target supported by the verified FKB generation.
pub fn fkb_consumer_context(binary: &LoadedBinary) -> Option<ConsumerContext> {
    let inner = binary.inner();
    let note = elf_note_abi_tag(binary);
    let format = inner.format.trim().to_ascii_uppercase();
    let os = if format.starts_with("ELF") {
        elf_linux_os(
            inner.data.as_slice(),
            note,
            inner.symbol_version_names.values().map(String::as_str),
        )
    } else if format.starts_with("PE") {
        Some("windows")
    } else {
        None
    };
    let language = detected_language(binary);
    let architecture = inner.architecture.as_ref();
    let facts = BinaryTargetFacts {
        format: &inner.format,
        arch_spec: &inner.arch_spec,
        processor: architecture.map(|value| value.processor.as_str()),
        bitness: architecture.map_or_else(
            || Some(if inner.is_64bit { 64 } else { 32 }),
            |value| Some(value.bitness),
        ),
        endian: architecture.map(|value| value.endian.as_str()),
        abi: architecture.and_then(|value| value.abi.as_deref()),
        os,
        language: language.as_deref(),
    };
    consumer_context_from_binary_facts(&facts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_core::architecture::ArchitectureDescriptor;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};

    fn linux_elf64(arch_spec: &str, processor: &str, abi: &str, osabi: u8) -> LoadedBinary {
        let mut bytes = vec![0u8; 64];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2; // 64-bit
        bytes[5] = 1; // little-endian
        bytes[6] = 1; // EV_CURRENT
        bytes[7] = osabi;
        LoadedBinaryBuilder::new("fixture.elf".to_string(), DataBuffer::Heap(bytes))
            .format("ELF64")
            .arch_spec(arch_spec)
            .architecture(ArchitectureDescriptor::new(
                processor,
                "little",
                64,
                "default",
                Some(abi.to_string()),
                processor,
            ))
            .is_64bit(true)
            .build()
            .expect("synthetic ELF64")
    }

    #[test]
    fn aarch64_linux_elf_gets_an_aapcs64_consumer_context() {
        let binary = linux_elf64("AARCH64:LE:64:v8A", "AARCH64", "default", 3);
        let context = fkb_consumer_context(&binary).expect("aarch64 Linux context");
        assert_eq!(
            context
                .languages
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["c"]
        );
        let target = &context.targets[0];
        assert_eq!(target.architecture, "aarch64");
        assert_eq!(target.os, "linux");
        assert_eq!(target.binary_format, "elf");
        assert_eq!(target.endianness, "little");
        assert_eq!(target.pointer_width, 64);
        assert_eq!(target.data_model, "LP64");
        assert_eq!(target.abi_ref, "abi:aapcs64");
    }

    #[test]
    fn aarch64_without_linux_evidence_defers() {
        let binary = linux_elf64("AARCH64:LE:64:v8A", "AARCH64", "default", 0);
        assert!(fkb_consumer_context(&binary).is_none());
    }

    fn with_inferred_source(mut binary: LoadedBinary, source: &str) -> LoadedBinary {
        binary
            .inner_mut()
            .inferred_types
            .push(fission_loader::loader::InferredTypeInfo {
                name: "Fixture".to_string(),
                mangled_name: String::new(),
                kind: "struct".to_string(),
                source: source.to_string(),
                fields: Vec::new(),
                size: 0,
                metadata_address: 0,
                vtables: Vec::new(),
                bases: Vec::new(),
            });
        binary
    }

    #[test]
    fn detected_language_markers_map_to_fkb_language_names() {
        for (source, expected) in [("cpp_rtti", "cpp"), ("rust_vtable", "rust"), ("go", "go")] {
            let binary =
                with_inferred_source(linux_elf64("x86:LE:64:default", "x86", "gcc", 3), source);
            let context =
                fkb_consumer_context(&binary).unwrap_or_else(|| panic!("context for {source}"));
            assert_eq!(
                context
                    .languages
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                [expected]
            );
        }
        let mut go = linux_elf64("x86:LE:64:default", "x86", "gcc", 3);
        go.go_version = Some("go1.22.3".into());
        let context = fkb_consumer_context(&go).expect("go version context");
        assert_eq!(
            context
                .languages
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["go"]
        );

        for source in ["swift", "objc"] {
            let binary =
                with_inferred_source(linux_elf64("x86:LE:64:default", "x86", "gcc", 3), source);
            assert!(
                fkb_consumer_context(&binary).is_none(),
                "unsupported source {source}"
            );
        }
    }
}
