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
