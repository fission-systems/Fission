//! Fail-closed extraction of FKB consumer target facts from a loaded binary.

use fission_knowledge::{
    BinaryTargetFacts, ConsumerContext, consumer_context_from_binary_facts,
    elf_linux_os_with_evidence, is_musl_loader_path,
};
use fission_loader::loader::LoadedBinary;

fn section_bytes<'a>(binary: &'a LoadedBinary, name: &str) -> Option<&'a [u8]> {
    let inner = binary.inner();
    let section = inner.sections.iter().find(|section| section.name == name)?;
    let start = usize::try_from(section.file_offset).ok()?;
    let size = usize::try_from(section.file_size).ok()?;
    let end = start.checked_add(size)?;
    inner.data.as_slice().get(start..end)
}

fn elf_note_abi_tag(binary: &LoadedBinary) -> Option<&[u8]> {
    section_bytes(binary, ".note.ABI-tag")
}

/// Symbols that musl libc provides and that identify a statically linked musl
/// image even when its ELF header carries no Linux evidence.
const MUSL_SYMBOLS: [&str; 2] = ["libc_start_main_stage2", "__libc_start_init"];

/// Whether allocated, non-executable data contains a NUL-delimited string
/// that only musl emits.
fn contains_musl_marker(bytes: &[u8]) -> bool {
    if bytes
        .split(|&byte| byte == 0)
        .any(|string| string == b"MUSL_LOCPATH")
    {
        return true;
    }
    const PREFIXES: [&[u8]; 2] = [b"/lib/ld-musl-", b"/usr/lib/ld-musl-"];
    PREFIXES.iter().any(|prefix| {
        bytes
            .windows(prefix.len())
            .enumerate()
            .filter(|(_, window)| *window == *prefix)
            .any(|(start, _)| {
                let rest = &bytes[start..];
                let end = rest
                    .iter()
                    .position(|&byte| byte == 0)
                    .unwrap_or(rest.len())
                    .min(64);
                is_musl_loader_path(&rest[..end])
            })
    })
}

/// Positive musl-only evidence available in loader facts, used for static
/// musl images that have no `PT_INTERP`. Clear Linux evidence and unrecognized
/// static images are not affected.
fn has_musl_markers(binary: &LoadedBinary) -> bool {
    let inner = binary.inner();
    if inner
        .functions
        .iter()
        .map(|function| function.name.as_str())
        .chain(
            inner
                .loader_symbols
                .iter()
                .map(|symbol| symbol.name.as_str()),
        )
        .any(|name| MUSL_SYMBOLS.contains(&name))
    {
        return true;
    }
    inner.sections.iter().any(|section| {
        if !section.is_readable || section.is_executable {
            return false;
        }
        let Ok(start) = usize::try_from(section.file_offset) else {
            return false;
        };
        let Ok(size) = usize::try_from(section.file_size) else {
            return false;
        };
        let Some(end) = start.checked_add(size) else {
            return false;
        };
        inner
            .data
            .as_slice()
            .get(start..end)
            .is_some_and(contains_musl_marker)
    })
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
        elf_linux_os_with_evidence(
            inner.data.as_slice(),
            note,
            inner.symbol_version_names.values().map(String::as_str),
            has_musl_markers(binary),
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

    fn fixture(relative: &str) -> LoadedBinary {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
        LoadedBinary::from_file(&path)
            .unwrap_or_else(|error| panic!("load {}: {error}", path.display()))
    }

    #[test]
    fn dynamic_musl_elf_gets_a_linux_context() {
        let binary = fixture("../fission-loader/fixtures/x64_dyn_puts.elf");
        let context = fkb_consumer_context(&binary).expect("dynamic musl Linux context");
        assert_eq!(
            context
                .languages
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["c"]
        );
        let target = &context.targets[0];
        assert_eq!(target.architecture, "x86_64");
        assert_eq!(target.os, "linux");
        assert_eq!(target.binary_format, "elf");
        assert_eq!(target.data_model, "LP64");
        assert_eq!(target.abi_ref, "abi:sysv-amd64");
    }

    #[test]
    fn static_musl_elf_fixtures_get_linux_contexts() {
        let x64 = fixture("../fission-causal/fixtures/x64_and3.elf");
        let context = fkb_consumer_context(&x64).expect("x86-64 static musl context");
        assert_eq!(context.targets[0].architecture, "x86_64");
        assert_eq!(context.targets[0].os, "linux");
        assert_eq!(context.targets[0].abi_ref, "abi:sysv-amd64");

        let aarch64 = fixture("../fission-causal/fixtures/a64_and3.elf");
        let context = fkb_consumer_context(&aarch64).expect("aarch64 static musl context");
        assert_eq!(context.targets[0].architecture, "aarch64");
        assert_eq!(context.targets[0].os, "linux");
        assert_eq!(context.targets[0].abi_ref, "abi:aapcs64");
        assert_eq!(
            context
                .languages
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["c"]
        );
    }

    #[test]
    fn dynamic_musl_cpp_rtti_elf_gets_a_cpp_context() {
        let binary = fixture("../fission-loader/fixtures/x64_dyn_vmi_rtti_test.elf");
        let context = fkb_consumer_context(&binary).expect("dynamic musl C++ context");
        assert_eq!(
            context
                .languages
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["cpp"]
        );
        assert_eq!(context.targets[0].os, "linux");
        assert_eq!(context.targets[0].architecture, "x86_64");
    }

    #[test]
    fn static_musl_symbol_marker_is_linux_evidence() {
        // x64_xor_gate_o2.elf has no musl loader path or data marker, only
        // musl start symbols in its symbol table.
        let binary = fixture("../fission-causal/fixtures/x64_xor_gate_o2.elf");
        let context = fkb_consumer_context(&binary).expect("static musl symbol evidence");
        assert_eq!(context.targets[0].os, "linux");
        assert_eq!(context.targets[0].architecture, "x86_64");
    }

    fn with_rodata_marker(marker: &[u8], readable: bool) -> LoadedBinary {
        let mut bytes = vec![0u8; 0x80];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2; // 64-bit
        bytes[5] = 1; // little-endian
        bytes[6] = 1; // EV_CURRENT
        let start = 0x40usize;
        bytes[start..start + marker.len()].copy_from_slice(marker);
        LoadedBinaryBuilder::new("static-musl.elf".to_string(), DataBuffer::Heap(bytes))
            .format("ELF64")
            .arch_spec("x86:LE:64:default")
            .architecture(ArchitectureDescriptor::new(
                "x86",
                "little",
                64,
                "default",
                Some("gcc".to_string()),
                "x86",
            ))
            .is_64bit(true)
            .add_section(fission_loader::loader::SectionInfo {
                name: ".rodata".to_string(),
                virtual_address: 0x1000,
                virtual_size: marker.len() as u64,
                file_offset: start as u64,
                file_size: marker.len() as u64,
                is_executable: false,
                is_readable: readable,
                is_writable: false,
            })
            .build()
            .expect("synthetic static ELF")
    }

    #[test]
    fn static_musl_data_markers_are_linux_evidence() {
        for marker in [b"MUSL_LOCPATH\0".as_slice(), b"/lib/ld-musl-x86_64.so.1\0"] {
            let binary = with_rodata_marker(marker, true);
            let context = fkb_consumer_context(&binary).expect("musl data marker");
            assert_eq!(context.targets[0].os, "linux");
        }
        // Markers outside allocated readable data do not count.
        let binary = with_rodata_marker(b"MUSL_LOCPATH\0", false);
        assert!(fkb_consumer_context(&binary).is_none());
        // An unrelated string does not count either.
        let binary = with_rodata_marker(b"GLIBC_2.34\0", true);
        assert!(fkb_consumer_context(&binary).is_none());
    }
}
