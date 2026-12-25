#![cfg(feature = "interactive_runtime")]

use fission_dynamic::debug::forensics::{
    AcquisitionStatus, ByteSourceKind, ImportCandidate, ModuleAcquisitionOptions,
    ModuleMemoryAcquisition, PeRebuildOptions, PeReconstructionMode, acquire_module_memory,
    default_acquisition_path, default_manifest_path, derived_artifact_from_unmanifested_pe,
    rebuild_imports_derived, reconstruct_pe_from_acquisition, write_file_no_clobber,
};
use fission_dynamic::debug::memory::{
    MemoryError, MemoryGapReason, MemoryManager, MemoryProtection, MemoryRegion, SparseByte,
};
use fission_dynamic::debug::platform::PlatformMemory;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct MockSegment {
    base: u64,
    bytes: Vec<u8>,
    prot: MemoryProtection,
    name: String,
    fault: Option<MemoryError>,
}

struct MockProcessMemory {
    open: bool,
    segments: Vec<MockSegment>,
}

impl MockProcessMemory {
    fn new(segments: Vec<MockSegment>) -> Self {
        Self {
            open: true,
            segments,
        }
    }
}

impl PlatformMemory for MockProcessMemory {
    fn open_process(&mut self, _pid: u32) -> Result<(), MemoryError> {
        self.open = true;
        Ok(())
    }

    fn read_into(&self, address: u64, buffer: &mut [u8]) -> Result<usize, MemoryError> {
        if !self.open {
            return Err(MemoryError::NoProcess);
        }
        let Some(seg) = self
            .segments
            .iter()
            .find(|s| address >= s.base && address < s.base + s.bytes.len() as u64)
        else {
            return Err(MemoryError::Unmapped {
                address,
                size: buffer.len(),
            });
        };
        if let Some(err) = &seg.fault {
            return Err(err.clone());
        }
        let off = (address - seg.base) as usize;
        let avail = seg.bytes.len() - off;
        let copy_len = buffer.len().min(avail);
        buffer[..copy_len].copy_from_slice(&seg.bytes[off..off + copy_len]);
        Ok(copy_len)
    }

    fn write(&self, _address: u64, _data: &[u8]) -> Result<usize, MemoryError> {
        Err(MemoryError::WriteFailed {
            address: 0,
            reason: "read-only mock".to_string(),
        })
    }

    fn query_regions(&self) -> Result<Vec<MemoryRegion>, MemoryError> {
        Ok(self
            .segments
            .iter()
            .map(|s| MemoryRegion {
                base_address: s.base,
                size: s.bytes.len(),
                protection: s.prot,
                name: Some(s.name.clone()),
            })
            .collect())
    }

    fn is_open(&self) -> bool {
        self.open
    }
}

fn temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "fission_forensics_test_{label}_{}_{}",
        std::process::id(),
        id
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn write_pe_section_header(
    headers: &mut [u8],
    index: usize,
    section_table_offset: usize,
    name: &[u8; 8],
    vsize: u32,
    rva: u32,
    rsize: u32,
    rptr: u32,
    chars: u32,
) {
    let at = section_table_offset + index * 40;
    headers[at..at + 8].copy_from_slice(name);
    headers[at + 8..at + 12].copy_from_slice(&vsize.to_le_bytes());
    headers[at + 12..at + 16].copy_from_slice(&rva.to_le_bytes());
    headers[at + 16..at + 20].copy_from_slice(&rsize.to_le_bytes());
    headers[at + 20..at + 24].copy_from_slice(&rptr.to_le_bytes());
    headers[at + 36..at + 40].copy_from_slice(&chars.to_le_bytes());
}

fn build_fixture_process_image(base: u64) -> (MockProcessMemory, u64) {
    // 4 sections: .text, .data (all zeros observed), .bss (virtual-only, no raw bytes), .secret (AccessDenied)
    let mut headers = vec![0u8; 0x400];
    headers[0..2].copy_from_slice(b"MZ");
    // Modified runtime marker inside DOS stub to verify live header mutations survive acquisition verbatim.
    headers[0x40..0x51].copy_from_slice(b"MODIFIED_LIVE_HDR");
    headers[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    headers[0x80..0x84].copy_from_slice(b"PE\0\0");
    let file_header = 0x84;
    headers[file_header..file_header + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    headers[file_header + 2..file_header + 4].copy_from_slice(&4u16.to_le_bytes());
    headers[file_header + 16..file_header + 18].copy_from_slice(&0xF0u16.to_le_bytes());
    let optional = file_header + 20;
    headers[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    headers[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    headers[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    headers[optional + 56..optional + 60].copy_from_slice(&0x5000u32.to_le_bytes()); // SizeOfImage
    headers[optional + 60..optional + 64].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfHeaders
    let rva_count = optional + 108;
    headers[rva_count..rva_count + 4].copy_from_slice(&16u32.to_le_bytes());

    let sec_table = optional + 0xF0;
    write_pe_section_header(
        &mut headers,
        0,
        sec_table,
        b".text\0\0\0",
        0x180,
        0x1000,
        0x200,
        0x400,
        0x6000_0020,
    );
    write_pe_section_header(
        &mut headers,
        1,
        sec_table,
        b".data\0\0\0",
        0x100,
        0x2000,
        0x200,
        0x600,
        0xC000_0040,
    );
    write_pe_section_header(
        &mut headers,
        2,
        sec_table,
        b".bss\0\0\0\0",
        0x400,
        0x3000,
        0,
        0,
        0xC000_0080,
    );
    write_pe_section_header(
        &mut headers,
        3,
        sec_table,
        b".secret\0",
        0x1000,
        0x4000,
        0x1000,
        0x800,
        0x4000_0040,
    );

    let mut text = vec![0x90u8; 0x1000];
    text[0..4].copy_from_slice(&[0x48, 0x31, 0xC0, 0xC3]);

    // Legitimate observed zeros in .data.
    let data = vec![0x00u8; 0x1000];

    // Live runtime bytes populated into .bss (which has SizeOfRawData = 0 on disk).
    let mut bss = vec![0u8; 0x1000];
    bss[0..8].copy_from_slice(b"BSS_LIVE");

    let secret = vec![0xAAu8; 0x1000];

    // Extra out-of-file-layout anonymous allocation outside module span.
    let extra_va = 0x7FFE_0000u64;
    let extra_data = b"OUT_OF_FILE_LAYOUT_REGION_BYTES!".to_vec();

    // Also include 0x400..0x1000 unmapped/gap padding in headers page? Let's make headers cover full 0x1000
    // with header bytes in 0..0x400 and observed out-of-file-layout tail in 0x400..0x1000.
    headers.resize(0x1000, 0xCC);

    let mock = MockProcessMemory::new(vec![
        MockSegment {
            base,
            bytes: headers,
            prot: MemoryProtection::RW,
            name: "sample.exe!headers".into(),
            fault: None,
        },
        MockSegment {
            base: base + 0x1000,
            bytes: text,
            prot: MemoryProtection::RX,
            name: "sample.exe!.text".into(),
            fault: None,
        },
        MockSegment {
            base: base + 0x2000,
            bytes: data,
            prot: MemoryProtection::RW,
            name: "sample.exe!.data".into(),
            fault: None,
        },
        MockSegment {
            base: base + 0x3000,
            bytes: bss,
            prot: MemoryProtection::RW,
            name: "sample.exe!.bss".into(),
            fault: None,
        },
        MockSegment {
            base: base + 0x4000,
            bytes: secret,
            prot: MemoryProtection::NONE,
            name: "sample.exe!.secret".into(),
            fault: Some(MemoryError::AccessDenied {
                address: base + 0x4000,
            }),
        },
        MockSegment {
            base: extra_va,
            bytes: extra_data,
            prot: MemoryProtection::RW,
            name: "[anon_heap]".into(),
            fault: None,
        },
    ]);
    (mock, extra_va)
}

#[test]
fn partial_capture_separates_raw_evidence_from_reconstructed_pe_and_iat_derivatives() {
    let base = 0x1_4000_0000u64;
    let (mock, extra_va) = build_fixture_process_image(base);
    let mut mm = MemoryManager::with_backend(mock);

    let acq_opts = ModuleAcquisitionOptions {
        module_name: Some("sample.exe".to_string()),
        process_id: Some(4242),
        extra_va_ranges: vec![(extra_va, 32)],
        ..Default::default()
    };
    let acquisition = acquire_module_memory(&mut mm, base, &acq_opts).expect("acquire module");

    assert_eq!(acquisition.status, AcquisitionStatus::Partial);
    assert!(acquisition.verify_digest());
    assert_eq!(acquisition.total_missing_bytes, 0x1000);
    assert_eq!(acquisition.total_observed_bytes, 0x4000 + 32);
    assert_eq!(acquisition.mappings.len(), 6);

    // Changed header bytes, legitimate zero data, BSS bytes, and extra VA region are all preserved verbatim in raw acquisition.
    assert_eq!(
        acquisition
            .primary_capture
            .read_exact_slice(base + 0x40, 17)
            .unwrap(),
        b"MODIFIED_LIVE_HDR"
    );
    assert_eq!(
        acquisition.lookup_byte(base + 0x2005),
        Some(SparseByte::Observed(0))
    );
    assert_eq!(
        acquisition
            .primary_capture
            .read_exact_slice(base + 0x3000, 8)
            .unwrap(),
        b"BSS_LIVE"
    );
    assert_eq!(
        acquisition.lookup_byte(base + 0x4000),
        Some(SparseByte::Missing(&MemoryGapReason::Denied))
    );
    assert_eq!(
        acquisition.extra_captures[0]
            .read_exact_slice(extra_va, 32)
            .unwrap(),
        b"OUT_OF_FILE_LAYOUT_REGION_BYTES!"
    );

    // Persist immutable raw acquisition to disk (no-clobber).
    let dir = temp_dir("lineage");
    let raw_pe_path = dir.join("sample_rebuilt.exe");
    let acq_path = default_acquisition_path(&raw_pe_path);
    acquisition
        .save_no_clobber(&acq_path)
        .expect("save acquisition");
    let original_acq_disk_bytes = fs::read(&acq_path).unwrap();
    // No-clobber refuses overwriting the preserved acquisition.
    assert!(acquisition.save_no_clobber(&acq_path).is_err());

    // Reload verified acquisition and derive PE image + provenance manifest.
    let reloaded = ModuleMemoryAcquisition::load_verified(&acq_path).expect("reload verified");
    assert_eq!(reloaded.artifact_digest, acquisition.artifact_digest);

    let derived = reconstruct_pe_from_acquisition(&reloaded, &PeRebuildOptions::default())
        .expect("reconstruct PE");
    let manifest_path = default_manifest_path(&raw_pe_path);
    derived
        .save_no_clobber(&raw_pe_path, &manifest_path)
        .expect("save derived PE");
    // No-clobber refuses overwriting derived PE/manifest too.
    assert!(
        derived
            .save_no_clobber(&raw_pe_path, &manifest_path)
            .is_err()
    );

    // Derived PE never hides partial raw capture behind a valid PE structure.
    assert_eq!(
        derived.manifest.parent_capture_status,
        AcquisitionStatus::Partial
    );
    assert_eq!(derived.manifest.parent_missing_bytes, 0x1000);
    assert_eq!(
        derived.manifest.root_acquisition_digest,
        Some(acquisition.artifact_digest.clone())
    );
    assert_eq!(
        derived.manifest.parent_artifact_digest,
        acquisition.artifact_digest
    );
    derived
        .manifest
        .validate_provenance(derived.bytes.len() as u64)
        .expect("full provenance partition");

    // Modified header byte is traced to ObservedMemory at base + 0x40.
    let hdr_source = derived.manifest.resolve_file_offset(0x40).unwrap();
    assert_eq!(
        hdr_source,
        ByteSourceKind::ObservedMemory {
            source_va: base + 0x40
        }
    );

    // .text code [0x400..0x580) is ObservedMemory; trailing file alignment [0x580..0x600) is SynthesizedAlignmentPadding.
    assert!(matches!(
        derived.manifest.resolve_file_offset(0x400).unwrap(),
        ByteSourceKind::ObservedMemory { source_va } if source_va == base + 0x1000
    ));
    assert!(matches!(
        derived.manifest.resolve_file_offset(0x590).unwrap(),
        ByteSourceKind::SynthesizedAlignmentPadding { .. }
    ));

    // .data genuine 0x00 byte at file offset 0x605 is ObservedMemory (NEVER confused with synthesized gap zeros).
    assert_eq!(derived.bytes[0x605], 0x00);
    assert_eq!(
        derived.manifest.resolve_file_offset(0x605).unwrap(),
        ByteSourceKind::ObservedMemory {
            source_va: base + 0x2005
        }
    );

    // .secret unavailable bytes [0x800..0x1800) are zero-filled in the PE, explicitly marked SynthesizedGapFill(Denied).
    assert!(derived.bytes[0x800..0x1800].iter().all(|&b| b == 0));
    let secret_source = derived.manifest.resolve_file_offset(0x800).unwrap();
    assert!(matches!(
        secret_source,
        ByteSourceKind::SynthesizedGapFill {
            source_va,
            reason: MemoryGapReason::Denied,
        } if source_va == base + 0x4000
    ));

    // .bss live bytes and out-of-file-layout extra capture are documented in omitted_ranges!
    assert!(
        derived
            .manifest
            .omitted_ranges
            .iter()
            .any(|o| o.va_start == base + 0x3000 && o.len == 0x400 && o.observed_bytes == 0x400)
    );
    assert!(
        derived
            .manifest
            .omitted_ranges
            .iter()
            .any(|o| o.va_start == extra_va && o.len == 32 && o.observed_bytes == 32)
    );

    // Rebuild imports into a SECOND derivative artifact without touching original PE or acquisition!
    let candidates = vec![
        ImportCandidate {
            rva: 0x1010,
            target_address: 0x7FFF_0010,
            module_name: Some("kernel32.dll".to_string()),
            function_name: Some("ExitProcess".to_string()),
            ordinal: Some(0),
            unresolved_reason: None,
        },
        ImportCandidate {
            rva: 0x1018,
            target_address: 0xDEAD_BEEF,
            module_name: None,
            function_name: None,
            ordinal: None,
            unresolved_reason: Some("call target landed in unmapped DLL".to_string()),
        },
        ImportCandidate {
            rva: 0x1020,
            target_address: 0xCAFE_BABE,
            module_name: Some("user32.dll".to_string()),
            function_name: None,
            ordinal: Some(0x1_0001),
            unresolved_reason: None,
        },
    ];
    let rebuilt = rebuild_imports_derived(&derived, &candidates).expect("rebuild imports");
    let rebuilt_path = dir.join("sample_rebuilt_iat.exe");
    let rebuilt_manifest_path = default_manifest_path(&rebuilt_path);
    rebuilt
        .save_no_clobber(&rebuilt_path, &rebuilt_manifest_path)
        .expect("save rebuilt derivative");

    // Lineage chain links back to both immediate parent and root raw acquisition; original file & digest are intact!
    assert_eq!(
        rebuilt.manifest.root_acquisition_digest,
        Some(acquisition.artifact_digest.clone())
    );
    assert_eq!(
        rebuilt.manifest.parent_artifact_digest,
        derived.manifest.derived_bytes_digest
    );
    assert_eq!(rebuilt.manifest.transformations.len(), 2);
    assert_eq!(rebuilt.manifest.unresolved_imports.len(), 2);
    rebuilt
        .manifest
        .validate_provenance(rebuilt.bytes.len() as u64)
        .expect("iat provenance valid");

    // New header patch & appended .fission section are distinguishable from observed memory.
    let patched_section_hdr = rebuilt
        .manifest
        .trace_file_offset(0x84 + 20 + 0xF0 + 4 * 40)
        .unwrap();
    assert!(matches!(
        patched_section_hdr.source,
        ByteSourceKind::SynthesizedHeaderPatch { .. }
    ));
    assert!(matches!(
        rebuilt
            .manifest
            .trace_file_offset((rebuilt.bytes.len() - 4) as u64)
            .unwrap()
            .source,
        ByteSourceKind::SynthesizedImportSection { .. }
    ));

    // Original acquisition artifact on disk is completely unchanged.
    assert_eq!(fs::read(&acq_path).unwrap(), original_acq_disk_bytes);

    // Deterministic reproducibility: re-running both stages from the saved acquisition produces identical outputs.
    let derived_2 =
        reconstruct_pe_from_acquisition(&reloaded, &PeRebuildOptions::default()).unwrap();
    let rebuilt_2 = rebuild_imports_derived(&derived_2, &candidates).unwrap();
    assert_eq!(derived_2.bytes, derived.bytes);
    assert_eq!(derived_2.manifest, derived.manifest);
    assert_eq!(rebuilt_2.bytes, rebuilt.bytes);
    assert_eq!(rebuilt_2.manifest, rebuilt.manifest);

    // PreserveVirtualTails option records mode deterministically in parameters.
    let vtail_derived = reconstruct_pe_from_acquisition(
        &reloaded,
        &PeRebuildOptions {
            mode: PeReconstructionMode::PreserveVirtualTails,
            ..Default::default()
        },
    )
    .unwrap();
    assert_ne!(
        vtail_derived.manifest.transformations[0],
        derived.manifest.transformations[0]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn failed_acquisition_refuses_pe_fabrication_and_short_read_does_not_zero_pad() {
    let base = 0x1_0000_0000u64;
    let mock = MockProcessMemory::new(vec![MockSegment {
        base,
        bytes: vec![0xAA; 0x100], // Only 0x100 readable, rest unmapped
        prot: MemoryProtection::NONE,
        name: "bad.exe".into(),
        fault: Some(MemoryError::AccessDenied { address: base }),
    }]);
    let mut mm = MemoryManager::with_backend(mock);

    let failed = acquire_module_memory(&mut mm, base, &ModuleAcquisitionOptions::default())
        .expect("returns structured Failed acquisition");
    assert_eq!(failed.status, AcquisitionStatus::Failed);
    assert_eq!(failed.total_observed_bytes, 0);
    assert!(failed.total_missing_bytes > 0);
    assert!(reconstruct_pe_from_acquisition(&failed, &PeRebuildOptions::default()).is_err());

    // Tampered acquisition digest is rejected.
    let mut partial_mm = MemoryManager::with_backend(MockProcessMemory::new(vec![MockSegment {
        base,
        bytes: vec![0x4Du8; 0x100],
        prot: MemoryProtection::RW,
        name: "partial.bin".into(),
        fault: None,
    }]));
    let mut partial = acquire_module_memory(
        &mut partial_mm,
        base,
        &ModuleAcquisitionOptions {
            explicit_span_bytes: Some(0x200),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(partial.status, AcquisitionStatus::Partial);
    assert_eq!(partial.total_observed_bytes, 0x100);
    assert_eq!(partial.total_missing_bytes, 0x100);
    partial.base_address += 1;
    assert!(!partial.verify_digest());
    assert!(reconstruct_pe_from_acquisition(&partial, &PeRebuildOptions::default()).is_err());

    // Sparse capture deserialization validates exact coverage invariant (holes/overlaps rejected).
    let tampered_json = serde_json::json!({
        "start": 4096,
        "requested_len": 4096,
        "segments": []
    });
    assert!(
        serde_json::from_value::<fission_dynamic::debug::memory::SparseMemoryCapture>(
            tampered_json
        )
        .is_err()
    );
}

/// Section bytes that lie outside the captured span were never read. They must be
/// reported as missing (a gap), not relabelled as "alignment padding" and dropped
/// from the observed/missing accounting.
#[test]
fn uncaptured_section_bytes_are_reported_as_gap_not_padding() {
    let base = 0x1_4000_0000u64;
    let (mock, _extra_va) = build_fixture_process_image(base);
    let mut mm = MemoryManager::with_backend(mock);

    // Primary capture ends at base + 0x1100: only the first 0x100 bytes of `.text`
    // (VA 0x1000, 0x180 bytes of code) are inside it.
    let acquisition = acquire_module_memory(
        &mut mm,
        base,
        &ModuleAcquisitionOptions {
            explicit_span_bytes: Some(0x1100),
            ..Default::default()
        },
    )
    .expect("acquire module");
    let derived = reconstruct_pe_from_acquisition(&acquisition, &PeRebuildOptions::default())
        .expect("reconstruct PE");

    let mapping = |name: &str| {
        derived
            .manifest
            .va_to_file_mappings
            .iter()
            .find(|m| m.region_name == name)
            .unwrap_or_else(|| panic!("mapping {name}"))
    };

    // `.text`: 0x100 bytes read, 0x80 bytes never read -> Partial, not Complete.
    let text = mapping(".text");
    assert_eq!(text.observed_bytes, 0x100);
    assert_eq!(text.missing_bytes, 0x80);
    assert_eq!(text.status, AcquisitionStatus::Partial);

    // `.data` (0x100 bytes of file content) lies entirely past the capture.
    let data = mapping(".data");
    assert_eq!(data.observed_bytes, 0);
    assert_eq!(data.missing_bytes, 0x100);
    assert_eq!(data.status, AcquisitionStatus::Failed);

    // `.secret` is entirely past the capture too.
    let secret = mapping(".secret");
    assert_eq!(secret.observed_bytes, 0);
    assert_eq!(secret.missing_bytes, 0x1000);

    // Every file byte of the uncaptured part of `.text` is a gap fill, never padding.
    for off in 0x500u64..0x580 {
        let src = derived.manifest.resolve_file_offset(off).unwrap();
        assert_eq!(
            src,
            ByteSourceKind::SynthesizedGapFill {
                source_va: base + 0x1000 + (off - 0x400),
                reason: MemoryGapReason::NotAcquired,
            },
            "file offset {off:#x}"
        );
    }
    // The genuine alignment padding after the code stays padding.
    assert!(matches!(
        derived.manifest.resolve_file_offset(0x590).unwrap(),
        ByteSourceKind::SynthesizedAlignmentPadding { .. }
    ));
    // Uncaptured bytes are synthesized zeros, so they must not count as observed.
    assert_eq!(derived.manifest.derived_observed_bytes, 0x400 + 0x100);
}

/// Section accounting must add up: every byte of a section's file content is
/// either observed or missing, never neither.
#[test]
fn section_mappings_partition_observed_and_missing_bytes() {
    let base = 0x1_4000_0000u64;
    for span in [0x1000u64, 0x1100, 0x2080, 0x5000] {
        let (mock, _extra) = build_fixture_process_image(base);
        let mut mm = MemoryManager::with_backend(mock);
        let acquisition = acquire_module_memory(
            &mut mm,
            base,
            &ModuleAcquisitionOptions {
                explicit_span_bytes: Some(span),
                ..Default::default()
            },
        )
        .unwrap();
        let derived =
            reconstruct_pe_from_acquisition(&acquisition, &PeRebuildOptions::default()).unwrap();
        for m in &derived.manifest.va_to_file_mappings {
            let want = match m.region_name.as_str() {
                "PE_HEADERS" => 0x400,
                ".text" => 0x180,
                ".data" => 0x100,
                ".bss" => 0,
                ".secret" => 0x1000,
                other => panic!("unexpected mapping {other}"),
            };
            assert_eq!(
                m.observed_bytes + m.missing_bytes,
                want,
                "span {span:#x}, mapping {}",
                m.region_name
            );
        }
    }
}

#[test]
fn unmanifested_input_is_not_labelled_padding_and_has_no_acquisition_root() {
    let bytes = vec![0x4Du8, 0x5A, 0, 0];
    let artifact = derived_artifact_from_unmanifested_pe(bytes, "input.exe");
    assert_eq!(artifact.manifest.root_acquisition_digest, None);
    assert_eq!(
        artifact.manifest.resolve_file_offset(2),
        Some(ByteSourceKind::ExternalUnmanifestedInput {
            origin: "input.exe".to_string()
        })
    );
    artifact
        .manifest
        .validate_provenance(artifact.bytes.len() as u64)
        .unwrap();
}

#[test]
fn acquisition_digest_covers_totals_failure_reasons_and_capture_time() {
    let base = 0x1_0000_0000u64;
    let mut mm = MemoryManager::with_backend(MockProcessMemory::new(vec![MockSegment {
        base,
        bytes: vec![0x4Du8; 0x100],
        prot: MemoryProtection::RW,
        name: "partial.bin".into(),
        fault: None,
    }]));
    let acquisition = acquire_module_memory(
        &mut mm,
        base,
        &ModuleAcquisitionOptions {
            explicit_span_bytes: Some(0x200),
            captured_at_unix_ms: Some(1_700_000_000_000),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(acquisition.verify_digest());
    assert!(!acquisition.failure_reasons.is_empty());

    let mut t = acquisition.clone();
    t.total_missing_bytes = 0;
    assert!(!t.verify_digest(), "total_missing_bytes is covered");
    let mut t = acquisition.clone();
    t.total_observed_bytes += 1;
    assert!(!t.verify_digest(), "total_observed_bytes is covered");
    let mut t = acquisition.clone();
    t.total_requested_bytes += 1;
    assert!(!t.verify_digest(), "total_requested_bytes is covered");
    let mut t = acquisition.clone();
    t.failure_reasons.clear();
    assert!(!t.verify_digest(), "failure_reasons is covered");
    let mut t = acquisition.clone();
    t.captured_at_unix_ms = Some(1);
    assert!(!t.verify_digest(), "captured_at_unix_ms is covered");
}

#[test]
fn no_clobber_write_publishes_whole_file_and_leaves_no_temporary() {
    let dir = temp_dir("noclobber");
    let path = dir.join("artifact.bin");
    write_file_no_clobber(&path, b"first").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"first");

    // A second write is refused and leaves the first content untouched.
    assert!(write_file_no_clobber(&path, b"second").is_err());
    assert_eq!(fs::read(&path).unwrap(), b"first");

    // Neither the success nor the refusal leaves a temporary file behind.
    let names: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["artifact.bin".to_string()]);
    let _ = fs::remove_dir_all(&dir);
}

/// A section whose virtual range runs past the end of the 64-bit address space
/// cannot be accounted for byte by byte. It must be rejected, not wrap (release)
/// or panic (debug).
#[test]
fn section_va_range_past_u64_max_is_rejected() {
    let base = u64::MAX - 0x2FFF;
    let mut h = vec![0u8; 0x1000];
    h[0..2].copy_from_slice(b"MZ");
    h[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    h[0x80..0x84].copy_from_slice(b"PE\0\0");
    let fh = 0x84;
    h[fh..fh + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    h[fh + 2..fh + 4].copy_from_slice(&1u16.to_le_bytes());
    h[fh + 16..fh + 18].copy_from_slice(&0xF0u16.to_le_bytes());
    let opt = fh + 20;
    h[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    h[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    h[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    h[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes());
    h[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    h[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    // One section at VA 0x1000, 0x3000 bytes: base + 0x1000 + 0x3000 > u64::MAX.
    write_pe_section_header(
        &mut h,
        0,
        opt + 0xF0,
        b".wrap\0\0\0",
        0x3000,
        0x1000,
        0x3000,
        0x400,
        0xC000_0040,
    );
    let mut mm = MemoryManager::with_backend(MockProcessMemory::new(vec![MockSegment {
        base,
        bytes: h,
        prot: MemoryProtection::RW,
        name: "wrap.exe".into(),
        fault: None,
    }]));
    let acquisition = acquire_module_memory(
        &mut mm,
        base,
        &ModuleAcquisitionOptions {
            explicit_span_bytes: Some(0x1000),
            ..Default::default()
        },
    )
    .expect("acquire headers");

    let err = reconstruct_pe_from_acquisition(&acquisition, &PeRebuildOptions::default())
        .expect_err("a wrapping section range must be rejected");
    assert!(err.contains("overflow"), "unexpected error: {err}");
}

#[test]
fn the_default_memory_manager_has_no_process() {
    let mut memory: MemoryManager = MemoryManager::default();
    assert!(matches!(
        memory.open_process(std::process::id()),
        Err(MemoryError::NoProcess)
    ));
}
