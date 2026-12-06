//! Integration tests for emulator snapshot bounds, integrity, and atomic validation (#1174).

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_emulator::pcode::page_map::{GuestMapping, PAGE_SIZE, prot};
use fission_emulator::pcode::state::{HOST_REG_FILE_SIZE, MemoryPage};
use fission_emulator::snapshot::{
    EmulatorSnapshot, SNAPSHOT_FORMAT_VERSION, SNAPSHOT_HEADER_BYTES, SNAPSHOT_MAGIC,
    SnapshotLimits, SnapshotValidationError,
};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_snapshot_path(tag: &str) -> (PathBuf, PathBuf) {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "fission-snapshot-val-{}-{}-{tag}",
        std::process::id(),
        seq
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let file = dir.join("snap.fssn");
    (dir, file)
}

fn make_emulator(code: &[u8]) -> Emulator {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_static_printf_malloc.elf");
    let binary = LoadedBinary::from_file(&path).expect("load fixture");
    let mut state = MachineState::new();
    let info = fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("elf");
    let load_spec = binary.load_spec().expect("spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("sleigh");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(2));
    emu.apply_linux_image(info).expect("apply image");

    let code_addr = 0x5000_0000;
    emu.state
        .page_map
        .map_region(code_addr, 0x1000, prot::RX, true);
    let ram = emu.state.ram_space();
    let mut padded = code.to_vec();
    padded.resize(0x40, 0x90);
    let prev = std::mem::replace(&mut emu.state.enforce_page_faults, false);
    emu.state
        .write_space(ram, code_addr, &padded)
        .expect("code");
    emu.state.enforce_page_faults = prev;
    emu.pc = code_addr;
    emu
}

#[test]
fn versioned_snapshot_round_trips_and_restores_cleanly() {
    // mov eax, 0x2a
    let mut emu = make_emulator(&[0xB8, 0x2A, 0x00, 0x00, 0x00]);
    let _ = emu.run();
    assert_eq!(emu.read_register_u64("RAX").unwrap(), 0x2A);

    let snap = EmulatorSnapshot::capture(&emu, emu.pc);
    let (dir, path) = temp_snapshot_path("roundtrip");
    snap.save_to_disk(&path).expect("save");

    let raw = std::fs::read(&path).expect("read raw");
    assert!(raw.starts_with(SNAPSHOT_MAGIC));
    assert!(raw.len() > SNAPSHOT_HEADER_BYTES);

    let loaded = EmulatorSnapshot::load_from_disk(&path).expect("load");
    std::fs::remove_dir_all(&dir).ok();

    let mut target = make_emulator(&[0x90]);
    loaded.try_restore_into(&mut target).expect("restore");
    assert_eq!(target.read_register_u64("RAX").unwrap(), 0x2A);
}

#[test]
fn rejects_corrupted_checksum_truncated_trailing_bad_version_and_flags() {
    let emu = make_emulator(&[0x90]);
    let snap = EmulatorSnapshot::capture(&emu, emu.pc);
    let bytes = snap.to_bytes().expect("to_bytes");

    // 1. Corrupt payload byte -> checksum mismatch.
    let mut bad_checksum = bytes.clone();
    let last = bad_checksum.len() - 1;
    bad_checksum[last] ^= 0xff;
    let err = EmulatorSnapshot::from_bytes_with_limits(&bad_checksum, &SnapshotLimits::default())
        .err()
        .expect("must reject checksum");
    assert!(matches!(err, SnapshotValidationError::IntegrityMismatch));

    // 2. Truncated header / body -> TruncatedEnvelope.
    let err = EmulatorSnapshot::from_bytes_with_limits(&bytes[..20], &SnapshotLimits::default())
        .err()
        .expect("must reject short header");
    assert!(matches!(err, SnapshotValidationError::TruncatedEnvelope(_)));

    let err = EmulatorSnapshot::from_bytes_with_limits(
        &bytes[..bytes.len() - 1],
        &SnapshotLimits::default(),
    )
    .err()
    .expect("must reject truncated payload");
    assert!(matches!(err, SnapshotValidationError::TruncatedEnvelope(_)));

    // 3. Trailing byte -> TruncatedEnvelope (length mismatch).
    let mut trailing = bytes.clone();
    trailing.push(0x00);
    let err = EmulatorSnapshot::from_bytes_with_limits(&trailing, &SnapshotLimits::default())
        .err()
        .expect("must reject trailing bytes");
    assert!(matches!(err, SnapshotValidationError::TruncatedEnvelope(_)));

    // 4. Unsupported version.
    let mut bad_ver = bytes.clone();
    bad_ver[4..8].copy_from_slice(&(SNAPSHOT_FORMAT_VERSION + 1).to_le_bytes());
    let err = EmulatorSnapshot::from_bytes_with_limits(&bad_ver, &SnapshotLimits::default())
        .err()
        .expect("must reject bad version");
    assert!(matches!(
        err,
        SnapshotValidationError::UnsupportedVersion { .. }
    ));

    // 5. Non-zero header flags.
    let mut bad_flags = bytes;
    bad_flags[8..12].copy_from_slice(&1u32.to_le_bytes());
    let err = EmulatorSnapshot::from_bytes_with_limits(&bad_flags, &SnapshotLimits::default())
        .err()
        .expect("must reject flags");
    assert!(matches!(
        err,
        SnapshotValidationError::UnsupportedFlags { .. }
    ));
}

/// A huge declared map length in a legacy payload must fail as a decode error, never
/// panic with "capacity overflow" or allocate up front.
#[test]
fn rejects_huge_declared_map_length_in_legacy_payload() {
    let mut legacy = Vec::new();
    legacy.extend_from_slice(&(1u64 << 63).to_le_bytes());
    let err = EmulatorSnapshot::from_bytes_with_limits(&legacy, &SnapshotLimits::default())
        .err()
        .expect("must reject");
    assert!(
        matches!(err, SnapshotValidationError::DecodeFailed(_)),
        "{err:?}"
    );
}

#[test]
fn rejects_crafted_oom_bincode_length_and_respects_legacy_policy() {
    // Craft an unversioned bincode-looking buffer starting with huge u64 sequence length
    // for MachineState.spaces (the page and space maps decode entry by entry).
    let mut oom_payload = Vec::new();
    oom_payload.extend_from_slice(&u64::MAX.to_le_bytes());
    let limits = SnapshotLimits {
        max_file_bytes: 1024,
        max_decoded_bytes: 1024,
        ..SnapshotLimits::default()
    };
    let err = EmulatorSnapshot::from_bytes_with_limits(&oom_payload, &limits)
        .err()
        .expect("must reject OOM length");
    assert!(matches!(
        err,
        SnapshotValidationError::DecodeFailed(_) | SnapshotValidationError::PayloadTooLarge { .. }
    ));

    // Valid legacy raw bincode works when allowed and fails when disallowed.
    let emu = make_emulator(&[0x90]);
    let snap = EmulatorSnapshot::capture(&emu, emu.pc);
    // Exactly what the pre-#1174 `save_to_disk` wrote: `bincode::serialize` with
    // bincode 1.x defaults (fixed-width integers), not the varint `options()` encoding.
    let legacy_bytes = bincode::serialize(&snap).expect("raw serialize");
    assert!(!legacy_bytes.starts_with(SNAPSHOT_MAGIC));

    EmulatorSnapshot::from_bytes_with_limits(&legacy_bytes, &SnapshotLimits::default())
        .expect("legacy allowed by default");

    let strict = SnapshotLimits {
        allow_legacy_unversioned: false,
        ..SnapshotLimits::default()
    };
    let err = EmulatorSnapshot::from_bytes_with_limits(&legacy_bytes, &strict)
        .err()
        .expect("must reject legacy when disabled");
    assert!(matches!(err, SnapshotValidationError::LegacyDisallowed));
}

#[test]
fn semantic_validators_reject_invalid_spaces_pages_mappings_and_reg_file() {
    let emu = make_emulator(&[0x90]);
    let base = EmulatorSnapshot::capture(&emu, emu.pc);
    let limits = SnapshotLimits::default();

    // 1. Oversized host_reg_file.
    let mut bad_regs = EmulatorSnapshot::capture(&emu, emu.pc);
    bad_regs.state.host_reg_file = vec![0u8; HOST_REG_FILE_SIZE + 1].into_boxed_slice();
    assert!(matches!(
        bad_regs.validate(&limits),
        Err(SnapshotValidationError::InvalidHostRegFile { .. })
    ));

    // 2. Duplicate core space IDs.
    let mut bad_layout = EmulatorSnapshot::capture(&emu, emu.pc);
    bad_layout.state.spaces_layout.unique = bad_layout.state.spaces_layout.ram;
    assert!(matches!(
        bad_layout.validate(&limits),
        Err(SnapshotValidationError::InvalidSpaceLayout(_))
    ));

    // 3. Invalid page_size (non-power-of-two).
    let mut bad_space = EmulatorSnapshot::capture(&emu, emu.pc);
    let ram_id = bad_space.state.ram_space();
    bad_space.state.spaces.get_mut(&ram_id).unwrap().page_size = 3000;
    assert!(matches!(
        bad_space.validate(&limits),
        Err(SnapshotValidationError::InvalidAddressSpace { .. })
    ));

    // 4. Unaligned page key or mismatched Concrete page length.
    let mut bad_page = EmulatorSnapshot::capture(&emu, emu.pc);
    bad_page
        .state
        .spaces
        .get_mut(&ram_id)
        .unwrap()
        .pages
        .insert(
            0x1001,
            MemoryPage::Concrete(Arc::new(vec![0u8; PAGE_SIZE as usize])),
        );
    assert!(matches!(
        bad_page.validate(&limits),
        Err(SnapshotValidationError::InvalidPage { .. })
    ));

    let mut short_page = EmulatorSnapshot::capture(&emu, emu.pc);
    short_page
        .state
        .spaces
        .get_mut(&ram_id)
        .unwrap()
        .pages
        .insert(0x9000_0000, MemoryPage::Concrete(Arc::new(vec![0u8; 12])));
    assert!(matches!(
        short_page.validate(&limits),
        Err(SnapshotValidationError::InvalidPage { .. })
    ));

    // 5. Corrupt PageMap (unaligned mapping or invalid prot bits).
    let bad_mapping_bytes = {
        let mut s = base;
        s.state.page_map = serde_json::from_value(serde_json::json!({
            "mappings": [
                { "start": 4097, "end": 8192, "prot": prot::READ, "anon": true }
            ],
            "mmap_hint": 0x6000_0000u64,
            "brk": 0,
            "brk_base": 0,
            "is_64bit": true
        }))
        .unwrap();
        s.to_bytes().unwrap()
    };
    let err = EmulatorSnapshot::from_bytes_with_limits(&bad_mapping_bytes, &limits)
        .err()
        .expect("unaligned mapping rejected");
    assert!(matches!(err, SnapshotValidationError::InvalidPageMap(_)));

    let _: GuestMapping = GuestMapping {
        start: 0x1000,
        end: 0x2000,
        prot: prot::READ,
        anon: true,
    };
}

#[test]
fn failed_try_restore_into_leaves_target_emulator_untouched() {
    // Prepare snapshot from binary with RAX = 0x999.
    let mut src = make_emulator(&[0xB8, 0x99, 0x09, 0x00, 0x00]);
    let _ = src.run();
    let snap = EmulatorSnapshot::capture(&src, src.pc);

    // Prepare target with RAX = 0x1111 and a different binary hash.
    let mut target = make_emulator(&[0xB8, 0x11, 0x11, 0x00, 0x00]);
    let _ = target.run();
    let saved_pc = target.pc;
    let saved_rax = target.read_register_u64("RAX").unwrap();
    target.binary.inner_mut().hash = "different-binary-hash".to_string();

    let err = snap
        .try_restore_into(&mut target)
        .expect_err("binary mismatch must fail restore");
    assert!(matches!(
        err,
        SnapshotValidationError::BinaryMismatch { .. }
    ));

    // Target state must remain 100% unchanged after rejected restore.
    assert_eq!(target.pc, saved_pc);
    assert_eq!(target.read_register_u64("RAX").unwrap(), saved_rax);

    // Architecture pointer_size mismatch must also fail atomically without mutating state.
    let mut mismatch_arch_snap = EmulatorSnapshot::capture(&src, src.pc);
    if let Some(meta) = mismatch_arch_snap.metadata.as_mut() {
        meta.arch_name = Some("AARCH64".to_string());
    }
    target.binary.inner_mut().hash = src.binary.hash.clone();
    let err = mismatch_arch_snap
        .try_restore_into(&mut target)
        .expect_err("arch mismatch must fail restore");
    assert!(matches!(
        err,
        SnapshotValidationError::ArchitectureMismatch(_)
    ));
    assert_eq!(target.pc, saved_pc);
    assert_eq!(target.read_register_u64("RAX").unwrap(), saved_rax);
}
