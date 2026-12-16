//! The Windows snapshot harness, on a fixture built from source in this
//! crate: `fixtures/src/winsnap_fixture.c`, rebuilt by
//! `fixtures/src/build_winsnap.sh` into a 32-bit DLL and the snapshot of that
//! DLL laid out as the Windows loader would. Nothing here is a third-party
//! binary, and nothing is run on the host.
//!
//! `parse(path)` reads the file at `path`, checks the magic `FZ!` one byte at
//! a time and trusts the next byte as a length when it fills an 8-byte heap
//! block. The page heap puts the first byte past that block on an unmapped
//! page.

use fission_emulator::pcode::page_map::AccessKind;
use fission_fuzz::harness::{CrashKind, CrashSignature, ExecStatus, FuzzTarget};
use fission_fuzz::winsnap::{SnapBuilder, SnapImage, WinSnapHarness, WinSnapOptions};
use fission_fuzz::{Feedback, FuzzConfig, HarnessSpec, fuzz_snapshot};
use std::path::PathBuf;

/// The store in `parse`'s fill loop (`mov %al,(%edx)`), from `objdump -d`.
const PLANTED_STORE: u64 = 0x1c00_1133;
/// `parse`'s RVA, and `guarded`'s.
const PARSE_RVA: u32 = 0x102a;

fn testdata(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn image() -> SnapImage {
    SnapImage::load(&testdata("winsnap_fixture.snap")).expect("fixture snapshot")
}

fn harness() -> WinSnapHarness {
    WinSnapHarness::build(&image(), &WinSnapOptions::default()).expect("harness")
}

#[test]
fn the_committed_snapshot_is_the_committed_dll_laid_out() {
    // A rebuilt DLL with a stale snapshot would test the old code.
    let dll = std::fs::read(testdata("winsnap_fixture.dll")).unwrap();
    let rebuilt = SnapBuilder::from_pe32(
        &dll,
        "WINSNAP_FIXTURE.DLL",
        "C:\\fuzz",
        PARSE_RVA,
        "C:\\fuzz\\in.bin",
    )
    .unwrap()
    .encode()
    .unwrap();
    assert!(
        rebuilt == std::fs::read(testdata("winsnap_fixture.snap")).unwrap(),
        "winsnap_fixture.snap is stale: run fixtures/src/build_winsnap.sh"
    );
}

#[test]
fn a_valid_input_returns_and_a_short_one_is_rejected() {
    let mut h = harness();
    // Magic and a length that fits the block: parse reaches its last return.
    assert_eq!(h.exec(b"FZ!\x04 and more").unwrap(), ExecStatus::Ok);
    assert_eq!(h.last_return, Some(4));
    // Too short to hold the magic.
    assert_eq!(h.exec(b"FZ").unwrap(), ExecStatus::Ok);
    assert_eq!(h.last_return, Some(0));
    // Each magic byte has its own return value.
    assert_eq!(h.exec(b"Xxxxxxxx").unwrap(), ExecStatus::Ok);
    assert_eq!(h.last_return, Some(1));
    assert_eq!(h.exec(b"FXxxxxxx").unwrap(), ExecStatus::Ok);
    assert_eq!(h.last_return, Some(2));
    assert_eq!(h.exec(b"FZxxxxxx").unwrap(), ExecStatus::Ok);
    assert_eq!(h.last_return, Some(3));
}

#[test]
fn an_oversized_length_faults_on_the_page_past_the_block() {
    let mut h = harness();
    let status = h.exec(b"FZ!\x20....").unwrap();
    assert_eq!(
        status,
        ExecStatus::Crash(CrashSignature {
            kind: CrashKind::MemoryFault,
            pc: PLANTED_STORE
        }),
        "{:?} / {:?}",
        h.last_error,
        h.fault_summary()
    );
    let fault = h.last_fault.expect("a fault was recorded");
    assert_eq!(fault.access, AccessKind::Write);
    assert!(!fault.mapped, "the page after the block is unmapped");
    // The block is 8 bytes: length 8 fits, 9 is one byte too many.
    assert_eq!(h.exec(b"FZ!\x08....").unwrap(), ExecStatus::Ok);
    assert!(matches!(
        h.exec(b"FZ!\x09....").unwrap(),
        ExecStatus::Crash(_)
    ));
}

#[test]
fn executions_do_not_see_each_other() {
    let mut h = harness();
    let crash = h.exec(b"FZ!\x20....").unwrap();
    assert!(matches!(crash, ExecStatus::Crash(_)));
    // The crashed run left its stack, heap and file handle behind in the
    // machine; the next one must start from the checkpoint.
    assert_eq!(h.exec(b"FZ!\x04....").unwrap(), ExecStatus::Ok);
    assert_eq!(h.last_return, Some(4));
    assert_eq!(h.exec(b"FZ!\x20....").unwrap(), crash);
}

#[test]
fn only_the_system_import_slots_differ_from_the_snapshot() {
    // `Emulator::from_image` writes nothing; the harness then points the
    // slots that name a system DLL at the OS model. Everything else in the
    // machine is what the snapshot held.
    let snapshot = image();
    let mut h = harness();
    let (low, high) = h.emulator().os.magic_range();
    let module = &snapshot.modules[0];
    // The IAT is at RVA 0x5044..0x505c (six imports).
    let iat = u64::from(module.base) + 0x5044..u64::from(module.base) + 0x505C;
    for region in &snapshot.regions {
        let captured = snapshot.region_bytes(region);
        let ram = h.emulator().state.ram_space();
        let now = h
            .emulator()
            .state
            .read_space(ram, u64::from(region.base), captured.len())
            .unwrap();
        for (i, (a, b)) in captured.iter().zip(&now).enumerate() {
            let at = u64::from(region.base) + i as u64;
            if !iat.contains(&at) {
                assert_eq!(a, b, "byte at {at:#x} differs from the snapshot");
            }
        }
    }
    let ram = h.emulator().state.ram_space();
    for slot in (iat.start..iat.end).step_by(4) {
        let value = u32::from_le_bytes(
            h.emulator()
                .state
                .read_space(ram, slot, 4)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        assert!(
            (low..high).contains(&u64::from(value)),
            "slot {slot:#x} holds {value:#x}, not an OS-model trampoline"
        );
    }
}

fn config() -> FuzzConfig {
    FuzzConfig {
        seed: 1,
        max_execs: 20_000,
        max_inst_per_exec: 20_000,
        max_input_len: 32,
        feedback: Feedback::Coverage,
        stop_on_crash: true,
        minimize_execs: 512,
        ..FuzzConfig::default()
    }
}

#[test]
fn the_engine_finds_the_planted_overflow_from_a_snapshot() {
    let report = fuzz_snapshot(
        &testdata("winsnap_fixture.snap"),
        Vec::new(),
        Vec::new(),
        &config(),
        None,
    )
    .expect("fuzz run");
    let crash = report
        .crashes
        .first()
        .unwrap_or_else(|| panic!("no crash in {} execs: {report:#?}", report.execs));
    assert_eq!(crash.kind, CrashKind::MemoryFault);
    assert_eq!(crash.pc, format!("{PLANTED_STORE:#x}"));
    assert_eq!(crash.fault.access, Some("write"));
    assert_eq!(crash.fault.mapped, Some(false));
    assert!(crash.reproduced, "the minimized input crashes on replay");
    // Minimization strips everything but the magic and a length over 8.
    assert!(
        crash.minimized.hex.starts_with("465a21"),
        "{:?}",
        crash.minimized
    );
    assert_eq!(crash.minimized.len, 5, "{:?}", crash.minimized);
    let length = u8::from_str_radix(&crash.minimized.hex[6..8], 16).unwrap();
    assert!(length > 8, "{:?}", crash.minimized);
    assert!(
        matches!(&report.harness, HarnessSpec::Snapshot { entry, target_modules }
            if *entry == 0x1c00_102a && target_modules == &["WINSNAP_FIXTURE.DLL".to_string()]),
        "{:?}",
        report.harness
    );
}

#[test]
fn the_same_seed_gives_the_same_report() {
    let run = || {
        let mut report = fuzz_snapshot(
            &testdata("winsnap_fixture.snap"),
            Vec::new(),
            Vec::new(),
            &FuzzConfig {
                stop_on_crash: false,
                max_execs: 3_000,
                ..config()
            },
            None,
        )
        .expect("fuzz run");
        report.timing.wall_seconds = 0.0;
        report.timing.execs_per_second = 0.0;
        serde_json::to_string(&report).unwrap()
    };
    assert_eq!(run(), run());
}

#[test]
fn an_api_nobody_modelled_is_a_stop_not_a_finding() {
    // Take away the heap model: a snapshot whose entry module imports an API
    // outside the model must report it as the emulator's, not the target's.
    let mut snapshot = SnapBuilder::from_pe32(
        &std::fs::read(testdata("winsnap_fixture.dll")).unwrap(),
        "WINSNAP_FIXTURE.DLL",
        "C:\\fuzz",
        PARSE_RVA,
        "C:\\fuzz\\in.bin",
    )
    .unwrap();
    // Rename the imported `CloseHandle` to an API no model answers.
    let image_region = snapshot
        .regions
        .iter_mut()
        .find(|(base, ..)| *base == 0x1c00_5000)
        .expect(".idata");
    let at = image_region
        .2
        .windows(11)
        .position(|w| w == b"CloseHandle")
        .expect("the import name");
    image_region.2[at..at + 11].copy_from_slice(b"NoSuchThing");
    let image = SnapImage::parse(snapshot.encode().unwrap()).unwrap();
    let mut h = WinSnapHarness::build(&image, &WinSnapOptions::default()).unwrap();
    let status = h.exec(b"FZ!\x04....").unwrap();
    assert!(
        matches!(&status, ExecStatus::EmulatorStop(m) if m.contains("NoSuchThing")),
        "{status:?}"
    );
}

/// `guarded`'s RVA: it installs an SEH frame and stores through null inside it.
const GUARDED_RVA: u32 = 0x1172;
/// The null store inside `guarded` (`movl $1,(%eax)`).
const GUARDED_STORE: u64 = 0x1c00_1198;

fn harness_entering(rva: u32) -> WinSnapHarness {
    let dll = std::fs::read(testdata("winsnap_fixture.dll")).unwrap();
    let bytes = SnapBuilder::from_pe32(
        &dll,
        "WINSNAP_FIXTURE.DLL",
        "C:\\fuzz",
        rva,
        "C:\\fuzz\\in.bin",
    )
    .unwrap()
    .encode()
    .unwrap();
    WinSnapHarness::build(
        &SnapImage::parse(bytes).unwrap(),
        &WinSnapOptions::default(),
    )
    .unwrap()
}

#[test]
fn a_fault_under_an_seh_handler_is_first_chance_not_delivered() {
    // MEASURED, not endorsed: on Windows this access violation should reach
    // the handler `guarded` registered, which resumes and makes `guarded`
    // return 7 (the SEH contract; not run natively here). The emulator's Windows model does not deliver faults to the guest
    // (`OsEnvironment::delivers_fault_signals`), so the run ends at the
    // fault. That is the right answer for a fuzzer, which wants the first
    // chance, and the wrong one for a guest that depends on its handler.
    let mut h = harness_entering(GUARDED_RVA);
    assert_eq!(
        h.exec(b"").unwrap(),
        ExecStatus::Crash(CrashSignature {
            kind: CrashKind::MemoryFault,
            pc: GUARDED_STORE
        }),
        "{:?} / {:?}",
        h.last_error,
        h.fault_summary()
    );
    assert_eq!(h.last_return, None, "the handler never ran");
}

#[test]
fn two_crashing_seeds_at_one_pc_are_one_crash() {
    let report = fuzz_snapshot(
        &testdata("winsnap_fixture.snap"),
        Vec::new(),
        Vec::new(),
        &FuzzConfig {
            seeds: vec![b"FZ!\x20....".to_vec(), b"FZ!\x30....".to_vec()],
            max_execs: 0,
            stop_on_crash: false,
            ..config()
        },
        None,
    )
    .expect("fuzz run");
    assert_eq!(report.execs, 2, "both seeds ran: {report:#?}");
    assert_eq!(report.crashes.len(), 1, "{:#?}", report.crashes);
    assert_eq!(report.crashes[0].pc, format!("{PLANTED_STORE:#x}"));
}
