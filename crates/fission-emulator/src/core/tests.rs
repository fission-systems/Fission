use super::init::X86_FALLBACK_USEROPS;
use super::*;
use fission_ttd::{CapabilitySupport, TimelinePositionKind, TtdBackend};

pub(crate) fn fixture_emulator() -> Emulator {
    fixture_emulator_with(Box::new(crate::os::LinuxEnv::new()))
}

fn fixture_emulator_with(os: Box<dyn OsEnvironment>) -> Emulator {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/x64_static_printf_malloc.elf");
    let binary = LoadedBinary::from_file(&path).expect("load test ELF");
    let mut state = MachineState::new();
    let info = crate::os::linux::loader::load_elf(&mut state, &binary).expect("ELF");
    let load_spec = binary.load_spec().expect("load spec").clone();
    let sleigh =
        fission_sleigh::runtime::RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(
            &load_spec,
        )
        .expect("frontend")
        .into_iter()
        .next()
        .expect("sleigh");
    let arch =
        crate::arch::ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
            .expect("arch");
    let mut emu = Emulator::new(state, binary, sleigh, arch, os)
        .expect("emu")
        .with_max_inst(Some(1000));
    emu.apply_linux_image(info).expect("image");
    emu
}

/// An emulator that records on demand only (the interval is never
/// reached), with a snapshot at step 0.
fn hand_recorded_emulator() -> Emulator {
    let mut emu = fixture_emulator().with_ttd(u64::MAX);
    emu.record_ttd_snapshot();
    emu
}

#[test]
fn ttd_restores_shadow_overwritten_by_concrete_writes() {
    let mut emu = fixture_emulator();
    let ram = emu.state.ram_space();
    let addr = emu.heap_alloc(16).unwrap();
    let (reg, offset, size) = emu.lookup_register("RAX").unwrap();
    emu.state.write_space(ram, addr, b"a").unwrap();
    emu.state.set_shadow_memory(ram, addr, 7);
    emu.state.set_shadow_memory(reg, offset, 9);
    let mut emu = emu.with_ttd(u64::MAX);
    emu.record_ttd_snapshot();

    emu.state.write_space(ram, addr, b"b").unwrap();
    emu.state
        .write_space(reg, offset, &vec![0; size as usize])
        .unwrap();
    emu.inst_count = 1;
    emu.record_ttd_snapshot();
    assert_eq!(emu.state.get_shadow_memory(ram, addr), None);
    assert_eq!(emu.state.get_shadow_memory(reg, offset), None);

    for _ in 0..2 {
        emu.ttd_seek(0).unwrap();
        assert_eq!(emu.state.read_space(ram, addr, 1).unwrap(), b"a");
        assert_eq!(emu.state.get_shadow_memory(ram, addr), Some(7));
        assert_eq!(emu.state.get_shadow_memory(reg, offset), Some(9));
        assert!(emu.state.trace_mem_writes.is_empty());
        assert!(emu.state.trace_shadow_writes.is_empty());

        emu.ttd_seek(1).unwrap();
        assert_eq!(emu.state.read_space(ram, addr, 1).unwrap(), b"b");
        assert_eq!(emu.state.get_shadow_memory(ram, addr), None);
        assert_eq!(emu.state.get_shadow_memory(reg, offset), None);
        assert!(emu.state.trace_mem_writes.is_empty());
        assert!(emu.state.trace_shadow_writes.is_empty());
    }
}

/// The guest writes `bytes` to stdout, one instruction retires, and a
/// snapshot is taken: what `--ttd-record 1` does to an output-heavy guest.
fn write_stdout_and_snapshot(emu: &mut Emulator, bytes: usize) {
    emu.vfs
        .files
        .get_mut(&1)
        .expect("stdout")
        .write(&vec![7u8; bytes])
        .expect("write");
    emu.step_instruction().expect("step");
    emu.record_ttd_snapshot();
}

#[test]
fn emulator_reports_instruction_restore_without_external_input_replay() {
    let emulator = fixture_emulator();
    let capabilities = emulator.ttd_capabilities();
    assert_eq!(
        capabilities.position_kind,
        TimelinePositionKind::InstructionCount
    );
    assert_eq!(capabilities.state_restore, CapabilitySupport::Partial);
    assert_eq!(capabilities.memory_history, CapabilitySupport::Available);
    assert_eq!(capabilities.shadow_history, CapabilitySupport::Available);
    assert_eq!(
        capabilities.deterministic_replay,
        CapabilitySupport::Partial
    );
    assert_eq!(capabilities.external_inputs, CapabilitySupport::Unsupported);
}

/// Counts translation-block entries, so a test can tell how far a run got.
struct BlockCounter(Arc<std::sync::atomic::AtomicUsize>);

impl crate::observe::Observer for BlockCounter {
    fn interest(&self) -> crate::observe::ObserveMask {
        crate::observe::ObserveMask::block()
    }
    fn on_block(&mut self, _pc: u64) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// The allowlist is checked where a block is entered (`notify_block`), not
/// only at the top of the run loop, so a run over cached blocks stops at
/// the first stray block entry. (Written when compiled blocks chained to
/// each other without returning to the loop; kept as the regression.)
#[test]
fn allowed_code_pcs_stops_a_chained_run_at_the_first_stray_block() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut emu = fixture_emulator().with_max_inst(Some(5000));
    let entry = emu.pc;
    let blocks = Arc::new(AtomicUsize::new(0));
    emu.add_observer(Box::new(BlockCounter(Arc::clone(&blocks))));

    // Prime the cache with no allowlist.
    let primed = emu.run_until_pc(0).expect("unrestricted run");
    let unrestricted_blocks = blocks.swap(0, Ordering::Relaxed);
    assert!(
        unrestricted_blocks > 4,
        "fixture must chain several blocks ({primed:?}, {unrestricted_blocks})"
    );

    emu.pc = entry;
    emu.inst_count = 0;
    emu.halt_requested = false;
    emu.exit_code = None;
    emu.exit_signal = None;
    emu.set_allowed_code_pcs(Some(Arc::new(std::collections::BTreeSet::from([entry]))));
    let outcome = emu.run_until_pc(0).expect("restricted run");
    assert_eq!(outcome, RunOutcome::Halted);
    // The entry block, then at most the first stray block (its entry is
    // what `notify_block` reports before it halts the chain).
    let restricted_blocks = blocks.load(Ordering::Relaxed);
    assert!(
        restricted_blocks <= 2,
        "chaining must stop at the first stray block, entered {restricted_blocks} blocks"
    );
}

#[test]
fn allowed_code_pcs_halts_before_executing_stray_pc() {
    let mut emu = fixture_emulator();

    let stray_pc = 0x1u64;
    let allowed = Arc::new(std::collections::BTreeSet::from([emu.pc]));
    emu.set_allowed_code_pcs(Some(allowed));
    emu.pc = stray_pc;

    let outcome = emu.run_until_pc(0).expect("run");
    assert_eq!(outcome, RunOutcome::Halted);
    assert_eq!(emu.inst_count, 0);
    assert_eq!(emu.metrics.tbs_compiled, 0);
    assert_eq!(emu.pc, stray_pc);
}

/// The hardcoded fallback names are used only when the `.sla` userop table is empty, so a
/// spec change that moves a userop id would leave them wrong without failing anything else.
#[test]
fn x86_fallback_userops_match_the_compiled_sla_table() {
    for fixture in ["linux_x86_32_abi.elf", "x64_static_printf_malloc.elf"] {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(fixture);
        let binary = LoadedBinary::from_file(&path).expect("load fixture");
        let spec = binary.load_spec().expect("load spec").clone();
        let table = fission_sleigh::runtime::userop_map_for_load_spec(&spec)
            .unwrap_or_else(|| panic!("{fixture}: userop table"));
        for (id, name) in X86_FALLBACK_USEROPS {
            assert_eq!(
                table.get(id).map(String::as_str),
                Some(*name),
                "{fixture}: userop {id} drifted from X86_FALLBACK_USEROPS"
            );
        }
    }
}

/// Run the fixture with recording on, then plant a snapshot at a later
/// step whose registers name `bogus` and whose runtime state is the
/// emulator's own, so the only thing wrong with it is the register.
fn emulator_with_unrestorable_snapshot() -> (Emulator, u64) {
    let mut emu = fixture_emulator().with_ttd(50).with_max_inst(Some(400));
    let _ = emu.run();
    let step = emu.inst_count + 5;
    let mut registers = emu.register_state();
    registers.set("NOT_A_REGISTER_OF_THIS_LANGUAGE", 1);
    emu.ttd
        .record_step_with_memory(step, registers, 0, Vec::new(), Vec::new());
    let runtime = emu.capture_ttd_runtime(None).expect("capture");
    emu.account_ttd_runtime(&runtime, true);
    emu.ttd_runtime_snapshots
        .insert(step, Ok(Arc::new(runtime)));
    (emu, step)
}

/// A snapshot naming a register the language does not have cannot be
/// restored. That is found before anything is written, not after the
/// first registers, the VFS and the page map already were.
#[test]
fn a_seek_naming_an_unknown_register_is_refused_before_anything_moves() {
    let (mut emu, step) = emulator_with_unrestorable_snapshot();
    let (pc, inst_count) = (emu.pc, emu.inst_count);
    let rax = emu.read_register_u64("RAX").expect("RAX");
    emu.tick_count = 0xfeed;

    let error = emu
        .ttd_seek(step)
        .expect_err("seek to an unrestorable snapshot");
    assert!(
        error
            .to_string()
            .contains("NOT_A_REGISTER_OF_THIS_LANGUAGE"),
        "{error:#}"
    );
    assert_eq!((emu.pc, emu.inst_count), (pc, inst_count));
    assert_eq!(emu.read_register_u64("RAX").expect("RAX"), rax);
    assert_eq!(
        emu.tick_count, 0xfeed,
        "the runtime state was restored before the register was found wanting"
    );
}

/// Runtime state is bounded by bytes, not only by snapshot count. A guest
/// that writes stdout between snapshots holds a distinct copy of the
/// buffer in each (copy-on-write copies it on the first write after a
/// snapshot); recorded every instruction that is the sum of all prefixes.
/// Past the budget the oldest snapshots go -- from the recorder too, so a
/// seek is refused as "before the retained history" and never lands on a
/// snapshot without its state.
#[test]
fn runtime_state_is_bounded_by_bytes_and_evicts_oldest_first() {
    let mut emu = hand_recorded_emulator();
    // The machine's own seeded image is held once by every snapshot;
    // the bound under test is the room above it.
    let budget = emu.ttd_runtime_retained_bytes() + (256 << 10);
    emu.set_ttd_runtime_budget_bytes(budget);
    for _ in 0..60 {
        write_stdout_and_snapshot(&mut emu, 1 << 10);
        assert!(
            emu.ttd_runtime_retained_bytes() <= budget || emu.ttd.snapshot_count() == 1,
            "retained {} bytes past a budget of {budget}",
            emu.ttd_runtime_retained_bytes()
        );
    }
    let retained: Vec<u64> = emu.ttd.snapshots().iter().map(|s| s.step_index).collect();
    assert!(
        retained.len() > 1 && retained.len() < 61,
        "{} snapshots retained",
        retained.len()
    );
    assert!(retained[0] > 0, "nothing was evicted");
    // The byte budget evicts through the recorder, so the recorder's
    // completeness must say history was dropped.
    let completeness = emu.ttd.ttd_completeness();
    assert_eq!(
        completeness.evicted_snapshots,
        Some(61 - retained.len() as u64),
        "byte-budget evictions are not counted"
    );
    assert_eq!(
        completeness.emitted_snapshot_history_retained(),
        Some(false)
    );
    let held: Vec<u64> = emu.ttd_runtime_snapshots.keys().copied().collect();
    assert_eq!(held, retained, "runtime state and recorder disagree");

    let (oldest, newest) = (retained[0], *retained.last().unwrap());
    let error = emu.ttd_seek(oldest - 1).expect_err("before the history");
    assert!(
        error
            .to_string()
            .contains(&format!("oldest retained: {oldest}")),
        "{error:#}"
    );
    emu.ttd_seek(oldest).expect("the oldest retained step");
    emu.ttd_seek(newest).expect("the newest step");
}

/// A stdin buffer the guest has not touched is shared between snapshots,
/// not deep-copied into each.
#[test]
fn an_untouched_stdin_buffer_is_held_once_across_snapshots() {
    let mut emu = hand_recorded_emulator();
    emu.stdin_buffer = Some(vec![1u8; 1 << 20]);
    emu.step_instruction().expect("step");
    emu.record_ttd_snapshot();
    let after_one = emu.ttd_runtime_retained_bytes();
    for _ in 0..9 {
        emu.step_instruction().expect("step");
        emu.record_ttd_snapshot();
    }
    let growth = emu.ttd_runtime_retained_bytes() - after_one;
    assert!(
        growth < 256 << 10,
        "nine more snapshots of an unchanged 1 MiB stdin held {growth} more bytes"
    );
    // And a buffer the guest drained is a new one, restored as it was.
    let drained = emu.guest_stdin(1000);
    assert_eq!(drained.len(), 1000);
    emu.step_instruction().expect("step");
    emu.record_ttd_snapshot();
    let step = emu.inst_count;
    emu.guest_stdin(1000);
    emu.step_instruction().expect("step");
    emu.record_ttd_snapshot();
    emu.ttd_seek(step).expect("seek back");
    assert_eq!(
        emu.stdin_buffer.as_ref().map(Vec::len),
        Some((1 << 20) - 1000)
    );
}

/// A host file too big for the log is read from the host each time, so a
/// replay across the read could be told something else: the seek from a
/// snapshot at or before it is refused, the machine untouched, while one
/// from a snapshot after it is not.
#[test]
fn a_seek_over_a_host_file_too_big_for_the_log_is_refused_and_moves_nothing() {
    let dir = std::env::temp_dir().join(format!("fission_ttd_big_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let host = dir.join("big.bin");
    std::fs::write(&host, b"0123456789").unwrap();

    let mut emu = fixture_emulator().with_ttd(u64::MAX);
    // A log that holds 4 bytes: the 10-byte file does not fit.
    emu.vfs = crate::os::vfs::SimVFS::new();
    emu.vfs.record_host_files(4);
    emu.vfs.alias_host("big.bin", &host);
    emu.record_ttd_snapshot();
    let before_read = emu.inst_count;

    emu.step_instruction().expect("step");
    let fd = emu.vfs.open("big.bin", Vec::new());
    assert_eq!(emu.vfs.file_size(fd), Some(10), "the host file was read");
    assert!(emu.vfs.host_files_overflowed());
    emu.step_instruction().expect("step");
    emu.record_ttd_snapshot();
    let after_read = emu.inst_count;
    emu.step_instruction().expect("step");
    emu.record_ttd_snapshot();
    let (pc, tick) = (emu.pc, emu.tick_count);
    let at = emu.inst_count;

    let error = emu
        .ttd_seek(before_read)
        .expect_err("a replay cannot be told what the first run read");
    assert!(
        matches!(
            error.downcast_ref::<TtdSeekRefused>(),
            Some(TtdSeekRefused::HostFilesNotLogged { .. })
        ),
        "{error:#}"
    );
    assert_eq!((emu.inst_count, emu.pc, emu.tick_count), (at, pc, tick));

    // A snapshot taken after the read is restorable.
    emu.ttd_seek(after_read).expect("seek to after the read");
    std::fs::remove_dir_all(&dir).ok();
}

/// Host standard input is a stream, and a seek puts the guest back before
/// a read of it. The replay is handed the bytes the stream returned the
/// first time, then the stream goes on from where the guest had got to.
#[test]
fn a_seek_over_a_host_stdin_read_replays_it_from_the_log() {
    let mut emu = hand_recorded_emulator();
    emu.host_stdin = true;
    emu.set_host_stdin_reader(Box::new(std::io::Cursor::new(b"abcdefgh".to_vec())));
    emu.step_instruction().expect("step");
    emu.record_ttd_snapshot();
    let before_read = emu.inst_count;
    let mut buf = [0u8; 4];
    assert_eq!(emu.read_host_stdin(&mut buf).expect("read"), 4);
    assert_eq!(&buf, b"abcd");
    emu.step_instruction().expect("step");
    emu.record_ttd_snapshot();

    emu.ttd_seek(before_read).expect("seek back over the read");
    assert_eq!(emu.inst_count, before_read);
    assert_eq!(emu.host_stdin_consumed, 0, "the guest is before the read");

    // The re-executed read gets the same bytes, in a smaller buffer too,
    // and the stream then continues where the first run left it.
    let mut again = [0u8; 2];
    assert_eq!(emu.read_host_stdin(&mut again).expect("replay"), 2);
    assert_eq!(&again, b"ab");
    let mut rest = [0u8; 8];
    assert_eq!(emu.read_host_stdin(&mut rest).expect("replay"), 2);
    assert_eq!(&rest[..2], b"cd");
    assert_eq!(emu.read_host_stdin(&mut rest).expect("live"), 4);
    assert_eq!(&rest[..4], b"efgh");
}

/// The log is bounded. A read it could not hold cannot be fed to a replay,
/// and the seek that would need it is refused with the machine untouched
/// rather than reading whatever the stream has next.
#[test]
fn a_seek_over_a_host_stdin_read_the_log_dropped_is_refused_and_moves_nothing() {
    let mut emu = hand_recorded_emulator();
    emu.host_stdin_log = fission_ttd::trace::StdinLog::new(2);
    emu.host_stdin = true;
    emu.set_host_stdin_reader(Box::new(std::io::Cursor::new(b"abcdefgh".to_vec())));
    emu.step_instruction().expect("step");
    emu.record_ttd_snapshot();
    let before_read = emu.inst_count;
    let mut buf = [0u8; 4];
    assert_eq!(emu.read_host_stdin(&mut buf).expect("read"), 4);
    emu.step_instruction().expect("step");
    emu.record_ttd_snapshot();
    let after_read = emu.inst_count;
    let (pc, tick) = (emu.pc, emu.tick_count);

    let error = emu
        .ttd_seek(before_read)
        .expect_err("a replay cannot be fed a read the log dropped");
    assert!(error.to_string().contains("host stdin"), "{error:#}");
    assert_eq!(
        (emu.inst_count, emu.pc, emu.tick_count),
        (after_read, pc, tick)
    );
    assert_eq!(emu.host_stdin_consumed, 4, "the stream position is unmoved");

    // Positive control: a snapshot taken after the read is restorable.
    emu.step_instruction().expect("step");
    emu.record_ttd_snapshot();
    emu.ttd_seek(after_read).expect("seek to after the read");
}

/// An OS layer that cannot capture its state (here: lazy PLT binding in
/// flight) makes the snapshot unrestorable, and the refusal says why.
#[test]
fn a_snapshot_whose_os_state_could_not_be_captured_is_refused_with_the_reason() {
    let linux = crate::os::LinuxEnv::new();
    *linux.plt_lazy.lock().unwrap() = Some(crate::os::linux::dynlink::PltLazyTable::default());
    let mut emu = fixture_emulator_with(Box::new(linux)).with_ttd(u64::MAX);
    emu.record_ttd_snapshot();
    emu.step_instruction().expect("step");
    emu.record_ttd_snapshot();
    let (pc, inst) = (emu.pc, emu.inst_count);
    let error = emu.ttd_seek(0).expect_err("unrestorable snapshot");
    let text = format!("{error:#}");
    assert!(
        text.contains("could not be captured") && text.contains("lazy PLT"),
        "{text}"
    );
    assert_eq!((emu.pc, emu.inst_count), (pc, inst));
}

/// The ISA mode the decoder lifts in is state the guest changes (an
/// interworking branch). A rewind that left it at the later mode would
/// replay Thumb code as ARM.
#[test]
fn a_seek_restores_the_decoders_isa_mode() {
    use fission_sleigh::runtime::PackedContextOverride;
    let early = Some(PackedContextOverride::new(0, 1));
    let late = Some(PackedContextOverride::new(1, 1));
    let mut emu = hand_recorded_emulator();
    emu.step_instruction().expect("step");
    // The modes are labels here, not real x86 context: set around the
    // snapshots only, so no instruction is decoded under them.
    let genuine = emu.decode_context;
    emu.decode_context = early;
    emu.ttd_commit_hand_change();
    let step = emu.inst_count;
    emu.decode_context = genuine;
    emu.step_instruction().expect("step");
    emu.decode_context = late;
    emu.record_ttd_snapshot();
    emu.ttd_seek(step).expect("seek back");
    assert_eq!(emu.decode_context, early);
}

/// Decode-time context state is part of the guest runtime: a rewind must
/// restore both flowing context and address-targeted globalset overrides,
/// or replay decodes under a context a straight run never had.
#[test]
fn a_seek_restores_flowing_context_and_context_commits() {
    use fission_sleigh::runtime::PackedContextOverride;
    let early_flow = Some(PackedContextOverride::new(0x11, 0xff));
    let late_flow = Some(PackedContextOverride::new(0x22, 0xff));
    let early_commit = PackedContextOverride::new(0x44, 0x0f);
    let mut early_commits = std::collections::BTreeMap::new();
    early_commits.insert(0x2000, early_commit);

    let mut emu = hand_recorded_emulator();
    emu.step_instruction().expect("step");
    let genuine_flow = emu.flowing_context;
    let genuine_commits = emu.context_commit_overrides.clone();
    emu.flowing_context = early_flow;
    emu.context_commit_overrides = early_commits.clone();
    emu.ttd_commit_hand_change();
    let step = emu.inst_count;
    emu.flowing_context = genuine_flow;
    emu.context_commit_overrides = genuine_commits;
    emu.step_instruction().expect("step");
    emu.flowing_context = late_flow;
    emu.context_commit_overrides.insert(0x3000, early_commit);
    emu.record_ttd_snapshot();
    emu.ttd_seek(step).expect("seek back");
    assert_eq!(emu.flowing_context, early_flow);
    assert_eq!(emu.context_commit_overrides, early_commits);
}

/// Measurement, not a gate: bytes retained for a guest that writes
/// `total` of stdout in 64 KiB chunks with a snapshot after each, under
/// no byte bound (what the count bound alone gave) and the default one.
/// `cargo test -p fission-emulator measure_runtime_retention -- --ignored --nocapture`
#[test]
#[ignore]
fn measure_runtime_retention() {
    for total_mb in [1usize, 4, 10] {
        for (label, budget) in [
            ("count bound only", usize::MAX),
            ("default byte budget", DEFAULT_TTD_RUNTIME_BUDGET_BYTES),
        ] {
            let mut emu = hand_recorded_emulator();
            emu.set_ttd_runtime_budget_bytes(budget);
            for _ in 0..(total_mb * 16) {
                write_stdout_and_snapshot(&mut emu, 64 << 10);
            }
            eprintln!(
                "stdout {total_mb} MB, {label}: {} snapshots, {:.1} MiB retained",
                emu.ttd.snapshot_count(),
                emu.ttd_runtime_retained_bytes() as f64 / (1 << 20) as f64
            );
        }
    }
}

/// The runtime state kept beside the snapshots follows the recorder: it
/// is dropped with snapshots the recorder evicts and with the future a
/// hand change discards, or it grows for the life of the session.
#[test]
fn runtime_state_is_kept_only_for_retained_snapshots() {
    let mut emu = fixture_emulator().with_max_inst(Some(1500));
    emu.ttd = TTDRecorder::with_max_snapshots(4);
    emu.ttd.start_recording();
    emu = emu.with_ttd(25);
    let _ = emu.run();
    assert_eq!(emu.ttd.snapshot_count(), 4, "fixture must hit the bound");
    assert!(emu.ttd.evicted_snapshot_count() > 0);
    let retained: Vec<u64> = emu.ttd.snapshots().iter().map(|s| s.step_index).collect();
    let held: Vec<u64> = emu.ttd_runtime_snapshots.keys().copied().collect();
    assert_eq!(held, retained);

    let keep = retained[1];
    emu.ttd_seek(keep).expect("seek back");
    emu.ttd_discard_future();
    let held: Vec<u64> = emu.ttd_runtime_snapshots.keys().copied().collect();
    let retained: Vec<u64> = emu.ttd.snapshots().iter().map(|s| s.step_index).collect();
    assert_eq!(held, retained);
    assert!(held.iter().all(|step| *step <= keep));
}
/// The seeded images are shared with the live VFS and are not what the
/// byte budget bounds: a program larger than the budget used to leave
/// one snapshot of history.
#[test]
fn a_seeded_image_over_the_budget_does_not_evict_history() {
    let mut emu = hand_recorded_emulator();
    emu.vfs
        .path_seeds
        .insert("/big-image".into(), Arc::new(vec![1u8; 4 << 20]));
    emu.set_ttd_runtime_budget_bytes(1 << 20);
    for _ in 0..5 {
        emu.step_instruction().expect("step");
        emu.record_ttd_snapshot();
    }
    assert_eq!(
        emu.ttd.snapshot_count(),
        6,
        "a 4 MiB seeded image evicted history under a 1 MiB budget \
         ({} bytes retained)",
        emu.ttd_runtime_retained_bytes()
    );
    assert!(emu.ttd_runtime_retained_bytes() < 1 << 20);
}

/// The per-snapshot clones of the OS layer and the interpreter's tables
/// count toward the budget, not only the file buffers.
#[test]
fn tables_cloned_into_each_snapshot_count_toward_the_budget() {
    let mut emu = hand_recorded_emulator();
    let before = emu.ttd_runtime_retained_bytes();
    for tid in 0..20_000u64 {
        emu.blocked_syscall_events.insert(tid, tid);
    }
    emu.step_instruction().expect("step");
    emu.record_ttd_snapshot();
    let held = emu.ttd_runtime_retained_bytes() - before;
    assert!(
        held >= 20_000 * 32,
        "20k blocked-syscall entries cost {held} bytes"
    );
    // And that makes the byte bound evict when they pile up.
    emu.set_ttd_runtime_budget_bytes(emu.ttd_runtime_retained_bytes() + (1 << 20));
    for _ in 0..8 {
        emu.step_instruction().expect("step");
        emu.record_ttd_snapshot();
    }
    assert!(emu.ttd.snapshot_count() < 10, "nothing was evicted");
}

/// The symbolic-stdin budget counts bytes the guest's reads marked; a
/// replay marks them again, so the count travels with the snapshot.
#[test]
fn a_seek_restores_the_symbolic_stdin_count() {
    let mut emu = hand_recorded_emulator();
    emu.step_instruction().expect("step");
    emu.symbolic_stdin_bytes = 7;
    emu.ttd_commit_hand_change();
    let step = emu.inst_count;
    emu.step_instruction().expect("step");
    emu.symbolic_stdin_bytes = 99;
    emu.record_ttd_snapshot();
    emu.ttd_seek(step).expect("seek back");
    assert_eq!(emu.symbolic_stdin_bytes, 7);
}

/// So does the taint budget: a replay of a read labels its bytes again.
#[test]
fn a_seek_restores_the_taint_budget() {
    let mut emu = hand_recorded_emulator();
    emu.step_instruction().expect("step");
    emu.taint_range(0x10_0000, 7, "read");
    emu.ttd_commit_hand_change();
    let step = emu.inst_count;
    emu.step_instruction().expect("step");
    emu.taint_range(0x10_0000, 92, "read");
    emu.record_ttd_snapshot();
    assert_eq!(emu.taint_marked_bytes, 99);
    emu.ttd_seek(step).expect("seek back");
    assert_eq!(emu.taint_marked_bytes, 7);
}

/// A path checkpoint taken in another ISA mode flushes the block cache
/// even when the caller keeps translations: the cache is keyed by
/// address, and an address decodes differently in the other mode.
#[test]
fn restoring_a_checkpoint_in_another_isa_mode_flushes_kept_translations() {
    use crate::concolic::ConcolicPathState;
    use fission_sleigh::runtime::PackedContextOverride;
    let mut emu = fixture_emulator();
    let genuine = emu.decode_context;
    // A label, set only around the capture: nothing decodes under it.
    emu.decode_context = Some(PackedContextOverride::new(1, 1));
    let checkpoint = ConcolicPathState::capture(&emu).expect("capture");
    emu.decode_context = genuine;
    emu.run().expect("run");
    assert!(!emu.block_cache.is_empty(), "the run cached nothing");

    checkpoint
        .restore_keeping_translations(&mut emu)
        .expect("restore");
    assert_eq!(emu.decode_context, Some(PackedContextOverride::new(1, 1)));
    assert!(
        emu.block_cache.is_empty(),
        "blocks decoded in the other ISA mode survived the restore"
    );

    // Positive control: the same mode keeps what it decoded.
    emu.decode_context = genuine;
    let same = ConcolicPathState::capture(&emu).expect("capture");
    emu.run().expect("run");
    let cached = emu.block_cache.len();
    assert!(cached > 0);
    same.restore_keeping_translations(&mut emu)
        .expect("restore");
    assert!(
        emu.block_cache.len() > 0,
        "an unchanged mode flushed everything"
    );
}

#[test]
fn signal_exit_sets_exit_reason_signal_and_report_field() {
    let mut emu = fixture_emulator();
    emu.raise_signal(6);
    emu.metrics.exit_reason = None;
    let outcome = emu.run_until_pc(0).expect("run");
    assert_eq!(outcome, RunOutcome::ProcessExited);
    assert_eq!(emu.exit_signal, Some(6));
    assert_eq!(emu.metrics.exit_reason.as_deref(), Some("signal"));

    let report = crate::metrics::SandboxMetricsReport::from_run(
        "probe",
        "ELF64",
        true,
        emu.pc,
        emu.metrics.clone(),
        None,
    )
    .with_exit_signal(emu.exit_signal);
    let json = serde_json::to_value(&report).expect("serialize");
    assert_eq!(json["exit_signal"], 6);
    assert_eq!(json["metrics"]["exit_reason"], "signal");
}
