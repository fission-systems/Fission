//! Does time travel arrive where it says?
//!
//! The TTD layer records snapshots and `ttd_seek` restores one. What nothing
//! checked is the only property that makes either worth having: seeking to
//! step N has to put the machine in the state it was in at step N. The
//! existing test asserts that `ttd_seek` returns `Ok` and that the instruction
//! count lands near the target -- both of which a `seek` that restored nothing
//! at all would also satisfy, and its body is skipped entirely when no
//! snapshot was recorded.
//!
//! So this compares against the machine itself: run one emulator to step N and
//! read its state; run another past N, seek back to N, and read the same
//! state. They are the same run, so they must agree.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome, TtdSeekIncomplete, TtdSeekRefused};
use fission_emulator::os::{LinuxEnv, WindowsEnv};
use fission_emulator::sym::ConcolicPathState;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const GP: [&str; 16] = [
    "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP", "R8", "R9", "R10", "R11", "R12", "R13",
    "R14", "R15",
];

fn build(max_inst: u64, ttd_interval: u64) -> Emulator {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_static_printf_malloc.elf");
    build_at(&path, max_inst, ttd_interval)
}

/// The static AArch64 fixture built from `testdata/src/control_flow.c`: this
/// architecture is the whole point of the test below. It read a dev-corpus
/// binary and skipped when that was absent -- which was everywhere, CI
/// included, so the test had never run.
fn build_aarch64(max_inst: u64, ttd_interval: u64) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/aarch64_control_flow.elf");
    build_at(&path, max_inst, ttd_interval)
}

fn build_at(path: &std::path::Path, max_inst: u64, ttd_interval: u64) -> Emulator {
    let binary = LoadedBinary::from_file(path).expect("load");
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
        .with_max_inst(Some(max_inst));
    if ttd_interval > 0 {
        emu = emu.with_ttd(ttd_interval);
    }
    emu.apply_linux_image(info).expect("image");
    emu
}

#[test]
fn seeking_past_an_expired_deadline_does_not_report_success() {
    let reached = 200;
    let target = 300;
    let mut emu = build(reached, 4);
    let _ = emu.run();
    assert_eq!(
        emu.inst_count, reached,
        "fixture did not reach its start step"
    );

    emu.deadline = Some(std::time::Instant::now() - std::time::Duration::from_secs(1));
    let result = emu.ttd_seek(target);

    let error = result.expect_err("seek reported success before reaching its target");
    let incomplete = error
        .downcast_ref::<TtdSeekIncomplete>()
        .expect("early stop should be a typed incomplete seek");
    assert_eq!(incomplete.requested_step, target);
    assert_eq!(incomplete.reached_step, reached);
    assert_eq!(incomplete.pc, emu.pc);
    assert_eq!(incomplete.outcome, Some(RunOutcome::Interrupted));
    assert!(incomplete.reason.contains("Interrupted"));
    assert_eq!(
        emu.inst_count, reached,
        "expired deadline should leave the machine at the actual reached step"
    );
    assert_eq!(
        emu.max_inst,
        Some(reached),
        "temporary budget was not restored"
    );
    assert_eq!(
        emu.ttd_snapshot_interval, 4,
        "TTD recording was not restored"
    );
}

#[test]
fn seeking_between_sparse_snapshots_rejects_an_early_stop() {
    let mut emu = build(600, 100);
    let _ = emu.run();
    let target = 250;
    let expected_reached = emu
        .ttd
        .snapshots()
        .iter()
        .map(|snapshot| snapshot.step_index)
        .filter(|step| *step <= target)
        .max()
        .expect("fixture should record a snapshot before the target");
    assert!(expected_reached < target);
    emu.deadline = Some(std::time::Instant::now() - std::time::Duration::from_secs(1));

    let error = emu
        .ttd_seek(target)
        .expect_err("sparse-snapshot recomputation reported success early");
    let incomplete = error
        .downcast_ref::<TtdSeekIncomplete>()
        .expect("early stop should be a typed incomplete seek");
    assert_eq!(incomplete.requested_step, target);
    assert_eq!(incomplete.reached_step, expected_reached);
    assert_eq!(incomplete.outcome, Some(RunOutcome::Interrupted));
    assert_eq!(emu.inst_count, incomplete.reached_step);
    assert_eq!(emu.max_inst, Some(600), "temporary budget was not restored");
    assert_eq!(
        emu.ttd_snapshot_interval, 100,
        "TTD recording was not restored after sparse replay"
    );
}

#[test]
fn seeking_stops_at_a_breakpoint_and_reports_its_position() {
    let mut probe = build(201, 0);
    let _ = probe.run();
    assert_eq!(probe.inst_count, 201);
    let breakpoint_pc = probe.pc;

    let mut emu = build(200, 4);
    let _ = emu.run();
    emu.set_breakpoint(breakpoint_pc);

    let error = emu
        .ttd_seek(300)
        .expect_err("seek passed a breakpoint before the requested step");
    let incomplete = error
        .downcast_ref::<TtdSeekIncomplete>()
        .expect("early stop should be a typed incomplete seek");
    assert_eq!(incomplete.reached_step, 201);
    assert_eq!(incomplete.pc, breakpoint_pc);
    assert_eq!(
        incomplete.outcome,
        Some(RunOutcome::HitBreakpoint(breakpoint_pc))
    );
}

#[test]
fn seeking_after_an_execution_error_reports_the_error_and_position() {
    let mut emu = build(200, 4);
    let _ = emu.run();
    // Bytes that do not decode in 64-bit mode (`push es`) where the run
    // stands: the emulator stops on them with an error. (A jump to an
    // unmapped address no longer is one: a Linux guest gets SIGSEGV for it.)
    let pc = emu.pc;
    emu.state
        .write_ram_unprotected(pc, &[0x06, 0x06])
        .expect("patch ud2");
    emu.invalidate_translations(pc, 2);

    let error = emu
        .ttd_seek(300)
        .expect_err("seek reported success after an execution error");
    let incomplete = error
        .downcast_ref::<TtdSeekIncomplete>()
        .expect("execution error should be a typed incomplete seek");
    assert_eq!(incomplete.requested_step, 300);
    assert_eq!(incomplete.reached_step, 200);
    assert_eq!(incomplete.pc, pc);
    assert_eq!(incomplete.outcome, None);
    assert!(incomplete.reason.starts_with("execution failed:"));
}

#[test]
fn seeking_past_a_finite_guest_exit_reports_process_exit() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/linux_x64_hello_sys.elf");
    let target = 10_000;
    let mut emu = build_at(&path, target, 4);

    let error = emu
        .ttd_seek(target)
        .expect_err("seek beyond finite guest exit reported success");
    let incomplete = error
        .downcast_ref::<TtdSeekIncomplete>()
        .expect("guest exit should be a typed incomplete seek");
    assert_eq!(incomplete.requested_step, target);
    assert!(incomplete.reached_step < target);
    assert_eq!(incomplete.outcome, Some(RunOutcome::ProcessExited));
    assert!(emu.halt_requested);
    assert_eq!(emu.exit_code, Some(0));
}

#[test]
fn seeking_to_an_exact_step_reports_success() {
    let mut emu = build(300, 100);
    let _ = emu.run();
    let outcome = emu.ttd_seek(250).expect("exact seek");
    assert_eq!(emu.inst_count, 250);
    assert_eq!(outcome, RunOutcome::Stepped);
}

/// Registers, plus the stack either side of the pointer.
///
/// Both sides on purpose. A snapshot stores the writes made *since the last
/// one* and restore applies them, so anything written after the point being
/// travelled to keeps its later value unless something undoes it. Reading only
/// below the stack pointer would mostly miss that, because a run that keeps
/// going pushes deeper rather than rewriting what it already left behind.
fn state_of(emu: &mut Emulator) -> (Vec<(String, u64)>, Vec<u8>) {
    let regs: Vec<(String, u64)> = GP
        .iter()
        .map(|n| ((*n).to_string(), emu.read_register_u64(n).unwrap_or(0)))
        .collect();
    let sp = emu.read_register_u64("RSP").unwrap_or(0);
    let ram = emu.state.ram_space();
    let window = emu
        .state
        .read_space(ram, sp.saturating_sub(2048), 4096)
        .unwrap_or_default();
    (regs, window)
}

#[test]
fn recording_a_run_records_something() {
    let mut emu = build(400, 4);
    let _ = emu.run();

    let stats = emu.ttd.stats();
    assert!(
        stats.count > 0,
        "a 400-instruction run with a snapshot every 4 recorded nothing"
    );

    // Registers first: a snapshot must hold the machine's own registers,
    // named the way the machine names them.
    let snapshot_registers = emu
        .ttd
        .latest_snapshot()
        .expect("a snapshot")
        .registers
        .clone();
    assert_ne!(snapshot_registers.pc, 0, "no program counter was recorded");
    let live_rsp = emu.read_register_u64("RSP").expect("live RSP");
    assert_eq!(
        snapshot_registers.get("RSP"),
        Some(live_rsp),
        "the snapshot's stack pointer is not the machine's"
    );
    for name in GP {
        assert!(
            snapshot_registers.get(name).is_some(),
            "{name} was not recorded"
        );
    }

    // And memory: `tracing_memory` is what makes deltas exist, and a run that
    // pushes a stack frame writes memory.
    let recorded: usize = emu
        .ttd
        .snapshots()
        .iter()
        .map(|s| s.memory_deltas.len())
        .sum();
    assert!(
        recorded > 0,
        "{} snapshots and not one memory delta between them",
        stats.count
    );
}

#[test]
fn seeking_back_arrives_where_the_run_was() {
    // A step to travel to, and a later one to travel from.
    let mut traveler = build(600, 4);
    let _ = traveler.run();
    let Some(target) = traveler
        .ttd
        .snapshots()
        .iter()
        .map(|s| s.step_index)
        .find(|step| *step >= 200)
    else {
        let steps: Vec<u64> = traveler
            .ttd
            .snapshots()
            .iter()
            .map(|s| s.step_index)
            .collect();
        panic!(
            "no snapshot at or after step 200 to seek to; ran {} instructions, \
             recorded {} snapshots at steps {:?}",
            traveler.inst_count,
            steps.len(),
            &steps[..steps.len().min(20)]
        );
    };

    // What the machine was actually doing after `target` instructions. A
    // budget of N runs exactly N, in either engine, and a snapshot recorded
    // at `inst_count == N` has the same N behind it.
    let mut reference = build(target, 0);
    let _ = reference.run();
    assert_eq!(
        reference.inst_count, target,
        "the reference run did not stop on the step being compared"
    );
    let (want_regs, want_stack) = state_of(&mut reference);
    let want_pc = reference.pc;

    // Before seeking, the traveler is 600 instructions in. If that looked the
    // same as step `target` the comparison below would pass without the seek
    // having done anything, and this test would be measuring nothing.
    let (end_regs, end_stack) = state_of(&mut traveler);
    assert!(
        end_regs != want_regs || end_stack != want_stack,
        "the end of the run and the step being sought are indistinguishable, \
         so this test cannot tell a working seek from one that does nothing"
    );

    traveler.ttd_seek(target).expect("seek");
    let (got_regs, got_stack) = state_of(&mut traveler);

    assert_eq!(
        traveler.inst_count, target,
        "seek landed on a different step"
    );
    assert_eq!(
        traveler.pc, want_pc,
        "seek restored a different program counter: 0x{:X} vs 0x{want_pc:X}",
        traveler.pc
    );
    let differing: Vec<String> = want_regs
        .iter()
        .zip(got_regs.iter())
        .filter(|((_, a), (_, b))| a != b)
        .map(|((n, a), (_, b))| format!("{n}: want 0x{a:X} got 0x{b:X}"))
        .collect();
    assert!(
        differing.is_empty(),
        "seek restored different registers: {differing:?}"
    );
    assert_eq!(
        want_stack, got_stack,
        "seek restored different memory below the stack pointer"
    );
}

/// Time travel on an architecture whose registers are not called `RAX`.
///
/// `RegisterState` used to be eighteen x86-64 fields, so on aarch64 a
/// recorded snapshot held sixteen zeroes and `ttd_seek` failed on its first
/// `write_register_u64("RAX", ..)` -- the recorder stored snapshots that
/// could never be restored, and said nothing. Neither existing test could
/// see it: both run the x86-64 fixture.
#[test]
fn time_travel_works_on_an_architecture_that_is_not_x86() {
    let mut traveler = build_aarch64(2_000, 50);
    let _ = traveler.run();

    let snapshot = traveler
        .ttd
        .latest_snapshot()
        .expect("a snapshot")
        .registers
        .clone();
    assert_eq!(
        snapshot.get("RAX"),
        None,
        "an aarch64 machine has no RAX; absent is the answer, not zero"
    );
    for name in ["X0", "X29", "X30", "SP"] {
        assert!(snapshot.get(name).is_some(), "{name} was not recorded");
    }
    let live_sp = traveler.read_register_u64("SP").expect("live SP");
    assert_eq!(
        snapshot.get("SP"),
        Some(live_sp),
        "the snapshot's stack pointer is not the machine's"
    );

    // And the round trip, against the machine itself.
    let target = traveler
        .ttd
        .snapshots()
        .iter()
        .map(|s| s.step_index)
        .find(|step| *step >= 500)
        .expect("a snapshot at or after step 500");

    let mut reference = build_aarch64(target, 0);
    let _ = reference.run();
    let want_pc = reference.pc;
    let want: Vec<(String, u64)> = snapshot
        .iter()
        .map(|(name, _)| {
            (
                name.to_string(),
                reference.read_register_u64(name).unwrap_or(0),
            )
        })
        .collect();

    traveler.ttd_seek(target).expect("seek");
    assert_eq!(traveler.inst_count, target, "seek landed on another step");
    assert_eq!(
        traveler.pc, want_pc,
        "seek restored another program counter"
    );
    let differing: Vec<String> = want
        .iter()
        .filter_map(|(name, wanted)| {
            let got = traveler.read_register_u64(name).unwrap_or(0);
            (got != *wanted).then(|| format!("{name}: want 0x{wanted:X} got 0x{got:X}"))
        })
        .collect();
    assert!(
        differing.is_empty(),
        "seek restored different registers: {differing:?}"
    );
}

/// Vector registers come back too.
///
/// `RegisterState` carried `u64`s, and `read_register_u64` refuses anything
/// wider, so `XMM0`..`XMM15` were neither recorded nor restored: a seek left
/// them holding whatever the *later* part of the run had put there. The
/// fixture uses SSE (glibc's `memcpy`/`strlen` do), so the difference is
/// visible without writing any assembly.
#[test]
fn seeking_back_restores_vector_registers() {
    let mut traveler = build(4_000, 16);
    let _ = traveler.run();

    let target = traveler
        .ttd
        .snapshots()
        .iter()
        .map(|s| s.step_index)
        .find(|step| *step >= 1_000)
        .expect("a snapshot at or after step 1000");

    // The vector registers the snapshot recorded.
    let snapshot = traveler
        .ttd
        .get_snapshot(target)
        .expect("that snapshot")
        .registers
        .clone();
    let vectors: Vec<(String, Vec<u8>)> = snapshot
        .iter_all()
        .filter(|(_, value)| value.byte_len() > 8)
        .map(|(name, value)| (name.to_string(), value.to_bytes()))
        .collect();
    assert!(
        !vectors.is_empty(),
        "no register wider than eight bytes was recorded at all"
    );

    // What the machine really held there.
    let mut reference = build(target, 0);
    let _ = reference.run();
    let want: Vec<(String, Vec<u8>)> = vectors
        .iter()
        .map(|(name, _)| {
            let (space, offset, size) = reference
                .register_map
                .iter()
                .find(|(known, _)| known.eq_ignore_ascii_case(name))
                .map(|(_, v)| *v)
                .expect("the reference machine has the same registers");
            (
                name.clone(),
                reference
                    .state
                    .read_space(space, offset, size as usize)
                    .expect("read"),
            )
        })
        .collect();

    // The test is only worth anything if the end of the run differs from the
    // point being sought -- otherwise restoring nothing would also pass.
    let at_end: Vec<Vec<u8>> = want
        .iter()
        .map(|(name, _)| {
            let (space, offset, size) = traveler
                .register_map
                .iter()
                .find(|(known, _)| known.eq_ignore_ascii_case(name))
                .map(|(_, v)| *v)
                .expect("register");
            traveler
                .state
                .read_space(space, offset, size as usize)
                .expect("read")
        })
        .collect();
    assert!(
        at_end
            .iter()
            .zip(want.iter())
            .any(|(end, (_, wanted))| end != wanted),
        "every vector register is the same at the end of the run as at the target, \
         so this cannot tell a working restore from one that does nothing"
    );

    traveler.ttd_seek(target).expect("seek");

    let differing: Vec<String> = want
        .iter()
        .filter_map(|(name, wanted)| {
            let (space, offset, size) = traveler
                .register_map
                .iter()
                .find(|(known, _)| known.eq_ignore_ascii_case(name))
                .map(|(_, v)| *v)
                .expect("register");
            let got = traveler
                .state
                .read_space(space, offset, size as usize)
                .expect("read");
            (&got != wanted).then(|| format!("{name}: want {wanted:02x?} got {got:02x?}"))
        })
        .collect();
    assert!(
        differing.is_empty(),
        "seek restored different vector registers: {differing:?}"
    );
}

/// Every writable byte of guest memory, in address order.
fn writable_memory(emu: &mut Emulator) -> Vec<(u64, Vec<u8>)> {
    use fission_emulator::pcode::page_map::prot;
    let ram = emu.state.ram_space();
    let spans: Vec<(u64, u64)> = emu
        .state
        .page_map
        .mappings()
        .iter()
        .filter(|m| m.prot & prot::WRITE != 0)
        .map(|m| (m.start, m.end))
        .collect();
    spans
        .into_iter()
        .filter_map(|(start, end)| {
            let len = (end - start).min(8 * 1024 * 1024) as usize;
            emu.state
                .read_space(ram, start, len)
                .ok()
                .map(|b| (start, b))
        })
        .collect()
}

/// Seeking back has to undo the writes made after the target, wherever they
/// landed -- not only the stack window the test above compares. `ttd_seek`
/// applied the *forward* deltas of the snapshot it restored and never read a
/// delta's `old_value`, so a global or heap byte written after the target kept
/// its later value.
#[test]
fn seeking_back_undoes_writes_to_all_writable_memory() {
    let mut traveler = build(2400, 4);
    let _ = traveler.run();
    let target = traveler
        .ttd
        .snapshots()
        .iter()
        .map(|s| s.step_index)
        .find(|step| *step >= 400)
        .expect("a snapshot to seek to");

    let mut reference = build(target, 0);
    let _ = reference.run();
    let want = writable_memory(&mut reference);

    let before = writable_memory(&mut traveler);
    let before_map: std::collections::HashMap<u64, &Vec<u8>> =
        before.iter().map(|(a, b)| (*a, b)).collect();
    let differs = want.iter().any(|(start, a)| {
        before_map
            .get(start)
            .is_some_and(|b| a.iter().zip(b.iter()).any(|(x, y)| x != y))
    });
    assert!(
        differs,
        "the end of the run and the target are indistinguishable in memory, so this cannot \
         tell a working seek from one that undoes nothing"
    );

    traveler.ttd_seek(target).expect("seek");
    let got = writable_memory(&mut traveler);
    // A mapping made after the target (the heap growing, an `mmap`) exists only
    // in the traveler; compare the ones both runs have.
    let got: std::collections::HashMap<u64, Vec<u8>> = got.into_iter().collect();
    let mut compared = 0usize;
    for (start, a) in &want {
        let Some(b) = got.get(start) else { continue };
        compared += 1;
        let n = a.len().min(b.len());
        if let Some(i) = a[..n].iter().zip(&b[..n]).position(|(x, y)| x != y) {
            panic!(
                "memory differs after the seek at 0x{:x}: want 0x{:02x} got 0x{:02x}",
                start + i as u64,
                a[i],
                b[i]
            );
        }
    }
    assert!(compared > 0, "no mapping was compared");
}

/// A snapshot interval that falls inside a block is still due.
///
/// `inst_count` advances once per guest instruction *inside* a block, but
/// the snapshot check runs only between blocks, and asked whether the count is
/// a multiple of the interval. A block that steps over a multiple left no
/// snapshot, so with a few instructions per block most intervals were skipped
/// and `ttd_seek` found nothing at or before the step it was asked for.
#[test]
fn blocks_do_not_skip_snapshot_intervals() {
    let interval = 4;
    let mut emu = build(400, interval);
    let _ = emu.run();

    let executed = emu.inst_count;
    assert!(executed >= 100, "ran only {executed} instructions");
    let recorded = emu.ttd.stats().count as u64;
    // One snapshot per interval crossed, give or take the block that ends the
    // run. Before the fix this was a small fraction of that.
    let due = executed / interval;
    assert!(
        recorded * 2 >= due,
        "{recorded} snapshots recorded over {executed} instructions at interval {interval} (about {due} due)"
    );
}

/// Seeking forward past several snapshots has to apply each one's writes, not
/// only the target's. From a seek back to an early step, a jump to a much
/// later snapshot restored that snapshot's own deltas -- the writes since the
/// snapshot before it -- and nothing between.
#[test]
fn seeking_forward_applies_every_snapshot_on_the_way() {
    let mut traveler = build(2400, 4);
    let _ = traveler.run();
    let steps: Vec<u64> = traveler
        .ttd
        .snapshots()
        .iter()
        .map(|s| s.step_index)
        .collect();
    let early = *steps
        .iter()
        .find(|s| **s >= 200)
        .expect("an early snapshot");
    let late = *steps
        .iter()
        .rev()
        .find(|s| **s >= 1600)
        .expect("a late snapshot");

    let mut reference = build(late, 0);
    let _ = reference.run();
    let want = writable_memory(&mut reference);

    traveler.ttd_seek(early).expect("seek back");
    let at_early = writable_memory(&mut traveler);
    let early_map: std::collections::HashMap<u64, Vec<u8>> = at_early.into_iter().collect();
    assert!(
        want.iter()
            .any(|(start, a)| early_map.get(start).is_some_and(|b| a != b)),
        "the early and late steps are indistinguishable in memory, so this cannot \
         tell a forward seek that applies the steps between from one that skips them"
    );

    traveler.ttd_seek(late).expect("seek forward");
    assert_eq!(traveler.inst_count, late);
    let got: std::collections::HashMap<u64, Vec<u8>> =
        writable_memory(&mut traveler).into_iter().collect();
    let mut compared = 0usize;
    for (start, a) in &want {
        let Some(b) = got.get(start) else { continue };
        compared += 1;
        let first = a.iter().zip(b.iter()).position(|(x, y)| x != y);
        assert_eq!(
            first, None,
            "memory at 0x{start:X} differs from the reference at offset {first:?}"
        );
    }
    assert!(compared > 0, "no writable mapping compared");
}

/// Seeking back undoes shadow (taint) writes made after the target, as it
/// undoes memory writes. The shadow trace was cleared without being undone,
/// so a byte tainted after the target was still tainted at it.
#[test]
fn seeking_back_undoes_shadow_writes_too() {
    let mut traveler = build(1200, 4);
    let _ = traveler.run();
    let target = traveler
        .ttd
        .snapshots()
        .iter()
        .map(|s| s.step_index)
        .find(|step| *step >= 400)
        .expect("a snapshot to seek to");
    let ram = traveler.state.ram_space();
    // Somewhere no instruction writes: a concrete write clears the shadow of
    // the bytes it covers, so an address the run also wrote after the target
    // would be cleared by the memory undo and could not tell the shadow undo
    // from none.
    let address = 0x6000_0000u64;
    assert_eq!(traveler.state.get_shadow_memory(ram, address), None);

    // A write the recorder has seen and not yet put in a snapshot.
    traveler.state.tracing_memory = true;
    traveler.state.set_shadow_memory(ram, address, 7);
    assert_eq!(traveler.state.get_shadow_memory(ram, address), Some(7));

    traveler.ttd_seek(target).expect("seek");
    assert_eq!(
        traveler.state.get_shadow_memory(ram, address),
        None,
        "the taint written after the target survived the rewind"
    );
}

/// Every address any snapshot ever recorded a write to, with its value now.
/// The stack window `state_of` reads misses heap and data writes, and a seek
/// that restores the wrong old value usually restores it somewhere there.
fn touched_memory(emu: &mut Emulator, addresses: &[u64]) -> Vec<u8> {
    let ram = emu.state.ram_space();
    addresses
        .iter()
        .map(|&a| {
            emu.state
                .read_space(ram, a, 1)
                .ok()
                .and_then(|b| b.first().copied())
                .unwrap_or(0)
        })
        .collect()
}

fn recorded_addresses(emu: &Emulator) -> Vec<u64> {
    let mut addresses: Vec<u64> = emu
        .ttd
        .snapshots()
        .iter()
        .flat_map(|s| {
            s.memory_deltas
                .iter()
                .flat_map(|d| (0..d.old_value.len() as u64).map(move |i| d.address + i))
        })
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

/// Travelling twice: run far, seek back to an early step, then seek back
/// again to an even earlier one (and, separately, step forward from the
/// first seek before going back). Each landing has to match a fresh run to
/// that step -- registers, stack, and every byte any snapshot recorded a
/// write to. A seek that leaves the abandoned future's snapshots in place
/// can undo a write with the value it had in that future instead of the one
/// it had at the target.
#[test]
fn seeking_twice_still_arrives_where_the_run_was() {
    for interval in [4u64, 64] {
        for (first, second, steps_between) in [(300u64, 120u64, 0u64), (300, 150, 25), (500, 10, 3)]
        {
            let mut traveler = build(1800, interval);
            // A step-0 snapshot, as a debug session records at launch, so
            // every target has a snapshot at or before it.
            traveler.record_ttd_snapshot();
            let _ = traveler.run();
            let addresses = recorded_addresses(&traveler);

            traveler.ttd_seek(first).expect("first seek");
            for _ in 0..steps_between {
                traveler.step_instruction().expect("step");
            }
            traveler.ttd_seek(second).expect("second seek");
            assert_eq!(traveler.inst_count, second);
            let got = (
                state_of(&mut traveler),
                touched_memory(&mut traveler, &addresses),
            );

            let mut reference = build(second, 0);
            let _ = reference.run();
            assert_eq!(reference.inst_count, second);
            let want = (
                state_of(&mut reference),
                touched_memory(&mut reference, &addresses),
            );

            assert_eq!(
                got.0.0, want.0.0,
                "registers: interval {interval}, seek {first} then {second}"
            );
            assert_eq!(
                got.0.1, want.0.1,
                "stack: interval {interval}, seek {first} then {second}"
            );
            let differing: Vec<u64> = addresses
                .iter()
                .zip(got.1.iter().zip(&want.1))
                .filter(|(_, (g, w))| g != w)
                .map(|(a, _)| *a)
                .collect();
            assert!(
                differing.is_empty(),
                "interval {interval}, seek {first} then {steps_between} steps then {second}: \
                 {} recorded bytes differ from a fresh run, first at {:x?}",
                differing.len(),
                &differing[..differing.len().min(8)]
            );
        }
    }
}

/// Seek back, *run* forward across several snapshot boundaries (so the
/// recorder adds snapshots while the abandoned future's are still there),
/// then seek back again. The landing must match a fresh run.
#[test]
fn seeking_back_after_running_forward_again_arrives_where_the_run_was() {
    for interval in [4u64, 64] {
        for (first, rerun_to, second) in
            [(300u64, 700u64, 200u64), (100, 900, 40), (500, 1500, 450)]
        {
            let mut traveler = build(1800, interval);
            traveler.record_ttd_snapshot();
            let _ = traveler.run();
            let addresses = recorded_addresses(&traveler);

            traveler.ttd_seek(first).expect("first seek");
            traveler.max_inst = Some(rerun_to);
            traveler.halt_requested = false;
            let _ = traveler.run();
            assert_eq!(traveler.inst_count, rerun_to, "re-run stopped early");
            traveler.ttd_seek(second).expect("second seek");
            assert_eq!(traveler.inst_count, second);
            let got = (
                state_of(&mut traveler),
                touched_memory(&mut traveler, &addresses),
            );

            let mut reference = build(second, 0);
            let _ = reference.run();
            let want = (
                state_of(&mut reference),
                touched_memory(&mut reference, &addresses),
            );

            assert_eq!(
                got.0.0, want.0.0,
                "registers: interval {interval}, {first} -> run {rerun_to} -> {second}"
            );
            assert_eq!(
                got.0.1, want.0.1,
                "stack: interval {interval}, {first} -> run {rerun_to} -> {second}"
            );
            let differing = addresses
                .iter()
                .zip(got.1.iter().zip(&want.1))
                .filter(|(_, (g, w))| g != w)
                .count();
            assert_eq!(
                differing, 0,
                "interval {interval}, {first} -> run {rerun_to} -> {second}: recorded bytes differ"
            );
        }
    }
}

/// After a seek back, the machine is changed by hand (as `set-reg` does in a
/// debug session) and then sought forward. The recorded future belongs to the
/// run before the change; replaying it -- or restoring the last snapshot and
/// recomputing, which undoes the change -- shows a state the changed machine
/// never reaches. The landing must match a fresh run given the same change.
#[test]
fn seeking_forward_after_a_change_re_executes_instead_of_replaying() {
    let (back, forward) = (300u64, 700u64);
    // Find a register whose change at `back` is still visible at `forward`;
    // without one this test could not tell replay from re-execution.
    let plain = {
        let mut emu = build(forward, 0);
        let _ = emu.run();
        state_of(&mut emu)
    };
    let changed_run = |reg: &str| {
        let mut emu = build(back, 0);
        let _ = emu.run();
        let value = emu.read_register_u64(reg).unwrap_or(0) ^ 0x40;
        emu.write_register_u64(reg, value).expect("set register");
        emu.max_inst = Some(forward);
        emu.halt_requested = false;
        let _ = emu.run();
        (value, emu.inst_count, state_of(&mut emu))
    };
    let (reg, value, want) = GP
        .iter()
        .filter(|r| **r != "RSP")
        .find_map(|r| {
            let (value, steps, state) = changed_run(r);
            (steps == forward && state != plain).then_some((*r, value, state))
        })
        .expect("no register change at the back step is visible at the forward step");

    let mut traveler = build(1800, 64);
    traveler.record_ttd_snapshot();
    let _ = traveler.run();
    traveler.ttd_seek(back).expect("seek back");
    traveler
        .write_register_u64(reg, value)
        .expect("set register");
    // What a debugger does with a hand-made change (see the emulator
    // backend's `set_registers` and `write_memory`).
    traveler.ttd_discard_future();
    traveler.ttd_seek(forward).expect("seek forward");
    assert_eq!(traveler.inst_count, forward);
    let got = state_of(&mut traveler);
    assert_eq!(
        got.0, want.0,
        "registers after changing {reg} and seeking forward"
    );
    assert_eq!(
        got.1, want.1,
        "stack after changing {reg} and seeking forward"
    );
}

/// What a finished guest leaves behind in the emulator's own state, beyond
/// registers and RAM.
#[derive(Debug, PartialEq, Eq)]
struct RuntimeFacts {
    stdout: Vec<u8>,
    exit_code: Option<u32>,
    exit_signal: Option<i32>,
    halt_requested: bool,
    tick_count: u64,
    tsc_reads: u64,
    win_last_error: u32,
    stdin: Option<Vec<u8>>,
    mappings: Vec<String>,
    full: FullState,
}

/// The whole machine, not the fields a test happened to think of: every
/// register of the language, every mapped page of RAM (hashed per mapping)
/// and every field of [`GuestRuntimeState`] (`fingerprint` destructures it
/// exhaustively, so a field added there and missed here does not compile).
/// The oracle of a seek is a machine that never travelled; comparing only
/// what the implementation restores would agree with it by construction.
#[derive(Debug, PartialEq, Eq)]
struct FullState {
    runtime: String,
    registers: Vec<(String, Vec<u8>)>,
    ram: Vec<(String, u64)>,
}

fn full_state(emu: &mut Emulator) -> FullState {
    let runtime = ConcolicPathState::capture(emu)
        .expect("capture runtime state")
        .fingerprint(emu);
    let mut names: Vec<(String, (u64, u64, u32))> = emu
        .register_map
        .iter()
        .map(|(name, slot)| (name.clone(), *slot))
        .collect();
    names.sort();
    let registers = names
        .into_iter()
        .map(|(name, (space, offset, size))| {
            let bytes = emu
                .state
                .read_space(space, offset, size as usize)
                .unwrap_or_default();
            (name, bytes)
        })
        .collect();
    let ram_space = emu.state.ram_space();
    let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
    let ram = emu
        .state
        .page_map
        .mappings()
        .to_vec()
        .into_iter()
        .map(|mapping| {
            let bytes = emu
                .state
                .read_space(ram_space, mapping.start, mapping.len() as usize)
                .unwrap_or_default();
            // FNV-1a: enough to tell two memories apart, without keeping
            // megabytes of stack per fingerprint.
            let hash = bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
                (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
            });
            (format!("{mapping:?}"), hash)
        })
        .collect();
    emu.state.enforce_page_faults = enforce;
    FullState {
        runtime,
        registers,
        ram,
    }
}

fn runtime_facts(emu: &mut Emulator) -> RuntimeFacts {
    let full = full_state(emu);
    RuntimeFacts {
        full,
        stdout: emu.vfs.files[&1].content.to_vec(),
        exit_code: emu.exit_code,
        exit_signal: emu.exit_signal,
        halt_requested: emu.halt_requested,
        tick_count: emu.tick_count,
        tsc_reads: emu.tsc_reads,
        win_last_error: emu.win_last_error,
        stdin: emu.stdin_buffer.clone(),
        mappings: emu
            .state
            .page_map
            .mappings()
            .iter()
            .map(|m| format!("{m:?}"))
            .collect(),
    }
}

fn printf_fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_static_printf_malloc.elf")
}

/// A machine that ran `steps` instructions and never travelled: the answer a
/// seek to `steps` has to reproduce.
fn straight_run_facts(steps: u64) -> RuntimeFacts {
    let mut emu = build_at(&printf_fixture(), steps, 0);
    let _ = emu.run();
    assert_eq!(emu.inst_count, steps, "reference stopped early");
    runtime_facts(&mut emu)
}

fn assert_same_facts(got: &RuntimeFacts, want: &RuntimeFacts, when: &str) {
    assert_eq!(got.stdout, want.stdout, "{when}: guest stdout (VFS)");
    assert_eq!(got.exit_code, want.exit_code, "{when}: exit code");
    assert_eq!(got.exit_signal, want.exit_signal, "{when}: exit signal");
    assert_eq!(
        got.halt_requested, want.halt_requested,
        "{when}: halt state"
    );
    assert_eq!(got.mappings, want.mappings, "{when}: guest page map");
    assert_eq!(got.tick_count, want.tick_count, "{when}: tick count");
    assert_eq!(got.tsc_reads, want.tsc_reads, "{when}: RDTSC reads");
    assert_eq!(got.stdin, want.stdin, "{when}: stdin buffer");
    assert_eq!(
        got.win_last_error, want.win_last_error,
        "{when}: last error"
    );
    let differing = |a: &str, b: &str| -> Vec<String> {
        a.split(' ')
            .zip(b.split(' '))
            .filter(|(x, y)| x != y)
            .map(|(x, y)| format!("{x} vs {y}"))
            .collect()
    };
    assert!(
        got.full.runtime == want.full.runtime,
        "{when}: runtime fields differ: {:?}",
        differing(&got.full.runtime, &want.full.runtime)
    );
    let registers: Vec<_> = got
        .full
        .registers
        .iter()
        .zip(&want.full.registers)
        .filter(|(g, w)| g != w)
        .map(|(g, w)| format!("{} {:02x?} vs {:02x?}", g.0, g.1, w.1))
        .collect();
    assert!(
        registers.is_empty(),
        "{when}: registers differ: {registers:?}"
    );
    let ram: Vec<_> = got
        .full
        .ram
        .iter()
        .zip(&want.full.ram)
        .filter(|(g, w)| g != w)
        .map(|(g, _)| g.0.clone())
        .collect();
    assert!(ram.is_empty(), "{when}: RAM differs in {ram:?}");
    assert_eq!(got.full.ram.len(), want.full.ram.len(), "{when}: mappings");
}

/// The emulator's own state travels with the snapshot: seek back from the end
/// of a finished run to a step before the guest mapped memory, one after that
/// but before it wrote its output, and one after the write but before it
/// exited, and each is the machine a straight run to that step has. Then seek
/// forward to the end and that is the finished machine again, the output
/// written once, not twice.
#[test]
fn a_rewind_and_replay_reproduces_the_straight_run() {
    let mut traveler = build_at(&printf_fixture(), 3_000_000, 50);
    let _ = traveler.run();
    let end = traveler.inst_count;
    assert!(traveler.halt_requested, "fixture should run to its exit");
    let finished = runtime_facts(&mut traveler);
    assert_eq!(finished.stdout, b"msg=hello n=5\n");
    assert_eq!(finished.exit_code, Some(0));
    // A halt leaves the program counter just past the halting instruction,
    // so the halted machine and a run stopped by an instruction budget at the
    // same count are one machine: the program counter used to depend on how
    // the run was bounded (past the whole block, or past the slice). The
    // unbounded run is the reference for the end as well.
    assert_same_facts(
        &straight_run_facts(end),
        &finished,
        "a budget-bounded run to the halt",
    );

    for step in [500u64, 2000, 4000] {
        let want = straight_run_facts(step);
        assert_ne!(
            want, finished,
            "step {step} is indistinguishable from the end, so it proves nothing"
        );
        traveler.ttd_seek(step).expect("seek back");
        assert_eq!(traveler.inst_count, step);
        assert_same_facts(
            &runtime_facts(&mut traveler),
            &want,
            &format!("rewound to {step}"),
        );

        traveler.ttd_seek(end).expect("seek forward to the end");
        assert_eq!(traveler.inst_count, end);
        assert_same_facts(
            &runtime_facts(&mut traveler),
            &finished,
            &format!("replayed from {step} to the end"),
        );
    }
}

/// Without a snapshot of the halted machine, a seek that ends where the guest
/// halted is refused (typed), not answered with a replayed machine whose
/// program counter an unbounded run does not have.
#[test]
fn a_seek_to_the_halt_without_its_snapshot_is_refused() {
    let mut traveler = build_at(&printf_fixture(), 3_000_000, 50);
    let _ = traveler.run();
    let end = traveler.inst_count;
    assert!(traveler.halt_requested);
    traveler.ttd_seek(2000).expect("seek back");
    // The halt snapshot is the only one past the last interval boundary.
    let dropped = traveler.ttd.truncate_after(end - 1);
    assert!(dropped >= 1, "no snapshot was held at the halt");
    let error = traveler
        .ttd_seek(end)
        .expect_err("a halt cannot be replayed exactly");
    match error.downcast_ref::<TtdSeekRefused>() {
        Some(TtdSeekRefused::HaltedAtTarget { step, .. }) => assert_eq!(*step, end),
        other => panic!("expected HaltedAtTarget, got {other:?}: {error:#}"),
    }
}

/// State no instruction of this fixture changes -- the stdin mock, the
/// virtual clocks, the Windows last-error, a fatal signal -- is set by hand at one step and
/// again at a later one, each recorded. A seek between them puts back the
/// values of the step it lands on.
#[test]
fn a_seek_restores_stdin_clocks_last_error_and_exit_signal() {
    let mut emu = build_at(&printf_fixture(), 500, 50);
    let _ = emu.run();
    emu.stdin_buffer = Some(b"first".to_vec());
    emu.tick_count = 11;
    emu.tsc_reads = 3;
    emu.win_last_error = 5;
    emu.ttd_commit_hand_change();
    let early = emu.inst_count;
    let want_early = runtime_facts(&mut emu);

    emu.max_inst = Some(1000);
    let _ = emu.run();
    emu.stdin_buffer = Some(b"second".to_vec());
    emu.tick_count = 99;
    emu.tsc_reads = 8;
    emu.win_last_error = 123;
    emu.exit_signal = Some(11);
    emu.record_ttd_snapshot();
    let late = emu.inst_count;
    let want_late = runtime_facts(&mut emu);
    assert_ne!(want_early, want_late);

    emu.ttd_seek(early).expect("seek back");
    assert_same_facts(&runtime_facts(&mut emu), &want_early, "rewound");
    emu.ttd_seek(late).expect("seek forward");
    assert_same_facts(&runtime_facts(&mut emu), &want_late, "replayed");
}

type Fingerprint = (u64, u64, RuntimeFacts, (Vec<(String, u64)>, Vec<u8>));

/// Everything a refused seek must leave alone.
fn machine_fingerprint(emu: &mut Emulator) -> Fingerprint {
    let facts = runtime_facts(emu);
    (emu.inst_count, emu.pc, facts, state_of(emu))
}

/// A seek that cannot be honoured leaves the machine where it was. This one
/// cannot because the recorder holds a snapshot the emulator did not record
/// (no VFS, stdin, clocks, exit state or page map behind it), and restoring
/// it would fabricate those from the later machine.
#[test]
fn a_snapshot_with_no_runtime_state_is_refused_before_anything_moves() {
    let mut emu = build(600, 100);
    let _ = emu.run();
    let behind_its_back = emu.inst_count + 7;
    let registers = emu.register_state();
    emu.ttd
        .record_step_with_memory(behind_its_back, registers, 0, Vec::new(), Vec::new());
    let before = machine_fingerprint(&mut emu);

    let error = emu
        .ttd_seek(behind_its_back)
        .expect_err("seek restored a snapshot with no runtime state");
    assert!(
        error.to_string().contains("no emulator runtime state"),
        "{error:#}"
    );
    assert_eq!(
        before,
        machine_fingerprint(&mut emu),
        "a refused seek moved the machine"
    );
}

/// With no history at all, or none that reaches back to the target, the seek
/// is refused and the machine is where it was.
#[test]
fn a_seek_before_the_retained_history_is_refused_before_anything_moves() {
    // No snapshots at all.
    let mut emu = build(300, 0);
    let _ = emu.run();
    let before = machine_fingerprint(&mut emu);
    let error = emu.ttd_seek(100).expect_err("seek with no history");
    assert!(error.to_string().contains("No TTD snapshot"), "{error:#}");
    assert_eq!(before, machine_fingerprint(&mut emu));

    // History that the recorder's bound has evicted from the front.
    let mut emu = build(2000, 50);
    emu.ttd = fission_ttd::TTDRecorder::with_max_snapshots(4);
    emu.ttd.start_recording();
    let _ = emu.run();
    let (oldest, newest) = emu.ttd.step_range().expect("retained history");
    assert!(
        oldest > 0,
        "nothing was evicted; the fixture proves nothing"
    );
    let before = machine_fingerprint(&mut emu);
    let error = emu
        .ttd_seek(oldest - 1)
        .expect_err("seek before the oldest retained snapshot");
    assert!(
        error
            .to_string()
            .contains(&format!("oldest retained: {oldest}")),
        "{error:#}"
    );
    assert_eq!(before, machine_fingerprint(&mut emu));
    // The newest end of the retained history is still reachable.
    emu.ttd_seek(newest).expect("seek within history");
}

/// A recomputation that stops short -- here on an expired deadline, between
/// sparse snapshots -- must leave the recording interval and the instruction
/// budget as they were, so the session keeps recording afterwards.
#[test]
fn a_failed_recomputation_keeps_the_recording_interval() {
    let mut emu = build(600, 100);
    let _ = emu.run();
    let snapshots_before = emu.ttd.snapshot_count();
    emu.deadline = Some(std::time::Instant::now() - std::time::Duration::from_secs(1));
    let error = emu
        .ttd_seek(250)
        .expect_err("expired seek reported success");
    assert!(error.downcast_ref::<TtdSeekIncomplete>().is_some());
    assert_eq!(emu.ttd_snapshot_interval, 100);
    assert_eq!(emu.max_inst, Some(600));
    assert_eq!(
        emu.ttd.snapshot_count(),
        snapshots_before,
        "the paused recomputation appended snapshots to the timeline"
    );

    // Recording is live again: running on records.
    emu.deadline = None;
    emu.max_inst = Some(1200);
    let _ = emu.run();
    assert!(
        emu.ttd.snapshot_count() > snapshots_before,
        "recording did not resume after the failed seek"
    );
}

/// An allocation after the snapshot is rewound with the rest: the replayed
/// `malloc` returns the pointer the straight run got. Rewinding `brk` and
/// leaving the allocator's cursor where the later machine had it handed the
/// replay another address, and the seek still reported success.
#[test]
fn a_replayed_allocation_returns_the_straight_runs_pointer() {
    let mut traveler = build_at(&printf_fixture(), 300, 50);
    let _ = traveler.run();
    assert_eq!(traveler.inst_count, 300);
    let first = traveler
        .heap_alloc(64)
        .expect("allocate after the snapshot");
    traveler.max_inst = Some(700);
    traveler.halt_requested = false;
    let _ = traveler.run();
    let later = traveler.heap_alloc(64).expect("allocate later");
    assert_ne!(first, later);

    traveler.ttd_seek(300).expect("seek back");
    assert_eq!(
        traveler.heap_alloc(64).expect("allocate again"),
        first,
        "the replayed allocation got another pointer than the straight run"
    );
}

const SMC_BASE: u64 = 0x6000_0000;

/// ```text
///         mov  ecx, 3
/// loop:   mov  eax, 1          ; the immediate is patched to 2 below
///         add  ebx, eax
///         dec  ecx
///         jnz  loop
///         mov  byte [loop+1], 2
///         mov  ecx, 3
///         jmp  loop
/// ```
/// The first three passes add 1 to `ebx`, every later pass adds 2. The patch
/// invalidates the blocks on its page as it is written, so once the program
/// is running the patched loop, the block cache holds the loop decoded from
/// the *patched* bytes and nothing invalidates it again.
const SMC_LOOP: [u8; 31] = [
    0xb9, 0x03, 0x00, 0x00, 0x00, // mov ecx, 3
    0xb8, 0x01, 0x00, 0x00, 0x00, // loop: mov eax, 1
    0x01, 0xc3, // add ebx, eax
    0xff, 0xc9, // dec ecx
    0x75, 0xf5, // jnz loop
    0xc6, 0x04, 0x25, 0x06, 0x00, 0x00, 0x60, 0x02, // mov byte [loop+1], 2
    0xb9, 0x03, 0x00, 0x00, 0x00, // mov ecx, 3
    0xeb, 0xe6, // jmp loop
];
const SMC_LOOP_HEAD: u64 = SMC_BASE + 5;

fn smc_emulator(max_inst: u64, ttd_interval: u64) -> Emulator {
    use fission_emulator::pcode::page_map::prot;
    let mut emu = build_at(&printf_fixture(), max_inst, ttd_interval);
    emu.state
        .page_map
        .map_region(SMC_BASE, 0x1000, prot::RWX, true);
    let ram = emu.state.ram_space();
    emu.state
        .write_space(ram, SMC_BASE, &SMC_LOOP)
        .expect("write the loop");
    emu.pc = SMC_BASE;
    emu.write_register_u64("RBX", 0).expect("clear ebx");
    emu.block_cache.flush_all();
    emu
}

/// Rewind over self-modifying code. The rewind puts the old bytes back with a
/// plain memory write, which does not tell the block cache; the replay then
/// ran the cached loop, decoded from the *patched* bytes, in the passes that
/// should run the original (it added 2 where the straight run added 1). A
/// replay long enough to reach the cache, not the short-budget decode path,
/// shows it in `ebx`.
#[test]
fn a_rewind_over_self_modifying_code_replays_the_old_code() {
    // Only the launch snapshot: the seek restores step 0 and recomputes.
    // Step 100 is mid-way through a pass that follows a patch, with the
    // patched loop cached (the premise below checks it).
    let mut traveler = smc_emulator(100, u64::MAX);
    traveler.record_ttd_snapshot();
    let _ = traveler.run();
    assert_eq!(traveler.inst_count, 100);
    assert!(
        traveler.block_cache.contains(SMC_LOOP_HEAD),
        "premise: the patched loop is cached when the rewind happens"
    );

    traveler.ttd_seek(60).expect("seek back");
    let mut reference = smc_emulator(60, 0);
    let _ = reference.run();
    assert_eq!(
        traveler.read_register_u64("RBX").unwrap(),
        reference.read_register_u64("RBX").unwrap(),
        "the replay ran a block decoded from the patched bytes"
    );
    assert_eq!(full_state(&mut traveler), full_state(&mut reference));
}

/// Taking a second snapshot at a step that already has one used to replace
/// it with one holding no memory writes: the writes the first recorded were
/// lost, and a rewind across them left them in memory.
#[test]
fn a_second_snapshot_at_one_step_keeps_the_first_ones_writes() {
    let mut traveler = build_at(&printf_fixture(), 1000, 50);
    let _ = traveler.run();
    assert_eq!(traveler.inst_count, 1000);
    // The run loop recorded step 1000; a debugger records it again.
    traveler.record_ttd_snapshot();

    traveler.ttd_seek(500).expect("seek back across step 1000");
    let mut reference = build_at(&printf_fixture(), 500, 0);
    let _ = reference.run();
    let got = full_state(&mut traveler);
    let want = full_state(&mut reference);
    assert_eq!(
        got.ram, want.ram,
        "writes recorded before step 1000 were lost"
    );
}

/// The machine a seek to the halted step returns is the halted machine the
/// unbounded run left, whichever way the seek got there: from a fresh
/// recorder (a forward run bounded by the seek's budget), by restoring the
/// halt snapshot after a rewind, and from a debugger that single-stepped onto
/// the halting instruction.
#[test]
fn every_path_to_the_halted_step_gives_the_one_halted_machine() {
    let mut traveler = build_at(&printf_fixture(), 3_000_000, 50);
    let _ = traveler.run();
    let end = traveler.inst_count;
    assert!(traveler.halt_requested);
    let finished = runtime_facts(&mut traveler);
    let halted_pc = traveler.pc;

    // (a) a fresh recorder seeking forward to the end: no recorded future, so
    // it runs, bounded by a budget that stops it at the halting instruction.
    let mut fresh = build_at(&printf_fixture(), 3_000_000, 50);
    let fresh_outcome = fresh.ttd_seek(end).expect("forward seek to the end");
    assert!(
        matches!(
            fresh_outcome,
            RunOutcome::ProcessExited | RunOutcome::Halted
        ),
        "the forward seek to the halt reports the halt: {fresh_outcome:?}"
    );
    assert_eq!(fresh.inst_count, end);
    assert_eq!(fresh.pc, halted_pc, "the halt's program counter");
    assert_same_facts(
        &runtime_facts(&mut fresh),
        &finished,
        "fresh recorder seeking to the end",
    );

    // The halted machine seeking to where it already is: still the halt.
    assert_eq!(
        traveler.ttd_seek(end).expect("seek to where it is"),
        fresh_outcome,
        "a live halted machine seeking to its own step reports the halt"
    );
    assert_same_facts(&runtime_facts(&mut traveler), &finished, "live, same step");

    // (c) the machine that ran, rewound and sought forward again, answers as
    // the fresh recorder does.
    traveler.ttd_seek(2000).expect("seek back");
    let restored_outcome = traveler.ttd_seek(end).expect("seek to the end");
    assert_eq!(
        restored_outcome, fresh_outcome,
        "restoring the halt reports the halt as the forward seek does (a \
         Stepped outcome lets a debugger resume the halted process)"
    );
    assert_same_facts(
        &runtime_facts(&mut traveler),
        &finished,
        "restored halt snapshot",
    );

    // (b) a debugger stepping one instruction at a time onto the halt: the
    // instruction budget is lifted so the step is the last instruction.
    let mut stepper = build_at(&printf_fixture(), end - 1, 50);
    let _ = stepper.run();
    assert_eq!(stepper.inst_count, end - 1);
    assert!(!stepper.halt_requested, "one instruction short of the halt");
    stepper.max_inst = None;
    stepper.step_instruction().expect("step onto the halt");
    assert!(stepper.halt_requested);
    assert_eq!(stepper.inst_count, end);
    assert_eq!(stepper.pc, halted_pc, "single-step halt program counter");
    assert_same_facts(
        &runtime_facts(&mut stepper),
        &finished,
        "single-stepped onto the halt",
    );
    // And what the step recorded does not serve a later seek a different
    // machine.
    stepper.ttd_seek(2000).expect("seek back");
    stepper.ttd_seek(end).expect("seek to the end");
    assert_same_facts(
        &runtime_facts(&mut stepper),
        &finished,
        "seek to the end after a single-stepped halt",
    );
}

fn build_pe(max_inst: u64, ttd_interval: u64) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/win_x64_exit.exe");
    let binary = LoadedBinary::from_file(&path).expect("load");
    let mut state = MachineState::new();
    let info = fission_emulator::os::windows::loader::load_pe(&mut state, &binary).expect("pe");
    let load_spec = binary.load_spec().expect("spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("sleigh");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(WindowsEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(max_inst))
        .with_ttd(ttd_interval);
    emu.apply_windows_image(info).expect("image");
    emu
}

/// An exit the OS layer performs (`ExitProcess`) retires no instruction and
/// leaves the program counter on the stub, so an interval snapshot taken at
/// that step is the machine before the exit. The answer to a seek to that
/// step must not depend on whether an interval boundary fell there.
#[test]
fn an_hle_exit_is_restored_whatever_the_interval_alignment() {
    let mut probe = build_pe(5_000, 1);
    probe.run().expect("run");
    let end = probe.inst_count;
    assert!(probe.halt_requested && probe.exit_code.is_some());
    let reference = (full_state(&mut probe), probe.exit_code, probe.pc);

    // 1: a snapshot at every step; `end`: one lands exactly on the exit;
    // `end + 1000`: none does, only the halt's own.
    for interval in [1, end, end + 1000] {
        let mut emu = build_pe(5_000, interval);
        emu.record_ttd_snapshot(); // the machine at step 0, as a debugger does
        emu.run().expect("run");
        assert_eq!(emu.inst_count, end, "interval {interval}");
        let was = (full_state(&mut emu), emu.exit_code, emu.pc);
        assert_eq!(was, reference, "interval {interval}: the run itself");
        // Seeking to where the halted machine already is leaves it halted
        // and says so.
        assert_eq!(
            emu.ttd_seek(end).expect("seek to where it is"),
            RunOutcome::ProcessExited,
            "interval {interval}: live halted machine"
        );

        emu.ttd_seek(0).expect("seek back");
        assert!(!emu.halt_requested, "step 0 is before the exit");
        emu.ttd_seek(end).expect("seek to the exit");
        assert_eq!(emu.inst_count, end);
        assert!(
            emu.halt_requested && emu.exit_code.is_some(),
            "interval {interval}: restored the machine before the exit \
             (halt {}, exit code {:?})",
            emu.halt_requested,
            emu.exit_code
        );
        let got = (full_state(&mut emu), emu.exit_code, emu.pc);
        assert_eq!(got, reference, "interval {interval}: restored halt");

        // A fresh recorder seeking forward (a run bounded by the seek's
        // budget, which stops on the stub before dispatching it) has the same
        // machine as the straight run.
        let mut fresh = build_pe(5_000, interval);
        let outcome = fresh.ttd_seek(end).expect("forward seek to the exit");
        assert_eq!(outcome, RunOutcome::ProcessExited, "interval {interval}");
        assert_eq!(fresh.inst_count, end);
        assert!(
            fresh.halt_requested && fresh.exit_code.is_some(),
            "interval {interval}: fresh forward seek stopped before the exit \
             (halt {}, exit code {:?})",
            fresh.halt_requested,
            fresh.exit_code
        );
        let got = (full_state(&mut fresh), fresh.exit_code, fresh.pc);
        assert_eq!(got, reference, "interval {interval}: fresh forward seek");

        // A seek that lands on the halt says so, as the run did: reported
        // as stepped, a debugger would resume the halted process.
        emu.ttd_seek(0).expect("seek back again");
        let outcome = emu.ttd_seek(end).expect("restore the halt");
        assert_eq!(
            outcome,
            RunOutcome::ProcessExited,
            "interval {interval}: restored halt"
        );

        // With the halt snapshot gone (evicted) the replay reaches the stub
        // and an unbounded run goes on to dispatch it: the seek must not
        // answer with the machine before the exit.
        let dropped = emu.ttd.truncate_after(end - 1);
        assert!(dropped >= 1, "interval {interval}: no snapshot at the halt");
        emu.ttd_seek(0).expect("seek back to replay from");
        let has_recorded_future = emu
            .ttd
            .snapshots()
            .iter()
            .any(|s| s.step_index > 0 && s.step_index <= end);
        let result = emu.ttd_seek(end);
        if has_recorded_future {
            // A replay from a retained snapshot that ends in the halt: no
            // snapshot holds the halted machine, so it is refused.
            let error = result.expect_err("a replayed halt has no snapshot to answer from");
            match error.downcast_ref::<TtdSeekRefused>() {
                Some(TtdSeekRefused::HaltedAtTarget { step, .. }) => assert_eq!(*step, end),
                other => panic!("interval {interval}: expected HaltedAtTarget, got {other:?}"),
            }
        } else {
            // Nothing recorded ahead of step 0: a forward run from the
            // machine, which must be the machine the straight run has.
            assert_eq!(
                result.expect("forward run from step 0"),
                RunOutcome::ProcessExited,
                "interval {interval}"
            );
            let got = (full_state(&mut emu), emu.exit_code, emu.pc);
            assert_eq!(got, reference, "interval {interval}: forward from step 0");
        }
    }

    // The same, replayed from a snapshot one instruction before the exit (the
    // fixture is one translation block, so the run loop records none inside
    // it; a debugger stepping to it does): with the halt snapshot evicted, the
    // replay stops on the stub and an unbounded run dispatches it, so the
    // seek is refused as a replayed halt, not answered with the pre-exit
    // machine.
    let mut stepped = build_pe(5_000, 1);
    stepped.record_ttd_snapshot();
    while stepped.inst_count < end - 1 {
        stepped.step_instruction().expect("step");
    }
    stepped.record_ttd_snapshot();
    stepped.run().expect("run to the exit");
    assert_eq!(stepped.inst_count, end);
    assert!(stepped.halt_requested);
    assert!(stepped.ttd.truncate_after(end - 1) >= 1, "the halt's own");
    stepped.ttd_seek(0).expect("seek back");
    let error = stepped
        .ttd_seek(end)
        .expect_err("a replayed halt has no snapshot to answer from");
    match error.downcast_ref::<TtdSeekRefused>() {
        Some(TtdSeekRefused::HaltedAtTarget { step, .. }) => assert_eq!(*step, end),
        other => panic!("expected HaltedAtTarget, got {other:?}"),
    }
}

/// A straight run stops where the guest halts. A target past that step has no
/// machine, and executing on from the halted machine runs code the program
/// never reached: refused, typed, with nothing moved.
#[test]
fn a_seek_past_the_exit_is_refused_and_moves_nothing() {
    let refused = |emu: &mut Emulator, target: u64| {
        let error = emu.ttd_seek(target).expect_err("past the exit");
        match error.downcast_ref::<TtdSeekRefused>() {
            Some(TtdSeekRefused::BeyondProgramExit {
                halt_step,
                target_step,
            }) => (*halt_step, *target_step),
            other => panic!("expected BeyondProgramExit, got {other:?}: {error:#}"),
        }
    };
    let mut traveler = build_at(&printf_fixture(), 3_000_000, 50);
    let _ = traveler.run();
    let end = traveler.inst_count;
    assert!(traveler.halt_requested);
    let finished = runtime_facts(&mut traveler);

    // The halted machine itself, moving forward.
    assert_eq!(refused(&mut traveler, end + 10), (end, end + 10));
    assert_eq!(traveler.inst_count, end);
    assert_same_facts(&runtime_facts(&mut traveler), &finished, "live, refused");

    // From an earlier step, with the halt snapshot as the nearest one.
    traveler.ttd_seek(2000).expect("seek back");
    let before = runtime_facts(&mut traveler);
    assert_eq!(refused(&mut traveler, end + 10), (end, end + 10));
    assert_eq!(traveler.inst_count, 2000, "a refused seek moves nothing");
    assert_same_facts(
        &runtime_facts(&mut traveler),
        &before,
        "restored path, refused",
    );
    // The step the guest halted at is still reachable.
    traveler.ttd_seek(end).expect("seek to the exit itself");
    assert_same_facts(&runtime_facts(&mut traveler), &finished, "the exit itself");
}

/// The machine a run that stops after `steps` instructions has: a guest that
/// raises a signal, run straight.
fn straight_guest_facts(steps: u64, handler: bool) -> RuntimeFacts {
    use crate::signal_delivery_point::build_guest;
    let mut emu = build_guest(steps, 0, handler);
    let _ = emu.run();
    runtime_facts(&mut emu)
}

fn refused_beyond_exit(emu: &mut Emulator, target: u64, halt: u64) {
    let error = emu
        .ttd_seek(target)
        .expect_err("the program does not run that far");
    match error.downcast_ref::<TtdSeekRefused>() {
        Some(TtdSeekRefused::BeyondProgramExit { halt_step, .. }) => {
            assert_eq!(*halt_step, halt)
        }
        other => panic!("expected BeyondProgramExit, got {other:?}: {error:#}"),
    }
}

/// A guest `kill(getpid(), SIGTERM)` is delivered at the instruction after
/// the syscall on every path, so every seek returns the one machine a
/// straight run has. The old behaviour delivered at the end of the block the
/// syscall sat in, which moves with how the run was cut: a single-stepped
/// recording halted mid-block and wrote a halt snapshot a later seek returned
/// as `Ok(ProcessExited)` while the straight run was still alive there, and a
/// refused seek left the signal pending for a later run to deliver one block
/// late. The sequence is the one that produced a false `Ok`: seek into the
/// raising block, forward past the exit, back to 0, forward past the exit
/// again, then to the exit itself.
#[test]
fn a_guest_signal_gives_one_machine_on_every_seek_path() {
    use crate::signal_delivery_point::{AFTER_KILL, build_guest};
    let mut probe = build_guest(4096, 0, false);
    let _ = probe.run();
    let k = probe.inst_count;
    assert_eq!(
        probe.exit_signal,
        Some(fission_emulator::os::linux::signal::sig::SIGTERM)
    );
    assert_eq!(probe.pc, AFTER_KILL);
    let want_before = straight_guest_facts(k - 1, false);
    let want_end = runtime_facts(&mut probe);

    // Recorded by an unbounded run, an interval that falls inside the block.
    let mut emu = build_guest(4096, 5, false);
    emu.record_ttd_snapshot();
    let _ = emu.run();
    assert_eq!(
        emu.inst_count, k,
        "the recording run halts where the straight run does"
    );
    assert_same_facts(&runtime_facts(&mut emu), &want_end, "the recording run");

    emu.ttd_seek(k - 1)
        .expect("the instruction before the kill");
    assert_same_facts(&runtime_facts(&mut emu), &want_before, "k - 1");
    assert_eq!(
        emu.ttd_seek(k).expect("the kill's own step"),
        RunOutcome::ProcessExited
    );
    assert_same_facts(&runtime_facts(&mut emu), &want_end, "k");
    refused_beyond_exit(&mut emu, k + 100, k);
    emu.ttd_seek(0).expect("back to the start");
    assert_same_facts(
        &runtime_facts(&mut emu),
        &straight_guest_facts(0, false),
        "0",
    );
    refused_beyond_exit(&mut emu, k + 37, k);
    assert_eq!(
        emu.ttd_seek(k).expect("the exit again"),
        RunOutcome::ProcessExited
    );
    assert_same_facts(&runtime_facts(&mut emu), &want_end, "k, again");

    // A fresh recorder seeking forward into the block, then past it.
    let mut fresh = build_guest(4096, 5, false);
    fresh.record_ttd_snapshot();
    fresh.ttd_seek(k - 1).expect("forward to k - 1");
    assert_same_facts(&runtime_facts(&mut fresh), &want_before, "fresh, k - 1");
    assert_eq!(
        fresh.ttd_seek(k).expect("forward to the kill"),
        RunOutcome::ProcessExited
    );
    assert_same_facts(&runtime_facts(&mut fresh), &want_end, "fresh, k");
    refused_beyond_exit(&mut fresh, k + 100, k);
    fresh.ttd_seek(0).expect("back");
    assert_eq!(
        fresh.ttd_seek(k).expect("on to the exit"),
        RunOutcome::ProcessExited
    );
    assert_same_facts(
        &runtime_facts(&mut fresh),
        &want_end,
        "fresh, back and forth",
    );

    // Recorded the way a debugger moves: a step at a time, a snapshot after
    // each. Its halt is the same step and the same machine.
    let mut stepped = build_guest(4096, 1, false);
    stepped.record_ttd_snapshot();
    loop {
        let outcome = stepped.step_instruction().expect("step");
        if outcome == RunOutcome::ProcessExited {
            break;
        }
        stepped.record_ttd_snapshot();
    }
    assert_eq!(
        stepped.inst_count, k,
        "a stepped recording halts at the same step"
    );
    assert_same_facts(&runtime_facts(&mut stepped), &want_end, "the stepped run");
    stepped.ttd_seek(0).expect("back");
    assert_eq!(
        stepped.ttd_seek(k).expect("to the halt"),
        RunOutcome::ProcessExited
    );
    assert_same_facts(&runtime_facts(&mut stepped), &want_end, "stepped, k");
    stepped.ttd_seek(k - 1).expect("one before");
    assert_same_facts(&runtime_facts(&mut stepped), &want_before, "stepped, k - 1");
}

/// The same for a signal with a handler: every seek lands on the machine a
/// straight run has, including the step the handler is entered at.
#[test]
fn a_guest_signal_handler_entry_is_the_same_machine_on_every_seek_path() {
    use crate::signal_delivery_point::{HANDLER, build_guest};
    let mut probe = build_guest(4096, 0, true);
    probe.set_breakpoint(HANDLER);
    let _ = probe.resume().expect("run to the handler");
    let k = probe.inst_count;
    assert_eq!(probe.pc, HANDLER);

    let mut emu = build_guest(4096, 5, true);
    emu.record_ttd_snapshot();
    let _ = emu.run();
    let end = emu.inst_count;
    assert!(end > k, "the handler runs on to its exit");

    for target in [k - 1, k, k + 1, end, 0, k, end - 1, k] {
        emu.ttd_seek(target).expect("seek");
        assert_same_facts(
            &runtime_facts(&mut emu),
            &straight_guest_facts(target, true),
            &format!("recorded, step {target}"),
        );
    }
    let mut fresh = build_guest(4096, 5, true);
    for target in [k - 1, k, k + 1, end] {
        fresh.ttd_seek(target).expect("forward seek");
        assert_same_facts(
            &runtime_facts(&mut fresh),
            &straight_guest_facts(target, true),
            &format!("fresh, step {target}"),
        );
    }
}

/// An OS layer whose `loop` stub hands control straight back to itself, so a
/// seek that settles a call on it never finishes unless something bounds it.
struct StubChainEnv {
    inner: LinuxEnv,
    stub: u64,
    /// Dispatches left that jump back onto the stub; after them, to `exit_to`.
    hops_left: std::sync::atomic::AtomicU64,
    exit_to: u64,
    /// A signal the stub raises when its chain ends (0: none).
    raise: i32,
    /// Whether the first dispatch makes the run's deadline expire now (a
    /// deterministic stand-in for a deadline or Ctrl+C that fires at the
    /// target: the run loop sees it before it dispatches or delivers).
    expire_deadline: bool,
}

impl fission_emulator::os::env::OsEnvironment for StubChainEnv {
    fn patch_imports(&self, state: &mut MachineState, binary: &LoadedBinary) -> anyhow::Result<()> {
        self.inner.patch_imports(state, binary)
    }
    fn resolve_stub(&self, binary: &LoadedBinary, addr: u64) -> Option<String> {
        if addr == self.stub {
            return Some("chain".into());
        }
        self.inner.resolve_stub(binary, addr)
    }
    fn magic_range(&self) -> (u64, u64) {
        self.inner.magic_range()
    }
    fn dispatch_hle(
        &self,
        emu: &mut Emulator,
        func_name: &str,
    ) -> anyhow::Result<fission_emulator::os::env::HleResult> {
        use fission_emulator::os::env::HleResult;
        use std::sync::atomic::Ordering;
        if func_name != "chain" {
            return self.inner.dispatch_hle(emu, func_name);
        }
        if self.expire_deadline {
            emu.set_deadline(Some(std::time::Instant::now()));
        }
        let left = self.hops_left.load(Ordering::Relaxed);
        if left == 0 {
            if self.raise != 0 {
                emu.raise_signal(self.raise);
            }
            return Ok(HleResult::JumpTo(self.exit_to));
        }
        self.hops_left.store(left - 1, Ordering::Relaxed);
        Ok(HleResult::JumpTo(self.stub))
    }
    fn delivers_fault_signals(&self) -> bool {
        self.inner.delivers_fault_signals()
    }
    fn dispatch_userop(
        &self,
        emu: &mut Emulator,
        name: &str,
        inputs: &[u64],
        output_size: u32,
    ) -> anyhow::Result<fission_emulator::os::env::HleResult> {
        self.inner.dispatch_userop(emu, name, inputs, output_size)
    }
    fn capture_concolic_state(
        &self,
    ) -> anyhow::Result<Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>> {
        self.inner.capture_concolic_state()
    }
    fn concolic_state_bytes(&self, s: &(dyn std::any::Any + Send + Sync)) -> usize {
        self.inner.concolic_state_bytes(s)
    }
    fn describe_concolic_state(&self, s: &(dyn std::any::Any + Send + Sync)) -> String {
        self.inner.describe_concolic_state(s)
    }
    fn restore_concolic_state(
        &self,
        s: Option<&(dyn std::any::Any + Send + Sync)>,
    ) -> anyhow::Result<()> {
        self.inner.restore_concolic_state(s)
    }
}

fn build_with_chain(hops: u64, raise: i32, exit_to: u64) -> (Emulator, u64) {
    build_with_chain_deadline(hops, raise, exit_to, false)
}

fn build_with_chain_deadline(
    hops: u64,
    raise: i32,
    exit_to: u64,
    expire_deadline: bool,
) -> (Emulator, u64) {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_static_printf_malloc.elf");
    let binary = LoadedBinary::from_file(&path).expect("load");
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
    let stub = 0xFFFF_FFF0_0000_0100u64;
    let env = StubChainEnv {
        inner: LinuxEnv::new(),
        stub,
        hops_left: std::sync::atomic::AtomicU64::new(hops),
        exit_to,
        raise,
        expire_deadline,
    };
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env))
        .expect("emulator")
        .with_max_inst(Some(300))
        .with_ttd(50);
    emu.apply_linux_image(info).expect("image");
    (emu, stub)
}

/// A seek whose budget is spent settles the HLE stub it stands on. A stub
/// that hands control to a stub for ever never settles; the seek used to
/// spin until the deadline (for ever with none). Bounded and refused, typed,
/// and a short chain still settles.
#[test]
fn a_seek_over_an_endless_stub_chain_is_refused_not_spun() {
    // Negative: endless. The deadline only keeps a regression from hanging.
    let (mut emu, stub) = build_with_chain(u64::MAX, 0, 0);
    let _ = emu.run();
    assert_eq!(emu.inst_count, 300);
    emu.pc = stub;
    emu.set_deadline(Some(
        std::time::Instant::now() + std::time::Duration::from_secs(20),
    ));
    let error = emu.ttd_seek(300).expect_err("the call never settles");
    match error.downcast_ref::<TtdSeekRefused>() {
        Some(TtdSeekRefused::HleSettleUnbounded {
            step, dispatches, ..
        }) => {
            assert_eq!(*step, 300);
            assert_eq!(
                *dispatches,
                fission_emulator::core::SEEK_SETTLE_DISPATCH_LIMIT
            );
        }
        other => panic!("expected HleSettleUnbounded, got {other:?}: {error:#}"),
    }

    // Positive control: a chain well under the bound settles and the seek
    // answers with the machine after it.
    let (mut short, stub) = build_with_chain(100, 0, 0);
    let _ = short.run();
    short.pc = stub;
    short.set_deadline(Some(
        std::time::Instant::now() + std::time::Duration::from_secs(20),
    ));
    short.ttd_seek(300).expect("a short chain settles");
    assert_eq!(short.inst_count, 300);
    assert_ne!(short.pc, stub, "the chain was followed to its end");
}

/// A signal made deliverable by a call that retires no instruction (an HLE
/// stub) is delivered before the next instruction, as on return to user
/// mode, not at the end of whatever block runs next. A run from the stub and
/// a seek onto it agree.
#[test]
fn a_signal_raised_by_a_stub_is_delivered_before_the_next_instruction() {
    use fission_emulator::os::linux::signal::sig::SIGTERM;
    let (mut probe, _) = build_with_chain(0, 0, 0);
    let _ = probe.run();
    assert_eq!(probe.inst_count, 300);
    let home = probe.pc;

    let (mut run, stub) = build_with_chain(0, SIGTERM, home);
    let _ = run.run();
    run.pc = stub;
    run.max_inst = Some(1000);
    let outcome = run.resume().expect("run from the stub");
    assert_eq!(outcome, RunOutcome::ProcessExited);
    assert_eq!(run.exit_signal, Some(SIGTERM));
    assert_eq!(
        (run.inst_count, run.pc),
        (300, home),
        "no instruction ran between the stub and the delivery"
    );

    let (mut seek, stub) = build_with_chain(0, SIGTERM, home);
    let _ = seek.run();
    seek.pc = stub;
    assert_eq!(
        seek.ttd_seek(300).expect("seek onto the stub"),
        RunOutcome::ProcessExited
    );
    assert_eq!(seek.exit_signal, Some(SIGTERM));
    assert_eq!((seek.inst_count, seek.pc), (300, home));
}

/// A debugger step onto an HLE stub that raises a signal delivers it before
/// the step stops: the machine a step stops at is the one an unbounded run
/// has at that step (delivered, terminated at the stub's return address), and
/// a seek to that step agrees.
#[test]
fn a_debugger_step_onto_a_stub_delivers_the_signal_it_raised() {
    use fission_emulator::os::linux::signal::sig::SIGTERM;
    let (mut probe, _) = build_with_chain(0, 0, 0);
    let _ = probe.run();
    let home = probe.pc;

    let (mut emu, stub) = build_with_chain(0, SIGTERM, home);
    let _ = emu.run();
    emu.pc = stub;
    emu.max_inst = Some(1000);
    let outcome = emu.step_instruction().expect("step onto the stub");
    assert_eq!(
        outcome,
        RunOutcome::ProcessExited,
        "the step stopped with the signal undelivered"
    );
    assert_eq!(emu.exit_signal, Some(SIGTERM));
    assert_eq!((emu.inst_count, emu.pc), (300, home));
    assert!(emu.signals.peek_deliverable().is_none());
    assert_eq!(
        emu.ttd_seek(300).expect("seek to the step"),
        RunOutcome::ProcessExited
    );
    assert_eq!((emu.inst_count, emu.pc), (300, home));
}

/// A seek to the current step answers with the machine an unbounded run has,
/// which has delivered what is deliverable; it does not return the machine
/// as it sits with a signal pending.
#[test]
fn a_seek_to_the_current_step_delivers_a_pending_signal_first() {
    use fission_emulator::os::linux::signal::sig::SIGTERM;
    let (mut emu, _) = build_with_chain(0, 0, 0);
    let _ = emu.run();
    assert_eq!(emu.inst_count, 300);
    let home = emu.pc;
    assert!(emu.signals.queue(SIGTERM));
    assert_eq!(
        emu.ttd_seek(300).expect("seek"),
        RunOutcome::ProcessExited,
        "the early return answered with the signal still pending"
    );
    assert_eq!(emu.exit_signal, Some(SIGTERM));
    assert_eq!((emu.inst_count, emu.pc), (300, home));
}

/// A deadline (or Ctrl+C) that fires exactly at the target is checked before
/// the run loop dispatches a stub or delivers a signal, so it can end the run
/// at the target with either undone. That is not the machine a straight run
/// has there; the seek is incomplete. With the machine settled it is still a
/// completed seek.
#[test]
fn a_deadline_that_expires_at_the_target_is_ok_only_for_a_settled_machine() {
    use fission_emulator::os::linux::signal::sig::SIGTERM;
    let (mut probe, _) = build_with_chain(0, 0, 0);
    let _ = probe.run();
    let home = probe.pc;

    let reached = |emu: &mut Emulator, stub: u64, target: u64| {
        let _ = emu.run();
        emu.pc = stub;
        emu.ttd_seek(target)
    };

    // A stub still to be dispatched: the first dispatch jumps back onto the
    // stub and the deadline fires before the second.
    let (mut emu, stub) = build_with_chain_deadline(1, 0, home, true);
    let error = reached(&mut emu, stub, 300).expect_err("a stub is left undispatched");
    let incomplete = error
        .downcast_ref::<TtdSeekIncomplete>()
        .unwrap_or_else(|| panic!("expected TtdSeekIncomplete, got {error:#}"));
    assert_eq!(incomplete.reached_step, 300);
    assert_eq!(incomplete.pc, stub);
    assert_eq!(incomplete.outcome, Some(RunOutcome::Interrupted));

    // A signal still to be delivered: queued by the host, with the deadline
    // already expired when the run starts (a stub that raises one now has it
    // delivered right after its dispatch, before any deadline check).
    let (mut emu, _) = build_with_chain(0, 0, home);
    let _ = emu.run();
    assert!(emu.signals.queue(SIGTERM));
    emu.set_deadline(Some(std::time::Instant::now()));
    let error = emu.ttd_seek(300).expect_err("a signal is left undelivered");
    let incomplete = error
        .downcast_ref::<TtdSeekIncomplete>()
        .unwrap_or_else(|| panic!("expected TtdSeekIncomplete, got {error:#}"));
    assert_eq!((incomplete.reached_step, incomplete.pc), (300, home));
    assert_eq!(incomplete.outcome, Some(RunOutcome::Interrupted));
    assert!(emu.signals.peek_deliverable().is_some());

    // Positive control: the same deadline with nothing left to settle is
    // still a completed seek.
    let (mut emu, stub) = build_with_chain_deadline(0, 0, home, true);
    assert_eq!(
        reached(&mut emu, stub, 300).expect("a settled machine"),
        RunOutcome::Interrupted
    );
    assert_eq!((emu.inst_count, emu.pc), (300, home));
}

/// A guest whose instruction at `CODE` is `jmp [slot]`, the slot holding the
/// address of a magic stub (a PLT `jmp [GOT]` onto an import). That one
/// instruction retires and leaves the program counter on the stub, so the
/// step it ends is a step with an HLE call still to dispatch. The stub hands
/// control back to the nops after the slot, which exit.
fn build_stub_jump_guest(ttd_interval: u64) -> (Emulator, u64, u64) {
    use crate::signal_delivery_point::CODE;
    let stub = 0xFFFF_FFF0_0000_0100u64;
    let slot = CODE + 6;
    let mut program = vec![0xFF, 0x25, 0, 0, 0, 0]; // jmp qword ptr [rip+0]
    program.extend_from_slice(&stub.to_le_bytes());
    program.extend_from_slice(&[0x90, 0x90, 0x90, 0x90]); // nop x4 (CODE + 14)
    program.extend_from_slice(&[0xB8, 0x3C, 0, 0, 0]); // mov eax, 60
    program.extend_from_slice(&[0x31, 0xFF]); // xor edi, edi
    program.extend_from_slice(&[0x0F, 0x05]); // syscall (exit)
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_concolic_branch_sys.elf");
    let mut bytes = std::fs::read(&path).expect("read fixture");
    bytes.splice(0x96..0x96, program.iter().copied());
    for field in [0x60, 0x68] {
        let old = u64::from_le_bytes(bytes[field..field + 8].try_into().unwrap());
        bytes[field..field + 8].copy_from_slice(&(old + program.len() as u64).to_le_bytes());
    }
    let binary = LoadedBinary::from_bytes(bytes, format!("{}-stubjump", path.display())).unwrap();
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
    let env = StubChainEnv {
        inner: LinuxEnv::new(),
        stub,
        hops_left: std::sync::atomic::AtomicU64::new(0),
        exit_to: CODE + 14,
        raise: 0,
        expire_deadline: false,
    };
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env))
        .expect("emulator")
        .with_max_inst(Some(4096));
    if ttd_interval > 0 {
        emu = emu.with_ttd(ttd_interval);
    }
    emu.apply_linux_image(info).expect("image");
    emu.seed_stdin(b"A");
    (emu, stub, slot)
}

/// The forward form of the test below: a seek with nothing recorded past
/// the current step executes anew, and a breakpoint on the stub at the target
/// or a watchpoint the jump tripped still must not end it with the stub
/// undispatched; a second seek to the step answers the same machine.
#[test]
fn a_hit_at_a_step_on_a_stub_does_not_end_a_forward_seek_unsettled() {
    use crate::signal_delivery_point::CODE;
    let (mut probe, stub, slot) = build_stub_jump_guest(0);
    probe.set_breakpoint(CODE);
    let _ = probe.resume().expect("run to the jump");
    let n = probe.inst_count + 1;
    let (mut fresh, _, _) = build_stub_jump_guest(1000);
    fresh.record_ttd_snapshot();
    fresh.ttd_seek(n).expect("reference seek");
    let want = runtime_facts(&mut fresh);

    for arm in ["watchpoint", "breakpoint"] {
        let (mut emu, _, _) = build_stub_jump_guest(1000);
        emu.record_ttd_snapshot();
        match arm {
            "watchpoint" => emu.set_watchpoint(slot, 8, true, false),
            _ => emu.set_breakpoint(stub),
        }
        for attempt in ["first", "second"] {
            let outcome = emu
                .ttd_seek(n)
                .unwrap_or_else(|e| panic!("{arm}, {attempt} seek: {e:#}"));
            assert_eq!(
                (emu.inst_count, emu.pc),
                (n, CODE + 14),
                "{arm}, {attempt} seek ({outcome:?}) answered with the stub undispatched"
            );
            assert_eq!(outcome, RunOutcome::Stepped, "{arm}, {attempt} seek");
            assert_same_facts(
                &runtime_facts(&mut emu),
                &want,
                &format!("{arm}, {attempt} seek"),
            );
        }
    }
}

/// A step that ends on an HLE stub is answered with the machine after the
/// stub, whatever stopped the run there. A watchpoint the jumping instruction
/// tripped, or a breakpoint on the stub, used to end the seek at the step with
/// the call undispatched: `Ok(HitWatchpoint)` with the program counter on the
/// stub, and then a second seek to the same step settled it and answered
/// `Ok(Stepped)` with another machine.
#[test]
fn a_hit_at_a_step_on_a_stub_does_not_end_the_seek_unsettled() {
    use crate::signal_delivery_point::CODE;
    let (mut probe, stub, slot) = build_stub_jump_guest(0);
    probe.set_breakpoint(CODE);
    let _ = probe.resume().expect("run to the jump");
    let n = probe.inst_count + 1;
    // The reference: a fresh recorder seeking forward with nothing armed.
    // The only snapshot is the one at step 0, so none sits on the step: the
    // seek has to replay forward onto the stub and cannot restore a settled one.
    let interval = 1000;
    let (mut fresh, _, _) = build_stub_jump_guest(interval);
    fresh.record_ttd_snapshot();
    fresh.ttd_seek(n).expect("reference seek");
    assert_eq!((fresh.inst_count, fresh.pc), (n, CODE + 14));
    let want = runtime_facts(&mut fresh);

    for arm in ["watchpoint", "breakpoint"] {
        let (mut emu, _, _) = build_stub_jump_guest(interval);
        emu.record_ttd_snapshot();
        let _ = emu.run();
        assert!(emu.inst_count > n + 3, "the guest runs past step {n}");
        match arm {
            "watchpoint" => emu.set_watchpoint(slot, 8, true, false),
            _ => emu.set_breakpoint(stub),
        }
        for attempt in ["first", "second"] {
            let outcome = emu
                .ttd_seek(n)
                .unwrap_or_else(|e| panic!("{arm}, {attempt} seek: {e:#}"));
            assert_eq!(
                (emu.inst_count, emu.pc),
                (n, CODE + 14),
                "{arm}, {attempt} seek ({outcome:?}) answered with the stub undispatched"
            );
            assert_eq!(outcome, RunOutcome::Stepped, "{arm}, {attempt} seek");
            assert_same_facts(
                &runtime_facts(&mut emu),
                &want,
                &format!("{arm}, {attempt} seek"),
            );
            if arm == "watchpoint" && attempt == "first" {
                // The debugger still learns the read happened.
                let hit = emu.last_watch_hit().expect("the hit stays reported");
                assert_eq!((hit.address, hit.pc), (slot, CODE));
            }
        }
    }
}
