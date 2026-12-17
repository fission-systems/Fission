//! Reverse-continue: from a stop, run backwards to the last write to a
//! watched range.
//!
//! The oracle is the machine itself. A forward run with the same watch armed
//! lists every write and its step, so "the last write before step N" is known
//! without trusting the search; a second forward run stopped at that step is
//! the machine the search has to land on. The search replays parts of the
//! recording to find the write, and those replays must leave nothing behind:
//! the landed machine (or, with no write, the machine it started from) is
//! compared register by register, frame by frame and byte by byte, guest
//! output included.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome, WatchHit};
use fission_emulator::os::LinuxEnv;
use fission_emulator::reverse::{ReverseContinueRefused, ReverseOutcome};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const GP: [&str; 16] = [
    "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP", "R8", "R9", "R10", "R11", "R12", "R13",
    "R14", "R15",
];

/// Snapshot interval of the recording emulators: small, so the fixture's run
/// spans many snapshots and a write can sit several of them back.
const INTERVAL: u64 = 64;

/// `x64_static_printf_malloc.elf`: a statically linked program that prints
/// through `printf` (so it has guest stdout), with its C runtime's start-up
/// and exit run as guest code. `interval` 0 records nothing.
fn launch(interval: u64) -> Emulator {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_static_printf_malloc.elf");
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
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(1_000_000));
    emu.set_host_stdout_echo(false);
    emu.apply_linux_image(info).expect("image");
    if interval > 0 {
        emu = emu.with_ttd(interval);
        emu.record_ttd_snapshot();
    }
    emu
}

/// Everything a reader of a stopped machine can see, for comparing two
/// machines that must be the same.
#[derive(Debug, PartialEq, Eq)]
struct Machine {
    pc: u64,
    step: u64,
    registers: Vec<(&'static str, u64)>,
    call_stack: Vec<fission_emulator::call_stack::CallFrame>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stack: Vec<u8>,
    watched: Vec<u8>,
}

fn machine(emu: &mut Emulator, watched: u64) -> Machine {
    let registers = GP
        .iter()
        .map(|&r| (r, emu.read_register_u64(r).expect("register")))
        .collect();
    let sp = emu.read_register_u64("RSP").expect("RSP");
    let ram = emu.state.ram_space();
    let stack = emu
        .state
        .read_space(ram, sp.saturating_sub(1024), 1024)
        .expect("stack");
    let watched = emu.state.read_space(ram, watched, 8).expect("watched");
    let stdout = emu
        .vfs
        .file_size(1)
        .and_then(|len| emu.vfs.peek(1, 0, len).ok())
        .unwrap_or_default();
    Machine {
        pc: emu.pc,
        step: emu.inst_count,
        registers,
        call_stack: emu.call_stack().to_vec(),
        stdout,
        stderr: emu.guest_stderr_bytes(),
        stack,
        watched,
    }
}

/// The program's whole run, with a write watch on `address`: every write to
/// it, in order. The run stops at each one; resuming goes on to the next.
fn forward_writes(address: u64) -> (Vec<WatchHit>, u64) {
    let mut emu = launch(0);
    emu.set_watchpoint(address, 8, false, true);
    let mut hits = Vec::new();
    loop {
        match emu.resume().expect("run") {
            RunOutcome::HitWatchpoint(hit) => hits.push(hit),
            RunOutcome::ProcessExited | RunOutcome::Halted | RunOutcome::LoopExit => break,
            other => panic!("the program stopped with {other:?}"),
        }
    }
    (hits, emu.inst_count)
}

/// A stack slot the program writes again and again, with a long quiet
/// stretch between two of the writes. Found by watching the program: one run
/// with a write watch over two KiB below the stack pointer a few hundred
/// instructions in, counting writes per eight-byte slot; the busiest slots
/// are then checked one by one with a watch of their own.
fn a_busy_stack_slot() -> u64 {
    let mut emu = launch(0);
    emu.max_inst = Some(400);
    let _ = emu.run();
    let sp = emu.read_register_u64("RSP").expect("RSP");
    let low = sp - 2048;
    emu.max_inst = Some(1_000_000);
    emu.set_watchpoint(low, 2048, false, true);
    let mut counts = std::collections::BTreeMap::<u64, usize>::new();
    while let RunOutcome::HitWatchpoint(hit) = emu.resume().expect("run") {
        let first = hit.address.max(low) & !7;
        let end = (hit.address + u64::from(hit.size)).min(sp);
        for slot in (first..end).step_by(8) {
            *counts.entry(slot).or_default() += 1;
        }
    }
    let mut ranked: Vec<(u64, usize)> = counts.into_iter().collect();
    ranked.sort_by_key(|&(slot, count)| (std::cmp::Reverse(count), slot));
    ranked
        .into_iter()
        .take(16)
        .map(|(slot, _)| slot)
        .find(|&slot| {
            let (hits, _) = forward_writes(slot);
            hits.len() >= 3
                && hits
                    .windows(2)
                    .any(|w| w[1].step - w[0].step > 3 * INTERVAL)
        })
        .expect("a stack slot written at least three times, two writes far apart")
}

/// The program's entry point: code, mapped and never written.
fn entry_code() -> u64 {
    launch(0).pc
}

/// The machine a straight run has after `step` instructions.
fn forward_to(step: u64, watched: u64) -> Machine {
    let mut emu = launch(0);
    emu.max_inst = Some(step);
    let _ = emu.run();
    assert_eq!(emu.inst_count, step);
    machine(&mut emu, watched)
}

/// Two consecutive writes with more than three snapshot intervals between
/// them, so a stop just before the second has its last write several
/// snapshots back.
fn writes_far_apart(hits: &[WatchHit]) -> (WatchHit, WatchHit) {
    hits.windows(2)
        .find(|w| w[1].step - w[0].step > 3 * INTERVAL)
        .map(|w| (w[0].clone(), w[1].clone()))
        .expect("two writes to the slot more than three snapshots apart")
}

#[test]
fn reverse_continue_lands_on_last_write() {
    let slot = a_busy_stack_slot();
    let (hits, _) = forward_writes(slot);
    let (last, next) = writes_far_apart(&hits);
    // Stopped one instruction before the next write: the last one is `last`.
    let now = next.step - 1;

    let mut emu = launch(INTERVAL);
    emu.max_inst = Some(now);
    emu.run().expect("run to the stop");
    assert_eq!(emu.inst_count, now);
    emu.set_watchpoint(slot, 8, false, true);

    let outcome = emu.reverse_continue(None).expect("reverse-continue");
    let ReverseOutcome::Hit(hit) = outcome else {
        panic!("no write found: {outcome:?}");
    };
    assert_eq!(hit.step, last.step, "not the last write before the stop");
    assert_eq!(hit.pc, last.pc);
    assert_eq!(hit.address, last.address);
    assert_eq!(hit.value, last.value);
    assert!(hit.write);
    assert_eq!(emu.last_watch_hit(), Some(&hit));
    assert_eq!(machine(&mut emu, slot), forward_to(last.step, slot));
    // The search did not move the user's bound.
    assert_eq!(emu.max_inst, Some(now));
}

/// Stopped right after the instruction that wrote (a breakpoint at a callee's
/// entry, with the watch armed only now): that write is the last one, at the
/// current step. The machine stays where it is, and the answer is the write,
/// not the one before it nor "no write".
#[test]
fn reverse_continue_finds_the_write_the_last_instruction_made() {
    let slot = a_busy_stack_slot();
    let (hits, _) = forward_writes(slot);
    let (_, written) = writes_far_apart(&hits);
    let now = written.step;

    let mut emu = launch(INTERVAL);
    emu.max_inst = Some(now);
    emu.run().expect("run to the stop");
    assert_eq!(emu.inst_count, now);
    emu.set_watchpoint(slot, 8, false, true);
    let before = machine(&mut emu, slot);

    let outcome = emu.reverse_continue(None).expect("reverse-continue");
    let ReverseOutcome::Hit(hit) = outcome else {
        panic!("the write at the current step was missed: {outcome:?}");
    };
    assert_eq!(
        hit.step, now,
        "not the write that produced the current step"
    );
    assert_eq!(hit.pc, written.pc);
    assert_eq!(hit.value, written.value);
    assert_eq!(machine(&mut emu, slot), before);
    assert_eq!(emu.last_watch_hit(), Some(&hit));
}

/// Stopped on a forward watch hit, reverse-continue does not answer the hit
/// the stop already reported: it goes back to the write before.
#[test]
fn reverse_continue_from_a_watch_stop_finds_the_write_before() {
    let slot = a_busy_stack_slot();
    let (hits, _) = forward_writes(slot);
    let (last, next) = writes_far_apart(&hits);

    let mut emu = launch(INTERVAL);
    emu.set_watchpoint(slot, 8, false, true);
    loop {
        match emu.resume().expect("run") {
            RunOutcome::HitWatchpoint(hit) if hit.step == next.step => break,
            RunOutcome::HitWatchpoint(_) => {}
            other => panic!("never stopped at step {}: {other:?}", next.step),
        }
    }
    assert_eq!(emu.inst_count, next.step);

    let outcome = emu.reverse_continue(None).expect("reverse-continue");
    let ReverseOutcome::Hit(hit) = outcome else {
        panic!("no write found: {outcome:?}");
    };
    assert_eq!(hit.step, last.step, "answered the stop's own hit again");
    assert_eq!(machine(&mut emu, slot), forward_to(last.step, slot));
}

/// A second reverse-continue from a landed write goes on to the write before.
#[test]
fn reverse_continue_walks_back_write_by_write() {
    let slot = a_busy_stack_slot();
    let (hits, end) = forward_writes(slot);
    assert!(hits.len() >= 3, "{} writes", hits.len());

    let mut emu = launch(INTERVAL);
    emu.run().expect("run to the exit");
    assert_eq!(emu.inst_count, end);
    emu.set_watchpoint(slot, 8, false, true);

    let expected: Vec<u64> = hits.iter().rev().map(|h| h.step).take(3).collect();
    let mut landed = Vec::new();
    for _ in 0..3 {
        match emu.reverse_continue(None).expect("reverse-continue") {
            ReverseOutcome::Hit(hit) => landed.push(hit.step),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(landed, expected);
}

#[test]
fn reverse_continue_without_write_returns_and_stays() {
    let mut emu = launch(INTERVAL);
    emu.run().expect("run to the exit");
    let now = emu.inst_count;
    let never_written = entry_code();
    emu.set_watchpoint(never_written, 8, false, true);
    let before = machine(&mut emu, never_written);
    let halted = emu.halt_requested;

    let outcome = emu.reverse_continue(None).expect("reverse-continue");
    assert_eq!(outcome, ReverseOutcome::NoWrite { searched_from: now });
    assert_eq!(machine(&mut emu, never_written), before);
    assert_eq!(emu.halt_requested, halted);
    assert_eq!(emu.ttd.step_range().map(|r| r.0), Some(0));
}

/// The search replays parts of the run, `printf` calls included. The guest's
/// standard output after it is the output as of the landed step, not the
/// output with the replays' copies appended.
#[test]
fn reverse_continue_does_not_duplicate_guest_output() {
    let slot = a_busy_stack_slot();
    let (hits, end) = forward_writes(slot);
    let last = hits.last().expect("a write").clone();

    let mut emu = launch(INTERVAL);
    emu.run().expect("run to the exit");
    assert_eq!(emu.inst_count, end);
    let full = machine(&mut emu, slot).stdout;
    assert!(!full.is_empty(), "the fixture printed nothing");
    emu.set_watchpoint(slot, 8, false, true);

    let ReverseOutcome::Hit(hit) = emu.reverse_continue(None).expect("reverse-continue") else {
        panic!("no write found");
    };
    assert_eq!(hit.step, last.step);
    assert_eq!(
        machine(&mut emu, slot).stdout,
        forward_to(last.step, slot).stdout
    );

    // Back to the end: the output is the program's, once.
    emu.ttd_seek(end).expect("seek to the end");
    assert_eq!(machine(&mut emu, slot).stdout, full);
}

#[test]
fn reverse_continue_reports_truncated_history() {
    let mut emu = launch(INTERVAL);
    // A runtime budget so small that recording evicts all but the newest
    // snapshots: the history no longer reaches step 0.
    emu.set_ttd_runtime_budget_bytes(1);
    emu.run().expect("run to the exit");
    let now = emu.inst_count;
    let (first, _) = emu.ttd.step_range().expect("a recording");
    assert!(first > 0, "nothing was evicted");
    let never_written = entry_code();
    emu.set_watchpoint(never_written, 8, false, true);
    let before = machine(&mut emu, never_written);

    let outcome = emu.reverse_continue(None).expect("reverse-continue");
    assert_eq!(
        outcome,
        ReverseOutcome::HistoryTruncated { first_step: first },
        "a write before step {first} cannot be ruled out; this is not \"no write\""
    );
    assert_eq!(machine(&mut emu, never_written), before);
    assert_eq!(emu.inst_count, now);
}

#[test]
fn reverse_continue_without_watch_is_an_error() {
    let mut emu = launch(INTERVAL);
    emu.max_inst = Some(500);
    emu.run().expect("run");
    let sp = emu.read_register_u64("RSP").expect("RSP");
    let before = machine(&mut emu, sp);

    let error = emu.reverse_continue(None).expect_err("no watch armed");
    assert_eq!(
        error.downcast_ref::<ReverseContinueRefused>(),
        Some(&ReverseContinueRefused::NoWriteWatch)
    );
    // A read watch does not say which writes to look for either.
    emu.set_watchpoint(sp, 8, true, false);
    let error = emu.reverse_continue(None).expect_err("only a read watch");
    assert_eq!(
        error.downcast_ref::<ReverseContinueRefused>(),
        Some(&ReverseContinueRefused::NoWriteWatch)
    );
    assert_eq!(machine(&mut emu, sp), before);
}

#[test]
fn reverse_continue_without_recording_is_an_error() {
    let mut emu = launch(0);
    emu.max_inst = Some(500);
    emu.run().expect("run");
    let sp = emu.read_register_u64("RSP").expect("RSP");
    emu.set_watchpoint(sp, 8, false, true);
    let error = emu.reverse_continue(None).expect_err("nothing recorded");
    assert_eq!(
        error.downcast_ref::<ReverseContinueRefused>(),
        Some(&ReverseContinueRefused::NoRecording)
    );
    assert_eq!(emu.inst_count, 500);
}

#[test]
fn reverse_continue_restores_call_stack_at_hit() {
    let slot = a_busy_stack_slot();
    let (hits, end) = forward_writes(slot);
    // A write made from inside a call, so the stack at the hit is deeper than
    // the stack at the exit.
    let deep = hits
        .iter()
        .rev()
        .find(|h| forward_to(h.step, slot).call_stack.len() >= 2)
        .expect("a write from inside a call")
        .clone();

    let mut emu = launch(INTERVAL);
    emu.run().expect("run to the exit");
    assert_eq!(emu.inst_count, end);
    // Walk back to `deep`, one write at a time.
    emu.set_watchpoint(slot, 8, false, true);
    loop {
        let ReverseOutcome::Hit(hit) = emu.reverse_continue(None).expect("reverse-continue") else {
            panic!("ran out of writes before step {}", deep.step);
        };
        if hit.step == deep.step {
            break;
        }
    }
    // The guest's own store: the machine lands at the write's step.
    assert!(deep.procedure.is_none());
    assert_eq!(emu.inst_count, deep.step);
    let expected = forward_to(emu.inst_count, slot);
    assert!(expected.call_stack.len() >= 2);
    assert_eq!(emu.call_stack(), expected.call_stack.as_slice());
}

/// `budget` bounds the instructions the search re-executes. Spent before the
/// write is found, the search says so and leaves the machine at the stop.
#[test]
fn reverse_continue_honors_its_budget() {
    let slot = a_busy_stack_slot();
    let (hits, _) = forward_writes(slot);
    let (_, next) = writes_far_apart(&hits);
    let now = next.step - 1;

    let mut emu = launch(INTERVAL);
    emu.max_inst = Some(now);
    emu.run().expect("run to the stop");
    emu.set_watchpoint(slot, 8, false, true);
    let before = machine(&mut emu, slot);

    let error = emu
        .reverse_continue(Some(INTERVAL))
        .expect_err("the write is more than one snapshot back");
    assert!(
        matches!(
            error.downcast_ref::<ReverseContinueRefused>(),
            Some(ReverseContinueRefused::BudgetSpent { budget, .. }) if *budget == INTERVAL
        ),
        "{error:#}"
    );
    assert_eq!(machine(&mut emu, slot), before);
}

/// A seek replays recorded history; a watched write it passes is not a new
/// event and must not cut the seek short. Seek back past a watched write and
/// forward past another with the watch armed: both arrive, the machine is the
/// straight run's, the watch is still armed, and the next real run stops at
/// the next write.
#[test]
fn seek_with_a_write_watch_armed_replays_past_watched_writes() {
    let slot = a_busy_stack_slot();
    let (hits, _) = forward_writes(slot);
    let mut emu = launch(INTERVAL);
    let recorded_to = hits.last().expect("writes").step;
    emu.max_inst = Some(recorded_to);
    emu.run().expect("record");
    let snapshots: Vec<u64> = emu.ttd.snapshots_iter().map(|s| s.step_index).collect();
    // A target whose replay from the snapshot at or before it passes the
    // write at `w`.
    let passes = |w: u64| {
        let target = w + 1;
        let floor = snapshots.iter().copied().filter(|&s| s <= target).max();
        floor.is_some_and(|s| s < w)
    };
    let replayed: Vec<usize> = (0..hits.len() - 1)
        .filter(|&i| passes(hits[i].step))
        .collect();
    assert!(replayed.len() >= 2, "no two writes a seek replays past");
    let (back, forth) = (replayed[0], replayed[replayed.len() - 1]);
    emu.max_inst = None;
    emu.set_watchpoint(slot, 8, false, true);

    let target = hits[back].step + 1;
    emu.ttd_seek(target)
        .expect("seek back past a watched write");
    assert_eq!(machine(&mut emu, slot), forward_to(target, slot));

    let target = hits[forth].step + 1;
    emu.ttd_seek(target)
        .expect("seek forward past a watched write");
    assert_eq!(machine(&mut emu, slot), forward_to(target, slot));

    assert!(
        emu.watchpoints()
            .iter()
            .any(|w| w.start == slot && w.on_write),
        "the seek disarmed the watch"
    );
    let RunOutcome::HitWatchpoint(hit) = emu.resume().expect("continue") else {
        panic!("the armed watch did not fire on the next write");
    };
    assert_eq!(hit.step, hits[forth + 1].step);
}

/// A seek's replay re-executes recorded history, so a breakpoint it passes
/// is not a stop: seeking back and forward across one succeeds, the machine
/// is the straight run's, and the breakpoint still stops the next real run.
#[test]
fn seek_with_a_breakpoint_between_snapshot_and_target_succeeds() {
    let watched = entry_code();
    let mut emu = launch(INTERVAL);
    emu.max_inst = Some(3_000);
    emu.run().expect("record");
    let snapshots: Vec<u64> = emu.ttd.snapshots_iter().map(|s| s.step_index).collect();
    // A target well inside the recording and the snapshot its seek replays
    // from; the breakpoint is the instruction halfway between.
    let target = 2_000 + INTERVAL / 2;
    let start = snapshots
        .iter()
        .copied()
        .filter(|&s| s <= target)
        .max()
        .expect("a snapshot before the target");
    assert!(target - start >= 4, "the target sits on a snapshot");
    let middle = start + (target - start) / 2;
    let bp = forward_to(middle, watched).pc;
    emu.max_inst = None;
    emu.set_breakpoint(bp);

    emu.ttd_seek(target)
        .expect("seek back across the breakpoint");
    assert_eq!(machine(&mut emu, watched), forward_to(target, watched));
    emu.ttd_seek(start).expect("seek back to the snapshot");
    emu.ttd_seek(target)
        .expect("seek forward across the breakpoint");
    assert_eq!(machine(&mut emu, watched), forward_to(target, watched));

    assert!(emu.has_breakpoint(bp), "the seek cleared the breakpoint");
    emu.ttd_seek(start)
        .expect("seek back before the breakpoint");
    assert_eq!(
        emu.resume().expect("continue"),
        RunOutcome::HitBreakpoint(bp)
    );
    assert!(emu.inst_count <= middle);
}

/// A global the fixture's allocator updates with a read-modify-write
/// instruction (`addl $-1, 0x18(%r14)` at 0x1003b02, found with
/// `debug session ... -c "mem-bp 0x100a0a8 -s 4 -k write" -c reverse-continue`
/// from step 1900). The test checks the read-modify-write property itself
/// before relying on it.
const RMW_SLOT: u64 = 0x100a0a8;

/// An access watch (read and write) sees both halves of a read-modify-write
/// instruction. The read is reported first; reverse-continue still has to
/// find the write, and land where a write-only watch lands.
#[test]
fn reverse_continue_with_an_access_watch_finds_read_modify_write_writes() {
    let now = 1_900;
    let mut write_only = launch(INTERVAL);
    write_only.max_inst = Some(now);
    write_only.run().expect("run");
    write_only.set_watchpoint(RMW_SLOT, 4, false, true);
    let ReverseOutcome::Hit(expected) = write_only.reverse_continue(None).expect("write watch")
    else {
        panic!("no write to the slot before step {now}");
    };

    // The write's instruction also reads the slot: a forward run with an
    // access watch stops at that step on the read.
    let mut forward = launch(0);
    forward.max_inst = Some(expected.step - 1);
    forward.run().expect("run");
    forward.max_inst = Some(now);
    forward.set_watchpoint(RMW_SLOT, 4, true, true);
    let RunOutcome::HitWatchpoint(first) = forward.resume().expect("run") else {
        panic!("the access watch did not stop");
    };
    assert_eq!(first.step, expected.step);
    assert!(
        !first.write,
        "not a read-modify-write: the write was reported first"
    );

    let mut emu = launch(INTERVAL);
    emu.max_inst = Some(now);
    emu.run().expect("run");
    emu.set_watchpoint(RMW_SLOT, 4, true, true);
    let ReverseOutcome::Hit(hit) = emu.reverse_continue(None).expect("access watch") else {
        panic!("no write found with an access watch");
    };
    assert_eq!(hit.step, expected.step, "skipped the read-modify-write");
    assert_eq!(hit.pc, expected.pc);
    assert!(hit.write);
    assert_eq!(emu.inst_count, write_only.inst_count);
    assert!(
        emu.watchpoints().iter().any(|w| w.on_read && w.on_write),
        "the access watch was not put back"
    );
}

/// The recording of the tests below: a snapshot every 1,000 instructions,
/// run to step 1,500.
fn recorded_to_1500() -> Emulator {
    let mut emu = launch(1_000);
    emu.max_inst = Some(1_500);
    emu.run().expect("record");
    emu.max_inst = None;
    emu
}

/// Stopped at step 1,500 with a breakpoint on an instruction the recording
/// passed at step 1,200 (after the newest snapshot), reverse-continue with no
/// write to find comes back to step 1,500 rather than stopping at the
/// breakpoint on its way back.
#[test]
fn reverse_continue_returns_past_a_breakpoint_in_the_recording() {
    let never_written = entry_code();
    let mut emu = recorded_to_1500();
    let before = machine(&mut emu, never_written);
    emu.set_breakpoint(forward_to(1_200, never_written).pc);
    emu.set_watchpoint(never_written, 8, false, true);
    let outcome = emu.reverse_continue(None).expect("reverse-continue");
    assert_eq!(
        outcome,
        ReverseOutcome::NoWrite {
            searched_from: 1_500
        }
    );
    assert_eq!(machine(&mut emu, never_written), before);
}

/// After a rewind, a forward seek inside history the newest snapshot does
/// not cover (1,100 -> 1,400 with the newest snapshot at 1,000) replays it:
/// a breakpoint it passes (step 1,200) is not a stop.
#[test]
fn seek_forward_within_history_after_a_rewind_passes_breakpoints() {
    let watched = entry_code();
    let mut emu = recorded_to_1500();
    emu.ttd_seek(1_100).expect("rewind");
    emu.set_breakpoint(forward_to(1_200, watched).pc);
    emu.ttd_seek(1_400)
        .expect("seek forward within the recorded history");
    assert_eq!(machine(&mut emu, watched), forward_to(1_400, watched));
}

/// After a rewind, a forward seek past the furthest step the program ever
/// reached runs code that never ran: it stops at a breakpoint there, where a
/// run from the furthest step would, and records what it runs.
#[test]
fn seek_forward_past_the_furthest_step_after_a_rewind_stops_at_breakpoints() {
    use fission_emulator::core::TtdSeekIncomplete;
    let watched = entry_code();
    let bp = forward_to(1_700, watched).pc;
    // Where a run from the furthest step stops on that breakpoint.
    let mut straight = recorded_to_1500();
    straight.set_breakpoint(bp);
    assert_eq!(
        straight.resume().expect("run"),
        RunOutcome::HitBreakpoint(bp)
    );
    let stop = straight.inst_count;
    assert!(stop > 1_500);

    let mut emu = recorded_to_1500();
    emu.ttd_seek(900).expect("rewind");
    emu.set_breakpoint(bp);
    let error = emu
        .ttd_seek(2_000)
        .expect_err("ran past a breakpoint in new code");
    let incomplete = error
        .downcast_ref::<TtdSeekIncomplete>()
        .expect("a typed incomplete seek");
    assert_eq!(incomplete.reached_step, stop);
    assert_eq!(incomplete.outcome, Some(RunOutcome::HitBreakpoint(bp)));
    assert_eq!(machine(&mut emu, watched), machine(&mut straight, watched));
}
