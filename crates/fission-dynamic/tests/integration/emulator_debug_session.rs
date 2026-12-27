//! Can the emulator backend actually drive a debugging session?
//!
//! It is the one backend that works on every host and every architecture --
//! the native ones need a matching OS and a matching CPU -- and until now it
//! answered "SW breakpoints not yet implemented" to the most basic question a
//! debugger is asked. This drives the sequence a person actually performs:
//! launch, set a breakpoint, continue, read registers and memory, write
//! memory back, continue again.
//!
//! Feature-gated the same way the backend is. Nothing here executes anything
//! but the crate's own fixture.
#![cfg(feature = "interactive_runtime")]

use fission_dynamic::debug::emulator_backend::EmulatorBackend;
use fission_dynamic::debug::session_json::{backtrace_json, backtrace_payload};
use fission_dynamic::debug::traits::ExecutionBackend;
use fission_emulator::call_stack::{CallFrame, FrameOrigin};

fn fixture() -> String {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/x64_static_printf_malloc.elf"
    )
    .to_string()
}

/// An address the program reaches, found by stepping the backend itself
/// rather than by guessing one.
fn address_partway_in(steps: usize) -> u64 {
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");
    for _ in 0..steps {
        backend.single_step().expect("step");
    }
    backend.fetch_registers(1).expect("registers").pc
}

#[test]
fn a_session_launches_breaks_reads_and_continues() {
    let target = address_partway_in(40);

    let mut backend = EmulatorBackend::new();
    let pid = backend.launch(&fixture(), &[]).expect("launch");
    assert!(backend.is_attached());
    assert_eq!(backend.attached_pid(), Some(pid));

    backend.set_sw_breakpoint(target).expect("set breakpoint");
    backend.continue_execution().expect("continue");

    let regs = backend.fetch_registers(1).expect("registers");
    assert_eq!(
        regs.pc, target,
        "continue did not stop at the breakpoint (stopped at 0x{:X})",
        regs.pc
    );
    // And the registers are the machine's, not a zeroed struct.
    assert!(
        regs.get("RSP").is_some_and(|sp| sp != 0),
        "no stack pointer at the breakpoint: {:?}",
        regs.iter().collect::<Vec<_>>()
    );

    // Memory at the stack pointer, read and written back.
    let sp = regs.get("RSP").expect("RSP");
    let before = backend.read_memory(sp, 16).expect("read stack");
    assert_eq!(before.len(), 16);
    let mut patched = before.clone();
    patched[0] ^= 0xFF;
    backend.write_memory(sp, &patched).expect("write stack");
    assert_eq!(
        backend.read_memory(sp, 16).expect("re-read"),
        patched,
        "the write did not land"
    );

    // Removing it twice is an error the second time, rather than a silent
    // success that leaves a front end thinking it removed something.
    backend
        .remove_sw_breakpoint(target)
        .expect("remove breakpoint");
    assert!(backend.remove_sw_breakpoint(target).is_err());
}

#[test]
fn reading_unmapped_memory_is_an_error_not_zeroes() {
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");
    assert!(
        backend.read_memory(0xDEAD_0000_0000, 16).is_err(),
        "an unmapped address read back as data"
    );
}

/// The write path used to discard its error, so a patch to an unmapped
/// address reported success.
#[test]
fn writing_unmapped_memory_is_an_error_not_success() {
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");
    assert!(
        backend.write_memory(0xDEAD_0000_0000, &[0x90; 4]).is_err(),
        "a write to an unmapped address reported success"
    );
}

/// A step is one instruction.
///
/// `single_step` called `run_instruction`, which runs a whole translation
/// block -- so a step advanced between one and eight instructions depending
/// on where the block boundaries fell, and a front end counting steps was
/// counting something else.
#[test]
fn a_single_step_is_one_instruction() {
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");

    for _ in 0..20 {
        let before = backend.emulator.as_ref().unwrap().inst_count;
        let pc_before = backend.fetch_registers(1).unwrap().pc;
        backend.single_step().expect("step");
        let after = backend.emulator.as_ref().unwrap().inst_count;
        assert_eq!(
            after - before,
            1,
            "one step ran {} instructions, from 0x{pc_before:X}",
            after - before
        );
    }
}

/// Stepping over a call lands on the instruction after it, however much the
/// call did in between.
#[test]
fn step_over_runs_the_call_and_comes_back() {
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");

    // Walk until the next instruction is a call.
    let mut found = None;
    for _ in 0..4_000 {
        let shape = backend
            .emulator
            .as_mut()
            .unwrap()
            .instruction_at_pc()
            .expect("decode");
        if shape.is_call {
            found = Some(shape);
            break;
        }
        backend.single_step().expect("step");
    }
    let shape = found.expect("the fixture makes a call in its first few thousand instructions");

    let before = backend.emulator.as_ref().unwrap().inst_count;
    backend.step_over().expect("step over");
    let after = backend.emulator.as_ref().unwrap().inst_count;

    assert_eq!(
        backend.fetch_registers(1).unwrap().pc,
        shape.fall_through(),
        "step over did not land after the call at 0x{:X}",
        shape.address
    );
    assert!(
        after - before > 1,
        "step over ran {} instructions, so it did not run the call",
        after - before
    );
}

/// Step until the next instruction is a call, and return its shape.
fn walk_to_a_call(backend: &mut EmulatorBackend) -> fission_emulator::core::InstructionShape {
    for _ in 0..4_000 {
        let shape = backend
            .emulator
            .as_mut()
            .unwrap()
            .instruction_at_pc()
            .expect("decode");
        if shape.is_call {
            return shape;
        }
        backend.single_step().expect("step");
    }
    panic!("the fixture makes a call in its first few thousand instructions");
}

fn drain_events(backend: &mut EmulatorBackend) -> Vec<fission_dynamic::debug::types::DebugEvent> {
    let mut events = Vec::new();
    while let Some(event) = backend.poll_event(0).expect("poll") {
        events.push(event);
    }
    events
}

/// A completed step reports itself, whichever kind of step it was.
///
/// Stepping over a call ends with the run outcome `Returned`, which had no
/// event, so a front end waiting for the step to finish saw nothing at all.
#[test]
fn step_over_a_call_reports_a_single_step_like_any_other_step() {
    use fission_dynamic::debug::types::DebugEvent;

    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");
    let shape = walk_to_a_call(&mut backend);

    // Positive control: an ordinary step, one instruction before, reported one.
    let before_call = drain_events(&mut backend);
    assert!(
        matches!(before_call.last(), Some(DebugEvent::SingleStep { .. })),
        "the steps up to the call reported no single step: {before_call:?}"
    );

    backend.step_over().expect("step over");
    assert_eq!(backend.fetch_registers(1).unwrap().pc, shape.fall_through());
    let events = drain_events(&mut backend);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, DebugEvent::SingleStep { thread_id: 1 })),
        "stepping over the call at 0x{:X} reported {events:?}",
        shape.address
    );
}

/// A step over a call that fails takes its temporary breakpoint with it.
#[test]
fn a_failed_step_over_leaves_no_breakpoint_behind() {
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");
    let pc = walk_to_a_call(&mut backend).address;

    // A direct call to bytes that do not decode (`push es`, invalid in 64-bit
    // mode) just past it: the run fails inside the callee. (A callee nothing
    // maps is no longer a failure: the guest gets SIGSEGV, as on Linux.)
    let target = pc + 16;
    let rel = (target as i64 - (pc as i64 + 5)) as i32;
    let mut call = vec![0xE8];
    call.extend_from_slice(&rel.to_le_bytes());
    // The code page is read-only to the guest; this is the test planting an
    // instruction, not a guest write, so the page check is lifted for it.
    {
        let emu = backend.emulator.as_mut().unwrap();
        let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
        let ram = emu.state.ram_space();
        emu.state
            .write_space(ram, pc, &call)
            .expect("patch the call");
        emu.state
            .write_space(ram, target, &[0x06, 0x06])
            .expect("patch the callee");
        emu.state.enforce_page_faults = enforce;
        emu.invalidate_translations(pc, 18);
    }
    let shape = backend
        .emulator
        .as_mut()
        .unwrap()
        .instruction_at_pc()
        .expect("decode the patched call");
    assert!(shape.is_call);
    let fall_through = shape.fall_through();

    // Positive control: nothing is set there beforehand.
    let breakpoints = |backend: &EmulatorBackend| -> Vec<u64> {
        backend.emulator.as_ref().unwrap().breakpoints().collect()
    };
    assert!(!breakpoints(&backend).contains(&fall_through));

    let result = backend.step_over();
    assert!(
        result.is_err(),
        "a call into undecodable code completed: {result:?}"
    );
    assert!(
        !breakpoints(&backend).contains(&fall_through),
        "the temporary breakpoint at 0x{fall_through:X} outlived the failed step"
    );
}

/// Stepping out arrives above the frame it started in.
#[test]
fn step_out_returns_from_the_function() {
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");

    // Get inside a function: step until a call, then step *into* it.
    let mut entered = false;
    for _ in 0..4_000 {
        let shape = backend
            .emulator
            .as_mut()
            .unwrap()
            .instruction_at_pc()
            .expect("decode");
        backend.single_step().expect("step");
        if shape.is_call {
            entered = true;
            break;
        }
    }
    assert!(entered, "never entered a function");

    let sp_inside = backend.fetch_registers(1).unwrap().get("RSP").unwrap();
    backend.step_out().expect("step out");
    let sp_after = backend.fetch_registers(1).unwrap().get("RSP").unwrap();

    assert!(
        sp_after > sp_inside,
        "step out left the stack pointer at or below where it started \
         (0x{sp_inside:X} -> 0x{sp_after:X}), so it did not return"
    );
}

/// Writing registers back, and an error rather than a partial write when the
/// machine does not have one of them.
#[test]
fn registers_can_be_written_back() {
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");
    backend.single_step().expect("step");

    let mut regs = backend.fetch_registers(1).expect("registers");
    let original = regs.get("RBX").expect("RBX");
    regs.set("RBX", original ^ 0xDEAD_BEEF);
    backend.set_registers(1, &regs).expect("set registers");

    assert_eq!(
        backend.fetch_registers(1).unwrap().get("RBX"),
        Some(original ^ 0xDEAD_BEEF),
        "the register write did not land"
    );

    let mut wrong = RegisterStateForTest::at(0);
    wrong.set("X0", 1);
    assert!(
        backend.set_registers(1, &wrong).is_err(),
        "writing a register this machine does not have reported success"
    );
}

use fission_dynamic::debug::types::RegisterState as RegisterStateForTest;

/// The arguments given to `launch` are the guest's `argv`: at process entry the
/// stack pointer addresses `argc`, which is the program path plus each
/// argument. `launch` used to drop them, so a program reading its arguments
/// always saw `argc == 1`.
fn guest_argc(args: &[String]) -> u64 {
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), args).expect("launch");
    let sp = backend
        .fetch_registers(1)
        .expect("registers")
        .get("RSP")
        .expect("RSP");
    let bytes = backend
        .read_memory(sp, 8)
        .expect("argc at the stack pointer");
    u64::from_le_bytes(bytes.try_into().expect("8 bytes"))
}

#[test]
fn launch_passes_its_arguments_to_the_guest_as_argv() {
    let args = vec!["alpha".to_string(), "beta".to_string()];
    assert_eq!(guest_argc(&args), 3, "program path + two arguments");
}

#[test]
fn launch_without_arguments_still_starts_the_guest_with_argc_one() {
    assert_eq!(guest_argc(&[]), 1);
}

/// The emulator runs one guest context, thread 1; `set_current_thread`
/// already refuses any other id, and the register calls take the same id.
#[test]
fn register_access_refuses_a_thread_the_emulator_does_not_have() {
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");

    let regs = backend.fetch_registers(1).expect("thread 1 exists");
    backend
        .set_registers(1, &regs)
        .expect("thread 1 is writable");

    let fetch = backend.fetch_registers(99);
    assert!(fetch.is_err(), "no thread 99, got {fetch:?}");
    let set = backend.set_registers(99, &regs);
    assert!(set.is_err(), "no thread 99, got {set:?}");
}

#[test]
fn sparse_emulator_read_preserves_observed_bytes_and_tags_unmapped_and_budget_gaps() {
    use fission_dynamic::debug::memory::{
        MemoryError, MemoryGapReason, SparseByte, SparseReadOptions,
    };

    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");

    let sp = backend
        .fetch_registers(1)
        .expect("registers")
        .get("RSP")
        .expect("RSP");
    // Find the first unmapped page past SP so we span mapped stack + unmapped gap.
    let mut probe_page = sp & !0xfff;
    while backend.read_memory(probe_page, 4096).is_ok() {
        probe_page = probe_page.saturating_add(4096);
    }
    let start = probe_page - 4096;
    let capture = backend
        .read_memory_sparse(start, 2 * 4096, SparseReadOptions::default())
        .expect("sparse read");

    assert_eq!(capture.coverage().requested_bytes, 2 * 4096);
    assert_eq!(capture.coverage().observed_bytes, 4096);
    assert_eq!(capture.coverage().missing_bytes, 4096);
    assert!(!capture.is_complete());
    assert_eq!(
        capture.byte_at(probe_page),
        Some(SparseByte::Missing(&MemoryGapReason::Unmapped))
    );
    assert!(matches!(
        capture.read_exact_slice(probe_page - 4, 8).unwrap_err(),
        MemoryError::Unmapped { .. }
    ));

    // Tight byte budget leaves unread mapped bytes explicitly tagged as Budget.
    let budgeted = backend
        .read_memory_sparse(start, 4096, SparseReadOptions::with_max_bytes(64))
        .expect("budgeted sparse read");
    assert_eq!(budgeted.coverage().observed_bytes, 64);
    assert_eq!(budgeted.coverage().missing_bytes, 4096 - 64);
    assert_eq!(
        budgeted.byte_at(start + 64),
        Some(SparseByte::Missing(&MemoryGapReason::Budget))
    );
}

fn aarch64_fixture() -> String {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/aarch64_control_flow.elf"
    )
    .to_string()
}

fn read_reg_bytes(backend: &mut EmulatorBackend, name: &str) -> Vec<u8> {
    let emu = backend.emulator.as_mut().expect("emulator running");
    let &(space, offset, size) = emu
        .register_map
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .map(|(_, slot)| slot)
        .unwrap_or_else(|| panic!("register {name} not in register_map"));
    emu.state
        .read_space(space, offset, size as usize)
        .expect("read register bytes")
}

#[test]
fn vector_registers_roundtrip_on_x64_and_aarch64() {
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch x64");
    backend.single_step().expect("step");

    let pc = backend.fetch_registers(1).unwrap().pc;
    let xmm_pattern = [0xA5u8; 16];
    let ymm_pattern: Vec<u8> = (0u8..32).map(|b| b ^ 0x5A).collect();

    let mut regs = RegisterStateForTest::at(pc);
    regs.set_bytes("XMM0", &xmm_pattern);
    regs.set_bytes("YMM1", &ymm_pattern);
    backend.set_registers(1, &regs).expect("write vector regs");

    assert_eq!(read_reg_bytes(&mut backend, "XMM0"), xmm_pattern);
    assert_eq!(read_reg_bytes(&mut backend, "YMM1"), ymm_pattern);
    assert_eq!(read_reg_bytes(&mut backend, "XMM1"), &ymm_pattern[..16]);

    let mut aarch = EmulatorBackend::new();
    aarch
        .launch(&aarch64_fixture(), &[])
        .expect("launch aarch64");
    aarch.single_step().expect("step aarch64");

    let aarch_pc = aarch.fetch_registers(1).unwrap().pc;
    let q0_pattern: Vec<u8> = (0x10u8..0x20).collect();
    let mut aarch_regs = RegisterStateForTest::at(aarch_pc);
    aarch_regs.set_bytes("Q0", &q0_pattern);
    aarch
        .set_registers(1, &aarch_regs)
        .expect("write aarch64 Q0");

    assert_eq!(read_reg_bytes(&mut aarch, "Q0"), q0_pattern);
}

#[test]
fn set_registers_rejects_wrong_widths_and_conflicting_aliases_atomically() {
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");
    backend.single_step().expect("step");

    let base_regs = backend.fetch_registers(1).expect("regs");
    let orig_pc = base_regs.pc;
    let orig_rbx = base_regs.get("RBX").expect("RBX");
    let orig_rax = base_regs.get("RAX").expect("RAX");
    let orig_xmm0 = read_reg_bytes(&mut backend, "XMM0");

    let mut wrong_wide_xmm = RegisterStateForTest::at(orig_pc);
    wrong_wide_xmm.set("RBX", orig_rbx ^ 0x1111_2222);
    wrong_wide_xmm.set_bytes("XMM0", &[0x7F; 8]);
    assert!(backend.set_registers(1, &wrong_wide_xmm).is_err());

    let mut wide_too_big = RegisterStateForTest::at(orig_pc);
    wide_too_big.set("RBX", orig_rbx ^ 0x1111_2222);
    wide_too_big.set_bytes("XMM0", &[0x7F; 32]);
    assert!(backend.set_registers(1, &wide_too_big).is_err());

    let mut word_for_vector = RegisterStateForTest::at(orig_pc);
    word_for_vector.set("RBX", orig_rbx ^ 0x1111_2222);
    word_for_vector.set("XMM0", 42);
    assert!(backend.set_registers(1, &word_for_vector).is_err());

    let mut overflow_32 = RegisterStateForTest::at(orig_pc);
    overflow_32.set("RBX", orig_rbx ^ 0x1111_2222);
    overflow_32.set("EAX", 0x1_0000_0000);
    assert!(backend.set_registers(1, &overflow_32).is_err());

    let mut wrong_wide_gpr = RegisterStateForTest::at(orig_pc);
    wrong_wide_gpr.set("RBX", orig_rbx ^ 0x1111_2222);
    wrong_wide_gpr.set_bytes("RAX", &[1, 2, 3, 4]);
    assert!(backend.set_registers(1, &wrong_wide_gpr).is_err());

    let mut conflict_gpr = RegisterStateForTest::at(orig_pc);
    conflict_gpr.set("RBX", orig_rbx ^ 0x1111_2222);
    conflict_gpr.set("RAX", 0x1122_3344_5566_7788);
    conflict_gpr.set("EAX", 0xAABB_CCDD);
    assert!(backend.set_registers(1, &conflict_gpr).is_err());

    let mut conflict_vec = RegisterStateForTest::at(orig_pc);
    conflict_vec.set("RBX", orig_rbx ^ 0x1111_2222);
    conflict_vec.set_bytes("YMM0", &[0x33; 32]);
    conflict_vec.set_bytes("XMM0", &[0x44; 16]);
    assert!(backend.set_registers(1, &conflict_vec).is_err());

    // None of the failing batches may have mutated RBX, RAX, XMM0, or PC.
    let after_err = backend.fetch_registers(1).expect("regs");
    assert_eq!(after_err.pc, orig_pc);
    assert_eq!(after_err.get("RBX"), Some(orig_rbx));
    assert_eq!(after_err.get("RAX"), Some(orig_rax));
    assert_eq!(read_reg_bytes(&mut backend, "XMM0"), orig_xmm0);

    // Consistent overlapping aliases succeed and write exact bytes.
    let mut consistent = RegisterStateForTest::at(orig_pc);
    consistent.set("RAX", 0x1122_3344_5566_7788);
    consistent.set("EAX", 0x5566_7788);
    let ymm_val: Vec<u8> = (0u8..32).collect();
    consistent.set_bytes("YMM0", &ymm_val);
    consistent.set_bytes("XMM0", &ymm_val[..16]);
    backend
        .set_registers(1, &consistent)
        .expect("consistent aliases succeed");

    assert_eq!(
        backend.fetch_registers(1).unwrap().get("RAX"),
        Some(0x1122_3344_5566_7788)
    );
    assert_eq!(read_reg_bytes(&mut backend, "YMM0"), ymm_val);
    assert_eq!(read_reg_bytes(&mut backend, "XMM0"), &ymm_val[..16]);
}

#[test]
fn set_registers_keeps_pc_and_architectural_pc_reg_coherent() {
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");
    backend.single_step().expect("step");

    let mut regs = backend.fetch_registers(1).expect("regs");
    let new_pc = regs.pc + 0x20;
    regs.set("RIP", new_pc);
    backend.set_registers(1, &regs).expect("set via RIP");
    assert_eq!(backend.fetch_registers(1).unwrap().pc, new_pc);
    assert_eq!(
        u64::from_le_bytes(read_reg_bytes(&mut backend, "RIP").try_into().unwrap()),
        new_pc
    );

    let mut regs2 = backend.fetch_registers(1).expect("regs2");
    let new_pc2 = regs2.pc + 0x40;
    regs2.pc = new_pc2;
    backend.set_registers(1, &regs2).expect("set via regs.pc");
    assert_eq!(backend.fetch_registers(1).unwrap().pc, new_pc2);
    assert_eq!(
        u64::from_le_bytes(read_reg_bytes(&mut backend, "RIP").try_into().unwrap()),
        new_pc2
    );

    let baseline_rbx = backend.fetch_registers(1).unwrap().get("RBX").unwrap();
    let mut conflicting = RegisterStateForTest::at(new_pc2 + 0x10);
    conflicting.set("RBX", baseline_rbx ^ 0xDEAD);
    conflicting.set("RIP", new_pc2 + 0x30);
    assert!(backend.set_registers(1, &conflicting).is_err());

    let mut partial_conflict = RegisterStateForTest::at(0x1122_3344_5566_7788);
    partial_conflict.set("RBX", baseline_rbx ^ 0xDEAD);
    partial_conflict.set("EIP", 0x9999_9999);
    assert!(backend.set_registers(1, &partial_conflict).is_err());

    assert_eq!(backend.fetch_registers(1).unwrap().pc, new_pc2);
    assert_eq!(
        backend.fetch_registers(1).unwrap().get("RBX"),
        Some(baseline_rbx)
    );
}

#[test]
fn set_registers_restores_raw_snapshot_with_a_separate_resume_pc() {
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");
    backend.single_step().expect("step");

    let snapshot = backend.emulator.as_mut().unwrap().register_state();
    let raw_rip = snapshot.get("RIP").expect("snapshot includes raw RIP");
    assert_ne!(snapshot.pc, raw_rip);

    backend
        .set_registers(1, &snapshot)
        .expect("reapply the same raw register snapshot");
    assert_eq!(backend.fetch_registers(1).unwrap().pc, snapshot.pc);
    assert_eq!(
        u64::from_le_bytes(read_reg_bytes(&mut backend, "RIP").try_into().unwrap()),
        raw_rip
    );

    let mut later = RegisterStateForTest::at(snapshot.pc + 0x20);
    later.set("RIP", later.pc);
    backend
        .set_registers(1, &later)
        .expect("move the debugger PC");
    backend
        .set_registers(1, &snapshot)
        .expect("restore the earlier raw register snapshot");
    assert_eq!(backend.fetch_registers(1).unwrap().pc, snapshot.pc);
    assert_eq!(
        u64::from_le_bytes(read_reg_bytes(&mut backend, "RIP").try_into().unwrap()),
        raw_rip
    );

    // An explicit edit of the debugger view can still target the same address
    // held in raw register storage.
    let mut edit = backend.fetch_registers(1).unwrap();
    edit.set("RIP", raw_rip);
    backend.set_registers(1, &edit).expect("set the named PC");
    assert_eq!(backend.fetch_registers(1).unwrap().pc, raw_rip);
}

#[test]
fn set_registers_atomic_failure_and_ttd_future_invalidation_after_rewind() {
    let target = address_partway_in(25);
    let mut backend = EmulatorBackend::new();
    backend.set_ttd_recording(1);
    backend.launch(&fixture(), &[]).expect("launch");
    backend.set_sw_breakpoint(target).expect("set breakpoint");
    backend
        .continue_execution()
        .expect("continue to breakpoint");
    backend
        .remove_sw_breakpoint(target)
        .expect("remove breakpoint");

    let final_step = backend.execution_step().expect("step count");
    assert!(final_step >= 10, "expected >=10 steps, got {final_step}");
    let range_before = backend
        .emulator
        .as_ref()
        .unwrap()
        .ttd
        .step_range()
        .expect("recorded snapshots");
    let (_, max_recorded) = range_before;
    assert!(
        max_recorded >= 4,
        "expected >=4 recorded snapshots, got {range_before:?}"
    );
    let rewind_step = max_recorded / 2;
    assert!(rewind_step > 0 && rewind_step < max_recorded);

    let final_regs = backend.fetch_registers(1).expect("final regs");
    let final_rax = final_regs.get("RAX").expect("final RAX");
    let final_pc = final_regs.pc;

    backend.seek_step(rewind_step).expect("rewind");
    let rewind_regs = backend.fetch_registers(1).expect("rewind regs");
    let rewind_rax = rewind_regs.get("RAX").expect("rewind RAX");
    let rewind_pc = rewind_regs.pc;
    let rewind_xmm0 = read_reg_bytes(&mut backend, "XMM0");

    let mut mixed_invalid = RegisterStateForTest::at(rewind_pc);
    mixed_invalid.set("RAX", rewind_rax ^ 0x1234_5678);
    mixed_invalid.set("BOGUS_REG", 1);
    assert!(backend.set_registers(1, &mixed_invalid).is_err());

    // Machine state and retained TTD future must remain intact on failure.
    let after_fail = backend.fetch_registers(1).expect("regs after fail");
    assert_eq!(after_fail.pc, rewind_pc);
    assert_eq!(after_fail.get("RAX"), Some(rewind_rax));
    assert_eq!(read_reg_bytes(&mut backend, "XMM0"), rewind_xmm0);
    assert_eq!(
        backend.emulator.as_ref().unwrap().ttd.step_range(),
        Some(range_before)
    );

    backend
        .seek_step(final_step)
        .expect("seek forward to preserved final step");
    let replay_final = backend.fetch_registers(1).expect("replayed final regs");
    assert_eq!(replay_final.pc, final_pc);
    assert_eq!(replay_final.get("RAX"), Some(final_rax));

    // A valid update at rewind_step writes both scalar and vector regs and discards future.
    backend
        .seek_step(rewind_step)
        .expect("rewind again before valid edit");
    let mut valid_update = RegisterStateForTest::at(rewind_pc);
    let new_rax = rewind_rax ^ 0xCAFE_BABE;
    let new_xmm0 = [0xC3u8; 16];
    valid_update.set("RAX", new_rax);
    valid_update.set_bytes("XMM0", &new_xmm0);
    backend
        .set_registers(1, &valid_update)
        .expect("valid mixed scalar + vector update");

    assert_eq!(
        backend.fetch_registers(1).unwrap().get("RAX"),
        Some(new_rax)
    );
    assert_eq!(read_reg_bytes(&mut backend, "XMM0"), new_xmm0);
    let ttd = &backend.emulator.as_ref().unwrap().ttd;
    let (_, max_step_after) = ttd.step_range().expect("non-empty ttd range");
    assert!(
        max_step_after <= rewind_step,
        "stale future past rewind_step {rewind_step} was not discarded: max_step={max_step_after}"
    );
    assert!(
        ttd.get_snapshot(max_recorded).is_none(),
        "stale snapshot at step {max_recorded} survived invalidation"
    );
}

/// A debug session stops at a call no stub answers, names it, and stops at
/// it again on the next `continue` instead of making up a return value.
#[test]
fn backend_stop_reason_names_unimplemented_call() {
    use fission_dynamic::debug::session_json::event_json;
    use fission_dynamic::debug::types::DebugEvent;
    const MISSING: &str = "no_such_libc_function";
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/x64_dyn_puts.elf"
    );
    let mut backend = EmulatorBackend::new();
    backend.launch(fixture, &[]).expect("launch");
    // No stub answers the program's `puts` once it is renamed.
    let emu = backend.emulator.as_mut().expect("emulator");
    let slot = emu
        .binary
        .inner()
        .iat_symbols
        .iter()
        .find(|(_, name)| name.as_str() == "puts")
        .map(|(slot, _)| *slot)
        .expect("puts import");
    emu.binary
        .inner_mut()
        .iat_symbols
        .insert(slot, MISSING.to_string());
    drain_events(&mut backend);

    backend.continue_execution().expect("continue");
    assert_eq!(
        backend.stop_reason().as_deref(),
        Some("unimplemented:no_such_libc_function")
    );
    let events = drain_events(&mut backend);
    let call = events
        .iter()
        .find(|e| matches!(e, DebugEvent::UnimplementedCall { .. }))
        .unwrap_or_else(|| panic!("no unimplemented_call event in {events:?}"));
    let json = event_json(call);
    assert_eq!(json["event"], "unimplemented_call");
    assert_eq!(json["name"], MISSING);
    // The `call` instruction itself (`objdump -d`: `call 1001490 <puts@plt>`
    // at 0x1001456), not the PLT `jmp` at 0x1001490 the call went through.
    assert_eq!(json["address"], "0x1001456");

    backend.continue_execution().expect("continue again");
    assert_eq!(
        backend.stop_reason().as_deref(),
        Some("unimplemented:no_such_libc_function"),
        "the same call stops again"
    );
}

/// A return through an overwritten return address ends the session with
/// `SIGSEGV`, as the program does natively, not with an emulator error.
#[test]
fn backend_stop_reason_is_sigsegv_after_a_fetch_fault() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/compress_o2_stripped.elf"
    );
    let mut backend = EmulatorBackend::new();
    backend
        .launch(fixture, &["A".repeat(1500)])
        .expect("launch");
    backend.continue_execution().expect("continue");
    assert_eq!(backend.stop_reason().as_deref(), Some("signal:11"));
}

fn frame(callee: u64, call_site: u64, procedure: Option<&str>) -> CallFrame {
    CallFrame {
        callee,
        call_site,
        return_address: call_site + 5,
        sp_after_call: 0x7000_0000 - call_site,
        procedure: procedure.map(str::to_string),
        origin: FrameOrigin::Call,
    }
}

fn fixture_binary(path: &str) -> fission_loader::loader::LoadedBinary {
    let bytes = std::fs::read(path).expect("read fixture");
    fission_loader::loader::LoadedBinary::from_bytes(bytes, path.to_string()).expect("load fixture")
}

/// The innermost call is frame 0; a symbol is named only when one starts
/// exactly at the callee.
#[test]
fn backtrace_json_innermost_first() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/x64_dyn_puts.elf"
    );
    let binary = fixture_binary(path);
    let start = binary
        .inner()
        .functions
        .iter()
        .find(|f| !f.name.is_empty() && !f.is_scan_inferred())
        .expect("a named function");
    let frames = [
        frame(start.address, 0x10, None),
        frame(start.address + 1, 0x20, Some("strcpy")),
    ];
    let json = backtrace_json(&frames, 0, &binary);
    assert_eq!(json["action"], "backtrace");
    assert_eq!(json["total"], 2);
    let listed = json["frames"].as_array().expect("frames");
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0]["index"], 0);
    assert_eq!(listed[0]["call_site"], "0x20");
    assert_eq!(listed[0]["callee"], format!("0x{:x}", start.address + 1));
    assert_eq!(listed[0]["return_address"], "0x25");
    assert_eq!(listed[0]["procedure"], "strcpy");
    assert_eq!(listed[0]["origin"], "call");
    assert!(
        listed[0]["symbol"].is_null(),
        "a symbol starting one byte earlier is not the callee's: {json:#}"
    );
    assert_eq!(listed[1]["index"], 1);
    assert_eq!(listed[1]["symbol"], start.name);
    assert!(listed[1]["procedure"].is_null());
}

/// 100,000 nested calls list 256 frames, innermost first, and `total` counts
/// every live call, the ones the stack no longer holds included.
#[test]
fn backtrace_is_capped_with_total() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/x64_dyn_puts.elf"
    );
    let binary = fixture_binary(path);
    let frames: Vec<CallFrame> = (0..100_000u64)
        .map(|i| frame(0x4000 + i, 0x1000 + i, None))
        .collect();
    let json = backtrace_json(&frames, 7, &binary);
    assert_eq!(json["total"], 100_007);
    let listed = json["frames"].as_array().expect("frames");
    assert_eq!(listed.len(), 256);
    assert_eq!(listed[0]["call_site"], format!("0x{:x}", 0x1000 + 99_999));
    assert_eq!(listed[255]["index"], 255);
    assert_eq!(
        listed[255]["call_site"],
        format!("0x{:x}", 0x1000 + 99_999 - 255)
    );
}

/// Stopped inside a stub reached through the PLT, the real backend's top
/// frame is the stub's: its call site is the `call`, `procedure` its name.
#[test]
fn backtrace_names_the_stub_a_session_stopped_in() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/x64_dyn_puts.elf"
    );
    let mut backend = EmulatorBackend::new();
    backend.launch(fixture, &[]).expect("launch");
    let emu = backend.emulator.as_mut().expect("emulator");
    let slot = emu
        .binary
        .inner()
        .iat_symbols
        .iter()
        .find(|(_, name)| name.as_str() == "puts")
        .map(|(slot, _)| *slot)
        .expect("puts import");
    emu.binary
        .inner_mut()
        .iat_symbols
        .insert(slot, "no_such_libc_function".to_string());
    backend.continue_execution().expect("continue");
    let json = backtrace_payload(&backend).expect("backtrace");
    let top = &json["frames"][0];
    assert_eq!(top["procedure"], "no_such_libc_function", "{json:#}");
    assert_eq!(top["call_site"], "0x1001456", "{json:#}");
}

/// Stopped just after a call, a write watch on the return address the call
/// pushed, reverse-continue: the last write to that slot is the call's own
/// push, the machine is where the call left it, and the session reports the
/// write as a watchpoint stop. The payload carries the hit.
#[test]
fn reverse_continue_lands_on_the_call_that_pushed_the_return_slot() {
    use fission_dynamic::debug::session_json::reverse_continue_json;
    use fission_dynamic::debug::types::DebugEvent;
    use fission_emulator::reverse::ReverseOutcome;

    let mut backend = EmulatorBackend::new();
    backend.set_ttd_recording(64);
    backend.launch(&fixture(), &[]).expect("launch");
    // Into the fourth call the program makes, so the search starts past a
    // few snapshots.
    for _ in 0..3 {
        walk_to_a_call(&mut backend);
        backend.single_step().expect("step");
    }
    walk_to_a_call(&mut backend);
    backend.single_step().expect("step into the call");
    let slot = backend.fetch_registers(1).unwrap().get("RSP").expect("RSP");
    let entered = backend.execution_step().unwrap();
    // Run on past the call, then watch the slot.
    for _ in 0..200 {
        backend.single_step().expect("step");
    }
    backend
        .set_memory_breakpoint(slot, 8, fission_dynamic::debug::types::MemoryBpKind::Write)
        .expect("watch");
    let _ = drain_events(&mut backend);

    let outcome = backend.reverse_continue().expect("reverse-continue");
    let ReverseOutcome::Hit(hit) = &outcome else {
        panic!("no write found: {outcome:?}");
    };
    // The callee may have written the slot again (it is below its frame once
    // it returns); whatever wrote it last, the machine is at that write.
    assert!(hit.step >= entered, "landed before the call: {hit:?}");
    assert_eq!(backend.execution_step(), Some(hit.step));
    let events = drain_events(&mut backend);
    assert!(
        events.iter().any(|e| matches!(
            e,
            DebugEvent::WatchpointHit { address, .. } if *address == hit.address
        )),
        "{events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, DebugEvent::OutputString { .. })),
        "the search's replays reported guest output again: {events:?}"
    );

    let json = reverse_continue_json(&mut backend, 1, &outcome).expect("payload");
    assert_eq!(json["action"], "reverse_continue");
    assert_eq!(json["outcome"], "hit");
    assert_eq!(json["step"], hit.step);
    assert_eq!(json["hit"]["step"], hit.step);
    assert_eq!(json["hit"]["address"], format!("0x{:x}", hit.address));
    assert_eq!(json["hit"]["pc"], format!("0x{:x}", hit.pc));
    assert_eq!(json["hit"]["size"], hit.size);
    assert!(json["first_step"].is_null());
}

#[test]
fn reverse_continue_needs_a_recording_session() {
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");
    backend.single_step().expect("step");
    let sp = backend.fetch_registers(1).unwrap().get("RSP").expect("RSP");
    backend
        .set_memory_breakpoint(sp, 8, fission_dynamic::debug::types::MemoryBpKind::Write)
        .expect("watch");
    let error = backend.reverse_continue().expect_err("no recording");
    assert!(error.to_string().contains("--record"), "{error}");
}

/// No write in a recording that starts at step 0: `no_write`, nothing landed.
#[test]
fn reverse_continue_payload_for_no_write() {
    use fission_dynamic::debug::session_json::reverse_continue_json;
    use fission_emulator::reverse::ReverseOutcome;
    let json = |outcome: ReverseOutcome| {
        let mut backend = EmulatorBackend::new();
        backend.set_ttd_recording(64);
        backend.launch(&fixture(), &[]).expect("launch");
        backend.single_step().expect("step");
        reverse_continue_json(&mut backend, 1, &outcome).expect("payload")
    };
    let none = json(ReverseOutcome::NoWrite { searched_from: 1 });
    assert_eq!(none["outcome"], "no_write");
    assert!(none["hit"].is_null());
    assert!(none["first_step"].is_null());
    assert_eq!(none["searched_from"], 1, "where the search started");
    let cut = json(ReverseOutcome::HistoryTruncated { first_step: 4096 });
    assert_eq!(cut["outcome"], "history_truncated");
    assert_eq!(cut["first_step"], 4096);
    assert!(cut["hit"].is_null());
    assert!(cut["searched_from"].is_null());
}

fn dyn_puts_fixture() -> String {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/x64_dyn_puts.elf"
    )
    .to_string()
}

/// A range that begins on a mapped page and runs off the end of the highest
/// mapping: the bytes before the edge are the machine's, the rest are named
/// as unmapped rather than zero-filled or dropped.
#[test]
fn read_partial_marks_unmapped_bytes() {
    use fission_dynamic::debug::session_json::partial_read_json;

    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");
    let maps = backend.maps().expect("maps");
    let top = maps.last().expect("a mapping").end;
    let (bytes, unmapped) = backend
        .read_memory_masked(top - 4, 12)
        .expect("a partly mapped range");
    assert_eq!(bytes.len(), 12);
    assert_eq!(unmapped, vec![(top, top + 8)]);
    let exact = backend.read_memory(top - 4, 4).expect("the mapped part");
    assert_eq!(&bytes[..4], &exact[..]);

    let json = partial_read_json(top - 4, 12, &bytes, &unmapped);
    assert_eq!(json["action"], "read");
    assert_eq!(json["address"], format!("0x{:x}", top - 4));
    assert_eq!(json["size"], 12);
    let hex = json["bytes"].as_str().expect("hex");
    assert_eq!(hex.len(), 24);
    assert!(hex.ends_with("????????????????"), "{hex}");
    assert_eq!(
        json["unmapped"],
        serde_json::json!([[format!("0x{:x}", top), format!("0x{:x}", top + 8)]])
    );
}

/// Unmapped space at the start and in the middle, not only the tail.
#[test]
fn read_partial_of_a_fully_mapped_range_matches_a_plain_read() {
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");
    let sp = backend.fetch_registers(1).unwrap().get("RSP").expect("RSP");
    let plain = backend.read_memory(sp, 64).expect("read");
    let (bytes, unmapped) = backend.read_memory_masked(sp, 64).expect("masked");
    assert_eq!(bytes, plain);
    assert!(unmapped.is_empty());
    let (_, nothing) = backend.read_memory_masked(0x10, 16).expect("all unmapped");
    assert_eq!(nothing, vec![(0x10, 0x20)]);
}

/// Output is the VFS at the current step: after a seek back to before the
/// program wrote, it is empty again, and a seek forward restores it.
#[test]
fn output_after_seek_excludes_later_writes() {
    let mut backend = EmulatorBackend::new();
    backend.set_ttd_recording(64);
    backend.launch(&dyn_puts_fixture(), &[]).expect("launch");
    backend.continue_execution().expect("run to the end");
    let end = backend.execution_step().expect("a step count");
    let (out, err) = backend.output().expect("output");
    assert!(!out.is_empty(), "the fixture prints with puts");
    assert!(err.is_empty());

    backend.seek_step(1).expect("seek to the start");
    let (early, _) = backend.output().expect("output");
    assert!(
        early.is_empty(),
        "later writes leaked into step 1: {early:?}"
    );

    backend.seek_step(end).expect("seek forward again");
    assert_eq!(backend.output().expect("output").0, out);
}

#[test]
fn output_hex_round_trips_binary() {
    use fission_dynamic::debug::session_json::output_json;
    let stdout = [0x68, 0x69, 0x00, 0xff, 0xfe, 0x0a];
    let json = output_json(&stdout, b"oops");
    assert_eq!(json["action"], "output");
    assert_eq!(json["stdout"]["bytes"], 6);
    assert_eq!(json["stdout"]["hex"], "686900fffe0a");
    assert!(json["stdout"]["text"].as_str().unwrap().starts_with("hi\0"));
    assert_eq!(json["stderr"]["text"], "oops");
    assert_eq!(json["stderr"]["hex"], "6f6f7073");
    assert_eq!(json["stderr"]["bytes"], 4);
}

#[test]
fn maps_lists_image_stack_sorted_with_perms() {
    use fission_dynamic::debug::session_json::maps_json;
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");
    let json = maps_json(&backend.maps().expect("maps"));
    assert_eq!(json["action"], "maps");
    let maps = json["mappings"].as_array().expect("mappings");
    assert!(maps.len() >= 2, "{json:#}");
    let starts: Vec<u64> = maps
        .iter()
        .map(|m| {
            u64::from_str_radix(m["start"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
        })
        .collect();
    assert!(
        starts.windows(2).all(|w| w[0] < w[1]),
        "unsorted: {starts:?}"
    );
    assert!(maps.iter().all(|m| m["perms"].as_str().unwrap().len() == 3));
    assert!(
        maps.iter().any(|m| m["perms"] == "r-x"),
        "no code: {json:#}"
    );
    let sp = backend.fetch_registers(1).unwrap().get("RSP").expect("RSP");
    let stack = maps
        .iter()
        .find(|m| {
            let s = u64::from_str_radix(m["start"].as_str().unwrap().trim_start_matches("0x"), 16)
                .unwrap();
            let e = u64::from_str_radix(m["end"].as_str().unwrap().trim_start_matches("0x"), 16)
                .unwrap();
            s <= sp && sp < e
        })
        .expect("a mapping holds the stack pointer");
    assert_eq!(stack["perms"], "rw-");
    assert_eq!(stack["anon"], true);
}

#[test]
fn capabilities_list_new_ops() {
    use fission_dynamic::debug::{DebugOperation, OperationSupport};
    let report = EmulatorBackend::new().capabilities();
    for op in [
        DebugOperation::Backtrace,
        DebugOperation::ReverseContinue,
        DebugOperation::Output,
        DebugOperation::Maps,
        DebugOperation::MemBp,
    ] {
        let support = &report.operation(op).expect("listed").support;
        assert_eq!(support, &OperationSupport::Supported, "{op:?}");
    }
    let json = serde_json::to_value(&report).unwrap();
    let names: Vec<&str> = json["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["operation"].as_str().unwrap())
        .collect();
    for name in ["backtrace", "reverse_continue", "output", "maps", "mem_bp"] {
        assert!(names.contains(&name), "{name} missing: {names:?}");
    }
}

/// A thread's start address is where it started, not where it is now.
#[test]
fn the_thread_start_address_does_not_follow_the_program_counter() {
    let mut backend = EmulatorBackend::new();
    backend.launch(&fixture(), &[]).expect("launch");
    let start = |backend: &EmulatorBackend| {
        let state = backend.get_state();
        let thread = state.threads.values().next().expect("one thread");
        thread.start_address
    };
    let at_launch = start(&backend);
    assert_eq!(at_launch, backend.fetch_registers(1).expect("registers").pc);
    for _ in 0..3 {
        backend.single_step().expect("step");
    }
    assert_ne!(at_launch, backend.fetch_registers(1).expect("registers").pc);
    assert_eq!(start(&backend), at_launch);
}
