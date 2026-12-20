//! The shadow call stack: a frame for every p-code `CALL`/`CALLIND` the
//! guest makes, dropped when control reaches the frame's return address with
//! the stack pointer above the slot the call left.
//!
//! The programs are hand-assembled x86-64 on one page of a bare-metal
//! machine, except the stub test, which needs an import and uses the
//! committed `x64_dyn_puts.elf` fixture (addresses from `objdump -d`).

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::os::{BareMetalEnv, LinuxEnv};
use fission_emulator::pcode::page_map::prot;
use fission_emulator::{CallFrame, FrameOrigin};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x1000_0000;
const STACK_TOP: u64 = 0x2000_0000;
/// The stack pointer every program starts with.
const SP0: u64 = STACK_TOP - 0x2000;

/// Lay `pieces` out at their offsets on one page, padding with `nop`.
fn assemble(pieces: &[(u64, &[u8])]) -> Vec<u8> {
    let mut page = vec![0x90u8; 0x100];
    for (offset, bytes) in pieces {
        let at = *offset as usize;
        page[at..at + bytes.len()].copy_from_slice(bytes);
    }
    page
}

fn machine(code: &[u8], max_inst: u64) -> Emulator {
    machine_with_ttd(code, max_inst, 0)
}

fn machine_with_ttd(code: &[u8], max_inst: u64, ttd_interval: u64) -> Emulator {
    // Only here to give the frontend a load spec to resolve x86-64 from.
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_static_printf_malloc.elf");
    let binary = LoadedBinary::from_file(&path).expect("committed fixture loads");
    let load_spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("an x86-64 frontend");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");

    let mut state = MachineState::new();
    let ram = state.ram_space();
    state
        .page_map
        .map_region(CODE, 0x1000, prot::VALID | prot::RWX, true);
    state
        .page_map
        .map_region(STACK_TOP - 0x10000, 0x10000, prot::VALID | prot::RW, true);
    state.write_space(ram, CODE, code).expect("code fits");

    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(BareMetalEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(max_inst));
    if ttd_interval > 0 {
        emu = emu.with_ttd(ttd_interval);
    }
    emu.pc = CODE;
    emu.write_register_u64("RSP", SP0).unwrap();
    emu
}

fn frame(callee: u64, call_site: u64, return_address: u64, sp_after_call: u64) -> CallFrame {
    CallFrame {
        callee: CODE + callee,
        call_site: CODE + call_site,
        return_address: CODE + return_address,
        sp_after_call,
        procedure: None,
        origin: FrameOrigin::Call,
    }
}

/// Run to `offset` (a breakpoint there) and return the call stack.
fn run_to(emu: &mut Emulator, offset: u64) -> Vec<CallFrame> {
    let address = CODE + offset;
    emu.set_breakpoint(address);
    let outcome = emu.resume().expect("run");
    emu.clear_breakpoint(address);
    assert_eq!(
        outcome,
        RunOutcome::HitBreakpoint(address),
        "pc=0x{:x}",
        emu.pc
    );
    emu.call_stack().to_vec()
}

/// `main` calls `f`, `f` calls `g`, `g` calls `h`; each returns.
///
/// ```text
/// 00: call 20      ; main -> f
/// 05: jmp 05
/// 20: call 40      ; f -> g
/// 25: ret
/// 40: call 60      ; g -> h
/// 45: ret
/// 60: ret
/// ```
fn nested() -> Vec<u8> {
    assemble(&[
        (0x00, &[0xE8, 0x1B, 0, 0, 0]),
        (0x05, &[0xEB, 0xFE]),
        (0x20, &[0xE8, 0x1B, 0, 0, 0]),
        (0x25, &[0xC3]),
        (0x40, &[0xE8, 0x1B, 0, 0, 0]),
        (0x45, &[0xC3]),
        (0x60, &[0xC3]),
    ])
}

#[test]
fn nested_calls_build_and_unwind() {
    let mut emu = machine(&nested(), 1_000);
    assert!(emu.call_stack().is_empty());
    let f = frame(0x20, 0x00, 0x05, SP0 - 8);
    let g = frame(0x40, 0x20, 0x25, SP0 - 16);
    let h = frame(0x60, 0x40, 0x45, SP0 - 24);

    assert_eq!(run_to(&mut emu, 0x20), vec![f.clone()]);
    assert_eq!(
        run_to(&mut emu, 0x60),
        vec![f.clone(), g.clone(), h],
        "outermost first"
    );
    assert_eq!(run_to(&mut emu, 0x45), vec![f.clone(), g]);
    assert_eq!(run_to(&mut emu, 0x25), vec![f]);
    assert_eq!(run_to(&mut emu, 0x05), vec![]);
}

/// `f(n)` calls itself until `n` reaches zero.
///
/// ```text
/// 00: mov ecx, N
/// 05: call 20
/// 0a: jmp 0a
/// 20: dec ecx
/// 22: jz 29
/// 24: call 20
/// 29: ret
/// ```
fn recursion(depth: u32) -> Vec<u8> {
    let n = depth.to_le_bytes();
    assemble(&[
        (0x00, &[0xB9, n[0], n[1], n[2], n[3]]),
        (0x05, &[0xE8, 0x16, 0, 0, 0]),
        (0x0A, &[0xEB, 0xFE]),
        (0x20, &[0xFF, 0xC9]),
        (0x22, &[0x74, 0x05]),
        (0x24, &[0xE8, 0xF7, 0xFF, 0xFF, 0xFF]),
        (0x29, &[0xC3]),
    ])
}

#[test]
fn recursion_depth_tracks_exactly() {
    const DEPTH: usize = 1_000;
    let mut emu = machine(&recursion(DEPTH as u32), 100_000);
    let deepest = run_to(&mut emu, 0x29);
    assert_eq!(deepest.len(), DEPTH);
    assert_eq!(deepest[0], frame(0x20, 0x05, 0x0A, SP0 - 8));
    for (level, frame_at) in deepest.iter().enumerate().skip(1) {
        assert_eq!(
            *frame_at,
            frame(0x20, 0x24, 0x29, SP0 - 8 * (level as u64 + 1)),
            "level {level}"
        );
    }
    // Each `ret` comes back to 0x29 one level up.
    emu.set_breakpoint(CODE + 0x29);
    for remaining in (1..DEPTH).rev() {
        assert_eq!(
            emu.resume().unwrap(),
            RunOutcome::HitBreakpoint(CODE + 0x29)
        );
        assert_eq!(emu.call_stack(), &deepest[..remaining]);
    }
    emu.clear_breakpoint(CODE + 0x29);
    assert!(run_to(&mut emu, 0x0A).is_empty());
}

/// `f` ends with a jump into `g` instead of a call: `g` runs in `f`'s frame
/// and its `ret` returns to `f`'s caller.
///
/// ```text
/// 00: call 20
/// 05: jmp 05
/// 20: jmp 40
/// 40: ret
/// ```
#[test]
fn tail_jump_keeps_caller_frame() {
    let code = assemble(&[
        (0x00, &[0xE8, 0x1B, 0, 0, 0]),
        (0x05, &[0xEB, 0xFE]),
        (0x20, &[0xEB, 0x1E]),
        (0x40, &[0xC3]),
    ]);
    let mut emu = machine(&code, 1_000);
    assert_eq!(
        run_to(&mut emu, 0x40),
        vec![frame(0x20, 0x00, 0x05, SP0 - 8)]
    );
    assert!(run_to(&mut emu, 0x05).is_empty());
}

/// Three nested calls, then the innermost restores a stack pointer and jumps
/// to an address, the way `longjmp` lands in an outer function.
///
/// ```text
/// 00: call 20
/// 05: jmp 05
/// 20: call 40
/// 25: jmp 25
/// 40: call 60
/// 45: jmp 45
/// 60: mov rsp, rbx
/// 63: jmp rax
/// ```
fn long_jump() -> Vec<u8> {
    assemble(&[
        (0x00, &[0xE8, 0x1B, 0, 0, 0]),
        (0x05, &[0xEB, 0xFE]),
        (0x20, &[0xE8, 0x1B, 0, 0, 0]),
        (0x25, &[0xEB, 0xFE]),
        (0x40, &[0xE8, 0x1B, 0, 0, 0]),
        (0x45, &[0xEB, 0xFE]),
        (0x60, &[0x48, 0x89, 0xDC]),
        (0x63, &[0xFF, 0xE0]),
    ])
}

fn long_jump_to(target: u64, sp: u64) -> Vec<CallFrame> {
    let mut emu = machine(&long_jump(), 1_000);
    emu.write_register_u64("RAX", CODE + target).unwrap();
    emu.write_register_u64("RBX", sp).unwrap();
    assert_eq!(run_to(&mut emu, 0x60).len(), 3);
    run_to(&mut emu, target)
}

#[test]
fn longjmp_style_pop_drops_all_inner_frames() {
    let f = frame(0x20, 0x00, 0x05, SP0 - 8);
    let g = frame(0x40, 0x20, 0x25, SP0 - 16);
    let h = frame(0x60, 0x40, 0x45, SP0 - 24);
    // Back to `main`, with `main`'s stack pointer: every frame goes.
    assert_eq!(long_jump_to(0x05, SP0), vec![]);
    // Back into `f`, just above the slot `f`'s call to `g` left: `g`'s
    // frame and `h`'s go, `f`'s stays.
    assert_eq!(long_jump_to(0x25, SP0 - 8), vec![f.clone()]);
    // The same address with the stack pointer *at* that slot, not above it,
    // is not a return: nothing goes.
    assert_eq!(long_jump_to(0x25, SP0 - 16), vec![f, g, h]);
}

/// The i386 way to read the program counter: a call to the next
/// instruction, whose return address is popped instead of returned to. The
/// x86 SLEIGH spec lifts it as the push it is, with no `CALL`, so it leaves
/// no frame behind.
///
/// ```text
/// 00: call 05
/// 05: pop rbx
/// 06: jmp 06
/// ```
#[test]
fn get_pc_call_leaves_no_frame() {
    let code = assemble(&[
        (0x00, &[0xE8, 0x00, 0, 0, 0]),
        (0x05, &[0x5B]),
        (0x06, &[0xEB, 0xFE]),
    ]);
    let mut emu = machine(&code, 1_000);
    assert!(run_to(&mut emu, 0x05).is_empty());
    assert_eq!(emu.read_register_u64("RSP").unwrap(), SP0 - 8, "it pushed");
    assert!(run_to(&mut emu, 0x06).is_empty());
}

#[test]
fn seek_restores_call_stack() {
    const DEPTH: usize = 40;
    let mut emu = machine_with_ttd(&recursion(DEPTH as u32), 100_000, 1);
    let deepest = run_to(&mut emu, 0x29);
    assert_eq!(deepest.len(), DEPTH);
    let step = emu.inst_count;
    assert!(run_to(&mut emu, 0x0A).is_empty());

    emu.ttd_seek(step).expect("seek back");
    assert_eq!(emu.inst_count, step);
    assert_eq!(emu.call_stack(), &deepest[..]);

    // And the restored stack goes on unwinding from there.
    assert!(run_to(&mut emu, 0x0A).is_empty());
}

/// Stepping one instruction at a time and running whole blocks to the same
/// instruction count leave the same stack, at every count.
#[test]
fn call_stack_same_under_step_and_continue() {
    for code in [nested(), recursion(6), long_jump()] {
        let setup = |emu: &mut Emulator| {
            emu.write_register_u64("RAX", CODE + 0x25).unwrap();
            emu.write_register_u64("RBX", SP0 - 8).unwrap();
        };
        let mut stepped = machine(&code, 10_000);
        setup(&mut stepped);
        let mut seen_frames = false;
        for count in 1..=60u64 {
            assert_eq!(stepped.step_instruction().unwrap(), RunOutcome::Stepped);
            let mut run = machine(&code, count);
            setup(&mut run);
            assert_eq!(run.resume().unwrap(), RunOutcome::HitBudget);
            assert_eq!(run.inst_count, count);
            assert_eq!(
                run.call_stack(),
                stepped.call_stack(),
                "after {count} instructions"
            );
            seen_frames |= !stepped.call_stack().is_empty();
        }
        assert!(seen_frames, "the program made no call");
    }
}

// ── A call into an HLE stub through the PLT (`x64_dyn_puts.elf`) ───────────

/// `_start`'s `call _start_c` calls its own fall-through, which lifts as a
/// push (see `get_pc_call_leaves_no_frame`), and `_start_c` jumps to this
/// PLT entry: the instruction that enters `__libc_start_main`'s stub.
const START_MAIN_PLT: u64 = 0x100_1480;
const MAIN: u64 = 0x100_1440;
const CALL_PUTS: u64 = 0x100_1456;
const PUTS_PLT: u64 = 0x100_1490;
const AFTER_CALL: u64 = 0x100_145b;
const MISSING: &str = "no_such_libc_function";

fn launch_puts(rename: bool) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_puts.elf");
    let binary = LoadedBinary::from_file(&path).expect("load fixture");
    let mut state = MachineState::new();
    let image = fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("image");
    let spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&spec)
        .expect("frontends")
        .remove(0);
    let arch = ArchInfo::from_language_id(spec.pair.language_id.as_str(), Some(&binary))
        .expect("architecture");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(20_000));
    emu.set_host_stdout_echo(false);
    emu.apply_linux_image(image).expect("apply image");
    if rename {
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
    }
    emu
}

#[test]
fn stub_call_frame_has_procedure_name() {
    let mut emu = launch_puts(true);
    emu.set_strict_hle(true);
    let outcome = emu.resume().expect("run");
    assert!(
        matches!(outcome, RunOutcome::Unimplemented { .. }),
        "{outcome:?}"
    );
    let stack = emu.call_stack().to_vec();
    let rsp = emu.read_register_u64("RSP").unwrap();
    let top = stack.last().expect("a frame for the call");
    assert_eq!(
        *top,
        CallFrame {
            callee: PUTS_PLT,
            call_site: CALL_PUTS,
            return_address: AFTER_CALL,
            sp_after_call: rsp,
            procedure: Some(MISSING.to_string()),
            origin: FrameOrigin::Call,
        },
        "the real `call`, not the PLT jump, and the stub's name"
    );
    // `main` was entered by `__libc_start_main`'s stub, which no call
    // reached: its frame's call site is the instruction that entered it.
    assert_eq!(stack.len(), 2, "{stack:x?}");
    assert_eq!(
        (
            stack[0].callee,
            stack[0].call_site,
            stack[0].procedure.as_deref()
        ),
        (MAIN, START_MAIN_PLT, None)
    );
}

#[test]
fn stub_return_pops_its_frame() {
    let mut emu = launch_puts(false);
    emu.set_breakpoint(PUTS_PLT);
    assert_eq!(emu.resume().unwrap(), RunOutcome::HitBreakpoint(PUTS_PLT));
    let at_call = emu.call_stack().to_vec();
    assert_eq!(at_call.last().map(|f| f.call_site), Some(CALL_PUTS));
    emu.set_breakpoint(AFTER_CALL);
    assert_eq!(emu.resume().unwrap(), RunOutcome::HitBreakpoint(AFTER_CALL));
    assert_eq!(emu.call_stack(), &at_call[..at_call.len() - 1]);
    // `main`'s own `ret` (to the stub that ends the process) leaves nothing.
    emu.clear_breakpoint(PUTS_PLT);
    emu.clear_breakpoint(AFTER_CALL);
    assert_eq!(emu.resume().unwrap(), RunOutcome::ProcessExited);
    assert!(emu.call_stack().is_empty(), "{:x?}", emu.call_stack());
}
