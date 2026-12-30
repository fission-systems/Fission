//! Where a signal a guest raised is delivered is a property of the guest.
//!
//! Linux delivers a signal a syscall queued on the way back to user mode:
//! before the next instruction runs. The emulator used to deliver it at the
//! end of whichever translation block the syscall sat in, and block ends move
//! with breakpoints, single steps, instruction budgets and what the block
//! cache already holds, so the same guest was terminated (or entered its
//! handler) at different steps depending on how it was run. These tests run
//! one guest that does `kill(getpid(), SIGTERM)` under every one of those
//! layouts and require one answer, checked against the architecture's rule
//! (the instruction after the syscall) and not just against each other.
//!
//! The program is spliced into the emulator's own fixture after its `read`
//! syscall (as in `guest_faults`), run only in Fission's emulator.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::os::LinuxEnv;
use fission_emulator::os::linux::signal::{SigAction, sig};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

/// Where the spliced code lands: the fixture maps file offset 0 at 0x400000.
pub(crate) const CODE: u64 = 0x40_0096;

/// `kill(getpid(), SIGTERM)` followed by instructions that must not run
/// before the signal is delivered, then an exit, then a handler.
///
/// ```text
/// +0   mov eax, 39        getpid
/// +5   syscall
/// +7   mov edi, eax
/// +9   mov esi, 15        SIGTERM
/// +14  mov eax, 62        kill
/// +19  syscall            <- raises the signal
/// +21  nop                <- first instruction after it
/// +22  inc rcx
/// +25  nop
/// +26  inc rcx
/// +29  mov eax, 60        exit(0)
/// +34  xor edi, edi
/// +36  syscall
/// +38  mov edi, 42        handler: exit(42)
/// +43  mov eax, 60
/// +48  syscall
/// ```
pub(crate) const PROGRAM: &[u8] = &[
    0xB8, 0x27, 0x00, 0x00, 0x00, // mov eax, 39
    0x0F, 0x05, // syscall
    0x89, 0xC7, // mov edi, eax
    0xBE, 0x0F, 0x00, 0x00, 0x00, // mov esi, 15
    0xB8, 0x3E, 0x00, 0x00, 0x00, // mov eax, 62
    0x0F, 0x05, // syscall (kill)
    0x90, // nop
    0x48, 0xFF, 0xC1, // inc rcx
    0x90, // nop
    0x48, 0xFF, 0xC1, // inc rcx
    0xB8, 0x3C, 0x00, 0x00, 0x00, // mov eax, 60
    0x31, 0xFF, // xor edi, edi
    0x0F, 0x05, // syscall (exit)
    0xBF, 0x2A, 0x00, 0x00, 0x00, // handler: mov edi, 42
    0xB8, 0x3C, 0x00, 0x00, 0x00, // mov eax, 60
    0x0F, 0x05, // syscall (exit)
];

/// The instruction right after the `kill` syscall: where Linux resumes (or
/// enters a handler's return frame) once the signal is delivered.
pub(crate) const AFTER_KILL: u64 = CODE + 21;
pub(crate) const HANDLER: u64 = CODE + 38;

/// Every instruction of [`PROGRAM`] that can run, by address.
const INSN_PCS: [u64; 12] = [
    CODE,
    CODE + 5,
    CODE + 7,
    CODE + 9,
    CODE + 14,
    CODE + 19,
    CODE + 21,
    CODE + 22,
    CODE + 25,
    CODE + 26,
    CODE + 29,
    CODE + 34,
];

pub(crate) fn build_guest(max_inst: u64, ttd_interval: u64, handler: bool) -> Emulator {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_concolic_branch_sys.elf");
    let mut bytes = std::fs::read(&path).expect("read fixture");
    bytes.splice(0x96..0x96, PROGRAM.iter().copied());
    for field in [0x60, 0x68] {
        let old = u64::from_le_bytes(bytes[field..field + 8].try_into().unwrap());
        bytes[field..field + 8].copy_from_slice(&(old + PROGRAM.len() as u64).to_le_bytes());
    }
    let binary = LoadedBinary::from_bytes(bytes, format!("{}-signal", path.display())).unwrap();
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
    emu.seed_stdin(b"A");
    if handler {
        assert!(
            emu.signals
                .set_action(sig::SIGTERM, SigAction::Handler(HANDLER), 0)
        );
    }
    emu
}

/// What the guest, or its parent, could tell about where the run ended.
#[derive(Debug, PartialEq)]
struct End {
    exit_signal: Option<i32>,
    exit_reason: Option<String>,
    exit_code: Option<u32>,
    pc: u64,
    inst_count: u64,
    rcx: u64,
}

fn end_of(emu: &mut Emulator) -> End {
    End {
        exit_signal: emu.exit_signal,
        exit_reason: emu.metrics.exit_reason.clone(),
        exit_code: emu.exit_code,
        pc: emu.pc,
        inst_count: emu.inst_count,
        rcx: emu.read_register_u64("RCX").unwrap(),
    }
}

/// Run to the end with no help: the reference every layout has to match.
fn unbounded(handler: bool) -> End {
    let mut emu = build_guest(4096, 0, handler);
    emu.resume().expect("run");
    end_of(&mut emu)
}

/// Run until the process is gone, stepping over breakpoints in `stops`.
fn finish(emu: &mut Emulator) {
    for _ in 0..64 {
        match emu.resume().expect("run") {
            RunOutcome::HitBreakpoint(_) => continue,
            RunOutcome::ProcessExited | RunOutcome::Halted => return,
            RunOutcome::HitBudget => emu.max_inst = Some(4096),
            other => panic!("unexpected stop {other:?}"),
        }
    }
    panic!("the guest did not finish");
}

/// The unbounded run is terminated by the signal at the instruction right
/// after the syscall that raised it, and nothing after it ran.
#[test]
fn a_guest_kill_terminates_at_the_instruction_after_the_syscall() {
    let end = unbounded(false);
    assert_eq!(end.exit_signal, Some(sig::SIGTERM));
    assert_eq!(end.exit_reason.as_deref(), Some("signal"));
    assert_eq!(end.exit_code, None, "killed by the signal, not exited");
    assert_eq!(
        end.pc, AFTER_KILL,
        "Linux delivers on return from the syscall, before the next instruction"
    );
    assert_ne!(end.rcx, 0, "the syscall instruction itself clobbers rcx");
}

/// One answer however the run is cut: single steps, a budget ending at every
/// offset through the raising block, a breakpoint on every instruction.
#[test]
fn a_guest_kill_is_delivered_at_one_step_on_every_layout() {
    let want = unbounded(false);

    // Single-stepped, the way a debugger moves.
    let mut stepped = build_guest(4096, 0, false);
    for _ in 0..4096 {
        if stepped.step_instruction().expect("step") == RunOutcome::ProcessExited {
            break;
        }
    }
    assert_eq!(end_of(&mut stepped), want, "single-stepped");

    // A budget ending at every offset, then the rest of the run.
    for k in 1..=want.inst_count + 2 {
        let mut emu = build_guest(k, 0, false);
        let first = emu.resume().expect("budgeted run");
        if first != RunOutcome::ProcessExited {
            emu.max_inst = Some(4096);
            finish(&mut emu);
        }
        assert_eq!(end_of(&mut emu), want, "budget slice ending at step {k}");
    }

    // A breakpoint on each instruction of the program, one at a time.
    for pc in INSN_PCS {
        let mut emu = build_guest(4096, 0, false);
        emu.set_breakpoint(pc);
        finish(&mut emu);
        assert_eq!(end_of(&mut emu), want, "breakpoint at {pc:#x}");
    }

    // All of them at once.
    let mut emu = build_guest(4096, 0, false);
    for pc in INSN_PCS {
        emu.set_breakpoint(pc);
    }
    finish(&mut emu);
    assert_eq!(end_of(&mut emu), want, "breakpoints everywhere");
}

/// Block ends also follow what the cache holds: a block decoded before a
/// breakpoint (or after a flush) is cut elsewhere than a fresh one. Run the
/// program once to fill the cache, then again from the start.
#[test]
fn a_guest_kill_is_delivered_at_one_step_whatever_the_cache_holds() {
    let want = unbounded(false);
    let mut emu = build_guest(4096, 0, false);
    // Decode the tail of the program as blocks of its own first.
    emu.set_breakpoint(CODE + 7);
    assert_eq!(
        emu.resume().expect("run"),
        RunOutcome::HitBreakpoint(CODE + 7)
    );
    emu.clear_breakpoint(CODE + 7);
    emu.set_breakpoint(AFTER_KILL);
    let outcome = emu.resume().expect("run to the kill");
    // The signal is delivered before the breakpoint at the next instruction
    // could be reached: the process is already gone.
    assert_eq!(outcome, RunOutcome::ProcessExited);
    assert_eq!(end_of(&mut emu), want);
}

/// A signal with a handler is entered at the same step, with the same return
/// frame, on every path: right after the `kill` syscall, returning to the
/// instruction after it.
#[test]
fn a_handler_is_entered_at_one_step_on_every_layout() {
    // (inst_count, pc, the return address pushed for the handler)
    fn at_handler(emu: &mut Emulator) -> (u64, u64, u64) {
        let rsp = emu.read_register_u64("RSP").unwrap();
        let ram = emu.state.ram_space();
        let ret = emu.state.read_space(ram, rsp, 8).expect("frame");
        (
            emu.inst_count,
            emu.pc,
            u64::from_le_bytes(ret.try_into().unwrap()),
        )
    }

    let mut reference = build_guest(4096, 0, true);
    reference.set_breakpoint(HANDLER);
    assert_eq!(
        reference.resume().expect("run"),
        RunOutcome::HitBreakpoint(HANDLER)
    );
    let want = at_handler(&mut reference);
    assert_eq!(want.1, HANDLER);
    assert_eq!(
        want.2, AFTER_KILL,
        "the handler returns to the instruction after the syscall"
    );
    let kill_step = want.0;

    // Single-stepped.
    let mut stepped = build_guest(4096, 0, true);
    for _ in 0..4096 {
        stepped.step_instruction().expect("step");
        if stepped.pc == HANDLER {
            break;
        }
    }
    assert_eq!(at_handler(&mut stepped), want, "single-stepped");

    // A budget ending at every offset up to the kill, then on to the handler.
    for k in 1..=kill_step + 2 {
        let mut emu = build_guest(k, 0, true);
        emu.set_breakpoint(HANDLER);
        emu.resume().expect("budgeted run");
        if emu.pc != HANDLER {
            emu.max_inst = Some(4096);
            assert_eq!(
                emu.resume().expect("on to the handler"),
                RunOutcome::HitBreakpoint(HANDLER),
                "budget {k}"
            );
        }
        assert_eq!(
            at_handler(&mut emu),
            want,
            "budget slice ending at step {k}"
        );
    }

    // A breakpoint on each instruction before the handler.
    for pc in INSN_PCS {
        let mut emu = build_guest(4096, 0, true);
        emu.set_breakpoint(pc);
        emu.set_breakpoint(HANDLER);
        loop {
            match emu.resume().expect("run") {
                RunOutcome::HitBreakpoint(at) if at == HANDLER => break,
                RunOutcome::HitBreakpoint(_) => {}
                other => panic!("breakpoint {pc:#x}: unexpected stop {other:?}"),
            }
        }
        assert_eq!(at_handler(&mut emu), want, "breakpoint at {pc:#x}");
    }
}

/// Several signals deliverable at one boundary are delivered in one rule
/// (Linux's `next_signal`: synchronous signals first, then the lowest
/// number), and a second one before the first handler's first
/// instruction (its frame returns to that handler's entry), as Linux does on
/// the way back to user mode. One signal per boundary left the rest for a
/// boundary that moves with the block layout.
#[test]
fn every_deliverable_signal_is_delivered_at_one_boundary_lowest_first() {
    let first = HANDLER;
    let second = CODE + 43;
    // Budget 0: the run delivers and stops without retiring an instruction.
    let mut emu = build_guest(0, 0, false);
    assert!(
        emu.signals
            .set_action(sig::SIGUSR2, SigAction::Handler(second), 0)
    );
    assert!(
        emu.signals
            .set_action(sig::SIGUSR1, SigAction::Handler(first), 0)
    );
    assert!(emu.signals.queue(sig::SIGUSR2));
    assert!(emu.signals.queue(sig::SIGUSR1));
    let entry = emu.pc;
    assert_eq!(emu.resume().expect("run"), RunOutcome::HitBudget);
    assert_eq!(emu.inst_count, 0);
    assert_eq!(
        emu.pc, second,
        "the second signal's handler is the one running"
    );
    let rsp = emu.read_register_u64("RSP").unwrap();
    let ram = emu.state.ram_space();
    let ret = emu.state.read_space(ram, rsp, 8).expect("frame");
    assert_eq!(
        u64::from_le_bytes(ret.try_into().unwrap()),
        first,
        "its frame returns to the first handler's entry: SIGUSR1 (lower) went first"
    );
    assert_eq!(
        emu.signals.pending, 0,
        "nothing deliverable left for a later boundary"
    );
    assert_ne!(entry, first);
}

/// A synchronous signal (SIGSEGV) and a lower-numbered one (SIGUSR1, 10 < 11)
/// become deliverable together -- here as an unblock would make them -- and
/// Linux's `next_signal` (kernel/signal.c, `SYNCHRONOUS_MASK`) delivers the
/// synchronous one first. The later delivery is the handler that runs, and
/// its frame returns to the first one's entry.
#[test]
fn a_synchronous_signal_is_delivered_before_a_lower_numbered_one() {
    let usr1_handler = HANDLER;
    let segv_handler = CODE + 43;
    let mut emu = build_guest(0, 0, false);
    assert!(
        emu.signals
            .set_action(sig::SIGUSR1, SigAction::Handler(usr1_handler), 0)
    );
    assert!(
        emu.signals
            .set_action(sig::SIGSEGV, SigAction::Handler(segv_handler), 0)
    );
    let both = (1u64 << (sig::SIGUSR1 - 1)) | (1u64 << (sig::SIGSEGV - 1));
    emu.signals.set_blocked_mask(both);
    assert!(emu.signals.queue(sig::SIGUSR1));
    assert!(emu.signals.queue(sig::SIGSEGV));
    emu.signals.set_blocked_mask(0);
    assert_eq!(emu.resume().expect("run"), RunOutcome::HitBudget);
    assert_eq!(emu.inst_count, 0);
    assert_eq!(
        emu.pc, usr1_handler,
        "the later delivery (SIGUSR1) is the handler that runs"
    );
    let rsp = emu.read_register_u64("RSP").unwrap();
    let ram = emu.state.ram_space();
    let ret = emu.state.read_space(ram, rsp, 8).expect("frame");
    assert_eq!(
        u64::from_le_bytes(ret.try_into().unwrap()),
        segv_handler,
        "its frame returns to SIGSEGV's handler entry: SIGSEGV went first"
    );
}

/// A signal the host queued is delivered before the run's first instruction,
/// which moves the pc to the handler's entry. A breakpoint there is where the
/// guest stops, even on the run's first iteration: only an address the run is
/// *leaving* (a `continue` from a breakpoint) is exempt.
#[test]
fn a_breakpoint_on_the_handler_entry_is_honoured_after_a_first_iteration_delivery() {
    let mut emu = build_guest(4096, 0, true);
    assert!(emu.signals.queue(sig::SIGTERM));
    emu.set_breakpoint(HANDLER);
    let entry = emu.pc;
    assert_eq!(
        emu.resume().expect("run"),
        RunOutcome::HitBreakpoint(HANDLER)
    );
    assert_eq!((emu.pc, emu.inst_count), (HANDLER, 0));
    assert_eq!(emu.exit_code, None, "the handler did not run");

    // Control: a breakpoint where the run starts, with nothing delivered, is
    // still left behind by the first resume.
    let mut plain = build_guest(4096, 0, true);
    plain.set_breakpoint(entry);
    assert!(
        !matches!(plain.resume().expect("run"), RunOutcome::HitBreakpoint(pc) if pc == entry),
        "continuing from a breakpoint leaves its address"
    );
}
