//! Acceptance fixture for debugging a whole stripped program: ncompress 4.2.4
//! at `-O2`, stripped (see `fixtures/compress_o2_stripped.PROVENANCE.md`).
//!
//! Expected outcomes are the ones the program is documented to produce: a long
//! first argument overflows a fixed buffer (CVE-2001-1413), a shorter one is
//! rejected with ENAMETOOLONG. Both need the libc stubs the program calls to be
//! honest, so a missed stub fails the run rather than being skipped.
use fission_emulator::os::linux::{ProcessArgs, loader};
use fission_emulator::{MachineState, arch::ArchInfo, core::Emulator, os::LinuxEnv};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;
use std::path::PathBuf;

const SIGSEGV: i32 = 11;

fn launch_compress(args: &[&str], stdin: Option<&[u8]>) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/compress_o2_stripped.elf");
    let binary = LoadedBinary::from_file(&path).unwrap();
    let mut state = MachineState::new();
    let mut argv = vec!["compress".to_string()];
    argv.extend(args.iter().map(|a| a.to_string()));
    let image = loader::load_elf_with_args(
        &mut state,
        &binary,
        &ProcessArgs {
            argv,
            ..Default::default()
        },
    )
    .unwrap();
    let spec = binary.load_spec().unwrap().clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&spec)
        .unwrap()
        .remove(0);
    let arch = ArchInfo::from_language_id(spec.pair.language_id.as_str(), Some(&binary)).unwrap();
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new())).unwrap();
    emu.set_host_stdout_echo(false);
    emu.apply_linux_image(image).unwrap();
    if let Some(data) = stdin {
        emu.seed_stdin(data);
    }
    emu
}

#[test]
fn long_name_crashes_with_sigsegv() {
    let name = "A".repeat(1500);
    let mut emu = launch_compress(&[&name], None);
    emu.max_inst = Some(5_000_000);
    emu.set_strict_hle(true);
    emu.run().unwrap();
    assert_eq!(
        emu.metrics.hle_miss_total(),
        0,
        "{} {:?}",
        emu.metrics.summary_line(),
        emu.metrics.hle_misses
    );
    assert_eq!(emu.exit_signal, Some(SIGSEGV));
}

#[test]
fn name_of_900_exits_1_with_message() {
    let name = "A".repeat(900);
    let mut emu = launch_compress(&[&name], None);
    emu.max_inst = Some(5_000_000);
    emu.set_strict_hle(true);
    emu.run().unwrap();
    assert_eq!(
        emu.metrics.hle_miss_total(),
        0,
        "{} {:?}",
        emu.metrics.summary_line(),
        emu.metrics.hle_misses
    );
    assert_eq!(emu.exit_code, Some(1));
    assert!(String::from_utf8_lossy(&emu.guest_stderr_bytes()).contains("File name too long"));
}

/// `strcpy(tempname, *fileptr)` in `comprexx` (`objdump -d`: `call 1004f60
/// <strcpy@plt>` at 0x1002f01, destination `rbp-0x550`). A 1,500-byte name
/// runs 1,368 bytes into the buffer's frame and over the function's return
/// slot, which a watch on those eight bytes has to see even though the write
/// starts far below them and is made by a stub, not by guest code.
const STRCPY_CALL: u64 = 0x1002f01;

#[test]
fn strcpy_over_watched_slot_hits_at_call_site() {
    use fission_emulator::core::RunOutcome;
    let name = "A".repeat(1500);
    let mut emu = launch_compress(&[&name], None);
    emu.max_inst = Some(5_000_000);
    emu.set_strict_hle(true);
    emu.set_breakpoint(STRCPY_CALL);
    assert_eq!(
        emu.resume().unwrap(),
        RunOutcome::HitBreakpoint(STRCPY_CALL)
    );
    // The frame of the function making the call: its return address sits
    // where the stack pointer was right after the call into it.
    let frame = emu.call_stack().last().expect("a frame").clone();
    let slot = frame.sp_after_call;
    let ram = emu.state.ram_space();
    let saved = emu.state.read_space(ram, slot, 8).unwrap();
    assert_eq!(
        u64::from_le_bytes(saved.try_into().unwrap()),
        frame.return_address,
        "0x{slot:X} is not the return slot"
    );
    let dest = emu.read_register_u64("RDI").unwrap();
    assert!(
        dest < slot && slot + 8 <= dest + 1501,
        "the copy misses the slot"
    );
    emu.clear_breakpoint(STRCPY_CALL);
    emu.set_watchpoint(slot, 8, false, true);

    let outcome = emu.resume().unwrap();
    let RunOutcome::HitWatchpoint(hit) = outcome else {
        panic!("the strcpy over the watched slot did not stop the run: {outcome:?}");
    };
    assert!(hit.write);
    assert_eq!(hit.pc, STRCPY_CALL, "not attributed to the call site");
    assert_eq!(hit.procedure.as_deref(), Some("strcpy"));
    assert_eq!(hit.address, dest);
    assert_eq!(hit.size, 1501);
    assert_eq!(hit.value, u64::from_le_bytes(*b"AAAAAAAA"));
    // Stopped after the stub returned, on the instruction after the call.
    assert_eq!(emu.pc, STRCPY_CALL + 5);
}

/// The acceptance scenario at the engine: run the 1,500-character name to
/// the crash, watch the return slot the crash came from, and reverse-continue
/// to the write that clobbered it -- `strcpy`, called at its call site.
///
/// The slot is read off the crash itself, not assumed: the fault is the
/// `ret` of the overflowed frame fetching from the address it popped, so the
/// program counter is that popped value and the eight bytes just below the
/// stack pointer (`ret` added eight to it) are where it was popped from. The
/// test checks both before relying on them.
#[test]
fn reverse_continue_from_crash_lands_on_strcpy() {
    use fission_emulator::reverse::ReverseOutcome;
    let name = "A".repeat(1500);
    let mut emu = launch_compress(&[&name], None).with_ttd(4096);
    emu.record_ttd_snapshot();
    emu.max_inst = Some(5_000_000);
    emu.set_strict_hle(true);
    emu.run().unwrap();
    assert_eq!(emu.exit_signal, Some(SIGSEGV));
    let crash_step = emu.inst_count;

    let popped = u64::from_le_bytes(*b"AAAAAAAA");
    assert_eq!(emu.pc, popped, "the fault is not a return into the name");
    let slot = emu.read_register_u64("RSP").unwrap() - 8;
    let ram = emu.state.ram_space();
    let saved = emu.state.read_space(ram, slot, 8).unwrap();
    assert_eq!(
        saved, b"AAAAAAAA",
        "0x{slot:X} is not the slot `ret` popped"
    );

    emu.set_watchpoint(slot, 8, false, true);
    let outcome = emu.reverse_continue(None).unwrap();
    let ReverseOutcome::Hit(hit) = outcome else {
        panic!("no write to the return slot found: {outcome:?}");
    };
    assert_eq!(hit.procedure.as_deref(), Some("strcpy"));
    assert_eq!(
        hit.pc, STRCPY_CALL,
        "not attributed to the strcpy call site"
    );
    assert!(hit.step < crash_step);
    // A stub runs inside one step, so there is no machine with the strcpy
    // frame on top: the landing is the call instruction, before it runs.
    assert_eq!(emu.pc, STRCPY_CALL, "not landed on the call");
    assert!(emu.inst_count < hit.step, "landed after the call ran");
    let landed = emu.inst_count;
    // The call stack is the one a straight run has at that step: the stub's
    // frame is not pushed yet.
    let mut forward = launch_compress(&[&name], None);
    forward.max_inst = Some(landed);
    forward.set_strict_hle(true);
    forward.run().unwrap();
    assert_eq!(forward.inst_count, landed);
    assert_eq!(forward.pc, STRCPY_CALL);
    assert_eq!(emu.call_stack(), forward.call_stack());
    assert!(
        emu.call_stack()
            .last()
            .is_none_or(|frame| frame.procedure.is_none()),
        "a stub frame is on the stack before the call ran"
    );
    // Before the overflow: the slot still holds the real return address,
    // and the process is alive again.
    assert_ne!(emu.state.read_space(ram, slot, 8).unwrap(), b"AAAAAAAA");
    assert_eq!(emu.exit_signal, None);
}
