//! Golden runs of the p-code interpreter over the repository's own fixtures.
//!
//! This file used to drive every fixture through both the Cranelift JIT and
//! the interpreter and require them to agree, block for block. The JIT is
//! gone; what the two agreed on is now pinned here as expected values -- exit
//! codes, outward calls, retired-instruction counts, final PCs and an ordered
//! fingerprint of the instruction path -- so a regression in the one remaining
//! engine still fails, and says where.
//!
//! The values are golden: recorded from the interpreter when the JIT was
//! removed, at which point these tests still required the two engines to
//! agree on them. A change in one is a behaviour change to explain, not a
//! number to update. Run with `DUMP_TRACES=<dir>` to write each instruction
//! path into that directory for diffing against a known-good build.
//!
//! The comparison found real bugs while both engines existed; the ones in
//! the interpreter's semantics are what these runs keep pinned:
//!
//! 1. **The interpreter read a branch target from the wrong field.**
//!    `remap_relative_branches` writes the resolved flat index to
//!    `constant_val` and leaves `offset` holding the signed delta; the
//!    evaluator read `offset`.
//! 2. **The interpreter truncated wide varnodes to eight bytes.** An XMM
//!    register is sixteen, so a `COPY` left the top half stale.
//! 3. **No 128-bit integer arithmetic.** Taking the low eight bytes makes
//!    `div r64` -- whose dividend is `RDX:RAX` -- right only while `RDX` is
//!    zero. See `wide_integer_semantics`.
//! 4. **`Store` wrote eight bytes of a sixteen-byte value.** `movaps %xmm0,
//!    (%rax)` left half the destination holding its old contents, which
//!    corrupted a `va_copy` and sent `vfprintf` to the wrong stack slots three
//!    thousand instructions before anything looked wrong.
//! 5. **Narrow arithmetic that overflows, read back in the same block.**
//!    `lea esp, [ebp-0xc]` lifts to `ESP = EBP + 0xFFFFFFF4`; an unmasked
//!    result made the following `pop` load from 4 GiB too high. See the
//!    32-bit test below.
//!
//! On halt `pc` is left just past the instruction that halted (the `syscall`
//! or `svc`), however the run was bounded; the final-PC values below pin that
//! convention. It used to be past the whole translation block, which includes
//! instructions after the halting one that never ran.
//!
//! They all run by default: a gate that has to be asked for is not one.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::observe::{BehaviorEvent, BehaviorLog, Coverage};
use fission_emulator::os::{LinuxEnv, WindowsEnv};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

fn build(max_inst: u64) -> Emulator {
    build_from("x64_static_printf_malloc.elf", max_inst)
}

/// The plain integer fixture: no SSE, so no 128-bit semantics are in play.
/// It reads one byte from stdin and exits 0 for 'A'.
fn build_simple(max_inst: u64) -> Emulator {
    let mut emu = build_from("x64_concolic_branch_sys.elf", max_inst);
    emu.seed_stdin(b"A");
    emu
}

fn build_from(fixture: &str, max_inst: u64) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(fixture);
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
        .with_max_inst(Some(max_inst));
    emu.apply_linux_image(info).expect("image");
    emu
}

/// A 32-bit PE with a real MinGW CRT, which this shape needs to exercise.
fn build_pe32(max_inst: u64) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x86_control_flow.exe");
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
        .with_max_inst(Some(max_inst));
    emu.apply_windows_image(info).expect("image");
    emu
}

/// A static musl AArch64 ELF built from `testdata/src/control_flow.c`, whose
/// `main` returns 27. Both this and the PE32 fixture used to come from a local dev
/// corpus and skipped when it was absent -- which was everywhere, CI included,
/// so neither test had run. They are now built from `testdata/src/control_flow.c`.
fn build_aarch64(max_inst: u64) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/aarch64_control_flow.elf");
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
        .with_max_inst(Some(max_inst));
    emu.apply_linux_image(info).expect("image");
    emu
}

/// Ordered PC trace. A sorted coverage set can only say *that* two runs
/// differ; the first place they differ is what names the bug.
#[derive(Default)]
struct PcTrace {
    pcs: Vec<u64>,
}

impl fission_emulator::observe::Observer for PcTrace {
    fn interest(&self) -> fission_emulator::observe::ObserveMask {
        fission_emulator::observe::ObserveMask {
            insn: true,
            ..fission_emulator::observe::ObserveMask::NONE
        }
    }
    fn on_insn(&mut self, pc: u64) {
        self.pcs.push(pc);
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// FNV-1a over the ordered PC trace: one number that changes if any step of
/// the path does.
fn path_fingerprint(pcs: &[u64]) -> u64 {
    pcs.iter().fold(0xcbf2_9ce4_8422_2325u64, |hash, pc| {
        pc.to_le_bytes().iter().fold(hash, |h, b| {
            (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)
        })
    })
}

fn take_pcs(emu: &mut Emulator) -> (Vec<u64>, Vec<Box<dyn fission_emulator::observe::Observer>>) {
    let observers = emu.take_observers();
    let pcs = observers
        .iter()
        .find_map(|o| o.as_any().downcast_ref::<PcTrace>())
        .expect("pc trace")
        .pcs
        .clone();
    if let Some(dir) = std::env::var_os("DUMP_TRACES") {
        let body: String = pcs.iter().map(|pc| format!("{pc:X}\n")).collect();
        let name = format!("trace_{:016x}.txt", path_fingerprint(&pcs));
        std::fs::write(std::path::Path::new(&dir).join(name), body).expect("dump");
    }
    (pcs, observers)
}

fn syscall_trace(
    observers: &[Box<dyn fission_emulator::observe::Observer>],
) -> Vec<(u64, [u64; 6])> {
    let log = observers
        .iter()
        .find_map(|o| o.as_any().downcast_ref::<BehaviorLog>())
        .expect("behaviour log");
    log.events
        .iter()
        .filter_map(|e| match e {
            BehaviorEvent::Syscall { number, args, .. } => Some((*number, *args)),
            _ => None,
        })
        .collect()
}

fn rendered_calls(observers: &[Box<dyn fission_emulator::observe::Observer>]) -> Vec<String> {
    observers
        .iter()
        .find_map(|o| o.as_any().downcast_ref::<BehaviorLog>())
        .expect("behaviour log")
        .events
        .iter()
        .map(|e| e.render())
        .collect()
}

/// The guest's observable behaviour on the static musl `printf_malloc`
/// fixture (`testdata/src/printf_malloc.c`): it prints, maps and unmaps a
/// page, and exits 0. Same calls, same leading arguments, same order.
#[test]
fn printf_malloc_reaches_its_expected_end_state() {
    let mut emu = build(20_000);
    emu.add_observer(Box::new(PcTrace::default()));
    emu.add_observer(Box::new(BehaviorLog::new()));
    let result = emu.run();
    let (pcs, observers) = take_pcs(&mut emu);
    assert!(result.is_ok(), "run failed: {result:?}");
    assert!(emu.halt_requested, "the guest did not exit");
    assert_eq!(emu.exit_code, Some(0), "main returns 0");
    assert_eq!(emu.metrics.exit_reason.as_deref(), Some("halt"));

    // Each call with as many arguments as it takes; the registers past its
    // arity hold whatever the caller left there and say nothing about the
    // program.
    let calls: Vec<(u64, Vec<u64>)> = syscall_trace(&observers)
        .into_iter()
        .map(|(number, args)| {
            let arity = match number {
                12 | 218 | 231 => 1, // brk, set_tid_address, exit_group
                11 | 158 => 2,       // munmap, arch_prctl
                16 | 20 => 3,        // ioctl, writev
                9 => 6,              // mmap
                other => panic!("unexpected syscall {other}"),
            };
            (number, args[..arity].to_vec())
        })
        .collect();
    let mmap_rw = vec![0, 0x1000, 3, 0x22, u64::MAX, 0];
    assert_eq!(
        calls,
        [
            (158, vec![0x1002, 0x1007d58]), // arch_prctl(ARCH_SET_FS, tp)
            (218, vec![0x1007d08]),         // set_tid_address
            (12, vec![0]),                  // brk(0)
            (12, vec![0x100b000]),          // brk(grow)
            (9, vec![0x1009000, 0x1000, 0, 0x32, u64::MAX, 0]), // mmap(fixed, PROT_NONE)
            (9, mmap_rw.clone()),           // mmap(anonymous, RW)
            (16, vec![1, 0x5413, 0x7fff_ffff_cd10]), // ioctl(1, TIOCGWINSZ)
            (20, vec![1, 0x7fff_ffff_ccb0, 2]), // writev(1, iov, 2): the printf
            (9, mmap_rw),                   // mmap(anonymous, RW)
            (11, vec![0x6000_0000, 0x1000]), // munmap
            (231, vec![0]),                 // exit_group(0)
        ]
        .to_vec(),
        "syscall trace"
    );

    // Golden: retired count, final PC (just past the halting `syscall`: the
    // `0f 05` at 0x10025c7) and path.
    assert_eq!(emu.inst_count, 4957, "retired instructions");
    assert_eq!(emu.pc, 0x10025c9, "final PC");
    assert_eq!(pcs.len(), 4957);
    assert_eq!(
        path_fingerprint(&pcs),
        0x3bf2_0043_1baf_858c,
        "instruction path"
    );
}

/// The set of instructions the `printf_malloc` run executes.
#[test]
fn printf_malloc_covers_its_expected_code() {
    let mut emu = build(20_000);
    emu.add_observer(Box::new(Coverage::new()));
    let _ = emu.run();
    let observers = emu.take_observers();
    let coverage = observers[0].as_any().downcast_ref::<Coverage>().unwrap();
    let insns = coverage.executed_instructions();
    // Golden values.
    assert_eq!(insns.len(), 2031, "distinct instructions executed");
    assert_eq!(coverage.bytes_covered(), 7303, "bytes covered");
    assert_eq!(insns.first(), Some(&0x1002050));
    assert_eq!(insns.last(), Some(&0x1006bfe));
    assert_eq!(
        path_fingerprint(&insns),
        0x30fc_b5cd_9427_ee73,
        "coverage set"
    );
}

/// The plain integer core, on a fixture with no SIMD at all: the narrowest
/// gate here, so a regression in the integer core breaks this first.
#[test]
fn a_binary_without_simd_takes_its_expected_path() {
    let mut emu = build_simple(4096);
    emu.add_observer(Box::new(PcTrace::default()));
    emu.add_observer(Box::new(BehaviorLog::new()));
    let result = emu.run();
    let (pcs, observers) = take_pcs(&mut emu);
    assert!(result.is_ok(), "run failed: {result:?}");
    assert_eq!(emu.exit_code, Some(0), "stdin 'A' takes the exit-0 branch");
    assert_eq!(
        rendered_calls(&observers),
        ["read(0, 0x7FFFFFFFEE58, 0x1)", "exit(0)"],
        "calls made outward"
    );
    // Golden values.
    assert_eq!(emu.inst_count, 14, "retired instructions");
    // The `syscall` (`0f 05`) at 0x4000b9 halts; its end is the pc.
    assert_eq!(emu.pc, 0x4000bb, "final PC");
    assert_eq!(pcs.len(), 14);
    assert_eq!(
        path_fingerprint(&pcs),
        0xc57a_1502_67c9_2f81,
        "instruction path"
    );
}

/// A 32-bit PE with a real CRT, from `testdata/src/control_flow.c`, whose
/// `main` returns 27.
///
/// This is the fixture that found the narrow-overflow bug: `lea esp,
/// [ebp-0xc]` lifts to `ESP = EBP + 0xFFFFFFF4`, which overflows 32 bits, so
/// an unmasked result made the following `pop` in the *same block* load from
/// an address 4 GiB too high and read zero. Every 32-bit PE in the dev corpus
/// died in its first epilogue. Nothing about the defect was 32-bit specific;
/// it took a 32-bit process to *notice*, because there the stack pointer is
/// narrow.
#[test]
fn a_32_bit_process_runs_to_its_source_level_result() {
    let mut emu = build_pe32(500_000);
    emu.add_observer(Box::new(PcTrace::default()));
    let result = emu.run();
    let (pcs, _) = take_pcs(&mut emu);
    assert!(result.is_ok(), "run failed: {result:?}");
    assert!(
        emu.halt_requested,
        "the process should exit: {}",
        emu.metrics.summary_line()
    );
    assert_eq!(emu.exit_code, Some(27), "source-level main result");
    // Golden values.
    assert_eq!(emu.inst_count, 2916, "retired instructions");
    assert_eq!(emu.pc, 0x7fff0080, "final PC");
    assert_eq!(pcs.len(), 2916);
    assert_eq!(
        path_fingerprint(&pcs),
        0x0837_9842_3d45_a617,
        "instruction path"
    );
}

/// The static AArch64 fixture runs through libc and `main` and returns the
/// source-level result 27. Startup exercises `DCZID_EL0` and `DC ZVA` in
/// musl's memset routine.
#[test]
fn aarch64_runs_to_its_source_level_result() {
    let mut emu = build_aarch64(60_000);
    emu.add_observer(Box::new(PcTrace::default()));
    let result = emu.run();
    let (pcs, _) = take_pcs(&mut emu);
    assert!(result.is_ok(), "AArch64 run failed: {result:?}");
    assert!(emu.halt_requested, "AArch64 guest did not exit");
    assert_eq!(emu.exit_code, Some(27), "source-level main result");
    assert_eq!(
        emu.metrics.unhandled_userops.get("NEON_ext"),
        None,
        "AArch64 EXT left unimplemented"
    );
    // Golden values.
    assert_eq!(emu.inst_count, 2495, "retired instructions");
    // The `svc #0` at 0x1028854 halts; its end is the pc.
    assert_eq!(emu.pc, 0x1028858, "final PC");
    assert_eq!(pcs.len(), 2495);
    assert_eq!(
        path_fingerprint(&pcs),
        0xf268_979a_991e_2658,
        "instruction path"
    );
}

#[test]
fn aarch64_dc_zva_zeroes_one_profiled_cache_block() {
    let mut emu = build_aarch64(60_000);

    assert_eq!(emu.read_register_u64("dczid_el0").unwrap(), 4);
    let base = 0x7000_0000;
    assert!(!emu.state.page_map.is_mapped(base));
    emu.state.page_map.map_region(
        base,
        0x1000,
        fission_emulator::pcode::page_map::prot::RW,
        true,
    );
    let ram = emu.state.ram_space();
    emu.state
        .write_space(ram, base, &[0xA5; 128])
        .expect("seed cache-line test memory");

    assert!(fission_emulator::os::env::answer_processor_userop(
        &mut emu,
        "DC_ZVA",
        &[base + 0x57]
    ));
    let bytes = emu
        .state
        .read_space(ram, base, 128)
        .expect("read cache-line test memory");
    assert_eq!(&bytes[..64], &[0xA5; 64]);
    assert_eq!(&bytes[64..], &[0; 64]);
}

/// A budget of N runs exactly N instructions and stops in front of the next:
/// the PC it stops at is the (N+1)th step of an unbounded run's path. The
/// interpreter used to count an instruction and then return without running
/// it (N-1, and none for a budget of one); the JIT ran whole blocks past the
/// budget. `ttd_seek` and `sandbox --max-inst` both lean on this count.
#[test]
fn a_budget_of_n_runs_exactly_n_instructions() {
    let mut full = build_simple(4096);
    full.add_observer(Box::new(PcTrace::default()));
    let _ = full.run();
    let (path, _) = take_pcs(&mut full);
    assert!(path.len() > 10, "the unbounded run is too short to compare");

    let mut previous_pc = None;
    for n in 1..=9u64 {
        let mut emu = build_simple(n);
        let entry = emu.pc;
        assert_eq!(entry, path[0], "the run starts at the first traced PC");
        let _ = emu.run();
        assert_eq!(emu.inst_count, n, "count for a budget of {n}");
        assert_eq!(
            emu.pc, path[n as usize],
            "a budget of {n} should stop in front of step {n} of the unbounded path"
        );
        assert_ne!(emu.pc, entry, "a budget of {n} ran nothing");
        assert_ne!(
            Some(emu.pc),
            previous_pc,
            "a budget of {n} stopped where {} did",
            n - 1
        );
        previous_pc = Some(emu.pc);
    }
}
