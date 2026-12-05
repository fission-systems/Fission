//! The pieces a fuzzer's per-execution loop uses: the comparison hook, a
//! comparison-only observer that does not cost the decoded-block cache, and
//! restoring a checkpoint without throwing that cache away.
//!
//! `concolic_branch.c` reads one stdin byte and exits 0 if it is 'A', else 1.
//! It is repository-owned and only ever run in this emulator.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::observe::{ObserveMask, Observer};
use fission_emulator::os::LinuxEnv;
use fission_emulator::sym::state::ConcolicPathState;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

fn emulator() -> Emulator {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_concolic_branch_sys.elf");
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
        .with_max_inst(Some(10_000))
        .with_host_stdin(false);
    emu.apply_linux_image(info).expect("image");
    emu
}

#[derive(Default)]
struct Cmps(Vec<(u32, u64, u64)>);

impl Observer for Cmps {
    fn interest(&self) -> ObserveMask {
        ObserveMask::cmp()
    }

    fn on_cmp(&mut self, _pc: u64, size: u32, a: u64, b: u64) {
        self.0.push((size, a, b));
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[derive(Default)]
struct Blocks(u64);

impl Observer for Blocks {
    fn interest(&self) -> ObserveMask {
        ObserveMask::block()
    }

    fn on_block(&mut self, _pc: u64) {
        self.0 += 1;
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

fn cmps(emu: &Emulator) -> Vec<(u32, u64, u64)> {
    emu.observers()
        .iter()
        .find_map(|o| o.as_any().downcast_ref::<Cmps>())
        .expect("cmp observer")
        .0
        .clone()
}

#[test]
fn the_cmp_hook_reports_the_operands_of_the_guest_comparison() {
    let mut emu = emulator();
    emu.add_observer(Box::new(Cmps::default()));
    assert!(emu.observe_mask().cmp);
    emu.seed_stdin(b"B");
    emu.run().expect("run");
    assert_eq!(emu.exit_code, Some(1));
    // `b == 'A'`: the byte read and the constant it is compared with, as one
    // byte-wide comparison, whichever operand order the compiler chose.
    let seen = cmps(&emu);
    assert!(
        seen.iter().any(|&(size, a, b)| size == 1
            && ((a, b) == (b'B' as u64, b'A' as u64) || (a, b) == (b'A' as u64, b'B' as u64))),
        "no byte comparison of 'B' with 'A' in {seen:x?}"
    );
}

#[test]
fn adding_and_removing_a_cmp_observer_keeps_the_decoded_blocks() {
    let mut emu = emulator();
    let checkpoint = ConcolicPathState::capture(&emu).expect("capture");
    emu.seed_stdin(b"B");
    emu.run().expect("run");
    let cached = emu.block_cache.len();
    assert!(cached > 0, "the run decoded blocks");

    emu.add_observer(Box::new(Cmps::default()));
    assert_eq!(
        emu.block_cache.len(),
        cached,
        "a cmp observer flushed the cache"
    );
    checkpoint
        .restore_keeping_translations(&mut emu)
        .expect("restore");
    emu.seed_stdin(b"B");
    emu.run().expect("run");
    assert!(
        !cmps(&emu).is_empty(),
        "cached blocks still report comparisons"
    );
    let removed = emu.remove_observers(|o| o.as_any().is::<Cmps>());
    assert_eq!(removed.len(), 1);
    assert!(!emu.observe_mask().cmp);
    assert_eq!(
        emu.block_cache.len(),
        cached,
        "removing it flushed the cache"
    );

    // A block observer changes what a decoded block does on entry, so the
    // cache does go.
    emu.add_observer(Box::new(Blocks::default()));
    assert_eq!(emu.block_cache.len(), 0);
}

/// What a restore must bring back: the general registers, the PC and the
/// stack page under the stack pointer.
fn machine_view(emu: &mut Emulator) -> (u64, Vec<u64>, Vec<u8>) {
    let regs: Vec<u64> = [
        "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP", "R8", "R9", "R10", "R11",
    ]
    .iter()
    .map(|r| emu.read_register_u64(r).expect("register"))
    .collect();
    let sp = regs[7];
    let ram = emu.state.ram_space();
    let stack = emu
        .state
        .read_space_readonly(ram, (sp & !0xFFF) - 0x1000, 0x2000)
        .expect("stack");
    (emu.pc, regs, stack)
}

/// A keeping restore after a run that changed registers and stack puts
/// both back as they were at the checkpoint.
#[test]
fn a_keeping_restore_puts_registers_and_memory_back() {
    let mut emu = emulator();
    let checkpoint = ConcolicPathState::capture(&emu).expect("capture");
    let at_checkpoint = machine_view(&mut emu);
    for input in [b"A", b"B"] {
        emu.seed_stdin(input);
        emu.run().expect("run");
        assert_ne!(
            machine_view(&mut emu),
            at_checkpoint,
            "the run changed nothing"
        );
        checkpoint
            .restore_keeping_translations(&mut emu)
            .expect("restore");
        assert!(emu.exit_code.is_none(), "the exit status is restored");
        assert_eq!(machine_view(&mut emu), at_checkpoint);
    }
}

/// Restoring with or without keeping the translations runs the same guest:
/// same exit code and the same number of instructions, for both inputs, in
/// either order.
#[test]
fn restoring_without_flushing_runs_the_same_guest_as_restoring_with_a_flush() {
    let mut emu = emulator();
    let checkpoint = ConcolicPathState::capture(&emu).expect("capture");
    let run = |emu: &mut Emulator, keep: bool, input: &[u8]| {
        if keep {
            checkpoint
                .restore_keeping_translations(emu)
                .expect("restore");
        } else {
            checkpoint.restore(emu).expect("restore");
        }
        let before = emu.inst_count;
        emu.seed_stdin(input);
        emu.run().expect("run");
        (
            emu.exit_code,
            emu.inst_count - before,
            emu.block_cache.len(),
        )
    };
    let mut flushed = Vec::new();
    let mut kept = Vec::new();
    for input in [b"A", b"B", b"A", b"B"] {
        flushed.push(run(&mut emu, false, input));
    }
    for input in [b"A", b"B", b"A", b"B"] {
        kept.push(run(&mut emu, true, input));
    }
    let outcome = |runs: &[(Option<u32>, u64, usize)]| {
        runs.iter()
            .map(|&(code, insns, _)| (code, insns))
            .collect::<Vec<_>>()
    };
    assert_eq!(outcome(&flushed), outcome(&kept));
    assert_eq!(flushed[0].0, Some(0));
    assert_eq!(flushed[1].0, Some(1));
    // A flushing restore starts each run from an empty cache; a keeping one
    // grows the cache once and then reuses it.
    assert!(kept.windows(2).all(|w| w[1].2 >= w[0].2));
    assert!(kept[3].2 >= flushed.iter().map(|r| r.2).max().unwrap());
}

/// A page the checkpoint does not map as executable loses its blocks on a
/// keeping restore: code decoded there after the checkpoint is gone.
#[test]
fn a_keeping_restore_does_not_reuse_blocks_from_pages_the_checkpoint_lacks() {
    let mut emu = emulator();
    let checkpoint = ConcolicPathState::capture(&emu).expect("capture");
    // `ret` on a fresh executable page, run once after the checkpoint.
    let page = emu
        .state
        .page_map
        .mmap_anon(0x1000, fission_emulator::pcode::page_map::prot::RWX);
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, page, &[0xC3]).expect("write");
    emu.pc = page;
    let sp = emu.read_register_u64("RSP").expect("rsp") - 0x100;
    emu.write_register_u64("RSP", sp).expect("rsp");
    emu.state
        .write_space(ram, sp, &0x1234_5678u64.to_le_bytes())
        .expect("ret addr");
    emu.run_until_pc(0x1234_5678).expect("run");
    let with_page = emu.block_cache.len();
    assert!(with_page > 0);

    checkpoint
        .restore_keeping_translations(&mut emu)
        .expect("restore");
    assert!(
        emu.block_cache.len() < with_page,
        "the block on the page the checkpoint does not map survived"
    );
}
