//! A block that only branches to itself (`hlt`, `jmp .`) spends its budget in
//! one step instead of one pass of the run loop per instruction. That has to
//! be the same run: same stop, same counters, same registers. A block
//! observer makes the run loop take the slow path (the fast path declines
//! when something watches every block), which is the reference here.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::observe::{ObserveMask, Observer};
use fission_emulator::os::LinuxEnv;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

fn build(fixture: &str, budget: u64) -> Emulator {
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
        .with_max_inst(Some(budget));
    emu.apply_linux_image(info).expect("image");
    emu
}

/// Counts block entries, which also keeps the run loop off the fast path.
#[derive(Default)]
struct Blocks(u64);

impl Observer for Blocks {
    fn interest(&self) -> ObserveMask {
        ObserveMask {
            block: true,
            ..ObserveMask::NONE
        }
    }
    fn on_block(&mut self, _pc: u64) {
        self.0 += 1;
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// What a finished run looks like from outside.
fn summary(emu: &mut Emulator, outcome: RunOutcome) -> (RunOutcome, u64, u64, u64, u64, u64, u64) {
    (
        outcome,
        emu.pc,
        emu.inst_count,
        emu.pcode_ops,
        emu.metrics.tbs_cache_hits,
        emu.read_register_u64("RAX").expect("rax"),
        emu.read_register_u64("RCX").expect("rcx"),
    )
}

#[test]
fn a_self_loop_spends_its_budget_as_spinning_would() {
    for fixture in ["self_loop_hlt.elf", "self_loop_jmp.elf"] {
        for budget in [3, 9, 10, 64, 1000, 250_000] {
            let mut fast = build(fixture, budget);
            let outcome = fast.resume().expect("fast run");
            let fast = summary(&mut fast, outcome);

            let mut slow = build(fixture, budget);
            slow.add_observer(Box::new(Blocks::default()));
            let outcome = slow.resume().expect("slow run");
            let slow_blocks = slow
                .observers()
                .iter()
                .find_map(|o| o.as_any().downcast_ref::<Blocks>())
                .expect("observer")
                .0;
            let slow = summary(&mut slow, outcome);

            assert_eq!(fast, slow, "{fixture} budget {budget}");
            assert_eq!(fast.0, RunOutcome::HitBudget, "{fixture} budget {budget}");
            assert_eq!(fast.2, budget, "{fixture}: exactly the budget retired");
            assert!(slow_blocks > 0);
        }
    }
}

#[test]
fn a_breakpoint_on_the_loop_still_stops_it() {
    let mut emu = build("self_loop_jmp.elf", 1_000_000);
    // Step past `mov $7, %ecx` onto the loop, then arm a breakpoint there.
    emu.step_instruction().expect("step");
    let loop_pc = emu.pc;
    emu.set_breakpoint(loop_pc);
    let outcome = emu.resume().expect("run");
    assert_eq!(outcome, RunOutcome::HitBreakpoint(loop_pc));
    assert!(
        emu.inst_count < 10,
        "stopped at the loop, not at the budget"
    );
}
