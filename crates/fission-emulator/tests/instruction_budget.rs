//! `max_inst` is exact wherever a budget ends, cached blocks or not.
//!
//! `interpreter_golden` covers budgets of one to nine from a cold start.
//! Those run as a slice of one freshly decoded block: with fewer than
//! `MAX_TB_INSNS` left, the dispatcher runs only what is left. The overrun
//! was in the warm case -- a whole cached block holding more instructions
//! than the budget had left, which then ran whole. CSIC measured `n + 1`
//! retired for 16-26% of sampled budgets on x86-64 and AArch64.
//!
//! So each run here resumes one machine again and again with a budget a few
//! instructions further on, the step varied so the ends land at every offset
//! inside the blocks. Every stop must retire exactly the budget, and must
//! stop where single-stepping -- one instruction at a time, exact by
//! construction -- stops.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

fn build(fixture: &str) -> Emulator {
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
    let mut emu =
        Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new())).expect("emulator");
    emu.apply_linux_image(info).expect("image");
    emu
}

/// One stop: (budget, retired, pc, whether the guest exited instead).
type Stop = (u64, u64, u64, bool);

/// The budgets the legs stop at: 8..=29 apart, never under `MAX_TB_INSNS`
/// at the start of a leg, so each leg starts on the cached-block path, and
/// the end moves through every offset.
fn budgets(total: u64) -> Vec<u64> {
    let mut out = Vec::new();
    let mut budget = 0u64;
    let mut step = 8u64;
    while budget < total {
        step = 8 + (step * 7 + 3) % 22;
        budget += step;
        out.push(budget);
    }
    out
}

/// Resume to successive budgets, recording each stop.
fn stops(fixture: &str, total: u64) -> Vec<Stop> {
    let mut emu = build(fixture);
    let mut out = Vec::new();
    for budget in budgets(total) {
        if emu.halt_requested {
            break;
        }
        emu.max_inst = Some(budget);
        if emu.run().is_err() {
            break;
        }
        out.push((budget, emu.inst_count, emu.pc, emu.halt_requested));
    }
    out
}

/// The same stops reached one instruction at a time, never through a block
/// of more than one.
fn stepped_stops(fixture: &str, total: u64) -> Vec<Stop> {
    let mut emu = build(fixture);
    let mut out = Vec::new();
    for budget in budgets(total) {
        if emu.halt_requested {
            break;
        }
        while emu.inst_count < budget && !emu.halt_requested {
            if emu.step_instruction().is_err() {
                return out;
            }
        }
        out.push((budget, emu.inst_count, emu.pc, emu.halt_requested));
    }
    out
}

fn check(fixture: &str, total: u64) {
    let blocked = stops(fixture, total);
    let stepped = stepped_stops(fixture, total);
    assert!(
        blocked.len() > 20,
        "{fixture}: too few legs ran: {}",
        blocked.len()
    );
    let overruns: Vec<_> = blocked
        .iter()
        // The leg the guest exits in stops short of its budget, as it should.
        .filter(|(budget, retired, _, exited)| !exited && retired != budget)
        .collect();
    assert!(
        overruns.is_empty(),
        "{fixture}: retired other than the budget at {} of {} stops, first {:?}",
        overruns.len(),
        blocked.len(),
        overruns.first()
    );
    assert_eq!(blocked.len(), stepped.len(), "{fixture}: leg counts");
    for (b, s) in blocked.iter().zip(&stepped) {
        // Once the guest has exited, the PC is not a place anything resumes
        // from: a block holding the exit `svc` leaves it at the block's end,
        // a step at the instruction after the `svc`. What retired must still
        // agree.
        let (b, s) = if b.3 && s.3 {
            ((b.0, b.1, 0, b.3), (s.0, s.1, 0, s.3))
        } else {
            (*b, *s)
        };
        assert_eq!(
            b, s,
            "{fixture}: (budget, retired, pc, exited) differ between a budgeted run and single-stepping"
        );
    }
}

#[test]
fn stops_exactly_at_every_budget_on_x86_64() {
    check("x64_static_printf_malloc.elf", 3000);
}

#[test]
fn stops_exactly_at_every_budget_on_aarch64() {
    check("aarch64_control_flow.elf", 3000);
}
