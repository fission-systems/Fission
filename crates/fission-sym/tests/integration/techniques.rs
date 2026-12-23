//! Exploration techniques: length limiting, loop parking, state merging,
//! minimal veritesting, and the in-memory spill boundary.

use std::collections::HashMap;

use fission_emulator::MachineState;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_sym::exploration::{
    ExplorationTechnique, LengthLimiter, LoopSeer, Spiller, StateMerger, Veritesting,
};
use fission_sym::state::SimState;

fn manual_state(step: u64, pc: u64) -> SimState {
    SimState::new(step, pc, MachineState::new())
}

fn fixture_emulator() -> Emulator {
    let fixture = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-emulator/fixtures/x64_concolic_branch_sys.elf");
    let binary = fission_loader::loader::LoadedBinary::from_file(&fixture).expect("fixture");
    let mut state = MachineState::new();
    let info = fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("elf");
    let spec = binary.load_spec().expect("spec").clone();
    let sleigh =
        fission_sleigh::runtime::RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(
            &spec,
        )
        .expect("frontend")
        .into_iter()
        .next()
        .expect("sleigh");
    let arch = fission_emulator::arch::ArchInfo::from_language_id(
        spec.pair.language_id.as_str(),
        Some(&binary),
    )
    .expect("arch");
    let mut emu =
        Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new())).expect("emulator");
    emu.apply_linux_image(info).expect("image");
    emu
}

#[test]
fn length_limiter_parks_long_paths_and_exposes_hard_budget() {
    let mut stashes = HashMap::new();
    let short = manual_state(9, 0x1000);
    let long = manual_state(10, 0x1000);
    let mut limiter = LengthLimiter::new(10);
    assert_eq!(limiter.max_path_instructions(), Some(10));
    stashes.insert("active".to_string(), vec![short, long]);
    limiter.step(&mut stashes);
    assert_eq!(stashes["active"].len(), 1);
    assert_eq!(stashes["length_limited"].len(), 1);
}

#[test]
fn loop_seer_parks_a_hot_branch() {
    let mut stashes = HashMap::new();
    let mut hot = manual_state(5, 0x1000);
    hot.history.branch_pcs = vec![0x400, 0x400, 0x400];
    let cold = manual_state(5, 0x2000);
    stashes.insert("active".to_string(), vec![hot, cold]);
    LoopSeer::new(2).step(&mut stashes);
    assert_eq!(stashes["active"].len(), 1);
    assert_eq!(stashes["spinning"].len(), 1);
}

#[test]
fn state_merger_requires_full_guest_state_equality_bounds_veritesting_and_invalidates_history() {
    let mut emu = fixture_emulator();
    let base = SimState::capture_from_emulator(&emu).expect("capture");
    let mut left = base.clone();
    let mut right = base.clone();
    let var_a = fission_solver::SymExpr::new_var("left", 8);
    let var_b = fission_solver::SymExpr::new_var("right", 8);
    left.history.constraints.push(var_a);
    left.history.branch_pcs = vec![0x400, 0x400];
    right.history.constraints.push(var_b);
    right.history.branch_pcs = vec![0x400];

    // Independently captured OS snapshots are opaque: even with equal
    // diagnostic descriptions they are excluded from merging fail-closed.
    let independent = SimState::capture_from_emulator(&emu).expect("independent capture");
    assert!(
        left.merge_identical(&independent, &emu).is_none(),
        "opaque OS snapshots without a proven equality contract must not merge"
    );

    // A full guest-state difference (VFS policy) refuses the merge.
    let mut differing = right.clone();
    differing
        .path_state
        .as_mut()
        .expect("checkpoint")
        .vfs
        .host_files = fission_emulator::os::vfs::HostFiles::Deny;
    assert!(left.merge_identical(&differing, &emu).is_none());

    let mut stashes = HashMap::new();
    stashes.insert("active".to_string(), vec![left.clone(), right.clone()]);
    StateMerger.step_with_emulator(&mut emu, &mut stashes);
    assert_eq!(stashes["active"].len(), 1);
    let merged = &stashes["active"][0];
    assert_eq!(merged.history.constraints.len(), 1);
    assert!(matches!(
        merged.history.constraints[0],
        fission_solver::SymExpr::Or(..)
    ));
    assert!(!merged.history.branch_history_valid);
    assert!(merged.history.branch_pcs.is_empty());

    // LoopSeer does not interpret an invalid merged history as a loop.
    let mut loop_stashes = HashMap::new();
    loop_stashes.insert("active".to_string(), vec![merged.clone()]);
    LoopSeer::new(1).step(&mut loop_stashes);
    assert_eq!(loop_stashes["active"].len(), 1);
    assert!(!loop_stashes.contains_key("spinning"));

    // Veritesting bounds its merge rounds by max_steps.
    let mut veritesting = Veritesting::new(1);
    let mut veritesting_stashes = HashMap::new();
    veritesting_stashes.insert("active".to_string(), vec![left.clone(), right.clone()]);
    veritesting.step_with_emulator(&mut emu, &mut veritesting_stashes);
    assert_eq!(veritesting_stashes["active"].len(), 1);
    assert_eq!(veritesting.rounds_used(), 1);
    let mut veritesting_stashes = HashMap::new();
    veritesting_stashes.insert("active".to_string(), vec![left, right]);
    veritesting.step_with_emulator(&mut emu, &mut veritesting_stashes);
    assert_eq!(
        veritesting_stashes["active"].len(),
        2,
        "max_steps=1 must not merge on a second round"
    );
    assert_eq!(veritesting.rounds_used(), 1);
}

#[test]
fn spiller_bounds_active_and_refills_from_spilled() {
    let mut stashes = HashMap::new();
    let states = vec![
        manual_state(1, 0x1000),
        manual_state(1, 0x1004),
        manual_state(1, 0x1008),
    ];
    stashes.insert("active".to_string(), states);
    let mut spiller = Spiller::new(2);
    spiller.step(&mut stashes);
    assert_eq!(stashes["active"].len(), 2);
    assert_eq!(stashes["spilled"].len(), 1);

    stashes.insert("active".to_string(), Vec::new());
    spiller.step(&mut stashes);
    assert_eq!(stashes["active"].len(), 1);
    assert!(stashes["spilled"].is_empty());
}
