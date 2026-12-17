//! Concolic exploration over the tiny freestanding
//! `x64_concolic_branch_sys.elf` fixture: stdin taint → conditional branch.

use std::path::PathBuf;

use anyhow::{Context, Result};
use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;
use fission_sym::SimulationManager;
use fission_sym::exploration::{DirectedSearch, ExplorationTechnique, LengthLimiter};

fn load_emu(stdin: &[u8], concolic_stop: bool) -> Result<Emulator> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-emulator/fixtures/x64_concolic_branch_sys.elf");
    anyhow::ensure!(path.is_file(), "missing {}", path.display());
    let binary =
        LoadedBinary::from_file(&path).with_context(|| format!("load {}", path.display()))?;
    let mut state = MachineState::new();
    let info = fission_emulator::os::linux::loader::load_elf(&mut state, &binary)?;
    let load_spec = binary.load_spec().context("load_spec")?.clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)?
        .into_iter()
        .next()
        .context("sleigh")?;
    let lang_id = load_spec.pair.language_id.as_str();
    let arch = ArchInfo::from_language_id(lang_id, Some(&binary))?;
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))?
        .with_max_inst(Some(256))
        .with_concolic_stop(concolic_stop);
    emu.apply_linux_image(info)?;
    emu.seed_stdin(stdin);
    Ok(emu)
}

#[test]
fn smoke_directed_search_finds_target() {
    let emu = load_emu(b"A", true).unwrap_or_else(|e| panic!("{e:#}"));
    let entry_pc = emu.pc;
    let mut mgr = SimulationManager::new(emu).with_max_steps(8);
    // Direct search towards the entry_pc itself (or entry_pc + 4)
    mgr.use_technique(Box::new(DirectedSearch::new(entry_pc, Vec::new())));
    mgr.step().unwrap();
    assert_eq!(mgr.stash_len("found"), 1);
}

/// A state that reached the success branch carries the input that took it:
/// the solver's model gives the stdin byte `A`, whatever byte the run was
/// actually fed. The other branch's state solves to some other byte.
#[test]
fn solve_inputs_names_the_byte_that_takes_each_branch() {
    let emu = load_emu(b"B", true).unwrap_or_else(|e| panic!("{e:#}"));
    let mut mgr = SimulationManager::new(emu).with_max_steps(16);
    mgr.use_technique(Box::new(DirectedSearch::new(0x4000a2, vec![0x4000ab])));
    mgr.explore().unwrap_or_else(|e| panic!("explore: {e:#}"));
    let found = mgr.stashes.get("found").cloned().unwrap_or_default();
    assert_eq!(
        found.len(),
        1,
        "{:?}",
        mgr.stashes.keys().collect::<Vec<_>>()
    );
    let inputs = mgr.solve_inputs(&found[0]).expect("satisfiable path");
    assert_eq!(inputs.len(), 1, "{inputs:?}");
    assert!(inputs[0].name.starts_with("stdin_"));
    assert_eq!(inputs[0].value, u64::from(b'A'));
    assert!(
        mgr.replay_successes >= 1,
        "a solved fork should be replayed from its checkpoint"
    );
    let input_addr = inputs[0]
        .name
        .rsplit_once('_')
        .and_then(|(_, addr)| addr.parse::<u64>().ok())
        .expect("stdin address");
    let mut found_memory = found[0].machine_state.clone();
    let ram = found_memory.ram_space();
    assert_eq!(
        found_memory.read_space(ram, input_addr, 1).unwrap()[0],
        b'A',
        "replay installs the solver model's concrete byte"
    );
    assert!(
        found_memory.get_shadow_memory(ram, input_addr).is_some(),
        "replay preserves the symbolic shadow on the input byte"
    );

    // A path the solver cannot satisfy has no inputs -- not the last
    // query's model under this path's name.
    let mut impossible = found[0].clone();
    impossible
        .history
        .constraints
        .push(fission_solver::SymExpr::Const { val: 0, size: 1 });
    assert_eq!(mgr.solve_inputs(&impossible), None);

    let report = mgr.report(8);
    assert_eq!(report.found.len(), 1);
    assert_eq!(report.stashes.get("found"), Some(&1));
    assert!(report.replay_successes >= 1);
}

/// A symbolic indirect jump is forked into every bounded target the solver
/// enumerated, not just its concrete target.
#[test]
fn manager_forks_symbolic_indirect_targets() {
    use fission_emulator::observe::ShadowMode;
    use fission_emulator::os::BareMetalEnv;
    use fission_emulator::pcode::page_map::prot;

    const CODE: u64 = 0x1000_0000;
    const STACK_TOP: u64 = 0x2000_0000;
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-emulator/fixtures/x64_static_printf_malloc.elf");
    let binary = LoadedBinary::from_file(&fixture).expect("fixture");
    let spec = binary.load_spec().expect("load_spec").clone();
    let sleigh =
        RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&spec).expect("frontend");
    let sleigh = sleigh.into_iter().next().expect("sleigh");
    let arch =
        ArchInfo::from_language_id(spec.pair.language_id.as_str(), Some(&binary)).expect("arch");
    let mut state = MachineState::new();
    let ram = state.ram_space();
    state
        .page_map
        .map_region(CODE, 0x1000, prot::VALID | prot::RX, true);
    state
        .page_map
        .map_region(STACK_TOP - 0x10000, 0x10000, prot::VALID | prot::RW, true);
    let enforce = std::mem::replace(&mut state.enforce_page_faults, false);
    state
        .write_space(ram, CODE, &[0xFF, 0xE0])
        .expect("jmp rax");
    state.enforce_page_faults = enforce;
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(BareMetalEnv::new()))
        .expect("emulator");
    emu.pc = CODE;
    emu.write_register_u64("RSP", STACK_TOP - 0x2000).unwrap();
    emu.set_shadow_mode(ShadowMode::Symbolic);

    let target_a = CODE + 0x40;
    let target_b = CODE + 0x80;
    let p = emu.solver.register_var("p".to_string(), 64);
    let p_expr = emu.solver.nodes().get(&p).unwrap().clone();
    let constraint = fission_solver::SymExpr::Or(
        Box::new(fission_solver::SymExpr::new_eq(
            p_expr.clone(),
            fission_solver::SymExpr::new_const(target_a, 64),
        )),
        Box::new(fission_solver::SymExpr::new_eq(
            p_expr,
            fission_solver::SymExpr::new_const(target_b, 64),
        )),
    );
    emu.write_register_u64("RAX", target_a).unwrap();
    let (space, offset, size) = *emu
        .register_map
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("RAX"))
        .map(|(_, location)| location)
        .expect("RAX");
    for i in 0..u64::from(size) {
        emu.state.set_shadow_memory(space, offset + i, p);
    }

    let mut mgr = SimulationManager::new(emu).with_max_steps(1);
    mgr.stashes.get_mut("active").unwrap()[0]
        .history
        .constraints
        .push(constraint);
    mgr.step().expect("step");
    // The target expression is not tied to a delimited input source, so the
    // solver model cannot be replayed; both forks are parked as unverified
    // instead of being explored or reported as found.
    assert_eq!(mgr.stash_len("active"), 0, "{:?}", mgr.stashes);
    let mut pcs: Vec<u64> = mgr.stashes["unverified"].iter().map(|s| s.pc).collect();
    pcs.sort_unstable();
    assert_eq!(pcs, vec![target_a, target_b], "{:?}", mgr.stashes);
    let report = mgr.report(8);
    assert!(report.found.is_empty());
    assert_eq!(report.unverified.len(), 2);
    assert_eq!(report.replay_successes, 0);
    assert_eq!(report.replay_fallbacks, 2);
    assert!(report.reasons.get("replay_fallback").copied().unwrap_or(0) >= 2);
}

#[test]
fn length_limiter_enforces_a_hard_path_instruction_budget() {
    let emu = load_emu(b"A", true).unwrap_or_else(|e| panic!("{e:#}"));
    let mut mgr = SimulationManager::new(emu).with_max_steps(4);
    let limiter = LengthLimiter::new(5);
    assert_eq!(limiter.max_path_instructions(), Some(5));
    mgr.use_technique(Box::new(limiter));
    mgr.explore().unwrap_or_else(|e| panic!("explore: {e:#}"));
    assert_eq!(mgr.stash_len("found"), 0);
    let limited = mgr
        .stashes
        .get("length_limited")
        .cloned()
        .unwrap_or_default();
    assert!(!limited.is_empty(), "{:?}", mgr.stashes);
    for state in &limited {
        assert!(
            state.step_index <= 5,
            "state ran past the hard budget: {}",
            state.step_index
        );
    }
    let report = mgr.report(8);
    assert!(report.stashes.get("length_limited").copied().unwrap_or(0) >= 1);
    assert_eq!(mgr.stash_len("deadended"), 0);
    assert!(
        report.reasons.get("length_limit").copied().unwrap_or(0) >= 1,
        "{:?}",
        report.reasons
    );
}

#[test]
fn instruction_budget_without_a_limiter_technique_is_classified_as_budget_limited() {
    let emu = load_emu(b"A", true).unwrap_or_else(|e| panic!("{e:#}"));
    let mut mgr = SimulationManager::new(emu).with_max_steps(1);
    mgr.emu.max_inst = Some(5);
    mgr.step().unwrap_or_else(|e| panic!("step: {e:#}"));
    assert_eq!(mgr.stash_len("budget_limited"), 1, "{:?}", mgr.stashes);
    assert_eq!(mgr.stash_len("deadended"), 0, "{:?}", mgr.stashes);
    let report = mgr.report(8);
    assert_eq!(report.stashes.get("budget_limited"), Some(&1));
    assert!(
        report.reasons.get("budget_hit").copied().unwrap_or(0) >= 1,
        "{:?}",
        report.reasons
    );
}

#[test]
fn instruction_budget_is_classified_by_the_tighter_limit() {
    // Emulator max_inst (5) is tighter than LengthLimiter (1000): the stop is
    // a plain budget hit, not length_limited.
    let emu = load_emu(b"A", true).unwrap_or_else(|e| panic!("{e:#}"));
    let mut mgr = SimulationManager::new(emu).with_max_steps(1);
    mgr.use_technique(Box::new(LengthLimiter::new(1000)));
    mgr.emu.max_inst = Some(5);
    mgr.step().unwrap_or_else(|e| panic!("step: {e:#}"));
    assert_eq!(mgr.stash_len("budget_limited"), 1, "{:?}", mgr.stashes);
    assert_eq!(mgr.stash_len("length_limited"), 0, "{:?}", mgr.stashes);
    let report = mgr.report(8);
    assert!(report.reasons.get("budget_hit").copied().unwrap_or(0) >= 1);
    assert_eq!(report.reasons.get("length_limit"), None);

    // LengthLimiter (5) is tighter than Emulator max_inst (1000).
    let emu = load_emu(b"A", true).unwrap_or_else(|e| panic!("{e:#}"));
    let mut mgr = SimulationManager::new(emu).with_max_steps(1);
    mgr.use_technique(Box::new(LengthLimiter::new(5)));
    mgr.emu.max_inst = Some(1000);
    mgr.step().unwrap_or_else(|e| panic!("step: {e:#}"));
    assert_eq!(mgr.stash_len("length_limited"), 1, "{:?}", mgr.stashes);
    assert_eq!(mgr.stash_len("budget_limited"), 0, "{:?}", mgr.stashes);
    let report = mgr.report(8);
    assert!(report.reasons.get("length_limit").copied().unwrap_or(0) >= 1);
    assert_eq!(report.reasons.get("budget_hit"), None);
}

/// Verify SimState snapshots and isolates VFS and stdin_buffer.
#[test]
fn smoke_vfs_and_stdin_isolated_in_simstate() {
    let emu = load_emu(b"AB", true).unwrap_or_else(|e| panic!("{e:#}"));
    let mgr = SimulationManager::new(emu);
    let active = mgr.stashes.get("active").unwrap();
    assert_eq!(active.len(), 1);
    let state0 = &active[0];
    assert!(state0.vfs.is_some());
    assert_eq!(state0.stdin_buffer, Some(b"AB".to_vec()));
}

/// E2E: SimulationManager forks on tainted branch; both exit paths deadend.
#[test]
fn smoke_explore_fork_both_exits() {
    // Concrete stdin 'A' — gate still records both sides as free-taint SAT.
    let emu = load_emu(b"A", true).unwrap_or_else(|e| panic!("{e:#}"));
    let mut mgr = SimulationManager::new(emu).with_max_steps(16);
    mgr.explore().unwrap_or_else(|e| panic!("explore: {e:#}"));

    let dead = mgr.stash_len("deadended");
    let active = mgr.stash_len("active");
    let unsat = mgr.stash_len("unsat");
    eprintln!(
        "explore fork: steps={} active={} deadended={} unsat={} events_last={}",
        mgr.steps_taken,
        active,
        dead,
        unsat,
        mgr.emu.sym_events.len()
    );
    // At least one complete path, and forking should have produced ≥2 terminal
    // states (or active leftovers after max_steps). Prefer deadended ≥ 2.
    assert!(
        dead + active >= 2 || dead >= 1,
        "expected forked paths; dead={dead} active={active} unsat={unsat}"
    );
    // Concrete path should have made progress.
    assert!(
        mgr.emu.inst_count > 0 || dead > 0,
        "no progress during explore"
    );
}

/// A path that reached its end carries the constraints that led there: they
/// are what a solver turns back into an input. `step` rebuilt every finished
/// state with `SimState::new`, so each came out of `deadended` with none.
#[test]
fn smoke_deadended_states_keep_their_path_constraints() {
    let emu = load_emu(b"A", true).unwrap_or_else(|e| panic!("{e:#}"));
    let mut mgr = SimulationManager::new(emu).with_max_steps(16);
    mgr.explore().unwrap_or_else(|e| panic!("explore: {e:#}"));

    let dead = mgr.stashes.get("deadended").cloned().unwrap_or_default();
    assert!(
        dead.len() >= 2,
        "need both exits to have deadended: {}",
        dead.len()
    );
    for state in &dead {
        assert!(
            !state.history.constraints.is_empty(),
            "a deadended state at 0x{:x} lost its path constraints",
            state.pc
        );
    }
}

/// A fork the solver cannot decide is kept in `undecided`: not pruned into
/// `unsat` (it may be reachable), and not explored (a target reached on it
/// would be reported as found on a path nobody showed to exist).
///
/// A lowering budget of no AIG nodes makes every branch query `Unknown`; the
/// branches themselves are the ones the search above solves.
#[test]
fn explore_keeps_undecided_forks_out_of_unsat_and_found() {
    let mut emu = load_emu(b"B", true).unwrap_or_else(|e| panic!("{e:#}"));
    emu.solver
        .set_lowering_budget(fission_solver::aig::LoweringBudget {
            max_aig_nodes: 0,
            ..Default::default()
        });
    let mut mgr = SimulationManager::new(emu).with_max_steps(16);
    mgr.use_technique(Box::new(DirectedSearch::new(0x4000a2, vec![0x4000ab])));
    mgr.explore().unwrap_or_else(|e| panic!("explore: {e:#}"));

    assert_eq!(mgr.stash_len("unsat"), 0, "an undecided fork was pruned");
    assert_eq!(
        mgr.stash_len("found"),
        0,
        "a target was found on an undecided path"
    );
    assert_eq!(mgr.stash_len("undecided"), 2);
    assert_eq!(mgr.report(8).stashes.get("undecided"), Some(&2));
}
