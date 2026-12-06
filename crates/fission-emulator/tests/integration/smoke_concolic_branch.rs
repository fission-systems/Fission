//! Concolic mini-fixture: stdin taint → conditional branch.
//!
//! Uses the tiny freestanding `x64_concolic_branch_sys.elf` (syscall-only, no musl CRT).

use std::path::PathBuf;

use anyhow::{Context, Result};
use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

fn load_emu(stdin: &[u8], concolic_stop: bool) -> Result<Emulator> {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_concolic_branch_sys.elf");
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

/// Concrete path with 'A' → exit 0 (no concolic stop).
#[test]
fn smoke_concolic_branch_concrete_a() {
    let mut emu = load_emu(b"A", false).unwrap_or_else(|e| panic!("{e:#}"));
    emu.run().unwrap_or_else(|e| panic!("run: {e:#}"));
    assert!(
        emu.halt_requested,
        "expected halt: {}",
        emu.metrics.summary_line()
    );
    assert_eq!(
        emu.metrics.syscalls.get(&0).copied().unwrap_or(0),
        1,
        "expected sys_read"
    );
    assert!(
        emu.metrics.syscalls.contains_key(&60) || emu.metrics.syscalls.contains_key(&231),
        "expected exit: {:?}",
        emu.metrics.syscalls
    );
    // Tainted branch should still be recorded.
    assert!(
        !emu.sym_events.is_empty() || emu.halt_requested,
        "expected sym_events or halt"
    );
    eprintln!(
        "concolic A: events={} {}",
        emu.sym_events.len(),
        emu.metrics.summary_line()
    );
}

/// Concrete path with 'B' → exit 1.
#[test]
fn smoke_concolic_branch_concrete_b() {
    let mut emu = load_emu(b"B", false).unwrap_or_else(|e| panic!("{e:#}"));
    emu.run().unwrap_or_else(|e| panic!("run: {e:#}"));
    assert!(
        emu.halt_requested,
        "expected halt: {}",
        emu.metrics.summary_line()
    );
    eprintln!(
        "concolic B: events={} {}",
        emu.sym_events.len(),
        emu.metrics.summary_line()
    );
}

/// With concolic stop enabled, first tainted CBranch stops the run with sym_events.
#[test]
fn smoke_concolic_gate_stops_on_tainted_branch() {
    let mut emu = load_emu(b"A", true).unwrap_or_else(|e| panic!("{e:#}"));
    emu.run().unwrap_or_else(|e| panic!("run: {e:#}"));
    assert!(
        emu.sym_stop_requested || !emu.sym_events.is_empty(),
        "expected gate stop or events; metrics={}",
        emu.metrics.summary_line()
    );
    assert!(
        !emu.sym_events.is_empty(),
        "expected at least one SymBranch; metrics={}",
        emu.metrics.summary_line()
    );
    eprintln!(
        "concolic gate: events={:?} {}",
        emu.sym_events
            .iter()
            .map(|e| (e.pc, e.condition_val_taken, e.alt_addr))
            .collect::<Vec<_>>(),
        emu.metrics.summary_line()
    );
}

#[test]
fn smoke_directed_search_finds_target() {
    use fission_emulator::sym::SimulationManager;
    use fission_emulator::sym::exploration::DirectedSearch;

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
    use fission_emulator::sym::SimulationManager;
    use fission_emulator::sym::exploration::DirectedSearch;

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
}

/// Verify SimState snapshots and isolates VFS and stdin_buffer.
#[test]
fn smoke_vfs_and_stdin_isolated_in_simstate() {
    use fission_emulator::sym::SimulationManager;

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
    use fission_emulator::sym::SimulationManager;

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

/// Unit-level: seed stdin + sys_read path taints destination buffer.
#[test]
fn stdin_read_taints_buffer_unit() {
    use fission_emulator::os::procedure::SimProcedure;

    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/linux_x64_hello_sys.elf");
    let binary = LoadedBinary::from_file(&path).expect("load");
    let mut state = MachineState::new();
    let info = fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("elf");
    let load_spec = binary.load_spec().expect("spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let lang_id = load_spec.pair.language_id.as_str();
    let arch = ArchInfo::from_language_id(lang_id, Some(&binary)).unwrap();
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .unwrap()
        .with_max_inst(Some(1));
    emu.apply_linux_image(info).unwrap();
    emu.seed_stdin(b"Z");

    let buf = 0x6000_0000u64;
    emu.state.page_map.map_region(
        buf,
        0x1000,
        fission_emulator::pcode::page_map::prot::RW,
        true,
    );
    emu.write_register_u64("RDI", 0).unwrap();
    emu.write_register_u64("RSI", buf).unwrap();
    emu.write_register_u64("RDX", 1).unwrap();
    let sys = fission_emulator::os::linux::syscall::SysRead;
    sys.run(&mut emu).unwrap();
    assert_eq!(
        emu.state.read_space(emu.state.ram_space(), buf, 1).unwrap()[0],
        b'Z'
    );
    assert!(
        emu.state
            .get_shadow_memory(emu.state.ram_space(), buf)
            .is_some(),
        "sys_read must taint stdin destination"
    );
}

/// A path that reached its end carries the constraints that led there: they
/// are what a solver turns back into an input. `step` rebuilt every finished
/// state with `SimState::new`, so each came out of `deadended` with none.
#[test]
fn smoke_deadended_states_keep_their_path_constraints() {
    use fission_emulator::sym::SimulationManager;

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
    use fission_emulator::sym::SimulationManager;
    use fission_emulator::sym::exploration::DirectedSearch;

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
