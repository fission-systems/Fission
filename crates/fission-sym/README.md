# fission-sym

Concolic path exploration over Fission's P-Code emulator.

## What it owns

- `manager`: `SimulationManager` (also exported as `SymbolicExecutor`), the
  stash-based path-forking driver, path feasibility checks (`Sat` / `Unsat` /
  `Unknown`), per-fork solver-model replay, solved-input extraction, and
  outcome/reason counters.
- `state`: `SimState` and `SimStateHistory`, the exploration state that pairs
  path constraints with the emulator's full checkpoint, plus identical-state
  merging (`merge_identical`).
- `exploration`: `ExplorationTechnique`, `DFS`, `DirectedSearch`
  (`--find` / `--avoid`), `LengthLimiter` (hard per-path instruction budget
  enforced while installed), `LoopSeer`, `StateMerger` (full guest-state
  exact equality, invalidates merged branch history), `Veritesting` (bounded
  eager-merge experiment; `max_steps` bounds merge rounds, not full static
  veritesting) and `Spiller` (in-memory active-state cap).

`fission-emulator` owns the execution semantics (`shadow_ops`, interpreter
symbolic propagation, OS HLE input marking, symbolic HLE return values, the
symbolic-address concretization policy, and symbolic indirect-target
enumeration) and the full guest-state checkpoint primitive
(`fission_emulator::ConcolicPathState` / `GuestRuntimeState`). This crate
only drives exploration over that engine.

## Rust API highlights

```rust
let mut manager = fission_sym::SymbolicExecutor::new(emu)
    .with_max_steps(32);
manager.emu.set_symbolic_address_policy(
    fission_emulator::SymbolicAddressPolicy::Concretize { max_targets: 16 },
);
manager.use_technique(Box::new(fission_sym::exploration::LengthLimiter::new(10_000)));
manager.use_technique(Box::new(fission_sym::exploration::LoopSeer::new(4)));
manager.explore()?;
let report = manager.report(64); // includes reasons/replay_successes/replay_fallbacks
```

Each feasible fork is solved and then replayed from the start of the
exploration on the model's input. If the replay does not take every branch of
the path in order, the forced-PC state is marked
`replay_verified = false` and parked in the `unverified` stash — it is never
explored or reported as `found` (fail-closed). The event is counted in
`replay_fallbacks` / `reasons`, and `report.unverified` lists parked states.
States whose `emu.run()` fails are parked in `errored` rather than
`deadended`.

## Symbolic input options

- `sandbox --sym-explore`: stdin is symbolic (64 KiB cap).
- `sandbox --sym-explore --sym-argv`: Linux ELF `argv[1..]` strings are
  symbolic.
- `sandbox --sym-explore --sym-range ADDR:SIZE` (repeatable): mark a loaded
  guest range symbolic, e.g. a file buffer at a known address.

## Migration from `fission_emulator::sym`

`SimulationManager`/`SymbolicExecutor`, `SimState`, `PathFeasibility`,
`SolvedInput`, and the exploration techniques now live under `fission_sym`.
`ConcolicPathState`, `GuestRuntimeState` and `CONCOLIC_PATH_STATE_VERSION`
moved to the emulator crate root (`fission_emulator::...`), and are also
re-exported here for convenience. The full old-to-new path table is in
[`crates/fission-emulator/README.md`](../fission-emulator/README.md#migrating-from-fission_emulatorsym).

## Who uses it

`fission-cli`'s `sandbox --sym-explore` (`--find`, `--avoid`,
`--sym-max-steps`) and the MCP sandbox tool path that calls the same command.

## Testing

```bash
cargo nextest run -p fission-sym
cargo bench --profile quick-release -p fission-sym --bench throughput
cargo run -p fission-sym --example explore
```

- Unit tests in `src/` cover exploration techniques and report shapes.
- `tests/integration/` is one binary (`main.rs`) with a module per concern:
  concolic exploration over the tiny `x64_concolic_branch_sys.elf` fixture,
  small programs whose reported paths are compared with every input run
  concretely (`exhaustive_inputs`),
  path-SAT pruning (`Sat`/`Unsat`/`Undecided`), and full concolic state
  isolation. Fixtures are owned by `fission-emulator` and referenced from
  there.
- `examples/explore.rs` is a runnable public-API example over the same
  fixture.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-sym`, `cargo check` |
| L1 | unit tests in `src/`; `tests/integration/`; the `explore` example |
| L2 | `benches/throughput.rs` (state construction, path constraints, stash routing; counting allocator) |
| L3 | `#![forbid(unsafe_code)]`; no fuzz target (binary parsing is fuzzed through the loader) |
| L4 | `fission_cli sandbox --sym-explore` and its JSON-contract tests |
