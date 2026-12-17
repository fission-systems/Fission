# fission-sym

Concolic path exploration over Fission's P-Code emulator.

## What it owns

- `manager`: `SimulationManager` (also exported as `SymbolicExecutor`), the
  stash-based path-forking driver, path feasibility checks (`Sat` / `Unsat` /
  `Unknown`), and solved-input extraction.
- `state`: `SimState` and `SimStateHistory`, the exploration state that pairs
  path constraints with the emulator's full checkpoint.
- `exploration`: `ExplorationTechnique`, `DFS` and `DirectedSearch`
  (`--find` / `--avoid`).

`fission-emulator` owns the execution semantics (`shadow_ops`, interpreter
symbolic propagation, OS HLE input marking) and the full guest-state
checkpoint primitive (`fission_emulator::ConcolicPathState` /
`GuestRuntimeState`). This crate only drives exploration over that engine.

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
