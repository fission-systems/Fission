# fission-sym Agent Guide

Scope: `crates/fission-sym`

## Ownership

`fission-sym` owns only the **exploration driver** over the P-Code emulator:

- `SimulationManager` / `SymbolicExecutor` (`src/manager.rs`)
- `SimState`, `SimStateHistory` (`src/state.rs`)
- `ExplorationTechnique`, `DFS`, `DirectedSearch` (`src/exploration.rs`)

Everything that executes guest code or defines symbolic semantics stays in
`fission-emulator`:

- p-code interpreter and symbolic shadow propagation (`interp.rs`,
  `shadow_ops.rs`), including shifts/div/rem/bit ops and symbolic addresses
- shadow memory and solver registration (`pcode/state.rs`, `core.rs`)
- OS HLE input marking and symbolic HLE return helpers (`os/linux`, `os/windows`)
- symbolic indirect branch/call target enumeration (`core.rs`, `interp.rs`)
- full guest-state checkpoints: `ConcolicPathState` / `GuestRuntimeState`
  (`crates/fission-emulator/src/concolic.rs`)

Dependency direction is one-way: `fission-sym` → `fission-emulator` →
`fission-solver`. Never make `fission-emulator` depend on `fission-sym`.

## Invariants

1. **Only proved-unsatisfiable paths are pruned.** `Unknown`, solver errors and
   panics are `PathFeasibility::Undecided` and stay out of `unsat` and
   `found`.
2. **A solver model is per-query.** `solve_inputs` returns `None` unless the
   fresh query was `Sat`; never reuse a prior query's model.
3. **Finished states keep their path constraints.** Deadended states preserve
   `history.constraints` so inputs can be recovered.
4. **Checkpoint isolation is the emulator's contract.** `SimState::restore_into`
   restores `ConcolicPathState` via the emulator; manual `SimState::new` states
   use `Emulator::restore_machine_checkpoint` and must still clear transient
   fault/termination metadata.
5. **A path is real only when its input takes it.** A feasible fork is
   replayed from the path's `origin` (where its exploration started) with the
   solver model's input bytes: never from a later checkpoint, whose registers
   and memory were computed from another input. The run has to take every one
   of `history.decisions` in order. If it does not, the forced-PC state is
   marked `replay_verified = false`, parked in `unverified`, and is never
   explored or reported as `found` (fail-closed); the event is still counted
   in `replay_fallbacks`/`reasons`. A state put together by hand
   (`with_constraint`, `fork_from_*`) is its own origin.
6. **Solver path constraints are live only during a run.** `run_stretch`
   asserts what the path has decided so far into the emulator solver and
   clears it afterwards; symbolic addresses/indirect targets use them. A
   replay asserts, at each branch, what the first run asserted there.
7. **State merging requires full exact guest-state equality.** `merge_identical`
   compares every machine address space/page/shadow/register byte plus all
   runtime fields and VFS contents; OS snapshots must be the same shared Arc
   or pass an explicit `OsEnvironment::concolic_states_equal` contract, and
   opaque snapshots are excluded fail-closed. Diagnostic descriptions are
   never treated as equality proofs. Merged states invalidate the linear
   branch-PC history (`branch_history_valid = false`) so loop heuristics ignore
   it.
8. **`LengthLimiter` is a hard instruction budget.** While installed, the
   manager clamps `emu.max_inst` for each path run; the manager uses
   `Emulator::resume()` and classifies `RunOutcome` directly, parking budget
   stops by the tighter configured limit: `length_limited` when the limiter
   bound is strictly tighter, otherwise `budget_limited`; normal
   exits/breakpoints stay in `deadended`.
9. **`Veritesting` is a bounded eager-merge experiment, not full static
   veritesting.** Its `max_steps` bounds the number of merge rounds actually
   attempted (`rounds_used`).
10. **Run errors are not normal termination.** A state whose emulator run
    fails is parked in `errored`, not `deadended`, and counted under
    `run_error`.
11. **Every symbolic branch of a run is a decision.** One instruction can
    record several (`Emulator::sym_events`), and a replay can meet more in the
    instruction it was sent to. Each one adds a constraint and a fork; none is
    skipped. `MAX_FORKS_PER_STEP` bounds the forks, and what it cuts off goes
    to `undecided`.
12. **No production `.unwrap()`** on guest-dependent paths.

## Testing

```bash
cargo nextest run -p fission-sym
cargo check -p fission-sym --all-targets
cargo run -p fission-sym --example explore
```

`tests/integration/main.rs` declares every integration module;
`every_file_is_a_module` fails if a file is added without a declaration.
Fixtures are owned by `fission-emulator/fixtures/` and referenced from there.
