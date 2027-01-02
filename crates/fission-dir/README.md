# fission-dir

Fission's internal verification tool (ADR 0021). It checks the decompiler
against the p-code foundation and produces no output of its own: nothing it
computes is printed as pseudocode or attached to `decomp` output. It backs
`fission_cli verify` and `fission_cli call`.

The oracle is the lifted p-code executed by `fission-emulator` and, for
all-input properties, `fission-solver`. PreHIR and HIR are what gets checked,
never the reference. A solver `Unsat` maps to `Equivalent`, so an `Unknown`, a
budget stop or an unsupported operation never becomes `Equivalent`. The
invariants are in [`AGENTS.md`](AGENTS.md).

## API

The tiers, from cheapest to strongest:

- **Concrete** (`eval`, `diff`): a tree-walking evaluator over PreHIR and HIR
  (`interpret_prehir`, `interpret_hir`, and their `_with_memory` /
  `_with_state` forms) and the PreHIR-vs-HIR differential over boundary-value
  samples (`default_samples`, `diff_prehir_hir*`). It needs neither the
  emulator nor the solver, and it cannot see a bug PreHIR and HIR share.
- **Ground truth** (`emu_driver`, `ground_truth`, `initial_state`):
  `EmulatorHarness` calls the compiled function in `fission-emulator`, and
  `check_ground_truth*` / `check_admissible_case` compare its result against
  both PreHIR and HIR under an `InitialStatePolicy` and `RunPlan`.
- **Symbolic** (`lower_sym`, `symbolic`): lowers PreHIR and HIR to
  `fission-solver` expressions; `check_symbolic_equivalence` proves them
  equivalent or returns a counterexample, for loop-free functions.

At ordinary stubbed calls, ground truth reads integer argument registers
and a contiguous prefix of outgoing stack words. The matching HIR event
bounds the request (up to 16 argument positions). The ABI supplies the
offsets. Each stack word must be covered by a machine store in the current
frame since the preceding call, before the stub writes memory. Partial or
missing words, a tail transfer with stack arguments, or an unsupported
multi-word layout cannot establish agreement. On stack-only conventions
a tree claiming zero arguments still provides no arity evidence.

On 32- and 64-bit targets the binary's explicit debug declaration of a
built-in `int` or `unsigned int` establishes the width of a matching
32-bit integer result. Without that evidence, unexplained high register
bits or a changed companion register can still make the check inconclusive.
Stubbed calls remain synthetic observations.

Supporting modules:

- `decompile::decompile_one` produces the `PreHirHirPair` every tier checks;
  `call_sites` lists a function's machine call sites.
- `metamorphic`, `mutate` (the verifier's kill rate), `oracle_cross`
  (checking the oracle itself).
- `formal`: optional proofs of Verify's pure results, checked by an external
  kernel only when its tools are installed.
- `product` and `report`: the shared verdict, assurance and observation
  contracts (`ValidationVerdict`, `AssuranceReport`, `VerifyOutcome`,
  `Divergence`, ...).
- `typed_scalar`, `vector_value`, `vector_tree`: typed scalar and vector
  observations over the scalar contract every evaluator implements.

Used by `fission-cli` (`verify`, `call`, and the shared emulator harness in
`src/cli/oneshot/`).

## Testing

```bash
cargo nextest run -p fission-dir
cargo build -p fission-dir --example concrete_replay   # CI replay check, below
cargo bench --profile quick-release -p fission-dir --bench dir_bench
```

- Unit tests that need private items are `#[cfg(test)]` modules beside the
  code in `src/` (`src/eval/`, `src/emu_driver/tests.rs`,
  `src/scalar_contract_tests.rs`, ...).
- `tests/integration/` is one binary (`main.rs`) with a module per former test
  file: the ground-truth tier (`ground_truth_*`), the symbolic tier
  (`symbolic_*`, `phase3_symbolic`), metamorphic relations, mutation kill
  rate, and oracle calibration and cross-checks. `every_file_is_a_module`
  fails when a file there is not declared in `main.rs`.
- Several integration tests also read fixtures that `fission-emulator`,
  `fission-loader` and `fission-sleigh` own.

## Fixtures

`fixtures/` holds small ELF images and the C or assembly source each is built
from; the build command is in the source file's header. They are the
ground-truth, metamorphic, return-width, stub-arity, global-access and loop
fixtures this crate's tests run.

Other readers, so a rename moves them too:

- `.github/verify-gate/manifest.txt` and `baseline.txt` (the `verify` CI gate);
- `fission-cli` tests and `tests/json_contracts/`,
  `scripts/ci/check_contract_schemas.py`, and a unit test in
  `src/cli/oneshot/embed.rs`;
- `fission-wasm` (a unit test, `tests/`, and the Node smoke in CI),
  `fission-dynamic` (a unit test), and the browser studio
  (`.github/workflows/studio-pages.yml`, `web/studio/`);
- `scripts/test/replay_fixture.py` (the CI replay check), the release smoke
  `scripts/release/smoke_single_binary.sh`, `scripts/quality/c_type_quality.py`
  and the Python tests of the verify gate and Sentry defect reporter.

## Examples

`examples/concrete_replay.rs` evaluates the replay fixture on explicit
concrete inputs and exports bounded HIR; `scripts/test/replay_fixture.py`
drives it in CI to compare native, emulated, HIR and Python results.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-dir`, `cargo check` |
| L1 | unit tests in `src/`; `tests/integration/`; the `concrete_replay` example in CI |
| L2 | `benches/dir_bench.rs` (concrete diff, symbolic lowering and equivalence, vector evaluation, formal helpers on synthetic IR, counting allocator) |
| L3 | `#![forbid(unsafe_code)]` in the library; no fuzz target (binaries are parsed by `fission-loader`, which is fuzzed) |
| L4 | `fission_cli verify` over the verify-gate manifest (`scripts/ci/verify_gate.py`) |
