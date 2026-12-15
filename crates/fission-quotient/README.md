# fission-quotient

White-box behavioural quotients of P-code slices (WBCQ, RFC #1093).
**Experimental:** nothing in the production pipeline depends on it. Instead of
structuring a control-flow graph, it computes the smallest state machine
that is observably equivalent to a step function, and says exactly how far
that claim reaches. Module map, invariants and rules:
[`AGENTS.md`](AGENTS.md).

## What it owns

The pipeline, one module per stage:

1. `summary`: one step of the slice executed symbolically, every feasible
   path as `(guard, result, context')`; branch sides the solver refutes for
   every input are pruned.
2. `srqa::factor`: the context split into control slots and data slots.
3. `learn`: the observable machine learned with an apartness tree (L#), the
   emulator answering membership queries (`oracle::EmulatorOracle`).
4. `srqa::build`: the hypothesis turned into a symbolic automaton.
5. `certify`: a bounded divergence query between the slice and the
   automaton. `Unsat` certifies bounded equivalence under the memory model; a
   candidate word is replayed on the emulator before it refines anything;
   `Unknown` is never a proof.

`boundary` describes what the slice reads and writes (`QuotientBoundary`,
`QuotientBudget`, the ABI model), `calls` how a call site is observed, and
`report` the `quotient.v1` JSON contract (`report::CertifiedQuotient`,
schema `docs/schemas/cli-quotient-data.v1.schema.json`).

## Who uses it

Only `fission-cli`'s experimental `quotient` command. It depends on
`fission-dir`'s emulator harness, `fission-solver`, `fission-sleigh` and the
loader.

## Testing

```bash
cargo nextest run -p fission-quotient
cargo run --release -p fission-quotient --example quotient -- <binary> <address> --context-bytes N
```

Unit tests sit beside the code. `tests/integration.rs` computes the
quotients of the step functions in `fixtures/quotient_fixture.S` and its
AArch64 twin `fixtures/quotient_fixture_aarch64.S`, with the real emulator as
the membership oracle. The fixtures are hand-assembled so the control-flow
shape is exactly what the tests name; rebuild and commit the `.elf` with any
change to a `.S` (the command is in each file's header). `fission-cli`'s
quotient and JSON-contract tests read the same fixtures.

`examples/p3_eval.rs` runs the RFC's P3 evaluation for one function (driven
over a corpus by `scripts/quality/wbcq/evaluate.py`).

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-quotient`, `cargo check` |
| L1 | unit tests in `src/`; `tests/integration.rs` on both fixtures |
| L2 | `examples/p3_eval.rs` (quotient size, replay agreement, black-box ablation) |
| L3 | not applicable: input is a loaded binary through the loader; no `unsafe` |
| L4 | `fission_cli quotient` and its JSON contract checks (`scripts/ci/check_contract_schemas.py`) |
