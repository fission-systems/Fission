# fission-pcode-ir

The p-code IR leaf: the lifted p-code types, the p-code optimizer, the
block-level CFG facts derived from them, and the address-keyed CFG snapshot.
It depends on no other workspace crate, so a change to the midend or to a
lower-layer crate does not rebuild it
(`docs/proposals/2026-10-29-pcode-crate-split.md`; ADR 0012 amendment).

## API

- `pcode` (its contents are also re-exported at the crate root): `PcodeOp`,
  `PcodeOpcode`, `Varnode`, `PcodeBasicBlock`, `PcodeFunction`,
  `ValidatedPcodeFunction` and the shape contracts that validate an op; the
  intrinsic (CALLOTHER) contract, `IntrinsicRegistry`, `IntrinsicDeclaration`,
  `SemanticBackend`, `BackendIntrinsicCapabilities` and
  `CheckedIntrinsicOutcome`, which record which backend (concrete, symbolic,
  abstract, DIR, ...) verified a user-defined op, independently per backend, and
  whether a call is eligible as proof.
- `pcode::optimizer`: `PcodeOptimizer` and `PcodeOptimizerConfig` (both also
  at the root) and the passes (`CopyPropagator`, `DeadCodeEliminator`,
  `CommonSubexpressionEliminator`, `DefUseTracker`,
  `LoopHeaderTempCoalescer`, `SubvariableFlowOptimizer`).
- `block_cfg`: block-level control-flow facts on a `PcodeFunction`
  (successor and predecessor maps, branch-target resolution, duplicate and
  virtual block keys, reachable SCC condensation).
- `cfg`: `AddressCfgSnapshot` and `AddressEdge`, the address-keyed snapshot
  used by parity and regression fixtures. Production CFG and dominance facts
  live in the midend, not here.
- `space`: the register and unique address-space ids of the two live
  numbering schemes, and `is_register_space_id` / `is_unique_space_id`.
- `arch::x86`: x86 register names by register-space offset.

`fission-pcode` re-exports this crate under the historical paths
(`fission_pcode::{Pcode*, Varnode, arch, cfg, ir}`); keep those re-exports
compiling when a public item moves here. Other direct dependents are
`fission-causal`, `fission-cspec`, `fission-dir`, `fission-emulator`,
`fission-quotient`, `fission-sleigh` and `fission-static`.

## Testing

```bash
cargo nextest run -p fission-pcode-ir
cargo check -p fission-pcode     # the re-exporting dependent
cargo bench --profile quick-release -p fission-pcode-ir
```

Most tests are `#[cfg(test)]` modules beside the code in `src/` (optimizer
passes and rules, block CFG facts, IR validation, the x86 register names),
because they use private items. `tests/regression.rs` is one binary that
goes through the public API only: it checks that an intrinsic verified by a
different backend than the one available loses its proof eligibility, and
that the optimizer keeps such a CALLOTHER instead of removing it as dead
(#1237).

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-pcode-ir`, `cargo check` (and `cargo check -p fission-pcode` for the re-exports) |
| L1 | unit tests in `src/`; `tests/regression.rs` |
| L2 | `benches/` (block CFG facts and the optimizer on a synthetic function, counting allocator) |
| L3 | `#![forbid(unsafe_code)]` in the library; no fuzz target (input is lifted p-code, not untrusted bytes) |
| L4 | through its dependents: `fission-pcode` NIR tests, `fission_cli verify`, FreshBench |
