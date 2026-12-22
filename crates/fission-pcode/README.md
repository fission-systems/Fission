# fission-pcode

The host of Fission's decompiler midend and its printer. It takes lifted
p-code (`fission-pcode-ir`, re-exported here) and runs it through the NIR
pipeline: building NIR from p-code, normalizing it, structuring it, and
printing the result as C (or Go / Rust). Normalize and structuring passes
themselves live in the extracted crates `fission-midend-{core,prehir,normalize,structuring}`
(ADR 0012), scalar SSA construction and the SSA analyses in `fission-midend-ssa`
(ADR 0035), and readability polish in `fission-presentation` (ADR 0028);
this crate wires them together, owns the builder and the printer, and
re-exports the surface the decompiler uses.

## Layout

| Path | Owns | Guide |
|---|---|---|
| `src/midend/builder/` | lowering p-code to preview/NIR (`PreviewBuilder`): SSA, materialization, calls, switch tables | `src/midend/builder/AGENTS.md` |
| `src/midend/structuring/` | the host side of structuring (`PreviewBuilder` residual); the passes are `fission-midend-structuring` | `src/midend/structuring/AGENTS.md` |
| `src/midend/pass/` | the NIR pass manager (`PassManager`; `MAX_STRUCTURING_PASSES` must stay declared in `manager.rs`, the pass-gate lint checks it) | |
| `src/midend/orchestrate.rs` | the entry points `render_nir*` and `render_mlil_preview*` | `src/midend/AGENTS.md` |
| `src/render/` | the printer: print profiles, C emission, the Go/Rust emitters, global and aggregate declarations (ADR 0011) | `src/render/AGENTS.md` |

## API

`src/lib.rs` re-exports what callers use: the p-code types and optimizer
(`PcodeFunction`, `PcodeOp`, `Varnode`, `PcodeOptimizer`, the intrinsic
registry, ...), the NIR/HIR types and telemetry (`NirFunction`, `HirFunction`,
`NirBuildStats`, `StructuringOutcome`, ...), the render entry points
(`render_nir_with_binary_and_context_output` and its siblings,
`render_mlil_preview*`), and the printer's output types
(`RecoveredVariable`, `RecoveredLineMapping`, `OutputLanguage`). The crate
forbids `unsafe`.

## Callers

`fission-decompiler` is the one workspace crate that depends on it directly;
everything else (`fission-cli` and, through it, the wasm module;
`fission-dir`) reaches it through the decompiler. It must never depend on
`fission-dynamic` (checked by `fission-dynamic`'s boundary test).

## Testing

```bash
cargo nextest run -p fission-pcode
cargo test --doc -p fission-pcode
cargo bench --profile quick-release -p fission-pcode
```

Every test is in `src/`, beside the code it checks, because nearly all of
them reach crate-private items (ADR 0029 decision 4): `#[cfg(test)]` modules
and `*_tests.rs` / `tests.rs` files under `src/midend/` and `src/render/`,
and the synthetic NIR/structuring suite in `src/midend/tests/`. There is no
`tests/` directory. Tests that lift real instructions use `fission-sleigh`,
a dev-dependency only.

CI requires a test with every change to `.rs` files under `src/midend/` or
`src/render/` (`scripts/ci/targeted_test_gate.sh`), and checks the owner
boundaries (`scripts/check/owner_boundaries.sh`: the printer imports no
normalize/structuring code) and the pass-gate patterns
(`scripts/check/pass_gate_patterns.sh`: no function-name or address branches
in the pipeline).

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-pcode`, `cargo check`; the pass-gate lint and owner-boundary check |
| L1 | unit and suite tests in `src/` (with the targeted-test gate), doctests |
| L2 | `benches/` (p-code validation, optimizer passes, def-use, conditional-constant propagation, CFG derivation, DOT export; synthetic in-code fixtures) |
| L3 | `#![forbid(unsafe_code)]`; fuzzing reaches it through `fission-decompiler`'s fuzz targets |
| L4 | `fission_cli verify` and the verify gate (`.github/verify-gate/`), FreshBench sweeps through `fission_cli decomp` |
