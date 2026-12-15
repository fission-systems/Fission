# fission-dir Agent Guide

Generated: 2026-12-15
Scope: `crates/fission-dir`

## Overview

Fission's internal verification tool (ADR 0021): it checks the decompiler against the p-code foundation and **produces no output of its own**. It backs `fission_cli verify` and `call`. Nothing it computes is printed as pseudocode, attached to `decomp` output, or offered as an alternative reconstruction. `docs/PROJECT_MAP.md` notes that the retired DIR-product code (`product`, `native`) awaits removal; check a caller before building on either.

## Module Map

| Module | Path | Purpose |
|---|---|---|
| `eval`, `diff` | `src/eval/`, `src/diff.rs` | Concrete tier: tree-walking evaluator over PreHIR/HIR and PreHIR-vs-HIR differential on boundary-value samples |
| `emu_driver`, `ground_truth` | `src/emu_driver/`, `src/ground_truth/` | Emulator tier: runs one function in `fission-emulator`, compares PreHIR and HIR to emulated ground truth |
| `symbolic`, `lower_sym` | `src/symbolic/`, `src/lower_sym/` | Solver tier: lowers PreHIR/HIR to `fission-solver` and checks equivalence |
| `formal` | `src/formal/` | Optional, independently kernel-checked proofs of Verify's pure results |
| `metamorphic`, `mutate`, `oracle_cross` | `src/` | Metamorphic testing, measuring the verifier (`mutate`), checking the oracle itself |
| `scalar_semantics`, `typed_scalar`, `vector_*` | `src/` | The scalar contract every evaluator implements; typed scalar and vector observations |
| `report`, `product` | `src/report.rs`, `src/product.rs` | Result types for every tier; shared assurance and observation contracts |

## Key Invariants

1. **Verification tool, not an output surface** (ADR 0021 §1, ADR 0015).
2. **The oracle is the p-code foundation** executed by `fission-emulator`, and for all-input properties `fission-solver`. PreHIR and HIR are the things checked, never the reference.
3. **The checked side is the tree the pseudocode is printed from.** A check of an earlier snapshot supports no claim about the output.
4. **Engines are Fission's own** — the emulator interpreter and `fission-solver`. No Unicorn, no SMT bindings, no external execution engine. Native execution is allowed only as the existing single-instruction differential in `fission-emulator`'s tests; ADR 0026 (still Proposed) covers only sandboxed Csmith checks outside `verify`.
5. **`Unsat` maps straight to `Equivalent`**, so the solver's soundness rules are this crate's rules: an `Unknown`, a budget stop, or an operation without a circuit must never become `Equivalent` (`crates/fission-solver/AGENTS.md`, invariants 7, 8, 15, 20). A timeout or unsupported op is not proof.
6. **Compare verdicts with their sample counts.** An "equivalent" on 2 of 64 runs is thin; an Equivalent→Diverged change is a regression whatever a similarity metric says (ADR 0021 §2).
7. **A new `diverged` result not in the baseline fails CI**, and so does a baseline line that no longer reproduces; a fix removes its line in the same PR (`scripts/ci/verify_gate.py`, `.github/verify-gate/`).
8. Upstream SLEIGH specs can be wrong; correctness evidence is emulator execution, manuals, DWARF/PDB, or raw hunks, never Ghidra or a benchmark (ADR 0017, 0018, 0019).

## Build / Test Commands

```bash
cargo check -p fission-dir
cargo nextest run -p fission-dir
cargo build --profile quick-release -p fission-cli && target/quick-release/fission_cli verify --help
```

## References

- ADR 0014 (§2 p-code foundation, §6 owner boundaries), ADR 0021, ADR 0023, ADR 0026
- `docs/VERIFY_ORACLE_CALIBRATION.md`, `docs/VERIFY_REPLAY.md`
- `crates/fission-emulator/AGENTS.md`, `crates/fission-solver/AGENTS.md`
- Root `AGENTS.md` — repository rules that override anything here
