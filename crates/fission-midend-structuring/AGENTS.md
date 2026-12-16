# fission-midend-structuring Agent Guide

Generated: 2026-12-15
Scope: `crates/fission-midend-structuring`

## Overview

The structuring owner (ADR 0012): free-function CFG analysis, cleanup, regions, irreducible helpers, structure graphs, admission, conditionals, collapse-loop helpers, loops, switch, and the `StructuringHost` trait. The production host is `PreviewBuilder` in `fission-pcode` (`structuring/host_impl.rs`); the guarded-tail / linear / switch / loop lowering that is bound to `PreviewBuilder` still lives partly there. Check which crate owns a pass before editing (root `AGENTS.md`, layout gotchas).

## Module Map

| Module | Path | Purpose |
|---|---|---|
| `host` | `src/host.rs` | Host trait for CFG structuring free functions |
| `cfg_analysis` | `src/cfg_analysis/` | Pure CFG facts (dom, postdom, SCC, follow, trace DAG) |
| `admission` | `src/admission.rs` | Structuring admission gate and budget decisions |
| `collapse_*` | `src/collapse_*.rs` | Ghidra-style iterative collapse: graph, shapes, structure, driver, loop |
| `sese_*` | `src/sese_*.rs` | SESE region discovery and multiblock driver |
| `reaching_*` | `src/reaching_*.rs` | DREAM structuring: reaching conditions and emission |
| `sailr_driver` | `src/sailr_driver.rs` | SAILR structuring: Phoenix schemas, compiler-aware concessions |
| `conditionals`, `loops`, `switch`, `guarded_tail`, `linear_*` | see `src/` | Free-function lowering of if / loops / switch / guarded tails / linear bodies |
| `bdd`, `boolean` | `src/bdd/`, `src/boolean.rs` | Guard meaning: reduced ordered BDDs and boolean decisions |
| `orphan_repair` | `src/orphan_repair.rs` | Orphan-goto repair (Ghidra `ruleBlockGoto` analog) |
| `structuring_quality` | `src/structuring_quality.rs` | Comparing two structurings of the same function |
| `candidate_frontier` | `src/candidate_frontier*` | Bounded Pareto frontiers over candidates (research prototype) |

## Key Invariants

1. **New free-function work takes `&mut impl StructuringHost`** instead of extending `PreviewBuilder` methods (`src/lib.rs` doc).
2. **Prefer CFG / dominance / postdominance / SCC / def-use facts** over lexical or binary-specific shortcuts (root rule 2; ADR 0014 §6). No `func_name ==`, `func_name.contains`, or `addr == 0x..` in this crate: `scripts/check/pass_gate_patterns.sh` fails on them.
3. **Structuring must not call `apply_hir_presentation`** — HIR presentation is a separate owner (`scripts/check/owner_boundaries.sh`, ADR 0011).
4. **NIR is semantically identical to source and owns the structuring choice**; a `goto` is not a failure. Judge a change by `fission_cli verify`, not by goto count (ADR 0015, ADR 0021).
5. **Dependencies** — `fission-core`, `fission-midend-core`, `fission-midend-prehir`, `rustc-hash`. No workspace edge to `fission-pcode`.
6. A PR that touches `.rs` here must add a test (`scripts/ci/targeted_test_gate.sh`); a test must fail without its fix.
7. Quality work needs a measured baseline first (`docs/templates/DECOMPILER_CHANGE_PROPOSAL.md`, ADR 0006).

## Build / Test Commands

```bash
cargo nextest run -p fission-midend-structuring <filter>
cargo nextest run -p fission-pcode
cargo check -p fission-pcode && cargo check -p fission-decompiler
scripts/check/owner_boundaries.sh && scripts/check/pass_gate_patterns.sh
```

## References

- ADR 0006, 0008, 0011, 0012, 0014, 0015, 0021
- `crates/fission-pcode/src/midend/structuring/AGENTS.md` — the residual host-bound half
- Root `AGENTS.md` — repository rules that override anything here
