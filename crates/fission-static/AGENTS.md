# fission-static Agent Guide

Generated: 2026-12-15
Scope: `crates/fission-static`

## Overview

Static analysis services and decompilation-facing facts: cross-references, call graphs, function discovery, no-return propagation, string analysis, value-set analysis, and the `decomp` fact store (`FactStore`).

## Module Map

| Module | Path | Purpose |
|---|---|---|
| `analysis::decomp` | `src/analysis/decomp/` | Decompiler-facing facts (`FactStore`) |
| `analysis::xref_index`, `xrefs`, `string_xrefs`, `xref_coverage` | `src/analysis/` | Canonical cross-reference index (loader, relocation, disassembly, optional p-code layers) and coverage |
| `analysis::callgraph`, `call_leads` | `src/analysis/` | Call graph from cross-references; source→sink call leads with per-call-site argument provenance |
| `analysis::function_discovery`, `function_provenance`, `noreturn` | `src/analysis/` | SLEIGH-runtime function discovery, evidence-backed classification, transitive no-return propagation |
| `analysis::control_flow_facts` | `src/analysis/` | Control-flow facts for Sleigh lift / CFG construction |
| `analysis::value_set`, `strings`, `patch` | `src/analysis/` | VSA and constant propagation, string extraction, binary patching |
| `analysis::external_symbol`, `prototype_hint`, `runtime_callback` | `src/analysis/` | External key naming, observation-only prototype hints, ELF `main` callback recovery |
| `utils::patterns` | `src/utils/patterns.rs` | Centralized regex patterns |

## Key Invariants

1. **Canonical program metadata lives in `fission-analysis-db`** (ADR 0010): read it downstream and add no new parallel fact maps here.
2. **Facts come from CFG / dominance / def-use / ABI-slot evidence**, not lexical or binary-specific shortcuts; no function-name, address or binary-path branches (root rules 1–2).
3. **ISA-agnostic** (ADR 0009): ISA differences belong in cspec / register namer / CC tables / SLEIGH, not copied per ISA.
4. **`prototype_hint` is observation-only** (`src/analysis/prototype_hint.rs` doc): hints must not change decompiler semantics.
5. **Deterministic output** wherever it feeds snapshots or metrics (root rule 4).

## Build / Test Commands

```bash
cargo check -p fission-static
cargo nextest run -p fission-static
cargo check -p fission-decompiler   # main consumer
```

## References

- `crates/fission-analysis-db/AGENTS.md`, `crates/fission-loader/AGENTS.md`, `crates/fission-cspec/AGENTS.md`
- ADR 0009, ADR 0010
- Root `AGENTS.md` ("Where to look": Static facts) — repository rules that override anything here
