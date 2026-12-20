# fission-decompiler Agent Guide

Generated: 2026-12-15
Scope: `crates/fission-decompiler`

## Overview

The decompilation orchestration layer over the canonical IR in `fission-pcode`: engine modes, routing decisions, worker dispatch, the Rust-Sleigh decode/lift bridge, type-context assembly from static facts, and NIR pseudocode rendering entry points. It re-exports the full `fission_pcode` surface; downstream crates should prefer `fission_decompiler::` for IR types and pipelines (`src/lib.rs` doc). The worker binaries `fission_preview_worker` and `fission_nir_worker` are declared in `crates/fission-cli/Cargo.toml`.

## Module Map

| Module | Path | Purpose |
|---|---|---|
| `orchestration` | `src/orchestration/` | Engine modes, routing decisions, worker dispatch, taxonomy, request/response types |
| `pipeline` | `src/pipeline/` | Rust-Sleigh decode/lift integration, adapter traits |
| `facts` | `src/facts/` | Type-context assembly (call targets, DWARF, signatures) from static facts |
| `rendering` | `src/rendering/` | NIR pseudocode generation, structuring recovery strategies |
| `context` | `src/context/` | Per-function decompilation context over an immutable program snapshot |
| `fid` | `src/fid/` | Function ID matching of a function's decoded bytes |
| `similarity` | `src/similarity*` | Fuzzy function similarity (a Fission-native analog of Ghidra's BSim) |
| `disasm` | `src/disasm.rs` | Whole-function raw disassembly, one shared primitive |
| `vm` | `src/vm/` | Experimental VM handler semantic extraction and CFG-bytecode devirtualization slice (no CLI surface) |

## Key Invariants

1. **Orchestration, not a semantic owner** — fix decompiler behavior at the canonical owner (`fission-pcode`, `fission-midend-*`, `fission-sleigh`), never here or in the printer/CLI (root rule 1).
2. **No function-name, address, binary-path, corpus-row or compiler-tuple branches** (root rule 2).
3. **Canonical program metadata is read from `fission-analysis-db`** — no new parallel fact maps (ADR 0010; root `AGENTS.md`).
4. **Resources resolve through `PathConfig` / `PATHS` / `resource_roots`** in `fission-core`; never embed repo paths (`scripts/test/check_resource_path_literals.sh`).
5. **Deterministic output** wherever it feeds snapshots, metrics or benchmarks (root rule 4).
6. **SLEIGH lifts from `.sla` images only** — no manual per-instruction mappings, no legacy fallbacks (root `AGENTS.md`, layout gotchas).

## Build / Test Commands

```bash
cargo check -p fission-decompiler
cargo nextest run -p fission-decompiler
cargo check -p fission-pcode && cargo check -p fission-decompiler
```

## Notes

- `src/README.md` describes a P-code optimizer and does not match this crate's `lib.rs` description; verify it against the code before relying on it.

## References

- `docs/architecture/ARCHITECTURE.md`; ADR 0001, 0002, 0008, 0010, 0015
- `crates/fission-pcode/`, `crates/fission-static/`, `crates/fission-sleigh/`, `crates/fission-analysis-db/`
- Root `AGENTS.md` — repository rules that override anything here
