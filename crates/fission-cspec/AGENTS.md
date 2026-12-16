# fission-cspec Agent Guide

Generated: 2026-12-15
Scope: `crates/fission-cspec`

## Overview

Calling-convention, language-definition and register-model support: Ghidra-style `.cspec`, `.ldefs`, `.pspec` and `.dwarf` parsers, the SLA-derived register naming model (`RegisterNamer`), and entry parameter-arity inference from raw p-code (ADR 0012 amendment). It resolves register names against the language's register table, as Ghidra's `CompilerSpec` does against `ELEM_VARNODE_SYM`.

## Module Map

| Module | Path | Purpose |
|---|---|---|
| `loader` | `src/loader.rs` | Lazy, cached `.cspec` document loader (Ghidra-style resolution) |
| `ldefs`, `pspec`, `dwarf_regs` | `src/` | `.ldefs` index builder, processor spec and DWARF register-mapping parsers |
| `register_model` | `src/register_model.rs` | SLA-derived register naming model from `.slaspec` sources |
| `slaspec_parse`, `slaspec_cache` | `src/` | Minimal `.slaspec`/`.sinc` preprocessor and `define register` extractor, with an on-disk cache |
| `apply` | `src/apply.rs` | Applies cspec data from `crates/fission-sleigh/specs/languages` onto render options |
| `entry_arity`, `entry_fp` | `src/` | Entry-block parameter arity and conservative FP-register evidence from raw p-code |
| `stack_frame` | `src/stack_frame.rs` | Stack facts a callee's own body proves to its callers |
| `xml_scan` | `src/xml_scan.rs` | The hand-rolled XML scanning shared by the small spec parsers |

## Key Invariants

1. **ISA differences live here, in the register namer, in CC tables, or in SLEIGH** — not copied per ISA in midend passes (ADR 0009, root rule 3).
2. **Spec source is `crates/fission-sleigh/specs/`**, compiled into the binary; resolve resources through `PathConfig` / `resource_roots` in `fission-core`, and never embed repo paths (`scripts/test/check_resource_path_literals.sh`; ADR 0022).
3. **Upstream specs can be wrong**; a spec fix is recorded as `crates/fission-sleigh/specs/README.md` describes, and updates its digests.
4. **Entry arity and FP use are inferred from raw p-code and the `RegisterNamer`** (`entry_arity`, `entry_fp`); `entry_fp` is documented as conservative evidence. Do not widen the inference without a measured row.
5. **Dependencies** — `fission-core`, `fission-loader`, `fission-midend-core`, `fission-pcode-ir`; keep `fission-pcode` out (it depends on this crate).

## Build / Test Commands

```bash
cargo check -p fission-cspec
cargo nextest run -p fission-cspec
cargo check -p fission-pcode && cargo check -p fission-static
```

## References

- `crates/fission-sleigh/AGENTS.md`, `crates/fission-sleigh/specs/README.md`
- ADR 0009, ADR 0012 (amendment), ADR 0022
- Root `AGENTS.md` — repository rules that override anything here
