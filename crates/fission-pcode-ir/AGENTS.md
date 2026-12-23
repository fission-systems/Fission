# fission-pcode-ir Agent Guide

Generated: 2026-12-15
Scope: `crates/fission-pcode-ir`

## Overview

The p-code IR leaf: the lifted p-code types, the p-code optimizer, the block-level CFG facts derived from them, and the address-keyed CFG snapshot. `fission-pcode` re-exports this crate under the historical paths (`fission_pcode::{Pcode*, Varnode, arch, cfg, ir}`), so the split is invisible to dependents. The boundary exists so that a change to the midend or to a lower-layer crate does not rebuild this code (`docs/proposals/2026-10-29-pcode-crate-split.md`; ADR 0012 amendment).

## Module Map

| Module | Path | Purpose |
|---|---|---|
| `pcode` | `src/pcode/` | Lifted P-code representation (`PcodeOp`, CFG helpers) and the `optimizer` pass bundle |
| `block_cfg` | `src/block_cfg.rs` | Block-level control-flow facts derived from lifted p-code |
| `cfg` | `src/cfg/` | Address-keyed CFG snapshots used by parity and regression fixtures |
| `space` | `src/space.rs` | Address-space ids the lifters assign to register and unique (temporary) |
| `arch` | `src/arch/` | Architecture-specific p-code helpers |

## Key Invariants

1. **Leaf crate** — it has no workspace dependencies (`Cargo.toml`; `docs/PROJECT_MAP.md`). Do not add one: that would undo the rebuild boundary. External dependencies today are `rustc-hash`, `serde`, `serde_json`; adding a production dependency needs a reason (root rule 5).
2. **Dependents see the historical paths** — keep `fission-pcode`'s re-exports compiling when you move or rename a public item here.
3. **ISA-agnostic** (ADR 0009) — implement a p-code or CFG rule once as a shared invariant, not per ISA.
4. **Deterministic output** wherever it feeds snapshots, metrics or benchmarks (root rule 4).

## Build / Test Commands

```bash
cargo check -p fission-pcode-ir
cargo nextest run -p fission-pcode-ir
cargo check -p fission-pcode   # dependents re-export this crate
```

## References

- `crates/fission-pcode/` — re-exports this crate; NIR/HIR, structuring, printer
- `docs/proposals/2026-10-29-pcode-crate-split.md`
- ADR 0002 (canonical semantics), ADR 0009 (ISA-agnostic rules), ADR 0012 (amendment: p-code leaf crates)
- Root `AGENTS.md` — repository rules that override anything here
