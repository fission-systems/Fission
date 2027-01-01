# fission-midend-ssa

Scalar and memory SSA construction over a lifted p-code function, and the
analyses that read the SSA form (ADR 0035). Every module here reads a
`PcodeFunction`, its CFG and `NirScalarSsa` (`fission-midend-core`); none of
them can see the NIR builder (`PreviewBuilder`), normalize or the printer.

## What it owns

- `scalar_ssa`: SSA construction (`build_scalar_ssa_with_dominators`, plus opt-in
  `build_scalar_ssa_with_call_effects` / `build_scalar_ssa_with_config` with
  `SsaBuildConfig` for explicit call effects and multi-entry roots), memory SSA
  over promoted stack and RAM cells, high variables and out-of-SSA copies, and
  validators (`validate_scalar_ssa_with_context`,
  `validate_scalar_ssa_with_call_effects`, `validate_scalar_ssa_with_config`,
  `validate_scalar_ssa_report_with_config`).
- `call_effects`: ISA-agnostic per-call-site ABI and supervisor-call effect
  derivation (`derive_call_site_specs`, `is_storage_preserved_at_call`) over
  `fission-cspec` and `fission-pcode-ir`.
- `dynamic_guards`: bounded pointer provenance and memory-effect guards that
  memory SSA consumes, and direct call-target resolution for lifted calls
  (`resolve_lifted_direct_call_target`).
- `ssa_live_ranges`: per-value live ranges, interference, and the values that
  stay live across a call or other barrier (`values_crossing_barriers`).
- `ssa_value_numbering`, `ssa_value_facts`, `ssa_recurrences`: value numbering
  and availability, per-value facts, loop recurrences and trip counts.
- `pointee_layout`: a pointer's pointee layout from the accesses through it.
- `varnode_key` (`VarnodeKey`) and `call_target`
  (`resolve_call_target_address`): helpers shared with the builder.

`ssa_value_numbering`, `ssa_value_facts`, `ssa_recurrences`, `pointee_layout`
and most of `ssa_live_ranges` have no production caller yet: only their tests
call them. `lib.rs` marks those modules `cfg_attr(not(test), allow(dead_code))`
so that the test build still reports code that nothing calls.

Workspace dependencies: `fission-midend-core`, `fission-midend-prehir`,
`fission-midend-structuring`, `fission-pcode-ir`, `fission-cspec`. It must not
depend on `fission-pcode`, normalize or presentation
(`scripts/check/owner_boundaries.sh`).

## Who uses it

`fission-pcode`'s NIR builder: `builder/init.rs` builds the SSA,
`builder/ssa_emission.rs` and `builder/materialize/incremental.rs` validate it
and ask which values cross barriers, and `midend/cfg.rs` and the call lowering
resolve call targets. `builder/mod.rs` brings `scalar_ssa` and
`ssa_live_ranges` in under their old module names.

## Testing

```bash
cargo nextest run -p fission-midend-ssa
cargo bench --profile quick-release -p fission-midend-ssa --bench throughput
cargo run -p fission-midend-ssa --example diamond_ssa
```

Unit tests stay beside the code (`src/*/tests.rs`, inline `mod tests`); they
share `src/ssa_test_support.rs`, whose reference interpreter executes p-code
over plain bytes and knows nothing about SSA. `tests/integration.rs` checks
the surface the builder calls on synthetic p-code. `examples/diamond_ssa.rs`
builds, validates and prints the SSA of a small diamond with a call, the way
the builder uses it.

## Verification (ADR 0029)

| Level | What | Command |
|---|---|---|
| L0 | format, lint, build | `cargo fmt --check`, `cargo clippy -p fission-midend-ssa`, `cargo check -p fission-midend-ssa` |
| L1 | unit tests with the reference interpreter; public-API tests in `tests/integration.rs`; the `diamond_ssa` example | `cargo nextest run -p fission-midend-ssa`, `cargo test --doc -p fission-midend-ssa`, `cargo run -p fission-midend-ssa --example diamond_ssa` |
| L2 | `throughput`: SSA construction and validation over 1, 16 and 256 chained diamonds (size scaling and allocations per op in one target) | `cargo bench --profile quick-release -p fission-midend-ssa --bench throughput` |
| L3 | not applicable: no `unsafe` (`forbid(unsafe_code)`), no parser of untrusted input; the input is p-code the lifter already produced | (state here when that changes) |
| L4 | through `fission-pcode`: SSA feeds the builder, so `fission_cli verify` and FreshBench cover it end to end | `fission_cli verify`, FreshBench sample set |
