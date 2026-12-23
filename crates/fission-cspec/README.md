# fission-cspec

The ABI and register model: Ghidra-style compiler, processor and language
specifications (`.cspec`, `.pspec`, `.ldefs`, `.dwarf`) read at run time from
the SLEIGH spec source in `crates/fission-sleigh/specs/languages`, and the
register names and calling conventions the decompiler and emulator derive
from them. Per ADR 0009, ISA differences belong here (and in SLEIGH), not in
per-ISA copies of a decompiler rule.

## What it owns

- **Spec parsers.** `CspecDocument` reads a `.cspec` and resolves its
  prototype registers to `(offset, size)` against the language's compiled
  register table (`ResolvedCspec`, `ResolvedPrototype`); `pspec` and
  `dwarf_regs` read processor and DWARF-register specs; `ldefs` builds the
  language index; `loader` resolves and caches documents the way Ghidra does.
  The small parsers share a hand-rolled XML scanner (`src/xml_scan.rs`).
- **Register model.** `RegisterModel` and `RegisterNamer`
  (`register_model_for_language`, `register_model_for_abi`,
  `register_namer_for_abi`, `register_namer_from_options`), built from the
  `define register` lines of the checked-in `.slaspec`/`.sinc` sources
  (`src/slaspec_parse.rs`) with an on-disk cache (`src/slaspec_cache.rs`).
- **Applying a cspec.** `seed_nir_render_options` and
  `apply::apply_cspec_for_options` put the prototype's parameter, return,
  stack-pointer and unaffected-register facts onto `NirRenderOptions` before
  ABI-sensitive lowering.
- **ABI evidence from raw p-code.** `infer_entry_register_param_arity` /
  `infer_entry_register_param_use` (how many argument registers a function
  reads before writing), `infer_entry_fp_reads` (floating-point argument
  registers), and `summarize_callee_stack_frame` / `call_stack_alignment`
  (stack facts a callee's body proves to its callers).
- **`cpool` tag tables.** (Defined in `fission_loader::loader::cpool`, re-exported here as `cpool_tags`; the drift tests against the spec source live in this crate.) `cpool_tags` / `cpool_tag` say what each tag of the
  JVM and Dalvik `cpool(ref, token, TAG)` operation asks (an index into which
  `fission_loader` pool space and entry kinds, a `newarray` type code, or no
  token). The tables are hand-written and checked against the `@define
  CPOOL_*` macros and every `cpool(...)` call of the spec source by tests
  (ADR 0030).
  `resolve_cpool` is the one consumer lookup over them: against the loader's
  `pool_records` it returns the declared entry's nonzero handle
  (`handle_of_record`, row index + 1) when `ref` is the constant `0`, the
  declared entry only when `ref` is a runtime value, and a reason
  (`CpoolUnresolved`) when the pool does not answer. The emulator's `CPOOLREF`
  is its first caller.
- `test_maps`: helpers that populate the register map and cspec from the
  checked-in specs. Public because `fission-pcode`'s tests use them; no
  production code should.

## Who uses it

`fission-pcode` (lowering and naming), `fission-static` (analysis that needs
the ABI) and `fission-emulator` (calling conventions for calls it models).

## Testing

```bash
cargo nextest run -p fission-cspec
```

The crate has no `tests/` directory: its 118 unit tests sit beside the code,
because most exercise private parsing and inference helpers. They parse the
real checked-in specs and hand-built raw p-code for the arity, FP and
stack-frame inference.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-cspec`, `cargo check` |
| L1 | unit tests in `src/`; the ABI-sensitive tests in `fission-pcode` and `fission-emulator` |
| L2 | none yet (spec parsing is cached per language) |
| L3 | the spec parsers read checked-in files only; no fuzz target, no `unsafe` |
| L4 | `fission_cli verify` and FreshBench: a wrong argument or return register shows up as a divergence |
