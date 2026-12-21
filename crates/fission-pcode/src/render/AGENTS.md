# Render / HIR presentation guide

Scope: `crates/fission-pcode/src/render/`

Canonical policy:
- [`docs/adr/0011-hir-presentation-contract.md`](../../../../docs/adr/0011-hir-presentation-contract.md)
- [`docs/adr/0013-print-expr-vs-dual-layer-printer.md`](../../../../docs/adr/0013-print-expr-vs-dual-layer-printer.md) — midend-core diagnostic `format_expr_key` is **not** this surface
- [`docs/adr/0008-nir-substrate-and-owner-boundaries.md`](../../../../docs/adr/0008-nir-substrate-and-owner-boundaries.md)
- [`docs/adr/0028-presentation-crate-extraction.md`](../../../../docs/adr/0028-presentation-crate-extraction.md): the presentation passes are the crate `fission-presentation`; its rules are [`crates/fission-presentation/AGENTS.md`](../../../fission-presentation/AGENTS.md)

## Layout

```text
render/
├── mod.rs           # owner surface + type bridge from nir
├── layer.rs         # PrintProfile, RecoveredLineMapping (LayeredPseudocode is test-only)
├── printer/         # C print (shared walk; profile sugar)
├── presentation_tests.rs  # printed-C tests of fission-presentation's polish
├── lang/            # output language: C printer, or neutral walk + Go/Rust emitter
├── layered.rs       # final-surface print + global/aggregate decls
├── globals.rs       # pre-print global symbol access recovery
└── pipeline.rs      # thin facade re-exporting layered + globals
```

| Path | Role |
|------|------|
| `layer` | Print profiles + line-mapping type |
| `printer` | C text emission (`PrintProfile::Nir` is the mechanical print used by tests; `Hir` is the output) |
| `presentation_tests` | Tests of `fission-presentation`'s polish that assert on printed C (the polish itself is that crate, ADR 0028) |
| `lang` | `render_final_surface`: prints the presented tree in `options.output_language`. C is the existing printer and must stay byte-identical; other languages share `walk.rs` (explicit break/continue scopes, case fall-through) and may not reorder or duplicate an evaluation. Python (`python.rs`) spells exactness through the `fission_rt` runtime (`python_rt.py`, compiled in; `fission_cli runtime python` writes it) and refuses a function CPython would reject (`RenderSurfaceError::PythonLimit`) |
| `layered` | `render_pseudocode_with_provenance` (the one output surface) + print-time decls/stubs. `prepare_print` is made once per function: the orchestrator shares one `PreparedPrint` between the reported return type and variables (`with_aggregate_names`), the reported globals (`PreparedPrint::globals`) and the printer (`render_final_surface`), so a new reader of a print takes it from there and does not prepare the tree again |
| `globals` | `recover_global_symbol_accesses` (address→name rewrites; an unsymbolized load/store base becomes `DAT_<hex>`) and `address_constants` (constants used as addresses print in hex) |
| `pipeline` | Facade only — prefer importing from `crate::render` |

**Do not rename this module to `hir`.** It owns both print profiles; only the HIR one is an output (ADR 0015).

## Dependency direction

```text
nir (types / builder / normalize / structuring / labels)
        │ consume structured tree + shared sentinels only
        ▼
     render
        layered ──► fission-presentation (polish a clone) ──► printer
        globals ────────► (tree rewrite, then layered/print)
```

- Prefer `crate::render::…`. Compat alias `crate::nir::render` remains temporarily.
- Shared sentinels live in `nir/labels.rs`.
- Boundary scan: `scripts/check/owner_boundaries.sh`

## Rules (do)

1. Clone before presentation polish; never polish the caller's tree.
2. Keep semantic recovery in normalize/structuring.
3. Structural invariants only (def counts, purity, goto/label shape, truthiness).
4. Preserve single evaluation of calls/loads.
5. Focused tests under `layered` / `globals` for every new transform here; presentation passes are tested in `fission-presentation` (tree-only) and `presentation_tests.rs` (printed C).
6. **Measurement-only quality claims** (repo root `AGENTS.md` Core Rule 10): new presentation folds that claim readability improvement need a **measured** real-binary/row baseline and remeasure — not synthetic IR alone. Fixture tests may land mechanical coverage; they do not prove quality.
7. Real-binary verification with `fission_cli decomp` and/or a full FreshBench M1 run ([`docs/BENCHMARK_FRESHBENCH.md`](../../../../docs/BENCHMARK_FRESHBENCH.md)) when the change is a quality claim. There is one surface, so report total or mean distance next to the perfect count.
8. Dead pure-assign elim must use **whole-function** use counts (never subtree-local).
9. Rely on `fission-presentation`'s `invariants.rs` post-pass firewall; on violation polish is rolled back.
10. Tests that pin builder/structuring *shape* use `crate::midend::render_mechanical_preview` (the print before presentation); tests of the output surface use `render_mlil_preview`.

## Rules (don’t)

1. No function/address/binary/corpus special cases.
2. No multi-def alias fold; no multi-use call/load inline.
3. No required widening-cast peel.
4. No semantic oracle / primary benchmark `code` retarget to HIR.
5. No `nir::normalize` / `nir::structuring` imports from render.
6. No nested dead-elim that drops branch defs still live after the if/loop.
7. No inventing presentation transforms from “common O0 shapes” without measured evidence, then labeling the work a quality win.

## Validation

```bash
scripts/check/owner_boundaries.sh
cargo nextest run -p fission-pcode -- layered globals presentation
cargo nextest run -p fission-presentation
cargo nextest run -p fission-pcode
```

Structural firewall codes: `use_without_def`, `call_count_increased`,
`load_count_increased`, `empty_if_shell` (see ADR 0011 §7).

## Global address spelling (lossless, default output)

One scheme, so a reader and a consumer can map every printed address back:

| Address | Use | Printed as |
|---|---|---|
| has a loader symbol | any | the symbol (existing rules) |
| no symbol, inside a mapped section | the whole pointer of a load or store, one scalar type in the function, sharing no byte with another constant access or a declared global (symbol, or the builder's `DAT_`/`tmp_`), not inside a sized symbol and no symbol inside it, a name no symbol has, the address spelled nowhere else in the function | `DAT_<hex>`, lowercase, no padding (the builder's spelling for a RAM varnode), declared at file scope with the access type |
| no symbol, inside a mapped section, `>= 0x10000` | a term of a dereferenced pointer, a pointer cast, a value stored in a pointer variable or returned as a pointer, or an indirect call/jump target | hex literal, whenever the function spells that value; never in `[2^31, 2^32)` or from `2^63`, where hex and decimal literals have different C types |
| anything else | compared, passed, masked, plain arithmetic | unchanged decimal: nothing says it is an address |

No `PTR_`/`FUN_` prefixes: a section's kind does not say what the bytes are, and a function entry already prints under its function name.

The `DAT_` name is spelling, decided at print time (`globals::address_names`, called from `layered::printed_global_decls`): the tree keeps its `Load`/`Deref` through the constant. Presentation, `verify` (which evaluates `printed_hir`), the `variables` list and the Go/Rust emitters see the program they saw without the name; `printed_globals` reports each name with its address. Do not turn these accesses into `Var`s before presentation: a `Var` is not a memory read to the purity queries unless it is in the global set, which is how an earlier version of this rule reordered loads and dropped reads.
