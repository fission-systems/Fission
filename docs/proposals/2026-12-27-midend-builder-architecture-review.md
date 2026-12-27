# Midend & Builder Architecture Review: Execution Boundaries, Flat IR, and Presentation Contracts

Status: **design proposal (static review only); no production code changes.**  
Baseline commit: `76d72ef9d` (`main`, after PR #3154).  
Related: [ADR 0006](../adr/0006-decompiler-quality-change-gate.md),
[ADR 0008](../adr/0008-nir-substrate-and-owner-boundaries.md),
[ADR 0011](../adr/0011-hir-presentation-contract.md),
[ADR 0012](../adr/0012-midend-rename-and-crate-extraction.md),
[ADR 0015](../adr/0015-single-output-surface.md),
[ADR 0021](../adr/0021-dir-is-a-verification-tool.md),
[ADR 0028](../adr/0028-presentation-crate-extraction.md),
[ADR 0035](../adr/0035-ssa-analyses-crate-extraction.md),
[ADR 0038](../adr/0038-one-structurer-architecture.md).

## Summary

Fission has already separated Normalize, SSA, Structuring, and Presentation into
independent crates, but the runtime execution pipeline still centers on a single
mutable `PreviewBuilder` that couples analysis, recovery, materialization,
structuring, naming, and telemetry.

Before adding new structuring algorithms or readability rewrites, the higher-
leverage architectural work is to:

1. Decouple `PreviewBuilder`'s state, lifetimes, and per-thread side channels.
2. Replace name-keyed provenance tracking with stable binding/storage/origin IDs.
3. Unify `materialize/` around a shared Materialization Plan backed by SSA
   def-use, dominance, liveness, storage identity, and effect facts.
4. Establish a canonical flat IR boundary (reusing `fission-midend-prehir`) so
   structuring executes cleanly after Builder rather than inside it.
5. Rebalance semantic rewrites out of `fission-presentation` and upgrade its
   structural firewall from count-based checks to effect-aware, per-pass
   isolation.
6. Separate the three distinct meanings of "flattening" and introduce
   region-local state-machine lowering for target languages without arbitrary
   `goto`.

This proposal is based purely on static inspection of `76d72ef9d` and the
repository's architecture documentation. No benchmarks or `verify` sweeps were
executed for this review. **FreshBench: not measured, no M2 corpus frozen yet.**

---

## 1. Logical Architecture vs. Actual Execution Order

Crate extraction describes a clean staged pipeline:

```text
Lifted P-code
  -> PreviewBuilder (SSA/def-use, expr lowering, ABI/call, materialize, stack/mem, types)
  -> Flat PreHIR (fission-midend-prehir)
  -> Normalize (fission-midend-normalize)
  -> Structuring (Collapse / DREAM / SESE / SAILR / FCS; PreviewBuilder as StructuringHost)
  -> Post-structuring cleanup -> HirFunction
  -> Presentation (fission-presentation: clone, rewrite, structural firewall)
  -> Language lowering / Printer (C, Rust, Go, ...)
```

Tracing the actual call path at `76d72ef9d` shows that structuring already runs
*inside* `PreviewBuilder::build_hir()`, and the standalone structuring pipeline
invoked later by `orchestrate.rs` is a no-op placeholder:

```text
orchestrate.rs
 ├─ builder.build_hir()                       (builder/join_web.rs:2063)
 │   └─ build_hir_pass_with_checkpoint()      (builder/mod.rs:935)
 │       ├─ run_incremental_heritage()
 │       ├─ prepare_checked_ssa_emission()
 │       ├─ plan_composed_reads()
 │       └─ build_hir_after_prelude()         (builder/mod.rs:992)
 │           ├─ prepare_join_web_emission()
 │           ├─ plan_exact_call_argument_merges()
 │           └─ lower_body_keeping_call_argument_promises()
 │               └─ lower_function_body()     (builder/mod.rs:772)
 │                   └─ build_multiblock_body() (structuring/driver/mod.rs:99)
 │                       └─ CollapseDriver::run(self) (structuring/driver/mod.rs:100)
 ├─ normalize_hir_function_with_context_and_facts()   (orchestrate.rs:532)
 ├─ let prehir = hir.clone()                  (orchestrate.rs:568)
 ├─ run_structuring_pipeline_with_facts()     (orchestrate.rs:571 -> PostStructuringCleanupPass, no-op)
 ├─ post-layout cleanup & finalize_post_layout_body_with()
 ├─ prehir_stmts_to_hir_stmts()               (orchestrate.rs:719)
 ├─ let hir_function = hir.clone()            (orchestrate.rs:755)
 └─ render/layered/mod.rs:121 -> apply_hir_presentation_with_globals()
```

Two notable consequences:

- `crates/fission-pcode/src/midend/structuring/passes/pipeline.rs:25-35`
  explicitly documents `PostStructuringCleanupPass` as a no-op placeholder
  because structuring is still embedded in `PreviewBuilder::build_hir()`.
- `let prehir = hir.clone()` at `orchestrate.rs:568` is captured *after*
  structuring (inside `build_hir()`) and *after* `normalize_hir_function_with_context_and_facts()`
  (`orchestrate.rs:532`), right before the no-op structuring shim.

Crate-level separation has landed; execution-stage separation has not.

---

## 2. Builder: Primary Refactoring Target

At `76d72ef9d`, `crates/fission-pcode/src/midend/builder/` contains **113
non-test `.rs` files** (excluding paths containing `test`, keeping inline
`#[cfg(test)]` modules), totaling **3,329,499 bytes** (3.33 MB decimal / 3.18 MiB).

Top 10 files by size at `76d72ef9d`:

| File (under `crates/fission-pcode/src/midend/builder/`) | Bytes | KB (decimal) | KiB |
|---|---:|---:|---:|
| `ssa_emission.rs` | 179,012 | 179.0 | 174.8 |
| `entry_analysis.rs` | 157,594 | 157.6 | 153.9 |
| `type_hints.rs` | 141,620 | 141.6 | 138.3 |
| `join_web.rs` | 100,058 | 100.1 | 97.7 |
| `materialize/mod.rs` | 96,017 | 96.0 | 93.8 |
| `mod.rs` (2,199 lines) | 91,111 | 91.1 | 89.0 |
| `control/terminator/switch_recovery.rs` | 88,926 | 88.9 | 86.8 |
| `expr/lower_expr.rs` | 86,743 | 86.7 | 84.7 |
| `expr/value_recovery.rs` | 83,841 | 83.8 | 81.9 |
| `ssa_composed_reads.rs` | 82,451 | 82.5 | 80.5 |

`builder/` is no longer a simple IR converter; it operates as a standalone
compiler subsystem.

### Problem A: `PreviewBuilder` as a God Object

`crates/fission-pcode/src/midend/builder/state.rs` (604 lines) holds state with
different lifetimes, mutability, and invariants inside a single mutable struct:

| State group | Ideal owner |
|---|---|
| P-code and SSA | Analysis Context |
| Dominator, CFG, SCC | CFG Analysis |
| Register aliases | Value Recovery |
| Stack slots and frame layout | Storage Recovery |
| Call arguments and returns | ABI Recovery |
| Materialized varnodes | Materialization |
| Linear body cache / structuring fork state | Structuring Context |
| Variable names | Presentation / Symbol Context |
| Telemetry and work budgets | Pipeline Context |

Structuring and join-web rebuilding clone `PreviewBuilder` to run exploratory
candidate lowerings and then merge or discard state. As fields accumulate,
maintaining exact isolation and rollback across clones becomes increasingly
fragile.

### Problem B: `materialize/` Complexity

`crates/fission-pcode/src/midend/builder/materialize/` has grown to **52
non-test `.rs` files** covering:

- Cross-block value recovery (`cross_block/`)
- Loop-carried bindings (`loop_carried/`)
- Register joins (`register_join.rs`)
- Missing merge/predecessor proofs (`missing_merge_proofs.rs`, `missing_pred_proofs.rs`)
- Partial GPR handling (`partial_gpr.rs`)
- Replacement planning (`replacement_plan.rs`)
- Consumer and stability classification (`same_block/consumer_classifiers.rs`, `stability_classifiers.rs`)
- Stack home recovery (`stack_home.rs`)

Each capability is well-motivated, but splitting them across independent
recovery paths risks repeatedly recomputing value definitions, uses, storage
locations, and liveness with subtly diverging rules. Rather than adding further
local patterns, `materialize/` should derive one shared **Materialization Plan**
from common SSA def-use, dominance, liveness, storage identity, and effect facts,
and then apply that plan in a single emission phase.

### Problem C: Name-Keyed Identity and Per-Thread Side Channels

`REGISTER_ORIGINS` (`builder/mod.rs:65`) is a thread-local side channel keyed
by variable *name*:

```rust
thread_local! {
    static REGISTER_ORIGINS: std::cell::RefCell<HashMap<String, (u64, u32)>> =
        std::cell::RefCell::new(HashMap::default());
}
```

As documented at `builder/mod.rs:52-63`, this avoids adding a field to
`PreHirBinding` (constructed across many call sites), but couples provenance to
string names and requires explicit `snapshot_register_origins`,
`take_register_origins`, `with_isolated_register_origins`, and
`with_discarded_register_origins` guards around every exploratory fork.

`build_hir()` (`builder/join_web.rs:2088-2095, 2133-2135, 2295-2297`) must also
snapshot and restore **two additional per-thread channels** on rollback:

- `fission_midend_core::operand_metatypes` (`snapshot_operand_metatype_names`)
- `fission_midend_core::wave_stats` (`snapshot_normalize_wave_stats` / `set_normalize_wave_stats`)

Long-term target model: give bindings stable semantic IDs and keep names as
late metadata:

```rust
struct Binding {
    id: BindingId,
    ty: TypeId,
    storage: StorageId,
    origin: OriginId,
}
```

With identity carried by IDs, renaming cannot break provenance or type recovery,
and rollback becomes a value-level property of immutable analysis contexts
rather than manual thread-local save/restore logic.

---

## 3. Separating the Three Kinds of Flattening

The codebase currently mixes three unrelated concepts under "flatten":

| Concept | Location | Purpose |
|---|---|---|
| Flat PreHIR | `crates/fission-midend-prehir/` | Pre-/post-structuring analysis IR |
| Linear fallback | `crates/fission-midend-structuring/src/linear_multiblock.rs` | Block-linear emission when structuring declines or exhausts budget |
| State-machine flatten | `crates/fission-pcode/src/render/lang/flatten.rs` | Target-language CFG legalization (e.g., Rust lacks `goto`, Go forbids jumps into blocks) |

For `render/lang/flatten.rs`, the current total fallback converts the entire
function body into a state-variable dispatcher when any single `goto` cannot be
expressed directly in the target language. That guarantees soundness, but lets a
local control-flow edge destroy the readability of an otherwise structured
function.

Recommended lowering ladder:

1. Keep direct structured representation.
2. Eliminate local `goto`s and perform scoped lowering.
3. Convert only the offending region into a **region-local** state machine.
4. Fall back to a whole-function state machine only when regional lowering is
   not feasible.

For C decompilation quality, however, PreHIR and linear lowering take priority
over language-specific flattening.

---

## 4. Presentation Acting as a Second Midend

`crates/fission-presentation/src/lib.rs:112-123` runs a fixed-point loop for up
to **16 rounds** (`for _ in 0..16`) over the `HirFunction` tree. Several of
these rewrites alter control flow or value flow rather than purely polishing
readability:

| Rewrite | Current owner | Recommended owner |
|---|---|---|
| `goto` -> `if`/`else` | Presentation | Structuring |
| `goto` -> `while` | Presentation | Structuring |
| `if`-chain / decision-tree -> `switch` | Presentation | Structuring / Semantic recovery |
| Alias propagation | Presentation | Normalize |
| Dead assignment elimination | Presentation | Normalize |
| Expression inlining | Presentation | Conditional (effect-preserving only) |
| Cast simplification | Presentation | Normalize / expression selection |
| Semantic naming | Presentation | Presentation |
| Positional naming | Presentation | Presentation |

### Structural Firewall Limits

`crates/fission-presentation/src/invariants.rs` currently checks 5 structural
properties:

| Check | Status |
|---|---|
| Call count increased (`call_count_increased`) | Checked |
| Load count increased (`load_count_increased`) | Checked |
| New undefined local (`use_without_def`) | Checked |
| New empty `if` shell (`empty_if_shell`) | Checked |
| Dangling `goto` (`dangling_goto`) | Checked |
| Call evaluation order equivalence | Not checked |
| Per-path memory effect equivalence | Not checked |
| Definite assignment verification | Not checked |
| Store effect equivalence | Not checked |

Non-increasing call/load counts do not imply semantic equivalence: reordering
side effects or dropping a call on a single path can still pass count-based
checks. In addition, `apply_hir_presentation_with_globals`
(`crates/fission-presentation/src/lib.rs:84-108`) validates only at the end and
restores the entire pre-polish tree on any violation. Per-pass validation,
failure attribution, and rollback would avoid discarding unrelated valid
transforms and make regression rates measurable.

---

## 5. Proposed Target Architecture

This design preserves Fission's existing structuring engines — including the
ADR 0038 FCS architecture (`View -> Partition -> Plan -> Emit -> Check`) — and
reuses `fission-midend-prehir` instead of introducing another IR:

```text
P-code IR
  |
  v
Analysis Substrate (shared, immutable facts + explicit invalidation)
  [SSA | CFG | Def-use | Liveness | Effects | Type facts]
  |
  v
Builder (clean lowering only)
  [Value Recovery | Storage Recovery | ABI Recovery | Materialization Plan]
  |
  v
Canonical Flat IR (PreHIR: BasicBlock, Terminator, BindingId, OriginId, explicit def-use & effects)
  |
  v
Semantic Normalize (value/type recovery, redundancy elimination)
  |
  v
Existing Structuring Engines (algorithm preserved; host boundary decoupled from PreviewBuilder)
  |
  v
Semantic HIR (independently verifiable structured IR)
  |
  v
Presentation IR / View (naming, expression selection, idioms, layout; per-pass check & rollback)
  |
  v
Target Language Lowering (language legalization, region-local flattening)
  [C | Rust | Go | ...]
```

### Alignment with ADR 0038 (FCS)

ADR 0038 defines a single structurer over a `View` boundary with an independent
`Check` stage. Today, FCS still borrows `PreviewBuilder` through
`StructuringHost` and relies on cloned builders plus isolated thread-local
channels for trial lowering. Separating Builder from Structuring (BA-04/BA-05)
lets FCS and the remaining drivers consume a complete, immutable block-level
PreHIR graph directly, removing the need to clone `PreviewBuilder`.

---

## 6. Phased Refactoring Roadmap

| ID | Work item | Priority | Notes |
|---|---|---|---|
| **BA-00** | Per-stage IR snapshot & baseline capture | P0 | Snapshot Builder output, Normalize, Structuring, Presentation separately; establish `verify` + stage metrics baseline |
| **BA-01** | Decompose `PreviewBuilder` state & ownership | P0 | Split `builder/state.rs` into Analysis, CFG, Storage, ABI, Materialization, Structuring, Symbol, and Pipeline contexts |
| **BA-02** | Stable `BindingId` / `StorageId` / `OriginId` | P0 | Eliminate `REGISTER_ORIGINS` and name-keyed provenance; remove manual thread-local rollback snapshots |
| **BA-03** | Unified Materialization Plan | P0 | Derive one plan over SSA def-use, dominance, liveness, storage identity, and effects across `materialize/` |
| **BA-04** | Canonical Flat IR contract | P0 | Reuse `fission-midend-prehir` so Builder emits a complete block-level IR with explicit terminators, bindings, and effects |
| **BA-05** | Standalone Structuring execution stage | P1 | Move `CollapseDriver` / FCS invocation out of `PreviewBuilder::build_hir()` into `orchestrate.rs` behind the real structuring pass |
| **BA-06** | Rebalance Normalize vs. Presentation | P1 | Move CFG/value rewrites (`goto` recovery, `switch` recovery, alias prop, dead assign) to Structuring/Normalize |
| **BA-07** | Effect-aware Presentation firewall | P1 | Check call order, per-path memory/store effects, and definite assignment; add per-pass isolation and rollback telemetry |
| **BA-08** | Region-local state-machine flattening | P2 | Legalize only offending regions in `render/lang/flatten.rs` before falling back to whole-function dispatch |
| **BA-09** | Per-language expression selection & cost model | P2 | Target-specific idiom/layout selection strictly downstream of semantic HIR |

### Per-Stage Verification Metrics

Rather than judging changes solely by final C GED, track each stage separately
using `verify` and FreshBench (once an M2 corpus is frozen):

| Stage | Key metrics |
|---|---|
| Builder | Undefined values, wrong bindings, ABI recovery accuracy |
| Flat IR | Def-use integrity, effect preservation, semantic equivalence |
| Structuring | Semantic equivalence, CFG preservation, `goto` count |
| Presentation | Mean GED, redundant variables, cast count, rollback rate |
| Printer | Recompile success rate, runtime equivalence |
| Overall | CPU time, peak memory, allocation count |

---

## 7. Subsystem Assessment

| Subsystem | Assessment | Recommended direction |
|---|---|---|
| SSA (`fission-midend-ssa`) | Sound | Keep and strengthen shared analyses |
| Builder (`fission-pcode/.../builder`) | Needs major re-scoping | Separate state, analysis, recovery, plan, and emit |
| PreHIR (`fission-midend-prehir`) | Stage contract incomplete | Establish canonical flat IR boundary |
| Structuring (`fission-midend-structuring` / FCS) | Strong algorithm set | Preserve algorithms; decouple execution boundary |
| Normalize (`fission-midend-normalize`) | Overlapping ownership | Focus on semantic normalization |
| Presentation (`fission-presentation`) | Over-scoped | Shrink toward readability/view; strengthen firewall |
| Language flatten (`render/lang/flatten.rs`) | Whole-function fallback | Add region-local lowering ladder |

---

## 8. Non-Goals & Evidence Limits

- **No new structuring algorithm** is proposed here; ADR 0038 remains the owner
  for structuring convergence.
- **No production code** is changed by this proposal; each BA-* item requires
  its own scoped PR, tests, and (where quality-facing) a
  `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` record per ADR 0006.
- **Static review only**: root-cause attribution of current decompilation quality
  gaps, rollback frequencies, and runtime/memory deltas have not been measured
  yet. BA-00 exists to collect that baseline before structural refactors begin.
- **FreshBench**: not measured, no M2 corpus frozen yet.
