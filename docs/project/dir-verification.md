# Historical DIR/HIR verification experiments

[Project index](https://github.com/fission-systems/Fission/blob/main/PROJECT.md) · Historical working log (July 2026); these entries describe the state at their recorded dates.

- **New crate `fission-dir`: DIR/HIR differential structuring verifier,
  Phase 1 landed, 2026-07-22.** User's direction: structuring
  (`crates/fission-pcode/src/midend/structuring/`) is purely heuristic
  CFG→AST reconstruction with nothing checking that the *structured*
  output still computes what the *unstructured* input did — the exact gap
  behind the AArch64 if/else-collapse bug found earlier this session (only
  caught by manual Ghidra diffing). User explicitly reframed "verify HIR"
  as splitting NIR's output into two siblings — **HIR** (today's
  structured output) and **DIR** ("동적으로 일치한 IR", dynamically-verified
  IR) — and asked for a new crate with `fission-emulator`/`fission-solver`
  wired in aggressively from the start so the emulator, solver, and this
  verifier can all keep advancing together.
  - **Key simplification found during design**: DIR is not a new IR type.
    `run_structuring_pipeline(func: &mut HirFunction, ..)`
    (`crates/fission-pcode/src/midend/structuring/passes/pipeline.rs:75`)
    mutates `HirFunction.body: Vec<HirStmt>` in place, and `HirStmt`
    already has `Goto`/`Label`/`Break`/`Continue` variants for exactly the
    pre-structuring flattened form (builder emits p-code→HIR using them
    directly, per `midend/builder/AGENTS.md`). So DIR = a clone of `body`
    taken immediately before structuring runs; HIR = the same clone taken
    immediately after. Same Rust type, same variable namespace
    (`HirFunction::params`/`locals`) — one shared interpreter, fed the
    same concrete arguments, can evaluate both and diff results with
    **zero ABI/register modeling and no real machine execution needed** to
    catch structuring bugs specifically. Real-execution/solver validation
    (the part that actually needs the emulator/solver) is scoped as
    Phase 2, since it targets a different bug class (builder/normalize
    lifting bugs, since DIR/HIR are both downstream of that stage and
    would agree with each other even if both were wrong relative to real
    execution).
  - **Capture hook** (`crates/fission-pcode/src/midend/orchestrate.rs`):
    added `take_last_dir_snapshot()` / `store_last_dir_snapshot()`,
    mirroring the pre-existing `take_last_layered_pseudocode()` thread-local
    side-channel pattern exactly (same file already does this for
    dual-layer NIR/HIR text and register-origin extraction) — a clone of
    `hir.body` stashed right before `run_structuring_pipeline` runs, read
    back by an external caller after the normal decompile call returns.
    Pure observation, zero change to what structuring computes — confirmed
    by `golden_corpus_check.py check` staying byte-identical (160/160
    functions, determinism holds) after the change. Re-exported through
    `fission-pcode`'s and (transitively) `fission-decompiler`'s public
    surface.
  - **`crates/fission-dir` crate** (new): `interp.rs` — a real
    tree-walking `HirStmt`/`HirExpr` interpreter (`Var`/`Const`/`Cast`/
    `Unary`/`Binary`/`Select` expressions; `Assign`/`Block`/`Switch`/`If`/
    `While`/`DoWhile`/`For`/`Label`/`Goto`/`Return`/`Break`/`Continue`
    statements, including a real goto/label resolution mechanism —
    `exec_block` searches its own statement list for a target `Label` and
    moves an index cursor there, bubbling an unresolved `Goto` up to the
    enclosing block otherwise). Deliberately out of scope for Phase 1 (bails
    with `Err`, never silently wrong): `Load`/`Store`/`Deref`/`Index`/
    `FieldAccess`/`Call`/`AggregateCopy` — no memory model yet, so
    verification is scoped to pure/arithmetic functions. `diff.rs` — the
    differential harness (`diff_dir_hir`, `default_samples`) that runs
    both snapshots through the interpreter over a boundary-heavy set of
    concrete integer tuples and reports `Equivalent`/`Diverged`/
    `Unsupported`, treating a same-input error on *both* sides as
    inconclusive (shared UB, e.g. div-by-zero) but an error on only one
    side as a reportable asymmetry.
  - Validated with real, evaluated-result tests (not just "it compiles"):
    a hand-built `max(a,b)` pair — HIR as a structured `If`, DIR as the
    flattened goto/label form a p-code `CBranch` would naturally produce
    — proven `Equivalent` across `default_samples(2)`; a deliberately
    buggy DIR (`return a;` unconditionally) proven caught as `Diverged`
    with the exact reproducing input, not just "equivalent" trivially
    always passing; a `while`-loop accumulator (`sum(n)`) test proving
    `Assign`/loop-carried state interpret correctly. 3/3 new tests pass,
    full `cargo build --workspace` clean, `golden_corpus_check.py check`
    clean.
  - **Not yet done**: no real-corpus end-to-end run yet (hooking
    `take_last_dir_snapshot` up to an actual `decompile_with_rust_sleigh`
    call on a real compiled binary and running `diff_dir_hir` on the
    result) — everything validated so far is hand-built fixtures. That's
    the immediate next step before this tool can report real findings.
    Phase 2 (solver-backed equivalence proof instead of sampling,
    real-execution fidelity check for DIR itself via the emulator) is
    unstarted; `fission-emulator`/`fission-solver` are wired into
    `fission-dir`'s `Cargo.toml` but not yet imported by any code.
- **`fission-dir`: `Dir`/`Hir` promoted to real newtypes, first real-binary
  end-to-end pass, 2 real interpreter gaps found and fixed, 2026-07-22.**
  - **Newtype refinement** (user's own suggestion): `Dir(Vec<HirStmt>)`/
    `Hir(Vec<HirStmt>)` added in `crates/fission-midend-core/src/ir/hir.rs`,
    right next to `HirStmt`. Deliberately still a thin wrapper over the
    existing grammar, not a parallel AST (DIR and HIR are provably the same
    grammar -- structuring only rewrites control flow) -- but now an
    accidental argument swap in `diff_dir_hir(dir, hir, ...)` is a compile
    error instead of two same-shaped `Vec<HirStmt>` silently type-checking
    while being logically backwards. `take_last_dir_snapshot` returns `Dir`;
    added the missing counterpart `take_last_hir_function_snapshot()`
    (returns the full, fully-finalized `HirFunction` -- body *and*
    `params`/`locals`, captured right after `eliminate_redundant_var_assigns`
    runs, same thread-local side-channel pattern) since nothing previously
    exposed the raw post-structuring AST at all (only rendered text via
    `take_last_layered_pseudocode`).
  - **First real end-to-end run** (`crates/fission-dir/tests/
    real_binary_end_to_end.rs`, fixture `testdata/max2.elf` /
    `testdata/src_max2.c` -- a tiny real `-O0` static x86-64 binary built
    for this test via `zig cc`, deliberately *not* hand-built p-code, so
    stack-spilled args/locals actually exercise Fission's stack-slot
    promotion, not just clean synthetic Vars) through the real public
    `decompile_with_rust_sleigh` entrypoint `fission_cli` itself uses.
  - **Two real interpreter gaps found this way, neither visible from the
    hand-built Phase 1 unit tests**:
    1. Real x86 comparisons almost never survive to this HIR snapshot as a
       plain `HirBinaryOp` comparison -- they go through SLEIGH's flag-
       recovery machinery (`of = __sborrow(a,b); sf = ...; zf = ...; if
       (zf || xVar) ...`), which HIR represents as `HirExpr::Call` to one
       of a small, fixed set of pure intrinsic names
       (`fission_pcode::midend::support::expr_util::is_pure_intrinsic_call`:
       `__carry`/`__scarry`/`__sborrow`/`__popcount`). Without recognizing
       these specifically, Phase 1 couldn't verify almost any real x86
       function with a comparison in it. Fixed by adding exactly these four
       as interpreter builtins (`eval_builtin_call` in
       `crates/fission-dir/src/interp.rs`) — carry/scarry/sborrow computed
       via `i128`/`u128` arithmetic against the true signed/unsigned range
       for the operand's declared bit width (sidesteps bitwise sign-trick
       edge cases entirely), popcount via `count_ones`. Any *other* `Call`
       target still bails — a small whitelist of provably pure intrinsics,
       not general interprocedural support.
    2. `HirFunction::locals` doesn't necessarily list every name the body
       assigns — the real fixture assigns `local_4` (likely a
       `NirBindingOrigin::ReturnScaffold`-style slot) in both `if` arms with
       no matching `NirBinding` declaration anywhere. Fixed by having
       `Assign` infer-and-register a fresh variable's type from its RHS the
       first time it's assigned, instead of requiring every assignment
       target to be pre-declared.
  - **Serendipitous finding, not caught by this tool's own diff (caught by
    reading the panic output before the two fixes above), recorded but not
    investigated further**: the real fixture's printed HIR contains
    `return (zf || xVar11) ? uVar16 : uVar13;` where `uVar13`/`uVar16` are
    each assigned in only one arm of a preceding `if`/`else` — and the
    printer's own `render::presentation::invariants` self-check flags
    exactly this pair as "became used-without-def after presentation" and
    rolls back one polish transform, yet the tree it falls back to still
    has the same shape. **After the fixes above, `diff_dir_hir` proved DIR
    and HIR agree on this exact function across all of `default_samples`**
    — so whatever this is, it does not (on this evidence) change the
    function's behavior; the redundant `(zf || xVar11)` condition
    provably always re-selects the same branch that was actually taken, so
    neither variable is ever read on the branch where it's unset. Reads as
    a real C-soundness/readability concern in the presentation layer (a
    human reading this code has no way to know it's safe) rather than a
    behavior-changing bug — flagged for a human look, not chased further
    here.
  - Validated: `fission-dir --lib` + `--tests` 4/4 (3 hand-built fixture
    tests + the new real-binary test), full `cargo build --workspace`
    clean, `golden_corpus_check.py check` clean (160/160, determinism
    holds) confirming the `take_last_hir_function_snapshot` hook is equally
    zero-behavior-change.
- **DIR promoted to a genuinely independent IR (not `HirStmt` reused under
  a different name) -- a real, workspace-wide type split, 2026-07-22.**
  User's explicit correction after the newtype-over-`Vec<HirStmt>` design
  above: DIR must be its own type, produced by `fission-pcode`'s actual
  production pipeline (builder emits it natively; structuring performs a
  real `DirFunction -> HirFunction` conversion), not something `fission-dir`
  privately lowers from someone else's type. Chosen deliberately over the
  smaller alternative (an independent type defined only inside
  `fission-dir`, converted from a captured `HirStmt` snapshot) once sizing
  showed the real fix was tractable via a scripted, compiler-verified
  rename rather than hand-rewriting builder's internals.
  - **Scope, measured before starting**: a grep for `HirStmt`/`HirExpr`
    returned 16,513 occurrences across 176 files (70 in
    `fission-midend-normalize`, 60 in `fission-pcode`, 27 in
    `fission-midend-structuring`, 15 in `fission-midend-core`, 4 in
    `fission-dir`) — because builder, all of normalize, and all of
    structuring (both the `fission-midend-structuring` facade crate and
    `fission-pcode`'s own `midend/structuring/`) read and incrementally
    rewrite one shared tree across dozens of passes. Only `render`/printer
    and anything consuming a finished decompile is genuinely HIR.
  - **Mechanism**: `DirStmt`/`DirExpr`/`DirLValue`/`DirBinaryOp`/
    `DirUnaryOp`/`DirSwitchCase`/`DirFunction`/`DirBinding` defined as
    genuinely separate enums/structs in
    `crates/fission-midend-core/src/ir/{hir,procedure}.rs` — hand-written,
    not macro-generated from `Hir*`, deliberately (independence is the
    point; see the new module doc on `DirStmt`). `NirBinding`'s
    `initializer: Option<HirExpr>` field meant `NirBinding` itself needed a
    `DirBinding` counterpart too (`initializer: Option<DirExpr>`) — not
    purely shared metadata as first assumed; `NirType`/`NirBindingOrigin`
    *are* genuinely shared (no embedded AST). A real conversion function,
    `dir_stmts_to_hir_stmts` (plus the reverse, `hir_stmts_to_dir_stmts`,
    needed once for a structuring-side stats pass re-run on a finished
    tree), does the structural 1:1 walk. `DirFunction::into_hir_function`
    carries ABI/param/local metadata across unchanged, converting only
    `body`. The rename itself was executed as `sed`/`perl` whole-crate
    passes (`fission-midend-normalize`, `fission-midend-structuring`,
    `fission-pcode`'s `builder`/`structuring`/`support`/`pass` dirs), not
    hand-editing — the compiler then found every remaining mismatch, which
    is what made a 176-file change tractable in one session.
  - **Real boundary landed in `orchestrate.rs`**: `store_last_dir_snapshot`
    now captures a full `DirFunction` clone right before
    `run_structuring_pipeline` runs; immediately after that plus
    `eliminate_redundant_var_assigns` finish, `hir` is rebound via
    `hir.into_hir_function(dir_stmts_to_hir_stmts(hir.body.clone()))` --
    an explicit, real type conversion at the exact point the DIR/HIR
    boundary already existed in the pipeline, not a redesign of what
    structuring computes. `take_last_dir_snapshot`/
    `take_last_hir_function_snapshot` now return the real
    `DirFunction`/`HirFunction` types directly.
  - **Non-obvious fallout, each found by the compiler rather than
    inspection**: (1) `fission-midend-core`'s `util`/`action_pipeline`/`vsa`
    modules are "pure HIR helpers shared by normalize/structuring/builder"
    per their own doc comment, but `render` also calls some of them
    (`expr_type`) — `action_pipeline`/`vsa` had zero render callers (safe
    to rename outright), `util` needed a parallel `util_dir` module
    (same function names, `Dir*`-typed) instead, since render genuinely
    needs the `Hir*`-typed originals. (2) `fission-pcode` has its own
    *second*, independent copy of `expr_type`/`is_pure_intrinsic_call`/etc.
    in `midend/support/expr_util.rs` (not the same as midend-core's `util`)
    — this is the file that already defined the canonical
    `__carry`/`__scarry`/`__sborrow`/`__popcount` intrinsic list `fission-dir`
    reused earlier — it's genuinely builder-only, so renaming it outright
    was correct, but `render/mod.rs`'s own `expr_type` import (via
    `crate::midend::expr_type`) turned out to resolve to *this* file all
    along, not midend-core's, so render needed its own tiny local
    `expr_type` added directly. (3) `builder/type_hints.rs` (`apply_preview_type_hints`)
    lives under `builder/` by historical location but is only ever called
    *after* structuring finishes, on the real `HirFunction` — reverted to
    Hir-typed specifically, both in `type_hints.rs` and its
    `builder/mod.rs` wrapper, plus the matching `#[cfg(test)]` helper.
    Builder also calls the real printer (`print_expr`) at ~14 call sites to
    embed rendered text into diagnostics/evidence fields (not into the
    AST) — added `print_dir_expr` (converts via `dir_expr_to_hir_expr`,
    reusing the real printer rather than duplicating it) and swapped every
    Dir-side call site to it.
  - **`fission-dir` itself**: `interp.rs` rewritten around one
    `define_interp!` macro instantiated twice (`dir::interpret`/
    `hir::interpret`) instead of two hand-written copies or a shared
    generic/trait — deliberate: the whole point of this crate is
    comparing DIR vs. HIR execution, so if the two interpreters' *logic*
    could silently drift apart, that would corrupt the comparison itself.
    `diff_dir_hir` now takes `&DirFunction`/`&HirFunction` directly
    (dropped the old `Dir`/`Hir` newtypes entirely) — each side's own
    `params`/`locals` travel with it, so `diff_dir_hir` no longer needs
    them as separate arguments. Added `dir_assign_and_while_loop_interpreted_correctly`,
    a DIR-side mirror of the existing HIR while-loop test, specifically to
    prove the macro's two instantiations aren't accidentally different.
  - Validated: `fission-pcode --lib` + `--tests` 927/927 (zero regressions
    from the entire rename), `fission-midend-normalize` 270/270,
    `fission-midend-structuring` 99/99, `fission-dir` 5/5 (including the
    real `max2.elf` end-to-end test, now exercising genuinely independent
    `DirFunction`/`HirFunction` instead of two clones of one type), full
    `cargo build --workspace` clean, `golden_corpus_check.py check` clean
    (160/160, byte-identical, determinism holds — the load-bearing proof
    that a 176-file type-identity rename plus one real conversion function
    changed zero decompiler output), `cargo nextest run --workspace`
    2157/2164 passed — the same 7 pre-existing, already-documented
    failures (unrelated memcpy/`.text`-overrun bug), zero new regressions.
- **`fission-dir` crate deleted, 2026-07-22.** After the type-independence
  split above landed, the user realized `fission-dir` (the naming
  suggested an isolated crate) was never actually where isolation
  happened — `DirStmt`/`DirExpr`/etc. live in `fission-midend-core` (the
  shared substrate nearly everything depends on) precisely because
  builder/normalize/structuring needed to construct/consume them directly;
  `fission-dir` was always a downstream-only consumer (depended on
  `fission-pcode`/`fission-decompiler`/`fission-emulator`/`fission-solver`,
  nothing depended on it). Deleting it doesn't touch the dependency
  direction that actually mattered — no core crate ever depended on
  `fission-dir` — but it does remove the interpreter/differential-
  verification tooling itself (Phase 1: `interp.rs`'s macro-generated
  `dir::interpret`/`hir::interpret`, `diff.rs`'s `diff_dir_hir`, the real
  `max2.elf` end-to-end test) and the roadmap's Phase 2 (solver-backed
  equivalence proof, emulator-backed DIR fidelity check).
  - Explicitly kept: the `DirStmt`/`HirStmt` type-independence split
    itself (commit `08361455`) — the user confirmed only the crate should
    go, not the type-identity refactor, since it has independent value
    (real, compiler-verified separation between pre- and post-structuring
    data) regardless of whether anything outside the core pipeline
    consumes it.
  - Removed: `crates/fission-dir/` entirely, its workspace member entry.
    Fixed two now-dangling doc-comment references to `fission-dir`/
    `fission_dir::diff::diff_dir_hir` (in `fission-midend-core/src/ir/
    hir.rs` and `fission-pcode/src/midend/orchestrate.rs`) — nothing else
    in the workspace ever referenced the crate (confirmed via grep before
    deleting). Also fixed a stale doc reference to a
    `dir_function_to_hir_function` function name that was never actually
    implemented under that name (the real one is `dir_stmts_to_hir_stmts`)
    while touching that comment.
  - The `take_last_dir_snapshot`/`take_last_hir_function_snapshot` hooks
    in `orchestrate.rs` are left in place (still real, still zero-
    behavior-change observational side channels) even though nothing
    currently reads them — cheap to keep, and exactly what a future
    verifier (this crate's replacement, or a differently-scoped one)
    would need again.
  - Validated: `cargo build --workspace` clean, `golden_corpus_check.py
    check` clean (160/160, determinism holds).
- **New crate `fission-midend-dir`: split DIR out of `fission-midend-core`,
  2026-07-22.** User's follow-up concern after the `fission-dir` deletion:
  `fission-midend-core` (the shared substrate nearly everything depends
  on) was carrying *both* `Dir*` and `Hir*` IR families plus
  `action_pipeline`/`vsa` (confirmed, while doing this split, to have zero
  HIR-side callers) — meaning `fission-decompiler`/`fission-cli`, which
  only ever touch the final `HirFunction`, were compiling in `DirStmt` and
  the whole DIR-only pass framework for nothing every time they pulled in
  `fission-midend-core`.
  - **What moved** to the new crate (depends on `fission-midend-core`, not
    the reverse — avoids a cycle since the DIR→HIR conversion functions
    need to see both `Dir*` and `Hir*`, and only this direction allows
    that): `DirStmt`/`DirExpr`/`DirLValue`/`DirBinaryOp`/`DirUnaryOp`/
    `DirSwitchCase`/`DirFunction`/`DirBinding` type definitions (moved via
    `git mv` + precise line-range extraction from `hir.rs`/`procedure.rs`,
    not re-derived), the whole `action_pipeline` and `vsa` modules
    (confirmed zero render/HIR-side callers before moving), and
    `util_dir` (renamed to plain `util` inside its new home, since there's
    no longer an ambiguity to disambiguate against locally). The real
    `dir_stmts_to_hir_stmts`/`hir_stmts_to_dir_stmts` conversion functions
    moved here too, since this crate is the one place that can legitimately
    see both type families.
  - **What stayed** in `fission-midend-core`: `HirStmt`/`HirExpr`/etc,
    `NirType`/`NirBinding`/`NirBindingOrigin`/`CallSummary`/etc (genuinely
    shared, no embedded AST — confirmed by grep: zero Dir/Hir coupling in
    `abi_param.rs`/`fast_hash.rs`/`labels.rs`/`wave_stats.rs`/`ir/{build_stats,decomp_facts,inference,options,stats_merge}.rs`),
    `util` (kept `Hir`-typed for `render`).
  - **Real, load-bearing discovery made while splitting, not assumed**:
    `render/mod.rs`'s own `expr_type` import (`use crate::midend::{...
    expr_type}`) turned out to resolve through `fission-pcode`'s *own*,
    second, independent `expr_type` copy in `midend/support/expr_util.rs`
    (the file this session's `is_pure_intrinsic_call` builtin list came
    from originally) — not `fission-midend-core::util::expr_type` as
    assumed. Confirmed via a real build failure once `support/expr_util.rs`
    got renamed wholesale to `DirExpr` (correct, since it's genuinely
    builder-only) — `render` needed its own small local `expr_type`
    (`render/mod.rs`), not a redirect to `fission-midend-core`'s copy,
    which nothing in `render` had actually been using all along.
  - **Mechanism**: same scripted-rename-then-let-the-compiler-find-it
    discipline as the earlier DIR-independence split, but for import paths
    rather than identifiers — `fission_midend_core::{util_dir,
    action_pipeline, vsa}::` → `fission_midend_dir::{util, action_pipeline,
    vsa}::`, plus splitting every mixed `use fission_midend_core::ir::{Dir*,
    Nir*, ...}` import into two lines (scripted via a Python regex pass
    that classifies each imported name against the known `Dir*` type list,
    not by hand). `fission-midend-normalize`/`fission-midend-structuring`'s
    preludes/glob-reexports switched from curated re-export lists to plain
    `pub use fission_midend_core::ir::*; pub use fission_midend_dir::ir::*;`
    pairs after a curated list proved to be a whack-a-mole of missed items
    (`StorageClass`, `ObjectFact`, ...) — a glob import of the same
    underlying item via two paths (both crates re-export
    `NirType`/`NirBinding`/etc identically) is not an ambiguity error in
    Rust, which is what makes this simplification safe.
  - Hit a real, unrelated blocker mid-validation: `cargo nextest run
    --workspace` failed with "No space left on device" -- `target/` had
    grown to 226GiB. `cargo clean` freed 289GiB before re-running; not a
    code issue.
  - Validated: `fission-midend-core --lib` 5/5, `fission-midend-dir --lib`
    4/4, `fission-midend-normalize` 270/270, `fission-midend-structuring`
    99/99, `fission-pcode` 927/927 (all identical counts to before the
    split — zero regressions), full `cargo build --workspace` clean with
    **zero** changes needed in `fission-decompiler`/`fission-cli`/
    `fission-emulator`/anything else downstream (confirming the split
    achieved its actual goal), `golden_corpus_check.py check` clean
    (160/160, byte-identical), `cargo nextest run --workspace --no-fail-fast`
    2152/2159 — the same 7 pre-existing, already-documented failures,
    zero new regressions.
- **CLI `decomp --dir` flag + Python DIR/HIR structural-signal check
  (`scripts/quality/dir_hir_check.py`), found and fixed a real HIR
  content-loss bug, 2026-07-22.** User's explicit follow-up direction
  after the `fission-dir` deletion: do the DIR/HIR comparison in Python
  (not another Rust interpreter crate), and expose DIR on the CLI.
  - **CLI**: `decomp --dir` threaded end-to-end — `DecompArgs` →
    `OneShotArgs` → `RenderConfig::dir` → `render_with_rust_sleigh`'s
    `want_dir` param (calls `take_last_dir_snapshot()` immediately after
    decompile, before any other decompile call on the thread, since the
    snapshot is a single-slot thread-local) → `RustSleighRender::code_dir`
    → `CliRustOutcome::Success::code_dir` → JSON `"code_dir"` field
    (present only when requested) / plain-text `// ===== DIR
    (pre-structuring) =====` appended section. `print_dir_function`
    (`fission-pcode/src/midend/mod.rs`) renders a `DirFunction` snapshot
    by converting it to `HirFunction` via the real `dir_stmts_to_hir_stmts`
    conversion and reusing the production HIR printer — deliberately not
    a second hand-written printer, so DIR output can't silently drift
    from what HIR printing actually does.
  - **Python tool**: `structural_signal()` extracts a `Counter` of
    control-flow keywords / comparison operators / integer constants from
    each side's rendered text (identifiers stripped, since DIR and HIR
    routinely name the same value differently). Flags "high" severity
    when HIR is missing a control-flow keyword or comparison operator DIR
    had — the strongest textual hint of a dropped branch. Explicitly a
    heuristic on rendered text, not an interpreter — the previous
    session's `fission-dir` crate was exactly that (a real interpreter)
    and got deleted by explicit user direction in favor of this cheaper
    approach.
  - **Real bug found and fixed, not just a false-positive audit**: running
    the tool against the full 16-binary/160-function corpus flagged
    `pre_c_init` (mingw CRT startup, present verbatim in every corpus
    binary since it's compiler-injected, not user code) with a
    conspicuously large diff (`missing_in_hir={'if': 3, 'goto': 3, ...}`)
    in all 17 binaries containing it. Root-caused by hand (not guessed):
    added temporary instrumentation tracing whether a specific label
    survived through the pipeline at each of the ~20 `fission-midend-
    normalize` cleanup passes (all clean), the standalone
    `eliminate_redundant_var_assigns` call, the `DirFunction → HirFunction`
    conversion, `apply_preview_type_hints`, and `recover_global_symbol_
    accesses` (all clean, label present) — only vanishing inside
    `render_layered_pseudocode`'s HIR-only `apply_hir_presentation` step
    (`fission-pcode/src/render/presentation/mod.rs`), specifically
    `prune_unreachable_after_total_return`. That pass truncates a
    statement list right after any unconditional `return`, on the
    (usually correct) assumption that anything textually after is dead —
    but `pre_c_init`'s DIR shape has a `goto` earlier in the function that
    jumps *forward past* an unconditional return into a labeled block
    laid out later (PE-header-based subsystem detection, guarding
    `__set_app_type`/`__p__fmode` setup) — genuinely live code, reachable
    only via that goto. The pass deleted the labeled block anyway, leaving
    the goto dangling and silently dropping the PE-header detection branch
    from HIR output (present in DIR and in NIR, since `apply_hir_
    presentation` only runs for the HIR profile — this was HIR-only
    presentation-layer breakage, not a structuring/normalize semantic
    bug). Confirmed this reproduces in plain `decomp --layer hir` with no
    `--dir` involved — a pre-existing production bug the new tool
    surfaced, not something the DIR-capture code introduced.
  - **Fix**: `prune_unreachable_after_total_return` now computes the set
    of all `goto` targets referenced anywhere in the function (`collect_
    goto_targets`) before truncating, and — when the tail it's about to
    discard contains a still-referenced `Label` — drains only the
    genuinely dead filler before that label instead of truncating past it,
    leaving the reachable labeled block intact. Added a regression test
    (`hir_presentation_keeps_goto_target_after_unconditional_return`)
    reproducing the minimal shape (`if (c) goto L; x = 1; return x; L: y =
    2; return y;`). The existing `check_hir_presentation_invariants`
    revert-on-violation safety net (ADR 0011) did not catch this class of
    bug — it checks call/load counts, use-without-def, and empty-if
    shells, not dangling gotos — left as-is rather than expanded, since
    the root-cause fix in `prune_unreachable_after_total_return` is the
    correct place to fix it and a second defense-in-depth layer wasn't
    needed to close this specific finding.
  - **Confirmed false positives, not chased further** (both from
    legitimate `apply_hir_presentation` folds, documented in `dir_hir_
    check.py`'s own docstring): `while (1) { if (!c) break; ... }` →
    `while (c) { ... }` (`count_bits`, `list_sum`, `sum_array`,
    `rolling_hash32`), `if (c) { return a; } return b;` → `return c ? a :
    b;` (`clamp`), and comparison-operand canonicalization `k < x` → `x >
    k` (`rc4_init`, from `canonicalize_presentation_conditions`'s "prefer
    `x op k` over `k op x`" rule) plus a single `if (c) goto L` → `if (!c)
    {...}` inversion (`fibonacci`).
  - Validated: `golden_corpus_check.py check` — the fix changed rendered
    output for exactly the 16 `pre_c_init` occurrences (expected, reviewed
    by hand, snapshot updated via `update`), then re-ran clean (160/160,
    determinism holds). `dir_hir_check.py check` dropped from 22 to 6
    HIGH-severity findings (the 16 `pre_c_init` occurrences plus the one
    Python-classifier count fixed earlier this phase), all 6 remaining
    confirmed benign by hand. `cargo test -p fission-pcode presentation`
    32/32 (31 pre-existing + 1 new regression test).
- **New crate `fission-verify`: solver- and emulator-backed DIR/HIR
  verification, 2026-07-22.** User's explicit follow-up after the
  `dir_hir_check.py` work: connect DIR/HIR correctness checking to the
  *real* `fission-solver` (a from-scratch SAT/SMT-style solver) and the
  *real* `fission-emulator` (production p-code execution engine), not
  another hand-rolled toy interpreter like the deleted `fission-dir` crate
  (whose own doc comment admitted "Phase 2's solver-backed equivalence
  check is what closes that gap" but never built it). Planned via
  `EnterPlanMode`/`ExitPlanMode` (approved plan preserved at
  `.claude/plans/quirky-coalescing-lemur.md`), executed in four
  incrementally-committed phases.
  - **Crate placement**: `crates/fission-verify` depends on `fission-core,
    fission-loader, fission-static, fission-midend-core, fission-midend-dir,
    fission-decompiler, fission-solver, fission-emulator, fission-sleigh`.
    Confirmed acyclic before creating it: `fission-solver` has zero
    `fission-*` deps; `fission-emulator` and `fission-decompiler` don't
    depend on each other; `fission-cli` already depended on both, so this
    crate formalizes an existing coupling rather than inventing a new one.
  - **Phase 0 (scaffolding)**: `decompile_one()` wraps
    `decompile_with_rust_sleigh_with_facts` + immediate
    `take_last_dir_snapshot`/`take_last_hir_function_snapshot` (the exact
    pattern `decomp --dir` already uses) so every tier below consumes the
    real production decompile output, not a separate path. Shared
    `VerifyOutcome`/`Divergence`/`UnsupportedReason` report types used by
    all three tiers.
  - **Phase 1 (concrete tier, no solver/emulator)**: restored and adapted
    the deleted `fission-dir` crate's `interp.rs`/`diff.rs`
    (`git show fdae396d^:crates/fission-dir/src/{interp,diff}.rs`) into
    `eval.rs`/`diff.rs` -- same `define_interp!`-style macro generating
    `dir::interpret`/`hir::interpret` from one body so DIR-side/HIR-side
    logic can't silently drift, same boundary-value cross-product sampling.
    `width_of`/`is_signed`/`normalize` factored out of the macro to
    top-level `pub fn`s so later phases could reuse them instead of a third
    copy. This tier alone doesn't satisfy the ask (still blind to a bug
    shared by both DIR and HIR) -- it's the baseline the other two build on.
  - **Phase 2 (emulator-grounded ground truth)**: the genuinely new
    capability the deleted crate never had -- checks HIR against what the
    *real machine code* actually computes, not just against DIR.
    - **One additive change to `fission-emulator`** (`core.rs`): extracted
      `run()`'s loop body into `run_inner(stop_pc: Option<u64>) ->
      Result<RunOutcome>`; `run()` is now a thin wrapper (`run_inner(None)`,
      unchanged behavior/signature), and new `run_until_pc(stop_pc)` reuses
      the same loop (HLE-trap band, signals, TTD bookkeeping intact)
      instead of a duplicate one. New exported `RunOutcome` enum
      (`Returned/Halted/SymGate/HitBudget/ProcessExited/LoopExit/
      Interrupted`) -- distinct, reported outcomes, nothing coerced into a
      silent pass/fail. `fission-emulator`'s own suite: 81/88 both before
      and after (same 7 pre-existing failures).
    - `EmulatorHarness` (`emu_driver.rs`) builds a real, loaded process
      image mirroring `fission-cli`'s `sandbox` setup exactly (format-aware
      loader, `ArchInfo::from_language_id` -- confirmed independent of any
      decompiler-side `CallingConvention` enum, which nothing in
      `fission-emulator`/`fission-cli`'s emulator path reads), snapshots the
      post-image-setup baseline, and drives `run_until_pc` to call one
      function with concrete args (sentinel return address in the link
      register or pushed on the stack per the CC) and read back the real
      return register. Restores the baseline before every call so one
      sample's global/heap writes can't leak into the next.
    - `ground_truth.rs` compares that ground truth against both DIR's and
      HIR's concrete evaluation -- a `dir_eval == hir_eval != emulator`
      result is now catchable, a class of bug Phase 1 structurally cannot
      see (both decompiler paths sharing the same wrong answer).
    - **Real bug found while validating the harness itself**: the initial
      driver only reserved stack space for the pushed return address, not
      Win64's mandatory 32-byte "shadow space" between it and the first
      stack argument (`stack_arg_offset(0) == 0x28` on Win64 vs `0x08` on
      SysV64/cdecl -- confirmed by reading `Win64Cc`/`SysV64Cc`/`Cdecl32Cc`
      directly). A callee whose prologue spills register args into that
      space (as real `-O0` compiled functions with 3+ params do) could
      write into memory outside the intentionally-reserved frame. Fixed by
      reserving `stack_arg_offset(0) - ptr_size` extra bytes below the
      return address slot -- this generalizes correctly to SysV64/cdecl
      (where the gap is `0`, a no-op) without a Win64 special case.
    - Proven to have teeth, not just pass trivially: a test hand-corrupts a
      real decompiled HIR body (always-returns-0) and confirms the real
      emulator catches the divergence.
  - **Phase 3 (solver-backed symbolic DIR/HIR equivalence)**: `lower_sym.rs`
    adds a third `define_lower_sym!` macro instantiation lowering
    `DirExpr`/`HirExpr` to `fission_solver::ast::SymExpr`, for **loop-free**
    functions only (acyclic symbolic execution by explicit path
    enumeration: fork at each `If`, recurse each branch with its own env/
    path-condition, resolve `Goto`/`Label` exactly like the concrete
    interpreter since the goto *target* is always static -- only whether it
    fires is symbolic -- combine every `Return` reached into one closed-form
    `SymExpr` via a right-fold of `Ite`s). Excludes `Div`/`Mod`/`Sar`
    (`fission_solver::ast::SymExpr` has no `Sdiv`/`Urem`/`Srem`/`Ashr` yet)
    and `Switch` (deferred, not rushed -- its break/fallthrough semantics
    interacting with path forking is a real design decision).
    - **Confirmed by reading `fission-solver`'s actual AIG bit-blasting
      (`aig.rs`), not trusting the doc comment**: `SymExpr`'s `size` fields
      are *bit* counts everywhere real lowering happens (`Const{val,size}`
      emits exactly `size` bits; `Extract{lsb,size}` slices bits, not
      bytes), contradicting `Sort::BitVector`'s own doc comment ("size in
      bytes"). Matched the real behavior throughout rather than the stale
      comment -- this would have been a silent, systemic width bug (e.g.
      treating a 32-bit int as a 4-*bit* value) had the comment been
      trusted instead of verified.
    - `symbolic.rs` orchestrates: **one shared `SymExpr::Var` per parameter
      index** fed into both DIR- and HIR-side lowering (so "same input" is
      a meaningful assertion -- two independently-minted Vars would make
      the equivalence check vacuous), asserts
      `Neq(dir_result, hir_result)`, `Solver::check_sat()`: `Unsat` is a
      genuine equivalence proof (not "no counterexample found among a few
      samples"); `Sat` returns a real counterexample via `get_value`.
    - Demoed against a real corpus function (`clamp`, loop-free): DIR and
      HIR proved equivalent (`Unsat`), and a hand-corrupted HIR variant
      proved genuinely different with a real solver-found counterexample.
  - **CLI entry point**: new `fission_cli verify BINARY --addr ADDR --tier
    {concrete,ground-truth,symbolic,all}` subcommand (`VerifyArgs` in
    `cli/args/mod.rs`, handler in `cli/oneshot/mod.rs`, modeled on the
    existing `sandbox` handler for emulator setup). Required adding
    `"verify"` to `CANONICAL_SUBCOMMANDS` (`cli/args/mod.rs`) -- without it,
    the legacy flat-arg parser silently swallowed the subcommand name as if
    it were the `BINARY` positional, a real bug caught by actually running
    the new command rather than trusting the exhaustive `match` compiling
    cleanly. Explicitly a heavy, opt-in "deep verify" tier --
    `dir_hir_check.py` stays the fast, no-solver/no-emulator tier that runs
    routinely across the full corpus.
  - **Real, separate finding surfaced by the ground-truth tier working as
    designed** (not fixed this session -- out of scope for a DIR/HIR
    verification plan, and risky to touch without its own dedicated
    investigation): running `verify --tier ground-truth` against `clamp`
    showed real, wide divergence from DIR/HIR (which the concrete and
    symbolic tiers, plus a hand-check, already proved correct and mutually
    equivalent). Root-caused far enough to characterize precisely: `clamp`
    with a *negative* second argument (e.g. `clamp(0, -1, 0)`) takes the
    wrong branch at its first signed comparison (`0 >= -1` evaluates
    false) when actually executed. Confirmed the stack layout and spilled
    argument values were correct via direct memory dumps (`[rbp+0x10..
    0x20]` held exactly the intended `0, 0xFFFFFFFF, 0`), and confirmed
    `fission-emulator`'s p-code interpreter (`pcode/eval.rs`'s `IntSLess`)
    correctly sign-extends both operands before comparing -- but confirmed
    via `core.rs`'s own doc comment ("JIT-only multi-instruction TB path...
    Compile fail -> hard error (no interpreter)") that the actual execution
    path is the Cranelift JIT, not that interpreter, meaning the bug (if
    real) is JIT-specific and unverified against `eval.rs`'s logic. Only
    manifests with a negative 32-bit *memory* operand in a signed compare
    -- `count_bits` (unsigned shift/and only) and `clamp` calls with
    all-non-negative args are unaffected, which is why this session's
    Phase 2 test suite (built around `count_bits`) stayed green. Flagged
    here as a concrete, reproducible lead (`clamp @ 0x14000155f` in
    `control_flow_gcc_O0.exe`, args `(0, -1, 0)`, expected `0`, actual
    `0xFFFFFFFF`) for a future, dedicated JIT-correctness investigation --
    not chased further this session to avoid scope creep into core x86 JIT
    semantics under a plan scoped to DIR/HIR verification plumbing.
  - Validated: `fission-verify` test suite 10/10 (2 tests per phase,
    real-corpus-grounded, each phase's "does it actually catch a bug" claim
    proven by a corrupted-input test, not just a happy-path pass), full
    `cargo build --workspace` clean, `cargo nextest run --workspace
    --no-fail-fast` 2163/2170 (same 7 pre-existing unrelated
    `fission-emulator` failures throughout every phase, zero new
    regressions), `fission-cli --lib` 45/45, `golden_corpus_check.py`
    clean (160/160, determinism holds).
