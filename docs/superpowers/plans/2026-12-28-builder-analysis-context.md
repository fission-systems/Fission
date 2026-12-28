# Builder AnalysisContext Implementation Plan (BA-01)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move the `PreviewBuilder` analysis facts that never change after construction into one `AnalysisContext` that trial forks share, with byte-identical output.

**Architecture:** A new `builder/analysis_context.rs` owns the facts; `PreviewBuilder` holds them as `analysis: Rc<AnalysisContext<'a>>`. There is no `DerefMut`, so a later write to these facts does not compile.

**Tech Stack:** Rust, `fission-pcode` only.

**Spec:** [`docs/proposals/2026-12-27-midend-builder-architecture-review.md`](../../proposals/2026-12-27-midend-builder-architecture-review.md) (BA-01, "Analysis Context").

## Global Constraints

- Output is byte-identical to `ca9990bed` on the 67-input set (63 verify-gate fixtures, `go_hello_linux_amd64.elf`, `ssh`/`bash` arm64e slices, `zip` x86-64 slice), decompiled with `--all` and `FISSION_BENCHMARK_NO_CACHE=1`.
- This is an ownership change. It makes no speed, quality or readability claim ("COW builder fields" were measured and rejected on 2026-12-22); instructions retired are recorded only to show no regression.
- No new dependency, no behavior change, no edit to `scalar_ssa`, caches, CFG or symbol state.
- FreshBench: not measured, no M2 corpus frozen yet.

## Fields that move

`pcode_space_numbering`, `space_op_index`, `defs`, `def_sites`, `use_counts`, `block_defs`, `address_to_index`, `layout_fallthrough`, `heritage_successors`, `heritage_predecessors`, `heritage_idom`. Types are unchanged.

`block_target_keys` and `target_key_to_index` stay: virtual blocks append to them (`extend_virtual_block_target_keys`).

## Review Focus

- A node-split fork that appends virtual block keys must still not be visible to its parent.
- The join-web rebuild (`PreviewBuilder::new_with_binary`) must build its own context, not reuse a mutated one.
- Test-only code that wrote these fields must not be rewritten to clone-and-mutate silently (`Rc::make_mut`).
- An open builder-fix PR that adds a new use of a moved field merges cleanly as text and then fails to compile.

---

### Task 1: `AnalysisContext`

**Files:**
- Create: `crates/fission-pcode/src/midend/builder/analysis_context.rs`
- Modify: `builder/mod.rs` (module), `builder/state.rs` (fields), `builder/init.rs` (construction), every reader the compiler names

**Interfaces:**
- Produces: `pub(crate) struct AnalysisContext<'a>` with the eleven fields `pub(crate)`; `PreviewBuilder::analysis: std::rc::Rc<AnalysisContext<'a>>`.

- [x] **Step 1: Write the failing test** in `analysis_context.rs`: `forks_share_the_analysis_facts`, asserting `Rc::ptr_eq(&builder.analysis, &builder.clone().analysis)`.
- [x] **Step 2: Run it** — `cargo test -p fission-pcode --lib forks_share_the_analysis_facts`; expected: does not compile (`no field analysis`).
- [x] **Step 3: Add the struct, move the fields, build it in `new_with_binary`.** Rewrite readers only at the positions the compiler reports (no text-wide rename: other structs have fields with the same names).
- [x] **Step 4: Run** the test again (PASS), then `cargo check -p fission-pcode --all-targets` and `cargo check -p fission-decompiler`.

### Task 2: Evidence

- [x] `cargo fmt --all --check`; `cargo clippy -p fission-pcode --locked -- -D warnings -A clippy::style -A clippy::complexity`
- [x] `bash scripts/check/owner_boundaries.sh`; `bash scripts/check/pass_gate_patterns.sh`; `python3 scripts/check/doc_drift.py`; `python3 scripts/check/phase_spec_anchors.py`
- [x] `cargo nextest run -p fission-pcode`
- [x] Rebuild `fission_cli` (`quick-release`), rerun the 67-input sweep, compare `SHA256SUMS`; expected: no difference.
- [x] `scripts/ci/verify_gate.py` with the new binary; expected: no divergence outside the baseline.
- [x] `git merge-tree` against the head of every open PR that touches a changed file; report the conflicting PRs.

## Not in this plan

CFG, ABI, symbol and cache contexts (rest of BA-01); `wave_stats` and `BindingId` wiring (rest of BA-02); BA-03 (needs its own approved design); BA-05 (waits until FCS removes the old drivers).
