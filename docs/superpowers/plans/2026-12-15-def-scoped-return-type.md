# Definition-scoped return type Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `return x` contributes the type of the definitions of `x` that reach that return, not x's first assignment in tree order.

**Architecture:** `def_scoped.rs` (phase 1, #1581) gains return sites as extra definitions with a reserved, unpublished name, so the existing reaching walk and worklist solve them with no second walk. `return_type.rs::collect_return_types_stmt` reads that per-site evidence for `Return(Var)` when it resolves to a type, and keeps the first-definition path otherwise (conflict, sign-mixed, bottom, exhausted).

**Tech Stack:** Rust, crate `fission-midend-normalize`; cargo nextest; FreshBench sample set + `fission_cli verify` on the Azure VM.

**Spec:** `docs/superpowers/specs/2026-12-15-def-scoped-return-type-design.md`

## Global Constraints

- Heavy builds, sweeps and verify batches run on the Azure VM (`~/.local/bin/fission-vm up|ssh|sync|down linux`), never on the shared Mac; `fission-vm down` at the end of every session that started it.
- No function-name, address, binary-path or compiler-tuple branches (Pass-Gate Lint).
- No new production dependencies; no new end-of-pipeline pass.
- Each test must fail without its fix: break the fix, watch it fail for the stated reason, restore.
- A conflict is never resolved by statement order; exhaustion publishes nothing.
- Branch `fix/def-scoped-type-joins-1503` in worktree `/Users/sjkim1127/orca/Fission-1503`; update by merging `origin/main`, never rebase; stage only intended hunks; `cargo fmt --all` with the change.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

- A return site inside a loop whose variable is redefined later in the body: the loop-carried definition must reach the return (test in Task 1).
- `return x` after a `Label` (goto target): every definition of x may reach it (test in Task 1).
- Return sites must not change any binding's published `type_evidence` (the reserved name never appears in `bindings()`; test in Task 1).
- A returned variable whose type is fixed (declared/ABI): the site reads the fixed type, not its definitions (test in Task 1).
- A function whose return type is already known: no change at all (test in Task 3).

---

### Task 1: Return-site evidence in `def_scoped.rs`

**Files:**
- Modify: `crates/fission-midend-normalize/src/types/def_scoped.rs`
- Test: `crates/fission-midend-normalize/src/types/def_scoped/tests.rs`

**Interfaces:**
- Produces:
  - `DefScopedTypes::return_sites(&self) -> &[TypeLattice]` — one entry per `PreHirStmt::Return(Some(rhs), _)` whose `seed_for_rhs(rhs)` is `Some`, in the walk's preorder; empty when `exhausted`.
  - `pub(crate) fn solve_def_scoped_types(body: &[PreHirStmt], is_64bit: bool, fixed_types: &HashMap<String, NirType>) -> DefScopedTypes` (wraps `solve_def_scoped_types_with_budget` with `STATEMENT_VISIT_BUDGET`; reuse it in `binding_type_evidence`).
  - `pub(crate) fn for_each_copy_return(stmts: &[PreHirStmt], f: &mut impl FnMut(&PreHirStmt))` — visits, in the same preorder, exactly the return statements that `return_sites` indexes (so a consumer can zip them).

- [ ] **Step 1: Write the failing tests** (use the file's existing helpers `assign`, `var`, `typed`, `if_`, `while_`, `cond`, `not`, `int`, `ptr`, `solve`, `solve_with`; add a `ret(expr)` helper building `PreHirStmt::Return(Some(expr), Default::default())` the second field is `StmtOrigin`)
  - `return_site_reads_only_reaching_definitions`: `x = typed(ptr(int(32,true)))`, `x = typed(int(64,false))`, `ret(var("x"))` → `return_sites() == [Exact(int(64,false))]`.
  - `return_site_arm_permutation_is_order_independent`: `if c { x = ptr } else { x = int64 }; ret x` and `if !c { x = int64 } else { x = ptr }; ret x` give equal `return_sites()` (both `[Conflict]`).
  - `return_site_in_loop_sees_loop_carried_definition`: `x = typed(int(32,true)); while c { ret(var("x")) ; x = typed(ptr(int(8,false))) }` → `[Conflict]`.
  - `return_site_after_label_sees_every_definition`: `x = int32; goto L; x = ptr; Label(L); ret x` → `[Conflict]`.
  - `return_site_reads_fixed_type`: fixed `{x: int(32,true)}`, body `x = typed(ptr(..)); ret x` → `[Exact(int(32,true))]`.
  - `return_sites_do_not_change_binding_evidence`: for a body with returns, `bindings()` keys and values equal those of the same body with each `ret(var)` replaced by `ret(typed(int(32,true)))`.
  - `exhausted_publishes_no_return_sites`: budget 1 via `solve_def_scoped_types_with_budget` → `exhausted && return_sites().is_empty()`.

- [ ] **Step 2: Run to verify they fail**

Run (on the VM after `fission-vm sync linux`, or locally only if `scripts/agent/machine_status.sh` shows load < 30): `cargo nextest run -p fission-midend-normalize def_scoped`
Expected: compile error, `return_sites` not found.

- [ ] **Step 3: Implement**

In `collect_defs_stmt` and `ReachingWalk::stmt`, a `Return(Some(rhs), _)` with `seed_for_rhs(rhs) == Some(source)` is numbered as a definition `(RETURN_SITE.to_owned(), DefSeed::Copy { source, reaching })` in both (same preorder, cursor advanced in both), records reaching ids exactly as an `Assign` copy does, and then yields `None` (unreachable) as today. `const RETURN_SITE: &str = "\0return";` (cannot collide with a PreHIR name). Exclude `RETURN_SITE` from `all_defs` so it never enters `bindings`, `definition_counts` or `conflicts`; collect the solved values of return-site ids, in id order, into `return_sites`. `for_each_copy_return` walks with the same preorder as `collect_defs` (For: init, body, update).

- [ ] **Step 4: Run to verify they pass, plus the module's existing tests**

Run: `cargo nextest run -p fission-midend-normalize def_scoped`
Expected: all PASS, including `equivalent_branch_arms_give_the_same_evidence` and `join_chains_fit_the_lattice_height`.

- [ ] **Step 5: Break-check** — make `ReachingWalk` skip recording reaching ids for return sites; confirm `return_site_reads_only_reaching_definitions` fails with an empty/Bottom site; restore.

- [ ] **Step 6: Commit** `types: per-return-site definition-scoped evidence (#1503)`.

### Task 2: Measure on main + Task 1 (go/stop gate)

**Files:**
- Scratch only (not committed to the PR branch): a local diagnostic commit on branch `scratch/1503-return-diag`.
- Create: `docs/superpowers/specs/2026-12-15-def-scoped-return-type-measurement.md` (committed on the PR branch).

**Interfaces:**
- Consumes: `solve_def_scoped_types`, `DefScopedTypes::return_sites`, `for_each_copy_return` from Task 1.

- [ ] **Step 1:** On `scratch/1503-return-diag`, in `rederive_return_type`, emit one stderr line per function when `FISSION_DIAG_RETURN_SITES` is set: `RETDIAG\t<return_type_was_unknown 0|1>\t<first-def candidates>\t<site-evidence candidates>\t<differs 0|1>`, where site-evidence candidates replace each `Return(Var)` candidate by `return_sites[i].resolved_type()` when `Some`. Log even when `return_type` is already known (to learn whether the consumer is reached).
- [ ] **Step 2:** `fission-vm up linux && fission-vm sync linux`; build `cargo build --profile quick-release -p fission-cli` on the VM; run `fission_cli decomp --all --json` with the env var over every binary of the FreshBench sample set (`freshbench` repo, `docs/sample-set.md` lists it), keeping stderr per binary with project and opt level.
- [ ] **Step 3:** Aggregate: functions reached with `return_type_was_unknown=1`; of those, `differs=1`; group by project and opt level; pick 3 concrete rows (`<build>/<project>/<binary>` + function address) and save their current printed C.
- [ ] **Step 4: Gate.** If `differs=1` does not occur in >=3 functions across >=2 programs and mixed opt levels: write the measurement doc with the counts, report to the owner, and stop (Tasks 3–4 are not done). Otherwise write the measurement doc (counts, rows, commands, VM build SHA) and fill `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` into `docs/proposals/2026-12-15-def-scoped-return-type.md` with those rows as the anchor.
- [ ] **Step 5:** `fission-vm down linux`. Commit the measurement doc and proposal on the PR branch: `docs(proposal): measured anchor for definition-scoped return type (#1503)`.

### Task 3: Switch the return candidate lookup

**Files:**
- Modify: `crates/fission-midend-normalize/src/types/type_infer/return_type.rs`, `crates/fission-midend-normalize/src/types/type_infer.rs`
- Test: the `#[cfg(test)]` module of `crates/fission-midend-normalize/src/types/type_infer.rs` (where `rederive_return_type_prefers_pointer_over_null_zero` lives)

**Interfaces:**
- Consumes: Task 1's three items.
- Produces: `rederive_return_type(return_type, surface_return_type_name, body, defs, known_binding_types, site_evidence: &[TypeLattice])`; `apply_type_inference_pass` computes `solve_def_scoped_types(&func.body, func.is_64bit, &known_binding_types)` once and passes `return_sites()`.

- [ ] **Step 1: Write the failing tests** (use the module's `make_func`, `make_assign`, `make_binding`)
  - `return_type_uses_reaching_definition_not_first_assignment`: locals `x` Unknown; body `x = (ptr) <typed ptr expr>; x = <typed u64 expr>; return x`; return type Unknown → after the pass, `return_type == Int{64,false}`.
  - `return_type_conflict_keeps_first_definition_behaviour`: `if c { x = ptr } else { x = u64 }; return x` → same `return_type` as on main (assert the value main produces; record it when writing the test by running it against the unchanged code first).
  - `return_type_already_known_is_untouched`: return type `Int{32,true}` preset, body as the first test → unchanged.
  - `pointer_through_scalar_arithmetic_is_not_invented` (#1492 control): `x = p >> 3` with `p: Ptr`, `return x` → return type is not `Ptr`.

- [ ] **Step 2: Run to verify** — first test FAILS (gets `Ptr`), others pass.
Run: `cargo nextest run -p fission-midend-normalize type_infer`

- [ ] **Step 3: Implement.** In `collect_return_types_stmt`, keep a running index into `site_evidence` advanced for exactly the returns `for_each_copy_return` visits (same preorder; assert lengths match in debug builds). For `Return(Var(name))` at site `i`: if `site_evidence[i].resolved_type()` is `Some(ty)`, push `ty`; otherwise use the existing `infer_type_for_binding` path. Leave `promote_pointer_return_from_casts`, the narrowing helpers and `AddressOfLocal` on the old path (spec non-goal). Thread `site_evidence` through `collect_return_types`, `infer_return_type_from_body`, `infer_return_type_stmt(s)` only where they feed `rederive_return_type`; other callers pass `&[]` and therefore keep the old path.

- [ ] **Step 4: Run** `cargo nextest run -p fission-midend-normalize` then `cargo nextest run -p fission-pcode` and `cargo check -p fission-decompiler` (VM unless load < 30).
Expected: PASS; any snapshot change is listed and explained in the PR, not blessed blindly.

- [ ] **Step 5: Break-check** — make the site lookup always fall back; `return_type_uses_reaching_definition_not_first_assignment` fails with `Ptr`; restore.

- [ ] **Step 6:** `cargo fmt --all`; `cargo clippy -p fission-midend-normalize --locked -- -D warnings -A clippy::style -A clippy::complexity`; commit `normalize: return type reads the definitions that reach each return (#1503)`.

### Task 4: Remeasure, verify, PR

- [ ] **Step 1:** On the VM: build `main` and the branch (quick-release); sample set `freshbench sweep run` for both, `freshbench sweep diff runs/before runs/after`. Report changed functions, failures, CPU and wall time; no score claim (sample set is go/stop only).
- [ ] **Step 2:** The 3 anchor rows: before/after printed C. For every function whose output changed in the sample diff (cap 50, chosen by sorted row id), `fission_cli verify --tier ground-truth --runs 64 --json` on both builds; report verdicts with checked-run counts. Any new `diverged` blocks the PR.
- [ ] **Step 3:** `cargo xtask preflight`; `python3 scripts/test/no_benchmark_fixture_refs_in_crates.py`; `scripts/check/pass_gate_patterns.sh`.
- [ ] **Step 4:** `fission-vm down linux`. Merge `origin/main` if behind; push; open the PR referencing #1503 with commands, actual results and checks not run; end the body with the Claude Code attribution line.
