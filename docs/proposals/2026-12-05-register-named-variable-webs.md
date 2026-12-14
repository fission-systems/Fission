# Decompiler Change Proposal: split register-named locals into value webs

Owner: normalize (`fission-midend-normalize`, new `recovery/variable_split`),
called once from `fission-pcode/src/midend/orchestrate.rs` on the structured
PreHir body. Follow-up fix in `cleanup/run_copy_prop.rs`.

## 1. Baseline Row Anchor

Measurement corpus: 27 local FreshBench sample binaries plus 76 repipe
challenge binaries (103 programs; aarch64 O0/O1/O2/O3/Os, armv7 O2/O3, i686
O1/O2, x86-64 O0/O2/Os), `fission_cli decomp --all --no-db --json` at
`7a1f450cb`, 13,727 functions, 1,135,576 body lines.

- 19.2% of body lines (217,872) use a declared local whose name is a hardware
  register (`rax`, `x0`, `r0`, `eax`, `x19`, `sp` ...).
- Largest class: one register-named local holds several unrelated values
  (`multi_def`): 9,993 variables, 5,604 functions, 75 programs, 150,947
  line occurrences; present at every ISA and opt level measured.
- Producer (measured with a `#[track_caller]` build whose output was
  byte-identical to the base build): 47.9% of all register-named line
  occurrences come from `ensure_call_result_binding`, which binds every
  full-width call result to the return register's name so joins and returns
  share one name. The next producers are the legacy register read/write path
  (9.5%) and SSA emission naming a storage's first HighVariable with the
  register name (7.2%).

Smallest anchor (aarch64 clang -O3, libsrt `stest`, `0x5e2bc`):

```c
/* before */                              /* after */
unsigned long long x0;                    unsigned long long xVar6;
                                          unsigned long long xVar7;
x0 = sub_45568(param_1 + 8);              xVar6 = sub_45568(param_1 + 8);
x0 = sub_45568(param_2 + 8);              xVar7 = sub_45568(param_2 + 8);
```

Second anchor (x86-64 clang -O2, librazer, `razer_create_buttonmap`): `rax`
held the loop stride, a global's address and a call result; `rcx` held the
loop index and a function pointer. After the change each is its own local;
`rax` remains only for the (uninitialised) entry read, which the change does
not invent a value for.

- Semantic cases: see section 5 (verify before/after).
- Failure category: readability / variable recovery (no semantic change
  intended).

## 2. Owner Proof

- [x] Builder/materialize: creates the merged name (`call_results.rs`
      `ensure_call_result_binding`, `ensure_live_register_binding`, SSA
      emission naming). The merge is deliberate there: the builder emits the
      register name from many read paths (epilogue recovery, `CallInd`
      results, partial-register reads), so renaming at one call site would
      leave other reads of the same value under the old name.
- [x] Normalize: the first point where the whole structured body exists, so
      every def and use of the name is visible at once. Splitting by reaching
      definitions there is the canonical register-allocation web
      (and the rule Ghidra's HighVariable merge applies: values that reach a
      common read must share storage; others need not).

Evidence: base classification by producer tag (scratch
`jointags.py` over the tagged build), and in the anchor above both call
results are written to `x0` and never read together.

Why normalize, and not presentation (ADR 0011) or the builder:

- **Not presentation.** A rename is effect-preserving and clone-only, so
  ADR 0011 would allow it on the HIR tree. But the rename by itself changes
  no statement: every line, cast and `goto` delta in section 5 comes from the
  scratch pruning and copy folding that run *after* the split on the
  structured body (`prune_unobservable_scratch`, `propagate_copies_in_runs`),
  which only see a value as foldable once it has a name of its own. Render
  may not import normalize (`scripts/check/owner_boundaries.sh`), so as a
  presentation pass the split would rename and stop there. Doing it before
  the PreHIR -> HIR boundary also puts the result in the tree `verify`'s
  concrete tier evaluates on both sides.
- **Not the builder.** The merged name has at least four producers (call
  results 47.9%, the legacy register read/write path 14.7%, SSA emission
  10.8%, untagged 6.0% of register-named line occurrences), and the call
  result one merges on purpose so joins and epilogue/`CallInd` results share
  a name. Splitting needs the reaching definitions of the finished structured
  body, which the builder does not have while it emits statements. One split
  downstream covers every producer: `multi_def` 150,947 -> 16,628 lines.

Not renamed (no lossy cosmetics): the machine-control registers -- stack
pointer (`.cspec` `<stackpointer>`), return target / link register, program
counter (`.pspec` `<programcounter>`) -- keep their names and writes; a
callee-saved register (`.cspec` `<unaffected>`) whose write reaches the
function exit (a restore) keeps its name, since the caller sees that value.
Without these two rules the split had turned ARM/AArch64 `lr =`/`pc =`
writes and frame-pointer restores into temporaries that the scratch cleanup
then erased (`lr =` 511 -> 12, `pc =` 3,433 -> 2 lines on the sample).

## 3. Generality / Invariant Proof

Generalized rule:

```text
For a local whose name is a register of the current language (from the SLEIGH
register map), not a machine-control register (stack pointer, return target,
program counter), not a parameter, not address-taken, not named by va_start:
  defs(v) = {entry} ∪ {statements that assign v}
  If v is callee-saved, the function exit reads v, and every def reaching the
  exit joins the entry web.
  A declaration initializer reads v at the entry (the entry web).
  An exception landing pad (unwind table) is a successor of every statement
  that calls and of each such statement's predecessors.
  For every use u of v, the reaching definitions R(u) are found on a
  statement-level CFG of the structured body.
  Union-find: all defs in R(u) belong to one web.
Each web becomes one variable. The web containing the entry definition keeps
the register name (its value is the register's incoming value); every other web
gets a fresh temp name of the same type. Values that meet at a join, are
carried around a loop, or flow across a switch fall-through or a backward goto
stay one variable because they reach a common use.
```

The CFG over-approximates edges (each statement may leave a switch arm; every
label is reachable from every goto naming it): an extra edge can only join
webs, never split one, so the rename is safe under the over-approximation. Any
goto to an unknown label, or a jump outside a loop/switch frame, declines the
whole function (unchanged output).

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] No calling convention / ISA enum appears in the condition; the only ISA
      input is the register-name set the register namer already owns
      (`register_namer().sla_map`).
- [x] ISA-specific data lives in the SLEIGH register map.
- [x] Synthetic tests state the CFG/dataflow shape only.

Comparable coverage (base): `multi_def` repeats in 5,604 functions across 75
programs at O0/O1/O2/O3/Os on aarch64, armv7, i686 and x86-64.

- Synthetic invariant tests: `crates/fission-midend-normalize/src/recovery/variable_split/tests.rs` (19),
  `register_web_split_leaves_machine_control_registers_named` (AArch64
  and ARM register sets from the checked-in specs), and end to end
  `x86_64_two_call_results_through_rax_print_as_two_variables` (fails with
  the orchestrator's split call removed).

## 4. Risk And Ownership Check

- Existing owner that might already own this: builder SSA emission
  (`ssa_emission.rs`) splits HighVariables but excludes return registers live
  across calls (scalar SSA does not model a call as a def of the return
  register). `variable_merge` merges, it never splits. No pass splits a
  register-named local after structuring.
- Shared substrate: def-use / reaching-definition fact on a statement CFG.
- [x] Def-use / reaching-definition fact
- Why a new helper: the existing normalize def-use (`analysis::defuse`) counts
  uses and defs per name but has no control flow; the structuring-side CFGs are
  block CFGs of NIR, gone by the time names are final. The statement CFG here
  is local to the pass (~400 lines) and bounded (200k nodes, 20M DFS visits;
  over budget the function is left unchanged).
- Interaction: runs right after `eliminate_redundant_var_assigns`, before the
  scratch and copy cleanups, which then see one definition per variable where
  one value flows. That exposed a pre-existing bug in
  `propagate_copies_in_runs`: it dropped the declaration of a scratch local
  that is written but never read (`xVar18 = f();` with `xVar18` undeclared).
  Base output already had 75 functions with this; after the split it hit 1,570
  until fixed. The fix keeps a binding while any def or use names it.
- New owner-to-owner dependency: [x] None (orchestrate already calls
  normalize passes).
- Telemetry: `VariableSplitStats` (candidates, split names, new variables,
  declined) is added into `NirBuildStats` as `variable_split_*_count`.
- Known cases that must not change: entry-value webs (callee-saved register
  reads, ABI parameter reads), address-taken names, loop-carried registers.

## 5. Validation Matrix

- [x] Targeted invariant tests:
  - Command: `cargo nextest run -p fission-midend-normalize variable_split`
    and `... run_copy_prop`
  - Signal: 19 + 1 + 2 pass; each fails when its guard is removed (see PR body).
- [x] Crate-level gate: `cargo nextest run -p fission-midend-normalize` and
  `-p fission-pcode` (results in PR body).
- [x] Focused rows: the 103-program sample above, before/after
  (register-named body lines 19.2% -> 6.7%; call sites by instruction address
  62,314 -> 62,312, both explained in the PR body).
- [x] Semantic check: `fission_cli verify` on the CI verify-gate manifest and
  on the 645 changed functions (seed 7, all tiers), before/after.
- [x] FreshBench sweep diff (hashes, then scores, failures, CPU): PR body.
- [ ] Boundary audit: `python3 scripts/audit/nir_boundary_scan.py --root .`

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice?
  - [x] No (written by the implementing agent; no second model consulted)
- Ghidra guidance confirmed:
  - [x] Correctness/reference use only (HighVariable merge invariant); no
        output-style mimicry.

## 7. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards:
  - [x] Confirmed
- The change does not claim semantic improvement from dashboard or
  benchmark-only edits:
  - [x] Confirmed (readability change; verify shows no new divergence)
- Any new metric/pass/helper does not duplicate an existing owner:
  - [x] Confirmed
