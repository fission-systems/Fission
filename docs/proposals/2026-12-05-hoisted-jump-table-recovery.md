# Decompiler Change Proposal: jump tables the dispatch block cannot name alone

Status: implemented in this PR. Template: `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md`.

## 1. Baseline Row Anchor

Two output shapes, both an unresolved `BranchInd` whose case bodies are then
never decoded:

- **A, relative 32-bit table with a hoisted base (x86-64).**
  `return ((unsigned long long (*)())((long long)(int)*(uint *)(xVar5 + uVar54 * 4) + xVar5))();`
  The table address was loaded into a register before the loop; the dispatch
  block reads the register.
- **B, narrow scaled table (AArch64).**
  `return (char *)(__fission_branchind(4198776 + ((long long)(short)*(ushort *)(4220336 + ((unsigned long long)(uint)xVar2 << 1)) << 2)));`
  `ldrb`/`ldrh` entry, `add x, BASE, w, sxt[bh] #2`, `br`. Mostly the table
  base is in the block; the entries are 1 or 2 bytes, so nothing ends the
  table but the guard.

Counts at `6e0bbe751` (`fission_cli decomp --all`, functions whose output has
the shape; scratch scripts `classify.py`; after-counts in section 8):

| Corpus | Shape | Functions | Programs | Projects |
|---|---|---|---|---|
| FreshBench M1 `aarch64-gcc-O2` (174 binaries, 82,465 functions) | B | 1,046 | 133 | 11 |
| FreshBench M1 `gcc-O2` (174 binaries, 69,247 functions) | A | 7 | 3 | 3 |
| RE-loop round 3 (switch_router, tiny_vm; O2 and Os) | A | 4 | 2 | — |
| RE-loop round 3 (switch_router; O2 and Os) | B | 2 | 1 | — |

Both shapes clear the >=3 functions / 2 programs / mixed-opt-level bar.

Semantic cases (`fission_cli verify --tier ground-truth`, 256 planned runs):
all six round-3 functions were `Diverged` on 3 of 3 checked runs ("machine
call #0 ... is missing from the tree": the call lives in a case body that was
never decoded).

## 2. Owner Proof

- [x] SLEIGH/raw p-code: the post-decode resolver
  (`fission-sleigh` `runtime::lift::resolve_indirect_branch_dispatches`) is the
  first owner that decides a dispatch has no targets. Its evaluation is
  block-local, so a base held in a register written by another block is
  unknown, and it reads only 4/8-byte entries.
- [x] Builder/materialize: `switch_table::recover_switch_discriminant` cannot
  name the table either (it sees `Var(r13)`, or a narrow entry it does not
  model), and with targets but no case map the builder numbers cases by
  position and switches on the loaded *target address* (`switch (xVar723)`).

```text
block_15 @ 0x3e695      ; x86-64, the dispatch
  IntMult  u9200 <- rax, 4
  IntAdd   u9400 <- r12, u9200          ; r12 = 0x5e120 written in block_10
  Load     u23c00:4 <- u9400
  IntSExt  rax <- u23c00
  ...      rax <- rax + r12
  BranchInd rax

block_2 @ 0x401160      ; AArch64, the dispatch (guard: cmp w1,#0xfa; b.ls)
  Load     u4d400:2 <- x2 + (zext(w1) << 1)
  IntZExt  x2 <- u4d400                 ; ldrh
  Copy     ub400:4 <- x2:4              ; sxth reads the low half back
  IntSExt  ub600 <- ub400:2
  IntLeft  ub600 <- ub600, 2
  IntAdd   x2 <- x1(=0x401178), ub600
  BranchInd x0 <- x2
```

## 3. Generality / Invariant Proof

```text
1. A varnode the dispatch block reads before writing any byte of it holds, on
   entry, the constant every executable path into the block agrees on
   (conditional constant propagation over the decoded CFG; the existing
   ConditionalConstantAnalysis, which had no consumer).
2. A read of the low bytes of a widened table entry, no narrower than the
   entry, is still that entry (which bytes are low comes from the byte order).
   A read sees the last write that touched any of its bytes.
3. A table of 1- or 2-byte entries is exactly as long as the range check on
   its index proves: the dispatch's only predecessor ends in a conditional
   branch, one edge into the dispatch, whose condition -- evaluated with the
   p-code itself for index values 0..=4096 and a spread of large and
   sign-boundary values -- admits exactly 0..n. A signed compare admits
   "negative" indices and proves nothing.
4. Facts from outside the dispatch block hold for the CFG they were computed
   on. Each such dispatch is re-resolved on the final CFG, with every
   recovered edge attached, and dropped if the answer changes. A dropped
   dispatch loses its edges: the decode entries only it claimed are taken
   back, and its BranchInd keeps no successor.
5. No outside fact holds while some indirect branch's own targets were not
   resolved: the CFG builder wires such a branch to the union of every
   indirect target in the function, which says nothing about where it really
   goes, so it is a path the CFG does not show. The decoder asks whether each
   `BranchInd` is a resolved dispatch; the builder, which has only the CFG,
   asks whether each other `BranchInd` has successors of its own -- one on the
   union contains the dispatch's, or is contained in them when the dispatch is
   the one on the union. The facts stand together: when the final check
   refutes one dispatch, its targets become unknown and every dispatch read
   with outside facts is dropped.
6. Once a table entry is loaded, the only thing added to it is the constant
   its displacements are from. Anything else -- an unknown register, a value
   from an op the reader does not model -- makes the target unknown.
7. The guard is evaluated over a straight run of p-code only; a branch inside
   the run makes the answer unknown.
```

Limitations:
- Invariant 3 is checked by sampling (0..=4096 and 11 large or sign-boundary
  values), not proved. A guard admitting `i < n || i == K` with `K` above 4096
  and outside the samples would pass.
- The builder's side of invariant 5 reads it from successor sets. A function
  whose only indirect branch was never resolved by the decoder, but whose
  union of indirect targets happens to be exactly what that branch's table
  reads with entry constants, would pass it. That union is then the CFG the
  constants were read on, the same self-consistency the decoder's final
  check accepts.

ISA-agnostic check (ADR 0009):

- [x] No calling convention or ISA enum in any condition. The compare is never
      pattern-matched: x86 `cmp/ja`, AArch64 `cmp/b.hi`/`b.ls` and any other
      flag lowering are evaluated the same way.
- [x] Byte order comes from the binary.
- [x] Synthetic tests state the CFG/dataflow shape only.

Comparable coverage:

- Similar shape 1: x86-64 hoisted 32-bit relative table (fixture + round 3 + M1).
- Similar shape 2: AArch64 byte/halfword tables, base local or hoisted (fixture + round 3 + M1).
- Synthetic invariant tests: `fission-sleigh` `runtime::lift::dispatch_cfg_tests`.

## 4. Risk And Ownership Check

- Existing owner: the decode fixpoint (`run_indirect_branch_fixpoint`) and its
  resolver; the builder's `lower_branchind_switch_expr` /
  `infer_branchind_targets_from_jump_table_expr`. Both extended in place, no
  new pass.
- Shared substrate: [x] CFG fact (single predecessor, guard edge),
  [x] P-code semantic contract (the guard is evaluated, not matched),
  [x] Def-use (entry constants from SCCP).
- `ConditionalConstantAnalysis` gains `value_after_ops` (evaluate a straight
  run of ops from a seeded state); its fixpoint is unchanged.
- Owner-to-owner dependency: `fission-sleigh` already depended on
  `fission-pcode-ir`; no new crate dependency.
- Known cases that must not change: a dispatch the block-local reader already
  resolves is resolved as before (that path runs first, and its evaluation
  gets no byte order, so partial reads stay unknown there), except where
  something other than a constant is added to the loaded entry (invariant 6),
  which `main` read as if nothing were added.
- The builder's own narrow-table reader was removed in review: no fixture or
  corpus row reached it (no bound is found for these selectors), and the
  case map comes from the existing emulator fallback.
- The printer now ends a block whose last statement is a label with `name: ;`:
  `name: }` is C23-only, and when a C parser could not recover from it the
  function was lost to FreshBench's scorer (9 rows of the first sweep).
- Not covered: a base in a callee-saved register that a call in the loop
  passes through. SCCP drops every register at a call, so these stay
  unresolved (4 of the 7 M1 x86 rows, 124 aarch64 functions; section 8).

## 5. Validation Matrix

- [x] Targeted invariant tests (each watched failing with its fix broken):
  - `cargo nextest run -p fission-sleigh dispatch_cfg_tests`
  - `cargo nextest run -p fission-pcode-ir value_after_ops`
  - `cargo nextest run -p fission-pcode switch_table`
  - `cargo nextest run -p fission-decompiler hoisted`
- [x] Crate gates: `cargo nextest run -p fission-pcode-ir -p fission-sleigh -p fission-decompiler -p fission-pcode -p fission-midend-structuring`
- [x] Verify: see the PR body (round-3 rows, fixtures).
- [x] Corpus remeasure and FreshBench sweep diff: see the PR body.
- [x] Boundary audits: `scripts/check/pass_gate_patterns.sh`, `scripts/check/owner_boundaries.sh`.

## 6. AI Review / Prompt Firewall

- [x] No other model was asked for implementation advice.
- [x] Ghidra/vendor not consulted for output style.

## 7. Review Notes

- [x] No binary/function/address/corpus guards in production code.
- [x] No semantic claim from benchmark-only edits.
- [x] No duplicate owner: the builder reuses the same SCCP for its own
      expression rebuild instead of carrying a second constant analysis.

## 8. Results

Remeasured on the same 348 binaries, at `ac3e662c2` and again after review at
`9beeb84ec`:

| Corpus | Shape | Before | `ac3e662c2` | `9beeb84ec` |
|---|---|---|---|---|
| M1 `aarch64-gcc-O2`: unresolved narrow table, any rendering | B | 1,519 functions / 145 programs | 124 / 114 | 131 / 117 |
| ...of those, gained a `switch` | B | — | 1,388 | 1,387 |
| M1 `gcc-O2`: hoisted relative cast-call | A | 7 / 3 | 4 / 2 | 7 / 3 |
| Functions with fewer `switch`es than base | — | — | 0 | 0 |
| RE-loop round 3 | A+B | 6 lost | 0 lost | 0 lost |

Second review round (`4ffbf0056`): invariant 5 now asks whether each
indirect branch is a resolved dispatch, not whether it has successors (the
union wiring always gives it some). On the same 348 binaries, `gcc-O2` output
is unchanged. On `aarch64-gcc-O2`, 133 functions lose switches they had at
`9beeb84ec` (3,365 → 2,661 switch statements), none below base. 114 of them
are one CDP8 library function linked into 114 programs. In each, another
dispatch is dropped or never resolved, so no table read with outside facts is
trusted.

The `ac3e662c2` shape-A gains were not real. Their dispatches were already
dropped at the final re-check, but the dropped dispatch kept the CFG builder's
union wiring. Once the drop removed the edges, all 7 M1 rows stay unresolved:
each has a callee-saved base across a call. On M1, shape A is recovered only
for bases that no call crosses: the fixtures and the round-3 rows.

`verify --tier ground-truth` (256 planned runs):
- `switch_router` O2 goes from Diverged on 3 checked runs to Equivalent 256/256, on both x86-64 and AArch64.
- `tiny_vm` O2 goes from Diverged 3/3 to 254 agreeing and 2 diverging of 256.
- The Os rows still diverge, on a call dropped after a shared tail; this is pre-existing.

FreshBench M1 sweep over the whole corpus (285,875 rows): 2,028 output hashes changed.

| Arch | Changed rows | Mapped instructions | GED Δ |
|---|---|---|---|
| aarch64 | 431 | +45% | +23,596 |
| x86-64 clang | 103 | +52% | +3,340 |
| armv7 | 1,494 | flat | −1,788 |

- On aarch64 and x86-64 clang, the case bodies are now present, and they are over-noded the way the rest of the output is.
- On armv7, Thumb `tbb`/`tbh` switches now switch on the index instead of the target address.
- Total GED rose by 0.35%; perfect rows are unchanged (97,931).
- Decompile CPU rose 2.0%.
- 9 rows became `output_has_no_function`. The cause is a pre-existing printer construct, a label with nothing after it before `}` (C23-only). tree-sitter cannot always recover from it; with `name: ;` every one of those rows parses. The PR body has the full numbers.

## Finding: `transfer_leaves_function` claims "leaves" without evidence

`PreviewBuilder::transfer_leaves_function` (`fission-pcode/src/midend/builder/mod.rs`)
returns true for every `BranchInd` block with no successor in the lifted CFG,
and the caller then ends the path with `return`. "No successor" covers two
different facts: the targets were resolved and all lie outside the function (a
tail jump), and the targets are unknown. Only the first is evidence of leaving.

At `6e0bbe751`, every unresolved indexed-table dispatch got the `return`:
`aarch64-gcc-O2` 1,194 of 1,194 lines, `gcc-O2` 2 of 2 (the shape-A cast
calls are also printed as `return`; which path prints them was not traced). A table load indexed by a bounded
selector is evidence of the opposite: its targets are case bodies inside the
function. Not changed here (presentation, out of scope); a fix would carry the
resolver's own verdict -- resolved-external vs unresolved -- to the builder and
print an unresolved dispatch as an opaque computed jump without a `return`.
