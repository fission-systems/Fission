# Decompiler Change Proposal: copy a join's value on the edges that never assign it

Template: `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` (ADR 0006). One of the
repairs that step 1 of
[the linear FCS planner](2026-12-25-fcs-linear-planner.md) (section 8) lists.
First written for #2689.

## 1. Baseline Row Anchor

- Binary: clang -Os, x86-64 (`mbuesch__razer/_fbbuild__librazer__librazer.so.1`)
- Address: `0x6bda`
- Command: `fission_cli verify --tier ground-truth --runs 32`, with FCS forced
- Current output summary: a loaded counter is tested, reloaded in one arm only,
  and stored back incremented. The store reads a variable that only that arm
  assigns.
- Semantic cases: `diverged`, 10 runs checked ("read of undeclared variable")
- Failure category: silent wrong output (a value never reaches its reader)
- FreshBench: not measured, no M2 corpus frozen yet.

## 2. Owner Proof

- [x] Builder/materialize: the missing assignment.
- [x] Normalize: a copy moved over another assignment (section 3, last rule).

Evidence:

```text
rax = m->count;           // read at the join under xVar15
if (rax == 0) { ...; xVar15 = m->count; }
m->count = xVar15 + 1;    // unassigned when rax != 0
```

The builder names a join while it lowers the incoming writes one block at a
time. A write lowered before the name existed keeps its own name, and nothing
assigns the join's name on that path. The body leaves the builder in this form,
so no later owner creates the fault.

## 3. Generality / Invariant Proof

Generalized rules:

```text
1. A register read at a join has, on each edge, the value of the last write
   that reaches the edge. If the first lowering reads the join's name on a path
   that has not assigned it, that value is copied to the name: on the edge when
   one variable still holds it there, otherwise at the end of the block of each
   write that reaches it.
2. A copy stands only where no path has assigned the name yet. Every read it
   can reach read an unassigned variable before.
3. All edges of all joins read under one name get their value, or none does. A
   name assigned on some edges only looks like the owner of the join, and a
   later merge of names drops the value the other edge brought.
4. One name stands for one storage; otherwise no copy is planned.
5. The second lowering is kept only if every block is the first lowering's
   statements plus the planned copies.
6. Normalize moves a `v = param` copy above an earlier use only when no other
   assignment of `v` can reach that use: none before the copy in the text, at
   any depth, and none anywhere when a loop or an earlier label lets control
   come back. Only assignments in the copy's own list used to count.
```

ISA-agnostic check (ADR 0009):

- [x] Not gated on a calling convention or ISA. Call-preserved registers come
      from the cspec, call results from the recorded carriers.
- [x] Synthetic tests state the CFG and dataflow shape.

Comparable coverage: section 5 lists the functions whose verdict improves in
six projects, compiled by gcc and clang at several levels.

## 4. Risk And Ownership Check

- Existing owner: `join_web.rs` renames a whole web and rebuilds once. It
  declines these joins, whose writes are not in one repairable web. The new
  planner (`builder/split_joins.rs`) runs only when no web is repaired, and
  uses the same checkpoint, work meter and rebuild.
- Shared facts used: reaching definitions and p-code predecessors.
- New owner-to-owner dependency: none.
- Telemetry: unchanged. `FISSION_JOIN_WEB_DIAG` prints planned copies.
- Cost: a function with a planned copy is lowered twice. The second lowering
  runs in the work the first one left, and is dropped when it does not fit.
- Not repaired: a join with an edge that brings the entry value, a partial or
  guarded write, or a value a call may have replaced; a name that holds an older
  value on the edge, as in most loops.

## 5. Validation Matrix

- [x] Targeted tests: `cargo nextest run -p fission-pcode split_join` (11) and
      `-p fission-midend-normalize param_aliases` (5). Each rule was switched off
      in turn and its test seen to fail.
- [x] Crate gate: `cargo nextest run -p fission-pcode -p fission-midend-normalize`.
- [x] `verify --tier ground-truth --runs 32` on every function whose output
      changes, in twelve x86-64 binaries, fourteen armv7 and AArch64 binaries and
      the CI sample, on the default path and with FCS forced:

| Before -> after, all three sets | Default | Forced FCS |
|---|---|---|
| `diverged` -> `equivalent` | 4 | 3 |
| `suspect` -> `equivalent` | 5 | 4 |
| `diverged` or `suspect` -> `inconclusive` | 25 | 19 |
| `diverged` -> `suspect` | 5 | 5 |
| `diverged` in both | 98 | 96 |
| other, unchanged category | 197 | 195 |
| `harness` -> `inconclusive` | 1 | 1 |
| newly `diverged` or `suspect`, or `equivalent` lost | 0 | 0 |

- [x] Anchor row, FCS forced: `diverged` (10 checked) -> `inconclusive` (19
      checked, none disagree). Not claimed as proven equivalent.
- [x] Reproducer for rule 3 (x86-64, clang -Os): without the rule `diverged`,
      with it the output of the base.
- [x] Reproducer for rule 6 (armv7, clang -O1): `diverged` (17 checked) before,
      `equivalent` (32 checked) after.
- [ ] FreshBench: not measured, no M2 corpus frozen yet.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice? The change was written with
  Claude Code from #2689's commits and the structural descriptions above. No
  rule names a function, address, binary or compiler.

## 7. Review Notes

- [x] No hardcoded binary, function, address or corpus guards.
- [x] No claim from dashboard or benchmark-only edits.
- [x] No new metric; the planner reuses the join web's rebuild.
