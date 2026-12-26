# ADR 0038: One structurer: the FCS architecture

**Status:** Accepted, 2026-12-22 (the owner set the direction, the roadmap, the
removal conditions and decision 5); decisions 1 to 5, steps P1 (its PHI half)
and P3 to P5 and the removal conditions amended 2026-12-25  
**Last verified:** 2026-12-24, against the change that lands the structurer
behind `FISSION_FCS` on its own (see "What has landed" below)  
**Related:** [ADR 0006](0006-decompiler-quality-change-gate.md),
[ADR 0009](0009-isa-agnostic-semantic-rules.md),
[ADR 0011](0011-hir-presentation-contract.md),
[ADR 0021](0021-dir-is-a-verification-tool.md);
`docs/proposals/2026-12-19-fcs-p0a-formal-spec.md` (the FCS rules),
`docs/proposals/2026-12-21-fcs-coverage-extension.md` (the constructs in detail;
the roadmap below sets the order)

## What has landed

**Amended 2026-12-25**, see below.

The FCS module, its `StructuringHost` adapter, the `FISSION_FCS` hook (default
off, default output unchanged), per-edge `return`, tail jumps, `switch`,
decision 5 below, and the global-storage condition fold, applied only to a body
FCS nested.

FCS was built on the branch of PR #2689, which also carries repairs to the
default path: in the host builder (edge copies, selects at a merge, carriers,
stale reads, the whole-register per-edge return and two branch-condition and
return reads) and in `fission-midend-normalize` (keeping simultaneously live
variables apart, the global-storage condition fold on the default path, return
types, extended integers as address roots). **Those are not merged**; they stay
in #2689. The
`verify` and FreshBench numbers in this ADR and in the FCS proposals were
measured on that branch, with them, and are not results of the code in `main`.

## Context

Control flow is structured today by several drivers (SESE, match-fold, DREAM
variants, RegionIdentifier, SAILR). Each builds a body, the bodies are scored,
and the best one is lowered a second time. Afterwards another layer
(`finalize_post_layout_body`) rewrites the structure again. No single place
decides the shape of the output.

The owner's goal is one structurer of our own, better than what it replaces.
FCS has the property we want to keep: it places every block once, and a checker
that shares no code with the planner refuses anything else. It cannot be the
only structurer in its present form. What was measured (twelve x86-64 binaries,
`decomp --all`; 6,813 functions with more than one block reach structuring):

| Fact | Number |
|---|---:|
| Functions FCS can plan as one flat problem (no loop, at most 12 blocks) | 4,484 (66%) |
| Functions with a loop | 1,711 |
| Loops / loops with more than one exit | 4,266 / 1,434 |
| Functions over 64 blocks (largest: 418) | 198 |

The flat limit is not a constant to raise. The chart is a dense table over block
sets, `2^n` entries, and 289 functions of 12 blocks or fewer already run out of
the Exact budget. Adding loops and `switch` to a flat planner would leave every
large function to a fallback, which is the arrangement we want to end.

Splitting the function first changes the picture. Loops become one node each,
innermost first; what remains is cut into single-entry pieces of at most 12
nodes:

| Every piece fits in 12 nodes | Functions |
|---|---:|
| no splitting | 4,484 (66%) |
| loops + pieces with at most one exit | 6,314 (93%) |
| loops + pieces with several exits | 6,746 (99%) |
| still too large | 67 (1%) |

This counts sizes in a script; no code was structured this way yet.

## Decision

### 1. One rule everything else follows from

**Amended 2026-12-25**, see below.

**Every block is placed once, and every edge of the function's CFG is realized
exactly once, in one of a closed list of ways:**

| Realization | Printed as |
|---|---|
| Flow | falling through, or being nested in an arm |
| Jump | `goto` |
| Leave | a `return` for that edge, or a tail jump |
| Break / Continue | leaving or repeating the innermost loop |
| Case | entering a `switch` arm |

A new construct is a new row: how the edge is printed, what it costs, and one
checker clause. It is never a second planner or a special case after the fact.

### 2. Five stages, one direction

**Amended 2026-12-25**, see below.

```text
host CFG -> View -> Partition -> Plan -> Emit -> Check -> body
```

| Stage | Owns | Does not do |
|---|---|---|
| **View** | the abstract graph, and every question put to the host: terminators, bodies, the value each edge into a shared `return` carries, tail jumps, jump tables | choose a shape |
| **Partition** | the region tree: loops, then single-entry pieces; the irreducible edges that must be jumps | look at statements |
| **Plan** | the best form of one region, from the FCS rules | know which function, loop or ISA it is in |
| **Emit** | statements from the certificate tree | decide anything |
| **Check** | the whole function against the *original* CFG, by the rule in 1 | share code with the stages above |

Regions compose through the interface FCS candidates already have: an entry, one
block that must come next, and the set of jumps still open. A planned region
is one node of its parent with that interface. Lowering happens once, on one
isolated fork, and commits only if Check accepts.

### 3. Several searches, one meaning

**Amended 2026-12-25**, see below.

How FCS looks for a form may differ from region to region. What a form means may
not. Every strategy produces the same certificate grammar and goes through the
same checker, so a new strategy needs no new verification:

| Strategy | Used for |
|---|---|
| Exact | small regions: the best form there is |
| Restricted | medium regions: the best form within a chosen family |
| Bounded | large regions: the best found within a budget counted in rule applications, never in time |
| Hierarchical | a function split into regions, each planned by one of the above |
| Certified fallback | nothing better was found: every edge a jump, still with a certificate and still checked |

### 4. It always answers

**Amended 2026-12-25**, see below.

FCS stops declining. An edge that has no better form is a `goto`, which is always
legal:

- an irreducible edge is cut in Partition. The node splitting done today before
  structuring copies blocks, so it does not run in front of FCS;
- a region over the limit is planned under a budget, at worst as all gotos;
- a jump with no resolved targets is a leaf that prints what the host says.

The certified fallback is what makes this safe: it is not a second path but the
worst certificate. If Check refuses a body, that is a bug in FCS and is reported
as one; the user then gets the existing linear output.

### 5. Nothing restructures afterwards (accepted by the owner 2026-12-22)

**Amended 2026-12-25**, see below.

`tail_dup`, `guard_invert`, `join_layout` and `sink_span` do not run on an FCS
body. If one of them does something a reader wants, it becomes a rule or a cost
in Plan, where the checker sees it.

This is where the copies left in FCS output come from. On ten of the binaries
(495 functions whose output FCS changes), turning only `tail_dup` off:

| Repeats of an instruction already printed | Default output | FCS today | FCS, `tail_dup` off |
|---|---:|---:|---:|
| calls | 55 | 30 | **4** |
| all lines | 875 | 413 | **257** |
| gotos | 3 | 4 | 7 |

The other 257 lines are not traced. `tail_dup` buys three gotos with 26 copied
calls here; which of the two is worth more belongs in one cost function, not in a
pass that cannot see the alternative.

**Implemented 2026-12-22** as `BlockLayout::Decided`, which the structuring pass
sets when an FCS body is the one committed. Removing jumps, labels and
statements that do nothing still runs; the `else` around code that needs none is
still unwrapped. Twelve x86-64 binaries, forced FCS, the four rewrites on against
off: 655 functions differ, no `equivalent` -> `diverged` (one `diverged` and one
`inconclusive` became `equivalent`; 303 of the 655 are `unsupported` or `harness`
and say nothing). Default output is byte-identical on all twelve.

| On those 655 functions | Rewrites on | Rewrites off |
|---|---:|---:|
| lines | 12,503 | 11,163 |
| summed indentation | 8,376 | 4,864 |
| calls printed | 2,754 | 2,151 |
| `return` | 1,575 | 847 |
| **gotos** | **8** | **122** |

The gotos are the price, in 87 functions: a tail that two unrelated arms share
and that no nesting reaches. Copying a short one reads better than a jump in some
of them. That choice is now visible to one engine and belongs in Plan's cost
(P5). Counts, not a readability claim.

## Roadmap (owner, 2026-12-22)

**Amended 2026-12-25**, see below.

Each step stays behind `FISSION_FCS`, changes no default output, and stops on any
`equivalent` -> `diverged` under `verify`.

| Step | Goal | Done when |
|---|---|---|
| P0 | the loop-free FCS that exists is stable | the known failures have tests; no checker refusal on the twelve binaries |
| P1 (`return` half landed; PHI half in #2689) | per-edge `return` and PHI semantics | an edge's value reaches the reader on that edge only; View is its own module |
| P2 (done 2026-12-23) | `switch` and jump tables | the Case row; no `switch` recovered today is lost |
| P3 | loops, SCCs, irreducible CFGs | Break and Continue; irreducible edges cut in Partition, no node splitting in front |
| P4 | hierarchical search and a sparse chart | no size limit; the dense `2^n` table is gone |
| P5 | the cost function and output quality | whole-M1 distance, copies and gotos below the existing engine |
| P6 | the checker's soundness proved in Lean | a theorem over the checker's specification, under [ADR 0034](0034-formal-verification-of-core-algorithms.md) |
| P7 | the existing drivers removed | the conditions below |

P3 needs one part of P4 early: a loop has to become one node of its parent, so
the certificate learns to nest regions in P3. Searching over regions stays in P4.
Recovering `while (c)`, `do` and `for` from `while (1)` stays in normalize.

## When the existing drivers go

**Amended 2026-12-25**, see below.

Until then they are the comparison group for differential testing, not a
destination for new work. All of these, on the whole M1 corpus unless stated:

| Measure | Condition |
|---|---|
| CFGs covered | at least the existing engine's |
| Semantic regressions | no confirmed new one |
| FreshBench distance (GED) | below the existing engine |
| Copied code and gotos | both below the existing engine |
| Structuring time | at most today's total for structuring |
| Runaway search | bounded by a deterministic budget |
| Verification | every body taken has a certificate the checker accepted |

A similar distance alone is not a reason to replace anything: correctness, reach
and speed have to hold together. Standing on 2026-12-22: only the budget and the
verification rows hold. Distance is lower with FCS forced (-0.19%, with the
existing engine still covering what FCS declines), copies and gotos are lower on
the functions measured, reach and time are behind. On 2026-12-23, after P2,
no `switch` of the default output is lost on the twelve binaries, but gotos are
higher there (61 -> 165 on the functions that differ), so that row no longer holds.

## What this engine does not decide (owner, 2026-12-22)

**Amended 2026-12-25**, see below.

Three separate questions, and FCS answers one of them:

| Question | Answered by |
|---|---|
| Is it correct? | `verify`, the checkers, proofs |
| Is it well structured? | FCS |
| Is it at the level a person would write? | types, idioms, data structures, library knowledge (FKB) |

Equivalence is a constraint on every candidate, not the thing to maximise. It
cannot pick between `(x << 3) + x`, `x * 9` and `count * sizeof(Record)`: all
three pass. The same holds inside structuring: until P2, forced FCS turned 32 recovered
`switch`es into nested `if`s, which `verify` cannot object to. So P2 repaired a
loss, and the conditions above ask for quality and correctness separately.

Choosing between correct candidates by level of abstraction belongs to a later
layer, and it needs evidence: a form that claims more than the binary, its debug
data or a matched library supports (a `Record` nobody identified) is not a better
candidate but an invented fact. FCS's part is to leave that layer something to
choose from, by offering forms with a cost instead of fixing one early.

## Consequences

**Amended 2026-12-25**, see below.

- One place decides structure, one checker covers all of it, and a new construct
  has one place to go.
- Large functions get the same treatment as small ones instead of a different
  algorithm.
- **The result is no longer the best over the whole function**, only within each
  region. Cutting only at complete dominator subtrees, 649 random loop-free CFGs
  of 5 to 8 blocks lost one goto in 3 cases and none in the rest. Cutting
  anywhere lost in 9 of 772, so where to cut matters. Real functions are larger
  and were not tested. These are sums of region costs, not emitted bodies, and one
  sum came out below the true optimum, so a region's open jumps have to be
  carried into its parent. P4 repeats the comparison on real output.
- Pieces with several exits need jumps the plan cannot avoid: 3,140 in 481
  functions in the count above, before loops turn some into `break`. They are the
  last resort, after single-exit pieces.
- Loops are the largest risk: a value copied on the wrong side of a back edge is
  wrong code that looks right.
- Until P7 the old and new paths both exist, and the code base is larger.

## Amendment (2026-12-25): one planner instead of several searches

The owner approved the
[design of a one-pass planner](../proposals/2026-12-25-fcs-linear-planner.md)
on 2026-12-25. It changes the points below; the original text above is kept. The
design is not implemented yet. A "design step" is a row of its delivery table
(design section 8).

- **Copies (decisions 1 and 5).** Only a `return` with an empty body and no call
  may be copied, and such a block need not be placed on its own if every edge
  into it prints the `return`. A tail jump is printed once and other edges
  `goto` it, and no other shared tail is copied. This answers, for now, the
  choice decision 5 left to Plan's cost: the `for` loops the rule gives up are
  counted at design step 10, and the rule is revisited then (design section 11).
- **Decision 2.** There is no Partition stage: the stages are View, Plan, Emit
  and Check. The planner handles loops itself (design section 2.3), and the
  composition of region candidates in decision 2's text was the chart's. The
  View does choose part of the shape, with the `switch` and `&&`/`||` folds
  (design section 2.5), so "choose a shape" is no longer outside it.
- **Decision 3.** One planner plans every region in one pass over the dominator
  tree. The exhaustive search leaves production at every size and stays as a
  test reference for up to 7 blocks (owner, 2026-12-25). Evidence: 135 gotos for
  the exhaustive search against 136 for one pass on 473 distinct real graphs of
  at most 7 blocks [model: counted by a throwaway script, not by Fission code].
- **Decision 4.** An irreducible edge is a `goto` chosen by the planner, which
  has no budget to run out of; the all-goto certificate is a test control, not a
  fallback. The linear lowering stays for a body the checker refuses, and a
  function the View refuses (design section 2.7) also gets it, with a counted
  reason: only the planner never declines.
- **Roadmap.** P3 is design steps 2 to 7. P4 (hierarchical search, sparse
  chart) is dropped. P5 is design steps 8 to 10, and its whole-M1 condition no
  longer applies. FCS chooses `while` and `do`, and the checker checks them;
  `for` stays in normalize. Builder and normalize fixes in design steps 1, 6b
  and 10 do change default output, each in its own pull request.
- **P1, and what has landed.** P1's PHI half is design step 1 (`split_joins.rs`
  and the other three repairs that step lands) plus what the loop experiment
  names (design section 8). After that, #2689 is closed and its repairs in
  neither are not carried over. #2842 is taken apart into that section's pull
  requests and closed too.
- **Default.** FCS becomes the default (design step 11) on all of design section
  9, including `verify` with checked runs, and the owner's decision.
- **Removal conditions.** M1 is retired, and these rows are replaced:
  - "Semantic regressions": the stop rule of design section 8, on `verify` with
    checked runs.
  - "FreshBench distance" and "Copied code and gotos": the count gate
    re-measured at step 6c (design section 9), which asks at most 5% more gotos
    than #2842 and at least its `switch`es on functions both give a body. The counts
    against default output are reference.
  - "Structuring time": less structuring CPU in total and on each of the 27
    binaries timed in design section 9.
  - "Runaway search": no longer applies; the measures of design section 9 hold
    planning time.

  A quality claim or a release still waits for a frozen M2 corpus.
- **What this engine does not decide.** Choices of structure that affect
  readability are made in the View (the `switch` and `&&`/`||` folds) and the
  planner; no later layer picks among forms offered with a cost.
- **Consequences.** The result is not the best within each region either, since
  the planner does not search over whole plans. P4's repeated comparison no
  longer applies; design step 4 compares the planner with the exhaustive search.
  The point about pieces with several exits no longer applies either.
