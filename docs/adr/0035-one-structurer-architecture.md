# ADR 0035: One structurer: the FCS architecture

**Status:** Proposed, 2026-12-22 (design only; three owner decisions at the end)  
**Last verified:** 2026-12-22, against `claude/fcs-p0b-impl` at `c5487248e`  
**Related:** [ADR 0006](0006-decompiler-quality-change-gate.md),
[ADR 0009](0009-isa-agnostic-semantic-rules.md),
[ADR 0011](0011-hir-presentation-contract.md),
[ADR 0021](0021-dir-is-a-verification-tool.md);
`docs/proposals/2026-12-19-fcs-p0a-formal-spec.md` (the FCS rules),
`docs/proposals/2026-12-21-fcs-coverage-extension.md` (its stages; section 4
below reorders them)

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

### 3. It always answers

FCS stops declining. An edge that has no better form is a `goto`, which is always
legal:

- an irreducible edge is cut in Partition. The node splitting done today before
  structuring copies blocks, so it does not run in front of FCS;
- a region over the limit is planned under a budget, at worst as all gotos;
- a jump with no resolved targets is a leaf that prints what the host says.

If Check refuses a body, that is a bug in FCS and is reported as one. The
existing linear output is what the user then gets.

### 4. Nothing restructures afterwards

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

### 5. What waits

`switch` and planning speed are separate work (owner, 2026-12-22). They have a
place: `switch` is the Case row, a multi-way node in View and a rule in Plan;
speed is inside Plan, where smaller regions already change the problem.
Recovering `while (c)`, `do` and `for` from `while (1)` stays in normalize.

## Order of work

Each step stays behind `FISSION_FCS`, changes no default output, and stops on any
`equivalent` -> `diverged` under `verify`.

1. **View**: the stage as its own module, with the per-edge `return` as its first
   content. 2,481 functions have a shared `return` that carries a value.
2. **Partition** for loop-free functions, and the checker over the region tree.
3. **Loops**, starting with the test that SSA edge copies land on the right side
   of a back edge.
4. **Always answers**: irreducible edges, budgets, no node splitting.
5. **Nothing restructures afterwards**: the four passes off for FCS, one at a
   time, each measured.
6. The default flips on the four criteria of the coverage proposal, by the owner
   only. `switch` must be done by then. The old drivers are deleted after that,
   not before.

## Consequences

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
  carried into its parent. Step 2 repeats the comparison on real output.
- Pieces with several exits need jumps the plan cannot avoid: 3,140 in 481
  functions in the count above, before loops turn some into `break`. They are the
  last resort, after single-exit pieces.
- Loops are the largest risk: a value copied on the wrong side of a back edge is
  wrong code that looks right.
- Until step 6 the old and new paths both exist, and the code base is larger.

## Owner decisions

1. **Regions instead of the whole function.** Recommended: accept, with the loss
   above. The alternative keeps the optimum and cannot handle large functions.
2. **No restructuring after FCS.** Recommended: accept, one pass at a time with
   measurements. Some functions will show a `goto` where they now show a copy.
3. **The order.** Recommended: as above, so `switch` comes after loops unless it is
   picked up in parallel.
