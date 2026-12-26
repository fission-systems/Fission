# FCS one-pass planner: design

**Status:** approved by the repository owner, 2026-12-25 (decisions in section 11). Nothing here is implemented yet. **Base:** `origin/main` at `01dcaa58e`; PR #2842 at `fdda35d75`. PR #2945 (chart pruning) has merged since; it changes what the chart costs, not what it plans.
**Changes:** [ADR 0038](../adr/0038-one-structurer-architecture.md) decisions 1 to 5 (of decision 5, only the copy question it left open), roadmap steps P1 (its PHI half) and P3 to P5, the conditions for removing the drivers, and parts of "What has landed", "What this engine does not decide" and "Consequences". The ADR's amendment of 2026-12-25 lists each change.

Short paths: `fcs/` is `crates/fission-midend-structuring/src/fcs/`, `cfg_analysis/` is next to it, `pass/` is `crates/fission-pcode/src/midend/pass/`. Terms: a *join* is a block with more than one way in; a *certificate* is the tree FCS plans and the checker verifies; the *chart* is today's exhaustive search (`fcs/chart.rs`).

Claims are marked **[measured]** (a report, ADR or PR), **[model]** (a throwaway script I ran for this draft, see section 9; not Fission code) or **[inferred]**. Statements about code without a mark were read from source. **(design call)** marks a technical decision made in this draft; the owner need not rule on it, but may overrule it.

## 1. Problem, goal, non-goals

FCS plans by trying every division of the block set. No plan of 9 to 12 blocks finished within its budget, and 179 of 181 plans of 8 blocks did not either; those failures are 51.5% of FCS's instructions and produce nothing [measured before #2945, forced runs on 12 x86-64 binaries]. #2945 made planning about 17 times cheaper [measured], but the same plans still run out of budget. `main` also declines loops and more than 64 blocks. So FCS produced a body in 33% of attempts [measured, local baseline of 2026-12-24 at `7a695093`].

**Goal.** One planner that always produces a certificate, in near-linear time, for any graph the View can describe. The View itself may still refuse a few functions; section 2.7 lists every case, and each is counted. Choices that affect readability are made there and nowhere later. That is what lets the other drivers be deleted.

**Non-goals.** Better expressions, types or names; new `for` recovery; proving the checker in Lean (P6); changing default output before the owner says so.

## 2. How the planner chooses a structure

The base idea is from Ramsey, "Beyond Relooper" (ICFP 2022): nest code by the dominator tree. That paper targets WebAssembly, which can leave several nested blocks at once. C cannot, so here an edge that no C construct expresses is a `goto`.

### 2.1 Placement

Every block except the entry has an immediate dominator `D`, the last block all paths to it share.

1. A block whose only way in is a branch of `D` goes **inside that branch**.
2. A join goes **after `D`'s statement, in the same statement list**. Several joins of one `D` follow each other.
3. A block entered only by a plain jump from `D` follows `D` directly.

The planner passes down `next`, the block that comes next in the text. An edge to `next` needs no statement; any other edge that is not nested needs a jump.

**Why labels are always in scope.** The checker requires a `goto`'s label in the same or an enclosing list. Every block that jumps to a join is dominated by the join's `D`, so its text is inside the list that holds the join. This covers backward edges too. Loops need one extra rule (2.3, step 3).

### 2.2 Which edge kind

For an edge `u -> v`, the first that applies:

| Condition | Realized as |
|---|---|
| `v` is nested here, or `v` is `next` | nothing printed |
| `v` is the head of the innermost loop | `continue` |
| `v` is what follows the innermost loop, and no `switch` is in between | `break` |
| `v` only returns, and its body is empty | that `return` ("Leave", section 3) |
| otherwise | `goto` |

Tail jumps need no planner rule: the View makes them leaves (`host_term`). A `return` with a value of its own on one edge does need a View change. Today `rewrite` makes it a leaf only for a plain jump or a `switch` arm; for an arm of an `if` it appends the statement `if (c) return v;` to the block's body, where neither the fold (2.5) nor the loop forms (2.3) can see the test. **The View will give that arm a leaf node too (design call).** The statement form existed to keep graphs small for the exhaustive search, which is no longer a reason.

**`Leave` never repeats a call (design call).** It copies only a `return` whose block body is empty and whose value makes no call (`expr_has_side_effecting_call`). A tail jump is a call, so it is printed once and other edges `goto` it.

### 2.3 Loops

A loop is a block `h` that dominates the source of some edge back to it, plus the blocks that reach that edge without passing `h`. Inside, `next = h`.

**The loop's form is part of the certificate from PR 2 (design call):** `Forever`, `While` or `DoWhile`. #2842 chooses it in `loop_form.rs`, which runs in `to_pre_hir` *after* the checker accepted, and which can move a `return` behind the loop. Here the planner picks `While` when `h` is a test with an empty body and one arm is the `break`, and `DoWhile` when the last block is such a test (its body stays in the loop) and no `continue` skips it. The checker derives the edges from that form, and FCS does not rewrite the loop after the check. Normalization still may, as for any driver: `recovery/for_loops.rs` turns some `while` loops into `for`. The checker vouches for the structured body, `verify` for the final text. No `return` has to move: it is a leaf node, so it can be the follow block.

1. **Choose the follow block** `f`, where `break` leads **(design call)**. Candidates: no follow; the target outside `h`'s dominator subtree with the most exit edges; and the blocks outside the loop whose immediate dominator is in it, at most 8: those that hold the most loops first, then those with the most ways in. For each, *held* is `h`'s dominator subtree without what `f` reaches. Minimize, in order: loops in *held* that are no part of `h`'s own cycle; edges that need a `goto` (they leave *held* and do not go to `f`, or go to `f` from inside a `switch`); blocks held; reverse postorder.
2. Blocks reached only from the loop stay inside, so `if (bad) return -1;` prints where it happens.
3. The follow block moves out, behind the loop. So does **everything reachable from it that would otherwise stay inside**, or its label would be out of scope.
4. If the follow block is not `next`, one jump stands behind the loop (`After` in #2842).

The first criterion was added on 2026-12-26. With fewest `goto`s first, loops in a row that share a cleanup exit nested in one another, ten of them at depth 11: the shared exit became the follow block of the first loop and held all later code inside it. A loop printed inside a loop it is no part of misleads a reader, and the extra `goto`s are the ones such source has. The criterion holds among the candidates tried, and a loop has one follow block: of two separate parts behind a loop that each hold a loop, one stays inside. On 336 distinct real cyclic graphs of up to 16 blocks, 4 plans changed and the total went from 77 to 81 `goto`s.

Step 1 is close to #2842's `Partitioner::extent` but not the same. That one asks first whether the loop outgrows the planner's room, which no longer matters, and tries every entered block of the exit tails, keeping a target only if an edge that leaves the held blocks leads to it; a block deeper in a tail is left out here because the tail's own first block releases at least as much. PR 5 tests that against `partition.rs`.

### 2.4 Irreducible graphs, `switch`

- **Irreducible.** No entry of a multi-entry cycle dominates the others, so the cycle is not a loop by 2.3. Its blocks are ordinary joins and the backward edge is a `goto`. No block is copied and no edge has to be cut first.
- **`switch`.** Each target with one way in is an arm; a target shared between arms is a join and stands after the `switch`. As today, a case never runs into the next; that costs a `goto` when the source did fall through. How often is not measured.
- **A comparison tree becomes a `switch` only up to a bound:** the sum of its comparison depths, which is what the check walks, may be at most 65,536 (361 comparisons in a row, or a balanced tree with 4,096 ways out). A larger one stays as comparisons.

### 2.5 Choices that affect readability

| Choice | Rule | Why |
|---|---|---|
| Order of several joins | respect forward edges; then the join most preceding edges fall into; then one that ends the function; then reverse postorder | fewer jumps |
| Guard or `else` | let *first* be the first join of `D` in the text, or `next` if `D` has none. An arm *reaches the code after the `if`* when an edge at the very end of its text leads to *first*, or when it is a bare edge to *first*. An edge from the middle of the arm, or to a later join, is a `goto` either way and does not count; **nor do backward edges (design call)**, so an arm ending in `continue` does not reach it. If one arm does not reach it, the other is not nested; if neither does, the larger one is not nested | `if (bad) return;` instead of nesting the rest |
| Loop follow block | 2.3, step 1 | keeps the rest of the function out of the loop |
| Shared `return v;` with an empty body and no call in `v` | printed at each edge that would be a `goto` | shorter than the jump; no work is repeated |
| Copying any other shared tail | **rejected** | `tail_dup` saved 3 gotos and printed 26 more calls on 495 functions [measured, ADR 0038] |
| `a && b`, `a \|\| b` | folded in the View, before planning (below) | the grammar cannot say it, so it becomes a `goto` or a nested `if` |
| Nesting deeper than 64 **(design call)** | an arm that starts at a host block is placed as a join of `D`, in `D`'s own list, and reached by `goto`; a loop's backward edge becomes a `goto` | always legal, and bounds later recursion. A leaf without a host block has no label, so it stays nested: one more level, never more |
| A jump to an empty block at the end of a list | prints `L: ;` **(design call)** | the printer does this already (`terminate_trailing_label`). No edge threading: the checker would have to accept edges the graph does not have |

**Short-circuit conditions** are the largest known gap. The existing drivers fold them (`conditionals/short_circuit.rs`); FCS does not. The View already folds comparison chains into a `switch` before planning (`fcs/dispatch.rs`), so this belongs beside it: two tests that share a target become one node, only when the second block's body has no statement left after lowering.

**Order inside `rewrite` (design call):** comparison chains to `switch` first, so the fold cannot break one up; then the fold, on the original edges; then the edge returns, as leaves. The fold compares where an edge *ends*: a block, or an own `return`. Two edges with equal own `return`s and no call in the value share a target, which gives `if (a || b) return v;`.

How much this fold and the shared-`return` rule can matter [model]: on the 1,394 distinct loop-free graphs FCS was given in the forced runs over twelve binaries, a one-pass plan has 1,305 gotos, 743 of them to a returning block. Folding every short-circuit shape leaves 874, 506 of them to a returning block. The gains are upper bounds: block bodies were not available, and a non-empty body blocks either rule.

### 2.6 Cost

Dominators are Lengauer-Tarjan's, in `ImmDomTree::from_entry`; the iterative algorithm used there before was quadratic on functions with many loops. Placement visits each edge once. Follow selection does not walk the loop: the tails outside it are disjoint dominator subtrees, so each of the at most 10 candidates is priced on a small graph with one node per tail, and an edge is read once per loop it leaves. The edges leaving a subtree are counted for all subtrees in one pass beforehand. Join ordering sorts; 1,314 of the 1,394 graphs have at most 2 joins at any block, and the maximum is 8 [model]. There is no budget to exhaust, so no "out of budget" result.

### 2.7 What the host does not give plainly

All **(design call)**. "Refused" means linear output and a counted reason, never a guess.

| Case | Representation |
|---|---|
| Landing pads | extra entries. A node without text stands above block 0 and the pads, so a block shared by several entries is a join at the top level and its label is in scope. Pads stand after the function's code, always labelled; nothing may fall into one |
| Unreachable blocks | left out, and the checker confirms with its own walk that no entry reaches them. If the function has an unresolved indirect jump they become extra entries instead, because that jump may lead there |
| A `Cond` with equal targets | a plain jump. If the condition makes a call, it stays as a statement at the end of the body |
| A jump table that is not whole | a `switch` on the jump's target, one `case` per known successor labelled with its address (as #2842's `fdda35d75`), and the host's indirect-jump statement as `default`. With no successor, that statement alone, as a leaf |
| Terminator and successor list disagree | an edge only in the list is ignored: the terminator is what runs, and the extra edge can only have made values more careful [inferred]. An edge only in the terminator is refused: the host computed values without it. Whole graphs (PR 7) remove the known cause |
| A tail jump whose statement does not end in a `return` | fixed in the builder: `emit_unsupported_control_surface` must end every transfer that leaves the function, as `end_path` does for most. Refused until then |
| A shared `return` whose body does more than move registers, with a value per edge | each way in gets a node `t = v;`, then the join runs its body once and returns `t`. The host gives such values only when the join neither stores nor calls, so the order is safe. Refused if a value makes a call or some way in has none |

**What PRs 2 and 3 must already allow:** a certificate is a *list* of entries, each with a region (only block 0 until PR 10), and a node need not be a host block. The other cases are View changes.

## 3. What changes and what stays

**Certificate (`fcs/cert.rs`).** Taken from #2842: `Exit::Break`, `Exit::Continue`, `Region::Loop { body, after }`, `After`. New: `Exit::Leave(edge)`, the loop's form, and a list of entries. `Sequence` becomes a list, so a long function is not a deep tree.

**Size.** Three limits go. Blocks: `u64` sets in `cfg.rs` (`MAX_BLOCKS` = 64, `Term::Switch`), `cert.rs` (`Region::own`, `Arm::own`), `emit.rs` (`CaseTable::targets`), `check.rs`, `view.rs`, `dispatch.rs` and `check_dispatch.rs`. Edges: `u128` sets in `cfg.rs` (`MAX_EDGES` = 128). Arms: `Edge.slot` is a `u8`. They become vectors and wider integers. The sets in `chart.rs`, `rules.rs` and `oracle.rs` may stay, as those become test code.

**View.** From #2842: cyclic graphs, and a capture order that ignores backward edges. New: a leaf node for every own `return`, the short-circuit fold, and section 2.7.

**Emit.** From #2842: `Loop`, `Break`, `Continue`. New: print `Leave` and the loop form the certificate names. `loop_form.rs` is not ported; its tests are.

**Stays:** block bodies are host-lowered once and never re-lowered; one isolated fork commits only if the checker accepts; `BlockLayout::Decided`.

**Checker.** It stays independent: it must not read the planner's dominators, loops or join order. Today `check` works in three steps: it expands the certificate into a list of items, requires the emitted abstract statements (`emit::Stmt`) to equal that list, and rebuilds the control flow from the *list* to compare it with the graph. So the graph comes from the certificate, and the text is tied to it by equality. The step after, `to_pre_hir`, is not checked; with the loop form in the certificate it only translates statement by statement.

| Must verify | Status |
|---|---|
| a loop's end and `continue` lead to its head; `break` leads behind it; no `break` inside a `switch` of that loop | in #2842's `check.rs` (`Around`, `flow`, `check_loop_heads`) |
| `While` / `DoWhile`: the test is that block's, its polarity is right, its body stands where it runs, no `continue` skips a last test | new, in PR 2 |
| `Leave`: the target is a return with an empty body and no call, and the printed value is that block's own | new |
| a returning block may be missing only if every edge into it is a `Leave` | new; relaxes "every block exactly once" |
| a folded condition sends every outcome of its tests to the original target, in the original order, and the absorbed block has no body and one way in | new clause in `check_view` |
| the same guarantees without quadratic work: `check_place` scans all view nodes per block, `compare_switch` scans all cases per arm | rewrite, same meaning |

The checker proves that edges and bodies are preserved. It does **not** prove that a value is assigned on the right side of a backward edge; only `verify` can show that (section 8).

### What can be ported from #2842 alone

`fcs/` at the base commit is identical to `fcs/` in #2689, so #2842's loop work applies there directly. #2945 has since changed `cert.rs`, `cfg.rs`, `chart.rs` and `rules.rs`; the port must keep its certificate order (`cmp_canon`) in step with the new variants while the chart exists.

| Part | Port |
|---|---|
| `cert`, `check`, `emit` (with the loop form moved into the certificate), the View's capture order, the interpreter in `tests/integration/fcs_loops.rs` | alone, first |
| `partition.rs`, `assemble.rs`, loop rules in `rules.rs` | not to production; the follow rule moves into the planner, and the module is a useful test reference |
| `pass/whole_graph.rs` and the builder's `WholeGraph` switch | separate PR; needed for irreducible functions, because the builder drops those edges before FCS sees them |
| `remove_unread_entry_saves`, the widening fix, `case` labels from the table | separate PRs; they change default output. The first is needed: without it a real loop broke one `equivalent` function |

## 4. The exhaustive chart

**Decision: remove it from production at every size; keep it as a test reference for up to 7 blocks.**

On the 473 distinct real graphs of at most 7 blocks, exhaustive search needs 135 gotos and one pass needs 136; 23 graphs have the same gotos but nest deeper. On 1,200 random graphs of 5 to 7 blocks it is 1,329 against 1,334 [model]. From 8 blocks up the chart almost never finishes. What would reopen the decision: the Rust comparison in PR 4 showing a shape the one-pass rule gets wrong repeatedly. The answer would then be a better rule, not a search.

ADR 0038's "certified fallback" (all gotos) is no longer needed, because the planner answers for every View; it survives only as a test control (section 8). If the checker refuses a body, that stays a bug and the user gets the existing linear output. **So the linear lowering stays after the other drivers go.**

## 5. Reuse from the crate

| Existing | Use |
|---|---|
| `cfg_analysis::ImmDomTree`, `util::compute_rpo` | yes, with an explicit entry: it takes blocks without predecessors as roots and uses block 0 only if there are none, which is wrong when the entry is a loop head and an unreachable block exists |
| `DomTree`, `PostDomTree` | no: they store a set per block, which is quadratic |
| `SccAnalysis` | not needed; it also recurses per block |
| `loop_analysis::LoopBody`, `TraceDag`, `follow.rs` | no: they encode the old drivers' choices |
| `fcs/view.rs`, `dispatch.rs`, `check_dispatch.rs`, `emit.rs`, `host.rs` | yes, widened |

## 6. Worked examples

Capital letters are block bodies, `X?(T,F)` a two-way branch. The planner gave these shapes in the model; the second and third are also expected shapes in #2842's `fcs_loops.rs`.

**1. Two joins, one real jump.** `A?(B,C)  B?(D,E)  C->E  D->F  E->F  F return`

`E` and `F` are both dominated last by `A`, so both follow its `if`, `E` first.

```c
A;
if (a) { B; if (b) { D; goto F; } }   // if F's body is empty: "return x;"
else { C; }
E;
F: F; return x;
```

**2. Loop with an error exit.** `A->H  H?(B,X)  B?(R,L)  R return -1  L->H  X->Y  Y return`

The exits lead to `R` and `X`. Neither needs a `goto`. Moving `X` out leaves fewer blocks inside (`Y` goes with it), so `X` is the follow block.

```c
A;
while (1) {
    H;
    if (!h) break;          // the form is While, "while (h)", if H's body is empty
    B;
    if (b) { R; return -1; }
    L;
}
X; Y; return;
```

**3. A cycle with two entries.** `A?(B,C)  B->C  C?(B,D)  D return`

Neither `B` nor `C` dominates the other. Both are joins of `A`; nothing is copied.

```c
A; if (!a) goto C;
B: B;
C: C; if (c) goto B;
D; return;
```

## 7. Alternatives considered

| Alternative | Why not |
|---|---|
| **Hierarchical exhaustive search** (ADR 0038 P4): cut into pieces, search each | The census says 99% of functions cut into pieces of at most 12 nodes, but the chart does not finish at 9 to 12. Pieces of at most 7 were never counted, and there the search gains 1 goto in 473 graphs. It also needs rules for where to cut, which lost gotos in 9 of 772 random graphs [measured, ADR 0038]. |
| **Search over intervals of one block order** (`Restricted` mode) | Polynomial, but still a search with a budget, and it depends on the order it is given. The one-pass rule is what a good order would give. |
| **Improve and merge the existing drivers** | They produce no certificate, so no checker can vouch for the body, and choosing between them still needs a score and a second lowering. |

## 8. Delivery

Everything runs behind `FISSION_FCS`. Default output does not change until step 11, except in separate builder and normalize fixes (steps 1, 6b and 10), each its own PR. Every step runs the crate tests, a negative control for each new test, and, when FCS output changes, `verify --tier ground-truth --runs 32` on every differing function of the twelve x86-64 binaries.

**The stop rule (design call).** The *before* of a function is the previous step's forced FCS output if FCS gave it a body then, else default output at the same commit. So a function that gets its first FCS body is compared with what users see today. Any `equivalent` -> `diverged` stops the step. A function that becomes `diverged` from an unchecked verdict does not, but the PR explains each one.

**Whose fault it is** is decided by a control: the same View with every edge a `goto` (the seed plan, which the tests keep). If that diverges as well, the host's lowering is wrong, not the planner. It is then fixed at its owner in its own PR, which lands first; the step waits, and no function is excluded.

| PR | Content | Exit check |
|---|---|---|
| 1 | ADR 0038 amendment, change proposal (ADR 0006 template); the repairs **loop-free** FCS is known to need (below), one PR each | owner approval; a forced-FCS baseline on `main` with none of the known divergences left. It says nothing about loops: FCS declines them here |
| 2 | Certificate with loops, loop forms and entries; checker, emitter, interpreter tests | #2842's shape and rejection tests pass, including those of `loop_form`; forced FCS output byte-identical |
| 3 | Remove the 64-block, 128-edge and 256-arm limits from graph, certificate, checker, emitter and View | forced FCS output byte-identical where it answered before; checker time linear on synthetic graphs up to 4,096 blocks |
| 4 | The planner, loop-free, in tests only | gotos compared with the chart on all graphs up to 5 blocks and random ones up to 7; every plan accepted by the checker |
| 5 | Loops and irreducible graphs in the planner | #2842's shapes; random graphs up to 200 blocks agree with the interpreter; at most 5% more gotos in total than `partition.rs`, on real and on random graphs each. **Then the loop experiment (below)**, in a throwaway tree |
| 6 | **a:** FCS uses the planner for loop-free functions, own `return`s become leaves, chart moves to test code. **b:** the repairs the experiment named, one PR each. **c:** loops | no budget or size decline left; `verify` as above; planning time (section 9) |
| 7 | Whole graph for irreducible functions | no irreducible decline; `verify` |
| 8 | `Leave` | checker rejects a wrong value; gotos fall, printed calls do not rise |
| 9 | Short-circuit fold | checker rejects a swapped test; `verify`; no `switch` lost |
| 10 | The cases of section 2.7, one PR each. Then `FISSION_FCS=only`: no other driver runs, no preview | every function of the sample gets an FCS body or a counted refusal from section 2.7 or the checker |
| 11 | FCS becomes the default | all of section 9, and the owner's decision |
| 12+ | Delete one driver per PR: SAILR, RegionIdentifier, DREAM, match-fold, SESE; then the second lowering, node splitting, the four layout rewrites | output byte-identical (they no longer run) |

**Which #2689/#2842 repairs, and how that is decided (design call).** #2842 differs from its merge base by 54 files and 9,171 added lines under the builder and normalize; two of its pieces have since landed in another form (#2880, #2890).

- *Loop-free, known:* turning one repair off at a time in a combined tree brought a forced-FCS divergence back for these [measured, combined-tree runs of 2026-12-24]: a narrow extended integer is not an address root; return types from the assignments that reach the return (by elimination); the whole register returned on each edge; and either copying a join's value on its edges (`split_joins.rs`) or `stale_reads.rs`. PR 1 lands the first three and `split_joins.rs`.
- *Loops, unknown:* after PR 5, force FCS with loops on the twelve binaries, once on `main` and once on `main` plus every remaining repair, then with one repair off at a time. A repair is required if `main` alone, or turning it off, gives an `equivalent` -> `diverged`. The seed-plan control separates planner faults. `remove_unread_entry_saves` is already known to be required (OmaQ `0x40ff3b`).
- Repairs the experiment does not name are not part of this work.

## 9. Speed, quality, correctness

**Correctness** is judged by the checker (every body) and `fission_cli verify` (reported with checked runs), never by a benchmark. x86-64 alone is not enough before step 11: FCS has no `verify` result on any other ISA.

**Robustness** (crashes, hangs, decline counts by function size) is also measured on downloaded real-world binaries, which are never executed and are listed by URL and SHA-256. They are not a tuning target.

**Speed.** Inputs: the baseline's 27 binaries and 3,252 functions, used for timing only.

| Measure | Number to beat |
|---|---|
| Structuring CPU, one worker | 23.2 s, 14.1% of worker CPU, about 7.1 ms per function |
| Total user CPU, 8 workers | 293.5 s (FCS as an extra candidate: 320.0 s; that must become a saving) |
| Planning, 4 / 6 diamonds in a row | 14.9 / 320 us (chart, after #2945) |
| Growth, 512 to 1,024 blocks | at most 2.3 times (proposed) |
| Planner plus checker | at most 1% of worker CPU, about 0.5 ms per function (proposed) |

There is room [inferred]: in the forced runs FCS took 2.3% of all instructions, and 32% of that, about 0.7%, was not planning. Today's structuring takes 10.9% of process CPU in the one-worker baseline. The two come from different inputs, the 0.7% covers mostly small loop-free functions, and FCS may read blocks the other drivers had already lowered, so this is a reason to try, not a forecast.

**Quality.** Counts, not a readability claim. #2842 against default output on the 3,361 functions that differ:

| | Default | #2842 | Role |
|---|---:|---:|---|
| `goto` | 475 | 227 | reference |
| `switch` | 56 | 207 | reference |
| `for` | 56 | 38 | reported; see section 11 |

These are **not** the gate (design call). They were measured with all of #2689's repairs and before #2842's last `switch` commit, on the functions that differed there; whether they are reachable without the repairs is unknown. The gate is measured again at step 6c: #2842 merged onto the same `main` in a throwaway tree, the same twelve binaries, and the functions for which both give an FCS body. On those, at most 5% more gotos than #2842 (the bound of step 5, changed 2026-12-26 with rule 2.3) and at least its `switch`es.

**The larger test is elsewhere.** Default output has 12,797 gotos in the 3,252 sample functions, and forcing today's FCS moved that by only +22. Nearly all gotos are therefore in functions FCS does not take yet [inferred], so no result above predicts the outcome there. Step 10 is the first real answer, reported by function size.

**How the [model] numbers were made.** A Python script of the rules in section 2, run inline and not kept. Real graphs are the 8,491 (1,394 distinct) in the replay file of the #2945 measurements, all loop-free. It minimized gotos then nesting with its own version of the exhaustive rules. For loops, 12,500 random graphs of 4 to 14 blocks (9,562 with loops) passed a check of ownership, edges and label scope, and eleven graphs from #2842's tests gave the same shapes. That run used plain reverse postorder for joins. PRs 4 and 5 must reproduce this in Rust.

## 10. Risks

| Risk | Handling |
|---|---|
| **A value copied on the wrong side of a backward edge**: wrong code that looks right, invisible to the checker | #2842's `verify` result (no `equivalent` -> `diverged`, 7 newly `diverged`) was measured with #2689's repairs, most of which are not in `main`. The loop experiment after PR 5 finds out which are needed before loops go live in step 6c |
| One-pass output is poor on large functions | step 10 by size; add rules only for shapes seen in 3 or more functions of 2 programs |
| Old drivers recover something not listed here, such as `for` (`loops/for_loop.rs`) | compare statement kinds per function in step 10 before any deletion |
| The View becomes the slow part: it was 21% of FCS instructions | measure in step 3 |

**Open, technical, settled by counting later:** whether source-level `case` fallthrough is common enough for its own construct; whether folding should allow a second block whose body only computes values.

## 11. Owner decisions (2026-12-25)

1. **The exhaustive search leaves production at every size** and stays only as a test reference up to 7 blocks. On 473 real graphs of at most 7 blocks it saves 1 goto (135 against 136) and nests less in 23 [model], for a second planner to maintain. PR 4 reproduces that comparison in Rust before step 6a removes it. This amends ADR 0038 decision 3.
2. **The default changes on `verify`** (with checked runs) and the counts in section 9. A quality claim or a release still waits for a frozen M2 corpus. This replaces ADR 0038's M1 condition, which cannot be met since FreshBench retired M1.
3. **"Faster" means** less structuring CPU in total and on each of the 27 binaries. There is no per-function guarantee.
4. **Only a `return` with an empty body and no call may be copied.** The `for` loops this gives up are counted at step 10, and the rule is revisited then.
5. **#2689 and #2842 are taken apart** into the PRs above and closed. Repairs the loop experiment does not name are not carried over.
