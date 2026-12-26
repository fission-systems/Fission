# FCS P0-A — Layout-independent frontier composition (formal specification)

**Status:** Draft for owner review. Specification (P0-A). On 2026-12-19 the owner asked to open a draft implementation PR (P0-B) in parallel with this review instead of waiting for it; that PR stays draft, and §9.3's last condition (P0-A review must pass) is the merge gate for it, not a gate on writing it.
**Date:** 2026-12-19. **Base:** `c6ebdab12b528f61eb64d745845fda7d57d62f7a`.
**Proposed owner:** `fission-midend-structuring` (free functions over `StructuringHost`; no edge to `fission-pcode`). **Integration:** none. FCS stays a standalone experiment; it is not registered as an alternative driver (owner decision, 2026-12-19).

This is neither an ADR nor a Decompiler Change Proposal (`docs/templates/DECOMPILER_CHANGE_PROPOSAL.md`)
([ADR 0006](../adr/0006-decompiler-quality-change-gate.md)). It makes **no quality claim**, no novelty claim and no performance claim. No production code, test or driver is added by this document (the P0-B draft PR adds them separately, unregistered). Nothing here was executed: every statement is labeled in the [evidence ledger](#11-evidence-ledger) as *read from source*, *derived by hand* or *unknown*.

FCS = Frontier-Constrained Structuring: structure an acyclic CFG by composing partial programs that each own an exact set of original blocks, and whose obligations toward the rest of the function (where control continues, which labels they need, which they offer) are part of their type.

---

## 0. Reading guide

| § | Content |
|---|---|
| 1 | What the existing code fixes for FCS (SSA edge copies, snapshots, isolation, Pareto reuse) |
| 2 | Input domain and admission |
| 3 | Stratified grammar and termination |
| 4 | Frontier contract algebra: interface, inference rules |
| 5 | Layout-independent region chart: modes, states, safe vs unsafe pruning |
| 6 | Cost vector and resource contract |
| 7 | Verification contract and local checker |
| 8 | The thirteen required counterexamples, plus return-join test T-14 |
| 9 | Experiment need, artifacts for the 11/910 rows, rejection criteria |
| 10 | Open decisions for the owner |
| 11 | Evidence ledger; 12 corrections to the v0.4 draft; Anchors |

---

## 1. Codebase contract

### 1.1 What FCS must treat as fixed (P0 contract "T")

`PreviewBuilder::lower_block_stmts` (`crates/fission-pcode/src/midend/builder/materialize/mod.rs`) builds one block's body in this order: explicit merge bindings → lowered ops → `append_ssa_edge_copies`. The result is memoized in `lowered_block_stmts_cache`. `lower_block_terminator` is separate and memoized in `terminator_cache`.

`append_ssa_edge_copies` (`builder/ssa_emission.rs`) does the following, read from source:

- one successor: the edge copies `block → successor` are appended to the block body;
- two successors with a planned conditional edge: the body gets `bVarN = <cond>;` then `if (bVarN) { copies(true edge) } else { copies(false edge) }`;
- `lower_block_terminator` (`builder/control/terminator.rs`) then **rewrites the `Cond` terminator's condition to `Var(snapshot)`** when a snapshot exists for the block.

Consequences, which become the P0 contract T:

1. PHI copies are materialized **in the predecessor's body, on the predecessor's side of the edge**. They do not depend on where the successor is placed. This is the fact that makes layout independence plausible at all.
2. A block's `(body, terminator)` pair is **atomic**. FCS never re-lowers, reorders, splits, duplicates or drops either half, never recomputes a branch condition from the original expression (the snapshot variable is the condition), and never moves a body across its own terminator.
3. A polarity inversion negates the same `Var(snapshot)`; it never lowers the condition again.

**Not established (hazards, not claims).**
- `prepare_ssa_emission` can return `false` and decline the whole plan (several admission and validation exits). The paths that handle PHIs in that case (`synthesize_explicit_merge_bindings_for_block`, join webs) were not traced. FCS must therefore not assume that every PHI is handled by `append_ssa_edge_copies`; it assumes only T above and treats `lower_block_stmts` / `lower_block_terminator` outputs as opaque.
- `replay_terminator_web_reads` (`terminator.rs`) documents that a cached terminator "carries the web reads it made then" and that placement is "the pin or the outermost site being lowered". Lowering is therefore **not obviously order-independent**. P0-B needs a determinism test that materializes the same certificate under two different block orders and compares the statements (T-11b below).

### 1.2 Host isolation (read from `StructuringHost`, `host_impl.rs`)

- `lower_observed` forks the host and discards everything; the result may be inspected, never emitted. It **shares the structuring work counter** with the real host, so unbounded observing exhausts the budget the baseline path also uses.
- `lower_isolated` forks, and commits only identities the accepted body references, and only on `Ok(Some(_))`; `Ok(None)` or `Err` merges nothing.
- FCS rule: planning reads each block's terminator once through `lower_observed` (≤ n observations); materialization runs inside one `lower_isolated`, returns `Ok(Some)` only after the local checker accepts, and `Ok(None)` otherwise.

### 1.3 Reuse map for `candidate_frontier.rs` and `structuring_quality.rs`

| Existing item | Verdict | Why |
|---|---|---|
| `combine_sequential`: counts add, `nesting_depth` takes max | Concept reusable, code not | It is over `StructuringQuality` (11 axes: switches, guard sizes, select terms …); FCS needs `G`, `D`, `A`, `h`, no interface. Define a separate `FcsCost`. |
| `StructuringQuality::nesting_depth` ("deepest nesting of conditionals and loops") | Same quantity as FCS height `h` on the P0 domain | Equal where there are no loops or switches. It is **not** the cumulative block depth `D` of §6. |
| `dominates` (9 axes incl. `nesting_depth`) and the rank-sorted one-pass sweep | Pattern reusable | Not generic over the cost type. Reuse means a new generic helper or a copy of the pattern (open decision Q6). |
| `rank` deterministic total order | Pattern reusable | FCS needs the same property: a dominating cost ranks first. |
| `remaining_bounds`, `cannot_be_admitted` | Not reused | Axis-wise optimistic bound for *sequences of regions*. FCS bound is rule S3 (§5.4) over partial derivations. |
| `admits` / `improves_on_axis` | Not reused in P0 | Integration policy against a baseline. No integration in P0. |
| Module doc: "how regions nested inside one another combine (only sequences are modelled)" | **Names the gap FCS fills** | The existing prototype says nesting composition is not modelled; FCS's `D` shift by `|R|` and `h = 1 + max` are exactly that. |

The module doc also warns that local dominance "is not assumed to compose" and lists three facts that make pruning sound for sequences. FCS must re-establish the analogous facts for *its* constructors; §5.4 states them (Lemma M) as proof sketches, not as tested facts.

---

## 2. Input domain and admission

P0 accepts only functions whose CFG `G = (V, E, v0, τ)` satisfies all of:

| # | Condition | Source of the check (host accessor, read from `host.rs`) |
|---|---|---|
| A1 | Acyclic: no SCC larger than one block, no self edge | `cfg_facts().scc()` (accessors seen: `irreducible_count`, `max_component_size`; an acyclicity query is specified in P0-B) |
| A2 | No node-split or virtual-block state | `virtual_block_map()` is the identity; `fas_virtual_edges()` and `irreducible_edges()` empty |
| A3 | Every block reachable from block 0; block 0 has no predecessor | `successors()`, `predecessors()` |
| A4 | Each terminator is exactly one of `Br(e)`, `Cond(e_T, e_F)` with distinct resolved targets, `Ret` | `LoweredTerminator::{Fallthrough(Some), Goto}` → `Br`; `Cond` (a `false_target` of `None` resolves through `fallthrough_index`; reject if it equals the true target or cannot be resolved) → `Cond`; `Return` → `Ret` |
| A5 | No multiway, unresolved indirect, `Unsupported`, or `Fallthrough(None)` terminator; no zero-successor block that is not `Ret` | same |
| A6 | No out-of-band entry (exception landing pads) | `lsda_landing_pad_labels()` empty; `active_switch_targets()` empty |
| A7 | `n = |V|` within the mode's limit (Exact and Oracle modes only) | §5 |
| A8 | `h_max ≥ 1` if the function has any `Cond` block | Every `Conditional` has `h ≥ 1` (§6); with `h_max = 0` and a `Cond` block no closed derivation exists, so FCS declines |

Rejection means FCS declines and the existing path runs unchanged. FCS never encodes an unsupported control flow "approximately" (see counterexample 7).

**Prohibitions in P0.** No block duplication, no condition synthesis, no effect motion, and **no non-owning return transfer** (decision Q1, 2026-12-19: exclusive ownership is kept). A return-only block is owned exactly once; every other in-edge to it is a `Fallthrough` or a `Goto`.

**How the existing host treats shared returns** (read from source at the base commit; two separate mechanisms):

1. *Inside the drivers*, a jump to a shared return block is rewritten to `return <expr>` when `lower_return_join_expr_for_predecessor(pred, join)` answers `Some` (`sese_driver.rs`, `linear_multiblock.rs`, `orphan_repair.rs`, `loops/`). The expression is specific to the predecessor, and the function answers `None` unless the return block is a pure join (no store, no call barrier, no mapped-global write). This is a per-edge `return`, not a copy of the block body.
2. *After structuring*, `cleanup::duplicate_terminal_tails` (`cleanup/tail_dup.rs`) clones a straight-line return-only tail into goto sites, bounded by `MAX_TAIL_STMTS = 6`, `MAX_TAIL_REFS = 8` and a function-wide `MAX_DUPLICATED_STMTS = 160`, and only for regions with no label, goto, break or continue.

Consequences for FCS, stated before they can be mistaken for results:

- Under exclusive ownership an FCS output counts a goto where the baseline already wrote a `return`, so FCS can show **more** jumps than the baseline on shared-return patterns. That is expected from the rule above and is **not measured**.
- The search objective may spend structure to avoid a goto that a later cleanup would have removed. FCS's own `G` is therefore not comparable with the baseline's `gotos` unless both are taken after the same cleanup (comparison protocol, §9.4).
- The host's own comment (`loops/while_loop.rs`) warns that a shared return block's value can be edge-sensitive ("the loop edge carries the updated accumulator while a bypass edge may carry the entry seed") and should not be left to "dominance". That comment is about loop exits and P0 has no cycles, so it is not known to apply; but the return value of an acyclic join still depends on PHI transport (contract T), whose fallback paths were not traced. T-14 (§8) turns this into a test instead of an assumption.

A non-owning per-edge `return` (the baseline's mechanism 1) is deferred to a possible P1 extension and is not part of P0.

---

## 3. Stratified grammar

Owned-block expressions and non-owning transfers are separate sorts. Labels are not expressions.

```text
RegionExpr ::= Basic(b, Exit)                    b has τ(b) = Br
             | Return(b)                         b has τ(b) = Ret
             | Conditional(b, Arm_T, Arm_F)      b has τ(b) = Cond; each arm records its CFG edge (T or F)
             | Sequence(RegionExpr, RegionExpr)  binary; n-ary is sugar, associativity is NOT claimed

Arm   ::= Nested(RegionExpr) | Transfer(Exit)
Exit  ::= Fallthrough(edge) | Goto(edge)
```

- `Label` is a property: "block `v` is offered as a label by this expression" (`top(H)`, §4.1). It never appears as an operand.
- Polarity does not appear in the grammar. Each arm carries the CFG edge it realizes (T/F). Printing order is derived: a `Transfer(Fallthrough)` arm is the omitted one; otherwise original order. Polarity changes neither the interface nor any cost component, so it is not a search dimension; it is a certificate field that the checker verifies (§7, counterexample 6).
- `Conditional` owns its test block `b`. `Sequence` operands are non-empty and disjoint.

**Termination (Lemma T).** Every derivation step either builds a leaf (`Basic`, `Return`) or recurses on a strictly smaller owned set: `Conditional` arms own subsets of `own(H) \ {b}`; `Sequence` operands are non-empty disjoint parts of `own(H)`. No constructor owns zero blocks, `Exit` and `Label` never recurse. So `|own|` is a well-founded measure; a derivation has at most `n` leaves and the set of derivations for a given `V` is finite.

---

## 4. Frontier contract algebra

### 4.1 Interface of a candidate

```text
own(H)   ⊆ V, non-empty        exactly the original blocks H emits
entry(H) ∈ own(H)              the block control reaches by falling in from the preceding statement
top(H)   ⊆ own(H)              blocks whose labels H offers (those at H's outermost statement list); entry(H) ∈ top(H)
cont(H)  ∈ V \ own(H) ∪ {⊥}    the block that must be textually next; ⊥ = H never completes normally
ext(H)   ⊆ E                   pending explicit gotos: edges leaving own(H) realized as Goto, targets still unresolved
```

Derived: `nrm(H)` = out-edges of `own(H)` that leave it and are not in `ext(H)`; all of them target `cont(H)`. `req(H)` = targets of `ext(H)` (the draft's `Q`); `top(H)` is the draft's `L`. `N` of the draft is `(entry, cont)`. `X` is `ext`. `T` is the constant contract of §1.1, identical for every candidate, so it is **not** part of the chart key.

**Invariants every candidate satisfies**

- **I1 (edge ownership).** Every edge whose source is in `own(H)` is realized exactly once: internally, in `nrm`, or in `ext`.
- **I2 (closed-world entry).** Every edge `(u, v)` with `u ∉ own(H)`, `v ∈ own(H)` has `v ∈ top(H)`. An edge into a nested block can never be satisfied by any context, so such a candidate is not formed (safe, context-free pruning S4).
- **I3.** `cont(H) ∉ own(H)`.

The chart key is `(own, entry, top, cont, ext)`. Candidates with different keys are never compared by cost.

### 4.2 Inference rules

Cost components are written `[G, D, A, h]` (§6). Costs of a rule depend only on its premises' costs and on constants determined by owned sets, which is what makes pruning safe (Lemma M).

```text
BASIC-FALL   τ(b)=Br(e), e=(b,v)
  ⊢ Basic(b, Fallthrough(e)) : own={b} entry=b top={b} cont=v  ext=∅      cost [0,0,0,1,0]

BASIC-GOTO   τ(b)=Br(e)
  ⊢ Basic(b, Goto(e))        : own={b} entry=b top={b} cont=⊥  ext={e}    cost [0,1,0,2,0]

RET          τ(b)=Ret
  ⊢ Return(b)                : own={b} entry=b top={b} cont=⊥  ext=∅      cost [0,0,0,1,0]
```

```text
COND         τ(b)=Cond(e_T,e_F), e_T=(b,s_T), e_F=(b,s_F), s_T≠s_F
             arm_i ∈ { Nested(H_i) | Transfer(Fallthrough(e_i)) | Transfer(Goto(e_i)) }, i ∈ {T,F}
  side conditions
    C1  Nested(H_i) ⇒ entry(H_i)=s_i, and e_i is the normal entry of H_i (not a goto)
    C2  own(H_T) ∩ own(H_F) = ∅ and b ∉ own(H_T) ∪ own(H_F)
    C3  no CFG edge between own(H_T) and own(H_F), in either direction   (no jump into a sibling's nested scope)
    C4  let N = nrm(H_T) ∪ nrm(H_F) ∪ { e_i | arm_i = Transfer(Fallthrough(e_i)) };
        all edges of N have one common target c; cont = c, or ⊥ if N = ∅
    C5  not both arms are Transfer(Fallthrough)      (unreachable by C4 because s_T ≠ s_F; stated for the checker)
    C6  I2 for the result (top = {b}): every edge from outside own(H) into own(H) targets b
    C3' under policy E, e_T does not target own(H_F) and e_F does not target own(H_T)   (b's other edge may not enter a sibling's nested list either; not stated in the first draft, found by the P0-B code)
    C7  under policy E, no pending goto of the result targets a block of own(H): SEQ only resolves edges across its operands, so such a candidate can never be closed (removes dead candidates, no closed derivation; P0-B: 62,141 closed derivations before and after)
  ⊢ Conditional(b, arm_T, arm_F) :
      own   = {b} ⊎ own(H_T) ⊎ own(H_F)           (a Transfer arm contributes ∅)
      entry = b      top = {b}      cont = c
      ext   = ext(H_T) ∪ ext(H_F) ∪ { e_i | arm_i = Transfer(Goto(e_i)) }
      cost  = G: G_T+G_F + #Transfer(Goto) arms
              D: D_T+|own(H_T)| + D_F+|own(H_F)|       (Transfer arm: 0)
              A: 1 + 1 + A_T + A_F + #Transfer(Goto) arms   (head body, the if, arms, gotos)
              h: 1 + max(h_T, h_F)                      (Transfer arm: h = 0)
```

```text
SEQ          H1 : I1,  H2 : I2,   own(H1) ∩ own(H2) = ∅
  side conditions
    Q1  cont(H1) = ⊥  or  cont(H1) = entry(H2)                  normal flow of H1 enters H2's first block
    Q2  ∀ e=(u,v) ∈ ext(H1), v ∈ own(H2):  v ∈ top(H2)           forward gotos are resolved to an offered label
        ∀ e=(u,v) ∈ ext(H2), v ∈ own(H1):  v ∈ top(H1)           backward gotos likewise
    Q3  cont(H2) ∉ own(H1)                                        (I3 for the result)
    Q4  I2 for the result (follows from I2 of both operands plus Q1)
  ⊢ Sequence(H1, H2) :
      own   = own(H1) ⊎ own(H2)       entry = entry(H1)       top = top(H1) ⊎ top(H2)       cont = cont(H2)
      ext   = (ext(H1) \ resolved) ∪ (ext(H2) \ resolved)
      cost  = componentwise sum for G, D, A;  h = max(h1, h2)
```

An edge from `own(H1)` to `entry(H2)` is **normal** when it is in `nrm(H1)` (so `cont(H1) = entry(H2)`) and **explicit** when it is in `ext(H1)`; one target may be entered both ways (counterexample 3). Edges from `own(H2)` back into `own(H1)` exist because text order is not topological order (§5); they are always `ext` edges and are resolved by Q2.

```text
CLOSE        H : own(H)=V, entry(H)=v0, cont(H)=⊥, ext(H)=∅
  ⊢ Closed(H)           a *closed derivation*: the only kind that may be emitted
```

**Totality (Lemma R).** Let `h_max ≥ 1`. Every admitted function has a closed derivation, the *all-goto derivation* (also called the *seed derivation*): `Basic(b, Goto)` for each `Br` block, `Conditional(b, Transfer(Goto), Transfer(Goto))` for each `Cond` block, `Return(b)` for each `Ret` block, composed by `SEQ` as a left-nested chain with `v0` first and the rest in ascending block index. Every operand has `cont = ⊥` (Q1 holds), every block is offered at the outermost list (`top` of a singleton is itself), so Q2 resolves every forward and backward edge, and nothing is left pending at the root. Its cost is `G = #Br + 2·#Cond`, `h ≤ 1`. So a closed derivation exists and the optimum is well defined. (Earlier drafts gave this role to a `Residual` constructor; it was removed, see §4.4.)

### 4.3 What is deliberately not in the interface

- Labels are not charged in `A` (§6). A resolved label is derived data and the existing cleanup removes unreferenced ones (`cleanup_redundant_labels`). Charging them compositionally would need interface-visible state ("which labels are already counted").
- **Label scope: policy E, fixed for P0 (decision Q2, 2026-12-19).** A `Goto` may target only a label that sits in a statement list *enclosing the goto or equal to its own list*. `top(H)` is exactly the set of labels H offers, so no extra scope state is carried. The three possible policies and what each changes:

  | Policy | Rule | Effect on this spec |
  |---|---|---|
  | **S** (strict root) | labels only in the function's outermost list | rejected: an arm could not close its own join (`if (c) { if (x) goto L; y; L: z; }`), which shrinks the derivation space for no safety gain |
  | **E** (chosen) | the label's list encloses the goto or is its own list; a jump into another arm's nested list is forbidden | `top(H)` = outermost list of H; I2, C3, S4 and C-scope as written |
  | **F** (function-wide) | any label in the function, including jumping into a nested list | would make `top(H) = own(H)`, drop C3 and S4, enlarge the derivation space, and make counterexample 13 legal |

  E is chosen as **policy and for interface simplicity, not because F was shown unsafe**. What was read: the existing validator already accepts F (`defined_labels` is collected function-wide in `fission-midend-prehir/src/ir/validation.rs`); the baseline already produces E-shaped jumps (a goto from a nested list to a join label in an enclosing list, the shape described in commit `37424fd8`); `PreHirStmt` has no declaration statement and `declared_bindings` is one function-level set passed unchanged into nested lists, so the C hazard of jumping over an initializer is not visible in this IR (the final C printer was not read); presentation's `goto_recovery.rs` treats a label inside a nested block as possibly targeted from outside, defensively, which is not evidence that every presentation pass is safe on jump-in shapes. What was **not** established: how often the baseline emits F-shaped jumps, and whether the ADR 0011 firewall holds on them. Because the local checker enforces E and the validator does not, the checker adds a rule rather than duplicating one (§7).

### 4.4 The seed derivation, and why there is no `Residual` (decision Q3)

The all-goto derivation of Lemma R is the **seed derivation**. It is built from the existing rules only (it is not a grammar constructor), it needs no search, and it has the cost `G = #Br + 2·#Cond`. It has three jobs:

- it is the always-available incumbent for S3 (§5.4);
- in Restricted and Bounded modes it is added as a candidate **even when its prefix chain of regions is outside the chosen region family** (§5.2), so a closed derivation exists although a family such as dominator regions is not closed under union; the result is labeled as containing a seed;
- it prices the fully unstructured shape: a dump of everything as gotos costs the most `G`, so it is never preferred over a cheaper closed derivation (counterexample 8).

Earlier drafts had a `Residual(R, e)` region that emitted a block set as explicit jumps, with a component `U` counting the control-flow obligations it hid. It was removed: with `h_max ≥ 1` the seed derivation always closes the function, so `Residual` was never part of an optimal derivation; in P0 nothing needs delegating because every cycle, multiway branch and indirect branch is rejected at admission, which left `U` equal to zero for every derivation; and it enlarged the chart and the Oracle with candidates that could never win (both automated review findings on the first version of this RFC were about it).

**When to reintroduce a delegating construct.** Only when a later phase admits something the grammar cannot express, for example a `Switch` terminator kept as an opaque host-lowered atom, or a region handed to the existing path. It then gets a name that fits that use (not `Residual`), its own cost component, a rule that keeps the composition monotone (Lemma M), and a counterexample showing it cannot be priced at zero.

---

## 5. Layout-independent region chart

### 5.1 Why there is no fixed order

An interval chart over one reverse postorder can only own contiguous runs, so which structures exist depends on which topological order was picked. FCS instead indexes the chart by the **owned block set**; the text order is an output of composition. Fixed RPO intervals and dominator regions are therefore only *region-generation policies* in Restricted mode.

### 5.2 Modes

| Mode | Region generation | Optimality | Allowed prunings |
|---|---|---|---|
| **Exhaustive Oracle** | Plain enumeration of every derivation of the grammar in §3–4 for `V`. **No memo table, no pruning**, implemented independently of the chart | Optimal over the declared finite grammar | none |
| **Exact Region Chart** | Same region set and rules as the Oracle, memoized by `(R, key)` | Equal to the Oracle (the P0-B gate, §9) | safe prunings S0–S4 only |
| **Restricted Chart** | A policy-generated family of regions (RPO intervals, dominator regions, reachable closure) | Optimal only inside that family; says so | S0–S4 |
| **Bounded Chart** | Restricted family plus a deterministic work budget | None; result is labeled bounded | S0–S4 and any heuristic, each named |

In Restricted and Bounded modes the seed derivation of §4.4 is always added, outside the region family, and the result says so; this keeps a closed derivation and an S3 incumbent available when the family is not closed under union.

**Cost of Exact, stated without discount.** There are up to `2^n − 1` owned sets. Ordered two-way splits of all sets are `Σ_R 2^{|R|} = 3^n` (not counting interface multiplicity or the `Conditional` arm assignments, which are of the same order per test block). Exact is exponential by design and is a research instrument for small `n`; any practical use is judged by how far *safe* pruning and region policies cut it. The per-test limit on `n` is open decision Q5.

### 5.3 Chart states

Per cell `(R)` and per `(R, key)`:

| State | Meaning | Transitions |
|---|---|---|
| `Unseen` | not computed | → `Partial`, `Exact` |
| `Partial(reason)` | enumeration stopped (work budget, child `Partial`, restricted family) | never promoted |
| `Exact` | every rule instance for `R` was applied to children that are all `Exact`, with only safe prunings | terminal |
| `Infeasible(key)` | proven that no candidate with this key exists | terminal; never used as a negative for other keys |

- `Partial` is contagious upward: a parent built from any `Partial` child is `Partial`. Only an `Exact` root with a closed derivation yields an Exact-mode result.
- Budget exhaustion in Exact mode produces `Inconclusive` and **no output**; it never returns best-so-far. Bounded mode may return a labeled result.
- The budget is a deterministic work counter owned by FCS (rule applications), never wall clock, never the shared `structuring_total_work_counter` (counterexample 12).

### 5.4 Pruning

Let two candidates `H`, `H'` have the **same** key and cost vectors `c(H) ≤ c(H')` componentwise over `[G, D, A, h]`, with at least one strict inequality.

**Lemma M (monotone composition; proof sketch, not machine-checked).** (a) The side conditions of every rule depend only on keys, never on costs. (b) Each cost component of every rule is a nondecreasing function of the premises' components plus a constant determined by owned sets (`|own(H_i)|` in `D`, constants in `A`). Hence replacing a subderivation by one with the same key and componentwise-smaller cost yields a valid derivation of the same root whose cost is componentwise smaller.

Safe prunings (allowed in Exact):

- **S0 (height cap).** Drop `H` if `h(H) > h_max`: `h` never decreases under composition.
- **S1 (same-key dominance).** Drop `H'` if dominated by `H` as above, over the **four** components, so that `h` is a resource, not a tie-break. By Lemma M, any root completion of `H'` is matched by `H` at no greater cost and no greater height.
- **S2 (offer superset).** Drop `H'` if `H` has the same `(own, entry, cont, ext)`, `top(H) ⊇ top(H')` and `c(H) ≤ c(H')`: ancestors only test membership in `top`, and offering more labels is free (labels are not charged).
- **S3 (incumbent bound).** Given an incumbent closed derivation `Z` **in FCS's own grammar and cost** (for example the all-goto derivation of Lemma R, or the best found), drop a partial derivation `P` if `[G,D,A](P) >lex [G,D,A](Z)`. Safe for the **optimum**, because every completion has components `≥` those of `P` (Lemma M(b)), and a lexicographically greater lower bound implies a lexicographically greater final vector (first differing index argument). **S3 does not preserve the non-dominated frontier**: it discards candidates that are lexicographically worse but Pareto-incomparable. Example: for `s: Cond` with two returning successors `a`, `b`, the nested form costs `[G,D,A,h] = [0,2,4,1]` and a flat form (one fallthrough, one goto) costs `[1,0,5,1]` offering all three labels; neither dominates, yet S3 removes the flat form once the nested one is the incumbent. Hence: with S3 enabled, Exact is compared with the Oracle on the optimal vector only; frontier comparisons run with S3 disabled (§9.3). **The baseline decompiler output is not a valid incumbent**: it need not be representable in the FCS grammar or cost.
- **S4 (closed-world entry, I2/I3).** Do not form a candidate with an external in-edge into a non-offered block, or with `cont ∈ own`.

Heuristics (not safe; **forbidden in Exact**, allowed in Bounded only if named in the result): top-K or beam cutoffs, region-family restriction, budget truncation, pruning by the baseline's goto count, skipping nested-arm combinations.

**Determinism.** Iterate blocks by index, regions by a canonical bitset order, candidates by a total order `(cost vector, key, certificate string)`, and never rely on hash iteration order (the crate fixes its hasher, `lib.rs`). Equal-cost ties break by the smallest certificate string.

---

## 6. Cost and resource contract

```text
C(H) = ( G, D, A )             compared lexicographically, smaller is better
h(H)                           structural nesting height: a resource, never a tie-break
```

| Component | Definition | Composition |
|---|---|---|
| `G` explicit gotos | `Goto` exits created (counted when created, once each) | sum |
| `D` cumulative block nesting depth | `Σ_{b ∈ own} depth(b)`, `depth(b)` = number of enclosing `Conditional` arms | `D(Seq)=D1+D2`; `D(Cond)=D_T+|own(H_T)|+D_F+|own(H_F)|` |
| `A` canonical AST node count | Block-body nodes, `if` nodes, `goto` and `return` nodes; **no label nodes** | sum, plus 1 per `if` |
| `h` height | `h(Basic)=h(Return)=0`; `h(Seq)=max`; `h(Cond)=1+max(h_T,h_F)`; `Transfer` arms 0 | as stated |

- A `Conditional` with two `goto` arms has `h = 1` (a goto-only test is still a nesting level).
- `D` counts **original blocks**, not AST nodes. Counting nodes makes the nesting shift depend on the candidate (`A(H)`), which inverts rankings between candidates of the same region (counterexample 9). Counting blocks makes the shift `|own|`, a function of the key.
- `G` is the jump count FCS reports. Comparing it with the existing `gotos` measure has caveats (shared returns, cleanup order) that §9.4 states; `G` is not a correctness or readability measure.
- The goto-first lexicographic order is a **research objective**. It is not an optimization of human readability and says nothing about [`fission_cli verify`](../adr/0021-dir-is-a-verification-tool.md) outcomes. A goto is not a failure, and goto count is not correctness evidence (ADR 0021).

---

## 7. Verification contract

**Plan and materialize are separate.** Planning produces a *certificate*: the derivation tree, where each `Conditional` arm names the CFG edge (id and T/F) it realizes, and each `Exit` names its edge. Materialization turns the certificate into `PreHirStmt`s inside one `lower_isolated`, from the already-lowered `(body, terminator)` pairs of §1.1, adding only `Label`, `Goto`, `If`, `Block`, `Return` statements, and `Not(Var(snapshot))`-style negation for an inverted test. It commits only when the checker accepts.

**Local checker.** An independent module (shares no code with the planner or the materializer) takes the CFG, the **body table** (the host-lowered `(body, terminator)` per block index, captured once from `lower_block_stmts` / `lower_block_terminator` before materialization), the certificate, and the materialized statements. It expands the certificate with the table into a block-tagged program, requires the emitted statements to equal that program with the tags dropped, and reconstructs a labeled graph `G'` from the tagged program's textual flow. It accepts iff all of these hold:

| Clause | Checks |
|---|---|
| C-own | The emitted statements equal, position by position, the certificate expanded with the host-lowered `(body, terminator)` table: every original block's body appears exactly once, unchanged (structural equality), and nothing else is emitted besides the allowed statement kinds |
| C-edge | `G' = G` as labeled graphs: every CFG edge, including its T/F label, is realized exactly once by fallthrough, nested-arm entry, `Goto`, or `Return`; no extra edge exists; and the program's first statement is the entry block 0 (CLOSE: `entry(H) = v0`; without this clause every edge can be realized by text that starts in the wrong block, found by the P0-B mutation campaign) |
| C-pol | For each `if`, the then-arm realizes the edge the certificate says, and the condition is the host's terminator condition (or its negation), never a re-lowered one |
| C-eval | Each block's body precedes its terminator test; the test is evaluated once, at the original position relative to its body |
| C-scope | Every `Goto` target label is defined once, at the outermost statement list of an enclosing-or-same list (§4.3) |
| C-cont | Every list ends so that no fallthrough reaches a block other than the certificate's `cont` |
| C-det | Same inputs give byte-identical output |
| C-prov | Provenance is the certificate's block index, never the content or the `StmtOrigin` of an emitted statement (decision Q4). Two blocks with identical bodies cannot alias because the checker never recovers a block from a statement; it expands the certificate and compares |

**Why a table and not `StmtOrigin` (decision Q4).** `StmtOrigin` is an instruction address in an `Option<u64>` whose equality and hash are constant (`fission-midend-core/src/ir/hir.rs`), passes that synthesize a statement leave it `NONE`, and blocks with the same start address exist (`lower_block_stmts_uses_block_index_for_duplicate_start_addresses`), so it cannot name a block. The host already keys bodies by block index (`lowered_block_stmts_cache`). A marker statement would need a new `PreHirStmt` variant, which P0 does not add. Limits: C-own shows that FCS did not alter, duplicate or drop a body, not that lowering was right. Two blocks with identical bodies exchanged in the output are not caught by C-own (the bodies are equal); C-edge and C-pol catch the exchange through the terminators and edges, and each negative control in P0-B records which clause fired.

**What the checker proves and does not.** Preservation of the structuring transition: the output realizes exactly the CFG edges over unchanged block bodies. It does **not** prove that lowering (p-code → PreHIR) is correct, that expressions are right, or that the final printed code is equivalent. Whole-decompiler correctness is judged only by `fission_cli verify` / `fission-dir` over the canonical p-code foundation ([ADR 0014 §2](../adr/0014-dir-product-vs-prestructure-substrate.md), [ADR 0021](../adr/0021-dir-is-a-verification-tool.md)), with the checked-run counts reported next to every verdict. Neither GED nor Ghidra is an oracle.

---

## 8. Required counterexamples

Each entry gives the failure of the naive rule, how this RFC's rules handle it, and the test P0-B must pass before it may proceed. All CFG analysis below was done by hand; **none of it was run**.

**1. Non-series-parallel DAG; non-contiguous owned set.**
CFG: `s: Cond→(a, b)`, `a: Cond→(c, d)`, `b: Br→d`, `c: Br→g`, `d: Br→g`, `g: Ret`. The edges `a→c, a→d, b→d` form an "N". Two valid topological orders: `π1 = s a c b d g`, `π2 = s b a d c g`.
A structure with one goto: `s: if (s) { a; if (a) { c; goto g; } } else { b; }  d;  g: return;` The `then`-arm owns `{a, c}`, the `else`-arm `{b}`, and `d` is the common continuation (a's false edge and b's edge fall into `d`; `c→g` is the single `Goto`). Under `π1` the set `{a, c}` is contiguous; under `π2` it is not (`d` lies between), so an interval chart over `π2` cannot form it, while a chart over owned sets can. Different valid RPOs of one DAG therefore give different reachable structures. That `G = 0` is impossible is a hand argument over `a`'s two arms: (i) `c` nested and `d` a fallthrough transfer needs one common continuation but `c` continues to `g` and `d` is `d`, so C4 fails; (ii) `d` nested inside `a`'s arm is entered from `b`, outside `own`, so I2 fails; (iii) two fallthrough transfers have two continuations, so C4 fails. The Oracle must confirm. **Test T-01:** Exact finds a closed derivation with `G ≤ 1` and equals the Oracle. *(P0-B draft result, synthetic and mechanical: the Oracle enumerates 22,121 closed derivations for this CFG and the optimum is `G = 1`, so the hand argument for `G = 0` held; the optimal text is `if (s) { if (a) { c; goto g } } else { b }  d; g: return`. The RPO-interval chart over `π1` also reaches `G = 1`, over `π2` it reaches `G = 2`.)* The Restricted(RPO intervals) chart over `π2` cannot derive *this* structure; whether its best derivation costs more is exactly what the test measures, and no claim is made beforehand.

**2. Plain SP diamond with an interleaved topological order.**
`s: Cond→(x1, y1)`, `x1→x2→j`, `y1→y2→j`, `j: Ret`. The order `s x1 y1 x2 y2 j` is topological, and neither arm `{x1,x2}` nor `{y1,y2}` is contiguous. Goto-free structure: `Conditional(s, Nested(Seq(x1,x2)), Nested(Seq(y1,y2)))` with `cont = j`, `G = 0`. **T-02:** Exact returns `G = 0` *(confirmed in P0-B; the interval chart over the interleaved order reaches `G = 2`)*; a fixed-order interval chart over this order cannot form these two arms, and the test records whether its best derivation has `G > 0`.

**3. Sequence mixing normal and goto entry.**
`a: Cond→(b, Y)`, `b: Cond→(X, Y)`, `X: Br→Z`, `Y: Br→Z`, `Z: Ret`. Intended text: `if (a) { if (b) { X; goto Z; } } Y; Z: Z;`. `H1 = Conditional(a, Nested(Conditional(b, Nested(Basic(X, Goto)), Transfer(Fallthrough))), Transfer(Fallthrough))` has `cont = Y`, `ext = {X→Z}`. `H2 = Sequence(Basic(Y, Fallthrough), Return(Z))` has `entry = Y`, `top = {Y, Z}`. SEQ: Q1 holds (`cont(H1) = Y = entry(H2)`), Q2 resolves `X→Z` against `Z ∈ top(H2)`. `Z` is entered by fallthrough from `Y` and by goto from `X`. **T-03:** accepted, certificate checked by C-edge and C-scope. Negative control: if `Z` were inside a nested arm, `Z ∉ top` and Q2 rejects.

**4. Bottom-up composition without a parent label environment.**
A memo keyed on `R` alone that stores the cheapest candidate would return, for `R = {X, a, b}`, the one with the pending `goto Z`; if `Z` can only be placed where it is not visible, the parent cannot use it and the right answer is a more expensive candidate with a different interface. Here the pending obligation is part of the key (`ext`), so the cheaper candidate is never compared against, nor substituted for, one with another `ext`. **T-04:** a hand-built CFG where the cheapest candidate for a subset is unusable by every parent; Exact must still equal the Oracle.

**5. Zero-size recursion (`Empty`, `Label`).**
With `Sequence(Empty, H) = H` or a `Label` operand, derivations loop without shrinking. Grammar §3 has no owner-less expression, `Label` is an attribute, `Transfer` never recurses. Lemma T. **T-05:** a property test that `|own|` strictly decreases along every rule application.

**6. Missing branch polarity.**
A certificate that says "arm 1 is the then-arm" without the CFG edge lets a materializer print `if (c) { F-successor … }` and silently swap the successors. Each arm names its edge with its T/F label; C-pol compares. **T-06:** mutate one certificate's arm assignment and see C-pol reject; a negated condition must be the host's `Var(snapshot)` negated, never a recomputation.

**7. Multiway admission.**
`τ(b) = Switch` has out-degree `k`. Encoding it as nested `if` tests is expressible but loses the recovered `switch`; `structuring_quality.rs` records that such a candidate "describes it perfectly as nested `if`s — and loses the `switch`" and that three tests caught it. A5 rejects: FCS declines the whole function. **T-07:** a function with one `Switch` terminator is declined and the baseline output is byte-identical to a run without FCS.

**8. Unpriced fallback abuse.**
A fully unstructured fallback that costs nothing would win everywhere and FCS would be a dump. The v0.4 draft guarded this with a `Residual` region and a component `U`; that construct was removed (decision Q3, §4.4). In this grammar the only fully unstructured shape is the seed derivation, which is priced: `G = #Br + 2·#Cond`, so every derivation with fewer gotos is lexicographically better. **T-08:** (a) for each CFG of T-01..T-03 the chosen derivation has `G` strictly smaller than the seed's; (b) on a hand-built CFG the seed derivation's `G` equals `#Br + 2·#Cond` and no chosen derivation of any generated CFG exceeds it; (c) at the smallest admissible cap `h_max = 1` a closed derivation exists for every generated CFG (Lemma R), and at `h_max = 0` FCS declines exactly the CFGs that contain a `Cond` block (A8).

**9. Cumulative depth ranking inversion.**
Illustrative numbers. Two candidates for one region: `H1` has node depth sum 5 with 10 nodes, `H2` has node depth sum 8 with 4 nodes. Nested one level deeper, a node-based depth adds the node count: `H1 → 15`, `H2 → 12`, so the ranking flips. Block-based `D` adds `|own|`, the same for both candidates of one region, so order is preserved (Lemma M). **T-09:** property test: nesting any pair of same-key candidates under a `Conditional` preserves their `D` order.

**10. Height composition and lexicographic order.**
Illustrative numbers. `H1 = (G=0, h=3)`, `H2 = (G=1, h=1)`, root cap `h_max = 3`, and the region is nested under one `Conditional`. After nesting, `H1` has `h = 4 > 3` and is inadmissible; only `H2` completes. Pruning `H2` because `H1` is lexicographically better on `G` would leave no closed derivation and wrongly report infeasible. S1 compares over `[G,D,A,h]`, so `H2` survives (neither dominates). **T-10:** a CFG where the lexicographic winner of a subregion cannot satisfy the cap and the second can; Exact equals the Oracle with the cap enabled.

**11. PHI and condition snapshot loss.**
Per §1.1, a conditional block's body ends with `bVar = cond; if (bVar) {copies_T} else {copies_F}` and its terminator tests `Var(bVar)`. Hazards: re-lowering the terminator in another context, testing the original expression instead of `bVar`, or treating the assignment as dead once the arm structure "implies" it. Contract T forbids all three; C-own requires the body unchanged, C-pol requires the host's condition. **T-11a:** a fixture with a conditional edge copy keeps `bVar` and both copy blocks. **T-11b:** materialize one certificate under different block orders and compare statements byte for byte (§1.1 hazard on lowering order), on a builder in the production state; if they differ, P0-B stops.

**12. Budget poisoning.**
Two distinct forms. (a) A truncated candidate list memoized as `Exact` and later reused where completeness is assumed: states are part of the memo entry, `Partial` never promotes (§5.3). (b) Planning through `lower_observed` charges the **shared** work counter, so an optional FCS attempt can exhaust the budget the baseline's later `lower_isolated` calls depend on and degrade the baseline to linear output. FCS owns its counter; the host is touched at most `n` times to read terminators. **T-12:** a run where FCS declines (and one where it exhausts its own budget) produces output byte-identical to a run with no FCS attempt, on the same inputs.

**13. Illegal lexical-scope entry.**
`if (s) { a; L: x; } else { b; goto L; }` jumps into a sibling's nested list. The existing validator accepts any function-wide label, so it would pass. This RFC rejects it as policy (§4.3): C3 in COND forbids edges between arms, I2 forbids external edges into non-offered blocks, and C-scope checks the emitted text. (Whether C itself permits it is not claimed here; the rule is a structuring policy, not a language rule.) **T-13:** the certificate above is not derivable; a hand-written materialization of it is rejected by C-scope while the existing structural validator still accepts it, which is recorded as the reason the local checker exists.

**14. Return-join value under a declined SSA plan (added by decision Q1; not in the original thirteen).**
A diamond whose join is a return block, `s: Cond→(a, b)`, `a: Br→j`, `b: Br→j`, `j: Ret`, where `a` and `b` define the return register differently, is reached under exclusive ownership by `Fallthrough` or `Goto` edges only, never by a per-edge `return`. If `prepare_ssa_emission` declines the plan, the join value is carried by the explicit merge bindings or the join web instead of `append_ssa_edge_copies`, and none of those fallback paths was traced (§1.1). The hazard: a structure the baseline would never produce (for example `b` placed so that `j` is entered by `Goto`) returns the wrong value because the value was resolved at a different site. **T-14:** build the same CFG twice, once where the SSA plan is accepted and once where it is declined; materialize at least two different certificates (fallthrough into `j`, and goto to `j`); the local checker accepts both and `fission_cli verify` finds the function Equivalent on both, with the checked-run count reported. If any variant diverges, P0-B stops (§9.3).

---

## 9. Experiment need and rejection criteria

### 9.1 The 11 changed rows of ADR 0021

[ADR 0021](../adr/0021-dir-is-a-verification-tool.md) records (read from source): "A structuring ablation on the FreshBench sample (2026-12-03, 910 rows) turned every alternative structuring driver off: 11 rows changed and GED distance moved 0.3%."

- Searched at the base commit: `docs/`, `scripts/`, the `benchmark/` directory (absent), and `git log --all` message search for "ablation". **No per-row identifiers, CFGs or run directories were found.** The only other "ablation" hits are the unrelated black-box learning ablation in `docs/proposals/2026-11-23-wbcq-p3-evaluation.md`.
- So the 11 rows **cannot be classified** (SP, Non-SP DAG, cyclic, irreducible): status *unknown*.
- Even with the rows, the ablation measured the *existing* alternative drivers, not FCS. A small effect there neither supports nor refutes FCS's potential, and nothing in this RFC cites it as evidence for or against.

### 9.2 Measurement plan before any P0-B code (not executed)

1. **CFG census** on the FreshBench sample set (go/stop evidence only, never a tuning target): per function, acyclic or not, terminator mix, `n`, SP vs Non-SP (series-parallel reduction), and the share declined by A1–A6. Result: how many functions are in scope at all.
2. **Difficulty distribution**: of the in-scope functions, how many have no goto-free derivation in the P0 grammar (Oracle on small `n`). This is the only upper bound on what FCS could change.
3. **Return-join census** (added by decision Q1): per function, the in-degree of every return-only block, how many of those in-edges the baseline rewrites to a per-edge `return` (mechanism 1 of §2) and how many `tail_dup` clones, and `G_ret` (below). This decides whether the deferred per-edge `return` extension is worth a P1.
4. **Scope-policy measurement in the Oracle** (added by decision Q2): the Exhaustive Oracle takes a parameter `scope ∈ {E, F}`; F exists only there and is **not** implemented in the Exact chart. On generated acyclic CFGs (generator, seed, and `n ≤ 8` reported), it reports the fraction where F's optimal cost vector is strictly better than E's, and the distribution of the difference in `G`. These graphs are synthetic: the result informs the design only and supports no claim about real functions. Decision rule, fixed now: if F rarely or never improves the optimum, E is final; if it improves materially, F is raised as its own proposal that must add a C-scope clause for F and evidence that the presentation passes keep the output equivalent on jump-in shapes (`verify`, checked-run counts reported). No numeric threshold is set here; the owner decides from the reported distribution.
5. Apply the repository's shape rule: act only on shapes repeating in ≥ 3 functions across 2 programs and mixed optimization levels (root `AGENTS.md`). Any quality claim later uses the whole M1 corpus and `sweep diff`, off the shared Mac, and `verify` decides correctness.

### 9.3 Conditions that block P0-B (any one)

- Exact Region Chart and the Exhaustive Oracle disagree on the optimal cost vector (S3 enabled), or, with S3 disabled, on the root's set of non-dominated cost vectors over `[G,D,A,h]`, for any test CFG (T-01..T-14 and a generated set up to the `n` of Q5).
- A semantic counterexample: the local checker accepts an output that `fission_cli verify` finds Diverged where the baseline is Equivalent, with the checked-run count reported.
- T-11b fails (lowering is order-dependent in a way FCS cannot isolate).
- T-12 fails (an FCS attempt changes baseline output).
- T-14 fails (a return-join value differs under the declined-SSA-plan variant).
- The census finds no repeating shape in scope (the ≥ 3 functions / 2 programs rule).
- P0-A review does not pass. No structuring engine is implemented before it does.

No target improvement on the corpus is set or implied by this RFC.

### 9.4 Comparison protocol with the existing pipeline (decision Q1)

Exclusive ownership means FCS and the baseline write shared returns differently (§2), so a raw count of jumps is not comparable. Any FCS-versus-baseline statement about jumps must follow all of these:

1. Both sides are measured after the **same** `finalize_structured_body` and `cleanup` (including `duplicate_terminal_tails`), the way `structuring_quality.rs` already prescribes ("measure through the cleanup that runs after structuring").
2. `G_ret` is reported next to every jump count: the number of `Goto` and `Fallthrough` exits whose target is a return-only block that the baseline would have turned into a per-edge `return` or cloned. It is a **reported** number, never an objective component and never subtracted from `G`.
3. The comparison states the baseline's own return rewrites and clones as separate counts, so a difference in jumps can be attributed to that mechanism and not to structure.
4. Jump counts are not correctness evidence. `fission_cli verify` decides, with checked-run counts, on the same functions, and a goto increase is not called a regression unless `verify` moves (ADR 0021).

---

## 10. Open decisions for the owner

| # | Question | Default if not decided |
|---|---|---|
| Q1 | Allow a non-owning transfer to a return-only block (the host's per-edge `return` or its post-pass clone)? | **Decided 2026-12-19: no.** Exclusive ownership stays; §9.4 comparison protocol and T-14 added; the per-edge `return` is a possible P1 extension decided on the return-join census |
| Q2 | Label scope policy (S, E, F of §4.3) | **Decided 2026-12-19: E.** F is measured only in the Oracle (§9.2 item 4) and becomes a separate proposal only if that measurement shows a material gain |
| Q3 | Keep `Residual` in the grammar? | **Decided 2026-12-19: no.** `Residual` and the component `U` are removed from P0 (§4.4); the seed derivation replaces its roles; a delegating construct returns only when a later phase admits something the grammar cannot express |
| Q4 | Body-to-block provenance for the checker (`StmtOrigin`? a side table?) | **Decided 2026-12-19: body table.** The certificate carries block indices; the table maps block index to the host-lowered body and terminator; the checker compares the expanded certificate with the output (§7) |
| Q5 | Maximum `n` for Oracle-vs-Exact tests (derivation count is super-exponential; Exact is `~3^n`) | **Default adopted 2026-12-19, then measured in the P0-B draft** (one random CFG per `n`, test profile of this workspace, single thread, so indicative only): Oracle `n=6` 0.14 s (100,507 derivations), `n=7` 8.5 s (2.9 M), `n=8` 439 s (80 M, 12.6 M closed); Exact `n=7` 0.17 s, `n=8` 0.93 s, `n=10` 26 s (8.7 M rule applications); `n=12` was still running after 13 minutes, so `n ≤ 12` is **not** a usable test limit. Adopted limits: routine tests Oracle `n ≤ 6` (random graphs; `n ≤ 5` for the all-derivations-through-the-checker campaign), Exact `n ≤ 6`; Oracle `n=7` and Exact `n=10` only as ignored, on-demand measurements |
| Q6 | Generic Pareto helper shared with `candidate_frontier.rs`, or a separate copy of the pattern | **Default adopted 2026-12-19:** separate copy, because FCS compares four components under a key, and the existing helper is bound to `StructuringQuality` (§1.3) |
| Q7 | Where P0-B code would live: a module in `fission-midend-structuring` behind no registration | **Default adopted 2026-12-19:** `crates/fission-midend-structuring/src/fcs/`, not registered in `try_alternative_structurings` (owner decision: standalone only) |

---

## 11. Evidence ledger

| Statement | Status |
|---|---|
| `append_ssa_edge_copies` appends edge copies to the body for one successor, and `bVar = cond; if (bVar) {…}` for a planned conditional; the `Cond` terminator condition becomes `Var(snapshot)` | **Read from source** @ base |
| `prepare_ssa_emission` can decline the whole plan | **Read from source**; the handling of PHIs on those paths is **not traced** |
| `lower_observed` shares the work counter; `lower_isolated` commits only on `Ok(Some)` | **Read from source** (`host.rs` docs and `host_impl.rs`) |
| `combine_sequential` takes the max of `nesting_depth`; `dominates` includes `nesting_depth`; module doc says nested regions are not modelled | **Read from source** |
| ADR 0021's 910 rows / 11 changed / 0.3% | **Read from source**; per-row data **not found** |
| The existing label validator is function-wide, not scope-aware | **Read from source** (`validation.rs`: `defined_labels` collected over all nested lists) |
| `PreHirStmt` has no declaration statement; `declared_bindings` is one function-level set | **Read from source** (variant list, `validation.rs`); the final C printer was not read |
| The baseline emits E-shaped jumps (nested list to an enclosing-list join) | **Read from a commit message** (`37424fd8`); how often F-shaped jumps occur is **unknown** |
| Whether F ever improves the optimum over E | **Unknown**; measured only by the Oracle variant in §9.2 item 4, on synthetic graphs |
| The host rewrites a jump to a pure shared return block into a per-edge `return` inside the drivers, and `tail_dup` clones straight-line return tails after structuring (limits 6 / 8 / 160) | **Read from source**; how often each fires on real functions is **unknown** |
| The loop-exit edge-sensitivity comment in `while_loop.rs` | **Read from a comment**; about loops, so not known to apply to P0's acyclic domain; the declined-SSA-plan path is **not traced** (T-14) |
| `replay_terminator_web_reads` doc: placement depends on the lowering site | **Read from a doc comment**; **observed by T-11b** (§12 item 15) on a production-state builder: on a join-then-`Return` diamond the two topological capture orders agree byte for byte (SSA plan accepted and declined), and lowering the `Return` before its predecessor reads `rcx` where the others read `rax` (equal values, different statements). One fixture; an earlier probe on a bare `PreviewBuilder::new` is withdrawn |
| Lemma T (termination), Lemma R (totality), Lemma M (monotone composition), S0–S4 soundness, counting `3^n` | **Derived by hand**, not machine-checked, not tested |
| That `Residual` was dominated in P0 and that removing it loses no derivation that closes | **Derived by hand** (Lemma R); T-08 checks it on generated CFGs |
| Counterexample structures and their goto counts (1–3, 10) | **Derived by hand**; the Oracle must confirm (T-01..T-14) |
| Costs 9 and 10 numbers | **Illustrative**, not measured |
| Anything about FCS output quality, speed, or novelty | **Unknown**; no claim made. Related work was not surveyed, so no novelty statement is made |

## 12. Corrections to the v0.4 draft

Changes made while turning the draft into rules, so a reviewer can see what was not in v0.4:

1. **Single normal continuation.** The draft says "normal entry and normal continuation ports". A structured `if`/`else` can only fall into one next block, so `cont(H)` is a single block (C4); the draft's `N` set was under-specified.
2. **Backward gotos.** The draft's `E12` covers `R1 → R2` only. Because text order is not topological order, edges `R2 → R1` exist; Q2 covers both directions.
3. **Exposed labels are determined, not chosen.** `top(H)` is the set at the outermost list, so exposure is a function of the expression; this removes an interface dimension. `In_pending` is derived and enforced by I2/S4.
4. **Labels are not in `A`**, to keep costs compositional (§4.3, §6).
5. **Polarity is not a search dimension** (§3); it is a certificate field the checker verifies.
6. **Residual**: the v0.4 draft's priced `Residual` region was first given a canonical layout, then removed under decision Q3 (item 12).
7. **S3 incumbent** must be an FCS-grammar derivation, not the baseline.
8. **The draft's selection example** ends with "cumulative block depth 7" without defining the candidates; it is replaced by counterexample 10, whose numbers are explicitly illustrative.
9. **Return joins** (§2, §9.4, T-14): exclusive ownership may cost jumps the baseline does not pay. After tracing the host, two separate mechanisms exist (a per-edge `return` in the drivers, a `tail_dup` post-pass); Q1 was decided to keep exclusive ownership, with a comparison protocol and a declined-SSA-plan test instead of hiding the asymmetry.
10. **Fixed after automated review of this PR** (three P2 findings, each checked against the text): S3 preserves only the optimum, not the frontier (§5.4, §9.3); the (since removed) Residual order now restarts at unvisited blocks; Residual was never optimal because the all-goto derivation always closes, so Lemma R, counterexample 8 and T-08 were restated, and A8 (`h_max ≥ 1`) was added.
11. **Label scope fixed to E** (§4.3, §9.2 item 4): Q2 decided; S rejected, F measured only in the Oracle, with the decision rule recorded before the measurement.
12. **`Residual` and `U` removed** (§4.4, §6, counterexample 8, Q3): dominated in P0, it enlarged the chart and the Oracle and drew two review findings; the seed derivation replaces its roles, the cost vector becomes `(G, D, A)` with resource `h`, and the conditions for reintroducing a delegating construct are recorded.
13. **Provenance by body table** (§7, Q4): `StmtOrigin` cannot name a block; the checker expands the certificate with a block-indexed table and compares. Q5–Q7 take their defaults (owner asked to proceed without discussing them separately), and P0-B starts as a draft PR in parallel with this review.
14. **Found while implementing P0-B (draft PR)**, each by a test, none by reasoning alone: (a) C3' and C7 above (the invariant test "no pending goto lands inside `own`" failed on a random CFG; C7 removed a dead candidate and no closed derivation); (b) the checker needed the entry-block clause (the mutation campaign found programs that realize every edge but start at the wrong block); (c) over 4,694 mutated certificates the checker accepts exactly the Oracle's closed derivations (0 accepted-underivable, 0 rejected-derivable), and every one of 62,141 closed derivations on 160 random CFGs (`n ≤ 5`) passes the checker. These are synthetic graphs: they test the rules against the checker, not the decompiler.
15. **The host adapter and what it measured** (P0-B, draft PR; `fcs/host.rs`). The adapter admits only an identity `virtual_block_map`, no FAS/irreducible edges, no landing pads or active switch targets (A2, A6), reads every terminator once inside one `lower_observed`, and builds the table, materializes and runs the checker inside one `lower_isolated`, so the host commits only a checked body. It is not registered anywhere. **Correction (T-11b):** an earlier revision of this item reported that a join's `return` was `Var(rax)` or a `Select` depending on capture order. That was measured on a bare `PreviewBuilder::new`, which skips what structuring runs after (`run_incremental_heritage`, `prime_call_result_bindings`, `prepare_ssa_emission`, `prepare_join_web_emission`, `plan_exact_call_argument_merges`); it is not the production state and the finding is withdrawn. In the production state (`fission-pcode` `builder/materialize/fcs_host_tests.rs`), on one diamond into a join and then a `Return` whose carrier is the parameter register, with the SSA plan accepted (3 bindings) and declined (a named aggregate parameter type), the smallest-first and largest-first topological capture orders give byte-identical statements, and the anti-topological order (`Return` lowered before its predecessor) reads `rcx` where they read `rax` (equal values, different statements): the order is observable, so the adapter captures topologically. One fixture says nothing about other shapes. **T-14 (mechanical only):** the four combinations SSA accepted/declined × optimum/all-goto-seed certificate each emit a body the checker accepted, and each body returns what the p-code returns on 6 inputs (24 runs), by an interpreter sharing no code with the checker; with the expected value perturbed the test fails. **T-12:** an emitted attempt, an exhausted-budget attempt and an admission-declined attempt (a loop) each leave `structure_by_match_fold` output on the same prepared builder unchanged. The mock-host campaign (400 random reachable acyclic CFGs of 6 blocks, 25,600 valuations) shows the emitted statements, run by an interpreter that shares no code with the checker, visit the same blocks as the CFG; 230 of the 400 bodies contain a goto. With the condition negation disabled, that test fails. T-07 (a switch is declined), the cyclic and virtualized declines, and the Exact-budget `Inconclusive` path are covered on the mock host. **Research hook and the `verify` runs (owner approved an opt-in, default-off hook after the standalone decision).** `FISSION_FCS=1` offers FCS as one more candidate in `try_alternative_structurings` (preview on a thrown-away fork, committed only for a winner); without the variable nothing changes. With `FISSION_EXPERIMENTAL_STRUCTURING_ORACLE=1 FISSION_EXPERIMENTAL_STRUCTURING_FORCE=FCS` its body is taken whenever it emits. The control is the same run with the oracle on and no FCS. Runs: `fission_cli verify --all --tier ground-truth --runs 32` (quick-release build), emulator only.

1. *Three small fixtures* (35 functions): verdict counts identical to the control; FCS changed the printed code of 4 functions (arm order), each `equivalent` on 64/64 runs; swapping the emitted arms makes `verify` report `diverged`, so `verify` sees FCS's body.
2. *Twelve x86-64 binaries of the pinned FreshBench M1 sample set* (hash-checked against the pinned manifest; 13,224 functions; used only to run `verify`, not for any similarity or quality claim). **The first run found two real problems, both fixed.**
   - **Unbounded Exact mode.** One 12-block, 8-conditional function made the plan run 12 minutes and 4 GB (10,000,000 rule applications took 27 s, about 370 thousand per second; 100,000 took 0.18 s). `HostConfig::default()` now carries `HOST_EXACT_BUDGET = 200_000`; exhausting it is `Inconclusive`, FCS declines, and that function takes 0.8 s end to end.
   - **A shared `Return` whose value the host recovers per edge.** For a `Return` with two or more predecessors the host recovers the value along each incoming edge (`lower_return_join_expr_for_predecessor`); the predecessor's body does not carry it (the computation is lazy), so FCS's single opaque `Return(Var(rax))` dropped the post-call computation. Before the fix, FCS output was `diverged` where the control was not on 15 of 430 functions in one binary and 9 of 577 in another (10 and 4 of those had been `equivalent`). The adapter now asks the host, on a thrown-away fork, for every edge into such a `Return` and declines if any has a recovered value (`HostDecline::ReturnJoinCarriesValue`). The earlier tests could not see this: their `rax` was assigned explicitly in the arms.
   - **After both fixes:** FCS committed a body on 1,826 of 13,224 functions (13.8%). Against the control, verdicts changed on 15: `equivalent`→`diverged` 3, `inconclusive`→`equivalent` 1, `diverged`→`equivalent` 1, →`inconclusive` 7, →`suspect` 2, →`unsupported` 1. The three `equivalent`→`diverged` functions each diverge the same way when the existing DREAM driver is forced on them, and are `equivalent` under forced match-fold, so the cause lies downstream of structuring and is shared with an existing driver; none of the three is an FCS lowering error. A rerun of all twelve binaries on a clean build of the pushed head reproduced every one of the 26,448 per-function verdicts (control and FCS). **Two of the three, in two different places (measured by printing `hir.return_type` and the return candidates; corrected 2026-12-21, an earlier version of this paragraph put both on the first-candidate fallback, which is true of only the first):** `0x8db0`: control `i32`, FCS `u64`. `rederive_return_type` (`fission-midend-normalize`, `types/type_infer/return_type.rs`) sees the same two returns in the other order (`[i32, u64]` against `[u64, i32]`: a `(int)(...)` and a literal `4294967295`) and falls back to the first candidate, so arm order decides the return type; the `(int)(...)` arm then sign-extends to `0xFFFF…FC`, where the machine's `eax` zero-extends. `0xbde06`: control `u8`, FCS `i32`. The first candidate is `u8` in **both** arms; what differs is the candidate *set* (`[u8, u8]` against `[u8, u64]`), because a returned variable is typed by its textually first definition (`defs` keeps one entry per name) and the arm order decides which of its two assignments comes first; `promote_sub32_abi_return_width` then lifts the `u8` to `i32` (observed; why it declines in the control was not traced). The printed type name did not change in either. Choosing the narrowest candidate would fix `0x8db0` but is unsound when an arm is genuinely 64-bit, and does nothing for `0xbde06`; the fix for the first is proposed in `2026-12-21-return-type-arm-order.md` (in PR #2689, not merged), the second is measured there and not fixed. **The third (`0xd1c52`) is only partly explained:** the `(int)` in `(long long)(int)(unsigned long long)w` is gone from the PreHIR under FCS and DREAM, while FCS's captured block tables still contain it, so a pass after FCS's lowering drops it. The harness binds `w` as a 64-bit `Ptr(uchar)` (the printed signature says `int w`), and the machine code is `movsxd rax, edi`, so without the `(int)` the tree indexes with all 64 bits; the counterexample argument has high bits set. That is consistent with the divergence but was not shown by comparing the evaluated addresses. The pass that drops the cast is not identified (candidates read, not run: `strip_redundant_casts_in_expr_with_context`, `cast_elision_pass` in `cleanup/casts.rs`). Two experiments changed neither output nor verdict: taking the last instead of the first definition in `scan_def_types`, and changing the capture order. None of these downstream behaviours is fixed here; a fix in `fission-midend-normalize` needs the ADR 0006 proposal. The 11 changes away from `diverged` are functions on which the control diverged (the three I re-ran without the oracle also diverge there); the one examined (`diverged` 3/13 runs → `equivalent` 32/32) also differs in recovered struct types, so it is not explained and not claimed as an improvement. Nothing here says FCS is better or worse than the baseline.
   - **Not shown:** anything on binaries outside these twelve, other ISAs, the symbolic tier, or quality (printed-code differences are not scored). The control itself reports many `diverged` (for example 134 of 393 in one binary; whether that is the same without the oracle was checked on three functions only).

3. *The pinned FreshBench M1 sample set* (L2: 910 rows, 48 builds, 4 ISAs; `freshbench sample run`, scorer `freshbench-2.0.0-dev+26c1ce78aa6e79f2`, one run per arm, go/stop evidence only, not a quality claim). Three arms of the same `fission_cli` build (PR head `2eabc108`): the control (`FISSION_EXPERIMENTAL_STRUCTURING_ORACLE=1`), FCS **forced** (`FISSION_FCS=1` + `FORCE=FCS`) and FCS as a **candidate** (`FISSION_FCS=1`, no force).
   - **Candidate mode: FCS was selected on 0 of 910 rows.** All 910 outputs are byte-identical to the control. On the one function examined, the existing quality function rejects the FCS body (`worse on ["switches", "statements"]`). So as a candidate FCS changes nothing on this sample, for better or worse.
   - **Forced mode:** the output text changed on 77 rows (8.5%; x86-64 17, i686 20, aarch64 16, armv7 24). Total GED on the 904 rows scored in both went 59,565 -> 59,508 (-57, -0.1%), mean 65.89 -> 65.83, perfect 181 -> 179, types-perfect 277 -> 278. Row verdicts for `ged`: 5 regressed, 8 improved, 3 uncertain (bounds overlap), 888 unchanged; `status.strict` 3 regressed, 1 improved. In the 77 changed functions the printed code went from 2,933 to 2,741 lines and `goto` from 0 to 1 (counted on the text; why the lines shrank was not examined). That is noise-level, not an improvement.
   - **The 5 regressed rows (forced), and why:** two lost a `switch` the control had (`MMC5_read`, `PIC16F819_getconf`, both x86-64): FCS's grammar has no switch, and `FORCE` takes its body over the existing switch recovery; both are `Equivalent` 64/64 under the control and under FCS (`verify --tier ground-truth`), so the change is shape, not semantics. Two replace an early `return` with a nested `if` and one merged `return` (`lxw_format_get_dxf_index`, `_ringbuffer_readable_size`; selection by the planner's objective is the presumed cause, not read from the code). Two have their variable names changed (`serial_rec`, `_ringbuffer_readable_size`): naming follows the order in which definitions are first seen, another arm-order dependence. The i686 and armv7 functions are `Inconclusive` or `Unsupported` under both arms, so nothing is known about their semantics.
   - **Not shown:** anything on the whole M1 corpus (285,875 rows; a similarity claim needs it and it was not run: roughly 50 CPU-hours per arm extrapolated from the sample's cost, run on a runner rather than here), a second run of the same arm, or a readability judgement.

4. *Why FCS offers no body, and one hypothesis that did not hold* (the same twelve binaries; `FISSION_FCS=1`, no force, `verify --tier concrete` only to make the host decompile every function; the host now prints `[DIAG] FCS declined: <reason>` under `FISSION_PREVIEW_DIAG=1`). FCS was asked on 6,897 functions: **quality-rejected 1,829 (26.5%; 1,781 of them `worse on []`, i.e. no axis worse but none better, so a tie that the baseline wins)**, unsupported terminator (switch, indirect) 1,617 (23.4%), return-join carries a value 1,377 (20.0%), cyclic (loops) 1,376 (20.0%), too many blocks 372 (5.4%), Exact budget 289 (4.2%), virtual or irreducible 36 (0.5%). These are the grammar's and the adapter's declared limits (P0: no loops, switch or per-edge return), not defects.
   - **Hypothesis tried and refuted:** that the polarity differences of the forced arm come from arbitrary tie-breaking among equal-cost certificates (`canon()` string order). A tie-break on fewer negated tests was implemented and tested on 1,200 random acyclic CFGs of 3-6 blocks: the old rule printed more negated tests on 0 of them, so the change could not move any output and was not kept. The differences against the control come from the cost objective `(G, D, A, h)` choosing different shapes, not from ties.
   - Not shown: how many of the 1,781 ties would be better, worse or equal by `verify` or by the scorer if FCS were taken on a tie.

5. *Stage 1 of the tie-selection proposal* (`docs/proposals/2026-12-20-fcs-selection-on-ties.md` section 9; research flag `FISSION_FCS_TIES=1`, default off, inert without `FISSION_FCS=1`). Sample set L2: with the flag off all 910 outputs equal the control; with it on 57 changed (x86-64 12, i686 12, aarch64 16, armv7 17), total GED -11 of 59,519 (`ged` 2 regressed, 3 improved), perfect 183 -> 183: noise-level, no claim. `verify --all --tier ground-truth --runs 32` on the twelve binaries (13,224 functions; FCS admitted on a tie on 1,163): 10 verdicts changed, **2 `equivalent` -> `diverged`** (the same two functions that diverge under the forced arm, whose causes, two different order dependences of return-type recovery, were measured there and their candidate lists re-measured on 2026-12-21; `verify` was not repeated), 6 `diverged` -> `inconclusive`, 1 -> `suspect`, 1 -> `equivalent`. The stage's stop gate fired: taking ties cannot ship until that downstream order dependence is fixed at its owner (its own ADR 0006 proposal, `2026-12-21-return-type-arm-order.md`, in PR #2689 and not merged, which fixes one of the two dependences).

**Still not covered:** T-11a (a conditional edge copy keeps `bVar`), the `verify` gate manifest, and every function shape other than the diamond and the self-loop in the tests above.

---

## Anchors

Read at `c6ebdab12b528f61eb64d745845fda7d57d62f7a`:

```text
crates/fission-pcode/src/midend/builder/ssa_emission.rs        append_ssa_edge_copies
crates/fission-pcode/src/midend/builder/ssa_emission.rs        SsaConditionalCopies
crates/fission-pcode/src/midend/builder/ssa_emission.rs        prepare_ssa_emission
crates/fission-pcode/src/midend/builder/materialize/mod.rs     lower_block_stmts
crates/fission-pcode/src/midend/builder/control/terminator.rs  replay_terminator_web_reads
crates/fission-pcode/src/midend/structuring/host_impl.rs       lower_isolated
crates/fission-pcode/src/midend/structuring/host_impl.rs       lower_observed
crates/fission-midend-structuring/src/host.rs                  StructuringHost
crates/fission-midend-structuring/src/linear_types.rs          LoweredTerminator
crates/fission-midend-structuring/src/candidate_frontier.rs    combine_sequential
crates/fission-midend-structuring/src/candidate_frontier.rs    dominates
crates/fission-midend-structuring/src/structuring_quality.rs   StructuringQuality
crates/fission-midend-structuring/src/cfg_analysis/mod.rs      CfgFactCache
crates/fission-midend-prehir/src/ir/validation.rs              defined_labels (LabelGotoResolution)
docs/adr/0021-dir-is-a-verification-tool.md                    structuring ablation (910 rows)
```
