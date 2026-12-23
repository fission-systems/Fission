# FVI-00 — Initial solver word simplifier inventory

Baseline [`b6843e90f`](https://github.com/fission-systems/Fission/commit/b6843e90fdad26cab3f60ecd0ba6fb2601fbe9b2).
See the [formal audit](2026-12-18-fvi-00-formal-audit.md) for the separate
P-code corpus. These are **F0 candidates** for a future registry.
For every entry, the Lean theorem and the Rust–Lean conformance test are
absent. The Rust tests at the end supply starting points. FVI-03 must
reconcile this manual inventory with every source branch and check
reachability before assigning coverage.

## Reading the tables

Paths start at `crates/fission-solver/src/`. Lines refer to
[`simplify.rs`](https://github.com/fission-systems/Fission/blob/b6843e90fdad26cab3f60ecd0ba6fb2601fbe9b2/crates/fission-solver/src/simplify.rs)
unless another file is named. Prefix each suffix with `solver.rewrite.`.
Expand braces in order, one ID per alternative. Replace `op` in an ID
with each lower-case Rust opcode specified in its row. IDs follow behavior
across moves. Preserve retired IDs and the history of their obligations.

- Repeated letters within a pattern denote the same canonical DAG ID.
  `c,d` are masked constants. All arithmetic results reduce modulo `2^w`.
  `M = 2^w − 1` uses `u64::MAX` at 64. Signed interpretation uses
  two's complement in `i128`.
- Unless overridden, structural binary operands, including nested ones,
  are pure BVs of equal width `w ∈ [1,64]`. Results retain w except for
  one-bit comparisons. Check `pure_width`, `equal_bv_width`, `const_any`
  and `const_value` (69–147) against validation and actual DAG metadata.
  The public simplifier does not establish well-typedness for its caller.
- Read each helper in priority order. Earlier successes exclude later
  matches. A merged constant of zero returns the remaining variable for
  add, sub and xor. Otherwise emit `BinaryConst` with the variable first.
  Check both recipe paths or prove unreachability from earlier guards.
  A fold emits a constant.

## Structural dispatch

`rewrite_dag_op_existing` (766–812) has 19 positive opcode arms. Helpers
introduce additional matches, orientations and return conditions.

| ID suffix | Helper and lines | Input → result and extra guards |
| --- | --- | --- |
| `add.fold` | simplify_add 149–153 | c + d → fold wrapping sum |
| `add.zero_{left,right}` | 154–159 | 0 + x, x + 0 → x |
| `add.merge_{left,right}` | 160–192 | (x + c) + d, d + (c + x) → x + (c + d) |
| `add.cancel_{left,right}` | 193–202 | (x − y) + y, y + (x − y) → x |
| `sub.fold` | simplify_sub 206–210 | c − d → fold wrapping difference |
| `sub.zero_right` | 211–213 | x − 0 → x |
| `sub.self` | 214–216 | x − x → 0 |
| `sub.cancel_{right,left}` | 217–224 | (x + y) − y, (y + x) − y → x |
| `sub.merge_{add,sub}` | 225–254 | (x + c) − d → x + (c − d), (x − c) − d → x − (c + d) |
| `mul.fold` | simplify_mul 258–262 | c × d → fold wrapping product |
| `mul.zero_{left,right}` | 263–265 | 0 × x, x × 0 → 0 |
| `mul.one_{left,right}` | 266–271 | 1 × x, x × 1 → x |
| `and.fold` | simplify_and 275–279 | c AND d → fold bitwise AND |
| `and.zero_{left,right}` | 280–282 | 0 AND x, x AND 0 → 0 |
| `and.self` | 283–285 | x AND x → x |
| `and.mask_{left,right}` | 286–291 | M AND x, x AND M → x |
| `or.fold` | simplify_or 295–299 | c OR d → fold bitwise OR |
| `or.zero_{left,right}` | 300–305 | 0 OR x, x OR 0 → x |
| `or.self` | 306–308 | x OR x → x |
| `or.mask_{left,right}` | 309–311 | M OR x, x OR M → M |
| `xor.fold` | simplify_xor 353–357 | c XOR d → fold bitwise XOR |
| `xor.zero_{left,right}` | 358–363 | 0 XOR x, x XOR 0 → x |
| `xor.self` | 364–366 | x XOR x → 0 |
| `xor.cancel_{left,right}_{right,left}` | cancel_xor 315–325, 367 | Inner XOR on left or right of outer XOR, repeated operand on right or left of inner XOR → other inner operand |
| `xor.merge_{left,right}_{right,left}` | 326–350, 367 | Inner XOR on either side, inner constant c on right or left, outer constant d → x XOR (c XOR d) |
| `op.fold` | simplify_shift 425–458 | Shl, Lshr, Ashr on c,d → fold. For unsigned d ≥ w return 0 except Ashr of a negative c returns M |
| `op.zero_amount` | 459–461 | Shl, Lshr, Ashr of x by 0 → x |
| `op.overshift` | 462–467 | Shl, Lshr of x by d ≥ w → 0. No such structural rule for symbolic Ashr data |
| `op.fold` | simplify_compare 481–494 | Eq, Neq, Ult, Ule, Slt, Sle, Sgt on c,d → one-bit truth using indicated signedness |
| `op.self` | 495–498 | Same seven comparisons on x,x → 1 for Eq, Ule, Sle and 0 otherwise |
| `concat.fold` | simplify_concat 502–510 | Concat(c,d) → (c shifted left by width(d)) OR d. Independent positive widths with checked sum ≤ 64 |

For `apply_extract` (512–569), write `E(x,i,n)` for the n-bit slice starting
at bit i. At each visited node require a pure source, 1 ≤ n ≤ 64 and checked
i+n within the source. Prove the slice invariant after each successful hop.

| ID suffix | Lines | Input → result |
| --- | --- | --- |
| `extract.full` | 525–527 | E(x,0,width(x)) → x |
| `extract.fold` | 528–532 | E(c,i,n) → low n bits of c shifted right by i |
| `extract.nested` | 534–543 | E(E(x,j,m),i,n) → E(x,j+i,n) with checked offset and i+n ≤ m |
| `extract.high` | 544–553 | E(Concat(h,l),i,n) → E(h,i−width(l),n) when i ≥ width(l) and slice fits h |
| `extract.low` | 554–558 | Same source → E(l,i,n) if i+n ≤ width(l) |
| `extract.residual` | 560–568 | At a crossing, other stop or 256-hop cap, return the residual slice if flattened, otherwise no match. A failed checked operation can return None earlier |

For `simplify_ite` (571–605), require a pure one-bit condition and pure
1–64-bit arms. The result has the larger arm width. Structural selection
of a narrower live arm would require explicit extension and is declined.

| ID suffix | Lines | Input → result |
| --- | --- | --- |
| `ite.live_{true,false}` | 577–591 | Ite(1,t,f) → t if width(t) ≥ width(f), Ite(0,t,f) → f under the reverse inequality |
| `ite.same` | 592–597 | Ite(x,y,y) → y |
| `ite.identity` | 598–600 | Ite(x,1,0) → x, both constants one bit |
| `ite.invert` | 601–603 | Ite(x,0,1) → x XOR 1, both constants one bit |
| `ite.invert.{fold,zero,merge_right,merge_left,emit}` | xor_with_const 372–416 | x XOR k → fold constants, return x for k=0, merge either inner XOR constant or emit BinaryConst. Here k=1 and literal x was handled earlier. Check reachability |

## Analysis-driven dispatch

`rewrite_dag_op` (887–904) tries structural, Known Bits, then Range.
Each analysis has a separate enable flag. `ExprDag::default` enables both
and setters refuse changes on populated DAGs. `AigManager::push_simplified_dag_node`
in `aig.rs` (2252–2296) checks existing nodes and aliases first, then
implements the same priority. On a miss it calls `range::refine_pair`
before storing facts. This one-round reduction can affect a later parent.

**Known Bits.** `known_compare` (607–696) requires equal pure widths and
two matching-width facts. Each true/false outcome below emits a one-bit
constant. Inconclusive tests decline. Write A and B for inclusive bounds,
using unsigned bounds for Ult/Ule and signed bounds for Slt/Sle/Sgt.

| ID suffix | True guard | False guard |
| --- | --- | --- |
| `known.eq.{true,false}` | Both have known bits and are equal fully known constants | Both have known bits and disagree on a known bit |
| `known.neq.{true,false}` | Eq false guard | Eq true guard |
| `known.ult.{true,false}`, `known.slt.{true,false}` | max A < min B | min A ≥ max B |
| `known.ule.{true,false}`, `known.sle.{true,false}` | max A ≤ min B | min A > max B |
| `known.sgt.{true,false}` | min A > max B | max A ≤ min B |

For each applicable opcode below, `known.op.constant` replaces that
operation with the masked, fully known value at the fact's width
(`fold_known_result`, `rewrite_with_known_bits`, 698–762). The caller must
establish the result width and soundness of `known_bits::analyze_op`.
`range.op.singleton` replaces the operation with its masked singleton
only when the range width equals the expected width (`range_rewriteable`,
`rewrite_with_ranges`, 814–884). Require the soundness of `range::analyze_op`,
cached child facts and reductions. The table describes eligibility.
For example, Known Bits currently returns unknown bits for division and
remainder. Eligibility alone provides no evidence of a reachable fold.

| Opcodes | Known Bits constant guard | Range singleton guard and expected width |
| --- | --- | --- |
| Add, Sub, Mul, Udiv, Urem, And, Or, Xor | Equal pure widths | Two pure widths, maximum after zero extension |
| Sdiv, Srem, Smod, Shl, Lshr, Ashr | Equal pure widths | Equal pure widths, common width |
| Eq, Neq, Ult, Ule | Only via known_compare above | Two pure widths, 1 |
| Slt, Sle, Sgt | Only via known_compare above | Equal pure widths, 1 |
| Extract | Pure source and checked in-bounds nonempty slice | Same, slice size |
| Concat | Pure children with checked sum ≤ 64 | Same, sum |
| Ite | Pure one-bit condition and pure arms | Same, maximum arm width |

Constants, variables, array and FP operations have no direct structural
rule. The five division/remainder/modulus opcodes also lack a structural
rule. Keep unsupported parents and possible pure child changes visible.
The [solver matrix](../architecture/SOLVER_CONFORMANCE.md) covers scalar
widths up to 512. `known_bits.rs` has a 512-bit mask capacity, while
`range.rs` and the local pure rewrite guards stop at 64. The wider solver
contract does not widen these guards.

## Obligations outside the local match

| ID suffix | Source | Required relation |
| --- | --- | --- |
| `dag.ite_{true,false}` | aig.rs, intern_expr_iterative_mode and canonical_dag_id | After a constant one-bit condition, skip a dead arm only with a pure live width and a known dead width no larger. Check sym_expr_bv_width's 4096-visit cap and both traversal orders |
| `dag.apply` | aig.rs, apply_dag_rewrite and intern_rewrite_result | Existing, Const, BinaryConst and Extract recipes yield well-sorted equivalent nodes. Prove mask and operand order |
| `dag.lookup` | expr_dag.rs, lookup_with_alias and alias. aig.rs, canonical_dag_id | Preserve old roots, DAG-local identities and child ordering. With a full alias table insertion can be skipped. Recomputed lookup must retain meaning |
| `dag.facts` | aig.rs, build_dag_node_fields and compute routines. range.rs, refine_pair | Preserve valid sorts, purity and soundness through insertion, fact conversion and reduction. Include variable-ID conflicts |
| `pass.materialize` | simplify_expr 59–67 and aig.rs, intern_simplified_root, materialize_dag_root | Return an equivalent tree. On interning or materialization failure the iterative clone preserves the original expression |

Keep other entry points distinct. `ast.rs` contains folding constructors.
`validate.rs` owns variable identity and mixed-width rules. `preprocess.rs`
substitutes pinned variables in complete queries. `equations.rs` owns
modular equality normalization and scoped substitution. Circuit rewrites
in `aig.rs` and the Tseitin encoding in `cnf.rs` need separate proofs.

## First tests and proof order

Start with `add.zero_right`, `sub.self`, `xor.self`, wrapping folds and
nested merges. Then handle sign boundaries, overshifts, slice crossings,
unequal Ite arms and early selection. Check both matched outputs and
near-misses using raw nodes. Require concrete witnesses or unreachability
proofs for priority overlaps. Verify each abstract transfer before using its
result to discharge an unconditional pass theorem.

Reuse `tests/integration/word_simplify.rs` in `fission-solver` for identities,
width extremes, slices, fallback, dead arms and cache parity. Its
`simplification_preserves_every_assignment` checks all assignments for
120 generated one-bit and 300 generated four-bit expressions with two
variables. This is finite testing. Add rule hit traces and an independent
Lean evaluator in the conformance work. Compare against `known_bits.rs`,
`range.rs`, `equation_solving.rs` and `soundness_probe.rs` in the same
test directory.
