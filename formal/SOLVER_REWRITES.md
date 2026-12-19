# FVI-03 — Word simplifier rule map

Source snapshot [b388a210e](https://github.com/fission-systems/Fission/tree/b388a210eaa8ee2881ae3074a51d44bf521afa76/crates/fission-solver/src).
All unqualified lines refer to [simplify.rs](../crates/fission-solver/src/simplify.rs).
The boundary is `simplify_expr` and its DAG helpers. AST constructors,
query preprocessing, equation solving and gate rewrites have separate contracts.

## Reading an entry

- Prefix every suffix with `solver.rewrite.`. Expand braces by Cartesian
  product in the written order. Use lower-case Rust opcodes for `op` in the
  analysis table. Keep IDs stable across moves. A merge has two outcome
  obligations under its ID, `zero` and `emit`. Keep shadowed paths visible.
- The common sort is pure BV of width w in 1…64. Structural binary inputs
  and inspected nested operands have the same width unless stated. Results
  retain w except comparisons (one bit), slices, concat and Ite. Repeated
  variables mean equal DAG IDs. c and d are literals masked to their checked
  size, M is 2^w − 1. Arithmetic wraps modulo 2^w. Signed comparisons and
  shifts use the two's complement value in i128.
- A row includes failure of all earlier applicable rows in its helper.
  `pure_width`, `equal_bv_width`, `const_any` and `const_value` (69–116)
  check purity, sort, width, literal size and mask as appropriate.
  Well-formed DAG metadata, valid IDs and consistent variable widths are
  caller obligations. The public entry point does no query validation.
- **F2** below means a general Lean model theorem with kernel and axiom
  checks for the indicated local match. **Every other ID is F0**, with
  theorem pending. Every ID has Rust–Lean conformance **not run** and no
  paired test yet. Reachability of an eligible opcode through a canonical
  DAG needs a witness or exclusion proof. These tables carry no Rust
  implementation or whole-pass verification claim.

## First ten matches (F2)

[`Fission.Solver.localRewrite_sound`](FissionFormal/Solver/Rewrite.lean)
covers every successful match below, including output width, payload
masking and equality for **every** environment. `fold_sound` connects
wrapping host operations to operations at w. `identities_sound` handles
the remaining cases. `pureWidth_iff` and `reject_widths` characterize the
width guard. The final column names an executable [Lean witness](Tests/Solver.lean)
by its returned Rule tag.

| Suffix | Rust helper and lines | Input → recipe | Tag |
| --- | --- | --- | --- |
| `add.fold` | simplify_add 149–153 | c + d → Const(c + d) | addFold |
| `add.zero_left` | simplify_add 154–156 | 0 + x → Existing(x) | addZeroLeft |
| `add.zero_right` | simplify_add 157–159 | x + 0 → Existing(x) | addZeroRight |
| `sub.fold` | simplify_sub 206–210 | c − d → Const(c − d) | subFold |
| `sub.zero_right` | simplify_sub 211–213 | x − 0 → Existing(x) | subZeroRight |
| `sub.self` | simplify_sub 214–216 | x − x → Const(0) | subSelf |
| `xor.fold` | simplify_xor 353–357 | c XOR d → Const(c XOR d) | xorFold |
| `xor.zero_left` | simplify_xor 358–360 | 0 XOR x → Existing(x) | xorZeroLeft |
| `xor.zero_right` | simplify_xor 361–363 | x XOR 0 → Existing(x) | xorZeroRight |
| `xor.self` | simplify_xor 364–366 | x XOR x → Const(0) | xorSelf |

An environment maps IDs to arbitrary raw words for nonliteral children.
Literal values come from the snapshot. The model stops before nested rules,
alias lookup and recipe insertion. A miss leaves the next stage free to
rewrite. A successful match assumes faithful projection of Rust metadata,
canonical child identity and denotations into this snapshot. Constructing
that projection and validating the actual implementation remain open.

## Remaining structural matches

`rewrite_dag_op_existing` (766–812) dispatches 19 positive opcodes.
For merges below, reduce the parenthesized constant k, return Existing(x)
if k = 0, otherwise emit BinaryConst(x, k) with the indicated operator.
For nested XOR try the left outer operand first, then the right. Within
each orientation check cancellation before merging, right inner child
before left. Equal constants may already share an ID, shadowing a merge.

| Suffix | Rust helper and lines | Input → result and guards |
| --- | --- | --- |
| `add.merge_{left,right}` | simplify_add 160–192 | (x+c)+d, d+(c+x) → x+(c+d) |
| `add.cancel_{left,right}` | simplify_add 193–202 | (x−y)+y, y+(x−y) → x |
| `sub.cancel_{right,left}` | simplify_sub 217–224 | (x+y)−y, (y+x)−y → x |
| `sub.merge_{add,sub}` | simplify_sub 225–254 | (x+c)−d → x+(c−d), (x−c)−d → x−(c+d) |
| `mul.fold` | simplify_mul 258–262 | c × d → Const(c × d) |
| `mul.zero_{left,right}` | simplify_mul 263–265 | either side 0 → 0 |
| `mul.one_{left,right}` | simplify_mul 266–271 | either side 1 → other operand |
| `and.fold` | simplify_and 275–279 | c AND d → Const(c AND d) |
| `and.zero_{left,right}` | simplify_and 280–282 | either side 0 → 0 |
| `and.self` | simplify_and 283–285 | x AND x → x |
| `and.mask_{left,right}` | simplify_and 286–291 | either side M → other operand |
| `or.fold` | simplify_or 295–299 | c OR d → Const(c OR d) |
| `or.zero_{left,right}` | simplify_or 300–305 | either side 0 → other operand |
| `or.self` | simplify_or 306–308 | x OR x → x |
| `or.mask_{left,right}` | simplify_or 309–311 | either side M → M |
| `xor.cancel_{left,right}_{right,left}` | cancel_xor 315–325, 367 | nested side, repeated inner side → other inner operand |
| `xor.merge_{left,right}_{right,left}` | cancel_xor 326–350, 367 | nested side, inner literal side → x XOR (c XOR d) |
| `{shl,lshr,ashr}.fold` | simplify_shift 425–458 | shift(c,d) → constant. For unsigned d ≥ w return 0 except negative Ashr returns M |
| `{shl,lshr,ashr}.zero_amount` | simplify_shift 459–461 | shift(x,0) → x |
| `{shl,lshr}.overshift` | simplify_shift 462–467 | shift(x,d) → 0 for d ≥ w |
| `{eq,neq,ult,ule,slt,sle,sgt}.fold` | simplify_compare 481–494 | compare(c,d) → one-bit truth with indicated signedness |
| `{eq,neq,ult,ule,slt,sle,sgt}.self` | simplify_compare 495–498 | compare(x,x) → 1 for Eq, Ule, Sle, else 0 |
| `concat.fold` | simplify_concat 502–510 | Concat(c,d) → (c shifted left by size(d)) OR d. Only const_any on each side and checked sum ≤ 64. Sort consistency relies on the DAG |

For `apply_extract` (512–569), E(x,i,n) takes n bits starting at i.
Require pure current source, 1 ≤ n ≤ 64 and checked i+n within width on
each visit. Prove the offset invariant through each hop. For
`simplify_ite` (571–605) require a pure one-bit condition and two pure
arms with result width max(tw,fw). A narrower selected arm immediately
declines. After the literal condition check, require tw = fw.

| Suffix | Lines | Input → result and guards |
| --- | --- | --- |
| `extract.full` | 525–527 | E(x,0,width(x)) → x |
| `extract.fold` | 528–532 | E(c,i,n) → low n bits of raw literal shifted right i. Literal size ≤ 64 |
| `extract.nested` | 534–543 | E(E(x,j,m),i,n) → E(x,j+i,n) for i+n ≤ m and checked j+i |
| `extract.high` | 544–553 | E(Concat(h,l),i,n) → E(h,i−width(l),n) for i ≥ width(l), checked fit in h |
| `extract.low` | 554–558 | same source → E(l,i,n) for i+n ≤ width(l) |
| `extract.residual` | 560–568 | after a hop return residual Extract at crossing, stop or 256 hops. Without a hop decline. Checked operation failure can decline earlier |
| `ite.live_{true,false}` | 577–591 | Ite(1,t,f) → t if tw ≥ fw, Ite(0,t,f) → f if fw ≥ tw |
| `ite.same` | 592–597 | Ite(x,y,y) → y |
| `ite.identity` | 598–600 | Ite(x,1,0) → x for one-bit literals |
| `ite.invert` | 601–603 | Ite(x,0,1) → x XOR 1 for one-bit literals |
| `ite.invert.{fold,zero}` | xor_with_const 372–382 | literal x XOR k → constant, x XOR 0 → x. Both shadowed at this call site by prior condition selection and k = 1 |
| `ite.invert.merge_{right,left}` | xor_with_const 383–409 | nested one-bit XOR with inner constant c → other child XOR (c XOR 1), with zero/emit outcomes |
| `ite.invert.emit` | xor_with_const 410–416 | remaining x → BinaryConst(x XOR 1) |

## Known Bits and Range

`rewrite_dag_op` (887–904) and `AigManager::push_simplified_dag_node`
(aig.rs 2252–2296) try structural, Known Bits, then Range. Each analysis
needs its enable flag. `known_compare` (607–696) requires matching pure
widths and two facts of that width. Emit Const(1) for true and Const(0)
for false, both one bit. Inconclusive tests decline. Bounds are inclusive,
signed for Slt, Sle, Sgt and unsigned for Ult, Ule.

| Suffix | True condition | False condition |
| --- | --- | --- |
| `known.eq.{true,false}` | Both have known bits and prove equal constants | Both have known bits and disagree at a known bit |
| `known.neq.{true,false}` | Eq false condition | Eq true condition |
| `known.{ult,slt}.{true,false}` | max A < min B | min A ≥ max B |
| `known.{ule,sle}.{true,false}` | max A ≤ min B | min A > max B |
| `known.sgt.{true,false}` | min A > max B | max A ≤ min B |

For each eligible opcode the input is the indicated operation on its
canonical operands. Apply the following two ID templates separately.

- `known.op.constant` in `rewrite_with_known_bits` and `fold_known_result`
  (698–762) emits the masked constant when all bits are known, width ≤ 64
  and u64 extraction succeeds. The fact supplies the output width.
  Matching the semantic width is an outstanding invariant.
- `range.op.singleton` in `range_rewriteable` and `rewrite_with_ranges`
  (814–884) emits the masked singleton at the expected width only on
  matching range width. Both families require sound analysis and child facts.

| Opcodes | Known constant eligibility | Range eligibility and expected width |
| --- | --- | --- |
| Add, Sub, Mul, Udiv, Urem, And, Or, Xor | Equal pure widths | Pure widths, maximum after zero extension |
| Sdiv, Srem, Smod, Shl, Lshr, Ashr | Equal pure widths | Equal pure widths, w |
| Eq, Neq, Ult, Ule | Excluded, use known_compare | Pure widths, 1 |
| Slt, Sle, Sgt | Excluded, use known_compare | Equal pure widths, 1 |
| Extract | Pure source and checked nonempty in-bounds slice | Same, slice size |
| Concat | Pure operands with checked sum ≤ 64 | Same, sum |
| Ite | Pure one-bit condition and pure arms | Same, maximum arm width |

These are 17 Known Bits constant, 14 Known Bits comparison and 24 Range
singleton obligations. For the five division and remainder opcodes,
known_bits.rs 829–837 produces unknown bits or no fact. range.rs 916–933
uses the known result or a full range. On positive widths those outputs
cannot establish a constant or singleton directly. Keep these cases
pending until the caller and reachability invariants are proved.

## Fallthrough and pass obligations

| Suffix | Source | Required behavior |
| --- | --- | --- |
| `structural.decline` | rewrite_dag_op_existing 766–812 | Guard failure, no pattern, division or remainder → no structural recipe. Preserve later analysis opportunities |
| `{known,range}.decline` | rewrite_with_known_bits, rewrite_with_ranges 706–884 | Disabled, missing, ineligible or inconclusive fact → no recipe at this stage |
| `dag.opaque` | simplify.rs 786–812 and analysis defaults | Const, Var, FP and array parents receive no direct rule. Preserve unsupported status across child changes |
| `dag.ite_{true,false}` | aig.rs canonical_dag_id 749, intern_expr_iterative_mode 2378, sym_expr_bv_width 4865 | Literal one-bit condition → live pure 1–64 bit arm only with known dead width ≤ live width. Otherwise visit both. Include the 4096-visit width limit |
| `dag.lookup` | expr_dag.rs lookup_with_alias 164 and alias 232, aig.rs 2252 | Cache or alias hit → existing ID with equal meaning. Full alias table can skip insertion. Check cold and warm lookup |
| `dag.apply` | aig.rs intern_rewrite_result 2298, apply_dag_rewrite 2328 | Existing, Const, BinaryConst or Extract → equivalent canonical node with correct operand order, width and mask |
| `dag.facts` | aig.rs 2294, build_dag_node_fields 2612, range.rs refine_pair | On a miss store the operation with sound reduced facts. Maintain acyclicity, child order, purity, variable identity and previous root values |
| `pass.materialize` | simplify_expr 59–67, aig.rs intern_simplified_root 2125, materialize_dag_root 2141 | Successful traversal → equivalent tree |
| `pass.{intern_failure,materialize_failure}` | simplify_expr 59–67 | Either failure → iterative clone of the original tree |

## Reproduction

From `formal/` run `lake build` and
`lake env leanchecker FissionFormal.Solver.Rewrite`. From the repository
root run `cargo test --locked -p fission-solver --test integration word_simplify:: -- --test-threads=1`.
The Rust tests exercise the production pass independently. The Lean tests
check tag, recipe and guard behavior including shadowing and misses.

When editing the matcher, reconcile all three dispatch lists and inspect
each helper in source order, including checked arithmetic, early returns,
analysis flags and the two DAG traversals. Retain IDs and re-evaluate
evidence when a guard, width, recipe, analysis or calling convention changes.
The pass theorem still needs the pending matches, sound facts, traversal
invariants, and a proof that successful rewrites compose under context.
