# FVI-03/04 — Word simplifier rule map

Source snapshot [2a5f6d203](https://github.com/fission-systems/Fission/tree/2a5f6d203604c8bb3974131699eb5ff859320c62/crates/fission-solver/src).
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
  checks. The [FVI-04 evidence map](#fvi-04-evidence-by-rule-family)
  qualifies each claim by model, precondition and outstanding dependency.
  The [FVI-05 runner](conformance/README.md) checks 16 scalar binary and
  comparison folds and the seven initial identities. Other rule families
  lack paired tests. No implementation refinement is claimed.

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
Literal values come from the snapshot. The FVI-03 matcher stops before nested rules,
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

## FVI-09 Known Bits producers

These F2 entries model [known_bits.rs](../crates/fission-solver/src/known_bits.rs)
on the FVI-08 base `e32c301c4`. Each transfer must include every concrete
result for operands satisfying its input masks. The width index excludes
out-of-range bits. Project Rust limbs in increasing significance, assume
valid widths 1…512, in-bounds slices and checked sums. Only widths 1…64
publish comparison bounds. Mixed arithmetic and Ite arms zero-extend to
the maximum width. Shifts require equal operand widths.

| Suffix | Lean module | Operation and obligation |
| --- | --- | --- |
| `transfer.masks` | Masks | Unknown and exact inputs, disjointness iff inhabited |
| `transfer.refine` | Masks | Union of constraints is exact intersection. Reject conflicting masks |
| `transfer.bounds` | Masks | Known ones and complemented known zeros bound unsigned values. Subtract the sign weight for possible negative values |
| `transfer.{extend,extract,concat}` | Masks | High zero padding, projection and concatenation preserve membership |
| `transfer.{and,or,xor}` | Masks | Propagate both masks after widening |
| `transfer.{add,sub}` | Ripple, KnownBits | Enumerate possible incoming carries or borrows. Include unknown shortcuts and exact scalar paths |
| `transfer.mul` | Ripple, KnownBits | Add the two trailing-zero counts and truncate at the output width, or multiply exact scalars |
| `transfer.shift` | KnownBits | Logical and arithmetic shifts, including overshifts, wide sentinel 512 and symbolic amounts |
| `transfer.ite` | KnownBits | Select a known branch or intersect the two sets of guaranteed bits |
| `transfer.tree` | KnownBits | Every expression evaluation satisfies the inferred masks. Division, remainder and comparison outputs use unknown masks |
| `transfer.pass` | KnownBits | Instantiate the structural pass with these masks and bounds, Range disabled |

[Precision](FissionFormal/Solver/Precision.lean) proves preservation of
mask refinement across the transfer branches. The more precise inputs
must be inhabited. Conflicts have empty concretization, distinct from
unsupported operations. The [tests](Tests/KnownBits.lean) exercise the
dispatch and overshift cases. Rust tests independently enumerate small
abstract states. Neither test suite grants paired F3 credit.

## FVI-10 Range producers

The `interval.*` IDs model [range.rs](../crates/fission-solver/src/range.rs)
on the FVI-09 base `12a5a76e7`. Their scope is pure scalar words of 1–64 bits
with typed children, valid slices, and widths checked throughout the tree.
The `range.*` IDs above remain conditional consumers. The following claims
are F2. The [registry](registry/rules.tsv) names their Rust entry points,
exact theorem references and dependencies.

| Suffix | Solver module | Inclusion or equality proved |
| --- | --- | --- |
| `interval.hull` | RangeHull | Empty, full, ordinary and wrapped arcs decompose into unsigned pieces. Dropping a gap covers every piece |
| `interval.{union,disjoint,intersect}` | RangeHull | Union covers either operand. Positive disjointness excludes common witnesses. A returned intersection is exact |
| `interval.span` | RangeSpan | Project every integer in an inclusive span modulo the word size, including negative endpoints, crossings and full periods |
| `interval.extend` | RangeBounds, RangeAnalysis | Preserve width or zero-extend. Widening a wrapped range uses the entire original unsigned domain |
| `interval.{add,sub,mul}` | RangeSpan | Add endpoints, subtract opposite endpoints or multiply nonnegative endpoints for every piece pair |
| `interval.{extract,concat}` | RangeSpan | Shift and project a slice, or scale the high operand and add the low one |
| `interval.{bounds,compare}` | RangeBounds | Split pieces at the sign bit. Enclose unsigned and signed values and justify all seven comparison outcomes |
| `interval.{shl,lshr,ashr}` | RangeShift | Shift by a singleton, including overshifts. Symbolic amounts preserve a known zero or give full |
| `interval.ite` | RangeAnalysis | Conditionally select a widened arm or cover both |
| `interval.{to_bits,from_bits}` | Reduction | Exclude a bit only if no piece permits it. Use the ones and complemented zeros as unsigned bounds |
| `interval.reduce` | Reduction | Intersect masks, then narrow the arc when representable and nonempty. Preserve joint membership in both directions and never widen either component |
| `interval.tree` | RangeAnalysis | Inductive containment for range alone or one combined round per node. Use mask bounds or full for bitwise operations and division families |
| `interval.pass` | RangeAnalysis | Instantiate the simplifier with either proved analysis |

The hull scores each distinct start against preceding ends. Rust sorts
and merges a fixed array. The theorem requires coverage, without a claim
of optimality or monotonicity of the selected arc. For example at four
bits, joining 0 and 8 gives [8,15] ∪ {0} by tie breaking. Enlarging {0} to
[0,1] gives [0,8], dropping 15 while still covering both operands.
An unrepresentable intersection can return `none`. Reduction then keeps
the old range. The [regressions](Tests/Range.lean) include this case.

## FVI-11 Modular equations

The `equation.*` IDs describe a separate preprocessing step in
[equations.rs](../crates/fission-solver/src/equations.rs) at `030a96ccd`.
They share the registry prefix and the typed word evaluator. An assertion
is satisfied when its one-bit value is 1. The scope is pure same-width
equalities of 1–64 bit words, stable variable IDs, and ordered lists of
such assertions. See [the tests](Tests/Equations.lean) and
[the registry](registry/rules.tsv) for guards and theorem bindings.

| Suffix | Solver module | Model claim (F2) |
| --- | --- | --- |
| `equation.inverse` | EquationWord | Six Newton rounds square the residual each time, yielding an inverse for every odd word |
| `equation.collect` | EquationForm | Combining equal terms, dropping zeros and accumulating scaled forms preserve their value |
| `equation.normalize` | EquationForm | The affine difference vanishes exactly when the two sides agree. Nonlinear atoms retain their original evaluation |
| `equation.factor` | EquationDivide | The largest common power-of-two exponent is below the width if a nonzero term remains |
| `equation.divide` | EquationDivide | A solution requires divisibility of the constant. When divisible, the low-width equality is equivalent |
| `equation.classes` | EquationWord | A single variable with an even nonzero coefficient has exactly the specified low bits when the constant is divisible. Every high-bit completion works |
| `equation.pivot` | EquationDivide, Equations | Maximal division leaves an odd candidate when the reduced width is positive |
| `equation.emit` | Equations | Removing the chosen term and emitting the scaled remainder preserves the RHS, including coefficients 0, 1 and −1 |
| `equation.isolate` | Equations | Any selected odd pivot gives an equivalent equality. A missing or even candidate keeps the input |
| `equation.rewrite` | Equations | Constant, contradictory, reduced and unchanged results preserve the complete set of environments |
| `equation.substitute` | EquationScope | Finite, width-matched replacements preserve values under retained definitions |
| `equation.scope` | EquationScope | Every surviving model satisfies the definitions accumulated from full-width variable equalities |
| `equation.query` | EquationScope | Temporary equalities preserve joint models. The next query uses only persistent definitions |

The model scans possible exponents for the maximum, while Rust takes
the minimum trailing-zero count of the nonzero coefficients. Both use
the same divisibility criterion. The theorem allows any candidate index,
so it makes no cost or ordering claim. An isolated composite atom or a
self-referential pivot remains an equality. Arbitrary high bits are free
only for the isolated single-variable class, subject to other assertions.

The scope model operates on lists of equalities after projection. It
retains definitions and uses a finite sequence of typed replacements.
The cache flag abstracts the occurs, freshness and resource checks.
The proof covers the semantics of finite replacement under those
definitions. It leaves concrete cycle detection, visit and term budgets,
conjunction flattening, pointer-based width caches, scalar host operations,
and the mutable solver's query lifecycle open. Production rejection or
resource exhaustion provides no evidence of unsatisfiability.

## FVI-12 AIG and CNF

The circuit family covers successful Boolean lowering and its SAT encoding
at `38f94cc22`, extended by the local AND rewrites and the XOR and mux
phase normalization. The registry retains the existing `solver.rewrite.` prefix.
These are circuit claims with a separate scope from the word simplifier.
Each Rust symbol is a correspondence for review. The model does not prove
that the Rust code refines it.

| Suffix | Rust symbol | Preconditions | Model guarantee |
| --- | --- | --- | --- |
| `circuit.polarity` | aig.not | signed wire or constant | Complemented truth value |
| `circuit.sharing` | aig.add_and | earlier well-formed gate in either order | Bounded hit with the same value |
| `circuit.and` | aig.add_and | successful allocation or reuse | Fold constants and complements, absorb or restrict one level, reuse or append one gate |
| `circuit.blast` | aig.lower_expr | bounded bit formulas over existing wires | Shared graph with the same output vector and unchanged prefix |
| `circuit.or` | aig.add_or | two bits | Inverted AND of inverted inputs |
| `circuit.xor` | aig.add_xor | two bits | Disjunction of opposite input pairs after phase and order normalization |
| `circuit.mux` | aig.add_ite | one-bit guard and arms | Disjunction of guarded arms after constant folds and phase normalization |
| `circuit.equal` | aig.add_eq | little-endian slices | Agreement at every zero-extended index |
| `circuit.adder` | aig.add_full_adder | three input bits | Exact sum and carry with shared products |
| `circuit.ripple` | aig.add_ripple_carry_adder | zero-padded slices and carry | Low bits modulo the wider width with an exact carry invariant |
| `circuit.rename` | cnf.get_cnf_lit | positive mapped ID | Same value after variable renaming |
| `circuit.gate` | cnf.add_and_gate | positive gate and input IDs | Three clauses force exactly their conjunction |
| `circuit.assert` | cnf.assert_lit | signed roots including constants | Unit clauses, empty clause for false and no clause for true |
| `circuit.delta` | aig.to_cnf | old frontier and stable numbering | Previous definitions followed by exactly the new clauses |
| `circuit.graph` | aig.to_cnf | valid topology and pinned inputs | Models agree with evaluation at every allocated node |
| `circuit.project` | aig.evaluate_node_memo | total model of all definitions | Re-evaluation from projected inputs recovers all represented bits |
| `circuit.sat` | aig.to_cnf | bounded assertions on a valid graph | Existential CNF models in both directions, also under fixed inputs |
| `circuit.query` | aig.lower_expr | supported formulas on a valid prefix | Equivalent existential query under fixed inputs |
| `circuit.unit` | sat.check_clause_rup | active clause hints | No conflict under a consistent model |
| `circuit.proof` | sat.verify_drat_rup_proof | hinted RUP additions and deletions | Acceptance excludes every CNF model |
| `circuit.refute` | sat.solve_pure_bv_certified | accepted trace for exactly the encoded roots | No satisfying AIG input under these assertions |

The AIG model uses one-based IDs in an append-only arena with index zero
reserved for constants. Edges of stored gates must reference earlier
nonconstant nodes. Inverted edges take the Boolean complement. Pair lookup
searches both orders. It abstracts the hash table, node packing, allocation
limits and changing budgets. A sentinel returned on budget failure is
outside the successful lowering contract. The model starts at bounded bit
formulas and existing wires. The entire SymExpr dispatcher, demand masks,
adaptive arithmetic, floating point, arrays and theory reasoning remain open.

The CNF model permits arbitrary injective renaming of positive IDs with
a left inverse. Complete unused input names and bits mathematically.
Only used IDs need a representable signed literal in Rust. An unused or
undefined SAT bit can be completed for existence but is still inexact
in Rust. The append theorem requires a matching prior frontier, old
clauses and stable names. Assertions can include temporary assumptions
when the exact same roots are used in both the query and the proof.

The hinted RUP model starts from the clauses of that query. It accepts
additions only after a conflict under the negated clause and permits
deleting one equal clause. It requires an active empty clause at the end.
The Rust scanner chooses its own propagation order and tracks whether it
ever derived the empty clause. Trace extraction, normalization, DIMACS
parsing, hashing, the SAT search and general RAT are outside the theorem.
Rejected or missing evidence, Unknown, timeout and unsupported lowering
give no UNSAT conclusion.

## Fallthrough and pass obligations

| Suffix | Source | Required behavior |
| --- | --- | --- |
| `structural.decline` | rewrite_dag_op_existing 766–812 | Guard failure, no pattern, division or remainder → no structural recipe. Preserve later analysis opportunities |
| `{known,range}.decline` | rewrite_with_known_bits, rewrite_with_ranges 706–884 | Disabled, missing, ineligible or inconclusive fact → no recipe at this stage |
| `dag.opaque` | simplify.rs 786–812 and analysis defaults | Const, Var, FP and array parents receive no direct rule. Preserve unsupported status across child changes |
| `dag.ite_{true,false}` | aig.rs canonical_dag_id 749, intern_expr_iterative_mode 2378, sym_expr_bv_width 4865 | Literal one-bit condition → live pure 1–64 bit arm only with known dead width ≤ live width. Otherwise visit both. Include the 4096-visit width limit |
| `dag.lookup` | expr_dag.rs lookup_with_alias 164 and alias 232, aig.rs 2252 | Cache or alias hit → existing ID with equal meaning. Full alias table can skip insertion. Check cold and warm lookup |
| `dag.apply` | aig.rs intern_rewrite_result 2298, apply_dag_rewrite 2328 | Existing, Const, BinaryConst or Extract → equivalent canonical node with correct operand order, width and mask |
| `dag.facts` | aig.rs push_simplified_dag_node, expr_dag.rs insert_with_analysis, range.rs refine_pair | On a miss store the operation with sound reduced facts. Maintain acyclicity, child order, purity, variable identity and previous root values |
| `pass.materialize` | simplify_expr 59–67, aig.rs intern_simplified_root 2125, materialize_dag_root 2141 | Successful traversal → equivalent tree |
| `pass.{intern_failure,materialize_failure}` | simplify_expr 59–67 | Either failure → iterative clone of the original tree |

## FVI-04 evidence by rule family

The model namespace is `Fission.Solver.Word`. Each structural ID in the
tables above inherits **F2 for the typed rule's value and width** from the
corresponding row below. This classifies semantic equations. Matching the
Rust priority, representation, reachability and diagnostics still requires
separate evidence. The tests in [Structural.lean](Tests/Structural.lean)
exercise successful recipes and near misses. They do not establish full
branch coverage.

| IDs or obligation | Checked declaration in the model | Boundary |
| --- | --- | --- |
| `add.*`, `sub.*`, `xor.*` nested rules | [nestedAdd_eval, nestedSub_eval, nestedXor_eval, merge_eval](FissionFormal/Solver/Arithmetic.lean) | Both orientations, zero and emitted constants. Repeated operands use equality of complete width-tagged keys, proved injective by [key_injective](FissionFormal/Solver/Word.lean) |
| Arithmetic, bitwise, shifts and all seven comparisons | [identities_eval, fold_eval, binary_eval, compare_eval](FissionFormal/Solver/Binary.lean) | Equal-width dispatch, constants first, signed overshift, no structural division. [hostFold_sound and hostCompare_sound](FissionFormal/Solver/Host.lean) project masked host words to typed operations |
| `concat.*`, `extract.*` | [concat_eval, concat_host, slice_host, nested_slice, extract_eval](FissionFormal/Solver/Slices.lean) | Induction for every fuel, including the 256-hop residual. A miss materializes the current slice. On valid inputs all offsets fit the source and the bounded sums fit u32 |
| `ite.*` | [equalArms_eval, mux_eval](FissionFormal/Solver/Select.lean), [xorConst_eval](FissionFormal/Solver/Arithmetic.lean) | Constant selection and one-bit XOR inversion. The helper theorem includes the two shadowed branches. Calling-site reachability stays separate |
| `dag.ite_*` | [width_stack, scan_eq, early_sound](FissionFormal/Solver/Scan.lean), [visitMux_eval](FissionFormal/Solver/Soundness.lean) | Stack invariant for width computation, 4096 visits and both lazy branch choices. The model counts a compiled plan, so its runtime cost differs from early termination of the Rust scan |
| `known.*`, `range.*`, analysis decline | [Bits.constant, Bits.conflict, knownCompare_sound, knownFold_sound, Range.singleton_sound, analyze_eval](FissionFormal/Solver/Facts.lean) | **Conditional F2** for consumers of sound facts. Includes empty, full and wrapped range misses. Width agreement is enforced by indices |
| `structural.decline`, `dag.apply`, `pass.materialize` | [dispatch_eval, structural_sound, pass_sound](FissionFormal/Solver/Soundness.lean), [pass_valid, checked_success](FissionFormal/Solver/Validity.lean) | Recursive tree model with direct recipe construction. Mixed-width parents stay intact structurally while their children simplify |
| `dag.lookup`, `pass.intern_failure`, `pass.materialize_failure` | [Cache.extends_insert, Cache.insert_sound, intern_sound, run_sound](FissionFormal/Solver/Cache.lean) | **F2 for abstract root aliases** with sound prior entries. Full capacity skips insertion. Both modeled budget failures preserve the input. A read failure can leave a valid new alias |

### Composed theorem and open dependencies

For every width-indexed tree and environment, `structural_sound` gives

```lean
(pass structuralOnly e).eval ρ = e.eval ρ
```

`pass_valid` separately proves closure of the 1–64 bit domain, including
nonempty in-bounds slices and valid concatenations. `checked` rejects
invalid inputs. `checked_success` excludes an invalid result on a valid
input with sufficient budget. The typed grammar prevents ill-sorted
combinations at construction. Map consistent Rust variable IDs to the
same environment entries. Raw syntax validation and projection into that
grammar are separate obligations.

`pass_sound` quantifies over **any** `Analysis` satisfying `Analysis.Sound`.
Every supplied mask, unsigned and signed bound, and range must contain
the evaluation in every environment. Missing facts are allowed, including
when either analysis is disabled. `structuralOnly`, [`Bits.analysis`](FissionFormal/Solver/KnownBits.lean)
and [`Product.analysis`](FissionFormal/Solver/RangeAnalysis.lean) discharge
that contract. `Bits.pass_known_sound` enables Known Bits alone.
`Product.pass_range_sound` enables Range with or without Known Bits.
The [canonical cache](#fvi-13-canonical-scalar-dag) also discharges that
contract after any finite insertion and configuration trace.

The concrete DAG allocator, alias identity, failure diagnostics, traversal
frames, materializer and clone implementation also remain open. The abstract
cache stores materialized roots. Its results do not establish the Rust
stack invariant or a refinement from mutable node arrays. Wide, FP and
array contexts (`dag.opaque`) remain **F0**. The default production pass
therefore has no unconditional implementation-level claim.

### FVI-13 canonical scalar DAG

`dag.facts` is **F2** for the typed model. A key represents the complete
materialization of a pure scalar node, including the widths, variable ID,
opcode and ordered operands. The model begins after the earlier rewrite
and alias decisions. A canonical insertion can also originate from a
recipe. A lookup uses the materialized key, whereas Rust uses child IDs.

- [DAGFacts.lean](FissionFormal/Solver/DAGFacts.lean) maintains a dense
  prefix of IDs. A live cell has a valid expression, a reverse key, only
  earlier children and facts containing every evaluation. `unique` rules
  out two different typed keys at one ID. The one-step transfer uses only
  cached child products. Joint mode reduces once. The other modes publish
  only enabled components. Unknown facts can lose precision.
- [DAGCache.lean](FissionFormal/Solver/DAGCache.lean) distinguishes a hit
  at capacity from a rejected miss. `miss_iff` checks scalar validity,
  all immediate children, the exclusive query limit and the reserved
  u32 sentinel. `insert_sound` preserves all old cells, including their
  facts, and leaves the store unchanged on rejection. `result_sound`
  ties a successful ID to its key and every concrete evaluation.
- `frozen` covers configuration changes after allocation or other manager
  activity. The latter is an external Boolean. `trace_sound` and
  `old_value` cover arbitrary finite sequences, including shared uses
  and rejected operations. `pass_after` and `run_after` supply the
  analysis contract for the word pass and the separate root alias model.

The absolute allocation limit abstracts the query base and budget.
The model uses mathematical indices, typed expressions and persistent
maps. It does not verify Rust's purity classifier, variable mapping,
hash table, saturating budget arithmetic, allocator, ordering of rewrite
decisions or conversion between concrete DAGs and materializations.
Unsupported parents remain tracked by `dag.opaque`. Rust integration
tests are separate evidence and confer no paired F3 status.

### Bounded comparison recorded for this revision

A local probe on the pinned solver compared the result width and payload
of Rust `simplify_expr`, Lean `pass structuralOnly` and independent Python
integer arithmetic for 13,184 literal pairs counted across operations.
Use Add, Sub, Xor, Mul, And, Or, Shl, Lshr, Ashr, Eq, Neq, Ult, Ule, Slt,
Sle, Sgt in that order. For widths 1–4 take every pair in ascending order.
For widths 8, 16, 32 and 64 take the Cartesian square of
`[0, 1, 2, S−1, S, S+1, M−1, M, w−1, w, w+1]` with S the sign bit.
Iterate width, left operand, right operand, then operation. Encode each
row as five space-separated decimal integers `w x y resultWidth result`
with LF. All three streams had SHA-256
`0302da901c57876d515019207533b7d6dc9ef515556c32530dad4d78cb722a55`.
FVI-05 retains this population as a regression prefix and adds a
maintained comparison of structural recipes. Promotion requires
revision-bound evidence for the stated scope. Required CI remains open.


## Reproduction

From `formal/` build and audit the theorem namespaces, then recheck each
module with Lean's own kernel.

```bash
set -e
lake build
for f in FissionFormal/Solver/*.lean; do
  lake env leanchecker "FissionFormal.Solver.$(basename "$f" .lean)"
done
```

From the repository
root run `cargo test --locked -p fission-solver --test integration word_simplify:: -- --test-threads=1`.
The Rust tests exercise the production pass independently. The Lean tests
check tag, recipe and guard behavior including shadowing and misses.

When editing the matcher, reconcile all three dispatch lists and inspect
each helper in source order, including checked arithmetic, early returns,
analysis flags and the two DAG traversals. Retain IDs and re-evaluate
evidence when a guard, width, recipe, analysis or calling convention changes.
