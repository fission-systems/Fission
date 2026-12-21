# Normalize rewrite rules proved with fission-solver: first measurement

Date: 2026-12-16. Issue #1685 (Alive2-style rule table). Base: `main` at
`71809b0c6`. Test file:
`crates/fission-midend-normalize/tests/integration/invariants.rs`.

This report is mechanical evidence (AGENTS.md): it says which rewrite rules
are sound on the shapes they match, under a stated semantics. It is not a
decompiler-quality claim, and every counterexample below is unreproduced on a
real row (see "Reproduction").

## Method

Each case builds a PreHIR expression that a rule's pattern matches, runs the
real public rule function on it (`apply_rule_normalization`, the
`arith::*` entry points, `recognize_magic_division_in_function`; not a
transcription of the rule), lowers the input and the rewritten output to
`fission_solver::ast::SymExpr` and asks `solve_pure_bv_certified` with
`require_certificate: true` whether `pre ∧ lhs ≠ rhs` is satisfiable.

- `UnsatCertified`: the refutation was replayed by the independent RUP/DRAT
  checker. The rewrite is sound at that width, for those constants, for
  every value of the free variables.
- `Sat`: a counterexample. The test records width and inputs; the rule is
  not changed.
- Every case runs at every width its guard admits, 1 to 64. Constants a rule
  reads out of its pattern (shift amounts, masks, divisors) are enumerated
  exhaustively up to 16 bits and at the range ends above that
  (`FISSION_RULE_PROOF_SWEEP=full` adds neighbours and byte boundaries).
- A case whose own guard declines one of its instances marks that instance
  `optional`; a non-optional instance the rule does not fire on is a test
  failure, so a guard that silently stops matching is caught too.

### Stated semantics (the trusted part)

The certificate covers the CNF only. The PreHIR to `SymExpr` lowering is
trusted and follows normalize's own constant evaluator
(`analysis/defuse.rs`: `eval_binary`, `eval_unary`, `eval_cast_const`):

- `Const(v, ty)` is `v mod 2^bits(ty)`; `Bool` is 1 bit.
- `+ - * & | ^ <<`, unary `-`/`~` compute at the node's width; a narrower
  operand extends by its own signedness, a wider one truncates.
- `>>`/`>>s` read the left operand at its own width, then narrow ("C promotes,
  then narrows"); a shift by the width or more gives 0 or the sign fill.
- `/` and `%` take signedness from the node's type and need equal widths.
- A widening cast sign-extends only when source and destination are both
  signed.
- Two values of different width are compared at the wider width, each
  extended by its own signedness.

Division or remainder by a nonzero constant is lowered *definitionally*
(fresh `q`, `r` with `a = q*d + r ∧ r <u d` in exact (2w+2)-bit arithmetic;
signed reduced to an unsigned division of magnitudes with C truncation,
`MIN / -1` wrapping). The solver's divider circuit made one unsigned 30-bit
query take 15 s. Where the lowering builds `(x / d) * d` it also adds
`x - q*d ≡ r (mod 2^w)` over those very terms, a consequence of the
theorem that lets structural hashing share them (`recombine_remainder` went
from more than 10 s per 16-bit query to 726 instances in 3.7 s).
`definitional_division_matches_the_divider_circuit` checks this encoding
against `Udiv`/`Urem`/`Sdiv`/`Srem` at widths 1 to 10. It checks three things:
- totality of the theorem;
- agreement under the theorem alone;
- that the congruence holds for the circuits' own answers.

## Results (default sweep, all 12 tests green)

33 cases over 22 rule functions: **15,156 instances proved**,
**591 counterexamples in 7 cases**, every one of them expected and labeled in
the table. 517 instances were declined by the rule's own guard (all
`optional`). Wall time per test on the shared Mac: 0.007 s to 32 s.

| File | Rule (case) | Proved | Counterexamples |
| --- | --- | ---: | ---: |
| rule_normalizer.rs | `RuleSimplifyDoubleNegation` `~~x -> x` | 64 | 0 |
| | `RuleSimplifyDoubleNegation` `!!x -> x`, value | 65 | **63** (w = 2..64) |
| | `RuleSimplifyDoubleNegation` `!!x -> x`, as a condition | 64 | 0 |
| | `RuleLogicalIdentities` (bool guard) | 5 | 0 |
| | `RuleLogicalIdentities` (absorbing constants) | 128 | 0 |
| | `RuleSimplifyMulToShl` | 128 | 0 |
| | `RuleBitwiseIdentities` | 384 | 0 |
| | `RuleFoldConstants` (identities) | 384 | 0 |
| | `RuleFoldConstants` (C1 op C2) | 183 | **123** (non-canonical operands only) |
| simplify_algebraic.rs | `simplify_negated_const` | 927 | 0 |
| | `simplify_double_add` | 128 | 0 |
| | `simplify_factor_common_mul` | 510 | 0 |
| | `simplify_distribute_common_factor` (same width) | 191 | 0 |
| | `simplify_distribute_common_factor` (mixed width) | 2 | **92** (w = 2..63) |
| | `simplify_nested_adds_subs` | 1,016 | 0 |
| | `simplify_collect_mul_terms` | 766 | 0 |
| cleanup_shifts.rs | `cleanup_arithmetic_wrappers` (identities) | 832 | 0 |
| | `cleanup_arithmetic_wrappers` (bool test) | 1 | 0 |
| | `cleanup_arithmetic_wrappers` (full mask) | 252 | 0 |
| | `simplify_subpiece_chain` | 556 | 0 |
| | `merge_consecutive_shifts` | 4,023 | 0 |
| | `merge_consecutive_shifts` (narrower inner shift) | 1 | **62** (w = 3..64) |
| concat_subpiece.rs | `recognize_humpty_dumpty_or` | 496 | 0 |
| | `recognize_dumpty_hump_late` | 864 | 0 |
| | `recognize_concat_zext_or` | 458 | **62** (narrow-or instance) |
| flags_cond.rs | `normalize_boolean_logic` | 1,025 | **63** (`!!x`, w = 2..64) |
| | `canonicalize_sub_xor_zero_compare` | 128 | **126** (mixed width) |
| div_mod.rs | `recognize_mod_div_power_of_two` unsigned `%` | 201 | 0 |
| | `recognize_mod_div_power_of_two` unsigned `/` | 174 | 0 |
| | `recognize_mod_div_power_of_two` signed `/` | 263 | 0 |
| | `recognize_mod_div_power_of_two` signed `%` | 201 | 0 |
| | `recombine_remainder` | 726 | 0 |
| magic_div.rs | `recognize_magic_division_in_function` unsigned, W = 8 | 10 | 0 |

**Full sweep** (`FISSION_RULE_PROOF_SWEEP=full`: more constants above 16
bits, magic division at W = 16 too): **22,674 instances proved**, the same
591 counterexamples in the same 7 cases, no undecided query; 261 s wall on
3 test threads, plus 377 s for magic division alone. Its 16 W = 16 magic
queries take 1.4 to 48 s each. The checker's default bound (20M
propagations) stopped the replay of 8 of them, so `decide` raises the
bound. The checker is unchanged and still replays the whole refutation.

`recognize_dumpty_hump_late` is the rule #850 fixed (verify family D, an
unsound mask drop). Its table includes the byte-field shapes that broke it
(`(x & field) << n`); the fixed guard declines all 153 of them and proves the
864 it accepts.

## Counterexamples (unreproduced)

None of these was changed. Each is a rule without the guard its
precondition needs; whether real lifts reach the unguarded shape is the open
question (see "Reproduction").

1. **`!!x -> x` with no bool-domain guard** (two homes:
   `RuleSimplifyDoubleNegation` and `normalize_boolean_logic`). At w = 2:
   `x = 2`, `!!x = 1`, rewritten `x = 2`. Sound at w = 1, sound in a condition
   position (`truth` instances), and sound under the precondition `x <=u 1`
   (proved at every width: the guard that is missing).
2. **`RuleFoldConstants` folds `C1 op C2` in `i64` without reading width or
   signedness.** Canonical operands (an unsigned constant zero-extended, a
   signed one sign-extended) prove. The counterexamples are non-canonical
   operands:
   - a chained `(2^w - 1 + 1) / 2`, where the inner `Add` folds without
     narrowing (w = 2: `lhs = 0`, `rhs = 2`);
   - a `u64` constant at or above `2^63`, divided as a negative `i64`;
   - a signed constant stored zero-extended (the lifter's form), divided as a
     positive number.
3. **`simplify_distribute_common_factor` has no width guard**:
   `(uN)(a*c1) + (uN)(a*c2) : uM -> a*(c1+c2) : uM` for N < M. At N = 2,
   M = 64: `a = 1`, `lhs = 2 + 3 = 5`, `rhs = 5 mod 4 = 1`. It runs before
   `simplify_collect_mul_terms`, which has the guard.
4. **`merge_consecutive_shifts` does not read the inner shift's type**:
   `((x >> 1) : u1) >> 1 : u3` with `x = 4` is 0, the merged `x >> 2` is 1.
5. **`canonicalize_sub_xor_zero_compare` does not read the `Sub`/`Xor`
   width**: `(a - b) : u1 == 0` with `a = 2`, `b = 0` (u2) is true;
   `a == b` is false.
6. **`recognize_concat_zext_or`** on a contrived narrow-`Or` instance
   (`x = 2` at w = 2). The canonical shapes prove; this one is the table's
   probe of what the guard does not check, and likely unreachable.

## Rules not stated, and why

- **Floating point** (`float_sign`, `ignore_nan`, `subfloat`,
  `double_precision`): `fission-solver` has no FP theory in the certified
  pure-BV path.
- **Statement- or call-level** (`recognize_compiler_runtime_division`,
  `collapse_cdq_signed_mod_in_stmts`, `apply_conditional_move_pass`,
  `apply_three_way_compare_pass`, `apply_or_compare_pass`): they rewrite
  statements, calls or `Select` structure, not one expression; they need a
  statement-level encoding.
- **Cast rules** (`canonicalize_integer_expr`, `recognize_hi_lo_extract`,
  `recognize_wide_integer_recombine`, `recognize_dumpty_hump_cast`,
  `collapse_zero_offset_cast`): normalize has no single cast-extension
  convention to state. `eval_cast_const` lets the destination name the
  extension; `cast_wide` and the comments in `concat_subpiece` read the
  source's signedness; `magic_div` says the lifter's cast signedness is
  unreliable. Proving these first needs that convention decided (a follow-up,
  not this measurement).
- **`recognize_piece2_zext_sext`**: exported but not wired into the
  pipeline.
- **Magic division beyond W = 16**: at W = 16 a query multiplies at 64 bits
  and takes 1.4 to 48 s with the certificate replayed (the full sweep runs
  all 16); at W = 32 one query did not finish in 5 minutes (bit-blasted
  multiplication), so W = 32 is not stated. Signed, add-variant and 64-bit (128-bit multiply)
  magic forms are not encoded.
- **Pointer-typed `simplify_negated_const`**, `RuleCollapseZeroOffset`
  (`PtrOffset`), `RuleSimplifySelect`, `simplify_term_order_add` (a pure
  commutation), `canonicalize_unsigned_compare_operands`,
  `canonicalize_flag_intrinsics`, `canonicalize_condition_expr`,
  `canonicalize_arm_compound_flag_condition`: not encoded in this first
  table (pointer, select or intrinsic operands).

## Each test fails without what it checks

Each control was applied by hand, run, and reverted (none is in the diff):

| Broken | Test | Result |
| --- | --- | --- |
| `recognize_dumpty_hump_late` back to its pre-#850 guard (`mask >= 1 << n` declines) | `concat_subpiece_rules_hold` | FAIL, 793 unexpected: 640 redundant masks no longer fire, 153 field masks give counterexamples (w = 3, n = 2, m = 0x2, x = 1: lhs 0, rhs 4) |
| `recognize_mod_div_power_of_two` unsigned `%` emits `% 2^(k+1)` | `div_mod_unsigned_rules_hold` | FAIL, 201 of 201 counterexamples (w = 3, k = 2, x = 4: lhs 0, rhs 4) |
| `r <u d` dropped from `division_definition` | `definitional_division_matches_the_divider_circuit` | FAIL, `agreement w=1 d=0x1: Sat` |
| the congruence written `a + q*d ≡ r` | `definitional_division_matches_the_divider_circuit` | FAIL, `congruence w=2 d=0x1: Sat` (and `recombine_remainder` stops finishing) |
| the `!!x` value expectation flipped to "always proved" | `rule_normalizer_rules_hold` | FAIL, 63 unexpected (w = 2, x = 2: lhs 1, rhs 2) |

## Reproduction

AGENTS.md asks for a counterexample to be reproduced on a real row before a
rule changes. None is reproduced. What was tried, with temporary probes
(env-gated `eprintln!` at each unguarded site, never committed) in a
quick-release `fission_cli`:

- **Reach.** `decomp --all` over the 31 binaries in
  `.github/verify-gate/manifest.txt`. The mixed-width
  `simplify_distribute_common_factor`, the narrower-inner
  `merge_consecutive_shifts` and a non-canonical `RuleFoldConstants`
  `/`/`%` were reached **0 times**. `canonicalize_sub_xor_zero_compare` fired
  103 times. In each of those an operand's width was not visible at this
  level (a `Var` whose type `expr_type` cannot see), and no fire had a known
  operand width above the inner `Sub`/`Xor` width. `!!x` with a non-`Bool`
  inner fired 43 times. In 33 the operand is a p-code flag (`zf`, `cf`, `sf`,
  only ever 0 or 1). The rest are temporaries whose type is not visible
  there.
- **Effect on verify.** 13 of the 29 functions in
  `.github/verify-gate/baseline.txt` (all in
  `x64_static_printf_malloc.elf`) reach `!!x`. With the unguarded rewrite
  skipped in both homes, the decompiled output of all 13 is byte-identical.
  `verify --tier ground-truth --runs 64 --seed 7` reports `diverged` with
  the same checked-run count on all 13 either way (3 to 60 of 64 runs
  checked). The `!!x` counterexample therefore explains none of these
  divergences.

So all six families are **unreproduced counterexamples**: real lifts reach
two of the shapes, but not on a value that shows the defect. Adding the
missing guards is a separate, measured change (sample set plus the verify
gate), not part of this measurement.

## Commands

```bash
cargo nextest run -p fission-midend-normalize --test integration invariants
FISSION_RULE_PROOF_FILTER=recombine cargo test -p fission-midend-normalize --test integration invariants -- --nocapture
FISSION_RULE_PROOF_SWEEP=full cargo test -p fission-midend-normalize --test integration invariants -- --nocapture
```
