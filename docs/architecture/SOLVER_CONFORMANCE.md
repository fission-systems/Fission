# Solver Bitvector Conformance

The initial solver conformance surface is the pure bitvector fragment printed
by `fission-solver::smtlib`. Supported scalar bitvector widths are 1 through 512 bits, and
all widths in this fragment are measured in bits.
The AST may represent more theories, but they are not part of this matrix until
their semantics have an independent definition-based check.

Unsigned arithmetic, bitwise operations, equality, and unsigned comparisons
zero-extend the narrower operand to the wider width. `ite` zero-extends its
value arms and requires a 1-bit condition. Signed comparisons, signed
division/remainder, and shifts require equal operand widths; a mismatch is
outside the matrix and returns `Unknown`.

## Supported QF_BV Matrix

The expected result in every row is the corresponding SMT-LIB bitvector
definition. `soundness_probe.rs` compares both satisfiability and
unsatisfiability for exhaustive 4-bit inputs or operand pairs.

| Operators | Definition-based coverage |
|---|---|
| `bvadd`, `bvsub`, `bvmul` | Every 4-bit symbolic pair; constant operands and same-variable cases are also checked |
| `bvudiv`, `bvurem` | Every 4-bit constant pair and symbolic pair, including division by zero |
| `bvsdiv`, `bvsrem`, `bvsmod` | Every 4-bit constant pair and symbolic pair, including zero divisors and signed overflow cases |
| `bvand`, `bvor`, `bvxor` | Every 4-bit symbolic pair, constant pair, and same-variable cases |
| `bvshl`, `bvlshr`, `bvashr` | Every 4-bit constant pair and symbolic shift amount, including amounts at or above the width |
| `=`, `distinct`, `bvult`, `bvule`, `bvslt`, `bvsle`, `bvsgt` | Every 4-bit symbolic pair; signed constant-fold boundaries at 1, 8, 32, and 64 bits |
| `ite` | Every 4-bit condition/value pair |
| `extract` | Every 4-bit source value for a valid slice; invalid slices must return `Unknown` |
| `concat` | Every pair of 4-bit source values |

The exhaustive checks are in `crates/fission-solver/tests/integration/soundness_probe.rs`.
Wider boundary coverage lives in `tests/bit_width_contract.rs` and the AST
unit tests. The optional `tests/differential.rs` process oracle is a second
implementation check; it is ignored by default and has no Z3 or FFI dependency.
It covers what the 4-bit matrix cannot: widths up to 64 bits, operands of
different widths, arrays (`QF_ABV`) with and without a memory oracle, the
folding constructors, the model behind every `Sat`, and a solver asked several
questions in a row. `crates/fission-solver/AGENTS.md` lists its modes.

A query may be bounded with `Solver::set_conflict_budget`. One that runs out
returns `Unknown` with `UnknownReason::ConflictBudget`; it is never a verdict.

## Wide bitvectors (65 through 512 bits)

The AIG backend lowers wide variables, constants, concatenation, extraction,
modular arithmetic, bitwise operations, comparisons, shifts and ITE without
truncating at 64 bits. `SymExpr::new_bv_from_le_bytes` constructs exact
literals with existing AST nodes. The SMT-LIB reader accepts binary, hex
and fitting decimal literals through 512 bits; wide `bvnot` inverts every bit.

Registered wide variables use `Solver::get_wide_model_value` (little-endian
bytes, width and assignment status), while the compatibility u64 model and
enumeration/min/max remain narrow and never return truncated values.
Unconstrained registrations are explicitly default-completed. The wide
model follows the same query epoch and invalidation rules as the u64 model.

Regression coverage checks carry across bit 63, witness recovery, stale-model
invalidation and SMT-LIB round trips. The external Z3 test compares native and
exported SMT-LIB at 128/256/512 bits, with positive and negated cases.
This is bounded support, not a complete SMT-COMP qualification: wide arrays,
the narrow pure-BV certificate/affine optimizers, and wide scalar enumeration
are outside this extension. Multiplication and division remain subject to
the existing lowering and SAT budgets; exhaustive wide validation is pending.

## Symbolic FP value predicates (binary16/32/64/128 and x87 extended80)

`FEq`, `FNeq`, `FLt` and `FLe` now lower to exact AIG circuits. NaNs
are unordered, including signaling NaNs; numeric inequality is the negation
of numeric equality. Both signs of zero compare equal, infinities and
subnormal values retain their IEEE numerical order. Raw payload equality
(`Eq`) remains distinct from numeric equality (`FEq`).

The value theory supports binary16, binary32, binary64, binary128, and the
x87 80-bit stored format. The public `FloatLayout` describes each format;
`classify_le_bytes` distinguishes raw zero, subnormal, normal, infinity,
quiet/signaling NaN, and x87 pseudo-denormal/unsupported encodings.
The helpers `new_fiszero`, `new_fisinf`, `new_fissubnormal`,
`new_fisnormal` and `new_fisunsupported` compose symbolic predicates.
FP80/FP128 registered variable payloads are recovered losslessly through
`get_wide_model_value`. Literal-only concatenations from
`new_bv_from_le_bytes` are accepted as matching raw FP80/FP128 constants;
arbitrary symbolic BV operands remain invalid.

For x87, the explicit integer bit J is at bit 63, exponent at bits 64–78,
sign at bit 79. Per Intel SDM vol. 1 §8.2.2, E=0,J=1 is a pseudo-denormal
representing the same value as E=1,J=1; numeric comparison and numeric
normal classification use the effective exponent. E!=0,J=0 is an unsupported
encoding, not a genuine NaN. In the **masked-invalid value abstraction** it is
unordered (FEq/FLt/FLe false, FNeq true), while FIsNan remains false.
No denormal/invalid exception, exception mask or trap is modeled here.

The SMT-LIB recorder exports the predicates and the existing `FIsNan`,
`FNeg`, `FAbs` circuits as replayable bitvector terms. Float variables
are declared as their raw bitvector payloads. Export declines excessive
operand expansion rather than building unbounded strings.

Independent checks:
- Pinned symbolic comparisons against native IEEE value definitions on
  800 binary32/64 boundary pairs (3,200 predicate checks), plus unconstrained
  identities. Additional independently ranked binary16/80/128 boundary pairs
  include signed zero, extrema, pseudo-denormal aliases and invalid x87 patterns.
- Z3 native value predicates and class predicates: two independent
  encodings (AIG/CNF and the SMT-LIB exporter), five formats, ten predicates,
  100 counterexample queries over all input payloads. The x87 oracle uses
  native FP(15,64) with an independently interpreted explicit integer bit.
- Packed lane predicate mask composition and exported-script replay.

Scope: numeric predicate results only, not FP exceptions, sticky flags,
DAZ/FTZ or rounding environments. Host arithmetic folding remains
binary32/64 only. The separate pure-BV certificate API continues to refuse FP operations.

## Symbolic FP arithmetic and conversions

`FAdd`, `FSub`, `FMul`, `FDiv`, and `FSqrt` lower to pure-Rust AIG
value circuits for all five layouts. `FConvert` explicitly distinguishes
FP-to-FP, signed/unsigned integer-to-FP, and FP-to-signed/unsigned integer
conversions. Integer widths are 1–128 bits. Arithmetic and conversions to
FP use round-to-nearest, ties-to-even (RNE); FP-to-integer uses round-toward-zero
(RTZ). The legacy constructors retain those defaults. The explicit `FpEval`
node takes a 3-bit symbolic rounding operand: RNE=0, RNA=1, RTP=2,
RTN=3, RTZ=4; reserved 5–7 alias RNE (not an ISA encoding). It returns
either the rounded result or a five-bit mask in invalid, divide-by-zero,
overflow, underflow, inexact order. All five modes apply to conversions
as well as arithmetic. Underflow uses tininess after rounding with inexactness;
invalid integer conversions suppress inexact and leave the value unspecified.
Signaling NaNs and unsupported x87 encodings raise invalid; quiet NaNs alone
do not, except when converting to integer.

The circuits use widened signed unbiased exponents, normalized significands,
right-shift-with-jam for alignment and gradual underflow, full products,
restoring division, digit-pair integer square root, and a shared
Guard/Round/Sticky rounding and packing stage. Signed zeros, infinities,
subnormals and quiet NaN results are handled explicitly. Arithmetic NaN sign
and payload remain unconstrained apart from the quiet NaN encoding;
unsupported x87 encodings use the masked-invalid value abstraction.
NaN/infinity/out-of-range FP-to-integer conversions yield unspecified
bitvectors, not an architectural indefinite integer or an exception flag.

Checks include symbolic gate evaluation compared against host binary32/64
arithmetic (21,120 cases), optional native Z3 FP arithmetic across five
formats (20,800 cases), and native Z3 FP conversion checks (9,090 defined
cases). These are finite differential samples, not proofs over all inputs.
Integrated SAT/UNSAT checks cover pinned operands, typed conversions,
rounding ties, and unspecified NaN/integer payloads. The external oracle
is test-only and runs in a separate process.

`FpExceptionUpdate` composes sticky flags and reports whether any newly
raised exception is unmasked (mask bit 1 suppresses the exception).
It does not decide trap priority, instruction retirement, or architectural
register writes. MXCSR/x87/FPCR/FPSR packing, DAZ/FTZ, denormal-operand
exceptions and x87 precision control remain architecture-layer work.
The SMT-LIB recorder/exporter and pure-BV certificate API still explicitly
refuse these arithmetic, conversion and exception terms. Native Z3 checks
validate rounded values, not exception flags; pinned mathematical boundary
tests and invalid conversion range checks validate the flag contract.

## Packed SIMD and opmask value semantics

The `simd` module composes existing scalar AIG/BV/FP operations using a
checked `PackedShape` and `PackedVector`. Packed widths are 128, 256 and
512 bits, lane widths are 8, 16, 32, 64 and 128 bits; lane zero occupies
the least-significant bits. Integer add/subtract/multiply, logical ops,
shifts, signed and unsigned saturating add/subtract and comparisons act
independently on each lane. Static two-source shuffle and symbolic
permutation have explicit lane-index/group contracts; permutation ignores
control bits above the group's index width.

`FpBitcast` reinterprets a same-width BV as FP and vice versa without
changing payload bits. It is explicitly validated and prints as a raw
bitvector identity (numeric FP arithmetic export remains unsupported).
Packed FP16/32/64/128 arithmetic reuses `FpEval` and supports all scalar
rounding modes. Numeric packed FP comparison distinguishes unordered,
ordered-not-equal and numeric-not-equal. Comparisons return a 64-bit mask
with high unused bits cleared; all-ones/all-zero lane expansion is explicit.

`Opmask` is a 64-bit symbolic value, with width-specific mask logic
and zeroed unused high bits. `WriteMask` distinguishes unmasked,
merge and zero behavior; disabled lanes preserve the old bits or
become zero, including raw NaN payloads. FP raised flags are ORed only
from enabled lanes. Mask-register compare destinations clear disabled bits.
K0-as-unmasked, ISA register aliasing, upper-register clearing, instruction
specific shuffle constraints, signaling-comparison exceptions, masked
memory accesses and architectural trap/flag state are caller responsibilities.
This is value semantics, not a claim of complete AVX-512 instruction support.

Tests exercise packed SAT/UNSAT boundaries and native Z3 integer
counterexample queries plus sampled native FP packed addition. The Z3
integer queries compare the exported BV terms against widened mathematical
reference formulas; SAT integration tests exercise the actual AIG.

## Unsupported Operations

An operation without an exact circuit or a formula outside the supported
width/shape rules (including bitvector widths above 512 bits) must make
`Solver::check_sat()` return `Unknown`. Fresh,
unconstrained bits may stand in for the result internally, but they are never a
verdict. In particular, symbolic IEEE arithmetic that does not yet model
all IEEE cases must not be consumed as `Sat` or `Unsat`. The DIR
verifiers share one result classifier: only `Unsat` maps to `Equivalent`.

Arrays are outside this QF_BV matrix and are checked through the solver's
separate array/memory-oracle path.

A read is decided only when `ArrayTheory` wrote axioms that describe it.
Two shapes it does not describe return `Unknown`, and
`tests/array_sort_contract.rs` holds both with a control beside each:

- **A store whose value is wider than the array's element.** The axiom
  `select(store(a, i, v), i) == v` compares an element with `v` by
  zero-extending the element, so it asserted that `v`'s high bits are zero:
  `v == 0x1234` stored into a byte array made the problem UNSAT. SMT-LIB has
  no such store to take a meaning from. A narrower value is zero-extended,
  like every other unsigned operand.
- **An array whose index or element is not a 1-to-64-bit scalar.** The theory
  skips it, so a read through a narrow index was free bits with no record,
  and `a[i] != a[i + 0]` was SAT.

An index whose width differs from the array's index sort is compared by
zero-extension in every axiom, so the array behaves as a map from the
zero-extended index; that is consistent, and it is what an address means.

## Incremental query contracts

- Unsigned mixed-width subtraction zero-extends the subtrahend **before**
  complementing it for two's-complement addition.
- Eager assertion loading and query catch-up share one monotonic cursor. Pending
  append-only compatibility assertions are loaded before the cursor advances.
- Concrete evaluation and extrema require a satisfiable, supported context.
  Unsupported widths and UNSAT contexts do not produce guessed `u64` values.
- Input clauses and global theory lemmas are installed at decision level zero.
  All query assumptions are replayed after theory lemmas are installed. Clause
  insertion validates fresh variables, watches and immediate root conflicts.
- Learned-clause quality is captured on the conflict trail before backtracking.
  Collection retains every glue clause (`LBD <= 2`), every input/theory clause,
  and every locked reason clause.

`issue_regressions.rs` checks all 900 pairs of unsigned operands at widths one
through four (both equality and disequality queries), assertion cursors,
constant-query context, invalid extracts, array scalar abstention, and widths
through `u32::MAX`. `theory_lemma_regressions.rs` compares 2,000 delayed theory
clause sets with assumptions against direct enumeration and checks each SAT
model. The separate SAT-core suite retains its 20,000-CNF checks and the 2,000
incremental clause-sequence checks.

Whole-array scalar projections, including nested array sorts, abstain before
bit-blasting. Unsupported placeholders are capped at 64 bits regardless of
array range width; array-valued model entries are never cast into `u64`.

## Constant folding

`SymExpr::new_*` answers for constant operands without building a node, and a
caller that builds the node gets the circuit. The two must give the same
value; `tests/folding_agrees_with_lowering.rs` asserts `raw != folded` for
each constructor and expects UNSAT.

- A constant's value is its low `size` bits. `SymExpr::Const` has public
  fields, so a payload can carry more; lowering ignores the excess and the
  folds now do too. `new_eq` of the 8-bit payloads `0x1ff` and `0xff` said
  "different" where the circuit says "equal".
- The same holds for a constant shift amount, which lowering applies without
  building a shifter: the 8-bit payload `0x101` shifts by one, not by 257.
- And for `is_true` / `is_false`, which answer for a constant without a
  query: the 1-bit payload `2` is false.
- `new_fneg` and `new_fabs` act on the sign bit of the bit pattern. Folding
  a 32-bit constant through `f64` quieted a signalling NaN, so the folded
  payload differed from the circuit's.

## `fp.min`, `fp.max` and `fp.roundToIntegral`

`FpOperation::{Min, Max, RoundToIntegral}` are read from SMT-LIB and lower to
exact circuits for all five layouts.

- `fp.min`/`fp.max`: a NaN operand yields the other operand, two NaNs a quiet
  NaN with an unconstrained payload, and two zeros of the same sign the second.
  `(+0, -0)` and `(-0, +0)` are unspecified in SMT-LIB; here each is one shared
  signed zero per operation and width, so equal operands never disagree. The
  only flag is invalid, for a signaling NaN.
- `fp.roundToIntegral`: all five rounding modes, ties included; zeros and
  infinities are kept, a zero result keeps the operand's sign, NaN gives a quiet
  NaN. Flags: inexact when a nonzero fraction was discarded, invalid for a
  signaling NaN.

Independent checks: every binary16 value under every mode against the host's
`round_ties_even`/`round`/`ceil`/`floor`/`trunc` (and the inexact flag), a
binary32 tie/neighbour set, and the ignored z3 process test
`fp_symbolic_rounding_modes_match_z3` (97,280 cases over binary16/32/64, x87
extended80 and binary128, edge patterns plus random inputs; the opposite-zero
cases are only checked to be some signed zero, since z3 leaves them
unevaluated). Not covered here: see `fp.rem` below.

## Real literals in `to_fp`

`((_ to_fp eb sb) rm r)` accepts a Real constant `r`: a numeral, a decimal
(`2.5`), `(- r)` or `(/ r r)`. The value is the exact rational (big-integer
arithmetic in `src/smtlib/real.rs`, numerator and denominator at most 4096
bits; division by zero and larger literals are read errors), rounded once
under the mode to binary16/32/64/128. A literal mode picks its result directly;
a symbolic mode selects among the five results (reserved codes alias RNE).
Real has no negative zero, so an exact zero is `+0`, while a nonzero value
that underflows keeps its sign. Overflow gives infinity or the largest finite
value by mode and sign.

Independent checks: the host's correctly rounded `parse::<f32/f64>` for
nearest-even (subnormal and overflow boundaries included), 1,830 z3 process
conversions (`real_literals_match_z3_in_every_mode_and_format`, ignored,
four formats, five modes, random decimals and fractions, tie and overflow
boundaries), and bracketing tests for the directed modes. Not covered here: Real
arithmetic and `fp.to_real` (see their own section below), `Int`.

## `fp.fma`

`FpOperation::Fma` (`SymExpr::new_fp_fma`) is `a * b + c` with one rounding,
for all five layouts and all five modes, read from SMT-LIB `fp.fma`. NaN
operands, `inf * 0` and opposite infinities give a quiet NaN; an infinite
product or addend gives that infinity; a zero product gives `c`, and an exact
zero sum is `+0` (`-0` under RTN) unless both zeros share a sign. Flags:
invalid for a signaling NaN, `inf * 0` or opposite infinities; overflow,
underflow and inexact from the single rounding, and none for special values.

Independent checks: 352,800 z3 process cases (`fp_fma_matches_z3`, ignored:
binary16/32/64, x87 extended80 and binary128, every edge-pattern triple, raw
random bits, products within two binades of the addend, exact and
one-ulp-off cancellation, subnormal and overflow-sized operands, all five
modes), the host's `f32::mul_add` and `f64::mul_add` (always run, with the
invalid and overflow flags where IEEE leaves no latitude), and query-level
identities (`fma(x, 1, z) = x + z`; an exact product makes fused and unfused
agree; `(1 + 2^-10)^2 - (1 + 2^-9)` keeps its `2^-20`). Whether `inf * 0 + qNaN`
raises invalid is implementation-defined in IEEE 754 and is not asserted.

## Parametric `define-sort`

`(define-sort Vec (X) (Array (_ BitVec 8) X))` and nullary aliases are read by
the SMT-LIB reader. A parametric name is applied to sorts; the arguments are
resolved first (call by value) and bound to the parameters while the body is
read again, so a parameter shadows an alias of the same name only inside the
body. The definition is checked when it is made: parameters are distinct
atoms that are not builtin sort words, and every name in the body is a
parameter, a builtin, a number or a sort defined earlier (so a definition
cannot mention itself). Wrong arity, an unapplied parametric name and a
nullary name given arguments are errors naming the sort. Expansion is bounded
in depth (64) and in total expansions (100,000), because a chain of sorts that
each use their parameter twice is exponential at small depth.

Independent checks: the three array queries of
`tests/integration/smtlib_parametric_sorts.rs` agree with z3 (unsat, unsat,
sat). Not covered: sort parameters in `declare-datatypes`, which the reader
does not have.

## `fp.rem`

`FpOperation::Rem` is the IEEE 754 remainder `a - b * n`, `n` the integer
nearest `a / b` with ties to even, read from SMT-LIB `fp.rem`. It never
rounds, so the rounding-mode operand is ignored. A NaN operand, an infinite
`a` or a zero `b` gives a quiet NaN (invalid, unless a quiet NaN was already
an operand); an infinite `b` or a zero `a` gives `a`; a zero result keeps the
sign of `a`; `|a| < |b| / 2` gives `a`.

Two circuits compute `A * 2^(d+1) mod 2B` and the quotient's last bit (`A`,
`B` the integer significands, `d` the exponent distance); the smaller is
chosen per format. The long division does one `p + 2` bit subtract-and-select
per bit of the shifted dividend, so it is linear in the exponent range (about
81k AIG nodes for binary32, 1.17M for binary64). The modular exponentiation
computes `2^(d+1) mod 4B` by square-and-multiply over the bits of `d + 1`, one
modular squaring per bit, so it is logarithmic in the range and quadratic in
the significand. The top bits of `d + 1` need no squaring: `2^v` for those
bits is a one-hot word (a barrel shift) reduced modulo `4B` by one doubling
step per bit above `4B`'s width (8 of the 16 bits for binary128, chosen while
the word stays under 1.25 times the width); the remaining bits are modular
squarings with a dedicated squarer (each cross product once), and the
adders are the 7-gate full adder (see `add_full_adder`). Measured: binary32
55k nodes, binary64 315k, extended80 0.68M, binary128 1.90M (it was 4.7M).
z3's circuit is a `urem` as wide as the whole exponent range, and a symbolic
binary128 query was killed after 70 seconds on this machine, so these two
widths are beyond it for symbolic operands; here extended80 and binary128 fit
the default 2M-node budget (binary128 with both operands free has 5% to
spare, about 35 s to solve unoptimized; a second free binary128 `fp.rem` in
one assertion does not).

Independent checks: 5,184 z3 process cases over binary16/32/64, extended80
and binary128 (`fp_rem_matches_z3`, ignored: every edge-pattern pair, random
pairs, exponents within a few binades, exact ties `x = (2k + 1) * 2^(e - 1)`
against `y = 2^e`, and near-multiples `(k + frac) * y`; z3 evaluates concrete
operands of every width), and the host (always run: an IEEE remainder derived
from `fmod`, every binary16 dividend against two divisors plus samples against
the rest, binary32 edge/random/near-multiple pairs, binary64 pairs, with both
cores on each; the invalid flag is compared too). Query-level checks cover
ties to even, the identity `x rem 1 = x - roundToIntegral(RNE, x)` over every
finite binary16, the half-divisor bound for a concrete divisor, the special
values and the sign of a zero result, binary128 on concrete and
constant-divisor operands, and (ignored, 1.9M nodes) a fully symbolic binary128
query under the default budget, and `Unknown` under a smaller one; the
modular pieces (`2^v mod n`, exact product and square, reduction) against
integers on constants; extended80 is read as `(_ FloatingPoint 15 64)`
(see below).

## Uninterpreted functions

`(declare-fun f (S1 .. Sn) R)` over Bool, BitVec, FloatingPoint, RoundingMode
(arguments only), and `Int`/`Real` is read; `f` applies like any function
symbol, including inside `define-fun` bodies and `ite` arms.

Two encodings, chosen per function by width. When the concatenated arguments
and the result are each at most 64 bits, `f` is one array variable (listed in
`Script::declarations`) and an application is a read at the concatenated
arguments, so congruence is the array theory's read consistency, generated
on demand. Wider functions (an 80-bit argument list, a binary128 result) and
any function with an array or `Int`/`Real` argument or result use Ackermann's
reduction: every application is a fresh variable (a fresh arithmetic variable
for an `Int`/`Real` result, hidden from `get-model` like other `arith!`
helpers) and each pair of applications of one function gets
`args equal -> result equal` up front, within a 200,000-node budget (an error
past it, not a silent omission). An `Int`/`Real` argument or result compares
with arithmetic equality, two `<=` atoms, so congruence is decided by the
arithmetic theory. FP arguments enter the index with every NaN as one pattern:
SMT-LIB's `=` equates all NaNs and keeps `+0` and `-0` apart, and so must the
function. A `get-value`/`eval` term read after its check gets the scalar and
arithmetic congruence axioms tying its application to those already in scope
(`general_extra_axioms` into `ArithExtra`), so `(= (f x) 7)` followed by
`(get-value ((f x)))` prints 7; a get-value of an arithmetic-result function
with an array argument is not covered.

Independent checks: 800 random scripts compared with z3 (`random_uf_scripts_agree_with_z3`,
ignored; 401 sat, 399 unsat; half over 3-bit vectors and half over 40-bit
ones whose binary function takes the pairwise path), 200 random arithmetic
function scripts compared with z3 (`random_arithmetic_function_scripts_agree_with_z3`,
ignored; 130 sat, 70 unsat), the classic `f^3 x = x, f^5 x = x => f x = x`,
and query-level tests for several arguments, mixed sorts, FP arguments and
results, RoundingMode arguments, `Int`/`Real` congruence and model values
(`tests/integration/arith_uninterpreted_functions.rs`), and that the
placeholder applications of a `define-fun` leave no axioms behind. Functions
of arrays and a RoundingMode result are in the section after the next;
uninterpreted sorts follow this one.

## x87 extended precision as `(_ FloatingPoint 15 64)`

SMT-LIB's sort has 79 interchange bits (sign, 15 exponent, 63 fraction) with an
implicit leading significand bit; the solver's 80-bit layout is x87's, with an
explicit integer bit. The reader maps between them at every boundary: the `fp`
constructor, `(_ +zero|-zero|+oo|-oo|NaN 15 64)`, `((_ to_fp 15 64) bv79)`
(a 79-bit vector; 80 is an error) and Real literals set the integer bit
exactly when the exponent field is nonzero. That is the only encoding of each
SMT-LIB value, so:

- a declared variable of the sort carries the constraint `bits = canonical(bits)`:
  without it the solver's x87 domain also holds pseudo-denormals and
  unnormals, which are neither NaN nor any other class, and a query such as
  "not NaN, not infinite, not zero, not normal, not subnormal" would be `Sat`;
- an uninterpreted function's result of this sort is read through the same
  canonicalisation (its table holds arbitrary bits), and its NaN arguments
  collapse to one pattern as for the other formats.

Arithmetic, conversions and `fp.rem` are the circuits already checked against
z3 in `src/aig/fp.rs`. Independent checks of the boundary: 600 random
expressions (311 with a finite result) over literals, the five rounding modes,
`fp.add/sub/mul/div/sqrt/rem/fma/roundToIntegral/neg/abs` and conversions
through binary64, evaluated by z3's `simplify` and required to equal the
reader's value (`random_extended_expressions_agree_with_z3`, ignored); the
literals' exact encodings, subnormal, zero, infinity and NaN classes, widening
from binary64, the 64-bit significand, and the domain constraint
(`tests/integration/fp_extended80.rs`). Not covered here: `fp.to_ieee_bv`
(see its own section below).

## Incremental scripts: `push`, `pop`, several checks

`smtlib::parse_script` reads one non-incremental query and refuses `push`,
`pop` and a second `check-sat`. `smtlib::parse_incremental_script` reads those
commands and `check-sat-assuming` and returns one `Check` per check: every
assertion in force at it, followed by the axioms the reader generates for
them, with the assumptions of `check-sat-assuming` and the declarations in
scope. A check is a whole problem, so each can be answered by a fresh
`Solver` (`examples/solve_smt2.rs --incremental` does this) and its verdict
never depends on the order of the others.

What a `pop` removes: the scope's assertions (including the range assertions
a RoundingMode or x87 declaration makes), every name it declared or defined
(a name is free again, with any sort), and the records its terms left. An
undo log of names, not a copy of the tables, restores the state: nothing is
replaced except by a pop (a second definition of a name is an error), so
removing the names added since the `push` is exact. Generated axioms are
recomputed at every check from what is in force; ground extensionality in
particular is complete only over the indices of the whole query. Axioms for a
term that a pop removed would be harmless (they are facts about fresh
variables and Skolem witnesses), but the records are truncated so that the cost
of a check follows its scope.

Errors, not silent choices: a `pop` below level 0, a `push` nesting past
4096, a non-numeral count, `(set-option :global-declarations true)`.
The commands that print are read too (next section). The reader's
expansion budgets are counted over the whole script, not per check.

Independent checks: 500 random incremental scripts compared with z3, check by
check (`random_incremental_scripts_agree_with_z3`, ignored; 6,904 verdicts,
5,710 sat and 1,194 unsat), over scoped declarations (including redeclaration
with another width), a narrow and a wide uninterpreted function, array
equalities and `check-sat-assuming`. Controls that each fail a named test when
broken: a pop that keeps assertions, keeps declarations, keeps symbols, ignores
the count, or leaves records behind; extensionality computed at the first check
only; assumptions that persist; `:global-declarations` accepted.

## Uninterpreted sorts: `declare-sort`

`(declare-sort S 0)` (the arity may be left out) declares a sort with no
structure. An uninterpreted sort has no finite model in general, so a fixed
bitvector stand-in would make `Unsat` unsound. What makes a finite one exact is
that the formula is quantifier-free: it is satisfiable iff it is satisfiable
over a domain with one element per distinct ground term of the sort. Given a
model, restrict the sort to the values of those terms; a function's value at
the values of its argument terms is again such a value, and at any other
argument it is sent to a fixed element, so every term and atom of the formula
keeps its value. Conversely any bitvector model is a model of the sort over its
2^w elements, since nothing bounds the cardinality. A bitvector of
`ceil(log2(n))` bits (at least one) is therefore exact for `n` distinct ground
terms.

The reader counts `n` rather than guessing: a script with `declare-sort` is
read twice; the first reading counts, per sort, the declared constants and the
distinct applications `(name, argument expression)` of functions returning it
(an over-count is harmless, an under-count is not), the second encodes each
sort in its width. More than 2^20 terms is an error. Elements work as function
arguments and results, `ite` branches, `define-fun` parameters and `distinct`;
they are not bitvectors (`bvadd`, `extract` and `bvult` refuse them), two sorts
never compare, and arrays over them are refused. `Script::opaque_symbols` and
`Check::opaque_symbols` list the declared symbols of such sorts, since their
bits only name an element. Scopes: a sort declared in a scope goes with it.

A parametric `(declare-sort S n)` interns each ground application
`(S T1 .. Tn)` by its resolved argument sorts as its own uninterpreted sort id:
each instance counts its own constants and applications for its width, terms of
two instances belong to different sorts (equality and `distinct` refuse the
mismatch), nested applications and sort aliases resolve before interning, and
instances are scoped with the declaration. A model prints the sort as
`(S T1 .. Tn)` and its elements as `S!val!k`.

Independent checks: 800 random scripts compared with z3 (570 sat, 230 unsat;
two sorts, functions between them and to Bool, `ite`, `distinct`, pigeonhole
constraints), 200 random parametric-sort scripts with two instantiations, a
nullary sort and nested applications compared with z3
(`random_parametric_sort_scripts_agree_with_z3`, ignored), the classic
congruence closure queries, forty pairwise distinct constants and a chain of
five distinct applications from one constant. Controls: a width of one bit, a
count that omits the applications, and one that omits the constants each fail
the tests that need that room; parametric tests pin interning, distinctness of
instances, nesting, arithmetic-arity errors, model text and pop. Not covered:
arrays indexed or valued by a declared sort.

## Output commands and reset: `smtlib::run_script`

`parse_incremental_script` also reads `get-model`, `get-value`, `eval`,
`get-assignment`, `get-option`, `simplify`, `check-sat-using`, `get-info`,
`echo`, `reset` and `reset-assertions` and returns the script as ordered
`Step`s (`Check`, `Echo`,
`GetInfo`, `GetModel`, `GetValue`, `Eval`, `GetAssignment`, `GetOption`,
`Simplify`, `Invalidate`). `smtlib::run_script` answers them, one response per
command, and `examples/run_smt2.rs` is the command-line form. `parse_script`
(the non-incremental reader) still refuses all of them.

Rules, each taken from what z3 does and checked against it:

- A model exists only after `sat`; `assert`, `push`, `pop`, `reset` and
  `reset-assertions` take it away and a declaration does not. Otherwise
  `(error "model is not available")`. `:produce-models false` at
  `get-model`/`get-value`/`eval`/`get-assignment` also answers that error;
  setting it true after a check makes the model available again.
- `reset` forgets everything (names, definitions, sorts, scopes, assertions,
  options) but not what the script printed or the reader's work budgets.
  `reset-assertions` removes every assertion at every level and keeps
  declarations, definitions and scopes.
- `set-option` stores every option's printed value; options survive
  `push`/`pop` and `reset` clears them. `get-option` returns the stored value,
  a common default (`:produce-models` true, `:produce-unsat-cores`/
  `:produce-unsat-assumptions`/`:produce-assignments`/`:produce-proofs`/
  `:global-declarations`/`:print-success` false, `:verbosity` and
  `:random-seed` 0, `:timeout` 4294967295), or `unsupported`. Options other
  than the produce flags are ignored.
- `get-info` answers `:name`, `:version`, `:reason-unknown`, `:authors`,
  `:error-behavior` (`immediate-exit`, because the reader stops on a read
  error), `:status` (the latest `set-info :status` value or `unknown`), and
  `:assertion-stack-levels` (open scopes); any other keyword is `unsupported`.
- A `get-value` or `eval` term is defined in the check, not evaluated
  afterwards: the solver reads gates that were created after the search as
  zero, so the check that precedes the command gets a fresh variable
  `v = term` per term. `eval` prints one value rather than a pair, and a
  constant polynomial needs no arithmetic model.
- `get-assignment` reports the model value of every named Boolean term in
  scope, including names attached to subterms inside a larger assertion;
  `:named` binds a symbol scoped like a declaration, so `pop` takes it back.
- `simplify` validates its operand and returns its text unchanged: identity
  is a valid simplification, and z3's normal form is implementation-defined.
- Values print as `true`/`false`, `#x..` (widths divisible by 4) or `#b..`,
  `(fp #b.. #b.. #b..)` with `(_ NaN e s)`, `(_ +oo e s)` and `(_ +zero e s)`
  for the special values (the x87 integer bit is dropped), the long
  rounding-mode names, and `S!val!k` for an uninterpreted sort (or an instance
  `(S T1 .. Tn)` of a parametric sort).
- Arrays and functions are not printed (`get-model` says which, in a
  comment), and `get-value` of an array is a read error.

Independent checks: 300 random scripts over bitvectors up to 70 bits, Bool,
RoundingMode, Float16/32/64/128, x87 and an uninterpreted sort: every printed
model is pinned in the script and z3 must call it satisfiable, and each of 812
`get-value` results must be the only value z3 allows for its term under the
pinned model (`models_and_values_are_what_z3_allows`, ignored); eight
`reset`/`reset-assertions` scripts compared with z3, errors included
(`reset_commands_agree_with_z3`, ignored); an `eval` and option script compared
line by line with z3 (`eval_and_option_answers_match_z3`, ignored). Always-run
tests in `tests/integration/command_gaps.rs` pin options and reset,
produce-models off/on, `eval` on every value kind and arithmetic helper terms,
`simplify` validation and identity output, `get-info` context, and
`get-assignment` scope/empty/unavailable and nested names. Controls that fail
named tests: no invalidation by `assert`/`pop`, `reset-assertions` dropping a
declaration's range, `reset` keeping names, `get-value` reading the wrong term.
The generator excludes `fp.to_sbv`/`fp.to_ubv`: out of range their value is
unspecified, so a model may differ from z3's without being wrong.

## Functions over arrays and with a RoundingMode result

`declare-fun` accepts array-sorted arguments and results (1..=64-bit indices
and elements, the range the array theory's equality machinery handles) and a
RoundingMode result. An application of a function with an array argument or
result is a fresh term (a fresh array variable for an array result), recorded
with its arguments, and at every check each pair of applications of one function
gets `premise -> conclusion`: the premise is the conjunction of the argument
equalities, where an array argument's equality is the ground array equality of
the extensionality reduction (an indicator variable and a witness index), and
the conclusion is the result equality (again an array equality for an array
result). Those equalities join the ones the script made before the
extensionality axioms are generated, so the reduction's completeness argument
holds for the whole query. They are bounded: 64 applications of functions
outside the array table (arrays or arithmetic sorts), 32 array equalities
from congruence, and the existing 200,000-node congruence tree budget; past
a bound is an error, never a weaker query.

A table holds arbitrary bits, so a RoundingMode result is read through
`ite(code <= RTZ, code, RNE)` (the five modes; the reserved codes read as
nearest-even as everywhere); without it `(= (f x) RNE)` and "f x is not one of
the five modes" could both hold.

Independent checks: 300 random scripts compared with z3 (101 sat, 160 unsat, 39
skipped where z3 timed out or a budget was passed) over functions of and into
arrays, mixed arguments, `store`, `ite` and a rounding-mode function
(`random_array_function_scripts_agree_with_z3`, ignored), and the
congruence queries with extensional equality, array-valued results read back,
and a mode result that must be one of the five. Controls: no congruence axiom,
an ignored array premise and a raw mode result each fail the tests that need
them.

## Real terms and `fp.to_real`

A Real is a rational constant, or `coeff * fp.to_real(x) + offset` for one
float `x`, or an `ite` of two Reals. Numerals and decimals are Reals;
`+ - * /` (one side of `*` and the divisor of `/` constant), `< <= > >= = distinct`
and `ite` over them are read, and `define-fun` takes Real parameters and
results as a macro. Constants fold exactly (no host float; at most 4096-bit
numerators and denominators).

A comparison `coeff * to_real(x) + offset ~ 0` is `to_real(x) ~' b`,
`b = -offset / coeff`. For a finite `x` it is a float comparison against `b`
rounded toward the side the relation needs (`x < b` is `x < RTP(b)`, `x <= b`
is `x <= RTN(b)`, `x > b` is `x > RTN(b)`, `x >= b` is `x >= RTP(b)`, `x = b` is
`x = RTN(b)` for a representable `b` and false otherwise), which is exact for
a `b` of any size, including past the largest finite float and below the
smallest subnormal. `-0` and `+0` are both the Real 0.

`fp.to_real` of an infinity or a NaN is unspecified in SMT-LIB: it may be any
Real, as a function of the argument. z3 behaves that way (one value for every
NaN, a free value otherwise; `(assert (isNaN x))(assert (= (* 3.0 (fp.to_real x)) 1.0))`
is `sat`). Here `+oo`, `-oo` and NaN of each format have a free Real each; a
comparison asks about it only as `u < b` and `u <= b` against constants, two
Booleans per constant tied by the order of the constants. That is exactly the
constraint a real number has against finitely many constants, so a verdict
that depends on an unspecified value is exact in both directions.

Refused with a message, never approximated: passing a `fp.to_real` Real term
to an uninterpreted function, a term over two different `fp.to_real` terms, a
free `Int`/`Real` variable combined with `fp.to_real` in one term, a product
of two non-constant Reals, division by a non-constant or by zero, `to_fp` of
a Real that depends on `fp.to_real`, `get-value` of a Real that depends on
`fp.to_real`. Free `Int` and `Real` variables are read (see "`Int` and free
`Real`" below), and uninterpreted functions over them are read (see
"Uninterpreted functions" above).

Independent checks: an exact host comparison of binary16 values against
twelve bounds in all five relations (`a_finite_float_compares_with_a_real_exactly`,
over 10,000 verdicts, including bounds past the largest finite value and
below the smallest subnormal); 594 verdicts of random two-float scripts with
unspecified classes against z3 (`real_formulas_agree_with_z3`, ignored); the
consistency of the unspecified value per class, and four negative controls
(no order axioms, the strict bound rounded the wrong way, one unspecified
value for every class, `=` ignoring representability).

## `Int` and free `Real`: linear arithmetic

`(declare-const x Int)`, `(declare-const r Real)` (and `declare-fun` with no
arguments) declare arithmetic variables; terms are linear polynomials over
them: `+ - *` (one side constant) `/` (constant nonzero divisor), `div` and
`mod` by a constant Int (SMT-LIB's: the remainder is never negative),
`abs`, `to_real`, `to_int`, `is_int`, `ite`, and `< <= > >= = distinct` in
chains, over any mix of `Int` and `Real`. `define-fun` takes them as
parameters and results; `get-model` prints `5`, `(- 5)`, `2.0`,
`(/ 1.0 3.0)` as z3 does; `get-value` evaluates a term (including `div`,
`ite`, `to_int`) in the model; push/pop scope the variables and their atoms;
unsat cores and `check-sat-assuming` work over them.

How it is decided (`src/arith.rs`): every comparison is an atom, a one-bit
variable; the SAT core solves the Boolean abstraction; an exact simplex (Bland's
rule, strict bounds as `c + d*delta`, conflicts as the bounds of the blocked
row) checks the atoms' truth values over the arithmetic variables. A conflict
is a clause of just the atoms that clash and a fractional `Int` is a
branch-and-bound split; both are theorems and are asserted into the solver. A
split on a new integer of the Omega step is a theorem only where the equation
that introduced it holds, so it is asserted as `not(deps) or split` over that
equation's atoms (`a_split_on_an_omega_integer_does_not_outlive_its_equation`).
Over integers an atom is scaled to coprime integer coefficients and rounded;
equalities with a `Real` variable or with an integer unit coefficient are
solved away (so `x < y < x+1` with `y = to_int y`-style equalities reads as
integer atoms again) and a gcd that does not divide the constant is a
conflict. `Sat` is returned only after the assignment, with a concrete delta
for the strict bounds, is substituted into every atom with exact rationals.

Numbers are reduced `i128` fractions. What does not fit, a search that does
not end in 4,000 rounds, and what the reader cannot make linear are never
guessed: an overflow or a round limit answers `unknown` (with
`(get-info :reason-unknown)` naming it), the rest are read errors: a product of
two non-constant terms, a division by a non-constant term or by zero, `div` or
`mod` by a non-constant or of a Real, and a free variable inside a term with
`fp.to_real`. Numerals have no sort of their own
(`5` and `5.0` are one constant that takes the sort it meets), which accepts a
few ill-sorted scripts and rejects none z3 accepts.

Independent checks: 3,000 random scripts each of QF_LIA (div, mod, abs, ite),
QF_LRA (to_int, is_int, `/`) and mixed Int/Real agree with z3 on the verdict
(about 9,000 verdicts; one `unknown` each in the Int and Real runs, none in the mixed one), and
every `sat` model, printed and pinned into the script, is accepted by z3
(`integer_formulas_agree_with_z3`, `real_formulas_agree_with_z3`,
`mixed_formulas_agree_with_z3`, ignored, `FISSION_Z3`). Named tests pin
strictness, tightening, three triangles with no integer point (only branching
decides them), `div`/`mod` signs, push/pop, `get-value` of terms with helper
variables, cores, and the refusals. Negative controls (each fails a named
test): strict read as non-strict, no branching, no equality substitution, the
conflict clause with the wrong polarity, a zero delta.

### Arithmetic inside the search, Omega equations, cuts and propagation

Four things make the integer reasoning complete enough for what the
differential finds. (1) The simplex is also a `Theory` of the SAT core
(`ArithHook`): at every propagation fixpoint it decides the atoms assigned so
far, and a clashing set comes back as a conflict clause that conflict analysis
uses where the search stands (`attach_conflict` in `src/sat.rs`), instead of the
decisions being thrown away. Conflicts are therefore met at partial
assignments, not only at complete ones. (2) An integer equation with no
coefficient of ±1 is solved by the Omega test's step (`mod-hat`): a new integer
`σ` defines one variable, the equation is rewritten with smaller coefficients,
and the process repeats; the new integers are linear forms over the declared
variables, and branching is on those free lattice parameters, not on the
variables they define. (3) At a fractional point the tableau is moved to a
vertex (variables with no bound are pivoted into the basis in exchange for rows
at a bound) and a Gomory mixed-integer cut is taken from the row whose
fractional part is nearest one half; its reasons are the bounds the row used,
and it is a lemma (reasons imply the cut) over a new atom. A cut whose
coefficients exceed 10^6 is not used (the cuts built on it would overflow 128
bits); every third fractional round branches regardless. (4) Theory
propagation (`ArithHook::propagate_bounds`) iterates interval bounds on the
arithmetic variables over the assigned atom constraints to a fixpoint
(`MAX_BOUND_ROUNDS`), using the same infinitesimal `δ` for strict bounds as
the simplex; each bound records the atom assignments that imply it, and an
unassigned atom is propagated true or false with those assignments as its
reason clause when its maximum or minimum over the intervals meets its bound.
`Theory::propagate` returns such clauses, and `Sat::attach_propagation` puts
the implied literal at index 0 (where conflict analysis expects a reason
literal), watches it with the highest-level reason, and enqueues it.
Propagation is optional at every step: a conflict or lemma from `check` wins,
and an overflow or a non-unit clause is skipped rather than guessed.

Measured: `distinct` over `n` integers in `n-1` values answers `unsat` at
`n = 7` in 0.74 s (it was `unknown`) and at `n = 8` in 10 s (z3: 1.2 s; z3 does
not finish `n = 9` in a minute either). In a same-machine control run, enabling
theory propagation left those pigeonhole times within noise. Of 200 random
3-variable systems with two integer equations, 11 never ended before and none
now; 5 unbounded inequality-only systems that drifted along a ray and ended
`unknown` now answer in under 0.06 s. 1,900 random integer systems with
equations and inequalities (coefficients up to 12, 2 to 6 variables,
`integer_systems_agree_with_z3`, ignored, `FISSION_Z3`) agree with z3 on every
verdict with no `unknown`, and each `sat` model pinned into z3 is accepted.
Negative controls (each fails a named test): the arithmetic hook removed fails
`pigeonholes_over_integers_are_refuted` (`unknown` for 7 in 6); cuts removed
makes `unbounded_regions_are_closed_by_cuts` never end; the Omega step removed
makes `equations_without_a_unit_coefficient_are_solved_exactly` never end;
disabling `propagate_bounds` fails
`arithmetic_hook_propagates_strict_bound_implications` and
`arithmetic_hook_propagates_bounds_through_a_chain`; ignoring
`Theory::propagate` in the SAT loop fails
`theory_propagation_enqueues_the_implied_literal` and
`theory_propagation_conflicts_with_a_forced_opposite`.

Known weaknesses: propagation is interval bounds over the assigned constraints,
not simplex-tableau bounds, so a relation that tightens neither variable's
interval is only propagated once one does; no cut for a variable-free (`Real`)
row mixed with integers (the row is skipped, and the split is taken); and
pigeonhole shapes beyond `n = 8` are exponential, as they are for z3.

## Array index and element sorts

`(Array I E)` takes `Bool`, `(_ BitVec n)` and `FloatingPoint` (binary16/32/64/128)
for `I` and `E`, in any combination. The array theory is unchanged: `Bool` is
one bit and a float is its IEEE bits, and the reader keeps a note of how to
read each side back (`select` of a `Bool` array is a `Bool` term, of a float
array a float term). A float index goes through one canonical quiet NaN, so
every NaN is the same index, as in SMT-LIB, while `+0` and `-0` stay two.

Array equality (and so `distinct`, and the congruence axioms of functions over
arrays) compares bit patterns. That is exact for `Bool` and bitvectors and not
for floats: two NaN payloads are one value, and an index no canonical read can
reach could be the witness of a difference. Those are read errors, not
approximations; so are nested arrays, `Int`/`Real`, `RoundingMode` (reserved
codes alias nearest-even, the same problem), declared sorts (their encoding
width counts ground terms, which a free array's elements would change) and
x87 extended precision.

Independent checks: 600 random scripts over `Bool`, `BitVec 2` and `Float16`
indices (stores, selects, array equality for the non-float ones, NaN and
signed-zero indices) agree with z3 (422 sat, 178 unsat; `random_scripts_agree_with_z3`,
ignored, `FISSION_Z3`), and named tests pin read-over-write, mixed sorts,
congruence over `Bool` arrays, push/pop and the refusals. Negative control: a
float index without the canonical NaN fails both.

## Assertions, unsat cores and proofs

`get-assertions` prints the asserted terms in force, as written, one per
line in a list (`()` when empty); it follows `push`/`pop` and
`reset-assertions`. `(! t :named n)` in an `assert` names the term (a symbol
for it afterwards, scoped like a declaration), including a named subterm inside
a larger assertion; `get-assignment` reports the model values of all named
Boolean terms in scope. `get-unsat-core` needs
`(set-option :produce-unsat-cores true)` and an `unsat` last check; its answer
is an irreducible subset of the named assertions: each is dropped in turn and
stays dropped when the rest is still `unsat`, so every member is necessary
given the others and the unnamed assertions (z3's core is any such subset;
ours is the one this order finds). `get-unsat-assumptions` is the same over
the literals of `check-sat-assuming`. Anything else (option off, last check
`sat`/`unknown`, assertions changed since) answers an `(error "...")` line,
as does `get-proof`.

Independent check: 139 random named-assertion scripts over three 4-bit
variables; z3 agrees each is `unsat`, that the core with the unnamed
assertions is `unsat`, and that each member left out makes it `sat`
(`cores_are_unsat_and_irreducible_according_to_z3`, ignored).

## `fp.to_ieee_bv`

The IEEE interchange bits of a float (a z3 extension): 16, 32, 64 and 128 bits
for the IEEE sorts, 79 for `(_ FloatingPoint 15 64)` (the explicit integer bit
of the x87 layout is dropped). Every value that is not a NaN has exactly its
bits, so `to_fp` of the bits is the value again. SMT-LIB has one NaN, so its
bits are unspecified: z3 (probed) gives one unspecified NaN pattern per sort,
with sign and payload free, shared by every NaN of the sort (a computed NaN
included) and independent between sorts; this reader has the same, as a
variable constrained to be a NaN pattern, so a script may pick any NaN pattern
but not a number's bits and not two patterns.

Independent check: 230 random scripts over Float16, Float32 and extended80
(comparisons of the bits of floats and of arithmetic results, read-back
through `to_fp`, NaN guards) against z3 (`bits_agree_with_z3`, ignored); exact
bits for constants, round-trip for every sort, and the NaN-pattern semantics
above are always-run tests.

## Remaining gaps against z3

What z3 does that this solver does not, probed against the reader on
2026-12-16 (an "error" is a read error naming the construct, never a wrong
verdict; "Unknown" is a budget answer). Ordered by how much of z3's input a
gap covers, not by effort.

**Sorts and theories that are absent**
- Non-linear arithmetic (QF_NIA, QF_NRA), `bv2nat`/`int2bv`, and `Int`/`Real`
  mixed with `fp.to_real` in one term. (Linear `Int` and `Real`, QF_LIA and
  QF_LRA, are read; see "`Int` and free `Real`".) Theory propagation is
  interval bounds over the assigned constraints only, and pigeonhole-shaped
  integer problems beyond `n = 8` still take exponential time where z3 also
  takes minutes.
- Quantifiers (`forall`, `exists`), datatypes (`declare-datatypes`), strings,
  sequences and regular expressions.
- Arrays index and hold `Bool`, `BitVec` and `FloatingPoint` (not x87); no
  array of `Int`/`Real`, `RoundingMode`, a declared sort, or another array.
  Equality of arrays and functions over arrays are refused when an index or
  element is a float (see "Array index and element sorts"). Index and element
  widths 1..=64 for extensionality and for functions over arrays.
- Bitvectors are at most 512 bits wide (z3: any width).
- Floating-point sorts are `Float16/32/64/128` and x87 `(_ FloatingPoint 15 64)`
  only (z3: any `eb >= 2`, `sb >= 2`, for example `(_ FloatingPoint 3 5)`).

**Commands**
- Not read: `define-fun-rec`, `define-funs-rec`, `declare-datatypes`, the
  optimization commands (`minimize`, `maximize`, `assert-soft`), and `get-info`
  keys such as `:parameters`/`:all-statistics` (they answer `unsupported`).
  `check-sat-using` accepts a tactic expression and runs this solver's own
  search (tactics are strategy hints; the verdict is the same for the supported
  fragment).
- `get-proof` always answers an error line; no proof terms are produced.
- `simplify` validates and returns its term unchanged (no rewrite rules); the
  unsat core is irreducible but costs one solve per named assertion and is not
  the one z3 finds.
- Models print constants (including `Int`/`Real` variables) only: arrays and
  functions are a comment line, and `get-value` of an array or of a Real that
  depends on `fp.to_real` is an error. Options are stored and reported by
  `get-option`, but `:timeout`, `:random-seed` and tactic parameters do not
  change solving, and `:print-success` emits no `success` lines.

**What is refused inside the supported fragment**
- Reals: a sum of two different `fp.to_real` terms, a product of two
  non-constant Reals, division by a non-constant or zero, `to_fp` of a Real that
  depends on `fp.to_real`, constants over 4096 bits (over 120 bits in linear
  arithmetic with free variables, whose numbers are `i128` fractions).
- Bounds that answer `Unknown`: 2M AIG nodes per lowering (a free binary128
  `fp.rem` is 1.9M, nearly all of it; free binary128 `fp.div`, `fp.fma` and
  `fp.rem` fit but take 15 s, 28 s and 20 s unoptimized, `fp.sqrt` 2 s), 64
  applications of functions outside the array table, 32 array equalities
  inside their congruence axioms, `declare-sort` with more
  than 2^20 ground terms, 4,096 nested scopes.

**Engine**
- An incremental script reuses one `Solver` across consecutive checks when the
  next check's assertion list is an extension (prefix) of the previous one and
  every previously declared symbol is unchanged; appended assertions,
  repeated checks and a check-sat-assuming that extends the base keep learned
  clauses and lowered AIG/CNF warm. Any other change (a `pop` shrink, replace,
  reset, an extra get-value/assignment/helper/split assertion added by a
  check, or a check with assumptions — whose temporary array-theory state must
  not carry forward) starts a fresh `Solver` from the check's complete problem.
  Arithmetic atoms on a reused Solver are looked up by variable identity in its
  node table instead of being registered again each check. Measured on the synthetic
  `smtlib_run_script_incremental_30_checks` throughput case (same machine,
  `quick-release`, alternating A/B/A/B/A/B): p50 1.40-1.44 ms for the
  30-check script with a fresh solver per check vs 0.163-0.165 ms reused,
  about 8.6x faster.
- A local word-level simplifier (`src/simplify.rs`) runs inside the persistent
  hash-consed expression DAG owned by `AigManager` (`src/expr_dag.rs`): the DAG
  stores canonical simplified nodes and a separately bounded alias table for
  raw ops rewritten to them, so repeated lowerings reuse the rewritten result
  without re-walking rules or cloning a tree. Equal-width 1..=64-bit BV
  identities, constant folds, nested constants, shifts, comparisons, extracts,
  concat and constant-condition `Ite` are removed; array/FP operation nodes are
  never rewritten (their pure BV children use the same canonical DAG). Every
  rewrite preserves the original sort and bit width: mixed-width native `Ite`
  has the wider branch's width, and selecting a narrower branch is refused
  rather than changing the result width or a parent `Concat` value. A
  literal-constant (or simplified-constant) `Ite` skips its dead branch before
  interning only when a bounded width check proves the selected branch preserves
  the result width; otherwise both branches are interned and the full Ite is
  lowered with zero-extension. All walks are iterative under the lowering
  budget's depth, visit, unique-node and AIG limits, with node-id equality
  instead of recursive structural comparison; public `simplify_expr`
  materializes through a bounded iterative rebuild and falls back to an
  iterative clone. `ArraySelect` AIG bits are keyed by canonical `DagNodeId` and
  `get_array_select_bits` mirrors interning's rewrite and constant-Ite
  selection semantics read-only: a canonical key hit resolves directly, an
  alias cache miss re-applies the same rewrite rules to the existing canonical
  result, and an elided Ite dead branch is not traversed. Equivalent raw index
  forms therefore share model bits regardless of `set_dag_alias_limit`, and
  lookup allocates no DAG or AIG nodes. The same
  normalization runs on model evaluation, so the original assertion is true in
  the published model. It measured about 10.9x p50 faster on a synthetic 8-bit
  constant-condition `Ite` with a dead branch
  (`solver_check_sat_simplifiable_8bit`, 302-309 us vs 27.5-28.8 us,
  `quick-release`, alternating runs), with existing tiny SAT/UNSAT cases
  within a few percent. The cached-lowering microbenchmark
  `bv_lower_cached_simplifiable_8bit` measured p50 458-500 ns with the
  previous tree simplifier vs 416-417 ns with the persistent DAG (about
  1.1-1.2x faster).
- Known-bits analysis (`src/known_bits.rs`) caches context-independent
  `known_zero`/`known_one` masks (1 through 512 bits) on every canonical
  persistent-DAG node when enabled, bottom-up. Transfer functions cover
  constants/variables, AND/OR/XOR, Extract/Concat, constant shifts, Ite branch
  intersection, Add/Sub carry/borrow, Mul trailing zeros and comparison interval
  bounds; unsupported/foreign shapes stay unknown and only expression-derived
  facts are cached (scope-aware assertion facts are future work). Rewrites are
  restricted to pure 1..=64-bit shapes and preserve sort/width: fully known
  results and impossible equality/range comparisons become constants before
  AIG lowering. `AigManager`/`Solver` expose an enable/disable switch (default
  on; disabled does no analysis work) for A/B testing; `AigManager` accepts a
  mode change only while pristine and returns false once it has interned or
  lowered anything (keeping canonical lookup independent of post-population
  mode changes), while `Solver` always rebuilds its backend on a mode change,
  including assumption-only DAG/CNF/array state, and
  `Solver::with_known_bits_enabled` constructs directly in either mode.
  `KnownBits` fields are private with validated constructors/getters.
  Incremental and push/pop checks preserve semantics with either setting. Tests
  cover exhaustive 1..=4-bit soundness, sampled 8/16/32/64-bit soundness,
  512-bit masks/shifts, alias-cache independence, AIG/CNF reduction, and the z3
  differential (including 500 random formulas and 500 incremental scripts).
  On the synthetic `known_bits_on_solver_8bit` A/B case p50 was 48.0-49.6 us
  enabled vs 61.6-63.3 us disabled (about 1.27-1.28x faster, 22-24% lower latency);
  the representative query lowered to 227 AIG/CNF variables and 633 clauses vs
  278 and 786 disabled; general tiny cases stayed within a few percent and
  benchmark-process max RSS was 5.55 MB vs 5.65 MB.
- Modular range propagation (`src/range.rs`) caches context-independent
  1..=64-bit `RangeValue`s (`Empty`, `Full`, `Interval`, `Wrapped`) on
  canonical DAG nodes with private fields and validated constructors. Add/Sub/
  Mul use `u128`/`i128` overflow-aware modular spans and zero-extend mixed-width
  operands to the result width; constant shifts, Extract/Concat, Ite union
  (circular interval hull) and unsigned/signed comparisons are handled.
  KnownBits-to-Range fallback sharpens bitwise operations, and one bounded
  bidirectional reduced-product pass (`REDUCED_PRODUCT_ROUNDS = 1`) refines
  cached known bits with range-derived bits and then narrows the range with the
  refined known-bits bounds only when the circular-hull candidate stays a
  subset of both inputs; wrapped zero-extension keeps the `[0, 2^w-1]` interval
  hull so new high zero bits are retained. Singleton ranges fold pure 1..=64-bit
  comparisons/results to constants while preserving original width; FP/array/
  wide (>64) shapes return `None` and keep existing lowering. `AigManager`
  only allows mode changes while pristine; `Solver` rebuilds on any range-mode
  toggle (including assumption-only state) and offers
  `with_abstract_analysis(known_bits, range)` for direct construction.
  Verified by exhaustive 1..=4-bit concrete containment, exhaustive abstract
  operand-pair Add/Sub/Mul/shift checks, sampled 8/16/32/64-bit soundness, all
  small abstract bounds, wraparound `[250,255] + 5` -> `Wrapped(255,4)`,
  mixed-width arithmetic, cross-domain/bidirectional reduced-product tests, a
  2x2 Known-Bits/Range A/B matrix, lifecycle tests and the z3 differential. On
  `range_on_solver_8bit` p50 was 48.8-51.7 us enabled vs 64.8-67.6 us disabled
  across runs (about 1.3x faster); the representative query reduced to 227
  AIG/CNF variables and 633 clauses vs 279 and 789; benchmark-process max RSS
  varied around 5.8-6.5 MB vs 5.87 MB and general tiny cases stayed within a
  few percent.
- Adaptive lowering (`src/aig.rs`) turns cached known bits/ranges into smaller
  circuits for pure 1..=64-bit bitvectors only; wide (>64), FP and array terms
  keep the plain fallback and leave adaptive counters untouched. The default-on
  pass performs known-bit output substitution, effective-width Add/Sub/Mul,
  constant-bit carry-chain pruning, comparator narrowing, constant
  multiplication, range-aware non-constant multiplication and constant-divisor
  division specialization. Range-aware `Mul` scans only non-`FALSE` bit
  positions, uses the sparser operand as outer rows, skips zero rows/inner terms
  and adds rows at a dynamic effective span (16-bit masked 8x8: 64 candidate
  pairs vs 136). Constant multiplication chooses among shift-add, Mersenne
  `(a << k) - a` and negative-complement strategies by a static
  `CircuitCost { and_gates, carry_depth, alloc_bits }` score. Constant-divisor
  `Udiv`/`Urem` (and its use inside signed division's magnitude core)
  specializes zero, one, power-of-two shift/mask and arbitrary constants with a
  reduced remainder width and effective dividend width, preserving SMT-LIB
  truncation/remainder/modulus/zero-divisor semantics. Demand-driven lowering
  activates only for pure expressions containing an Extract/shift: top-down
  demand masks lower only requested bits (skipping undemanded sum gates while
  carries propagate), keep full `dag_lowered` vectors distinct from partial
  `PartialLoweredEntry { bits: Vec<Option<AigLit>> }`/`dag_partial` entries,
  merge later demanded bits and promote to full only when complete. All choices
  preserve sort/width; ON/OFF miters, solver tests, alias-cache-off and
  assumption-only lifecycles agree. `AigManager::set_adaptive_lowering_enabled`
  accepts a change only on a pristine manager and returns false once populated;
  direct `BvTheorySolver` use therefore rejects post-CNF mode changes and
  `Solver` constructors/setters rebuild. ON/OFF miter tests use two
  independent managers tied by shared input SAT variables, not an in-manager
  test hook. Model evaluation is read-only for the backend: it lowers on a
  scratch `AigManager` clone and evaluates resulting AIG literals structurally
  from SAT-assigned input leaves, including AND gates materialized after the
  SAT call, so post-SAT model completion is exact rather than default-zero CNF
  completion; missing demanded bits record an unsupported note (never a silent
  release-build FALSE). Tests cover random 2/3/4/8-bit terms in both affine
  modes, exhaustive 1..=4-bit shapes, 8/16/32/64-bit boundaries, exhaustive
  constant-divisor and signed division boundaries, random demand-driven
  extracts and partial-cache completion, wide fallback, targeted
  reduction/metrics, original-assertion and post-partial read-only model
  evaluation, a 16-combination adaptive/affine/known-bits/range matrix checked
  by an independent concrete AST interpreter, and 64-bit dense constant
  multiplication/complement boundaries. On the 16-bit `x * 255` query the
  adaptive circuit lowered to 172 AIG/CNF variables and 420 clauses vs 655 and
  1,869 off; a masked 8-bit comparator lowered to 29 nodes/21 variables/39
  clauses vs 39/31/69. `adaptive_lowering_on_16bit` p50 was 7.50-7.58 us vs
  24.88-25.25 us off (about 3.3x faster), with 49 allocs/19,334 bytes per
  lowering vs 65 allocs/58,518 bytes; `adaptive_solver_on_16bit` p50 was
  23.1-24.1 us vs 116.3-121.5 us off across runs (about 5x faster). P1
  benchmarks: 16-bit `Udiv(x, 10)` lowered to 388 nodes/vars and 1,068 clauses
  vs 883/883/2,553, p50 15.3-15.6 us vs 31.9-32.4 us (about 2.1x), solver
  71.9-73.4 us vs 168.5-173.5 us (about 2.3x), with 83 allocs/33,194 bytes vs
  84/60,146; extracted-low-byte `Add(x, y)` demand lowering produced 91
  nodes/75 vars/177 clauses vs 147/147/345, p50 5.63-5.67 us vs 7.33-7.38 us
  (about 1.3x), solver 19.2-19.5 us vs 31.1-31.9 us (about 1.6x), and 64
  allocs/14,156 bytes vs 51/19,778; 32-bit masked `Mul` took 18.0-18.2 us vs
  24.4-24.5 us off. General tiny SAT/UNSAT/simplifiable cases stayed within a
  few percent around the earlier baseline; benchmark-process max RSS was about
  5.82-5.87 MB. The z3 differential reports 0 disagreements across 500 random,
  300 mixed-width, 150 array, 5,710 sat/1,194 unsat incremental, and 200 wide
  cases (199 agree, 1 conflict-budget give-up); `FISSION_DIFF_ADAPTIVE=0` runs
  the same differential with adaptive lowering off.
- Word-level modular equation solving (`src/equations.rs`) runs before AIG
  lowering for pure `1..=64`-bit same-width equalities and query assumptions.
  `Eq` sides normalize as affine forms over `Z / 2^w Z` (`Add`/`Sub`, constant
  `Mul`; arbitrary pure nonlinear subterms remain opaque atoms, so odd factors
  or solvable even factors around products are specialized). A common power of
  two either proves contradiction (gcd does not divide the constant) or is
  divided out, leaving an odd pivot solved with Newton-doubling
  `odd_modular_inverse`; `3x = 15 (mod 2^32)` becomes `x = 5` and
  `6x = 15` becomes `Unsat` without lowering gates. Pivot choice compares the
  estimated RHS `CircuitCost` across odd candidates and prefers coefficient
  `+/-1` variables over a heavy inverse coefficient. Even solvable equations
  become low-bit equalities with high bits free. Full-width variable pivots
  become definitions `x = rhs` retained as equivalent assertions after a
  direct/transitive occurs check (cyclic relations are kept as equivalent
  assertions but not registered as substitutions), and `EquationScope`
  propagates them through later persistent assertions and a cloned query-local
  scope used for assumptions (no leakage across queries; assertion edits and
  rebuilds reset it). Top-level Boolean `And` conjunctions flatten iteratively
  under a bounded total-node cap; public normalization validates malformed
  `Extract`/width/`Concat` inputs through an iterative width cache and returns
  `None`/`NotLinear` on invalid or over-budget shapes. Array/FP/wide/non-pure
  shapes are unchanged. Models remain exact because every solved relation is
  equivalent and retained: tests evaluate every original assertion and system
  under the published model, cover odd/even/signed-width small exhaustive
  solvability, 32-bit examples, multi-variable systems, nonlinear product
  coefficients, conjunction solving, scoped assumption propagation without
  leakage, assertion-edit reset, occurs-check rejection, malformed inputs,
  bounded deep/wide walks, and full small solution-set enumeration with equation
  solving ON/OFF. `cargo test -p fission-solver` passes 453 tests / 23 ignored;
  the z3 differential has 0 disagreements on 500 random, 300 mixed-width, 150
  array, 5,710 sat/1,194 unsat incremental, and 200 wide cases (199 agree, 1
  conflict-budget give-up). `equation_odd_on_solver_32bit` measured p50
  11.8-12.3 us vs 55.1-55.8 us off (about 4.6x faster), 63 vs 276 AIG/CNF
  variables; `equation_system_on_solver_32bit` measured 60.8-62.3 us vs
  107.9-109.9 us off (about 1.76x), 306 vs 559 variables; even `2x = 6` stayed
  near parity (12.0-12.7 us vs 12.2-12.3 us off, 61 vs 62 variables) because
  adaptive constant shifting was already near optimal. Benchmark-process max
  RSS was about 6.21 MB.
- No tactic pipeline equivalent to z3's simplifier, no word-level rewriting
  beyond that local pass and lowering, no change to the remaining 512-bit/2M-AIG
  caps, and no parallel or cube-and-conquer search; speed against z3 has not
  been measured as a whole (only per operation).
- No interpolation, quantifier elimination, Horn clauses or model counting.
