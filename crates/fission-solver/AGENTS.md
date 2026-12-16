# fission-solver Agent Guide

Generated: 2026-07-07
Scope: `crates/fission-solver`

## Overview

`fission-solver` is Fission's pure-Rust symbolic constraint engine. It provides the `SymExpr` AST and `Solver` infrastructure for expressing, storing, and eventually checking symbolic constraints during concolic and symbolic execution.

**Key principle:** This crate must remain free of C/C++ dependencies and must not bind to any external SMT library (Z3, STP, Boolector, CVC5, etc.). All solver logic must be implemented in pure Rust.

## Module Map

| Module | File | Purpose |
|---|---|---|
| `SymExpr` | `src/ast.rs` | Symbolic expression AST: constants, variables, arithmetic, bitwise, comparisons, ITE, bitvector ops |
| `Solver` | `src/solver.rs` | Node registry, assertions, `check_sat` with a memory-oracle CEGAR loop, `is_true`/`is_false`/`min`/`max` |
| `AigManager` | `src/aig.rs` | Bit-blasting to an and-inverter graph: adders, comparisons, multiply, unsigned and signed divide/remainder/modulus, if-then-else, and shifts by constant or symbolic amounts (a barrel shifter) |
| Packed SIMD | `src/simd.rs` | Checked packed shapes, lane-local scalar operations, mask values, shuffle/permutation, predicated FP exception aggregation |
| FP circuits | `src/aig/fp.rs` | Symbolic arithmetic and typed FP/integer conversions, shared five-mode guard/round/sticky packer and exception mask |
| `CnfBuilder` | `src/cnf.rs` | Tseitin encoding of the AIG |
| `SatSolver` | `src/sat.rs` | CDCL: watched literals, VSIDS heap, phase saving, LBD-scored collection of learned clauses, Luby restarts (unit 100 conflicts), an optional conflict budget |
| `smtlib` | `src/smtlib.rs`, `src/smtlib/read.rs` | SMT-LIB 2 printer (QF_BV, and QF_ABV once an array is read), so answers can be compared with another solver; `parse_script` reads the printer's fragment back (anything else is a `ReadError` naming it) |
| `record` | `src/record.rs` | `FISSION_SOLVER_RECORD=<dir>` writes every query a process asks as SMT-LIB with a header (verdict, time, conflicts, AIG size); `examples/solve_smt2.rs` and `scripts/quality/solver_corpus.py` solve such a corpus again with this solver and z3. Recording never changes an answer; a write failure is reported once and ignored. See `docs/proposals/2026-12-03-solver-query-corpus.md` |
| theories | `src/theory/` | Bitvector (eager bit-blasting) and array (select/store) |

## Key Invariants

1. **No FFI to SMT solvers** — Do not add `z3`, `z3-sys`, `boolector`, `cvc5-sys`, or equivalent crates.
2. **Node IDs are globally unique** — `VAR_COUNTER` is a process-global `AtomicU32`. Node IDs must never be reused across solver instances.
3. **`SymExpr` is clone-friendly** — All AST nodes must implement `Clone`. Expressions are shared by cloning into the solver's node table (`register_node`, `insert_node`; read with `nodes()` / `node(id)`).
4. **`Solver::register_node` is the canonical way to store a computed expression** — Do not store nodes in ad-hoc side maps.
5. **`Solver::register_var` is the canonical way to create a new symbolic variable** — Used by taint sources.
6. **Assertions must be 1-bit** — `solver.assert(expr)` should only accept `SymExpr` values where `get_bit_width() == 1`.
7. **An operation without a circuit makes the answer `Unknown`** — `AigManager` records every operation it cannot encode (and every assertion or assumption that is not one bit wide) and lowers it to *unconstrained* bits. `check_sat` then returns `Unknown`, never `Sat` or `Unsat`. It used to lower them to all-false bits, which made `x*3 != x*5` UNSAT: a false equivalence proof. fission-dir maps `Unsat` straight to `Equivalent`, so this invariant is what keeps a missing circuit from becoming a wrong proof.
8. **`Unknown` is not a verdict** — `is_true`/`is_false` require an explicit `Unsat` of the negation; `min`/`max` return `None` when a probe is `Unknown`. Treating `!satisfiable(..)` as proof reads "could not tell" as "always".
9. **Expression widths are bits** — `new_var(_, 8)`, constants, sorts, extracts, and solver operations all use bits. Byte-oriented emulator sizes must be converted explicitly with `bit_width_from_byte_size()` at the boundary. Symbolic FP value layouts are binary16/32/64/128 and x87 extended80; host arithmetic folding is binary32/64 only; `get_size()` is retained as a compatibility alias that also returns bits.
10. **A shift by a symbolic amount is a real shift** — it was lowered as the identity (`x << y` as `x`), which fission-dir reaches because it passes arbitrary expressions as shift amounts. Constant shifts take a separate path that must not allocate the amount: it used to build `vec![FALSE; shift]`.
11. **A clause is read against level 0 when it arrives** — `add_clause` drops a clause a level-0 literal already satisfies and removes literals level 0 already falsified. It used to attach watches blind, and the bit-vector layer loads each assertion's unit before the gate clauses that connect assertions, so a connecting clause could arrive already falsified and never be looked at again: `x == 0` then `x + x != 0` was SAT.
12. **Unsatisfiability is sticky** — once `add_clause` returns `false` the solver stays inconsistent (`ok`), and every later `add_clause` and `solve` says so. Callers ignored that `false` (`Solver::assert` does; the loader stopped at it and dropped the rest), and the next `solve` ran on a partial clause set.
13. **Only learned clauses are collected, and never a locked one** — `clause_meta` marks each clause; input clauses and theory lemmas are `None`. Collection used to pair learned-clause metadata with clause indices through a boundary nothing ever set, and deleted input clauses once search passed a hundred conflicts: pigeonhole problems and bit-vector problems from five bits up came back SAT. A clause that is the reason for a current assignment is kept.
14. **Check circuits against definitions, not against Z3** — the division circuit is ported from Z3 (MIT); a test that agrees with Z3 shows the port is faithful, not that it is right. `tests/integration/soundness_probe.rs` checks the declared QF_BV conformance matrix against SMT-LIB definitions; see `docs/architecture/SOLVER_CONFORMANCE.md`.
15. **A search that gives up says so** — `Solver::set_conflict_budget` bounds a query in SAT conflicts (not seconds, so the answer does not depend on the machine's load); past it `check_sat` returns `Unknown` and `Solver::last_unknown()` reports `UnknownReason::ConflictBudget`. The default is no budget. `SatSolver::solve_limited` returns `None` for the same event; the `bool` entry points never give up. A derived query (`eval`, `min`, `max`, `is_true`, `is_false`) that ran out returns its "not proven" answer, and `last_unknown()` is how a caller tells that from a real one.
16. **Assertions and backend are one state** — `Solver`'s assertion list, node table, AIG/CNF/SAT/array backend, identity table and published model are private. `assert` appends and validates and lowers only the new assertion (append-only solving stays linear); `replace_assertion`, `remove_assertion`, `truncate_assertions`, `clear_assertions` and `swap_assertions` rebuild the backend, because clauses (learned ones included) derived from a removed assertion must not answer later queries. When `assertions` was a public `Vec`, replacing `x == 0` by `x == 1` and asking under `x == 1` answered Unsat. Every edit bumps `assertion_revision()` and withdraws the model. Never re-validate the whole assertion list per query or per `assert`: that made `assert` quadratic and timed out the quotient tests in CI.
17. **A rejected query leaves nothing behind** — query expressions are validated against the identity table with `VarSortEnv::try_bind_*`, which are atomic; only a well-formed query's variable bindings are kept (it is about to be lowered). Model reads go through `Solver::eval_in_model`, which drains what it could not lower instead of marking the whole problem unsupported.
18. **A cached lowering carries every note it raised** — `AigManager::unsupported` is deduplicated, so a node that raised a message the list already held used to be cached with no note (`FLt(x, y)` then `FLt(y, x)`). After a query drained the list, reusing that node lowered it to free bits silently and `check_sat` answered `Sat`. Per-node notes are cut from `note_log`, which is not deduplicated and is cleared by each `lower_expr` call; a cache hit re-raises them.
19. **Lowering budgets bound one call, not a solver's lifetime** — `max_unique_nodes` and `max_aig_nodes` count growth since the active `lower_expr` call began (`dag_base`/`aig_base`); a solver answering thousands of independent queries must not spend them down. Configure with `Solver::set_lowering_budget` (kept across backend rebuilds). Node ids never wrap: an id past `u32` fails closed as a budget error, and AIG literals are capped at `MAX_ADDRESSABLE_AIG_NODES` even under `LoweringBudget::unlimited()`.
20. **A capped array theory is `Unknown`, never a verdict** — when `ArrayTheory` reaches its lemma cap (`Solver::set_max_array_lemmas`; default `DEFAULT_MAX_ARRAY_LEMMAS`) a withheld axiom lets a read differ from a write it aliases, so `Sat` is refused (`Unknown(Unsupported)`) on every path: assertions, query assumptions, `eval_detailed`, and the final model.

21. **FP arithmetic is a value theory** — `FAdd`/`FSub`/`FMul`/`FDiv`/`FSqrt` and conversions to FP use RNE; FP-to-integer defaults to RTZ, with unspecified invalid results. Explicit `FpEval` supports all five rounding modes and flags. Do not assume a particular NaN payload, ISA mask layout, trap priority or architectural state writes. The SMT-LIB exporter and pure-BV certificate path must refuse unsupported FP arithmetic/conversions.
22. **`fp.min`/`fp.max` leave only `(+0, -0)` and `(-0, +0)` open, and keep them one function** — everything else is fixed (a NaN operand yields the other one, two NaNs a fresh quiet NaN, two same-sign zeros the second). The open results are one pair of sign bits per (min/max, width), held by `AigManager`, so equal operands get equal answers however the terms were built (z3 keeps one pair per declaration). A bit fresh per node would answer `Sat` where SMT-LIB's function says `Unsat`; `tests/integration/fp_min_max_round_to_integral.rs` pins this with a variable and a literal that reach the same zeros through different nodes. `fp.roundToIntegral` rounds in every mode; a zero result keeps the operand's sign.
23. **`FpEval` has up to three value operands (`a`, `b`, `c`), counted by `FpOperation::operands()`** — `Fma` is `a * b + c` rounded once. A shape that does not match the operation (a `c` on a binary operation, a missing `b`) is `Unknown`/a validation error, never a guess. Anything that rebuilds or walks `FpEval` must carry `c`: `fission-causal`'s renamer once dropped it silently (compile-checked now, and pinned by a test there). The fused circuit keeps the product exact (2p bits), aligns the addend with a sticky bit, and normalizes the sum *before* cutting it to p+3 bits; cutting first loses bits under cancellation (`tests/.../fma_host_tests`, `fp_fma_matches_z3`).
24. **`fp.rem` is exact and has two cores, picked by size** — `Rem` is `a - b * n`, `n` the integer nearest `a / b` (ties to even); no rounding mode, no rounding, so the result is always representable. The remainder step needs `R = A * 2^d' mod B'` and the quotient's last bit (`A`, `B` the integer significands, `d'` the exponent distance plus one, `B' = 2B`). `RemStrategy::LongDivision` shifts `A` by `d'` and divides one bit at a time: linear in the exponent range (81k AIG nodes for binary32, 1.17M for binary64). `RemStrategy::ModularExponent` computes `2^d' mod 2B'` by square-and-multiply over the bits of `d'` (the remainder modulo `2B'` is `R` plus `B'` exactly when the quotient is odd): logarithmic in the range, quadratic in the significand; the top bits of `d'` are a one-hot word reduced by doubling steps (not squarings), the rest use a squarer, and `add_full_adder` is 7 gates (binary32 55k, binary64 315k, extended80 0.68M, binary128 1.90M, was 4.7M). `rem_strategy` takes the smaller estimate; both are tested against the host on binary16/32/64 (`fp_rem` tests in `src/aig/fp.rs`). A negative `d'` returns the dividend. binary128 with both operands free fits the default 2M-node budget (1.9M; a smaller budget answers `Unknown`); a symbolic z3 query at that width was killed after 70 s. A zero result keeps the dividend's sign; NaN for a NaN, an infinite dividend or a zero divisor (invalid unless a quiet NaN was already there); the dividend for an infinite divisor or a zero dividend.
25. **An uninterpreted function is a table or a set of congruence axioms, never a fresh value per application** — `(declare-fun f (S1 .. Sn) R)` over Bool, BitVec, FP and (as an argument only) RoundingMode. Arguments and result up to 64 bits each (concatenated) make `f` one array variable, registered in `Script::declarations`, applied by `ArraySelect` at the concatenated arguments: the array theory's read consistency is functional congruence, generated lazily. Anything wider (an 80-bit argument list, a binary128 result) cannot enter the array theory (1..=64-bit index and element), so each application is a fresh variable and every pair of applications of one function gets `index != index' or value = value'` eagerly, inside `MAX_CONGRUENCE_TREE_NODES` (an error past it). A fresh variable per application with no axiom would let `x = y` and `f(x) != f(y)` be `Sat`; both paths are pinned by `tests/integration/uninterpreted_functions.rs` with negative controls. FP arguments enter the index with every NaN as one pattern, because SMT-LIB `=` equates all NaNs while `+0` and `-0` stay different. Placeholder applications made while a `define-fun` is type-checked are discarded with the conversions' records. Array sorts as arguments or results and a RoundingMode result are refused; `declare-sort` is not read (a finite model of an uninterpreted sort would make a proof of `Unsat` unsound).
26. **SMT-LIB's `(_ FloatingPoint 15 64)` is x87 with exactly one encoding per value** — the sort has 79 interchange bits and an implicit integer bit; the solver's layout has 80 with an explicit one. The reader sets the integer bit exactly when the exponent field is nonzero at every entry (`fp`, the literals, `to_fp` from a 79-bit vector, Real literals), constrains every declared variable to that encoding (`bits = canonical(bits)`), and reads an uninterpreted function's result through it. Without the constraint a variable could be a pseudo-denormal or an unnormal, which is neither NaN nor any other class, so "not NaN, not infinite, not zero, not normal, not subnormal" would be `Sat`; `tests/integration/fp_extended80.rs` pins this with a control that fails when the constraint is removed. An 80-bit vector is not an interchange width for `to_fp`: it is an error.
27. **A check of an incremental script is a self-contained problem, and a `pop` takes back everything its scope made** — `smtlib::parse_incremental_script` returns, for each `check-sat` / `check-sat-assuming`, a `Check` with the assertions in force at it, the axioms the reader generates for them (declaration ranges, FP conversion and function congruence, array extensionality), the assumptions and the declarations in scope. A `pop` removes the scope's assertions, every name it declared or defined (symbols, functions, uninterpreted functions, sorts), and the records its terms left (conversions, applications, array equalities); a name is free again afterwards. The generated axioms are recomputed per check from what is in force: ground extensionality is complete only over the indices of the whole query, so one computed at an earlier check is not the axiom set of a later one. `check-sat-assuming` terms leave records that are the check's alone. `(set-option :global-declarations true)` is an error, because declarations that outlive a `pop` would change the meaning of every scope below. `parse_script` stays strict: one `check-sat`, no `push`/`pop`. `tests/integration/incremental.rs` pins each of these with a control that fails when it is removed, and compares 500 random incremental scripts with z3 (`random_incremental_scripts_agree_with_z3`, ignored; `FISSION_Z3`).
28. **An uninterpreted sort is a bitvector wide enough for its distinct ground terms, and the width is counted, not guessed** — a quantifier-free formula over a `declare-sort` sort is satisfiable iff it is over a domain with one element per distinct ground term of that sort in it (restrict a model to the values of those terms and send every other function argument to a fixed element), and a bitvector of `ceil(log2(n))` bits holds that many elements without adding any constraint, so `Sat` and `Unsat` are both exact. The reader reads a script with `declare-sort` twice: the first reading counts, per sort, the declared constants and the distinct applications of functions returning it; the second encodes each sort in that width (at least one bit; more than 2^20 terms is an error, never a smaller width). Elements cannot be used as bitvectors (`bvadd`, `extract`), compared with another sort, or be an array index or element; they can be function arguments and results, `ite` branches and `define-fun` parameters. A width that ignored the applications or the constants makes distinct-element queries `Unsat`; `tests/integration/uninterpreted_sorts.rs` pins each with a control, and compares 800 random scripts with z3 (`random_sort_scripts_agree_with_z3`, ignored).
29. **A `get-value` term is defined in the check that is solved, never evaluated after it** — `Solver::eval_in_model` reads gates that never got a CNF variable as zero, so a term whose circuit is new after the search has a wrong "value". `run_script` instead adds, to each check, a fresh variable per `get-value` term of the commands that follow it (until the next check or a change of the assertion stack) with `v = term`, and reads the model of the variables. A model exists only after `sat`, and `assert`, `push`, `pop`, `reset` and `reset-assertions` take it (z3's rule; a declaration keeps it). `reset-assertions` removes every assertion at every level and keeps declarations, definitions and scopes (z3's behavior; the range assertions a RoundingMode or x87 declaration makes are not assertions of the script and stay). An element of a `declare-sort` sort prints as `S!val!k`, numbered by first appearance within the check. Arrays and functions are not printed, and `get-model` names them in a comment. A model's values are checked in `tests/integration/output_commands.rs` by pinning them and asking z3 whether the script is satisfiable, and each `get-value` by asking z3 whether its term can differ from the printed value under the pinned model (not `fp.to_sbv`/`fp.to_ubv` out of range, which are unspecified).
30. **A function over arrays is congruent through array equality, and a mode-valued function is a valid mode** — an application with an array argument or result is a fresh term, and each pair of applications of one function gets `(args equal) -> (results equal)` where array equalities are the extensionality reduction's ground equalities (generated before its axioms, per check; bounded at 64 applications and 32 array equalities, an error past a bound). A RoundingMode result is read through `ite(code <= RTZ, code, RNE)`, since a table holds arbitrary bits and the reserved codes alias nearest-even. `tests/integration/uninterpreted_array_functions.rs` has controls for each, and compares 300 random scripts with z3 (`random_array_function_scripts_agree_with_z3`, ignored).
31. **A Real is a constant, or linear in one `fp.to_real`, and what is unspecified is a free Real** — `Term::Real(RealTerm)` (`src/smtlib/read/real_terms.rs`) is `coeff * fp.to_real(x) + offset` with exact rational (`Rational`, at most 4096-bit parts) coefficients, or an `ite` of two; numerals and decimals read as Reals, and `+ - * /` (`*` needs a constant side, `/` a nonzero constant divisor) and `< <= > >= = distinct` are read. A comparison is `to_real(x) ~ b` with `b = -offset / coeff` (the relation flipped for a negative coefficient), and for a finite `x` it is a float comparison against `b` rounded the way the relation needs (`<` and `>=` against `RTP(b)`, `<=` and `>` against `RTN(b)`, `=` against `RTN(b)` and false unless `b` is representable). `fp.to_real` of an infinity or a NaN is unspecified (z3 and SMT-LIB: any Real, a function of the argument), so `+oo`, `-oo` and NaN of each format each get a free Real that a comparison only ever asks about as `u < b` and `u <= b`: two Booleans per constant, tied by the order the constants have (`Unspecified::axioms`, generated per check). That is exactly what a real number has against finitely many constants, so it is complete in both directions (a value from a bounded grid would not be). Refused rather than approximated: a free Real constant or a function over Real, two different `fp.to_real` terms in one term, a product of two non-constant Reals, division by a non-constant or zero, `to_fp` of a Real that depends on `fp.to_real`, `get-value` of a Real. `Real` is accepted as the sort of a `define-fun` and its parameters (a macro). Negative controls: dropping the order axioms, rounding the strict bound the wrong way, one unspecified value for all classes, and `=` ignoring representability each fail a named test; 594 random scripts agree with z3 (`real_formulas_agree_with_z3`).

## `SymExpr` AST Reference

| Variant | Inputs | Output width (bits) | Notes |
|---|---|---|---|
| `Const { val, size }` | — | `size` bits | Concrete bitvector constant |
| `Var { id, name, size }` | — | `size` bits | Named symbolic variable |
| `Add(a, b)` | bitvec, bitvec | `a` width in bits | Unsigned addition |
| `Sub(a, b)` | bitvec, bitvec | `a` width in bits | Unsigned subtraction |
| `Mul(a, b)` | bitvec, bitvec | `a` width in bits | Unsigned multiplication |
| `Udiv(a, b)` | bitvec, bitvec | `a.size` | Unsigned division |
| `And(a, b)` | bitvec, bitvec | `a.size` | Bitwise AND |
| `Or(a, b)` | bitvec, bitvec | `a.size` | Bitwise OR |
| `Xor(a, b)` | bitvec, bitvec | `a.size` | Bitwise XOR |
| `Shl(a, b)` | bitvec, bitvec | `a.size` | Left shift |
| `Lshr(a, b)` | bitvec, bitvec | `a.size` | Logical right shift |
| `Eq(a, b)` | bitvec, bitvec | `1` | Equality comparison |
| `Neq(a, b)` | bitvec, bitvec | `1` | Inequality |
| `Ult(a, b)` | bitvec, bitvec | `1` | Unsigned less-than |
| `Ule(a, b)` | bitvec, bitvec | `1` | Unsigned less-or-equal |
| `Ite { cond, t, f }` | bool, bitvec, bitvec | `t.size` | If-then-else |
| `Extract { expr, lsb, size }` | bitvec | `size` | Bit extraction |
| `Concat(a, b)` | bitvec, bitvec | `a.size + b.size` | Bitvector concatenation |

## Planned Development

Bit-blasting and CDCL exist; constant folding exists for the common constructors. What is missing, roughly in order of what a benchmark would need first:

1. **Sign extension and rotation nodes** — callers build sign extension from `Ite` today, which is correct but larger than a direct circuit (Z3 reference: `mk_sign_extend`, `mk_ext_rotate_left_right` in `src/ast/rewriter/bit_blaster/bit_blaster_tpl_def.h`). Unsupported FP layouts and malformed conversions return `Unknown`; the five supported layouts now have fixed-RNE arithmetic and typed conversions. Explicit symbolic rounding modes and five IEEE exception flags are supported; architectural integration and SMT-LIB arithmetic export remain future work.
2. **An SMT-LIB QF_BV reader for standard benchmarks** — whose `:status` is the answer key. `smtlib::parse_script` reads the fragment the printer writes (`tests/integration/smtlib_round_trip.rs` holds it to being the printer's inverse), so a printed query can be solved again from its file; the reader now has `let`, the Bool connectives, `bvneg`, `sign_extend`, `rotate`, the remaining comparisons, `fp.min`/`fp.max`/`fp.roundToIntegral`; `to_fp` reads Real terms (numerals, decimals, `+ - * /` over them, `ite`; exact rational, one rounding, up to 4096-bit numerator/denominator) and `fp.to_real` compares with constants and linear Real terms (invariant 31); `fp.fma` is read; `define-sort` takes parameters (`(define-sort Vec (X) (Array (_ BitVec 8) X))`; arguments are resolved first, expansion is bounded in depth and in total work); `fp.rem` is read; `declare-fun` with arguments declares an uninterpreted function (invariant 25); `(_ FloatingPoint 15 64)` is read as x87 extended precision (invariant 26); `parse_incremental_script` reads `push`, `pop`, several `check-sat` and `check-sat-assuming` (invariant 27); `declare-sort` is read (invariant 28); `smtlib::run_script` answers `get-model`, `get-value`, `get-info`, `echo`, `reset` and `reset-assertions` (invariant 29); still missing: `get-assertions`, `get-unsat-core`, `get-proof` and the like. The other direction exists: `smtlib::script` prints a problem, and `tests/differential_z3.rs` (ignored; needs a `z3` binary) compares answers on random formulas. Its first run found the four defects in invariants 9 and 11-13; a disagreement is a bug in one of the two solvers. See *The z3 differential* below.
3. **Word-level simplification before blasting** — Z3's `bv_rewriter.cpp` is the reference; add rules only where Fission's own queries show a cost.
4. **Model extraction** — After `Sat`, extract concrete variable assignments from the learned model.

## The z3 differential

`tests/differential_z3.rs` is the oracle for anything that touches `aig.rs`, `sat.rs`, `solver.rs`, `ast.rs` or `theory/`. z3 runs as a separate process; nothing is linked. Run all of it, in **both** profiles (overflow checks exist only in debug):

```bash
FISSION_Z3=/opt/homebrew/bin/z3 FISSION_DIFF_CASES=2000 \
  cargo test --release -p fission-solver --test differential_z3 -- --ignored --nocapture --test-threads=1
```

| Test | What it draws |
|---|---|
| `the_solver_agrees_with_z3_on_random_bitvector_formulas` | The original: one width of 4-8 bits per formula |
| `wide_bitvector_formulas_agree_with_z3` | Widths 1-64, constants on boundaries (zero divisors, shift amounts at and past the width, the sign bit), concat and extract |
| `mixed_width_formulas_agree_with_z3` | Operands of different widths under the zero-extending operations |
| `array_formulas_agree_with_z3` | `select` over `store` chains and array `ite`, small index sorts so slots alias |
| `memory_backed_formulas_agree_with_z3` | `space_<n>` arrays answered through a `MemoryOracle`, as the emulator uses them |
| `formulas_built_through_the_constructors_agree_with_z3` | z3 gets the formula as written; this solver gets it rebuilt through `SymExpr::new_*` |
| `a_solver_asked_many_questions_agrees_with_z3`, `..._many_wide_questions_...` | One solver, several queries: assertions between them, extra conditions, `is_true`, `is_false`, `eval`, `min`, `max` |

Every `Sat` is also checked as a model: the values read back for each variable and each array read are pinned in z3's copy, which must stay satisfiable. A failure is shrunk before it is printed. `FISSION_DIFF_SEED` picks the stream, `FISSION_DIFF_ONLY=<case>` reruns one case, `FISSION_DIFF_CONFLICTS` sets the conflict budget (0 for none), `FISSION_DIFF_JOBS` the worker count, `FISSION_DIFF_RESTARTS=0` turns restarts off (for measuring the search) and `FISSION_DIFF_DUMP=<dir>` writes each formula this solver gave up on as `.smt2` -- the corpus for capability work.

Three outcomes are not failures and are counted apart: `gave up: conflict budget` (this solver ran out, shown with what z3 answered; a cost, tracked as capability), `declined: oracle refinement rounds`, and `unknown in z3`. Any other `declined` fails the run: every operation these generators use has a circuit.

The differential cannot see what z3 has no term for -- an ill-sorted array term, a constant whose payload has bits above its width. Whatever this solver accepts beyond SMT-LIB needs a test against its own definition, or an `Unknown`.

## Anti-Patterns

- Do not add `z3`, `z3-sys`, `boolector-sys`, `cvc5`, or any C/C++ SMT library dependency.
- Do not store node expressions in maps outside the solver's node table.
- Do not reuse `SymNodeId` values.
- Do not emit `SatResult::Sat` after implementing CDCL if the actual result is `Unsat` — correctness is required.
- Do not treat `check_sat()` returning `Sat` as a proven result until the stub is replaced.

## Build / Test Commands

```bash
# Type-check solver crate
cargo check -p fission-solver

# Run solver tests
cargo nextest run -p fission-solver

# Build everything that depends on fission-solver
cargo check -p fission-emulator
cargo check -p fission-cli
```

## References

- `crates/fission-emulator/src/pcode/eval.rs` — Primary consumer of `SymExpr` and `Solver`
- `crates/fission-emulator/src/pcode/state.rs` — Stores `SymNodeId` references in `shadow_memory`
- `vendor/angr-master/` — Reference for symbolic execution concepts (read-only, no dependency)
- Root `AGENTS.md` — Repository-level rules take precedence
