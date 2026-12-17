# fission-solver

Fission's pure-Rust symbolic constraint engine: the `SymExpr` AST, bit-blasting
to an and-inverter graph, Tseitin CNF, a CDCL SAT solver, a bit-vector and an
array theory, symbolic floating point and packed SIMD, and an SMT-LIB 2 printer
and reader. It links no external SMT solver (no Z3, Boolector, CVC5 or STP
bindings); z3 appears only as a separate process in an ignored differential
test. `AGENTS.md` holds the invariants: `Unknown` is never a verdict, an
operation without a circuit makes the answer `Unknown`, widths are bits.

## API

`ast`, `solver` and `validate` are re-exported at the crate root:

- `SymExpr` and its constructors (`SymExpr::new_*`), with constant folding;
- `Solver`: node registry, assertions and their edits, `check_sat`,
  `is_true` / `is_false` / `eval` / `min` / `max`, conflict and lowering
  budgets, `last_unknown()` for why a query gave up;
- sort and variable-identity checks shared by every entry point
  (`validate`).

Lower layers are public modules: `aig` (`AigManager`, including default-on
adaptive lowering for pure 1..=64-bit bitvectors with effective-width
arithmetic, range-aware multiplication, constant-division specialization and
demand-driven partial-bit caches, toggled with
`set_adaptive_lowering_enabled`), `equations` (word-level modular linear
equation normalization, odd inverses, gcd solvability and scoped
substitution), `known_bits` (context-independent
known-zero/known-one analysis through 512 bits), `range` (context-independent
modular ranges for 1..=64-bit bitvectors), `cnf`, `sat` (`SatSolver`), `theory`
(bit-vector and array), `simd`, `oracle` (memory-oracle identity and scope),
`preprocess` (opt-in BV pin substitution), `smtlib` (printer, `parse_script`)
and `record` (`FISSION_SOLVER_RECORD=<dir>` writes every query a process asks
as SMT-LIB). `Solver::with_adaptive_lowering_enabled` constructs directly in
either mode and `Solver::set_adaptive_lowering_enabled` rebuilds the backend;
`AigManager::set_adaptive_lowering_enabled` accepts a change only while
pristine. `Solver::with_equation_solving_enabled` /
`set_equation_solving_enabled` configure the default-on equation pass and
`equation_stats` reports normalization/solution/contradiction counters.

Used by `fission-emulator` (symbolic execution), `fission-dir` (`verify`
equivalence queries), `fission-quotient` and `fission-causal`.

## Testing

```bash
cargo nextest run -p fission-solver
FISSION_Z3=/path/to/z3 cargo nextest run --release -p fission-solver \
  --test differential --run-ignored only
cargo bench --profile quick-release -p fission-solver
cargo run --release -p fission-solver --example solve_smt2 -- FILE...
```

- Unit tests sit beside the code in `src/`.
- `tests/integration/` is one binary (`main.rs`) with a module per concern:
  SAT against brute force, refutation proofs, the QF_BV conformance probe
  against SMT-LIB definitions (`soundness_probe`), SMT-LIB round trips and
  rejections, floating point, SIMD, budgets, and issue regressions.
  `smtlib_compat` solves the corpus in `tests/smtlib_compat/` (QF_BV, QF_FP,
  QF_FPBV, QF_ABV) to each file's `:status`. `every_file_is_a_module` fails
  when a file there is not declared in `main.rs`.
- `tests/differential.rs` compares answers with z3 on random formulas and
  checks every `Sat` model in z3's copy. Every test is `#[ignore]`d and needs
  a `z3` binary (`FISSION_Z3`); CI's solver lane installs a pinned one
  (`.github/actions/setup-z3`). See "The z3 differential" in `AGENTS.md` and
  `docs/architecture/SOLVER_CONFORMANCE.md`.
- `tests/roundtrip.rs` checks that `FISSION_SOLVER_RECORD` writes every query
  and that each file solves again to its recorded verdict. It is a binary of
  its own because it sets the variable, which is read once per process.

`examples/solve_smt2.rs` solves SMT-LIB files and prints one JSON line per
file; `scripts/quality/solver_corpus.py` uses it to compare against z3 on a
recorded corpus.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-solver`, `cargo check` (and `cargo check -p fission-emulator` for the main dependent) |
| L1 | unit tests in `src/`; `tests/integration/`, `tests/roundtrip.rs`; `tests/differential.rs` against z3 (opt-in, CI solver lane) |
| L2 | `benches/` (validation, preprocessing, AIG lowering, CDCL, SMT-LIB print and parse on synthetic queries, counting allocator) |
| L3 | `#![forbid(unsafe_code)]`; no fuzz target, the random differential stands in for one |
| L4 | through its callers: `fission_cli verify` equivalence verdicts and the emulator's symbolic execution |
