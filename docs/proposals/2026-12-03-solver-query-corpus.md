# Measuring fission-solver on the queries Fission asks

Status: measurement (no solver behaviour changed). Refs #1081.

## 1. Question

How far is `fission-solver` from z3 on the queries Fission actually asks,
and where would speed work pay? The z3 differential
(`tests/differential_z3.rs`) answers a different question: its formulas are
random, and on them the gap was in 64-bit `mul`/`div`/`smod`/shift
combinations, which this solver blasts 3-50x slower than z3 solves them. A
random formula says nothing about which shapes a real run produces, so
tuning on it risks optimising shapes Fission never asks for.

## 2. Method

1. **Record.** `FISSION_SOLVER_RECORD=<dir>` makes every `check_sat*` call
   in the process write one file (`crates/fission-solver/src/record.rs`):
   - the assertions and the query's extra conditions, as SMT-LIB;
   - a comment header with what this solver answered in process, the time,
     the conflicts and the AIG size;
   - `:status` for a verdict the script alone fixes. A query answered
     through a memory oracle gets `unknown`, because it depends on memory
     the script does not hold.
   
   A query the printer cannot express is still written, as `.unsupported`
   with the reason, so every query asked is counted.
2. **Solve again from scratch.** Every recorded `.smt2` file is solved by both
   solvers, one process per file:
   - fission-solver through `examples/solve_smt2.rs`: a fresh `Solver`,
     every assertion lowered within the measured call, using
     `smtlib::parse_script`, #1662;
   - z3 as an external process (`z3 -st`).
   
   Both are timed by their own clocks, so process start-up is excluded.
3. **Summarise.** `scripts/quality/solver_corpus.py measure | summary`
   counts every file, decided or not, and reports agreement, time
   distributions and the slowest queries.

```bash
cargo build --release -p fission-cli
cargo build --release -p fission-solver --example solve_smt2
FISSION_SOLVER_RECORD=corpus/verify-sort \
  target/release/fission_cli verify /usr/bin/sort --all --tier symbolic --check-paths > sort.jsonl
FISSION_SOLVER_RECORD=corpus/fixture-quotient \
  target/release/fission_cli quotient crates/fission-quotient/testdata/quotient_fixture.elf --name auth_step --json
python3 scripts/quality/solver_corpus.py measure corpus \
  --runner target/release/examples/solve_smt2 --z3 "$(command -v z3)" --timeout 60 --out results.jsonl
python3 scripts/quality/solver_corpus.py summary results.jsonl
```

**Setup:**
- Base: `9fe27667a` plus #1662 and this change.
- One x86-64 host (Intel Xeon @ 2.30 GHz, 4 cores).
- z3 5.4.1, from the `z3-solver` wheel, run as a process.

## 3. Workloads

| Workload | Input | Queries |
|---|---|---|
| `verify --tier symbolic --check-paths --all`, real binaries | 13 x86-64 Linux binaries from `/usr/bin` (base64, bc, cut, expr, factor, grep, gzip, ls, md5sum, od, sed, sort, true) | 25 |
| same, test binaries | `crates/fission-dir/testdata` (5 ELFs) and `crates/fission-emulator/testdata/{x86,x64_mingw}_control_flow.exe` | 39 |
| `quotient`, fixture | the 24 `*_step` functions of `crates/fission-quotient/testdata/quotient_fixture.elf` | 2,243 |
| `sandbox --sym-explore`, fixture | `x64_concolic_branch_sys.elf` | 3 |

All 2,310 queries were printable: there was no `.unsupported` file.

**Why `verify` on real binaries asked only 25 queries.** Of the 977 functions
in the 13 system binaries, the symbolic tier rejected 972 before it built
a query:

| Reason | Functions |
|---|---|
| pointer types | 339 |
| a loop | 313 |
| untyped scalars | 165 |
| a construct it does not model | 151 |
| integer width | 4 |

Five functions were proved equivalent.

## 4. Results

**Agreement:**
- 2,310 of 2,310 queries were decided by both solvers, with **no
  disagreement**.
- Every from-scratch verdict matched the verdict recorded in process.

**Time (seconds, each solver's own clock):**

| Workload | n | fission total | fission median | z3 total | z3 median |
|---|---|---|---|---|---|
| verify, real binaries | 25 | < 0.001 | 0.02 ms | 0.25 | 10 ms |
| verify, test binaries | 39 | 0.003 | 0.03 ms | 0.39 | 10 ms |
| quotient fixture | 2,243 | 60.66 | 0.05 ms | 27.90 | 10 ms |
| concolic fixture | 3 | < 0.001 | 0.12 ms | 0.04 | 10 ms |

z3's `:total-time` resolves 10 ms, so its median is the timer floor. Every
`verify` query was decided in under 0.5 ms, most of them by constant folding
before any circuit was built (0 AIG nodes).

**The cost is a tail.** On the quotient fixture:

| fission time per query | Queries | fission total | z3 total on the same queries |
|---|---|---|---|
| >= 10 ms | 71 | 59.06 s (97%) | 4.52 s |
| >= 100 ms | 15 | 56.79 s (94%) | 2.29 s |
| >= 1 s | 8 | 54.16 s (89%) | 1.58 s |

On the 14 queries where both solvers took at least 50 ms, fission is
**5.4x slower by geometric mean** (median 3.9x, worst 256x).

**What the tail is made of.** The twelve slowest queries are all `unsat`, at
widths 8 to 64 bits. They are built from `ite`, `concat`, `extract`, `bvnot`,
`bvand` and `bvor`; there is almost no arithmetic.

| Query | fission | z3 | AIG nodes | conflicts | ite / concat / extract |
|---|---|---|---|---|---|
| quotient 9536-90 | 12,786 ms | 50 ms | 27,311 | 19,836 | 4,754 / 1,176 / 1,008 |
| quotient 9536-89 | 11,726 ms | 80 ms | 25,685 | 21,181 | 4,470 / 1,106 / 948 |
| quotient 9608-517 | 10,612 ms | 640 ms | 594,375 | 6,868 | 148,048 / 69,272 / 68,552 |
| quotient 9842-16 | 3,358 ms | 10 ms | 20,901 | 2,111 | 992 / 33 / 99 |

These queries are byte-level memory composition (values split into bytes and
reassembled) under `ite` chains. They are not the 64-bit `mul`/`div` shapes the
random differential singled out. z3 decides the 20k-conflict queries in
tens of milliseconds, which suggests its word-level preprocessing removes
most of the search before it starts.

## 5. What this says about where to work

1. **Solver speed is not what limits `verify` on real binaries; the
   symbolic tier's coverage is.** It refused 99.5% of the functions, and the
   queries it did build cost under a millisecond. Making the solver faster
   changes nothing there until the tier admits pointers, loops and untyped
   scalars.
2. **Where the solver is the cost (quotient), the cost is a small tail of
   bit-slicing queries.** The candidates are word-level rules for
   `concat`/`extract` and `ite` chains:
   - extract of a concat;
   - concat of adjacent extracts of one value;
   - an `ite` whose arms are equal, or whose condition is already decided
     on the path.
   
   They are measured against this corpus's tail, with the random
   differential and the definition-based conformance tests as the
   soundness guards.
3. **The 64-bit arithmetic gap stays open but unprioritised.** Nothing
   recorded here exercised it.

## 6. Limits

- The real-binary `verify` corpus is small (25 queries) and trivial, because
  the tier refuses most functions. It says the solver is not the bottleneck
  there; it cannot rank solver changes.
- The quotient and concolic queries come from the hand-written fixtures, not
  from real binaries. They are the only quotient inputs in the repository.
  A tail that a real step function produces could differ.
- One machine, one z3 build, and z3 timed at 10 ms resolution. Ratios are
  quoted only where both solvers took 50 ms or more.
- The in-process times in the recorded headers (49.8 s in total) are lower
  than the from-scratch times (60.7 s), because a session reuses lowering
  and learned clauses. This report compares the from-scratch numbers, since
  that is what z3 is measured on.
- The corpus itself is not committed (the largest file is 7.6 MB). The
  commands above regenerate it.
- No decompiler output changed, so no FreshBench run applies.


## SMT-LIB compatibility and competition inputs

The reader now accepts IEEE binary16/32/64/128 FP terms, symbolic rounding
modes, arithmetic and numeric conversions, Boolean symbols/connectives,
quoted tokens, bounded let and nullary define-fun, and additional standard
BV operations (negation, NAND/NOR/XNOR, comparison, sign extension, repeat,
rotate). FP abstract equality differs from ordered fp.eq: all NaNs compare
equal under abstract equality and signed zeros are distinct. FP-to-BV
underspecification retains congruence across equal inputs. x87 raw FP80 is
not a standard IEEE SMT-LIB format and is not silently interpreted as one.

For raw symbolic FP arithmetic or exception flags, opt into
`fission_solver::smtlib::circuit_script`: standard QF_BV Boolean gate
constraints preserve the actual AIG semantics without a nonstandard
fp.to_ieee_bv operator. Native array axioms are not emitted by this exporter.

Limits: no parameterized function definitions, incremental commands,
general array equality/extensionality, arbitrary IEEE layouts, fp.fma,
fp.rem, fp.min/max or fp.roundToIntegral. The SMT-LIB 2.7 BV overflow predicates are also supported. Parser/lowering errors remain
explicit, not guessed SAT/UNSAT.

The committed `crates/fission-solver/tests/smtlib_compat` corpus is synthetic,
not an official competition dataset. The official SMT-COMP 2025 single-query
archive is documented at https://zenodo.org/records/16887742. Extract the
desired logic folders under a common root (e.g. single_query), then run:

```sh
cargo build --release -p fission-solver --example solve_smt2
python3 scripts/quality/solver_corpus.py measure path/to/single_query \
  --runner target/release/examples/solve_smt2 --z3 "$(command -v z3)" \
  --timeout 10 --limit-per-workload 20 --out results.jsonl
python3 scripts/quality/solver_corpus.py summary results.jsonl
```

The summary includes status match, all failure categories, and SAT witness
validation against Z3 by asserting complete scalar model values. Different
valid models are not disagreements. Array models and scripts not amenable
to the conservative check-sat splice are marked unavailable.
