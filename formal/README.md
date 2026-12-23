# `formal/`: Lean semantics for Verify's proof obligations

Research prototype for #1348. Nothing in the product builds or reads this
directory; ordinary `cargo` builds and the CLI do not need Lean.

- `FissionFormal/PCode.lean` gives a meaning to each node of `BitExpr`
  (`crates/fission-dir/src/formal/expr.rs`), the fixed-width integer
  expressions `formal::lift` builds from straight-line P-code. It is written
  to agree with `fission-emulator`'s P-code interpreter, the oracle ADR 0021
  names; the agreement is tested on random programs over every lifted
  opcode, not proved. The prototype does not use `fission-dir`'s retired
  `product`/`native` code (ADR 0021).
- `crates/fission-dir/src/formal.rs` states a claim about two such
  expressions as a Lean *challenge* and checks a proof of it with
  `lake comparator`.

Design, trust boundary and measurements:
[`docs/proposals/2026-12-02-lean-proof-obligations-m0.md`](../docs/proposals/2026-12-02-lean-proof-obligations-m0.md).

## Toolchain

The toolchain is pinned in `lean-toolchain` (`leanprover/lean4:v4.36.0`).
Checking also needs `bwrap` (bubblewrap) and GNU `timeout`; comparator
builds the untrusted proof inside a bubblewrap sandbox.

```bash
curl -sSf https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh | sh -s -- -y --default-toolchain none
```

```bash
cd formal && ~/.elan/bin/lake build
```

Where `release.lean-lang.org` is unreachable, download
`lean-4.36.0-linux.tar.zst` from the GitHub release `v4.36.0` of
`leanprover/lean4`, unpack it, and register it with
`elan toolchain link leanprover/lean4:v4.36.0 <unpacked dir>`.

## FVI-02 — Fixed-width words

The default `lake build` also builds the `Tests` root. It imports
[`FissionFormal.Foundation.BitVector`](FissionFormal/Foundation/BitVector.lean)
through [boundary tests](Tests/Foundation.lean) and audits the transitive
axiom dependencies of theorems under `Fission.Foundation` against the
strict profile (`propext`, `Quot.sound`, `Classical.choice`). This includes
generated theorem declarations. Counts are diagnostics only. Run
`lake env leanchecker FissionFormal.Foundation.BitVector` after building
for Lean's own kernel recheck. This check shares Lean's kernel with the
build. The independent comparator replay below covers P-code challenges.

Use `BitVec w` directly for mathematical words. Widths count bits. Use
`wordWidth` and `decode` at the 1–64 bit scalar simplifier boundary.
`masked` models the low bits of a `u64`, including the all-ones mask at 64.
`wrap_arithmetic` connects host wrapping and truncation to modular
arithmetic for every pair of payloads. Shifts take unsigned counts,
rotations reduce counts modulo width, and signed values use two's complement.

| Value contract | Division by zero | Remainder at zero | Signed minimum / −1 |
| --- | --- | --- | --- |
| `Evaluator` | 0 | 0 | minimum |
| `SMT` | all ones, except signed negative dividend gives 1 | dividend, including signed modulus | minimum |

`Evaluator` models only the equal-width integer value policy of
[`eval.rs`](../crates/fission-emulator/src/pcode/eval.rs) for byte-sized
varnodes up to eight bytes. The mathematical tests also exercise one bit.
Warnings, effects, Rust refinement and instruction lifting remain outside
these theorems. `SMT` distinguishes signed remainder from signed modulus.
The existing challenge import root and `Fission.PCode` stay unchanged.

## FVI-03 — First solver matches

See the [rule map](SOLVER_REWRITES.md) for stable IDs, Rust locations,
guards, proof scope and remaining obligations. The default build checks
[`localRewrite_sound`](FissionFormal/Solver/Rewrite.lean), audits
`Fission.Solver` under the same axiom profile and runs the
[matcher examples](Tests/Solver.lean). The theorem covers ten local
add, subtract and XOR cases.

## FVI-04 — Structural word simplification

[`structural_sound`](FissionFormal/Solver/Soundness.lean) proves value
preservation for the recursive scalar tree model with analyses disabled.
[`pass_valid`](FissionFormal/Solver/Validity.lean) proves that every valid
input stays in the supported fragment. The default build runs the
[structural and boundary tests](Tests/Structural.lean).

The general theorem `pass_sound` requires every supplied analysis fact to
contain the concrete result. See the [evidence map](SOLVER_REWRITES.md#fvi-04-evidence-by-rule-family)
for per-rule theorems, the abstract cache, the measured comparison and
open work on production analysis, DAG traversal and Rust conformance.

## FVI-05 — Scalar Rust–Lean conformance

From the repository root run
`python3 formal/conformance/run.py --output target/fvi-504 --seed 504`.
Use a new evidence directory. The [runner guide](conformance/README.md)
describes the 23 rule IDs, separate budget controls, negative tests,
versioned JSON Lines and limits of this finite comparison.

## FVI-06 — Solver verification registry

Run `python3 formal/registry/check.py` from the repository root for the
model audit. Add `--evidence target/fvi-504 --json` to replay FVI-05
observations and emit per-ID levels and missing obligations. See the
[registry guide](registry/README.md) for freshness, comparison against a
base report, review policy and limits of conditional claims.

## FVI-08 — Observational CI

[Formal verification](../.github/workflows/formal.yml) runs on hosted Linux.
The job fails on errors and retains available evidence for 14 days. It is
not yet required by branch protection or by the release publish job.

* Pull requests and merge groups check the event's candidate SHA against
  its base SHA. The [xtask interface](../xtask/FORMAL.md) builds the
  theorem roots, audits axioms and the registry, and runs all scalar and circuit vectors
  for any impacted rule or unknown diff. An empty selection still runs the
  proofs and compares registry coverage. Missing base evidence forces full
  conformance and a failed observation. Inspect `check.json` for selection
  and `report.json` for coverage, remaining obligations and trust assumptions.
* At 04:17 UTC the nightly run adds all vectors, Lean kernel rechecking,
  sandboxed comparator controls, the unfiltered optimizer corpus and a
  separate 24-statement sample under all three replay profiles. Inspect
  `kernels.json` for case outcomes, ordered inventory hash, sample IDs and
  kernel identities, and the logs and `timing.tsv` for latency and exits.
  The Actions manual trigger accepts `candidate` (against `origin/main`)
  or `nightly`.
* Release preparation changes hashed workspace versions. The trusted bump
  script carries forward only the scalar source digest of an already current
  review across its version edits. A stale input stays stale. The tag gate
  rejects any other change to the review file. Every release observation
  still reruns the audit and the scalar comparison on the new revision.
* Release tags use the SHA and tag from the release gates. A second clean
  checkout repeats scalar conformance and model reporting. Both the report
  and observations must match byte for byte. The job checks the package
  identity and checksums, then binds the two verification reports and the
  package metadata in `manifest.sha256`. This is unsigned run evidence.
  It does not establish reproducibility of the packaged binaries.

Only the Lean archive is cached. Verify its pinned digest on every run,
bypass the cache for release, and rebuild proofs from source. To rehearse
on a clean Linux checkout with the pinned Lean on PATH, Rust, Python 3.12
and jq, set `FISSION_LAKE` to the absolute Lake path and run

```bash
export SHA=$(git rev-parse HEAD) BASE=origin/main SUITE=candidate
export RUNNER_TEMP=$(mktemp -d) LEAN_NUM_THREADS=1
bash scripts/ci/formal.sh
python3 -m unittest discover -s scripts/ci -p test_formal_ci.py
```

Use disposable checkouts and fresh output directories. Full comparator
runs also need working bubblewrap namespaces and a regular `sh` executable
as prepared by the workflow. Run the driver with `SUITE=nightly` and then
with the `kernels` argument for those tests.

Keep enforcement pending until maintainers review timings and failures on
both candidate events, compare cold and warm reports at the same SHA,
exercise a missing base and a broken proof, and review nightly and release
evidence. Promotion requires the same check on PRs and the merge queue,
a publish dependency on `formal-observation` and release provenance binding
the verified manifest. Production packages have no Lean dependency.

## FVI-09 — Known Bits soundness

[`Bits.infer_sound`](FissionFormal/Solver/KnownBits.lean) proves that the
inferred masks contain the evaluation of every typed expression in every
environment. A witness also proves that the zero and one masks are disjoint.
The proof covers possible carry and borrow sets, low zeros of products,
constant and symbolic shifts, mixed widths, slices, concatenation and Ite.
A comparison node itself gets unknown bits. Its fold uses the operands'
[proved signed and unsigned bounds](FissionFormal/Solver/Masks.lean).

`Bits.analysis_sound` discharges the Known Bits premise of `pass_sound`
with Range disabled. In particular, `Bits.pass_known_sound` states

```lean
(pass Bits.analysis e).eval ρ = e.eval ρ
```

The [transfer map](SOLVER_REWRITES.md#fvi-09-known-bits-producers)
records the F2 scope. Rust represents 1–512 bits in eight limbs and
publishes scalar bounds through 64 bits. The proofs use mathematical
bitvectors. They assume faithful projection of limbs and typed operands.
This Known Bits theorem excludes the Rust code, mutable DAG cache,
Range and combined reduction. FVI-13 proves `dag.facts` for the typed
scalar model separately. `dag.opaque` remains open.

Run `cargo xtask formal prove --replay` and
`cargo test --locked -p fission-solver --lib known_bits` from the repository
root. The Rust test enumerates all 120 legal masks of widths 1–4 and
115,600 pairs of represented inputs across those widths. It checks six
binary operations against integer results, rejects conflicting masks and
checks same-width intersections exactly. These are separate implementation
tests. The existing paired scalar suite still covers 23 rewrite IDs.

## FVI-10 — Range analysis soundness

[`Product.infer_sound`](FissionFormal/Solver/RangeAnalysis.lean) proves
that the range and masks inferred for a typed word tree contain its value
in every environment. `Product.pass_range_sound` gives

```lean
(pass (Product.analysis combined) e).eval ρ = e.eval ρ
```

Use `false` for Range alone and `true` for one round of combined
refinement per node. [`Product.reduce_exact`](FissionFormal/Solver/Reduction.lean)
proves that joint membership is unchanged, including when a disconnected
intersection forces a fallback. Each component can only narrow.

The [scope and transfer map](SOLVER_REWRITES.md#fvi-10-range-producers)
cover scalar 1–64 bit trees. The model uses unbounded integer endpoints,
a gap scan and a division test for constant bit blocks. It recomputes
facts on typed trees. Equivalence to Rust's fixed buffers, host arithmetic,
period search, optional facts, timing of folding versus refinement, and
mutable DAG cache remains open. The new entries are F2.

Run `cargo xtask formal prove --replay` and
`cargo test --locked -p fission-solver --lib range`. The Rust reduction
test checks every disjoint mask pair against empty and every ordered
endpoint pair at widths 1–4. It checks both projections for widening and
compares membership in their intersection before and after refinement.
This separate test supplies no paired F3 evidence.

## FVI-11 — Modular equation solving

[`Equation.rewrite_iff`](FissionFormal/Solver/Equations.lean) relates
the emitted assertion to the input equality for every environment and
pivot index. The proof combines affine normalization, projection modulo
a power of two, six inverse iterations and pivot isolation. For example,
`4*x = 12` at width 8 constrains only the low six bits of x. The four
solutions are 3, 67, 131 and 195. [`reconstruct`](FissionFormal/Solver/EquationWord.lean)
proves the general high-bit completion property.

[`Equation.query_iff`](FissionFormal/Solver/EquationScope.lean) proves
both directions for persistent and temporary lists of typed equalities.
Every satisfying environment of the emitted assertions already satisfies
the original equations because the model retains defining equalities.
`next_query_iff` allows a fresh environment after any earlier query.
The [scope map](SOLVER_REWRITES.md#fvi-11-modular-equations) lists the
production obligations outside this F2 result.

Run `cargo xtask formal prove --replay` and
`cargo test --locked -p fission-solver equation`. The Rust suite includes
direct enumeration of all 1,364 coefficient and RHS pairs at widths 1–5,
system enumeration with solving enabled and disabled, cyclic definitions,
model checks and assumption rollback. Expected contradictions require
`Unsat` explicitly. These implementation tests provide separate evidence.

## FVI-12 — AIG and CNF verification

The [AIG model](FissionFormal/Solver/AIG.lean) evaluates a topologically
ordered arena. `addAnd_sound` covers constant, identity and complement
folds, unordered pair reuse, one level of absorption or restriction and
fresh gates. An exact structural match wins over a local rewrite and a
replacement pair is not rewritten again. `addXor_sound` and `addIte_sound`
cover phase normalization and constant mux arms. The rewrite counters and
the node budget stay outside the model. The [bit circuits](FissionFormal/Solver/BitBlast.lean)
include the seven-AND adder and modular ripple addition of zero-padded
slices. The [CNF model](FissionFormal/Solver/CNF.lean) compiles signed
wires and multiple assertions. Its main guarantees are

- `blastAll_sound` preserves all output values and the existing graph.
- `graph_exact` forces each auxiliary value once the inputs are pinned.
- `pinned_iff` and `query_iff` give an existential CNF model exactly for
  those inputs satisfying the AIG roots or the source bit formulas.
  `recover` reconstructs internal values from the model's inputs.
- `delta_exact` identifies the clauses added after a prior emission.
- [`RUP.no_query`](FissionFormal/Solver/RUP.lean) rules out satisfying
  inputs if a hinted refutation checks against this exact encoding.

For example, asserting the complement of `(a AND NOT b) AND c` excludes
only `(1,0,1)`. The Rust projection test enumerates every assignment to
all five variables and checks that each remaining input triple has one
extension. It also checks repeated emission into the same builder.
See the [scope map](SOLVER_REWRITES.md#fvi-12-aig-and-cnf) for the F2
boundary and the differences from the production RUP scanner.

```sh
cargo xtask formal prove --replay
cargo test --locked -p fission-solver --test integration -- aig_cnf:: drat_checker_contract:: sat_refutation_proof::
```

The Rust tests also check reconstructed values, unassigned inputs, rejected
proofs and budget exhaustion. They provide separate evidence. The standalone
Rust tests alone confer no F3 credit.

## FVI-14 — Rust–Lean circuit conformance

The [shared runner](conformance/README.md#fvi-14-circuit-observations)
checks 21 circuit targets alongside the 23 scalar IDs. Run
`cargo xtask formal conformance --output target/fvi-14` with a fresh
output directory, then `cargo xtask formal report --evidence target/fvi-14`.
Only a complete, current, replayed match permits F3. A proof-only audit
retains F2 for circuit targets. F3 is finite evidence within the listed
fixtures, with no Rust refinement or solver-wide correctness claim.

## FVI-13 — Cached analysis on the scalar DAG

After any finite sequence of canonical insertions and mode requests,
every cached mask and range contains the corresponding value in every
environment. `DAG.pass_after` uses those facts to prove value preservation
for the typed pass. `DAG.run_after` includes the existing abstract alias
cache and both failure paths. See the [model boundary](SOLVER_REWRITES.md#fvi-13-canonical-scalar-dag)
and [executable examples](Tests/DAGCache.lean).

Run `lake build` in this directory. From the repository root run
`cargo xtask formal prove --replay` and
`cargo test --locked -p fission-solver --test integration -- known_bits:: range:: word_simplify:: dag_lowering_bounds:: dag_lowering_review_fixes::`.
The Rust tests exercise the implementation separately.

## FVI-15 — P-code execution foundation

Import [Execution](FissionFormal/PCode/Execution.lean) explicitly. The challenge
root and the existing pure P-code definitions stay unchanged. The execution
model uses the same `Fission.PCode.add` for modular addition.

A scalar instruction has a single operand width in bytes. Its result has the
same width, or one byte for the yes-or-no operations that FVI-18 adds. Registers and unique temporaries are byte ranges in
separate spaces. LOAD and STORE take an already resolved 64-bit RAM address.
A fixed layout supplies guest byte order and a read/write predicate for
each byte. The caller supplies all initial byte values.

| Scope (F2, model only) | Guarantee |
| --- | --- |
| [Storage](FissionFormal/PCode/Memory.lean), any byte count | `pack_unpack` and `unpack_pack` are inverses. `write_byte` describes aliasing. `read_write` and `read_disjoint` hold for both byte orders. |
| COPY, INT_ADD, LOAD, STORE, 1–8 bytes | `execute_ok` characterizes success. `execute_value` and `execute_frame` give the destination value and unchanged bytes. `intAdd_value` uses both original operands. |
| RAM transfer | `round_trip` proves completion and the entire final state of a STORE followed by LOAD under explicit width and access conditions. `store_load` covers any successfully read source. |
| Finite straight-line lists | `run_fault` and `run_append` preserve the completed prefix and stop at the first error. `run_protected` preserves every write-protected byte, including on early exit. |

Width validation precedes source reads (left to right), then destination
validation. Each access checks the end-exclusive bound against 2^64 before
permissions. Denial identifies the requested range by its base and mode.
A fault commits no part of that instruction. Unsupported instructions stop
separately. FVI-16 compares this atomic policy with the emulator.

Lazy mapping, shadow state, architecture-specific register effects, wide
values, intrinsics, traps, decoding and lifting are outside this contract.
FVI-17 adds control flow, and FVI-18 symbolic runs. FVI-19 is about time travel over any instructions.
The [examples](Tests/PCodeExecution.lean) exercise the Lean
model only. The solver registry denominator and F3 population exclude
these claims.

Run `lake build` here and `cargo xtask formal prove --replay` at the root.
The strict namespace audit runs during build and live inspection.
Lean's `leanchecker` rechecks PCode, its execution modules and Replay. The
independent comparator backends below cover generated challenges only.

## FVI-16 — P-code conformance

[Observe](FissionFormal/PCode/Observe.lean) states what a run exposes: final
bytes, the number of completed instructions, the stop and the first refused
byte. All results below are F2.

| Theorem | Guarantee |
| --- | --- |
| `refused_spec` | The reported address is in the range, refused, and every earlier byte of the range is allowed. |
| `check_denied` | A check denies exactly when the range ends by 2^64 and has a refused byte. |
| `observe_run` | State and stop are those of `run`. |
| `observe_prefix`, `observe_complete` | The final state is what the completed prefix computes alone. Without a stop every instruction completed. |
| `observe_refused` | Every denied run reports such an address. |

The [P-code runner](conformance/README.md#p-code-execution-fvi-16-to-fvi-18)
executes this model and the emulator on the same programs. A passing run on
a clean revision gives the named claims of
[their own list](conformance/pcode_claims.json) F3 for the domain listed
there: nine from FVI-16, six from FVI-17 and six from FVI-18. Nothing here is
F4: no theorem relates the Rust source to the model.

## FVI-17 — P-code control flow

[Flow](FissionFormal/PCode/Flow.lean) adds BRANCH, CBRANCH, BRANCHIND and
RETURN to a block of guest instructions. A branch goes a distance within its
own instruction or leaves the block for a guest address. P-code encodes the
two differently, so the value never decides which one is meant.

`runInsns` is the reference meaning: each instruction runs alone, and the
next one starts where the previous one ended. `runBlock` is what the
interpreter does: it resolves all distances first and runs one flat list.
Both take a number of steps (fuel), and `none` means that it ran out. All
results are F2.

| Theorem | Guarantee |
| --- | --- |
| `flat_block` | `runBlock` and `runInsns` give the same result for every block, state and fuel. |
| `resolve_spec`, `act_inside` | A distance resolves exactly to the operation it names or to the end of its instruction, and never leaves the instruction. |
| `place_addr`, `go_leave` | A guest address is never taken for a distance. Leaving ends the run with the state of that moment. |
| `act_cond`, `read_zero` | A conditional branch goes on exactly when every byte of its operand is zero, in both byte orders. |
| `act_jump` | An indirect branch leaves for the zero-extended word it reads. |
| `act_control` | No branch changes the state. |
| `go_fuel` | More fuel never changes a finished run. |
| `countdown_run` | A loop that counts a slot down ends after exactly as many rounds as the slot said. |
| `go_protected`, `go_refused` | Write-protected bytes survive loops and exits. A denied run names the first refused byte. |
| `straight_line` | Without branches a block is the FVI-15 and FVI-16 run, however its operations are grouped. |

Calls, CALLOTHER and the interpreter's operation budget are not modeled.

## FVI-18 — Symbolic execution of P-code

The model gains the operations that branch conditions are made of: six
comparisons, INT_CARRY, INT_SCARRY, INT_SBORROW and the boolean operations.
`test_value` says that they write one byte, 1 or 0.

[Symbolic](FissionFormal/PCode/Symbolic.lean) runs a block when some bytes of
the start state depend on an input. A value is a constant or an expression of
the solver model. A path is the list of decisions at branches whose condition
is an expression, and the state, step count and exit as expressions. `trace`
follows one input, and `paths` takes both sides of every such branch. All
results are F2 and hold for every block, layout, start state, choice of input
bytes and fuel.

| Theorem | Guarantee |
| --- | --- |
| `testExpr_eval` | The solver expression that Rust builds for a comparison, a carry or a boolean operation has the value of the operation, at every width. |
| `sexecute_at`, `sact_at` | A symbolic step, evaluated at an input, is the concrete step on that input's state, also when it is refused. |
| `trace_run`, `path_run` | The state, step count and exit of a path, evaluated at an input that takes it, are those of that input's own run. |
| `paths_exact`, `one_path` | Each input satisfies the conditions of exactly one path. |
| `same_path` | An input satisfies the conditions of another input's path exactly when both have the same path. |
| `flip` | An input that makes the decisions before a branch and not that one takes the other side there. |

`flip` is what the explorer uses: it asks the solver for such an input. When
the fuel runs out, a path has decisions and no final state. The solver itself,
the explorer in `fission-sym`, floats and expressions as RAM addresses are not
modeled. The [examples](Tests/PCodeSymbolic.lean) show a fork, a loop and a
refused access.

## FVI-19 — Snapshots and time travel

A debugger with a recorded run can seek to any step. [Session](FissionFormal/Replay/Session.lean)
states how `ttd_seek` and the recorder do it: a snapshot holds the counter and
the registers of its step, and the writes to memory and taint labels since the
snapshot before it. A seek puts the machine together from those.

[Machine](FissionFormal/Replay/Machine.lean) has the reference meaning, `line`:
a run from the start that never travels. A change that a user makes by hand
belongs to its step, and `line` makes it when it gets there. A run that passes
such a step without a seek leaves the change out, and so do a record and a
change at an earlier step. All results are F2. They hold for every
instruction that computes what it writes from the machine, for every start,
every limit of the recorder and every order of runs, records, changes, seeks
and evictions.

| Theorem | Guarantee |
| --- | --- |
| `travel` | After any actions, the machine is that of `line` at its step. |
| `untouched` | Without a change by hand, it is that of the program alone. |
| `seek_lands` | A seek that is not refused arrives at its target, with the machine of `line` there. |
| `seek_refused` | A seek is refused exactly when every snapshot is after its target. |
| `seek_back` | After a seek, the way back is never refused and gives the same machine. |
| `snapshots` | Neighbouring snapshots are in order, and the writes of the later one lead from one memory to the other and back. |
| `bounded` | The recorder holds at most as many snapshots as its limit, when that is one or more. |
| `undo_split`, `redo_split` | Rust's two lists, of memory and of labels, act like one. |
| `checkpoints` | A checkpoint of the whole machine, as symbolic exploration loads it, brings back exactly the effects before it. |

The [runner](conformance/README.md#time-travel-fvi-19) compares the emulator
with this model. A pass on a clean revision gives the claims of
[their list](conformance/replay_claims.json) F3 for the domain stated there.
Files, input, signals, changes of the memory map, self-modifying code and
reverse search are not modeled. The [examples](Tests/Replay.lean) work through
seeks, changes and evictions.

## Rust integration tests

The Lean-backed tests are `#[ignore]`d so that a machine without Lean is
unaffected. Run them explicitly; `FISSION_LAKE` selects a `lake` other than
`~/.elan/bin/lake`.

```bash
cargo test -p fission-dir --lib formal:: -- --include-ignored --nocapture
```

`optimizer_rewrites_through_the_checker` checks every rewrite of the corpus
(1,649 stated cases). The [CI baseline](../scripts/ci/formal_evidence.py)
expects 1,637 strict acceptances, eight evaluator refutations and four
forbidden-axiom refusals. The latter twelve remain unproved. Another 312
skipped inputs are counted separately. Review statement order, witnesses
and outcomes before updating the baseline. These are individual challenges,
independent of the general solver theorems. For a local sample use
`FISSION_FORMAL_LIMIT=50`.
`FISSION_FORMAL_ONLY='IntAnd<1>'` restricts it to one opcode and operand size.

### Independent replay (#1349)

`formal::replay` re-checks an accepted proof with the other kernels the
toolchain bundles (`leanchecker-paranoid`, lean4lean, nanoda, con-leche,
con-ron). The profiles are `lean`, `independent` (Lean + nanoda) and
`paranoid` (all six); a verdict is established only when every required
kernel accepts. See ADR 0023 and
`docs/proposals/2026-12-03-lean-independent-replay.md`.

```bash
cargo test -p fission-dir --lib formal::replay:: -- --include-ignored --nocapture
```

`replay_costs_on_the_optimizer_corpus` replays an even sample of 24
rewrites under each profile (about fifteen minutes); the other two Lean
tests take a few minutes.
