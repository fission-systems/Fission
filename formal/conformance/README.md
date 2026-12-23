# FVI-05 and FVI-14 — Scalar and circuit conformance, version 1

Run from the repository root with Python 3.10+, Git, the Rust workspace
toolchain and Lake for the version pinned in `formal/lean-toolchain`.
`FISSION_LAKE` can select a Lake executable. Normal Cargo builds and
solver tests do not invoke Lean.

```bash
python3 -m unittest discover -s formal/conformance -v
python3 formal/conformance/run.py --output target/fvi-504 --seed 504
python3 formal/conformance/run.py --output target/fvi-repeat --seed 504
cmp target/fvi-504/results.jsonl target/fvi-repeat/results.jsonl
```

Choose a **new** output directory each time. Keep it outside the source
directories. The default timeout is 300 seconds per command. Use
`--timeout 900` for a slow cold build. Exit 0 requires a complete match,
1 indicates disagreement, 2 indicates a setup, build, data or tool error,
and 3 indicates timeout. An absent report or any non-pass status supplies
no passing evidence. The runner does not modify the verification registry.

## What the adapters observe

1. [vectors.py](vectors.py) creates canonical JSON Lines and a compact
   projection for the two backends. They receive operations and inputs only.
   Circuit operations identify a fixture. Scalar match labels and bindings
   stay in the runner. The independent oracle uses Python
   integers, two's-complement conversion and shifts bounded before evaluation.
2. [The Rust test](../../crates/fission-solver/src/simplify/conformance.rs)
   builds raw nodes, preserving repeated variable identity. It calls
   `rewrite_dag_op_existing` before analysis. For every hit it also checks
   that public `simplify_expr` on the raw AST materializes the same recipe.
   The Rust matcher returns a recipe without a rule tag. The adapter
   classifies it by opcode, literal versus shared operands and returned
   node ID within this finite grammar. These labels cannot distinguish
   two internal branches producing the same recipe.
3. [Observe.lean](Observe.lean) evaluates the FVI-04 structural tree pass
   on literal pairs. It also invokes the FVI-03 snapshot matcher on Add,
   Sub and Xor, including masked payloads, repeated IDs and width guards.
   Other symbolic near misses run through the tree pass. Width zero, width
   65 and mixed-width probes check a local decline only. A miss does not
   imply an invalid query or a solver verdict.
4. [run.py](run.py) compares hit or miss, rule, shape, width and value
   against the oracle. An alias is observed by identity, then evaluated
   using the binding in the runner. The comparator rejects empty, missing,
   extra, reordered or malformed observations. Swapped pairs are also
   checked against their original observations.

The Rust export test requires the runner's input directory and is explicitly
selected with `--ignored --exact`. The separate guard smoke test runs in
the regular crate suite. To reproduce a failure, use the same revision,
working-file digest, seed and tool versions, then find the case ID in
`failures.jsonl`. Backend assertions and compiler errors go to `build.log`.

## Corpus and scope

| Family | Cases per seed | Scope |
| --- | ---: | --- |
| Exhaustive | 5,440 | All pairs at widths 1–4 for 16 operations |
| Boundary | 7,744 | Ordered pairs at 8, 16, 32 and 64 bits from the [FVI-04 probe](../SOLVER_REWRITES.md#bounded-comparison-recorded-for-this-revision) |
| Seeded | 1,024 | One pair per width 1–64 and operation |
| Swap | 448 | Operand permutation for seven commutative operations |
| Identity | 448 | Seven Add, Sub and Xor rules across all 64 widths |
| Guard | 473 | Masked nonzero, distinct IDs with equal bindings, symbolic operands, invalid and mixed widths |
| Budget | 4 | Forced zero unique-node budget and original-tree fallback at 1, 8, 32 and 64 bits |

The first 13,184 cases preserve the FVI-04 digest. The 16 folds and
seven identities each require a positive and a negative observation.
The unit suite mutates both kinds of recorded outcomes per rule and
checks that even two identical wrong values fail against the oracle.
The budget adapter exercises Rust's real interning failure and iterative
clone separately, and Lean's checked fallback. It does not inject a limit
into the public simplifier. Keep this control separate from rule coverage.

Evidence applies only to these inputs. Nested patterns, slices, Ite,
analysis-driven folding, wide values, arrays, FP, and full DAG refinement
remain outside this run. The theorem field identifies related model
evidence. A theorem about a successful match alone says nothing about
the completeness of the guard. The comparisons cannot establish F4/F5.

## FVI-14 circuit observations

The same runner appends 1,064 circuit observations to 15,581 scalar rows.
[Python](circuits.py) creates the inputs and calculates expected values
with Boolean and integer operations. [Rust](../../crates/fission-solver/src/simplify/conformance/circuits.rs)
calls production code inside the existing test-only exporter.
[Lean](../Tests/CircuitObserve.lean) executes the FVI-12 definitions.
All three must agree. There is no Lean dependency in a Rust build.

Circuit wire operations use `circuit.<suffix>`. For fixed circuits, both
width fields are 1. The last two fields are the assignment mask and
fixture selector. Input bits are little endian. In the table, x, y, c,
d and e are bits 0–4. A signed token is twice the node ID plus inversion.
ID zero denotes false. Observations are packed low bit first.

| Suffix | Domain and observable |
| --- | --- |
| polarity, assert | Flip a token or evaluate its assertion for all tokens 0–5 and all assignments of x,y. Includes both constants. |
| and | Every ordered pair of these tokens, selector 6 × left + right. Return truth followed by the folded or newly allocated token. |
| sharing | Build x AND NOT y and request the reversed pair with x optionally inverted. Return both values and whether the ID was reused. |
| or, xor, mux, adder | Truth tables for x OR y, x XOR y, if x then y else c, and the two-bit sum x + y + c. |
| equal, ripple | Width fields u,v describe words a and the low v bits of b. Bit v of b holds carry for ripple. All input pairs at widths 1–3, both carries, then boundary and seeded pairs at 4/8, 8/4 and 8/8. Compare zero-extended equality or the low max(u,v) sum bits. |
| blast, query | Lower two shared outputs x AND y and x XOR y. Compare both bits or assert both with optional inversion of the second. |
| rename, gate | Map sparse AIG IDs 9 and 2 to CNF IDs 1 and 2 and read both polarities. Check the three gate clauses for every input sign and assignment, including the auxiliary bit. |
| delta, graph | Let d = x AND NOT y and e = d AND c. Check all 32 assignments against just the new clauses or all definitions. Repeated emission must preserve the prefix and clause count. |
| project, sat | For each input triple compare reconstructed d,e with model bits, or check existence of an extension satisfying either polarity of e. Lean enumerates witnesses. Rust pins inputs and calls the SAT solver. |
| unit | Empty-clause RUP check on x iff y under all four unit pairs. Explicit Lean hints follow the corresponding direction of implication. |
| proof | Derive a unit from a binary clause and the negated second literal, then delete the binary clause. Check contradiction, deletion of the derived unit and omission of the final empty clause for both signs. |
| refute | Assert x AND y and either sign of one input. Require SAT or certified UNSAT. On refutation, check all five clauses under the input permutation, no assumptions and exactly the empty-clause addition. Lean checks that step on the compiled roots. |

The `observation` shape carries an actual value, including zero. Every
circuit ID requires both a nonzero observation in `hits` and a zero in
`circuit_zero`. Scalar-only `near_misses` retain their original meaning.
A false checker result means the attempted proof did not establish a
contradiction. Inconclusive solver verdicts, inexact projections, parser
errors and resource failures cannot pass. The checker fixtures cover a
common fragment with canonical clauses and a final empty addition.
They provide no claim about arbitrary hints, general RAT, certificate
parsing, unrestricted SymExpr lowering or implementation refinement.

## P-code execution (FVI-16 to FVI-18)

```bash
python3 formal/conformance/pcode_run.py --output target/pcode-504 --seed 504
```

The options and exit codes are those of `run.py`. Exit 4 means a theorem
statement differs from the reviewed one. The run then writes
`proposed_claims.json`. Review its diff before copying it over
[pcode_claims.json](pcode_claims.json).

Four evaluators, two of them in Rust, answer each program:

- [Python](pcode_vectors.py) creates the programs and computes the expected
  answer with integers and byte dictionaries.
- [The Rust test](../../crates/fission-emulator/tests/integration/formal_pcode.rs)
  runs `Emulator::interpret_translation_block`, the path guest code takes,
  with and without threaded runs. It also runs `Evaluator::step` one op at a
  time and resolves distances itself. It fails unless all three give the same
  answer, and unless a refused op leaves the whole machine state as it was.
- [Lean](PCodeObserve.lean) runs `runInsns`, the reference meaning of a
  block. `flat_block` proves it equal to the interpreter's flat list, and
  `straight_line` to the `observe` of FVI-16 when there is no branch.

A program is a list of guest instructions, each with any number of ops. An
answer is the number of completed ops, the number of instructions that ended,
how the block ended, and every byte of the observed windows. A block ends
with `ok`, with the guest address it left for, or with the first refused
address and its access. The runner accepts one well-formed answer per program
in order. It requires a passing program for each claim and for each
operation, width and byte order. It also requires the programs to detect
17 errors planted in the oracle. Examples are an unchecked last byte, a
distance counted from the next op, a small address taken for a distance and a
condition that tests its low byte only.

A program for FVI-18 also names some bytes as inputs and gives a few values
for them, its probes. Its answer has one row per probe: the ops and the exit
of that probe's run, the number of its decisions, and one cell per probe. The
cell says what the recorded path gives for that other input: the first
decision that the input does not make, or the final bytes.

- [Python](pcode_paths.py) has no expressions. It runs each probe on its own
  and compares the runs.
- [Rust](../../crates/fission-emulator/tests/integration/formal_pcode_paths.rs)
  runs the emulator with symbolic input bytes, with and without threaded runs
  and stops at symbolic branches. It evaluates the recorded conditions and the
  final byte expressions at each probe with an evaluator of its own, not the
  solver. It fails unless the four runs give the same answer.
- Lean evaluates the path that `trace` computes. `same_path` and `trace_run`
  prove that its answer is what the oracle looks for.

Nine more errors are planted in the evaluation of a path. Examples are a
signed test done unsigned, a load that loses its expression and a branch
inside an instruction that is not recorded.

| Family | Programs per seed | Scope |
| --- | ---: | --- |
| value | 704 | Each operation and operand kind at widths 1–8, both byte orders, and STORE then LOAD of the same word |
| overlap | 1,024 | Every offset at which destination and input share a byte |
| page | 4,400 | Every split of an access over two pages, under all 25 pairs of permissions or missing pages |
| edge | 64 | The last bytes of each space |
| random | 1,024 | Two to eight ops over shared windows |
| place | 430 | Every branch from one op to another in instructions of one to five ops, taken 0, 1 or 3 times |
| cond | 448 | One nonzero byte at each place of the operand, at widths 1–8 |
| exit | 984 | Direct exits to 14 addresses, among them 0–6 and values just above 2^32, and indirect ones at widths 1–8 |
| loop | 480 | Counted loops over random ops, entered in the middle of straight code |
| empty | 22 | Instructions without ops, also right after a branch |
| flow | 2,048 | Random instructions with random branches |
| test | 864 | Each comparison and carry at widths 1–8, at the limits of the signed and unsigned ranges |
| boolean | 48 | Operands that are 0, 1 or another nonzero byte |
| test paths | 432 | A branch on each comparison and carry, with an input on the left, on the right or on both sides |
| boolean paths | 16 | A branch on each boolean operation, and its result used as a value |
| partial paths | 576 | One input byte at each place of a word, moved by COPY, STORE and LOAD, or INT_ADD |
| place paths | 140 | A symbolic branch from every op to every other in instructions of one to five ops, also as a loop |
| exit paths | 84 | Two decisions, the second of which leaves the block |
| fault paths | 112 | One side of a branch refused by a page |
| overlap paths | 384 | Every offset at which an op writes over its own symbolic operand |
| flow paths | 1,024 | Random instructions, branches and input bytes |

The F3 claims cover blocks that end, widths of 1–8 bytes (1 for the boolean
operations), register, temporary and constant operands, constant RAM
addresses, and page permissions that are enforced and fixed for the run. A
branch stays in its instruction or leaves the block. A register or temporary
operand lies on one side of the emulator's flat stores (32 KiB and 2 MiB).
Inputs are bytes of the start state, and no address, of an access or of an
exit, depends on them. Conditions are evaluated at given inputs, so nothing
is claimed about the solver. Everything else is unclaimed. In particular
these known differences are excluded, and a
[Rust test](../../crates/fission-emulator/tests/integration/formal_pcode.rs)
pins the emulator's side of them:

| Outside the domain | Lean model | Emulator |
| --- | --- | --- |
| Width 0, or above 8 | Stops with `invalidWidth` | Executes |
| Access past 2^64 | Stops with `overflow` | Wraps to address 0, or reports an unmapped page when permissions are enforced |
| Operand across the end of a flat store | One byte space | Kept apart from the flat store, so a narrower read does not see it |
| Distance out of the instruction | Stops with `unsupported` at that op | Refuses the whole block before it runs |
| Block that never ends | No result, for any fuel | Stops at the operation budget or the instruction limit |

The emulator's count of guest instructions is not compared. It counts an
instruction again each time a branch goes back to its first op.

`report.json` lists `levels` only after a pass on a tree without uncommitted
changes, because a level belongs to one revision.

## Time travel (FVI-19)

```bash
python3 formal/conformance/replay_run.py --output target/replay-504 --seed 504
```

Options, exit codes, the review of [replay_claims.json](replay_claims.json) and
the rule for `levels` are those of the P-code runner. Both use
[emulator_suite.py](emulator_suite.py).

A session is a small x86-64 program in a loop and what a debugger does with it:
run, single-step, record, change registers, memory or taint labels by hand,
seek, or record with no bytes to spare. The answer shows, after every action,
whether it was accepted, the step, the next instruction, four registers, 32
bytes of memory, the taint labels of all these bytes and the recorded steps. At
the end it shows the registers and the changed bytes of every snapshot.

- [Python](replay_vectors.py) has no snapshots. It notes the changes made by
  hand and runs the program from its start for every answer.
- [Rust](../../crates/fission-emulator/tests/integration/formal_replay.rs)
  drives a real emulator and its recorder. It runs some sessions again with
  automatic recording and requires the same machines.
- [Lean](ReplayObserve.lean) runs the model of the recorder. `travel` proves
  that its machines are those the oracle looks for.

[A second Python implementation](replay_recorder.py) works with snapshots as
the emulator does. It must agree with the oracle on every session, and the
sessions must detect each of 23 errors planted in it. The runner also requires
a passing session for each claim and for each situation, such as a seek ahead
between two snapshots or a change after a run past one.

| Family | Sessions per seed | Scope |
| --- | ---: | --- |
| short | 1,296 | Every order of four actions after a start with two snapshots and a change |
| random | 1,000 | Twelve actions, with a limit of 2, 3, 5 or 1,000 snapshots |
| ahead | 400 | Back over several snapshots, past some of them again, then on |
| return | 200 | Seeks that go there and back |
| squeeze | 100 | Only the newest snapshot is left |
| recording | 200 | Again with a snapshot about every one to nine instructions |
| branch | 300 | Checkpoints of the symbolic explorer, saved and loaded in any order |

The F3 claims cover register stores of 1, 2, 4 and 8 bytes, 8-byte loads and
additions to memory, at fixed addresses of one mapped page. Everything else is
unclaimed: other instructions and flags, files, input, signals, changes of the
memory map, self-modifying code, reverse search, and at which steps automatic
recording puts its snapshots. A recorder with a limit of 0 records nothing and
has no claim.

## Evidence contract

This section describes the scalar and circuit runner.


- `vectors.jsonl` contains one sorted-key record per case, with version,
  source revision and content digest, seed, operation and target rule,
  theorem, inputs and expected result. Scalar inputs include BV widths,
  raw 16-digit hex payloads or variables and bindings. Circuit inputs
  encode the fields described above. Output hex uses the result width
  rounded up to a nibble. Row IDs are zero-based.
- `input.txt` lines contain `id opcode widthA widthB a b`. Each operand
  is a decimal u64, x or y. The budget family uses `budget_add`.
  `rust.txt` and `lean.txt` contain `id ruleSuffix shape width payload`.
  Misses use `- miss 0 0`. Scalar aliases reserve zero for payload.
- `results.jsonl` adds independent Rust and Lean observations and status.
  `failures.jsonl` retains each discrepancy with its complete vector.
- `report.json` records tool versions, stage, status, populations and
  SHA-256 digests. The source hash covers the workspace Cargo manifest and
  lockfile, solver manifest and Rust sources, formal manifests and
  toolchain, Lean library and test sources, and the conformance adapters.
  It distinguishes local edits at the same HEAD. It does not attest the
  compiler binary, dependencies or build environment. Compare deterministic
  evidence files, excluding compiler logs and timings.
