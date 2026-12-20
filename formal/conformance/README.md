# FVI-05 — Scalar conformance, version 1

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
   projection for the two backends. Neither receives the expected answer,
   expected rule or variable bindings. The independent oracle uses Python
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

## Evidence contract

- `vectors.jsonl` contains one sorted-key record per case, with version,
  source revision and content digest, seed, operation and target rule,
  theorem, BV input widths, raw 16-digit hex payloads or variables,
  bindings, and the expected recipe. Output hex uses the result width
  rounded up to a nibble. Row IDs are zero-based.
- `input.txt` lines contain `id opcode widthA widthB a b`. Each operand
  is a decimal u64, x or y. The budget family uses `budget_add`.
  `rust.txt` and `lean.txt` contain `id ruleSuffix shape width payload`.
  Misses use `- miss 0 0`. Nonliteral recipes reserve zero for payload.
- `results.jsonl` adds independent Rust and Lean observations and status.
  `failures.jsonl` retains each discrepancy with its complete vector.
- `report.json` records tool versions, stage, status, populations and
  SHA-256 digests. The source hash covers the workspace Cargo manifest and
  lockfile, solver manifest and Rust sources, formal manifests and
  toolchain, Lean library and test sources, and the conformance adapters.
  It distinguishes local edits at the same HEAD. It does not attest the
  compiler binary, dependencies or build environment. Compare deterministic
  evidence files, excluding compiler logs and timings.
