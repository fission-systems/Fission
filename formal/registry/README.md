# FVI-06 — Solver verification registry

Run from the repository root with Python 3.10+, Git and the pinned Lean
toolchain. Set `FISSION_LAKE` to select Lake. The registry has no production
dependency. A proof-only audit always reports conformance as
`not_run`. To request F3 evidence, use the same checkout and tool versions
that produced the [FVI-05 bundle](../conformance/README.md).

```sh
python3 -m unittest discover -s formal/registry
python3 formal/registry/check.py
python3 formal/conformance/run.py --output target/scalar-new --seed 504
python3 formal/registry/check.py --evidence target/scalar-new --json > target/registry-new.json
```

Use fresh paths for evidence and reports. Keep the original artifacts.
With a trusted previous full report, add `--base target/registry-old.json`
to the last command to show the original denominator, additions and
level changes. A lower level fails comparison. The audit retains prior
failure records and requires a new attempt after failure. It rejects
removed IDs. Retiring an ID will require a reviewed migration retaining
its history, reason and successor. Without a base there is no cross-run
history check.

After a failed conformance attempt, keep that trusted report as the base and run
`python3 formal/registry/check.py --base failed.json --retry-output target/retry-new --json`.
This runs the adapters again in a new directory with the original
seed (default 504 for startup failures before the seed was recorded).
A stored bundle cannot clear the failure. If a recorded wire population or
semantics version changes, comparison stops for explicit review. Retain the
failed base when a retry cannot be validated.

Exit 0 means the requested audit passed. Exit 1 covers stale inputs,
disagreement, regression and generation of review proposals. Exit 2
indicates invalid input or tool failure. Exit 3 indicates timeout.
`--timeout` sets seconds per external command (default 300). Check
the JSON status before consuming metrics. An interrupted or invalid run
provides no current success evidence.

## Scope and levels

[Families](rules.tsv) use the [rule map](../SOLVER_REWRITES.md) conventions.
Expand brace products and prepend `solver.rewrite.`. The Rust symbol defaults
to `simplify.rs`. Qualified names specify the module, and `{op}` denotes
the first suffix segment. Lean references are relative to `Fission.Solver`.
A dash leaves the list empty. Space-separated dependencies refer to suffixes.
`@structural` includes all structural rules and structural decline. This is
a dependency graph for reviewed claims. Lean checks proof dependencies.

The JSON `targets` map is the expanded registry. Follow each theorem name
into `theorems` for its defining module and SHA-256 of the Lean rendering
of its elaborated type. The `conformance.report` object contains hit and
near-miss counts by ID. The artifact path identifies the raw observations.
`metrics` uses cumulative thresholds over distinct IDs. `missing` lists
every ID below each threshold. Conditional fact consumers form a subset
of the proven population. The denominator covers only this solver inventory.

| Level | Evidence in this version |
| --- | --- |
| F0 | Registered, pending, unsupported or withdrawn claim |
| F1 | Reviewed model and proposition. All specified entries here also have proofs |
| F2 | Kernel-checked theorem for the stated model with strict axiom audit and matching review inputs |
| F3 | F2 plus a current, passing comparison with the required positive and control populations |
| F4, F5 | Reserved for implementation refinement and composition. Neither is awarded |

The checked-in inventory expands to 221 targets including DAG and pass
obligations. Of 220 modeled targets, 57 consume Known Bits or Range
facts under explicit assumptions. These equations require sound facts.
Sixteen `transfer.*` entries cover the Known Bits model, including
the scalar pass with Range disabled. The 22 `interval.*` entries cover
the scalar Range model, one round of reduction and the typed tree pass
with or without Known Bits. The 13 `equation.*` entries cover
the separate modular equation preprocessing model and scoped equalities.
The 21 `circuit.*` entries cover AIG construction, Boolean lowering,
Tseitin encoding, projection and a hinted RUP model. They have paired
`circuit-v1/` tests. Transfer, interval and equation claims remain unpaired.
`dag.facts` covers the typed canonical cache and its reduction step at F2.
The production representation and the reachability of division and
remainder consumers remain open.
`dag.opaque` is unsupported. `dag.lookup` covers abstract root aliases.
`pass.materialize` covers the structural tree model with analyses disabled.
The combined bundle covers 23 scalar IDs and 21 circuit IDs. The four
budget controls give no F3 credit. Replay requires scalar hits and near
misses and both zero and nonzero circuit observations per ID. Older
scalar-only bundles cannot promote the new population. Matching a recipe leaves internal branch identity open.
No level here establishes correctness of the default Rust pass.

## Integrity and maintenance

1. Reconcile stable IDs with the rule map and the three Rust dispatch
   tables. The scanner checks symbols and opcode sets. Review helper guards,
   priorities, scope, assumptions and semantic links manually.
2. Each audit runs `lake build` and [Inspect.lean](Inspect.lean). It reuses
   the [namespace audit](../Tests/Axioms.lean) on Foundation, Solver, PCode.Execution,
   PCode.Symbolic and Replay, keeps the statement inventory solver-only,
   accepts only actual theorem declarations, and checks their modules and
   statement digests against [review.json](review.json). The strict profile
   permits `propext`, `Quot.sound` and `Classical.choice`.
3. The review binds the expanded target definitions, inspector, rule map,
   semantics version and FVI-05 source digest. The latter includes solver
   sources, Cargo manifests and lock, Lean sources, tests, Lake inputs and
   conformance adapters. Drift in shared inputs conservatively invalidates all
   claims. Individual changes propagate to dependent targets. Dangling or
   cyclic links and unreviewed names fail closed.
4. For conformance evidence, match HEAD, working source digest, schema,
   semantics and tool versions. Recreate vectors and wire input from the
   seed. Recompute comparisons from both raw streams in a temporary
   directory and check counts, results and failures. A stale attempt keeps
   its original status separately. A failed suite grants no F3 credit.
5. After intentional changes, run
   `python3 formal/registry/check.py --candidate target/proposed.json`
   and inspect the diff against the lock. This creates a new file and
   returns 1. Review any changed assumptions, statements, imports and Rust
   behavior before updating the lock. Coordinate changed semantics with
   the version in the scalar runner. Repeat the full audit on the new SHA.

Digests detect drift. They do not authenticate authors, artifacts or the
choice of base. Trust includes the reviewed mapping, compiler and kernel,
build inputs, Python tools, evidence producer and retention of the trusted
base. The audit replays comparisons from files. It does not execute the
Rust adapter itself or perform independent kernel replay. Required CI,
durable artifact retention and xtask orchestration remain separate work.

### Rechecking the FVI-12 comparison base

The CLI dependency profile change in #3031 changed the workspace manifest
and invalidated its source digest. Candidate CI retains that failed audit
in `base-revalidation/stale.json`. For this one reviewed transition,
[base-revalidation.json](base-revalidation.json) pins the original review
file by its byte digest and the newly inspected source digest. The anchor
must be an ancestor and only `Cargo.toml` may differ among formal inputs.
A fresh proposal must match the original review in every other field.

The [base checker](../../scripts/ci/formal_base.py) uses a clean detached
worktree, performs full independent replay and conformance there, restores
the original file and checks cleanliness. Only a successful fresh strict
report can be used for comparison. A missing base or any unapproved
change keeps the full fallback and fails CI. This exception never changes
candidate audit, nightly or release verification. It does not grant
later lockfile updates automatic approval.
