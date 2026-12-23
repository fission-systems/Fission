# Formal verification commands

Use `cargo xtask formal --help` for a routing summary without Python or Lean.
Run `cargo xtask formal check --help` for adapter options.
`cargo xtask plan -- formal check` previews the route. The recorder stays
disabled because verification can build code and write evidence.
 The std-only Rust route
calls a Python 3.10+ adapter for the existing [solver registry](../formal/registry/README.md)
and [scalar runner](../formal/conformance/README.md). Git is required.
Verification needs the pinned Lean toolchain. Set `FISSION_LAKE` to choose
the Lake executable. Scalar runs and evidence replay also need the Rust
workspace toolchain. Product builds have no new dependencies.

| Command | Checks and artifacts |
| --- | --- |
| `cargo xtask formal check` | Check the toolchain, build with Lake, inspect theorem statements and axiom closure, reconcile inventory and freshness |
| `cargo xtask formal prove --replay` | Run the model checks and recheck the Foundation, Solver, PCode and Replay modules with Lean's own `leanchecker`. Omit `--replay` for the standard kernel build and statement audit |
| `cargo xtask formal conformance --output target/scalar-new` | Generate vectors, run the Rust and Lean adapters and integer oracle, then verify the fresh bundle against the registry |
| `cargo xtask formal conformance --suite pcode --output target/pcode-new` | Run the [P-code programs](../formal/conformance/README.md#p-code-execution-fvi-16-to-fvi-18) through the emulator, the Lean model and the integer oracle. Reports its own claims and never enters the solver registry |
| `cargo xtask formal conformance --suite replay --output target/replay-new` | The same for the [time travel sessions](../formal/conformance/README.md#time-travel-fvi-19) of a recorded emulator |
| `cargo xtask formal audit` | Run the model checks and both registry and conformance self-test suites |
| `cargo xtask formal coverage --evidence target/scalar-new` | Show cumulative counts and levels by stable target ID |
| `cargo xtask formal impact --base origin/main` | Preview changed files and affected IDs. A plan supplies no proof evidence |
| `cargo xtask formal report --evidence target/scalar-new --json` | Emit the registry manifest including bindings, history, dependencies, input digests, tools and trust assumptions |

Every live model check uses the strict registry profile. A standalone
`prove` covers registered model obligations. It leaves the named pending
obligations visible. Lean's own checker shares the Lean kernel. Independent
challenge replay and the optimizer corpus are separate suites. The
`audit` self-tests exercise controls and supply no F3 evidence.

## Change selection

`impact` resolves a local ref (default `origin/main`) without fetching.
The diff uses the merge base and includes tracked working changes and
non-ignored untracked files under the solver, formal, toolchain, Cargo,
workflow and xtask paths. Target-only changes to reviewed bindings
propagate to consumers. Shared inputs or an unavailable diff select the
full inventory. A broken current registry blocks execution.

To apply the plan, use
`cargo xtask formal check --base REF --output target/scalar-new`.
This always checks the model and runs the full scalar suite on any
selection, including a full fallback. The scalar runner has one indivisible
population. A clean relevant diff reports scalar `not_run`. Use
`conformance` for an unconditional fresh run.

`conformance --suite pcode --base REF` runs the P-code programs when a
shared input, the emulator or the P-code types changed, or when the diff
is unavailable. Otherwise it reports `not_required` and compares nothing.
That status is no evidence. `--suite replay` does the same, and also runs
when the recorder (`fission-ttd`) or the decoder (`fission-sleigh`) changed.

## Evidence and exit status

Use a new output directory each time. The default is
`target/formal/scalar-504` under the repository root, with the suffix
set by `--seed` (unsigned 64-bit, default 504). Explicit paths are relative
to the caller. Keep failed run directories. With an existing bundle, add
`--evidence DIR` to a model operation. Missing, changed or incompatible
evidence cannot grant F3. A model-only run records scalar `not_run`.

```sh
cargo xtask formal report --evidence target/scalar-new --json > target/formal-new.json
cargo xtask formal coverage --evidence target/scalar-new --base-report target/formal-new.json
```

If the trusted base records a failed conformance run, first use the
[registry retry procedure](../formal/registry/README.md) to rerun that seed.
An existing artifact cannot retire a failure.

Use a trusted previous full JSON report for `--base-report`. This compares
levels and retains failure history. Keep Git refs separate from report files.
`--json` writes one versioned object on stdout. A full report carries a
digest over canonical JSON excluding `report_sha256`. A plan or early
error can lack metrics. Inspect the command, status and exit code before
consuming the output. For reproducibility use identical paths, working
inputs, revisions, seed and tool versions. Timing and cargo logs stay
outside successful manifests.

| Exit | Meaning |
| --- | --- |
| 0 | Requested checks passed, an impact plan was produced or `--base` found no input of the suite changed |
| 1 | Rejected inspection or replay, failed self-test, mismatch or regression |
| 2 | Invalid usage, missing tool, invalid data, setup or build error |
| 3 | Timeout. `--timeout N` is in seconds per external command, default 300 |
| 4 | Stale evidence, an unreviewed theorem statement of a suite or an empty required population |

Run `cargo test --locked -p xtask formal_interface_contract` for the
interface snapshots, failure and selection controls. They require Python
and Git. Real kernel and solver runs are separate from this smoke test.
