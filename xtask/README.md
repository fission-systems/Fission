# Fission developer tasks

Run from the Fission checkout with `cargo xtask --help`. The task crate has no
additional dependencies. It orchestrates existing policy scripts and CI
classifiers rather than duplicating their rules.

## Read-only developer commands

| Command | Purpose |
| --- | --- |
| `cargo xtask doctor` | Probe required local tools and optional CI/distribution tools by version commands. |
| `cargo xtask tidy` | Run repository layout, advisory crate layout, phase-spec anchor, benchmark-fixture reference and unreachable-test checks. |
| `cargo xtask tidy --strict-layout` | Enforce the crate-layout policy as well. |
| `cargo xtask preflight --plan` | Show the checks and omitted CI lanes for committed changes against origin/main. |
| `cargo xtask preflight --plan --base REF` | Preview a stacked branch against its actual base. |
| `cargo xtask preflight --plan --full` | Preview a full-workspace run. |
| `cargo xtask preflight --plan --worktree --json` | Packages and checks for work in progress: staged, unstaged and untracked changes count too (`packages`, `omitted`). Run the affected tests with `preflight --worktree --only nextest,doctests`. |
| `cargo xtask release check --tag vX.Y.Z` | Check the requested tag against the CLI source version using the existing release-identity script. |
| `cargo xtask release status --tag vX.Y.Z [--json]` | Read the Release PR, the L0/L1 runs and the tag through `gh api`, and print the stage with the next maintainer command. Read-only: it never dispatches, tags, merges or publishes. Exits 1 when the next step is a stop. |

Doctor checks local command availability, not complete toolchain compatibility,
authentication, credentials or network access. Tools that are optional for
ordinary development (such as cargo-machete) may still be mandatory for CI.

Tidy runs every selected script even if one fails. Crate-layout departures
are advisory by default while the existing migration is ongoing. No automatic
fixes, source rewrites or tool installation are performed.

Preflight plan mode uses the same committed-change selector, command planner
and workflow drift checks as normal preflight. It does not execute the planned
checks. A zero exit code means the plan was produced, not that CI passed;
the ordinary no-commits case also remains a no-op. Dirty changes are not part
of the committed selection.

Release check validates source identity only; it does not verify a built
artifact, create a Git tag, publish, package or dispatch a workflow.

## Scaffolding

| Command | Purpose |
| --- | --- |
| `cargo xtask new crate fission-NAME --description TEXT` | Write a crate that follows ADR 0029 and register it in the root `Cargo.toml`, `docs/PROJECT_MAP.md`, `Cargo.lock` (offline) and `docs/WORKSPACE_CATALOG.md`; then run the crate-layout and doc-drift checks on it. |
| `cargo xtask new adr SLUG` | Take the next ADR number, fill `docs/adr/0000-template.md` and add the row to `docs/adr/README.md`. |
| `cargo xtask new proposal SLUG [--decompiler]` | Write `docs/proposals/<date>-<slug>.md` (the ADR 0006 template with `--decompiler`). |
| `cargo xtask install-hooks` | Install a `pre-push` hook running `scripts/check/doc_drift.py` and `preflight --fast`; `--uninstall` removes it. |

These write files, so they are not recordable. Nothing is overwritten and a bad
request writes nothing. The hook never replaces one it did not write without
`--force`; `git push --no-verify` or `FISSION_SKIP_HOOKS=1` skips it. The text
editing is `xtask/scaffold.py`, standard library only, with a self-test that
`cargo nextest run -p xtask` runs.

## SLEIGH spec patches

| Command | Purpose |
| --- | --- |
| `cargo xtask sleigh-patches list` | The ordered patch series (`scripts/sleigh/patches.toml`). |
| `cargo xtask sleigh-patches replay` | Apply the series to the pristine upstream snapshot in git history and require the checked-in `crates/fission-sleigh/specs/languages/` back, each patch a no-op on a second run. Needs the full history and a SLEIGH compiler (`cargo build --profile quick-release -p fission-slacomp`). CI runs it. |
| `cargo xtask sleigh-patches apply [--languages DIR] [--only ID...]` | Run the series in place, in order, on a languages tree: the step when upgrading Ghidra. Digests are not touched (`crates/fission-sleigh/specs/README.md`, "Changing a spec"). |

The runner is `scripts/sleigh/patch_series.py`, standard library only, with a self-test
that `cargo nextest run -p xtask` runs.

## Existing operational commands

- `cargo xtask preflight`: execute the local CI-derived checks.
- `cargo xtask cleanup`: inspect stale build trees; removal requires `--apply`.
- `cargo xtask remote`: dispatch an explicitly requested Cargo job to a hosted runner.
- `cargo xtask semantic-fuzz --help`: documented semantic test workflow (see
  [SEMANTIC_FUZZ.md](../docs/SEMANTIC_FUZZ.md)).

Run focused xtask tests using `cargo nextest run -p xtask` and follow the
repository's shared-machine and CI validation policy. These development tools
are not a substitute for the product's semantic verification or release CI.

## Unified command interface

```sh
cargo xtask commands --json
cargo xtask help preflight
cargo xtask plan -- preflight --plan --base origin/main
cargo xtask record --out target/xtask-check -- deps -p fission-solver
```

The registry is the source of truth for top-level routing and concise help.
Standalone `NAME --help` and `NAME -h` are equivalent to `help NAME` and
never invoke the task. Existing subcommand parsers and native result formats
are preserved. The generic plan is a routing
preview, not argument validation or a promise that a task can execute. Use the
owning command's plan/validation for detailed checks.

The versioned [control-plane JSON schema](control-plane.schema.json) describes
command discovery, the routing preview and optional execution records. The
recorder accepts only selected local inspection/check commands, not remote
jobs, cleanup, package creation, workload execution or benchmark measurement.
It preserves argv boundaries and child process exit status. A new directory
is required. It writes manifest.json, stdout.log, stderr.log and result.json;
a missing result means an incomplete record. Logs and arguments may contain
local paths or user-provided data; keep records local and review before sharing.
The manifest records the checkout commit and dirty status at launch, not an
attestation of inputs or the child binary. The final result is published by
renaming a temporary file after child exit. There is no timeout or background
execution.

Exit codes: the common dispatcher uses 2 for invalid top-level arguments and
1 for recorder infrastructure failure; the child exit code is propagated when
representable, with raw status retained. Existing commands keep their original
semantics, including advisory coverage outcomes. An exited_zero record means
process exit zero, not semantic correctness, full CI success or a validated
benchmark. No automatic upload, merge, installation or publication is added.

See [workspace inspection](WORKSPACE.md), [delivery tooling](DELIVERY.md),
[lifecycle tooling](LIFECYCLE.md) and [microbenchmarks](../docs/BENCHMARK_MICRO.md).

## Agent evidence and qualification

The shared registry includes the [agent evidence](AGENT_EVIDENCE.md) and
[qualification](QUALIFICATION.md) commands. Both use version-1 evidence
envelopes; their payload schemas remain owned by their respective modules.

```sh
cargo xtask plan -- impact --base origin/main
cargo xtask record --out target/impact-001 -- impact --base origin/main
cargo xtask ci diagnose --log local-ci.log
cargo xtask arch matrix --report probe.jsonl
cargo xtask dashboard summary evidence-a.json evidence-b.json
```

The recorder preserves domain exit codes, including 3 for incomplete evidence.
It records selected inspection commands only; it does not run replay plans,
qualify a release on its own, or treat a zero exit as a passed gate.
`ci check` retains its lifecycle-test scope; `ci diagnose` is an offline log
classifier. The ordinary xtask test suite includes both evidence helpers.
