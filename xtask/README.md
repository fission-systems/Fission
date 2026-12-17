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
| `cargo xtask release check --tag vX.Y.Z` | Check the requested tag against the CLI source version using the existing release-identity script. |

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

## Existing operational commands

- `cargo xtask preflight`: execute the local CI-derived checks.
- `cargo xtask cleanup`: inspect stale build trees; removal requires `--apply`.
- `cargo xtask remote`: dispatch an explicitly requested Cargo job to a hosted runner.
- `cargo xtask semantic-fuzz --help`: documented semantic test workflow (see
  [SEMANTIC_FUZZ.md](../docs/SEMANTIC_FUZZ.md)).

Run focused xtask tests using `cargo nextest run -p xtask` and follow the
repository's shared-machine and CI validation policy. These development tools
are not a substitute for the product's semantic verification or release CI.
