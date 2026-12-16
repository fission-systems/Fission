# ADR 0001: CLI-first external surface

**Status:** Accepted  
**Last verified:** 2026-12-15

## Context

External teams evaluate Fission headlessly and need stable invocation and observable artifacts. A prematurely frozen Rust crate API spreads semver liability across unrelated internals.

## Decision

Treat **`fission_cli`** as the **primary supported external product surface** while library crates remain workspace internals unless explicitly documented otherwise ([`docs/EVALUATION.md`](../EVALUATION.md)).

## Consequences

- Contract tests and release gates emphasize CLI behavior and JSON outputs.
- Crate-level semver for unpublished internals is secondary to CLI semver ([`docs/VERSIONING.md`](../VERSIONING.md)).
- ~~Desktop (`fission-tauri`) builds on the same pipeline assumptions but does not redefine semantic contracts.~~

## Update (2026-11-21)

The desktop app and the TUI have since been removed: Fission is agent-first, and
the CLI with its JSON contract is the only product surface
([`docs/roadmap/1.0-criteria.md`](../roadmap/1.0-criteria.md)). The decision above
stands, with no second surface left to keep consistent with it.

## Update (2026-12-15)

[ADR 0027](0027-library-sdk-over-the-embed-seam.md) adds `fission-sdk`, an
experimental 0.x Rust facade over the CLI's in-process `embed` seam,
distributed as a git dependency on release tags. It returns the payloads the
CLI prints and carries no 1.x stability promise. The decision above stands:
the CLI with its JSON contract is the primary surface and the only stable one,
and every other workspace crate remains internal.
