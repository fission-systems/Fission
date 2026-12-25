# ADR 0042: Unify third-party features with a workspace-hack crate

**Status:** Accepted, 2026-12-25 (owner)
**Last verified:** 2026-12-25

## Title

Make `-p <crate>` and `--workspace` build each dependency once.

## Context

Cargo resolves features for the packages selected. A member that turns a
feature on changes how a shared dependency (`libc`, `syn`, `regex-automata`,
`serde`, `smallvec`) is built for the whole workspace and not for another
selection, so the dependency and every crate above it are built twice. On a
4-vCPU VM, selecting `-p fission-decompiler` after a workspace test build
compiled 18 units and took 5 min 46 s.

Each variant stays cached, so switching back and forth is free. The cost is
the first build of each selection, a second compile of edited crates, and
disk. `resolver.feature-unification` would fix it but needs nightly.

## Decision

`crates/fission-workspace-hack` has no code and names the differing features.
`fission-core`, `fission-knowledge`, `fission-solver` and `fission-mcp` depend
on it; the rest reach it through them. Crates with a leaf or zero-dependency
contract do not (listed with reasons in
`scripts/check/feature_unification.py`), and nothing applies to wasm32.

It is maintained by hand. `scripts/check/feature_unification.py` (CI: lint
job; `cargo xtask preflight`) fails when a selection resolves fewer features
than the workspace. `cargo-hakari` is not used.

The crate is exempt from ADR 0029's `tests/` and `benches/`: there is nothing
to run or time.

## Consequences

- The shipped `fission_cli` gains two dependency features (`fission-kb`
  `writer`, `object` `std`). `Cargo.lock` gains no third-party package.
- A small crate selected alone builds the hack's dependencies too.
- A new dependency or feature can make the check fail; add the entry it names.
- The check computes Linux x86-64 features. A difference that appears only on
  macOS or Windows is not detected.
