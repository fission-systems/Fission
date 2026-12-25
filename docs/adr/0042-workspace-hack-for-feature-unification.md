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
`fission-core`, `fission-knowledge`, `fission-solver` and `fission-provider`
depend on it; the rest reach it through them. Crates with a leaf or
zero-dependency contract, `fission-mcp` among them, do not (listed with reasons
in `scripts/check/feature_unification.py`), and nothing applies to wasm32.

It is maintained by hand. `scripts/check/feature_unification.py` (CI: lint
job; `cargo xtask preflight`) fails when a `-p` selection has a third-party
build unit the workspace does not. It reads Cargo's unit graph, which keeps
host and target apart: a first version compared `cargo tree` features, which
merges them, and made the hack compile `syn`, `quote` and `proc-macro2` for the
target for nothing. The unit graph is unstable output, read through
`RUSTC_BOOTSTRAP`. `cargo-hakari` is not used.

The crate is exempt from ADR 0029's `tests/` and `benches/`: there is nothing
to run or time.

## Consequences

- The workspace test build has the same third-party units with and without the
  hack (209 and 209).
- The shipped `fission_cli` gains `fission-kb`'s `writer` feature and the
  `object` features that brings. `Cargo.lock` gains no third-party package.
- A small crate selected alone builds the hack's dependencies too.
- A new crate, dependency or feature can make the check fail; add the entry it
  names.
- A Cargo release that changes the unit graph format can break the check.
- The check reads the Linux x86-64 test graph. A difference that appears only
  on macOS, Windows or wasm32 is not detected.
- The check compares third-party packages only. A workspace crate whose own
  features differ between the two selections (`fission-script`,
  `fission-dynamic`, `fission-debug-native`) is still built twice, and the
  check does not report it.
