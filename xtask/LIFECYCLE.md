# Developer lifecycle tooling

These read-only commands are written in Rust (standard library only). Only
`changelog` and `ci check` run repository scripts, which need Python 3 (3.12+).
They do not install dependencies, dispatch workflows, publish, or build the
product automatically.

## Setup

- `cargo xtask setup check`: JSON availability and version probes for the
  baseline developer tools (each bounded to 10 seconds, and killed with its
  process group on timeout), with nonzero exit on missing required tools.
- `cargo xtask setup plan`: JSON installation guidance for missing tools;
  no commands from the plan are executed.

Optional tools for everyday development may still be required by CI. A
successful availability probe does not establish toolchain compatibility.

## Changelog

```sh
cargo xtask changelog render --data prs.json --version vX.Y.Z
cargo xtask changelog check --data prs.json --version vX.Y.Z
```

The canonical release-note renderer and version-bump policy live in
`scripts/release/draft_notes.py`. Render consumes previously collected JSON
and prints Markdown. Check enforces the existing minimum bump policy.
Use `--previous-notes FILE` with render to retain maintainer-authored sections.
No PR collection, network access, tag creation or release publication is
performed. Render is a preview, not version-bump approval.

## Profile-guided optimization

```sh
cargo xtask pgo plan --out target/pgo-candidate --jobs 2
```

The plan follows the [rustc PGO guide](https://doc.rust-lang.org/rustc/profile-guided-optimization.html):
baseline build, instrumented build, representative training, profile merge
with the matching toolchain's llvm-profdata, and profile-use build. It uses
the native Rust host target, the canonical release profile, separate build
directories, absolute profile paths and a job limit of 1–4. The output
directory must be fresh and its parent must exist. JSON preserves argument
boundaries and the repository's explicit target rustflags; inherited Cargo
configuration and environment must be reviewed before use. The repository
rustflags are read from `.cargo/config.toml` with a strict TOML reader built
into xtask; it covers TOML 1.0 except date-times and rejects anything it cannot
read instead of guessing.

This is a plan, not a PGO runner or performance claim. It never creates
the output directory or executes the stages. Heavy builds and training
require an approved runner and workload. Verify correctness and measure
independent baseline/optimized results before using PGO for releases.

## CI integration

`cargo xtask ci check` runs the existing release-note unit tests
(`scripts/release/test_draft_notes.py`); the lifecycle commands' own tests are
part of the xtask Rust test suite. The same release-note check executes from
that suite through `lifecycle_ci_checks`, so the existing affected-crate
nextest workflow covers this helper when xtask is selected. No new CI workflow or
runner dispatch is introduced. This bounded check is not full preflight,
workspace-wide lint, platform qualification, or PGO qualification.
