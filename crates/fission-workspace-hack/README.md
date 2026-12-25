# fission-workspace-hack

No code. Its `Cargo.toml` names the third-party features that a workspace build
turns on and a `-p` build would leave off, so both build each dependency once
([ADR 0042](../../docs/adr/0042-workspace-hack-for-feature-unification.md)).

## What it owns

The feature list in `Cargo.toml`.

## Who uses it

`fission-core`, `fission-knowledge`, `fission-solver` and `fission-provider`;
every other crate that needs it reaches it through them.

## Changing it

`python3 scripts/check/feature_unification.py` lists each third-party unit only a `-p` build has
(x86-64 Linux test graph; ADR 0042 says what it does not cover).
`target` units go under `[dependencies]`, `host` units under
`[build-dependencies]`.
Add it here with `default-features = false`, or a default feature can add a
package to `Cargo.lock`.

## Verification (ADR 0029)

| Level | What | Command |
|---|---|---|
| L0 | format, build, features agree | `cargo check -p fission-workspace-hack`, `python3 scripts/check/feature_unification.py` |
| L1-L4 | not applicable: no code | |
