# ADR 0027: A Rust library SDK is the CLI's embed seam made stable

**Status:** Proposed
**Last verified:** 2026-12-15
**Related:** [ADR 0001](0001-cli-first-external-surface.md) (the CLI is the
primary surface; library crates are internals), [ADR 0024](0024-studio-browser-workbench.md)
(`fission-wasm` is a client of the CLI contract), [VERSIONING.md](../VERSIONING.md),
`crates/fission-cli/src/cli/oneshot/embed.rs`, `crates/fission-analysis-protocol/`

This ADR is a proposal. Until it is accepted, ADR 0001 stands unchanged: no
crate is a supported external API, and nothing below is promised.

## Context

External Rust projects that want Fission's analysis today run `fission_cli`
as a child process and parse its JSON. That works, and the CLI contract is
tested shape by shape (`crates/fission-cli/tests/json_contracts/`), but a
caller that already lives in Rust pays for a process, a re-load and
re-discovery per call, and a JSON round trip.

ADR 0001 rejected a frozen crate API because it "spreads semver liability
across unrelated internals". That risk is real: the workspace crates expose
types such as `LoadedBinary`, `NirBuildStats`, `PreHirFunction` and
`PcodeFunction`, which change with nearly every decompiler PR.

Two things have changed since ADR 0001 was written:

1. **An in-process seam already exists.** `fission_cli::cli::oneshot::embed`
   (`Program`, `Workspace`) is "the CLI's JSON contract as a library: bytes
   in, JSON values out". `Program::load` does what every one-shot command does
   before dispatch, and `info`, `list`, `disasm`, `decomp` and `verify` return
   the value the matching `--json` command prints, built by the same function
   the printer calls. `fission-wasm` is built on it, so it is exercised in CI.
2. **Typed result shapes exist for part of the contract.**
   `fission-analysis-protocol` holds the `list`, `callgraph` and `disasm`
   shapes with no loader or decompiler dependency, and the CLI already prints
   through them.

What is missing is a boundary: `embed` lives inside `fission-cli`, returns
`serde_json::Value` and `anyhow::Error`, and `Program::binary()` hands out the
internal `LoadedBinary`.

## Decision (proposed)

1. **One SDK crate, `fission-sdk`, as a thin facade over `embed`.** It
   re-exports nothing from the internal crates. Its surface is:
   - `Program::load(bytes, name) -> Result<Program, Error>` and the analysis
     calls `info`, `functions`, `disasm`, `decompile`, `verify`, each returning
     the same payload as the CLI's `--json` output for that command;
   - result types from `fission-analysis-protocol` where they exist, and for
     payloads not yet typed, a `#[non_exhaustive]` wrapper around the JSON value
     (`Decompiled { code, .., raw: serde_json::Value }`) so typing a field later
     is additive;
   - one `#[non_exhaustive] enum Error` with stable variant meanings (load
     refused, unsupported format, address not in a function, resource missing,
     internal defect), mapped from the CLI's existing error codes
     (`schema_error_codes`).
2. **The CLI contract stays the source of truth.** The SDK returns what the
   CLI prints; it adds no analysis and no option the CLI lacks. A field
   added to the CLI JSON is added to the SDK in the same release; ADR 0001's
   "CLI first" therefore holds, with the SDK as a second door to the same
   room.
3. **Internals stay internal.** `embed::Program::binary()` and every type from
   `fission-loader`, `fission-pcode`, `fission-midend-*` and
   `fission-decompiler` are kept out of the SDK's public signatures. CI
   checks this mechanically by listing the public API (`cargo public-api` or
   rustdoc JSON) against a checked-in file, so a leaked internal type fails
   review.
4. **SemVer applies to `fission-sdk` from its first release,** under the same
   rules as the CLI ([VERSIONING.md](../VERSIONING.md)): removal or a meaning
   change is MAJOR under the deprecation policy; additions are MINOR.
   `cargo-semver-checks` against the last released SDK runs on PRs that touch
   the crate. Internal crates keep `publish = false` and carry no promise.
5. **Features mirror what the CLI can drop.** Default: load, list, disasm,
   decompile. `verify` (emulator and solver) behind a feature. No feature
   changes a result; features only remove calls.
6. **An out-of-tree consumer test.** A small crate outside the workspace
   (`examples/sdk-consumer/`, its own `Cargo.toml`, path dependency) uses only
   the public API and runs in CI, so a change that compiles inside the
   workspace but not for a downstream user fails.

### Not decided here

Publishing to crates.io, the embedded-resource size story for library users
(ADR 0022 bundles resources into the binary; a library would bundle them into
the caller's binary), threading (the decompiler keeps per-thread state, so
the first SDK would document `Program` as `!Sync`), and async APIs.

## Alternatives

- **Status quo: CLI only.** Zero new liability. Rust callers keep paying a
  process per call and parse JSON by hand. This stays the answer if the
  public-API check in (3) proves too costly to keep green.
- **Publish the internal crates.** Rejected for the reason ADR 0001 gives:
  every decompiler PR would become a semver event.
- **MCP or JSON-RPC as the library surface.** `fission_cli mcp` already serves
  agents over a process boundary; it does not remove the process or the JSON
  for a Rust caller, so it answers a different need.

## Consequences (if accepted)

- ADR 0001 gets an update naming `fission-sdk` as the one supported crate.
- `embed` moves out of `fission-cli` into a crate both the CLI and the SDK
  depend on, or the SDK depends on `fission-cli` with `default-features =
  false` as `fission-wasm` does. Either is a refactor with no output change.
- New CI work: public-API listing, `cargo-semver-checks`, the out-of-tree
  consumer build.
- Every CLI JSON change now also touches the SDK's types or its `raw` field
  documentation; the existing JSON contract tests become the SDK's tests too.

## Open questions for the owner

1. Is a supported Rust API wanted at all in the 1.x line, or does ADR 0001 stay?
2. If yes: depend on `fission-cli` (fast, larger dependency) or extract `embed`
   into its own crate first (cleaner, one refactor PR)?
3. Is crates.io publication in scope, or a git dependency only?
