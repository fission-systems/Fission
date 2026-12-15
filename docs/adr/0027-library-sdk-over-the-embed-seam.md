# ADR 0027: A Rust library SDK starts as an experimental 0.x facade over the CLI's embed seam

**Status:** Accepted (2026-12-15: the owner chose the recommended answer to all
three open questions in PR #2428; design only, no code yet)
**Last verified:** 2026-12-15
**Related:** [ADR 0001](0001-cli-first-external-surface.md) (the CLI is the
primary surface; library crates are internals), [ADR 0022](0022-one-binary-embedded-resources.md)
(resources compiled in), [ADR 0024](0024-studio-browser-workbench.md)
(`fission-wasm` is a client of the CLI contract), [VERSIONING.md](../VERSIONING.md),
`crates/fission-cli/src/cli/oneshot/embed.rs`, `crates/fission-analysis-protocol/`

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
`serde_json::Value` and `anyhow::Error`, re-exports the CLI argument type
`DbCommand`, and `Program::binary()` hands out the internal `LoadedBinary`.

Three questions were open when this ADR was proposed. The answers, and why:

| Question | Answer | Why |
|---|---|---|
| Support a Rust API in the 1.x line? | Yes, but as an **experimental 0.x crate**, versioned apart from the CLI. No 1.x stability promise yet. | In-process calls save a process and a re-load per call, and the seam already exists. But a stable 1.x API would bring the deprecation policy's two-minor, six-month notice and tie every CLI JSON change to an SDK release. 0.x keeps that cost near zero until real users exist. |
| Extract `embed` into its own crate first? | **No. Depend on `fission-cli`** with `default-features = false`, as `fission-wasm` does, and hide every internal type behind the facade. Extract later. | Extracting means moving not only `embed.rs` but also the payload builders in `fission-cli`'s oneshot modules that it shares with the printer, a large refactor with no user yet. With the facade in front, a later extraction does not change the SDK's API. |
| Publish to crates.io? | **No. Git dependency on release tags only.** | crates.io refuses path-only dependencies, so every internal crate the SDK reaches (`fission-cli` alone has 20 path dependencies) would have to be published, and that brings back the semver liability ADR 0001 avoids. Also, the SLEIGH spec source is 67 MB uncompressed. Whether a crate holding it fits crates.io's default upload limit has not been measured. |

## Decision

1. **One SDK crate, `fission-sdk`, as a thin facade over `embed`.** It
   re-exports nothing from the internal crates. Its surface is:
   - `Program::load(bytes, name) -> Result<Program, Error>` and the analysis
     calls `info`, `functions`, `disasm`, `decompile`, `verify`. Each returns
     the same payload as the CLI's `--json` output for that command;
   - result types from `fission-analysis-protocol` where they exist. Payloads
     not yet typed come in a `#[non_exhaustive]` wrapper around the JSON value
     (`Decompiled { code, .., raw: serde_json::Value }`), so typing a field
     later is additive;
   - one `#[non_exhaustive] enum Error` with stable variant meanings (load
     refused, unsupported format, address not in a function, resource missing,
     internal defect), mapped from the CLI's existing error codes
     (`schema_error_codes`).
2. **The CLI contract stays the source of truth.** The SDK returns what the
   CLI prints. It adds no analysis and no option the CLI lacks. ADR 0001's
   "CLI first" holds: the CLI and its JSON stay the primary and the only
   *stable* surface.
3. **Experimental and 0.x.** The crate's own version starts at `0.1.0` and is
   independent of the CLI's 1.x version. 0.x SemVer applies: a minor bump
   (`0.1` → `0.2`) may break, a patch bump must not. Its rustdoc front page says
   so. `cargo-semver-checks` runs on PRs that touch the crate, so every break
   is a deliberate minor bump, not an accident. Moving the SDK to 1.0 needs a
   new ADR, with these conditions: a downstream user, the API unchanged across
   several releases, and the public-API check below kept green throughout.
4. **It depends on `fission-cli`, `default-features = false`.** No `embed`
   extraction now. The facade hides every internal and CLI type: no
   `LoadedBinary`, no `DbCommand`, no `anyhow::Error` in a public signature.
   `serde_json::Value` is the one foreign type allowed (in `raw`), since
   `serde_json` is itself stable 1.x. CI lists the public API (`cargo public-api`
   or rustdoc JSON) against a checked-in file, so a leaked type fails review.
   Extracting `embed` is a later refactor, done once the SDK has users, and must
   leave that file unchanged.
5. **Distribution: a git dependency on CLI release tags.**
   `fission-sdk = { git = "https://github.com/fission-systems/Fission", tag = "v1.x.y" }`.
   The crate sets `publish = false` so it cannot reach crates.io by accident. API docs are
   hosted with the project docs, not on docs.rs. Revisiting crates.io needs its
   own decision covering how the internal crates would be published and the
   measured size of the resource data against the registry's limit.
6. **No crash isolation, said up front.** The CLI keeps a defect inside one
   call by running work in child processes (`--contract v1` re-executes
   itself; `fission_cli mcp` runs a child per call with a timeout). A library
   cannot. The facade turns an unwinding panic into `Error::InternalDefect`.
   Hangs, stack overflows, aborts and memory exhaustion still take the caller's
   process down. The docs say: for untrusted or hostile input, run the CLI.
7. **Threading, said up front.** The decompiler keeps per-thread state, and
   `Program` holds a `RefCell`, so `Program` is `!Sync`: one instance per
   thread. Whether it is `Send` is settled, and pinned by a compile-time
   assertion, when the crate is written.
8. **Features only remove calls.** Default: load, list, disasm, decompile.
   `verify` (emulator and solver) sits behind a feature. No feature changes a
   result.
9. **An out-of-tree consumer test.** A small crate outside the workspace
   (`examples/sdk-consumer/`, its own `Cargo.toml`, path dependency in CI)
   uses only the public API. A change that compiles inside the workspace but
   breaks a downstream user then fails CI.

### Not decided here

Async APIs, and whether the SDK should offer an opt-in out-of-process mode
(the same API backed by a child `fission_cli`) to recover crash isolation.

## Alternatives

- **Status quo: CLI only.** Zero new liability. Rust callers keep paying a
  process per call and parse JSON by hand. This remains the fallback if the
  public-API check proves too costly to keep green.
- **Stable 1.x SDK from the start.** Rejected for now: a deprecation-policy
  promise with no known user.
- **Extract `embed` first.** Deferred, not rejected (decision 4).
- **Publish the internal crates to crates.io.** Rejected for the reason ADR 0001
  gives: every decompiler PR would become a semver event.
- **MCP or JSON-RPC as the library surface.** `fission_cli mcp` already serves
  agents over a process boundary. It does not remove the process or the JSON
  for a Rust caller, so it answers a different need.

## Consequences

- ADR 0001 gets an update: the CLI stays the primary and only stable surface;
  `fission-sdk` exists as an experimental 0.x crate.
- New CI work, landing with the crate: public-API listing,
  `cargo-semver-checks`, the out-of-tree consumer build.
- A CLI JSON change also touches the SDK's types or its `raw` documentation.
  The existing JSON contract tests cover the payloads the SDK returns.
- Implementation order: (1) the `fission-sdk` crate with `Program::load`,
  `functions`, `decompile` and the error enum; (2) the public-API listing and
  the consumer crate in CI; (3) `info`, `disasm`, `verify`; (4) typed
  payloads as `fission-analysis-protocol` grows.
