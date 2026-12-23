# fission-evidence

Contracts for evidence that crosses analysis layers
([ADR 0020](../../docs/adr/0020-unified-evidence-contracts.md)). Static
analysis, the decompiler, the emulator and the solver each know things about
a binary; this crate says how such a thing is named, so that it can move
between them without being attributed to the wrong code.

It holds contracts and their validation only. It reads no binary, runs no
analysis and persists nothing: producers and consumers own that.

## What it owns

| Module | Names |
|---|---|
| `identity` | which image, under which decode specification (`ImageIdentity`, `SpecContext`) |
| `location` | where in that image and which version of its bytes (`CodeLocation`, `CodeVersion`, `DecodeContext`, `FunctionKey`) |
| `runtime` | where in a running process, and how that maps back to an image, or does not for modified and anonymous code |
| `evidence` | who claims what, within which scope, from which inputs |
| `ledger` | the append-only, content-addressed collection of claims |
| `trace` | the artifact a run reports before anything is attributed |
| `digest` | content digests (`ContentDigest`) the contracts are keyed by |

The crate is a leaf: its only workspace dependency is `fission-util`, so
every engine can depend on it without depending on another engine.

## Who uses it

`fission-analysis-kernel` (import and views), `fission-dynamic` (runtime
traces) and `fission-cli` (`evidence` commands).

## Testing

```bash
cargo nextest run -p fission-evidence
```

Unit tests sit beside each module. `tests/integration/` is one test binary
(`main.rs`) with a module per concern, over a two-image world built from
literal bytes in `tests/common/mod.rs` (no file, loader or clock):

- `leaf`: the crate depends on no crate that could depend on an engine;
- `ledger`: claims are content-addressed, additive and scoped;
- `runtime_attribution`: ASLR, remapping and modified code are attributed
  correctly or not at all.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-evidence`, `cargo check` |
| L1 | unit tests in `src/`; `tests/integration/` (ADR 0020 fixtures and the leaf check) |
| L2 | none yet |
| L3 | trace and ledger validation reads untrusted JSON; no fuzz target yet, no `unsafe` |
| L4 | `fission_cli evidence import` / `evidence explain` through `fission-analysis-kernel` |
