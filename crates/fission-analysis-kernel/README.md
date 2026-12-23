# fission-analysis-kernel

Orchestration over the analysis engines ([ADR 0020](../../docs/adr/0020-unified-evidence-contracts.md),
issue #1368). The kernel owns no analysis. It turns what one engine reports
into `fission-evidence` contracts and joins them with what another engine
knows.

Everything here is opt-in: ordinary decompilation reads no evidence, and
nothing here changes or prunes what the decompiler recovers.

## What it owns

| Module | Does |
|---|---|
| `record` (feature `emulator`) | watches an emulator run and writes a runtime trace (`IndirectRecorder`) |
| `import` | validates a trace against a binary and adds its claims to a ledger (`import_trace`, `ImportReport`) |
| `view` | a function's indirect calls and jumps with every candidate target and its provenance (`indirect_targets_view`, the `evidence explain` payload) |
| `store` | the evidence ledger on disk: one JSON file replaced atomically, read-modify-write under an exclusive sidecar lock |
| `image` | a loaded binary seen as one image of the evidence contracts (`ImageView`) |

Errors are `KernelError`. The view's JSON shape lives in
`fission-analysis-protocol` (`IndirectTargetsView`).

## Who uses it

`fission-cli`'s `evidence` commands (`evidence import`, `evidence explain`).

## Testing

```bash
cargo nextest run -p fission-analysis-kernel
```

`tests/integration.rs` is the first runtime-to-static slice: a
repository-owned guest (`indirect_dispatch`, in `fission-emulator`'s test
data) runs only inside Fission's emulator, its trace is imported, and the view
must show the observed target while keeping the other feasible one. It also
checks that a second run adds evidence without changing the first and that
concurrent ledger updates keep both imports. The dev-dependencies enable the
`emulator` feature for these tests.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-analysis-kernel --all-features`, `cargo check` |
| L1 | `tests/integration.rs` (emulator-executed guest, import, view, ledger atomicity) |
| L2 | none yet |
| L3 | trace import reads untrusted JSON; no fuzz target yet, no `unsafe` |
| L4 | `fission_cli evidence import` / `evidence explain` through the CLI |
