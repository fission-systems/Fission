# fission-analysis-protocol

The result shapes that `fission_cli` prints as JSON, as plain `serde` types.
The crate has no loader, decompiler or filesystem dependency, so a producer
and a consumer can share a shape without linking analysis code.

## What it owns

| Shape | Printed by |
|---|---|
| `FunctionsResponse`, `FnEntry` | `list --json` |
| `CallGraphResponse`, `CallGraphNode`, `CallGraphEdge` | `callgraph --json` |
| `DisasmResponse`, `DisasmRow` | `disasm --json` |
| `IndirectTargetsView` and its parts (`IndirectSite`, `StaticCandidate`, `ObservedCandidate`, `Observation`, `ExcludedEvidence`, `EvidenceImport`, ...), schema id `INDIRECT_TARGETS_SCHEMA` | `evidence explain --json` |

The JSON schemas for the `list`, `callgraph` and `disasm` payloads are
`docs/schemas/cli-{list,callgraph,disasm}-data.v1.schema.json`. A change to a
shape here is a change to the CLI contract and must keep those schemas and
`docs/CLI.md` in step.

## Who uses it

`fission-cli` (the `list`, `callgraph`, `disasm` and `evidence` commands),
`fission-decompiler` (disassembly rows) and `fission-analysis-kernel` (the
indirect-targets view).

## Testing

```bash
cargo nextest run -p fission-analysis-protocol
```

The unit tests in `src/lib.rs` round-trip each shape through JSON and check
that older payloads without the newer optional fields still deserialize.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-analysis-protocol`, `cargo check` |
| L1 | unit round-trip tests in `src/lib.rs` |
| L2 | none yet: the crate is data types only |
| L3 | not applicable: no parsing of untrusted input beyond `serde_json`, no `unsafe` |
| L4 | `fission-cli`'s JSON-contract tests (`crates/fission-cli/tests/json_contracts/`) run the commands that print these shapes |
