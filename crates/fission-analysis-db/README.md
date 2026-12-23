# fission-analysis-db

Typed, immutable program metadata shared by Fission's analysis layers
([ADR 0010](../../docs/adr/0010-typed-program-metadata-substrate.md)).
`fission-loader` owns format parsing; this crate turns the loader's raw facts
into a deterministic snapshot with canonical table IDs, explicit provenance
and checked cross-table references. It contains no binary parser and no NIR
pass. Downstream code reads it; it does not keep parallel fact maps of its
own. Rules for changing it: [`AGENTS.md`](AGENTS.md).

## What it owns

- **`ProgramSnapshot`** (`src/snapshot.rs`): the published, read-only
  snapshot (schema `PROGRAM_SNAPSHOT_SCHEMA`), its partial form, publication
  outcomes and typed deltas.
- **Row tables and identity** (`src/records.rs`, `src/identity.rs`):
  functions, memory blocks, symbols and relocations with canonical IDs
  (`FunctionId`, `MemoryBlockId`, `SymbolId`, `RelocationId`), the constant-pool
  table of Java class and DEX files (`ConstantPoolRecord`, keyed by
  `(space, token)`, read-only: no delta edits it; ADR 0030), provenance,
  content digests and an address-interval index. A row ID is the row's
  canonical index and is scoped to one snapshot; facts that must survive
  republication are keyed by the row's natural key.
- **`ProgramSnapshotBuilder`** (`src/builder.rs`): staging IDs that are never
  reused, deltas, and `canonicalize`, which maps staging IDs to canonical
  indices and reports references to removed rows as dangling.
- **Loader facts** (`src/loader_facts.rs`): the snapshot tables built from a
  loaded binary.
- **Publication checks**: integrity reports (`src/integrity.rs`) and
  row-level quarantine (`src/quarantine.rs`), so one malformed row costs that
  row and its dependents, not the snapshot.
- **Invalidation** (`src/invalidation.rs`): query dependency tokens,
  negative-dependency invalidation and pinned results for incremental
  analysis.

## Who uses it

`fission-decompiler`, `fission-static`, `fission-analysis-kernel` and
`fission-cli` (`inventory program-metadata`, the integrity report).

## Testing

```bash
cargo nextest run -p fission-analysis-db
cargo run --release -p fission-analysis-db --example snapshot_publish_bench
```

Unit tests are in `src/tests.rs`. `tests/integration/` is one test binary
(`main.rs`) with a module per concern:

- `snapshot_identity`: a removed row's ID is never rebound across deltas;
- `snapshot_quarantine`: a malformed row costs that row and the rows that
  depend on it;
- `incremental_invalidation`: incremental invalidation checked differentially
  against an independent full-scan recomputation;
- `packing_fact`: the packing fact reaches the snapshot for packed, unpacked
  and plain inputs (the fixtures are `fission-loader`'s, read only).

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-analysis-db`, `cargo check` |
| L1 | `src/tests.rs`; `tests/integration/` (identity, quarantine, differential invalidation, packing) |
| L2 | `examples/snapshot_publish_bench.rs`, a machine-local publication and query benchmark |
| L3 | input is the loader's facts, not raw bytes; no fuzz target, no `unsafe` |
| L4 | `fission_cli inventory program-metadata` and every analysis that reads the snapshot |
