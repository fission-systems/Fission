# fission-signatures

Loaders, parsers, providers and matchers for function-identity and
signature facts: Ghidra Function ID (FID) databases, byte-pattern
signatures, Ghidra function-start patterns, Windows API types and constants,
DLL ordinals and Go runtime API snapshots. The crate owns the code only; the
data is resolved at run time through `fission_core::resources::ResourceProvider`
and `fission_core::PATHS` (ADR 0022). Do not add data corpora under `data/`
(see `data/README.md`).

## API

Re-exported from `src/lib.rs`:

- `SignatureDatabase`, `IdentifyResult`, `FunctionSignature`, `PatternByte`
  and the shared `SIGNATURE_DB`: byte-pattern signatures and their matcher.
- `relation`: `CallGraphView`, `RelationValidation`, `validate_relation`,
  which check a match against its call-graph neighbours the way Ghidra's FID
  relation matching does.
- `fid` (`FidDatabase`, `FidDatabaseSet`) and `fidbf` (`parse_fidbf`,
  `parse_all_fidbf_for_arch`, `discover_fidbf_paths`, `FidbfDatabase`,
  `FidbfMatch`, ...): Ghidra `.fidbf` parsing and FID matching;
  `fidbf::fpk_store::LazyFidDatabase` answers the same queries from the
  packed `.fpk` tables.
- `fpk`: `FpkReader`, the reader for `.fpk`, a sparse index over
  independently compressed blocks so that a lookup touches one block.
- `api_types` (`ApiTypeDatabase`, `ApiSignature`, `ParamInfo`, variadic and
  format-string helpers), `provider` (`SignatureResourceProvider`,
  `SIGNATURE_RESOURCES`), `win_types`, `win_constants` (`WIN_CONSTANTS_DB`)
  and `import_flat::symbol_for_win_api_database_lookup`: Windows API facts.
- `ghidra_patterns` (`GhidraFuncPattern`, `load_ghidra_patterns`),
  `ordinals` (`OrdinalDatabase`), `golang_typeinfo`.
- `regen` (`enum_groups`, `exports`, `gdt`, `golang`, `ordinals`, `phnt`, `py_json`, `struct_layout`, `struct_merge`, `structures`, `text_pack`, `wdk`): regenerating the packed
  resources from their source inputs, behind the `repack_signatures` binary.
- `prelude`: the common imports.

Binaries in `src/bin/`: `pack_fid` (`.fidbf` to `.fpk`, decoding every
table back before it is written), `repack_signatures` (re-pack embedded
tables; `zstd`, `go-merge`, `pack-text`, `ordinals-extract`, `pack-ordinals`, `pack-exports`, `pack-golang`, `wdk-extract`, `enum-groups`, `gdt-enums`, `gdt-structs`, `gdt-signatures`, `phnt-structs`, `merge-struct-widths`, `pack-structures`) and `export_win_api`. `pack-structures` errors on a missing
`win32/structures.json` base (it exists only inside the shipped pack) unless
`--allow-missing-base` is passed.

Used by `fission-cli`, `fission-decompiler`, `fission-loader`,
`fission-midend-normalize`, `fission-pcode`, `fission-quotient` and
`fission-static`.

## Testing

```bash
cargo nextest run -p fission-signatures
cargo nextest run -p fission-signatures --test roundtrip --run-ignored only
cargo bench --profile quick-release -p fission-signatures
cargo run -p fission-signatures --example fid_redundancy
```

Almost every test is a `#[cfg(test)]` module beside the code in `src/`.
`tests/roundtrip.rs` checks that the packed `.fpk` tables answer exactly
what the `.fidbf` they were built from answers, sampled across four
databases. It is `#[ignore]`d: it needs the gitignored source databases in
`utils/source/fid/`, and it fails rather than skips when they are absent.

`examples/fid_redundancy.rs` measures how much content the installed FID
packs share; it needs the FID resources (`scripts/install-resources.sh fid`).

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-signatures`, `cargo check` |
| L1 | unit tests in `src/`; `tests/roundtrip.rs` (opt-in, needs the source FID databases) |
| L2 | `benches/` (signature parsing and matching, relation validation, Ghidra patterns, FID hash lookups; synthetic data, counting allocator) |
| L3 | no fuzz target yet; the `unsafe` is the `.fpk` memory map and the `ApiTypeDatabase` lookup cache |
| L4 | through its callers: FID and signature naming in `fission_cli`, FreshBench |
