# fission-signatures

Loaders, parsers, providers and matchers for function-identity and
signature facts: byte-pattern signatures, FLIRT `.sig` files, FunctionDB
tables, Ghidra function-start patterns, Windows API types and constants,
DLL ordinals and Go runtime API snapshots. The crate owns the code only; the
data is resolved at run time through `fission_core::resources::ResourceProvider`
and `fission_core::PATHS` (ADR 0022). Do not add data corpora under `data/`
(see `data/README.md`).

## API

Re-exported from `src/lib.rs`:

- `SignatureDatabase`, `IdentifyResult`, `FunctionSignature`, `PatternByte`
  and the shared `SIGNATURE_DB`: byte-pattern signatures and their matcher.
- `relation`: `CallGraphView`, `RelationValidation`, `validate_relation`,
  which check a match against its call-graph neighbours.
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

Binaries in `src/bin/`: `repack_signatures` (re-pack embedded
tables; `zstd`, `go-merge`, `pack-text`, `ordinals-extract`, `pack-ordinals`, `pack-exports`, `pack-golang`, `wdk-extract`, `enum-groups`, `gdt-enums`, `gdt-structs`, `gdt-signatures`, `phnt-structs`, `merge-struct-widths`, `pack-structures`) and `export_win_api`. `pack-structures` errors on a missing
`win32/structures.json` base (it exists only inside the shipped pack) unless
`--allow-missing-base` is passed. Note: the shipped GDT signature packs do not
currently reproduce from the restored `gdt-signatures` extractor (their exact
producer is unrecorded; see #2631 and #2643).

Used by `fission-cli`, `fission-decompiler`, `fission-loader`,
`fission-midend-normalize`, `fission-pcode` and `fission-static`.

## Testing

```bash
cargo nextest run -p fission-signatures
cargo nextest run -p fission-signatures --test roundtrip --run-ignored only
cargo bench --profile quick-release -p fission-signatures
```

Almost every test is a `#[cfg(test)]` module beside the code in `src/`.
`tests/roundtrip.rs` checks that every embedded `.fpk` pack can be
regenerated from its own records.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-signatures`, `cargo check` |
| L1 | unit tests in `src/`; `tests/roundtrip.rs` |
| L2 | `benches/` (signature parsing and matching, relation validation, Ghidra patterns; synthetic data, counting allocator) |
| L3 | no fuzz target yet; the `unsafe` is the `.fpk` memory map and the `ApiTypeDatabase` lookup cache |
| L4 | through its callers: signature naming in `fission_cli`, FreshBench |
