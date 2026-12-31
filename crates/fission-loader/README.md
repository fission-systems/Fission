# fission-loader

Binary format detection, parsing and loader facts. It reads an executable,
object, archive or container, decides what it is, maps its memory, resolves
relocations and symbols, recovers debug and identity evidence, and returns
the canonical `LoadedBinary` that every later stage reads. A corrupt or
unsupported input is refused with a typed error, not guessed at. Parsers are
safe Rust (`#![forbid(unsafe_code)]`) over bounds-checked readers; nothing
binds a native tool. Program-wide typed facts belong to `fission-analysis-db`
(ADR 0010), not here. Rules for working in this crate: [`AGENTS.md`](AGENTS.md).

## API

- `LoadedBinary::from_file`, `from_bytes`, `from_bytes_with_language`,
  `from_bytes_with_options` and `from_bytes_dynamic` load an image;
  `LoadedBinary` carries sections, symbols, imports and exports, relocations
  (`RelocationsDb`), inferred types and the load spec. Cloning a
  `LoadedBinary` shares every backing allocation in constant time;
  replacing a handle or mutating via `Arc::make_mut` preserves copy-on-write
  isolation. The guarantee applies to cloning, not initial loading or
  mutation of shared data.
- `loader::pipeline::LoaderPipeline` owns detection and routing:
  `detect`, `route` (an executable format, a container, a known unsupported
  family, or a model file) and `load_with_options` (`LoadOptions`: an
  `ExplicitLanguage` for formats whose bytes name no processor, and library
  directories for PE ordinal imports).
- Model files are never loaded as programs. `fission-model` owns their formats;
  `route` asks it before any other check and gives way only to a program format
  with a verified magic or record syntax (or a COFF object that starts like a
  safetensors header). A load fails with `FissionError::InputIsModel`;
  `model_format_of_file` and `reject_model_file` give the same answer for a
  path without reading the whole file.
- Format loaders under `loader/`: `pe/`, `elf/`, `macho/`, `coff/`, and
  `formats/` (TE, MZ/NE, Intel HEX and Motorola S-record, a.out, OMF, DEX,
  Java class, WebAssembly, UF2 and raw images). `containers/` lists and extracts
  members of `ar` archives, ZIP, gzip, XZ, 7z, CAB, compound files and
  WebAssembly components; `packers/` detects packers and unpacks UPX.
- Debug information: `loader/dwarf/` (types, functions, lines, external
  split debug files) and `loader/pdb_sidecar.rs` (PDB types and symbols).
  `loader/analyzers/` adds C++ RTTI, Go pclntab and Rust vtable facts after
  the load.
- `detect` (re-exported from `detector`): section, import, string,
  entry-point and symbol checks; `analyze_binary_identity` returns an
  evidence-backed `BinaryIdentityReport` under `IdentityScanLimits`.

Used by `fission-cli`, `fission-decompiler`, `fission-static`,
`fission-sleigh`, `fission-pcode`, `fission-midend-core`, `fission-cspec`,
`fission-emulator`, `fission-dynamic`, `fission-dir`, `fission-analysis-db`,
`fission-analysis-kernel`, `fission-project`, `fission-script`,
`fission-causal`, `fission-fuzz` and `fission-wasm`.

## Testing

```bash
cargo nextest run -p fission-loader
cargo check -p fission-decompiler && cargo check -p fission-cli
cargo bench --profile quick-release -p fission-loader
```

- Most tests are `#[cfg(test)]` modules beside the code in `src/`.
- `tests/integration/` is one binary (`main.rs`) with a module per concern
  (containers, relocations, PLT stubs, identity, detector evidence, ...);
  `every_file_is_a_module` fails when a file there is not declared in
  `main.rs`.
- `tests/boundary/` is a binary of its own: the ELF, Mach-O and PE/TE
  malformed-header sweeps. `mutation.rs` overwrites header fields of real
  fixtures with hostile values and requires no panic, no hang and no
  allocation far beyond the input; it installs a counting global allocator
  and a panic hook, so these tests do not share a binary with others.
- `fixtures/` holds the compiled images (ELF, PE with PDB, Mach-O, COFF and
  ELF objects, `ar` archives) at its top level, with the sources and build
  lines beside them. Other crates read these files too: `fission-cli` (CLI
  and JSON contract tests, `scripts/ci/check_contract_schemas.py`),
  `fission-static`, `fission-decompiler`, `fission-emulator`, `fission-dir`,
  `fission-pcode` (a comment names the source), the `fission-wasm` Node
  smoke test and the web studio sample
  (`.github/workflows/studio-pages.yml`), and the fuzz workflow, which seeds
  its corpus from the top-level files.
- `fixtures/<format>/` holds per-format inputs for the integration tests
  (containers, UPX, DEX, Java, OMF, COFF, Android, PLT, ...), each with a
  README on how it was made. `fission-analysis-db` (packing fact test) and
  `fission-cli` (archive member and UPX CLI tests) read some of them too.

`examples/profile_loader_fixture.rs` times two loads of a binary given on
the command line. `fuzz/` is a cargo-fuzz workspace (`fuzz_any_format`,
`fuzz_elf_parser`, `fuzz_pe_parser`, `fuzz_macho_parser`,
`fuzz_coff_object`), run by `.github/workflows/fuzz.yml`.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-loader`, `cargo check` (and `cargo check -p fission-decompiler -p fission-cli`) |
| L1 | unit tests in `src/`; `tests/integration/`; `tests/boundary/` |
| L2 | `benches/` (format routing, a synthetic ELF load, the byte reader, string scanning, demangling and detection on synthetic inputs, counting allocator) |
| L3 | `#![forbid(unsafe_code)]`; cargo-fuzz targets in `fuzz/` (scheduled); the deterministic mutation sweeps in `tests/boundary/` |
| L4 | through its callers: `fission_cli` loads and decompilation, `fission_cli verify`, FreshBench |
