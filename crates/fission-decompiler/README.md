# fission-decompiler

The decompilation orchestration layer over the canonical IR in
`fission-pcode`: engine modes and routing, worker dispatch, the Rust-Sleigh
decode/lift bridge, type-context assembly from static facts, and the NIR
pseudocode rendering entry points. It is not a semantic owner: decompiler
behavior is fixed in `fission-pcode`, the `fission-midend-*` crates or
`fission-sleigh`, never here (root `AGENTS.md`, rule 1). Rules and the module
map: [`AGENTS.md`](AGENTS.md).

## API

The crate re-exports the `fission_pcode` surface (IR types, `render_nir*`,
`render_mlil_preview*`, `midend`, `cfg`, ...) and the midend facades
`midend_core`, `midend_normalize` and `midend_structuring`; downstream crates
import IR types through `fission_decompiler::`. Its own modules:

| Module | Role |
|---|---|
| `orchestration` | engine modes (`NirEngineMode`), routing (`NirRoutingResolver`), failure taxonomy, worker requests and responses, `DecompileRequest` / `decompile_prebuilt_pcode` |
| `pipeline` | the Rust-Sleigh bridge (`decompile_with_rust_sleigh*`, `lift_function_pcode`, `RustSleighDecompileConfig`) and the backend adapter traits |
| `facts` | type-context assembly from `fission-static` facts, the `SingleFlightCache` that shares callee summaries between threads, name-keyed call parameter rules |
| `rendering` | NIR pseudocode generation and structuring recovery |
| `context` | `DecompContext`: one function's context over an immutable program snapshot |
| `fid` | Function ID: `FidIdentifier` matches decoded function bytes against FID databases; `fid::build::FidDatabaseBuilder` writes a database from object files and archives |
| `similarity` | fuzzy function similarity: feature extraction, `SimilarityCorpus`, `SimilarityIndex` |
| `disasm` | whole-function raw disassembly (`disassemble_function`) |
| `vm` | experimental VM handler semantic extraction and CFG-bytecode devirtualization slice (no CLI surface yet) |

`src/bin/export_call_param_rules.rs` writes the name-keyed call parameter
rules to JSON offline, one file per pointer width. The worker binaries `fission_preview_worker` and
`fission_nir_worker` are declared in `crates/fission-cli/Cargo.toml`.

Used by `fission-cli`, `fission-dir` and `fission-analysis-kernel`.

## Fixtures

`fixtures/` holds the crate's own inputs, each with the source and the script
that rebuilds it:

- `fid_library.a` and `fid_program_stripped.elf` (from `fid_library.c` and
  `fid_program.c`, `build_fid_fixtures.sh`): the FID build tests in
  `src/fid/build.rs`.
- `hoisted_switch_{x86_64,aarch64}.elf` and `refuted_switch_x86_64.elf`
  (from `hoisted_switch.c` and `refuted_switch.s`,
  `build_hoisted_switch_fixtures.sh`), and the big-endian ARM objects
  `armv4_be_switch.o` and `armv5_be_switch.o` (build lines in the header of
  `arm_switch.c`): the jump-table decode tests in
  `src/pipeline/rust_sleigh/decode.rs` and the listing test in
  `src/disasm.rs`.

Other readers: `fission-cli`'s `contract_data_schemas_cli`,
`signature_path_cli` and `verify_assurance_cli` tests,
`scripts/ci/check_contract_schemas.py` (the FID pair), and
`scripts/quality/c_type_quality.py` (`hoisted_switch_x86_64.elf`). Some unit
tests here read fixtures that `fission-loader`, `fission-emulator` and
`fission-static` own.

## Testing

```bash
cargo nextest run -p fission-decompiler
cargo check -p fission-pcode && cargo check -p fission-decompiler
cargo bench --profile quick-release -p fission-decompiler --bench decompiler_bench
```

- Most tests are `#[cfg(test)]` modules beside the code in `src/`.
- `tests/integration/` is one binary (`main.rs`) with a module per concern;
  `concurrency` drives `SingleFlightCache` through same-key storms, owner
  panics, eviction, cancellation and nested Rayon pools.
- `benches/decompiler_bench.rs` measures similarity features and search, the
  failure taxonomy and routing helpers, prebuilt p-code selection and the
  single-flight cache on synthetic inputs, with a counting allocator.
- `examples/fid_funnel.rs` and `examples/fid_precision.rs` measure FID on a
  binary given on the command line; `examples/fid_static_fixture/` builds a
  static test program for them.
- `fuzz/` is a cargo-fuzz workspace (`fuzz_decompile_raw`), run on a schedule
  by `.github/workflows/fuzz.yml`.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-decompiler`, `cargo check` (with `cargo check -p fission-pcode`) |
| L1 | unit tests in `src/`; `tests/integration/` |
| L2 | `benches/decompiler_bench.rs` (synthetic inputs, counting allocator) |
| L3 | `fuzz/` (`fuzz_decompile_raw`, scheduled); `unsafe` only in worker process supervision (`src/orchestration/worker.rs`) |
| L4 | through its callers: `fission_cli decomp`, `fission_cli verify`, FreshBench |
