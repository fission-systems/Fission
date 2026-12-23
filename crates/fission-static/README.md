# fission-static

Static analysis services and the decompiler-facing fact layer: cross-references,
call graphs, function discovery, no-return propagation, string analysis,
value-set analysis, and the `FactStore` the Rust-Sleigh decompile pipeline
reads. Canonical program metadata stays in `fission-analysis-db` (ADR 0010);
this crate reads it and adds no parallel fact maps. Facts come from CFG,
dominance, def-use and ABI-slot evidence, never from function names,
addresses or binary paths.

## API

Everything lives under `analysis`:

- `analysis::decomp`: `FactStore`, `FunctionFacts`, `NameFact`, `TypeFact`,
  `FactProvenance`, `ProgramPublicationDiagnostics`, and the fact `cache`.
- `xref_index`, `xrefs`, `string_xrefs`, `xref_coverage`: the cross-reference
  index (loader, relocation, disassembly and optional p-code layers) and its
  coverage.
- `callgraph`, `call_leads`: the call graph, and source-to-sink call leads
  with per-call-site argument provenance.
- `function_discovery`, `function_provenance`, `noreturn`: SLEIGH-runtime
  function discovery, evidence-backed classification, transitive no-return
  propagation.
- `control_flow_facts`: control-flow facts for the SLEIGH lift and CFG
  construction.
- `value_set`, `strings`, `patch`: value-set analysis and constant
  propagation, string extraction, binary patching.
- `external_symbol`, `prototype_hint` (observation only: a hint never changes
  decompiler semantics), `runtime_callback` (ELF `main` callback recovery).

`utils::patterns` holds the shared regular expressions, `prelude` the common
imports; `fission_core` is re-exported as `core`.

Used by `fission-decompiler` (the main consumer), `fission-cli`, `fission-dir`
and `fission-script`; `fission-sleigh` uses it in its tests.

## Testing

```bash
cargo nextest run -p fission-static
cargo check -p fission-decompiler   # main consumer
cargo bench --profile quick-release -p fission-static
```

- Most tests are `#[cfg(test)]` modules beside the code in `src/`.
- `tests/integration/` is one binary (`main.rs`) with a module per concern:
  the program fact join, VSA fact accumulation and SCC scheduling,
  per-function control-flow facts on a real image
  (`fact_coverage_fixtures`), and the in-house bench harness.
  `every_file_is_a_module` fails when a file there is not declared in
  `main.rs`.
- `fixtures/` holds `armv7m_thumb_leaf.elf`, a Cortex-M image with one leaf
  function and no `push` prologue. The FID decode-cache test in
  `src/analysis/decomp/facts/tests.rs` reads it (it returns early when no FID packs
  are installed), and so does a Thumb decode test in `fission-decompiler`
  (`src/pipeline/rust_sleigh/decode.rs`).
- `fixtures/x64_cfg_facts.elf` is assembled from `x64_cfg_facts.S` beside it
  (the build command is in the source). Its expected control-flow facts
  follow from the assembly alone; `tests/integration/fact_coverage_fixtures.rs`
  and fission-sleigh's `tests/integration/cfg_snapshot_fixture.rs` read it.
- The call-lead unit tests embed their own assembled snippets from
  `src/analysis/call_leads/testdata/` (`include_bytes!`), and some unit
  tests read fixtures that `fission-loader` owns.

`examples/facts_probe.rs` dumps `ControlFlowFacts` slices as JSON for the CFG
fact coverage benchmark. The bench's PE loading cases run only when
`FISSION_BENCH_PE_CORPUS` names a corpus directory.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-static`, `cargo check` (and `cargo check -p fission-decompiler`) |
| L1 | unit tests in `src/`; `tests/integration/` |
| L2 | `benches/` (static analysis hot paths on synthetic p-code, counting allocator; PE loading only with a corpus) |
| L3 | `#![forbid(unsafe_code)]` in the library; no fuzz target (binaries are parsed by `fission-loader`) |
| L4 | through its callers: `fission_cli` decompilation, `fission_cli verify`, FreshBench |
