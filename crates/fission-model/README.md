# fission-model

Bounded, non-executing analysis of AI model files. Nothing from a file is
executed, rendered or opened as a path. Of the Fission crates its library depends
only on `fission-util` (SHA-256, to keep sets of names at a fixed size). Design:
[model file analysis](../../docs/superpowers/specs/2026-12-30-model-file-analysis-design.md).

## What it owns

| Module | What | Public entry points |
|---|---|---|
| (crate root) | the report of one file: what it is taken to be, its analysis, and every other way of reading it | `analyze`, `analyze_file`, `AnalyzeError` |
| `detect` | which model format bytes claim to be: GGUF, safetensors, pickle, legacy `torch.save`, ONNX | `ModelFormat`, `sniff`, `sniff_source` |
| `source` | reading a regular file or a slice by range, never mapping it | `Source`, `FileSource` |
| `pickle` | the opcodes of protocols 0 to 5 and a walk that keeps only the stack depth, the marks and where the frame ends | (crate) |
| `onnx` | the ONNX signature | (crate) |
| `gguf` | GGUF 2 and 3: metadata, the tensor table and its layout, and a lexer for chat templates | (crate) |
| `safetensors` | the JSON header and the ranges its tensors claim | (crate) |
| `names` | finding a name used twice without keeping the names | (crate) |
| `wrapper` | the archive and compression formats a model can come in, and the ZIP end record | (crate) |
| `sanitize` | escaping of text that came from a file | `sanitize::escape`, `sanitize::escape_clipped` |
| `report` | the report types, finding order and truncation | `Report`, `Finding`, `Options`, ... |
| `limits` | the bounds on what a file can make the analysis read, keep or print | `limits::*` |

A signature decides only that a file is *claimed*. A claimed file is not to be
loaded as a program, however broken it is. The signature says nothing about
whether the file is well formed or safe.

`analyze` reports GGUF and safetensors files. Pickle, legacy `torch.save`,
ONNX, ZIP, gzip, zlib, xz, bzip2 and tar input is named, with incomplete
coverage: it is not analyzed yet. A file that can also be read as a pickle
which imports something by name or calls something, or reads across the end of a
frame (`polyglot-pickle`), or as a ZIP archive (`polyglot-zip`), has that
finding and incomplete coverage. A pickle or legacy `torch.save` file with such
a read has `pickle-frame-straddle`. Every verdict is `unknown`.

```bash
cargo run -p fission-model --example inspect -- <file>   # the report as JSON
```

## Who uses it

`fission-loader` asks for the signature, and refuses to load a claimed file as a
program. `fission_cli model` prints the report, `fission_cli info` its summary,
and the MCP server offers `model`.

## Verification (ADR 0029)

| Level | What | Command |
|---|---|---|
| L0 | format, lint, build | `cargo fmt -p fission-model --check`, `cargo clippy -p fission-model --all-targets --no-deps`, `cargo check -p fission-model` |
| L1 | unit tests beside the code (the pickle stack effects are those of CPython's unpickler; the GGUF and safetensors analyzers are tested there on synthetic files, being private to the crate); `tests/integration.rs` for reading, `analyze` and the report shape, `tests/regression.rs` for the signatures, `tests/invariants.rs` for determinism, bounds and damaged headers, with a ceiling on what one of those may allocate | `cargo nextest run -p fission-model` |
| L2 | throughput of escaping, of the signatures and of `analyze` at several sizes | `cargo bench --profile quick-release -p fission-model --bench throughput` |
| L3 | cargo-fuzz targets for the signatures and for the whole analysis; run nightly by `.github/workflows/fuzz.yml` | `cargo +nightly fuzz run fuzz_model_analyze` (also `fuzz_model_sniff`) from this directory |
| L4 | what a user sees: `model`, `info`, the MCP tool, the JSON schema and the program commands that refuse a model file, end to end | `cargo nextest run -p fission-cli -E 'test(/model/)'` |
