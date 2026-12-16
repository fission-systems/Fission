# fission-core

The foundation every other Fission crate builds on: configuration, resource
path resolution, error types, logging, and the deterministic work budget and
cancellation that bound a decompile. It holds no analysis of its own.

## API

Everything is reachable from `src/lib.rs`; the main entry points:

- **Configuration.** `CONFIG` (`config::Config`, defaults plus
  `fission.toml` through `toml_config`, read by `toml_lite`, a TOML 1.0
  reader written from the specification), `LogConfig`, `LogLevel`,
  `WorkLimitOverrides`, and `config_store::write_file_atomically`.
- **Resources (ADR 0022).** `PATHS` (`path_config::PathConfig`) resolves
  every resource directory; `resource_roots` decides which bundle roots
  are searched (`--resource-root` through `set_cli_resource_bundle_root`,
  `FISSION_RESOURCE_ROOT`, per-kind overrides such as
  `FISSION_SLEIGH_SPEC_DIR`) before the copy compiled into the binary;
  `resource_fs` reads a resource path from disk, or from memory under a
  mounted root (how the wasm host serves the embedded specs);
  `resources::ResourceProvider` is the single entry point for resolved
  paths; `resource_manifest` carries the release identity of a binary and its
  bundle. Code must resolve paths through these, never spell a repository
  path (`scripts/test/check_resource_path_literals.sh`).
- **Language selection.** `architecture`: the Ghidra-style opinion /
  `.ldefs` contracts that pick a SLEIGH language and compiler for a binary.
- **Bounds on a decompile.** `work_budget` counts units of work per stage,
  never elapsed time, so where an attempt stops is the same on an idle and a
  loaded machine; `cancellation` (`CancellationToken`, scopes) carries
  wall-clock deadlines and explicit cancellation, which only supervision
  uses.
- **Shared types and helpers.** `FissionError` / `Result` (`errors`),
  `CallingConvention`, `models`, `common::FunctionInfo`, `constants` and
  `core_constants`, `evidence_policy` (numeric thresholds for identity and
  packed-binary evidence), `utils` (`parse_address`, `format_addr`,
  `sanitize_symbol_name`, ...), `logging` (the one tracing subscriber the CLI
  and the workers share, with a daily log file off wasm32).
- **`test_inputs`.** How a test treats an external tool it needs (z3,
  python3, ...) that may be absent: a failure where CI sets `REQUIRE_ENV`,
  a stated skip elsewhere, never a silent early return.

The crate forbids `unsafe` outside its tests and builds for `wasm32` (file
logging is left out there).

## Callers

17 workspace crates depend on it directly at the time of writing, from
`fission-loader`, `fission-sleigh` and the midend crates to `fission-cli`
and `fission-wasm`; most of the rest reach it through one of them.

## Testing

```bash
cargo nextest run -p fission-core
cargo test --doc -p fission-core
cargo bench --profile quick-release -p fission-core
```

All tests are unit tests beside the code in `src/` (`#[cfg(test)]`
modules); they reach private items, so they stay there (ADR 0029). There is
no `tests/` directory. After a resource-path change, also run
`fission_cli resources status` (`AGENTS.md`).

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-core`, `cargo check` (also for `wasm32` through `fission-wasm`) |
| L1 | unit tests in `src/`, doctests |
| L2 | `benches/` (configuration, resource paths, work budget, cancellation; counting allocator) |
| L3 | `#![forbid(unsafe_code)]` outside tests; no fuzz target (`toml_lite` parses only local configuration files) |
| L4 | through its callers: `fission_cli resources status`, the CLI's integration tests, the verify gate |
