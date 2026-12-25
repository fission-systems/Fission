# fission-cli

The product surface of Fission: the `fission_cli` command line and its JSON
contract. It parses a command, dispatches it to the crate that owns the
semantics (loader, static analysis, decompiler, emulator, debugger, ...)
and routes the output. It owns no decompiler semantics: a wrong result is
fixed in its owner, never in parsing or output code (`AGENTS.md`).

What each command does and the JSON it prints are documented in
[`docs/CLI.md`](../../docs/CLI.md); what the CLI does not expose, and why, in
[`docs/CLI_SURFACE_AUDIT.md`](../../docs/CLI_SURFACE_AUDIT.md). This file
covers the crate.

## Binaries

| Binary | Source | Role |
|---|---|---|
| `fission_cli` | `src/bin/fission_cli.rs` | The command line. The only binary in the release archives. |
| `fission_nir_worker` | `src/bin/fission_nir_worker.rs` | Subprocess the decompiler supervises to render NIR (`fission-decompiler`, `orchestration/worker.rs`); request on stdin, response on stdout. |
| `fission_preview_worker` | `src/bin/fission_preview_worker.rs` | The older preview worker, same protocol. |

## Library

`src/lib.rs` exposes the command implementation as the library
`fission_cli` (`cli::*`), so the binaries stay thin. Its one outside caller is
`fission-wasm`, which builds it with `default-features = false` and uses the
in-process workspace in `cli::oneshot::embed`. `telemetry` exists only with
the `sentry` feature.

## Features

| Feature | Default | What it turns on |
|---|---|---|
| `allocator-mimalloc` | yes | mimalloc as the global allocator of the binaries |
| `allocator-jemallocator` | no | jemalloc instead (used when mimalloc is off) |
| `debugger` | yes | `fission_cli debug`, through `fission-dynamic` (`interactive_runtime`), `fission-debug-native` (live processes) and the emulator-backed scripting host |
| `windows_native_debugger` | yes | the live Win32 debugger; compiles nothing outside Windows |
| `script` | yes | the `script` command's Rhai host (`fission-script`) |
| `fuzz` | yes | `fission_cli fuzz` (`fission-fuzz`); without it the subcommand says it is not compiled in |
| `sentry` | no | opt-in error reporting; nothing is sent unless `FISSION_SENTRY=1` and `SENTRY_DSN` are set ([`docs/TELEMETRY.md`](../../docs/TELEMETRY.md)) |

## Testing

```bash
cargo nextest run -p fission-cli
cargo test --doc -p fission-cli
cargo check -p fission-cli --no-default-features
```

Unit tests that need private items stay beside the code in `src/`. The
integration tests start the built `fission_cli` (`CARGO_BIN_EXE_fission_cli`)
and read what it prints:

- `tests/integration/main.rs` is one test binary with a module per former
  test file (`docs_command_drift_cli` compares the `docs/CLI.md` summary
  table with `--help`; `json_contract_cli` pins each command's JSON shape;
  the rest cover one command or contract each). `every_file_is_a_module`
  fails when a file in the directory is not declared.
- `tests/json_contracts/` holds the pinned JSON shapes `json_contract_cli`
  compares against (regenerate with `FISSION_UPDATE_JSON_CONTRACTS=1`, see
  the module's doc comment).
- `tests/compatibility.rs` is a binary of its own: the `debug` session from
  one command line on each backend the host offers (the emulator everywhere,
  `ptrace` on Linux x86-64, Win32 on Windows). The Windows CI jobs run it by
  name, `--test compatibility -E 'test(windows_native_)'`, and so build no
  other test binary there. It needs the `debugger` feature.

The binary fixtures the tests read belong to other crates (the emulator's,
the lifter's, the loader's, ...); this crate keeps no binary fixture of its own.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-cli` (and `--features sentry`), `cargo check`, `cargo check --no-default-features` |
| L1 | unit tests in `src/`, `tests/integration/`, `tests/compatibility.rs`, doctests |
| L2 | `benches/` (argument and address parsing, contract error classification, terminal escaping, build identity, one-shot JSON helpers; counting allocator) |
| L3 | no fuzz target of its own; untrusted input is parsed by the loader and lifter, which carry their own |
| L4 | CLI smoke (`info`, `list`, `disasm`, `decomp --addr`, `inventory`, `resources status`), `fission_cli verify` and the verify gate, FreshBench sweeps, the release smoke in `cd.yml` |
