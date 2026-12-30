# fission-script

Embedded [**Rhai**](https://rhai.rs/) scripting over **read-only** loaded-binary inventory and static relations. Scripts receive a `binary` object (path, format, image base, functions, imports, exports, sections, strings) and call `emit(map)` to append structured findings. Optional static relations expose callers, callees, call sites, and xrefs from the canonical `fission-static` index. Evaluation uses sandbox-style Rhai limits (operations, string size, expression depth) plus wall-clock and finding/output caps.

## Phase scope

- **In:** crate API (`check_script`, `run_script`), `ScriptLimits`, JSON result schema (`ScriptRunResult`), CLI `fission_cli script check|run`, Balanced function discovery via `prepare_binary_for_script`.
- **Opt-in static relations:** set `ScriptOptions::static_relations` or pass `script run --relations` to build the disassembly-backed `XrefIndex` and its `CallGraph` once. Scripts can query `binary.callers(address)`, `callees`, `tail_callers`, `tail_callees`, `call_sites_to`, `xrefs_to`, and `xrefs_from`. Addresses are integers; `addr("0x...")` converts addresses from the binary inventory. Xref rows preserve the CLI JSON record shape.
- **Deferred:** PyO3 / bundled Python, `fission-python-bridge`, decomp debug bundles, NIR/HIR in scripts, filesystem/network/process permissions, TOML capability manifests (design hooks reserved).

## CLI

```bash
fission_cli script check --script examples/list_imports.rhai
fission_cli script run /path/to/binary --script examples/list_imports.rhai --json
fission_cli script run /path/to/binary --script callers.rhai --relations --json
```

## Security model (P0)

Deny-by-default host surface: no file, process, or environment bindings are registered on the Rhai engine beyond `binary` and `emit`.

## Testing

```bash
cargo nextest run -p fission-script
cargo nextest run -p fission-script --features emulator   # the live-machine half
```

Unit tests sit beside the code in `src/`. `tests/integration/` is one test
binary (`main.rs`) with a module per concern:

- `address_helpers`: addresses cross between the static views, which write
  them as `"0x401000"` strings, and the machine, which takes integers;
- `machine_script`: a script driving a live machine (breakpoints, stepping,
  watchpoints, registers, memory); built only with the `emulator` feature,
  which CI runs as an optional-feature suite.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-script` with and without `--features emulator`, `cargo check` |
| L1 | unit tests in `src/`; `tests/integration/` |
| L2 | none yet (scripts run under operation, size and wall-clock limits) |
| L3 | scripts are untrusted input to the Rhai engine; the limits above bound them; no fuzz target, no `unsafe` |
| L4 | `fission_cli script check` / `script run` through the CLI |
