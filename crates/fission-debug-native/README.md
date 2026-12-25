# fission-debug-native

Live debuggers for the host the crate is built on, and rr replay on Linux
([ADR 0041](../../docs/adr/0041-native-debugger-provider.md)).

## What it owns

- `LinuxDebugger` (`ptrace`), `MacOSDebugger` (Mach task port) and
  `WindowsDebugger` (Win32 debug API), each a
  `fission_dynamic::debug::ExecutionBackend`. `PlatformDebugger` is the one for
  the host.
- The memory backends behind them (`PlatformMemoryImpl`).
- `rr`: record and replay through GDB/MI.
- The Windows-only analysis of a live process (PEB/TEB, SEH, loader tables,
  process dump, import reconstruction).

The portable half -- traits, types, capability reports, `DebugSession`, the
timeline, the emulator and GDB remote backends -- is
[`fission-dynamic`](../fission-dynamic). The items of `fission-dynamic` that
only this crate consumes (`debug::isa`, `debug::platform::{trap,
windows_layout, mach_layout}`) are not a stable API.

## Features

| Feature | Adds |
|---|---|
| `windows_native_debugger` | The live Win32 debugger. Without it a Windows build reports `build_feature_disabled`. `ptrace` and Mach are not gated. |

## Who uses it

`fission-cli`, and only `fission-cli`: it constructs the backend for
`fission_cli debug`. `crates/fission-dynamic/tests/integration/dependency_boundary.rs`
fails when another crate reaches this one.

## Verification (ADR 0029)

| Level | What | Command |
|---|---|---|
| L0 | format, lint, build | `cargo fmt --check`, `cargo clippy -p fission-debug-native --all-targets`, `cargo check -p fission-debug-native` |
| L1 | unit tests beside the code; `tests/integration/` for the public API; `tests/compatibility/` drives a live process on each host | `cargo nextest run -p fission-debug-native` (on Windows add `--features windows_native_debugger`) |
| L2 | throughput benchmark | `cargo bench --profile quick-release -p fission-debug-native --bench throughput` |
| L3 | `unsafe` FFI: every block carries a `// SAFETY:` argument. The bytes it parses (PE headers, export tables, SEH chains, thread states) are parsed by the safe functions in `fission_dynamic::debug::platform`, which are tested there | `cargo nextest run -p fission-dynamic --features interactive_runtime` |
| L4 | the CLI's debugger contract | `cargo nextest run -p fission-cli -E 'test(debug) \| binary(compatibility)'` |

On macOS the live tests need the debugger entitlement:
`scripts/macos/run-live-debugger-tests.sh`.
