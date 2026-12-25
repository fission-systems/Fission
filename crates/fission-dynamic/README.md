# `fission-dynamic`

Dynamic analysis / interactive runtime / unpacker engine for Fission.

This crate is the portable half of debugging: traits, types, capability reports,
`DebugSession`, the timeline, and the emulator and GDB remote backends. Debugging
a live process on this host (`ptrace`, Mach, Win32) and rr are in
[`fission-debug-native`](../fission-debug-native)
([ADR 0041](../../docs/adr/0041-native-debugger-provider.md)). This crate has no
OS dependency and forbids `unsafe` outside tests.

## Smoke API (always built)

- **`runtime_status()`** — compile-time feature flags + host OS (`std::env::consts::OS`). See crate-level docs in [`src/lib.rs`](src/lib.rs).

```bash
cargo run -p fission-dynamic --example runtime_status --no-default-features
cargo test -p fission-dynamic --no-default-features
```

## Feature builds

| Feature | Notes |
|---------|--------|
| `interactive_runtime` | Runtime event bus, app context and `debug::DebugSession`. Adds no OS dependency. |

## Memory Read Semantics and Sparse Coverage

Unread or short-transferred memory bytes are never represented as observed `0x00` bytes.

| Contract | API Surface | Typical Consumers | Behavior on Short / Unreadable Bytes |
|---|---|---|---|
| **Exact read** | `MemoryManager::{read, read_exact, read_u8, read_u16, read_u32, read_u64}`, `ExecutionBackend::read_memory` | PE/ELF headers, import/export tables, stack slots, breakpoints, register-width scalar reads | Fails with `MemoryError::ShortRead` (or backend error); never returns zero-padded tails |
| **Explicit partial read** | `MemoryManager::{read_partial, read_into}`, `ExecutionBackend::read_memory_partial` | Page-edge string scans and probing near segment boundaries | Returns only transferred prefix bytes (`0..=requested`) plus `trailing_gap: Option<MemoryGap>` |
| **Sparse acquisition** | `MemoryManager::read_sparse`, `ExecutionBackend::read_memory_sparse` | Module/region dumps, sparse forensic snapshots, pattern scans | Emits ordered `MemorySegment::Observed` (preserving genuine zeros) and `MemorySegment::Gap` (`unmapped`, `denied`, `partial`, `process_exited`, `budget`, `read_error`) |

A `SparseMemoryCapture` can only be built through the fallible `SparseMemoryCapture::from_segments`, which checks in every build profile that the segments are an exact partition of `[start, start + requested_len)`: non-empty, in address order, each starting where the previous one ended, inside the requested range, with no `u64` overflow, and covering it to the end. Duplicates, overlaps, holes, out-of-order or out-of-range segments and short covers are rejected with `SparseCaptureError` (surfaced by `read_sparse` as `MemoryError::InvalidSparseCapture`). Fields are private, so `coverage()` (`requested_bytes`, `observed_bytes`, `missing_bytes`, `observed_runs`, `gap_count`, `complete`) always satisfies `observed_bytes + missing_bytes == requested_bytes`, and `complete` means every requested address was observed exactly once. `read_exact_slice` fails if any requested byte lies inside a gap, and allocates at most the observed byte count, never the span a gap describes. `PartialRead` likewise exposes its prefix and `trailing_gap()` through accessors only.

## Testing

```bash
cargo nextest run -p fission-dynamic                                  # portable layer
cargo nextest run -p fission-dynamic --features interactive_runtime   # what CI runs
```

Unit tests that need private items stay beside the code in `src/`. The
`tests/` directory holds two binaries:

| Binary | Holds | Why it is its own binary |
|---|---|---|
| `integration` (`tests/integration/main.rs`) | one module per former test file: the static/dynamic `dependency_boundary` (canonical decompiler crates never reach this crate, read from the manifests), emulator capabilities, emulator and Windows-PE debug sessions, the event bus, forensic memory evidence, live acquisition epochs. All but `dependency_boundary` need `interactive_runtime`. | the shared binary |
| `invariants` (`tests/invariants.rs`) | provenance is built as spans, never one record per output byte, measured as the peak heap of one PE reconstruction | installs a counting global allocator, which would apply to every test in a shared binary |

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-dynamic` (with and without `--features interactive_runtime`), `cargo check` |
| L1 | unit tests in `src/`, `tests/integration/`, `tests/invariants.rs`; the `runtime_status` example |
| L2 | `benches/` (runtime status serialization, Sleigh decoding, session JSON; counting allocator) |
| L3 | no fuzz target; no `unsafe` (`forbid(unsafe_code)` outside tests) |
| L4 | through its callers: `fission-cli`'s `debug` command tests, and `fission-debug-native`'s tests against real processes |
