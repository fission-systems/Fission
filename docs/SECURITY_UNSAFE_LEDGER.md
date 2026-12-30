# Production Unsafe Ledger

Generated for the Issue #1171 audit on `cranelift-*` `0.133.1`; Tier 1 updated
2026-12-02, when the emulator's Cranelift JIT was removed. The inventory,
tier table and gap count were re-measured on 2026-12-15 with the compiler
(section 1.1); the 237 baseline below it is the historical figure.

## 1. Production `unsafe` Inventory (Excluding `tests/`, `benches/`, `examples/`)

The Issue #1171 baseline scan recorded 237 `unsafe` blocks/items across non-test sources. On 2026-12-15 the compiler counts **161** (section 1.1), in three trust tiers:

| Tier | Primary Modules | Reachability | Ownership & Invariants |
|---|---|---|---|
| **Tier 1 (Untrusted Guest Bytes)** | `crates/fission-emulator` | Lifting and interpreting arbitrary analyzed binaries | **No `unsafe`.** The crate is `#![cfg_attr(not(test), forbid(unsafe_code))]`. Guest bytes are decoded by SLEIGH and executed by the p-code interpreter over `MachineState`; there is no compiled code, executable memory, or raw-pointer callback in a build without the opt-in `jit` feature (below the table). |
| **Tier 2 (Live Process)** | `crates/fission-debug-native/src/{macos/mach.rs, windows/**, linux/debugger.rs}` | Active debugging sessions | Native OS debugging APIs (`mach`, Win32 debug/memory APIs, `ptrace`). 104 sites counted: 100 under `windows/`, 4 in `linux/debugger.rs`; `macos/mach.rs` is not counted (section 1.1) |
| **Tier 3 (Host CLI / Internal Helpers)** | `crates/fission-cli/src/cli/{output.rs, interrupt.rs, oneshot/debug.rs, oneshot/debug/process_identity.rs, oneshot/rust_decomp/output.rs}` (17), `crates/fission-decompiler/src/orchestration/worker.rs` (14), `crates/fission-wasm/src/lib.rs` (11), `crates/fission-util/src/{dirs.rs, tempdir.rs}` (8), `crates/fission-signatures/src/{api_types.rs, fpk.rs}` (6), `crates/fission-mcp/src/lib.rs` (1) | Local terminal queries, process and signal handling, worker supervision, the wasm host boundary, internal fast paths | libc/Win32 calls (`fcntl`/`dup2`, `sigaction`, `waitid`/`killpg`/`poll`, `getpwuid_r`, `geteuid`, `getrusage`, `OpenProcess`, `SHGetKnownFolderPath`, `SetConsoleCtrlHandler`); an `mmap` of a signature pack; `unsafe impl Send/Sync` and raw-pointer reads over an arena in `ApiTypeDatabase`; `extern "C"` exports taking host pointers and lengths (`fission_call`, `fission_free`) |
| **Compiler-forbidden** | 29 crates (counted 2026-12-21 over `crates/*/src/{lib,main}.rs`), including `fission-pcode`, `fission-midend-{core,prehir,normalize,structuring,ssa}`, `fission-loader`, `fission-sleigh`, `fission-solver`, `fission-dir`, `fission-analysis-db`; `fission-dynamic` since ADR 0041 | The decompiler, lifter, verifier and loader paths | `#![forbid(unsafe_code)]` (`cfg_attr(not(test), ...)` in `fission-emulator`, `fission-sleigh`, `fission-core`, `fission-midend-normalize`), so a new `unsafe` there fails to compile. `fission-pcode` and `fission-midend-*` appeared in this table's Tier 3 until 2026-12-15; they hold no `unsafe`. |

Hardening in #1171 made the JIT's callbacks sound (raw-pointer self-borrows,
`&mut Emulator` aliasing across chained blocks, unwind across `extern "C"`,
frame and slice bounds, W^X lifecycle). All of that code was removed with the
JIT on 2026-12-02, together with the `cranelift-*` 0.133.1 dependency; see
`docs/validation/2026-12-02-emulator-jit-vs-interpreter.md`. The invariant that
survives is the first one: guest addresses in p-code `LOAD`/`STORE` never
become host pointers; every guest access goes through `MachineState` and the
guest page map.

The opt-in `jit` feature of `fission-emulator` (ADR 0044, 2026-12-30) brings
compiled code back, in a crate of its own and in no default build or release
binary:

| Crate | Reachability | Ownership & invariants |
|---|---|---|
| `fission-jit` | Machine code compiled from the p-code of guest bytes, in builds with the feature only | `#![deny(unsafe_code)]`, allowed again in `src/exec_mem.rs` (mapping, protection changes, instruction-cache maintenance and the call into the slab: 19 `unsafe` blocks, functions, impls and `extern` blocks by text search over all three hosts, not in the count below) and for the one call in `JitEngine::run`. Compiled code receives a pointer to one `JitContext`, an array of integers; `GuestBlock` refuses every memory operand and every register offset outside that array, so **no guest-controlled value becomes a host address**. It calls nothing and uses no stack beyond its return address, so nothing unwinds through it. A block is compiled whole or refused, and a link is written only to a block in the same slab; `flush` drops the blocks and the links together. The slab is writable or executable, never both; on Apple Silicon that state belongs to the calling thread and is set before every call. |

`fission-emulator` itself keeps `forbid(unsafe_code)` with the feature on.

The in-tree `fission-plugin` crate (dylib loading, C ABI adapters and the
external worker; 59 `unsafe` lines in `src/`) was removed on 2026-12-08, after
`v1.0.0`. No code path loaded a plugin. Plugins now run out of process through
[fission-plugin-api](https://github.com/fission-systems/fission-plugin-api),
which talks to Fission only through the CLI JSON contract, so Fission holds no
plugin FFI. The 237 baseline above predates both removals.

### 1.1 How the 161 were counted (2026-12-15)

The Tier 2 sites moved from `fission-dynamic` to `fission-debug-native` on
2026-12-25 (ADR 0041). The figures are the 2026-12-15 ones under the new crate
name; they were not measured again.

Counts are compiler diagnostics, not text matches: a text search finds `unsafe`
inside string literals (`fission-pcode`'s Rust renderer emits `unsafe extern`
text) and in comments, and over-counts. Production code only (`--lib --bins`, so
`tests/`, `#[cfg(test)]` and examples are out), one site per source location,
union of two targets:

```bash
cargo clippy --workspace --lib --bins --keep-going --message-format=json -- -W unsafe_code
cargo clippy --workspace --lib --bins --features fission-debug-native/windows_native_debugger \
  --target x86_64-pc-windows-gnu --keep-going --message-format=json -- -W unsafe_code
```

| Crate | Sites | Only on the Windows target |
|---|---|---|
| `fission-debug-native` | 104 | 100 |
| `fission-cli` | 17 | 6 |
| `fission-decompiler` | 14 | 5 |
| `fission-wasm` | 11 | 0 |
| `fission-util` | 8 | 4 |
| `fission-signatures` | 6 | 0 |
| `fission-mcp` | 1 | 0 |

What this does not measure:

- **macOS.** Code under `cfg(target_os = "macos")` is not compiled by either
  target, so `fission-debug-native/src/macos/mach.rs` and the
  `proc_pidinfo` call in `process_identity.rs` are in no figure. The real total
  is higher by an unmeasured amount.
- `unsafe_code` may not count a bare `unsafe extern "C" { ... }` block (an
  edition 2024 form); the `unsafe fn`, `unsafe impl` and `unsafe {}` sites inside
  are counted.
- Crates with no `forbid(unsafe_code)` and no counted `unsafe`: `fission-crypto`,
  `fission-sleigh-specs`, `xtask`. They could take the attribute.

### 1.2 Checklist item 2 today

`clippy::undocumented_unsafe_blocks` is `warn` in `[workspace.lints.clippy]`, so
CI's `-D warnings` clippy run fails on a new `unsafe {}` block or `unsafe impl`
without an adjacent `// SAFETY:` comment. As of 2026-12-15 it reports **0** on
`--workspace --all-targets` (Linux) and on production code for
`x86_64-pc-windows-gnu`. Before the comments were written the count was 103 in
production code (`fission-util`, `fission-cli`, `fission-wasm`: 8; the
Windows debugger, memory, PE, module, PEB/TEB, anti-debug, SEH, import and
memory-map code and the Linux ptrace code, then in `fission-dynamic`: 95) and 52 more
in tests, examples and `cfg(test)` modules (`GlobalAlloc` counters, env-var and
file-descriptor tests, signal tests).

Limits: the lint does not cover `unsafe fn` (for example `fission-wasm`'s
exports), and CI's Linux job never compiles `#[cfg(windows)]` code, so a new
undocumented block in the Windows debugger is caught only by running §1.1's
Windows-target command by hand. macOS-only code is not measured.

## 2. Verification Tooling Scope

- **Miri**: can run the emulator's pure-Rust paths; the remaining unsafe
  surface is `fission-debug-native`'s OS FFI, which Miri cannot run.

## 3. Mandatory Safety-Review Checklist for New `unsafe` Code

1. Is `unsafe` strictly necessary, or can an existing safe abstraction/checked helper replace it?
2. Does every `unsafe` block / `unsafe impl` carry an adjacent `// SAFETY:` comment stating exact preconditions?
3. Are all untrusted inputs (sizes, offsets, counts, guest pointers, alignment) validated with checked arithmetic **before** forming references, slices, or raw accesses?
4. Do external/FFI entry points guard against null pointers, prevent unwinding across `extern "C"`, and drop conflicting `&mut` references before re-entrant calls?
5. Have boundary tests been added for minimum, maximum, unaligned, overflow, and null/invalid inputs?
