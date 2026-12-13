# Production Unsafe Ledger

Generated for the Issue #1171 audit on `cranelift-*` `0.133.1`; Tier 1 updated
2026-12-02, when the emulator's Cranelift JIT was removed.

## 1. Production `unsafe` Inventory (Excluding `tests/`, `benches/`, `examples/`)

Baseline workspace scan recorded 237 `unsafe` blocks/items across non-test sources, concentrated in three trust tiers:

| Tier | Primary Modules | Reachability | Ownership & Invariants |
|---|---|---|---|
| **Tier 1 (Untrusted Guest Bytes)** | `crates/fission-emulator` | Lifting and interpreting arbitrary analyzed binaries | **No `unsafe`.** The crate is `#![cfg_attr(not(test), forbid(unsafe_code))]`. Guest bytes are decoded by SLEIGH and executed by the p-code interpreter over `MachineState`; there is no compiled code, executable memory, or raw-pointer callback. |
| **Tier 2 (Live Process)** | `crates/fission-dynamic/src/debug/platform/{macos/mach.rs, windows/**, linux/debugger.rs}` | Active debugging sessions | Native OS debugging APIs (`mach`, Win32 debug/memory APIs, `ptrace`) |
| **Tier 3 (Host CLI / Internal Helpers)** | `crates/fission-cli/src/cli/output.rs`, `crates/fission-signatures/`, `crates/fission-pcode/`, `crates/fission-midend-*/` | Local terminal queries, process identity, internal fast paths | Console/ioctl/Win32 queries, aligned buffer conversions, internal slice/pointer optimizations |

Hardening in #1171 made the JIT's callbacks sound (raw-pointer self-borrows,
`&mut Emulator` aliasing across chained blocks, unwind across `extern "C"`,
frame and slice bounds, W^X lifecycle). All of that code was removed with the
JIT on 2026-12-02, together with the `cranelift-*` 0.133.1 dependency; see
`docs/validation/2026-12-02-emulator-jit-vs-interpreter.md`. The invariant that
survives is the first one: guest addresses in p-code `LOAD`/`STORE` never
become host pointers; every guest access goes through `MachineState` and the
guest page map.

The in-tree `fission-plugin` crate (dylib loading, C ABI adapters and the
external worker; 59 `unsafe` lines in `src/`) was removed on 2026-12-08, after
`v1.0.0`. No code path loaded a plugin. Plugins now run out of process through
[fission-plugin-api](https://github.com/fission-systems/fission-plugin-api),
which talks to Fission only through the CLI JSON contract, so Fission holds no
plugin FFI. The 237 baseline above predates both removals.

## 2. Verification Tooling Scope

- **Miri**: can run the emulator's pure-Rust paths; the remaining unsafe
  surface is the dynamic crate's OS FFI, which Miri cannot run.

## 3. Mandatory Safety-Review Checklist for New `unsafe` Code

1. Is `unsafe` strictly necessary, or can an existing safe abstraction/checked helper replace it?
2. Does every `unsafe` block / `unsafe impl` carry an adjacent `// SAFETY:` comment stating exact preconditions?
3. Are all untrusted inputs (sizes, offsets, counts, guest pointers, alignment) validated with checked arithmetic **before** forming references, slices, or raw accesses?
4. Do external/FFI entry points guard against null pointers, prevent unwinding across `extern "C"`, and drop conflicting `&mut` references before re-entrant calls?
5. Have boundary tests been added for minimum, maximum, unaligned, overflow, and null/invalid inputs?
