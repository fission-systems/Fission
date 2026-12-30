# Opt-in custom lightweight p-code JIT engine (Windows x86-64 first)

**Status:** Accepted  
**Last verified:** 2026-12-30  
**Amends:** `#1607` (single-interpreter policy, `docs/validation/2026-12-02-emulator-jit-vs-interpreter.md`), extends [ADR 0043](0043-full-system-emulation-architecture.md)

## Title

Reuse `fission-sleigh` as the universal frontend and introduce an isolated, opt-in, zero-dependency p-code → host JIT crate (`fission-jit`), targeting Windows x86-64 first for TCG-class full-system boot throughput.

## Context

In `#1607` (2026-12-02), Fission removed its Cranelift JIT from `fission-emulator` because:

1. Cranelift cost 29 packages, +17% clean build CPU, +2.7–3.6 MB stripped binary size, `unsafe` inside `fission-emulator`, and broke `wasm32` builds.
2. Keeping two engines in taint/symbolic/observer parity repeatedly caused bugs.
3. For user-mode `verify` and short `sandbox` runs, the cached p-code interpreter was already within 1.08×–1.49× of Cranelift's CPU.

Full-system OS emulation ([ADR 0043](0043-full-system-emulation-architecture.md)) changes the workload class by orders of magnitude: booting unmodified Linux and Windows desktop kernels retires tens of billions to trillions of instructions. At that scale, pure interpretation cannot reach usable boot times.

At the same time, Fission already owns:

- **`fission-sleigh`:** a complete, multi-ISA frontend turning guest instructions (x86-16/32/64, AArch64, ARM, RISC-V, etc.) into p-code IR. Reusing it avoids writing per-ISA translation frontends like QEMU's `target/*/tcg/translate.c`.
- **`fission-compiler::backend::native`:** pure-Rust instruction-encoding foundations that demonstrate zero-dependency code generation.

## Decision

1. **Reuse `fission-sleigh` as the single frontend.**  
   All JIT execution consumes lifted `fission_pcode_ir::PcodeOp` blocks. One backend accelerates every architecture SLEIGH lifts.

2. **Create a separate, opt-in crate: `crates/fission-jit`.**
   - Zero new third-party dependencies (no Cranelift, LLVM, QEMU, or Capstone).
   - `fission-emulator` keeps `#![cfg_attr(not(test), forbid(unsafe_code))]` unchanged and stays the canonical reference engine for taint, symbolic execution, TTD, observers, `verify`, and `wasm32`.
   - All W^X executable-memory management (`VirtualAlloc`/`VirtualProtect`/`VirtualFree` on Windows; `mmap`/`mprotect`/`munmap` on Unix) is strictly isolated inside `crates/fission-jit/src/exec_mem.rs`.

3. **Eliminate `#1607`'s parity maintenance cost by hard gating.**  
   The JIT runs **only** when `shadow_mode == Off && observers.is_empty()` (fast system-mode / concrete execution). Any unsupported opcode (`FLOAT_*`, `CALLOTHER`, wide >64-bit, `CPOOLREF`, MMIO slow path, interrupt/budget exit) immediately exits back to the reference p-code interpreter via a typed `JitExitReason`. Taint, symbolic, and observer logic are never duplicated inside the JIT.

4. **Target Windows x86-64 first, engineered for minimal compile latency and maximum steady-state throughput:**
   - Single-pass linear p-code → x86-64 emitter (no heavy SSA/graph register-allocation passes; microsecond-class TB compile time).
   - **Win64 ABI** prologue/epilogue (callee-saved `RBX`/`RBP`/`RDI`/`RSI`/`R12`–`R15`, 32-byte shadow space, 16-byte stack alignment), with `SysV` support alongside.
   - Pinned host registers: `R15` = `JitContext *`, `R14` = `SoftTlb *`, scratch pool over `RAX`/`RCX`/`RDX`/`RSI`/`RDI`/`R8`–`R11`.
   - **Direct-mapped L1 inline SoftTLB** (4096 entries × 32 B = 128 KiB): 4-instruction fast path computing `hva_addend + guest_va` with zero function calls on TLB hits.
   - **Direct TB chaining:** patchable `jmp rel32` exit slots link hot blocks directly without returning to the Rust dispatcher.
   - **Cycle-budget preemption:** block-entry / backward-edge budget decrement guarantees deterministic timer/IRQ delivery, SMC invalidation, and `HLT` wakeup.

5. **Verification & honesty contract:**
   - Every emitted encoding sequence is verified against an external disassembler (`llvm-mc -disassemble`) when available.
   - On x86-64 hosts, JIT-compiled blocks are differentially verified against `fission-emulator`'s p-code interpreter (identical registers, flags, memory, and exit PC).
   - Benchmarks measure compile latency (TB/s), steady-state guest MIPS, and SoftTLB hit rate on synthetic compute/memory loops before claiming TCG-class parity.

## Consequences

- **Positive:**
  - Zero new workspace dependencies; `wasm32` and `fission-emulator`'s `forbid(unsafe_code)` remain intact.
  - Eliminates per-ISA frontend duplication by reusing `fission-sleigh`.
  - Unlocks a concrete, realistic path toward TCG-class Windows x86-64 boot speeds without reintroducing `#1607`'s dual-engine taint bugs.
- **Accepted drawbacks / follow-up:**
  - Hand-written x86-64 emitter (followed by AArch64 host emitter) must be thoroughly tested against `llvm-mc` and differential runs against the interpreter.
  - Initial milestone compiles core integer, flag, branch, and memory opcodes; `FLOAT_*`/SIMD/`CALLOTHER` fall back to the interpreter until progressively lowered.
  - Full Windows 10/11 desktop boot additionally requires the full-system firmware/device stack from [ADR 0043](0043-full-system-emulation-architecture.md).
