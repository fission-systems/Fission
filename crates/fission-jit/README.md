# fission-jit

Opt-in, zero-extra-dependency lightweight p-code → host native JIT backend
(ADR 0044, amending `#1607`). Reuses `fission-sleigh`'s lifted p-code IR as
its single multi-ISA frontend, targeting **Windows x86-64 (Win64 ABI)** first.

`fission-emulator` remains `#![forbid(unsafe_code)]` and is the canonical
reference engine for taint, symbolic execution, TTD, `verify`, and `wasm32`.
All W^X executable-memory `unsafe` is isolated in `src/exec_mem.rs`.

## Architecture

- `x86_64::emit`: single-pass x86-64 machine-code emitter with SIB indexing,
  label fixups, and patchable `jmp rel32` TB-chaining slots.
- `context`: `#[repr(C)] JitContext` shared between Rust and emitted code
  (pinned in `R15`), plus slow-path memory trampolines.
- `tlb`: 4096-entry direct-mapped L1 inline `SoftTlb` (`hva_addend + guest_va`,
  pinned in `R14`) for call-free memory hits.
- `compiler`: single-pass linear `BlockCompiler` (Win64 & SysV ABIs),
  cycle-budget preemption, and clean `Fallback` exits for unsupported ops.
- `chain`: translation-block registry and direct `jmp rel32` patch manager.
- `exec_mem`: W^X executable slab allocator (`VirtualAlloc`/`VirtualProtect`
  on Windows; `mmap`/`mprotect` on Unix).

## Verification (ADR 0029)

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --all --check`, `cargo clippy -p fission-jit --locked -- -D warnings -A clippy::style -A clippy::complexity`, `cargo check -p fission-jit` |
| L1 | unit tests for emitter encodings (disassembled via `llvm-mc` when present), SoftTLB, Win64/SysV prologue/epilogue, TB chaining, fallback exits |
| L2 | compile-latency & SoftTLB micro benchmarks (follow-up PR once wired into Windows x86-64 CI runner) |
| L3 | W^X isolation in `src/exec_mem.rs`; differential checks vs `fission-emulator` interpreter on x86-64 hosts |
| L4 | full-system Windows/Linux boot benchmarks (follow-up PR) |
