# Opt-in p-code JIT for register-only guest code

**Status:** Accepted  
**Last verified:** 2026-12-31  
**Amends:** `#1607` (single-interpreter policy, `docs/validation/2026-12-02-emulator-jit-vs-interpreter.md`), extends [ADR 0043](0043-full-system-emulation-architecture.md)

## Title

Compile hot, register-only p-code of a full-system guest to host machine code, in an isolated opt-in crate (`fission-jit`) that refuses whatever it cannot do exactly.

## Context

In `#1607` (2026-12-02), Fission removed its Cranelift JIT from `fission-emulator` because:

1. Cranelift cost 29 packages, +17% clean build CPU, +2.7–3.6 MB stripped binary size, `unsafe` inside `fission-emulator`, and broke `wasm32` builds.
2. Keeping two engines in taint/symbolic/observer parity repeatedly caused bugs.
3. For user-mode `verify` and short `sandbox` runs, the cached p-code interpreter was already within 1.08×–1.49× of Cranelift's CPU.

Full-system emulation ([ADR 0043](0043-full-system-emulation-architecture.md)) retires far more instructions than user-mode runs do, so interpretation alone will not boot a desktop operating system in usable time.

The first version of this crate compiled blocks partly: an operation it had no code for left compiled code in the middle of a block, and the emulator finished the block on its evaluator. A review by execution found that this hand-over lost branches, swallowed errors and ran the wrong block after a link, that compiled code outlived the guest bytes it came from, and that a safe interface could make it read and write arbitrary host addresses. The decision below is what replaced it.

## Decision

1. **`fission-sleigh` stays the only frontend.** The JIT consumes the `PcodeOp`s the interpreter runs, from the interpreter's own fetch and decoder.

2. **A separate crate, `crates/fission-jit`.**
   - No new third-party dependency.
   - `fission-emulator` keeps `#![cfg_attr(not(test), forbid(unsafe_code))]` and reaches the JIT only through its `jit` feature, off by default. It stays the reference engine, and the only one for taint, symbolic execution, TTD, observers and `verify`.
   - Executable memory and all `unsafe` but one call are in `exec_mem.rs`. The interface is safe: compiled code gets one context of integers and is never given a guest or host address.

3. **All or nothing.** A block is compiled whole or not at all. An instruction with an operation, operand or register the JIT does not implement ends the block before it, and the interpreter runs that instruction from its start. Refused: every memory access, call, return, indirect and p-code-relative branch, user op, floating-point operation, division, operand wider than eight bytes, and every instruction that `SystemRunner` executes itself (ADR 0043). There is no hand-over inside an instruction or a block.

4. **Exactly the interpreter's machine.** Compiled code runs on a copy of the registers, which is committed only up to the instruction at which an interrupt becomes due for the interpreter. Device time advances per instruction, and step limits and the instruction count are counted per instruction.

5. **Code is checked before it runs.** The emulator holds a reference to each copy-on-write page that compiled code was decoded from and compares it with the page there now before every run, so a write by any path (guest, debugger, loader) drops the code. Compiled code cannot store, so nothing changes during a run.

6. **Off when it could be noticed.** It does not run with a shadow mode, an observer, an instruction limit or a snapshot trigger active, nor with UEFI firmware attached, nor outside 64-bit mode, nor **for a guest with system RAM**, whose fetches go through page tables. That last one is every guest that `boot_system_bytes` or `fission_cli boot` starts, whose `use_jit` and `--jit` therefore have no effect: see Consequences. A guest that can run compiled code therefore has no paging and takes no interrupts or exceptions either; they stop its run.

7. **Hosts:** Linux and Windows x86-64 and macOS AArch64, the ones the tests run on. Elsewhere the crate builds and refuses to run.

8. **Verification.** `crates/fission-jit/tests/differential.rs` compares every accepted operation, random blocks and random linked programs with a reference evaluator written from the p-code manual. `crates/fission-emulator/tests/integration/jit_differential.rs` compares with the interpreter: operations, x86 instruction forms, random x86 programs, self-modifying code, interrupts and step limits. CI runs both, the second on Linux only (`scripts/ci/feature_suite.sh emulator_jit`).

## Consequences

- `Cargo.lock` gains no third-party package, `wasm32` and `forbid(unsafe_code)` in `fission-emulator` are unaffected, and default builds contain no JIT.
- **It does not speed up booting an operating system today.** With system RAM attached the JIT stays off, and code that touches memory is interpreted anyway. It is for register-only loops in a flat-memory guest. No speed-up over the interpreter or another emulator is claimed.
- Running it for a paged guest needs guest-physical code tracking (writes by the CPU, by DMA and by page-table changes) and translation of every fetch, and a memory path needs loads and stores with faults that restart the instruction exactly. Each is a decision of its own, taken with a measurement of a real boot. The software TLB, indirect-branch cache and MMIO bridge of the first version were removed, not kept for that day. The version of #3300 and #3301, which ran paged guests on them, agreed with the interpreter on random programs without page faults, but ran code after the guest had overwritten it and took interrupts at other instructions than the interpreter does.
- The backends are written by hand. An operation is added to `block.rs` and `lower.rs` for both hosts at once, and the differential tests fail until each agrees with the interpreter.
