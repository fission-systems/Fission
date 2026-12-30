# fission-emulator Agent Guide

Generated: 2026-07-09; engine section updated 2026-12-30
Scope: `crates/fission-emulator`

## Overview

`fission-emulator` is Fission's pure-Rust guest execution engine. Guest instructions are lifted with Sleigh to P-Code and run by a p-code **interpreter** over cached, pre-flattened translation blocks. It supports taint tracking, symbolic shadow, time-travel debugging, OS HLE, and concolic exploration around that one engine.

This crate is a **dynamic analysis pillar**, not a decompiler semantic repair layer. Do not use it to patch decompiler output.

**Execution policy: one engine, the interpreter.** The Cranelift JIT was removed on 2026-12-02 (measurements: `docs/validation/2026-12-02-emulator-jit-vs-interpreter.md`): with a decoded-block cache the interpreter was 1.08x the JIT's CPU over the verify gate (1.5x on emulation-bound fixtures), faster on short runs, and keeping two engines in shadow/taint parity kept producing bugs. Do not add a second execution engine (JIT or otherwise); make the interpreter faster instead.

One exception, [ADR 0044](../../docs/adr/0044-opt-in-pcode-jit-engine.md): the opt-in `jit` feature runs hot register-only code of a flat-memory full-system guest through `fission-jit`. It is off in every default build, compiles an instruction whole or leaves it to the interpreter, and must give exactly the interpreter's result. The interpreter stays the reference and the only engine for user mode, `verify`, taint, symbolic runs, observers and paged guests.

**Full-system x86-64 (`src/system/`, [ADR 0043](../../docs/adr/0043-full-system-emulation-architecture.md)) is experimental.** `fission_cli boot` is its only user and no operating system has been booted on it. Its rule: a guest gets the architectural result, or the run stops with `UnsupportedGuest` and says why. Never store a setting and ignore it, never advertise (CPUID, capability registers, ACPI) what does not work (the mandatory x87, MMX, SSE and SSE2 are reported with the gaps `src/system/x86/cpuid.rs` lists), and take expected values from the public specifications.

**QEMU reference:** `vendor/qemu-11.0.2` may be consulted for structure (TB cache, page protection, linux-user mmap/brk, SMC invalidation). Never link, bind, shell out to, or copy QEMU into production paths.

**No `unsafe`.** The crate is `#![cfg_attr(not(test), forbid(unsafe_code))]`: guest bytes are untrusted and are handled in safe Rust only.

## Module Map

| Module | File | Purpose |
|---|---|---|
| `Emulator` | `src/core.rs` | Main state machine: block run loop, TTD hooks, register I/O, arch-agnostic CC helpers |
| `MachineState` | `src/pcode/state.rs` | Address spaces, shadow memory (taint map), page map, memory trace buffers |
| `PageMap` | `src/pcode/page_map.rs` | Guest virtual map + R/W/X protections + mmap/brk |
| `SpaceLayout` | `src/pcode/spaces.rs` | SLA-native ram/register/unique indices |
| `Evaluator` | `src/pcode/eval.rs` | P-code op semantics (all opcodes, wide integers) |
| Interpreter | `src/interp.rs` | `PreparedBlock` (flattened TB, dead-value ops), block execution, CallOther, symbolic shadow |
| `GuestInsn` | `src/block.rs` | One lifted instruction; relative-branch remapping, fault checkpoints |
| `BlockCache` | `src/block_cache.rs` | Guest PC → `PreparedBlock`; page-level SMC invalidation |
| Shadow ops | `src/shadow_ops.rs` | Taint/symbolic propagation for COPY/LOAD/STORE/binop/unop |
| Float semantics | `src/float_ops.rs`, `src/softfloat.rs` | Size dispatch over a pure-integer IEEE 754 implementation (binary16/32/64; x87 compare/convert exact, arithmetic via binary64); guest NaN rules from `NanPolicy` + `DefaultNan`. The `softfloat` feature is a no-op alias |
| Concolic state | `src/concolic.rs` | Full guest-state checkpoint (`ConcolicPathState`, `GuestRuntimeState`) |
| Exploration driver | `crates/fission-sym/` | `SimulationManager` / `SymbolicExecutor` (separate crate; depends on this one) |
| `TraceLog` | `src/trace.rs` | Per-instruction audit trail |
| Linux HLE | `src/os/linux/mod.rs` | Linux syscall HLE + `image_info` + `signal` delivery |
| Windows HLE | `src/os/windows/hle.rs` | Win32 HLE; PE `image_info` (stack/PEB/TEB/heap) |
| Windows legacy API | `src/os/windows/legacy_api.rs` | `Local*`/`Global*`, `_lopen`/`OpenFile`, `GetPrivateProfile*`, `LoadStringA`, `wsprintfA`, `MulDiv`; files are the VFS's, as for `CreateFile` |
| Windows threads | `src/os/windows/threads.rs` | Cooperative guest threads, events, waits, per-thread TEB/TLS |
| Bare Metal HLE | `src/os/bare_metal/mod.rs` | Minimal semihosting-style HLE |
| Arch descriptors | `src/arch/` | Architecture metadata, calling convention traits, register maps |
| Full-system runner | `src/system/{runner,step}.rs` | `SystemRunner`: interrupts, firmware calls, one instruction at a time; `step` executes system instructions and undoes one that faults |
| x86-64 system state | `src/system/x86/` | Control registers and MSRs, CPUID, paging, segments, interrupt delivery, the decoder of system instructions |
| PC machine | `src/system/{bus,machine}.rs`, `src/system/devices/` | Physical bus and `IoDevice`, `PcMachine`, device models |
| Boot loaders, UEFI subset | `src/system/boot/` | bzImage, Multiboot 1, GPT/FAT32/PE32+, firmware tables and services over one memory map; `driver` builds a machine for an image and runs it |
| JIT session (feature `jit`) | `src/system/jit.rs` | Decides when `fission-jit` may run a block, and stops it where an interrupt is due |

## Key Invariants

1. **One engine** — The p-code interpreter runs every block, except in a build with the `jit` feature (ADR 0044), whose compiled code is compared with it in `tests/integration/jit_differential.rs`. It is the reference, so its semantics are pinned by golden tests and by `tests/native_differential` (interpreter vs the host CPU).
2. **No external runtime** — Never depend on QEMU, Unicorn, Capstone, or any native C/C++ binary emulation library.
3. **Taint is per-byte** — Shadow memory tracks taint at individual byte granularity via page-level symbolic maps.
4. **Concrete write clears taint** — When `write_space()` stores concrete bytes, the corresponding shadow entries are removed.
5. **TTD snapshots are complete** — Each `ExecutionSnapshot` must include `MemoryDelta` and `ShadowDelta` so that `ttd_seek()` can fully reconstruct both concrete and symbolic state.
6. **Taint sources are explicit** — Only designated OS HLE handlers (e.g., `sys_read`) may tag new `SymExpr::Var` nodes as taint sources.
7. **SMC invalidation** — Writes that touch EXEC-mapped guest pages (a STORE, or any op whose output varnode is in RAM) must invalidate `BlockCache` entries for those pages.
8. **No host FPU for guest values** — Every float p-code op (`FLOAT_*`) is computed on raw bits by `softfloat.rs`; never `f32`/`f64` arithmetic, `as` float casts, `.sqrt()` or `.round()` on a guest value (#1930). The sign and payload of a produced NaN is a `DefaultNan` fact of the guest arch, not of the host. `softfloat::tests` diff non-NaN results against the host's IEEE arithmetic as an oracle; do not weaken that. (SSE/NEON userops in `arch/vector/` are a separate surface not yet moved over.)
9. **Emulator is not a semantic repair layer** — If decompiler output is wrong, fix it in `fission-pcode`, not here.

## Where To Look

| Task | Location |
|---|---|
| Implement a P-Code opcode | `src/pcode/eval.rs` |
| `CPOOLREF` (JVM/Dalvik constant pool) | `Evaluator::cpool_handle` in `src/pcode/eval.rs`; the lookup is `fission_loader::loader::cpool::resolve_cpool` (in the loader, not `fission-cspec`: the emulator must not reach the decompiler side, `fission-fuzz` `dependency_boundary`) (ADR 0030). Returns a nonzero handle for a constant `ref`; anything it cannot know is left unwritten and counted in `unimplemented_opcodes`, never `0` |
| JVM / Dalvik machine description | `ArchInfo::jvm` / `ArchInfo::dalvik` (`src/arch/mod.rs`), `JvmCc` / `DalvikCc`; oracle `tests/integration/jvm_dalvik_machine.rs`. Constant-pool `CallOther`s (`invoke*`, `ldc`, `getstatic`...) are not expanded yet (ADR 0031), so methods that use them do not run |
| Block execution, userops (CallOther), dead-op skipping | `src/interp.rs` |
| `masked_store` / `compress_store` userops (a masked vector store in one p-code op) | `src/masked_store.rs` writes them out as one guarded STORE per lane when the block is lifted, so faults, watches, taint and the symbolic shadow are the STORE's; the contract is in that module and in `macros.sinc` |
| Which userops an independent oracle has checked | `tests/native_differential/userop_evidence.rs` (host CPU as oracle; a case counts only if the zero-answer variant stops agreeing). Table: `FISSION_NATIVE_DIFF_USEROP_LEDGER=<path>`; measured x86-64 ledger and its limits: `docs/validation/2026-12-18-pcode-plus-p0-1e-userop-oracle-ledger.md` |
| A userop no environment answers (`metrics.unhandled_userops`) | `Emulator::note_unanswered_userop` / `UnansweredUseropPolicy` in `src/core.rs`. Never count one with `metrics.note_unhandled_userop` directly: the policy would not see it. `Fail` raises `UnansweredUserop`, which is **not** a `GuestTrap` (a trap is guest evidence; this is unsupported semantics). Default is `Fail`; `fission-dir` pins `ContinueAsZero` because it accounts for unanswered values itself. A userop answer that depends on the processor is keyed on `emu.arch.name` (`answer_architecture_scoped_userop`), never on the name alone. Measurements: `docs/validation/2026-12-18-pcode-plus-p0-2a-unanswered-userop-policy.md` |
| Block cache / SMC invalidation | `src/block_cache.rs`, `interp.rs` (`smc_write`) |
| Guest page map / mmap / brk | `src/pcode/page_map.rs`, `src/os/linux/syscall.rs` |
| Add a new syscall handler (Linux) | `src/os/linux/mod.rs` + `syscall.rs` |
| Add a new syscall handler (Windows) | `src/os/windows/hle.rs`. A 32-bit stdcall API also needs its argument bytes in `win32_stdcall_pop_known` (`src/arch/calling_convention.rs`): an import from a non-C-runtime DLL that has neither stops the run with `UnmodelledStdcall` |
| Symbolic / taint helpers | `src/pcode/eval.rs`, `src/pcode/state.rs` |
| Change TTD snapshot interval or format | `src/core.rs` — `run()` loop, `ttd_seek()` |
| Add a new architecture | `src/arch/` — implement `CallingConvention` trait and register map |
| Change exploration strategy | `crates/fission-sym/src/manager.rs` — `SimulationManager::explore()` |
| What the concrete interpreter is independently checked to compute (`SemanticBackend::Concrete` capability column) | `src/concrete_capabilities.rs`: `CONCRETE_VERIFIED_X86_64_USEROPS` / `concrete_verified_capabilities()`, filed under the exact language id, never the family. A name is admitted only if every compared oracle case agreed, the zero-answer variant was told apart, none was unanswered and it has an output; `tests/native_differential` re-checks every entry on each x86-64 run, so edit the list only from a fresh ledger (`FISSION_NATIVE_DIFF_USEROP_LEDGER`). It is one backend's column: no other backend reads it. Notes: `docs/validation/2026-12-18-pcode-plus-p0-3b-concrete-capability-column.md` |

## Core Data Flow

```
stdin (--stdin mock)
  → sys_read() in os/linux/mod.rs
    → write bytes to MachineState RAM
    → convert each byte to an 8-bit solver variable with bit_width_from_byte_size(1)
    → tag shadow_memory entries
      → MachineState.shadow_memory[(3, addr)] = SymNodeId

P-Code LOAD/COPY/STORE/INT_ADD/...
  → Evaluator reads shadow_memory for inputs
  → If any input is tainted:
      → build SymExpr::Add/Sub/... from fission-solver
      → solver.register_node(expr) → new SymNodeId
      → write new SymNodeId to output shadow_memory

CBranch P-Code op
  → if TTD is recording:
      → push SymBranch { step_index, pc, alt_addr, alt_rel_idx } to emu.sym_events
  → evaluate concrete condition → take taken path

TTD snapshot (every N instructions)
  → collect trace_mem_writes as MemoryDelta
  → collect trace_shadow_writes as ShadowDelta
  → call ttd.record_step_with_memory(regs, 0, mem_deltas, shadow_deltas)

fission-sym: SimulationManager.explore()
  → restore SimState (ConcolicPathState snapshot)
  → emu.run() until the next symbolic CBranch or halt
  → fork concrete/alternate states with path constraints
  → solver check_sat_with_oracle: Feasible → active, Infeasible → unsat,
    Unknown → undecided (never pruned as unsat)
  → repeat until no active states or the step bound
```

## Anti-Patterns

- Do not add a second execution engine (a JIT, or a "fast path" with its own semantics) beside the interpreter.
  - Accepted exception (2026-12-07, #1783): threaded runs (`interp::Threaded`) are a dispatch technique, not an engine. They are closures over the shared `int_value_op` / `compact_load` / `compact_store`, and `Emulator::compact_path` is the only thing that decides whether an op may skip the general path. Route every new per-op hook through `compact_path`; never restate its conditions.
  - Accepted exception: `fission-jit` behind the `jit` feature (ADR 0044). Do not widen what it accepts without a differential test, and do not let it run part of an instruction or block.
- Do not add QEMU, Unicorn, or Capstone as dependencies (vendor QEMU is reference-only).
- Do not hardcode register offsets or syscall numbers for specific binaries.
- Do not invent new calling convention or type rules in HLE handlers — consume ABI facts from `arch/`.
- Do not taint data that did not come from a recognized taint source.
- Do not use the emulator as a decompiler semantic patch.
- Do not add Z3, STP, or any C++ SMT solver as a dependency. The solver must remain pure Rust via `fission-solver`.
- Do not record shadow deltas for memory spaces that are not `ram` (space_id=3) or `register` (space_id=2) unless you add a new canonical taint space.
- Do not silently skip an instruction the decoder or evaluator cannot handle; count it in `EmulatorMetrics`.

## Build / Test Commands

```bash
# Type-check emulator crate
cargo check -p fission-emulator

# Unit + optional smoke tests
cargo nextest run -p fission-emulator

# Optional real-binary smoke (static musl x86_64 hello)
#   zig cc -target x86_64-linux-musl -O0 -o /tmp/fission-emu-test/hello_linux_x64 hello.c
#   FISSION_SMOKE_ELF=/tmp/fission-emu-test/hello_linux_x64 cargo nextest run -p fission-emulator --run-ignored only smoke_optional

# Sandbox CLI
cargo build -p fission-cli --release
./target/release/fission_cli sandbox /path/to/elf --max-inst 50000
# End-of-run log line: "Emulator metrics: ..."
```

## Workflow Bias

- When adding a new syscall HLE: add the match arm in the appropriate `os/` module, read arguments with `emu.read_arg(n)`, write return value with `emu.write_return_val(v)`, simulate return with `emu.simulate_return()`.
- When adding taint propagation: find the P-Code opcode match arm in `eval.rs`, call `self.read_varnode_shadow(&vn)` on inputs, build the `SymExpr` formula, call `self.solver.register_node(expr)`, then `self.write_varnode_shadow(out, id)`.
- When debugging TTD rewind: check that both `MemoryDelta` and `ShadowDelta` are being collected in `run()`, and that `ttd_seek()` applies both.
- When debugging taint flow: enable `RUST_LOG=debug` and look for shadow reads/writes in the evaluator trace.

## Child AGENTS Files

None currently. Add them if `os/`, `arch/`, or `sym/` grow large enough to warrant their own engineering guides.

## References

- `crates/fission-ttd/` — TTD recording and snapshot primitives
- `crates/fission-sym/` — Concolic exploration driver over this crate
- `crates/fission-solver/` — Pure-Rust SMT constraint engine
- `crates/fission-sleigh/` — Produces P-Code ops consumed by this evaluator
- `crates/fission-cli/src/cli/oneshot/mod.rs` — CLI surface integrating the emulator
- `vendor/qemu-11.0.2/` — Structural reference only (TB, pages, linux-user); no dependencies
- `vendor/angr-master/` — Symbolic/HLE reference only; no dependencies
- `docs/validation/2026-12-02-emulator-jit-vs-interpreter.md` — why the JIT was removed
- Root `AGENTS.md` — Repository-level rules that override anything here if they conflict
