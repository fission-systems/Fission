# Fission Compiler — COMP-06 Native RV64I / AArch64 Code Generation

**Status:** Implemented with this document, 2026-12-27
**Related:** [COMP-00](2026-12-27-fission-compiler-comp00.md) (deferred the native backend), ADR 0009 (ISA-agnostic rules), ADR 0029 (crate layout)

## Problem

The compiler could execute programs only in its own P-code interpreter, and
could produce objects only through an external `clang`. COMP-00 left a
Fission-owned native backend for later.

## Decision

`backend/native/` turns a validated `SemanticModule` into an ELF64 relocatable
object with no external assembler and no new production dependency.

- One target-independent lowering (`lower.rs`) over an `Assembler` trait; each
  ISA implements only encoding (`riscv64.rs`, `aarch64.rs`), as ADR 0009 asks.
- **Unoptimized on purpose.** Every value has an 8-byte stack slot, normalized
  to its type; there is no register allocator. The first goal is that each
  semantic op is obviously right.
- **RV64I only.** No `M`, `A`, `F`, `D` or `C`. Variable multiplication and
  division call helpers emitted into the same object as local symbols.
- **Bare-metal ABI.** LP64 soft-float on RISC-V and AAPCS64 on Arm, targets
  `riscv64` / `aarch64` (`*-unknown-elf`). Linux `lp64d` objects are not
  claimed.
- **Traps match the interpreter:** null load, store and indirect call, division
  by zero and signed division overflow execute `ebreak` / `brk #1`.

## Verification

| Oracle | What it checks |
|---|---|
| `clang -O0`/`-O2` values of the shared corpus | behavior on both ISAs, in Fission's emulator |
| P-code interpreter | generated programs over all integer widths, faults included |
| Rust integer arithmetic | multiply and divide at boundary operands |
| `clang`-compiled caller linked by `ld.lld` | platform ABI in both directions (skipped without the tools) |

The emulator decodes through Fission's own SLEIGH specs. As a one-off check
outside CI, the corpus was also linked into static Linux executables and run on
an AArch64 CPU and under QEMU for RISC-V.

## Not done

Register allocation and any optimization, debug and unwind information, stack
probes for frames larger than a guard page, Mach-O and PE, linking. The
indirect-call signature check of the interpreter has no native counterpart.
