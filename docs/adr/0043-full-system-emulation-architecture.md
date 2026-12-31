# Full-system emulation architecture inside `fission-emulator`

**Status:** Accepted, 2026-12-30; the module is experimental  
**Last verified:** 2026-12-31  
**Related:** [ADR 0044](0044-opt-in-pcode-jit-engine.md) (the opt-in JIT), [gap analysis](../plans/qemu-system-gap-analysis.md) (what is implemented, refused and tested, subsystem by subsystem)

## Title

Build cleanroom, pure-Rust full-system x86-64 emulation inside `crates/fission-emulator/src/system/` over the p-code interpreter.

## Context

`fission-emulator` provides user-mode emulation: ELF and PE loading, Linux and Windows high-level emulation, multi-ISA SLEIGH lifting, taint tracking, a symbolic shadow and time-travel debugging. Boot loaders, kernels and firmware need the layers below that: physical memory and devices, privileged processor state, page tables, interrupts and exceptions, and a boot protocol.

Repository invariants constrain the design:

- `#![cfg_attr(not(test), forbid(unsafe_code))]` in `fission-emulator`.
- No new production dependencies; no QEMU, Unicorn, Capstone or C/C++ runtime linked, bound, shelled out to or copied (`vendor/` is reference-only).
- One execution engine, the p-code interpreter (`crates/fission-emulator/AGENTS.md`, #1607).

The first version of the module stored much of what it did not implement: an unmodelled control bit, processor mode or firmware service was accepted and then had no effect, and the emulator went on with a wrong result. A review by execution replaced that by the rule in decision 3.

## Decision

1. **Extend the existing owner (`crates/fission-emulator/src/system/`).** No parallel emulator crate. Ordinary instructions run from the SLEIGH p-code the user-mode emulator runs, through the same `Emulator` and `MachineState`.

2. **Strict separation from user-mode HLE.** `LinuxEnv` and `WindowsEnv` are unchanged. A full-system guest is driven by `SystemRunner` over a `PcMachine` and has a `SystemEnv`, which answers no privileged operation. A guest that is run without the runner stops at the first one.

3. **A guest gets the architectural result, or the run stops and says why.**
   - The machine advertises (CPUID, capability registers, ACPI tables) only what works. One exception is forced: 64-bit mode makes x87, MMX, SSE and SSE2 mandatory, so CPUID reports them although some of their instructions are not implemented. Those stop the run, and `x86/cpuid.rs` lists them.
   - A guest that switches on, or steps into, something legal that is not modelled stops the run with `UnsupportedGuest`, which names the address and the reason. It is not stored and ignored.
   - What the architecture refuses raises the architectural exception or device error.
   - A firmware service that is not implemented returns `EFI_UNSUPPORTED` and is counted. A boot image that a loader cannot load as the image asks is an error.
   - Nothing a guest, a disk image or a firmware table contains may panic, loop without end, or make the host allocate without bound.

4. **Who owns what.**
   - `system/bus.rs`: physical RAM and ROM, non-overlapping MMIO and port ranges, and IRQ lines that are the OR of their drivers, with rises within a tick latched for edge-triggered inputs. `IoDevice` defines MMIO (1/2/4/8-byte) and port (1/2/4-byte) accesses, a required `reset`, `tick`, and `service_dma`, which `SystemBus::tick` calls once per tick with guest RAM only and which does a bounded amount of work per call. Unhandled accesses are counted.
   - `system/x86/`: privileged state (`regs`), CPUID, the page-table walker and TLB (`mmu`), segment loads, and the delivery of interrupts and exceptions. `insn` decodes the instructions that the runner executes itself, because their p-code carries no privilege check, no exception and no hidden processor state: privileged instructions, far transfers, `INT`, `IRET`, `SYSCALL`, `POPF`, port I/O, and `DIV`, whose divide error is an exception. It also holds back the few ordinary instructions whose p-code gives another result than a processor: `BSF` and `BSR` are executed, the others refused.
   - `system/step.rs`: one instruction either completes or raises its exception with the machine as it was before it.
   - `system/devices/`, `system/boot/`: each module states its own limits in its documentation.

5. **What the machine is.** One x86-64 processor in 64-bit mode under 4-level paging (4 KiB, 2 MiB and 1 GiB pages), or, with flat segments and without paging, in real mode, enough for a boot sector that stays in the first 64 KiB and takes no interrupt, or in 32-bit protected mode, enough for a Multiboot kernel that stays in ring 0 with its own descriptor tables and interrupts. No compatibility mode, no switch between modes, no XSAVE, no 5-level paging, no second processor.

6. **What we will not do.**
   - Link, embed or copy QEMU, Bochs, SeaBIOS or OVMF source code.
   - Put a compiler or `unsafe` in `fission-emulator`. ADR 0044 later added an opt-in JIT in a separate crate; `fission-emulator` itself still holds neither.
   - Change user-mode results or speed for the sake of this module.
   - Claim that an operating system boots before an unmodified one has booted under test.

## Consequences

- **No operating system has been booted on it.** The tests run hand-written machine code and small programs that clang builds. A Linux kernel and a few boot managers have been started by hand and got part of the way (the [gap analysis](../plans/qemu-system-gap-analysis.md) says how far). Expected values in the tests come from the Intel SDM and the device and firmware specifications, as the tests' authors read them. Small test guests have been compared with QEMU, and random instructions with a processor, by hand and once; no test in the repository repeats that. The module is experimental: `fission_cli boot` is a thin front end to it, nothing else in the product uses it, and its API may change in any release.
- A guest under system RAM runs only on the interpreter, one instruction at a time, with paging and device time for each. One run on a Linux CI runner gave 495 and 719 ns per instruction for two loops that take 114 and 88 ns in user mode. A desktop operating system is out of reach at that speed.
- Refusing instead of guessing means that a real kernel will stop early, at a named instruction. Each such stop is the next piece of work, chosen by evidence rather than by a list of features.
- A small UEFI 2.70 subset for boot loaders is included; services outside it return `EFI_UNSUPPORTED` (`crates/fission-emulator/src/system/boot/mod.rs`). OVMF-equivalent firmware and ACPI AML execution are outside the scope.
- Multiple processors, the rest of the 32-bit modes, XSAVE and PCI interrupt routing in ACPI are follow-up work, each only when a guest needs it.
