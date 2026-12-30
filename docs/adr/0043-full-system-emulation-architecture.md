# Full-system emulation architecture inside `fission-emulator`

**Status:** Proposed  
**Last verified:** 2026-12-30

## Title

Build cleanroom, pure-Rust full-system x86 emulation inside `crates/fission-emulator/src/system/` over the single p-code interpreter engine.

## Context

`fission-emulator` currently provides strong user-mode emulation (ELF and PE loading, Linux syscall/signal/dynlink/thread HLE, Win32 PEB/TEB/LDR/CRT/SEH/thread HLE, multi-ISA SLEIGH lifting, taint tracking, symbolic shadow, TTD, and `qemu_differential` / `native_differential` conformance suites).

It does **not** yet provide full-system emulation comparable to `qemu-system-x86_64` for booting unmodified OS kernels (Linux and Windows). See [`docs/plans/qemu-system-gap-analysis.md`](../plans/qemu-system-gap-analysis.md) for the subsystem-by-subsystem gap matrix.

The missing layers span:

- physical memory bus, ROM/MMIO dispatch, and Port I/O (`0x0000..=0xFFFF`),
- x86 privileged control registers (`CR0`/`CR2`/`CR3`/`CR4`/`CR8`), MSRs, descriptor tables (`GDTR`/`IDTR`/`LDTR`/`TR`), and dynamic CPU mode switching (Real, Protected 16/32, Compatibility, Long 64),
- hardware page-table walking (2-level, PAE, 4-level PML4, 5-level PML5), permissions (`U/S`, `R/W`, `NX`, `WP`, `SMEP`, `SMAP`), TLB invalidation (`INVLPG`, `CR3`), and exact `#PF` error codes,
- interrupt/exception/triple-fault delivery, `IRET`/`IRETD`/`IRETQ`, and `HLT` wakeup,
- core PC platform devices (8259A PIC, 8254 PIT, 16550A UART, MC146818 CMOS/RTC, 8042 PS/2 + A20, PCI config space),
- modern APIC/ACPI platform (LAPIC/x2APIC, IOAPIC, HPET, ACPI tables + PM timer),
- storage and console devices (IDE/ATA PIO, VirtIO-blk, VGA text / Bochs VBE framebuffer),
- kernel boot loaders (Linux `bzImage` direct boot protocol, later Multiboot / EFI PE32+ stub).

At the same time, repository invariants constrain the design:

- `#![cfg_attr(not(test), forbid(unsafe_code))]` in `fission-emulator`.
- Zero new production dependencies; no QEMU, Unicorn, Capstone, or C/C++ runtime linked, bound, shelled out to, or copied (`vendor/` is reference-only).
- Single execution engine policy (`crates/fission-emulator/AGENTS.md`, #1607): keep the p-code interpreter over cached `PreparedBlock`s rather than introducing a second JIT engine.

## Decision

1. **Extend the existing owner (`crates/fission-emulator/src/system/`).**  
   Do not create a parallel emulator crate. All full-system components live under `fission-emulator::system` and reuse `MachineState`, `Emulator`, `BlockCache`, `OsEnvironment`, and SLEIGH's existing x86 system-instruction p-code lift (`in`, `out`, `rdmsr`, `wrmsr`, `invlpg`, `invpcid`, `cpuid*`, `rdtsc`, `rdtscp`, `swapgs`, `syscall`, `sysret`, `sysenter`, `sysexit`, `GlobalDescriptorTableRegister`, `InterruptDescriptorTableRegister`, `LocalDescriptorTableRegister`, `TaskRegister`, `CR0`–`CR7`, `IF`).

2. **Strict separation from user-mode HLE.**  
   `LinuxEnv` and `WindowsEnv` continue serving user-mode ELF/PE analysis without change. Full-system execution uses a dedicated `SystemEnv` implementing `OsEnvironment` and backed by `SystemBus` + `X86SystemCpu`.

3. **Explicit, typed, fail-visible contracts.**
   - `IoDevice` defines MMIO (1/2/4/8-byte) and PIO (1/2/4-byte) read/write, `reset`, and `tick`.
   - `SystemBus` owns physical RAM/ROM, non-overlapping sorted MMIO regions, Port I/O routing, and IRQ line aggregation. Unhandled MMIO/PIO accesses are explicitly counted and logged rather than silently masquerading as valid device responses.
   - `X86Mmu` walks guest page tables in physical RAM inside `SystemBus` and produces typed `PageWalkFault` errors carrying the exact architectural `#PF` error code bits.
   - `X86SystemCpu` owns privileged state (`Cr0`, `Cr4`, `Efer`, MSRs, descriptor table registers, hidden segment caches, mode, pending IRQ/NMI state) and IDT/IVT dispatch.

4. **Split PR delivery with independent verification.**  
   Deliver incrementally across self-contained PRs:
   1. Gap analysis & this ADR.
   2. Physical memory bus, PIO/MMIO routing, IRQ lines, and `IoDevice` trait.
   3. Core PC platform devices (16550A UART, 8259A PIC, 8254 PIT, CMOS/RTC, 8042 PS/2 + A20, PCI config).
   4. x86 system architecture (`CR*`/`EFER`/MSRs, segmentation, MMU/TLB, extended CPUID, IDT/exceptions/triple-fault).
   5. Advanced platform devices (LAPIC/x2APIC, IOAPIC, HPET, ACPI tables + PM timer).
   6. Storage and console devices (IDE/ATA PIO, VirtIO-blk, VGA text + Bochs VBE).
   7. `SystemEnv` integration with `Emulator`, Linux `bzImage` direct boot loader, and bare-metal kernel differential checks against `qemu-system-x86_64` (used only as an external test oracle, never linked).
   8. Dynamic 16/32/64-bit mode switching, Multiboot loader, and Windows kernel bring-up foundations (XSAVE/XRSTOR, APIC/ACPI/HPET completeness, optional SMP roadmap).

5. **What we explicitly will not do.**
   - Will not link, embed, or copy QEMU/Bochs/SeaBIOS/OVMF source code into `fission-emulator`.
   - Will not add a JIT engine inside `fission-emulator` (if full Windows desktop boot later requires host-speed execution, that requires a separate owner ADR superseding #1607).
   - Will not weaken `forbid(unsafe_code)` or user-mode HLE determinism.
   - Will not claim Windows/Linux boot parity until an unmodified kernel boots under test and passes oracle checks.

## Consequences

- **Positive:**
  - Reuses Fission's existing safe-Rust SLEIGH decoder, p-code interpreter, softfloat, TTD, and observer stack.
  - Every subsystem is unit-tested in isolation before integration and verified with zero new dependencies.
  - Clear path from bare-metal serial kernels → minimal Linux `bzImage` boot → richer Linux/Windows kernel bring-up.
- **Accepted drawbacks / limits:**
  - Pure-Rust p-code interpretation is roughly 1–2 orders of magnitude slower than QEMU TCG on long OS boots; minimal Linux initrd kernels and targeted Windows kernel subsystems are realistic first targets, whereas full Windows 10/11 GUI desktop boot is throughput-bound under an interpreter.
  - Single-vCPU is targeted first; SMP (multi-vCPU INIT/SIPI/IPIs, cross-vCPU TLB shootdown, atomic bus ordering) is follow-up work.
  - UEFI firmware (OVMF-equivalent) and full ACPI AML execution are outside the initial milestones; direct Linux `bzImage` boot and cleanroom static ACPI tables come first.
