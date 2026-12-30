# Full-system emulation: what exists, what is refused, what is missing

**Date:** 2026-12-31  
**Related ADRs:** [ADR 0043](../adr/0043-full-system-emulation-architecture.md), [ADR 0044](../adr/0044-opt-in-pcode-jit-engine.md)

This document compares `crates/fission-emulator/src/system/` with what `qemu-system-x86_64` provides to an unmodified operating system. The module is experimental; `fission_cli boot` runs it.

**Read this first.** No operating system has been booted on the module, and no result has been compared with QEMU, which appears here only as the description of the goal. A few unmodified boot programs have been started by hand and got part of the way; [Evidence](#evidence) says how far. The module arrived as a stack of pull requests (#3215 to #3377) whose own status notes in this file claimed more than the code did; a review by execution corrected both, and this version replaces those notes. [What was taken out](#what-was-taken-out) lists what those notes name and the module no longer does.

## Subsystems

"Refused" means that the run stops with `UnsupportedGuest` and names the reason, or that the guest gets the architectural or specified error. Each module's documentation has the complete list.

| Subsystem | Implemented | Refused or absent |
|---|---|---|
| Physical bus (`bus.rs`) | Sparse RAM, ROM, MMIO, ports, IRQ lines as the OR of their drivers, DMA to RAM only, counts of unhandled accesses | DMA to anything but RAM is an error the device reports |
| Processor modes (`step.rs`) | 64-bit mode; without paging, 32-bit protected mode with flat segments (what a Multiboot loader hands over), whose kernel may load its own `GDT`, `IDT` and segment registers; without paging, interrupts or descriptor tables, real mode with every segment at zero (a boot sector that prints and powers off) | Every change of mode, compatibility mode, 16-bit protected mode; in 32-bit protected mode control registers, `LTR`, segments that are not flat, segment registers on the stack, far calls and returns; in real mode also segment loads, interrupts, exceptions and string I/O |
| Control registers and MSRs (`x86/regs.rs`) | `CR0`, `CR2`, `CR3`, `CR4`, `CR8`, `EFER`, `STAR`, `LSTAR`, `SFMASK`, the `SYSENTER` MSRs, `FS`/`GS` bases, `PAT`, the fixed MTRRs (whose memory types change no result), `MCG_CAP` and `MCG_STATUS` with no bank, `IA32_APIC_BASE`, the TSC; `SYSCALL`, `SYSRET`, `SYSENTER` and `SYSEXIT` between 64-bit levels | An unknown MSR raises `#GP`; `SYSRET` and `SYSEXIT` to compatibility mode, `CR0.TS`, `CR0.EM`, `DR7` breakpoints and moving or disabling the local APIC stop the run |
| Paging (`x86/mmu.rs`) | 4-level, with 4 KiB, 2 MiB and 1 GiB pages, `U/S`, `R/W`, `WP`, `NX`, `SMEP`, `SMAP`, reserved bits, accessed and dirty bits, `INVLPG`, `CR3` and global-page flushes | An access under 32-bit or PAE paging stops the run; 5-level paging and `PCID` are not advertised |
| Interrupts and exceptions (`x86/interrupts.rs`) | 64-bit IDT delivery, `IST` and `RSP0` stacks, error codes, `#DF`, triple fault, `IRETQ`, the interrupt shadow, `HLT` wake-up; an instruction that faults restarts from unchanged state. In 32-bit protected mode the same through 32-bit gates and `IRETD`, for a kernel that stays in ring 0 | Real-mode IVT, 16-bit gates, task gates, and in 32-bit protected mode a change of the privilege level (no 32-bit `TSS`), stop the run. NMI, `#DB`, `#AC`, `#NM`, `#MC` and `#XM` are never raised. Not refused, and wrong for a guest that depends on them: alignment faults of `MOVAPS` and `CMPXCHG16B`, SSE with `CR4.OSFXSR` clear |
| CPUID (`x86/cpuid.rs`) | Only features that work, among them `CMPXCHG16B`, `POPCNT` and x2APIC; one logical processor | No SSE3 or later, XSAVE, AVX, TSC deadline, invariant TSC or `MONITOR`. 64-bit mode makes x87, MMX, SSE and SSE2 mandatory, so they are reported although 18 of their instructions stop the run (`PSHUFW`, `MASKMOVQ`, `MASKMOVDQU`, `MOVDQ2Q`, and the x87 transcendentals, remainders, `FSCALE`, `FXTRACT` and BCD transfers); the module documentation lists them |
| Interrupt controllers | 8259A pair with edge and level inputs, I/O APIC with Remote IRR, local APIC as xAPIC or x2APIC | An NMI, SMI, INIT or start-up message to the processor stops the run; the 8259A output does not pass through LINT0; no TSC-deadline timer |
| Timers and ACPI | 8254, HPET with legacy replacement (no FSB delivery), PM timer, soft-off, reset. RSDP, RSDT, XSDT, FADT, MADT, MCFG, HPET and a DSDT with `_S5_` | No PM1 event block, FACS, `_PRT` or PCI root bridge, so no PCI interrupt routing through ACPI; the RTC stands still |
| PCI | Mechanism 1 and ECAM at `0xB000_0000`, functions at fixed addresses, INTx | No capability is listed, no MSI (`PcMachine::deliver_msi` is a host-side injection helper); Command bits do not gate anything |
| Storage | ATA PIO, one AHCI port, NVMe 1.4 with one I/O queue pair, virtio-blk over MMIO | No NCQ, ATAPI, hot plug or SGLs; an unknown command fails as its specification says |
| Network, USB, display | virtio-net as a loopback; xHCI with an empty root hub; VGA text mode; a framebuffer described by the UEFI graphics protocol | No host network; no USB device or transfer, and no Supported Protocol capability, without which Linux gives the controller up; no VBE or graphics modes |
| Boot (`boot/`) | bzImage through the 64-bit entry (protocol 2.12 or later); Multiboot 1 images with load addresses in the header or in the form of a 32-bit ELF executable; GPT, read-only FAT32 and PE32+ loading; the UEFI subset listed in `boot/mod.rs`, behind one physical memory map, with events and timers that a program checks or waits for, `SetVirtualAddressMap` and `ConvertPointer` | Multiboot modules and Multiboot 2; calling the notification function of a UEFI event, which stops the run; `LoadImage`, `StartImage`, `GetInfo`, `SetInfo`, writes to files; Secure Boot; GPT checksums are not verified |
| Processors | One. MADT and `fw_cfg` say one, and `boot --cpus` accepts nothing else | No INIT/SIPI, no IPIs to another processor |
| Speed | The interpreter. The opt-in `fission-jit` (ADR 0044) compiles register-only blocks of 64-bit guests in flat memory, on Linux and Windows x86-64 and macOS AArch64 | The JIT is off for any guest with system RAM or firmware, so no boot runs on it and `boot --jit` only prints a warning. No speed-up is claimed. The system interpreter took 4 and 8 times the user-mode time for two loops, in one run on a CI runner. It keeps 1,024 lifted instructions: hot code beyond that, such as BLAKE2s in the Linux kernel, took about 12 µs for each |

`PcMachine::standard_modern` wires these devices, the ACPI tables and the firmware together. It is not equivalent to a QEMU machine type.

## Evidence

| What | Where | Independent of the code? |
|---|---|---|
| Processor: privilege, exceptions, paging, refusals, instruction restart | `tests/integration/system_x86/` | Expected values are the Intel SDM's, written by hand |
| Devices driven the way a guest driver does it, and a randomized guest that must not panic or hang them | `tests/integration/system_devices/` | Expected values are the device specifications' |
| Boot loaders and firmware, also on mutated images and with bad arguments | Unit tests in `src/system/boot/` | Images are built by the tests |
| Three programs that clang and lld build during the test: a UEFI application, a kernel in a synthetic bzImage and a Multiboot ELF kernel | `a_clang_built_uefi_test_program_runs_to_reset_system`, `a_clang_built_test_kernel_runs_from_the_bzimage_loader`, `clang_multiboot1_elf32_matches_qemu_serial_output_if_available` (which also runs QEMU where it is installed; the CI runners have none) | A real compiler's code; the programs are the tests' own. Ignored on macOS, where Xcode has no lld |
| Compiled code against the interpreter, and against an evaluator written from the p-code manual | `tests/integration/jit_differential.rs`, `crates/fission-jit/tests/differential.rs` | Two implementations agree; both could share a misreading |

CI runs the emulator's tests on Linux only; those of the system module and the JIT run a second time with the `jit` feature. The tests of `fission-jit` also run on Windows before a merge and on macOS after it.

Done by hand during the review on 2026-12-30, on CI runners, before the pull requests from #3299 on were merged into the reviewed code. It has not been repeated since, the test suite repeats none of it, and it is no claim of support:

- Unmodified boot programs, stopped by a time limit unless this says otherwise. A Linux 7.0 kernel (Ubuntu's `7.0.0-1018-aws`) with a serial console decompressed itself and printed its log into the set-up of the memory allocator, after 1.2 billion instructions and 33 minutes. Loaded without its decompressor, and with `SystemRunner::cycles_per_instruction` at 50, it finished its initialization after 1.4 billion instructions: it found the NVMe disk, loaded its built-in certificates, and stopped because it had been given no root file system. At the default of 1000 it got as far as its timers and then did nothing but handle its 1 kHz timer interrupt. It reported what the table above says is missing: PCI interrupt routing, ACPI fixed events and an xHCI root hub. (For that run the table of lifted instructions was enlarged to 131,072 entries.) GRUB 2.12 and Limine 8.7.0 started from a FAT32 image and reached their command line and menu. Memtest86+ 7.00, from the bzImage loader, was in the first of its tests; as a UEFI application it found no screen resolution it could use. A Linux kernel as a UEFI application, shim and rEFInd printed nothing in 10 to 25 minutes.
- About 250 operations of MMX, SSE to SSE4.2, x87, `POPCNT` and `CMPXCHG16B` on six sets of operands, against the processor of the runner. The results agree but for the instructions that stop the run.

Never done: a boot to user space; a run of a firmware image; a comparison with `qemu-system-x86_64`; a fuzzing campaign.

## What was taken out

These were merged into `main` between #3215 and #3377 and gave a guest wrong results without a word. Each needs the test that is named, and more, before it comes back.

| Feature | Why it is not here | What happens now |
|---|---|---|
| JIT for paged guests, with loads and stores through a TLB (#3300) | The differential tests of this branch, run on `main`: code that the interpreter overwrites went on running in its old form (`code_the_interpreter_overwrites_is_not_run_again`), and timer interrupts arrived at other instructions than with the interpreter (`a_timer_interrupts_at_the_same_instruction`). Random programs without page faults did agree | Such guests are interpreted (ADR 0044) |
| Calls and returns through inline caches in compiled code (#3301) | They load and store the return address, so they need the memory path above | An indirect branch, a call or a return ends the compiled block |
| `XSAVE`, `XRSTOR`, `XCR0` and AVX state (#3321, #3356, #3363) | `XSAVE` stored a header and zeroes in place of the registers, and `XRSTOR` restored nothing | Not advertised; the instructions raise `#UD` |
| USB keyboard reports (#3299, #3375) | No guest could receive one: the machine never ran the xHCI rings, and a test had to hand the controller the address of the transfer ring. Port 1 showed a device that answered nothing | Every port is empty |
| More than one processor (#3317) | The other processors got start-up messages and ran nothing | An error from the loader; a start-up message stops the run |
| Changing the processor mode while running, and 32-bit and PAE paging | The decoder changed, but code outside 64-bit mode ran without segment bases and limits | The run stops |
| 32-bit interrupts that change the privilege level (#3374) | `IRETD` to ring 3 went on without a look at the descriptors, and an interrupt from ring 3 stayed on the stack of ring 3 | The run stops. The rest of 32-bit delivery is here, with the checks of gates and segments that it lacked (`tests/integration/system_x86/flat32.rs`; seven of its eight tests were run on `main`, and none passed) |

## Next, when a guest needs it

An unmodified Linux kernel with a serial console is the first useful target. Give it an initial RAM disk or a root file system, and take the first wrong result or `UnsupportedGuest` stop as the next task. From the table above the likely order is PCI interrupt routing or MSI, a real-time clock that advances, and XSAVE. Running guests with system RAM on the JIT needs an owner decision (ADR 0044, Consequences).
