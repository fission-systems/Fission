# QEMU-System Gap Analysis & Split-PR Implementation Plan

**Date:** 2026-12-30  
**Related ADR:** [ADR 0043](../adr/0043-full-system-emulation-architecture.md)  
**Baseline commit:** `b846b4f3d`

This document records the measured architectural gap between `crates/fission-emulator` today and `qemu-system-x86_64` for running full operating systems (Linux and Windows), and tracks the split-PR sequence to close it in pure safe Rust.

## What `fission-emulator` already has

Inspected directly in `crates/fission-emulator/` and `crates/fission-sleigh/specs/languages/x86/`:

- **User-mode engine:** p-code interpreter over cached `PreparedBlock`s (`src/interp.rs`, `src/block_cache.rs`), closure-threaded compact ops (`interp::Threaded`), pure-Rust IEEE 754 softfloat (`src/softfloat.rs`), `#![cfg_attr(not(test), forbid(unsafe_code))]`.
- **User-mode OS HLE:** Linux ELF loader, dynamic linker, syscalls, signals, cooperative tasks (`src/os/linux/`); Windows PE loader, PEB/TEB/LDR, CRT, legacy APIs, cooperative threads, SEH (`src/os/windows/`).
- **SLEIGH x86 decoding:** `x86:LE:16:Real Mode`, `x86:LE:16:Protected Mode`, `x86:LE:32:default`, `x86:LE:64:default` already define and lift `CR0`–`CR7`, `XCR0`, `IDTR`, `GDTR`, `LDTR`, `TR`, `in`, `out`, `rdmsr`, `wrmsr`, `invlpg`, `invlpga`, `invpcid`, `sysenter`, `sysexit`, `syscall`, `sysret`, `swapgs`, `cpuid*`, `rdtsc`, `rdtscp`, `swi`, `clts`, `xsave*`/`xrstor*`, `cli`, `sti`, `hlt`, `iret*`.
- **Verification harnesses:** `tests/native_differential/` (vs host CPU), `tests/integration/qemu_differential/` (12+ ISAs vs QEMU user-mode, judged against manuals).
- **Processor userops (`src/os/env.rs`):** only baseline `cpuid` leaves `0..=1` (`GenuineIntel`, FPU/TSC/MSR/PAE/CX8/CMOV/MMX/FXSR/SSE/SSE2), `rdtsc`, barriers/hints, and Cortex-M system registers.

## Gap matrix: `fission-emulator` vs `qemu-system-x86_64`

| # | Subsystem | `fission-emulator` today | `qemu-system-x86_64` requirement | Severity | Target PR |
|---|---|---|---|---|---|
| 1 | Physical bus & PIO/MMIO | Flat virtual `PageMap` (`src/pcode/page_map.rs`); `BareMetalEnv::mmio_regions` only logs and returns `0`; `in`/`out` unanswered. | Physical RAM/ROM, non-overlapping MMIO dispatch, Port I/O `0x0000..=0xFFFF`, IRQ aggregation, DMA. | Critical | PR 2 |
| 2 | Legacy PC platform devices | None. | 8259A dual PIC, 8254 PIT, 16550A UART (COM1–4), MC146818 CMOS/RTC, 8042 PS/2 + A20 gate, PCI host bridge (`0xCF8`/`0xCFC`). | Critical | PR 3 |
| 3 | Control regs, MSRs & segmentation | Raw SLEIGH register storage only; `rdmsr`/`wrmsr` and descriptor-table userops unanswered; no side effects on `CR0`/`CR3`/`CR4`. | `CR0`/`CR2`/`CR3`/`CR4`/`CR8`, `EFER`, `STAR`/`LSTAR`/`CSTAR`/`SFMASK`, `SYSENTER_*`, `FS_BASE`/`GS_BASE`/`KERNEL_GS_BASE`, `PAT`, `APIC_BASE`, GDT/LDT/IDT/TSS descriptor parsing & hidden caches. | Critical | PR 4 |
| 4 | Hardware MMU & TLB | Virtual-only R/W/X `PageMap`; no page-table walk; no `#PF` error code or `CR2`; `invlpg`/`invpcid` unanswered. | 2-level 32-bit, PAE 3-level, PML4 4-level, PML5 5-level walks; 4KB/2MB/4MB/1GB pages; `U/S`, `R/W`, `NX`, `WP`, `SMEP`, `SMAP`; A/D bits; TLB + `INVLPG`/`CR3`/`PGE`/`PCID` invalidation. | Critical | PR 4 |
| 5 | Interrupts, exceptions & rings | `GuestTrap` halts (or user-mode `SIGSEGV`/SEH). No IDT dispatch, hardware IRQ queue, `IF` gating, `#DF`/triple fault, or `IRET` ring return. | Real-mode IVT, 32-bit & 64-bit IDT gates, TSS/IST stack switching, error-code pushes, `IF`/`STI` shadow, NMI, `#DF`/triple fault, `HLT` sleep/wake, `SYSCALL`/`SYSRET`/`SYSENTER`/`SYSEXIT`/`SWAPGS`. | Critical | PR 4 & PR 7 |
| 6 | Extended CPUID & XSTATE | `cpuid` leaves `0..=1` only; no extended leaves (`0x8000_0000..`), leaf `0x7`/`0xB`/`0xD`/`0x4000_0000`; no `rdtscp`/`xgetbv`/`xsetbv`. | Full CPUID hierarchy reporting only actually implemented features (LM, NX, SYSCALL, 1GB pages, x2APIC, TSC-deadline, XSAVE, etc.), `rdtscp`, `xgetbv`/`xsetbv`, `XCR0`. | High | PR 4 & PR 8 |
| 7 | APIC, HPET & ACPI | None. | Local APIC (xAPIC MMIO `0xFEE00000` + x2APIC MSRs), I/O APIC (`0xFEC00000`), HPET (`0xFED00000`), ACPI RSDP/RSDT/XSDT/FADT/MADT/MCFG + PM timer/reset. | Critical | PR 5 |
| 8 | Storage & console/display | None. | IDE/ATA PIO (`0x1F0..=0x1F7`, `0x3F6`), VirtIO-blk (`virtio-blk` v1.x), VGA text mode (`0xB8000` + CRTC) and Bochs VBE linear framebuffer. | Critical | PR 6 |
| 9 | Kernel boot protocols | ELF/PE/flat raw binary loaders only. | Linux `bzImage` direct boot protocol (`boot_params`, E820, cmdline, initrd), Multiboot1/2, and UEFI/PE32+ stub for Windows bootmgr/ntoskrnl. | Critical | PR 7 & PR 8 |
| 10 | Dynamic CPU mode switching | Single static SLEIGH language per `Emulator` instance. | Seamless Real 16 ↔ Protected 16/32 ↔ Compatibility ↔ Long 64 transitions triggered by `CR0.PE`, `EFER.LME`/`CR0.PG`, and `CS.L`/`CS.D` reloads. | Critical | PR 8 |
| 11 | Multi-vCPU SMP | Single vCPU only. | Multiple vCPU execution contexts, INIT/SIPI/SIPI startup, APIC IPI delivery, atomic memory ordering, cross-vCPU TLB shootdowns. | High | Post-PR 8 |
| 12 | Execution throughput | P-code interpreter (~1–2 orders of magnitude slower than TCG; JIT removed in #1607 per `AGENTS.md`). | Fast block execution with inline TLB + direct TB chaining (TCG-class) for multi-billion-instruction desktop OS boots. | High (Windows GUI) | Interpreter opts first; JIT requires owner ADR |

## Split-PR Roadmap

Each PR is independently buildable, tested, and follows `#![forbid(unsafe_code)]`, zero new production dependencies, and clean ownership inside `crates/fission-emulator/src/system/`:

1. **PR 1 (this PR):** Gap analysis + ADR 0043.
2. **PR 2:** `system::bus` — `IoDevice` trait, physical RAM/ROM, MMIO/PIO dispatch, IRQ lines, unhandled access accounting.
3. **PR 3:** `system::devices::{uart16550, pic8259, pit8254, cmos_rtc, ps2, pci}` — core legacy PC platform devices.
4. **PR 4:** `system::x86::{regs, cpuid, mmu, interrupts}` — control regs, MSRs, segmentation, 2/3/4/5-level paging + TLB, extended CPUID, IVT/IDT dispatch & triple-fault detection.
5. **PR 5:** `system::devices::{lapic, ioapic, hpet, acpi}` — xAPIC/x2APIC, IOAPIC, HPET, ACPI table builder + PM timer.
6. **PR 6:** `system::devices::{ata, virtio_blk, vga}` — ATA PIO disk, VirtIO-blk virtqueue DMA device, VGA text / Bochs VBE framebuffer.
7. **PR 7:** `system::env` + `system::boot::linux_bzimage` — `SystemEnv` wired into `Emulator`, Linux `bzImage` loader, bare-metal x86-64 kernel integration tests & external differential comparison against `qemu-system-x86_64` COM1 output.
8. **PR 8:** Dynamic Real/Protected/Long mode switching, Multiboot loader, XSAVE/XRSTOR/XCR0 & Windows kernel bring-up foundations.

## Verification Strategy

- **Unit & hardware-sequence tests:** every device and MMU mode tested against Intel/AMD SDM and OSDev/datasheet programming sequences (PIC ICW1–ICW4, PIT latch/modes, 16550A DLAB/FIFO/loopback/IRQs, PCI CF8/CFC probing, ACPI checksums, page-table permission/NX/WP/SMEP/SMAP/A/D/huge-page matrices, IDT/IST/ring-transition/double-fault/triple-fault frames).
- **External oracle (test-only):** where `llvm-mc` and `qemu-system-x86_64` are present, compare minimal bare-metal kernel serial (COM1) output byte-for-byte.
- **No regressions to existing engine:** `cargo nextest run -p fission-emulator`, `cargo clippy -p fission-emulator --locked -- -D warnings -A clippy::style -A clippy::complexity`, `cargo fmt --all --check`, and `cargo xtask preflight` on every PR.

## Implementation Status (PR #3215 – #3250)

| Subsystem | PR(s) | Status & Evidence |
|---|---|---|
| Physical bus, RAM/ROM/MMIO/PIO, IRQ | #3216 | Implemented (`system::bus`), CI passed |
| Legacy PC devices (UART/PIC/PIT/CMOS/PS2/PCI) | #3218 | Implemented (`system::devices`), CI passed |
| x86 control regs, MSRs, MMU (2/3/4/5-level), CPUID, IVT/IDT | #3219, #3224 | Implemented (`system::x86`), CI passed |
| APIC, IOAPIC, HPET, ACPI (`RSDP`/`RSDT`/`XSDT`/`FADT`/`MADT`/`MCFG`/`HPET`/`DSDT` `_S5_`) | #3220, #3246 | Implemented; all 8 ACPI checksums verified |
| Storage, net, display, firmware (`ATA`/`AHCI`/`NVMe 1.4`/`VirtIO-blk`/`VirtIO-net`/`VGA`/`fw_cfg`/`xHCI 1.1`+Event Ring) | #3221, #3228, #3230, #3236, #3244, #3245 | Implemented (`system::devices`), `system::` 47/47 passed |
| PCIe ECAM (`0xB000_0000`) & 64-bit MSI → `LocalApic` | #3243 | Implemented (`pci.rs`, `machine.rs`), CI passed |
| Runtime loop, `SystemEnv`, `SystemBusRamAdapter`, Real Mode QEMU parity | #3222, #3223, #3225, #3226 | `real_mode_boot_sector_matches_qemu_serial_output` matches `qemu-system-x86_64` (`"FISS\n"` + S5) |
| Dynamic mode switching (`Real16↔Prot32↔Long64`), `XSAVE`/`XRSTOR`, SMP (`INIT`/`SIPI`/TLB shootdown) | #3227, #3230 | Implemented (`mode_switch.rs`, `smp.rs`), tests passed |
| Boot protocols (`bzImage`, Multiboot1, UEFI 2.70 PE32+ loader, BootServices/RuntimeServices/ConOut/GOP + Win64 trap dispatch) | #3222, #3223, #3229, #3237, #3241, #3242 | Live x86-64 EFI stub ran `OutputString` → `GOP` → `AllocatePages` → `GetMemoryMap` → `ExitBootServices` → S5 |
| Opt-in `fission-jit` (ADR 0044: Win64 x86-64 + AArch64 `MAP_JIT`, RegCache, SoftTLB, IBTC, TB fusion, `1 KiB` regs) | #3231–#3235, #3238–#3240, #3247–#3250 | Apple Silicon: `1,000,000 TBs / 0.53 ms (1,886.3 M TBs/s)`; `x86_64` Linux CI (PR #3240) 4/4 shards passed; `fission-emulator --features jit` `0/33 → 33/33 (100% native)`, `forbid(unsafe_code)` + `wasm32-wasip1` clean |

### Remaining External Items
1. Unmodified real Windows (`bootmgfw.efi`/`winload.efi`/`ntoskrnl.exe`) and Linux (`bzImage` + initrd) guest images are not present in this repo and have not been booted end-to-end yet.
2. Sequential merge of stacked PRs #3215–#3279 and formal Linux revalidation for `formal/registry` `source_sha256` (root `Cargo.toml` added `crates/fission-jit`; `formal.yml` is observational).

### Additional Hardening & Bug Fixes (PR #3251 – #3279)
- **#3251:** Gap matrix refresh + `fission-workspace-hack` integration (`Tests (Linux)` core 1–3/3 green on `x86_64`).
- **#3252:** xHCI HID keyboard transfer ring (`TRB_NORMAL` + `TRB_TRANSFER_EVENT`).
- **#3253:** `PcMachine::standard_modern` QEMU-`q35`-equivalent preset wiring `fw_cfg`, `AHCI`, `NVMe 1.4`, `VirtIO-blk`/`net`, `xHCI 1.1`, PCIe ECAM + 64-bit MSI, ACPI v2 `HPET`/`DSDT _S5_`, UEFI 2.70.
- **#3254:** Exact cycle accounting across chained TBs (`x86_64` + `aarch64`), safe `try_run_cached_tb`, `CR3`/`CR0.{PG,PE}`/`CR4.PGE` JIT flush, and native self-chaining `Branch`/`CBranch` loop TBs (400,006 real x86-64 guest insns verified).
- **#3255:** Cross-page/end-of-RAM alignment fast-path guards + `JitEngine::run_block_with_ram` (`64 KiB / 8,192 u64 loads` in `0.109 ms = 576 MiB/s`, `misses=16` / `99.80%` hit rate on Apple Silicon).
- **#3256:** `CPUID.0DH` XSAVE, dynamic `OSXSAVE` mirroring `CR4.OSXSAVE`, `logical_cpus`, and `IA32_FEATURE_CONTROL` (lock `#GP`) / `IA32_PLATFORM_ID` / `IA32_DEBUGCTL`.
- **#3257:** UEFI 2.70 `EFI_LOADED_IMAGE_PROTOCOL`, `HandleProtocol`, `Stall`, `CopyMem`, `SetMem`, and `SetVirtualAddressMap`.
- **#3258:** `JitIoBus` disjoint MMIO callback routing bypassing `SoftTlb`.
- **#3259:** Safe `SystemBusJitIo` bridge wiring `fission-jit` directly to `PcMachine::standard_modern` RAM + live MMIO (`AHCI`/`NVMe`/`xHCI`/`ECAM`/`LAPIC`) under `#![forbid(unsafe_code)]`.
- **#3260:** Cleanroom GPT (UEFI 2.70 §5.3) parser and read-only FAT32 (8.3 + LFN + multi-cluster) ESP loader (`load_efi_boot_image`).
- **#3261:** UEFI `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` + `EFI_FILE_PROTOCOL` (`OpenVolume`, `Open`, `Close`, `Read`, `GetPosition`, `SetPosition`).
- **#3262:** UEFI `EFI_BLOCK_IO_PROTOCOL` (`Reset`, `ReadBlocks`, `WriteBlocks`, `FlushBlocks` + `EFI_BLOCK_IO_MEDIA`).
- **#3263:** One-shot `prepare_uefi_disk_boot` pipeline and full live x86-64 GPT/FAT32/PE32+ boot test on `PcMachine::standard_modern` (`x86_64` Linux CI: 17 pass, 0 test/lint failures).
- **#3264:** UEFI `ConIn` FIFO keystroke queue (`Reset`/`ReadKeyStroke`/`EFI_NOT_READY`), `StdErr -> ConOut`, and `ConOut::{Reset, TestString, ClearScreen}`.
- **#3265:** Full regression sweep (`fission-jit` **20/20** in `0.11s`, `fission-emulator --features jit --lib` **582/582** in `0.76s`, `doc_drift`/`ci_hygiene`/`owner_boundaries`/`pass_gate_patterns` green).
- **#3266:** IEEE 802.3 `efi_crc32` table headers for `SystemTable`/`BootServices`/`RuntimeServices` + `BootServices::CalculateCrc32`.
- **#3267:** UEFI `OpenProtocol`/`CloseProtocol`, `RuntimeServices::GetTime`, and `ResetSystem`.
- **#3268:** `SystemRunner` honoring `RuntimeServices::ResetSystem` (`EfiResetShutdown` → `powered_off`, Cold/Warm/Platform → `reset_requested`).
- **#3269:** UEFI Event services (`CreateEvent`/`SetTimer`/`WaitForEvent`/`SignalEvent`/`CloseEvent`/`CheckEvent`), `LocateHandle`, and `LocateHandleBuffer`.
- **#3270–#3279:** Self-audit hardware/firmware bug fixes: FAT32 LFN NUL sub-slice termination (`#3270`), UEFI `FileProtocol`/`BlockIo` pool-allocated non-overlap (`#3271`), NVMe `Identify CNS=0x02` + `NSID=1` check (`#3272`), AHCI `P0_TFD` clear + `FLUSH CACHE EXT` + `GHC.HR` reset (`#3273`), xHCI `CRCR` 16B alignment + `TRB_LINK` + HID reset (`#3274`), VirtIO-net 64-bit queue `_HI`/`_LO` + reset IRQ deassert (`#3275`), VirtIO-blk multi-descriptor SG + reset IRQ deassert (`#3276`), VirtIO-net TX/RX SG chains (`#3277`), `PcMachine::standard_modern` `MADT` `cpu_count` parity (`#3278`), and `Pe32PlusEntry::parse` overflow-safe `e_lfanew` bounds check (`#3279`).
- **#3280–#3283:** Deep OS-boot runtime audit + real compiler-generated guest verification:
  - **#3280:** `read_space_readonly` delegating to `system_ram` (fixing `HLT`/`STI`/`IRETQ` detection on real OS boots), `FS_OFFSET`/`GS_OFFSET` sync on `WRMSR(IA32_FS_BASE/GS_BASE)` & `SWAPGS`, authoritative live `IF` register (no stale `rflags.IF` OR), `STI` 1-insn interrupt shadow, full 5-qword `IRETQ`/real-mode `IRET` unwind, and live `SYSCALL`/`SYSRETQ` flag packing.
  - **#3281:** UEFI `RaiseTPL`/`RestoreTPL`/`SetWatchdogTimer`/`GetNextVariableName`/`QueryVariableInfo` table entries, `AllocatePages` `EfiMemoryType` preservation + dynamic coalescing `GetMemoryMap`, ACPI v2 `FADT` `X_PM1a_CNT_BLK`/`X_PM_TMR_BLK` GAS blocks, HPET IRQ deassert on W1C, and I/O APIC edge-triggered deduplication.
  - **#3282:** Real `clang -target x86_64-unknown-windows` + `lld-link /subsystem:efi_application` PE32+ boot exposed & fixed `EFI_SYSTEM_TABLE` `ConOut` (`+0x38`→`+0x40`) / `StdErr` (`+0x48`→`+0x50`), `EFI_RUNTIME_SERVICES::QueryVariableInfo` (`+0x70`→`+0x80`, 144B table), PE32+ `.reloc` (`DIR64`/`HIGHLOW`/`ABSOLUTE`), and COFF `.bss` zero-fill.
  - **#3283:** Real `clang -target x86_64-unknown-none-elf` + `ld.lld` + `llvm-objcopy` bare-metal 64-bit Linux `bzImage` boot test under 4-level PML4 2 MiB huge-page paging (`CR0.PG=1`) on `PcMachine::standard_modern`.
- **#3284, #3292–#3297:** Kernel fault delivery, full-system JIT over `system_ram`, SMC guard, unified boot driver:
  - **#3284:** In-guest `#PF` (vector 14) IDT delivery with faulting `RIP`/`CR2`/error code, live `RFLAGS`/`SMAP` `AC` forwarding in `SystemBusRamAdapter`, and `SystemRunner::with_mode_switcher`.
  - **#3292:** Removed `system_ram.is_none()` blocker in `SystemRunner::with_jit` (4-level PML4 `CR0.PG=1` 100k-iteration loop self-chained natively in `<= 120` bursts).
  - **#3293:** Kept `Load`/`Store` inside JIT TBs on `CR0.PG=0` identity-mapped guests via `SystemBusJitIo` with O(1) `code_bounds` SMC flush (2,000-qword copy+checksum loop in `<= 20` bursts).
  - **#3294:** Multiboot1 `.bss` zero-fill (`[load_end_addr, bss_end_addr)`) + self-modifying loop SMC flush regression test.
  - **#3296–#3297:** Unified `boot_system_bytes` / `boot_system_file` / `detect_boot_kind` driver (`system/boot/driver.rs`) verified with real `clang`+`lld-link` Win64 PE32+ (standalone & GPT+FAT32 ESP disk) with `use_jit: true`, Linux `bzImage` (`CR0.PG=1`), and Multiboot1.
- **#3298–#3425 (all merged to `main`):**
  - **#3298–#3299:** 16 MiB UEFI heap floor on `>= 32 MiB` RAM (reserving 15 MiB for `bootmgfw.efi`), removed 4 MiB cap, `hlt` return sentinel, and `EfiAllocateType::Address` full interval-overlap guard; full stack `#3215`–`#3299` merged (`e415e40c6`).
  - **#3300:** Paged `CR0.PG=1` `Load`/`Store` TBs inside opt-in JIT (`PagedJitState`/`PagedJitOutcome`), cross-page pre-translation, physical SMC guard (catches higher-half virtual-alias writes), and exact `#PF` undo-log rollback.
  - **#3301:** Native direct `Call` chaining and inline `IBTC` dispatch for `CallInd`/`BranchInd`/`Return` across both `x86_64` and `aarch64` backends (`1,000`-iteration `call`/`callind`/`ret` loop under 4-level PML4 in `<= 25` bursts; `quick-release` runs all 8 full-system JIT tests in `0.08s`).
  - **#3302:** `RuntimeServices::GetNextVariableName` (UEFI 2.70 §8.2) over sorted `BTreeMap` NVRAM store.
  - **#3303:** Fixed `LGDT`/`LIDT` `SystemBusRamAdapter` self-deadlock, SLEIGH `m64` loaded-value vs pointer mismatch (`load_descriptor_table`), and `LTR` `checked_add`/paged read.
  - **#3304:** Software interrupts (`INT1`/`INT3`/`INT imm8`) delivered through `deliver_interrupt` + missing x86 system userops (`invlpga`, `clflush`, `monitor*`, `mwait*`, `tpause`, `rdpmc`, `LocalDescriptorTableRegister`).
  - **#3305 (`e61def008`):** Thin `fission_cli boot` subcommand + opt-in `jit` feature on `fission-cli` (default OFF).
  - **#3307 (`e0feb8ffc`):** Fixed P0 JIT `Fallback` partial-state corruption via `undo_log` rollback and `fallback_pcs` skip-list; added ELF32 `PT_LOAD` loader + 3-way QEMU differential test (`clang` Multiboot1 ELF32 matches `qemu-system-x86_64 -machine q35`, interpreter, and opt-in JIT byte-for-byte: `"MB1=OK BSS=OK SUM=000003E8\n"`).
  - **#3308 (`76c8a3933`) & #3309 (`9d0f05c22`):** 32/64-bit `IntCarry`/`IntSCarry`/`IntSBorrow` and 1/2/4/8-byte `IntSLess`/`IntSLessEqual` lowering across both `aarch64` and `x86_64` backends.
  - **#3310 (`ee11dbe18`):** Real UEFI 2.70 §7.1 per-event state (`CreateEvent`, `SetTimer`, `SignalEvent`, `CloseEvent`, `CheckEvent`, `WaitForEvent`) replacing `BsEventNoop`.
  - **#3312 (`14d237447`):** 1/2/4/8-byte `IntDiv`/`IntRem`/`IntSDiv`/`IntSRem` lowering on both `x86_64` and `aarch64` backends.
  - **#3313 (`4c8778a20`):** Real `clang`+`lld-link` Win64 UEFI PE32+ integration test exercising events, timers, and sorted `GetNextVariableName` enumeration under both interpreter and opt-in JIT.
  - **#3316 (`5f70d65c0`):** Fixed narrow `IntSRight` sign-extension, dirty narrow `IntRight` constant masking, and `>= 64` shift-count guards across both `fission-jit` backends.
  - **#3317 (`7340e25fa`):** Wired `PcMachine::smp: SmpCluster` and `route_pending_ipis()` into `route_irqs()`/`tick_and_route()` so live guest `INIT`/`SIPI`/`Fixed` IPIs reach APs and BSP broadcasts.
  - **#3318 (`246a1670f`):** Multiboot1 §3.2 flat 32-bit `DS`/`ES`/`FS`/`GS`/`SS` (`0x10`, `0xC092`) and `CR4 = 0`.
  - **#3319 (`04c5c7757`):** Canonical narrow constant masking (`mask_const`), `SubPiece` `skip >= a.size` bounds guard, and `Piece` lowering (`<= 8 B`) on both `fission-jit` backends.
  - **#3320 (`7ffa17ebd`):** `IA32_MCG_CAP` (`0x179`), `IA32_MCG_STATUS` (`0x17A`), and all 11 fixed-range MTRR MSRs (`0x250`, `0x258..=0x259`, `0x268..=0x26F`) matching advertised CPUID `MCE`/`MCA` and `MTRRCAP.FIX=1`.
  - **#3321 (`30dcb056f`):** `IA32_XSS` (`0xDA0`), `CPUID.0DH:00H:ECX = 832` + `subleaf 2`, and `832`-byte `XSAVE` AVX area when `XCR0.AVX` is set.
  - **#3323 (`e840848bc`):** ACPI `FADT[108] = 0x32` (`CENTURY`), `FADT[109..111] = 0x0002` (8042 PS/2), full-system `SYSENTER`/`SYSEXIT` routing fix (`interp.rs`) + handlers (`env.rs`).
  - **#3324 (`e18045cc1`):** MMU TLB `dirty` bit tracking so write-after-read always sets `PTE.D` in memory.
  - **#3325 (`af09680f5`):** Per-byte PCI BAR mask enforcement keeping unimplemented BARs hardwired `0` across 1/2/4-byte PIO/ECAM writes.
  - **#3326 (`930d1a472`):** Linux `bzImage` initial page tables extended to full `0..4 GiB` identity map via three 1 GiB huge pages covering ECAM/GOP/IOAPIC/HPET/LAPIC.
  - **#3328 (`b0b60d410`):** HPET `GEN_CONF.LEG_RT_CNF` (Timer 0→IRQ2, Timer 1→IRQ8) and `Tn_VAL_SET_CNF` auto-clear.
  - **#3329 (`f9c6f2cfb`):** Bounded VirtIO-blk/VirtIO-net DMA descriptor allocations and ring index checks + pre-allocation AHCI sector-alignment guard.
  - **#3330 (`e0e2108b7`):** NVMe `MDTS` (`128 KiB`) enforcement, `io_sq` `NSID == 1` validation, and `NVM_FLUSH` calling `disk.flush()`.
  - **#3331 (`bbea00f4e`):** Flush `JitSession` whenever `ModeSwitcher::ensure_mode` transitions x86 decode width via `CS.L`/`CS.D` alone.
  - **#3332 (`ababf5910`):** FAT32 `read_chain` `cluster < 2` underflow guard and directory-entry `cluster == 0` root alias.
  - **#3333 (`9499a4707`):** UEFI `BlockIo::ReadBlocks` pre-allocation `16 MiB` and `[lba, lba + sectors)` bounds check.
  - **#3335 (`6cb673274`):** Replaced bump-only UEFI `alloc_cursor` with first-fit `find_free_span` so `AnyPages` and `MaxAddress` reuse freed holes after `FreePages`/`FreePool`.
  - **#3336 (`25be60ece`):** Canonicalized narrow constants via `mask_const` across x86-64 `fission-jit` `const op const` folding, `IntAnd` peephole elision, ALU `imm32`, and `cmp_imm32`.
  - **#3337 (`8fc349075`):** Bounded GPT `entry_size <= 4096` and `checked_mul <= 4 MiB` before allocating the entry table buffer.
  - **#3339 (`25c8bfdc5`):** Lowered 1-byte and 2-byte `IntCarry`/`IntSCarry`/`IntSBorrow` natively on both `x86_64` and `aarch64` `fission-jit` backends.
  - **#3340 (`917dfb563`):** Wired `EFI_BOOT_SERVICES::CreateEventEx` (`+0x170`) and signaled `ExitBootServices`/`VirtualAddressChange` legacy and GUID event groups.
  - **#3342 (`44c4b2721`):** Wired `EFI_RUNTIME_SERVICES::ConvertPointer` (`+0x40`) and parsed `EFI_MEMORY_DESCRIPTOR` arrays in `SetVirtualAddressMap`.
  - **#3345 (`83f8ad454`):** Delivered asserted level-triggered I/O APIC GSIs when their redirection entry is unmasked.
  - **#3346 (`0406ef430`):** Wired `BootServices::GetNextMonotonicCount` (`+0xE0`), `RuntimeServices::GetNextHighMonotonicCount` (`+0x60`), and non-null `EFI_UNSUPPORTED` stubs for `ConnectController`/`DisconnectController`/`SetTime`/`GetWakeupTime`/`SetWakeupTime`.
  - **#3348 (`a8af9801a`):** Bounded PE32+ `BASERELOC` directory size (`<= 4 MiB`, within `size_of_image`) and `load_base.checked_add(reloc_rva)`.
  - **#3351 (`c4d3f436d`):** Preserved full 32-bit x2APIC `MSR 0x830` (`ICR`) destination IDs instead of shifting `icr_hi >> 24`.
  - **#3354 (`04bec155c`):** Bounded `RsSetVariable` (`<= 1 MiB`), `BlockIoWriteBlocks` (512-byte aligned, `<= 16 MiB`), and `block_write` sector range before allocating.
  - **#3356 (`5b2eecc81`):** Tracked active `XCR0.AVX` in `CPUID.0DH:00H:EBX` (`576` vs `832`) via `CpuidProfile::xcr0` and `SystemEnv`.
  - **#3359 (`5ed0604e4`):** Prechecked ATA LBA/sector bounds (`range_in_bounds`) before read buffer allocation and write `SR_DRQ` entry.
  - **#3363 (`733e24645`):** Stopped `XRSTOR`/`XRSTOR64`/`XRSTORS` from overwriting `XCR0` with buffer header `xstate_bv` and switched `[addr + 512]` to `checked_add(512)`.
  - **#3365 (`45670c194`):** Used `wrapping_add` for `SYSCALL`/`SYSRET`/`SYSENTER`/`SYSEXIT` `u16` segment selectors.
  - **#3369 (`0f3da67ae`):** Preserved `WRITE`/`USER`/`FETCH` bits on long-mode `RSVD` `#PF` error codes and rejected reserved `PS` on `PML4E`/`PML5E` (`fission-jit` **26/26**, `fission-emulator --features jit --lib system::` **106/106**).
  - **#3371 (`bfe10c7cc`):** Routed `IoApicDelivery::dest` and `MsiTarget::dest_apic_id` to target APs (waking `Halted` APs) via shared `PcMachine::raise_vector_on_apic`, and forwarded legacy PIT `IRQ0` to `IOAPIC GSI2` matching `MADT Type 2 ISO` (`system::machine::` **3/3**, `pit_irq0` **1/1**).
  - **#3372 (`cbea4e4ac`):** Preserved `DualPic8259` `irr` on `ack_next_vector` for `ELCR` level-triggered master/slave IRQs until deasserted, and guarded non-paging `SystemBusJitIo::mmio_write` against invalid sizes (`pic8259::` **2/2**, `jit::` **4/4**).
  - **#3374 (`01add42af`):** Fixed P0 16/32-bit interrupt stack pointer bug by selecting `SP`/`ESP`/`RSP` per `X86Mode` in `SystemRunner`, added 32-bit `iret_32` (intra- and inter-privilege `IRETD`), and switched interrupt frame addressing to `wrapping_add` (`interrupts::` **3/3**, `prot32_sw_int_and_iretd` **1/1**).
  - **#3375 (`c5d367658`):** Prechecked AHCI PRDT LBA ranges (`prdt_range_in_bounds`) before allocating read/write DMA buffers and followed `TRB_LINK` descriptors on xHCI HID transfer rings via shared `follow_link_trb` (`ahci::` **2/2**, `xhci::` **4/4**).
  - **#3377 (`bae3fbee3`):** Guarded VirtIO-net RX descriptor chain index against `qsz` (matching TX) and prechecked VirtIO-blk sector bounds (`blk_range_in_bounds`) before allocating DMA buffers (`virtio_net::` **2/2**, `virtio_blk::` **2/2**).
  - **#3380 (`aab15920a`):** Added `Pit8254::release_irq0_pulse` so channel 0 emits a falling edge after firing, enabling repeated edge-triggered `IOAPIC GSI2` timer ticks (`pit8254::` **3/3**, `pit_irq0` **1/1**).
  - **#3381 (`d60185e62`):** Implemented NVMe 1.4 `CC.SHN` shutdown notifications (`apply_cc`) flushing the backing disk and completing `CSTS.SHST = 2` (`nvme::` **3/3**).
  - **#3384 (`3fc8688ed`):** Added live SMP AP round-robin execution (`SystemRunner::step_active_aps`, `PcMachine::swap_active_vcpu`, `CpuidProfile::initial_apic_id` in `CPUID.01H:EBX[31:24]`/`0BH:EDX`), fixed P0 Real Mode `segment(seg, off)` userop (respecting A20), and fixed P0 full-system `CPUID` register-direct writes (`write_cpuid_regs`) bypassing unmapped `scratch_bytes` (`system::` **118/118**).
  - **#3386 (`b5ba61bfc`):** Delivered AP `LocalApic` interrupts (`deliver_ap_lapic_irq` preserving Real Mode `CS.base`), `STI` interrupt shadow, and `IRET`/`IRETD`/`IRETQ` unwind inside `step_swapped_ap` (`ap_wakes_from_hlt_on_fixed_ipi` **1/1**).
  - **#3388 (`e4113ea5e`):** Shared `sync_machine_control_regs` and `deliver_ap_vector` across BSP/AP, enabling AP `CR0`/`CR3`/`CR4`/`XCR0` sync, `INT1`/`INT3`/`INT imm8` software interrupts, and `#PF` IDT delivery (`ap_handles_sw_int_and_cr0_pe_sync` **1/1**).
  - **#3390 (`7f95592c5`):** Added `HashSet<u32>` cycle detection and `256 MiB` file / `16 MiB` directory caps to `Fat32Volume::read_chain` (`esp::` **5/5**).
  - **#3393 (`0b298e1bf`):** Added `BzImageError::InitrdTooLarge` + `checked_add(0x200)` in `linux_bzimage.rs` and capped `Multiboot1` `zero_phys_range` at `256 MiB` (`linux_bzimage::` **3/3**, `multiboot::` **3/3**).
  - **#3395 (`99db5b036`):** Fixed P0 `SGDT`/`SIDT` (`env.rs`) to write full architectural pseudo-descriptors (`[limit:2][base:8]` in 64-bit, `[limit:2][base:4]` in 32-bit, 24-bit base in 16-bit) via `PcMachine::write_virt_bytes` instead of overwriting limit with `base`, and initialized `machine.cpu.gdtr.{base,limit}` on `SystemBootKind::LinuxBzImage` (`driver.rs`) (`system::` **124/124**).
  - **#3396 (`e1d6a8250`):** Fixed P0 IDT/TSS privilege checks (`read_sys_u32`/`read_sys_u64` always read as supervisor, preventing spurious `#PF`→triple fault on Ring 3 interrupts over `U/S=0` pages) and added 32-bit Protected Mode `TSS.ESP0`/`SS0` stack switch + `CS`/`SS` DPL update on Ring 3→0 transitions (`interrupts::` **5/5**, `system::` **125/125**).
  - **#3397 (`5e68fbb96`):** Fixed AArch64 `fission-jit` prologue `cycle_cost > 0xFFF` truncation in `subs_imm12` by emitting `mov_r64_imm64` + `subs_r64`, matching x86-64 full `i32` preemption accounting (`fission-jit` **27/27**).
  - **#3399 (`4db4a4d8f`):** Wired bidirectional x86-64 `CR8` ↔ `LocalApic::TPR` sync (`sync_cr8_and_lapic_tpr`, `LocalApic::{tpr,set_tpr}`) so `mov cr8, reg` (`KeRaiseIrql`/`KeLowerIrql`) masks APIC vectors (including `CR8=0` and clearing `TPR[3:0]`) and `LAPIC.TPR` MMIO / x2APIC `MSR 0x808` writes reflect back in `mov reg, cr8` (`cr8_syncs_bidirectionally_with_lapic_tpr_and_gates_vectors` **1/1**, `system::` **127/127**).
  - **#3400 (`3961ab0bf`):** Routed full-system `invalidInstructionException` (`UD0`/`UD1`/`UD2`) to `SystemEnv::deliver_invalid_opcode` for `#UD` (vector 6) IDT delivery with exact faulting `current_instruction_pc()` (preserving user-mode `GuestTrap::InvalidInstruction`), and implemented `readfsbase`/`readgsbase`/`writefsbase`/`writegsbase` + `serialize` (`x64_ud2_delivers_invalid_opcode_and_fsgsbase_roundtrips` **1/1**, `system::` **127/127**).
  - **#3402 (`45a0a5de8`):** Fixed P0 `RDTSCP` register writes via `write_rdtscp_regs` (`env.rs`) so zero-extended `RAX`/`RDX`/`RCX` (`tsc` + `IA32_TSC_AUX`) are written despite `:RDTSCP` lifting to void `rdtscp();` (`x64_rdtscp_writes_zero_extended_rax_rdx_and_rcx` **1/1**, `system::` **129/129**).
  - **#3403 (`08c2ba8a2`):** Added `EFI_DEVICE_PATH_GUID` (`09576E91-6D3F-11D2-8E39-00A0C969723B`) with a 4-byte End-of-Hardware-Device-Path node at `table_addr + 0x60` and populated `LoadedImage.{DeviceHandle, FilePath}` (`DeviceHandle = 1`) per UEFI 2.70 §9.1 (`system::boot::` **35/35**).
  - **#3405 (`84b60a1e3`):** Fixed P0 UEFI 2.70 §4.4 ABI slot mismatch (`BootServices->GetNextMonotonicCount` moved from `0xE0`/`UnloadImage` to `0xF0`, `0xE0` wired to `BsUnsupported`) and filled the 13 remaining `BS` slots (leaving Reserved `0xA0` NULL) plus `RS` `0x70`/`0x78` with `EFI_UNSUPPORTED` stubs (`system::boot::` **35/35**).
  - **#3407 (`b28a284a8`):** Fixed P0 UEFI 2.70 §13.9 `EFI_BLOCK_IO_MEDIA` layout (`24B`→`32B`, `IoAlign=0` at `+0x10`, `LastBlock` moved to `+0x18`) and filled remaining NULL slots in `EFI_FILE_PROTOCOL` (`Delete`/`Write`/`GetInfo`/`SetInfo`/`Flush`→`BsUnsupported`) and `ConOut` (`QueryMode`/`SetMode`/`SetAttribute`/`SetCursorPosition`/`EnableCursor`→`ConOutNoopSuccess`) (`system::boot::` **35/35**).
  - **#3409 (`d323cd5a2`):** Implemented and wired `EFI_GRAPHICS_OUTPUT_PROTOCOL` `QueryMode` (`+0x00`, pool-allocated 36B mode info), `SetMode` (`+0x08`), and `Blt` (`+0x10`, `EFI_UNSUPPORTED`) per UEFI 2.70 §12.9 (`uefi_gop_query_set_mode_and_blt` **1/1**, `system::boot::` **36/36**).
  - **#3411 (`35c2f7b25`):** Installed 24-byte `SIMPLE_TEXT_OUTPUT_MODE` at `table_base + 0x0150` wired to `ConOut->Mode` (`+0x48`) per UEFI 2.70 §12.4 and added an ACPI `MADT`→`MCFG` overflow guard rejecting `cpu_count > 23` (`acpi::` **2/2**, `system::boot::` **36/36**).
  - **#3413 (`4208659f5`):** Fixed P0 SMP `AP → BSP`/broadcast IPI routing (`raise_vector_on_apic`, `route_one_ipi`) so vectors targeting APIC ID `0` while an AP is swapped in land on BSP's parked `LocalApic` (`smp.vcpus[active].lapic`), `all-including-self` from an AP reaches the live AP `LocalApic`, and `PcMachine::standard_modern` clamps `cpuid.logical_cpus` to `smp_cpus` (`1..=16`) (`system::machine::` **4/4**, `system::` **132/132**).
  - **#3415 (`106b3b962`):** Aligned UEFI `efi_main` entry `RSP` to Win64 ABI (`0x0008_FFF8`, `RSP % 16 == 8`) for both `UefiPe` and `UefiDisk` via shared `install_uefi_entry_stack`, and installed `EFI_LOADED_IMAGE_PROTOCOL` for standalone `SystemBootKind::UefiPe` images (`driver::` **5/5**).
  - **#3416 (`04b6095c1`):** Preserved per-variable NVRAM `Attributes` (`r8`) across `RsSetVariable`/`RsGetVariable` (`set_variable_with_attrs`/`get_variable_attrs`, defaulting to `0x07` = NV|BS|RT, with null checks on `DataSize`/non-empty `Data`) and bound a live `EFI_EVENT` to `ConIn->WaitForKey` (`+0x10`) synced from `push_key`/`read_key_stroke`/`reset_input` (`system::boot::` **37/37**).
  - **#3417 (`e49c02632`):** Masked sub-dword MMIO reads with `width_mask(size)` in `XhciController::mmio_read` (fixing 1-byte `CAPLENGTH` reads returning `0x0110_0020`), `NvmeController::mmio_read`, and unpopulated `PciBus::mmio_read` ECAM functions (`system::devices::` **35/35**).
  - **#3418 (`83666f6b5`):** Extracted `load_task_register` (`env.rs`) to read 8-byte TSS descriptors outside 64-bit Long Mode (preventing `tr.base` remaining `0` on last-entry GDTs or being corrupted by adjacent descriptors in 32-bit protected mode) and preserved `last_page_fault` across the peek (`system::env::` **10/10**).
  - **#3419 (`39d18dd4d`):** Mirrored Real Mode `CS.base` offset adjustment in `SystemRunner::run` for external IRQs, software `INT` (`0xCD`/`0xCC`/`0xF1`), and `IRET` (`0xCF`) (`system::runner::` **27/27**, `system::` **136/136**, `fission-jit` **27/27**).
  - **#3421 (`9039bb0c0`):** Shared `install_identity_4g_page_tables` (`linux_bzimage.rs`) and enabled `CR0.PG = 1` + 4 GiB identity-mapped `CR3 = 0x1000` (with seeded `CR0`/`CR3`/`CR4`) on both `UefiPe` and `UefiDisk` entry per UEFI 2.70 §2.3.4 (`system::boot::` **38/38** including `clang` Win64 PE32+ and GPT/FAT32 ESP disk under `use_jit: true`).
  - **#3422 (`832ed7042`):** Recorded `span_pages` on `X86Mmu` `TlbEntry` so `INVLPG` evicts every cached 4 KiB slice of a 2 MiB / 4 MiB / 1 GiB huge page per Intel SDM Vol. 3A §4.10.4.1 (`mmu::` **5/5**).
  - **#3423 (`26a2c6681`):** Implemented NMI IPI (`delivery_mode = 4`) across `LocalApic` (`raise_nmi`/`take_nmi` bypassing `SVR`/`TPR`/`IF`), `SmpCluster::deliver_ipi` (waking `Halted` APs), `PcMachine::dispatch_ipi_to_apic`, and `SystemRunner`/`deliver_ap_lapic_irq` (delivering vector `2` without forcing `IF=1` in pushed `RFLAGS`) (`system::` **137/137**, `fission-jit` **27/27**).
  - **#3425 (`4c411131e`):** Added `"CR8"` to `ctrl_reg_locs` in `SystemRunner::run` so `mov cr8, reg` (`KeRaiseIrql`/`KeLowerIrql`) breaks out of JIT TB compilation and updates `LocalApic::TPR` immediately instead of deferring up to 4,096 instructions (`system::runner::` **28/28**).
- **Measured `fission-jit` (`quick-release`):** `compile_win64_tb (7 ops)` `mean=482.1ns` (**2.07 M blocks/s**, `0.00 allocs/op`), `(32 ops)` `1882.3ns`, `(128 ops)` `7174.1ns`; `soft_tlb_lookup` **1,607.7 M lookups/s** (`100.00%` hit).
