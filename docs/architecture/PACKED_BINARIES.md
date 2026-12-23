# Packed binaries: detection, static unpacking, and emulated unpacking (design)

Status: detection and static UPX unpacking are implemented
(`crates/fission-loader/src/loader/packers/`). Emulated unpacking is
implemented in `crates/fission-emulator/src/unpack.rs` with bounded
multi-stage deferred-section tracking and `fission-loader`'s
`packers::derived_from_emulated` builder.

## 1. Detection (implemented)

`packers::detect_packing` runs on every load and is stored on
`LoadedBinary::packing`. Its canonical copy is `BinaryMetadata::packing` in
`fission-analysis-db` (`PackingFact`). It reads the file and the parsed
sections only. Signals:

| signal | proves |
|---|---|
| `stub_signature` | a UPX `PackHeader` with a valid checksum and in-range fields |
| `packer_section_name` | an exact packer section name (`UPX0`, `.aspack`, `MPRESS1`, ...) |
| `writable_executable_section` | a mapped section that is both W and X |
| `high_entropy_section` | an executable section with entropy >= 7.2 bits/byte (>= 512 bytes) |
| `entry_outside_code_section` | the entry is in no section, or not in a code-named one |
| `tiny_import_table` | a PE importing <= 8 functions including `GetProcAddress` |

Verdict: `packed` needs a validated stub header. Without one, `suspected`
needs two different weak signal kinds. Anything less is `not_packed`. A
single weak signal is common in ordinary binaries: a JIT section is W+X, and
a sectionless ELF has its entry outside `.text`.

## 2. Static UPX unpacking (implemented)

`packers::unpack_static(bytes) -> Option<DerivedImage>` handles UPX on
Linux ELF i386/amd64 (main executables, PIE included) and on Win32/Win64 PE
executables. It supports the NRV2B/2D/2E (LE32) and LZMA methods and the x86
call-trick filters 0x11-0x16, 0x24-0x26, 0x36, 0x46 and 0x49. All of it is
pure Rust with no new dependency; LZMA is a bounded in-tree decoder.

- **ELF.** Every block is placed at its original file offset. The result is
  the original file, byte for byte, verified against both Adler-32 chains UPX
  recorded.
- **PE.** The rebuild restores the original header and section table,
  unfilters the code range, rewrites import descriptors and thunks, restores
  relocated values, and emits a new `.reloc`. Code, data, entry, imports,
  IAT slots and relocation sites match the original. Thunk hints, resources,
  the overlay, and a DLL's moved export directory are not restored; each
  unrestored item is listed in `UnpackProvenance::limitations`.
- **The CLI** unpacks by default before loading, prints which image it is
  analysing, records `unpacked_from` (`info --json` shows it), and takes
  `--no-unpack` to analyse the packed bytes instead. The input file is never
  written.

Which image each command sees:

| commands | image |
|---|---|
| one-shot (`info`, `list`, `decomp`, `disasm`, ...), `db`, `call`, `verify`, `evidence`, `script`, a debug session's script view | the unpacked image (`--no-unpack`: the file) |
| `patch` | the file: it edits the file's own bytes |
| `sandbox`, `debug` (execution) | the file as it is on disk; the stub restores the original layout in memory before reaching the program, so addresses agree with the static commands |

All the static commands share one loader (`fission-cli`'s `cli/unpack.rs`),
so the analysis database is keyed by the same image hash everywhere.

Hostile inputs: header checksums prove nothing (anyone can write valid
ones), so every size and offset read from the file or from decompressed
data is bounds-checked. The rebuilt image may not exceed
`upx::max_unpacked_size(input)` (64x the input, at least 64 MiB, at most
1 GiB), and no ELF block may unpack to more than the declared original
size.

Not yet supported, each detected and reported as
`unpack_support: unsupported`:

- UPX shared libraries (`ET_DYN` with `PT_DYNAMIC`, the `xct_off` layout);
- legacy UPX 3.9x ELF layouts;
- `--exact` PE (header v14);
- Mach-O, whose packing UPX 4/5 refuses without `--force-macos`;
- ARM/ARM64 targets;
- other packers. Kuna's `kuna unpack` covers NEOLite and PKLITE, both
  DOS/Win16-era formats. That makes them reasonable next static targets
  after UPX shared libraries, but they are below x86 ELF/PE on Fission's
  priority list.

## 3. Emulated unpacking (implemented in `fission-emulator` + `fission-loader`)

Goal: for a packer with no static unpacker, run the stub **inside
`fission-emulator`** until it hands control to the original program. Then
dump the image and analyse that dump as a derived image.

### Safety contract

- **Opt-in only.** A dedicated flag (`--unpack=emulate`) or a separate
  `unpack --emulate` command. It is never the default and never automatic on
  a `suspected` verdict.
- **Emulator only.** It goes through the emulator's existing loaders
  (`os::linux::loader`, `os::windows::loader`) and HLE. There is no native
  execution path, no host syscall passthrough, and no fallback to running
  the file.
- **Bounded.** An instruction budget, a wall-clock budget, a cap on guest
  memory, and a cap on dumped bytes. When a budget runs out, the result is a
  typed `EmulatedUnpackError::BudgetExhausted`, not a partial image that
  passes for complete.
- **Static/dynamic boundary.** The emulator produces a typed
  `EmulatedUnpackResult` (memory regions, OEP, the import evidence it
  observed). `fission-loader` turns that into a `DerivedImage`. The
  emulator never mutates loader facts, and the loader never drives the
  emulator. The CLI is the only place where the two meet.

### Algorithm

1. **Load** the packed image into a fresh `MachineState` with the same
   loader the `sandbox` command uses. Seed an empty environment (no real
   files, no network).
2. **Write-then-execute tracking.** Record every guest page written after
   load (page-granular dirty set via the `PageMap` write path, which SMC
   invalidation already hooks). On each new translation block, check
   whether its page is in the dirty set.
3. **OEP candidate.** Take the first control transfer into a dirty page
   that lies in an originally mapped, non-stub region (for UPX-like stubs,
   the `UPX0`-style empty section). Confirm it by requiring a jump from the
   stub region, not a fall-through, and stop *before* executing that block.
   Several layers (a stub unpacking a stub) repeat this. Keep the last
   transfer whose target region did not itself get rewritten afterwards,
   bounded by a layer cap.
4. **Dump.** Snapshot all mapped regions with their final protections.
   Prefer original section boundaries when the header is still intact;
   otherwise emit one region per contiguous mapping.
5. **Imports.** HLE already sees every `GetProcAddress`/`LoadLibrary` (PE)
   and every `dlsym`/PLT resolution (ELF) the stub performs. Record
   `(slot address written, module, symbol)` whenever a resolved pointer is
   stored into the dumped image. Rebuild an import directory from those
   slots, the same way the static PE rebuild does from UPX's list. Slots
   with no observed resolution stay unnamed and are listed as limitations.
6. **Rebuild** a PE/ELF from the dump with the entry set to the OEP, and
   return it as a `DerivedImage` whose `UnpackProvenance` says
   `packer: "emulated"`, with the instruction count and OEP evidence.

### Validation

- Repo-built fixtures only, as in `fixtures/upx/build.sh`. Pack them,
  then compare against the static unpacker's output: emulated and static
  dumps must agree on code bytes and entry.
- A negative test: a stub that never reaches its OEP must end in
  `BudgetExhausted`, not in a dump.
- Measure decomp parity (functions found, per-function output) against
  the unpacked original before any claim of quality.

### Out of scope / current limits

- Anti-emulation and anti-debug packers (VMProtect, Themida) are still reported
  as `suspected` with their packer family and are never auto-unpacked by
  default.
- The Windows emulator now models standard system DLL export images
  (`ntdll`, `kernel32`, `KERNELBASE`, `user32`, `advapi32`, `winmm`, `gdi32`,
  `ole32`, `shlwapi`, `gdiplus`, `ws2_32`, `shell32`, `oleaut32`, `comctl32`,
  `version`) with IAT redirection to real PE export stubs, 32-bit SEH
  exception dispatch (`STATUS_PRIVILEGED_INSTRUCTION` for `in`/`out`,
  `STATUS_ILLEGAL_INSTRUCTION` for `0F 3F`/`0F 0B` `#UD`, `FissionSehReturn`),
  descriptor-table userops (`SLDT`, `SIDT`, `SGDT`), and common anti-analysis
  APIs (`GetVersion`/`GetVersionExA/W`/`RtlGetVersion`, `RegOpenKey*`,
  `GetForegroundWindow`/`GetWindowText*`/`FindWindow*`, `CharLower*/Upper*`,
  `IsBadReadPtr`/`IsBadWritePtr`, `lstrcmpiA`, `CreateToolhelp32Snapshot`/
  `Process32*`/`Module32*`, `NtQuerySystemInformation(SystemModuleInformation)`,
  `GetCurrentDirectory*`/`SetCurrentDirectory*`, `timeGetTime`).
- Verified against real 32-bit Themida samples inside `fission-emulator`
  (never executed natively): both samples pass anti-debug/anti-VM/SEH checks,
  fully decrypt `.text` (93.68% and 99.87% raw byte equality against unpacked
  references, with the remaining bytes accounted for by ASLR base relocations
  and Themida IAT trampolines; exact OEP bytes match 100%), patch IAT wrapper
  pages, and reach `GetEnvironmentVariableA("WLNumDLLsProt")` followed by
  `ExitProcess(0)` (~199M–204M instructions) without yet transferring control
  to OEP. Virtualised handler lifting and stolen-OEP byte recovery remain out
  of scope.

## 4. VM protection recognition (implemented)

`packers::detect_vm_protection` runs statically on every load and is stored on
`LoadedBinary::vm_protection`. It never executes or transforms code.

Signals:

| signal | proves |
|---|---|
| `protector_section_name` | a section named `VMP0`/`VMP1` (VMProtect), `.themida` (Themida), `.winlicen`/`.winlice` (WinLicense), or the `.rtcod` (exec) + `.rtdat` pair (CodeVirtualizer) |
| `handler_dispatch_pattern` | at least 6 `FF /4` indirect-jump sites in an x86 executable section with a dense handler-stub cluster (>= 8 sites/KiB within 4 KiB), or a large-spread cluster in a >= 64 KiB non-standard-named section (>= 256 sites with a table dispatch, or >= 512 direct-threaded sites without a SIB*8 table) |
| `handler_table_dispatch` | an indexed jump-table dispatch (`FF /4` with SIB index and scale 8; candidates reject incomplete-opcode prefixes, negative absolute `disp32`, trailing 64-bit `#UD` bytes, and bytes structurally absorbed inside the displacement/immediate payload of a preceding instruction that chains into two valid decoded instructions); in an unrecognized section it needs one of the handler clusters above |
| `entry_in_virtualized_range` | the image entry point lies in a recognized protector section |

Verdict: a recognized protector section name makes the image `protected` with
that family. A handler cluster plus a table dispatcher in an unrecognized PE
executable section is only `suspected` and has no family. The large-spread
rule is gated on a non-standard section name so ordinary `.text` switch tables
stay undetected. Anything else is `not_protected`.

## 5. VM handler semantic extraction / devirtualization (research slice)

`crates/fission-decompiler/src/vm/` is a bounded research track built on the
§4 recognition fact (with no CLI surface yet).

Limits and refusals (the image and its bytecode are untrusted, and nothing is
executed natively):

- Table discovery reads at most 64 MiB of executable sections in total, keeps
  at most 65,536 fetch sites and 4,096 definitions per base register, and reads
  table pointers only when all their bytes are mapped.
- Symbolic values are trees. One value holds at most 1,024 nodes (the lifter
  also caps its depth at 48); a block keeps at most 131,072 nodes and one
  propagation round over the CFG 1,048,576. Over a limit, handler analysis
  treats the value as unknown and the lifter truncates the block.
- The lifter does not guess. A value it cannot state is `StackSym::Unknown`:
  predecessors disagree on it, a slot was only partly written, memory was read
  after a store or call, or it is the high half of a 64-bit multiply or the
  flags of a multiply. Divide, double shift, an unresolved VSP reload or store
  address, and loop states that do not converge truncate the block.
- A VM exit is a function return only when its `ret` takes the caller's
  untouched return address. VMProtect also exits to run an instruction natively
  and re-enters; following that is not implemented, so such a block is
  truncated (`vm_exit_is_not_a_return`).
- A virtual jump is followed only when the handler takes its target unchanged
  from the top of the VM stack and its stack effect is known; a call is
  classified only when exactly the target slot is removed.
- A read that spans written and unwritten bytes of a VM stack or scratch slot is
  composed byte by byte from the writes and the block's inputs.
- `lower_lifted_cfg_to_pcode` returns an error for a truncated block, a branch
  to a block that was not lifted, or a use of an unknown or over-deep value.

A recognized protector name or a jump table is not evidence of a VM: an ordinary
switch gets a layout (a table and its entries) but no opcode fetch, so no
bytecode is decoded from it.

Modules:

- `mod.rs`: `discover_handler_layout` (absolute SIB `FF 24 C5 disp32` and
  register-base fallback) and `analyze_vm_handlers` (straight-line
  context-struct stack-VM prototype).
- `table.rs`: register-base `[base + index*8]` handler-table discovery with
  static base-register tracing and symbolic calc-jmp transform evaluation
  (byte-swap, rotate, subtract/add, relocation-delta register evaluated as 0).
- `symbolic.rs`: symbolic p-code effect extraction for the context-struct
  prototype (fixes `IntNegate` vs `Int2Comp`).
- `lower.rs`: bytecode CFG decoding, p-code lowering, and `render_vm_nir` for
  the context-struct prototype.
- `reg_handler.rs`: register-mapped stack-VM handler analysis
  (`analyze_register_vm_handlers`). Traces direct-jump chains, discovers shared
  dispatch tails structurally by in-degree (`>= 3`), tracks partial registers
  and native-stack forwarding (`push`/`pop`/`pushfq`), preserves overlapping
  VSP-slot `not` writes, separates `Call`/`Jump`/`LoadFlags` (requiring >= 6
  flag registers written from `[VSP]` for `popfq`), and extracts
  `VmJumpSemantics` (`vip_base`, `target_width`, `resets_key_to_vip`),
  `VmExitRegSlot` (`exit_registers` from final `[VSP + off]` pops, ignoring
  overwritten dead pops and excluding `RIP`/`EIP`), and `VmOperandTransform`.
- `bytecode.rs`: pure `VmExpr` transform compiler, `extract_opcode_fetch`
  (forward `+1` and backward `-1` VIP streams, exact `CF` tracking for
  `rol`/`ror`), `extract_vm_entry` (concrete entry-stub evaluator with
  RIP-relative memory reads and `VmEntryRegSlot` origin tracking for saved
  guest registers including `pushfq`/`RFLAGS`), and
  `decode_register_vm_bytecode`.
- `threaded.rs`: bounded read-only direct-threaded dispatch discovery
  (`discover_threaded_dispatch`) that follows direct `call`/`jmp` hops from
  the entry point via Rust-Sleigh lifting, summarizes `FF /4` jump-shape
  counts (`jmp_reg`, `jmp_mem_disp`, `jmp_sib_scale8`), verifies
  `add target_reg, delta_reg; jmp target_reg` relative-dispatch sites
  (`VmThreadedDispatchSite`, `add_jmp_count`, `has_relative_threaded_dispatch`),
  lifts preceding windows to extract `VmThreadedDeltaInfo`
  (`sign_extended_32`, `updates_key_slot`, `transform_ops`), compiles a
  runnable rolling-key delta decoder (`VmThreadedDeltaProgram`,
  `extract_threaded_delta_program`, `decode_threaded_delta_stream`) that
  tracks native-stack 4-byte slot merges, exact 1-bit `rol`/`ror` carry bits
  (`IntSLess`/`IntNotEqual`/`IntEqual`), cross-instruction branch resets, and
  `vip` step updates while rejecting identity-only windows and stopping cleanly
  on unmapped `vip`, eval error, non-executable target, or step cap, and
  provides bounded multi-path direct-threaded entry-tuple recovery
  (`VmThreadedEntryState`, `extract_threaded_vm_entry`, folding concrete opaque
  predicates, following `push addr; ret` / `pop88(RIP); return [RIP]`
  trampolines, and bounding speculative `CBranch` splits) plus single-handler
  structural tracing and coarse classification (`VmThreadedHandlerOp`,
  `VmThreadedHandlerSummary`, `trace_threaded_handler_block`).
- `lift.rs`: byte-addressed symbolic VM stack/scratchpad lifter
  (`trace_register_vm_cfg`, `lower_lifted_cfg_to_pcode`) with partial-slot
  preservation, half-width slot composition, branchless stack-select recovery
  (`Select` distribution across constant ops), `FlagsOf` def-use propagation
  (`ZF`/`SF`/`PF` from result/width, `CF`/`AF`/`OF` for `Add`/`Sub`, shift
  `CF`/`OF` for `Shl`/`Shr`/`Sar`), bounded fixed-point loop-header and
  `entry_vsp_offset` propagation across predecessors (so `entry_registers`
  and loop-invariant `vregs` survive past block 0 and loops), `VmVregEffect`
  and `VmExitRegEffect` tracking, live-in `REGISTER_SPACE_ID` input slots
  (kept above native register offsets), and real `StackSym` -> `PcodeFunction`
  lowering (arithmetic/bitwise ops, `ZExt`/`SExt`/`SubPiece`, `Load`/`Store`,
  `Call`/`CallInd`, branchless `Select` mux, single-`CBranch` `CondBranch`
  aligned with Fission's `blocks[bi + 1]` fallthrough edge plus synthetic
  trampoline insertion when neither arm equals `blocks[bi + 1]`, and
  `DynamicJump` -> `BranchInd`) ready for `render_vm_nir`.

### Real-sample baseline (local, not committed)

Public test binaries from VMProtect 2/3.7.2/3.12 builds, a Themida-packed
Slickshoes sample, and an Oreans CodeVirtualizer sample were inspected outside
the repository and never executed natively:

- `discover_handler_layout` resolves all four original VMProtect 2 samples
  (not-packed, just-virtualization, ultra, ultra-10-vms) **plus 9 additional
  VMProtect 2 samples** (`vmptest8..13`, `packed/*/vmptest2`) — **13 / 13** —
  to 256 handler entries. `analyze_register_vm_handlers` classifies:
  - `not-packed/vmptest1.vmp.exe`: **63 / 63** (`unresolved=0`)
  - `not-packed/vmptest8.vmp.exe`: **71 / 72** (`unresolved=1`, `vip_step=1`)
  - `not-packed/vmptest9.vmp.exe`: **72 / 72** (`unresolved=0`, `vip_step=-1`)
  - `not-packed/vmptest10.vmp.exe`: **72 / 72** (`unresolved=0`, `vip_step=1`)
  - `not-packed/vmptest11.vmp.exe`: **71 / 72** (`unresolved=1`)
  - `not-packed/vmptest12.vmp.exe`: **72 / 72** (`unresolved=0`)
  - `not-packed/vmptest13.vmp.exe`: **72 / 72** (`unresolved=0`)
  - `packed/just-virtualization` (`vmptest1`, `vmptest2`): **72 / 77**
  - `packed/ultra` (`vmptest1`, `vmptest2`): **72 / 77** (`opcode_fetch` ok)
  - `packed/ultra-10-vms` (`vmptest1`, `vmptest2`): **72 / 86**, **71 / 86** (`opcode_fetch` ok)
- `extract_opcode_fetch` succeeds on all four VMProtect 2 samples (forward on
  `not-packed` / `just-virtualization`, backward on `ultra` / `ultra-10-vms`).
- On `not-packed/vmptest1.vmp.exe` entry `0x140001000`, `extract_vm_entry`
  resolves `vip=0x140007c17, key=0x140007c17, table=0x140004759,
  tail=0x140007a74` and all **17 entry-stack register slots** (including
  `RFLAGS:+0x18`). `trace_register_vm_cfg` decodes three blocks (280 virtual
  instructions); the first ends in a `CondBranch` on the trap flag
  (`EntryStack[24] & 0x100`). **Neither successor is a function return.** Each
  leaves the VM by `ret` to an address the VM chose: `0x140007d6b` continues at
  native `0x140007ebe`, which runs `cpuid` and re-enters the VM, and
  `0x140007cdf` (trap flag set) takes a pushed constant that is not a code
  address. The unprotected original (`vmptest.exe`) computes
  `(cpuid(1).ecx >> 28) & 1` without a branch of its own. The lifter therefore
  truncates both blocks and `lower_lifted_cfg_to_pcode` returns an error.
  **No protected function has been devirtualized end to end**, and no lifted
  output is checked by execution.
- Direct-threaded dispatch discovery (`discover_threaded_dispatch`) and
  loader recognition on the remaining samples:
  - `CodeVirtualizer/4_0_1/dolphin/00-hello_world-A.exe`: `Protected`
    (`CodeVirtualizer`, `.rtcod` + `.rtdat`), `reached=true`, `hops=7`,
    `jmp_reg=527`, `jmp_mem=199`, `sib8=0`, `add_jmp=0`, `rel_threaded=false`
    (`total=726`).
  - `VMProtect/3_7_2/full/00-hello_world-A.exe`: `Suspected` (`.G+P`),
    `HandlerTableDispatch` false positive eliminated (`signals=[HandlerDispatchPattern]`,
    `layout: no table-dispatch site`), `reached=true`, `hops=1`,
    `jmp_reg=1499`, `jmp_mem=1473`, `sib8=3`, **`add_jmp=64`,
    `rel_threaded=true`** (`total=2975`), with runnable rolling-key delta
    programs compiled directly from lifted p-code (e.g.
    `0x1400081b7:(RSI+=R10)[sext4=true key=true ops=6]{key=Some("RDI") vip=Some("R9"):+4 upd=Some(Xor) uses_key=true}`,
    matching `add $4,%r9; xor %edi,%r10d; rol $1,%r10d; neg %r10d; bswap %r10d; add $0x6022227a,%r10d; push %rdi; xor %r10d,(%rsp); pop %rdi; movslq %r10d,%r10`
    exactly; `0x14000955c:(RBP+=R8)` recovers `ror $3; neg; bswap` + `key=Some("R9") upd=Some(Xor)`;
    `0x14000b52c:(RBP+=R11)` recovers `inc; neg; inc; neg` + `key=Some("R9") upd=Some(Xor)`).
  - `VMProtect/3_12_0/full/00-hello_world-A.exe`: `Suspected` (`.PGM`), **14 / 14**
    raw SIB*8 false positives eliminated (`signals=[HandlerDispatchPattern]`,
    `layout: no table-dispatch site`), `add_jmp=63`, `rel_threaded=true`.
  - `VMProtect/3_12_0/selected/07-recursion-A.exe`: `Suspected` (`.g'@`),
    **24 / 24** eliminated, `add_jmp=64`, `rel_threaded=true`.
  - `VMProtect/3_12_0/selected/15-seh-A.exe`: `Suspected` (`.FP)`),
    **15 / 15** eliminated (`0x1401805e2` removed by `0x0F 0xC8..0xCF` `bswap`
    decoding), `add_jmp=64`, `rel_threaded=true`.
  - `VMProtect/3_7_2/selected/05-loops-A.exe`: `Suspected` (`.Va1`),
    **3 / 3** eliminated (`0x1401130a3` removed by `0x0F 0xBA` bit-test
    decoding), `add_jmp=64`, `rel_threaded=true`.
  - `CodeVirtualizer/4_0_1/dolphin/00-hello_world-A.exe` and
    `04-if_else-A.exe`: both `Protected` (`CodeVirtualizer`), **all**
    false-positive `HandlerTableDispatch` sites eliminated (`0x140133d27`
    removed by `push imm32` `0x68` decoding), `add_jmp=0`, `rel_threaded=false`.
  - Remaining 6 VMP 3.7.2 / 3.12.0 binaries (`3_7_2/selected/01-arithmetic`,
    `04-if_else`; `3_12_0/full/04-if_else`, `selected/01-arithmetic`,
    `04-if_else`, `05-loops`): all `Suspected` with `add_jmp=63..64` and
    `rel_threaded=true`; `0x14029f86b`, `0x140289754`, and `0x1400259ac` are
    eliminated, while one rare residual `mod=0/1/2` hit remains per binary
    (`0x14000dcf7`, `0x140015456`, `0x14020d027`, `0x1401f2720`, `0x1401f2fcd`,
    `0x14029b347`).
  - `not-packed/vmptest1.vmp.exe`: `256` entries, `add_jmp=5`,
    `rel_threaded=true`.

Limits: across all 11 tested VMP 3.7.2 / 3.12.0 binaries,
`extract_threaded_vm_entry` honestly reports `unresolved` from the PE entry
point because those entry points run mutated CRT/prologue thunk chains (with
opaque branches and stack-slot rewrites) rather than directly initializing a
`(vip_start, key_start, handler_start)` tuple within the static slicing
budget; full per-handler semantic lifting for direct-threaded VMs and the
6 rare residual `HandlerTableDispatch` matches listed above remain future
work. VMProtect 3.7.2/3.12 and Themida still do not yield handler tables.
