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
| one-shot (`info`, `list`, `decomp`, `disasm`, ...), `db`, `call`, `verify`, `quotient`, `evidence`, `script`, a debug session's script view | the unpacked image (`--no-unpack`: the file) |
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
