# Radare2 format plugin parity

What radare2's binary-format plugins cover, mapped to what `fission-loader`
does today, what a real loader would cost, and how each addition would be
tested. The canonical Fission inventory and the order new formats are added in
stay in [`LOADER_FORMAT_COVERAGE.md`](LOADER_FORMAT_COVERAGE.md); this page is
an input to that order, not a second ordering.

## Method and scope

- **radare2 side.** Read from `radareorg/radare2` `master` on 2026-12-19:
  every `libr/bin/p/bin_*.c` reader plugin (`RBinPlugin` `.name` / `.desc`),
  plus `bin_xtr_*` extractors, and the `libr/io/p` IO plugin list. Included:
  all format/loader readers, including debug companions (PDB, Apple symbols).
  Excluded from the main table and covered separately below: `bin_demangle_*`,
  `bin_write_*`, `bin_xtr_*`, and the non-format plugins (`bin_null`,
  `bin_io`, `bin_fs`, `bin_prj`, `bin_ldr_linux`).
- **Fission side.** Read from `crates/fission-loader/src/loader/pipeline.rs`
  (`LoaderPipeline::route`), `KnownUnsupportedLoaderFamily`, and the tables in
  [`LOADER_FORMAT_COVERAGE.md`](LOADER_FORMAT_COVERAGE.md) and
  [`docs/validation/loader-coverage-2026-12-15.md`](../validation/loader-coverage-2026-12-15.md).
- **SLEIGH column.** Names the processor directory in
  `crates/fission-sleigh/specs/ghidra_language_manifest.json` (177 processor
  directories, 394 variants, all `executable_candidate`). Being in the
  manifest means a lift/execution entry exists, not that decompilation quality
  is established: `decomp` refuses JVM and Dalvik by name until ADR 0030/0031
  land, and other ISAs still gate on the decompiler's language support.

### Status legend

| Status | Meaning |
|---|---|
| **Loaded** | `LoaderPipeline::load` returns a typed `LoadedBinary`; sections, entry, and whatever symbols/relocations the coverage table lists are mapped. |
| **Partial** | Part of the format loads or parses; the uncovered variant is named. |
| **Parsed only** | The header is parsed, then the load spec refuses (`LoadSpecNotFound`). |
| **Typed refusal** | Recognized and refused by name: `UnsupportedLoaderFamily(..)` or `ContainerRequiresExtraction(..)`. |
| **Unknown** | No route; `UnsupportedFormat: unknown binary format`. |
| **Out of scope** | Not a loader file format, or deliberately declined. |

### Cost legend

Rough size of the *loader* work, not calendar time. Every new format also
carries the definition of done at the end of this page.

| Cost | Work |
|---|---|
| **S** | One format parser in `loader/formats/`, reusing section/sparse/language plumbing; header, entry, mapping. No relocations or symbol tables. |
| **M** | Adds relocation/symbol/import facts, a load-spec/architecture selection path, multi-segment or compressed payload, or multi-image layout. |
| **L** | Needs extraction across files (split cache/container), or a runtime/value-model change outside the loader (decompiler/emulator, ADR 0030/0031). |
| **done** | Already implemented at the depth stated in the Status column. |
| **—** | Not applicable: out of scope, or no loader work needed. |

### Definition of done for a new loader

1. `LoaderPipeline::route` detects the format before broad magics and never
   falls back to raw; unknown/malformed bytes fail with `MalformedHeader` or a
   typed family refusal (ADR 0003).
2. All reads go through bounds-checked readers; no host paths or native tools.
   Architecture and load spec come from the header when the format carries
   them; otherwise the caller supplies `--language` and absence is
   `LoadSpecNotFound` (same contract as Intel HEX/UF2/raw).
3. `LoadedBinary` facts: sections/regions, load base, entry (or a documented
   "no entry" fact), symbols/imports/relocations where the format has them.
4. Fixture under `crates/fission-loader/fixtures/<format>/` with a `README.md`
   giving the source and exact build command, or synthetic bytes constructed in
   the test when no toolchain is available. Never reference the repo
   `benchmark/` corpus.
5. Independent oracle: `llvm-readobj`/`llvm-objdump`/`readelf`/`nm`/`javap`/
   `dexdump`/a vendor tool, or a small independent reader written from the
   format specification. Another decompiler is not an oracle (ADR 0017/0019).
6. Tests: route + success facts equal the oracle + a malformed/truncated sweep
   in `tests/boundary/` (no panic, no hang, bounded allocation) + the route is
   covered by `fuzz_any_format`. CLI smoke (`info`; `list`/`disasm`/`decomp`
   when the format has liftable code) when the format becomes user-visible.

## Already-covered and mainstream executable/object formats

| radare2 plugin | Format | Fission status | Cost | SLEIGH arch (manifest processor) | First test plan / note |
|---|---|---|---|---|---|
| `elf`, `elf64` | ELF 32/64, LE/BE, ET_EXEC/ET_DYN/ET_REL, ELF core | **Loaded**; core notes (`NT_PRSTATUS`, `NT_FILE`) unread | done | per `e_machine` opinion: `x86`, `ARM`, `AARCH64`, `MIPS`, `PowerPC`, `RISCV`, `Sparc`, `SuperH`, `Loongarch`, ... | Existing fixtures, real-file matrix, malformed-ELF fuzz target; core-note facts are a separate loader addition |
| `mach0`, `mach064` | Mach-O 32/64, fat/universal | **Loaded**; one slice at a time (`--arch`) | done | per cputype: `x86`, `AARCH64`, `ARM`, `PowerPC`, ... | Existing Mach-O fixtures + mutation tests |
| `pe`, `pe64` | PE32/PE32+ (incl. .NET ReadyToRun native images) | **Loaded** | done | per Machine: `x86`, `ARM`, `AARCH64`, ... | Existing PE/PDB fixtures, malformed-PE fuzz target |
| `coff` | COFF objects, bigobj | **Loaded**; relocations applied for AMD64/I386/ARM64/ARM | done | per Machine: `x86`, `ARM`, `AARCH64`, ... | Existing clang/MSVC/MinGW fixtures against `llvm-objdump -r` |
| `te` | UEFI Terse Executable | **Loaded** | done | per Machine (`x86`/`AARCH64`/...) | Route + section map + malformed sweep |
| `mz` | DOS MZ executable | **Loaded** (load segment 0x1000, `e_ip` entry with `e_cs` = 0 only, relocation words patched and recorded, `IMAGE_DOS_HEADER` inferred type) | done | `x86` (`x86:LE:16:Real Mode`) | Hand-built `fixtures/mz/hello_mz.exe` from the DOS EXE layout; post-patch bytes match `objdump -D -b binary -m i8086`; boundary sweep covers header, relocation table and image words |
| `ne` | Win16/OS2 NE | **Parsed only**: `LoadSpecNotFound` | M | `x86` | Dropped in the current proposed order (16-bit segmented); keep the typed refusal |
| `le` | OS/2 LE, VxD, DOS-extender LX | **Unknown** | M | `x86` (16-bit real / 32-bit protected) | Dropped for narrow audience; reopen only with demand. Fixture from a public DOS extender/VxD sample or spec-built header |
| `omf` | OMF-86, OMF-51, OMF-386 | **Partial**: OMF-86 loads; the `OMF` magic is a typed `UnsupportedLoaderFamily(OmfLoader)`; OMF-51 open | M | `x86`, `8051` | Existing `fixtures/omf` NASM test against its listing; add an 8051 OMF fixture + the named refusal test |
| `xcoff64` | AIX XCOFF64 | **Unknown** | S–M | `PowerPC` | Synthetic 64-bit XCOFF header/section table checked against the format spec; `llvm-readobj` if a fixture can be built. XCOFF32 is not a radare2 plugin |
| `cgc` | DARPA CGC (ELF-like) | **Loaded** (ELF32 LE header + `PT_LOAD` sections, entry in executable segment) | done | `x86` (`x86:LE:32:default`) | Hand-built `fixtures/cgc/hello.cgc` from the CGC ELF32-like layout; text bytes decode with `objdump -D -b binary -m i386` to `mov $0x2a,%eax; ret`; boundary sweep covers ELF header, program header and code words |
| `p9` | Plan 9 executables | **Unknown** | M | Per header (`x86`, `ARM`, `MIPS`, `PowerPC`, `Sparc`...) | Fixture from a 9front/plan9port toolchain if available, else spec-built header; entry/sections vs spec |
| `qnx` | QNX executables | **Unknown** | M | Per header (`x86`, `ARM`, `MIPS`, `PowerPC`, `SuperH`) | Spec-built header + section map; a real QNX SDP sample if available, with source recorded |
| `menuet` | Menuet/KolibriOS | **Unknown** | S | `x86` | Synthetic header or KolibriOS demo binary fixture; entry + section map, mutation sweep |
| `hunk` | Amiga HUNK executable | **Unknown** | M | `68000` | Parse `HUNK_HEADER`/`HUNK_CODE`/`HUNK_DATA`/relocation hunks; fixture from Amiga cross toolchain or hand-built per spec |
| `pdp11` | DEC PDP-11 executables | **Unknown** (a.out magic parser exists, no PDP-11 load spec) | S–M | `PDP11` (`PDP-11`) | Fixture from a PDP-11 a.out toolchain or synthetic header; entry + text/data mapping; tie to coverage item 6 |
| `psxexe` | Sony PlayStation 1 EXE | **Loaded** (`.text` at `T_ADDR`, entry `PC0`, `T_SIZE`/32-bit bounds) | done | `MIPS` (`MIPS:LE:32:default`) | Hand-built `fixtures/psxexe/hello.psx` from the PS-X EXE layout; text bytes decode with `objdump -D -b binary -m mips:isa32 -EL` to `li v0,42; jr ra; nop`; boundary sweep covers header and code words |
| `dol` | GameCube/Wii DOL | **Loaded** (`text_0..6`, `data_0..10`, optional `.bss`; entry in text) | done | `PowerPC` (`PowerPC:BE:32:default`) | Hand-built `fixtures/dol/hello.dol` from the big-endian DOL layout; text bytes decode with `objdump -D -b binary -m powerpc:common --endian=big` to `li r3,42; blr`; boundary sweep covers every header word and code words |
| `rel` | Nintendo Wii relocatable (.rel) | **Unknown** | M | `PowerPC` | `devkitPPC` `.rel` sample + relocation table facts; add to boundary sweep |
| `xbe` | Microsoft Xbox XBE | **Unknown** (dropped in proposed order) | M | `x86` | Reopen only on demand; nxdk sample; sections/TLS/imports vs spec |
| `bflt` | uClinux flat executable | **Unknown** | S | `ARM`/`MIPS` common; use header/caller language | Synthetic bFLT header + entry/data/bss bounds; fixture from a uClinux toolchain if available |
| `pef` | Classic-Mac Preferred Executable | **Typed refusal** `PefLoader` | M | `PowerPC` | No sample in reach yet (coverage open table); spec-built container around a PEF section header, then member check |
| `som` | HP-UX SOM (PA-RISC) | **Typed refusal** `SomLoader` | M | `PA-RISC` | No sample in reach yet; spec-built header/section table otherwise |
| `dyldcache` | Apple dyld shared cache | **Typed refusal** `UnsupportedLoaderFamily(DyldCacheLoader)` | L | per image (`x86`, `AARCH64`, `ARM`, ...) | Needs a real (split `.01`/`.symbols`) cache to test and a member-style `--image` selector; see coverage open table |
| `xnu_kernelcache` | iOS/macOS kernel cache | **Unknown** (no dedicated route) | L | per cache (`x86`, `AARCH64`, `ARM`) | Needs a real kernelcache outside the repo; Mach-O fileset + prelink/rebase facts; coordinate with the dyldcache extraction lane |

## Mobile, bytecode, firmware and debug/companion formats

| radare2 plugin | Format | Fission status | Cost | SLEIGH arch (manifest processor) | First test plan / note |
|---|---|---|---|---|---|
| `dex` | Android DEX 035–040 | **Loaded** (methods as `.code`; pool records kept; 041/cdex/ODEX/VDEX/OAT unread) | done | `Dalvik` | Existing `fixtures/dex` against `dexdump`; `decomp` refuses Dalvik until ADR 0030/0031 |
| `java` | JVM `.class` | **Loaded** (methods as `.code`; deferred pool; decomp refused) | done | `JVM` | Existing `fixtures/java` against `javap`; ADR 0030/0031 |
| `wasm` | WebAssembly module/component | **Loaded** (core module lowered; component members via `--member`) | done | `Wasm` | Existing component test + Wasm runtime oracle |
| `art` | Android Runtime image header (base/size/oat bounds) | **Unknown** | M | `Dalvik` (code/image metadata) | Synthetic ART header checked against the header layout; map image/oat regions, mutation sweep; a real `boot.art` if an AOSP build is available (record source) |
| `bootimg` | Android boot image | **Unknown** | S–M | kernel image arch (`ARM`, `AARCH64`, `x86`) | Fixture built with AOSP `mkbootimg`; header + kernel/ramdisk/dtb boundaries equal `unpack_bootimg`; compressed kernel sits in the container/member lane |
| `lua` | Lua 5.3/5.4/5.5 bytecode | **Unknown** | M | `Lua` | `luac` fixture per version; version-byte gate; prototype/function offsets vs spec; decompilation is a separate lane |
| `pyc` | Python bytecode | **Unknown** | M | `CPython` (manifest entry is 3.12; gate by version magic) | `python -m py_compile` fixture matching the shipped language; check code-object offsets against `dis`; fail closed on unknown magic |
| `dis` | Inferno Dis virtual machine | **Unknown** | M–L | no manifest processor (new SLEIGH spec needed for lifting) | Identify with a typed refusal first if only naming is wanted; a spec-built bytecode fixture |
| `pebble` | Pebble watch app (process image; resource packs not detected) | **Loaded** (`app_size` bytes at address 0, entry offset marked Thumb) | done | `ARM` (`ARM:LE:32:v7`) | Hand-built `fixtures/pebble/hello.pbapp` from the `PBLAPP\0\0` process-info layout; code bytes decode with `llvm-mc --disassemble --triple=thumbv7-none-eabi` to `movs r0, #42; bx lr`; boundary sweep covers all header/code words |
| `ftab` | Apple C4000 FTAB firmware container | **Loaded** (entries + embedded GNS1 sections; explicit language required) | done | caller language (not pinned) | Hand-built `fixtures/ftab/hello.ftab` with `rkos` and embedded GNS1 entries; integration tests cover entry/segment mapping and rejection of bad counts/tags/ranges; boundary sweep covers header/table/payload words |
| `gns1` | Apple C4000 GNS1 baseband firmware | **Loaded** (region A/B segment translation, text/data sections; explicit language required) | done | caller language (not pinned) | Hand-built `fixtures/gns1/hello.gns1` from the public segment-table layout; integration tests cover region-A text at 0x10000000, region-B data at 0x15000100, explicit-language requirement and malformed tables; boundary sweep covers table/data words |
| `mbn` | Qualcomm MBN/SBL baseband firmware | **Loaded** (legacy version 3 `.text`/`.signature`/`.cert`; explicit language required) | done | caller language (not pinned) | Hand-built `fixtures/mbn/hello.mbn` (52 bytes, v3 header + code/signature/certificate; Thumb code decodes with `llvm-mc` to `movs r0, #42; bx lr`); integration tests cover section mapping, explicit-language requirement and malformed pointers/sizes; boundary sweep covers header/payload words |
| `mdt` | Qualcomm MDT firmware (wraps ELF) | **Loaded** (ELF32 layout descriptor; embedded or sibling `.bNN` parts, entry translation) | done | `ARM` via ELF opinion; other ELF machines follow the ELF opinion path | Hand-built split `fixtures/mdt/hello.mdt` + `hello.b00`/`hello.b01` from the Linux `qcom_mdt` layout; `hello.b00` ARM bytes decode with `llvm-mc --disassemble --triple=armv7-none-eabi` to `mov r0, #42; bx lr`; integration tests cover split sibling reading, non-split in-memory parts, entry p_paddr-to-p_vaddr translation and missing/wrong-size siblings; boundary sweep covers descriptor/program-header words |
| `mclf` | Samsung MobiCore MCLF trustlet/driver | **Loaded** (`.text`/`.data`/`.bss`, Thumb-bit entry, little- or big-endian header) | done | `ARM` (`ARM:LE:32:v7`, `ARM:BE:32:v7`) | Hand-built `fixtures/mclf/hello.mclf` from the MCLF header layout; Thumb bytes decode with `llvm-mc --disassemble --triple=thumbv7-none-eabi` to `movs r0, #42; bx lr`; boundary sweep covers header, code and data words |
| `mdmp` | Windows minidump | **Unknown** | M | per header/stream (`x86`, `x86-64`, `ARM64`, ...) | Build a synthetic minidump in test per spec (modules/threads/memory); memory ranges as sections with no single entry; validation against spec |
| `dmp64` | Windows x64 crash dump | **Unknown** | M | `x86` (64-bit) | Synthetic dump header/streams per spec; section map vs header; real dump if available (record source) |
| `pdb` | Microsoft PDB | **Partial**: PE-sidecar PDB parsed (`pdb_sidecar.rs`); a standalone `.pdb` is not routed | S–M | n/a (debug data) | Existing PDB fixtures cover the sidecar; if standalone input is wanted, add an explicit route/typed refusal without a second parser |
| `symbols` | Apple `.symbols` companion | **Unknown** | M | n/a (debug symbols) | Synthetic header from format notes; companion-load test with a Mach-O; fail closed on malformed bytes |
| `pcap` | Packet capture container | **Unknown** | S | n/a (data) | Synthetic pcap/pcapng fixture; packet count/offsets vs an independent capture tool (`tcpdump` or a small reader); no code lift claimed |

## Console, retro and MCU firmware formats

| radare2 plugin | Format | Fission status | Cost | SLEIGH arch (manifest processor) | First test plan / note |
|---|---|---|---|---|---|
| `avr` | Atmel AVR MCU firmware | **Loaded** (image at 0, reset-vector target entry; four RJMP/JMP vectors validated) | done | `Atmel` (`avr8:LE:16:default`) | Hand-built `fixtures/avr/hello.avr` with four RJMP vectors and `ldi r16, 42; ret`; vectors/code decode with `llvm-mc --disassemble --triple=avr -mcpu=atmega328p`; integration tests also cover 4-byte JMP vectors; boundary sweep covers vector/code words |
| `bios` | Real-mode Intel BIOS image | **Loaded** (last 64 KiB at 0xF0000, preceding 64 KiB at 0xE0000 when present; reset-vector heuristic) | done | `x86` (`x86:LE:16:Real Mode`) | Hand-built `fixtures/bios/hello.bios` (64 KiB) with `EA 5B E0 00 F0` at offset 0xFFF0; reset bytes decode with `objdump -D -b binary -m i8086` to `ljmp $0xf000,$0xe05b`; integration tests cover far/near reset jumps, 128 KiB mapping and heuristic exclusions; boundary sweep covers the first bytes and reset-vector fields |
| `zimg` | Compressed Linux kernel image | **Unknown** | M | per kernel arch (from the payload) | Fixture built by a kernel build or public bzImage; decompress according to its header method (reuse gzip/xz pieces; LZ4/zstd if needed); decompressed bytes equal `objcopy` output; likely container/extractor lane |
| `nin3ds` | Nintendo 3DS firmware | **Unknown** | M | `ARM` | Synthetic CCI/NCCH or a public homebrew sample; partition offsets vs spec; mutation sweep |
| `ninds` | Nintendo DS ROM | **Unknown** | M | `ARM` | `devkitARM` NDS sample; header, ARM9/ARM7 sections, overlay table vs spec |
| `ningb` | Game Boy ROM | **Loaded** (whole ROM at address 0, fixed entry 0x100) | done | `SM83` (`SM83:LE:16:default`) | Hand-built `fixtures/gb/hello.gb` from the Game Boy header layout (Nintendo logo at 0x104); entry bytes decode with `objdump -D -b binary -m z80` to `ld a,0x2a; ret` (`3e 2a c9`); boundary sweep covers the entry/logo words |
| `ningba` | Game Boy Advance ROM | **Loaded** (whole ROM at 0x08000000, entry at image start) | done | `ARM` (`ARM:LE:32:v4t`) | Hand-built `fixtures/gba/hello.gba` from the GBA header layout (Nintendo logo + fixed 0x96 byte); branch/code bytes decode with `llvm-mc --disassemble --triple=armv4t-none-eabi` to `b #184; mov r0, #42; bx lr`; boundary sweep covers the full header and code words |
| `z64` | Nintendo 64 ROM | **Unknown** | S | `MIPS` (also `N64RSP`) | `libdragon`/homebrew z64 or synthetic header; byte-order normalization, entry vectors vs spec; mutation sweep |
| `nro` | Nintendo Switch NRO | **Loaded** (offset-0 ABI layout at flat base 0x08000000; text/rodata/data/BSS) | done | `AARCH64` (`AARCH64:LE:64:v8A`) | Hand-built `fixtures/nro/hello.nro` from the NRO0 layout; branch/code bytes decode with `llvm-mc --disassemble --triple=aarch64-unknown-none-elf` to `b #128; mov w0, #42; ret`; boundary sweep covers all header/segment/code words |
| `nso` | Nintendo Switch NSO | **Loaded** (offset-0 ABI layout at flat base 0x08000000; LZ4 segments + SHA-256 checks; zbic/zstd refused) | done | `AARCH64` (`AARCH64:LE:64:v8A`) | Hand-built `fixtures/nso/hello.nso` with LZ4 literal-only text and matching SHA-256 hashes; decompressed text decodes with `llvm-mc --disassemble --triple=aarch64-unknown-none-elf` to `mov w0, #42; ret`; boundary sweep covers all header/hash/payload words |
| `nes` | NES iNES image | **Loaded** (mapper 0/NROM: PRG at 0x8000/0xC000, CHR at 0x0000, trainer at 0x7000, reset-vector entry; other mappers typed refusal) | done | `6502` (`6502:LE:16:default`) | Hand-built `fixtures/nes/hello.nes` (NROM-128, `lda #$2a; rts`, reset vector 0x8000 per the 6502 opcode table); integration tests cover NROM-128 mirror, NROM-256 with CHR/trainer, and refusal of other mappers; boundary sweep covers header/code/reset words |
| `sfc` | Super NES / Super Famicom ROM | **Unknown** | S | `65816`, `SPC700` | Homebrew or synthetic fixture for LoROM/HiROM; header mapping mode + reset vector |
| `smd` | Sega Genesis / Mega Drive ROM | **Unknown** | S | `68000`, `Z80` | Homebrew ROM or synthetic; header + 68k vector table entry; map Z80 region |
| `sms` | Sega Master System / Game Gear | **Unknown** | S | `Z80` | Homebrew/synthetic ROM; header + reset vector at 0x0000 |
| `msx` | MSX ROM image | **Unknown** | S | `Z80` | Synthetic header; slot mapping and entry documented from cartridge type |
| `prg` | Commodore 64 PRG | **Unknown** | S | `6502` | `cc65` `ld65` PRG or synthetic two-byte load address; entry = load address + 2; map at load address |
| `tic` | TIC-80 cartridge | **Unknown** | M | cartridge VM (`Lua`, `Wasm`, `CPython`, JS/V8 in manifest) | Fixture from the TIC-80 `tic` tool; chunk-to-RAM map (0x4000/0x6000/0x8000/0x14404) + code chunk; caller language since the script VM is not in the header |
| `wad` | Doom WAD | **Unknown** | S | n/a (map/data container) | Synthetic IWAD/PWAD with two lumps; lump offsets/names vs spec; no code lift claimed |
| `vsf` | VICE snapshot | **Unknown** | S | `6502`/`65816` per machine snapshot | VICE snapshot fixture or spec-built module table; memory modules as data sections; no entry-driven lift claimed |
| `xtac` | Windows/ARM XTA JIT cache | **Unknown** | M | `ARM` (Windows ARM JIT) | Low priority: synthetic cache fixture from the published parser notes; real sample unlikely in reach |
| `bf` | brainfuck | **Out of scope** (declined) | — | no manifest processor | Toy language, not a binary program image; keep `UnsupportedFormat` unless requested |

## Extractors, IO plugins and non-format plugins

`bin_xtr_*` extractors are not `RBinPlugin`s; they feed r2's `ldr.linux`
bridge. Fission's equivalent surface is explicit member selection
(`--member`/`--arch`/`--image`-style) in the CLI, backed by loaders rather
than an extraction-only path to a raw buffer.

| radare2 plugin | Role | Fission status | Cost | Note |
|---|---|---|---|---|
| `xtr.dyldcache` | Extract binaries from a dyld shared cache | **Typed refusal** today (`DyldCacheLoader`) | L | Same work as the `dyldcache` row: split-cache mapping + member selector |
| `xtr.pemixed` | Extract the native part of a mixed-mode PE | **Not needed** | — | Fission loads PE natively; no extractor is required for its current outputs |
| `xtr.ftab` | Extract entries from Apple C4000 FTAB firmware | **Unknown** | S | Same parser as the `ftab` row; one container/member contract |
| `xtr.xalz` | .NET Xamarin LZ4-wrapped assemblies | **Unknown** | S–M | Not a format route: an LZ4 member decoder in the container lane + the CIL/assembly consumer; synthetic XALZ header + LZ4 block vs known payload |

Reviewed and deliberately outside the loader matrix:

- **`bin_io`, `bin_fs`, `bin_ldr_linux`, `bin_null`, `bin_prj`** — r2's IO
  bridge, filesystem auto-mount, extractor loader bridge, dummy plugin and
  radare2 project container. None is an executable file format; `fs` belongs
  to a separate filesystem owner, `prj` is Fission's own project/analysis-db
  surface, and `ldr.linux` is replaced by member selection.
- **`libr/io/p` plugins** — local file/memory/process sources (`default`,
  `fd`, `malloc`, `mmap`, `sparse`, `shm`, `procpid`, `self`, `ptrace`,
  `debug`, `reg`, ...), debug/remote transports (`gdb`, `sysgdb`, `windbg`,
  `winkd`, `winedbg`, `bochs`, `gprobe`, `qnx`, `r2k`, `r2pipe`, `rap`,
  `http`, `socket`, `serial`, ...), and container/encoding readers (`ar`,
  `zip`, `gzip`, `xalz`, `ihex`, `srec`, `uf2`, ...). Fission's loader owns
  its container readers (`loader/containers`: ar, ZIP, gzip, XZ, 7z, CAB,
  CFB, WASM component) and hex/record formats (`formats/hex.rs`, `uf2.rs`);
  transports and debug sources belong to the session/debugger layer
  (ADR 0025), not the loader.
- **`bin_demangle_*`** — D, IBM XL, Java, Objective-C, Pascal demanglers are
  not in Fission's `loader/demangle.rs` (Rust, C++, MSVC, Swift). This is not
  a loader format; it is a symbol-presentation gap to track separately.
- **`bin_write_*`** — radare2 can write ELF/Mach-O/PE variants. Fission has no
  binary-rewriting product surface; out of scope.

## Reading this matrix

- **Loaded today** covers radare2's mainstream set: ELF, Mach-O/fat, PE/PE+,
  COFF, TE, OMF-86, MZ (DOS), PSX EXE, DOL, NRO, NSO, CGC, MCLF, GBA, Game
  Boy, NES, Pebble app, AVR, BIOS, FTAB, GNS1, MBN, MDT, DEX, Java class,
  WebAssembly and UF2, plus container formats beyond radare2's loader list
  (ZIP, gzip, XZ, 7z, CAB, CFB, ar, UPX).
- **Cheapest parity wins** are formats whose ISA is already in the manifest
  and whose layout is a header plus a handful of regions: the remaining
  console ROMs. Each is an `S`/`M` loader plus the shared
  fixture/oracle/mutation harness.
- **Medium work** is mostly symbols/relocations or a second image:
  `xcoff64`, `p9`, `qnx`, `hunk`, `rel`, `nds`/`3ds`, `bootimg`, `mdmp`,
  `dmp64`, `art`, `lua`, `pyc`. A few of these are better
  represented as extractors/members (`zimg`, `xtr.xalz`) than as a load
  spec that compresses inline bytes.
- **Large or gated work:** `dyldcache`/`xnu_kernelcache` need real split
  caches and a member selector; JVM/Dalvik lifting waits on ADR 0030/0031;
  a new `dis` VM needs a SLEIGH spec; `xbe`/`le`/`ne` remain dropped until
  there is a concrete audience.
- The per-format test plan column is the minimum; the shared definition of
  done (route, malformed sweep, fuzz route, independent oracle) applies to
  every new row.
