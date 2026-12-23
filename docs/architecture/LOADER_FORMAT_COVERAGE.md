# Loader format coverage

What `fission-loader` detects and how deep each format goes, and the order in
which new formats are worth adding. The route table is
`crates/fission-loader/src/loader/pipeline.rs` (`LoaderPipeline::route`); each
row below links the depth to the loader that owns it. Depth is read from the
code; "verified" means a test or a real file exercises it. The measured
support matrix (10,630 real files, before and after) is
[`docs/validation/loader-support-matrix-2026-12-02.md`](../validation/loader-support-matrix-2026-12-02.md).
The radare2 plugin parity matrix (status, cost, SLEIGH processor and test
plan per radare2 `bin` plugin) is
[`RADARE2_FORMAT_PARITY.md`](RADARE2_FORMAT_PARITY.md); it feeds the proposed
order below and does not replace it.

## Inventory

Baseline taken 2026-11-26; rows changed since say so.

Depth columns: **Sec** sections/segments mapped, **Sym** symbols, **Rel**
relocations into `RelocationsDb`, **Imp** imports/exports, **Ent** entry point,
**Dbg** debug info.

| Format | Detection | Loads? | Sec | Sym | Rel | Imp | Ent | Dbg | Notes |
|---|---|---|---|---|---|---|---|---|---|
| PE32 / PE32+ (`pe/`) | `MZ` + `PE\0\0` at `e_lfanew` | yes | yes | yes (COFF table, exports) | base relocs | IAT, delay-load, exports, forwarded exports (loader symbols, #1557) | yes | PDB sidecar, CodeView | Rich header, SEH/LSDA, MinGW pseudo-relocs, CRT entry; .NET ReadyToRun images for non-Windows hosts (`Machine` ^ OS) load as their native machine (#1557) |
| ELF 32/64, LE/BE (`elf/`) | `\x7fELF` | yes | sections, or `PT_LOAD` when there are none | `.symtab`/`.dynsym`, versions | REL/RELA, Android-packed (`APS2`) and RELR expanded to RELA (`elf/packed_relocs.rs`), ET_REL patching | PLT/GOT imports (`.plt` entries decoded on x86 incl. position-independent i386, x86-64, AArch64, ARM and RISC-V, `elf/plt.rs`; checked on real NDK x86/x86-64/arm64/armv7 libraries); a stub for a symbol the object defines is a `plt_thunk` to it (#1566) | yes | DWARF, `.gnu_debuglink`/build-id companions, eh_frame/LSDA | ET_REL (`.o`, `.ko`) maps sections at synthetic bases |
| Mach-O 32/64 (`macho/`) | thin magics | yes | yes | yes | yes | indirect symbols (stubs, lazy/non-lazy pointers) | `LC_MAIN`/`LC_UNIXTHREAD` | DWARF | ObjC/Swift analyzers; no filetype gate, so kexts take the generic path; `MH_KEXT_BUNDLE` images also name the slots of their `LC_DYSYMTAB` external relocations (checked on one real x86-64 kext, Lilu 1.7.2: 971/971) |
| Universal (fat) Mach-O | `FAT_MAGIC`/`FAT_CIGAM` | yes, one slice | per slice | per slice | | | | | CLI `--arch` picks the slice; a universal static library is an archive per slice, read with `--member` (#1542) |
| COFF object (`coff/`) | i386/AMD64/ARM/ARMNT/ARM64 machine + sane header; bigobj (`0000 FFFF`) | yes | yes | yes | yes: `IMAGE_RELOCATION` read, recorded, and applied for AMD64, I386, ARM64 and ARM/ARMNT data kinds (`coff/relocations.rs`); `SECTION`/`SECREL`, ARM branch and `MOV32` encodings are recorded, not applied | externals get slots after the last section | none | no | Thumb-2 (ARMNT) objects load as `ARM:LE:32:v8T` with every function a Thumb entry; short import objects are identified inside archives. Measured on clang objects for four targets, plus real MinGW-w64 (874) and MSVC (30) x64/x86 objects whose record tables equal `llvm-objdump -r` (`docs/validation/loader-coverage-2026-12-15.md`) |
| UEFI TE (`formats/te.rs`) | `VZ` | yes | yes | header types | base relocs | | yes | | |
| Raw image (`formats/raw.rs`) | never detected | with CLI `--base` + `--language` | one section | entry only | | | `--entry` | | |
| Intel HEX (`formats/hex.rs`) | `:` + hex digits | with an explicit language (CLI `--language`); without one, `LoadSpecNotFound` | one per contiguous run | entry only | | | start record (type 03/05) when it lands on a record | | baseline: never loaded, although the 1.0 matrix listed it as best effort. Loaded data is the decoded image (`formats/sparse.rs`) |
| Motorola S-record (`formats/hex.rs`) | `S0`-`S9` line | as Intel HEX | one per contiguous run | entry only | | | S7/S8/S9 when it lands on a record (Thumb bit kept) | | as Intel HEX |
| MZ (DOS) (`formats/mz_ne.rs`) | `MZ` without a PE/NE header | yes | one `dos_image` section | entry function only | `e_crlc`/`e_lfarlc` words get the load segment added and are recorded (one kind, size 2) | | yes (`e_ip`, `e_cs` = 0) | | Loads as `x86:LE:16:Real Mode` at load segment 0x1000 (linear image base 0x10000): entry = base + IP, nonzero `e_cs` is refused (the flat model derives CS from the linear address and cannot represent it); the DOS header is recorded as an `IMAGE_DOS_HEADER` inferred type (`mz_header`); declared file size (`e_cp`/`e_cblp`) bounds the image and must not exceed the file. `e_minalloc`/`e_maxalloc` are not mapped (DOS allocation hints, not file bytes). Added after the baseline; fixture `fixtures/mz/hello_mz.exe` (hand-built from the DOS EXE layout), post-patch bytes match `objdump -D -b binary -m i8086` |
| PSX EXE (Sony PlayStation 1) (`formats/psxexe.rs`) | `PS-X EXE` magic, 0x800-byte header | yes | one `.text` section at `T_ADDR` | entry function only | | | yes (`PC0`) | | Loads as `MIPS:LE:32:default`: `T_SIZE` must fit after the 0x800-byte header and `PC0` must lie inside `T_ADDR..T_ADDR+T_SIZE` (no 32-bit wrap). The other header fields are BIOS register/stack state and name no file-backed image. Added after the baseline; fixture `fixtures/psxexe/hello.psx` (hand-built), text bytes decode with `objdump -D -b binary -m mips:isa32 -EL` to `li v0,42; jr ra; nop` |
| DOL (GameCube / Wii) (`formats/dol.rs`) | header shape: a non-empty text section plus non-zero entry | yes | `text_0..6`, `data_0..10`, optional `.bss` | entry function only | | | yes (header entry point) | | Big-endian header with no magic: active sections map from their file offsets/load addresses/sizes (text RX, data RW, BSS unbacked RW); the entry must lie in a text section and every range stays inside the file and the 32-bit address space. Loads as `PowerPC:BE:32:default`. Added after the baseline; fixture `fixtures/dol/hello.dol` (hand-built), text bytes decode with `objdump -D -b binary -m powerpc:common --endian=big` to `li r3,42; blr` |
| NRO (Nintendo Switch homebrew) (`formats/nro.rs`) | `NRO0` at offset 0x10, 0x80-byte header | yes | `.text`, `.rodata`, `.data`, optional `.bss` | entry function only | | | yes (ABI entry at image base + 0) | | Maps the offset-0 ABI layout at flat base 0x08000000 as `AARCH64:LE:64:v8A`: `.text` covers the header and code (RX), `.rodata` (R), `.data` (RW), BSS after data (RW); segments must be disjoint and inside the declared image size. Version > 1 and non-zero text offsets are refused; trailing assets past the image size are ignored. Added after the baseline; fixture `fixtures/nro/hello.nro` (hand-built), branch/code bytes decode with `llvm-mc --disassemble --triple=aarch64-unknown-none-elf` to `b #128; mov w0, #42; ret` |
| NSO (Nintendo Switch executable) (`formats/nso.rs`) | `NSO0` magic, 0x100-byte header | yes | `.text`, `.rodata`, `.data`, optional `.bss` | entry function only | | | yes (ABI entry at image base + 0) | | Maps the offset-0 ABI layout at flat base 0x08000000 as `AARCH64:LE:64:v8A`; LZ4 block segments are decompressed into the loaded image and SHA-256 flags are verified against the header hashes. Requires non-zero compressed sizes, disjoint file/memory ranges, and refuses zbic/zstd (flag bit 7) or non-zero text memory offsets. Added after the baseline; fixture `fixtures/nso/hello.nso` (hand-built), decompressed text decodes with `llvm-mc --disassemble --triple=aarch64-unknown-none-elf` to `mov w0, #42; ret` |
| CGC (DARPA Cyber Grand Challenge) (`formats/cgc.rs`) | `\x7fCGC` ELF32 little-endian header | yes | one section per `PT_LOAD` (`.text`/`.data`/`.rodata`) | entry function only | | | yes (`e_entry`) | | Validates ELF class/data, `ET_EXEC`, `EM_386`, program header table bounds, `p_filesz <= p_memsz`, file/32-bit memory bounds, and that `e_entry` lies in an executable `PT_LOAD`. Loads as `x86:LE:32:default`. Added after the baseline; fixture `fixtures/cgc/hello.cgc` (hand-built), text bytes decode with `objdump -D -b binary -m i386` to `mov $0x2a,%eax; ret` |
| MCLF (MobiCore trustlet/driver) (`formats/mclf.rs`) | `MCLF`/`FLCM` magic, 0x48-byte header | yes | `.text` (file offset 0 incl. header), `.data`, optional `.bss` | entry function only | | | yes (`entry`, Thumb bit masked) | | Little-endian `MCLF` / big-endian `FLCM` header: version >= 0x20001, text/data file span within the file, 32-bit range checks, and entry inside `.text`; a set bit 0 marks the entry low-bit/Thumb mode. Loads as `ARM:LE:32:v7` / `ARM:BE:32:v7`. Added after the baseline; fixture `fixtures/mclf/hello.mclf` (hand-built), Thumb bytes decode with `llvm-mc --disassemble --triple=thumbv7-none-eabi` to `movs r0, #42; bx lr` |
| GBA ROM (Game Boy Advance) (`formats/gba.rs`) | 156-byte Nintendo logo at 0x04, 0xC0-byte header | yes | one `.text` section covering the ROM at 0x08000000 | entry function only | | | yes (image start 0x08000000) | | Requires the Nintendo logo and the fixed 0x96 byte at 0xB2, and at least one byte beyond the header; maps the whole ROM as RX. Loads as `ARM:LE:32:v4t`. Added after the baseline; fixture `fixtures/gba/hello.gba` (hand-built), entry branch and code decode with `llvm-mc --disassemble --triple=armv4t-none-eabi` to `b #184; mov r0, #42; bx lr` |
| GB ROM (Nintendo Game Boy) (`formats/gb.rs`) | 48-byte Nintendo logo at 0x104, 0x150-byte header area | yes | one `.text` section covering the ROM at address 0 | entry function only | | | yes (fixed entry 0x100) | | Requires the Nintendo logo and at least 0x150 bytes; maps the whole cartridge as RX and loads as `SM83:LE:16:default`. Added after the baseline; fixture `fixtures/gb/hello.gb` (hand-built), entry bytes decode with `objdump -D -b binary -m z80` to `ld a,0x2a; ret` (`3e 2a c9`, shared SM83 encodings) |
| NES ROM (iNES / NROM) (`formats/nes.rs`) | `NES\x1a` magic, 16-byte iNES header | yes | `.prg0`/`.prg1` or `.prg`, optional `.chr`, optional `.trainer` | entry function only | | | yes (reset vector) | | Mapper 0 (NROM) only: 1 or 2 PRG banks, 0 or 1 CHR banks; 16 KiB PRG maps at 0x8000 and mirrors at 0xC000, 32 KiB maps at 0x8000, CHR at 0x0000, trainer at 0x7000; the reset vector at the end of PRG must be 0x8000..0xFFFF. Other mappers are refused by number (`UnsupportedFormat`). Loads as `6502:LE:16:default`. Added after the baseline; fixture `fixtures/nes/hello.nes` (hand-built) with `lda #$2a; rts` at PRG offset 0 and reset vector 0x8000 (6502 opcode table) |
| Pebble app (`formats/pebble.rs`) | `PBLAPP\0\0` magic, 0x80-byte process-info header prefix | yes | one `.text` section covering `app_size` bytes at address 0 | entry function only | | | yes (`offset` at 0x10, Thumb-marked) | | Requires `app_size` 0x80..=file length and the entry offset after the header inside the image; trailing relocation bytes past `app_size` are ignored. Loads as `ARM:LE:32:v7` with the entry marked low-bit/Thumb mode. Resource packs are not detected. Added after the baseline; fixture `fixtures/pebble/hello.pbapp` (hand-built), Thumb bytes decode with `llvm-mc --disassemble --triple=thumbv7-none-eabi` to `movs r0, #42; bx lr` |
| AVR ROM (`formats/avr.rs`) | four leading `RJMP`/`JMP` interrupt vectors with in-image targets, at least 32 bytes | yes | one `.text` section covering the image at address 0 | entry function only | | | yes (reset vector target) | | Detection requires the first four vectors to decode as RJMP (2-byte) or JMP (4-byte) jumps with even, in-image targets; the first vector's byte target is the entry. Maps the whole image at 0 as RX and loads as `avr8:LE:16:default` (gcc compiler spec). Added after the baseline; fixture `fixtures/avr/hello.avr` (hand-built), vectors/code decode with `llvm-mc --disassemble --triple=avr -mcpu=atmega328p` to `rjmp` targets and `ldi r16, 42; ret` |
| BIOS (real-mode Intel) (`formats/bios.rs`) | reset-vector heuristic: >64 KiB image, first byte not `0xcf`/`0x7f`/`MZ`/`dex`, offset 0xFFF0 in the last 64 KiB is `EA` with an `F000` segment or `E9` | yes | `.text` (last 64 KiB at 0xF0000), optional `.bios_e000` (preceding 64 KiB at 0xE0000) | entry function only | | | yes (linear reset vector 0xFFFF0) | | Maps the final 64 KiB at 0xF0000 and, for images >= 128 KiB, the preceding 64 KiB at 0xE0000; earlier bytes are ignored. Loads as `x86:LE:16:Real Mode`. Added after the baseline; fixture `fixtures/bios/hello.bios` (hand-built, 64 KiB), reset bytes decode with `objdump -D -b binary -m i8086` to `ljmp $0xf000,$0xe05b` |
| GNS1 (`formats/ftab.rs`) | leading 12-byte segment table: first entry is text in a known baseband region, offset >= 0x64, terminated/zero-padded table | with an explicit language; without one, `LoadSpecNotFound` | one section per segment (`region_a_text_N`, `region_b_data_N`, ...) | entry function only | | | yes (lowest region-A text segment, else region B) | | Segments map at `translate_vaddr(paddr)` (region A: `0x10000000 + paddr & 0xffffff`; region B: `paddr`), text RX and data RW, with file offsets from `base + offset`; table entries and bounds are validated. Fixture `fixtures/gns1/hello.gns1` (hand-built) with a region-A text at 0x10000000 and region-B data at 0x15000100 |
| FTAB (`formats/ftab.rs`) | `rkosftab` at 0x20, entry count at 0x28, 16-byte entries at 0x30 | with an explicit language; without one, `LoadSpecNotFound` | `.ftab_header`, `.ftab_entries`, `.ftab_<tag>_N` entry chunks, embedded GNS1 segment sections, optional `.bss`-less | entry function when a GNS1 entry exists | | | yes (embedded GNS1 lowest region text) | | Validates entry count 1..4096, reserved zero words, printable tags, entry file ranges; maps each entry chunk at its file offset (known code tags `illb`/`rkos`/`rkol`/`l1cs`/`cdpd`/`cdpu`/`sbd1`/`cdph`/`pmfw`/`apmu` RX), and when a `GNS1` entry is present parses its segment table and maps those segments at translated VAs. Fixture `fixtures/ftab/hello.ftab` (hand-built) with `rkos` and embedded GNS1 |
| MBN (`formats/mbn.rs`) | 40-byte legacy v3 header: `image_id` 1..=0x40, version 3, load address >= 0x100, `image_size` = code + signature + certificate, signature/certificate pointers derived from load + code, payload inside the file and 32-bit address space | with an explicit language; without one, `LoadSpecNotFound` | `.text` (RX), optional `.signature` (R), optional `.cert` (R) | entry function only | | | yes (load address) | | Maps the code at `image_dest`, then the signature and certificate chain; only legacy version 3 is claimed (versions 5/6 and ELF hash-segment MBNs are not read). Added after the baseline; fixture `fixtures/mbn/hello.mbn` (hand-built, 52 bytes), code bytes decode with `llvm-mc --disassemble --triple=thumbv7-none-eabi` to `movs r0, #42; bx lr` |
| MDT (`formats/mdt.rs`) | ELF32 layout descriptor: first program header has Qualcomm layout type (7 << 24) in `p_flags`, valid 32-byte program-header table, `p_filesz <= p_memsz`, 32-bit virtual bounds | yes; architecture from the ELF opinion for `e_machine`/`e_flags` | one section per program header part named `<base>.bNN` at `p_vaddr`; file bytes from an embedded segment or sibling `<base>.bNN`, virtual tail from `p_memsz - p_filesz` | | | | yes (ELF `e_entry` translated from `p_paddr` to `p_vaddr` through the matching `PT_LOAD`) | | Non-split descriptors embed parts at `p_offset`; split descriptors read `<base>.bNN` next to the loader path (missing/unreadable/wrong-size parts fail closed with `MissingCompanionFile`/`MalformedHeader`). Permissions come from the low `p_flags` bits. Added after the baseline; split fixture `fixtures/mdt/hello.mdt` + `hello.b00`/`hello.b01` (hand-built), `hello.b00` ARM bytes decode with `llvm-mc --disassemble --triple=armv7-none-eabi` to `mov r0, #42; bx lr` |
| NE (Win16/OS2) | `MZ` + `NE` | **no**: segments parsed, then `LoadSpecNotFound` | | | | | | | |
| Unix a.out (`formats/aout.rs`) | `a_info` low 16 bits OMAGIC/NMAGIC/ZMAGIC, Linux machine id `M_386`/`M_68010`/`M_68020`/`M_SPARC` | yes | `.text`, `.data`, `.bss` | | | | yes (`a_entry`, must lie in text) | | 32-bit Linux layout: text file offset 32 (ZMAGIC 1024); `.data` follows text in the file and is aligned to the segment size for NMAGIC/ZMAGIC (1024 for x86/68000, 4096 for SPARC); `.bss` after data. Machine IDs map to `x86:LE:32:default`, `68000:BE:32:default`, `sparc:BE:32:default` with matching byte order; unknown machine IDs are `LoadSpecNotFound`. OMAGIC text is writable. Added after the baseline; fixture `fixtures/aout/hello.out` (hand-built i386 OMAGIC), text bytes decode with `objdump -D -b binary -m i386` to `mov $0x2a,%eax; ret` |
| ELF core dump | `\x7fELF`, `ET_CORE` | yes, as plain ELF | `PT_LOAD` | | | | 0 | | notes (`NT_PRSTATUS`, `NT_FILE`) ignored; by code reading, no test |
| Unix `ar` (`.a`, `.rlib`, MSVC `.lib`) (`containers/archive.rs`) | `!<arch>\n` | one member at a time: CLI `--member NAME[@N]`; `info` on the archive lists members; the pipeline still refuses the whole archive with `ContainerRequiresExtraction(UnixArchive)` | per member | per member | per member | per member | | | GNU, BSD and COFF naming; short imports identified, not loaded. GNU thin archives: `ContainerRequiresExtraction(ThinArchive)`. Added after the baseline (#1542) |
| ZIP, gzip, xz, 7z, CAB, OLE CFB (`containers/{zip,gzip,xz,sevenz,cab,cfb,bcj,members,inflate}.rs`) | magics | one member at a time, as for `ar`: CLI `--member NAME[@N]` (gzip: optional); `info` lists members with `format` `ZIP archive` / `gzip file` / `xz file` / `7z archive` / `cabinet` / `compound file` | per member | per member | per member | per member | | | DEFLATE and LZMA/LZMA2 in safe Rust (the LZMA decoder is the one UPX unpacking uses), capped at the header's size and 512 MiB; CRC-32 / CRC-64 / SHA-256 / CAB block checksums checked. xz: LZMA2 (+ x86 BCJ); 7z: Copy, LZMA, LZMA2, Deflate, x86 BCJ, header packed or plain; CAB: stored and MSZIP only; CFB: FAT, mini-stream and DIFAT. Encrypted 7z, BZip2/PPMd/ARM... filters, LZX, Quantum, cabinet sets listed and refused by name |
| RAR | magic (`containers/`) | no: `ContainerRequiresExtraction(Rar)` | | | | | | | |
| Ghidra families (GZF, dyld cache, PEF, SOM) | magics | no: `UnsupportedLoaderFamily(..)` | | | | | | | |
| OMF-86 object (`formats/omf.rs`) | `THEADR`/`LHEADR` record | yes | per segment | `PUBDEF` | `FIXUPP` applied | `EXTDEF` | | | checked on NASM `-f obj` output against its listing and ndisasm |
| UF2 (`formats/uf2.rs`) | three block magics in the first 512 bytes | with an explicit language; without one, `LoadSpecNotFound` naming the family IDs | one per contiguous run | | | | none (UF2 has no start address) | | added after the baseline (was "unknown"). `NOT_MAIN_FLASH` blocks skipped; file containers refused; families that disagree about an address refused |
| JVM `.class`, Android DEX (`formats/{java_class,dex}.rs`) | class-file version where a universal header has its count; `dex\n` | yes: each method's code is one function in a `.code` section | `.code` | methods | constant-pool / index operands named in `relocation_symbols` | | | | the SLEIGH `cpool` operation is not answered by the loader; checked against javap (1,430 JDK 21 classes) and dexdump (6,962 methods) |
| WebAssembly component | `\0asm`, layer 1 | its core modules are members (`moduleN`, `componentK/moduleN`), loaded as ordinary Wasm with `--member` | per module | | | | | | offsets and sizes checked against `wasm-tools objdump` |
| anything else (XBE, LE/LX, ...) | none | no: `UnsupportedFormat: unknown binary format` | | | | | | | |

An unsupported input always fails closed with a typed message
(`UnsupportedFormat`, `ContainerRequiresExtraction(..)`,
`UnsupportedLoaderFamily(..)`, `LoadSpecNotFound`, `MalformedHeader`); nothing
falls back to a raw load. `fuzz_any_format` drives every route from raw bytes.

SLEIGH languages compiled from `crates/fission-sleigh/specs/` (digests pinned in `compiled.sha256`): 6502, 68000, 8048,
8051, 8085, AARCH64, ARM, Atmel (AVR), BPF, CP1600, CR16, Dalvik, HCS08, HCS12,
Hexagon, JVM, Loongarch, M16C, M8C, MC6800, MCS96, MIPS, NDS32, PA-RISC, PIC,
PowerPC, RISCV, Sparc, SuperH, SuperH4, TI_MSP430, V850, Xtensa, Z80, eBPF,
tricore, x86.

## Proposed order

Ranked by value to a reverse engineer times fit with the specs above, cheapest
first within a rank.

1. **Intel HEX and Motorola S-record, loadable with an explicit language.** The
   parsers exist and are fuzzed; only the last step refuses. These are the
   usual delivery format for microcontroller firmware (8051, AVR, PIC, MSP430,
   Cortex-M, 68k, Z80), and every one of those has a shipped spec. The file
   carries no architecture, so the language stays the caller's (`--language`),
   exactly as for a raw image. Fail closed without it. **Done** (#1404).
2. **UF2.** The flashing format of RP2040/RP2350, nRF52, SAMD, ESP32-S2/S3 and
   STM32 boards. 512-byte blocks with a target address each: the same sparse
   image as HEX, so it reuses item 1's mapping and language path. The family
   ID names the chip, not the instruction set variant, so it is reported, not
   used to pick a language. **Done** (#1405).
3. **Unix `ar` archives (`.a`, MSVC `.lib`).** Static libraries are the most
   common input Fission refuses outright. Enumerate members (GNU and BSD long
   names, the MSVC/GNU symbol-index members) and load a chosen member through
   the existing ELF/COFF object loaders; short import objects in `.lib`s are
   identified, not loaded. **Done** (#1542).
4. **COFF object relocations.** `IMAGE_RELOCATION` records were ignored, so a
   `.obj`'s calls to externals had no targets. Same depth as ELF ET_REL.
   **Done** (AMD64, I386, ARM64 and ARM data kinds applied; Thumb-2 branch and
   `MOV32T` encodings recorded only).
5. **ELF core dumps.** Already map; read `NT_PRSTATUS` (registers at the
   fault) and `NT_FILE` (which file each mapping came from) into typed facts.
6. **MZ (16-bit real mode x86) and a.out.** Parsed already; need a load spec
   per header (`x86:LE:16:Real Mode`; a.out machine id to x86/68k/SPARC) and a
   check that 16-bit segmented lifting produces usable output before it is
   offered. **MZ done**: loads at load segment 0x1000 as
   `x86:LE:16:Real Mode`, entry from `e_ip` (`e_cs` must be 0), relocation-table words get
   the load segment added and recorded; `e_minalloc`/`e_maxalloc` remain
   unmapped. **a.out done**: 32-bit Linux machine IDs map `M_386` /
   `M_68010` / `M_68020` / `M_SPARC` to x86 / 68000 / SPARC, with OMAGIC/
   NMAGIC/ZMAGIC file offsets and data alignment; unknown machine IDs stay
   `LoadSpecNotFound`.
7. **Identify-only, typed refusal.** WebAssembly (no SLEIGH spec, so no lifting
   path), JVM `.class` and Android DEX (JVM and Dalvik specs ship, but their
   constant-pool operations need a loader-provided pool the SLEIGH runtime does
   not have), .NET assemblies (CIL has no spec; the native PE stub already
   loads). Each gets a named `UnsupportedLoaderFamily` so a caller learns what
   the file is instead of "unknown binary format". Lifting is a separate
   project for each and is not implied. **Done** for WebAssembly, JVM and
   DEX (#1575); .NET IL-only assemblies still load as their x86 stub.
8. **PSX EXE.** A `PS-X EXE` magic and a 0x800-byte header are enough to map
   one `.text` at `T_ADDR` as `MIPS:LE:32:default` and seed the `PC0` entry;
   the header's register fields are BIOS state, not image bytes. **Done**
   (`fixtures/psxexe/hello.psx`).
9. **DOL.** The 0x100-byte big-endian header has no magic, but a shaped
   non-empty text section, a non-zero entry inside text, and in-file/32-bit
   section bounds are enough to map `text_0..6`/`data_0..10`/optional `.bss`
   and load `PowerPC:BE:32:default`. **Done** (`fixtures/dol/hello.dol`).
10. **NRO.** The `NRO0` magic at 0x10 and the 0x80-byte header describe text,
    rodata, data and BSS offsets; the ABI entry at image base + 0 is the branch
    at offset 0 in the libnx/switch-tools text-offset-0 layout. **Done** as
    `AARCH64:LE:64:v8A` at flat base 0x08000000 (`fixtures/nro/hello.nro`).
11. **CGC.** The magic is ELF's with `\x7fCGC`; the 32-bit little-endian ELF
    header and `PT_LOAD` program headers map as `x86:LE:32:default` with the
    entry in an executable segment. **Done** (`fixtures/cgc/hello.cgc`).
12. **MCLF.** The `MCLF`/`FLCM` header maps text from file offset 0 (header
    included) at `text_va`, data after it at `data_va`, and unbacked BSS after
    data; the entry (bit 0 = Thumb) must lie in text. **Done** as ARM v7 LE/BE
    (`fixtures/mclf/hello.mclf`).
13. **GBA ROM.** The 156-byte Nintendo logo at 0x04 and 0xC0-byte header map
    the whole cartridge at 0x08000000 as one RX section, with entry at the
    image start and `ARM:LE:32:v4t`. **Done** (`fixtures/gba/hello.gba`).
14. **Game Boy ROM.** The 48-byte Nintendo logo at 0x104 and 0x150-byte header
    area map the whole cartridge at address 0 as one RX section with entry
    0x100 and `SM83:LE:16:default`. **Done** (`fixtures/gb/hello.gb`).
15. **NSO.** The `NSO0` header describes text/rodata/data file and memory
    offsets with optional LZ4 compression and SHA-256 hashes; the offset-0 ABI
    layout maps at flat base 0x08000000 as `AARCH64:LE:64:v8A`, refusing
    zbic/zstd. **Done** (`fixtures/nso/hello.nso`).
16. **NES ROM (NROM).** The `NES\x1a` header maps 1–2 PRG banks at
    0x8000/0xC000, CHR at 0x0000 and an optional trainer at 0x7000; the reset
    vector is the entry and loads as `6502:LE:16:default`. Mapper 0 only;
    other mappers fail closed by number. **Done** (`fixtures/nes/hello.nes`).
17. **Pebble app.** The `PBLAPP\0\0` process header's `app_size` and entry
    offset map the image at address 0; the entry is marked low-bit/Thumb on
    `ARM:LE:32:v7`. Resource packs are not detected. **Done**
    (`fixtures/pebble/hello.pbapp`).
18. **AVR ROM.** The first four RJMP/JMP interrupt vectors must have in-image
    targets; the reset target is the entry, the image maps at address 0 and
    loads as `avr8:LE:16:default`. **Done** (`fixtures/avr/hello.avr`).
19. **BIOS.** A reset vector at offset 0xFFF0 of the last 64 KiB (`EA` to an
    `F000` segment or `E9`) identifies a real-mode BIOS image; the final
    64 KiB maps at 0xF0000 (with 0xE0000 for a preceding chunk) and loads as
    `x86:LE:16:Real Mode`. **Done** (`fixtures/bios/hello.bios`).
20. **GNS1 and FTAB.** A GNS1 segment table maps text/data segments at
    translated region A/B addresses; an FTAB container maps its entries and
    the embedded GNS1 image. Both require an explicit `--language`. **Done**
    (`fixtures/gns1/hello.gns1`, `fixtures/ftab/hello.ftab`).
21. **MBN.** A legacy version 3 Qualcomm MBN header (40 bytes) maps `.text`
    at the load address, then the signature and certificate chain, with the
    pointers and sizes cross-checked. It requires an explicit `--language`.
    **Done** (`fixtures/mbn/hello.mbn`).
22. **MDT.** An ELF32 Qualcomm layout descriptor maps each program header's
    part at `p_vaddr`; parts are embedded at `p_offset` for a non-split image
    or read from sibling `<base>.bNN` files (`MissingCompanionFile` when
    absent) for a split image, and the ELF entry is translated from `p_paddr`
    to `p_vaddr`. **Done** (`fixtures/mdt/hello.mdt`, `hello.b00`,
    `hello.b01`).

Measured on real files (2026-12-02, see the support matrix), the inputs still
not read, most frequent first: dyld shared caches; PLT stubs on non-x86 ELF
(unnamed); COFF object relocations (item 4); .NET IL-only assemblies; PE images
with no entry point reporting the image base as one.

Since then (2026-12-15, `docs/validation/loader-coverage-2026-12-15.md`):
non-x86 PLT entries for AArch64, ARM and RISC-V, COFF object relocations and
bigobj, Thumb-2 COFF objects and Android-packed/RELR ELF relocations are read.
Still refused, and what each needs before it can be added honestly:

| Input | Why it is still refused | What a real implementation needs |
|---|---|---|
| dyld shared cache | one image is a Mach-O whose segments live at cache mappings; modern caches are split across `.01`, `.02`... and `.symbols` files | a real cache to test against (none can be built off Apple's toolchain), then a member-style `--image` selector |
| JVM / Dalvik constant pool | the class and DEX loaders map the code and name each pool operand, but the SLEIGH `cpool` operation still has no loader-provided answer; `decomp` refuses both languages by name until it does (`fission-decompiler` `language_support.rs`) | [ADR 0030](../adr/0030-constant-pool-resolution-contract.md): typed pool facts from the loaders, one tag table per language; then a value model for operand-stack / frame-register machines ([ADR 0031](../adr/0031-stack-and-frame-value-model-for-bytecode-languages.md)) |
| RAR; CAB LZX/Quantum; 7z BZip2/PPMd/AES and branch filters other than x86; xz filters other than x86 | each needs its own decoder or key; RAR is a proprietary format and there is no tool in reach to produce samples | a safe-Rust decoder per method, behind the same member contract |
| GZF, PEF, SOM | no sample and no tool in reach to produce one; named by Ghidra's loader list only | samples, then a per-format parser |

Dropped: Xbox XBE, LE/LX and NE (narrow audience; NE and LE also need 16-bit
segmented addressing), Mach-O kexts as a separate item (they take the Mach-O path;
the one real kext measured needed its `LC_DYSYMTAB` relocations read, which
is now done for `MH_KEXT_BUNDLE`).
