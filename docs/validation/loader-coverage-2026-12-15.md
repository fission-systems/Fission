# Loader coverage work, measured (2026-12-15)

What changed in `fission-loader` after the
[2026-12-02 support matrix](loader-support-matrix-2026-12-02.md), and what the
evidence for each change is. These are loader facts (what is read, named and
applied). Nothing here is a decompilation-quality claim, and `fission_cli
verify` was not run: no pass of the decompiler was touched.

## Method

Every input is a real toolchain product built in the work environment
(clang/lld/llvm-mc 22), not a file from a device, an SDK or a vendor
toolchain. The oracle for each table is a reader that is not the loader:
`llvm-objdump -r`, `llvm-readelf --relocs`, `readelf -r`, `llvm-nm`, and
`llvm-mc --disassemble` over the patched bytes. "Before" is `origin/main` at
8f6acc1f; "after" is this branch. The fixtures and the commands that built
them are in `crates/fission-loader/tests/fixtures/*/README.md`.

## Results

| input | before | after | oracle |
|---|---|---|---|
| loose COFF `.obj`, AMD64 / I386 / ARM64 (clang, `-O1`) | loads; 0 relocation records; a call to an external has no target | every record read (8 / 5 / 10, each section, offset, type and symbol equal `llvm-objdump -r`); fields hold the linked values | call/`lea`/`adrp`+`add`/`ldr` targets disassembled by `llvm-mc` from the patched bytes equal the symbol addresses the loader reports |
| loose COFF `.obj`, ARM Thumb-2 (`ARMNT` 0x1c4) | refused: `unknown binary format` | loads as `ARM:LE:32:v8T`, functions are Thumb entries, 7 records equal `llvm-objdump -r`; `ADDR32` applied | `llvm-objdump -r` |
| COFF bigobj | not detected | detected and loaded; a bigobj converted from a plain fixture loads identically | a real LLVM-built bigobj (65,303 sections, from a generated assembly file, not committed) loads with its call recorded |
| non-x86 `.plt` (AArch64, AArch64+BTI, ARM, RISC-V64), 2 entries each | the stubs of those machines were unnamed | all 8 entries named at their address; the one for a symbol the image defines is a `plt_thunk` to it | slots equal `readelf -r` `JUMP_SLOT` offsets; entry addresses equal `llvm-objdump -d` |
| Android `--pack-dyn-relocs=android` / `relr`, AArch64 / ARMv7 / x86-64 / i686 (12 images with the plain builds) | plain: 9 relocation records (AArch64). packed: 1 (android) and 2 (relr), no `RELATIVE`, the `GLOB_DAT` slot missing | 9 in all three; the set of offsets and symbols equals `llvm-readelf --relocs` in 12 of 12 images | `llvm-readelf --relocs`; RELR addends equal the pointers in the file (`llvm-nm`: `f1`..`f3`) |

`llvm-readelf` prints no addend for a RELR entry, so its addend column is not
the oracle there; the stored pointer is.

Negative controls (each fix switched off, the test must fail): applying the
COFF patches (3 field tests fail), bigobj detection (1), the non-x86 PLT
decoders (2), the packed-relocation expansion (3 of 4).

## Real third-party files (not committed)

The first round used a stock toolchain's output. A second round read files
that other people built; they are downloaded samples and are **not** in the
repository (see the PR checklist). Each is named so the run can be repeated.

| input | files | result against the oracle |
|---|---|---|
| NDK r25 (clang 14, LLD 14) Android libraries: `androidx.graphics:graphics-path` 1.0.1 and `androidx.sqlite:sqlite-bundled-android` 2.5.0, from maven.google.com, 4 ABIs each (8 `.so`, `.note.android.ident` present; plain `RELA`/`REL`, **not** packed) | arm64-v8a, armeabi-v7a, x86, x86-64 | relocation offsets and counts equal `llvm-readelf --relocs` in 8 of 8 (symbol names differ only in the `@LIBC` version suffix, as before this work). PLT entry addresses equal the oracle in arm64-v8a (7/7 and 599/599), x86-64 (7/7, 1205/1205) and x86 (7/7, 1193/1193, after the fix below). armeabi-v7a: 7 and 1365 entries, names in slot order equal the `JUMP_SLOT` symbols after demangler formatting is normalised |
| MinGW-w64 (GCC 13) objects: `libmingw32.a`, `libmingwex.a`, `crt2.o` of Ubuntu's `mingw-w64-x86-64-dev` and `mingw-w64-i686-dev` | 437 + 437 objects | all load; 29,700 (amd64) and 26,846 (i386) records; 0 objects differ from `llvm-objdump -r` in section, offset, type or symbol. Types seen: `ADDR64`, `ADDR32NB`, `SECREL`, `REL32` (amd64); `DIR32`, `SECREL`, `REL32` (i386) |
| MSVC-built objects: `zlibstatic.lib` / `zlibstaticd.lib` of the NuGet package `zlib-msvc14-x64` 1.2.11.7795 (cl.exe, `/DEFAULTLIB:MSVCRT`) | 15 + 15 objects | all load; 1,492 records in each set; 0 differ from `llvm-objdump -r`. Types: `ADDR32NB` 1,012, `REL32` 455, `ADDR64` 25. The Debug and Release sets have the same record counts |
| Real kext: Lilu 1.7.2 `RELEASE` (acidanthera, public release zip; fat `x86_64` `MH_KEXT_BUNDLE` + `i386` `MH_OBJECT`) | 1 file, 2 slices | the `x86_64` slice loads (11 sections incl. `__mod_init_func`, 147 functions, no entry point). All 143 `T`/`t` symbols of `llvm-nm` are functions at the same address (the 4 more are loader-synthesized `vfunc_*`, not checked). Before: 0 slots named, although `LC_DYSYMTAB` holds 971 external and 326 local relocations; after: 971 of 971 external relocations name their slot at the address `llvm-objdump --macho -r` lists (names equal after the loader's existing underscore-strip and demangling, 0 unexplained) |

The real kext found a second one: a kext is linked without dyld info, so the
slots it imports through (`__got`, vtable pointers) are bound only by
`LC_DYSYMTAB` external relocations, which the Mach-O reader did not read. It now
names them for `MH_KEXT_BUNDLE` images (`relocation_symbols`), counting the
relocation offset from the first segment. In this kext the first entry, offset
`0x1f000`, is the first `__got` slot and the first writable segment starts at
`0x1f000` too, so the other common rule ("first writable segment") would put it
outside the image. The test that builds a small image by hand fails without the
fix.

The real x86 NDK library found a defect: the PLT of a position-independent
i386 image jumps through `ff a3 disp32` (`%ebx`-relative, `%ebx` = `.got.plt`),
which the x86 decoder did not know, so no entry was named. It does now
(`6cb2466f`; two tests fail without it).

What these runs do not cover: the MinGW and MSVC checks compare the record
table, not each patched field, at that scale (the field values are checked
against `llvm-mc` on the committed clang fixtures only). Only x64 MSVC and
x86/x64 MinGW objects were available; no MSVC x86/ARM64 object, no ARM
MinGW object. No NDK library with packed (`--pack-dyn-relocs`) or RELR
relocations was available, so those paths still rest on the toolchain-built
fixtures. One real kext only.

## Containers and non-native program formats

Formats that were refused (`UnsupportedLoaderFamily` / `ContainerRequiresExtraction`)
and are now read. Same rule as above: the oracle is a tool that is not the
loader, the inputs are real files, and the samples are not committed (small
fixtures built from committed sources are, with their commands in
`tests/fixtures/*/README.md`).

| input | files | result against the oracle |
|---|---|---|
| ZIP / gzip members | 5 third-party zips (2 AARs, a nupkg, `classes.jar`, the Lilu release zip; 61 members, 10.6 MB), 2 gzip | every member extracted equals Python `zipfile` byte for byte |
| JVM `.class` | 1,430 JDK 21 `java/util` classes | per class, function count and the number of constant-pool-referencing instructions equal `javap -c -p` (73,876 instructions, 115 switches); 61,744 method/field references equal javap's text |
| Android DEX | 3 files built by D8 (v035, v038; one holds 600 JDK classes) | 6,962 methods: code size equals `dexdump -d` for all; 36,659 method/field/type references equal dexdump; strings equal except the four longer than 80 characters, which are truncated by design |
| OMF-86 | NASM `-f obj`, 16-bit and 32-bit | layout and patched bytes equal NASM's listing and `ndisasm` |
| WebAssembly component | one file from `wasm-tools parse` | member offsets and sizes equal `wasm-tools objdump`; each module equals the file's bytes and loads as Wasm |
| Cabinet | `gcab` (stored and MSZIP) up to 13.6 MB; a script-made cabinet whose second block uses the first as its DEFLATE dictionary | every file equals `cabextract`. `gcab` blocks never use the previous block, so the dictionary path rests on the script-made cabinet (checked by `cabextract` too), not on a Microsoft `makecab` file |
| OLE compound file | `msibuild` `.msi` (FAT and mini-stream streams); a 9 MB one with 139 FAT sectors (DIFAT) | the user streams equal `msiinfo extract`. The database's own streams (`SummaryInformation`, `_StringPool`, ...) cannot be extracted by `msiinfo`, so they are listed and size-checked only |
| xz | `xz` 5.4: CRC-32 / CRC-64 / SHA-256 / none, 9 blocks, an incompressible file (stored chunks), `--x86` on an executable | equal the originals; also `xz -9` of a 2.1 MB library, `xz -6` of a 31 MB executable, `--x86` of both and of `ls` |
| 7z | p7zip 16.02: LZMA (solid), LZMA2, Copy, Deflate, plain and packed header, BCJ+LZMA, on a 2.1 MB library, a 142 KB executable and small files | 7 of 7 members equal the originals in each of 6 archives (BCJ applies to the two ELF files, so the x86 branch converter is checked on real code); BZip2 and AES-256 are listed and refused by method |

Negative controls (each fix switched off, the test must fail): the LZMA2
uncompressed-chunk copy and the CRC-64 polynomial (xz), the pack-stream offset
and the BCJ displacement (7z, xz), the MSZIP history (CAB), the mini-stream
offset (CFB), the switch padding of the JVM walker, the OMF fixup value, the
component section id, an inflate length table (ZIP, 3 of 7 tests).

Defects and limits found on the way, not fixed here:

- `decomp` on a JVM or Dalvik program is refused (`nir_unsupported`, typed
  `nir_architecture_unsupported`) and prints the assembly listing under the
  reason: the value model has no slot for an operand stack or a frame's virtual
  registers, and the SLEIGH `cpool` operation is still unanswered by the
  loader. Before the gate `Hello.add(a, b) { return a + b; }` decompiled to a
  function returning an unassigned variable (JVM) or `return sp;` (Dalvik).
  `disasm`, `pcode` and the emulator are unaffected.
- The lifter decodes `x86:LE:16:Real Mode` as 32-bit even for a raw image, so an
  OMF-86 16-bit object disassembles wrongly (the bytes and fixups are right).
- OMF libraries (`LIB`), `COMDEF`, OMF-51 and OMF-166 are not read.
- 7z members in a folder larger than 512 MiB, multi-volume cabinets, encrypted
  7z, 7z BZip2/PPMd/BCJ2/ARM filters, xz other than LZMA2 (+ x86), concatenated
  xz streams, and CAB LZX/Quantum are listed and refused by name.
- No sample and no tool: dyld shared cache, PEF, SOM, GZF stay refused; RAR is
  proprietary and nothing here can make a RAR file.

## What this does not show

- **Android**: the committed packed/RELR images are Android *formats* from a
  stock toolchain. The real NDK libraries above are plain-relocation builds;
  no file from a device and no real packed or RELR library was read.
- **kext**: the committed file is a linked `MH_BUNDLE` with its filetype
  patched to `MH_KEXT_BUNDLE`; it is only mechanical evidence about the
  filetype. One real kext (Lilu 1.7.2, above) was measured. Not covered: other
  kexts (one sample), the `i386` slice of that fat file (the loader takes the
  `x86_64` one), the 326 local relocations (they name no symbol, so nothing is
  recorded), `LC_DYSYMTAB` relocations of other file types (the base rule was
  not measured), and arm64 kexts.
- **COFF**: the committed fixtures are clang's; MinGW and MSVC are covered by
  the real-file table (x64/x86 only). The ARM Thumb-2 branch and `MOV32T` encodings, `SECTION` and
  `SECREL` are recorded, not applied.
- **PLT**: PPC64, MIPS, SPARC, LoongArch and Thumb-mode PLTs still have
  unnamed stubs. The BTI-led entry, a negative ARM offset and a second ARM
  `add` are hand-encoded unit tests (mechanical), not real files.
- **No regression sweep.** The 10,630-file corpus of the 2026-12-02 matrix is
  machine-local and was not re-run. The guard is the crate's tests (406 unit,
  61 integration, 29 malformed-header) and `cargo check` of
  `fission-decompiler` and `fission-cli`; `fission_cli` itself was not built
  or run here.
- COFF undefined externals moved from `0xffff1000_00000000 + 8n` to slots just
  after the last section (a 32-bit displacement could not reach the old ones).
  Anything outside this repository that matched the old addresses would notice.
