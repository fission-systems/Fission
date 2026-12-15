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

## What this does not show

- **Android**: images are Android *formats* from a stock toolchain. No NDK,
  bionic startup objects, `.note.android.ident`, or file from a device was
  read. Whether real NDK libraries load as well is **not measured**.
- **kext**: the committed file is a linked `MH_BUNDLE` with its filetype
  patched to `MH_KEXT_BUNDLE`. It shows the filetype takes the Mach-O path.
  A real kext (Apple `ld -kext`, classic `LC_DYSYMTAB` relocations,
  `__mod_init_func`) was **not** available and is **not measured**.
- **COFF**: objects are clang's. MSVC- and MinGW-built objects were not
  available. The ARM Thumb-2 branch and `MOV32T` encodings, `SECTION` and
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
