# Loader support matrix, measured (2026-12-02)

What `fission-loader` loads correctly on real files, before and after the
coverage work of PRs #1542, #1557, #1566 and #1575. The format inventory and
the order new formats are added in is
[`docs/architecture/LOADER_FORMAT_COVERAGE.md`](../architecture/LOADER_FORMAT_COVERAGE.md);
this page is the measurement behind it.

## Method

- **Corpus.** Every ELF, PE, Mach-O, universal, `ar`, Java class, WebAssembly
  and dyld-cache file found by magic bytes on a macOS development machine and
  in three Docker images whose files were copied out without starting a
  container: Homebrew (5,571), Debian `gcc:16.2.0-trixie` `/usr` (1,466),
  macOS `/usr` and the dyld caches (1,173), a Wine prefix with MinGW
  libraries (763), another decompiler's test fixtures (707), rustup
  toolchains (647), the .NET 8 runtime (183), Ghidra's bundled binaries (35),
  Go test data (29), Decbench builds (18) and other loose files (38).
  10,630 files after de-duplication by SHA-1. Nothing in it was executed.
- **Load.** `fission_cli info <file> --json --no-db` per file; a non-zero exit
  is a load failure, grouped by format, variant and error text.
- **Facts.** Compared with `llvm-readobj`, `llvm-nm` and `otool` (Homebrew
  LLVM 22.1.8): entry point, section count, imports and exports on a
  stratified sample (up to 60 files per format/variant), then the specific
  facts that disagreed on every file of their class. Names are compared only
  where Fission does not demangle them; otherwise counts or addresses.
- **Before** is `origin/main` at 34a3d31e8. **After** is `origin/main` at
  80aff145b (#1542, #1557 and #1566 merged) with #1575 merged locally, the
  one still open when measured. Same 10,630 files, same commands.

## Load failures

| class | files | before: fail | after: fail | after: what happens |
|---|---|---|---|---|
| `ar` archives (`.a`, `.rlib`, `.lib`), incl. 30 universal static libraries | 3,789 | 3,789 | 1 | `info` lists members; 8,532 of 8,532 sampled object members (first/middle/last per archive) load with `--member`. The one left is malformed (`llvm-ar` rejects it too) |
| .NET ReadyToRun PE for Linux (`Machine` 0xFD1D) | 89 | 89 | 0 | load as x86-64 |
| dyld shared cache | 20 | 20 | 20 | `UnsupportedLoaderFamily(DyldCacheLoader)` (unchanged) |
| JVM `.class` | 11 | 11 (as "Not a Mach-O binary") | 11 | `UnsupportedLoaderFamily(JavaLoader)` |
| WebAssembly module / component | 5 | 5 (as "unknown binary format") | 5 | `UnsupportedLoaderFamily(WebAssemblyLoader)` |
| IA-64 PE | 1 | 1 | 1 | no SLEIGH processor |
| s390x ELF object | 1 | 1 | 1 | no SLEIGH processor |
| everything else | 6,714 | 0 | 0 | 0 regressions; no `info` field other than the import/export counts changed on any of them |
| **total** | **10,630** | **3,916 (36.8%)** | **39 (0.4%)** | 36 of the 39 are named refusals of formats with no lifter |

## Wrong or missing facts on files that load

| fact | before | after | PR |
|---|---|---|---|
| PE forwarded exports listed (`llvm-readobj --coff-exports`) | 0 of 9,938, missing in 101 of 923 PE files | 9,938 of 9,938, each with its `module.symbol` target | #1557 |
| PE code exports present, by address | 87,721 of 87,757 | 87,721 of 87,757 | (unchanged) |
| x86-64 ELF PLT stubs for a symbol the file defines, listed as imports (`JUMP_SLOT` + `llvm-nm -D`) | all 36,163 (251 files) | 1,455 of 36,163 (27 files): names with more than one definition, left alone; 34,708 relinked as `plt_thunk`, 0 wrong links | #1566 |
| ELF/Mach-O/PE entry point vs `llvm-readobj`/`otool` (sample of 970) | 3 differ: PE images with `AddressOfEntryPoint = 0` report the image base | unchanged | open |
| ELF/PE section count vs `llvm-readobj` (sample) | 5 differ: ELF files with no section headers or a corrupt table (another tool's test fixtures), where Fission maps `PT_LOAD` as one section by design | unchanged | (correct) |
| Mach-O exports vs `llvm-nm` `T` symbols (sample) | off by one per executable: `__mh_execute_header`, a header symbol, not a function | unchanged | (correct) |

## Support matrix

Status: **yes** loads and yields the facts listed; **partial** loads with a
named gap; **refused** fails closed with a typed error naming the format;
**no** fails with a generic error or not at all. Tests count `#[test]`
functions in `fission-loader` (unit and integration) plus `fission-cli`
integration tests that load that format; "corpus" is how many files of the
sweep exercise the row.

Tests per family, `origin/main` before -> after: ELF 48 -> 49 (`elf/` 35 -> 36,
`elf_malformed_headers` 10, `relocation_symbol_address` 2; plus DWARF 39 and
LSDA 11 shared with Mach-O); PE 44 -> 47 (`pe/` 36 -> 37,
`pe_te_malformed_headers` 7, `pe_ready_to_run_machine` 0 -> 2; plus PDB 16);
Mach-O 40 (`macho/` 25, `macho_indirect_symbols` 3, `macho_malformed_headers`
12); COFF objects 7; archives 0 -> 16 (`containers/archive.rs` 7,
`archive_members` 4, `archive_member_cli` 5); routing `pipeline.rs` 8 -> 9;
record formats 27 + 8 CLI; raw images 3 + 5 CLI. "Fixtures" counts checked-in
binaries of that variant across the workspace's `testdata/`.

### ELF

| variant | corpus | before | after | fixtures | sections | symbols | imports / exports | relocations | entry | debug |
|---|---|---|---|---|---|---|---|---|---|---|
| `ET_EXEC` x86-64 / i386 | 204 / 25 | yes | yes | 50 / 1 | sections, or `PT_LOAD` without them | `.symtab`, `.dynsym`, versions | PLT stubs named (x86 only), dynsym externals | dynamic relocs | yes | DWARF 2-5, `.gnu_debuglink`, build-id |
| `ET_DYN` shared object / PIE x86-64 | 1,500 | partial: 36,163 self-defined PLT stubs listed as imports | yes (1,455 ambiguous names left as imports) | 8 | as above | as above | as above; self-PLT -> `plt_thunk` (#1566) | as above | `e_entry` (0 for most libraries) | as above |
| `ET_DYN` AArch64 / ARM / RISC-V / PPC64LE / i386 | 28 / 25 / 3 / 1 / 1 | partial | partial | 2 / 0 / 0 / 0 / 0 | yes | yes | PLT stubs not decoded on non-x86 (4,165 self-defined slots unnamed) | yes | yes | yes |
| `ET_EXEC` ARM (LE/BE), MIPS (LE/BE), AArch64, SPARC64 | 42+2 / 10+12 / 3 / 1 | yes | yes | 3 / 0 / 12 / 0 | yes | yes | x86-only PLT naming | yes | yes; Thumb by function | yes |
| `ET_REL` x86-64, ARM (LE/BE), AArch64, SPARC, PPC (BE/LE), MIPS, i386, RISC-V, PPC64, LoongArch | 72, 60+15, 32, 14, 12+1, 9, 4, 4, 2, 1 | yes | yes | x86-64 2, ARM BE 3, ARM LE 1, i386 1, PPC64 BE 1, LoongArch 2 | synthetic section bases | `.symtab` | undefined -> externals | applied (`relocation_patches`) | none (0) | yes |
| `ET_REL` s390x | 1 | refused (`unsupported machine for ELF`) | refused | 0 | | | | | | |
| `ET_CORE` | 0 | loads as plain ELF (notes ignored) | same | 0 | `PT_LOAD` | | | | | |
| stripped | (Decbench `stripped/` builds) | yes, `.dynsym` only | same | 1 (ARM) | | | | | | |
| Android `.so` | 0 in corpus | not measured | not measured | | | | | | | |

### PE

| variant | corpus | before | after | fixtures | sections | symbols | imports / exports | relocations | entry | debug |
|---|---|---|---|---|---|---|---|---|---|---|
| PE32+ x86-64 EXE / DLL | 156 / 633 | partial: forwarded exports dropped | yes | 6 / 0 | yes | COFF table, exports | IAT, delay-load, exports, forwarders (#1557) | base relocs | yes; `AddressOfEntryPoint = 0` reports the image base (open) | PDB sidecar, CodeView |
| PE32 i386 EXE / DLL | 38 / 90 | partial: forwarders | yes | 2 / 0 | yes | yes | as above | yes | yes | yes |
| ARM64 PE / ARMNT (Thumb) PE | 5 / 1 | yes | yes | 0 | yes | yes | yes | yes | yes | yes |
| .NET ReadyToRun for Linux/macOS/BSD (`Machine` ^ OS) | 89 | no (`unsupported machine`) | yes, native machine (#1557) | synthetic (mutated EXE) | yes | | | | | |
| .NET IL-only assembly (`0x14c`, CLR header) | 79 | partial: loads as an x86 PE whose only native code is the `_CorDllMain` stub; IL is not lifted | same | 0 | | | | | | |
| IA-64 PE | 1 | refused (`unsupported machine`) | refused | 0 | | | | | | |

### Mach-O

| variant | corpus | before | after | fixtures | sections | symbols | imports / exports | relocations | entry | debug |
|---|---|---|---|---|---|---|---|---|---|---|
| thin `MH_EXECUTE` arm64 / x86-64 / i386 | 1,625 / 15 / 2 | yes | yes | 0 / 1 / 0 | yes | yes | stubs and pointers via indirect symbols; 71 of 71 sampled chained-fixup executables list imports | yes | `LC_MAIN` / `LC_UNIXTHREAD` | DWARF |
| arm64e (subtype 2) | 24 | yes, as arm64 | same | 0 | | | | | | |
| `MH_DYLIB` / `MH_BUNDLE` | 492 / 343 | yes | yes | 0 | yes | yes | yes | yes | none (correct) | yes |
| `MH_OBJECT` arm64 / x86-64 / i386 | 51 / 5 / 1 | yes | yes | 0 / 0 / 1 | yes | yes | | yes | none | |
| `MH_DSYM` | 3 | yes | yes | 0 | | | | | | DWARF |
| universal (fat) | 1,201 | 1,171 load (one slice; `--arch`); 30 universal `.a` fail | 1,201 (the 30 through `--member`, #1542) | synthetic | per slice | | | | | |
| dyld shared cache | 20 | refused (`UnsupportedLoaderFamily(DyldCacheLoader)`) | refused | 0 | | | | | | |
| kext | 0 | not measured | | | | | | | | |

### Containers, raw and other formats

| variant | corpus | before | after | fixtures | notes |
|---|---|---|---|---|---|
| `ar` GNU/System V (`.a`, `.rlib`) | 3,759 (with BSD and COFF below) | refused (`ContainerRequiresExtraction(UnixArchive)`) | `info` lists members; `--member NAME[@N]` loads one through the object loaders (#1542) | `archive_gnu_elf.a` | |
| `ar` BSD/Darwin (`#1/<n>`) | (above) | refused | as above | `archive_bsd_macho.a` | |
| `ar` COFF/MSVC `.lib` | (above) | refused | as above; short import objects identified with symbol and DLL, not loaded | `archive_coff.lib`, `archive_import.lib` | |
| GNU thin archive (`!<thin>`) | 0 | `UnsupportedFormat` | refused as `ContainerRequiresExtraction(ThinArchive)` | synthetic | |
| COFF object (loose `.obj`) | 0 loose; 4,219 loaded as archive members | yes; `IMAGE_RELOCATION` not read | same | synthetic | relocations are the open gap |
| raw image (`--base` + `--language`) | n/a | yes | yes | synthetic | one section, `--entry` |
| Intel HEX / S-record / UF2 | 0 | yes with `--language` | yes | synthetic | per the format coverage doc |
| UEFI TE | 0 | yes | yes | synthetic | |
| MZ / NE / a.out | 0 | header parsed, `LoadSpecNotFound` | same | synthetic | |
| JVM `.class` | 11 | wrong error (`Not a Mach-O binary`) | `UnsupportedLoaderFamily(JavaLoader)` (#1575) | synthetic | |
| WebAssembly module / component | 4 / 1 | `UnsupportedFormat: unknown` | `UnsupportedLoaderFamily(WebAssemblyLoader)` (#1575) | synthetic | no SLEIGH processor |
| Android DEX | 0 | `UnsupportedFormat: unknown` | `UnsupportedLoaderFamily(DexLoader)` (#1575) | synthetic | |

## Gaps left, by how often the corpus hits them

1. **dyld shared cache** (20 files here; on macOS every system library lives
   only in it). Refused by name. A loader that extracts one image from the
   cache is the largest piece of real input still unreadable.
2. **PLT stubs outside x86** (57 AArch64/ARM/RISC-V/PPC64 shared objects
   here). `resolve_elf_plt_stub_imports` decodes x86 and x86-64 stubs only,
   so a call through the PLT on those targets reaches an unnamed stub; 4,165
   of their `JUMP_SLOT`s name a symbol the same file defines.
3. **COFF object relocations** (every COFF object; 4,219 loaded here as
   archive members). `IMAGE_RELOCATION` records are not read, so calls to
   externals have no targets. Same depth as ELF `ET_REL` is the goal.
4. **.NET IL-only assemblies** (79). Load as the native x86 stub; CIL has
   no SLEIGH processor. Identify-and-refuse, like JVM and WebAssembly, is the
   honest next step; lifting is a project of its own.
5. **PE `AddressOfEntryPoint = 0`** (resource-only DLLs; 3 of 223 sampled
   PE files). `info` reports the image base as the entry instead of none.
6. **Ambiguous self-PLT names** (1,455 slots in 27 files, mostly sanitizer
   runtimes). Left as imports on purpose; linking them needs the symbol
   version or the relocation's symbol index, not the name.
7. **No lifter**: JVM (11), WebAssembly (5), IA-64 (1), s390x (1). Named
   refusals; nothing to fix in the loader.

Not in the corpus, so not measured: Android `.so`, ELF core dumps, kexts,
loose COFF `.obj`, Intel HEX / S-record / UF2 and TE images (those have
synthetic tests).

## Reproducing

The scripts are not in the repository (the corpus is machine-local); the
steps are: find files by magic (`\x7fELF`, `MZ`+`PE\0\0`, Mach-O and
universal magics, `!<arch>\n`, `\0asm`, `0xCAFEBABE` with class-file
version, `dyld_v1`), de-duplicate by SHA-1, run `info --json --no-db` on
each, then for archives `info` again with `--member` on the first, middle
and last object member.
