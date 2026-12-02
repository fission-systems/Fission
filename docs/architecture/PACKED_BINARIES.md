# Packed binaries: detection, static unpacking, and emulated unpacking

Status: detection and static UPX unpacking are implemented
(`crates/fission-loader/src/loader/packers/`). Emulated unpacking is
implemented as an opt-in path (`--unpack emulate`): the run is in
`crates/fission-emulator/src/unpack.rs`, the rebuild in
`crates/fission-loader/src/loader/packers/dump.rs`.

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
  `--no-unpack` to analyse the packed bytes instead. `patch` never unpacks.
  The input file is never written.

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

## 3. Emulated unpacking (implemented, opt-in)

Goal: for a packer with no static unpacker, run the stub **inside
`fission-emulator`** until it hands control to the original program. Then
dump the image and analyse that dump as a derived image.

### Safety contract

- **Opt-in only.** `--unpack emulate` on a one-shot command (`info`,
  `list`, `decomp`, ...). The default stays `static`; nothing switches to
  emulation on a `suspected` verdict, and `--no-unpack` conflicts with it.
  It does not apply to `patch` or to a raw image (`--base`).
- **Emulator only.** The image is loaded by the loaders the `sandbox`
  command uses (`os::linux::loader`, `os::windows::loader`) with their HLE,
  an empty environment, no host stdin and no console echo, and runs under
  the JIT; a host without a JIT is refused rather than interpreted. There
  is no native execution path, no host syscall passthrough, and no fallback
  to running the file.
- **Bounded.** `UnpackBudget` caps instructions (500 M), wall clock
  (120 s), resident guest memory (1 GiB of touched pages), dumped bytes
  (256 MiB) and intermediate layers (8). Running out of any of them is
  `EmulatedUnpackError::BudgetExhausted { budget, .. }`; the CLI fails with
  `unpack_budget_exhausted` and analyses nothing. A guest that exits or
  faults first is `NoTransfer` / `Emulator`, also with no image.
- **Static/dynamic boundary.** The emulator returns a `ProcessDump`, plain
  data defined by `fission-loader` (regions with their final protections,
  the OEP and its evidence, the import slots it saw filled).
  `packers::derived_image_from_dump` turns that into a `DerivedImage`. The
  emulator never mutates loader facts and the loader never drives the
  emulator; `fission-cli`'s `emulated_unpack` is the only place they meet.

### Algorithm

1. **Load** the packed image into a fresh `MachineState` as `sandbox` does.
   The *image* is every mapping the loader made from the file (non-anonymous
   mappings); the stack, heap, PEB/TEB and other OS structures are mapped
   anonymously and are not part of it.
2. **Write-then-execute, by content.** Guest RAM is a persistent map of
   copy-on-write pages, so the map as it stood after loading is kept for
   O(1). The run loop offers every block it has not compiled to an
   `ExecGate` before decoding it (`Emulator::exec_gate`). Chained execution
   only enters compiled blocks, and a write to a compiled page invalidates
   it, so a transfer into code nothing has run yet always reaches the gate.
   The gate compares the block's page with the page as loaded (pointer
   equality first, then bytes). This replaces the dirty-bit idea of the
   first draft: it sees writes from every path (JIT stores, the
   interpreter, HLE and syscalls such as `read` into a mapping) without
   instrumenting each, and a write that left the bytes as they were is
   rightly not a write.
3. **OEP.** The first block in a page of the image whose bytes differ from
   what was loaded is the original entry point; the run stops **before** it
   executes (`RunOutcome::ExecGate`). A block outside the image (an
   allocation, the stack, a mapping made after load) is generated code: an
   intermediate layer, counted against the layer cap, and the mapping it
   is in is accepted as that layer while its pages stay as they were. A
   page that changes again after it was accepted is re-examined. The first
   draft's "jump, not fall-through" confirmation is not implemented: the
   gate sees the target, not the source.
4. **Dump.** Every current mapping inside the image's ranges, clipped to
   them, with its bytes and final protection.
5. **Imports.** The OS layer records every stub address it hands out with
   its symbol and, when known, its module (`OsEnvironment::resolved_stubs`):
   the PE import table's DLL for patched IAT slots, and for
   `GetProcAddress` the module whose `LoadLibrary` produced the handle
   (`LoadLibraryA/W` now return a distinct handle per module). Every
   pointer-sized slot of the dump that holds one of those addresses is an
   `ObservedImport`. This reads the slots as they are at the stop, which is
   what an import directory describes. Linux has no `dlsym` HLE, so ELF
   dumps carry no import evidence; a static ELF needs none.
6. **Rebuild.**
   - ELF: when the original ELF header and program headers are back in
     memory at the image base (a stub that restores the original first
     segment puts them there), every `PT_LOAD` is copied to its original
     file offset (with the load bias removed for `ET_DYN`), `e_entry` is the
     OEP and the section-header fields are cleared, since section headers
     are not loaded. Otherwise one `PT_LOAD` per dumped region is emitted.
   - PE: the packed file's headers and section table are kept, each
     section's bytes are what memory held, the entry is the OEP, relocations
     are dropped (`RELOCS_STRIPPED`, no `DYNAMIC_BASE`: the image is fixed
     at the base it ran at), and an import directory is rebuilt in a new
     `.fimport` section: one descriptor per run of consecutive slots from
     one module, with its own lookup table, and each slot pointed back at
     its hint/name as in an unbound file.
   - `UnpackProvenance` says `packer: "emulated"`, `method:
     "write-then-execute"`, and carries `emulation` (OEP, instruction count,
     layers and where each was entered, the OEP page). Everything the
     rebuild could not restore is in `limitations`.

### Validation

- `crates/fission-emulator/tests/emulated_unpack.rs`, on the UPX fixtures
  built by `tests/fixtures/upx/build.sh` (never executed natively):
  RESULTS_PLACEHOLDER
- A two-stage fixture (`testdata/src/unpack_two_layers.S`: stage 1 copies
  stage 2 into an anonymous RWX page, stage 2 writes the payload into the
  image) stops before the payload with one layer counted. A spinning stub
  (`unpack_never_transfers.S`) ends in `BudgetExhausted` for the
  instruction, wall-clock and guest-memory budgets; the layer and dump-size
  caps end the two-stage fixture the same way. Neither produces an image.
- Decomp parity of the emulated dump against the unpacked original has not
  been measured; no quality claim is made.

### Out of scope

Anti-emulation and anti-debug packers (VMProtect, Themida), virtualised
code, and stolen-OEP byte recovery. These are reported as `suspected` with
the packer family and are not unpacked.
