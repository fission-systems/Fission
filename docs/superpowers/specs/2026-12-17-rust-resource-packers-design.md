# Rust resource packers (ADR 0022, migration step 4)

**Date:** 2026-12-17
**Status:** draft, awaiting the owner's approval
**Related:** [ADR 0022](../../adr/0022-one-binary-embedded-resources.md) Decision 5
and migration step 4; [ADR 0032](../../adr/0032-repository-layout-and-ownership-boundaries.md)
Decision 4 (`utils/` row: regeneration inputs and packers move to `fission-data`)

## Intent

ADR 0022 decided that Python is not needed to build, read or verify any pack,
and listed "port the Python packers to Rust" as step 4. ADR 0032 then decided
that resource generation moves to `fission-data`. The owner chose to finish
step 4 in Fission first (2026-12-17), so that what moves is one Rust tool
rather than two languages with a cross-check between them.

Success: every committed resource that a Python script produces today can be
produced by Rust code in `fission-signatures`. Each port is shown to match the
Python output on the same inputs before its script is deleted. Every shipped pack
is checked in CI to be what the Rust packer writes from its own records (bytes
for zstd packs, decoded content and layout for zlib packs). Once
this is done, no Python script under `scripts/` writes into
`crates/fission-resources/data/`.

## Goals

- Port the twelve tracked scripts:
  - Packers: `fpk_pack`, `pack_ordinals`, `pack_ghidra_exports`, `pack_structures`, `pack_golang_typeinfo`.
  - Extractors and mergers: `retdec_ordinals_extract`, `angr_wdk_extract_signatures`, `win32_enum_groups`, `gdt_extract_enums`, `gdt_extract_structs`, `merge_gdt_struct_widths`, `phnt_extract_structs`.
- Make `win_api_signatures` regenerable again. Its extractor,
  `gdt_extract_signatures.py`, was removed from tracking in 5c5d1e288 (it
  survives in history at `5c5d1e288^`). `gdt_extract_structs` and
  `gdt_extract_enums` import it, so neither of those runs from today's tree either.
- Add a CI gate that does not exist today: every shipped pack, and every
  shipped JSON a script writes, round-trips through the Rust code (see
  "Three levels of parity evidence" for what equality means per codec).

## Non-goals

- Moving generation to `fission-data`. That is the next step, designed
  separately once this lands.
- Changing any pack format, codec, kind, or block layout.
- Regenerating packs from newer upstream versions. Shipped bytes do not change
  in any PR of this work.
- Porting the hand-written `base_types.json` and `call_param_rules.json`. They
  have no generator and stay as data.
- Folding `pack_die` or `pack_fid` into the new code. They are already Rust.

## Anti-goals (a failure even if it compiles)

- A port that is "close" to the Python output. Parity is byte equality on the
  same inputs, or an explained, owner-approved difference.
- A port PR that changes a shipped `.fpk` or `.json`. Such a PR changes
  decompiler inputs without the evidence that change needs.
- New production dependencies (Core Rule 5). The crate already has `flate2`,
  `zstd`, `serde_json` and `memmap2`. Anything else needs the owner's yes.

## Constraints

- Owner: `fission-signatures`. It already holds the reader and writer
  (`src/fpk.rs`: `pack`, `pack_with`, `pack_keeping_key_runs`, `read_all`) and
  the existing Rust packers (`repack_signatures`, `pack_fid`).
- One script per PR, move-free, with the parity evidence in the PR body. The
  Python script is deleted in the same PR that shows parity. `fpk_pack.py` is
  imported by the other packers, so it goes last.
- No upstream input is committed to Fission. Parity runs download pinned
  inputs into a gitignored directory.
- The shared Mac limits apply: `jobs = 4` and `NEXTEST_TEST_THREADS=4`, no
  whole-workspace runs.

## Approaches considered

- **A. Hand generation to `fission-data` now, with Python.** Rejected by the
  owner. It moves two languages and a cross-check between them.
- **B. Release asset fetched at build time.** Rejected. It makes `cargo build`,
  Nix and crate packaging depend on the network.
- **C. Port to Rust in Fission first (chosen).** It is the slowest of the three,
  but the later move carries one tool, and ADR 0022 Decision 5 is met first.

Within C, there were three choices for where the code lives:

- **Library modules plus subcommands on the existing `repack_signatures` binary (chosen).**
  This extends the existing owner, and that binary is already the pack tool.
- A new crate. Rejected: it would sit parallel to the owner.
- One binary per script. Rejected: twelve near-identical `main`s.

## Design

### Code layout

- `crates/fission-signatures/src/gen/`, as library modules:
  - `text_pack`: the `fpk_pack.py` behaviour, line-oriented records to `.fpk`.
  - `ordinals`, `exports`, `golang`, `structures`: the four packers.
  - `gdt/`: one reader for Ghidra's packed BufferFile databases, shared by the
    `signatures`, `structs` and `enums` extractors.
  - `wdk`, `enum_groups`, `phnt`, `struct_merge`: the other extractors.
- `src/bin/repack_signatures.rs` gains one subcommand per port, for example
  `pack-ordinals`, `gdt-structs` or `phnt-structs`. The existing `zstd` and
  `go-merge` subcommands stay.
- Each module has unit tests that build small inputs in code: a synthetic
  BufferFile, a few header lines, a few records. No upstream file is committed.
  Tests sit under the crate's existing `tests/` purposes (ADR 0029).

### Three levels of parity evidence

1. **Repack (CI, no upstream inputs).** A test opens every shipped pack. It
   decodes the pack with `read_all`, repacks it with the Rust writer using the
   pack's own kind, codec and layout, and compares:
   - **zstd packs** (codec 2: `ordinals`, `ghidra_exports`, `go.fn`, `go.ty`)
     must be identical bytes. They were written by Rust already
     (`repack_signatures zstd`/`go-merge`), so this is reachable. The
     block size and zstd level of each pack are found by trying the
     subcommand's settings and are recorded in the test.
   - **zlib packs** (codec 1, nine packs written by Python's
     `zlib.compress(..., 9)`) cannot be byte-identical. `flate2`'s default
     `miniz_oxide` backend does not produce C zlib's bytes (`fpk.rs` says so),
     and a C-zlib backend would be a new dependency. For these the test
     requires equal header kind, codec, record count and block count, equal
     block keys and boundaries, and equal decompressed block bytes. That is
     everything a reader sees. Compressed lengths, offsets and the payload
     digest may differ.
   - Coverage: the test lists every `.fpk` under `crates/fission-resources/data/`
     with its class: zstd-bytes, zlib-content, or not ours (FID packs from
     `fission-data`). It fails on an unlisted pack, so a new pack cannot
     escape the gate. `die_signatures` (zlib, written by `pack_die`) is zlib-content.
   - Shipped JSON written by a script (`enum_groups.json`) gets the same
     treatment: parse into the Rust model, re-serialize, identical bytes.
   This replaces `fpk.rs`'s `rust_and_python_packers_produce_equivalent_files`,
   which runs `scripts/fpk_pack.py`. It is the gate that remains after the
   Python is gone. Converting the zlib packs to zstd would make them
   byte-reproducible, but it changes shipped bytes. That is a separate decision
   and is not part of this work.
2. **Same inputs, same output (each PR, run by hand).** The PR fetches the
   pinned upstream inputs and runs the Python script (from today's tree; for
   the GDT signature extractor, from `5c5d1e288^`) and the Rust subcommand on
   them. It then compares the outputs. Intermediate text and JSON must be identical
   bytes. The Rust side writes Python's `json.dump` format exactly (indent,
   `sort_keys`, `ensure_ascii` escaping, number formatting) with a small
   in-crate writer, not a new dependency. Packs are compared as in level 1,
   because Python writes zlib and the shipped zstd packs passed through a
   Rust re-compression step. The PR body carries the
   commands, the input pins and their SHA-256, and the result.
3. **Regenerated equals shipped (each PR, reported).** The PR runs the Rust
   pipeline end to end and compares the result with the committed pack. Where
   they differ because the committed data has inputs that git does not record,
   the PR reports the difference and leaves the committed bytes alone. Two
   such cases are known: the older `structures.json` base, and the hand-curated
   part of `ntoskrnl_signatures`.

Two packs need writer support that `fpk.rs` lacks today, without changing
their layout. `structures.fpk` (kind 2, json-lines) is keyed by the record's
JSON `name`, not by a `|`-split field. The writer gains that keying mode,
producing the layout the reader already understands, and level 1 proves the
layout is unchanged.

### Pinned inputs

Every input used for level 2 and 3 parity is pinned:

| Input | Pin |
|---|---|
| Ghidra data: `.exports`, `.gdt`, go-api snapshots | Ghidra 12.0.4 |
| RetDec ordinal tables | `avast/retdec@9450585772e6f1c18e5f0b2ad5518a18d6bce71e` |
| angr WDK prototypes | `angr/angr@5f8f072c8db1dac04cc8b2714dce73da77f67bf5` |
| phnt headers | `systeminformer-3.2.25011.2103` |
| win32metadata | pinned version, to be recorded |

The first four pins come from `THIRD_PARTY.md`. A PR that finds a pin
missing (win32metadata, and the "flat constants" input of `win32_enum_groups`)
records one before it claims parity. If the original input cannot be
identified, the PR does not block. It shows level 2 on the best identifiable
input, reports level 3 as not reproducible, and leaves the shipped file alone.
The same rule covers data that exists only inside a shipped pack: the
hand-curated part of `ntoskrnl_signatures` and the old `structures.json`
base. Level 1 still covers those packs. Where their curated source should live
is decided with the `fission-data` move. The download location is gitignored
scratch under `target/`. The list becomes `fission-data`'s source manifest
when generation moves.

### Pull request order

The easiest port goes first; each PR is independent and verified on its own.

1. `gen::text_pack` plus the level 1 repack test over all shipped packs. It
   replaces the Python cross-check test. `fpk_pack.py` stays until PR 11,
   because the remaining Python packers import it.
2. `retdec_ordinals_extract` + `pack_ordinals`.
3. `pack_ghidra_exports`.
4. `pack_golang_typeinfo`, next to the existing `go-merge`.
5. `angr_wdk_extract_signatures`.
6. `win32_enum_groups`.
7. The `gdt` reader + `gdt_extract_enums`.
8. `gdt_extract_structs` + `merge_gdt_struct_widths`.
9. GDT function signatures. This restores the lost extractor in Rust;
   level 2 parity uses the script from `5c5d1e288^`.
10. `phnt_extract_structs`. This is the largest port (664 lines, a C struct
    layout calculator).
11. `pack_structures`, then delete `fpk_pack.py`. This PR also updates
    `THIRD_PARTY.md`, `docs/RESOURCES.md`, `crates/fission-signatures/README.md`
    and the comments that name the scripts. It marks ADR 0022 step 4 done.

### Verification for every PR

- Gates: `cargo fmt --all --check`, `cargo clippy -p fission-signatures`,
  `cargo nextest run -p fission-signatures`, `cargo test --doc -p fission-signatures`,
  and `cargo xtask preflight`.
- Level 1 stays green.
- Level 2 and 3 results go in the PR body. The PR also lists every check it
  did not run.
- No decompiler output changes, because shipped bytes do not change.
  FreshBench is therefore not required. If a PR does change shipped bytes, it
  stops and asks.

## Decided by the owner

- 2026-12-17: approach C, Rust first in Fission, then the move.

## Open for the owner

1. **`win_api_signatures`.** It is the largest signature pack and today no
   tracked tool can rebuild it. The choice is between two options:
   - Port its extractor (PR 9). This is recommended: it makes the data
     regenerable, which is the point of the move. Its oracle is a heuristic
     buffer scan from `5c5d1e288^`, and the Ghidra version behind the shipped
     pack is not recorded. Level 2 is therefore the claim, and level 3 may
     differ for reasons other than the port.
   - Declare it frozen data like `base_types.json`, and drop PR 9. PRs 7
     and 8 still need the BufferFile reader. Their level 2 then runs the old
     signature module only as the library the Python struct and enum
     extractors import.
2. **Downloads for parity.** Level 2 needs Ghidra 12.0.4 data files from the
   release archive (about 400 MB once) and the other pinned sources, fetched
   on this Mac. The alternative is to run level 2 on a GitHub runner through
   `cargo xtask remote`.

## Settled while writing (author's calls, open to correction)

- The zlib packs are judged on decoded content and layout, not bytes. Bytes are
  required for zstd packs and for every text or JSON output (level 1, above).
- JSON parity uses a hand-written writer for Python's format.
- The `structures.fpk` keying mode is added to the shared writer, with an
  unchanged layout.
- A missing input pin does not block a PR. It is reported.
- The level 1 test fails on any unclassified `.fpk`.

## Left to the builder

- Subcommand names, module boundaries inside `gen/`, and the exact place of
  each test file under the crate's test purposes.
- How the repack test discovers which shipped packs came from Python.
  Options are a list in the test, or the pack's kind field.
