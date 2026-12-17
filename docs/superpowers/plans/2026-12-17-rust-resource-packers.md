# Rust Resource Packers Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace every Python script that writes into `crates/fission-resources/data/` with Rust in `fission-signatures`. Each port is proven equal to the Python output on the same inputs. Shipped bytes do not change.

**Architecture:**
- Library modules under `crates/fission-signatures/src/regen/`, one per script family.
- Subcommands on the existing `repack_signatures` binary.
- A CI round-trip gate over every shipped pack, in `tests/roundtrip.rs`.
- Each task is one pull request off `main`, and deletes its Python script once parity is shown.

**Tech Stack:** Rust 2024, the existing `flate2`, `zstd`, `serde_json`, `memmap2`. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-17-rust-resource-packers-design.md`

## Global Constraints

- No new production or dev dependencies. Available: `flate2` (miniz_oxide backend), `zstd` 0.14, `serde`/`serde_json`, `memmap2`, `thiserror`, `fission-core`, `fission-util`.
- Shipped bytes under `crates/fission-resources/data/` do not change in any task. If a task would change them, stop and ask the owner.
- Equality bar:
  - Text and JSON outputs: identical bytes.
  - Packs, zstd or zlib: equal kind, codec, record count, block count, block first-keys, and decompressed block bytes. A pack the Rust writer reproduces byte for byte is checked at that stronger bar (Task 1's `Bytes` class). The shipped zstd packs are not byte-reproducible with this crate's libzstd, so they are judged on content (ruling, 2026-12-17).
- A Python script is deleted in the same PR that shows its parity. `scripts/fpk_pack.py` is deleted last (Task 11).
- Every PR body carries:
  - the parity commands;
  - the input pins with their SHA-256;
  - the level 2 and level 3 results;
  - the checks not run.
- Parity inputs live under the gitignored `target/resource-inputs/`, downloaded once on this Mac. They are never committed.
- Shared Mac: `jobs = 4`, `NEXTEST_TEST_THREADS=4`, no whole-workspace runs.
- Repository text is in English. Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. PR bodies end with `🤖 Generated with [Claude Code](https://claude.com/claude-code)`. No draft PRs.
- Branch each task from `origin/main`. If the previous task has not merged and the new one needs its code, stack on it and retarget after the base lands (land-prs skill). Never rebase or force-push.

## Review Focus

1. **Text input with CRLF, lone CR, or whitespace-only lines.** `fpk_pack.py` reads in Python text mode (universal newlines): `\r\n` and a lone `\r` both end a line and neither survives. It then drops lines where `strip()` is empty and lines starting with `#`. The Rust reader must do exactly that. Task 1 pins it with a test.
2. **Records with equal keys.** The sort must be stable, so equal-key records keep their input order, as Python's `sorted` does. Task 1 pins it.
3. **Non-ASCII names.** Keys sort by UTF-8 bytes, which is code-point order, as Python sorts `str`. JSON output escapes non-ASCII as `\uXXXX` (`ensure_ascii=True`), with surrogate pairs above U+FFFF. Task 1 pins the sort and Task 6 the escaping.
4. **Empty input and a single record longer than the block target.**
   - Empty input gives a valid pack with 0 records and 0 blocks.
   - An oversize record gets a block of its own.
   - Task 1 pins both.
5. **A new `.fpk` added without a class.** The round-trip gate fails instead of skipping it. Task 1 pins it.

## Parity inputs (used from Task 2 on)

Download once into `target/resource-inputs/`. Record each SHA-256 in the PR that first uses it.

| Input | Fetch | Used by |
|---|---|---|
| Ghidra 12.0.4 | `gh release view Ghidra_12.0.4_build -R NationalSecurityAgency/ghidra --json assets`. Download the `ghidra_12.0.4_PUBLIC_*.zip` asset, then unzip only `*/Ghidra/Features/Base/data/symbols/**`, `*/Ghidra/Features/Base/data/typeinfo/**` and the go-api snapshot files | Tasks 3, 4, 7, 8, 9 |
| RetDec | `git clone` avast/retdec, check out `9450585772e6f1c18e5f0b2ad5518a18d6bce71e` | Task 2 |
| angr | `git clone` angr/angr, check out `5f8f072c8db1dac04cc8b2714dce73da77f67bf5` | Task 5 |
| phnt | System Informer release `3.2.25011.2103`; resolve the tag with `gh release list -R winsiderss/systeminformer` | Task 10 |
| win32metadata | Pin found in Task 6 | Task 6 |

The Python oracle for each task:
- `scripts/<name>.py` from `origin/main`.
- The GDT signature extractor: `git show 5c5d1e288^:scripts/gdt_extract_signatures.py > target/resource-inputs/oracle/gdt_extract_signatures.py`. Copy `gdt_extract_structs.py` and `gdt_extract_enums.py` beside it, so their `from gdt_extract_signatures import ...` resolves.

---

### Task 1: Text packing, a keyed writer, and the round-trip gate

**Files:**
- Modify: `crates/fission-signatures/src/fpk.rs`
  - Generalize `pack_grouped`'s key function.
  - Add `RecordKey`, `pack_keyed`, `FpkReader::block_keys` and `content_matches`.
  - Remove the test `rust_and_python_packers_produce_equivalent_files`.
- Create: `crates/fission-signatures/src/regen/mod.rs`, `crates/fission-signatures/src/regen/text_pack.rs`
- Modify: `crates/fission-signatures/src/lib.rs` (`pub mod regen;`)
- Modify: `crates/fission-signatures/src/bin/repack_signatures.rs` (the `pack-text` subcommand and the usage line)
- Modify: `crates/fission-signatures/tests/roundtrip.rs` (the new gate)

**Interfaces:**
- Produces:
  - `pub enum RecordKey { PipeField(usize), JsonName }` in `fpk`. `PipeField(n)` is the n-th `|`-separated field; `JsonName` is the top-level `"name"` string member, or `""` when absent, as `fpk_pack.py` does.
  - `pub fn pack_keyed(records: &[String], kind: u16, codec: u16, key: RecordKey, block_target: usize, keep_key_runs: bool) -> Vec<u8>`. The existing `pack`, `pack_with`, `pack_with_locators` and `pack_keeping_key_runs` delegate to it with `RecordKey::PipeField(_)`, and their output is unchanged.
  - `impl FpkReader { pub fn block_keys(&self) -> Vec<&str> }`
  - `pub fn content_matches(a: &FpkReader, b: &FpkReader) -> Result<(), String>`. It compares kind, codec, record count, block count, block keys and each `block_at(i)`, and its `Err` names the first difference.
  - `regen::text_pack::records_from_text(text: &str) -> Vec<String>`
  - `regen::text_pack::KIND_PIPE_TEXT: u16 = 1`, `KIND_JSON_LINES: u16 = 2`
  - `regen::text_pack::pack_text(text: &str, kind: u16) -> Vec<u8>`. This is exactly `fpk_pack.py`: codec zlib, block target 64 KiB, key by kind, no key runs.
  - CLI: `repack_signatures pack-text <input> <out.fpk> --kind pipe-text|json-lines`

- [ ] **Step 1: Write the failing unit tests** in `regen/text_pack.rs`.

```rust
#[test] fn input_filter_matches_fpk_pack_py() {
    let text = "# c\n\n  \nb|1\r\na|2\rc|3\n#x\n";
    assert_eq!(records_from_text(text), vec!["b|1".to_string(), "a|2".to_string(), "c|3".to_string()]);
}
#[test] fn equal_keys_keep_input_order() {
    let img = pack_text("k|2\nk|1\na|0\n", KIND_PIPE_TEXT);
    let r = FpkReader::from_bytes(img).unwrap().read_all().unwrap();
    assert_eq!(r, vec!["a|0", "k|2", "k|1"]);
}
#[test] fn keys_sort_by_code_point() {
    let img = pack_text("é|1\nz|1\nA|1\n", KIND_PIPE_TEXT);
    let r = FpkReader::from_bytes(img).unwrap().read_all().unwrap();
    assert_eq!(r, vec!["A|1", "z|1", "é|1"]);
}
#[test] fn json_lines_are_keyed_by_name() {
    let img = pack_text("{\"name\":\"b\"}\n{\"name\":\"a\",\"x\":1}\n{\"x\":2}\n", KIND_JSON_LINES);
    let r = FpkReader::from_bytes(img).unwrap();
    assert_eq!(r.read_all().unwrap()[0], "{\"x\":2}");          // "" sorts first
    assert_eq!(r.block_keys(), vec![""]);
}
#[test] fn empty_input_is_a_valid_empty_pack() {
    let r = FpkReader::from_bytes(pack_text("# only\n", KIND_PIPE_TEXT)).unwrap();
    assert_eq!((r.record_count(), r.block_count()), (0, 0));
}
#[test] fn an_oversize_record_gets_its_own_block() {
    let big = format!("m|{}\n", "x".repeat(70 * 1024));
    let r = FpkReader::from_bytes(pack_text(&format!("a|1\n{big}z|1\n"), KIND_PIPE_TEXT)).unwrap();
    assert_eq!(r.block_keys(), vec!["a", "m", "z"]);
}
```

- [ ] **Step 2: Run them and confirm they fail.**
  - Run: `cargo nextest run -p fission-signatures text_pack`
  - Expected: compile error, because `regen::text_pack` does not exist.

- [ ] **Step 3: Implement the generic writer and the text packing.** Implement `RecordKey`, `pack_keyed`, `block_keys`, `content_matches`, `records_from_text` and `pack_text`.
  - `pack_grouped`'s key closure becomes a match on `RecordKey`.
  - `JsonName` parses each line with `serde_json::from_str::<serde_json::Value>`.
  - Keep the existing `pack*` functions as thin wrappers.

- [ ] **Step 4: Run the tests and confirm they pass.**
  - Run: `cargo nextest run -p fission-signatures`
  - Expected: all pass, including the existing `fpk` tests (wrappers unchanged).

- [ ] **Step 5: Write the round-trip gate** in `tests/roundtrip.rs`.
  - Test: `every_shipped_pack_repacks_from_its_own_records`.
    - It iterates `fission_core::resources::embedded_files()` filtered to `.fpk`.
    - It looks each one up by file name in a `const SHIPPED: &[(&str, Class, RecordKey, usize /*block*/, bool /*key runs*/)]` table.
    - It panics on a name missing from the table, and on a table entry no embedded file matched.
    - `Class::Bytes` requires `pack_keyed(read_all, kind, codec, ...) == original bytes`.
    - `Class::Content` requires `content_matches`.
  - Settings: every pack starts with `RecordKey::PipeField(0)`, block 65536, no key runs. The exception is `structures.fpk`, which uses `JsonName`.
  - For a zstd pack, find the settings that reproduce its bytes by trying block ∈ {65536, 1048576} × key runs ∈ {false, true}, and record them in the table.
  - A pack is `Bytes` if some setting reproduces it exactly, otherwise `Content`. `die_signatures.fpk` was written by Rust `pack_die`, so try `Bytes` first.
  - The expected count is all 13 shipped packs:
    - zstd: `ghidra_exports`, `ordinals`, `go.fn`, `go.ty`;
    - zlib: `die_signatures`, `generic_clib_64_signatures`, `generic_clib_signatures`, `mac_osx_signatures`, `ntoskrnl_signatures`, `structures.bysize`, `structures`, `wdk_signatures`, `win_api_signatures`.

- [ ] **Step 6: Run the gate, then break it on purpose.**
  - Run: `cargo nextest run -p fission-signatures --test roundtrip every_shipped_pack`
  - Expected: PASS.
  - Then temporarily change `structures.fpk`'s key to `PipeField(0)` and confirm the test fails at `structures.fpk` with a block-key difference. Restore it.

- [ ] **Step 7: Add the `pack-text` subcommand and check it on a shipped pack.**
  - `repack_signatures pack-text <in> <out> --kind ...` reads the file, calls `pack_text`, and writes the result.
  - To check it: extract the records of `wdk_signatures.fpk` to text, pack them with both `python3 scripts/fpk_pack.py --kind pipe-text` and `repack_signatures pack-text`, and compare the two with `content_matches`. Use a throwaway `#[ignore]` test or a scratch binary; do not commit it. Record the result in the PR body.

- [ ] **Step 8: Run the gates and commit.**
  - Run `cargo fmt --all --check`.
  - Run `cargo clippy -p fission-signatures --locked -- -D warnings -A clippy::style -A clippy::complexity`.
  - Run `cargo test --doc -p fission-signatures` and `cargo xtask preflight`.
  - Commit with the message `fission-signatures: keyed fpk writer, Rust text packing, shipped-pack round-trip gate`.
  - Open the PR. Its body says:
    - the round-trip test replaces the removed Python cross-check;
    - which packs are `Bytes` and which are `Content`, with the settings found.

### Tasks 2–10: one port each

Every task in this group follows the same shape. The Python script is the behavioural spec: port its logic, including its sort orders, filters, skip rules and output formatting.

**Shape of each task:**
- **Files:**
  - Create: `crates/fission-signatures/src/regen/<module>.rs`.
  - Modify: `regen/mod.rs`, `bin/repack_signatures.rs` (the subcommand and the usage line).
  - Delete: the listed Python scripts.
  - Modify: every comment and doc that names the deleted script. Find them with `git grep -n <script>.py`. `THIRD_PARTY.md` and `crates/fission-signatures/README.md` always need it.
- **Step 1, tests first.** Write unit tests over synthetic inputs built in code: a few header lines, a tiny JSON, a hand-built buffer. Each test pins one rule the Python script applies. Run them, see them fail to compile, implement, see them pass.
- **Step 2, level 2 parity.** Run the Python oracle and the Rust subcommand on the same pinned inputs, into `target/resource-inputs/out/{py,rs}/`.
  - Intermediate text or JSON: compare with `cmp`. Expected: no output.
  - Packs: compare with `content_matches`, after the same `repack_signatures zstd`/`go-merge` step that produced the shipped file (bytes where Task 1 classed the shipped pack `Bytes`).
- **Step 3, level 3.** Run the Rust pipeline end to end and compare the result with the shipped file (same bar).
  - A difference whose cause is input git does not record is reported in the PR and the shipped file is left alone.
  - Any other difference is a port bug.
- **Step 4, gates.** Same as Task 1 Step 8. The round-trip gate stays green.
- **Step 5, commit and PR.** The body follows Global Constraints.

| Task | Module | Subcommand(s) | Deletes | Output it must reproduce | Notes |
|---|---|---|---|---|---|
| 2 | `regen::ordinals` | `ordinals-extract`, `pack-ordinals` | `retdec_ordinals_extract.py`, `pack_ordinals.py` | `*_ordinals.json` (bytes), then `ordinals/ordinals.fpk` | `pack_ordinals.py`'s default input dir is stale; the subcommand takes the input dir explicitly |
| 3 | `regen::exports` | `pack-exports` | `pack_ghidra_exports.py` | `ordinals/ghidra_exports.fpk` | input: Ghidra `symbols/{win32,win64}/*.exports` |
| 4 | `regen::golang` | `pack-golang` | `pack_golang_typeinfo.py` | `go1.X.{fn,ty}.fpk` intermediates; after `go-merge`, `go.fn.fpk`/`go.ty.fpk` (content) | the default dir is stale; take it explicitly |
| 5 | `regen::wdk` | `wdk-extract` | `angr_wdk_extract_signatures.py` | `wdk_signatures.txt` (bytes), then the pack via `pack-text` | `--skip-names` takes the two signature files, as now |
| 6 | `regen::enum_groups` + `regen::py_json` | `enum-groups` | `win32_enum_groups.py` | `win32/enum_groups.json` (bytes) | see below |
| 7 | `regen::gdt::{buffer_file, enums}` | `gdt-enums` | `gdt_extract_enums.py` | enum JSON (bytes) | see below |
| 8 | `regen::gdt::structs`, `regen::struct_merge` | `gdt-structs`, `merge-struct-widths` | `gdt_extract_structs.py`, `merge_gdt_struct_widths.py` | per-archive `*_structures.json` and merged JSON (bytes) | consumes the Task 7 reader |
| 9 | `regen::gdt::signatures` | `gdt-signatures` | none (the script is not tracked) | `*_signatures.txt` (bytes) for `generic_clib`, `generic_clib_64`, `windows_vs12_32/64`, `mac_osx` | see below |
| 10 | `regen::phnt` | `phnt-structs` | `phnt_extract_structs.py` | `phnt_structures.json` (bytes) | see below |

**Interfaces each task adds** (later tasks use these names):

- **Task 6:**
  - `regen::py_json::to_string(value: &serde_json::Value, indent: Option<usize>, sort_keys: bool) -> String` reproduces Python `json.dumps` with `ensure_ascii=True` and default separators: `", "`/`": "` without indent, `","`/`": "` with indent.
  - Tests:
    - `"é"` → `"é"`;
    - U+1F600 → `"😀"`;
    - nested `sort_keys`;
    - integer `1` stays `1`;
    - float `1.0` → `1.0`.
  - Tasks 7, 8 and 10 use it for their JSON.
  - Task 6 also finds and records the win32metadata pin and the producer of `--constants <flat-constants.json>`. If the producer cannot be found, the PR runs level 2 on a reconstructed input, reports level 3 as not reproducible, and does not block.
  - Task 6 also adds `enum_groups.json` to the round-trip gate: parse it with `serde_json`, re-serialize it with `py_json::to_string` (with the script's indent and `sort_keys`), and require identical bytes.
- **Task 7:**
  - `regen::gdt::buffer_file::BufferFile::parse(bytes: &[u8]) -> Result<BufferFile, GdtError>`
  - `BufferFile::leaves(&self) -> impl Iterator<Item = Leaf<'_>>`, where `Leaf` exposes the node type (`LONGKEY_VAR_REC`, `LONGKEY_FIXED_REC`) and its records as `(key: i64, bytes: &[u8])`.
  - It ports `read_gdt_buffer_file`, `walk_all_leaves`, `read_string`, `_i32` and `_i64` from the `5c5d1e288^` signature script.
  - The raw-deflate (`zlib` wbits −15) decompression uses `flate2::read::DeflateDecoder`.
  - Tests build a two-leaf buffer by hand.
- **Task 8:**
  - `regen::gdt::structs::extract(bf: &BufferFile) -> Vec<StructLayout>`
  - `regen::struct_merge::merge(a32: &[StructLayout], a64: &[StructLayout]) -> Vec<StructLayout>`
  - `StructLayout` carries the `structures.json` shape from the script's docstring: `name`, `size_32`, `size_64`, and `fields` with `name`, `type_name`, `offset_*` and `size_*`.
  - Task 10 emits the same type.
- **Task 9:**
  - `regen::gdt::signatures::extract(bf: &BufferFile) -> Vec<String>` gives pipe-text records, `name|return_type|param:type,...`.
  - The oracle is a heuristic buffer scan. Port its scan as is, and do not "fix" it in this PR.
  - Level 3 against `win_api_signatures.fpk` is reported. The Ghidra version behind the shipped pack is not recorded, so a difference there is expected and is not a port bug unless level 2 also differs.
- **Task 10:**
  - `regen::phnt::extract(include_dir: &Path, base_types: &Path) -> Vec<StructLayout>`
  - It ports the MSVC layout calculator.
  - Tests:
    - natural alignment;
    - a nested struct;
    - a union;
    - an array field;
    - a struct whose body has `#if`, which is skipped;
    - a field with an unknown type, which skips the struct.

### Task 11: Structures pack, delete `fpk_pack.py`, close step 4

**Files:**
- Create: `crates/fission-signatures/src/regen/structures.rs`
- Modify: `repack_signatures.rs` (the `pack-structures` subcommand)
- Delete: `scripts/pack_structures.py`, `scripts/fpk_pack.py`
- Modify:
  - `crates/fission-signatures/src/fpk.rs`: the module doc and `pack`'s doc stop naming `fpk_pack.py`. Find the lines with `git grep -n fpk_pack`.
  - `THIRD_PARTY.md`, `docs/RESOURCES.md`, `docs/architecture/FID_GDT.md`, `crates/fission-signatures/README.md`.
  - `docs/adr/0022-one-binary-embedded-resources.md`: mark migration step 4 done, with the PR numbers.

**Interfaces:**
- Consumes:
  - `StructLayout` (Task 8);
  - `pack_keyed` with `RecordKey::JsonName` (Task 1);
  - `py_json::to_string` (Task 6).
- Produces: `regen::structures::pack(corpus_dir: &Path) -> (Vec<u8> /*structures.fpk*/, Vec<u8> /*structures.bysize.fpk*/)`. It ports `pack_structures.py` exactly, including its record JSON spelling and its by-size key format.

- [ ] **Step 1:** Write unit tests for the record spelling and the by-size key, then implement them (same red-green as above).
- [ ] **Step 2:** Run level 2 on the struct corpus. The corpus is the Task 8 and Task 10 outputs plus the older `structures.json` base, which only exists inside the shipped pack. Reconstruct that base by reading `structures.fpk` and removing the records the extractors produce, and say so in the PR.
- [ ] **Step 3:** Check that `git grep -n -E "scripts/(fpk_pack|pack_structures|pack_|.*_extract)" -- ':!docs/changelog'` returns only historical prose. Expected: no live reference.
- [ ] **Step 4:** Run the gates and the round-trip gate, then commit and open the PR. The body lists every Python script deleted across Tasks 2–11 and the evidence PR for each.

## Self-review notes

- **Spec coverage:**
  - The 12 scripts map to Tasks 1, 2–10 and 11.
  - The `win_api` extractor is Task 9.
  - The round-trip gate, including the JSON round-trip of `enum_groups.json`, is Task 1 Step 5 plus Task 6. Task 6 adds `enum_groups.json` to the gate, through `py_json`, as a `Bytes`-class JSON entry.
  - Pinned inputs have their own section.
  - Missing pins do not block (Task 6).
  - The end state is reached in Task 11.
- **Types used across tasks:**
  - `RecordKey`, `pack_keyed`, `content_matches` (Task 1);
  - `py_json::to_string` (Task 6);
  - `BufferFile` (Task 7);
  - `StructLayout` (Tasks 8, 10, 11).
