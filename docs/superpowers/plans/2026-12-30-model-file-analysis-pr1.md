# Model File Analysis, PR 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `fission_cli model <file>` analyzes GGUF and safetensors files, and no
model file (GGUF, safetensors, pickle, legacy `torch.save`, ONNX) is ever loaded
as a program.

**Architecture:** A new leaf crate `fission-model` owns signatures, bounded
parsing, findings and the report. `fission-loader` depends on it and refuses
model files through a new route. `fission_cli` gets the `model` command, a model
branch in `info`, and one shared ranged check in front of every whole-file read.

**Tech Stack:** Rust 2024, `serde`, `serde_json`, `fission-util`. No new
third-party dependency.

**Spec:** [`docs/superpowers/specs/2026-12-30-model-file-analysis-design.md`](../specs/2026-12-30-model-file-analysis-design.md).
This plan covers delivery step 1. Steps 2–5 (DEFLATE move, ranged ZIP, pickle
machine, ONNX) get their own plans.

## Global Constraints

- Zero new production dependencies; readers are written from the format
  specifications; nothing is copied from another project.
- `#![forbid(unsafe_code)]`. File offsets and counts are `u64`, converted with
  `try_from` and checked arithmetic. No `as usize` on a file value.
- Nothing from a file is executed, rendered as a template, or opened as a path.
- **In this PR every verdict is `unknown`.**
- The CLI JSON contract changes by addition only.
- Every string that came from a file is escaped by `fission_model::sanitize`
  when the report is built.
- Deterministic output: no hash-map iteration order in anything printed.
- Limits: safetensors header 100,000,000 bytes; stored string 16 MiB, printed up
  to 4 KiB; classified name 4 KiB; tensors, metadata entries, elements per array
  1,000,000 each; tensor rank 32; nesting depth 64; pickle walk for the
  signature 100,000 opcodes, for the polyglot probe 5,000,000.
- Everything in the repository is in English.
- Tests use synthetic files built in code.
- No commit and no push unless the owner asks.
- The dev Mac is shared: one heavy cargo job at a time; check
  `scripts/agent/machine_status.sh` before building `fission-cli`.

## Review Focus

1. A large headerless **program** (BIOS, raw firmware) or a text file is claimed
   as a model and refused. Expected: routes exactly as before. (Task 2 negative
   tests, Task 6 route tests.)
2. A **pipe or FIFO** input (`info <(cmd)`): a pre-read sniff would consume it.
   Expected: the pre-check ignores anything that is not a regular file. (Task 6.)
3. A **truncated download** of a real GGUF or safetensors file. Expected: a
   report with incomplete coverage and the tensors that are described, exit 0,
   never "unsupported format". (Tasks 3, 4.)
4. A **large real model** (hundreds of thousands of vocabulary entries, tens of
   gigabytes of tensors). Expected: seconds, bounded memory, no limit hit for an
   ordinary vocabulary, bounded output. (Task 3.)
5. `info --json` on a model from a script that used `info` to tell programs
   apart. Expected: the new branch is distinct (`verdict`, `coverage`,
   `findings`) and carries no program fields. (Task 8.)

## Deviations from the spec, to record in it (Task 1)

- A safetensors header may start with JSON whitespace (the Rust reader accepts
  it), so the signature skips whitespace before `{`.
- A stream that is nothing but complete protocol 2+ pickles is claimed even
  without an import, so a large data-only pickle cannot load as a BIOS image.
- ONNX: when the bytes of the `graph` are available, the first one must be a
  `GraphProto` field tag (keeps text files from being claimed).
- A second error code, `input_not_a_model`, for `model` on anything else.
- The PyTorch zip signature moves to step 4 (it needs the ZIP reader). The
  loader already treats every ZIP as a container; `model` reports ZIP input as
  not yet analyzed.

## File Structure

| Path | Responsibility |
|---|---|
| `crates/fission-model/src/lib.rs` | public API, `analyze` |
| `…/src/source.rs` | ranged reading (`Source`, `FileSource`, buffered `Reader`) |
| `…/src/sanitize.rs` | escaping of file-derived text |
| `…/src/report.rs` | report types, finding order, truncation |
| `…/src/limits.rs` | the constants above |
| `…/src/detect.rs` | `ModelFormat`, signatures |
| `…/src/pickle/opcodes.rs` | opcode decoder (all of protocols 0–5) |
| `…/src/pickle/walk.rs` | stack-disciplined walk used by signature and probe |
| `…/src/onnx.rs` | ONNX signature only |
| `…/src/gguf.rs`, `…/src/gguf/types.rs`, `…/src/gguf/template.rs` | GGUF |
| `…/src/safetensors.rs` | safetensors |
| `crates/fission-loader/src/loader/model.rs` | the pre-read check and the yield rule |
| `crates/fission-cli/src/cli/oneshot/model.rs` | `model` command and the `info` summary printer |

---

### Task 1: The crate, ranged reading, sanitizer, report types

**Files:**
- Create: `crates/fission-model/` with `cargo xtask new crate fission-model --description "Bounded, non-executing analysis of AI model files" --no-catalog`, then `src/{source,sanitize,report,limits}.rs`, `tests/common/mod.rs`, `tests/integration.rs`
- Modify: `scripts/check/feature_unification.py` (`EXEMPT["fission-model"] = "leaf contract"`), `docs/PROJECT_MAP.md`, `docs/WORKSPACE_CATALOG.md`, `Cargo.lock`, the spec ("Deviations" above)

`cargo xtask new crate` has two known defects on `main`: its catalog step calls a
removed script (hence `--no-catalog`; then run `cargo update --workspace
--offline` and `cargo xtask codegen workspace-catalog > docs/WORKSPACE_CATALOG.md`),
and it puts the `PROJECT_MAP.md` row above the table separator (move it).

**Interfaces (produces):**

```rust
// source.rs
pub trait Source {
    fn len(&self) -> u64;
    fn read_exact_at(&mut self, offset: u64, buffer: &mut [u8]) -> std::io::Result<()>;
}
impl Source for &[u8] {}
pub struct FileSource { /* File, len */ }
impl FileSource { pub fn open(path: &Path) -> std::io::Result<Self>; } // InvalidInput for a non-regular file
pub(crate) struct Reader<'a>; // position, remaining, u8/u16/u32/u64 (either byte order), bytes(n) bounded, skip(n)

// sanitize.rs
pub struct Clipped { pub text: String, pub truncated: bool }
pub fn escape(text: &str) -> String;
pub fn escape_clipped(text: &str, max_bytes: usize) -> Clipped;

// report.rs — all derive Debug, Clone, Serialize
pub enum Verdict { Dangerous, Unknown, NoKnownRisk }        // snake_case
pub enum CoverageState { Complete, Incomplete }             // snake_case
pub struct Coverage { pub state: CoverageState, pub reasons: Vec<String> }
pub enum Severity { Dangerous, Warning, Info }              // Ord: Dangerous first
pub struct Location { pub member: Option<String>, pub offset: Option<u64> }
pub struct Finding { pub id: &'static str, pub severity: Severity, pub message: String, pub location: Option<Location> }
pub struct Listing<T> { pub total: u64, pub offset: u64, pub items: Vec<T> }
pub struct TensorEntry { pub name: String, pub dtype: String, pub shape: Vec<u64>, pub parameters: Option<u64>, pub bytes: Option<u64>, pub offset: Option<u64> }
pub struct MetadataEntry { pub key: String, #[serde(rename = "type")] pub kind: String, pub value: String, pub count: Option<u64>, pub truncated: bool }
pub struct DtypeCount { pub dtype: String, pub tensors: u64, pub parameters: u64, pub bytes: u64 }
pub struct Summary { pub tensors: u64, pub parameters: u64, pub tensor_bytes: u64, pub metadata_entries: u64, pub dtypes: Vec<DtypeCount> }
pub struct ContainerInfo { pub version: Option<u32>, pub byte_order: Option<&'static str>, pub header_bytes: Option<u64>, pub data_offset: Option<u64>, pub alignment: Option<u64> }
pub struct Report { pub format: String, pub size: u64, pub verdict: Verdict, pub coverage: Coverage, pub findings: Listing<Finding>, pub summary: Summary, pub container: ContainerInfo, pub tensors: Listing<TensorEntry>, pub metadata: Listing<MetadataEntry> }
pub struct Options { pub offset: u64, pub limit: usize, pub findings_limit: usize } // Default 0, 50, 50
```

`Option` fields are omitted from JSON when `None`. Findings are ordered by
(severity, id, offset); repeats of one id beyond the limit are dropped from
`items` but counted in `total`.

- [ ] **Step 1: Write the failing tests** (`sanitize.rs`, `source.rs`, `report.rs`)

```rust
assert_eq!(escape("a\u{9b}31m"), "a\\u{9b}31m");          // C1
assert_eq!(escape("a\u{e0041}b"), "a\\u{e0041}b");        // tag character
assert_eq!(escape("a\u{2028}\u{200b}\u{feff}"), "a\\u{2028}\\u{200b}\\u{feff}");
assert_eq!(escape("x\ny\t\\"), "x\\ny\\t\\\\");
assert_eq!(escape("layers.0.wéight"), "layers.0.wéight");
let c = escape_clipped("aaaa\u{1}", 6); assert!(c.truncated && c.text == "aaaa"); // never a partial escape
// Reader: bytes(n) past the end is an error without allocating n
let mut data: &[u8] = &[1, 0, 0]; assert!(Reader::new(&mut data).bytes(u64::MAX).is_err());
// report ordering: Warning pushed before Dangerous comes out after it
```

- [ ] **Step 2:** `cargo nextest run -p fission-model` — expected FAIL (items do not exist).
- [ ] **Step 3:** Implement. `escape` covers Cc, Cf (explicit ranges, Unicode 16), U+2028, U+2029, all of U+E0000–U+E007F, and backslash; `\n`, `\r`, `\t` use their short forms. `Reader` buffers 64 KiB so long string arrays do not cost a syscall each.
- [ ] **Step 4:** `cargo nextest run -p fission-model` PASS; `cargo clippy -p fission-model --all-targets -- -D warnings` clean.

### Task 2: Signatures of every format

**Files:** Create `src/detect.rs`, `src/pickle/mod.rs`, `src/pickle/opcodes.rs`, `src/pickle/walk.rs`, `src/onnx.rs`, `tests/regression.rs`

**Interfaces (produces):**

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum ModelFormat { Gguf, Safetensors, Pickle, TorchLegacy, Onnx }
impl Display for ModelFormat; // "gguf" "safetensors" "pickle" "pytorch-legacy" "onnx"
pub fn sniff(bytes: &[u8]) -> Option<ModelFormat>;
pub fn sniff_source(source: &mut dyn Source) -> std::io::Result<Option<ModelFormat>>;

// pickle/walk.rs (crate)
pub(crate) struct Walk { pub protocol: Option<u8>, pub imports: u64, pub calls: u64, pub persistent_loads: u64,
    pub first_reference: Option<u64>, pub complete_pickles: u64, pub end: WalkEnd }
pub(crate) enum WalkEnd { EndOfInput, TrailingBytes, Truncated, Invalid, Budget }
pub(crate) fn walk(source: &mut dyn Source, max_opcodes: u64) -> std::io::Result<Walk>;
```

Order in `sniff_source`: GGUF magic, safetensors, legacy magic, protocol 2+
pickle, ONNX, protocol 0/1 pickle.

The walk keeps only a stack depth and the mark positions, and follows CPython's
`_pickle.c` for each opcode's stack effect: an opcode that would underflow past
the current mark is `Invalid`, and nothing after it counts. A reference counts
when its opcode is read with its stack requirement met. After `STOP` it goes on
with the next pickle. Declared lengths are skipped by seeking.

Claim rules:
- protocol 2+ (`0x80` then 2..=5): any import, call or persistent load, or end
  is `Budget`/`Truncated`/`EndOfInput` with no invalid opcode.
- otherwise: a call, or a completed pickle that had an import; every `GLOBAL`
  and `INST` name is a dotted ASCII identifier.
- legacy: the file starts with the magic-number pickle
  (`80 0p 8a 0a 6c fc 9c 46 f9 20 6a a8 50 19` for p 2–3, with `95` + u64 13
  before the `8a` for p 4–5, `L119547037146038801333356L\n.` for p 0–1).
- safetensors: u64 length n ≠ 0 with bytes 4..8 zero; skip JSON whitespace;
  `{` then `"`, `}` or whitespace; input ending inside the whitespace claims.
- ONNX: every top-level tag is a known `ModelProto` field with its wire type
  (1,5 varint; 2,3,4,6,7,8,14,20,25,26 length-delimited); `ir_version` 1..=32;
  field 7 present; a length past the input is enough after either was met; the
  first byte of an available non-empty graph is one of
  `0A 12 2A 52 5A 62 6A 72 7A 82`.

- [ ] **Step 1: Write the failing tests** (`tests/regression.rs`), one `assert_eq!(sniff(..), ..)` each.
  Claimed: GGUF magic; safetensors `{"`, `{}`, `{\n`, leading spaces; protocol 4
  `REDUCE` pickle; same without `STOP`; `\x80\x01` and no-`PROTO` call pickles;
  protocol 0 `cos\nsystem\n(S'x'\ntR` followed by `\xff\xff`; a protocol 0 pickle
  starting `VZ\n`; legacy magic for protocols 0, 2, 4; `\x80\x02` + 70,000 `NEWTRUE`;
  a data-only protocol 4 pickle ending at end of input; ONNX with `ir_version`
  first, with `graph` first, and truncated inside the graph.
  Not claimed: `""`, `GGU`, ELF/PE magics, `cat\ndog\nRabbit` (underflow),
  `:hello world`, a JSON text file, `\x80\x02\x00`, 64 KiB of zeros, 64 KiB of
  `0xFF`, a safetensors-like length followed by `[`.
- [ ] **Step 2:** run; expected FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** run; PASS. Add a test that `sniff` on every prefix length of each claimed vector does not panic.

### Task 3: GGUF analysis

**Files:** Create `src/gguf.rs`, `src/gguf/types.rs`, `src/gguf/template.rs`, `tests/boundary.rs`; extend `tests/common/mod.rs` with a GGUF builder.

**Interfaces:** `pub(crate) fn analyze(source: &mut dyn Source, builder: &mut ReportBuilder, options: &Options) -> std::io::Result<()>` (`ReportBuilder` in `report.rs`: `finding(..)`, `incomplete(reason)`, `tensor(..)`, `metadata(..)`, `finish()`; it applies offset/limit, counts totals and escapes strings).

Layout (v2 and v3 identical): `GGUF`, u32 version, i64 tensor count, i64 KV
count; KV = string, i32 type, value (array: i32 element type, u64 n); tensor =
string, u32 n_dims, i64 dims, i32 type, u64 offset. String = u64 length + bytes.
Value types: 0 u8, 1 i8, 2 u16, 3 i16, 4 u32, 5 i32, 6 f32, 7 bool, 8 string,
9 array, 10 u64, 11 i64, 12 f64. `version & 0xFFFF == 0` means big-endian: swap
every number. Version 1 is identified only; other versions are incomplete.
`general.alignment` is a u32 power of two, default 32; data starts at the header
end aligned up, when there is at least one tensor.

Tensor types (id name elements/bytes): 0 f32 1/4, 1 f16 1/2, 2 q4_0 32/18,
3 q4_1 32/20, 6 q5_0 32/22, 7 q5_1 32/24, 8 q8_0 32/34, 9 q8_1 32/36,
10 q2_k 256/84, 11 q3_k 256/110, 12 q4_k 256/144, 13 q5_k 256/176,
14 q6_k 256/210, 15 q8_k 256/292, 16 iq2_xxs 256/66, 17 iq2_xs 256/74,
18 iq3_xxs 256/98, 19 iq1_s 256/50, 20 iq4_nl 32/18, 21 iq3_s 256/110,
22 iq2_s 256/82, 23 iq4_xs 256/136, 24 i8 1/1, 25 i16 1/2, 26 i32 1/4,
27 i64 1/8, 28 f64 1/8, 29 iq1_m 256/56, 30 bf16 1/2, 34 tq1_0 256/54,
35 tq2_0 256/66, 39 mxfp4 32/17, 40 nvfp4 64/36, 41 q1_0 128/18, 42 q2_0 64/18,
43 f8_e4m3 1/1, 143 ptq1_0 128/28. Any other id is printed as `type_<id>`, its
size is unknown and coverage is incomplete. `shape` is in file order
(`ne[0]` is the row).

Finding ids (all `warning` unless noted): `gguf-truncated`,
`gguf-count-exceeds-file`, `gguf-limit` (each also incomplete),
`gguf-duplicate-key`, `gguf-duplicate-tensor`, `gguf-nested-array`,
`gguf-bad-alignment`, `gguf-bad-string` (not UTF-8), `gguf-bad-tensor`
(negative or overflowing dims, row not a multiple of the block),
`gguf-tensor-out-of-bounds`, `gguf-overlap`, `gguf-offset-layout` (offset is not
the padded sum of the previous tensors, which llama.cpp requires),
`gguf-trailing-bytes`, `chat-template-suspicious`.

The template lexer reads every `tokenizer.chat_template*` value, duplicates
included. Inside `{{ }}` and `{% %}`, with string escapes decoded, it flags: a
name or subscript string starting with `_`, the `attr` filter or function, and a
subscript built with `~` or `+`. The allow list for the verdict is step 4.

- [ ] **Step 1: Write the failing tests** (`tests/boundary.rs`): a minimal v3 file with two tensors reports exact names, shapes, `parameters`, `bytes`, `offset`, dtype histogram and `data_offset`; the same file big-endian gives the same summary; v1 and v4 are incomplete; a KV count of `u64::MAX` returns at once with `gguf-count-exceeds-file`; dims `[1<<40, 1<<40]` give `gguf-bad-tensor`; an array of 200,000 strings is complete and stored as a short preview with `count`; non-contiguous offsets, overlap, truncated data and trailing bytes give their ids; templates using `{{ x|attr('\x5f\x5fclass') }}`, `{{ self.__init__ }}` and `{{ x['_' ~ 'y'] }}` are flagged and `{% for m in messages %}{{ m['content'] }}{% endfor %}` is not; every truncation of the minimal file returns a report.
- [ ] **Step 2:** run; FAIL. **Step 3:** implement. **Step 4:** run; PASS.

### Task 4: safetensors analysis

**Files:** Create `src/safetensors.rs`; extend `tests/common/mod.rs` and `tests/boundary.rs`.

**Interfaces:** `pub(crate) fn analyze(source, builder, options) -> std::io::Result<()>`.

u64 header length n (over 100,000,000: not read, incomplete), JSON object,
`__metadata__` is string→string (null allowed), every other entry
`{dtype, shape, data_offsets: [begin, end]}`, data after `8 + n`. Bits per
element: F4 4; F6_E2M3, F6_E3M2 6; BOOL, U8, I8, F8_E5M2, F8_E4M3, F8_E8M0,
F8_E4M3FNUZ, F8_E5M2FNUZ 8; I16, U16, F16, BF16 16; I32, U32, F32 32; C64, F64,
I64, U64 64. `parameters × bits` must divide by 8 and equal `end − begin`.
Sorted by (begin, end), ranges must be contiguous from 0 and end at the end of
the file.

The header is deserialized with hand-written `serde` visitors into bounded
structures (never `serde_json::Value`); past a limit the rest is consumed as
`IgnoredAny` and coverage is incomplete.

Finding ids: `safetensors-bad-header` (incomplete), `safetensors-header-limit`
(incomplete), `safetensors-duplicate-key`, `safetensors-extra-field` (`info`),
`safetensors-unknown-dtype` (incomplete), `safetensors-size-mismatch`,
`safetensors-overlap`, `safetensors-hole`, `safetensors-out-of-bounds`,
`safetensors-trailing-bytes`.

- [ ] **Step 1: Write the failing tests:** a valid two-tensor file (exact table, no findings); each id above from one minimal file; `__metadata__: {"a": 1}` is a bad header; a duplicate tensor name is reported with both counted; a `shape` of 100,000 zeros is rejected without building it; a header length of `u64::MAX` allocates nothing; truncated header.
- [ ] **Step 2–4:** FAIL, implement, PASS.

### Task 5: `analyze`, second interpretations, fuzzing, bench, example

**Files:** Modify `src/lib.rs`, `tests/integration.rs`, `tests/invariants.rs`, `benches/throughput.rs`, `README.md`, `Cargo.toml`; Create `examples/inspect.rs`, `fuzz/{Cargo.toml,.gitignore,fuzz_targets/fuzz_model_sniff.rs,fuzz_targets/fuzz_model_analyze.rs}`; Modify `.github/workflows/fuzz.yml` (two matrix rows).

**Interfaces (produces):**

```rust
pub enum AnalyzeError { NotAModel, Io(std::io::Error) } // Display + Error
pub fn analyze(source: &mut dyn Source, options: &Options) -> Result<Report, AnalyzeError>;
pub fn analyze_file(path: &Path, options: &Options) -> Result<Report, AnalyzeError>;
```

`format` is the `ModelFormat` name, or for input `model` recognizes but does not
analyze: `zip` (local header or end record), `gzip`, `zlib`, `xz`, `bzip2`,
`tar`. Those, and `pickle`, `pytorch-legacy`, `onnx`, give verdict `unknown`,
incomplete, reason `"<format> analysis is not implemented yet"`. Input with no
signature but whose walk completes a pickle or reaches a reference is `pickle`.
For every claimed format that is not a pickle, the walk runs from offset 0:
a reference adds `polyglot-pickle`; an end-of-central-directory record in the
last 65,557 bytes whose directory fits before it adds `polyglot-zip`. Both make
coverage incomplete.

- [ ] **Step 1: Failing tests:** GGUF, safetensors and each unsupported format give the stated format, verdict and coverage; plain text is `NotAModel`; a safetensors file whose header length is a pickle opcode and whose key runs a call yields `polyglot-pickle`; a safetensors file with a ZIP end record appended yields `polyglot-zip`; `invariants.rs`: two runs serialize identically, every verdict is `unknown`, `tensors.items.len() <= limit` and `total` counts all; a header-mutation sweep over the GGUF and safetensors builders never panics.
- [ ] **Step 2–4:** FAIL, implement, PASS. `cargo run -p fission-model --example inspect -- <file>` prints the report; `cargo bench --profile quick-release -p fission-model --bench throughput` runs sniff and analyze at three sizes. `cargo +nightly fuzz run fuzz_model_analyze -- -max_total_time=60` from the crate directory, then the same for `fuzz_model_sniff`, with no crash.

### Task 6: The loader refuses model files

**Files:** Modify `crates/fission-core/src/core/errors.rs`, `crates/fission-loader/Cargo.toml`, `…/src/loader/{pipeline.rs,mod.rs,containers/archive.rs,containers/members.rs}`, `crates/fission-cli/src/cli/oneshot/decomp_dir/scan.rs`; Create `…/src/loader/model.rs`, `crates/fission-loader/tests/integration/model_refusal.rs` (+ `mod` line in `main.rs`)

**Interfaces (produces):**

```rust
FissionError::InputIsModel(String)                       // Display "{0}"
pub enum LoaderRoute { …, Model(fission_model::ModelFormat) }
// fission_loader::loader
pub use fission_model::ModelFormat;
pub fn model_format_of_file(path: &Path) -> std::io::Result<Option<ModelFormat>>; // Ok(None) unless a regular file
pub fn reject_model_file(path: &Path) -> fission_core::Result<()>;
pub fn model_refusal(format: ModelFormat) -> FissionError;
// message: "input is a {format} model file, not a program; inspect it with `fission_cli model <file>`"
```

The model signature yields only to PE, ELF (MDT included), Mach-O, Wasm, DEX,
Java class, UF2, Intel HEX and S-record, and is checked before everything else
(TE included). `model_format_of_file` reads ranges and agrees with `route` on
the same bytes. A `Safetensors` signature also yields to a COFF object that
passes `CoffLoader`'s structural check (clang writes a zero timestamp, so a real
object can start like a safetensors header); test one such object. In the
ONNX BIOS-shaped case the `graph` length must run past the padding, and the
pickle case needs a reference. `LoadedBinary::from_file` calls
`reject_model_file` first. `decomp-dir` checks before reading or hashing and records
`Skipped("a model file (<format>)")`. Member listings show
`a model file (<format>)`; selecting such a member fails with `InputIsModel`.

- [ ] **Step 1: Write the failing tests** (`model_refusal.rs`)

```rust
fn bios_shaped(prefix: &[u8]) -> Vec<u8> { let mut v = prefix.to_vec(); v.resize(0x1_0000, 0); v[0xFFF0] = 0xE9; v }
// for GGUF, safetensors, protocol-4 pickle and ONNX prefixes:
assert_eq!(LoaderPipeline::route(&bios_shaped(p))?, LoaderRoute::Model(format));
assert!(matches!(LoadedBinary::from_bytes(bios_shaped(p), "m".into()), Err(FissionError::InputIsModel(_))));
```

Also: an archive member over 64 KiB with `0xE9` at offset 65520 is listed as a
model, not a BIOS object; ELF, PE, Intel HEX and a real BIOS-shaped blob of
zeros route as before; `model_format_of_file` on a directory is `Ok(None)`;
`classify` in `scan.rs` returns `Skipped` for a GGUF file.

- [ ] **Step 2:** `cargo nextest run -p fission-loader model_refusal` — expected: the GGUF case FAILS with `Executable(Bios)`. Record that output: it confirms the spec's BIOS claim by execution.
- [ ] **Step 3:** Implement. **Step 4:** `cargo nextest run -p fission-loader` all PASS with no existing routing test changed.

### Task 7: The `model` command and its contract

**Files:** Create `crates/fission-cli/src/cli/oneshot/model.rs`, `docs/schemas/cli-model-data.v1.schema.json`, `crates/fission-cli/tests/integration/model_file_cli.rs` (+ `mod` line); Modify `cli/args/{mod.rs,ignored_flags.rs}`, `cli/oneshot/{mod.rs,analysis_cache.rs}`, `cli/contract/{mod.rs,errors.rs,supervisor.rs,capabilities.rs,schema.rs}`, `docs/schemas/cli-error-codes.v1.json`, `tests/integration/contract_data_schemas_cli.rs`, `docs/CLI.md` (summary table), `scripts/ci/check_contract_schemas.py`, `crates/fission-cli/{Cargo.toml,AGENTS.md}`

**Interfaces:**
- Consumes: `fission_model::{analyze_file, Options, Report, AnalyzeError}`, `FissionError::InputIsModel`.
- Produces: `pub struct ModelArgs { binary: PathBuf, json: bool, offset: u64, limit: usize /* default 50 */ }`; `oneshot::model::{run(&ModelArgs), print_info_summary(path, &Report, json)}`; data = `{"path": …}` + the `Report` fields; codes `input_is_model` and `input_not_a_model` (both Input, not retryable).

`classify_error` recognizes `FissionError::InputIsModel` and a `NotAModel` marker
before the message rules. `build_success_envelope` turns `--fail-on-partial`
into `partial_failure` (exit 4, data kept) for `model` and `info` when
`data.coverage.state == "incomplete"`. A missing file is `input_not_found`.
Text output prints verdict and coverage first, then findings, summary, tensors,
metadata, and says how many rows it left out.

- [ ] **Step 1: Write the failing tests** (`model_file_cli.rs`, synthetic files): `model x.gguf --json` exits 0 with `verdict == "unknown"`, `tensors.total`, `coverage.state == "complete"`; `--limit 1 --offset 1` returns the second row; a tensor named with `\u{9b}` comes out escaped in text and JSON; `--contract v1` on a text file exits 3 `input_not_a_model`; on a missing file `input_not_found`; `--fail-on-partial` on a pickle exits 4 with data; `decomp` and `list` on a GGUF file exit 3 `input_is_model` with a hint containing `model`.
- [ ] **Step 2:** `cargo nextest run -p fission-cli model_file` — FAIL.
- [ ] **Step 3:** Implement. Follow how `languages` is wired (own `ParsedInvocation` variant). Add the flags `model` ignores to `ignored_flags_for`, or they are dropped silently.
- [ ] **Step 4:** run the new tests, then `cargo nextest run -p fission-cli -E 'test(/contract|capabilit|drift|schema|skill|canonical|error_code/)'` PASS. Regenerate the error-code file with `fission_cli schema --error-codes`.

### Task 8: Every entry point, and `info`

**Files:** Modify `cli/oneshot/{load.rs,mod.rs,script.rs}`, `cli/unpack.rs`, `docs/schemas/cli-info-data.v1.schema.json`, `tests/integration/model_file_cli.rs`

**Interfaces:** `Loaded::Model` is returned by `load_program` only when `archive_listing` is set; otherwise `Err(InputIsModel)`. The check runs before `fs::read` and before resource loading, and is skipped for `--base` with `--language`. `info` prints `{path, format, size, verdict, coverage, findings, summary}`.

- [ ] **Step 1: Failing tests:** `info x.gguf --json` exits 0 with exactly those keys and validates against the schema's new sixth `anyOf` branch; `info --sections`, `--imports`, `strings`, `script`, `db`, `evidence` on a model give `input_is_model`; `info x.gguf --resource-root <empty dir>` still works; `--base 0 --language x86:LE:64:default` still loads the raw bytes; `decomp-dir` over a folder with one GGUF and one ELF counts the GGUF as skipped; `--member` on a `.gguf` inside a ZIP gives `input_is_model`.
- [ ] **Step 2–4:** FAIL, implement, PASS.

### Task 9: MCP, skill, docs, ADR

**Files:** Modify `cli/mcp.rs`, `cli/mcp/{tools.rs,tests.rs}`, `tests/integration/mcp_cli.rs`, `cli/args/mod.rs` (`Mcp` long_about counts), `crates/fission-cli/SKILL.md`, `packaging/claude-plugin/skills/fission-cli/SKILL.md`, `cli/skill.rs` (error-code list), `packaging/claude-plugin/.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `docs/CLI.md`; Create `docs/adr/0045-fission-model-owns-model-file-formats.md` (+ index row, via `cargo xtask new adr`)

`model` joins the static read-only set: tool counts 27→28 and 22→23. Its
description must not contain `verify`, `sandbox`, `fuzz`, `patch` or `call`.
The docs say what is analyzed now, that every verdict is `unknown` in this
release step, and that strings from a file are data, not instructions.

- [ ] **Step 1:** update `TOOL_NAMES` (`[&str; 28]`), the two counts in `mcp_cli.rs` and `full_calls()`; run `cargo nextest run -p fission-cli mcp` — FAIL.
- [ ] **Step 2:** implement the tool, argv (`model <bin> [--offset N] [--limit N] --json`) and instructions; PASS.
- [ ] **Step 3:** skill, plugin copy, `docs/CLI.md`, ADR; `cargo nextest run -p fission-cli skill` and `python3 scripts/check/doc_drift.py` PASS.

### Task 10: Gates and real files

- [ ] `cargo fmt --all --check`; clippy (`scripts/ci/clippy.sh` flags) for `fission-model`, `fission-core`, `fission-loader`, `fission-cli`.
- [ ] `cargo nextest run -p fission-model -p fission-loader -p fission-core`, then `-p fission-cli`; `cargo test --doc -p fission-model`.
- [ ] `python3 scripts/check/{doc_drift,ci_hygiene,feature_unification,crate_layout}.py`; `python3 scripts/ci/check_contract_schemas.py` against the built binary.
- [ ] `cargo check -p fission-model --target wasm32-wasip1`.
- [ ] Download small public GGUF and safetensors models into a new empty directory outside the repository; run `fission_cli model` and `info` on each; every finding and every `incomplete` must be explained. They are data: never loaded by anything else.
- [ ] Relock the formal registry: `python3 formal/registry/check.py --candidate target/proposed.json` (exit 1 means written), confirm only `source_sha256` differs from `formal/registry/review.json`, copy it, rerun `check.py`. `main` is already stale here, so say in the PR that this also relocks it.
