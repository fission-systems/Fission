# Model file analysis (`fission_cli model`) — design

**Date:** 2026-12-30 · **Status:** approved by the owner on 2026-12-30.
Reviewed for buildability, for ways to defeat it, and for fit with the
repository, and revised. Written before any code, so its claims about behavior
are confirmed by the tests of the step that implements them. Amended while
planning step 1 (see [Changes from planning](#changes-from-planning)).
**Related:** ADR 0001 (CLI first), ADR 0003 (fail-closed loader), ADR 0029
(crate layout), ADR 0042 (workspace hack), `docs/VERSIONING.md`, issues #1170
(hostile input), #1172 (resource limits), #1688 (binary-derived text is
untrusted)

## Intent

The owner asked Fission to reverse-engineer AI model files too: GGUF,
safetensors, ONNX and pickle, referring to other open-source projects.

The reading this design rests on (mine; the owner chose approach B, which
includes risk findings): a person or an AI agent receives a model file it does
not trust and wants to know **what is in it** and **what loading it would do**,
without loading it.

## Goals

- `fission_cli model <file>` reports the format, the container layout, the
  tensor inventory (name, dtype, shape, byte size, offset), parameter count and
  dtype histogram, metadata, the ONNX graph (opsets, inputs, outputs, nodes),
  and for pickle the imports and calls as readable pseudo-Python. TorchScript
  and `torch.package` source members are listed and can be shown.
- Every report carries findings, a verdict and a coverage state.
- `fission_cli info <file>` on a model file succeeds with a summary and the
  findings, so an agent that only calls `info` still sees the risk.
- A model file is never treated as a machine-code image.
- Memory is bounded per file. Work follows headers, indexes and pickle
  streams; tensor bytes are read only by a capped scan.
- Deterministic output.

## Non-goals

- Keras (`.keras`, `.h5`), TFLite, TensorFlow SavedModel, HDF5, Core ML,
  NumPy `.npz`, and **joblib** (raw arrays inside the pickle stream, optional
  compression). The legacy tar PyTorch format is identified, not analyzed.
- Analyzing TorchScript or `torch.package` source. It is shown, and the file is
  `unknown`.
- Compiled DNN executables and GPU kernel binaries.
- Weight values: no dumps, statistics, conversion or editing.
- Shard index files and following external data.
- Looking for a model hidden in a file that `info` treats as an executable.
  `model` does.
- A Studio (browser) view. The crate still has to build for wasm32, because
  `fission-wasm` links `fission-cli`.
- A "safe" verdict.

## Anti-goals

The feature has failed, even if it works, when:

- a file gets `no_known_risk` while part of it was not analyzed, or while a
  consumer could read it differently than Fission did;
- a model file is disassembled as code;
- anything from the file is executed, rendered as a template, or opened as a
  path.

## Constraints

- No new production dependencies; readers are written in-house from the format
  specifications. `serde_json` is already used.
- Safe Rust. File offsets are `u64`, converted with `try_from` and checked
  arithmetic (wasm32 has a 32-bit `usize`).
- The CLI JSON contract changes by addition only.
- No code is copied from other projects. fickling is LGPL-3.0 and is read for
  behavior only.
- Tests use synthetic files built in code. No real weights and no real malware
  in the repository.
- **A change to `Cargo.toml` or `Cargo.lock` makes every solver proof stale**
  (`formal/conformance/source_inputs.py` hashes both). Each such PR relocks
  `formal/registry/review.json`
  (`python3 formal/registry/check.py --candidate target/proposed.json`, only
  `source_sha256` may differ), again after merging a `main` that moved the lock.

## Approaches

| | Approach | Trade-off |
|---|---|---|
| A | Parsers inside `fission-loader`, surfaced only through `info` | Smallest. No good home for pickle listings and long tensor tables; a loader for memory-mapped code collects unrelated parsers. |
| **B (chosen)** | New crate `fission-model`; `model` command for detail; `info` shows summary and findings | More touch points. Clear ownership, ranged reads, easy to fuzz. |
| C | A risk scanner only | Fastest. No structural view. |

A SLEIGH processor for pickle was also ruled out: pickle builds Python objects
on a stack and a memo, which p-code does not model.

The owner chose **B** because it keeps roles clean and fuzzing easy.

## Prior art and what is taken from it

| Project | License | Taken |
|---|---|---|
| [Netron](https://github.com/lutzroeder/netron) | MIT | Detection by content; how a graph and tensors are presented |
| [fickling](https://github.com/trailofbits/fickling) | LGPL-3.0 | Behavior only: a symbolic pickle machine; its advisories as test cases |
| [picklescan](https://github.com/mmaitre314/picklescan) | MIT | Its bypass history as test cases |
| [safetensors](https://github.com/huggingface/safetensors) | Apache-2.0 | Layout invariants |
| [llama.cpp `gguf.cpp`](https://github.com/ggml-org/llama.cpp) | MIT | Limits and the overflow CVEs as test cases |
| PyTorch, CPython `_pickle.c`, miniz | BSD / PSF / MIT | **How the consumer reads the file**; Fission follows it |

## The verdict rule

This is the center of the design. Exact emulation of every consumer is not
achievable, so the two directions are handled differently.

- **`no_known_risk` is earned.** It is given only when the whole file matches a
  narrow positive description: no container anomaly, no second interpretation,
  every pickle made of the opcodes, `(module, name)` pairs **and argument
  shapes** that plain tensor checkpoints use, any chat template built only from
  listed constructs, complete coverage. It still assumes the imported Python
  libraries are the genuine ones, and is not a proof.
- **`dangerous` is searched for generously.** A known-dangerous import or call,
  or an external path that leaves the model's folder. The analysis keeps going
  past errors and limits to find it, but not without bound: what lies past the
  scan cap leaves the file `unknown`.
- **Everything else is `unknown`.**

The price: some harmless but unusual files are `unknown`. How many is measured
before release (see Verification).

`coverage` is `complete` or `incomplete` with reasons. A parse error, an
exceeded budget, an encrypted or unreadable member, a wrapper or variant that is
not supported, or unanalyzed source code makes it incomplete; everything found
stays in the report. A limit can turn a file into `unknown`, never into
`no_known_risk`.

Every finding has a stable id, a severity (`dangerous`, `warning`, `info`), a
message and a location (member and byte offset).

## Design

### Crates and ownership

- **`fission-model`** (new leaf: `fission-util`, `serde`, `serde_json`). Owns
  model formats: detection, bounded parsing, the pickle machine, findings, the
  report. Reads through a small ranged-read trait for files and byte slices. No
  memory mapping. It is added to `EXEMPT` in
  `scripts/check/feature_unification.py` with the reason "leaf contract".
- **`fission-util`** gains the DEFLATE decoder and a ZIP reader that reads by
  range, each with its own error type. `fission-loader` uses both and maps the
  errors back to `FissionError::Loader` with today's messages. This is needed
  because `fission-loader` will depend on `fission-model`.
- **`fission-loader`** keeps owning executable formats. It asks `fission-model`
  whether bytes are a model and refuses them.

An ADR (next number) records that `fission-model` owns model formats. The
loader rule "do not bypass `LoaderPipeline`" stays true for programs.

### Detection: two tiers

Content only, never the extension.

**Signature** — cheap and bounded (it may skip over declared lengths, and it
works when only a prefix is available). It decides that a file is *claimed*. A
claimed file is never loaded as a program, however broken it is.

| Format | Signature |
|---|---|
| GGUF | magic `GGUF` |
| safetensors | a nonzero u64 length of at most 100,000,000, the most the reference reader takes, then, after any JSON whitespace, `{` followed by `"`, `}` or JSON whitespace. A truncated header is still claimed, and so is input that ends inside the whitespace |
| pickle, protocol 2+ | `0x80` and a valid protocol, then, following further pickles after `STOP`: an import, call or persistent load is reached, or a read crosses the end of a frame, or the input ends or the walk bound is hit while the stream is still valid. So a stream that is nothing but complete pickles is claimed even without an import |
| legacy `torch.save` | its magic-number pickle (the first three pickles import nothing) |
| pickle, protocol 0/1 or no `PROTO` | a call is reached, or `STOP` after an import (also a `STOP` right after an `INST` that finds no mark), or a read crosses the end of a frame, or the walk bound is hit after an import or a complete pickle; names are dotted identifiers |
| ONNX | protobuf fields in any order, read as a consumer reads them: an unknown field, or a known one with another wire type, is skipped (groups too), and the last `ir_version` counts. A plausible `ir_version` and a `graph` whose bytes are fields that fit its length claim the file. In a file that is cut, or longer than the walk bound, one of the two is enough when nothing was skipped; an `ir_version` alone must also stand once, and a `graph` alone must have a length of two bytes or more and start with a `GraphProto` field. Running out of the walk bound is no evidence by itself |
| PyTorch zip | (file level, not prefix; delivery step 4) a member `<first entry's folder>/data.pkl`, compared without ASCII case |

`model` also recognizes, as unsupported and therefore `unknown`, the legacy tar
format and gzip, zlib, bzip2 or xz wrapped input (joblib).

`model` also reports input that no signature claims as a pickle: from protocol
2 a complete pickle or a reference is enough; before it, the stream must also
reach the very end of the input, as a complete pickle or with something imported
by name, or be longer than the 5,000,000 opcodes that are walked, because text
often starts like a pickle. It likewise reports ONNX when a walk of 5,000,000
fields, rather than the signature's 100,000, claims the file. So padding that
moves a model past the signature, and the loader's refusal, does not move it
past `model`, unless an ONNX model is also behind 5,000,000 fields.

**Analysis** — parses as far as it can. A failure after a signature gives a
report with incomplete coverage, never "unsupported format".

Detection is not first-match. Once a file is claimed, or handed to `model`,
every other interpretation is also tried (a pickle walk from offset 0, a ZIP
end record anywhere it can be); a second one that reaches an import or call is
a polyglot finding and is analyzed too.

### Where the refusal happens

- `LoaderPipeline::route` returns a new `LoaderRoute::Model(format)`. The model
  signature yields only to formats with a verified magic or record syntax (PE,
  ELF, Mach-O, Wasm, DEX, Java class, UF2, Intel HEX, S-record) and runs before
  every other check: TE, GBA, Game Boy and COFF, the containers, and the
  headerless ones. One exception: a safetensors signature also yields to a
  COFF object that passes the loader's structural check (section and symbol
  tables inside the file) and has no optional header. `clang` writes a zero
  timestamp there for MinGW targets, which is what lets a few real objects
  start like a safetensors header. The optional header condition keeps a large safetensors
  file, whose JSON text reads as a symbol table inside it, from passing. The
  loader's existing tests must route unchanged. All four sites handle the new route:
  `load_with_options` and `detect` return a typed error naming `model`,
  `classify_member` says "a model file", and `decomp-dir` counts it as skipped,
  not failed.
- Every entry point that reads a whole file first uses one shared ranged check:
  `load_program`, `load_analysed` (db, evidence, fuzz, debug), `script`, and
  the `decomp-dir` scan (before it reads or hashes).
- `--member` selects the member and the check then applies to it.
  `--base` with `--language` still loads raw bytes: the user asked for that.

Today, on `main` and in no release yet, a model of 64 KiB or more can be taken
for an x86 BIOS image when the byte 16 from the end happens to be `0xE9`.

### Commands and contract

- `model <file>`: verdict and coverage first, then findings, pickle effects and
  tensors; further sections and paging by flag.
- `model`, `info` and MCP show a bounded number of findings, effects and rows by
  default, most severe first. Truncation is always stated, with the total.
- `info <file>` on a model: verdict, coverage, findings, summary. No per-tensor
  rows. For a PyTorch zip this replaces the ZIP member listing (which is in no
  release).
- Program commands fail with a new error code `input_is_model`, whose hint says
  to use `model`. (The existing `input_unsupported_format` hint tells the reader
  to raw-load the file, which is wrong here.)
- `model` on a file that is not a model fails with a second new error code,
  `input_not_a_model`.
- MCP: `info` passes through; a `model` tool is added to the static read-only
  set.
- JSON: one more `anyOf` branch for `info`; a new
  `cli-model-data.v1.schema.json`.
- Exit codes, under `--contract v1`: 0 when a report is produced, whatever the
  verdict; 3 when the input is not a model; 4 with `--fail-on-partial` when
  coverage is incomplete (needs a small addition where the contract builds the
  success envelope). Without the contract, errors exit 1 as today.
- Registration that tests enforce: `CANONICAL_SUBCOMMANDS`,
  `COMMAND_SEMANTICS`, the payload schema table, ignored flags, the MCP tool
  names and counts, the `docs/CLI.md` summary table, the error-code registry.

### The pickle machine

- All opcodes of protocols 0–5, a symbolic stack, marks and a map-backed memo.
  It builds symbolic values only.
- The reference is CPython's `_pickle.c` (what `torch.load` uses). Where it and
  `pickle.py` differ, or CPython's versions or platforms do, the more permissive
  behavior is followed: `INT` and `LONG` take base prefixes (up to 3.12), an
  `INT` line that starts with NUL is 0 (glibc), `FLOAT` takes what `float()`
  takes, and `INST` imports before it looks for its mark.
- A read that crosses the end of a frame is read differently by a reader of a
  file object, which drops the rest of the frame. No pickler writes one, so it
  claims the file and is a finding (`pickle-frame-straddle`); the walk does not
  follow the other reading.
- **Effects are logged when the opcode is read**: import, call, `BUILD`,
  persistent load, mutation. A later `POP` cannot remove one.
- It does not stop early. A value limit (depth, stack, memo) makes values
  opaque and decoding goes on. After an error it keeps decoding where it can,
  and after a hard budget a constant-memory scan of the rest still looks for
  imports.
- After `STOP` it continues through further pickles; other trailing bytes are
  reported.
- Names are resolved as CPython would: the Python 2 name mapping and
  dotted-attribute traversal apply when looking for danger. `EXT` opcodes are
  always unknown.
- A benign entry is `(module, name)` **plus how it uses its arguments**. For
  example `torch.storage._load_from_bytes` is never benign (it calls
  `torch.load` without restrictions); `_codecs.encode` is benign only for a
  literal string with `'latin1'`, which Fission evaluates and analyzes;
  `_rebuild_from_type_v2` is an inner call of its first argument; callables that
  take paths (`numpy.memmap`) are not listed. A call result not proven new may
  alias an imported object, so changing it is `unknown`.
- A bytes or string literal that is itself a pickle or a ZIP is analyzed, once,
  to a bounded depth.
- Output is one statement per effect (`v1 = os.system("echo hi")`); shared
  values are named, never expanded. Effects that are not benign are always
  kept; repeats are counted.

### PyTorch archives

- The ZIP reader reads **as miniz does**: the zip64 record is used whenever its
  locator is valid; names match without ASCII case.
- Disagreement between the 32-bit and zip64 directories, or between local and
  central records, duplicate or overlapping entries, and bad CRCs (checked on
  the members that are read) are findings.
  Both sides of a disagreement are analyzed, and the file is at least
  `unknown`.
- `data.pkl`, `constants.pkl` and every `*.pkl` / `*.pickle` are analyzed as
  pickle whatever their first bytes. Only exact `<folder>/data/<key>` storage
  members are left out.
- Native libraries and source files in the archive make it `unknown`.

### Other formats

- **GGUF** v2 and v3, both byte orders (v1 is identified only). Counts are
  bounded by the bytes left; sizes use checked arithmetic. Unknown type codes
  stay as numbers. Every `tokenizer.chat_template*` key, duplicates included, is
  read by a small lexer: underscore-leading attributes or subscripts (after
  escapes are decoded), dunder names, `attr`, strings built into subscripts, and
  any statement, filter or global not on the list make it `unknown`. A template's
  own variable may start with `_` (real templates keep `_args`). Templates are
  never rendered.
- **safetensors:** overlapping ranges, holes, trailing bytes, duplicate keys and
  shape/size mismatches are findings. The header is deserialized into typed,
  bounded structures, not a generic JSON tree. As the reference reader does, it
  takes a description written as an array (a note), and needs the whole header,
  ignored fields too, to be UTF-8 with paired surrogate escapes.
- **ONNX:** protobuf semantics (repeated singular messages merge, unknown
  fields are skipped). `raw_data` is skipped by seeking. Every tensor is
  checked wherever it sits (initializers, attributes, subgraphs, functions,
  sparse and training data). External data is listed, not opened; an absolute
  path, `..`, a backslash, drive or UNC form is `dangerous`. Operators outside
  the standard domains make it `unknown`.

### Limits

Per file, each producing a finding and incomplete coverage:

| What | Limit |
|---|---|
| stored string / classified name | 16 MiB (printed up to 4 KiB) / 4 KiB |
| tensors, metadata entries, array elements, ONNX nodes + attributes | 1,000,000 each |
| GGUF records (entries, tensors, strings and arrays inside arrays) | 10,000,000 in all |
| tensor rank; nesting depth | 32; 64 |
| pickle opcodes / stack / memo, all pickles together | 5,000,000 / 100,000 / 1,000,000 |
| decompressed bytes, all members together | 512 MiB |
| archive members analyzed; nested pickles | 1,000; 100 |

A safetensors header is at most 100 MB, as in the reference reader. A file that
declares a longer one is not taken for safetensors, so it gets no report.

The same compressed data is analyzed once. Pickle-named members are analyzed
first. Past a budget, what remains still gets the constant-memory import scan,
up to 2 GiB; past that cap a dangerous reference can be missed, and coverage
says so.

### Output is untrusted text

One sanitizer serves text, JSON and MCP output: all control and format
characters, line separators, default-ignorable code points (variation selectors
and fillers among them) and Unicode tag characters are escaped; names that are
not ASCII dotted identifiers are quoted; lengths are capped, and a row whose
name, key, dtype or value was cut says so (`truncated`). The skill
documentation tells agents to treat these strings as data (#1688).

## Delivery

Each step is its own PR. **Until step 4 every verdict is `unknown`**: without
the pickle machine a second interpretation cannot be ruled out.

1. `fission-model` with the signatures of **all four formats** (GGUF,
   safetensors, pickle with legacy `torch.save`, ONNX), so none can load as a
   program; GGUF and safetensors analysis; `model`, `info`, the error codes,
   every entry point, MCP, ADR, docs, fuzz targets. The PyTorch zip signature is
   not among them: see step 4.
2. Move the DEFLATE decoder to `fission-util`.
3. A ranged ZIP reader in `fission-util` that follows miniz. This changes
   behavior (not move-only) and fixes the unchecked zip64 offset additions,
   failing test first.
4. The pickle machine, PyTorch zip (with its signature) and legacy stream, the
   verdict rule.
5. ONNX.

Every PR keeps `docs/PROJECT_MAP.md`, `docs/CLI.md`, the `fission_cli` skill and
its plugin copy in step, adds its parser to the fuzz matrix, and relocks the
formal registry if the lock moved.

## Changes from planning

Found while writing the plan for step 1; the text above already includes them.

- A safetensors header may start with JSON whitespace (the Rust reader accepts
  it), so the signature skips whitespace before `{`.
- A stream that is nothing but complete protocol 2+ pickles is claimed even
  without an import, so a large data-only pickle cannot load as a BIOS image.
- ONNX: when the bytes of the `graph` are available, the first one must be a
  `GraphProto` field tag (keeps text files from being claimed).
- A second error code, `input_not_a_model`, for `model` on anything else.
- The PyTorch zip signature moves to step 4 (it needs the ZIP reader). Until
  then the loader treats every ZIP as a container, and `model` reports ZIP input
  as not yet analyzed.

Found while building step 1:

- A second reading is a pickle only when it imports something **by name** or
  calls something. An extension code (`EXT`) and a persistent id do not count:
  CPython refuses both unless the loading program registered something for them,
  and safetensors header lengths make them by chance (1.2% of the lengths up to
  1 MiB read as an `EXT`). A persistent id alone does not make a file that no
  signature claims a pickle either, as any line of text starting with `P` is
  one.

Found in review of step 1, each reproduced against CPython, `pickle.py`,
onnxruntime or the reference safetensors reader:

- The pickle signature was too strict (base prefixes, NUL, `float()` forms,
  frames, `INST`) and could be padded past its walk bound; the ONNX signature
  refused what protobuf skips. The table above has the rules that replaced them.
- Text was taken for a pickle by `model` and for ONNX by the signature; hence
  the rules for unclaimed pickles and for a cut `graph`.

Found in review of the pull request, each reproduced against `main`:

- Cabinets of some sizes read as a safetensors header length of 1.2 billion and
  were refused. No reader takes a header over 100,000,000 bytes, so none is
  claimed.
- On macOS `/dev/stdin` shares the caller's file position, so looking at a
  program moved it and the program failed to load. A source now reads at
  positions and leaves the file's own alone.
- Running out of the walk bound claimed files by itself: a padded firmware
  image as a pickle, a run of spaces as ONNX. It now needs evidence. The
  signature no longer names a model that is padded past its bound; `model`
  still does, up to its own bound for ONNX.

## Verification

Failing-first tests, among them:

- effect then `POP`; `__builtin__.eval` and dotted names; a broken pickle whose
  payload runs before the error; a payload placed after each limit;
- `_load_from_bytes` with `_codecs.encode`; `_rebuild_from_type_v2` calling
  `print`; NUL-terminated integers and short frames;
- zip64 and 32-bit directories that disagree; `DaTa.PkL`; duplicate members;
- a safetensors and a GGUF file that are also pickles;
- a chat template using `attr` and `\x5f`; ONNX with a merged second graph and
  a backslash path;
- C1 and tag characters in JSON output;
- model files through `decomp-dir`, member listings and BIOS-shaped input;
- a legacy `torch.save` stream, a safetensors header starting `{` and a newline,
  ONNX with `graph` first, and a `VZ` protocol-0 pickle.

Also a header-mutation sweep with a low allocation ceiling and cargo-fuzz
targets. Behavior claimed about CPython or PyTorch is confirmed by running it on
harmless synthetic files during development.

Before claiming the feature works:

- run `model` over public published models of each format (read only, never
  loaded elsewhere), report how many get `no_known_risk`, and examine every
  other one. A scanner that flags benign models is ignored;
- have the pickle PR attacked again by a reviewer who did not write it.

## Left to the builder

Flag names, type and module names, text-output layout, the contents of the
benign, dangerous and template lists (derived from real published models and
from the sources above), and benchmark cases.
