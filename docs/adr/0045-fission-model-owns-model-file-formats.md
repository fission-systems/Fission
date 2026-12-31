# ADR 0045: fission-model owns model file formats

**Status:** Proposed, 2026-12-30  
**Last verified:** 2026-12-30

## Context

A person or an AI agent receives a model file (GGUF, safetensors, ONNX, pickle,
a `torch.save` archive) that it does not trust, and wants to know what is in it
and what loading it would do, without loading it. The design, its verdict rule
and its delivery steps are in
[`superpowers/specs/2026-12-30-model-file-analysis-design.md`](../superpowers/specs/2026-12-30-model-file-analysis-design.md).

A model file is not an executable, but the loader had no way to say so. Input of
64 KiB or more with `0xE9` 16 bytes from the end is taken for an x86 BIOS image,
and the loader's own tests routed GGUF, safetensors, pickle and ONNX bytes
padded that way to one. A model that happened to match was disassembled as code.

Parsers inside `fission-loader`, surfaced through `info`, would have put
unrelated parsers into a loader of memory-mapped code and left long tensor
tables and pickle listings without a home. A SLEIGH processor for pickle does
not work: pickle builds Python objects on a stack and a memo, which p-code does
not model.

## Decision

- `fission-model`, a leaf crate (`fission-util`, `serde`, `serde_json`), owns
  the model formats: the signatures that claim a file, ranged and bounded
  parsing, findings, the report, and the escaping of text that came from a file.
  A new model format is added there.
- `fission-loader` keeps owning executable formats. It asks `fission-model`
  whether bytes are a model and refuses them (`LoaderRoute::Model`,
  `FissionError::InputIsModel`), so no model file is loaded as a program. The
  signature yields only to formats with a verified magic or record syntax (PE,
  ELF, Mach-O, Wasm, DEX, Java class, UF2, Intel HEX, S-record), and a
  safetensors signature also to a COFF object with no optional header.
- Detection is by content, never by extension. A claimed file is never a
  program, however broken it is, and every other reading of it is looked for.
- `fission_cli model` prints the report and `info` its summary. A command that
  loads a program refuses a model file (`input_is_model`) before it reads the
  whole file. `--language` with `--base` still loads raw bytes.
- Nothing from a file is executed, rendered as a template or opened as a path,
  and no weight value is reported. No framework is run or linked, no parsing
  dependency is added, and no code is copied from another project.
- `no_known_risk` has to be earned. Until the pickle analysis exists every
  verdict is `unknown`, because a second reading cannot be ruled out.

"Do not bypass `LoaderPipeline`" stays the rule for programs. `fission-model`
reads model files itself.

## Consequences

- There is one owner to fuzz and to bound. Its parsers read by range, so a file
  of tens of gigabytes is described from its header.
- A raw image that starts like a model signature is refused unless it is loaded
  with `--language` and `--base`.
- `fission-loader` depends on `fission-model`, so the DEFLATE decoder and a
  ranged ZIP reader, which the PyTorch archive needs, have to live in
  `fission-util`.
- Pickle, legacy `torch.save`, ONNX, PyTorch archives and compressed wrappers
  are named with incomplete coverage until the later steps of the design.
- A change to `Cargo.lock` makes the formal registry stale, here and in each
  later step that moves it.
