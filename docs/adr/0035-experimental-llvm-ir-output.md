# ADR 0035 — Experimental textual LLVM IR output target

**Status:** Accepted (experimental)
**Last verified:** 2026-12-21

## Context

Fission's output surface is one structured HIR tree after presentation (ADR
0015), printed in C (the scored surface) or in Go/Rust/Python by syntax
emitters under `crates/fission-pcode/src/render/lang/`. An LLVM IR syntax view
can make the same tree consumable by LLVM tools: `llvm-as`/`opt
-passes=verify` check structural well-formedness, `opt` can analyse or
re-optimise the module, and `llc`/frontends can consume it for instrumentation
or re-execution experiments.

It cannot be a semantic oracle. Decompiled types, pointer widths and globals
are inferred, so a verifier-clean module is evidence about the emitter's
syntax, not about equivalence to the binary. `verify` and the emulator stay
the correctness authority (ADR 0021), and no LLVM library or tool becomes a
build or runtime dependency (zero new production dependencies; no C++
bindings).

A plugin was rejected for this step: `fission-plugin-api` is out-of-process
over the CLI JSON contract, whose `decomp` payload carries printed text and
metadata rather than the typed `HirFunction` tree. Emitting useful LLVM IR
through that contract would require either parsing C pseudocode (lossy) or
publishing a new serialized HIR schema, a larger and more constraining
surface than the emitter itself.

## Decision

1. Add `OutputLanguage::LlvmIr` (`--lang llvm-ir`) as an **experimental**
   syntax-only output of the existing final HIR tree, implemented in
   `crates/fission-pcode/src/render/lang/llvm.rs` beside the Go/Rust/Python
   emitters. It shares `common::prepare`, `types.rs`, `walk::lower` and
   `flatten.rs`; it does not import normalize/structuring (ADR 0008/0012) and
   changes no structuring, normalization or presentation decision.
2. The module is emitted as pure Rust text, with no libLLVM link. The output
   carries a generated `target datalayout` from the function's pointer width
   and endianness and tracks the function's parameters, recovered types,
   globals, string literals and callees.
3. Lowering is deliberately conservative:
   - parameters and locals are entry-block `alloca`s with typed `load`/`store`
     and typed SSA temporaries;
   - the `flatten.rs` state machine becomes LLVM basic blocks;
   - `?:` and `&&`/`||` branch through explicit blocks/phis instead of eager
     `select`, preserving short-circuit evaluation and evaluation order
     (ADR 0011);
   - raw memory is byte-addressed with opaque pointers, explicit width
     `load`/`store`, `getelementptr i8` pointer steps, and explicit
     `ptrtoint`/`inttoptr`;
   - arithmetic is wrapping (no `nsw`/`nuw`), and shifts are guarded for
     counts at or beyond the width to match the other emitters' p-code
     semantics instead of C's undefined shift behavior;
   - functions with explicit vector types are refused, as by the other
     non-C emitters.
4. The target is documented as experimental and syntax-only in `docs/CLI.md`,
   the `--lang` help, and the decomp JSON schema's `code_language` enum. It is
   a syntax target of the single surface, not a second structuring or a new
   correctness claim.
5. External LLVM tools may be used only as CI/test oracles (like `llvm-mc` /
   `opt` in the existing WQC corpus scripts), invoked as processes and never
   linked as a library. Semantic equivalence is not claimed from `llvm-as`
   or `opt -passes=verify`.

## Consequences

- Users and downstream tooling can request `--lang llvm-ir` and verify the
  emitted module with LLVM without adding a dependency to Fission's build,
  releases or supported hosts.
- The emitter's type and memory model are approximations. A module that
  passes `llvm-as` may still not match the binary's semantics; tests pin
  lowering rules and external verification checks syntax/typing only.
- Because the variant is in `OutputLanguage`, the CLI and JSON contract gain
  an additive `"llvm-ir"` spelling. Removing or changing its meaning later
  follows the normal deprecation policy; it is marked experimental and earns
  no stability promise beyond other output languages.
- Go/Rust/Python/LLVM IR now share the same scalar-emitter obligations; a
  future experimental crate split can move the emitter behind a feature flag
  if maintenance cost grows, without exposing HIR as a plugin protocol.
