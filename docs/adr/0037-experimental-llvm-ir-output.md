# ADR 0037 — Experimental textual LLVM IR output target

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

LLVM's text syntax also moves between releases: newer LLVM reads older text
IR (coercing legacy forms), while older LLVM cannot read syntax that did not
exist yet; bitcode is less portable still because a newer producer's bitcode
can be refused by an older reader. The target therefore needs a stated
dialect and a version floor instead of tracking whatever one local `llvm-as`
accepts.

## Decision

1. Add `OutputLanguage::LlvmIr` (`--lang llvm-ir`) as an **experimental**
   syntax-only output of the existing final HIR tree, implemented in
   `crates/fission-pcode/src/render/lang/llvm.rs` beside the Go/Rust/Python
   emitters. It shares `common::prepare`, `types.rs`, `walk::lower` and
   `flatten.rs`; it does not import normalize/structuring (ADR 0008/0012) and
   changes no structuring, normalization or presentation decision.
2. The module is emitted as pure Rust text, with no libLLVM link. The output
   carries a generated `target datalayout` from the function's pointer width
   and endianness, tracks the function's parameters, recovered types, globals,
   string literals and callees, and names its dialect and version floor in the
   header:
   `; fission llvm-ir dialect: opaque-ptr-v1 (minimum LLVM 15, opaque pointers)`.
   The name and floor are single constants in the emitter so a future dialect
   changes them in one place.
3. Lowering is deliberately conservative:
   - parameters and locals are entry-block `alloca`s with typed `load`/`store`
     and typed SSA temporaries;
   - the `flatten.rs` state machine becomes LLVM basic blocks;
   - `?:` and `&&`/`||` branch through explicit blocks/phis instead of eager
     `select`, preserving short-circuit evaluation and evaluation order
     (ADR 0011);
   - raw memory is byte-addressed with opaque pointers, explicit width
     `load`/`store` with `align 1` (a recovered address carries no alignment
     fact), `getelementptr i8` pointer steps scaled by the object size, and
     explicit `ptrtoint`/`inttoptr`;
   - arithmetic is wrapping (no `nsw`/`nuw`), and shifts are guarded for
     counts at or beyond the width to match the other emitters' p-code
     semantics instead of C's undefined shift behavior;
   - `va_start` lowers to a declared external `fission_va_start(ptr)` helper,
     as the Go/Rust emitters do, rather than a version-mangled LLVM intrinsic
     (`llvm.va_start.p0` and friends). Consumers that execute the module supply
     that helper, just as they supply other declared externals;
   - functions with explicit vector types are refused, as by the other
     non-C emitters;
   - a callee's parameters come from API signature data when it has them, and
     otherwise from all its call sites, so that no later argument is truncated
     to the first site's type; a variadic call spells the variadic function
     type;
   - an aggregate of 1, 2, 4, 8 or 16 bytes converts as the unsigned integer
     the C print types it as, so a change of size keeps the low bits;
   - **fail closed:** a function the subset cannot express without changing
     what the tree does is refused with an `llvm-ir:` reason instead of being
     printed. Examples are a jump with no destination, an indirect transfer
     with no target, a store into a value that has no address, a copy between a
     structure and a value of another size, a memory width or floating-point
     width with no matching type, and call sites whose argument classes cannot
     be declared together.
4. **Dialect and common subset.** The emitter prints only the following
   conservative subset, valid from LLVM 15 onward with opaque pointers:
   - types: `iN`, `float`, `double`, `x86_fp80`, `ptr`, `void`, `[N x i8]`;
   - instructions: `alloca`, `load`, `store`, `getelementptr i8`, `br`,
     `switch`, `phi`, `select`, `call`, `ret`, integer/float arithmetic,
     `icmp`/`fcmp`, integer and float casts, `bitcast`, `fneg`, `zext`/`sext`/
     `trunc`/`fpext`/`fptrunc`/`sitofp`/`uitofp`/`fptosi`/`fptoui`,
     `ptrtoint`/`inttoptr`, and `zeroinitializer`;
   - no `nsw`/`nuw`/`inbounds`/`exact`/`nneg` flags, no `undef`/`poison`
     producers, no target-specific intrinsics, no typed-pointer syntax and no
     legacy intrinsic manglings.
   Semantic lowering (which IR construct expresses a HIR construct) is kept
   separate from dialect spelling (pointer syntax, helper/intrinsic
   declarations, header name/floor). One profile, `opaque-ptr-v1`, ships now.
   If a pre-15 typed-pointer dialect is ever needed, it is a second explicit
   dialect with its own tests, not runtime auto-detection: the emitter's
   output must not depend on which LLVM happens to be installed. The target
   emits text, not bitcode; users convert or verify it with their own LLVM
   tools. New syntax enters the subset only after the version matrix below
   accepts it.
5. **External-tool contract.** LLVM tools remain CI/test oracles (like
   `llvm-mc`/`opt` in the WQC corpus scripts): processes, never a linked
   library and never a production dependency. `llvm-as` and `opt
   -passes=verify` verify structural/type well-formedness across the supported
   toolchains; they do not establish semantic equivalence.
6. **Version-matrix verification.** `scripts/ci/llvm_ir_version_matrix.py`
   builds each checked-in fixture with `fission_cli decomp --all --lang
   llvm-ir --json` and runs every non-empty module through `llvm-as` and
   `opt -passes=verify` for each supplied `--llvm-bin` toolchain, reporting
   the version from `llvm-as --version` and failing on any rejected module.
   The draft workflow `.github/workflows/llvm-ir-versions.yml` (non-required;
   pull requests that touch the target, and manual `workflow_dispatch`) runs
   that matrix on pinned LLVM 18.1.8, 20.1.8 and 22.1.8 toolchains installed
   by the composite action
   `.github/actions/setup-llvm-ir-oracles` (Linux x86-64 packages checked
   against pinned SHA-256 digests, cached, wrapped for `LD_LIBRARY_PATH`).
   Extending the matrix means adding a pinned version to that action and to
   the workflow list, not changing the emitter.
7. The target is documented as experimental and syntax-only in `docs/CLI.md`,
   the `--lang` help, and the decomp JSON schema's `code_language` enum. It is
   a syntax target of the single surface, not a second structuring or a new
   correctness claim.

## Consequences

- Users and downstream tooling can request `--lang llvm-ir` and verify the
  emitted module with LLVM without adding a dependency to Fission's build,
  releases or supported hosts. Modules declare their dialect and minimum LLVM
  version, so a consumer can refuse an unsupported module instead of guessing.
- The emitter's type and memory model are approximations. A module that
  passes `llvm-as` may still not match the binary's semantics; tests pin
  lowering rules and external verification checks syntax/typing only.
  `va_start` depends on the consumer providing `fission_va_start`, matching
  the helper contract of the Go and Rust outputs.
- Because the variant is in `OutputLanguage`, the CLI and JSON contract gain
  an additive `"llvm-ir"` spelling. Removing or changing its meaning later
  follows the normal deprecation policy; it is marked experimental and earns
  no stability promise beyond other output languages.
- Supporting a new LLVM version is a matrix/pin update, not an emitter
  rewrite, as long as it accepts the common subset. Supporting syntax the
  subset excludes (for example typed pointers) requires an explicit new
  dialect, not a silent change to existing output.
- Go/Rust/Python/LLVM IR now share the same scalar-emitter obligations; a
  future experimental crate split can move the emitter behind a feature flag
  if maintenance cost grows, without exposing HIR as a plugin protocol.
