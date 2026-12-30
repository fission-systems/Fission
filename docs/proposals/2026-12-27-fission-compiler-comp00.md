# Fission Compiler — COMP-00 Semantic Contract Audit & Architecture

**Status:** Draft, 2026-12-27
**Related:** ADR 0021 (`verify`), ADR 0029 (crate layout), ADR 0035 (`fission-midend-ssa`); SAST work separated on preserved branch `feat/sast-engine-juliet` (PR #3133 closed)

## Problem

Fission owns strong binary-lifting, optimization, emulation, solving, and
verification infrastructure, and we want to extend it into a **bidirectional,
verifiable program-engineering framework** with a small Fission-owned compiler
whose semantics stay owned by Fission while backends (Interpreter, optional LLVM
IR text, future Native) remain swappable.

Before creating compiler crates or lowering code, we need a grounded audit of
what existing IRs and verification crates can actually represent versus what
they cannot—so we neither duplicate existing owners nor force incompatible
source-level semantics into decompiler-specific IRs.

## Audit Findings (Real Workspace State)

### 1. Existing owners ready to reuse directly

| Crate / module | Verified capability | Compiler role |
|---|---|---|
| `fission-pcode-ir` (`src/pcode/ir/types.rs`) | Leaf crate (`serde`, `rustc-hash` only): `PcodeOpcode`, CFG/graph helpers, optimizer | **L1** low-level bit-vector / address-space IR |
| `fission-emulator` | `MachineState`, `Emulator`, `set_call_frame`, `run_until_pc`, `typed_abi` (`AbiType`/`AbiValue`) | **Backend C** (interpreter execution & V1 concrete validation) |
| `fission-dir` (`src/scalar_semantics.rs`) | Canonical scalar contract: fixed bit width (1..=64), signedness only on extend/compare, unambiguous cast rules, explicit refusal of ambiguous narrowing-to-`Bool` | Shared scalar semantics anchor for V1/V2/V3 |
| `fission-dir` (`src/formal.rs`) | Exports straight-line P-code `BitExpr` obligations to Lean (`formal/FissionFormal/PCode.lean`), independently checked via `lake comparator` in `bwrap` | **V4** kernel-checked proofs for straight-line P-code fragments |
| `fission-dir` (`src/oracle_cross.rs`) | Cross-checks `fission-emulator` against independent `run_pcode_tiny_model` interpreter | Oracle self-check (guards against shared emulator bugs) |
| `fission-dir` (`src/typed_scalar.rs`) | Calls guest functions via explicit prototype (`AbiType`/`AbiValue`); refuses to overclaim single-return match as full equivalence | Ground-truth observation pattern |
| `fission-dir` (`ground_truth`, `symbolic`, `metamorphic`, `emu_driver`) | End-to-end differential, symbolic, and metamorphic harnesses | **V1–V3** verification backbone |
| `fission-solver` | Pure Rust, `#![forbid(unsafe_code)]`, zero external SMT bindings: `aig`, `arith`, `ast`, `cnf`, `equations`, `known_bits`, `preprocess`, `range`, `sat`, `simd`, `simplify`, `smtlib`, `solver`, `theory`, `validate` | **V3** SMT-style translation validation & future P6 instruction selection synthesis |
| `fission-cspec` | ABI, calling conventions, register models, stack frame metadata | Target ABI / frame layout facts |
| `fission-sleigh` | One-way (`bytes -> P-code`) ISA semantics | Instruction lifting & future semantic equivalence checking (NOT an encoder/assembler) |
| `fission-evidence` | Typed claims ledger with provenance and digests | Compilation & verification evidence records |

### 2. Gaps and boundary constraints (do NOT overclaim)

- **`fission-midend-ssa` / `NirScalarSsa` is NOT a compiler IR.**
  `crates/fission-midend-core/src/ir/ssa.rs` defines `SsaStorageKey { space_id, offset, size }` and `SsaAddressSpaceKind { Register, Unique }` with `SsaAddressSpaceGuard` for register/unique spaces only. It models lifted machine P-code storage—not typed source values, `UbPolicy`, `FloatPolicy`, pointer provenance, `DataLayout`, or source spans. Extending `NirScalarSsa` with C UB/aliasing semantics would blur decompiler invariants and bloat a heavily exercised owner.
- **`fission-knowledge` is currently minimal.**
  `crates/fission-knowledge/src/` contains only `lib.rs` and `provenance.rs`. A 9-DB compiler knowledge base (`RewriteDB`, `CodegenDB`, etc.) is future scope, not existing infrastructure.
- **No reverse SLEIGH encoder exists.**
  SLEIGH lifts `bytes -> P-code` only. A future Native backend (P5) still needs legalization, instruction selection, register allocation, frame layout, encoding, and ELF/PE/Mach-O emission.
- **SAST parsing stays separate.**
  SAST (`feat/sast-engine-juliet`, PR #3133 closed) uses tolerant best-effort parsing for review leads (`Unparsed` fallbacks, untyped `Number(i64)`). A compiler frontend must be strict—preserving literal widths/signedness and emitting explicit diagnostics on any unsupported construct.
- **CLI `verify` namespace already exists.**
  `fission_cli verify` is the decompiler semantic verification contract (ADR 0021). Compiler verification should live under `fission_cli compile --verify ...` (or an additive mode) rather than introducing a colliding `verify` command.

## Proposal

1. **Start with ONE new crate: `crates/fission-compiler/`** (ADR 0029: no empty crates or placeholder directories). Organize internals as modules:
   - `semantic_ir`: **L2** `SemanticModule` carrying an explicit `SemanticContract` (`integer_model`, `memory_model`, `undefined_behavior`, `floating_point`, `target_layout`, `calling_convention`) and typed scalar/control-flow SSA values, reusing `fission-dir::scalar_semantics` rules wherever they apply.
   - `frontend`: strict minimal-C subset frontend (widths/signedness explicit, hard error on unsupported syntax; no tolerant `Unparsed` fallback).
   - `lowering`: `SemanticModule -> fission-pcode-ir::PcodeFunction` (L2 -> L1) and future `SemanticModule -> LLVM IR text` (external tool invocation, optional, zero LLVM library deps in workspace).
   - `backend`: `CodegenBackend` trait with **Backend C (Interpreter via `fission-emulator`)** implemented first, followed by **Backend A (LLVM IR text + external toolchain)** in COMP-02.
   - `validation`: adapters into `fission-dir` / `fission-solver` / `fission-evidence` preserving explicit V0–V4 levels and distinguishing `Failed`, `Unknown`, `Timeout`, and `Unsupported` from proved equivalence.
   - Split out `fission-codegen-*` crates only once a second independent backend (e.g., native ELF writer or optional LLVM C API binding) justifies separate Cargo targets/features.

2. **Strict MVP scope (COMP-01 / COMP-02):**
   - Language: strict C scalar subset (explicit-width/signed integers, pointers, fixed-size arrays, `if`, `while`, `for`, `return`, direct/recursive calls).
   - Unsupported constructs: emit a structured diagnostic and stop (never approximate or silently skip).
   - Zero new production dependencies in `Cargo.toml`.

3. **Execution order:**
   - **COMP-00 (this doc):** lock boundaries and reuse map against real workspace crates.
   - **COMP-01:** create `crates/fission-compiler/` with `SemanticContract`, minimal strict C frontend, L2 -> L1 (`PcodeFunction`) lowering, and Interpreter execution validated via `fission-emulator` + `fission-dir::oracle_cross` + external `gcc`/`clang` differential runs.
   - **COMP-02:** add optional LLVM IR text backend (external `clang`/`llc`, zero Rust LLVM bindings) and V3 `fission-solver` translation validation on straight-line/loop-free integer functions.
   - **P5/P6/P7 (later RFCs):** RV64I/AArch64 native backend, SLEIGH-guided instruction selection synthesis, binary recompilation.

## Validation

- **COMP-00 (documentation gate):**
  - `python3 scripts/check/doc_drift.py`
  - `python3 scripts/check/ci_hygiene.py`
  - `python3 scripts/check/repo_layout.py`
  - Confirm every crate/module path cited above exists in the workspace.
- **COMP-01 exit criteria (next PR):**
  - `cargo fmt --all --check`, `cargo clippy -p fission-compiler --locked -- -D warnings`
  - Differential test suite comparing `fission-compiler` -> `PcodeFunction` -> `fission-emulator` against `gcc`/`clang`-compiled reference execution (and `oracle_cross` self-check).
  - Negative controls: unsupported syntax/UB/narrowing-to-bool fails explicitly instead of producing silent output.
  - Honest reporting: every verdict carries method, checked run count, and explicit `Unsupported`/`Unknown` buckets.
- **What would falsify this proposal:**
  - If `fission-pcode-ir::PcodeFunction` cannot cleanly express source-level calls/frames/memory effects needed for COMP-01 without breaking decompiler consumers, we will add an explicit minimal adapter inside `fission-compiler` rather than distorting `fission-pcode-ir`.
