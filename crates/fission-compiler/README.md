# fission-compiler

Fission-owned compiler IR, strict source frontend, P-code lowering, and backend interfaces (see `docs/proposals/2026-12-27-fission-compiler-comp00.md`).

## What it owns

- `semantic_ir`: **L2** `SemanticModule`, explicit `SemanticContract`, scalar, pointer, struct and function pointer types, globals, and V0 structural validation (`validate_module`).
- `frontend::c`: strict minimal-C frontend (`compile_c_to_ir`). Anything outside the subset below is rejected with a structured `Diagnostic`.
- `lowering::pcode`: **L2 → L1** lowering (`lower_module_to_pcode`) into validated `fission_pcode_ir::PcodeFunction`s.
- `backend`: `CodegenBackend` trait, `CompiledArtifact`, `VerificationLevel` (V0–V4), the P-code interpreter (`InterpreterBackend`, `execute_pcode`), LLVM IR text (`LlvmIrBackend`, objects through an external `clang`) and native RV64I / AArch64 ELF objects (`NativeBackend`, `emit_native_object`; unoptimized, see `docs/proposals/2026-12-27-fission-compiler-comp06.md`). Every instruction word of both comes from a template generated from the SLEIGH tables and proven by decoding every word it can make (`docs/proposals/2026-12-29-fission-compiler-comp08.md`); compiling loads no SLEIGH spec.
- `validation::solver`: **V3** bit-vector equivalence / counterexample checking (`prove_equivalent_functions`) backed by `fission-solver` for loop-free, call-free functions.
- `driver`: `Compiler` pipeline driver.

## C subset

| Area | Supported |
|---|---|
| Types | `void`, `bool`, `char`, `short`, `int`, `long` (signed and unsigned), fixed-width integers, pointers, fixed-size arrays, structs (LP64 layout), function pointers |
| Expressions | integer promotions and usual arithmetic conversions, arithmetic, bitwise, shifts, comparisons, short-circuit `&&`/`\|\|`, `?:`, compound assignment, `&`, `*`, `[]`, `.`, `->`, `sizeof`, direct and indirect calls |
| Statements | declarations, `if`, `while`, `do`, `for`, `switch`, `break`, `continue`, `return` |
| Globals | scalars, arrays, structs, function pointer tables |

Not supported, and diagnosed: preprocessor, floating point, by-value structs, pointer casts of function pointers, functions returning function pointers, variadics, `goto`, `case` labels nested inside another statement, and `case` values that are not a literal or `sizeof(type)`.

## Instruction tables

`src/backend/native/declared/` lists the instruction forms each backend may emit; `src/backend/native/tables/` holds the template generated for each. Do not edit the tables. After a change to a form list or to a spec, rewrite them:

```bash
UPDATE_TEMPLATES=1 cargo nextest run -p fission-compiler --cargo-profile quick-release \
    --run-ignored only the_tables_are_what_generation_produces
```

and prove them, with an `llvm-mc` for the last command:

```bash
cargo nextest run -p fission-compiler --cargo-profile quick-release \
    --run-ignored only -E 'test(proof_shard_)'
FISSION_LLVM_MC=/path/to/llvm-mc cargo nextest run -p fission-compiler --cargo-profile quick-release \
    --run-ignored only the_second_assembler_agrees
```

The proof decodes about 289 million words, some 11 minutes on four cores. `the_tables_match_their_declarations` is the quick check that runs with the ordinary tests; the `template-proof` CI job runs the rest (`docs/CI_RELEASE_GATES.md`).

## Register ALU selection

The compiler selects the eight 64-bit register ALU operations using
`src/backend/native/selection.rs`. The generator lifts candidate words to
P-code and checks all 11³ register triples for each operation on each target.
See [COMP-09](../../docs/proposals/2027-01-02-fission-compiler-comp09.md) for
the effect rules and scope. After regenerating the instruction templates,
regenerate the selection in a fresh Cargo invocation and run the ordinary
tests to verify the compiled result against the existing byte fixtures.

```bash
UPDATE_ALU_SELECTION=1 cargo nextest run -p fission-compiler --cargo-profile quick-release \
    alu_selection_matches_lifted_semantics
cargo nextest run -p fission-compiler --cargo-profile quick-release
```

## Who uses it

`fission_cli compile` (`--backend interpreter|llvm|native`).

## Verification (ADR 0029)

| Level | What | Command |
|---|---|---|
| L0 | format, lint, build | `cargo fmt --all --check`, `cargo clippy -p fission-compiler --locked -- -D warnings -A clippy::style -A clippy::complexity`, `cargo check -p fission-compiler` |
| L1 | integration tests (V0/V1/V3, loops, recursion, signed/unsigned, negative controls, determinism) + doctests + example | `cargo nextest run -p fission-compiler`, `cargo test --doc -p fission-compiler`, `cargo run -p fission-compiler --example compile_and_verify` |
| L2 | throughput & allocation benchmark | `cargo bench --profile quick-release -p fission-compiler --bench throughput` |
| L3 | `#![forbid(unsafe_code)]`; fuzzing the strict C parser belongs here once the frontend grows | N/A yet |
| L4 | differential checks against `clang`; native code executed in `fission-emulator` and linked with `clang`-compiled callers; the exhaustive template proof | part of L1; the proof as under *Instruction tables* |
