# fission-compiler

Fission-owned compiler IR, strict source frontend, P-code lowering, and backend interfaces (see `docs/proposals/2026-12-27-fission-compiler-comp00.md`).

## What it owns

- `semantic_ir`: **L2** `SemanticModule`, explicit `SemanticContract`, scalar, pointer, struct and function pointer types, globals, and V0 structural validation (`validate_module`).
- `frontend::c`: strict minimal-C frontend (`compile_c_to_ir`). Anything outside the subset below is rejected with a structured `Diagnostic`.
- `lowering::pcode`: **L2 → L1** lowering (`lower_module_to_pcode`) into validated `fission_pcode_ir::PcodeFunction`s.
- `backend`: `CodegenBackend` trait, `CompiledArtifact`, `VerificationLevel` (V0–V4), the P-code interpreter (`InterpreterBackend`, `execute_pcode`), LLVM IR text (`LlvmIrBackend`, objects through an external `clang`) and native RV64I / AArch64 ELF objects (`NativeBackend`, `emit_native_object`; unoptimized, see `docs/proposals/2026-12-27-fission-compiler-comp06.md`). RV64I instruction words come from the SLEIGH tables through `fission-sleigh`'s `Encoder`; AArch64 words are still built by hand (`docs/proposals/2026-12-29-fission-compiler-comp07.md`).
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

## Who uses it

`fission_cli compile` (`--backend interpreter|llvm|native`).

## Verification (ADR 0029)

| Level | What | Command |
|---|---|---|
| L0 | format, lint, build | `cargo fmt --all --check`, `cargo clippy -p fission-compiler --locked -- -D warnings -A clippy::style -A clippy::complexity`, `cargo check -p fission-compiler` |
| L1 | integration tests (V0/V1/V3, loops, recursion, signed/unsigned, negative controls, determinism) + doctests + example | `cargo nextest run -p fission-compiler`, `cargo test --doc -p fission-compiler`, `cargo run -p fission-compiler --example compile_and_verify` |
| L2 | throughput & allocation benchmark | `cargo bench --profile quick-release -p fission-compiler --bench throughput` |
| L3 | `#![forbid(unsafe_code)]`; fuzzing the strict C parser belongs here once the frontend grows | N/A yet |
| L4 | differential checks against `clang`; native code executed in `fission-emulator` and linked with `clang`-compiled callers | part of L1 |
