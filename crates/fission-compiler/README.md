# fission-compiler

Fission-owned compiler IR, strict source frontend, P-code lowering, and backend interfaces (COMP-01; see `docs/proposals/2026-12-27-fission-compiler-comp00.md`).

## What it owns

- `semantic_ir`: **L2** `SemanticModule`, explicit `SemanticContract`, scalar types, and V0 structural validation (`validate_module`).
- `frontend::c`: strict minimal-C scalar frontend (`compile_c_to_ir`) that rejects unsupported syntax, pointers, floats, preprocessor directives, and ambiguous multi-bit narrowing casts to `bool` with structured `Diagnostic`s.
- `lowering::pcode`: **L2 → L1** lowering (`lower_module_to_pcode`) into validated `fission_pcode_ir::PcodeFunction`s.
- `backend`: `CodegenBackend` trait, `CompiledArtifact`, `VerificationLevel` (V0–V4), and Backend C (`InterpreterBackend`, `execute_pcode`).
- `validation::solver`: **V3** bit-vector equivalence / counterexample checking (`prove_equivalent_functions`) backed by `fission-solver` for loop-free, call-free functions.
- `driver`: `Compiler` pipeline driver.

## Who uses it

Standalone library crate for COMP-01 (no CLI wiring yet; `fission_cli compile` and optional LLVM IR text backend follow in COMP-02).

## Verification (ADR 0029)

| Level | What | Command |
|---|---|---|
| L0 | format, lint, build | `cargo fmt --all --check`, `cargo clippy -p fission-compiler --locked -- -D warnings -A clippy::style -A clippy::complexity`, `cargo check -p fission-compiler` |
| L1 | integration tests (V0/V1/V3, loops, recursion, signed/unsigned, negative controls, determinism) + doctests + example | `cargo nextest run -p fission-compiler`, `cargo test --doc -p fission-compiler`, `cargo run -p fission-compiler --example compile_and_verify` |
| L2 | throughput & allocation benchmark | `cargo bench --profile quick-release -p fission-compiler --bench throughput` |
| L3 | `#![forbid(unsafe_code)]`; fuzzing the strict C parser belongs here once the frontend grows | N/A yet |
| L4 | differential checks against external `gcc`/`clang` oracles (COMP-01/COMP-02) | planned with `fission_cli compile --verify` |
