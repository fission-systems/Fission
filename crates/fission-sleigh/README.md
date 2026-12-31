# fission-sleigh

`fission-sleigh` is Fission's Rust-native Sleigh front-end crate.
It resolves local `.slaspec` files from a Ghidra-mirrored processor tree, compiles all checked-in variants into deterministic generated artifacts, and owns the new fail-closed compiled runtime registry.
The previous architecture-specific hand-lifter path has been removed.

## What this crate owns

- The SLEIGH spec source, `specs/` (compiled into the binary as crate `fission-sleigh-specs`), and
  language/spec path resolution from `<spec root>/languages/<Processor>/**/*.slaspec`
- Each language's `.sla` image, compiled from source by `fission-slacomp` on first use and checked
  against `specs/compiled.sha256` before it is cached
- Runtime registry and decode/lift contracts under `runtime/`
- Typed fail-closed errors for generated front-ends that are not executable yet
- Basic block reconstruction from p-code control flow (`build_cfg_blocks`)
- Generic Sleigh front-end spine (`compiler/`)
  - tokenize
  - preprocess (`@include`, `@define`, conditional guards)
  - parse (constructor / macro / with-block AST)
  - compile (inventory + pattern graph + semantic action IR)
  - deterministic codegen into `generated/<Processor>/<entry-spec-stem>/`
- Runtime statuses:
  - `x86-64`: `ExecutableCandidate`, but p-code template execution is still incomplete
  - all other variants: `RegisteredCompileOnly`
- Current mirror coverage:
  - `38` Ghidra processors
  - `146` checked-in `.slaspec` variants
  - canonical processor/variant manifest: `specs/ghidra_language_manifest.json`

## Public API surface

Primary entrypoint:

- `RuntimeSleighFrontend`

Supporting types/functions:

- `DecodedPcodeFunction`
- `DecodeContract`
- `DecodeStopReason`
- `CompiledRuntimeRegistry`
- `build_cfg_blocks`
- `is_terminal_control_flow`

## Encoding

`runtime::Encoder` writes one instruction's bytes from the same tables the decoder
reads: a mnemonic, the operand syntax as the decoder prints it (`{}` where an
`Operand` goes, or the operand written out) and an address. It returns only bytes
the decoder prints back as the request or as a declared alias of it, and it has no
per-ISA code.

```rust
let frontend = RuntimeSleighFrontend::new_for_language("RISCV:LE:64:default")?;
let encoder = Encoder::new(&frontend)?;
let request = InstructionRequest {
    mnemonic: "addi",
    syntax: "{}, {}, {}",
    operands: &[
        Operand::Register("a0".to_string()),
        Operand::Register("a1".to_string()),
        Operand::Immediate(16),
    ],
    accept_aliases: &[],
};
let bytes = encoder.encode(&request, 0x1000)?.bytes;
```

Operands are matched as the decoder prints them: case and a printed `^` tell
instructions apart. Only the mnemonic is case-insensitive. A `{}` number is a
value, compared modulo 2^64. A written number keeps its sign (`-0xd` can be a
negation, which `0xfffffffffffffff3` is not); it may be read back in another
form (`16` as `0x10`) when no bytes read back as it was written.

The decoder often prints an instruction as a pseudo-instruction. Each `Alias` in
`accept_aliases` declares one such spelling, with `{N}` for request operand `N`
and the values the spelling leaves out:

```rust
// `addi a0, a1, 0` prints as `mv a0,a1`.
let mv = Alias {
    mnemonic: "mv",
    syntax: "{0}, {1}",
    requires: &[(2, Required::Immediate(0))],
};
```

An alias stands for a request only when every operand is shown or required, so a
value cannot be lost unseen. When the decoder prints the request itself but picks
other constructors than the ones written, those bytes are returned only if no
others are. `runtime::reads_as` answers the same question for a decoded
instruction.

Limits:

- `Encoded::unspecified` marks the bits that neither the tables nor the request
  decided. They are zero; some hardware wants ones there (AArch64 `ldar`).
- Only the language's default context is encoded, so a mode selected by context,
  such as Thumb, is out of reach, as are prefixes that consume bytes.
- A declared alias is trusted to mean the same as the request.
- The search is bounded, so a form can be missed, or found longer than it has
  to be.

`cargo run -p fission-sleigh --profile quick-release --example encode_sweep`
reports, for each language, how much of the decoder's output encodes back, and
counts any bytes that read as something else.

### Instruction templates

A search takes tens of microseconds per instruction, too slow for a compiler to
run for every one. For 4-byte instructions, `instruction_form` finds once what
the search would find, as a *template*: a fixed word and, for each operand,
where its value goes.

- A `Form` is one way to write an instruction: mnemonic, syntax, accepted
  aliases, and a `Domain` for each operand (register names, integer ranges, or
  address displacements from a `Base`).
- `Generator::derive` builds a form's `InstructionTemplate` from the encoder's
  bytes. It fails on a bit the tables leave undecided, on operands that
  interact and on a value no rule explains. `render_table` writes templates as
  Rust source under a `TableHeader` naming the spec digest and context.
- `InstructionTemplate::encode` is the only code that places operands, and it
  refuses a value outside the operand's domain.
- `Prover` decodes what a template makes: `check_shard` every word, in parts,
  and `check_addresses` the edges of an address form across the address space.
  A word must be one 4-byte instruction that reads as the request, through the
  constructors of its kind, and the encoder writes the same bytes for one
  representative of each kind.

`fission-compiler` declares the forms of its targets and runs generation and the
proof (`src/backend/native/template_gates.rs` there). This crate names no ISA or
instruction.

## Current structure

```text
crates/fission-sleigh/
├── src/
│   ├── lib.rs
│   ├── compiler/
│   │   ├── mod.rs
│   │   ├── token.rs
│   │   ├── preprocessor.rs
│   │   ├── ast.rs
│   │   ├── ir.rs
│   │   ├── codegen.rs
│   │   └── equivalence.rs
│   └── runtime/
│       ├── mod.rs
│       ├── spine/
│       │   ├── context.rs
│       │   ├── decision.rs
│       │   ├── construct.rs
│       │   ├── compiled_table/walker/
│       │   ├── template.rs
│       │   └── emitter.rs
│       ├── processors/
│       │   ├── aarch64/
│       │   ├── arm/
│       │   ├── mips/
│       │   ├── powerpc/
│       │   ├── riscv/
│       │   ├── ...
│       │   └── x86/
│       │       └── generated.rs
└── generated/
    ├── compiler_manifest.json
    ├── AARCH64/
    ├── ARM/
    ├── MIPS/
    ├── PowerPC/
    ├── RISCV/
    ├── ...
    └── x86/
```

## Quick usage

```rust
use fission_sleigh::runtime::RuntimeSleighFrontend;

fn main() -> anyhow::Result<()> {
    // Example language names available in specs/languages/<Processor>/:
    // - "x86-64"
    // - "AARCH64"
    // - "AARCH64:LE:64:v8A" (if derivable from checked-in .ldefs)
    let runtime = RuntimeSleighFrontend::new_for_language("x86-64")?;
    println!("status={}", runtime.status().as_str());

    let bytes = [0x90, 0xC3]; // nop; ret
    let address = 0x401000;

    let (ops, len) = runtime.decode_and_lift_with_len(&bytes, address)?;
    assert_eq!(len, 2);
    assert!(!ops.is_empty());

    Ok(())
}
```

## Spec resolution behavior

- `RuntimeSleighFrontend::new_for_language("<name>")` looks for:
  - exact entry-spec stem
  - exact derived language id when present in `ghidra_language_manifest.json`
  - compatibility aliases like `aarch64`, `arm32`, `powerpc`, `riscv`
- Spec root resolution order:
  - `FISSION_SLEIGH_SPEC_DIR`
  - a `sleigh-specs/` under an explicit `--resource-root` / `FISSION_RESOURCE_ROOT`
    (an installed bundle's copy is ignored)
  - the spec tree embedded in the binary, unpacked once to `<cache>/sleigh-specs/<id>` and
    checked against the embedded archive once per process
  - whichever root is used, each `.sla` compiled from it must match the digest compiled into
    the binary
- The checked-in spec snapshot is mirrored from:
  - `vendor/ghidra/ghidra_12.2_PUBLIC/Ghidra/Processors/*/data/languages/` (see `specs/README.md` for the local deviations)
- `RuntimeSleighFrontend::new(path)` infers language name from the file stem.

## Ghidra clean-room runtime spine

The generated runtime is organized around Ghidra's SLEIGH execution ownership,
but implemented as dependency-free Rust:

| Ghidra owner | Fission owner |
|---|---|
| `SleighLanguage` | `RuntimeSleighFrontend` plus compiled language registry |
| `SleighParserContext` | `runtime::spine::RuntimeInstructionContext` |
| `DecisionNode` | `CompiledDecisionTree` plus `runtime::spine::DecisionProbeEvaluator` |
| `ConstructState` | `runtime::spine::RuntimeConstructState` |
| `ParserWalker` | `runtime::spine::RuntimeParserWalker` |
| `ConstructTpl` | compiler-produced constructor templates |
| `PcodeEmit` | `runtime::spine::RuntimePcodeEmitter` |

Processor-specific runtime modules may extract ISA fields such as prefixes,
ModRM/SIB, context bits, address spaces, and register mappings. They must not
own semantic repair or mnemonic-level p-code policy; that belongs in the shared
spine and compiler-produced templates.

Runtime processor folders are checked in for all `38` mirrored Ghidra processors.
Only `x86` is an executable candidate today; the remaining processor modules are
typed compile-only skeletons until their generated runtime parity gates are implemented.

## Testing

From the repository root:

```bash
cargo nextest run -p fission-sleigh           # unit tests in src/ and the `integration` binary
cargo test --doc -p fission-sleigh            # doctests (nextest does not run them)
cargo check -p fission-cli                    # when a change can affect decompilation routing
```

- Unit tests that need private items stay beside the code in `src/`
  (`src/runtime/tests.rs`, `src/runtime/*_tests.rs`, `src/compiler/**/tests.rs`).
- Public-API tests are one binary, `tests/integration/main.rs`, with one module per
  former test file (`subtable_context_effects`, `word_addressed_branch_targets`,
  `x86_kuna_parity`, ...). `every_file_is_a_module` fails when a file under
  `tests/integration/` is not declared.
- `decode_differential::decoders_agree` (`#[ignore]`) checks the decoder against
  `llvm-mc` and GNU objdump. The premerge workflow and the nightly
  `.github/workflows/decode-differential.yml` run it with
  `--test integration --run-ignored only`.

### Fixtures

`fixtures/` holds small binaries with their C or assembly sources (each source's
header gives its build line) and `fixtures/unlace_processors/`, the imported
processor smoke rows (provenance in its `README.md`). They are read by:

- this crate's unit tests (`src/runtime/tests.rs`,
  `src/runtime/unlace_processor_smoke_tests.rs`);
- `fission-cli` integration and JSON contract tests (`crates/fission-cli/tests/`),
  `scripts/ci/check_contract_schemas.py`, and `fission-dir`'s
  `tests/integration/ground_truth_memory.rs`;
- the verify gate (`.github/verify-gate/manifest.txt`), the premerge decompiler smoke,
  and the release, distribution and toolchain-canary smoke workflows (`cd.yml`, `release-tag.yml`,
  `distribution-smoke.yml`, `toolchain-canary.yml`);
- `fuzz.yml`, which seeds the `fuzz_sleigh_decode` corpus from them.

Moving or renaming a fixture means updating those readers in the same change.

## Verification obligations (ADR 0029)

| Level | What applies here |
|---|---|
| L0 | `cargo fmt --all --check`, `cargo clippy -p fission-sleigh --locked -- -D warnings -A clippy::style -A clippy::complexity`, `cargo check -p fission-sleigh` |
| L1 | Unit tests in `src/`, the `integration` test binary, doctests, and the examples under `examples/` (built by `cargo check --examples`) |
| L2 | `benches/sleigh_bench.rs` (`cargo bench --profile quick-release -p fission-sleigh --bench sleigh_bench`) |
| L3 | `fuzz/` (cargo-fuzz target `fuzz_sleigh_decode`, run by `.github/workflows/fuzz.yml`); the decode differential against `llvm-mc` / objdump. Miri does not run on this crate. |
| L4 | `fission_cli verify` over the fixtures listed in `.github/verify-gate/manifest.txt`; FreshBench release checks |

## Notes

- This crate intentionally avoids both a runtime Sleigh engine dependency and
  temporary decode bridges inside `fission-sleigh`.
- Outputs are designed to be deterministic for the same input bytes/address.
- Semantic correctness fixes should be made in this crate (not CLI/UI layers).
- The clean-room compiler consumer now preprocesses/parses/compiles/codegens all checked-in `.slaspec` variants with one generic compiler API.
- Generated front-end output is checked in under `crates/fission-sleigh/generated/<Processor>/<entry-spec-stem>/`.
- The runtime registry consumes the generated/spec inventory shape, but semantic p-code template execution is not complete yet.
- The current all-variant manifest is `crates/fission-sleigh/generated/compiler_manifest.json`.
