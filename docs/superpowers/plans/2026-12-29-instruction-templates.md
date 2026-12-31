# Instruction Templates (COMP-08) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The RV64I and AArch64 backends emit instructions from generated, exhaustively checked templates instead of searching SLEIGH at run time, with byte-identical output.

**Architecture:** `fission-sleigh` gains an ISA-independent `instruction_form` module (form model, template interpreter, generator, proof, source rendering) on top of the search encoder and the production decoder. `fission-compiler` declares the forms, checks in the generated tables, and hosts the generation and proof runs as ignored tests. A path-filtered CI job blocks merging.

**Tech Stack:** Rust, `fission-sleigh`, `cargo nextest`, `llvm-mc`, GitHub Actions. No new dependency.

**Spec:** [`docs/proposals/2026-12-29-fission-compiler-comp08.md`](../../proposals/2026-12-29-fission-compiler-comp08.md), including its "Amendments" section.

## Global Constraints

- `fission-sleigh` library code gains no ISA name, instruction name or per-ISA branch (tests may name them).
- No bit position is written by hand: a shipped template's bits come from generation.
- The run time cannot produce a word the proof did not decode; the compiler never falls back to the search.
- Generation never narrows a domain or drops a form without failing.
- Decoding is not changed: new read-only entry points and visibility changes only.
- Output is unchanged: `fixtures/native_forms_*.hex` and `fixtures/native_text_*.hex` stay byte-identical. Never set `UPDATE_GOLDEN`.
- No `Cargo.lock` change (it stales the solver proofs).
- Target: warm object AArch64 ≤ 23 µs, RV64 ≤ 60 µs; a compile loads no SLEIGH spec.
- The whole proof finishes within about 30 minutes with a job matrix, or the design returns to the owner.
- Do not push, and do not run `cargo xtask remote` (it publishes the working tree to the public repository), without the owner's permission.
- Shared Mac: run `scripts/agent/machine_status.sh` before a heavy run; one heavy job at a time; `--target-dir`, never `CARGO_TARGET_DIR`; never `rustfmt` one file.
- Every commit ends with the repository's attribution trailer and passes `cargo fmt --all --check` and `cargo clippy -p fission-sleigh -p fission-compiler --all-targets --locked -- -D warnings -A clippy::style -A clippy::complexity`.

## Review Focus

1. A register outside a form's domain (a later register allocator passing `sp` to the shifted `add`): an error naming the instruction, never other bytes (Task 8).
2. A branch beyond the field's reach (a function over 1 MiB): an error naming the instruction and address (Task 8).
3. An immediate one past the field (`add` #4096, `addi` #-2049): an error (Tasks 4, 8).
4. A spec edit without regeneration: the pull-request check fails and names the digest (Task 9).
5. A user's `FISSION_SLEIGH_SPEC_DIR`: compiling is unaffected (Task 8), generating refuses (Task 6).

## File Structure

`crates/fission-sleigh/src/`:

| File | Responsibility |
|---|---|
| `runtime/spine/compiled_table/encode/{mod,syntax}.rs` (modify) | alias declarations, `reads_as`, text-based acceptance |
| `runtime/spine/compiled_table/witness.rs` (create) | one production decode: length, text, constructors, read end, address expressions |
| `runtime/constructor_coverage.rs`, `runtime/mod.rs` (modify) | `ConstructorTracer::witness`, re-exports |
| `runtime/frontend.rs`, `runtime/frontend_artifact.rs` (modify) | `new_uncached` |
| `instruction_form/mod.rs` (create) | `Form`, `Domain` |
| `instruction_form/template.rs` (create) | `InstructionTemplate` and its interpreter |
| `instruction_form/generate.rs` (create) | derive a template from a form |
| `instruction_form/proof.rs` (create) | check words, regions, shards, addresses |
| `instruction_form/source.rs` (create) | table header and Rust source |

`crates/fission-compiler/`:

| File | Responsibility |
|---|---|
| `src/backend/native/declared/{mod,aarch64,riscv64}.rs` (create) | the form lists |
| `src/backend/native/tables.rs`, `tables/{aarch64,riscv64}.rs` (create; the latter two generated) | checked-in templates |
| `src/backend/native/target.rs` (create), `sleigh.rs` (delete) | form id and operands to a word |
| `src/backend/native/template_gates.rs` (create, `#[cfg(test)]`) | regeneration, proof shards, second assembler, cheap checks |
| `src/backend/native/{aarch64,riscv64,asm,mod}.rs` (modify) | emit by form id |
| `benches/cold_start.rs` (create) | first compile in a fresh process |

---

### Task 1: Baseline

**Files:**
- Create: `crates/fission-compiler/benches/cold_start.rs`
- Modify: `crates/fission-compiler/Cargo.toml` (`[[bench]] name = "cold_start"`, `harness = false`)

**Interfaces:**
- Produces: the "before" numbers Tasks 8 and 11 compare with.

- [ ] **Step 1: Merge `origin/main`** (`git merge origin/main`; never rebase). Expected: no conflict.
- [ ] **Step 2: Write `cold_start`.** The parent re-runs `std::env::current_exe()` with `FISSION_COLD_START=aarch64|riscv64`; the child compiles the `throughput.rs` source once with `Compiler::compile_c` for that target and prints the elapsed microseconds. One discarded run per target first (warms the `.sla` cache), then 10 measured. Output per target: `cold_start_<target>: median <ms> ms, min <ms> ms (n=10)`.
- [ ] **Step 3: Record the baseline.**

Run: `cargo bench --profile quick-release -p fission-compiler --bench throughput` and `--bench cold_start`
Expected: the `emit_riscv64_object` and `emit_aarch64_object` rows (milliseconds, not microseconds) and two `cold_start_` lines. Put all four numbers, with the machine load, in the commit message body.

- [ ] **Step 4: Commit** `bench(compiler): measure the first compile in a fresh process`

---

### Task 2: Declared aliases, accepted by text

**Files:**
- Modify: `crates/fission-sleigh/src/runtime/spine/compiled_table/encode/{mod.rs,syntax.rs}`, `src/runtime/mod.rs`, `README.md`
- Modify: `crates/fission-compiler/src/backend/native/{sleigh.rs,aarch64.rs,riscv64.rs}`
- Test: `crates/fission-sleigh/tests/integration/encode.rs`

**Interfaces:**
- Produces (exported from `fission_sleigh::runtime`):

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Required { Register(&'static str), Immediate(i64) }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alias<'a> {
    pub mnemonic: &'a str,
    pub syntax: &'a str,                      // `{N}` is request operand N
    pub requires: &'a [(usize, Required)],
}
// InstructionRequest::accept_aliases becomes &'a [Alias<'a>]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadsAs { Request, Alias }
pub fn reads_as(request: &InstructionRequest<'_>, mnemonic: &str, operands_text: &str) -> Option<ReadsAs>;
```

An alias matches only if every request operand is shown by a `{N}` or listed in `requires`, every requirement holds, and its tokens read the text.

Acceptance in `read_back` (the forced read and the length check stay as they are), by `reads_as` of the normal decoder's text:

| `reads_as` | constructors | result |
|---|---|---|
| `None` | any | `Shadowed { decoded_as }` |
| `Some(Alias)` | any | accepted, as a listed alias is today |
| `Some(Request)` | the candidate's | accepted |
| `Some(Request)`, printed exactly | others | kept, returned only if no candidate and no respelled reading is accepted |
| `Some(Request)`, respelled | others | `Shadowed { decoded_as }` |

The last row keeps every byte returned today unchanged.

- [ ] **Step 1: Write the failing tests** in `encode.rs`. Declare the aliases as consts (`MOV_FROM_ADD`: `mov {0}, {1}` requires `(2, Immediate(0))`; `LDR_BARE`: `ldr {0}, [{1}]` requires `(2, Immediate(0))`; `LI`: `li {0}, {2}` requires `(1, Register("zero"))`).

| Test | Request | Aliases | Expect |
|---|---|---|---|
| `a_zero_register_base_is_refused` | `ldr x1, [xzr]`, `str x1, [xzr]` | none | `Shadowed` |
| `an_alias_must_show_the_operands_asked_for` | `add x1, xzr, #0`; `add sp, xzr, #0`; `add xzr, sp, #0` | `MOV_FROM_ADD` | `Shadowed { decoded_as: "mov" }` |
| `a_declared_alias_is_accepted` | `add x9, sp, #0` / `ldr x1, [x2, #0]` | `MOV_FROM_ADD` / `LDR_BARE` | words `0x910003e9` / `0xf9400041` |
| `a_same_text_reading_is_accepted` | `add x1, sp, xzr` / `ubfx x0, xzr, #0, #8` | none | words `0x8b3f63e1` / `0xd3401fe0` |
| `another_mnemonic_is_still_refused` | `cmp xzr, x1` (reads `negs`) | none | `Shadowed` |
| `an_alias_cannot_drop_an_operand_silently` | `reads_as` of `addi a0, a1, 5` against text `mv a0,a1` with `requires: &[]` | — | `None` |

Update the existing tests that pass `&["mv"]` and `&["ldr"]` to declarations.

- [ ] **Step 2: Run** `cargo nextest run -P quick -p fission-sleigh encode`. Expected: does not compile (`Alias` not found).
- [ ] **Step 3: Implement** `Alias`, `Required`, `reads_as` and the table above. `syntax.rs` gets a second token builder for `{N}`; a `{` not followed by digits and `}` stays literal.
- [ ] **Step 4: Move the compiler's alias names to declarations** (`Insn::aliases: &'static [Alias<'static>]`), exactly these:

| Instruction | Alias `mnemonic syntax` (requires) |
|---|---|
| A64 `add` | `mov {0}, {1}` (2=0) |
| A64 `ldr ldrb ldrh ldrsb ldrsh ldrsw str strb strh` | the same mnemonic, `{0}, [{1}]` (2=0) |
| RV `sub` | `neg {0}, {2}` (1=zero) |
| RV `addi` | `nop` with empty syntax (0=zero, 1=zero, 2=0); `mv {0}, {1}` (2=0); `li {0}, {2}` (1=zero) |
| RV `addiw` | `sext.w {0}, {1}` (2=0) |
| RV `xori` | `not {0}, {1}` (2=-1) |
| RV `jal` | `j {1}` (0=zero) |
| RV `jalr` | `ret` with empty syntax (0=zero, 1=ra, 2=0); `jr {1}` (0=zero, 2=0); `jr {2}({1})` (0=zero) |

- [ ] **Step 5: Verify.**

Run: `cargo nextest run -p fission-sleigh encode && cargo nextest run -p fission-compiler`
Expected: all pass, fixtures unchanged.

- [ ] **Step 6: Sweep every language before and after** (heavy): `cargo run --profile quick-release -p fission-sleigh --example encode_sweep > <file>`, once at `HEAD~` in a scratch worktree and once here. Expected: no language's `ok` is lower and no `mismatch` is higher.
- [ ] **Step 7: Commit** `fix(sleigh): accept an alias only with the operands it shows`

---

### Task 3: One decode that says everything the proof asks

**Files:**
- Create: `crates/fission-sleigh/src/runtime/spine/compiled_table/witness.rs`
- Modify: `compiled_table/{mod,root_bindings,constructor_trace}.rs` (visibility only), `runtime/constructor_coverage.rs`, `runtime/mod.rs`
- Test: `crates/fission-sleigh/tests/integration/instruction_form.rs` (add `mod instruction_form;` to `main.rs`)

**Interfaces:**
- Produces:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base { Instruction, Page }          // Page is `address & !0xfff`

pub struct Witness {
    pub length: usize,
    pub mnemonic: String,                    // as DecodedInstruction spells it
    pub operands_text: String,
    pub constructors: Vec<(ConstructorKey, usize)>,  // as the production decoder binds them
    pub address_bases: Vec<Option<Base>>,    // one per bound operand expression that reads the address
    pub read_end: usize,
}
impl ConstructorTracer {
    pub fn witness(&self, bytes: &[u8], address: u64) -> anyhow::Result<Witness>;
}
```

Bind with the production path (`select_primary_constructor` and `bind_instruction_fast`, default context, no kept binding), reads tracked: `root_bindings::bind_witnessed` does this. An expression is `Some(Instruction)` when it is `InstStart + E` or `E + InstStart`, `Some(Page)` when the address term is `InstStart & !0xfff`, with `E` free of `InstStart`, `InstNext` and `InstNext2`; any other use of them is `None`. Replaced wrappers are absent from `constructors`; that is intended. A constructor missing from `ConstructorIndex` is an error, not an omission.

- [ ] **Step 1: Write the failing test** `a_witness_agrees_with_the_decoder` over AArch64 words `8b0b0149 f9400149 14000001 90000009 d2800009` and RV64 words `00500513 0080006f 00008067`, at `0x1000`: `mnemonic` and `operands_text` equal `decode_instruction_with_context_override`'s; `length == 4`; `read_end == 4`; every entry of `constructors` is in `ConstructorTracer::trace`'s list; `address_bases` is `[Some(Instruction)]` for `14000001` and `0080006f`, `[Some(Page)]` for `90000009`, empty for `8b0b0149`.
- [ ] **Step 2: Run** `cargo nextest run -p fission-sleigh instruction_form`. Expected: does not compile.
- [ ] **Step 3: Implement** as above.
- [ ] **Step 4: Run again.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(sleigh): report one decode's text, tree and read end`

---

### Task 4: Templates and their interpreter

**Files:**
- Create: `crates/fission-sleigh/src/instruction_form/{mod.rs,template.rs}`
- Modify: `crates/fission-sleigh/src/lib.rs` (`pub mod instruction_form;`)
- Test: unit tests in `template.rs`

**Interfaces:**
- Consumes: `runtime::{Base, Operand, Alias}`.
- Produces:

```rust
pub struct BitRun { pub from: u8, pub to: u8, pub len: u8 }   // encoded-value bits -> word bits
pub struct Range { pub min: i64, pub max: i64, pub stride: u64 }

pub enum Field {
    Register { names: Cow<'static, [(&'static str, u32)]>, runs: Cow<'static, [BitRun]> },
    Integer { domain: Cow<'static, [Range]>, bias: i64, signed: bool, invert: bool,
              runs: Cow<'static, [BitRun]> },            // encodes value - bias
    Address { base: Base, domain: Cow<'static, [Range]>, runs: Cow<'static, [BitRun]> },
}                                                        // encodes target - base(address), signed
pub struct InstructionTemplate { pub word: u32, pub fields: Cow<'static, [Field]> }

pub enum TemplateError { OperandCount { expected: usize, got: usize }, Operand { index: usize } }
impl InstructionTemplate {
    pub fn encode(&self, operands: &[Operand], address: u64) -> Result<u32, TemplateError>;
}
```

`encode` checks the domain, places the bits, reads the value back from the placed bits (uncovered low bits are zero; high bits sign- or zero-extend), and refuses on any difference. Empty `runs` means the domain has one value and only that value is accepted. Address differences use wrapping arithmetic.

- [ ] **Step 1: Write the failing unit tests** on hand-made toy layouts: `register_names_go_to_their_bits`, `a_value_off_the_stride_is_refused`, `a_negative_value_round_trips_a_signed_field`, `a_biased_field_stores_the_difference`, `a_page_address_is_the_difference_of_pages`, `a_value_the_runs_cannot_hold_is_refused` (domain 0..=31, four bits, value 16 → `Operand { index: 0 }`), `a_wrong_operand_count_is_refused`.
- [ ] **Step 2: Run** `cargo nextest run -p fission-sleigh instruction_form`. Expected: does not compile.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run again.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(sleigh): place operands with an instruction template`

---

### Task 5: Forms and generation

**Files:**
- Create: `crates/fission-sleigh/src/instruction_form/generate.rs`; extend `mod.rs`
- Test: `tests/integration/instruction_form.rs`

**Interfaces:**
- Produces:

```rust
pub enum Domain {
    Registers(&'static [&'static str]),
    Integers(&'static [Range]),
    Address { base: Base, displacements: &'static [Range] },
}
pub struct Form {
    pub name: &'static str, pub mnemonic: &'static str, pub syntax: &'static str,
    pub domains: &'static [Domain], pub aliases: &'static [Alias<'static>],
}
impl Domain {
    pub fn count(&self) -> u64;
    pub fn operand(&self, index: u64, address: u64) -> Operand;
}
impl Form {
    pub fn count(&self) -> u64;                                   // product; 1 with no operand
    pub fn operands(&self, index: u64, address: u64) -> Vec<Operand>;  // last operand fastest
    pub fn request<'a>(&'a self, operands: &'a [Operand]) -> InstructionRequest<'a>;
}
pub enum GenerateError {
    Base(EncodeError),
    Value { operand: usize, value: Operand, error: EncodeError },
    Undecided,
    Interaction { operand: usize },
    Unexplained { operand: usize },
    Address { operand: usize },
}                                  // Display names the form
pub struct Generator { /* Encoder, ConstructorTracer */ }
impl Generator {
    pub fn new(frontend: &RuntimeSleighFrontend) -> anyhow::Result<Self>;
    pub fn derive(&self, form: &Form) -> Result<InstructionTemplate, GenerateError>;
}
```

`derive` runs at the fixed address `0x1000_0000`. Every search-encoder result it uses (base, sample or random tuple) must have an all-zero `unspecified` mask, else `Undecided`.
1. Base request: every operand at index `count / 3` of its domain (registers, numbers and displacements alike). The search encoder's word is the base word.
2. Vary one operand at a time: every register; every integer if the domain has at most 4096, else both ends, `end ∓ stride·2^k` for every k that stays inside, and 256 values from a fixed-seed generator. The operand's bits are the OR of `word ^ base`.
3. Two operands owning one bit is `Interaction`.
4. A register's number is its word's bits at the operand's runs, packed low first. An integer's runs come from finding, for every owned bit, the one value bit (of `value - bias`, `bias` 0 then 1, plain or inverted) that equals it in all samples; none, or two, is `Unexplained`. When the domain has a negative value (`signed`, and every address field), only value bits below the domain's two's-complement width are candidates, that is the smallest `n` with every `value - bias` in `-2^(n-1) .. 2^(n-1)`: the bits above are sign copies and would all match.
5. An address form requires the base word's `address_bases` to be exactly `[Some(declared base)]`; a form without one requires it empty. Otherwise `Address`.
6. `encode` must reproduce the search encoder's word on every sample and on 256 random full operand tuples, else `Unexplained` / `Interaction`.

- [ ] **Step 1: Write the failing tests** (forms declared in the test file): `derived_templates_match_the_search_encoder` for AArch64 shifted `add`, `ldr x,[x,#imm]`, `ubfx` (lsb domain `{0}`), `b`, `adrp`, and RV64 `addi` and `jal` with 256 random tuples each; `a_wrong_address_base_fails_generation` (`adrp` declared `Instruction` → `Address`); `a_value_that_reads_as_another_instruction_fails_generation` (`sbfx` widths 1..=63 → `Value { operand: 3, .. }`); `an_undecided_bit_fails_generation` (`ldar {}, [{}]` → `Undecided`).
- [ ] **Step 2: Run** `cargo nextest run -p fission-sleigh instruction_form`. Expected: does not compile.
- [ ] **Step 3: Implement.** If a test form cannot be derived by the rules above, stop and report the word and its text; do not add a rule kind.
- [ ] **Step 4: Run again.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(sleigh): derive instruction templates from SLEIGH`

---

### Task 6: Form lists and checked-in tables

**Files:**
- Create: `crates/fission-compiler/src/backend/native/declared/{mod,aarch64,riscv64}.rs`, `tables.rs`, `tables/{aarch64,riscv64}.rs`, `template_gates.rs`
- Create: `crates/fission-sleigh/src/instruction_form/source.rs`
- Modify: `crates/fission-sleigh/src/runtime/{frontend.rs,frontend_artifact.rs}`, `crates/fission-compiler/src/backend/native/mod.rs`
- Test: `crates/fission-sleigh/tests/integration/instruction_form.rs`; `template_gates.rs`

**Interfaces:**
- Produces:

```rust
// fission-sleigh
impl RuntimeSleighFrontend {
    /// Compiles the embedded spec afresh; refuses a spec root override.
    pub fn new_uncached(language_name: &str) -> anyhow::Result<Self>;
}
pub struct TableHeader { pub spec_digest: Cow<'static, str>, pub context: [u32; 16], pub context_known: [u32; 16] }
impl TableHeader { pub fn current(frontend: &RuntimeSleighFrontend) -> anyhow::Result<Self>; }
pub fn render_table(header: &TableHeader, templates: &[(&str, InstructionTemplate)]) -> String;

// fission-compiler, backend::native
pub(super) enum A64 { .. }        pub(super) const A64_FORMS: &[Form];   // index = id as usize
pub(super) enum Rv64 { .. }       pub(super) const RV64_FORMS: &[Form];
// tables.rs: `pub(super) mod aarch64 { include!("tables/aarch64.rs"); }`, same for riscv64
// each generated file, as `render_table` writes it:
#[cfg_attr(not(test), allow(dead_code))]     // only tests read the header
pub(in crate::backend::native) const HEADER: TableHeader;
pub(in crate::backend::native) const TEMPLATES: &[InstructionTemplate];
```

A `forms!` macro in `declared/mod.rs` defines an id enum and its `const` list from one token list, with `Form::name = stringify!(Variant)`, so they cannot drift. The override refusal is `fission_sleigh_specs::is_embedded_tree(&sleigh_specs_root())`; `new_uncached` uses `frontend_sources` and `compile_frontend_from_sources`, then the same `strip_compiler_only`, `precompute_walk_facts` and language-variant steps the cached path uses. `render_table` writes each inner array as its own `const` item and a `// <form name>` comment per template; `include!` keeps `rustfmt` off the files.

**The lists.** Register classes: `X` = x0–x30, xzr; `XSP` = x0–x30, sp; `W` = w0–w30, wzr; `R` = the 32 RV names as the tables print them. Aliases are those of Task 2.

AArch64 (57 forms; mnemonic and syntax are what `aarch64.rs` passes today):

| Forms | Domains |
|---|---|
| `MovHw0` | X; 0..=65535 |
| `MovHw1`, `MovHw2` | X; h·2^16 and h·2^32, h in 1..=65535 |
| `MovHw3` | X; h·2^48, h in 1..=65535, as `i64` (two ranges) |
| `MovkLsl16/32/48` | X; 0..=65535 |
| `AddShifted` | X, X, X |
| `SubShifted` | X, X without xzr, X |
| `AddSpBase`, `SubSpBase` | XSP, {sp}, X |
| `AddImm`, `SubImm` | XSP, XSP, 0..=4095 |
| `And Eor Lsl Lsr Asr Mul Sdiv Udiv` | X, X, X |
| `Orr` | X, X without xzr, X |
| `Msub` | X, X, X, X without xzr |
| `MovReg` | X, X |
| `Sxtb Sxth Sxtw` | X, W |
| `Sbfx` | X, X, {0}, 1..=63 without 8, 16, 32 |
| `Ubfx` | X, X, {0}, 1..=63 |
| `Cmp` | X without xzr, X |
| `CsetEq Ne Lt Cc Le Ls` | X |
| `LdrX LdrW Ldrb Ldrsb Ldrh Ldrsh Ldrsw StrX StrW Strb Strh` | rt (X or W as `aarch64.rs` uses), XSP |
| `LdrXImm`, `StrXImm` | X, XSP, 0..=32760 step 8 |
| `Adrp` | X; page displacement {0} |
| `B` | instruction displacement −2^27..=2^27−4 step 4 |
| `Bl` | instruction displacement {0} |
| `Cbz`, `Cbnz` | X; instruction displacement −2^20..=2^20−4 step 4 |
| `Blr` / `Brk` / `Ret` | X / 0..=65535 / none |

RV64 (38 forms):

| Forms | Domains |
|---|---|
| `Add Sub Sll Slt Sltu Xor Srl Sra Or And` | R, R, R |
| `Addi Addiw Andi Ori Xori Sltiu Jalr` | R, R, −2048..=2047 |
| `Slli Srli Srai` | R, R, 0..=63 |
| `Lb Lh Lw Ld Lbu Lhu Lwu Sb Sh Sw Sd` | R, −2048..=2047, R |
| `Lui` | R, 0..=0xFFFFF |
| `Auipc` | R, {0} |
| `Jal` | R; instruction displacement −2^20..=2^20−2 step 2 |
| `Beq Bne Bltu` | R, R; instruction displacement −4096..=4094 step 2 |
| `Ebreak` | none |

Every exclusion carries a comment quoting what the excluded word reads as. When generation or the proof rejects a value these tables allow: if the word reads as another mnemonic, narrow the declaration with that comment; if it reads as the same instruction, stop and report.

- [ ] **Step 1: Write the failing tests.** `fission-sleigh/tests/integration/instruction_form.rs`: `an_overridden_spec_root_is_refused` re-runs the test binary as a child with `FISSION_SLEIGH_SPEC_DIR` set to a temporary copy of the specs; the child calls `new_uncached` and gets an error naming the override. `template_gates.rs`: `the_tables_are_what_generation_produces` (`#[ignore = "regenerates both tables"]`; for each target derive every form from `new_uncached`, render, compare with the checked-in file; with `UPDATE_TEMPLATES=1` write it first; read `CARGO_MANIFEST_DIR` at run time as `forms.rs` does).
- [ ] **Step 2: Run** `cargo nextest run -p fission-compiler --run-ignored only the_tables_are`. Expected: does not compile.
- [ ] **Step 3: Implement** `new_uncached`, `source.rs`, the lists and `tables.rs`. The generator is a test of the crate that includes its output, so first write two stub table files by hand (zeroed `HEADER`, `TEMPLATES: &[]`). Until Task 8 uses them, `declared` and `tables` carry `#[cfg_attr(not(test), allow(dead_code))]`.
- [ ] **Step 4: Generate.**

Run: `UPDATE_TEMPLATES=1 cargo test --profile quick-release -p fission-compiler --lib the_tables_are -- --ignored`, then the same without `UPDATE_TEMPLATES`.
Expected: both PASS; `git diff` after the second run is empty; `cargo fmt --all --check` leaves the tables alone.

- [ ] **Step 5: Commit** `feat(compiler): generate the instruction tables`

---

### Task 7: Proof core, then time it on a runner

**Files:**
- Create: `crates/fission-sleigh/src/instruction_form/proof.rs`
- Modify: `crates/fission-compiler/src/backend/native/template_gates.rs`, `.config/nextest.toml`
- Test: `tests/integration/instruction_form.rs`, `template_gates.rs`

**Interfaces:**
- Consumes: `ConstructorTracer::witness`, `reads_as`, `Form`, `InstructionTemplate`.
- Produces:

```rust
pub struct Prover { /* ConstructorTracer, Encoder */ }
pub struct Regions { /* special registers, key -> constructors and address_bases */ }
pub enum Why {
    Template(TemplateError), Decode(String), Length(usize), ReadPastWord(usize),
    Text { mnemonic: String, operands_text: String }, Tree,
    Representative(Result<Vec<u8>, EncodeError>),
}
pub struct ProofFailure { pub form: &'static str, pub operands: Vec<Operand>, pub address: u64, pub why: Why }
impl Prover {
    pub fn new(frontend: &RuntimeSleighFrontend) -> anyhow::Result<Self>;
    pub fn regions(&self, form: &Form, template: &InstructionTemplate, address: u64) -> Result<Regions, ProofFailure>;
    pub fn check_word(&self, form: &Form, template: &InstructionTemplate, operands: &[Operand],
                      address: u64, regions: &mut Regions) -> Result<(), ProofFailure>;
    pub fn check_shard(&self, form: &Form, template: &InstructionTemplate, address: u64,
                       shard: u64, shards: u64) -> Result<u64, ProofFailure>;  // words checked
}
```

`check_word`: encode; witness the 4 bytes followed by 16 zeros; `length == 4`; `read_end <= 4`; `reads_as` is `Some`; the word's region has these constructors; in an address form `address_bases` is `[Some(declared base)]`, in any other it is empty.
`regions`: vary each register operand with the others at index `count / 3`; a register whose constructors differ from the most common ones at any position is special for every position. A word's key is, per operand, the register name if special (else "other"), or for a number 0, −1 or "other". The first word of a key is recorded only if the search encoder returns that same word, with no unspecified bit, for its request (`Representative` otherwise); later words must match it (`Tree`).
`check_shard` checks the indices `shard, shard + shards, …` below `form.count()`.

- [ ] **Step 1: Write the failing tests** (`instruction_form.rs`): `shards_cover_every_value_once` (RV64 `slli` restricted to two registers, 3 shards, counts sum to `form.count()`); `a_flipped_template_bit_fails`; `swapped_register_numbers_fail`; `an_undeclared_alias_fails` (derive `sub` with its `neg` alias, prove against the form with `neg` requiring `(1, "t0")` → `Why::Text`); `a_value_that_reads_as_another_instruction_fails_the_proof` (derive `cmp` without `xzr`, then add `xzr` to the derived template's and the form's first domain → `Text`); `a_duplicate_encoding_fails` (derive `MovHw1`, then widen both domains to h = 0 → `Representative`); `other_constructors_in_a_region_fail` (check a word of RV64 `add`, then a word of `sub` with the same `Regions` → `Tree`).
- [ ] **Step 2: Run** `cargo nextest run -p fission-sleigh instruction_form`. Expected: does not compile.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run again.** Expected: PASS.
- [ ] **Step 5: Add the shard harness** to `template_gates.rs`: a macro defining `proof_shard_00` … `proof_shard_31`, each `#[ignore = "exhaustive: runs in the template-proof job"]`, each checking shard N of 32 of every form of both targets at `0x1000_0ffc` and printing `shard NN: <words> words in <s> s`. In `.config/nextest.toml` add an override `package(fission-compiler) & test(proof_shard_)` with `slow-timeout = { period = "300s", terminate-after = 12 }`.
- [ ] **Step 6: Commit** `test(compiler): prove the instruction tables by shard`
- [ ] **Step 7: Time four concurrent shards on a runner. Ask the owner first.**

Run: `cargo xtask remote -- nextest run -p fission-compiler --cargo-profile quick-release --run-ignored only --success-output immediate --test-threads 4 -E 'test(proof_shard_00)|test(proof_shard_01)|test(proof_shard_02)|test(proof_shard_03)'`
Expected: four PASS lines with word counts and seconds. A failure is a real finding: handle it by Task 6's narrowing rule.

- [ ] **Step 8: Gate.** Whole proof on one 4-vCPU runner ≈ 8 × (slowest of the four). Divide by the matrix size, at most 4. If that exceeds 30 minutes, **stop and return to the owner** with the numbers. Otherwise record the chosen matrix size in the ledger.

---

### Task 8: Emit through templates

**Files:**
- Create: `crates/fission-compiler/src/backend/native/target.rs`
- Modify: `aarch64.rs`, `riscv64.rs`, `asm.rs`, `mod.rs`, `forms.rs` (constructors only)
- Delete: `sleigh.rs`
- Test: unit tests in `target.rs`, `aarch64.rs`; `tests/integration/boundary.rs`

**Interfaces:**
- Produces:

```rust
pub(super) struct Target { pub forms: &'static [Form], pub templates: &'static [InstructionTemplate] }
pub(super) const AARCH64: Target;   pub(super) const RISCV64: Target;
impl Target {
    pub(super) fn word(&self, form: usize, operands: &[Operand], address: u64) -> Result<u32, String>;
    pub(super) fn branch(&self, pending: &Pending, address: u64, target: u64) -> Result<u32, String>;
}
// asm.rs
pub(super) struct Pending { pub form: usize, pub operands: Vec<Operand> }
```

Error text stays ``"`{mnemonic} {syntax}` {operands:?} at {address:#x}: {why}"``. The backends choose the form: `AddSpBase`/`SubSpBase` when the first source is `sp`, the halfword form by shift, `[x]` against `[x, #imm]`, W against X.

- [ ] **Step 1: Write the failing tests.** `target.rs`: `a_value_that_does_not_fit_is_an_error_naming_the_instruction` (move it from `sleigh.rs`; assert the syntax, the operand and the address appear; `AddImm` 4096, `Addi` −2049); `sp_in_a_form_without_sp_is_an_error`; `a_branch_out_of_reach_is_an_error` (`Jal` target = address + 2^20). `boundary.rs`: `native_emission_loads_no_sleigh_spec` — re-run the test binary as a child with `FISSION_SLEIGH_CACHE_DIR` set to an empty temporary directory and `FISSION_SLEIGH_SPEC_DIR=/nonexistent`; the child emits an object for both targets; assert success and that the directory is still empty.
- [ ] **Step 2: Run** `cargo nextest run -p fission-compiler`. Expected: the new tests fail to compile; record that `native_emission_loads_no_sleigh_spec` also fails against the old backend (run it alone before the change).
- [ ] **Step 3: Implement** and delete `sleigh.rs`. Its undecided-bits test is covered by Task 5's `an_undecided_bit_fails_generation`.
- [ ] **Step 4: Verify bytes and behavior.**

Run: `cargo nextest run -p fission-compiler`
Expected: all pass, including `every_aarch64_form_is_encoded_as_recorded`, `every_riscv64_form_is_encoded_as_recorded`, `native_text_is_byte_identical_to_the_recorded_objects` and the execution tests; `git status` shows no fixture change. `rg '\bEncoder\b|\bsleigh::|mod sleigh' crates/fission-compiler/src/backend/native` finds nothing.

- [ ] **Step 5: Measure** with Task 1's two commands. Expected: warm AArch64 ≤ 23 µs, RV64 ≤ 60 µs; both cold starts below Task 1's. A miss is reported with numbers, not tuned away silently.
- [ ] **Step 6: Commit** `refactor(compiler): emit native code from templates`

---

### Task 9: The rest of the proof and the pull-request checks

**Files:**
- Modify: `crates/fission-sleigh/src/instruction_form/proof.rs`, `crates/fission-compiler/src/backend/native/template_gates.rs`

**Interfaces:**
- Produces:

```rust
pub const ADDRESSES: [u64; 8] = [0, 4, 0xffc, 0x1000, 1 << 31, 1 << 32, (1 << 63) - 0x1000, u64::MAX - 0xfff];
impl Prover {
    /// Every address form at every address of `ADDRESSES`; returns words checked.
    pub fn check_addresses(&self, form: &Form, template: &InstructionTemplate) -> Result<u64, ProofFailure>;
}
```

Displacements tried: each range's ends, 0, −stride and stride where the domain has them. At `(1 << 63) - 0x1000` a `Why::Decode` is accepted; a successful decode must still pass every check.

- [ ] **Step 1: Write the failing tests** in `template_gates.rs`:
  - `proof_shard_addresses` (ignored; matches the shard filter): `check_addresses` for every form.
  - `the_second_assembler_agrees` (ignored): `llvm-mc` from `FISSION_LLVM_MC`, else `PATH`, **failing** if absent. For every form, operand tuples with each operand at its ends, its base, 0 and −1, and 256 random ones; feed the witnessed text to one `llvm-mc -show-encoding` process per target (`-triple=aarch64`; `-triple=riscv64 -mattr=+m`), rewriting only the address operand of an address form from the absolute address to the offset from its base; every encoding equals the word.
  - `the_tables_match_their_declarations` (not ignored): header equals `TableHeader::current` (message names the digest); table and list have equal length; `check_word` with each operand at its ends, its base, 0 and −1 where the domain has them, and 64 random tuples per form.
- [ ] **Step 2: Run** `cargo nextest run -p fission-compiler template_gates` and `--run-ignored only the_second_assembler proof_shard_addresses`. Expected: does not compile.
- [ ] **Step 3: Implement.** A spelling `llvm-mc` rejects or encodes differently is examined and reported, never skipped.
- [ ] **Step 4: Run again.** Expected: PASS.
- [ ] **Step 5: See each gate fail.** One at a time, then revert: flip one bit of a `word` in a table (`the_tables_match_their_declarations` fails); change one alias requirement (fails with `Text`); change the header digest (fails naming it). Record the three messages in the commit body.
- [ ] **Step 6: Commit** `test(compiler): check the tables at the edges and with llvm-mc`

---

### Task 10: The CI job

**Files:**
- Modify: `scripts/ci/change_plan.py`, `scripts/ci/gate_registry.py`, `scripts/ci/test_change_plan.py`, `scripts/ci/test_gate_registry.py`, `.github/workflows/ci.yml`, `xtask/src/preflight.rs`, `docs/CI_RELEASE_GATES.md`

**Interfaces:**
- Produces: output `run_template_proof`, job `template-proof`.

`TEMPLATE_PROOF = ("crates/fission-sleigh/", "crates/fission-slacomp/", "crates/fission-compiler/src/backend/native/", ".github/actions/setup-decode-oracles/", ".config/nextest.toml", ".github/workflows/ci.yml")`. Fact `template_proof_match`; gate clauses as `run_decode_diff` has them. `ci.yml`: the output, the job, `ci-summary.needs`, one `require_if` line. `preflight.rs`: a `NOT_LOCAL` entry.

The job: `ubuntu-24.04`, `timeout-minutes: 60`, checkout and Rust setup copied from the decode-diff job with `save-if: false`, `setup-decode-oracles`, a matrix of the size Task 7 recorded (`--partition count:K/N`). Every test step is `cargo nextest run --locked --no-tests=fail -p fission-compiler --cargo-profile quick-release --run-ignored only`, the profile Task 7 timed (the default test profile has debug assertions), followed by: the table regeneration test (first partition only); `-E 'test(proof_shard_)' --test-threads 4`; the second-assembler test with `FISSION_LLVM_MC` from the action.

- [ ] **Step 1: Write the failing test** in `test_change_plan.py`: a path under `crates/fission-compiler/src/backend/native/` sets `run_template_proof`; `docs/README.md` does not.
- [ ] **Step 2: Run** `python3 scripts/ci/test_change_plan.py`. Expected: FAIL.
- [ ] **Step 3: Make the edits.**
- [ ] **Step 4: Verify.**

Run: `python3 scripts/ci/test_change_plan.py && python3 scripts/ci/test_gate_registry.py && python3 scripts/check/ci_hygiene.py && cargo nextest run -p xtask`
Expected: all pass. CI pins `llvm-mc` 18.1.3 and the spellings were checked with 22.1.8: the first CI run is the evidence for 18.1.3; if it rejects a spelling, report to the owner.

- [ ] **Step 5: Commit** `ci: prove the instruction tables when they can change`

---

### Task 11: Documents, sweeps, final check

**Files:**
- Modify: `crates/fission-sleigh/README.md`, `crates/fission-compiler/README.md`, `docs/proposals/2026-12-29-fission-compiler-comp08.md`

- [ ] **Step 1: Documents.** The sleigh README's "Encoding" section covers alias declarations and `instruction_form`; the compiler README replaces the `Encoder` description and gives the regeneration command; the proposal's status becomes "Implemented", with the measured before/after numbers and the proof time.
- [ ] **Step 2: Run** `cargo nextest run -p fission-sleigh -p fission-compiler -p fission-cli && cargo test --doc -p fission-sleigh -p fission-compiler && cargo xtask preflight --quiet`. Expected: pass, or a failure that also occurs on clean `main`, named.
- [ ] **Step 3: Repeat Task 2's encoder sweep.** Expected: no language worse than Task 2's "before".
- [ ] **Step 4: M2 sample sweep** before a pull request: the frozen `m2-go` sample set, before (merge base) and after, on a runner or VM, with `freshbench sweep diff`. Expected: no output change and no new failure.
- [ ] **Step 5: Commit** `docs: describe the instruction templates`
- [ ] **Step 6: Use superpowers:finishing-a-development-branch.** The pull request's `template-proof` job is the evidence that the whole proof passes; the design is not done before it is green.
