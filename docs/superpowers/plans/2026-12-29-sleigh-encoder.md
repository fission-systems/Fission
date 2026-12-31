# SLEIGH-derived Instruction Encoder Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn a mnemonic and operands into bytes from the compiled `.sla` data, and use that in the RV64I and AArch64 native backends.

**Architecture:** An encoder beside the decoder in `fission-sleigh` parses the request against constructor display pieces, writes pattern and operand bits, replays context as decoding does, and reads the result back through the decoder. The backends keep choosing instructions and drop their bit-packing.

**Tech Stack:** Rust 2024, `fission-sleigh`, `fission-compiler`. LLVM tools only as test oracles.

**Spec:** `docs/proposals/2026-12-29-fission-compiler-comp07.md`

## Global Constraints

- Zero new external dependencies. No new crate.
- No ISA name, instruction name or per-ISA branch inside the encoder.
- No bytes are returned that the decoder has not read back.
- Where the encoder cannot solve, it returns an error.
- Deterministic: candidates in (minimum length, constructor index) order; unconstrained bits are zero.
- `vendor/`, Ghidra and Rattle (`sjkim1127/rattle`, Apache-2.0) are design references only; nothing is copied.
- English in the repository. Branch from `main`; no push or PR without the owner.
- Each PR: `cargo fmt --all --check`, `cargo clippy -p <crate> --locked -- -D warnings -A clippy::style -A clippy::complexity`, the crate's tests, `cargo xtask preflight`, and the M2 sample sweep off the Mac.
- Shared Mac: check `scripts/agent/machine_status.sh` before a heavy build; do not start one above load 30.

## Review Focus

1. A value at the edge of a field (`addi` 2047 and 2048): accepted and rejected exactly, never truncated (Task 5).
2. A value that makes SLEIGH print a more specific form (`addi ..., 0` reads as `mv`, `ldr [sp, #0]` as `[sp]`): an error unless listed, never silent (Tasks 5, 6).
3. A register the position does not allow (`sp` in `sdiv`): an error, never another register with the same field value (Task 6).
4. A branch target that is misaligned or out of range: `NotRepresentable` (Task 5).
5. A target that wraps below address 0: encodes like any backward branch, no panic (Task 5).

## File Structure

`S = crates/fission-sleigh/src/runtime/spine/compiled_table`

| Path | Responsibility |
|---|---|
| `S/encode/mod.rs` | Public types, `Encoder`, candidate loop, read-back |
| `S/encode/bits.rs` | Byte buffer with fixed-bit mask; token fields and pattern blocks |
| `S/encode/solve.rs` | Inverting operand expressions |
| `S/encode/syntax.rs` | Request and decoded text as tokens |
| `S/encode/parse.rs` | Mnemonic index; request against display pieces to a constructor tree |
| `S/encode/assemble.rs` | Constructor tree to bytes; context replay; root recursion |
| `crates/fission-sleigh/tests/integration/encode.rs` | Exact-byte tests on RV64 and AArch64 |
| `crates/fission-sleigh/examples/encode_sweep.rs` | All-language round-trip report |
| `crates/fission-compiler/src/backend/native/sleigh.rs` | Backends' call into the encoder |

---

# PR 1: encoder core

### Task 1: Bit buffer and token fields

**Files:** Create `S/encode/mod.rs` (module declarations only for now), `S/encode/bits.rs`. Modify `S/mod.rs` (`pub(crate) mod encode;`).

**Produces:**
```rust
pub(super) struct Bits { /* bytes: Vec<u8>, fixed: Vec<u8> */ }
impl Bits {
    pub(super) fn require(&mut self, offset: usize, mask: u8, value: u8) -> bool; // false on conflict
    pub(super) fn require_block(&mut self, base: usize, block: &CompiledPatternBlock) -> bool;
    pub(super) fn is_fixed(&self, offset: usize, mask: u8) -> bool;
    pub(super) fn get(&self, offset: usize) -> u8;
    pub(super) fn bytes(&self, len: usize) -> Vec<u8>;
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Field { pub big_endian: bool, pub signed: bool, pub bit_start: u32, pub bit_end: u32, pub byte_start: u32, pub byte_end: u32, pub shift: i32 }
impl Field {
    pub(super) fn width(&self) -> u32;                              // bit_end - bit_start + 1
    pub(super) fn position(&self, bit: u32) -> Option<(usize, u8)>; // (byte after base, mask)
    pub(super) fn write(&self, bits: &mut Bits, base: usize, raw: u64) -> bool;
    pub(super) fn read(&self, bits: &Bits, base: usize) -> i64;     // as read_sla_token_field_at
    pub(super) fn raw_of(&self, value: i64) -> Option<u64>;         // None outside the field's range
}
```

Bit `i` of a field is bit `shift + i` of the integer assembled from `byte_start..=byte_end`: little-endian, byte `byte_start + b/8`; big-endian, byte `byte_end - b/8`; mask `1 << (b % 8)`. A pattern block's word `w`, byte `j` sits at `block.offset + 4w + j` with mask `mask_words[w] >> (24 - 8j)`, for `nonzero_size` bytes.

- [ ] **Step 1: Write the failing tests** (`#[cfg(test)] mod tests` in `bits.rs`)

```rust
fn le(byte_start: u32, byte_end: u32, shift: i32, width: u32, signed: bool) -> Field {
    Field { big_endian: false, signed, bit_start: 0, bit_end: width - 1, byte_start, byte_end, shift }
}

#[test]
fn a_field_writes_its_bits_and_reads_them_back() {
    let funct3 = le(1, 1, 4, 3, false);
    let mut bits = Bits::default();
    assert!(funct3.write(&mut bits, 0, 0b101));
    assert_eq!(bits.bytes(4), [0, 0b0101_0000, 0, 0]);
    assert_eq!(funct3.read(&bits, 0), 5);

    let imm12 = le(2, 3, 4, 12, true);
    let mut bits = Bits::default();
    assert!(imm12.write(&mut bits, 0, imm12.raw_of(-2047).unwrap()));
    assert_eq!(bits.bytes(4), [0, 0, 0x10, 0x80]);
    assert_eq!(imm12.read(&bits, 0), -2047);
    assert_eq!(imm12.raw_of(2047), Some(2047));
    assert_eq!(imm12.raw_of(2048), None);
    assert_eq!(imm12.raw_of(-2049), None);
}

#[test]
fn conflicting_requirements_are_reported() {
    let mut bits = Bits::default();
    assert!(bits.require(0, 0x0f, 0x03));
    assert!(bits.require(0, 0xf0, 0xb0));
    assert!(!bits.require(0, 0x01, 0x00));
    assert_eq!(bits.bytes(1), [0xb3]);
}

#[test]
fn a_big_endian_field_starts_at_the_last_byte() {
    let field = Field { big_endian: true, ..le(0, 1, 0, 9, false) };
    assert_eq!(field.position(0), Some((1, 0x01)));
    assert_eq!(field.position(8), Some((0, 0x01)));
}
```

- [ ] **Step 2:** `cargo nextest run -p fission-sleigh encode::bits` — FAIL (types missing).
- [ ] **Step 3:** Implement. A negative `shift` that moves a bit below 0 makes `position` return `None`.
- [ ] **Step 4:** Same command — PASS.
- [ ] **Step 5:** Commit `feat(sleigh): add the encoder's bit buffer and token fields`.

### Task 2: Inverting operand expressions

**Files:** Create `S/encode/solve.rs`. Modify `S/walker/checks.rs` (raise `checked_pattern_*`, `wrapping_pattern_mul` and `pattern_context_bits_i64` to `pub(in crate::runtime::spine::compiled_table)`; `pattern_shift_amount` is used through the shift helpers).

**Consumes:** `Bits`, `Field`.

**Produces:**
```rust
pub(super) struct Env<'a> { pub inst_start: i64, pub inst_next: i64, pub context: ContextWords, pub operand: &'a dyn Fn(usize) -> Option<&'a CompiledPatternExpression> }
pub(super) enum SolveError { NotRepresentable, Unsupported(&'static str) }
/// Value of `expr` with unfixed token bits read as zero, using the decoder's arithmetic.
pub(super) fn evaluate(expr: &CompiledPatternExpression, base: usize, bits: &Bits, env: &Env) -> Option<i64>;
/// Fix token bits so that `expr == target`.
pub(super) fn solve(expr: &CompiledPatternExpression, target: i64, base: usize, bits: &mut Bits, env: &Env) -> Result<(), SolveError>;
```

`solve` tries, in order, and always finishes with `evaluate(..) == target`, else `NotRepresentable`:
1. No unfixed token bit left: compare.
2. Layout form, "constant + sum of fields at disjoint shifts" (through `Add`, `Or`, `LeftShift` by a constant, `Mul` by a power of two): distribute `target - constant` over the fields; only the highest field carries the sign.
3. One side constant: invert `Add`, `Sub`, `Xor`, `Not`, `Negate`, `LeftShift` (low bits of the target must be zero), `Mul` (must divide exactly).
4. At most 16 unfixed bits in the expression: enumerate, take the smallest assignment.
5. Otherwise `Unsupported`.

- [ ] **Step 1: Write the failing tests.** Build expressions by hand with helpers `tf(byte_start, byte_end, shift, width, signed)` (a little-endian `TokenField`), `c`, `add`, `or`, `shl`, `mul`, and `env(inst_start)` (`inst_next = inst_start + 4`, zero context, no operands).

```rust
// RISC-V S immediate: (imm[31:25] << 5) | imm[11:7]
fn imm_s() -> E { or(shl(tf(3, 3, 1, 7, true), c(5)), tf(0, 1, 7, 5, false)) }
// RISC-V B immediate: inst_start + ((s31 << 12) | (b30_25 << 5) | (b11_8 << 1) | (b7 << 11))
fn imm_sb() -> E {
    add(E::InstStart, or(or(or(shl(tf(3, 3, 7, 1, true), c(12)), shl(tf(3, 3, 1, 6, false), c(5))),
        shl(tf(1, 1, 0, 4, false), c(1))), shl(tf(0, 0, 7, 1, false), c(11))))
}

#[test]
fn a_split_immediate_is_distributed_over_its_fields() {
    let mut bits = Bits::default();
    solve(&imm_s(), -4, 0, &mut bits, &env(0)).unwrap();
    assert_eq!(evaluate(&imm_s(), 0, &bits, &env(0)), Some(-4));
    assert_eq!(bits.bytes(4), [0x00, 0x0e, 0x00, 0xfe]);
}

#[test]
fn a_pc_relative_target_is_solved_and_bounded() {
    let env = env(0x1000);
    for target in [0x0ffc, 0x1ffe, 0x0000] {
        let mut bits = Bits::default();
        solve(&imm_sb(), target, 0, &mut bits, &env).unwrap();
        assert_eq!(evaluate(&imm_sb(), 0, &bits, &env), Some(target));
    }
    for target in [0x1001, 0x2000, -2] {
        assert_eq!(solve(&imm_sb(), target, 0, &mut Bits::default(), &env), Err(SolveError::NotRepresentable));
    }
}

#[test]
fn an_expression_with_no_inverse_is_enumerated_when_small() {
    // imm8 * imm8 has no operator inverse.
    let expr = mul(tf(0, 0, 0, 8, false), tf(0, 0, 0, 8, false));
    let mut bits = Bits::default();
    solve(&expr, 49, 0, &mut bits, &env(0)).unwrap();
    assert_eq!(bits.bytes(1), [7]);
    assert_eq!(solve(&expr, 50, 0, &mut Bits::default(), &env(0)), Err(SolveError::NotRepresentable));
}
```

- [ ] **Step 2:** `cargo nextest run -p fission-sleigh encode::solve` — FAIL.
- [ ] **Step 3:** Implement. `OperandValue { index }` is replaced by the expression `env.operand(index)` returns.
- [ ] **Step 4:** PASS. **Step 5:** Commit `feat(sleigh): solve operand expressions for the encoder`.

### Task 3: Request and decoded text as tokens

**Files:** Create `S/encode/syntax.rs`. Modify `S/encode/mod.rs` (public `Operand`, `InstructionRequest`).

**Produces:**
```rust
pub enum Operand { Register(String), Immediate(i64), Address(u64) }
pub struct InstructionRequest<'a> { pub mnemonic: &'a str, pub syntax: &'a str, pub operands: &'a [Operand], pub accept_aliases: &'a [&'a str] }

pub(super) struct Tokens<'a> { /* non-space chars and holes; one boundary after the mnemonic when syntax is not empty */ }
impl<'a> Tokens<'a> {
    pub(super) fn new(mnemonic: &str, syntax: &str, operands: &'a [Operand]) -> Option<Tokens<'a>>; // None: `{}` count differs
    pub(super) fn literal(&self, pos: usize, text: &str) -> Option<usize>;  // ignores spaces, '^' and ASCII case
    pub(super) fn boundary(&self, pos: usize) -> Option<usize>;
    pub(super) fn register(&self, pos: usize, name: &str) -> Option<usize>; // a Register hole, or the name written out
    pub(super) fn number(&self, pos: usize) -> Option<(usize, i128)>;       // a numeric hole, or 0x.., -0x.., decimal
    pub(super) fn len(&self) -> usize;
    pub(super) fn matches(&self, mnemonic: &str, operands_text: &str) -> bool; // numbers equal modulo 2^64
}
```

Writing a register or number out is what lets the sweep pass the decoder's own `operands_text` as `syntax`. It reads only that format, not assembly in general. A written-out name matches only where the next character cannot continue a name (so `x1` does not match the start of `x10`).

- [ ] **Step 1: Failing tests**

```rust
#[test]
fn holes_and_written_operands_read_the_same() {
    let ops = [Operand::Register("t0".into()), Operand::Immediate(-16), Operand::Register("sp".into())];
    let holes = Tokens::new("ld", "{}, {}({})", &ops).unwrap();
    assert!(holes.matches("ld", "t0,-0x10(sp)"));
    assert!(!holes.matches("ld", "t0,0x10(sp)"));
    assert!(!holes.matches("lw", "t0,-0x10(sp)"));
    assert!(Tokens::new("ld", "t0, -16(sp)", &[]).unwrap().matches("ld", "t0,-0x10(sp)"));
    assert!(Tokens::new("ld", "{}", &[]).is_none());
}

#[test]
fn a_short_register_name_does_not_match_a_longer_one() {
    let tokens = Tokens::new("ret", "x10", &[]).unwrap();
    let start = tokens.boundary(3).unwrap();
    assert_eq!(tokens.register(start, "x1"), None);
    assert!(tokens.register(start, "x10").is_some());
}

#[test]
fn an_unsigned_print_of_a_negative_number_is_the_same_number() {
    let ops = [Operand::Immediate(-8)];
    assert!(Tokens::new("x", "{}", &ops).unwrap().matches("x", "0xfffffffffffffff8"));
}
```

- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** `cargo nextest run -p fission-sleigh encode::syntax` — PASS. **Step 5:** Commit `feat(sleigh): tokenize encoder requests`.

### Task 4: Decode with the constructors forced

**Files:** Modify `S/context.rs` (field `forced: Option<&'a ForcedChoices>`, `None` in `parse`), `S/walker/subtable.rs` (use the forced choice in place of `select_constructor_in_with_mode`), `S/mod.rs` (`decode_forced`).

**Produces:**
```rust
pub(super) struct ForcedChoice { pub index: usize, pub pattern: Arc<CompiledDisjointPattern> }
pub(super) type ForcedChoices = BTreeMap<(String, usize), ForcedChoice>; // (table, instruction offset)
pub(super) fn decode_forced(compiled: &CompiledFrontend, bytes: &[u8], address: u64, root: &ForcedChoice, forced: &ForcedChoices) -> Result<DecodedInstruction>;
```

`decode_forced` uses the default context and `bind_instruction` directly, not the root bind cache. A `(table, offset)` not in `forced` is selected normally.

- [ ] **Step 1: Failing test** (in `S/tests.rs`): decode `[0x93, 0x02, 0x03, 0x00]` with `RISCV:LE:64:default`; the normal decode gives mnemonic `mv`; `decode_forced` with the root `addi` constructor (found by scanning `subtables["instruction"]` for display starting `addi ` whose first leaf pattern accepts the bytes) gives mnemonic `addi` and operand text `t0,t1,0x0`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement.
- [ ] **Step 4:** `cargo nextest run -p fission-sleigh decode_forced` and `cargo nextest run -p fission-sleigh` — PASS.
- [ ] **Step 5:** Commit `feat(sleigh): decode with chosen constructors`.

### Task 5: Encode (fixed-width, no recursion)

**Files:** Create `S/encode/parse.rs`, `S/encode/assemble.rs`, `crates/fission-sleigh/tests/integration/encode.rs`. Modify `S/encode/mod.rs`, `crates/fission-sleigh/src/runtime/mod.rs` (`pub use`), `tests/integration/main.rs` (`mod encode;`).

**Consumes:** Tasks 1–4, `compiled_table::leaf_patterns`, `ConstructorTracer::trace`, `RuntimeSleighFrontend::decode_single_no_pcode`.

**Produces:**
```rust
pub struct Encoded { pub bytes: Vec<u8>, pub decoded: DecodedInstruction }
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodeError { UnknownMnemonic(String), NoMatchingSyntax, NotRepresentable { operand: usize }, Shadowed { decoded_as: String }, Unsupported(String) }
pub struct Encoder { /* frontend clone, tracer, index */ }
impl Encoder {
    pub fn new(frontend: &RuntimeSleighFrontend) -> anyhow::Result<Self>;
    pub fn encode(&self, request: &InstructionRequest<'_>, address: u64) -> Result<Encoded, EncodeError>;
}
// parse.rs
pub(super) struct Node { pub key: ConstructorKey, pub goals: Vec<Goal> }
pub(super) enum Goal { Unprinted, Selector(Vec<usize>), Name(String), Value(i64), Table(Box<Node>) }
```

`parse` indexes root constructors by the literal mnemonic pieces (those with an operand in the mnemonic are tried for every request), walks display pieces with backtracking, follows `flowthru_operand_index`, and recurses into subtables to depth 8. `assemble` follows `decode_steps` for operand offsets (`offsetbase < 0`: constructor start, else end of that operand, plus `reloffset`), tries each leaf pattern, then replays context changes in decode order over the final bytes and checks each context pattern. `inst_next` is solved with the minimum length first and redone if the length grows.

Read-back, per the spec: `decode_forced` must give text that `Tokens::matches`; then the normal decode of the same bytes (zero-padded by 16 for the window) must have the same length and select the same constructors, or have a mnemonic in `accept_aliases`. A value of the wrong size in any field reports `NotRepresentable` with the operand's index in `request.operands`; report that error over `NoMatchingSyntax` when both occurred.

- [ ] **Step 1: Failing tests** (`tests/integration/encode.rs`)

```rust
fn reg(name: &str) -> Operand { Operand::Register(name.into()) }
fn imm(value: i64) -> Operand { Operand::Immediate(value) }
fn at(target: u64) -> Operand { Operand::Address(target) }

fn riscv() -> Encoder {
    Encoder::new(&RuntimeSleighFrontend::new_for_language("RISCV:LE:64:default").unwrap()).unwrap()
}

#[track_caller]
fn check(encoder: &Encoder, mnemonic: &str, syntax: &str, operands: &[Operand], bytes: [u8; 4]) {
    let request = InstructionRequest { mnemonic, syntax, operands, accept_aliases: &[] };
    let got = encoder.encode(&request, 0x1000).map(|e| e.bytes);
    assert_eq!(got, Ok(bytes.to_vec()), "{mnemonic} {syntax}");
}

// Expected bytes are llvm-mc's.
#[test]
fn riscv_instructions_match_llvm() {
    let e = riscv();
    check(&e, "add", "{}, {}, {}", &[reg("t0"), reg("t1"), reg("t2")], [0xb3, 0x02, 0x73, 0x00]);
    check(&e, "addi", "{}, {}, {}", &[reg("sp"), reg("sp"), imm(-16)], [0x13, 0x01, 0x01, 0xff]);
    check(&e, "ld", "{}, {}({})", &[reg("t0"), imm(16), reg("sp")], [0x83, 0x32, 0x01, 0x01]);
    check(&e, "sd", "{}, {}({})", &[reg("ra"), imm(8), reg("sp")], [0x23, 0x34, 0x11, 0x00]);
    check(&e, "slli", "{}, {}, {}", &[reg("t0"), reg("t0"), imm(12)], [0x93, 0x92, 0xc2, 0x00]);
    check(&e, "addiw", "{}, {}, {}", &[reg("t0"), reg("t0"), imm(-1)], [0x9b, 0x82, 0xf2, 0xff]);
    check(&e, "lui", "{}, {}", &[reg("t0"), imm(0x12000)], [0xb7, 0x22, 0x01, 0x00]);
    check(&e, "beq", "{}, {}, {}", &[reg("t0"), reg("t1"), at(0x1010)], [0x63, 0x88, 0x62, 0x00]);
    check(&e, "jal", "{}, {}", &[reg("ra"), at(0x0ff8)], [0xef, 0xf0, 0x9f, 0xff]);
    check(&e, "ebreak", "", &[], [0x73, 0x00, 0x10, 0x00]);
}

#[test]
fn values_outside_a_field_are_refused_at_its_edge() {
    let e = riscv();
    let run = |mnemonic, syntax, operands: &[Operand]| {
        e.encode(&InstructionRequest { mnemonic, syntax, operands, accept_aliases: &[] }, 0x1000)
    };
    let addi = |value| run("addi", "{}, {}, {}", &[reg("t0"), reg("t1"), imm(value)]);
    assert!(addi(2047).is_ok() && addi(-2048).is_ok());
    assert_eq!(addi(2048).unwrap_err(), EncodeError::NotRepresentable { operand: 2 });
    assert_eq!(addi(-2049).unwrap_err(), EncodeError::NotRepresentable { operand: 2 });
    for target in [0x1011, 0x2000] {
        assert_eq!(run("beq", "{}, {}, {}", &[reg("t0"), reg("t1"), at(target)]).unwrap_err(),
            EncodeError::NotRepresentable { operand: 2 });
    }
    assert_eq!(run("frob", "", &[]).unwrap_err(), EncodeError::UnknownMnemonic("frob".into()));
    assert_eq!(run("add", "{}, {}, {}", &[reg("t0"), reg("t1"), reg("q7")]).unwrap_err(), EncodeError::NoMatchingSyntax);
}

#[test]
fn a_branch_that_wraps_below_zero_encodes() {
    let request = InstructionRequest { mnemonic: "jal", syntax: "{}, {}",
        operands: &[reg("ra"), at(0u64.wrapping_sub(8))], accept_aliases: &[] };
    assert_eq!(riscv().encode(&request, 0).map(|e| e.bytes), Ok(vec![0xef, 0xf0, 0x9f, 0xff]));
}

#[test]
fn a_more_specific_reading_is_an_error_unless_listed() {
    let e = riscv();
    let operands = [reg("t0"), reg("t1"), imm(0)];
    let mut request = InstructionRequest { mnemonic: "addi", syntax: "{}, {}, {}", operands: &operands, accept_aliases: &[] };
    assert_eq!(e.encode(&request, 0).unwrap_err(), EncodeError::Shadowed { decoded_as: "mv".into() });
    request.accept_aliases = &["mv"];
    let encoded = e.encode(&request, 0).unwrap();
    assert_eq!((encoded.bytes, encoded.decoded.mnemonic.as_str()), (vec![0x93, 0x02, 0x03, 0x00], "mv"));
}
```

- [ ] **Step 2:** `cargo nextest run -p fission-sleigh encode` — FAIL.
- [ ] **Step 3:** Implement `parse.rs`, `assemble.rs`, `Encoder`.
- [ ] **Step 4:** PASS. **Step 5:** Commit `feat(sleigh): encode instructions from SLEIGH constructors`.

### Task 6: Root recursion (AArch64)

**Files:** Modify `S/encode/{parse,assemble}.rs`, `tests/integration/encode.rs`.

A root constructor whose decode steps are `DescendSubtable { replace_current: true }` is a wrapper, not a candidate. An inner constructor is tried bare, then under each wrapper whose pattern accepts the default context: apply the wrapper's pattern bits, write the inner tree, replay the wrapper's context changes on the final bytes, check the inner context patterns. A wrapper whose child does not start at the wrapper's own offset is `Unsupported`. `decode_forced` receives the wrapper as `root` and the inner constructor at `("instruction", 0)`.

- [ ] **Step 1: Failing tests**, with `fn aarch64()` for `AARCH64:LE:64:v8A`:

```rust
#[test]
fn aarch64_instructions_match_llvm() {
    let e = aarch64();
    check(&e, "add", "{}, {}, {}", &[reg("x9"), reg("x10"), reg("x11")], [0x49, 0x01, 0x0b, 0x8b]);
    check(&e, "add", "{}, {}, #{}", &[reg("sp"), reg("sp"), imm(16)], [0xff, 0x43, 0x00, 0x91]);
    check(&e, "ldr", "{}, [{}, #{}]", &[reg("x9"), reg("sp"), imm(16)], [0xe9, 0x0b, 0x40, 0xf9]);
    check(&e, "str", "{}, [{}, #{}]", &[reg("x30"), reg("sp"), imm(8)], [0xfe, 0x07, 0x00, 0xf9]);
    check(&e, "mov", "{}, #{}", &[reg("x9"), imm(0x1234)], [0x89, 0x46, 0x82, 0xd2]);
    check(&e, "movk", "{}, #{}, LSL #16", &[reg("x9"), imm(0x5678)], [0x09, 0xcf, 0xaa, 0xf2]);
    check(&e, "b", "{}", &[at(0x1010)], [0x04, 0x00, 0x00, 0x14]);
    check(&e, "bl", "{}", &[at(0x0ff8)], [0xfe, 0xff, 0xff, 0x97]);
    check(&e, "cbz", "{}, {}", &[reg("x9"), at(0x1010)], [0x89, 0x00, 0x00, 0xb4]);
    check(&e, "brk", "#{}", &[imm(1)], [0x20, 0x00, 0x20, 0xd4]);
    check(&e, "ret", "", &[], [0xc0, 0x03, 0x5f, 0xd6]);
    check(&e, "cset", "{}, eq", &[reg("x9")], [0xe9, 0x17, 0x9f, 0x9a]);
    check(&e, "sdiv", "{}, {}, {}", &[reg("x9"), reg("x10"), reg("x11")], [0x49, 0x0d, 0xcb, 0x9a]);
}

#[test]
fn aarch64_forms_that_cannot_be_encoded_are_errors() {
    let e = aarch64();
    let sp_in_sdiv = [reg("x9"), reg("sp"), reg("x11")];
    let request = InstructionRequest { mnemonic: "sdiv", syntax: "{}, {}, {}", operands: &sp_in_sdiv, accept_aliases: &[] };
    assert_eq!(e.encode(&request, 0).unwrap_err(), EncodeError::NoMatchingSyntax);

    let zero = [reg("x9"), reg("sp"), imm(0)];
    let mut request = InstructionRequest { mnemonic: "ldr", syntax: "{}, [{}, #{}]", operands: &zero, accept_aliases: &[] };
    assert!(matches!(e.encode(&request, 0), Err(EncodeError::Shadowed { .. })));
    request.accept_aliases = &["ldr"];
    assert_eq!(e.encode(&request, 0).map(|x| x.bytes), Ok(vec![0xe9, 0x03, 0x40, 0xf9]));
}
```

- [ ] **Step 2:** FAIL. **Step 3:** Implement. Where a spec prints a form differently from the test's `syntax`, check the constructor's display line before changing the test; the bytes never change.
- [ ] **Step 4:** `cargo nextest run -p fission-sleigh encode` — PASS. **Step 5:** Commit `feat(sleigh): encode through root recursion`.

### Task 7: All-language sweep

**Files:** Create `crates/fission-sleigh/examples/encode_sweep.rs`. Modify the spec (one sentence under "Interface": an operand may also be written out in `syntax`, which the sweep relies on) and `crates/fission-sleigh/README.md`.

For each language named on the command line (default: every `runtime_entry_specs()` entry): `DirectedSearch::new(&frontend, 0x1000, 32, 1)`, `search(&mut |_| Vec::new(), 64, 2)`, and for each root constructor's found bytes, decode, encode `(mnemonic, operands_text, [], [])` at the same address. Count `ok` and each `EncodeError` variant; print one TSV line per language `language total ok unknown_mnemonic no_syntax not_representable shadowed unsupported`. A language that fails to load prints `language ERROR <message>`; a panic in one language is caught and reported.

- [ ] **Step 1:** Write the example.
- [ ] **Step 2:** `cargo run -p fission-sleigh --profile quick-release --example encode_sweep -- RISCV:LE:64:default AARCH64:LE:64:v8A` — two lines, no panic. Record both in the PR.
- [ ] **Step 3:** Run for all languages off the Mac (`cargo xtask remote` or the VM). Put the table in the PR; no threshold.
- [ ] **Step 4:** Commit `feat(sleigh): report encoder coverage for every language`.

---

# PR 2: RV64I backend

### Task 8: Record today's bytes

**Files:** Create `crates/fission-compiler/tests/integration/golden.rs`, `crates/fission-compiler/fixtures/native_text_{riscv64,aarch64}.hex`; modify `tests/integration/main.rs`.

- [ ] **Step 1:** Test `native_text_is_byte_identical_to_the_recorded_objects`: for each `Isa`, compare `Image::text_of_object(&object(source, isa))` as hex with the fixture, for `CONTROL_CORPUS` and the large-frame source in `native.rs` (move it to `tests/common`). `UPDATE_GOLDEN=1` writes the fixtures.
- [ ] **Step 2:** `UPDATE_GOLDEN=1 cargo nextest run -p fission-compiler native_text`, then without it — PASS.
- [ ] **Step 3:** Commit `test(compiler): record the native backends' bytes`.

### Task 9: RV64I through the encoder

**Files:** Create `backend/native/sleigh.rs`; modify `backend/native/{asm,riscv64,lower,mod}.rs`, `crates/fission-compiler/Cargo.toml` (`fission-sleigh` to `[dependencies]`), crate `README.md`, `Cargo.lock`, `formal/registry/review.json` (`source_sha256`).

**Produces:**
```rust
pub(super) struct Sleigh { encoder: Encoder }
impl Sleigh {
    pub(super) fn new(language: &str) -> Result<Self, String>;
    pub(super) fn word(&self, mnemonic: &str, syntax: &str, operands: &[Operand], address: u64, aliases: &[&str]) -> Result<u32, String>;
}
```

`CodeBuffer::emit_branch` records the request with its label and emits a zero word; `resolve` encodes each with `Operand::Address(label offset)`. `Assembler::finish` becomes `fn finish(self) -> Result<CodeBuffer, String>`; the first encoding error is kept in the buffer and returned there, and `lower::assemble` reports it as `NATIVE_ENCODING`. A call with a relocation encodes displacement zero. Each instruction's accepted aliases are a `const` beside its name (`addi`: `["mv", "li", "nop"]`, `jalr`: `["ret", "jr"]`, `jal`: `["j"]`).

- [ ] **Step 1:** Make the changes. Delete `r_type`, `i_type`, `s_type`, `b_type`, `j_offset` and the opcode constants.
- [ ] **Step 2:** `cargo nextest run -p fission-compiler` — golden and execution tests PASS unchanged. A golden mismatch is an encoder or table bug; never update the fixture here.
- [ ] **Step 3:** Commit `refactor(compiler): encode RV64I through SLEIGH`.

### Task 10: LLVM differential

**Files:** Modify `tests/integration/native.rs`.

- [ ] **Step 1:** Test `llvm_objdump_reads_every_emitted_instruction`: run `llvm-objdump -d -M no-aliases` (option only for RISC-V) on both ISAs' objects for `CONTROL_CORPUS`; assert no `<unknown>` and that the mnemonic at every address equals Fission's decode after mapping Fission aliases through the backend's alias table. Skip with a message when the tool is missing, as `find_lld` does.
- [ ] **Step 2:** PASS locally with `/opt/homebrew/opt/llvm/bin/llvm-objdump`. **Step 3:** Commit `test(compiler): check emitted instructions with llvm-objdump`.

# PR 3: AArch64 backend

### Task 11: AArch64 through the encoder

**Files:** Modify `backend/native/aarch64.rs`, `asm.rs` if a signature needs it.

- [ ] **Step 1:** Replace every word built by hand with `Sleigh::word`; delete the opcode constants and `three`. The spec prints `movz` as `mov` with the shifted value, `movk` with a written `LSL #n`, `cmp` as `subs` or `cmp` as its display says, and `[reg]` for offset zero (list `ldr`/`str` as their own alias).
- [ ] **Step 2:** `cargo nextest run -p fission-compiler` — golden, execution and `llvm-objdump` tests PASS unchanged.
- [ ] **Step 3:** `cargo bench --profile quick-release -p fission-compiler --bench throughput` before and after (same load), report both.
- [ ] **Step 4:** Commit `refactor(compiler): encode AArch64 through SLEIGH`.
