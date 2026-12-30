# Fission Compiler — COMP-07 SLEIGH-derived Instruction Encoder

**Status:** Implemented, 2026-12-30. Amendment 1 of
[COMP-08](2026-12-29-fission-compiler-comp08.md) replaces the read-back and
alias rules below: an alias is declared with its operand syntax, and bytes that
print the request through other constructors are accepted when no others are
found. The current contract is in the
[`fission-sleigh` README](https://github.com/fission-systems/Fission/blob/main/crates/fission-sleigh/README.md).
**Related:** [COMP-00](2026-12-27-fission-compiler-comp00.md) (names SLEIGH-guided selection as later work), [COMP-06](2026-12-27-fission-compiler-comp06.md) (hand-written RV64I / AArch64 encoders), ADR 0009 (ISA-agnostic rules), ADR 0029 (crate layout)

## Intent

Fission's compiler should generate machine code for the many architectures
Fission already has SLEIGH specs for, without a hand-written encoder per ISA.
The specs the decompiler reads are used in the opposite direction.

The whole backend is four pieces, designed and built one at a time:

1. **Instruction encoder** (this document): instruction and operands to bytes.
2. Instruction selection: P-code to instructions, derived from constructor semantics.
3. Register allocation.
4. Object files and relocations beyond the two existing targets.

LLVM is the reference for the shape of the pipeline (GlobalISel: translate,
legalize, select, allocate, encode) and `llvm-objdump` is an independent check
of the bytes. LLVM is not linked.

## Goals

- An encoder in `fission-sleigh` that turns a mnemonic and operands into bytes
  using only the compiled `.sla` data.
- The RV64I and AArch64 native backends of `fission-compiler` use it instead of
  their hand bit-packing, producing byte-identical objects.
- A measured, per-language report of how far the encoder works across every
  language the repository compiles.

## Non-goals

- Deriving which instructions implement a P-code op. Each backend keeps naming
  its instructions by hand in this stage.
- Register allocation, optimization, new object formats or relocation types.
- Parsing assembly text.
- A compiler backend for a new ISA.
- Instruction prefixes that consume bytes of their own (as on x86). These return
  `Unsupported`. Recursion into the root table that consumes no bytes is in
  scope (see below).

## Anti-goals

The work has failed, even if tests pass, when:

- the encoder contains an ISA name, an instruction name or a per-ISA branch;
- it can return bytes it has not read back through the decoder;
- it guesses where it cannot solve, instead of returning an error.

## Constraints

- Zero new external dependencies. `fission-compiler` gains a production
  dependency on `fission-sleigh` (today a dev-dependency).
- The owner of `.sla` data and decoding is `fission-sleigh`; no new crate.
- `vendor/` and Ghidra sources are design references only; nothing is copied.
- Deterministic output: the same request gives the same bytes.
- Decompiler output must not change. Each PR runs the sample sweep that
  `AGENTS.md` and the frozen M2 corpora require.

## What exists

- Decoded `.sla` data already holds what decoding needs: per-constructor
  mask/value patterns (decision-tree leaf entries), operand specs (token fields,
  register lists, value maps, subtables), disassembly-action expressions,
  context changes, display templates and p-code templates. The first task
  confirms that the leaf patterns are complete constructor patterns; no new
  `.sla` parsing is expected.
- Operand values can be computed values. RISC-V's branch target `immSB` is
  `inst_start + (sop3131 << 12 | op2530 << 5 | op0811 << 1 | op0707 << 11)`, so
  encoding has to solve the expression for the four fields.
- The specs define aliases as more specific constructors: `addi rd,rs1,0` reads
  back as `mv`, and `jalr x0,0(ra)` as `ret`.
- AArch64 wraps every instruction in root recursion: `:^instruction` computes
  context bits such as `ImmS_LT_ImmR` from instruction bits, sets
  `ImmS_ImmR_TestSet=1` and re-enters the root table
  (`AARCH64instructions.sinc`). Standard RV64 does not. 39 processor directories
  have a `:^instruction` constructor.
- Literal display text identifies instructions. `[Rn, #imm]`, `[Rn], #imm` and
  `[Rn, #imm]!` are different addressing modes; `LSL #`, `LSR #`, `movk`'s
  `LSL #16` and condition names are literals, not operands.

## Design

### Interface

In `fission-sleigh`, built from a `RuntimeSleighFrontend` (names indicative):

```rust
pub enum Operand { Register(String), Immediate(i64), Address(u64) }

pub struct InstructionRequest<'a> {
    pub mnemonic: &'a str,
    /// The whole printed operand syntax, punctuation and keywords included,
    /// with `{}` for each operand: `"{}, [{}, #{}]!"`, `"{}, {}, LSL #{}"`,
    /// `"{}, eq"`.
    pub syntax: &'a str,
    /// One per `{}`, in order.
    pub operands: &'a [Operand],
    /// Other mnemonics the bytes may decode as.
    pub accept_aliases: &'a [&'a str],
}

pub fn encode(&self, request: &InstructionRequest, address: u64)
    -> Result<Encoded, EncodeError>;
```

An operand may also be written out in `syntax` instead of left as `{}`, so the
decoder's own text is a request. Operands compare as the decoder prints them:
case and a printed `^` tell instructions apart. The decoder folds both away in
mnemonics, so the mnemonic compares without them.

A `{}` number is a value, compared modulo 2^64. A written number keeps its sign,
because a display's own `-` can be a negation: AMDGCN's `-0xd` is not its
`0xfffffffffffffff3`. Bytes that print a written number in another form (`16`
as `0x10`) are returned only when no bytes print it as written.

`Encoded` carries the bytes, a mask of the bits neither a pattern nor an operand
decided, and the decoder's reading of the bytes. `EncodeError`
distinguishes unknown mnemonic, no matching operand shape, value not
representable (out of range or misaligned), shadowed by another constructor, and
unsupported.

### How it works

1. Find candidate constructors whose display pieces, with subtables expanded,
   can spell the mnemonic (a suffix may come from a subtable, as in `b.eq`) and
   the requested syntax, with each `{}` at an operand of a matching kind.
2. Try candidates in a fixed order: shortest first, then spec order.
3. For each, start from the constructor's mask/value pattern, then fill
   operands. Registers and value maps are reverse lookups. Computed values are
   solved operator by operator over partially known bits. Subtable operands
   recurse. Context changes are applied forward while descending, as decoding
   does. For root recursion that consumes no bytes, choose the inner
   constructor, fill its fields, run the outer context expressions forward, then
   check the inner context constraints. Unconstrained bits are zero.
4. Global context is an input (the frontend's `pspec` defaults). The encoder
   satisfies context constraints; it does not choose the processor mode.
5. **Read back**, two checks:
   - Match the *requested* constructor directly against the produced bytes,
     bypassing the decision tree, and compare its syntax and operand values with
     the request. This holds for aliases too.
   - Decode the bytes with the normal decoder. It must select that constructor,
     or one whose mnemonic is listed in `accept_aliases`.

   Otherwise try the next candidate, then fail.

Because every result is read back, the inverse solving only has to be complete,
not trusted.

Which aliases an instruction may read back as is a per-ISA fact, so it lives in
the backend's instruction table, independent of operand values.

### Use by the compiler

- `backend/native/riscv64.rs` and `aarch64.rs` keep choosing instructions and
  replace their bit-packing with encoder requests.
- Branches are re-encoded once label offsets are known, replacing word patching.
- A symbol reference is encoded with zero displacement; the relocation types
  stay in the backend.

## Approaches considered

**Build order** (chosen by the owner):

| Approach | For | Against |
|---|---|---|
| **Encoder first** (chosen) | Selection needs it anyway; the hand encoders are a byte-exact oracle | No new ISA can be compiled yet |
| Selection first, encoding through `llvm-mc` | Tests the least certain part early | Only reaches ISAs LLVM has, which misses the point |
| Thin end-to-end slice | Runs end to end soonest | Both halves shaped around a few instructions |

**Inverting operand expressions** (decided in this document):

| Approach | For | Against |
|---|---|---|
| **Operator-by-operator inverse solving** (chosen; Ghidra's assembler does this) | No new dependency, fast | Each operator needs its inverse |
| Constraints for `fission-solver` | General | Adds the solver to everything that links `fission-sleigh`; slower |
| Enumerating free token bits | Very simple | About a million tries for one RISC-V `jal` |

## Delivery

1. Encoder core (root recursion included), tests on RISC-V and AArch64, and the
   all-language sweep: decode sample bytes, re-encode what was decoded, decode
   again, compare the whole display (mnemonic, punctuation, keywords, operand
   values). The sweep reports per-language success and failure reasons.
2. RV64I backend switched; hand bit-packing removed.
3. AArch64 backend switched.

## Done when

- RV64I and AArch64 objects for the whole shared corpus are byte-identical to
  today's, recorded as golden bytes before the hand encoders are removed.
- The existing native tests (execution in `fission-emulator` against `clang`
  values) pass unchanged.
- `llvm-objdump` agrees on every emitted instruction (skipped when the tool is
  missing, like the `ld.lld` tests).
- The sweep report exists for every language. No success threshold is set for
  other ISAs before there is a measured baseline.

## Limits

- Reading back proves the bytes mean that instruction **according to the spec**.
  A wrong spec passes. `llvm-objdump` covers this only for ISAs LLVM has.
- An accepted alias is trusted to mean what the requested instruction means; the
  encoder checks the requested constructor's operands but does not compare the
  two constructors' semantics. The emulator tests cover the two compiler
  targets.

## Left to the builder

Internal module layout, the candidate index, sample-byte generation for the
sweep, caching, benchmark cases, and test organization under ADR 0029.
