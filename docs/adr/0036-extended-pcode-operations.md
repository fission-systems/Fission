# ADR 0036: Fission extends p-code with a small set of its own operations

**Status:** Proposed, 2026-12-22  
**Last verified:** 2026-12-22  
**Related:** [ADR 0002](0002-fission-pcode-canonical-semantics.md),
[ADR 0009](0009-isa-agnostic-semantic-rules.md),
[ADR 0017](0017-ghidra-is-not-an-oracle.md); the p-code+ audits of
`docs/validation/2026-12-17-pcode-plus-*.md` and `2026-12-18-pcode-plus-*.md`

## Context

P-code has no operator for arithmetic on lanes, for saturation, for reversing
bits or for a carry-less product. A specification hides such an instruction in
a user operation (`CALLOTHER`) named after it, and there the semantics end: the
emulator refuses it, `verify` cannot check it, and the decompiler prints an
unknown call. By a count of constructors' text, about half of Hexagon, C-SKY
and PowerPC and most of LoongArch end this way.

Hexagon's scalar core, compared with QEMU one packet at a time, shows the size
of it. Of 930 instructions, 530 differed: 373 were refused for a user operation
nobody defines, and 157 computed something else, defects that no test could see.

One handler for each user operation would need hundreds for Hexagon alone,
written again in every consumer. The p-code+ audits asked that the existing
contracts be extended, not a new IR, language or registry added, and that an
operation be added only where p-code cannot express it.

## Decision

1. The extended set is `ExtendedOp` in `crates/fission-pcode-ir`
   (`src/pcode/ir/extended.rs`): 36 operations, of which 35 work on lanes. That
   file is their definition. `ExtendedOp::evaluate` gives the value, or an
   error when the operand sizes do not fit.
2. An operation belongs to the set when it is pure and total, is parameterized
   by lane size and not by processor, and cannot be written with a few p-code
   operators. An instruction is a composition of them, never one of them.
3. A specification declares one with `define pcodeop <name>;`, so the raw
   p-code, the `.sla` format and the compiler do not change. The name is
   reserved: it means the same in every specification.
4. The emulator answers all of them through `evaluate`. The decompiler takes
   them as values, not calls: before any analysis it renames their `CALLOTHER`
   to `ValueUserOp`, a p-code opcode no specification lifts, so that no call
   barrier or clobber rule sees one. A consumer that knows none sees a
   `CALLOTHER`, as before, and an operation outside the set is still refused.
5. A specification moves to the set with a script of `scripts/sleigh/` and a
   comparison with QEMU or a manual (Hexagon is the first, PowerPC the second,
   LoongArch the third, s390x the fourth, HVX the fifth).

Not decided here: operations that touch memory or status, floating-point lanes
and estimates. They need their own contracts. `fused_multiply_add`,
`round_to_integral` and `roundeven` stay outside the enumeration because
`fission-pcode-ir` has no software floating point.

## Consequences

- 919 of the 930 instructions, in 1,500 states each, agree with QEMU wherever
  the emulator answers. The other 11 are refused; no value differs. 15 of the
  919 are floating-point instructions that are refused in states with a NaN
  operand (1,153 states in all): which NaN Hexagon passes on is not checked
  against its manual, and the emulator does not guess. The manual was not available, so where QEMU
  is wrong, the lift now is too. `USR.OVF` is not compared, and vector
  saturation still does not set it.
- An instruction reads as several operations in the decompiled output instead of
  one name. That is what it computes, but it is longer.
- PowerPC AltiVec and VSX followed, with six more operations: shifts by a count
  in each lane, population count, leading zeros and table lookup. Floating-point
  lanes needed none: they are written lane by lane.
- LoongArch LSX and LASX (1,442 instructions) followed with two more: signed and
  unsigned quotients, where a zero divisor gives 0.
- s390x (2,264 cases) followed with none: its strings and storage moves are
  loops inside one instruction. The decompiler gives such a loop its own blocks
  when it writes storage or registers; before, its body ran once in the output.
- Hexagon HVX (vectors of 128 bytes, pairs of 256) followed with none: the
  operand width was never limited, only the lane. 360 of its 512 user operations
  are gone; the rest are floating-point forms, for which QEMU 8.2.2 is no
  reference, histograms, and scatter and gather.
