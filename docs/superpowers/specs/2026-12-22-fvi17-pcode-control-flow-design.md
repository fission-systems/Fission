# FVI-17: P-code control flow

**Date:** 2026-12-22
**Status:** scope approved by the owner (2026-12-22); this document records it
**Related:** [ADR 0034](../../adr/0034-formal-verification-of-core-algorithms.md),
[policy](../../architecture/FORMAL_VERIFICATION.md),
[FVI-16](2026-12-21-fvi16-pcode-conformance-design.md)

## Intent

FVI-15 and FVI-16 cover straight-line P-code. Real instructions loop and skip
inside themselves (`tzcnt`, `cmpxchg`), and every block ends by leaving for
an address. This work adds that control flow to the Lean model, proves what
the interpreter's flattening relies on, and compares both on the same blocks.

## What Rust did (probed on `d3a1f1e8`)

The interpreter flattens a block's instructions into one list and rewrites
each distance to an index in it. P-code marks a distance by its constant
space. The rewrite ignored that mark and guessed from the low 32 bits of the
value. Three things went wrong:

| Input | Expected | Before |
| --- | --- | --- |
| `jmp 0x1` at 0x10, or `jnz 0x1` | leaves for 0x1 | falls through to the next instruction |
| `jmp 0x100000001` at 0x100000010 | leaves for 0x100000001 | falls through to the next instruction |
| Distance 0, a branch to itself | stays on the branch | goes to the first op of the block |

A distance out of the instruction was read as an index into the whole block.
No lifted instruction is known to have one. The block is now refused.

## Goals

- Model BRANCH, CBRANCH, BRANCHIND and RETURN in a block of instructions, with
  a step limit (fuel) so that every definition is total.
- Prove that the interpreter's flat list means the same as running the
  instructions one after another, for every block.
- Prove that distances resolve exactly and stay in their instruction, that
  branches change no byte, that loops keep write-protected bytes, and that a
  block without branches is the FVI-15 run.
- Compare Rust, Lean and the Python oracle on blocks with branches, loops and
  exits. Fix the defects above, each with a test that fails without the fix.

## Non-goals and anti-goals

- No claim about calls, CALLOTHER, symbolic conditions, decoding or lifting.
  No F4.
- Nothing is claimed about blocks that never end. The emulator stops them at
  a budget, which the model does not have.
- The count of guest instructions is not compared. The emulator counts an
  instruction again when a branch goes back to its first op.

## Approaches

1. **One model and one program format for both steps (chosen).** A program is
   a list of instructions. The FVI-16 programs become instructions with one
   op each, and `straight_line` shows that this changes nothing.
2. A second runner for control flow. Two formats, two lists of claims, and
   the straight-line programs would not go through the new path.
3. Only prove facts about the flat list. It would leave open whether
   flattening itself is right, and that is where the defect was.

## Evidence that the comparison can fail

Six planted oracle errors: a distance counted from the next op, a distance
counted from the start of the instruction, a condition that tests its low
byte only, a small address taken for a distance, a branch to the end that
also ends the block, and a sign-extended jump. The corpus must tell each
apart. The old Rust code and one planted Rust error are run by hand and
reported.
