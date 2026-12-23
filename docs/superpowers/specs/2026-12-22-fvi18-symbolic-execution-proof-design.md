# FVI-18, part 2: symbolic execution of P-code, proof and comparison

**Date:** 2026-12-22
**Status:** scope approved by the owner (2026-12-22); this document records it
**Related:** [ADR 0034](../../adr/0034-formal-verification-of-core-algorithms.md),
[policy](../../architecture/FORMAL_VERIFICATION.md),
[part 1](2026-12-22-fvi18-symbolic-execution-fixes-design.md),
[FVI-17](2026-12-22-fvi17-pcode-control-flow-design.md)

## Intent

A symbolic run reports a path: the conditions it met and the state it ended
in, as expressions over the input. The report is right when two things hold.
An input that satisfies the conditions takes that path and ends in that state,
and every input belongs to exactly one path. Part 1 fixed Rust where it broke
them. This part proves them in Lean for every block of the FVI-17 model, and
checks what Rust records against the same model.

## Goals

- Extend the model with comparisons, INT_CARRY, INT_SCARRY, INT_SBORROW and
  the boolean operations. Branch conditions are made of these.
- Prove that the expressions Rust builds for them mean the operations, at
  every width.
- Prove both properties above, for every block, layout, start state and choice
  of input bytes, including blocks with loops and refused accesses.
- Evaluate the conditions and final bytes that Rust records on real inputs,
  and compare them with Lean and with an oracle that has no expressions.

## Non-goals and anti-goals

- No claim about an address that depends on the input, of a branch or of an
  access. The model has no symbolic RAM address. It has indirect exits to one,
  but no program compares them.
- No claim about floats, calls, CALLOTHER, or other P-code operations.
- No claim about the solver, or about the explorer in `fission-sym` that picks
  inputs and replays them. Its evidence is part 1's exhaustive tests.
- No F4. No theorem relates the Rust source to the model.

## Approaches

1. **Compare what a path says at given inputs (chosen).** Each program has a
   few inputs. Every side answers, for each pair of them, whether the second
   satisfies the path of the first, and which bytes the path gives for it.
   Rust, Lean and Python need not build the same expression.
2. Compare the expressions. Rust folds and reuses nodes, so equal meaning
   would often look like a difference, and the oracle would need the same
   code as the thing it checks.
3. Ask the solver whether two expressions are equal. It would make the solver
   part of the evidence.

## Design

- `Symbolic.lean` keeps a value as a constant or as an expression of the
  solver model (`Fission.Solver.Word.Expr`), so the meaning of an expression
  is the one that FVI-02 to FVI-14 already use.
- `trace` runs a block along the path of one input. `paths` follows both sides
  of every symbolic branch. `trace_run` relates the first to the concrete run,
  and `paths_exact` relates the two to each other.
- A condition is symbolic when any byte of its operand is. A branch on a known
  condition is no decision. Rust does the same.
- A program names its input bytes and lists a few values for them. The answer
  has one row per value: steps, how the run ended, the number of decisions,
  and for every value either the first decision it does not make or the final
  bytes that the path gives for it.
- Rust answers with threaded runs on and off, and with a run that stops at
  each symbolic branch and one that does not. All four must agree.
- The oracle has no expressions. It runs every input on its own and compares
  the runs, which is what the theorems say an answer must be.

## Defects found by the comparison

| Input | Expected | Before |
| --- | --- | --- |
| BOOL_AND, BOOL_OR, BOOL_XOR on a symbolic byte above 1 | any nonzero byte is true, as in the concrete run | the expression worked on the bits, so `1 && 2` was 0 |
| A symbolic conditional branch to one of the last seven addresses | recorded | the sum of address and byte number overflowed, a panic in builds with overflow checks |

Both are fixed, each with a test that fails without the fix. Lifted code is
expected to hold only 0 and 1 in the operands of boolean operations. Whether
any instruction breaks that was not checked.

## Evidence that the comparison can fail

Nine errors are planted in the evaluation of a path: operands or bytes in the
wrong order, a condition that tests its low byte only, a signed test done
unsigned, a carry of a wrapped sum, bitwise boolean operations, operands read
after the write, a test or a load that loses its expression, and a branch
inside an instruction that is not recorded. The corpus must tell each apart.
Planted Rust and Lean errors are run by hand and reported.
