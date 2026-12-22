# FVI-18, part 1: symbolic execution fixes

**Date:** 2026-12-22
**Status:** order approved by the owner (2026-12-22): fix first, proof next
**Related:** [ADR 0034](../../adr/0034-formal-verification-of-core-algorithms.md),
[policy](../../architecture/FORMAL_VERIFICATION.md),
[FVI-17](2026-12-22-fvi17-pcode-control-flow-design.md)

## Intent

FVI-18 is to prove two things about symbolic execution of P-code: an input
that satisfies a path's condition takes that path and ends in the state that
was computed for it, and every input belongs to exactly one path. The
explorer did not have either property on ordinary x86 instructions, so a
proof would have been about a model that Rust does not follow. This part
fixes Rust. The Lean model, the proof and the comparison come in part 2.

## What Rust did (probed on `821c8faa`)

Small x86-64 programs read one byte and exit with a code that depends on it.
The explorer's paths were compared with all 256 inputs run concretely.

| Defect | Seen on | Effect |
| --- | --- | --- |
| A run stopped at a symbolic branch in the middle of its instruction | all 16 `cmovCC` | the move never happened; a wrong exit code was reported as a verified path |
| A branch inside an instruction was not recorded | `bsf` | inputs that exit with 2 were on the path that exits with 1 |
| `INT_CARRY`, `INT_SCARRY`, `INT_SBORROW` and `PTRADD` had no expression, and nothing said so | `jo`, `jno`, `jl`, `jge`, `jle`, `jg` | a missing path, or a condition that holds for the wrong inputs |
| A branch condition was the expression of its first byte, at that byte's width | `jbe`, `jle`, `jg` | the solver could not decide one side |
| A replay kept registers computed from another input, and gave the same input byte a new variable | two branches on one byte | missing paths, and an exit code no input produces |
| Replay values were tied to the buffer address, for any file descriptor | two reads into one buffer | both reads got one value |

## Goals

- Every symbolic branch is a decision of the path, wherever it is, and its
  condition is the one the branch tests.
- A path is reported only when a run from the start, on the input the solver
  gives, takes it.
- An op without a symbolic model is counted, never silent.
- The comparison with all inputs is a regression test.

## Non-goals

- No Lean and no claim of a proof in this part.
- Symbolic pointers with too many targets still use the concrete address
  without a constraint. A path condition can then be wrong, and the replay is
  what keeps such a path out of the report.
- A floating-point condition that the solver cannot decide stays in
  `undecided`.
- Input from a live terminal cannot be read twice. A replay asks again.

## Approaches

1. **Replay every path from the start of the exploration (chosen).** Simple to
   state and to check: the run is one real execution. A fork costs as much as
   its path is long.
2. Correct the later checkpoint for the new input by evaluating every symbolic
   byte under the model. Cheaper, but it trusts the expressions that the
   replay is there to check.
3. Keep a checkpoint per input read. Less work than 1 and more state, and two
   inputs of one read still need 2.

For the stop inside an instruction, resuming at an op index was the
alternative to finishing the instruction. Every checkpoint, breakpoint and
budget works at instruction boundaries, so the run finishes the instruction
and records each branch on the way.

## Design

- The interpreter records a `SymBranch` for every conditional branch with a
  symbolic condition, then runs the rest of the instruction and stops at its
  end, the way it already did for signals. The condition is one bit: any byte
  of the operand is nonzero.
- A standard-input byte is identified by its position in the stream and the
  address it was read into, and keeps one solver variable in every run.
  Replay values are given by position, to standard input only.
- A path is the ordered list of its decisions. A replay has to take them all.
  Decisions it meets after the last one, in the same instruction, are new
  forks. One step tries at most 256 paths for one state and parks the rest in
  `undecided`.

## Evidence

- `crates/fission-sym/tests/integration/exhaustive_inputs.rs`: for each
  program, every input is on exactly one path, and that path's exit code is
  the real one.
- `crates/fission-emulator/tests/integration/symbolic_control_flow.rs`: the
  same defects at the interpreter, and the carry and borrow expressions
  against the concrete evaluator for all byte values.
- Each fix was taken out in turn, and a test failed each time.
- Splitting a run at the first branch of an instruction only is not caught,
  because it gives the same paths: the replay of that path meets the other
  branches. Only the choice of the 256 paths tried in a bounded step differs.
