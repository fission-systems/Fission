# FVI-19, part 2: snapshots and time travel, proof and comparison

**Date:** 2026-12-22
**Status:** scope approved by the owner (2026-12-22); this document records it
**Related:** [ADR 0034](../../adr/0034-formal-verification-of-core-algorithms.md),
[policy](../../architecture/FORMAL_VERIFICATION.md),
[part 1](2026-12-22-fvi19-snapshot-fixes-design.md),
[FVI-18, part 2](2026-12-22-fvi18-symbolic-execution-proof-design.md)

## Intent

A debugger that travels in time must show the machine as it was. The recorder
keeps only what changed between snapshots and drops snapshots to save space,
so the machine after a seek is put together from many pieces. It is right when
it is the machine that a run from the start would reach. Part 1 fixed Rust
where it was not. This part proves it in Lean for every order of actions, and
checks the emulator against the same model.

## Goals

- Prove that after any order of runs, records, changes by hand, seeks and
  evictions, the machine is that of a straight run which made the same changes
  at the same steps.
- Prove that a seek arrives at its target or is refused, and that it is
  refused exactly when the target is before the oldest snapshot.
- Prove that a way back exists from every seek, that snapshots hold what they
  claim, and that the recorder stays within its limit.
- Prove the same for the checkpoints that symbolic exploration loads.
- Run real x86-64 programs under the emulator's recorder and compare registers,
  memory, taint labels and the content of the snapshots with Lean and with an
  oracle that has no snapshots.

## Non-goals and anti-goals

- No claim about files, standard input, signals, changes of the memory map,
  self-modifying code, several threads or reverse search.
- No claim about where automatic recording puts its snapshots, only that they
  change no answer.
- No claim about the instructions themselves. The proof holds for any
  instruction that computes its writes from the machine. The compared programs
  use register stores, loads and additions to memory.
- No F4. No theorem relates the Rust source to the model.

## Approaches

1. **Compare with a straight run (chosen).** The oracle notes the changes made
   by hand and runs the program from its start for every answer. It shares no
   idea with the recorder, and it is what the theorems say an answer must be.
2. Compare a seek with the machine that was there before. It needs no oracle,
   but it says nothing about a step that was never visited, or about a change
   by hand that must stay or go.
3. Model the recorder's data structures in detail. The proof would follow the
   Rust code more closely and break with every refactoring, and it would say
   nothing more to a user.

## Design

- `Machine.lean` splits a machine into `rest`, which a snapshot stores whole
  (the counter and the registers), and `mem`, which is stored as writes (memory
  and every label). An instruction is any function from a machine to a new
  `rest` and a list of values to write.
- `Session.lean` states the recorder: the current machine, the step it was last
  recorded or restored at, the writes since then, and the snapshots. The
  definitions follow `ttd_seek` and the functions around it.
- The changes that belong to the timeline are a `Plan`, a list of changes for
  each step. `line` is the straight run that makes them. Running past a change
  without seeking to it, recording and changing the machine cut the plan, as
  in part 1.
- Rust keeps memory and label writes in two lists. `undo_split` and
  `redo_split` prove that this equals the one list of the model.
- `Checkpoint.lean` does the same for whole-machine checkpoints.
- A session is a program and a list of actions. The answer shows, after every
  action, whether it was accepted, the step, the machine and the steps of the
  snapshots, and at the end what every snapshot holds.
- Rust runs a session a second time with automatic recording and requires the
  same machines. Those sessions follow each run by a record or a change,
  because an automatic snapshot also ends a recorded future.
- The runner of the P-code suite is now shared. `emulator_suite.py` runs the
  backends and gives levels, and each suite says what it compares.

## Defects found by the comparison

None. Part 1 had fixed what reading and probing the code for this work found.

## Evidence that the comparison can fail

A second implementation in Python works with snapshots as the emulator does.
Without an error it must agree with the oracle on every session. With one of
19 errors planted in the recorder or four in the checkpoints it must not.
Examples are writes taken back in the wrong order, a run past a change that
keeps it, a snapshot that forgets the labels and a refused seek that moves.
Planted Rust and Lean errors are run by hand and reported.
