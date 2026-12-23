# FVI-19, part 1: snapshot fixes

**Date:** 2026-12-22
**Status:** order approved by the owner (2026-12-22): fix first, proof next
**Related:** [ADR 0034](../../adr/0034-formal-verification-of-core-algorithms.md),
[policy](../../architecture/FORMAL_VERIFICATION.md),
[FVI-18, part 1](2026-12-22-fvi18-symbolic-execution-fixes-design.md)

## Intent

FVI-19 is to prove that going back to a recorded step, and on from there,
gives the machine that a run from the start has. `ttd_seek` promises that,
and it did not hold once a run went over steps that were already recorded.
This part fixes Rust. The Lean model, the proof and the comparison come in
part 2.

## What Rust did (probed on `83a11283`)

| Defect | How to see it | Effect |
| --- | --- | --- |
| A machine stepped past recorded snapshots undid more than it put back | record to 30, seek to 0, single-step to 28, seek to 26 | memory written at step 1 is gone |
| A change made by hand stayed recorded after a run went over its step without it | change memory and a register at 2, seek to 1, step on, seek to 6 | the register has the change and memory does not |
| `reverse_continue` came back without a recorded change | change a register, run on, search for a write that is not there | "no write", and the register is the old one |
| A seek kept the open taint control scopes and the count of labelled bytes | run past a branch on input, seek to before the read | 14 register bytes labelled as input at step 1; a replayed read labels fewer bytes |
| `GuestRuntimeState::exact_eq` left out `flowing_context` and `context_commit_overrides` | compare two checkpoints that differ only there | equal, so exploration may merge states that decode differently. No wrong merge was seen on a program |

The first three have one cause. A snapshot holds the writes since the one
before it, and the restore took its bearings from the step the machine was
at. After a run over recorded steps, that step says nothing about which
writes the trace holds.

## Goals

- A seek gives the machine of a straight run after any sequence of runs,
  single steps, seeks, snapshots, changes by hand and reverse searches.
- Every field of a checkpoint is compared, and a new one that is not does
  not compile.

## Non-goals

- No Lean and no claim of a proof in this part.
- The list of taint sources and hits is a log of the session. A seek does not
  shorten it, and a replay can add a hit again.

## Design

- **The restore starts from the snapshot the machine last recorded or was
  restored to.** It takes the traced writes out, which leaves the machine at
  that snapshot, then undoes or redoes whole snapshots up to the target.
- **A run that goes over a change without it drops the recording from that
  change on.** The machine is on another timeline, and one step has one
  machine. The change cannot be sought after that. Snapshots without a
  change stay, because the run reproduces them.
- **A snapshot that is recorded replaces those the machine ran past since the
  last one.** The writes of a step belong to one snapshot. A `continue` did
  this already at the first interval it reached.
- **`reverse_continue` drops nothing.** Its replays stop at the step of a
  change and lack it, so a seek from there restores.
- **Runtime state carries the control scopes and the taint budget**, next to
  the symbolic input count that was already there for the same reason.

Dropping every snapshot a run passes was tried first. It is simpler, and it
lost the recorded future of a reverse search and of a single step.

## Evidence

- `crates/fission-emulator/tests/integration/ttd_sessions.rs`: the cases
  above, and random sessions of 14 actions compared after each one with a
  machine that never travelled, with bounded and unbounded recorders.
- `taint_flow.rs`: every step before the end of a run, sought from the start,
  has the labels of a straight run.
- Each part of the fix was taken out in turn, and a test failed each time.
