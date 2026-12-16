# Decompiler Change Proposal: fold x87 stack-fault checks the ABI proves cannot fire

Scope: the decompiler side of #2301. #2301 makes x87 pushes and stores check the
physical tag word (overflow on a push into a full slot, underflow on a store
from an empty one) and deliver the fault inside the instruction. The SLEIGH
change itself is covered by the PR body and `crates/fission-sleigh/specs/README.md`.

## 1. Baseline Row Anchor

- Binaries: `crates/fission-emulator/fixtures/x86_mingw_control_flow.exe` (x86-32
  PE, verify-gate manifest) and `crates/fission-causal/fixtures/x64_rfc_auth.elf`
  (x86-64 ELF with libgcc long-double soft-float helpers).
- Functions: every function that executes an x87 instruction. The anchors are the
  mingw CRT's math-error reporter (`fld` x3, then a call through a pointer with
  the three values) and its `_matherr` caller (`fprintf` with a long double).
- Command: `fission_cli decomp --all` on both binaries, main vs #2301 head, a
  per-function diff that ignores variable numbering; `fission_cli verify` on every
  changed function; `scripts/ci/verify_gate.py run/check/delta`.
- Output before this change (#2301 at `d6643de44` vs main `508a9b0f5`):
  - `_matherr`: 28 -> 202 lines. The `fprintf` call lost its arguments: every
    checked push is a `CBRANCH` that splits the block, and argument recovery
    stops at the split.
  - The math-error reporter: 20 -> 176 lines.
  - x64_rfc_auth: 44,507 -> 63,645 lines.
- Failure category: instruction-local control flow that can never be taken
  under the calling convention, printed as fault paths.

## 2. Owner Proof

- [x] SLEIGH/raw p-code: the checks are correct and stay. Ghidra's own spec has no
  check; the fault is real hardware behaviour, and the emulator needs it.
- [x] Builder/materialize (first owner of the wrong fact): the builder has no
  facts about the x87 stack at entry or after a call, so it cannot tell that
  the tag of slot `TOP+7` is empty and keeps both sides of every check.

```text
fld qword [..]   ->  t = (FTW >> (((FSW >> 11) + 7) & 7) * 2) & 3
                     CBRANCH <fault> (t != 3)     # never taken: the ABI empties the stack
```

The facts come from the calling convention, so they belong in the cspec: the
x86 cspecs gain a Fission `<fission_register_state>` block (entry: FTW = 0xffff,
TOP = 0; after a call: empty, ST0 live, or ST0 and ST1 live). The fold runs
before the builder, on the p-code, in `fission-pcode/src/midend/cfg.rs`; the
analysis lives in `fission-pcode-ir` (`optimizer/passes/known_bits.rs`).

## 3. Generality / Invariant Proof

Generalized rule:

```text
Under the register state the calling convention fixes at entry and after each
call (one of several alternatives), propagate per-bit-pair value sets over the
function's CFG. An instruction-local CBRANCH whose condition has the same value
on every execution that reaches it is folded: never taken -> removed, always
taken -> BRANCH; ops no execution reaches are removed. Nothing else changes.
```

The analysis knows nothing about x87: the facts are cspec data, the domain is
numeric (known bits refined by 2-bit value sets, small exact value sets, and a
bounded disjunction of states partitioned by the bits that tell the configured
alternatives apart). ISA differences stay in the cspec (ADR 0009).

Soundness limits, all conservative:

- A computed jump (`BRANCHIND`) makes the edges incomplete and nothing folds: the
  decoder's jump-table targets come from a table scan that can stop early.
- A function with C++ landing pads is skipped (the unwinder enters them).
- An instruction that loops internally is run as a unit that forgets every
  storage it writes; a user op forgets everything; a call yields the cspec's
  call-return alternatives.

Supporting fixes found on the way:

- `without_callother_noops` dropped `x87CheckPending`, which is the first op of
  an instruction; a branch to the end of the previous instruction names that op.
  Such branches now point at the next remaining op.
- The tag formula in `ia.sinc` is written `zext(!valid) * (2 - zext(zero))`: same
  values, but a non-relational domain can see it is never 3.

Synthetic invariant tests: `known_bits/tests.rs` (17 tests, including a 40,000
case soundness check of every transfer function against concrete evaluation,
with a negative control), `cfg.rs` `abi_register_state_fold_tests` (3 tests).
Every precision step has a test that fails without it.

## 4. Risk And Ownership Check

- Existing owner: `cond_const` (exact constants) cannot express "TOP is 7 but the
  condition codes are unknown" or "this tag is 0, 1 or 2"; it is extended by a
  sibling pass that reuses its evaluator and storage tracking.
- Shared analysis: p-code semantic contract + calling-convention fact.
- Interaction: the fold runs after `without_callother_noops` and before the
  builder. It only removes instruction-local branches and unreachable ops, so
  later passes see a smaller instance of the same p-code.
- New dependency: none. `fission-midend-core` options gain the two cspec fact
  lists, filled by `fission-decompiler` from the resolved cspec.

## 5. Validation Matrix

Measured on an Azure D4as_v4 VM, `quick-release` builds of main `508a9b0f5` and
#2301 with this change (`1ab4c3948`, before the latest main merge):

| | main | first fold (`0913d6217`) | this change |
|---|---:|---:|---:|
| mingw lines (75 functions) | 2,414 | 2,471 | 2,414 |
| mingw functions differing beyond variable numbering | - | 1 | 0 |
| rfc lines (497 functions) | 44,507 | 60,076 | 48,814 |
| rfc FSW/FTW/FCW references | 12 | 1,359 | 389 |
| rfc functions differing beyond variable numbering | - | 39 | 22 |

The first fold is the analysis without the supporting fixes below it in the
commit list (the no-op retargeting, pair sets, looping instructions, partitioned
merging). #2301 before any fold: rfc 63,645 lines.

- `_matherr` and the math-error reporter: identical to main except variable
  numbering.
- Remaining rfc growth: the four switch-dispatched conversion helpers
  (`BRANCHIND`, not folded by design) and the complex division helper (code after
  calls whose return type the fold does not know, so "the call left ST0 empty"
  stays possible). The other 17 differing functions are within a few lines of
  main; several are smaller.
- Verify, every changed function, main vs after, three tiers: no verdict changed
  (rfc concrete 3 equivalent, 5 inconclusive, 17 unsupported on both; mingw
  unchanged). The FPU reset routine stays Equivalent 256/256 (ground truth).
- Verify gate: no new divergence, all 38 baseline entries reproduce; delta from
  main: no per-function change across 660 tier results.
- Crate gates: `cargo nextest run -p fission-pcode-ir -p fission-pcode -p
  fission-decompiler` 2,219 passed; clippy clean on the touched crates.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice?
  - [x] No (the change was written by the agent working the PR; no other model
    was consulted)

## 7. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards:
  - [x] Confirmed
- The change does not claim semantic improvement from dashboard or benchmark-only
  edits:
  - [x] Confirmed (the claim is "the fault paths #2301 added are removed where the
    ABI proves them unreachable"; verify is unchanged)
- Any new metric/pass/helper does not duplicate an existing owner:
  - [x] Confirmed (see section 4)
