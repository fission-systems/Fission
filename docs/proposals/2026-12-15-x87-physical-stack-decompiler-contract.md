# Decompiler Change Proposal: x87 physical-stack state in the decompiler

Scope: the two decompiler changes (and one verifier change) #2300 needs after it makes ST(i) logical
views of a rotated physical stack and keeps TOP and the tag word in
`FPUStatusWord`/`FPUTagWord`. The SLEIGH change itself is covered by the PR
body and `crates/fission-sleigh/specs/README.md`.

## 1. Baseline Row Anchor

- Binaries: `x86_mingw_control_flow.exe` (x86-32 PE, verify-gate manifest) and
  `crates/fission-causal/fixtures/x64_rfc_auth_o2.elf` (x86-64 ELF).
- Functions: every function that executes an x87 instruction; the semantic anchor
  is the mingw CRT's FPU reset routine (`fninit; ret`).
- Corpus row or benchmark command: `fission_cli decomp --all` on both binaries,
  main vs #2300 head, per-function diff; `fission_cli verify --tier ground-truth`
  on the reset routine.
- Current output summary (#2300 before this change):
  - x64_rfc_auth: 39 of 497 functions change, 7,647 -> 19,128 output lines.
    The growth is TOP/tag-word bookkeeping (`fpustatusword & 0x3800`,
    `fputagword` masks) printed as self-updating temps.
  - The reset routine changes from `void` to
    `if (fpustatusword & 14336) { st0 = st1; } return st0;` and its
    ground-truth verify moves from Equivalent to Diverged.
- Failure category: dead bookkeeping kept by normalize; a non-value taken as the
  float return value by return recovery; three x87-returning functions no longer
  refused by ground-truth verify (see section 2, verifier).

## 2. Owner Proof

- [x] Normalize: `defuse_dead_assignment_pass` removes a pure temp only when its
  use count is 0. A temp read only by its own update (`x = x & m` inside a
  loop) or by another such temp never reaches 0, so it is never removed.
- [x] Builder/materialize: `last_primary_return_def_after_barrier` takes the last
  write to a primary return register before `RET`. With the physical-stack model
  the last write to `ST0` in the reset routine is the rotation copy
  `ST0 = ST1` inside `fsettop`'s loop, so return recovery binds `ST0`.

```text
[DIAG] return recovery: block=0 path=cmov_live_register op_idx=6 expr=Var("st0")
```

- [x] Verifier (`fission-dir`, not a decompiler owner, listed for completeness):
  `fp_return_written_unread` treats any read between a return-register write
  and the return as scratch use. The physical-stack push writes `ST0` and reads
  it back in the same instruction (`fsettag(0, ST0)`), so long-double results
  were no longer found and those functions were compared as integer functions
  (Unsupported on main, Diverged on #2300). A read now counts only when a later
  instruction makes it.

## 3. Generality / Invariant Proof

Generalized rules:

```text
Normalize: a pure temp assignment is dead unless its value reaches a root: a
non-assignment use, an assignment to a non-temp, or a binding initializer.
Liveness propagates from roots through the temps a live temp reads; a temp
read only by itself or by other dead temps is dead.

Builder: the pspec's <incidentalcopy> registers (Ghidra's contract: a COPY
into one is not evidence of a function output). When every write in the
function to that register family is a COPY from another member (directly or
through a unique temp that only ever holds such a copy) and there is no call,
the family holds only permutations of its entry values. Such a register is
not taken as the return definition.
```

ISA-agnostic check (ADR 0009):

- [x] Neither condition is gated on a calling convention or ISA enum. The register
      family comes from the pspec; today only `x86.pspec` declares one.
- [x] ISA-specific data lives in the pspec (`<incidentalcopy>`), parsed in
      `fission-cspec` and carried in `NirRenderOptions`.
- [x] Synthetic tests state the dataflow shape without a compiler tuple or name.

Comparable coverage:

- Similar shape 1: TOP updates in every x87 push/pop (`fdec`/`finc`) — normalize.
- Similar shape 2: tag-word updates (`fsettag`) — normalize.
- Synthetic invariant tests: `defuse.rs` (`a_temp_only_its_own_update_reads_is_dead`,
  `temps_that_only_read_each_other_are_dead`, two keep controls);
  `calling_convention.rs` (`x87_stack_rotation_alone_is_not_a_float_return_value`,
  control `x87_rotation_of_a_loaded_value_still_returns_it`).

## 4. Risk And Ownership Check

- Existing owners extended: `defuse_dead_assignment_pass` (normalize) and
  `last_primary_return_def_after_barrier` (builder; every return-evidence query
  goes through it).
- Shared analysis/substrate candidate:
  - [x] Def-use / reaching-definition fact
  - [x] Type constraint / calling-convention fact (pspec register contract)
- Why extending the owners is sufficient: both defects are in the deciding rule
  itself; no new pass or metric.
- Possible interaction: the root-based rule also removes dead temp cycles in
  functions without x87 code. See section 5 for how those were checked.
- New or changed owner-to-owner dependency:
  - [x] None
- Telemetry impact: none.
- Known cases that must not change: a float return produced by a load,
  arithmetic, or a call; temps feeding conditions, stores, calls or binding
  initializers.

## 5. Validation Matrix

Measured on an Azure VM (quick-release builds of main `8f6acc1ff`, #2300 merged
with main, and this head).

- [x] Targeted invariant tests; each fails with its fix disabled: old `count > 0`
  filter (the two dead-temp tests fail); return-def filter forced off
  (`return st1;`); same-instruction rule forced off (`None` instead of the write
  site).
- [x] Crate gates: `cargo nextest run -p fission-midend-normalize -p fission-pcode
  -p fission-cspec` (2,992 passed, 3 skipped); `-p fission-dir` (see PR comment);
  `cargo test -p fission-slacomp --test compiled_parity` (3 passed).
- [x] Ground-truth verify of the reset routine: main Equivalent 256/256; #2300
  Diverged (`read of undeclared variable 'st0'`); this head Equivalent 256/256,
  output `void __fpreset(void) { return; }` as on main.
- [x] Per-function output, all functions discovered:
  - mingw (75 functions): 2 differ from main. One is the variable-numbering-only
    change #2300 already had; one is a dead-temp removal (284 -> 274 lines).
  - x64 ELF (497 functions): 162 differ from main, lines 48,823 (main) ->
    60,304 (#2300) -> 44,546 (this head); 0 FSW/FTW references remain. 13 of
    the 39 x87 functions are identical to main. The other changes are
    dead-temp removals (mostly flag and parity temps) and the structuring they
    allow.
- [x] Verify (`verify --addresses-file`, all three tiers) on every function that
  differs from main, main vs this head: no function moves to `diverged` in any
  tier. Ground-truth: 5 equivalent/equivalent, 18 diverged/diverged
  (pre-existing), 1 unsupported -> equivalent; concrete: 3 unsupported ->
  equivalent; the rest unchanged.
- [x] Verify gate (`scripts/ci/verify_gate.py run/check`): see PR comment.
- [x] Boundary audit: no new pass; owner boundaries unchanged.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice?
  - [x] No

## 7. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards:
  - [x] Confirmed
- The change does not claim semantic improvement from dashboard or benchmark-only
  edits:
  - [x] Confirmed
- Any new metric/pass/helper does not duplicate an existing owner:
  - [x] Confirmed
