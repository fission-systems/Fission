# Decompiler Change Proposal: a branch tests the value from before the overwrite

Template: `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` (ADR 0006). One of the
repairs of `2026-12-25-fcs-linear-planner-plan-2.md` (Task 9, `branchcond`),
first written in #2842 (`b612419b1`).

## 1. Baseline Row Anchor

- Binary: two of the twelve x86-64 binaries of that plan, `clang-O2-noinline/aliyun__iotkit-embedded/linkkit-example-solo`
  and `clang-O2/kakahuote1__TinyPKI/sm2_bench_capability_suite`, stripped.
- Address: `0xf760`, `0xf860`; `0x1cc20`.
- Command: `fission_cli verify <binary> --addr <address> --tier ground-truth --runs 32`.
- Current output summary: the branch tests the value a register is given
  between the test and the jump, so calls and `return`s after it are lost.
- Failure category: silent wrong output; all three are `diverged` on default
  output (8/8, 8/8 and 32/32 checked runs).

## 2. Owner Proof

- [x] Builder/materialize.

Evidence:

```text
test dl, 1 ; mov dl, 1 ; jne
p-code:  tmp = dl & 1; ZF = tmp == 0; dl = 1; taken = !ZF; cbranch taken
before:  if ((1 & 1) != 0)          the predicate is rebuilt from `dl` at the jump
```

`try_recover_branch_condition` rebuilds `value == 0` from the tested register at
the branch. `compare_operand_overwritten_before_branch` already refuses that for
the two operands of a `cmp`. The same check for one tested value refused it only
when the later write gives a loop variable its next value.

## 3. Generality / Invariant Proof

Generalized rule:

```text
A predicate recovered from the flags may name a register at the branch only if
no instruction between the one that computed those flags and the jump writes any
byte of it. Otherwise the condition is read from the flags. A write by the
instruction that computed the flags does not count.
```

ISA-agnostic check (ADR 0009):

- [x] The path is the existing x86 flag-pattern recovery. The rule is def-use
      order inside one block and names no register, flag or opcode of an ISA.
- [x] Synthetic tests state the dataflow shape.

Comparable coverage: `test r, r` and `test r, imm`; with and without a loop;
the branch lowered before and after its block's statements; x86-32 and x86-64.

## 4. Risk And Ownership Check

- Existing owner: `branch_condition.rs`, beside the check for `cmp`. Both now use
  one helper for "written before the branch".
- New dependency, pass or telemetry: none.
- Must not change: a test with no such write still prints `value == 0`.

Known gap, as before: flags computed in an earlier block than the jump's.

## 5. Validation Matrix

The pull request records the commands and their results.

## 6. AI Review / Prompt Firewall

- [x] No external model was asked for implementation advice.

## 7. Review Notes

- [x] No function, address, binary or corpus guard in production code.
- [x] No improvement claim from dashboard or benchmark-only edits.
- [x] No duplicate owner.
