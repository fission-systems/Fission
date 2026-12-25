# Decompiler Change Proposal: a register read gets the value its register has there

Template: `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` (ADR 0006). One of the
repairs of `2026-12-25-fcs-linear-planner-plan-2.md` (Task 9, `stale`), first
written in #2842 (`b612419b1`, `20acff6ac`).

## 1. Baseline Row Anchor

- Binary: `clang-O2-noinline/aliyun__iotkit-embedded/linkkit-example-solo`,
  stripped, one of the twelve x86-64 binaries of that plan.
- Address: `0x17c20`, `0x19930`.
- Command: `FISSION_FCS=1 FISSION_EXPERIMENTAL_STRUCTURING_ORACLE=1
  FISSION_EXPERIMENTAL_STRUCTURING_FORCE=FCS fission_cli verify <binary>
  --addr <address> --tier ground-truth --runs 32`.
- Current output summary: a read of a merged register is printed as the
  variable of one of the writes that meet there.
- Failure category: silent wrong output; both are `diverged` in 12 of 12
  checked runs.

## 2. Owner Proof

- [x] Builder/materialize.

Evidence:

```text
b1: eax = call() + 2; jz b3       before: v1 = f() + 2;
b2: eax = call()                          if (a1) v2 = f();
b3: eax = eax + 1; ret                    return v1 + 1;
```

A register that scalar SSA emission declines is named write by write, and the
lowering of a read picks one of those names. Nothing checked that the name still
had the register's value where the expression is read.

A second owner, `promote_pointer_return_from_casts` (normalize), took the first
assignment of a returned variable as evidence of a pointer return even when a
non-zero literal replaces it before the `return`. A variable that follows a
register has more assignments, which exposed this.

## 3. Generality / Invariant Proof

Generalized rule:

```text
A register read may come out as a name only if, on every path to the place its
expression is read, the last write of the register was emitted under that name
and nothing assigned the name since. Any other read is given a variable that is
assigned right after every write that reaches it.
```

The function is lowered a second time with those variables. The result is kept
only if every block and terminator equals the first lowering but for the new
names and assignments; otherwise the first lowering stands.

ISA-agnostic check (ADR 0009):

- [x] The rule is def-use over storage and the control-flow graph. It names no
      register, opcode or address.
- [x] Synthetic tests state the dataflow shape and run the emitted body against
      the p-code.

Comparable coverage: a merge with a call's result, a loop-carried update, a
partly read parameter, a shared `return`, a function without a return value.

## 4. Risk And Ownership Check

- Existing owner: the builder. `stale_reads.rs` runs after the join-web rebuild
  and shares its write queries with `split_joins.rs`.
- New dependency, normalize pass or telemetry: none.
- Active only in FCS runs. About one function in ten has a stale read, and
  lowering those a second time costs far more than the 1% a default run may
  pay. A default run records nothing and its output does not change, so the
  defect stays in default output.

Known gaps: a name assigned by a statement that no instruction owns is not
followed, unless it is a merge's or a split join's; a register with a path to
the read that has no write of it keeps its name.

## 5. Validation Matrix

The pull request records the commands and their results.

## 6. AI Review / Prompt Firewall

- [x] No external model was asked for implementation advice.

## 7. Review Notes

- [x] No function, address, binary or corpus guard in production code.
- [x] No improvement claim from dashboard or benchmark-only edits.
- [x] No duplicate owner.
