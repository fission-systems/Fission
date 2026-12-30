# Decompiler Change Proposal: untouched argument registers on RV64 and LA64 calls

Template: `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` (ADR 0006).

## 1. Baseline Row Anchor

- Binary: a synthetic RV64 `-O2` program whose caller forwards its own first
  argument and loads two constants (`li a1, 7; li a2, 9; call f`).
- Command: `fission_cli decomp <binary> --addr <caller> --no-db`.
- Current output: `v1 = f();` and a caller with no parameters. All three
  arguments are lost.
- Failure category: silent wrong output. `verify` does not decide this shape
  (the callee call is reported as unsupported by the interpreter).

## 2. Owner Proof

- [x] Builder/materialize: `calls/call_recovery/passed_through.rs` fills
  untouched slots only for SystemV AMD64 and AArch64.

## 3. Generality / Invariant Proof

A register that nothing has written since function entry, below a slot the
block loads for the call, holds an argument of the call, provided the
convention numbers integer slots apart from floating-point ones and leaves no
register unused for alignment. RV64 LP64D and LoongArch64 LP64D satisfy this
for scalar integer arguments. 32-bit conventions (even-pair alignment), and
PowerPC64 and MIPS (a floating-point argument consumes an integer slot), do
not and stay excluded.

ISA-agnostic check (ADR 0009): the condition names calling conventions because
the property is a property of the convention; no new rule is added.

## 4. Risk And Ownership Check

- Existing owner extended; no new pass, helper, dependency or telemetry.
- Known limit: a 2*XLEN-aligned variadic argument skips a register on RV64.
- Not covered: a call whose every argument passes through with no load.

## 5. Validation Matrix

- `passed_through::tests::riscv64_passes_an_untouched_first_register_on`
  fails without the change.
- `cargo nextest run -p fission-pcode -p fission-dir`.
- Before and after `decomp` of the synthetic RV64 program.
- FreshBench: not measured, no M2 corpus frozen yet.

## 6. AI Review / Prompt Firewall

No separate model was asked for advice. The defect came from an agent audit and
was reproduced before the change.

## 7. Review Notes

No binary, function or address condition in production code.
