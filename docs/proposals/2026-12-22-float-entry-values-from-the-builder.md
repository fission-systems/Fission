# Decompiler Change Proposal: float entry values decided by the builder

Supersedes the owner decision of
[independent-bank scalar float entry parameter promotion](2026-12-19-independent-float-entry-param-promotion.md):
its formals and their order stay, its evidence (an unassigned local with a
register's name) does not.

## 1. Baseline Row Anchor

- Binary: `crates/fission-emulator/fixtures/aarch64_control_flow.elf`, the 88
  functions whose output read a float argument register nothing had assigned,
  or named one as a formal.
- Command: `fission_cli decomp <binary> --addr <address>` for each.
- Current output summary: 87 of the 88 print at least one float register that
  nothing defines. Where the old rule did promote, it also promoted reads that
  do not see the argument.
- Semantic cases passed / total: not measured. The ground-truth tier does not
  support floating-point arguments, so `verify` cannot decide these functions.
- Failure category: lost float arguments, and wrong ones.

## 2. Owner Proof

- [x] Builder/materialize: the only stage that still has the p-code. Whether a
  read sees the caller's value, and whether it uses the number or its bits, are
  facts of the p-code and the control-flow graph. After lowering, both are gone.
- [x] Type/data recovery: debug-info names were matched to formals by index,
  although the two lists are in different orders.

Evidence, one line per defect:

```text
fmov w8, s0; and w9, w8, #0x7fffffff   ->  (uint)param_1 % 0x80000000    converts the value; the code reads the bits
bl f; ...; ret     (s0 written by f)   ->  return param_3;               no such argument
f(int n, double x, const double *w)    ->  return w * x[n] + 1.0;        names of x and w swapped
x + 1.0                                ->  param_1 + 4607182418800017408
```

## 3. Generality / Invariant Proof

```text
A read of an independent-bank float argument register is the argument if and
only if no path from the entry writes an overlapping register or makes a call
before it. An operation that computes with the operand as an integer, or moves
it out of the float registers, reads its bits; every other one reads its value.

A formal holds the value. A read of the bits, or at another width, is a load
from the formal's storage: bits1 = *(uint *)&param_1.

The argument is defined on entry, so checks that every read has a definition
must count it as defined.

Recovered formals are the integer ones, then the float ones. A declaration is
in source order. The declared types say which formal each entry is.

An integer constant that is an operand of float arithmetic, or is stored where
a float of the same width lives, is that float's bit pattern.
```

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] No rule is gated on one ISA. The bank comes from the cspec; the register
  spellings are in `fission-midend-core::abi_param`.
- [x] Tests state p-code and CFG shapes for SysV AMD64, AAPCS64, ARM hard-float
  and, as the control, Win64.

## 4. Risk And Ownership Check

- New builder module `entry_float_reads`, called from varnode lowering. The
  binding's typed origin, `NirBindingOrigin::EntryFloatRegister`, carries the
  position and width to `entry_param_promotion`, which no longer reads names.
- New normalize pass `float_constant` (`arith/float_const.rs`), run once before
  constants propagate out of typed variables and once before `float_sign`.
- New owner-to-owner dependency: none.
- Known cases that must not change: Win64 shared slots, integer formals,
  registers of the bank that the function writes first.
- Known limits:
  - A float register merged at a join is still refused by the SSA emission
    plan, which only makes integer pieces. Such reads print the register's
    name (`s0`), and a loop that accumulates a float loses its update.
  - 128-bit (`q0`) arguments are not formals.
  - A `typedef` of a float type is not recognized in a declaration; the
    numbering is then left as it was.

## 5. Validation Matrix

Before is `8ae59b362`; after is this change. Both `quick-release`.

| | before | after |
|---|---:|---:|
| 88 functions: with an undefined float-bank register | 87 | 37 |
| 88 functions: float formals in signatures | 38 | 108 |
| 88 functions: integers that look like float bit patterns | 314 | 141 |
| 88 functions: body lines | 13,978 | 13,493 |
| 88 functions: declared locals | 3,120 | 3,649 |
| 88 functions: casts | 4,820 | 4,827 |
| 58 fixtures, 1,300 functions: no undefined read | 869 | 896 |
| 58 fixtures: undefined reads | 1,461 | 1,395 |

- The number of locals went up, not down, and casts did not move. Three
  hundred of the 529 new locals are in two functions (`0x104003c`,
  `0x103fc1c`).
- Nine functions report more undefined reads than before. In those checked by
  hand the old output named a formal where the code reads a later value.
- `verify` gate: no new divergence, all 25 baseline entries reproduce, no
  per-function change in 718 tier results.
- Seven small functions compiled from known source for x86-64 and AArch64:
  `second_only`, `scale` and `clampd` (AArch64) read the right parameters now.
  `sum` (a float accumulator), x86-64 `clampd` and x86-64 `bits_of` are still
  wrong, as before.
- Each rule was broken once, and its test failed for that reason.
- Not run: the FreshBench sample set.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice? No. The change was written
  by an AI agent working in the repository.

## 7. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards:
  - [x] Confirmed
- The change does not claim semantic improvement from dashboard or benchmark-only
  edits:
  - [x] Confirmed
- Any new metric/pass/helper does not duplicate an existing owner:
  - [x] Confirmed
