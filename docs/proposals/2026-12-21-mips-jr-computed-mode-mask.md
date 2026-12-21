# Decompiler Change Proposal: MIPS `jr ra` with a mask computed in a temporary is a return

Tracking: #2753 (zero x86 fallback, plan 1, closing check). Plan:
`docs/superpowers/plans/2026-12-21-multi-arch-no-x86-fallback-decompiler.md`.

## 1. Baseline Row Anchor

- Binary: `crates/fission-dir/fixtures/multi_arch_calls_{mips32be,mips32le}_o2.elf` (source
  `multi_arch_calls.c`, zig cc 0.15.2, `-O2`).
- Function: `call6`, `call10` and `call_mixed`, which return the result of a call to
  `callee6` / `callee10` / `callee_mixed`.
- Corpus row or benchmark command: `fission_cli decomp <elf> --all`, `fission_cli verify <elf>
  --all --tier ground-truth --runs 64`.
- Current output summary: `callee6(x, x + 1, ..., x + 5); return 4294967294 & ra;`. The function
  returns its own return address with bit 0 cleared. `verify` reports the HIR value against the
  machine's on every counterexample (`hir 0`, machine `-1` for `x = -1`). arm32, ppc32 and i686
  print `return callee6(x, x + 1, ..., x + 5);`.
- Semantic cases passed / total: section 5.
- Failure category: return target read as a returned value.

Task 3's anchor named this ("on mips32be/le drops 5-6 and returns `ra`"). Task 3 recovered the
arguments; the return stayed.

MIPS `jr ra` lifts as `t = -2; t = t & ra; pc = t; RETURN pc` (`Int2Comp const 2`, then `IntAnd`).
The builder knows a `RETURN`'s input is a control target when it is the return-address register
or an `IntAnd` of one with the mode-bit mask `~1`, and it checked the mask only as a literal
operand. ARM's `bx lr` writes it as a literal; MIPS computes it into the same temporary first, so
the `IntAnd` was not recognized, and the `RETURN`'s input was lowered as the returned value.

## 2. Owner Proof

- [ ] SLEIGH/raw p-code: the lift is right; the mask clears the ISA-mode bit as the manual says.
- [x] Builder/materialize: `control/terminator.rs` (`op_derives_return_target`, which decides
  whether a `RETURN` input is a control target).
- [ ] Normalize:
- [ ] Structuring:
- [ ] Type/data recovery:
- [ ] Printer:
- [ ] Benchmark/automation:

Evidence:

```text
raw p-code:     [0037] Int2Comp u0x1c00 <- const(0x2)
                [0038] IntAnd   u0x1c00 <- u0x1c00, ra
                [0039] Copy     pc      <- u0x1c00
                [0041] Return   -       <- pc
terminator.rs:  op_derives_return_target: IntAnd needs const_offset(lhs|rhs) == ~1
```

## 3. Generality / Invariant Proof

Generalized rule:

```text
1. A RETURN input that is the return-address register, or the mode-bit mask (~1) applied to a
   value that is, is a control target and never a returned value.
2. The mask is the value the operand holds at that use: a literal, or a value its reaching
   definitions compute from constants alone (the fold task 8 added for constant jump targets,
   now with Int2Comp).
3. Anything else (a load, an incoming register, several reaching writes) is not a mask.
```

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] No convention or ISA test: the rule reads p-code operations and the register namer's
  return-target register (from the cspec).
- [x] The fold is task 8's `constant_branch_target_address`, renamed `constant_value_at`
  because it now answers a mask as well as a jump target; `is_arm32_callable_mask` is renamed
  `is_mode_bit_mask`, since MIPS uses it too.
- [x] The synthetic test states the shape without a compiler tuple or function name.

Comparable coverage:

- Similar shape 1: the arm32 `bx lr` / `pop {pc}` return-target tests (literal mask, unchanged).
- Similar shape 2: task 8's constant-target tail jump (same fold, unchanged).

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior: `return_input_is_control_target`
  (extended in place).
- Shared analysis/substrate candidate:
  - [ ] CFG / dominance / postdominance fact
  - [x] Def-use / reaching-definition fact (`lookup_def_site_at`, through `constant_value_at`)
  - [ ] Type constraint / calling-convention fact
  - [ ] Memory alias / stack-slot fact
  - [ ] P-code semantic contract
  - [ ] None; owner-local rule is justified
- New pass/helper/metric: none (`Int2Comp` in the existing fold; two renames).
- New or changed owner-to-owner dependency:
  - [x] None.
- Telemetry impact: none.
- Known cases that must not change: ARM `bx lr` and `pop {pc}`; x86 `ret`; task 8's tail jumps.
- Intended change: a MIPS function whose last act is a call now ends in the call and a bare
  `return`, the shape a debug-declared return type turns into `return callee(...)`, as on x86 and
  ARM.

Known limits, left for later work:

- Without a debug-declared return type, the builder cannot tell whether a function that ends in
  a call returns that call's value, on any ISA. The PreHIR therefore returns nothing and the HIR
  returns the call's value only when DWARF declares one (`recover_tail_call_return`). `verify`
  compares the PreHIR too, so these functions stay Diverged on its tier with the HIR equal to the
  machine: the same result as x86-64 `call10`, i686 `call6`/`call10`/`call_mixed`, aarch64
  `call10` and ppc64 `call10`. That boundary belongs to the verify-harness plan.

## 5. Validation Matrix

- [x] Targeted invariant test:
  - Command: `cargo nextest run -p fission-pcode -E 'test(/mips32_jr_ra_with_a_computed_mask/)'`.
  - Expected signal: pass. With the mask read as a literal only (the code before this change),
    `mips32_jr_ra_with_a_computed_mask_is_not_a_returned_value` prints
    `sub_2000(); return 4294967294 & ra;` and fails (MEASURED).
- [x] Crate-level gate (MEASURED): `cargo nextest run -p fission-pcode` 1997 passed, 3 skipped.
- [x] Focused rows (MEASURED, `decomp --all`, task 8's CLI against this change): mips32be and
  mips32le `call6`, `call10` and `call_mixed` print `return callee6(x, x + 1, x + 2, x + 3, iVar4,
  iVar5);` (and the same for the other two, with all arguments), where they printed
  `return 4294967294 & ra;`. The outgoing stack-argument stores now print as locals, as on
  arm32. The other 30 fixtures are byte-identical.
- [x] Verify (MEASURED, `fission_cli verify <elf> --all --tier ground-truth --runs 64`): on both
  MIPS builds the three functions stay Diverged (3 of 64 checked), and now the HIR value equals
  the machine's on every counterexample; only the PreHIR (no return value) differs, as on
  i686. Gate-wide (MEASURED, all manifest fixtures, macOS, `verify_gate.py run` + `check` +
  `delta` against task 8's CLI): no new divergence, all 52 baseline entries reproduce, no
  per-function category change across 912 tier results.
- [x] Smoke or automation sample (MEASURED, FreshBench sample set, 910 rows, task 8's CLI against
  this change): output changed on 0 of 910 functions. The sample set has no MIPS rows (aarch64,
  armv7, i686, x86_64), so it shows only that those are unchanged.
