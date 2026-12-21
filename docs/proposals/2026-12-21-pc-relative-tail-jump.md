# Decompiler Change Proposal: a jump whose target is a constant is a direct jump

Tracking: #2753 (zero x86 fallback, plan 1 task 8). Plan:
`docs/superpowers/plans/2026-12-21-multi-arch-no-x86-fallback-decompiler.md`.

## 1. Baseline Row Anchor

- Binary: `crates/fission-dir/fixtures/multi_arch_calls_{riscv32,riscv64}_o2.elf` (source
  `multi_arch_calls.c`, zig cc 0.15.2, `-O2`).
- Function: `call6` and `call_mixed`, which end in a tail call to `callee6` / `callee_mixed`
  with six arguments.
- Corpus row or benchmark command: `fission_cli decomp <elf> --all`, `fission_cli verify`.
- Current output summary: `return ((unsigned long long (*)())(callee6))();`, a cast call
  through a function pointer with every argument dropped, and `verify` reports
  `pseudo-call '__fission_branchind' has no machine counterpart`. x86-64, AArch64 and PPC32
  print the same function as `return callee6(x, x + 1, ..., x + 5);`.
- Semantic cases passed / total: section 5.
- Failure category: tail call lost on an ISA whose tail jump is indirect in form.

RISC-V's `tail f` is `auipc t1, hi; jr lo(t1)`. It lifts to a `BRANCHIND` whose target the two
instructions compute from constants, `((hi << 12) + pc + lo) & ~1`
(`t1 = (0 << 12) + 0x11128; BRANCHIND (t1 + -84) & ~1` in `call6`). The builder resolves a
tail call's target and arguments for a `BRANCH` to a constant address (`jmp f`), and for a
`BRANCHIND` only through a register function pointer under x86 or ARM. A constant-valued
`BRANCHIND` took neither path: its target was never folded, so it left as
`__fission_branchind(target)`, and the callee's proven arity (which supplies the `a0` the caller
passes through unchanged) was looked up only for `BRANCH`.

## 2. Owner Proof

- [ ] SLEIGH/raw p-code: the lift is right; `jalr` is an indirect jump.
- [x] Builder/materialize: `control/terminator.rs` (tail-call recovery for `BRANCHIND`) and
  `calls/call_recovery.rs` (the callee prototype a tail jump consults).
- [ ] Normalize:
- [ ] Structuring:
- [ ] Type/data recovery:
- [ ] Printer:
- [ ] Benchmark/automation:

Evidence:

```text
PreHIR (before):   t1 = 69928; return __fission_branchind(t1 - 84 & 4294967294);
terminator.rs:     recover_tail_call_expr_from_branchind_target -> recover_branchind_callable_target
                   (x86 / ARM register function pointers only) or a `tmp_<addr>` name
call_recovery.rs:  exact_call_prototype_summary: `PcodeOpcode::Branch => ...`, `_ => return None`
```

## 3. Generality / Invariant Proof

Generalized rule:

```text
1. A BRANCHIND whose target folds to a constant through the single definitions reaching each
   use (copies, extensions, add/sub, and/or/xor, shifts, negate; eight steps at most) is a
   direct jump to that address.
2. A direct jump out of the function to a known entry is a tail call to it, whatever opcode
   carries it: the same name lookup, the same argument recovery and the same callee prototype
   as `jmp f`.
3. Anything else reaching the target (a load, an incoming register, several reaching writes)
   leaves it unknown, and the existing BRANCHIND paths run as before.
```

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] No convention or ISA test: the fold reads p-code operations only.
- [x] The tail call goes through the existing `jmp f` owner
  (`recover_known_external_tail_call_expr`, now `recover_external_tail_call_expr_at` for an
  address), and the prototype lookup shares `external_jump_target_name` with `BRANCH`.
- [x] Synthetic tests state the shape without a compiler tuple or function name.

Comparable coverage:

- Similar shape 1: the direct `jmp f` tail-call tests in `tests/bootstrap_x86/` (unchanged).
- Similar shape 2: the same jump with its base read from an incoming register (not folded).

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior: `recover_tail_call_expr_from_branchind_target`
  (extended in place); `infer_branch_target_address_one_step` answers the one-step `base + k`
  case for in-function targets and is unchanged.
- Shared analysis/substrate candidate:
  - [ ] CFG / dominance / postdominance fact
  - [x] Def-use / reaching-definition fact (`lookup_def_site_at`)
  - [ ] Type constraint / calling-convention fact
  - [ ] Memory alias / stack-slot fact
  - [ ] P-code semantic contract
  - [ ] None; owner-local rule is justified
- New pass/helper/metric: `constant_branch_target_address` (switch recovery; renamed
  `constant_value_at` by `2026-12-21-mips-jr-computed-mode-mask.md`),
  `recover_external_tail_call_expr_at`, `exact_call_prototype_summary_at`,
  `external_jump_target_name`. No pass, no metric.
- New or changed owner-to-owner dependency:
  - [x] None.
- Telemetry impact: none.
- Known cases that must not change: x86 `jmp f` and `jmp rax` tail calls; ARM `bx` returns and
  register tail calls; jump tables. A constant-valued `BRANCHIND` inside the function is left to
  the existing paths (the fold answers only a target outside it).
- Intended x86 change: `mov eax, imm; jmp rax` out of the function now becomes a tail call in the
  builder, with the jump as its origin, instead of in the late `deindirect` pass without one. The
  printed output is unchanged (fixtures, sample set); verify sees the origin (section 5).

Known limits, left for later work:

- The two research analyses that fold constants across the function (`cond_const`,
  `ssa_value_facts`) have no consumer; this fold follows reaching definitions only, eight steps
  deep.
- The riscv64 declaration of `callee6` is still `callee6(...)` ("parameters unknown") while the
  call passes six arguments; declaration inference is a separate owner.

## 5. Validation Matrix

- [x] Targeted invariant test:
  - Command: `cargo nextest run -p fission-pcode -E 'test(/pc_relative_indirect_jump_to_a_known_entry|indirect_jump_through_an_incoming_register/)'`.
  - Expected signal: both pass. Without the constant-target tail call,
    `pc_relative_indirect_jump_to_a_known_entry_is_a_tail_call_with_its_args` prints
    `return __fission_branchind(3840);`; without the `BRANCHIND` prototype lookup it prints
    `return callee6();`. `indirect_jump_through_an_incoming_register_is_not_folded_into_a_call`
    is a guard: an unknown base must stop the fold.
- [x] Crate-level gate (MEASURED): `cargo nextest run -p fission-pcode -p fission-decompiler` 2206
  passed, 3 skipped.
- [x] Focused rows (MEASURED, `decomp --all`, task 7's CLI against this change): riscv32 and
  riscv64 `call6` print `return callee6(x, x + 1, x + 2, x + 3, x + 4, x + 5);` (riscv64 with
  `(int)` casts) and `call_mixed` prints `return callee_mixed(...)` with its six arguments, each
  with a declaration; the other 30 fixtures are byte-identical.
- [x] Verify (MEASURED, all manifest fixtures, macOS, `verify_gate.py run` + `delta` against
  task 7's CLI): `check`: no new divergence, all 52 baseline entries reproduce. Six functions
  move on the ground-truth tier from `unsupported` to `harness`, 0 checked runs either way: the
  four RISC-V tail calls above, and two x86-64 `mov eax, imm; jmp rax` tail calls into musl's
  `libc_start_main_stage2` (`crates/fission-causal/fixtures/x64_{rfc_auth,xor_gate}_o2.elf`),
  whose printed output is unchanged. Before, the HIR side refused them (`__fission_branchind`
  has no machine counterpart on RISC-V; on x86-64 the call the late `deindirect` pass made had
  no machine call instruction). Now the call carries the jump as its origin and the HIR side
  runs, but the machine side follows the indirect jump out of the function: the harness stubs
  direct tail jumps only (`MachineFlow::tail_jumps`), which its own documentation records.
  Stubbing an indirect jump that leaves the function belongs to the verify-harness plan.
- [x] Smoke or automation sample (MEASURED, FreshBench sample set, 910 rows, task 7's CLI against
  this change): output changed on 0 of 910 functions. The sample set has no RISC-V rows (aarch64,
  armv7, i686, x86_64), so it shows only that those are unchanged.
