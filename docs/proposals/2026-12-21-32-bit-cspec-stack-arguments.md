# Decompiler Change Proposal: 32-bit outgoing stack arguments from the cspec

Tracking: #2753 (zero x86 fallback, plan 1 task 3). Plan:
`docs/superpowers/plans/2026-12-21-multi-arch-no-x86-fallback-decompiler.md`.

## 1. Baseline Row Anchor

- Binary: `crates/fission-dir/fixtures/multi_arch_calls_{arm32,thumbv7,mips32be,mips32le,ppc32}_o2.elf`
  (source `multi_arch_calls.c`, zig cc 0.15.2, `-O2`).
- Function: the callers `call6`, `call10` and `call_mixed`, which pass 6, 10 and 6 arguments.
- Address: arm32 `call6` 0x11148, `call10` 0x111dc, `call_mixed` 0x11254; mips32be `call6`
  0x202f4, `call10` 0x203dc; ppc32 `call10` 0x202e0.
- Corpus row or benchmark command: `fission_cli decomp <elf> --name <caller>`.
- Current output summary: every 32-bit convention except x86-32 printed only the register
  arguments. arm32 and MIPS O32 printed `callee6(x, x + 1, x + 2, x + 3)` (4 of 6), ppc32
  `callee10(x, ..., x + 7)` (8 of 10). The stores that pass arguments 5 and up printed as dead
  locals (`local_8 = x + 4; local_4 = x + 5;`).
- Semantic cases passed / total: no change in `verify` (see section 5). The callers diverge
  in the ground-truth tier for a harness reason that is not this change's: the PreHIR side of
  every caller evaluates to no value (`prehir_result: null`, `synthetic_divergences`), before
  and after. That asymmetry belongs to plan 2 of #2753.
- Failure category: lost call arguments (wrong call arity).
- Relevant observations: the machine code passes them on the stack (`str r?, [sp]`,
  `str r?, [sp, #4]` on ARM; `sw $?, 0x10($sp)`, `sw $?, 0x14($sp)` on MIPS O32;
  `stw ?, 8(1)` on PowerPC).

## 2. Owner Proof

- [ ] SLEIGH/raw p-code:
- [x] Builder/materialize: call argument recovery
  (`crates/fission-pcode/src/midend/builder/calls/call_recovery.rs`,
  `recover_call_stack_args_from_block`) and its slot mapping (`AbiState::stack_argument_index`,
  `crates/fission-pcode/src/midend/abi.rs`).
- [ ] Normalize:
- [ ] Structuring:
- [ ] Type/data recovery:
- [ ] Printer:
- [ ] Benchmark/automation:

Evidence:

```text
recover_call_stack_args_from_block:
    if !is_64bit && x86_32_stack_call_args_enabled() { return x86_32 path }
    if !is_64bit { return Ok(Vec::new()) }        // every other 32-bit ABI: no stack args
AbiState::stack_argument_index:
    if !self.is_64bit { return None; }             // same gate, second copy

ARM `strd r2, r3, [sp]` (arm32 call_mixed 0x11270), raw p-code:
    u12300  = sp + 0
    u10cb00 = u12300
    *u10cb00 = r2
    u10cb00 = u10cb00 + 4
    *u10cb00 = r3
resolve_call_store_stack_address resolved `u10cb00 + 4` with u10cb00 read at the store,
where it already holds sp + 4: the second word mapped to sp + 8, slot 2, and recovery
stopped at the empty slot 1.

The same fix resolves an AArch64 pre-index save `stp x29, x30, [sp, #-0xa0]!` to slot 0,
which base double-counted and so never read. With slot 0 filled, the saves read as stack
arguments (first sample-set run: `open(param_1, 573440)` printed as
`open(param_1, 573440, x29, x30, x19, x20)` on four aarch64 rows). The generic path skipped
a callee-saved save only in x86 push form (`is_callee_saved_push_store` needs the stack
pointer moved by the saved width in the same instruction); AArch64 `stp` moves it by the
whole frame or not at all.
```

## 3. Generality / Invariant Proof

Generalized rule:

```text
An outgoing stack argument is a store, before the call in the same block, to
[SP_at_call + k] where (k + extrapop - stack_base) is a non-negative multiple of the
pointer size; its index is that quotient. stack_base and extrapop come from the cspec
(<pentry><addr space="stack" offset=...>, extrapop). A convention whose cspec has no
stack pentry gets no stack argument. Only a call that pushes its return address
(CallingConvention::call_pushes_return_address: x86) has a store of its own that is not an
argument; elsewhere a store at the call's address is an argument (MIPS lowers the delay-slot
instruction inside the `jal`). A `tmp = tmp + k` address is resolved with `tmp` as the add
reads it, not as the store reads it. A store of a callee-saved register's entry value (the
cspec's `unaffected` set; nothing on a path to the store writes the register) is a save,
not an argument, whatever instruction form wrote it: that value is the caller's, which no
C source can pass. The x86-32 path already applied this rule in three places; they now
share one helper (`stores_callee_saved_entry_value`). Without a cspec preserved set the
generic path does not apply it (fail closed).

The cspec numbers stack slot k as argument (integer register slots + k). A call that leaves
a register slot empty therefore has no stack argument, and a store at its stack pointer is
a local the caller keeps there: stack arguments are read only when every integer register
slot is filled (x86-32 keeps its own push path). This is the no-hole rule the cspec's own
parameter model applies to an unknown callee.
```

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] The rule is no longer gated on 64-bit or on one convention; x86-32 keeps its existing
      path, which owns push-based argument recovery and is not routed through this one.
- [x] ISA data comes from the cspec (stack base, extrapop) and the convention table
      (`call_pushes_return_address`).
- [x] Synthetic tests state the store/call shape without a compiler tuple or function name.

Comparable coverage:

- Similar shape 1: ARM (base 0): `str` to `[sp]`, `[sp, #4]`, and the `strd` pair.
- Similar shape 2: MIPS O32 (base 16, above the home area) and PowerPC (base 8, above the back
  chain and LR save word), including a store in a `jal` delay slot.
- Similar shape 3: AArch64 frame-record and callee-saved `stp` saves at the call's stack
  pointer, which are not arguments.
- Synthetic invariant tests: `crates/fission-pcode/src/midend/tests/cspec_stack_args.rs`.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior: the same function; the 64-bit
  path already used the cspec mapping. The change removes the 32-bit gate instead of adding
  a path.
- Shared analysis/substrate candidate:
  - [ ] CFG / dominance / postdominance fact
  - [x] Def-use / reaching-definition fact (the add resolved at its own site)
  - [x] Type constraint / calling-convention fact
  - [x] Memory alias / stack-slot fact
  - [ ] P-code semantic contract
  - [ ] None; owner-local rule is justified
- Why extending that owner is sufficient: the slot arithmetic was already cspec-driven; only
  the gate and the return-address skip were x86 assumptions.
- New pass/helper/metric: none.
- Behavior change on x86-64 and AArch64 (MEASURED, sample set): appended stack values that
  could not be arguments go away, e.g. `writeMQTTString(r15, xmm0_qa)` (a vector spill at
  `[rsp]`, SysV's second argument is `rsi`), `sub_f4d0(param_3, rax)` (an alignment
  `push rax`), `sub_121f0(4294967295, rbx, r14, r15, rbp)` (a shrink-wrapped prologue's
  pushes, which `is_callee_saved_push_store` misses outside the entry block) and
  `strlcpy(sp + 32, param_1, 1024, x29, x30, x19, x20)`. A call whose register arguments are
  not recovered at all (LoongArch64 `call10`: base `callee10(x + 8, x + 9)`, now
  `callee10()`) loses the stack values it printed in the wrong positions; recovering its
  register arguments is a separate defect (#2753 plan 3).
- Possible interaction: the stack stores still print as locals next to the call
  (`local_8 = iVar13;`); the x86-64 rule that drops pushed-argument stores is not applied to
  these ABIs. Readability follow-up, not a correctness change.
- New or changed owner-to-owner dependency:
  - [x] None
- Telemetry impact: none.
- Known cases that must not change: x86-32 and x86-64 call arguments. `decomp` of
  `call6`, `call10` and `call_mixed` on i686, x86_64 and aarch64 is byte-identical before and
  after.

Known limit, measured: arm32 and thumbv7 `call10` print 6 of 10 arguments (4 before).
Its arguments 7-9 are stored by `stm r2, {r1, r3, lr}` through `r2 = sp + 8`, and an ARM
register that holds a stack address resolves only on the Jumps selection axis
(`resolve_stack_address_inner_at`, a measured trade-off for local naming). With slots 2-4
missing, recovery stops at slot 1 and argument 10 (`[sp, #0x14]`) is not printed either.
Left for a follow-up in #2753.

## 5. Validation Matrix

- [x] Targeted invariant test:
  - Command: `cargo nextest run -p fission-pcode -E 'test(/cspec_stack_args::/)'`
  - Expected signal: 11 passed. Before the change 7 failed (4 or 8 arguments printed);
    restoring the `!is_64bit` gate fails 7 again, restoring the unconditional same-address
    skip fails `mips32_delay_slot_stack_argument_is_recovered`, and resolving the add at the
    store printed `sub_2000(1, 2, 3, 4, 5)` for `arm32_strd_pair_supplies_fifth_and_sixth_arguments`.
    `aarch64_prologue_register_saves_are_not_stack_arguments` printed
    `sub_2000(1, 2, x29, x30, x19, x20)` without the callee-saved rule in the generic path, and
    does again with that rule disabled. `a_callee_saved_push_is_not_a_stack_argument` (its
    control: no cspec preserved set, the push is an argument) still passes; its control now
    fills all six register slots, so the push is the seventh argument.
    `arm32_stack_store_is_no_argument_while_a_register_slot_is_empty` printed
    `sub_2000(1, param_4, param_4)` before the empty-slot rule and does again without it.
    `preview_recovers_win64_printf_stack_args_with_reused_addr_temp` expected
    `printf(fmt, 15, 10, 15, 20)` with `r9` never written: `[rsp+0x20]` is the fifth Win64
    argument, not the fourth (the full fixture above it passes `fibonacci(10)` in `r9`). The
    fixture now writes `r9` and expects `printf(5368725504, 15, 10, 55, 15, 20)`.
- [x] Crate-level gate:
  - Command: `cargo nextest run -p fission-pcode`
  - Expected signal: 1976 passed (includes the 71 `bootstrap_x86` tests, which passed before
    and after).
- [x] Focused rows: call sites counted against the machine code (MEASURED, `decomp --name`):

  | target | caller | arguments in the code | printed before | printed after |
  |---|---|---:|---:|---:|
  | arm32 | call6 / call10 / call_mixed | 6 / 10 / 6 | 4 / 4 / 4 | 6 / 6 / 6 |
  | thumbv7 | call6 / call10 / call_mixed | 6 / 10 / 6 | 4 / 4 / 4 | 6 / 6 / 6 |
  | mips32be | call6 / call10 / call_mixed | 6 / 10 / 6 | 4 / 4 / 4 | 6 / 10 / 6 |
  | mips32le | call6 / call10 / call_mixed | 6 / 10 / 6 | 4 / 4 / 4 | 6 / 10 / 6 |
  | ppc32 | call6 / call10 / call_mixed | 6 / 10 / 6 | 6 / 8 / 6 | 6 / 10 / 6 |
  | i686, x86_64, aarch64 | all three | 6 / 10 / 6 | 6 / 10 / 6 | unchanged, byte-identical |

  The recovered values were read against the disassembly (for example arm32 `call6`:
  `callee6(x, x + 1, x + 2, x + 3, iVar13, iVar24)` with `iVar13 = x + 4`, `iVar24 = x + 5`).
- [x] Verify: `python3 scripts/test/multi_arch_parity.py` before and after: no verdict changed
  on any of the 32 rows (the callers' divergence is the harness asymmetry above).
- [x] Smoke or automation sample: FreshBench sample set (`corpus/m1/sample.jsonl`, 910 rows,
  48 binaries; `freshbench sample run` + `sample diff`, local data), base CLI built at
  9aa382dc7 against this change (MEASURED):

  | | base | after |
  |---|---:|---:|
  | rows scored | 904/904 | 904/904 |
  | GED perfect | 180 | 180 |
  | total GED | 58,853 | 58,866 |
  | call_args matched (calls) | 2,619 | 2,635 |
  | rows with output changed | | 47 (armv7 32, x86_64 12, aarch64 3) |
  | rows with fewer matched calls | | 0 |

  `sample diff`: 0 regressed, 0 improved, 2 uncertain, 1 changed otherwise. The two
  uncertain rows (armv7 gcc `-O0`/`-Os` `tg_css_gen`, GED +6/+7, bounds overlapping) now
  print 8 of the 9 arguments of `ku_draw_rounded_rect(bm, 0, 0, w, h, radius, blur, color,
  shadow_color)` (4 before): more argument expressions, more nodes. The first run, before
  the callee-saved and empty-slot rules, put saved registers on four aarch64 rows and a local
  on one armv7 call (`g_strfreev(r0_6, (uchar)xVar285)`); both are gone.
- [ ] Boundary audit: no new pass, helper or dependency.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice?
  - [x] No

## 7. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards:
  - [x] Confirmed
- The change does not claim semantic improvement from dashboard or benchmark-only edits:
  - [x] Confirmed
- Any new metric/pass/helper does not duplicate an existing owner:
  - [x] Confirmed
