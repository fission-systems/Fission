# Decompiler Change Proposal: stack and frame pointers through the register namer

Tracking: #2753 (zero x86 fallback, plan 1 task 4). Plan:
`docs/superpowers/plans/2026-12-21-multi-arch-no-x86-fallback-decompiler.md`.

## 1. Baseline Row Anchor

- Binary: `crates/fission-dir/fixtures/multi_arch_calls_{mips32be,mips32le,ppc32,s390x,thumbv7}_o2.elf`
  (source `multi_arch_calls.c`, zig cc 0.15.2, `-O2`).
- Function: the callees `callee6` and `callee10`, which read their arguments 5 and up from
  the caller's frame.
- Address: mips32be/mips32le `callee6` 0x20290, `callee10` 0x20338; s390x `callee6`
  0x10012c0; thumbv7 `callee6` 0x11114.
- Corpus row or benchmark command: `fission_cli decomp <elf> --all`, and
  `fission_cli verify <elf> --all --tier ground-truth --runs 64`.
- Current output summary: incoming stack arguments read through a frame pointer
  that is not on the x86 list print as raw frame offsets or memory reads.
  - mips32be `callee6`: `return iVar8 + param_1c;` (argument `f` named after its `s8` offset).
  - mips32be `callee10`: `param_1c + param_20 + (param_24 << 3) + ...`.
  - ppc32 `callee10`: arguments 9 and 10 printed as `*(uint *)(iVar2 + 24)`, `*(uint *)(iVar2 + 28)`.
  - s390x `callee6`: `*(unsigned long long *)(r15 + 160) * 6`.
- Semantic cases passed / total (MEASURED, `verify` ground truth, 64 runs per function):
  - Before the change, 13 callee functions diverged: mips32be 3, mips32le 3, thumbv7 3,
    s390x 3 and mips64le 1.
  - After the change, none of them diverges. s390x ×3 and mips64le ×1 are equivalent. mips32
    ×6 and thumbv7 ×3 are inconclusive.
- Failure category: lost or misnamed parameters (wrong prototype and body).
- Relevant observations: the stack and frame pointers were matched by register *name*
  against fixed lists.
  - The lists were mostly x86 names, with a few others added per ISA.
  - The register model in `fission-cspec` already answers the question per convention
    (`RegisterNamer::is_stack_pointer_varnode`, `is_frame_pointer_varnode`), and those
    helpers were unused here.
  - Two register moves are not `Copy` in SLEIGH: MIPS `move s8, sp` lowers as `s8 = sp | 0`
    and PowerPC `mr r31, r1` as `r31 = r1 | r1`. Pointer provenance did not follow either.

## 2. Owner Proof

- [ ] SLEIGH/raw p-code:
- [x] Builder/materialize: entry stack layout and frame-pointer establishment
  (`crates/fission-pcode/src/midend/builder/entry_analysis.rs`). Also fixed-frame and
  incoming-parameter resolution (`.../builder/memory/stack_slots.rs`), pointer provenance
  (`.../builder/dynamic_guards.rs`) and the terminator stack checks
  (`.../builder/control/terminator.rs`, `.../builder/materialize/terminators.rs`).
- [ ] Normalize:
- [ ] Structuring:
- [ ] Type/data recovery:
- [ ] Printer:
- [ ] Benchmark/automation:

Register facts come from their owner, `fission-cspec` (`RegisterNamer`), and from the p-code
IR (`PcodeOp::identity_copy_input`, `fission-pcode-ir`).

Evidence:

```text
entry_analysis.rs (before):  fn is_stack_pointer(name: Option<&str>) -> bool  // name list
                             fn is_frame_pointer(name: Option<&str>) -> bool  // name list
stack_slots.rs (before):     resolve_fixed_frame_stack_address_at matched
                             register_name(ptr) against "rsp" | "esp" | ... and
                             "rbp" | "ebp" | "fp" | ... ; the frame pointer then held
                             one address at every use
dynamic_guards.rs (before):  PointerResolver::resolve_definition followed Copy, IntAdd,
                             IntSub, PtrAdd ... but not IntOr, so `s8 = sp | 0` and
                             `r31 = r1 | r1` lost the stack provenance
```

## 3. Generality / Invariant Proof

Generalized rule:

```text
1. A function's stack and frame pointers are the registers its convention's register
   model names (RegisterNamer, by varnode). No register name string decides it.
2. A register move is an op whose output equals one input: Copy, `x | 0`, `0 | x` and
   `x | x` (PcodeOp::identity_copy_input). Pointer provenance and the prologue scan
   follow all of them.
3. A frame pointer the prologue establishes has the entry-relative address the prologue
   copies into it (measured by scan_prologue_from_pcode); its bias is that address plus
   the pointer size. It is not assumed.
4. The fixed-frame shortcut (the frame pointer holds one frame address at every use) holds
   only where a call pushes its return address (x86: `push ebp; mov ebp, esp` sets it
   before any other use). AArch64 stores the caller's x29 (`stp x29, x30, [sp, #-32]!`)
   before `mov x29, sp`, so there the shortcut would turn that saved value into a frame
   address.
5. A load that scalar SSA proves reads an entry-owned stack word in the incoming-argument
   area is that parameter, even through a register the builder's per-convention table
   does not know (PowerPC r31, s390x r11). The proof is pointer provenance over the
   lifted p-code. It is accepted only when the stack pointer under the address, followed
   through register moves and constant offsets, is at or below its entry value. A stack
   pointer above entry means the lifted body lost a stack adjustment (a decode that
   stopped early, an adjustment through a register); every address taken from it is then
   wrong.
```

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] One rule per question, read from the register model: name lists removed from
      `entry_analysis.rs`, `stack_slots.rs`, `terminator.rs` and `materialize/terminators.rs`.
      `scripts/test/x86_fallback_literals.baseline` loses 12 lines.
- [x] ISA data comes from the cspec register model and the convention table
      (`call_pushes_return_address`). x86 unique-space register views use the existing
      `unique_x86_register_name` table, through two new predicates.
- [x] Synthetic tests state the prologue and load shape, without a compiler tuple or
      function name.

Comparable coverage:

- Similar shape 1: MIPS O32 `move s8, sp` (IntOr with zero), and a load through `sp` with no
  frame pointer.
- Similar shape 2: PowerPC `stwu r1, -32(r1)` frame size and `mr r31, r1` (IntOr with itself).
- Similar shape 3: x86 `push ebp; mov ebp, esp` (the case the old list handled, bias 0) and
  the AArch64 frame record stored before `mov x29, sp`.
- Negative shape: an ARM `pop` through `mult_addr` after an `add sp` whose `sub` the body
  never shows.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior: the same functions. Each
  name-list helper is replaced by a namer query in place; no pass is added.
- Shared analysis/substrate candidate:
  - [ ] CFG / dominance / postdominance fact
  - [x] Def-use / reaching-definition fact (scalar SSA pointer provenance)
  - [x] Type constraint / calling-convention fact (register model)
  - [x] Memory alias / stack-slot fact
  - [x] P-code semantic contract (`identity_copy_input`)
  - [ ] None; owner-local rule is justified
- Why extending that owner is sufficient: the questions were already asked at the right
  place; only the source of the answer (a name list) was x86-specific.
- New pass/helper/metric: `PcodeOp::identity_copy_input` (IR), and two namer-backed
  builder predicates, `is_stack_pointer_operand` / `is_frame_pointer_operand`. No metric.
- Behavior change on x86 (MEASURED): none. `decomp --all` of the i686 and x86_64 fixtures
  is byte-identical before and after. The 71 `bootstrap_x86` tests pass. No x86 row of the
  sample set changed.
- Behavior change elsewhere (MEASURED, fixtures):
  - LoongArch64 `_start` (core): `fp - 44` passed to `acc_store` now resolves as a frame
    address. The function gets the same `stack_frame` backing the x86-64 build of the same
    source already printed (`acc_store(&stack_frame + 12, ...)` on x86-64,
    `acc_store(&stack_frame + 4, ...)` on LoongArch64). Before, the call printed
    `fp = sp; xVar7 = fp - 44;`, which dropped the `+ 0x30`.
  - The callee-saved stores in that prologue print as stores into the backing. Prologue
    cleanup is plan 1 task 5.
  - ppc32 `_start` (core): the slot names around `stwu` changed. Both before and after are
    wrong for the store of the old stack pointer: before printed `local_20 = &local_20`.
    Naming a slot that a pre-update store writes is a follow-up.
- New or changed owner-to-owner dependency:
  - [x] None
- Telemetry impact: none.
- Known cases that must not change: x86-32 and x86-64 frames (`ebp`/`rbp`, including
  `bpl`, which the namer now lists as an x86 frame-pointer view).

Known limits, left for later tasks of #2753:

- `resolve_stack_address_inner_at` keeps its per-convention register table.
- `resolve_stack_address_from_memory_op` still parses x86 operand text.
- MIPS `s8` is accepted as a frame pointer without the prologue proving it.
- A stack pointer adjusted by a register (riscv64 `_start` prints `sp + 64 - 52`) is not
  resolved.

## 5. Validation Matrix

- [x] Targeted invariant test:
  - Command: `cargo nextest run -p fission-pcode -E 'test(/arm32_pop_through_mult_addr|aarch64_saved_frame_pointer_is_not_an_address|incoming_stack_load_binds_param_5|r1_frame_size_is_tracked|ebp_frame_is_still_established|mr_frame_pointer_load|stwu_prologue_sets_the_frame_size|move_from_the_stack_pointer_establishes|ebp_frame_is_established_with_the_canonical_bias/)'`
    and `cargo nextest run -p fission-pcode-ir an_or_with_zero_or_with_itself_copies_its_other_input`.
  - Expected signal: all pass. Each test failed without its fix:
    - `mips32_fp_based_incoming_stack_load_binds_param_5` printed `param_18`.
    - `ppc32_mr_frame_pointer_load_binds_param_9` printed `*(uint *)(uVar0 + 24)`.
    - `powerpc_stwu_prologue_sets_the_frame_size` measured a frame of 0.
    - `mips_move_from_the_stack_pointer_establishes_the_frame_pointer` did not establish the
      frame pointer.
    - `aarch64_saved_frame_pointer_is_not_an_address_in_this_frame` printed
      `*stack_frame = &stack_frame + 32` before the `call_pushes_return_address` gate.
    - `arm32_pop_through_mult_addr_is_not_an_incoming_argument` printed `return param_7;`
      with parameters 1 to 8 before the stack-pointer-below-entry check.
  - Mutation checks:
    - Removing the IntOr arm from pointer provenance fails the MIPS frame-pointer test and
      the PPC test.
    - Removing the SSA parameter fallback fails the PPC test.
    - Dropping the at-or-below-entry condition fails the ARM `pop` test, while the PPC test
      still passes.
  - The plan's predicted RED for `mips32_sp_based_incoming_stack_load_binds_param_5`,
    `ppc32_r1_frame_size_is_tracked` and `x86_ebp_frame_is_still_established` did not
    happen: they model the move as `Copy`, which already worked, and pass before and after.
    The real lowering (`IntOr`) is what the RED tests above use.
- [x] Crate-level gate:
  - Command: `cargo nextest run -p fission-pcode` (and `-p fission-pcode-ir -p fission-cspec`).
  - Expected signal: 1986 passed, 3 skipped; 342 passed.
- [x] Focused rows, read against the disassembly (MEASURED, `decomp --all`):

  | target | function | before | after |
  |---|---|---|---|
  | mips32be/le | callee6 | `return iVar8 + param_1c;` | `... + ((f << 2) + (f << 1))`, `e` and `f` named |
  | mips32be/le | callee10 | `param_1c + param_20 + (param_24 << 3) ...` | `(a7 << 3) + ((a8 << 3) + a8) + ((a9 << 3) + (a9 << 1))` |
  | ppc32 | callee10 | `*(uint *)(iVar2 + 24) * 9 + *(uint *)(iVar2 + 28) * 10` | `a8 * 9 + a9 * 10` |
  | s390x | callee6 / callee10 | `*(unsigned long long *)(r15 + 160) * 6`, `r15 + 168..192` | `f * 6`; `a5` to `a9` |
  | thumbv7 | callee6 / callee10 | `uVar3`, `iVar70`, `*ptr3` for the stack arguments | `e`, `a4` to `a9` |
  | i686, x86_64, arm32, aarch64 | all | — | byte-identical |

- [x] Verify (MEASURED): `python3 scripts/test/multi_arch_parity.py` before and after
  (`docs/validation/multi-arch-parity.md`). 6 calls rows changed and no row gained a
  divergence:

  | target | before (E/D/I/U) | after (E/D/I/U) |
  |---|---|---|
  | thumbv7 | 0/3/0/3 | 0/0/3/3 |
  | s390x | 0/6/0/0 | 3/3/0/0 |
  | ppc32 | 0/3/2/1 | 0/3/3/0 |
  | mips32be, mips32le | 0/6/0/0 | 0/3/3/0 |
  | mips64le | 4/1/1/0 | 5/0/1/0 (at x86 level) |

  - The callers still diverge: their PreHIR side evaluates to no value, which is plan 2.
  - The 13 fixed functions leave `.github/verify-gate/baseline.txt`.
  - `scripts/ci/verify_gate.py check` over the 32 multi-arch manifest fixtures reports no
    new divergence and all 27 remaining entries reproducing.
- [x] Smoke or automation sample (MEASURED): FreshBench sample set
  (`corpus/m1/sample.jsonl`, 910 rows, local data; `freshbench sample run` + `sample diff`).
  The comparison is task 3's CLI against this change:

  | | before | after |
  |---|---:|---:|
  | rows scored | 904/904 | 904/904 |
  | GED perfect | 181 | 181 |
  | total GED | 59,767 | 59,767 |
  | types perfect | 277 | 277 |
  | call_args matched | 2,705 | 2,705 |
  | rows regressed / changed | — | 0 / 2 |

  - Both changed rows are armv7 Thumb functions. The prototype went from 3 to 5
    parameters, matching the source:
    - `sms_itr_u32(m, kmin, kmax, f, context)`: `ldr r1, [r7, #0x40]` reads `context`.
    - `ku_wayland_create_generic_layer(monitor, width, height, margin, anchor)`.
  - Two earlier runs of this change found regressions, both fixed here with a test:
    - 4 aarch64-gcc-O0 rows lost types-perfect: `*stack_frame = &stack_frame + 48` from the
      saved x29.
    - An armv7 Thumb function grew to 40 parameters from a `pop` after an unseen stack
      adjustment.
