# Decompiler Change Proposal: plan 1 final-review fixes (frame bias, DWARF frame base, big-endian stack slots, saves around calls, SPARC hidden return slot)

Tracking: #2753 (zero x86 fallback, plan 1, final review). Plan:
`docs/superpowers/plans/2026-12-21-multi-arch-no-x86-fallback-decompiler.md`.

The whole-branch review of plan 1 found four regressions or gaps on non-x86 targets. Measuring
the third fix exposed a fifth, older one. Each fix below has a synthetic test that fails without
it.

## 1. Baseline Row Anchor

- Binary 1: GCC AArch64 `-O0 -g` shared object from the M1 corpus
  (`aarch64-gcc-O0/Paxa__fast_excel/libxlsxwriter.so.11`, 1306 functions).
- Binary 2: `crates/fission-dir/fixtures/multi_arch_calls_sparc64_o2.elf` (`callee10`,
  `call10`).
- Corpus row or benchmark command: `fission_cli decomp <so> --all`; `fission_cli verify <elf>
  --all --tier ground-truth --runs 64`.
- Current output summary:
  - Fixes 1 and 2: on binary 1, plan 1 changed 611 of 1306 functions. DWARF local names became
    `local_` slots: `ret`/`fseek_origin` printed as `local_10`/`__whence`, and `local_`
    references rose from 5101 to 15100 (counted the same way on both sides).
  - Fixes 3 and 5: on binary 2, `callee10` read its four stack arguments as
    `*(uint *)(sp + 2227)` through an uninitialized `sp`. `verify` reports Diverged on 3 of 4
    checked runs (machine 55, HIR 21 for all-ones arguments).
- Semantic cases passed / total: section 5.
- Failure category:
  1. Frame pointer coordinate.
  2. DWARF frame base.
  3. Sub-word stack slot on big-endian.
  4. Spurious stack arguments.
  5. cspec stack parameter base.

## 2. Owner Proof

- [ ] SLEIGH/raw p-code:
- [x] Builder/materialize:
  - `builder/entry_analysis.rs`, the prologue walk (fix 1).
  - `builder/mod.rs`, `debug_cfa_stack_offset_bias` (fix 2).
  - `midend/abi.rs` with `builder/calls/call_recovery.rs` and `builder/memory/stack_slots.rs`,
    the stack slot of an access (fix 3).
  - `builder/calls/call_recovery.rs`, `recover_call_stack_args_from_block` (fix 4).
- [ ] Normalize:
- [ ] Structuring:
- [x] Type/data recovery: `fission-cspec` `.cspec` parsing, the stack parameter base (fix 5).
- [ ] Printer:
- [ ] Benchmark/automation:

Evidence:

```text
1. AArch64 `stp x29, x30, [sp, #-32]!; mov x29, sp` lifts `sp = sp + -32`. The walk counted
   only IntSub, so `x29` sat at entry, not 32 below it, and every frame slot was off by 32.
2. `debug_cfa_stack_offset_bias` returned the frame size on ARM/AArch64 only while no frame
   pointer was established. Plan 1 now establishes it, so the DWARF frame base was lost.
3. PPC32 `stb r9, 11(r1)` stores a `char` at the end of its 4-byte slot (big-endian). The slot
   rule accepted only slot-aligned accesses, so the store and the callee's `lbz` named no slot.
4. MIPS O32 PIC `sw gp, 16(sp)` (`.cprestore`) before a four-argument call printed as a fifth
   argument. ARM `f(&s, 1, 2, 3)` with `s` at `[sp]` printed `s`'s fields as arguments 5 and 6.
5. SparcV9_32/64 `.cspec` list a `storage="hiddenret"` stack pentry (`0x40` / `0x7ef`) before
   the parameters' stack pentry (`0x44` / `0x8af`). The parser took the first stack pentry as
   the base, so SPARC64 numbered `[fp + 2227]` as `param_31`, not `a6`.
```

## 3. Generality / Invariant Proof

Generalized rules:

```text
1. `sp = sp - k` and `sp = sp + -k` move the stack pointer alike; the prologue walk counts
   both.
2. ARM and AArch64 DWARF frame bases are the CFA; the bias is the frame size whether or not a
   frame pointer is established.
3. A stack access names a slot when it starts the slot. A narrower access also names one on a
   big-endian target when it ends the slot, as an argument promoted to the slot width sits
   there. Any other access names none.
4. The callee owns its argument slots. Two kinds of store are not stack arguments: a store
   whose slot the caller reloads into the same register after the call, before writing the slot
   again (a save around the call), and a store at or above an address that an argument register
   passes (the caller's own object).
5. A `.cspec` pentry with `storage="hiddenret"` names where the hidden return pointer lives. It
   is not a parameter slot, as the register form of it already is not.
```

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] No ISA or convention branch is added.
  - Fix 2 widens an existing ARM/AArch64 arm; it does not add one.
  - Fix 3 reads the binary's byte order, which the options already carry.
  - Fix 5 reads a `.cspec` attribute.
- [x] Fix 4 reads p-code (store, load and register identity) and the cspec's parameter
  registers.
- [x] The tests state shapes without a compiler tuple, function name or address.

Rule 1 holds on x86 too. GCC i686 cleans up after a call in the entry block with `add esp, k`,
which the walk did not count. Every later `[esp + n]` in that block resolved `k` bytes too
low. In the one sample row that changed, the asm tests the list head at `[esp + 0x18]` after
three cleanups. Before the fix this printed as an unwritten `local_70`; it now prints as
`local_54`, the slot whose address the list operations take. The two stores through the
list-tail slot `[esp + 0x1c]`, before and after a cleanup, used to name two different locals;
they now name the same one.

Comparable coverage:

- Rule 4 leaves x86's `push eax; call f; pop ecx` cleanup alone: the reload fills another
  register, so the store stays an argument. The MIPS test's control pins this, and the existing
  `a_callee_saved_push_is_not_a_stack_argument` control still passes.
- x86-32 keeps its own stack-argument path.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior:
  - The x86 frame tests in `entry_analysis.rs` (`copied_negative_width_four_stack_delta_stays_signed`)
    pin the IntSub path, which is unchanged.
  - The callee-saved push filter in `recover_call_stack_args_from_block` already handled
    preserved registers; rule 4 adds the reload and object facts beside it.
- Could this hide a semantic bug? Rule 4 drops a stack argument only on positive evidence: a
  same-register reload or a register holding the address. Rule 3 maps an access that used to
  map nowhere.
- Could this increase gotos or break structuring? No structuring code changes.
- Does this introduce function-name, address, binary-path or corpus-row branches? No.

## 5. Validation Matrix

All MEASURED on the shared Mac, quick-release builds.
- t9 = plan 1 head `1433216c6`, sha256 `4d1b0ead`.
- t10b = this change, sha256 `5158d5a8`.

| Check | Result |
|---|---|
| Fix 1 `aarch64_pre_indexed_stp_then_mov_sets_the_frame_pointer_below_entry` | RED without the fix: bias 8, expected -24. GREEN with it. |
| Fix 2 `aarch64_cfa_bias_holds_with_a_frame_pointer` | RED with the guard restored: `None`, expected `Some(64)`. GREEN with the fix. |
| Fix 3 `ppc32_be_byte_store_maps_to_its_stack_slot`, `ppc32_be_byte_load_binds_param_9`, `sub_word_stack_access_maps_to_its_slot_by_byte_order` | All three RED with the old aligned-only rule, GREEN with the fix. |
| Fix 4 `mips32_pic_gp_save_reloaded_after_the_call_is_not_an_argument` | RED without the reload rule (`sub_2000(1, 2, 3, 4, 294912)`); its control keeps the fifth argument when the reload fills another register. |
| Fix 4 `arm32_local_passed_by_address_is_not_a_stack_argument` | RED without the object rule (`sub_2000(sp - 16, 1, 2, 3, 5, 6)`). |
| Fix 5 `hidden_return_stack_slot_is_not_the_stack_argument_base` | RED without the fix: base 2031, expected 2223. |
| `cargo nextest run -p fission-pcode -p fission-decompiler -p fission-midend-normalize -p fission-cspec` | 3415 passed, 3 skipped. |
| AArch64 `.so` (binary 1), all 1306 functions | t10b byte-identical to plan 1's task 3 build (`t3c`, before the regression); t9 to t10b changes 611. |
| 32 multi-arch fixtures, `decomp --all`, t9 to t10b | Only `multi_arch_calls_sparc64_o2` changes: `callee10` reads `a6`-`a9`, and `call10` passes all ten arguments. |
| `verify` sparc64 calls, 64 runs | `callee10` Diverged (3 of 4 checked) to Equivalent (64 of 64 checked). Other functions unchanged. |
| Verify gate (`run`, `check`, `delta` vs t9) | One change, `callee10` diverged to equivalent. Its baseline line is removed. Then: no new divergence, all 51 baseline entries reproduce. |
| FreshBench sample set (910 rows), t9 to t10b | 0 regressed, 1 improved, 909 unchanged; 181 perfect both sides, mean GED 66.11 to 66.10. The one row is i686 GCC `-O1` (`lxw_rich_value_assemble_xml_file`): fix 1, below. |
