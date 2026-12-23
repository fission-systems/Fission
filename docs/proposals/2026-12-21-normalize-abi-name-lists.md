# Decompiler Change Proposal: normalize name lists read the ABI facts

Tracking: #2753 (zero x86 fallback, plan 1 task 6). Plan:
`docs/superpowers/plans/2026-12-21-multi-arch-no-x86-fallback-decompiler.md`. Builds on
`docs/proposals/2026-12-21-abi-register-facts-for-normalize.md` (task 5).

## 1. Baseline Row Anchor

- Binary: `crates/fission-dir/fixtures/multi_arch_{calls,core}_{ppc32,ppc64,ppc64le,s390x,mips64le}_o2.elf`
  (sources `multi_arch_calls.c`, `multi_arch_core.c`, zig cc 0.15.2, `-O2`), and the FreshBench
  sample set for i686 and armv7.
- Function: the `_start` entries (PowerPC and s390x read their stack pointer), the MIPS64 callers
  `call6` and `call_mixed` (return through `v0`), and large functions whose memory slots sit on a
  register base.
- Corpus row or benchmark command: `fission_cli decomp <elf> --all`; `freshbench sample run`.
- Current output summary: three normalize passes decided a register's role from x86-shaped name
  lists, applied to every architecture.
  - Return folding (`cleanup/utils.rs`): `al ax eax rax r0 x0 v0 a0 w0` were return registers.
    PowerPC `r3`, SPARC `o0`, s390x `r2` and LoongArch `a0`'s neighbours were not; MIPS `a0` and
    ARM `r0` were listed on every architecture, including the ones where they carry arguments only.
  - Binding rescue (`cleanup/temp_var/binding_recovery.rs`): a used but undeclared name starting
    with `r` or `e` got a declaration unless it was `rsp`, `rbp`, `esp` or `ebp`. PowerPC `r1` and
    s390x `r15` (stack pointers) were declared as value registers (`uint r1;` in `_start`, then
    `local_40 = r1;` read it uninitialized).
  - Memory-slot surfacing (`memory/slots.rs`): a slot base was cheap (surfaced in large functions,
    and trusted as stable for a hoisted alias initializer) when it was `esp ebp rsp rbp`, one of the
    i386 registers `eax ecx edx ebx esi edi`, or a `param_`/`local_` name. ARM `sp`, MIPS `sp` and
    every non-x86 frame pointer were not cheap.
- Semantic cases passed / total: unchanged (section 5).
- Failure category: x86 fallback (architecture data read from x86 names).

## 2. Owner Proof

- [ ] SLEIGH/raw p-code:
- [x] Builder/materialize: `abi_register_names` (task 5) also lists the low parts of each
  return register (`eax`, `ax`, `al` of `rax`), read from the register model.
- [x] Normalize: the three passes read `PreHirFunction::abi_register_names`.
- [ ] Structuring:
- [ ] Type/data recovery:
- [ ] Printer:
- [ ] Benchmark/automation:

Evidence:

```text
cleanup/utils.rs (before):      fn is_abi_return_register_name(name) -> matches!(name, "al" | "ax" | "eax" | "rax"
                                  | "r0" | "x0" | "v0" | "a0" | "w0")
binding_recovery.rs (before):   name.starts_with('r') || name.starts_with('e')
                                  => name != "reg" && name != "rsp" && name != "rbp" && name != "esp" && name != "ebp"
memory/slots.rs (before):       fn is_cheap_slot_base: matches!(name, "esp" | "ebp" | "rsp" | "rbp" | "eax" | "ecx"
                                  | "edx" | "ebx" | "esi" | "edi") || param_ || local_
```

## 3. Generality / Invariant Proof

Generalized rule:

```text
1. A return register is one the convention returns in, by any of its low-part names (the
   name a body uses for the width it writes). The builder reads them from the register model.
2. The stack and frame pointers address the frame; they are never rescued as value registers.
   This is the rule x86 already followed for rsp/rbp/esp/ebp, now from the convention.
3. A memory-slot base is cheap when it anchors the frame: the convention's stack or frame
   pointer, or a parameter or stack-home name. The i386 value registers leave the list; a slot on
   one is still surfaced in a small function, and the hoisting check's existing fallbacks are
   unchanged.
4. Missing facts mean "unknown": no name is a return register, no name is excluded from
   rescue, and only parameter and stack-home names are frame anchors.
```

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] The three name lists are gone; `scripts/test/x86_fallback_literals.baseline` loses 16 lines.
- [x] ISA data comes from the convention (task 5 facts) and the register model.
- [x] Synthetic tests state each shape without a compiler tuple or function name.

Comparable coverage:

- Similar shape 1: PowerPC `r3` and SPARC `o0` returns, x86-64 `eax` (existing tests, now with
  x86-64 facts).
- Similar shape 2: PowerPC `r1` against x86 `rsp` (binding rescue).
- Similar shape 3: MIPS `sp`/`s8` slots, an i386 `ecx` the body never writes, and the same
  register once the body writes it.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior: the same three passes; each list
  is replaced in place.
- Shared analysis/substrate candidate:
  - [ ] CFG / dominance / postdominance fact
  - [ ] Def-use / reaching-definition fact
  - [x] Type constraint / calling-convention fact (task 5 facts)
  - [ ] Memory alias / stack-slot fact
  - [ ] P-code semantic contract
  - [ ] None; owner-local rule is justified
- New pass/helper/metric: `AbiRegisterNames::is_stack_or_frame_pointer` and
  `abi_param::contains_name`; `CleanupStmtOptions::return_values` carries the return names into
  the statement cleanup. No pass, no metric.
- New or changed owner-to-owner dependency:
  - [x] None.
- Telemetry impact: none.
- Known cases that must not change: x86-64 and i386 return folding through `rax`/`eax`/`ax`/`al`
  (the existing tests now pass x86-64 facts); `rsp`/`rbp`/`esp`/`ebp` are still never rescued.
- Intended x86 changes: i386 also folds through `st0`, its float return register, which the old
  list missed; and a slot on `eax`..`edi` is no longer cheap.

Known limits, left for later work:

- Treating "a register the body never assigns" as cheap (it holds its entry value, as a
  parameter does) would keep the i386 `ecx` slots and extend them to every ISA. It was tried and
  dropped: the builder gives a global read the same register-like binding (`tmp_<addr>`, recorded
  only in the builder's `global_entry_read_names`), so normalize cannot tell the two apart, and the
  rule hoisted a global read above a call (x86-64 `slot_a0 = tmp_43d4a0 + 160;` declared before a
  call, the field read after it). It needs that builder fact carried into PreHIR first.
  `a_global_the_body_never_assigns_is_not_a_cheap_slot_base` pins the hazard.

- Binding rescue still admits only names starting with `r` or `e`, so MIPS, RISC-V and AArch64
  register names (`v0`, `a0`, `x8`) are never rescued. That test is a separate x86/ARM-shaped
  heuristic, not part of this list.
- A `_start` that reads its stack pointer (`local_40 = r1;` on PowerPC, `p = r15 + 80;` on
  s390x) now leaves the register undeclared, as x86 already did for `esp` (48 of the 54 sample
  functions that read `esp`). The read is an unresolved frame address either way; naming it as a
  frame coordinate is a builder follow-up.

## 5. Validation Matrix

- [x] Targeted invariant test:
  - Command: `cargo nextest run -p fission-midend-normalize -E 'test(/return_r3_is_folded|return_o0_is_folded|not_a_return_value|r1_is_not_declared|cheap_slot/)'`
    and `cargo nextest run -p fission-pcode low_part_views`.
  - Expected signal: all pass. With the three old lists put back, `ppc32_return_r3_is_folded`,
    `sparc_return_o0_is_folded`, `ppc_r1_is_not_declared_as_a_register_binding` and
    `sp_based_slot_is_a_cheap_slot_on_mips` fail, while the existing x86 return tests still pass.
    `builder_lists_the_low_part_views_of_the_return_register` listed only `rax` (and `xmm0_qa`)
    before.
- [x] Crate-level gate (MEASURED): `cargo nextest run -p fission-midend-normalize` 1067 passed;
  `-p fission-pcode -p fission-midend-prehir -p fission-midend-core -p fission-cspec` 2277 passed,
  3 skipped.
- [x] Focused rows (MEASURED, `decomp --all`, task 5's CLI against this change):

  | fixtures | change |
  |---|---|
  | calls ppc32/ppc64/ppc64le, core ppc32/ppc64/ppc64le, calls/core s390x | `_start` loses its `r1`/`r15` declaration (rule 2) |
  | calls mips64le `call6`, `call_mixed` | `uint v0_sub32 = callee6(...); return (long long)(int)v0_sub32;` instead of `xVar15 = ...; return (long long)(int)(long long)(unsigned long long)(uint)xVar15;` |
  | core mips64le | one cast fewer in a return: `(long long)(int)(unsigned long long)(uint)(...)` |
  | every other fixture, x86 included | byte-identical |

- [x] Verify (MEASURED, all 121 manifest fixtures, macOS, `verify_gate.py run` + `delta` against
  task 5's CLI): no per-function change across 912 tier results; `check`: no new divergence, all
  52 baseline entries reproduce.
- [x] Smoke or automation sample (MEASURED, FreshBench sample set, 910 rows, task 5's CLI against
  this change): output changed on 16 rows (9 armv7, 7 i686), 0 regressed, 0 improved; perfect
  181 → 181, total GED 59,761 → 59,761, types perfect 277 → 277, call_args unchanged. The changes:
  - i686: slots on `ecx`/`edx` no longer surfaced in large functions (`*(uint *)(ecx + 4)` instead
    of a `slot_4` alias), with variable renumbering; one function returns its x87 value through
    the `st0` fold (`return xVar24;` for `uVar2657 = ...; return uVar2657;`, same value).
  - armv7: frame slots on `sp` surface as aliases (`*slot_4 = param_1;` for
    `*(uint *)(sp + 4) = param_1;`), with renumbering and the call-inferred prototypes that follow.
