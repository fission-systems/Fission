# Decompiler Change Proposal: ABI register facts for normalize

Tracking: #2753 (zero x86 fallback, plan 1 task 5). Plan:
`docs/superpowers/plans/2026-12-21-multi-arch-no-x86-fallback-decompiler.md`.

## 1. Baseline Row Anchor

- Binary: `crates/fission-dir/fixtures/multi_arch_calls_{mips32be,mips32le,mips64le,ppc32,ppc64,ppc64le,riscv32,riscv64,loongarch64}_o2.elf`
  and the matching `multi_arch_core_*` fixtures (sources `multi_arch_calls.c`, `multi_arch_core.c`,
  zig cc 0.15.2, `-O2`).
- Function: every function with a frame. Anchor: mips32be `callee6` at 0x20290, whose prologue
  is `addiu sp, sp, -8; sw ra, 4(sp); sw s8, 0(sp); or s8, sp, zero`.
- Corpus row or benchmark command: `fission_cli decomp <elf> --all`.
- Current output summary: the prologue's saves of the return address and the callee-saved
  registers print as statements of the source.
  - mips32be `callee6`: `local_4 = ra; local_8 = s8;` before the body.
  - riscv64: `local_8 = ra; local_10 = s0;` in every function with a frame.
  - loongarch64: `local_8 = ra; local_10 = fp;`.
  - ppc32: `local_20 = r1; local_4 = r31;` (the back chain and the frame pointer).
- Semantic cases passed / total: unchanged by this proposal (see section 5).
- Failure category: frame scaffold printed as program statements.
- Relevant observations: prologue cleanup (`crates/fission-midend-normalize/src/idioms/prologue.rs`)
  decided "callee-saved" from one name list, `CALLEE_SAVED_REGS`.
  - The list mixed x86-64, AArch64 and ARM32 names, and applied all of them to every
    architecture. It had no MIPS, RISC-V, LoongArch, PowerPC or s390x name, so no save on
    those targets was ever recognized.
  - Mixing made it wrong on the architectures it covered too:
    - x86-64 `r10` and `r11` are caller-saved scratch registers, listed because ARM's `r10`
      and `r11` are callee-saved.
    - ARM `r12` (ip) is a caller-saved scratch register, listed because x86-64's `r12` is
      callee-saved.
    - PowerPC `r4` to `r10` carry arguments 2 to 8, listed because of ARM's `r4` to `r10`.
  - The calling-convention tables (`CallingConvention::callee_saved_register_names`), the
    cspec (`<unaffected>`) and the register model (return-address register, stack and frame
    pointers) already hold the right answer per convention. Normalize had no access to them.

## 2. Owner Proof

- [ ] SLEIGH/raw p-code:
- [x] Builder/materialize: the builder fills the facts once per function
  (`abi_register_names` in `crates/fission-pcode/src/midend/builder/mod.rs`, at both
  `PreHirFunction` construction sites).
- [x] Normalize: prologue cleanup reads them (`is_callee_saved` in
  `crates/fission-midend-normalize/src/idioms/prologue.rs`).
- [ ] Structuring:
- [ ] Type/data recovery:
- [ ] Printer:
- [ ] Benchmark/automation:

The facts are data, carried on the function: `AbiRegisterNames` in `fission-midend-core`
(beside `FloatParamReg`), as `PreHirFunction::abi_register_names` in `fission-midend-prehir`.
The per-ABI stack and frame pointer name tables move into `RegisterNamer::stack_pointer_names`
and `RegisterNamer::frame_pointer_names` (`fission-cspec`), which the existing varnode
predicates now read. One table, two readers.

Evidence:

```text
prologue.rs (before):  const CALLEE_SAVED_REGS = ["rbx", "rbp", "rsi", "rdi", "r12" .. "r15",
                         "x19" .. "x30", "r4" .. "r11", "lr", "ebx", "ebp", "esi", "edi"]
                       fn is_callee_saved(name, cc): SysV rsi/rdi special case, then the list
prologue.rs (after):   fn is_callee_saved(name, names: &AbiRegisterNames) -> bool
                         { names.is_preserved(name) }
```

## 3. Generality / Invariant Proof

Generalized rule:

```text
1. A register is preserved across calls when the function's convention says so: its
   calling-convention table, its cspec <unaffected> list, its return-address register
   (a prologue saves it before a call clobbers it), and its frame pointer. No name list
   in normalize decides it.
2. A prologue saves whole registers. A listed view of another listed register (i386 `bh`,
   `bl` and `bx` of `ebx`; AArch64 `w19` of `x19`) is not a preserved register of its own.
   The register model's spans decide what is a view.
3. Missing facts mean "unknown": an empty preserved set removes no save.
4. The facts enter the function fingerprint, so a cached normalize result never crosses
   conventions.
```

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] One rule, read from the convention's data: `CALLEE_SAVED_REGS` and the SysV
      `rsi`/`rdi` special case are gone (the SysV table never lists them).
      `scripts/test/x86_fallback_literals.baseline` loses 7 lines.
- [x] ISA data comes from the calling-convention table, the cspec and the register model.
- [x] Synthetic tests state the prologue shape, without a compiler tuple or function name.

Comparable coverage:

- Similar shape 1: MIPS O32 `sw ra, 4(sp); sw s8, 0(sp)` (end to end from p-code, and in
  normalize).
- Similar shape 2: RISC-V `sd ra, 8(sp); sd s0, 0(sp)` and LoongArch `st.d ra; st.d fp`
  (fixtures).
- Similar shape 3: the existing x86-64 and ARM tests, now given their convention's facts.
- Negative shapes: a PowerPC argument-register spill (`local_8 = r4`), unknown facts, and the
  i386 `bh` view.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior: the same pass. The list is
  replaced by facts in place; no pass is added.
- Shared analysis/substrate candidate:
  - [ ] CFG / dominance / postdominance fact
  - [ ] Def-use / reaching-definition fact
  - [x] Type constraint / calling-convention fact (convention table, cspec, register model)
  - [ ] Memory alias / stack-slot fact
  - [ ] P-code semantic contract
  - [ ] None; owner-local rule is justified
- Why extending that owner is sufficient: the pass asked the right question; only the
  source of the answer was a cross-architecture name list.
- New pass/helper/metric: `AbiRegisterNames` (data), the builder helper
  `abi_register_names`, and the namer methods `stack_pointer_names`, `frame_pointer_names`
  and `return_target_name`. No pass, no metric.
- New or changed owner-to-owner dependency:
  - [x] None. Normalize already receives convention data on `PreHirFunction`
    (`float_param_regs`, `int_param_offsets`).
- Telemetry impact: none.
- Known cases that must not change: x86-64 and i386 saves of `rbx`/`rbp`/`r12`-`r15` and
  `ebx`/`ebp`/`esi`/`edi`; Win64 `rsi`/`rdi`; ARM `push {r4-r11, lr}`.

Known limits, left for later work:

- `remove_orphaned_slot_epilogue_restores` deletes `reg = slot` whenever the slot has no
  named write, without checking that nothing reads `reg` afterwards. The old list hid this
  on x86-64 `r10`/`r11` (see section 5), and the i386 views would have exposed it (`bh`, which
  rule 2 now keeps out). A fix that requires no later read is ready, but it uncovers an older
  builder bug: in `mov edi, ebx; pop rbx; jmp fsync` the copy `rdi = rbx` is forwarded across
  the `pop`, so the PreHIR reads `rbx = local_8; return fsync(rbx);`. Deleting the restore
  hides that bug today. The two fixes belong together, in their own change.
- A slot-form save/restore pair (`local_4 = ra; ... ra = local_4;`) is not removed: the save
  is read by the restore. The fixtures show saves without restores, which this change
  removes.

## 5. Validation Matrix

- [x] Targeted invariant test:
  - Command: `cargo nextest run -p fission-midend-normalize prologue` and
    `cargo nextest run -p fission-pcode -E 'test(/abi_register_names|subregister_views|mips32_prologue_saves/)'`.
  - Expected signal: all pass. Each test failed without its fix:
    - `mips32_prologue_saves_of_ra_and_s8_are_not_printed` printed `local_4 = ra; local_8 = s8;`.
    - `removes_a_mips_ra_and_s8_entry_save`, `keeps_a_ppc32_argument_register_spill`,
      `unknown_facts_keep_every_save` and `keeps_sysv_rdi_rsi_entry_stores` fail with the old
      list put back into `is_callee_saved`.
    - `builder_fills_mips32_abi_register_names_from_cspec` and the MIPS end-to-end test fail
      when the builder fills empty facts or drops the return-address register.
    - `builder_leaves_subregister_views_out_of_the_preserved_set` listed `bh`, `bl`, `bx`, `si`
      and `di` before rule 2.
- [x] Crate-level gate: `cargo nextest run -p fission-pcode -p fission-midend-normalize
  -p fission-midend-prehir -p fission-cspec -p fission-midend-core`.
- [x] Focused rows (MEASURED, `decomp --all`, task 4's CLI against this change):

  | fixtures | statements removed | statements added |
  |---|---:|---:|
  | calls mips32be, mips32le | 16 each (10 saves) | 3 each |
  | calls mips64le | 17 (15 saves) | 2 |
  | calls loongarch64 | 17 (12 saves) | 3 |
  | calls riscv32, riscv64 | 6 each (saves) | 0 |
  | calls ppc32 / ppc64 / ppc64le | 2 / 2 / 1 | 0 |
  | core mips32be, mips32le, mips64le, ppc32, riscv32, riscv64, loongarch64 | 2 each (saves) | 0 |
  | i686, x86_64, aarch64, arm32, thumbv7, s390x, sparc64; core ppc64, ppc64le | — | byte-identical |

  - Besides the saves, the removed statements are the dead `s8 = sp` frame setup and dead
    `ra = <constant>` link writes. MIPS `call6` now returns
    `v0_1 + iVar1 + v0_2` instead of going through the saved `s1`.
  - The added statements are the same expressions under fresh names (`xVar0 = call6();`
    instead of `xVar16 = call6();`).
- [x] Verify (MEASURED): `python3 scripts/test/multi_arch_parity.py` with this change gives the
  same counts as task 4 on all 32 rows (10 at x86 level), so `docs/validation/multi-arch-parity.md`
  is unchanged.
- [x] Smoke or automation sample (MEASURED): FreshBench sample set
  (`corpus/m1/sample.jsonl`, 910 rows, local data; `freshbench sample run` + `sample diff`),
  task 4's CLI against this change:

  | | before | after |
  |---|---:|---:|
  | rows / scored | 910 / 904 | 910 / 904 |
  | perfect (GED 0) | 181 | 181 |
  | total GED on the 904 rows scored in both | 59,767 | 59,761 |
  | types perfect | 277 | 277 |
  | call arguments matched | 2,705 | 2,705 |

  4 of 910 rows changed: 0 regressed, 2 uncertain, no x86-32 row. Each was read against both
  outputs:
  - x86-64 (gcc `-O2`, `mouse_apply_one_config`): the old list's ARM names `r10`/`r11`
    deleted the loads `r10 = local_138` and `r11 = local_138`, and the output then read both
    registers with no definition (`if (r10 <= 0)`). Now the load precedes the read
    (`iVar1189 = local_138; if (iVar1189 <= 0)`).
  - armv7 (clang `-O2`, `HDNes_RecordLine`): the old list's x86-64 name `r12` deleted
    `r12 = local_2` on ARM, where `r12` is a scratch register; the output read `r12` with no
    definition. Now `uVar1210 = local_2` precedes the read.
  - armv7 (clang `-O1`, `mouse_event`, uncertain, GED 230 to 223): pointer temporaries are
    renamed and one address computation prints.
  - armv7 (clang `-O1`, `client_update_wmhints`, uncertain, GED 58 to 59): a load chain
    through ARM `r12` now prints, and it ends in an empty branch
    (`iVar3 = ptr10[1]; if (iVar3) { if (!*ptr10) { } }`). The parameter prints as `ptr17`
    instead of `param_1`. The old list deleted those loads only because it took ARM `r12` for
    x86-64's callee-saved `r12`. Removing a branch that only loads is generic dead-code
    cleanup and is left for later work.
  - An earlier build of this change also had the orphaned-restore fix described in section 4.
    It changed 15 more rows. In 3 of them the output had read a register that the function
    never defines (i686 `ebx` twice, armv7 `r7`); the fix restores the load. One row
    (x86-64 `fsync(param_1)`) turned into `fsync(__fd)` with no definition of `__fd`, through
    the forwarding bug described in section 4. One more regressed by GED. That fix is not part
    of this change.

## 6. Results

See section 5.
