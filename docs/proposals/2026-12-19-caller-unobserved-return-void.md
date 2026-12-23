# Decompiler Change Proposal: unobserved internal return value becomes void

> Scope narrowed before merge. The first implementation inferred on every
> format and ISA. `verify` found three new divergences, and probes found that a
> function called through its address (`adrp`+`add`), a caller reading only the
> high half of a register pair, and a returned global read were all dropped.
> Sections 3 and 5 describe the narrowed rule. The AArch64 and i686 rows in
> section 1 are **no longer inferred**; no FreshBench gain is claimed.

## 1. Baseline Row Anchor

- Binary: local FreshBench M1 sample set rows (910 rows, 904 scored; not the
  leaderboard)
  - `aarch64-clang-O0 / aliyun__iotkit-embedded / .O__usr__bin__linkkit-example-solo`
  - `i686-clang-O0 / bmc0__dsp / dsp`
- Function:
  - `iotx_mc_pub_wait_list_deinit` at `0x21954` (source: `static void iotx_mc_pub_wait_list_deinit(iotx_mc_client_t *pClient)`)
  - `print_effect_usage` at `0xac90` (source: `void print_effect_usage(const struct effect_info *ei)`)
- Corpus row or benchmark command:
  `fission_cli --no-db decomp <binary> --addr <address> --json --no-warnings`
- Baseline output summary:
  - AArch64 row prints `long long * sub_21954(long long * ptr)` ending `return ptr;` although the source is `void`; the single direct caller ignores `x0` after the call (`ldr x8, [sp, #0x18]` next).
  - i686 row prints `int sub_ac90(uint * ptr)` returning a local phi (`iVar17`), with one branch leaving a global-address scratch value in `eax` and the other leaving the result of `sub_16860`; 19 direct call sites do not read the call result.
- Semantic cases passed / total: the local sample baseline has 176 source-`void` rows with a recorded non-`void` return-type evidence. Sample baseline metrics are recorded in section 5.
- Failure category: internal `void` functions are given fabricated value returns when the compiler leaves an arbitrary scratch/argument/call result in the ABI return carrier.
- Relevant benchmark/static/readability observations: existing `PreviewBuilder::return_register_unwritten_on_a_return_path` deliberately skips return registers shared with the first argument (`x0`/`r0`), and calls count as writes; no caller return-use fact reaches the callee's return hint.

## 2. Owner Proof

- [ ] SLEIGH/raw p-code: decoded p-code correctly shows the direct call sites and return-register reads/writes.
- [ ] Builder/materialize: `PreviewBuilder::apply_preview_type_hints` already has the canonical `return_type_name == "void"` path that calls `drop_return_values`; losing return values is an existing lowering contract, so the missing fact is an interprocedural void hint, not a new lowering rule.
- [ ] Normalize:
- [ ] Structuring:
- [ ] Type/data recovery: source-level function hints (`NirFunctionHints::return_type_name`) are built in `fission-decompiler/src/facts/facts.rs`; only debug/typedb/user/structural hints fed it before. Call prototype summaries (`NirCallPrototypeSummary::returns_void`) are also built in that owner.
- [ ] Printer:
- [x] Benchmark/automation: local FreshBench sample rows prove the recurring shape across x86-64, i686 and AArch64 and gcc/clang O0..Os.

Evidence:

```text
AArch64 row:
  source: static void iotx_mc_pub_wait_list_deinit(iotx_mc_client_t *pClient)
  baseline: long long * sub_21954(long long * ptr) { ... return ptr; }
  fixed:    void sub_21954(long long * ptr) { ... }
  direct caller call-site 0x217f0:
    0x217f0 bl 0x21954
    0x217f4 ldr x8, [sp, #0x18]     ; x0 result is never read before overwrite

i686 row:
  source: void print_effect_usage(const struct effect_info *ei)
  baseline: int sub_ac90(uint * ptr) { ... return iVar17; }
  direct call sites (19) e.g. 0x2184d:
    call 0xac90
    mov dword ptr [EBP - 0xc], 0     ; eax result is not read
```

## 3. Generality / Invariant Proof

Generalized rule:

```text
For a non-import, non-export, non-thunk internal function A with no explicit
return-type hint, drop A's return only when all of the following are shown:

1. A has no caller the reference scan cannot list. The image is a linked x86-64
   ELF with section headers, the disassembly and pointer-data coverage is
   complete, every reference to A is a direct call xref, and A's address is not
   held anywhere else: any data word at any alignment, a word in code, a
   relocation value, or a table-relative 32-bit offset.
2. A's whole body was decoded.
3. A cannot return a value it read from memory outside its frame.
4. No direct caller reads, after the call, any return register A may have left
   a result in: the primary register, the float register, and the other
   registers of the cspec's output list (RDX, XMM1, x87; r1; x1), before it is
   overwritten, clobbered by another call, or control leaves the caller. A
   result still live at the caller's `ret` is forwarded: the caller must pass
   the same test.
5. No other function goes by A's call name. Call-site prototypes are keyed by
   name and names are cut at `(`, so `emit(int)` and `emit(long)` are one key.

What "clobbered by another call" means (conditions 3 and 4): GCC's `-fipa-ra`
keeps a value in a call-clobbered register across a direct call to a function
of the same program that leaves the register alone, and a retpoline thunk is a
direct call that reads `RAX`. So a direct call inside the program ends a value
only where that callee is shown, on every path and at most four calls deep, to
write over the register before reading it. An indirect call and an import
clobber by the ABI.

Anything not shown fails closed.

When the hint is added, build_nir_type_context sets the existing
`return_type_name = "void"` only if no return type was already supplied, and
refine_callee_summaries propagates `returns_void = true` to a callee prototype
summary only when the binary context had no existing prototype summary.
```

Why other formats and ISAs are excluded from condition 1: they form addresses in
pieces (`adrp`+`add`, `lui`+`addiu`, `auipc`+`addi`, `lis`+`addi`, literal
pools), relative to another base (GOTOFF, PE RVAs), or through fixup chains
(Mach-O), and the reference scan records none of these. The fact is owned by
`fission-static::analysis::xrefs::address_taken`.

Carrier details:

- The carriers are the default prototype's output registers from the cspec
  (`fission_cspec::apply::return_output_registers`), with overlapping registers
  merged, plus the x87 and full SSE registers on x86.
- A carrier other than the primary one is watched when the callee writes it.
  Every carrier is possible when the callee calls on, has an intrinsic, or
  leaves without `ret` (tail or indirect jump). The float carrier is also
  watched when the callee was not seen to write it (an identity function).
- Condition 3 is a forward dataflow over the callee: a value loaded from a
  non-frame address, or reloaded after such a value was spilled, must not reach
  the primary or float register at a `ret`, or where control leaves the body
  some other way (`jmp __x86_return_thunk`).
- Caller windows are bounded (0x4000 bytes / 512 instructions) and decoded from
  the call site; missing successors, ambiguous call ops, indirect branches,
  CallOther, or paths leaving the window fail closed.
- The reference facts and decoded windows are cached per binary.

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] Production condition uses ABI return registers from the cspec, direct call xrefs, pcode CFG/value uses, and `return_type_name` hints rather than a function/address/binary/compiler guard. The one ISA condition states which images the reference scan can see completely; it is not a semantic rule per ISA.
- [x] ISA-specific return carrier identity stays in `RegisterNamer` / cspec; no new per-ISA naming rule.
- [x] Synthetic/unit tests cover a read call result, a killed/unused call result, overwritten/clobbered results, independent integer/float carriers, 16-byte vector views of the float return slot, a diamond CFG join, forwarded return, missing successor, indirect branch, and CallOther. CLI fixtures cover unused internal void results, integer forwarding, and floating forwarding through a wrapper whose epilogue restores the integer carrier.

Comparable coverage:

- The corpus shapes in section 1 (AArch64, i686) are outside the narrowed rule.
- Inside it: the x86-64 CLI fixture (`latch`) and the synthesized images in
  `caller_returns::soundness_tests`.

Residual conservatism/tradeoff:

- A source-nonvoid internal function whose result is unobserved by every direct
  caller is printed `void` under this binary-level rule (a stripped binary has
  no source prototype to tell them apart).
- Coverage is small: in practice leaf functions of x86-64 ELF programs. A callee
  that calls on usually keeps its return, because `RDX`, `XMM0` or x87 stay live
  in some caller up to a `ret` whose own callers cannot be listed.
- A later call ends a result only if its callee writes the register first. A
  callee that returns `xor eax, eax`, begins with `push rax`, or leaves through
  a jump before writing is not shown to, so the result stays.
- A void function that ends with a loaded value in `RAX` or `XMM0` (`*dst =
  *src`), or that has a stack canary, keeps its fabricated return.
- Not checked: a preceding function falling through into A, and x86-64 large
  code model PIC, which forms addresses as GOT-relative offsets.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior:
  `fission-decompiler/src/facts/facts.rs` owns `NirTypeContext` / function hints; `fission-pcode/src/midend/builder/type_hints.rs` already consumes `return_type_name == "void"` to call `drop_return_values`; `drop_return_values` keeps a direct call return as a statement. `fission-pcode` owns call-result observation logic in `materialize/call_results.rs`.
- Shared analysis/substrate candidate:
  - [x] CFG / dominance / postdominance fact (call-site return-carrier liveness across caller CFG)
  - [x] Def-use / reaching-definition fact (return-register reads before clobber)
  - [x] Type constraint / calling-convention fact (ABI return carrier list, integer and float slots)
  - [ ] Memory alias / stack-slot fact
  - [ ] P-code semantic contract
  - [ ] None; owner-local rule is justified
- Why extending that owner is sufficient, or why a new pass/helper is needed:
  `facts.rs` already owns binary-wide type context caching and `decode_direct_callee_cached`; the new module `facts/facts/caller_returns.rs` supplies the existing void return hint without changing builder/printer semantics and reuses `fission-static` xrefs plus existing p-code decode/register naming.
- If adding a new pass/helper/metric, why existing shared analysis cannot express the invariant:
  existing `build_nir_result_facts` only covers library API signatures; no caller-to-callee return-use fact exists for stripped internal functions.
- Possible interaction with existing normalize/structuring/materialize passes:
  only functions with no explicit return hint and all direct caller sites proven not to observe the result gain the void hint; function bodies are handled by existing `drop_return_values`. Callers whose call prototype summary already has a prototype preserve it and only gain `returns_void = true` when no stronger prototype was present.
- New or changed owner-to-owner dependency:
  - [x] No new crate dependency: `fission-static` gains the address-visibility fact beside its xref scan, `fission-cspec` the return-output-register list, and `fission-pcode` re-exports the `fission-pcode-ir` space numbering.
  - [ ] Existing migration debt only
  - [ ] New dependency justified below:
- Telemetry impact, if any: none; no new metric.
- Known cases that must not change: exported/imported/thunk functions, functions with data/indirect/tail references, functions with explicit return-type hints, any call site that reads the return carrier (integer or float), recursive/unknown caller graphs, incomplete xref coverage, decode partial paths, indirect branches, CallOther.

## 5. Validation Matrix

- [x] Targeted invariant tests and CLI fixtures:
  - Command: `cargo nextest run -p fission-decompiler -p fission-static -p fission-cspec -p fission-cli -E 'package(fission-decompiler)|package(fission-static)|package(fission-cspec)|test(/decomp_/)'`
  - Result: 694 passed, 681 skipped.
  - `caller_returns` unit tests cover the caller walk, including the other half
    of a register pair on x86-64, x86-32, ARM32 and AArch64.
  - `caller_returns::soundness_tests` synthesizes one image per hazard: an
    address in unaligned data, a table-relative address, an `adrp`+`add`
    address, a caller reading `RDX`, a returned global read, a tail jump that
    leaves a result in `XMM0`, a later call that leaves `RAX` alone, a later
    call that reads it (retpoline thunk), a loaded value kept across a call, a
    loaded value leaving through `jmp`, and two functions with one call name,
    each with a case that is still inferred.
  - Negative control: with the first implementation's `caller_returns.rs` the
    first six hazard tests fail; with the sources before the later-call,
    tail-jump and call-name rules the last five fail. All fail at their hazard
    assertion.
  - CLI fixtures: `crates/fission-loader/fixtures/void_unobserved_return.{c,elf}`
    and `float_forwarded_return.{c,elf}`. Over those and the verify-gate
    fixtures (506 functions) one function is inferred `void` (`latch`).
- [x] Lint/format/audits: `cargo fmt --all --check`, clippy on the touched
  crates with `-D warnings -A clippy::style -A clippy::complexity`,
  `pass_gate_patterns.sh`, `owner_boundaries.sh`, `phase_spec_anchors.py`,
  `repo_layout.py`, `no_benchmark_fixture_refs_in_crates.py`.
- [x] `verify`: the three rows the first implementation made diverge (a `void`
  `say`, `touch` and a `free` wrapper in the gate's fixtures) are no longer
  inferred and print the same as before this change. The baseline is unchanged.
- [ ] FreshBench: not re-measured after the narrowing. The first implementation's
  sample run does not describe this rule, and no improvement is claimed.
- [x] Boundary audit: no new crate dependency.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice?
  - [x] No
- Information exposed in the AI prompt: none; no external model prompt sent.
- Redaction confirmed:
  - [x] Function names removed (not applicable; no prompt sent)
  - [x] Addresses removed
  - [x] Binary paths removed
  - [x] Corpus row ids removed
  - [x] Compiler tuple / row-identifying labels removed
- Ghidra guidance confirmed:
  - [x] Correctness/reference use only; no output-style mimicry request
- Unseen or synthetic validation evidence:
  - Patch validation pool command/result: not run.
  - Synthetic invariant tests: unit tests plus CLI fixtures above passed (including negative controls).

## 7. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards.
- The change is a conservative binary-level signature heuristic for internal functions, not a claim that machine code proves source `void`; unknown/partially decoded callers, incomplete xref coverage, and prototypes keep current behavior.
- No new pass, metric, or dependency; only the cached fact helper and existing hint consumer. `drop_return_values` continues to preserve direct call return expressions as statements, so effects of ignored call results are not dropped.
