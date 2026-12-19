# Decompiler Change Proposal: unobserved internal return value becomes void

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
return-type hint, build the binary xref database only if its disassembly and
pointer-data coverage is complete. If every reference to A is a direct call
xref (no data/jump/tail references), and every direct caller can be decoded
from the call site into a complete CFG, prove that no path after the call reads
a live ABI return carrier (integer or floating, including full-vector views of
the float return slot) before it is overwritten, clobbered by another call, or
control leaves the caller. Unknown paths, indirect branches, CallOther,
decode gaps, exports, imports, thunks, missing/non-call xrefs, observed reads,
and unresolved forwarding cycles all fail closed.

When the hint is added, build_nir_type_context sets the existing
`return_type_name = "void"` only if no return type was already supplied, and
refine_callee_summaries propagates `returns_void = true` to a callee prototype
summary only when the binary context had no existing prototype summary.
```

Carrier details:

- Integer and floating ABI return carriers are tracked independently; overwriting the integer carrier does not hide a later read of a live float carrier.
- Direct reads of a floating return carrier are treated as observed on every available float ABI slot, even if the callee body did not visibly produce a floating result (for example an optimized identity forwarding its entry argument).
- Floating-return forwarding is possible when the decoded callee body touches the floating return slot (including vector views at that slot) or contains Call/CallInd/CallOther; incomplete decode keeps both carriers conservative.
- A call result that reaches a caller `ret` with a live carrier is classified as forwarded; the resolver recurses through the caller's own callers with a cycle guard. Wrappers therefore are not mistaken for void, including a floating wrapper whose integer carrier is overwritten by its epilogue.
- Caller windows are bounded (0x4000 bytes / 512 instructions) and decoded from the call site; missing successors, duplicate/ambiguous call ops, indirect branches, CallOther, or paths leaving the window return Unknown and fail closed.
- Xref and decoded-window caches are process-wide and keyed by binary identity; the xref cache holds its lock across the one-per-binary build so parallel decompile workers do not each rebuild the whole-binary xref database.

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] Production condition uses ABI return carriers from `RegisterNamer`, direct call xrefs, pcode CFG/value uses, and `return_type_name` hints rather than a function/address/binary/compiler guard.
- [x] ISA-specific return carrier identity stays in `RegisterNamer` / cspec; no new per-ISA naming rule.
- [x] Synthetic/unit tests cover a read call result, a killed/unused call result, overwritten/clobbered results, independent integer/float carriers, 16-byte vector views of the float return slot, a diamond CFG join, forwarded return, missing successor, indirect branch, and CallOther. CLI fixtures cover unused internal void results, integer forwarding, and floating forwarding through a wrapper whose epilogue restores the integer carrier.

Comparable coverage:

- Similar shape 1: AArch64 `iotx_mc_pub_wait_list_deinit` returning untouched `ptr` with caller ignoring `x0`.
- Similar shape 2: i686 `print_effect_usage` returning branch-dependent scratch/call value with callers ignoring `eax`.
- Synthetic invariant test: caller CFG call result read vs immediately overwritten vs returned/unknown, independent float carrier, vector slot width, diamond join, plus real CLI fixtures.

Residual conservatism/tradeoff:

- A source-nonvoid internal function whose result is unobserved by every direct caller in the binary is intentionally printed `void` under this binary-level rule (the stripped binary has no source prototype to distinguish it). In the local sample this is 2 rows; both are GED-neutral in the final run.
- Because the heuristic is conservative on floating carriers, a source-void function whose body contains calls may stay value-returning when a caller path leaves the float carrier untouched and reaches a `ret` after overwriting the integer carrier. In the local sample this leaves the `print_effect_usage` anchor as `int` while fixing `iotx_mc_pub_wait_list_deinit` and 32 other source-void rows.
- An optimized leaf returning its unmodified floating argument without touching the float carrier is not provable from the body alone; direct reads of the carrier are still caught, but a forwarding wrapper whose own path overwrites the integer carrier could hide it. This is left fail-safe only as far as direct read evidence permits; it does not fabricate a value return.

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
  - [x] None (use existing `fission-static` xrefs and `fission-pcode` decode/register model already used by `facts.rs`)
  - [ ] Existing migration debt only
  - [ ] New dependency justified below:
- Telemetry impact, if any: none; no new metric.
- Known cases that must not change: exported/imported/thunk functions, functions with data/indirect/tail references, functions with explicit return-type hints, any call site that reads the return carrier (integer or float), recursive/unknown caller graphs, incomplete xref coverage, decode partial paths, indirect branches, CallOther.

## 5. Validation Matrix

- [x] Targeted invariant unit tests:
  - Command: `cargo test -p fission-decompiler --lib --locked caller_returns`
  - Result: 6 passed (`call_result_read_before_overwrite_is_observed`, `overwritten_or_clobber_after_call_is_unobserved`, `overwriting_one_return_carrier_keeps_the_other_live`, `full_vector_view_of_float_return_slot_is_tracked`, `diamond_join_with_dead_result_is_unobserved`, `live_result_at_return_is_forwarded_and_successor_read_is_observed`).
- [x] Targeted CLI fixtures:
  - Command: `cargo nextest run -p fission-cli --test integration --locked -E 'test(decomp_void_unobserved_return_cli)'`
  - Result: 2 passed. Fixtures: `crates/fission-loader/fixtures/void_unobserved_return.{c,elf}`, `crates/fission-loader/fixtures/float_forwarded_return.{c,elf}`; test module `crates/fission-cli/tests/integration/decomp_void_unobserved_return_cli.rs`.
  - Negative control 1: temporarily disabling the `build_nir_type_context` hint made `unobserved_internal_void_result_and_forwarded_value_are_separated` fail with `latch` printed as `int latch(int param_1)` returning fabricated values; restoring the hook passed 2/2.
  - Negative control 2: temporarily reverting floating-carrier call tracking/read observation (so the callee mask excluded calls and only tracked float when the mask allowed forwarding) made `floating_return_forwarded_through_a_wrapper_is_not_marked_void` fail with `void helper_float(void) { ... return; }`; restoring passed 2/2.
- [x] Crate-level gates:
  - Command: `cargo nextest run -p fission-decompiler --lib --locked`
  - Result: 211 passed, 0 skipped.
  - Command: `cargo nextest run -p fission-cli --test integration --locked -E 'test(/decomp_/)'`
  - Result: 46 passed (includes the 2 new tests).
  - Command: `cargo test -p fission-pcode --lib --locked return_value_paths`
  - Result: 7 passed.
  - Note: plain `cargo test -p fission-decompiler --lib --locked` hit the existing parallel global-state test race between `orchestration::worker::tests::a_worker_with_a_runtime_artifact_failure_answers_failure_and_carries_it` and `the_supervisor_records_a_worker_runtime_artifact_failure` (210 passed, 1 failed); the failing test passes alone and the full crate passes under nextest.
- [x] Lint/format/audits:
  - `cargo fmt --all -- --check` passed.
  - `cargo clippy -p fission-decompiler -p fission-cli --locked -- -D warnings -A clippy::style -A clippy::complexity` passed.
  - `python3 scripts/audit/nir_boundary_scan.py --root .`: 0 violations, 83 existing migration debt.
  - `bash scripts/check/pass_gate_patterns.sh`, `bash scripts/check/owner_boundaries.sh`, `python3 scripts/check/phase_spec_anchors.py` (51 anchors match), `python3 scripts/check/repo_layout.py`, `python3 scripts/test/no_benchmark_fixture_refs_in_crates.py` passed.
- [x] Focused benchmark rows:
  - `iotx_mc_pub_wait_list_deinit` `0x21954`: `long long *` with fabricated `return ptr;` became `void` with dropped returns.
  - `print_effect_usage` `0xac90`: remains `int` under the conservative floating-carrier rule (documented tradeoff above); no regression relative to baseline output.
- [x] Smoke/automation sample (local only; not a ranking):
  - Command: local FreshBench M1 sample run (48 binaries, 910 rows) with `quick-release` `fission_cli`, compared to local baseline `latest-sample-run`.
  - Baseline: scored 904/904, GED perfect 181, mean GED 65.1162, median 12.00; `return_right_false` 467, `types.perfect` 276, `params_output` 2526 / `params_right` 1372, `locals_output` 60878; decompile 41.8s.
  - Final (`entryvoid-pr-sample-run`): scored 904/904, GED perfect 190, mean GED 64.9823, median 12.00; `return_right_false` 436, `types.perfect` 276, `params_output` 2526 / `params_right` 1372, `locals_output` 60858; decompile 37.2s, scoring 7.5s (local run timing includes machine variance; an earlier draft that rebuilt xrefs per worker measured 56.6s, fixed by holding the xref cache lock across the one-per-binary build).
  - Changed rows vs baseline: 40 total. 33 source-`void` rows became `void`; 2 source-nonvoid rows became `void` (`avr_vcd_input_parse_line` GED 62 -> 62, `ss_cpy_erase_u` GED 0 -> 0; both internal, results unobserved); 5 other rows changed only through caller call-summary propagation with unchanged own return classification and unchanged GED (`MQTTSubscribe`, `ConsInit`, `main`, `data_available_for_stream`, `mk_http_session_remove`).
- [x] Boundary audit, if a new pass/helper/dependency was added:
  - `python3 scripts/audit/nir_boundary_scan.py --root .`: no new violations; no new dependency.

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
