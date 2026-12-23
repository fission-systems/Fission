# Decompiler Change Proposal: fold ordered-zero short-circuit flag forms

## 1. Baseline Row Anchor

- Binary: local FreshBench M1 sample set (910 rows, 904 scored; not the leaderboard)
  - `i686-gcc-O0 / HANCORE-linux__OmaQ / tests__omaq_test`
  - `aarch64-clang-O0 / aliyun__iotkit-embedded / .O__usr__bin__linkkit-example-solo`
  - `i686-clang-O0 / bmc0__dsp / dsp`
- Function / address:
  - `random_id` at `0x806db77`
  - `create_private_file` at `0x80664dc`
  - `dm_msg_ntp_response` at `0x154d0`
  - `fz_sgn` at `0x19da0`
- Corpus row or benchmark command:
  local FreshBench sample (`freshbench sample run ... --fission-cli target/quick-release/fission_cli`)
- Current output summary:
  - `random_id`: source has `if (got <= 0) return -1;`; baseline output has `if (!local_14 || local_14 < 0)` (signed flag-recovery short-circuit). GED 5 exact.
  - `create_private_file`: source has `if (written <= 0) goto done;`; baseline output has `if (!local_18 || local_18 < 0) goto block_8066597;`. GED 5 exact.
  - `dm_msg_ntp_response`: baseline output has nested `param_2 && !(param_2 < 0)` for the `payload_len > 0` guard. GED 8 exact.
  - `fz_sgn`: baseline output has `(param_1 <= 0 && param_1 != 0) ? -1 : (param_1 < 0.0 || !param_1) ? 0 : 1`. GED 15 exact.
- Failure category: O0 signed flag recovery lowers ordered compares into short-circuit `== 0 || < 0` / `!= 0 && >= 0` forms. `canonicalize_condition_expr` rewrites child `Eq(x, 0)` to `!x` and `Ne(x, 0)` to truthiness after `normalize_boolean_logic` ran, so the existing zero/ordered folds no longer match and the short-circuit CFG survives to HIR.
- Relevant benchmark/static/readability observations: FreshBench CFG treats `&&`/`||` as branch edges. The redundant short-circuit forms add branch nodes/edges absent in the source, inflate CFG GED, and print noisier conditions (`!x || x < 0` instead of `x <= 0`). This repeats across O0 and higher opt levels and across i686, x86-64, AArch64, and ARMv7.

## 2. Owner Proof

Select the owner and cite the evidence. If multiple owners are involved, list the first owner that creates the wrong fact.

- [ ] SLEIGH/raw p-code:
- [ ] Builder/materialize:
- [x] Normalize: `fission-midend-normalize/src/arith/flags_cond.rs::normalize_boolean_logic` already owns signed-zero/ordered flag folding; `fission-midend-normalize/src/pipeline/run.rs::normalize_condition_expr_after_value_normalization` owns the condition-only ordering of child `Eq`/`Ne` canonicalization and parent folding.
- [ ] Structuring:
- [ ] Type/data recovery:
- [ ] Printer:
- [ ] Benchmark/automation:

Evidence:

```text
random_id (i686-gcc-O0):
  source: if (got <= 0) return -1;
  baseline output: if (!local_14 || local_14 < 0) { return -1; }
  after:           if (local_14 <= 0) { return -1; }

create_private_file (i686-gcc-O0):
  source: if (written <= 0) goto done;
  baseline output: if (!local_18 || local_18 < 0) { goto block_8066597; }
  after:           if (local_18 <= 0) { goto block_8066597; }

dm_msg_ntp_response (aarch64-clang-O0):
  baseline output: if (param_1 && (param_2 && !(param_2 < 0))) {
  after:           if (param_1 && !(param_2 <= 0)) {

fz_sgn (i686-clang-O0):
  baseline output: return (param_1 <= 0 && param_1 != 0) ? -1
                         : (param_1 < 0.0 || !param_1) ? 0 : 1;
  after:           return param_1 < 0 ? -1 : param_1 <= 0 ? 0 : 1;
```

## 3. Generality / Invariant Proof

Generalized rule:

```text
For an ordered scalar expression x (integer, bool, float, or unknown; not
pointer/aggregate/vector) that has no side effects and reads no memory:

  (x == 0 || x < 0)  ->  (x <= 0)       and (x == 0 || x > 0)  ->  (x >= 0)
  (x != 0 && x >= 0) ->  (x > 0)        and (x != 0 && x <= 0) ->  (x < 0)

The zero test in either input may already be condition-canonicalized:
`x == 0` may be `!x`, and `x != 0` may be bare truthy `x`. Operand order is
symmetric. Keep the ordered comparison's signed/unsigned/float operator family
(Lt/Le/Gt/Ge vs SLt/SLe/SGt/SGe). Bitwise `&` is not treated as logical `&&`
truthiness (its operand can be arbitrary integer bits); the existing bitwise
`|` union of boolean zero-test/comparison operands remains safe, and
pointer/aggregate/vector, side-effecting, or memory-reading operands fail
closed.

Condition normalization must re-run normalize_boolean_logic on the parent after
the condition-only child phase has turned Eq/Ne into !x / x, so these forms and
the existing ordered Not inversions still fire.
```

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] Production condition uses expression structure and ordered comparison operators, not a calling convention, compiler tuple, or ISA enum.
- [x] ISA-specific flag facts live in builder/flag recovery; normalize only folds logical/ordered zero forms on the resulting IR.
- [x] Synthetic tests state the expression shapes without requiring a compiler tuple or function name.

Semantic notes:

- Integer/unsigned: `x == 0 || x < 0` is exactly `x <= 0`; `x != 0 && x >= 0` is exactly `x > 0` for signed and unsigned representations. Weak/strict mapping preserves the original comparison operator family.
- Floating point: `!x`, `x == 0`, and zero tests are false for NaN; both the original zero test and `x < 0`/`x > 0` are false for NaN, and the weak bound is also false for NaN, so the rewrites preserve NaN behavior. The zero/ordered forms also preserve `-0.0` as zero.
- Evaluation: `x` is required to be side-effect-free and memory-independent; the fold reduces one duplicate pure evaluation, which matches existing `normalize_boolean_logic` rules.
- Bitwise `x & (x >= 0)` is explicitly rejected because `&` only keeps the low bit of arbitrary integer `x`, unlike logical `&&` truthiness.

Comparable coverage:

- Similar shape 1: `random_id` and `create_private_file` (i686-gcc-O0, `x <= 0`).
- Similar shape 2: `dm_msg_ntp_response` (aarch64-clang-O0, `x > 0`) and `fz_sgn` (i686-clang-O0, nested float signedness guards).
- Synthetic invariant test: unit tests for `Eq || SLt`, `!x || SLt`, `Ne && SGe`, bare-truthy `x && SLe`, bitwise `&` rejection, memory-read rejection, and float/unsigned operator-family preservation.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior:
  `fission-midend-normalize/src/arith/flags_cond.rs::normalize_boolean_logic` already owns signed-zero flag folding and ordered comparison negation; `pipeline/run.rs::normalize_condition_expr_after_value_normalization` owns the condition-only rewrite order.
- Shared analysis/substrate candidate:
  - [ ] CFG / dominance / postdominance fact
  - [ ] Def-use / reaching-definition fact
  - [x] Type constraint / calling-convention fact (operand type/domain guard for pointer/aggregate/vector rejection and ordered op family selection)
  - [ ] Memory alias / stack-slot fact
  - [ ] P-code semantic contract
  - [ ] None; owner-local rule is justified
- Why extending that owner is sufficient, or why a new pass/helper is needed:
  the flag recovery already produces ordered equality/less/greater comparisons; only the condition normalization ordering and zero-test pattern coverage are missing. Extending `normalize_boolean_logic` and re-running it in the existing condition loop avoids a new pass and keeps printer/structurer semantics untouched.
- If adding a new pass/helper/metric, why existing shared analysis cannot express the invariant:
  not applicable; no new pass, metric, or dependency.
- Possible interaction with existing normalize/structuring/materialize passes:
  the fold changes boolean expressions only, preserving value/evaluation and comparison signedness; Input conditions become single compares and may simplify downstream structuring/control-flow; no expression is duplicated or reordered across statements.
- New or changed owner-to-owner dependency:
  - [x] None
  - [ ] Existing migration debt only
  - [ ] New dependency justified below:
- Telemetry impact, if any: none; no new metric.
- Known cases that must not change: bitwise `And` truthiness on non-boolean values, float NaN/`-0.0` results, pointer/aggregate/vector compares, expressions with calls or memory reads, strict/weak direction mismatches, and patterns where the two operands are not the same expression.

## 5. Validation Matrix

- [x] Targeted invariant tests:
  - Command: `cargo test -p fission-midend-normalize --lib --locked fold_signed`
  - Result: 3 passed (`fold_signed_eq_zero_or_slt_zero_to_sle`, `fold_signed_not_or_slt_zero_to_sle`, `fold_signed_nonzero_and_bounds_to_strict_compare`). Added companion tests in the same module for bitwise `&` rejection, memory-read rejection, and float/unsigned operator-domain preservation; all are part of the 1033-test crate run below.
- [x] Crate-level gate:
  - Command: `cargo nextest run -p fission-midend-normalize --lib --locked`
  - Result: 1033 passed, 0 skipped.
  - Dependent crate: `cargo nextest run -p fission-pcode --lib --locked` — 1945 passed, 3 skipped.
  - CLI decomp integration filter: `cargo nextest run -p fission-cli --test integration --locked -E 'test(/decomp_/)'` — 44 passed.
- [x] Lint/format/audits:
  - `cargo fmt --all -- --check` passed.
  - `cargo clippy -p fission-midend-normalize -p fission-pcode -p fission-cli --locked -- -D warnings -A clippy::style -A clippy::complexity` passed.
  - `python3 scripts/audit/nir_boundary_scan.py --root .`: 0 violations, 83 existing migration debt.
  - `bash scripts/check/pass_gate_patterns.sh`, `bash scripts/check/owner_boundaries.sh`, `python3 scripts/check/phase_spec_anchors.py`, `python3 scripts/check/repo_layout.py`, `python3 scripts/test/no_benchmark_fixture_refs_in_crates.py` passed.
- [x] Focused benchmark rows:
  - `random_id` `0x806db77`: `if (!local_14 || local_14 < 0)` → `if (local_14 <= 0)`; CFG GED 5 exact → 0 exact.
  - `create_private_file` `0x80664dc`: `if (!local_18 || local_18 < 0) goto ...` → `if (local_18 <= 0) goto ...`; CFG GED 5 exact → 0 exact.
  - `dm_msg_ntp_response` `0x154d0`: nested `param_2 && !(param_2 < 0)` → `!(param_2 <= 0)`; CFG GED 8 exact → 4 exact.
  - `fz_sgn` `0x19da0`: redundant nested short-circuit predicates collapse to `param_1 < 0 ? -1 : param_1 <= 0 ? 0 : 1`; CFG GED 15 exact → 7 exact.
- [x] Smoke/automation sample (local only; not a ranking):
  - Command: local FreshBench M1 sample run (48 binaries, 910 rows) compared to `latest-sample-run`.
  - Baseline: scored 904/904, GED perfect 181, mean GED 65.1162, median 12.00; `return_right_false` 467, `types.perfect` 276, params 2526/1372, locals 60878; decompile 41.8s.
  - Final (`o0zerocmp-pr-sample-run`): scored 904/904, GED perfect 183, mean GED 65.0741, median 12.00; `return_right_false` 467, `types.perfect` 276, params 2526/1372, locals 60878; decompile 35.5s (local timing includes machine variance; no timing claim).
  - 16 changed code rows; 12 changed GED values: 10 improved, 2 approximate-upper-bound anomalies (details below).
  - O0 near-miss rows improved: `random_id` 5→0, `create_private_file` 5→0, `dm_msg_ntp_response` 8→4, `set_target_msg` 14→9, `fz_sgn` 15→7, `IOT_Linkkit_Report` 78→72 (non-exact lower bound 36→24), plus `HAL_TCP_Read` below.
  - Honest caveat: `HAL_TCP_Read` (aarch64-clang-O0) old non-exact upper 63 / lower 45 / output 42 nodes/59 edges; new non-exact upper 76 / lower 39 / output 40 nodes/55 edges after removing a spurious short-circuit branch. `omaq_surface_get` (aarch64-gcc-O2) old exact 9 (15 nodes/22 edges) becomes non-exact upper 10 / lower 1 with output 14 nodes/20 edges matching source counts 14/20 after removing a spurious short-circuit branch; the budget-limited search did not settle its exact value. Both changes are semantically valid single-compare folds, and the overall exact rows improved; the two approximate report values are not claimed as GED regressions fixed by metric fitting.
- [x] Boundary audit, if a new pass/helper/dependency was added:
  - `python3 scripts/audit/nir_boundary_scan.py --root .`: 0 violations, 83 existing migration debt; no new dependency.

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
  - Synthetic invariant test command/result: normalize unit tests plus full crate nextest passed (1033 tests).

## 7. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards:
  - [x] Confirmed
- The change does not claim semantic improvement from dashboard or benchmark-only edits:
  - [x] Confirmed
- Any new metric/pass/helper does not duplicate an existing owner:
  - [x] Confirmed; extends `normalize_boolean_logic` and fixes the existing condition normalization loop order.
- Correctness note: the rewrites are value-preserving, including float NaN and `-0.0` cases, and reject bitwise `&` ambiguity plus memory-reading/side-effecting operands. They preserve the original comparison signedness family and do not duplicate or reorder side effects.
