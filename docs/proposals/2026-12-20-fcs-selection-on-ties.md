# Decompiler Change Proposal: FCS selection on ties

Status: **proposal; stage 1 (the research flag) is implemented and measured, and its
stop gate fired (section 9).** No production selection change is written until the
owner approves it and its prerequisites (section 4) are met. Follows
`docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` (ADR 0006). The experiment it
belongs to is `docs/proposals/2026-12-19-fcs-p0a-formal-spec.md` (section 12,
item 15).

**What is in `main`:** the research flag `FISSION_FCS_TIES`. The
`fission-midend-normalize` changes of section 9's later update, their three
proposals (`2026-12-21-return-type-arm-order.md`,
`2026-12-21-return-var-reaching-type.md`,
`2026-12-21-extended-int-not-address-root.md`) and the `structuring_arm` sweep
input used in sections 10 and 11 are **not merged**: they are in PR #2689. So
in `main` the order dependences of section 4 are still open.

## 0. The change in one paragraph

The owner's end goal is that FCS replaces the existing structuring. Today FCS
is offered only as one more alternative driver in
`try_alternative_structurings`, and an alternative wins only if
`StructuringQuality::improves_on_axis` says it removes gotos
(`self.gotos < baseline.gotos`, `structuring_quality.rs`). A function the
baseline already structures without a goto can therefore never be taken by any
alternative driver. The proposal is to let FCS (and only FCS, and only behind
`FISSION_FCS=1`, default off) win when its body is **no worse than the
baseline on every axis** the quality function already measures (a tie), in
addition to winning when it strictly improves. It changes **which body is
selected**, not what FCS emits.

## 1. Baseline Row Anchor

There is no single row: the symptom is a population one, so the anchors are
counts, each from a run recorded in RFC section 12 item 15.

- Binary / corpus: 12 x86-64 binaries of the pinned FreshBench M1 sample set
  (13,224 functions; dataset revision
  `15b6f2c52c379cf9361f22edaa75886602e5e1ff`), and the pinned M1 sample set
  L2 (910 rows, 48 builds, 4 ISAs).
- Command: `FISSION_FCS=1 FISSION_PREVIEW_DIAG=1
  FISSION_EXPERIMENTAL_STRUCTURING_ORACLE=1 fission_cli verify <binary> --all
  --tier concrete --runs 1` (decline census); `freshbench sample run ... --tool
  fission` per arm (sample); `fission_cli verify --all --tier ground-truth
  --runs 32` (semantics).
- Current output summary:
  - FCS was asked on 6,897 functions. **1,829 (26.5%) were rejected by the
    quality function; 1,781 of those with `worse on []`** (no axis worse, none
    better: a tie the baseline wins). The rest were declined by FCS's own
    admission (switch/indirect 23.4%, value-carrying shared `return` 20.0%,
    loops 20.0%, size 5.4%, budget 4.2%, virtual/irreducible 0.5%).
  - As a candidate (`FISSION_FCS=1`) FCS was selected on **0 of 910** sample
    rows; the 910 outputs equal the control byte for byte.
  - Forced (`FORCE=FCS`: its body is taken whenever it emits) it changed 77 of
    910 outputs (-57 total GED of 59,565, 5 rows regressed, 8 improved, 3
    uncertain, 888 unchanged); 2 of the 5 regressions lost a `switch`.
- Semantic cases passed / total: forced FCS on the 12 binaries,
  `verify --tier ground-truth --runs 32`, 13,224 functions: 15 verdicts changed
  against the control; **3 `equivalent` -> `diverged`**, each also diverging
  under a forced existing driver (DREAM) and `equivalent` under forced
  match-fold, so the cause is downstream of structuring (section 4). The other
  12 changes are not claimed as improvements (7 `diverged` -> `inconclusive`,
  2 -> `suspect`, 1 -> `unsupported`, 1 -> `equivalent`, 1 `inconclusive` ->
  `equivalent`). The control itself reports many `diverged` (134 of 393 in one
  binary).
- Failure category: selection, not emission. FCS emits a checked body on 26.5%
  of the functions it is asked about and the selection function discards it
  because nothing improves, not because anything is worse.
- Relevant observations: the forced differences are shape differences
  (condition polarity, `else` versus a trailing `return`, a lost `switch`,
  variable naming by definition order); where `verify` could decide (two
  x86-64 functions) both arms are `Equivalent` 64/64. A tie-break among
  equal-cost certificates was tried to explain the polarity and refuted (0 of
  1,200 random CFGs). **No readability or similarity claim is made or implied.**

## 2. Owner Proof

- [x] Structuring: selection among drivers lives in
      `try_alternative_structurings`
      (`crates/fission-pcode/src/midend/pass/structuring.rs`) and the quality
      predicate in `crates/fission-midend-structuring/src/structuring_quality.rs`.
- [ ] SLEIGH/raw p-code
- [ ] Builder/materialize
- [ ] Normalize (the prerequisites in section 4 live here)
- [ ] Type/data recovery
- [ ] Printer
- [ ] Benchmark/automation

Evidence:

```text
structuring_quality.rs  improves_on_axis (Jumps axis):
    self.gotos < baseline.gotos && switches >= && empty_if_shells <= && ...
-> an alternative with equal gotos is never an "improvement".

[DIAG] FCS rejected: gotos N -> N, guards N -> N max N -> N, worse on []      1,781
[DIAG] FCS rejected: ... worse on a non-empty list (45 name switches)           48
```

## 3. Generality / Invariant Proof

Generalized rule:

```text
Selection among structuring bodies is a function of the bodies' measured
quality (gotos, switches, empty-if shells, nesting depth, guard size, statement
count) and of nothing else. FCS's body may be selected when it is not worse than
the baseline's on every one of those axes ("a tie"), provided its post-layout
goto count is not higher. The rule names no function, address, binary or ISA.
```

Why "tie" is the condition and why it is not "better":

- It is the weakest condition under which replacing the baseline cannot lower
  any measured axis. It does **not** claim the output reads better. The reason
  to prefer FCS on a tie is structural, not aesthetic: FCS's body comes with a
  certificate checked by an independent checker and an optimum under a stated
  cost `(G, D, A, h)` (RFC sections 3-7), while the baseline is a heuristic
  cascade. A tie is the case where that guarantee is free.
- The test "state why the output is better without mentioning the metric"
  **cannot be passed for a tie** and this proposal does not try to. If the owner
  requires an output-quality reason, this proposal should be rejected.

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] Production condition is not gated on a calling convention / ISA enum.
- [x] ISA-specific data lives where it already does; the rule reads only the
      quality record.
- [x] Synthetic test states the CFG shape (a goto-free diamond the baseline
      already structures) without a compiler tuple or function name.

Comparable coverage:

- Similar shape 1: the 1,781 `worse on []` rejections across 12 binaries (9
  projects, both gcc and clang builds; all x86-64).
- Similar shape 2: on the sample set the forced arm changed 77 rows in all four
  ISAs (x86-64 17, i686 20, aarch64 16, armv7 24); how many of them are ties
  versus strict changes is **not measured**.
- Synthetic invariant test: a goto-free two-way diamond; the baseline and FCS
  emit different but equal-quality bodies; the selection takes FCS on the tie
  and the baseline when FCS is worse on any axis (a `switch` lost; deeper
  nesting). The test must fail with the tie rule removed.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior: the selection in
  `try_alternative_structurings` and `improves_on_axis`. Extending it is
  sufficient; no new pass, no new metric.
- Shared analysis/substrate candidate: [x] None; owner-local rule is
  justified (it reads the existing quality record).
- Possible interaction: taking a tie changes the printed code of every function
  FCS emits on. Downstream order-dependent passes then see a different arm
  order. **Measured consequences in the forced arm, which this change would
  expose on ties:**
  - Return-type recovery in `fission-midend-normalize`
    (`types/type_infer/return_type.rs`) depends on return order in two
    different places, each in one of the two functions: `rederive_return_type`
    falls back to the first textual candidate (`i32` -> `u64`), and a returned
    variable is typed by its textually first definition, which changes the
    candidate set and lets a later pass lift `u8` to `i32`. Both change
    `hir.return_type` and with it `verify` (`equivalent` -> `diverged`).
    Corrected 2026-12-21; measured in
    `docs/proposals/2026-12-21-return-type-arm-order.md`.
  - A `(int)` cast of a 32-bit register read is dropped after FCS's lowering in
    one function (`equivalent` -> `diverged`; the dropping pass is not
    identified).
  - Variable names follow the order definitions are first seen.
- **Prerequisites (blocking).** Taking ties before the first two are fixed at
  their owner adds `diverged` results (3 of 13,224 in the forced run, the
  forced run being a superset of the ties). They need their own proposals under
  ADR 0006 in `fission-midend-normalize`; this one does not touch them (the
  return-type one is `2026-12-21-return-type-arm-order.md`; it covers one of
  its two order dependences). Until
  they land, the rule can be measured behind a research flag but not shipped.
- New or changed owner-to-owner dependency: [x] None.
- Telemetry impact: the existing `[DIAG] FCS ...` lines; no new counter.
- Known cases that must not change: every function FCS declines or is worse
  on; every run without `FISSION_FCS=1` (default output byte-identical).

## 5. Validation Matrix

Stages, each a stop gate:

1. **Measure before any production selection change** (research flag only,
   default off, no behaviour without it): add `FISSION_FCS_TIES=1` beside
   `FISSION_FCS`, run the three sample arms (control, candidate with ties,
   forced) and report how many ties exist per ISA and what moves. Stop if the
   tie arm regresses any `verify` verdict that the control has `equivalent`.
2. **Prerequisites** (section 4) land under their own proposals.
3. **Ship behind the flag** only after 1 and 2; whether it ever becomes default
   is a separate owner decision and needs the whole M1 corpus, not a slice.

- [ ] Targeted invariant test:
  - Command: `cargo test -p fission-midend-structuring` and
    `cargo test -p fission-pcode --lib structuring`
  - Expected signal: the synthetic diamond test in section 3 passes with the
    tie rule and fails with it removed; the default-off test still shows no
    change without the flag.
- [ ] Crate-level gate:
  - Command: `cargo nextest run -p fission-pcode` and the touched
    `fission-midend-*` crate (nextest is not installed in the authoring
    container, so `cargo test` stands in there)
  - Expected signal: green.
- [ ] Focused benchmark row: none. A row-level improvement is **not** expected
      and is not the acceptance criterion.
- [ ] Smoke or automation sample:
  - Command: `freshbench sample run` on the L2 sample, per arm, then
    `freshbench sample diff` against the control.
  - Expected signal: go/stop only. Output hashes first, then GED, perfect
    count and failures; **no improvement is claimed from this sample.**
- [ ] Correctness:
  - Command: `fission_cli verify --all --tier ground-truth --runs 32` on the
    same 12 binaries, control versus the tie arm.
  - Expected signal: no `equivalent` -> `diverged`/`inconclusive`. A negative
    control (swap the emitted arms) must still make `verify` report `diverged`.
- [ ] Boundary audit: not applicable (no new pass/helper/dependency).

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice?
  - [x] No (this proposal was written by the same agent that ran the
        measurements; no other model was consulted)
- Redaction: nothing was sent to an outside model. The anchors above are
  corpus-level counts, not row ids; the two quoted source-level facts name
  files and symbols of this repository only.
- Ghidra guidance confirmed:
  - [x] No Ghidra output was used as a reference for any result here.
- Unseen or synthetic validation evidence:
  - Patch validation pool: none yet (stage 1 produces it).
  - Synthetic invariant test: section 3, not yet written.

## 7. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards:
  - [x] Confirmed (none exists; none is proposed)
- The change does not claim semantic improvement from dashboard or
  benchmark-only edits:
  - [x] Confirmed. It claims none.
- Any new metric/pass/helper does not duplicate an existing owner:
  - [x] Confirmed (no new metric).

## 8. What this proposal does not decide

- Whether FCS's output reads better than the baseline's. Not measured, not claimed.
- Coverage (loops, `switch`, value-carrying shared `return`: together 63% of
  the 6,897 functions FCS was asked about). That is the other half of replacement and a separate proposal.
- Anything about the whole M1 corpus (285,875 rows), which a similarity claim
  needs and which has not been run.

## 9. Stage 1 result (research flag `FISSION_FCS_TIES`, measured 2026-12-21)

`FISSION_FCS=1 FISSION_FCS_TIES=1` (both default off) lets FCS's body win when
`StructuringQuality::ties_without_regression` holds (equal gotos, no axis
worse). Same `fission_cli` build for every arm (quick-release at `d9b11c71`);
the control is `FISSION_EXPERIMENTAL_STRUCTURING_ORACLE=1` alone.

- **Default off, checked:** with `FISSION_FCS=1` and no `FISSION_FCS_TIES`, all
  910 sample rows equal the control byte for byte.
- **Sample set (L2, 910 rows; go/stop evidence only):** output changed on 57
  rows (6.3%; x86-64 12, i686 12, aarch64 16, armv7 17; 41 of them with no
  metric moving). Total GED over the 904 rows scored in both went
  59,519 -> 59,508 (-11), perfect 183 -> 183, types-perfect 277 -> 278. `ged`:
  2 regressed, 3 improved, 1 uncertain, 898 unchanged; `status.strict` and
  `status.recompile`: 0 moved. No `switch` is lost (a tie cannot lose one).
  The two regressions: one is among the five forced-arm regressions already
  recorded (a lost early `return`), the other is a third function.
  This is noise-level. No improvement is claimed.
- **Correctness (the gate):** `verify --all --tier ground-truth --runs 32`, 12
  binaries, 13,224 functions, control against the tie arm. FCS was admitted on
  a tie on 1,163 functions. Verdicts changed on **10**:

  | change | count |
  |---|---:|
  | `equivalent` -> `diverged` | **2** |
  | `diverged` -> `inconclusive` | 6 |
  | `diverged` -> `suspect` | 1 |
  | `diverged` -> `equivalent` | 1 |

  **The stop gate of section 5 ("stop if the tie arm regresses a verdict the
  control has `equivalent`") fired.** The two functions are the same two that
  diverge in the forced arm (a 32-bit-returning function in a TinyPKI build, and
  a byte-returning one in a gcc-O1 fceumm build), whose cause was measured
  there: for one, `rederive_return_type` takes the first textual return
  candidate; for the other, a returned variable is typed by its first
  definition (see section 4). Both were re-measured in the tie arm on
  2026-12-21 (candidate lists printed); `verify` was not repeated. The third
  forced-arm regression (a dropped `(int)` cast) did not appear. The
  eight `diverged` -> other changes are not claimed as improvements (the
  control reports many `diverged`; one of them also changed recovered struct
  types in the forced arm).
- **Conclusion for the proposal:** taking ties **cannot ship** while
  return-type recovery depends on arm order (prerequisite 1, section 4). That
  prerequisite has its own ADR 0006 proposal in `fission-midend-normalize`
  (`2026-12-21-return-type-arm-order.md`), which fixes only the fallback; the
  second dependence stays open.
  Section 5 stage 2 is therefore the next step, not a further FCS change.
- **Update 2026-12-21 (later, on the branch of PR #2689; not merged):** all
  three were addressed in
  `fission-midend-normalize`, each by its own ADR 0006 proposal: the
  fallback (`2026-12-21-return-type-arm-order.md`), the first-definition
  reading (`2026-12-21-return-var-reaching-type.md`) and the dropped `(int)`
  cast (`2026-12-21-extended-int-not-address-root.md`). On the same 12
  binaries (`--runs 32`): the tie arm against the control, 719 functions
  whose output differs, has no `equivalent` -> `diverged`; the forced FCS
  arm, 1,260 functions, has none either (it had 3). Not run: the sample set
  and the whole M1 corpus for either arm, so the "cannot ship" above now
  waits on that measurement, not on a known regression.
- **Not shown:** whether the 1,163 tie admissions are mostly identical bodies
  (the count includes any), per-ISA tie counts on the whole corpus, and
  anything on the whole M1 corpus.

## 10. Whole M1 corpus (measured 2026-12-21, GitHub runners)

Three dispatches of `freshbench-sweep.yml` on this branch at `21c0db30`
(285,875 rows, 48 builds, 4 ISAs, the pinned scorer), one per arm
(`structuring_arm` input): `default` run 50919237573, `fcs-ties` run
50919242043, and a third meant as the forced arm, run 50919246477. That third
run set `FISSION_FCS=1 FISSION_EXPERIMENTAL_STRUCTURING_FORCE=FCS` without
`FISSION_EXPERIMENTAL_STRUCTURING_ORACLE=1`, and a forced driver is ignored
without the oracle (`forced_driver_from`), so it measured **FCS offered as a
candidate**, not forced; it is reported as that. The arm was fixed in
`2f3f04ff`; the forced arm and its oracle control are a later run.

The per-row result files could not be fetched into the session that wrote
this (the artifact host is outside its network allowance), so the numbers
below are the per-build totals each run's report job printed, subtracted
build by build. That gives totals, not a count of changed outputs.

| arm against `default` | perfect | total distance | types perfect | scored | failed calls |
|---|---:|---:|---:|---:|---:|
| `default` (absolute) | 110,126 | 8,568,059 | 94,668 | 285,683 | 0 |
| `fcs-ties` | +2 | -39 | 0 | 0 | 0 |
| FCS as candidate | -1 | -8 | 0 | 0 | 0 |

- **Tie arm by ISA:** x86-64 +3 perfect, -31 distance (clang-O0 +3 perfect,
  -10; gcc-O2 -10; gcc-O3 -10); i686 -1 perfect, 0 distance (i686-clang-O3
  -1 perfect, +5; i686-gcc-O1 +4; others -1 to -4); aarch64 -3; armv7 -5.
  17 of 48 builds changed at all. Against the same Dec 17 main baseline the
  tie run changed 46 more outputs than `default` did (156,453 against
  156,407); that is a difference of two counts, not a count of the rows the
  arms differ on.
- **Candidate arm:** 9 builds changed, -18 distance on x86-64, +6 on i686
  (one perfect lost on i686-clang-O3), +4 on armv7. The sample set had shown
  0 of 910 rows selected; the whole corpus has a few.
- **Scale:** both are about 0.0005% of the total distance, and 2 perfect rows
  of 110,126. Not a quality claim either way; an earlier review of forced
  output found most such changes to be shape and naming, not readability.
- **Correctness** is not decided here: `verify` on the 12 x86-64 binaries
  (section 9 and the later update) had no `equivalent` -> `diverged` in the
  tie arm.
- **Run-to-run noise:** a repeat of `default` (run 50925953343) compared row by
  row with run 50919237573 changed 1 output of 285,875 and no score.
- **Not shown:** row-level changed-output counts for these two arms and per-row
  identities.

What this means for the proposal: the tie arm moves the whole corpus by
very small amounts. Taking ties is not a lever for replacing the existing
structuring. The forced arm (section 11) is the one that shows what FCS's
bodies do where it has them, and the coverage proposal
(`2026-12-21-fcs-coverage-extension.md`) is about where it has none.

## 11. Forced FCS on the whole M1 corpus (measured 2026-12-22)

`oracle` (run 50925940946: every existing driver asked, FCS off) is the
control; `fcs-forced` (run 50932139336: the same, and FCS's body taken wherever
it emits one) was compared with it row by row by the report job. Same
`crates/` as section 10. All 48 builds are present: one shard first failed on
Hugging Face rate limiting (HTTP 429 while downloading truth files, not FCS) and
was re-run.

| forced against `oracle` | changed outputs | perfect gained | perfect lost | distance |
|---|---:|---:|---:|---:|
| x86-64 | 4,897 | 273 | 70 | -3,024 |
| i686 | 5,217 | 267 | 63 | -2,770 |
| armv7 | 7,256 | 210 | 93 | -5,755 |
| aarch64 | 4,750 | 154 | 132 | -1,123 |
| **all** | **22,120** | **904** | **358** | **-12,672** |

- 44 of 48 builds have a lower distance; the four that do not are
  aarch64-clang O1 (+37), O2 (+16), O2-noinline (+31) and Os (+45). Why is not
  known.
- `oracle` against `default`, row by row: 980 changed outputs, 58 perfect
  gained, 83 lost, distance -1,421.
- Forced against the shipped `default` (per-build totals subtracted): perfect
  110,126 -> 110,647 (+521), distance 8,568,059 -> 8,553,993 (-14,066,
  -0.16%), types perfect +46.
- **Correctness**, on the 12 x86-64 binaries only: 1,260 functions differ, no
  `equivalent` -> `diverged` (`verify --runs 32`). Other ISAs: not verified.
- **This is a similarity result, not a readability one.** On those 1,260
  functions: lines 37,081 -> 35,611, `goto` 20 -> 10, `return` 3,151 -> 3,023,
  and **`switch` 32 -> 0**: the control recovers a `switch` in 32 functions that
  FCS, with none in its grammar, prints as nested `if`s. Of four diffs read,
  one merged a duplicated `return -1` but printed a longer equivalent
  expression, one dropped a temporary but put an `else` after a `return`, two
  only swapped the arms of an `if`. How much of the distance is shape that GED
  prices and a reader does not is not known.

### CPU

Forcing FCS does not measure FCS alone: the existing path and every other
driver still run first. CPU summed from the shard logs (shared runners): two
`default` runs 45,601 s and 48,182 s, `oracle` 47,789 s, forced 55,586 s.

One machine, 4 x86-64 binaries (conserver, TinyPKI, apulse, razer gcc-O2),
`decomp --all`, two repeats in opposite order, `quick-release` build:

| configuration | user CPU (s) | summed `structuring_duration_ms` (s) |
|---|---:|---:|
| `default` | 91.0 / 82.5 | 28.1 / 25.9 |
| existing path only (other drivers off) | 80.8 / 78.9 | 21.7 / 22.2 |
| `oracle` | 90.5 / 83.6 | 29.4 / 25.2 |
| `oracle` + forced FCS | 107.4 / 106.5 | 47.4 / 47.2 |
| existing path + forced FCS | 102.4 / 99.8 | 42.2 / 41.3 |

The other drivers cost about 5 s of the 27 s spent structuring; adding FCS
costs about 20 s, nearly as much as the existing path (22 s), and that while it
declines loops, `switch` and value-carrying returns. So dropping the other
drivers saves little by itself, and FCS as it stands would not be clearly
faster as the only structurer. Not known: how the 20 s splits between planning
and the candidate evaluation every driver pays (lower, normalize, measure).
