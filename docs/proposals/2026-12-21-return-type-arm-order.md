# Decompiler Change Proposal: return type must not depend on return order

Status: **stage 1 is implemented and measured (section 10); one of its stop
gates fired, was traced to the verify harness's callee model, and the owner
accepted it.** The code is on a draft PR. Follows `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md`
(ADR 0006). It is the prerequisite named in section 4 of
`docs/proposals/2026-12-20-fcs-selection-on-ties.md` ("taking ties cannot ship
while return-type recovery depends on arm order"). The experiment it unblocks is
`docs/proposals/2026-12-19-fcs-p0a-formal-spec.md` (section 12, item 15).

## 0. The change in one paragraph

`fission-midend-normalize` recovers a function's return type from its `return`
statements. Two steps of that recovery read the **textual order** of the
returns, so two bodies that differ only in the order of their `if` arms can get
different return types, and with them different `verify` verdicts. This
proposal fixes the first (the candidate vote in `rederive_return_type`) and
only the first: a literal carries no width evidence, so it constrains the
return type but never votes for it. The second (a variable with several
definitions is typed by the textually first one) is measured here, is **not**
fixed by this proposal, and is the reason this proposal does not by itself make
tie selection safe (section 8).

**A correction to earlier records.** RFC section 12 item 15 and the tie
proposal (sections 4 and 9) say both `equivalent` -> `diverged` functions are
caused by `rederive_return_type` taking the first candidate. Re-measured here
(section 1): that is true of one of them. The other has the **same** first
candidate in both arms; its candidate *set* differs, because a returned
variable is typed by its first definition. Those two documents are corrected in
the same PR.

## 1. Baseline Row Anchor

Two anchors, one per cause, both from the 12 x86-64 binaries of the pinned
FreshBench M1 sample set (dataset revision
`15b6f2c52c379cf9361f22edaa75886602e5e1ff`), `fission_cli` quick-release built
from the FCS branch at `d9b11c71` plus a throw-away print patch (section 7).
"Control" is `FISSION_EXPERIMENTAL_STRUCTURING_ORACLE=1`; "tie arm" adds
`FISSION_FCS=1 FISSION_FCS_TIES=1` (research flags, default off).

### Anchor A: the candidate vote takes the first candidate

- Binary: TinyPKI, clang -O2 (`kakahuote1__TinyPKI__clang-O2___fbbuild__sm2_bench_capability_suite`).
- Address: `0x8db0`, a function with a `return -1` arm and a
  `return (int)(...)` arm.
- Re-measured this session (`decomp --addr 0x8db0`, printing the return
  candidates `rederive_return_type` sees):

  | arm | returns, in text order | candidates | chosen |
  |---|---|---|---|
  | control | `Cast` i32, `Const` u64 | `[i32, u64]` | **i32** |
  | tie arm (FCS body) | `Const` u64, `Cast` i32 | `[u64, i32]` | **u64** |

  Same two returns, swapped. The return type in the printed signature changes from `int` to
  `unsigned long long`.
- Semantic cases passed / total (from the earlier `verify --all --tier
  ground-truth --runs 32` runs recorded in RFC section 12 item 15; **not
  re-run this session**): control `equivalent`, tie arm and forced FCS
  `diverged`. The same function also diverges under a forced DREAM driver and
  is `equivalent` under forced match-fold. The recorded mechanism: with a
  64-bit return type the `(int)(...)` arm sign-extends to `0xFFFF...FC`, where
  the machine's `eax` write zero-extends.
- Failure category: type/data recovery, order dependence.

### Anchor B: a returned variable is typed by its first definition

- Binary: libretro-fceumm, gcc -O1 (`libretro__libretro-fceumm__gcc-O1__fceumm_libretro.so`).
- Address: `0xbde06`, a byte-returning read handler with two arms.
- Re-measured this session, same procedure:

  | arm | returns, in text order | candidates | after `rederive` | final |
  |---|---|---|---|---|
  | control | `Var(rax)` -> u8, `Or(...)` -> u8 | `[u8, u8]` | u8 | **u8** |
  | tie arm (FCS body) | `Var(rax)` -> **u64**, `Or(...)` -> u8 | `[u8, u64]` | u8 | **i32** |

  Here the first candidate is **u8 in both arms**, so the fallback is not what
  differs. `Var(rax)` is typed through `infer_type_for_binding`, which reads
  `defs`, one entry per name (the textually first definition). `rax` is
  assigned twice, a byte load and a call result; which one is textually first
  depends on the arm order. With the u64
  candidate present, `promote_sub32_abi_return_width` lifts the u8 to a signed
  i32 (observed; the control keeps u8; why that pass declines in the control
  was not traced).
- Semantic cases: control `equivalent`, tie arm and forced FCS `diverged`
  (recorded earlier, not re-run); same shared-with-DREAM, `equivalent`-under-
  match-fold pattern as anchor A.
- Failure category: type/data recovery, order dependence (a different one).

### Population (control, default flags, 12 binaries, 9 projects)

Counted with the print patch of section 7, no FCS flag set, so this is what the
current pipeline does, not what FCS would do.

- 10,783 distinct (binary, function) pairs reach `rederive_return_type` with an
  unknown return type. Of those with at least one return candidate, the first
  decision per function took: **agree** 4,258; **first-candidate fallback
  820**; pointer path 46; integer-only path 43.
- The **820** (7.6% of the 10,783; all 12 binaries, 9 projects) are the
  functions whose type is decided by text order. 475 of them mix literal
  (`Const`) and non-literal returns; 79 return only literals; 266 return no
  literal.
- 1,446 functions return a variable that has two or more assignments of
  different expression types in the body (anchor B's shape), 348 of them also
  on the fallback path; all 12 binaries, 9 projects (fceumm alone 882). This
  is a **population of the shape, not a count of wrong results**: whether the
  first definition is the wrong one was measured on one function.
- Not measured: how many of the 820 or 1,446 are `diverged` today, anything on
  other ISAs, the whole M1 corpus.

## 2. Owner Proof

- [ ] SLEIGH/raw p-code:
- [ ] Builder/materialize:
- [ ] Normalize:
- [x] Type/data recovery: `crates/fission-midend-normalize/src/types/type_infer/return_type.rs`
      (`rederive_return_type`, `collect_return_types_stmt`) and its caller
      `types/type_infer.rs`.
- [ ] Structuring: structuring only reorders the arms. Both bodies are
      semantically equal (ADR 0015: NIR is identical to the source); the order
      is not a fact about the program.
- [ ] Printer:
- [ ] Benchmark/automation:

Evidence (anchor A, the candidate dump; anchor B in section 1):

```text
control    ret kind=Cast  ty=i32 ; ret kind=Const ty=u64  -> candidates=[i32, u64] -> i32
tie arm    ret kind=Const ty=u64 ; ret kind=Cast  ty=i32  -> candidates=[u64, i32] -> u64
```

```rust
// return_type.rs, rederive_return_type, last line
// Fall back: use the first non-Unknown candidate.
*return_type = candidates[0].clone();
```

The first wrong fact is created here: the fallback is a function of the order
of the list. The same file's own comment on the fallback says "Fall back to the
first candidate when no consensus can be found".

## 3. Generality / Invariant Proof

The production condition must not depend on a function name, address, binary
id, corpus row or compiler tuple. It does not: it reads the kind of each return
expression and the candidate types.

Generalized rule:

```text
(I1) Order independence. For any two bodies with the same set of
     (return expression kind, type) pairs, return-type recovery gives the same
     type. Reordering the return statements never changes it.

(I2) A literal constrains, it does not vote. A `return <constant>` carries the
     width of the register the p-code wrote, not the width of the function's
     value: `mov eax, -1` and a genuine 64-bit `4294967295` are the same
     p-code constant. When a non-literal candidate exists, the type is chosen
     among the non-literal candidates; each literal then only requires that the
     chosen type can represent it (otherwise widen to the smallest integer type
     that can). When every return is a literal, behavior is unchanged.
```

(I2) is the same stance the file already takes for pointers: "A zero constant
is neutral when another return path supplies the pointer candidate"
(`promote_pointer_return_from_casts`). It is an extension to integers, not a new
idea in the owner.

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] Production condition is not gated on one calling convention / ISA enum:
      it reads expression kinds and `NirType`s, nothing ISA-specific.
- [x] No ISA-specific data is added.
- [x] The synthetic tests below state the return shapes without a compiler
      tuple or function name.

Comparable coverage:

- Similar shape 1: of the 820 fallback functions, 475 mix literal and
  non-literal returns, and for 367 of them dropping the literals leaves an
  order-independent choice (a single type, or integers of one type). 9 of 9
  projects in the sample have such functions (fceumm 105, razer 68, TinyPKI 56,
  iotkit-embedded 51, OmaQ 31, simavr 18, conserver 16, apulse 16, picsim 6).
- Similar shape 2: anchor A is one of them.
- Synthetic invariant test: section 5, stage 1.

**What (I2) does not settle, measured.** Dropping literals makes 367 of the 820
order-independent. **453 stay order-dependent** (108 literal-mixed with still
conflicting non-literals, 79 all-literal, 266 with no literal). This proposal
leaves them as they are; a rule for them (narrowest, widest, a reaching-
assignment width) has no evidence behind it yet and is stage 2 of section 5.
The invariant (I1) is therefore **not** achieved by this change; it is reduced
from 820 functions to 453.

**(I2) is not behavior-neutral on the control.** Of the 367, the chosen type
today differs from the type (I2) would choose on **189** (`u32` -> `u64` 74,
`u64` -> `u32` 54, `u64` -> `i64` 16, `u64` -> `u8` 13, `u32` -> `i64` 9,
`u64` -> `i32` 5, `u64`/`u32` -> `Bool` 7; the rest are smaller). That estimate re-derives the choice from the printed candidate kinds and
ignores the representability widening of (I2), so it is a prediction, not a
measurement. Those are changes to **default output** with no FCS flag set (1.8% of the 10,783). Which
direction is right per function is exactly what `verify` has to say; this
proposal asserts none of them is an improvement.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior:
  `rederive_return_type` itself. Extending it is sufficient; no new pass.
- Shared analysis/substrate candidate:
  - [ ] CFG / dominance / postdominance fact
  - [x] Def-use / reaching-definition fact: **only for anchor B** (stage 3);
        the first-definition typing of a multiply-assigned variable is the
        absence of a reaching-definition fact in `defs`.
  - [x] Type constraint / calling-convention fact: (I2) is a type constraint.
  - [ ] Memory alias / stack-slot fact
  - [ ] P-code semantic contract
  - [ ] None; owner-local rule is justified
- Why extending that owner is sufficient: (I1)/(I2) concern how one function's
  candidate list is reduced to a type.
- Possible interaction with existing normalize passes: the return type feeds
  `narrow_zero_extended_return_width`, `promote_sub32_abi_return_width`,
  `promote_narrow_returned_temps_for_abi_return` and
  `strip_zero_extended_casts_to_declared_return_width`, in that order
  (`type_infer.rs`). Read, **not** tested for order dependence of their own:
  they scan all return expressions with `any`/`all`, which are order-free, but
  `narrow_zero_extended_return_width` indexes `candidates[0]` before checking
  every candidate has the same width. Anchor B shows `promote_sub32_abi_return_width`
  amplifies a candidate-set difference into a type change (u8 -> i32). Variable
  names and `scan_def_types` also follow definition order and are out of scope.
- New or changed owner-to-owner dependency:
  - [x] None
- Telemetry impact, if any: none. No counter is added.
- Known cases that must not change: every function on the `agree`, pointer and
  integer-only paths (4,347 of 5,167 first decisions in the sample), every
  function with `surface_return_type_name` set, every function with an
  all-literal return list.

## 5. Validation Matrix

Stages; each is a stop gate.

0. **Measure (done in this document).** Two anchors reproduced, population
   counted. The print patch is not committed (section 7).
1. **Invariant tests, then the change for (I2) only.**
   - [ ] Targeted invariant test:
     - Command: `cargo test -p fission-midend-normalize type_infer`
     - Expected signal: three tests pass with the change and fail without it:
       (a) returns `[Cast i32, Const u64]` and the same list reversed give the
       same type (i32); (b) a literal that the chosen type cannot represent
       widens it (`[Cast i32, Const 0x1_0000_0000]` -> a 64-bit type, in both
       orders); (c) an all-literal list is unchanged. Negative control: restore
       the old fallback and watch (a) fail with `u64` in the reversed order.
   - [ ] Crate-level gate:
     - Command: `cargo nextest run -p fission-midend-normalize` and
       `cargo nextest run -p fission-pcode` (`cargo test` where nextest is not
       installed)
     - Expected signal: green.
2. **Residual rule (stage 2, separate decision).** A rule for the remaining 453
   needs `verify` evidence per candidate rule; none is proposed here.
3. **Anchor B (stage 3, separate proposal).** Type a returned variable by the
   definitions that reach each return instead of the textually first one.
   Not specified here.
- [ ] Correctness (the gate for stage 1):
  - Command: `fission_cli verify --all --tier ground-truth --runs 32` on the
    same 12 binaries, **control before against control after** (no FCS flag).
  - Expected signal: no `equivalent` -> `diverged`/`inconclusive` in the
    control. A change in default output (about 189 return types predicted
    above) with no verdict moving to worse is acceptable; one that moves a
    verdict to worse stops the stage. Report the number of runs next to every
    verdict.
- [ ] Falsifiable prediction for the FCS prerequisite: re-run the tie arm
      (`FISSION_FCS=1 FISSION_FCS_TIES=1`) on the same 12 binaries. Prediction:
      anchor A stops diverging and anchor B still does, so `equivalent` ->
      `diverged` goes from 2 to 1. If anchor A still diverges, the claim that
      the candidate vote is its cause is false.
- [ ] Smoke or automation sample:
  - Command: `freshbench sample run` on the L2 sample (910 rows), before and
    after, then `freshbench sample diff`.
  - Expected signal: go/stop only. Output hashes first, then GED, perfect
    count and failures. **No improvement is claimed from this sample;** it is
    not a tuning target (AGENTS.md).
- [ ] Focused benchmark row: none. A row-level improvement is not expected and
      is not the acceptance criterion.
- [ ] Boundary audit: not applicable (no new pass, helper or dependency).
- Release: this changes default output, so before a release it needs the whole
  M1 corpus on the Azure VM or a GitHub runner, not the Mac. That run has not
  been done and no similarity claim is made.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice?
  - [x] No (written by the agent that ran the measurements; no other model was
        consulted)
- Redaction: nothing was sent to an outside model. The anchors name a build
  and an address because ADR 0006 asks for a measured row; no production
  condition mentions either.
- Ghidra guidance confirmed:
  - [x] No Ghidra output was used for any result here.
- Unseen or synthetic validation evidence:
  - Patch validation pool: none yet (stage 1 produces it).
  - Synthetic invariant test: section 5, stage 1, not yet written.

## 7. How the numbers were produced

Reproducible, not committed: a temporary print patch (kept outside the repo)
adds, behind an environment variable, (1) the kind (`Const`/`Var`/`Cast`/other)
and type of every `return` expression and the resulting candidate list, and the
path taken (`agree`, `ptr`, `int_same`, `first`), printed from
`rederive_return_type`; (2) the function name from its caller; (3) the count of
returned variables with two or more differently typed assignments. Then
`fission_cli decomp <binary> --all` on the 12 binaries (6 seconds for the
smallest). A "function" is a distinct (binary, function name) pair, so two
static functions with one name in one binary count once. `first` means the
first decision per function: the same function can be rebuilt several times
(each driver builds a body), and counting any rebuild gives 927 rather than 820
on the fallback path. The tie-arm candidate lists are from `decomp --addr` with
the research flags set. The `verify` verdicts quoted in section 1 are from the
earlier runs and were not repeated.

## 8. What this proposal does not decide

- **Whether this makes tie selection safe.** It cannot alone: anchor B stays.
  After stage 1 the tie arm is predicted to still show one `equivalent` ->
  `diverged`.
- A rule for the 453 functions that stay order-dependent.
- Anchor B's fix (reaching-definition typing). Larger than this change; its own
  proposal, after a measurement of how many of the 1,446 shapes are wrong.
- The third forced-arm divergence (a dropped `(int)` cast): not identified and
  not in this proposal's scope.
- Whether stage 1 is worth landing without FCS: its justification is the
  invariant (I1), and it changes default output on about 189 functions. If
  `verify` shows it moves nothing toward `equivalent`, the owner may prefer to
  hold it until FCS needs it.
- Anything about readability, or about the whole M1 corpus.

## 9. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards:
  - [x] Confirmed (none exists; none is proposed)
- The change does not claim semantic improvement from dashboard or
  benchmark-only edits:
  - [x] Confirmed. It claims none.
- Any new metric/pass/helper does not duplicate an existing owner:
  - [x] Confirmed (no new metric or pass).

## 10. Stage 1 result (implemented 2026-12-21, measured the same day)

Change: `rederive_return_type` drops integer/bool literal returns from the vote
when any other return supplies a type, then widens an integer result to hold
every literal by bit pattern (`4294967295` and `-1` both fit 32 bits;
`4294967296` does not). A pointer- or float-typed literal still votes, and a
list of literals alone is unchanged. Three unit tests
(`rederive_return_type_*` in `type_infer.rs`); **negative control done:**
replacing the "any non-literal exists" test with `false` made two of them fail
for the stated reason (reversed order gives `u64`, the widening test keeps
`i32`), and the fix was restored. `cargo test -p fission-midend-normalize`
(1,047 + 28 tests), `cargo fmt --check` and `cargo clippy -D warnings` are
clean. `fission-pcode`'s suite was not run locally.

**Correction (review of #2689).** Two parts of this rule narrowed returns that
must stay wide. A 64-bit `-1` passed the fit test for every width, so
`long long find(...)` returning an element or `-1` was typed `uchar`. And where
the non-literal returns disagree, leaving the literals out let the first of
them decide: `return 0; return (uint)y; return u64_call();` became `uint`. Now
a literal is read at the width of its own type (a 64-bit `-1` needs 64 bits,
`mov eax, -1` needs 32), and literals are left out of the vote only when the
other returns settle on a type by themselves (all the same, a pointer among
them, or one integer type); otherwise every return votes, as before this
change, and only a literal that needs more than 32 bits widens the choice.

Method. `before` and `after` are two quick-release builds of the same tree,
differing only by this change. `decomp --all` on the 12 binaries, control
(`FISSION_EXPERIMENTAL_STRUCTURING_ORACLE=1`), compared per function (output is
deterministic: a second `before` run of one binary is byte-identical); then
`verify --tier ground-truth --runs 32` on exactly the functions whose output
changed, both builds. A function whose output is unchanged keeps its verdict;
that is inferred from the deterministic output, not re-run.

- **Default output changes on 50 of 13,224 functions (0.4%)**, across 9 of the
  12 binaries. The section 3 prediction of about 189 was too high (it counted
  fallback decisions, not final printed output). The changes are the return
  type typedef and the casts/literals that follow it; the direction is mixed
  (`uint`->`int`, `uint`->`unsigned long long`, `unsigned long long`->`long
  long`, `unsigned long long`->`bool`, ...).
- **`verify` on those 50, before against after:** 48 unchanged verdict
  (`inconclusive` 20, `equivalent` 9, `diverged` 8, `unsupported` 8, `suspect`
  3), **1 `equivalent` -> `inconclusive`**, 1 `diverged` -> `inconclusive`. No
  `equivalent` -> `diverged`.
- **The stop gate of section 5 fired** ("no `equivalent` ->
  `diverged`/`inconclusive` in the control"): the TinyPKI function at
  `0x1e140` went from `equivalent` (32 of 32 runs checked) to `inconclusive`
  (23 of 32; 9 unknown). Cause as `verify` reports it: the printed return type
  went from `unsigned long long` to `int`, and on 9 runs "the tree returns 32
  bits but the machine left [a value] in the return register, with bits above
  the result that are neither zero nor its sign". The tree now returns 32
  bits, as an `int` function does; on those runs `verify` declines to compare
  because the register's upper half is not defined by the ABI. That is a
  conservative harness outcome, not a divergence, and nothing here says the
  new type is wrong; but the gate was written to stop on exactly this, so it
  is the owner's call, not a waiver made here. **Traced (2026-12-21, a
  throw-away print in `fission-dir`'s ground-truth loop, not committed):** on
  all 9 unresolved runs the value in the return register is exactly what the
  harness's stub returned from the function's **first call**
  (`InitialState::call_result(0)`, a full 64-bit word), and on none of the 23
  checked runs is it; the machine code passes that call's `rax` straight
  through (`if ((uint)r) return r;`). The stub draws all 64 bits whatever the
  callee's declared type, the `int` tree returns the low 32 of them, and
  `return_register_extends_cleanly` (`ground_truth.rs`) then declines to
  compare, by design ("a function that returns a wider value and one that
  returns an int and leaves its input in the high half are indistinguishable
  from the register"). Before the change the tree returned all 64 bits and
  matched the stub's word. So the `inconclusive` comes from the harness's
  callee model meeting its own fail-closed width rule; none of the 32 runs
  disagrees. **Owner decision (2026-12-21): accepted;** stage 1 proceeds. The
  harness is not changed here (it is the oracle; a stub that honours a
  callee's declared return width would be its own proposal under ADR 0021).
  The other change
  (`razer` function `0x83db`, `diverged` -> `inconclusive`, 22 -> 30 runs
  checked; the same print shows no unresolved-width run there, so it is a
  different mechanism, not traced) is not claimed as an improvement.
- **The falsifiable prediction of section 5 held.** Tie arm
  (`FISSION_FCS=1 FISSION_FCS_TIES=1`) against the control, same `after`
  build, `verify` on the 719 functions whose output differs: **`equivalent` ->
  `diverged` went from 2 to 1.** The function of anchor A (`0x8db0`) is now
  `equivalent` 32/32 in both arms; the one left is anchor B (`0xbde06`,
  `equivalent` -> `diverged`, 31 runs checked). The other eight changes are
  unchanged from the earlier tie run: 6 `diverged` -> `inconclusive`, 1
  `diverged` -> `suspect`, 1 `diverged` -> `equivalent` (not claimed as
  improvements). The 719 is a different population from the earlier 1,163
  tie admissions (those include bodies identical to the baseline).
- **Not run:** the sample set (`freshbench sample run`) for this change, the
  whole M1 corpus, other ISAs, and the full `verify --all` before/after (only
  the changed functions were verified). No similarity or quality claim is made.
- **Consequence for the FCS work.** With this change tie selection still
  cannot ship: anchor B remains (a returned variable typed by its first
  definition). The `0x1e140` gate was traced and accepted (above).
- **Update, later the same day.** Anchor B was fixed by
  `2026-12-21-return-var-reaching-type.md` (scope narrowed in its section
  8.4 after CI) and the forced arm's dropped `(int)` cast by
  `2026-12-21-extended-int-not-address-root.md`. With both, the tie arm has
  no `equivalent` -> `diverged` on the 719 functions whose output differs
  (`0xbde06` `equivalent` 32/32 in both arms). Shipping tie selection now
  waits on the sample set and the whole M1 corpus, not on a known regression.

### Whole M1 corpus

Whole M1 corpus, measured 2026-12-21 for the three normalize changes together
(`2026-12-21-return-type-arm-order.md`, `2026-12-21-return-var-reaching-type.md`,
`2026-12-21-extended-int-not-address-root.md`; they were not run apart):
`freshbench-sweep.yml` run 50919237573 on this branch (FCS off) against main's
nightly 50751265601 at `def4685c`, which descends from this branch's merge
base with no change under `crates/`. Per-build totals subtracted (the per-row
files could not be fetched here): **types perfect 94,566 -> 94,668 (+102)**;
x86-64 +87 (clang-O0 and gcc-O0 +15 each), i686 +8, aarch64 +7, armv7 0;
perfect 110,126 -> 110,126; total distance 8,568,051 -> 8,568,059 (+8:
gcc-O1 -8, i686-clang-O1 +16); failed calls 0 in both. The noise of a repeat
run was not yet measured (a repeat of the same arm is dispatched). The nine
armv7 builds' 19 rows that lost output, and the report job's failure, are
the same on main's nightly and are not this change's.
