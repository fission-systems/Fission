# Decompiler Change Proposal: FCS writes its bodies with the one-pass planner

Status: **proposal; no production code for it is on `main`** (`7b5c4de81`, where
`fcs/` has no planner). It covers the two steps that change which body FCS
writes, together: 6a (loop-free functions) and 6c (loops) of the
[design](2026-12-25-fcs-linear-planner.md), as
[plan 2](2026-12-25-fcs-linear-planner-plan-2.md) carries them out. The builder
and normalize repairs of 6b are not covered here. FCS stays behind
`FISSION_FCS`, so default output must not change. Follows
`docs/templates/DECOMPILER_CHANGE_PROPOSAL.md`
([ADR 0006](../adr/0006-decompiler-quality-change-gate.md)).

## 1. Baseline Row Anchors

Measured 2026-12-25. `fission_cli` `quick-release` from the `main` source above,
built on a GitHub `macos-15` runner (SHA-256
`37482804431bab127f4cf82bf0170b6dee646b2b48672f84979764ca8832a95c`);
`fission-data` at `ce6e19bdc73e`; one process at a time. No sample binary was
executed (`verify` runs on Fission's emulator).

```bash
export FISSION_BENCHMARK_NO_CACHE=1
F="fission_cli --resource-root <fission-data checkout>"
# default output
$F decomp <binary> --addr <address> --no-db
# the decline line of forced FCS
FISSION_FCS=1 FISSION_EXPERIMENTAL_STRUCTURING_ORACLE=1 \
FISSION_EXPERIMENTAL_STRUCTURING_FORCE=FCS FISSION_PREVIEW_DIAG=1 \
  $F decomp <binary> --addr <address> --no-db
# verdict on the default output
$F verify <binary> --addr <address> --tier ground-truth --runs 32 --no-db --json
```

FCS declines all three, and forced FCS printed the same text as the default at
each.

| | A | B | C |
|---|---|---|---|
| Why it is here | a loop #2842 found to break without the entry-save repair | loop-free, 13 blocks or more | a loop |
| Binary | A | S | S |
| Address | `0x40ff3b` | `0x6ed0` | `0x6db0` |
| Decline | `cyclic`, 13 blocks | `too-many-blocks`, 23 blocks | `cyclic`, 17 blocks |
| Default output, lines | 50 | 184 | 103 |
| `if` / `goto` / labels | 7 / 1 / 1 | 18 / 11 / 10 | 9 / 10 / 7 |
| Loop statements | none (a jump back) | none | one `do` |
| `verify` verdict | `equivalent` | `inconclusive` | `inconclusive` |
| Runs checked, of 32 | 32, all agree | 19, all agree | 29, all agree |
| ... on synthetic memory or call models / native-admissible | 31 / 1 | 19 / 0 | 22 / 7 |

- Binary A: `tests/omaq_test` of `HANCORE-linux/OmaQ`, x86-64, gcc `-Os`,
  stripped, SHA-256
  `67adb2fc2b42e07d4133cf7587e5e8ae88065c654dceb3fe2883ec32b66760a2`. It comes
  from the retired FreshBench M1 data and is used here as a binary only.
- Binary S: `usr/bin/sort` from
  <https://deb.debian.org/debian/pool/main/c/coreutils/coreutils_9.7-3_amd64.deb>,
  SHA-256 `4bf4f14424fa481b1f40d28534b0c5c7a7d07affcb82c805b07255cc4c2034be`.

**Not reproduced: the break of anchor A.** The
[coverage proposal of PR #2842](https://github.com/fission-systems/Fission/pull/2842)
records it: with a real loop in the body, normalize keeps saves of `r12`, `rbp`
and `rbx` after an early `return`. `main` declines the loop, so there is no FCS
body here that could show it. Plan 2's experiment (Task 8) has to, as its
positive control.

**Text that nothing reaches in B.** All 11 `goto`s and 10 labels of B's default
output stand after its first `return`, and nothing before that `return` jumps to
them.

**How B and C were chosen.** A real-world run of 2026-12-25 over 29 downloaded
binaries (its report, binary list and scripts are outside the repository, as is
the takeover report of 2026-12-24 that plan 2 takes reproducers from) kept
decline tallies, not lists of functions, so the list was made again for one of
the 29 (binary S) with the build above:
`decomp --all --no-db --json --no-stats --jobs 1`, forced as above. A decline
line belongs to the function whose `build_hir done: fn=0x..` line follows it;
the `pipeline start` lines also name callees that are only previewed. Of the
declines with 13 blocks or more and no second reason, B and C are the lowest
addresses whose default output `verify` checks on at least 16 of 32 runs with
none diverging. Skipped on the way: `0x3a45` for B (8 runs checked) and `0x6cf0`
for C (default output `diverged` on its 3 checked runs; not looked into).

## 2. Owner Proof

- [ ] SLEIGH/raw p-code:
- [ ] Builder/materialize:
- [ ] Normalize: #2842 found the loop blocker of anchor A here; not reproduced
      (see Evidence)
- [x] Structuring: `crates/fission-midend-structuring/src/fcs/`
- [ ] Type/data recovery:
- [ ] Printer:
- [ ] Benchmark/automation:

Evidence, forced FCS with `FISSION_PREVIEW_DIAG=1` (A, B, C):

```text
[DIAG] FCS declined: cyclic; blocks: 13; reasons: cyclic
[DIAG] FCS declined: too-many-blocks; blocks: 23; reasons:
[DIAG] FCS declined: cyclic; blocks: 17; reasons: cyclic
```

The limits are all in `fcs/host.rs` and what it calls: admission refuses more
than 64 blocks and `Cfg::new` refuses a cycle; `too_large` refuses a graph that
stays above the planner's 12 blocks once shared returns and foldable comparisons
are taken off; a plan that needs more than `HOST_EXACT_BUDGET` (200,000 rule
applications) ends as `budget`.

PR #2842's finding, not reproduced here, is that anchor A's break starts in
normalize, not in structuring. Plan 2 repairs it there first, in its own PR
(PR J).

## 3. Generality / Invariant Proof

The production condition depends on no function name, address, binary, corpus
row or compiler. The planner reads the control-flow graph of the View and which
block bodies print nothing.

Generalized rule, the dominator placement of design section 2:

```text
Every block except the entry has an immediate dominator D.
1. A block whose only way in is a branch of D is written inside that branch.
2. A block with several ways in is written after D's statement, in the same list.
3. A block entered only by a plain jump from D follows D.

An edge to the block that comes next in the text needs no statement. Any other
edge that is not nested is `continue` (to the innermost loop's head), `break`
(to what follows that loop, with no `switch` in between) or `goto`. The label is
in scope, because every block that jumps to a join is dominated by the join's D.

A loop is a head h that dominates the source of an edge back to it, plus the
blocks that reach that edge without passing h. The block written behind the loop
is chosen by fewest gotos, then fewest blocks held inside, then reverse
postorder. What it reaches and would stay inside moves behind the loop with it.
```

Two rules go with it: an `if` arm with a `return` of its own becomes a leaf node
(6a), and past a nesting depth of 64 an arm that starts at a block is reached by
`goto` and a loop's backward edge becomes a `goto`.

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] Production condition is not gated only on one calling convention or ISA
      enum: the input is abstract terminators.
- [x] ISA-specific data stays in cspec / register namer / CC tables / SLEIGH.
- [x] Synthetic tests state the graph as terminators, with no compiler tuple or
      function name (planned: plan 2, Tasks 3, 5, 6 and 7).

Comparable coverage:

- The list of binary S has 264 functions: forced FCS took 36 and declined 141
  (the rest had no FCS attempt).
- Similar shape 1 (loop-free, declined for size or budget): 25 of those, 10 as
  `too-many-blocks` and 15 as `budget`.
- Similar shape 2 (loops): 60 declined as `cyclic`, with no second reason.
- Synthetic invariant test: `a_function_of_any_size_is_planned` (65 blocks in a
  row, and 40 diamonds in a row) and the shape and property tests of plan 2,
  Task 3. Planned, not written.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior: FCS
  ([ADR 0038](../adr/0038-one-structurer-architecture.md), as amended
  2026-12-25). The change stays inside it; the other drivers are untouched.
- Shared analysis/substrate candidate:
  - [x] CFG / dominance / postdominance fact
    (`cfg_analysis::ImmDomTree`, `compute_rpo`)
  - [ ] Def-use / reaching-definition fact
  - [ ] Type constraint / calling-convention fact
  - [ ] Memory alias / stack-slot fact
  - [ ] P-code semantic contract
  - [ ] None; owner-local rule is justified
- Why a new helper is needed: the planner FCS has is an exhaustive search with a
  budget, so it declines. The one-pass planner is a module of the same owner,
  and the search moves to test code. `loop_analysis::LoopBody`, `TraceDag` and
  `follow.rs` are not reused: they encode the old drivers' choices (design
  section 5).
- Possible interaction with existing passes:
  - a real loop in the body changes what normalize's cleanups remove (#2842's
    finding on anchor A);
  - normalize's `recovery/for_loops.rs` may still turn a `while` into `for`;
  - the checker proves edges and bodies, not that a value is assigned on the
    right side of a backward edge. Only `verify` can show that, so loops go live
    after the repairs a throwaway experiment shows they need (plan 2, Task 8).
- New or changed owner-to-owner dependency:
  - [x] None
  - [ ] Existing migration debt only
  - [ ] New dependency justified below:
- Telemetry impact: the decline words `budget` and `too-many-blocks` go away
  with 6a, `cyclic` with 6c. No new counter.
- Known cases that must not change:
  - default output, byte for byte, on the twelve x86-64 binaries;
  - functions FCS still declines (irreducible, landing pads, unresolved
    terminators) keep the established structuring;
  - no function goes from `equivalent` to `diverged`;
  - the checker shares no code with the planner, the View or the emitter.

## 5. Validation Matrix

- [ ] Targeted invariant test:
  - Command: `cargo xtask remote nextest run -p fission-midend-structuring fcs`
    and `cargo xtask remote nextest run -p fission-pcode fcs_`
  - Expected signal: the tests of plan 2, Tasks 3, 5, 6 and 7 pass, and each new
    one was seen to fail with its fix broken.
- [ ] Crate-level gate:
  - Command: `cargo nextest run -p fission-pcode` (run remotely), the touched
    `fission-midend-*` crates, and CI
  - Expected signal: pass.
- [ ] Focused rows, the three anchors, forced FCS and `verify` with 32 runs:
  - Expected after 6a: B gets an FCS body, or a counted refusal from the View,
    and does not become `diverged`; A and C are still declined as `cyclic`.
  - Expected after 6c: A, B and C get an FCS body, or a counted refusal. A does
    not go from `equivalent` to `diverged`, and neither B nor C, `inconclusive`
    today, becomes `diverged`. No readability claim.
- [ ] Smoke or automation sample: the PR table below.
- [ ] Optional related checks: benches `fcs_linear_plan_*` and `fcs_view_*`;
      p50 grows at most 2.3 times per doubling.
- [ ] Boundary audit, for the new module:
  - Command: `python3 scripts/audit/nir_boundary_scan.py --root .`
  - Expected signal: no new finding.

PRs, from plan 2 (BYTES: output hashes of `decomp --all` on the twelve
binaries, default and forced; STOP: `verify` of every function whose forced
text differs, stopping on `equivalent` to `diverged`; ROBUST: one forced run
over the 29 real-world binaries, stopping on a panic, crash, new timeout or new
failure; REPAIR: a repair's effect, default output, verify gate and CPU):

| PR | Content | Checks besides CI and the crate tests | Stops when |
|---|---|---|---|
| E | this proposal and plan 2 | `doc_drift.py` | - |
| F | loops and irreducible graphs in the planner, tests only | goto totals against #2842, benches; BYTES (forced) if H has merged | a program is refused or runs unlike its graph; the planner needs more gotos than allowed; STOP on a forced difference |
| G | View and its checker on graphs with cycles | BYTES, 24 hashes | any hash differs |
| H | 6a: FCS uses the planner for loop-free functions | BYTES (default), STOP, ROBUST, planning time | STOP; a default hash differs; a budget or size decline is left |
| I | the exhaustive search moves to test code | BYTES, 24 hashes | any hash differs |
| J | drop saves of callee-saved registers that nothing reads | REPAIR | REPAIR |
| K | one per repair the loop experiment names | REPAIR | REPAIR |
| L | 6c: loops go live | BYTES (default), STOP, ROBUST, the #2842 count gate, planning time | any of them |

FreshBench: not measured, no M2 corpus frozen yet.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice?
  - [x] No: no redacted review prompt was sent. A coding agent wrote this
        proposal from the approved design and plan 2.
  - [ ] Yes, using `docs/templates/AI_DECOMPILER_REVIEW_PROMPT.md`
- Information exposed in the AI prompt, redaction and Ghidra guidance: not
  applicable.
- Unseen or synthetic validation evidence:
  - Patch validation pool command/result: not run; there is no patch yet.
  - Synthetic invariant test command/result: not run; the tests are not written.

## 7. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards:
  - [x] Confirmed for this PR (documents only); plan 2's constraints forbid them
        in the others.
- The change does not claim semantic improvement from dashboard or
  benchmark-only edits:
  - [x] Confirmed
- Any new metric/pass/helper does not duplicate an existing owner:
  - [x] Confirmed
