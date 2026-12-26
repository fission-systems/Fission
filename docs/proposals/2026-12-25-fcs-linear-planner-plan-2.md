# FCS One-Pass Planner, Plan 2: Loops, and FCS Uses the Planner

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A forced FCS run plans every single-entry function the host gives it with the one-pass planner, loops included, with no size or budget decline and no function made wrong.

**Architecture:** The planner learns loops in tests only, while the View and its checker learn cyclic graphs separately. FCS then switches to the planner for loop-free functions (6a). A throwaway tree with loops switched on shows which host repairs loops need; those land one PR each (6b), and loops go live last (6c).

**Tech Stack:** Rust 2024, crates `fission-midend-structuring`, `fission-pcode`, `fission-midend-normalize`; no new dependency.

**Spec:** [`2026-12-25-fcs-linear-planner.md`](2026-12-25-fcs-linear-planner.md), steps 5 and 6 of section 8. It follows [plan 1](2026-12-25-fcs-linear-planner-plan-1.md). Whole graphs for irreducible functions (step 7), `Leave` (8), the short-circuit fold (9) and section 2.7 (10) are later plans.

Code was read on `perf/fcs-no-size-limit` (not on `origin` yet) while plan 1 Task 6 was in progress; `planner::plan`, `BitCfg` and `check_view.rs` are taken from plan 1's Interfaces. #2842 is `fdda35d75`, #2689 is `ac2f0b750`. #2842 holds every commit of #2689 but that last one, so it does **not** contain `ac2f0b750`; what comes from that commit is read from #2689. Short paths: `S/` is `crates/fission-midend-structuring/src/`, `T/` is `crates/fission-midend-structuring/tests/integration/`, `B/` is `crates/fission-pcode/src/midend/builder/`.

Two reports named below live outside the repository: the **takeover report** of 2026-12-24, with its harness scripts and reproducers (`f93`, `f181` and the others), and the **real-world report** of 2026-12-25, with its list of binaries (URL and SHA-256) and its scripts.

**[model]** marks a result of a throwaway Python script of the rules in Task 3, written for this plan and not kept. It is a prediction, not a Rust result.

## Owner decisions

No task before the one named in the last column waits for an answer. All four were decided as recommended on 2026-12-25, under the owner's standing approval of that day.

| # | Question | Recommendation | Needed by |
|---|---|---|---|
| 1 | The design's exit check for step 5 is "no more gotos than `partition.rs` in total". #2842 runs the exhaustive search inside each region, and plan 1 already allows the one-pass planner 5% more on dense random loop-free graphs. So this check can fail on random graphs for a reason that has nothing to do with loops. | Within 5% of #2842 in total, for **real** and for **random** cyclic graphs each, and report both totals. (Changed 2026-12-26: the follow rule now keeps loops in a row from nesting first, which costs gotos; real 81 against 80, random 2,457 against 2,526.) | Task 4 |
| 2 | A required repair may be expensive in **default** output. #2842's coverage proposal records what its repair of stale reads cost: user CPU from 249 s to 344 s on three binaries (two runs each), and 1,494 s to 2,118 s (+42%) on the twelve (one run). | If a required repair raises default CPU, land it active only in FCS runs, as the global-storage condition fold already is. Settle its cost before step 11 makes FCS the default. | Task 9 |
| 3 | The real-world run found seven functions `diverged` only under forced FCS. Four show a widened return type (such as `uchar` to `int`), one has other types and was not traced (`rs-ripgrep-amd64` `0x316450`), one uses a wrong variable (`pe-7zr-x86` `0x45dec0`), one lost its stack-protector call to an intended cleanup (`amd64-bash` `0x40b70`). They were found after the design was approved. | Re-verify them in 6a. What is left is fixed in parallel and must be closed before **6c**, not 6a. The stack-protector case is explained, not fixed. | Task 6 |
| 4 | The sweeps are the longest waits, and they split by binary. | Allow two Azure VMs at once while Tasks 8 to 10 run, always deleted afterwards. With one VM the plan is the same, but the arms run one after another. | Task 8 |

## Global Constraints

Plan 1's constraints apply: no code from `vendor/`, no name, address or path branches, English only, zero new dependencies, every new test seen to fail with its fix broken, no heavy cargo work on the Mac, merge and never rebase, "FreshBench: not measured, no M2 corpus frozen yet". In addition:

- **Default output is byte-identical** in every PR of this plan except the repairs (PRs J and K).
- FCS stays behind `FISSION_FCS`. Functions FCS declines keep the established structuring.
- The checker shares no code with the planner, the View or the emitter. It must not import `planner`, `seed` or `cfg_analysis`.
- FCS still declines irreducible functions (`has_virtual_or_irreducible`), landing pads and unresolved terminators after this plan.
- Correctness is `verify` with checked runs. Counts of gotos and `switch`es are gates only where a task says so, and never a readability claim.
- Commit messages end with the attribution line of the session that writes them (plan 1, ruling R8); PR bodies end with `🤖 Generated with [Claude Code](https://claude.com/claude-code)`.
- A PR is queued once CI passes, at the reviewed SHA only (owner, 2026-12-25).

### Commands

`TEST <filter>`, `FULL` and `BYTES` are those of plan 1. Three more run off the Mac, on the twelve x86-64 binaries of BYTES:

```bash
# SWEEP <cli> <label> <arm>: arm is default | forced | seed
export FISSION_BENCHMARK_NO_CACHE=1            # every arm
# forced: FISSION_FCS=1 FISSION_EXPERIMENTAL_STRUCTURING_ORACLE=1 FISSION_EXPERIMENTAL_STRUCTURING_FORCE=FCS
# seed:   forced, and FISSION_FCS_SEED=1      (from Task 6)
fission_cli --resource-root "$FISSION_DATA" decomp "$BIN" --all --no-db --json --no-stats --jobs 4
# a second pass with FISSION_PREVIEW_DIAG=1 --jobs 1 says which functions FCS took and why it declined the rest.
# A function's FCS line comes before its "build_hir done: fn=0x.." line; "pipeline start" lines also name callees.

# VERIFY <cli> <arm> <address list>: the same environment as the arm
fission_cli --resource-root "$FISSION_DATA" verify "$BIN" --addresses-file "$LIST" --tier ground-truth --runs 32 --jobs 4 --no-db --json

# STOP <before> <after>: the design's stop rule, below
```

**STOP.** For every function FCS takes in the *after* forced run:

1. *Before* is the *before* build's forced output if FCS took the function there, else its default output.
2. If the text differs, VERIFY both sides, each with its own build and arm.
3. Report the table of verdict moves with checked runs beside every verdict.
4. **Any `equivalent` -> `diverged` stops the PR.** A function that becomes `diverged` from another verdict does not stop it, but the PR explains each one.
5. For each function of point 4, VERIFY the `seed` arm. If that diverges too, the host's lowering is wrong: fix it at its owner in its own PR, which lands first. If not, the planner, the View or the emitter is wrong: fix it in this PR. No function is excluded.

Record the SHA-256 and commit of both binaries; equal hashes make a comparison void. A verdict of `unsupported`, `harness` or 0 checked runs says nothing and is counted separately.

## Review Focus

1. **A loop that reaches the first block of the function**, so block 0 has a way in: it must neither fold into its own `switch` nor recurse without end. Test in Task 5.
2. **A function with thousands of comparisons in a row**: the View's walks recurse per block today and must not overflow a 2 MB stack once the size limit is gone. Test in Task 5.
3. **`if (bad) return -1;` inside a loop**, in the middle and at its end: it must stay where it happens and not become a jump. Tests in Task 3.
4. **A `continue` in a loop tested at the bottom**: a `do` would run the test where the graph does not. The planner must write `while (1)`. Test in Task 3.
5. **Two variables exchanged by every round**: the copies must stand on the right side of the backward edge, which the checker cannot see. Test in Task 7.

## File Structure

| File | Responsibility after this plan |
|---|---|
| `S/fcs/planner.rs` | the one-pass planner, loops and irreducible graphs included |
| `S/fcs/planner/loops.rs` (new) | which blocks a loop holds and what follows it |
| `S/fcs/view.rs`, `S/fcs/dispatch.rs` | the View of any single-entry graph; own `return`s as leaf nodes |
| `S/fcs/check_view.rs`, `S/fcs/check_dispatch.rs` | the same for the View's checker |
| `S/fcs/seed.rs` | `all_gotos`, also for nodes without a label |
| `S/fcs/host.rs` | admission, planning by `planner` or `seed`, commit |
| `T/fcs_chart/` (new) | the exhaustive search: `bitset`, `chart`, `rules`, `survivors`, `oracle` and their tests |
| `crates/fission-midend-structuring/fixtures/fcs_loop_graphs.txt` (new) | cyclic graphs with #2842's goto count for each |
| `B/materialize/fcs_loop_tests.rs` (new) | loops on the production builder against their p-code |

## PRs, and what runs in parallel

| PR | Branch | Task | Design | Opens when | Checks besides CI and FULL | Stops when |
|---|---|---|---|---|---|---|
| E | `docs/fcs-plan-2` | 1 | - | now | `doc_drift.py` | - |
| F | `feat/fcs-planner-loops` | 3, 4 | 5 | plan 1's PR D has merged | goto totals, benches; BYTES (12 forced hashes) if H has merged | a program is refused or runs unlike its graph; decision 1's bound; STOP on a forced difference |
| G | `feat/fcs-view-cycles` | 5 | 6c, prepared | plan 1's PR C has merged | BYTES (24 hashes) | any hash differs |
| H | `feat/fcs-uses-planner` | 6 | 6a | D, G and the four loop-free repairs of design row 1 have merged | BYTES (12 default hashes), STOP, ROBUST, planning time | STOP; a default hash differs; a budget or size decline is left |
| I | `refactor/fcs-chart-to-tests` | 10 | 6a | H has merged | BYTES (24 hashes) | any hash differs |
| J | `fix/unread-entry-saves` | 2 | 6b | now | REPAIR (Task 9) | REPAIR |
| K1.. | one per repair | 9 | 6b | the experiment names it | REPAIR | REPAIR |
| L | `feat/fcs-loops` | 7, 11 | 6c | F, H, J and every K have merged | BYTES (12 default hashes), STOP, ROBUST, the #2842 gate, planning time | any of them |

**Deviation from design section 8 (ruling, 2026-12-25).** The design puts step 6a after step 5. Here H does not wait for F: 6a needs only the loop-free planner, and the owner asked for speed. Safeguard: if H has merged when F opens or is updated, F also passes BYTES on forced-FCS output, because the plans of loop-free graphs must not change. Any difference goes through STOP.

**ROBUST** is one forced run over the 29 binaries of the real-world report (fetched by URL and SHA-256, never executed), against the same build's default run. It stops on a panic, a crash, or a function that times out or fails only when forced. It reports declines by reason and by block count.

Work starts before the PR it depends on has merged: branch from that PR's branch, and merge `origin/main` once it lands. Only *opening* a PR waits.

| Lane | Tasks, in order | Needs to start | Files it owns |
|---|---|---|---|
| Planner | 3, 4 | plan 1 Task 8's code | `S/fcs/planner*`, `S/cfg_analysis/`, `T/fcs_planner.rs` |
| View and host | 5, 6, 7, then 10 | plan 1 Task 7's code | the rest of `S/fcs/`, the other `T/fcs*`, `B/materialize/fcs_*` |
| Reference and experiment | 2a, 8 | nothing for 2a; Task 7's code for 8 | throwaway trees only |
| Repairs | 2b, 9 | nothing for 2b; a result of Task 8 for 9 | `B/` outside `fcs_*`, `fission-midend-normalize` |
| Text | 1 | nothing | `docs/` |

This is safe for these reasons:

- **The lanes own disjoint files.** The exceptions are `benches/throughput.rs`, where each lane adds functions of its own, and one call of `planner::plan` in `host.rs`, whose new argument the later of F and H supplies.
- **No lane can change what another one measures.** F is called by tests only until H has merged; from then on the host calls its planner for loop-free functions, so F also passes BYTES on forced-FCS output. G is byte-identical by its gate. The host reads graphs with `Cfg::new`, which refuses cycles, until PR L.
- **Every gate builds from the merge base and the PR's head**, so what lands in between is in both binaries. If a PR on this list lands between a gate and the queue and touches a crate the gate depends on, merge `origin/main` and run the gate again.

The longest chain is: plan 1 Task 7, then 5, 6, 7, 8, 9, 11, with Task 3 beside it and done before Task 8's main arms. To shorten it, Task 8's first arm needs neither PR F nor any merge, and Task 11's reference tree is ready from Task 2.

---

### Task 1: Change proposal and this plan

**Files:** Create `docs/proposals/2026-12-26-fcs-one-pass-output.md` from `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md`. This plan is the PR's other file.

**Interfaces:** none. ADR 0006 asks for the proposal before 6a changes any FCS body.

- [ ] **Step 1: Fill the template** for 6a and 6c together.
  - *Baseline anchors*, by address: OmaQ `0x40ff3b` (a loop that breaks without the entry-save repair), and one loop-free function of 13 or more blocks and one loop from the decline lists of the real-world report. Record their default output and verdict with checked runs.
  - *Owner proof*: structuring. FCS declines these for size, budget or a cycle.
  - *Invariant*: the dominator placement of design section 2. *Validation matrix*: the PR table above.
- [ ] **Step 2: Check.** Run: `python3 scripts/check/doc_drift.py`. Expected: exit 0.
- [ ] **Step 3: Commit**, open PR E. `git commit -m "docs(fcs): plan loops and the switch to the one-pass planner"`

---

### Task 2: What can start today: the reference tree, and the known repair

Two independent halves; give them to two people.

**Files:**
- 2a: nothing in the repository. Harness and results go to a private report directory outside it. The sweep, repair-switch, ablation and conflict-resolution scripts of the takeover report of 2026-12-24 are the starting point.
- 2b: Create `crates/fission-midend-normalize/src/idioms/entry_saves.rs`; modify `idioms/mod.rs`, `idioms/prologue.rs`, `pipeline/groups.rs`.

**Interfaces (2a):** Produces, for Tasks 4, 8 and 11:

- `REF`: a throwaway tree, `origin/main` with #2842 (`fdda35d75`) and #2689's last commit `ac2f0b750` merged; #2842 lacks that commit, and the two merge without conflict. Where a repair has since landed in another form, take `main`'s form.
- `fcs_gate.py` with the commands `sweep CLI LABEL ARM`, `verify CLI LABEL ARM LIST`, `stop BEFORE AFTER` and `count LABEL_A LABEL_B`. `stop` implements STOP. `count` prints `goto` and `switch` totals over the functions FCS took in both.
- `loop_graphs.txt`: one line per graph, `<gotos> <terms>`, terms as in plan 1's fixture (`S1,2,3 B2 R C1,2`).

- [ ] **2a, step 1: Build `REF`** and its binary. Run its own `fcs` tests. Expected: pass.
- [ ] **2a, step 2: Give every remaining repair a switch**, read from one variable `FISSION_ABL` in `REF` only. The takeover's switch script has most; it lacks `widen`, `carriers`, `saves` and `labels`, and has no use for repairs that landed.

| Tag | Repair | Source |
|---|---|---|
| `widen` | zero extensions stay unsigned across a widening | `ac2f0b750` (`widening.rs`, `cast_wide.rs`; #2689 only), `7b0f7a548` (#2842) |
| `branchcond` | test the value before the branch overwrites it | `b612419b1` (`branch_condition.rs`) |
| `guarded` | a guarded tail keeps the binding's name | `guarded_tail/bodies.rs` |
| `selects` | a merged value is not chosen by what an arm overwrote | `1f8995e19`, `9198db012`, `53e1f5949` |
| `carriers` | a merge no value reaches gets its own variable; builds on `selects` | `368fd09d5`, `89d376e2e` |
| `stale` | a stale read gets the register's value; builds on `selects` and `carriers` | `b612419b1`, `20acff6ac`, `e9d689e67`, `c40c3ab30`, `5f4039150` |
| `condexe` | the global-storage condition fold on the default path | `8d573129c` |
| `saves` | unread entry saves go (2b) | `c95886ef4` |
| `labels` | `case` labels come from the table | `fdda35d75` |

  Check each switch once: with it off, the output of at least one function of the twelve binaries changes. A switch that changes nothing is broken or the repair has no effect there; find out which.
- [ ] **2a, step 3: Write `fcs_gate.py`** and test it on data with a known answer: `stop` on two sweeps of the same binary reports no difference; with one verdict edited by hand to `diverged` it reports a stop.
- [ ] **2a, step 4: Write `loop_graphs.txt`** from two sources, keeping cyclic graphs only, distinct and sorted. *Random:* 3,000 graphs from the `random_graph` of #2842's `T/fcs_loops.rs`, 2 to 12 blocks, those `structure` closes. *Real:* in a forced run of `REF`, every `view.cfg` that `attempt` emits a body for. The goto count is the number of `Stmt::Goto` in the emitted statements, on both sides of the later comparison. Put `# random` and `# real` before the two parts.
- [ ] **2b, step 1: Port the tests** of `entry_saves.rs`, run `cargo xtask remote nextest run -p fission-midend-normalize entry_saves`. Expected: does not compile.
- [ ] **2b, step 2: Port `pub fn remove_unread_entry_saves(func: &mut PreHirFunction) -> bool`** and register it after `remove_entry_register_spills`. Expected: pass. Break rule 3 (the register still holds the caller's value) and see a test fail.
- [ ] **2b, step 3: Run REPAIR** (Task 9), open PR J. `git commit -m "fix(normalize): drop saves of callee-saved registers that nothing reads"`

---

### Task 3: Loops and irreducible graphs in the planner

**Files:**
- Create: `S/fcs/planner/loops.rs`
- Modify: `S/fcs/planner.rs`, `T/fcs_planner.rs`

**Interfaces:**
- Consumes: plan 1's `planner::plan`, `MAX_DEPTH`, `ImmDomTree::from_entry`, `T/fcs_run.rs` (`tables_with_empty`, `follows`, `shape`, `random_graph` from `T/fcs_loops.rs`).
- Produces:

```rust
// planner.rs
#[derive(Clone, Copy)]
pub struct Nodes<'a> {
    /// Nodes `0..named` are host blocks and can have a label.
    pub named: usize,
    /// `Tables::empty`: which bodies print nothing.
    pub empty: &'a [bool],
}
/// Any graph whose one entry is block 0. `Err(Decline::BadEntry)` for several entries; nothing else fails.
pub fn plan(cfg: &Cfg, nodes: Nodes<'_>) -> Result<Rc<Region>, Decline>;
```

**The rules.** Plan 1's rules stay, and give the same plan for a loop-free graph. `rank` is the position in `cfg.rpo()`. "Backward" means `rank(source) >= rank(target)`; a "loop edge" is one whose target dominates its source.

*1. Loops.* `h` heads a loop when a loop edge leads to it. The loop is `h` and what reaches a loop edge to `h` without passing `h`. Find all loops with one walk that skips over inner loops already found.

*2. Follow.* Take heads by ascending `rank`, so an outer loop decides first. `text(h)` is `h`'s dominator subtree without what an outer loop has moved behind itself. A *tail* is a block of `text(h)` outside the loop whose dominator parent is in the loop. Candidates for the follow `f`:
  - none;
  - the target outside `text(h)` that most edges out of `text(h)` lead to (tie: smaller `rank`);
  - the 8 tails with the most ways in (tie: smaller `rank`).

  For a tail `f`, the blocks of `text(h)` reachable from `f` without passing `h` *move behind the loop*; the rest is held. Choose the smallest of, in order: edges out of the held blocks that do not lead to `f`, plus those that lead to `f` from inside a `switch` of `text(h)`; the number of held blocks; no follow before any follow, then the `rank` of `f`. What moves is a union of whole tails, so price candidates on a graph with one node per tail.

*3. Placement.* What moved and has its dominator parent among the held blocks becomes a **join of the loop**, whatever its ways in. These are ordered by plan 1's join rule, where `falling` starts as the edges to `f` that can be a `break`. A loop is one item in its list, entered at `h`, followed by its joins.
  - "One way in", which makes a child an arm, **does not count loop edges to that child**. So `if (c) { while (..) .. }` nests.
  - A backward edge never counts in `tail` nor in the waiting order of joins. That makes irreducible graphs work without a rule of their own: their entries are joins, and the edge back is a `goto`.
  - A direct edge to `next` does fall, backward or not. So `if (bad) return -1;` at the end of a round stays a guard.
  - When neither arm of a `Cond` falls and both are the same size, lift the one whose text ends in an edge to `next`; else the true arm, as before.

*4. Edges*, the first that applies: nested or `next`: nothing; the innermost loop's head: `Continue`; its follow, with no `switch` in between: `Break`; else `Goto`. Inside a loop, `next` of the last item is `h`.

*5. After the loop.* `After::Flow` if no `break` leaves it or `f` is what comes next in the text. Otherwise rule 4 for the surrounding loop gives `Break`, `Continue` or `Goto(f)`. Never put an `After::Break` or `After::Continue` where that jump is illegal: the checker refuses it even when it cannot be reached (plan 1, ruling R10).

*6. Form.* `While` if the body's first region is `h`'s `Conditional` with one arm `Break` and the other `Fallthrough`, and `h` is empty. Else `DoWhile` if the body's last region is such a `Conditional` and no `Continue` of this loop stands in the body. Else `Forever`.

*7. Depth.* A loop's body is one list deeper. At `MAX_DEPTH` no loop is made: `h` is placed like any block, its inner joins first, then the loop's joins, and edges back to it are `goto`s.

- [ ] **Step 1: Write the failing shape tests** in `T/fcs_planner.rs`, each also checked and followed (64 runs). All shapes are [model].

| Test | Terms (`e`: empty blocks) | Shape |
|---|---|---|
| `a_test_at_the_top` | `Br1, Cond(2,3), Br1, Ret` | `0 loop(1 if!(break) 2) 3 return` |
| `a_test_at_the_top_alone` | the same, e = 1 | `0 while 1(2) 3 return` |
| `a_test_at_the_bottom` | `Br1, Br2, Cond(1,3), Ret` | `0 do(1 2) while 2 3 return` |
| `a_loop_without_a_way_out` | `Br1, Br2, Br1` | `0 loop(1 2)` |
| `two_breaks` | `Br1, Cond(2,4), Cond(4,3), Br1, Ret` | `0 loop(1 if!(break) 2 if(break) 3) 4 return` |
| `an_error_exit_stays_inside` | `Br1, Cond(2,5), Cond(3,4), Ret, Br1, Br6, Ret` | `0 loop(1 if!(break) 2 if(3 return) 4) 5 6 return` |
| `an_error_exit_at_the_end` | `Br1, Cond(2,4), Cond(1,3), Ret, Ret` | `0 loop(1 if!(break) 2 if!(3 return)) 4 return` |
| `work_before_a_break` | `Br1, Cond(2,5), Cond(3,4), Br5, Br1, Ret` | `0 loop(1 if!(break) 2 if(3 break) 4) 5 return` |
| `a_continue_keeps_the_last_test_inside` | `Br1, Cond(2,3), Cond(1,3), Cond(1,4), Ret` | `0 loop(1 if(2 if(continue)) 3 if!(break)) 4 return` |
| `a_loop_in_a_loop` | `Br1, Cond(2,5), Cond(3,4), Br2, Br1, Ret` | `0 loop(1 if!(break) loop(2 if!(break) 3) 4) 5 return` |
| `an_inner_loop_left_two_ways` | `Br1, Cond(2,5), Cond(3,1), Cond(2,4), Br5, Ret` | `0 L1: loop(1 if!(break) do(2 if!(goto 1) 3) while 3 4 break) 5 return` |
| `an_arm_may_hold_a_loop` | `Cond(1,3), Cond(2,3), Br1, Ret` | `0 if(loop(1 if!(break) 2)) 3 return` |
| `a_loop_in_an_arm_that_leads_elsewhere` | `Switch{1,2}, Cond(3,2), Br4, Cond(3,4), Ret` | `0 switch(1 if(do(3) while 3 goto 4) \| ) 2 L4: 4 return` |
| `a_case_that_leaves_the_loop` | `Br1, Switch{2,3,4}, Br1, Br5, Br1, Ret` | `0 loop(1 switch(2 \| 3 5 return \| 4))` |
| `a_cycle_entered_twice` | `Cond(1,2), Br2, Cond(1,3), Ret` | `0 if!(goto 2) L1: 1 L2: 2 if(goto 1) 3 return` |

  `a_case_that_leaves_the_loop` differs from #2842 on purpose. #2842 does not count the jump out of the `switch` and prints `goto 3`; design section 2.3 counts it, which leaves no goto.
- [ ] **Step 2: Write the failing property tests**:

```rust
#[test]
fn every_random_plan_with_cycles_is_accepted_and_runs_like_the_graph() {
    // 2,000 graphs from random_graph, 2 to 14 blocks, each block empty one time in three:
    // check == Ok(()), follows(.., 24). At the end:
    assert!(cyclic > 1_000 && irreducible > 300);
    assert!(forever > 100 && whiles > 100 && do_whiles > 100);
}
#[test]
fn large_random_graphs_with_cycles_are_accepted() { /* 200 graphs up to 200 blocks: check, follows(.., 8) */ }
#[test]
fn loops_nested_too_deep_become_jumps() {
    // block i of 0..100 is Cond(i + 1, i - 1), but block 0 is Cond(1, 101); 100 is Br(99); 101 returns
    assert_eq!((loops, gotos), (MAX_DEPTH, 100 - MAX_DEPTH)); // accepted by the checker
    assert!(deepest_list(&region) <= MAX_DEPTH);
}
#[test]
fn a_long_function_of_loops_does_not_exhaust_the_stack() { /* 2 MB thread, 10,000 loops of 3 blocks in a row */ }
#[test]
fn several_entries_are_declined() { /* Err(Decline::BadEntry) */ }
```

  In the model, 2,000 such graphs gave 1,309 cyclic, 600 with an irreducible cycle, and 1,315 / 244 / 492 loops of the three forms. If a counter misses, change the drawing weights, not the bound. Large graphs: draw 200 blocks with edges at most 20 back, keep the reachable part, and renumber. Plan 1's `a_loop_is_declined` goes.
- [ ] **Step 3: Run `TEST fcs_planner`.** Expected: does not compile (`Nodes`).
- [ ] **Step 4: Implement.** Plan 1's tests must still pass with only the call changed, the totals `(473, 135, 136)` included. If a shape differs, compare the rules and the goto count before touching the text.
- [ ] **Step 5: Break each rule once** and see a test fail: do not move what `f` reaches (label scope); count a loop edge as a way in; let `DoWhile` ignore a `Continue`; take joins in plain `rank` order. Restore.
- [ ] **Step 6: Commit.** `git commit -m "feat(fcs): plan loops and irreducible graphs, in tests only"`

---

### Task 4: The planner against #2842, and its cost with loops

**Files:** Create `crates/fission-midend-structuring/fixtures/fcs_loop_graphs.txt` (from Task 2a); modify `T/fcs_planner.rs`, `benches/throughput.rs`, `README.md` of the crate.

- [ ] **Step 1: Add the fixture.** Its first line is a comment: "Cyclic control-flow graphs, random and from real functions, terminators only, with the gotos PR #2842 needed; no names, addresses or bytes."
- [ ] **Step 2: Write the test** `loops_need_no_more_gotos_than_in_2842`. It asserts the number of graphs in each part, that the checker accepts each plan, and with decision 1: `real_planned * 100 <= real_reference * 105` and `random_planned * 100 <= random_reference * 105`. Without decision 1, both parts use `<=`.
- [ ] **Step 3: Run it.** On a miss, print the graphs where the planner needs more and sort them by shape. A shape that repeats asks for a better rule in Task 3, never for a search. **If the bound still fails, stop and take the list to the owner; do not change a number.**
- [ ] **Step 4: Add benches** `fcs_linear_plan_{loops,exits,nest}_n{512,1024,2048,4096}`: loops of 3 blocks in a row; one loop where every second block has its own exit; loops nested 16 deep, repeated. Expected: p50 grows at most 2.3 times per doubling.
- [ ] **Step 5: Commit**, run FULL, check that `git grep -n "planner::" -- 'crates/*/src'` finds no production caller besides PR H's, open PR F. If H has merged by then, or merges before F does, also run BYTES on forced-FCS output; a difference goes through STOP. `git commit -m "test(fcs): compare planned loops with PR 2842"`

---

### Task 5: The View and its checker on any graph

This task owns the points plan 1's reviews deferred on `check_view` and cycles.

**Files:** Modify `S/fcs/view.rs`, `S/fcs/dispatch.rs`, `S/fcs/check_view.rs`, `S/fcs/check_dispatch.rs`, `S/fcs/emit.rs`, `T/fcs_dispatch.rs`, `T/fcs_large.rs`, `T/fcs_loops.rs`, `benches/throughput.rs`.

**Interfaces:**
- Consumes: plan 1 Task 7 (`check_view` in its own module, `dispatches` as a worklist).
- Produces: `view::rewrite` and `check_view::check_view` accept an `Original` whose graph is any `Cfg::whole(terms, vec![0])`. Signatures stay. `rewrite` builds its graph with `Cfg::whole`; the host still admits with `Cfg::new`, so production sees no cycle.

| Where | Change |
|---|---|
| `capture_order` | an edge to a block that is still open in a depth-first walk from block 0, in slot order, does not count as a way in. The walk is iterative. The order for a loop-free graph is unchanged |
| `Tree::may_fold` | never folds block 0: the function itself enters it |
| `Original::is_read_along`, `Tree::grow` | worklists instead of recursion; `asked` holds only the blocks walked, not one list per block of the function |
| `find` | a flag per block instead of searching every `folded` list |
| `check_view` | refuses a graph or view whose entries are not `[0]` (`Clause::Edge`), instead of ignoring later entries |
| `materialize` | a sequence of fewer than two regions, and `After::Goto` to a missing block, are an `EmitError`, not a panic |

- [ ] **Step 1: Write the failing tests.**
  - `T/fcs_dispatch.rs`: `comparisons_that_jump_back_are_one_switch` (`Br1; x == 1 ? 3 : 2; x == 2 ? 4 : 1; Ret; Ret`: block 2 folds into block 1, whose default leads to node 1 itself; `check_view` is `Ok`); `the_first_block_never_folds_into_a_later_one` (`x == 1 ? 2 : 1; x == 2 ? 3 : 0; Ret; Ret`: terminates, block 0 stays, `check_view` is `Ok`); `a_cycle_of_missing_comparisons_is_rejected` (a view that leaves out two decision blocks which lead to each other and are entered from a `Br`: `Clause::Own`, and it returns); `a_view_with_a_second_entry_is_rejected` (`Clause::Edge`).
  - Beside `capture_order` in `S/fcs/view.rs`: `a_loop_is_captured_after_what_enters_it` (`Br2, Ret, Cond(3,1), Br2` gives `[0, 2, 1, 3]`), and `the_order_of_a_loop_free_graph_is_plain_kahn` (500 random loop-free graphs against the old rule, written out in the test).
  - `T/fcs_large.rs`: `four_thousand_comparisons_in_a_row` in a 2 MB thread: `rewrite` and `check_view` on 4,096 comparisons of one value whose bodies assign a variable nothing reads.
  - `T/fcs_loops.rs`: `a_short_sequence_is_not_printed` and `a_loop_that_goes_on_nowhere_is_not_printed` (`EmitError`).
- [ ] **Step 2: Run `TEST fcs`.** Expected: the new tests fail; the first-block test may do so by exhausting the stack.
- [ ] **Step 3: Implement**, then `TEST fcs`. Expected: pass, with every earlier test unedited.
- [ ] **Step 4: Add benches** `fcs_view_{diamonds,comparisons}_n{512,1024,2048,4096}` (`rewrite` and `check_view`). Expected: p50 grows at most 2.3 times per doubling.
- [ ] **Step 5: Commit**, run FULL and BYTES, open PR G. `git commit -m "feat(fcs): the view and its checker take graphs with cycles"`

Deferred points that stay open, with their owner: loops with several entries (no test) belong to the landing-pad PR of design step 10. `check_loop_heads`, which no certificate can fail, stays as a guard. The `empty` update in `drop_jump_targets` is compared by `check_view` in the View it ends in.

---

### Task 6: FCS uses the planner for loop-free functions (6a)

**Files:** Modify `S/fcs/view.rs`, `S/fcs/check_view.rs`, `S/fcs/seed.rs`, `S/fcs/host.rs`, `S/fcs/census.rs`, `crates/fission-pcode/src/midend/pass/structuring.rs`, `T/fcs_host.rs`, `T/fcs_dispatch.rs`, `B/materialize/{fcs_host_tests,fcs_switch_tests}.rs`, and the call sites of `all_gotos`.

**Interfaces:**
- Consumes: `planner::plan` (plan 1's form, or Task 3's if PR F landed first), Task 5.
- Produces:

```rust
// seed.rs: a node `named..` has no label, so the arm that leads to it holds it
pub fn all_gotos(cfg: &Cfg, named: usize) -> Vec<Rc<Region>>;
// host.rs
pub enum HostPlan { OnePass, AllGotos }                     // Copy, Default = OnePass
pub struct HostConfig { pub plan: HostPlan, pub order: CaptureOrder }
/// `HostConfig::default()`, or `AllGotos` with `FISSION_FCS_SEED=1`: the control of the stop rule.
pub fn host_config() -> HostConfig;
pub enum HostOutcome {
    Declined(HostDecline),
    Rejected { cert: Vec<Rc<Region>>, error: CheckError },
    Emitted { cert: Vec<Rc<Region>>, body: Vec<PreHirStmt> },
}
pub fn preview_by_fcs<H: StructuringHost>(host: &mut H, config: &HostConfig) -> Result<Option<Vec<PreHirStmt>>, MlilPreviewError>;
pub fn commit_by_fcs<H: StructuringHost>(host: &mut H, config: &HostConfig) -> Result<Option<Vec<PreHirStmt>>, MlilPreviewError>;
```

- Gone from the host: `HOST_MAX_BLOCKS`, `HOST_MAX_EDGES`, `HOST_EXACT_BUDGET`, `too_large`, `LastPlan`, `HostOutcome::Inconclusive`, and the words `budget` and `too-many-blocks`. `Cfg::new` stays in `read_cfg`: **loops are still declined.**
- `FISSION_FCS_SEED` does nothing without `FISSION_FCS=1`, as `FISSION_FCS_TIES`.

**Own `return`s.** An arm of a `Cond` with a `return` of its own becomes a node with an empty body and that `return`, as an arm of a `switch` does today; the block's body stays as it was. `guard` in `view.rs` and `read_guard` and `is_guarded` in `check_view.rs` go. The checker's rule for every node from `blocks.len()` on: a `Ret` with an empty body and exactly one way in, and it states the `return` of the original edge it stands for. A plain jump with a `return` of its own still ends its block in it.

- [ ] **Step 1: Write the failing tests** in `T/fcs_host.rs`.
  - `an_arms_own_return_is_a_node`: for `Cond(1,2)` where edge `0 -> 2` has its own value, the view has one node more than blocks kept, no `if` in any body, and `check_view` is `Ok`.
  - Rejections (`check_view` is `Err`): that node states another edge's value; a second edge leads to it; it has a body.
  - `a_function_of_any_size_is_planned`: 65 blocks in a row, and 40 diamonds in a row, are `Emitted`. It replaces `a_function_over_the_host_limit_is_still_declined`, `an_exhausted_exact_budget_is_inconclusive` and `a_host_run_bounds_exact_mode_on_a_twelve_block_function`.
  - `the_seed_jumps_along_every_edge_it_can`: with `AllGotos`, the diamond and `an_arms_own_return` graph follow the CFG on every valuation; no `goto` names a node without a block.
  - `a_cyclic_cfg_is_declined_by_admission` stays as it is.
- [ ] **Step 2: Run `TEST fcs`.** Expected: does not compile.
- [ ] **Step 3: Implement.** In `B/`, `seed_config` becomes `HostPlan::AllGotos`, and `plan.cost.g == 0` becomes `!has_goto(&body)`. The "exhausted" part of `t12_an_fcs_attempt_does_not_change_the_baseline_output` goes; the emitted and the declined part stay.
- [ ] **Step 4: Run `TEST fcs` and `cargo xtask remote nextest run -p fission-pcode fcs_`.** Expected: pass. Then give two leaf nodes each other's value and see `check_view` refuse it; restore.
- [ ] **Step 5: Commit.** `git commit -m "feat(fcs): plan loop-free functions in one pass"`
- [ ] **Step 6: Take the baseline** on `main` once the four loop-free repairs of design row 1 have landed: forced sweep and verdicts. The ten functions of the takeover report must not be `diverged`. **If one is, 6a waits for its repair**, as design row 1 says. Verify the seven functions of decision 3 on both builds and list the results.
- [ ] **Step 7: Run the gate**, parts in parallel: BYTES (default half), STOP, ROBUST, planning time.
  - Declines: no `budget`, no `too-many-blocks`; `cyclic` remains. Report the counts by reason, before and after.
  - Planning time: 4 and 6 diamonds against 14.9 and 320 us. The share of worker CPU in `fcs::planner` and `fcs::check*` comes from `perf record` on Linux over the 27 timing binaries, with line tables and 1 worker; the design proposes at most 1%. Over it, find out why before opening the PR.
- [ ] **Step 8: Open PR H** with the verdict table, the declines and the goto and `switch` counts.

---

### Task 7: Loops in the host, not yet merged

This is PR L's code. It is written now because Task 8 runs it.

**Files:** Modify `S/fcs/host.rs`, `S/fcs/census.rs`, `T/fcs_host.rs`; create `B/materialize/fcs_loop_tests.rs`; modify `B/materialize/mod.rs`.

**Interfaces:**
- Consumes: Tasks 5 and 6; Task 3 for the `OnePass` plan (the `AllGotos` plan needs only 5 and 6).
- Produces: `read_cfg` admits with `Cfg::whole(terms, vec![0])`. The word `cyclic` leaves `HostOutcome::reason` and the census. `loop_stmt` takes `LoopTest<HostTerm>` instead of a form and an optional test, so a mismatched pair cannot be written.

- [ ] **Step 1: Port the failing host tests** from `fdda35d75:T/fcs_host.rs`: the interpreter that answers a test the other way round on every visit, `loops_follow_the_cfg_on_every_valuation` (all three forms more than 15 times each), `a_loop_is_written_after_where_its_test_stands`. Add `a_loop_as_jumps_follows_the_cfg` with `AllGotos`. `a_cyclic_cfg_is_declined_by_admission` goes; `the_census_reports_every_reason_not_only_the_first` expects `["switch", "unreachable"]`.
- [ ] **Step 2: Port the failing builder tests** from `fdda35d75`: `a_loop_that_exchanges_two_values_returns_what_the_pcode_does` (both capture orders) and `the_values_a_round_ends_with_matter`. The two tests on whole graphs wait for design step 7; instead, `a_cycle_entered_twice_is_still_declined` expects `VirtualOrIrreducible` from the usual host.
- [ ] **Step 3: Run `TEST fcs` and the `fission-pcode fcs_` tests.** Expected: the new tests fail with `cyclic`.
- [ ] **Step 4: Implement**, run both again. Expected: pass. If an exchange test fails only for want of a repair in Task 2's table, that is a result for Task 8, not a reason to change the test.
- [ ] **Step 5: Commit** on `feat/fcs-loops`. Do not open the PR. `git commit -m "feat(fcs): take functions with loops"`

---

### Task 8: The loop experiment

Throwaway trees only; the result is a report outside the repository and a list of required repairs.

**Two binaries**, built from the same `origin/main`:

| Name | Content |
|---|---|
| `E-main` | `main` + G + H + F + Task 7 |
| `E-all` | `E-main` + every remaining repair with its switch: Task 2's `REF` with `S/fcs/`, `T/` and the two callers in `fission-pcode` replaced by `E-main`'s |

`E-all` needs no whole-graph code; leave `pass/whole_graph.rs` out.

- [ ] **Step 1: Early arm, before PR F exists.** Build `E-main` without F and run the `seed` arm. Verify the functions with a loop. An `equivalent` -> `diverged` here is a host fault by construction. It starts the matching repair early, but **does not make it required**: only step 3 does. A clean seed arm clears nothing, because `verify` cannot follow every `goto` body.
- [ ] **Step 2: Run the arms** on the twelve binaries. *Before* for each function is STOP's: the forced output of `main` with 6a if FCS took it there, else default output, of the same tree.

| Arm | Build | `FISSION_ABL` | Verify |
|---|---|---|---|
| M | `E-main` forced | - | every function with a loop that FCS takes |
| A | `E-all` forced | none off | the same functions |
| A-x, one per tag | `E-all` forced | `x` | functions whose text differs from arm A |

  One build serves arm A and every A-x, and binaries are independent, so split the work by (arm, binary) over the machines. Start with M and A; the A-x arms do not wait for their verdicts.
- [ ] **Step 3: Decide**, per function, comparing with *before*:

| Seen | Conclusion |
|---|---|
| M is not `equivalent` -> `diverged`, and no A-x is | no repair is needed for it |
| M is; A is not; one or more A-x are | those repairs are required |
| M is; A is not; no A-x is | two repairs each suffice: switch off pairs. If still none, add single repairs to `E-main`. Take the smallest set that fixes it |
| M is not; some A-x is | required too (design section 8), and also check that the pair it hides behind is |
| M is, and A is as well | no known repair helps. VERIFY the seed arm: `diverged` there is a new host defect, fixed as a K PR; otherwise it is a fault in FCS, fixed on its lane's branch, and M and A run again |

  A repair that `carriers` or `stale` builds on is required with it (table in Task 2). `saves` is required already.

  The experiment has two positive controls. **If either does not fire, the experiment is broken; fix it before using any result.**
  - *Unset reads:* OmaQ `0x40ff3b`, arm A against A-`saves`. The verdict stays `equivalent`, because nothing uses the values read, so check `undefined_reads`: it gains `every_path` entries. A new `every_path` read means that the repair is required, whatever the verdict.
  - *Verdicts:* iotkit `0x17c20` and `0x19930`, arm A against A-`stale`: `equivalent` (32 of 32 runs) becomes `diverged` (12 of 12).
- [ ] **Step 4: Report** the required list, each with its functions, verdicts and checked runs; the newly `diverged` functions with their cause; the number of functions that `verify` could not judge. A repair not on the list is not carried over (owner decision 5 of the design).

---

### Task 9: The repairs the experiment names (6b), one PR each

The list is not known yet, so this is a procedure. Repeat it for each required repair.

**Order.** `widen`, `branchcond`, `guarded`, `condexe` and `labels` are independent of each other: one worktree each, in parallel. `selects`, `carriers`, `stale` share one rebuild mechanism: one worktree, stacked in that order. New host defects are independent unless they touch that mechanism. Whoever merges second merges `origin/main` and runs REPAIR's last three points again.

- [ ] **Step 1: Port from `main`**, not from the experiment tree: only the source commits of Task 2's table, in their final form at `fdda35d75`, fitted to what has landed since. `widen` is the exception: `fdda35d75` does not contain `ac2f0b750`, so it is ported from `ac2f0b750` and `7b0f7a548` together (both change `widening.rs`).
- [ ] **Step 2: Write the failing test** at the owner (`B/` or normalize) from the invariant, not from a binary. For the known blockers, use the reproducers of the takeover report (`f93` and `f63` are row 1's; `f181` for `selects`; `s1` for `carriers`; `f11` for `stale`).
- [ ] **Step 3: Implement**, see it pass, break it, see it fail, restore.
- [ ] **Step 4: Run REPAIR:**
  - *Effect:* on `E-main` plus this PR (and those it builds on), the functions that named it are no longer `diverged`.
  - *Default output:* SWEEP `default` on the twelve binaries, before and after; VERIFY every function that differs. Any `equivalent` -> `diverged` stops the PR; each newly `diverged` one is explained.
  - *Verify gate:* `scripts/ci/verify_gate.py run` and `check`; a fixed row leaves `.github/verify-gate/baseline.txt` in the same PR (expected for `stale`: `x64_static_printf_malloc.elf` `0x1002be0`).
  - *Cost:* user CPU over the twelve binaries, before and after, runs alternating on an idle machine. If it rises beyond the spread between runs of one build, decision 2 applies. A repair that is active only in FCS runs must leave the 12 default hashes unchanged and is verified on the `forced` arm instead.
- [ ] **Step 5: Open the PR** with the experiment's evidence, REPAIR's results and the checks not run.

---

### Task 10: The exhaustive search moves to test code

**Files:** Move `S/fcs/{bitset,chart,rules,survivors,oracle}.rs` and `S/fcs/chart_reference_tests.rs` to `T/fcs_chart/`; delete `S/fcs/bound.rs`; modify `S/fcs/{mod,cert}.rs`, `T/{main,fcs,fcs_loops,fcs_planner}.rs`, `benches/throughput.rs`, `README.md` of the crate.

**Interfaces:** Produces `crate::fcs_chart::{plan, oracle, Config, Outcome, Plan, ..}` for tests. `fcs::run`, `cert::{Cost, pareto}` and `cmp_canon` move with it, since nothing else uses them; `Region::canon` stays.

- [ ] **Step 1: Move.** `bound.rs`, `LastPlan` and their tests only served the host's budget and go. The `fcs_plan_*` benches go; `fcs_linear_plan_*` stay.
- [ ] **Step 2: Run FULL.** Expected: pass; the test list differs from before only by the tests of `bound` and `LastPlan`. Compare `nextest list` before and after and put the difference in the PR.
- [ ] **Step 3: Show that production has no search left.** `git grep -nE "BitCfg|exact_budget|mod chart|mod oracle" -- 'crates/*/src'` finds nothing.
- [ ] **Step 4: Commit**, run BYTES, open PR I. `git commit -m "refactor(fcs): the exhaustive search is test code"`

Nothing waits for this PR.

---

### Task 11: Loops go live (6c)

**Files:** none beyond Task 7's; fixes found by the gate go to their owner.

- [ ] **Step 1: Merge `origin/main`** into `feat/fcs-loops`. F, H, J and every K must be in it, and decision 3's functions must be closed. Run FULL.
- [ ] **Step 2: Refresh `REF`** by merging the same `origin/main` into it, and rebuild. Its FCS loops and partition must be #2842's, unchanged.
- [ ] **Step 3: Run the gate**, parts in parallel:
  - BYTES, default half: 12 equal hashes.
  - STOP against the merge base.
  - *#2842:* forced sweeps of `REF` and of the branch, then `fcs_gate.py count`. **On the functions both give an FCS body, at most 5% more `goto`s than `REF` (the bound of decision 1) and at least its `switch`es, in total.** Irreducible functions drop out here, because this branch declines them.
  - ROBUST.
  - Declines: no `cyclic`, `budget` or `too-many-blocks`. What is left is `unsupported-terminator`, `virtual-or-irreducible`, `out-of-band-entry` and the View's own reasons, by count and block size.
  - Planning time as in Task 6, with Task 4's loop benches.
- [ ] **Step 4: If the #2842 gate misses**, list the functions by the shape that costs the goto or loses the `switch`. A shape in 3 or more functions of 2 programs gets a rule in the planner, with a test, and STOP runs again. `REF` also has repairs this branch lacks; where one of them, not the plan, causes the difference, show it with `FISSION_ABL`. **The PR does not open while the total misses; the list then goes to the owner.**
- [ ] **Step 5: Open PR L** with the four tables (verdict moves with checked runs, #2842 counts, declines by size, times) and `for`, `while` and `do` counts for information. No readability claim.
- [ ] **Step 6: After it merges**, close #2689 with the list of repairs that were not needed. Close #2842 when design step 7 has taken over `pass/whole_graph.rs`; until then, note there what is left in it.

---

## Coverage

| Design | Where |
|---|---|
| Row 5: loops, irreducible graphs | Tasks 3, 4 |
| Row 5: the loop experiment | Tasks 2a, 7, 8 |
| Row 6a: planner in the host, own `return`s as leaves, chart to tests | Tasks 6, 10 |
| Row 6b | Tasks 2b, 9 |
| Row 6c, and section 9's #2842 gate | Tasks 5, 7, 11 |
| 2.3, 2.4, 2.5 (follow, guard, depth) | Task 3 |
| Stop rule and seed control | Commands, Tasks 2a and 6 |
| Section 9: planning time, robustness | Tasks 4, 6, 11 |
| Plan 1's deferred points on cycles, `check_view`, the emitter and `loop_stmt` | Tasks 5, 7 |
| Rows 7 to 12, landing pads, section 2.7 | later plans |
