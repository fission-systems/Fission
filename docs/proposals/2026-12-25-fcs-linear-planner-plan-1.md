# FCS One-Pass Planner, Plan 1: Certificate, Limits, Loop-Free Planner

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give FCS a certificate, emitter and checker that can state loops and functions of any size, and a loop-free one-pass planner that is proven against today's exhaustive search in tests, without changing any output.

**Architecture:** The certificate grammar, `emit.rs` and `check.rs` grow first (loops, loop forms, several entries), then lose their fixed-size bit sets. The exhaustive chart keeps its bit sets behind a small adapter and stays the only planner production uses. The new planner is a separate module that only tests and benches call.

**Tech Stack:** Rust 2024, crate `fission-midend-structuring`; no new dependency.

**Spec:** [`2026-12-25-fcs-linear-planner.md`](2026-12-25-fcs-linear-planner.md) (approved, `40af15265`). This plan covers its delivery rows 2, 3 and 4 and the ADR part of row 1.

Code was read at `origin/main` `c3eb81a1d` and PR #2842 at `fdda35d75`. Short paths: `S/` is `crates/fission-midend-structuring/src/`, `T/` is `crates/fission-midend-structuring/tests/integration/`.

## Global Constraints

- Default output and forced-FCS output stay **byte-identical** through every PR of this plan (check below).
- FCS still declines loops, landing pads and functions over 64 blocks in production. Loops go live in design step 6, not here.
- The checker shares no code with a planner or with `emit.rs`: it must not import `rules`, `chart`, `planner`, `seed` or `cfg_analysis`.
- Nothing is copied from `vendor/`. No function-name, address or binary-path branches. English only.
- Zero new dependencies (no `proptest`, no `criterion`). Tests use the in-house xorshift `Rng` already in `T/fcs.rs`.
- Every new test is seen to fail with its fix broken before it is committed; the PR says how it was broken.
- A PR touching `S/` must add a test (`scripts/ci/targeted_test_gate.sh`).
- **Heavy cargo work never runs on this Mac.** Tests, clippy, benches and builds go through `cargo xtask remote`; only `cargo fmt --all` runs locally. The remote run publishes a snapshot of the working tree to the public repository, so keep private files out of it.
- Update a branch by merging `origin/main`; never rebase or force-push.
- Commit messages end with `Co-Authored-By: Claude Sonnet 5.6 <noreply@anthropic.com>`; PR bodies end with `🤖 Generated with [Claude Code](https://claude.com/claude-code)`.
- FreshBench: the PR text says "not measured, no M2 corpus frozen yet". No quality or speed claim beyond the numbers a task produces.

### Commands used by every task

```bash
# TEST <filter>: one crate, filtered
cargo xtask remote nextest run -p fission-midend-structuring <filter>
# FULL: before each PR
cargo xtask remote nextest run -p fission-midend-structuring
cargo xtask remote nextest run -p fission-pcode fcs_
cargo xtask remote clippy -p fission-midend-structuring --locked -- -D warnings -A clippy::style -A clippy::complexity
cargo fmt --all --check
```

### Byte-identity check (BYTES)

Run once before a PR of Tasks 2 to 7 opens, not per task. Build both binaries remotely, *before* from a worktree at the PR's merge base and *after* from the branch:

```bash
cargo xtask remote --os macos --artifact target/quick-release/fission_cli build --profile quick-release -p fission-cli
# the file lands in target/remote/<run>/files/target/quick-release/fission_cli; chmod +x it
```

`CORPUS` is the local directory of stripped x86-64 sample binaries and `FISSION_DATA` a fission-data checkout. For each binary under `$CORPUS`: `gcc-Os/HANCORE-linux__OmaQ/tests__omaq_test`, `gcc-O3/bstansell__conserver/conserver__conserver`, `gcc-O2-noinline/lcgamboa__picsim/src__libpicsim.so.8.1`, `clang-O3/libretro__libretro-fceumm/fceumm_libretro.so`, `gcc-O1/libretro__libretro-fceumm/fceumm_libretro.so`, `clang-O0/buserror__simavr/simavr__obj-x86_64-unknown-linux-gnu__libsimavr.so.1`, `gcc-O0/buserror__simavr/simavr__obj-x86_64-linux-gnu__libsimavr.so.1`, `clang-O2-noinline/aliyun__iotkit-embedded/.O__usr__bin__linkkit-example-solo`, `clang-O1/i-rinat__apulse/_fbbuild__libpulse.so.0`, `clang-O2/kakahuote1__TinyPKI/_fbbuild__sm2_bench_capability_suite`, `clang-Os/mbuesch__razer/_fbbuild__librazer__librazer.so.1`, `gcc-O2/mbuesch__razer/_fbbuild__librazer__librazer.so.1`

```bash
FISSION_BENCHMARK_NO_CACHE=1 nice -n 10 "$CLI" --resource-root "$FISSION_DATA" decomp "$BIN" --all --no-db --json --no-stats --jobs 2 | shasum -a 256
# forced: the same with FISSION_FCS=1 FISSION_EXPERIMENTAL_STRUCTURING_ORACLE=1 FISSION_EXPERIMENTAL_STRUCTURING_FORCE=FCS
```

Passes when all 24 hashes (12 binaries, default and forced) are equal before and after. This is static analysis; no analyzed binary runs. Read the `shared-machine` skill first. If load stays above about 30, run the whole check on an off-machine Linux host, with both binaries built for Linux.

### Where this plan must be rebuilt on `perf/fcs-attempts`

That branch (`d00b2fed9`, not merged when this was written) adds `S/fcs/bound.rs` and `chart::LastPlan`, changes `attempt` in `S/fcs/host.rs` to plan through `LastPlan`, and derives `PartialEq, Eq` on `Cfg`, `Config`, `Mode`, `Family`. **Before Tasks 2, 5 and 6, and before each PR opens**, run `git fetch origin main` and merge `origin/main` if it has moved. When that branch has landed:

- Task 2: `attempt` still holds a `Plan`; only the calls to `materialize` and `check` change.
- Task 5: its new chart tests build no `Sequence`, so only mechanical fixes are needed.
- Task 6: `bound::{fewest_candidates, exceeds}` take `&BitCfg` instead of `&Cfg`, and `Cfg` and `Term` must keep `PartialEq, Eq`, because `LastPlan` compares graphs.
- BYTES compares against a *before* binary built after that merge.

## Review Focus

1. **A function with thousands of blocks in a row:** planner, emitter, checker and dropping the certificate must not overflow a 2 MB thread stack. Tests in Tasks 7 and 8.
2. **A `switch` with more than 256 distinct targets:** no slot may be cut to 8 bits and land on another arm. Test in Task 6.
3. **A `goto` or `continue` to the top from the middle of a `do` loop:** `continue` there reaches the test, not the top, so the checker must refuse it. Test in Task 4.
4. **A `while` whose test block has statements:** printing it as `while (c)` would lose them; the checker must refuse. Test in Task 4.
5. **A function of 65 or more blocks in a forced run:** it must still get the established output, not a surprise FCS body. Test in Task 6.

## File Structure

| File | Responsibility after this plan |
|---|---|
| `S/fcs/cert.rs` | the grammar: `Region`, `Exit`, `Arm`, `After`, `LoopForm`; canonical order; `Cost` |
| `S/fcs/cfg.rs` | `Term`, `Cfg` (any size, cycles, entries), `Decline` |
| `S/fcs/bitset.rs` (new) | `BitCfg`: a small acyclic `Cfg` with `u64`/`u128` sets, for `chart`, `rules`, `oracle`, `bound` only; `bits`, `submasks`, `proper_submasks` |
| `S/fcs/seed.rs` (new) | `all_gotos`: the certificate with every edge a jump; the control of design section 8 |
| `S/fcs/emit.rs` | certificate to abstract statements |
| `S/fcs/check.rs` | certificate and statements against the graph |
| `S/fcs/check_view.rs` (new) | `check_view` and `Comparison`, moved out of `check.rs` unchanged in Task 7, then made linear |
| `S/fcs/planner.rs` (new) | the one-pass planner; not called from production |
| `T/fcs_run.rs` (new) | test support: interpreter, walker, shape printer, random programs |
| `T/fcs_loops.rs`, `T/fcs_large.rs`, `T/fcs_planner.rs` (new) | loops and forms; size; planner |
| `crates/fission-midend-structuring/fixtures/fcs_real_graphs.txt` (new) | 473 distinct loop-free graphs of at most 7 blocks, terminators only |

## PRs

| PR | Branch | Tasks |
|---|---|---|
| A | `docs/fcs-linear-planner` (existing) | 1 |
| B | `feat/fcs-loop-certificate` | 2, 3, 4 |
| C | `perf/fcs-no-size-limit` | 5, 6, 7 |
| D | `feat/fcs-one-pass-planner` | 8, 9 |

B, C and D are stacked in that order; each merges before the next one opens. The builder and normalize repairs of design row 1 are a separate track and block none of this.

---

### Task 1: ADR 0038 amendment

**Files:**
- Modify: `docs/adr/0038-one-structurer-architecture.md`, `docs/adr/README.md` (row 0038)

**Interfaces:** none.

- [ ] **Step 1: Amend the ADR.** Status line gains "; decisions 2 and 3, steps P3 to P5 and the removal conditions amended 2026-12-25". Leave the original text in place, put "**Amended 2026-12-25**, see below." at the head of each amended section, and append `## Amendment (2026-12-25): one planner instead of several searches`, linking the design. It states exactly:
  - Decision 2: there is no Partition stage. The stages are View, Plan, Emit, Check.
  - Decision 3: one planner plans every region in one pass over the dominator tree. The exhaustive search leaves production at every size and stays as a test reference for up to 7 blocks (owner, 2026-12-25). Evidence: 135 against 136 gotos on 473 real graphs [model].
  - Decision 4: an irreducible edge is a `goto` chosen by the planner; the all-goto certificate is a test control, not a fallback. The linear lowering stays for a body the checker refuses.
  - Roadmap: P3 is design steps 2 to 7, P4 (hierarchical search, sparse chart) is dropped, P5 is steps 8 to 10. `while` and `do` are chosen by FCS and checked; `for` stays in normalize.
  - Removal conditions: the M1 rows are replaced by `verify` with checked runs and the counts of design section 9. "Structuring time" means less CPU in total and on each of the 27 binaries. A quality claim or a release still waits for a frozen M2 corpus.
  - Copies: only a `return` with an empty body and no call.
  - PRs #2689 and #2842 are taken apart and closed.
- [ ] **Step 2: Update the index row** for 0038 in `docs/adr/README.md`: replace "several search strategies over one certificate grammar and checker" with "one one-pass planner (amended 2026-12-25)", and "Partition, " is removed from the stage list.
- [ ] **Step 3: Check.** Run: `python3 scripts/check/doc_drift.py && python3 scripts/check/phase_spec_anchors.py`. Expected: both exit 0.
- [ ] **Step 4: Commit.** `git commit -m "docs(adr): amend 0038 to a one-pass FCS planner"`

---

### Task 2: Graphs with cycles and several entries; a certificate is a list

**Files:**
- Modify: `S/fcs/cfg.rs`, `S/fcs/emit.rs`, `S/fcs/check.rs`, `S/fcs/chart.rs` (`admit`), `S/fcs/host.rs` (`attempt`), `S/fcs/mod.rs` (`run`)
- Create: `S/fcs/seed.rs`, `T/fcs_run.rs`, `T/fcs_loops.rs`
- Modify: `T/main.rs` (two modules and their doc lines), `T/fcs.rs` (call sites)

**Interfaces:**
- Produces:

```rust
// cfg.rs
impl Cfg {
    /// Unchanged: one entry (block 0) without predecessors, no cycle, all reachable.
    pub fn new(terms: Vec<Term>) -> Result<Cfg, Decline>;
    /// Any graph: cycles, self edges, an entry with predecessors.
    /// `entries[0]` is 0, entries are distinct, and every block is reachable from one.
    pub fn whole(terms: Vec<Term>, entries: Vec<usize>) -> Result<Cfg, Decline>;
    pub fn entries(&self) -> &[usize];
    /// One entry, no predecessor of it, and no cycle: what `new` admits.
    pub fn is_loop_free(&self) -> bool;
}
pub enum Decline { /* existing */ BadEntry }

// emit.rs, check.rs: region i starts at cfg.entries()[i]
pub fn materialize<B: Clone, T: Clone>(cfg: &Cfg, cert: &[Rc<Region>], tables: &Tables<B, T>) -> Result<Vec<Stmt<B, T>>, EmitError>;
pub fn check<B: PartialEq, T: PartialEq>(cfg: &Cfg, tables: &Tables<B, T>, cert: &[Rc<Region>], emitted: &[Stmt<B, T>]) -> Result<(), CheckError>;

// seed.rs: every block once, in index order, every edge a `goto`; one region per entry
pub fn all_gotos(cfg: &Cfg) -> Vec<Rc<Region>>;

// T/fcs_run.rs
pub type St = Stmt<usize, usize>;
pub fn tables(cfg: &Cfg) -> Tables<usize, usize>;           // body b, terminator b
pub fn walked(cfg: &Cfg, entry: usize, choices: Choices) -> Vec<usize>;
pub fn ran(cfg: &Cfg, stmts: &[St], entry: usize, choices: Choices) -> Vec<usize>;
pub fn follows(cfg: &Cfg, stmts: &[St], runs: u64) -> bool; // from every entry
pub fn shape(stmts: &[St]) -> String;
```

- `Plan.cert` stays `Rc<Region>`; one-entry callers pass `std::slice::from_ref(&plan.cert)`.
- Meaning of several entries: the regions' statements stand one after another in **one** list, so a label at the top level of any region is visible from all. Entries after the first always have a label. Control reaching the end of a region goes nowhere: it is `Clause::Cont`, never a fall into the next region.
- For `all_gotos` with several entries: region 0 holds every block that is not a later entry; each later entry's region is that block alone.

- [ ] **Step 1: Port the interpreter** from `fdda35d75:crates/fission-midend-structuring/tests/integration/fcs_loops.rs` (`Choices`, `STEPS`, `walked`, `Left`, `Machine`, `ran`, `follows`, `shape`, `tables`) into `T/fcs_run.rs`, without its `Loop`, `Break` and `Continue` arms. A run from entry `i > 0` starts at `Label(entries[i])`. It must not import `check`.
- [ ] **Step 2: Write the failing tests** in `T/fcs_loops.rs`:

```rust
#[test]
fn any_graph_run_as_jumps_is_the_graph() {
    // 1,500 graphs of 2 to 9 blocks from `random_graph` (port it from the same file; it calls Cfg::whole(terms, vec![0]))
    // for each: cert = all_gotos(&cfg); stmts = materialize(..).unwrap();
    // assert_eq!(check(&cfg, &tables, &cert, &stmts), Ok(())); assert!(follows(&cfg, &stmts, 24));
    // at the end: assert!(cyclic > 600);
}

#[test]
fn two_entries_may_share_a_block() {
    // entries [0, 1]: 0 -> 2, 1 -> 2, 2 returns
    let cfg = Cfg::whole(vec![Term::Br(2), Term::Br(2), Term::Ret], vec![0, 1]).unwrap();
    // region 0 = Sequence(0 falls into 2, return 2); region 1 = block 1 with goto 2
    assert_eq!(shape(&stmts), "0 L2: 2 return L1: 1 goto 2");
    assert_eq!(check(&cfg, &tables(&cfg), &cert, &stmts), Ok(()));
    assert!(follows(&cfg, &stmts, 1));
}

#[test]
fn a_region_may_not_run_into_the_next_entry() {
    // entries [0, 1]: 0 -> 1, 1 returns. Region 0 lets block 0 fall through.
    assert_eq!(rejected(&cfg, &cert), Clause::Cont);
}

#[test]
fn entries_are_admitted_or_named() {
    let ret = || vec![Term::Ret, Term::Ret];
    assert_eq!(Cfg::whole(ret(), vec![0]).unwrap_err(), Decline::Unreachable);
    for bad in [vec![], vec![1, 0], vec![0, 0], vec![0, 2]] {
        assert_eq!(Cfg::whole(ret(), bad).unwrap_err(), Decline::BadEntry);
    }
}

#[test]
fn the_chart_declines_what_only_whole_admits() {
    let looped = Cfg::whole(vec![Term::Br(1), Term::Cond(1, 2), Term::Ret], vec![0]).unwrap();
    assert!(matches!(plan(&looped, &Config::default()), Outcome::Declined(Decline::Cyclic)));
}
```

- [ ] **Step 3: Run them.** `TEST fcs_loops`. Expected: does not compile (`Cfg::whole` missing).
- [ ] **Step 4: Implement** the interfaces above. `chart::admit` returns `Decline::Cyclic` unless `cfg.is_loop_free()`. In `check.rs`, expand each region separately, run `flow` on each list with nothing after it, and run `compare`, `count` and `scope` on the concatenation; `check_entry_block` compares each region's first block with `cfg.entries()`, and a wrong number of regions is `Clause::Malformed`. `explain_mismatch` on a fall off the end already gives `Clause::Cont`.
- [ ] **Step 5: Run `TEST fcs`.** Expected: all pass, including the untouched campaigns of `T/fcs.rs`.
- [ ] **Step 6: Commit.** `git commit -m "feat(fcs): admit graphs with cycles and several entries"`

---

### Task 3: Loops in the certificate, emitter and checker

**Files:**
- Modify: `S/fcs/cert.rs`, `S/fcs/emit.rs`, `S/fcs/check.rs`, `S/fcs/host.rs` (`to_pre_hir`), `S/fcs/chart_reference_tests.rs`, `T/fcs_run.rs`, `T/fcs_loops.rs`

**Interfaces:**
- Consumes: Task 2.
- Produces:

```rust
// cert.rs
pub enum Exit { Fallthrough(Edge), Goto(Edge), Break(Edge), Continue(Edge) }
/// Where control goes when a loop is left by `break`.
pub enum After { Flow, Goto(usize), Break, Continue }
pub enum LoopForm { Forever, While, DoWhile }              // Copy, PartialEq, Eq, Debug
pub enum Region { /* existing */ Loop { form: LoopForm, body: Rc<Region>, after: After } }

// emit.rs
pub enum LoopTest<T> { Forever, While { cond: T, negated: bool }, DoWhile { cond: T, negated: bool } }
pub enum Stmt<B, T> { /* existing */ Loop { test: LoopTest<T>, body: Vec<Stmt<B, T>> }, Break, Continue }
pub enum EmitError { /* existing */ BadForm(usize) }       // the loop's first block

// T/fcs_run.rs
/// A random structured program and the graph it is a program of.
pub fn random_program(rng: &mut Rng, blocks: usize) -> (Cfg, Rc<Region>);
/// Every jump, and every loop, rewritten.
pub fn with_exits(r: &Region, edit: &dyn Fn(Exit) -> Exit) -> Region;
pub fn with_loops(r: &Region, edit: &dyn Fn(LoopForm, &Rc<Region>, After) -> Region) -> Region;
```

- In this task `materialize` and `check` accept `Forever` only; the other two forms are `EmitError::BadForm` and `Clause::Malformed`.
- Source: the `check.rs` and `emit.rs` changes between `ac2f0b750` and `fdda35d75` (`Around`, `first`, `flow`, `repeated`, `check_loop_heads`, `take_label`, `expect_jump`). Port them without `Term::Loop`, `Sink` and `Way`, which belong to #2842's partition and are not used. The label of a loop stands in front of the loop and is its first block's.
- Canonical strings: `Break`/`Continue` arms and `Basic` exits write `b`/`c` before the edge. A loop writes `L`, then `f`, `w` or `d` for the form, then `(`, the body, `,`, then `~`, `>n`, `b` or `c` for `After`, then `)`. `cmp_canon` must order exactly as these strings do. No string the chart can produce today changes.

- [ ] **Step 1: Write the failing tests.**
  - In `S/fcs/chart_reference_tests.rs`, `random_region` and `vary` also produce loops (all forms and `After`s), `Break` and `Continue`; `certificates_compare_as_their_strings_do` keeps its assertions.
  - In `T/fcs_loops.rs`, hand-written certificates, each asserting the shape, `check == Ok(())` and `follows(.., 64)`:

| Test | Terms | Shape |
|---|---|---|
| `a_loop_tested_at_the_top` | `Br(1), Cond(2,3), Br(1), Ret` | `0 loop(1 if!(break) 2) 3 return` |
| `a_loop_tested_at_the_bottom` | `Br(1), Br(2), Cond(1,3), Ret` | `0 loop(1 2 if!(break)) 3 return` |
| `a_block_that_repeats_itself` | `Cond(0,1), Ret` | `loop(0 if!(break)) 1 return` |
| `a_loop_without_a_way_out` | `Br(1), Br(2), Br(1)` | `0 loop(1 2)` |
| `a_loop_left_from_two_places` | `Br(1), Cond(2,4), Cond(4,3), Br(1), Ret` | `0 loop(1 if!(break) 2 if(break) 3) 4 return` |
| `a_loop_in_a_loop` | `Br(1), Cond(2,5), Cond(3,4), Br(2), Br(1), Ret` | `0 loop(1 if!(break) loop(2 if!(break) 3) 4) 5 return` |
| `a_loop_left_from_inside_a_switch` | `Br(1), Switch{2,3,4}, Br(1), Br(5), Br(1), Ret` | `0 loop(1 switch(2 \| goto 3 \| 4)) L3: 3 5 return` |

  - Rejections on `a_loop_in_a_loop`, as in #2842: `a_loop_that_is_not_repeated_is_rejected` (`assert_ne!(clause, Clause::Own)`), `a_break_for_a_continue_is_rejected` (`Clause::Edge`), `a_wrong_way_on_behind_a_loop_is_rejected` (every `after` becomes `After::Goto(5)`; `Clause::Edge` or `Clause::Pol`), `an_emitter_that_drops_a_statement_is_rejected` (`Clause::Own` for a lost block), and on the switch graph `a_break_inside_a_switch_is_rejected` (`Clause::Edge`).
  - The campaign, which replaces #2842's tests that need its planner:

```rust
#[test]
fn every_random_program_is_accepted_and_runs_like_its_graph() {
    // 2,000 programs of 3 to 14 blocks
    // check == Ok(()), follows(.., 24); at the end:
    assert!(with_loop > 800 && with_break_and_continue > 200 && nested_loops > 100 && with_switch_in_loop > 100);
}

#[test]
fn what_the_checker_accepts_runs_like_the_graph() {
    // 4,000 programs, one exit (or one loop's `after`) changed at random; skip unchanged ones
    // Ok(()) => assert!(follows(&cfg, &stmts, 32)), Err(_) => refused += 1
    assert!(accepted > 50 && refused > 1_000, "{accepted} / {refused}");
}
```

- [ ] **Step 2: Implement `random_program`.** Number blocks in text order while drawing a random region tree (depth at most 4) with a random exit per edge: fall through, `break` or `continue` where one is legal, or a `goto` to a block in the same or an enclosing list. Then compute each edge's target from the text with a function **written here, not taken from `check.rs`**, and build the terms. Sort a `switch`'s arms by target, because slots are in ascending target order. Draw again when `Cfg::whole(terms, vec![0])` refuses it or text falls off the end. If a counter in the campaign misses its bound, change the drawing weights, not the bound.
- [ ] **Step 3: Run `TEST fcs`.** Expected: does not compile (`Region::Loop` missing).
- [ ] **Step 4: Implement** the grammar, emitter and checker. `to_pre_hir` maps `Break` and `Continue` to `PreHirStmt::{Break, Continue}` and a loop through this function, which Task 4 completes:

```rust
/// host.rs. `test` is the condition to go on and whether it is negated.
fn loop_stmt(form: LoopForm, test: Option<(&HostTerm, bool)>, body: Vec<PreHirStmt>) -> PreHirStmt;
```

  `Forever` is `PreHirStmt::While` with `PreHirExpr::Const(1, NirType::Bool)` and `StmtOrigin::NONE`.
- [ ] **Step 5: Run `TEST fcs`.** Expected: pass. Then break `flow` once (`next_round: rest`), see both campaigns fail, and restore.
- [ ] **Step 6: Commit.** `git commit -m "feat(fcs): loops in the certificate, emitter and checker"`

---

### Task 4: `while` and `do` as checked loop forms

**Files:**
- Modify: `S/fcs/emit.rs`, `S/fcs/check.rs`, `S/fcs/view.rs` (two `Tables` constructors), `S/fcs/host.rs` (`loop_stmt`), `T/fcs.rs`, `T/fcs_dispatch.rs`, `T/fcs_host.rs` (`Tables` constructors), `T/fcs_run.rs`, `T/fcs_loops.rs`

**Interfaces:**
- Consumes: Task 3.
- Produces: `Tables<B, T>` gains `pub empty: Vec<bool>`, "whether the body of each node prints nothing". `materialize` and `check` are generic over `B` and cannot ask the body itself. `check` requires `empty.len() == n`; `check_view` requires `empty[node] == bodies[node].is_empty()` for every node (`Clause::Prov`).

Rules, the same in `emit.rs` and `check.rs` but written separately:

| Form | The body must | Printed | Control flow |
|---|---|---|---|
| `While` | start with a `Conditional` that has one arm `Break` and the other `Fallthrough`, on a block with `empty` true | `while (go on) { rest }`; the test and the empty body are not printed again | as `Forever` |
| `DoWhile` | end, in its own list, with such a `Conditional`; its body stays in the loop | `do { rest } while (go on);` | as `Forever`, but `continue` leads nowhere |

"Go on" is the block's condition, `negated` exactly when `Break` is the true arm. In the checker, `DoWhile` sets `next_round: None`, so a `continue` of that loop is a wrong edge (`Clause::Edge`). A form that does not fit is `EmitError::BadForm(head)`, and `Clause::Malformed` in the checker, except a `While` over a non-empty body, which is `Clause::Own`.

- [ ] **Step 1: Write the failing tests** in `T/fcs_loops.rs`. `shape` prints `while b(..)`, `while !b(..)`, `do(..) while b`, with `b` the test's block. `T/fcs_run.rs` gets `tables_with_empty(cfg, &[usize])`; an empty block's `Stmt::Body` is still traced where it is printed, and the interpreter records block `b` when it asks a `while` test, so both sides visit the same blocks.

```rust
// the graph of a_loop_tested_at_the_top, block 1 empty
assert_eq!(shape(&stmts), "0 while 1(2) 3 return");
// the same with the arms of block 1 swapped: Cond(3, 2)
assert_eq!(shape(&stmts), "0 while !1(2) 3 return");
// the graph of a_loop_tested_at_the_bottom
assert_eq!(shape(&stmts), "0 do(1 2) while 2 3 return");
// a_block_that_repeats_itself, block 0 empty, form While
assert_eq!(shape(&stmts), "while 0() 1 return");
```

  Rejections: `a_while_over_a_block_with_statements_is_rejected` (block 1 not empty: `check` on hand-written statements gives `Clause::Own`); `a_continue_in_a_do_loop_is_rejected` (`Br(1), Cond(1,2), Cond(1,3), Ret`: block 1's true edge as `Continue`, form `DoWhile`: `Clause::Edge`; with `Goto` instead it is accepted, prints `0 L1: do(1 if(goto 1) 2) while 2 3 return` and follows the graph); `a_test_with_the_wrong_polarity_is_rejected` (flip `negated` in the statements: `Clause::Pol`); `a_form_without_its_test_is_refused` (`BadForm(1)` for `While` and `DoWhile` on `a_loop_without_a_way_out`).
- [ ] **Step 2: Extend both campaigns:** `random_program` marks a third of the blocks empty and picks `While` or `DoWhile` where the rules allow it, half of the time; the mutation test may also change a form. Add `assert!(whiles > 100 && do_whiles > 100)`.
- [ ] **Step 3: Write the failing unit tests** beside `loop_stmt` in `S/fcs/host.rs`: `a_first_test_is_a_while` and `a_last_test_is_a_do_while` (condition, `negate_expr` when negated, the test's own `StmtOrigin`), `an_untested_loop_repeats_forever`. #2842's two `loop_form` tests that expect a `return` to move behind the loop are **not** ported: the design forbids that move.
- [ ] **Step 4: Run `TEST fcs`.** Expected: the new tests fail with `BadForm`.
- [ ] **Step 5: Implement**, then `TEST fcs`. Expected: pass. Break the `next_round: None` rule once, see `a_continue_in_a_do_loop_is_rejected` fail, restore.
- [ ] **Step 6: Commit**, then run FULL and BYTES and open PR B. `git commit -m "feat(fcs): while and do are loop forms the checker verifies"`

---

### Task 5: A sequence is a list; an edge slot is not a byte

**Files:**
- Modify: `S/fcs/cert.rs`, `S/fcs/emit.rs`, `S/fcs/check.rs`, `S/fcs/rules.rs` (`seq_region`), `S/fcs/seed.rs`, `S/fcs/chart_reference_tests.rs`, `T/fcs.rs`, `T/fcs_run.rs`

**Interfaces:**
- Produces: `Region::Sequence(Vec<Rc<Region>>)`, at least two items; `Edge { pub src: usize, pub slot: u32 }`.
- The chart keeps building sequences of exactly two items, never flattened, because its tie-break is the canonical string. `S(a,b)` stays the string for two items; for more it is `S(a,b,c)`. In `cmp_canon`, the byte after an item is `,`, and after the last one `)`.

- [ ] **Step 1: Write the failing tests.** In `chart_reference_tests.rs`, `random_region` and `vary` draw sequences of 2 to 4 items, and `vary` also drops the last item of a longer one; the order test keeps its assertions. In `S/fcs/cert.rs`:

```rust
#[test]
fn a_pair_is_written_as_before_and_a_list_flat() {
    let r = |b| Rc::new(Region::Return(b));
    assert_eq!(Region::Sequence(vec![r(1), r(12)]).canon(), "S(R1,R12)");
    assert_eq!(Region::Sequence(vec![r(1), r(2), r(3)]).canon(), "S(R1,R2,R3)");
}
```

- [ ] **Step 2: Run `TEST fcs`.** Expected: does not compile.
- [ ] **Step 3: Implement.** Emitter and checker walk a list in a loop, not by recursion. `all_gotos` returns one flat list per region.
- [ ] **Step 4: Run `TEST fcs`.** Expected: pass, with `the_chart_keeps_what_the_plain_chart_keeps_in_its_order` unchanged.
- [ ] **Step 5: Commit.** `git commit -m "refactor(fcs): a sequence is a list and an edge slot is 32 bits"`

---

### Task 6: Graphs without a size limit

**Files:**
- Create: `S/fcs/bitset.rs`, `T/fcs_large.rs`
- Modify: `S/fcs/cfg.rs`, `S/fcs/cert.rs` (remove `own`), `S/fcs/emit.rs`, `S/fcs/check.rs`, `S/fcs/view.rs`, `S/fcs/dispatch.rs`, `S/fcs/check_dispatch.rs`, `S/fcs/census.rs`, `S/fcs/host.rs`, `S/fcs/chart.rs`, `S/fcs/rules.rs`, `S/fcs/oracle.rs`, `S/fcs/bound.rs` if it has landed, `S/fcs/mod.rs`, `T/main.rs`, `T/fcs.rs`, `T/fcs_host.rs`, `T/fcs_run.rs`, `crates/fission-midend-structuring/benches/throughput.rs`

**Interfaces:**
- Produces:

```rust
// cfg.rs
pub enum Term { Br(usize), Cond(usize, usize), Switch(Rc<[usize]>), Ret } // Clone, no longer Copy
impl Term {
    /// Distinct targets, ascending.
    pub fn switch(targets: impl IntoIterator<Item = usize>) -> Term;
}
impl Cfg {
    pub fn term(&self, b: usize) -> Term;             // a clone; shares the target list
    pub fn succ(&self, b: usize) -> &[usize];         // distinct, ascending
    pub fn pred(&self, b: usize) -> &[usize];         // distinct, ascending
    pub fn edge_target(&self, e: Edge) -> Option<usize>; // constant time
    pub fn rpo(&self) -> Vec<usize>;                  // same order as today, no recursion
}
// emit.rs
impl CaseTable { pub fn targets(&self) -> Vec<usize>; } // distinct, ascending
// bitset.rs: Deref<Target = Cfg>
pub struct BitCfg<'a> { /* .. */ }
impl<'a> BitCfg<'a> {
    pub fn new(cfg: &'a Cfg) -> Result<BitCfg<'a>, Decline>; // TooManyBlocks over 64 blocks or 128 edges
    pub fn all(&self) -> u64;  pub fn succ(&self, b: usize) -> u64;  pub fn pred(&self, b: usize) -> u64;
    pub fn succ_of(&self, set: u64) -> u64;  pub fn edges_into(&self, set: u64) -> u128;
    pub fn edge_bit(&self, e: Edge) -> u128; pub fn edges_in(&self, set: u128) -> impl Iterator<Item = Edge> + '_;
}
// rules.rs
pub struct Ctx<'a> { pub cfg: &'a BitCfg<'a>, /* unchanged */ }
// host.rs: what production still accepts, until design step 6
pub const HOST_MAX_BLOCKS: usize = 64;
pub const HOST_MAX_EDGES: usize = 128;
```

- `chart::plan` and `oracle::oracle` keep taking `&Cfg` and build the `BitCfg` themselves. `MAX_BLOCKS` and `MAX_EDGES` leave `cfg.rs`. `Region::own` moves to `T/fcs.rs` as a test function, its only user.
- **Order matters for byte identity.** `succ` and `pred` are walked in ascending order wherever `bits(..)` was, above all in `view::capture`, where it is the order in which the host lowers values.
- **The host keeps the old limits.** Without them, functions of 65 or more blocks whose View folds to 12 nodes or fewer would start to get FCS bodies. `static_admission` and `census` use `HOST_MAX_BLOCKS`; `read_cfg` declines with `TooManyBlocks` over `HOST_MAX_EDGES`. The node limit in `Rewrite::dispatching` goes; the chart declines such a view by size anyway.

- [ ] **Step 1: Write the failing tests** in `T/fcs_large.rs`:

```rust
#[test]
fn a_switch_may_have_more_than_256_arms() {
    // block 0: Term::switch(1..=300); blocks 1..=300 return. Every arm nested, in slot order.
    assert_eq!(check(&cfg, &tables, &cert, &stmts), Ok(()));
    assert_eq!(cfg.edge_target(Edge { src: 0, slot: 299 }), Some(300));
    // arms 5 and 261 exchanged in the statements (equal modulo 256)
    assert!(check(&cfg, &tables, &cert, &swapped).is_err());
}

#[test]
fn four_thousand_blocks_are_checked_as_jumps() {
    // 1,365 diamonds in a row and a return (4,096 blocks), all_gotos, inside std::thread with a 2 MB stack
    assert_eq!(check(..), Ok(())); assert!(follows(&cfg, &stmts, 4));
}
```

  In `T/fcs_host.rs`: `a_function_over_the_host_limit_is_still_declined`: 65 blocks where block 0 to 63 jump on to the next and 64 returns; the outcome is `Declined(HostDecline::Admission(Decline::TooManyBlocks))`.
  In `S/fcs/bitset.rs`: `bit_sets_say_what_the_lists_say`: on 500 random graphs, `succ`, `pred`, `edges_into` equal the lists of `Cfg`; 65 blocks give `TooManyBlocks`.
- [ ] **Step 2: Run `TEST fcs`.** Expected: does not compile.
- [ ] **Step 3: Implement.** In `check.rs`, the set of targeted blocks and each list's visible labels become `Vec<bool>` indexed by block: mark a list's labels on entry, unmark them on leaving, so `scope` is linear.
- [ ] **Step 4: Run `TEST fcs` and `cargo xtask remote nextest run -p fission-pcode fcs_`.** Expected: pass; no chart test changes its expected values.
- [ ] **Step 5: Compare the chart's cost.** `cargo xtask remote bench --profile quick-release -p fission-midend-structuring --bench throughput` on the merge base and on the branch. Every `fcs_plan_*` line keeps its outcome, cost and work. Report p50 and allocations side by side; a case over 1.25 times slower is explained in the PR (runners are noisy, so repeat it once first).
- [ ] **Step 6: Commit.** `git commit -m "refactor(fcs): graphs, tables and checker without a size limit"`

---

### Task 7: Checkers that cost what the graph costs

**Files:**
- Create: `S/fcs/check_view.rs`
- Modify: `S/fcs/check.rs`, `S/fcs/check_dispatch.rs`, `S/fcs/mod.rs`, `T/fcs_large.rs`, `T/fcs_dispatch.rs` and `T/fcs_host.rs` (import path), `crates/fission-midend-structuring/benches/throughput.rs`

**Interfaces:**
- Produces: `fcs::check_view::check_view(from: Original, view: &View) -> Result<(), CheckError>`, moved from `fcs::check`. Every verdict and clause stays as it is.

What is quadratic today, and what replaces it:

| Code | Now | After |
|---|---|---|
| `check_place`, `dispatches` | scan all view nodes per block | one table `block -> node`, built once; a block at two nodes is still `Clause::Own` |
| `DispatchCheck::is_folded` | `view.blocks.contains` | the same table, passed in |
| `dispatches` | recursion over predecessors | worklist with a visited set, so it also ends on a cycle |
| `compare_switch`, `case_target`, `same_labels` | scan all cases per arm, all values per label | `BTreeMap` value -> target and target -> case, built once per `switch`; two cases for one target are still `Clause::Case` |

- [ ] **Step 1: Move `check_view` and `Comparison`** to `check_view.rs` with no other change. Run `TEST fcs`. Expected: pass. Commit: `git commit -m "refactor(fcs): the view checker is its own module"`.
- [ ] **Step 2: Write the tests.** `T/fcs_large.rs`: `a_deep_or_long_program_does_not_exhaust_the_stack`: in a 2 MB thread, build, emit, check and drop (a) a flat list of 100,000 `Br` blocks falling through, (b) 64 nested `if`s; both `Ok(())`. `T/fcs_dispatch.rs`: `a_block_at_two_nodes_is_rejected` (`Clause::Own`).
- [ ] **Step 3: Implement the table**, then `TEST fcs`. Expected: pass; every existing rejection test keeps its clause.
- [ ] **Step 4: Add benches** to `throughput.rs`: `fcs_check_jumps_n{512,1024,2048,4096}` (diamonds in a row, `all_gotos`), `fcs_check_switch_n{512,1024,2048,4096}` (one `switch` with that many arms). Run them with the bench command of Task 6. Expected: from each size to the next, p50 grows at most 2.3 times. A larger factor means a quadratic step is left; find it before going on.
- [ ] **Step 5: Commit**, then run FULL and BYTES and open PR C. `git commit -m "perf(fcs): check views and switches in linear time"`

---

### Task 8: The loop-free one-pass planner

**Files:**
- Create: `S/fcs/planner.rs`, `T/fcs_planner.rs`
- Modify: `S/fcs/mod.rs`, `S/cfg_analysis/dom.rs`, `T/main.rs`

**Interfaces:**
- Consumes: Tasks 5 and 6; `cfg_analysis::util::compute_rpo` (already iterative) and `cooper_intersect`.
- Produces:

```rust
// dom.rs: the same algorithm from one given entry; `compute` is unchanged
impl ImmDomTree { pub fn from_entry(entry: usize, successors: &[Vec<usize>], predecessors: &[Vec<usize>]) -> Self; }
// planner.rs
/// Lists nested deeper than this are not made for a block that can have a label.
pub const MAX_DEPTH: usize = 64;
/// Nodes `0..named` are host blocks and can have a label (`View::blocks.len()`).
/// `Err(Decline::Cyclic)` unless `cfg.is_loop_free()`.
pub fn plan(cfg: &Cfg, named: usize) -> Result<Rc<Region>, Decline>;
```

**The rules.** `rank` is the position in `cfg.rpo()`. Working bottom-up (descending `rank`), for each block `D`:

- *children*: blocks whose immediate dominator is `D`. An **arm** is a child with one way in; every other child is a **join**. `size(D)` counts `D`'s dominator subtree.
- *order of joins*: `j` waits for join `k` while some edge into `j` comes from `k`'s subtree. Repeatedly take, among the joins that wait for none left: the one that most edges in `falling` lead to, if any do; else one whose `tail` is empty; else the smallest `rank`. Ties go to an empty `tail`, then the smallest `rank`. `falling` starts as the edges from `D` straight to a join plus the `tail`s of `D`'s arms, and becomes `tail(j)` after `j` is taken.
- *`tail(D)`*, a count per target of the edges that leave `D`'s text at its end: `tail(last join)` if there are joins; else, over `D`'s edges, `tail(arm)` for an arm and the edge itself otherwise.

Each `tail` is consumed once, by its parent, so move it and merge the smaller map into the larger. Look for the most-fallen-into join only among the entries of `falling`, and keep two ordered sets of ready joins (empty tail or not), so that a block with many joins is not quadratic.

Then place, top-down. `place(D, next, depth)` yields a list of regions:

```text
first  = joins[0], else next
falls(s) = s is an arm ? tail(s) contains first : s == first
lifted = Cond only: an arm s whose sibling does not fall; both possible -> larger size, then the true arm
kept arm = Arm::Nested(list at depth + 1), unless depth == MAX_DEPTH and the arm is < named: then it is demoted
items  = [lifted?] ++ demoted arms ++ joins, or the one arm of a Br
list   = [D's own region] ++ place(items[k], entry of items[k+1] or next, depth) for each k
edge D -> t that is not nested: Fallthrough if t is the entry of what comes next in the text, else Goto
arms of D have next = items[0], else next
```

Only true nesting may recurse (at most `MAX_DEPTH + 1` lists); a list is filled from an explicit stack. One region is returned as itself, more as one flat `Sequence`.

- [ ] **Step 1: Write the failing tests** in `T/fcs_planner.rs`. Shapes, each also checked and followed:

| Test | Terms | Shape |
|---|---|---|
| `two_joins_need_one_jump` (design example 1) | `Cond(1,2), Cond(3,4), Br(4), Br(5), Br(5), Ret` | `0 if(1 if(3 goto 5) \| 2) 4 L5: 5 return` |
| `an_early_return_is_a_guard` | `Cond(1,2), Ret, Br(3), Ret` | `0 if(1 return) 2 3 return` |
| `the_larger_of_two_ends_is_not_nested` | `Cond(1,3), Br(2), Ret, Ret` | `0 if!(3 return) 1 2 return` |
| `the_join_fallen_into_comes_first` | `Cond(1,2), Cond(4,3), Br(3), Ret, Ret` | asserted by goto count: 0 |
| `arms_of_a_switch_that_meet` | `Switch{1,2,3}, Br(4), Br(4), Ret, Ret` | `0 switch(1 \| 2 \| 3 return) 4 return` |

  Properties:

```rust
#[test]
fn every_random_plan_is_accepted_and_runs_like_the_graph() {
    // 2,000 loop-free graphs, 2 to 200 blocks, one in three decisions a switch: check == Ok(()), follows(.., 16)
}
#[test]
fn deep_nesting_stops_at_the_limit() {
    // 100 diamonds inside each other: level i is Cond(level i+1, x_i), both leading to j_i
    assert_eq!(deepest_list(&region), MAX_DEPTH); // accepted by the checker, and has gotos
}
#[test]
fn a_node_without_a_label_is_never_jumped_to() {
    // the same with a switch at every level whose last arm is a return numbered >= named
    // no Goto names an edge to a node >= named; deepest_list <= MAX_DEPTH + 1
}
#[test]
fn a_long_function_does_not_exhaust_the_stack() {
    // 2 MB thread; 30,000 blocks of `if (bad) return;` in a row, and 30,000 blocks in one Br chain
}
#[test]
fn a_loop_is_declined() { /* Err(Decline::Cyclic) for a self edge, and for an entry with a predecessor */ }
```

  In `S/cfg_analysis/tests.rs`: `from_entry_ignores_other_roots`: `from_entry(0, ..)` on `0 -> 1 -> 0` with an unreachable `2 -> 1` gives `idom(1) == Some(0)`, where `compute` does not.
- [ ] **Step 2: Run `TEST fcs_planner`.** Expected: does not compile.
- [ ] **Step 3: Implement `from_entry` and `planner.rs`.** `from_entry` ignores predecessors that the entry does not reach.
- [ ] **Step 4: Run `TEST fcs_planner`.** Expected: pass. If a shape differs, compare the goto counts and the rules above before touching the expected text.
- [ ] **Step 5: Commit.** `git commit -m "feat(fcs): a one-pass planner for loop-free graphs, in tests only"`

---

### Task 9: The planner against the exhaustive search, in Rust

**Files:**
- Create: `crates/fission-midend-structuring/fixtures/fcs_real_graphs.txt`
- Modify: `T/fcs_planner.rs`, `crates/fission-midend-structuring/benches/throughput.rs`, `crates/fission-midend-structuring/README.md` (test modules, fixture, `fcs`)

**Interfaces:** Consumes `planner::plan`, `chart::plan` with `Config { exact_budget: None, ..Config::default() }`.

The expected numbers come from a throwaway Python model of exactly the rules in Task 8. They are predictions, not Rust results. On 800 random dense graphs of 6 and 7 blocks from another generator, the model gave 2,603 gotos against 2,551 (2.0% more), hence the 5% bound; the PR reports the two totals. **If Rust disagrees, find out why before changing a number**; a real difference goes to the owner, because decision 1 of the design rests on it.

- [ ] **Step 1: Make the fixture.** Source: the replay file of the #2945 measurements, kept outside the repository (8,491 lines like `[Switch(14), Br(2), Ret, Br(2)]`, a `Switch` as a bit mask). Take the distinct graphs of at most 7 blocks, write one per line as `S1,2,3 B2 R B2` (`C1,2` for a `Cond`), sorted by block count, then text. Expected: 473 lines, 72 with an `S`. The first line is a `#` comment: "Loop-free control-flow graphs of real functions, terminators only; no names, addresses or bytes." If the source is gone, print `view.cfg` in `attempt` (`S/fcs/host.rs`) in a throwaway tree, run the forced half of BYTES, and convert that.
- [ ] **Step 2: Write the tests** in `T/fcs_planner.rs`:

```rust
#[test]
fn no_goto_is_lost_on_any_graph_of_up_to_five_blocks() {
    // every graph whose edges go to higher blocks, all reachable: Ret, Br, Cond in both orders, every switch set
    // for each: planned == exact, accepted by the checker
    assert_eq!(graphs_by_size, [1, 1, 7, 73, 1543]);
    assert_eq!(gotos_by_size, [0, 0, 0, 22, 1804]);
}

#[test]
fn random_graphs_of_six_and_seven_blocks_stay_close() {
    // 800 graphs from random_cfg_with (T/fcs.rs)
    assert!(cost.g <= planned); // for each: the search is exhaustive
    assert!(planned_total * 100 <= exact_total * 105, "{planned_total} / {exact_total}");
}

#[test]
fn real_graphs_of_up_to_seven_blocks_need_one_goto_more() {
    let graphs = include_str!("../../fixtures/fcs_real_graphs.txt");
    assert_eq!((count, exact_total, planned_total), (473, 135, 136));
}
```

- [ ] **Step 3: Run `TEST fcs_planner`.** Expected: pass. Then drop the join order (plain reverse postorder), see at least one of the three fail, and restore.
- [ ] **Step 4: Add benches** `fcs_linear_plan_n{4,6}` on `diamonds` (next to `fcs_plan_diamonds_n{4,6}`) and `fcs_linear_plan_{diamonds,crossing,dispatch}_n{512,1024,2048,4096}`, planning alone, plus allocations. Run them. Expected: p50 grows at most 2.3 times per doubling. Report the 4 and 6 diamond numbers beside the chart's from the same run.
- [ ] **Step 5: Show that production is untouched.** Run: `git diff origin/main --stat -- crates/fission-midend-structuring/src/fcs/host.rs crates/fission-midend-structuring/src/fcs/view.rs crates/fission-pcode` and `git grep -n "planner::" -- 'crates/*/src'`. Expected: no output from either, so BYTES is not needed for PR D.
- [ ] **Step 6: Commit**, run FULL, open PR D. The PR body lists the three totals and the bench table. `git commit -m "test(fcs): compare the one-pass planner with the exhaustive search"`

---

## Coverage and what is left

| Design | Where |
|---|---|
| Row 1, ADR | Task 1. Row 1's repairs and the ADR 0006 change proposal belong to the builder track; the proposal is due before design step 6 changes any FCS body |
| Row 2 | Tasks 2 to 4 |
| Row 3 | Tasks 5 to 7 |
| Row 4 | Tasks 8 and 9 |
| 2.1, 2.2, 2.5 (order, guard, depth), 2.6 | Task 8 |
| 2.7: a list of entries, nodes without a host block | Tasks 2 and 8 |
| 2.3, 2.4, `Leave`, the short-circuit fold, the rest of 2.7, own `return`s as leaves, #2842's capture order for cyclic graphs | later plans (design steps 5 to 10) |
