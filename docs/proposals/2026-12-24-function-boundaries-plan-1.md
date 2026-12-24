# Function ends from control flow: implementation plan (step 1 of 4)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give already-discovered functions an end computed from control flow, and publish it only when every path is explained. No start changes.

**Architecture:** A new `extent` module in function discovery walks each start over the existing decode cache, lifting p-code only for functions with indirect jumps. Every current start is a wall. A closed walk sets `FunctionInfo.size`; anything unexplained leaves it 0, which is today's behaviour.

**Tech Stack:** Rust, `fission-static`, `fission-sleigh` (decode, dispatch resolver), `rayon`. No new dependencies.

**Spec:** `docs/proposals/2026-12-24-function-boundaries.md`

## Global Constraints

- Owner: `crates/fission-static/src/analysis/function_discovery/`. No parallel fact map (ADR 0010).
- No function-name, address, path or corpus-row branches. ISA differences come from tables (ADR 0009).
- No new dependencies. Output identical at one thread and at many.
- `size` is set only from a closed extent; a size the file states is never changed.
- The set of function start addresses does not change in this step.
- `list` CPU time and peak RSS no higher than before (2% measurement tolerance).
- Branch `feat/function-extents` from `origin/main`, its own worktree. Never rebase or force-push.
- Heavy builds and tests run off the Mac: `cargo xtask remote nextest run -p fission-static <filter>`.
- Repository text in English. PR says `FreshBench: not measured, no M2 corpus frozen yet`.

## Review Focus

1. A function ending in a trap right before an unlisted function: with `ud2` (or `ud0`, `ud1`, `udf`) the size stops at the trap. `int3`, `hlt` and `brk` can resume, so the size stops there only when, past any padding, there is a firm start, code the walk reads, a literal, zero fill or nothing, or, on x86, the padding reaches a function boundary, and is unknown otherwise (Task 1).
2. A call that never returns, then padding, then an unlisted function: unknown size or an end at the call, never one covering both (Tasks 1, 2).
3. A switch whose table is not resolved: unknown size (Task 3).
4. A delay-slot ISA (MIPS, SPARC): no size published (Task 4).
5. A Thumb function with a literal pool after it: the size includes the pool (Task 1).

## File Structure

| File (under `crates/fission-static/src/analysis/`) | Change |
|---|---|
| `function_discovery/extent.rs` | new: the walk, ends, non-returning propagation, publishing |
| `function_discovery/extent_tests.rs` | new: unit tests with synthetic code |
| `function_discovery/coverage_decode.rs` | `SweptInstruction` learns `trap` and `filler` |
| `jump_tables/mod.rs` | per-function dispatch resolution extracted and shared |
| `function_discovery/pipeline.rs` | call extents after functions are accepted |
| `function_discovery/types.rs`, `persisted.rs` | two report counters, payload version 2 |

---

### Task 1: The walk

**Files:**
- Create: `function_discovery/extent.rs`, `function_discovery/extent_tests.rs`
- Modify: `function_discovery/coverage_decode.rs`, `function_discovery/mod.rs`

**Interfaces:**
- Consumes: `DecodeCache::instruction(frontend, address, window, context) -> Option<SweptInstruction>`, `DecodeCache::is_literal_slot(address)`, `decode_context_for_address(binary, frontend, address, None)`, `normalize_target(binary, target)`.
- Produces:

```rust
pub(super) struct Walls<'a> { pub firm: &'a [u64], pub inferred: &'a [u64] } // sorted; inferred = scan-inferred starts

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum OpenReason {
    DecodeFailure, UnresolvedDispatch, FallsIntoStart, ReachesInferredStart, FallsPastFiller, InstructionLimit,
    TrapMayResume, FallsIntoLiteralPool, CodePastGap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Extent { Closed { end: u64 }, Open(OpenReason) }

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Walk { pub blocks: Vec<(u64, u64)>, pub calls: Vec<u64>, pub may_return: bool, pub extent: Extent }

pub(super) struct WalkContext<'a> {
    pub binary: &'a LoadedBinary,
    pub frontend: &'a RuntimeSleighFrontend,
    pub decodes: &'a DecodeCache,
    pub executable_ranges: &'a [(u64, u64)],
    pub walls: Walls<'a>,
}

pub(super) fn walk_extent(cx: &WalkContext<'_>, entry: u64, no_return: &BTreeSet<u64>) -> Walk;
```

Task 3 adds a fourth parameter for resolved dispatches.

**Walk rules** (the walk visits every path; any open path makes the extent `Open` with the smallest reason):

| At | Rule |
|---|---|
| no decode, rejected mnemonic, outside executable ranges | `DecodeFailure` |
| trap (`ud0`, `ud1`, `ud2`, `udf`) | path ends, not a return. The trap flag wins over the decoded flow kind (SLEIGH spells `hlt` as a jump and `int3` as a return) |
| trap that can resume (`int3`, `hlt`, `brk`) | path ends, not a return, when what lies past the whole padding run (`nop`, `int3`) is a firm start, code another path reads, a literal (ISAs with literal pools), zero fill or no instruction, or, on x86 only, when a non-empty run ends on a function alignment boundary (on AArch64 and ARM every instruction is on one); else `TrapMayResume` (`__debugbreak`, `sti; hlt; ret`, `int3; nop; ret`, `brk; nop; ret`). A scan-inferred start explains nothing: it may be where the trap resumes |
| return | path ends; `may_return` |
| call to the next instruction | plain fall-through, not recorded |
| call to `t` | record `t`; path ends if `t` is in `no_return` and the call cannot be skipped, else falls through |
| jump to `t` | `t` inferred, or `t` not a start and the first start after the jump up to `t` (the entry aside) is inferred: `ReachesInferredStart`. `t` firm, `t < entry`, or `t` at or past the first firm start after the entry: tail call, record `t`, path ends, `may_return` unless `t` is in `no_return`. Else follow |
| conditional jump to `t` | `t` inferred, or `t` not a start and the first start after the jump up to `t` (the entry aside) is inferred: `ReachesInferredStart`. `t` firm: tail edge. Else follow. Always falls through too |
| indirect jump | Task 1: `UnresolvedDispatch`. From Task 3: resolved targets follow the jump rules. `UnresolvedDispatch`: a table dispatch without them; a jump the function's lift never reached (or any jump of a lift cut short by its instruction budget); and, whatever follows it, a jump whose target is loaded from the stack or frame register plus or minus a constant (it may be a spilled label; the registers come from the register namer). Any other ends the path as a tail call, with `may_return`, and unless predicated has to be explained as a resumable trap is: past the padding run lies a firm start, code another path reads, a literal (ISAs with literal pools), zero fill or no instruction, or, on x86 only, a non-empty run ends on a function alignment boundary; else `UnresolvedDispatch`. An untraced non-stack target followed by an aligned label, by code another path reads, or by a literal pool can still close short. A function that followed a table always `may_return` |
| fall-through onto another start | firm: `FallsIntoStart`; inferred: `ReachesInferredStart` |
| fall-through from a call, over nops that end on a function alignment boundary (16 bytes on x86, 4 elsewhere), onto code no branch targets | `FallsPastFiller`. Nops include gas's i386 `lea`/`mov` forms and ARM `mov r8, r8` / `mov r0, r0`, not MSVC's forms (`8b ff` is a hot-patch prologue) |
| fall-through from a call, past padding and zero bytes, onto a literal slot (ISAs with literal pools) | `FallsIntoLiteralPool` |
| predicated return, jump or non-returning call | the path also continues at the next instruction |
| more than 16384 instructions | `InstructionLimit` |

`may_return` is also true for any `Open` extent.

A wall is a start other than the walk's own entry: a jump back to the entry is a loop.

Predication (ARM only) has two forms. A condition field: lift that one instruction with `DecodeCache::lift_one` and look for a branch to the next address. A Thumb IT block: after a mnemonic `it`, `itt`, `ite`, ..., the next (mnemonic length - 1) instructions are predicated.

**End of a closed extent:** start with the block at `entry`; absorb the next block while the gap is filler (zero bytes, `nop`, `int3`, the assembler and MSVC no-op forms) or literal slots; append literal slots that follow (4-byte aligned, every word of a wider literal); never pass the next firm start. If that end, or code the walk read short of that firm start, lies past a scan-inferred start, the extent is `Open(ReachesInferredStart)`: an inferred start never bounds an extent. x86 has no literal pools: what its PC-relative operands name may be code. If code the walk read still lies past the end and before the next firm start, the extent is `Open(CodePastGap)`: a gap the walk cannot explain never shortens a function. Code past a firm start (a cold fragment) does not count. From Task 3, an extent that followed a table is also `Open(CodePastGap)` unless only filler or literal slots lie between its end and the next firm start (without one, the end of its section): the table reader stops at the first entry outside the function and keeps those before, so a dropped case is code nothing reaches, and a scan-inferred start there may be that case.

- [ ] **Step 1: Write the failing tests** in `extent_tests.rs`. Helper: `walk_of(code: &[(usize, &[u8])], firm: &[u64], inferred: &[u64]) -> Walk` places each slice at its offset in an x86-64 PE text filled with `0xCC` (start from `pe64_executable_shell`), takes `sleigh_runtime_discovery_lock`, sweeps with `scan_executable_sections`, walks offset 0; offsets and `end` are relative to the text start.

| Test | Code (offset: bytes) | firm / inferred | Expected |
|---|---|---|---|
| `a_return_closes` | 0: `c3` | - | `Closed{1}`, `may_return` |
| `filler_between_blocks_is_bridged` | 0: `85 c0 75 08 c3`; 12: `c3` | - | `Closed{13}` |
| `code_in_a_gap_is_not_bridged` | 0: `85 c0 75 08 c3`; 5: seven `0x11`; 12: `c3` | - | `Open(CodePastGap)` |
| `a_jump_to_a_start_is_a_tail_call` | 0: `eb 10`; 18: `c3` | 18 / - | `Closed{2}`, `may_return` |
| `falling_into_a_start_is_open` | 0: `90`; 1: `c3` | 1 / - | `Open(FallsIntoStart)` |
| `an_edge_to_an_inferred_start_is_open` | 0: `75 0e c3`; 16: `c3` | - / 16 | `Open(ReachesInferredStart)` |
| `an_undecodable_byte_is_open` | 0: `06` | - | `Open(DecodeFailure)` |
| `an_endless_loop_closes` | 0: `eb fe` | - | `Closed{2}`, not `may_return` |
| `a_trap_ends_the_path` | 0: `0f 0b c3` | - | `Closed{2}` |
| `falling_past_nops_after_a_call_is_open` | 0: `e8 fb 00 00 00`; 5: eleven `0x90`; 16: `c3` | - | `Open(FallsPastFiller)` |
| `a_branch_target_after_nops_is_not` | 0: `75 0e e8 f9 00 00 00`; 7: nine `0x90`; 16: `c3` | - | `Closed{17}` |
| `a_nop_before_an_epilogue_is_code` | 0: `e8 fb 00 00 00 90 c9 c3` | - | `Closed{8}` |
| `a_rep_prefix_is_not_a_jump` | 0: `f3 a4 c3` | - | `Closed{3}` |
| `a_get_pc_call_is_not_a_call` | 0: `e8 00 00 00 00 c3` | - | `Closed{6}`, `calls` empty |
| `a_cold_fragment_is_not_in_the_extent` | 0: `75 1e c3`; 16: `c3`; 32: `eb e0` | 16 / - | `Closed{3}` |

  Add three ARM tests, on a binary built as the existing Thumb discovery tests build theirs:

  - `a_thumb_literal_pool_is_in_the_extent`: Thumb `00 48 70 47 78 56 34 12`; end 8.
  - `a_predicated_return_falls_through`: ARM `00 00 50 e3 1e ff 2f 01 01 00 a0 e3 1e ff 2f e1`; end 16.
  - `a_return_in_an_it_block_falls_through`: Thumb `00 28 08 bf 70 47 01 20 70 47`; end 10.

- [ ] **Step 2: Run** `cargo xtask remote nextest run -p fission-static extent_tests`. Expected: compile failure, `walk_extent` not found.
- [ ] **Step 3: Add `trap: bool` and `filler: bool` to `SweptInstruction`** (set in `from_decoded` from the mnemonic, case-insensitive; keep them in the packed row). Do not change `CoverageFlow`: the old coverage walk must keep its behaviour.
- [ ] **Step 4: Implement `walk_extent`** per the tables.
- [ ] **Step 5: Run the tests.** Expected: all pass, and the existing `function_discovery` tests still pass.
- [ ] **Step 6: Commit** `feat(static): walk a function's extent from its control flow`.

### Task 2: Non-returning functions

**Files:**
- Modify: `function_discovery/extent.rs`, `extent_tests.rs`

**Interfaces:**
- Consumes: `walk_extent`, `DecodeCache::is_no_return_target(binary, frontend, target)`, `targets::is_target_no_return(binary, target)`.
- Produces: `pub(super) fn compute_extents(cx: &WalkContext<'_>, entries: &[u64]) -> BTreeMap<u64, Walk>`

A tail call to a non-returning target is not a return. Seed `no_return` with call targets either predicate accepts; outside executable code, ask by name only about an address the loader declares an import (an `iat_symbols` slot, or a relocatable object's external symbol), never about another data slot. Walk all entries in parallel; add every entry whose walk is not `may_return`; walk again the entries that call a new member; repeat until nothing is added. Merge results in address order.

- [ ] **Step 1: Write the failing tests.**
  - `a_call_to_an_endless_function_ends_the_caller`: 0: `e8 0b 00 00 00`; 5: `11 11 11`; 16: `eb fe`; entries and firm `[0, 16]`. Expected: entry 0 `Closed{5}`, not `may_return`; entry 16 not `may_return`.
  - `a_returning_callee_keeps_the_fall_through`: 0: `e8 0b 00 00 00 c3`; 16: `c3`. Expected: entry 0 `Closed{6}`.
  - `extents_do_not_depend_on_the_thread_count`: same result under rayon pools of 1 and 4 threads.
- [ ] **Step 2: Run.** Expected: FAIL, `compute_extents` not found.
- [ ] **Step 3: Implement `compute_extents`.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(static): propagate non-returning functions through extents`.

### Task 3: Indirect jumps

**Files:**
- Modify: `jump_tables/mod.rs`, `function_discovery/extent.rs`, `extent_tests.rs`

**Interfaces:**
- Produces, in `jump_tables`:

```rust
pub(crate) struct FunctionDispatches {
    pub targets: BTreeMap<u64, Vec<u64>>, // indirect-jump site -> resolved targets
    pub table_like: BTreeSet<u64>,        // sites whose target comes from an indexed load
    pub sites: BTreeSet<u64>,             // sites the lift reached; the other sets say nothing of others
    pub frame_slot: BTreeSet<u64>,        // sites whose target is loaded from a stack or frame slot
}
pub(crate) fn resolve_function_dispatches(binary: &LoadedBinary, frontend: &RuntimeSleighFrontend,
    registers: &RegisterNamer, entry_address: u64, max_bytes: usize) -> Option<FunctionDispatches>;
```

- Consumes: `resolve_indirect_branch_dispatches`, `readonly_windows_for`, `relative_address_bases`.

Move the body of the per-entry closure in `jump_tables::compute` into `resolve_function_dispatches` (its bounded rounds included) and have `compute` call it; its own output must not change. `table_like`: from the `BranchInd` input, follow definitions, into predecessor blocks where a block holds none (a match on any path counts; past 32 blocks, true when the function writes the register at all). True when the chain has (a) `IntMult` or `IntLeft` of a non-constant, (b) a `Load` whose address is an `IntAdd` of two non-constants, or (c) a `Load` whose value passes through arithmetic other than a copy, an extension or a constant mask (a relative offset, not a pointer). Arithmetic in an address does not count for (c): the vtable pointer in `[rax+0x10]` is a pointer.

`walk_extent` gains `dispatches: Option<&FunctionDispatches>`: resolved targets are followed under the jump rules; an unresolved `table_like` site is `UnresolvedDispatch`; any other indirect jump ends the path as a tail call, under the trap rule's test of what follows (the rule table above). `compute_extents` resolves only for entries whose first walk met an indirect jump, once each, with `max_bytes` reaching the next firm wall.

- [ ] **Step 1: Write the failing tests** (through `compute_extents`).
  - `a_register_tail_jump_closes`: 0: `ff e0`. Expected `Closed{2}`, `may_return`.
  - `a_virtual_tail_jump_closes`: 0: `ff 60 10`. Expected `Closed{3}`.
  - `an_unbounded_table_jump_is_open`: 0: `ff 24 fd 00 20 40 00`. Expected `Open(UnresolvedDispatch)`.
  - `an_unresolved_relative_table_is_open`: 0: `48 63 04 ba 48 01 d0 ff e0`. Expected `Open(UnresolvedDispatch)`.
  - `a_bounded_switch_closes_over_its_cases`: 0: `83 ff 03 77 0d 89 ff ff 24 fd 00 20 40 00 c3 c3 c3 c3 c3`, with a read-only section at `0x402000` holding the little-endian `u64` values `0x40100e`, `0x40100f`, `0x401010`, `0x401011`. Expected `Closed{19}`. If the resolver does not accept this form, take a form its own tests accept; do not change the resolver.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** as above.
- [ ] **Step 4: Run** `cargo xtask remote nextest run -p fission-static extent_tests jump_tables noreturn`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(static): follow table dispatches when computing extents`.

### Task 4: Publish sizes

**Files:**
- Modify: `function_discovery/extent.rs`, `pipeline.rs`, `types.rs`, `persisted.rs`, `extent_tests.rs`

**Interfaces:**
- Produces: `pub(super) fn publish_extents(functions: &mut [FunctionInfo], walks: &BTreeMap<u64, Walk>, isa_verified: bool) -> (usize, usize)` (closed, open) and `FunctionDiscoveryReport::{extent_closed_count, extent_open_count}: usize`.

A size is written only when all hold: the walk is `Closed`; `size == 0`; not scan-inferred; not an import; the start is not inside another function's existing extent; the ISA is x86, x86-64, AArch64 or ARM/Thumb (the ISAs Task 5 measures). `pipeline.rs` calls `compute_extents`, for those ISAs only, after accepted functions are pushed, with every non-import function as an entry, scan-inferred starts as `Walls::inferred` and all others as `Walls::firm`.

On ARM, a start is walked only when a fact says which mode it runs in: a marked Thumb start or Thumb entry point, a Thumb-only image, or an image with nothing Thumb about it. A default, Thumb or ARM, is a guess and gets no size: a walk in the wrong mode can end after a few bytes (many ARM words read as a Thumb `b`), and the decompiler's retry in the other mode after a failed lift would be cut to that size. An address carrying the mode bit gets no size either. No walk runs when no function could take a size.

- [ ] **Step 1: Write the failing tests.**
  - `publish_writes_only_proven_sizes`: hand-built `FunctionInfo` rows, one per condition above; only the closed, unstated, non-inferred, verified-ISA row changes, to `end - address`.
  - `discovery_gives_a_called_function_its_size`: 0: `e8 0b 00 00 00 c3`; 16: `31 c0 31 c9 c3` (discovery drops call targets under three instructions); run `discover_functions_with_runtime`; the function at 16 has `size == 5`.
  - `only_measured_isas_publish`: the ISA predicate is true for the x86, x86-64, AArch64 and ARM load specs and false for MIPS and SPARC.
  - `published_sizes_cover_no_other_start`: after discovery on the same binary, no start lies strictly inside `[address, address + size)` of another function.
  - `a_replayed_outcome_keeps_sizes`: follow the existing persisted round-trip test.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement**, raise `PERSISTED` to `("function-discovery", 2)`, and encode the two counters. Read every caller of `LoadedBinary::function_at`, which now finds addresses inside discovered functions, and note for the PR what each one does differently.
- [ ] **Step 4: Run** `cargo xtask remote nextest run -p fission-static`, then `cargo xtask remote nextest run -p fission-cli`, then `cargo fmt --all --check` and `cargo clippy -p fission-static --locked -- -D warnings -A clippy::style -A clippy::complexity` (remote). Expected: all pass. A fixture whose `list` output changes only by gaining sizes is updated with the reason in the commit.
- [ ] **Step 5: Commit** `feat(static): publish function sizes from closed extents`.

### Task 5: Measure, gate, open the PR

**Files:** none in the repository; scripts stay in the scratchpad.

Inputs: the two samples of the analysis report (`~/.claude/projects/-Users-sjkim1127-orca-Fission/reports/2026-12-24-function-boundaries/`, `scripts/` select and fetch them), as built and without unwind tables. Build base and head with `cargo xtask remote --os macos --artifact target/quick-release/fission_cli -- build --profile quick-release -p fission-cli`. Run `list --json` with `FISSION_BENCHMARK_NO_CACHE=1` and `--resource-root /Users/sjkim1127/orca/fission-data`.

- [ ] **Step 1: Starts.** The set of addresses is identical, base and head, on every binary. Any difference fails.
- [ ] **Step 2: Sizes.** For rows that gain a size, compare with the symbol size of the unstripped binary (as `ends.py` reads it). Gate, per architecture: at least 95% exact, under 0.5% shorter than the symbol. Also report the share of starts that have a size.
- [ ] **Step 3: As built.** Every size that was non-zero is unchanged.
- [ ] **Step 4: Cost.** `/usr/bin/time -l`: median CPU time and peak RSS of `list` at most 2% above base.
- [ ] **Step 5: Decompile.** Run `decomp` for every function of the large sample without unwind tables, base and head; read every changed function. No function may lose statements to a shorter window.
- [ ] **Step 6: If a gate fails,** tighten the open conditions (unknown is acceptable, wrong is not); never tune to one program. Report a gate that still fails instead of opening the PR.
- [ ] **Step 7: Open the PR** `feat(static): compute function ends from control flow`, with the numbers from steps 1-5, what was not measured (PE, Mach-O, other ISAs), and the FreshBench line. Do not merge or queue it.

## Later steps (planned after step 1 lands)

| Step | Change | Gate added |
|---|---|---|
| 2 | Called starts through the walk; call-target validation and the tail-call scan go; fragments by flow-back | recall and precision no lower per architecture and family |
| 3 | Referenced starts with table recognition; the data-pointer scan goes | x86 false starts from jump tables gone |
| 4 | Guessed starts; the pattern scan's acceptance and boundary heuristics go | the spec's targets |
