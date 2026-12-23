# FCS coverage extension: per-edge returns, `switch`, loops

Status: **accepted by the owner 2026-12-21; stage 0 and the external-target
stage are done, the grammar stages are not implemented.** The
decisions of section 7 are taken as proposed. Builds on `docs/proposals/2026-12-19-fcs-p0a-formal-spec.md` (the
spec; section numbers below without a file are that spec's) and
`docs/proposals/2026-12-20-fcs-selection-on-ties.md`.

**2026-12-22:** [ADR 0038](../adr/0038-one-structurer-architecture.md)
(Accepted) puts these stages into one architecture, roadmap P1 to P4. Sections 2 to 4 still describe each construct. The admission percentages
of section 1 leave out the planner's 12-block limit, which that ADR is about.

## 0. Why, and what "replace" has to mean

The owner's goal is that FCS replaces the existing structuring. Today it cannot
even be compared on most functions. Asked on 6,897 functions of the twelve
x86-64 binaries (spec §12 item 15, part 4; measured), FCS gave these reasons
for not being taken (the rows sum to 6,896):

| First decline reason | Functions | Share |
|---|---:|---:|
| tie the baseline wins (`worse on []`) and other quality rejects | 1,829 | 26.5% |
| unsupported terminator (`switch`, indirect) | 1,617 | 23.4% |
| a shared `Return` carries a value | 1,377 | 20.0% |
| cyclic (loops) | 1,376 | 20.0% |
| too many blocks | 372 | 5.4% |
| Exact budget exhausted | 289 | 4.2% |
| virtual or irreducible | 36 | 0.5% |

The ties are the selection proposal's subject: now that both downstream
order dependences that blocked it are fixed (arm-order proposal stage 1,
return-variable proposal), stage 2 there can run. This proposal is about the
three grammar limits: 4,370 functions, 63.4% of the requests.

A driver replaces another only when, on the same functions:

1. **correctness**: no `equivalent` -> `diverged` against the existing driver
   under `verify --tier ground-truth`, on the twelve binaries and then the whole
   M1 corpus (any one stops it, and is traced to its owner before going on);
2. **coverage**: it commits a body wherever the existing driver does, or
   declines to exactly the existing driver's output (FCS already declines that
   way);
3. **better, not equal** (owner, 2026-12-22: it must have something the existing
   structuring does not). On the whole M1 corpus total distance is lower, and
   three properties that can be stated without a benchmark hold in total:
   fewer gotos, fewer machine instructions printed in more than one place, and
   no recovered `switch` lost. The standing is in section 1.2. No claim from
   the sample set.

4. **cost**: structuring CPU as the only structurer no higher than today's.
   It is not there now: adding FCS costs about 20 s where all of today's
   structuring costs about 27 s (selection proposal, section 11), before it
   handles loops or `switch`.

Only the owner flips the default, on that evidence. This proposal does not
change any default.

**End state (owner, 2026-12-22):** one structurer of our own instead of several
drivers whose results are compared. That is stronger than criterion 2: with
nothing to fall back to, FCS may not decline. Everything it declines after
stages 1-3 (irreducible regions, unresolved indirect jumps, too many blocks, an
exhausted budget) then needs a body from FCS itself. The seed derivation (every
edge a goto) is one for any CFG whose terminators it can print, so a decline
becomes "the best derivation found so far, at worst the seed". That is stage 4,
after loops, and needs its own proposal. Until then FCS stays a candidate next
to the existing drivers, and section 5's exclusions describe that interim.

## 1. Stage 0: measure what each limit really blocks (before any grammar work)

The table counts the *first* reason in the host's check order (static
admission, then terminators, then cycles, then return joins, then budget). A
function with a loop and a `switch` counts under `switch`. So no row says how
many functions an extension would admit.

- Change: `FISSION_PREVIEW_DIAG=1` prints every reason that applies, not the
  first (`[DIAG] FCS reasons: switch,cyclic,...`). Diagnostics only; no output
  change, checked by output hashes on the twelve binaries.
- Result wanted: for each subset of {switch, return value, cyclic, size,
  budget}, how many functions are blocked by exactly that subset. That orders
  the stages by functions admitted per unit of risk, not by the first-reason
  table. The order below is the expected one and is revised if stage 0 says
  otherwise.

### Stage 0 result (2026-12-22)

`fcs::census::decline_reasons`, printed under `FISSION_PREVIEW_DIAG=1`, on the
twelve binaries with every driver asked (`FISSION_EXPERIMENTAL_STRUCTURING_ORACLE=1
FISSION_FCS=1`, `decomp --all`). The first-reason counts reproduce the table of
section 0. Output with the diagnostics on and off is byte-identical on all
twelve.

5,067 functions get no body from FCS. The planner itself gives up on 478 of them
(budget or Exact-mode size); the other 4,589 are blocked before planning:

| Reason | Functions it applies to | Functions it alone blocks |
|---|---:|---:|
| a shared `Return` carries a value | 2,481 | 1,377 |
| cyclic (loops) | 1,714 | 677 |
| **branch out of the function (`ExternalTarget`)** | 1,407 | **1,070** |
| `switch` | 247 | 45 |
| more than 64 blocks | 183 | 1 |
| indirect jump with no resolved targets | 158 | 61 |
| virtual or irreducible | 57 | 0 |
| no successor | 20 | 9 |

The table of section 0 misled on one point: its "unsupported terminator (switch,
indirect)" row, 1,617 functions, is mostly branches out of the function, such as
tail calls. A `switch` is in 247.

What supporting them in order would admit (functions with no other blocker):

| Supported so far | Admitted | Of 4,589 |
|---|---:|---:|
| external target | 1,070 | 23% |
| + per-edge return | 2,556 | 56% |
| + loops | 4,028 | 88% |
| + `switch` | 4,202 | 92% |

"Admitted" is not "gets a body": the planner's budget still applies.

**Order revised accordingly:**

1. **External target (new, first).** A leaf that leaves the function, like
   `Return`: the host already turns the terminator into one statement
   (`emit_unsupported_control_surface`), so FCS carries it as an opaque piece
   and grows no new region. Checker clause: the statement is the host's for that
   block, and the block has no successor. Same stop gate as section 2.
2. Per-edge return (section 2).
3. Loops (section 4).
4. `switch` (section 3), last: 174 functions once the others are in. It stays
   necessary, because forced FCS already loses switches the control recovers.

### 1.1 External target: result (2026-12-22)

Implemented as an instance of the `Ret` leaf, so the planner, the certificate
and the checker are unchanged. Three guards, each with a test that fails when
it is off: the host calls the target external; the block has no successor; the
host's statement ends in `return` on every path. Anything else is declined as
before, unresolved indirect jumps included, because they may land in this
function.

Forced FCS on the twelve binaries, before against after (`verify --tier
ground-truth --runs 32`): 737 functions changed (1,070 were blocked by this
alone); 0 `equivalent` -> `diverged`, 212 `equivalent` on both sides, 0 new
divergences. 296 of the 737 are `harness` and 119 `unsupported`, so they say
nothing.

**A defect it uncovered.** The first run had 6 `inconclusive` -> `diverged`.
The PreHIR agreed with the machine and the HIR did not: `if (g) { f(); if (g)
.. }` lost its second test, with `g` a global that `f` can change. The condition
folding in `cleanup/condexe.rs` keeps a fact across a call unless the name is
address-taken, and nobody told it which names are file-scope storage
(`global_storage_names`, already used by other passes for the same reason). It
is not FCS's defect; FCS's nesting exposed it. The sibling pass in that file
deleted `if (c) g = 1; else g = 2;` when one read of `g` followed. Both are
fixed in normalize, with tests that failed first. The default output of the
twelve binaries (13,224 functions) does not change, and the 6 are
`inconclusive` again.

**Whole M1 corpus, forced FCS** (285,875 rows, run 50965901998, against the
forced run before this change, 50932139336): 8,493 outputs changed, perfect
+349 / -48, distance -2,435. Against the default run 50925953343: perfect
110,126 -> 110,948 (+822), distance 8,568,059 -> 8,551,558 (-16,501, -0.19%),
lower on all 48 builds. The four aarch64-clang builds that were slightly higher
before are now lower; which rows did that was not looked at. `verify` was run on
x86-64 only.

**Whole M1 corpus, default output** (run 50965905291 against 50925953343): the
normalize fix changes 50 of 285,875 rows; perfect +0 / -3, distance +198. The
score drops, so the rows were read. In i686-gcc-O2 (one build) the five changed
rows are the same defect in the shipped output: `if (g) { log(..); if (g) ..
}` had lost its second test, one function several times over. In the one
disassembled, the machine reloads the global after the call and branches on it.
`verify` cannot show it: all five are `diverged` before and after for another
reason (four read a local that is never assigned, one stores a wrong byte),
which is not fixed here. The other 45 rows were not read.

### 1.2 What FCS does better and worse today (twelve binaries, measured)

Forced FCS against the existing path with every driver asked; 1,997 functions
differ. Counts are totals over those functions.

| | Existing | FCS |
|---|---:|---:|
| gotos | 42 | 18 |
| `else` | 2,151 | 1,441 |
| indentation levels, summed over lines | 19,416 | 15,440 |
| lines | 33,076 | 30,468 |
| **`switch`** | **32** | **0** |

611 of the 2,608 lines come from one function.

Against the default output (2,025 functions differ), counting by instruction
address: lines that repeat an instruction already printed go from 4,118 to
2,887, and repeated calls from 667 to 553 (fewer in 89 functions, more in 31).

**Better, and why.** FCS places every block once, and its checker refuses
anything else. The existing path copies a shared tail into each arm that
reaches it. A reader then compares copies to learn that they are the same code,
and one call in the binary looks like several. That is a reason that does not
depend on a score.

**Worse.** Every `switch` the existing path recovers in these functions is
lost. FCS costs more CPU (section 0, criterion 4). And the repeats that remain
under FCS are made after it, by later passes: they are not traced yet.

These are counts, not a readability claim, and the functions FCS declines are
not in them. Both items under "worse" have to go before the default can move.

## 2. Stage 1: per-edge `return` (the shared `Return` that carries a value)

**What blocks it.** A `Return` block `j` with two or more predecessors whose
value the host recovers per incoming edge
(`lower_return_join_expr_for_predecessor`): the predecessor's body does not
carry the value, so a single opaque `return` for all edges dropped the
post-call computation (measured, spec §12 item 15). The adapter declines these
(`ReturnJoinCarriesValue`).

**Grammar.** A new exit for an edge into such a `j`: `Exit::ReturnAt(e)`, read
"this edge returns, with the value the host recovers for `e`". `j` is then not
owned by a region on that path; every edge into `j` is realized either by a
`ReturnAt` or by reaching the one region that owns `j` (`Return(j)`), never
both kinds for the same edge.

**Cost.** A `ReturnAt` is not a goto: `G` is unchanged. It duplicates `j`'s
statements (`D` counts duplicated statements, spec §6), so a derivation that
keeps a shared `Return` reached by fallthrough is cheaper when it exists. This
mirrors the existing drivers' per-edge `return` and `tail_dup` (spec §12 item
9), so the comparison stays fair.

**Checker clause (new, independent of the planner).** For every `ReturnAt(e)`
emitted, the statement is exactly the host's per-edge recovery for `e`, read
in the same isolated lowering. For every edge into `j` exactly one realization
exists.

**Tests (written first, each must fail on a deliberately broken emitter).**
- T-14 (spec) with the value: a diamond into a `Return` whose two edges carry
  different values (`return a` / `return b + 1`); both values survive.
- A `Return` reached by three edges, one of them by fallthrough: one
  `Return(j)` and two `ReturnAt`.
- A broken emitter that reuses one edge's value for another: the checker
  rejects it.

**Stop gate.** Forced FCS arm against the control on the twelve binaries:
`verify` on every function whose output differs; any `equivalent` ->
`diverged` stops the stage.

### Stage 1 result (2026-12-22)

**What was built differs from the grammar above.** There is no `Exit::ReturnAt`.
The split happens before planning, in the View stage (`fcs/view.rs`): an edge
with its own value ends the block it leaves. A `Br` predecessor becomes a
return leaf; an arm of a `Cond` becomes a guard `if (c) return v;` at the end of
the block's body. A join nobody enters any more is dropped, so the graph never
grows, and the planner, the emitter and the local checker did not change. (A
first version gave each edge its own leaf node. It grew the graph, and a random
6-block test ran out of the Exact budget.)

- `check_view` compares the view with the original CFG edge by edge and shares
  no code with the split. With the polarity of a guard flipped in the split, the
  checker rejects the view and three tests fail.
- An edge whose value is what the join itself returns, into a join with an empty
  body, keeps the shared join.
- Still declined (`ReturnJoinCarriesValue`): a join whose body does more than
  move registers, and a value containing a call with side effects.

**The stop gate fired, and three `equivalent` -> `diverged` were traced.** Two
defects, neither in the structure FCS chose:

| Cause | Owner | Fix |
|---|---|---|
| Two variables live at the same time became one: the merge looked for conflicts only after the copy, and never between names joined through a third | `variable_merge` in `fission-midend-normalize` | a may-analysis over the structured body (`interference.rs`), and every cross pair of two groups is checked before they join |
| An edge that last wrote only `al` returned those 8 bits where the other edge returned 32 | `lower_return_join_expr_for_predecessor` in `fission-pcode` | the whole register is lowered at that predecessor |

Each has a test that fails without its fix. **Both fixes also change default
output.**

**After the fixes**, twelve x86-64 binaries, against the build before this
stage, `verify --tier ground-truth --runs 32` on every function whose output
differs:

| | Forced FCS | Default flags |
|---|---:|---:|
| functions that differ | 936 | 90 |
| `equivalent` -> `diverged` | **0** | **0** |
| `diverged` -> `equivalent` | 18 | 4 |
| `diverged` -> `inconclusive` or `suspect` | 14 | 0 |
| `suspect` -> `equivalent` | 2 | 1 |
| `inconclusive` -> `diverged` | 4 | 0 |
| verdict unchanged | 898 | 85 |
| ... of those, `unsupported` or `harness` (says nothing) | 258 | 40 |

`verify_gate.py run` + `check`: no new divergence, all 25 baseline entries
reproduce.

**Of the four `inconclusive` -> `diverged`, three are open.**

- One read a variable that is never assigned on one way into a join: the host
  made no copy on that edge when the SSA plan is declined. Fixed, see "Edge
  copies" below.
- One returns a value whose type was widened to 64 bits.
- Two read a global function pointer; the old and the new body both look wrong
  there.

**Shape on the same 936 functions, forced FCS** (counts, not a readability
claim): lines 45,064 -> 44,449, summed indentation 34,062 -> 32,479, gotos
1,861 -> 1,861, `else` 1,012 -> 1,060, `return` 2,543 -> 2,581, `switch`
13 -> 12. Default flags, 90 functions: lines 28,460 -> 28,554 and gotos
1,852 -> 1,854, the price of keeping variables apart that must not be one.

Not measured: the M1 corpus, and any ISA other than x86-64.

### Edge copies: the PHI half of P1 (2026-12-22)

**Cause.** A join's reader uses the join's name. That name is chosen while the
incoming writes are lowered, one block at a time. A write lowered before the name
existed was already emitted under another one, so its path reaches the reader
with the name unassigned. This is in the host builder, so every driver had it.

**Fix** (`builder/split_joins.rs`). After the first lowering every name is known.
The missing copies are planned, and the function is lowered once more with them.

- One write reaches the edge and its variable still holds it: the copy stands at
  the end of the predecessor. Otherwise each write is copied at the end of its
  own block.
- A copy is planned only where the join's name is assigned on **no** path to it.
  It can therefore only fill a read that was undefined before.
- The rebuild is kept only if every block is the first lowering plus the copies.
- No copy when a path brings the entry value, a guarded write, a write of part of
  the register, or a value no variable holds.

**Result**, twelve x86-64 binaries against the build before the fix, `verify
--tier ground-truth --runs 32` on every function whose output differs:

| | Forced FCS | Default flags |
|---|---:|---:|
| functions that differ | 217 | 222 |
| `equivalent` -> `diverged` | **0** | **0** |
| any verdict -> `diverged` | **0** | **0** |
| `diverged` -> `equivalent` | 3 | 5 |
| `diverged` -> `inconclusive` or `suspect` | 17 | 21 |
| `suspect` -> `inconclusive` | 1 | 0 |
| still `diverged` | 52 | 52 |
| ... `unsupported` or `harness` on both sides (says nothing) | 104 | 103 |

`inconclusive` is not proof: the runs that could be checked agree. One of the 21
(and the one from `suspect`) has no checked run at all. The verify gate has no
new divergence and all 25 baseline entries reproduce.

**Price.** Default flags, 222 functions: lines 115,772 -> 116,385, gotos 7,039 ->
7,081 (seven functions, 29 of the 42 in one, where returns now share a tail).
CPU: user time over four binaries 124.6 s -> 135.2 s (+8%, one run each), spent
structuring the repaired functions a second time; planning is about 0.6 s of
50 s on the largest of the four.

**Open.**

- A join whose name still holds an older value on the edge, as in most loops.
- A reader that took the bare register name instead of a join's name; most
  unassigned reads in the first bodies are of this kind (counted in "Carriers").
- A `cond ? a : b` synthesized at a join evaluates `cond` again there. Mostly
  fixed, see "Selects at a merge" and "Carriers" below.

### Selects at a merge (2026-12-22)

**Cause.** The builder gives a merged register its value at the head of the merge
as `cond ? a : b`. All three are read at the merge, not where they were computed.
An arm that overwrites an operand makes the select choose or compute something
else, and an arm that is also entered from elsewhere is not chosen by `cond` at
all. This is in the host builder, so every driver had it. A real case (fceumm
`0x6df63`), before and after:

```c
xVar0 = 0;  bVar3 = submapper == 0;
if (!submapper) { xVar2 = (uchar)reg + 1; bVar3 = (uint)xVar2 == 0; xVar0 = (uint)xVar2 % 32; }
*(uchar *)(&reg) = !bVar3 ? 0 : xVar0;                          // before

*(uchar *)(&reg) = (uchar)(!submapper ? (uint)((uchar)reg + 1) % 32 : 0);   // after
```

**Fix** (`builder/merge_selects.rs`). After the first lowering, a select is kept
only if no arm assigns a variable (or may write memory) its condition or its
values read, and each arm is entered from the branch alone. Any other one that is
read is replaced in the rebuild that adds the edge copies:

- both edges hold the value in one variable, or compute the same value: the merge
  reads that;
- otherwise the merge's variable is assigned at the end of each predecessor, if
  nothing but the merge can read it there.

**Result**, twelve x86-64 binaries against the build before this fix, `verify
--tier ground-truth --runs 32` on every function whose output differs:

| | Forced FCS | Default flags |
|---|---:|---:|
| functions that differ | 219 | 230 |
| `equivalent` -> `diverged` | **0** | **0** |
| any verdict -> `diverged` | **0** | **0** |
| `diverged` -> `equivalent` | 2 | 2 |
| `diverged` -> `inconclusive` or `suspect` | 3 | 3 |
| `suspect` -> `inconclusive` | 1 | 1 |
| still `diverged` | 42 | 44 |
| ... `unsupported` or `harness` on both sides (says nothing) | 114 | 115 |

The verify gate has no new divergence and all 25 baseline entries reproduce. In
six functions whose call counts changed, the calls were compared with the machine
code: none is missing, and in five the calls that had been printed twice now
appear as often as in the machine code.

**Shape**, default flags, 230 functions: gotos 4,235 -> 4,214, lines 80,022 ->
79,777, `if` 6,333 -> 6,297, `switch` 40 -> 39. The lost `switch` (fceumm
`0x148250`) is now an equal `if` chain: a copy stands before the tests.

**Price.** User time over three binaries, two runs each: 200 s -> 228 s (+14%),
with up to 20% between runs of one build; a fourth, one run each: 430 s -> 391 s.

**Open.** Follow-up fixed most of this list, see "Carriers" below.

### Carriers: a variable of its own per merge (2026-12-22)

**Cause.** The fix above needs a variable of the first lowering that brings the
value to the merge. Where there is none, or something else reads it, the select
stayed as it was. Two selects built inside an expression were not checked at all,
a function rebuilt for a join web got neither repair, a stack variable was taken
to survive a call, and a temporary renamed for its sign after the lowering
(`uVar0` -> `iVar0`) was no longer found.

**Fix.**

- `builder/select_carriers.rs`: a new variable is assigned after every write that
  reaches the merge, or at the end of the predecessor if the value still holds
  there. Nothing else reads it, so it cannot clash. The place within one
  instruction must be certain; otherwise there is no carrier.
- `builder/inline_selects.rs`: the selects of `try_lower_diamond_select_for_varnode`
  and `triangle_select_arg` are recorded, and replaced by a carrier where a
  statement between the edges and the reader may change what they read.
- Both repairs also run after a join-web repair, kept or discarded.
- A stack variable is memory: a call or a store may change it, and assigning it
  may change what is read through a pointer.
- The name of the low half of a register answers a read of all of it only if every
  write that reaches the merge cleared the rest (iotkit `0x17590`).

```c
xVar9 = MMC3_index;                                       // before (fceumm 0x907f3)
if (xVar9 < 0) { iVar13 = iVar0 ^ 4; }
if ((uint)(xVar9 < 0 ? iVar13 : iVar0) & 4) ...

xVar17 = iVar0;                                           // after
if (MMC3_index < 0) { iVar13 = iVar0 ^ 4; xVar17 = iVar13; }
if (xVar17 & 4) ...
```

**Result**, twelve x86-64 binaries against the build before, `verify --tier
ground-truth --runs 32` on every function whose output differs:

| | Forced FCS | Default flags |
|---|---:|---:|
| functions that differ | 140 | 147 |
| `equivalent` -> `diverged` | **0** | **0** |
| any verdict -> `diverged` | **0** | **0** |
| `diverged` -> `equivalent` | 1 | 1 |
| `diverged` -> `suspect` | 1 | 1 |
| still `diverged` | 32 | 33 |
| ... `unsupported` or `harness` on both sides (says nothing) | 80 | 83 |

The verify gate has no new divergence and all 25 baseline entries reproduce. An
earlier version of the change made two functions `equivalent` -> `diverged`: a
copy stood before the statement of its own instruction. That is the rule about
the place above, and it has a test.

**Shape**, default flags, 147 functions: gotos 5,826 -> 5,829, lines 107,167 ->
107,278, `switch` 39 -> 39. No readability claim.

**Price.** User time over three binaries, two runs each: 277 s -> 284 s (+2%), less than
the difference between runs of one build.

**Open.**

- On ten of the binaries 607 selects that may not hold are replaced and 161 are
  not. 142 of those read a register a call destroyed: the ABI gives it no value,
  so there is nothing right to put there. The rest are writes of a part of the
  register (9) and writes whose place is not certain (10).
- Seventeen functions discard the rebuild and keep their first lowering. In the
  four looked at, it had numbered or typed a temporary differently.
- **A reader that is given a name other than the merge's**, the largest defect
  left (fixed since, next section): 527 functions of the twelve binaries have a join web that is not repaired
  (`PartialWidth` 434 webs, `LoopHead` 368, `EntryValue` 365, `CfgMismatch` 108).
  Not every one is a wrong read. `0x907f3` above is one: further down it still
  reads `iVar0` where the machine reads the merged `edi`, and 32 runs of `verify`
  did not reach it.
- Not a merge defect, found on the way: stores into a stack object whose address
  is passed to a call are removed as dead when they were lowered as variables of
  their own (`s.b = y; g(&s)` loses `s.b`, also at `-O0`). It was there before;
  iotkit `0x163f0` now shows it because its body became small enough for the
  cleanup that does it (`cleanup_dead_binding`).

### Stale reads: a variable of its own per read (2026-12-23)

**Cause.** A register read is lowered to a name, and the name is taken to hold the
register's value. It may not: another way into the block assigned the register
under another name, or the name was assigned again before the expression was
read. The carriers above repair the merge; its readers still had the old name.

**Fix**, `builder/stale_reads.rs`. The first lowering records every register read
that became a name, with the point it is read at. A forward analysis over the CFG
then says, for each name, where it holds the register's value: from the function
start for the parameter that comes in that register, after a write that reaches
under that name, and no longer after an assignment of anything else. A read whose
name does not have the value gets a variable of its own, assigned where the value
is written, and the body is lowered once more. Rules it needed:

- A shared `return` read counts for one way into it, not for all.
- A parameter's variable keeps only the bytes the register read holds.
- A name with writes of no known place is left alone.

```c
if (libusb_ctx) {                                        // before (razer_init, clang -Os)
    profile_emu_enabled = enable_profile_emu != 0;
    return 0;
} else { xVar17 = libusb_init(&libusb_ctx); xVar18 = 4294967274; }
return xVar18;                                           // success never returns 0

if (libusb_ctx) { ... return 0; }                        // after
xVar27 = libusb_init(&libusb_ctx);
xVar28 = 4294967274;
if (!(uint)xVar27) { ...; profile_emu_enabled = xVar15; return 0; }
return xVar28;
```

Two defects in `fission-midend-normalize` came up on the way and are fixed there: a
return was typed wider than the 32-bit operation it returns, and a self view
`x = (T)x` counted as a definition of its own.

**Result**, this branch against `main` (`59141c94e`) with default flags, so all of
this branch's changes together, twelve x86-64 binaries, `verify --tier ground-truth
--runs 32` on every function whose output differs (1,593 of 13,224):

| Verdict | Functions |
|---|---:|
| `equivalent` -> any other | **0** |
| `diverged` -> `equivalent` | 33 |
| `diverged` -> `inconclusive` / `suspect` | 140 / 18 |
| `suspect` or `inconclusive` -> `equivalent` | 5 |
| `inconclusive` -> `diverged` | 1 |
| still `diverged` | 217 |
| still `equivalent` | 203 |
| `unsupported` or `harness` on both sides (says nothing) | 568 |

382 more stay `inconclusive`; the other 26 move between verdicts that say neither
right nor wrong. An `inconclusive` that was `diverged` means no wrong run is left
among those that can be checked, not that the function is proved. The one new
`diverged`, fceumm clang `0xa44d0`, returns a sign-extended `(int)` in both
versions; three runs of it can now be checked instead of one.

**Shape**, the same 1,593 functions: gotos 18,108 -> 18,226, lines 454,710 ->
464,125, `switch` 167 -> 166 (fceumm clang `0x148250`; forced FCS prints it). No
readability claim.

**Price.** User time, three binaries, two runs each, one build at a time: `main` 212 s,
this branch before this change 249 s, after it 344 s (+38%, and +62% against
`main`). Over all twelve binaries, run once and side by side, 1,494 s -> 2,118 s
(+42%). This is default output, so everyone pays it.

**Open.**

- The body is lowered and structured again in full for each repaired function. That
  is where the time goes; planning the repair before structuring would save it.
- A merge one of whose writes is partial (`xor eax,eax; setcc al`) can lose its
  assignment on that way (`0x142f00`, probably `0x105ec0`; wrong before too).
- A merge with no write on one way in is read under the wrong name in a loop.
- **A tested register can still be read under its raw name.** Where a branch tests a
  copied register whose copy has no statement yet, `lower_flag_tested_value`
  (`control/terminator.rs`) prints the register itself, and entry-parameter
  promotion then takes it for the parameter that comes in it. razer clang -Os
  `0xef8c` and `0xf001` test `mov (%rax),%rcx; test %rcx,%rcx` and print
  `if (index)`, on `main` too. No read is recorded there, so this repair does not
  see it. Not counted how often.

## 3. Stage 2: `switch`

**What blocks it.** A5 declines a `Switch` terminator because nested `if`s
would lose the recovered `switch` (`structuring_quality.rs` records the three
tests that caught it), and A6 declines active switch targets.

**Grammar.** `Region::Switch { block, cases, default }`: each case is an `Arm`
(nested region or transfer) for one target block, with the case values taken
from the host's resolved jump table, never recomputed. P1 limits:

- one arm per distinct target block; cases sharing a target share the arm;
- no fallthrough from one case into the next: a case that ends where another
  begins is realized by a goto to that case (priced as a goto), so the first
  version cannot be wrong about C fallthrough;
- an indirect jump with no resolved table stays declined.

**Cost.** A `switch` is one decision: `h` grows by one for its arms, as for a
`Conditional`. Gotos are counted the same way.

**Checker clause.** The case-value-to-target map of the emitted `switch` equals
the host's table exactly (values, targets, default); each target is entered
only through its case label.

**Tests.** A dense `switch` with a default; two values sharing a target; a case
that continues into another (goto, not fallthrough); a broken emitter that
swaps two targets (rejected).

**Stop gate.** As stage 1, plus: no function where the control printed a
`switch` loses it (counted on the text; the spec's forced-mode result lost two).

### Stage 2 result (2026-12-23)

**What was built.** `Term::Switch`, a case table and the rule SWITCH in the
certificate. View folds a comparison tree into one dispatch as well (`dispatch.rs`):
it divides the set of selector values down the tree, or down a resolved jump table,
and follows copies of the selector through casts that keep the bits compared. The
checker does not trust that division: `check_dispatch.rs` runs single selector
values through the original blocks and compares where they arrive.

Two differences from the plan above. Arms whose blocks meet are never nested as
they are: what they share stays behind the `switch`, or the arms are gotos. And
comparison trees are folded too, because a compiler emits those for most small
`switch`es.

**Result**, forced FCS against default flags on this branch, the twelve binaries:

| | |
|---|---:|
| functions that differ | 2,963 |
| `equivalent` -> any other | **0** |
| `diverged` -> `equivalent` | 14 |
| `inconclusive` -> `diverged` | 3 |
| still `equivalent` | 927 |
| `unsupported` or `harness` on both sides (says nothing) | 1,172 |
| **functions that lose a `switch`** | **0** |
| functions that gain one | 133 |

`switch` over all 13,224 functions: 454 -> 590. The stop gate holds. Three
functions are newly `diverged`; the default output has 0 or 1 checked runs in each:

- TinyPKI `0x22150` is wrong only under FCS: a 32-bit result is held in a 64-bit
  variable, and the return type is widened to match.
- razer clang -Os `0xef8c` and `0xf001` have the better body under FCS (the default
  one tests the wrong variable, see above). `verify` reports a machine call the tree
  does not make in 1 and 2 runs; the cause was not traced.

```c
if (A == 57504) { *(uchar *)(&reg) = 0; Sync(); return; }   // default (fceumm 0x8b872)
if (A == 60982) { *(uchar *)(&reg) = 1; Sync(); }
return;

switch (A) {                                                // forced FCS
    case 57504: *(uchar *)(&reg) = 0; Sync(); break;
    case 60982: *(uchar *)(&reg) = 1; Sync(); break;
}
return;
```

**Shape**, the 2,963 functions: lines 136,782 -> 131,558, `else` 4,683 -> 3,719,
indentation 113,143 -> 97,952 levels, gotos 61 -> **165**. The gotos are worse: 103
functions have more (at most 3), 25 have fewer, and 123 of the 150 added stand in
functions without a `switch`. FCS places a shared block once where the default path
prints it twice; which is better is P5's question. Counts, not a readability claim. FreshBench: not measured, no M2
corpus frozen yet.

**Open.**

- A `switch` with two cases may read no better than two `if`s; FCS has no cost for
  that yet (P5).
- A `void` function can print `return f();` for a case that ends in a tail call.
- Jump tables inside a loop wait for P3; other ISAs were not verified.

## 4. Stage 3: loops

This is the largest change and the one most likely to fail; it comes last so
that stages 1 and 2 are measured on their own.

**Domain.** Reducible loops only (one header dominating the body); an
irreducible region stays declined (A2). Nested loops are handled innermost
first.

**Construction.** For one loop: remove its back edges, plan the body as the
acyclic problem FCS already solves, with two virtual targets, `continue`
(back edge) and `break` (an exit to the loop's follow block). Exits to any other
block are gotos. Then collapse the loop into one node of the enclosing CFG and
plan that. The loop's statement form is `while (1) { body }`; recognizing
`while (c)`, `do { } while (c)` and `for` stays with the existing normalize
passes that already do it (`dowhile_decrement_condition_norm`,
`loop_condition_*`, `iv_recovery`), so FCS does not grow a second copy of that
policy.

**The hard part: loop-carried values.** The contract T (spec §1.1) puts SSA
edge copies on edges (`append_ssa_edge_copies`). On a back edge they must be
emitted before the `continue`, on an exit edge before the `break` or goto, and
the spec's loop-exit edge-sensitivity note in `while_loop.rs` is still only read
from a comment. Before any grammar code: a test on the production-state
builder (as T-11b did for the diamond) that captures a two-variable swap loop
and checks the copies land on the right edges in both capture orders.

**Checker clauses.** Every back edge is a `continue` of its own loop or a
goto; every exit is a `break` of the innermost loop it leaves, or a goto; the
per-edge copy table of each realized edge equals the host's.

**Tests.** A counted loop; a loop with two exits; a nested loop with a `break`
out of the inner one only; a swap loop (copies on the back edge); a broken
emitter that drops a back-edge copy (rejected).

**Stop gate.** As stage 1, and the budget: the per-loop chart runs under the
same shared work counter, and a function whose planning exceeds it is declined
(`Inconclusive`), never partly emitted.

### Stage 3 result (2026-12-23)

**What was built.** `Term::Loop` and the sinks `Continue`, `Break` and `Outside`.
Partition finds the strongly connected components, innermost last; a component
with one entry is a loop, and one with several is cut to the entry that costs
fewest jumps, again and again until it has one. Each loop becomes one node of its
parent (`assemble.rs`), under one budget and one certificate for the whole
function. The checker follows every edge of the original graph through the loops.

Three differences from the plan above:

- **The loop's test is written by Emit, not by normalize.** With `while (1)` for
  every loop, normalize recovered no `do` at all: 115 -> 0 in the functions that
  changed on ten binaries. The old drivers had written them. `loop_form.rs` now
  puts a test that stands first in the round in front of it (`while`) and one that
  stands last behind it (`do`). No test moves and none is copied. `for` stays with
  normalize.
- **Irreducible functions are in**, without copying a block. The host leaves the
  edges that make a graph irreducible out of its successor lists and computes
  values without them, so a body planned on all edges returned a wrong value
  (12 instead of 10 in the test). Runs that force FCS therefore build such a
  function on its whole graph; a host that left an edge out is declined. If FCS
  declines the whole graph, the function is built the old way.
- A function above the size limit is planned when each of its regions fits.

**One defect outside FCS, fixed at its owner.** The stop gate was hit once
(OmaQ `0x40ff3b`): with a real loop in the body, normalize skips
`memory_slot_surfacing`, and the cleanup behind it had been what removed the
saves of `r12`, `rbp` and `rbx` after an early `return`. They read registers the
function has not set yet. `remove_unread_entry_saves` now removes such saves. It
changes default output as well (below).

**Verdicts**, `verify --tier ground-truth`, 32 runs a function, the twelve x86-64
binaries, every function whose output differs:

| | Default before P3 -> default now | Default now -> forced FCS |
|---|---:|---:|
| Functions that differ | 543 | 3,361 |
| `equivalent` -> `equivalent` | 93 | 992 |
| `equivalent` -> anything else (stop gate) | **0** | **0** |
| `diverged` -> `equivalent` | 3 | 15 |
| `diverged` -> `inconclusive` | 9 | 23 |
| `inconclusive`, `unsupported` or `suspect` -> `equivalent` | 0 | 8 |
| Newly `diverged` | 0 | 7 |
| Newly `suspect` | 1 | 1 |
| `diverged` in both | 74 | 195 |

`harness` (832), `inconclusive` (833) and `unsupported` (405) in both arms of the
second column say nothing about those functions.

Two normalize defects came out of the first run, and both change default output:
the unread saves above, and `variable_merge`. It read a widening cast by the
declared type of its operand, while in this IR the cast's destination names the
extension. A zero-extended index became a sign-extended one (libretro `0xe9c3b`,
30 checked runs).

**Shape**, the functions that differ:

| | Default | Forced FCS |
|---|---:|---:|
| Lines | 163,573 | 156,051 |
| `goto` | 475 | 227 |
| Labels | 390 | 281 |
| `if` | 6,466 | 5,804 |
| `switch` | 56 | 207 |
| `while`, tested | 29 | 33 |
| `while (1)` | 83 | 105 |
| `do` | 215 | 285 |
| `for` | 56 | 38 |
| `break` | 175 | 525 |
| `continue` | 72 | 36 |
| `return` | 9,638 | 8,457 |

Before P3 the gotos went the other way, 61 -> 165. They still rise in 113
functions and fall in 162. One function has a `switch` less, libretro clang -O3
`0xb1820` (7 -> 6): its machine code has six indirect jumps, and the default
output wrote one of them twice.

**Open.**

- `for` is lower: the old drivers copy a loop's test to its end, and FCS copies
  nothing. Which reads better is P5's question.
- One shape of the gotos that rise is `if (!a) { if (b) goto x; } body; x:`, which one
  condition would say (`trapLatchWrite`). How common it is was not counted.
  Short-circuit conditions are a later
  stage.
- Irreducible functions were looked at one by one in conserver only. `0x403db0` is written whole
  (17 checked runs agree, 0 diverge; the default output has lost its loop test and
  is `diverged`). `0x41bce0`, `0x428150`, `0x40bc00`, `0x40b100` and `0x404f30`
  have a region above the size limit (P4). `0x426850` ends in a block with no
  successor.
- libretro gcc -O1 `0x8f622`, `0xc1560` and `0xcb8de` go to `diverged` with the
  statements of the default output: they read a register part or a parameter
  register after it was reused. The default output enters its loops by a `goto`
  that `verify` cannot follow, so it was not checked there.
- `switch` cases that no table entry stands behind. When a jump table does not
  decode, the builder numbers the block's successors in order, and the value
  printed is then sometimes the jump target and not the index. Four functions of
  the default output have the second fault; with FCS `0xb1820` has it as well.
  Correcting only the value makes such a `switch` take a made-up case, so both
  belong in one change to switch recovery.
- Razer `0xef8c` and `0xf001` and TinyPKI `0x22150` are the three known from
  stage 2. aliyun `0x1a510` (sha256) goes from `unsupported` to `diverged`: the
  statements are those of the default output, which `verify` does not run.
- Time: user CPU over the twelve binaries is 1,893 s by default and 2,203 s with FCS
  forced (+16%; +10% in the run before). A forced run lowers a function twice.
- All counts are from before `main` was merged in (89 commits); after it, the
  tests and the verify gate were run again, the twelve binaries were not.
- Counts, not a readability claim. FreshBench: not measured, no M2 corpus frozen
  yet.

## 5. What is deliberately left out

- Irreducible control flow, exception landing pads, unresolved indirect jumps:
  stay declined, so the existing driver keeps them.
- `switch` fallthrough as C fallthrough (P1 uses a goto).
- Any change to selection: a body is taken only under the existing
  `FISSION_FCS` / `FISSION_FCS_TIES` / `FORCE` flags.

## 6. Measurement plan, per stage

1. Unit and integration tests of the stage, each with its negative control.
2. Twelve binaries, three arms (control, tie, forced): output hashes, then
   `verify --tier ground-truth --runs 32` on every function whose output
   differs from the control. Report checked runs next to each verdict.
3. Sample set: go/stop only.
4. Whole M1 corpus, off the shared machine, only for a quality claim (the
   CI change for passing the FCS flags is a separate, outward-facing step).

## 7. Owner decisions needed

1. The order (stage 0 first, then per-edge return, `switch`, loops), or a
   different one.
2. Stage 1: whether duplicating a `Return`'s statements per edge is acceptable
   output (the existing drivers already do it).
3. Stage 2: `switch` fallthrough realized as a goto in P1.
4. Stage 3: loops as `while (1)` with shape recovery left to normalize, rather
   than FCS choosing `while`/`do`/`for` itself.
