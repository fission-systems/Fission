# Function boundaries from one evidence model

Date: 2026-12-24. Status: approved 2026-12-24. Code read at `f607b25a3`.
Owner: `crates/fission-static/src/analysis/function_discovery/`.

## Why

A function's start and end decide what the decompiler lifts, what the call graph
records, and what per-function type summaries (the next design) are built on.

Measured on the M1 binaries with unwind tables removed (used here as real inputs
only; M1 is retired and no M2 corpus is frozen, so this is not a quality claim):

| | x86-64 | i686 | AArch64 | armv7 |
|---|---|---|---|---|
| Starts found / correct (recall / precision, %) | 70.6 / 61.4 | 78.3 / 64.1 | 80.9 / 87.7 | 76.8 / 94.0 |
| Exact end (%) | 5.2 | 5.2 | 5.3 | 5.3 |

With unwind tables, x86-64, i686 and AArch64 are already at about 100% for starts
and ends. The problem is binaries without them, and armv7.

Causes (measured on samples of 191 and 48 binaries):

- Every discovered start has size 0. Without unwind tables only `.dynsym` gives an end.
- `decomp`, `embed` and projects drop scan-inferred starts, so they see 42-66% of functions.
- x86 false starts are mostly jump-table entries accepted by the data-pointer scan.
- Taking a function's address in code is not a source of starts.
- Rule bugs: a tail jump into a PLT stub rejects the whole function; multi-byte NOP
  padding fails the boundary test; the x86 `0x90`/`0xCC` first-byte filter applies to
  every ISA; the data scan rejects functions that call nothing; called functions of
  fewer than 3 instructions are dropped.

The structural cause: nine sources each accept starts with their own test, nothing
computes an end, and nothing can withdraw an earlier start.

## Goals

1. One component decides every start, its end, and how strong the evidence is.
2. What the file states is never changed.
3. A function has an end when its control flow is fully explained; otherwise the end
   is explicitly unknown.
4. Weak evidence can never cut a stronger function short.
5. `list` uses no more CPU time or peak memory than before on the same inputs.
6. The result does not depend on the thread count.
7. One rule set for all ISAs (ADR 0009). ISA differences come from tables.

## Non-goals

New ISAs or formats. Naming or identifying functions. Guarantees for obfuscated or
hand-written code. Publishing body ranges to consumers. The observed misnaming of
`main` on non-PIE gcc AArch64 (a separate issue).

## Anti-goals

Tuning to one program family (one family is about 70% of M1). Leaving the old and the
new source of the same evidence side by side. Cutting a function short on a guess.

## Approaches

- **A. Fix the existing rules.** Small and safe. In an ablation, x86-64 precision rose
  to about 90% but recall stayed in the 70s, ends stay unknown, and the competing
  scanners remain.
- **B. One flow-based engine with evidence levels (chosen).** A separate capstone model
  estimates about 99.5% recall on x86 and AArch64 and 84.5% on armv7, at 80-90%
  precision. These are estimates of what the evidence can reach, not Fission results.
  A large change; jump-table resolution is the next limit.
- **C. More patterns, a learned classifier, or knowledge-base matching.** Patterns
  already produce many false starts; a classifier adds a dependency and hurts
  determinism; matching only finds functions already known.

## Design

### Evidence levels, strongest first

| Level | Source | In the `decomp` view |
|---|---|---|
| Stated | every entry the loader lists (symbols with or without size, exports, unwind records, PLT stubs, entry point, C++ RTTI, PE exception and load-config tables, COFF symbols) and the runtime `main` | yes |
| Called | direct call target, or the target of a tail call, read from a Stated or Called function | yes |
| Referenced | a code address taken by explained code; a data or `init_array` pointer that is not part of a recognised table | yes |
| Guessed | the first non-filler instruction after an explained region, or a signature pattern | yes when its extent is closed (see below) |

Two rules hold everywhere:

- **Evidence is read only from explained code.** Bytes that no function's flow reaches
  are not a source of calls or references.
- **A reference is never stronger than the function it was read from.** A call found
  inside a Guessed function yields a Guessed start.

### The walk

Each start is walked by direct control flow and resolved table dispatches. The walk
produces the function's body ranges, the literal pools and inline tables it reads, and
its direct callees.

Jumps:

- A jump to an existing start is a tail call.
- An unconditional jump over a start is a tail call, and its target becomes Called,
  unless the code at the target flows back into the middle of the jumping function.
- A jump to a Guessed start, or over one that comes before any other start, leaves the
  extent open: that start may be wrong, so it neither ends nor shortens a function.
- A conditional jump never creates a start.
- Code reached by a jump that is not a tail call is a **fragment** of the jumping
  function (a gcc `.cold` part, for example): part of its body, not of its extent. A
  jump from a fragment back into its function is internal.
- An indirect jump is a **table dispatch** when the resolver
  (`resolve_indirect_branch_dispatches` in `fission-sleigh`) finds its targets, or when
  the target is computed from an indexed load that cannot be bounded. Any other
  indirect jump (a virtual or callback tail call) ends its path like a tail call.

Calls:

- A call to the next instruction (i686 get-PC) is not a call.
- A call to a known non-returning target ends its block. A function with no returning
  path is itself non-returning; this propagates until nothing changes. Unresolved
  indirect flow counts as "may return", as the existing analysis does.
- When a walk reaches a Referenced candidate only by falling through a call and then
  filler, the call did not return: the walk ends at the call.

No walk runs across a Stated or Called start, except into its own fragments. A start
found inside an already walked body makes that walk be redone with it, so extents come
from the final set of starts and do not depend on the order of discovery.

### What rejects a candidate

A candidate below Stated is dropped when it is not in executable memory or lies inside
an instruction of a stronger function. A Referenced or Guessed candidate must also
follow a terminator, filler or a section start; meet the ISA's alignment (and, for an
ARM address value, the Thumb bit); and walk to at least one end with no decode failure.
A Called start whose walk fails to decode is kept with an open extent.

### Ends

The extent is the contiguous run from the start. Filler between two body blocks is
bridged, and on ARM the literal pool that follows is included. Fragments are not.

An extent is **closed** when every path ends in a return, tail call, non-returning call
or trap. It is **open** when a table dispatch is unresolved or an instruction fails to
decode. Only a closed extent publishes `size`; an open one publishes 0, and consumers
behave as they do today.

It is also open when the code right after it is the function's own though no path reads
it: read straight on, up to a return, an indirect jump or the next start that a scan did
not merely infer, it jumps back into the body or calls what only a landing pad calls
(`_Unwind_Resume` and the `__cxa_*catch` runtime). Without unwind tables nothing else
leads to a C++ landing pad, or to what is left after a call that does not return.

The bytes after an open function, up to the next Stated or Called start, may belong to
it. A Referenced candidate there is demoted to Guessed. This is what keeps jump-table
entries from becoming functions when a table is not resolved.

### What the decompiler sees

Stated, Called and Referenced starts are in the `decomp` view. A Guessed start is in it
when its extent is closed and it does not lie in the bytes after an open function
(owner decision, 2026-12-24): such a function cannot cut a stronger one short, and a
wrong one prints as an extra function. Other Guessed starts, demoted ones included,
appear in `list` only.

### Order, conflicts, determinism

Levels are processed strongest first. Within a level, starts are walked in parallel
and results merged in address order, repeating until no new start appears at that
level. At most one function explains a given instruction address: the stronger start
wins; between equals the choice is deterministic and the loser leaves the `decomp`
view. Because later levels only see unexplained bytes, they cannot cut earlier ones.

### Output

- `FunctionInfo.size` is set from closed extents. A size the file states is never
  changed. A size the loader inferred itself (the Mach-O distance to the next start) is
  not stated and may be replaced.
- Loader `origin` strings are never rewritten (`loader/code_mode.rs` reads them).
  Discovered functions get new origin strings. A Guessed start left out of the `decomp`
  view keeps the existing scan-inferred one, so `without_scan_inferred_functions` keeps
  its meaning. `analysis-db` rates any unknown origin as a loader fact today, so
  its rating learns the new strings in the same step.
- `analysis-db` stays the canonical metadata (ADR 0010). No new fact map.
- The persisted discovery payload version is raised.
- Signature patterns stay in `fission-resources`. A knowledge-base pattern or
  identification source (fission-data's FKB, not released) would enter as Guessed
  until its trust level justifies more. No dependency on it now.
- The walk's direct-callee lists are what the later type-summary work reads.

### Speed

The parallel linear sweep may remain as a way to fill the decode cache, but its
instructions are no longer evidence. Each address is decoded at most once per mode.

## Delivery

One pull request per step. Each removes what it replaces.

1. The walk, table dispatches and closed/open extents for the starts already accepted.
   No start changes.
2. Stated and Called through the engine; replaces call-target validation and the
   tail-call scan.
3. Referenced; replaces the data-pointer scan.
4. Guessed; replaces the pattern scan's acceptance and the boundary heuristics.

No step takes functions out of the `decomp` view on the measured binaries. A step that
would ships together with the step that restores them.

## Validation

- Development inputs: the M1 binaries with unwind tables removed, and as built. They
  are real inputs, not a quality claim.
- Truth: symbols and DWARF of the unstripped counterparts, scored by `boundaries` of
  the FreshBench commit CI pins (`31f3358`). Report per architecture and per program
  family (`ComposersDesktop__CDP8` is the dominant one): start recall and precision,
  exact ends, CPU time and peak RSS.
- With unwind tables, start and end scores must not drop.
- Identical output at one thread and at many.
- One in-code synthetic binary per rule (PLT tail jump, NOP padding, ARM first byte,
  jump table, literal pool, non-returning call, get-PC call, cold fragment, indirect
  tail call); each test fails without its rule.
- Every step that changes sizes or starts diffs `decomp` output on binaries without
  unwind tables and reviews the changed functions. `function_at` range lookups and
  generic-name hiding start to see sizes and are checked in step 1.
- PE and Mach-O were not measured. Their Stated sources stay; a step must show that
  their fixtures are unchanged or explain the change.

## Targets

For binaries without unwind tables, on the `decomp` view, after step 4:

- x86-64, i686, AArch64: start recall at least 95%; precision at least 90% outside the
  dominant family and no lower than today anywhere.
- armv7: recall and precision both better than today. No number: about half of its
  missed called functions are not yet explained.
- Exact ends for at least 90% of correct starts. (The 97-99% estimate measured how far
  a walk reaches, not closed extents only.)

A step that misses a target is reported, not tuned to the corpus.

## Left to the builder

Data structures, the parallel batching, how jump tables are recognised, whether the
linear sweep survives, and the split of each step into commits.
