---
name: measure-honestly
description: Measurement and verification discipline for Fission and FreshBench work. Use before claiming any speed, quality, coverage or correctness result, when writing or reviewing a test that is supposed to catch a regression, and when comparing a before and after build.
---

# Measure honestly

`AGENTS.md` sets the hard rule: no quality claim without a before/after
measurement, and `verify` (semantic equivalence) comes before any similarity
metric. This skill is the practice that keeps those measurements true.

## The binary you measured is the binary you meant

- Give each side of a comparison its own `CARGO_TARGET_DIR` (or its own
  worktree target). In one shared target dir, cargo decides freshness by mtime.
  After two checkouts, the second build can do nothing and reuse the first
  side's binary or `build.rs` output.
- Record `sha256sum` of each binary next to its commit. Identical hashes for
  base and head mean the comparison is void.
- Check `Finished … in` and the commit of what you ran.

## A test must be able to fail

- For every new regression test, revert or break the fix and run the test. It
  must fail, and for the stated reason.
- Run Python tests from a directory where the module imports. An `ImportError`
  counts as a failure too and proves nothing.
- Prefer deterministic bounds (step counters, recursion counts) to wall-clock
  bounds. A `< 2s` assertion fails under load. A 60 s timeout only separates
  "finishes" from "exponential".

## A number says what it is

- Label every figure as measured (with the command and data) or estimated
  (with its assumptions). "From memory" is not evidence.
- An empty result is not a finding. Check that the command actually ran on the
  intended input (path, filter, glob).
- Watch for conditional yields: a rate measured on an already-filtered set is
  not a raw rate.
- Compare on the same input set with the same flags. Report the total distance
  next to the perfect count, never the count alone.

## Wall clocks never decide output

Work budgets (counters) decide what is printed. A wall-clock timeout only stops
a stuck process, and it is reported as an infrastructure timeout. Under load
(a load average of 344 was seen), anything that depends on elapsed time gives
different results.

## Shell traps seen here

- In zsh, `"$var:path"` applies a history modifier (`:c`, `:h`, …). Brace it:
  `"${var}:path"`.
- `git grep -E` has no `\b`. Use `git grep -P` for word boundaries.
- `gh … | tail` hides failures. Check exit codes when results look empty.
