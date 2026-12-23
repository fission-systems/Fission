# CI runner contention: design

Date: 2026-12-22. Approved by the owner in conversation the same day.

## Why

The time from push to merge is set by two things: waiting for one of the
organization's 60 concurrent runners, and the Linux core tests. MEASURED from
the last 1,000 workflow runs (2026-12-20 06:41 to 2026-12-22 00:19 UTC, 6,532
finished jobs, Actions API):

- Fast Gate with Rust tests: median 19.9 min on pull requests (n=102, p90 26.9),
  17.4 min in the merge queue (n=35, p90 24.3).
- 719 of 4,045 Fast Gate jobs that `CI Summary` requires waited over 60 s for a
  runner. A median of 58 jobs were running while they waited.
- While they waited, CodeQL (not a required check) held 22% of the runners and
  dispatched FreshBench sweeps 17%. One full dispatch starts up to 56 shards.
- Core test jobs that select `fission-cli` with 4 to 7 packages run unsplit and
  spend 396 to 458 s (medians, n=10) running tests after 238 to 300 s compiling.
  Splitting starts at 8 packages, a rule from 25 jobs of 2026-12-01/02.

## Goal and non-goals

Goal: a pull request waits less for its required checks. Non-goals: dropping or
skipping any required check, changing release evidence, changing the nightly
sweep.

## Approaches

| Approach | Trade-off | Decision |
|---|---|---|
| Take optional work off the runners that required jobs wait for, and split the unsplit CLI suites | Rust CodeQL findings appear after the merge; one more job for small CLI changes; a lone dispatched sweep is slower | Chosen |
| Skip the main push's repeat of the merge queue's checks (30 of 30 pushes had the same SHA) | 5% of runner time, but the push run is the release's L0 evidence and saves main's caches | Rejected |
| Split every core suite three ways | Repeats about 7 min of compilation per job, which adds to the waiting | Rejected |

## Changes

1. `codeql.yml`: pull requests analyse `actions` only. Main pushes, the weekly
   run and dispatches analyse `rust` and `actions`.
2. `select_affected_crates.py`: two test partitions whenever `fission-cli` is
   selected, else one.
3. `freshbench-sweep.yml`: a dispatched sweep runs at most 24 shards at a time.
   The nightly still starts all of them together.

## Expected effect (ESTIMATED, to be checked after the merge)

About 7% less runner time from CodeQL; about 12 to 9 min for a small CLI
change's core tests; a lone dispatched sweep about 16 to 25 min.

## Limits

- The 24-shard cap is per run. Sweeps dispatched on several branches add up.
- No core job with fewer than 4 packages including `fission-cli` was in the
  sample, so the split's benefit there is assumed from the same CLI suites.
- Test-profile changes (debug info, opt-level) need their own before/after
  measurement and are a separate pull request.
