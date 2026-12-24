---
name: measure-honestly
description: Rules for any speed, quality, coverage or correctness claim in Fission/FreshBench, for before/after builds, and for regression tests. Use before reporting a number or adding a test.
---

AGENTS.md: no quality claim without before/after measurement; `verify` before similarity metrics. To keep measurements true:

1. **Separate builds.** Each side gets its own target directory, passed as `--target-dir` (not `CARGO_TARGET_DIR`, which sccache 0.12.0 hashes: `docs/BUILD_PERFORMANCE.md`). Record `sha256sum` of each binary with its commit. Equal hashes mean the comparison is void.
2. **Same inputs.** Use the same input set, flags and environment on both sides. Report the total distance next to the perfect count.
3. **A test must fail.** Break the fix, run the test, and see it fail for the stated reason. Run Python tests where the module imports.
4. **Deterministic bounds.** Bound tests with step counters, not `elapsed() < N`. Wall clocks never decide output: a wall-clock timeout only kills a stuck process, and that is an infrastructure result.
5. **Label numbers.** Each number is MEASURED (command + data) or ESTIMATED (assumptions). "From memory" is not evidence.
6. **Empty means check the input.** An empty result is not a finding until the command is shown to have run on the intended input.
7. **Filtered rates.** A rate from an already-filtered set is not a raw rate.

Shell traps:
- zsh `"$v:x"` is a history modifier; write `"${v}:x"`.
- `git grep -E` has no `\b`; use `-P`.
- Check exit codes before `| tail`.
