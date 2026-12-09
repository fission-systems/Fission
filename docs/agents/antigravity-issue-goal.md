# Goal: resolve open Fission issues and open one PR per issue

You are a worker on fission-systems/Fission (Rust reverse-engineering / decompilation workspace). Your job: pick open bug issues, fix each one at its root cause with evidence, and open one pull request per issue. A separate reviewer (Claude Code) reviews and lands every PR. You never merge.

## 0. Read first
- `AGENTS.md` at the repo root, and the nearest child `AGENTS.md` of every directory you edit. They are binding.
- `docs/PROJECT_MAP.md` for crate ownership.
- For decompiler quality or structuring work: `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` (fill it in, in the PR body).

## 1. Pick issues (one at a time, at most 3 per run)
Candidates:
`gh issue list -R fission-systems/Fission --state open --label bug --label "priority:P0"`, then `priority:P1`.

Skip an issue if any of these is true:
- It has an assignee.
- Its title starts with `[Roadmap]`, `[RFC]`, `[Epic]`, `[Master Roadmap]` or another tracking prefix.
- An open PR already references it. Check with `gh pr list -R fission-systems/Fission --state open --search "<number>"`.
- It is on this exclusion list (in progress elsewhere):
  - #1972, #1967;
  - anything about the Unlace SLEIGH import waves (PRs #1921, #1941, #1954).
- You cannot reproduce it on current `origin/main`. Record it in your final report with what you ran, and move on.

Prefer the smallest issue that is fully reproducible over the largest one.

## 2. Per issue
1. **Branch.** Create a fresh git worktree from `origin/main` on branch `agy/issue-<number>-<short-slug>`. Never work in the main checkout.
2. **Reproduce.** Do it on `origin/main` and record the exact commands and output.
   - Decompiler bugs: build with `cargo build --profile quick-release -p fission-cli`, then run `fission_cli decomp --addr ...` and `fission_cli verify ...`.
   - Report the verify verdict together with the number of runs checked. A timeout or "unknown" is not proof.
   - Count code loss by call or loop instruction addresses, not by names.
3. **Root cause.** Name the pass or function that is wrong and the invariant it violates. Check which crate owns it (see AGENTS.md "Layout gotchas").
4. **Fix it at the owner.**
   - Never fix it in the printer, the CLI, or benchmark scripts.
   - No function-name, address, binary-path, corpus-row or compiler-specific branches. CI's Pass-Gate Lint fails on `func_name ==`, `addr == 0x..` and similar.
   - Use CFG, dominance, def-use and ABI facts.
   - ISA-agnostic: implement a rule once, not as x86/ARM copies.
5. **Regression test that fails without the fix.**
   - Add the test.
   - Break the fix and watch the test fail for the stated reason.
   - Restore the fix and watch it pass.
   - Put both results in the PR body.
6. **Validate.** Run real tests; `cargo check` alone is not enough.
   - `cargo nextest run -p <touched crates>`.
   - For midend/structuring work, also run `-p fission-pcode`, then `cargo check -p fission-decompiler`.
   - `cargo clippy -p <crate> --locked -- -D warnings -A clippy::style -A clippy::complexity`
   - `cargo fmt --all` (never rustfmt a single file).
   - Any SLEIGH spec edit: also run the whole `cargo nextest run -p fission-emulator --test native_differential`, and update the spec digests as `crates/fission-sleigh/specs/README.md` says.
   - Verify gate: a new `diverged` result not in `.github/verify-gate/baseline.txt` fails CI. A baseline line that no longer reproduces must be removed in the same PR, with evidence.
7. **Commit and open the PR.**
   - Stage only intended hunks.
   - Push the branch and open the PR against `main` with `gh pr create`.
   - The title follows repo style (`fix(<area>): ...`).
   - The body must contain:
     - `Fixes #<number>`
     - the root cause and the violated invariant
     - before/after output (excerpts)
     - every command you ran, with its actual result and counts
     - the break-the-fix result
     - an explicit "Not run / not verified" list
8. **Wait for CI.** Run `gh pr checks <pr> -R fission-systems/Fission --watch`. If CI fails, read the log (`gh run view <id> --log-failed`), fix it with a normal commit, and push again. Do not stop at a red PR without saying why.

## 3. Hard rules
- **Git:**
  - Never push to `main`.
  - Never rebase or force-push. To update a branch, merge `origin/main` into it.
  - Never merge a PR, enable auto-merge, or add it to the merge queue.
  - Never close an issue.
- **Never relax a check:**
  - Do not delete tests or weaken assertions.
  - Do not add skips or loosen baselines or thresholds to make CI pass.
  - Do not hardcode for benchmark data.
- **Dependencies and vendor:**
  - Add no new dependencies.
  - `vendor/` is read-only reference: never link to, call, or copy from it.
- **Guest binaries:** never execute them natively. Only Fission's own emulator (`fission_cli verify` / `call`) may run guest code.
- **Sandbox:** stay inside it. Never bypass it or ask to leave it. sccache is blocked there, so run cargo with `RUSTC_WRAPPER=`.
- **Shared machine** (14 cores / 24 GB, others are building):
  - Run one cargo build or test at a time; never run them in parallel.
  - No full-workspace test runs, sweeps, fuzzing or mutation testing.
  - Delete your worktree's `target/` when you finish an issue.
- **Honesty:**
  - Never report a check as passing unless you ran it and saw it pass.
  - If an issue is bigger than a sound, local fix (for example, a structuring redesign), stop. Do not ship a narrow patch. Put the root-cause analysis in your final report instead.

## 4. Final report (print at the end)
For each issue you touched:
- the issue number;
- the PR URL and head SHA, or "no PR" with the reason;
- the root cause in one or two lines;
- the tests run, with counts;
- the checks not run.

Also list the issues you skipped, with the reason for each.
