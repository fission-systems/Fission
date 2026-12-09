Orchestrate fixing open bug issues in fission-systems/Fission. You (Opus) coordinate, review and land. Sonnet workers implement. One issue → one worker → one branch → one PR.

SETUP
- Follow AGENTS.md, the child AGENTS.md files, and the skills land-prs and measure-honestly.
- Cloud session: work on fresh branches from origin/main. Docs live in the repo; untracked local files are not there.

PICK
- Open `bug` issues in order P0, then P1, then P2.
- Skip:
  - issues with an assignee or referenced by an open PR;
  - Roadmap, RFC and Epic tracking issues;
  - #1972 (PR #2043) and #1967;
  - the Unlace waves: PRs #1921, #1941, #1954.
- Never bundle two issues in one PR. If two issues share a root cause, fix it once and use `Part of #N` for any issue not fully closed.

WORKERS
- Agent tool with model sonnet, isolation worktree, run in background.
- At most 3 workers at once; watch the VM memory and disk.
- Give each worker its own scratchpad/issue-N/.

The worker must:
1. Read the issue and every comment. Reproduce on origin/main with the issue's own toolchain; never substitute one silently. Never run guest binaries natively; only `fission_cli verify` / `call` run guest code, in the emulator.
2. Name the owning pass and the violated invariant. Fix it there, not in the printer, CLI or scripts. No name, address, binary or compiler branches. ISA-agnostic. No new dependencies.
3. Add a regression test that fails without the fix: break the fix, watch it fail, restore it.
4. Run:
   - `cargo nextest` on the touched crates, plus `-p fission-pcode` for midend work;
   - clippy with the AGENTS.md flags plus `--tests`;
   - `cargo fmt --all`;
   - `scripts/ci/verify_gate.py`. A stale baseline line is removed with evidence; a new divergence is a failure.
   - `fission_cli verify` before and after, with run counts. A timeout or Unknown is not proof.
   - For a SLEIGH edit: the full `native_differential` and the digests.
5. Branch `fix/N-slug` from origin/main. Commit normally: no rebase, no force-push.
6. Open the PR:
   - `Fixes #N` only if every acceptance item is met, else `Part of #N`.
   - Body: the root cause, before/after output, commands with actual results, the break-the-fix result, and a "Not verified" list.
   - Decompiler quality work also fills in docs/templates/DECOMPILER_CHANGE_PROPOSAL.md.
7. Delete target/ and report the PR number and head SHA.
8. If a sound fix needs a redesign, post the analysis on the issue and stop. Never ship a narrow or metric-fitting patch.

REVIEW
- Spawn a pr-reviewer with model opus at the pinned head. Give it the code, not the worker's conclusions.
- Reviewers may run targeted cargo tests; CI is the main evidence.
- They check: effects preserved, fix at the owner, a general invariant, the test not vacuous, verify-gate handling, no leftover debug output, an honest PR body.
- On NEEDS CHANGES, send the findings back to the same worker with SendMessage, then re-review the new head.
- Never relax a check, delete a test, or loosen a baseline.

LAND
- Only after an opus READY on that exact head with CI green:
  `gh pr merge <PR> --merge --auto --match-head-commit <full sha from gh>`
- Run one background watcher per batch that reports only MERGED, CLOSED, ci=FAILURE, or "queued=false auto=false".
- If a PR drops out, run queue_drop.sh. After merging main into a branch, run merge_check.sh, then re-review before requeueing.
- Never push to main, tag a release, or close a partly fixed issue. For a `Part of` PR, comment on the issue with what remains.

RULES
- Priorities: correctness, then reliability, then measured performance.
- No unverified success.
- Ask the user before sweeps, settings changes, or posting to external repos. Never work around a permission denial.
- Reply in Korean.

REPORT
- Keep a table: issue | PR | head | verdict | state | cause | not verified.
- Stop when no eligible P0/P1 bug is left, or when the user stops you. List the issues you skipped and why.
