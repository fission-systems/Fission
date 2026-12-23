# Free PR review

Legacy issue mining, scheduling, issue-triggered drafting and reporting are
manual-only. Existing issues and drafts are untouched. The paid Claude PR bot
is unchanged.

The new workflow runs ten scheduled attempts per UTC day, at most one eligible
PR per attempt, with owner-only manual dispatch from main. It selects the oldest
open, non-draft, same-repository owner PR targeting main whose current head has
not received a free advisory review.

It reviews complete Rust and Markdown patches only (20 files, 600 changed lines,
40 KB maximum). Mixed unsupported paths, renames, binary files, incomplete
patches and deletions-only diffs are skipped. The OpenCode process has a fresh
home, no GitHub credentials in its environment and all tools denied. Only the
explicitly allow-listed free models are used; provider failure stops the attempt.

A separate job validates structured findings, added-line anchors, current
head/base and duplicate marker before posting a COMMENT review. It never
approves, requests changes, modifies code, creates issues or merges. Findings
are unverified, not a CI gate. A new head is eligible again. Moved base or
head during a run causes the result to be discarded.

Manual run: Actions > Free PR review > main, optionally enter a PR number.
The workflow activates after merge.
