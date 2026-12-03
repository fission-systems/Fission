---
name: land-prs
description: Land reviewed PRs in fission-systems/Fission or freshbench through the merge queue so that only the reviewed head merges. Use when queueing, when a PR left the queue, after main was merged into a PR branch, or for a batch or stack of PRs.
---

Rule: only the exact reviewed SHA may land. Never rebase or force-push; update a branch by merging `origin/main` into it.

## Queue

1. `scripts/agent/pr_status.sh <repo> <pr>`. The head must equal the reviewed SHA.
2. `gh pr merge <pr> -R <repo> --merge --match-head-commit <sha>`. Add `--auto` only for your own Fission PRs. Any other merge needs the owner's yes for that PR.

## It left the queue

Run `scripts/agent/queue_drop.sh <repo> <pr>` and act on the reason:
- `merge_conflict`: the author merges main in, you verify (below), then queue again.
- `failed_checks`: read the failed run with `gh run view <id> --log-failed`. It is often a semantic conflict with a PR that landed first.
- `queued=false auto=true` in `pr_status.sh` means it is waiting for CI. It was not dropped.

## Verify a main merge into a PR

`scripts/agent/merge_check.sh <prev_main> <prev_head> <new_main> <new_head>`
- `prev_main` is the main commit the branch last merged or branched from, not `git merge-base` with today's main.
- Every `CHANGED` file must be a file that conflicted. Read its `git show --cc` hunks and check that both sides are kept.

## Batches and stacks

- PRs that land together: merge them onto main in a scratch worktree, then build and test the combination. A text-only check missed a compile error once.
- Stacked PR: never merge it into its base branch. After the base lands, `gh pr edit <pr> --base main`, check the diff `--stat` is unchanged, then queue.

## Watch

Use one Monitor per batch that prints only MERGED, CLOSED, CI failure, or "queued=false auto=false". Never poll in chat.
