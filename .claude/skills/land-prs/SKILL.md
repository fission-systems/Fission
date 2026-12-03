---
name: land-prs
description: Land reviewed pull requests through the merge queue without merging anything other than what was reviewed. Use when queueing approved PRs in fission-systems/Fission or fission-systems/freshbench, when a PR is dropped from the queue, when a PR branch has had main merged into it, or when several PRs must land together (a batch or a stack).
---

# Landing reviewed PRs

Both repositories use a GitHub merge queue. `gh pr merge` queues a PR, or
enables auto-merge until its checks pass. The rule that protects everything
below: **only the exact head that was reviewed may land.**

## Queue

```bash
gh pr merge N -R <owner/repo> --merge --match-head-commit <reviewed-sha>
```

- Always pin `--match-head-commit` to the reviewed SHA. Re-check the head
  (`gh pr view N --json headRefOid`) right before queueing.
- Fission PRs you opened yourself may get pinned auto-merge (`--auto`). Any
  other merge needs the owner's explicit yes for that PR.
- Never rebase or force-push. To update a branch, merge `origin/main` into it
  normally.

## When a PR leaves the queue

Read the reason before doing anything:

```bash
gh api graphql -f query='{repository(owner:"O",name:"R"){pullRequest(number:N){
  timelineItems(last:4,itemTypes:[REMOVED_FROM_MERGE_QUEUE_EVENT]){nodes{
  ... on RemovedFromMergeQueueEvent{reason createdAt}}}}}}'
```

- `merge_conflict`: the author merges `origin/main` in normally, then you verify
  the merge (below) and queue the new head.
- `failed_checks`: read the merge-group run's failed log
  (`gh run list --event merge_group`). A PR can merge cleanly as text and still
  fail to compile against what landed before it (a semantic conflict).
- A watcher that only checks `isInMergeQueue` misreads auto-merge waiting for
  CI as "dropped". Check `autoMergeRequest` too.

## Verifying a merge of main into a PR branch

1. Find the PR's previous state `P` (the head you reviewed) and the main commit
   `M` it merged with before. Compare the PR's own changes before and after:

   ```bash
   git diff M P | git patch-id --stable        # before
   git diff <new-main-parent> <new-head> | git patch-id --stable   # after
   ```

   Equal ids mean the PR's own changes are byte-identical. Exclude only the
   files that had conflicts, then read those hunks.
2. `git show --cc <merge>` shows only the conflict resolutions. Check each one
   keeps both sides.
3. Choose the base carefully. The merge base with main is the wrong base when
   the branch had already merged main before: the diff then includes main's
   own commits.

## Batches and stacks

- **Batch of PRs that all change the same id or file** (for example several
  FreshBench SCORING changes): trial-merge them onto main in each possible
  order and **build and test the combination**, not only `git merge-tree`.
  A textual pre-check missed a compile failure once (#116 → #117).
- **Stacked PRs** (base is another PR's branch): never merge a stacked PR into
  its base branch. After the base PR lands, retarget with
  `gh pr edit N --base main`, confirm the diff is unchanged (`--stat` against
  the landed head), then queue it.

## Watching

Use one Monitor per batch that emits on MERGED, CLOSED, CI failure, or
"no longer queued and no auto-merge". Never poll in chat.
