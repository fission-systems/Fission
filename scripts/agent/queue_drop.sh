#!/usr/bin/env bash
# Why a PR last left the merge queue, and the latest merge-group run for it.
#   queue_drop.sh <owner/repo> <pr>
set -euo pipefail
repo="$1"; n="$2"; owner="${repo%/*}"; name="${repo#*/}"
gh api graphql -F n="$n" -f o="$owner" -f r="$name" -f query='
query($o:String!,$r:String!,$n:Int!){repository(owner:$o,name:$r){pullRequest(number:$n){
  timelineItems(last:6,itemTypes:[ADDED_TO_MERGE_QUEUE_EVENT,REMOVED_FROM_MERGE_QUEUE_EVENT]){nodes{
    __typename ... on RemovedFromMergeQueueEvent{reason createdAt} ... on AddedToMergeQueueEvent{createdAt}}}}}}' \
  -q '.data.repository.pullRequest.timelineItems.nodes[] | "\(.createdAt) \(.__typename | sub("Event$";"")) \(.reason // "")"'
gh run list -R "$repo" --event merge_group -L 20 --json databaseId,conclusion,headBranch,createdAt \
  -q ".[] | select(.headBranch | test(\"/pr-$n-\")) | \"run \(.databaseId) \(.conclusion) \(.createdAt)\"" | head -3
