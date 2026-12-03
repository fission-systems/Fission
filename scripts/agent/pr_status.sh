#!/usr/bin/env bash
# One line per PR: state, head, mergeability, queue/auto-merge, failing checks.
#   pr_status.sh <owner/repo> <pr>...
set -euo pipefail
repo="$1"; shift
owner="${repo%/*}"; name="${repo#*/}"
for n in "$@"; do
  gh api graphql -F n="$n" -f o="$owner" -f r="$name" -f query='
query($o:String!,$r:String!,$n:Int!){repository(owner:$o,name:$r){pullRequest(number:$n){
  number state headRefOid mergeable mergeStateStatus isInMergeQueue
  autoMergeRequest{enabledAt}
  commits(last:1){nodes{commit{statusCheckRollup{state contexts(first:60){nodes{
    ... on CheckRun{name conclusion status} ... on StatusContext{context state}}}}}}}}}}' \
  -q '.data.repository.pullRequest as $p
      | ($p.commits.nodes[0].commit.statusCheckRollup) as $r
      | [($r.contexts.nodes // [])[] | select((.conclusion // .state) == "FAILURE") | (.name // .context)] as $f
      | "#\($p.number) \($p.state) head=\($p.headRefOid[:9]) \($p.mergeable)/\($p.mergeStateStatus) queued=\($p.isInMergeQueue) auto=\($p.autoMergeRequest != null) ci=\($r.state // "none")\(if ($f|length)>0 then " failing=" + ($f|join(",")) else "" end)"'
done
