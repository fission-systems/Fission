#!/usr/bin/env bash
# Did merging main into a PR branch change the PR's own changes?
#   merge_check.sh <prev_main> <prev_head> <new_main> <new_head>
# prev_main/new_main: the main commit the branch was last merged with (or
# branched from) before and after. Prints the files whose own diff changed
# and the conflict hunks of each merge commit in between. Silence = identical.
set -euo pipefail
pm="$1"; ph="$2"; nm="$3"; nh="$4"
changed=0
for f in $( { git diff --name-only "$pm" "$ph"; git diff --name-only "$nm" "$nh"; } | sort -u ); do
  a=$(git diff "$pm" "$ph" -- "$f" | git patch-id --stable | cut -c1-12)
  b=$(git diff "$nm" "$nh" -- "$f" | git patch-id --stable | cut -c1-12)
  [ "$a" = "$b" ] || { echo "CHANGED $f"; changed=1; }
done
for m in $(git rev-list --merges --first-parent "$ph..$nh"); do
  hunks=$(git show --cc "$m" | grep -c '^@@@' || true)
  echo "merge $(git rev-parse --short "$m"): $hunks conflict hunk(s)"
done
[ "$changed" = 0 ] && echo "own changes identical"
exit 0
