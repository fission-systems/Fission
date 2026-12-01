#!/usr/bin/env bash
# Restore the newest compact cohort manifest published by a run that owns
# main's mutation-cohort state (Issue #1251).
#
# Only completed runs of mutants.yml on the state branch (default: main) that
# were started by `schedule` or `workflow_dispatch` count. A dispatch from a
# feature branch publishes its own `mutants-cohort-state` artifact under the
# same name; without this filter the next scheduled run on main would restore
# that artifact and plan against a backlog whose head SHAs are not main's.
#
# The branch/event filter is applied twice on purpose: `--branch` narrows the
# listing server-side, and the client-side filter keeps the guarantee even if
# the listing returns rows from other branches or events.
#
# Usage: mutants_restore_state.sh <dest-dir>
# Env:   GITHUB_REPOSITORY (required), GH_TOKEN (for gh),
#        MUTANTS_STATE_BRANCH (default: main)
set -euo pipefail

dest="${1:?usage: mutants_restore_state.sh <dest-dir>}"
repo="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
branch="${MUTANTS_STATE_BRANCH:-main}"

mkdir -p "$dest"

if ! listing="$(gh run list --repo "$repo" --workflow mutants.yml --branch "$branch" \
  --status completed --limit 30 --json databaseId,headBranch,event)"; then
  # An empty restore is indistinguishable from "first run" downstream, so say
  # loudly that the backlog could not be read.
  echo "::warning::could not list prior mutants.yml runs; planning without prior cohort state"
  exit 0
fi

run_ids="$(printf '%s' "$listing" | BRANCH="$branch" python3 -c '
import json, os, sys

branch = os.environ["BRANCH"]
for run in json.load(sys.stdin):
    if run.get("headBranch") == branch and run.get("event") in ("schedule", "workflow_dispatch"):
        print(run["databaseId"])
')"

for run_id in $run_ids; do
  attempt="$dest/.attempt-$run_id"
  rm -rf "$attempt"
  mkdir -p "$attempt"
  if gh run download "$run_id" --repo "$repo" --name mutants-cohort-state --dir "$attempt" 2>/dev/null \
    && [ -f "$attempt/cohort-state.json" ]; then
    mv "$attempt/cohort-state.json" "$dest/cohort-state.json"
    rm -rf "$attempt"
    echo "Restored cohort state from run $run_id (branch $branch)"
    exit 0
  fi
  rm -rf "$attempt"
done
echo "No prior cohort state found on $branch; starting a fresh backlog"
