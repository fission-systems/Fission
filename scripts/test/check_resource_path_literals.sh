#!/usr/bin/env bash
# Fail CI if repo-relative signatures paths leak outside centralized path_config.rs.
#
# Fail-closed: a search that cannot run (no grep, no crates/ directory) is an
# error, never "OK". This used to call `rg ... || true`; CI runners have no
# `rg`, so the guard passed there without searching anything.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

ALLOW_FILE="crates/fission-core/src/core/path_config.rs"

fail=false

# check_absent DESCRIPTION PATTERN: PATTERN (ERE) may match only in ALLOW_FILE.
check_absent() {
  local desc="$1" pattern="$2" files f rc=0
  files="$(grep -rlE --include='*.rs' -e "$pattern" crates)" || rc=$?
  if (( rc > 1 )); then
    echo "check_resource_path_literals: could not search for $desc (status $rc)" >&2
    exit 2
  fi
  while IFS= read -r f; do
    [[ -z "$f" || "$f" == "$ALLOW_FILE" ]] && continue
    echo "check_resource_path_literals: forbidden $desc in $f"
    fail=true
  done <<< "$files"
}

check_absent 'substring utils/signatures' 'utils/signatures'
check_absent 'join("utils").join("signatures")' 'join\("utils"\)\.join\("signatures"\)'

if [[ "$fail" == true ]]; then
  exit 1
fi

echo "resource path literal guard: OK"
