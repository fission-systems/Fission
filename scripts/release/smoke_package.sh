#!/usr/bin/env bash
# Prove a release archive works the way a user runs it: unpacked somewhere
# that is not a source checkout, invoked from an unrelated directory, with no
# FISSION_* environment. The archive is the binary and its paperwork; the
# binary carries its own resources (ADR 0022) and must decompile.
#
#   smoke_package.sh <archive> <fixture-binary>
#
# This is the check the flat v0.2.x layout would have failed: it printed
# "no Ghidra language definitions were loaded" everywhere except inside a
# checkout, and no release step ever ran it from outside one.

set -euo pipefail

archive=$1
fixture=$2
[ -f "$archive" ] || { echo "smoke: archive not found: $archive" >&2; exit 1; }
[ -f "$fixture" ] || { echo "smoke: fixture not found: $fixture" >&2; exit 1; }
archive=$(cd "$(dirname "$archive")" && pwd)/$(basename "$archive")
fixture=$(cd "$(dirname "$fixture")" && pwd)/$(basename "$fixture")

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/unpack" "$work/cwd" "$work/home"

case "$archive" in
  *.zip)
    if command -v 7z >/dev/null 2>&1; then
      7z x -bd -o"$work/unpack" "$archive" >/dev/null
    else
      unzip -q "$archive" -d "$work/unpack"
    fi
    ;;
  *) tar -C "$work/unpack" -xzf "$archive" ;;
esac

root=$(find "$work/unpack" -mindepth 1 -maxdepth 1 -type d | head -1)
cli="$root/bin/fission_cli"
[ -f "$cli.exe" ] && cli="$cli.exe"
[ -x "$cli" ] || { echo "smoke: no bin/fission_cli in $archive" >&2; exit 1; }
# Nothing beside the binary is needed, so nothing beside it ships.
[ ! -e "$root/share" ] || { echo "smoke: the archive still ships share/" >&2; exit 1; }
for f in LICENSE NOTICE README.md THIRD_PARTY.md resources.lock; do
  [ -f "$root/$f" ] || { echo "smoke: $f missing from the archive" >&2; exit 1; }
done
cp "$fixture" "$work/cwd/"

run() {
  (cd "$work/cwd" && env -u FISSION_ROOT -u FISSION_RESOURCE_ROOT \
    -u FISSION_SLEIGH_SPEC_DIR -u FISSION_GHIDRA_DATA_DIR -u FISSION_SLA_DIR \
    -u XDG_DATA_HOME HOME="$work/home" "$cli" "$@")
}

run --version
status=$(run resources status --json)
# A release build (FISSION_BUILD_SHA set, as cd.yml does) must report the
# release it was built from, and resolve no bundle (manifest state embedded).
if [ -n "${FISSION_BUILD_SHA:-}" ]; then
  py=python3
  "$py" -c 'import sys; sys.exit(sys.version_info < (3, 9))' >/dev/null 2>&1 || py=python
  echo "$status" | "$py" "$(dirname "$0")/check_identity.py" status \
    --tag "${FISSION_BUILD_TAG:-}" --sha "$FISSION_BUILD_SHA"
fi
echo "$status" | grep -Eq '"state": *"embedded"' || {
  echo "smoke: a resource bundle was resolved; the archive binary should use its own" >&2
  echo "$status" >&2
  exit 1
}
echo "$status" | grep -Eq '"path": *"embedded:ghidra-data"' || {
  echo "smoke: the Ghidra data is not the embedded copy" >&2
  echo "$status" >&2
  exit 1
}
run resources notices | grep -q '==== embedded:ghidra-data/NOTICE ====' || {
  echo "smoke: resources notices does not carry Ghidra's NOTICE" >&2
  exit 1
}
# Function-start patterns ship inside the binary (ADR 0022), not beside it.
echo "$status" | grep -Eq '"patterns_dir": *"embedded:signatures/patterns"' || {
  echo "smoke: function-start patterns are not the embedded copy" >&2
  echo "$status" >&2
  exit 1
}

run info "$(basename "$fixture")"
run list "$(basename "$fixture")" --json > "$work/functions.json"
addr=$(python - "$work/functions.json" <<'PYCODE'
import json
import sys
from pathlib import Path

functions = json.loads(Path(sys.argv[1]).read_text())
for function in functions:
    if function.get("name") == "sel_two" and not function.get("is_import"):
        print(function["address"])
        break
else:
    raise SystemExit("package smoke fixture is missing sel_two")
PYCODE
)
run raw-pcode "$(basename "$fixture")" --addr "$addr" > "$work/raw-pcode"
test -s "$work/raw-pcode"
run decomp "$(basename "$fixture")" --addr "$addr" --json > "$work/decomp.json"
python "$(dirname "$0")/../../.github/scripts/check_decomp_output.py" < "$work/decomp.json"

out=$(run decomp "$(basename "$fixture")" --all)
printf '%s\n' "$out" | sed -n '1,12p'
echo "$out" | grep -q "Function:" || { echo "smoke: decomp produced no function" >&2; exit 1; }
echo "smoke: ok ($(echo "$out" | grep -c 'Function:') functions from $(basename "$fixture"))"
