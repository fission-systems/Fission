#!/bin/sh
# Prove an *installed* fission_cli works the way a user runs it, whatever put
# it there: a .deb or .rpm, an AUR package, a container image, Scoop, winget.
#
#   smoke_installed.sh <fission_cli> <fixture-binary> [<share-dir>]
#
# Runs from an unrelated, empty directory with no FISSION_* environment and a
# throwaway HOME, then checks:
#   * `--version` runs (and names FISSION_BUILD_TAG when that is set);
#   * `resources status`: a release since ADR 0022 installs the binary alone,
#     so it resolves no bundle (manifest state "embedded") and the Ghidra data
#     is the embedded copy. A published release from before that (which
#     distribution-smoke installs) ships <share-dir>/fission-resources.json:
#     when that file exists, the bundle at <share-dir> must be the one read,
#     i.e. the channel's own share/fission, not a checkout or a user dir;
#   * the function-start patterns resolve (the embedded copy, unless the
#     bundle predates ADR 0022 and has signatures/);
#   * `decomp --name sel_two` and `decomp --all` produce code, and nothing
#     says "no Ghidra language definitions were loaded".
#
# POSIX sh, grep and sed only: it runs inside minimal Fedora, Arch and Debian
# images that have no Python. smoke_package.sh is the archive-level smoke.

set -eu

cli=$1
fixture=$2
share=${3:-}

fail() {
  echo "smoke_installed: $*" >&2
  exit 1
}

[ -x "$cli" ] || command -v "$cli" >/dev/null 2>&1 || fail "not executable: $cli"
[ -f "$fixture" ] || fail "fixture not found: $fixture"
legacy=0
if [ -n "$share" ] && [ -f "$share/fission-resources.json" ]; then
  legacy=1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/cwd" "$work/home"
cp "$fixture" "$work/cwd/"
name=$(basename "$fixture")

run() {
  (cd "$work/cwd" && env -u FISSION_ROOT -u FISSION_RESOURCE_ROOT \
    -u FISSION_SLEIGH_SPEC_DIR -u FISSION_GHIDRA_DATA_DIR -u FISSION_SLA_DIR \
    -u FISSION_SIGNATURE_PATH -u XDG_DATA_HOME HOME="$work/home" "$cli" "$@")
}

version=$(run --version)
echo "$version"
if [ -n "${FISSION_BUILD_TAG:-}" ]; then
  echo "$version" | grep -q "${FISSION_BUILD_TAG#v}" \
    || fail "--version does not name ${FISSION_BUILD_TAG}"
fi

status=$(run resources status --json)
if [ "$legacy" -eq 0 ]; then
  echo "$status" | grep -q '"state": *"embedded"' || {
    echo "$status" >&2
    fail "a resource bundle was resolved; the installed binary should use its own"
  }
  echo "$status" | grep -q '"path": *"embedded:ghidra-data"' || {
    echo "$status" >&2
    fail "the Ghidra data is not the embedded copy"
  }
  if [ -n "$share" ] && [ -e "$share" ]; then
    fail "$share exists: a release since ADR 0022 installs no resource tree"
  fi
else
  # The path as the binary reports it, with JSON-escaped Windows separators
  # (`\\`) turned into `/` and the `\\?\` prefix Windows' canonicalize adds
  # dropped, compared with the expected directory as given and with its
  # symlinks resolved. SMOKE_SHARE_ALT names one more acceptable directory for
  # a channel that reaches the same files two ways (Scoop's `current` junction
  # and the versioned directory it points at).
  got=$(echo "$status" | sed -n 's/.*"path": *"\([^"]*fission-resources\.json\)".*/\1/p' | sed 's#\\\\#/#g; s#^//?/##')
  native() {
    if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else echo "$1"; fi
  }
  want=$(native "$share/fission-resources.json")
  canon=$(native "$(cd "$share" && pwd -P)/fission-resources.json")
  alt=$want
  if [ -n "${SMOKE_SHARE_ALT:-}" ]; then
    alt=$(native "$SMOKE_SHARE_ALT/fission-resources.json")
  fi
  lower() { echo "$1" | tr '[:upper:]' '[:lower:]'; }
  case "$(lower "$got")" in
    "$(lower "$want")" | "$(lower "$canon")" | "$(lower "$alt")") ;;
    *)
      echo "$status" >&2
      fail "resources resolved to '$got', not $want"
      ;;
  esac
fi
echo "$status" | grep -q '"patterns_present": *true' || {
  echo "$status" >&2
  fail "function-start patterns did not resolve"
}
# An ADR 0022 bundle has no signatures/: the patterns must then be the copy
# compiled into the binary. A published release before it (distribution-smoke
# installs one) still carries them on disk.
if [ ! -d "$share/signatures" ]; then
  echo "$status" | grep -q '"patterns_dir": *"embedded:signatures/patterns"' || {
    echo "$status" >&2
    fail "function-start patterns are not the embedded copy"
  }
fi
if [ "$legacy" -eq 1 ]; then
  echo "$status" | grep -q '"state": *"match"' || {
    echo "$status" >&2
    fail "resource manifest does not match the binary"
  }
fi

one=$(run decomp "$name" --name sel_two 2>"$work/err1")
echo "$one" | grep -q "sel_two" || {
  cat "$work/err1" >&2
  fail "decomp --name sel_two produced no function"
}
all=$(run decomp "$name" --all 2>"$work/err2")
if grep -qi "no Ghidra language definitions" "$work/err1" "$work/err2"; then
  fail "the installed binary did not find its Sleigh specs"
fi
count=$(echo "$all" | grep -c "Function:" || true)
[ "$count" -gt 0 ] || {
  cat "$work/err2" >&2
  fail "decomp --all produced no function"
}
echo "$one" | sed -n '1,12p'
echo "smoke_installed: ok ($count functions from $name via $cli)"
