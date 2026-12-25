#!/bin/sh
# Run the macOS live debugger tests: build the test binary, sign a copy with the
# debugger entitlement, and run it against real processes it launches.
# Needs `sudo DevToolsSecurity -enable` once (see sign-debugger.sh).
set -eu
cd "$(dirname "$0")/../.."
out="$(cargo test -p fission-debug-native --test compatibility --no-run 2>&1)"
bin="$(printf '%s\n' "$out" | sed -n 's/.*(\(target[^)]*compatibility-[^)]*\)).*/\1/p' | tail -1)"
[ -n "$bin" ] || { echo "could not find the compatibility test binary" >&2; exit 1; }
signed="$(mktemp -d)/compatibility"
cp "$bin" "$signed"
scripts/macos/sign-debugger.sh "$signed"
# libtest exits 0 on "running 0 tests": a run that selects nothing must fail.
"$signed" --ignored --list "$@" | grep ': test$' >/dev/null || {
    echo "no live debugger test selected" >&2
    exit 1
}
"$signed" --ignored --test-threads=1 "$@"
