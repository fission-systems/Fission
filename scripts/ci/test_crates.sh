#!/usr/bin/env bash
# Tests for a selected package set, exactly as the "Specific Crates" steps of
# .github/workflows/reusable-run-tests.yml run them. Also called by
# `cargo xtask preflight`, so the local and CI commands cannot drift.
#
#   test_crates.sh nextest   cargo nextest run for the packages
#   test_crates.sh doc       cargo test --doc (nextest does not run doctests)
#
#   CRATES    packages, comma-separated (required)
#   FEATURES  cargo features, may be empty
#   RETRIES   nextest --retries (nextest only)
#   PROFILE   debug or release
#   PARTITION run part K of N; empty runs everything. The job's `nextest` and
#             `doc` commands get the same value.
#             `K/N` builds every package and runs a share of the tests
#             (nextest `--partition count:K/N`). Only part 1 requires tests
#             (`--no-tests=fail`): a small package set can leave a later part
#             empty, which is not a missing suite. Doctests cannot be shared
#             out by count: part 1 runs them all.
#             `packages:K/N` builds and runs a share of the packages
#             (split_packages.py), so each part must have tests. `doc` runs the
#             same share's doctests.
#
# macOS runners use Bash 3.2, where `set -u` rejects direct expansion of an
# empty array. Keep array expansions in the `${array[@]+...}` form.
set -euo pipefail

CRATES="${CRATES:-}"
FEATURES="${FEATURES:-}"
PROFILE="${PROFILE:-debug}"

package_flags=()
IFS=',' read -ra CRATE_ARRAY <<< "$CRATES"
for crate in "${CRATE_ARRAY[@]+"${CRATE_ARRAY[@]}"}"; do
  crate="$(echo "$crate" | tr -d '[:space:]')"
  [ -z "$crate" ] && continue
  package_flags+=(-p "$crate")
done
feature_flags=()
if [ -n "$FEATURES" ]; then
  feature_flags+=(--features "$FEATURES")
fi
profile_flags=()
if [ "$PROFILE" = "release" ]; then
  profile_flags+=(--release)
fi
case "${PARTITION:-}" in
  "" | [1-9]/[1-9] | packages:[1-9]/[1-9]) ;;
  *) echo "PARTITION must be K/N or packages:K/N, got '$PARTITION'" >&2; exit 1 ;;
esac

# Narrow package_flags to this job's share of a split by package.
split_by_package() {
  requested=()
  for flag in "${package_flags[@]}"; do
    [ "$flag" = -p ] || requested+=("$flag")
  done
  # An assignment, not a pipe: a failed split must stop the job.
  part="$(python3 "$(dirname "${BASH_SOURCE[0]}")/split_packages.py" \
    "${PARTITION#packages:}" "${requested[@]}")"
  package_flags=()
  while IFS= read -r crate; do
    package_flags+=(-p "$crate")
  done <<< "$part"
}

case "${1:-}" in
  nextest)
    if [ "${#package_flags[@]}" -eq 0 ]; then
      echo "No crates specified"
      exit 1
    fi
    echo "Testing packages: ${package_flags[*]}"
    partition_flags=(--no-tests=fail)
    case "${PARTITION:-}" in
      packages:*) split_by_package ;;
      ?*)
        partition_flags=(--partition "count:$PARTITION")
        if [ "${PARTITION%%/*}" = 1 ]; then
          partition_flags+=(--no-tests=fail)
        else
          partition_flags+=(--no-tests=warn)
        fi
        ;;
    esac
    if [ -n "${PARTITION:-}" ]; then
      echo "Partition: $PARTITION"
    fi
    cmd=(cargo nextest run \
      "${package_flags[@]}" \
      "${feature_flags[@]+"${feature_flags[@]}"}" \
      --locked \
      "${partition_flags[@]}" \
      --no-fail-fast \
      --retries "${RETRIES:?RETRIES is required}" \
      "${profile_flags[@]+"${profile_flags[@]}"}")
    ;;
  doc)
    if [ "${#package_flags[@]}" -gt 0 ]; then
      case "${PARTITION:-}" in
        packages:*) split_by_package ;;
        [2-9]/*)
          echo "Part 1 of a split by count runs the doctests; this is part $PARTITION."
          exit 0
          ;;
      esac
    fi
    # Doctests exist only in library targets: `cargo test --doc -p X` errors
    # ("no library targets found") for a binary-only package such as xtask.
    # Keep only the requested packages that have a lib or proc-macro target.
    if [ "${#package_flags[@]}" -gt 0 ]; then
      lib_crates="$(cargo metadata --no-deps --format-version 1 --locked |
        python3 -c 'import json, sys
for p in json.load(sys.stdin)["packages"]:
    if any(k in ("lib", "rlib", "dylib", "proc-macro") for t in p["targets"] for k in t["kind"]):
        print(p["name"])')"
      doc_flags=()
      for crate in "${package_flags[@]}"; do
        [ "$crate" = -p ] && continue
        if printf '%s\n' "$lib_crates" | grep -qxF "$crate"; then
          doc_flags+=(-p "$crate")
        else
          echo "Skipping doctests for $crate: no library target" >&2
        fi
      done
      if [ "${#doc_flags[@]}" -eq 0 ]; then
        echo "No library targets among the selected packages; no doctests to run."
        exit 0
      fi
      package_flags=("${doc_flags[@]}")
    fi
    # A doctest that fails must fail the job; `|| true` here meant no
    # doctest could ever fail CI.
    cmd=(cargo test --doc "${package_flags[@]+"${package_flags[@]}"}" \
      "${feature_flags[@]+"${feature_flags[@]}"}" --locked \
      "${profile_flags[@]+"${profile_flags[@]}"}")
    ;;
  *)
    echo "usage: $0 {nextest|doc}" >&2
    exit 2
    ;;
esac
echo "+ ${cmd[*]}" >&2
exec "${cmd[@]}"
