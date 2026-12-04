#!/usr/bin/env bash
# The release binary runs alone (ADR 0022). Copied into an empty directory,
# with a fresh HOME / XDG tree, no FISSION_* variables, no utils/ and no
# resource bundle, it must report every required resource present and
# decompile the fixtures below exactly as the same binary does when run from
# the checkout.
#
#   scripts/release/smoke_single_binary.sh <fission_cli> [--negative-control]
#
# --negative-control removes one embedded resource from the copy (the x86
# opinion file: its table key is renamed, so every lookup misses it) and
# requires this gate to FAIL on it. It exits 0 only when the damaged binary is
# caught, so CI runs both halves and requires both to pass.
#
# Run from anywhere; fixtures are read from the checkout this script is in.
set -euo pipefail

CLI_SRC="${1:?usage: $0 <fission_cli> [--negative-control]}"
MODE="${2:-}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CLI_SRC="$(cd "$(dirname "${CLI_SRC}")" && pwd)/$(basename "${CLI_SRC}")"
test -x "${CLI_SRC}" || { echo "single-binary: not an executable: ${CLI_SRC}" >&2; exit 2; }

# x86-64 ELF, x86-64 PE, x86 PE, an AArch64 executable and an AArch64
# shared object. Small enough that both runs of all five take a few minutes.
FIXTURES=(
  crates/fission-dir/testdata/metamorphic_x64_o2.elf
  crates/fission-emulator/testdata/x64_mingw_control_flow.exe
  crates/fission-emulator/testdata/x86_mingw_control_flow.exe
  crates/fission-dir/testdata/metamorphic_aarch64_o2.elf
  crates/fission-sleigh/testdata/a64_csel_select.so
)

WORK="$(mktemp -d "${TMPDIR:-/tmp}/fission-single-binary.XXXXXX")"
trap 'rm -rf "${WORK}"' EXIT
mkdir -p "${WORK}/bin" "${WORK}/home" "${WORK}/repo-home" "${WORK}/run" "${WORK}/tmp" "${WORK}/out"
LONE="${WORK}/bin/fission_cli"
cp "${CLI_SRC}" "${LONE}"
chmod +x "${LONE}"

if [ "${MODE}" = "--negative-control" ]; then
  python3 - "${LONE}" <<'PY'
import sys
path = sys.argv[1]
key = b"ghidra-data/Ghidra/Processors/x86/data/languages/x86.opinion"
data = open(path, "rb").read()
count = data.count(key)
if count == 0:
    sys.exit(f"negative control: {key!r} is not in the binary")
open(path, "wb").write(data.replace(key, key[:-1] + b"X"))
print(f"negative control: removed the embedded x86.opinion ({count} occurrence(s))")
PY
  if [ "$(uname -s)" = "Darwin" ]; then
    # Editing the binary voids its ad-hoc signature; arm64 macOS kills it.
    codesign --force --sign - "${LONE}" >/dev/null
  fi
elif [ -n "${MODE}" ]; then
  echo "single-binary: unknown option ${MODE}" >&2
  exit 2
fi

# Nothing from the caller's environment reaches the lone run: no FISSION_*
# override, no cache, no installed bundle, no working-directory tree.
lone() {
  (cd "${WORK}/run" && env -i \
    PATH=/usr/bin:/bin \
    HOME="${WORK}/home" \
    XDG_CACHE_HOME="${WORK}/home/.cache" \
    XDG_DATA_HOME="${WORK}/home/.local/share" \
    XDG_CONFIG_HOME="${WORK}/home/.config" \
    TMPDIR="${WORK}/tmp" \
    "${LONE}" "$@")
}

# The reference: the unmodified binary, run from the checkout with the
# caller's environment, but its own fresh HOME so that optional per-user
# resources (an installed FID bundle, as CI's setup step installs) and caches
# apply to neither run.
in_repo() {
  (cd "${REPO}" && env \
    HOME="${WORK}/repo-home" \
    XDG_CACHE_HOME="${WORK}/repo-home/.cache" \
    XDG_DATA_HOME="${WORK}/repo-home/.local/share" \
    XDG_CONFIG_HOME="${WORK}/repo-home/.config" \
    "${CLI_SRC}" "$@")
}

note() { echo "single-binary: $*" >&2; }
fail=0

if lone resources status --json >"${WORK}/out/status.json" 2>"${WORK}/out/status.err"; then
  python3 - "${WORK}/out/status.json" <<'PY' || fail=1
import json, sys
snap = json.load(open(sys.argv[1]))
required = snap["required_resources"]
missing = [r for r in required if not r["present"]]
for r in required:
    print(f"single-binary: {r['name']} -> {r['path']} (present={r['present']})", file=sys.stderr)
if missing or not required:
    sys.exit("single-binary: required resources missing")
PY
else
  note "resources status failed in an empty directory:"
  cat "${WORK}/out/status.json" "${WORK}/out/status.err" >&2
  fail=1
fi

for rel in "${FIXTURES[@]}"; do
  fixture="${REPO}/${rel}"
  name="$(basename "${rel}")"
  out="${WORK}/out/${name}"
  if ! test -s "${fixture}"; then
    note "fixture missing: ${rel}"
    fail=1
    continue
  fi
  if ! in_repo decomp "${fixture}" --all >"${out}.repo.c" 2>"${out}.repo.err"; then
    note "${name}: the in-repo reference run failed:"
    tail -20 "${out}.repo.err" >&2
    fail=1
    continue
  fi
  if ! lone decomp "${fixture}" --all >"${out}.lone.c" 2>"${out}.lone.err"; then
    note "${name}: the lone binary failed:"
    tail -20 "${out}.lone.err" >&2
    fail=1
    continue
  fi
  if ! grep -q 'Function:' "${out}.repo.c"; then
    note "${name}: the reference output has no functions"
    fail=1
  elif cmp -s "${out}.repo.c" "${out}.lone.c"; then
    note "${name}: identical ($(grep -c 'Function:' "${out}.lone.c") functions, $(wc -l <"${out}.lone.c" | tr -d ' ') lines)"
  else
    note "${name}: the lone binary's output differs from the in-repo run:"
    diff -u "${out}.repo.c" "${out}.lone.c" | head -40 >&2 || true
    fail=1
  fi
done

if [ "${MODE}" = "--negative-control" ]; then
  if [ "${fail}" -ne 0 ]; then
    note "negative control: the gate caught the missing embedded resource"
    exit 0
  fi
  note "negative control: a binary missing an embedded resource PASSED the gate"
  exit 1
fi
if [ "${fail}" -ne 0 ]; then
  note "FAILED: fission_cli does not run on its own"
  exit 1
fi
note "passed: fission_cli runs on its own"
