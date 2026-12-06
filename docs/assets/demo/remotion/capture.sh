#!/bin/sh
# Runs every command the demo video shows and saves what it printed, so the
# video never shows text a real run did not produce.
#
#   docs/assets/demo/remotion/capture.sh [path/to/fission_cli]
#
# Writes public/captures/<step>.cmd (the command line, exactly as typed in the
# video) and <step>.out (its stdout and stderr, as a terminal would show them),
# plus PROVENANCE.txt (CLI version, git commit, sample hash).
#
# Needs zig (to build the sample, see ../build.sh) and jq. The sample is only
# decompiled and emulated by Fission; it is never executed on the host.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../.." && pwd)
cli=${1:-$repo/target/quick-release/fission_cli}
cli=$(cd "$(dirname "$cli")" && pwd)/$(basename "$cli")
out=$here/public/captures

# Build the sample unless an up-to-date one is already there (lets you build it
# once with zig and capture on a host without zig).
if [ ! -f "$here/../inventory" ] || [ "$here/../inventory.c" -nt "$here/../inventory" ]; then
  "$here/../build.sh"
fi
rm -rf "$out"
mkdir -p "$out"

# Work from an empty directory outside the checkout, as an installed binary
# would (inside the checkout the CLI also reports loading fission.toml).
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$here/../inventory" "$work/"

step() {
  name=$1
  shift
  printf '%s\n' "$*" > "$out/$name.cmd"
  # The CLI finds its bundled resources next to its own executable, so put
  # that directory on PATH rather than linking the binary elsewhere.
  status=0
  (cd "$work" && PATH="$(dirname "$cli"):$PATH" sh -c "$*" > "$out/$name.out" 2>&1) || status=$?
  echo "== $name (exit $status): $*"
  cat "$out/$name.out"
}

addr=$(cd "$work" && "$cli" --contract v1 decomp inventory --name shipping_cost --json \
  | jq -r '.data[0].address')

step 1-list "fission_cli list inventory"
step 2-decomp "fission_cli decomp inventory --name shipping_cost --no-header"
step 3-json "fission_cli --contract v1 decomp inventory --name shipping_cost --json | jq '{ok, contract} + (.data[0] | {name, address, engine_used, mapped_lines: (.line_mappings | length)})'"
step 4-verify "fission_cli verify inventory --addr $addr --tier ground-truth"

# The source of the decompiled function, verbatim from the sample, for the
# side-by-side panel.
sed -n '/^int shipping_cost/,/^}/p' "$here/../inventory.c" > "$out/source-shipping_cost.c"

{
  echo "fission_cli: $("$cli" --version)"
  echo "commit: $(git -C "$repo" rev-parse HEAD)"
  echo "sample: docs/assets/demo/inventory.c built by ../build.sh (zig cc, x86_64-linux-gnu -O1)"
  if command -v sha256sum >/dev/null; then sum=sha256sum; else sum="shasum -a 256"; fi
  echo "sample sha256: $($sum "$here/../inventory" | cut -d' ' -f1)"
  echo "captured: $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(uname -sm)"
} > "$out/PROVENANCE.txt"
cat "$out/PROVENANCE.txt"
