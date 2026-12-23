#!/bin/sh
# Regenerate the Claude Code plugin's skill from `fission_cli skill`.
#
# The plugin under packaging/claude-plugin/ is copied whole into a client's
# plugin cache, so its SKILL.md cannot be a symlink to crates/fission-cli/SKILL.md.
# It is a byte copy of what the binary prints, and the `skill_cli` integration
# test fails when the two differ. Run this after editing
# crates/fission-cli/SKILL.md:
#
#   cargo build --profile quick-release -p fission-cli
#   scripts/release/sync_claude_plugin_skill.sh target/quick-release/fission_cli
set -eu

cli=${1:-target/release/fission_cli}
root=$(cd "$(dirname "$0")/../.." && pwd)
out="$root/packaging/claude-plugin/skills/fission-cli/SKILL.md"

if [ ! -x "$cli" ]; then
    echo "error: $cli is not an executable fission_cli; pass the path to one" >&2
    exit 2
fi
mkdir -p "$(dirname "$out")"
"$cli" skill > "$out.tmp"
mv "$out.tmp" "$out"
echo "wrote $out"
