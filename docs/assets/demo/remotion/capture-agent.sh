#!/bin/sh
# Records the agent demo: one real Claude Code session (`claude -p`) that
# cracks ../crackme with Fission's MCP server (`fission_cli mcp`), then runs
# the binary with the key it found. The video only replays what this session
# did; nothing in it is typed by hand.
#
#   docs/assets/demo/remotion/capture-agent.sh [path/to/fission_cli]
#
# Writes public/agent/:
#   session.jsonl   the conversation from the `--output-format stream-json`
#                   stream: the model, tool list and MCP status of the init
#                   event, every assistant message (text and tool calls), every
#                   tool result, and the final turn count, duration and cost.
#                   Texts, tool inputs and results are copied unchanged; the
#                   stream's account and machine metadata (rate limits, local
#                   paths, session ids, thinking signatures) is left out.
#   prompt.txt      the prompt, exactly as sent
#   PROVENANCE.txt  Claude Code version, model, CLI version, commit, sample hash
#
# Needs: claude (signed in), docker and jq. The agent gets the five fission MCP
# tools plus a Bash tool that may only run `run-linux` and `python3`; it sees
# no source, only the binary. `run-linux` (written below) runs a Linux x86-64
# binary from the current directory in a throwaway ubuntu:24.04 linux/amd64
# container, so the key is checked by the real program, not by Fission.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../.." && pwd)
cli=${1:-$repo/target/quick-release/fission_cli}
cli=$(cd "$(dirname "$cli")" && pwd)/$(basename "$cli")
model=${FISSION_DEMO_MODEL:-claude-sonnet-5-5}
out=$here/public/agent

# The crackme is committed so the addresses in the video reproduce; build it
# only when it is missing.
if [ ! -f "$here/../crackme" ]; then
  "$here/../build.sh"
fi
rm -rf "$out"
mkdir -p "$out"

# The agent works in an empty directory that holds only the binary. The MCP
# config lives outside it, so nothing else is there to find.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/work"
cp "$here/../crackme" "$tmp/work/"
mkdir "$tmp/bin"
cat > "$tmp/bin/run-linux" <<'EOF'
#!/bin/sh
# Runs a Linux x86-64 program from the current directory in a throwaway
# container: run-linux ./program [args...]
exec docker run --rm --platform linux/amd64 -v "$PWD":/w:ro -w /w ubuntu:24.04 "$@"
EOF
chmod +x "$tmp/bin/run-linux"
jq -n --arg cli "$cli" '{mcpServers: {fission: {command: $cli, args: ["mcp"]}}}' > "$tmp/mcp.json"

cat > "$out/prompt.txt" <<'EOF'
./crackme is an x86-64 Linux binary that asks for a key. Use the fission tools to find the key from the code, not by guessing. Then prove it with: run-linux ./crackme <key>
EOF

# --setting-sources "" and --strict-mcp-config keep this machine's settings,
# plugins and other MCP servers out of the session; --tools Bash leaves no
# file tools, so the binary can be read only through fission.
(cd "$tmp/work" && PATH="$tmp/bin:$PATH" claude -p "$(cat "$out/prompt.txt")" \
  --model "$model" \
  --setting-sources "" \
  --strict-mcp-config --mcp-config "$tmp/mcp.json" \
  --tools Bash \
  --allowedTools 'mcp__fission__*' 'Bash(run-linux:*)' 'Bash(python3:*)' \
  --no-session-persistence \
  --output-format stream-json --verbose < /dev/null) > "$tmp/stream.jsonl"

jq -c '
  if .type == "system" and .subtype == "init" then
    {type: "init", model, tools, mcp_servers: [.mcp_servers[] | {name, status}]}
  elif .type == "assistant" then
    {type: "assistant", content: [.message.content[]
      | select(.type == "text" or .type == "tool_use")
      | if .type == "text" then {type, text} else {type, id, name, input} end]}
    | select(.content | length > 0)
  elif .type == "user" then
    {type: "user", content: [.message.content[]? | select(.type == "tool_result")
      | {type, tool_use_id, is_error, content}]}
    | select(.content | length > 0)
  elif .type == "result" then
    {type: "result", subtype, is_error, num_turns, duration_ms, total_cost_usd, result}
  else empty end' "$tmp/stream.jsonl" > "$out/session.jsonl"

jq -r 'select(.type == "result") | "result: \(.subtype), \(.num_turns) turns, \(.duration_ms) ms, USD \(.total_cost_usd)"' "$out/session.jsonl"

{
  echo "claude: $(claude --version)"
  echo "model: $(jq -r 'select(.type == "init") | .model' "$out/session.jsonl")"
  echo "fission_cli: $("$cli" --version)"
  echo "commit: $(git -C "$repo" rev-parse HEAD)"
  echo "sample: docs/assets/demo/crackme.c built by ../build.sh (zig cc $(zig version 2>/dev/null || echo '?'), x86_64-linux-gnu -O1)"
  if command -v sha256sum >/dev/null; then sum=sha256sum; else sum="shasum -a 256"; fi
  echo "sample sha256: $($sum "$here/../crackme" | cut -d' ' -f1)"
  echo "captured: $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(uname -sm)"
} > "$out/PROVENANCE.txt"
cat "$out/PROVENANCE.txt"
