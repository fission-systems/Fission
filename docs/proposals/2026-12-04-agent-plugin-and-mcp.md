# Proposal: a Claude Code plugin and `fission_cli mcp`

- **Status:** implemented in the same PR.
- **Date:** 2026-12-04
- **Surface:** `fission_cli mcp` (new subcommand), `packaging/claude-plugin/`,
  `.claude-plugin/marketplace.json`.
- **Owner crates:** `crates/fission-mcp` (protocol, call queue, child-process
  supervisor; library only) and `crates/fission-cli` (`src/cli/mcp.rs`: the tool
  table, the argv each call becomes, and the wiring). The split is section 3.

## 1. Problem

Fission's product is the `fission_cli` command line and its `--contract v1`
JSON envelope. An agent that already knows Fission is there can drive it:
`fission_cli skill` prints a usage guide compiled into the binary. But nothing
puts Fission where agents look for tools. Claude Code finds tools through
plugins and MCP servers. Codex, Cursor, Gemini CLI and most other clients find
them through MCP servers. Fission has neither, so an agent only learns that
Fission exists if a person tells it.

## 2. What ships

1. **`fission_cli mcp`**: a Model Context Protocol server over stdio (one JSON-RPC
   message per line). It exposes five tools. Each tool runs
   `fission_cli --contract v1 <command> ... --json` as a child process and
   returns that envelope as the tool result (`decompile` drops two telemetry
   fields, §4):

   | Tool | Runs |
   |---|---|
   | `info` | `info <binary> --json` |
   | `list_functions` | `list <binary> --json` |
   | `decompile` | `decomp <binary> (--addr A \| --name N) [--timeout-ms T] --json` |
   | `xrefs` | `xrefs <binary> [--to A] [--function A] --json` (at least one) |
   | `verify` | `verify <binary> --addr A [--tier T] [--runs R] [--seed S] --json` |

   `isError` is true when the envelope's `ok` is not `true`. The `initialize`
   reply carries short `instructions` that point the agent at `fission_cli skill`.
2. **A Claude Code plugin** in `packaging/claude-plugin/`. It bundles the
   `fission-cli` skill and an `.mcp.json` that starts `fission_cli mcp`. The
   repository root gets `.claude-plugin/marketplace.json`, so
   `/plugin marketplace add fission-systems/Fission` lists the plugin.
3. **README and `docs/CLI.md` sections** on installing the plugin in Claude Code,
   adding the MCP server to Codex and other clients, and installing the skill
   alone with `fission_cli skill > .../SKILL.md`.

Out of scope: publishing to any registry or marketplace. The PR description
lists where to submit; the owner submits.

## 3. Decision: a subcommand, not a separate binary or repository

| Option | Install | Version skew | New dependencies |
|---|---|---|---|
| **`fission_cli mcp` (chosen)** | Already installed with the CLI (brew, install.sh, deb/rpm, nix, cargo) | None: the server and the commands it runs are the same binary | Rust MCP SDK and async runtime |
| Separate binary in this repo | A seventh binary in every release archive and package | Possible (two binaries on PATH from different releases) | None |
| Separate repo (Python/TypeScript SDK) | A second install step and a second runtime | Likely | The SDK and its tree |

The original stdio implementation used hand-written JSON-RPC. The rmcp
migration retains the subcommand and the crate boundary while delegating
framing, version negotiation, and request lifecycle to the SDK.

- `crates/fission-mcp` owns the rmcp adapter, bounded admission, child-process
  supervision and result envelopes. A caller supplies a `ToolRunner` with the
  tool table, argv construction, and per-item fields to redact from results.
  The crate depends on no Fission analysis crates.
- `crates/fission-cli/src/cli/mcp.rs` (about 340 lines plus about 230 lines of
  tests): the five tool definitions and `tool_argv` (which must match the CLI's
  flags, and is tested against the real clap tree), `INSTRUCTIONS`,
  `DECOMP_TELEMETRY_FIELDS`, `forwarded_global_args`, and `run_mcp`, which hands
  `current_exe()` to the crate's server.

Two gains. The protocol and supervisor tests run with
`cargo nextest run -p fission-mcp` without building the decompiler. And the
owner boundary leaves room for a later in-process backend that keeps a loaded
binary across calls (each call now reloads the binary): another `ToolRunner`-
style backend in the same crate, with no change to the protocol code.

## 4. Decision: run a child process for each call, not in-process

Each tool call runs the same binary again with `--contract v1`, the way the
contract supervisor already re-runs it.

- **Same output by construction.** An MCP result is the CLI's envelope, so
  there is no second rendering path to drift. The integration test checks that
  the `decompile` tool returns the same `data` as the CLI run directly.
- **One exception: decompile telemetry.** Each `decomp` item carries
  `preview_build_stats` and `preview_hint_stats`: structuring counters that the
  payload schema lists as optional, untyped objects. MEASURED on the README's
  `hello` (`fission_cli --contract v1 decomp hello --name sum_to --json | wc -c`):
  24,095 bytes, of which `preview_build_stats` is about 24,000; the C is about 130.
  An agent pays for every byte in its context and has no use for the counters,
  so `decompile` removes those two fields and nothing else (1,194 bytes). The
  result still matches the payload schema.
- **Isolation.** A crash, an out-of-memory abort or a stuck function in one
  call ends that child process, not the server. The contract already turns a
  crash into `internal_panic` (exit 70).
- **Cost.** One process start and binary load per call: 0.01-0.14 s on the ELFs
  measured in `skills/fission/SKILL.md`. A client that sends calls in parallel
  gets them run in parallel, up to four children at a time
  (`MAX_CONCURRENT_CALLS`); the rest queue while `ping` is still answered.

Global flags given to the server (`fission_cli --resource-root DIR --no-db mcp`)
are forwarded to every child. `--contract` and `--fail-on-partial` are not
forwarded, because the server sets the contract itself. `mcp` is exempt from
contract supervision: its stdout is the JSON-RPC stream, not one envelope.

Argument values are passed as `--flag=value` in one argv word and never through
a shell, so a value that starts with `-` cannot become a flag. A binary path that
starts with `-` gets a `./` prefix. Unknown tool arguments are rejected, so a
misspelled key is reported to the agent instead of silently ignored.

## 5. Decision: the plugin's SKILL.md is a checked copy, not a symlink

A git-sourced Claude Code plugin is copied into the client's plugin cache, and
a symlink to `../../skills/fission/SKILL.md` would point outside the copied
directory. So `packaging/claude-plugin/skills/fission-cli/SKILL.md` is a byte
copy of `fission_cli skill` output, regenerated by
`scripts/release/sync_claude_plugin_skill.sh`. A test fails when the copy differs from
what the binary prints. The canonical text stays in `skills/fission/SKILL.md`,
where `skills`-directory loaders (for example `npx skills add`) already find it.

The plugin sets no `version`, so Claude Code updates it by commit and no release
step has to bump it.

## 6. Tests

- Supervisor (`crates/fission-mcp`): timeout and cancellation, bounded output,
  descendants that inherit output pipes after the direct child exits, a
  grandchild killed with its process group, a child writing more than a pipe
  buffer to stderr, a dropped call stopping its child, and the queue-wait
  deadline. An in-memory rmcp session exercises saturation, protocol
  cancellation, and reuse of the released worker slot.
- Protocol (`crates/fission-mcp`): version negotiation; `-32601` for unknown
  methods; `-32602` for an unknown tool or bad `tools/call` params; `-32700`
  for a non-JSON or invalid-UTF-8 line and `-32600` for a batch, each followed
  by the next line being served; an oversized line answered with its id.
- Unit, tools (`crates/fission-cli/src/cli/mcp.rs`): each tool's accepted keys equal its
  `inputSchema` properties; every argv a tool builds parses in the real clap
  command tree (so a renamed flag fails here); argument errors for missing,
  conflicting, unknown and wrongly typed arguments.
- Integration (`tests/integration/mcp_cli.rs`): starts `fission_cli mcp`, does
  the handshake, lists tools, and calls `decompile`, `list_functions`, `xrefs`
  and `verify` on `crates/fission-dir/testdata/ground_truth_fixture.elf`. The
  `decompile` result must equal a direct `fission_cli --contract v1 decomp` run,
  and its `code` must equal plain `decomp --no-header` text.
- Drift (`tests/integration/skill_cli.rs`): the plugin's SKILL.md equals
  `fission_cli skill`; the plugin and marketplace manifests parse, and their paths
  and server command are consistent.

## 7. Not done, and why

- **Resources and prompts.** Tools cover the use; `instructions` points at the
  guide. They can be added without changing the tools.
- **Progress reporting.** The stdio adapter handles cancellation as
  described below. Tool progress notifications remain future work.
- **Batch JSON-RPC requests.** MCP 2025-06-18 removed them. An array is answered
  with `-32600`.
- **Streamable HTTP transport.** stdio is what local clients use. A network
  listener would be a new attack surface for a tool that reads untrusted
  binaries.

### rmcp stdio migration

The CLI now runs the stdio session through rmcp. The dependency exception
covers rmcp and its Tokio runtime for the MCP crate. The five tool definitions
and their CLI contract envelopes still come from the existing CLI adapter.

The stdio transport caps incoming messages at 1 MiB. Up to 12 tool requests
are admitted, with at most four child processes running at once and a lower
limit on hosts with fewer available cores. Waiting for a worker is capped at
10 seconds. Each child stream is capped at 8 MiB and exceeding it stops the call. The call deadline includes waiting for output pipes to close. MCP
cancellation stops the child, and on Unix both cancellation and timeout
signal its process group. On Windows the current supervisor stops the direct
child. When a child prints no JSON envelope, the tool error quotes the
last 2,000 characters of its stdout and of its stderr, so a crash can be
diagnosed from the client.

rmcp's own line transport drops a line that is not JSON. Fission frames
stdin itself (`LineTransport` in `crates/fission-mcp/src/sdk.rs`) so the
JSON-RPC errors of the hand-written server stay: a line that is not JSON or
not UTF-8 gets `-32700`, a batch or a message of no known shape gets `-32600`
(with `"id": null` when no id can be read), an oversized line gets `-32600`
with the id read from its first 8 KiB, and `tools/call` with no `name` or
non-object `arguments` gets `-32602`. The next line is read in every case.

This entry point is for a trusted local stdio client. A child runs with the
local user's filesystem and network permissions. Process separation helps
contain a crash and supplies a cancellation boundary. Streamable HTTP would
need independent client authentication, a file-access policy, and OS-level
worker confinement before it could serve an untrusted client.

Reference implementations reviewed are [Yarr](https://github.com/dinglebear-ai/yarr#transports)
for separating local stdio from authenticated HTTP, and
[rmcp-server-kit](https://github.com/andrico21/rmcp-server-kit) for request caps,
deadlines, and policy at the transport boundary. The Fission stdio adapter
applies admission and deadlines independently of the analysis logic.

## 8. Smoke test on the README sample

MEASURED, `hello` built as the README says (`zig cc -target x86_64-linux-gnu -O1
-fno-inline`, zig 0.15.2), `quick-release` build:

- A scripted MCP session (`initialize`, `tools/list`, then `decompile`,
  `list_functions`, `xrefs`, `verify`): `decompile` on `sum_to` returned `code`
  byte-equal (after trimming trailing newlines) to `fission_cli decomp hello
  --name sum_to --no-header`, and `data` equal to the direct contract call's
  `data` without the two telemetry fields.
- A real agent: `claude -p --model haiku --strict-mcp-config --mcp-config
  <fission_cli mcp> --allowedTools mcp__fission__decompile` asked to decompile
  `sum_to` and print `data[0].code` printed the same eight lines of C (3 turns,
  USD 0.004).
- `claude plugin validate packaging/claude-plugin` passes. The only warning is
  the missing `version` (deliberate, §5).

The follow-up [isolated HTTP proposal](2026-12-05-isolated-mcp-http.md) documents
the feature-gated Linux mode and its deployment boundary.
