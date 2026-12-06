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
| **`fission_cli mcp` (chosen)** | Already installed with the CLI (brew, install.sh, deb/rpm, nix, cargo) | None: the server and the commands it runs are the same binary | None |
| Separate binary in this repo | A seventh binary in every release archive and package | Possible (two binaries on PATH from different releases) | None |
| Separate repo (Python/TypeScript SDK) | A second install step and a second runtime | Likely | The SDK and its tree |

The subcommand wins on every column. The
"build in-house, minimize deps" rule (AGENTS.md core rule 5) rules out an MCP SDK
crate. The MCP subset a tools-only server needs is small: `initialize`,
`notifications/initialized`, `ping`, `tools/list`, `tools/call`, and JSON-RPC
errors for anything else. An SDK would add a dependency tree, usually an async
runtime, to replace about 150 lines.

**Amended: a library crate, linked into the one binary.** The table above
rejects a second *binary*, because two binaries can come from two releases. A
library crate linked into `fission_cli` cannot: there is still one executable,
and the server and the CLI it runs are the same file. So the code is split by
owner, and the product is unchanged:

- `crates/fission-mcp` (library, about 440 lines plus about 320 lines of tests;
  depends on `serde_json`, `anyhow` and, on Unix, `libc`, all already in the
  workspace; no Fission crate): JSON-RPC framing and errors, protocol-version
  negotiation, `dispatch` for the five methods, the call queue
  (`MAX_CONCURRENT_CALLS` workers), the child-process supervisor
  (`output_with_timeout`, `kill_tree`, the default timeout) and the result
  envelope. A caller supplies a `ToolRunner`: the tool table, the argv for one
  call, and the per-item fields a tool's result drops. The crate knows no
  Fission flag.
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

- Unit, protocol (`crates/fission-mcp`): protocol-version negotiation;
  notifications get no reply; unknown methods get `-32601`; invalid UTF-8 gets
  `-32700` and the next line is read; a timed-out child and a grandchild holding
  the pipes are killed; a whole `serve` loop over `sh -c` children answers every
  request.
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
- **Cancellation and progress.** A cancelled call's child runs to completion
  (bounded by `--timeout-ms` for `decompile`). The result is then sent and the
  client discards it.
- **Batch JSON-RPC requests.** MCP 2025-06-18 removed them. An array is answered
  with `-32600`.
- **Streamable HTTP transport.** stdio is what local clients use. A network
  listener would be a new attack surface for a tool that reads untrusted
  binaries.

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
