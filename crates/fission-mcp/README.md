# fission-mcp

A Model Context Protocol server core for tools that are command lines.
`fission_cli mcp` is built on it. The crate speaks the protocol and supervises
child processes; it knows nothing about Fission's commands. Design:
[`docs/proposals/2026-12-04-agent-plugin-and-mcp.md`](../../docs/proposals/2026-12-04-agent-plugin-and-mcp.md);
the user-facing tool table is in [`docs/CLI.md`](../../docs/CLI.md) (`mcp`).

This is a library linked into the one `fission_cli` binary, not a server
binary of its own, so the server and the CLI it runs always come from the same
build.

## What it owns

- **Transport.** Newline-delimited JSON-RPC 2.0 on stdin/stdout, with
  `serde_json` only (no MCP SDK, no async runtime). Methods: `initialize`,
  `ping`, `tools/list`, `tools/call`, `logging/setLevel`, `resources/*`,
  `prompts/*`, `completion/complete`, `tasks/*`, and the `cancelled` and
  `progress` notifications. Protocol revisions: `PROTOCOL_VERSIONS`.
- **The `ToolRunner` trait.** The caller supplies the tool table, the command
  line each `tools/call` becomes, and optionally read-only resources, resource
  templates, prompts and argument completions.
- **Child supervision.** Every tool call is a child process; its JSON envelope
  is the tool's answer (`structuredContent` plus text), so a crash or a stuck
  call ends one child, not the server (`output_with_timeout`).
- **Bounds.** A message is at most `MAX_MESSAGE_BYTES` (configurable through
  `ServerLimits`); at most `MAX_ADMITTED_CALLS` calls are queued or running
  and `MAX_CONCURRENT_CALLS` run at once; a queued call waits at most
  `QUEUE_WAIT`; a child runs at most its timeout and prints at most
  `MAX_CHILD_OUTPUT_BYTES` per stream. A cancelled call's child is stopped
  and gets no reply.

The entry point is `Server` (in `src/server.rs`); `src/protocol.rs` holds the
message handling, `src/model.rs` the tool and resource types, and
`src/process.rs` the child-process plumbing. Its one `unsafe` block
(`killpg` on Unix) carries a `SAFETY` comment.

## Who uses it

`fission-cli` (`src/cli/mcp/`), which implements `ToolRunner` over its own
commands.

## Testing

```bash
cargo nextest run -p fission-mcp
cargo bench --profile quick-release -p fission-mcp --bench throughput
```

The unit tests (`src/tests.rs`) drive the server through its message loop:
protocol negotiation, oversized and malformed messages, timeouts, cancellation,
`outputSchema` and the bounds above. `fission-cli`'s `mcp_cli` integration
test runs the real `fission_cli mcp` end to end.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-mcp --all-targets`, `cargo check` |
| L1 | unit tests in `src/tests.rs`; `fission-cli`'s `mcp_cli` integration test |
| L2 | `benches/throughput.rs`: protocol, session and child-wakeup latency |
| L3 | the message parser reads untrusted input; no fuzz target yet |
| L4 | the MCP bundle built by `scripts/release/build_mcpb.py` lists its tools from `tools/list` at release time |
