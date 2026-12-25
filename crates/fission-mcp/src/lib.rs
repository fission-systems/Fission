//! A Model Context Protocol server core for tools that are command lines.
//!
//! `fission_cli mcp` is built on this crate. The crate speaks the protocol and
//! supervises child processes; it knows nothing about Fission's commands. The
//! caller supplies a [`ToolRunner`]: the tool table `tools/list` returns, the
//! command line each `tools/call` becomes, and optionally read-only MCP
//! resources, resource templates, prompt templates, and argument completions.
//! Every tool call runs as a child process (`fission_cli` runs its own
//! executable) and returns the JSON envelope the child prints, so a tool
//! answers what the command answers and a crash or a stuck call ends one child,
//! not the server.
//! Design: `docs/proposals/2026-12-04-agent-plugin-and-mcp.md`.
//!
//! The transport is newline-delimited JSON-RPC 2.0 on stdin/stdout using
//! `serde_json` only (no MCP SDK, no async runtime). Supported methods include
//! `initialize`, `ping`, `tools/list`, `tools/call`, `logging/setLevel`,
//! `resources/list`, `resources/templates/list`, `resources/read`,
//! `prompts/list`, `prompts/get`, `completion/complete`, `tasks/list`,
//! `tasks/get`, `tasks/result`, `tasks/cancel`, `notifications/cancelled`, and
//! `notifications/progress` (when `_meta.progressToken` is supplied).
//!
//! Every resource a client can drive is bounded: a message is at most
//! `MAX_MESSAGE_BYTES` (configurable via [`ServerLimits`]), at most
//! `MAX_ADMITTED_CALLS` calls are queued or running, a queued call waits at
//! most `QUEUE_WAIT` for a worker, a child runs at most its timeout (counted
//! until its output pipes close) and prints at most `MAX_CHILD_OUTPUT_BYTES`
//! on each stream. A cancelled call's child is stopped and the call gets no
//! reply.
//!
//! This is a library linked into the one `fission_cli` binary, not a server
//! binary of its own: the server and the CLI it runs always come from the same
//! build.

// Feature unification only (ADR 0042).
use fission_workspace_hack as _;

mod model;
mod process;
mod protocol;
mod server;

use serde_json::{Map, Value};
use std::ffi::OsString;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

pub use model::{
    CompletionArgument, CompletionRef, CompletionResult, LogLevel, MAX_COMPLETION_VALUES, Prompt,
    PromptArgument, PromptError, PromptMessage, PromptResult, PromptRole, Resource,
    ResourceContents, ResourceError, ResourceTemplate, ServerCapabilities, TaskInfo, TaskStatus,
};
pub use process::output_with_timeout;
pub use protocol::{
    Action, Protocol, ToolCall, failure, negotiate, success, tool_error, tool_result,
    tool_result_with_status,
};
pub use server::Server;

/// Upper bound on tool workers even on machines with many cores.
pub const MAX_CONCURRENT_CALLS: usize = 4;

/// Wall-clock limit for a tool child unless the caller sets another.
pub const DEFAULT_CALL_TIMEOUT_SECS: u64 = 120;
pub(crate) const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Largest incoming message by default. A longer line is answered `-32600` and skipped.
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
/// How much of an oversized line is kept to find its request id.
pub(crate) const OVERSIZED_PREFIX_BYTES: usize = 8 * 1024;
/// Calls queued or running at once by default; past this a call is answered "busy".
pub const MAX_ADMITTED_CALLS: usize = 3 * MAX_CONCURRENT_CALLS;
/// How long an admitted call may wait for a free worker by default.
pub const QUEUE_WAIT: Duration = Duration::from_secs(10);
/// Largest stdout or stderr a child may print by default; more stops the call.
pub const MAX_CHILD_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
/// How much of a child's stdout and stderr an error quotes, in characters.
pub const DIAGNOSTIC_TAIL_CHARS: usize = 2000;

/// Protocol revisions this server speaks, newest first. A client asking for
/// one of them gets it; any other request is answered with the newest, as the
/// specification says, and the client decides whether to go on.
pub const PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// How many calls run at once on a machine with `available` cores.
pub fn call_concurrency(available: usize) -> usize {
    available.clamp(1, MAX_CONCURRENT_CALLS)
}

/// Resource bounds enforced by [`Server::serve_with_limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerLimits {
    pub workers: usize,
    pub max_admitted: usize,
    pub queue_wait: Duration,
    pub max_message_bytes: usize,
    pub max_child_output_bytes: usize,
    pub diagnostic_tail_chars: usize,
    /// Optional page size for `tools/list`, `resources/list`, `resources/templates/list`,
    /// `prompts/list`, and `tasks/list`. `None` returns all items in one response.
    pub page_size: Option<usize>,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            workers: call_concurrency(thread::available_parallelism().map_or(1, |n| n.get())),
            max_admitted: MAX_ADMITTED_CALLS,
            queue_wait: QUEUE_WAIT,
            max_message_bytes: MAX_MESSAGE_BYTES,
            max_child_output_bytes: MAX_CHILD_OUTPUT_BYTES,
            diagnostic_tail_chars: DIAGNOSTIC_TAIL_CHARS,
            page_size: None,
        }
    }
}

impl ServerLimits {
    pub(crate) fn normalized(self) -> Self {
        let workers = self.workers.max(1);
        Self {
            workers,
            max_admitted: self.max_admitted.max(workers),
            queue_wait: self.queue_wait,
            max_message_bytes: self.max_message_bytes.max(OVERSIZED_PREFIX_BYTES),
            max_child_output_bytes: self.max_child_output_bytes.max(1024),
            diagnostic_tail_chars: self.diagnostic_tail_chars,
            page_size: self.page_size.map(|n| n.max(1)),
        }
    }
}

/// What `initialize` reports about the server.
#[derive(Debug, Clone)]
pub struct ServerInfo {
    pub name: &'static str,
    pub title: &'static str,
    pub version: &'static str,
    /// Shown to the agent at connection time.
    pub instructions: &'static str,
}

/// Why a tool call could not be turned into a command line.
#[derive(Debug, PartialEq, Eq)]
pub enum ArgvError {
    /// No such tool: a protocol error (JSON-RPC `-32602`).
    UnknownTool(String),
    /// The tool exists but the arguments are wrong: reported to the agent as a
    /// tool error, so it can correct the call.
    InvalidArguments(String),
}

/// The tools (and optional resources, templates, prompts, and completions) a
/// server offers and the command line each tool call becomes.
pub trait ToolRunner: Sync {
    /// The tools, as `tools/list` returns them. Each has a string `name`.
    fn tools(&self) -> Vec<Value>;

    /// The command line for one call, after [`ChildCommand::leading_args`].
    fn argv(&self, tool: &str, arguments: &Map<String, Value>) -> Result<Vec<String>, ArgvError>;

    /// Optional per-call wall-clock timeout overriding [`ChildCommand::timeout`].
    fn call_timeout(&self, _tool: &str, _arguments: &Map<String, Value>) -> Option<Duration> {
        None
    }

    /// Fields removed from every object in the envelope's `data` array before
    /// the result reaches the agent. A tool that drops none (the default) gets
    /// the child's stdout byte for byte. `arguments` are the call's, so a tool
    /// can keep a field the caller asked for.
    fn dropped_item_fields(
        &self,
        _tool: &str,
        _arguments: &Map<String, Value>,
    ) -> &'static [&'static str] {
        &[]
    }

    /// Environment variables the server process may hold that no tool child
    /// may inherit (each is removed from the child's environment). None by
    /// default.
    fn removed_env_vars(&self) -> &'static [&'static str] {
        &[]
    }

    /// Customize a spawned child command before execution, returning an
    /// optional opaque state string passed to [`Self::wrap_child_output`].
    fn prepare_child(&self, _tool: &str, _command: &mut std::process::Command) -> Option<String> {
        None
    }

    /// Optionally turn a completed child process's raw stdout/stderr and exit
    /// status into a JSON envelope object (for servers that supervise the
    /// child's contract envelope directly without an extra wrapper process).
    /// Returning `None` parses the child's stdout as the envelope.
    fn wrap_child_output(
        &self,
        _argv: &[String],
        _state: Option<&str>,
        _status: Option<std::process::ExitStatus>,
        _stdout: &str,
        _stderr: &str,
        _elapsed: Duration,
    ) -> Option<Value> {
        None
    }

    /// Read-only MCP resources offered via `resources/list` and `resources/read`.
    fn resources(&self) -> Vec<Resource> {
        Vec::new()
    }

    /// Parameterized MCP resource templates offered via `resources/templates/list`.
    fn resource_templates(&self) -> Vec<ResourceTemplate> {
        Vec::new()
    }

    /// Read one MCP resource or resource template URI.
    fn read_resource(&self, uri: &str) -> Result<Vec<ResourceContents>, ResourceError> {
        Err(ResourceError::NotFound(uri.to_string()))
    }

    /// Reusable MCP prompt templates offered via `prompts/list` and `prompts/get`.
    fn prompts(&self) -> Vec<Prompt> {
        Vec::new()
    }

    /// Render one MCP prompt template with caller-supplied string arguments.
    fn get_prompt(
        &self,
        name: &str,
        _arguments: &Map<String, Value>,
    ) -> Result<PromptResult, PromptError> {
        Err(PromptError::UnknownPrompt(name.to_string()))
    }

    /// Autocomplete prompt arguments or resource template parameters (`completion/complete`).
    fn complete(
        &self,
        _reference: &CompletionRef,
        _argument: &CompletionArgument,
        _context: &Map<String, Value>,
    ) -> CompletionResult {
        CompletionResult::default()
    }
}

/// The process every tool call runs.
#[derive(Debug, Clone)]
pub struct ChildCommand {
    pub program: PathBuf,
    /// How messages to the agent name the program.
    pub display_name: String,
    /// Arguments before each call's own command line.
    pub leading_args: Vec<OsString>,
    pub timeout: Duration,
}

#[cfg(test)]
mod tests;
