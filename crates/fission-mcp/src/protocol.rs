//! JSON-RPC 2.0 and MCP protocol framing, validation, and result envelopes.

use crate::model::{CompletionArgument, CompletionRef, LogLevel, ServerCapabilities};
use crate::{
    DIAGNOSTIC_TAIL_CHARS, MAX_MESSAGE_BYTES, OVERSIZED_PREFIX_BYTES, PROTOCOL_VERSIONS, ServerInfo,
};
use serde_json::{Map, Value, json};
use std::io::{self, BufRead};
use std::process::ExitStatus;

/// What to do with one incoming message.
#[derive(Debug, PartialEq)]
pub enum Action {
    Reply(Value),
    /// A notification or a response: nothing is sent back.
    Silent,
    /// A valid `tools/call`, run off the reading thread.
    Call(ToolCall),
    /// `notifications/cancelled` for the request with this id.
    Cancel(Value),
    /// `resources/list` (optionally paginated).
    ListResources {
        id: Value,
        cursor: Option<String>,
    },
    /// `resources/templates/list` (optionally paginated).
    ListResourceTemplates {
        id: Value,
        cursor: Option<String>,
    },
    /// `resources/read`.
    ReadResource {
        id: Value,
        uri: String,
    },
    /// `prompts/list` (optionally paginated).
    ListPrompts {
        id: Value,
        cursor: Option<String>,
    },
    /// `prompts/get`.
    GetPrompt {
        id: Value,
        name: String,
        arguments: Map<String, Value>,
    },
    /// `completion/complete`.
    Complete {
        id: Value,
        reference: CompletionRef,
        argument: CompletionArgument,
        context: Map<String, Value>,
    },
    /// `logging/setLevel`.
    SetLogLevel {
        id: Value,
        level: LogLevel,
    },
    /// `tasks/list`.
    ListTasks {
        id: Value,
        cursor: Option<String>,
    },
    /// `tasks/get`.
    GetTask {
        id: Value,
        task_id: String,
    },
    /// `tasks/result`.
    TaskResult {
        id: Value,
        task_id: String,
    },
    /// `tasks/cancel`.
    CancelTask {
        id: Value,
        task_id: String,
    },
}

#[derive(Debug, PartialEq)]
pub struct ToolCall {
    pub id: Value,
    pub tool: String,
    pub arguments: Map<String, Value>,
    pub progress_token: Option<Value>,
    /// `Some(ttl)` when the client requested task-augmented execution via `params.task`.
    pub task_ttl: Option<Option<u64>>,
}

pub fn success(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

pub fn failure(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message.into() } })
}

pub(crate) fn notification(method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "method": method, "params": params })
}

pub(crate) fn parse_error(error: impl std::fmt::Display) -> Action {
    Action::Reply(failure(
        Value::Null,
        -32700,
        format!("parse error: {error}"),
    ))
}

/// A tool result the agent reads as a failed call.
pub fn tool_error(text: impl Into<String>) -> Value {
    json!({ "content": [{ "type": "text", "text": text.into() }], "isError": true })
}

pub fn negotiate(requested: Option<&str>) -> &'static str {
    requested
        .and_then(|asked| PROTOCOL_VERSIONS.iter().copied().find(|v| *v == asked))
        .unwrap_or(PROTOCOL_VERSIONS[0])
}

/// JSON-RPC 2.0 / MCP request IDs (and progress tokens) must be non-null strings or integers.
pub(crate) fn is_valid_request_id(id: &Value) -> bool {
    id.is_string() || id.is_i64() || id.is_u64()
}

/// Paginate `items` using an opaque decimal offset cursor.
pub(crate) fn paginate<'a, T>(
    items: &'a [T],
    cursor: Option<&str>,
    page_size: Option<usize>,
) -> Result<(&'a [T], Option<String>), &'static str> {
    let start = match cursor {
        None => 0,
        Some(raw) => {
            let offset: usize = raw.parse().map_err(|_| "invalid cursor")?;
            if offset > items.len() || (offset == items.len() && !items.is_empty()) {
                return Err("invalid cursor");
            }
            offset
        }
    };
    let rest = &items[start..];
    let Some(limit) = page_size else {
        return Ok((rest, None));
    };
    if rest.len() > limit {
        let next = start + limit;
        Ok((&rest[..limit], Some(next.to_string())))
    } else {
        Ok((rest, None))
    }
}

fn optional_cursor(params: Option<&Map<String, Value>>) -> Result<Option<String>, &'static str> {
    match params.and_then(|p| p.get("cursor")) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(cursor)) => Ok(Some(cursor.clone())),
        Some(_) => Err("`cursor` must be a string"),
    }
}

fn parse_task_param(
    params: &Map<String, Value>,
    tasks_enabled: bool,
) -> Result<Option<Option<u64>>, &'static str> {
    match params.get("task") {
        None | Some(Value::Null) => Ok(None),
        Some(_) if !tasks_enabled => Err("task-augmented calls are not enabled"),
        Some(Value::Object(task)) => match task.get("ttl") {
            None | Some(Value::Null) => Ok(Some(None)),
            Some(v) => match v.as_u64() {
                Some(ttl) if ttl >= 1 => Ok(Some(Some(ttl))),
                _ => Err("`task.ttl` must be a positive integer or null"),
            },
        },
        Some(_) => Err("`task` must be an object"),
    }
}

fn parse_completion_ref(params: &Map<String, Value>) -> Result<CompletionRef, &'static str> {
    let Some(ref_obj) = params.get("ref").and_then(Value::as_object) else {
        return Err("completion/complete needs a `ref` object");
    };
    match ref_obj.get("type").and_then(Value::as_str) {
        Some("ref/prompt") => {
            let Some(name) = ref_obj
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                return Err("`ref/prompt` needs a `name`");
            };
            Ok(CompletionRef::Prompt {
                name: name.to_string(),
            })
        }
        Some("ref/resource") => {
            let Some(uri) = ref_obj
                .get("uri")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                return Err("`ref/resource` needs a `uri`");
            };
            Ok(CompletionRef::Resource {
                uri: uri.to_string(),
            })
        }
        _ => Err("`ref.type` must be `ref/prompt` or `ref/resource`"),
    }
}

fn parse_completion_argument(
    params: &Map<String, Value>,
) -> Result<CompletionArgument, &'static str> {
    let Some(arg_obj) = params.get("argument").and_then(Value::as_object) else {
        return Err("completion/complete needs an `argument` object");
    };
    let Some(name) = arg_obj
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Err("`argument.name` is required");
    };
    let Some(value) = arg_obj.get("value").and_then(Value::as_str) else {
        return Err("`argument.value` must be a string");
    };
    Ok(CompletionArgument {
        name: name.to_string(),
        value: value.to_string(),
    })
}

fn required_task_id(params: Option<&Map<String, Value>>) -> Result<String, &'static str> {
    params
        .and_then(|p| p.get("taskId"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or("`taskId` is required")
}

/// The JSON-RPC side of a server: what it says about itself and its tools.
pub struct Protocol {
    pub info: ServerInfo,
    pub tools: Vec<Value>,
}

impl Protocol {
    /// Dispatch one incoming JSON-RPC line using tools-only capabilities and no pagination.
    pub fn dispatch(&self, line: &str) -> Action {
        self.dispatch_with(line, ServerCapabilities::default(), None)
    }

    /// Dispatch one incoming JSON-RPC line with explicit server capabilities and optional pagination.
    pub fn dispatch_with(
        &self,
        line: &str,
        capabilities: ServerCapabilities,
        page_size: Option<usize>,
    ) -> Action {
        let message: Value = match serde_json::from_str(line) {
            Ok(message) => message,
            Err(error) => return parse_error(error),
        };
        let Some(object) = message.as_object() else {
            return Action::Reply(failure(
                Value::Null,
                -32600,
                "expected one JSON-RPC request object (batches are not supported)",
            ));
        };
        let raw_id = object.get("id");
        let Some(method_value) = object.get("method") else {
            // A response to a request this server never sends, or not JSON-RPC.
            let is_response = object.contains_key("result") || object.contains_key("error");
            return match raw_id {
                Some(id) if is_response && is_valid_request_id(id) => Action::Silent,
                Some(id) if is_valid_request_id(id) => {
                    Action::Reply(failure(id.clone(), -32600, "invalid request: no method"))
                }
                _ => Action::Reply(failure(Value::Null, -32600, "invalid request: no method")),
            };
        };

        let reply_id = raw_id
            .filter(|id| is_valid_request_id(id))
            .cloned()
            .unwrap_or(Value::Null);

        if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Action::Reply(failure(
                reply_id,
                -32600,
                "invalid request: `jsonrpc` must be \"2.0\"",
            ));
        }

        let Some(method) = method_value.as_str() else {
            return Action::Reply(failure(
                reply_id,
                -32600,
                "invalid request: `method` must be a string",
            ));
        };

        // Notifications carry no `id` and get no reply. A cancellation names
        // the request it cancels.
        let Some(raw_id) = raw_id else {
            if method == "notifications/cancelled"
                && let Some(request) = object
                    .get("params")
                    .and_then(Value::as_object)
                    .and_then(|params| params.get("requestId"))
                && is_valid_request_id(request)
            {
                return Action::Cancel(request.clone());
            }
            return Action::Silent;
        };

        if !is_valid_request_id(raw_id) {
            return Action::Reply(failure(
                Value::Null,
                -32600,
                "invalid request: `id` must be a string or integer",
            ));
        }
        let id = raw_id.clone();

        let params = match object.get("params") {
            None | Some(Value::Null) => None,
            Some(Value::Object(params)) => Some(params),
            Some(_) => {
                return Action::Reply(failure(id, -32602, "invalid params: expected an object"));
            }
        };

        match method {
            "initialize" => {
                let requested = params
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(Value::as_str);
                let version = negotiate(requested);
                Action::Reply(success(
                    id,
                    json!({
                        "protocolVersion": version,
                        "capabilities": capabilities.to_json(),
                        "serverInfo": {
                            "name": self.info.name,
                            "title": self.info.title,
                            "version": self.info.version,
                        },
                        "instructions": self.info.instructions,
                    }),
                ))
            }
            "ping" => Action::Reply(success(id, json!({}))),
            "tools/list" => {
                let cursor = match optional_cursor(params) {
                    Ok(cursor) => cursor,
                    Err(msg) => return Action::Reply(failure(id, -32602, msg)),
                };
                match paginate(&self.tools, cursor.as_deref(), page_size) {
                    Ok((page, Some(next))) => {
                        Action::Reply(success(id, json!({ "tools": page, "nextCursor": next })))
                    }
                    Ok((page, None)) => Action::Reply(success(id, json!({ "tools": page }))),
                    Err(msg) => Action::Reply(failure(id, -32602, msg)),
                }
            }
            "tools/call" => {
                let Some(params) = params else {
                    return Action::Reply(failure(id, -32602, "tools/call needs a tool `name`"));
                };
                let Some(tool) = params.get("name").and_then(Value::as_str) else {
                    return Action::Reply(failure(id, -32602, "tools/call needs a tool `name`"));
                };
                let arguments = match params.get("arguments") {
                    None | Some(Value::Null) => Map::new(),
                    Some(Value::Object(arguments)) => arguments.clone(),
                    Some(_) => {
                        return Action::Reply(failure(id, -32602, "`arguments` must be an object"));
                    }
                };
                let progress_token = match params.get("_meta") {
                    None | Some(Value::Null) => None,
                    Some(Value::Object(meta)) => match meta.get("progressToken") {
                        None | Some(Value::Null) => None,
                        Some(tok) if is_valid_request_id(tok) => Some(tok.clone()),
                        Some(_) => {
                            return Action::Reply(failure(
                                id,
                                -32602,
                                "`_meta.progressToken` must be a string or integer",
                            ));
                        }
                    },
                    Some(_) => {
                        return Action::Reply(failure(id, -32602, "`_meta` must be an object"));
                    }
                };
                let task_ttl = match parse_task_param(params, capabilities.tasks) {
                    Ok(ttl) => ttl,
                    Err(msg) => return Action::Reply(failure(id, -32602, msg)),
                };
                if !self.tools.iter().any(|t| t["name"] == tool) {
                    return Action::Reply(failure(id, -32602, format!("unknown tool: {tool}")));
                }
                Action::Call(ToolCall {
                    id,
                    tool: tool.to_string(),
                    arguments,
                    progress_token,
                    task_ttl,
                })
            }
            "resources/list" if capabilities.resources => {
                let cursor = match optional_cursor(params) {
                    Ok(cursor) => cursor,
                    Err(msg) => return Action::Reply(failure(id, -32602, msg)),
                };
                Action::ListResources { id, cursor }
            }
            "resources/templates/list" if capabilities.resources => {
                let cursor = match optional_cursor(params) {
                    Ok(cursor) => cursor,
                    Err(msg) => return Action::Reply(failure(id, -32602, msg)),
                };
                Action::ListResourceTemplates { id, cursor }
            }
            "resources/read" if capabilities.resources => {
                let Some(uri) = params
                    .and_then(|p| p.get("uri"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    return Action::Reply(failure(id, -32602, "resources/read needs a `uri`"));
                };
                Action::ReadResource {
                    id,
                    uri: uri.to_string(),
                }
            }
            "prompts/list" if capabilities.prompts => {
                let cursor = match optional_cursor(params) {
                    Ok(cursor) => cursor,
                    Err(msg) => return Action::Reply(failure(id, -32602, msg)),
                };
                Action::ListPrompts { id, cursor }
            }
            "prompts/get" if capabilities.prompts => {
                let Some(params) = params else {
                    return Action::Reply(failure(id, -32602, "prompts/get needs a `name`"));
                };
                let Some(name) = params
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    return Action::Reply(failure(id, -32602, "prompts/get needs a `name`"));
                };
                let arguments = match params.get("arguments") {
                    None | Some(Value::Null) => Map::new(),
                    Some(Value::Object(arguments)) => arguments.clone(),
                    Some(_) => {
                        return Action::Reply(failure(id, -32602, "`arguments` must be an object"));
                    }
                };
                Action::GetPrompt {
                    id,
                    name: name.to_string(),
                    arguments,
                }
            }
            "completion/complete" if capabilities.completions => {
                let Some(params) = params else {
                    return Action::Reply(failure(
                        id,
                        -32602,
                        "completion/complete needs `ref` and `argument`",
                    ));
                };
                let reference = match parse_completion_ref(params) {
                    Ok(reference) => reference,
                    Err(msg) => return Action::Reply(failure(id, -32602, msg)),
                };
                let argument = match parse_completion_argument(params) {
                    Ok(argument) => argument,
                    Err(msg) => return Action::Reply(failure(id, -32602, msg)),
                };
                let context = match params
                    .get("context")
                    .and_then(Value::as_object)
                    .and_then(|ctx| ctx.get("arguments"))
                {
                    None | Some(Value::Null) => Map::new(),
                    Some(Value::Object(args)) => args.clone(),
                    Some(_) => {
                        return Action::Reply(failure(
                            id,
                            -32602,
                            "`context.arguments` must be an object",
                        ));
                    }
                };
                Action::Complete {
                    id,
                    reference,
                    argument,
                    context,
                }
            }
            "logging/setLevel" if capabilities.logging => {
                let Some(level) = params
                    .and_then(|p| p.get("level"))
                    .and_then(Value::as_str)
                    .and_then(LogLevel::parse)
                else {
                    return Action::Reply(failure(
                        id,
                        -32602,
                        "logging/setLevel needs `level` (debug|info|notice|warning|error|critical|alert|emergency)",
                    ));
                };
                Action::SetLogLevel { id, level }
            }
            "tasks/list" if capabilities.tasks => {
                let cursor = match optional_cursor(params) {
                    Ok(cursor) => cursor,
                    Err(msg) => return Action::Reply(failure(id, -32602, msg)),
                };
                Action::ListTasks { id, cursor }
            }
            "tasks/get" if capabilities.tasks => match required_task_id(params) {
                Ok(task_id) => Action::GetTask { id, task_id },
                Err(msg) => Action::Reply(failure(id, -32602, msg)),
            },
            "tasks/result" if capabilities.tasks => match required_task_id(params) {
                Ok(task_id) => Action::TaskResult { id, task_id },
                Err(msg) => Action::Reply(failure(id, -32602, msg)),
            },
            "tasks/cancel" if capabilities.tasks => match required_task_id(params) {
                Ok(task_id) => Action::CancelTask { id, task_id },
                Err(msg) => Action::Reply(failure(id, -32602, msg)),
            },
            other => Action::Reply(failure(id, -32601, format!("method not found: {other}"))),
        }
    }

    /// Read one line and decide what to do with it; `None` at end of input.
    pub fn read_message(
        &self,
        input: &mut impl BufRead,
        line: &mut Vec<u8>,
    ) -> io::Result<Option<Action>> {
        self.read_message_with(
            input,
            line,
            MAX_MESSAGE_BYTES,
            ServerCapabilities::default(),
            None,
        )
    }

    /// Read one line bounded by `max_bytes` using explicit capabilities and pagination.
    pub fn read_message_with(
        &self,
        input: &mut impl BufRead,
        line: &mut Vec<u8>,
        max_bytes: usize,
        capabilities: ServerCapabilities,
        page_size: Option<usize>,
    ) -> io::Result<Option<Action>> {
        line.clear();
        match read_line_bounded(input, line, max_bytes)? {
            Frame::Line => {}
            Frame::Eof => return Ok(None),
            Frame::Oversized(prefix) => {
                return Ok(Some(Action::Reply(failure(
                    request_id_in_prefix(&prefix),
                    -32600,
                    format!("message exceeds {max_bytes} bytes"),
                ))));
            }
        }
        let action = match std::str::from_utf8(line) {
            Ok(line) if line.trim().is_empty() => Action::Silent,
            Ok(line) => self.dispatch_with(line, capabilities, page_size),
            Err(error) => parse_error(error),
        };
        Ok(Some(action))
    }
}

enum Frame {
    Line,
    /// The kept prefix of a line longer than the cap.
    Oversized(Vec<u8>),
    Eof,
}

/// Read up to the next newline into `line` without ever holding more than
/// `cap` bytes. A longer line is consumed to its newline and only its first
/// `OVERSIZED_PREFIX_BYTES` are kept. A last line without a newline counts.
fn read_line_bounded(
    input: &mut impl BufRead,
    line: &mut Vec<u8>,
    cap: usize,
) -> io::Result<Frame> {
    let mut oversized: Option<Vec<u8>> = None;
    loop {
        let available = match input.fill_buf() {
            Ok(available) => available,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if available.is_empty() {
            return Ok(match oversized {
                Some(prefix) => Frame::Oversized(prefix),
                None if line.is_empty() => Frame::Eof,
                None => Frame::Line,
            });
        }
        let newline = available.iter().position(|&byte| byte == b'\n');
        let take = newline.map_or(available.len(), |at| at + 1);
        if let Some(prefix) = &mut oversized {
            let room = OVERSIZED_PREFIX_BYTES.saturating_sub(prefix.len());
            prefix.extend_from_slice(&available[..take.min(room)]);
        } else if line.len() + take > cap {
            let mut prefix = std::mem::take(line);
            prefix.truncate(OVERSIZED_PREFIX_BYTES);
            let room = OVERSIZED_PREFIX_BYTES - prefix.len();
            prefix.extend_from_slice(&available[..take.min(room)]);
            oversized = Some(prefix);
        } else {
            line.extend_from_slice(&available[..take]);
        }
        input.consume(take);
        if newline.is_some() {
            return Ok(match oversized {
                Some(prefix) => Frame::Oversized(prefix),
                None => Frame::Line,
            });
        }
    }
}

/// The id of a request whose line was cut at `OVERSIZED_PREFIX_BYTES`, or
/// null. The top-level fields are read in order until the cut. An id counts
/// only once a delimiter follows it (a number cut at the end could be longer)
/// and only next to a string `method`; a response field, a repeated field or
/// a syntax error gives null.
pub(crate) fn request_id_in_prefix(prefix: &[u8]) -> Value {
    let Some(mut rest) = prefix.trim_ascii_start().strip_prefix(b"{") else {
        return Value::Null;
    };
    let (mut id, mut pending_id, mut method) = (None, None, false);
    loop {
        let key = match next_value(rest) {
            Ok(Some((Value::String(key), after))) => {
                rest = after.trim_ascii_start();
                key
            }
            Ok(None) => break,
            _ => return Value::Null,
        };
        match rest.split_first() {
            None => break,
            Some((b':', after)) => rest = after,
            Some(_) => return Value::Null,
        }
        let value = match next_value(rest) {
            Ok(Some((value, after))) => {
                rest = after.trim_ascii_start();
                value
            }
            Ok(None) => break,
            Err(()) => return Value::Null,
        };
        match key.as_str() {
            "result" | "error" => return Value::Null,
            "id" if id.is_some() || pending_id.is_some() => return Value::Null,
            "id" => pending_id = Some(value),
            "method" if method || !value.is_string() => return Value::Null,
            "method" => method = true,
            _ => {}
        }
        match rest.split_first() {
            None => break,
            Some((b',' | b'}', after)) => {
                id = id.or(pending_id.take());
                if rest[0] == b'}' {
                    break;
                }
                rest = after;
            }
            Some(_) => return Value::Null,
        }
    }
    match id {
        Some(id) if method && is_valid_request_id(&id) => id,
        _ => Value::Null,
    }
}

/// One JSON value at the start of `bytes` and what follows it; `None` when
/// the bytes end inside it.
fn next_value(bytes: &[u8]) -> Result<Option<(Value, &[u8])>, ()> {
    let bytes = bytes.trim_ascii_start();
    let mut values = serde_json::Deserializer::from_slice(bytes).into_iter::<Value>();
    match values.next() {
        Some(Ok(value)) => Ok(Some((value, &bytes[values.byte_offset()..]))),
        None => Ok(None),
        Some(Err(error)) if error.is_eof() => Ok(None),
        Some(Err(_)) => Err(()),
    }
}

/// The last `chars` characters of `text`.
pub(crate) fn tail(text: &str, chars: usize) -> &str {
    match chars.checked_sub(1) {
        None => "",
        Some(skip) => text
            .char_indices()
            .rev()
            .nth(skip)
            .map_or(text, |(at, _)| &text[at..]),
    }
}

fn format_exit_status(status: Option<ExitStatus>) -> String {
    let Some(status) = status else {
        return String::new();
    };
    if let Some(code) = status.code() {
        return format!(" (exit code {code})");
    }
    #[cfg(unix)]
    if let Some(signal) = std::os::unix::process::ExitStatusExt::signal(&status) {
        return format!(" (signal {signal})");
    }
    format!(" ({status})")
}

/// The text an agent gets back for one envelope: the child's stdout, unless
/// `dropped` names per-item fields to remove from `data`. When there is no
/// envelope, the error names the child (`program`) and quotes the end of its
/// stdout and stderr.
pub fn tool_result(program: &str, dropped: &[&str], stdout: &str, stderr: &str) -> Value {
    tool_result_with_limits(
        program,
        dropped,
        None,
        stdout,
        stderr,
        DIAGNOSTIC_TAIL_CHARS,
    )
}

/// Like [`tool_result`], also reporting the child's exit status when it did
/// not print a JSON envelope object.
pub fn tool_result_with_status(
    program: &str,
    dropped: &[&str],
    status: ExitStatus,
    stdout: &str,
    stderr: &str,
) -> Value {
    tool_result_with_limits(
        program,
        dropped,
        Some(status),
        stdout,
        stderr,
        DIAGNOSTIC_TAIL_CHARS,
    )
}

pub(crate) fn tool_result_from_envelope(mut envelope: Value, dropped: &[&str]) -> Value {
    let ok = envelope["ok"] == Value::Bool(true);
    let text = if dropped.is_empty() {
        serde_json::to_string(&envelope).expect("a parsed value serializes")
    } else {
        if let Some(items) = envelope.get_mut("data").and_then(Value::as_array_mut) {
            for item in items.iter_mut().filter_map(Value::as_object_mut) {
                for field in dropped {
                    item.remove(*field);
                }
            }
        }
        serde_json::to_string(&envelope).expect("a parsed value serializes")
    };
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": envelope,
        "isError": !ok,
    })
}

pub(crate) fn tool_result_with_limits(
    program: &str,
    dropped: &[&str],
    status: Option<ExitStatus>,
    stdout: &str,
    stderr: &str,
    tail_chars: usize,
) -> Value {
    let text = stdout.trim();
    let Ok(mut envelope) = serde_json::from_str::<Value>(text)
        .map_err(|_| ())
        .and_then(|v| if v.is_object() { Ok(v) } else { Err(()) })
    else {
        let status_note = format_exit_status(status);
        return tool_error(format!(
            "{program} did not print a JSON envelope{status_note}.\nstdout (end): {}\nstderr (end): {}",
            tail(text, tail_chars),
            tail(stderr.trim(), tail_chars)
        ));
    };
    let ok = envelope["ok"] == Value::Bool(true);
    let text = if dropped.is_empty() {
        text.to_string()
    } else {
        if let Some(items) = envelope.get_mut("data").and_then(Value::as_array_mut) {
            for item in items.iter_mut().filter_map(Value::as_object_mut) {
                for field in dropped {
                    item.remove(*field);
                }
            }
        }
        serde_json::to_string(&envelope).expect("a parsed value serializes")
    };
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": envelope,
        "isError": !ok,
    })
}
