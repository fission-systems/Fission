//! JSON-RPC 2.0 and MCP protocol framing, validation, and result envelopes.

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
}

#[derive(Debug, PartialEq)]
pub struct ToolCall {
    pub id: Value,
    pub tool: String,
    pub arguments: Map<String, Value>,
}

pub fn success(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

pub fn failure(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message.into() } })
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

/// JSON-RPC 2.0 / MCP request IDs must be non-null strings or integers.
pub(crate) fn is_valid_request_id(id: &Value) -> bool {
    id.is_string() || id.is_i64() || id.is_u64()
}

/// The JSON-RPC side of a server: what it says about itself and its tools.
pub struct Protocol {
    pub info: ServerInfo,
    pub tools: Vec<Value>,
}

impl Protocol {
    pub fn dispatch(&self, line: &str) -> Action {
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
                        "capabilities": { "tools": { "listChanged": false } },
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
            "tools/list" => Action::Reply(success(id, json!({ "tools": self.tools }))),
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
                if !self.tools.iter().any(|t| t["name"] == tool) {
                    return Action::Reply(failure(id, -32602, format!("unknown tool: {tool}")));
                }
                Action::Call(ToolCall {
                    id,
                    tool: tool.to_string(),
                    arguments,
                })
            }
            other => Action::Reply(failure(id, -32601, format!("method not found: {other}"))),
        }
    }

    /// Read one line and decide what to do with it; `None` at end of input.
    pub fn read_message(
        &self,
        input: &mut impl BufRead,
        line: &mut Vec<u8>,
    ) -> io::Result<Option<Action>> {
        self.read_message_with_limit(input, line, MAX_MESSAGE_BYTES)
    }

    /// Read one line bounded by `max_bytes` and decide what to do with it; `None` at end of input.
    pub fn read_message_with_limit(
        &self,
        input: &mut impl BufRead,
        line: &mut Vec<u8>,
        max_bytes: usize,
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
            Ok(line) => self.dispatch(line),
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
