use super::{
    ArgvError, MAX_CONCURRENT_CALLS, MAX_MESSAGE_BYTES, Server, ToolRunner, call_concurrency,
    tool_error,
};
use anyhow::{Context, Result};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, CustomRequest, CustomResult,
    ErrorCode, ErrorData, Implementation, ListToolsResult, PaginatedRequestParams, ProtocolVersion,
    ServerCapabilities, ServerConfig,
};
use rmcp::service::{
    RequestContext, RxJsonRpcMessage, ServerInitializeError, TxJsonRpcMessage, serve_server,
};
use rmcp::transport::Transport;
use rmcp::{RoleServer, ServerHandler};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;

const MAX_ADMITTED_CALLS: usize = 3 * MAX_CONCURRENT_CALLS;
/// How long an admitted call may wait for a free worker.
const DEFAULT_QUEUE_WAIT: Duration = Duration::from_secs(10);
/// How much of an oversized message is kept to find its request id.
const OVERSIZED_PREFIX_BYTES: usize = 8 * 1024;
/// Replies waiting for the writer; past this, reading waits for the client.
const REPLY_QUEUE: usize = 64;

pub(super) struct Handler<R> {
    server: Arc<Server<R>>,
    tools: ListToolsResult,
    slots: Arc<Semaphore>,
    admitted: Arc<Semaphore>,
    queue_wait: Duration,
}

impl<R> Clone for Handler<R> {
    fn clone(&self) -> Self {
        Self {
            server: Arc::clone(&self.server),
            tools: self.tools.clone(),
            slots: Arc::clone(&self.slots),
            admitted: Arc::clone(&self.admitted),
            queue_wait: self.queue_wait,
        }
    }
}

impl<R: ToolRunner> Handler<R> {
    pub(super) fn new(server: Server<R>, workers: usize) -> Result<Self> {
        let tools = serde_json::from_value(json!({"tools": server.runner.tools()}))
            .context("invalid MCP tool definitions")?;
        Ok(Self {
            server: Arc::new(server),
            tools,
            slots: Arc::new(Semaphore::new(workers)),
            admitted: Arc::new(Semaphore::new(MAX_ADMITTED_CALLS)),
            queue_wait: DEFAULT_QUEUE_WAIT,
        })
    }
}

impl<R: ToolRunner + Send + 'static> Server<R> {
    /// Serve the local MCP client on stdin/stdout.
    pub fn serve_stdio(self) -> Result<()> {
        let workers = call_concurrency(std::thread::available_parallelism().map_or(1, |n| n.get()));
        let handler = Handler::new(self, workers)?;
        // Tool calls run on the blocking pool, so the protocol needs one thread.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async move {
            let (input, output) = rmcp::transport::stdio_pipes();
            serve(handler, input, output).await
        })
    }
}

async fn serve<R: ToolRunner + Send + 'static>(
    handler: Handler<R>,
    input: impl AsyncRead + Unpin + Send + 'static,
    output: impl AsyncWrite + Unpin + Send + 'static,
) -> Result<()> {
    let (transport, writer) = LineTransport::new(input, output);
    let served = match serve_server(handler, transport).await {
        Ok(service) => service.waiting().await.map(drop).map_err(Into::into),
        Err(ServerInitializeError::ConnectionClosed(_)) => Ok(()),
        Err(error) => Err(error.into()),
    };
    // The transport, and with it every sender, is gone. The writer drains
    // what is queued (a reply sent before `initialize` included) and ends;
    // returning first would let the runtime drop those replies.
    let _ = writer.await;
    served
}

/// Sets its flag when dropped: a call future that is dropped (its session
/// torn down) stops the blocking worker it started, which an abort of the
/// async task alone cannot do.
struct SetOnDrop(Arc<AtomicBool>);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl<R: ToolRunner + Send + 'static> Handler<R> {
    /// Admit, queue and run one call. `wire_cancelled` completes when the
    /// client cancels; `is_wire_cancelled` is the same fact for the worker.
    async fn run_call(
        &self,
        tool: String,
        argv: Vec<String>,
        wire_cancelled: impl Future<Output = ()>,
        is_wire_cancelled: impl Fn() -> bool + Send + 'static,
    ) -> Result<CallToolResponse, ErrorData> {
        let Ok(admitted) = Arc::clone(&self.admitted).try_acquire_owned() else {
            return response(tool_error("MCP server is busy"));
        };
        let permit = tokio::select! {
            biased;
            () = wire_cancelled => return response(tool_error("tool call cancelled")),
            slot = tokio::time::timeout(self.queue_wait, Arc::clone(&self.slots).acquire_owned()) => {
                match slot {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) => return Err(ErrorData::internal_error("MCP tool workers closed", None)),
                    Err(_) => return response(tool_error(format!(
                        "MCP tool queue wait exceeded {} ms",
                        self.queue_wait.as_millis()
                    ))),
                }
            }
        };
        let server = Arc::clone(&self.server);
        let dropped = Arc::new(AtomicBool::new(false));
        let _stop_worker_on_drop = SetOnDrop(Arc::clone(&dropped));
        tokio::task::spawn_blocking(move || {
            let (_admitted, _permit) = (admitted, permit);
            response(server.run_tool(&tool, argv, || {
                dropped.load(Ordering::Acquire) || is_wire_cancelled()
            }))
        })
        .await
        .map_err(|_| ErrorData::internal_error("MCP tool worker failed", None))?
    }
}

impl<R: ToolRunner + Send + 'static> ServerHandler for Handler<R> {
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(ProtocolVersion::known_up_to(&ProtocolVersion::V_2025_11_25))
    }

    fn get_info(&self) -> ServerConfig {
        let info = &self.server.info;
        let mut capabilities = ServerCapabilities::builder().enable_tools().build();
        if let Some(tools) = &mut capabilities.tools {
            tools.list_changed = Some(false);
        }
        ServerConfig::new(capabilities)
            .with_server_info(Implementation::new(info.name, info.version).with_title(info.title))
            .with_instructions(info.instructions)
            .with_protocol_version(ProtocolVersion::V_2025_11_25)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(self.tools.clone())
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let tool = request.name.into_owned();
        let arguments = request.arguments.unwrap_or_default();
        let argv = match self.server.runner.argv(&tool, &arguments) {
            Ok(argv) => argv,
            Err(ArgvError::UnknownTool(tool)) => {
                return Err(ErrorData::invalid_params(
                    format!("unknown tool: {tool}"),
                    None,
                ));
            }
            Err(ArgvError::InvalidArguments(message)) => return response(tool_error(message)),
        };
        let cancelled = context.ct;
        let worker_token = cancelled.clone();
        self.run_call(tool, argv, cancelled.cancelled_owned(), move || {
            worker_token.is_cancelled()
        })
        .await
    }

    /// rmcp hands a standard method whose params do not parse to this hook
    /// as a custom request. For `tools/call` that is bad params (-32602), not
    /// an unknown method.
    async fn on_custom_request(
        &self,
        request: CustomRequest,
        _context: RequestContext<RoleServer>,
    ) -> Result<CustomResult, ErrorData> {
        if request.method == "tools/call" {
            return Err(ErrorData::invalid_params(
                tools_call_params_problem(request.params.as_ref()),
                None,
            ));
        }
        Err(ErrorData::new(
            ErrorCode::METHOD_NOT_FOUND,
            request.method,
            None,
        ))
    }
}

/// Why `tools/call` params were rejected, in the words of the old server.
fn tools_call_params_problem(params: Option<&Value>) -> &'static str {
    let params = params.and_then(Value::as_object);
    if params
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .is_none()
    {
        return "tools/call needs a tool `name`";
    }
    match params.and_then(|p| p.get("arguments")) {
        None | Some(Value::Null | Value::Object(_)) => "invalid tools/call params",
        Some(_) => "`arguments` must be an object",
    }
}

fn response(value: Value) -> Result<CallToolResponse, ErrorData> {
    serde_json::from_value::<CallToolResult>(value)
        .map(Into::into)
        .map_err(|_| ErrorData::internal_error("invalid MCP tool result", None))
}

/// Newline-delimited JSON-RPC on a byte stream, answering what rmcp's own
/// line transport drops: a line that is not JSON or not UTF-8 gets -32700, a
/// batch or a message of no known shape gets -32600, each with `"id": null`
/// when no id can be read, and an oversized line gets -32600 with the id
/// read from its prefix. Lines are capped at `MAX_MESSAGE_BYTES`.
struct LineTransport<R> {
    input: BufReader<R>,
    line: Vec<u8>,
    /// The kept prefix of a line past the cap, until its newline.
    oversized: Option<Vec<u8>>,
    /// An error reply waiting for room in the writer queue. Kept here, not
    /// in a local, so a cancelled `receive` does not lose it.
    pending: Option<Vec<u8>>,
    replies: Option<mpsc::Sender<Vec<u8>>>,
}

enum Frame {
    Line,
    Oversized(Value),
    Eof,
}

impl<R: AsyncRead + Unpin + Send> LineTransport<R> {
    /// The transport and the writer task that ends once every reply sender
    /// (the transport and its pending sends) is gone.
    fn new(
        input: R,
        mut output: impl AsyncWrite + Unpin + Send + 'static,
    ) -> (Self, JoinHandle<()>) {
        let (replies, mut queued) = mpsc::channel::<Vec<u8>>(REPLY_QUEUE);
        // One writer, so replies never interleave within a line.
        let writer = tokio::spawn(async move {
            while let Some(line) = queued.recv().await {
                if output.write_all(&line).await.is_err() || output.flush().await.is_err() {
                    break;
                }
            }
        });
        let transport = Self {
            input: BufReader::new(input),
            line: Vec::new(),
            oversized: None,
            pending: None,
            replies: Some(replies),
        };
        (transport, writer)
    }

    /// Read up to the next newline without holding more than the cap.
    /// Cancellation-safe: the only await is `fill_buf`, and what it returned
    /// is copied and consumed with no await between.
    async fn next_frame(&mut self) -> io::Result<Frame> {
        loop {
            let available = self.input.fill_buf().await?;
            if available.is_empty() {
                // End of input: a last line without a newline is still a line.
                return Ok(match self.oversized.take() {
                    Some(prefix) => Frame::Oversized(request_id_in_prefix(&prefix)),
                    None if self.line.is_empty() => Frame::Eof,
                    None => Frame::Line,
                });
            }
            let newline = available.iter().position(|&byte| byte == b'\n');
            let take = newline.map_or(available.len(), |at| at + 1);
            if let Some(prefix) = &mut self.oversized {
                let room = OVERSIZED_PREFIX_BYTES.saturating_sub(prefix.len());
                prefix.extend_from_slice(&available[..take.min(room)]);
            } else if self.line.len() + take > MAX_MESSAGE_BYTES {
                let mut prefix = std::mem::take(&mut self.line);
                prefix.truncate(OVERSIZED_PREFIX_BYTES);
                let room = OVERSIZED_PREFIX_BYTES - prefix.len();
                prefix.extend_from_slice(&available[..take.min(room)]);
                self.oversized = Some(prefix);
            } else {
                self.line.extend_from_slice(&available[..take]);
            }
            self.input.consume(take);
            if newline.is_some() {
                return Ok(match self.oversized.take() {
                    Some(prefix) => Frame::Oversized(request_id_in_prefix(&prefix)),
                    None => Frame::Line,
                });
            }
        }
    }
}

impl<R: AsyncRead + Unpin + Send + 'static> Transport<RoleServer> for LineTransport<R> {
    type Error = io::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleServer>,
    ) -> impl Future<Output = Result<(), io::Error>> + Send + 'static {
        let replies = self.replies.clone();
        let line = serde_json::to_vec(&item).map(|mut line| {
            line.push(b'\n');
            line
        });
        async move {
            let replies = replies
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "transport closed"))?;
            replies
                .send(line?)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "MCP output closed"))
        }
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        loop {
            if self.pending.is_some() {
                let permit = self.replies.as_ref()?.reserve().await.ok()?;
                permit.send(self.pending.take().expect("checked above"));
            }
            match self.next_frame().await {
                Ok(Frame::Line) => {}
                Ok(Frame::Oversized(id)) => {
                    self.pending = Some(error_line(
                        id,
                        -32600,
                        &format!("message exceeds {MAX_MESSAGE_BYTES} bytes"),
                    ));
                    continue;
                }
                Ok(Frame::Eof) => return None,
                Err(error) => {
                    eprintln!("fission mcp: cannot read stdin: {error}");
                    return None;
                }
            }
            let incoming = classify(&self.line);
            self.line.clear();
            match incoming {
                Incoming::Message(message) => return Some(*message),
                Incoming::Reply(reply) => self.pending = Some(reply),
                Incoming::Ignore => {}
            }
        }
    }

    async fn close(&mut self) -> Result<(), io::Error> {
        if let (Some(replies), Some(reply)) = (&self.replies, self.pending.take()) {
            let _ = replies.send(reply).await;
        }
        // The writer drains what is queued, then ends with the last sender;
        // `serve` waits for it.
        self.replies = None;
        Ok(())
    }
}

enum Incoming {
    Message(Box<RxJsonRpcMessage<RoleServer>>),
    Reply(Vec<u8>),
    Ignore,
}

fn classify(line: &[u8]) -> Incoming {
    let line = line.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(line);
    if line.trim_ascii().is_empty() {
        return Incoming::Ignore;
    }
    let text = match std::str::from_utf8(line) {
        Ok(text) => text,
        Err(error) => {
            return Incoming::Reply(error_line(
                Value::Null,
                -32700,
                &format!("parse error: {error}"),
            ));
        }
    };
    let value: Value = match serde_json::from_str(text) {
        Ok(value) => value,
        Err(error) => {
            return Incoming::Reply(error_line(
                Value::Null,
                -32700,
                &format!("parse error: {error}"),
            ));
        }
    };
    let Some(object) = value.as_object() else {
        return Incoming::Reply(error_line(
            Value::Null,
            -32600,
            "expected one JSON-RPC message object (batches are not supported)",
        ));
    };
    let id = object.get("id").cloned();
    let is_notification = id.is_none() && object.get("method").is_some_and(Value::is_string);
    match serde_json::from_value::<RxJsonRpcMessage<RoleServer>>(value) {
        Ok(message) => Incoming::Message(Box::new(message)),
        // A notification never gets a reply, even a malformed one.
        Err(_) if is_notification => Incoming::Ignore,
        Err(error) => Incoming::Reply(error_line(
            id.unwrap_or(Value::Null),
            -32600,
            &format!("invalid request: {error}"),
        )),
    }
}

fn error_line(id: Value, code: i64, message: &str) -> Vec<u8> {
    let mut line = serde_json::to_vec(
        &json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}),
    )
    .expect("a JSON value serializes");
    line.push(b'\n');
    line
}

/// The id of a request whose line was cut at `OVERSIZED_PREFIX_BYTES`, or
/// null. The top-level fields are read in order until the cut. An id counts
/// only once a delimiter follows it (a number cut at the end could be longer)
/// and only next to a string `method`; a response field, a repeated field or
/// a syntax error gives null.
fn request_id_in_prefix(prefix: &[u8]) -> Value {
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
        Some(id) if method && (id.is_string() || id.is_i64() || id.is_u64()) => id,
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{ChildCommand, ServerInfo};
    use serde_json::{Map, Value, json};
    use std::path::{Path, PathBuf};
    use std::time::Instant;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    struct TestTools;

    impl ToolRunner for TestTools {
        fn tools(&self) -> Vec<Value> {
            ["slow", "fast", "pid"]
                .map(|name| json!({"name": name, "inputSchema": {"type": "object"}}))
                .into()
        }

        fn argv(
            &self,
            tool: &str,
            arguments: &Map<String, Value>,
        ) -> Result<Vec<String>, ArgvError> {
            let script = match tool {
                "slow" => "sleep 20".to_string(),
                "fast" => r#"printf '{"ok":true}'"#.to_string(),
                // Record the shell's pid, then become a long sleep with it.
                "pid" => format!(
                    "echo $$ > {}; exec sleep 20",
                    arguments["file"].as_str().expect("file")
                ),
                _ => return Err(ArgvError::UnknownTool(tool.into())),
            };
            Ok(vec![script])
        }
    }

    fn handler(workers: usize) -> Handler<TestTools> {
        Handler::new(
            Server {
                info: ServerInfo {
                    name: "test",
                    title: "Test",
                    version: "1",
                    instructions: "Test supervisor.",
                },
                runner: TestTools,
                child: ChildCommand {
                    program: "sh".into(),
                    display_name: "test tool".into(),
                    leading_args: vec!["-c".into()],
                    timeout: Duration::from_secs(30),
                    clear_environment: false,
                },
            },
            workers,
        )
        .unwrap()
    }

    fn scratch_file(name: &str) -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "fission-mcp-{name}-{}-{unique}",
            std::process::id()
        ))
    }

    async fn wait_for_pid(file: &Path) -> libc::pid_t {
        loop {
            if let Ok(text) = std::fs::read_to_string(file)
                && let Ok(pid) = text.trim().parse()
            {
                return pid;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn is_alive(pid: libc::pid_t) -> bool {
        // SAFETY: signal 0 only checks that the process exists.
        unsafe { libc::kill(pid, 0) == 0 }
    }

    fn text(response: &CallToolResponse) -> String {
        let CallToolResponse::Complete(result) = response else {
            panic!("expected a completed call");
        };
        let value = serde_json::to_value(result).unwrap();
        value["content"][0]["text"].as_str().unwrap().to_string()
    }

    /// Run a session over an in-memory pipe: write `input` raw, close it,
    /// and return every reply line.
    async fn session(input: &[u8]) -> Vec<Value> {
        let (client, server) = tokio::io::duplex(1 << 16);
        let (server_in, server_out) = tokio::io::split(server);
        let session = tokio::spawn(serve(handler(1), server_in, server_out));
        let (client_in, mut client_out) = tokio::io::split(client);
        let input = input.to_vec();
        let writer = tokio::spawn(async move {
            client_out.write_all(&input).await.unwrap();
            client_out.shutdown().await.unwrap();
            client_out
        });
        let mut lines = BufReader::new(client_in).lines();
        let mut replies = Vec::new();
        let read_all = async {
            while let Some(line) = lines.next_line().await.unwrap() {
                replies.push(serde_json::from_str(&line).unwrap());
            }
        };
        tokio::time::timeout(Duration::from_secs(5), read_all)
            .await
            .expect("the session ended");
        drop(writer.await.unwrap());
        session.await.unwrap().unwrap();
        replies
    }

    fn by_id(replies: &[Value], id: Value) -> Value {
        let matching: Vec<&Value> = replies.iter().filter(|r| r["id"] == id).collect();
        assert_eq!(matching.len(), 1, "replies for id {id}: {replies:?}");
        matching[0].clone()
    }

    const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
"#;

    #[tokio::test]
    async fn initialize_echoes_a_supported_version_and_offers_the_newest_otherwise() {
        for version in ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"] {
            let line = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"{version}","capabilities":{{}},"clientInfo":{{"name":"t","version":"0"}}}}}}"#
            );
            let replies = session(format!("{line}\n").as_bytes()).await;
            assert_eq!(replies[0]["result"]["protocolVersion"], version);
        }
        let replies = session(
            br#"{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"1999-01-01","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#,
        )
        .await;
        let reply = by_id(&replies, json!("a"));
        assert_eq!(reply["result"]["protocolVersion"], "2025-11-25");
        assert_eq!(reply["result"]["serverInfo"]["name"], "test");
        assert_eq!(reply["result"]["instructions"], "Test supervisor.");
        assert_eq!(
            reply["result"]["capabilities"]["tools"]["listChanged"],
            false
        );
    }

    #[tokio::test]
    async fn protocol_errors_use_the_json_rpc_codes() {
        let input = format!(
            "{INITIALIZE}{}",
            [
                r#"{"jsonrpc":"2.0","id":2,"method":"resources/list"}"#,
                r#"{"jsonrpc":"2.0","id":3,"method":"no/such/method"}"#,
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"rm","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"fast","arguments":[]}}"#,
                r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#,
                r#"{"jsonrpc":"2.0","id":8}"#,
                r#"[{"jsonrpc":"2.0","id":9,"method":"ping"}]"#,
            ]
            .join("\n")
        );
        let replies = session(input.as_bytes()).await;
        assert_eq!(by_id(&replies, json!(2))["error"]["code"], -32601);
        assert_eq!(by_id(&replies, json!(3))["error"]["code"], -32601);
        assert_eq!(by_id(&replies, json!(4))["error"]["code"], -32602);
        let no_name = by_id(&replies, json!(5));
        assert_eq!(no_name["error"]["code"], -32602, "{no_name}");
        assert_eq!(
            no_name["error"]["message"],
            "tools/call needs a tool `name`"
        );
        let arguments = by_id(&replies, json!(6));
        assert_eq!(arguments["error"]["code"], -32602, "{arguments}");
        assert_eq!(
            arguments["error"]["message"],
            "`arguments` must be an object"
        );
        assert_eq!(by_id(&replies, json!(7))["result"], json!({}));
        assert_eq!(by_id(&replies, json!(8))["error"]["code"], -32600);
        // A batch has no id to answer: the reply carries "id": null.
        let batch = by_id(&replies, Value::Null);
        assert_eq!(batch["error"]["code"], -32600, "{batch}");
        assert_eq!(batch.get("id"), Some(&Value::Null));
        assert_eq!(replies.len(), 9, "{replies:?}");
    }

    #[tokio::test]
    async fn a_line_that_is_not_json_gets_a_parse_error_and_the_next_line_is_served() {
        let input = format!(
            "{INITIALIZE}{{not json\n{}\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#
        );
        let replies = session(input.as_bytes()).await;
        let error = by_id(&replies, Value::Null);
        assert_eq!(error["jsonrpc"], "2.0");
        assert_eq!(error["error"]["code"], -32700);
        assert_eq!(by_id(&replies, json!(2))["result"], json!({}));
    }

    #[tokio::test]
    async fn an_invalid_utf8_line_gets_a_parse_error_and_the_next_line_is_served() {
        let mut input = INITIALIZE.as_bytes().to_vec();
        input.extend_from_slice(
            b"{\"jsonrpc\":\"2.0\",\"id\":91,\"method\":\"ping\",\"x\":\"\xff\"}\n",
        );
        // The last line has no newline: it is still served at end of input.
        input.extend_from_slice(br#"{"jsonrpc":"2.0","id":92,"method":"ping"}"#);
        let replies = session(&input).await;
        let error = by_id(&replies, Value::Null);
        assert_eq!(error["error"]["code"], -32700);
        assert_eq!(by_id(&replies, json!(92))["result"], json!({}));
        assert!(replies.iter().all(|reply| reply["id"] != 91));
    }

    #[tokio::test]
    async fn an_oversized_line_is_answered_with_its_id_and_the_next_line_is_served() {
        let padding = "x".repeat(MAX_MESSAGE_BYTES);
        let input = format!(
            "{INITIALIZE}{}\n{}\n",
            json!({"jsonrpc":"2.0","id":2,"method":"ping","params":{"padding": padding}}),
            r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#
        );
        let replies = session(input.as_bytes()).await;
        assert_eq!(by_id(&replies, json!(2))["error"]["code"], -32600);
        assert_eq!(by_id(&replies, json!(3))["result"], json!({}));
    }

    #[test]
    fn an_oversized_prefix_yields_only_a_complete_request_id() {
        let id = |prefix: &str| request_id_in_prefix(prefix.as_bytes());
        assert_eq!(
            id(r#"{"jsonrpc":"2.0","id":7,"method":"ping","params":{"x":"aa"#),
            7
        );
        assert_eq!(id(r#"{"method":"ping","id":"s","params":"#), "s");
        // The number might go on past the cut.
        assert_eq!(id(r#"{"method":"ping","id":12"#), Value::Null);
        assert_eq!(id(r#"{"id":7,"params":{"x":"aa"#), Value::Null);
        assert_eq!(id(r#"{"id":7,"result":{"x":"aa"#), Value::Null);
        assert_eq!(id(r#"{"id":7,,"method":"ping""#), Value::Null);
    }

    /// rmcp answers `ping` before `initialize`. When input ends right after,
    /// `serve` returns and the runtime goes; the reply must already be out.
    #[test]
    fn a_reply_queued_before_input_ends_is_written_before_serve_returns() {
        use tokio::io::AsyncReadExt;
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        };
        let (client, server) = tokio::io::duplex(1 << 16);
        let (server_in, server_out) = tokio::io::split(server);
        let (mut client_in, mut client_out) = tokio::io::split(client);
        runtime().block_on(async {
            client_out
                .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n")
                .await
                .unwrap();
            client_out.shutdown().await.unwrap();
        });
        runtime()
            .block_on(serve(handler(1), server_in, server_out))
            .unwrap();
        // The serving runtime is dropped: only what `serve` wrote is here.
        let mut replies = String::new();
        runtime()
            .block_on(client_in.read_to_string(&mut replies))
            .unwrap();
        let reply: Value = serde_json::from_str(replies.trim()).expect("one reply");
        assert_eq!(reply, json!({"jsonrpc": "2.0", "id": 1, "result": {}}));
    }

    /// The process-group kill in `output_until` is not the only stop: a call
    /// future dropped with its session must stop its worker's child too.
    #[tokio::test]
    async fn dropping_a_running_call_kills_its_child() {
        let handler = handler(1);
        let file = scratch_file("drop");
        let arguments = json!({"file": file.to_str().unwrap()});
        let argv = TestTools
            .argv("pid", arguments.as_object().unwrap())
            .unwrap();
        let call = handler.run_call("pid".into(), argv, std::future::pending(), || false);
        let pid = tokio::select! {
            _ = call => panic!("the call ended on its own"),
            pid = wait_for_pid(&file) => pid,
        };
        let _ = std::fs::remove_file(&file);
        let started = Instant::now();
        while is_alive(pid) {
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "the child of a dropped call is still running"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn a_queued_call_gives_up_after_the_queue_wait() {
        let mut handler = handler(1);
        handler.queue_wait = Duration::from_millis(100);
        let slots = Arc::clone(&handler.slots);
        let argv = |tool| TestTools.argv(tool, &Map::new()).unwrap();
        let slow = handler.run_call("slow".into(), argv("slow"), std::future::pending(), || {
            false
        });
        let queued = async {
            while slots.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
            handler
                .run_call("fast".into(), argv("fast"), std::future::pending(), || {
                    false
                })
                .await
        };
        let started = Instant::now();
        let reply = tokio::select! {
            _ = slow => panic!("the slow call ended"),
            reply = tokio::time::timeout(Duration::from_secs(3), queued) => {
                reply.expect("the queued call waited for the slow one").unwrap()
            }
        };
        assert_eq!(text(&reply), "MCP tool queue wait exceeded 100 ms");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn wire_cancellation_releases_a_slot_and_rejects_excess_calls() {
        let handler = handler(1);
        let admitted = Arc::clone(&handler.admitted);
        let slots = Arc::clone(&handler.slots);
        let (client, server) = tokio::io::duplex(4096);
        let (server_in, server_out) = tokio::io::split(server);
        let session = tokio::spawn(async move {
            serve(handler, server_in, server_out).await.unwrap();
        });

        let (client_in, mut client_out) = tokio::io::split(client);
        let mut lines = BufReader::new(client_in).lines();
        let scenario = async {
            client_out
                .write_all(concat!(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#,
                    "\n",
                    r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                    "\n",
                    r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slow"}}"#,
                    "\n",
                ).as_bytes())
                .await
                .unwrap();

            while slots.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
            for id in 3..=(MAX_ADMITTED_CALLS + 1) {
                let request =
                    json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"slow"}});
                client_out
                    .write_all(format!("{request}\n").as_bytes())
                    .await
                    .unwrap();
            }
            while admitted.available_permits() != 0 {
                tokio::task::yield_now().await;
            }

            client_out.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":30,\"method\":\"tools/call\",\"params\":{\"name\":\"fast\"}}\n").await.unwrap();
            let mut response: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            if response["id"] == 1 {
                response =
                    serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            }
            assert_eq!(response["id"], 30);
            assert_eq!(
                response["result"]["content"][0]["text"],
                "MCP server is busy"
            );

            for id in 2..=(MAX_ADMITTED_CALLS + 1) {
                let notification = json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":id}});
                client_out
                    .write_all(format!("{notification}\n").as_bytes())
                    .await
                    .unwrap();
            }
            while admitted.available_permits() != MAX_ADMITTED_CALLS {
                tokio::task::yield_now().await;
            }
            client_out.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":31,\"method\":\"tools/call\",\"params\":{\"name\":\"fast\"}}\n").await.unwrap();
            loop {
                let response: Value =
                    serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
                if response["id"] == 31 {
                    assert_eq!(response["result"]["content"][0]["text"], r#"{"ok":true}"#);
                    break;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(3), scenario)
            .await
            .unwrap();
        drop(client_out);
        drop(lines);
        session.await.unwrap();
    }
}
