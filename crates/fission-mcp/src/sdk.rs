use super::{
    ArgvError, MAX_CONCURRENT_CALLS, MAX_MESSAGE_BYTES, Server, ToolRunner, call_concurrency,
    tool_error,
};
use anyhow::{Context, Result};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ErrorData, Implementation,
    ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities, ServerConfig,
};
use rmcp::service::{RequestContext, ServerInitializeError, serve_server};
use rmcp::transport::async_rw::AsyncRwTransport;
use rmcp::{RoleServer, ServerHandler};
use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

const MAX_ADMITTED_CALLS: usize = 3 * MAX_CONCURRENT_CALLS;
const MAX_QUEUE_WAIT: Duration = Duration::from_secs(10);

pub(super) struct Handler<R> {
    server: Arc<Server<R>>,
    tools: ListToolsResult,
    slots: Arc<Semaphore>,
    admitted: Arc<Semaphore>,
}

impl<R> Clone for Handler<R> {
    fn clone(&self) -> Self {
        Self {
            server: Arc::clone(&self.server),
            tools: self.tools.clone(),
            slots: Arc::clone(&self.slots),
            admitted: Arc::clone(&self.admitted),
        }
    }
}

impl<R: ToolRunner> Handler<R> {
    pub(super) fn new(server: Server<R>, workers: usize) -> Result<Self> {
        let tools = serde_json::from_value(serde_json::json!({"tools": server.runner.tools()}))
            .context("invalid MCP tool definitions")?;
        Ok(Self {
            server: Arc::new(server),
            tools,
            slots: Arc::new(Semaphore::new(workers)),
            admitted: Arc::new(Semaphore::new(MAX_ADMITTED_CALLS)),
        })
    }
}

impl<R: ToolRunner + Send + 'static> Server<R> {
    /// Serve the local MCP client with rmcp's bounded stdio transport.
    pub fn serve_stdio(self) -> Result<()> {
        let workers = call_concurrency(std::thread::available_parallelism().map_or(1, |n| n.get()));
        let handler = Handler::new(self, workers)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        runtime.block_on(async move {
            let (input, output) = rmcp::transport::stdio_pipes();
            let transport =
                AsyncRwTransport::new_server(input, output).with_max_line_length(MAX_MESSAGE_BYTES);
            match serve_server(handler, transport).await {
                Ok(service) => {
                    service.waiting().await?;
                    Ok(())
                }
                Err(ServerInitializeError::ConnectionClosed(_)) => Ok(()),
                Err(error) => Err(error.into()),
            }
        })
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
        let Ok(admitted) = Arc::clone(&self.admitted).try_acquire_owned() else {
            return response(tool_error("MCP server is busy"));
        };
        let cancelled = context.ct;
        let permit = tokio::select! {
            biased;
            _ = cancelled.cancelled() => return response(tool_error("tool call cancelled")),
            slot = tokio::time::timeout(MAX_QUEUE_WAIT, Arc::clone(&self.slots).acquire_owned()) => {
                match slot {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) => return Err(ErrorData::internal_error("MCP tool workers closed", None)),
                    Err(_) => return response(tool_error("MCP tool queue wait exceeded 10 seconds")),
                }
            }
        };
        let server = Arc::clone(&self.server);
        // Aborting an async handler cannot abort an already running blocking
        // task. Propagate an abrupt session teardown through the worker token.
        let _cancel_on_drop = cancelled.clone().drop_guard();
        tokio::task::spawn_blocking(move || {
            let (_admitted, _permit) = (admitted, permit);
            response(server.run_tool(&tool, argv, || cancelled.is_cancelled()))
        })
        .await
        .map_err(|_| ErrorData::internal_error("MCP tool worker failed", None))?
    }
}

fn response(value: serde_json::Value) -> Result<CallToolResponse, ErrorData> {
    serde_json::from_value::<CallToolResult>(value)
        .map(Into::into)
        .map_err(|_| ErrorData::internal_error("invalid MCP tool result", None))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{ChildCommand, ServerInfo};
    use serde_json::{Map, Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    struct TestTools;

    impl ToolRunner for TestTools {
        fn tools(&self) -> Vec<Value> {
            ["slow", "fast"]
                .map(|name| json!({"name": name, "inputSchema": {"type": "object"}}))
                .into()
        }

        fn argv(&self, tool: &str, _: &Map<String, Value>) -> Result<Vec<String>, ArgvError> {
            let script = match tool {
                "slow" => "sleep 20",
                "fast" => r#"printf '{"ok":true}'"#,
                _ => return Err(ArgvError::UnknownTool(tool.into())),
            };
            Ok(vec![script.into()])
        }
    }

    #[tokio::test]
    async fn wire_cancellation_releases_a_slot_and_rejects_excess_calls() {
        let handler = Handler::new(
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
            1,
        )
        .unwrap();
        let admitted = Arc::clone(&handler.admitted);
        let slots = Arc::clone(&handler.slots);
        let (client, server) = tokio::io::duplex(4096);
        let (server_in, server_out) = tokio::io::split(server);
        let session = tokio::spawn(async move {
            let transport = AsyncRwTransport::new_server(server_in, server_out);
            serve_server(handler, transport)
                .await
                .unwrap()
                .waiting()
                .await
                .unwrap();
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
