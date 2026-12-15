//! Microbenchmarks for `fission-mcp` protocol dispatch, envelope processing,
//! session request loop, and child-process wakeup latency (zero external deps).
//!
//! Run with: `cargo bench -p fission-mcp`

use fission_mcp::{
    ArgvError, ChildCommand, CompletionArgument, CompletionRef, CompletionResult, Prompt,
    PromptArgument, PromptError, PromptMessage, PromptResult, Protocol, Resource, ResourceContents,
    ResourceError, ResourceTemplate, Server, ServerCapabilities, ServerInfo, ServerLimits,
    ToolRunner, output_with_timeout, tool_result,
};
use serde_json::{Map, Value, json};
use std::ffi::OsString;
use std::hint::black_box;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

const INFO: ServerInfo = ServerInfo {
    name: "bench",
    title: "Bench MCP server",
    version: "1.0.0",
    instructions: "Bench instructions.",
};

struct BenchRunner {
    tools: Vec<Value>,
}

impl BenchRunner {
    fn new(tool_count: usize) -> Self {
        let tools = (0..tool_count)
            .map(|i| {
                json!({
                    "name": format!("tool_{i}"),
                    "description": "Benchmark tool",
                    "inputSchema": {
                        "type": "object",
                        "properties": { "binary": { "type": "string" } },
                        "required": ["binary"]
                    },
                    "outputSchema": {
                        "type": "object",
                        "properties": { "ok": { "type": "boolean" } },
                        "required": ["ok"]
                    }
                })
            })
            .collect();
        Self { tools }
    }
}

impl ToolRunner for BenchRunner {
    fn tools(&self) -> Vec<Value> {
        self.tools.clone()
    }

    fn argv(&self, tool: &str, _arguments: &Map<String, Value>) -> Result<Vec<String>, ArgvError> {
        if self.tools.iter().any(|t| t["name"] == tool) {
            Ok(vec![r#"printf '{"ok":true}'"#.to_string()])
        } else {
            Err(ArgvError::UnknownTool(tool.to_string()))
        }
    }

    fn resources(&self) -> Vec<Resource> {
        vec![Resource {
            uri: "mem://guide".to_string(),
            name: "guide".to_string(),
            title: Some("Guide".to_string()),
            description: None,
            mime_type: Some("text/markdown".to_string()),
        }]
    }

    fn resource_templates(&self) -> Vec<ResourceTemplate> {
        vec![ResourceTemplate {
            uri_template: "mem://tool/{name}".to_string(),
            name: "tool".to_string(),
            title: None,
            description: None,
            mime_type: Some("application/json".to_string()),
        }]
    }

    fn read_resource(&self, uri: &str) -> Result<Vec<ResourceContents>, ResourceError> {
        if uri == "mem://guide" {
            Ok(vec![ResourceContents::text(
                uri,
                Some("text/markdown"),
                "guide",
            )])
        } else {
            Err(ResourceError::NotFound(uri.to_string()))
        }
    }

    fn prompts(&self) -> Vec<Prompt> {
        vec![Prompt {
            name: "triage".to_string(),
            title: Some("Triage".to_string()),
            description: None,
            arguments: vec![PromptArgument {
                name: "binary".to_string(),
                description: None,
                required: true,
            }],
        }]
    }

    fn get_prompt(
        &self,
        name: &str,
        _arguments: &Map<String, Value>,
    ) -> Result<PromptResult, PromptError> {
        if name == "triage" {
            Ok(PromptResult {
                description: None,
                messages: vec![PromptMessage::user("triage")],
            })
        } else {
            Err(PromptError::UnknownPrompt(name.to_string()))
        }
    }

    fn complete(
        &self,
        _reference: &CompletionRef,
        argument: &CompletionArgument,
        _context: &Map<String, Value>,
    ) -> CompletionResult {
        let values = self
            .tools
            .iter()
            .filter_map(|t| t["name"].as_str())
            .filter(|name| name.starts_with(&argument.value))
            .map(str::to_string)
            .collect();
        CompletionResult::from_values(values)
    }
}

fn measure(name: &str, iters: usize, mut f: impl FnMut()) {
    // Warmup
    for _ in 0..iters.min(50) {
        f();
    }
    let mut samples_ns = Vec::with_capacity(iters);
    let total_start = Instant::now();
    for _ in 0..iters {
        let start = Instant::now();
        f();
        samples_ns.push(start.elapsed().as_nanos());
    }
    let total = total_start.elapsed();
    samples_ns.sort_unstable();
    let min_ns = samples_ns[0];
    let p50_ns = samples_ns[samples_ns.len() / 2];
    let p95_ns = samples_ns[(samples_ns.len() * 95) / 100];
    let mean_ns = total.as_nanos() / iters as u128;
    let ops_per_sec = (iters as f64) / total.as_secs_f64();
    println!(
        "{name:<36} iters={iters:<6} mean={mean_ns:>7}ns  p50={p50_ns:>7}ns  p95={p95_ns:>7}ns  min={min_ns:>7}ns  ({ops_per_sec:>10.1} ops/s)"
    );
}

fn main() {
    let runner = BenchRunner::new(27);
    let protocol = Protocol {
        info: INFO,
        tools: runner.tools(),
    };
    let caps = ServerCapabilities {
        tools: true,
        resources: true,
        prompts: true,
        completions: true,
        logging: true,
        tasks: true,
    };

    let ping_line = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    measure("protocol_dispatch_ping", 20_000, || {
        black_box(protocol.dispatch_with(black_box(ping_line), caps, None));
    });

    let call_line = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tool_26","arguments":{"binary":"sample.elf"}}}"#;
    measure("protocol_dispatch_tools_call", 20_000, || {
        black_box(protocol.dispatch_with(black_box(call_line), caps, None));
    });

    let complete_line = r#"{"jsonrpc":"2.0","id":3,"method":"completion/complete","params":{"ref":{"type":"ref/resource","uri":"mem://tool/{name}"},"argument":{"name":"name","value":"tool_2"}}}"#;
    measure("protocol_dispatch_complete", 20_000, || {
        black_box(protocol.dispatch_with(black_box(complete_line), caps, None));
    });

    let small_env = r#"{"command":"info","ok":true,"data":{"format":"ELF"}}"#;
    measure("tool_result_passthrough_small", 20_000, || {
        black_box(tool_result("fission_cli", &[], black_box(small_env), ""));
    });

    let items: Vec<Value> = (0..256)
        .map(|i| {
            json!({
                "address": format!("0x{:x}", 0x401000 + i * 16),
                "code": "int f(void) { return 0; }\n",
                "preview_build_stats": { "passes": 12, "iters": 3 },
                "preview_hint_stats": { "hits": 4 }
            })
        })
        .collect();
    let large_env = serde_json::to_string(&json!({
        "command": "decomp",
        "ok": true,
        "data": items
    }))
    .unwrap();
    measure("tool_result_drop_fields_256", 500, || {
        black_box(tool_result(
            "fission_cli",
            &["preview_build_stats", "preview_hint_stats"],
            black_box(&large_env),
            "",
        ));
    });

    let server = Server {
        info: INFO,
        runner,
        child: ChildCommand {
            program: PathBuf::from("sh"),
            display_name: "sh".to_string(),
            leading_args: vec![OsString::from("-c")],
            timeout: Duration::from_secs(5),
        },
    };
    let limits = ServerLimits {
        workers: 1,
        ..ServerLimits::default()
    };
    let session_input = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"resources/list"}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"resources/templates/list"}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"prompts/list"}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"completion/complete","params":{"ref":{"type":"ref/resource","uri":"mem://tool/{name}"},"argument":{"name":"name","value":"tool_1"}}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#,
    ]
    .join("\n");
    let mut session_out = Vec::with_capacity(16 * 1024);
    measure("server_serve_static_session", 500, || {
        session_out.clear();
        server
            .serve_with_limits(limits, session_input.as_bytes(), &mut session_out)
            .unwrap();
        black_box(session_out.len());
    });

    #[cfg(unix)]
    measure("child_roundtrip_fast_unix", 50, || {
        let mut cmd = Command::new("true");
        let out = output_with_timeout(&mut cmd, Duration::from_secs(5))
            .unwrap()
            .expect("child exited");
        black_box(out.status);
    });
}
