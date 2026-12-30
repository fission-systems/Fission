use super::*;
use fission_mcp::{Action, Protocol, tool_result};
use serde_json::json;

fn arguments(value: Value) -> Map<String, Value> {
    value.as_object().expect("object").clone()
}

/// The default server, and the one `mcp --tools static` starts.
const ALL: FissionTools = FissionTools {
    set: McpToolSet::All,
};
const STATIC: FissionTools = FissionTools {
    set: McpToolSet::Static,
};

fn reply(line: &str) -> Value {
    reply_from(&ALL, line)
}

fn reply_from(runner: &FissionTools, line: &str) -> Value {
    let protocol = Protocol {
        info: server_info(runner),
        tools: runner.tools(),
    };
    match protocol.dispatch(line) {
        Action::Reply(reply) => reply,
        other => panic!("expected a reply to {line}, got {other:?}"),
    }
}

#[test]
fn initialize_names_the_server_and_points_at_the_skill() {
    let reply = reply(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#);
    assert_eq!(reply["result"]["serverInfo"]["name"], "fission");
    assert_eq!(
        reply["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    assert!(
        reply["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("fission_cli skill")
    );
}

/// Every tool, in the order `tools/list` returns them.
const TOOL_NAMES: [&str; 28] = [
    "info",
    "list_functions",
    "decompile",
    "xrefs",
    "verify",
    "disassemble",
    "read_bytes",
    "strings",
    "search",
    "whatis",
    "types",
    "callgraph",
    "leads",
    "identify",
    "similar",
    "program_metadata",
    "raw_pcode",
    "pcode_stages",
    "api",
    "languages",
    "resources_status",
    "db_query",
    "evidence_explain",
    "model",
    "call",
    "sandbox",
    "fuzz",
    "patch",
];

#[test]
fn tools_list_names_every_tool_with_object_schemas() {
    let tools = reply(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)["result"]["tools"]
        .as_array()
        .expect("tools")
        .clone();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, TOOL_NAMES);
    for tool in &tools {
        assert_eq!(tool["inputSchema"]["type"], "object", "{tool}");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false, "{tool}");
        assert!(!tool["description"].as_str().unwrap().is_empty(), "{tool}");
        for required in tool["inputSchema"]["required"].as_array().unwrap() {
            assert!(
                tool["inputSchema"]["properties"]
                    .get(required.as_str().unwrap())
                    .is_some(),
                "{tool}: required {required} is not a property"
            );
        }
    }
}

/// What each tool tells a client it may do without asking: only `patch`
/// writes (a new file), nothing deletes, nothing reaches beyond the host,
/// and the emulated runs say so in their descriptions.
#[test]
fn annotations_say_what_each_tool_does_to_the_host() {
    for definition in tool_definitions() {
        let name = definition["name"].as_str().unwrap();
        let annotations = &definition["annotations"];
        assert_eq!(annotations["destructiveHint"], false, "{name}");
        assert_eq!(annotations["openWorldHint"], false, "{name}");
        assert_eq!(annotations["readOnlyHint"], name != "patch", "{name}");
        let description = definition["description"].as_str().unwrap();
        if ["call", "sandbox", "fuzz"].contains(&name) {
            assert!(
                description.contains("only inside Fission's emulator, never natively"),
                "{name}: {description}"
            );
        }
        // Same arguments, same answer, except where a run may read the clock.
        assert_eq!(
            annotations["idempotentHint"],
            !["patch", "sandbox"].contains(&name),
            "{name}"
        );
    }
    assert!(
        tool_definitions()
            .iter()
            .find(|t| t["name"] == "fuzz")
            .unwrap()["description"]
            .as_str()
            .unwrap()
            .contains("FISSION_MCP_CALL_TIMEOUT_SECS")
    );
}

/// Every tool that runs guest code gets `--host-files=deny` before any
/// guest argument, whatever else is set, and the descriptions say so.
#[test]
fn emulator_tools_always_deny_host_files() {
    let mut seen = 0;
    for (tool, call) in full_calls() {
        if !["call", "sandbox", "fuzz"].contains(&tool) {
            continue;
        }
        let argv = tool_argv(tool, &call).unwrap();
        let end = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
        assert_eq!(
            argv[..end].iter().filter(|a| *a == HOST_FILES_DENY).count(),
            1,
            "{tool}: {argv:?}"
        );
        seen += 1;
    }
    assert!(seen >= 3);
    for tool in tool_definitions() {
        if ["call", "sandbox", "fuzz"].contains(&tool["name"].as_str().unwrap()) {
            assert!(
                tool["description"]
                    .as_str()
                    .unwrap()
                    .contains("no host filesystem access"),
                "{tool}"
            );
            assert!(
                tool["inputSchema"]["properties"]
                    .get("host_files")
                    .is_none()
            );
        }
    }
    let sandbox = tool_definitions()
        .into_iter()
        .find(|t| t["name"] == "sandbox")
        .unwrap();
    assert!(
        sandbox["description"]
            .as_str()
            .unwrap()
            .contains("FISSION_MCP_CALL_TIMEOUT_SECS")
    );
}

/// The server's own environment may opt the emulator into mapping a host
/// dynamic loader and libraries; no tool child gets those variables, and
/// the list covers every such variable the emulator reads.
#[test]
fn tool_children_never_inherit_host_file_env_vars() {
    assert_eq!(ALL.removed_env_vars(), HOST_FILE_ENV_VARS);
    let dynlink = concat!(
        include_str!("../../../../fission-emulator/src/os/linux/dynlink/mod.rs"),
        include_str!("../../../../fission-emulator/src/os/linux/dynlink/options.rs"),
        include_str!("../../../../fission-emulator/src/os/linux/dynlink/prepare.rs"),
        include_str!("../../../../fission-emulator/src/os/linux/dynlink/closure.rs"),
        include_str!("../../../../fission-emulator/src/os/linux/dynlink/elf_read.rs"),
        include_str!("../../../../fission-emulator/src/os/linux/dynlink/mapping.rs"),
        include_str!("../../../../fission-emulator/src/os/linux/dynlink/reloc.rs"),
        include_str!("../../../../fission-emulator/src/os/linux/dynlink/elf_tables.rs"),
        include_str!("../../../../fission-emulator/src/os/linux/dynlink/tests.rs"),
    );
    let mut read: Vec<&str> = dynlink
        .match_indices("\"FISSION_")
        .map(|(at, _)| {
            let rest = &dynlink[at + 1..];
            &rest[..rest.find('"').unwrap()]
        })
        .collect();
    read.sort_unstable();
    read.dedup();
    for name in read {
        assert!(
            HOST_FILE_ENV_VARS.contains(&name),
            "dynlink reads {name}, which tool children would inherit"
        );
    }
}

/// One call per tool that sets every argument it accepts.
fn full_calls() -> Vec<(&'static str, Map<String, Value>)> {
    vec![
        (
            "info",
            arguments(json!({"binary": "a.out", "detections": true, "identity": true})),
        ),
        (
            "info",
            arguments(json!({"binary": "a.out", "imports": true})),
        ),
        (
            "info",
            arguments(json!({"binary": "a.out", "exports": true})),
        ),
        ("list_functions", arguments(json!({"binary": "a.out"}))),
        (
            "decompile",
            arguments(
                json!({"binary": "a.out", "address": "0x401000", "lang": "rust", "timeout_ms": 500, "details": true}),
            ),
        ),
        (
            "decompile",
            arguments(json!({"binary": "a.out", "name": "main"})),
        ),
        (
            "xrefs",
            arguments(json!({"binary": "a.out", "to": "0x401000", "function": "0x401000"})),
        ),
        (
            "verify",
            arguments(json!({
                "binary": "a.out", "address": "0x401000",
                "tier": "ground-truth", "runs": 8, "seed": 7
            })),
        ),
        (
            "disassemble",
            arguments(json!({
                "binary": "a.out", "address": "0x401000", "function": true, "count": 5
            })),
        ),
        (
            "read_bytes",
            arguments(json!({"binary": "a.out", "address": "0x404000", "count": 64})),
        ),
        (
            "strings",
            arguments(json!({
                "binary": "a.out", "min_len": 6, "contains": "err",
                "sections": [".rodata"], "xrefs": true, "context": true
            })),
        ),
        (
            "search",
            arguments(json!({
                "binary": "a.out", "bytes": "48 8b ?? 24",
                "sections": [".text"], "limit": 5, "xrefs": true
            })),
        ),
        (
            "search",
            arguments(json!({"binary": "a.out", "text": "password"})),
        ),
        (
            "search",
            arguments(json!({"binary": "a.out", "value": "0x404000", "value_size": 8})),
        ),
        (
            "search",
            arguments(json!({"binary": "a.out", "crypto": true, "sections": [".rodata"]})),
        ),
        (
            "whatis",
            arguments(json!({"binary": "a.out", "address": "0x401130"})),
        ),
        (
            "types",
            arguments(json!({"binary": "a.out", "source": "dwarf", "name": "point"})),
        ),
        (
            "callgraph",
            arguments(json!({"binary": "a.out", "function": "0x401000"})),
        ),
        (
            "leads",
            arguments(json!({
                "binary": "a.out", "sinks": ["doSystemCmd:0"], "sources": ["nvram_get:ret"],
                "no_default_sinks": true, "no_default_sources": true,
                "max_depth": 6, "max_flows": 8, "max_callers": 8
            })),
        ),
        (
            "identify",
            arguments(json!({"binary": "a.out", "function": "0x401000"})),
        ),
        (
            "similar",
            arguments(json!({
                "binary": "a.out", "function": "0x401000", "top": 3, "index": "corpus.json"
            })),
        ),
        ("program_metadata", arguments(json!({"binary": "a.out"}))),
        (
            "raw_pcode",
            arguments(json!({
                "binary": "a.out", "address": "0x401000", "max_bytes": 1024,
                "instruction_limit": 128, "continue_past_indirect": true
            })),
        ),
        (
            "pcode_stages",
            arguments(json!({
                "binary": "a.out", "address": "0x401000", "max_bytes": 1024,
                "instruction_limit": 128, "strict_indirect_stop": true
            })),
        ),
        (
            "api",
            arguments(json!({"name": "CreateFileW", "bits32": true})),
        ),
        ("languages", arguments(json!({"processor": "arm"}))),
        ("resources_status", arguments(json!({}))),
        (
            "db_query",
            arguments(json!({"binary": "a.out", "query": "show"})),
        ),
        (
            "db_query",
            arguments(json!({"binary": "a.out", "query": "history"})),
        ),
        (
            "db_query",
            arguments(json!({"binary": "a.out", "query": "diff", "other": "b.fission"})),
        ),
        (
            "evidence_explain",
            arguments(json!({
                "binary": "a.out", "address": "0x401130", "store": "a.evidence.json"
            })),
        ),
        ("model", arguments(json!({"binary": "m.gguf"}))),
        (
            "model",
            arguments(json!({"binary": "m.gguf", "offset": 50, "limit": 100})),
        ),
        (
            "call",
            arguments(json!({
                "binary": "a.out", "address": "0x401130", "args": ["2", "0x10", "-1"],
                "stub_calls": "0", "max_inst": 5000
            })),
        ),
        ("call", arguments(json!({"binary": "a.out", "name": "add"}))),
        (
            "sandbox",
            arguments(json!({
                "binary": "a.out", "args": ["-x", "password"], "stdin": "hello",
                "max_inst": 100000, "timeout_ms": 5000, "taint": true, "coverage": true,
                "sym_explore": true, "find": "0x401200", "avoid": ["0x401300"],
                "sym_max_steps": 16, "sym_argv": true, "sym_ranges": ["0x600000:16"]
            })),
        ),
        (
            "fuzz",
            arguments(json!({
                "binary": "a.out", "address": "0x401000", "args": ["ptr", "len", "-1"],
                "seed": 7, "execs": 5000, "max_inst": 10000, "max_len": 64,
                "dict": "tokens.txt", "feedback": "random", "no_cmplog": true,
                "stop_on_crash": true, "minimize_execs": 100
            })),
        ),
        (
            "fuzz",
            arguments(json!({"binary": "a.out", "name": "parse"})),
        ),
        (
            "fuzz",
            arguments(json!({
                "binary": "a.out", "stdin": true, "argv": ["-v"], "snapshot_at": "0x401000"
            })),
        ),
        (
            "fuzz",
            arguments(json!({"binary": "a.out", "file": "/in.bin", "argv": ["/in.bin"]})),
        ),
        (
            "patch",
            arguments(json!({
                "binary": "a.out", "address": "0x401000", "bytes": "31 c0 c3",
                "output": "patched.out"
            })),
        ),
        (
            "patch",
            arguments(json!({"binary": "a.out", "address": "0x401000", "nop": 5})),
        ),
    ]
}

/// A renamed or removed flag breaks a tool here, not in an agent's session.
#[test]
fn every_tool_command_line_parses_in_the_real_command_tree() {
    for (tool, args) in full_calls() {
        let argv = tool_argv(tool, &args).unwrap_or_else(|e| panic!("{tool}: {e:?}"));
        let mut full = vec!["fission_cli".to_string(), "--contract".into(), "v1".into()];
        full.extend(argv.iter().cloned());
        if let Err(error) = super::super::args::canonical_clap_command().try_get_matches_from(&full)
        {
            panic!("{tool}: {full:?} does not parse:\n{error}");
        }
        // `--json` closes the command, ahead of a `--` and the guest's argv.
        let own_words = argv
            .iter()
            .position(|word| word == "--")
            .unwrap_or(argv.len());
        assert_eq!(argv[own_words - 1], "--json", "{tool}");
    }
    // Every tool is exercised above, with every property it declares.
    for definition in tool_definitions() {
        let name = definition["name"].as_str().unwrap();
        let mut covered: Vec<String> = full_calls()
            .into_iter()
            .filter(|(tool, _)| *tool == name)
            .flat_map(|(_, args)| args.keys().cloned().collect::<Vec<_>>())
            .collect();
        covered.sort();
        covered.dedup();
        let mut declared: Vec<String> = definition["inputSchema"]["properties"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        declared.sort();
        assert_eq!(covered, declared, "{name}");
    }
}

#[test]
fn the_command_lines_are_the_documented_ones() {
    let argv = |tool: &str, value: Value| tool_argv(tool, &arguments(value)).unwrap();
    assert_eq!(
        argv("decompile", json!({"binary": "hello", "name": "sum_to"})),
        ["decomp", "hello", "--name=sum_to", "--json"]
    );
    assert_eq!(
        argv("xrefs", json!({"binary": "hello", "to": "0x10"})),
        ["xrefs", "hello", "--to=0x10", "--json"]
    );
    assert_eq!(
        argv("verify", json!({"binary": "hello", "address": "0x10"})),
        ["verify", "hello", "--addr=0x10", "--json"]
    );
    // A path or value that looks like a flag stays a value.
    assert_eq!(
        argv("list_functions", json!({"binary": "--help"})),
        ["list", "./--help", "--json"]
    );
    assert_eq!(
        argv(
            "decompile",
            json!({"binary": "a", "name": "--output=/tmp/x"})
        ),
        ["decomp", "a", "--name=--output=/tmp/x", "--json"]
    );
}
#[test]
fn wrong_arguments_are_tool_errors_the_agent_can_fix() {
    let invalid = |tool: &str, value: Value| match tool_argv(tool, &arguments(value)) {
        Err(ArgvError::InvalidArguments(message)) => message,
        other => panic!("{tool}: expected invalid arguments, got {other:?}"),
    };
    assert!(invalid("info", json!({})).contains("binary"));
    assert!(invalid("info", json!({"binary": ""})).contains("empty"));
    assert!(invalid("info", json!({"binary": 3})).contains("string"));
    assert!(invalid("decompile", json!({"binary": "a"})).contains("exactly one"));
    assert!(
        invalid(
            "decompile",
            json!({"binary": "a", "address": "0x1", "name": "f"})
        )
        .contains("exactly one")
    );
    assert!(
        invalid(
            "decompile",
            json!({"binary": "a", "name": "f", "timeout_ms": -1})
        )
        .contains("integer")
    );
    assert!(invalid("xrefs", json!({"binary": "a"})).contains("`to`"));
    assert!(invalid("verify", json!({"binary": "a"})).contains("address"));
    let unknown = invalid("info", json!({"binary": "a", "addr": "0x1"}));
    assert!(
        unknown.contains("addr") && unknown.contains("binary"),
        "{unknown}"
    );
    assert_eq!(
        tool_argv("shell", &Map::new()),
        Err(ArgvError::UnknownTool("shell".to_string()))
    );
}
#[test]
fn the_new_command_lines_are_the_documented_ones() {
    let argv = |tool: &str, value: Value| tool_argv(tool, &arguments(value)).unwrap();
    assert_eq!(
        argv(
            "disassemble",
            json!({"binary": "h", "address": "0x10", "count": 4})
        ),
        ["disasm", "h", "--addr=0x10", "--count=4", "--json"]
    );
    assert_eq!(
        argv("read_bytes", json!({"binary": "h", "address": "0x10"})),
        ["hex", "h", "--addr=0x10", "--json"]
    );
    assert_eq!(
        argv("model", json!({"binary": "m.gguf"})),
        ["model", "m.gguf", "--json"]
    );
    assert_eq!(
        argv(
            "model",
            json!({"binary": "-m.gguf", "offset": 50, "limit": 100})
        ),
        ["model", "./-m.gguf", "--offset=50", "--limit=100", "--json"]
    );
    // `strings` is bounded by default: the command has no limit flag.
    assert_eq!(
        argv("strings", json!({"binary": "h"})),
        ["strings", "h", "--min-len=8", "--json"]
    );
    assert_eq!(
        argv("program_metadata", json!({"binary": "h"})),
        ["inventory", "program-metadata", "h", "--json"]
    );
    assert_eq!(
        argv("resources_status", json!({})),
        ["resources", "status", "--json"]
    );
    assert_eq!(
        argv(
            "db_query",
            json!({"binary": "h", "query": "diff", "other": "-x"})
        ),
        ["db", "h", "diff", "./-x", "--json"]
    );
    assert_eq!(
        argv("call", json!({"binary": "h", "name": "f", "args": ["-1"]})),
        [
            "call",
            "h",
            "--host-files=deny",
            "--name=f",
            "--arg=-1",
            "--json"
        ]
    );
    // The program's own argv follows `--`, after every flag of ours, so
    // a guest argument can never be taken for one.
    assert_eq!(
        argv(
            "sandbox",
            json!({"binary": "h", "args": ["--json", "-x"], "stdin": "hi"})
        ),
        [
            "sandbox",
            "h",
            "--host-files=deny",
            "--max-inst=10000000",
            "--timeout-ms=60000",
            "--stdin-mock=hi",
            "--json",
            "--",
            "--json",
            "-x"
        ]
    );
    // `fuzz` always carries a budget and never an output directory.
    assert_eq!(
        argv("fuzz", json!({"binary": "h", "name": "parse", "seed": 1})),
        [
            "fuzz",
            "h",
            "--host-files=deny",
            "--name=parse",
            "--seed=1",
            "--execs=20000",
            "--json"
        ]
    );
    assert_eq!(
        argv("patch", json!({"binary": "h", "address": "0x10", "nop": 2})),
        ["patch", "h", "--addr=0x10", "--nop=2", "--json"]
    );
}

/// Arguments that would write on the host, run native code, edit the
/// analysis database or reach a command that is not a tool are not
/// properties, so `tool_argv` refuses them by name.
#[test]
fn the_host_writing_and_unsafe_arguments_are_not_accepted() {
    // Every property is tried, so one run names every guard that is gone.
    let mut accepted: Vec<String> = Vec::new();
    let mut refused = |tool: &str, key: &str, value: Value| {
        let mut args = arguments(json!({"binary": "a.out"}));
        args.insert(key.to_string(), value);
        match tool_argv(tool, &args) {
            Err(ArgvError::InvalidArguments(message))
                if message.contains("unknown argument") && message.contains(key) => {}
            other => accepted.push(format!("{tool}.{key}: {other:?}")),
        }
    };
    refused("fuzz", "out", json!("/tmp/fuzz-out"));
    refused("fuzz", "corpus", json!("/tmp/corpus"));
    for key in [
        "snapshot_out",
        "dump_trace",
        "ttd_record",
        "ttd_seek",
        "metrics_out",
        "srd_out",
        "srd_diff_out",
        "indirect_trace_out",
        "restore_snapshot",
        "snapshot_at",
        "dynlink",
        "ld_so",
        "lib_path",
    ] {
        refused("sandbox", key, json!("/tmp/x"));
    }
    refused("similar", "update_index", json!("/tmp/index.json"));
    refused("patch", "force", json!(true));
    refused("call", "snapshot_out", json!("/tmp/x"));
    refused("info", "output", json!("/tmp/x"));
    refused("program_metadata", "output", json!("/tmp/x"));
    assert!(accepted.is_empty(), "accepted: {accepted:#?}");
    // Subcommands that edit state, and the commands that are not tools.
    let invalid = |tool: &str, value: Value| match tool_argv(tool, &arguments(value)) {
        Err(ArgvError::InvalidArguments(message)) => message,
        other => panic!("{tool}: expected invalid arguments, got {other:?}"),
    };
    for query in ["name", "undo", "redo", "rm-name", "note", "bp"] {
        assert!(
            invalid("db_query", json!({"binary": "a", "query": query})).contains("one of"),
            "{query}"
        );
    }
    for tool in [
        "debug",
        "script",
        "mcp",
        "schema",
        "skill",
        "evidence_import",
        "function_facts",
        "nir_stats",
    ] {
        assert_eq!(
            tool_argv(tool, &arguments(json!({"binary": "a"}))),
            Err(ArgvError::UnknownTool(tool.to_string()))
        );
    }
    // No property of any tool names an output path except `patch`'s.
    for definition in tool_definitions() {
        let name = definition["name"].as_str().unwrap();
        for key in definition["inputSchema"]["properties"]
            .as_object()
            .unwrap()
            .keys()
        {
            let writes = (key.contains("out") && key != "timeout_ms")
                || key.contains("trace")
                || key == "force"
                || key.contains("update");
            assert!(
                !writes || (name, key.as_str()) == ("patch", "output"),
                "{name}.{key}"
            );
        }
    }
}

/// The limits in the schemas are enforced by `tool_argv`, not only
/// advertised: the maximum is accepted and one past it is refused, for
/// every integer and list property of every tool that a full call sets.
#[test]
fn every_schema_limit_is_enforced() {
    let mut checked = 0;
    for (tool, base) in full_calls() {
        let definition = tool_definitions()
            .into_iter()
            .find(|definition| definition["name"] == tool)
            .unwrap();
        for (key, property) in definition["inputSchema"]["properties"].as_object().unwrap() {
            let (at_limit, past_limit) = match (
                property["type"].as_str(),
                property["maximum"].as_u64(),
                property["maxItems"].as_u64(),
            ) {
                (Some("integer"), Some(maximum), _) => (json!(maximum), json!(maximum + 1)),
                (Some("array"), _, Some(maximum)) => (
                    json!(vec!["1"; maximum as usize]),
                    json!(vec!["1"; maximum as usize + 1]),
                ),
                _ => continue,
            };
            if !base.contains_key(key) {
                continue;
            }
            let mut args = base.clone();
            args.insert(key.clone(), at_limit);
            if let Err(error) = tool_argv(tool, &args) {
                panic!("{tool}.{key} at its limit: {error:?}");
            }
            args.insert(key.clone(), past_limit);
            match tool_argv(tool, &args) {
                Err(ArgvError::InvalidArguments(message)) => {
                    assert!(
                        message.contains(key.as_str()) && message.contains("at most"),
                        "{tool}.{key}: {message}"
                    )
                }
                other => panic!("{tool}.{key} past its limit was accepted: {other:?}"),
            }
            checked += 1;
        }
    }
    // The emulator tools are among them.
    assert!(checked >= 30, "only {checked} limits were exercised");
    let over = |tool: &str, key: &str, value: u64| {
        let mut args = full_calls()
            .into_iter()
            .find(|(name, _)| *name == tool)
            .unwrap()
            .1;
        args.insert(key.to_string(), json!(value));
        tool_argv(tool, &args)
    };
    assert!(over("fuzz", "execs", MAX_FUZZ_EXECS).is_ok());
    assert!(over("fuzz", "execs", MAX_FUZZ_EXECS + 1).is_err());
    assert!(over("fuzz", "execs", 0).is_err());
    assert!(over("call", "max_inst", MAX_CALL_INSTRUCTIONS + 1).is_err());
    assert!(over("sandbox", "max_inst", MAX_SANDBOX_INSTRUCTIONS + 1).is_err());
    assert!(over("sandbox", "timeout_ms", MAX_SANDBOX_TIMEOUT_MS + 1).is_err());
    // Too long a patch is refused before the command sees it.
    let long = "90".repeat(MAX_PATCH_BYTES as usize + 1);
    assert!(
        tool_argv(
            "patch",
            &arguments(json!({"binary": "a", "address": "0x1", "bytes": long}))
        )
        .is_err()
    );
}

#[test]
fn wrong_arguments_to_the_new_tools_are_tool_errors() {
    let invalid = |tool: &str, value: Value| match tool_argv(tool, &arguments(value)) {
        Err(ArgvError::InvalidArguments(message)) => message,
        other => panic!("{tool}: expected invalid arguments, got {other:?}"),
    };
    assert!(invalid("search", json!({"binary": "a"})).contains("exactly one"));
    assert!(
        invalid("search", json!({"binary": "a", "text": "x", "bytes": "90"}))
            .contains("exactly one")
    );
    assert!(invalid("call", json!({"binary": "a"})).contains("exactly one"));
    assert!(
        invalid(
            "call",
            json!({"binary": "a", "address": "0x1", "name": "f"})
        )
        .contains("exactly one")
    );
    assert!(
        invalid(
            "fuzz",
            json!({"binary": "a", "address": "0x1", "name": "f"})
        )
        .contains("at most one")
    );
    assert!(invalid("fuzz", json!({"binary": "a", "args": ["len"]})).contains("address"));
    assert!(
        invalid("fuzz", json!({"binary": "a", "name": "f", "stdin": true}))
            .contains("whole program")
    );
    assert!(invalid("fuzz", json!({"binary": "a", "feedback": "afl"})).contains("one of"));
    assert!(invalid("fuzz", json!({"binary": "a", "execs": "many"})).contains("integer"));
    assert!(invalid("sandbox", json!({"binary": "a", "find": "0x1"})).contains("sym_explore"));
    assert!(
        invalid(
            "sandbox",
            json!({"binary": "a", "sym_explore": true, "avoid": ["0x1"]})
        )
        .contains("find")
    );
    assert!(invalid("sandbox", json!({"binary": "a", "taint": "yes"})).contains("true or false"));
    assert!(invalid("sandbox", json!({"binary": "a", "args": "x"})).contains("array"));
    assert!(invalid("patch", json!({"binary": "a", "address": "0x1"})).contains("exactly one"));
    assert!(
        invalid(
            "patch",
            json!({"binary": "a", "address": "0x1", "nop": 1, "bytes": "90"})
        )
        .contains("exactly one")
    );
    assert!(invalid("db_query", json!({"binary": "a", "query": "diff"})).contains("other"));
    assert!(
        invalid(
            "db_query",
            json!({"binary": "a", "query": "show", "other": "b"})
        )
        .contains("other")
    );
    assert!(invalid("api", json!({"name": "--help"})).contains("cannot start"));
    assert!(invalid("api", json!({"binary": "a", "name": "memcpy"})).contains("unknown argument"));
    assert!(invalid("languages", json!({"binary": "a"})).contains("unknown argument"));
    assert!(
        invalid(
            "read_bytes",
            json!({"binary": "a", "address": "0x1", "count": 65_537})
        )
        .contains("at most")
    );
}

#[test]
fn global_flags_are_forwarded_and_the_contract_flags_are_not() {
    let os = |args: &[&str]| args.iter().map(OsString::from).collect::<Vec<_>>();
    assert_eq!(
        forwarded_global_args(os(&[
            "--resource-root",
            "/r",
            "--contract",
            "v1",
            "mcp",
            "--no-db",
            "--fail-on-partial",
            "--contract=v1",
        ])),
        os(&["--resource-root", "/r", "--no-db"])
    );
    assert!(forwarded_global_args(os(&["mcp"])).is_empty());
}

#[test]
fn decompile_results_leave_out_metadata_unless_details_is_asked() {
    let stdout = r#"{"command":"decomp","contract":"fission-cli/1","data":[{"address":"0x1","code":"int f(void)\n","variables":[{"name":"v1"}],"line_mappings":[{"line":1}],"preview_build_stats":{"a":1},"preview_hint_stats":{"b":2}}],"ok":true}"#;
    let call = |arguments: Value| -> Value {
        let arguments = arguments.as_object().expect("arguments").clone();
        let result = tool_result(
            "fission_cli",
            ALL.dropped_item_fields("decompile", &arguments),
            stdout,
            "",
        );
        assert_eq!(result["isError"], false);
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
    };

    let compact = json!({"command":"decomp","contract":"fission-cli/1","data":[{"address":"0x1","code":"int f(void)\n"}],"ok":true});
    assert_eq!(call(json!({})), compact);
    assert_eq!(call(json!({"details": false})), compact);
    assert_eq!(
        call(json!({"details": true})),
        json!({"command":"decomp","contract":"fission-cli/1","data":[{"address":"0x1","code":"int f(void)\n","variables":[{"name":"v1"}],"line_mappings":[{"line":1}]}],"ok":true})
    );

    // `details` shapes the result only, and must be a boolean.
    let argv = |value: Value| tool_argv("decompile", &arguments(value));
    assert_eq!(
        argv(json!({"binary": "a", "address": "0x1", "details": true})).unwrap(),
        argv(json!({"binary": "a", "address": "0x1"})).unwrap()
    );
    match argv(json!({"binary": "a", "address": "0x1", "details": "yes"})) {
        Err(ArgvError::InvalidArguments(message)) => assert!(message.contains("true or false")),
        other => panic!("expected an argument error, got {other:?}"),
    }

    // Other tools pass the envelope through byte for byte.
    for tool in [
        "info",
        "list_functions",
        "xrefs",
        "verify",
        "fuzz",
        "sandbox",
        "disassemble",
    ] {
        assert!(
            ALL.dropped_item_fields(tool, &Default::default())
                .is_empty(),
            "{tool}"
        );
    }
}

#[test]
fn sandbox_and_decompile_timeout_ms_extend_per_call_timeout() {
    if std::env::var_os("FISSION_MCP_CALL_TIMEOUT_SECS").is_some() {
        return;
    }
    assert_eq!(
        ALL.call_timeout("sandbox", &arguments(json!({"timeout_ms": 200_000}))),
        Some(Duration::from_millis(205_000))
    );
    assert_eq!(
        ALL.call_timeout("sandbox", &arguments(json!({"timeout_ms": 5_000}))),
        Some(Duration::from_secs(DEFAULT_CALL_TIMEOUT_SECS))
    );
    assert_eq!(
        ALL.call_timeout("sandbox", &arguments(json!({"timeout_ms": 9_999_999}))),
        Some(Duration::from_millis(MAX_SANDBOX_TIMEOUT_MS) + Duration::from_secs(5))
    );
    assert_eq!(
        ALL.call_timeout("info", &arguments(json!({"timeout_ms": 200_000}))),
        None
    );
}

#[test]
fn resources_and_prompts_expose_skill_guide_and_workflows() {
    let resources = ALL.resources();
    assert!(resources.iter().any(|r| r.uri == "fission://skill"));
    assert!(resources.iter().any(|r| r.uri == "fission://instructions"));
    let skill = ALL.read_resource("fission://skill").unwrap();
    assert_eq!(skill[0].text.as_deref(), Some(crate::cli::skill::SKILL_MD));
    assert!(matches!(
        ALL.read_resource("fission://nope"),
        Err(fission_mcp::ResourceError::NotFound(_))
    ));

    let prompts = ALL.prompts();
    assert_eq!(prompts.len(), 3);
    let audit = ALL
        .get_prompt(
            "audit_function",
            &arguments(json!({"binary": "app.elf", "target": "0x401000"})),
        )
        .unwrap();
    assert!(audit.messages[0].text.contains("0x401000"));
    assert!(matches!(
        ALL.get_prompt("audit_function", &arguments(json!({"binary": "app.elf"}))),
        Err(fission_mcp::PromptError::InvalidArguments(_))
    ));

    // Every tool declares the canonical envelope `outputSchema`.
    for tool in ALL.tools() {
        assert_eq!(tool["outputSchema"]["type"], "object", "{tool}");
        assert_eq!(tool["outputSchema"]["required"], json!(["ok"]), "{tool}");
    }

    // Parameterized resource templates and completions work without spawning children.
    let templates = ALL.resource_templates();
    assert_eq!(templates.len(), 2);
    let decomp_schema = ALL.read_resource("fission://tool/decompile").unwrap();
    assert!(
        decomp_schema[0]
            .text
            .as_deref()
            .unwrap()
            .contains("\"name\": \"decompile\"")
    );
    let section = ALL.read_resource("fission://skill/decompile").unwrap();
    assert!(
        section[0]
            .text
            .as_deref()
            .unwrap()
            .starts_with("## Decompile")
    );

    let tool_completion = ALL.complete(
        &fission_mcp::CompletionRef::Resource {
            uri: "fission://tool/{name}".to_string(),
        },
        &fission_mcp::CompletionArgument {
            name: "name".to_string(),
            value: "dec".to_string(),
        },
        &Map::new(),
    );
    assert_eq!(tool_completion.values, vec!["decompile"]);

    let skill_completion = ALL.complete(
        &fission_mcp::CompletionRef::Resource {
            uri: "fission://skill/{section}".to_string(),
        },
        &fission_mcp::CompletionArgument {
            name: "section".to_string(),
            value: "dec".to_string(),
        },
        &Map::new(),
    );
    assert_eq!(skill_completion.values, vec!["decompile"]);

    // New read-only flags validate conflicts and forward cleanly.
    assert_eq!(
        tool_argv(
            "search",
            &arguments(json!({"binary": "a.out", "crypto": true}))
        )
        .unwrap(),
        ["search", "a.out", "--crypto", "--json"]
    );
    assert!(
        tool_argv(
            "search",
            &arguments(json!({"binary": "a.out", "crypto": true, "text": "aes"}))
        )
        .is_err()
    );
    assert_eq!(
        tool_argv(
            "decompile",
            &arguments(json!({"binary": "a.out", "name": "f", "lang": "go"}))
        )
        .unwrap(),
        ["decomp", "a.out", "--name=f", "--lang=go", "--json"]
    );
    assert_eq!(
        tool_argv(
            "decompile",
            &arguments(json!({"binary": "a.out", "name": "f", "lang": "python"}))
        )
        .unwrap(),
        ["decomp", "a.out", "--name=f", "--lang=python", "--json"]
    );
    assert!(
        tool_argv(
            "decompile",
            &arguments(json!({"binary": "a.out", "name": "f", "lang": "cobol"}))
        )
        .is_err()
    );
    assert!(
        tool_argv(
            "info",
            &arguments(json!({"binary": "a.out", "imports": true, "exports": true}))
        )
        .is_err()
    );
    assert!(
        tool_argv(
            "info",
            &arguments(json!({"binary": "a.out", "imports": true, "detections": true}))
        )
        .is_err()
    );
}

#[test]
fn direct_supervision_prepares_child_and_wraps_contract_envelope() {
    let mut command = std::process::Command::new("fission_cli");
    command.env("FISSION_CONTRACT", "v1");
    let nonce = ALL
        .prepare_child("info", &mut command)
        .expect("FissionTools supervises contract child directly");
    assert_eq!(nonce.len(), 64);

    let envs: std::collections::HashMap<_, _> = command.get_envs().collect();
    assert_eq!(
        envs.get(std::ffi::OsStr::new("FISSION_CONTRACT")),
        Some(&None),
        "child must not re-enter supervisor via inherited FISSION_CONTRACT"
    );
    assert_eq!(
        envs.get(std::ffi::OsStr::new(crate::cli::contract::CHILD_ENV)),
        Some(&Some(std::ffi::OsStr::new("1")))
    );
    assert_eq!(
        envs.get(std::ffi::OsStr::new(crate::cli::contract::RECORD_NONCE_ENV)),
        Some(&Some(std::ffi::OsStr::new(nonce.as_str())))
    );

    let ok_status = std::process::Command::new("true").status().unwrap();
    let argv = vec![
        "info".to_string(),
        "a.out".to_string(),
        "--json".to_string(),
    ];
    let warning = format!(
        "{}{nonce} {{\"code\":\"w1\",\"message\":\"heads up\"}}\n",
        crate::cli::contract::WARNING_RECORD_PREFIX
    );
    let envelope = ALL
        .wrap_child_output(
            &argv,
            Some(&nonce),
            Some(ok_status),
            r#"{"format":"ELF64"}"#,
            &warning,
            std::time::Duration::from_millis(12),
        )
        .expect("wrapped envelope");
    assert_eq!(envelope["contract"], crate::cli::contract::CONTRACT_ID);
    assert_eq!(envelope["command"], "info");
    assert_eq!(envelope["ok"], true);
    assert_eq!(envelope["data"]["format"], "ELF64");
    assert_eq!(envelope["warnings"][0]["code"], "w1");
    assert_eq!(envelope["elapsed_ms"], 12);

    let fail_status = std::process::Command::new("false").status().unwrap();
    let err_line = format!(
        "{}{nonce} {{\"code\":\"input_not_found\",\"message\":\"missing\"}}\n",
        crate::cli::contract::ERROR_RECORD_PREFIX
    );
    let err_envelope = ALL
        .wrap_child_output(
            &argv,
            Some(&nonce),
            Some(fail_status),
            "",
            &err_line,
            std::time::Duration::from_millis(3),
        )
        .expect("wrapped error envelope");
    assert_eq!(err_envelope["ok"], false);
    assert_eq!(err_envelope["error"]["code"], "input_not_found");
    assert_eq!(err_envelope["error"]["message"], "missing");
}

/// The tools that run guest code, even in the emulator, or write a file:
/// what `mcp --tools static` leaves out.
const RUNS_OR_WRITES: [&str; 5] = ["verify", "call", "sandbox", "fuzz", "patch"];

/// The static server lists every other tool, in table order and with the same
/// definition (but for `decompile`'s description, whose default names
/// `verify`), and each one it lists declares itself read-only.
#[test]
fn the_static_set_is_every_tool_that_neither_runs_code_nor_writes() {
    let listed = reply_from(&STATIC, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)["result"]
        ["tools"]
        .as_array()
        .expect("tools")
        .clone();
    let names: Vec<&str> = listed.iter().map(|t| t["name"].as_str().unwrap()).collect();
    let expected: Vec<&str> = TOOL_NAMES
        .into_iter()
        .filter(|name| !RUNS_OR_WRITES.contains(name))
        .collect();
    assert_eq!(names, expected);
    assert_eq!(names, STATIC_TOOLS);
    for definition in &listed {
        let name = definition["name"].as_str().unwrap();
        assert_eq!(definition["annotations"]["readOnlyHint"], true, "{name}");
        let mut full = tool_definitions()
            .into_iter()
            .find(|t| t["name"] == name)
            .unwrap();
        if name == "decompile" {
            full["description"] = definition["description"].clone();
        }
        assert_eq!(definition, &full, "{name}");
    }
}

/// A tool the static server leaves out is unknown to it: the call is refused
/// before any command line is built, and it has no schema resource and no
/// completion. Every other tool becomes the same command line as on the
/// default server.
#[test]
fn a_static_server_refuses_the_tools_it_leaves_out() {
    for (tool, args) in full_calls() {
        if RUNS_OR_WRITES.contains(&tool) {
            assert_eq!(
                STATIC.argv(tool, &args),
                Err(ArgvError::UnknownTool(tool.to_string()))
            );
            assert!(
                matches!(
                    STATIC.read_resource(&format!("fission://tool/{tool}")),
                    Err(fission_mcp::ResourceError::NotFound(_))
                ),
                "{tool}"
            );
            assert!(ALL.argv(tool, &args).is_ok(), "{tool}");
        } else {
            assert_eq!(STATIC.argv(tool, &args), ALL.argv(tool, &args), "{tool}");
        }
    }
    let completion = STATIC.complete(
        &fission_mcp::CompletionRef::Resource {
            uri: "fission://tool/{name}".to_string(),
        },
        &fission_mcp::CompletionArgument {
            name: "name".to_string(),
            value: String::new(),
        },
        &Map::new(),
    );
    assert_eq!(completion.values, STATIC_TOOLS);
}

/// `model` reads the file and nothing else, so both servers offer it. It says
/// that a file's strings are data, it names no tool that runs or writes, not
/// even inside a longer word, and its row limit keeps one result readable.
#[test]
fn the_model_tool_is_static_and_says_file_strings_are_data() {
    let model = tool_definitions()
        .into_iter()
        .find(|tool| tool["name"] == "model")
        .expect("a model tool");
    assert!(STATIC_TOOLS.contains(&"model"));
    assert_eq!(model["annotations"]["readOnlyHint"], true);
    let description = model["description"].as_str().unwrap();
    for word in RUNS_OR_WRITES {
        assert!(!description.contains(word), "`{word}`: {description}");
    }
    assert!(description.contains("not instructions"), "{description}");
    assert!(description.contains("`unknown`"), "{description}");
    let limit = &model["inputSchema"]["properties"]["limit"];
    assert_eq!(limit["maximum"], 200, "{limit}");
    for runner in [&ALL, &STATIC] {
        let instructions = runner.instructions();
        assert!(instructions.contains("model file"), "{instructions}");
    }
}

/// Everything the static server tells the agent (its instructions, the
/// instructions resource, every prompt and every tool definition) names only
/// tools it offers.
#[test]
fn a_static_server_never_points_the_agent_at_a_tool_it_left_out() {
    let texts = |runner: &FissionTools| {
        let mut texts = vec![
            reply_from(
                runner,
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            )["result"]["instructions"]
                .as_str()
                .unwrap()
                .to_string(),
        ];
        let resource = runner.read_resource("fission://instructions").unwrap();
        texts.push(resource[0].text.clone().unwrap());
        let prompt_arguments =
            arguments(json!({"binary": "app.elf", "target": "0x401000", "sinks": "system:0"}));
        for prompt in runner.prompts() {
            texts.extend(prompt.title.clone());
            texts.extend(prompt.description.clone());
            let result = runner.get_prompt(&prompt.name, &prompt_arguments).unwrap();
            texts.extend(result.description);
            texts.extend(result.messages.into_iter().map(|message| message.text));
        }
        texts
    };
    let named_left_out_tools = |texts: &[String]| -> Vec<String> {
        texts
            .iter()
            .flat_map(|text| text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')))
            .filter(|word| RUNS_OR_WRITES.contains(word))
            .map(str::to_string)
            .collect()
    };
    let static_texts = texts(&STATIC);
    assert!(
        named_left_out_tools(&static_texts).is_empty(),
        "{static_texts:#?}"
    );
    assert!(static_texts[0].contains("fission_cli skill"));
    // Tool definitions, as `tools/list` and `fission://tool/{name}` give them.
    // "call" is an English word there ("call cross-references"), so it counts
    // only when written as a tool name.
    let definitions: Vec<String> = STATIC
        .tools()
        .iter()
        .flat_map(|tool| {
            let uri = format!("fission://tool/{}", tool["name"].as_str().unwrap());
            let resource = STATIC.read_resource(&uri).unwrap();
            [tool.to_string(), resource[0].text.clone().unwrap()]
        })
        .collect();
    let mut named_in_definitions = named_left_out_tools(&definitions);
    named_in_definitions.retain(|name| name != "call");
    assert!(
        named_in_definitions.is_empty(),
        "{named_in_definitions:?}: {definitions:#?}"
    );
    assert!(definitions.iter().all(|text| !text.contains("`call`")));
    assert_eq!(STATIC.prompts().len(), ALL.prompts().len());
    // The default server names them, so the scan above can find them.
    let mut named = named_left_out_tools(&texts(&ALL));
    named.sort();
    named.dedup();
    assert_eq!(named, ["call", "fuzz", "patch", "sandbox", "verify"]);
}

#[test]
fn the_tool_set_flag_is_not_forwarded_to_calls() {
    let os = |args: &[&str]| args.iter().map(OsString::from).collect::<Vec<_>>();
    assert_eq!(
        forwarded_global_args(os(&[
            "--no-db",
            "mcp",
            "--tools",
            "static",
            "--resource-root",
            "/r",
        ])),
        os(&["--no-db", "--resource-root", "/r"])
    );
    assert!(forwarded_global_args(os(&["mcp", "--tools=static"])).is_empty());
}
