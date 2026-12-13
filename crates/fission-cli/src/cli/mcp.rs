//! `fission_cli mcp`: a Model Context Protocol server on stdio.
//!
//! Agents find tools through MCP servers. This one exposes the CLI's
//! production commands as MCP tools (the tables below name them, and
//! `docs/CLI.md` lists what is deliberately left out), and nothing else:
//! each tool call runs this same
//! binary as `fission_cli --contract v1 <command> ... --json` and returns that
//! envelope as the result. So a tool answers what the command answers, a crash
//! or a stuck function ends one child process instead of the server, and there
//! is no second rendering path to keep in step with the CLI. Design:
//! `docs/proposals/2026-12-04-agent-plugin-and-mcp.md`.
//!
//! The protocol, the call queue and the child-process supervisor live in the
//! `fission-mcp` crate, which has no analysis dependencies. This module owns
//! what is Fission's: the tool table, the command line each call becomes
//! (which must match the CLI's flags), the instructions, and the wiring of
//! this executable into the server.

use anyhow::{Context, Result};
use fission_mcp::{
    ArgvError, ChildCommand, DEFAULT_CALL_TIMEOUT_SECS, Server, ServerInfo, ToolRunner,
};
use serde_json::{Map, Value, json};
use std::ffi::OsString;
use std::time::Duration;

/// Shown to the agent at connection time. The full guide is `fission_cli skill`.
const INSTRUCTIONS: &str = "Fission decompiles ELF, PE and Mach-O binaries (x86 and x86-64 are the primary targets). \
Each tool runs one `fission_cli --contract v1 <command> --json` call and returns its JSON envelope: branch on `ok` and `error.code`, \
and read `error.hint` when a call fails. Addresses are hex virtual addresses such as 0x401230. \
Start with list_functions, then decompile by address or name, and follow callers and data with xrefs. \
The C is an estimate: confirm an answer-critical branch, width or loop bound with verify or the disassembly before relying on it. \
Other tools: disassemble, read_bytes, strings, search, whatis, types, callgraph, leads, identify, similar, program_metadata, raw_pcode, pcode_stages, api, languages, resources_status, db_query and evidence_explain read; \
call, sandbox and fuzz run guest code ONLY inside Fission's emulator, never natively, under an instruction budget; patch writes a new file and never overwrites one. \
`fission_cli skill` prints the full guide, including the commands that are not tools (debug, script, quotient, db and fid writes).";

/// Per-item fields left out of `decompile` results: optional, untyped
/// structuring telemetry (`docs/schemas/cli-decomp-data.v1.schema.json`).
/// For the README's 28-byte `sum_to` they take the envelope from 24,095 bytes
/// to 1,194; an agent pays for every byte in its context and has no use for
/// them.
const DECOMP_TELEMETRY_FIELDS: &[&str] = &["preview_build_stats", "preview_hint_stats"];

const ADDRESS_DESCRIPTION: &str = "Hex virtual address, e.g. 0x401230";

/// The tools, as `tools/list` returns them. The properties of each
/// `inputSchema` are also the only argument keys `tool_argv` accepts.
fn tool_definitions() -> Vec<Value> {
    let binary = json!({
        "type": "string",
        "description": "Path to the binary (ELF, PE or Mach-O), absolute or relative to the server's working directory"
    });
    let read_only = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });
    let mut tools = vec![
        json!({
            "name": "info",
            "title": "Binary info",
            "description": "Format, architecture, language ID, compiler and entry point of a binary. Call it first to check that Fission can load the file.",
            "inputSchema": {
                "type": "object",
                "properties": { "binary": binary },
                "required": ["binary"],
                "additionalProperties": false
            },
            "annotations": read_only,
        }),
        json!({
            "name": "list_functions",
            "title": "List functions",
            "description": "The functions Fission discovered, each with `address` (hex), `name`, `size`, `kind` and `origin`. On a stripped binary names are empty or `sub_<address>`; select by address and size instead.",
            "inputSchema": {
                "type": "object",
                "properties": { "binary": binary },
                "required": ["binary"],
                "additionalProperties": false
            },
            "annotations": read_only,
        }),
        json!({
            "name": "decompile",
            "title": "Decompile a function",
            "description": "Decompile one function to C. Give exactly one of `address` (the function's entry) or `name` (exact, as list_functions prints it). The result item has `code`, `variables`, `line_mappings` (printed line to instruction addresses), `globals`, `frame` and `declared_callees`; a failed item has `error` and `fell_back: true`. The C is an estimate: confirm answer-critical details with verify.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "binary": binary,
                    "address": { "type": "string", "description": ADDRESS_DESCRIPTION },
                    "name": { "type": "string", "description": "Exact function name, as list_functions prints it" },
                    "timeout_ms": { "type": "integer", "minimum": 1, "description": "Time limit for this function; a function that hits it fails with function_timeout" }
                },
                "required": ["binary"],
                "additionalProperties": false
            },
            "annotations": read_only,
        }),
        json!({
            "name": "xrefs",
            "title": "Cross-references",
            "description": "Cross-references. `to`: every reference that points at this address (who calls a function, which code reads a string or global). `function`: the references made from the function with this entry. Give at least one.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "binary": binary,
                    "to": { "type": "string", "description": ADDRESS_DESCRIPTION },
                    "function": { "type": "string", "description": "Function entry, as a hex virtual address" }
                },
                "required": ["binary"],
                "additionalProperties": false
            },
            "annotations": read_only,
        }),
        json!({
            "name": "verify",
            "title": "Verify decompiled code",
            "description": "Check that a function's decompiled code computes what its machine code computes. Tiers: concrete (fixed inputs, earlier against later tree), ground-truth (runs the machine code in Fission's emulator on seeded inputs and compares return values), symbolic (solver proof, loop-free functions only), all (the default). Nothing runs natively, and the emulator has no host filesystem access. Report the number of runs checked next to any verdict; a divergence carries the inputs and the seed that reproduce it.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "binary": binary,
                    "address": { "type": "string", "description": "Function entry, as a hex virtual address" },
                    "tier": { "type": "string", "enum": ["concrete", "ground-truth", "symbolic", "all"] },
                    "runs": { "type": "integer", "minimum": 1, "description": "Ground-truth runs" },
                    "seed": { "type": "integer", "minimum": 0, "description": "Seed for the ground-truth inputs" }
                },
                "required": ["binary", "address"],
                "additionalProperties": false
            },
            "annotations": read_only,
        }),
    ];
    tools.extend(more_tool_definitions(&binary, &read_only));
    tools
}

// Limits the tools enforce, in the schema and again in `tool_argv`. The
// emulator tools always pass a budget, so a call that omits one still ends.
const MAX_DISASM_COUNT: u64 = 2_000;
const MAX_READ_BYTES: u64 = 65_536;
const MAX_SEARCH_LIMIT: u64 = 10_000;
const DEFAULT_STRINGS_MIN_LEN: u64 = 8;
const MAX_LIFT_BYTES: u64 = 65_536;
const MAX_LIFT_INSTRUCTIONS: u64 = 4_096;
const MAX_LEADS_DEPTH: u64 = 16;
const MAX_LEADS_FLOWS: u64 = 256;
const MAX_SIMILAR_TOP: u64 = 100;
/// Instructions one emulated `call` may retire (the CLI default is 1,000,000).
const MAX_CALL_INSTRUCTIONS: u64 = 50_000_000;
const MAX_CALL_ARGS: usize = 16;
const DEFAULT_SANDBOX_INSTRUCTIONS: u64 = 10_000_000;
const MAX_SANDBOX_INSTRUCTIONS: u64 = 100_000_000;
const DEFAULT_SANDBOX_TIMEOUT_MS: u64 = 60_000;
const MAX_SANDBOX_TIMEOUT_MS: u64 = 600_000;
const MAX_SANDBOX_ARGV: usize = 32;
const MAX_SANDBOX_SYM_STEPS: u64 = 4_096;
/// Passed to every tool that runs guest code (`verify` needs no flag: its
/// emulator harness starts with host files denied). Not a tool property: an
/// agent cannot turn it off, so the emulated program never reaches the host's
/// files.
const HOST_FILES_DENY: &str = "--host-files=deny";
/// Environment variables that make the emulator map host files (the dynamic
/// loader and its libraries) while it loads an image. A tool child never
/// inherits them from the server's environment, whatever the operator set.
const HOST_FILE_ENV_VARS: &[&str] = &[
    "FISSION_ENABLE_DYNLINK",
    "FISSION_LD_SO",
    "FISSION_LIB_PATH",
    "FISSION_LAZY_BIND",
];
const DEFAULT_FUZZ_EXECS: u64 = 20_000;
/// A small function runs about 100,000 executions a second, so this is
/// seconds of work for one, and still ends at the call timeout for a heavy one.
const MAX_FUZZ_EXECS: u64 = 1_000_000;
const MAX_FUZZ_INSTRUCTIONS: u64 = 1_000_000;
const MAX_FUZZ_INPUT_LEN: u64 = 65_536;
const MAX_FUZZ_MINIMIZE_EXECS: u64 = 50_000;
const MAX_PATCH_BYTES: u64 = 4_096;

fn text_property(description: &str) -> Value {
    json!({ "type": "string", "description": description })
}

fn integer_property(description: &str, minimum: u64, maximum: Option<u64>) -> Value {
    let mut property = json!({ "type": "integer", "minimum": minimum, "description": description });
    if let Some(maximum) = maximum {
        property["maximum"] = json!(maximum);
    }
    property
}

fn flag_property(description: &str) -> Value {
    json!({ "type": "boolean", "description": description })
}

fn list_property(description: &str, max_items: usize) -> Value {
    json!({
        "type": "array",
        "items": { "type": "string", "minLength": 1 },
        "maxItems": max_items,
        "description": description
    })
}

fn enum_property(description: &str, values: &[&str]) -> Value {
    json!({ "type": "string", "enum": values, "description": description })
}

fn tool(
    name: &str,
    title: &str,
    description: &str,
    properties: Vec<(&str, Value)>,
    required: &[&str],
    annotations: &Value,
) -> Value {
    let properties: Map<String, Value> = properties
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect();
    json!({
        "name": name,
        "title": title,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false
        },
        "annotations": annotations,
    })
}

/// The tools after the first five: more read-only views, the emulated runs,
/// and `patch`.
fn more_tool_definitions(binary: &Value, read_only: &Value) -> Vec<Value> {
    // Guest code runs only in Fission's emulator: nothing is written on the
    // host, and a call with the same arguments gives the same answer.
    let emulated = read_only.clone();
    let mut emulated_nondeterministic = read_only.clone();
    emulated_nondeterministic["idempotentHint"] = json!(false);
    // Writes one new file, never replaces or removes one.
    let writes_new_file = json!({
        "readOnlyHint": false,
        "destructiveHint": false,
        "idempotentHint": false,
        "openWorldHint": false
    });
    let emulator_note = "Guest code runs only inside Fission's emulator, never natively on this host, and through this server it has no host filesystem access: it can read only the binary itself and the input this tool gives it. Use it only on binaries you are allowed to execute.";
    let address = text_property;
    let b = || binary.clone();
    let lift_properties = |extra: Vec<(&'static str, Value)>| {
        let mut properties = vec![
            ("binary", b()),
            (
                "address",
                address(
                    "Function entry, or an address inside the function, as a hex virtual address",
                ),
            ),
            (
                "max_bytes",
                integer_property(
                    "Maximum bytes to read from the function body",
                    1,
                    Some(MAX_LIFT_BYTES),
                ),
            ),
            (
                "instruction_limit",
                integer_property(
                    "Maximum instructions to decode",
                    1,
                    Some(MAX_LIFT_INSTRUCTIONS),
                ),
            ),
        ];
        properties.extend(extra);
        properties
    };

    vec![
        tool(
            "disassemble",
            "Disassemble",
            "Disassemble `count` instructions from `address`, or the whole function that contains it with `function: true`. Each instruction has its address, bytes and text.",
            vec![
                ("binary", b()),
                ("address", address(ADDRESS_DESCRIPTION)),
                (
                    "function",
                    flag_property(
                        "Decode the whole containing function instead of `count` instructions",
                    ),
                ),
                (
                    "count",
                    integer_property(
                        "Instructions to disassemble (default 20)",
                        1,
                        Some(MAX_DISASM_COUNT),
                    ),
                ),
            ],
            &["binary", "address"],
            read_only,
        ),
        tool(
            "read_bytes",
            "Read bytes at an address",
            "Hex dump of the bytes stored at a virtual address, with the section they belong to: the table an instruction indexes, a struct's layout, what a data reference points at.",
            vec![
                ("binary", b()),
                ("address", address(ADDRESS_DESCRIPTION)),
                (
                    "count",
                    integer_property("Bytes to show (default 256)", 1, Some(MAX_READ_BYTES)),
                ),
            ],
            &["binary", "address"],
            read_only,
        ),
        tool(
            "strings",
            "Extract strings",
            &format!(
                "Printable strings of the binary image with their addresses. `min_len` defaults to {DEFAULT_STRINGS_MIN_LEN} here to keep the result small; narrow further with `contains` or `sections`. The command has no result limit, so a very large binary can exceed the 8 MiB result cap and fail. `xrefs` adds the functions that reference each string; `context` adds reference evidence and one-hop callers and callees."
            ),
            vec![
                ("binary", b()),
                (
                    "min_len",
                    integer_property("Minimum string length", 1, None),
                ),
                (
                    "contains",
                    text_property("Keep strings containing this literal text (case-sensitive)"),
                ),
                (
                    "sections",
                    list_property("Keep only strings in these sections, e.g. .rdata", 16),
                ),
                (
                    "xrefs",
                    flag_property("Also report which functions reference each string"),
                ),
                (
                    "context",
                    flag_property("Include reference evidence and one-hop callers and callees"),
                ),
            ],
            &["binary"],
            read_only,
        ),
        tool(
            "search",
            "Search for bytes, text or a value",
            "Find where a byte pattern, ASCII text or a value occurs: a magic constant, a crypto table, a signature, a pointer to an address you know. Give exactly one of `bytes`, `text` or `value`. `value` matches its little- and big-endian encodings.",
            vec![
                ("binary", b()),
                (
                    "bytes",
                    text_property("Hex bytes, `??` for any byte, e.g. \"48 8b ?? 24\""),
                ),
                ("text", text_property("Literal ASCII text")),
                (
                    "value",
                    text_property("A value, hex (0x140004000) or decimal"),
                ),
                (
                    "value_size",
                    integer_property(
                        "Width in bytes for `value` (default: try 4 and 8)",
                        1,
                        Some(8),
                    ),
                ),
                ("sections", list_property("Restrict to these sections", 16)),
                (
                    "limit",
                    integer_property(
                        "Stop after this many matches (default 100)",
                        1,
                        Some(MAX_SEARCH_LIMIT),
                    ),
                ),
                (
                    "xrefs",
                    flag_property("Also report which functions reference each match"),
                ),
            ],
            &["binary"],
            read_only,
        ),
        tool(
            "whatis",
            "What is at an address",
            "The function containing an address, its section or memory block, the symbols and relocations there, and the DWARF source line.",
            vec![("binary", b()), ("address", address(ADDRESS_DESCRIPTION))],
            &["binary", "address"],
            read_only,
        ),
        tool(
            "types",
            "Recovered types",
            "The types (classes, structs, enums) the loader recovered from the binary's own metadata: C++ RTTI, DWARF, PDB, Go, Objective-C, Swift, Rust vtables and header structures. Each says which analysis produced it.",
            vec![
                ("binary", b()),
                (
                    "source",
                    text_property(
                        "Only types from this analysis: cpp_rtti, dwarf, pdb, go, rust_vtable, objc, swift, pe_header, elf_header, te_header",
                    ),
                ),
                (
                    "name",
                    text_property("Only types whose name contains this (case-insensitive)"),
                ),
            ],
            &["binary"],
            read_only,
        ),
        tool(
            "callgraph",
            "Call graph",
            "Callers and callees per function, aggregated from call cross-references. Give `function` to get one function and its immediate relationships; the whole graph of a large binary is big.",
            vec![
                ("binary", b()),
                (
                    "function",
                    address(
                        "Only this function entry and its immediate relationships, as a hex virtual address",
                    ),
                ),
            ],
            &["binary"],
            read_only,
        ),
        tool(
            "leads",
            "Source-to-sink call leads",
            "Calls to dangerous sink imports (system, popen, exec*, strcpy, sprintf, memcpy, ...) with where each argument came from (a literal, a constant, the caller's parameter N, a call's result, a local buffer, or unknown), followed up to input-source imports (recv, read, fgets, getenv, ...). A lead list for manual review, never a vulnerability verdict; a budget ends a flow as `truncated`.",
            vec![
                ("binary", b()),
                (
                    "sinks",
                    list_property(
                        "Add a sink: NAME (argument slot 0) or NAME:SLOT[,SLOT...]",
                        64,
                    ),
                ),
                (
                    "sources",
                    list_property(
                        "Add a source: NAME or NAME:ret (taints the return value), or NAME:outN (fills the buffer in slot N)",
                        64,
                    ),
                ),
                (
                    "no_default_sinks",
                    flag_property("Leave out the built-in sink table"),
                ),
                (
                    "no_default_sources",
                    flag_property("Leave out the built-in source table"),
                ),
                (
                    "max_depth",
                    integer_property(
                        "Caller hops followed from a parameter (default 4)",
                        1,
                        Some(MAX_LEADS_DEPTH),
                    ),
                ),
                (
                    "max_flows",
                    integer_property(
                        "Flows reported per sink call site (default 16)",
                        1,
                        Some(MAX_LEADS_FLOWS),
                    ),
                ),
                (
                    "max_callers",
                    integer_property(
                        "Callers followed per hop (default 16)",
                        1,
                        Some(MAX_LEADS_FLOWS),
                    ),
                ),
            ],
            &["binary"],
            read_only,
        ),
        tool(
            "identify",
            "Identify library functions",
            "Match functions against the bundled Ghidra FID signature databases and name the library functions that were statically linked in. x86-64 only; a missed identification is more likely than a wrong one.",
            vec![
                ("binary", b()),
                (
                    "function",
                    address("Identify only this function entry, as a hex virtual address"),
                ),
            ],
            &["binary"],
            read_only,
        ),
        tool(
            "similar",
            "Similar functions",
            "Fuzzy structural similarity: functions that are alike but not byte-identical (another compiler or optimisation level, a renamed duplicate, a patched version). Query only: without `index` functions are compared within the binary; `index` queries an existing index file. Never builds or updates an index.",
            vec![
                ("binary", b()),
                (
                    "function",
                    address(
                        "Report similarity for only this function entry, as a hex virtual address",
                    ),
                ),
                (
                    "top",
                    integer_property(
                        "Matches reported per function (default 5)",
                        1,
                        Some(MAX_SIMILAR_TOP),
                    ),
                ),
                (
                    "index",
                    text_property("Path to an existing similarity index file to query"),
                ),
            ],
            &["binary"],
            read_only,
        ),
        tool(
            "program_metadata",
            "Program metadata snapshot",
            "Fission's typed whole-program metadata: memory blocks, functions, symbols and relocations, each with provenance, deterministic. Large for a big binary.",
            vec![("binary", b())],
            &["binary"],
            read_only,
        ),
        tool(
            "raw_pcode",
            "Raw p-code of a function",
            "The SLEIGH-lifted p-code of the function that starts at or contains an address, before any decompiler pass. For checking what an instruction does, or why a function does not decompile.",
            lift_properties(vec![(
                "continue_past_indirect",
                flag_property("Continue past indirect branches while lifting"),
            )]),
            &["binary", "address"],
            read_only,
        ),
        tool(
            "pcode_stages",
            "Decompiler stage diagnostics",
            "Decode, raw p-code, NIR, normalization, structuring and render status for one function, so a failure can be placed in a stage. A diagnostic; `decompile` is the answer.",
            lift_properties(vec![(
                "strict_indirect_stop",
                flag_property(
                    "Stop at indirect branches instead of continuing through the function body",
                ),
            )]),
            &["binary", "address"],
            read_only,
        ),
        tool(
            "api",
            "Look up an API prototype",
            "The prototype of a known API (Windows API, C runtime) from the bundled type library: return type, parameter names and types, variadic or not. Needs no binary.",
            vec![
                (
                    "name",
                    text_property("Function name, e.g. CreateFileW or memcpy"),
                ),
                (
                    "bits32",
                    flag_property("Use the 32-bit library instead of the 64-bit one"),
                ),
            ],
            &["name"],
            read_only,
        ),
        tool(
            "languages",
            "SLEIGH languages",
            "The language IDs this build can lift (the values `info` reports and the CLI's --language flag takes). Needs no binary.",
            vec![(
                "processor",
                text_property(
                    "Only languages whose processor name contains this (case-insensitive), e.g. arm or x86",
                ),
            )],
            &[],
            read_only,
        ),
        tool(
            "resources_status",
            "Resource bundle status",
            "Which resource bundle roots this server found and which signature, type and data files resolved. Check it when identify or types find nothing. Needs no binary.",
            vec![],
            &[],
            read_only,
        ),
        tool(
            "db_query",
            "Read the analysis database",
            "Read the names, signatures, notes, breakpoints and watchpoints recorded for a binary with `fission_cli db`. `show`: everything recorded. `history`: the reversible edits. `diff`: compare with the decisions of another project file (`other`). Reads only; edits stay on the command line.",
            vec![
                ("binary", b()),
                (
                    "query",
                    enum_property("What to read", &["show", "history", "diff"]),
                ),
                (
                    "other",
                    text_property("For `diff`: the other project file for the same binary"),
                ),
            ],
            &["binary", "query"],
            read_only,
        ),
        tool(
            "evidence_explain",
            "Explain indirect targets",
            "A function's indirect calls and jumps: the targets the static lift connected and the targets recorded runs observed, each with its provenance. Observed targets are not all possible targets, so every set is reported as open. Reads an existing evidence file; building one stays on the command line.",
            vec![
                ("binary", b()),
                (
                    "address",
                    address("An address in the function, as a hex virtual address"),
                ),
                ("store", text_property("Path to an existing evidence file")),
            ],
            &["binary", "address", "store"],
            read_only,
        ),
        tool(
            "call",
            "Call a function in the emulator",
            &format!(
                "Call one function with chosen integer arguments and report how it ended. The image is loaded fresh for every call, the function is entered in the calling convention's argument slots, and the run ends when it returns. Give exactly one of `address` or `name`. With `stub_calls` every call the function makes is stopped, its arguments recorded and that value returned, and the report lists those calls and every byte stored outside the function's stack frame. {emulator_note} The instruction budget `max_inst` is capped at {MAX_CALL_INSTRUCTIONS}."
            ),
            vec![
                ("binary", b()),
                (
                    "address",
                    address("Function entry, as a hex virtual address"),
                ),
                (
                    "name",
                    text_property("Exact function name, as list_functions prints it"),
                ),
                (
                    "args",
                    list_property(
                        "Integer arguments in order: decimal, 0x hex or negative",
                        MAX_CALL_ARGS,
                    ),
                ),
                (
                    "stub_calls",
                    text_property(
                        "Stop at every call the function makes and return this value instead of running the callee (decimal, 0x hex or negative)",
                    ),
                ),
                (
                    "max_inst",
                    integer_property(
                        "Instruction budget (default 1000000)",
                        1,
                        Some(MAX_CALL_INSTRUCTIONS),
                    ),
                ),
            ],
            &["binary"],
            &emulated,
        ),
        tool(
            "sandbox",
            "Run a program in the emulator",
            &format!(
                "Run the whole program from its entry point in the emulator and report its behaviour: the syscalls and library calls with arguments, how it ended, and with `taint` or `coverage` where its input went and which code ran. `args` is argv after argv[0]; `stdin` is what the program reads. With `sym_explore` the stdin is symbolic and the report lists the inputs that drive each path, to `find` and away from `avoid`. {emulator_note} This tool never writes a file or takes or restores snapshots, and the server strips the dynamic-loader environment variables (FISSION_ENABLE_DYNLINK, FISSION_LD_SO, FISSION_LIB_PATH, FISSION_LAZY_BIND) from its children, so no host dynamic loader or library is mapped. `max_inst` defaults to {DEFAULT_SANDBOX_INSTRUCTIONS} (cap {MAX_SANDBOX_INSTRUCTIONS}) and `timeout_ms` to {DEFAULT_SANDBOX_TIMEOUT_MS}. A call that outlives the server's {DEFAULT_CALL_TIMEOUT_SECS} second limit is stopped; raise FISSION_MCP_CALL_TIMEOUT_SECS in the server's environment for longer runs."
            ),
            vec![
                ("binary", b()),
                (
                    "args",
                    list_property("argv[1..] for the guest program", MAX_SANDBOX_ARGV),
                ),
                (
                    "stdin",
                    text_property("Text the program reads from standard input"),
                ),
                (
                    "max_inst",
                    integer_property("Instruction budget", 1, Some(MAX_SANDBOX_INSTRUCTIONS)),
                ),
                (
                    "timeout_ms",
                    integer_property(
                        "Wall-clock limit for the run, in milliseconds",
                        1,
                        Some(MAX_SANDBOX_TIMEOUT_MS),
                    ),
                ),
                (
                    "taint",
                    flag_property("Track where input from read, recvfrom and getrandom flows"),
                ),
                (
                    "coverage",
                    flag_property(
                        "Also report which blocks, instructions and bytes the run reached",
                    ),
                ),
                (
                    "sym_explore",
                    flag_property("Explore paths with stdin symbolic"),
                ),
                (
                    "find",
                    address(
                        "With sym_explore: a path reaching this address is found, as a hex virtual address",
                    ),
                ),
                (
                    "avoid",
                    list_property(
                        "With find: a path reaching one of these hex addresses is dropped",
                        64,
                    ),
                ),
                (
                    "sym_max_steps",
                    integer_property(
                        "With sym_explore: rounds of stepping every live path (default 64)",
                        1,
                        Some(MAX_SANDBOX_SYM_STEPS),
                    ),
                ),
            ],
            &["binary"],
            &emulated_nondeterministic,
        ),
        tool(
            "fuzz",
            "Fuzz a function or program in the emulator",
            &format!(
                "Coverage-guided fuzzing inside Fission's emulator. With `address` or `name` one function is called per execution with the input in guest memory (arguments from `args`: `ptr` the input's address, `len` its length, or a number; default `ptr`, `len`); without them the whole program runs from its entry point and reads the input from stdin (or the guest file `file`, with `argv`). A crash is a guest fault, minimized and replayed; a timeout is the instruction budget, never wall-clock time; one `seed` gives one result. The result lists crashes (kind, pc, input, minimized input), the corpus size and the coverage. {emulator_note} Nothing is written on the host: there is no output directory. `execs` defaults to {DEFAULT_FUZZ_EXECS} and is capped at {MAX_FUZZ_EXECS}, about 100,000 executions a second for a small function; a call that outlives the server's 120 second limit is stopped, so raise FISSION_MCP_CALL_TIMEOUT_SECS in the server's environment for larger runs. A build without the `fuzz` cargo feature (on by default) answers with an error saying so."
            ),
            vec![
                ("binary", b()),
                (
                    "address",
                    address("Fuzz the function at this entry, as a hex virtual address"),
                ),
                (
                    "name",
                    text_property("Fuzz the function with this exact name"),
                ),
                (
                    "args",
                    list_property(
                        "Function arguments in order: `ptr`, `len` or an integer",
                        MAX_CALL_ARGS,
                    ),
                ),
                (
                    "stdin",
                    flag_property("Whole program: the input is its stdin (the default)"),
                ),
                (
                    "file",
                    text_property("Whole program: the input is the guest file at this path"),
                ),
                (
                    "argv",
                    list_property("Whole program: arguments after argv[0]", MAX_SANDBOX_ARGV),
                ),
                (
                    "seed",
                    integer_property("Seed of every random choice (default 0)", 0, None),
                ),
                (
                    "execs",
                    integer_property("Search executions", 1, Some(MAX_FUZZ_EXECS)),
                ),
                (
                    "max_inst",
                    integer_property(
                        "Guest instructions one execution may retire before it is a timeout (default 100000)",
                        1,
                        Some(MAX_FUZZ_INSTRUCTIONS),
                    ),
                ),
                (
                    "max_len",
                    integer_property(
                        "Longest input generated (default 4096)",
                        1,
                        Some(MAX_FUZZ_INPUT_LEN),
                    ),
                ),
                (
                    "dict",
                    text_property(
                        "Host path of a dictionary file to read: one token per line, `hex:` prefix for hex bytes, `#` comments",
                    ),
                ),
                (
                    "feedback",
                    enum_property(
                        "What decides which inputs are kept (default coverage)",
                        &["coverage", "none", "random"],
                    ),
                ),
                (
                    "no_cmplog",
                    flag_property("Turn off the comparison-operand stage"),
                ),
                ("stop_on_crash", flag_property("Stop at the first crash")),
                (
                    "snapshot_at",
                    address(
                        "Whole program: run to this address once and fuzz from there, as a hex virtual address",
                    ),
                ),
                (
                    "minimize_execs",
                    integer_property(
                        "Executions each crash's minimization may spend (default 4096)",
                        1,
                        Some(MAX_FUZZ_MINIMIZE_EXECS),
                    ),
                ),
            ],
            &["binary"],
            &emulated,
        ),
        tool(
            "patch",
            "Patch bytes into a new file",
            &format!(
                "Change bytes at an address and write the result to a NEW file; the input is never modified and an existing `output` is never overwritten (the call fails instead). Give exactly one of `bytes` (hex) or `nop` (count of the architecture's NOP). Without `output` nothing is written and the change is only reported, so check it first. An address the file does not store bytes for, such as .bss, is refused. A patched PE keeps its old checksum and loses any signature. At most {MAX_PATCH_BYTES} bytes."
            ),
            vec![
                ("binary", b()),
                (
                    "address",
                    address("Virtual address to change, as a hex virtual address"),
                ),
                (
                    "bytes",
                    text_property("Replacement bytes as hex, e.g. \"31 c0 c3\" or 31c0c3"),
                ),
                (
                    "nop",
                    integer_property(
                        "Replace this many bytes with the architecture's NOP",
                        1,
                        Some(MAX_PATCH_BYTES),
                    ),
                ),
                (
                    "output",
                    text_property("Path of the new patched file; must not exist"),
                ),
            ],
            &["binary", "address"],
            &writes_new_file,
        ),
    ]
}

struct ToolArguments<'a> {
    map: &'a Map<String, Value>,
    /// The tool's `inputSchema.properties`: where each argument's bounds live,
    /// so the schema an agent reads and the limit this enforces cannot differ.
    properties: &'a Map<String, Value>,
}

impl ToolArguments<'_> {
    /// One schema field of one property (`Null` when absent).
    fn bound(&self, key: &str, field: &str) -> &Value {
        self.properties
            .get(key)
            .and_then(|property| property.get(field))
            .unwrap_or(&Value::Null)
    }

    fn string(&self, key: &str) -> Result<Option<&str>, ArgvError> {
        let text = match self.map.get(key) {
            None | Some(Value::Null) => return Ok(None),
            Some(Value::String(text)) if !text.is_empty() => text.as_str(),
            Some(Value::String(_)) => {
                return Err(ArgvError::InvalidArguments(format!(
                    "`{key}` must not be empty"
                )));
            }
            Some(other) => {
                return Err(ArgvError::InvalidArguments(format!(
                    "`{key}` must be a string, got {other}"
                )));
            }
        };
        if let Some(allowed) = self.bound(key, "enum").as_array()
            && !allowed.iter().any(|value| value == text)
        {
            let allowed: Vec<&str> = allowed.iter().filter_map(Value::as_str).collect();
            return Err(ArgvError::InvalidArguments(format!(
                "`{key}` must be one of {}, got `{text}`",
                allowed.join(", ")
            )));
        }
        Ok(Some(text))
    }

    /// A non-negative integer within the schema's `minimum` and `maximum`.
    fn integer(&self, key: &str) -> Result<Option<u64>, ArgvError> {
        let value = match self.map.get(key) {
            None | Some(Value::Null) => return Ok(None),
            Some(value) => value.as_u64().ok_or_else(|| {
                ArgvError::InvalidArguments(format!(
                    "`{key}` must be a non-negative integer, got {value}"
                ))
            })?,
        };
        if let Some(minimum) = self.bound(key, "minimum").as_u64()
            && value < minimum
        {
            return Err(ArgvError::InvalidArguments(format!(
                "`{key}` must be at least {minimum}, got {value}"
            )));
        }
        if let Some(maximum) = self.bound(key, "maximum").as_u64()
            && value > maximum
        {
            return Err(ArgvError::InvalidArguments(format!(
                "`{key}` must be at most {maximum}, got {value}"
            )));
        }
        Ok(Some(value))
    }

    /// `true` only when the argument is the JSON `true`; `false` and absent
    /// both leave the flag off.
    fn flag(&self, key: &str) -> Result<bool, ArgvError> {
        match self.map.get(key) {
            None | Some(Value::Null) => Ok(false),
            Some(Value::Bool(value)) => Ok(*value),
            Some(other) => Err(ArgvError::InvalidArguments(format!(
                "`{key}` must be true or false, got {other}"
            ))),
        }
    }

    /// An array of non-empty strings, at most the schema's `maxItems`.
    fn strings(&self, key: &str) -> Result<Vec<&str>, ArgvError> {
        let items = match self.map.get(key) {
            None | Some(Value::Null) => return Ok(Vec::new()),
            Some(Value::Array(items)) => items,
            Some(other) => {
                return Err(ArgvError::InvalidArguments(format!(
                    "`{key}` must be an array of strings, got {other}"
                )));
            }
        };
        if let Some(maximum) = self.bound(key, "maxItems").as_u64()
            && items.len() as u64 > maximum
        {
            return Err(ArgvError::InvalidArguments(format!(
                "`{key}` takes at most {maximum} items, got {}",
                items.len()
            )));
        }
        items
            .iter()
            .map(|item| match item {
                Value::String(text) if !text.is_empty() => Ok(text.as_str()),
                other => Err(ArgvError::InvalidArguments(format!(
                    "`{key}` must hold non-empty strings, got {other}"
                ))),
            })
            .collect()
    }

    /// A path as one argv word that cannot be read as a flag.
    fn path(&self, key: &str) -> Result<Option<String>, ArgvError> {
        Ok(self.string(key)?.map(|path| {
            if path.starts_with('-') {
                format!("./{path}")
            } else {
                path.to_string()
            }
        }))
    }

    /// The binary path as one argv word that cannot be read as a flag.
    fn binary(&self) -> Result<String, ArgvError> {
        self.path("binary")?
            .ok_or_else(|| ArgvError::InvalidArguments("`binary` is required".to_string()))
    }

    fn required_string(&self, key: &str) -> Result<&str, ArgvError> {
        self.string(key)?
            .ok_or_else(|| ArgvError::InvalidArguments(format!("`{key}` is required")))
    }
}

/// `--flag=value` keeps a value that starts with `-` from being read as a flag.
fn flag(name: &str, value: impl std::fmt::Display) -> String {
    format!("--{name}={value}")
}

fn invalid(message: impl Into<String>) -> ArgvError {
    ArgvError::InvalidArguments(message.into())
}

/// `--name=value` for an optional integer argument.
fn push_integer(
    argv: &mut Vec<String>,
    args: &ToolArguments,
    key: &str,
    option: &str,
) -> Result<(), ArgvError> {
    if let Some(value) = args.integer(key)? {
        argv.push(flag(option, value));
    }
    Ok(())
}

/// `--name=value` for an optional string argument.
fn push_string(
    argv: &mut Vec<String>,
    args: &ToolArguments,
    key: &str,
    option: &str,
) -> Result<(), ArgvError> {
    if let Some(value) = args.string(key)? {
        argv.push(flag(option, value));
    }
    Ok(())
}

/// `--name` when the boolean argument is true.
fn push_flag(
    argv: &mut Vec<String>,
    args: &ToolArguments,
    key: &str,
    option: &str,
) -> Result<(), ArgvError> {
    if args.flag(key)? {
        argv.push(format!("--{option}"));
    }
    Ok(())
}

/// `--name=item` once per item of an array argument.
fn push_each(
    argv: &mut Vec<String>,
    args: &ToolArguments,
    key: &str,
    option: &str,
) -> Result<(), ArgvError> {
    for item in args.strings(key)? {
        argv.push(flag(option, item));
    }
    Ok(())
}

/// The command line (after `--contract v1`) for one tool call.
fn tool_argv(tool: &str, arguments: &Map<String, Value>) -> Result<Vec<String>, ArgvError> {
    let definitions = tool_definitions();
    let definition = definitions
        .iter()
        .find(|definition| definition["name"] == tool)
        .ok_or_else(|| ArgvError::UnknownTool(tool.to_string()))?;
    let known = definition["inputSchema"]["properties"]
        .as_object()
        .expect("every tool has properties");
    let mut unknown: Vec<&str> = arguments
        .keys()
        .map(String::as_str)
        .filter(|key| !known.contains_key(*key))
        .collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        let mut accepted: Vec<&str> = known.keys().map(String::as_str).collect();
        accepted.sort_unstable();
        return Err(ArgvError::InvalidArguments(format!(
            "unknown argument(s) {} for `{tool}`; it takes {}",
            unknown.join(", "),
            accepted.join(", ")
        )));
    }

    let args = ToolArguments {
        map: arguments,
        properties: known,
    };
    // Words after a `--`, which must come last: the guest's own argv.
    let mut guest_argv: Vec<String> = Vec::new();
    let mut argv = match tool {
        "info" => vec!["info".to_string(), args.binary()?],
        "list_functions" => vec!["list".to_string(), args.binary()?],
        "decompile" => {
            let mut argv = vec!["decomp".to_string(), args.binary()?];
            match (args.string("address")?, args.string("name")?) {
                (Some(address), None) => argv.push(flag("addr", address)),
                (None, Some(name)) => argv.push(flag("name", name)),
                _ => {
                    return Err(ArgvError::InvalidArguments(
                        "give exactly one of `address` or `name`".to_string(),
                    ));
                }
            }
            if let Some(timeout) = args.integer("timeout_ms")? {
                argv.push(flag("timeout-ms", timeout));
            }
            argv
        }
        "xrefs" => {
            let mut argv = vec!["xrefs".to_string(), args.binary()?];
            let to = args.string("to")?;
            let function = args.string("function")?;
            if to.is_none() && function.is_none() {
                return Err(ArgvError::InvalidArguments(
                    "give `to`, `function` or both; the whole index of a binary is too large for one result".to_string(),
                ));
            }
            if let Some(to) = to {
                argv.push(flag("to", to));
            }
            if let Some(function) = function {
                argv.push(flag("function", function));
            }
            argv
        }
        "verify" => {
            let address = args
                .string("address")?
                .ok_or_else(|| ArgvError::InvalidArguments("`address` is required".to_string()))?;
            let mut argv = vec!["verify".to_string(), args.binary()?, flag("addr", address)];
            if let Some(tier) = args.string("tier")? {
                argv.push(flag("tier", tier));
            }
            if let Some(runs) = args.integer("runs")? {
                argv.push(flag("runs", runs));
            }
            if let Some(seed) = args.integer("seed")? {
                argv.push(flag("seed", seed));
            }
            argv
        }
        "disassemble" => {
            let mut argv = vec!["disasm".to_string(), args.binary()?];
            argv.push(flag("addr", args.required_string("address")?));
            push_flag(&mut argv, &args, "function", "function")?;
            push_integer(&mut argv, &args, "count", "count")?;
            argv
        }
        "read_bytes" => {
            let mut argv = vec!["hex".to_string(), args.binary()?];
            argv.push(flag("addr", args.required_string("address")?));
            push_integer(&mut argv, &args, "count", "count")?;
            argv
        }
        "strings" => {
            let mut argv = vec!["strings".to_string(), args.binary()?];
            let min_len = args.integer("min_len")?.unwrap_or(DEFAULT_STRINGS_MIN_LEN);
            argv.push(flag("min-len", min_len));
            push_string(&mut argv, &args, "contains", "contains")?;
            push_each(&mut argv, &args, "sections", "section")?;
            push_flag(&mut argv, &args, "xrefs", "xrefs")?;
            push_flag(&mut argv, &args, "context", "context")?;
            argv
        }
        "search" => {
            let mut argv = vec!["search".to_string(), args.binary()?];
            let given = ["bytes", "text", "value"]
                .iter()
                .filter(|key| args.map.get(**key).is_some_and(|value| !value.is_null()))
                .count();
            if given != 1 {
                return Err(invalid("give exactly one of `bytes`, `text` or `value`"));
            }
            push_string(&mut argv, &args, "bytes", "bytes")?;
            push_string(&mut argv, &args, "text", "text")?;
            push_string(&mut argv, &args, "value", "value")?;
            push_integer(&mut argv, &args, "value_size", "value-size")?;
            push_each(&mut argv, &args, "sections", "section")?;
            push_integer(&mut argv, &args, "limit", "limit")?;
            push_flag(&mut argv, &args, "xrefs", "xrefs")?;
            argv
        }
        "whatis" => {
            let mut argv = vec!["whatis".to_string(), args.binary()?];
            argv.push(flag("addr", args.required_string("address")?));
            argv
        }
        "types" => {
            let mut argv = vec!["types".to_string(), args.binary()?];
            push_string(&mut argv, &args, "source", "source")?;
            push_string(&mut argv, &args, "name", "name")?;
            argv
        }
        "callgraph" => {
            let mut argv = vec!["callgraph".to_string(), args.binary()?];
            push_string(&mut argv, &args, "function", "function")?;
            argv
        }
        "leads" => {
            let mut argv = vec!["leads".to_string(), args.binary()?];
            push_each(&mut argv, &args, "sinks", "sink")?;
            push_each(&mut argv, &args, "sources", "source")?;
            push_flag(&mut argv, &args, "no_default_sinks", "no-default-sinks")?;
            push_flag(&mut argv, &args, "no_default_sources", "no-default-sources")?;
            push_integer(&mut argv, &args, "max_depth", "max-depth")?;
            push_integer(&mut argv, &args, "max_flows", "max-flows")?;
            push_integer(&mut argv, &args, "max_callers", "max-callers")?;
            argv
        }
        "identify" => {
            let mut argv = vec!["identify".to_string(), args.binary()?];
            push_string(&mut argv, &args, "function", "function")?;
            argv
        }
        "similar" => {
            let mut argv = vec!["similar".to_string(), args.binary()?];
            push_string(&mut argv, &args, "function", "function")?;
            push_integer(&mut argv, &args, "top", "top")?;
            push_string(&mut argv, &args, "index", "index")?;
            argv
        }
        "program_metadata" => vec![
            "inventory".to_string(),
            "program-metadata".to_string(),
            args.binary()?,
        ],
        "raw_pcode" | "pcode_stages" => {
            let command = if tool == "raw_pcode" {
                "raw-pcode"
            } else {
                "pcode-stages"
            };
            let mut argv = vec![command.to_string(), args.binary()?];
            argv.push(flag("addr", args.required_string("address")?));
            push_integer(&mut argv, &args, "max_bytes", "max-bytes")?;
            push_integer(&mut argv, &args, "instruction_limit", "instruction-limit")?;
            push_flag(
                &mut argv,
                &args,
                "continue_past_indirect",
                "continue-past-indirect",
            )?;
            push_flag(
                &mut argv,
                &args,
                "strict_indirect_stop",
                "strict-indirect-stop",
            )?;
            argv
        }
        "api" => {
            let name = args.required_string("name")?;
            if name.starts_with('-') {
                return Err(invalid("`name` is an API name and cannot start with `-`"));
            }
            let mut argv = vec!["api".to_string(), name.to_string()];
            push_flag(&mut argv, &args, "bits32", "32")?;
            argv
        }
        "languages" => {
            let mut argv = vec!["languages".to_string()];
            push_string(&mut argv, &args, "processor", "processor")?;
            argv
        }
        "resources_status" => vec!["resources".to_string(), "status".to_string()],
        "db_query" => {
            let query = args.required_string("query")?;
            let other = args.path("other")?;
            if (query == "diff") != other.is_some() {
                return Err(invalid("`other` goes with `diff`, and `diff` needs it"));
            }
            let mut argv = vec!["db".to_string(), args.binary()?, query.to_string()];
            argv.extend(other);
            argv
        }
        "evidence_explain" => {
            let mut argv = vec![
                "evidence".to_string(),
                "explain".to_string(),
                args.binary()?,
            ];
            argv.push(flag("addr", args.required_string("address")?));
            argv.push(flag("store", args.required_string("store")?));
            argv
        }
        "call" => {
            let mut argv = vec!["call".to_string(), args.binary()?];
            argv.push(HOST_FILES_DENY.to_string());
            match (args.string("address")?, args.string("name")?) {
                (Some(address), None) => argv.push(flag("addr", address)),
                (None, Some(name)) => argv.push(flag("name", name)),
                _ => return Err(invalid("give exactly one of `address` or `name`")),
            }
            push_each(&mut argv, &args, "args", "arg")?;
            push_string(&mut argv, &args, "stub_calls", "stub-calls")?;
            push_integer(&mut argv, &args, "max_inst", "max-inst")?;
            argv
        }
        "sandbox" => {
            let mut argv = vec!["sandbox".to_string(), args.binary()?];
            argv.push(HOST_FILES_DENY.to_string());
            // Always bounded: the CLI runs until the program exits otherwise.
            let max_inst = args
                .integer("max_inst")?
                .unwrap_or(DEFAULT_SANDBOX_INSTRUCTIONS);
            argv.push(flag("max-inst", max_inst));
            let timeout_ms = args
                .integer("timeout_ms")?
                .unwrap_or(DEFAULT_SANDBOX_TIMEOUT_MS);
            argv.push(flag("timeout-ms", timeout_ms));
            push_string(&mut argv, &args, "stdin", "stdin-mock")?;
            push_flag(&mut argv, &args, "taint", "taint")?;
            push_flag(&mut argv, &args, "coverage", "coverage")?;
            let explore = args.flag("sym_explore")?;
            let find = args.string("find")?;
            let avoid = args.strings("avoid")?;
            if !explore
                && (find.is_some() || !avoid.is_empty() || args.integer("sym_max_steps")?.is_some())
            {
                return Err(invalid(
                    "`find`, `avoid` and `sym_max_steps` need `sym_explore`",
                ));
            }
            if find.is_none() && !avoid.is_empty() {
                return Err(invalid("`avoid` needs `find`"));
            }
            if explore {
                argv.push("--sym-explore".to_string());
            }
            push_string(&mut argv, &args, "find", "find")?;
            push_each(&mut argv, &args, "avoid", "avoid")?;
            push_integer(&mut argv, &args, "sym_max_steps", "sym-max-steps")?;
            guest_argv = args
                .strings("args")?
                .into_iter()
                .map(str::to_string)
                .collect();
            argv
        }
        "fuzz" => {
            let mut argv = vec!["fuzz".to_string(), args.binary()?];
            argv.push(HOST_FILES_DENY.to_string());
            let function = match (args.string("address")?, args.string("name")?) {
                (Some(address), None) => {
                    argv.push(flag("addr", address));
                    true
                }
                (None, Some(name)) => {
                    argv.push(flag("name", name));
                    true
                }
                (None, None) => false,
                (Some(_), Some(_)) => {
                    return Err(invalid("give at most one of `address` or `name`"));
                }
            };
            let call_args = args.strings("args")?;
            if function
                && (args.flag("stdin")?
                    || args.string("file")?.is_some()
                    || !args.strings("argv")?.is_empty())
            {
                return Err(invalid(
                    "`stdin`, `file` and `argv` are for a whole program: leave out `address` and `name`",
                ));
            }
            if !function && !call_args.is_empty() {
                return Err(invalid("`args` needs `address` or `name`"));
            }
            for call_arg in call_args {
                argv.push(flag("arg", call_arg));
            }
            push_flag(&mut argv, &args, "stdin", "stdin")?;
            push_string(&mut argv, &args, "file", "file")?;
            push_each(&mut argv, &args, "argv", "argv")?;
            push_integer(&mut argv, &args, "seed", "seed")?;
            // Always bounded, whatever the CLI's own default is.
            let execs = args.integer("execs")?.unwrap_or(DEFAULT_FUZZ_EXECS);
            argv.push(flag("execs", execs));
            push_integer(&mut argv, &args, "max_inst", "max-inst")?;
            push_integer(&mut argv, &args, "max_len", "max-len")?;
            if let Some(dict) = args.path("dict")? {
                argv.push(flag("dict", dict));
            }
            push_string(&mut argv, &args, "feedback", "feedback")?;
            push_flag(&mut argv, &args, "no_cmplog", "no-cmplog")?;
            push_flag(&mut argv, &args, "stop_on_crash", "stop-on-crash")?;
            push_string(&mut argv, &args, "snapshot_at", "snapshot-at")?;
            push_integer(&mut argv, &args, "minimize_execs", "minimize-execs")?;
            argv
        }
        "patch" => {
            let mut argv = vec!["patch".to_string(), args.binary()?];
            argv.push(flag("addr", args.required_string("address")?));
            let bytes = args.string("bytes")?;
            let nop = args.integer("nop")?;
            if bytes.is_some() == nop.is_some() {
                return Err(invalid("give exactly one of `bytes` or `nop`"));
            }
            if let Some(bytes) = bytes {
                let digits = bytes.chars().filter(|c| !c.is_whitespace()).count() as u64;
                if digits > 2 * MAX_PATCH_BYTES {
                    return Err(invalid(format!(
                        "`bytes` is longer than {MAX_PATCH_BYTES} bytes"
                    )));
                }
                argv.push(flag("bytes", bytes));
            }
            if let Some(nop) = nop {
                argv.push(flag("nop", nop));
            }
            if let Some(output) = args.path("output")? {
                argv.push(flag("output", output));
            }
            argv
        }
        other => unreachable!("tool `{other}` is defined but has no command line"),
    };
    argv.push("--json".to_string());
    if !guest_argv.is_empty() {
        argv.push("--".to_string());
        argv.extend(guest_argv);
    }
    Ok(argv)
}

/// Global flags the server was started with, to pass on to every call:
/// everything on its own command line except the `mcp` word and the contract
/// flags, which the server sets itself.
fn forwarded_global_args(args: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
    let mut forwarded = Vec::new();
    let mut dropped_subcommand = false;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("mcp") if !dropped_subcommand => dropped_subcommand = true,
            Some("--contract") => {
                args.next();
            }
            Some(text) if text.starts_with("--contract=") => {}
            Some("--fail-on-partial") => {}
            _ => forwarded.push(arg),
        }
    }
    forwarded
}

/// Fission's tools, for the `fission-mcp` server.
struct FissionTools;

impl ToolRunner for FissionTools {
    fn tools(&self) -> Vec<Value> {
        tool_definitions()
    }

    fn argv(&self, tool: &str, arguments: &Map<String, Value>) -> Result<Vec<String>, ArgvError> {
        tool_argv(tool, arguments)
    }

    fn removed_env_vars(&self) -> &'static [&'static str] {
        HOST_FILE_ENV_VARS
    }

    /// Only `decompile` is touched, and only to drop the telemetry fields;
    /// every other result is the CLI's stdout.
    fn dropped_item_fields(&self, tool: &str) -> &'static [&'static str] {
        if tool == "decompile" {
            DECOMP_TELEMETRY_FIELDS
        } else {
            &[]
        }
    }
}

fn server_info() -> ServerInfo {
    ServerInfo {
        name: "fission",
        title: "Fission decompiler",
        version: env!("CARGO_PKG_VERSION"),
        instructions: INSTRUCTIONS,
    }
}

pub fn run_mcp() -> Result<()> {
    let mut leading_args = forwarded_global_args(std::env::args_os().skip(1));
    leading_args.extend(["--contract", "v1"].map(OsString::from));
    let server = Server {
        info: server_info(),
        runner: FissionTools,
        child: ChildCommand {
            program: std::env::current_exe().context("cannot locate the fission_cli executable")?,
            display_name: "fission_cli".to_string(),
            leading_args,
            timeout: Duration::from_secs(
                std::env::var("FISSION_MCP_CALL_TIMEOUT_SECS")
                    .ok()
                    .and_then(|value| value.parse().ok())
                    .filter(|seconds| *seconds > 0)
                    .unwrap_or(DEFAULT_CALL_TIMEOUT_SECS),
            ),
        },
    };
    server.serve(std::io::stdin().lock(), std::io::stdout())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_mcp::{Action, Protocol, tool_result};

    fn arguments(value: Value) -> Map<String, Value> {
        value.as_object().expect("object").clone()
    }

    fn reply(line: &str) -> Value {
        let protocol = Protocol {
            info: server_info(),
            tools: FissionTools.tools(),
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
    const TOOL_NAMES: [&str; 27] = [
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
        assert_eq!(FissionTools.removed_env_vars(), HOST_FILE_ENV_VARS);
        let dynlink = concat!(
            include_str!("../../../fission-emulator/src/os/linux/dynlink/mod.rs"),
            include_str!("../../../fission-emulator/src/os/linux/dynlink/options.rs"),
            include_str!("../../../fission-emulator/src/os/linux/dynlink/prepare.rs"),
            include_str!("../../../fission-emulator/src/os/linux/dynlink/closure.rs"),
            include_str!("../../../fission-emulator/src/os/linux/dynlink/elf_read.rs"),
            include_str!("../../../fission-emulator/src/os/linux/dynlink/mapping.rs"),
            include_str!("../../../fission-emulator/src/os/linux/dynlink/reloc.rs"),
            include_str!("../../../fission-emulator/src/os/linux/dynlink/elf_tables.rs"),
            include_str!("../../../fission-emulator/src/os/linux/dynlink/tests.rs"),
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
            ("info", arguments(json!({"binary": "a.out"}))),
            ("list_functions", arguments(json!({"binary": "a.out"}))),
            (
                "decompile",
                arguments(json!({"binary": "a.out", "address": "0x401000", "timeout_ms": 500})),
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
                    "sym_max_steps": 16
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
            if let Err(error) =
                super::super::args::canonical_clap_command().try_get_matches_from(&full)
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
            "quotient",
            "fid_build",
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
        assert!(
            invalid("sandbox", json!({"binary": "a", "taint": "yes"})).contains("true or false")
        );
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
        assert!(
            invalid("api", json!({"binary": "a", "name": "memcpy"})).contains("unknown argument")
        );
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
    fn decompile_results_drop_only_the_telemetry_fields() {
        let stdout = r#"{"command":"decomp","contract":"fission-cli/1","data":[{"address":"0x1","code":"int f(void)\n","preview_build_stats":{"a":1},"preview_hint_stats":{"b":2}}],"ok":true}"#;
        let result = tool_result(
            "fission_cli",
            FissionTools.dropped_item_fields("decompile"),
            stdout,
            "",
        );
        assert_eq!(result["isError"], false);
        let text: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            text,
            json!({"command":"decomp","contract":"fission-cli/1","data":[{"address":"0x1","code":"int f(void)\n"}],"ok":true})
        );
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
            assert!(FissionTools.dropped_item_fields(tool).is_empty(), "{tool}");
        }
    }
}
