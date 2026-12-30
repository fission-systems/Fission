//! Each command's `--contract v1` `data` against its committed v1 schema,
//! `docs/schemas/cli-<command>-data.v1.schema.json`.
//!
//! Every case runs the command on a checked-in fixture and checks that
//! - the payload conforms to the schema (`type`, `const`, `enum`, `pattern`,
//!   `required`, `properties`, `items`, `additionalProperties`, `oneOf`,
//!   `anyOf`, `allOf`, `if`/`then`, `not`);
//! - every key the payload carries is declared wherever the schema lists
//!   `properties`, so a key the output gains fails here until the schema
//!   describes it (a schema node with no `properties` -- decompiler
//!   telemetry, script-defined `data` -- is deliberately open);
//! - `schema <command>` serves the committed file as the envelope's `data`;
//! - negative controls: the payload with one required key removed, and a
//!   payload of the wrong type, are both rejected, so a checker that accepts
//!   everything cannot pass.
//!
//! CI also validates these files with a full JSON Schema validator
//! (`scripts/ci/check_contract_schemas.py`); this keeps the check runnable by
//! `cargo nextest` alone.

use serde_json::{Map, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const A64: &str = "crates/fission-sleigh/fixtures/a64_csel_select.so";
const GROUND_TRUTH: &str = "crates/fission-dir/fixtures/ground_truth_fixture.elf";
const CONCOLIC: &str = "crates/fission-emulator/fixtures/x64_concolic_branch_sys.elf";
const WIN_EXE: &str = "crates/fission-emulator/fixtures/win_x64_write.exe";
const PDB_EXE: &str = "crates/fission-loader/fixtures/x64_pdb_struct_test.exe";
const SEH_EXE: &str = "crates/fission-loader/fixtures/x64_seh_guarded_test.exe";
const DYN_ELF: &str = "crates/fission-loader/fixtures/x64_dyn_puts.elf";
const HLE_MISS: &str = "crates/fission-fuzz/fixtures/hle_miss_x64.elf";
const SEGV_GRANT: &str = "crates/fission-causal/fixtures/x64_segv_grant.elf";
const STATIC_STRIPPED: &str = "crates/fission-decompiler/fixtures/static_program_stripped.elf";
const LIST_IMPORTS: &str = "crates/fission-script/examples/list_imports.rhai";
const DWARF5: &str = "crates/fission-loader/fixtures/x64_dwarf5_strx.elf";
const INDIRECT: &str = "crates/fission-emulator/fixtures/indirect_dispatch_x64.elf";
const SWITCH: &str = "crates/fission-sleigh/fixtures/x64_pie_relative_switch.elf";

/// The commands this file covers: every contract command whose schema has
/// no check of its own elsewhere.
const COVERED: &[&str] = &[
    "api",
    "call",
    "compile",
    "decomp-dir",
    "evidence",
    "fuzz",
    "identify",
    "inventory",
    "languages",
    "leads",
    "list",
    "model",
    "nir-stats",
    "patch",
    "pcode-stages",
    "pcode-topology",
    "raw-pcode",
    "resources",
    "runtime",
    "sandbox",
    "script",
    "search",
    "similar",
    "skill",
    "types",
    "whatis",
];

fn repo_root() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .current_dir(repo_root())
        .output()
        .expect("run fission_cli")
}

fn stdout_json(output: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("stdout is not one JSON value ({error}): {stdout}"))
}

/// A directory of its own under the system temp dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("fission-data-schema-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }

    fn path(&self, file: &str) -> String {
        self.0.join(file).to_str().expect("utf-8 path").to_string()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The committed payload schema, without `$schema` (as `schema <command>`
/// embeds it).
fn committed_schema(command: &str) -> Value {
    let path = repo_root().join(format!("docs/schemas/cli-{command}-data.v1.schema.json"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let mut schema: Value = serde_json::from_str(&text).expect("schema is JSON");
    schema.as_object_mut().unwrap().remove("$schema");
    schema
}

// ── A JSON Schema subset ────────────────────────────────────────────────────

fn type_matches(name: &str, value: &Value) -> bool {
    match name {
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        "string" => value.is_string(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        other => panic!("unknown JSON Schema type {other:?}"),
    }
}

fn is_hex_digits(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The `pattern`s these schemas use. A new one has to be taught here, so a
/// pattern is never skipped silently.
fn pattern_matches(pattern: &str, text: &str) -> bool {
    match pattern {
        "^0x[0-9a-f]+$" => text.strip_prefix("0x").is_some_and(is_hex_digits),
        "^([0-9a-f]{2})*$" => text.len() % 2 == 0 && (text.is_empty() || is_hex_digits(text)),
        "^[0-9a-f]{2}$" => text.len() == 2 && is_hex_digits(text),
        "^[0-9a-f]{64}$" => text.len() == 64 && is_hex_digits(text),
        "^([0-9a-f]{2}( [0-9a-f]{2})*)?$" => {
            text.is_empty()
                || text
                    .split(' ')
                    .all(|pair| pair.len() == 2 && is_hex_digits(pair))
        }
        other => panic!("teach pattern_matches the pattern {other:?}"),
    }
}

fn is_valid(schema: &Value, value: &Value) -> bool {
    let mut errors = Vec::new();
    validate(schema, value, "", &mut errors);
    errors.is_empty()
}

fn validate(schema: &Value, value: &Value, at: &str, errors: &mut Vec<String>) {
    let Some(schema) = schema.as_object() else {
        return;
    };
    if let Some(kind) = schema.get("type") {
        let ok = match kind {
            Value::String(name) => type_matches(name, value),
            Value::Array(names) => names
                .iter()
                .any(|name| type_matches(name.as_str().unwrap(), value)),
            _ => true,
        };
        if !ok {
            errors.push(format!("{at}: {value} is not of type {kind}"));
            return;
        }
    }
    if let Some(constant) = schema.get("const") {
        if value != constant {
            errors.push(format!("{at}: {value} is not {constant}"));
        }
    }
    if let Some(options) = schema.get("enum").and_then(Value::as_array) {
        if !options.contains(value) {
            errors.push(format!("{at}: {value} is not one of {options:?}"));
        }
    }
    if let (Some(pattern), Some(text)) = (
        schema.get("pattern").and_then(Value::as_str),
        value.as_str(),
    ) {
        if !pattern_matches(pattern, text) {
            errors.push(format!("{at}: {text:?} does not match {pattern}"));
        }
    }
    if let (Some(minimum), Some(number)) = (
        schema.get("minimum").and_then(Value::as_f64),
        value.as_f64(),
    ) {
        if number < minimum {
            errors.push(format!("{at}: {number} < {minimum}"));
        }
    }
    if let Some(object) = value.as_object() {
        validate_object(schema, object, at, errors);
    }
    if let (Some(items), Some(array)) = (schema.get("items"), value.as_array()) {
        for (index, item) in array.iter().enumerate() {
            validate(items, item, &format!("{at}[{index}]"), errors);
        }
    }
    if let Some(variants) = schema.get("oneOf").and_then(Value::as_array) {
        let matching = variants.iter().filter(|v| is_valid(v, value)).count();
        if matching != 1 {
            errors.push(format!("{at}: {matching} oneOf variants match, not 1"));
        }
    }
    if let Some(variants) = schema.get("anyOf").and_then(Value::as_array) {
        if !variants.iter().any(|v| is_valid(v, value)) {
            errors.push(format!("{at}: no anyOf variant matches"));
        }
    }
    if let Some(parts) = schema.get("allOf").and_then(Value::as_array) {
        for part in parts {
            validate(part, value, at, errors);
        }
    }
    if let Some(condition) = schema.get("if") {
        let branch = if is_valid(condition, value) {
            schema.get("then")
        } else {
            schema.get("else")
        };
        if let Some(branch) = branch {
            validate(branch, value, at, errors);
        }
    }
    if let Some(negated) = schema.get("not") {
        if is_valid(negated, value) {
            errors.push(format!("{at}: matches a `not` schema"));
        }
    }
}

fn validate_object(
    schema: &Map<String, Value>,
    object: &Map<String, Value>,
    at: &str,
    errors: &mut Vec<String>,
) {
    if let Some(required) = schema.get("required").and_then(Value::as_array) {
        for key in required {
            let key = key.as_str().unwrap();
            if !object.contains_key(key) {
                errors.push(format!("{at}: missing `{key}`"));
            }
        }
    }
    let properties = schema.get("properties").and_then(Value::as_object);
    for (key, child) in object {
        let path = format!("{at}.{key}");
        match properties.and_then(|props| props.get(key)) {
            Some(sub) => validate(sub, child, &path, errors),
            None => match schema.get("additionalProperties") {
                Some(Value::Bool(false)) => errors.push(format!("{path}: not allowed")),
                Some(sub @ Value::Object(_)) => validate(sub, child, &path, errors),
                _ => {}
            },
        }
    }
}

/// Keys the payload carries that the schema does not declare, wherever the
/// schema lists `properties`.
fn undeclared(schema: &Value, value: &Value, at: &str, out: &mut Vec<String>) {
    for key in ["oneOf", "anyOf", "allOf"] {
        for variant in schema
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if is_valid(variant, value) {
                undeclared(variant, value, at, out);
            }
        }
    }
    if let (Some(properties), Some(object)) = (
        schema.get("properties").and_then(Value::as_object),
        value.as_object(),
    ) {
        for (key, child) in object {
            match properties.get(key) {
                Some(sub) => undeclared(sub, child, &format!("{at}.{key}"), out),
                None => out.push(format!("{at}.{key}")),
            }
        }
    }
    if let (Some(items), Some(array)) = (schema.get("items"), value.as_array()) {
        for (index, item) in array.iter().enumerate() {
            undeclared(items, item, &format!("{at}[{index}]"), out);
        }
    }
}

/// The `required` list of the schema node (or the one variant) `value`
/// matches.
fn required_of<'a>(schema: &'a Value, value: &Value) -> Option<&'a Vec<Value>> {
    for key in ["oneOf", "anyOf"] {
        if let Some(variants) = schema.get(key).and_then(Value::as_array) {
            let variant = variants.iter().find(|v| is_valid(v, value))?;
            return required_of(variant, value);
        }
    }
    schema.get("required").and_then(Value::as_array)
}

/// The payload with one required key removed: from the payload itself, or
/// from its first element when it is an array. `None` for an empty array.
fn without_a_required_key(schema: &Value, data: &Value) -> Option<(Value, String)> {
    let (node_schema, target) = match data {
        Value::Array(rows) => (schema.get("items")?, rows.first()?),
        _ => (schema, data),
    };
    let key = required_of(node_schema, target)?
        .first()?
        .as_str()?
        .to_string();
    let mut broken = data.clone();
    let object = match &mut broken {
        Value::Array(rows) => rows[0].as_object_mut()?,
        other => other.as_object_mut()?,
    };
    object.remove(&key);
    Some((broken, key))
}

fn assert_conforms(command: &str, schema: &Value, data: &Value, label: &str) {
    let mut errors = Vec::new();
    validate(schema, data, "data", &mut errors);
    assert!(
        errors.is_empty(),
        "{command} ({label}): payload does not match docs/schemas/cli-{command}-data.v1.schema.json:\n{}",
        errors.join("\n")
    );
    let mut extra = Vec::new();
    undeclared(schema, data, "data", &mut extra);
    assert!(
        extra.is_empty(),
        "{command} ({label}): keys the schema does not declare (describe them in docs/schemas/cli-{command}-data.v1.schema.json): {extra:?}"
    );
    // Negative controls.
    assert!(
        !is_valid(schema, &Value::Bool(true)),
        "{command}: a boolean payload was accepted"
    );
    if let Some((broken, key)) = without_a_required_key(schema, data) {
        assert!(
            !is_valid(schema, &broken),
            "{command} ({label}): the payload without `{key}` was accepted"
        );
    }
}

/// Run `fission_cli --contract v1 <args>` and check its `data`.
fn check(command: &str, args: &[&str]) -> Value {
    let schema = committed_schema(command);
    let mut argv = vec!["--contract", "v1"];
    argv.extend_from_slice(args);
    let output = cli(&argv);
    let body = stdout_json(&output);
    assert_eq!(output.status.code(), Some(0), "{args:?}: {body}");
    assert_eq!(body["ok"], true, "{args:?}: {body}");
    assert_eq!(body["command"], command);
    assert_eq!(body["schema_version"], 1);
    assert_conforms(command, &schema, &body["data"], &args.join(" "));
    body["data"].clone()
}

// ── The commands ────────────────────────────────────────────────────────────

#[test]
fn every_covered_schema_is_served_by_schema_command() {
    for &command in COVERED {
        let served = stdout_json(&cli(&["schema", command]));
        assert_eq!(
            served["properties"]["data"],
            committed_schema(command),
            "`schema {command}` does not serve the committed payload schema"
        );
        assert_eq!(served["properties"]["schema_version"]["const"], 1);
    }
}

/// 1.0 checklist B1: every contract command's `data` has a v1 schema.
#[test]
fn every_contract_command_has_a_typed_payload() {
    let catalog = stdout_json(&cli(&["schema", "--capabilities", "--topic", "schemas"]));
    assert_eq!(
        catalog["schemas"]["untyped_data_commands"],
        serde_json::json!([]),
        "{catalog}"
    );
    let typed: Vec<&str> = catalog["schemas"]["typed_data_commands"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["command"].as_str())
        .collect();
    for command in COVERED {
        assert!(typed.contains(command), "`{command}` is not typed");
    }
}

#[test]
fn list_discovered_functions_allow_unknown_metadata() {
    let listed = check(
        "list",
        &[
            "list",
            STATIC_STRIPPED,
            "--include-nonuser-functions",
            "--json",
        ],
    );
    let rows = listed.as_array().expect("list data is an array");
    assert!(
        !rows.is_empty(),
        "stripped fixture should have discovered functions"
    );
    assert!(
        rows.iter()
            .any(|row| row["origin"].is_null() && row["kind"].is_null()),
        "fixture should cover discovered rows with unknown metadata: {rows:?}"
    );
}

/// A GGUF v3 header with one metadata string and two one-byte tensors that
/// share their data, which the report lists a finding for.
fn gguf() -> Vec<u8> {
    fn string(bytes: &mut Vec<u8>, value: &str) {
        bytes.extend_from_slice(&(value.len() as u64).to_le_bytes());
        bytes.extend_from_slice(value.as_bytes());
    }

    let mut bytes = b"GGUF".to_vec();
    bytes.extend_from_slice(&3u32.to_le_bytes());
    bytes.extend_from_slice(&2u64.to_le_bytes());
    bytes.extend_from_slice(&1u64.to_le_bytes());
    string(&mut bytes, "general.name");
    bytes.extend_from_slice(&8u32.to_le_bytes());
    string(&mut bytes, "tiny");
    for name in ["a", "b"] {
        string(&mut bytes, name);
        bytes.extend_from_slice(&1u32.to_le_bytes()); // dimensions
        bytes.extend_from_slice(&1u64.to_le_bytes());
        bytes.extend_from_slice(&24u32.to_le_bytes()); // I8
        bytes.extend_from_slice(&0u64.to_le_bytes()); // offset
    }
    bytes.resize(bytes.len().div_ceil(32) * 32 + 32, 0);
    bytes
}

#[test]
fn model() {
    let scratch = Scratch::new("model");
    let write = |name: &str, bytes: &[u8]| {
        let path = scratch.path(name);
        std::fs::write(&path, bytes).expect("write the input");
        path
    };
    let overlapping = write("overlapping.gguf", &gguf());
    let report = check("model", &["model", &overlapping, "--json"]);
    assert!(report["findings"]["total"].as_u64() > Some(0), "{report}");
    assert!(report["findings"]["items"][0]["location"]["offset"].is_u64());
    assert!(report["container"]["alignment"].is_u64());
    assert_eq!(report["tensors"]["total"], 2);

    // Incomplete coverage and an empty container.
    let pickle = write("p.pkl", b"\x80\x04cos\nsystem\n(S'x'\ntR.");
    let report = check("model", &["model", &pickle, "--json"]);
    assert_eq!(report["coverage"]["state"], "incomplete", "{report}");

    let header = br#"{"a":{"dtype":"U8","shape":[4],"data_offsets":[0,4]}}"#;
    let mut safetensors = (header.len() as u64).to_le_bytes().to_vec();
    safetensors.extend_from_slice(header);
    safetensors.extend_from_slice(&[0; 4]);
    let safetensors = write("x.safetensors", &safetensors);
    let report = check("model", &["model", &safetensors, "--json"]);
    assert_eq!(report["tensors"]["items"][0]["offset"], 0, "{report}");

    // `info` has its own shape for a model file.
    let info = check("info", &["info", &overlapping, "--json"]);
    assert_eq!(info["format"], "gguf", "{info}");
    // ... and the schema does not take that shape without its summary.
    let mut broken = info.clone();
    broken.as_object_mut().expect("an object").remove("summary");
    assert!(!is_valid(&committed_schema("info"), &broken));
}

#[test]
fn decomp_dir() {
    let scratch = Scratch::new("decomp-dir");
    let input = scratch.path("in");
    std::fs::create_dir_all(&input).expect("create the input folder");
    std::fs::copy(
        repo_root().join(STATIC_STRIPPED),
        Path::new(&input).join("program"),
    )
    .expect("copy the program");
    std::fs::write(Path::new(&input).join("notes.txt"), "text\n").expect("write a text file");
    let out = scratch.path("out");
    let run = check("decomp-dir", &["decomp-dir", &input, "-o", &out, "--json"]);
    assert_eq!(run["results"][0]["path"], "program");
    assert_eq!(run["skipped"][0]["path"], "notes.txt");
}

#[test]
fn skill() {
    let scratch = Scratch::new("skill");
    let dir = scratch.path("skills");
    let installed = check("skill", &["skill", "--install", "--dir", &dir, "--json"]);
    assert_eq!(installed["targets"][0]["status"], "installed");
    let unchanged = check("skill", &["skill", "--install", "--dir", &dir, "--json"]);
    assert_eq!(unchanged["targets"][0]["status"], "unchanged");
    std::fs::write(scratch.path("skills/fission/SKILL.md"), "edited\n").unwrap();
    let skipped = check(
        "skill",
        &["skill", "--install", "--dir", &dir, "--dry-run", "--json"],
    );
    assert_eq!(skipped["targets"][0]["status"], "skipped");
    assert_eq!(skipped["warnings"][0]["code"], "skill_differs");
}

#[test]
fn runtime() {
    let scratch = Scratch::new("runtime");
    let dir = scratch.path("rt");
    std::fs::create_dir_all(&dir).unwrap();
    let written = check("runtime", &["runtime", "python", "--out", &dir, "--json"]);
    assert_eq!(written["written"], true);
    assert_eq!(written["api"], 1);
    let same = check("runtime", &["runtime", "python", "--out", &dir, "--json"]);
    assert_eq!(same["written"], false);
    assert!(same["path"].as_str().unwrap().ends_with("fission_rt.py"));
}

/// A row printed as experimental LLVM IR names its language with a value
/// the schema allows.
#[test]
fn decomp_in_llvm_ir() {
    let schema = committed_schema("decomp");
    let output = cli(&[
        "--contract",
        "v1",
        "decomp",
        A64,
        "--addr",
        "0x103dc",
        "--lang",
        "llvm-ir",
        "--json",
    ]);
    let body = stdout_json(&output);
    assert_eq!(output.status.code(), Some(0), "{body}");
    let data = &body["data"];
    assert_eq!(data[0]["code_language"], "llvm-ir", "{data}");
    assert!(
        data[0]["code"]
            .as_str()
            .is_some_and(|code| code.contains("define i32 @fn.sel_zero")),
        "{data}"
    );
    let mut errors = Vec::new();
    validate(&schema, data, "data", &mut errors);
    assert!(errors.is_empty(), "{errors:?}");
}

/// A row printed in Python names its language with a value the schema
/// allows. (`decomp` is not in `COVERED`: its rows carry keys the schema
/// leaves undeclared, so only conformance is checked here.)
#[test]
fn decomp_in_python() {
    let schema = committed_schema("decomp");
    let output = cli(&[
        "--contract",
        "v1",
        "decomp",
        A64,
        "--addr",
        "0x103dc",
        "--lang",
        "python",
        "--json",
    ]);
    let body = stdout_json(&output);
    assert_eq!(output.status.code(), Some(0), "{body}");
    let data = &body["data"];
    assert_eq!(data[0]["code_language"], "python", "{data}");
    let mut errors = Vec::new();
    validate(&schema, data, "data", &mut errors);
    assert!(errors.is_empty(), "{errors:?}");
    let mut other = data.clone();
    other[0]["code_language"] = Value::String("cobol".into());
    assert!(
        !is_valid(&schema, &other),
        "an unknown language was accepted"
    );
}

#[test]
fn languages() {
    check("languages", &["languages", "--json"]);
    check("languages", &["languages", "--processor", "arm", "--json"]);
}

#[test]
fn resources() {
    let status = check(
        "resources",
        &[
            "--signature-path",
            "crates/fission-cli/tests/json_contracts",
            "resources",
            "status",
            "--json",
        ],
    );
    assert!(
        status["signature_paths"]
            .as_array()
            .is_some_and(|p| !p.is_empty())
    );
    check("resources", &["resources", "notices", "--json"]);
}

#[test]
fn search() {
    check(
        "search",
        &["search", A64, "--text", "sel", "--json", "--no-db"],
    );
    // Two encodings searched, so each row says which one matched.
    let multi = check(
        "search",
        &[
            "search",
            GROUND_TRUTH,
            "--value",
            "0x5",
            "--json",
            "--no-db",
        ],
    );
    assert!(multi[0]["matched"].is_string(), "{multi}");
    let xrefs = check(
        "search",
        &[
            "search",
            GROUND_TRUTH,
            "--text",
            "hello, fixture",
            "--xrefs",
            "--json",
            "--no-db",
        ],
    );
    assert!(xrefs[0]["referrers"][0]["name"].is_string(), "{xrefs}");
}

#[test]
fn patch() {
    let dir = Scratch::new("patch");
    let out = dir.path("patched.so");
    let dry = check(
        "patch",
        &[
            "patch", A64, "--addr", "0x10414", "--bytes", "1f2003d5", "--json", "--no-db",
        ],
    );
    assert!(dry["written"].is_null());
    let written = check(
        "patch",
        &[
            "patch", A64, "--addr", "0x10414", "--bytes", "1f2003d5", "--output", &out, "--json",
            "--no-db",
        ],
    );
    assert_eq!(written["written"], out.as_str());
}

#[test]
fn call() {
    let plain = check(
        "call",
        &[
            "call",
            GROUND_TRUTH,
            "--addr",
            "0x2014f0",
            "--arg",
            "5",
            "--json",
        ],
    );
    assert_eq!(plain["outcome"], "returned");
    let stubbed = check(
        "call",
        &[
            "call",
            GROUND_TRUTH,
            "--addr",
            "0x201640",
            "--stub-calls",
            "0",
            "--json",
        ],
    );
    assert!(stubbed["calls"].as_array().is_some_and(|c| !c.is_empty()));
    let writes = check(
        "call",
        &[
            "call",
            GROUND_TRUTH,
            "--addr",
            "0x201580",
            "--arg",
            "0x202698",
            "--stub-calls",
            "0",
            "--json",
        ],
    );
    assert!(writes["writes"].as_array().is_some_and(|w| !w.is_empty()));
    let exited = check("call", &["call", CONCOLIC, "--addr", "0x400078", "--json"]);
    assert_eq!(exited["outcome"], "process_exited");
    let left = check(
        "call",
        &[
            "call",
            CONCOLIC,
            "--addr",
            "0x400078",
            "--stub-calls",
            "0",
            "--json",
        ],
    );
    assert_eq!(left["outcome"], "left_decoded_code");
}

#[test]
fn identify() {
    // A FunctionDB table naming a function of the ground-truth fixture and a
    // FLIRT `.sig` naming one of the static program, so matches exist.
    let root = crate::functiondb_identify_cli::resource_root_with_sum_bytes();
    let root = root.path().to_str().expect("utf-8 path");
    let dir = Scratch::new("identify");
    std::fs::write(
        dir.path("fixture.sig"),
        crate::identify_flirt_cli::sig_file("idtest", "_flirt_loop"),
    )
    .expect("write sig");
    let sigs = dir.path("");

    check("identify", &["identify", A64, "--json", "--no-db"]);
    let bulk = check(
        "identify",
        &[
            "--resource-root",
            root,
            "identify",
            GROUND_TRUTH,
            "--json",
            "--no-db",
        ],
    );
    assert_eq!(bulk["functiondb_matches"][0]["name"], "sum_bytes", "{bulk}");
    let hit = check(
        "identify",
        &[
            "--resource-root",
            root,
            "identify",
            GROUND_TRUTH,
            "--function",
            "0x201470",
            "--json",
            "--no-db",
        ],
    );
    assert_eq!(hit["functiondb_matched"], true, "{hit}");
    let miss = check(
        "identify",
        &[
            "identify",
            GROUND_TRUTH,
            "--function",
            "0x201510",
            "--json",
            "--no-db",
        ],
    );
    assert_eq!(miss["functiondb_matched"], false, "{miss}");

    let flirt = check(
        "identify",
        &[
            "--signature-path",
            &sigs,
            "identify",
            STATIC_STRIPPED,
            "--json",
            "--no-db",
        ],
    );
    assert_eq!(flirt["flirt"]["functions_matched"], 1, "{flirt}");
    let one = check(
        "identify",
        &[
            "--signature-path",
            &sigs,
            "identify",
            STATIC_STRIPPED,
            "--function",
            "0x201160",
            "--json",
            "--no-db",
        ],
    );
    assert_eq!(one["flirt"]["matched"], true, "{one}");
}

#[test]
fn similar() {
    let dir = Scratch::new("similar");
    let index = dir.path("index.json");
    check("similar", &["similar", A64, "--json", "--no-db"]);
    check(
        "similar",
        &["similar", A64, "--function", "0x103dc", "--json", "--no-db"],
    );
    for binary in [A64, GROUND_TRUTH] {
        check(
            "similar",
            &[
                "similar",
                binary,
                "--update-index",
                &index,
                "--json",
                "--no-db",
            ],
        );
    }
    let query = check(
        "similar",
        &[
            "similar",
            GROUND_TRUTH,
            "--index",
            &index,
            "--function",
            "0x2014f0",
            "--json",
            "--no-db",
        ],
    );
    assert!(query["results"][0]["matches"][0]["score_explanation"].is_object());
}

#[test]
fn script() {
    let dir = Scratch::new("script");
    let every_field = dir.path("every_field.rhai");
    std::fs::write(
        &every_field,
        "emit(#{ kind: \"note\", message: \"m\", severity: \"info\", address: 0x10414, data: #{ n: 1 } });\nemit(#{ kind: \"bare\" });\n",
    )
    .unwrap();
    let full = check(
        "script",
        &["script", "run", A64, "--script", &every_field, "--json"],
    );
    assert_eq!(full["findings"][0]["address"], "0x10414");
    check(
        "script",
        &["script", "run", WIN_EXE, "--script", LIST_IMPORTS, "--json"],
    );
    // A failing run is not contract `data` (the command exits non-zero), but
    // `--json` alone prints it; it is the one place `diagnostics` is filled.
    let broken = dir.path("broken.rhai");
    std::fs::write(&broken, "let x = ;\n").unwrap();
    let output = cli(&["script", "run", A64, "--script", &broken, "--json"]);
    assert_ne!(output.status.code(), Some(0));
    let failed = stdout_json(&output);
    assert_eq!(failed["status"], "error");
    assert_conforms(
        "script",
        &committed_schema("script"),
        &failed,
        "failed run, --json",
    );
}

#[test]
fn inventory() {
    for binary in [A64, PDB_EXE, DYN_ELF] {
        check(
            "inventory",
            &["inventory", "program-metadata", binary, "--json"],
        );
    }
}

#[test]
fn raw_pcode_and_topology() {
    for (binary, addr) in [(A64, "0x10414"), (PDB_EXE, "0x140001040")] {
        check(
            "raw-pcode",
            &["raw-pcode", binary, "--addr", addr, "--json", "--no-db"],
        );
        check(
            "pcode-topology",
            &[
                "pcode-topology",
                binary,
                "--addr",
                addr,
                "--json",
                "--no-db",
            ],
        );
    }
}

#[test]
fn pcode_stages_and_nir_stats() {
    for (binary, addr) in [(A64, "0x10414"), (GROUND_TRUTH, "0x201590")] {
        check(
            "pcode-stages",
            &["pcode-stages", binary, "--addr", addr, "--json", "--no-db"],
        );
        check(
            "nir-stats",
            &["nir-stats", binary, "--addr", addr, "--json", "--no-db"],
        );
    }
}

#[test]
fn leads() {
    // Call-graph paths from `read` to `memcpy`.
    let paths = check("leads", &["leads", SEGV_GRANT, "--json", "--no-db"]);
    assert!(
        paths["call_paths"]
            .as_array()
            .is_some_and(|p| !p.is_empty())
    );
    // A flow that ends at a source.
    let source = check(
        "leads",
        &[
            "leads",
            SEH_EXE,
            "--source",
            "malloc:ret",
            "--json",
            "--no-db",
        ],
    );
    assert!(source["coverage"]["sites_with_source"].as_u64() > Some(0));
}

#[test]
fn sandbox() {
    check(
        "sandbox",
        &[
            "sandbox",
            CONCOLIC,
            "--stdin-mock",
            "B",
            "--sym-explore",
            "--find",
            "0x4000a2",
            "--avoid",
            "0x4000ab",
            "--json",
        ],
    );
    let ttd = check(
        "sandbox",
        &[
            "sandbox",
            CONCOLIC,
            "--stdin-mock",
            "A",
            "--ttd-record",
            "1",
            "--ttd-seek",
            "8",
            "--ttd-read",
            "0x400078:4",
            "--coverage",
            "--taint",
            "--json",
        ],
    );
    assert!(ttd["behavior"]["coverage"].is_object(), "{ttd}");
    let budget = check(
        "sandbox",
        &[
            "sandbox",
            HLE_MISS,
            "--max-hle-misses",
            "100",
            "--max-unimpl-events",
            "100",
            "--json",
        ],
    );
    assert!(budget["budget"].is_object() && budget["warnings"].is_array());
    check("sandbox", &["sandbox", WIN_EXE, "--json"]);

    let dir = Scratch::new("sandbox");
    let (left, right) = (dir.path("left.srd"), dir.path("right.srd"));
    for (stdin, out) in [("A", &left), ("B", &right)] {
        let run = cli(&["sandbox", CONCOLIC, "--stdin-mock", stdin, "--srd-out", out]);
        assert_eq!(run.status.code(), Some(0), "{run:?}");
    }
    let diff = check(
        "sandbox",
        &["sandbox", "--srd-diff", &left, &right, "--json"],
    );
    assert_eq!(diff["identical"], false);
}

#[test]
fn api() {
    check("api", &["api", "memcpy", "--json"]);
    check("api", &["api", "CreateFileW", "--json"]);
}

#[test]
fn types() {
    let dwarf = check("types", &["types", DWARF5, "--json", "--no-db"]);
    assert!(!dwarf.as_array().unwrap().is_empty(), "{dwarf}");
    check("types", &["types", PDB_EXE, "--json", "--no-db"]);
}

#[test]
fn whatis() {
    let code = check(
        "whatis",
        &["whatis", DWARF5, "--addr", "0x201140", "--json", "--no-db"],
    );
    assert!(code["function"].is_object() && code["source"].is_object());
    let data = check(
        "whatis",
        &[
            "whatis",
            GROUND_TRUTH,
            "--addr",
            "0x202698",
            "--json",
            "--no-db",
        ],
    );
    assert!(data["function"].is_null() && !data["symbols"].as_array().unwrap().is_empty());
    let nothing = check(
        "whatis",
        &[
            "whatis",
            DYN_ELF,
            "--addr",
            "0x1001128",
            "--json",
            "--no-db",
        ],
    );
    assert!(nothing["memory_block"].is_null(), "{nothing}");
}

#[test]
fn compile() {
    let dir = Scratch::new("compile");
    let src_a = dir.path("mul5.c");
    let src_b = dir.path("mul5_lea.c");
    std::fs::write(&src_a, "uint64_t f(uint64_t x) { return x * 5ull; }\n").expect("write a");
    std::fs::write(
        &src_b,
        "uint64_t f(uint64_t x) { return x + (x << 2ull); }\n",
    )
    .expect("write b");

    let pcode = check(
        "compile",
        &[
            "compile", &src_a, "--emit", "pcode", "--run", "f", "--arg", "7", "--json",
        ],
    );
    assert_eq!(pcode["schema"], "fission.compile.v1");
    assert_eq!(pcode["run_result"]["value"], 35);

    let llvm = check(
        "compile",
        &[
            "compile",
            &src_a,
            "--emit",
            "llvm-ir",
            "--verify-against",
            &src_b,
            "--json",
        ],
    );
    assert_eq!(llvm["emit"], "llvm-ir");
    assert_eq!(llvm["equivalence"]["verdict"], "equivalent");
    assert!(
        llvm["artifact_text"]
            .as_str()
            .unwrap()
            .contains("define i64 @f(")
    );

    let object = dir.path("mul5.o");
    let native = check(
        "compile",
        &[
            "compile",
            &src_a,
            "--backend",
            "native",
            "--target",
            "riscv64",
            "-o",
            &object,
            "--json",
        ],
    );
    assert_eq!(native["backend"], "fission-native");
    assert_eq!(native["emit"], "object");
    assert!(std::fs::read(&object).unwrap().starts_with(b"\x7fELF"));
}

#[test]
fn evidence() {
    let dir = Scratch::new("evidence");
    let store = dir.path("store.json");
    let (first, second) = (dir.path("first.json"), dir.path("second.json"));
    for (trace, argument) in [(&first, None), (&second, Some("other"))] {
        let mut args = vec!["sandbox", INDIRECT, "--json", "--indirect-trace-out", trace];
        if let Some(argument) = argument {
            args.extend(["--", argument]);
        }
        let run = cli(&args);
        assert_eq!(run.status.code(), Some(0), "{run:?}");
    }
    check(
        "evidence",
        &[
            "evidence", "import", INDIRECT, &first, "--store", &store, "--json",
        ],
    );
    let again = check(
        "evidence",
        &[
            "evidence", "import", INDIRECT, &first, &second, "--store", &store, "--json",
        ],
    );
    assert_eq!(again["traces"][0]["duplicate"], 2, "{again}");
    let listed = stdout_json(&cli(&["list", INDIRECT, "--json"]));
    let dispatch = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "dispatch_call")
        .expect("dispatch_call")["address"]
        .as_str()
        .unwrap()
        .to_string();
    let observed = check(
        "evidence",
        &[
            "evidence", "explain", INDIRECT, "--addr", &dispatch, "--store", &store, "--json",
        ],
    );
    assert_eq!(
        observed["sites"][0]["observed_candidates"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "{observed}"
    );
    // A jump table: static candidates, and the store's claims are about
    // another image.
    let table = check(
        "evidence",
        &[
            "evidence", "explain", SWITCH, "--addr", "0x1000", "--store", &store, "--json",
        ],
    );
    assert!(
        !table["sites"][0]["static_candidates"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

/// `fuzz` runs only in a build with `--features fuzz`; elsewhere it fails,
/// so no `data` exists to check.
#[cfg(not(feature = "fuzz"))]
#[test]
fn fuzz_without_the_feature_has_no_data() {
    let output = cli(&[
        "--contract",
        "v1",
        "fuzz",
        HLE_MISS,
        "--stdin",
        "--execs",
        "10",
        "--json",
    ]);
    let body = stdout_json(&output);
    assert_eq!(body["ok"], false, "{body}");
    assert!(body.get("data").is_none(), "{body}");
}

#[cfg(feature = "fuzz")]
#[test]
fn fuzz() {
    const PLANTED: &str = "crates/fission-fuzz/fixtures/planted_x64.elf";
    let crashed = check(
        "fuzz",
        &[
            "fuzz",
            PLANTED,
            "--name",
            "parse",
            "--execs",
            "20000",
            "--stop-on-crash",
            "--json",
        ],
    );
    assert!(
        !crashed["crashes"].as_array().unwrap().is_empty(),
        "{crashed}"
    );
    let dir = Scratch::new("fuzz");
    let written = check(
        "fuzz",
        &[
            "fuzz",
            PLANTED,
            "--stdin",
            "--execs",
            "3000",
            "--seed",
            "7",
            "--out",
            &dir.path("out"),
            "--json",
        ],
    );
    assert!(written["corpus"]["dir"].is_string(), "{written}");
    check(
        "fuzz",
        &[
            "fuzz",
            PLANTED,
            "--addr",
            "0x401000",
            "--arg",
            "ptr",
            "--arg",
            "len",
            "--arg",
            "0x10",
            "--execs",
            "300",
            "--feedback",
            "none",
            "--json",
        ],
    );
    let stopped = check(
        "fuzz",
        &[
            "fuzz",
            HLE_MISS,
            "--stdin",
            "--execs",
            "200",
            "--feedback",
            "random",
            "--json",
        ],
    );
    assert!(!stopped["emulator_stops"].as_object().unwrap().is_empty());
}

// ── The checker itself ──────────────────────────────────────────────────────

#[test]
fn the_checker_rejects_type_change_removal_and_undeclared_keys() {
    let schema = serde_json::json!({
        "type": "object",
        "required": ["a"],
        "properties": {
            "a": { "type": "string", "pattern": "^0x[0-9a-f]+$" },
            "b": { "enum": ["x", "y"] },
            "m": { "type": "object", "additionalProperties": { "type": "integer" } }
        },
        "additionalProperties": true
    });
    let good = serde_json::json!({ "a": "0x10", "b": "x", "m": { "k": 1 } });
    assert!(is_valid(&schema, &good));
    assert!(!is_valid(&schema, &serde_json::json!({ "b": "x" })));
    assert!(!is_valid(&schema, &serde_json::json!({ "a": 16 })));
    assert!(!is_valid(&schema, &serde_json::json!({ "a": "16" })));
    assert!(!is_valid(
        &schema,
        &serde_json::json!({ "a": "0x1", "b": "z" })
    ));
    assert!(!is_valid(
        &schema,
        &serde_json::json!({ "a": "0x1", "m": { "k": "1" } })
    ));

    let mut extra = Vec::new();
    undeclared(
        &schema,
        &serde_json::json!({ "a": "0x1", "new": 1 }),
        "data",
        &mut extra,
    );
    assert_eq!(extra, ["data.new"]);
    // A map's keys are data, not schema.
    let mut none = Vec::new();
    undeclared(&schema, &good, "data", &mut none);
    assert!(none.is_empty());

    let one_of = serde_json::json!({ "oneOf": [
        { "type": "object", "required": ["x"] },
        { "type": "object", "required": ["y"] }
    ]});
    assert!(is_valid(&one_of, &serde_json::json!({ "x": 1 })));
    assert!(!is_valid(&one_of, &serde_json::json!({ "x": 1, "y": 1 })));
    assert!(!is_valid(&one_of, &serde_json::json!({})));

    let bytes = serde_json::json!({ "type": "string", "pattern": "^([0-9a-f]{2})*$" });
    assert!(is_valid(&bytes, &serde_json::json!("")));
    assert!(is_valid(&bytes, &serde_json::json!("465a")));
    assert!(!is_valid(&bytes, &serde_json::json!("465")));
    assert!(!is_valid(&bytes, &serde_json::json!("46 5a")));
}
