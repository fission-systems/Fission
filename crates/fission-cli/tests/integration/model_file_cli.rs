//! Model files: `model` reports them, `info` summarizes them, and every
//! command that loads a program refuses them. Inputs are built in code.

use fission_util::tempdir::{TempDir, tempdir};
use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

/// A program, to show that a refusal is about the input and not the command.
const PROGRAM: &str = "crates/fission-loader/fixtures/x64_dyn_puts.elf";

fn command(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fission_cli"));
    command
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
    command
}

fn cli(args: &[&str]) -> Output {
    command(args).output().expect("run fission_cli")
}

fn json(output: &Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("one JSON value on stdout")
}

/// The envelope of a `--contract v1` run that exits with `code`.
fn envelope(args: &[&str], code: i32) -> Value {
    let mut argv = vec!["--contract", "v1"];
    argv.extend_from_slice(args);
    let output = cli(&argv);
    assert_eq!(output.status.code(), Some(code), "{args:?}: {output:?}");
    serde_json::from_slice(&output.stdout).expect("one JSON value on stdout")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// stderr with the error report's line wrapping undone.
fn error_text(output: &Output) -> String {
    text(&output.stderr)
        .replace('│', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) struct Inputs(TempDir);

impl Inputs {
    pub(super) fn new() -> Self {
        Self(tempdir().expect("temporary directory"))
    }

    fn path(&self, name: &str) -> String {
        let path = self.0.path().join(name);
        path.to_str().expect("utf-8 path").to_string()
    }

    /// Write `bytes` as `name` and return the path.
    pub(super) fn file(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.path(name);
        std::fs::write(&path, bytes).expect("write the input");
        path
    }
}

/// A GGUF v3 file: one metadata string and one tensor of eight F32 per name,
/// all of them inside the file.
pub(super) fn gguf(names: &[&str]) -> Vec<u8> {
    const F32: u32 = 0;
    const STRING: u32 = 8;
    const ALIGNMENT: usize = 32;
    const TENSOR_BYTES: u64 = 32;

    fn string(bytes: &mut Vec<u8>, value: &str) {
        bytes.extend_from_slice(&(value.len() as u64).to_le_bytes());
        bytes.extend_from_slice(value.as_bytes());
    }

    let mut bytes = b"GGUF".to_vec();
    bytes.extend_from_slice(&3u32.to_le_bytes());
    bytes.extend_from_slice(&(names.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&1u64.to_le_bytes());
    string(&mut bytes, "general.architecture");
    bytes.extend_from_slice(&STRING.to_le_bytes());
    string(&mut bytes, "llama");
    for (index, name) in names.iter().enumerate() {
        string(&mut bytes, name);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&8u64.to_le_bytes());
        bytes.extend_from_slice(&F32.to_le_bytes());
        bytes.extend_from_slice(&(index as u64 * TENSOR_BYTES).to_le_bytes());
    }
    bytes.resize(bytes.len().div_ceil(ALIGNMENT) * ALIGNMENT, 0);
    bytes.resize(bytes.len() + names.len() * TENSOR_BYTES as usize, 0);
    bytes
}

/// A protocol 4 pickle that calls `os.system("x")` on load. Pickle files are
/// named, not analyzed yet, so coverage is incomplete.
const PICKLE: &[u8] = b"\x80\x04cos\nsystem\n(S'x'\ntR.";

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0u32, |mut crc, &byte| {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
        }
        crc
    })
}

/// A gzip file of one stored DEFLATE block.
fn gzip_of(data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(data.len()).expect("one stored block");
    let mut bytes = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    // The last block, stored, with its length and the length's complement.
    bytes.push(0x01);
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(&(!length).to_le_bytes());
    bytes.extend_from_slice(data);
    bytes.extend_from_slice(&crc32(data).to_le_bytes());
    bytes.extend_from_slice(&u32::from(length).to_le_bytes());
    bytes
}

/// A ZIP archive of one stored file.
fn zip_of(name: &str, data: &[u8]) -> Vec<u8> {
    let size = u32::try_from(data.len()).expect("small input");
    let name_length = u16::try_from(name.len()).expect("short name");
    // Version, flags, method (stored), time and date, CRC, sizes, name length
    // and extra length, as both headers have them.
    let mut common = Vec::new();
    common.extend_from_slice(&20u16.to_le_bytes());
    common.extend_from_slice(&[0; 8]);
    common.extend_from_slice(&crc32(data).to_le_bytes());
    common.extend_from_slice(&size.to_le_bytes());
    common.extend_from_slice(&size.to_le_bytes());
    common.extend_from_slice(&name_length.to_le_bytes());
    common.extend_from_slice(&[0; 2]);

    let mut bytes = b"PK\x03\x04".to_vec();
    bytes.extend_from_slice(&common);
    bytes.extend_from_slice(name.as_bytes());
    bytes.extend_from_slice(data);
    let central = u32::try_from(bytes.len()).expect("small input");
    bytes.extend_from_slice(b"PK\x01\x02");
    bytes.extend_from_slice(&20u16.to_le_bytes());
    bytes.extend_from_slice(&common);
    // Comment length, disk, attributes and the local header's offset.
    bytes.extend_from_slice(&[0; 14]);
    bytes.extend_from_slice(name.as_bytes());
    let central_length = u32::try_from(bytes.len()).expect("small input") - central;
    bytes.extend_from_slice(b"PK\x05\x06");
    bytes.extend_from_slice(&[0; 4]);
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&central_length.to_le_bytes());
    bytes.extend_from_slice(&central.to_le_bytes());
    bytes.extend_from_slice(&[0; 2]);
    bytes
}

fn names(report: &Value) -> Vec<&str> {
    report["tensors"]["items"]
        .as_array()
        .expect("tensor rows")
        .iter()
        .map(|row| row["name"].as_str().expect("a name"))
        .collect()
}

// ── The `model` command ─────────────────────────────────────────────────────

#[test]
fn model_reports_a_gguf_as_json() {
    let inputs = Inputs::new();
    let path = inputs.file("x.gguf", &gguf(&["a", "b", "c"]));
    let report = json(&cli(&["model", &path, "--json"]));
    assert_eq!(report["path"], path);
    assert_eq!(report["format"], "gguf");
    assert_eq!(report["verdict"], "unknown", "{report}");
    assert_eq!(report["coverage"]["state"], "complete", "{report}");
    assert_eq!(report["tensors"]["total"], 3);
    assert_eq!(names(&report), ["a", "b", "c"]);
    assert_eq!(report["summary"]["parameters"], 24);
    assert_eq!(
        report["metadata"]["items"][0]["key"],
        "general.architecture"
    );
    assert_eq!(report["metadata"]["items"][0]["type"], "string");
}

#[test]
fn limit_and_offset_page_the_rows() {
    let inputs = Inputs::new();
    let path = inputs.file("x.gguf", &gguf(&["first", "second", "third"]));
    let report = json(&cli(&[
        "model", &path, "--limit", "1", "--offset", "1", "--json",
    ]));
    assert_eq!(names(&report), ["second"]);
    assert_eq!(report["tensors"]["total"], 3);
    assert_eq!(report["tensors"]["offset"], 1);

    let tensors: Vec<String> = (0..60).map(|index| format!("t{index}")).collect();
    let tensors: Vec<&str> = tensors.iter().map(String::as_str).collect();
    let many = inputs.file("many.gguf", &gguf(&tensors));
    let report = json(&cli(&["model", &many, "--json"]));
    assert_eq!(names(&report).len(), 50, "the default limit");
    assert_eq!(report["tensors"]["total"], 60);
}

#[test]
fn the_text_report_leads_with_verdict_and_coverage_and_counts_what_it_leaves_out() {
    let inputs = Inputs::new();
    let path = inputs.file("x.gguf", &gguf(&["first", "second", "third"]));
    let output = cli(&["model", &path, "--limit", "1"]);
    assert!(output.status.success(), "{output:?}");
    let report = text(&output.stdout);
    let lines: Vec<&str> = report.lines().collect();
    assert_eq!(lines[0], "Verdict: unknown", "{report}");
    assert_eq!(lines[1], "Coverage: complete", "{report}");
    assert!(report.contains("first"), "{report}");
    assert!(!report.contains("second"), "{report}");
    assert!(report.contains("2 more tensors not listed"), "{report}");
    assert!(report.contains("--offset"), "{report}");

    let pickle = inputs.file("p.pkl", PICKLE);
    let output = cli(&["model", &pickle]);
    assert!(output.status.success(), "{output:?}");
    let report = text(&output.stdout);
    let lines: Vec<&str> = report.lines().collect();
    assert_eq!(lines[0], "Verdict: unknown", "{report}");
    assert_eq!(lines[1], "Coverage: incomplete", "{report}");
    assert!(report.contains("pickle analysis"), "{report}");
}

#[test]
fn a_control_character_from_the_file_or_its_name_is_escaped() {
    let inputs = Inputs::new();
    let path = inputs.file("a\u{1b}b.gguf", &gguf(&["x\u{9b}31my"]));

    let output = cli(&["model", &path]);
    assert!(output.status.success(), "{output:?}");
    let report = text(&output.stdout);
    assert!(report.contains(r"x\u{9b}31my"), "{report}");
    assert!(!report.contains('\u{9b}'), "{report:?}");
    assert!(!report.contains('\u{1b}'), "{report:?}");

    let output = cli(&["model", &path, "--json"]);
    let report = json(&output);
    assert_eq!(names(&report), [r"x\u{9b}31my"]);
    assert!(!text(&output.stdout).contains('\u{9b}'));

    // `info` prints the same path.
    let output = cli(&["info", &path]);
    assert!(output.status.success(), "{output:?}");
    assert!(!text(&output.stdout).contains('\u{1b}'));
}

#[test]
fn a_file_that_is_no_model_is_input_not_a_model() {
    let inputs = Inputs::new();
    let notes = inputs.file("notes.txt", b"just some notes\n");
    for path in [notes.as_str(), PROGRAM] {
        let body = envelope(&["model", path, "--json"], 3);
        assert_eq!(body["ok"], false, "{body}");
        assert_eq!(body["command"], "model");
        assert_eq!(body["error"]["code"], "input_not_a_model", "{body}");
        assert_eq!(body["error"]["kind"], "input");
        assert_eq!(body["error"]["retryable"], false);
        assert!(body["error"]["hint"].is_string(), "{body}");
    }
}

#[test]
fn a_missing_file_or_a_directory_is_input_not_found() {
    let inputs = Inputs::new();
    let missing = inputs.path("no-such.gguf");
    let folder = inputs.path("folder");
    std::fs::create_dir(&folder).expect("create a folder");
    for path in [&missing, &folder] {
        let body = envelope(&["model", path, "--json"], 3);
        assert_eq!(body["error"]["code"], "input_not_found", "{body}");
    }
}

#[cfg(unix)]
#[test]
fn a_pipe_is_refused_without_being_opened() {
    let inputs = Inputs::new();
    let pipe = inputs.path("pipe");
    let made = Command::new("mkfifo").arg(&pipe).status().expect("mkfifo");
    assert!(made.success());
    // Opening a pipe with no writer blocks, so an answer at all shows that it
    // was not opened.
    let body = envelope(&["model", &pipe, "--json"], 3);
    assert_eq!(body["error"]["code"], "input_not_found", "{body}");
}

#[test]
fn fail_on_partial_exits_4_and_keeps_the_report() {
    let inputs = Inputs::new();
    let pickle = inputs.file("p.pkl", PICKLE);
    let whole = inputs.file("x.gguf", &gguf(&["a"]));

    for command in ["model", "info"] {
        let body = envelope(&[command, &pickle, "--json"], 0);
        assert_eq!(body["ok"], true, "{body}");
        assert_eq!(body["data"]["coverage"]["state"], "incomplete", "{body}");

        let body = envelope(&["--fail-on-partial", command, &pickle, "--json"], 4);
        assert_eq!(body["ok"], false, "{body}");
        assert_eq!(body["error"]["code"], "partial_failure", "{body}");
        assert_eq!(body["data"]["coverage"]["state"], "incomplete", "{body}");

        let body = envelope(&["--fail-on-partial", command, &whole, "--json"], 0);
        assert_eq!(body["ok"], true, "{body}");
    }
}

#[test]
fn flags_that_load_a_program_are_reported_as_ignored_by_model() {
    let inputs = Inputs::new();
    let path = inputs.file("x.gguf", &gguf(&["a"]));
    let output = cli(&[
        "--arch", "arm64", "--member", "m", "--no-db", "model", &path,
    ]);
    assert!(output.status.success(), "{output:?}");
    let stderr = text(&output.stderr);
    for flag in ["--arch", "--member", "--no-db"] {
        assert!(
            stderr.contains(&format!("`{flag}` is accepted but ignored by `model`")),
            "{stderr}"
        );
    }
}

// ── Commands that load a program ────────────────────────────────────────────

/// Every command that loads one program, as arguments before and after the
/// input. `{out}` and `{script}` are filled in.
const LOADING: &[&[&str]] = &[
    &["decomp", "{in}", "--addr", "0x0", "--json"],
    &["decomp", "{in}", "--all", "--json"],
    &["list", "{in}", "--json"],
    &["disasm", "{in}", "--addr", "0x0", "--json"],
    &["raw-pcode", "{in}", "--addr", "0x0", "--json"],
    &["pcode-stages", "{in}", "--addr", "0x0", "--json"],
    &["nir-stats", "{in}", "--addr", "0x0", "--json"],
    &["pcode-topology", "{in}", "--addr", "0x0", "--json"],
    &["info", "{in}", "--sections", "--json"],
    &["info", "{in}", "--imports", "--json"],
    &["info", "{in}", "--exports", "--json"],
    &["strings", "{in}", "--json"],
    &["hex", "{in}", "--addr", "0x0", "--json"],
    &["search", "{in}", "--text", "a", "--json"],
    &[
        "patch", "{in}", "--addr", "0x0", "--nop", "1", "--output", "{out}", "--json",
    ],
    &["xrefs", "{in}", "--json"],
    &["callgraph", "{in}", "--json"],
    &["leads", "{in}", "--json"],
    &["identify", "{in}", "--json"],
    &["types", "{in}", "--json"],
    &["whatis", "{in}", "--addr", "0x0", "--json"],
    &["similar", "{in}", "--json"],
    &["inventory", "program-metadata", "{in}", "--json"],
    &["db", "{in}", "show", "--json"],
    &["script", "run", "{in}", "--script", "{script}", "--json"],
    &[
        "evidence", "explain", "{in}", "--addr", "0x0", "--store", "{out}", "--json",
    ],
    &["sandbox", "{in}", "--json"],
    &["boot", "{in}", "--json"],
    &["fuzz", "{in}", "--execs", "1", "--json"],
    &["call", "{in}", "--addr", "0x0", "--json"],
    &["verify", "{in}", "--addr", "0x0", "--json"],
    &["debug", "init", "{in}", "--json"],
    &["debug", "session", "{in}", "-c", "continue", "--json"],
];

fn filled<'a>(argv: &[&'a str], input: &'a str, out: &'a str, script: &'a str) -> Vec<&'a str> {
    argv.iter()
        .map(|arg| match *arg {
            "{in}" => input,
            "{out}" => out,
            "{script}" => script,
            other => other,
        })
        .collect()
}

#[test]
fn commands_that_load_a_program_refuse_a_model_file() {
    let inputs = Inputs::new();
    let model = inputs.file("x.gguf", &gguf(&["a"]));
    let out = inputs.path("out");
    let script = inputs.file("s.rhai", b"emit(\"ran\");\n");
    let mut failures = Vec::new();
    for argv in LOADING {
        let mut args = vec!["--contract", "v1"];
        args.extend(filled(argv, &model, &out, &script));
        let output = cli(&args);
        let body: Value = serde_json::from_slice(&output.stdout).unwrap_or_default();
        let hinted = body["error"]["hint"]
            .as_str()
            .is_some_and(|hint| hint.contains("`model "));
        if output.status.code() != Some(3) || body["error"]["code"] != "input_is_model" || !hinted {
            failures.push(format!("{argv:?}: {:?} {body}", output.status.code()));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn the_refusal_names_the_model_command_in_text_mode() {
    let inputs = Inputs::new();
    let model = inputs.file("x.gguf", &gguf(&["a"]));
    let output = cli(&["decomp", &model, "--addr", "0x0"]);
    assert!(!output.status.success());
    let stderr = error_text(&output);
    assert!(stderr.contains("a model file (gguf)"), "{stderr}");
    assert!(stderr.contains("fission_cli model"), "{stderr}");

    // An `ir_version` and a `graph` of one field: an ONNX file.
    let onnx = inputs.file("x.onnx", &[0x08, 0x08, 0x3a, 0x02, 0x12, 0x00]);
    let output = cli(&["decomp", &onnx, "--addr", "0x0"]);
    assert!(!output.status.success());
    let stderr = error_text(&output);
    assert!(stderr.contains("a model file (onnx)"), "{stderr}");
}

#[test]
fn a_model_file_is_refused_before_any_resource_is_looked_for() {
    let inputs = Inputs::new();
    let model = inputs.file("x.gguf", &gguf(&["a"]));
    let script = inputs.file("s.rhai", b"emit(\"ran\");\n");
    let out = inputs.path("out");
    let missing = inputs.path("no-specs");
    let run = |args: &[&str]| {
        let mut argv = vec!["--contract", "v1"];
        argv.extend_from_slice(args);
        let output = command(&argv)
            .env("FISSION_SLEIGH_SPEC_DIR", &missing)
            .output()
            .expect("run fission_cli");
        serde_json::from_slice::<Value>(&output.stdout).expect("an envelope")
    };
    // The control: a program needs the resources that are not there.
    let program = run(&["decomp", PROGRAM, "--addr", "0x0", "--json"]);
    assert_eq!(
        program["error"]["code"], "resource_root_missing",
        "{program}"
    );

    let mut failures = Vec::new();
    for argv in LOADING {
        let body = run(&filled(argv, &model, &out, &script));
        if body["error"]["code"] != "input_is_model" {
            failures.push(format!("{argv:?}: {body}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    for args in [&["info", &model, "--json"], &["model", &model, "--json"]] {
        let body = run(args);
        assert_eq!(body["ok"], true, "{body}");
    }
}

#[test]
fn a_raw_image_is_still_loaded_as_bytes() {
    let inputs = Inputs::new();
    let model = inputs.file("x.gguf", &gguf(&["a"]));
    let raw = ["--base", "0x0", "--language", "x86:LE:64:default"];
    let run = |args: &[&str]| {
        let mut argv = raw.to_vec();
        argv.extend_from_slice(args);
        cli(&argv)
    };
    let rows = json(&run(&[
        "disasm", &model, "--addr", "0x0", "--count", "1", "--json", "--no-db",
    ]));
    assert_eq!(rows[0]["address"], "0x0", "{rows}");
    let info = json(&run(&["info", &model, "--json", "--no-db"]));
    assert!(info["verdict"].is_null(), "{info}");
}

/// The emulator runs the same raw image as `disasm` reads, whatever its first
/// bytes claim.
#[test]
fn a_raw_image_that_starts_like_a_model_runs_in_the_sandbox() {
    let inputs = Inputs::new();
    // The GGUF magic, then `nop`s up to a jump to itself at 0x10.
    let mut image = b"GGUF".to_vec();
    image.resize(0x10, 0x90);
    image.extend_from_slice(&[0xeb, 0xfe]);
    let path = inputs.file("raw.bin", &image);
    let body = envelope(
        &[
            "sandbox",
            &path,
            "--base",
            "0x1000",
            "--language",
            "x86:LE:64:default",
            "--entry",
            "0x1010",
            "--max-inst",
            "10",
            "--json",
        ],
        0,
    );
    assert_eq!(body["data"]["format"], "Raw Binary", "{body}");
    assert_eq!(body["data"]["metrics"]["instructions"], 10, "{body}");
}

/// On macOS `/dev/stdin` is the caller's own descriptor, so what the model
/// check reads must still be there for the load.
#[cfg(unix)]
#[test]
fn a_program_on_standard_input_is_still_loaded() {
    let program = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../..")).join(PROGRAM);
    for name in ["info", "list"] {
        let output = command(&[name, "/dev/stdin"])
            .stdin(std::fs::File::open(&program).expect("open the program"))
            .output()
            .expect("run fission_cli");
        assert!(output.status.success(), "{name}: {output:?}");
    }
}

#[test]
fn a_model_member_of_a_zip_is_refused() {
    let inputs = Inputs::new();
    let archive = inputs.file("x.zip", &zip_of("m.gguf", &gguf(&["a"])));

    let listing = json(&cli(&["info", &archive, "--json"]));
    assert_eq!(listing["members"][0]["name"], "m.gguf", "{listing}");

    for command in ["info", "list"] {
        let body = envelope(&[command, &archive, "--member", "m.gguf", "--json"], 3);
        assert_eq!(body["error"]["code"], "input_is_model", "{body}");
    }
}

/// `model` and `info` do not read inside an archive or a compressed file, so
/// the refusal of a member says to extract it.
#[test]
fn the_refusal_of_a_member_says_to_extract_it() {
    let inputs = Inputs::new();
    let zip = inputs.file("x.zip", &zip_of("m.gguf", &gguf(&["a"])));
    let gzip = inputs.file("m.gguf.gz", &gzip_of(&gguf(&["a"])));
    for args in [
        &["info", &zip, "--member", "m.gguf", "--json"][..],
        &["list", &zip, "--member", "m.gguf", "--json"],
        &["info", &gzip, "--json"],
        &["list", &gzip, "--json"],
    ] {
        let body = envelope(args, 3);
        assert_eq!(body["error"]["code"], "input_is_model", "{body}");
        for field in ["message", "hint"] {
            let told = body["error"][field].as_str().expect("a string");
            assert!(
                told.to_lowercase().contains("extract"),
                "{args:?} {field}: {told}"
            );
        }
        let message = body["error"]["message"].as_str().expect("a message");
        assert!(!message.contains("`fission_cli model <file>`"), "{message}");
        assert!(!message.contains("lists its members"), "{message}");
    }
}

#[test]
fn decomp_dir_skips_a_model_file() {
    let inputs = Inputs::new();
    let folder = inputs.path("in");
    std::fs::create_dir(&folder).expect("create the input folder");
    std::fs::write(Path::new(&folder).join("x.gguf"), gguf(&["a"])).expect("write the model");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../")
            .join(PROGRAM),
        Path::new(&folder).join("program"),
    )
    .expect("copy the program");
    let out = inputs.path("out");

    let run = json(&cli(&["decomp-dir", &folder, "-o", &out, "--json"]));
    assert_eq!(
        run["results"].as_array().expect("results").len(),
        1,
        "{run}"
    );
    assert_eq!(run["results"][0]["path"], "program");
    assert_eq!(run["skipped"][0]["path"], "x.gguf", "{run}");
    assert_eq!(run["skipped"][0]["reason"], "a model file (gguf)", "{run}");
}

// ── `info` ──────────────────────────────────────────────────────────────────

#[test]
fn info_summarizes_a_model_file() {
    let inputs = Inputs::new();
    let path = inputs.file("x.gguf", &gguf(&["a", "b"]));
    let info = json(&cli(&["info", &path, "--json"]));
    let keys: Vec<&str> = info
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "coverage", "findings", "format", "path", "size", "summary", "verdict"
        ],
        "{info}"
    );
    assert_eq!(info["path"], path);
    assert_eq!(info["format"], "gguf");
    assert_eq!(info["verdict"], "unknown");
    assert_eq!(info["coverage"]["state"], "complete");
    assert_eq!(info["summary"]["tensors"], 2);
    assert_eq!(info["findings"]["total"], 0);

    let output = cli(&["info", &path]);
    assert!(output.status.success(), "{output:?}");
    let report = text(&output.stdout);
    assert_eq!(report.lines().next(), Some("Verdict: unknown"), "{report}");
    assert!(report.contains("Coverage: complete"), "{report}");
    assert!(report.contains("fission_cli model"), "{report}");
}

#[test]
fn info_on_a_model_works_with_an_empty_resource_root() {
    let inputs = Inputs::new();
    let path = inputs.file("x.gguf", &gguf(&["a"]));
    let empty = inputs.path("empty-root");
    std::fs::create_dir(&empty).expect("create the folder");
    let info = json(&cli(&["--resource-root", &empty, "info", &path, "--json"]));
    assert_eq!(info["format"], "gguf");
}

/// What `info` refuses for a program it refuses for a model file too.
#[test]
fn info_on_a_model_refuses_half_of_the_raw_image_flags() {
    let inputs = Inputs::new();
    let path = inputs.file("x.gguf", &gguf(&["a"]));
    for (flag, message) in [("--base", "--language"), ("--entry", "--base")] {
        for input in [path.as_str(), PROGRAM] {
            let output = cli(&["info", input, flag, "0x1000", "--json"]);
            assert!(!output.status.success(), "{input} {flag}: {output:?}");
            assert!(output.stdout.is_empty(), "{input} {flag}: {output:?}");
            let stderr = error_text(&output);
            assert!(stderr.contains(message), "{input} {flag}: {stderr}");
        }
    }
}

#[test]
fn info_says_that_a_load_or_database_flag_does_nothing_on_a_model() {
    let inputs = Inputs::new();
    let path = inputs.file("x.gguf", &gguf(&["a"]));
    let folder = inputs.path("lib");
    std::fs::create_dir(&folder).expect("create the folder");
    let database = inputs.path("x.db.json");
    for flags in [
        &["--language", "x86:LE:64:default"][..],
        &["--library-path", &folder],
        &["--db", &database],
        &["--no-db"],
    ] {
        let mut argv = vec!["info", &path, "--json"];
        argv.extend_from_slice(flags);
        let output = cli(&argv);
        let info = json(&output);
        assert_eq!(info["format"], "gguf", "{info}");
        let stderr = text(&output.stderr);
        assert!(
            stderr.contains(flags[0]) && stderr.contains("ignored"),
            "{flags:?}: {stderr}"
        );
    }
    let output = cli(&["info", &path, "--json"]);
    assert!(output.stderr.is_empty(), "{output:?}");
}

#[test]
fn info_says_that_a_program_view_flag_does_nothing_on_a_model() {
    let inputs = Inputs::new();
    let path = inputs.file("x.gguf", &gguf(&["a"]));
    for flag in ["--identity", "--detections", "--xrefs"] {
        let output = cli(&["info", &path, flag, "--json"]);
        let info = json(&output);
        assert_eq!(info["format"], "gguf", "{info}");
        let stderr = text(&output.stderr);
        assert!(
            stderr.contains(flag) && stderr.contains("ignored"),
            "{stderr}"
        );
    }
}
