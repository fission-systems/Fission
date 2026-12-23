//! Developer onboarding, offline release notes, PGO planning and the bounded
//! CI helper check.
//!
//! Read-only: the commands probe tools, print plans and call the repository's
//! release-notes script; none installs, builds or writes anything.

use crate::args::{Flag, Usage, split_args, usage};
use crate::evidence::{root, text_lines};
use crate::json::Json;
use crate::semantic_fuzz::process::{self, Status};
use crate::toml;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

const USAGE: &str = "usage: cargo xtask setup <check | plan>
       cargo xtask changelog <render | check> --data FILE --version VERSION [--previous-notes FILE]
       cargo xtask pgo plan --out DIR [--jobs 1..4]
       cargo xtask ci check";

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const PROBE_OUTPUT_CAP: usize = 1 << 20;
const UNIT_SEPARATOR: char = '\u{1f}';

/// What a failed command line or a failed run reports.
enum Fail {
    Usage(Usage),
    Run(String),
}

impl From<Usage> for Fail {
    fn from(usage: Usage) -> Self {
        Fail::Usage(usage)
    }
}

impl From<String> for Fail {
    fn from(message: String) -> Self {
        Fail::Run(message)
    }
}

impl From<&str> for Fail {
    fn from(message: &str) -> Self {
        Fail::Run(message.to_string())
    }
}

// --- tool availability ------------------------------------------------------

struct Tool {
    name: &'static str,
    program: &'static str,
    args: &'static [&'static str],
    required: bool,
    install: &'static str,
}

const TOOLS: [Tool; 10] = [
    Tool {
        name: "git",
        program: "git",
        args: &["--version"],
        required: true,
        install: "Install Git with your operating system's package manager.",
    },
    Tool {
        name: "rustc",
        program: "rustc",
        args: &["--version"],
        required: true,
        install: "Install Rust via rustup using the repository's required toolchain.",
    },
    Tool {
        name: "cargo",
        program: "cargo",
        args: &["--version"],
        required: true,
        install: "Install Cargo with the selected Rust toolchain.",
    },
    Tool {
        name: "python3",
        program: "python3",
        args: &["--version"],
        required: true,
        install: "Install Python 3.12 or newer.",
    },
    Tool {
        name: "bash",
        program: "bash",
        args: &["--version"],
        required: true,
        install: "Install Bash using your operating system's package manager.",
    },
    Tool {
        name: "nextest",
        program: "cargo",
        args: &["nextest", "--version"],
        required: true,
        install: "cargo install cargo-nextest --locked",
    },
    Tool {
        name: "machete",
        program: "cargo",
        args: &["machete", "--version"],
        required: false,
        install: "cargo install cargo-machete --locked",
    },
    Tool {
        name: "mkdocs",
        program: "mkdocs",
        args: &["--version"],
        required: false,
        install: "Install scripts/ci/doc-check-requirements.txt in an isolated Python environment.",
    },
    Tool {
        name: "llvm-cov",
        program: "cargo",
        args: &["llvm-cov", "--version"],
        required: false,
        install: "cargo install cargo-llvm-cov --locked",
    },
    Tool {
        name: "gh",
        program: "gh",
        args: &["--version"],
        required: false,
        install: "Install GitHub CLI using its official distribution.",
    },
];

struct Probe<'a> {
    tool: &'a Tool,
    available: bool,
    version: Option<String>,
}

/// The first line a version command prints (stdout, then stderr).
fn first_line(output: &process::Output) -> Option<String> {
    let text = format!("{}\n{}", output.stdout_text(), output.stderr_text());
    let text = text.trim_matches(crate::evidence::is_py_space);
    text_lines(text).first().map(|line| (*line).to_string())
}

fn probe<'a>(tool: &'a Tool, dir: &Path, timeout: Duration) -> Probe<'a> {
    let args: Vec<String> = tool.args.iter().map(|a| (*a).to_string()).collect();
    let output = process::run(
        Path::new(tool.program),
        &args,
        dir,
        timeout,
        PROBE_OUTPUT_CAP,
    );
    let available = output.status == Status::Exit(0);
    let version = if available { first_line(&output) } else { None };
    Probe {
        tool,
        available,
        version,
    }
}

fn ready(probes: &[Probe]) -> bool {
    probes
        .iter()
        .filter(|p| p.tool.required)
        .all(|p| p.available)
}

fn setup_report(probes: &[Probe]) -> Json {
    let rows: Vec<Json> = probes
        .iter()
        .map(|p| {
            Json::object()
                .field("name", p.tool.name)
                .field("required", p.tool.required)
                .field("available", p.available)
                .field("version", p.version.clone())
        })
        .collect();
    Json::object()
        .field("schema_version", 1)
        .field("tools", rows)
        .field("ready", ready(probes))
        .field(
            "note",
            "Availability probe only; CI may require additional tools.",
        )
}

fn setup_plan(probes: &[Probe]) -> Json {
    let mut missing: Vec<&Tool> = probes
        .iter()
        .filter(|p| !p.available)
        .map(|p| p.tool)
        .collect();
    missing.sort_by_key(|tool| tool.name);
    let actions: Vec<Json> = missing
        .iter()
        .map(|tool| {
            Json::object()
                .field("tool", tool.name)
                .field("instruction", tool.install)
        })
        .collect();
    Json::object()
        .field("schema_version", 1)
        .field("actions", actions)
        .field(
            "note",
            "Plan only; no installation or configuration changes.",
        )
}

fn setup(action: &str) -> Result<(Json, u8), Fail> {
    let dir = root()?;
    let probes: Vec<Probe> = TOOLS
        .iter()
        .map(|tool| probe(tool, &dir, PROBE_TIMEOUT))
        .collect();
    match action {
        "plan" => Ok((setup_plan(&probes), 0)),
        _ => Ok((setup_report(&probes), u8::from(!ready(&probes)))),
    }
}

// --- PGO plan ---------------------------------------------------------------

/// `[A-Za-z0-9_]+(-[A-Za-z0-9_]+){2,}`
fn is_triple(text: &str) -> bool {
    let part = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    text.split('-').count() >= 3 && text.split('-').all(part)
}

fn command_text(program: &str, args: &[&str], dir: &Path) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .current_dir(dir)
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "{program} {} failed: {}",
            args.join(" "),
            output.status
        ));
    }
    String::from_utf8(output.stdout).map_err(|_| format!("{program} output is not UTF-8"))
}

/// `(host triple, full `rustc -vV` text, sysroot)`
fn rustc_info(dir: &Path) -> Result<(String, String, PathBuf), String> {
    let version = command_text("rustc", &["-vV"], dir)?;
    let host = text_lines(&version)
        .into_iter()
        .find_map(|l| l.strip_prefix("host: "))
        .unwrap_or_default();
    let sysroot = PathBuf::from(
        command_text("rustc", &["--print", "sysroot"], dir)?
            .trim_matches(crate::evidence::is_py_space),
    );
    if !is_triple(host) || !sysroot.is_absolute() {
        return Err("cannot determine Rust host and sysroot".into());
    }
    Ok((
        host.to_string(),
        version
            .trim_matches(crate::evidence::is_py_space)
            .to_string(),
        sysroot,
    ))
}

/// The fresh output directory, with its parent resolved: it must not exist
/// (not even as a dangling link) and its parent must.
fn fresh_output(out: &Path) -> Result<PathBuf, String> {
    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if out.symlink_metadata().is_ok() || !parent.is_dir() {
        return Err("PGO output must be a fresh directory with an existing parent".into());
    }
    let name = out.file_name().ok_or("PGO output has no directory name")?;
    let resolved = parent
        .canonicalize()
        .map_err(|e| format!("PGO output parent: {e}"))?
        .join(name);
    let text = resolved.to_str().ok_or("PGO output is not UTF-8")?;
    if text.contains(['\0', UNIT_SEPARATOR, '\n', '\r']) {
        return Err("PGO output contains an invalid separator".into());
    }
    Ok(resolved)
}

/// A table, nothing, or an error for any other value.
fn subtable(value: Option<&toml::Value>) -> Result<Option<&toml::Table>, &'static str> {
    match value {
        None => Ok(None),
        Some(v) => v
            .as_table()
            .map(Some)
            .ok_or("expected explicit array of repository target rustflags"),
    }
}

/// `target.<host>.rustflags` of the repository's Cargo configuration.
fn repository_rustflags(root: &Path, host: &str) -> Result<Vec<String>, String> {
    let file = root.join(".cargo/config.toml");
    let text = std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    let config = toml::parse(&text).map_err(|e| format!(".cargo/config.toml: {e}"))?;
    let Some(target) = subtable(config.get("target"))? else {
        return Ok(Vec::new());
    };
    let Some(host_table) = subtable(target.get(host))? else {
        return Ok(Vec::new());
    };
    let Some(flags) = host_table.get("rustflags") else {
        return Ok(Vec::new());
    };
    let invalid = "expected explicit array of repository target rustflags";
    flags
        .as_array()
        .ok_or(invalid)?
        .iter()
        .map(|flag| match flag.as_str() {
            Some(text) if !text.contains(UNIT_SEPARATOR) => Ok(text.to_string()),
            _ => Err(invalid.to_string()),
        })
        .collect()
}

struct Plan<'a> {
    host: &'a str,
    out: &'a Path,
    jobs: u8,
    flags: &'a [String],
}

impl Plan<'_> {
    fn build(&self) -> Vec<String> {
        let jobs = self.jobs.to_string();
        [
            "cargo",
            "build",
            "--locked",
            "--release",
            "-p",
            "fission-cli",
            "--target",
            self.host,
            "--jobs",
            &jobs,
        ]
        .map(String::from)
        .to_vec()
    }

    fn executable(&self) -> &'static str {
        if self.host.split('-').any(|part| part == "windows") {
            "fission_cli.exe"
        } else {
            "fission_cli"
        }
    }

    fn stage(&self, name: &str, extra: &[String]) -> (Json, String) {
        let target_dir = self.out.join(name);
        let flags: Vec<&str> = self.flags.iter().chain(extra).map(String::as_str).collect();
        let binary = target_dir
            .join(self.host)
            .join("release")
            .join(self.executable())
            .display()
            .to_string();
        let env = Json::object()
            .field("CARGO_TARGET_DIR", target_dir.display().to_string())
            .field(
                "CARGO_ENCODED_RUSTFLAGS",
                flags.join(&UNIT_SEPARATOR.to_string()),
            );
        let stage = Json::object()
            .field("argv", self.build())
            .field("env", env)
            .field("binary", binary.clone());
        (stage, binary)
    }
}

fn pgo_plan(
    host: &str,
    version: &str,
    sysroot: &Path,
    out: &Path,
    jobs: u8,
    root: &Path,
) -> Result<Json, String> {
    if !is_triple(host) || !(1..=4).contains(&jobs) {
        return Err("invalid native host or job limit".into());
    }
    let out = fresh_output(out)?;
    let flags = repository_rustflags(root, host)?;
    if flags
        .iter()
        .any(|f| f.contains("profile-generate") || f.contains("profile-use"))
    {
        return Err("repository target flags already contain PGO instrumentation".into());
    }
    let (raw, merged) = (out.join("raw"), out.join("merged.profdata"));
    let mut profdata = sysroot
        .join("lib")
        .join("rustlib")
        .join(host)
        .join("bin")
        .join("llvm-profdata");
    if host.ends_with("windows-msvc") || host.split('-').any(|part| part == "windows") {
        profdata.set_extension("exe");
    }
    let plan = Plan {
        host,
        out: &out,
        jobs,
        flags: &flags,
    };
    let (baseline, _) = plan.stage("baseline", &[]);
    let (instrumented, binary) = plan.stage(
        "instrumented",
        &[format!("-Cprofile-generate={}", raw.display())],
    );
    let use_flags = [
        format!("-Cprofile-use={}", merged.display()),
        "-Cllvm-args=-pgo-warn-missing-function".to_string(),
    ];
    let (optimized, _) = plan.stage("optimized", &use_flags);
    let training = Json::object()
        .field("binary", binary)
        .field("profile_directory", raw.display().to_string())
        .field(
            "requirement",
            "Run representative authorized workloads; no workload is selected or executed.",
        );
    let merge_argv: Vec<String> = [
        profdata.display().to_string(),
        "merge".into(),
        "-o".into(),
        merged.display().to_string(),
        raw.display().to_string(),
    ]
    .to_vec();
    Ok(Json::object()
        .field("schema_version", 1)
        .field("status", "plan_only")
        .field("host", host)
        .field("rustc", version)
        .field("output", out.display().to_string())
        .field("jobs", u32::from(jobs))
        .field("llvm_profdata", profdata.display().to_string())
        .field("llvm_profdata_present", profdata.is_file())
        .field("baseline", baseline)
        .field("instrumented", instrumented)
        .field("training", training)
        .field("merge", Json::object().field("argv", merge_argv))
        .field("optimized", optimized)
        .field("requirements", [
            "Use a clean fixed revision, matching toolchain and identical features across all stages.",
            "Review inherited Cargo configuration and environment; encoded flags include only repository target rustflags.",
            "Create fresh output and raw directories, and use the matching llvm-tools-preview component.",
            "Run only on an approved build host; check semantic correctness and compare independent baseline measurements.",
        ].to_vec())
        .field("note", "No directory created, no build, training or profile merge executed."))
}

// --- repository scripts -----------------------------------------------------

/// An absolute path as `Path.resolve()` gives it, for scripts that run in the
/// checkout rather than here.
fn absolute(path: &Path) -> PathBuf {
    path.canonicalize()
        .or_else(|_| std::path::absolute(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

/// Runs `python3 args` in the checkout with this process's output, and
/// returns its exit code.
fn script(args: &[String]) -> Result<u8, Fail> {
    let status = Command::new("python3")
        .args(args)
        .current_dir(root()?)
        .status()
        .map_err(|e| format!("python3: {e}"))?;
    Ok(status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .unwrap_or(1))
}

/// The release script's arguments; it owns the note classification and format.
fn release_notes_args(
    action: &str,
    data: &Path,
    version: &str,
    previous: Option<&Path>,
) -> Vec<String> {
    let command = if action == "check" { "bump" } else { "render" };
    let mut args: Vec<String> = ["scripts/release/draft_notes.py", command]
        .map(String::from)
        .to_vec();
    args.extend([
        "--data".into(),
        absolute(data).display().to_string(),
        "--version".into(),
        version.into(),
    ]);
    if action == "render" {
        args.extend(["--out".into(), "-".into()]);
        if let Some(previous) = previous {
            args.extend([
                "--previous-notes".into(),
                absolute(previous).display().to_string(),
            ]);
        }
    }
    args
}

/// The release-notes helper's own tests; the xtask unit tests cover the rest
/// of this module.
fn ci_check() -> Result<u8, Fail> {
    let args = [
        "-m",
        "unittest",
        "discover",
        "-s",
        "scripts/release",
        "-p",
        "test_draft_notes.py",
    ];
    script(&args.map(String::from))
}

// --- command line -----------------------------------------------------------

fn execute(name: &str, args: &[String]) -> Result<Outcome, Fail> {
    match name {
        "setup" => {
            let parsed = split_args(args, &[], &[])?;
            let [action] = parsed.positional.as_slice() else {
                return usage("setup needs one action: check or plan")?;
            };
            match action.as_str() {
                "check" | "plan" => setup(action).map(Outcome::Json),
                _ => usage("setup action must be check or plan")?,
            }
        }
        "changelog" => changelog(args),
        "pgo" => pgo(args),
        "ci" => match args {
            [action] if action == "check" => ci_check().map(Outcome::Code),
            _ => usage("ci takes only the action: check")?,
        },
        other => usage(format!("unknown lifecycle command {other:?}"))?,
    }
}

enum Outcome {
    Json((Json, u8)),
    Code(u8),
}

fn changelog(args: &[String]) -> Result<Outcome, Fail> {
    let action = match args.first().map(String::as_str) {
        Some(a @ ("render" | "check")) => a,
        _ => return usage("changelog needs an action: render or check")?,
    };
    let valued: &[Flag] = if action == "render" {
        &[Flag("--data"), Flag("--version"), Flag("--previous-notes")]
    } else {
        &[Flag("--data"), Flag("--version")]
    };
    let parsed = split_args(&args[1..], valued, &[])?;
    if !parsed.positional.is_empty() {
        return usage("changelog takes only options")?;
    }
    let data = PathBuf::from(parsed.required(Flag("--data"))?);
    let version = parsed.required(Flag("--version"))?;
    let previous = parsed.option(Flag("--previous-notes")).map(PathBuf::from);
    script(&release_notes_args(
        action,
        &data,
        version,
        previous.as_deref(),
    ))
    .map(Outcome::Code)
}

fn pgo(args: &[String]) -> Result<Outcome, Fail> {
    if args.first().map(String::as_str) != Some("plan") {
        return usage("pgo needs the action: plan")?;
    }
    let parsed = split_args(&args[1..], &[Flag("--out"), Flag("--jobs")], &[])?;
    if !parsed.positional.is_empty() {
        return usage("pgo plan takes only options")?;
    }
    let out = PathBuf::from(parsed.required(Flag("--out"))?);
    let jobs = match parsed.option(Flag("--jobs")) {
        None => 2,
        Some(text) => match text.parse::<u8>() {
            Ok(n @ 1..=4) => n,
            _ => return usage("--jobs must be an integer from 1 to 4")?,
        },
    };
    let dir = root()?;
    let (host, version, sysroot) = rustc_info(&dir)?;
    pgo_plan(&host, &version, &sysroot, &out, jobs, &dir)
        .map(|plan| Outcome::Json((plan, 0)))
        .map_err(Fail::Run)
}

pub fn run(name: &str, args: &[String]) -> ExitCode {
    match execute(name, args) {
        Ok(Outcome::Code(code)) => ExitCode::from(code),
        Ok(Outcome::Json((report, code))) => {
            print!("{}", report.render_ascii());
            ExitCode::from(code)
        }
        Err(Fail::Usage(Usage(message))) => {
            eprintln!("lifecycle: {message}\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Fail::Run(message)) => {
            eprintln!("lifecycle: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::TempDir;

    fn probes(missing: &[&str]) -> Vec<Probe<'static>> {
        TOOLS
            .iter()
            .map(|tool| Probe {
                tool,
                available: !missing.contains(&tool.name),
                version: Some("v".into()),
            })
            .collect()
    }

    fn strings(json: &Json, key: &str) -> Vec<String> {
        json.get(key)
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .map(|row| row.get("tool").and_then(Json::as_str).unwrap().to_string())
            .collect()
    }

    #[test]
    fn setup_separates_required_from_optional_tools() {
        let optional = probes(&["machete"]);
        assert!(ready(&optional));
        assert_eq!(strings(&setup_plan(&optional), "actions"), ["machete"]);
        let required = probes(&["nextest", "gh"]);
        assert!(!ready(&required));
        assert_eq!(
            strings(&setup_plan(&required), "actions"),
            ["gh", "nextest"]
        );
        assert_eq!(
            setup_report(&required).get("ready"),
            Some(&Json::Bool(false))
        );
        assert!(strings(&setup_plan(&probes(&[])), "actions").is_empty());
    }

    #[test]
    fn every_tool_has_one_install_instruction_and_a_unique_name() {
        let mut names: Vec<_> = TOOLS.iter().map(|t| t.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), TOOLS.len());
        assert!(TOOLS.iter().all(|t| !t.install.is_empty()));
    }

    #[cfg(unix)]
    #[test]
    fn a_probe_reads_the_first_line_and_kills_a_command_that_hangs() {
        let try_script = |script: &'static str, timeout: Duration| {
            let args: &'static [&'static str] = Box::leak(Box::new(["-c", script]));
            let tool = Tool {
                name: "t",
                program: "sh",
                args,
                required: true,
                install: "",
            };
            let found = probe(&tool, &std::env::temp_dir(), timeout);
            (found.available, found.version)
        };
        let long = Duration::from_secs(5);
        assert_eq!(
            try_script("printf '\\n  first\\nsecond\\n'", long),
            (true, Some("first".into()))
        );
        assert_eq!(try_script("echo err >&2", long), (true, Some("err".into())));
        assert_eq!(try_script("echo nope; exit 1", long), (false, None));
        let started = std::time::Instant::now();
        assert_eq!(
            try_script("sleep 30", Duration::from_millis(200)),
            (false, None)
        );
        assert!(started.elapsed() < Duration::from_secs(10));
        let missing = Tool {
            name: "t",
            program: "xtask-no-such-program",
            args: &[],
            required: true,
            install: "",
        };
        assert!(!probe(&missing, &std::env::temp_dir(), Duration::from_secs(1)).available);
    }

    #[test]
    fn host_triples_need_three_plain_parts() {
        for good in ["aarch64-apple-darwin", "x86_64-pc-windows-msvc", "a-b-c-d"] {
            assert!(is_triple(good), "{good}");
        }
        for bad in [
            "",
            "a-b",
            "a--b-c",
            "-a-b-c",
            "a-b-c-",
            "a b-c-d",
            "x86_64-unknown-linux-gnu\n",
            "é-b-c",
        ] {
            assert!(!is_triple(bad), "{bad:?}");
        }
    }

    fn repository(config: &str) -> TempDir {
        let root = TempDir::new().unwrap();
        std::fs::create_dir(root.path().join(".cargo")).unwrap();
        std::fs::write(root.path().join(".cargo/config.toml"), config).unwrap();
        root
    }

    const DARWIN: &str = "aarch64-apple-darwin";

    fn plan_in(root: &TempDir, host: &str, name: &str, jobs: u8) -> Result<Json, String> {
        pgo_plan(
            host,
            "fixture",
            root.path(),
            &root.path().join(name),
            jobs,
            root.path(),
        )
    }

    fn field<'a>(json: &'a Json, path: &[&str]) -> &'a Json {
        path.iter().fold(json, |at, key| {
            at.get(key).unwrap_or_else(|| panic!("missing {key}"))
        })
    }

    #[test]
    fn pgo_stages_share_flags_and_differ_in_directories() {
        let root = repository(
            "[target.aarch64-apple-darwin]\nrustflags = [\"-C\", \"split-debuginfo=unpacked\"]\n",
        );
        let plan = plan_in(&root, DARWIN, "new", 2).unwrap();
        assert!(
            !root.path().join("new").exists(),
            "planning creates nothing"
        );
        assert_eq!(
            field(&plan, &["baseline", "argv"]),
            field(&plan, &["optimized", "argv"])
        );
        let flags = |stage: &str| {
            field(&plan, &[stage, "env", "CARGO_ENCODED_RUSTFLAGS"])
                .as_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(flags("baseline"), "-C\u{1f}split-debuginfo=unpacked");
        assert!(flags("instrumented").ends_with(&format!(
            "-Cprofile-generate={}",
            root.path().join("new/raw").display()
        )));
        assert!(flags("optimized").contains("-Cprofile-use="));
        assert!(flags("optimized").ends_with("-Cllvm-args=-pgo-warn-missing-function"));
        let dirs: std::collections::BTreeSet<_> = ["baseline", "instrumented", "optimized"]
            .iter()
            .map(|stage| {
                field(&plan, &[stage, "env", "CARGO_TARGET_DIR"])
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(dirs.len(), 3);
        assert_eq!(
            field(&plan, &["training", "binary"]),
            field(&plan, &["instrumented", "binary"])
        );
        assert_eq!(field(&plan, &["jobs"]), &Json::Int(2));
        assert_eq!(field(&plan, &["status"]).as_str(), Some("plan_only"));
        let argv = field(&plan, &["baseline", "argv"]).as_array().unwrap();
        assert_eq!(argv.last().and_then(Json::as_str), Some("2"));
        assert!(argv.iter().any(|a| a.as_str() == Some(DARWIN)));
    }

    #[test]
    fn pgo_requires_a_fresh_output_with_an_existing_parent() {
        let root = repository("");
        std::fs::create_dir(root.path().join("taken")).unwrap();
        assert!(plan_in(&root, DARWIN, "taken", 2).is_err());
        assert!(plan_in(&root, DARWIN, "missing/child", 2).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.path().join("nowhere"), root.path().join("dangling"))
                .unwrap();
            assert!(
                plan_in(&root, DARWIN, "dangling", 2).is_err(),
                "a dangling link is not fresh"
            );
        }
        assert!(plan_in(&root, DARWIN, "fresh", 2).is_ok());
        assert!(plan_in(&root, DARWIN, "fresh2", 0).is_err());
        assert!(plan_in(&root, DARWIN, "fresh3", 5).is_err());
        assert!(plan_in(&root, "nohost", "fresh4", 2).is_err());
        assert!(plan_in(&root, "bad host-x-y", "fresh5", 2).is_err());
        assert!(plan_in(&root, DARWIN, "line\nbreak", 2).is_err());
    }

    #[test]
    fn pgo_rejects_repository_flags_it_cannot_carry_over_exactly() {
        for config in [
            "[target.aarch64-apple-darwin]\nrustflags = \"-C x\"\n",
            "[target.aarch64-apple-darwin]\nrustflags = [1]\n",
            "[target.aarch64-apple-darwin]\nrustflags = [\"a\\u001fb\"]\n",
            "[target.aarch64-apple-darwin]\nrustflags = [\"-Cprofile-use=x\"]\n",
            "[target.aarch64-apple-darwin]\nrustflags = [\"-Cprofile-generate=x\"]\n",
            "target = 1\n",
            "[target]\naarch64-apple-darwin = 1\n",
            "this is not toml\n",
        ] {
            let root = repository(config);
            assert!(plan_in(&root, DARWIN, "out", 2).is_err(), "{config:?}");
        }
        let none = repository("[alias]\nx = \"y\"\n");
        let plan = plan_in(&none, DARWIN, "out", 2).unwrap();
        assert_eq!(
            field(&plan, &["baseline", "env", "CARGO_ENCODED_RUSTFLAGS"]).as_str(),
            Some("")
        );
        let other_host = repository("[target.x86_64-apple-darwin]\nrustflags = [\"-C\", \"x\"]\n");
        assert!(plan_in(&other_host, DARWIN, "out", 2).is_ok());
        let missing = TempDir::new().unwrap();
        assert!(
            plan_in(&missing, DARWIN, "out", 2).is_err(),
            "no .cargo/config.toml"
        );
    }

    #[test]
    fn pgo_names_windows_executables_and_the_profile_tool() {
        let root = repository("");
        let plan = plan_in(&root, "x86_64-pc-windows-msvc", "out", 1).unwrap();
        assert!(
            field(&plan, &["baseline", "binary"])
                .as_str()
                .unwrap()
                .ends_with("fission_cli.exe")
        );
        assert!(
            field(&plan, &["llvm_profdata"])
                .as_str()
                .unwrap()
                .ends_with("llvm-profdata.exe")
        );
        let unix = plan_in(&root, "x86_64-unknown-linux-gnu", "out2", 1).unwrap();
        let ends = |keys: &[&str], tail: &str| {
            Path::new(field(&unix, keys).as_str().unwrap()).ends_with(tail)
        };
        assert!(ends(&["baseline", "binary"], "release/fission_cli"));
        assert!(ends(&["llvm_profdata"], "bin/llvm-profdata"));
        assert_eq!(field(&unix, &["llvm_profdata_present"]), &Json::Bool(false));
        let merge = field(&unix, &["merge", "argv"]).as_array().unwrap();
        assert_eq!(merge[1].as_str(), Some("merge"));
        assert!(merge[3].as_str().unwrap().ends_with("merged.profdata"));
        assert!(merge[4].as_str().unwrap().ends_with("raw"));
    }

    #[test]
    fn the_changelog_uses_the_release_script() {
        let render = release_notes_args("render", Path::new("/data/prs.json"), "v1.2.0", None);
        assert_eq!(render[..2], ["scripts/release/draft_notes.py", "render"]);
        assert_eq!(render[render.len() - 2..], ["--out", "-"]);
        let previous = release_notes_args(
            "render",
            Path::new("/d.json"),
            "v1",
            Some(Path::new("/old.md")),
        );
        let old = absolute(Path::new("/old.md")).display().to_string();
        assert!(
            previous
                .windows(2)
                .any(|w| w[0] == "--previous-notes" && w[1] == old)
        );
        let check = release_notes_args(
            "check",
            Path::new("/d.json"),
            "v1",
            Some(Path::new("/old.md")),
        );
        assert_eq!(check[..2], ["scripts/release/draft_notes.py", "bump"]);
        assert!(
            !check
                .iter()
                .any(|a| a == "--out" || a == "--previous-notes")
        );
    }

    fn failure(name: &str, args: &[&str]) -> bool {
        let args: Vec<String> = args.iter().map(ToString::to_string).collect();
        matches!(execute(name, &args), Err(Fail::Usage(_)))
    }

    #[test]
    fn bad_command_lines_are_usage_errors() {
        assert!(failure("setup", &[]));
        assert!(failure("setup", &["install"]));
        assert!(failure("setup", &["check", "plan"]));
        assert!(failure("changelog", &[]));
        assert!(failure("changelog", &["publish"]));
        assert!(failure("changelog", &["render", "--data", "d"]));
        assert!(failure(
            "changelog",
            &[
                "check",
                "--data",
                "d",
                "--version",
                "v",
                "--previous-notes",
                "p"
            ]
        ));
        assert!(failure(
            "changelog",
            &["render", "--data", "d", "--version", "v", "extra"]
        ));
        assert!(failure("pgo", &[]));
        assert!(failure("pgo", &["apply", "--out", "x"]));
        assert!(failure("pgo", &["plan"]));
        for jobs in ["0", "5", "x", "-1", ""] {
            assert!(
                failure("pgo", &["plan", "--out", "x", "--jobs", jobs]),
                "{jobs:?}"
            );
        }
        assert!(failure("pgo", &["plan", "--out", "x", "extra"]));
        assert!(failure("ci", &[]));
        assert!(failure("ci", &["check", "more"]));
        assert!(failure("ci", &["diagnose"]));
    }

    #[test]
    fn lifecycle_ci_checks() {
        // The release-notes helper's own unittest suite.
        assert!(
            matches!(ci_check(), Ok(0)),
            "scripts/release unit tests failed"
        );
    }
}
