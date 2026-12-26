//! Documentation, distribution and coverage commands:
//! `docs check`, `dist plan|pack` and `coverage summary`.
//!
//! Read-only except `dist pack`, which writes a new local directory. The
//! documentation and coverage checks run the repository's own scripts.

use crate::args::{Flag, Usage, split_args};
use crate::evidence::TempDir;
use crate::json::Json;
use crate::sha256;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

const USAGE: &str = "usage: cargo xtask docs check [--base REF | --anchors-only]
       cargo xtask dist <plan|pack> --target TRIPLE --binary FILE --out NEW_DIR
       cargo xtask coverage summary --lcov FILE --threshold PERCENT [--crate NAME]
                                    [--format text|json] [--generate-outcome OUTCOME]";

// --- errors -----------------------------------------------------------------

/// Why a command stopped: a bad command line (exit 2, with the usage) or a
/// failure while running it (exit 1).
#[derive(Debug, PartialEq)]
enum Fail {
    Usage(String),
    Run(String),
}

impl From<String> for Fail {
    fn from(message: String) -> Self {
        Fail::Run(message)
    }
}

fn usage<T>(message: impl Into<String>) -> Result<T, Fail> {
    Err(Fail::Usage(message.into()))
}

// --- arguments --------------------------------------------------------------

impl From<Usage> for Fail {
    fn from(error: Usage) -> Self {
        Fail::Usage(error.0)
    }
}

// --- packaging --------------------------------------------------------------

#[derive(Debug, PartialEq)]
struct PackagePlan {
    target: String,
    binary: PathBuf,
    output: PathBuf,
    archive: String,
    checksum: String,
}

/// `[A-Za-z0-9_]+(-[A-Za-z0-9_]+){2,}`: a target triple, not a path or option.
fn is_target_triple(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    parts.len() >= 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

/// `Path.resolve()`: the existing parent made canonical, whether or not the
/// last component exists yet.
fn resolve_new(path: &Path) -> PathBuf {
    if let Ok(real) = path.canonicalize() {
        return real;
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    match (parent.canonicalize(), path.file_name()) {
        (Ok(parent), Some(name)) => parent.join(name),
        _ => path.to_path_buf(),
    }
}

fn package_plan(target: &str, binary: &Path, out: &Path) -> Result<PackagePlan, String> {
    if !is_target_triple(target) {
        return Err("expected a target triple, not a path or option".into());
    }
    let windows = target.split('-').any(|part| part == "windows");
    let expected = if windows {
        "fission_cli.exe"
    } else {
        "fission_cli"
    };
    let is_regular_file = binary
        .symlink_metadata()
        .map(|meta| meta.is_file())
        .unwrap_or(false);
    if binary.file_name().and_then(|n| n.to_str()) != Some(expected) || !is_regular_file {
        return Err(format!("expected an existing {expected} file"));
    }
    if out.symlink_metadata().is_ok() {
        return Err("output directory must not already exist".into());
    }
    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.is_dir() {
        return Err("output parent must already exist".into());
    }
    let archive = format!(
        "fission-{target}{}",
        if windows { ".zip" } else { ".tar.gz" }
    );
    Ok(PackagePlan {
        target: target.into(),
        binary: resolve_new(binary),
        output: resolve_new(out),
        checksum: format!("{archive}.sha256"),
        archive,
    })
}

fn plan_json(plan: &PackagePlan) -> Json {
    Json::object()
        .field("archive", plan.archive.as_str())
        .field("binary", plan.binary.display().to_string())
        .field("checksum", plan.checksum.as_str())
        .field(
            "note",
            "Packages an existing file; does not establish its target architecture or release identity.",
        )
        .field("output", plan.output.display().to_string())
        .field("target", plan.target.as_str())
}

fn pack(root: &Path, plan: &PackagePlan) -> Result<u8, String> {
    // Claim a new directory before the canonical packaging script writes.
    std::fs::create_dir(&plan.output).map_err(|e| format!("{}: {e}", plan.output.display()))?;
    let status = Command::new("bash")
        .args(["scripts/release/package.sh", "binary", &plan.target])
        .arg(&plan.binary)
        .arg(&plan.output)
        .current_dir(root)
        .status()
        .map_err(|e| format!("scripts/release/package.sh: {e}"))?;
    if !status.success() {
        return Err(format!("scripts/release/package.sh failed ({status})"));
    }
    let archive = plan.output.join(&plan.archive);
    let actual =
        sha256::file_digest(&archive).map_err(|e| format!("{}: {e}", archive.display()))?;
    let checksum = std::fs::read_to_string(plan.output.join(&plan.checksum))
        .map_err(|e| format!("{}: {e}", plan.checksum))?;
    let fields: Vec<&str> = checksum.split_whitespace().collect();
    if fields != [actual.as_str(), plan.archive.as_str()] {
        return Err("package checksum does not match produced archive".into());
    }
    println!("verified package checksum: {}", archive.display());
    Ok(0)
}

fn dist(root: &Path, args: &[String]) -> Result<u8, Fail> {
    let parsed = split_args(
        &args[1..],
        &[Flag("--target"), Flag("--binary"), Flag("--out")],
        &[],
    )?;
    if !parsed.positional.is_empty() {
        return usage("dist takes only --target, --binary and --out");
    }
    let plan = package_plan(
        parsed.required(Flag("--target"))?,
        Path::new(parsed.required(Flag("--binary"))?),
        Path::new(parsed.required(Flag("--out"))?),
    )?;
    match args[0].as_str() {
        "plan" => {
            print!("{}", plan_json(&plan).render());
            Ok(0)
        }
        "pack" => Ok(pack(root, &plan)?),
        other => usage(format!("unknown dist action {other:?}")),
    }
}

// --- documentation and coverage ---------------------------------------------

/// The exit code of a repository script run from the checkout.
fn run_script(root: &Path, script: &str, args: &[&str]) -> Result<u8, Fail> {
    let status = Command::new("python3")
        .arg(script)
        .args(args)
        .current_dir(root)
        .status()
        .map_err(|e| format!("python3 {script}: {e}"))?;
    Ok(status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(1))
}

fn docs(root: &Path, args: &[String]) -> Result<u8, Fail> {
    if args.first().map(String::as_str) != Some("check") {
        return usage("docs needs the action: check");
    }
    let parsed = split_args(&args[1..], &[Flag("--base")], &[Flag("--anchors-only")])?;
    let anchors_only = parsed.has(Flag("--anchors-only"));
    if !parsed.positional.is_empty() {
        return usage("docs check takes only --base or --anchors-only");
    }
    if anchors_only && parsed.options.contains_key("--base") {
        return usage("--base and --anchors-only are mutually exclusive");
    }
    let result = run_script(root, "scripts/check/phase_spec_anchors.py", &[])?;
    if result != 0 || anchors_only {
        return Ok(result);
    }
    let base = parsed
        .options
        .get("--base")
        .map_or("origin/main", String::as_str);
    let commit = Command::new("git")
        .args(["rev-parse", "--verify", "--end-of-options"])
        .arg(format!("{base}^{{commit}}"))
        .current_dir(root)
        .output()
        .map_err(|e| format!("git rev-parse: {e}"))?;
    if !commit.status.success() {
        return Err(Fail::Run(format!("{base} does not name a commit")));
    }
    let commit = String::from_utf8_lossy(&commit.stdout).trim().to_string();
    run_script(root, "scripts/ci/check_docs.py", &["--base", &commit])
}

fn coverage(root: &Path, args: &[String]) -> Result<u8, Fail> {
    if args.first().map(String::as_str) != Some("summary") {
        return usage("coverage needs the action: summary");
    }
    let parsed = split_args(
        &args[1..],
        &[
            Flag("--lcov"),
            Flag("--crate"),
            Flag("--threshold"),
            Flag("--format"),
            Flag("--generate-outcome"),
        ],
        &[],
    )?;
    let format = parsed
        .options
        .get("--format")
        .map_or("text", String::as_str);
    let outcome = parsed
        .options
        .get("--generate-outcome")
        .map_or("success", String::as_str);
    if !matches!(format, "text" | "json")
        || !matches!(outcome, "success" | "failure" | "cancelled" | "skipped")
        || !parsed.positional.is_empty()
    {
        return usage(
            "--format is text or json; --generate-outcome is success, failure, cancelled or skipped",
        );
    }
    let lcov = resolve_new(Path::new(parsed.required(Flag("--lcov"))?));
    let lcov = lcov.display().to_string();
    let crate_name = parsed
        .options
        .get("--crate")
        .map_or("fission-pcode", String::as_str);
    let threshold = parsed.required(Flag("--threshold"))?;
    let base = [
        "--lcov",
        &lcov,
        "--target-crate",
        crate_name,
        "--threshold",
        threshold,
        "--generate-outcome",
        outcome,
        "--step-summary",
        "",
        "--github-output",
        "",
    ];
    if format == "text" {
        return run_script(root, "scripts/ci/coverage_summary.py", &base);
    }
    // The CI checker owns the schema and evidence status. Its Markdown output
    // is deliberately not mixed with JSON on stdout.
    let temp = TempDir::new()?;
    let summary = temp.path().join("summary.json");
    let summary_arg = summary.display().to_string();
    let mut arguments = base.to_vec();
    arguments.extend(["--json-out", &summary_arg]);
    let status = Command::new("python3")
        .arg("scripts/ci/coverage_summary.py")
        .args(&arguments)
        .current_dir(root)
        .stdout(Stdio::null())
        .status()
        .map_err(|e| format!("python3 scripts/ci/coverage_summary.py: {e}"))?;
    let evidence = std::fs::read_to_string(&summary)
        .map_err(|_| "coverage checker did not produce JSON evidence".to_string())?;
    print!("{evidence}");
    Ok(status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(1))
}

// --- entry ------------------------------------------------------------------

fn root() -> Result<PathBuf, String> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or_else(|| "xtask has no parent directory".to_string())?
        .canonicalize()
        .map_err(|e| format!("checkout root: {e}"))
}

pub fn run(command: &str, args: &[String]) -> ExitCode {
    let result = if args.is_empty() {
        usage(format!("{command} needs an action"))
    } else {
        root().map_err(Fail::from).and_then(|root| match command {
            "docs" => docs(&root, args),
            "dist" => dist(&root, args),
            "coverage" => coverage(&root, args),
            other => usage(format!("unknown delivery command {other:?}")),
        })
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(Fail::Usage(message)) => {
            eprintln!("delivery: {message}\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Fail::Run(message)) => {
            eprintln!("delivery: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("xtask-delivery-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn pack_plan_fails_closed() {
        let dir = unique("plan");
        let binary = dir.join("fission_cli");
        std::fs::write(&binary, b"fixture").unwrap();
        let out = dir.join("new");
        let plan = package_plan("aarch64-apple-darwin", &binary, &out).unwrap();
        assert_eq!(plan.archive, "fission-aarch64-apple-darwin.tar.gz");
        assert_eq!(plan.checksum, "fission-aarch64-apple-darwin.tar.gz.sha256");
        assert!(!out.exists(), "planning writes nothing");
        for target in [
            "../other",
            "--foo",
            "bad",
            "x86_64-pc-windows-msvc",
            "a--b-c",
            "a-b",
        ] {
            assert!(package_plan(target, &binary, &out).is_err(), "{target}");
        }
        let windows = dir.join("fission_cli.exe");
        std::fs::write(&windows, b"fixture").unwrap();
        let plan = package_plan("x86_64-pc-windows-msvc", &windows, &out).unwrap();
        assert_eq!(plan.archive, "fission-x86_64-pc-windows-msvc.zip");
        assert!(
            package_plan("aarch64-apple-darwin", &windows, &out).is_err(),
            "wrong name"
        );
        assert!(package_plan("aarch64-apple-darwin", &dir.join("nope"), &out).is_err());
        assert!(
            package_plan("aarch64-apple-darwin", &binary, &dir.join("a/b")).is_err(),
            "parent"
        );
        std::fs::create_dir(&out).unwrap();
        assert!(
            package_plan("aarch64-apple-darwin", &binary, &out).is_err(),
            "exists"
        );
        #[cfg(unix)]
        {
            let link = dir.join("link");
            std::fs::create_dir(&link).unwrap();
            std::os::unix::fs::symlink(&binary, link.join("fission_cli")).unwrap();
            let fresh = dir.join("fresh");
            assert!(
                package_plan("aarch64-apple-darwin", &link.join("fission_cli"), &fresh).is_err(),
                "a symlink is not the binary"
            );
            std::os::unix::fs::symlink(&fresh, dir.join("dangling")).unwrap();
            assert!(
                package_plan("aarch64-apple-darwin", &binary, &dir.join("dangling")).is_err(),
                "a dangling symlink is not a free output path"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_plan_is_canonical_json() {
        let dir = unique("planjson");
        let binary = dir.join("fission_cli");
        std::fs::write(&binary, b"x").unwrap();
        let plan = package_plan("aarch64-apple-darwin", &binary, &dir.join("new")).unwrap();
        let text = plan_json(&plan).render();
        let positions: Vec<usize> = [
            "\"archive\"",
            "\"binary\"",
            "\"checksum\"",
            "\"note\"",
            "\"output\"",
            "\"target\"",
        ]
        .iter()
        .map(|key| text.find(key).unwrap())
        .collect();
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn is_usage<T: std::fmt::Debug>(result: Result<T, Fail>) -> bool {
        matches!(result, Err(Fail::Usage(_)))
    }

    #[test]
    fn docs_scope_flags_conflict() {
        let root = root().unwrap();
        let both = strings(&["check", "--anchors-only", "--base", "HEAD"]);
        assert!(is_usage(docs(&root, &both)));
        assert!(is_usage(docs(&root, &strings(&["other"]))));
    }

    #[test]
    fn a_stray_word_is_a_usage_error_before_any_check_runs() {
        let root = root().unwrap();
        let stray = strings(&["check", "--anchors-only", "unexpected"]);
        assert!(is_usage(docs(&root, &stray)));
        assert!(is_usage(docs(&root, &strings(&["check", "unexpected"]))));
    }

    #[test]
    fn a_bad_command_line_is_a_usage_error_not_a_failure() {
        let root = root().unwrap();
        let missing = strings(&["plan", "--target", "x86_64-unknown-linux-gnu"]);
        assert!(is_usage(dist(&root, &missing)));
        assert!(is_usage(dist(&root, &strings(&["plan", "--nope", "x"]))));
        assert!(is_usage(dist(&root, &strings(&["plan", "word"]))));
        // A problem with the values is a failure of the run, not of the command line.
        let bad_target = strings(&["plan", "--target", "bad", "--binary", "b", "--out", "o"]);
        assert!(matches!(dist(&root, &bad_target), Err(Fail::Run(_))));
    }

    #[test]
    fn coverage_rejects_bad_choices_before_running_anything() {
        let root = root().unwrap();
        let bad_format = strings(&[
            "summary",
            "--lcov",
            "x",
            "--threshold",
            "1",
            "--format",
            "xml",
        ]);
        assert!(is_usage(coverage(&root, &bad_format)));
        let bad_outcome = strings(&[
            "summary",
            "--lcov",
            "x",
            "--threshold",
            "1",
            "--generate-outcome",
            "maybe",
        ]);
        assert!(is_usage(coverage(&root, &bad_outcome)));
        assert!(
            coverage(&root, &strings(&["summary", "--lcov", "x"])).is_err(),
            "threshold"
        );
    }
}
