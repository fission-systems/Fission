//! Single source of truth for top-level command discovery and routing.

use crate::json::Json;
use crate::{
    agent_evidence, bench, cleanup, delivery, developer, formal, lifecycle, preflight,
    qualification, remote, scaffold, semantic_fuzz, sleigh_patches, workspace,
};
use std::fs::{self, File};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy)]
enum Route {
    AgentEvidence,
    Bench,
    Ci,
    Cleanup,
    Developer,
    Delivery,
    Formal,
    Lifecycle,
    Preflight,
    Qualification,
    Remote,
    Scaffold,
    SemanticFuzz,
    SleighPatches,
    Workspace,
    Commands,
    Plan,
    Record,
}

#[derive(Clone, Copy)]
struct Spec {
    name: &'static str,
    usage: &'static str,
    effect: &'static str,
    route: Route,
}

macro_rules! spec {
    ($name:literal, $usage:literal, $effect:literal, $route:ident) => {
        Spec {
            name: $name,
            usage: $usage,
            effect: $effect,
            route: Route::$route,
        }
    };
}

const COMMANDS: &[Spec] = &[
    spec!(
        "arch",
        "arch matrix [--report JSONL]",
        "read_only",
        Qualification
    ),
    spec!("audit", "audit [--strict]", "read_only", Workspace),
    spec!("bench", "bench --help", "conditional", Bench),
    spec!(
        "cache",
        "cache stats [--limit N]",
        "read_only",
        Qualification
    ),
    spec!(
        "changelog",
        "changelog <render|check> --data FILE --version TAG",
        "read_only",
        Lifecycle
    ),
    spec!("ci", "ci <check | diagnose --log FILE>", "local_checks", Ci),
    spec!(
        "cleanup",
        "cleanup [--apply] [--no-gh] [...]",
        "conditional",
        Cleanup
    ),
    spec!(
        "codegen",
        "codegen workspace-catalog [--check]",
        "read_only",
        Workspace
    ),
    spec!("commands", "commands [--json]", "read_only", Commands),
    spec!(
        "contract",
        "contract check [--base REF] [--head REF]",
        "read_only",
        AgentEvidence
    ),
    spec!("corpus", "corpus check", "read_only", Qualification),
    spec!(
        "coverage",
        "coverage summary --lcov FILE --threshold PERCENT [--format text|json]",
        "read_only",
        Delivery
    ),
    spec!(
        "dashboard",
        "dashboard summary REPORT...",
        "read_only",
        Qualification
    ),
    spec!("deps", "deps [-p PACKAGE]", "read_only", Workspace),
    spec!(
        "dist",
        "dist <plan|pack> --target TRIPLE --binary FILE --out NEW_DIR",
        "conditional",
        Delivery
    ),
    spec!(
        "docs",
        "docs check [--base REF | --anchors-only]",
        "local_checks",
        Delivery
    ),
    spec!("doctor", "doctor", "read_only", Developer),
    spec!(
        "formal",
        "formal <check|prove|conformance|audit|coverage|impact|report> [OPTIONS]",
        "local_checks",
        Formal
    ),
    spec!(
        "impact",
        "impact [--base REF] [--json]",
        "read_only",
        AgentEvidence
    ),
    spec!(
        "install-hooks",
        "install-hooks [--uninstall] [--force]",
        "conditional",
        Scaffold
    ),
    spec!(
        "new",
        "new <adr SLUG | proposal SLUG | crate fission-NAME --description TEXT> [...]",
        "conditional",
        Scaffold
    ),
    spec!(
        "pgo",
        "pgo plan --out NEW_DIR [--jobs N]",
        "read_only",
        Lifecycle
    ),
    spec!("plan", "plan -- COMMAND [ARGS...]", "read_only", Plan),
    spec!(
        "preflight",
        "preflight [--plan] [--worktree] [--fast] [--full] [--base REF] [--json] [--quiet] [--only NAMES] [--skip NAMES]",
        "conditional",
        Preflight
    ),
    spec!(
        "qualify",
        "qualify --evidence FILE [--commit REF] [--stage pre-tag|publish]",
        "read_only",
        Qualification
    ),
    spec!(
        "record",
        "record --out NEW_DIR -- COMMAND [ARGS...]",
        "local_record",
        Record
    ),
    spec!(
        "regress",
        "regress --base JUNIT --head JUNIT",
        "read_only",
        AgentEvidence
    ),
    spec!(
        "release",
        "release <check|status> --tag vX.Y.Z [--json]",
        "read_only",
        Developer
    ),
    spec!(
        "remote",
        "remote [OPTIONS] -- CARGO_ARGS...",
        "remote",
        Remote
    ),
    spec!(
        "repro",
        "repro plan --record DIR",
        "read_only",
        Qualification
    ),
    spec!(
        "resources",
        "resources <list|check|verify> [...]",
        "read_only",
        Delivery
    ),
    spec!(
        "semantic-fuzz",
        "semantic-fuzz <run|reproduce|minimize|report|self-test> [...]",
        "conditional",
        SemanticFuzz
    ),
    spec!("setup", "setup <check|plan>", "read_only", Lifecycle),
    spec!(
        "sleigh-patches",
        "sleigh-patches <list|apply|replay|self-test> [...]",
        "conditional",
        SleighPatches
    ),
    spec!("stats", "stats", "read_only", Workspace),
    spec!("tidy", "tidy [--strict-layout]", "local_checks", Developer),
    spec!("workspace", "workspace status", "read_only", Qualification),
];

fn find(name: &str) -> Option<&'static Spec> {
    COMMANDS.iter().find(|s| s.name == name)
}

fn spec_json(spec: &Spec) -> Json {
    Json::object()
        .field("name", spec.name)
        .field("usage", spec.usage)
        .field("effect", spec.effect)
}

fn document(kind: &str) -> Json {
    Json::object()
        .field("schema_version", 1)
        .field("kind", kind)
}

const PREFLIGHT_HELP: &str = r#"preflight:

Runs the CI Fast Gate checks for the commits on this branch, with CI's own
commands (scripts/ci/*.sh, scripts/check/*.sh and the workflow files).

  --plan       print selected checks without executing them (--list is the same)
  --worktree   also select from staged, unstaged and untracked changes (not
               only commits), to ask which packages the work in progress
               affects; `preflight --plan --worktree --json` lists them. The
               targeted-tests check reads commits only, so it is left out
               (listed under `omitted`). Not with --full
  --fast       skip nextest, doctests and optional-feature suites
  --full       check the whole workspace, as a workflow_dispatch run does
               (clippy uses the --workspace command main pushes run)
  --debug      test in the debug profile, where overflow checks fire (default)
  --release    test in the release profile
  --base REF   compare against REF instead of origin/main (no fetch is done)

For agents and scripts:
  --quiet      capture each check's output; print only a failing check's last
               60 lines
  --json       one JSON report on stdout (checks, results, output_tail of each
               failure, not_run_locally, omitted); progress goes to stderr.
               Implies --quiet. `complete: false` means --only, --skip or
               --fast left planned checks out, so `ok` covers only the rest.
               With --plan it is a machine-readable plan (`plan_only: true`)
  --only A,B   run only these checks (names from --plan); --skip A,B leaves
               them out. An empty list or a name not in the plan is an error

In execution mode every selected check runs. Exit status: 0 all selected checks
passed, 1 a check failed, 2 usage or CI drift error.
Plan mode prints the checks but does not validate them."#;

const CLEANUP_HELP: &str = r#"cleanup:
Lists stale build output (`target`, `target-*` in the main checkout and in
every worktree, `.claude/worktrees/*` included) and worktrees whose branch is
merged or whose PR is merged/closed. Read-only unless --apply is given.

  --apply                remove the listed candidates (printed first)
  --include-main-target  also consider the main checkout's `target/`
  --min-age-hours N      keep anything written or checked out within N
                         hours (default 24)
  --base REF             merged means contained in REF (default origin/main;
                         no fetch is done)
  --no-gh                skip the `gh pr list` lookup (ancestry only)
  --hints DIR            size DIR's entries as hints, never removed
                         (default ~/fission-benchmark); --no-hints skips it

Never removed: the main checkout, a worktree that is dirty, has commits on
no remote ref, is locked, or is a process's cwd; a build dir a process uses.
With --apply, processes are scanned again right before removal: anything a
process started using since the report is skipped, and a failed scan removes
nothing."#;

const REMOTE_HELP: &str = r#"remote:
Runs `cargo <arguments>` on a GitHub-hosted runner (.github/workflows/remote.yml)
instead of this machine, and prints its output and exit status. The working
tree, uncommitted and untracked files included, is pushed as a temporary
`remote/<sha>` branch, deleted afterwards; the branch, index and stash here are
untouched. Needs `gh` signed in with permission to dispatch workflows.

  --os NAME        linux (default, ubuntu-24.04), macos (macos-15), windows
  --artifact PATH  also bring back PATH (relative to the checkout) into
                   target/remote/<run>/files; repeatable
  --keep           keep the remote/<sha> branch
  --allow-sensitive  publish even if the snapshot holds what looks like a
                   secret. The repository is public, so before pushing, the
                   files and lines the snapshot changes against HEAD are
                   checked for new .env, key and credential files and for
                   high-confidence tokens (private-key blocks, GitHub, AWS,
                   Anthropic, Google, Slack); it names file and kind, never
                   the value, and refuses. A guard against accidents, not a
                   secret scanner: ignore such files in .gitignore

Options go before the cargo arguments; everything from the first argument
that is not one of them (or after `--`) is cargo's.

  cargo xtask remote nextest run -p fission-pcode
  cargo xtask remote --os windows -- check -p fission-cli"#;

fn help() {
    println!("Fission developer tasks\n\nUsage: cargo xtask COMMAND [ARGS...]\n");
    for spec in COMMANDS {
        println!("  {}", spec.usage);
    }
    println!(
        "\nUse commands --json for discovery; plan previews routing, not argument validation."
    );
    println!("See xtask/README.md and the owning command documentation.");
}

fn invalid(message: &str) -> ExitCode {
    eprintln!("xtask: {message}");
    ExitCode::from(2)
}

fn commands(args: &[String]) -> ExitCode {
    match args {
        [] => {
            help();
            ExitCode::SUCCESS
        }
        [flag] if flag == "--json" => {
            let entries: Vec<_> = COMMANDS.iter().map(spec_json).collect();
            print!(
                "{}",
                document("command_registry")
                    .field("commands", entries)
                    .render()
            );
            ExitCode::SUCCESS
        }
        _ => invalid("usage: cargo xtask commands [--json]"),
    }
}

// The recorder accepts only commands with no intended publication, installation,
// cleanup or product workload execution. Existing command-specific guards still apply.
fn recordable(name: &str, args: &[String]) -> bool {
    let first = args.first().map(String::as_str);
    match name {
        "doctor" | "tidy" | "deps" | "stats" | "audit" | "codegen" | "docs" | "release" => true,
        "impact" | "regress" | "qualify" => true,
        "ci" => first == Some("diagnose"),
        "arch" => first == Some("matrix"),
        "cache" => first == Some("stats"),
        "contract" | "corpus" => first == Some("check"),
        "dashboard" => first == Some("summary"),
        "repro" => first == Some("plan"),
        "workspace" => first == Some("status"),
        "setup" => matches!(first, Some("check" | "plan")),
        "changelog" => matches!(first, Some("render" | "check")),
        "pgo" | "dist" => first == Some("plan"),
        "resources" => matches!(first, Some("list" | "check" | "verify")),
        "coverage" => first == Some("summary"),
        "preflight" => preflight::Options::parse(args).is_ok_and(|options| options.plan_only),
        "bench" => matches!(
            first,
            Some("validate" | "diff" | "gate" | "history" | "report")
        ),
        _ => false,
    }
}

fn plan(args: &[String]) -> ExitCode {
    let [separator, name, rest @ ..] = args else {
        return invalid("usage: cargo xtask plan -- COMMAND [ARGS...]");
    };
    if separator != "--" {
        return invalid("plan requires -- before COMMAND");
    }
    let Some(spec) = find(name) else {
        return invalid("unknown planned command");
    };
    print!(
        "{}",
        document("execution_plan")
            .field("command", spec_json(spec))
            .field(
                "argv",
                std::iter::once(name.clone())
                    .chain(rest.iter().cloned())
                    .collect::<Vec<_>>()
            )
            .field("recordable", recordable(name, rest))
            .field("status", "plan_only")
            .field(
                "note",
                "Routing preview only; command arguments and prerequisites have not been validated."
            )
            .render()
    );
    ExitCode::SUCCESS
}

fn git_revision() -> Option<String> {
    let result = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    if !result.status.success() {
        return None;
    }
    String::from_utf8(result.stdout)
        .ok()
        .map(|s| s.trim().to_owned())
}

fn git_dirty() -> Option<bool> {
    let result = Command::new("git")
        .args(["status", "--porcelain", "--untracked-files=normal"])
        .output()
        .ok()?;
    result.status.success().then(|| !result.stdout.is_empty())
}

fn fresh_file(path: &Path) -> std::io::Result<File> {
    File::options().write(true).create_new(true).open(path)
}

fn write_document(path: &Path, data: Json) -> std::io::Result<()> {
    use std::io::Write as _;
    fresh_file(path)?.write_all(data.render().as_bytes())
}

fn run_record(out: &Path, name: &str, args: &[String]) -> Result<ExitCode, String> {
    if !recordable(name, args) {
        return Err("command is not eligible for local recording".into());
    }
    let io_error = |e: std::io::Error| e.to_string();
    let root = preflight::repo_root()?.canonicalize().map_err(io_error)?;
    let source_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .canonicalize()
        .map_err(io_error)?;
    if root != source_root {
        return Err("record must run in the checkout that built this xtask".into());
    }
    let revision = git_revision();
    let dirty = git_dirty();
    // A fresh directory makes interrupted records distinguishable from prior runs.
    fs::create_dir(out).map_err(io_error)?;
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_millis()
        .to_string();
    let exe = std::env::current_exe().map_err(io_error)?;
    let argv: Vec<_> = std::iter::once(name.to_owned())
        .chain(args.iter().cloned())
        .collect();
    write_document(
        &out.join("manifest.json"),
        document("run_manifest")
            .field("command", name)
            .field("argv", argv)
            .field("commit", revision)
            .field("dirty_worktree", dirty)
            .field("started_unix_ms", started)
            .field("status", "started"),
    )
    .map_err(io_error)?;
    let stdout = fresh_file(&out.join("stdout.log")).map_err(io_error)?;
    let stderr = fresh_file(&out.join("stderr.log")).map_err(io_error)?;
    let start = Instant::now();
    let result = Command::new(exe)
        .arg(name)
        .args(args)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .status();
    let elapsed = start.elapsed().as_secs_f64();
    let (status, code, error, wrapper_code) = match result {
        Ok(result) => match result.code() {
            Some(code) => (
                if code == 0 {
                    "exited_zero"
                } else {
                    "exited_nonzero"
                },
                Some(code),
                None,
                u8::try_from(code).unwrap_or(1),
            ),
            None => ("terminated", None, None, 1),
        },
        Err(e) => ("spawn_failed", None, Some(e.to_string()), 1),
    };
    write_document(
        &out.join("result.json.tmp"),
        document("run_result")
            .field("status", status)
            .field("exit_code", code)
            .field("error", error)
            .field("elapsed_seconds", elapsed)
            .field("stdout", "stdout.log")
            .field("stderr", "stderr.log"),
    )
    .map_err(io_error)?;
    fs::rename(out.join("result.json.tmp"), out.join("result.json")).map_err(io_error)?;
    println!("record: {status}; results at {}", out.display());
    Ok(ExitCode::from(wrapper_code))
}

fn record(args: &[String]) -> ExitCode {
    let [flag, out, separator, name, rest @ ..] = args else {
        return invalid("usage: cargo xtask record --out NEW_DIR -- COMMAND [ARGS...]");
    };
    if flag != "--out" || separator != "--" {
        return invalid("usage: cargo xtask record --out NEW_DIR -- COMMAND [ARGS...]");
    }
    if !recordable(name, rest) {
        return invalid("command is not eligible for local recording");
    }
    match run_record(Path::new(out), name, rest) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("xtask record: {error}");
            ExitCode::FAILURE
        }
    }
}

fn command_help(spec: &Spec) -> ExitCode {
    println!("cargo xtask {}", spec.usage);
    match spec.route {
        Route::Preflight => println!("{PREFLIGHT_HELP}"),
        Route::Cleanup => println!("{CLEANUP_HELP}"),
        Route::Remote => println!("{REMOTE_HELP}"),
        Route::Scaffold => println!("{}", scaffold::HELP),
        Route::SleighPatches => println!("{}", sleigh_patches::HELP),
        Route::Bench => println!("{}", bench::USAGE),
        Route::Formal => println!("See xtask/FORMAL.md for options, evidence and exit codes."),
        Route::SemanticFuzz => println!("{}", semantic_fuzz::USAGE),
        _ => {}
    }
    ExitCode::SUCCESS
}

pub fn dispatch(args: &[String]) -> ExitCode {
    let Some(name) = args.first() else {
        help();
        return ExitCode::from(2);
    };
    if matches!(name.as_str(), "-h" | "--help" | "help") {
        return match &args[1..] {
            [] => {
                help();
                ExitCode::SUCCESS
            }
            [topic] => match find(topic) {
                Some(spec) => command_help(spec),
                None => invalid("unknown help topic"),
            },
            _ => invalid("usage: cargo xtask help [COMMAND]"),
        };
    }
    let Some(spec) = find(name) else {
        return invalid(&format!("unknown command {name:?}; see cargo xtask --help"));
    };
    let rest = &args[1..];
    // Standalone help must never enter an execution path (notably remote).
    if matches!(rest, [flag] if matches!(flag.as_str(), "-h" | "--help" | "help")) {
        return command_help(spec);
    }
    match spec.route {
        Route::AgentEvidence => agent_evidence::run(name, rest),
        Route::Qualification => qualification::run(name, rest),
        Route::Ci => match rest.first().map(String::as_str) {
            Some("diagnose") => agent_evidence::run(name, rest),
            Some("check") => lifecycle::run(name, rest),
            _ => invalid("usage: cargo xtask ci <check | diagnose --log FILE>"),
        },
        Route::Bench => bench::dispatch(rest),
        Route::Formal => formal::run(rest),
        Route::Developer => developer::dispatch(name, rest),
        Route::Workspace => workspace::run(name, rest),
        Route::Delivery => delivery::run(name, rest),
        Route::Scaffold => scaffold::run(name, rest),
        Route::SleighPatches => sleigh_patches::run(rest),
        Route::Lifecycle => lifecycle::run(name, rest),
        Route::Preflight => match preflight::Options::parse(rest) {
            Ok(options) => preflight::run(&options),
            Err(error) => invalid(&error),
        },
        Route::Cleanup => match cleanup::Options::parse(rest) {
            Ok(options) => cleanup::run(&options),
            Err(error) => invalid(&error),
        },
        Route::Remote => match remote::Options::parse(rest) {
            Ok(options) => remote::run(&options),
            Err(error) => invalid(&error),
        },
        Route::SemanticFuzz => match rest.first().map(String::as_str) {
            None | Some("-h" | "--help" | "help") => {
                println!("{}", semantic_fuzz::USAGE);
                ExitCode::SUCCESS
            }
            _ => match semantic_fuzz::Options::parse(rest) {
                Ok(options) => semantic_fuzz::run(&options),
                Err(error) => invalid(&error),
            },
        },
        Route::Commands => commands(rest),
        Route::Plan => plan(rest),
        Route::Record => record(rest),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_names_are_unique_and_sorted() {
        assert!(COMMANDS.windows(2).all(|w| w[0].name < w[1].name));
        for spec in COMMANDS {
            assert!(spec.usage.starts_with(spec.name));
            assert!(find(spec.name).is_some());
        }
        assert_eq!(COMMANDS.len(), 37);
    }

    #[test]
    fn record_eligibility_is_conservative() {
        assert!(recordable("stats", &[]));
        assert!(recordable("impact", &[]));
        assert!(recordable("ci", &["diagnose".into()]));
        assert!(!recordable("ci", &["check".into()]));
        assert!(recordable("arch", &["matrix".into()]));
        assert!(!recordable("arch", &[]));
        assert!(recordable("repro", &["plan".into()]));
        assert!(!recordable("repro", &["run".into()]));
        assert!(recordable("preflight", &["--plan".into()]));
        assert!(recordable("bench", &["validate".into()]));
        assert!(!recordable("bench", &[]));
        assert!(!recordable("formal", &["check".into()]));
        assert!(!recordable("remote", &[]));
        assert!(!recordable("cleanup", &["--apply".into()]));
        assert!(!recordable("dist", &["pack".into()]));
        assert!(!recordable("preflight", &[]));
        assert!(!recordable(
            "preflight",
            &["--base".into(), "--plan".into()]
        ));
        assert!(!recordable("record", &[]));
    }
}
