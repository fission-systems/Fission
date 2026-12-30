//! `cargo xtask preflight`: the CI Fast Gate, run locally with CI's commands.
//!
//! What to run comes from CI's own classifiers: `scripts/ci/change_plan.py`
//! (which jobs a change selects) and `scripts/ci/select_affected_crates.py`
//! (which packages, reverse dependents included). How to run it comes from
//! the scripts the workflow steps call and the values the workflow files
//! pass them. Nothing here restates a CI command; the drift tests below
//! check that each check names the step that runs it and that the step still
//! runs exactly that.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Instant;

use crate::json::Json;
use crate::workflow;

pub const CI_WORKFLOW: &str = ".github/workflows/ci.yml";
pub const LINT_WORKFLOW: &str = ".github/workflows/reusable-lint-format.yml";
pub const TEST_WORKFLOW: &str = ".github/workflows/reusable-run-tests.yml";

/// Test-semantics variables the test workflow sets for every step. Build and
/// cache tuning there (`CARGO_INCREMENTAL=0`, net retries) is left out on
/// purpose: it changes how fast a local build is, not what a test checks.
pub const TEST_ENV_KEYS: [&str; 2] = ["FISSION_REQUIRE_TEST_INPUTS", "RUST_BACKTRACE"];

/// Optional-feature suites: the selector flag that enables each, the
/// `scripts/ci/feature_suite.sh` argument, and the test-workflow step.
pub const FEATURE_SUITES: [(&str, &str, &str); 6] = [
    (
        "run_interactive_runtime_tests",
        "interactive_runtime",
        "Test optional features (interactive_runtime)",
    ),
    (
        "run_script_emulator_tests",
        "script_emulator",
        "Test optional features (script emulator)",
    ),
    (
        "run_emulator_jit_tests",
        "emulator_jit",
        "Test optional features (emulator JIT)",
    ),
    (
        "run_emulator_softfloat_check",
        "emulator_softfloat",
        "Check optional feature (emulator softfloat)",
    ),
    (
        "run_cli_alt_feature_checks",
        "cli_alt",
        "Check alternate CLI feature configurations",
    ),
    (
        "run_sentry_tests",
        "sentry",
        "Test optional features (Sentry telemetry)",
    ),
];

/// CI jobs `change_plan.py` can select that preflight does not reproduce,
/// with the reason. Listed after the table so a green preflight is not read
/// as a green CI.
const NOT_LOCAL: [(&str, &str); 23] = [
    ("run_doc_checks", "Documentation examples and schemas"),
    ("run_replay_checks", "Native fixture replay and Python port"),
    (
        "run_sleigh_series",
        "SLEIGH patch series replay (`cargo xtask sleigh-patches replay`; needs full history)",
    ),
    ("run_security", "Security Check (cargo deny / audit)"),
    ("run_actionlint", "actionlint + zizmor"),
    ("run_debugger_tests", "Native Debugger Tests (Linux)"),
    ("run_cli_smoke", "CLI Smoke (Linux, PE sample)"),
    (
        "run_wasm",
        "WebAssembly module (wasm32-wasip1 build + node smoke)",
    ),
    ("run_macos_test", "Tests (macOS)"),
    ("run_platform_debugger", "pre-merge native-debugger lane"),
    ("run_solver_diff", "pre-merge solver lane"),
    ("run_loader_fixtures", "pre-merge loader lane"),
    ("run_decomp_corpus", "pre-merge decompiler corpus lane"),
    ("run_package_check", "Package candidate rehearsal"),
    ("run_sweep_smoke", "FreshBench sweep smoke"),
    ("run_sccache_fallback", "sccache outage fallback"),
    (
        "run_verify_gate",
        "Verify gate (scripts/ci/verify_gate.py; needs a release CLI)",
    ),
    ("run_advisories", "Advisory scans (non-blocking)"),
    ("run_native_diff", "Native differential (pre-merge lane)"),
    ("run_decode_diff", "Decode differential (pre-merge lane)"),
    ("run_qemu_diff", "QEMU differential (pre-merge lane)"),
    ("run_single_binary", "Single-binary gate"),
    ("run_release_cli", "Release CLI build (Linux, shared)"),
];

/// `change_plan.py` flags that [`plan`] turns into checks.
#[cfg(test)]
pub const PLANNED_FLAGS: [&str; 5] = [
    "run_lint",
    "run_pass_gate",
    "run_script_checks",
    "run_sentry_tests",
    "run_tests",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Debug,
    Release,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Debug => "debug",
            Profile::Release => "release",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub plan_only: bool,
    pub fast: bool,
    pub full: bool,
    /// Select from uncommitted and untracked changes too, not only commits.
    pub worktree: bool,
    pub profile: Profile,
    pub base: String,
    /// Machine-readable report on stdout; progress goes to stderr.
    pub json: bool,
    /// Capture each check's output and show the tail of a failing one only.
    pub quiet: bool,
    /// Run only these checks (names from `--list`).
    pub only: Vec<String>,
    /// Leave these checks out.
    pub skip: Vec<String>,
}

impl Options {
    pub fn parse(args: &[String]) -> Result<Options, String> {
        let mut options = Options {
            plan_only: false,
            fast: false,
            full: false,
            worktree: false,
            profile: Profile::Debug,
            base: "origin/main".to_string(),
            json: false,
            quiet: false,
            only: Vec::new(),
            skip: Vec::new(),
        };
        let mut profile_set = None;
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--fast" => options.fast = true,
                "--full" => options.full = true,
                "--worktree" => options.worktree = true,
                "--plan" | "--list" => options.plan_only = true,
                "--json" => options.json = true,
                "--quiet" => options.quiet = true,
                "--only" | "--skip" => {
                    let names = iter
                        .next()
                        .ok_or_else(|| format!("{arg} needs check names"))?;
                    let target = if arg == "--only" {
                        &mut options.only
                    } else {
                        &mut options.skip
                    };
                    let before = target.len();
                    target.extend(
                        names
                            .split(',')
                            .map(str::trim)
                            .filter(|n| !n.is_empty())
                            .map(str::to_string),
                    );
                    // An empty variable must not turn into "no filter", which
                    // would run the whole plan.
                    if target.len() == before {
                        return Err(format!("{arg} needs at least one check name"));
                    }
                }
                "--debug" | "--release" => {
                    let profile = if arg == "--debug" {
                        Profile::Debug
                    } else {
                        Profile::Release
                    };
                    if profile_set.is_some_and(|p| p != profile) {
                        return Err("--debug and --release are mutually exclusive".into());
                    }
                    profile_set = Some(profile);
                    options.profile = profile;
                }
                "--base" => {
                    options.base = iter.next().ok_or("--base needs a git ref")?.to_string();
                }
                other => return Err(format!("unknown argument `{other}`")),
            }
        }
        if options.worktree && options.full {
            return Err("--worktree and --full are mutually exclusive".into());
        }
        if let Some(both) = options.only.iter().find(|n| options.skip.contains(n)) {
            return Err(format!("`{both}` is in both --only and --skip"));
        }
        Ok(options)
    }
}

/// Values preflight takes from the workflow files at run time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiConfig {
    /// `jobs.lint-format.with.exclude_crates` in ci.yml.
    pub clippy_exclude: String,
    /// `jobs.test-linux.with.retries` in ci.yml, else `inputs.retries.default`
    /// in the test workflow.
    pub retries: String,
    /// [`TEST_ENV_KEYS`] as the test workflow sets them.
    pub test_env: Vec<(String, String)>,
}

impl CiConfig {
    pub fn load(root: &Path) -> Result<CiConfig, String> {
        let read =
            |rel: &str| std::fs::read_to_string(root.join(rel)).map_err(|e| format!("{rel}: {e}"));
        let ci = read(CI_WORKFLOW)?;
        let tests = read(TEST_WORKFLOW)?;
        let clippy_exclude = workflow::job_input(&ci, "lint-format", "exclude_crates")
            .map_err(|e| format!("{CI_WORKFLOW}: {e}"))?;
        // What the Linux test job passes, else the reusable workflow's default.
        let retries = match workflow::job_input(&ci, "test-linux", "retries") {
            Ok(value) => value,
            Err(_) => workflow::input_default(&tests, "retries")
                .map_err(|e| format!("{TEST_WORKFLOW}: {e}"))?,
        };
        let env = workflow::workflow_env(&tests).map_err(|e| format!("{TEST_WORKFLOW}: {e}"))?;
        let mut test_env = Vec::new();
        for key in TEST_ENV_KEYS {
            let value = env
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
                .ok_or_else(|| format!("{TEST_WORKFLOW}: env {key} not set"))?;
            test_env.push((key.to_string(), value));
        }
        Ok(CiConfig {
            clippy_exclude,
            retries,
            test_env,
        })
    }
}

/// What CI's classifiers selected for the change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection {
    pub lane: String,
    /// `change_plan.py` job flags.
    pub jobs: BTreeMap<String, bool>,
    /// `select_affected_crates.py` packages; empty when no tests run.
    pub crates: Vec<String>,
    /// `select_affected_crates.py` feature-suite flags.
    pub suites: BTreeMap<String, bool>,
}

impl Selection {
    pub fn job(&self, name: &str) -> bool {
        self.jobs.get(name).copied().unwrap_or(false)
    }
}

/// Parse the `key=value` lines CI's classifiers print for `$GITHUB_OUTPUT`.
pub fn parse_outputs(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

fn flags(map: &BTreeMap<String, String>) -> BTreeMap<String, bool> {
    map.iter()
        .filter(|(k, _)| k.starts_with("run_"))
        .map(|(k, v)| (k.clone(), v == "true"))
        .collect()
}

/// `change_plan.py --classify` output -> lane and job flags.
pub fn parse_plan(text: &str) -> Result<(String, BTreeMap<String, bool>), String> {
    let map = parse_outputs(text);
    let lane = map
        .get("lane")
        .cloned()
        .ok_or("change_plan.py printed no lane")?;
    Ok((lane, flags(&map)))
}

/// `select_affected_crates.py` output -> sorted packages and suite flags.
pub fn parse_crates(text: &str) -> Result<(Vec<String>, BTreeMap<String, bool>), String> {
    let map = parse_outputs(text);
    let crates = map
        .get("crates")
        .ok_or("select_affected_crates.py printed no crates")?;
    let mut crates: Vec<String> = crates
        .split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(str::to_string)
        .collect();
    crates.sort();
    crates.dedup();
    Ok((crates, flags(&map)))
}

/// Where CI runs a check, and the line in that step's `run:` that runs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiRef {
    pub workflow: &'static str,
    pub step: &'static str,
    pub invocation: String,
    /// Whether every `env:` key of the step must be one preflight sets. Off
    /// for the targeted-test steps: `BASE_REF` feeds CI's own fetch (preflight
    /// uses the merge base) and `enforce` gets `collect`'s outputs.
    pub check_env: bool,
    /// Other command lines the step may run besides `invocation` (CI-only
    /// setup preflight does differently). Any other line is drift: the step
    /// would run something preflight does not.
    pub setup: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Plain,
    /// `targeted_test_gate.sh collect BASE`, then `enforce` with its outputs.
    TargetedTests,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: &'static str,
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub ci: Vec<CiRef>,
    /// An external tool without which the check would pass vacuously.
    pub requires: Option<&'static str>,
    /// Reported, but not counted in the exit status: no CI step runs it.
    pub advisory: bool,
    pub kind: Kind,
}

fn quote(arg: &str) -> String {
    let plain = !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./=:,+@%".contains(c));
    if plain {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', r"'\''"))
    }
}

impl Check {
    fn new(name: &'static str, program: &str, args: &[&str]) -> Check {
        Check {
            name,
            program: program.to_string(),
            args: args.iter().map(|a| a.to_string()).collect(),
            env: Vec::new(),
            ci: Vec::new(),
            requires: None,
            advisory: false,
            kind: Kind::Plain,
        }
    }

    fn env(mut self, key: &str, value: &str) -> Check {
        self.env.push((key.to_string(), value.to_string()));
        self
    }

    fn envs(mut self, pairs: &[(String, String)]) -> Check {
        self.env.extend(pairs.iter().cloned());
        self
    }

    /// CI runs this exact command line in `step` of `workflow`.
    fn in_ci(mut self, workflow: &'static str, step: &'static str) -> Check {
        let invocation = self.command_line();
        self.ci.push(CiRef {
            workflow,
            step,
            invocation,
            check_env: true,
            setup: Vec::new(),
        });
        self
    }

    /// The command line without its environment, shell-quoted.
    pub fn command_line(&self) -> String {
        std::iter::once(self.program.as_str())
            .chain(self.args.iter().map(String::as_str))
            .map(quote)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The command line as printed before it runs, environment first.
    pub fn display(&self) -> String {
        let mut out = String::new();
        for (k, v) in &self.env {
            let _ = write!(out, "{k}={} ", quote(v));
        }
        out.push_str(&self.command_line());
        out
    }
}

/// The checks CI runs on every change, before it classifies the paths: no
/// job flag selects them.
fn every_change_checks() -> Vec<Check> {
    let mut checks = Vec::new();
    const LAYOUT_STEP: &str = "Repository layout (ADR 0032)";
    for (name, args, other) in [
        (
            "repo-layout-self-test",
            &["scripts/check/repo_layout.py", "--self-test"][..],
            "python3 scripts/check/repo_layout.py",
        ),
        (
            "repo-layout",
            &["scripts/check/repo_layout.py"][..],
            "python3 scripts/check/repo_layout.py --self-test",
        ),
    ] {
        let mut check = Check::new(name, "python3", args).in_ci(CI_WORKFLOW, LAYOUT_STEP);
        check.ci[0].setup = vec![other];
        checks.push(check);
    }
    checks.push(
        Check::new(
            "gate-inputs",
            "python3",
            &["scripts/ci/test_gate_inputs.py"],
        )
        .in_ci(CI_WORKFLOW, "Gate lists match the crate sources"),
    );
    checks
}

/// The Script Checks job's steps.
fn script_checks() -> Vec<Check> {
    let mut checks = Vec::new();
    checks.push(
        Check::new(
            "script-syntax-py",
            "bash",
            &["scripts/ci/script_syntax.sh", "py"],
        )
        .in_ci(CI_WORKFLOW, "Python syntax (scripts/)"),
    );
    checks.push(
        Check::new(
            "script-syntax-sh",
            "bash",
            &["scripts/ci/script_syntax.sh", "sh"],
        )
        .in_ci(CI_WORKFLOW, "Shell syntax (scripts/**/*.sh)"),
    );
    checks.push(
        Check::new(
            "ci-script-tests",
            "python3",
            &[
                "-m",
                "unittest",
                "discover",
                "-s",
                "scripts/ci",
                "-p",
                "test_*.py",
            ],
        )
        .in_ci(CI_WORKFLOW, "CI classifier and tooling tests"),
    );
    for (name, dir, step) in [
        (
            "release-script-tests",
            "scripts/release",
            "Release tooling tests",
        ),
        (
            "oracle-script-tests",
            "scripts/test",
            "Verification oracle calibration tests",
        ),
    ] {
        checks.push(
            Check::new(
                name,
                "python3",
                &["-m", "unittest", "discover", "-s", dir, "-p", "test_*.py"],
            )
            .in_ci(CI_WORKFLOW, step),
        );
    }
    checks
}

/// The optional-feature suites CI's classifiers turned on: package flags from
/// the selector, path flags from `change_plan.py`.
fn feature_suite_checks(ci: &CiConfig, selection: &Selection) -> Vec<Check> {
    let mut checks = Vec::new();
    for (flag, suite, step) in FEATURE_SUITES {
        if selection.suites.get(flag).copied().unwrap_or(false) || selection.job(flag) {
            checks.push(
                Check::new(suite, "bash", &["scripts/ci/feature_suite.sh", suite])
                    .envs(&ci.test_env)
                    .in_ci(TEST_WORKFLOW, step),
            );
        }
    }
    checks
}

/// The ordered list of checks for a selection. Pure: the same inputs always
/// give the same list.
pub fn plan(options: &Options, ci: &CiConfig, selection: &Selection, base: &str) -> Vec<Check> {
    let mut checks = Vec::new();
    let crates = selection.crates.join(",");

    checks.extend(every_change_checks());

    if selection.job("run_lint") {
        checks.push(
            Check::new("fmt", "cargo", &["fmt", "--all", "--check"])
                .in_ci(LINT_WORKFLOW, "Check Rust formatting"),
        );
        checks.push(
            Check::new(
                "benchmark-fixture-refs",
                "python3",
                &["scripts/test/no_benchmark_fixture_refs_in_crates.py"],
            )
            .in_ci(
                LINT_WORKFLOW,
                "Guard — crate sources must not reference benchmark fixtures",
            ),
        );
        // --full lints with the command a push to main runs (no package
        // list: `--workspace`), the one that caught what `-p` missed.
        let clippy_crates = if options.full { "" } else { crates.as_str() };
        checks.push(
            Check::new("clippy", "bash", &["scripts/ci/clippy.sh"])
                .env("CRATES", clippy_crates)
                .env("EXCLUDE_CRATES", &ci.clippy_exclude)
                .in_ci(LINT_WORKFLOW, "Lint with Clippy (Deny Warnings)"),
        );
        checks.push(
            Check::new("unrun-tests", "scripts/audit/unrun_tests_scan.py", &[])
                .in_ci(LINT_WORKFLOW, "Tests nothing runs"),
        );
        let mut machete = Check::new("unused-deps", "cargo", &["machete"])
            .in_ci(LINT_WORKFLOW, "Unused dependencies");
        machete.requires = Some("cargo-machete");
        checks.push(machete);
        checks.push(
            Check::new(
                "feature-unification",
                "python3",
                &["scripts/check/feature_unification.py"],
            )
            .in_ci(
                LINT_WORKFLOW,
                "Third-party features agree between -p and --workspace (Linux x86-64)",
            ),
        );
    }

    if selection.job("run_pass_gate") {
        checks.push(
            Check::new(
                "pass-gate-patterns",
                "bash",
                &["scripts/check/pass_gate_patterns.sh"],
            )
            .in_ci(
                CI_WORKFLOW,
                "Check for function/address-specific patterns in NIR pipeline",
            ),
        );
        checks.push(
            Check::new(
                "max-structuring-passes",
                "bash",
                &["scripts/check/max_structuring_passes.sh"],
            )
            .in_ci(
                CI_WORKFLOW,
                "Verify MAX_STRUCTURING_PASSES constant is declared",
            ),
        );
        let mut owner = Check::new(
            "owner-boundaries",
            "./scripts/check/owner_boundaries.sh",
            &[],
        )
        .in_ci(CI_WORKFLOW, "Owner boundary scan (ADR 0008 / 0011 / 0012)");
        owner.requires = Some("rg");
        checks.push(owner);
        checks.push(
            Check::new(
                "x86-register-literals",
                "python3",
                &["scripts/test/x86_fallback_literals.py"],
            )
            .in_ci(
                CI_WORKFLOW,
                "x86 register literal ratchet (zero x86 fallback)",
            ),
        );
        checks.push(
            Check::new(
                "resource-path-literals",
                "bash",
                &["scripts/test/check_resource_path_literals.sh"],
            )
            .in_ci(CI_WORKFLOW, "Resource path literal guard (ADR 0022)"),
        );
        checks.push(
            Check::new(
                "phase-spec-anchors",
                "python3",
                &["scripts/check/phase_spec_anchors.py"],
            )
            .in_ci(
                CI_WORKFLOW,
                "Phase spec anchors (docs/architecture/PHASES.md)",
            ),
        );
    }

    // CI enforces this on pull requests whenever tests run.
    if selection.job("run_pass_gate") && selection.job("run_tests") {
        let mut targeted = Check::new(
            "targeted-tests",
            "bash",
            &["scripts/ci/targeted_test_gate.sh", "collect", base],
        )
        .in_ci(CI_WORKFLOW, "Collect PR changes for scoped gates");
        targeted.ci.push(CiRef {
            workflow: CI_WORKFLOW,
            step: "Enforce Targeted Tests for NIR/Render Changes",
            invocation: "bash scripts/ci/targeted_test_gate.sh enforce".to_string(),
            check_env: false,
            setup: Vec::new(),
        });
        targeted.ci[0].check_env = false;
        // CI fetches the base tip itself; preflight passes the merge base.
        targeted.ci[0].setup = vec![
            r#"git fetch --no-tags origin "$BASE_REF" --depth=1"#,
            "BASE_SHA=$(git rev-parse FETCH_HEAD)",
        ];
        // CI passes the fetched base tip as "$BASE_SHA"; preflight passes the
        // merge base. Compare the command with CI's spelling of the argument.
        let mut ci_args = targeted.clone();
        ci_args.args[2] = "$BASE_SHA".to_string();
        targeted.ci[0].invocation = ci_args.command_line();
        targeted.kind = Kind::TargetedTests;
        checks.push(targeted);
    }

    if selection.job("run_script_checks") {
        checks.extend(script_checks());
    }

    if selection.job("run_tests") && !options.fast && !selection.crates.is_empty() {
        let profile = options.profile.as_str();
        checks.push(
            Check::new("nextest", "bash", &["scripts/ci/test_crates.sh", "nextest"])
                .envs(&ci.test_env)
                // Same nextest profile as CI: the default profile plus the
                // JUnit report the Sentry defect reporter reads.
                .env("NEXTEST_PROFILE", "ci")
                .env("CRATES", &crates)
                .env("FEATURES", "")
                .env("RETRIES", &ci.retries)
                .env("PROFILE", profile)
                // Empty runs every test, as the unsplit CI core lane does;
                // a split lane runs one `K/2` part per job.
                .env("PARTITION", "")
                .in_ci(TEST_WORKFLOW, "Run Tests (Specific Crates) [nextest]"),
        );
        checks.push(
            Check::new("doctests", "bash", &["scripts/ci/test_crates.sh", "doc"])
                .envs(&ci.test_env)
                .env("CRATES", &crates)
                .env("FEATURES", "")
                .env("PROFILE", profile)
                // Empty runs every package's doctests, as an unsplit job does.
                .env("PARTITION", "")
                .in_ci(TEST_WORKFLOW, "Run Doctests (Specific Crates)"),
        );
        checks.extend(feature_suite_checks(ci, selection));
    }
    checks
}

// ---------------------------------------------------------------------------
// Drift: a check against the workflow step that runs it in CI

/// Lines of a step's `run:` that are commands, not shell setup.
fn commands(step: &workflow::Step) -> Vec<String> {
    step.run
        .iter()
        .map(|l| l.trim().to_string())
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with('#')
                && l != "set -euo pipefail"
                && !l.starts_with("chmod +x ")
        })
        .collect()
}

fn unquote(s: &str) -> String {
    s.replace(['\'', '"'], "")
}

/// Every way `check` can disagree with the step CI runs it in.
pub fn drift(check: &Check, files: &BTreeMap<&str, String>) -> Vec<String> {
    let mut problems = Vec::new();
    for r in &check.ci {
        let step = match workflow::step(&files[r.workflow], r.step) {
            Ok(step) => step,
            Err(e) => {
                problems.push(format!("{}: {}: {e}", check.name, r.workflow));
                continue;
            }
        };
        let want = unquote(&r.invocation);
        let is_invocation = |line: &str| {
            let line = unquote(line);
            line == want
                || line
                    .strip_prefix(&want)
                    .is_some_and(|rest| rest.starts_with(" >>"))
        };
        let lines = commands(&step);
        let runs = lines.iter().any(|line| is_invocation(line));
        // Lines beside the invocation (a changed invocation is reported
        // once, below, with the whole `run:`).
        for line in lines.iter().filter(|_| runs) {
            if !is_invocation(line) && !r.setup.contains(&line.as_str()) {
                problems.push(format!(
                    "{}: `{}` / `{}` also runs `{line}`, which preflight does not",
                    check.name, r.workflow, r.step
                ));
            }
        }
        if step.continue_on_error {
            problems.push(format!(
                "{}: `{}` / `{}` has continue-on-error, so its failure no longer fails CI",
                check.name, r.workflow, r.step
            ));
        }
        if !runs {
            problems.push(format!(
                "{}: `{}` / `{}` runs {:?}, preflight runs `{}`",
                check.name, r.workflow, r.step, step.run, r.invocation
            ));
        }
        for (key, _) in &step.env {
            if r.check_env && !check.env.iter().any(|(k, _)| k == key) {
                problems.push(format!(
                    "{}: CI step `{}` sets {key}, preflight does not",
                    check.name, r.step
                ));
            }
        }
    }
    problems
}

// ---------------------------------------------------------------------------
// Running

fn git(root: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if !out.status.success() {
        return Err(format!("git {} failed", args.join(" ")));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn python(root: &Path, args: &[&str], stdin: Option<&str>) -> Result<String, String> {
    use std::io::Write;
    let mut child = Command::new("python3")
        .args(args)
        .current_dir(root)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("python3: {e}"))?;
    if let Some(input) = stdin {
        child
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(input.as_bytes())
            .map_err(|e| format!("python3 stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("python3: {e}"))?;
    if !out.status.success() {
        return Err(format!("python3 {} failed", args.join(" ")));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Changed paths and the merge base, as `change_plan.py` lists them for a
/// pull request (renames as a removal and an addition). With `worktree`, the
/// staged, unstaged and untracked (not ignored) changes count too: what a
/// commit of the work in progress would add to the pull request.
fn changed_paths(root: &Path, base: &str, worktree: bool) -> Result<(String, Vec<String>), String> {
    let merge_base = git(root, &["merge-base", base, "HEAD"])?.trim().to_string();
    // Without HEAD, `git diff` compares the working tree with the merge base.
    let end = if worktree { None } else { Some("HEAD") };
    let mut diff = vec!["diff", "--name-only", "--no-renames", "-z", &merge_base];
    diff.extend(end);
    let mut listing = git(root, &diff)?;
    if worktree {
        let untracked = git(root, &["ls-files", "--others", "--exclude-standard", "-z"])?;
        listing.push('\0');
        listing.push_str(&untracked);
    }
    let mut paths: Vec<String> = listing
        .split('\0')
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect();
    paths.sort();
    paths.dedup();
    Ok((merge_base, paths))
}

/// Remove the checks `--worktree` cannot run, and say so.
fn drop_commit_only(checks: &mut Vec<Check>) -> Vec<Omitted> {
    let mut omitted = Vec::new();
    checks.retain(|c| {
        let commit_only = COMMIT_ONLY_CHECKS.contains(&c.name);
        if commit_only {
            omitted.push((c.name.to_string(), "--worktree"));
        }
        !commit_only
    });
    omitted
}

/// Checks that read commits only, which `--worktree` work has not made yet:
/// run on it they would pass without looking at the change.
const COMMIT_ONLY_CHECKS: [&str; 1] = ["targeted-tests"];

fn select(root: &Path, paths: &[String], event: &str) -> Result<Selection, String> {
    let list = paths.join("\n") + "\n";
    // One file per call: tests run `select` from several threads of one process.
    static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let call = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let file =
        std::env::temp_dir().join(format!("xtask-preflight-{}-{call}.txt", std::process::id()));
    std::fs::write(&file, &list).map_err(|e| format!("{}: {e}", file.display()))?;
    let plan_out = python(
        root,
        &[
            "scripts/ci/change_plan.py",
            "--classify",
            &file.to_string_lossy(),
            "--event",
            event,
        ],
        None,
    );
    let _ = std::fs::remove_file(&file);
    let (lane, jobs) = parse_plan(&plan_out?)?;
    let mut selection = Selection {
        lane,
        jobs,
        ..Selection::default()
    };
    // CI resolves packages only when tests run; lint then reuses the list.
    if selection.job("run_tests") {
        let out = python(root, &["scripts/ci/select_affected_crates.py"], Some(&list))?;
        let (crates, suites) = parse_crates(&out)?;
        // ci.yml turns these path-selected jobs off on the same answer.
        for (flag, skipped) in &suites {
            if let (Some(job), true) = (flag.strip_suffix("_skipped"), *skipped) {
                selection.jobs.insert(job.to_string(), false);
            }
        }
        selection.crates = crates;
        selection.suites = suites;
    }
    Ok(selection)
}

fn tool_available(tool: &str) -> bool {
    Command::new(tool)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// How many trailing lines of a failing check's output a report keeps.
const TAIL_LINES: usize = 60;

/// What one check printed, in order, when its output was captured.
fn tail(output: &str) -> String {
    let lines: Vec<&str> = output.lines().collect();
    let from = lines.len().saturating_sub(TAIL_LINES);
    lines[from..].join("\n")
}

/// Run `cmd`. With `capture`, stdout and stderr are returned (stdout first,
/// then stderr) instead of streaming to the terminal.
fn run_cmd(cmd: &mut Command, capture: bool, who: &str) -> Result<(bool, String), String> {
    let fail = |e: std::io::Error| format!("{who}: {e}");
    if !capture {
        let status = cmd.status().map_err(fail)?;
        return Ok((status.success(), String::new()));
    }
    // One pipe for both streams, so the text is in the order the check wrote it.
    let (mut reader, writer) = std::io::pipe().map_err(fail)?;
    cmd.stdout(writer.try_clone().map_err(fail)?).stderr(writer);
    let mut child = cmd.spawn().map_err(fail)?;
    // `cmd` still holds the write ends; release them so the read ends.
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut bytes).map_err(fail)?;
    let status = child.wait().map_err(fail)?;
    Ok((
        status.success(),
        String::from_utf8_lossy(&bytes).into_owned(),
    ))
}

fn spawn(
    check: &Check,
    args: &[String],
    extra_env: &[(String, String)],
    capture: bool,
) -> Result<(bool, String), String> {
    let mut cmd = Command::new(&check.program);
    cmd.args(args)
        .envs(check.env.iter().cloned())
        .envs(extra_env.iter().cloned());
    run_cmd(&mut cmd, capture, &check.program)
}

/// Run one check. `Err` carries a reason that is not the command's own output.
/// The string is the captured output (empty unless `capture`).
fn execute(check: &Check, capture: bool) -> Result<(bool, String), String> {
    if let Some(tool) = check.requires {
        if !tool_available(tool) {
            return Err(format!(
                "`{tool}` is not on PATH; the script would pass without scanning anything"
            ));
        }
    }
    match check.kind {
        Kind::Plain => spawn(check, &check.args, &[], capture),
        Kind::TargetedTests => {
            let mut collect = Command::new(&check.program);
            collect.args(&check.args);
            if !capture {
                collect.stderr(Stdio::inherit());
            }
            let out = collect
                .output()
                .map_err(|e| format!("{}: {e}", check.program))?;
            let mut text = String::new();
            if capture {
                text.push_str(&String::from_utf8_lossy(&out.stderr));
            }
            if !out.status.success() {
                return Ok((false, text));
            }
            let outputs = parse_outputs(&String::from_utf8_lossy(&out.stdout));
            let env: Vec<(String, String)> = [
                ("NIR_RENDER_MIDEND_CHANGED", "nir_render_midend_changed"),
                ("HAS_TARGETED_TEST", "has_targeted_test"),
            ]
            .iter()
            .map(|(var, key)| {
                (
                    var.to_string(),
                    outputs.get(*key).cloned().unwrap_or_default(),
                )
            })
            .collect();
            progress("+ bash scripts/ci/targeted_test_gate.sh enforce");
            let (passed, more) = spawn(
                check,
                &[
                    "scripts/ci/targeted_test_gate.sh".to_string(),
                    "enforce".to_string(),
                ],
                &env,
                capture,
            )?;
            text.push_str(&more);
            Ok((passed, text))
        }
    }
}

/// Progress lines: stdout normally, stderr when stdout is reserved for JSON.
static PROGRESS_TO_STDERR: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn progress(line: &str) {
    if PROGRESS_TO_STDERR.load(std::sync::atomic::Ordering::Relaxed) {
        eprintln!("{line}");
    } else {
        println!("{line}");
    }
}

struct Outcome {
    name: &'static str,
    passed: bool,
    seconds: f64,
    note: String,
    /// Tail of the captured output of a failing check (`--quiet`/`--json`).
    output: String,
}

pub(crate) fn repo_root() -> Result<PathBuf, String> {
    let top = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if !top.status.success() {
        return Err("not inside a git checkout".into());
    }
    Ok(PathBuf::from(String::from_utf8_lossy(&top.stdout).trim()))
}

pub fn run(options: &Options) -> ExitCode {
    match run_inner(options) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(message) => {
            eprintln!("preflight: {message}");
            ExitCode::from(2)
        }
    }
}

fn run_inner(options: &Options) -> Result<bool, String> {
    let root = repo_root()?;
    std::env::set_current_dir(&root).map_err(|e| format!("{}: {e}", root.display()))?;
    let ci = CiConfig::load(&root)?;

    let (merge_base, paths, event) = if options.full {
        // What a workflow_dispatch run checks: everything.
        let merge_base = git(&root, &["merge-base", &options.base, "HEAD"])?
            .trim()
            .to_string();
        (
            merge_base,
            vec!["Cargo.toml".to_string()],
            "workflow_dispatch",
        )
    } else {
        let (merge_base, paths) = changed_paths(&root, &options.base, options.worktree)?;
        (merge_base, paths, "pull_request")
    };
    let json = options.json;
    PROGRESS_TO_STDERR.store(json, std::sync::atomic::Ordering::Relaxed);
    let capture = options.quiet || json;
    if paths.is_empty() {
        return nothing_to_check(options, &merge_base);
    }
    let dirty = git(&root, &["status", "--porcelain", "--untracked-files=no"])?;
    let selection = select(&root, &paths, event)?;
    let mut checks = plan(options, &ci, &selection, &merge_base);
    let files: BTreeMap<&str, String> = [CI_WORKFLOW, LINT_WORKFLOW, TEST_WORKFLOW]
        .into_iter()
        .map(|f| std::fs::read_to_string(root.join(f)).map(|text| (f, text)))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("reading workflows: {e}"))?;
    let problems: Vec<String> = checks.iter().flat_map(|c| drift(c, &files)).collect();
    if !problems.is_empty() {
        return Err(format!(
            "these checks no longer match the CI steps that run them; update xtask:\n{}",
            problems.join("\n")
        ));
    }
    let mut omitted = if options.worktree {
        drop_commit_only(&mut checks)
    } else {
        Vec::new()
    };
    omitted.extend(filter_checks(&mut checks, options)?);
    if options.fast && selection.job("run_tests") {
        omitted.push(("nextest, doctests, feature suites".to_string(), "--fast"));
    }

    let not_local: Vec<(&str, &str)> = NOT_LOCAL
        .iter()
        .filter(|(flag, _)| selection.job(flag))
        .copied()
        .collect();
    let header = format!(
        "preflight: base {} (merge-base {}), {} changed path(s){}, event {}, lane {}",
        options.base,
        &merge_base[..merge_base.len().min(12)],
        if options.full { 0 } else { paths.len() },
        if options.worktree {
            " (work tree included)"
        } else {
            ""
        },
        event,
        selection.lane
    );
    let scope = Scope {
        header: &header,
        selection: &selection,
        not_local: &not_local,
        omitted: &omitted,
    };

    if options.plan_only {
        print_plan(json, &scope, &checks);
        return Ok(true);
    }

    progress(&header);
    if !selection.crates.is_empty() {
        progress(&format!(
            "preflight: affected packages (with reverse dependents, as CI selects them): {}",
            selection.crates.join(", ")
        ));
    }
    if !dirty.trim().is_empty() && !options.worktree {
        progress(
            "preflight: note: uncommitted changes are checked here, but CI's change \
             selection sees only commits",
        );
    }

    let outcomes = run_checks(&checks, capture, json);
    let ok = all_passed(&checks, &outcomes);
    print_result(options, &scope, &checks, &outcomes, ok);
    Ok(ok)
}

/// `--list`: the plan, without running it.
fn print_plan(json: bool, scope: &Scope, checks: &[Check]) {
    if json {
        print!("{}", report(scope, checks, None, true).render());
        return;
    }
    println!("PLAN ONLY: no checks executed; this is not validation.");
    println!("{}", scope.header);
    for check in checks {
        println!("{:<26} {}", check.name, check.display());
    }
    for (name, reason) in scope.omitted {
        println!("omitted by {reason}: {name}");
    }
    for (flag, job) in scope.not_local {
        println!("not local: {flag}: {job}");
    }
}

/// No commits on HEAD since the base: say so, and succeed. A `--only` or
/// `--skip` name has nothing to match then, so it is the usual error.
fn nothing_to_check(options: &Options, merge_base: &str) -> Result<bool, String> {
    if let Some(name) = options.only.iter().chain(&options.skip).next() {
        return Err(format!(
            "no check named `{name}`: nothing is planned, there are no changes on HEAD \
             since {}",
            options.base
        ));
    }
    let note = format!(
        "preflight: no {} since {} ({}); nothing to check. {}",
        if options.worktree {
            "changes in the work tree or commits on HEAD"
        } else {
            "commits on HEAD"
        },
        options.base,
        &merge_base[..merge_base.len().min(12)],
        if options.worktree {
            "Edit something, or pass --full."
        } else {
            "Commit first, pass --worktree for uncommitted work, or pass --full."
        }
    );
    if options.plan_only {
        progress("PLAN ONLY: no checks executed; this is not validation.");
    }
    progress(&note);
    if options.json {
        let empty = Json::object()
            .field("ok", true)
            .field("plan_only", options.plan_only)
            .field("complete", true)
            .field("note", note)
            .field("checks", Json::Array(Vec::new()));
        print!("{}", empty.render());
    }
    Ok(true)
}

/// Run every check in order; each one runs even if an earlier one failed.
fn run_checks(checks: &[Check], capture: bool, json: bool) -> Vec<Outcome> {
    let mut outcomes = Vec::new();
    for (i, check) in checks.iter().enumerate() {
        progress(&format!(
            "\n==> [{}/{}] {}: {}",
            i + 1,
            checks.len(),
            check.name,
            check.display()
        ));
        let start = Instant::now();
        let result = execute(check, capture);
        let seconds = start.elapsed().as_secs_f64();
        let (passed, note, output) = match result {
            Ok((passed, text)) => (passed, String::new(), text),
            Err(reason) => {
                progress(&format!("preflight: {}: {reason}", check.name));
                (false, reason, String::new())
            }
        };
        if capture && !passed && !check.advisory && !json {
            // The failing check's own words, which --quiet kept back.
            println!("{}", tail(&output));
        }
        outcomes.push(Outcome {
            name: check.name,
            passed,
            seconds,
            note,
            output: if passed { String::new() } else { tail(&output) },
        });
    }
    outcomes
}

/// The closing report: JSON on stdout with the table on stderr, or the table.
fn print_result(
    options: &Options,
    scope: &Scope,
    checks: &[Check],
    outcomes: &[Outcome],
    ok: bool,
) {
    if options.json {
        print!("{}", report(scope, checks, Some(outcomes), ok).render());
        eprint!("{}", summary(checks, outcomes));
        return;
    }
    print!("{}", summary(checks, outcomes));
    if !scope.not_local.is_empty() {
        let jobs: Vec<&str> = scope.not_local.iter().map(|(_, job)| *job).collect();
        println!(
            "\nCI also selects (not run by preflight): {}",
            jobs.join("; ")
        );
    }
    if !scope.omitted.is_empty() {
        let names: Vec<&str> = scope.omitted.iter().map(|(n, _)| n.as_str()).collect();
        println!(
            "Omitted by --only/--skip/--fast, so this is a partial run: {}",
            names.join(", ")
        );
    }
}

/// A check preflight left out of this run, and why.
type Omitted = (String, &'static str);

/// Apply `--only` / `--skip`. A name the plan does not contain is an error
/// that lists what it does contain: a typo must not turn into a green run.
/// Returns what the filters removed.
fn filter_checks(checks: &mut Vec<Check>, options: &Options) -> Result<Vec<Omitted>, String> {
    for name in options.only.iter().chain(&options.skip) {
        if !checks.iter().any(|c| c.name == name) {
            let planned: Vec<&str> = checks.iter().map(|c| c.name).collect();
            return Err(format!(
                "no check named `{name}` in this plan; planned: {}",
                planned.join(", ")
            ));
        }
    }
    let mut omitted = Vec::new();
    checks.retain(|c| {
        let reason = if !options.only.is_empty() && !options.only.iter().any(|n| n == c.name) {
            "--only"
        } else if options.skip.iter().any(|n| n == c.name) {
            "--skip"
        } else {
            return true;
        };
        omitted.push((c.name.to_string(), reason));
        false
    });
    Ok(omitted)
}

/// What a report says about the run besides the checks themselves.
struct Scope<'a> {
    header: &'a str,
    selection: &'a Selection,
    /// CI jobs preflight does not run at all.
    not_local: &'a [(&'a str, &'a str)],
    /// Planned checks this run left out (`--only`, `--skip`, `--fast`).
    omitted: &'a [Omitted],
}

/// The `--json` report. `outcomes` is `None` for `--list`.
fn report(scope: &Scope, checks: &[Check], outcomes: Option<&[Outcome]>, ok: bool) -> Json {
    let Scope {
        header,
        selection,
        not_local,
        omitted,
    } = scope;
    let rows = checks
        .iter()
        .enumerate()
        .map(|(i, check)| {
            let mut row = Json::object()
                .field("name", check.name)
                .field("command", check.display())
                .field("ci_step", check.ci.first().map_or("local only", |r| r.step))
                .field("advisory", check.advisory);
            if let Some(outcome) = outcomes.and_then(|o| o.get(i)) {
                row = row
                    .field("result", if outcome.passed { "pass" } else { "fail" })
                    .field("seconds", outcome.seconds);
                if !outcome.note.is_empty() {
                    row = row.field("note", outcome.note.clone());
                }
                if !outcome.passed && !outcome.output.is_empty() {
                    row = row.field("output_tail", outcome.output.clone());
                }
            }
            row
        })
        .collect();
    let omitted_rows = omitted
        .iter()
        .map(|(name, reason)| {
            Json::object()
                .field("name", name.as_str())
                .field("reason", *reason)
        })
        .collect();
    Json::object()
        .field("ok", ok)
        // A plan lists checks without running them: `ok` is not a verdict.
        .field("plan_only", outcomes.is_none())
        // Not every planned check ran (--only, --skip, --fast): `ok` then
        // speaks for the checks that did.
        .field("complete", omitted.is_empty())
        .field("summary", *header)
        .field("lane", selection.lane.clone())
        .field(
            "packages",
            Json::Array(
                selection
                    .crates
                    .iter()
                    .map(|c| Json::from(c.as_str()))
                    .collect(),
            ),
        )
        .field("checks", Json::Array(rows))
        .field("omitted", Json::Array(omitted_rows))
        .field(
            "not_run_locally",
            Json::Array(
                not_local
                    .iter()
                    .map(|(flag, job)| Json::object().field("flag", *flag).field("job", *job))
                    .collect(),
            ),
        )
}

/// The exit status: every check that CI also runs passed.
fn all_passed(checks: &[Check], outcomes: &[Outcome]) -> bool {
    checks
        .iter()
        .zip(outcomes)
        .all(|(c, o)| o.passed || c.advisory)
}

fn summary(checks: &[Check], outcomes: &[Outcome]) -> String {
    let mut out = String::from("\n| check | result | time | CI step |\n|---|---|---|---|\n");
    for (check, outcome) in checks.iter().zip(outcomes) {
        let step = match check.ci.first() {
            Some(r) => r.step.to_string(),
            None => "local only".to_string(),
        };
        let result = match (outcome.passed, check.advisory) {
            (true, _) => "PASS",
            (false, false) => "FAIL",
            (false, true) => "WARN (advisory: no CI step runs it)",
        };
        let note = if outcome.note.is_empty() {
            String::new()
        } else {
            format!(" ({})", outcome.note)
        };
        let _ = writeln!(
            out,
            "| {} | {}{} | {:.1}s | {} |",
            outcome.name, result, note, outcome.seconds, step
        );
    }
    let failed = checks
        .iter()
        .zip(outcomes)
        .filter(|(c, o)| !o.passed && !c.advisory)
        .count();
    let _ = writeln!(
        out,
        "\npreflight: {} check(s), {} failed",
        outcomes.len(),
        failed
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask sits in the workspace root")
            .to_path_buf()
    }

    fn ci_config() -> CiConfig {
        CiConfig {
            clippy_exclude: "fission-signatures".into(),
            retries: "1".into(),
            test_env: vec![("FISSION_REQUIRE_TEST_INPUTS".into(), "1".into())],
        }
    }

    fn options() -> Options {
        Options::parse(&[]).unwrap()
    }

    fn selection(jobs: &[&str], crates: &[&str], suites: &[&str]) -> Selection {
        Selection {
            lane: "rust".into(),
            jobs: jobs.iter().map(|j| (j.to_string(), true)).collect(),
            crates: crates.iter().map(|c| c.to_string()).collect(),
            suites: suites.iter().map(|s| (s.to_string(), true)).collect(),
        }
    }

    fn names(checks: &[Check]) -> Vec<&'static str> {
        checks.iter().map(|c| c.name).collect()
    }

    // --- options -----------------------------------------------------------

    #[test]
    fn options_default_to_debug_against_origin_main() {
        let o = options();
        assert_eq!(o.profile, Profile::Debug);
        assert_eq!(o.base, "origin/main");
        assert!(!o.fast && !o.full && !o.plan_only);
        assert!(Options::parse(&["--plan".into()]).unwrap().plan_only);
        let o = Options::parse(&["--release".into(), "--base".into(), "HEAD~1".into()]).unwrap();
        assert_eq!(o.profile, Profile::Release);
        assert_eq!(o.base, "HEAD~1");
        assert!(Options::parse(&["--debug".into(), "--release".into()]).is_err());
        assert!(Options::parse(&["--bogus".into()]).is_err());
    }

    // --- path -> crate mapping (CI's selector output) -----------------------

    #[test]
    fn parses_the_selectors_github_output() {
        let (crates, suites) = parse_crates(
            "crates=fission-pcode,fission-cli,fission-pcode\nrun_cli_smoke=true\n\
             run_cli_alt_feature_checks=true\nrun_script_emulator_tests=false\n",
        )
        .unwrap();
        assert_eq!(
            crates,
            vec!["fission-cli", "fission-pcode"],
            "sorted, deduplicated"
        );
        assert_eq!(suites.get("run_cli_alt_feature_checks"), Some(&true));
        assert_eq!(suites.get("run_script_emulator_tests"), Some(&false));
        assert!(parse_crates("run_cli_smoke=true\n").is_err());
        let (lane, jobs) = parse_plan("lane=docs\nrun_lint=false\nrun_pass_gate=true\n").unwrap();
        assert_eq!(lane, "docs");
        assert_eq!(jobs.get("run_pass_gate"), Some(&true));
        assert!(parse_plan("run_lint=true\n").is_err());
    }

    /// The real classifiers on real paths: a leaf crate pulls in its reverse
    /// dependents (positive control), a docs edit selects no tests, and this
    /// crate is its own owner.
    #[test]
    fn real_classifiers_map_paths_to_crates() {
        let root = root();
        let ir = select(
            &root,
            &["crates/fission-pcode-ir/src/lib.rs".into()],
            "pull_request",
        )
        .expect("python3 and cargo are required to run the classifiers");
        assert_eq!(ir.lane, "rust");
        assert!(ir.job("run_tests") && ir.job("run_lint"));
        for expected in [
            "fission-pcode-ir",
            "fission-pcode",
            "fission-decompiler",
            "fission-cli",
        ] {
            assert!(
                ir.crates.iter().any(|c| c == expected),
                "{expected} in {:?}",
                ir.crates
            );
        }

        let docs = select(&root, &["docs/REVIEW_POLICY.md".into()], "pull_request").unwrap();
        assert_eq!(docs.lane, "docs");
        assert!(!docs.job("run_tests") && !docs.job("run_lint"));
        assert!(docs.crates.is_empty());

        let me = select(&root, &["xtask/src/preflight.rs".into()], "pull_request").unwrap();
        assert_eq!(me.crates, vec!["xtask"]);
    }

    /// ci.yml skips the Linux debugger job when the core jobs build every
    /// crate it tests, and runs the Sentry tests only for their inputs.
    #[test]
    fn real_classifiers_switch_suites_as_ci_does() {
        let root = root();
        let run = |path: &str| select(&root, &[path.into()], "pull_request").unwrap();
        let planned = |sel: &Selection| names(&plan(&options(), &ci_config(), sel, "x"));

        let both = run("crates/fission-dynamic/src/lib.rs");
        assert!(!both.job("run_debugger_tests"), "{:?}", both.crates);
        assert!(!planned(&both).contains(&"interactive_runtime"));
        assert!(!planned(&both).contains(&"sentry"));
        // A test-only change does not select fission-cli.
        let dynamic = run("crates/fission-dynamic/tests/integration/main.rs");
        assert_eq!(dynamic.crates, ["fission-dynamic"]);
        assert!(dynamic.job("run_debugger_tests"));
        assert!(planned(&dynamic).contains(&"interactive_runtime"));
        let telemetry = run("crates/fission-cli/src/telemetry.rs");
        assert!(planned(&telemetry).contains(&"sentry"));
    }

    // --- command list -------------------------------------------------------

    #[test]
    fn rust_change_runs_lint_pass_gate_and_tests_in_order() {
        let sel = selection(
            &["run_lint", "run_pass_gate", "run_tests"],
            &["fission-cli", "fission-pcode"],
            &["run_cli_alt_feature_checks"],
        );
        let checks = plan(&options(), &ci_config(), &sel, "abc");
        assert_eq!(
            names(&checks),
            vec![
                "repo-layout-self-test",
                "repo-layout",
                "gate-inputs",
                "fmt",
                "benchmark-fixture-refs",
                "clippy",
                "unrun-tests",
                "unused-deps",
                "feature-unification",
                "pass-gate-patterns",
                "max-structuring-passes",
                "owner-boundaries",
                "x86-register-literals",
                "resource-path-literals",
                "phase-spec-anchors",
                "targeted-tests",
                "nextest",
                "doctests",
                "cli_alt",
            ]
        );
        let clippy = checks.iter().find(|c| c.name == "clippy").unwrap();
        assert_eq!(
            clippy.display(),
            "CRATES=fission-cli,fission-pcode EXCLUDE_CRATES=fission-signatures bash scripts/ci/clippy.sh"
        );
        let nextest = checks.iter().find(|c| c.name == "nextest").unwrap();
        assert!(
            nextest.env.contains(&("PROFILE".into(), "debug".into())),
            "debug by default"
        );
        assert!(
            nextest
                .env
                .contains(&("FISSION_REQUIRE_TEST_INPUTS".into(), "1".into()))
        );
        assert!(
            nextest
                .env
                .contains(&("NEXTEST_PROFILE".into(), "ci".into())),
            "same nextest profile as the CI step"
        );
        // Same inputs, same list.
        assert_eq!(checks, plan(&options(), &ci_config(), &sel, "abc"));
    }

    #[test]
    fn fast_skips_tests_and_full_lints_the_workspace() {
        let sel = selection(
            &["run_lint", "run_pass_gate", "run_tests"],
            &["a", "b"],
            &[],
        );
        let mut o = options();
        o.fast = true;
        let fast = names(&plan(&o, &ci_config(), &sel, "x"));
        assert!(!fast.contains(&"nextest") && !fast.contains(&"doctests"));
        assert!(fast.contains(&"clippy"), "--fast still lints");

        o.fast = false;
        o.full = true;
        o.profile = Profile::Release;
        let full = plan(&o, &ci_config(), &sel, "x");
        let clippy = full.iter().find(|c| c.name == "clippy").unwrap();
        assert!(
            clippy.env.contains(&("CRATES".into(), String::new())),
            "empty CRATES = --workspace"
        );
        let nextest = full.iter().find(|c| c.name == "nextest").unwrap();
        assert!(nextest.env.contains(&("CRATES".into(), "a,b".into())));
        assert!(nextest.env.contains(&("PROFILE".into(), "release".into())));
    }

    #[test]
    fn docs_lane_runs_nothing_and_scripts_lane_runs_script_checks() {
        // Negative: no job selected, only the checks CI runs on every change.
        assert_eq!(
            names(&plan(
                &options(),
                &ci_config(),
                &selection(&[], &[], &[]),
                "x"
            )),
            vec!["repo-layout-self-test", "repo-layout", "gate-inputs"]
        );
        // Positive control: the same call with the scripts flags set.
        let checks = plan(
            &options(),
            &ci_config(),
            &selection(&["run_pass_gate", "run_script_checks"], &[], &[]),
            "x",
        );
        let n = names(&checks);
        assert!(n.contains(&"script-syntax-py") && n.contains(&"ci-script-tests"));
        assert!(n.contains(&"release-script-tests") && n.contains(&"oracle-script-tests"));
        assert!(
            !n.contains(&"targeted-tests"),
            "CI enforces it only when tests run"
        );
        assert!(!n.contains(&"nextest"));
    }

    #[test]
    fn an_advisory_failure_is_reported_but_does_not_fail_preflight() {
        let sel = selection(&["run_pass_gate"], &[], &[]);
        let mut checks = plan(&options(), &ci_config(), &sel, "x");
        let outcome = |c: &Check, passed| Outcome {
            name: c.name,
            passed,
            seconds: 0.0,
            note: String::new(),
            output: String::new(),
        };
        // No planned check is advisory today; mark one to exercise the path.
        let literal = |c: &Check| c.name == "resource-path-literals";
        let marked = checks.iter_mut().find(|c| literal(c)).unwrap();
        assert!(!marked.advisory, "CI runs the resource path literal guard");
        marked.advisory = true;
        let only_advisory_fails: Vec<Outcome> =
            checks.iter().map(|c| outcome(c, !literal(c))).collect();
        assert!(all_passed(&checks, &only_advisory_fails));
        let table = summary(&checks, &only_advisory_fails);
        assert!(table.contains("| resource-path-literals | WARN (advisory"));
        assert!(table.contains("0 failed"));
        // Positive control: a CI check failing fails preflight.
        let ci_fails: Vec<Outcome> = checks
            .iter()
            .map(|c| outcome(c, c.name != "owner-boundaries"))
            .collect();
        assert!(!all_passed(&checks, &ci_fails));
        assert!(summary(&checks, &ci_fails).contains("| owner-boundaries | FAIL"));
    }

    // --- every CI job is run or reported ------------------------------------

    /// A job `change_plan.py` can select must be either turned into checks
    /// or named in the "CI also selects" report. A new flag that is neither
    /// would let a green preflight hide a red CI job.
    #[test]
    fn every_change_plan_flag_is_run_or_reported() {
        let sel = select(
            &root(),
            &["crates/fission-pcode-ir/src/lib.rs".into()],
            "pull_request",
        )
        .expect("python3 and cargo are required to run the classifiers");
        let reported: Vec<&str> = NOT_LOCAL.iter().map(|(flag, _)| *flag).collect();
        for flag in sel.jobs.keys() {
            let planned = PLANNED_FLAGS.contains(&flag.as_str());
            let listed = reported.contains(&flag.as_str());
            assert!(
                planned ^ listed,
                "{flag}: planned={planned}, reported={listed}; it must be exactly one"
            );
        }
        for flag in PLANNED_FLAGS.iter().chain(&reported) {
            assert!(
                sel.jobs.contains_key(*flag),
                "{flag} is no longer a change_plan.py flag; drop it here"
            );
        }
    }

    // --- agent options ------------------------------------------------------

    #[test]
    fn agent_options_parse_and_conflicts_are_rejected() {
        let o = Options::parse(&[
            "--list".into(),
            "--json".into(),
            "--quiet".into(),
            "--only".into(),
            "fmt, clippy".into(),
            "--skip".into(),
            "nextest".into(),
        ])
        .unwrap();
        assert!(o.plan_only && o.json && o.quiet, "--list is --plan");
        assert_eq!(o.only, vec!["fmt", "clippy"]);
        assert_eq!(o.skip, vec!["nextest"]);
        assert!(Options::parse(&["--only".into()]).is_err());
        assert!(
            Options::parse(&["--only".into(), "fmt".into(), "--skip".into(), "fmt".into()])
                .is_err()
        );
    }

    #[test]
    fn only_and_skip_filter_and_a_typo_is_an_error() {
        let sel = selection(&["run_lint", "run_pass_gate"], &["a"], &[]);
        let all = plan(&options(), &ci_config(), &sel, "x");
        let with = |only: &[&str], skip: &[&str]| {
            let mut o = options();
            o.only = only.iter().map(|n| n.to_string()).collect();
            o.skip = skip.iter().map(|n| n.to_string()).collect();
            let mut checks = all.clone();
            filter_checks(&mut checks, &o).map(|_| names(&checks))
        };
        assert_eq!(
            with(&["fmt", "clippy"], &[]).unwrap(),
            vec!["fmt", "clippy"]
        );
        let skipped = with(&[], &["fmt"]).unwrap();
        assert!(!skipped.contains(&"fmt") && skipped.contains(&"clippy"));
        let error = with(&["fmtt"], &[]).unwrap_err();
        assert!(
            error.contains("`fmtt`") && error.contains("fmt,"),
            "{error}"
        );
        // A check this plan does not contain (no tests selected) is also a typo.
        assert!(with(&["nextest"], &[]).is_err());
    }

    #[test]
    fn json_report_carries_the_failing_checks_output() {
        let sel = selection(&["run_pass_gate"], &[], &[]);
        let checks = plan(&options(), &ci_config(), &sel, "x");
        let outcomes: Vec<Outcome> = checks
            .iter()
            .map(|c| Outcome {
                name: c.name,
                passed: c.name != "owner-boundaries",
                seconds: 1.5,
                note: String::new(),
                output: if c.name == "owner-boundaries" {
                    "violation at a.rs:1".into()
                } else {
                    String::new()
                },
            })
            .collect();
        let ok = all_passed(&checks, &outcomes);
        assert!(!ok);
        let not_local = [("run_x", "X job")];
        let omitted = [("nextest".to_string(), "--skip")];
        let scope = Scope {
            header: "h",
            selection: &sel,
            not_local: &not_local,
            omitted: &omitted,
        };
        let text = report(&scope, &checks, Some(&outcomes), ok).render();
        let parsed = crate::json::parse(&text).unwrap();
        assert_eq!(parsed.get("ok"), Some(&Json::Bool(false)));
        let rows = parsed.get("checks").and_then(Json::as_array).unwrap();
        let failing: Vec<_> = rows
            .iter()
            .filter(|r| r.get("result").and_then(Json::as_str) == Some("fail"))
            .collect();
        assert_eq!(failing.len(), 1);
        assert_eq!(
            failing[0].get("output_tail").and_then(Json::as_str),
            Some("violation at a.rs:1")
        );
        assert!(
            rows.iter()
                .filter(|r| r.get("result").and_then(Json::as_str) == Some("pass"))
                .all(|r| r.get("output_tail").is_none()),
            "a passing check carries no output"
        );
        assert!(text.contains("run_x"), "not-run jobs are listed");
        assert_eq!(parsed.get("complete"), Some(&Json::Bool(false)));
        let left_out = parsed.get("omitted").and_then(Json::as_array).unwrap();
        assert_eq!(
            left_out[0].get("name").and_then(Json::as_str),
            Some("nextest")
        );
        assert_eq!(
            left_out[0].get("reason").and_then(Json::as_str),
            Some("--skip")
        );
        // --list: no results at all, and a full plan says it is complete.
        let whole = Scope {
            omitted: &[],
            ..scope
        };
        let listed = report(&whole, &checks, None, true).render();
        assert!(!listed.contains("\"result\""));
        assert!(listed.contains("\"complete\": true"));
    }

    /// An empty `--only` must not read as "no filter": that runs the plan.
    #[test]
    fn an_empty_filter_is_rejected() {
        for args in [["--only", ""], ["--only", " , "], ["--skip", ","]] {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            let error = Options::parse(&args).unwrap_err();
            assert!(error.contains("at least one check name"), "{error}");
        }
        // Positive control: a named check parses.
        assert!(Options::parse(&["--only".into(), "fmt".into()]).is_ok());
    }

    /// With no commits there is no plan, so a name cannot match: still exit 2.
    #[test]
    fn a_check_name_with_nothing_planned_is_an_error() {
        let mut o = options();
        assert_eq!(nothing_to_check(&o, "0123456789abcdef"), Ok(true));
        o.only = vec!["nope".into()];
        let error = nothing_to_check(&o, "0123456789abcdef").unwrap_err();
        assert!(error.contains("`nope`"), "{error}");
        o.only.clear();
        o.skip = vec!["nope".into()];
        assert!(nothing_to_check(&o, "0123456789abcdef").is_err());
    }

    #[test]
    fn filters_report_what_they_left_out() {
        let sel = selection(&["run_lint", "run_pass_gate"], &["a"], &[]);
        let mut checks = plan(&options(), &ci_config(), &sel, "x");
        let total = checks.len();
        let mut o = options();
        o.only = vec!["fmt".into(), "clippy".into()];
        let omitted = filter_checks(&mut checks, &o).unwrap();
        assert_eq!(checks.len(), 2);
        assert_eq!(omitted.len(), total - 2);
        assert!(omitted.iter().all(|(_, reason)| *reason == "--only"));
        assert!(omitted.iter().any(|(name, _)| name == "owner-boundaries"));
        // Nothing filtered, nothing omitted.
        let mut all = plan(&options(), &ci_config(), &sel, "x");
        assert!(filter_checks(&mut all, &options()).unwrap().is_empty());
    }

    /// The captured text keeps the order the check wrote it in, stdout and
    /// stderr interleaved, so the last lines are the check's last words.
    #[cfg(unix)]
    #[test]
    fn captured_output_keeps_stream_order() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo out1; echo err1 >&2; echo out2; exit 3"]);
        let (passed, text) = run_cmd(&mut cmd, true, "sh").unwrap();
        assert!(!passed);
        assert_eq!(text, "out1\nerr1\nout2\n");
        let mut ok = Command::new("sh");
        ok.args(["-c", "echo fine"]);
        assert_eq!(
            run_cmd(&mut ok, true, "sh").unwrap(),
            (true, "fine\n".to_string())
        );
    }

    // --- --worktree -----------------------------------------------------------

    /// A scratch git repository with a `base` tag, one commit after it, and
    /// work in progress: an unstaged edit, a staged new file, an untracked
    /// file, an ignored file and a deleted tracked file.
    fn scratch_repo(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xtask-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let status = Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args(args)
                .current_dir(&dir)
                .stdout(Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?}");
        };
        let write = |file: &str, text: &str| std::fs::write(dir.join(file), text).unwrap();
        git(&["init", "-q"]);
        write(".gitignore", "ignored.txt\n");
        write("a.txt", "a\n");
        write("gone.txt", "gone\n");
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "base"]);
        git(&["tag", "base"]);
        write("committed.txt", "c\n");
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "committed"]);
        write("a.txt", "changed\n");
        write("staged.txt", "s\n");
        git(&["add", "staged.txt"]);
        write("untracked.txt", "u\n");
        write("ignored.txt", "i\n");
        std::fs::remove_file(dir.join("gone.txt")).unwrap();
        dir
    }

    #[test]
    fn worktree_selection_adds_uncommitted_and_untracked_paths() {
        let dir = scratch_repo("worktree-paths");
        let (_, commits) = changed_paths(&dir, "base", false).unwrap();
        assert_eq!(commits, vec!["committed.txt"], "default: commits only");
        let (_, all) = changed_paths(&dir, "base", true).unwrap();
        assert_eq!(
            all,
            vec![
                "a.txt",
                "committed.txt",
                "gone.txt",
                "staged.txt",
                "untracked.txt"
            ],
            "edits, a staged file, an untracked file and a deletion count; \
             an ignored file does not"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn worktree_conflicts_with_full_and_drops_commit_only_checks() {
        assert!(Options::parse(&["--worktree".into(), "--full".into()]).is_err());
        let o = Options::parse(&["--worktree".into()]).unwrap();
        assert!(o.worktree);
        let sel = selection(&["run_pass_gate", "run_tests"], &["a"], &[]);
        let mut checks = plan(&o, &ci_config(), &sel, "x");
        assert!(
            names(&checks).contains(&"targeted-tests"),
            "positive control: the plan has the gate before the mode drops it"
        );
        let total = checks.len();
        let omitted = drop_commit_only(&mut checks);
        assert_eq!(omitted, vec![("targeted-tests".to_string(), "--worktree")]);
        assert_eq!(checks.len(), total - 1);
        assert!(!names(&checks).contains(&"targeted-tests"));
    }

    #[test]
    fn tail_keeps_the_last_lines_only() {
        let text: String = (0..200).map(|i| format!("line {i}\n")).collect();
        let kept = tail(&text);
        assert_eq!(kept.lines().count(), TAIL_LINES);
        assert!(kept.ends_with("line 199") && !kept.contains("line 0\n"));
    }

    // --- drift: preflight against the workflow files ------------------------

    fn workflow_files() -> BTreeMap<&'static str, String> {
        [CI_WORKFLOW, LINT_WORKFLOW, TEST_WORKFLOW]
            .into_iter()
            .map(|f| (f, std::fs::read_to_string(root().join(f)).unwrap()))
            .collect()
    }

    fn every_check() -> Vec<Check> {
        let all_suites: Vec<&str> = FEATURE_SUITES.iter().map(|(f, _, _)| *f).collect();
        let sel = selection(
            &[
                "run_lint",
                "run_pass_gate",
                "run_tests",
                "run_script_checks",
            ],
            &["fission-pcode"],
            &all_suites,
        );
        plan(
            &options(),
            &CiConfig::load(&root()).unwrap(),
            &sel,
            "0123abcd",
        )
    }

    #[test]
    fn every_check_runs_what_its_ci_step_runs() {
        let files = workflow_files();
        let checks = every_check();
        assert_eq!(checks.len(), 29, "{:?}", names(&checks));
        let problems: Vec<String> = checks.iter().flat_map(|c| drift(c, &files)).collect();
        assert!(
            problems.is_empty(),
            "preflight and CI disagree:\n{}",
            problems.join("\n")
        );
    }

    /// Positive control for the drift check: put back the inline clippy line
    /// the Lint job ran before this crate existed, or drop an env input, and
    /// the same check must report it.
    #[test]
    fn drift_check_catches_a_diverged_clippy_step() {
        let checks = every_check();
        let clippy = checks.iter().find(|c| c.name == "clippy").unwrap();
        let mut files = workflow_files();
        assert!(drift(clippy, &files).is_empty());

        let lint = files[LINT_WORKFLOW].clone();
        files.insert(
            LINT_WORKFLOW,
            lint.replace(
                "run: bash scripts/ci/clippy.sh",
                "run: cargo clippy -p fission-pcode -- -D warnings",
            ),
        );
        assert_eq!(drift(clippy, &files).len(), 1, "a changed command is drift");

        files.insert(
            LINT_WORKFLOW,
            lint.replace(
                "          EXCLUDE_CRATES: ${{ inputs.exclude_crates }}\n",
                "          EXCLUDE_CRATES: ${{ inputs.exclude_crates }}\n          EXTRA: x\n",
            ),
        );
        assert_eq!(drift(clippy, &files).len(), 1, "a new env input is drift");

        // The step keeps the script line but also runs something else.
        files.insert(
            LINT_WORKFLOW,
            lint.replace(
                "        run: bash scripts/ci/clippy.sh\n",
                "        run: |\n          bash scripts/ci/clippy.sh\n          cargo clippy --workspace\n",
            ),
        );
        assert_ne!(files[LINT_WORKFLOW], lint);
        assert_eq!(drift(clippy, &files).len(), 1, "an extra command is drift");

        // The step still runs the script, but its failure no longer fails CI.
        files.insert(
            LINT_WORKFLOW,
            lint.replace(
                "      - name: Lint with Clippy (Deny Warnings)\n",
                "      - name: Lint with Clippy (Deny Warnings)\n        continue-on-error: true\n",
            ),
        );
        assert_ne!(files[LINT_WORKFLOW], lint);
        assert_eq!(drift(clippy, &files).len(), 1, "continue-on-error is drift");
    }

    /// The targeted-test step's CI-only fetch is allowed; anything else added
    /// to it is drift.
    #[test]
    fn drift_check_allows_only_the_declared_setup_lines() {
        let checks = every_check();
        let targeted = checks.iter().find(|c| c.name == "targeted-tests").unwrap();
        let mut files = workflow_files();
        assert!(drift(targeted, &files).is_empty());
        let ci = files[CI_WORKFLOW].clone();
        let fetch = "          BASE_SHA=$(git rev-parse FETCH_HEAD)\n";
        assert_eq!(ci.matches(fetch).count(), 1);
        files.insert(
            CI_WORKFLOW,
            ci.replace(
                fetch,
                &format!("{fetch}          git checkout FETCH_HEAD\n"),
            ),
        );
        assert_eq!(drift(targeted, &files).len(), 1);
    }

    /// Retries are what the Linux test job passes, not only the default.
    #[test]
    fn retries_follow_what_the_test_job_passes() {
        let dir = std::env::temp_dir().join(format!("xtask-retries-{}", std::process::id()));
        let wf = dir.join(".github/workflows");
        std::fs::create_dir_all(&wf).unwrap();
        for f in [CI_WORKFLOW, LINT_WORKFLOW, TEST_WORKFLOW] {
            std::fs::copy(root().join(f), dir.join(f)).unwrap();
        }
        let default = CiConfig::load(&dir).unwrap().retries;
        let tests = std::fs::read_to_string(root().join(TEST_WORKFLOW)).unwrap();
        assert_eq!(default, workflow::input_default(&tests, "retries").unwrap());

        let ci = std::fs::read_to_string(root().join(CI_WORKFLOW)).unwrap();
        let anchor =
            "      crates: ${{ needs.changes.outputs.test_crates }}\n      profile: debug\n";
        assert!(ci.contains(anchor));
        let passed = ci.replacen(anchor, &format!("{anchor}      retries: 7\n"), 2);
        std::fs::write(dir.join(CI_WORKFLOW), passed).unwrap();
        assert_eq!(CiConfig::load(&dir).unwrap().retries, "7");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The clippy command itself: the Lint job's two shapes (affected
    /// packages on a pull request, the workspace on a push to main), run
    /// through the script with `cargo` replaced by a recorder.
    #[cfg(unix)]
    #[test]
    fn clippy_script_runs_ci_clippy_command() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("xtask-fake-cargo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("argv");
        let fake = dir.join("cargo");
        std::fs::write(
            &fake,
            format!("#!/bin/sh\necho \"$*\" >> '{}'\n", log.display()),
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let lints = "--all-targets --locked -- -D warnings -A clippy::style -A clippy::complexity";

        let run = |crates: &str| {
            let _ = std::fs::remove_file(&log);
            let status = Command::new("bash")
                .arg(root().join("scripts/ci/clippy.sh"))
                .env("PATH", &path)
                .env("CRATES", crates)
                .env("EXCLUDE_CRATES", "fission-signatures")
                .stderr(Stdio::null())
                .status()
                .unwrap();
            assert!(status.success());
            std::fs::read_to_string(&log)
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        // Linting fission-cli also lints its opt-in `sentry` feature, and
        // fission-emulator its opt-in `jit`.
        let sentry = format!("clippy -p fission-cli --features sentry {lints}");
        let jit = format!("clippy -p fission-emulator --features jit {lints}");
        assert_eq!(
            run("fission-pcode, fission-signatures,fission-cli"),
            format!("clippy -p fission-pcode -p fission-cli {lints}\n{sentry}")
        );
        assert_eq!(
            run(""),
            format!("clippy --workspace --exclude fission-signatures {lints}\n{sentry}\n{jit}")
        );
        assert_eq!(
            run("fission-emulator"),
            format!("clippy -p fission-emulator {lints}\n{jit}")
        );
        assert_eq!(
            run("fission-pcode"),
            format!("clippy -p fission-pcode {lints}")
        );
        // Only excluded packages selected: nothing to lint, cargo never runs.
        assert_eq!(run("fission-signatures"), "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ci_passes_the_values_preflight_reads() {
        let files = workflow_files();
        let ci = &files[CI_WORKFLOW];
        assert_eq!(
            workflow::job_input(ci, "lint-format", "crates").unwrap(),
            "${{ needs.changes.outputs.test_crates }}",
            "Lint gets the selector's package list, which preflight also uses"
        );
        assert_eq!(
            workflow::job_input(ci, "test-linux", "crates").unwrap(),
            "${{ needs.changes.outputs.test_crates }}"
        );
        assert_eq!(
            workflow::job_input(ci, "test-linux", "profile").unwrap(),
            "debug"
        );
        for (flag, _, step) in FEATURE_SUITES {
            let s = workflow::step(&files[TEST_WORKFLOW], step).unwrap();
            assert!(
                s.condition.contains(&format!("inputs.{flag}")),
                "{step} runs on {}",
                s.condition
            );
            assert!(
                workflow::job_input(ci, "test-linux", flag).is_ok(),
                "test-linux passes {flag}"
            );
        }
        let config = CiConfig::load(&root()).unwrap();
        assert!(!config.clippy_exclude.is_empty());
        assert_eq!(config.test_env.len(), TEST_ENV_KEYS.len());
    }
}
