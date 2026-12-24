//! Offline, evidence-oriented development diagnostics: `impact`, `regress`,
//! `contract check` and `ci diagnose`.
//!
//! Each prints an envelope (see `evidence`). Evidence that is unavailable or
//! invalid is `incomplete` with exit 3 and a closed-set reason, never a pass.

use crate::args::{Flag, Usage, split_args, usage};
use crate::evidence::{
    Error, MAX_INPUT, MAX_ROWS, TempDir, digest, emit, envelope, git, git_text, is_py_space,
    json_unique, read_input, revision, root, tally, text_lines,
};
use crate::json::Json;
use crate::xml::{self, Element};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

const USAGE: &str = "usage: cargo xtask impact [--base REF] [--json]
       cargo xtask regress --base BASE_JUNIT.xml --head HEAD_JUNIT.xml
       cargo xtask contract check [--base REF] [--head REF]
       cargo xtask ci diagnose --log FILE";

type Outcome = (Json, u8);

// --- impact -----------------------------------------------------------------

/// Paths changed between two commits, sorted, in the form the CI classifier
/// reads (one per line).
fn committed_paths(base: &str, head: &str) -> Result<Vec<String>, Error> {
    let raw = git(&[
        "diff",
        "--name-only",
        "--no-renames",
        "-z",
        base,
        head,
        "--",
    ])?;
    let mut paths = Vec::new();
    for path in raw.split(|&b| b == 0).filter(|p| !p.is_empty()) {
        paths.push(String::from_utf8(path.to_vec()).map_err(|_| "changed path is not UTF-8")?);
    }
    paths.sort();
    let edge = |p: &String| p.starts_with(is_py_space) || p.ends_with(is_py_space);
    if paths.iter().any(|p| p.contains(['\n', '\r']) || edge(p)) {
        return Err("changed paths cannot be represented by the existing CI line protocol".into());
    }
    Ok(paths)
}

/// `key=value` lines, each key once.
fn fields(text: &str) -> Result<BTreeMap<String, String>, Error> {
    let mut result = BTreeMap::new();
    for line in text.lines() {
        let duplicate = match line.split_once('=') {
            Some((key, value)) => result.insert(key.to_string(), value.to_string()).is_some(),
            None => true,
        };
        if duplicate {
            return Err("invalid or duplicate CI selector field".into());
        }
    }
    Ok(result)
}

/// Runs a repository policy script and reads its `key=value` output.
fn script(
    name: &str,
    args: &[&str],
    stdin: Option<&str>,
) -> Result<BTreeMap<String, String>, Error> {
    let mut child = Command::new("python3")
        .arg(name)
        .args(args)
        .current_dir(root()?)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::Io(format!("python3 {name}: {e}")))?;
    let writer = stdin
        .map(str::to_owned)
        .zip(child.stdin.take())
        .map(|(input, mut pipe)| {
            std::thread::spawn(move || {
                let _ = pipe.write_all(input.as_bytes());
            })
        });
    let output = child
        .wait_with_output()
        .map_err(|e| Error::Io(format!("python3 {name}: {e}")))?;
    if let Some(writer) = writer {
        let _ = writer.join();
    }
    if !output.status.success() {
        return Err(Error::Command(format!("{name} failed")));
    }
    fields(&String::from_utf8(output.stdout).map_err(|_| "script output is not UTF-8")?)
}

fn flags(selected: &BTreeMap<String, String>) -> Result<Vec<(String, Json)>, Error> {
    selected
        .iter()
        .map(|(key, value)| match value.as_str() {
            "true" => Ok((key.clone(), Json::Bool(true))),
            "false" => Ok((key.clone(), Json::Bool(false))),
            _ => Err(Error::Invalid(format!(
                "unexpected value for CI field {key}"
            ))),
        })
        .collect()
}

/// The CI change plan: the lane, the job switches and whether tests run.
fn read_plan(mut plan: BTreeMap<String, String>) -> Result<(Vec<(String, Json)>, bool), Error> {
    let lane = plan.remove("lane").ok_or("missing lane")?;
    if !plan.contains_key("run_tests") {
        return Err("unexpected CI change-plan fields".into());
    }
    let tests = plan.get("run_tests").is_some_and(|v| v == "true");
    let fields = vec![
        ("lane".to_string(), Json::Str(lane)),
        ("jobs".to_string(), Json::Object(flags(&plan)?)),
    ];
    Ok((fields, tests))
}

/// The affected-package selection: packages, test partitions and suite
/// switches.
fn read_selection(mut selected: BTreeMap<String, String>) -> Result<Vec<(String, Json)>, Error> {
    let crates = selected.remove("crates").ok_or("missing crates")?;
    let partitions = selected
        .remove("test_partitions")
        .ok_or("missing test_partitions")?;
    let partitions: i64 = partitions
        .trim()
        .parse()
        .map_err(|_| "invalid test_partitions")?;
    let mut packages: Vec<&str> = crates.split(',').filter(|c| !c.is_empty()).collect();
    packages.sort();
    Ok(vec![
        ("packages".to_string(), packages.into()),
        ("test_partitions".to_string(), Json::Int(partitions)),
        ("suites".to_string(), Json::Object(flags(&selected)?)),
    ])
}

/// What the CI classifier and the affected-package selector say about `paths`.
fn classify_changes(paths: &[String]) -> Result<Vec<(String, Json)>, Error> {
    let scratch = TempDir::new()?;
    let list = scratch.path().join("paths.txt");
    std::fs::write(&list, paths.join("\n") + "\n").map_err(|e| Error::Io(e.to_string()))?;
    let file = list.display().to_string();
    let plan = script(
        "scripts/ci/change_plan.py",
        &["--classify", &file, "--event", "pull_request"],
        None,
    )?;
    let (mut fields, tests) = read_plan(plan)?;
    if tests {
        let input = paths.join("\n") + "\n";
        let mut selection = script("scripts/ci/select_affected_crates.py", &[], Some(&input))?;
        switch_off(&mut fields, &mut selection);
        fields.extend(read_selection(selection)?);
    }
    Ok(fields)
}

/// ci.yml does not run a path-selected job that the selector reports as
/// skipped (`<job>_skipped=true`), so the report does not list it either.
fn switch_off(fields: &mut [(String, Json)], selection: &mut BTreeMap<String, String>) {
    for (_, value) in fields.iter_mut().filter(|(key, _)| key == "jobs") {
        let Json::Object(jobs) = value else { continue };
        for (job, on) in jobs {
            if selection.get(&format!("{job}_skipped")).map(String::as_str) == Some("true") {
                *on = Json::Bool(false);
            }
        }
    }
    selection.retain(|key, _| !key.ends_with("_skipped"));
}

/// The report body for the commits compared; `classified` overrides the
/// defaults for a diff that has changed paths.
fn impact_data(refs: [String; 3], paths: &[String], classified: Vec<(String, Json)>) -> Json {
    let [base, head, merge_base] = refs;
    let mut data: Vec<(String, Json)> = vec![
        ("base".into(), base.into()),
        ("head".into(), head.into()),
        ("merge_base".into(), merge_base.into()),
        (
            "changed_paths".into(),
            paths
                .iter()
                .take(MAX_ROWS)
                .cloned()
                .collect::<Vec<_>>()
                .into(),
        ),
        ("changed_path_count".into(), paths.len().into()),
        ("truncated".into(), (paths.len() > MAX_ROWS).into()),
        ("lane".into(), Json::Null),
        ("jobs".into(), Json::object()),
        ("packages".into(), Json::Array(vec![])),
        ("suites".into(), Json::object()),
    ];
    for (key, value) in classified {
        data.retain(|(existing, _)| *existing != key);
        data.push((key, value));
    }
    Json::Object(data)
}

fn impact_report(data: Json, no_paths: bool) -> Json {
    let status = if no_paths { "no_changes" } else { "complete" };
    let limitations = &[
        "Committed merge-base diff only; uses current checkout CI policy.",
        "Selection is a validation plan, not a proof of unaffected behavior.",
        "No symbol, ABI or ISA impact inference; no checks executed.",
    ];
    envelope("impact", status, data, limitations)
}

fn impact(base_ref: &str) -> Result<Outcome, Error> {
    let (base, head) = (revision(base_ref)?, revision("HEAD")?);
    if !git(&["status", "--porcelain", "--untracked-files=normal"])?.is_empty() {
        return Err("impact requires a clean checkout so the classifier matches HEAD".into());
    }
    let merge_base = git_text(&["merge-base", &base, &head])?.trim().to_string();
    let paths = committed_paths(&merge_base, &head)?;
    let classified = if paths.is_empty() {
        Vec::new()
    } else {
        classify_changes(&paths)?
    };
    let data = impact_data([base, head, merge_base], &paths, classified);
    Ok((impact_report(data, paths.is_empty()), 0))
}

// --- JUnit regression -------------------------------------------------------

type Identity = (String, String, String);

const KNOWN_TAGS: [&str; 10] = [
    "failure",
    "error",
    "skipped",
    "flakyFailure",
    "flakyError",
    "rerunFailure",
    "rerunError",
    "system-out",
    "system-err",
    "properties",
];

/// The outcome one test case reports; retries are never read as a clean pass.
fn case_status(case: &Element) -> &'static str {
    let tags: BTreeSet<&str> = case.children.iter().map(|c| c.tag.as_str()).collect();
    let has = |names: &[&str]| names.iter().any(|n| tags.contains(n));
    if tags.iter().any(|t| !KNOWN_TAGS.contains(t)) {
        "unknown"
    } else if has(&["failure", "error", "rerunFailure", "rerunError"]) {
        "failed"
    } else if has(&["skipped"]) {
        "skipped"
    } else if has(&["flakyFailure", "flakyError"]) {
        "flaky"
    } else {
        "passed"
    }
}

fn junit(raw: &[u8]) -> Result<BTreeMap<Identity, &'static str>, Error> {
    let upper = raw.to_ascii_uppercase();
    let contains = |needle: &[u8]| upper.windows(needle.len()).any(|w| w == needle);
    if contains(b"<!DOCTYPE") || contains(b"<!ENTITY") || raw.contains(&0) {
        return Err("expected plain UTF-8 JUnit XML without a DTD".into());
    }
    let text = std::str::from_utf8(raw).map_err(|_| "JUnit is not UTF-8")?;
    let tree = xml::parse(text)?;
    if tree.tag != "testsuites" && tree.tag != "testsuite" {
        return Err("not a JUnit testsuites document".into());
    }
    let mut suites = Vec::new();
    tree.descendants("testsuite", &mut suites);
    let mut result = BTreeMap::new();
    for suite in suites {
        for case in suite.children.iter().filter(|c| c.tag == "testcase") {
            let (suite_name, name) = (suite.get("name"), case.get("name"));
            let named =
                suite_name.is_some_and(|n| !n.is_empty()) && name.is_some_and(|n| !n.is_empty());
            let identity = (
                suite_name.unwrap_or_default().to_string(),
                case.get("classname").unwrap_or_default().to_string(),
                name.unwrap_or_default().to_string(),
            );
            if !named || result.insert(identity, case_status(case)).is_some() {
                return Err("missing or duplicate JUnit test identity".into());
            }
        }
    }
    if result.is_empty() {
        return Err("JUnit contains no test cases".into());
    }
    Ok(result)
}

fn category(before: Option<&str>, after: Option<&str>) -> &'static str {
    match (before, after) {
        (None, _) => "added",
        (_, None) => "missing",
        (Some("passed"), Some("failed" | "flaky")) => "regression_candidate",
        (Some("failed" | "flaky"), Some("passed")) => "improvement_candidate",
        _ => "changed",
    }
}

fn transitions(
    base: &BTreeMap<Identity, &'static str>,
    head: &BTreeMap<Identity, &'static str>,
) -> Json {
    let keys: BTreeSet<&Identity> = base.keys().chain(head.keys()).collect();
    let mut changes = Vec::new();
    for key in keys {
        let (before, after) = (base.get(key).copied(), head.get(key).copied());
        if before != after {
            changes.push((key, before, after, category(before, after)));
        }
    }
    let rows: Vec<Json> = changes
        .iter()
        .take(MAX_ROWS)
        .map(|((suite, class, test), before, after, category)| {
            Json::object()
                .field("suite", suite.as_str())
                .field("class", class.as_str())
                .field("test", test.as_str())
                .field("base", *before)
                .field("head", *after)
                .field("category", *category)
        })
        .collect();
    Json::object()
        .field("base_counts", tally(base.values()))
        .field("head_counts", tally(head.values()))
        .field("same_test_set", base.keys().eq(head.keys()))
        .field("change_counts", tally(changes.iter().map(|c| c.3)))
        .field("changes", rows)
        .field("truncated", changes.len() > MAX_ROWS)
}

fn regress(base: &Path, head: &Path) -> Result<Outcome, Error> {
    let (a, b) = (read_input(base)?, read_input(head)?);
    let (before, after) = (junit(&a)?, junit(&b)?);
    let data = transitions(&before, &after)
        .field("comparability", "unverified")
        .field("base_sha256", digest(&a))
        .field("head_sha256", digest(&b));
    let changed = !matches!(data.get("change_counts"), Some(Json::Object(rows)) if rows.is_empty());
    let unknown = after.values().any(|status| *status == "unknown");
    let status = match (a == b, changed || unknown) {
        (true, _) => "identical_input",
        (false, true) => "review_required",
        (false, false) => "no_observed_transition",
    };
    let limitations = &[
        "Test identity is suite/class/name; no claim of matching toolchains, revisions or test selection.",
        "Changes are review candidates, not causal or statistical conclusions.",
        "Missing, skipped and flaky tests are not equivalent to passes.",
        "Performance and decompiler-quality comparison are not included.",
    ];
    let code = u8::from(status == "review_required");
    Ok((
        envelope("junit_regression", status, data, limitations),
        code,
    ))
}

// --- contract inventory -----------------------------------------------------

fn contract_paths(commit: &str) -> Result<BTreeSet<String>, Error> {
    let raw = git(&[
        "ls-tree",
        "-r",
        "--name-only",
        "-z",
        commit,
        "--",
        "docs/schemas",
    ])?;
    let mut paths = BTreeSet::new();
    for path in raw
        .split(|&b| b == 0)
        .filter(|p| p.ends_with(b".schema.json"))
    {
        paths.insert(String::from_utf8(path.to_vec()).map_err(|_| "schema path is not UTF-8")?);
    }
    Ok(paths)
}

fn schema_at(commit: &str, path: &str) -> Result<Json, Error> {
    let raw = git(&["show", &format!("{commit}:{path}")])?;
    if raw.len() as u64 > MAX_INPUT {
        return Err("schema exceeds input limit".into());
    }
    let value = json_unique(&raw)?;
    value.as_object().ok_or("expected object-form schema")?;
    Ok(value)
}

/// Top-level keywords present on one side only, or with a different value.
/// The value as `json.dumps(sort_keys=True)` writes it, so `-0.0` and `0.0`
/// (or `1` and `1.0`) stay different.
fn serialized(value: &Json) -> String {
    value.clone().sorted().render_ascii()
}

fn changed_keywords(before: &Json, after: &Json) -> Vec<String> {
    let side = |schema: &Json| -> BTreeMap<String, String> {
        schema
            .as_object()
            .unwrap_or_default()
            .iter()
            .map(|(k, v)| (k.clone(), serialized(v)))
            .collect()
    };
    let (a, b) = (side(before), side(after));
    let keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    keys.into_iter()
        .filter(|k| a.get(*k) != b.get(*k))
        .cloned()
        .collect()
}

fn schema_change(
    base: &str,
    head: &str,
    path: &str,
    in_base: bool,
    in_head: bool,
) -> Result<Option<Json>, Error> {
    let row = Json::object().field("path", path);
    match (in_base, in_head) {
        (false, _) => {
            schema_at(head, path)?;
            Ok(Some(row.field("category", "added")))
        }
        (_, false) => {
            schema_at(base, path)?;
            Ok(Some(row.field("category", "removed")))
        }
        _ => {
            let (before, after) = (schema_at(base, path)?, schema_at(head, path)?);
            if serialized(&before) == serialized(&after) {
                return Ok(None);
            }
            Ok(Some(row.field("category", "changed").field(
                "changed_top_level_keywords",
                changed_keywords(&before, &after),
            )))
        }
    }
}

fn contract(base_ref: &str, head_ref: &str) -> Result<Outcome, Error> {
    let (base, head) = (revision(base_ref)?, revision(head_ref)?);
    let (a, b) = (contract_paths(&base)?, contract_paths(&head)?);
    if a.is_empty() || b.is_empty() {
        return Err("schema inventory missing at a compared revision".into());
    }
    let mut changes = Vec::new();
    for path in a.union(&b) {
        let row = schema_change(&base, &head, path, a.contains(path), b.contains(path))?;
        changes.extend(row);
    }
    let categories: Vec<String> = changes
        .iter()
        .filter_map(|row| {
            row.get("category")
                .and_then(Json::as_str)
                .map(str::to_string)
        })
        .collect();
    let data = Json::object()
        .field("base", base)
        .field("head", head)
        .field("base_count", a.len())
        .field("head_count", b.len())
        .field("change_counts", tally(categories))
        .field("truncated", changes.len() > MAX_ROWS)
        .field(
            "changes",
            changes.iter().take(MAX_ROWS).cloned().collect::<Vec<_>>(),
        );
    let status = if changes.is_empty() {
        "no_observed_change"
    } else {
        "review_required"
    };
    let limitations = &[
        "Checked-in docs/schemas/*.schema.json only.",
        "Schema differences require review; no automatic compatibility verdict.",
        "Does not inspect SDK, MCP, WASM or runtime behavior.",
    ];
    Ok((
        envelope("contract_inventory", status, data, limitations),
        u8::from(!changes.is_empty()),
    ))
}

// --- CI diagnostics ---------------------------------------------------------

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Whether `needle` occurs in `line` with a word boundary on each requested
/// side (`\b`).
fn find_word(line: &str, needle: &str, left: bool, right: bool) -> bool {
    line.match_indices(needle).any(|(index, _)| {
        let before = line[..index].chars().next_back();
        let after = line[index + needle.len()..].chars().next();
        !(left && before.is_some_and(is_word)) && !(right && after.is_some_and(is_word))
    })
}

/// Text after the first `first`, if `later` appears in it (`first.*later`).
fn then_contains(line: &str, first: &str, later: &[&str]) -> bool {
    line.find(first)
        .is_some_and(|at| later.iter().any(|l| line[at + first.len()..].contains(l)))
}

fn compile_error_code(line: &str) -> bool {
    line.match_indices("error[e").any(|(index, _)| {
        let before = line[..index].chars().next_back();
        let tail = &line[index + 7..];
        let digits = tail.chars().take(4).filter(char::is_ascii_digit).count();
        !before.is_some_and(is_word) && digits == 4 && tail[4..].starts_with(']')
    })
}

fn clippy_lint(line: &str) -> bool {
    let lint_char = |c: char| c.is_ascii_lowercase() || c == '_';
    line.match_indices("clippy::")
        .any(|(index, _)| line[index + 8..].chars().next().is_some_and(lint_char))
}

fn test_failed(line: &str) -> bool {
    let leading = line.trim_start_matches(is_py_space);
    let marker = leading.starts_with("fail [");
    marker
        || line.contains("test result: failed")
        || line.contains("test failed")
        || line.contains("tests failed")
}

/// The closed-set categories one log line falls under. Matching is
/// case-insensitive; no text of the line is kept.
fn categories(line: &str) -> Vec<&'static str> {
    let lower = line.to_lowercase();
    let line = lower.as_str();
    let mut found = Vec::new();
    let mut check = |name: &'static str, hit: bool| {
        if hit {
            found.push(name);
        }
    };
    check(
        "format",
        line.starts_with("diff in ") || then_contains(line, "rustfmt", &["failed", "error"]),
    );
    check(
        "lint",
        clippy_lint(line) || then_contains(line, "error: could not compile", &["clippy"]),
    );
    check(
        "compile",
        compile_error_code(line) || find_word(line, "could not compile", true, true),
    );
    check("test", test_failed(line));
    check(
        "timeout",
        find_word(line, "timed out", true, true) || find_word(line, "timeout exceeded", true, true),
    );
    check(
        "infrastructure",
        line.contains("no space left on device")
            || line.contains("could not resolve host")
            || line.contains("connection reset")
            || then_contains(line, "runner", &["lost"]),
    );
    found
}

fn classify(raw: &[u8]) -> Json {
    let text = String::from_utf8_lossy(raw);
    let mut counts: BTreeMap<&str, i64> = BTreeMap::new();
    let mut matches = Vec::new();
    for (index, line) in text_lines(&text).into_iter().enumerate() {
        for category in categories(line) {
            *counts.entry(category).or_default() += 1;
            if matches.len() < MAX_ROWS {
                matches.push(
                    Json::object()
                        .field("line", index + 1)
                        .field("category", category),
                );
            }
        }
    }
    let total: i64 = counts.values().sum();
    Json::object()
        .field("line_count", crate::evidence::split_lines(raw).len())
        .field(
            "counts",
            Json::Object(
                counts
                    .iter()
                    .map(|(k, v)| (k.to_string(), Json::Int(*v)))
                    .collect(),
            ),
        )
        .field("truncated", total > matches.len() as i64)
        .field("matches", matches)
}

fn diagnose(path: &Path) -> Result<Outcome, Error> {
    let raw = read_input(path)?;
    if crate::evidence::is_blank_bytes(&raw) {
        return Err("empty CI log".into());
    }
    let data = classify(&raw).field("sha256", digest(&raw));
    let found = !matches!(data.get("counts"), Some(Json::Object(rows)) if rows.is_empty());
    let status = if found { "review_required" } else { "unknown" };
    let limitations = &[
        "Heuristic line markers only; no root-cause or CI verdict.",
        "Original log text is not emitted; use line numbers to review locally.",
        "No network requests, job retry or corrective action.",
    ];
    Ok((envelope("ci_diagnostics", status, data, limitations), 0))
}

// --- command line -----------------------------------------------------------

enum Task {
    Impact(String),
    Regress { base: PathBuf, head: PathBuf },
    Contract { base: String, head: String },
    Diagnose(PathBuf),
}

impl Task {
    fn kind(&self) -> &'static str {
        match self {
            Task::Impact(_) => "impact",
            Task::Regress { .. } => "junit_regression",
            Task::Contract { .. } => "contract_inventory",
            Task::Diagnose(_) => "ci_diagnostics",
        }
    }

    fn execute(&self) -> Result<Outcome, Error> {
        match self {
            Task::Impact(base) => impact(base),
            Task::Regress { base, head } => regress(base, head),
            Task::Contract { base, head } => contract(base, head),
            Task::Diagnose(log) => diagnose(log),
        }
    }
}

/// `check` / `diagnose` and the options after it.
fn parse_action(
    name: &str,
    action: &str,
    args: &[String],
    valued: &[Flag],
) -> Result<crate::args::Args, Usage> {
    if args.first().map(String::as_str) != Some(action) {
        return usage(format!("{name} needs the action: {action}"));
    }
    let parsed = split_args(&args[1..], valued, &[])?;
    if parsed.positional.is_empty() {
        Ok(parsed)
    } else {
        usage(format!("{name} {action} takes only options"))
    }
}

fn parse(name: &str, args: &[String]) -> Result<Task, Usage> {
    match name {
        "impact" => {
            let parsed = split_args(args, &[Flag("--base")], &[Flag("--json")])?;
            if !parsed.positional.is_empty() {
                return usage("impact takes only options");
            }
            Ok(Task::Impact(
                parsed
                    .option(Flag("--base"))
                    .unwrap_or("origin/main")
                    .to_string(),
            ))
        }
        "regress" => {
            let parsed = split_args(args, &[Flag("--base"), Flag("--head")], &[])?;
            if !parsed.positional.is_empty() {
                return usage("regress takes only options");
            }
            Ok(Task::Regress {
                base: PathBuf::from(parsed.required(Flag("--base"))?),
                head: PathBuf::from(parsed.required(Flag("--head"))?),
            })
        }
        "contract" => {
            let parsed =
                parse_action("contract", "check", args, &[Flag("--base"), Flag("--head")])?;
            Ok(Task::Contract {
                base: parsed
                    .option(Flag("--base"))
                    .unwrap_or("origin/main")
                    .to_string(),
                head: parsed.option(Flag("--head")).unwrap_or("HEAD").to_string(),
            })
        }
        "ci" => {
            let parsed = parse_action("ci", "diagnose", args, &[Flag("--log")])?;
            Ok(Task::Diagnose(PathBuf::from(
                parsed.required(Flag("--log"))?,
            )))
        }
        other => usage(format!("unknown evidence command {other:?}")),
    }
}

pub fn run(name: &str, args: &[String]) -> ExitCode {
    let task = match parse(name, args) {
        Ok(task) => task,
        Err(Usage(message)) => {
            eprintln!("agent evidence: {message}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match task.execute() {
        Ok((report, code)) => emit(report, code),
        Err(error) => {
            let evidence = Json::object().field("reason", error.reason());
            let limitations =
                &["Evidence unavailable or invalid; inspect the inputs and local checkout."];
            emit(
                envelope(task.kind(), "incomplete", evidence, limitations),
                3,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cases(xml: &str) -> BTreeMap<Identity, &'static str> {
        junit(xml.as_bytes()).unwrap_or_else(|e| panic!("{xml}: {}", String::from(e)))
    }

    fn rejected(raw: &[u8]) {
        assert!(
            junit(raw).is_err(),
            "should be rejected: {:?}",
            String::from_utf8_lossy(raw)
        );
    }

    fn strings(values: &[&str]) -> BTreeMap<String, String> {
        values
            .iter()
            .map(|v| {
                v.split_once('=')
                    .map_or((v.to_string(), String::new()), |(k, x)| {
                        (k.to_string(), x.to_string())
                    })
            })
            .collect()
    }

    #[test]
    fn junit_transitions_and_missing_tests() {
        let a = cases(
            r#"<testsuite name="binary"><testcase name="a"/><testcase name="b"/></testsuite>"#,
        );
        let b = cases(
            r#"<testsuite name="binary"><testcase name="a"><flakyFailure/></testcase></testsuite>"#,
        );
        let result = transitions(&a, &b);
        assert_eq!(result.get("same_test_set"), Some(&Json::Bool(false)));
        let counts = result.get("change_counts").unwrap();
        assert_eq!(
            counts.get("regression_candidate").and_then(Json::as_i64),
            Some(1)
        );
        assert_eq!(counts.get("missing").and_then(Json::as_i64), Some(1));
        assert_eq!(counts.as_object().unwrap().len(), 2);
    }

    #[test]
    fn invalid_junit_is_rejected() {
        rejected(b"<wrong/>");
        rejected(br#"<testsuite name="x"><testcase name="a"/><testcase name="a"/></testsuite>"#);
        rejected(br#"<!DOCTYPE testsuite [<!ENTITY a "x">]><testsuite/>"#);
        rejected(br#"<!doctype x><testsuite name="s"><testcase name="t"/></testsuite>"#);
        rejected(br#"<testsuite name="s"><testcase name="t"/><!-- <!ENTITY --></testsuite>"#);
        rejected(b"<testsuite name=\"s\"><testcase name=\"t\"/></testsuite>\0");
        rejected(b"<testsuite name=\"s\"><testcase name=\"\xff\"/></testsuite>");
        rejected(b"<testsuite name=\"s\"><testcase name=\"t\"/></testsuite");
        rejected(br#"<testsuites/>"#);
        rejected(br#"<testsuite name="s"/>"#);
        rejected(br#"<testsuite><testcase name="t"/></testsuite>"#);
        rejected(br#"<testsuite name=""><testcase name="t"/></testsuite>"#);
        rejected(br#"<testsuite name="s"><testcase/></testsuite>"#);
        rejected(br#"<testsuite name="s"><testcase name=""/></testsuite>"#);
        rejected(b"");
    }

    #[test]
    fn identity_is_suite_class_and_name() {
        let both = cases(
            r#"<testsuites><testsuite name="s"><testcase name="t" classname="a"/><testcase name="t" classname="b"/></testsuite><testsuite name="u"><testcase name="t" classname="a"/></testsuite></testsuites>"#,
        );
        assert_eq!(both.len(), 3);
        assert!(both.contains_key(&("s".into(), "b".into(), "t".into())));
        // A missing class is the empty class; the same name in two suites is two tests.
        assert!(
            cases(r#"<testsuite name="s"><testcase name="t"/></testsuite>"#).contains_key(&(
                "s".into(),
                String::new(),
                "t".into()
            ))
        );
        // Cases belong to the suite that directly holds them, nested suites included.
        let nested = cases(
            r#"<testsuites><testsuite name="o"><testsuite name="i"><testcase name="t"/></testsuite><testcase name="u"/></testsuite></testsuites>"#,
        );
        assert!(nested.contains_key(&("i".into(), String::new(), "t".into())));
        assert!(nested.contains_key(&("o".into(), String::new(), "u".into())));
    }

    #[test]
    fn a_retry_or_an_unknown_marker_is_never_a_clean_pass() {
        let status = |inner: &str| {
            let xml =
                format!(r#"<testsuite name="s"><testcase name="t">{inner}</testcase></testsuite>"#);
            *cases(&xml).values().next().unwrap()
        };
        assert_eq!(status(""), "passed");
        assert_eq!(
            status("<system-out>x</system-out><system-err/><properties/>"),
            "passed"
        );
        assert_eq!(status("<failure/>"), "failed");
        assert_eq!(status("<error/>"), "failed");
        assert_eq!(status("<rerunFailure/>"), "failed");
        assert_eq!(status("<rerunError/>"), "failed");
        assert_eq!(status("<skipped/>"), "skipped");
        assert_eq!(status("<flakyFailure/>"), "flaky");
        assert_eq!(status("<flakyError/>"), "flaky");
        assert_eq!(status("<failure/><skipped/>"), "failed");
        assert_eq!(status("<skipped/><flakyFailure/>"), "skipped");
        assert_eq!(status("<failure/><surprise/>"), "unknown");
        assert_eq!(status("<Failure/>"), "unknown");
    }

    #[test]
    fn transitions_are_classified_by_direction() {
        assert_eq!(category(None, Some("passed")), "added");
        assert_eq!(category(Some("passed"), None), "missing");
        assert_eq!(
            category(Some("passed"), Some("failed")),
            "regression_candidate"
        );
        assert_eq!(
            category(Some("passed"), Some("flaky")),
            "regression_candidate"
        );
        assert_eq!(
            category(Some("failed"), Some("passed")),
            "improvement_candidate"
        );
        assert_eq!(
            category(Some("flaky"), Some("passed")),
            "improvement_candidate"
        );
        assert_eq!(category(Some("skipped"), Some("passed")), "changed");
        assert_eq!(category(Some("passed"), Some("skipped")), "changed");
        assert_eq!(category(Some("passed"), Some("unknown")), "changed");
    }

    fn regression(base: &str, head: &str) -> (String, u8, Json) {
        let dir = TempDir::new().unwrap();
        let (a, b) = (dir.path().join("a.xml"), dir.path().join("b.xml"));
        std::fs::write(&a, base).unwrap();
        std::fs::write(&b, head).unwrap();
        let (report, code) = regress(&a, &b).unwrap();
        let status = report
            .get("status")
            .and_then(Json::as_str)
            .unwrap()
            .to_string();
        (status, code, report)
    }

    #[test]
    fn regress_reports_status_and_exit_code() {
        let pass = r#"<testsuite name="s"><testcase name="t"/><testcase name="u"/></testsuite>"#;
        let fail = r#"<testsuite name="s"><testcase name="t"><failure/></testcase><testcase name="u"/></testsuite>"#;
        let timed = r#"<testsuite name="s"><testcase name="t" time="1"/><testcase name="u" time="2"/></testsuite>"#;
        let (status, code, report) = regression(pass, pass);
        assert_eq!((status.as_str(), code), ("identical_input", 0));
        assert_eq!(
            report.get("kind").and_then(Json::as_str),
            Some("junit_regression")
        );
        // Byte-different input with the same outcomes shows no transition.
        assert_eq!(regression(pass, timed).0, "no_observed_transition");
        assert_eq!(regression(pass, timed).1, 0);
        let (status, code, report) = regression(pass, fail);
        assert_eq!((status.as_str(), code), ("review_required", 1));
        let evidence = report.get("evidence").unwrap();
        assert_eq!(
            evidence.get("comparability").and_then(Json::as_str),
            Some("unverified")
        );
        assert_eq!(
            evidence
                .get("changes")
                .and_then(Json::as_array)
                .unwrap()
                .len(),
            1
        );
        // An unknown outcome at the head needs review even without a transition.
        let strange = r#"<testsuite name="s"><testcase name="t"><weird/></testcase><testcase name="u"/></testsuite>"#;
        assert_eq!(
            regression(strange, strange.replace("<weird/>", "<weird/> ").as_str()).0,
            "review_required"
        );
    }

    #[test]
    fn regress_lists_at_most_the_row_limit_and_says_so() {
        let many = |failing: bool| {
            let cases: String = (0..250)
                .map(|i| {
                    if failing {
                        format!("<testcase name=\"t{i}\"><failure/></testcase>")
                    } else {
                        format!("<testcase name=\"t{i}\"/>")
                    }
                })
                .collect();
            format!("<testsuite name=\"s\">{cases}</testsuite>")
        };
        let (_, _, report) = regression(&many(false), &many(true));
        let evidence = report.get("evidence").unwrap();
        assert_eq!(
            evidence
                .get("changes")
                .and_then(Json::as_array)
                .unwrap()
                .len(),
            MAX_ROWS
        );
        assert_eq!(evidence.get("truncated"), Some(&Json::Bool(true)));
        assert_eq!(
            evidence
                .get("change_counts")
                .and_then(|c| c.get("regression_candidate"))
                .and_then(Json::as_i64),
            Some(250)
        );
    }

    #[test]
    fn diagnostics_report_lines_and_categories_never_text() {
        let report =
            classify(b"error[E0123]: private message\nconnection reset\nordinary output\n");
        let counts = report.get("counts").unwrap();
        assert_eq!(counts.get("compile").and_then(Json::as_i64), Some(1));
        assert_eq!(counts.get("infrastructure").and_then(Json::as_i64), Some(1));
        assert_eq!(counts.as_object().unwrap().len(), 2);
        assert!(!report.render().contains("private message"));
        assert_eq!(report.get("line_count").and_then(Json::as_i64), Some(3));
        let first = &report.get("matches").and_then(Json::as_array).unwrap()[0];
        assert_eq!(first.get("line").and_then(Json::as_i64), Some(1));
    }

    #[test]
    fn each_diagnostic_pattern_matches_what_it_names() {
        let hit = |line: &str| categories(line);
        assert_eq!(hit("Diff in /src/lib.rs:1:"), ["format"]);
        assert_eq!(hit("the rustfmt run failed"), ["format"]);
        assert!(
            hit("a Diff in x").is_empty(),
            "the marker must start the line"
        );
        assert_eq!(hit("warning: clippy::needless_return"), ["lint"]);
        assert!(hit("clippy::").is_empty());
        assert_eq!(
            hit("error: could not compile `x` (clippy)"),
            ["lint", "compile"]
        );
        assert_eq!(hit("error[E0432]: unresolved import"), ["compile"]);
        assert!(
            hit("error[E432]").is_empty()
                && hit("error[E04321]").is_empty()
                && hit("xerror[E0432]").is_empty()
        );
        assert_eq!(hit("could not compile `x`"), ["compile"]);
        assert!(hit("could not compiled").is_empty() && hit("xcould not compile").is_empty());
        assert_eq!(hit("test result: FAILED. 1 failed"), ["test"]);
        assert_eq!(hit("   FAIL [   0.1s] crate test"), ["test"]);
        assert_eq!(hit("3 tests failed"), ["test"]);
        assert!(hit("x FAIL [ 0.1s]").is_empty());
        assert_eq!(hit("job timed out"), ["timeout"]);
        assert_eq!(hit("Timeout Exceeded."), ["timeout"]);
        assert!(hit("timeouts exceeded").is_empty() && hit("untimed out").is_empty());
        assert_eq!(hit("No space left on device"), ["infrastructure"]);
        assert_eq!(hit("Could not resolve host: x"), ["infrastructure"]);
        assert_eq!(hit("the runner has lost communication"), ["infrastructure"]);
        assert!(hit("fine").is_empty() && hit("").is_empty());
        assert_eq!(
            hit("ERROR[E0001] CONNECTION RESET"),
            ["compile", "infrastructure"]
        );
    }

    #[test]
    fn diagnostic_line_numbers_follow_text_line_boundaries() {
        // Python's `str.splitlines` also breaks at VT, FF, FS, GS, RS, NEL, LS and PS.
        let log = "ok\u{2028}timed out\u{0b}ok\u{c}ok\u{85}timed out\r\nok\rtimed out";
        let report = classify(log.as_bytes());
        let lines: Vec<i64> = report
            .get("matches")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .map(|m| m.get("line").and_then(Json::as_i64).unwrap())
            .collect();
        assert_eq!(lines, [2, 5, 7]);
        // The reported count is the byte-level count, as before.
        assert_eq!(report.get("line_count").and_then(Json::as_i64), Some(3));
        assert_eq!(text_lines("a\r\nb\n\nc"), ["a", "b", "", "c"]);
        assert_eq!(text_lines("a\n"), ["a"]);
        assert!(text_lines("").is_empty());
    }

    #[test]
    fn long_logs_are_summarized_not_dumped() {
        let log = "timed out\n".repeat(MAX_ROWS + 50);
        let report = classify(log.as_bytes());
        assert_eq!(
            report
                .get("matches")
                .and_then(Json::as_array)
                .unwrap()
                .len(),
            MAX_ROWS
        );
        assert_eq!(report.get("truncated"), Some(&Json::Bool(true)));
        assert_eq!(
            report
                .get("counts")
                .and_then(|c| c.get("timeout"))
                .and_then(Json::as_i64),
            Some(250)
        );
    }

    #[test]
    fn diagnose_rejects_empty_and_unreadable_logs() {
        let dir = TempDir::new().unwrap();
        let log = dir.path().join("log");
        std::fs::write(&log, " \n\t\r\n\u{b}").unwrap();
        assert!(diagnose(&log).is_err());
        assert!(diagnose(&dir.path().join("missing")).is_err());
        std::fs::write(&log, "all quiet\n").unwrap();
        let (report, code) = diagnose(&log).unwrap();
        assert_eq!(
            (report.get("status").and_then(Json::as_str), code),
            (Some("unknown"), 0)
        );
        std::fs::write(&log, "connection reset\n").unwrap();
        assert_eq!(
            diagnose(&log)
                .unwrap()
                .0
                .get("status")
                .and_then(Json::as_str),
            Some("review_required")
        );
    }

    #[test]
    fn schema_keywords_are_not_a_compatibility_verdict() {
        let parse = |text: &str| json_unique(text.as_bytes()).unwrap();
        let changed = |a: &str, b: &str| changed_keywords(&parse(a), &parse(b));
        assert_eq!(
            changed(r#"{"required":["x"]}"#, r#"{"required":["x","y"]}"#),
            ["required"]
        );
        assert_eq!(changed(r#"{"const":true}"#, r#"{"const":1}"#), ["const"]);
        assert_eq!(
            changed(r#"{"a":1,"b":2}"#, r#"{"b":3,"c":1}"#),
            ["a", "b", "c"]
        );
        assert!(changed(r#"{"a":{"x":1,"y":2}}"#, r#"{"a":{"y":2,"x":1}}"#).is_empty());
        // `json.dumps` tells these apart, so a compatibility reviewer sees them.
        for (before, after) in [("-0.0", "0.0"), ("1", "1.0")] {
            let (a, b) = (
                format!(r#"{{"default":{before}}}"#),
                format!(r#"{{"default":{after}}}"#),
            );
            assert_eq!(changed(&a, &b), ["default"], "{before} -> {after}");
            assert_ne!(serialized(&parse(&a)), serialized(&parse(&b)));
        }
    }

    /// The core test jobs run the Linux debugger tests when they build both
    /// debugger crates, so CI switches that job off; the report agrees.
    #[test]
    fn a_job_ci_switches_off_is_not_reported_as_selected() {
        let fields = classify_changes(&["crates/fission-dynamic/src/lib.rs".to_string()])
            .unwrap_or_else(|e| panic!("{}", String::from(e)));
        let get = |key: &str| &fields.iter().find(|(k, _)| k == key).unwrap().1;
        assert_eq!(
            get("jobs").get("run_debugger_tests"),
            Some(&Json::Bool(false))
        );
        assert!(get("suites").get("run_debugger_tests_skipped").is_none());
    }

    #[test]
    fn the_change_plan_must_name_a_lane_and_hold_only_switches() {
        let (fields, tests) =
            read_plan(strings(&["lane=rust", "run_tests=true", "run_docs=false"])).unwrap();
        assert!(tests);
        assert_eq!(fields[0], ("lane".to_string(), Json::Str("rust".into())));
        let jobs = &fields[1].1;
        assert_eq!(jobs.get("run_tests"), Some(&Json::Bool(true)));
        assert_eq!(jobs.get("run_docs"), Some(&Json::Bool(false)));
        assert!(
            !read_plan(strings(&["lane=docs", "run_tests=false"]))
                .unwrap()
                .1
        );
        for bad in [
            &["run_tests=true"][..],
            &["lane=x"],
            &["lane=x", "run_tests=yes"],
            &["lane=x", "run_tests=true", "extra=1"],
        ] {
            assert!(read_plan(strings(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_selection_lists_sorted_packages_partitions_and_suites() {
        let fields = read_selection(strings(&[
            "crates=zeta,,alpha",
            "test_partitions=3",
            "run_cli_smoke=false",
        ]))
        .unwrap();
        let get = |key: &str| &fields.iter().find(|(k, _)| k == key).unwrap().1;
        assert_eq!(get("packages"), &Json::from(vec!["alpha", "zeta"]));
        assert_eq!(get("test_partitions"), &Json::Int(3));
        assert_eq!(get("suites").get("run_cli_smoke"), Some(&Json::Bool(false)));
        assert_eq!(get("suites").as_object().unwrap().len(), 1);
        let empty = read_selection(strings(&["crates=", "test_partitions=0"])).unwrap();
        assert_eq!(empty[0].1, Json::Array(vec![]));
        for bad in [
            &["test_partitions=1"][..],
            &["crates=x"],
            &["crates=x", "test_partitions=many"],
            &["crates=x", "test_partitions=1", "flag=maybe"],
        ] {
            assert!(read_selection(strings(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn selector_output_has_unique_key_value_lines() {
        assert_eq!(
            fields("a=1\nb=\nc=x=y\n")
                .unwrap()
                .get("c")
                .map(String::as_str),
            Some("x=y")
        );
        assert!(fields("a=1\na=2\n").is_err());
        assert!(fields("a=1\nnoequals\n").is_err());
        assert!(fields("a=1\n\n").is_err(), "a blank line is not a field");
        assert!(fields("").unwrap().is_empty());
    }

    #[test]
    fn impact_without_changes_keeps_the_empty_defaults() {
        let refs = ["a".to_string(), "b".to_string(), "m".to_string()];
        let data = impact_data(refs.clone(), &[], Vec::new());
        let report = impact_report(data, true);
        assert_eq!(
            report.get("status").and_then(Json::as_str),
            Some("no_changes")
        );
        let evidence = report.get("evidence").unwrap();
        assert_eq!(evidence.get("lane"), Some(&Json::Null));
        assert_eq!(
            evidence.get("changed_path_count").and_then(Json::as_i64),
            Some(0)
        );
        assert_eq!(evidence.get("packages"), Some(&Json::Array(vec![])));
        assert_eq!(evidence.get("merge_base").and_then(Json::as_str), Some("m"));
    }

    #[test]
    fn impact_uses_the_selectors_and_caps_the_path_list() {
        let paths: Vec<String> = (0..250).map(|i| format!("p{i:03}")).collect();
        let (mut classified, _) = read_plan(strings(&["lane=rust", "run_tests=true"])).unwrap();
        classified.extend(
            read_selection(strings(&[
                "crates=xtask",
                "test_partitions=1",
                "run_cli_smoke=false",
            ]))
            .unwrap(),
        );
        let data = impact_data(["a".into(), "b".into(), "m".into()], &paths, classified);
        assert_eq!(data.get("lane").and_then(Json::as_str), Some("rust"));
        assert_eq!(data.get("packages"), Some(&Json::from(vec!["xtask"])));
        assert_eq!(
            data.get("changed_paths")
                .and_then(Json::as_array)
                .unwrap()
                .len(),
            MAX_ROWS
        );
        assert_eq!(
            data.get("changed_path_count").and_then(Json::as_i64),
            Some(250)
        );
        assert_eq!(data.get("truncated"), Some(&Json::Bool(true)));
        assert_eq!(
            data.as_object()
                .unwrap()
                .iter()
                .filter(|(k, _)| k == "lane")
                .count(),
            1
        );
        let report = impact_report(data, false);
        assert_eq!(
            report.get("status").and_then(Json::as_str),
            Some("complete")
        );
    }

    fn task(name: &str, args: &[&str]) -> Result<Task, Usage> {
        parse(
            name,
            &args.iter().map(ToString::to_string).collect::<Vec<_>>(),
        )
    }

    #[test]
    fn command_lines_parse_to_tasks_or_usage_errors() {
        assert!(matches!(task("impact", &[]), Ok(Task::Impact(base)) if base == "origin/main"));
        assert!(
            matches!(task("impact", &["--base", "dev", "--json"]), Ok(Task::Impact(base)) if base == "dev")
        );
        assert!(matches!(
            task("regress", &["--base", "a", "--head", "b"]),
            Ok(Task::Regress { .. })
        ));
        assert!(
            matches!(task("contract", &["check"]), Ok(Task::Contract { base, head }) if base == "origin/main" && head == "HEAD")
        );
        assert!(
            matches!(task("contract", &["check", "--head=x"]), Ok(Task::Contract { head, .. }) if head == "x")
        );
        assert!(matches!(
            task("ci", &["diagnose", "--log", "f"]),
            Ok(Task::Diagnose(_))
        ));
        for (name, args) in [
            ("impact", &["extra"][..]),
            ("impact", &["--bogus"]),
            ("impact", &["--base"]),
            ("regress", &["--base", "a"]),
            ("regress", &["--head", "b"]),
            ("regress", &["--base", "a", "--head", "b", "c"]),
            ("contract", &[]),
            ("contract", &["diff"]),
            ("contract", &["check", "x"]),
            ("ci", &["diagnose"]),
            ("ci", &["check"]),
            ("ci", &["diagnose", "--log", "f", "more"]),
            ("nope", &[]),
        ] {
            assert!(task(name, args).is_err(), "{name} {args:?}");
        }
    }

    #[test]
    fn the_error_kind_names_the_failed_command() {
        assert_eq!(task("impact", &[]).unwrap().kind(), "impact");
        assert_eq!(
            task("regress", &["--base", "a", "--head", "b"])
                .unwrap()
                .kind(),
            "junit_regression"
        );
        assert_eq!(
            task("contract", &["check"]).unwrap().kind(),
            "contract_inventory"
        );
        assert_eq!(
            task("ci", &["diagnose", "--log", "f"]).unwrap().kind(),
            "ci_diagnostics"
        );
    }
}
