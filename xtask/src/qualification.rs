//! Bounded, offline qualification and developer evidence inspection:
//! `arch matrix`, `workspace status`, `cache stats`, `corpus check`,
//! `qualify`, `dashboard summary` and `repro plan`.
//!
//! Every report is an envelope (see `evidence`). Evidence that cannot be read
//! or validated is reported as `incomplete` with exit 3, never as a pass.

use crate::args::{Args, Flag, Usage, split_args, usage};
use crate::evidence::{
    MAX_ROWS, checkout_is_dirty, digest, emit, envelope, git, is_blank_bytes, is_py_space, is_sha,
    json_unique, read_regular, resolve, revision, root, split_lines, tally,
};
use crate::json::Json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const PRE_TAG: [&str; 5] = [
    "fast_gate_main",
    "heavy",
    "release_pr_identity",
    "release_only_diff",
    "release_notes_review",
];
const PUBLISH_ONLY: [&str; 4] = [
    "release_e2e",
    "five_platform_packages",
    "artifact_provenance",
    "draft_attachment_verification",
];
const KINDS: [&str; 11] = [
    "impact",
    "junit_regression",
    "contract_inventory",
    "ci_diagnostics",
    "architecture_matrix",
    "workspace_status",
    "cache_inventory",
    "corpus_inventory",
    "release_qualification",
    "dashboard",
    "reproduction_plan",
];
const MAX_REPORTS: usize = 32;

const USAGE: &str = "usage: cargo xtask arch matrix [--report FILE]
       cargo xtask workspace status
       cargo xtask cache stats [--limit 1..10000]
       cargo xtask corpus check
       cargo xtask qualify --evidence FILE [--commit REF] [--stage pre-tag|publish]
       cargo xtask dashboard summary REPORT...
       cargo xtask repro plan --record DIR";

/// A finished report and its exit code.
type Outcome = (Json, u8);

fn object(row: &Json) -> Result<&[(String, Json)], String> {
    row.as_object()
        .ok_or_else(|| "expected a JSON object".to_string())
}

fn text<'a>(row: &'a Json, key: &str) -> Result<&'a str, String> {
    row.get(key)
        .and_then(Json::as_str)
        .ok_or_else(|| format!("{key} is missing or not text"))
}

fn is_one(value: Option<&Json>) -> bool {
    matches!(value, Some(Json::Int(1)))
}

fn add(counts: &mut BTreeMap<String, u64>, key: &str, amount: u64) {
    *counts.entry(key.to_string()).or_default() += amount;
}

fn counts_json(counts: &BTreeMap<String, u64>) -> Json {
    Json::Object(
        counts
            .iter()
            .map(|(key, value)| (key.clone(), Json::Int(*value as i64)))
            .collect(),
    )
}

// --- architecture matrix ----------------------------------------------------

type Identity = (String, String, i64);

fn identity(row: &Json) -> Result<Identity, String> {
    let arch = text(row, "arch")?;
    let format = text(row, "format")?;
    let bits = row.get("bits").and_then(Json::as_i64);
    match bits {
        Some(bits) if is_token(arch) && is_token(format) && (1..=256).contains(&bits) => {
            Ok((arch.to_string(), format.to_string(), bits))
        }
        _ => Err("invalid architecture identity".into()),
    }
}

/// `[0-9]+/[0-9]+`
fn ratio(text: &str) -> Result<(u64, u64), String> {
    let invalid = || "invalid decompilation count".to_string();
    let (ok, attempted) = text.split_once('/').ok_or_else(invalid)?;
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    if !digits(ok) || !digits(attempted) {
        return Err(invalid());
    }
    let parse = |part: &str| part.parse::<u64>().map_err(|_| invalid());
    Ok((parse(ok)?, parse(attempted)?))
}

fn observe_decompilation(
    counts: &mut BTreeMap<String, u64>,
    value: Option<&Json>,
) -> Result<(), String> {
    let text = match value {
        None | Some(Json::Null) => return Ok(add(counts, "decomp_unknown", 1)),
        Some(Json::Str(text)) => text,
        Some(_) => return Err("invalid decompilation count".into()),
    };
    let (ok, attempted) = ratio(text)?;
    if ok > attempted {
        return Err("inconsistent decompilation count".into());
    }
    add(counts, "decomp_code_rows", ok);
    add(counts, "decomp_reported_rows", attempted);
    add(counts, "decomp_empty_reports", u64::from(attempted == 0));
    Ok(())
}

fn observe(counts: &mut BTreeMap<String, u64>, row: &Json) -> Result<(), String> {
    add(counts, "loader_observed", 1);
    for (field, label) in [("disasm", "disassembly"), ("strings", "strings")] {
        let suffix = match row.get(field) {
            Some(Json::Bool(true)) => "_observed",
            Some(Json::Bool(false)) => "_not_observed",
            _ => "_unknown",
        };
        add(counts, &format!("{label}{suffix}"), 1);
    }
    observe_decompilation(counts, row.get("decomp_all"))
}

/// Existing `support_matrix_probe.py` JSON Lines; nothing is probed.
fn architecture(raw: &[u8]) -> Result<Json, String> {
    let mut groups: BTreeMap<Identity, BTreeMap<String, u64>> = BTreeMap::new();
    let (mut total, mut unknown) = (0u64, 0u64);
    for line in split_lines(raw).into_iter().filter(|l| !is_blank_bytes(l)) {
        let row = json_unique(line)?;
        object(&row).map_err(|_| "invalid probe row".to_string())?;
        total += 1;
        if row.get("info").and_then(Json::as_str) == Some("FAIL") {
            unknown += 1;
            continue;
        }
        observe(groups.entry(identity(&row)?).or_default(), &row)?;
    }
    if total == 0 {
        return Err("empty architecture report".into());
    }
    let rows: Vec<Json> = groups
        .iter()
        .take(MAX_ROWS)
        .map(|((arch, format, bits), counts)| {
            Json::object()
                .field("arch", arch.as_str())
                .field("format", format.as_str())
                .field("bits", Json::Int(*bits))
                .field("counts", counts_json(counts))
        })
        .collect();
    Ok(Json::object()
        .field("input_sha256", digest(raw))
        .field("input_rows", total)
        .field("unknown_architecture_rows", unknown)
        .field("groups", rows)
        .field("group_count", groups.len())
        .field("truncated", groups.len() > MAX_ROWS)
        .field(
            "unmeasured_stages",
            vec![
                "lifter",
                "emulator",
                "symbolic_execution",
                "semantic_equivalence",
            ],
        ))
}

fn arch_matrix(report: Option<&Path>) -> Result<Outcome, String> {
    let Some(report) = report else {
        let evidence = Json::object().field("reason", "no_report");
        let limitations = &["No measured support report supplied."];
        return Ok((
            envelope("architecture_matrix", "incomplete", evidence, limitations),
            3,
        ));
    };
    let evidence = architecture(&read_regular(report)?)?;
    let groups = evidence
        .get("group_count")
        .and_then(Json::as_i64)
        .unwrap_or(0);
    let unknown = evidence
        .get("unknown_architecture_rows")
        .and_then(Json::as_i64)
        .unwrap_or(0);
    let status = match (groups, unknown) {
        (0, _) => "incomplete",
        (_, 0) => "observed",
        _ => "partial",
    };
    let limitations = &[
        "Existing probe outputs only; producer revision and correctness are unverified.",
        "Disassembly/code presence is not full architecture support.",
    ];
    let code = if status == "incomplete" { 3 } else { 0 };
    Ok((
        envelope("architecture_matrix", status, evidence, limitations),
        code,
    ))
}

// --- workspace status -------------------------------------------------------

/// Rows of `git worktree list --porcelain -z`.
fn worktrees(raw: &[u8], current: &Path) -> Result<Vec<Json>, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "worktree list is not UTF-8".to_string())?;
    let mut rows = Vec::new();
    let mut record: BTreeMap<&str, &str> = BTreeMap::new();
    for field in text.split('\0') {
        if field.is_empty() {
            if !record.is_empty() {
                rows.push(worktree_row(&record, current)?);
                record.clear();
            }
            continue;
        }
        let (key, value) = field.split_once(' ').unwrap_or((field, ""));
        if record.insert(key, value).is_some() {
            return Err("duplicate worktree field".into());
        }
    }
    if record.is_empty() {
        Ok(rows)
    } else {
        Err("unterminated worktree record".into())
    }
}

fn worktree_row(record: &BTreeMap<&str, &str>, current: &Path) -> Result<Json, String> {
    let path = record.get("worktree").ok_or("missing worktree identity")?;
    let has = |key: &str| record.contains_key(key);
    let optional = |key: &str| record.get(key).map(|v| v.to_string());
    Ok(Json::object()
        .field("current", resolve(Path::new(path)) == current)
        .field("head", optional("HEAD"))
        .field("branch", optional("branch"))
        .field("detached", has("detached"))
        .field("bare", has("bare"))
        .field("locked", has("locked"))
        .field("prunable", has("prunable")))
}

fn workspace_status() -> Result<Outcome, String> {
    let root = root()?;
    let rows = worktrees(
        &git(&["worktree", "list", "--porcelain", "-z"])?,
        &resolve(&root),
    )?;
    let evidence = Json::object()
        .field("commit", revision("HEAD")?)
        .field("dirty", checkout_is_dirty()?)
        .field("worktree_count", rows.len())
        .field("truncated", rows.len() > MAX_ROWS)
        .field(
            "worktrees",
            rows.into_iter().take(MAX_ROWS).collect::<Vec<_>>(),
        );
    let limitations =
        &["Only current checkout dirty state checked; no paths, cleanup or other checkout scans."];
    Ok((
        envelope("workspace_status", "observed", evidence, limitations),
        0,
    ))
}

// --- cache inventory --------------------------------------------------------

#[derive(Default)]
struct CacheCounts {
    exists: bool,
    entries_seen: u64,
    regular_files: u64,
    logical_bytes: u64,
    skipped_links: u64,
    errors: u64,
    truncated: bool,
}

impl CacheCounts {
    fn json(&self) -> Json {
        Json::object()
            .field("exists", self.exists)
            .field("entries_seen", self.entries_seen)
            .field("regular_files", self.regular_files)
            .field("logical_bytes", self.logical_bytes)
            .field("skipped_links", self.skipped_links)
            .field("errors", self.errors)
            .field("truncated", self.truncated)
    }

    fn partial(&self) -> bool {
        self.truncated || self.errors > 0
    }

    /// Counts one directory entry; returns a subdirectory to visit later.
    fn count(&mut self, path: &Path) -> Option<PathBuf> {
        self.entries_seen += 1;
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            self.errors += 1;
            return None;
        };
        if meta.file_type().is_symlink() {
            self.skipped_links += 1;
        } else if meta.is_dir() {
            return Some(path.to_path_buf());
        } else if meta.is_file() {
            self.regular_files += 1;
            self.logical_bytes += meta.len();
        }
        None
    }
}

/// Logical bytes of regular entries only; bounded traversal that never
/// follows a link.
fn cache_inventory(root: &Path, limit: u64) -> Result<CacheCounts, String> {
    let meta = std::fs::symlink_metadata(root);
    if meta.as_ref().is_ok_and(|m| m.file_type().is_symlink()) {
        return Err("target directory must not be a symlink".into());
    }
    let mut result = CacheCounts::default();
    match meta {
        Err(_) => return Ok(result),
        Ok(m) if !m.is_dir() => return Err("target path is not a directory".into()),
        Ok(_) => result.exists = true,
    }
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        if !scan_directory(&directory, limit, &mut result, &mut pending) {
            break;
        }
    }
    Ok(result)
}

/// Visits one directory; false once the entry limit is reached.
fn scan_directory(
    directory: &Path,
    limit: u64,
    result: &mut CacheCounts,
    pending: &mut Vec<PathBuf>,
) -> bool {
    let Ok(entries) = std::fs::read_dir(directory) else {
        result.errors += 1;
        return true;
    };
    for entry in entries {
        if result.entries_seen >= limit {
            result.truncated = true;
            return false;
        }
        let Ok(entry) = entry else {
            result.errors += 1;
            return true;
        };
        pending.extend(result.count(&entry.path()));
    }
    true
}

fn cache_stats(limit: u64) -> Result<Outcome, String> {
    let data = cache_inventory(&root()?.join("target"), limit)?;
    let status = if data.partial() {
        "partial"
    } else {
        "observed"
    };
    let limitations = &[
        "Current checkout target only; logical bytes, not unique disk blocks or hit rate.",
        "Concurrent changes may affect counts; no cleanup.",
    ];
    Ok((
        envelope("cache_inventory", status, data.json(), limitations),
        0,
    ))
}

// --- corpus inventory -------------------------------------------------------

/// WBCQ source inventory: the manifest's declared sources, compared with HEAD.
fn corpus_inventory(
    manifest: &[u8],
    mut committed: impl FnMut(&str) -> Result<Json, String>,
) -> Result<Json, String> {
    let data = json_unique(manifest)?;
    let rows = data
        .get("functions")
        .and_then(Json::as_array)
        .ok_or("invalid WBCQ inventory")?;
    let mut names = BTreeSet::new();
    let mut files = BTreeSet::new();
    let mut expectations = Vec::new();
    for row in rows {
        let (name, source, expected) = corpus_entry(row)?;
        if !names.insert(name.to_string()) {
            return Err("invalid or duplicate corpus entry".into());
        }
        files.insert(source.to_string());
        expectations.push(expected.to_string());
    }
    if names.is_empty() {
        return Err("empty corpus".into());
    }
    let sources = files
        .iter()
        .map(|f| committed(f))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json::object()
        .field("manifest_sha256", digest(manifest))
        .field("entries", names.len())
        .field("expectations", tally(expectations))
        .field("sources", sources))
}

fn corpus_entry(row: &Json) -> Result<(&str, &str, &str), String> {
    let invalid = || "invalid or duplicate corpus entry".to_string();
    let name = text(row, "name").map_err(|_| invalid())?;
    let source = text(row, "source").map_err(|_| invalid())?;
    let expected = text(row, "expect").map_err(|_| invalid())?;
    let valid = [name, source, expected].into_iter().all(is_token) && source.ends_with(".c");
    if valid {
        Ok((name, source, expected))
    } else {
        Err(invalid())
    }
}

fn corpus_check() -> Result<Outcome, String> {
    let checkout = root()?;
    let directory = checkout.join("scripts/quality/wbcq/corpus");
    let manifest = read_regular(&directory.join("manifest.json"))?;
    let head = revision("HEAD")?;
    let prefix = "scripts/quality/wbcq/corpus";
    let source = |name: &str| -> Result<Json, String> {
        let raw = read_regular(&directory.join(name))?;
        let committed = git(&["show", &format!("{head}:{prefix}/{name}")])?;
        Ok(Json::object()
            .field("name", name)
            .field("sha256", digest(&raw))
            .field("matches_head", raw == committed))
    };
    let mut data = corpus_inventory(&manifest, source)?;
    let committed = git(&["show", &format!("{head}:{prefix}/manifest.json")])?;
    let manifest_matches = manifest == committed;
    let all_sources_match = data
        .get("sources")
        .and_then(Json::as_array)
        .is_some_and(|rows| {
            rows.iter()
                .all(|r| matches!(r.get("matches_head"), Some(Json::Bool(true))))
        });
    data = data
        .field("commit", head)
        .field("manifest_matches_head", manifest_matches);
    let clean = manifest_matches && all_sources_match;
    let status = if clean {
        "matches_head"
    } else {
        "review_required"
    };
    let limitations = &[
        "WBCQ declared C sources only; manifest and bytes compared to HEAD.",
        "Does not validate semantics, compile, replay, or attest corpus origin.",
    ];
    Ok((
        envelope("corpus_inventory", status, data, limitations),
        u8::from(!clean),
    ))
}

// --- release qualification --------------------------------------------------

/// `[A-Za-z0-9_.-]{1,100}`
fn is_token(text: &str) -> bool {
    (1..=100).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn gate_status(item: Option<&Json>, commit: &str) -> &'static str {
    let Some(item) = item.filter(|item| !matches!(item, Json::Null)) else {
        return "missing";
    };
    let reference_ok = item
        .get("reference")
        .and_then(Json::as_str)
        .is_some_and(|reference| !reference.chars().all(is_py_space));
    let status = item.get("status").and_then(Json::as_str);
    let known = ["passed", "failed", "pending", "skipped"];
    let valid = item.as_object().is_some()
        && item.get("commit").and_then(Json::as_str) == Some(commit)
        && status.is_some_and(|s| known.contains(&s))
        && reference_ok;
    match (valid, status) {
        (true, Some(status)) => known
            .iter()
            .find(|k| **k == status)
            .copied()
            .unwrap_or("invalid"),
        _ => "invalid",
    }
}

/// What a user-supplied gate report says; it authorizes nothing.
fn release_evidence(data: &Json, commit: &str, stage: &str) -> Result<Json, String> {
    let revision_matches = data.get("commit").and_then(Json::as_str) == Some(commit);
    if data.as_object().is_none() || !is_one(data.get("schema_version")) || !revision_matches {
        return Err("release evidence revision/version mismatch".into());
    }
    let gates = data.get("checks").ok_or("missing checks")?;
    gates.as_object().ok_or("expected gate map")?;
    let mut required: Vec<&str> = PRE_TAG.to_vec();
    if stage != "pre-tag" {
        required.extend(PUBLISH_ONLY);
    }
    let rows: Vec<(&str, &str)> = required
        .iter()
        .map(|name| (*name, gate_status(gates.get(name), commit)))
        .collect();
    Ok(Json::object()
        .field("commit", commit)
        .field("stage", stage)
        .field(
            "checks",
            rows.iter()
                .map(|(gate, status)| {
                    Json::object()
                        .field("gate", *gate)
                        .field("reported_status", *status)
                })
                .collect::<Vec<_>>(),
        )
        .field("counts", tally(rows.iter().map(|(_, status)| *status)))
        .field(
            "all_reported_checks_pass",
            rows.iter().all(|(_, status)| *status == "passed"),
        )
        .field("producer_verified", false)
        .field("publication_authorized", false))
}

fn qualify(commit: &str, stage: &str, evidence: &Path) -> Result<Outcome, String> {
    let commit = revision(commit)?;
    let data = release_evidence(&json_unique(&read_regular(evidence)?)?, &commit, stage)?;
    let count = |name: &str| {
        data.get("counts")
            .and_then(|c| c.get(name))
            .and_then(Json::as_i64)
            .unwrap_or(0)
    };
    let passed = matches!(data.get("all_reported_checks_pass"), Some(Json::Bool(true)));
    let incomplete = count("missing") > 0 || count("invalid") > 0;
    let status = match (incomplete, passed) {
        (true, _) => "incomplete",
        (false, true) => "reported_complete",
        (false, false) => "review_required",
    };
    let code = match (incomplete, passed) {
        (true, _) => 3,
        (false, true) => 0,
        (false, false) => 1,
    };
    let limitations = &[
        "User-supplied gate reports, not authenticated CI attestations.",
        "Existing release workflow owns authorization and actual checks.",
    ];
    Ok((
        envelope("release_qualification", status, data, limitations),
        code,
    ))
}

// --- dashboard --------------------------------------------------------------

fn dashboard_row(raw: &[u8]) -> Result<(String, String, String), String> {
    let data = json_unique(raw)?;
    let invalid = || "invalid evidence envelope".to_string();
    let kind = text(&data, "kind").map_err(|_| invalid())?;
    let status = text(&data, "status").map_err(|_| invalid())?;
    let evidence_ok = matches!(data.get("evidence"), Some(Json::Object(_)));
    let limitations_ok = matches!(data.get("limitations"), Some(Json::Array(_)));
    let valid = data.as_object().is_some()
        && is_one(data.get("schema_version"))
        && KINDS.contains(&kind)
        && is_token(status)
        && evidence_ok
        && limitations_ok;
    if valid {
        Ok((digest(raw), kind.to_string(), status.to_string()))
    } else {
        Err(invalid())
    }
}

fn dashboard(inputs: &[Vec<u8>]) -> Result<Json, String> {
    let rows = inputs
        .iter()
        .map(|raw| dashboard_row(raw))
        .collect::<Result<Vec<_>, _>>()?;
    let unique: BTreeSet<&String> = rows.iter().map(|(sha, _, _)| sha).collect();
    if unique.len() != rows.len() {
        return Err("duplicate dashboard evidence".into());
    }
    Ok(Json::object()
        .field(
            "reports",
            rows.iter()
                .map(|(sha, kind, status)| {
                    Json::object()
                        .field("sha256", sha.as_str())
                        .field("kind", kind.as_str())
                        .field("status", status.as_str())
                })
                .collect::<Vec<_>>(),
        )
        .field("count", rows.len())
        .field("by_kind", tally(rows.iter().map(|r| r.1.as_str())))
        .field("by_status", tally(rows.iter().map(|r| r.2.as_str()))))
}

fn dashboard_summary(reports: &[PathBuf]) -> Result<Outcome, String> {
    if reports.len() > MAX_REPORTS {
        return Err("too many reports".into());
    }
    let inputs = reports
        .iter()
        .map(|p| read_regular(p))
        .collect::<Result<Vec<_>, _>>()?;
    let limitations = &[
        "Aggregated reported statuses, not a combined pass verdict.",
        "No cross-report identity, comparability or producer validation.",
    ];
    Ok((
        envelope("dashboard", "observed", dashboard(&inputs)?, limitations),
        0,
    ))
}

// --- reproduction plan ------------------------------------------------------

struct Record<'a> {
    manifest: &'a [u8],
    result: &'a [u8],
}

/// The manifest's recorded command and revision; the invocation is not kept.
fn recorded_command(manifest: &Json) -> Result<(&str, usize, Option<&str>), String> {
    let invalid = || "invalid command metadata".to_string();
    let command = text(manifest, "command").map_err(|_| invalid())?;
    let argv = manifest
        .get("argv")
        .and_then(Json::as_array)
        .ok_or_else(invalid)?;
    let all_text = argv.iter().all(|arg| arg.as_str().is_some());
    if !is_token(command) || argv.first().and_then(Json::as_str) != Some(command) || !all_text {
        return Err(invalid());
    }
    let commit = match manifest.get("commit") {
        None | Some(Json::Null) => None,
        Some(Json::Str(commit)) if is_sha(commit) => Some(commit.as_str()),
        Some(_) => return Err("invalid recorded revision".into()),
    };
    Ok((command, argv.len() - 1, commit))
}

fn recorded_result(result: &Json) -> Result<(&str, Option<i64>), String> {
    let invalid = || "invalid execution record".to_string();
    let status = text(result, "status").map_err(|_| invalid())?;
    let known = [
        "exited_zero",
        "exited_nonzero",
        "terminated",
        "spawn_failed",
    ];
    let logs_named = result.get("stdout").and_then(Json::as_str) == Some("stdout.log")
        && result.get("stderr").and_then(Json::as_str) == Some("stderr.log");
    let header_ok = is_one(result.get("schema_version"))
        && text(result, "kind").is_ok_and(|kind| kind == "run_result");
    if !known.contains(&status) || !logs_named || !header_ok {
        return Err(invalid());
    }
    let code = match result.get("exit_code") {
        None | Some(Json::Null) => None,
        Some(Json::Int(code)) => Some(*code),
        Some(_) => return Err("inconsistent recorded exit status".into()),
    };
    let consistent = match status {
        "exited_zero" => code == Some(0),
        "exited_nonzero" => code.is_some_and(|c| c != 0),
        _ => code.is_none(),
    };
    if consistent {
        Ok((status, code))
    } else {
        Err("inconsistent recorded exit status".into())
    }
}

fn reproduction(
    record: &Record,
    head: &str,
    dirty: bool,
    logs_present: bool,
) -> Result<Json, String> {
    let manifest = json_unique(record.manifest)?;
    let result = json_unique(record.result)?;
    let started = text(&manifest, "kind").is_ok_and(|k| k == "run_manifest")
        && text(&manifest, "status").is_ok_and(|s| s == "started")
        && is_one(manifest.get("schema_version"));
    if !started {
        return Err("invalid execution record".into());
    }
    let (status, code) = recorded_result(&result)?;
    let (command, arguments, commit) = recorded_command(&manifest)?;
    Ok(Json::object()
        .field("manifest_sha256", digest(record.manifest))
        .field("result_sha256", digest(record.result))
        .field("recorded_commit", commit)
        .field("checkout_commit", head)
        .field(
            "recorded_dirty",
            !matches!(manifest.get("dirty_worktree"), Some(Json::Bool(false))),
        )
        .field("checkout_dirty", dirty)
        .field("revision_matches", commit == Some(head))
        .field("command", command)
        .field("argument_count", arguments)
        .field("recorded_status", status)
        .field("exit_code", code.map(Json::Int))
        .field("logs_present", logs_present)
        .field("execution_authorized", false)
        .field(
            "requirements",
            vec![
                "Review original arguments locally.",
                "Verify toolchain, input digests and environment.",
                "Use a dedicated checkout and explicitly authorized command.",
            ],
        ))
}

fn repro_plan(directory: &Path) -> Result<Outcome, String> {
    let manifest = read_regular(&directory.join("manifest.json"))?;
    let result = read_regular(&directory.join("result.json"))?;
    let logs_present = ["stdout.log", "stderr.log"].iter().all(|name| {
        directory
            .join(name)
            .symlink_metadata()
            .is_ok_and(|m| m.is_file())
    });
    let head = revision("HEAD")?;
    let record = Record {
        manifest: &manifest,
        result: &result,
    };
    let data = reproduction(&record, &head, checkout_is_dirty()?, logs_present)?;
    let recorded = !matches!(data.get("recorded_commit"), Some(Json::Null));
    let complete = recorded && logs_present;
    let status = if complete {
        "review_required"
    } else {
        "incomplete"
    };
    let limitations = &[
        "Metadata preview only; no argv replay, executable launch or remote dispatch.",
        "Revision equality does not establish identical inputs or environment.",
    ];
    Ok((
        envelope("reproduction_plan", status, data, limitations),
        if complete { 0 } else { 3 },
    ))
}

// --- command line -----------------------------------------------------------

enum Task {
    Arch(Option<PathBuf>),
    Workspace,
    Cache(u64),
    Corpus,
    Qualify {
        commit: String,
        stage: String,
        evidence: PathBuf,
    },
    Dashboard(Vec<PathBuf>),
    Repro(PathBuf),
}

impl Task {
    /// The report kind to print when the evidence cannot be validated.
    fn kind(&self) -> &'static str {
        match self {
            Task::Arch(_) => "architecture_matrix",
            Task::Workspace => "workspace_status",
            Task::Cache(_) => "cache_inventory",
            Task::Corpus => "corpus_inventory",
            Task::Qualify { .. } => "release_qualification",
            Task::Dashboard(_) => "dashboard",
            Task::Repro(_) => "reproduction_plan",
        }
    }

    fn execute(&self) -> Result<Outcome, String> {
        match self {
            Task::Arch(report) => arch_matrix(report.as_deref()),
            Task::Workspace => workspace_status(),
            Task::Cache(limit) => cache_stats(*limit),
            Task::Corpus => corpus_check(),
            Task::Qualify {
                commit,
                stage,
                evidence,
            } => qualify(commit, stage, evidence),
            Task::Dashboard(reports) => dashboard_summary(reports),
            Task::Repro(record) => repro_plan(record),
        }
    }
}

fn only_action(name: &str, action: &str, args: &[String], valued: &[Flag]) -> Result<Args, Usage> {
    if args.first().map(String::as_str) != Some(action) {
        return usage(format!("{name} needs the action: {action}"));
    }
    let parsed = split_args(&args[1..], valued, &[])?;
    if !parsed.positional.is_empty() {
        return usage(format!("{name} {action} takes no positional arguments"));
    }
    Ok(parsed)
}

fn parse_limit(text: Option<&str>) -> Result<u64, Usage> {
    let Some(text) = text else { return Ok(1000) };
    match text.parse::<u64>() {
        Ok(limit) if (1..=10000).contains(&limit) => Ok(limit),
        _ => usage("--limit must be an integer from 1 to 10000"),
    }
}

fn parse(name: &str, args: &[String]) -> Result<Task, Usage> {
    match name {
        "arch" => {
            let parsed = only_action("arch", "matrix", args, &[Flag("--report")])?;
            Ok(Task::Arch(
                parsed.option(Flag("--report")).map(PathBuf::from),
            ))
        }
        "workspace" => only_action("workspace", "status", args, &[]).map(|_| Task::Workspace),
        "cache" => {
            let parsed = only_action("cache", "stats", args, &[Flag("--limit")])?;
            Ok(Task::Cache(parse_limit(parsed.option(Flag("--limit")))?))
        }
        "corpus" => only_action("corpus", "check", args, &[]).map(|_| Task::Corpus),
        "qualify" => parse_qualify(args),
        "dashboard" => parse_dashboard(args),
        "repro" => {
            let parsed = only_action("repro", "plan", args, &[Flag("--record")])?;
            Ok(Task::Repro(PathBuf::from(
                parsed.required(Flag("--record"))?,
            )))
        }
        other => usage(format!("unknown qualification command {other:?}")),
    }
}

fn parse_qualify(args: &[String]) -> Result<Task, Usage> {
    let parsed = split_args(
        args,
        &[Flag("--commit"), Flag("--stage"), Flag("--evidence")],
        &[],
    )?;
    if !parsed.positional.is_empty() {
        return usage("qualify takes only options");
    }
    let stage = parsed.option(Flag("--stage")).unwrap_or("pre-tag");
    if !matches!(stage, "pre-tag" | "publish") {
        return usage("--stage is pre-tag or publish");
    }
    Ok(Task::Qualify {
        commit: parsed
            .option(Flag("--commit"))
            .unwrap_or("HEAD")
            .to_string(),
        stage: stage.to_string(),
        evidence: PathBuf::from(parsed.required(Flag("--evidence"))?),
    })
}

fn parse_dashboard(args: &[String]) -> Result<Task, Usage> {
    if args.first().map(String::as_str) != Some("summary") {
        return usage("dashboard needs the action: summary");
    }
    let parsed = split_args(&args[1..], &[], &[])?;
    if parsed.positional.is_empty() {
        return usage("dashboard summary needs at least one report");
    }
    Ok(Task::Dashboard(
        parsed.positional.iter().map(PathBuf::from).collect(),
    ))
}

pub fn run(name: &str, args: &[String]) -> ExitCode {
    let task = match parse(name, args) {
        Ok(task) => task,
        Err(Usage(message)) => {
            eprintln!("qualification: {message}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match task.execute() {
        Ok((report, code)) => emit(report, code),
        Err(_) => {
            let evidence = Json::object().field("reason", "invalid_or_unavailable");
            let limitations = &["Evidence could not be validated; no success inferred."];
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

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn tokens_are_short_plain_words() {
        assert!(is_token("a.b_c-9") && is_token(&"x".repeat(100)));
        for bad in ["", "a/b", "a b", "é", &"x".repeat(101)] {
            assert!(!is_token(bad), "{bad:?}");
        }
    }

    fn unique_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xtask-qual-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn count(json: &Json, path: &[&str]) -> i64 {
        let mut value = json;
        for key in path {
            value = value
                .get(key)
                .unwrap_or_else(|| panic!("missing {key} in {path:?}"));
        }
        value
            .as_i64()
            .unwrap_or_else(|| panic!("{path:?} is not an integer"))
    }

    // --- architecture ---

    const PROBE: &str = r#"{"arch":"aarch64","format":"ELF","bits":64,"disasm":true,"decomp_all":"1/2"}
{"info":"FAIL"}"#;

    #[test]
    fn architecture_observations() {
        let data = architecture(PROBE.as_bytes()).unwrap();
        assert_eq!(count(&data, &["unknown_architecture_rows"]), 1);
        assert_eq!(count(&data, &["input_rows"]), 2);
        let group = &data.get("groups").and_then(Json::as_array).unwrap()[0];
        assert_eq!(count(group, &["counts", "decomp_reported_rows"]), 2);
        assert_eq!(count(group, &["counts", "decomp_code_rows"]), 1);
        assert_eq!(count(group, &["counts", "disassembly_observed"]), 1);
        assert_eq!(count(group, &["counts", "strings_unknown"]), 1);
        let stages = data
            .get("unmeasured_stages")
            .and_then(Json::as_array)
            .unwrap();
        assert!(stages.iter().any(|s| s.as_str() == Some("emulator")));
        let inconsistent = PROBE.replace("1/2", "3/2");
        assert!(architecture(inconsistent.as_bytes()).is_err());
    }

    #[test]
    fn architecture_rejects_malformed_rows() {
        for row in [
            r#"{"arch":"a","format":"b","bits":true}"#,
            r#"{"arch":"a","format":"b","bits":0}"#,
            r#"{"arch":"a","format":"b","bits":257}"#,
            r#"{"arch":"a","format":"b","bits":8.0}"#,
            r#"{"arch":"a b","format":"b","bits":8}"#,
            r#"{"arch":"a","format":"b"}"#,
            r#"{"arch":"a","format":"b","bits":8,"decomp_all":5}"#,
            r#"{"arch":"a","format":"b","bits":8,"decomp_all":"1/"}"#,
            r#"{"arch":"a","format":"b","bits":8,"decomp_all":" 1/2"}"#,
            r#"{"arch":"a","format":"b","bits":8,"arch":"c"}"#,
            "[1]",
            "not json",
        ] {
            assert!(architecture(row.as_bytes()).is_err(), "{row}");
        }
        assert!(architecture(b"").is_err(), "empty report");
        assert!(architecture(b"\n \x0b\n").is_err(), "blank lines only");
    }

    #[test]
    fn architecture_groups_are_sorted_and_counted_per_identity() {
        let raw = concat!(
            r#"{"arch":"x86","format":"PE","bits":32}"#,
            "\n",
            r#"{"arch":"arm","format":"ELF","bits":64}"#,
            "\r\n",
            r#"{"arch":"arm","format":"ELF","bits":64,"decomp_all":"0/0"}"#,
            "\r",
            r#"{"arch":"arm","format":"ELF","bits":32}"#,
        );
        let data = architecture(raw.as_bytes()).unwrap();
        let groups = data.get("groups").and_then(Json::as_array).unwrap();
        let ids: Vec<(String, i64)> = groups
            .iter()
            .map(|g| {
                (
                    g.get("arch").unwrap().as_str().unwrap().to_string(),
                    count(g, &["bits"]),
                )
            })
            .collect();
        assert_eq!(
            ids,
            [("arm".into(), 32), ("arm".into(), 64), ("x86".into(), 32)]
        );
        assert_eq!(count(&groups[1], &["counts", "loader_observed"]), 2);
        assert_eq!(count(&groups[1], &["counts", "decomp_empty_reports"]), 1);
        assert_eq!(count(&groups[1], &["counts", "decomp_unknown"]), 1);
    }

    #[test]
    fn an_architecture_report_with_only_failures_is_incomplete() {
        let dir = unique_dir("allfail");
        let file = dir.join("probe.jsonl");
        std::fs::write(&file, "{\"info\":\"FAIL\"}\n").unwrap();
        let (report, code) = arch_matrix(Some(&file)).unwrap();
        assert_eq!(code, 3);
        assert_eq!(
            report.get("status").and_then(Json::as_str),
            Some("incomplete")
        );
        let (missing, code) = arch_matrix(None).unwrap();
        assert_eq!(code, 3);
        assert_eq!(count(&missing, &["schema_version"]), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- workspace ---

    #[test]
    fn workspace_records() {
        let current = Path::new("/tmp/x");
        let raw = b"worktree /tmp/x\0HEAD abc\0branch refs/heads/main\0\0worktree /tmp/y\0HEAD def\0detached\0locked reason\0\0";
        let rows = worktrees(raw, &resolve(current)).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(matches!(rows[0].get("current"), Some(Json::Bool(true))));
        assert!(rows[0].get("worktree").is_none(), "paths are not reported");
        assert!(matches!(rows[1].get("detached"), Some(Json::Bool(true))));
        assert!(matches!(rows[1].get("locked"), Some(Json::Bool(true))));
        assert!(matches!(rows[1].get("current"), Some(Json::Bool(false))));
        assert!(matches!(rows[1].get("branch"), Some(Json::Null)));
    }

    #[test]
    fn malformed_worktree_lists_are_errors() {
        for raw in [
            &b"HEAD abc\0\0"[..],
            b"worktree /a\0worktree /b\0\0",
            b"worktree /a\0HEAD abc",
            b"\xff\0\0",
        ] {
            assert!(worktrees(raw, Path::new("/a")).is_err(), "{raw:?}");
        }
        assert_eq!(worktrees(b"", Path::new("/a")).unwrap().len(), 0);
    }

    // --- cache ---

    #[test]
    fn bounded_cache() {
        let dir = unique_dir("cache");
        std::fs::write(dir.join("file"), b"1234").unwrap();
        std::fs::write(dir.join("another"), b"5").unwrap();
        assert!(cache_inventory(&dir, 1).unwrap().truncated);
        let all = cache_inventory(&dir, 10).unwrap();
        assert_eq!(
            (all.logical_bytes, all.regular_files, all.entries_seen),
            (5, 2, 2)
        );
        assert!(!all.truncated && all.exists);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_cache_walk_descends_but_never_follows_links() {
        let dir = unique_dir("cache-walk");
        std::fs::create_dir_all(dir.join("a/b")).unwrap();
        std::fs::write(dir.join("a/b/deep"), b"123").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&dir, dir.join("a/loop")).unwrap();
            std::os::unix::fs::symlink(dir.join("a/b/deep"), dir.join("file-link")).unwrap();
        }
        let counted = cache_inventory(&dir, 100).unwrap();
        assert_eq!((counted.regular_files, counted.logical_bytes), (1, 3));
        #[cfg(unix)]
        assert_eq!(counted.skipped_links, 2);
        assert_eq!(counted.errors, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_cache_root_must_be_a_real_directory() {
        let dir = unique_dir("cache-root");
        let missing = cache_inventory(&dir.join("absent"), 10).unwrap();
        assert!(!missing.exists && missing.entries_seen == 0);
        let file = dir.join("file");
        std::fs::write(&file, b"x").unwrap();
        assert!(
            cache_inventory(&file, 10).is_err(),
            "a file is not a target directory"
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&dir, dir.join("link")).unwrap();
            assert!(
                cache_inventory(&dir.join("link"), 10).is_err(),
                "a symlinked target"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- corpus ---

    fn no_sources(_: &str) -> Result<Json, String> {
        Ok(Json::object())
    }

    #[test]
    fn corpus_manifest_rejects_bad_entries() {
        for entry in [
            r#"{"name":"t","source":"../x.c","expect":"machine"}"#,
            r#"{"name":"t","source":"x.h","expect":"machine"}"#,
            r#"{"name":"t","source":"x.c","expect":"a b"}"#,
            r#"{"name":"bad name","source":"x.c","expect":"m"}"#,
            r#"{"name":"t","source":"x.c"}"#,
            r#"{"name":1,"source":"x.c","expect":"m"}"#,
            "7",
        ] {
            let raw = format!(r#"{{"functions":[{entry}]}}"#);
            assert!(
                corpus_inventory(raw.as_bytes(), no_sources).is_err(),
                "{entry}"
            );
        }
        let duplicate = r#"{"functions":[{"name":"t","source":"a.c","expect":"m"},{"name":"t","source":"b.c","expect":"m"}]}"#;
        assert!(corpus_inventory(duplicate.as_bytes(), no_sources).is_err());
        for raw in [
            r#"{"functions":[]}"#,
            r#"{"functions":{}}"#,
            "[]",
            r#"{"functions":[],"functions":[]}"#,
        ] {
            assert!(
                corpus_inventory(raw.as_bytes(), no_sources).is_err(),
                "{raw}"
            );
        }
    }

    #[test]
    fn corpus_sources_are_deduplicated_and_sorted() {
        let raw = r#"{"functions":[{"name":"a","source":"z.c","expect":"m"},{"name":"b","source":"y.c","expect":"m"},{"name":"c","source":"z.c","expect":"n"}]}"#;
        let mut seen = Vec::new();
        let data = corpus_inventory(raw.as_bytes(), |name| {
            seen.push(name.to_string());
            Ok(Json::object().field("name", name))
        })
        .unwrap();
        assert_eq!(seen, ["y.c", "z.c"]);
        assert_eq!(count(&data, &["entries"]), 3);
        assert_eq!(count(&data, &["expectations", "m"]), 2);
        assert!(corpus_inventory(raw.as_bytes(), |_| Err("missing".into())).is_err());
    }

    // --- release ---

    fn gates(commit: &str, names: &[&str]) -> Json {
        let gate = |_: &str| {
            Json::object()
                .field("commit", commit)
                .field("status", "passed")
                .field("reference", "fixture")
        };
        Json::Object(names.iter().map(|n| (n.to_string(), gate(n))).collect())
    }

    fn evidence(commit: &str, checks: Json) -> Json {
        Json::object()
            .field("schema_version", 1)
            .field("commit", commit)
            .field("checks", checks)
    }

    #[test]
    fn release_is_not_authorization() {
        let commit = "a".repeat(40);
        let empty = evidence(&commit, Json::object());
        let result = release_evidence(&empty, &commit, "pre-tag").unwrap();
        assert!(matches!(
            result.get("all_reported_checks_pass"),
            Some(Json::Bool(false))
        ));
        let pre = evidence(&commit, gates(&commit, &PRE_TAG));
        let result = release_evidence(&pre, &commit, "pre-tag").unwrap();
        assert!(matches!(
            result.get("all_reported_checks_pass"),
            Some(Json::Bool(true))
        ));
        assert!(matches!(
            result.get("publication_authorized"),
            Some(Json::Bool(false))
        ));
        assert!(matches!(
            result.get("producer_verified"),
            Some(Json::Bool(false))
        ));
        let publish = release_evidence(&pre, &commit, "publish").unwrap();
        assert!(matches!(
            publish.get("all_reported_checks_pass"),
            Some(Json::Bool(false))
        ));
        assert_eq!(count(&publish, &["counts", "missing"]), 4);
    }

    #[test]
    fn a_gate_report_is_checked_against_the_revision() {
        let commit = "a".repeat(40);
        let other = "b".repeat(40);
        assert!(release_evidence(&evidence(&other, Json::object()), &commit, "pre-tag").is_err());
        let no_version = Json::object()
            .field("commit", commit.as_str())
            .field("checks", Json::object());
        assert!(release_evidence(&no_version, &commit, "pre-tag").is_err());
        assert!(
            release_evidence(&evidence(&commit, Json::Array(vec![])), &commit, "pre-tag").is_err()
        );
        let good = Json::object()
            .field("commit", commit.as_str())
            .field("status", "failed")
            .field("reference", "run 4");
        assert_eq!(gate_status(Some(&good), &commit), "failed");
        let cases = [
            (Json::Null, "missing"),
            (Json::Array(vec![]), "invalid"),
            (good.clone().field("status", "ok"), "failed"),
            (
                Json::object()
                    .field("commit", other.as_str())
                    .field("status", "passed")
                    .field("reference", "r"),
                "invalid",
            ),
            (
                Json::object()
                    .field("commit", commit.as_str())
                    .field("status", "passed")
                    .field("reference", " \u{a0}\t"),
                "invalid",
            ),
            (
                Json::object()
                    .field("commit", commit.as_str())
                    .field("status", "passed")
                    .field("reference", 4),
                "invalid",
            ),
            (
                Json::object()
                    .field("commit", commit.as_str())
                    .field("status", "unknown")
                    .field("reference", "r"),
                "invalid",
            ),
        ];
        for (item, expected) in cases {
            assert_eq!(gate_status(Some(&item), &commit), expected, "{item:?}");
        }
        assert_eq!(gate_status(None, &commit), "missing");
    }

    // --- dashboard ---

    fn envelope_bytes(kind: &str, status: &str) -> Vec<u8> {
        envelope(kind, status, Json::object(), &["fixture"])
            .render()
            .into_bytes()
    }

    #[test]
    fn dashboard_counts_kinds_and_statuses_and_rejects_duplicates() {
        let a = envelope_bytes("impact", "complete");
        let b = envelope_bytes("dashboard", "observed");
        let data = dashboard(&[a.clone(), b]).unwrap();
        assert_eq!(count(&data, &["count"]), 2);
        assert_eq!(count(&data, &["by_kind", "impact"]), 1);
        assert_eq!(count(&data, &["by_status", "observed"]), 1);
        assert!(dashboard(&[a.clone(), a]).is_err(), "the same report twice");
    }

    #[test]
    fn dashboard_rejects_malformed_envelopes() {
        let bad = [
            envelope_bytes("nope", "complete"),
            envelope_bytes("impact", "two words"),
            br#"{"schema_version":1,"kind":"impact","status":"x","limitations":[]}"#.to_vec(),
            br#"{"schema_version":2,"kind":"impact","status":"x","evidence":{},"limitations":[]}"#
                .to_vec(),
            br#"{"schema_version":1,"kind":"impact","status":"x","evidence":{},"limitations":{}}"#
                .to_vec(),
            b"[1]".to_vec(),
        ];
        for raw in bad {
            assert!(
                dashboard_row(&raw).is_err(),
                "{}",
                String::from_utf8_lossy(&raw)
            );
        }
        let too_many: Vec<PathBuf> = (0..=MAX_REPORTS)
            .map(|i| PathBuf::from(format!("r{i}")))
            .collect();
        assert!(dashboard_summary(&too_many).is_err());
    }

    // --- reproduction ---

    fn manifest(command: &str, argv: &[&str], commit: Option<&str>) -> Json {
        let base = Json::object()
            .field("schema_version", 1)
            .field("kind", "run_manifest")
            .field("status", "started")
            .field("command", command)
            .field(
                "argv",
                argv.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
            )
            .field("dirty_worktree", false);
        base.field("commit", commit.map(str::to_string))
    }

    fn result(status: &str, code: Option<i64>) -> Json {
        Json::object()
            .field("schema_version", 1)
            .field("kind", "run_result")
            .field("status", status)
            .field("exit_code", code.map(Json::Int))
            .field("stdout", "stdout.log")
            .field("stderr", "stderr.log")
    }

    fn reproduce(m: &Json, r: &Json, head: &str) -> Result<Json, String> {
        let (manifest, result) = (m.render().into_bytes(), r.render().into_bytes());
        reproduction(
            &Record {
                manifest: &manifest,
                result: &result,
            },
            head,
            false,
            true,
        )
    }

    #[test]
    fn reproduction_preserves_failure_without_argv() {
        let m = manifest("deps", &["deps", "private-input"], Some(&"a".repeat(40)));
        let data = reproduce(&m, &result("exited_nonzero", Some(1)), &"b".repeat(40)).unwrap();
        assert!(matches!(
            data.get("revision_matches"),
            Some(Json::Bool(false))
        ));
        assert!(matches!(
            data.get("execution_authorized"),
            Some(Json::Bool(false))
        ));
        assert_eq!(count(&data, &["argument_count"]), 1);
        assert_eq!(count(&data, &["exit_code"]), 1);
        assert!(!data.render().contains("private-input"));
        let same = reproduce(&m, &result("exited_nonzero", Some(1)), &"a".repeat(40)).unwrap();
        assert!(matches!(
            same.get("revision_matches"),
            Some(Json::Bool(true))
        ));
    }

    #[test]
    fn a_recorded_exit_status_must_agree_with_its_status() {
        let m = manifest("deps", &["deps"], None);
        let head = "a".repeat(40);
        let accepted = [
            ("exited_zero", Some(0)),
            ("exited_nonzero", Some(2)),
            ("terminated", None),
            ("spawn_failed", None),
        ];
        for (status, code) in accepted {
            assert!(
                reproduce(&m, &result(status, code), &head).is_ok(),
                "{status}"
            );
        }
        let refused = [
            ("exited_zero", Some(1)),
            ("exited_zero", None),
            ("exited_nonzero", Some(0)),
            ("exited_nonzero", None),
            ("terminated", Some(1)),
            ("done", None),
        ];
        for (status, code) in refused {
            assert!(
                reproduce(&m, &result(status, code), &head).is_err(),
                "{status} {code:?}"
            );
        }
        let unrecorded = reproduce(&m, &result("terminated", None), &head).unwrap();
        assert!(matches!(
            unrecorded.get("recorded_commit"),
            Some(Json::Null)
        ));
    }

    #[test]
    fn a_recorded_command_must_be_consistent() {
        let r = result("exited_zero", Some(0));
        let head = "a".repeat(40);
        let sha = "c".repeat(40);
        let bad = [
            manifest("a b", &["a b"], None),
            manifest("deps", &[], None),
            manifest("deps", &["other"], None),
            manifest("deps", &["deps"], Some("not-a-sha")),
            manifest("deps", &["deps"], Some(&sha)).field("status", "finished"),
        ];
        for m in bad {
            assert!(reproduce(&m, &r, &head).is_err(), "{m:?}");
        }
    }

    // --- command line ---

    #[test]
    fn the_command_line_is_parsed_strictly() {
        let ok = |name: &str, args: &[&str]| parse(name, &strings(args)).is_ok();
        assert!(ok("arch", &["matrix"]));
        assert!(ok("arch", &["matrix", "--report", "x"]));
        assert!(ok("arch", &["matrix", "--report=x"]));
        assert!(!ok("arch", &[]));
        assert!(!ok("arch", &["other"]));
        assert!(!ok("arch", &["matrix", "extra"]));
        assert!(!ok("arch", &["matrix", "--nope"]));
        assert!(ok("workspace", &["status"]) && !ok("workspace", &["status", "x"]));
        assert!(ok("corpus", &["check"]) && !ok("corpus", &[]));
        assert!(ok("cache", &["stats", "--limit", "10000"]));
        for limit in ["0", "10001", "-1", "x", ""] {
            assert!(!ok("cache", &["stats", "--limit", limit]), "{limit:?}");
        }
        assert!(ok("qualify", &["--evidence", "e"]));
        assert!(ok(
            "qualify",
            &["--evidence", "e", "--stage", "publish", "--commit", "main"]
        ));
        assert!(!ok("qualify", &["--evidence", "e", "--stage", "other"]));
        assert!(!ok("qualify", &[]));
        assert!(!ok("qualify", &["--evidence", "e", "extra"]));
        assert!(ok("dashboard", &["summary", "a", "b"]));
        assert!(!ok("dashboard", &["summary"]) && !ok("dashboard", &["a"]));
        assert!(ok("repro", &["plan", "--record", "d"]) && !ok("repro", &["plan"]));
        assert!(!ok("unknown", &[]));
        match parse("cache", &strings(&["stats"])) {
            Ok(Task::Cache(limit)) => assert_eq!(limit, 1000, "the default limit"),
            _ => panic!("expected a cache task"),
        }
    }

    #[test]
    fn each_task_names_the_report_kind_it_falls_back_to() {
        let kinds = [
            (
                parse("arch", &strings(&["matrix"])).unwrap(),
                "architecture_matrix",
            ),
            (
                parse("workspace", &strings(&["status"])).unwrap(),
                "workspace_status",
            ),
            (
                parse("cache", &strings(&["stats"])).unwrap(),
                "cache_inventory",
            ),
            (
                parse("corpus", &strings(&["check"])).unwrap(),
                "corpus_inventory",
            ),
            (
                parse("qualify", &strings(&["--evidence", "e"])).unwrap(),
                "release_qualification",
            ),
            (
                parse("dashboard", &strings(&["summary", "r"])).unwrap(),
                "dashboard",
            ),
            (
                parse("repro", &strings(&["plan", "--record", "d"])).unwrap(),
                "reproduction_plan",
            ),
        ];
        for (task, kind) in kinds {
            assert_eq!(task.kind(), kind);
            assert!(KINDS.contains(&kind));
        }
    }
}
