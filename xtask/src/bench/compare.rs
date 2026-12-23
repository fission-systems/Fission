//! Validate complete benchmark artifacts and compare repeated observations.

use super::*;

type Key = (String, String, String, String, &'static str);

struct Report {
    manifest: Json,
    samples: BTreeMap<Key, Vec<f64>>,
    repeats: usize,
}

fn read_json(path: &Path) -> Result<Json, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    json::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn integer(value: &Json, key: &str) -> Result<usize, String> {
    match value.get(key) {
        Some(Json::Int(n)) => usize::try_from(*n).map_err(|_| format!("invalid {key}")),
        _ => Err(format!("missing integer {key}")),
    }
}

fn target(value: &Json) -> Result<Target, String> {
    Ok(Target {
        package: string(value, "package")?.to_owned(),
        name: string(value, "target")?.to_owned(),
        features: strings(array(value, "required_features")?)?,
    })
}

fn load(dir: &Path) -> Result<Report, String> {
    let manifest = read_json(&dir.join("manifest.json"))?;
    let summary = read_json(&dir.join("summary.json"))?;
    if integer(&manifest, "schema_version")? != 1 || integer(&summary, "schema_version")? != 1 {
        return Err("unsupported benchmark schema".into());
    }
    if !array(&manifest, "missing_packages")?.is_empty()
        || !array(&summary, "missing_packages")?.is_empty()
    {
        return Err("report has missing packages".into());
    }
    let repeats = integer(&manifest, "repetitions")?;
    if !(1..=100).contains(&repeats) {
        return Err("invalid repetition count".into());
    }
    let targets = array(&manifest, "selected_targets")?
        .iter()
        .map(target)
        .collect::<Result<Vec<_>, _>>()?;
    let unique: BTreeSet<_> = targets.iter().map(|t| (&t.package, &t.name)).collect();
    let packages: BTreeSet<_> = targets.iter().map(|t| &t.package).collect();
    if targets.is_empty()
        || unique.len() != targets.len()
        || integer(&summary, "selected_targets")? != targets.len()
        || integer(&summary, "selected_packages")? != packages.len()
    {
        return Err("invalid target plan".into());
    }
    let rows = array(&summary, "runs")?;
    if rows.len() != targets.len().saturating_mul(repeats) {
        return Err("incomplete run matrix".into());
    }
    let counts = summary
        .get("status_counts")
        .ok_or("missing status counts")?;
    if counts != &Json::object().field("measured", rows.len()) {
        return Err("report is incomplete or contains non-measured runs".into());
    }

    let mut samples: BTreeMap<Key, Vec<f64>> = BTreeMap::new();
    let mut runs = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let expected = &targets[i % targets.len()];
        let repeat = i / targets.len() + 1;
        let label = expected.label();
        if target(row)? != *expected
            || integer(row, "repetition")? != repeat
            || string(row, "status")? != "measured"
            || integer(row, "exit_code")? != 0
        {
            return Err(format!(
                "invalid run identity/status: {label} repeat {repeat}"
            ));
        }
        let stdout = format!("logs/{i:04}.stdout.log");
        let stderr = format!("logs/{i:04}.stderr.log");
        if string(row, "stdout_log")? != stdout
            || string(row, "stderr_log")? != stderr
            || !dir.join(&stderr).is_file()
        {
            return Err(format!("missing or mismatched raw logs: {label}"));
        }
        let raw = fs::read(dir.join(&stdout)).map_err(|e| format!("{stdout}: {e}"))?;
        let (measurements, errors) = parse_measurements(&String::from_utf8_lossy(&raw));
        let normalized: Json = measurements
            .iter()
            .map(Measurement::json)
            .collect::<Vec<_>>()
            .into();
        if measurements.is_empty()
            || !errors.is_empty()
            || row.get("measurements") != Some(&normalized)
        {
            return Err(format!(
                "raw/summary measurement mismatch: {label} repeat {repeat}"
            ));
        }
        for m in &measurements {
            for (&metric, &value) in &m.metrics {
                let key = (
                    expected.package.clone(),
                    expected.name.clone(),
                    m.case.clone(),
                    m.kind.to_owned(),
                    metric,
                );
                samples.entry(key).or_default().push(value);
            }
        }
        let mut run = Run::new(expected.clone(), repeat);
        run.status = "measured";
        run.measurements = measurements;
        runs.push(run);
    }
    if samples.values().any(|v| v.len() != repeats) {
        return Err("measurement cases or metrics differ between repetitions".into());
    }
    let csv = fs::read_to_string(dir.join("results.csv")).map_err(|e| e.to_string())?;
    if csv != results_csv(&runs) {
        return Err("CSV does not match raw logs and summary".into());
    }
    Ok(Report {
        manifest,
        samples,
        repeats,
    })
}

fn compatible(base: &Report, head: &Report) -> Result<(), String> {
    for key in [
        "profile",
        "host_os",
        "host_arch",
        "host_cpu",
        "host_parallelism",
        "rustc_version",
        "cargo_version",
        "cargo_jobs",
        "target_execution",
        "pe_corpus_configured",
        "selected_targets",
    ] {
        let left = base.manifest.get(key);
        if left.is_none() || left == Some(&Json::Null) || left != head.manifest.get(key) {
            return Err(format!("incompatible or unknown manifest field: {key}"));
        }
    }
    for report in [base, head] {
        if report.manifest.get("dirty_worktree") != Some(&Json::Bool(false)) {
            return Err("comparison requires clean-worktree reports".into());
        }
        if report.manifest.get("pe_corpus_configured") != Some(&Json::Bool(false)) {
            return Err(
                "external PE corpus identity is not recorded; cannot compare safely".into(),
            );
        }
    }
    if base.samples.keys().ne(head.samples.keys()) {
        return Err("case/metric sets differ; cannot silently compare a subset".into());
    }
    Ok(())
}

#[derive(Debug)]
struct Stats {
    min: f64,
    median: f64,
    max: f64,
}

fn stats(values: &[f64]) -> Stats {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let n = sorted.len();
    Stats {
        min: sorted[0],
        median: sorted[(n - 1) / 2] / 2.0 + sorted[n / 2] / 2.0,
        max: sorted[n - 1],
    }
}

fn is_performance_metric(metric: &str) -> bool {
    !matches!(metric, "iterations" | "samples" | "iterations_per_sample")
}

fn change(
    base: &Stats,
    head: &Stats,
    metric: &str,
    repeats: usize,
    threshold: f64,
) -> (Option<f64>, &'static str) {
    let delta = if base.median > 0.0 {
        let pct = (head.median / base.median - 1.0) * 100.0;
        pct.is_finite().then_some(pct)
    } else if head.median == 0.0 {
        Some(0.0)
    } else {
        None
    };
    if repeats < 3 {
        return (delta, "insufficient_repeats");
    }
    if !is_performance_metric(metric) {
        return (delta, "diagnostic");
    }
    let higher_better = metric == "ops_per_second";
    // Allocation counters have the same direction as latency but deallocation
    // counts are diagnostic, not a monotonic quality measure.
    if metric == "deallocations_per_op" {
        return (delta, "diagnostic");
    }
    let worse = if higher_better {
        head.max < base.min
    } else {
        head.min > base.max
    };
    let better = if higher_better {
        head.min > base.max
    } else {
        head.max < base.min
    };
    let large = delta.is_none_or(|d| d.abs() >= threshold);
    let status = if large && worse {
        "regression_candidate"
    } else if large && better {
        "improvement_candidate"
    } else {
        "inconclusive"
    };
    (delta, status)
}

fn diff(base: &Report, head: &Report, threshold: f64) -> Result<Json, String> {
    compatible(base, head)?;
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut rows = Vec::new();
    for (key, before) in &base.samples {
        let after = &head.samples[key];
        let b = stats(before);
        let h = stats(after);
        let (delta, status) = change(&b, &h, key.4, base.repeats.min(head.repeats), threshold);
        *counts.entry(status).or_default() += 1;
        rows.push(
            Json::object()
                .field("package", key.0.clone())
                .field("target", key.1.clone())
                .field("case", key.2.clone())
                .field("kind", key.3.clone())
                .field("metric", key.4)
                .field("base_min", b.min)
                .field("base_median", b.median)
                .field("base_max", b.max)
                .field("head_min", h.min)
                .field("head_median", h.median)
                .field("head_max", h.max)
                .field("change_percent", delta)
                .field("status", status),
        );
    }
    Ok(Json::object()
        .field("schema_version", 1)
        .field("base_commit", string(&base.manifest, "commit")?)
        .field("head_commit", string(&head.manifest, "commit")?)
        .field("base_repetitions", base.repeats)
        .field("head_repetitions", head.repeats)
        .field("threshold_percent", threshold)
        .field("status_counts", counts.into_iter().fold(Json::object(), |obj, (k, v)| obj.field(k, v)))
        .field("note", "Candidates require at least three repetitions on each side, nonoverlapping ranges and a median change at the threshold; not a significance test or CI gate.")
        .field("metrics", rows))
}

fn threshold(args: &[String]) -> Result<f64, String> {
    match args {
        [] => Ok(5.0),
        [flag, value] if flag == "--threshold" => number(value)
            .filter(|n| *n > 0.0)
            .ok_or("threshold must be positive and finite".into()),
        _ => Err("expected [--threshold PERCENT]".into()),
    }
}

// Gate primary latency, throughput, and allocation metrics. Sample extrema
// and iteration counts remain available in diff but do not decide the gate.
fn primary(metric: &str) -> bool {
    matches!(
        metric,
        "p50_ns"
            | "p95_ns"
            | "median_ns"
            | "ops_per_second"
            | "allocations_per_op"
            | "bytes_per_op"
    )
}

fn gate_status(base: &Report, head: &Report, limit: f64) -> Result<(&'static str, Json), String> {
    compatible(base, head)?;
    if string(&base.manifest, "commit")? == string(&head.manifest, "commit")?
        && string(&base.manifest, "started_unix_ms")? == string(&head.manifest, "started_unix_ms")?
    {
        return Err("gate requires distinct measurement runs".into());
    }
    let mut candidates = Vec::new();
    let mut unresolved = Vec::new();
    let mut checked = 0;
    for (key, before) in &base.samples {
        if !primary(key.4) {
            continue;
        }
        checked += 1;
        let b = stats(before);
        let h = stats(&head.samples[key]);
        let (delta, status) = change(&b, &h, key.4, base.repeats.min(head.repeats), limit);
        let adverse = if key.4 == "ops_per_second" {
            h.median < b.median
        } else {
            h.median > b.median
        };
        let significant = delta.is_none_or(|d| d.abs() >= limit);
        if status == "regression_candidate" || (adverse && significant) {
            let row = Json::object()
                .field("package", key.0.clone())
                .field("target", key.1.clone())
                .field("case", key.2.clone())
                .field("metric", key.4)
                .field("base_median", b.median)
                .field("head_median", h.median)
                .field("change_percent", delta)
                .field("status", status);
            if status == "regression_candidate" {
                candidates.push(row);
            } else {
                unresolved.push(row);
            }
        }
    }
    let status = if base.repeats < 3 || head.repeats < 3 || checked == 0 {
        "insufficient_evidence"
    } else if !candidates.is_empty() {
        "regression_candidate"
    } else if !unresolved.is_empty() {
        "unresolved_adverse_change"
    } else {
        "no_candidate"
    };
    Ok((
        status,
        Json::object()
            .field("schema_version", 1)
            .field("status", status)
            .field("base_commit", string(&base.manifest, "commit")?)
            .field("head_commit", string(&head.manifest, "commit")?)
            .field("base_repetitions", base.repeats)
            .field("head_repetitions", head.repeats)
            .field("threshold_percent", limit)
            .field("checked_metrics", checked)
            .field("regression_candidates", candidates)
            .field("unresolved_changes", unresolved)
            .field("note", "No candidate is not proof of equivalent performance. Recheck under controlled alternating runs."),
    ))
}

fn report_json(report: &Report) -> Json {
    let metrics: Vec<_> = report
        .samples
        .iter()
        .map(|(key, values)| {
            let s = stats(values);
            Json::object()
                .field("package", key.0.clone())
                .field("target", key.1.clone())
                .field("case", key.2.clone())
                .field("kind", key.3.clone())
                .field("metric", key.4)
                .field("min", s.min)
                .field("median", s.median)
                .field("max", s.max)
                .field("observations", values.clone())
        })
        .collect();
    Json::object()
        .field("schema_version", 1)
        .field("manifest", report.manifest.clone())
        .field("metric_series", metrics.len())
        .field("metrics", metrics)
}

fn history(paths: &[String]) -> Result<Json, String> {
    if paths.is_empty() {
        return Err("history requires at least one explicit run directory".into());
    }
    let mut ids = BTreeSet::new();
    let mut run_ids = BTreeSet::new();
    let mut reports = Vec::new();
    for path in paths {
        let report = load(Path::new(path))?;
        let started = string(&report.manifest, "started_unix_ms")?
            .parse::<u128>()
            .map_err(|_| "invalid started_unix_ms")?;
        let canonical = fs::canonicalize(path).map_err(|e| e.to_string())?;
        if !ids.insert(canonical) {
            return Err(format!("duplicate run directory: {path}"));
        }
        if !run_ids.insert((started, string(&report.manifest, "commit")?.to_owned())) {
            return Err(format!("duplicate measurement run: {path}"));
        }
        reports.push((started, path, report));
    }
    reports.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    let reference = &reports[0].2;
    for (_, _, report) in &reports {
        compatible(reference, report)?;
    }
    let runs: Vec<_> = reports
        .iter()
        .map(|(_, _, report)| report_json(report))
        .collect();
    Ok(Json::object()
        .field("schema_version", 1)
        .field("run_count", runs.len())
        .field("runs", runs))
}

pub(super) fn command(args: &[String]) -> Result<(), String> {
    match args {
        [cmd, dir] if cmd == "validate" => {
            let report = load(Path::new(dir))?;
            println!(
                "valid: {} metric series, {} repetitions",
                report.samples.len(),
                report.repeats
            );
            Ok(())
        }
        [cmd, base, head, rest @ ..] if cmd == "diff" => {
            let threshold = threshold(rest)?;
            let report = diff(&load(Path::new(base))?, &load(Path::new(head))?, threshold)?;
            print!("{}", report.render());
            Ok(())
        }
        [cmd, base, head, rest @ ..] if cmd == "gate" => {
            let limit = threshold(rest)?;
            let (status, report) = gate_status(
                &load(Path::new(base))?,
                &load(Path::new(head))?,
                limit,
            )?;
            print!("{}", report.render());
            if status == "no_candidate" {
                Ok(())
            } else {
                Err(format!("performance gate: {status}"))
            }
        }
        [cmd, dir] if cmd == "report" => {
            print!("{}", report_json(&load(Path::new(dir))?).render());
            Ok(())
        }
        [cmd, paths @ ..] if cmd == "history" => {
            print!("{}", history(paths)?.render());
            Ok(())
        }
        _ => Err(
            "usage: cargo xtask bench validate DIR | diff/gate BASE HEAD | report DIR | history DIR...".into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direction_spread_and_repetitions_control_candidates() {
        let base = stats(&[100.0, 101.0, 102.0]);
        let slow = stats(&[110.0, 111.0, 112.0]);
        assert_eq!(
            change(&base, &slow, "p50_ns", 3, 5.0).1,
            "regression_candidate"
        );
        assert_eq!(
            change(&base, &slow, "ops_per_second", 3, 5.0).1,
            "improvement_candidate"
        );
        assert_eq!(
            change(&base, &slow, "p50_ns", 2, 5.0).1,
            "insufficient_repeats"
        );
        assert_eq!(
            change(&base, &stats(&[90.0, 111.0, 115.0]), "p50_ns", 3, 5.0).1,
            "inconclusive"
        );
        assert_eq!(change(&base, &slow, "iterations", 3, 5.0).1, "diagnostic");
        assert_eq!(stats(&[1.0, 3.0]).median, 2.0);
    }

    #[test]
    fn zero_baseline_is_not_infinite_percent() {
        let base = stats(&[0.0; 3]);
        let head = stats(&[1.0; 3]);
        assert_eq!(
            change(&base, &head, "bytes_per_op", 3, 5.0),
            (None, "regression_candidate")
        );
    }

    fn example_report(start: &str, values: &[f64]) -> Report {
        let manifest = Json::object()
            .field("commit", "example")
            .field("started_unix_ms", start)
            .field("dirty_worktree", false)
            .field("profile", "quick-release")
            .field("host_os", "macos")
            .field("host_arch", "aarch64")
            .field("host_cpu", "example")
            .field("host_parallelism", 4)
            .field("rustc_version", "example")
            .field("cargo_version", "example")
            .field("cargo_jobs", 2)
            .field("target_execution", "sequential")
            .field("pe_corpus_configured", false)
            .field("selected_targets", vec!["example"]);
        Report {
            manifest,
            samples: BTreeMap::from([(
                (
                    "crate".to_owned(),
                    "throughput".to_owned(),
                    "case".to_owned(),
                    "timing".to_owned(),
                    "p50_ns",
                ),
                values.to_vec(),
            )]),
            repeats: values.len(),
        }
    }

    #[test]
    fn gate_requires_evidence_and_blocks_large_unresolved_changes() {
        let base = example_report("1", &[100.0, 101.0, 102.0]);
        let same = example_report("2", &[100.0, 101.0, 102.0]);
        let slow = example_report("3", &[110.0, 111.0, 112.0]);
        let noisy = example_report("4", &[90.0, 111.0, 115.0]);
        let short = example_report("5", &[100.0, 101.0]);
        assert_eq!(gate_status(&base, &same, 5.0).unwrap().0, "no_candidate");
        assert_eq!(
            gate_status(&base, &slow, 5.0).unwrap().0,
            "regression_candidate"
        );
        assert_eq!(
            gate_status(&base, &noisy, 5.0).unwrap().0,
            "unresolved_adverse_change"
        );
        assert_eq!(
            gate_status(&base, &short, 5.0).unwrap().0,
            "insufficient_evidence"
        );
        assert!(gate_status(&base, &base, 5.0).is_err());
    }

    #[test]
    fn report_preserves_raw_repetitions_and_median() {
        let report = report_json(&example_report("1", &[3.0, 1.0, 2.0]));
        let metrics = report.get("metrics").unwrap().as_array().unwrap();
        assert_eq!(metrics[0].get("median"), Some(&Json::Float(2.0)));
        assert_eq!(
            metrics[0].get("observations"),
            Some(&Json::from(vec![3.0, 1.0, 2.0]))
        );
    }
}
