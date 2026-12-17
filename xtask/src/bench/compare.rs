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
            let threshold = match rest {
                [] => 5.0,
                [flag, value] if flag == "--threshold" => number(value)
                    .filter(|n| *n > 0.0)
                    .ok_or("threshold must be positive and finite")?,
                _ => {
                    return Err(
                        "usage: cargo xtask bench diff BASE HEAD [--threshold PERCENT]".into(),
                    );
                }
            };
            let report = diff(&load(Path::new(base))?, &load(Path::new(head))?, threshold)?;
            print!("{}", report.render());
            Ok(())
        }
        _ => Err(
            "usage: cargo xtask bench validate DIR | diff BASE HEAD [--threshold PERCENT]".into(),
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
}
