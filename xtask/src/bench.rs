//! Sequential workspace microbenchmark runner. No additional dependencies.

mod compare;

use crate::json::{self, Json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const USAGE: &str = "\
cargo xtask bench [--list] [-p PACKAGE]... [--profile PROFILE]
                 [--repeat N] [--jobs N] [--out DIR]
cargo xtask bench validate DIR
cargo xtask bench diff BASE HEAD [--threshold PERCENT]
cargo xtask bench gate BASE HEAD [--threshold PERCENT]
cargo xtask bench history DIR...
cargo xtask bench report DIR

Default: all workspace bench targets, quick-release profile, one repetition,
two Cargo build jobs. Targets run sequentially. --list only discovers targets.
Use --repeat 3 (or more) for a baseline. --out must be a new directory;
default: target/microbench/<unix-ms>-<pid>.
Raw logs, manifest.json, summary.json, results.csv are retained.
";

#[derive(Debug)]
pub struct Options {
    list: bool,
    help: bool,
    packages: BTreeSet<String>,
    profile: String,
    repeat: usize,
    jobs: usize,
    out: Option<PathBuf>,
}

impl Options {
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let mut options = Self {
            list: false,
            help: false,
            packages: BTreeSet::new(),
            profile: "quick-release".into(),
            repeat: 1,
            jobs: 2,
            out: None,
        };
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let mut next = || args.next().ok_or_else(|| format!("{arg} needs a value"));
            match arg.as_str() {
                "--list" => options.list = true,
                "--help" | "-h" | "help" => options.help = true,
                "-p" | "--package" => {
                    options.packages.insert(next()?.clone());
                }
                "--profile" => {
                    options.profile = next()?.clone();
                    if !matches!(
                        options.profile.as_str(),
                        "quick-release" | "release" | "bench"
                    ) {
                        return Err("profile must be quick-release, release or bench".into());
                    }
                }
                "--repeat" => options.repeat = positive(next()?, 100, "repeat")?,
                "--jobs" => options.jobs = positive(next()?, 4, "jobs")?,
                "--out" => options.out = Some(PathBuf::from(next()?)),
                _ => return Err(format!("unknown argument {arg}")),
            }
        }
        Ok(options)
    }
}

fn positive(value: &str, limit: usize, name: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=limit).contains(n))
        .ok_or_else(|| format!("{name} must be in 1..={limit}"))
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Target {
    package: String,
    name: String,
    features: Vec<String>,
}

impl Target {
    fn label(&self) -> String {
        format!("{}/{}", self.package, self.name)
    }

    fn args(&self, options: &Options) -> Vec<String> {
        let mut args = vec![
            "bench".into(),
            "--locked".into(),
            "--profile".into(),
            options.profile.clone(),
            "-p".into(),
            self.package.clone(),
            "--bench".into(),
            self.name.clone(),
            "--jobs".into(),
            options.jobs.to_string(),
        ];
        if !self.features.is_empty() {
            args.extend(["--features".into(), self.features.join(",")]);
        }
        args
    }

    fn json(&self) -> Json {
        Json::object()
            .field("package", self.package.clone())
            .field("target", self.name.clone())
            .field("required_features", self.features.clone())
    }
}

#[derive(Debug)]
struct Selection {
    targets: Vec<Target>,
    missing: Vec<String>,
    members: usize,
}

fn array<'a>(value: &'a Json, key: &str) -> Result<&'a [Json], String> {
    value
        .get(key)
        .and_then(Json::as_array)
        .ok_or_else(|| format!("missing metadata array {key}"))
}

fn string<'a>(value: &'a Json, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Json::as_str)
        .ok_or_else(|| format!("missing metadata string {key}"))
}

fn strings(values: &[Json]) -> Result<Vec<String>, String> {
    values
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or("non-string metadata array element".into())
        })
        .collect()
}

fn discover(metadata: &Json, requested: &BTreeSet<String>) -> Result<Selection, String> {
    let ids: BTreeSet<_> = strings(array(metadata, "workspace_members")?)?
        .into_iter()
        .collect();
    let mut seen = BTreeSet::new();
    let mut targets = Vec::new();
    let mut missing = Vec::new();
    for package in array(metadata, "packages")? {
        if !ids.contains(string(package, "id")?) {
            continue;
        }
        let name = string(package, "name")?;
        if !requested.is_empty() && !requested.contains(name) {
            continue;
        }
        if !seen.insert(name.to_owned()) {
            return Err(format!("ambiguous workspace package {name}"));
        }
        let before = targets.len();
        for target in array(package, "targets")? {
            if !array(target, "kind")?
                .iter()
                .any(|v| v.as_str() == Some("bench"))
            {
                continue;
            }
            let features = match target.get("required-features") {
                Some(value) => strings(value.as_array().ok_or("invalid required-features")?)?,
                None => Vec::new(),
            };
            targets.push(Target {
                package: name.to_owned(),
                name: string(target, "name")?.to_owned(),
                features,
            });
        }
        if targets.len() == before {
            missing.push(name.to_owned());
        }
    }
    if requested.is_empty() && seen.len() != ids.len() {
        return Err("workspace members missing from Cargo metadata".into());
    }
    if let Some(unknown) = requested.difference(&seen).next() {
        return Err(format!("unknown workspace package {unknown}"));
    }
    targets.sort();
    missing.sort();
    Ok(Selection {
        targets,
        missing,
        members: seen.len(),
    })
}

fn cargo() -> Command {
    Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
}

fn command_text(mut cmd: Command) -> Result<String, String> {
    let output = cmd.output().map_err(|e| format!("{cmd:?}: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "{cmd:?}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout).map_err(|e| e.to_string())
}

fn metadata(root: &Path) -> Result<Json, String> {
    let mut cmd = cargo();
    cmd.current_dir(root)
        .args(["metadata", "--locked", "--no-deps", "--format-version", "1"]);
    json::parse(&command_text(cmd)?)
}

#[derive(Clone, Debug, PartialEq)]
struct Measurement {
    case: String,
    kind: &'static str,
    metrics: BTreeMap<&'static str, f64>,
}

impl Measurement {
    fn json(&self) -> Json {
        let metrics = self
            .metrics
            .iter()
            .fold(Json::object(), |obj, (name, value)| obj.field(name, *value));
        Json::object()
            .field("case", self.case.clone())
            .field("kind", self.kind)
            .field("metrics", metrics)
    }
}

fn number(text: &str) -> Option<f64> {
    let value: f64 = text.parse().ok()?;
    (value.is_finite() && value >= 0.0).then_some(value)
}

fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.split_once(name)?.1.split_whitespace().next()
}

fn numeric_field(line: &str, name: &str, suffix: &str) -> Option<f64> {
    number(field(line, name)?.strip_suffix(suffix)?)
}

fn timing_ns(value: &str, unit: &str) -> Option<f64> {
    let scale = match unit {
        "ns" => 1.0,
        "us" | "µs" => 1e3,
        "ms" => 1e6,
        "s" => 1e9,
        _ => return None,
    };
    let value = number(value)? * scale;
    value.is_finite().then_some(value)
}

/// Normalize the two current in-house harnesses without inventing missing
/// statistics. Unrelated informational lines stay in the raw log.
fn parse_line(line: &str) -> Result<Option<Measurement>, String> {
    let line = line.trim();
    let mut metrics = BTreeMap::new();
    let missing = || format!("malformed benchmark row: {line}");
    let (case, kind) = if let Some((case, rest)) = line.split_once(" iters=") {
        if !rest.contains("mean=") && !rest.contains("allocs/op=") {
            return Ok(None);
        }
        let iterations = number(rest.split_whitespace().next().ok_or_else(missing)?)
            .filter(|n| *n > 0.0 && n.fract() == 0.0)
            .ok_or_else(missing)?;
        metrics.insert("iterations", iterations);
        if rest.contains("allocs/op=") {
            for (key, field) in [
                ("allocations_per_op", "allocs/op="),
                ("bytes_per_op", "bytes/op="),
                ("deallocations_per_op", "deallocs/op="),
            ] {
                metrics.insert(key, numeric_field(rest, field, "").ok_or_else(missing)?);
            }
            (case, "allocation")
        } else {
            for (key, field) in [
                ("mean_ns", "mean="),
                ("p50_ns", "p50="),
                ("p95_ns", "p95="),
                ("min_ns", "min="),
            ] {
                metrics.insert(key, numeric_field(rest, field, "ns").ok_or_else(missing)?);
            }
            let ops = rest
                .split_once('(')
                .and_then(|(_, v)| v.split_whitespace().next())
                .and_then(number)
                .ok_or_else(missing)?;
            if !rest.ends_with("ops/s)") {
                return Err(missing());
            }
            metrics.insert("ops_per_second", ops);
            (case, "timing")
        }
    } else if let Some((case, rest)) = line.split_once(" time: [") {
        let (interval, tail) = rest.split_once(']').ok_or_else(missing)?;
        let values: Vec<_> = interval.split_whitespace().collect();
        if values.len() != 6 {
            return Err(missing());
        }
        for (i, name) in ["min_ns", "median_ns", "max_ns"].iter().enumerate() {
            metrics.insert(
                *name,
                timing_ns(values[i * 2], values[i * 2 + 1]).ok_or_else(missing)?,
            );
        }
        let tail = tail
            .trim()
            .strip_prefix('(')
            .and_then(|v| v.strip_suffix(')'))
            .ok_or_else(missing)?;
        let fields: Vec<_> = tail.split_whitespace().collect();
        if fields.len() != 5 || fields[1] != "samples" || fields[2] != "x" || fields[4] != "iters" {
            return Err(missing());
        }
        for (name, value) in [("samples", fields[0]), ("iterations_per_sample", fields[3])] {
            metrics.insert(
                name,
                number(value)
                    .filter(|n| *n > 0.0 && n.fract() == 0.0)
                    .ok_or_else(missing)?,
            );
        }
        (case, "sampled_timing")
    } else {
        return Ok(None);
    };
    let case = case.trim();
    if case.is_empty() {
        return Err(missing());
    }
    Ok(Some(Measurement {
        case: case.to_owned(),
        kind,
        metrics,
    }))
}

fn parse_measurements(text: &str) -> (Vec<Measurement>, Vec<String>) {
    let mut rows = Vec::new();
    let mut errors = Vec::new();
    let mut seen = BTreeSet::new();
    for line in text.lines() {
        match parse_line(line) {
            Ok(Some(row)) => {
                if seen.insert((row.case.clone(), row.kind)) {
                    rows.push(row);
                } else {
                    errors.push(format!(
                        "duplicate benchmark case: {}/{}",
                        row.case, row.kind
                    ));
                }
            }
            Ok(None) => {}
            Err(error) => errors.push(error),
        }
    }
    (rows, errors)
}

struct Run {
    target: Target,
    repeat: usize,
    status: &'static str,
    exit_code: Option<i32>,
    wall_seconds: Option<f64>,
    stdout: String,
    stderr: String,
    measurements: Vec<Measurement>,
    notes: Vec<String>,
}

impl Run {
    fn new(target: Target, repeat: usize) -> Self {
        // Index-based log names do not depend on package names or paths.
        Self {
            target,
            repeat,
            status: "pending",
            exit_code: None,
            wall_seconds: None,
            stdout: String::new(),
            stderr: String::new(),
            measurements: Vec::new(),
            notes: Vec::new(),
        }
    }

    fn json(&self) -> Json {
        self.target
            .json()
            .field("repetition", self.repeat)
            .field("status", self.status)
            .field("exit_code", self.exit_code)
            .field("wall_seconds_including_cargo", self.wall_seconds)
            .field(
                "stdout_log",
                (!self.stdout.is_empty()).then_some(self.stdout.clone()),
            )
            .field(
                "stderr_log",
                (!self.stderr.is_empty()).then_some(self.stderr.clone()),
            )
            .field("notes", self.notes.clone())
            .field(
                "measurements",
                self.measurements
                    .iter()
                    .map(Measurement::json)
                    .collect::<Vec<_>>(),
            )
    }

    fn execute(
        &mut self,
        index: usize,
        root: &Path,
        out: &Path,
        options: &Options,
    ) -> Result<(), String> {
        let mut cmd = cargo();
        cmd.current_dir(root)
            .env("CARGO_TERM_COLOR", "never")
            .args(self.target.args(options));
        eprintln!(
            "[{}] {} (repeat {})",
            index + 1,
            self.target.label(),
            self.repeat
        );
        let start = Instant::now();
        let output = cmd.output();
        self.wall_seconds = Some(start.elapsed().as_secs_f64());
        let output = match output {
            Ok(output) => output,
            Err(error) => {
                self.status = "failed";
                self.notes.push(format!("cannot start Cargo: {error}"));
                return Ok(());
            }
        };
        self.exit_code = output.status.code();
        self.stdout = format!("logs/{index:04}.stdout.log");
        self.stderr = format!("logs/{index:04}.stderr.log");
        write_file(out.join(&self.stdout), &output.stdout)?;
        write_file(out.join(&self.stderr), &output.stderr)?;
        let text = String::from_utf8_lossy(&output.stdout);
        let (rows, errors) = parse_measurements(&text);
        self.measurements = rows;
        self.notes = errors;
        if self.target.package == "fission-static"
            && self.target.name == "scaling"
            && !self
                .measurements
                .iter()
                .any(|m| m.case.starts_with("binary_loading/"))
        {
            self.notes.push(
                "optional binary_loading cases not measured (corpus absent or no usable inputs)"
                    .into(),
            );
        }
        self.status = if !output.status.success() {
            self.notes
                .push("Cargo bench exited unsuccessfully; any rows are partial".into());
            "failed"
        } else if self.measurements.is_empty() {
            self.notes
                .push("no measured cases; smoke output is not performance data".into());
            "no_measurements"
        } else if self
            .notes
            .iter()
            .any(|n| n.starts_with("malformed") || n.starts_with("duplicate"))
        {
            "parse_error"
        } else {
            "measured"
        };
        eprintln!("  {}: {} rows", self.status, self.measurements.len());
        Ok(())
    }
}

fn write_file(path: PathBuf, content: impl AsRef<[u8]>) -> Result<(), String> {
    fs::write(&path, content).map_err(|e| format!("{}: {e}", path.display()))
}

fn csv_cell(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn results_csv(runs: &[Run]) -> String {
    let mut csv = String::from("package,target,repetition,status,case,kind,metric,value\n");
    for run in runs {
        for row in &run.measurements {
            for (key, value) in &row.metrics {
                let _ = writeln!(
                    csv,
                    "{},{},{},{},{},{},{},{}",
                    csv_cell(&run.target.package),
                    csv_cell(&run.target.name),
                    run.repeat,
                    run.status,
                    csv_cell(&row.case),
                    row.kind,
                    key,
                    value
                );
            }
        }
    }
    csv
}

fn checkpoint(out: &Path, selection: &Selection, runs: &[Run]) -> Result<(), String> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for run in runs {
        *counts.entry(run.status).or_default() += 1;
    }
    let counts = counts
        .into_iter()
        .fold(Json::object(), |obj, (key, n)| obj.field(key, n));
    let summary = Json::object()
        .field("schema_version", 1)
        .field("selected_packages", selection.members)
        .field("selected_targets", selection.targets.len())
        .field("missing_packages", selection.missing.clone())
        .field("status_counts", counts)
        .field("runs", runs.iter().map(Run::json).collect::<Vec<_>>());
    // Write each checkpoint under a temporary name before replacing the old
    // report. Raw logs are immutable per repetition.
    for (name, content) in [
        ("summary.json", summary.render()),
        ("results.csv", results_csv(runs)),
    ] {
        let temporary = out.join(format!("{name}.tmp"));
        write_file(temporary.clone(), content)?;
        fs::rename(&temporary, out.join(name)).map_err(|e| format!("checkpoint {name}: {e}"))?;
    }
    Ok(())
}

fn text_at(root: &Path, program: &str, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new(program);
    cmd.current_dir(root).args(args);
    command_text(cmd).map(|s| s.trim().to_owned())
}

fn cpu_name(root: &Path) -> Option<String> {
    if cfg!(target_os = "macos") {
        return text_at(root, "sysctl", &["-n", "machdep.cpu.brand_string"]).ok();
    }
    if cfg!(target_os = "linux") {
        let info = fs::read_to_string("/proc/cpuinfo").ok()?;
        return info.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            matches!(key.trim(), "model name" | "Hardware").then(|| value.trim().to_owned())
        });
    }
    None
}

fn run_inner(options: &Options) -> Result<bool, String> {
    // Cargo runs xtask from the workspace root; metadata supplies the
    // canonical root even if invoked from a member directory.
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let metadata = metadata(&cwd)?;
    let root = PathBuf::from(string(&metadata, "workspace_root")?);
    let selection = discover(&metadata, &options.packages)?;
    if options.list {
        for target in &selection.targets {
            println!("{}", target.label());
        }
        for package in &selection.missing {
            eprintln!("missing benchmark target: {package}");
        }
        println!(
            "{} targets across {} selected packages; {} missing",
            selection.targets.len(),
            selection.members,
            selection.missing.len()
        );
        return Ok(!selection.targets.is_empty() && selection.missing.is_empty());
    }

    let commit = text_at(&root, "git", &["rev-parse", "HEAD"])?;
    let dirty = !text_at(
        &root,
        "git",
        &["status", "--porcelain", "--untracked-files=normal"],
    )?
    .is_empty();
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_millis();
    let out = options.out.clone().unwrap_or_else(|| {
        root.join("target/microbench")
            .join(format!("{millis}-{}", std::process::id()))
    });
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    // Refuse to overwrite a previous baseline, including an incomplete one.
    fs::create_dir(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    fs::create_dir(out.join("logs")).map_err(|e| e.to_string())?;
    let mut version = cargo();
    version.arg("--version");
    let manifest = Json::object()
        .field("schema_version", 1)
        .field("started_unix_ms", millis.to_string())
        .field("commit", commit)
        .field("dirty_worktree", dirty)
        .field("profile", options.profile.clone())
        .field("repetitions", options.repeat)
        .field("cargo_jobs", options.jobs)
        .field("target_execution", "sequential")
        .field("host_os", std::env::consts::OS)
        .field("host_arch", std::env::consts::ARCH)
        .field("host_cpu", cpu_name(&root))
        .field("host_parallelism", std::thread::available_parallelism().ok().map(|n| n.get()))
        .field("rustc_version", text_at(&root, "rustc", &["-vV"])?)
        .field("cargo_version", command_text(version)?.trim().to_owned())
        .field("pe_corpus_configured", std::env::var_os("FISSION_BENCH_PE_CORPUS").is_some())
        .field(
            "selected_targets",
            selection
                .targets
                .iter()
                .map(|target| target.json().field("cargo_args", target.args(options)))
                .collect::<Vec<_>>(),
        )
        .field("missing_packages", selection.missing.clone())
        .field("timing_note", "per-case timings are emitted by the harness; command wall time includes Cargo and possible compilation");
    write_file(out.join("manifest.json"), manifest.render())?;
    let mut runs = Vec::new();
    for repeat in 1..=options.repeat {
        for target in &selection.targets {
            runs.push(Run::new(target.clone(), repeat));
        }
    }
    checkpoint(&out, &selection, &runs)?;
    for index in 0..runs.len() {
        runs[index].execute(index, &root, &out, options)?;
        checkpoint(&out, &selection, &runs)?;
    }
    let success = !runs.is_empty()
        && selection.missing.is_empty()
        && runs.iter().all(|run| run.status == "measured");
    println!("benchmark reports: {}", out.display());
    Ok(success)
}

pub fn run(options: &Options) -> ExitCode {
    if options.help {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match run_inner(options) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("benchmark runner: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_bound_jobs_and_repetitions() {
        let options =
            Options::parse(&["-p".into(), "xtask".into(), "--repeat".into(), "3".into()]).unwrap();
        assert_eq!(options.repeat, 3);
        assert!(options.packages.contains("xtask"));
        for args in [["--jobs", "5"], ["--repeat", "0"], ["--profile", "dev"]] {
            assert!(Options::parse(&args.map(str::to_owned)).is_err());
        }
    }

    #[test]
    fn metadata_selects_workspace_benches_and_reports_missing() {
        let metadata = json::parse(r#"{
          "workspace_members":["a","b","c"],
          "packages":[
            {"id":"a","name":"one","targets":[{"name":"lib","kind":["lib"]},{"name":"throughput","kind":["bench"],"required-features":["bench"]}]},
            {"id":"b","name":"two","targets":[]},
            {"id":"c","name":"three","targets":[{"name":"scaling","kind":["bench"]}]},
            {"id":"d","name":"external","targets":[{"name":"throughput","kind":["bench"]}]}
          ]}"#).unwrap();
        let all = discover(&metadata, &BTreeSet::new()).unwrap();
        assert_eq!(all.members, 3);
        assert_eq!(all.missing, ["two"]);
        assert_eq!(all.targets.len(), 2);
        assert_eq!(all.targets[0].features, ["bench"]);
        assert_eq!(all.targets[1].name, "scaling");
        let selected = discover(&metadata, &BTreeSet::from(["three".to_owned()])).unwrap();
        assert_eq!(selected.targets.len(), 1);
        assert!(discover(&metadata, &BTreeSet::from(["external".to_owned()])).is_err());
    }

    #[test]
    fn parses_throughput_allocation_and_static_scaling() {
        let input = "decode    iters=100    mean=  23ns p50=  21ns p95=  30ns min=  17ns (  12345.6 ops/s)\n\
alloc_decode iters=20 allocs/op=   1.25 bytes/op=  40.0 deallocs/op= 1.0\n\
cfg/64 time: [1.0 ns 2.5 us 3.0 ms]  (30 samples x 100 iters)\n\
smoke: ok";
        let (rows, errors) = parse_measurements(input);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].metrics["p95_ns"], 30.0);
        assert_eq!(rows[0].metrics["ops_per_second"], 12345.6);
        assert_eq!(rows[1].metrics["allocations_per_op"], 1.25);
        assert_eq!(rows[2].metrics["median_ns"], 2500.0);
        assert_eq!(rows[2].metrics["max_ns"], 3e6);
        assert!(!rows[2].metrics.contains_key("p95_ns"));
    }

    #[test]
    fn malformed_duplicate_and_smoke_rows_are_not_successful_data() {
        let row = "alloc_x iters=1 allocs/op=1 bytes/op=2 deallocs/op=1";
        let (rows, errors) =
            parse_measurements(&format!("{row}\n{row}\nx iters=3 mean=oops\nonly: ok"));
        assert_eq!(rows.len(), 1);
        assert_eq!(errors.len(), 2);
        assert!(parse_measurements("only: ok").0.is_empty());
    }

    #[test]
    fn csv_escapes_fields_and_keeps_missing_metrics_absent() {
        let mut run = Run::new(
            Target {
                package: "crate".into(),
                name: "scaling".into(),
                features: vec![],
            },
            1,
        );
        run.status = "measured";
        run.measurements =
            parse_measurements("a,\"b\" time: [1 ns 2 ns 3 ns] (30 samples x 1 iters)").0;
        let csv = results_csv(&[run]);
        assert!(csv.contains("\"a,\"\"b\"\"\""));
        assert!(csv.contains("median_ns,2"));
        assert!(!csv.contains("p95_ns"));
    }
}

pub fn dispatch(args: &[String]) -> ExitCode {
    if matches!(
        args.first().map(String::as_str),
        Some("validate" | "diff" | "gate" | "history" | "report")
    ) {
        return match compare::command(args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("benchmark report: {error}");
                ExitCode::FAILURE
            }
        };
    }
    match Options::parse(args) {
        Ok(options) => run(&options),
        Err(message) => {
            eprintln!("error: {message}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
