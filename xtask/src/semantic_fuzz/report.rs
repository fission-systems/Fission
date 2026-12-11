//! Results on disk (`results.tsv`), the metrics computed from them, and the
//! self-test that measures whether the harness catches known-wrong code.
//!
//! Every rate is printed with its numerator and denominator, and the cases
//! left out of a denominator are counted by reason: a sampled run that found
//! no difference is evidence about the cases it ran, not a proof.

use super::case::{CaseSpec, VERDICTS, Verdict};
use super::csource;
use super::json::Json;
use super::mutate::{self, OPERATORS};
use super::pipeline::{self, CaseResult, Settings, Source};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

pub const TSV_HEADER: &str =
    "id\tverdict\tstage\tsignature\tculprits\tinternal_verify\tmillis\tretained\tdetail";

fn clean(text: &str) -> String {
    text.replace(['\t', '\n', '\r'], " ")
}

pub fn tsv_line(result: &CaseResult, retained: bool) -> String {
    let internal: Vec<String> = result
        .internal_verify
        .iter()
        .map(|(function, verdict)| format!("{function}={verdict}"))
        .collect();
    [
        result.spec.id(),
        result.verdict.name().to_string(),
        result.stage.to_string(),
        clean(&result.signature()),
        result.culprits.join(","),
        clean(&internal.join("; ")),
        result.millis.to_string(),
        if retained { "yes" } else { "no" }.to_string(),
        clean(&result.detail),
    ]
    .join("\t")
}

/// One line of `results.tsv`.
#[derive(Clone, Debug)]
pub struct Row {
    pub spec: CaseSpec,
    pub verdict: Verdict,
    pub signature: String,
    pub culprits: Vec<String>,
    pub millis: u64,
    pub retained: bool,
}

pub fn read_tsv(path: &Path) -> Result<Vec<Row>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    parse_tsv(&text)
}

pub fn parse_tsv(text: &str) -> Result<Vec<Row>, String> {
    text.lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            if fields.len() < 8 {
                return Err(format!("malformed results line: {line}"));
            }
            Ok(Row {
                spec: CaseSpec::parse(fields[0])?,
                verdict: Verdict::parse(fields[1])
                    .ok_or_else(|| format!("unknown verdict {}", fields[1]))?,
                signature: fields[3].to_string(),
                culprits: fields[4]
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect(),
                millis: fields[6].parse().unwrap_or(0),
                retained: fields[7] == "yes",
            })
        })
        .collect()
}

/// Metrics over one run.
#[derive(Debug, Default)]
pub struct Summary {
    pub total: usize,
    pub by_verdict: BTreeMap<Verdict, usize>,
    /// (verdict, signature) -> (count, first case id).
    pub signatures: BTreeMap<(Verdict, String), (usize, String)>,
    /// Matrix cell (compiler-opt-arch-stripping) -> verdict counts.
    pub cells: BTreeMap<String, BTreeMap<Verdict, usize>>,
    pub culprits: BTreeMap<String, usize>,
    pub median_millis: u64,
    pub retained: usize,
    pub wall: Duration,
}

/// Cases that test the decompiler: a valid program the harness could run.
fn is_valid(verdict: Verdict) -> bool {
    !matches!(
        verdict,
        Verdict::InvalidTestCase
            | Verdict::InfrastructureFailure
            | Verdict::Unsupported
            | Verdict::OriginalExecutionFailure
    )
}

/// Cases where the decompiled C was compiled, linked and executed.
fn executed(verdict: Verdict) -> bool {
    matches!(
        verdict,
        Verdict::Equivalent
            | Verdict::SemanticMismatch
            | Verdict::ReconstructedExecutionFailure
            | Verdict::Timeout
    )
}

pub fn summarize(rows: &[Row], wall: Duration) -> Summary {
    let mut summary = Summary {
        total: rows.len(),
        wall,
        ..Summary::default()
    };
    let mut millis: Vec<u64> = Vec::new();
    for row in rows {
        *summary.by_verdict.entry(row.verdict).or_default() += 1;
        let cell = format!(
            "{}-{}-{}-{}",
            row.spec.compiler.name(),
            row.spec.opt.name(),
            row.spec.arch.name(),
            if row.spec.stripped {
                "stripped"
            } else {
                "unstripped"
            }
        );
        *summary
            .cells
            .entry(cell)
            .or_default()
            .entry(row.verdict)
            .or_default() += 1;
        if row.verdict != Verdict::Equivalent {
            let entry = summary
                .signatures
                .entry((row.verdict, row.signature.clone()))
                .or_insert((0, row.spec.id()));
            entry.0 += 1;
        }
        for culprit in &row.culprits {
            *summary.culprits.entry(culprit.clone()).or_default() += 1;
        }
        millis.push(row.millis);
        summary.retained += usize::from(row.retained);
    }
    millis.sort_unstable();
    summary.median_millis = millis.get(millis.len() / 2).copied().unwrap_or(0);
    summary
}

fn ratio(numerator: usize, denominator: usize) -> String {
    if denominator == 0 {
        format!("{numerator}/0 (no denominator)")
    } else {
        format!(
            "{numerator}/{denominator} ({:.1}%)",
            100.0 * numerator as f64 / denominator as f64
        )
    }
}

impl Summary {
    fn count(&self, verdict: Verdict) -> usize {
        self.by_verdict.get(&verdict).copied().unwrap_or(0)
    }

    fn sum(&self, keep: impl Fn(Verdict) -> bool) -> usize {
        self.by_verdict
            .iter()
            .filter(|(v, _)| keep(**v))
            .map(|(_, n)| n)
            .sum()
    }

    pub fn to_json(&self) -> Json {
        let valid = self.sum(is_valid);
        let ran = self.sum(executed);
        let equivalent = self.count(Verdict::Equivalent);
        let mut verdicts = Json::object();
        for verdict in VERDICTS {
            verdicts = verdicts.field(verdict.name(), self.count(verdict));
        }
        Json::object()
            .field("cases", self.total)
            .field("verdicts", verdicts)
            .field(
                "denominators",
                Json::object()
                    .field("valid_cases", valid)
                    .field("valid_definition", "all cases but InvalidTestCase, OriginalExecutionFailure, Unsupported, InfrastructureFailure")
                    .field("executed_reconstructions", ran)
                    .field("executed_definition", "Equivalent + SemanticMismatch + ReconstructedExecutionFailure + Timeout"),
            )
            .field("equivalent_of_valid", ratio(equivalent, valid))
            .field("equivalent_of_executed", ratio(equivalent, ran))
            .field("behavioral_differences", self.sum(Verdict::is_behavioral_defect))
            .field(
                "distinct_failures",
                Json::Array(
                    self.signatures
                        .iter()
                        .map(|((verdict, signature), (count, example))| {
                            Json::object()
                                .field("verdict", verdict.name())
                                .field("signature", signature.as_str())
                                .field("cases", *count)
                                .field("example", example.as_str())
                        })
                        .collect(),
                ),
            )
            .field(
                "cells",
                Json::Object(
                    self.cells
                        .iter()
                        .map(|(cell, counts)| {
                            let mut object = Json::object();
                            for (verdict, count) in counts {
                                object = object.field(verdict.name(), *count);
                            }
                            (cell.clone(), object)
                        })
                        .collect(),
                ),
            )
            .field("median_case_millis", self.median_millis)
            .field("wall_seconds", self.wall.as_secs())
            .field("note", "sampled differential testing: equivalence on these inputs is evidence, not a proof")
    }

    pub fn to_text(&self, run_dir: &Path) -> String {
        let valid = self.sum(is_valid);
        let ran = self.sum(executed);
        let equivalent = self.count(Verdict::Equivalent);
        let mut out = format!(
            "semantic-fuzz: {} cases ({})\n\n",
            self.total,
            run_dir.display()
        );
        for verdict in VERDICTS {
            let count = self.count(verdict);
            if count > 0 {
                out.push_str(&format!("  {:<31} {count}\n", verdict.name()));
            }
        }
        out.push_str(&format!(
            "\n  equivalent / valid cases          {}\n  equivalent / executed reconstructions {}\n",
            ratio(equivalent, valid),
            ratio(equivalent, ran)
        ));
        out.push_str(&format!(
            "  excluded from \"valid\": {} invalid, {} original failed, {} unsupported, {} infrastructure\n",
            self.count(Verdict::InvalidTestCase),
            self.count(Verdict::OriginalExecutionFailure),
            self.count(Verdict::Unsupported),
            self.count(Verdict::InfrastructureFailure)
        ));
        if self.cells.len() > 1 {
            out.push_str("\nby matrix cell:\n");
            for (cell, counts) in &self.cells {
                let parts: Vec<String> = counts
                    .iter()
                    .map(|(v, n)| format!("{} {n}", v.name()))
                    .collect();
                out.push_str(&format!("  {cell}: {}\n", parts.join(", ")));
            }
        }
        if !self.signatures.is_empty() {
            out.push_str(&format!(
                "\n{} distinct failures (verdict | stage | signature: cases, example):\n",
                self.signatures.len()
            ));
            let mut sorted: Vec<_> = self.signatures.iter().collect();
            sorted.sort_by(|a, b| b.1.0.cmp(&a.1.0));
            for ((_, signature), (count, example)) in sorted.iter().take(25) {
                out.push_str(&format!(
                    "  {count:>4}  {signature}\n        e.g. {example}\n"
                ));
            }
        }
        if !self.culprits.is_empty() {
            let names: Vec<String> = self
                .culprits
                .iter()
                .map(|(name, n)| format!("{name} ({n})"))
                .collect();
            out.push_str(&format!("\nlocalized to: {}\n", names.join(", ")));
        }
        out.push_str(&format!(
            "\n{} case directories kept under cases/ (the rest are summarized in records/)\nmedian case time {} ms",
            self.retained, self.median_millis
        ));
        if self.wall > Duration::ZERO {
            out.push_str(&format!(", wall {} s", self.wall.as_secs()));
        }
        out.push_str("\nsampled differential testing: equivalence on these inputs is evidence, not a proof\n");
        out
    }
}

/// The self-test of one case.
#[derive(Debug, Default)]
pub struct SelfTestCase {
    pub id: String,
    /// Why the case could not be used (its round trip was not Equivalent).
    pub skipped: Option<String>,
    /// Control name -> passed.
    pub controls: Vec<(&'static str, bool, String)>,
    /// (operator, line in the decompiled C, outcome) for each mutant:
    /// detected, timed out, survived, or excluded because it did not compile.
    pub mutants: Vec<(&'static str, usize, MutantOutcome)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MutantOutcome {
    Detected,
    DetectedByTimeout,
    Survived,
    DoesNotCompile,
    /// The sandbox or a tool failed: the mutant was not tested.
    NotRun,
}

impl SelfTestCase {
    pub fn summary(&self) -> String {
        if let Some(reason) = &self.skipped {
            return format!("skipped ({reason})");
        }
        let controls = self.controls.iter().filter(|c| c.1).count();
        let detected = self
            .mutants
            .iter()
            .filter(|m| {
                matches!(
                    m.2,
                    MutantOutcome::Detected | MutantOutcome::DetectedByTimeout
                )
            })
            .count();
        let compiled = self
            .mutants
            .iter()
            .filter(|m| !matches!(m.2, MutantOutcome::DoesNotCompile | MutantOutcome::NotRun))
            .count();
        format!(
            "controls {controls}/{} passed, mutants detected {detected}/{compiled}",
            self.controls.len()
        )
    }
}

/// Runs the controls and mutants on one case.
pub fn self_test_case(
    settings: &Settings,
    spec: CaseSpec,
    dir: &Path,
    mutants_per_operator: usize,
) -> SelfTestCase {
    let mut outcome = SelfTestCase {
        id: spec.id(),
        ..SelfTestCase::default()
    };
    let _ = fs::remove_dir_all(dir);
    if fs::create_dir_all(dir).is_err() {
        outcome.skipped = Some("cannot create the case directory".into());
        return outcome;
    }
    let mut result = CaseResult::new(spec);
    let Some(prepared) = pipeline::prepare(settings, spec, dir, &Source::Generate, &mut result)
    else {
        outcome.skipped = Some(result.verdict.name().to_string());
        return outcome;
    };
    let decompiled = match pipeline::decompile(settings, &prepared) {
        Ok(text) => text,
        Err((verdict, _)) => {
            outcome.skipped = Some(verdict.name().to_string());
            return outcome;
        }
    };
    let first = pipeline::reconstruct_and_run(settings, &prepared, &decompiled, "recon", None);
    if first.verdict != Verdict::Equivalent {
        outcome.skipped = Some(first.verdict.name().to_string());
        return outcome;
    }

    // Control 1: the same reconstruction again gives the same verdict
    // (the comparison is deterministic).
    let again = pipeline::reconstruct_and_run(settings, &prepared, &decompiled, "identity", None);
    outcome.controls.push((
        "identity",
        again.verdict == Verdict::Equivalent,
        again.detail,
    ));

    // Control 2: substituting the original source of the targets, through
    // the same link-level path, is Equivalent (the substitution itself does
    // not change behavior).
    let names: BTreeSet<String> = prepared.targets.iter().map(|t| t.name.clone()).collect();
    let control = csource::only_definitions(&prepared.source, &names).and_then(|text| {
        let object = prepared.paths.file("control.o");
        let mut flags = pipeline::original_flags(&settings.tools, spec.opt);
        flags.extend(pipeline::reconstruction_flags(settings).into_iter().skip(1));
        pipeline::compile_object(
            settings,
            spec.compiler,
            &flags,
            &text,
            &prepared.paths.file("control.c"),
            &object,
        )?;
        let weak = prepared.paths.file("control.weak.o");
        pipeline::weaken(settings, &object, &weak)?;
        Ok(pipeline::reconstruct_and_run(
            settings,
            &prepared,
            "",
            "control",
            Some((&prepared.rest_object, &weak)),
        ))
    });
    match control {
        Ok(run) => outcome.controls.push((
            "source-substitution",
            run.verdict == Verdict::Equivalent,
            run.detail,
        )),
        Err(error) => outcome.controls.push(("source-substitution", false, error)),
    }

    // Mutants: known-wrong edits of the decompiled C must not be Equivalent.
    for operator in OPERATORS {
        let sites = mutate::pick(&mutate::sites(&decompiled, operator), mutants_per_operator);
        for (index, site) in sites.iter().enumerate() {
            let tag = format!("mutant_{}_{index}", operator.name());
            let run = pipeline::reconstruct_and_run(
                settings,
                &prepared,
                &site.apply(&decompiled),
                &tag,
                None,
            );
            let result = match run.verdict {
                Verdict::Equivalent => MutantOutcome::Survived,
                Verdict::Timeout => MutantOutcome::DetectedByTimeout,
                Verdict::RecompilationFailure => MutantOutcome::DoesNotCompile,
                Verdict::InfrastructureFailure | Verdict::Unsupported => MutantOutcome::NotRun,
                _ => MutantOutcome::Detected,
            };
            outcome
                .mutants
                .push((operator.name(), site.line(&decompiled), result));
        }
    }
    outcome
}

/// Totals over every case of a self-test.
#[derive(Debug, Default)]
pub struct SelfTest {
    pub cases: usize,
    pub skipped: BTreeMap<String, usize>,
    pub controls_passed: usize,
    pub controls_failed: usize,
    pub control_failures: Vec<String>,
    /// operator -> (detected, by timeout, survived, does not compile)
    pub operators: BTreeMap<&'static str, [usize; 5]>,
    /// `case operator file:line` of every surviving mutant, to inspect.
    pub survivors: Vec<String>,
}

impl SelfTest {
    pub fn add(&mut self, case: SelfTestCase) {
        self.cases += 1;
        if let Some(reason) = case.skipped {
            *self.skipped.entry(reason).or_default() += 1;
            return;
        }
        for (name, passed, detail) in case.controls {
            if passed {
                self.controls_passed += 1;
            } else {
                self.controls_failed += 1;
                self.control_failures
                    .push(format!("{} {name}: {detail}", case.id));
            }
        }
        for (operator, line, result) in case.mutants {
            if result == MutantOutcome::Survived {
                self.survivors
                    .push(format!("{} {operator} recon.dec.c:{line}", case.id));
            }
            let slot = match result {
                MutantOutcome::Detected => 0,
                MutantOutcome::DetectedByTimeout => 1,
                MutantOutcome::Survived => 2,
                MutantOutcome::DoesNotCompile => 3,
                MutantOutcome::NotRun => 4,
            };
            self.operators.entry(operator).or_default()[slot] += 1;
        }
    }

    fn totals(&self) -> [usize; 5] {
        let mut totals = [0; 5];
        for counts in self.operators.values() {
            for (total, count) in totals.iter_mut().zip(counts) {
                *total += count;
            }
        }
        totals
    }

    pub fn to_json(&self) -> Json {
        let [detected, timeout, survived, broken, not_run] = self.totals();
        Json::object()
            .field("cases", self.cases)
            .field("used_cases", self.cases - self.skipped.values().sum::<usize>())
            .field(
                "skipped",
                Json::Object(self.skipped.iter().map(|(k, v)| (k.clone(), Json::from(*v))).collect()),
            )
            .field("controls_passed", self.controls_passed)
            .field("controls_failed", self.controls_failed)
            .field("control_failures", self.control_failures.clone())
            .field("mutation_detection_rate", ratio(detected + timeout, detected + timeout + survived))
            .field("mutants_detected", detected)
            .field("mutants_detected_by_timeout", timeout)
            .field("mutants_survived", survived)
            .field("mutants_not_compiling_excluded", broken)
            .field("mutants_not_run_excluded", not_run)
            .field(
                "operators",
                Json::Object(
                    self.operators
                        .iter()
                        .map(|(name, [d, t, s, b, n])| {
                            (
                                name.to_string(),
                                Json::object()
                                    .field("detected", *d)
                                    .field("detected_by_timeout", *t)
                                    .field("survived", *s)
                                    .field("does_not_compile", *b)
                                    .field("not_run", *n),
                            )
                        })
                        .collect(),
                ),
            )
            .field("survivors", self.survivors.clone())
            .field("note", "a surviving mutant may be an equivalent mutant (an edit that changes no behavior on this input)")
    }

    pub fn to_text(&self) -> String {
        let [detected, timeout, survived, broken, not_run] = self.totals();
        let used = self.cases - self.skipped.values().sum::<usize>();
        let mut out = format!(
            "semantic-fuzz self-test: {used} of {} cases round-tripped as Equivalent and were used\n",
            self.cases
        );
        if !self.skipped.is_empty() {
            let parts: Vec<String> = self
                .skipped
                .iter()
                .map(|(k, v)| format!("{k} {v}"))
                .collect();
            out.push_str(&format!("  not used: {}\n", parts.join(", ")));
        }
        out.push_str(&format!(
            "  controls passed {}\n",
            ratio(
                self.controls_passed,
                self.controls_passed + self.controls_failed
            )
        ));
        for failure in &self.control_failures {
            out.push_str(&format!("    FAILED {failure}\n"));
        }
        out.push_str(&format!(
            "  mutation detection rate {} ({timeout} of them by timeout; {broken} mutants did not compile and {not_run} could not be run, all excluded)\n",
            ratio(detected + timeout, detected + timeout + survived)
        ));
        for (name, [d, t, s, b, _]) in &self.operators {
            out.push_str(&format!(
                "    {name:<12} detected {} of {}, not compiling {b}\n",
                d + t,
                d + t + s
            ));
        }
        out.push_str("  a surviving mutant may be equivalent on this input; survivors are listed per operator above\n");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::semantic_fuzz::case::{Arch, Compiler, Opt, Profile};

    fn row(seed: u32, verdict: Verdict, signature: &str) -> Row {
        Row {
            spec: CaseSpec {
                profile: Profile::Scalar,
                seed,
                compiler: Compiler::Gcc,
                opt: Opt::O0,
                arch: Arch::X86_64,
                stripped: false,
            },
            verdict,
            signature: signature.into(),
            culprits: Vec::new(),
            millis: u64::from(seed),
            retained: false,
        }
    }

    #[test]
    fn rates_have_denominators_and_exclusions_are_counted() {
        let rows = [
            row(1, Verdict::Equivalent, ""),
            row(2, Verdict::Equivalent, ""),
            row(3, Verdict::RecompilationFailure, "a"),
            row(4, Verdict::RecompilationFailure, "a"),
            row(5, Verdict::SemanticMismatch, "b"),
            row(6, Verdict::InvalidTestCase, "c"),
            row(7, Verdict::Unsupported, "d"),
        ];
        let summary = summarize(&rows, Duration::ZERO);
        let json = summary.to_json().render_compact();
        assert!(json.contains(r#""valid_cases":5"#), "{json}");
        assert!(json.contains(r#""executed_reconstructions":3"#), "{json}");
        assert!(
            json.contains(r#""equivalent_of_valid":"2/5 (40.0%)""#),
            "{json}"
        );
        assert!(json.contains(r#""behavioral_differences":1"#), "{json}");
        assert_eq!(summary.signatures.len(), 4);
        assert_eq!(
            summary.signatures[&(Verdict::RecompilationFailure, "a".to_string())].0,
            2
        );
        let text = summary.to_text(Path::new("/r"));
        assert!(text.contains("1 invalid"), "{text}");
        assert!(text.contains("not a proof"));
    }

    #[test]
    fn an_empty_run_reports_no_denominator_rather_than_a_rate() {
        assert_eq!(ratio(0, 0), "0/0 (no denominator)");
    }

    #[test]
    fn results_lines_round_trip() {
        let mut result = CaseResult::new(row(9, Verdict::SemanticMismatch, "").spec);
        result.verdict = Verdict::SemanticMismatch;
        result.stage = "execute-reconstructed";
        result.detail = "expected `a`,\tgot `b`".into();
        result.culprits = vec!["func_1".into(), "func_4".into()];
        let text = format!("{TSV_HEADER}\n{}\n", tsv_line(&result, true));
        let rows = parse_tsv(&text).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].verdict, Verdict::SemanticMismatch);
        assert_eq!(rows[0].culprits, ["func_1", "func_4"]);
        assert!(rows[0].retained);
    }
}
