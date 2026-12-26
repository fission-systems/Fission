use super::analyze_source_text;
use super::engine::SastQuery;
use super::ir::Language;
use super::model::{ResultTier, SastReport};

fn checks<'a>(report: &'a SastReport, check: &str) -> Vec<&'a super::model::CheckResult> {
    report
        .results
        .iter()
        .filter(|result| result.check == check)
        .collect()
}

#[test]
fn c_command_from_source_is_a_lead() {
    let source = r#"
int main(void) {
    char buf[64];
    fgets(buf, 64, stdin);
    system(buf);
    return 0;
}
"#;
    let report = analyze_source_text("test.c", source, Language::C, &SastQuery::default());
    let result = report
        .results
        .iter()
        .find(|result| result.check == "command-from-input")
        .expect("command-from-input result");
    assert_eq!(result.tier, ResultTier::Lead);
    assert_eq!(result.sink, "system");
    assert_eq!(result.location.line, Some(5));
}

#[test]
fn c_literal_command_and_fitting_copy_are_suppressed() {
    let source = r#"
void ok(void) {
    char buf[16];
    strcpy(buf, "hi");
    system(buf);
}
void bad(void) {
    char buf[4];
    strcpy(buf, "a much longer command");
    system(buf);
}
"#;
    let report = analyze_source_text("test.c", source, Language::C, &SastQuery::default());
    let commands: Vec<_> = checks(&report, "command-from-input");
    assert!(commands.is_empty(), "{:?}", report.results);
    let not_literal: Vec<_> = checks(&report, "command-not-literal");
    assert!(
        not_literal
            .iter()
            .any(|result| result.function.as_deref() == Some("bad")),
        "{:?}",
        report.results
    );
    let unbounded: Vec<_> = checks(&report, "stack-copy-unbounded");
    assert!(
        unbounded
            .iter()
            .any(|result| result.function.as_deref() == Some("bad")),
        "{:?}",
        report.results
    );
}

#[test]
fn c_unbounded_copy_from_parameter_into_frame_buffer() {
    let source = r#"
void copy(char *src) {
    char buf[32];
    strcpy(buf, src);
}
"#;
    let report = analyze_source_text("test.c", source, Language::C, &SastQuery::default());
    let result = checks(&report, "stack-copy-unbounded")
        .into_iter()
        .find(|result| result.tier == ResultTier::Lead)
        .expect("stack-copy-unbounded");
    assert_eq!(result.slots, vec![0, 1]);
}

#[test]
fn c_bounded_copy_length_over_frame_room() {
    let source = r#"
void copy(char *src) {
    char buf[8];
    strncpy(buf, src, 16);
}
"#;
    let report = analyze_source_text("test.c", source, Language::C, &SastQuery::default());
    let result = checks(&report, "stack-copy-length")
        .into_iter()
        .find(|result| result.tier == ResultTier::Lead)
        .expect("stack-copy-length");
    assert_eq!(result.basis, "constant_length_exceeds_frame_room");
}

#[test]
fn c_format_string_checks_literal_and_variable() {
    let source = r#"
void good(const char *x) {
    printf("value=%s", x);
    const char *fmt = "%s";
    printf(fmt, x);
}
void bad(const char *fmt) {
    printf(fmt);
}
"#;
    let report = analyze_source_text("test.c", source, Language::C, &SastQuery::default());
    let results: Vec<_> = checks(&report, "format-not-literal");
    assert_eq!(results.len(), 1, "{:?}", report.results);
    assert_eq!(results[0].function.as_deref(), Some("bad"));
}

#[test]
fn c_interprocedural_parameter_taint() {
    let source = r#"
void run_cmd(char *cmd) {
    system(cmd);
}
int main(void) {
    char path[64];
    fgets(path, 64, stdin);
    run_cmd(path);
    return 0;
}
"#;
    let report = analyze_source_text("test.c", source, Language::C, &SastQuery::default());
    let result = checks(&report, "command-from-input")
        .into_iter()
        .find(|result| result.tier == ResultTier::Lead)
        .expect("command-from-input");
    assert_eq!(result.function.as_deref(), Some("run_cmd"));
}

#[test]
fn c_gets_fires_dangerous_and_unbounded_checks() {
    let source = r#"
void f(void) {
    char buf[16];
    gets(buf);
}
"#;
    let report = analyze_source_text("test.c", source, Language::C, &SastQuery::default());
    assert!(!checks(&report, "dangerous-routine").is_empty());
    let unbounded = checks(&report, "stack-copy-unbounded");
    assert!(
        unbounded
            .iter()
            .any(|result| result.tier == ResultTier::Lead),
        "{:?}",
        report.results
    );
}

#[test]
fn python_command_from_input() {
    let source = r#"
import os

def run():
    cmd = input()
    os.system(cmd)
"#;
    let report = analyze_source_text("test.py", source, Language::Python, &SastQuery::default());
    let result = checks(&report, "command-from-input")
        .into_iter()
        .find(|result| result.tier == ResultTier::Lead)
        .expect("python command-from-input");
    assert_eq!(result.sink, "system");
    assert_eq!(result.location.line, Some(6));
}

#[test]
fn python_literal_command_is_suppressed() {
    let source = r#"
import os
def run():
    os.system("ls -la")
"#;
    let report = analyze_source_text("test.py", source, Language::Python, &SastQuery::default());
    assert!(checks(&report, "command-not-literal").is_empty());
    assert!(checks(&report, "command-from-input").is_empty());
}

#[test]
fn rust_method_chain_preserves_source_taint() {
    let source = r#"
fn run() {
    let cmd = std::env::var("CMD").unwrap();
    system(cmd);
}
"#;
    let report = analyze_source_text("test.rs", source, Language::Rust, &SastQuery::default());
    let result = checks(&report, "command-from-input")
        .into_iter()
        .find(|result| result.tier == ResultTier::Lead)
        .expect("rust command-from-input");
    assert_eq!(result.location.line, Some(4));
}

#[test]
fn report_json_round_trip_is_deterministic() {
    let source = "void f(char *s) { char b[4]; strcpy(b, s); system(b); }\n";
    let first = analyze_source_text("t.c", source, Language::C, &SastQuery::default());
    let second = analyze_source_text("t.c", source, Language::C, &SastQuery::default());
    assert_eq!(
        serde_json::to_string(&first).unwrap(),
        serde_json::to_string(&second).unwrap()
    );
}

#[test]
fn sarif_review_profile_is_faithful_and_deterministic() {
    let source = "void f(void) { char b[32]; fgets(b, 32, stdin); system(b); }\n";
    let report = analyze_source_text("t.c", source, Language::C, &SastQuery::default());
    let first = super::sarif::render_sarif(&report, None, super::sarif::SarifProfile::Review)
        .expect("sarif");
    let second = super::sarif::render_sarif(&report, None, super::sarif::SarifProfile::Review)
        .expect("sarif");
    assert_eq!(first, second);
    let document: serde_json::Value = serde_json::from_str(&first).expect("json");
    assert_eq!(document["version"], "2.1.0");
    let run = &document["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "Fission");
    let rules = run["tool"]["driver"]["rules"].as_array().expect("rules");
    assert!(
        rules
            .iter()
            .any(|rule| rule["id"] == "stack-copy-unbounded")
    );
    let results = run["results"].as_array().expect("results");
    assert!(!results.is_empty());
    for result in results {
        assert_eq!(result["kind"], "review");
        assert_eq!(result["level"], "none");
        assert!(
            result["message"]["text"]
                .as_str()
                .unwrap()
                .contains("not a vulnerability verdict")
        );
        assert!(result["ruleId"].is_string());
        assert!(result["ruleIndex"].is_u64());
        assert!(result["partialFingerprints"]["fission/v1"].is_string());
        let location = &result["locations"][0]["physicalLocation"];
        assert_eq!(location["artifactLocation"]["uri"], "t.c");
        assert!(location["region"]["startLine"].as_u64().unwrap() >= 1);
    }
    assert!(results.iter().any(|result| {
        result["codeFlows"][0]["threadFlows"][0]["locations"]
            .as_array()
            .is_some_and(|locations| locations.len() >= 2)
    }));
}

#[test]
fn sarif_github_profile_uses_fail_and_nonzero_level() {
    let source = "void f(char *s) { char b[8]; strcpy(b, s); }\n";
    let report = analyze_source_text("t.c", source, Language::C, &SastQuery::default());
    let text = super::sarif::render_sarif(&report, None, super::sarif::SarifProfile::Github)
        .expect("sarif");
    let document: serde_json::Value = serde_json::from_str(&text).expect("json");
    let results = document["runs"][0]["results"].as_array().expect("results");
    assert!(!results.is_empty());
    for result in results {
        assert_eq!(result["kind"], "fail");
        assert!(matches!(result["level"].as_str(), Some("warning" | "note")));
        assert!(result["partialFingerprints"]["primaryLocationLineHash"].is_string());
    }
}

#[test]
fn sarif_binary_location_uses_integer_absolute_address() {
    let (mut report, _) = {
        let source = "void f(char *s) { char b[8]; strcpy(b, s); }\n";
        let report = analyze_source_text("t.c", source, Language::C, &SastQuery::default());
        (report, ())
    };
    let result = report.results[0].clone();
    let mut binary = result;
    binary.origin = super::model::FindingOrigin::Binary;
    binary.language = Language::Binary;
    binary.location = super::model::ResultLocation::from_binary(0x401234, Some(0x401000));
    binary.source_location = None;
    report.results = vec![binary];
    let text =
        super::sarif::render_sarif(&report, Some("app.elf"), super::sarif::SarifProfile::Review)
            .expect("sarif");
    let document: serde_json::Value = serde_json::from_str(&text).expect("json");
    let location = &document["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
    assert_eq!(location["artifactLocation"]["uri"], "app.elf");
    assert_eq!(location["address"]["absoluteAddress"], 0x401234u64);
    assert_eq!(location["address"]["fullyQualifiedName"], "0x401234");
}

#[test]
fn l2_matcher_pairs_stripped_functions_and_flags_changed_symbol_bodies() {
    use super::frontends::parse_unit;
    use super::matcher::{
        BinaryFunctionRecord, FunctionFeatureSummary, MatchKind, MatchStatus,
        extract_source_functions, match_functions,
    };

    let source = r#"
void handle_login(char *buf) {
    printf("login_prompt_token");
    fgets(buf, 64, stdin);
    system(buf);
}
void helper_only_in_source(void) {
    puts("only_in_source_text");
}
void patched_fn(char *dst, char *src) {
    strcpy(dst, src);
}
"#;
    let unit = parse_unit("app.c", source, Language::C);
    let src_funcs = extract_source_functions(&[unit]);

    let bin_funcs = vec![
        // Stripped copy of handle_login with identical callees and string literal.
        BinaryFunctionRecord {
            address: 0x401100,
            name: Some("sub_401100".to_string()),
            is_stripped: true,
            features: FunctionFeatureSummary {
                callees: vec!["fgets".into(), "printf".into(), "system".into()],
                strings: vec!["login_prompt_token".into()],
                constants: vec![],
                branches: 0,
                loops: 0,
                calls: 3,
                param_count: None,
            },
            call_counts: [
                ("fgets".into(), 1),
                ("printf".into(), 1),
                ("system".into(), 1),
            ]
            .into_iter()
            .collect(),
        },
        // Named symbol patched_fn whose body gained an extra call (snprintf).
        BinaryFunctionRecord {
            address: 0x401200,
            name: Some("patched_fn".to_string()),
            is_stripped: false,
            features: FunctionFeatureSummary {
                callees: vec!["snprintf".into()],
                strings: vec![],
                constants: vec![],
                branches: 0,
                loops: 0,
                calls: 1,
                param_count: None,
            },
            call_counts: [("snprintf".into(), 1)].into_iter().collect(),
        },
        // Extra binary-only function with no counterpart in source.
        BinaryFunctionRecord {
            address: 0x401300,
            name: Some("sub_401300".to_string()),
            is_stripped: true,
            features: FunctionFeatureSummary {
                callees: vec!["popen".into()],
                strings: vec!["unexpected_backdoor".into()],
                constants: vec![],
                branches: 1,
                loops: 0,
                calls: 1,
                param_count: None,
            },
            call_counts: [("popen".into(), 1)].into_iter().collect(),
        },
    ];

    let report = match_functions(&src_funcs, &bin_funcs);
    assert_eq!(report.summary.matched, 2);
    assert_eq!(report.summary.symbol_matched, 1);
    assert_eq!(report.summary.structural_matched, 1);
    assert_eq!(report.summary.changed, 1);
    assert_eq!(report.summary.source_only, 1);
    assert_eq!(report.summary.binary_only, 1);

    let login = report
        .matched
        .iter()
        .find(|m| m.source_name == "handle_login")
        .expect("handle_login structural match");
    assert_eq!(login.match_kind, MatchKind::Structural);
    assert_eq!(login.binary_address, "0x401100");
    assert_eq!(login.status, MatchStatus::ExactFeatures);

    let patched = report
        .matched
        .iter()
        .find(|m| m.source_name == "patched_fn")
        .expect("patched_fn symbol match");
    assert_eq!(patched.match_kind, MatchKind::Symbol);
    assert_eq!(patched.status, MatchStatus::Changed);
    assert_eq!(patched.delta.removed_callees, vec!["strcpy".to_string()]);
    assert_eq!(patched.delta.added_callees, vec!["snprintf".to_string()]);

    assert_eq!(report.source_only[0].name, "helper_only_in_source");
    assert_eq!(report.binary_only[0].address, "0x401300");
}

#[test]
fn l1_diff_classifies_matched_source_only_and_binary_only_across_stripped_match() {
    use super::diff::{CallDiffStatus, diff_source_and_binary};
    use super::frontends::parse_unit;
    use super::matcher::{
        BinaryFunctionRecord, FunctionFeatureSummary, extract_source_functions, match_functions,
    };
    use super::model::{FindingOrigin, ResultLocation};

    let source = r#"
void dispatch(char *cmd) {
    fgets(cmd, 64, stdin);
    system(cmd);
}
"#;
    let unit = parse_unit("d.c", source, Language::C);
    let src_report = analyze_source_text("d.c", source, Language::C, &SastQuery::default());
    let src_funcs = extract_source_functions(&[unit]);

    let bin_funcs = vec![BinaryFunctionRecord {
        address: 0x402000,
        name: Some("sub_402000".to_string()),
        is_stripped: true,
        features: FunctionFeatureSummary {
            callees: vec!["fgets".into(), "popen".into(), "system".into()],
            strings: vec![],
            constants: vec![],
            branches: 0,
            loops: 0,
            calls: 3,
            param_count: None,
        },
        call_counts: [
            ("fgets".into(), 1),
            ("popen".into(), 1),
            ("system".into(), 1),
        ]
        .into_iter()
        .collect(),
    }];
    let matches = match_functions(&src_funcs, &bin_funcs);
    assert_eq!(matches.summary.structural_matched, 1);

    // Clone one source result as a matched binary result at 0x402000, and add
    // one extra binary-only finding (popen).
    let mut matched_bin = src_report
        .results
        .iter()
        .find(|r| r.check == "command-from-input")
        .expect("command-from-input")
        .clone();
    matched_bin.origin = FindingOrigin::Binary;
    matched_bin.language = Language::Binary;
    matched_bin.function = Some("sub_402000".to_string());
    matched_bin.location = ResultLocation::from_binary(0x402040, Some(0x402000));

    let mut extra_bin = matched_bin.clone();
    extra_bin.sink = "popen".to_string();
    extra_bin.location = ResultLocation::from_binary(0x402080, Some(0x402000));

    let diff = diff_source_and_binary(
        &src_report.results,
        &[matched_bin, extra_bin],
        &matches,
        &src_funcs,
        &bin_funcs,
    );
    assert_eq!(diff.findings_summary.matched, 1);
    assert_eq!(diff.findings_summary.binary_only, 1);
    assert!(diff.findings_summary.source_only >= 1);
    assert_eq!(diff.findings_binary_only[0].sink, "popen");
    assert_eq!(diff.findings_binary_only[0].reason, "call_not_in_source");

    let popen_call = diff
        .calls
        .iter()
        .find(|c| c.callee == "popen")
        .expect("popen call diff");
    assert_eq!(popen_call.status, CallDiffStatus::BinaryOnly);
    let system_call = diff
        .calls
        .iter()
        .find(|c| c.callee == "system")
        .expect("system call diff");
    assert_eq!(system_call.status, CallDiffStatus::Matched);
}

#[test]
fn l3_equiv_distinguishes_equivalent_diverged_and_unknown() {
    use super::equiv::{
        DEFAULT_SOURCE_STEP_BUDGET, EquivVerdict, EvalOutcome, eval_source_function,
        generate_test_vectors, judge_runs,
    };
    use super::frontends::parse_unit;

    let source = r#"
int clamp_add(int a, int b) {
    int s = a + b;
    if (s > 10) {
        return 10;
    }
    return s;
}
int impure(int x) {
    return printf("%d", x);
}
"#;
    let unit = parse_unit("eq.c", source, Language::C);
    let clamp = unit
        .functions
        .iter()
        .find(|f| f.name == "clamp_add")
        .expect("clamp_add");
    let impure = unit
        .functions
        .iter()
        .find(|f| f.name == "impure")
        .expect("impure");

    let vectors = generate_test_vectors(clamp.params.len());
    assert!(!vectors.is_empty());

    // Equivalent when binary outcomes match on all checked vectors.
    let ok_runs: Vec<_> = vectors
        .iter()
        .map(|args| {
            let s = eval_source_function(clamp, args, DEFAULT_SOURCE_STEP_BUDGET);
            (args.clone(), s.clone(), s)
        })
        .collect();
    let ok = judge_runs("eq.c".into(), "clamp_add".into(), "0x1000".into(), &ok_runs);
    assert_eq!(ok.verdict, EquivVerdict::Equivalent);
    assert_eq!(ok.checked_runs, vectors.len());

    // Diverged with explicit counterexample when one input differs.
    let mut bad_runs = ok_runs.clone();
    bad_runs[1].2 = EvalOutcome::Value { value: 999 };
    let bad = judge_runs(
        "eq.c".into(),
        "clamp_add".into(),
        "0x1000".into(),
        &bad_runs,
    );
    assert_eq!(bad.verdict, EquivVerdict::Diverged);
    assert_eq!(bad.counterexample.expect("cex").inputs, vectors[1]);

    // Unknown (never false-equivalent) when source calls an external routine.
    let imp_args = vec![1];
    let imp_src = eval_source_function(impure, &imp_args, DEFAULT_SOURCE_STEP_BUDGET);
    assert!(matches!(imp_src, EvalOutcome::Unsupported { .. }));
    let unk = judge_runs(
        "eq.c".into(),
        "impure".into(),
        "0x2000".into(),
        &[(
            imp_args,
            imp_src,
            EvalOutcome::Unsupported {
                reason: "skipped".into(),
            },
        )],
    );
    assert_eq!(unk.verdict, EquivVerdict::Unknown);
    assert_eq!(unk.checked_runs, 0);
}

#[test]
fn l2_matcher_normalizes_trailing_newline_for_printf_to_puts_rewrite() {
    use super::frontends::parse_unit;
    use super::matcher::{
        BinaryFunctionRecord, FunctionFeatureSummary, MatchKind, extract_source_functions,
        match_functions,
    };

    let source = r#"
void dispatch_cmd(char *buf) {
    printf("dispatch_prompt_marker\n");
    if (fgets(buf, 64, stdin) != NULL) {
        system(buf);
    }
}
"#;
    let unit = parse_unit("d.c", source, Language::C);
    let src_funcs = extract_source_functions(&[unit]);
    assert_eq!(
        src_funcs[0].features.strings,
        vec!["dispatch_prompt_marker"]
    );

    let bin_funcs = vec![BinaryFunctionRecord {
        address: 0x4011ae,
        name: None,
        is_stripped: true,
        features: FunctionFeatureSummary {
            callees: vec!["fgets".into(), "puts".into(), "system".into()],
            strings: vec!["dispatch_prompt_marker".into()],
            constants: vec![],
            branches: 1,
            loops: 0,
            calls: 3,
            param_count: None,
        },
        call_counts: [
            ("fgets".into(), 1),
            ("puts".into(), 1),
            ("system".into(), 1),
        ]
        .into_iter()
        .collect(),
    }];
    let report = match_functions(&src_funcs, &bin_funcs);
    assert_eq!(report.summary.structural_matched, 1);
    assert_eq!(report.matched[0].match_kind, MatchKind::Structural);
    assert_eq!(report.matched[0].binary_address, "0x4011ae");
    assert!(report.matched[0].delta.added_strings.is_empty());
    assert!(report.matched[0].delta.removed_strings.is_empty());
}
