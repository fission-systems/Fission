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
