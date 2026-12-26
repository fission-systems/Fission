//! SARIF 2.1.0 rendering for SAST reports.
//!
//! JSON only (no new dependency). Results are sorted by the report contract,
//! so two runs on one input produce identical bytes. Under the default
//! profile every result is `kind: "review"`, `level: "none"` (never a
//! verdict); the `github` profile uses `fail` with `warning`/`note` because
//! GitHub code scanning only displays `level`.

use serde_json::{Map, Value, json};

use super::catalog::check_spec;
use super::model::{CheckResult, ResultLocation, ResultTier, SastReport};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SarifProfile {
    /// Faithful to "never a verdict": `kind: review`, `level: none`.
    Review,
    /// Rendering profile for GitHub code scanning: `kind: fail` with a
    /// warning/note level; the message still says lead for review.
    Github,
}

impl SarifProfile {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "" | "default" | "review" => Some(Self::Review),
            "github" => Some(Self::Github),
            _ => None,
        }
    }
}

/// Render `report` as SARIF 2.1.0. `artifact_uri` names the analysed binary
/// for binary results that have no source file.
pub fn render_sarif(
    report: &SastReport,
    artifact_uri: Option<&str>,
    profile: SarifProfile,
) -> Result<String, serde_json::Error> {
    let mut rules = Vec::new();
    let mut rule_index = Map::new();
    let mut taxa = Vec::new();
    let mut seen_cwes = std::collections::BTreeSet::new();
    for (index, check) in report.checks.iter().enumerate() {
        let level = match profile {
            SarifProfile::Review => "none",
            SarifProfile::Github => check.level,
        };
        let mut rule = json!({
            "id": check.id,
            "name": check.id,
            "shortDescription": { "text": check.title },
            "fullDescription": { "text": check.description },
            "defaultConfiguration": { "level": level },
            "relationships": [{
                "target": {
                    "id": check.cwe,
                    "toolComponent": { "name": "CWE" }
                },
                "kinds": ["superset"]
            }],
            "properties": { "cwe": check.cwe }
        });
        if profile == SarifProfile::Review {
            rule["defaultConfiguration"]["level"] = json!("none");
        }
        rules.push(rule);
        rule_index.insert(check.id.to_string(), Value::from(index));
        if seen_cwes.insert(check.cwe) {
            taxa.push(json!({ "id": check.cwe }));
        }
    }

    let mut results = Vec::new();
    for result in &report.results {
        results.push(render_result(result, &rule_index, artifact_uri, profile));
    }

    let mut driver = json!({
        "name": "Fission",
        "informationUri": "https://fission.sh",
        "rules": rules
    });
    if let Ok(version) = std::env::var("CARGO_PKG_VERSION")
        && !version.is_empty()
    {
        driver["version"] = json!(version);
    }
    let run = json!({
        "tool": { "driver": driver },
        "taxonomies": [{
            "name": "CWE",
            "informationUri": "https://cwe.mitre.org/",
            "taxa": taxa
        }],
        "results": results
    });
    let document = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run]
    });
    let mut text = serde_json::to_string_pretty(&document)?;
    text.push('\n');
    Ok(text)
}

fn render_result(
    result: &CheckResult,
    rule_index: &Map<String, Value>,
    artifact_uri: Option<&str>,
    profile: SarifProfile,
) -> Value {
    let spec = check_spec(&result.check);
    let (kind, level) = match profile {
        SarifProfile::Review => ("review", "none"),
        SarifProfile::Github => match result.tier {
            ResultTier::Lead => ("fail", spec.map_or("warning", |spec| spec.level)),
            ResultTier::Unknown | ResultTier::Observed => ("fail", "note"),
        },
    };
    let title = spec.map_or(result.check.as_str(), |spec| spec.title);
    let mut message = format!(
        "{}: {} at {} ({}). Lead for review, not a vulnerability verdict.",
        result.check, title, result.sink, result.basis
    );
    if let Some(reason) = &result.reason {
        message.push_str(&format!(" Reason: {reason}."));
    }
    let locations = vec![json!({ "physicalLocation": physical_location(result, artifact_uri) })];
    let mut code_flows = Vec::new();
    if !result.flow.is_empty() {
        let thread_locations: Vec<Value> = result
            .flow
            .iter()
            .map(|location| {
                json!({
                    "location": {
                        "physicalLocation": flow_physical_location(location, artifact_uri)
                    }
                })
            })
            .collect();
        code_flows.push(json!({
            "threadFlows": [{ "locations": thread_locations }]
        }));
    }
    let mut partial_fingerprints = Map::new();
    partial_fingerprints.insert("fission/v1".to_string(), json!(result.fingerprint));
    if profile == SarifProfile::Github
        && result
            .source_location
            .as_ref()
            .or(Some(&result.location))
            .and_then(|location| location.file.as_ref())
            .is_some()
    {
        partial_fingerprints.insert(
            "primaryLocationLineHash".to_string(),
            json!(result.fingerprint),
        );
    }
    let mut properties = Map::new();
    properties.insert("check".to_string(), json!(result.check));
    properties.insert("cwe".to_string(), json!(result.cwe));
    properties.insert(
        "tier".to_string(),
        json!(match result.tier {
            ResultTier::Lead => "lead",
            ResultTier::Unknown => "unknown",
            ResultTier::Observed => "observed",
        }),
    );
    properties.insert("basis".to_string(), json!(result.basis));
    properties.insert("origin".to_string(), json!(result.origin));
    properties.insert("sink".to_string(), json!(result.sink));
    properties.insert("slots".to_string(), json!(result.slots));
    properties.insert("lead_for_review".to_string(), json!(true));
    if let Ok(arguments) = serde_json::to_value(&result.arguments) {
        properties.insert("arguments".to_string(), arguments);
    }
    if let Some(reason) = &result.reason {
        properties.insert("reason".to_string(), json!(reason));
    }
    if let Some(function) = &result.function {
        properties.insert("function".to_string(), json!(function));
    }
    if let Some(source_location) = &result.source_location {
        if let Ok(value) = serde_json::to_value(source_location) {
            properties.insert("source_location".to_string(), value);
        }
    }
    if let Some(evidence_id) = &result.evidence_id {
        properties.insert("evidence_id".to_string(), json!(evidence_id));
    }
    if !result.observed_labels.is_empty() {
        properties.insert("observed_labels".to_string(), json!(result.observed_labels));
    }
    let mut value = json!({
        "ruleId": result.check,
        "kind": kind,
        "level": level,
        "message": { "text": message },
        "locations": locations,
        "partialFingerprints": Value::Object(partial_fingerprints),
        "properties": Value::Object(properties)
    });
    if let Some(index) = rule_index.get(&result.check) {
        value["ruleIndex"] = index.clone();
    }
    if !code_flows.is_empty() {
        value["codeFlows"] = json!(code_flows);
    }
    value
}

fn physical_location(result: &CheckResult, artifact_uri: Option<&str>) -> Value {
    let source_location = result.source_location.as_ref();
    let location = source_location.unwrap_or(&result.location);
    let mut physical = Map::new();
    let uri = location
        .file
        .clone()
        .or_else(|| artifact_uri.map(str::to_string));
    if let Some(uri) = uri {
        physical.insert("artifactLocation".to_string(), json!({ "uri": uri }));
    }
    if let Some(region) = region_of(location) {
        physical.insert("region".to_string(), region);
    }
    if let Some(address) = result.location.address.as_deref().and_then(parse_hex) {
        let mut address_value = Map::new();
        address_value.insert("absoluteAddress".to_string(), json!(address));
        if let Some(hex) = &result.location.address {
            address_value.insert("fullyQualifiedName".to_string(), json!(hex));
        }
        physical.insert("address".to_string(), Value::Object(address_value));
    }
    Value::Object(physical)
}

fn flow_physical_location(location: &ResultLocation, artifact_uri: Option<&str>) -> Value {
    let mut physical = Map::new();
    if let Some(uri) = location
        .file
        .clone()
        .or_else(|| artifact_uri.map(str::to_string))
    {
        physical.insert("artifactLocation".to_string(), json!({ "uri": uri }));
    }
    if let Some(region) = region_of(location) {
        physical.insert("region".to_string(), region);
    }
    if let Some(address) = location.address.as_deref().and_then(parse_hex) {
        let mut address_value = Map::new();
        address_value.insert("absoluteAddress".to_string(), json!(address));
        if let Some(hex) = &location.address {
            address_value.insert("fullyQualifiedName".to_string(), json!(hex));
        }
        physical.insert("address".to_string(), Value::Object(address_value));
    }
    Value::Object(physical)
}

fn region_of(location: &ResultLocation) -> Option<Value> {
    let line = location.line?;
    if line == 0 {
        return None;
    }
    let mut region = Map::new();
    region.insert("startLine".to_string(), json!(line));
    if let Some(column) = location.column.filter(|column| *column > 0) {
        region.insert("startColumn".to_string(), json!(column));
    }
    if let Some(end_line) = location.end_line.filter(|end| *end >= line) {
        region.insert("endLine".to_string(), json!(end_line));
    }
    if let Some(end_column) = location.end_column.filter(|end| *end > 0) {
        region.insert("endColumn".to_string(), json!(end_column));
    }
    Some(Value::Object(region))
}

fn parse_hex(text: &str) -> Option<u64> {
    let text = text.trim();
    let hex = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))?;
    u64::from_str_radix(hex, 16).ok()
}
