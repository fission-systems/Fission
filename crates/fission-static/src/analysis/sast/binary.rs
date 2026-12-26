//! Adapter from `leads` binary facts to SAST check sites, plus optional
//! source augmentation (attaching source line regions to binary call sites
//! and merging source-only results).

use std::collections::{BTreeMap, BTreeSet};

use fission_loader::loader::LoadedBinary;

use crate::analysis::call_leads::{
    FlowEnd, FlowStep, LeadsReport, OriginKind, SinkSite, canonical_import_name,
};

use super::catalog::CHECKS;
use super::checks::{ArgumentFacts, SiteFacts, evaluate_site, hex};
use super::diff::diff_source_and_binary;
use super::engine::{SastQuery, analyze_source_units};
use super::ir::{Expr, ExprKind, Function, Language, Span, Stmt, Unit};
use super::matcher::{extract_binary_functions, extract_source_functions, match_functions};
use super::model::{
    CheckCoverage, CheckResult, FileReport, FindingOrigin, OriginFact, ResultLocation, ResultTier,
    SAST_SCHEMA, SastCoverage, SastMode, SastReport,
};

/// Convert a `leads` report into a SAST report. `source_units`, when given,
/// supplies source locations, source-only findings, L2 function matches, and
/// L1 source↔binary diffs (binary + source mode).
pub fn analyze_binary_leads(
    binary: &LoadedBinary,
    leads: &LeadsReport,
    query: &SastQuery,
    source_units: Option<&[Unit]>,
) -> SastReport {
    let source_report = source_units.map(|units| analyze_source_units(units, query));
    let index = source_units.map(SourceIndex::build);
    let source_funcs = source_units.map(extract_source_functions);
    let binary_funcs = source_units.map(|_| extract_binary_functions(binary));
    let function_matches = match (&source_funcs, &binary_funcs) {
        (Some(sf), Some(bf)) => Some(match_functions(sf, bf)),
        _ => None,
    };
    let mut matched_name_by_addr: BTreeMap<String, String> = BTreeMap::new();
    if let Some(matches) = &function_matches {
        for m in &matches.matched {
            matched_name_by_addr.insert(m.binary_address.clone(), m.source_name.clone());
        }
    }
    let mut results = Vec::new();
    let mut source_spans = BTreeMap::new();
    let mut source_languages: BTreeMap<String, Language> = BTreeMap::new();
    if let Some(index) = &index {
        source_languages.extend(
            index
                .function_languages
                .iter()
                .map(|(name, language)| (name.clone(), *language)),
        );
    }
    for site in &leads.sites {
        let Some(function) = &site.function else {
            continue;
        };
        let function_name = function
            .name
            .clone()
            .unwrap_or_else(|| format!("sub_{:x}", function.address));
        let addr_key = format!("0x{:x}", function.address);
        let match_lookup_name = matched_name_by_addr
            .get(&addr_key)
            .map(String::as_str)
            .unwrap_or(function_name.as_str());
        let source_span = index.as_ref().and_then(|index| {
            let counter = source_spans
                .entry((match_lookup_name.to_string(), site.sink.clone()))
                .or_insert(0usize);
            let span = index
                .lookup_span(&function_name, &site.sink, *counter)
                .or_else(|| index.lookup_span(match_lookup_name, &site.sink, *counter));
            *counter += 1;
            span
        });
        let language = index
            .as_ref()
            .and_then(|index| {
                index
                    .language_for(&function_name)
                    .or_else(|| index.language_for(match_lookup_name))
            })
            .unwrap_or(Language::Binary);
        let facts = site_facts(
            binary,
            leads,
            site,
            &function_name,
            source_span.as_ref(),
            language,
        );
        results.extend(evaluate_site(&facts));
    }

    let diff = match (
        &source_report,
        &function_matches,
        &source_funcs,
        &binary_funcs,
    ) {
        (Some(sr), Some(fm), Some(sf), Some(bf)) => {
            Some(diff_source_and_binary(&sr.results, &results, fm, sf, bf))
        }
        _ => None,
    };

    let mut source_files = Vec::new();
    if let Some(source_report) = &source_report {
        let binary_keys: BTreeSet<_> = results
            .iter()
            .filter_map(|result| {
                let source_location = result.source_location.as_ref()?;
                Some((
                    result.check.clone(),
                    result.sink.clone(),
                    result.slots.clone(),
                    source_location.file.clone(),
                    source_location.line,
                    result.function.clone(),
                ))
            })
            .collect();
        for result in &source_report.results {
            let key = (
                result.check.clone(),
                result.sink.clone(),
                result.slots.clone(),
                result.location.file.clone(),
                result.location.line,
                result.function.clone(),
            );
            if !binary_keys.contains(&key) {
                results.push(result.clone());
            }
        }
        source_files = source_report.files.clone();
    }

    results.sort_by(|a, b| {
        (
            &a.location.file,
            a.location.line,
            a.location.column,
            &a.location.address,
            &a.check,
            &a.sink,
            &a.slots,
            &a.fingerprint,
            &a.origin,
        )
            .cmp(&(
                &b.location.file,
                b.location.line,
                b.location.column,
                &b.location.address,
                &b.check,
                &b.sink,
                &b.slots,
                &b.fingerprint,
                &b.origin,
            ))
    });

    let mut languages = vec![Language::Binary];
    if let Some(units) = source_units {
        languages.extend(units.iter().map(|unit| unit.language));
    }
    languages.sort();
    languages.dedup();
    let by_check: Vec<CheckCoverage> = CHECKS
        .iter()
        .map(|check| CheckCoverage {
            id: check.id.to_string(),
            leads: results
                .iter()
                .filter(|result| result.check == check.id && result.tier == ResultTier::Lead)
                .count(),
            unknowns: results
                .iter()
                .filter(|result| result.check == check.id && result.tier == ResultTier::Unknown)
                .count(),
        })
        .collect();
    let mut unknowns_by_reason: BTreeMap<String, usize> = BTreeMap::new();
    for result in &results {
        if result.tier == ResultTier::Unknown {
            let reason = result
                .reason
                .clone()
                .unwrap_or_else(|| "unknown".to_string());
            *unknowns_by_reason.entry(reason).or_default() += 1;
        }
    }
    let source_functions = source_units.map_or(0, |units| {
        units.iter().map(|unit| unit.functions.len()).sum()
    });
    let source_sink_sites = source_report
        .as_ref()
        .map_or(0, |report| report.coverage.sink_sites);
    let coverage = SastCoverage {
        files: source_units.map_or(0, <[Unit]>::len),
        functions: source_functions,
        sink_sites: leads.coverage.sink_sites + source_sink_sites,
        results: results.len(),
        by_check,
        unknowns_by_reason,
    };
    SastReport {
        schema: SAST_SCHEMA,
        nature: "leads",
        mode: if source_units.is_some() {
            SastMode::BinaryWithSource
        } else {
            SastMode::Binary
        },
        languages,
        checks: CHECKS.to_vec(),
        results,
        coverage,
        budgets: query.budgets,
        files: source_files,
        function_matches,
        diff,
        equivalence: None,
    }
}

fn site_facts(
    binary: &LoadedBinary,
    leads: &LeadsReport,
    site: &SinkSite,
    function_name: &str,
    source_span: Option<&Span>,
    language: Language,
) -> SiteFacts {
    let function_address = site.function.as_ref().map(|function| function.address);
    let mut arguments: BTreeMap<usize, ArgumentFacts> = BTreeMap::new();
    let tainted_slots: BTreeSet<usize> = site
        .flows
        .iter()
        .filter(|flow| flow.end.is_source())
        .filter_map(|flow| match flow.steps.first() {
            Some(FlowStep::SinkArgument { slot, .. }) => Some(*slot),
            _ => None,
        })
        .collect();
    for argument in &site.arguments {
        let mut origins: Vec<OriginFact> = argument.origins.iter().map(map_origin).collect();
        origins.sort();
        origins.dedup();
        let mut facts = ArgumentFacts {
            storage: Some(argument.storage.clone()),
            conversion: argument.conversion.clone(),
            origins,
            tainted: tainted_slots.contains(&argument.slot),
            is_frame: false,
            frame_offset: None,
            room: None,
            frame_room_unknown: None,
        };
        for origin in &argument.origins {
            if let OriginKind::FrameAddress { offset } = origin.kind {
                facts.frame_offset = Some(offset);
                if offset < 0 {
                    facts.is_frame = true;
                    let return_size = leads.abi.return_address_stack_size;
                    match return_size {
                        Some(size) if size > 0 => {
                            facts.room = offset.checked_neg().map(|value| value as u64);
                        }
                        _ => {
                            facts.frame_room_unknown = Some("no_return_address_model".to_string());
                        }
                    }
                }
            }
        }
        arguments.insert(argument.slot, facts);
    }
    let flow = build_flow(site, function_address);
    let location = ResultLocation::from_binary(site.call_site, function_address);
    let source_location = source_span.map(ResultLocation::from_span);
    SiteFacts {
        origin: FindingOrigin::Binary,
        language,
        sink: site.sink.clone(),
        function: Some(function_name.to_string()),
        location,
        source_location,
        arguments,
        flow,
        fingerprint_seed: function_fingerprint(binary, function_address, function_name),
    }
}

fn build_flow(site: &SinkSite, function_address: Option<u64>) -> Vec<ResultLocation> {
    let mut locations = Vec::new();
    for flow in &site.flows {
        if !flow.end.is_source() {
            continue;
        }
        if let FlowEnd::Source {
            function,
            call_site,
            ..
        } = &flow.end
        {
            locations.push(ResultLocation::from_binary(*call_site, Some(*function)));
        }
        for step in flow.steps.iter().rev() {
            if let FlowStep::CallerArgument {
                function,
                call_site,
                ..
            } = step
            {
                locations.push(ResultLocation::from_binary(*call_site, Some(*function)));
            }
        }
        locations.push(ResultLocation::from_binary(
            site.call_site,
            function_address,
        ));
        break;
    }
    locations.sort();
    locations.dedup();
    locations
}

fn map_origin(origin: &crate::analysis::call_leads::ArgumentOrigin) -> OriginFact {
    let mapped = match &origin.kind {
        OriginKind::StringLiteral { text, .. } => OriginFact::StringLiteral { text: text.clone() },
        OriginKind::Constant { value } => OriginFact::Constant {
            value: value.to_string(),
        },
        OriginKind::DataAddress { address, section } => OriginFact::Global {
            address: Some(format!("0x{address:x}")),
            name: Some(section.clone()),
        },
        OriginKind::CodeAddress { address } => OriginFact::Global {
            address: Some(format!("0x{address:x}")),
            name: Some("code".to_string()),
        },
        OriginKind::FrameAddress { offset } => OriginFact::LocalBuffer {
            name: format!("frame{offset:+}"),
            size: None,
            frame_offset: Some(*offset),
        },
        OriginKind::Parameter { index } => OriginFact::Parameter {
            function: None,
            index: *index,
            name: None,
        },
        OriginKind::CallReturn {
            call_site,
            callee,
            callee_name,
        } => OriginFact::CallReturn {
            callee: callee_name
                .clone()
                .or_else(|| callee.map(|callee| format!("0x{callee:x}"))),
            call_site: Some(format!("0x{call_site:x}")),
            line: None,
            column: None,
        },
        OriginKind::Global { address } => OriginFact::Global {
            address: Some(format!("0x{address:x}")),
            name: None,
        },
        OriginKind::Memory { base } => OriginFact::Memory {
            base: Box::new(map_origin(base)),
        },
        OriginKind::Unknown { reason } => OriginFact::Unknown {
            reason: serde_json::to_value(reason)
                .ok()
                .and_then(|value| value.as_str().map(str::to_string))
                .unwrap_or_else(|| format!("{reason:?}")),
        },
    };
    if let Some(offset) = origin.offset
        && offset != 0
    {
        return OriginFact::Adjusted {
            base: Box::new(mapped),
        };
    }
    mapped
}

fn function_fingerprint(
    binary: &LoadedBinary,
    function_address: Option<u64>,
    function_name: &str,
) -> String {
    if let Some(address) = function_address
        && let Some(function) = binary.function_at_exact(address)
        && let Ok(size) = usize::try_from(function.size)
        && size > 0
        && let Some(bytes) = binary.view_bytes(function.address, size)
    {
        return hex(&fission_util::sha256::sha256(bytes));
    }
    format!("binary:{function_name}:{function_address:x?}")
}

struct SourceIndex {
    calls: BTreeMap<(String, String), Vec<Span>>,
    function_languages: BTreeMap<String, Language>,
}

impl SourceIndex {
    fn build(units: &[Unit]) -> Self {
        let mut calls: BTreeMap<(String, String), Vec<Span>> = BTreeMap::new();
        let mut function_languages = BTreeMap::new();
        for unit in units {
            for function in &unit.functions {
                let mut keys = BTreeSet::new();
                keys.insert(function.name.clone());
                keys.insert(function.plain_name().to_string());
                for key in keys {
                    function_languages.insert(key, unit.language);
                }
                collect_function_calls(function, unit.language, &mut calls);
            }
        }
        for spans in calls.values_mut() {
            spans.sort_by(|a, b| {
                (a.start_line, a.start_column, a.end_line, a.end_column).cmp(&(
                    b.start_line,
                    b.start_column,
                    b.end_line,
                    b.end_column,
                ))
            });
            spans.dedup();
        }
        Self {
            calls,
            function_languages,
        }
    }

    fn lookup_span(&self, function_name: &str, sink: &str, counter: usize) -> Option<Span> {
        let mut candidates = Vec::new();
        candidates.push(function_name.to_string());
        candidates.push(function_name.trim_start_matches('_').to_string());
        if let Some(last) = function_name.rsplit("::").next() {
            candidates.push(last.to_string());
        }
        for candidate in candidates {
            if let Some(spans) = self.calls.get(&(candidate, sink.to_string())) {
                return spans.get(counter).cloned();
            }
        }
        None
    }

    fn language_for(&self, function_name: &str) -> Option<Language> {
        self.function_languages
            .get(function_name)
            .copied()
            .or_else(|| {
                self.function_languages
                    .get(function_name.trim_start_matches('_'))
                    .copied()
            })
    }
}

fn collect_function_calls(
    function: &Function,
    language: Language,
    calls: &mut BTreeMap<(String, String), Vec<Span>>,
) {
    let mut function_keys = BTreeSet::new();
    function_keys.insert(function.name.clone());
    function_keys.insert(function.plain_name().to_string());
    for statement in &function.body {
        collect_stmt_calls(statement, &function_keys, language, calls);
    }
}

fn collect_stmt_calls(
    statement: &Stmt,
    functions: &BTreeSet<String>,
    language: Language,
    calls: &mut BTreeMap<(String, String), Vec<Span>>,
) {
    match statement {
        Stmt::Block(items) => {
            for item in items {
                collect_stmt_calls(item, functions, language, calls);
            }
        }
        Stmt::Decl { init, .. } => {
            if let Some(init) = init {
                collect_expr_calls(init, functions, language, calls);
            }
        }
        Stmt::Assign { target, value, .. } => {
            collect_expr_calls(target, functions, language, calls);
            collect_expr_calls(value, functions, language, calls);
        }
        Stmt::Expr { expr, .. } => collect_expr_calls(expr, functions, language, calls),
        Stmt::Return { value, .. } => {
            if let Some(value) = value {
                collect_expr_calls(value, functions, language, calls);
            }
        }
        Stmt::If {
            cond,
            then_branch,
            else_branch,
            ..
        } => {
            collect_expr_calls(cond, functions, language, calls);
            collect_stmt_calls(then_branch, functions, language, calls);
            if let Some(branch) = else_branch {
                collect_stmt_calls(branch, functions, language, calls);
            }
        }
        Stmt::While { cond, body, .. } => {
            collect_expr_calls(cond, functions, language, calls);
            collect_stmt_calls(body, functions, language, calls);
        }
        Stmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(init) = init {
                collect_stmt_calls(init, functions, language, calls);
            }
            if let Some(cond) = cond {
                collect_expr_calls(cond, functions, language, calls);
            }
            if let Some(update) = update {
                collect_stmt_calls(update, functions, language, calls);
            }
            collect_stmt_calls(body, functions, language, calls);
        }
        Stmt::Switch { expr, body, .. } => {
            collect_expr_calls(expr, functions, language, calls);
            collect_stmt_calls(body, functions, language, calls);
        }
        Stmt::Break(_) | Stmt::Continue(_) | Stmt::Empty(_) | Stmt::Unparsed(_) => {}
    }
}

fn collect_expr_calls(
    expr: &Expr,
    functions: &BTreeSet<String>,
    language: Language,
    calls: &mut BTreeMap<(String, String), Vec<Span>>,
) {
    match &expr.kind {
        ExprKind::Call {
            callee,
            args,
            receiver,
        } => {
            let sink = callee_sink_name(callee, language);
            for function in functions {
                calls
                    .entry((function.clone(), sink.clone()))
                    .or_default()
                    .push(expr.span.clone());
            }
            if let Some(receiver) = receiver {
                collect_expr_calls(receiver, functions, language, calls);
            }
            for arg in args {
                collect_expr_calls(arg, functions, language, calls);
            }
        }
        ExprKind::Unary { expr, .. } | ExprKind::Cast { expr, .. } => {
            collect_expr_calls(expr, functions, language, calls);
        }
        ExprKind::Binary { left, right, .. } => {
            collect_expr_calls(left, functions, language, calls);
            collect_expr_calls(right, functions, language, calls);
        }
        ExprKind::Member { base, .. } => {
            collect_expr_calls(base, functions, language, calls);
        }
        ExprKind::Index { base, index } => {
            collect_expr_calls(base, functions, language, calls);
            collect_expr_calls(index, functions, language, calls);
        }
        ExprKind::Conditional {
            cond,
            then_expr,
            else_expr,
        } => {
            collect_expr_calls(cond, functions, language, calls);
            collect_expr_calls(then_expr, functions, language, calls);
            collect_expr_calls(else_expr, functions, language, calls);
        }
        ExprKind::StringLiteral(_)
        | ExprKind::InterpolatedString(_)
        | ExprKind::CharLiteral(_)
        | ExprKind::Number(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Ident(_)
        | ExprKind::Unknown => {}
    }
}

fn callee_sink_name(callee: &str, language: Language) -> String {
    let last = callee
        .rsplit("->")
        .next()
        .unwrap_or(callee)
        .rsplit('.')
        .next()
        .unwrap_or(callee)
        .rsplit("::")
        .next()
        .unwrap_or(callee);
    if language == Language::Python {
        canonical_import_name(&last.to_ascii_lowercase()).to_string()
    } else {
        canonical_import_name(last).to_string()
    }
}
