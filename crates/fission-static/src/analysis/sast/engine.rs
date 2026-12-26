//! Language-neutral abstract interpreter for source SAST.
//!
//! The engine walks the IR produced by a frontend, tracks a small set of
//! abstract origins per variable (sources, literals, constants, parameters,
//! local frame buffers) and stitches functions together at call sites. It
//! never inspects source syntax or function names directly: routine contracts
//! and check rules come from `catalog` / `checks`.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use crate::analysis::call_leads::{
    SinkSpec, SourceSpec, SourceTaint, canonical_import_name, printf_conversions,
};

use super::catalog::{
    CHECKS, default_check_sinks, default_check_sources, is_append_propagator, merge_check_sinks,
    merge_check_sources, propagator,
};
use super::checks::{ArgumentFacts, SiteFacts, evaluate_site};
use super::ir::{Expr, ExprKind, Function, Language, Stmt, Unit};
use super::model::{
    CheckCoverage, FileReport, FindingOrigin, OriginFact, ResultLocation, ResultTier, SAST_SCHEMA,
    SastBudgets, SastCoverage, SastMode, SastReport,
};

/// Query for source analysis: the routine tables plus budgets.
#[derive(Debug, Clone)]
pub struct SastQuery {
    pub sinks: Vec<SinkSpec>,
    pub sources: Vec<SourceSpec>,
    pub budgets: SastBudgets,
}

impl Default for SastQuery {
    fn default() -> Self {
        Self {
            sinks: default_check_sinks(),
            sources: default_check_sources(),
            budgets: SastBudgets::default(),
        }
    }
}

impl SastQuery {
    pub fn with_overrides(
        include_default_sinks: bool,
        extra_sinks: Vec<SinkSpec>,
        include_default_sources: bool,
        extra_sources: Vec<SourceSpec>,
    ) -> Self {
        Self {
            sinks: merge_check_sinks(include_default_sinks, extra_sinks),
            sources: merge_check_sources(include_default_sources, extra_sources),
            budgets: SastBudgets::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct FrameBuffer {
    name: String,
    size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Atom {
    Source {
        name: String,
        file: String,
        line: u32,
        column: u32,
        function: String,
        taint: SourceTaint,
    },
    StringLiteral(String),
    Constant(i64),
    Parameter {
        function: String,
        index: usize,
        name: String,
    },
    CallReturn {
        callee: String,
        file: String,
        line: u32,
        column: u32,
    },
    Global(String),
    NonLiteral(String),
    Unknown(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct AbsValue {
    atoms: BTreeSet<Atom>,
    frame: Option<FrameBuffer>,
    adjusted: bool,
}

impl AbsValue {
    fn empty() -> Self {
        Self::default()
    }

    fn is_empty(&self) -> bool {
        self.atoms.is_empty() && self.frame.is_none() && !self.adjusted
    }

    fn atom(atom: Atom) -> Self {
        let mut atoms = BTreeSet::new();
        atoms.insert(atom);
        Self {
            atoms,
            frame: None,
            adjusted: false,
        }
    }

    fn unknown(reason: &str) -> Self {
        Self::atom(Atom::Unknown(reason.to_string()))
    }

    fn literal(text: String) -> Self {
        Self::atom(Atom::StringLiteral(text))
    }

    fn constant(value: i64) -> Self {
        Self::atom(Atom::Constant(value))
    }

    fn is_tainted(&self) -> bool {
        self.atoms
            .iter()
            .any(|atom| matches!(atom, Atom::Source { .. }))
    }

    fn join(&self, other: &Self) -> Self {
        let mut atoms = self.atoms.clone();
        atoms.extend(other.atoms.iter().cloned());
        Self {
            atoms,
            frame: self.frame.clone().or_else(|| other.frame.clone()),
            adjusted: self.adjusted || other.adjusted,
        }
    }

    fn cap(mut self, max_atoms: usize) -> Self {
        if self.atoms.len() > max_atoms {
            self.atoms.clear();
            self.atoms
                .insert(Atom::Unknown("too_many_alternatives".to_string()));
        }
        self
    }

    fn only_literal(&self) -> Option<String> {
        if self.frame.is_some() || self.adjusted || self.atoms.len() != 1 {
            return None;
        }
        match self.atoms.iter().next() {
            Some(Atom::StringLiteral(text)) => Some(text.clone()),
            _ => None,
        }
    }

    fn origins(&self) -> Vec<OriginFact> {
        let mut origins: Vec<OriginFact> = self
            .atoms
            .iter()
            .map(|atom| {
                let origin = match atom {
                    Atom::Source {
                        name,
                        file,
                        line,
                        column,
                        function,
                        taint,
                    } => OriginFact::Source {
                        name: name.clone(),
                        file: Some(file.clone()),
                        function: Some(function.clone()),
                        line: Some(*line),
                        column: Some(*column),
                        call_site: None,
                        taint: Some(match taint {
                            SourceTaint::Return => "return".to_string(),
                            SourceTaint::OutSlot(slot) => format!("out{slot}"),
                        }),
                    },
                    Atom::StringLiteral(text) => OriginFact::StringLiteral { text: text.clone() },
                    Atom::Constant(value) => OriginFact::Constant {
                        value: value.to_string(),
                    },
                    Atom::Parameter {
                        function,
                        index,
                        name,
                    } => OriginFact::Parameter {
                        function: Some(function.clone()),
                        index: *index,
                        name: Some(name.clone()),
                    },
                    Atom::CallReturn {
                        callee,
                        file,
                        line,
                        column,
                    } => {
                        let _ = file;
                        OriginFact::CallReturn {
                            callee: Some(callee.clone()),
                            call_site: None,
                            line: Some(*line),
                            column: Some(*column),
                        }
                    }
                    Atom::Global(name) => OriginFact::Global {
                        address: None,
                        name: Some(name.clone()),
                    },
                    Atom::NonLiteral(reason) => OriginFact::NonLiteral {
                        reason: reason.clone(),
                    },
                    Atom::Unknown(reason) => OriginFact::Unknown {
                        reason: reason.clone(),
                    },
                };
                if self.adjusted {
                    OriginFact::Adjusted {
                        base: Box::new(origin),
                    }
                } else {
                    origin
                }
            })
            .collect();
        if let Some(frame) = &self.frame {
            origins.push(OriginFact::LocalBuffer {
                name: frame.name.clone(),
                size: frame.size,
                frame_offset: None,
            });
        }
        origins.sort();
        origins.dedup();
        origins
    }

    fn argument_facts(&self) -> ArgumentFacts {
        let origins = self.origins();
        let (room, frame_room_unknown) = match &self.frame {
            Some(frame) => match frame.size {
                Some(size) => (Some(size), None),
                None => (None, Some("unknown_local_buffer_size".to_string())),
            },
            None => (None, None),
        };
        ArgumentFacts {
            storage: None,
            conversion: None,
            origins,
            tainted: self.is_tainted(),
            is_frame: self.frame.is_some(),
            frame_offset: None,
            room,
            frame_room_unknown,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct State {
    vars: BTreeMap<String, AbsValue>,
}

impl State {
    fn join(&self, other: &Self, max_atoms: usize) -> Self {
        let mut vars = self.vars.clone();
        for (name, value) in &other.vars {
            match vars.get_mut(name) {
                Some(existing) => *existing = existing.join(value).cap(max_atoms),
                None => {
                    vars.insert(name.clone(), value.clone());
                }
            }
        }
        Self { vars }
    }
}

struct FunctionEntry {
    function: Rc<Function>,
    path: String,
    language: Language,
}

#[derive(Debug, Clone)]
struct Observation {
    sink: String,
    language: Language,
    file: String,
    line: u32,
    column: u32,
    end_line: u32,
    end_column: u32,
    function: String,
    arguments: BTreeMap<usize, ArgumentFacts>,
    flow: Vec<ResultLocation>,
}

struct Analyzer<'a> {
    query: &'a SastQuery,
    functions: Vec<FunctionEntry>,
    by_name: BTreeMap<String, Vec<usize>>,
    caller_args: Vec<Vec<AbsValue>>,
    return_values: Vec<AbsValue>,
    observations: Vec<Observation>,
    changed: bool,
    collect: bool,
}

struct FunctionRun {
    function_id: usize,
    function_name: String,
    file: String,
    language: Language,
    state: State,
    returned: AbsValue,
}

/// Analyse parsed source units and return the deterministic SAST report.
pub fn analyze_source_units(units: &[Unit], query: &SastQuery) -> SastReport {
    let mut functions = Vec::new();
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for unit in units {
        for function in &unit.functions {
            let id = functions.len();
            let function_rc = Rc::new(function.clone());
            let entry = FunctionEntry {
                function: Rc::clone(&function_rc),
                path: unit.path.clone(),
                language: unit.language,
            };
            functions.push(entry);
            let mut keys = BTreeSet::new();
            keys.insert(function.name.clone());
            keys.insert(function.plain_name().to_string());
            for key in keys {
                if key.is_empty() {
                    continue;
                }
                by_name.entry(key).or_default().push(id);
            }
        }
    }
    let param_counts: Vec<usize> = functions
        .iter()
        .map(|entry| entry.function.params.len())
        .collect();
    let caller_args = param_counts
        .iter()
        .map(|count| vec![AbsValue::empty(); *count])
        .collect();
    let return_values = vec![AbsValue::empty(); functions.len()];
    let mut analyzer = Analyzer {
        query,
        functions,
        by_name,
        caller_args,
        return_values,
        observations: Vec::new(),
        changed: false,
        collect: false,
    };

    let max_iterations = query.budgets.max_iterations.max(1);
    for _ in 0..max_iterations {
        analyzer.collect = false;
        analyzer.changed = false;
        analyzer.run_all_functions();
        if !analyzer.changed {
            break;
        }
    }
    analyzer.collect = true;
    analyzer.observations.clear();
    analyzer.run_all_functions();
    analyzer.changed = false;

    let observations = deduplicate_observations(analyzer.observations);
    let mut results = Vec::new();
    for observation in &observations {
        let site = site_facts(observation, &analyzer.functions);
        results.extend(evaluate_site(&site));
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
            ))
    });

    let mut languages: Vec<Language> = units.iter().map(|unit| unit.language).collect();
    languages.sort();
    languages.dedup();
    let files: Vec<FileReport> = units
        .iter()
        .map(|unit| FileReport {
            path: unit.path.clone(),
            language: unit.language,
            functions: unit.functions.len(),
            parse_warnings: unit.parse_warnings.len(),
        })
        .collect();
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
    let coverage = SastCoverage {
        files: units.len(),
        functions: functions_count(units),
        sink_sites: observations.len(),
        results: results.len(),
        by_check,
        unknowns_by_reason,
    };
    SastReport {
        schema: SAST_SCHEMA,
        nature: "leads",
        mode: SastMode::Source,
        languages,
        checks: CHECKS.to_vec(),
        results,
        coverage,
        budgets: query.budgets,
        files,
        function_matches: None,
        diff: None,
        equivalence: None,
    }
}

fn functions_count(units: &[Unit]) -> usize {
    units.iter().map(|unit| unit.functions.len()).sum()
}

impl Analyzer<'_> {
    fn run_all_functions(&mut self) {
        let count = self.functions.len();
        for function_id in 0..count {
            let function = Rc::clone(&self.functions[function_id].function);
            let path = self.functions[function_id].path.clone();
            let language = self.functions[function_id].language;
            let mut run = self.new_run(function_id, &function, path, language);
            self.exec_stmts(&mut run, &function.body);
            let max_atoms = self.query.budgets.max_atoms;
            let joined = self.return_values[function_id]
                .join(&run.returned)
                .cap(max_atoms);
            if joined != self.return_values[function_id] {
                self.return_values[function_id] = joined;
                self.changed = true;
            }
        }
    }

    fn new_run(
        &self,
        function_id: usize,
        function: &Function,
        file: String,
        language: Language,
    ) -> FunctionRun {
        let max_atoms = self.query.budgets.max_atoms;
        let mut state = State::default();
        for (index, param) in function.params.iter().enumerate() {
            let value = self.caller_args[function_id]
                .get(index)
                .filter(|value| !value.is_empty())
                .cloned()
                .unwrap_or_else(|| {
                    AbsValue::atom(Atom::Parameter {
                        function: function.name.clone(),
                        index,
                        name: param.name.clone(),
                    })
                });
            state.vars.insert(param.name.clone(), value.cap(max_atoms));
        }
        FunctionRun {
            function_id,
            function_name: function.name.clone(),
            file,
            language,
            state,
            returned: AbsValue::empty(),
        }
    }

    fn assign(&self, run: &mut FunctionRun, name: String, value: AbsValue) {
        run.state
            .vars
            .insert(name, value.cap(self.query.budgets.max_atoms));
    }

    fn write_into(&self, run: &mut FunctionRun, name: String, value: AbsValue, append: bool) {
        let max_atoms = self.query.budgets.max_atoms;
        let existing = run.state.vars.get(&name).cloned().unwrap_or_default();
        let frame = existing.frame.clone().or_else(|| value.frame.clone());
        let mut written = if append { existing.join(&value) } else { value };
        written.frame = frame;
        run.state.vars.insert(name, written.cap(max_atoms));
    }

    fn exec_stmts(&mut self, run: &mut FunctionRun, statements: &[Stmt]) {
        for statement in statements {
            self.exec_stmt(run, statement);
        }
    }

    fn exec_stmt(&mut self, run: &mut FunctionRun, statement: &Stmt) {
        match statement {
            Stmt::Block(items) => self.exec_stmts(run, items),
            Stmt::Decl {
                name,
                type_name,
                array,
                init,
                span,
            } => {
                let mut value = match init {
                    Some(expr) => self.eval_expr(run, expr),
                    None => AbsValue::unknown("uninitialized"),
                };
                if let Some(shape) = array {
                    let size = shape.and_then(|count| array_bytes(type_name.as_deref(), count));
                    value.frame = Some(FrameBuffer {
                        name: name.clone(),
                        size,
                    });
                    if init.is_none() {
                        value.atoms.clear();
                        value.adjusted = false;
                    }
                }
                let _ = span;
                self.assign(run, name.clone(), value);
            }
            Stmt::Assign {
                target,
                value,
                op,
                span,
            } => {
                let rhs = self.eval_expr(run, value);
                let Some(root) = lvalue_root(target) else {
                    let _ = span;
                    return;
                };
                let simple_ident = matches!(&target.kind, ExprKind::Ident(_));
                if op == "=" && simple_ident {
                    self.assign(run, root, rhs);
                } else if simple_ident {
                    let existing = run.state.vars.get(&root).cloned().unwrap_or_default();
                    let combined = existing.join(&rhs);
                    self.assign(run, root, combined);
                } else {
                    self.write_into(run, root, rhs, true);
                }
            }
            Stmt::Expr { expr, .. } => {
                let _ = self.eval_expr(run, expr);
            }
            Stmt::Return { value, .. } => {
                if let Some(expr) = value {
                    let result = self.eval_expr(run, expr);
                    let joined = run.returned.join(&result);
                    run.returned = joined.cap(self.query.budgets.max_atoms);
                }
            }
            Stmt::If {
                cond,
                then_branch,
                else_branch,
                ..
            } => {
                let _ = self.eval_expr(run, cond);
                let base = run.state.clone();
                let mut then_state = base.clone();
                let mut then_run = FunctionRun {
                    function_id: run.function_id,
                    function_name: run.function_name.clone(),
                    file: run.file.clone(),
                    language: run.language,
                    state: std::mem::take(&mut then_state),
                    returned: run.returned.clone(),
                };
                self.exec_stmt(&mut then_run, then_branch);
                let then_returned = then_run.returned.clone();
                let then_state = then_run.state;
                let mut else_state = base.clone();
                let else_returned = if let Some(else_branch) = else_branch {
                    let mut else_run = FunctionRun {
                        function_id: run.function_id,
                        function_name: run.function_name.clone(),
                        file: run.file.clone(),
                        language: run.language,
                        state: std::mem::take(&mut else_state),
                        returned: run.returned.clone(),
                    };
                    self.exec_stmt(&mut else_run, else_branch);
                    let returned = else_run.returned.clone();
                    else_state = else_run.state;
                    returned
                } else {
                    run.returned.clone()
                };
                run.state = then_state.join(&else_state, self.query.budgets.max_atoms);
                run.returned = then_returned
                    .join(&else_returned)
                    .cap(self.query.budgets.max_atoms);
            }
            Stmt::While { cond, body, .. } => {
                let _ = self.eval_expr(run, cond);
                let base = run.state.clone();
                let mut loop_state = base;
                for _ in 0..self.query.budgets.max_loop_passes.max(1) {
                    let mut body_run = FunctionRun {
                        function_id: run.function_id,
                        function_name: run.function_name.clone(),
                        file: run.file.clone(),
                        language: run.language,
                        state: loop_state.clone(),
                        returned: run.returned.clone(),
                    };
                    let _ = self.eval_expr(&mut body_run, cond);
                    self.exec_stmt(&mut body_run, body);
                    run.returned = run
                        .returned
                        .join(&body_run.returned)
                        .cap(self.query.budgets.max_atoms);
                    let joined = loop_state.join(&body_run.state, self.query.budgets.max_atoms);
                    if joined == loop_state {
                        loop_state = joined;
                        break;
                    }
                    loop_state = joined;
                }
                run.state = loop_state;
            }
            Stmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    self.exec_stmt(run, init);
                }
                let base = run.state.clone();
                let mut loop_state = base;
                for _ in 0..self.query.budgets.max_loop_passes.max(1) {
                    let mut body_run = FunctionRun {
                        function_id: run.function_id,
                        function_name: run.function_name.clone(),
                        file: run.file.clone(),
                        language: run.language,
                        state: loop_state.clone(),
                        returned: run.returned.clone(),
                    };
                    if let Some(cond) = cond {
                        let _ = self.eval_expr(&mut body_run, cond);
                    }
                    self.exec_stmt(&mut body_run, body);
                    if let Some(update) = update {
                        self.exec_stmt(&mut body_run, update);
                    }
                    run.returned = run
                        .returned
                        .join(&body_run.returned)
                        .cap(self.query.budgets.max_atoms);
                    let joined = loop_state.join(&body_run.state, self.query.budgets.max_atoms);
                    if joined == loop_state {
                        loop_state = joined;
                        break;
                    }
                    loop_state = joined;
                }
                run.state = loop_state;
            }
            Stmt::Switch { expr, body, .. } => {
                let _ = self.eval_expr(run, expr);
                self.exec_stmt(run, body);
            }
            Stmt::Break(_) | Stmt::Continue(_) | Stmt::Empty(_) | Stmt::Unparsed(_) => {}
        }
    }

    fn eval_expr(&mut self, run: &mut FunctionRun, expr: &Expr) -> AbsValue {
        let max_atoms = self.query.budgets.max_atoms;
        match &expr.kind {
            ExprKind::StringLiteral(text) => AbsValue::literal(text.clone()),
            ExprKind::InterpolatedString(_) => {
                AbsValue::atom(Atom::NonLiteral("interpolated_string".to_string()))
            }
            ExprKind::CharLiteral(text) => {
                AbsValue::constant(text.chars().next().map_or(0, |ch| ch as i64))
            }
            ExprKind::Number(value) => AbsValue::constant(*value),
            ExprKind::Float(_) => AbsValue::atom(Atom::NonLiteral("float_literal".to_string())),
            ExprKind::Bool(value) => AbsValue::constant(i64::from(*value)),
            ExprKind::Ident(name) => run
                .state
                .vars
                .get(name)
                .cloned()
                .unwrap_or_else(|| AbsValue::atom(Atom::Global(name.clone()))),
            ExprKind::Call {
                callee,
                args,
                receiver,
            } => self.eval_call(run, callee, args, receiver.as_deref(), &expr.span),
            ExprKind::Unary { op, expr: inner } => {
                let value = self.eval_expr(run, inner);
                match op.as_str() {
                    "&" | "*" => value,
                    "-" => {
                        if value.atoms.len() == 1 && value.frame.is_none() {
                            if let Some(Atom::Constant(number)) = value.atoms.iter().next() {
                                return AbsValue::constant(-number);
                            }
                        }
                        AbsValue {
                            adjusted: true,
                            ..value
                        }
                    }
                    _ => AbsValue {
                        adjusted: true,
                        ..value
                    },
                }
            }
            ExprKind::Binary { op, left, right } => {
                let left_value = self.eval_expr(run, left);
                let right_value = self.eval_expr(run, right);
                if op == "+" {
                    if let (Some(left_text), Some(right_text)) =
                        (left_value.only_literal(), right_value.only_literal())
                    {
                        return AbsValue::literal(format!("{left_text}{right_text}"));
                    }
                }
                if left_value.frame.is_none()
                    && right_value.frame.is_none()
                    && left_value.atoms.len() == 1
                    && right_value.atoms.len() == 1
                    && let (Some(Atom::Constant(left_number)), Some(Atom::Constant(right_number))) = (
                        left_value.atoms.iter().next(),
                        right_value.atoms.iter().next(),
                    )
                {
                    let value = match op.as_str() {
                        "+" => left_number.checked_add(*right_number),
                        "-" => left_number.checked_sub(*right_number),
                        "*" => left_number.checked_mul(*right_number),
                        _ => None,
                    };
                    if let Some(value) = value {
                        return AbsValue::constant(value);
                    }
                }
                let mut joined = left_value.join(&right_value).cap(max_atoms);
                joined.adjusted = true;
                joined
            }
            ExprKind::Member { base, .. } => self.eval_expr(run, base),
            ExprKind::Index { base, .. } => {
                let mut value = self.eval_expr(run, base);
                value.adjusted = true;
                value
            }
            ExprKind::Cast { expr: inner, .. } => self.eval_expr(run, inner),
            ExprKind::Conditional {
                cond,
                then_expr,
                else_expr,
            } => {
                let _ = self.eval_expr(run, cond);
                let then_value = self.eval_expr(run, then_expr);
                let else_value = self.eval_expr(run, else_expr);
                then_value.join(&else_value).cap(max_atoms)
            }
            ExprKind::Unknown => AbsValue::unknown("unparsed_expression"),
        }
    }

    fn eval_call(
        &mut self,
        run: &mut FunctionRun,
        callee: &str,
        args: &[Expr],
        receiver: Option<&Expr>,
        span: &super::ir::Span,
    ) -> AbsValue {
        let max_atoms = self.query.budgets.max_atoms;
        let receiver_value = receiver.map(|receiver| self.eval_expr(run, receiver));
        let candidates = name_candidates(callee, run.language);
        let source_spec = self
            .query
            .sources
            .iter()
            .find(|spec| candidates.iter().any(|name| *name == spec.name))
            .cloned();
        let sink_spec = self
            .query
            .sinks
            .iter()
            .find(|spec| candidates.iter().any(|name| *name == spec.name))
            .cloned();
        let prop = candidates.iter().find_map(|name| propagator(name)).copied();

        let arg_values: Vec<AbsValue> = args.iter().map(|arg| self.eval_expr(run, arg)).collect();

        let mut result = AbsValue::empty();

        if let Some(source) = &source_spec {
            match source.taint {
                SourceTaint::Return => {
                    result = result.join(&AbsValue::atom(Atom::Source {
                        name: source.name.clone(),
                        file: span.file.clone(),
                        line: span.start_line,
                        column: span.start_column,
                        function: run.function_name.clone(),
                        taint: source.taint,
                    }));
                }
                SourceTaint::OutSlot(slot) => {
                    if let Some(arg) = args.get(slot)
                        && let Some(root) = lvalue_root(arg)
                    {
                        let source_value = AbsValue::atom(Atom::Source {
                            name: source.name.clone(),
                            file: span.file.clone(),
                            line: span.start_line,
                            column: span.start_column,
                            function: run.function_name.clone(),
                            taint: source.taint,
                        });
                        // Preserve the destination buffer's frame, replace its
                        // contents with the source value.
                        let frame = run
                            .state
                            .vars
                            .get(&root)
                            .and_then(|value| value.frame.clone())
                            .or_else(|| arg_values.get(slot).and_then(|value| value.frame.clone()));
                        let mut written = source_value;
                        written.frame = frame;
                        run.state.vars.insert(root, written.cap(max_atoms));
                    }
                }
            }
        }

        if let Some(prop) = prop {
            let dest_slot = prop.dest_slot;
            if let Some(dest_expr) = args.get(dest_slot)
                && let Some(root) = lvalue_root(dest_expr)
            {
                let mut copied = AbsValue::empty();
                for &slot in prop.data_slots {
                    if let Some(value) = arg_values.get(slot) {
                        copied = copied.join(value).cap(max_atoms);
                    }
                }
                if let Some(format_slot) = prop.format_slot {
                    if let Some(format_value) = arg_values.get(format_slot) {
                        copied = copied.join(format_value).cap(max_atoms);
                        if let Some(format_text) = format_value.only_literal() {
                            for (index, _) in
                                printf_conversions(&format_text).into_iter().enumerate()
                            {
                                if let Some(value) = arg_values.get(format_slot + 1 + index) {
                                    copied = copied.join(value).cap(max_atoms);
                                }
                            }
                        } else {
                            for value in arg_values.iter().skip(format_slot + 1) {
                                copied = copied.join(value).cap(max_atoms);
                            }
                        }
                    }
                }
                let append = is_append_propagator(prop.name);
                let existing = run.state.vars.get(&root).cloned().unwrap_or_default();
                let frame = existing.frame.clone().or_else(|| {
                    arg_values
                        .get(dest_slot)
                        .and_then(|value| value.frame.clone())
                });
                let mut written = if append {
                    existing.join(&copied)
                } else {
                    copied
                };
                written.frame = frame;
                let written = written.cap(max_atoms);
                run.state.vars.insert(root, written.clone());
                if result.is_empty() {
                    result = written;
                }
            }
        }

        if let Some(sink) = &sink_spec
            && self.collect
        {
            let observation = self.build_observation(run, sink, span, args, &arg_values);
            self.observations.push(observation);
        }

        if source_spec.is_none() && prop.is_none() && sink_spec.is_none() {
            let targets = self.resolve_functions(&candidates);
            if !targets.is_empty() {
                if !self.collect {
                    for &function_id in &targets {
                        let param_count = self.functions[function_id].function.params.len();
                        for slot in 0..param_count.min(arg_values.len()) {
                            let old = self.caller_args[function_id][slot].clone();
                            let new = old.join(&arg_values[slot]).cap(max_atoms);
                            if new != old {
                                self.caller_args[function_id][slot] = new;
                                self.changed = true;
                            }
                        }
                    }
                }
                for &function_id in &targets {
                    let returned = &self.return_values[function_id];
                    if !returned.is_empty() {
                        result = result.join(returned).cap(max_atoms);
                    }
                }
                if result.is_empty() {
                    result = AbsValue::atom(Atom::CallReturn {
                        callee: callee.to_string(),
                        file: span.file.clone(),
                        line: span.start_line,
                        column: span.start_column,
                    });
                }
            } else {
                result = AbsValue::atom(Atom::CallReturn {
                    callee: callee.to_string(),
                    file: span.file.clone(),
                    line: span.start_line,
                    column: span.start_column,
                });
            }
        } else if result.is_empty() {
            result = AbsValue::atom(Atom::CallReturn {
                callee: callee.to_string(),
                file: span.file.clone(),
                line: span.start_line,
                column: span.start_column,
            });
        }

        if let Some(receiver_value) = receiver_value {
            result = result.join(&receiver_value).cap(max_atoms);
        }
        result.cap(max_atoms)
    }

    fn resolve_functions(&self, candidates: &[String]) -> Vec<usize> {
        let mut ids = BTreeSet::new();
        for candidate in candidates {
            if let Some(list) = self.by_name.get(candidate) {
                ids.extend(list.iter().copied());
            }
        }
        ids.into_iter().collect()
    }

    fn build_observation(
        &self,
        run: &FunctionRun,
        sink: &SinkSpec,
        span: &super::ir::Span,
        args: &[Expr],
        arg_values: &[AbsValue],
    ) -> Observation {
        let mut facts: BTreeMap<usize, ArgumentFacts> = BTreeMap::new();
        let mut slots: BTreeSet<usize> = sink.slots.iter().copied().collect();
        if let Some(format_slot) = sink.format_slot {
            slots.insert(format_slot);
            let mut conversions: Vec<String> = Vec::new();
            if let Some(value) = arg_values.get(format_slot) {
                if let Some(text) = value.only_literal() {
                    conversions = printf_conversions(&text);
                    for index in 0..conversions.len() {
                        if format_slot + 1 + index < arg_values.len() {
                            slots.insert(format_slot + 1 + index);
                        }
                    }
                } else {
                    for slot in format_slot + 1..arg_values.len() {
                        slots.insert(slot);
                    }
                }
            }
            for (index, conversion) in conversions.into_iter().enumerate() {
                let slot = format_slot + 1 + index;
                if let Some(value) = arg_values.get(slot) {
                    let mut arg_facts = value.argument_facts();
                    arg_facts.conversion = Some(conversion);
                    facts.insert(slot, arg_facts);
                }
            }
        }
        for slot in slots {
            if facts.contains_key(&slot) {
                continue;
            }
            if let Some(value) = arg_values.get(slot) {
                facts.insert(slot, value.argument_facts());
            }
        }
        let _ = args;
        let mut flow = Vec::new();
        for arg in facts.values() {
            for origin in &arg.origins {
                if let Some(location) = source_location_of(origin) {
                    flow.push(location);
                }
            }
        }
        flow.sort();
        flow.dedup();
        flow.push(ResultLocation::from_span(span));
        Observation {
            sink: sink.name.clone(),
            language: run.language,
            file: span.file.clone(),
            line: span.start_line,
            column: span.start_column,
            end_line: span.end_line,
            end_column: span.end_column,
            function: run.function_name.clone(),
            arguments: facts,
            flow,
        }
    }
}

fn site_facts(observation: &Observation, functions: &[FunctionEntry]) -> SiteFacts {
    let seed = format!("source:{}:{}", observation.file, observation.function);
    let _ = functions;
    SiteFacts {
        origin: FindingOrigin::Source,
        language: observation.language,
        sink: observation.sink.clone(),
        function: Some(observation.function.clone()),
        location: ResultLocation {
            file: Some(observation.file.clone()),
            line: Some(observation.line),
            column: Some(observation.column),
            end_line: Some(observation.end_line),
            end_column: Some(observation.end_column),
            address: None,
            function_address: None,
        },
        source_location: None,
        arguments: observation.arguments.clone(),
        flow: observation.flow.clone(),
        fingerprint_seed: seed,
    }
}

fn source_location_of(origin: &OriginFact) -> Option<ResultLocation> {
    match origin {
        OriginFact::Source {
            name,
            file,
            line,
            column,
            ..
        } => {
            let _ = name;
            Some(ResultLocation {
                file: file.clone(),
                line: *line,
                column: *column,
                end_line: *line,
                end_column: *column,
                address: None,
                function_address: None,
            })
        }
        OriginFact::Adjusted { base } => source_location_of(base),
        _ => None,
    }
}

fn deduplicate_observations(observations: Vec<Observation>) -> Vec<Observation> {
    let mut merged: BTreeMap<(String, String, u32, u32, String), Observation> = BTreeMap::new();
    for observation in observations {
        let key = (
            observation.function.clone(),
            observation.file.clone(),
            observation.line,
            observation.column,
            observation.sink.clone(),
        );
        match merged.get_mut(&key) {
            Some(existing) => {
                for (slot, arg) in observation.arguments {
                    match existing.arguments.get_mut(&slot) {
                        Some(known) => {
                            known.origins.extend(arg.origins);
                            known.origins.sort();
                            known.origins.dedup();
                            known.tainted |= arg.tainted;
                            known.is_frame |= arg.is_frame;
                            known.room = known.room.or(arg.room);
                            known.frame_room_unknown =
                                known.frame_room_unknown.take().or(arg.frame_room_unknown);
                            if known.conversion.is_none() {
                                known.conversion = arg.conversion;
                            }
                        }
                        None => {
                            existing.arguments.insert(slot, arg);
                        }
                    }
                }
                existing.flow.extend(observation.flow);
                existing.flow.sort();
                existing.flow.dedup();
            }
            None => {
                merged.insert(key, observation);
            }
        }
    }
    merged.into_values().collect()
}

fn lvalue_root(expr: &Expr) -> Option<String> {
    match &expr.kind {
        ExprKind::Ident(name) => Some(name.clone()),
        ExprKind::Member { base, .. } => lvalue_root(base),
        ExprKind::Index { base, .. } => lvalue_root(base),
        ExprKind::Unary { op, expr } if op == "*" => lvalue_root(expr),
        _ => None,
    }
}

fn name_candidates(callee: &str, language: Language) -> Vec<String> {
    let mut candidates = Vec::new();
    let mut push = |name: &str| {
        if !name.is_empty() && !candidates.iter().any(|known| known == name) {
            candidates.push(name.to_string());
        }
    };
    push(callee);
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
    push(last);
    push(canonical_import_name(last));
    push(canonical_import_name(callee));
    if language == Language::Python {
        push(&last.to_ascii_lowercase());
        push(&callee.to_ascii_lowercase());
    }
    candidates
}

fn array_bytes(type_name: Option<&str>, count: u64) -> Option<u64> {
    let type_name = type_name?.to_ascii_lowercase();
    let element = if type_name.contains("wchar_t") {
        4
    } else if type_name.contains("char") {
        1
    } else if type_name.contains("short") {
        2
    } else if type_name.contains("double")
        || type_name.contains("long")
        || type_name.contains("size_t")
        || type_name.contains('*')
    {
        8
    } else if type_name.contains("int") || type_name.contains("float") {
        4
    } else {
        return None;
    };
    count.checked_mul(element)
}
