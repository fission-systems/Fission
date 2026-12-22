//! Run an incremental script the way a solver binary does: answer each
//! `check-sat`, `get-model`, `get-value`, `get-info` and `echo`, one response
//! per command, in script order.
//!
//! A check reuses the previous [`Solver`] when its problem extends the
//! previous check's assertion list and declarations (so learned clauses and
//! lowering stay warm across `check-sat` and `push`); otherwise it starts a
//! fresh [`Solver`] from the problem the reader made of it
//! ([`super::Check`]). The commands that follow a check read its solver's
//! model until the next check. A model is a model of the whole check,
//! including the axioms the reader generated for it.
//!
//! What is not printed, said plainly instead of dropped: arrays and functions
//! are not part of a model here (a comment line in `get-model` names them),
//! and `get-value` of an array is an error response. The elements of a
//! `declare-sort` sort are named `S!val!k` in order of first appearance.

use std::collections::{BTreeMap, HashSet};

use super::read::{parse_incremental_script, Check, ReadError, Step, ValueSort, ValueTerm};
use crate::arith::{self, ArithModel, ArithProblem, Q};
use crate::ast::{Sort, SymExpr, SymNodeId};
use crate::{SatResult, Solver};

/// The responses of a script, one per command that prints.
pub fn run_script(text: &str) -> Result<Vec<String>, ReadError> {
    run_script_inner(text).map(|(out, _stats)| out)
}

/// How often a check actually reused the previous check's solver.
#[derive(Default)]
struct RunStats {
    reused_checks: usize,
}

fn run_script_inner(text: &str) -> Result<(Vec<String>, RunStats), ReadError> {
    let script = parse_incremental_script(text)?;
    // The values a check is asked for: each `get-value` term after it, until
    // the next check or a change of the assertion stack, becomes a fresh
    // variable defined as the term. The model of the check then holds its
    // value, with nothing evaluated afterwards.
    let mut slots: BTreeMap<usize, Vec<(usize, usize)>> = BTreeMap::new();
    let mut assignment_checks: HashSet<usize> = HashSet::new();
    let mut current = None;
    for (at, step) in script.steps.iter().enumerate() {
        match step {
            Step::Check(index) => current = Some(*index),
            Step::Invalidate => current = None,
            Step::GetValue(terms) => {
                if let Some(index) = current {
                    for term in 0..terms.len() {
                        slots.entry(index).or_default().push((at, term));
                    }
                }
            }
            Step::Eval(_) => {
                if let Some(index) = current {
                    slots.entry(index).or_default().push((at, 0));
                }
            }
            Step::GetAssignment => {
                if let Some(index) = current {
                    assignment_checks.insert(index);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    let mut last: Option<Last> = None;
    let mut solver: Option<Solver> = None;
    let mut cached_declarations: BTreeMap<String, (SymNodeId, SymExpr)> = BTreeMap::new();
    let mut cached_assertions: Vec<SymExpr> = Vec::new();
    let mut can_reuse = false;
    let mut stats = RunStats::default();
    for (at, step) in script.steps.iter().enumerate() {
        match step {
            Step::Check(index) => {
                let check = &script.checks[*index];
                let slots_here = slots.get(index).map(Vec::as_slice).unwrap_or_default();
                let has_assignment = assignment_checks.contains(index);
                let extendable = can_reuse
                    && solver.is_some()
                    && check.assertions.len() >= cached_assertions.len()
                    && check.assertions[..cached_assertions.len()] == cached_assertions[..]
                    && cached_declarations.iter().all(|(name, (_, var))| {
                        check.declarations.get(name) == Some(var)
                    });
                let solver = if extendable {
                    stats.reused_checks += 1;
                    solver.as_mut().expect("checked is_some")
                } else {
                    cached_declarations.clear();
                    cached_assertions.clear();
                    solver.insert(Solver::new())
                };
                let mut declared = BTreeMap::new();
                for (name, var) in &check.declarations {
                    if let Some((id, _)) = cached_declarations.get(name) {
                        declared.insert(name.clone(), *id);
                    } else {
                        let id = solver.register_node(var.clone());
                        declared.insert(name.clone(), id);
                        cached_declarations.insert(name.clone(), (id, var.clone()));
                    }
                }
                for assertion in &check.assertions[cached_assertions.len()..] {
                    solver.assert(assertion.clone());
                }
                cached_assertions = check.assertions.clone();
                // What reading the `get-value` / `eval` terms added to the
                // arithmetic.
                let mut problem = check.arith.clone();
                let mut values = BTreeMap::new();
                for &(step_at, term) in slots_here {
                    let value_term = match &script.steps[step_at] {
                        Step::GetValue(terms) => &terms[term],
                        Step::Eval(term) => term,
                        _ => continue,
                    };
                    merge_extra(&mut problem, solver, &value_term.extra);
                    if value_term.poly.is_some() {
                        continue;
                    }
                    let expr = &value_term.expr;
                    let width = width_of_expr(expr);
                    let var = SymExpr::new_var(&format!("get-value!{step_at}!{term}"), width);
                    solver.assert(SymExpr::Eq(Box::new(var.clone()), Box::new(expr.clone())));
                    values.insert((step_at, term), (solver.register_node(var), width));
                }
                let mut assignments = BTreeMap::new();
                if has_assignment {
                    for (name, expr) in &check.named_bools {
                        let var = SymExpr::new_var(&format!("get-assignment!{name}"), 1);
                        solver.assert(SymExpr::Eq(Box::new(var.clone()), Box::new(expr.clone())));
                        assignments.insert(name.clone(), (solver.register_node(var), 1u32));
                    }
                }
                let outcome = arith::check_sat(solver, &problem, &check.assumptions);
                let verdict = outcome.result;
                out.push(
                    match verdict {
                        SatResult::Sat => "sat",
                        SatResult::Unsat => "unsat",
                        SatResult::Unknown => "unknown",
                    }
                    .to_owned(),
                );
                // A reused search must be over exactly the base assertions:
                // get-value variables, helper axioms or arithmetic splits
                // added another assertion, so the next check gets a fresh
                // solver.
                can_reuse = slots_here.is_empty()
                    && !has_assignment
                    && check.assumptions.is_empty()
                    && solver.assertions().len() == cached_assertions.len();
                last = Some(Last {
                    verdict,
                    check: *index,
                    declared,
                    values,
                    assignments,
                    names: BTreeMap::new(),
                    arith: outcome.model,
                    reason: outcome.reason,
                });
            }
            Step::Invalidate => last = None,
            Step::Echo(text) => out.push(text.clone()),
            Step::GetInfo(key) => out.push(get_info(key, last.as_ref(), solver.as_ref())),
            Step::InfoText(text) => out.push(text.clone()),
            Step::GetOption(value) => out.push(value.clone()),
            Step::ModelUnavailable => out.push(not_available()),
            Step::GetModel => out.push(match (last.as_mut(), solver.as_ref()) {
                (Some(last), Some(solver)) if last.verdict == SatResult::Sat => {
                    get_model(last, &script.checks, solver)
                }
                _ => not_available(),
            }),
            Step::GetValue(terms) => out.push(match (last.as_mut(), solver.as_ref()) {
                (Some(last), Some(solver)) if last.verdict == SatResult::Sat => {
                    get_value(last, at, terms, solver)
                }
                _ => not_available(),
            }),
            Step::Eval(term) => out.push(match (last.as_mut(), solver.as_ref()) {
                (Some(last), Some(solver)) if last.verdict == SatResult::Sat => {
                    eval_value(last, at, term, solver)
                }
                _ => not_available(),
            }),
            Step::Simplify(text) => out.push(text.clone()),
            Step::GetAssignment => out.push(match (last.as_ref(), solver.as_ref()) {
                (Some(last), Some(solver)) if last.verdict == SatResult::Sat => {
                    get_assignment(last, solver)
                }
                _ => not_available(),
            }),
            Step::GetAssertions(texts) => out.push(if texts.is_empty() {
                "()".to_owned()
            } else {
                format!("(\n  {}\n)", texts.join("\n  "))
            }),
            Step::GetUnsatCore { enabled } => out.push(match last.as_ref() {
                _ if !enabled => {
                    "(error \"unsat core generation is not enabled; set :produce-unsat-cores true\")"
                        .to_owned()
                }
                Some(last) if last.verdict == SatResult::Unsat => {
                    let check = &script.checks[last.check];
                    let kept = reduce(check, true);
                    let names: Vec<&str> = kept
                        .iter()
                        .map(|&i| check.named[i].0.as_str())
                        .collect();
                    format!("({})", names.join(" "))
                }
                _ => "(error \"unsat core is not available\")".to_owned(),
            }),
            Step::GetUnsatAssumptions { enabled } => out.push(match last.as_ref() {
                _ if !enabled => {
                    "(error \"unsat assumptions generation is not enabled; set :produce-unsat-assumptions true\")"
                        .to_owned()
                }
                Some(last) if last.verdict == SatResult::Unsat => {
                    let check = &script.checks[last.check];
                    let kept = reduce(check, false);
                    let texts: Vec<&str> = kept
                        .iter()
                        .map(|&i| check.assumption_texts[i].as_str())
                        .collect();
                    format!("({})", texts.join(" "))
                }
                _ => "(error \"unsat assumptions are not available\")".to_owned(),
            }),
            Step::GetProof => {
                out.push("(error \"proofs are not produced by this solver\")".to_owned())
            }
        }
    }
    Ok((out, stats))
}

struct Last {
    verdict: SatResult,
    check: usize,
    /// The registered variable of each declared constant.
    declared: BTreeMap<String, crate::ast::SymNodeId>,
    /// The variable defined as each `get-value` / `eval` term of the check,
    /// and its width.
    values: BTreeMap<(usize, usize), (crate::ast::SymNodeId, u32)>,
    /// The variable defined as each named Boolean term, for `get-assignment`.
    assignments: BTreeMap<String, (crate::ast::SymNodeId, u32)>,
    /// The number of each element of an uninterpreted sort, by first
    /// appearance: (sort, value bytes) -> k.
    names: BTreeMap<(u32, Vec<u8>), usize>,
    /// The values of the `Int` and `Real` variables.
    arith: Option<ArithModel>,
    /// Why the arithmetic made the answer `unknown`.
    reason: Option<String>,
}

/// Add what a `get-value` term needed (variables, atoms, axioms) to the
/// check's arithmetic problem and the solver.
fn merge_extra(problem: &mut ArithProblem, solver: &mut Solver, extra: &super::read::ArithExtra) {
    let end = extra.vars_start + extra.vars.len();
    if end > problem.vars.len() {
        let have = problem.vars.len().saturating_sub(extra.vars_start);
        problem.vars.extend(extra.vars[have..].iter().cloned());
    }
    for atom in &extra.atoms {
        if !problem.atoms.iter().any(|known| known.var == atom.var) {
            problem.atoms.push(atom.clone());
        }
    }
    for axiom in &extra.axioms {
        solver.assert(axiom.clone());
    }
}

/// The answer of `check` with some of its assertions, or assumptions, left out.
fn solve_without(
    check: &Check,
    skip_assertions: &HashSet<usize>,
    skip_assumptions: &HashSet<usize>,
) -> SatResult {
    let mut solver = Solver::new();
    for var in check.declarations.values() {
        solver.register_node(var.clone());
    }
    for (index, assertion) in check.assertions.iter().enumerate() {
        if !skip_assertions.contains(&index) {
            solver.assert(assertion.clone());
        }
    }
    let assumptions: Vec<SymExpr> = check
        .assumptions
        .iter()
        .enumerate()
        .filter(|(index, _)| !skip_assumptions.contains(index))
        .map(|(_, assumption)| assumption.clone())
        .collect();
    arith::check_sat(&mut solver, &check.arith, &assumptions).result
}

/// An irreducible subset of the named assertions (`named`) or of the
/// assumptions, with which the check is still `unsat`: each candidate is
/// dropped in turn and stays dropped if the rest is still `unsat`. An
/// `unknown` keeps the candidate, so the result is always a valid core. The
/// unnamed assertions always stay.
fn reduce(check: &Check, named: bool) -> Vec<usize> {
    let count = if named {
        check.named.len()
    } else {
        check.assumptions.len()
    };
    let mut dropped = HashSet::new();
    let mut kept = Vec::new();
    for candidate in 0..count {
        dropped.insert(candidate);
        let verdict = if named {
            let skip: HashSet<usize> = dropped.iter().map(|&i| check.named[i].1).collect();
            solve_without(check, &skip, &HashSet::new())
        } else {
            solve_without(check, &HashSet::new(), &dropped)
        };
        if verdict != SatResult::Unsat {
            dropped.remove(&candidate);
            kept.push(candidate);
        }
    }
    kept
}

fn not_available() -> String {
    "(error \"model is not available\")".to_owned()
}

fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('"', "\"\""))
}

fn get_info(key: &str, last: Option<&Last>, solver: Option<&Solver>) -> String {
    match key {
        ":name" => "(:name \"fission-solver\")".to_owned(),
        ":version" => format!("(:version {})", quoted(env!("CARGO_PKG_VERSION"))),
        ":reason-unknown" => {
            let reason = last
                .filter(|last| last.verdict == SatResult::Unknown)
                .and_then(|last| {
                    last.reason.clone().or_else(|| {
                        solver
                            .and_then(|s| s.last_unknown())
                            .map(|r| format!("{r:?}"))
                    })
                })
                .unwrap_or_default();
            format!("(:reason-unknown {})", quoted(&reason))
        }
        _ => "unsupported".to_owned(),
    }
}

/// The bits of a registered variable in the model, as little-endian bytes.
fn value_bytes(solver: &Solver, id: crate::ast::SymNodeId, width: u32) -> Option<Vec<u8>> {
    if width <= 64 {
        let raw = solver.get_value(id)?;
        Some(raw.to_le_bytes()[..(width as usize).div_ceil(8)].to_vec())
    } else {
        Some(solver.get_wide_model_value(id)?.le_bytes.clone())
    }
}

fn bit(bytes: &[u8], at: u32) -> bool {
    (bytes[at as usize / 8] >> (at % 8)) & 1 == 1
}

fn bits(bytes: &[u8], high: u32, low: u32) -> String {
    (low..=high)
        .rev()
        .map(|i| if bit(bytes, i) { '1' } else { '0' })
        .collect()
}

fn sort_name(sort: &ValueSort) -> String {
    match sort {
        ValueSort::Bool => "Bool".to_owned(),
        ValueSort::BitVec(w) => format!("(_ BitVec {w})"),
        ValueSort::Float { eb: 5, sb: 11 } => "Float16".to_owned(),
        ValueSort::Float { eb: 8, sb: 24 } => "Float32".to_owned(),
        ValueSort::Float { eb: 11, sb: 53 } => "Float64".to_owned(),
        ValueSort::Float { eb: 15, sb: 113 } => "Float128".to_owned(),
        ValueSort::Float { eb, sb } => format!("(_ FloatingPoint {eb} {sb})"),
        ValueSort::RoundingMode => "RoundingMode".to_owned(),
        ValueSort::Int => "Int".to_owned(),
        ValueSort::Real => "Real".to_owned(),
        ValueSort::Uninterpreted { name, .. } => name.clone(),
    }
}

fn format_value(sort: &ValueSort, bytes: &[u8], last: &mut Last) -> String {
    match sort {
        ValueSort::Bool => (if bit(bytes, 0) { "true" } else { "false" }).to_owned(),
        ValueSort::BitVec(w) => {
            if w % 4 == 0 {
                let digits: String = (0..w / 4)
                    .rev()
                    .map(|i| {
                        let nibble =
                            (0..4).fold(0u32, |n, b| n | (u32::from(bit(bytes, i * 4 + b)) << b));
                        char::from_digit(nibble, 16).expect("a nibble")
                    })
                    .collect();
                format!("#x{digits}")
            } else {
                format!("#b{}", bits(bytes, w - 1, 0))
            }
        }
        ValueSort::RoundingMode => match bytes[0] & 7 {
            1 => "roundNearestTiesToAway",
            2 => "roundTowardPositive",
            3 => "roundTowardNegative",
            4 => "roundTowardZero",
            // 0, and the reserved codes the solver reads as nearest-even
            _ => "roundNearestTiesToEven",
        }
        .to_owned(),
        ValueSort::Float { eb, sb } => {
            let width = if (*eb, *sb) == (15, 64) { 80 } else { eb + sb };
            let negative = bit(bytes, width - 1);
            let exponent = bits(bytes, width - 2, width - 1 - eb);
            // The x87 layout stores the integer bit before the fraction.
            let fraction = bits(bytes, sb - 2, 0);
            let sign = if negative { "-" } else { "+" };
            if exponent.chars().all(|c| c == '1') {
                if fraction.chars().all(|c| c == '0') {
                    format!("(_ {sign}oo {eb} {sb})")
                } else {
                    format!("(_ NaN {eb} {sb})")
                }
            } else if exponent.chars().all(|c| c == '0') && fraction.chars().all(|c| c == '0') {
                format!("(_ {sign}zero {eb} {sb})")
            } else {
                format!("(fp #b{} #b{exponent} #b{fraction})", u8::from(negative))
            }
        }
        ValueSort::Int | ValueSort::Real => unreachable!("printed by format_number"),
        ValueSort::Uninterpreted { name, id } => {
            let key = (*id, bytes.to_vec());
            let next = last.names.len();
            let k = *last.names.entry(key).or_insert(next);
            let prefix: String = name
                .trim_start_matches('(')
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '!' | '~'))
                .collect();
            let prefix = if prefix.is_empty() { "val" } else { &prefix };
            format!("{prefix}!val!{k}")
        }
    }
}

fn width_of_expr(expr: &SymExpr) -> u32 {
    match expr.get_sort() {
        Sort::BitVector(w) | Sort::Float(w) => w,
        _ => 0,
    }
}

fn get_model(last: &mut Last, checks: &[Check], solver: &Solver) -> String {
    let check = &checks[last.check];
    let mut lines = Vec::new();
    for (name, sort) in &check.sorts {
        let Some(var) = check.declarations.get(name) else {
            continue;
        };
        let width = width_of_expr(var);
        let bytes = last
            .declared
            .get(name)
            .and_then(|id| value_bytes(solver, *id, width));
        let value = match bytes {
            Some(bytes) => format_value(sort, &bytes, last),
            None => "; no value".to_owned(),
        };
        lines.push((
            name.clone(),
            format!("  (define-fun {name} () {} {value})", sort_name(sort)),
        ));
    }
    if let Some(model) = &last.arith {
        for (index, var) in check.arith.vars.iter().enumerate() {
            if var.name.starts_with("arith!") {
                continue;
            }
            let value = model.values.get(index).copied().unwrap_or(Q::ZERO);
            let (sort, text) = if var.int {
                ("Int", format_number(value, false))
            } else {
                ("Real", format_number(value, true))
            };
            lines.push((
                var.name.clone(),
                format!("  (define-fun {} () {sort} {text})", var.name),
            ));
        }
    }
    lines.sort_by(|a, b| a.0.cmp(&b.0));
    let hidden: Vec<&str> = check
        .declarations
        .keys()
        .filter(|name| !check.sorts.contains_key(*name))
        .chain(check.functions.iter())
        .map(String::as_str)
        .collect();
    let mut text = String::from("(\n");
    for (_, line) in lines {
        text.push_str(&line);
        text.push('\n');
    }
    if !hidden.is_empty() {
        text.push_str(&format!(
            "  ; functions and arrays are not printed: {}\n",
            hidden.join(" ")
        ));
    }
    text.push(')');
    text
}

/// An `Int` as `5` / `(- 5)`; a `Real` as `2.0`, `(/ 1.0 3.0)`, `(- 2.0)`.
fn format_number(value: Q, real: bool) -> String {
    let magnitude = value.numerator().unsigned_abs();
    let den = value.denominator();
    let positive = if !real {
        magnitude.to_string()
    } else if den == 1 {
        format!("{magnitude}.0")
    } else {
        format!("(/ {magnitude}.0 {den}.0)")
    };
    if value.is_negative() {
        format!("(- {positive})")
    } else {
        positive
    }
}

fn value_text(
    last: &mut Last,
    at: usize,
    index: usize,
    term: &ValueTerm,
    solver: &Solver,
) -> Option<String> {
    if let Some(poly) = &term.poly {
        let value = if poly.is_constant() {
            Some(poly.constant)
        } else {
            last.arith
                .as_ref()
                .and_then(|model| poly.eval(&model.values).ok())
        }?;
        return Some(format_number(value, term.sort == ValueSort::Real));
    }
    let bytes = last
        .values
        .get(&(at, index))
        .and_then(|(id, width)| value_bytes(solver, *id, *width))?;
    Some(format_value(&term.sort, &bytes, last))
}

fn get_value(last: &mut Last, at: usize, terms: &[ValueTerm], solver: &Solver) -> String {
    let mut pairs = Vec::new();
    for (index, term) in terms.iter().enumerate() {
        let Some(value) = value_text(last, at, index, term, solver) else {
            return "(error \"the value of this term is not available\")".to_owned();
        };
        pairs.push(format!("({} {value})", term.text));
    }
    format!("({})", pairs.join("\n "))
}

fn eval_value(last: &mut Last, at: usize, term: &ValueTerm, solver: &Solver) -> String {
    match value_text(last, at, 0, term, solver) {
        Some(value) => value,
        None => "(error \"the value of this term is not available\")".to_owned(),
    }
}

fn get_assignment(last: &Last, solver: &Solver) -> String {
    let mut pairs = Vec::new();
    for (name, (id, width)) in &last.assignments {
        let Some(bytes) = value_bytes(solver, *id, *width) else {
            return "(error \"the assignment is not available\")".to_owned();
        };
        let value = if bit(&bytes, 0) { "true" } else { "false" };
        pairs.push(format!("({name} {value})"));
    }
    format!("({})", pairs.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_with_stats(text: &str) -> (Vec<String>, RunStats) {
        run_script_inner(text).unwrap_or_else(|e| panic!("{e}\n{text}"))
    }

    #[test]
    fn repeated_checks_reuse_the_backend() {
        let (out, stats) =
            run_with_stats("(declare-const p Bool)(assert p)(check-sat)(check-sat)(check-sat)");
        assert_eq!(out, ["sat", "sat", "sat"]);
        assert_eq!(stats.reused_checks, 2);
    }

    #[test]
    fn assumption_checks_start_the_next_check_fresh() {
        let (out, stats) = run_with_stats(
            "(declare-const p Bool)(assert p)
             (check-sat)(check-sat-assuming (p))(check-sat)",
        );
        assert_eq!(out, ["sat", "sat", "sat"]);
        // The middle check reused the base Solver, then made temporary
        // assumption state; the last check must start a fresh Solver.
        assert_eq!(stats.reused_checks, 1);
    }

    #[test]
    fn shrinking_and_model_queries_start_the_next_check_fresh() {
        let (out, stats) = run_with_stats(
            "(declare-const p Bool)
             (push)(assert p)(check-sat)(pop)(check-sat)(check-sat)",
        );
        assert_eq!(out, ["sat", "sat", "sat"]);
        assert_eq!(stats.reused_checks, 1);

        let (out, stats) = run_with_stats(
            "(declare-const p Bool)(assert p)(check-sat)(get-value (p))(check-sat)(check-sat)",
        );
        assert_eq!(out, ["sat", "((p true))", "sat", "sat"]);
        assert_eq!(stats.reused_checks, 1);
    }

    #[test]
    fn array_assumption_checks_do_not_share_the_backend() {
        let (out, stats) = run_with_stats(
            "(declare-const m (Array (_ BitVec 1) (_ BitVec 8)))
             (check-sat-assuming ((= (select m #b0) #x01)))
             (check-sat-assuming ((= (select m #b1) #x02)))
             (check-sat)",
        );
        assert_eq!(out, ["sat", "sat", "sat"]);
        assert_eq!(stats.reused_checks, 0);
    }
}
