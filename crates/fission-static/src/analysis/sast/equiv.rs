//! L3: Bounded concrete differential equivalence between source IR and binary
//! execution.
//!
//! Honest by design (ADR 0018/0021): this module never fabricates a formal
//! proof. It evaluates a pure, self-contained subset of `ir::Function` on
//! deterministic integer inputs and compares each outcome against actual
//! emulator execution supplied by the caller (in `fission-cli`, which owns
//! `fission-emulator`).
//!
//! - `equivalent`: `checked_runs >= 1` and every run matched with zero
//!   unsupported/fault/timeout outcomes. Always carries `checked_runs` and an
//!   explicit bounded-check disclaimer.
//! - `diverged`: at least one concrete input returned different values, with
//!   the counterexample recorded.
//! - `unknown`: no divergence was found, but the source uses unsupported
//!   constructs, the binary faulted/hit its budget, or zero runs completed.

use std::collections::BTreeMap;

use serde::Serialize;

use super::ir::{Expr, ExprKind, Function, Stmt};

/// Default concrete step budget for evaluating one source-IR invocation.
pub const DEFAULT_SOURCE_STEP_BUDGET: usize = 10_000;
/// Maximum parameters supported for generated concrete test vectors.
pub const MAX_EQUIV_PARAMS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EquivVerdict {
    Equivalent,
    Diverged,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EvalOutcome {
    Value { value: i64 },
    Void,
    Unsupported { reason: String },
    StepLimit,
    Fault { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EquivCounterexample {
    pub inputs: Vec<i64>,
    pub source: EvalOutcome,
    pub binary: EvalOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FunctionEquivalenceResult {
    pub source_file: String,
    pub source_name: String,
    pub binary_address: String,
    pub verdict: EquivVerdict,
    pub checked_runs: usize,
    pub total_vectors: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counterexample: Option<EquivCounterexample>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct EquivalenceSummary {
    pub equivalent: usize,
    pub diverged: usize,
    pub unknown: usize,
    pub total_checked_runs: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EquivalenceReport {
    /// Explicit honesty note reminding consumers this is bounded concrete
    /// differential testing, not an unbounded formal proof.
    pub method: &'static str,
    pub results: Vec<FunctionEquivalenceResult>,
    pub summary: EquivalenceSummary,
}

impl EquivalenceReport {
    pub fn from_results(mut results: Vec<FunctionEquivalenceResult>) -> Self {
        results.sort_by(|a, b| {
            (&a.source_file, &a.source_name, &a.binary_address).cmp(&(
                &b.source_file,
                &b.source_name,
                &b.binary_address,
            ))
        });
        let summary = EquivalenceSummary {
            equivalent: results
                .iter()
                .filter(|r| r.verdict == EquivVerdict::Equivalent)
                .count(),
            diverged: results
                .iter()
                .filter(|r| r.verdict == EquivVerdict::Diverged)
                .count(),
            unknown: results
                .iter()
                .filter(|r| r.verdict == EquivVerdict::Unknown)
                .count(),
            total_checked_runs: results.iter().map(|r| r.checked_runs).sum(),
        };
        Self {
            method: "bounded_concrete_differential (not an unbounded formal proof)",
            results,
            summary,
        }
    }
}

/// Deterministic concrete input vectors for a function with `arity` scalar
/// integer parameters.
pub fn generate_test_vectors(arity: usize) -> Vec<Vec<i64>> {
    if arity > MAX_EQUIV_PARAMS {
        return Vec::new();
    }
    match arity {
        0 => vec![vec![]],
        1 => vec![
            vec![0],
            vec![1],
            vec![-1],
            vec![2],
            vec![5],
            vec![10],
            vec![-7],
            vec![42],
            vec![100],
            vec![-100],
        ],
        2 => vec![
            vec![0, 0],
            vec![1, 2],
            vec![5, 3],
            vec![-3, 7],
            vec![10, -4],
            vec![0, 5],
            vec![5, 0],
            vec![-1, -1],
            vec![12, 15],
            vec![-12, -15],
            vec![100, 1],
            vec![-100, -1],
        ],
        3 => vec![
            vec![0, 0, 0],
            vec![1, 2, 3],
            vec![5, 3, 1],
            vec![-2, 4, 6],
            vec![10, -5, 2],
            vec![0, 7, -3],
        ],
        4 => vec![
            vec![0, 0, 0, 0],
            vec![1, 2, 3, 4],
            vec![5, 3, 1, 2],
            vec![-1, 4, -2, 7],
        ],
        _ => Vec::new(),
    }
}

/// Compare paired `(inputs, source_outcome, binary_outcome)` runs for one
/// matched function into an honest verdict.
pub fn judge_runs(
    source_file: String,
    source_name: String,
    binary_address: String,
    runs: &[(Vec<i64>, EvalOutcome, EvalOutcome)],
) -> FunctionEquivalenceResult {
    let total_vectors = runs.len();
    let mut checked_runs = 0usize;
    let mut first_unknown: Option<String> = None;

    for (inputs, source, binary) in runs {
        match (source, binary) {
            (EvalOutcome::Value { value: sv }, EvalOutcome::Value { value: bv }) => {
                checked_runs += 1;
                if sv != bv {
                    return FunctionEquivalenceResult {
                        source_file,
                        source_name,
                        binary_address,
                        verdict: EquivVerdict::Diverged,
                        checked_runs,
                        total_vectors,
                        reason: Some("return_value_mismatch".to_string()),
                        counterexample: Some(EquivCounterexample {
                            inputs: inputs.clone(),
                            source: source.clone(),
                            binary: binary.clone(),
                        }),
                    };
                }
            }
            (EvalOutcome::Void, EvalOutcome::Void) => {
                checked_runs += 1;
            }
            (EvalOutcome::Value { .. }, EvalOutcome::Void)
            | (EvalOutcome::Void, EvalOutcome::Value { .. }) => {
                checked_runs += 1;
                return FunctionEquivalenceResult {
                    source_file,
                    source_name,
                    binary_address,
                    verdict: EquivVerdict::Diverged,
                    checked_runs,
                    total_vectors,
                    reason: Some("return_kind_mismatch".to_string()),
                    counterexample: Some(EquivCounterexample {
                        inputs: inputs.clone(),
                        source: source.clone(),
                        binary: binary.clone(),
                    }),
                };
            }
            (EvalOutcome::Unsupported { reason }, _) => {
                first_unknown.get_or_insert_with(|| format!("source_unsupported:{reason}"));
            }
            (_, EvalOutcome::Unsupported { reason }) => {
                first_unknown.get_or_insert_with(|| format!("binary_unsupported:{reason}"));
            }
            (EvalOutcome::StepLimit, _) => {
                first_unknown.get_or_insert_with(|| "source_step_limit".to_string());
            }
            (_, EvalOutcome::StepLimit) => {
                first_unknown.get_or_insert_with(|| "binary_step_limit".to_string());
            }
            (EvalOutcome::Fault { reason }, _) => {
                first_unknown.get_or_insert_with(|| format!("source_fault:{reason}"));
            }
            (_, EvalOutcome::Fault { reason }) => {
                first_unknown.get_or_insert_with(|| format!("binary_fault:{reason}"));
            }
        }
    }

    if let Some(reason) = first_unknown {
        return FunctionEquivalenceResult {
            source_file,
            source_name,
            binary_address,
            verdict: EquivVerdict::Unknown,
            checked_runs,
            total_vectors,
            reason: Some(reason),
            counterexample: None,
        };
    }
    if checked_runs == 0 {
        return FunctionEquivalenceResult {
            source_file,
            source_name,
            binary_address,
            verdict: EquivVerdict::Unknown,
            checked_runs: 0,
            total_vectors,
            reason: Some("no_completed_runs".to_string()),
            counterexample: None,
        };
    }
    FunctionEquivalenceResult {
        source_file,
        source_name,
        binary_address,
        verdict: EquivVerdict::Equivalent,
        checked_runs,
        total_vectors,
        reason: None,
        counterexample: None,
    }
}

/// Evaluate a pure scalar subset of `ir::Function` on concrete integer `args`.
/// Any side effect, call, pointer/array access, float, or unparsed construct
/// returns `EvalOutcome::Unsupported` rather than approximating.
pub fn eval_source_function(function: &Function, args: &[i64], step_budget: usize) -> EvalOutcome {
    if args.len() != function.params.len() {
        return EvalOutcome::Unsupported {
            reason: "arity_mismatch".to_string(),
        };
    }
    let mut env = BTreeMap::new();
    for (param, &value) in function.params.iter().zip(args.iter()) {
        env.insert(param.name.clone(), value);
    }
    let mut steps = 0usize;
    match exec_block(&function.body, &mut env, &mut steps, step_budget) {
        Ok(Flow::Return(Some(value))) => EvalOutcome::Value { value },
        Ok(Flow::Return(None)) | Ok(Flow::Next) => EvalOutcome::Void,
        Ok(Flow::Break) | Ok(Flow::Continue) => EvalOutcome::Unsupported {
            reason: "stray_loop_control".to_string(),
        },
        Err(outcome) => outcome,
    }
}

enum Flow {
    Next,
    Break,
    Continue,
    Return(Option<i64>),
}

fn tick(steps: &mut usize, budget: usize) -> Result<(), EvalOutcome> {
    *steps += 1;
    if *steps > budget {
        Err(EvalOutcome::StepLimit)
    } else {
        Ok(())
    }
}

fn exec_block(
    stmts: &[Stmt],
    env: &mut BTreeMap<String, i64>,
    steps: &mut usize,
    budget: usize,
) -> Result<Flow, EvalOutcome> {
    for stmt in stmts {
        match exec_stmt(stmt, env, steps, budget)? {
            Flow::Next => {}
            other => return Ok(other),
        }
    }
    Ok(Flow::Next)
}

fn exec_stmt(
    stmt: &Stmt,
    env: &mut BTreeMap<String, i64>,
    steps: &mut usize,
    budget: usize,
) -> Result<Flow, EvalOutcome> {
    tick(steps, budget)?;
    match stmt {
        Stmt::Block(items) => exec_block(items, env, steps, budget),
        Stmt::Empty(_) => Ok(Flow::Next),
        Stmt::Break(_) => Ok(Flow::Break),
        Stmt::Continue(_) => Ok(Flow::Continue),
        Stmt::Decl {
            name, array, init, ..
        } => {
            if array.is_some() {
                return Err(EvalOutcome::Unsupported {
                    reason: "local_array".to_string(),
                });
            }
            let value = match init {
                Some(expr) => eval_expr(expr, env, steps, budget)?,
                None => 0,
            };
            env.insert(name.clone(), value);
            Ok(Flow::Next)
        }
        Stmt::Assign {
            target, value, op, ..
        } => {
            let ExprKind::Ident(name) = &target.kind else {
                return Err(EvalOutcome::Unsupported {
                    reason: "non_ident_assignment".to_string(),
                });
            };
            let rhs = eval_expr(value, env, steps, budget)?;
            let next = if op == "=" {
                rhs
            } else {
                let lhs = env
                    .get(name)
                    .copied()
                    .ok_or_else(|| EvalOutcome::Unsupported {
                        reason: "uninitialized_var".to_string(),
                    })?;
                match op.as_str() {
                    "+=" => lhs.wrapping_add(rhs),
                    "-=" => lhs.wrapping_sub(rhs),
                    "*=" => lhs.wrapping_mul(rhs),
                    "&=" => lhs & rhs,
                    "|=" => lhs | rhs,
                    "^=" => lhs ^ rhs,
                    "<<=" => lhs.wrapping_shl(rhs as u32),
                    ">>=" => lhs.wrapping_shr(rhs as u32),
                    "/=" => {
                        if rhs == 0 {
                            return Err(EvalOutcome::Fault {
                                reason: "divide_by_zero".to_string(),
                            });
                        }
                        lhs.wrapping_div(rhs)
                    }
                    "%=" => {
                        if rhs == 0 {
                            return Err(EvalOutcome::Fault {
                                reason: "divide_by_zero".to_string(),
                            });
                        }
                        lhs.wrapping_rem(rhs)
                    }
                    other => {
                        return Err(EvalOutcome::Unsupported {
                            reason: format!("assign_op:{other}"),
                        });
                    }
                }
            };
            env.insert(name.clone(), next);
            Ok(Flow::Next)
        }
        Stmt::Expr { expr, .. } => {
            let _ = eval_expr(expr, env, steps, budget)?;
            Ok(Flow::Next)
        }
        Stmt::Return { value, .. } => {
            let ret = match value {
                Some(expr) => Some(eval_expr(expr, env, steps, budget)?),
                None => None,
            };
            Ok(Flow::Return(ret))
        }
        Stmt::If {
            cond,
            then_branch,
            else_branch,
            ..
        } => {
            let c = eval_expr(cond, env, steps, budget)?;
            if c != 0 {
                exec_stmt(then_branch, env, steps, budget)
            } else if let Some(else_branch) = else_branch {
                exec_stmt(else_branch, env, steps, budget)
            } else {
                Ok(Flow::Next)
            }
        }
        Stmt::While { cond, body, .. } => {
            loop {
                tick(steps, budget)?;
                if eval_expr(cond, env, steps, budget)? == 0 {
                    break;
                }
                match exec_stmt(body, env, steps, budget)? {
                    Flow::Next | Flow::Continue => {}
                    Flow::Break => break,
                    Flow::Return(value) => return Ok(Flow::Return(value)),
                }
            }
            Ok(Flow::Next)
        }
        Stmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(init) = init {
                match exec_stmt(init, env, steps, budget)? {
                    Flow::Next => {}
                    Flow::Return(value) => return Ok(Flow::Return(value)),
                    Flow::Break | Flow::Continue => {
                        return Err(EvalOutcome::Unsupported {
                            reason: "for_init_control".to_string(),
                        });
                    }
                }
            }
            loop {
                tick(steps, budget)?;
                if let Some(cond) = cond
                    && eval_expr(cond, env, steps, budget)? == 0
                {
                    break;
                }
                match exec_stmt(body, env, steps, budget)? {
                    Flow::Next | Flow::Continue => {}
                    Flow::Break => break,
                    Flow::Return(value) => return Ok(Flow::Return(value)),
                }
                if let Some(update) = update {
                    let _ = exec_stmt(update, env, steps, budget)?;
                }
            }
            Ok(Flow::Next)
        }
        Stmt::Switch { .. } => Err(EvalOutcome::Unsupported {
            reason: "switch".to_string(),
        }),
        Stmt::Unparsed(_) => Err(EvalOutcome::Unsupported {
            reason: "unparsed_stmt".to_string(),
        }),
    }
}

fn eval_expr(
    expr: &Expr,
    env: &mut BTreeMap<String, i64>,
    steps: &mut usize,
    budget: usize,
) -> Result<i64, EvalOutcome> {
    tick(steps, budget)?;
    match &expr.kind {
        ExprKind::Number(value) => Ok(*value),
        ExprKind::Bool(value) => Ok(i64::from(*value)),
        ExprKind::Ident(name) => env
            .get(name)
            .copied()
            .ok_or_else(|| EvalOutcome::Unsupported {
                reason: format!("unknown_ident:{name}"),
            }),
        ExprKind::Unary { op, expr } => {
            let v = eval_expr(expr, env, steps, budget)?;
            match op.as_str() {
                "-" => Ok(v.wrapping_neg()),
                "+" => Ok(v),
                "!" => Ok(i64::from(v == 0)),
                "~" => Ok(!v),
                other => Err(EvalOutcome::Unsupported {
                    reason: format!("unary:{other}"),
                }),
            }
        }
        ExprKind::Binary { op, left, right } => {
            if op == "&&" {
                let l = eval_expr(left, env, steps, budget)?;
                if l == 0 {
                    return Ok(0);
                }
                let r = eval_expr(right, env, steps, budget)?;
                return Ok(i64::from(r != 0));
            }
            if op == "||" {
                let l = eval_expr(left, env, steps, budget)?;
                if l != 0 {
                    return Ok(1);
                }
                let r = eval_expr(right, env, steps, budget)?;
                return Ok(i64::from(r != 0));
            }
            let l = eval_expr(left, env, steps, budget)?;
            let r = eval_expr(right, env, steps, budget)?;
            match op.as_str() {
                "+" => Ok(l.wrapping_add(r)),
                "-" => Ok(l.wrapping_sub(r)),
                "*" => Ok(l.wrapping_mul(r)),
                "/" => {
                    if r == 0 {
                        return Err(EvalOutcome::Fault {
                            reason: "divide_by_zero".to_string(),
                        });
                    }
                    Ok(l.wrapping_div(r))
                }
                "%" => {
                    if r == 0 {
                        return Err(EvalOutcome::Fault {
                            reason: "divide_by_zero".to_string(),
                        });
                    }
                    Ok(l.wrapping_rem(r))
                }
                "&" => Ok(l & r),
                "|" => Ok(l | r),
                "^" => Ok(l ^ r),
                "<<" => Ok(l.wrapping_shl(r as u32)),
                ">>" => Ok(l.wrapping_shr(r as u32)),
                "==" => Ok(i64::from(l == r)),
                "!=" => Ok(i64::from(l != r)),
                "<" => Ok(i64::from(l < r)),
                "<=" => Ok(i64::from(l <= r)),
                ">" => Ok(i64::from(l > r)),
                ">=" => Ok(i64::from(l >= r)),
                other => Err(EvalOutcome::Unsupported {
                    reason: format!("binary:{other}"),
                }),
            }
        }
        ExprKind::Conditional {
            cond,
            then_expr,
            else_expr,
        } => {
            if eval_expr(cond, env, steps, budget)? != 0 {
                eval_expr(then_expr, env, steps, budget)
            } else {
                eval_expr(else_expr, env, steps, budget)
            }
        }
        ExprKind::Cast { expr, .. } => eval_expr(expr, env, steps, budget),
        ExprKind::Call { .. } => Err(EvalOutcome::Unsupported {
            reason: "call".to_string(),
        }),
        ExprKind::StringLiteral(_) | ExprKind::InterpolatedString(_) => {
            Err(EvalOutcome::Unsupported {
                reason: "string".to_string(),
            })
        }
        ExprKind::CharLiteral(ch) => {
            ch.chars()
                .next()
                .map(|c| c as i64)
                .ok_or_else(|| EvalOutcome::Unsupported {
                    reason: "empty_char".to_string(),
                })
        }
        ExprKind::Float(_) => Err(EvalOutcome::Unsupported {
            reason: "float".to_string(),
        }),
        ExprKind::Member { .. } => Err(EvalOutcome::Unsupported {
            reason: "member".to_string(),
        }),
        ExprKind::Index { .. } => Err(EvalOutcome::Unsupported {
            reason: "index".to_string(),
        }),
        ExprKind::Unknown => Err(EvalOutcome::Unsupported {
            reason: "unknown_expr".to_string(),
        }),
    }
}
