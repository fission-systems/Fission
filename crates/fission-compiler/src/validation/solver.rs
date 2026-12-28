//! V3 SMT-style bit-vector translation validation via `fission-solver`.
//!
//! Lowers two loop-free, call-free [`SemanticFunction`]s into a
//! [`SymbolicOutcome`] carrying:
//! - `value`: the bit-vector return expression (matching wrapping arithmetic
//!   and **masked** shift counts `rhs & (width - 1)` used by both the P-code
//!   interpreter and LLVM IR backends)
//! - `defined`: a 1-bit predicate that is `true` iff no executed path hit a
//!   division-by-zero or signed-division overflow (`INT_MIN / -1`, `INT_MIN % -1`)
//! - `fault`: `!defined`
//!
//! The solver checks:
//! `(D_f(x) != D_g(x)) || (D_f(x) && D_g(x) && V_f(x) != V_g(x))`
//!
//! - `Unsat` → [`EquivalenceVerdict::Equivalent`] (within the BV+fault model)
//! - `Sat` → [`EquivalenceVerdict::Diverged`] (with concrete counterexample)
//! - `Unknown` or unsupported (loops/calls/width mismatch) →
//!   [`EquivalenceVerdict::Unknown`] (never falsely reported as proved)

use std::collections::BTreeMap;

use fission_solver::ast::{Sort, SymExpr, SymNodeId};
use fission_solver::{ModelLookup, SatResult, Solver};
use serde::Serialize;

use crate::semantic_ir::{
    BinOp, BlockId, ScalarType, SemanticBlock, SemanticFunction, SemanticOp, SemanticTerminator,
    UnOp, ValueId,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EquivalenceVerdict {
    Equivalent,
    Diverged,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolicOutcome {
    pub value: SymExpr,
    /// 1-bit boolean expression: `1` iff execution completes without faulting.
    pub defined: SymExpr,
    /// 1-bit boolean expression: `!defined`.
    pub fault: SymExpr,
}

impl SymbolicOutcome {
    pub fn new(value: SymExpr, defined: SymExpr) -> Self {
        let fault = SymExpr::new_eq(defined.clone(), SymExpr::new_const(0, 1));
        Self {
            value,
            defined,
            fault,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SolverCheckReport {
    pub verdict: EquivalenceVerdict,
    pub method: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub counterexample: BTreeMap<String, u64>,
}

/// Check bit-vector + fault/definedness equivalence of two loop-free,
/// call-free functions over identical parameter lists and return type.
pub fn prove_equivalent_functions(
    lhs: &SemanticFunction,
    rhs: &SemanticFunction,
) -> SolverCheckReport {
    const METHOD: &str = "fission-solver-bv-fault";
    let unknown = |reason: String| SolverCheckReport {
        verdict: EquivalenceVerdict::Unknown,
        method: METHOD,
        reason: Some(reason),
        counterexample: BTreeMap::new(),
    };

    if lhs.params.len() != rhs.params.len() || lhs.return_type != rhs.return_type {
        return unknown("signature_mismatch".to_string());
    }
    if lhs.return_type == ScalarType::Void {
        return unknown("void_return_no_value_to_compare".to_string());
    }
    if lhs.return_type.is_pointer() || lhs.params.iter().any(|p| p.ty.is_pointer()) {
        return unknown("pointer_signature_unsupported".to_string());
    }
    for (lp, rp) in lhs.params.iter().zip(rhs.params.iter()) {
        if lp.ty != rp.ty {
            return unknown("parameter_type_mismatch".to_string());
        }
    }
    if !lhs.is_loop_free() || !rhs.is_loop_free() {
        return unknown("contains_loop".to_string());
    }

    // Build and register shared symbolic variables for parameters (keyed by
    // parameter index so alpha-renamed parameters match cleanly).
    let mut solver = Solver::new();
    let mut param_exprs = Vec::with_capacity(lhs.params.len());
    let mut param_ids: Vec<(String, SymNodeId)> = Vec::with_capacity(lhs.params.len());
    for (idx, param) in lhs.params.iter().enumerate() {
        let sym_name = format!("p{idx}");
        let width = u32::from(param.ty.bits().max(1));
        let id = solver.register_var(sym_name.clone(), width);
        let var = SymExpr::Var {
            id,
            name: sym_name,
            sort: Sort::BitVector(width),
        };
        param_exprs.push(var);
        param_ids.push((param.name.clone(), id));
    }

    let lhs_out = match lower_fn_to_sym(lhs, &param_exprs) {
        Ok(out) => out,
        Err(reason) => return unknown(format!("lhs:{reason}")),
    };
    let rhs_out = match lower_fn_to_sym(rhs, &param_exprs) {
        Ok(out) => out,
        Err(reason) => return unknown(format!("rhs:{reason}")),
    };

    // `(D_f != D_g) || (D_f && D_g && V_f != V_g)`
    let def_mismatch = SymExpr::new_neq(lhs_out.defined.clone(), rhs_out.defined.clone());
    let both_defined = SymExpr::new_and(lhs_out.defined, rhs_out.defined);
    let val_mismatch = SymExpr::new_neq(lhs_out.value, rhs_out.value);
    let defined_val_mismatch = SymExpr::new_and(both_defined, val_mismatch);
    let query = SymExpr::Or(Box::new(def_mismatch), Box::new(defined_val_mismatch));

    solver.assert(query);
    match solver.check_sat() {
        Ok(SatResult::Unsat) => SolverCheckReport {
            verdict: EquivalenceVerdict::Equivalent,
            method: METHOD,
            reason: None,
            counterexample: BTreeMap::new(),
        },
        Ok(SatResult::Sat) => {
            let mut counterexample = BTreeMap::new();
            for (name, id) in param_ids {
                if let ModelLookup::Value(val) = solver.get_model_value(id) {
                    counterexample.insert(name, val.raw_value());
                }
            }
            SolverCheckReport {
                verdict: EquivalenceVerdict::Diverged,
                method: METHOD,
                reason: Some("value_or_definedness_mismatch".to_string()),
                counterexample,
            }
        }
        Ok(SatResult::Unknown) => unknown("solver_unknown".to_string()),
        Err(err) => unknown(format!("solver_error:{err}")),
    }
}

fn lower_fn_to_sym(
    func: &SemanticFunction,
    param_exprs: &[SymExpr],
) -> Result<SymbolicOutcome, String> {
    let mut env: BTreeMap<ValueId, (SymExpr, ScalarType)> = BTreeMap::new();
    for (param, expr) in func.params.iter().zip(param_exprs.iter()) {
        env.insert(param.value, (expr.clone(), param.ty));
    }
    let blocks: BTreeMap<BlockId, &SemanticBlock> = func.blocks.iter().map(|b| (b.id, b)).collect();
    let initially_defined = SymExpr::new_const(1, 1);
    eval_block(func.entry, &blocks, &mut env, initially_defined, 0)
}

fn eval_block(
    block_id: BlockId,
    blocks: &BTreeMap<BlockId, &SemanticBlock>,
    env: &mut BTreeMap<ValueId, (SymExpr, ScalarType)>,
    mut defined: SymExpr,
    depth: usize,
) -> Result<SymbolicOutcome, String> {
    if depth > 64 {
        return Err("cfg_depth_limit".to_string());
    }
    let block = blocks
        .get(&block_id)
        .ok_or_else(|| format!("missing_block:{block_id:?}"))?;

    for op in &block.ops {
        match op {
            SemanticOp::Const { dest, ty, bits } => {
                let width = u32::from(ty.bits().max(1));
                env.insert(
                    *dest,
                    (SymExpr::new_const(ty.truncate_u64(*bits), width), *ty),
                );
            }
            SemanticOp::Copy { dest, ty, src } => {
                let (expr, _) = env
                    .get(src)
                    .cloned()
                    .ok_or_else(|| format!("undef_value:{src:?}"))?;
                env.insert(*dest, (expr, *ty));
            }
            SemanticOp::Unary {
                dest,
                ty,
                kind,
                src,
            } => {
                let (expr, _) = env
                    .get(src)
                    .cloned()
                    .ok_or_else(|| format!("undef_value:{src:?}"))?;
                let width = u32::from(ty.bits().max(1));
                let res = match kind {
                    UnOp::Neg => SymExpr::new_sub(SymExpr::new_const(0, width), expr),
                    UnOp::BitNot => SymExpr::new_not(expr),
                    UnOp::BoolNot => SymExpr::new_eq(expr, SymExpr::new_const(0, 1)),
                };
                env.insert(*dest, (res, *ty));
            }
            SemanticOp::Binary {
                dest,
                ty,
                kind,
                lhs,
                rhs,
            } => {
                let (l, lty) = env
                    .get(lhs)
                    .cloned()
                    .ok_or_else(|| format!("undef_value:{lhs:?}"))?;
                let (r, _) = env
                    .get(rhs)
                    .cloned()
                    .ok_or_else(|| format!("undef_value:{rhs:?}"))?;
                let width = u32::from(lty.bits().max(1));
                let res = match kind {
                    BinOp::Add => SymExpr::new_add(l, r),
                    BinOp::Sub => SymExpr::new_sub(l, r),
                    BinOp::Mul => SymExpr::Mul(Box::new(l), Box::new(r)),
                    BinOp::SDiv | BinOp::SRem => {
                        let non_zero = SymExpr::new_neq(r.clone(), SymExpr::new_const(0, width));
                        let min_val = 1u64 << (width - 1);
                        let neg_one = mask_u32(width);
                        let is_min = SymExpr::new_eq(l.clone(), SymExpr::new_const(min_val, width));
                        let is_neg_one =
                            SymExpr::new_eq(r.clone(), SymExpr::new_const(neg_one, width));
                        let is_overflow = SymExpr::new_and(is_min, is_neg_one);
                        let not_overflow = SymExpr::new_eq(is_overflow, SymExpr::new_const(0, 1));
                        let ok = SymExpr::new_and(non_zero, not_overflow);
                        defined = SymExpr::new_and(defined, ok);
                        if *kind == BinOp::SDiv {
                            SymExpr::Sdiv(Box::new(l), Box::new(r))
                        } else {
                            SymExpr::Srem(Box::new(l), Box::new(r))
                        }
                    }
                    BinOp::UDiv | BinOp::URem => {
                        let non_zero = SymExpr::new_neq(r.clone(), SymExpr::new_const(0, width));
                        defined = SymExpr::new_and(defined, non_zero);
                        if *kind == BinOp::UDiv {
                            SymExpr::Udiv(Box::new(l), Box::new(r))
                        } else {
                            SymExpr::Urem(Box::new(l), Box::new(r))
                        }
                    }
                    BinOp::And => SymExpr::new_and(l, r),
                    BinOp::Or => SymExpr::Or(Box::new(l), Box::new(r)),
                    BinOp::Xor => SymExpr::new_xor(l, r),
                    // Match P-code interpreter and LLVM IR shift masking contract:
                    // shift amount is masked by `width - 1`.
                    BinOp::Shl => {
                        let masked =
                            SymExpr::new_and(r, SymExpr::new_const(u64::from(width - 1), width));
                        SymExpr::Shl(Box::new(l), Box::new(masked))
                    }
                    BinOp::LShr => {
                        let masked =
                            SymExpr::new_and(r, SymExpr::new_const(u64::from(width - 1), width));
                        SymExpr::Lshr(Box::new(l), Box::new(masked))
                    }
                    BinOp::AShr => {
                        let masked =
                            SymExpr::new_and(r, SymExpr::new_const(u64::from(width - 1), width));
                        SymExpr::Ashr(Box::new(l), Box::new(masked))
                    }
                    BinOp::Eq => SymExpr::new_eq(l, r),
                    BinOp::Ne => SymExpr::new_neq(l, r),
                    BinOp::SLt => SymExpr::new_slt(l, r),
                    BinOp::ULt => SymExpr::new_ult(l, r),
                    BinOp::SLe => SymExpr::new_sle(l, r),
                    BinOp::ULe => SymExpr::Ule(Box::new(l), Box::new(r)),
                };
                env.insert(*dest, (res, *ty));
            }
            SemanticOp::Cast {
                dest,
                from,
                to,
                src,
            } => {
                let (expr, _) = env
                    .get(src)
                    .cloned()
                    .ok_or_else(|| format!("undef_value:{src:?}"))?;
                let fw = u32::from(from.bits().max(1));
                let tw = u32::from(to.bits().max(1));
                if *to == ScalarType::Bool && from.bits() > 1 {
                    return Err("ambiguous_bool_cast".to_string());
                }
                let res = if tw == fw {
                    expr
                } else if tw < fw {
                    SymExpr::Extract {
                        expr: Box::new(expr),
                        lsb: 0,
                        size: tw,
                    }
                } else if from.is_signed() {
                    let extra = tw - fw;
                    let sign_bit = SymExpr::Extract {
                        expr: Box::new(expr.clone()),
                        lsb: fw - 1,
                        size: 1,
                    };
                    let ones = SymExpr::new_const(mask_u32(extra), extra);
                    let zeros = SymExpr::new_const(0, extra);
                    let pad = SymExpr::Ite {
                        cond: Box::new(sign_bit),
                        t: Box::new(ones),
                        f: Box::new(zeros),
                    };
                    SymExpr::Concat(Box::new(pad), Box::new(expr))
                } else {
                    let extra = tw - fw;
                    SymExpr::Concat(Box::new(SymExpr::new_const(0, extra)), Box::new(expr))
                };
                env.insert(*dest, (res, *to));
            }
            SemanticOp::Select {
                dest,
                ty,
                cond,
                when_true,
                when_false,
            } => {
                let (c, _) = env
                    .get(cond)
                    .cloned()
                    .ok_or_else(|| format!("undef_value:{cond:?}"))?;
                let (t, _) = env
                    .get(when_true)
                    .cloned()
                    .ok_or_else(|| format!("undef_value:{when_true:?}"))?;
                let (f, _) = env
                    .get(when_false)
                    .cloned()
                    .ok_or_else(|| format!("undef_value:{when_false:?}"))?;
                env.insert(
                    *dest,
                    (
                        SymExpr::Ite {
                            cond: Box::new(c),
                            t: Box::new(t),
                            f: Box::new(f),
                        },
                        *ty,
                    ),
                );
            }
            SemanticOp::StackAlloc { .. }
            | SemanticOp::StructAlloc { .. }
            | SemanticOp::GlobalAddr { .. }
            | SemanticOp::FieldAddr { .. }
            | SemanticOp::PtrAdd { .. }
            | SemanticOp::Load { .. }
            | SemanticOp::Store { .. } => return Err("unsupported_memory_op".to_string()),
            SemanticOp::Call { .. }
            | SemanticOp::CallIndirect { .. }
            | SemanticOp::FuncAddr { .. } => return Err("unsupported_call".to_string()),
        }
    }

    match &block.terminator {
        SemanticTerminator::Jump { target } => eval_block(*target, blocks, env, defined, depth + 1),
        SemanticTerminator::Branch {
            cond,
            then_block,
            else_block,
        } => {
            let (c, _) = env
                .get(cond)
                .cloned()
                .ok_or_else(|| format!("undef_value:{cond:?}"))?;
            let mut then_env = env.clone();
            let mut else_env = env.clone();
            let t = eval_block(
                *then_block,
                blocks,
                &mut then_env,
                defined.clone(),
                depth + 1,
            )?;
            let f = eval_block(*else_block, blocks, &mut else_env, defined, depth + 1)?;
            let value = SymExpr::Ite {
                cond: Box::new(c.clone()),
                t: Box::new(t.value),
                f: Box::new(f.value),
            };
            let res_def = SymExpr::Ite {
                cond: Box::new(c),
                t: Box::new(t.defined),
                f: Box::new(f.defined),
            };
            Ok(SymbolicOutcome::new(value, res_def))
        }
        SemanticTerminator::Return { value } => {
            let v = value.as_ref().ok_or_else(|| "void_return".to_string())?;
            let (expr, _) = env
                .get(v)
                .cloned()
                .ok_or_else(|| format!("undef_value:{v:?}"))?;
            Ok(SymbolicOutcome::new(expr, defined))
        }
    }
}

fn mask_u32(bits: u32) -> u64 {
    match bits {
        0 => 0,
        64 => u64::MAX,
        b => (1u64 << b) - 1,
    }
}
