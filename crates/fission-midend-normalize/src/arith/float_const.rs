//! Constants a floating-point value is made of.
//!
//! Compilers build floating-point constants in integer registers or load them
//! from read-only data, so they reach the HIR as integers: `x + 1.0` arrives
//! as `x + 4607182418800017408`. Where the constant lands decides what it is.
//! An operand of floating-point arithmetic, or the value stored in a
//! floating-point variable, has the width of the format and is its bit
//! pattern; a converted integer would be spelled as a cast.
//!
//! Comparisons are left alone: their result type does not say whether the
//! operands were compared as numbers or as bits.

use crate::HashMap;
use crate::prelude::*;

/// Retype every integer constant that stands for a floating-point one.
pub fn apply_float_constant_pass(func: &mut PreHirFunction) -> bool {
    let float_vars: HashMap<String, u32> = func
        .params
        .iter()
        .chain(&func.locals)
        .filter_map(|binding| match binding.ty {
            NirType::Float { bits } => Some((binding.name.clone(), bits)),
            _ => None,
        })
        .collect();
    let mut pass = FloatConstants {
        float_vars,
        return_bits: float_bits(&func.return_type),
        changed: false,
    };
    pass.stmts(&mut func.body);
    pass.changed
}

fn float_bits(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Float { bits } => Some(*bits),
        _ => None,
    }
}

struct FloatConstants {
    float_vars: HashMap<String, u32>,
    return_bits: Option<u32>,
    changed: bool,
}

impl FloatConstants {
    /// `expr` is used as a `bits`-wide floating-point value.
    fn value(&mut self, expr: &mut PreHirExpr, bits: u32) {
        match expr {
            PreHirExpr::Const(_, ty) => {
                let is_bit_pattern = match ty {
                    NirType::Int { bits: width, .. } => *width == bits,
                    NirType::Unknown => true,
                    _ => false,
                };
                if is_bit_pattern && matches!(bits, 32 | 64) {
                    *ty = NirType::Float { bits };
                    self.changed = true;
                }
            }
            PreHirExpr::Select {
                then_expr,
                else_expr,
                ..
            } => {
                self.value(then_expr, bits);
                self.value(else_expr, bits);
            }
            _ => {}
        }
    }

    fn expr(&mut self, expr: &mut PreHirExpr) {
        match expr {
            PreHirExpr::Binary { op, lhs, rhs, ty } => {
                self.expr(lhs);
                self.expr(rhs);
                if let Some(bits) = float_bits(ty)
                    && matches!(
                        op,
                        PreHirBinaryOp::Add
                            | PreHirBinaryOp::Sub
                            | PreHirBinaryOp::Mul
                            | PreHirBinaryOp::Div
                    )
                {
                    self.value(lhs, bits);
                    self.value(rhs, bits);
                }
            }
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Neg,
                expr: inner,
                ty: NirType::Float { bits },
            } => {
                let bits = *bits;
                self.expr(inner);
                self.value(inner, bits);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ty,
            } => {
                self.expr(cond);
                self.expr(then_expr);
                self.expr(else_expr);
                if let Some(bits) = float_bits(ty) {
                    self.value(then_expr, bits);
                    self.value(else_expr, bits);
                }
            }
            PreHirExpr::Cast { expr: inner, .. }
            | PreHirExpr::Unary { expr: inner, .. }
            | PreHirExpr::Load { ptr: inner, .. }
            | PreHirExpr::PtrOffset { base: inner, .. }
            | PreHirExpr::AggregateCopy { src: inner, .. }
            | PreHirExpr::FieldAccess { base: inner, .. } => self.expr(inner),
            PreHirExpr::Index { base, index, .. } => {
                self.expr(base);
                self.expr(index);
            }
            PreHirExpr::Call { args, .. } => {
                for arg in args {
                    self.expr(arg);
                }
            }
            PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(..) => {}
        }
    }

    fn stmts(&mut self, stmts: &mut [PreHirStmt]) {
        for stmt in stmts {
            self.stmt(stmt);
        }
    }

    fn body(&mut self, body: &mut std::rc::Rc<Vec<PreHirStmt>>) {
        self.stmts(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body));
    }

    fn stmt(&mut self, stmt: &mut PreHirStmt) {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                self.expr(rhs);
                let stored = match lhs {
                    PreHirLValue::Var(name) => self.float_vars.get(name).copied(),
                    PreHirLValue::Deref { ptr, ty } => {
                        self.expr(ptr);
                        float_bits(ty)
                    }
                    PreHirLValue::Index {
                        base,
                        index,
                        elem_ty,
                    } => {
                        self.expr(base);
                        self.expr(index);
                        float_bits(elem_ty)
                    }
                    PreHirLValue::FieldAccess { base, .. } => {
                        self.expr(base);
                        None
                    }
                };
                if let Some(bits) = stored {
                    self.value(rhs, bits);
                }
            }
            PreHirStmt::Return(Some(value), _) => {
                self.expr(value);
                if let Some(bits) = self.return_bits {
                    self.value(value, bits);
                }
            }
            PreHirStmt::Expr(expr, _) | PreHirStmt::VaStart { va_list: expr, .. } => {
                self.expr(expr);
            }
            PreHirStmt::Block(body) => self.body(body),
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
                self.expr(cond);
                self.body(body);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                for part in [init, update].into_iter().flatten() {
                    self.stmt(part);
                }
                if let Some(cond) = cond {
                    self.expr(cond);
                }
                self.body(body);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.expr(cond);
                self.body(then_body);
                self.body(else_body);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                self.expr(expr);
                for case in cases {
                    self.body(&mut case.body);
                }
                self.body(default);
            }
            PreHirStmt::Return(None, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE_F64: i64 = 0x3ff0_0000_0000_0000;
    const ONE_F32: i64 = 0x3f80_0000;

    fn float(bits: u32) -> NirType {
        NirType::Float { bits }
    }

    fn uint(bits: u32) -> NirType {
        NirType::Int {
            bits,
            signed: false,
        }
    }

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    fn binary(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr, ty: NirType) -> PreHirExpr {
        PreHirExpr::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty,
        }
    }

    fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_string()),
            rhs,
        }
    }

    fn function(locals: &[(&str, NirType)], body: Vec<PreHirStmt>) -> PreHirFunction {
        PreHirFunction {
            locals: locals
                .iter()
                .map(|(name, ty)| PreHirBinding {
                    name: (*name).to_string(),
                    ty: ty.clone(),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                })
                .collect(),
            body,
            ..Default::default()
        }
    }

    #[test]
    fn an_operand_of_float_arithmetic_is_a_float_constant() {
        let sum = |ty| {
            binary(
                PreHirBinaryOp::Add,
                var("x"),
                PreHirExpr::Const(ONE_F64, ty),
                float(64),
            )
        };
        let mut func = function(&[("x", float(64))], vec![assign("y", sum(uint(64)))]);
        assert!(apply_float_constant_pass(&mut func));
        assert_eq!(func.body, vec![assign("y", sum(float(64)))]);
        assert!(!apply_float_constant_pass(&mut func), "nothing is left");
    }

    #[test]
    fn a_constant_stored_in_a_float_variable_is_one_through_a_select() {
        let choice = |ty: NirType| PreHirExpr::Select {
            cond: Box::new(var("c")),
            then_expr: Box::new(var("x")),
            else_expr: Box::new(PreHirExpr::Const(ONE_F32, ty)),
            ty: uint(32),
        };
        let mut func = function(&[("y", float(32))], vec![assign("y", choice(uint(32)))]);
        assert!(apply_float_constant_pass(&mut func));
        assert_eq!(func.body, vec![assign("y", choice(float(32)))]);
    }

    #[test]
    fn a_float_function_returns_a_float_constant() {
        let ret = |ty| PreHirStmt::Return(Some(PreHirExpr::Const(ONE_F64, ty)), Default::default());
        let mut func = function(&[], vec![ret(uint(64))]);
        assert!(!apply_float_constant_pass(&mut func), "return type unknown");
        func.return_type = float(64);
        assert!(apply_float_constant_pass(&mut func));
        assert_eq!(func.body, vec![ret(float(64))]);
    }

    #[test]
    fn integers_stay_integers() {
        let one = || PreHirExpr::Const(ONE_F32, uint(32));
        let mut func = function(
            &[("x", float(32)), ("wide", float(64)), ("n", uint(32))],
            vec![
                // Stored as an integer.
                assign("n", one()),
                // A bit operation on the float's bits.
                assign("n", binary(PreHirBinaryOp::And, var("x"), one(), uint(32))),
                // Not the width of the variable's format.
                assign("wide", one()),
                // A conversion of the integer's value.
                assign(
                    "x",
                    PreHirExpr::Cast {
                        ty: float(32),
                        expr: Box::new(one()),
                    },
                ),
                // A comparison does not say how it compares.
                assign(
                    "n",
                    binary(PreHirBinaryOp::Lt, var("x"), one(), NirType::Bool),
                ),
            ],
        );
        let before = func.body.clone();
        assert!(!apply_float_constant_pass(&mut func));
        assert_eq!(func.body, before);
    }
}
