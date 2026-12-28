//! Expression parsing with CFG short-circuit lowering for `&&`, `||`, and `?:`.

use crate::diagnostic::{CompilerError, Diagnostic};
use crate::semantic_ir::{
    BinOp, ScalarType, SemanticBlock, SemanticOp, SemanticTerminator, UnOp, ValueId,
};

use super::Parser;
use super::builder::{FuncBuilder, common_int_type, emit_int_binop};
use super::token::{TokKind, is_type_keyword};

type ExprRes = Result<(ValueId, ScalarType), CompilerError>;

const ASSIGN_OPS: &[&str] = &[
    "=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=",
];

impl Parser {
    pub(super) fn parse_expr(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        if let TokKind::Ident(name) = self.peek().kind.clone()
            && let Some(TokKind::Punct(p)) = self.peek_at(1).map(|t| &t.kind)
            && ASSIGN_OPS.contains(p)
        {
            return self.parse_assign(fb, name, p);
        }
        self.parse_ternary(fb)
    }

    fn parse_assign(&mut self, fb: &mut FuncBuilder, name: String, op_str: &str) -> ExprRes {
        let tok = self.bump();
        self.bump();
        let Some((slot, var_ty)) = fb.lookup(&name) else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_UNKNOWN_VAR",
                format!("assignment to undefined variable `{name}`"),
                tok.span,
            )));
        };
        let (rhs, rhs_ty) = self.parse_expr(fb)?;
        let rhs = fb.emit_cast(rhs, rhs_ty, var_ty, &tok.span)?;
        let new_val = if op_str == "=" {
            rhs
        } else {
            let kind = compound_assign_op(op_str, var_ty.is_signed());
            let dest = fb.fresh_val();
            fb.ops.push(SemanticOp::Binary {
                dest,
                ty: var_ty,
                kind,
                lhs: slot,
                rhs,
            });
            dest
        };
        fb.ops.push(SemanticOp::Copy {
            dest: slot,
            ty: var_ty,
            src: new_val,
        });
        Ok((slot, var_ty))
    }

    fn parse_ternary(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        let (c, cty) = self.parse_logical_or(fb)?;
        if !self.eat_punct("?") {
            return Ok((c, cty));
        }
        let span = self.peek().span.clone();
        let cond = fb.ensure_cond_bool(c, cty, &span);
        // Lower `c ? t : f` via CFG branches so only the selected arm runs.
        let then_bb = fb.fresh_block();
        let else_bb = fb.fresh_block();
        let merge_bb = fb.fresh_block();
        let slot = fb.fresh_val();

        let caller_ops = std::mem::take(&mut fb.ops);
        let caller_block = fb.current;
        let caller_blocks_len = fb.blocks.len();

        fb.start_block(then_bb);
        let (tv, tty) = self.parse_expr(fb)?;
        self.expect_punct(":")?;
        let then_end_block = fb.current;
        let then_ops = std::mem::take(&mut fb.ops);
        let then_blocks: Vec<SemanticBlock> = fb.blocks.drain(caller_blocks_len..).collect();

        fb.start_block(else_bb);
        let (fv, fty) = self.parse_ternary(fb)?;
        let else_end_block = fb.current;
        let else_ops = std::mem::take(&mut fb.ops);
        let else_blocks: Vec<SemanticBlock> = fb.blocks.drain(caller_blocks_len..).collect();

        let common = common_int_type(tty, fty);

        fb.ops = caller_ops;
        fb.start_block(caller_block);
        let zero = fb.emit_const(common, 0);
        fb.ops.push(SemanticOp::Copy {
            dest: slot,
            ty: common,
            src: zero,
        });
        fb.seal(SemanticTerminator::Branch {
            cond,
            then_block: then_bb,
            else_block: else_bb,
        });

        emit_ternary_arm(
            fb,
            then_blocks,
            then_end_block,
            then_ops,
            tv,
            tty,
            common,
            slot,
            merge_bb,
            &span,
        )?;
        emit_ternary_arm(
            fb,
            else_blocks,
            else_end_block,
            else_ops,
            fv,
            fty,
            common,
            slot,
            merge_bb,
            &span,
        )?;

        fb.start_block(merge_bb);
        Ok((slot, common))
    }

    fn parse_logical_or(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        let (mut lhs, mut lty) = self.parse_logical_and(fb)?;
        while self.eat_punct("||") {
            let span = self.peek().span.clone();
            let lb = fb.ensure_cond_bool(lhs, lty, &span);
            lhs = self.emit_short_circuit(fb, lb, true, &span, Self::parse_logical_and)?;
            lty = ScalarType::Bool;
        }
        Ok((lhs, lty))
    }

    fn parse_logical_and(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        let (mut lhs, mut lty) = self.parse_bitor(fb)?;
        while self.eat_punct("&&") {
            let span = self.peek().span.clone();
            let lb = fb.ensure_cond_bool(lhs, lty, &span);
            lhs = self.emit_short_circuit(fb, lb, false, &span, Self::parse_bitor)?;
            lty = ScalarType::Bool;
        }
        Ok((lhs, lty))
    }

    /// Shared CFG short-circuit helper for `||` (`short_val = true`) and `&&` (`short_val = false`).
    fn emit_short_circuit(
        &mut self,
        fb: &mut FuncBuilder,
        lhs_bool: ValueId,
        short_val: bool,
        span: &crate::diagnostic::Span,
        parse_rhs: fn(&mut Self, &mut FuncBuilder) -> ExprRes,
    ) -> Result<ValueId, CompilerError> {
        let short_bb = fb.fresh_block();
        let rhs_bb = fb.fresh_block();
        let merge_bb = fb.fresh_block();
        let init = fb.emit_const(ScalarType::Bool, u64::from(short_val));
        let slot = fb.emit_copy(ScalarType::Bool, init);
        let (then_block, else_block) = if short_val {
            (short_bb, rhs_bb)
        } else {
            (rhs_bb, short_bb)
        };
        fb.seal(SemanticTerminator::Branch {
            cond: lhs_bool,
            then_block,
            else_block,
        });

        fb.start_block(short_bb);
        let s_const = fb.emit_const(ScalarType::Bool, u64::from(short_val));
        fb.ops.push(SemanticOp::Copy {
            dest: slot,
            ty: ScalarType::Bool,
            src: s_const,
        });
        fb.seal(SemanticTerminator::Jump { target: merge_bb });

        fb.start_block(rhs_bb);
        let (rhs, rty) = parse_rhs(self, fb)?;
        let rb = fb.ensure_cond_bool(rhs, rty, span);
        fb.ops.push(SemanticOp::Copy {
            dest: slot,
            ty: ScalarType::Bool,
            src: rb,
        });
        fb.seal(SemanticTerminator::Jump { target: merge_bb });

        fb.start_block(merge_bb);
        Ok(slot)
    }

    fn parse_bitor(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        self.parse_left_assoc_int(fb, "|", BinOp::Or, Self::parse_bitxor)
    }

    fn parse_bitxor(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        self.parse_left_assoc_int(fb, "^", BinOp::Xor, Self::parse_bitand)
    }

    fn parse_bitand(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        self.parse_left_assoc_int(fb, "&", BinOp::And, Self::parse_equality)
    }

    fn parse_left_assoc_int(
        &mut self,
        fb: &mut FuncBuilder,
        punct: &str,
        kind: BinOp,
        next: fn(&mut Self, &mut FuncBuilder) -> ExprRes,
    ) -> ExprRes {
        let (mut lhs, mut lty) = next(self, fb)?;
        while self.eat_punct(punct) {
            let span = self.peek().span.clone();
            let (rhs, rty) = next(self, fb)?;
            let (v, ty) = emit_int_binop(fb, kind, lhs, lty, rhs, rty, &span)?;
            lhs = v;
            lty = ty;
        }
        Ok((lhs, lty))
    }

    fn parse_equality(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        let (mut lhs, mut lty) = self.parse_relational(fb)?;
        loop {
            let op = if self.eat_punct("==") {
                BinOp::Eq
            } else if self.eat_punct("!=") {
                BinOp::Ne
            } else {
                break;
            };
            let span = self.peek().span.clone();
            let (rhs, rty) = self.parse_relational(fb)?;
            let common = common_int_type(lty, rty);
            let l = fb.emit_cast(lhs, lty, common, &span)?;
            let r = fb.emit_cast(rhs, rty, common, &span)?;
            let dest = fb.fresh_val();
            fb.ops.push(SemanticOp::Binary {
                dest,
                ty: ScalarType::Bool,
                kind: op,
                lhs: l,
                rhs: r,
            });
            lhs = dest;
            lty = ScalarType::Bool;
        }
        Ok((lhs, lty))
    }

    fn parse_relational(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        let (mut lhs, mut lty) = self.parse_shift(fb)?;
        loop {
            let (is_le, swap) = if self.eat_punct("<") {
                (false, false)
            } else if self.eat_punct("<=") {
                (true, false)
            } else if self.eat_punct(">") {
                (false, true)
            } else if self.eat_punct(">=") {
                (true, true)
            } else {
                break;
            };
            let span = self.peek().span.clone();
            let (rhs, rty) = self.parse_shift(fb)?;
            let common = common_int_type(lty, rty);
            let l = fb.emit_cast(lhs, lty, common, &span)?;
            let r = fb.emit_cast(rhs, rty, common, &span)?;
            let (a, b) = if swap { (r, l) } else { (l, r) };
            let kind = match (is_le, common.is_signed()) {
                (false, true) => BinOp::SLt,
                (false, false) => BinOp::ULt,
                (true, true) => BinOp::SLe,
                (true, false) => BinOp::ULe,
            };
            let dest = fb.fresh_val();
            fb.ops.push(SemanticOp::Binary {
                dest,
                ty: ScalarType::Bool,
                kind,
                lhs: a,
                rhs: b,
            });
            lhs = dest;
            lty = ScalarType::Bool;
        }
        Ok((lhs, lty))
    }

    fn parse_shift(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        let (mut lhs, mut lty) = self.parse_add(fb)?;
        loop {
            let is_left = if self.eat_punct("<<") {
                true
            } else if self.eat_punct(">>") {
                false
            } else {
                break;
            };
            let span = self.peek().span.clone();
            let (rhs, rty) = self.parse_add(fb)?;
            let kind = if is_left {
                BinOp::Shl
            } else if lty.is_signed() {
                BinOp::AShr
            } else {
                BinOp::LShr
            };
            let (v, ty) = emit_int_binop(fb, kind, lhs, lty, rhs, rty, &span)?;
            lhs = v;
            lty = ty;
        }
        Ok((lhs, lty))
    }

    fn parse_add(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        let (mut lhs, mut lty) = self.parse_mul(fb)?;
        loop {
            let kind = if self.eat_punct("+") {
                BinOp::Add
            } else if self.eat_punct("-") {
                BinOp::Sub
            } else {
                break;
            };
            let span = self.peek().span.clone();
            let (rhs, rty) = self.parse_mul(fb)?;
            let (v, ty) = emit_int_binop(fb, kind, lhs, lty, rhs, rty, &span)?;
            lhs = v;
            lty = ty;
        }
        Ok((lhs, lty))
    }

    fn parse_mul(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        let (mut lhs, mut lty) = self.parse_unary(fb)?;
        loop {
            let op_sym = if self.eat_punct("*") {
                "*"
            } else if self.eat_punct("/") {
                "/"
            } else if self.eat_punct("%") {
                "%"
            } else {
                break;
            };
            let span = self.peek().span.clone();
            let (rhs, rty) = self.parse_unary(fb)?;
            let common = common_int_type(lty, rty);
            let kind = match (op_sym, common.is_signed()) {
                ("*", _) => BinOp::Mul,
                ("/", true) => BinOp::SDiv,
                ("/", false) => BinOp::UDiv,
                ("%", true) => BinOp::SRem,
                ("%", false) => BinOp::URem,
                _ => unreachable!(),
            };
            let (v, ty) = emit_int_binop(fb, kind, lhs, lty, rhs, rty, &span)?;
            lhs = v;
            lty = ty;
        }
        Ok((lhs, lty))
    }

    fn parse_unary(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        if matches!(self.peek().kind, TokKind::Punct("("))
            && matches!(self.peek_at(1).map(|t| &t.kind), Some(TokKind::Kw(kw)) if is_type_keyword(kw))
        {
            let span = self.bump().span;
            let (target_ty, _) = self.parse_type()?;
            self.expect_punct(")")?;
            let (v, vty) = self.parse_unary(fb)?;
            let casted = fb.emit_cast(v, vty, target_ty, &span)?;
            return Ok((casted, target_ty));
        }
        if self.eat_punct("-") {
            let (v, ty) = self.parse_unary(fb)?;
            let dest = fb.fresh_val();
            fb.ops.push(SemanticOp::Unary {
                dest,
                ty,
                kind: UnOp::Neg,
                src: v,
            });
            return Ok((dest, ty));
        }
        if self.eat_punct("+") {
            return self.parse_unary(fb);
        }
        if self.eat_punct("~") {
            let (v, ty) = self.parse_unary(fb)?;
            let dest = fb.fresh_val();
            fb.ops.push(SemanticOp::Unary {
                dest,
                ty,
                kind: UnOp::BitNot,
                src: v,
            });
            return Ok((dest, ty));
        }
        if self.eat_punct("!") {
            let span = self.peek().span.clone();
            let (v, ty) = self.parse_unary(fb)?;
            let b = fb.ensure_cond_bool(v, ty, &span);
            let dest = fb.fresh_val();
            fb.ops.push(SemanticOp::Unary {
                dest,
                ty: ScalarType::Bool,
                kind: UnOp::BoolNot,
                src: b,
            });
            return Ok((dest, ScalarType::Bool));
        }
        self.parse_primary(fb)
    }

    fn parse_primary(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        let tok = self.bump();
        match tok.kind {
            TokKind::Int { value, ty } => Ok((fb.emit_const(ty, value), ty)),
            TokKind::Kw("true") => Ok((fb.emit_const(ScalarType::Bool, 1), ScalarType::Bool)),
            TokKind::Kw("false") => Ok((fb.emit_const(ScalarType::Bool, 0), ScalarType::Bool)),
            TokKind::Punct("(") => {
                let res = self.parse_expr(fb)?;
                self.expect_punct(")")?;
                Ok(res)
            }
            TokKind::Ident(name) if self.eat_punct("(") => self.parse_call(fb, name, tok.span),
            TokKind::Ident(name) => {
                let Some((slot, ty)) = fb.lookup(&name) else {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_UNKNOWN_VAR",
                        format!("use of undefined variable `{name}`"),
                        tok.span,
                    )));
                };
                Ok((slot, ty))
            }
            other => Err(CompilerError::single(Diagnostic::error(
                "C_UNEXPECTED_TOKEN",
                format!("unexpected token {other:?} in expression"),
                tok.span,
            ))),
        }
    }

    fn parse_call(
        &mut self,
        fb: &mut FuncBuilder,
        name: String,
        span: crate::diagnostic::Span,
    ) -> ExprRes {
        let mut raw_args = Vec::new();
        if !matches!(self.peek().kind, TokKind::Punct(")")) {
            loop {
                raw_args.push(self.parse_expr(fb)?);
                if !self.eat_punct(",") {
                    break;
                }
            }
        }
        self.expect_punct(")")?;
        let Some(sig) = self.sigs.get(&name).cloned() else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_UNKNOWN_CALLEE",
                format!("call to undeclared function `{name}`"),
                span,
            )));
        };
        if raw_args.len() != sig.params.len() {
            return Err(CompilerError::single(Diagnostic::error(
                "C_ARITY_MISMATCH",
                format!(
                    "call to `{name}` expected {} args, got {}",
                    sig.params.len(),
                    raw_args.len()
                ),
                span,
            )));
        }
        let mut args = Vec::with_capacity(raw_args.len());
        for ((v, vty), &pty) in raw_args.into_iter().zip(sig.params.iter()) {
            args.push(fb.emit_cast(v, vty, pty, &span)?);
        }
        let dest = if sig.ret == ScalarType::Void {
            None
        } else {
            Some(fb.fresh_val())
        };
        fb.ops.push(SemanticOp::Call {
            dest,
            ret_ty: sig.ret,
            callee: name,
            args,
        });
        Ok((dest.unwrap_or(ValueId(0)), sig.ret))
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_ternary_arm(
    fb: &mut FuncBuilder,
    blocks: Vec<SemanticBlock>,
    end_block: crate::semantic_ir::BlockId,
    ops: Vec<SemanticOp>,
    val: ValueId,
    val_ty: ScalarType,
    common: ScalarType,
    slot: ValueId,
    merge_bb: crate::semantic_ir::BlockId,
    span: &crate::diagnostic::Span,
) -> Result<(), CompilerError> {
    fb.blocks.extend(blocks);
    fb.start_block(end_block);
    fb.ops = ops;
    let cast = fb.emit_cast(val, val_ty, common, span)?;
    fb.ops.push(SemanticOp::Copy {
        dest: slot,
        ty: common,
        src: cast,
    });
    fb.seal(SemanticTerminator::Jump { target: merge_bb });
    Ok(())
}

fn compound_assign_op(op_str: &str, signed: bool) -> BinOp {
    match op_str {
        "+=" => BinOp::Add,
        "-=" => BinOp::Sub,
        "*=" => BinOp::Mul,
        "/=" if signed => BinOp::SDiv,
        "/=" => BinOp::UDiv,
        "%=" if signed => BinOp::SRem,
        "%=" => BinOp::URem,
        "&=" => BinOp::And,
        "|=" => BinOp::Or,
        "^=" => BinOp::Xor,
        "<<=" => BinOp::Shl,
        ">>=" if signed => BinOp::AShr,
        ">>=" => BinOp::LShr,
        _ => unreachable!("unexpected compound assignment operator {op_str}"),
    }
}
