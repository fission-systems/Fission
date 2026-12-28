//! Expression parsing with CFG short-circuit lowering for `&&`, `||`, and `?:`.

use crate::diagnostic::{CompilerError, Diagnostic};
use crate::semantic_ir::{
    AggregateKind, BinOp, ScalarType, SemanticBlock, SemanticOp, SemanticTerminator, UnOp, ValueId,
};

use super::Parser;
use super::builder::{FuncBuilder, VarStorage, common_int_type, emit_int_binop, promote_int_type};
use super::token::{TokKind, is_type_keyword};

type ExprRes = Result<(ValueId, ScalarType), CompilerError>;

enum LValue {
    Slot {
        id: ValueId,
        ty: ScalarType,
    },
    Mem {
        addr: ValueId,
        ptr_ty: ScalarType,
        elem_ty: ScalarType,
    },
    /// Non-assignable aggregate lvalue (struct or fixed-size array field/var)
    /// that can be indexed (`[i]`), selected (`.field`), or address-taken (`&`).
    Aggregate {
        addr: ValueId,
        ptr_ty: ScalarType,
        /// Element count of an array; `None` for a single struct.
        len: Option<u64>,
    },
    /// A function designator: its value is the function pointer itself.
    Designator {
        value: ValueId,
        ty: ScalarType,
    },
}

const ASSIGN_OPS: &[&str] = &[
    "=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=",
];

impl Parser {
    pub(super) fn parse_expr(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        if let Some(op_str) = self.peek_top_level_assign() {
            return self.parse_lvalue_assign(fb, op_str);
        }
        self.parse_ternary(fb)
    }

    fn peek_top_level_assign(&self) -> Option<&'static str> {
        let mut p = self.pos;
        let mut paren = 0usize;
        let mut bracket = 0usize;
        while p < self.tokens.len() {
            match self.tokens[p].kind {
                TokKind::Punct("(") => paren += 1,
                TokKind::Punct("[") => bracket += 1,
                TokKind::Punct(")") if paren > 0 => paren -= 1,
                TokKind::Punct("]") if bracket > 0 => bracket -= 1,
                TokKind::Punct(op) if paren == 0 && bracket == 0 && ASSIGN_OPS.contains(&op) => {
                    return Some(op);
                }
                TokKind::Punct(";" | "," | ")" | "]" | "?" | ":" | "}")
                    if paren == 0 && bracket == 0 =>
                {
                    return None;
                }
                TokKind::Eof => return None,
                _ => {}
            }
            p += 1;
        }
        None
    }

    fn parse_lvalue(&mut self, fb: &mut FuncBuilder) -> Result<LValue, CompilerError> {
        let tok = self.peek().clone();
        let base = if self.eat_punct("*") {
            let (addr, ptr_ty) = self.parse_unary(fb)?;
            if ptr_ty.fn_sig().is_some() {
                LValue::Designator {
                    value: addr,
                    ty: ptr_ty,
                }
            } else if ptr_ty.deref_struct_id().is_some() {
                LValue::Aggregate {
                    addr,
                    ptr_ty,
                    len: None,
                }
            } else {
                let Some(elem_ty) = ptr_ty.deref_type() else {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_NOT_POINTER",
                        format!("cannot dereference non-pointer type {ptr_ty:?}"),
                        tok.span,
                    )));
                };
                if elem_ty == ScalarType::Void {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_DEREF_VOID_PTR",
                        "cannot dereference `void *`",
                        tok.span,
                    )));
                }
                LValue::Mem {
                    addr,
                    ptr_ty,
                    elem_ty,
                }
            }
        } else if self.eat_punct("(") {
            let inner = self.parse_lvalue(fb)?;
            self.expect_punct(")")?;
            inner
        } else {
            self.parse_ident_lvalue(fb)?
        };
        self.parse_lvalue_postfix(fb, base, &tok.span)
    }

    fn parse_ident_lvalue(&mut self, fb: &mut FuncBuilder) -> Result<LValue, CompilerError> {
        let name_tok = self.bump();
        let TokKind::Ident(name) = name_tok.kind else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_INVALID_LVALUE",
                format!(
                    "expression starting with {:?} is not assignable",
                    name_tok.kind
                ),
                name_tok.span,
            )));
        };
        if let Some(binding) = fb.lookup(&name) {
            return binding_to_lvalue(binding, &name_tok.span);
        }
        if !fb.globals.contains_key(&name)
            && let Some((value, ty)) = self.emit_function_address(fb, &name)
        {
            return Ok(LValue::Designator { value, ty });
        }
        let (addr, g, ptr_ty) = fb.emit_global_addr(&name, &name_tok.span)?;
        match g.kind {
            AggregateKind::Scalar { ty } if g.count == 1 => Ok(LValue::Mem {
                addr,
                ptr_ty,
                elem_ty: ty,
            }),
            _ => Ok(LValue::Aggregate {
                addr,
                ptr_ty,
                len: (g.count > 1).then_some(g.count),
            }),
        }
    }

    fn parse_lvalue_postfix(
        &mut self,
        fb: &mut FuncBuilder,
        mut lv: LValue,
        span: &crate::diagnostic::Span,
    ) -> Result<LValue, CompilerError> {
        loop {
            if matches!(self.peek().kind, TokKind::Punct("[")) {
                let (base_addr, base_ptr_ty) = self.lvalue_as_index_base(fb, lv, span)?;
                lv = self.parse_index_lvalue(fb, base_addr, base_ptr_ty, span)?;
            } else if self.eat_punct(".") {
                let (base_addr, struct_id) = match lv {
                    LValue::Aggregate {
                        addr,
                        ptr_ty,
                        len: None,
                    } if ptr_ty.deref_struct_id().is_some() => {
                        (addr, ptr_ty.deref_struct_id().unwrap())
                    }
                    _ => {
                        return Err(CompilerError::single(Diagnostic::error(
                            "C_NOT_STRUCT",
                            "`.` operator requires a struct lvalue",
                            span.clone(),
                        )));
                    }
                };
                lv = self.parse_field_lvalue(fb, base_addr, struct_id)?;
            } else if self.eat_punct("->") {
                let (base_addr, struct_id) = self.lvalue_as_struct_ptr(fb, lv, span)?;
                lv = self.parse_field_lvalue(fb, base_addr, struct_id)?;
            } else {
                break;
            }
        }
        Ok(lv)
    }

    fn lvalue_as_index_base(
        &self,
        fb: &mut FuncBuilder,
        lv: LValue,
        span: &crate::diagnostic::Span,
    ) -> Result<(ValueId, ScalarType), CompilerError> {
        match lv {
            LValue::Slot { id, ty } if ty.is_pointer() => Ok((id, ty)),
            LValue::Mem {
                addr,
                ptr_ty,
                elem_ty,
            } if elem_ty.is_pointer() => fb.emit_load(addr, ptr_ty, span),
            LValue::Aggregate {
                addr,
                ptr_ty,
                len: Some(_),
            } => Ok((addr, ptr_ty)),
            _ => Err(CompilerError::single(Diagnostic::error(
                "C_NOT_INDEXABLE",
                "cannot index non-pointer expression",
                span.clone(),
            ))),
        }
    }

    fn lvalue_as_struct_ptr(
        &self,
        fb: &mut FuncBuilder,
        lv: LValue,
        span: &crate::diagnostic::Span,
    ) -> Result<(ValueId, u32), CompilerError> {
        let (addr, ptr_ty) = match lv {
            LValue::Slot { id, ty } if ty.deref_struct_id().is_some() => (id, ty),
            LValue::Mem {
                addr,
                ptr_ty,
                elem_ty,
            } if elem_ty.deref_struct_id().is_some() => fb.emit_load(addr, ptr_ty, span)?,
            _ => {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_NOT_STRUCT_PTR",
                    "`->` operator requires a pointer to struct",
                    span.clone(),
                )));
            }
        };
        Ok((addr, ptr_ty.deref_struct_id().unwrap()))
    }

    fn parse_field_lvalue(
        &mut self,
        fb: &mut FuncBuilder,
        base_addr: ValueId,
        struct_id: u32,
    ) -> Result<LValue, CompilerError> {
        let ftok = self.bump();
        let TokKind::Ident(fname) = ftok.kind else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_EXPECTED_IDENT",
                format!("expected field name, got {:?}", ftok.kind),
                ftok.span,
            )));
        };
        let (faddr, fkind, farr, fptr_ty) =
            fb.emit_field_addr(base_addr, struct_id, &fname, &ftok.span)?;
        match (fkind, farr) {
            (AggregateKind::Scalar { ty }, None) => Ok(LValue::Mem {
                addr: faddr,
                ptr_ty: fptr_ty,
                elem_ty: ty,
            }),
            _ => Ok(LValue::Aggregate {
                addr: faddr,
                ptr_ty: fptr_ty,
                len: farr,
            }),
        }
    }

    fn parse_index_lvalue(
        &mut self,
        fb: &mut FuncBuilder,
        base_addr: ValueId,
        base_ptr_ty: ScalarType,
        span: &crate::diagnostic::Span,
    ) -> Result<LValue, CompilerError> {
        self.expect_punct("[")?;
        let (idx, idx_ty) = self.parse_expr(fb)?;
        self.expect_punct("]")?;
        let (elem_ptr, _) = fb.emit_ptr_add(base_addr, base_ptr_ty, idx, idx_ty, span)?;
        if base_ptr_ty.deref_struct_id().is_some() {
            return Ok(LValue::Aggregate {
                addr: elem_ptr,
                ptr_ty: base_ptr_ty,
                len: None,
            });
        }
        let elem_ty = base_ptr_ty.deref_type().ok_or_else(|| {
            CompilerError::single(Diagnostic::error(
                "C_NOT_POINTER",
                "cannot index non-pointer",
                span.clone(),
            ))
        })?;
        Ok(LValue::Mem {
            addr: elem_ptr,
            ptr_ty: base_ptr_ty,
            elem_ty,
        })
    }

    fn parse_lvalue_assign(&mut self, fb: &mut FuncBuilder, op_str: &str) -> ExprRes {
        let span = self.peek().span.clone();
        let lvalue = self.parse_lvalue(fb)?;
        let op_tok = self.bump();
        if !matches!(op_tok.kind, TokKind::Punct(actual) if actual == op_str) {
            return Err(CompilerError::single(Diagnostic::error(
                "C_EXPECTED_TOKEN",
                format!(
                    "expected assignment operator `{op_str}`, got {:?}",
                    op_tok.kind
                ),
                op_tok.span,
            )));
        }
        let (rhs, rhs_ty) = self.parse_expr(fb)?;
        match lvalue {
            LValue::Slot { id, ty } => {
                let new_val = compute_assign_rhs(fb, id, ty, rhs, rhs_ty, op_str, &span)?;
                fb.ops.push(SemanticOp::Copy {
                    dest: id,
                    ty,
                    src: new_val,
                });
                Ok((id, ty))
            }
            LValue::Mem {
                addr,
                ptr_ty,
                elem_ty,
            } => {
                let new_val = if op_str == "=" {
                    fb.emit_cast_implicit(rhs, rhs_ty, elem_ty, &span)?
                } else {
                    let (cur, cur_ty) = fb.emit_load(addr, ptr_ty, &span)?;
                    compute_assign_rhs(fb, cur, cur_ty, rhs, rhs_ty, op_str, &span)?
                };
                fb.emit_store(addr, ptr_ty, new_val, elem_ty, &span)?;
                Ok((new_val, elem_ty))
            }
            LValue::Aggregate { .. } => Err(CompilerError::single(Diagnostic::error(
                "C_INVALID_LVALUE",
                "cannot assign directly to a struct or array",
                span,
            ))),
            LValue::Designator { .. } => Err(CompilerError::single(Diagnostic::error(
                "C_INVALID_LVALUE",
                "a function is not assignable",
                span,
            ))),
        }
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

        let common = if tty.is_pointer() && !fty.is_pointer() {
            tty
        } else if fty.is_pointer() && !tty.is_pointer() {
            fty
        } else if tty.is_pointer() && fty.is_pointer() {
            let void_ptr = ScalarType::Void.pointer_to();
            if tty == fty {
                tty
            } else if Some(tty) == void_ptr {
                fty
            } else if Some(fty) == void_ptr {
                tty
            } else {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_TYPE_MISMATCH",
                    format!("incompatible pointer branches in ternary: {tty:?} vs {fty:?}"),
                    span,
                )));
            }
        } else {
            common_int_type(tty, fty)
        };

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
        if tty == ScalarType::Bool && fty == ScalarType::Bool {
            fb.mark_boolean_valued(slot);
        }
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
        fb.mark_c_int(slot);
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
            let (l, r, common) = coerce_ptr_or_int(fb, lhs, lty, rhs, rty, &span)?;
            let _ = common;
            let dest = fb.fresh_val();
            fb.ops.push(SemanticOp::Binary {
                dest,
                ty: ScalarType::Bool,
                kind: op,
                lhs: l,
                rhs: r,
            });
            fb.mark_c_int(dest);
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
            if lty.fn_sig().is_some() || rty.fn_sig().is_some() {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_BAD_PTR_OP",
                    "function pointers cannot be ordered",
                    span,
                )));
            }
            let (l, r, common) = coerce_ptr_or_int(fb, lhs, lty, rhs, rty, &span)?;
            let (a, b) = if swap { (r, l) } else { (l, r) };
            let signed = common.is_signed();
            let kind = match (is_le, signed) {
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
            fb.mark_c_int(dest);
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
            let (v, ty) = emit_shift(fb, is_left, lhs, lty, rhs, rty, &span)?;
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
            let (v, ty) = emit_add_sub(fb, kind, lhs, lty, rhs, rty, &span)?;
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
            if lty.is_pointer() || rty.is_pointer() {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_BAD_PTR_OP",
                    format!("operator `{op_sym}` is not valid on pointer operands"),
                    span,
                )));
            }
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
        if matches!(self.peek().kind, TokKind::Kw("sizeof")) {
            self.bump();
            return self.parse_sizeof(fb);
        }
        if self.eat_punct("&") {
            let span = self.peek().span.clone();
            return match self.parse_lvalue(fb)? {
                LValue::Mem { addr, ptr_ty, .. } | LValue::Aggregate { addr, ptr_ty, .. } => {
                    Ok((addr, ptr_ty))
                }
                LValue::Designator { value, ty } => Ok((value, ty)),
                LValue::Slot { .. } => Err(CompilerError::single(Diagnostic::error(
                    "C_INVALID_LVALUE",
                    "cannot take address of non-stack-backed value",
                    span,
                ))),
            };
        }
        if self.eat_punct("*") {
            let span = self.peek().span.clone();
            let (addr, ptr_ty) = self.parse_unary(fb)?;
            // `*f` designates the function, which decays back to `f`.
            if ptr_ty.fn_sig().is_some() {
                return Ok((addr, ptr_ty));
            }
            return fb.emit_load(addr, ptr_ty, &span);
        }
        if self.eat_punct("-") {
            let (v, ty) = self.parse_promoted_operand(fb)?;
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
            return self.parse_promoted_operand(fb);
        }
        if self.eat_punct("~") {
            let (v, ty) = self.parse_promoted_operand(fb)?;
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
            fb.mark_c_int(dest);
            return Ok((dest, ScalarType::Bool));
        }
        self.parse_postfix(fb)
    }

    fn parse_promoted_operand(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        let span = self.peek().span.clone();
        let (v, ty) = self.parse_unary(fb)?;
        if ty.is_pointer() {
            return Err(CompilerError::single(Diagnostic::error(
                "C_BAD_PTR_OP",
                "unary arithmetic is not valid on pointers",
                span,
            )));
        }
        let promoted = promote_int_type(ty);
        Ok((fb.emit_cast(v, ty, promoted, &span)?, promoted))
    }

    fn parse_postfix(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        // Handle rvalue chains starting from a local/global struct or `(*pp).x`
        // cleanly by reusing `parse_lvalue_postfix`.
        let (mut val, mut ty) = if self.looks_like_struct_or_arrow_rvalue(fb) {
            let span = self.peek().span.clone();
            let lv = self.parse_lvalue(fb)?;
            self.read_lvalue(fb, lv, &span)?
        } else {
            self.parse_primary(fb)?
        };
        loop {
            if self.eat_punct("[") {
                let span = self.peek().span.clone();
                if !ty.is_pointer() {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_NOT_INDEXABLE",
                        format!("cannot index non-pointer type {ty:?}"),
                        span,
                    )));
                }
                let (idx, idx_ty) = self.parse_expr(fb)?;
                self.expect_punct("]")?;
                let (elem_ptr, ptr_ty) = fb.emit_ptr_add(val, ty, idx, idx_ty, &span)?;
                (val, ty) = if ptr_ty.deref_struct_id().is_some() {
                    let element = LValue::Aggregate {
                        addr: elem_ptr,
                        ptr_ty,
                        len: None,
                    };
                    let lv = self.parse_lvalue_postfix(fb, element, &span)?;
                    self.read_lvalue(fb, lv, &span)?
                } else {
                    fb.emit_load(elem_ptr, ptr_ty, &span)?
                };
            } else if self.eat_punct("->") {
                let span = self.peek().span.clone();
                let Some(struct_id) = ty.deref_struct_id() else {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_NOT_STRUCT_PTR",
                        format!("`->` operator requires a struct pointer, got {ty:?}"),
                        span,
                    )));
                };
                let lv = self.parse_field_lvalue(fb, val, struct_id)?;
                let lv = self.parse_lvalue_postfix(fb, lv, &span)?;
                (val, ty) = self.read_lvalue(fb, lv, &span)?;
            } else if matches!(self.peek().kind, TokKind::Punct("(")) {
                (val, ty) = self.parse_indirect_call(fb, val, ty)?;
            } else {
                break;
            }
        }
        Ok((val, ty))
    }

    fn looks_like_struct_or_arrow_rvalue(&self, fb: &FuncBuilder) -> bool {
        if let TokKind::Ident(name) = &self.peek().kind
            && let Some(binding) = fb.lookup(name)
        {
            return matches!(
                binding.storage,
                VarStorage::Struct { .. } | VarStorage::StructArray { .. }
            );
        }
        if let TokKind::Ident(name) = &self.peek().kind
            && let Some(g) = fb.globals.get(name)
        {
            return matches!(g.kind, AggregateKind::Struct { .. });
        }
        self.is_parenthesized_deref_member()
    }

    /// `(*e).field`: the one rvalue that must be parsed as an lvalue, because
    /// `*e` alone would load a whole struct.
    fn is_parenthesized_deref_member(&self) -> bool {
        if !matches!(self.peek().kind, TokKind::Punct("("))
            || !matches!(self.peek_at(1).map(|t| &t.kind), Some(TokKind::Punct("*")))
        {
            return false;
        }
        let mut depth = 0usize;
        for offset in 0.. {
            match self.peek_at(offset).map(|t| &t.kind) {
                Some(TokKind::Punct("(")) => depth += 1,
                Some(TokKind::Punct(")")) => {
                    depth -= 1;
                    if depth == 0 {
                        return matches!(
                            self.peek_at(offset + 1).map(|t| &t.kind),
                            Some(TokKind::Punct("."))
                        );
                    }
                }
                Some(TokKind::Eof) | None => break,
                _ => {}
            }
        }
        false
    }

    /// Object size of a `sizeof` operand. Arrays and structs keep their own
    /// type here instead of decaying.
    pub(super) fn parse_operand_size(
        &mut self,
        fb: &mut FuncBuilder,
    ) -> Result<u64, CompilerError> {
        let start = self.pos;
        let checkpoint = fb.checkpoint();
        let span = self.peek().span.clone();
        if let Ok(lv) = self.parse_lvalue(fb)
            && !matches!(self.peek().kind, TokKind::Punct("("))
        {
            return self.lvalue_size(&lv, &span);
        }
        // Not a designator: size the expression's (promoted) value instead.
        self.pos = start;
        fb.rewind(&checkpoint);
        let (value, ty) = self.parse_unary(fb)?;
        let ty = if fb.is_c_int(value) {
            ScalarType::I32
        } else {
            ty
        };
        if ty == ScalarType::Void {
            return Err(CompilerError::single(Diagnostic::error(
                "C_SIZEOF_VOID",
                "`sizeof` cannot be applied to `void`",
                span,
            )));
        }
        Ok(u64::from(ty.byte_size_with_layout(self.layout)))
    }

    fn lvalue_size(
        &self,
        lv: &LValue,
        span: &crate::diagnostic::Span,
    ) -> Result<u64, CompilerError> {
        let bytes = |ty: ScalarType| u64::from(ty.byte_size_with_layout(self.layout));
        match *lv {
            LValue::Slot { ty, .. } => Ok(bytes(ty)),
            LValue::Mem { elem_ty, .. } => Ok(bytes(elem_ty)),
            LValue::Aggregate { ptr_ty, len, .. } => {
                let element = match ptr_ty.deref_struct_id() {
                    Some(id) => self.struct_size(id, span)?,
                    None => ptr_ty.deref_type().map_or(0, bytes),
                };
                Ok(element.saturating_mul(len.unwrap_or(1)))
            }
            LValue::Designator { .. } => Err(CompilerError::single(Diagnostic::error(
                "C_SIZEOF_FUNCTION",
                "`sizeof` cannot be applied to a function",
                span.clone(),
            ))),
        }
    }

    fn read_lvalue(
        &self,
        fb: &mut FuncBuilder,
        lv: LValue,
        span: &crate::diagnostic::Span,
    ) -> ExprRes {
        match lv {
            LValue::Slot { id, ty } => Ok((id, ty)),
            LValue::Designator { value, ty } => Ok((value, ty)),
            LValue::Mem { addr, ptr_ty, .. } => fb.emit_load(addr, ptr_ty, span),
            LValue::Aggregate {
                addr,
                ptr_ty,
                len: Some(_),
            } => Ok((addr, ptr_ty)),
            LValue::Aggregate { .. } => Err(CompilerError::single(Diagnostic::error(
                "C_UNSUPPORTED_STRUCT_VALUE",
                "by-value struct expression is not supported; access a field or use `&`",
                span.clone(),
            ))),
        }
    }

    fn parse_primary(&mut self, fb: &mut FuncBuilder) -> ExprRes {
        let tok = self.bump();
        match tok.kind {
            TokKind::Int { value, ty } => Ok((fb.emit_const(ty, value), ty)),
            TokKind::Kw("NULL") => {
                let void_ptr = ScalarType::Void
                    .pointer_to()
                    .expect("depth 1 pointer always valid");
                Ok((fb.emit_const(void_ptr, 0), void_ptr))
            }
            TokKind::Kw("true") => Ok((fb.emit_const(ScalarType::Bool, 1), ScalarType::Bool)),
            TokKind::Kw("false") => Ok((fb.emit_const(ScalarType::Bool, 0), ScalarType::Bool)),
            TokKind::Punct("(") => {
                let res = self.parse_expr(fb)?;
                self.expect_punct(")")?;
                Ok(res)
            }
            TokKind::Ident(name) => {
                // A variable shadows a function of the same name; calls through
                // it are handled as postfix operators.
                if fb.lookup(&name).is_none() && !fb.globals.contains_key(&name) {
                    if self.eat_punct("(") {
                        return self.parse_call(fb, name, tok.span);
                    }
                    if let Some(address) = self.emit_function_address(fb, &name) {
                        return Ok(address);
                    }
                }
                if let Some(binding) = fb.lookup(&name) {
                    return match binding.storage {
                        VarStorage::Slot => Ok((binding.id, binding.ty)),
                        VarStorage::StackScalar => {
                            let ptr_ty = binding.ty.pointer_to().ok_or_else(|| {
                                CompilerError::single(Diagnostic::error(
                                    "C_BAD_PTR_DEPTH",
                                    "pointer indirection depth overflow",
                                    tok.span.clone(),
                                ))
                            })?;
                            fb.emit_load(binding.id, ptr_ty, &tok.span)
                        }
                        VarStorage::Array { .. } => {
                            let ptr_ty = binding.ty.pointer_to().ok_or_else(|| {
                                CompilerError::single(Diagnostic::error(
                                    "C_BAD_PTR_DEPTH",
                                    "pointer indirection depth overflow",
                                    tok.span.clone(),
                                ))
                            })?;
                            Ok((binding.id, ptr_ty))
                        }
                        VarStorage::Struct { .. } | VarStorage::StructArray { .. } => {
                            Ok((binding.id, binding.ty))
                        }
                    };
                }
                let (addr, g, ptr_ty) = fb.emit_global_addr(&name, &tok.span)?;
                match g.kind {
                    AggregateKind::Scalar { .. } if g.count == 1 => {
                        fb.emit_load(addr, ptr_ty, &tok.span)
                    }
                    _ => Ok((addr, ptr_ty)),
                }
            }
            other => Err(CompilerError::single(Diagnostic::error(
                "C_UNEXPECTED_TOKEN",
                format!("unexpected token {other:?} in expression"),
                tok.span,
            ))),
        }
    }

    fn emit_function_address(
        &mut self,
        fb: &mut FuncBuilder,
        name: &str,
    ) -> Option<(ValueId, ScalarType)> {
        let signature = self.function_signature(name)?;
        let ptr_ty = ScalarType::fn_ptr(self.intern_signature(signature));
        let dest = fb.fresh_val();
        fb.ops.push(SemanticOp::FuncAddr {
            dest,
            ptr_ty,
            name: name.to_string(),
        });
        Some((dest, ptr_ty))
    }

    /// The arguments of a call whose `(` has been consumed.
    fn parse_call_args(
        &mut self,
        fb: &mut FuncBuilder,
    ) -> Result<Vec<(ValueId, ScalarType)>, CompilerError> {
        let mut args = Vec::new();
        if !matches!(self.peek().kind, TokKind::Punct(")")) {
            loop {
                args.push(self.parse_expr(fb)?);
                if !self.eat_punct(",") {
                    break;
                }
            }
        }
        self.expect_punct(")")?;
        Ok(args)
    }

    fn parse_call(
        &mut self,
        fb: &mut FuncBuilder,
        name: String,
        span: crate::diagnostic::Span,
    ) -> ExprRes {
        let raw_args = self.parse_call_args(fb)?;
        let Some(sig) = self.sigs.get(&name).cloned() else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_UNKNOWN_CALLEE",
                format!("call to undeclared function `{name}`"),
                span,
            )));
        };
        let args = convert_args(fb, &name, raw_args, &sig.params, &span)?;
        let dest = (sig.ret != ScalarType::Void).then(|| fb.fresh_val());
        fb.ops.push(SemanticOp::Call {
            dest,
            ret_ty: sig.ret,
            callee: name,
            args,
        });
        Ok((dest.unwrap_or(ValueId(0)), sig.ret))
    }

    fn parse_indirect_call(
        &mut self,
        fb: &mut FuncBuilder,
        callee: ValueId,
        callee_ty: ScalarType,
    ) -> ExprRes {
        let span = self.peek().span.clone();
        let Some(sig) = callee_ty.fn_sig() else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_NOT_CALLABLE",
                format!("cannot call a value of type {callee_ty:?}"),
                span,
            )));
        };
        self.expect_punct("(")?;
        let raw_args = self.parse_call_args(fb)?;
        let signature = self.signatures[sig as usize].clone();
        let args = convert_args(fb, "function pointer", raw_args, &signature.params, &span)?;
        let dest = (signature.ret != ScalarType::Void).then(|| fb.fresh_val());
        fb.ops.push(SemanticOp::CallIndirect {
            dest,
            ret_ty: signature.ret,
            sig,
            callee,
            args,
        });
        Ok((dest.unwrap_or(ValueId(0)), signature.ret))
    }
}

fn convert_args(
    fb: &mut FuncBuilder,
    target: &str,
    raw_args: Vec<(ValueId, ScalarType)>,
    params: &[ScalarType],
    span: &crate::diagnostic::Span,
) -> Result<Vec<ValueId>, CompilerError> {
    if raw_args.len() != params.len() {
        return Err(CompilerError::single(Diagnostic::error(
            "C_ARITY_MISMATCH",
            format!(
                "call to `{target}` expected {} args, got {}",
                params.len(),
                raw_args.len()
            ),
            span.clone(),
        )));
    }
    raw_args
        .into_iter()
        .zip(params)
        .map(|((value, ty), &param)| fb.emit_cast_implicit(value, ty, param, span))
        .collect()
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
    let cast = fb.emit_cast_implicit(val, val_ty, common, span)?;
    fb.ops.push(SemanticOp::Copy {
        dest: slot,
        ty: common,
        src: cast,
    });
    fb.seal(SemanticTerminator::Jump { target: merge_bb });
    Ok(())
}

fn coerce_ptr_or_int(
    fb: &mut FuncBuilder,
    lhs: ValueId,
    lty: ScalarType,
    rhs: ValueId,
    rty: ScalarType,
    span: &crate::diagnostic::Span,
) -> Result<(ValueId, ValueId, ScalarType), CompilerError> {
    if lty.is_pointer() || rty.is_pointer() {
        let void_ptr = ScalarType::Void.pointer_to();
        if lty == rty {
            return Ok((lhs, rhs, lty));
        }
        if rty.is_integer() && fb.is_zero_literal(rhs) {
            return Ok((lhs, fb.emit_const(lty, 0), lty));
        }
        if lty.is_integer() && fb.is_zero_literal(lhs) {
            return Ok((fb.emit_const(rty, 0), rhs, rty));
        }
        if Some(lty) == void_ptr && rty.is_pointer() {
            let l = fb.emit_cast(lhs, lty, rty, span)?;
            return Ok((l, rhs, rty));
        }
        if Some(rty) == void_ptr && lty.is_pointer() {
            let r = fb.emit_cast(rhs, rty, lty, span)?;
            return Ok((lhs, r, lty));
        }
        return Err(CompilerError::single(Diagnostic::error(
            "C_TYPE_MISMATCH",
            format!("cannot compare incompatible types {lty:?} and {rty:?}"),
            span.clone(),
        )));
    }
    let common = common_int_type(lty, rty);
    let l = fb.emit_cast(lhs, lty, common, span)?;
    let r = fb.emit_cast(rhs, rty, common, span)?;
    Ok((l, r, common))
}

fn emit_add_sub(
    fb: &mut FuncBuilder,
    kind: BinOp,
    lhs: ValueId,
    lty: ScalarType,
    rhs: ValueId,
    rty: ScalarType,
    span: &crate::diagnostic::Span,
) -> ExprRes {
    if lty.fn_sig().is_some() || rty.fn_sig().is_some() {
        return Err(CompilerError::single(Diagnostic::error(
            "C_BAD_PTR_OP",
            "pointer arithmetic on function pointers is not supported",
            span.clone(),
        )));
    }
    match (kind, lty.is_pointer(), rty.is_pointer()) {
        (BinOp::Add, true, false) => fb.emit_ptr_add(lhs, lty, rhs, rty, span),
        (BinOp::Add, false, true) => fb.emit_ptr_add(rhs, rty, lhs, lty, span),
        (BinOp::Sub, true, false) => {
            let idx64 = fb.emit_cast(rhs, rty, ScalarType::I64, span)?;
            let neg = fb.fresh_val();
            fb.ops.push(SemanticOp::Unary {
                dest: neg,
                ty: ScalarType::I64,
                kind: UnOp::Neg,
                src: idx64,
            });
            fb.emit_ptr_add(lhs, lty, neg, ScalarType::I64, span)
        }
        (BinOp::Sub, true, true) => {
            if lty != rty {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_TYPE_MISMATCH",
                    format!("cannot subtract incompatible pointers {lty:?} and {rty:?}"),
                    span.clone(),
                )));
            }
            let stride = if let Some(struct_id) = lty.deref_struct_id() {
                u64::from(fb.structs[struct_id as usize].total_bytes)
            } else {
                let Some(elem_ty) = lty.deref_type() else {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_NOT_POINTER",
                        "invalid pointer subtraction",
                        span.clone(),
                    )));
                };
                if elem_ty == ScalarType::Void {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_VOID_PTR_ARITH",
                        "cannot subtract `void *` pointers",
                        span.clone(),
                    )));
                }
                u64::from(elem_ty.byte_size_with_layout(fb.layout))
            };
            let li = fb.emit_cast(lhs, lty, ScalarType::I64, span)?;
            let ri = fb.emit_cast(rhs, rty, ScalarType::I64, span)?;
            let diff = fb.fresh_val();
            fb.ops.push(SemanticOp::Binary {
                dest: diff,
                ty: ScalarType::I64,
                kind: BinOp::Sub,
                lhs: li,
                rhs: ri,
            });
            if stride == 1 {
                return Ok((diff, ScalarType::I64));
            }
            let stride_val = fb.emit_const(ScalarType::I64, stride);
            let q = fb.fresh_val();
            fb.ops.push(SemanticOp::Binary {
                dest: q,
                ty: ScalarType::I64,
                kind: BinOp::SDiv,
                lhs: diff,
                rhs: stride_val,
            });
            Ok((q, ScalarType::I64))
        }
        (_, true, true) | (_, false, true) | (_, true, false) => {
            Err(CompilerError::single(Diagnostic::error(
                "C_BAD_PTR_OP",
                format!("invalid pointer arithmetic operation {kind:?}"),
                span.clone(),
            )))
        }
        _ => emit_int_binop(fb, kind, lhs, lty, rhs, rty, span),
    }
}

fn compute_assign_rhs(
    fb: &mut FuncBuilder,
    lhs: ValueId,
    lty: ScalarType,
    rhs: ValueId,
    rty: ScalarType,
    op_str: &str,
    span: &crate::diagnostic::Span,
) -> Result<ValueId, CompilerError> {
    if op_str == "=" {
        return fb.emit_cast_implicit(rhs, rty, lty, span);
    }
    if lty.is_pointer() {
        return match op_str {
            "+=" => emit_add_sub(fb, BinOp::Add, lhs, lty, rhs, rty, span).map(|(v, _)| v),
            "-=" => emit_add_sub(fb, BinOp::Sub, lhs, lty, rhs, rty, span).map(|(v, _)| v),
            other => Err(CompilerError::single(Diagnostic::error(
                "C_BAD_PTR_OP",
                format!("compound assignment `{other}` is not valid on pointers"),
                span.clone(),
            ))),
        };
    }
    // C computes `a op= b` as `a = (T)(a op b)` in the promoted type.
    let (value, value_ty) = match op_str {
        "<<=" => emit_shift(fb, true, lhs, lty, rhs, rty, span)?,
        ">>=" => emit_shift(fb, false, lhs, lty, rhs, rty, span)?,
        _ => {
            let signed = common_int_type(lty, rty).is_signed();
            emit_int_binop(
                fb,
                compound_assign_op(op_str, signed),
                lhs,
                lty,
                rhs,
                rty,
                span,
            )?
        }
    };
    if lty == ScalarType::Bool {
        // Conversion to `_Bool` is `value != 0` in C.
        return Ok(fb.ensure_cond_bool(value, value_ty, span));
    }
    fb.emit_cast(value, value_ty, lty, span)
}

fn emit_shift(
    fb: &mut FuncBuilder,
    is_left: bool,
    lhs: ValueId,
    lty: ScalarType,
    rhs: ValueId,
    rty: ScalarType,
    span: &crate::diagnostic::Span,
) -> ExprRes {
    if lty.is_pointer() || rty.is_pointer() {
        return Err(CompilerError::single(Diagnostic::error(
            "C_BAD_PTR_OP",
            "shift operators are not valid on pointer operands",
            span.clone(),
        )));
    }
    // The result has the type of the promoted left operand.
    let ty = promote_int_type(lty);
    let value = fb.emit_cast(lhs, lty, ty, span)?;
    let count = fb.emit_cast(rhs, rty, ty, span)?;
    let kind = if is_left {
        BinOp::Shl
    } else if ty.is_signed() {
        BinOp::AShr
    } else {
        BinOp::LShr
    };
    let dest = fb.fresh_val();
    fb.ops.push(SemanticOp::Binary {
        dest,
        ty,
        kind,
        lhs: value,
        rhs: count,
    });
    Ok((dest, ty))
}

fn binding_to_lvalue(
    binding: super::builder::VarBinding,
    span: &crate::diagnostic::Span,
) -> Result<LValue, CompilerError> {
    match binding.storage {
        VarStorage::Slot => Ok(LValue::Slot {
            id: binding.id,
            ty: binding.ty,
        }),
        VarStorage::StackScalar => {
            let ptr_ty = binding.ty.pointer_to().ok_or_else(|| {
                CompilerError::single(Diagnostic::error(
                    "C_BAD_PTR_DEPTH",
                    "pointer indirection depth overflow",
                    span.clone(),
                ))
            })?;
            Ok(LValue::Mem {
                addr: binding.id,
                ptr_ty,
                elem_ty: binding.ty,
            })
        }
        VarStorage::Array { len } => {
            let ptr_ty = binding.ty.pointer_to().ok_or_else(|| {
                CompilerError::single(Diagnostic::error(
                    "C_BAD_PTR_DEPTH",
                    "pointer indirection depth overflow",
                    span.clone(),
                ))
            })?;
            Ok(LValue::Aggregate {
                addr: binding.id,
                ptr_ty,
                len: Some(len),
            })
        }
        VarStorage::Struct { .. } => Ok(LValue::Aggregate {
            addr: binding.id,
            ptr_ty: binding.ty,
            len: None,
        }),
        VarStorage::StructArray { len, .. } => Ok(LValue::Aggregate {
            addr: binding.id,
            ptr_ty: binding.ty,
            len: Some(len),
        }),
    }
}

fn compound_assign_op(op_str: &str, signed: bool) -> BinOp {
    // `<<=` and `>>=` are lowered by `emit_shift`.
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
        _ => unreachable!("unexpected compound assignment operator {op_str}"),
    }
}
