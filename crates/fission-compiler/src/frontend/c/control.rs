//! `if`, `while`, `do`/`while`, `for`, `switch` and the jumps out of them.

use crate::diagnostic::{CompilerError, Diagnostic, Span};
use crate::semantic_ir::{BinOp, BlockId, ScalarType, SemanticOp, SemanticTerminator};

use super::Parser;
use super::builder::{FuncBuilder, JumpScope, promote_int_type};
use super::token::TokKind;

/// The labels collected while parsing one `switch` body.
struct SwitchLabels {
    ty: ScalarType,
    cases: Vec<(u64, BlockId)>,
    default: Option<BlockId>,
}

impl Parser {
    pub(super) fn parse_if_stmt(&mut self, fb: &mut FuncBuilder) -> Result<bool, CompilerError> {
        let tok = self.bump();
        let cond = self.parse_parenthesized_condition(fb, &tok.span)?;
        let then_bb = fb.fresh_block();
        let else_bb = fb.fresh_block();
        fb.seal(SemanticTerminator::Branch {
            cond,
            then_block: then_bb,
            else_block: else_bb,
        });

        fb.start_block(then_bb);
        let then_term = self.parse_stmt(fb)?;

        // Only now is it known whether an `else` belongs to this `if`: any
        // inner `if` has already taken its own.
        if !matches!(self.peek().kind, TokKind::Kw("else")) {
            if !then_term {
                fb.seal(SemanticTerminator::Jump { target: else_bb });
            }
            fb.start_block(else_bb);
            return Ok(false);
        }
        self.bump();
        let merge_bb = fb.fresh_block();
        if !then_term {
            fb.seal(SemanticTerminator::Jump { target: merge_bb });
        }
        fb.start_block(else_bb);
        let else_term = self.parse_stmt(fb)?;
        if !else_term {
            fb.seal(SemanticTerminator::Jump { target: merge_bb });
        }
        if then_term && else_term {
            return Ok(true);
        }
        fb.start_block(merge_bb);
        Ok(false)
    }

    fn parse_parenthesized_condition(
        &mut self,
        fb: &mut FuncBuilder,
        span: &Span,
    ) -> Result<crate::semantic_ir::ValueId, CompilerError> {
        self.expect_punct("(")?;
        let (value, ty) = self.parse_expr(fb)?;
        let cond = fb.ensure_cond_bool(value, ty, span);
        self.expect_punct(")")?;
        Ok(cond)
    }

    /// Parse a loop body with `continue` and `break` bound to the given blocks.
    fn parse_loop_body(
        &mut self,
        fb: &mut FuncBuilder,
        continue_bb: BlockId,
        break_bb: BlockId,
    ) -> Result<bool, CompilerError> {
        fb.jumps.push(JumpScope::new(Some(continue_bb), break_bb));
        let terminated = self.parse_stmt(fb);
        fb.jumps.pop();
        terminated
    }

    pub(super) fn parse_while_stmt(&mut self, fb: &mut FuncBuilder) -> Result<bool, CompilerError> {
        let tok = self.bump();
        let cond_bb = fb.fresh_block();
        let body_bb = fb.fresh_block();
        let exit_bb = fb.fresh_block();
        fb.seal(SemanticTerminator::Jump { target: cond_bb });

        fb.start_block(cond_bb);
        let cond = self.parse_parenthesized_condition(fb, &tok.span)?;
        fb.seal(SemanticTerminator::Branch {
            cond,
            then_block: body_bb,
            else_block: exit_bb,
        });

        fb.start_block(body_bb);
        if !self.parse_loop_body(fb, cond_bb, exit_bb)? {
            fb.seal(SemanticTerminator::Jump { target: cond_bb });
        }
        fb.start_block(exit_bb);
        Ok(false)
    }

    pub(super) fn parse_do_stmt(&mut self, fb: &mut FuncBuilder) -> Result<bool, CompilerError> {
        let tok = self.bump();
        let body_bb = fb.fresh_block();
        let cond_bb = fb.fresh_block();
        let exit_bb = fb.fresh_block();
        fb.seal(SemanticTerminator::Jump { target: body_bb });

        fb.start_block(body_bb);
        if !self.parse_loop_body(fb, cond_bb, exit_bb)? {
            fb.seal(SemanticTerminator::Jump { target: cond_bb });
        }

        let keyword = self.bump();
        if !matches!(keyword.kind, TokKind::Kw("while")) {
            return Err(CompilerError::single(Diagnostic::error(
                "C_EXPECTED_TOKEN",
                format!("expected `while` after `do` body, got {:?}", keyword.kind),
                keyword.span,
            )));
        }
        fb.start_block(cond_bb);
        let cond = self.parse_parenthesized_condition(fb, &tok.span)?;
        self.expect_punct(";")?;
        fb.seal(SemanticTerminator::Branch {
            cond,
            then_block: body_bb,
            else_block: exit_bb,
        });
        fb.start_block(exit_bb);
        Ok(false)
    }

    pub(super) fn parse_for_stmt(&mut self, fb: &mut FuncBuilder) -> Result<bool, CompilerError> {
        let tok = self.bump();
        fb.push_scope();
        self.expect_punct("(")?;
        if !self.eat_punct(";") {
            self.parse_for_init(fb)?;
            self.expect_punct(";")?;
        }
        let cond_bb = fb.fresh_block();
        let body_bb = fb.fresh_block();
        let step_bb = fb.fresh_block();
        let exit_bb = fb.fresh_block();
        fb.seal(SemanticTerminator::Jump { target: cond_bb });

        fb.start_block(cond_bb);
        let cond = if self.eat_punct(";") {
            fb.emit_const(ScalarType::Bool, 1)
        } else {
            let (cv, cty) = self.parse_expr(fb)?;
            self.expect_punct(";")?;
            fb.ensure_cond_bool(cv, cty, &tok.span)
        };
        fb.seal(SemanticTerminator::Branch {
            cond,
            then_block: body_bb,
            else_block: exit_bb,
        });

        let (step_start, step_end) = self.scan_paren_slice();
        self.expect_punct(")")?;

        fb.start_block(body_bb);
        if !self.parse_loop_body(fb, step_bb, exit_bb)? {
            fb.seal(SemanticTerminator::Jump { target: step_bb });
        }

        let after_body = self.pos;
        fb.start_block(step_bb);
        if step_start < step_end {
            self.pos = step_start;
            let _ = self.parse_expr(fb)?;
        }
        self.pos = after_body;
        fb.seal(SemanticTerminator::Jump { target: cond_bb });
        fb.start_block(exit_bb);
        fb.pop_scope();
        Ok(false)
    }

    fn parse_for_init(&mut self, fb: &mut FuncBuilder) -> Result<(), CompilerError> {
        if !self.is_type_start() {
            let _ = self.parse_expr(fb)?;
            return Ok(());
        }
        let (ty, span) = self.parse_type()?;
        let name_tok = self.bump();
        let TokKind::Ident(name) = name_tok.kind else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_EXPECTED_IDENT",
                "expected loop variable name",
                name_tok.span,
            )));
        };
        if self.eat_punct("=") {
            let (v, vty) = self.parse_expr(fb)?;
            let init_val = fb.emit_cast_implicit(v, vty, ty, &span)?;
            let slot = fb.emit_copy(ty, init_val);
            fb.define_slot_var(name, slot, ty);
        } else {
            let slot = fb.fresh_val();
            fb.define_slot_var(name, slot, ty);
        }
        Ok(())
    }

    fn scan_paren_slice(&mut self) -> (usize, usize) {
        let start = self.pos;
        let mut depth = 0usize;
        while self.pos < self.tokens.len() {
            match self.peek().kind {
                TokKind::Punct("(") => {
                    depth += 1;
                    self.bump();
                }
                TokKind::Punct(")") if depth == 0 => break,
                TokKind::Punct(")") => {
                    depth -= 1;
                    self.bump();
                }
                TokKind::Eof => break,
                _ => {
                    self.bump();
                }
            }
        }
        (start, self.pos)
    }

    /// `switch` with `case`/`default` labels directly in its braced body.
    ///
    /// The body is parsed first, one block per label with C fallthrough, and
    /// the comparison chain that selects a label is emitted afterwards into a
    /// dispatch block.
    pub(super) fn parse_switch_stmt(
        &mut self,
        fb: &mut FuncBuilder,
    ) -> Result<bool, CompilerError> {
        let tok = self.bump();
        self.expect_punct("(")?;
        let (value, value_ty) = self.parse_expr(fb)?;
        self.expect_punct(")")?;
        if !(value_ty.is_integer() || value_ty == ScalarType::Bool) {
            return Err(CompilerError::single(Diagnostic::error(
                "C_SWITCH_NOT_INTEGER",
                format!("`switch` requires an integer, got {value_ty:?}"),
                tok.span,
            )));
        }
        let ty = promote_int_type(value_ty);
        let value = fb.emit_cast(value, value_ty, ty, &tok.span)?;

        let dispatch_bb = fb.fresh_block();
        let exit_bb = fb.fresh_block();
        fb.seal(SemanticTerminator::Jump {
            target: dispatch_bb,
        });

        fb.jumps.push(JumpScope::new(None, exit_bb));
        fb.push_scope();
        let mut labels = SwitchLabels {
            ty,
            cases: Vec::new(),
            default: None,
        };
        let body = self.parse_switch_body(fb, &mut labels);
        fb.pop_scope();
        let used_break = fb.jumps.pop().is_some_and(|scope| scope.break_used);
        let body_terminated = body?;
        if !body_terminated {
            fb.seal(SemanticTerminator::Jump { target: exit_bb });
        }

        fb.start_block(dispatch_bb);
        for &(case_value, case_bb) in &labels.cases {
            let expected = fb.emit_const(ty, case_value);
            let matches = fb.fresh_val();
            fb.ops.push(SemanticOp::Binary {
                dest: matches,
                ty: ScalarType::Bool,
                kind: BinOp::Eq,
                lhs: value,
                rhs: expected,
            });
            let next_bb = fb.fresh_block();
            fb.seal(SemanticTerminator::Branch {
                cond: matches,
                then_block: case_bb,
                else_block: next_bb,
            });
            fb.start_block(next_bb);
        }
        fb.seal(SemanticTerminator::Jump {
            target: labels.default.unwrap_or(exit_bb),
        });

        if body_terminated && !used_break && labels.default.is_some() {
            return Ok(true);
        }
        fb.start_block(exit_bb);
        Ok(false)
    }

    /// Returns whether control cannot fall out of the end of the body.
    fn parse_switch_body(
        &mut self,
        fb: &mut FuncBuilder,
        labels: &mut SwitchLabels,
    ) -> Result<bool, CompilerError> {
        self.expect_punct("{")?;
        // Nothing before the first label is reachable.
        let mut terminated = true;
        while !matches!(self.peek().kind, TokKind::Punct("}") | TokKind::Eof) {
            if matches!(self.peek().kind, TokKind::Kw("case" | "default")) {
                let label_bb = self.parse_switch_label(fb, labels)?;
                if !terminated {
                    fb.seal(SemanticTerminator::Jump { target: label_bb });
                }
                fb.start_block(label_bb);
                terminated = false;
                if self.is_type_start() {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_CASE_DECL",
                        "a declaration cannot follow a label directly; wrap it in braces",
                        self.peek().span.clone(),
                    )));
                }
                continue;
            }
            if terminated {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_UNREACHABLE_STMT",
                    "unreachable statement in `switch` body",
                    self.peek().span.clone(),
                )));
            }
            terminated = self.parse_stmt(fb)?;
        }
        self.expect_punct("}")?;
        Ok(terminated)
    }

    fn parse_switch_label(
        &mut self,
        fb: &mut FuncBuilder,
        labels: &mut SwitchLabels,
    ) -> Result<BlockId, CompilerError> {
        let tok = self.bump();
        let block = fb.fresh_block();
        if matches!(tok.kind, TokKind::Kw("case")) {
            let value = self.parse_case_value(labels.ty)?;
            if labels.cases.iter().any(|&(seen, _)| seen == value) {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_DUP_CASE",
                    "duplicate `case` value",
                    tok.span,
                )));
            }
            labels.cases.push((value, block));
        } else if labels.default.replace(block).is_some() {
            return Err(CompilerError::single(Diagnostic::error(
                "C_DUP_DEFAULT",
                "duplicate `default` label",
                tok.span,
            )));
        }
        self.expect_punct(":")?;
        Ok(block)
    }

    pub(super) fn parse_jump_stmt(
        &mut self,
        fb: &mut FuncBuilder,
        is_break: bool,
    ) -> Result<bool, CompilerError> {
        let tok = self.bump();
        let target = if is_break {
            fb.jumps.last_mut().map(|scope| {
                scope.break_used = true;
                scope.break_bb
            })
        } else {
            fb.jumps.iter().rev().find_map(|scope| scope.continue_bb)
        };
        let Some(target) = target else {
            let (code, message) = if is_break {
                ("C_STRAY_BREAK", "`break` outside loop or switch")
            } else {
                ("C_STRAY_CONTINUE", "`continue` outside loop")
            };
            return Err(CompilerError::single(Diagnostic::error(
                code, message, tok.span,
            )));
        };
        self.expect_punct(";")?;
        fb.seal(SemanticTerminator::Jump { target });
        Ok(true)
    }
}
