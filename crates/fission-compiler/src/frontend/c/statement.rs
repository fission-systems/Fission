//! Statement and control-flow parsing (`if`, `while`, `for`, `return`, blocks).

use crate::diagnostic::{CompilerError, Diagnostic};
use crate::semantic_ir::{AggregateKind, ScalarType, SemanticTerminator, StructField};

use super::Parser;
use super::builder::{FuncBuilder, VarBinding, VarStorage};
use super::token::TokKind;
use super::types::ParsedType;

impl Parser {
    pub(super) fn parse_block(&mut self, fb: &mut FuncBuilder) -> Result<bool, CompilerError> {
        self.expect_punct("{")?;
        fb.push_scope();
        let mut terminated = false;
        while !matches!(self.peek().kind, TokKind::Punct("}") | TokKind::Eof) {
            if terminated {
                let span = self.peek().span.clone();
                return Err(CompilerError::single(Diagnostic::error(
                    "C_UNREACHABLE_STMT",
                    "unreachable statement after terminator",
                    span,
                )));
            }
            terminated = self.parse_stmt(fb)?;
        }
        self.expect_punct("}")?;
        fb.pop_scope();
        Ok(terminated)
    }

    pub(super) fn parse_stmt(&mut self, fb: &mut FuncBuilder) -> Result<bool, CompilerError> {
        if matches!(self.peek().kind, TokKind::Punct("{")) {
            return self.parse_block(fb);
        }
        if self.eat_punct(";") {
            return Ok(false);
        }
        if self.is_type_start() {
            return self.parse_var_decl(fb);
        }
        match self.peek().kind {
            TokKind::Kw("return") => self.parse_return_stmt(fb),
            TokKind::Kw("break") => self.parse_jump_stmt(fb, true),
            TokKind::Kw("continue") => self.parse_jump_stmt(fb, false),
            TokKind::Kw("if") => self.parse_if_stmt(fb),
            TokKind::Kw("while") => self.parse_while_stmt(fb),
            TokKind::Kw("for") => self.parse_for_stmt(fb),
            TokKind::Kw("do") => self.parse_do_stmt(fb),
            TokKind::Kw("switch") => self.parse_switch_stmt(fb),
            TokKind::Kw("case" | "default") => Err(CompilerError::single(Diagnostic::error(
                "C_CASE_OUTSIDE_SWITCH",
                "`case` and `default` must appear directly in a `switch` body",
                self.peek().span.clone(),
            ))),
            _ => {
                let _ = self.parse_expr(fb)?;
                self.expect_punct(";")?;
                Ok(false)
            }
        }
    }

    fn parse_var_decl(&mut self, fb: &mut FuncBuilder) -> Result<bool, CompilerError> {
        let (base, span) = self.parse_full_type()?;
        let is_fn_pointer = matches!(self.peek().kind, TokKind::Punct("("));
        if let ParsedType::Struct(struct_id) = base
            && !is_fn_pointer
        {
            return self.parse_struct_var_decl(fb, struct_id, &span);
        }
        if base == ParsedType::Scalar(ScalarType::Void) && !is_fn_pointer {
            return Err(CompilerError::single(Diagnostic::error(
                "C_VOID_VAR",
                "local variable cannot have type `void`",
                span,
            )));
        }
        let declarator = self.parse_declarator(base, &span)?;
        let (name, name_span) = self.require_name(&declarator, "variable")?;
        let ParsedType::Scalar(ty) = declarator.ty else {
            unreachable!("struct variables are handled above");
        };
        match declarator.array_len {
            Some(len) => self.parse_array_decl(fb, ty, name, len, &name_span),
            None => self.parse_scalar_decl(fb, ty, name, &name_span),
        }
    }

    fn parse_scalar_decl(
        &mut self,
        fb: &mut FuncBuilder,
        ty: ScalarType,
        name: String,
        name_span: &crate::diagnostic::Span,
    ) -> Result<bool, CompilerError> {
        if fb.is_address_taken(&name) {
            let (addr, ptr_ty) = fb.emit_stack_alloc(ty, 1, name_span)?;
            if self.eat_punct("=") {
                let (v, vty) = self.parse_expr(fb)?;
                fb.emit_store(addr, ptr_ty, v, vty, name_span)?;
            }
            fb.define_var(
                name,
                VarBinding {
                    id: addr,
                    ty,
                    storage: VarStorage::StackScalar,
                },
            );
        } else if self.eat_punct("=") {
            let (v, vty) = self.parse_expr(fb)?;
            let init_val = fb.emit_cast_implicit(v, vty, ty, name_span)?;
            let slot = fb.emit_copy(ty, init_val);
            fb.define_slot_var(name, slot, ty);
        } else {
            // Leave the slot uninitialized so V0 definite-assignment catches
            // any read on a path that did not assign it first.
            let slot = fb.fresh_val();
            fb.define_slot_var(name, slot, ty);
        }
        self.expect_punct(";")?;
        Ok(false)
    }

    fn parse_array_decl(
        &mut self,
        fb: &mut FuncBuilder,
        elem_ty: ScalarType,
        name: String,
        len: u64,
        name_span: &crate::diagnostic::Span,
    ) -> Result<bool, CompilerError> {
        let (addr, ptr_ty) = fb.emit_stack_alloc(elem_ty, len, name_span)?;
        if self.eat_punct("=") {
            self.expect_punct("{")?;
            let mut idx = 0u64;
            if !matches!(self.peek().kind, TokKind::Punct("}")) {
                loop {
                    if idx >= len {
                        return Err(CompilerError::single(Diagnostic::error(
                            "C_TOO_MANY_INITIALIZERS",
                            format!("excess initializer for array `{name}` of length {len}"),
                            self.peek().span.clone(),
                        )));
                    }
                    let (v, vty) = self.parse_expr(fb)?;
                    let idx_val = fb.emit_const(ScalarType::I64, idx);
                    let (elem_ptr, _) =
                        fb.emit_ptr_add(addr, ptr_ty, idx_val, ScalarType::I64, name_span)?;
                    fb.emit_store(elem_ptr, ptr_ty, v, vty, name_span)?;
                    idx += 1;
                    if !self.eat_punct(",") || matches!(self.peek().kind, TokKind::Punct("}")) {
                        break;
                    }
                }
            }
            self.expect_punct("}")?;
            // Zero-initialize any trailing omitted elements per C semantics.
            while idx < len {
                let idx_val = fb.emit_const(ScalarType::I64, idx);
                let (elem_ptr, _) =
                    fb.emit_ptr_add(addr, ptr_ty, idx_val, ScalarType::I64, name_span)?;
                let zero = fb.emit_const(elem_ty, 0);
                fb.emit_store(elem_ptr, ptr_ty, zero, elem_ty, name_span)?;
                idx += 1;
            }
        }
        fb.define_var(
            name,
            VarBinding {
                id: addr,
                ty: elem_ty,
                storage: VarStorage::Array { len },
            },
        );
        self.expect_punct(";")?;
        Ok(false)
    }

    fn parse_struct_var_decl(
        &mut self,
        fb: &mut FuncBuilder,
        struct_id: u32,
        span: &crate::diagnostic::Span,
    ) -> Result<bool, CompilerError> {
        let name_tok = self.bump();
        let TokKind::Ident(name) = name_tok.kind else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_EXPECTED_IDENT",
                format!("expected variable name, got {:?}", name_tok.kind),
                name_tok.span,
            )));
        };
        let array_len = self.parse_optional_array_len()?;
        let count = array_len.unwrap_or(1);
        let (addr, ptr_ty) = fb.emit_struct_alloc(struct_id, count);
        if self.eat_punct("=") {
            if let Some(len) = array_len {
                self.parse_local_struct_array_init(fb, addr, ptr_ty, struct_id, len, span)?;
            } else {
                self.parse_local_struct_init(fb, addr, struct_id, span)?;
            }
        }
        let storage = match array_len {
            Some(len) => VarStorage::StructArray { struct_id, len },
            None => VarStorage::Struct { struct_id },
        };
        fb.define_var(
            name,
            VarBinding {
                id: addr,
                ty: ptr_ty,
                storage,
            },
        );
        self.expect_punct(";")?;
        Ok(false)
    }

    fn parse_local_struct_array_init(
        &mut self,
        fb: &mut FuncBuilder,
        base_addr: crate::semantic_ir::ValueId,
        ptr_ty: ScalarType,
        struct_id: u32,
        len: u64,
        span: &crate::diagnostic::Span,
    ) -> Result<(), CompilerError> {
        self.expect_punct("{")?;
        let mut idx = 0u64;
        if !matches!(self.peek().kind, TokKind::Punct("}")) {
            loop {
                if idx >= len {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_TOO_MANY_INITIALIZERS",
                        format!("excess initializer for struct array of length {len}"),
                        self.peek().span.clone(),
                    )));
                }
                let idx_val = fb.emit_const(ScalarType::I64, idx);
                let (elem_ptr, _) =
                    fb.emit_ptr_add(base_addr, ptr_ty, idx_val, ScalarType::I64, span)?;
                self.parse_local_struct_init(fb, elem_ptr, struct_id, span)?;
                idx += 1;
                if !self.eat_punct(",") || matches!(self.peek().kind, TokKind::Punct("}")) {
                    break;
                }
            }
        }
        self.expect_punct("}")?;
        while idx < len {
            let idx_val = fb.emit_const(ScalarType::I64, idx);
            let (elem_ptr, _) =
                fb.emit_ptr_add(base_addr, ptr_ty, idx_val, ScalarType::I64, span)?;
            self.zero_local_struct(fb, elem_ptr, struct_id, span)?;
            idx += 1;
        }
        Ok(())
    }

    fn parse_local_struct_init(
        &mut self,
        fb: &mut FuncBuilder,
        base_addr: crate::semantic_ir::ValueId,
        struct_id: u32,
        span: &crate::diagnostic::Span,
    ) -> Result<(), CompilerError> {
        let fields: Vec<StructField> = fb.structs[struct_id as usize].fields.clone();
        self.expect_punct("{")?;
        let mut idx = 0usize;
        if !matches!(self.peek().kind, TokKind::Punct("}")) {
            loop {
                if idx >= fields.len() {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_TOO_MANY_INITIALIZERS",
                        "excess field initializer for struct",
                        self.peek().span.clone(),
                    )));
                }
                let field = &fields[idx];
                let (faddr, fkind, farr, fptr_ty) =
                    fb.emit_field_addr(base_addr, struct_id, &field.name, span)?;
                self.init_local_field(fb, faddr, fkind, farr, fptr_ty, span)?;
                idx += 1;
                if !self.eat_punct(",") || matches!(self.peek().kind, TokKind::Punct("}")) {
                    break;
                }
            }
        }
        self.expect_punct("}")?;
        for field in &fields[idx..] {
            let (faddr, fkind, farr, fptr_ty) =
                fb.emit_field_addr(base_addr, struct_id, &field.name, span)?;
            self.zero_local_field(fb, faddr, fkind, farr, fptr_ty, span)?;
        }
        Ok(())
    }

    fn init_local_field(
        &mut self,
        fb: &mut FuncBuilder,
        addr: crate::semantic_ir::ValueId,
        kind: AggregateKind,
        array_len: Option<u64>,
        ptr_ty: ScalarType,
        span: &crate::diagnostic::Span,
    ) -> Result<(), CompilerError> {
        match (kind, array_len) {
            (AggregateKind::Scalar { .. }, None) => {
                let (v, vty) = self.parse_expr(fb)?;
                fb.emit_store(addr, ptr_ty, v, vty, span)
            }
            (AggregateKind::Struct { struct_id }, None) => {
                self.parse_local_struct_init(fb, addr, struct_id, span)
            }
            (AggregateKind::Scalar { ty }, Some(len)) => {
                self.expect_punct("{")?;
                let mut i = 0u64;
                if !matches!(self.peek().kind, TokKind::Punct("}")) {
                    loop {
                        if i >= len {
                            return Err(CompilerError::single(Diagnostic::error(
                                "C_TOO_MANY_INITIALIZERS",
                                "excess array field initializer",
                                self.peek().span.clone(),
                            )));
                        }
                        let (v, vty) = self.parse_expr(fb)?;
                        let idx_v = fb.emit_const(ScalarType::I64, i);
                        let (ep, _) =
                            fb.emit_ptr_add(addr, ptr_ty, idx_v, ScalarType::I64, span)?;
                        fb.emit_store(ep, ptr_ty, v, vty, span)?;
                        i += 1;
                        if !self.eat_punct(",") || matches!(self.peek().kind, TokKind::Punct("}")) {
                            break;
                        }
                    }
                }
                self.expect_punct("}")?;
                while i < len {
                    let idx_v = fb.emit_const(ScalarType::I64, i);
                    let (ep, _) = fb.emit_ptr_add(addr, ptr_ty, idx_v, ScalarType::I64, span)?;
                    let z = fb.emit_const(ty, 0);
                    fb.emit_store(ep, ptr_ty, z, ty, span)?;
                    i += 1;
                }
                Ok(())
            }
            (AggregateKind::Struct { struct_id }, Some(len)) => {
                self.parse_local_struct_array_init(fb, addr, ptr_ty, struct_id, len, span)
            }
        }
    }

    fn zero_local_struct(
        &self,
        fb: &mut FuncBuilder,
        base_addr: crate::semantic_ir::ValueId,
        struct_id: u32,
        span: &crate::diagnostic::Span,
    ) -> Result<(), CompilerError> {
        let fields: Vec<StructField> = fb.structs[struct_id as usize].fields.clone();
        for field in &fields {
            let (faddr, fkind, farr, fptr_ty) =
                fb.emit_field_addr(base_addr, struct_id, &field.name, span)?;
            self.zero_local_field(fb, faddr, fkind, farr, fptr_ty, span)?;
        }
        Ok(())
    }

    fn zero_local_field(
        &self,
        fb: &mut FuncBuilder,
        addr: crate::semantic_ir::ValueId,
        kind: AggregateKind,
        array_len: Option<u64>,
        ptr_ty: ScalarType,
        span: &crate::diagnostic::Span,
    ) -> Result<(), CompilerError> {
        let count = array_len.unwrap_or(1);
        for i in 0..count {
            let elem_ptr = if array_len.is_some() {
                let idx_v = fb.emit_const(ScalarType::I64, i);
                fb.emit_ptr_add(addr, ptr_ty, idx_v, ScalarType::I64, span)?
                    .0
            } else {
                addr
            };
            match kind {
                AggregateKind::Scalar { ty } => {
                    let z = fb.emit_const(ty, 0);
                    fb.emit_store(elem_ptr, ptr_ty, z, ty, span)?;
                }
                AggregateKind::Struct { struct_id } => {
                    self.zero_local_struct(fb, elem_ptr, struct_id, span)?;
                }
            }
        }
        Ok(())
    }

    fn parse_return_stmt(&mut self, fb: &mut FuncBuilder) -> Result<bool, CompilerError> {
        let ret_tok = self.bump();
        let value = if self.eat_punct(";") {
            None
        } else {
            let (v, vty) = self.parse_expr(fb)?;
            let casted = fb.emit_cast_implicit(v, vty, fb.return_type, &ret_tok.span)?;
            self.expect_punct(";")?;
            Some(casted)
        };
        fb.seal(SemanticTerminator::Return { value });
        Ok(true)
    }
}
