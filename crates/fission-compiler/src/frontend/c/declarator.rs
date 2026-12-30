//! Function pointer declarators (`ret (*name[N])(params)`), `sizeof`, and the
//! constant operands of `case` labels and global initializers.

use crate::diagnostic::{CompilerError, Diagnostic, Span};
use crate::semantic_ir::{FnSignature, ScalarType, ValueId};

use super::Parser;
use super::builder::FuncBuilder;
use super::token::{TokKind, is_type_keyword};
use super::types::ParsedType;

/// A parsed declarator: `name` is absent for abstract declarators.
pub(super) struct Declarator {
    pub(super) name: Option<(String, Span)>,
    pub(super) ty: ParsedType,
    pub(super) array_len: Option<u64>,
}

impl Parser {
    fn at_fn_declarator(&self) -> bool {
        matches!(self.peek().kind, TokKind::Punct("("))
            && matches!(self.peek_at(1).map(|t| &t.kind), Some(TokKind::Punct("*")))
    }

    /// The part of a declaration after the base type and its `*`s.
    pub(super) fn parse_declarator(
        &mut self,
        base: ParsedType,
        span: &Span,
    ) -> Result<Declarator, CompilerError> {
        if !self.at_fn_declarator() {
            let name = self.eat_ident();
            let array_len = self.parse_optional_array_len()?;
            return Ok(Declarator {
                name,
                ty: base,
                array_len,
            });
        }
        let ParsedType::Scalar(ret) = base else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_UNSUPPORTED_STRUCT_VALUE",
                "by-value struct return is not supported; return a pointer",
                span.clone(),
            )));
        };
        self.expect_punct("(")?;
        let mut stars = 0u32;
        while self.eat_punct("*") {
            stars += 1;
        }
        let name = self.eat_ident();
        if matches!(self.peek().kind, TokKind::Punct("(")) {
            return Err(CompilerError::single(Diagnostic::error(
                "C_UNSUPPORTED_DECLARATOR",
                "functions returning function pointers are not supported",
                span.clone(),
            )));
        }
        let array_len = self.parse_optional_array_len()?;
        self.expect_punct(")")?;
        let params = self.parse_signature_params()?;
        let sig = self.intern_signature(FnSignature { params, ret });
        let mut ty = ScalarType::fn_ptr(sig);
        for _ in 1..stars {
            ty = ty.pointer_to().ok_or_else(|| pointer_depth_error(span))?;
        }
        Ok(Declarator {
            name,
            ty: ParsedType::Scalar(ty),
            array_len,
        })
    }

    fn eat_ident(&mut self) -> Option<(String, Span)> {
        let TokKind::Ident(name) = &self.peek().kind else {
            return None;
        };
        let name = name.clone();
        let span = self.bump().span;
        Some((name, span))
    }

    pub(super) fn require_name(
        &self,
        declarator: &Declarator,
        what: &str,
    ) -> Result<(String, Span), CompilerError> {
        declarator.name.clone().ok_or_else(|| {
            let tok = self.peek();
            CompilerError::single(Diagnostic::error(
                "C_EXPECTED_IDENT",
                format!("expected {what} name, got {:?}", tok.kind),
                tok.span.clone(),
            ))
        })
    }

    /// `(T, U)`, `(void)` or `()` after a function pointer declarator.
    fn parse_signature_params(&mut self) -> Result<Vec<ScalarType>, CompilerError> {
        self.expect_punct("(")?;
        let mut params = Vec::new();
        if self.eat_void_param_list() || matches!(self.peek().kind, TokKind::Punct(")")) {
            self.expect_punct(")")?;
            return Ok(params);
        }
        loop {
            params.push(self.parse_single_param()?.1);
            if !self.eat_punct(",") {
                break;
            }
        }
        self.expect_punct(")")?;
        Ok(params)
    }

    pub(super) fn intern_signature(&mut self, signature: FnSignature) -> u32 {
        if let Some(id) = self.signatures.iter().position(|s| *s == signature) {
            return id as u32;
        }
        self.signatures.push(signature);
        (self.signatures.len() - 1) as u32
    }

    /// Size in bytes named by `sizeof(type-name)`, after the opening `(`.
    pub(super) fn parse_type_name_size(&mut self) -> Result<u64, CompilerError> {
        let (base, span) = self.parse_full_type()?;
        let declarator = self.parse_declarator(base, &span)?;
        if let Some((name, name_span)) = declarator.name {
            return Err(CompilerError::single(Diagnostic::error(
                "C_EXPECTED_TOKEN",
                format!("unexpected identifier `{name}` in type name"),
                name_span,
            )));
        }
        let element = self.type_size(declarator.ty, &span)?;
        Ok(element.saturating_mul(declarator.array_len.unwrap_or(1)))
    }

    fn type_size(&self, ty: ParsedType, span: &Span) -> Result<u64, CompilerError> {
        match ty {
            ParsedType::Scalar(ScalarType::Void) => Err(CompilerError::single(Diagnostic::error(
                "C_SIZEOF_VOID",
                "`sizeof` cannot be applied to `void`",
                span.clone(),
            ))),
            ParsedType::Scalar(st) => Ok(u64::from(st.byte_size_with_layout(self.layout))),
            ParsedType::Struct(id) => self.struct_size(id, span),
        }
    }

    pub(super) fn struct_size(&self, id: u32, span: &Span) -> Result<u64, CompilerError> {
        let layout = &self.structs[id as usize];
        if layout.total_bytes == 0 {
            return Err(CompilerError::single(Diagnostic::error(
                "C_INCOMPLETE_STRUCT",
                format!("`sizeof` of incomplete struct `{}`", layout.name),
                span.clone(),
            )));
        }
        Ok(u64::from(layout.total_bytes))
    }

    pub(super) fn at_parenthesized_type_name(&self) -> bool {
        matches!(self.peek().kind, TokKind::Punct("("))
            && matches!(
                self.peek_at(1).map(|t| &t.kind),
                Some(TokKind::Kw(kw)) if is_type_keyword(kw)
            )
    }

    /// `sizeof` as an expression, after the keyword. Its operand is never
    /// evaluated.
    pub(super) fn parse_sizeof(
        &mut self,
        fb: &mut FuncBuilder,
    ) -> Result<(ValueId, ScalarType), CompilerError> {
        let size = if self.at_parenthesized_type_name() {
            self.expect_punct("(")?;
            let size = self.parse_type_name_size()?;
            self.expect_punct(")")?;
            size
        } else {
            let checkpoint = fb.checkpoint();
            let size = self.parse_operand_size(fb);
            fb.rewind(&checkpoint);
            size?
        };
        Ok((fb.emit_const(ScalarType::U64, size), ScalarType::U64))
    }

    /// `case` label value converted to the promoted `switch` type.
    pub(super) fn parse_case_value(&mut self, ty: ScalarType) -> Result<u64, CompilerError> {
        let start = self.peek().span.clone();
        let value = self.parse_const_operand()?;
        match value {
            Some(value) if matches!(self.peek().kind, TokKind::Punct(":")) => {
                Ok(ty.truncate_u64(value))
            }
            _ => Err(CompilerError::single(Diagnostic::error(
                "C_NON_CONST_CASE",
                "`case` requires an integer literal, `true`, `false` or `sizeof(type)`",
                start,
            ))),
        }
    }

    /// An optionally negated literal or `sizeof(type-name)`; `None` when the
    /// next tokens are not a constant operand.
    pub(super) fn parse_const_operand(&mut self) -> Result<Option<u64>, CompilerError> {
        let negate = self.eat_punct("-");
        let value = match self.peek().kind {
            TokKind::Int { value, .. } => {
                self.bump();
                value
            }
            TokKind::Kw("true") => {
                self.bump();
                1
            }
            TokKind::Kw("false") => {
                self.bump();
                0
            }
            TokKind::Kw("sizeof") => {
                self.bump();
                self.expect_punct("(")?;
                let size = self.parse_type_name_size()?;
                self.expect_punct(")")?;
                size
            }
            _ => return Ok(None),
        };
        Ok(Some(if negate { value.wrapping_neg() } else { value }))
    }
}

pub(super) fn pointer_depth_error(span: &Span) -> CompilerError {
    CompilerError::single(Diagnostic::error(
        "C_BAD_PTR_DEPTH",
        "pointer indirection depth overflow",
        span.clone(),
    ))
}
