//! Scalar, pointer, and `struct` C type parsing.

use crate::diagnostic::{CompilerError, Diagnostic, Span};
use crate::semantic_ir::{AggregateKind, ScalarType, StructField, StructLayout, align_up_u32};

use super::Parser;
use super::token::{TokKind, is_type_keyword};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ParsedType {
    Scalar(ScalarType),
    Struct(u32),
}

impl Parser {
    pub(super) fn is_type_start(&self) -> bool {
        matches!(self.peek().kind, TokKind::Kw(kw) if is_type_keyword(kw))
    }

    pub(super) fn parse_type(&mut self) -> Result<(ScalarType, Span), CompilerError> {
        let (parsed, span) = self.parse_full_type()?;
        match parsed {
            ParsedType::Scalar(ty) => Ok((ty, span)),
            ParsedType::Struct(id) => Err(CompilerError::single(Diagnostic::error(
                "C_UNSUPPORTED_STRUCT_VALUE",
                format!(
                    "by-value struct `{}` is not supported in this position; use a pointer",
                    self.structs
                        .get(id as usize)
                        .map_or("?", |s| s.name.as_str())
                ),
                span,
            ))),
        }
    }

    pub(super) fn parse_full_type(&mut self) -> Result<(ParsedType, Span), CompilerError> {
        let first = self.bump();
        let span = first.span.clone();
        let TokKind::Kw(kw) = first.kind else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_EXPECTED_TYPE",
                format!("expected type keyword, got {:?}", first.kind),
                span,
            )));
        };
        let base = if kw == "struct" {
            self.parse_struct_ref(&span)?
        } else {
            ParsedType::Scalar(self.parse_scalar_keyword(kw, &span)?)
        };
        self.apply_pointer_stars(base)
    }

    fn parse_struct_ref(&mut self, span: &Span) -> Result<ParsedType, CompilerError> {
        let name_tok = self.bump();
        let TokKind::Ident(name) = name_tok.kind else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_EXPECTED_IDENT",
                format!("expected struct name, got {:?}", name_tok.kind),
                name_tok.span,
            )));
        };
        let id = self.ensure_struct_id(&name);
        if !matches!(self.peek().kind, TokKind::Punct("{")) {
            let _ = span;
            return Ok(ParsedType::Struct(id));
        }
        self.parse_struct_body(id, &name, &name_tok.span)?;
        Ok(ParsedType::Struct(id))
    }

    pub(super) fn ensure_struct_id(&mut self, name: &str) -> u32 {
        if let Some(&id) = self.struct_ids.get(name) {
            return id;
        }
        let id = self.structs.len() as u32;
        self.structs.push(StructLayout {
            id,
            name: name.to_string(),
            fields: Vec::new(),
            total_bytes: 0,
            align_bytes: 1,
        });
        self.struct_ids.insert(name.to_string(), id);
        id
    }

    pub(super) fn parse_struct_body(
        &mut self,
        id: u32,
        name: &str,
        span: &Span,
    ) -> Result<(), CompilerError> {
        self.expect_punct("{")?;
        let mut fields = Vec::new();
        let mut cursor = 0u32;
        let mut max_align = 1u32;
        while !matches!(self.peek().kind, TokKind::Punct("}") | TokKind::Eof) {
            let (field_ty, fspan) = self.parse_full_type()?;
            let fname_tok = self.bump();
            let TokKind::Ident(fname) = fname_tok.kind else {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_EXPECTED_IDENT",
                    format!("expected field name, got {:?}", fname_tok.kind),
                    fname_tok.span,
                )));
            };
            let array_len = self.parse_optional_array_len()?;
            self.expect_punct(";")?;

            let (kind, elem_size, elem_align) = self.resolve_field_metrics(field_ty, &fspan)?;
            let count = array_len.unwrap_or(1);
            let field_size = elem_size.checked_mul(count as u32).ok_or_else(|| {
                CompilerError::single(Diagnostic::error(
                    "C_STRUCT_OVERFLOW",
                    format!("field `{fname}` size overflow"),
                    fspan.clone(),
                ))
            })?;
            let offset = align_up_u32(cursor, elem_align);
            max_align = max_align.max(elem_align);
            cursor = offset.saturating_add(field_size);
            fields.push(StructField {
                name: fname,
                kind,
                array_len,
                byte_offset: offset,
                byte_size: field_size,
                align_bytes: elem_align,
            });
        }
        self.expect_punct("}")?;
        if fields.is_empty() {
            return Err(CompilerError::single(Diagnostic::error(
                "C_EMPTY_STRUCT",
                format!("struct `{name}` must declare at least one field"),
                span.clone(),
            )));
        }
        let total_bytes = align_up_u32(cursor, max_align);
        let slot = &mut self.structs[id as usize];
        slot.fields = fields;
        slot.total_bytes = total_bytes;
        slot.align_bytes = max_align;
        Ok(())
    }

    fn resolve_field_metrics(
        &self,
        ty: ParsedType,
        span: &Span,
    ) -> Result<(AggregateKind, u32, u32), CompilerError> {
        match ty {
            ParsedType::Scalar(ScalarType::Void) => Err(CompilerError::single(Diagnostic::error(
                "C_VOID_FIELD",
                "struct field cannot have type `void`",
                span.clone(),
            ))),
            ParsedType::Scalar(st) => Ok((
                AggregateKind::Scalar { ty: st },
                st.byte_size_with_layout(self.layout),
                st.align_bytes_with_layout(self.layout),
            )),
            ParsedType::Struct(sub_id) => {
                let sub = &self.structs[sub_id as usize];
                if sub.total_bytes == 0 {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_INCOMPLETE_STRUCT",
                        format!("field uses incomplete struct `{}`", sub.name),
                        span.clone(),
                    )));
                }
                Ok((
                    AggregateKind::Struct { struct_id: sub_id },
                    sub.total_bytes,
                    sub.align_bytes,
                ))
            }
        }
    }

    pub(super) fn parse_optional_array_len(&mut self) -> Result<Option<u64>, CompilerError> {
        if !self.eat_punct("[") {
            return Ok(None);
        }
        let len_tok = self.bump();
        let len = match len_tok.kind {
            TokKind::Int { value, .. } if value > 0 && value <= 65_536 => value,
            _ => {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_BAD_ARRAY_SIZE",
                    "fixed-size array length must be a positive integer constant",
                    len_tok.span,
                )));
            }
        };
        self.expect_punct("]")?;
        Ok(Some(len))
    }

    fn apply_pointer_stars(
        &mut self,
        base: ParsedType,
    ) -> Result<(ParsedType, Span), CompilerError> {
        let mut span = self.peek().span.clone();
        if !self.eat_punct("*") {
            return Ok((base, span));
        }
        let mut ptr = match base {
            ParsedType::Scalar(st) => st.pointer_to(),
            ParsedType::Struct(id) => Some(ScalarType::struct_ptr(id)),
        }
        .ok_or_else(|| {
            CompilerError::single(Diagnostic::error(
                "C_BAD_PTR_DEPTH",
                "pointer indirection depth overflow",
                span.clone(),
            ))
        })?;
        while self.eat_punct("*") {
            span = self.peek().span.clone();
            ptr = ptr.pointer_to().ok_or_else(|| {
                CompilerError::single(Diagnostic::error(
                    "C_BAD_PTR_DEPTH",
                    "pointer indirection depth overflow",
                    span.clone(),
                ))
            })?;
        }
        Ok((ParsedType::Scalar(ptr), span))
    }

    fn parse_scalar_keyword(&mut self, kw: &str, span: &Span) -> Result<ScalarType, CompilerError> {
        match kw {
            "void" => Ok(ScalarType::Void),
            "bool" | "_Bool" => Ok(ScalarType::Bool),
            "int8_t" | "char" => Ok(ScalarType::I8),
            "uint8_t" => Ok(ScalarType::U8),
            "int16_t" => Ok(ScalarType::I16),
            "uint16_t" => Ok(ScalarType::U16),
            "int32_t" | "int" => Ok(ScalarType::I32),
            "uint32_t" => Ok(ScalarType::U32),
            "int64_t" => Ok(ScalarType::I64),
            "uint64_t" => Ok(ScalarType::U64),
            "short" => {
                if matches!(self.peek().kind, TokKind::Kw("int")) {
                    self.bump();
                }
                Ok(ScalarType::I16)
            }
            "long" => {
                if matches!(self.peek().kind, TokKind::Kw("long")) {
                    self.bump();
                }
                if matches!(self.peek().kind, TokKind::Kw("int")) {
                    self.bump();
                }
                Ok(ScalarType::I64)
            }
            "signed" => self.parse_signed_suffix(true),
            "unsigned" => self.parse_signed_suffix(false),
            other => Err(CompilerError::single(Diagnostic::error(
                "C_BAD_TYPE",
                format!("unsupported type `{other}`"),
                span.clone(),
            ))),
        }
    }

    fn parse_signed_suffix(&mut self, signed: bool) -> Result<ScalarType, CompilerError> {
        let bits = match self.peek().kind {
            TokKind::Kw("char") => {
                self.bump();
                8
            }
            TokKind::Kw("short") => {
                self.bump();
                if matches!(self.peek().kind, TokKind::Kw("int")) {
                    self.bump();
                }
                16
            }
            TokKind::Kw("int") => {
                self.bump();
                32
            }
            TokKind::Kw("long") => {
                self.bump();
                if matches!(self.peek().kind, TokKind::Kw("long")) {
                    self.bump();
                }
                if matches!(self.peek().kind, TokKind::Kw("int")) {
                    self.bump();
                }
                64
            }
            _ => 32,
        };
        Ok(ScalarType::Int { bits, signed })
    }
}
