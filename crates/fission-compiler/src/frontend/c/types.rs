//! Scalar C type parsing.

use crate::diagnostic::{CompilerError, Diagnostic, Span};
use crate::semantic_ir::ScalarType;

use super::Parser;
use super::token::{TokKind, is_type_keyword};

impl Parser {
    pub(super) fn is_type_start(&self) -> bool {
        matches!(self.peek().kind, TokKind::Kw(kw) if is_type_keyword(kw))
    }

    pub(super) fn parse_type(&mut self) -> Result<(ScalarType, Span), CompilerError> {
        let first = self.bump();
        let span = first.span.clone();
        let TokKind::Kw(kw) = first.kind else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_EXPECTED_TYPE",
                format!("expected scalar type, got {:?}", first.kind),
                span,
            )));
        };
        let ty = match kw {
            "void" => ScalarType::Void,
            "bool" | "_Bool" => ScalarType::Bool,
            "int8_t" | "char" => ScalarType::I8,
            "uint8_t" => ScalarType::U8,
            "int16_t" => ScalarType::I16,
            "uint16_t" => ScalarType::U16,
            "int32_t" | "int" => ScalarType::I32,
            "uint32_t" => ScalarType::U32,
            "int64_t" => ScalarType::I64,
            "uint64_t" => ScalarType::U64,
            "short" => {
                if matches!(self.peek().kind, TokKind::Kw("int")) {
                    self.bump();
                }
                ScalarType::I16
            }
            "long" => {
                if matches!(self.peek().kind, TokKind::Kw("long")) {
                    self.bump();
                }
                if matches!(self.peek().kind, TokKind::Kw("int")) {
                    self.bump();
                }
                ScalarType::I64
            }
            "signed" => self.parse_signed_suffix(true)?,
            "unsigned" => self.parse_signed_suffix(false)?,
            other => {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_BAD_TYPE",
                    format!("unsupported type `{other}`"),
                    span,
                )));
            }
        };
        let mut ty = ty;
        while self.eat_punct("*") {
            let star_span = self.peek().span.clone();
            ty = ty.pointer_to().ok_or_else(|| {
                CompilerError::single(Diagnostic::error(
                    "C_BAD_PTR_DEPTH",
                    "pointer indirection depth overflow",
                    star_span,
                ))
            })?;
        }
        Ok((ty, span))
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
