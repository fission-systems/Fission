//! Token types and keyword table for the strict minimal-C frontend.

use crate::diagnostic::Span;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TokKind {
    Ident(String),
    Int {
        value: u64,
        ty: crate::semantic_ir::ScalarType,
    },
    Kw(&'static str),
    Punct(&'static str),
    Eof,
}

#[derive(Debug, Clone)]
pub(super) struct Token {
    pub(super) kind: TokKind,
    pub(super) span: Span,
}

pub(super) const KEYWORDS: &[&str] = &[
    "void", "bool", "_Bool", "char", "short", "int", "long", "signed", "unsigned", "int8_t",
    "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t", "int64_t", "uint64_t", "struct",
    "extern", "if", "else", "while", "for", "break", "continue", "return", "true", "false", "NULL",
    "do", "switch", "case", "default", "sizeof",
];

pub(super) fn is_type_keyword(kw: &str) -> bool {
    matches!(
        kw,
        "void"
            | "bool"
            | "_Bool"
            | "char"
            | "short"
            | "int"
            | "long"
            | "signed"
            | "unsigned"
            | "int8_t"
            | "uint8_t"
            | "int16_t"
            | "uint16_t"
            | "int32_t"
            | "uint32_t"
            | "int64_t"
            | "uint64_t"
            | "struct"
    )
}
