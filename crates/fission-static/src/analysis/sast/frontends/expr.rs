//! Expression parser shared by the C-like, Python and Rust frontends.
//!
//! It parses the expression subset the checks need: literals, identifiers,
//! member/path access, calls, unary/binary operators, casts and indexing.
//! Anything outside that subset becomes `ExprKind::Unknown` without failing
//! the surrounding statement.

use super::lexer::{Token, TokenKind, is_interpolated_string, parse_integer, unquote_string};
use crate::analysis::sast::ir::{Expr, ExprKind, Language, Span};

pub struct ExprParser<'a> {
    tokens: &'a [Token],
    pos: usize,
    file: &'a str,
    language: Language,
}

impl<'a> ExprParser<'a> {
    pub fn new(tokens: &'a [Token], file: &'a str, language: Language) -> Self {
        Self {
            tokens,
            pos: 0,
            file,
            language,
        }
    }

    pub fn parse_all(mut self) -> Expr {
        if self.tokens.is_empty() {
            return Expr::unknown(Span::point(self.file, 1, 1));
        }
        let start = self.pos;
        let expr = self.parse_expression(0);
        if self.pos == start && !self.tokens.is_empty() {
            return Expr::unknown(self.tokens[0].span(self.file));
        }
        expr
    }

    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn peek_at(&self, offset: usize) -> Option<&'a Token> {
        self.tokens.get(self.pos + offset)
    }

    fn bump(&mut self) -> Option<&'a Token> {
        let token = self.tokens.get(self.pos);
        if token.is_some() {
            self.pos += 1;
        }
        token
    }

    fn span_of(&self, token: &Token) -> Span {
        token.span(self.file)
    }

    fn current_span(&self) -> Span {
        self.peek()
            .map(|token| token.span(self.file))
            .unwrap_or_else(|| {
                self.tokens
                    .last()
                    .map(|token| token.span(self.file))
                    .unwrap_or_else(|| Span::point(self.file, 1, 1))
            })
    }

    fn parse_expression(&mut self, min_prec: u8) -> Expr {
        let mut left = self.parse_unary();
        loop {
            let Some(token) = self.peek() else {
                break;
            };
            if token.is_punct("?") {
                if min_prec > 1 {
                    break;
                }
                let question_span = token.span(self.file);
                self.bump();
                let then_expr = self.parse_expression(0);
                if self.peek().is_some_and(|token| token.is_punct(":")) {
                    self.bump();
                    let else_expr = self.parse_expression(0);
                    let span = left.span.join(&question_span).join(&else_expr.span);
                    left = Expr::new(
                        ExprKind::Conditional {
                            cond: Box::new(left),
                            then_expr: Box::new(then_expr),
                            else_expr: Box::new(else_expr),
                        },
                        span,
                    );
                    continue;
                }
                let span = left.span.join(&question_span);
                left = Expr::new(
                    ExprKind::Binary {
                        op: "?".to_string(),
                        left: Box::new(left),
                        right: Box::new(then_expr),
                    },
                    span,
                );
                continue;
            }
            let Some((op, prec, right_assoc)) = self.binary_operator(token) else {
                break;
            };
            if prec < min_prec {
                break;
            }
            let op_span = token.span(self.file);
            self.bump();
            // Python `is not` / `not in` consume the second word.
            let mut op = op;
            if self
                .peek()
                .is_some_and(|next| next.kind == TokenKind::Ident && next.text == "not")
            {
                let next_span = self.peek().expect("peeked").span(self.file);
                self.bump();
                op = format!("{op} not");
                let _ = next_span;
            }
            let next_min = if right_assoc { prec } else { prec + 1 };
            let right = self.parse_expression(next_min);
            let span = left.span.join(&right.span).join(&op_span);
            left = Expr::new(
                ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            );
        }
        left
    }

    fn binary_operator(&self, token: &Token) -> Option<(String, u8, bool)> {
        let text = token.text.as_str();
        let (prec, right_assoc) = match token.kind {
            TokenKind::Ident if self.language == Language::Python => match text {
                "or" => (3, false),
                "and" => (4, false),
                "in" | "is" => (8, false),
                _ => return None,
            },
            TokenKind::Punct => match text {
                "||" => (3, false),
                "&&" => (4, false),
                "|" => (5, false),
                "^" => (6, false),
                "&" => (7, false),
                "==" | "!=" | "<" | ">" | "<=" | ">=" => (8, false),
                "<<" | ">>" => (9, false),
                "+" | "-" => (10, false),
                "*" | "/" | "%" => (11, false),
                "**" => (12, true),
                _ => return None,
            },
            _ => return None,
        };
        Some((text.to_string(), prec, right_assoc))
    }

    fn parse_unary(&mut self) -> Expr {
        let Some(token) = self.peek() else {
            return Expr::unknown(self.current_span());
        };
        let is_unary = (token.kind == TokenKind::Punct
            && matches!(
                token.text.as_str(),
                "!" | "~" | "-" | "+" | "*" | "&" | "++" | "--"
            ))
            || (token.kind == TokenKind::Ident && token.text == "not");
        if is_unary {
            let op = token.text.clone();
            let start_span = token.span(self.file);
            self.bump();
            let expr = self.parse_unary();
            let span = start_span.join(&expr.span);
            return Expr::new(
                ExprKind::Unary {
                    op,
                    expr: Box::new(expr),
                },
                span,
            );
        }
        if token.is_punct("(") && self.peek_at(1).is_some_and(|token| token.is_punct("(")) {
            // `(type)(expr)` style cast; handled by the general cast check.
        }
        if token.is_punct("(")
            && let Some((type_name, close)) = self.cast_prefix()
        {
            let start = token.span(self.file);
            self.pos = close + 1;
            let expr = self.parse_unary();
            let span = start.join(&expr.span);
            return Expr::new(
                ExprKind::Cast {
                    type_name,
                    expr: Box::new(expr),
                },
                span,
            );
        }
        self.parse_postfix()
    }

    /// If the parenthesised tokens at the cursor look like `(type)`, return
    /// the type text and the index of the closing parenthesis.
    fn cast_prefix(&self) -> Option<(String, usize)> {
        if self.language == Language::Python {
            return None;
        }
        if !self.peek()?.is_punct("(") {
            return None;
        }
        let mut depth = 0usize;
        let mut close = None;
        for index in self.pos..self.tokens.len() {
            let token = &self.tokens[index];
            if token.is_punct("(") {
                depth += 1;
            } else if token.is_punct(")") {
                depth -= 1;
                if depth == 0 {
                    close = Some(index);
                    break;
                }
            } else if token.is_punct(";") || token.is_punct("{") {
                return None;
            }
        }
        let close = close?;
        if close <= self.pos + 1 || close + 1 >= self.tokens.len() {
            return None;
        }
        let inside = &self.tokens[self.pos + 1..close];
        if !looks_like_type(inside) {
            return None;
        }
        let next = &self.tokens[close + 1];
        let starts_value = next.kind == TokenKind::Ident
            || next.kind == TokenKind::String
            || next.kind == TokenKind::Number
            || next.is_punct("(")
            || next.is_punct("*")
            || next.is_punct("&");
        if !starts_value {
            return None;
        }
        let type_name = inside
            .iter()
            .map(|token| token.text.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        Some((type_name, close))
    }

    fn parse_postfix(&mut self) -> Expr {
        let mut expr = self.parse_primary();
        loop {
            let Some(token) = self.peek() else {
                break;
            };
            if token.is_punct("(") {
                let open_span = token.span(self.file);
                let args = self.parse_call_args();
                let (callee, receiver) = match callee_name(&expr) {
                    Some(callee) => (callee, None),
                    None => ("<method>".to_string(), Some(Box::new(expr.clone()))),
                };
                let span = expr.span.join(&open_span).join(&self.previous_span());
                expr = Expr::new(
                    ExprKind::Call {
                        callee,
                        args,
                        receiver,
                    },
                    span,
                );
                continue;
            }
            if token.is_punct("[") {
                let open_span = token.span(self.file);
                self.bump();
                let index = if self.peek().is_some_and(|token| token.is_punct("]")) {
                    Expr::unknown(open_span.clone())
                } else {
                    self.parse_expression(0)
                };
                if self.peek().is_some_and(|token| token.is_punct("]")) {
                    self.bump();
                }
                let span = expr.span.join(&open_span).join(&self.previous_span());
                expr = Expr::new(
                    ExprKind::Index {
                        base: Box::new(expr),
                        index: Box::new(index),
                    },
                    span,
                );
                continue;
            }
            if matches!(token.text.as_str(), "." | "->" | "::")
                && token.kind == TokenKind::Punct
                && self
                    .peek_at(1)
                    .is_some_and(|next| next.kind == TokenKind::Ident)
            {
                let operator = token.text.clone();
                self.bump();
                let field_token = self.bump().expect("peeked identifier");
                let field = field_token.text.clone();
                let span = expr.span.join(&field_token.span(self.file));
                expr = Expr::new(
                    ExprKind::Member {
                        base: Box::new(expr),
                        field,
                        operator,
                    },
                    span,
                );
                continue;
            }
            if token.is_punct("!") && self.language == Language::Rust {
                // Macro invocation: keep the macro name as a call with no
                // resolved callee semantics.
                self.bump();
                if self.peek().is_some_and(|next| next.is_punct("(")) {
                    let open_span = self.current_span();
                    let args = self.parse_call_args();
                    let callee = callee_name(&expr).unwrap_or_else(|| "<macro>".to_string());
                    let span = expr.span.join(&open_span).join(&self.previous_span());
                    expr = Expr::new(
                        ExprKind::Call {
                            callee,
                            args,
                            receiver: None,
                        },
                        span,
                    );
                    continue;
                }
                break;
            }
            break;
        }
        expr
    }

    fn previous_span(&self) -> Span {
        self.tokens
            .get(self.pos.saturating_sub(1))
            .map(|token| token.span(self.file))
            .unwrap_or_else(|| self.current_span())
    }

    fn parse_primary(&mut self) -> Expr {
        let Some(token) = self.peek() else {
            return Expr::unknown(self.current_span());
        };
        let span = token.span(self.file);
        match token.kind {
            TokenKind::String => {
                let mut text = String::new();
                let mut interpolated = false;
                let mut end_span = span.clone();
                while let Some(next) = self.peek() {
                    if next.kind != TokenKind::String {
                        break;
                    }
                    interpolated |= is_interpolated_string(&next.text);
                    text.push_str(&unquote_string(&next.text));
                    end_span = next.span(self.file);
                    self.bump();
                }
                if interpolated {
                    Expr::new(ExprKind::InterpolatedString(text), span.join(&end_span))
                } else {
                    Expr::new(ExprKind::StringLiteral(text), span.join(&end_span))
                }
            }
            TokenKind::Char => {
                let token = self.bump().expect("peeked");
                Expr::new(ExprKind::CharLiteral(unquote_string(&token.text)), span)
            }
            TokenKind::Number => {
                let token = self.bump().expect("peeked");
                let text = token.text.clone();
                if let Some(value) = parse_integer(&text) {
                    Expr::new(ExprKind::Number(value), span)
                } else {
                    Expr::new(ExprKind::Float(text), span)
                }
            }
            TokenKind::Ident => {
                let text = token.text.as_str();
                if matches!(text, "true" | "True" | "TRUE") {
                    self.bump();
                    return Expr::new(ExprKind::Bool(true), span);
                }
                if matches!(text, "false" | "False" | "FALSE") {
                    self.bump();
                    return Expr::new(ExprKind::Bool(false), span);
                }
                if matches!(text, "null" | "None" | "NULL" | "nullptr") {
                    self.bump();
                    return Expr::new(ExprKind::Number(0), span);
                }
                let name = self.bump().expect("peeked").text.clone();
                Expr::new(ExprKind::Ident(name), span)
            }
            TokenKind::Punct if token.is_punct("(") => {
                let open = self.bump().expect("peeked");
                if self.peek().is_some_and(|next| next.is_punct(")")) {
                    let close = self.bump().expect("peeked");
                    return Expr::unknown(open.span(self.file).join(&close.span(self.file)));
                }
                let expr = self.parse_expression(0);
                if self.peek().is_some_and(|next| next.is_punct(")")) {
                    self.bump();
                }
                expr
            }
            TokenKind::Punct if token.is_punct("[") => {
                // List literal or array subscript expression not parsed as a
                // primary; skip one balanced group and report unknown.
                self.skip_balanced("[", "]");
                Expr::unknown(self.previous_span())
            }
            TokenKind::Punct if token.is_punct("{") => {
                self.skip_balanced("{", "}");
                Expr::unknown(self.previous_span())
            }
            _ => {
                self.bump();
                Expr::unknown(span)
            }
        }
    }

    fn parse_call_args(&mut self) -> Vec<Expr> {
        let mut args = Vec::new();
        if !self.peek().is_some_and(|token| token.is_punct("(")) {
            return args;
        }
        self.bump();
        let mut guard = 0usize;
        while let Some(token) = self.peek() {
            guard += 1;
            if guard > 4096 {
                break;
            }
            if token.is_punct(")") {
                self.bump();
                break;
            }
            if token.is_punct(",") {
                self.bump();
                continue;
            }
            let before = self.pos;
            let arg = self.parse_expression(0);
            args.push(arg);
            if self.pos == before {
                self.bump();
            }
            if self.peek().is_some_and(|token| token.is_punct(",")) {
                self.bump();
            } else if self.peek().is_some_and(|token| token.is_punct(")")) {
                self.bump();
                break;
            } else if self.pos >= self.tokens.len() {
                break;
            }
        }
        args
    }

    fn skip_balanced(&mut self, open: &str, close: &str) {
        let mut depth = 0usize;
        while let Some(token) = self.peek() {
            self.bump();
            if token.is_punct(open) {
                depth += 1;
            } else if token.is_punct(close) {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
            }
            if depth > 1024 {
                break;
            }
        }
    }
}

fn looks_like_type(tokens: &[Token]) -> bool {
    const TYPE_WORDS: &[&str] = &[
        "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "bool",
        "const", "volatile", "struct", "union", "enum", "size_t", "ssize_t", "wchar_t", "FILE",
        "u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "usize", "isize", "uint8_t",
        "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t", "int64_t",
    ];
    if tokens.is_empty() {
        return false;
    }
    let first = tokens[0].text.as_str();
    if matches!(first, "*" | "&") || tokens.len() > 8 {
        return false;
    }
    if TYPE_WORDS.contains(&first) {
        return true;
    }
    // `Type *name` or `Type name`-like slices with only type punctuation.
    tokens.iter().all(|token| {
        token.kind == TokenKind::Ident
            || token.is_punct("*")
            || token.is_punct("::")
            || token.is_punct("<")
            || token.is_punct(">")
            || token.is_punct(",")
    }) && tokens.iter().any(|token| token.kind == TokenKind::Ident)
        && tokens
            .iter()
            .filter(|token| token.kind == TokenKind::Ident)
            .count()
            <= 2
        && !tokens.iter().any(|token| {
            matches!(
                token.text.as_str(),
                "return" | "if" | "while" | "for" | "switch"
            )
        })
}

fn callee_name(expr: &Expr) -> Option<String> {
    match &expr.kind {
        ExprKind::Ident(name) => Some(name.clone()),
        ExprKind::Member {
            base,
            field,
            operator,
            ..
        } => {
            let base = callee_name(base)?;
            Some(format!("{base}{operator}{field}"))
        }
        ExprKind::Index { base, .. } => callee_name(base),
        _ => None,
    }
}

/// Parse a token slice as one expression.
pub fn parse_expression(tokens: &[Token], file: &str, language: Language) -> Expr {
    ExprParser::new(tokens, file, language).parse_all()
}
