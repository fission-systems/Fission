//! C and C++ frontend: a tolerant tokenizer-driven parser.
//!
//! It is not a compiler frontend. It finds function definitions, declarations,
//! assignments, calls and the usual control-flow statements, and turns
//! anything it cannot read into an explicit unknown rather than guessing.

use super::expr::parse_expression;
use super::lexer::{Token, TokenKind, parse_integer, tokenize};
use crate::analysis::sast::ir::{Expr, ExprKind, Function, Language, Param, Span, Stmt, Unit};

const TYPE_WORDS: &[&str] = &[
    "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "bool",
    "_Bool", "const", "volatile", "static", "extern", "inline", "register", "auto", "struct",
    "union", "enum", "class", "typename", "size_t", "ssize_t", "wchar_t", "FILE", "int8_t",
    "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "usize",
    "isize", "u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64",
];

const CONTROL_WORDS: &[&str] = &[
    "if", "else", "for", "while", "do", "switch", "case", "default", "return", "break", "continue",
    "goto", "sizeof", "typeof",
];

pub fn parse(source: &str, file: &str, language: Language) -> Unit {
    let tokens = tokenize(source, language);
    let mut parser = Parser {
        tokens: &tokens,
        file,
        language,
        warnings: Vec::new(),
    };
    let mut functions = Vec::new();
    parser.parse_scope(0, tokens.len(), &mut functions, 0);
    functions.sort_by(|a, b| {
        (a.span.start_line, a.span.start_column, &a.name).cmp(&(
            b.span.start_line,
            b.span.start_column,
            &b.name,
        ))
    });
    Unit {
        path: file.to_string(),
        language,
        functions,
        parse_warnings: parser.warnings,
    }
}

struct Parser<'a> {
    tokens: &'a [Token],
    file: &'a str,
    language: Language,
    warnings: Vec<String>,
}

impl<'a> Parser<'a> {
    fn span_tokens(&self, tokens: &[Token]) -> Span {
        match (tokens.first(), tokens.last()) {
            (Some(first), Some(last)) => first.span(self.file).join(&last.span(self.file)),
            _ => Span::point(self.file, 1, 1),
        }
    }

    /// Find function definitions inside `tokens[start..end]`. Non-function
    /// brace blocks (`extern "C" { ... }`, namespace, class bodies) are
    /// descended into so their functions are still found.
    fn parse_scope(
        &mut self,
        start: usize,
        end: usize,
        functions: &mut Vec<Function>,
        depth: usize,
    ) {
        if depth > 16 {
            return;
        }
        let mut index = start;
        let mut header_start = start;
        let mut paren = 0i32;
        let mut bracket = 0i32;
        while index < end {
            let token = &self.tokens[index];
            if token.is_punct("(") {
                paren += 1;
            } else if token.is_punct(")") {
                paren = (paren - 1).max(0);
            } else if token.is_punct("[") {
                bracket += 1;
            } else if token.is_punct("]") {
                bracket = (bracket - 1).max(0);
            }
            if paren == 0 && bracket == 0 {
                if token.is_punct(";") {
                    index += 1;
                    header_start = index;
                    continue;
                }
                if token.is_punct("{") {
                    let header = &self.tokens[header_start..index];
                    if let Some((open, close, header_info)) =
                        self.function_header(header, index, end)
                    {
                        if let Some(function) = self.parse_function(&header_info, open, close) {
                            // Skip to the end of the body, which parse_function
                            // already found; continue after it.
                            let after = self.matching_brace(open, end).map_or(end, |i| i + 1);
                            functions.push(function);
                            index = after;
                            header_start = index;
                            paren = 0;
                            bracket = 0;
                            continue;
                        }
                    }
                    // Not a function: descend if it is a namespace/extern or
                    // type body, otherwise skip the balanced block.
                    let close = self.matching_brace(index, end).unwrap_or(end);
                    let header_text: Vec<&str> =
                        header.iter().take(4).map(|t| t.text.as_str()).collect();
                    let descend = header_text.iter().any(|word| {
                        matches!(
                            *word,
                            "namespace" | "extern" | "class" | "struct" | "union" | "enum"
                        )
                    });
                    if descend {
                        self.parse_scope(index + 1, close, functions, depth + 1);
                    } else {
                        // Could be an initializer or ignore block; nothing to
                        // gain from descending into arbitrary top-level C.
                    }
                    index = close.saturating_add(1).min(end);
                    header_start = index;
                    paren = 0;
                    bracket = 0;
                    continue;
                }
            }
            index += 1;
        }
    }

    fn matching_brace(&self, open: usize, end: usize) -> Option<usize> {
        let mut depth = 0i32;
        let mut index = open;
        while index < end {
            let token = &self.tokens[index];
            if token.is_punct("{") {
                depth += 1;
            } else if token.is_punct("}") {
                depth -= 1;
                if depth == 0 {
                    return Some(index);
                }
            }
            index += 1;
        }
        None
    }

    /// A header is a function header when it has a top-level `(...)` whose
    /// opening paren follows an identifier and the header is not a typedef,
    /// variable initializer or control statement.
    fn function_header(
        &self,
        header: &[Token],
        open: usize,
        end: usize,
    ) -> Option<(usize, usize, HeaderInfo)> {
        if header.is_empty() {
            return None;
        }
        if header
            .first()
            .is_some_and(|token| token.is_ident("typedef"))
            || header.first().is_some_and(|token| {
                token.kind == TokenKind::Ident && CONTROL_WORDS.contains(&token.text.as_str())
            })
        {
            return None;
        }
        // Find the last top-level paren pair in the header.
        let mut paren_depth = 0i32;
        let mut last_pair = None;
        let mut open_index = None;
        for (offset, token) in header.iter().enumerate() {
            if token.is_punct("(") {
                if paren_depth == 0 {
                    open_index = Some(offset);
                }
                paren_depth += 1;
            } else if token.is_punct(")") {
                paren_depth -= 1;
                if paren_depth == 0
                    && let Some(open_offset) = open_index.take()
                {
                    last_pair = Some((open_offset, offset));
                }
            } else if paren_depth == 0 && token.is_punct("=") {
                return None;
            }
        }
        let (open_offset, close_offset) = last_pair?;
        if open_offset == 0 {
            return None;
        }
        let name_token = &header[open_offset - 1];
        if name_token.kind != TokenKind::Ident && !name_token.is_punct("~") {
            return None;
        }
        // Reject declarations like `int x = f(1)` (top-level '=' already
        // rejected) and function pointers (`int (*fp)(int)`), whose token
        // before '(' is ')' or '*', not an identifier.
        let name = self.function_name(&header[..open_offset]);
        if name.is_empty() {
            return None;
        }
        let params_tokens = &header[open_offset + 1..close_offset];
        let params = self.parse_params(params_tokens);
        let return_type = self.return_type_text(&header[..open_offset], &name);
        let span = self.span_tokens(header);
        let close = self.matching_brace(open, end)?;
        Some((
            open,
            close,
            HeaderInfo {
                name,
                params,
                return_type,
                span,
            },
        ))
    }

    fn function_name(&self, before_paren: &[Token]) -> String {
        if before_paren.is_empty() {
            return String::new();
        }
        let last = &before_paren[before_paren.len() - 1];
        if last.is_punct("~") {
            return String::new();
        }
        // Qualified name `A::B::name` or operator names.
        let mut start = before_paren.len() - 1;
        while start >= 2
            && before_paren[start - 1].is_punct("::")
            && before_paren[start - 2].kind == TokenKind::Ident
        {
            start -= 2;
        }
        let name_tokens = &before_paren[start..];
        name_tokens
            .iter()
            .filter(|token| token.kind == TokenKind::Ident || token.is_punct("::"))
            .map(|token| token.text.as_str())
            .collect::<String>()
    }

    fn return_type_text(&self, before_paren: &[Token], name: &str) -> Option<String> {
        // Drop the name tokens from the end of the header.
        let simple_name = name.rsplit("::").next().unwrap_or(name);
        let name_len = before_paren
            .iter()
            .rev()
            .take_while(|token| !token.is_ident(simple_name))
            .count();
        let type_end = before_paren.len().saturating_sub(name_len + 1);
        let text = before_paren[..type_end]
            .iter()
            .map(|token| token.text.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let text = text.trim().to_string();
        if text.is_empty() { None } else { Some(text) }
    }

    fn parse_params(&self, tokens: &[Token]) -> Vec<Param> {
        if tokens.is_empty() || (tokens.len() == 1 && tokens[0].is_ident("void")) {
            return Vec::new();
        }
        let parts = split_top_level(tokens, ",");
        let mut params = Vec::new();
        for part in parts {
            let mut part = part;
            while let Some(index) = find_top_level(&part, |token| token.is_punct("=")) {
                part = &part[..index];
            }
            if part.is_empty() {
                continue;
            }
            // Variadic `...` is not a named parameter.
            if part.iter().all(|token| token.is_punct(".")) {
                continue;
            }
            let name_index = part
                .iter()
                .rposition(|token| {
                    token.kind == TokenKind::Ident && !TYPE_WORDS.contains(&token.text.as_str())
                })
                .or_else(|| {
                    part.iter()
                        .rposition(|token| token.kind == TokenKind::Ident)
                });
            let Some(name_index) = name_index else {
                continue;
            };
            let name = part[name_index].text.clone();
            let type_text = part[..name_index]
                .iter()
                .map(|token| token.text.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            let span = self.span_tokens(part);
            params.push(Param {
                name,
                type_name: (!type_text.trim().is_empty()).then_some(type_text),
                span,
            });
        }
        params
    }

    fn parse_function(&mut self, info: &HeaderInfo, open: usize, close: usize) -> Option<Function> {
        let mut body_parser = StatementParser {
            tokens: self.tokens,
            pos: open,
            end: close + 1,
            file: self.file,
            language: self.language,
            warnings: &mut self.warnings,
        };
        let body = body_parser.parse_block();
        Some(Function {
            name: info.name.clone(),
            params: info.params.clone(),
            return_type: info.return_type.clone(),
            span: info.span.clone(),
            body,
        })
    }
}

struct HeaderInfo {
    name: String,
    params: Vec<Param>,
    return_type: Option<String>,
    span: Span,
}

/// Parse a brace-delimited body for another brace-language frontend.
pub(crate) fn parse_body_tokens(
    tokens: &[Token],
    open: usize,
    close: usize,
    file: &str,
    language: Language,
    warnings: &mut Vec<String>,
) -> Vec<Stmt> {
    let mut parser = StatementParser {
        tokens,
        pos: open,
        end: close + 1,
        file,
        language,
        warnings,
    };
    parser.parse_block()
}

pub(crate) fn matching_brace(tokens: &[Token], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (index, token) in tokens.iter().enumerate().skip(open) {
        if token.is_punct("{") {
            depth += 1;
        } else if token.is_punct("}") {
            depth -= 1;
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

struct StatementParser<'a> {
    tokens: &'a [Token],
    pos: usize,
    end: usize,
    file: &'a str,
    language: Language,
    warnings: &'a mut Vec<String>,
}

impl<'a> StatementParser<'a> {
    fn peek(&self) -> Option<&'a Token> {
        if self.pos < self.end {
            self.tokens.get(self.pos)
        } else {
            None
        }
    }

    fn bump(&mut self) -> Option<&'a Token> {
        let token = self.peek();
        if token.is_some() {
            self.pos += 1;
        }
        token
    }

    fn span_tokens(&self, tokens: &[Token]) -> Span {
        match (tokens.first(), tokens.last()) {
            (Some(first), Some(last)) => first.span(self.file).join(&last.span(self.file)),
            _ => Span::point(self.file, 1, 1),
        }
    }

    fn last_span(&self) -> Span {
        self.tokens
            .get(self.pos.saturating_sub(1))
            .map(|token| token.span(self.file))
            .unwrap_or_else(|| Span::point(self.file, 1, 1))
    }

    fn parse_block(&mut self) -> Vec<Stmt> {
        let mut statements = Vec::new();
        if self.peek().is_some_and(|token| token.is_punct("{")) {
            self.bump();
        }
        while let Some(token) = self.peek() {
            if token.is_punct("}") {
                self.bump();
                break;
            }
            let before = self.pos;
            statements.push(self.parse_statement());
            if self.pos == before {
                self.bump();
            }
        }
        statements
    }

    fn parse_statement(&mut self) -> Stmt {
        let Some(token) = self.peek() else {
            return Stmt::Empty(Span::point(self.file, 1, 1));
        };
        if token.is_punct(";") {
            let span = token.span(self.file);
            self.bump();
            return Stmt::Empty(span);
        }
        if token.is_punct("{") {
            return Stmt::Block(self.parse_block());
        }
        if token.kind == TokenKind::Ident {
            match token.text.as_str() {
                "if" => return self.parse_if(),
                "while" => return self.parse_while(),
                "for" => return self.parse_for(),
                "switch" => return self.parse_switch(),
                "do" => return self.parse_do(),
                "return" => return self.parse_return(),
                "break" => {
                    let start = token.span(self.file);
                    self.bump();
                    self.consume_to_semicolon();
                    return Stmt::Break(start);
                }
                "continue" => {
                    let start = token.span(self.file);
                    self.bump();
                    self.consume_to_semicolon();
                    return Stmt::Continue(start);
                }
                "case" => {
                    self.skip_until_colon();
                    return Stmt::Empty(Span::point(self.file, 1, 1));
                }
                "default" => {
                    self.skip_until_colon();
                    return Stmt::Empty(Span::point(self.file, 1, 1));
                }
                "goto" => {
                    let start = token.span(self.file);
                    self.consume_to_semicolon();
                    return Stmt::Empty(start);
                }
                _ => {}
            }
        }
        // Label `name:` at statement start.
        if token.kind == TokenKind::Ident
            && self
                .tokens
                .get(self.pos + 1)
                .is_some_and(|next| next.is_punct(":"))
        {
            self.pos += 2;
            return self.parse_statement();
        }
        let slice = self.collect_statement_tokens();
        if slice.is_empty() {
            let span = token.span(self.file);
            self.bump();
            return Stmt::Empty(span);
        }
        self.parse_simple_statement(slice)
    }

    fn parse_if(&mut self) -> Stmt {
        let start = self.bump().expect("if token").span(self.file);
        let cond = self.parse_paren_expression();
        let then_branch = self.parse_statement();
        let mut end = self.last_span();
        let else_branch = if self.peek().is_some_and(|token| token.is_ident("else")) {
            self.bump();
            let branch = self.parse_statement();
            end = self.last_span();
            Some(Box::new(branch))
        } else {
            None
        };
        Stmt::If {
            cond,
            then_branch: Box::new(then_branch),
            else_branch,
            span: start.join(&end),
        }
    }

    fn parse_while(&mut self) -> Stmt {
        let start = self.bump().expect("while token").span(self.file);
        let cond = self.parse_paren_expression();
        let body = self.parse_statement();
        let end = self.last_span();
        Stmt::While {
            cond,
            body: Box::new(body),
            span: start.join(&end),
        }
    }

    fn parse_do(&mut self) -> Stmt {
        let start = self.bump().expect("do token").span(self.file);
        let body = self.parse_statement();
        if self.peek().is_some_and(|token| token.is_ident("while")) {
            self.bump();
        }
        let cond = self.parse_paren_expression();
        self.consume_to_semicolon();
        Stmt::While {
            cond,
            body: Box::new(body),
            span: start,
        }
    }

    fn parse_for(&mut self) -> Stmt {
        let start = self.bump().expect("for token").span(self.file);
        let inside = self.collect_paren_tokens();
        let parts = split_top_level_ops(&inside, ";");
        let mut make_stmt = |tokens: &[Token]| -> Option<Box<Stmt>> {
            if tokens.is_empty() {
                return None;
            }
            let mut parser = StatementParser {
                tokens,
                pos: 0,
                end: tokens.len(),
                file: self.file,
                language: self.language,
                warnings: self.warnings,
            };
            Some(Box::new(parser.parse_statement()))
        };
        let init = parts.first().and_then(|tokens| make_stmt(tokens));
        let cond = parts.get(1).and_then(|tokens| {
            (!tokens.is_empty()).then(|| parse_expression(tokens, self.file, self.language))
        });
        let update = parts.get(2).and_then(|tokens| make_stmt(tokens));
        let body = self.parse_statement();
        let end = self.last_span();
        Stmt::For {
            init,
            cond,
            update,
            body: Box::new(body),
            span: start.join(&end),
        }
    }

    fn parse_switch(&mut self) -> Stmt {
        let start = self.bump().expect("switch token").span(self.file);
        let expr = self.parse_paren_expression();
        let body = self.parse_statement();
        let end = self.last_span();
        Stmt::Switch {
            expr,
            body: Box::new(body),
            span: start.join(&end),
        }
    }

    fn parse_return(&mut self) -> Stmt {
        let start = self.bump().expect("return token").span(self.file);
        let slice = self.collect_statement_tokens();
        let value = (!slice.is_empty()).then(|| parse_expression(slice, self.file, self.language));
        let end = slice
            .last()
            .map(|token| token.span(self.file))
            .unwrap_or_else(|| start.clone());
        Stmt::Return {
            value,
            span: start.join(&end),
        }
    }

    fn parse_paren_expression(&mut self) -> Expr {
        let inside = self.collect_paren_tokens();
        if inside.is_empty() {
            Expr::unknown(Span::point(self.file, 1, 1))
        } else {
            parse_expression(inside, self.file, self.language)
        }
    }

    fn collect_paren_tokens(&mut self) -> &'a [Token] {
        if !self.peek().is_some_and(|token| token.is_punct("(")) {
            return &[];
        }
        self.bump();
        let start = self.pos;
        let mut depth = 1i32;
        while let Some(token) = self.peek() {
            if token.is_punct("(") {
                depth += 1;
            } else if token.is_punct(")") {
                depth -= 1;
                if depth == 0 {
                    let slice = &self.tokens[start..self.pos];
                    self.bump();
                    return slice;
                }
            }
            self.pos += 1;
        }
        &self.tokens[start..self.pos.min(self.end)]
    }

    fn consume_to_semicolon(&mut self) {
        let mut depth = 0i32;
        while let Some(token) = self.peek() {
            if token.is_punct("(") || token.is_punct("[") || token.is_punct("{") {
                depth += 1;
            } else if token.is_punct(")") || token.is_punct("]") || token.is_punct("}") {
                if depth == 0 {
                    break;
                }
                depth -= 1;
            } else if token.is_punct(";") && depth == 0 {
                self.bump();
                break;
            }
            self.pos += 1;
        }
    }

    fn skip_until_colon(&mut self) {
        let mut depth = 0i32;
        while let Some(token) = self.peek() {
            if token.is_punct("(") || token.is_punct("[") {
                depth += 1;
            } else if token.is_punct(")") || token.is_punct("]") {
                depth = (depth - 1).max(0);
            } else if token.is_punct(":") && depth == 0 {
                self.bump();
                break;
            } else if token.is_punct(";") && depth == 0 {
                self.bump();
                break;
            }
            self.pos += 1;
        }
    }

    /// Collect one statement's tokens up to a top-level `;`, consuming the
    /// semicolon. Braces stay inside the slice so initializer lists survive.
    fn collect_statement_tokens(&mut self) -> &'a [Token] {
        let start = self.pos;
        let mut paren = 0i32;
        let mut bracket = 0i32;
        let mut brace = 0i32;
        while let Some(token) = self.peek() {
            if token.is_punct("(") {
                paren += 1;
            } else if token.is_punct(")") {
                if paren == 0 && brace == 0 {
                    break;
                }
                paren -= 1;
            } else if token.is_punct("[") {
                bracket += 1;
            } else if token.is_punct("]") {
                bracket = (bracket - 1).max(0);
            } else if token.is_punct("{") {
                brace += 1;
            } else if token.is_punct("}") {
                if brace == 0 && paren == 0 && bracket == 0 {
                    break;
                }
                brace = (brace - 1).max(0);
            } else if token.is_punct(";") && paren == 0 && bracket == 0 && brace == 0 {
                let slice = &self.tokens[start..self.pos];
                self.bump();
                return slice;
            }
            self.pos += 1;
        }
        &self.tokens[start..self.pos.min(self.end)]
    }

    fn parse_simple_statement(&mut self, slice: &[Token]) -> Stmt {
        if slice.is_empty() {
            return Stmt::Unparsed(Span::point(self.file, 1, 1));
        }
        let span = self.span_tokens(slice);
        if is_declaration(slice) {
            return match self.parse_declaration(slice, span.clone()) {
                Some(stmt) => stmt,
                None => Stmt::Unparsed(span),
            };
        }
        if let Some(assign_index) = find_assignment_op(slice) {
            let op = slice[assign_index].text.clone();
            let target = parse_expression(&slice[..assign_index], self.file, self.language);
            let value = parse_expression(&slice[assign_index + 1..], self.file, self.language);
            return Stmt::Assign {
                target,
                value,
                op,
                span,
            };
        }
        let expr = parse_expression(slice, self.file, self.language);
        Stmt::Expr { expr, span }
    }

    fn parse_declaration(&mut self, slice: &[Token], span: Span) -> Option<Stmt> {
        let parts = split_top_level(slice, ",");
        let mut declarations = Vec::new();
        for part in parts {
            let part = trim_tokens(part);
            if part.is_empty() {
                continue;
            }
            let (lhs, init) = match find_top_level(part, |token| token.is_punct("=")) {
                Some(index) => (
                    trim_tokens(&part[..index]),
                    Some(parse_expression(
                        &part[index + 1..],
                        self.file,
                        self.language,
                    )),
                ),
                None => (part, None),
            };
            if lhs.is_empty() {
                continue;
            }
            let (name_index, name) = match declarator_name(lhs) {
                Some(found) => found,
                None => continue,
            };
            let array = array_shape(lhs, name_index);
            let type_text = lhs[..name_index]
                .iter()
                .map(|token| token.text.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            let type_name = (!type_text.trim().is_empty()).then_some(type_text);
            declarations.push(Stmt::Decl {
                name,
                type_name,
                array,
                init,
                span: self.span_tokens(lhs),
            });
        }
        if declarations.is_empty() {
            return None;
        }
        if declarations.len() == 1 {
            Some(declarations.remove(0))
        } else {
            let _ = span;
            Some(Stmt::Block(declarations))
        }
    }
}

/// Signed/unsigned primitive names accepted as declaration starts.
fn is_declaration(slice: &[Token]) -> bool {
    let Some(first) = slice.first() else {
        return false;
    };
    if first.kind != TokenKind::Ident {
        // Pointer declaration without type is not valid C; expressions
        // starting with '(' or '*' are not declarations.
        return false;
    }
    if CONTROL_WORDS.contains(&first.text.as_str()) {
        return false;
    }
    if TYPE_WORDS.contains(&first.text.as_str()) {
        return true;
    }
    // `SomeType x`, `std::string x`, `SomeType *x`.
    let second = slice.get(1);
    let third = slice.get(2);
    match second {
        Some(second) if second.kind == TokenKind::Ident => !second.is_ident("operator"),
        Some(second) if second.is_punct("*") || second.is_punct("&") => {
            third.is_some_and(|third| third.kind == TokenKind::Ident)
        }
        Some(second) if second.is_punct("::") => true,
        _ => false,
    }
}

fn declarator_name(tokens: &[Token]) -> Option<(usize, String)> {
    // Stop before any array suffix; the name is the last identifier before
    // `[` or the end (and not a type keyword).
    let limit = tokens
        .iter()
        .position(|token| token.is_punct("["))
        .unwrap_or(tokens.len());
    let mut index = tokens[..limit].len();
    while index > 0 {
        index -= 1;
        let token = &tokens[index];
        if token.kind == TokenKind::Ident && !TYPE_WORDS.contains(&token.text.as_str()) {
            return Some((index, token.text.clone()));
        }
    }
    // A type keyword can be a declarator name only in malformed input; keep
    // the last identifier so declarations still parse.
    tokens[..limit]
        .iter()
        .rposition(|token| token.kind == TokenKind::Ident)
        .map(|index| (index, tokens[index].text.clone()))
}

fn array_shape(tokens: &[Token], name_index: usize) -> Option<Option<u64>> {
    let mut index = name_index + 1;
    let mut found = false;
    let mut total: Option<u64> = Some(1);
    while index < tokens.len() {
        if !tokens[index].is_punct("[") {
            break;
        }
        found = true;
        let close = tokens[index + 1..]
            .iter()
            .position(|token| token.is_punct("]"))
            .map(|offset| index + 1 + offset);
        let Some(close) = close else {
            return Some(None);
        };
        let inside = &tokens[index + 1..close];
        let dim = if inside.len() == 1 && inside[0].kind == TokenKind::Number {
            parse_integer(&inside[0].text).and_then(|value| u64::try_from(value).ok())
        } else {
            None
        };
        total = match (total, dim) {
            (Some(acc), Some(dim)) => acc.checked_mul(dim),
            _ => None,
        };
        index = close + 1;
    }
    found.then_some(total)
}

fn find_assignment_op(tokens: &[Token]) -> Option<usize> {
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut brace = 0i32;
    for (index, token) in tokens.iter().enumerate() {
        if token.is_punct("(") {
            paren += 1;
        } else if token.is_punct(")") {
            paren -= 1;
        } else if token.is_punct("[") {
            bracket += 1;
        } else if token.is_punct("]") {
            bracket -= 1;
        } else if token.is_punct("{") {
            brace += 1;
        } else if token.is_punct("}") {
            brace -= 1;
        } else if paren == 0
            && bracket == 0
            && brace == 0
            && token.kind == TokenKind::Punct
            && matches!(
                token.text.as_str(),
                "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>="
            )
        {
            return Some(index);
        }
    }
    None
}

fn find_top_level(tokens: &[Token], predicate: impl Fn(&Token) -> bool) -> Option<usize> {
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut brace = 0i32;
    for (index, token) in tokens.iter().enumerate() {
        if token.is_punct("(") {
            paren += 1;
        } else if token.is_punct(")") {
            paren -= 1;
        } else if token.is_punct("[") {
            bracket += 1;
        } else if token.is_punct("]") {
            bracket -= 1;
        } else if token.is_punct("{") {
            brace += 1;
        } else if token.is_punct("}") {
            brace -= 1;
        } else if paren == 0 && bracket == 0 && brace == 0 && predicate(token) {
            return Some(index);
        }
    }
    None
}

fn split_top_level<'a>(tokens: &'a [Token], delim: &str) -> Vec<&'a [Token]> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut brace = 0i32;
    for (index, token) in tokens.iter().enumerate() {
        if token.is_punct("(") {
            paren += 1;
        } else if token.is_punct(")") {
            paren -= 1;
        } else if token.is_punct("[") {
            bracket += 1;
        } else if token.is_punct("]") {
            bracket -= 1;
        } else if token.is_punct("{") {
            brace += 1;
        } else if token.is_punct("}") {
            brace -= 1;
        } else if paren == 0 && bracket == 0 && brace == 0 && token.is_punct(delim) {
            parts.push(&tokens[start..index]);
            start = index + 1;
        }
    }
    parts.push(&tokens[start..]);
    parts
}

fn split_top_level_ops<'a>(tokens: &'a [Token], delim: &str) -> Vec<&'a [Token]> {
    split_top_level(tokens, delim)
}

fn trim_tokens(tokens: &[Token]) -> &[Token] {
    let start = tokens
        .iter()
        .position(|t| !t.is_punct(";"))
        .unwrap_or(tokens.len());
    let mut end = tokens.len();
    while end > start && tokens[end - 1].is_punct(";") {
        end -= 1;
    }
    &tokens[start..end]
}
