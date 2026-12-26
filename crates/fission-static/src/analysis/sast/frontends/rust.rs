//! Rust frontend: function definitions and bodies over the shared lexer and
//! brace-language statement parser. Rust-specific ownership syntax is
//! ignored where it does not change data flow.

use super::c_like::{matching_brace, parse_body_tokens};
use super::lexer::{Token, TokenKind, tokenize};
use crate::analysis::sast::ir::{Function, Language, Param, Span, Unit};

pub fn parse(source: &str, file: &str) -> Unit {
    let tokens = tokenize(source, Language::Rust);
    let mut functions = Vec::new();
    let mut warnings = Vec::new();
    let mut index = 0usize;
    while index < tokens.len() {
        if !(tokens[index].kind == TokenKind::Ident && tokens[index].text == "fn") {
            index += 1;
            continue;
        }
        let Some(name_token) = tokens.get(index + 1) else {
            break;
        };
        if name_token.kind != TokenKind::Ident {
            index += 1;
            continue;
        }
        let mut cursor = index + 2;
        if !tokens.get(cursor).is_some_and(|token| token.is_punct("(")) {
            index += 1;
            continue;
        }
        let params_open = cursor;
        let params_close = match matching_paren(&tokens, params_open) {
            Some(close) => close,
            None => break,
        };
        cursor = params_close + 1;
        // Skip return type / where clause until the body or a semicolon.
        while cursor < tokens.len()
            && !tokens[cursor].is_punct("{")
            && !tokens[cursor].is_punct(";")
        {
            cursor += 1;
        }
        if cursor >= tokens.len() || !tokens[cursor].is_punct("{") {
            index = cursor.saturating_add(1);
            continue;
        }
        let open = cursor;
        let Some(close) = matching_brace(&tokens, open) else {
            break;
        };
        let name = name_token.text.clone();
        let params = parse_params(&tokens[params_open + 1..params_close], file);
        let return_type = None;
        let span = tokens[index].span(file).join(&tokens[close].span(file));
        let body = parse_body_tokens(&tokens, open, close, file, Language::Rust, &mut warnings);
        functions.push(Function {
            name,
            params,
            return_type,
            span,
            body,
        });
        index = close + 1;
    }
    Unit {
        path: file.to_string(),
        language: Language::Rust,
        functions,
        parse_warnings: warnings,
    }
}

fn matching_paren(tokens: &[Token], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (index, token) in tokens.iter().enumerate().skip(open) {
        if token.is_punct("(") {
            depth += 1;
        } else if token.is_punct(")") {
            depth -= 1;
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

fn parse_params(tokens: &[Token], file: &str) -> Vec<Param> {
    let mut params = Vec::new();
    let mut start = 0usize;
    let mut depth = 0i32;
    for index in 0..=tokens.len() {
        let at_end = index == tokens.len();
        if !at_end {
            let token = &tokens[index];
            if token.is_punct("(") || token.is_punct("[") || token.is_punct("<") {
                depth += 1;
            } else if token.is_punct(")") || token.is_punct("]") || token.is_punct(">") {
                depth -= 1;
            }
        }
        if at_end || (depth == 0 && tokens[index].is_punct(",")) {
            let part = &tokens[start..index];
            start = index + 1;
            if part.is_empty() {
                continue;
            }
            // Name is the identifier before `:`.
            let name_index = part
                .iter()
                .position(|token| token.is_punct(":"))
                .and_then(|colon| {
                    part[..colon]
                        .iter()
                        .rposition(|token| token.kind == TokenKind::Ident)
                })
                .or_else(|| part.iter().position(|token| token.kind == TokenKind::Ident));
            if let Some(name_index) = name_index {
                let name = part[name_index].text.clone();
                if name == "self" || name == "mut" {
                    continue;
                }
                let span = part[name_index].span(file);
                params.push(Param {
                    name,
                    type_name: None,
                    span,
                });
            }
        }
    }
    params
}
