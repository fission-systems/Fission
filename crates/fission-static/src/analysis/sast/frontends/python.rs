//! Python frontend: indentation-aware statement parser over a shared
//! expression parser. It reads the common statement forms and turns the rest
//! into explicit unknown statements rather than failing the file.

use super::expr::{ExprParser, parse_expression};
use super::lexer::{Token, tokenize};
use crate::analysis::sast::ir::{Expr, ExprKind, Function, Language, Param, Span, Stmt, Unit};

pub fn parse(source: &str, file: &str) -> Unit {
    let lines = logical_lines(source);
    let mut functions = Vec::new();
    let mut warnings = Vec::new();
    let mut index = 0usize;
    while index < lines.len() {
        let line = &lines[index];
        let trimmed = line.text.trim_start();
        if let Some(rest) = trimmed.strip_prefix("def ") {
            let (name, params_text) = match rest.split_once('(') {
                Some((name, rest)) => {
                    let params_text = rest.split_once(')').map_or(rest, |(inside, _)| inside);
                    (name.trim().to_string(), params_text.to_string())
                }
                None => (rest.trim_end_matches(':').trim().to_string(), String::new()),
            };
            let indent = line.indent;
            let start_line = line.line;
            let params = parse_params(&params_text, file, start_line);
            index += 1;
            let body_lines_start = index;
            let body = parse_block(&lines, &mut index, indent + 1, file, &mut warnings);
            let end_line = lines
                .get(index.saturating_sub(1))
                .map_or(start_line, |line| line.end_line());
            let _ = body_lines_start;
            let span = Span {
                file: file.to_string(),
                start_line,
                start_column: (indent + 1) as u32,
                end_line,
                end_column: 1,
            };
            functions.push(Function {
                name,
                params,
                return_type: None,
                span,
                body,
            });
            continue;
        }
        // Skip a top-level block we do not model (class/if __name__ ...),
        // including its indented body.
        if trimmed.ends_with(':') {
            let indent = line.indent;
            index += 1;
            while index < lines.len() && lines[index].indent > indent {
                index += 1;
            }
            continue;
        }
        index += 1;
    }
    Unit {
        path: file.to_string(),
        language: Language::Python,
        functions,
        parse_warnings: warnings,
    }
}

#[derive(Debug, Clone)]
struct LogicalLine {
    indent: usize,
    line: u32,
    text: String,
}

impl LogicalLine {
    fn end_line(&self) -> u32 {
        self.line + self.text.matches('\n').count() as u32
    }

    fn trimmed(&self) -> &str {
        self.text.trim()
    }
}

fn logical_lines(source: &str) -> Vec<LogicalLine> {
    let mut lines = Vec::new();
    let mut buffer = String::new();
    let mut start_line = 1u32;
    let mut start_indent = 0usize;
    let mut paren_depth = 0i32;
    let mut triple: Option<char> = None;
    let mut in_string: Option<char> = None;
    let mut escaped = false;
    let mut comment = false;
    for (offset, physical) in source.split_inclusive('\n').enumerate() {
        let line_number = offset as u32 + 1;
        let physical_no_nl = physical.strip_suffix('\n').unwrap_or(physical);
        if buffer.is_empty() {
            let trimmed = physical_no_nl.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            start_line = line_number;
            start_indent = physical_no_nl
                .chars()
                .take_while(|ch| *ch == ' ' || *ch == '\t')
                .map(|ch| if ch == '\t' { 4 } else { 1 })
                .sum();
        } else {
            buffer.push('\n');
        }
        buffer.push_str(physical_no_nl);
        let chars: Vec<char> = physical_no_nl.chars().collect();
        let mut index = 0usize;
        while index < chars.len() {
            let ch = chars[index];
            if comment {
                break;
            }
            if escaped {
                escaped = false;
                index += 1;
                continue;
            }
            if let Some(quote) = in_string {
                if ch == '\\' {
                    escaped = true;
                } else if ch == quote {
                    in_string = None;
                }
                index += 1;
                continue;
            }
            if let Some(quote) = triple {
                if ch == quote
                    && chars.get(index + 1) == Some(&quote)
                    && chars.get(index + 2) == Some(&quote)
                {
                    triple = None;
                    index += 3;
                    continue;
                }
                index += 1;
                continue;
            }
            match ch {
                '#' => {
                    comment = true;
                    break;
                }
                '"' | '\'' => {
                    if chars.get(index + 1) == Some(&ch) && chars.get(index + 2) == Some(&ch) {
                        triple = Some(ch);
                        index += 3;
                        continue;
                    }
                    in_string = Some(ch);
                }
                '(' | '[' | '{' => paren_depth += 1,
                ')' | ']' | '}' => paren_depth -= 1,
                _ => {}
            }
            index += 1;
        }
        let line_continues = physical_no_nl.trim_end().ends_with('\\');
        let complete =
            triple.is_none() && in_string.is_none() && paren_depth <= 0 && !line_continues;
        if complete {
            // Join explicit backslash continuations without the backslash.
            let text = if buffer.contains("\\\n") {
                buffer.replace("\\\n", "\n")
            } else {
                buffer.clone()
            };
            lines.push(LogicalLine {
                indent: start_indent,
                line: start_line,
                text,
            });
            buffer.clear();
            paren_depth = 0;
            comment = false;
            escaped = false;
        } else {
            comment = false;
        }
    }
    if !buffer.trim().is_empty() {
        lines.push(LogicalLine {
            indent: start_indent,
            line: start_line,
            text: buffer,
        });
    }
    lines
}

fn parse_params(text: &str, file: &str, line: u32) -> Vec<Param> {
    let mut params = Vec::new();
    for part in split_commas(text) {
        let part = part.trim();
        if part.is_empty() || part == "*" || part == "/" || part == "**" {
            continue;
        }
        let no_default = part.split('=').next().unwrap_or(part).trim();
        let (name_part, type_part) = no_default
            .split_once(':')
            .map_or((no_default, None), |(name, ty)| (name, Some(ty.trim())));
        let name = name_part
            .trim()
            .trim_start_matches('*')
            .trim()
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }
        params.push(Param {
            name,
            type_name: type_part.map(str::to_string),
            span: Span::point(file, line, 1),
        });
    }
    params
}

fn split_commas(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut depth = 0i32;
    let mut quote = None;
    let mut escaped = false;
    for ch in text.chars() {
        if escaped {
            escaped = false;
            current.push(ch);
            continue;
        }
        if let Some(q) = quote {
            current.push(ch);
            if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                current.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                current.push(ch);
            }
            ')' | ']' | '}' => {
                depth -= 1;
                current.push(ch);
            }
            ',' if depth == 0 => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    parts.push(current);
    parts
}

fn line_tokens(line: &LogicalLine, file: &str) -> Vec<Token> {
    let mut tokens = tokenize(&line.text, Language::Python);
    let line_offset = line.line.saturating_sub(1);
    for token in &mut tokens {
        token.line += line_offset;
        token.end_line += line_offset;
    }
    let _ = file;
    tokens
}

fn parse_expr_line(line: &LogicalLine, file: &str) -> Expr {
    let tokens = line_tokens(line, file);
    parse_expression(&tokens, file, Language::Python)
}

fn parse_block(
    lines: &[LogicalLine],
    index: &mut usize,
    min_indent: usize,
    file: &str,
    warnings: &mut Vec<String>,
) -> Vec<Stmt> {
    let mut statements = Vec::new();
    while *index < lines.len() {
        let line = &lines[*index];
        if line.indent < min_indent {
            break;
        }
        if line.indent > min_indent {
            // Unexpected extra indentation outside a compound statement;
            // treat it as part of the current block rather than losing code.
        }
        let trimmed = line.trimmed();
        if trimmed.is_empty() {
            *index += 1;
            continue;
        }
        let before = *index;
        statements.push(parse_statement(lines, index, line.indent, file, warnings));
        if *index == before {
            *index += 1;
        }
    }
    statements
}

fn parse_statement(
    lines: &[LogicalLine],
    index: &mut usize,
    indent: usize,
    file: &str,
    warnings: &mut Vec<String>,
) -> Stmt {
    let line = &lines[*index];
    let trimmed = line.trimmed();
    let span = Span {
        file: file.to_string(),
        start_line: line.line,
        start_column: (line.indent + 1) as u32,
        end_line: line.end_line(),
        end_column: line
            .text
            .rsplit('\n')
            .next()
            .map_or(1, |text| text.len() as u32 + 1),
    };
    let header = trimmed.strip_suffix(':').unwrap_or(trimmed).trim();
    if header == "else"
        || header.starts_with("elif ")
        || header.starts_with("except")
        || header == "finally"
    {
        // Handled by the compound statement that opened the block; if seen
        // alone, skip its body.
        *index += 1;
        skip_indented(lines, index, indent);
        return Stmt::Empty(span);
    }
    if let Some(rest) = header.strip_prefix("if ") {
        return parse_if_chain(lines, index, indent, rest, file, warnings, span);
    }
    if let Some(rest) = header.strip_prefix("while ") {
        let cond = parse_fragment(rest, line, file);
        *index += 1;
        let body = parse_block(lines, index, indent + 1, file, warnings);
        return Stmt::While {
            cond,
            body: Box::new(Stmt::Block(body)),
            span,
        };
    }
    if let Some(rest) = header.strip_prefix("for ") {
        *index += 1;
        let body = parse_block(lines, index, indent + 1, file, warnings);
        let (target_text, iter_text) = rest.split_once(" in ").unwrap_or((rest, ""));
        let target = parse_fragment(target_text.trim(), line, file);
        let value = parse_fragment(iter_text.trim(), line, file);
        let init = Box::new(Stmt::Assign {
            target,
            value,
            op: "=".to_string(),
            span: span.clone(),
        });
        return Stmt::For {
            init: Some(init),
            cond: None,
            update: None,
            body: Box::new(Stmt::Block(body)),
            span,
        };
    }
    if let Some(rest) = header.strip_prefix("with ") {
        // `with expr as name:` binds the name and runs the block.
        let mut statements = Vec::new();
        if let Some((expr_text, name_text)) = rest.rsplit_once(" as ") {
            let name = name_text.trim();
            if !name.is_empty() {
                statements.push(Stmt::Decl {
                    name: name.to_string(),
                    type_name: None,
                    array: None,
                    init: Some(parse_fragment(expr_text.trim(), line, file)),
                    span: span.clone(),
                });
            }
        }
        *index += 1;
        statements.extend(parse_block(lines, index, indent + 1, file, warnings));
        return Stmt::Block(statements);
    }
    if header == "try"
        || header.starts_with("async def ")
        || header.starts_with("def ")
        || header.starts_with("class ")
    {
        *index += 1;
        let mut body = parse_block(lines, index, indent + 1, file, warnings);
        // Consume except/finally/else clauses at the same indentation.
        while *index < lines.len() {
            let next = lines[*index].trimmed();
            let next_header = next.strip_suffix(':').unwrap_or(next).trim();
            if lines[*index].indent == indent
                && (next_header.starts_with("except")
                    || next_header == "finally"
                    || next_header == "else"
                    || next_header.starts_with("elif "))
            {
                *index += 1;
                body.extend(parse_block(lines, index, indent + 1, file, warnings));
            } else {
                break;
            }
        }
        if header.starts_with("async def ")
            || header.starts_with("def ")
            || header.starts_with("class ")
        {
            // Nested definition or class: its body still parsed, but it is
            // not a top-level function. Keep body statements inline.
        }
        return Stmt::Block(body);
    }
    if let Some(rest) = header.strip_prefix("return") {
        *index += 1;
        let rest = rest.trim();
        let value = (!rest.is_empty()).then(|| parse_fragment(rest, line, file));
        return Stmt::Return { value, span };
    }
    if header == "pass"
        || header == "break"
        || header == "continue"
        || header == "raise"
        || header.starts_with("import ")
        || header.starts_with("from ")
        || header.starts_with("global ")
        || header.starts_with("nonlocal ")
        || header.starts_with("assert ")
        || header.starts_with("del ")
        || header.starts_with("yield")
    {
        *index += 1;
        return match header {
            "break" => Stmt::Break(span),
            "continue" => Stmt::Continue(span),
            _ => Stmt::Empty(span),
        };
    }
    *index += 1;
    parse_simple_line(line, header, file, warnings)
}

fn parse_if_chain(
    lines: &[LogicalLine],
    index: &mut usize,
    indent: usize,
    cond_text: &str,
    file: &str,
    warnings: &mut Vec<String>,
    span: Span,
) -> Stmt {
    let line = &lines[*index];
    let cond = parse_fragment(cond_text, line, file);
    *index += 1;
    let then_body = parse_block(lines, index, indent + 1, file, warnings);
    let mut else_branch = None;
    if *index < lines.len() && lines[*index].indent == indent {
        let next = lines[*index].trimmed();
        let next_header = next.strip_suffix(':').unwrap_or(next).trim();
        if let Some(rest) = next_header.strip_prefix("elif ") {
            let next_span = Span::point(file, lines[*index].line, 1);
            else_branch = Some(Box::new(parse_if_chain(
                lines, index, indent, rest, file, warnings, next_span,
            )));
        } else if next_header == "else" {
            *index += 1;
            else_branch = Some(Box::new(Stmt::Block(parse_block(
                lines,
                index,
                indent + 1,
                file,
                warnings,
            ))));
        }
    }
    Stmt::If {
        cond,
        then_branch: Box::new(Stmt::Block(then_body)),
        else_branch,
        span,
    }
}

fn skip_indented(lines: &[LogicalLine], index: &mut usize, indent: usize) {
    while *index < lines.len() && lines[*index].indent > indent {
        *index += 1;
    }
}

fn parse_fragment(text: &str, line: &LogicalLine, file: &str) -> Expr {
    let snippet = LogicalLine {
        indent: line.indent,
        line: line.line,
        text: text.to_string(),
    };
    let tokens = line_tokens(&snippet, file);
    ExprParser::new(&tokens, file, Language::Python).parse_all()
}

fn parse_simple_line(
    line: &LogicalLine,
    code: &str,
    file: &str,
    warnings: &mut Vec<String>,
) -> Stmt {
    let span = Span {
        file: file.to_string(),
        start_line: line.line,
        start_column: (line.indent + 1) as u32,
        end_line: line.end_line(),
        end_column: line
            .text
            .rsplit('\n')
            .next()
            .map_or(1, |text| text.len() as u32 + 1),
    };
    let tokens = tokenize(code, Language::Python);
    // Adjust token positions to the logical line's real position.
    let mut tokens = tokens;
    let line_offset = if line.text.lines().count() <= 1 {
        line.line.saturating_sub(1)
    } else {
        line.line.saturating_sub(1)
    };
    for token in &mut tokens {
        token.line += line_offset;
        token.end_line += line_offset;
    }
    if tokens.is_empty() {
        return Stmt::Empty(span);
    }
    if let Some(assign_index) = find_python_assignment(&tokens) {
        let op = tokens[assign_index].text.clone();
        let left_tokens = &tokens[..assign_index];
        let right_tokens = &tokens[assign_index + 1..];
        // Multiple assignment `a = b = expr`: bind each target.
        let mut targets = vec![left_tokens];
        let mut right = right_tokens;
        loop {
            let nested = find_python_assignment(right);
            let Some(nested_index) = nested else {
                break;
            };
            targets.push(&right[..nested_index]);
            right = &right[nested_index + 1..];
        }
        let value = parse_expression(right, file, Language::Python);
        let mut statements = Vec::new();
        for target_tokens in targets {
            let target_tokens = strip_statement_parens(target_tokens);
            if target_tokens.len() == 1 && target_tokens[0].kind == super::lexer::TokenKind::Ident {
                statements.push(Stmt::Assign {
                    target: Expr::new(
                        ExprKind::Ident(target_tokens[0].text.clone()),
                        target_tokens[0].span(file),
                    ),
                    value: value.clone(),
                    op: op.clone(),
                    span: span.clone(),
                });
            } else {
                // Tuple targets and attributes: assign to the first
                // identifier so taint still reaches later uses.
                if let Some(ident) = target_tokens
                    .iter()
                    .find(|token| token.kind == super::lexer::TokenKind::Ident)
                {
                    statements.push(Stmt::Decl {
                        name: ident.text.clone(),
                        type_name: None,
                        array: None,
                        init: Some(value.clone()),
                        span: span.clone(),
                    });
                }
            }
        }
        if statements.len() == 1 {
            return statements.remove(0);
        }
        if !statements.is_empty() {
            return Stmt::Block(statements);
        }
        return Stmt::Unparsed(span);
    }
    let expr = parse_expression(&tokens, file, Language::Python);
    let _ = warnings;
    Stmt::Expr { expr, span }
}

fn strip_statement_parens(tokens: &[Token]) -> &[Token] {
    let mut tokens = tokens;
    loop {
        if tokens.len() >= 2
            && tokens.first().is_some_and(|token| token.is_punct("("))
            && tokens.last().is_some_and(|token| token.is_punct(")"))
        {
            tokens = &tokens[1..tokens.len() - 1];
        } else {
            return tokens;
        }
    }
}

fn find_python_assignment(tokens: &[Token]) -> Option<usize> {
    let mut depth = 0i32;
    for (index, token) in tokens.iter().enumerate() {
        if token.is_punct("(") || token.is_punct("[") || token.is_punct("{") {
            depth += 1;
        } else if token.is_punct(")") || token.is_punct("]") || token.is_punct("}") {
            depth -= 1;
        } else if depth == 0
            && token.kind == super::lexer::TokenKind::Punct
            && matches!(
                token.text.as_str(),
                "=" | "+="
                    | "-="
                    | "*="
                    | "/="
                    | "%="
                    | "//="
                    | "**="
                    | "&="
                    | "|="
                    | "^="
                    | ">>="
                    | "<<="
                    | ":="
            )
        {
            return Some(index);
        }
    }
    None
}
