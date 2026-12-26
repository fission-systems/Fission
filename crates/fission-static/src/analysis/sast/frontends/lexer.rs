//! Small, dependency-free lexer shared by the source frontends.
//!
//! One lexical pass with language flags (comments, string prefixes, raw
//! strings) so each frontend only writes its grammar, not its scanner.

use crate::analysis::sast::ir::{Language, Span};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Ident,
    Number,
    String,
    Char,
    Punct,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub text: String,
    pub line: u32,
    pub column: u32,
    pub end_line: u32,
    pub end_column: u32,
}

impl Token {
    pub fn span(&self, file: &str) -> Span {
        Span {
            file: file.to_string(),
            start_line: self.line,
            start_column: self.column,
            end_line: self.end_line,
            end_column: self.end_column,
        }
    }

    pub fn is_punct(&self, text: &str) -> bool {
        self.kind == TokenKind::Punct && self.text == text
    }

    pub fn is_ident(&self, text: &str) -> bool {
        self.kind == TokenKind::Ident && self.text == text
    }
}

pub fn tokenize(source: &str, language: Language) -> Vec<Token> {
    let mut lexer = Lexer {
        source,
        language,
        bytes: source.as_bytes(),
        pos: 0,
        line: 1,
        column: 1,
        tokens: Vec::new(),
        line_start: true,
    };
    lexer.run();
    lexer.tokens
}

struct Lexer<'a> {
    source: &'a str,
    language: Language,
    bytes: &'a [u8],
    pos: usize,
    line: u32,
    column: u32,
    tokens: Vec<Token>,
    line_start: bool,
}

impl Lexer<'_> {
    fn run(&mut self) {
        while self.pos < self.bytes.len() {
            let byte = self.bytes[self.pos];
            if byte == b'\n' {
                self.bump();
                self.line_start = true;
                continue;
            }
            if byte.is_ascii_whitespace() {
                self.bump();
                continue;
            }
            if self.skip_comment() {
                continue;
            }
            if matches!(self.language, Language::C | Language::Cpp)
                && byte == b'#'
                && self.line_start
            {
                self.skip_preprocessor_line();
                continue;
            }
            let line = self.line;
            let column = self.column;
            let start = self.pos;
            let kind = if self.starts_string() {
                self.scan_string();
                TokenKind::String
            } else if byte == b'\'' || (self.is_ident_start(byte) && self.has_string_prefix()) {
                if byte == b'\'' {
                    if self.scan_char_or_lifetime() {
                        TokenKind::Char
                    } else {
                        TokenKind::Punct
                    }
                } else {
                    self.scan_prefixed_string();
                    TokenKind::String
                }
            } else if self.is_ident_start(byte) {
                self.scan_ident();
                TokenKind::Ident
            } else if byte.is_ascii_digit() {
                self.scan_number();
                TokenKind::Number
            } else {
                self.scan_punct();
                TokenKind::Punct
            };
            let text = self.source[start..self.pos].to_string();
            self.tokens.push(Token {
                kind,
                text,
                line,
                column,
                end_line: self.line,
                end_column: self.column,
            });
            self.line_start = false;
        }
    }

    fn bump(&mut self) -> u8 {
        let byte = self.bytes[self.pos];
        self.pos += 1;
        if byte == b'\n' {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
        byte
    }

    fn peek(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn skip_comment(&mut self) -> bool {
        match self.language {
            Language::Python => {
                if self.peek(0) == Some(b'#') {
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.bump();
                    }
                    true
                } else {
                    false
                }
            }
            _ => {
                if self.peek(0) == Some(b'/') && self.peek(1) == Some(b'/') {
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.bump();
                    }
                    true
                } else if self.peek(0) == Some(b'/') && self.peek(1) == Some(b'*') {
                    self.bump();
                    self.bump();
                    let mut depth = 1usize;
                    while self.pos < self.bytes.len() && depth > 0 {
                        if self.language == Language::Rust
                            && self.peek(0) == Some(b'/')
                            && self.peek(1) == Some(b'*')
                        {
                            depth += 1;
                            self.bump();
                            self.bump();
                        } else if self.peek(0) == Some(b'*') && self.peek(1) == Some(b'/') {
                            depth -= 1;
                            self.bump();
                            self.bump();
                        } else {
                            self.bump();
                        }
                    }
                    true
                } else {
                    false
                }
            }
        }
    }

    fn skip_preprocessor_line(&mut self) {
        while self.pos < self.bytes.len() {
            let byte = self.bump();
            if byte == b'\\' && self.peek(0) == Some(b'\n') {
                self.bump();
                self.line_start = true;
                continue;
            }
            if byte == b'\n' {
                self.line_start = true;
                break;
            }
        }
    }

    fn is_ident_start(&self, byte: u8) -> bool {
        byte.is_ascii_alphabetic() || byte == b'_' || byte >= 0x80
    }

    fn is_ident_continue(&self, byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
    }

    fn starts_string(&self) -> bool {
        matches!(
            self.language,
            Language::C | Language::Cpp | Language::Rust | Language::Python
        ) && self.peek(0) == Some(b'"')
    }

    /// Python/Rust/C string prefixes (`r"`, `L"`, `f"`, ...), when a quote
    /// follows the prefix immediately or after the prefix word.
    fn has_string_prefix(&self) -> bool {
        if self.language == Language::Python {
            return matches!(
                self.peek(0),
                Some(b'f' | b'F' | b'r' | b'R' | b'b' | b'B' | b'u' | b'U')
            ) && matches!(self.peek(1), Some(b'"' | b'\''));
        }
        if self.language == Language::Rust {
            return matches!(self.peek(0), Some(b'r' | b'b' | b'c'))
                && (self.peek(1) == Some(b'"') || self.peek(1) == Some(b'#'));
        }
        if matches!(self.language, Language::C | Language::Cpp) {
            return matches!(self.peek(0), Some(b'L' | b'u' | b'U' | b'R'))
                && self.peek(1) == Some(b'"');
        }
        false
    }

    fn scan_prefixed_string(&mut self) {
        if self.language == Language::Rust {
            while self.pos < self.bytes.len() && self.bytes[self.pos] != b'"' {
                self.bump();
            }
            if self.peek(0) == Some(b'"') {
                self.bump();
                while self.pos < self.bytes.len() {
                    let byte = self.bump();
                    if byte == b'\\' {
                        if self.pos < self.bytes.len() {
                            self.bump();
                        }
                    } else if byte == b'"' {
                        break;
                    }
                }
            }
            return;
        }
        if self.language == Language::Python && matches!(self.peek(0), Some(b'f' | b'F')) {
            self.bump();
            self.scan_string();
            return;
        }
        self.bump();
        self.scan_string();
    }

    fn scan_string(&mut self) {
        let quote = self.bump();
        let triple = quote == b'"'
            && self.language == Language::Python
            && self.peek(0) == Some(b'"')
            && self.peek(1) == Some(b'"');
        if triple {
            self.bump();
            self.bump();
            while self.pos < self.bytes.len() {
                if self.peek(0) == Some(b'"')
                    && self.peek(1) == Some(b'"')
                    && self.peek(2) == Some(b'"')
                {
                    self.bump();
                    self.bump();
                    self.bump();
                    break;
                }
                if self.bump() == b'\\' && self.pos < self.bytes.len() {
                    self.bump();
                }
            }
            return;
        }
        while self.pos < self.bytes.len() {
            let byte = self.bump();
            if byte == b'\\' {
                if self.pos < self.bytes.len() {
                    self.bump();
                }
            } else if byte == quote || byte == b'\n' {
                break;
            }
        }
    }

    /// Returns false when the quote starts a Rust lifetime instead of a
    /// character literal.
    fn scan_char_or_lifetime(&mut self) -> bool {
        if self.language == Language::Rust {
            // `'a` (lifetime) has no closing quote on the same logical run.
            let mut offset = 1usize;
            while let Some(byte) = self.peek(offset) {
                if byte == b'\'' {
                    break;
                }
                if !byte.is_ascii_alphanumeric() && byte != b'_' {
                    break;
                }
                offset += 1;
            }
            if self.peek(offset) != Some(b'\'') || offset > 2 {
                self.bump();
                return false;
            }
        }
        self.bump();
        while self.pos < self.bytes.len() {
            let byte = self.bump();
            if byte == b'\\' {
                if self.pos < self.bytes.len() {
                    self.bump();
                }
            } else if byte == b'\'' || byte == b'\n' {
                break;
            }
        }
        true
    }

    fn scan_ident(&mut self) {
        while self.pos < self.bytes.len() && self.is_ident_continue(self.bytes[self.pos]) {
            self.bump();
        }
    }

    fn scan_number(&mut self) {
        while self.pos < self.bytes.len() {
            let byte = self.bytes[self.pos];
            if byte.is_ascii_alphanumeric() || byte == b'_' {
                self.bump();
            } else if byte == b'.' && self.peek(1).is_some_and(|next| next.is_ascii_digit()) {
                self.bump();
            } else {
                break;
            }
        }
    }

    fn scan_punct(&mut self) {
        const MULTI: &[&str] = &[
            ">>>=", "<<=", ">>=", "**=", "//=", "...", "..=", ">>>", "->*", "==", "!=", "<=", ">=",
            "&&", "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>",
            "->", "::", "**", "//", ":=", "=>", "..", "?.", "??", "|>",
        ];
        let rest = &self.source[self.pos..];
        for punct in MULTI {
            if rest.starts_with(punct) {
                for _ in punct.bytes() {
                    self.bump();
                }
                return;
            }
        }
        self.bump();
    }
}

/// Decode a quoted string token to its source text without the delimiters.
/// Escape sequences are decoded when simple; unknown escapes stay verbatim.
pub fn unquote_string(text: &str) -> String {
    let mut body = text;
    if let Some(first) = text.as_bytes().first() {
        if matches!(
            first,
            b'f' | b'F' | b'r' | b'R' | b'b' | b'B' | b'u' | b'U' | b'L' | b'c'
        ) && !text.starts_with('"')
        {
            body = &text[1..];
        }
    }
    if body.starts_with("\"\"\"") || body.starts_with("'''") {
        if body.len() >= 6 && body.ends_with("\"\"\"") || body.ends_with("'''") {
            body = &body[3..body.len() - 3];
        }
    } else if body.len() >= 2
        && ((body.starts_with('"') && body.ends_with('"'))
            || (body.starts_with('\'') && body.ends_with('\'')))
    {
        body = &body[1..body.len() - 1];
    }
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(next) = chars.next() else {
            out.push('\\');
            break;
        };
        match next {
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '0' => out.push('\0'),
            '\\' => out.push('\\'),
            '"' => out.push('"'),
            '\'' => out.push('\''),
            other => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    out
}

/// True when a string token was an f-string with interpolation; such a
/// value is not a fixed string literal for CWE-134.
pub fn is_interpolated_string(text: &str) -> bool {
    (text.starts_with("f\"")
        || text.starts_with("F\"")
        || text.starts_with("f'")
        || text.starts_with("F'"))
        && (text.contains('{') && text.contains('}'))
}

/// Parse a numeric literal token to an i64 when it is an integer.
pub fn parse_integer(text: &str) -> Option<i64> {
    let trimmed = text.trim_end_matches(|ch: char| {
        matches!(
            ch,
            'u' | 'U' | 'l' | 'L' | 'i' | 'I' | 'f' | 'F' | 'd' | 'D'
        )
    });
    let trimmed = trimmed.trim_matches('_');
    if trimmed.is_empty() {
        return None;
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        let cleaned: String = hex.chars().filter(|ch| *ch != '_').collect();
        return u64::from_str_radix(&cleaned, 16)
            .ok()
            .and_then(|value| i64::try_from(value).ok());
    }
    if let Some(bin) = trimmed
        .strip_prefix("0b")
        .or_else(|| trimmed.strip_prefix("0B"))
    {
        let cleaned: String = bin.chars().filter(|ch| *ch != '_').collect();
        return u64::from_str_radix(&cleaned, 2)
            .ok()
            .and_then(|value| i64::try_from(value).ok());
    }
    let cleaned: String = trimmed.chars().filter(|ch| *ch != '_').collect();
    if cleaned.contains('.') || cleaned.contains('e') || cleaned.contains('E') {
        return None;
    }
    cleaned.parse::<i64>().ok()
}
