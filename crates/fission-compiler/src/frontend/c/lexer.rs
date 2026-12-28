//! Lexer for the strict minimal-C subset frontend.

use crate::diagnostic::{CompilerError, Diagnostic, Span};
use crate::semantic_ir::ScalarType;

use super::token::{KEYWORDS, TokKind, Token};

const THREE_CHAR_PUNCT: &[&str] = &["<<=", ">>="];
const TWO_CHAR_PUNCT: &[&str] = &[
    "==", "!=", "<=", ">=", "<<", ">>", "&&", "||", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
    "->",
];

pub(super) fn tokenize(file: &str, src: &str) -> Result<Vec<Token>, CompilerError> {
    let mut lexer = Lexer {
        file,
        src,
        bytes: src.as_bytes(),
        pos: 0,
        line: 1,
        col: 1,
    };
    let mut tokens = Vec::new();
    while let Some(tok) = lexer.next_token()? {
        tokens.push(tok);
    }
    tokens.push(Token {
        kind: TokKind::Eof,
        span: lexer.span(),
    });
    Ok(tokens)
}

struct Lexer<'a> {
    file: &'a str,
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: u32,
    col: u32,
}

impl<'a> Lexer<'a> {
    fn span(&self) -> Span {
        Span::new(self.file, self.line, self.col)
    }

    fn err(&self, code: &str, msg: String, line: u32, col: u32) -> CompilerError {
        CompilerError::single(Diagnostic::error(
            code,
            msg,
            Span::new(self.file, line, col),
        ))
    }

    fn advance(&mut self) {
        if let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            if b == b'\n' {
                self.line += 1;
                self.col = 1;
            } else {
                self.col += 1;
            }
        }
    }

    fn next_token(&mut self) -> Result<Option<Token>, CompilerError> {
        self.skip_ws_and_comments()?;
        let Some(&b) = self.bytes.get(self.pos) else {
            return Ok(None);
        };
        if b == b'#' {
            return Err(self.err(
                "C_UNSUPPORTED_PREPROC",
                "preprocessor directives are not supported in the COMP-01 strict C subset"
                    .to_string(),
                self.line,
                self.col,
            ));
        }
        let span = self.span();
        let kind = if b.is_ascii_alphabetic() || b == b'_' {
            self.lex_ident()
        } else if b.is_ascii_digit() {
            self.lex_number()?
        } else {
            self.lex_punct()?
        };
        Ok(Some(Token { kind, span }))
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), CompilerError> {
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_whitespace() {
                self.advance();
                continue;
            }
            if b == b'/' && self.bytes.get(self.pos + 1) == Some(&b'/') {
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.advance();
                }
                continue;
            }
            if b == b'/' && self.bytes.get(self.pos + 1) == Some(&b'*') {
                self.skip_block_comment()?;
                continue;
            }
            break;
        }
        Ok(())
    }

    fn skip_block_comment(&mut self) -> Result<(), CompilerError> {
        let (start_line, start_col) = (self.line, self.col);
        self.advance();
        self.advance();
        while self.pos + 1 < self.bytes.len() {
            if self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/' {
                self.advance();
                self.advance();
                return Ok(());
            }
            self.advance();
        }
        Err(self.err(
            "C_UNCLOSED_COMMENT",
            "unterminated block comment".to_string(),
            start_line,
            start_col,
        ))
    }

    fn lex_ident(&mut self) -> TokKind {
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.advance();
            } else {
                break;
            }
        }
        let word = &self.src[start..self.pos];
        if let Some(&kw) = KEYWORDS.iter().find(|&&kw| kw == word) {
            TokKind::Kw(kw)
        } else {
            TokKind::Ident(word.to_string())
        }
    }

    fn lex_number(&mut self) -> Result<TokKind, CompilerError> {
        let start = self.pos;
        let (start_line, start_col) = (self.line, self.col);
        let radix = self.consume_radix_prefix();
        let digits_start = self.pos;
        while let Some(&ch) = self.bytes.get(self.pos) {
            let ok = match radix {
                16 => ch.is_ascii_hexdigit(),
                2 => matches!(ch, b'0' | b'1'),
                _ => ch.is_ascii_digit(),
            };
            if ok {
                self.advance();
            } else {
                break;
            }
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            return Err(self.err(
                "C_UNSUPPORTED_FLOAT",
                "floating-point literals are not supported in COMP-01".to_string(),
                start_line,
                start_col,
            ));
        }
        let digits = &self.src[digits_start..self.pos];
        if digits.is_empty() {
            return Err(self.err(
                "C_BAD_LITERAL",
                format!("invalid integer literal `{}`", &self.src[start..self.pos]),
                start_line,
                start_col,
            ));
        }
        let value = u64::from_str_radix(digits, radix).map_err(|_| {
            self.err(
                "C_LITERAL_OVERFLOW",
                format!("integer literal `{digits}` does not fit in 64 bits"),
                start_line,
                start_col,
            )
        })?;
        let ty = self.consume_int_suffix(value);
        Ok(TokKind::Int { value, ty })
    }

    fn consume_radix_prefix(&mut self) -> u32 {
        if self.bytes.get(self.pos) == Some(&b'0') {
            match self.bytes.get(self.pos + 1) {
                Some(b'x' | b'X') => {
                    self.advance();
                    self.advance();
                    return 16;
                }
                Some(b'b' | b'B') => {
                    self.advance();
                    self.advance();
                    return 2;
                }
                _ => {}
            }
        }
        10
    }

    fn consume_int_suffix(&mut self, value: u64) -> ScalarType {
        let suf_start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b'u' | b'U' | b'l' | b'L') {
                self.advance();
            } else {
                break;
            }
        }
        let suffix = self.src[suf_start..self.pos].to_ascii_lowercase();
        let unsigned = suffix.contains('u');
        let is_long = suffix.contains('l');
        match (unsigned, is_long) {
            (true, true) => ScalarType::U64,
            (false, true) => ScalarType::I64,
            (true, false) if value <= u32::MAX as u64 => ScalarType::U32,
            (true, false) => ScalarType::U64,
            (false, false) if value <= i32::MAX as u64 => ScalarType::I32,
            (false, false) => ScalarType::I64,
        }
    }

    fn lex_punct(&mut self) -> Result<TokKind, CompilerError> {
        for table in [THREE_CHAR_PUNCT, TWO_CHAR_PUNCT] {
            for &p in table {
                if self.src[self.pos..].starts_with(p) {
                    for _ in 0..p.len() {
                        self.advance();
                    }
                    return Ok(TokKind::Punct(p));
                }
            }
        }
        let ch = self.bytes[self.pos];
        let p = single_char_punct(ch).ok_or_else(|| {
            self.err(
                "C_UNEXPECTED_CHAR",
                format!("unexpected character `{}`", ch as char),
                self.line,
                self.col,
            )
        })?;
        self.advance();
        Ok(TokKind::Punct(p))
    }
}

fn single_char_punct(b: u8) -> Option<&'static str> {
    match b {
        b'(' => Some("("),
        b')' => Some(")"),
        b'{' => Some("{"),
        b'}' => Some("}"),
        b'[' => Some("["),
        b']' => Some("]"),
        b';' => Some(";"),
        b',' => Some(","),
        b'.' => Some("."),
        b'=' => Some("="),
        b'+' => Some("+"),
        b'-' => Some("-"),
        b'*' => Some("*"),
        b'/' => Some("/"),
        b'%' => Some("%"),
        b'&' => Some("&"),
        b'|' => Some("|"),
        b'^' => Some("^"),
        b'~' => Some("~"),
        b'!' => Some("!"),
        b'<' => Some("<"),
        b'>' => Some(">"),
        b'?' => Some("?"),
        b':' => Some(":"),
        _ => None,
    }
}
