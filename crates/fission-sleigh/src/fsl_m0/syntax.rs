//! Concrete syntax of the M0 fragment: tokens, AST and a recursive-descent
//! parser. Every node keeps the byte span it came from, so diagnostics point
//! at source text deterministically.

use std::fmt;

/// A half-open byte range `[start, end)` of the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    fn to(self, other: Span) -> Span {
        Span {
            start: self.start,
            end: other.end,
        }
    }
}

/// An error tied to a place in the source.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Diagnostic {
    pub span: Span,
    pub message: String,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}..{}: {}",
            self.span.start, self.span.end, self.message
        )
    }
}

fn error<T>(span: Span, message: impl Into<String>) -> Result<T, Diagnostic> {
    Err(Diagnostic {
        span,
        message: message.into(),
    })
}

// ------------------------------------------------------------------ tokens

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Int(u64),
    Str(String),
    Sym(&'static str),
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    tok: Tok,
    span: Span,
}

/// Longest first, so `<=u` wins over `<=` and `<`, `>>s` over `>>`.
const SYMBOLS: [&str; 30] = [
    "<=u", "<=s", ">>s", ":=", "=>", "==", "!=", "<u", "<s", "<<", ">>", "++", "{", "}", "(", ")",
    "[", "]", "<", ">", ":", ";", ",", "=", "|", "^", "&", "+", "-", "*",
];
const SINGLE: [&str; 3] = ["~", "@", "."];

fn lex(source: &str) -> Result<Vec<Token>, Diagnostic> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut at = 0;
    'outer: while at < bytes.len() {
        let c = bytes[at];
        if c.is_ascii_whitespace() {
            at += 1;
            continue;
        }
        if source[at..].starts_with("//") {
            while at < bytes.len() && bytes[at] != b'\n' {
                at += 1;
            }
            continue;
        }
        let start = at;
        if c.is_ascii_alphabetic() || c == b'_' {
            while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
                at += 1;
            }
            tokens.push(Token {
                tok: Tok::Ident(source[start..at].to_string()),
                span: Span { start, end: at },
            });
            continue;
        }
        if c.is_ascii_digit() {
            let (radix, digits_start) = if source[at..].starts_with("0x") {
                (16, at + 2)
            } else if source[at..].starts_with("0b") {
                (2, at + 2)
            } else {
                (10, at)
            };
            at = digits_start;
            while at < bytes.len() && (bytes[at].is_ascii_hexdigit() || bytes[at] == b'_') {
                at += 1;
            }
            let digits: String = source[digits_start..at]
                .chars()
                .filter(|&c| c != '_')
                .collect();
            let span = Span { start, end: at };
            let value = u64::from_str_radix(&digits, radix)
                .or_else(|_| error(span, "integer literal is not a 64-bit number"))?;
            tokens.push(Token {
                tok: Tok::Int(value),
                span,
            });
            continue;
        }
        if c == b'"' {
            at += 1;
            while at < bytes.len() && bytes[at] != b'"' {
                at += 1;
            }
            if at == bytes.len() {
                return error(Span { start, end: at }, "unterminated string");
            }
            at += 1;
            tokens.push(Token {
                tok: Tok::Str(source[start + 1..at - 1].to_string()),
                span: Span { start, end: at },
            });
            continue;
        }
        for symbol in SYMBOLS.iter().chain(SINGLE.iter()) {
            if source[at..].starts_with(symbol) {
                at += symbol.len();
                tokens.push(Token {
                    tok: Tok::Sym(symbol),
                    span: Span { start, end: at },
                });
                continue 'outer;
            }
        }
        return error(
            Span {
                start,
                end: start + 1,
            },
            format!("unexpected character `{}`", c as char),
        );
    }
    tokens.push(Token {
        tok: Tok::Eof,
        span: Span {
            start: bytes.len(),
            end: bytes.len(),
        },
    });
    Ok(tokens)
}

// --------------------------------------------------------------------- AST

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ident {
    pub name: String,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub isa: Ident,
    pub endian: Endian,
    pub items: Vec<Item>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Register(RegisterDecl),
    Alias(AliasDecl),
    Op(OpDecl),
    Encoding(EncodingDecl),
}

/// `register NAME: bits<N> @ OFFSET;`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterDecl {
    pub name: Ident,
    pub width: u32,
    pub offset: u64,
    pub span: Span,
}

/// `alias NAME = BASE[hi:lo];` or with `zero_extend`: a write zero-extends
/// into the whole base instead of replacing the slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasDecl {
    pub name: Ident,
    pub base: Ident,
    pub hi: u32,
    pub lo: u32,
    pub zero_extend: bool,
    pub span: Span,
}

/// A width: a literal, the op's width parameter, or `+`/`-` of those.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WidthExpr {
    Lit(u32, Span),
    Param(Ident),
    Add(Box<WidthExpr>, Box<WidthExpr>),
    Sub(Box<WidthExpr>, Box<WidthExpr>),
}

impl WidthExpr {
    pub fn span(&self) -> Span {
        match self {
            WidthExpr::Lit(_, span) => *span,
            WidthExpr::Param(ident) => ident.span,
            WidthExpr::Add(a, b) | WidthExpr::Sub(a, b) => a.span().to(b.span()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
    InOut,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperandDecl {
    pub name: Ident,
    pub direction: Direction,
    pub width: WidthExpr,
    pub span: Span,
}

/// `W: 8|16|32|64`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WidthParam {
    pub name: Ident,
    pub allowed: Vec<(u32, Span)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpDecl {
    pub name: Ident,
    pub param: Option<WidthParam>,
    pub operands: Vec<OperandDecl>,
    pub body: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stmt {
    /// `let NAME = EXPR;`
    Let {
        name: Ident,
        value: Expr,
        span: Span,
    },
    /// `NAME := EXPR;`
    Assign {
        target: Ident,
        value: Expr,
        span: Span,
    },
    /// `NAME := undefined;`: the storage holds an unspecified value after.
    Undefined { target: Ident, span: Span },
    /// `fault "NAME" if EXPR;`
    Fault {
        name: String,
        cond: Expr,
        span: Span,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnOp {
    Not,
    Neg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Shl,
    Lshr,
    Ashr,
    Concat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CmpOp {
    Eq,
    Ne,
    LtU,
    LtS,
    LeU,
    LeS,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CastKind {
    Zext,
    Sext,
    Trunc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Builtin {
    /// Unsigned overflow of `a + b`.
    Carry,
    /// Signed overflow of `a + b`.
    SCarry,
    /// Signed overflow of `a - b`.
    SBorrow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExprKind {
    /// A literal, with an explicit width (`5:8`) or without (`5`).
    Lit(u64, Option<WidthExpr>),
    Name(Ident),
    Unary(UnOp, Box<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),
    Compare(CmpOp, Box<Expr>, Box<Expr>),
    /// `e[hi:lo]`
    Extract(Box<Expr>, WidthExpr, WidthExpr),
    /// `zext<N>(e)`, `sext<N>(e)`, `trunc<N>(e)`
    Cast(CastKind, WidthExpr, Box<Expr>),
    Call(Builtin, Vec<Expr>),
}

/// `encoding 0x10 imm:8 => LDI<8>(A, imm);`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodingDecl {
    pub pattern: Vec<EncodingField>,
    pub op: Ident,
    pub width: Option<(u32, Span)>,
    pub args: Vec<Ident>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodingField {
    Byte(u8, Span),
    /// A named immediate of this many bits (a whole number of bytes).
    Field(Ident, u32),
}

// ------------------------------------------------------------------ parser

struct Parser {
    tokens: Vec<Token>,
    at: usize,
}

const KEYWORDS: [&str; 18] = [
    "isa",
    "endian",
    "register",
    "alias",
    "op",
    "encoding",
    "bits",
    "in",
    "out",
    "inout",
    "let",
    "fault",
    "if",
    "undefined",
    "zero_extend",
    "zext",
    "sext",
    "trunc",
];

impl Parser {
    fn peek(&self) -> &Token {
        &self.tokens[self.at]
    }

    fn peek_at(&self, offset: usize) -> &Token {
        &self.tokens[(self.at + offset).min(self.tokens.len() - 1)]
    }

    fn bump(&mut self) -> Token {
        let token = self.tokens[self.at].clone();
        if self.at + 1 < self.tokens.len() {
            self.at += 1;
        }
        token
    }

    fn describe(tok: &Tok) -> String {
        match tok {
            Tok::Ident(name) => format!("`{name}`"),
            Tok::Int(value) => format!("`{value}`"),
            Tok::Str(text) => format!("\"{text}\""),
            Tok::Sym(symbol) => format!("`{symbol}`"),
            Tok::Eof => "end of input".to_string(),
        }
    }

    fn is_sym(&self, symbol: &str) -> bool {
        matches!(&self.peek().tok, Tok::Sym(s) if *s == symbol)
    }

    fn is_keyword(&self, keyword: &str) -> bool {
        matches!(&self.peek().tok, Tok::Ident(s) if s == keyword)
    }

    fn eat_sym(&mut self, symbol: &str) -> bool {
        if self.is_sym(symbol) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect_sym(&mut self, symbol: &str) -> Result<Span, Diagnostic> {
        if self.is_sym(symbol) {
            return Ok(self.bump().span);
        }
        let token = self.peek();
        error(
            token.span,
            format!("expected `{symbol}`, found {}", Self::describe(&token.tok)),
        )
    }

    fn expect_keyword(&mut self, keyword: &str) -> Result<Span, Diagnostic> {
        if self.is_keyword(keyword) {
            return Ok(self.bump().span);
        }
        let token = self.peek();
        error(
            token.span,
            format!("expected `{keyword}`, found {}", Self::describe(&token.tok)),
        )
    }

    fn ident(&mut self) -> Result<Ident, Diagnostic> {
        let token = self.peek().clone();
        match token.tok {
            Tok::Ident(name) if !KEYWORDS.contains(&name.as_str()) => {
                self.bump();
                Ok(Ident {
                    name,
                    span: token.span,
                })
            }
            other => error(
                token.span,
                format!("expected a name, found {}", Self::describe(&other)),
            ),
        }
    }

    fn int(&mut self) -> Result<(u64, Span), Diagnostic> {
        let token = self.peek().clone();
        match token.tok {
            Tok::Int(value) => {
                self.bump();
                Ok((value, token.span))
            }
            other => error(
                token.span,
                format!("expected a number, found {}", Self::describe(&other)),
            ),
        }
    }

    fn small(&mut self, what: &str) -> Result<(u32, Span), Diagnostic> {
        let (value, span) = self.int()?;
        u32::try_from(value)
            .map(|v| (v, span))
            .or_else(|_| error(span, format!("{what} is too large")))
    }

    fn spec(&mut self) -> Result<Spec, Diagnostic> {
        self.expect_keyword("isa")?;
        let isa = self.ident()?;
        self.expect_keyword("endian")?;
        let endian_token = self.peek().clone();
        let endian = match &endian_token.tok {
            Tok::Ident(s) if s == "little" => Endian::Little,
            Tok::Ident(s) if s == "big" => Endian::Big,
            other => {
                return error(
                    endian_token.span,
                    format!(
                        "expected `little` or `big`, found {}",
                        Self::describe(other)
                    ),
                );
            }
        };
        self.bump();
        self.expect_sym(";")?;
        let mut items = Vec::new();
        while self.peek().tok != Tok::Eof {
            items.push(self.item()?);
        }
        Ok(Spec { isa, endian, items })
    }

    fn item(&mut self) -> Result<Item, Diagnostic> {
        let start = self.peek().span;
        let token = self.peek().clone();
        match &token.tok {
            Tok::Ident(k) if k == "register" => {
                self.bump();
                let name = self.ident()?;
                self.expect_sym(":")?;
                self.expect_keyword("bits")?;
                self.expect_sym("<")?;
                let (width, _) = self.small("a width")?;
                self.expect_sym(">")?;
                self.expect_sym("@")?;
                let (offset, _) = self.int()?;
                let end = self.expect_sym(";")?;
                Ok(Item::Register(RegisterDecl {
                    name,
                    width,
                    offset,
                    span: start.to(end),
                }))
            }
            Tok::Ident(k) if k == "alias" => {
                self.bump();
                let name = self.ident()?;
                self.expect_sym("=")?;
                let base = self.ident()?;
                self.expect_sym("[")?;
                let (hi, _) = self.small("a bit index")?;
                self.expect_sym(":")?;
                let (lo, _) = self.small("a bit index")?;
                self.expect_sym("]")?;
                let zero_extend = if self.is_keyword("zero_extend") {
                    self.bump();
                    true
                } else {
                    false
                };
                let end = self.expect_sym(";")?;
                Ok(Item::Alias(AliasDecl {
                    name,
                    base,
                    hi,
                    lo,
                    zero_extend,
                    span: start.to(end),
                }))
            }
            Tok::Ident(k) if k == "op" => self.op().map(Item::Op),
            Tok::Ident(k) if k == "encoding" => self.encoding().map(Item::Encoding),
            other => error(
                token.span,
                format!(
                    "expected `register`, `alias`, `op` or `encoding`, found {}",
                    Self::describe(other)
                ),
            ),
        }
    }

    fn op(&mut self) -> Result<OpDecl, Diagnostic> {
        let start = self.expect_keyword("op")?;
        let name = self.ident()?;
        let param = if self.eat_sym("<") {
            let param_name = self.ident()?;
            self.expect_sym(":")?;
            let mut allowed = vec![self.small("a width")?];
            while self.eat_sym("|") {
                allowed.push(self.small("a width")?);
            }
            self.expect_sym(">")?;
            Some(WidthParam {
                name: param_name,
                allowed,
            })
        } else {
            None
        };
        self.expect_sym("(")?;
        let mut operands = Vec::new();
        if !self.is_sym(")") {
            loop {
                let name = self.ident()?;
                self.expect_sym(":")?;
                let dir_token = self.peek().clone();
                let direction = match &dir_token.tok {
                    Tok::Ident(s) if s == "in" => Direction::In,
                    Tok::Ident(s) if s == "out" => Direction::Out,
                    Tok::Ident(s) if s == "inout" => Direction::InOut,
                    other => {
                        return error(
                            dir_token.span,
                            format!(
                                "expected `in`, `out` or `inout`, found {}",
                                Self::describe(other)
                            ),
                        );
                    }
                };
                self.bump();
                self.expect_keyword("bits")?;
                self.expect_sym("<")?;
                let width = self.width_expr()?;
                let end = self.expect_sym(">")?;
                operands.push(OperandDecl {
                    span: name.span.to(end),
                    name,
                    direction,
                    width,
                });
                if !self.eat_sym(",") {
                    break;
                }
            }
        }
        self.expect_sym(")")?;
        self.expect_sym("{")?;
        let mut body = Vec::new();
        while !self.is_sym("}") {
            body.push(self.stmt()?);
        }
        let end = self.expect_sym("}")?;
        Ok(OpDecl {
            name,
            param,
            operands,
            body,
            span: start.to(end),
        })
    }

    fn encoding(&mut self) -> Result<EncodingDecl, Diagnostic> {
        let start = self.expect_keyword("encoding")?;
        let mut pattern = Vec::new();
        while !self.is_sym("=>") {
            let token = self.peek().clone();
            match token.tok {
                Tok::Int(value) => {
                    self.bump();
                    let byte = u8::try_from(value)
                        .or_else(|_| error(token.span, "an encoding byte must fit in 8 bits"))?;
                    pattern.push(EncodingField::Byte(byte, token.span));
                }
                Tok::Ident(_) => {
                    let name = self.ident()?;
                    self.expect_sym(":")?;
                    let (bits, bits_span) = self.small("a field width")?;
                    if bits == 0 || bits % 8 != 0 || bits > 64 {
                        return error(bits_span, "a field is a whole number of bytes, at most 8");
                    }
                    pattern.push(EncodingField::Field(name, bits));
                }
                other => {
                    return error(
                        token.span,
                        format!(
                            "expected a byte, a field or `=>`, found {}",
                            Self::describe(&other)
                        ),
                    );
                }
            }
        }
        self.expect_sym("=>")?;
        let op = self.ident()?;
        let width = if self.eat_sym("<") {
            let width = self.small("a width")?;
            self.expect_sym(">")?;
            Some(width)
        } else {
            None
        };
        self.expect_sym("(")?;
        let mut args = Vec::new();
        if !self.is_sym(")") {
            loop {
                args.push(self.ident()?);
                if !self.eat_sym(",") {
                    break;
                }
            }
        }
        self.expect_sym(")")?;
        let end = self.expect_sym(";")?;
        Ok(EncodingDecl {
            pattern,
            op,
            width,
            args,
            span: start.to(end),
        })
    }

    fn stmt(&mut self) -> Result<Stmt, Diagnostic> {
        let start = self.peek().span;
        if self.is_keyword("let") {
            self.bump();
            let name = self.ident()?;
            self.expect_sym("=")?;
            let value = self.expr()?;
            let end = self.expect_sym(";")?;
            return Ok(Stmt::Let {
                name,
                value,
                span: start.to(end),
            });
        }
        if self.is_keyword("fault") {
            self.bump();
            let token = self.peek().clone();
            let Tok::Str(name) = token.tok else {
                return error(token.span, "expected the fault's name as a string");
            };
            self.bump();
            self.expect_keyword("if")?;
            let cond = self.expr()?;
            let end = self.expect_sym(";")?;
            return Ok(Stmt::Fault {
                name,
                cond,
                span: start.to(end),
            });
        }
        // Not part of M0; named so the diagnostic says so instead of
        // reporting a confusing parse error.
        for unsupported in ["if", "while", "for", "goto", "loop", "return", "call"] {
            if self.is_keyword(unsupported)
                || matches!(&self.peek().tok, Tok::Ident(s) if s == unsupported)
            {
                return error(
                    start,
                    format!("`{unsupported}` is not supported in the M0 fragment"),
                );
            }
        }
        let target = self.ident()?;
        self.expect_sym(":=")?;
        if self.is_keyword("undefined") {
            self.bump();
            let end = self.expect_sym(";")?;
            return Ok(Stmt::Undefined {
                target,
                span: start.to(end),
            });
        }
        let value = self.expr()?;
        let end = self.expect_sym(";")?;
        Ok(Stmt::Assign {
            target,
            value,
            span: start.to(end),
        })
    }

    fn width_expr(&mut self) -> Result<WidthExpr, Diagnostic> {
        let mut left = self.width_atom()?;
        loop {
            if self.eat_sym("+") {
                let right = self.width_atom()?;
                left = WidthExpr::Add(Box::new(left), Box::new(right));
            } else if self.eat_sym("-") {
                let right = self.width_atom()?;
                left = WidthExpr::Sub(Box::new(left), Box::new(right));
            } else {
                return Ok(left);
            }
        }
    }

    fn width_atom(&mut self) -> Result<WidthExpr, Diagnostic> {
        if let Tok::Int(_) = self.peek().tok {
            let (value, span) = self.small("a width")?;
            return Ok(WidthExpr::Lit(value, span));
        }
        if self.eat_sym("(") {
            let inner = self.width_expr()?;
            self.expect_sym(")")?;
            return Ok(inner);
        }
        Ok(WidthExpr::Param(self.ident()?))
    }

    // Precedence, loosest first: `++`, `|`, `^`, `&`, comparisons (not
    // associative), shifts, `+ -`, `*`, unary, `[hi:lo]`.
    fn expr(&mut self) -> Result<Expr, Diagnostic> {
        self.binary_level(0)
    }

    fn binary_level(&mut self, level: usize) -> Result<Expr, Diagnostic> {
        const LEVELS: [&[(&str, BinOp)]; 8] = [
            &[("++", BinOp::Concat)],
            &[("|", BinOp::Or)],
            &[("^", BinOp::Xor)],
            &[("&", BinOp::And)],
            &[],
            &[
                ("<<", BinOp::Shl),
                (">>s", BinOp::Ashr),
                (">>", BinOp::Lshr),
            ],
            &[("+", BinOp::Add), ("-", BinOp::Sub)],
            &[("*", BinOp::Mul)],
        ];
        if level == LEVELS.len() {
            return self.unary();
        }
        if level == 4 {
            let left = self.binary_level(level + 1)?;
            const CMPS: [(&str, CmpOp); 6] = [
                ("==", CmpOp::Eq),
                ("!=", CmpOp::Ne),
                ("<u", CmpOp::LtU),
                ("<s", CmpOp::LtS),
                ("<=u", CmpOp::LeU),
                ("<=s", CmpOp::LeS),
            ];
            for (symbol, op) in CMPS {
                if self.is_sym(symbol) {
                    let op_span = self.bump().span;
                    let right = self.binary_level(level + 1)?;
                    if CMPS.iter().any(|(s, _)| self.is_sym(s)) {
                        return error(
                            self.peek().span,
                            "comparisons do not chain; parenthesise one of them",
                        );
                    }
                    let _ = op_span;
                    return Ok(Expr {
                        span: left.span.to(right.span),
                        kind: ExprKind::Compare(op, Box::new(left), Box::new(right)),
                    });
                }
            }
            return Ok(left);
        }
        let mut left = self.binary_level(level + 1)?;
        'more: loop {
            for (symbol, op) in LEVELS[level] {
                if self.is_sym(symbol) {
                    self.bump();
                    let right = self.binary_level(level + 1)?;
                    left = Expr {
                        span: left.span.to(right.span),
                        kind: ExprKind::Binary(*op, Box::new(left), Box::new(right)),
                    };
                    continue 'more;
                }
            }
            return Ok(left);
        }
    }

    fn unary(&mut self) -> Result<Expr, Diagnostic> {
        let start = self.peek().span;
        for (symbol, op) in [("~", UnOp::Not), ("-", UnOp::Neg)] {
            if self.eat_sym(symbol) {
                let inner = self.unary()?;
                return Ok(Expr {
                    span: start.to(inner.span),
                    kind: ExprKind::Unary(op, Box::new(inner)),
                });
            }
        }
        self.postfix()
    }

    fn postfix(&mut self) -> Result<Expr, Diagnostic> {
        let mut expr = self.atom()?;
        while self.is_sym("[") {
            self.bump();
            let hi = self.width_expr()?;
            self.expect_sym(":")?;
            let lo = self.width_expr()?;
            let end = self.expect_sym("]")?;
            expr = Expr {
                span: expr.span.to(end),
                kind: ExprKind::Extract(Box::new(expr), hi, lo),
            };
        }
        Ok(expr)
    }

    fn atom(&mut self) -> Result<Expr, Diagnostic> {
        let token = self.peek().clone();
        match &token.tok {
            Tok::Int(value) => {
                self.bump();
                // `5:8` is a sized literal; a `:` followed by anything
                // else is not ours to take.
                if self.is_sym(":") && matches!(self.peek_at(1).tok, Tok::Int(_) | Tok::Ident(_)) {
                    self.bump();
                    let width = self.width_atom()?;
                    return Ok(Expr {
                        span: token.span.to(width.span()),
                        kind: ExprKind::Lit(*value, Some(width)),
                    });
                }
                Ok(Expr {
                    span: token.span,
                    kind: ExprKind::Lit(*value, None),
                })
            }
            Tok::Sym("(") => {
                self.bump();
                let inner = self.expr()?;
                let end = self.expect_sym(")")?;
                Ok(Expr {
                    span: token.span.to(end),
                    kind: inner.kind,
                })
            }
            Tok::Ident(name) => {
                let cast = match name.as_str() {
                    "zext" => Some(CastKind::Zext),
                    "sext" => Some(CastKind::Sext),
                    "trunc" => Some(CastKind::Trunc),
                    _ => None,
                };
                if let Some(kind) = cast {
                    self.bump();
                    self.expect_sym("<")?;
                    let width = self.width_expr()?;
                    self.expect_sym(">")?;
                    self.expect_sym("(")?;
                    let inner = self.expr()?;
                    let end = self.expect_sym(")")?;
                    return Ok(Expr {
                        span: token.span.to(end),
                        kind: ExprKind::Cast(kind, width, Box::new(inner)),
                    });
                }
                let builtin = match name.as_str() {
                    "carry" => Some(Builtin::Carry),
                    "scarry" => Some(Builtin::SCarry),
                    "sborrow" => Some(Builtin::SBorrow),
                    _ => None,
                };
                let builtin = builtin.filter(|_| matches!(self.peek_at(1).tok, Tok::Sym("(")));
                if let Some(builtin) = builtin {
                    self.bump();
                    self.expect_sym("(")?;
                    let mut args = Vec::new();
                    if !self.is_sym(")") {
                        loop {
                            args.push(self.expr()?);
                            if !self.eat_sym(",") {
                                break;
                            }
                        }
                    }
                    let end = self.expect_sym(")")?;
                    return Ok(Expr {
                        span: token.span.to(end),
                        kind: ExprKind::Call(builtin, args),
                    });
                }
                let ident = self.ident()?;
                Ok(Expr {
                    span: ident.span,
                    kind: ExprKind::Name(ident),
                })
            }
            other => error(
                token.span,
                format!("expected an expression, found {}", Self::describe(other)),
            ),
        }
    }
}

/// Parse a whole spec. The first syntax error is reported.
pub fn parse(source: &str) -> Result<Spec, Diagnostic> {
    let tokens = lex(source)?;
    let mut parser = Parser { tokens, at: 0 };
    parser.spec()
}
