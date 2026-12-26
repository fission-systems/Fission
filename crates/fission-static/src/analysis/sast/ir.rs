//! Language-neutral source IR for the SAST engine.
//!
//! Frontends parse one language into this tree; the taint and check engine
//! never sees language syntax, only functions, statements and expressions.
//! Adding a language means implementing a frontend, not a check.

use serde::Serialize;

/// Source language of a unit. `Binary` marks facts that came from a lifted
/// binary rather than a source frontend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    C,
    Cpp,
    Rust,
    Python,
    Binary,
}

impl Language {
    pub fn from_extension(extension: &str) -> Option<Self> {
        match extension.to_ascii_lowercase().as_str() {
            "c" | "h" => Some(Self::C),
            "cc" | "cpp" | "cxx" | "c++" | "hh" | "hpp" | "hxx" => Some(Self::Cpp),
            "rs" => Some(Self::Rust),
            "py" | "pyi" => Some(Self::Python),
            _ => None,
        }
    }

    pub fn from_cli(text: &str) -> Option<Self> {
        match text.to_ascii_lowercase().as_str() {
            "c" => Some(Self::C),
            "cpp" | "c++" | "cxx" => Some(Self::Cpp),
            "rust" | "rs" => Some(Self::Rust),
            "python" | "py" => Some(Self::Python),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Rust => "rust",
            Self::Python => "python",
            Self::Binary => "binary",
        }
    }
}

/// A location in a source file. Lines and columns are 1-based; columns are
/// byte columns, matching how editors and SARIF regions count ASCII source.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Span {
    pub file: String,
    pub start_line: u32,
    pub start_column: u32,
    pub end_line: u32,
    pub end_column: u32,
}

impl Span {
    pub fn point(file: impl Into<String>, line: u32, column: u32) -> Self {
        Self {
            file: file.into(),
            start_line: line,
            start_column: column,
            end_line: line,
            end_column: column,
        }
    }

    pub fn join(&self, other: &Self) -> Self {
        if self.start_line == other.start_line {
            Self {
                file: self.file.clone(),
                start_line: self.start_line,
                start_column: self.start_column.min(other.start_column),
                end_line: other.end_line.max(self.end_line),
                end_column: if self.end_line >= other.end_line {
                    self.end_column.max(other.end_column)
                } else {
                    other.end_column
                },
            }
        } else if (self.start_line, self.start_column) <= (other.start_line, other.start_column) {
            Self {
                file: self.file.clone(),
                start_line: self.start_line,
                start_column: self.start_column,
                end_line: other.end_line.max(self.end_line),
                end_column: if other.end_line >= self.end_line {
                    other.end_column
                } else {
                    self.end_column
                },
            }
        } else {
            other.join(self)
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Unit {
    pub path: String,
    pub language: Language,
    pub functions: Vec<Function>,
    pub parse_warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Function {
    pub name: String,
    pub params: Vec<Param>,
    pub return_type: Option<String>,
    pub span: Span,
    pub body: Vec<Stmt>,
}

impl Function {
    /// The bare function name used to match source functions against binary
    /// symbols: the last path segment, with C++ qualification removed.
    pub fn plain_name(&self) -> &str {
        let name = self.name.rsplit("::").next().unwrap_or(&self.name);
        name.rsplit('.').next().unwrap_or(name)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Param {
    pub name: String,
    pub type_name: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    Block(Vec<Stmt>),
    Decl {
        name: String,
        type_name: Option<String>,
        /// `None` is not an array; `Some(Some(n))` has a known element
        /// count; `Some(None)` is an array whose length is not a constant.
        array: Option<Option<u64>>,
        init: Option<Expr>,
        span: Span,
    },
    Assign {
        target: Expr,
        value: Expr,
        /// `=` or a compound assignment operator such as `+=`.
        op: String,
        span: Span,
    },
    Expr {
        expr: Expr,
        span: Span,
    },
    Return {
        value: Option<Expr>,
        span: Span,
    },
    If {
        cond: Expr,
        then_branch: Box<Stmt>,
        else_branch: Option<Box<Stmt>>,
        span: Span,
    },
    While {
        cond: Expr,
        body: Box<Stmt>,
        span: Span,
    },
    For {
        init: Option<Box<Stmt>>,
        cond: Option<Expr>,
        update: Option<Box<Stmt>>,
        body: Box<Stmt>,
        span: Span,
    },
    Switch {
        expr: Expr,
        body: Box<Stmt>,
        span: Span,
    },
    Break(Span),
    Continue(Span),
    Empty(Span),
    Unparsed(Span),
}

impl Stmt {
    pub fn span(&self) -> &Span {
        match self {
            Self::Block(items) => items.first().map_or_else(
                || unreachable!("block spans are attached to statements inside"),
                Stmt::span,
            ),
            Self::Decl { span, .. }
            | Self::Assign { span, .. }
            | Self::Expr { span, .. }
            | Self::Return { span, .. }
            | Self::If { span, .. }
            | Self::While { span, .. }
            | Self::For { span, .. }
            | Self::Switch { span, .. }
            | Self::Break(span)
            | Self::Continue(span)
            | Self::Empty(span)
            | Self::Unparsed(span) => span,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

impl Expr {
    pub fn new(kind: ExprKind, span: Span) -> Self {
        Self { kind, span }
    }

    pub fn unknown(span: Span) -> Self {
        Self {
            kind: ExprKind::Unknown,
            span,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ExprKind {
    StringLiteral(String),
    InterpolatedString(String),
    CharLiteral(String),
    Number(i64),
    Float(String),
    Bool(bool),
    Ident(String),
    Call {
        callee: String,
        args: Vec<Expr>,
        /// Receiver of a chained/method call (`receiver.method(args)` when
        /// the receiver is itself a call or other non-name expression).
        receiver: Option<Box<Expr>>,
    },
    Unary {
        op: String,
        expr: Box<Expr>,
    },
    Binary {
        op: String,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Member {
        base: Box<Expr>,
        field: String,
        /// `->`/`::`/`.` spelling; kept only for display.
        operator: String,
    },
    Index {
        base: Box<Expr>,
        index: Box<Expr>,
    },
    Cast {
        type_name: String,
        expr: Box<Expr>,
    },
    Conditional {
        cond: Box<Expr>,
        then_expr: Box<Expr>,
        else_expr: Box<Expr>,
    },
    Unknown,
}

/// A parse warning that does not stop analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseWarning {
    pub file: String,
    pub line: u32,
    pub message: String,
}
