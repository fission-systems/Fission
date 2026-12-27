//! Strict minimal-C subset frontend targeting [`SemanticModule`].
//!
//! Unlike SAST's tolerant best-effort parser, every unsupported token, type,
//! preprocessor directive, pointer, array, float, or ambiguous narrowing cast
//! emits a structured [`Diagnostic`] and fails compilation immediately.
//!
//! Supported MVP subset:
//! - Types: `void`, `bool`/`_Bool`, `int8_t`/`signed char`, `uint8_t`/`unsigned char`,
//!   `int16_t`/`short`, `uint16_t`/`unsigned short`, `int32_t`/`int`,
//!   `uint32_t`/`unsigned`/`unsigned int`, `int64_t`/`long`/`long long`,
//!   `uint64_t`/`unsigned long`/`unsigned long long`.
//! - Control flow: `if`/`else`, `while`, `for`, `break`, `continue`, `return`, blocks.
//! - Expressions: integer/bool literals (with `u`/`l`/`ll`/`ull` suffixes),
//!   arithmetic/bitwise/shift/comparison/logical ops, unary `- + ! ~`, explicit
//!   casts, ternary `?:`, direct scalar function calls (including recursion).

use std::collections::BTreeMap;

use crate::diagnostic::{CompilerError, Diagnostic, Span};
use crate::semantic_ir::{
    BinOp, BlockId, ScalarType, SemanticBlock, SemanticContract, SemanticFunction, SemanticModule,
    SemanticOp, SemanticParam, SemanticTerminator, UnOp, ValueId, validate_module,
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Ident(String),
    Int { value: u64, ty: ScalarType },
    Kw(&'static str),
    Punct(&'static str),
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokKind,
    span: Span,
}

const KEYWORDS: &[&str] = &[
    "void", "bool", "_Bool", "char", "short", "int", "long", "signed", "unsigned", "int8_t",
    "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t", "int64_t", "uint64_t", "if", "else",
    "while", "for", "break", "continue", "return", "true", "false",
];

fn tokenize(file: &str, src: &str) -> Result<Vec<Token>, CompilerError> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1u32;
    let mut col = 1u32;
    let mut tokens = Vec::new();

    let err = |code: &str, msg: String, line: u32, col: u32| {
        CompilerError::single(Diagnostic::error(code, msg, Span::new(file, line, col)))
    };

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            i += 1;
            line += 1;
            col = 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            col += 1;
            continue;
        }
        // Line comment
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
                col += 1;
            }
            continue;
        }
        // Block comment
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start_line = line;
            let start_col = col;
            i += 2;
            col += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    col += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                i += 1;
            }
            if !closed {
                return Err(err(
                    "C_UNCLOSED_COMMENT",
                    "unterminated block comment".to_string(),
                    start_line,
                    start_col,
                ));
            }
            continue;
        }
        if b == b'#' {
            return Err(err(
                "C_UNSUPPORTED_PREPROC",
                "preprocessor directives are not supported in the COMP-01 strict C subset"
                    .to_string(),
                line,
                col,
            ));
        }
        let span = Span::new(file, line, col);
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
                col += 1;
            }
            let word = &src[start..i];
            let kind = if let Some(&kw) = KEYWORDS.iter().find(|&&kw| kw == word) {
                TokKind::Kw(kw)
            } else {
                TokKind::Ident(word.to_string())
            };
            tokens.push(Token { kind, span });
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            let start_col = col;
            let radix = if b == b'0' && matches!(bytes.get(i + 1), Some(b'x' | b'X')) {
                i += 2;
                col += 2;
                16u32
            } else if b == b'0' && matches!(bytes.get(i + 1), Some(b'b' | b'B')) {
                i += 2;
                col += 2;
                2u32
            } else {
                10u32
            };
            let digits_start = i;
            while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                let ch = bytes[i];
                if radix == 16 && ch.is_ascii_hexdigit() {
                    i += 1;
                    col += 1;
                } else if radix == 2 && matches!(ch, b'0' | b'1') {
                    i += 1;
                    col += 1;
                } else if radix == 10 && ch.is_ascii_digit() {
                    i += 1;
                    col += 1;
                } else if ch == b'.' {
                    break;
                } else {
                    break;
                }
            }
            if bytes.get(i) == Some(&b'.') {
                return Err(err(
                    "C_UNSUPPORTED_FLOAT",
                    "floating-point literals are not supported in COMP-01".to_string(),
                    line,
                    start_col,
                ));
            }
            let digits = &src[digits_start..i];
            if digits.is_empty() {
                return Err(err(
                    "C_BAD_LITERAL",
                    format!("invalid integer literal `{}`", &src[start..i]),
                    line,
                    start_col,
                ));
            }
            let value = u64::from_str_radix(digits, radix).map_err(|_| {
                err(
                    "C_LITERAL_OVERFLOW",
                    format!("integer literal `{digits}` does not fit in 64 bits"),
                    line,
                    start_col,
                )
            })?;
            let suf_start = i;
            while i < bytes.len() && matches!(bytes[i], b'u' | b'U' | b'l' | b'L') {
                i += 1;
                col += 1;
            }
            let suffix = src[suf_start..i].to_ascii_lowercase();
            let unsigned = suffix.contains('u');
            let is_long = suffix.contains('l');
            let ty = match (unsigned, is_long) {
                (true, true) => ScalarType::U64,
                (false, true) => ScalarType::I64,
                (true, false) => {
                    if value <= u32::MAX as u64 {
                        ScalarType::U32
                    } else {
                        ScalarType::U64
                    }
                }
                (false, false) => {
                    if value <= i32::MAX as u64 {
                        ScalarType::I32
                    } else {
                        ScalarType::I64
                    }
                }
            };
            tokens.push(Token {
                kind: TokKind::Int { value, ty },
                span,
            });
            continue;
        }
        // 3-char punctuators
        if i + 3 <= bytes.len()
            && let Some(p) = match &src[i..i + 3] {
                "<<=" => Some("<<="),
                ">>=" => Some(">>="),
                _ => None,
            }
        {
            tokens.push(Token {
                kind: TokKind::Punct(p),
                span,
            });
            i += 3;
            col += 3;
            continue;
        }
        // 2-char punctuators
        if i + 2 <= bytes.len()
            && let Some(p) = match &src[i..i + 2] {
                "==" => Some("=="),
                "!=" => Some("!="),
                "<=" => Some("<="),
                ">=" => Some(">="),
                "<<" => Some("<<"),
                ">>" => Some(">>"),
                "&&" => Some("&&"),
                "||" => Some("||"),
                "+=" => Some("+="),
                "-=" => Some("-="),
                "*=" => Some("*="),
                "/=" => Some("/="),
                "%=" => Some("%="),
                "&=" => Some("&="),
                "|=" => Some("|="),
                "^=" => Some("^="),
                _ => None,
            }
        {
            tokens.push(Token {
                kind: TokKind::Punct(p),
                span,
            });
            i += 2;
            col += 2;
            continue;
        }
        let p = match b {
            b'(' => "(",
            b')' => ")",
            b'{' => "{",
            b'}' => "}",
            b';' => ";",
            b',' => ",",
            b'=' => "=",
            b'+' => "+",
            b'-' => "-",
            b'*' => "*",
            b'/' => "/",
            b'%' => "%",
            b'&' => "&",
            b'|' => "|",
            b'^' => "^",
            b'~' => "~",
            b'!' => "!",
            b'<' => "<",
            b'>' => ">",
            b'?' => "?",
            b':' => ":",
            other => {
                return Err(err(
                    "C_UNEXPECTED_CHAR",
                    format!("unexpected character `{}`", other as char),
                    line,
                    col,
                ));
            }
        };
        tokens.push(Token {
            kind: TokKind::Punct(p),
            span,
        });
        i += 1;
        col += 1;
    }

    tokens.push(Token {
        kind: TokKind::Eof,
        span: Span::new(file, line, col),
    });
    Ok(tokens)
}

#[derive(Clone)]
struct FnSig {
    params: Vec<ScalarType>,
    ret: ScalarType,
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    sigs: BTreeMap<String, FnSig>,
}

struct FuncBuilder {
    next_val: u32,
    next_block: u32,
    blocks: Vec<SemanticBlock>,
    current: BlockId,
    ops: Vec<SemanticOp>,
    /// Variable name -> current mutable storage cell (represented as a
    /// `ValueId` slot updated via `Copy` ops across statements).
    vars: Vec<BTreeMap<String, (ValueId, ScalarType)>>,
    loops: Vec<(BlockId, BlockId)>, // (continue_target, break_target)
    return_type: ScalarType,
}

impl FuncBuilder {
    fn new(return_type: ScalarType) -> Self {
        Self {
            next_val: 0,
            next_block: 1,
            blocks: Vec::new(),
            current: BlockId(0),
            ops: Vec::new(),
            vars: vec![BTreeMap::new()],
            loops: Vec::new(),
            return_type,
        }
    }

    fn fresh_val(&mut self) -> ValueId {
        let id = ValueId(self.next_val);
        self.next_val += 1;
        id
    }

    fn fresh_block(&mut self) -> BlockId {
        let id = BlockId(self.next_block);
        self.next_block += 1;
        id
    }

    fn seal(&mut self, terminator: SemanticTerminator) {
        let ops = std::mem::take(&mut self.ops);
        self.blocks.push(SemanticBlock {
            id: self.current,
            ops,
            terminator,
        });
    }

    fn start_block(&mut self, id: BlockId) {
        self.current = id;
    }

    fn push_scope(&mut self) {
        self.vars.push(BTreeMap::new());
    }

    fn pop_scope(&mut self) {
        self.vars.pop();
    }

    fn lookup(&self, name: &str) -> Option<(ValueId, ScalarType)> {
        for scope in self.vars.iter().rev() {
            if let Some(&entry) = scope.get(name) {
                return Some(entry);
            }
        }
        None
    }

    fn define_var(&mut self, name: String, slot: ValueId, ty: ScalarType) {
        if let Some(scope) = self.vars.last_mut() {
            scope.insert(name, (slot, ty));
        }
    }

    fn emit_const(&mut self, ty: ScalarType, bits: u64) -> ValueId {
        let dest = self.fresh_val();
        self.ops.push(SemanticOp::Const {
            dest,
            ty,
            bits: ty.truncate_u64(bits),
        });
        dest
    }

    fn emit_copy(&mut self, ty: ScalarType, src: ValueId) -> ValueId {
        let dest = self.fresh_val();
        self.ops.push(SemanticOp::Copy { dest, ty, src });
        dest
    }

    fn emit_cast(
        &mut self,
        src: ValueId,
        from: ScalarType,
        to: ScalarType,
        span: &Span,
    ) -> Result<ValueId, CompilerError> {
        if from == to {
            return Ok(src);
        }
        if to == ScalarType::Bool && from.bits() > 1 {
            return Err(CompilerError::single(Diagnostic::error(
                "C_AMBIGUOUS_BOOL_CAST",
                "narrowing multi-bit integer to bool is ambiguous; compare explicitly with `!= 0`",
                span.clone(),
            )));
        }
        let dest = self.fresh_val();
        self.ops.push(SemanticOp::Cast {
            dest,
            from,
            to,
            src,
        });
        Ok(dest)
    }

    fn ensure_cond_bool(&mut self, val: ValueId, ty: ScalarType, _span: &Span) -> ValueId {
        if ty == ScalarType::Bool {
            return val;
        }
        let zero = self.emit_const(ty, 0);
        let dest = self.fresh_val();
        self.ops.push(SemanticOp::Binary {
            dest,
            ty: ScalarType::Bool,
            kind: BinOp::Ne,
            lhs: val,
            rhs: zero,
        });
        dest
    }
}

/// Compile strict minimal-C source text into a validated [`SemanticModule`].
pub fn compile_c_to_ir(
    file: &str,
    source: &str,
    contract: SemanticContract,
) -> Result<SemanticModule, CompilerError> {
    let tokens = tokenize(file, source)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        sigs: BTreeMap::new(),
    };
    let functions = parser.parse_program()?;
    let module = SemanticModule {
        name: file.to_string(),
        contract,
        functions,
    };
    if let Err(diagnostics) = validate_module(&module) {
        return Err(CompilerError { diagnostics });
    }
    Ok(module)
}

impl Parser {
    fn peek(&self) -> &Token {
        &self.tokens[self.pos]
    }

    fn peek_at(&self, offset: usize) -> Option<&Token> {
        self.tokens.get(self.pos + offset)
    }

    fn bump(&mut self) -> Token {
        let tok = self.tokens[self.pos].clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn eat_punct(&mut self, p: &str) -> bool {
        if matches!(self.peek().kind, TokKind::Punct(actual) if actual == p) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect_punct(&mut self, p: &str) -> Result<Span, CompilerError> {
        let tok = self.bump();
        if matches!(tok.kind, TokKind::Punct(actual) if actual == p) {
            Ok(tok.span)
        } else {
            Err(CompilerError::single(Diagnostic::error(
                "C_EXPECTED_TOKEN",
                format!("expected `{p}`, got {:?}", tok.kind),
                tok.span,
            )))
        }
    }

    fn is_type_start(&self) -> bool {
        matches!(
            self.peek().kind,
            TokKind::Kw(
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
            )
        )
    }

    fn parse_type(&mut self) -> Result<(ScalarType, Span), CompilerError> {
        let first = self.bump();
        let span = first.span.clone();
        let TokKind::Kw(kw) = first.kind else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_EXPECTED_TYPE",
                format!("expected scalar type, got {:?}", first.kind),
                span,
            )));
        };
        let mut ty = match kw {
            "void" => ScalarType::Void,
            "bool" | "_Bool" => ScalarType::Bool,
            "int8_t" => ScalarType::I8,
            "uint8_t" => ScalarType::U8,
            "int16_t" => ScalarType::I16,
            "uint16_t" => ScalarType::U16,
            "int32_t" => ScalarType::I32,
            "uint32_t" => ScalarType::U32,
            "int64_t" => ScalarType::I64,
            "uint64_t" => ScalarType::U64,
            "char" => ScalarType::I8,
            "short" => {
                if matches!(self.peek().kind, TokKind::Kw("int")) {
                    self.bump();
                }
                ScalarType::I16
            }
            "int" => ScalarType::I32,
            "long" => {
                if matches!(self.peek().kind, TokKind::Kw("long")) {
                    self.bump();
                }
                if matches!(self.peek().kind, TokKind::Kw("int")) {
                    self.bump();
                }
                ScalarType::I64
            }
            "signed" => self.parse_signed_suffix(true, &span)?,
            "unsigned" => self.parse_signed_suffix(false, &span)?,
            other => {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_BAD_TYPE",
                    format!("unsupported type `{other}`"),
                    span,
                )));
            }
        };
        if self.eat_punct("*") {
            return Err(CompilerError::single(Diagnostic::error(
                "C_UNSUPPORTED_POINTER",
                "pointer types are not supported in the COMP-01 scalar subset",
                self.peek().span.clone(),
            )));
        }
        // Reject `int a = 0` mis-parsed? No, handled by caller.
        let _ = &mut ty;
        Ok((ty, span))
    }

    fn parse_signed_suffix(
        &mut self,
        signed: bool,
        span: &Span,
    ) -> Result<ScalarType, CompilerError> {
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
        let _ = span;
        Ok(ScalarType::Int { bits, signed })
    }

    fn parse_program(&mut self) -> Result<Vec<SemanticFunction>, CompilerError> {
        let mut functions = Vec::new();
        while !matches!(self.peek().kind, TokKind::Eof) {
            let (ret_ty, fn_span) = self.parse_type()?;
            let name_tok = self.bump();
            let TokKind::Ident(name) = name_tok.kind else {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_EXPECTED_IDENT",
                    format!("expected function name, got {:?}", name_tok.kind),
                    name_tok.span,
                )));
            };
            self.expect_punct("(")?;
            let mut params = Vec::new();
            if !(matches!(self.peek().kind, TokKind::Kw("void"))
                && matches!(self.peek_at(1).map(|t| &t.kind), Some(TokKind::Punct(")"))))
                && !matches!(self.peek().kind, TokKind::Punct(")"))
            {
                loop {
                    let (pty, pspan) = self.parse_type()?;
                    if pty == ScalarType::Void {
                        return Err(CompilerError::single(Diagnostic::error(
                            "C_VOID_PARAM",
                            "parameter cannot have type `void`",
                            pspan,
                        )));
                    }
                    let pname_tok = self.bump();
                    let TokKind::Ident(pname) = pname_tok.kind else {
                        return Err(CompilerError::single(Diagnostic::error(
                            "C_EXPECTED_IDENT",
                            format!("expected parameter name, got {:?}", pname_tok.kind),
                            pname_tok.span,
                        )));
                    };
                    params.push((pname, pty));
                    if !self.eat_punct(",") {
                        break;
                    }
                }
            } else if matches!(self.peek().kind, TokKind::Kw("void")) {
                self.bump();
            }
            self.expect_punct(")")?;
            let sig = FnSig {
                params: params.iter().map(|(_, ty)| *ty).collect(),
                ret: ret_ty,
            };
            self.sigs.insert(name.clone(), sig);

            if self.eat_punct(";") {
                // Forward declaration only.
                continue;
            }
            let mut fb = FuncBuilder::new(ret_ty);
            let mut sem_params = Vec::new();
            for (pname, pty) in params {
                let val = fb.fresh_val();
                fb.define_var(pname.clone(), val, pty);
                sem_params.push(SemanticParam {
                    name: pname,
                    ty: pty,
                    value: val,
                });
            }
            let terminated = self.parse_block(&mut fb)?;
            if !terminated {
                if ret_ty == ScalarType::Void {
                    fb.seal(SemanticTerminator::Return { value: None });
                } else {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_MISSING_RETURN",
                        format!("non-void function `{name}` may fall off end without returning"),
                        fn_span,
                    )));
                }
            }
            functions.push(SemanticFunction {
                name,
                params: sem_params,
                return_type: ret_ty,
                entry: BlockId(0),
                blocks: fb.blocks,
                span: fn_span,
            });
        }
        Ok(functions)
    }

    fn parse_block(&mut self, fb: &mut FuncBuilder) -> Result<bool, CompilerError> {
        self.expect_punct("{")?;
        fb.push_scope();
        let mut terminated = false;
        while !matches!(self.peek().kind, TokKind::Punct("}") | TokKind::Eof) {
            if terminated {
                let span = self.peek().span.clone();
                return Err(CompilerError::single(Diagnostic::error(
                    "C_UNREACHABLE_STMT",
                    "unreachable statement after terminator",
                    span,
                )));
            }
            terminated = self.parse_stmt(fb)?;
        }
        self.expect_punct("}")?;
        fb.pop_scope();
        Ok(terminated)
    }

    fn parse_stmt(&mut self, fb: &mut FuncBuilder) -> Result<bool, CompilerError> {
        if matches!(self.peek().kind, TokKind::Punct("{")) {
            return self.parse_block(fb);
        }
        if self.eat_punct(";") {
            return Ok(false);
        }
        if self.is_type_start() {
            let (ty, span) = self.parse_type()?;
            if ty == ScalarType::Void {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_VOID_VAR",
                    "local variable cannot have type `void`",
                    span,
                )));
            }
            let name_tok = self.bump();
            let TokKind::Ident(name) = name_tok.kind else {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_EXPECTED_IDENT",
                    format!("expected variable name, got {:?}", name_tok.kind),
                    name_tok.span,
                )));
            };
            let init_val = if self.eat_punct("=") {
                let (v, vty) = self.parse_expr(fb)?;
                fb.emit_cast(v, vty, ty, &name_tok.span)?
            } else {
                fb.emit_const(ty, 0)
            };
            let slot = fb.emit_copy(ty, init_val);
            fb.define_var(name, slot, ty);
            self.expect_punct(";")?;
            return Ok(false);
        }
        match self.peek().kind {
            TokKind::Kw("return") => {
                let ret_tok = self.bump();
                let value = if self.eat_punct(";") {
                    None
                } else {
                    let (v, vty) = self.parse_expr(fb)?;
                    let casted = fb.emit_cast(v, vty, fb.return_type, &ret_tok.span)?;
                    self.expect_punct(";")?;
                    Some(casted)
                };
                fb.seal(SemanticTerminator::Return { value });
                Ok(true)
            }
            TokKind::Kw("break") => {
                let tok = self.bump();
                let Some(&(_, break_bb)) = fb.loops.last() else {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_STRAY_BREAK",
                        "`break` outside loop",
                        tok.span,
                    )));
                };
                self.expect_punct(";")?;
                fb.seal(SemanticTerminator::Jump { target: break_bb });
                Ok(true)
            }
            TokKind::Kw("continue") => {
                let tok = self.bump();
                let Some(&(cont_bb, _)) = fb.loops.last() else {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_STRAY_CONTINUE",
                        "`continue` outside loop",
                        tok.span,
                    )));
                };
                self.expect_punct(";")?;
                fb.seal(SemanticTerminator::Jump { target: cont_bb });
                Ok(true)
            }
            TokKind::Kw("if") => {
                let tok = self.bump();
                self.expect_punct("(")?;
                let (cv, cty) = self.parse_expr(fb)?;
                let cond = fb.ensure_cond_bool(cv, cty, &tok.span);
                self.expect_punct(")")?;
                let then_bb = fb.fresh_block();
                let else_bb = fb.fresh_block();
                let has_else = self.peek_after_stmt_is_else();
                let merge_bb = if has_else { fb.fresh_block() } else { else_bb };
                fb.seal(SemanticTerminator::Branch {
                    cond,
                    then_block: then_bb,
                    else_block: else_bb,
                });

                fb.start_block(then_bb);
                let then_term = self.parse_stmt(fb)?;
                if !then_term {
                    fb.seal(SemanticTerminator::Jump { target: merge_bb });
                }

                if matches!(self.peek().kind, TokKind::Kw("else")) {
                    self.bump();
                    fb.start_block(else_bb);
                    let else_term = self.parse_stmt(fb)?;
                    if !else_term {
                        fb.seal(SemanticTerminator::Jump { target: merge_bb });
                    }
                    if then_term && else_term {
                        return Ok(true);
                    }
                    fb.start_block(merge_bb);
                    Ok(false)
                } else {
                    fb.start_block(else_bb);
                    Ok(false)
                }
            }
            TokKind::Kw("while") => {
                let tok = self.bump();
                let cond_bb = fb.fresh_block();
                let body_bb = fb.fresh_block();
                let exit_bb = fb.fresh_block();
                fb.seal(SemanticTerminator::Jump { target: cond_bb });

                fb.start_block(cond_bb);
                self.expect_punct("(")?;
                let (cv, cty) = self.parse_expr(fb)?;
                let cond = fb.ensure_cond_bool(cv, cty, &tok.span);
                self.expect_punct(")")?;
                fb.seal(SemanticTerminator::Branch {
                    cond,
                    then_block: body_bb,
                    else_block: exit_bb,
                });

                fb.loops.push((cond_bb, exit_bb));
                fb.start_block(body_bb);
                let body_term = self.parse_stmt(fb)?;
                fb.loops.pop();
                if !body_term {
                    fb.seal(SemanticTerminator::Jump { target: cond_bb });
                }
                fb.start_block(exit_bb);
                Ok(false)
            }
            TokKind::Kw("for") => {
                let tok = self.bump();
                fb.push_scope();
                self.expect_punct("(")?;
                if !self.eat_punct(";") {
                    if self.is_type_start() {
                        let (ty, span) = self.parse_type()?;
                        let name_tok = self.bump();
                        let TokKind::Ident(name) = name_tok.kind else {
                            return Err(CompilerError::single(Diagnostic::error(
                                "C_EXPECTED_IDENT",
                                "expected loop variable name",
                                name_tok.span,
                            )));
                        };
                        let init_val = if self.eat_punct("=") {
                            let (v, vty) = self.parse_expr(fb)?;
                            fb.emit_cast(v, vty, ty, &span)?
                        } else {
                            fb.emit_const(ty, 0)
                        };
                        let slot = fb.emit_copy(ty, init_val);
                        fb.define_var(name, slot, ty);
                    } else {
                        let _ = self.parse_expr(fb)?;
                    }
                    self.expect_punct(";")?;
                }
                let cond_bb = fb.fresh_block();
                let body_bb = fb.fresh_block();
                let step_bb = fb.fresh_block();
                let exit_bb = fb.fresh_block();
                fb.seal(SemanticTerminator::Jump { target: cond_bb });

                fb.start_block(cond_bb);
                let cond = if self.eat_punct(";") {
                    fb.emit_const(ScalarType::Bool, 1)
                } else {
                    let (cv, cty) = self.parse_expr(fb)?;
                    self.expect_punct(";")?;
                    fb.ensure_cond_bool(cv, cty, &tok.span)
                };
                fb.seal(SemanticTerminator::Branch {
                    cond,
                    then_block: body_bb,
                    else_block: exit_bb,
                });

                // Save step tokens by recording slice position; parse step after body.
                let step_start = self.pos;
                let mut depth = 0usize;
                while self.pos < self.tokens.len() {
                    match self.peek().kind {
                        TokKind::Punct("(") => {
                            depth += 1;
                            self.bump();
                        }
                        TokKind::Punct(")") if depth == 0 => break,
                        TokKind::Punct(")") => {
                            depth -= 1;
                            self.bump();
                        }
                        TokKind::Eof => break,
                        _ => {
                            self.bump();
                        }
                    }
                }
                let step_end = self.pos;
                self.expect_punct(")")?;

                fb.loops.push((step_bb, exit_bb));
                fb.start_block(body_bb);
                let body_term = self.parse_stmt(fb)?;
                fb.loops.pop();
                if !body_term {
                    fb.seal(SemanticTerminator::Jump { target: step_bb });
                }

                let after_body = self.pos;
                fb.start_block(step_bb);
                if step_start < step_end {
                    self.pos = step_start;
                    let _ = self.parse_expr(fb)?;
                }
                self.pos = after_body;
                fb.seal(SemanticTerminator::Jump { target: cond_bb });
                fb.start_block(exit_bb);
                fb.pop_scope();
                Ok(false)
            }
            _ => {
                let _ = self.parse_expr(fb)?;
                self.expect_punct(";")?;
                Ok(false)
            }
        }
    }

    fn peek_after_stmt_is_else(&self) -> bool {
        let mut p = self.pos;
        let mut brace_depth = 0usize;
        let mut paren_depth = 0usize;
        let mut started = false;
        while p < self.tokens.len() {
            match self.tokens[p].kind {
                TokKind::Punct("{") => {
                    brace_depth += 1;
                    started = true;
                }
                TokKind::Punct("}") if brace_depth > 0 => {
                    brace_depth -= 1;
                    if brace_depth == 0 && paren_depth == 0 {
                        return matches!(
                            self.tokens.get(p + 1).map(|t| &t.kind),
                            Some(TokKind::Kw("else"))
                        );
                    }
                }
                TokKind::Punct("(") => paren_depth += 1,
                TokKind::Punct(")") if paren_depth > 0 => paren_depth -= 1,
                TokKind::Punct(";") if brace_depth == 0 && paren_depth == 0 && started => {
                    return matches!(
                        self.tokens.get(p + 1).map(|t| &t.kind),
                        Some(TokKind::Kw("else"))
                    );
                }
                TokKind::Punct(";") if brace_depth == 0 && paren_depth == 0 => {
                    return matches!(
                        self.tokens.get(p + 1).map(|t| &t.kind),
                        Some(TokKind::Kw("else"))
                    );
                }
                TokKind::Eof => return false,
                _ => started = true,
            }
            p += 1;
        }
        false
    }

    fn parse_expr(&mut self, fb: &mut FuncBuilder) -> Result<(ValueId, ScalarType), CompilerError> {
        // Assignment (`ident op= expr`)
        if let TokKind::Ident(name) = self.peek().kind.clone()
            && let Some(op_str) = match self.peek_at(1).map(|t| &t.kind) {
                Some(TokKind::Punct(p))
                    if matches!(
                        *p,
                        "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>="
                    ) =>
                {
                    Some(*p)
                }
                _ => None,
            }
        {
            let tok = self.bump();
            self.bump();
            let Some((slot, var_ty)) = fb.lookup(&name) else {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_UNKNOWN_VAR",
                    format!("assignment to undefined variable `{name}`"),
                    tok.span,
                )));
            };
            let (rhs, rhs_ty) = self.parse_expr(fb)?;
            let rhs = fb.emit_cast(rhs, rhs_ty, var_ty, &tok.span)?;
            let new_val = if op_str == "=" {
                rhs
            } else {
                let kind = match op_str {
                    "+=" => BinOp::Add,
                    "-=" => BinOp::Sub,
                    "*=" => BinOp::Mul,
                    "/=" => {
                        if var_ty.is_signed() {
                            BinOp::SDiv
                        } else {
                            BinOp::UDiv
                        }
                    }
                    "%=" => {
                        if var_ty.is_signed() {
                            BinOp::SRem
                        } else {
                            BinOp::URem
                        }
                    }
                    "&=" => BinOp::And,
                    "|=" => BinOp::Or,
                    "^=" => BinOp::Xor,
                    "<<=" => BinOp::Shl,
                    ">>=" => {
                        if var_ty.is_signed() {
                            BinOp::AShr
                        } else {
                            BinOp::LShr
                        }
                    }
                    _ => unreachable!(),
                };
                let dest = fb.fresh_val();
                fb.ops.push(SemanticOp::Binary {
                    dest,
                    ty: var_ty,
                    kind,
                    lhs: slot,
                    rhs,
                });
                dest
            };
            fb.ops.push(SemanticOp::Copy {
                dest: slot,
                ty: var_ty,
                src: new_val,
            });
            return Ok((slot, var_ty));
        }
        self.parse_ternary(fb)
    }

    fn parse_ternary(
        &mut self,
        fb: &mut FuncBuilder,
    ) -> Result<(ValueId, ScalarType), CompilerError> {
        let (c, cty) = self.parse_logical_or(fb)?;
        if self.eat_punct("?") {
            let span = self.peek().span.clone();
            let cond = fb.ensure_cond_bool(c, cty, &span);
            // Lower `c ? t : f` via CFG branches so only the selected arm is
            // evaluated (preserving C short-circuit and fault semantics).
            let then_bb = fb.fresh_block();
            let else_bb = fb.fresh_block();
            let merge_bb = fb.fresh_block();
            let slot = fb.fresh_val();

            // Pre-declare the merge slot type after parsing `then`? We know
            // `common` only after both arms are parsed, so reserve ops safely
            // by evaluating each arm into its own block and patching the
            // initial slot type with an explicit placeholder removed if needed.
            // Actually, allocate a typed slot per arm and cast in merge? Even
            // simpler: parse `then` and `else` into fresh temporary block
            // contexts so we know `common` before emitting the branch's slot!
            let caller_ops = std::mem::take(&mut fb.ops);
            let caller_block = fb.current;
            let caller_blocks_len = fb.blocks.len();

            fb.start_block(then_bb);
            let (tv, tty) = self.parse_expr(fb)?;
            self.expect_punct(":")?;
            let then_end_block = fb.current;
            let then_ops = std::mem::take(&mut fb.ops);
            let then_blocks: Vec<SemanticBlock> = fb.blocks.drain(caller_blocks_len..).collect();

            fb.start_block(else_bb);
            let (fv, fty) = self.parse_ternary(fb)?;
            let else_end_block = fb.current;
            let else_ops = std::mem::take(&mut fb.ops);
            let else_blocks: Vec<SemanticBlock> = fb.blocks.drain(caller_blocks_len..).collect();

            let common = common_int_type(tty, fty);

            // Restore caller block, initialize the result slot, and branch.
            fb.ops = caller_ops;
            fb.start_block(caller_block);
            let zero = fb.emit_const(common, 0);
            fb.ops.push(SemanticOp::Copy {
                dest: slot,
                ty: common,
                src: zero,
            });
            fb.seal(SemanticTerminator::Branch {
                cond,
                then_block: then_bb,
                else_block: else_bb,
            });

            // Emit `then` arm and jump to merge.
            fb.blocks.extend(then_blocks);
            fb.start_block(then_end_block);
            fb.ops = then_ops;
            let tv_cast = fb.emit_cast(tv, tty, common, &span)?;
            fb.ops.push(SemanticOp::Copy {
                dest: slot,
                ty: common,
                src: tv_cast,
            });
            fb.seal(SemanticTerminator::Jump { target: merge_bb });

            // Emit `else` arm and jump to merge.
            fb.blocks.extend(else_blocks);
            fb.start_block(else_end_block);
            fb.ops = else_ops;
            let fv_cast = fb.emit_cast(fv, fty, common, &span)?;
            fb.ops.push(SemanticOp::Copy {
                dest: slot,
                ty: common,
                src: fv_cast,
            });
            fb.seal(SemanticTerminator::Jump { target: merge_bb });

            fb.start_block(merge_bb);
            Ok((slot, common))
        } else {
            Ok((c, cty))
        }
    }

    fn parse_logical_or(
        &mut self,
        fb: &mut FuncBuilder,
    ) -> Result<(ValueId, ScalarType), CompilerError> {
        let (mut lhs, mut lty) = self.parse_logical_and(fb)?;
        while self.eat_punct("||") {
            let span = self.peek().span.clone();
            let lb = fb.ensure_cond_bool(lhs, lty, &span);
            // Short-circuit `lhs || rhs`: skip evaluating `rhs` when `lhs` is true.
            let short_bb = fb.fresh_block();
            let rhs_bb = fb.fresh_block();
            let merge_bb = fb.fresh_block();
            let init_true = fb.emit_const(ScalarType::Bool, 1);
            let slot = fb.emit_copy(ScalarType::Bool, init_true);
            fb.seal(SemanticTerminator::Branch {
                cond: lb,
                then_block: short_bb,
                else_block: rhs_bb,
            });

            fb.start_block(short_bb);
            let t_const = fb.emit_const(ScalarType::Bool, 1);
            fb.ops.push(SemanticOp::Copy {
                dest: slot,
                ty: ScalarType::Bool,
                src: t_const,
            });
            fb.seal(SemanticTerminator::Jump { target: merge_bb });

            fb.start_block(rhs_bb);
            let (rhs, rty) = self.parse_logical_and(fb)?;
            let rb = fb.ensure_cond_bool(rhs, rty, &span);
            fb.ops.push(SemanticOp::Copy {
                dest: slot,
                ty: ScalarType::Bool,
                src: rb,
            });
            fb.seal(SemanticTerminator::Jump { target: merge_bb });

            fb.start_block(merge_bb);
            lhs = slot;
            lty = ScalarType::Bool;
        }
        Ok((lhs, lty))
    }

    fn parse_logical_and(
        &mut self,
        fb: &mut FuncBuilder,
    ) -> Result<(ValueId, ScalarType), CompilerError> {
        let (mut lhs, mut lty) = self.parse_bitor(fb)?;
        while self.eat_punct("&&") {
            let span = self.peek().span.clone();
            let lb = fb.ensure_cond_bool(lhs, lty, &span);
            // Short-circuit `lhs && rhs`: skip evaluating `rhs` when `lhs` is false.
            let rhs_bb = fb.fresh_block();
            let short_bb = fb.fresh_block();
            let merge_bb = fb.fresh_block();
            let init_false = fb.emit_const(ScalarType::Bool, 0);
            let slot = fb.emit_copy(ScalarType::Bool, init_false);
            fb.seal(SemanticTerminator::Branch {
                cond: lb,
                then_block: rhs_bb,
                else_block: short_bb,
            });

            fb.start_block(rhs_bb);
            let (rhs, rty) = self.parse_bitor(fb)?;
            let rb = fb.ensure_cond_bool(rhs, rty, &span);
            fb.ops.push(SemanticOp::Copy {
                dest: slot,
                ty: ScalarType::Bool,
                src: rb,
            });
            fb.seal(SemanticTerminator::Jump { target: merge_bb });

            fb.start_block(short_bb);
            let f_const = fb.emit_const(ScalarType::Bool, 0);
            fb.ops.push(SemanticOp::Copy {
                dest: slot,
                ty: ScalarType::Bool,
                src: f_const,
            });
            fb.seal(SemanticTerminator::Jump { target: merge_bb });

            fb.start_block(merge_bb);
            lhs = slot;
            lty = ScalarType::Bool;
        }
        Ok((lhs, lty))
    }

    fn parse_bitor(
        &mut self,
        fb: &mut FuncBuilder,
    ) -> Result<(ValueId, ScalarType), CompilerError> {
        let (mut lhs, mut lty) = self.parse_bitxor(fb)?;
        while self.eat_punct("|") {
            let span = self.peek().span.clone();
            let (rhs, rty) = self.parse_bitxor(fb)?;
            let (v, ty) = emit_int_binop(fb, BinOp::Or, lhs, lty, rhs, rty, &span)?;
            lhs = v;
            lty = ty;
        }
        Ok((lhs, lty))
    }

    fn parse_bitxor(
        &mut self,
        fb: &mut FuncBuilder,
    ) -> Result<(ValueId, ScalarType), CompilerError> {
        let (mut lhs, mut lty) = self.parse_bitand(fb)?;
        while self.eat_punct("^") {
            let span = self.peek().span.clone();
            let (rhs, rty) = self.parse_bitand(fb)?;
            let (v, ty) = emit_int_binop(fb, BinOp::Xor, lhs, lty, rhs, rty, &span)?;
            lhs = v;
            lty = ty;
        }
        Ok((lhs, lty))
    }

    fn parse_bitand(
        &mut self,
        fb: &mut FuncBuilder,
    ) -> Result<(ValueId, ScalarType), CompilerError> {
        let (mut lhs, mut lty) = self.parse_equality(fb)?;
        while self.eat_punct("&") {
            let span = self.peek().span.clone();
            let (rhs, rty) = self.parse_equality(fb)?;
            let (v, ty) = emit_int_binop(fb, BinOp::And, lhs, lty, rhs, rty, &span)?;
            lhs = v;
            lty = ty;
        }
        Ok((lhs, lty))
    }

    fn parse_equality(
        &mut self,
        fb: &mut FuncBuilder,
    ) -> Result<(ValueId, ScalarType), CompilerError> {
        let (mut lhs, mut lty) = self.parse_relational(fb)?;
        loop {
            let op = if self.eat_punct("==") {
                BinOp::Eq
            } else if self.eat_punct("!=") {
                BinOp::Ne
            } else {
                break;
            };
            let span = self.peek().span.clone();
            let (rhs, rty) = self.parse_relational(fb)?;
            let common = common_int_type(lty, rty);
            let l = fb.emit_cast(lhs, lty, common, &span)?;
            let r = fb.emit_cast(rhs, rty, common, &span)?;
            let dest = fb.fresh_val();
            fb.ops.push(SemanticOp::Binary {
                dest,
                ty: ScalarType::Bool,
                kind: op,
                lhs: l,
                rhs: r,
            });
            lhs = dest;
            lty = ScalarType::Bool;
        }
        Ok((lhs, lty))
    }

    fn parse_relational(
        &mut self,
        fb: &mut FuncBuilder,
    ) -> Result<(ValueId, ScalarType), CompilerError> {
        let (mut lhs, mut lty) = self.parse_shift(fb)?;
        loop {
            let (op_tok, swap) = if self.eat_punct("<") {
                ("<", false)
            } else if self.eat_punct("<=") {
                ("<=", false)
            } else if self.eat_punct(">") {
                ("<", true)
            } else if self.eat_punct(">=") {
                ("<=", true)
            } else {
                break;
            };
            let span = self.peek().span.clone();
            let (rhs, rty) = self.parse_shift(fb)?;
            let common = common_int_type(lty, rty);
            let l = fb.emit_cast(lhs, lty, common, &span)?;
            let r = fb.emit_cast(rhs, rty, common, &span)?;
            let (a, b) = if swap { (r, l) } else { (l, r) };
            let kind = match (op_tok, common.is_signed()) {
                ("<", true) => BinOp::SLt,
                ("<", false) => BinOp::ULt,
                ("<=", true) => BinOp::SLe,
                ("<=", false) => BinOp::ULe,
                _ => unreachable!(),
            };
            let dest = fb.fresh_val();
            fb.ops.push(SemanticOp::Binary {
                dest,
                ty: ScalarType::Bool,
                kind,
                lhs: a,
                rhs: b,
            });
            lhs = dest;
            lty = ScalarType::Bool;
        }
        Ok((lhs, lty))
    }

    fn parse_shift(
        &mut self,
        fb: &mut FuncBuilder,
    ) -> Result<(ValueId, ScalarType), CompilerError> {
        let (mut lhs, mut lty) = self.parse_add(fb)?;
        loop {
            let is_left = if self.eat_punct("<<") {
                true
            } else if self.eat_punct(">>") {
                false
            } else {
                break;
            };
            let span = self.peek().span.clone();
            let (rhs, rty) = self.parse_add(fb)?;
            let kind = if is_left {
                BinOp::Shl
            } else if lty.is_signed() {
                BinOp::AShr
            } else {
                BinOp::LShr
            };
            let (v, ty) = emit_int_binop(fb, kind, lhs, lty, rhs, rty, &span)?;
            lhs = v;
            lty = ty;
        }
        Ok((lhs, lty))
    }

    fn parse_add(&mut self, fb: &mut FuncBuilder) -> Result<(ValueId, ScalarType), CompilerError> {
        let (mut lhs, mut lty) = self.parse_mul(fb)?;
        loop {
            let kind = if self.eat_punct("+") {
                BinOp::Add
            } else if self.eat_punct("-") {
                BinOp::Sub
            } else {
                break;
            };
            let span = self.peek().span.clone();
            let (rhs, rty) = self.parse_mul(fb)?;
            let (v, ty) = emit_int_binop(fb, kind, lhs, lty, rhs, rty, &span)?;
            lhs = v;
            lty = ty;
        }
        Ok((lhs, lty))
    }

    fn parse_mul(&mut self, fb: &mut FuncBuilder) -> Result<(ValueId, ScalarType), CompilerError> {
        let (mut lhs, mut lty) = self.parse_unary(fb)?;
        loop {
            let op_sym = if self.eat_punct("*") {
                "*"
            } else if self.eat_punct("/") {
                "/"
            } else if self.eat_punct("%") {
                "%"
            } else {
                break;
            };
            let span = self.peek().span.clone();
            let (rhs, rty) = self.parse_unary(fb)?;
            let common = common_int_type(lty, rty);
            let kind = match (op_sym, common.is_signed()) {
                ("*", _) => BinOp::Mul,
                ("/", true) => BinOp::SDiv,
                ("/", false) => BinOp::UDiv,
                ("%", true) => BinOp::SRem,
                ("%", false) => BinOp::URem,
                _ => unreachable!(),
            };
            let (v, ty) = emit_int_binop(fb, kind, lhs, lty, rhs, rty, &span)?;
            lhs = v;
            lty = ty;
        }
        Ok((lhs, lty))
    }

    fn parse_unary(
        &mut self,
        fb: &mut FuncBuilder,
    ) -> Result<(ValueId, ScalarType), CompilerError> {
        // Explicit cast: `(type) expr`
        if matches!(self.peek().kind, TokKind::Punct("("))
            && let Some(next) = self.peek_at(1)
            && matches!(
                next.kind,
                TokKind::Kw(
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
                )
            )
        {
            let span = self.bump().span;
            let (target_ty, _) = self.parse_type()?;
            self.expect_punct(")")?;
            let (v, vty) = self.parse_unary(fb)?;
            let casted = fb.emit_cast(v, vty, target_ty, &span)?;
            return Ok((casted, target_ty));
        }
        if self.eat_punct("-") {
            let (v, ty) = self.parse_unary(fb)?;
            let dest = fb.fresh_val();
            fb.ops.push(SemanticOp::Unary {
                dest,
                ty,
                kind: UnOp::Neg,
                src: v,
            });
            return Ok((dest, ty));
        }
        if self.eat_punct("+") {
            return self.parse_unary(fb);
        }
        if self.eat_punct("~") {
            let (v, ty) = self.parse_unary(fb)?;
            let dest = fb.fresh_val();
            fb.ops.push(SemanticOp::Unary {
                dest,
                ty,
                kind: UnOp::BitNot,
                src: v,
            });
            return Ok((dest, ty));
        }
        if self.eat_punct("!") {
            let span = self.peek().span.clone();
            let (v, ty) = self.parse_unary(fb)?;
            let b = fb.ensure_cond_bool(v, ty, &span);
            let dest = fb.fresh_val();
            fb.ops.push(SemanticOp::Unary {
                dest,
                ty: ScalarType::Bool,
                kind: UnOp::BoolNot,
                src: b,
            });
            return Ok((dest, ScalarType::Bool));
        }
        self.parse_primary(fb)
    }

    fn parse_primary(
        &mut self,
        fb: &mut FuncBuilder,
    ) -> Result<(ValueId, ScalarType), CompilerError> {
        let tok = self.bump();
        match tok.kind {
            TokKind::Int { value, ty } => Ok((fb.emit_const(ty, value), ty)),
            TokKind::Kw("true") => Ok((fb.emit_const(ScalarType::Bool, 1), ScalarType::Bool)),
            TokKind::Kw("false") => Ok((fb.emit_const(ScalarType::Bool, 0), ScalarType::Bool)),
            TokKind::Punct("(") => {
                let res = self.parse_expr(fb)?;
                self.expect_punct(")")?;
                Ok(res)
            }
            TokKind::Ident(name) => {
                if self.eat_punct("(") {
                    let mut raw_args = Vec::new();
                    if !matches!(self.peek().kind, TokKind::Punct(")")) {
                        loop {
                            raw_args.push(self.parse_expr(fb)?);
                            if !self.eat_punct(",") {
                                break;
                            }
                        }
                    }
                    self.expect_punct(")")?;
                    let Some(sig) = self.sigs.get(&name).cloned() else {
                        return Err(CompilerError::single(Diagnostic::error(
                            "C_UNKNOWN_CALLEE",
                            format!("call to undeclared function `{name}`"),
                            tok.span,
                        )));
                    };
                    if raw_args.len() != sig.params.len() {
                        return Err(CompilerError::single(Diagnostic::error(
                            "C_ARITY_MISMATCH",
                            format!(
                                "call to `{name}` expected {} args, got {}",
                                sig.params.len(),
                                raw_args.len()
                            ),
                            tok.span,
                        )));
                    }
                    let mut args = Vec::with_capacity(raw_args.len());
                    for ((v, vty), &pty) in raw_args.into_iter().zip(sig.params.iter()) {
                        args.push(fb.emit_cast(v, vty, pty, &tok.span)?);
                    }
                    let dest = if sig.ret == ScalarType::Void {
                        None
                    } else {
                        Some(fb.fresh_val())
                    };
                    fb.ops.push(SemanticOp::Call {
                        dest,
                        ret_ty: sig.ret,
                        callee: name,
                        args,
                    });
                    Ok((dest.unwrap_or(ValueId(0)), sig.ret))
                } else {
                    let Some((slot, ty)) = fb.lookup(&name) else {
                        return Err(CompilerError::single(Diagnostic::error(
                            "C_UNKNOWN_VAR",
                            format!("use of undefined variable `{name}`"),
                            tok.span,
                        )));
                    };
                    Ok((slot, ty))
                }
            }
            other => Err(CompilerError::single(Diagnostic::error(
                "C_UNEXPECTED_TOKEN",
                format!("unexpected token {other:?} in expression"),
                tok.span,
            ))),
        }
    }
}

fn common_int_type(a: ScalarType, b: ScalarType) -> ScalarType {
    if a == b {
        return a;
    }
    let bits = a.bits().max(b.bits()).max(1);
    let signed = if a.bits() == b.bits() {
        a.is_signed() && b.is_signed()
    } else if a.bits() > b.bits() {
        a.is_signed()
    } else {
        b.is_signed()
    };
    if bits == 1 {
        ScalarType::Bool
    } else {
        ScalarType::Int { bits, signed }
    }
}

fn emit_int_binop(
    fb: &mut FuncBuilder,
    kind: BinOp,
    lhs: ValueId,
    lty: ScalarType,
    rhs: ValueId,
    rty: ScalarType,
    span: &Span,
) -> Result<(ValueId, ScalarType), CompilerError> {
    let common = common_int_type(lty, rty);
    let l = fb.emit_cast(lhs, lty, common, span)?;
    let r = fb.emit_cast(rhs, rty, common, span)?;
    let dest = fb.fresh_val();
    fb.ops.push(SemanticOp::Binary {
        dest,
        ty: common,
        kind,
        lhs: l,
        rhs: r,
    });
    Ok((dest, common))
}
