//! Strict minimal-C subset frontend targeting [`SemanticModule`].
//!
//! Organized into cohesive submodules (`token`, `lexer`, `builder`, `types`,
//! `statement`, `expression`). Every unsupported token, type, preprocessor
//! directive, pointer, array, float, or ambiguous narrowing cast emits a
//! structured [`Diagnostic`] and fails compilation immediately.

mod builder;
mod control;
mod declarator;
mod expression;
mod global;
mod lexer;
mod statement;
mod token;
mod types;

use std::collections::{BTreeMap, BTreeSet};

use crate::diagnostic::{CompilerError, Diagnostic, Span};
use crate::semantic_ir::{
    BlockId, DataLayout, FnSignature, GlobalReloc, GlobalVar, ScalarType, SemanticContract,
    SemanticFunction, SemanticModule, SemanticParam, SemanticTerminator, StructLayout,
    validate_module,
};

use self::builder::{FnSig, FuncBuilder, VarBinding, VarStorage};
use self::declarator::pointer_depth_error;
use self::lexer::tokenize;
use self::token::{TokKind, Token};
use self::types::ParsedType;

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
        structs: Vec::new(),
        struct_ids: BTreeMap::new(),
        globals: BTreeMap::new(),
        signatures: Vec::new(),
        init_relocs: Vec::new(),
        layout: contract.target_layout,
    };
    let functions = parser.parse_program()?;
    let module = SemanticModule {
        name: file.to_string(),
        contract,
        structs: parser.structs,
        globals: parser.globals.into_values().collect(),
        signatures: parser.signatures,
        functions,
    };
    if let Err(diagnostics) = validate_module(&module) {
        return Err(CompilerError { diagnostics });
    }
    Ok(module)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    sigs: BTreeMap<String, FnSig>,
    structs: Vec<StructLayout>,
    struct_ids: BTreeMap<String, u32>,
    globals: BTreeMap<String, GlobalVar>,
    signatures: Vec<FnSignature>,
    /// Function addresses found in the global initializer being parsed.
    init_relocs: Vec<GlobalReloc>,
    layout: DataLayout,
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

    fn parse_program(&mut self) -> Result<Vec<SemanticFunction>, CompilerError> {
        let mut functions = Vec::new();
        while !matches!(self.peek().kind, TokKind::Eof) {
            if let Some(func) = self.parse_top_level_item()? {
                functions.push(func);
            }
        }
        Ok(functions)
    }

    fn parse_top_level_item(&mut self) -> Result<Option<SemanticFunction>, CompilerError> {
        let is_extern = matches!(self.peek().kind, TokKind::Kw("extern"));
        if is_extern {
            self.bump();
        }
        let (parsed_ty, item_span) = self.parse_full_type()?;
        // Standalone `struct Foo { ... };` or forward `struct Foo;`.
        if matches!(parsed_ty, ParsedType::Struct(_)) && self.eat_punct(";") {
            return Ok(None);
        }
        if matches!(self.peek().kind, TokKind::Punct("(")) {
            let declarator = self.parse_declarator(parsed_ty, &item_span)?;
            let (name, _) = self.require_name(&declarator, "global")?;
            self.parse_global_var(
                declarator.ty,
                name,
                declarator.array_len,
                item_span,
                is_extern,
            )?;
            return Ok(None);
        }
        let name_tok = self.bump();
        let TokKind::Ident(name) = name_tok.kind else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_EXPECTED_IDENT",
                format!("expected identifier, got {:?}", name_tok.kind),
                name_tok.span,
            )));
        };
        if matches!(self.peek().kind, TokKind::Punct("(")) {
            if is_extern {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_UNSUPPORTED_EXTERN_FN",
                    "extern function declarations are not needed; omit `extern` on prototypes",
                    item_span,
                )));
            }
            let ret_ty = match parsed_ty {
                ParsedType::Scalar(ty) => ty,
                ParsedType::Struct(_) => {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_UNSUPPORTED_STRUCT_VALUE",
                        "by-value struct return is not supported; return a pointer",
                        item_span,
                    )));
                }
            };
            return self.parse_function_after_name(name, ret_ty, item_span);
        }
        let array_len = self.parse_optional_array_len()?;
        self.parse_global_var(parsed_ty, name, array_len, item_span, is_extern)?;
        Ok(None)
    }

    fn parse_function_after_name(
        &mut self,
        name: String,
        ret_ty: ScalarType,
        fn_span: Span,
    ) -> Result<Option<SemanticFunction>, CompilerError> {
        let params = self.parse_param_list()?;
        let unnamed = params.iter().any(|(name, _)| name.is_empty());
        let sig = FnSig {
            params: params.iter().map(|(_, ty)| *ty).collect(),
            ret: ret_ty,
        };
        self.sigs.insert(name.clone(), sig);

        if self.eat_punct(";") {
            return Ok(None);
        }
        if unnamed {
            return Err(CompilerError::single(Diagnostic::error(
                "C_EXPECTED_IDENT",
                format!("every parameter of `{name}` needs a name"),
                fn_span,
            )));
        }
        let func = self.parse_function_body(name, ret_ty, params, fn_span)?;
        Ok(Some(func))
    }

    fn parse_function_body(
        &mut self,
        name: String,
        ret_ty: ScalarType,
        params: Vec<(String, ScalarType)>,
        fn_span: Span,
    ) -> Result<SemanticFunction, CompilerError> {
        let address_taken = self.collect_address_taken_in_body();
        let mut fb = FuncBuilder::new(
            ret_ty,
            self.layout,
            self.structs.clone(),
            self.globals.clone(),
            address_taken,
        );
        let sem_params = bind_function_params(&mut fb, params, &fn_span)?;
        let terminated = self.parse_block(&mut fb)?;
        if !terminated {
            if ret_ty != ScalarType::Void {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_MISSING_RETURN",
                    format!("non-void function `{name}` may fall off end without returning"),
                    fn_span,
                )));
            }
            fb.seal(SemanticTerminator::Return { value: None });
        }
        Ok(SemanticFunction {
            name,
            params: sem_params,
            return_type: ret_ty,
            entry: BlockId(0),
            blocks: fb.blocks,
            span: fn_span,
        })
    }

    fn parse_param_list(&mut self) -> Result<Vec<(String, ScalarType)>, CompilerError> {
        self.expect_punct("(")?;
        let mut params = Vec::new();
        if self.eat_void_param_list() || matches!(self.peek().kind, TokKind::Punct(")")) {
            self.expect_punct(")")?;
            return Ok(params);
        }
        loop {
            params.push(self.parse_single_param()?);
            if !self.eat_punct(",") {
                break;
            }
        }
        self.expect_punct(")")?;
        Ok(params)
    }

    fn eat_void_param_list(&mut self) -> bool {
        if matches!(self.peek().kind, TokKind::Kw("void"))
            && matches!(self.peek_at(1).map(|t| &t.kind), Some(TokKind::Punct(")")))
        {
            self.bump();
            true
        } else {
            false
        }
    }

    /// One parameter; the name is empty in an abstract declarator.
    fn parse_single_param(&mut self) -> Result<(String, ScalarType), CompilerError> {
        let (base, pspan) = self.parse_full_type()?;
        if matches!(self.peek().kind, TokKind::Punct("(")) {
            let declarator = self.parse_declarator(base, &pspan)?;
            let name = declarator.name.map_or_else(String::new, |(name, _)| name);
            let ParsedType::Scalar(mut ty) = declarator.ty else {
                unreachable!("function pointer declarators are scalar");
            };
            if declarator.array_len.is_some() {
                ty = ty.pointer_to().ok_or_else(|| pointer_depth_error(&pspan))?;
            }
            return Ok((name, ty));
        }
        let ParsedType::Scalar(pty) = base else {
            return Err(self.struct_value_error(base, pspan));
        };
        if pty == ScalarType::Void {
            return Err(CompilerError::single(Diagnostic::error(
                "C_VOID_PARAM",
                "parameter cannot have type `void`",
                pspan,
            )));
        }
        let name = match &self.peek().kind {
            TokKind::Ident(name) => {
                let name = name.clone();
                self.bump();
                name
            }
            _ => String::new(),
        };
        let pty = self.maybe_parse_array_param_decay(pty, &pspan)?;
        Ok((name, pty))
    }

    /// C array parameters `int a[]` / `int a[N]` decay to pointers.
    fn maybe_parse_array_param_decay(
        &mut self,
        pty: ScalarType,
        pspan: &Span,
    ) -> Result<ScalarType, CompilerError> {
        if !self.eat_punct("[") {
            return Ok(pty);
        }
        if !matches!(self.peek().kind, TokKind::Punct("]")) {
            let len_tok = self.bump();
            if !matches!(len_tok.kind, TokKind::Int { value, .. } if value > 0) {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_BAD_ARRAY_SIZE",
                    "array parameter size must be a positive integer literal",
                    len_tok.span,
                )));
            }
        }
        self.expect_punct("]")?;
        pty.pointer_to().ok_or_else(|| pointer_depth_error(pspan))
    }

    /// Pre-scan the upcoming function body `{ ... }` for identifiers whose
    /// address is taken via unary `&ident` (or `&(ident)`).
    fn collect_address_taken_in_body(&self) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        let Some(end) = self.find_matching_brace(self.pos) else {
            return set;
        };
        for p in self.pos..end {
            if matches!(self.tokens[p].kind, TokKind::Punct("&"))
                && self.is_unary_amp(p)
                && let Some(name) = self.extract_address_taken_ident(p + 1)
            {
                set.insert(name);
            }
        }
        set
    }

    fn find_matching_brace(&self, start: usize) -> Option<usize> {
        if !matches!(
            self.tokens.get(start).map(|t| &t.kind),
            Some(TokKind::Punct("{"))
        ) {
            return None;
        }
        let mut depth = 0usize;
        for (idx, tok) in self.tokens.iter().enumerate().skip(start) {
            match tok.kind {
                TokKind::Punct("{") => depth += 1,
                TokKind::Punct("}") => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(idx);
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn is_unary_amp(&self, amp_idx: usize) -> bool {
        if amp_idx <= self.pos {
            return true;
        }
        match &self.tokens[amp_idx - 1].kind {
            TokKind::Ident(_)
            | TokKind::Int { .. }
            | TokKind::Punct("]")
            | TokKind::Kw("true" | "false" | "NULL") => false,
            // `(int *) &x` is a unary address-of after a cast, not bitwise AND.
            TokKind::Punct(")") => self.is_cast_paren_ending_at(amp_idx - 1),
            _ => true,
        }
    }

    fn extract_address_taken_ident(&self, mut idx: usize) -> Option<String> {
        while matches!(
            self.tokens.get(idx).map(|t| &t.kind),
            Some(TokKind::Punct("("))
        ) {
            idx += 1;
        }
        let Some(TokKind::Ident(name)) = self.tokens.get(idx).map(|t| &t.kind) else {
            return None;
        };
        if matches!(
            self.tokens.get(idx + 1).map(|t| &t.kind),
            Some(TokKind::Punct("[" | "("))
        ) {
            return None;
        }
        Some(name.clone())
    }

    fn is_cast_paren_ending_at(&self, close_idx: usize) -> bool {
        let mut q = close_idx;
        let mut saw_type = false;
        while q > self.pos {
            q -= 1;
            match &self.tokens[q].kind {
                TokKind::Punct("(") => return saw_type,
                TokKind::Punct("*") => {}
                TokKind::Kw(kw) if token::is_type_keyword(kw) => saw_type = true,
                _ => return false,
            }
        }
        false
    }
}

fn bind_function_params(
    fb: &mut FuncBuilder,
    params: Vec<(String, ScalarType)>,
    fn_span: &Span,
) -> Result<Vec<SemanticParam>, CompilerError> {
    let mut sem_params = Vec::with_capacity(params.len());
    for (pname, pty) in params {
        let val = fb.fresh_val();
        if fb.is_address_taken(&pname) {
            let (addr, ptr_ty) = fb.emit_stack_alloc(pty, 1, fn_span)?;
            fb.emit_store(addr, ptr_ty, val, pty, fn_span)?;
            fb.define_var(
                pname.clone(),
                VarBinding {
                    id: addr,
                    ty: pty,
                    storage: VarStorage::StackScalar,
                },
            );
        } else {
            fb.define_slot_var(pname.clone(), val, pty);
        }
        sem_params.push(SemanticParam {
            name: pname,
            ty: pty,
            value: val,
        });
    }
    Ok(sem_params)
}
