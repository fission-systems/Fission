//! Strict minimal-C subset frontend targeting [`SemanticModule`].
//!
//! Organized into cohesive submodules (`token`, `lexer`, `builder`, `types`,
//! `statement`, `expression`). Every unsupported token, type, preprocessor
//! directive, pointer, array, float, or ambiguous narrowing cast emits a
//! structured [`Diagnostic`] and fails compilation immediately.

mod builder;
mod expression;
mod lexer;
mod statement;
mod token;
mod types;

use std::collections::BTreeMap;

use crate::diagnostic::{CompilerError, Diagnostic, Span};
use crate::semantic_ir::{
    BlockId, ScalarType, SemanticContract, SemanticFunction, SemanticModule, SemanticParam,
    SemanticTerminator, validate_module,
};

use self::builder::{FnSig, FuncBuilder};
use self::lexer::tokenize;
use self::token::{TokKind, Token};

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

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    sigs: BTreeMap<String, FnSig>,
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
            let (ret_ty, fn_span) = self.parse_type()?;
            let name_tok = self.bump();
            let TokKind::Ident(name) = name_tok.kind else {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_EXPECTED_IDENT",
                    format!("expected function name, got {:?}", name_tok.kind),
                    name_tok.span,
                )));
            };
            let params = self.parse_param_list()?;
            let sig = FnSig {
                params: params.iter().map(|(_, ty)| *ty).collect(),
                ret: ret_ty,
            };
            self.sigs.insert(name.clone(), sig);

            if self.eat_punct(";") {
                continue;
            }
            let mut fb = FuncBuilder::new(ret_ty);
            let mut sem_params = Vec::with_capacity(params.len());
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

    fn parse_param_list(&mut self) -> Result<Vec<(String, ScalarType)>, CompilerError> {
        self.expect_punct("(")?;
        let mut params = Vec::new();
        if matches!(self.peek().kind, TokKind::Kw("void"))
            && matches!(self.peek_at(1).map(|t| &t.kind), Some(TokKind::Punct(")")))
        {
            self.bump();
        } else if !matches!(self.peek().kind, TokKind::Punct(")")) {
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
        }
        self.expect_punct(")")?;
        Ok(params)
    }
}
