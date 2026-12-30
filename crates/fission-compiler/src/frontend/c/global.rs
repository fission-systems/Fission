//! Top-level global variable parsing and constant initializer byte encoding.

use crate::diagnostic::{CompilerError, Diagnostic, Span};
use crate::semantic_ir::{
    AggregateKind, FnSignature, GlobalReloc, GlobalVar, ScalarType, StructField,
    encode_scalar_bytes,
};

use super::Parser;
use super::token::TokKind;
use super::types::ParsedType;

impl Parser {
    pub(super) fn parse_global_var(
        &mut self,
        ty: ParsedType,
        name: String,
        array_len: Option<u64>,
        span: Span,
        is_extern: bool,
    ) -> Result<(), CompilerError> {
        let count = array_len.unwrap_or(1);
        let (kind, elem_bytes, align_bytes) = self.global_type_metrics(ty, &span)?;
        let total_bytes = u64::from(elem_bytes).checked_mul(count).ok_or_else(|| {
            CompilerError::single(Diagnostic::error(
                "C_GLOBAL_OVERFLOW",
                format!("global `{name}` size overflow"),
                span.clone(),
            ))
        })?;

        let init_bytes = if self.eat_punct("=") {
            if is_extern {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_EXTERN_INIT",
                    format!("extern global `{name}` cannot have an initializer"),
                    span,
                )));
            }
            let mut buf = vec![0u8; total_bytes as usize];
            self.init_relocs.clear();
            self.parse_global_init(kind, elem_bytes, count, array_len.is_some(), 0, &mut buf)?;
            Some(buf)
        } else {
            None
        };
        self.expect_punct(";")?;

        // Merge duplicate `extern` declarations cleanly with real definitions.
        if let Some(existing) = self.globals.get(&name) {
            if existing.is_extern && !is_extern {
                self.globals.remove(&name);
            } else if is_extern {
                return Ok(());
            } else {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_DUP_GLOBAL",
                    format!("duplicate definition of global `{name}`"),
                    span,
                )));
            }
        }
        self.globals.insert(
            name,
            GlobalVar {
                name: String::new(),
                kind,
                count,
                total_bytes,
                align_bytes,
                init_bytes,
                relocs: std::mem::take(&mut self.init_relocs),
                is_extern,
                span,
            },
        );
        // Keep the stored name identical to the map key.
        let keys: Vec<String> = self
            .globals
            .iter()
            .filter(|(_, g)| g.name.is_empty())
            .map(|(k, _)| k.clone())
            .collect();
        for k in keys {
            if let Some(g) = self.globals.get_mut(&k) {
                g.name = k;
            }
        }
        Ok(())
    }

    fn global_type_metrics(
        &self,
        ty: ParsedType,
        span: &Span,
    ) -> Result<(AggregateKind, u32, u32), CompilerError> {
        match ty {
            ParsedType::Scalar(ScalarType::Void) => Err(CompilerError::single(Diagnostic::error(
                "C_VOID_VAR",
                "global variable cannot have type `void`",
                span.clone(),
            ))),
            ParsedType::Scalar(st) => Ok((
                AggregateKind::Scalar { ty: st },
                st.byte_size_with_layout(self.layout),
                st.align_bytes_with_layout(self.layout),
            )),
            ParsedType::Struct(id) => {
                let layout = &self.structs[id as usize];
                if layout.total_bytes == 0 {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_INCOMPLETE_STRUCT",
                        format!("global uses incomplete struct `{}`", layout.name),
                        span.clone(),
                    )));
                }
                Ok((
                    AggregateKind::Struct { struct_id: id },
                    layout.total_bytes,
                    layout.align_bytes,
                ))
            }
        }
    }

    fn parse_global_init(
        &mut self,
        kind: AggregateKind,
        elem_bytes: u32,
        count: u64,
        is_array: bool,
        base: u64,
        buf: &mut [u8],
    ) -> Result<(), CompilerError> {
        if !is_array {
            return self.parse_single_global_init(kind, base, buf);
        }
        self.expect_punct("{")?;
        let mut idx = 0u64;
        if !matches!(self.peek().kind, TokKind::Punct("}")) {
            loop {
                if idx >= count {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_TOO_MANY_INITIALIZERS",
                        format!("excess initializer for global array of length {count}"),
                        self.peek().span.clone(),
                    )));
                }
                let start = (idx * u64::from(elem_bytes)) as usize;
                let end = start + elem_bytes as usize;
                self.parse_single_global_init(kind, base + start as u64, &mut buf[start..end])?;
                idx += 1;
                if !self.eat_punct(",") || matches!(self.peek().kind, TokKind::Punct("}")) {
                    break;
                }
            }
        }
        self.expect_punct("}")?;
        Ok(())
    }

    fn parse_single_global_init(
        &mut self,
        kind: AggregateKind,
        offset: u64,
        slot: &mut [u8],
    ) -> Result<(), CompilerError> {
        match kind {
            AggregateKind::Scalar { ty } if ty.fn_sig().is_some() => {
                self.parse_fn_pointer_init(ty, offset)
            }
            AggregateKind::Scalar { ty } => {
                let val = self.parse_const_scalar_init(ty)?;
                let size = ty.byte_size_with_layout(self.layout);
                encode_scalar_bytes(val, size, self.layout.big_endian, slot);
                Ok(())
            }
            AggregateKind::Struct { struct_id } => {
                let fields: Vec<StructField> = self.structs[struct_id as usize].fields.clone();
                self.expect_punct("{")?;
                let mut idx = 0usize;
                if !matches!(self.peek().kind, TokKind::Punct("}")) {
                    loop {
                        if idx >= fields.len() {
                            return Err(CompilerError::single(Diagnostic::error(
                                "C_TOO_MANY_INITIALIZERS",
                                "excess field initializer for global struct",
                                self.peek().span.clone(),
                            )));
                        }
                        let field = &fields[idx];
                        let start = field.byte_offset as usize;
                        let end = start + field.byte_size as usize;
                        let count = field.array_len.unwrap_or(1);
                        let elem_size = field.byte_size / (count as u32);
                        self.parse_global_init(
                            field.kind,
                            elem_size,
                            count,
                            field.array_len.is_some(),
                            offset + start as u64,
                            &mut slot[start..end],
                        )?;
                        idx += 1;
                        if !self.eat_punct(",") || matches!(self.peek().kind, TokKind::Punct("}")) {
                            break;
                        }
                    }
                }
                self.expect_punct("}")?;
                Ok(())
            }
        }
    }

    /// `NULL`, `0`, `name` or `&name` for a function pointer slot.
    fn parse_fn_pointer_init(&mut self, ty: ScalarType, offset: u64) -> Result<(), CompilerError> {
        let takes_address = self.eat_punct("&");
        let tok = self.bump();
        match tok.kind {
            TokKind::Kw("NULL") if !takes_address => Ok(()),
            TokKind::Int { value: 0, .. } if !takes_address => Ok(()),
            TokKind::Ident(name) => {
                let Some(signature) = self.function_signature(&name) else {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_NON_CONST_INIT",
                        format!("`{name}` is not a function"),
                        tok.span,
                    )));
                };
                if ty.fn_sig() != Some(self.intern_signature(signature)) {
                    return Err(CompilerError::single(Diagnostic::error(
                        "C_TYPE_MISMATCH",
                        format!("`{name}` does not match the function pointer type"),
                        tok.span,
                    )));
                }
                self.init_relocs.push(GlobalReloc {
                    offset,
                    symbol: name,
                });
                Ok(())
            }
            other => Err(CompilerError::single(Diagnostic::error(
                "C_NON_CONST_INIT",
                format!("function pointer initializer must name a function, got {other:?}"),
                tok.span,
            ))),
        }
    }

    pub(super) fn function_signature(&self, name: &str) -> Option<FnSignature> {
        self.sigs.get(name).map(|sig| FnSignature {
            params: sig.params.clone(),
            ret: sig.ret,
        })
    }

    fn parse_const_scalar_init(&mut self, ty: ScalarType) -> Result<u64, CompilerError> {
        let tok = self.peek().clone();
        let neg = matches!(tok.kind, TokKind::Punct("-"));
        let raw = if matches!(tok.kind, TokKind::Kw("NULL")) && ty.is_pointer() {
            self.bump();
            0
        } else {
            let Some(value) = self.parse_const_operand()? else {
                let bad = self.peek().clone();
                return Err(CompilerError::single(Diagnostic::error(
                    "C_NON_CONST_INIT",
                    format!(
                        "global initializer must be a constant literal, got {:?}",
                        bad.kind
                    ),
                    bad.span,
                )));
            };
            value
        };
        if ty.is_pointer() && (neg || raw != 0) {
            return Err(CompilerError::single(Diagnostic::error(
                "C_TYPE_MISMATCH",
                "global pointer initializer must be NULL or 0",
                tok.span,
            )));
        }
        if !matches!(self.peek().kind, TokKind::Punct(";" | "," | "}")) {
            let extra = self.peek().clone();
            return Err(CompilerError::single(Diagnostic::error(
                "C_NON_CONST_INIT",
                format!(
                    "global initializer must be a constant literal, unexpected {:?}",
                    extra.kind
                ),
                extra.span,
            )));
        }
        Ok(ty.truncate_u64(raw))
    }
}
