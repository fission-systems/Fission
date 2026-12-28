//! Scoped L2 CFG builder helpers shared across statement and expression parsers.

use std::collections::BTreeMap;

use crate::diagnostic::{CompilerError, Diagnostic, Span};
use crate::semantic_ir::{
    BinOp, BlockId, ScalarType, SemanticBlock, SemanticOp, SemanticTerminator, ValueId,
};

#[derive(Clone)]
pub(super) struct FnSig {
    pub(super) params: Vec<ScalarType>,
    pub(super) ret: ScalarType,
}

pub(super) struct FuncBuilder {
    next_val: u32,
    next_block: u32,
    pub(super) blocks: Vec<SemanticBlock>,
    pub(super) current: BlockId,
    pub(super) ops: Vec<SemanticOp>,
    /// Variable name -> current mutable storage cell (`ValueId` updated via `Copy`).
    vars: Vec<BTreeMap<String, (ValueId, ScalarType)>>,
    pub(super) loops: Vec<(BlockId, BlockId)>,
    pub(super) return_type: ScalarType,
}

impl FuncBuilder {
    pub(super) fn new(return_type: ScalarType) -> Self {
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

    pub(super) fn fresh_val(&mut self) -> ValueId {
        let id = ValueId(self.next_val);
        self.next_val += 1;
        id
    }

    pub(super) fn fresh_block(&mut self) -> BlockId {
        let id = BlockId(self.next_block);
        self.next_block += 1;
        id
    }

    pub(super) fn seal(&mut self, terminator: SemanticTerminator) {
        let ops = std::mem::take(&mut self.ops);
        self.blocks.push(SemanticBlock {
            id: self.current,
            ops,
            terminator,
        });
    }

    pub(super) fn start_block(&mut self, id: BlockId) {
        self.current = id;
    }

    pub(super) fn push_scope(&mut self) {
        self.vars.push(BTreeMap::new());
    }

    pub(super) fn pop_scope(&mut self) {
        self.vars.pop();
    }

    pub(super) fn lookup(&self, name: &str) -> Option<(ValueId, ScalarType)> {
        for scope in self.vars.iter().rev() {
            if let Some(&entry) = scope.get(name) {
                return Some(entry);
            }
        }
        None
    }

    pub(super) fn define_var(&mut self, name: String, slot: ValueId, ty: ScalarType) {
        if let Some(scope) = self.vars.last_mut() {
            scope.insert(name, (slot, ty));
        }
    }

    pub(super) fn emit_const(&mut self, ty: ScalarType, bits: u64) -> ValueId {
        let dest = self.fresh_val();
        self.ops.push(SemanticOp::Const {
            dest,
            ty,
            bits: ty.truncate_u64(bits),
        });
        dest
    }

    pub(super) fn emit_copy(&mut self, ty: ScalarType, src: ValueId) -> ValueId {
        let dest = self.fresh_val();
        self.ops.push(SemanticOp::Copy { dest, ty, src });
        dest
    }

    pub(super) fn emit_cast(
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

    pub(super) fn ensure_cond_bool(
        &mut self,
        val: ValueId,
        ty: ScalarType,
        _span: &Span,
    ) -> ValueId {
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

pub(super) fn common_int_type(a: ScalarType, b: ScalarType) -> ScalarType {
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

pub(super) fn emit_int_binop(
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
