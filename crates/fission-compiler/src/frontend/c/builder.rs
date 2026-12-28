//! Scoped L2 CFG builder helpers shared across statement and expression parsers.

use std::collections::{BTreeMap, BTreeSet};

use crate::diagnostic::{CompilerError, Diagnostic, Span};
use crate::semantic_ir::{
    AggregateKind, BinOp, BlockId, DataLayout, GlobalVar, ScalarType, SemanticBlock, SemanticOp,
    SemanticTerminator, StructLayout, ValueId,
};

#[derive(Clone)]
pub(super) struct FnSig {
    pub(super) params: Vec<ScalarType>,
    pub(super) ret: ScalarType,
}

/// Where `break` and `continue` go from inside one loop or `switch`.
pub(super) struct JumpScope {
    /// `None` for a `switch`: `continue` then belongs to an enclosing loop.
    pub(super) continue_bb: Option<BlockId>,
    pub(super) break_bb: BlockId,
    pub(super) break_used: bool,
}

impl JumpScope {
    pub(super) fn new(continue_bb: Option<BlockId>, break_bb: BlockId) -> Self {
        Self {
            continue_bb,
            break_bb,
            break_used: false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum VarStorage {
    /// Mutable `ValueId` slot updated via `Copy`.
    Slot,
    /// Address-taken local/parameter backed by a 1-element `StackAlloc`.
    StackScalar,
    /// Fixed-size array backed by an `N`-element `StackAlloc` (decays to `ty.pointer_to()`).
    Array { len: u64 },
    /// Local `struct` instance backed by a 1-element `StructAlloc`.
    Struct { struct_id: u32 },
    /// Local `struct` array backed by an `N`-element `StructAlloc`.
    StructArray { struct_id: u32, len: u64 },
}

#[derive(Clone, Copy)]
pub(super) struct VarBinding {
    /// Value slot ID (for `Slot`) or `StackAlloc`/`StructAlloc` address pointer ID.
    pub(super) id: ValueId,
    /// Value type (scalar/pointer type for `Slot`/`StackScalar`/`Array`, struct ptr for `Struct*`).
    pub(super) ty: ScalarType,
    pub(super) storage: VarStorage,
}

pub(super) struct Checkpoint {
    next_val: u32,
    next_block: u32,
    blocks: usize,
    current: BlockId,
    ops: Vec<SemanticOp>,
}

pub(super) struct FuncBuilder {
    next_val: u32,
    next_block: u32,
    pub(super) blocks: Vec<SemanticBlock>,
    pub(super) current: BlockId,
    pub(super) ops: Vec<SemanticOp>,
    vars: Vec<BTreeMap<String, VarBinding>>,
    pub(super) jumps: Vec<JumpScope>,
    pub(super) return_type: ScalarType,
    pub(super) layout: DataLayout,
    pub(super) structs: Vec<StructLayout>,
    pub(super) globals: BTreeMap<String, GlobalVar>,
    address_taken: BTreeSet<String>,
    zero_literals: BTreeSet<ValueId>,
    /// Integer values known to hold only 0 or 1, so converting them back to
    /// `bool` cannot be ambiguous.
    boolean_valued: BTreeSet<ValueId>,
    /// `Bool` values whose C type is `int` (comparison and logical results).
    c_int: BTreeSet<ValueId>,
}

impl FuncBuilder {
    pub(super) fn new(
        return_type: ScalarType,
        layout: DataLayout,
        structs: Vec<StructLayout>,
        globals: BTreeMap<String, GlobalVar>,
        address_taken: BTreeSet<String>,
    ) -> Self {
        Self {
            next_val: 0,
            next_block: 1,
            blocks: Vec::new(),
            current: BlockId(0),
            ops: Vec::new(),
            vars: vec![BTreeMap::new()],
            jumps: Vec::new(),
            return_type,
            layout,
            structs,
            globals,
            address_taken,
            zero_literals: BTreeSet::new(),
            boolean_valued: BTreeSet::new(),
            c_int: BTreeSet::new(),
        }
    }

    /// Remember the emission state so that an unevaluated operand can be
    /// parsed for its type and then thrown away.
    pub(super) fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            next_val: self.next_val,
            next_block: self.next_block,
            blocks: self.blocks.len(),
            current: self.current,
            ops: self.ops.clone(),
        }
    }

    pub(super) fn rewind(&mut self, checkpoint: &Checkpoint) {
        self.blocks.truncate(checkpoint.blocks);
        self.ops.clone_from(&checkpoint.ops);
        self.current = checkpoint.current;
        self.next_val = checkpoint.next_val;
        self.next_block = checkpoint.next_block;
        let first_dropped = ValueId(checkpoint.next_val);
        self.zero_literals.split_off(&first_dropped);
        self.boolean_valued.split_off(&first_dropped);
        self.c_int.split_off(&first_dropped);
    }

    pub(super) fn is_address_taken(&self, name: &str) -> bool {
        self.address_taken.contains(name)
    }

    pub(super) fn is_zero_literal(&self, id: ValueId) -> bool {
        self.zero_literals.contains(&id)
    }

    pub(super) fn is_boolean_valued(&self, id: ValueId) -> bool {
        self.boolean_valued.contains(&id)
    }

    pub(super) fn mark_boolean_valued(&mut self, id: ValueId) {
        self.boolean_valued.insert(id);
    }

    pub(super) fn is_c_int(&self, id: ValueId) -> bool {
        self.c_int.contains(&id)
    }

    pub(super) fn mark_c_int(&mut self, id: ValueId) {
        self.c_int.insert(id);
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

    pub(super) fn lookup(&self, name: &str) -> Option<VarBinding> {
        for scope in self.vars.iter().rev() {
            if let Some(&entry) = scope.get(name) {
                return Some(entry);
            }
        }
        None
    }

    pub(super) fn define_var(&mut self, name: String, binding: VarBinding) {
        if let Some(scope) = self.vars.last_mut() {
            scope.insert(name, binding);
        }
    }

    pub(super) fn define_slot_var(&mut self, name: String, slot: ValueId, ty: ScalarType) {
        self.define_var(
            name,
            VarBinding {
                id: slot,
                ty,
                storage: VarStorage::Slot,
            },
        );
    }

    pub(super) fn emit_const(&mut self, ty: ScalarType, bits: u64) -> ValueId {
        let dest = self.fresh_val();
        let masked = ty.truncate_u64(bits);
        if masked == 0 && (ty.is_integer() || ty.is_pointer()) {
            self.zero_literals.insert(dest);
        }
        self.ops.push(SemanticOp::Const {
            dest,
            ty,
            bits: masked,
        });
        dest
    }

    pub(super) fn emit_copy(&mut self, ty: ScalarType, src: ValueId) -> ValueId {
        let dest = self.fresh_val();
        self.ops.push(SemanticOp::Copy { dest, ty, src });
        dest
    }

    pub(super) fn emit_stack_alloc(
        &mut self,
        elem_ty: ScalarType,
        count: u64,
        span: &Span,
    ) -> Result<(ValueId, ScalarType), CompilerError> {
        let ptr_ty = elem_ty.pointer_to().ok_or_else(|| {
            CompilerError::single(Diagnostic::error(
                "C_BAD_PTR_DEPTH",
                "pointer indirection depth overflow",
                span.clone(),
            ))
        })?;
        let dest = self.fresh_val();
        self.ops.push(SemanticOp::StackAlloc {
            dest,
            ptr_ty,
            elem_ty,
            count,
        });
        Ok((dest, ptr_ty))
    }

    pub(super) fn emit_struct_alloc(
        &mut self,
        struct_id: u32,
        count: u64,
    ) -> (ValueId, ScalarType) {
        let ptr_ty = ScalarType::struct_ptr(struct_id);
        let dest = self.fresh_val();
        self.ops.push(SemanticOp::StructAlloc {
            dest,
            ptr_ty,
            struct_id,
            count,
        });
        (dest, ptr_ty)
    }

    pub(super) fn emit_global_addr(
        &mut self,
        name: &str,
        span: &Span,
    ) -> Result<(ValueId, GlobalVar, ScalarType), CompilerError> {
        let Some(g) = self.globals.get(name).cloned() else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_UNKNOWN_VAR",
                format!("use of undefined variable `{name}`"),
                span.clone(),
            )));
        };
        let ptr_ty = g.base_ptr_type().ok_or_else(|| {
            CompilerError::single(Diagnostic::error(
                "C_BAD_PTR_DEPTH",
                "pointer indirection depth overflow",
                span.clone(),
            ))
        })?;
        let dest = self.fresh_val();
        self.ops.push(SemanticOp::GlobalAddr {
            dest,
            ptr_ty,
            name: g.name.clone(),
        });
        Ok((dest, g, ptr_ty))
    }

    pub(super) fn emit_field_addr(
        &mut self,
        base: ValueId,
        base_struct_id: u32,
        field_name: &str,
        span: &Span,
    ) -> Result<(ValueId, AggregateKind, Option<u64>, ScalarType), CompilerError> {
        let Some(layout) = self.structs.get(base_struct_id as usize) else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_BAD_STRUCT_ID",
                format!("unknown struct id {base_struct_id}"),
                span.clone(),
            )));
        };
        let Some(field) = layout.field_by_name(field_name).cloned() else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_UNKNOWN_FIELD",
                format!("struct `{}` has no field `{field_name}`", layout.name),
                span.clone(),
            )));
        };
        let ptr_ty = match field.kind {
            AggregateKind::Scalar { ty } => ty.pointer_to().ok_or_else(|| {
                CompilerError::single(Diagnostic::error(
                    "C_BAD_PTR_DEPTH",
                    "pointer indirection depth overflow",
                    span.clone(),
                ))
            })?,
            AggregateKind::Struct { struct_id } => ScalarType::struct_ptr(struct_id),
        };
        let dest = self.fresh_val();
        self.ops.push(SemanticOp::FieldAddr {
            dest,
            ptr_ty,
            base,
            byte_offset: field.byte_offset,
        });
        Ok((dest, field.kind, field.array_len, ptr_ty))
    }

    pub(super) fn emit_ptr_add(
        &mut self,
        base: ValueId,
        ptr_ty: ScalarType,
        index: ValueId,
        index_ty: ScalarType,
        span: &Span,
    ) -> Result<(ValueId, ScalarType), CompilerError> {
        let stride_bytes = if let Some(struct_id) = ptr_ty.deref_struct_id() {
            let layout = self.structs.get(struct_id as usize).ok_or_else(|| {
                CompilerError::single(Diagnostic::error(
                    "C_BAD_STRUCT_ID",
                    format!("unknown struct id {struct_id}"),
                    span.clone(),
                ))
            })?;
            if layout.total_bytes == 0 {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_INCOMPLETE_STRUCT",
                    format!("pointer arithmetic on incomplete struct `{}`", layout.name),
                    span.clone(),
                )));
            }
            u64::from(layout.total_bytes)
        } else {
            let Some(elem_ty) = ptr_ty.deref_type() else {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_NOT_POINTER",
                    format!("expected pointer type for arithmetic, got {ptr_ty:?}"),
                    span.clone(),
                )));
            };
            if elem_ty == ScalarType::Void {
                return Err(CompilerError::single(Diagnostic::error(
                    "C_VOID_PTR_ARITH",
                    "pointer arithmetic on `void *` is not supported",
                    span.clone(),
                )));
            }
            u64::from(elem_ty.byte_size_with_layout(self.layout))
        };
        if !index_ty.is_integer() {
            return Err(CompilerError::single(Diagnostic::error(
                "C_TYPE_MISMATCH",
                format!("pointer index must be an integer, got {index_ty:?}"),
                span.clone(),
            )));
        }
        let dest = self.fresh_val();
        self.ops.push(SemanticOp::PtrAdd {
            dest,
            ptr_ty,
            base,
            index,
            stride_bytes,
        });
        Ok((dest, ptr_ty))
    }

    pub(super) fn emit_load(
        &mut self,
        addr: ValueId,
        ptr_ty: ScalarType,
        span: &Span,
    ) -> Result<(ValueId, ScalarType), CompilerError> {
        let Some(elem_ty) = ptr_ty.deref_type() else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_NOT_POINTER",
                format!("cannot dereference non-pointer type {ptr_ty:?}"),
                span.clone(),
            )));
        };
        if elem_ty == ScalarType::Void {
            return Err(CompilerError::single(Diagnostic::error(
                "C_DEREF_VOID_PTR",
                "cannot dereference `void *`",
                span.clone(),
            )));
        }
        let dest = self.fresh_val();
        self.ops.push(SemanticOp::Load {
            dest,
            ty: elem_ty,
            addr,
        });
        Ok((dest, elem_ty))
    }

    pub(super) fn emit_store(
        &mut self,
        addr: ValueId,
        ptr_ty: ScalarType,
        value: ValueId,
        value_ty: ScalarType,
        span: &Span,
    ) -> Result<(), CompilerError> {
        let Some(elem_ty) = ptr_ty.deref_type() else {
            return Err(CompilerError::single(Diagnostic::error(
                "C_NOT_POINTER",
                format!("cannot store through non-pointer type {ptr_ty:?}"),
                span.clone(),
            )));
        };
        if elem_ty == ScalarType::Void {
            return Err(CompilerError::single(Diagnostic::error(
                "C_DEREF_VOID_PTR",
                "cannot store through `void *`",
                span.clone(),
            )));
        }
        let casted = self.emit_cast_implicit(value, value_ty, elem_ty, span)?;
        self.ops.push(SemanticOp::Store {
            ty: elem_ty,
            addr,
            value: casted,
        });
        Ok(())
    }

    /// Implicit conversion (assignment, arg passing, return, ternary) that also
    /// permits null pointer constant `0` -> `Ptr` while rejecting incompatible
    /// pointer types or non-zero integers.
    pub(super) fn emit_cast_implicit(
        &mut self,
        src: ValueId,
        from: ScalarType,
        to: ScalarType,
        span: &Span,
    ) -> Result<ValueId, CompilerError> {
        if from == to {
            return Ok(src);
        }
        if to.is_pointer()
            && (from.is_integer() || to.fn_sig().is_some())
            && self.is_zero_literal(src)
        {
            return Ok(self.emit_const(to, 0));
        }
        if from.fn_sig().is_some() || to.fn_sig().is_some() {
            return Err(CompilerError::single(Diagnostic::error(
                "C_TYPE_MISMATCH",
                format!("incompatible function pointer conversion from {from:?} to {to:?}"),
                span.clone(),
            )));
        }
        if from.is_pointer() || to.is_pointer() {
            // Allow implicit conversion to/from `void *`.
            let void_ptr = ScalarType::Void.pointer_to();
            if (Some(from) == void_ptr && to.is_pointer())
                || (Some(to) == void_ptr && from.is_pointer())
            {
                let dest = self.fresh_val();
                self.ops.push(SemanticOp::Cast {
                    dest,
                    from,
                    to,
                    src,
                });
                return Ok(dest);
            }
            return Err(CompilerError::single(Diagnostic::error(
                "C_TYPE_MISMATCH",
                format!("incompatible pointer conversion from {from:?} to {to:?}"),
                span.clone(),
            )));
        }
        self.emit_cast(src, from, to, span)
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
        if from.fn_sig().is_some() || to.fn_sig().is_some() {
            if to.fn_sig().is_some() && self.is_zero_literal(src) {
                return Ok(self.emit_const(to, 0));
            }
            return Err(CompilerError::single(Diagnostic::error(
                "C_UNSUPPORTED_FNPTR_CAST",
                format!("casting {from:?} to {to:?} is not supported"),
                span.clone(),
            )));
        }
        if to == ScalarType::Bool && from.bits() > 1 {
            if self.is_boolean_valued(src) {
                return Ok(self.ensure_cond_bool(src, from, span));
            }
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
        if from == ScalarType::Bool || self.is_boolean_valued(src) {
            self.mark_boolean_valued(dest);
        }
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

/// C integer promotion: `bool` and every integer narrower than `int` become
/// `int`, which can represent all of their values.
pub(super) fn promote_int_type(ty: ScalarType) -> ScalarType {
    match ty {
        ScalarType::Bool => ScalarType::I32,
        ScalarType::Int { bits, .. } if bits < 32 => ScalarType::I32,
        other => other,
    }
}

/// C "usual arithmetic conversions" for LP64 integers (after promotion).
pub(super) fn common_int_type(a: ScalarType, b: ScalarType) -> ScalarType {
    let (a, b) = (promote_int_type(a), promote_int_type(b));
    if a == b {
        return a;
    }
    let bits = a.bits().max(b.bits());
    let signed = if a.bits() == b.bits() {
        a.is_signed() && b.is_signed()
    } else if a.bits() > b.bits() {
        a.is_signed()
    } else {
        b.is_signed()
    };
    ScalarType::Int { bits, signed }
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
    if matches!(kind, BinOp::And | BinOp::Or | BinOp::Xor)
        && fb.is_boolean_valued(l)
        && fb.is_boolean_valued(r)
    {
        fb.mark_boolean_valued(dest);
    }
    Ok((dest, common))
}
