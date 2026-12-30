//! L2 Semantic IR and explicit [`SemanticContract`].
//!
//! Keeps source-level semantic policies (wrapping vs. UB, memory/aliasing,
//! floating-point rules, data layout, calling convention) explicit and
//! separate from `fission-midend-ssa::NirScalarSsa`, which models lifted
//! machine P-code register/unique spaces only.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::diagnostic::{Diagnostic, Span};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegerModel {
    /// Two's-complement modulo `2^width` arithmetic (matches machine P-code).
    Wrapping,
    /// Signed overflow is treated as trapping (not yet lowered).
    Trapping,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryModel {
    FlatByteAddressed,
    StrictProvenance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UbPolicy {
    /// Reject or trap on ambiguous/UB constructs instead of guessing.
    Reject,
    /// Model C signed overflow as wrapping explicitly under two's complement.
    WrapSignedOverflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FloatPolicy {
    /// Floating-point operations are rejected in the COMP-01 scalar MVP.
    Unsupported,
    Ieee754Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DataLayout {
    pub pointer_bytes: u32,
    pub big_endian: bool,
}

impl Default for DataLayout {
    fn default() -> Self {
        Self {
            pointer_bytes: 8,
            big_endian: false,
        }
    }
}

/// Explicit semantic contract attached to every [`SemanticModule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SemanticContract {
    pub integer_model: IntegerModel,
    pub memory_model: MemoryModel,
    pub undefined_behavior: UbPolicy,
    pub floating_point: FloatPolicy,
    pub target_layout: DataLayout,
    pub calling_convention: &'static str,
}

impl Default for SemanticContract {
    fn default() -> Self {
        Self {
            integer_model: IntegerModel::Wrapping,
            memory_model: MemoryModel::FlatByteAddressed,
            undefined_behavior: UbPolicy::WrapSignedOverflow,
            floating_point: FloatPolicy::Unsupported,
            target_layout: DataLayout::default(),
            calling_convention: "default",
        }
    }
}

/// Non-pointer base type used inside [`ScalarType::Ptr`] so [`ScalarType`]
/// stays `Copy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PointeeKind {
    Void,
    Bool,
    Int {
        bits: u16,
        signed: bool,
    },
    /// Index into [`SemanticModule::structs`].
    Struct {
        struct_id: u32,
    },
    /// Code with the signature at this index of [`SemanticModule::signatures`];
    /// a function pointer is a depth-1 pointer to it.
    Func {
        sig: u32,
    },
}

impl PointeeKind {
    pub fn into_scalar(self) -> Option<ScalarType> {
        match self {
            Self::Void => Some(ScalarType::Void),
            Self::Bool => Some(ScalarType::Bool),
            Self::Int { bits, signed } => Some(ScalarType::Int { bits, signed }),
            Self::Struct { .. } | Self::Func { .. } => None,
        }
    }
}

/// Scalar/pointer value type with explicit bit width, signedness, and
/// pointer indirection depth (keeps `Copy` without heap allocation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScalarType {
    Void,
    Bool,
    Int {
        bits: u16,
        signed: bool,
    },
    /// Pointer to `base` with `depth >= 1` levels of indirection (`int *` = depth 1).
    Ptr {
        base: PointeeKind,
        depth: u8,
    },
}

impl ScalarType {
    pub const I8: Self = Self::Int {
        bits: 8,
        signed: true,
    };
    pub const U8: Self = Self::Int {
        bits: 8,
        signed: false,
    };
    pub const I16: Self = Self::Int {
        bits: 16,
        signed: true,
    };
    pub const U16: Self = Self::Int {
        bits: 16,
        signed: false,
    };
    pub const I32: Self = Self::Int {
        bits: 32,
        signed: true,
    };
    pub const U32: Self = Self::Int {
        bits: 32,
        signed: false,
    };
    pub const I64: Self = Self::Int {
        bits: 64,
        signed: true,
    };
    pub const U64: Self = Self::Int {
        bits: 64,
        signed: false,
    };

    pub fn bits(self) -> u16 {
        match self {
            Self::Void => 0,
            Self::Bool => 1,
            Self::Int { bits, .. } => bits,
            Self::Ptr { .. } => 64,
        }
    }

    pub fn byte_size(self) -> u32 {
        match self {
            Self::Void => 0,
            Self::Bool => 1,
            Self::Int { bits, .. } => (u32::from(bits)).div_ceil(8),
            Self::Ptr { .. } => 8,
        }
    }

    pub fn bits_with_layout(self, layout: DataLayout) -> u16 {
        match self {
            Self::Ptr { .. } => (layout.pointer_bytes as u16).saturating_mul(8),
            other => other.bits(),
        }
    }

    pub fn byte_size_with_layout(self, layout: DataLayout) -> u32 {
        match self {
            Self::Ptr { .. } => layout.pointer_bytes,
            other => other.byte_size(),
        }
    }

    pub fn is_signed(self) -> bool {
        matches!(self, Self::Int { signed: true, .. })
    }

    pub fn is_integer(self) -> bool {
        matches!(self, Self::Int { .. })
    }

    pub fn is_pointer(self) -> bool {
        matches!(self, Self::Ptr { .. })
    }

    pub fn pointer_to(self) -> Option<Self> {
        match self {
            Self::Void => Some(Self::Ptr {
                base: PointeeKind::Void,
                depth: 1,
            }),
            Self::Bool => Some(Self::Ptr {
                base: PointeeKind::Bool,
                depth: 1,
            }),
            Self::Int { bits, signed } => Some(Self::Ptr {
                base: PointeeKind::Int { bits, signed },
                depth: 1,
            }),
            Self::Ptr { base, depth } => depth
                .checked_add(1)
                .map(|next| Self::Ptr { base, depth: next }),
        }
    }

    pub fn struct_ptr(struct_id: u32) -> Self {
        Self::Ptr {
            base: PointeeKind::Struct { struct_id },
            depth: 1,
        }
    }

    pub fn fn_ptr(sig: u32) -> Self {
        Self::Ptr {
            base: PointeeKind::Func { sig },
            depth: 1,
        }
    }

    /// Signature index when this type is a function pointer (not a pointer to one).
    pub fn fn_sig(self) -> Option<u32> {
        match self {
            Self::Ptr {
                base: PointeeKind::Func { sig },
                depth: 1,
            } => Some(sig),
            _ => None,
        }
    }

    pub fn deref_type(self) -> Option<Self> {
        match self {
            Self::Ptr { base, depth: 1 } => base.into_scalar(),
            Self::Ptr { base, depth } if depth > 1 => Some(Self::Ptr {
                base,
                depth: depth - 1,
            }),
            _ => None,
        }
    }

    pub fn deref_struct_id(self) -> Option<u32> {
        match self {
            Self::Ptr {
                base: PointeeKind::Struct { struct_id },
                depth: 1,
            } => Some(struct_id),
            _ => None,
        }
    }

    pub fn align_bytes_with_layout(self, layout: DataLayout) -> u32 {
        match self {
            Self::Void => 1,
            Self::Bool => 1,
            Self::Int { bits, .. } => u32::from(bits).div_ceil(8).clamp(1, 8),
            Self::Ptr { .. } => layout.pointer_bytes.max(1),
        }
    }

    pub fn mask_u64(self) -> u64 {
        match self.bits() {
            0 => 0,
            64 => u64::MAX,
            b => (1u64 << b) - 1,
        }
    }

    pub fn truncate_u64(self, value: u64) -> u64 {
        value & self.mask_u64()
    }

    pub fn sign_extend_i64(self, value: u64) -> i64 {
        let bits = self.bits();
        if bits == 0 {
            return 0;
        }
        let truncated = self.truncate_u64(value);
        if bits == 64 || !self.is_signed() {
            truncated as i64
        } else {
            let shift = 64 - u32::from(bits);
            ((truncated << shift) as i64) >> shift
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct ValueId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct BlockId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    SDiv,
    UDiv,
    SRem,
    URem,
    And,
    Or,
    Xor,
    Shl,
    LShr,
    AShr,
    Eq,
    Ne,
    SLt,
    ULt,
    SLe,
    ULe,
}

impl BinOp {
    pub fn is_comparison(self) -> bool {
        matches!(
            self,
            Self::Eq | Self::Ne | Self::SLt | Self::ULt | Self::SLe | Self::ULe
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnOp {
    Neg,
    BitNot,
    BoolNot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SemanticOp {
    Const {
        dest: ValueId,
        ty: ScalarType,
        bits: u64,
    },
    Copy {
        dest: ValueId,
        ty: ScalarType,
        src: ValueId,
    },
    Binary {
        dest: ValueId,
        ty: ScalarType,
        kind: BinOp,
        lhs: ValueId,
        rhs: ValueId,
    },
    Unary {
        dest: ValueId,
        ty: ScalarType,
        kind: UnOp,
        src: ValueId,
    },
    Cast {
        dest: ValueId,
        from: ScalarType,
        to: ScalarType,
        src: ValueId,
    },
    Select {
        dest: ValueId,
        ty: ScalarType,
        cond: ValueId,
        when_true: ValueId,
        when_false: ValueId,
    },
    /// Allocate stack storage for `count` contiguous values of `elem_ty`.
    StackAlloc {
        dest: ValueId,
        ptr_ty: ScalarType,
        elem_ty: ScalarType,
        count: u64,
    },
    /// Allocate stack storage for `count` contiguous structs of `struct_id`.
    StructAlloc {
        dest: ValueId,
        ptr_ty: ScalarType,
        struct_id: u32,
        count: u64,
    },
    /// Materialize the address of a module global variable.
    GlobalAddr {
        dest: ValueId,
        ptr_ty: ScalarType,
        name: String,
    },
    /// Compute field pointer `base + byte_offset`.
    FieldAddr {
        dest: ValueId,
        ptr_ty: ScalarType,
        base: ValueId,
        byte_offset: u32,
    },
    /// Compute pointer offset `base + index * stride_bytes`.
    PtrAdd {
        dest: ValueId,
        ptr_ty: ScalarType,
        base: ValueId,
        index: ValueId,
        stride_bytes: u64,
    },
    /// Load a value of type `ty` from memory address `addr`.
    Load {
        dest: ValueId,
        ty: ScalarType,
        addr: ValueId,
    },
    /// Store `value` of type `ty` to memory address `addr`.
    Store {
        ty: ScalarType,
        addr: ValueId,
        value: ValueId,
    },
    Call {
        dest: Option<ValueId>,
        ret_ty: ScalarType,
        callee: String,
        args: Vec<ValueId>,
    },
    /// Materialize the address of a module function.
    FuncAddr {
        dest: ValueId,
        ptr_ty: ScalarType,
        name: String,
    },
    /// Call through a function pointer value of signature `sig`.
    CallIndirect {
        dest: Option<ValueId>,
        ret_ty: ScalarType,
        sig: u32,
        callee: ValueId,
        args: Vec<ValueId>,
    },
}

impl SemanticOp {
    pub fn dest(&self) -> Option<(ValueId, ScalarType)> {
        match *self {
            Self::Const { dest, ty, .. }
            | Self::Copy { dest, ty, .. }
            | Self::Binary { dest, ty, .. }
            | Self::Unary { dest, ty, .. }
            | Self::Cast { dest, to: ty, .. }
            | Self::Select { dest, ty, .. }
            | Self::Load { dest, ty, .. } => Some((dest, ty)),
            Self::StackAlloc { dest, ptr_ty, .. }
            | Self::StructAlloc { dest, ptr_ty, .. }
            | Self::GlobalAddr { dest, ptr_ty, .. }
            | Self::FieldAddr { dest, ptr_ty, .. }
            | Self::FuncAddr { dest, ptr_ty, .. }
            | Self::PtrAdd { dest, ptr_ty, .. } => Some((dest, ptr_ty)),
            Self::Store { .. } => None,
            Self::Call { dest, ret_ty, .. } | Self::CallIndirect { dest, ret_ty, .. } => {
                dest.map(|id| (id, ret_ty))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SemanticTerminator {
    Jump {
        target: BlockId,
    },
    Branch {
        cond: ValueId,
        then_block: BlockId,
        else_block: BlockId,
    },
    Return {
        value: Option<ValueId>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SemanticBlock {
    pub id: BlockId,
    pub ops: Vec<SemanticOp>,
    pub terminator: SemanticTerminator,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SemanticParam {
    pub name: String,
    pub ty: ScalarType,
    pub value: ValueId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SemanticFunction {
    pub name: String,
    pub params: Vec<SemanticParam>,
    pub return_type: ScalarType,
    pub entry: BlockId,
    pub blocks: Vec<SemanticBlock>,
    pub span: Span,
}

impl SemanticFunction {
    pub fn is_loop_free(&self) -> bool {
        let mut adj: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
        for block in &self.blocks {
            let succs = match &block.terminator {
                SemanticTerminator::Jump { target } => vec![*target],
                SemanticTerminator::Branch {
                    then_block,
                    else_block,
                    ..
                } => vec![*then_block, *else_block],
                SemanticTerminator::Return { .. } => Vec::new(),
            };
            adj.insert(block.id, succs);
        }
        let mut color: BTreeMap<BlockId, u8> = BTreeMap::new();
        fn dfs(
            node: BlockId,
            adj: &BTreeMap<BlockId, Vec<BlockId>>,
            color: &mut BTreeMap<BlockId, u8>,
        ) -> bool {
            color.insert(node, 1);
            if let Some(succs) = adj.get(&node) {
                for &succ in succs {
                    match color.get(&succ).copied().unwrap_or(0) {
                        1 => return false,
                        0 if !dfs(succ, adj, color) => return false,
                        _ => {}
                    }
                }
            }
            color.insert(node, 2);
            true
        }
        dfs(self.entry, &adj, &mut color)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AggregateKind {
    Scalar { ty: ScalarType },
    Struct { struct_id: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StructField {
    pub name: String,
    pub kind: AggregateKind,
    /// `None` for non-array fields, `Some(len)` for fixed-size array fields.
    pub array_len: Option<u64>,
    pub byte_offset: u32,
    pub byte_size: u32,
    pub align_bytes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StructLayout {
    pub id: u32,
    pub name: String,
    pub fields: Vec<StructField>,
    pub total_bytes: u32,
    pub align_bytes: u32,
}

impl StructLayout {
    pub fn field_by_name(&self, name: &str) -> Option<&StructField> {
        self.fields.iter().find(|f| f.name == name)
    }
}

/// Round `offset` up to the next multiple of `align` (when `align > 0`).
pub fn align_up_u32(offset: u32, align: u32) -> u32 {
    if align <= 1 {
        offset
    } else {
        let rem = offset % align;
        if rem == 0 {
            offset
        } else {
            offset.saturating_add(align - rem)
        }
    }
}

/// Encode a scalar integer/pointer constant into `size` bytes with `big_endian`.
pub fn encode_scalar_bytes(value: u64, size: u32, big_endian: bool, out: &mut [u8]) {
    let n = (size as usize).min(out.len());
    for (i, slot) in out.iter_mut().take(n).enumerate() {
        let shift = if big_endian { (n - 1 - i) * 8 } else { i * 8 };
        *slot = ((value >> shift) & 0xFF) as u8;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GlobalVar {
    pub name: String,
    pub kind: AggregateKind,
    /// Element count (`1` for single scalar/struct, `N` for array global).
    pub count: u64,
    pub total_bytes: u64,
    pub align_bytes: u32,
    /// `None` means zero-initialized BSS storage.
    pub init_bytes: Option<Vec<u8>>,
    /// Pointer slots in `init_bytes` that hold the address of a function.
    pub relocs: Vec<GlobalReloc>,
    pub is_extern: bool,
    pub span: Span,
}

/// An 8-byte slot of a global's initializer that holds a symbol's address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GlobalReloc {
    pub offset: u64,
    pub symbol: String,
}

/// Signature of the code a function pointer may call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FnSignature {
    pub params: Vec<ScalarType>,
    pub ret: ScalarType,
}

impl GlobalVar {
    pub fn base_ptr_type(&self) -> Option<ScalarType> {
        match self.kind {
            AggregateKind::Scalar { ty } => ty.pointer_to(),
            AggregateKind::Struct { struct_id } => Some(ScalarType::struct_ptr(struct_id)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SemanticModule {
    pub name: String,
    pub contract: SemanticContract,
    pub structs: Vec<StructLayout>,
    pub globals: Vec<GlobalVar>,
    /// Signatures referenced by function pointer types.
    pub signatures: Vec<FnSignature>,
    pub functions: Vec<SemanticFunction>,
}

/// Module-wide facts that V0 checks every operation against.
struct ModuleContext<'a> {
    structs: &'a [StructLayout],
    globals: BTreeMap<&'a str, &'a GlobalVar>,
    fn_sigs: BTreeMap<&'a str, FnSignature>,
    signatures: &'a [FnSignature],
}

/// V0 structural validation of a [`SemanticModule`].
pub fn validate_module(module: &SemanticModule) -> Result<(), Vec<Diagnostic>> {
    let mut errors = Vec::new();
    validate_structs(module, &mut errors);
    validate_globals(module, &mut errors);
    let context = ModuleContext {
        structs: &module.structs,
        globals: module
            .globals
            .iter()
            .map(|g| (g.name.as_str(), g))
            .collect(),
        fn_sigs: module
            .functions
            .iter()
            .map(|f| {
                let signature = FnSignature {
                    params: f.params.iter().map(|p| p.ty).collect(),
                    ret: f.return_type,
                };
                (f.name.as_str(), signature)
            })
            .collect(),
        signatures: &module.signatures,
    };

    let mut seen_fns = BTreeSet::new();
    for func in &module.functions {
        if !seen_fns.insert(func.name.as_str()) {
            errors.push(Diagnostic::error(
                "V0_DUP_FN",
                format!("duplicate function `{}`", func.name),
                func.span.clone(),
            ));
        }
        validate_function(func, &context, &mut errors);
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn validate_structs(module: &SemanticModule, errors: &mut Vec<Diagnostic>) {
    let mut seen = BTreeSet::new();
    for (idx, st) in module.structs.iter().enumerate() {
        if st.id as usize != idx {
            errors.push(Diagnostic::error(
                "V0_BAD_STRUCT_ID",
                format!("struct `{}` id {} != index {idx}", st.name, st.id),
                Span::synthetic(&module.name),
            ));
        }
        if !seen.insert(st.name.as_str()) {
            errors.push(Diagnostic::error(
                "V0_DUP_STRUCT",
                format!("duplicate struct `{}`", st.name),
                Span::synthetic(&module.name),
            ));
        }
        for field in &st.fields {
            let end = field.byte_offset.saturating_add(field.byte_size);
            if end > st.total_bytes {
                errors.push(Diagnostic::error(
                    "V0_BAD_FIELD_OFFSET",
                    format!(
                        "struct `{}` field `{}` extends past total size {}",
                        st.name, field.name, st.total_bytes
                    ),
                    Span::synthetic(&module.name),
                ));
            }
        }
    }
}

fn validate_globals(module: &SemanticModule, errors: &mut Vec<Diagnostic>) {
    let mut seen = BTreeSet::new();
    for g in &module.globals {
        for reloc in &g.relocs {
            let in_bounds = reloc.offset.saturating_add(8) <= g.total_bytes;
            let known = module.functions.iter().any(|f| f.name == reloc.symbol);
            if !in_bounds || !known || g.init_bytes.is_none() {
                errors.push(Diagnostic::error(
                    "V0_BAD_GLOBAL",
                    format!(
                        "global `{}` has an invalid address slot for `{}`",
                        g.name, reloc.symbol
                    ),
                    g.span.clone(),
                ));
            }
        }
        if !seen.insert(g.name.as_str()) {
            errors.push(Diagnostic::error(
                "V0_DUP_GLOBAL",
                format!("duplicate global `{}`", g.name),
                g.span.clone(),
            ));
        }
        if g.count == 0 || g.total_bytes == 0 {
            errors.push(Diagnostic::error(
                "V0_BAD_GLOBAL",
                format!("global `{}` must have non-zero size", g.name),
                g.span.clone(),
            ));
        }
        if let AggregateKind::Struct { struct_id } = g.kind
            && module.structs.get(struct_id as usize).is_none()
        {
            errors.push(Diagnostic::error(
                "V0_BAD_STRUCT_ID",
                format!("global `{}` references unknown struct {struct_id}", g.name),
                g.span.clone(),
            ));
        }
        if let Some(bytes) = &g.init_bytes
            && bytes.len() as u64 != g.total_bytes
        {
            errors.push(Diagnostic::error(
                "V0_BAD_GLOBAL",
                format!(
                    "global `{}` init length {} != total_bytes {}",
                    g.name,
                    bytes.len(),
                    g.total_bytes
                ),
                g.span.clone(),
            ));
        }
    }
}

fn validate_function(
    func: &SemanticFunction,
    context: &ModuleContext<'_>,
    errors: &mut Vec<Diagnostic>,
) {
    let block_ids: BTreeSet<BlockId> = func.blocks.iter().map(|b| b.id).collect();
    if !block_ids.contains(&func.entry) {
        errors.push(Diagnostic::error(
            "V0_MISSING_ENTRY",
            format!(
                "function `{}` entry block {:?} does not exist",
                func.name, func.entry
            ),
            func.span.clone(),
        ));
    }

    let value_types = collect_and_validate_value_types(func, errors);
    for block in &func.blocks {
        for op in &block.ops {
            validate_op(op, func, context, &value_types, errors);
        }
        validate_terminator(&block.terminator, func, &block_ids, &value_types, errors);
    }

    // COMP-IR-01: forward must-definite-assignment analysis across reachable blocks.
    check_definite_assignment(func, errors);
}

fn collect_and_validate_value_types(
    func: &SemanticFunction,
    errors: &mut Vec<Diagnostic>,
) -> BTreeMap<ValueId, ScalarType> {
    let mut value_types: BTreeMap<ValueId, ScalarType> = BTreeMap::new();
    for param in &func.params {
        if !matches!(
            param.ty,
            ScalarType::Bool | ScalarType::Int { .. } | ScalarType::Ptr { .. }
        ) {
            errors.push(Diagnostic::error(
                "V0_BAD_PARAM_TYPE",
                format!(
                    "function `{}` parameter `{}` has invalid type {:?}",
                    func.name, param.name, param.ty
                ),
                func.span.clone(),
            ));
        }
        if matches!(param.ty, ScalarType::Ptr { depth: 0, .. }) {
            errors.push(Diagnostic::error(
                "V0_BAD_PTR_DEPTH",
                format!("parameter `{}` pointer depth must be >= 1", param.name),
                func.span.clone(),
            ));
        }
        value_types.insert(param.value, param.ty);
    }

    for block in &func.blocks {
        for op in &block.ops {
            let Some((dest, ty)) = op.dest() else {
                continue;
            };
            validate_dest_type(ty, &func.span, errors);
            value_types.entry(dest).or_insert(ty);
        }
    }
    value_types
}

fn validate_dest_type(ty: ScalarType, span: &Span, errors: &mut Vec<Diagnostic>) {
    if let ScalarType::Int { bits, .. } = ty
        && !matches!(bits, 8 | 16 | 32 | 64)
    {
        errors.push(Diagnostic::error(
            "V0_BAD_WIDTH",
            format!("unsupported integer width {bits} (expected byte-aligned 8, 16, 32, or 64)"),
            span.clone(),
        ));
    }
    if matches!(ty, ScalarType::Ptr { depth: 0, .. }) {
        errors.push(Diagnostic::error(
            "V0_BAD_PTR_DEPTH",
            "pointer depth must be >= 1".to_string(),
            span.clone(),
        ));
    }
}

fn validate_op(
    op: &SemanticOp,
    func: &SemanticFunction,
    context: &ModuleContext<'_>,
    value_types: &BTreeMap<ValueId, ScalarType>,
    errors: &mut Vec<Diagnostic>,
) {
    let span = &func.span;
    let structs = context.structs;
    let globals = &context.globals;
    match op {
        SemanticOp::Const { .. } => {}
        SemanticOp::Copy { ty, src, .. } => {
            check_val_type(value_types, *src, Some(*ty), span, errors);
        }
        SemanticOp::Binary {
            ty, kind, lhs, rhs, ..
        } => validate_binary_op(*ty, *kind, *lhs, *rhs, value_types, span, errors),
        SemanticOp::Unary { kind, src, ty, .. } => {
            let expected = if *kind == UnOp::BoolNot {
                ScalarType::Bool
            } else {
                *ty
            };
            check_val_type(value_types, *src, Some(expected), span, errors);
        }
        SemanticOp::Cast { from, to, src, .. } => {
            check_val_type(value_types, *src, Some(*from), span, errors);
            if from != to && (from.fn_sig().is_some() || to.fn_sig().is_some()) {
                errors.push(Diagnostic::error(
                    "V0_BAD_FNPTR_CAST",
                    format!("cannot convert {from:?} to {to:?}"),
                    span.clone(),
                ));
            }
            // Align with fission-dir::scalar_semantics: narrowing multi-bit -> Bool
            // is ambiguous (truncate vs `!= 0`) and must be rejected explicitly.
            if *to == ScalarType::Bool && from.bits() > 1 {
                errors.push(Diagnostic::error(
                    "V0_AMBIGUOUS_BOOL_CAST",
                    "narrowing multi-bit integer to bool is ambiguous; compare with `!= 0`",
                    span.clone(),
                ));
            }
        }
        SemanticOp::Select {
            ty,
            cond,
            when_true,
            when_false,
            ..
        } => {
            check_val_type(value_types, *cond, Some(ScalarType::Bool), span, errors);
            check_val_type(value_types, *when_true, Some(*ty), span, errors);
            check_val_type(value_types, *when_false, Some(*ty), span, errors);
        }
        SemanticOp::StackAlloc {
            ptr_ty,
            elem_ty,
            count,
            ..
        } => validate_stack_alloc(*ptr_ty, *elem_ty, *count, span, errors),
        SemanticOp::StructAlloc {
            ptr_ty,
            struct_id,
            count,
            ..
        } => validate_struct_alloc(*ptr_ty, *struct_id, *count, structs, span, errors),
        SemanticOp::GlobalAddr { ptr_ty, name, .. } => {
            validate_global_addr(*ptr_ty, name, globals, span, errors);
        }
        SemanticOp::FieldAddr {
            ptr_ty,
            base,
            byte_offset,
            ..
        } => validate_field_addr(
            *ptr_ty,
            *base,
            *byte_offset,
            structs,
            value_types,
            span,
            errors,
        ),
        SemanticOp::PtrAdd {
            ptr_ty,
            base,
            index,
            stride_bytes,
            ..
        } => validate_ptr_add(
            *ptr_ty,
            *base,
            *index,
            *stride_bytes,
            value_types,
            span,
            errors,
        ),
        SemanticOp::Load { ty, addr, .. } => {
            validate_mem_access("V0_BAD_LOAD", "load", *ty, *addr, value_types, span, errors);
        }
        SemanticOp::Store { ty, addr, value } => {
            validate_mem_access(
                "V0_BAD_STORE",
                "store",
                *ty,
                *addr,
                value_types,
                span,
                errors,
            );
            check_val_type(value_types, *value, Some(*ty), span, errors);
        }
        SemanticOp::Call {
            dest,
            ret_ty,
            callee,
            args,
        } => {
            let Some(signature) = context.fn_sigs.get(callee.as_str()) else {
                errors.push(Diagnostic::error(
                    "V0_UNKNOWN_CALLEE",
                    format!("call to unknown function `{callee}`"),
                    span.clone(),
                ));
                return;
            };
            let call = CallSite {
                target: callee,
                has_dest: dest.is_some(),
                ret_ty: *ret_ty,
                args,
            };
            validate_call(&call, signature, value_types, span, errors);
        }
        SemanticOp::FuncAddr { ptr_ty, name, .. } => {
            let declared = context.fn_sigs.get(name.as_str());
            let pointed = ptr_ty
                .fn_sig()
                .and_then(|id| context.signatures.get(id as usize));
            if declared.is_none() || declared != pointed {
                errors.push(Diagnostic::error(
                    "V0_BAD_FN_ADDR",
                    format!("address of `{name}` does not match type {ptr_ty:?}"),
                    span.clone(),
                ));
            }
        }
        SemanticOp::CallIndirect {
            dest,
            ret_ty,
            sig,
            callee,
            args,
        } => {
            let Some(signature) = context.signatures.get(*sig as usize) else {
                errors.push(Diagnostic::error(
                    "V0_BAD_SIG",
                    format!("unknown signature id {sig}"),
                    span.clone(),
                ));
                return;
            };
            check_val_type(
                value_types,
                *callee,
                Some(ScalarType::fn_ptr(*sig)),
                span,
                errors,
            );
            let call = CallSite {
                target: "<indirect>",
                has_dest: dest.is_some(),
                ret_ty: *ret_ty,
                args,
            };
            validate_call(&call, signature, value_types, span, errors);
        }
    }
}

/// The parts of a direct or indirect call that must agree with a signature.
struct CallSite<'a> {
    target: &'a str,
    has_dest: bool,
    ret_ty: ScalarType,
    args: &'a [ValueId],
}

fn validate_binary_op(
    ty: ScalarType,
    kind: BinOp,
    lhs: ValueId,
    rhs: ValueId,
    value_types: &BTreeMap<ValueId, ScalarType>,
    span: &Span,
    errors: &mut Vec<Diagnostic>,
) {
    let lt = value_types.get(&lhs).copied();
    let rt = value_types.get(&rhs).copied();
    if lt.is_none() || rt.is_none() {
        errors.push(Diagnostic::error(
            "V0_UNDEF_VALUE",
            "binary op reads an undefined value",
            span.clone(),
        ));
    } else if lt != rt {
        errors.push(Diagnostic::error(
            "V0_TYPE_MISMATCH",
            format!("binary op {kind:?} operand mismatch: {lt:?} vs {rt:?}"),
            span.clone(),
        ));
    }
    if kind.is_comparison() && ty != ScalarType::Bool {
        errors.push(Diagnostic::error(
            "V0_CMP_TYPE",
            format!("comparison {kind:?} must yield Bool, got {ty:?}"),
            span.clone(),
        ));
    }
    if matches!(lt, Some(ScalarType::Ptr { .. })) && !kind.is_comparison() {
        errors.push(Diagnostic::error(
            "V0_BAD_PTR_OP",
            format!("binary op {kind:?} is not valid on pointers; use PtrAdd"),
            span.clone(),
        ));
    }
}

fn validate_stack_alloc(
    ptr_ty: ScalarType,
    elem_ty: ScalarType,
    count: u64,
    span: &Span,
    errors: &mut Vec<Diagnostic>,
) {
    if count == 0 || elem_ty == ScalarType::Void {
        errors.push(Diagnostic::error(
            "V0_BAD_ALLOC_COUNT",
            format!("invalid stack allocation: {count} x {elem_ty:?}"),
            span.clone(),
        ));
    }
    if ptr_ty.deref_type() != Some(elem_ty) {
        errors.push(Diagnostic::error(
            "V0_BAD_ALLOC_TYPE",
            format!("stack alloc pointer type {ptr_ty:?} does not point to {elem_ty:?}"),
            span.clone(),
        ));
    }
}

fn validate_struct_alloc(
    ptr_ty: ScalarType,
    struct_id: u32,
    count: u64,
    structs: &[StructLayout],
    span: &Span,
    errors: &mut Vec<Diagnostic>,
) {
    if count == 0 {
        errors.push(Diagnostic::error(
            "V0_BAD_ALLOC_COUNT",
            format!("invalid struct allocation count {count}"),
            span.clone(),
        ));
    }
    if structs.get(struct_id as usize).is_none() {
        errors.push(Diagnostic::error(
            "V0_BAD_STRUCT_ID",
            format!("unknown struct id {struct_id}"),
            span.clone(),
        ));
    }
    if ptr_ty.deref_struct_id() != Some(struct_id) {
        errors.push(Diagnostic::error(
            "V0_BAD_ALLOC_TYPE",
            format!("struct alloc pointer type {ptr_ty:?} does not point to struct {struct_id}"),
            span.clone(),
        ));
    }
}

fn validate_global_addr(
    ptr_ty: ScalarType,
    name: &str,
    globals: &BTreeMap<&str, &GlobalVar>,
    span: &Span,
    errors: &mut Vec<Diagnostic>,
) {
    let Some(g) = globals.get(name) else {
        errors.push(Diagnostic::error(
            "V0_BAD_GLOBAL",
            format!("GlobalAddr references unknown global `{name}`"),
            span.clone(),
        ));
        return;
    };
    if g.base_ptr_type() != Some(ptr_ty) {
        errors.push(Diagnostic::error(
            "V0_BAD_GLOBAL",
            format!(
                "GlobalAddr for `{name}` expected {:?}, got {ptr_ty:?}",
                g.base_ptr_type()
            ),
            span.clone(),
        ));
    }
}

fn validate_field_addr(
    ptr_ty: ScalarType,
    base: ValueId,
    byte_offset: u32,
    structs: &[StructLayout],
    value_types: &BTreeMap<ValueId, ScalarType>,
    span: &Span,
    errors: &mut Vec<Diagnostic>,
) {
    if !ptr_ty.is_pointer() {
        errors.push(Diagnostic::error(
            "V0_BAD_FIELD_OFFSET",
            format!("FieldAddr result must be pointer, got {ptr_ty:?}"),
            span.clone(),
        ));
    }
    let Some(base_ty) = value_types.get(&base).copied() else {
        errors.push(Diagnostic::error(
            "V0_UNDEF_VALUE",
            "FieldAddr reads an undefined base pointer",
            span.clone(),
        ));
        return;
    };
    let Some(struct_id) = base_ty.deref_struct_id() else {
        errors.push(Diagnostic::error(
            "V0_BAD_FIELD_OFFSET",
            format!("FieldAddr base must be a struct pointer, got {base_ty:?}"),
            span.clone(),
        ));
        return;
    };
    match structs.get(struct_id as usize) {
        Some(layout) if byte_offset < layout.total_bytes => {}
        Some(layout) => errors.push(Diagnostic::error(
            "V0_BAD_FIELD_OFFSET",
            format!(
                "FieldAddr offset {byte_offset} >= struct `{}` size {}",
                layout.name, layout.total_bytes
            ),
            span.clone(),
        )),
        None => errors.push(Diagnostic::error(
            "V0_BAD_STRUCT_ID",
            format!("FieldAddr references unknown struct id {struct_id}"),
            span.clone(),
        )),
    }
}

fn validate_ptr_add(
    ptr_ty: ScalarType,
    base: ValueId,
    index: ValueId,
    stride_bytes: u64,
    value_types: &BTreeMap<ValueId, ScalarType>,
    span: &Span,
    errors: &mut Vec<Diagnostic>,
) {
    check_val_type(value_types, base, Some(ptr_ty), span, errors);
    if !matches!(value_types.get(&index).copied(), Some(ty) if ty.is_integer()) {
        errors.push(Diagnostic::error(
            "V0_BAD_PTR_ARITH",
            format!(
                "PtrAdd index must be integer, got {:?}",
                value_types.get(&index).copied()
            ),
            span.clone(),
        ));
    }
    if stride_bytes == 0
        || (ptr_ty.deref_struct_id().is_none()
            && matches!(ptr_ty.deref_type(), None | Some(ScalarType::Void)))
    {
        errors.push(Diagnostic::error(
            "V0_BAD_PTR_ARITH",
            format!("invalid PtrAdd on {ptr_ty:?} with stride {stride_bytes}"),
            span.clone(),
        ));
    }
}

fn validate_mem_access(
    code: &str,
    verb: &str,
    ty: ScalarType,
    addr: ValueId,
    value_types: &BTreeMap<ValueId, ScalarType>,
    span: &Span,
    errors: &mut Vec<Diagnostic>,
) {
    if ty == ScalarType::Void {
        errors.push(Diagnostic::error(
            code,
            format!("cannot {verb} Void in memory"),
            span.clone(),
        ));
    }
    let ptr_ty = value_types.get(&addr).copied();
    if !matches!(ptr_ty, Some(p) if p.deref_type() == Some(ty)) {
        errors.push(Diagnostic::error(
            code,
            format!("cannot {verb} {ty:?} with pointer type {ptr_ty:?}"),
            span.clone(),
        ));
    }
}

fn validate_call(
    call: &CallSite<'_>,
    signature: &FnSignature,
    value_types: &BTreeMap<ValueId, ScalarType>,
    span: &Span,
    errors: &mut Vec<Diagnostic>,
) {
    let callee = call.target;
    if call.args.len() != signature.params.len() {
        errors.push(Diagnostic::error(
            "V0_ARITY_MISMATCH",
            format!(
                "call to `{callee}` expected {} args, got {}",
                signature.params.len(),
                call.args.len()
            ),
            span.clone(),
        ));
    } else {
        for (&arg, &pty) in call.args.iter().zip(signature.params.iter()) {
            check_val_type(value_types, arg, Some(pty), span, errors);
        }
    }
    if call.ret_ty != signature.ret {
        errors.push(Diagnostic::error(
            "V0_RET_TYPE_MISMATCH",
            format!(
                "call to `{callee}` return type {:?} != declared {:?}",
                call.ret_ty, signature.ret
            ),
            span.clone(),
        ));
    }
    if call.ret_ty == ScalarType::Void && call.has_dest {
        errors.push(Diagnostic::error(
            "V0_VOID_DEST",
            format!("void call `{callee}` cannot assign a value"),
            span.clone(),
        ));
    }
}

fn validate_terminator(
    terminator: &SemanticTerminator,
    func: &SemanticFunction,
    block_ids: &BTreeSet<BlockId>,
    value_types: &BTreeMap<ValueId, ScalarType>,
    errors: &mut Vec<Diagnostic>,
) {
    let span = &func.span;
    match terminator {
        SemanticTerminator::Jump { target } => {
            if !block_ids.contains(target) {
                errors.push(Diagnostic::error(
                    "V0_BAD_TARGET",
                    format!("jump target {:?} does not exist", target),
                    span.clone(),
                ));
            }
        }
        SemanticTerminator::Branch {
            cond,
            then_block,
            else_block,
        } => {
            check_val_type(value_types, *cond, Some(ScalarType::Bool), span, errors);
            if !block_ids.contains(then_block) || !block_ids.contains(else_block) {
                errors.push(Diagnostic::error(
                    "V0_BAD_TARGET",
                    "branch target block does not exist",
                    span.clone(),
                ));
            }
        }
        SemanticTerminator::Return { value } => match (func.return_type, value) {
            (ScalarType::Void, Some(_)) => {
                errors.push(Diagnostic::error(
                    "V0_RET_MISMATCH",
                    format!("void function `{}` cannot return a value", func.name),
                    span.clone(),
                ));
            }
            (ScalarType::Void, None) => {}
            (expected, Some(v)) => {
                check_val_type(value_types, *v, Some(expected), span, errors);
            }
            (expected, None) => {
                errors.push(Diagnostic::error(
                    "V0_RET_MISSING",
                    format!("function `{}` must return {:?}", func.name, expected),
                    span.clone(),
                ));
            }
        },
    }
}

fn build_cfg_edges(
    func: &SemanticFunction,
    block_map: &BTreeMap<BlockId, &SemanticBlock>,
) -> (
    BTreeMap<BlockId, Vec<BlockId>>,
    BTreeMap<BlockId, Vec<BlockId>>,
) {
    let mut succs: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
    let mut preds: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
    for block in &func.blocks {
        let targets = match &block.terminator {
            SemanticTerminator::Jump { target } => vec![*target],
            SemanticTerminator::Branch {
                then_block,
                else_block,
                ..
            } => vec![*then_block, *else_block],
            SemanticTerminator::Return { .. } => Vec::new(),
        };
        for &t in &targets {
            if block_map.contains_key(&t) {
                preds.entry(t).or_default().push(block.id);
            }
        }
        succs.insert(block.id, targets);
    }
    (succs, preds)
}

fn compute_reachable(
    entry: BlockId,
    block_map: &BTreeMap<BlockId, &SemanticBlock>,
    succs: &BTreeMap<BlockId, Vec<BlockId>>,
) -> BTreeSet<BlockId> {
    let mut reachable = BTreeSet::from([entry]);
    let mut work = vec![entry];
    while let Some(bb) = work.pop() {
        if let Some(targets) = succs.get(&bb) {
            for &t in targets {
                if block_map.contains_key(&t) && reachable.insert(t) {
                    work.push(t);
                }
            }
        }
    }
    reachable
}

/// Forward must-definite-assignment analysis (`in[B] = ⋂ out[P]`, `out[B] = in[B] ∪ defs[B]`).
///
/// Unlike single-def-block SSA dominance, this accurately accepts values
/// initialized on *every* incoming path (for example, both arms of an
/// `if`/`else`) while still rejecting any use that can be reached without a
/// prior definition.
fn check_definite_assignment(func: &SemanticFunction, errors: &mut Vec<Diagnostic>) {
    let block_map: BTreeMap<BlockId, &SemanticBlock> =
        func.blocks.iter().map(|b| (b.id, b)).collect();
    if !block_map.contains_key(&func.entry) {
        return;
    }

    let (succs, preds) = build_cfg_edges(func, &block_map);
    let reachable = compute_reachable(func.entry, &block_map, &succs);
    let params: BTreeSet<ValueId> = func.params.iter().map(|p| p.value).collect();

    let mut defs_by_block: BTreeMap<BlockId, BTreeSet<ValueId>> = BTreeMap::new();
    let mut all_values: BTreeSet<ValueId> = params.clone();
    for &bb in &reachable {
        let defs: BTreeSet<ValueId> = block_map[&bb]
            .ops
            .iter()
            .filter_map(|op| op.dest().map(|(v, _)| v))
            .collect();
        all_values.extend(defs.iter().copied());
        defs_by_block.insert(bb, defs);
    }

    let mut in_sets: BTreeMap<BlockId, BTreeSet<ValueId>> = BTreeMap::new();
    let mut out_sets: BTreeMap<BlockId, BTreeSet<ValueId>> = BTreeMap::new();
    for &bb in &reachable {
        if bb == func.entry {
            let mut out = params.clone();
            out.extend(defs_by_block[&bb].iter().copied());
            in_sets.insert(bb, params.clone());
            out_sets.insert(bb, out);
        } else {
            in_sets.insert(bb, all_values.clone());
            out_sets.insert(bb, all_values.clone());
        }
    }

    let mut changed = true;
    while changed {
        changed = false;
        for &bb in &reachable {
            if bb == func.entry {
                continue;
            }
            let r_preds: Vec<BlockId> = preds
                .get(&bb)
                .into_iter()
                .flatten()
                .copied()
                .filter(|p| reachable.contains(p))
                .collect();
            let mut next_in = if let Some(&first) = r_preds.first() {
                out_sets[&first].clone()
            } else {
                BTreeSet::new()
            };
            for &p in r_preds.iter().skip(1) {
                next_in.retain(|v| out_sets[&p].contains(v));
            }
            let mut next_out = next_in.clone();
            next_out.extend(defs_by_block[&bb].iter().copied());
            if next_in != in_sets[&bb] || next_out != out_sets[&bb] {
                in_sets.insert(bb, next_in);
                out_sets.insert(bb, next_out);
                changed = true;
            }
        }
    }

    for &bb in &reachable {
        let block = block_map[&bb];
        let mut defined = in_sets[&bb].clone();
        for op in &block.ops {
            check_op_uses(op, &defined, bb, &func.span, errors);
            if let Some((dest, _)) = op.dest() {
                defined.insert(dest);
            }
        }
        match &block.terminator {
            SemanticTerminator::Branch { cond, .. } => {
                check_value_defined(*cond, &defined, bb, &func.span, errors);
            }
            SemanticTerminator::Return { value: Some(v) } => {
                check_value_defined(*v, &defined, bb, &func.span, errors);
            }
            SemanticTerminator::Jump { .. } | SemanticTerminator::Return { value: None } => {}
        }
    }
}

fn check_op_uses(
    op: &SemanticOp,
    defined: &BTreeSet<ValueId>,
    bb: BlockId,
    span: &Span,
    errors: &mut Vec<Diagnostic>,
) {
    match op {
        SemanticOp::Const { .. }
        | SemanticOp::StackAlloc { .. }
        | SemanticOp::StructAlloc { .. }
        | SemanticOp::GlobalAddr { .. }
        | SemanticOp::FuncAddr { .. } => {}
        SemanticOp::Copy { src, .. }
        | SemanticOp::Unary { src, .. }
        | SemanticOp::Cast { src, .. }
        | SemanticOp::FieldAddr { base: src, .. }
        | SemanticOp::Load { addr: src, .. } => {
            check_value_defined(*src, defined, bb, span, errors);
        }
        SemanticOp::Binary { lhs, rhs, .. }
        | SemanticOp::PtrAdd {
            base: lhs,
            index: rhs,
            ..
        }
        | SemanticOp::Store {
            addr: lhs,
            value: rhs,
            ..
        } => {
            check_value_defined(*lhs, defined, bb, span, errors);
            check_value_defined(*rhs, defined, bb, span, errors);
        }
        SemanticOp::Select {
            cond,
            when_true,
            when_false,
            ..
        } => {
            check_value_defined(*cond, defined, bb, span, errors);
            check_value_defined(*when_true, defined, bb, span, errors);
            check_value_defined(*when_false, defined, bb, span, errors);
        }
        SemanticOp::Call { args, .. } => {
            for &arg in args {
                check_value_defined(arg, defined, bb, span, errors);
            }
        }
        SemanticOp::CallIndirect { callee, args, .. } => {
            for &value in std::iter::once(callee).chain(args) {
                check_value_defined(value, defined, bb, span, errors);
            }
        }
    }
}

fn check_value_defined(
    v: ValueId,
    defined: &BTreeSet<ValueId>,
    bb: BlockId,
    span: &Span,
    errors: &mut Vec<Diagnostic>,
) {
    if !defined.contains(&v) {
        errors.push(Diagnostic::error(
            "V0_USE_NOT_DEFINITELY_ASSIGNED",
            format!(
                "value {:?} used in block {:?} is not definitely assigned on all incoming paths",
                v, bb
            ),
            span.clone(),
        ));
    }
}

fn check_val_type(
    env: &BTreeMap<ValueId, ScalarType>,
    id: ValueId,
    expected: Option<ScalarType>,
    span: &Span,
    errors: &mut Vec<Diagnostic>,
) {
    match (env.get(&id).copied(), expected) {
        (None, _) => errors.push(Diagnostic::error(
            "V0_UNDEF_VALUE",
            format!("use of undefined value {:?}", id),
            span.clone(),
        )),
        (Some(actual), Some(exp)) if actual != exp => errors.push(Diagnostic::error(
            "V0_TYPE_MISMATCH",
            format!("expected {exp:?}, got {actual:?} for value {:?}", id),
            span.clone(),
        )),
        _ => {}
    }
}
