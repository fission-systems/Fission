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

/// Scalar type with explicit bit width and signedness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScalarType {
    Void,
    Bool,
    Int { bits: u16, signed: bool },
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
        }
    }

    pub fn byte_size(self) -> u32 {
        match self {
            Self::Void => 0,
            Self::Bool => 1,
            Self::Int { bits, .. } => (u32::from(bits)).div_ceil(8),
        }
    }

    pub fn is_signed(self) -> bool {
        matches!(self, Self::Int { signed: true, .. })
    }

    pub fn is_integer(self) -> bool {
        matches!(self, Self::Int { .. })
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
    Call {
        dest: Option<ValueId>,
        ret_ty: ScalarType,
        callee: String,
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
            | Self::Select { dest, ty, .. } => Some((dest, ty)),
            Self::Call { dest, ret_ty, .. } => dest.map(|id| (id, ret_ty)),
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SemanticModule {
    pub name: String,
    pub contract: SemanticContract,
    pub functions: Vec<SemanticFunction>,
}

/// V0 structural validation of a [`SemanticModule`].
pub fn validate_module(module: &SemanticModule) -> Result<(), Vec<Diagnostic>> {
    let mut errors = Vec::new();
    let fn_sigs: BTreeMap<&str, (Vec<ScalarType>, ScalarType)> = module
        .functions
        .iter()
        .map(|f| {
            (
                f.name.as_str(),
                (f.params.iter().map(|p| p.ty).collect(), f.return_type),
            )
        })
        .collect();

    let mut seen_fns = BTreeSet::new();
    for func in &module.functions {
        if !seen_fns.insert(func.name.as_str()) {
            errors.push(Diagnostic::error(
                "V0_DUP_FN",
                format!("duplicate function `{}`", func.name),
                func.span.clone(),
            ));
        }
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

        let mut value_types: BTreeMap<ValueId, ScalarType> = BTreeMap::new();
        for param in &func.params {
            if !matches!(param.ty, ScalarType::Bool | ScalarType::Int { .. }) {
                errors.push(Diagnostic::error(
                    "V0_BAD_PARAM_TYPE",
                    format!(
                        "function `{}` parameter `{}` has invalid scalar type {:?}",
                        func.name, param.name, param.ty
                    ),
                    func.span.clone(),
                ));
            }
            value_types.insert(param.value, param.ty);
        }

        for block in &func.blocks {
            for op in &block.ops {
                if let Some((dest, ty)) = op.dest() {
                    if let ScalarType::Int { bits, .. } = ty
                        && !matches!(bits, 8 | 16 | 32 | 64)
                    {
                        errors.push(Diagnostic::error(
                            "V0_BAD_WIDTH",
                            format!(
                                "unsupported integer width {bits} (expected byte-aligned 8, 16, 32, or 64)"
                            ),
                            func.span.clone(),
                        ));
                    }
                    value_types.entry(dest).or_insert(ty);
                }
            }
        }

        for block in &func.blocks {
            for op in &block.ops {
                match op {
                    SemanticOp::Const { .. } => {}
                    SemanticOp::Copy { ty, src, .. } => {
                        check_val_type(&value_types, *src, Some(*ty), &func.span, &mut errors);
                    }
                    SemanticOp::Binary {
                        ty, kind, lhs, rhs, ..
                    } => {
                        let lt = value_types.get(lhs).copied();
                        let rt = value_types.get(rhs).copied();
                        if lt.is_none() || rt.is_none() {
                            errors.push(Diagnostic::error(
                                "V0_UNDEF_VALUE",
                                "binary op reads an undefined value",
                                func.span.clone(),
                            ));
                        } else if lt != rt {
                            errors.push(Diagnostic::error(
                                "V0_TYPE_MISMATCH",
                                format!("binary op {kind:?} operand mismatch: {lt:?} vs {rt:?}"),
                                func.span.clone(),
                            ));
                        }
                        if kind.is_comparison() && *ty != ScalarType::Bool {
                            errors.push(Diagnostic::error(
                                "V0_CMP_TYPE",
                                format!("comparison {kind:?} must yield Bool, got {ty:?}"),
                                func.span.clone(),
                            ));
                        }
                    }
                    SemanticOp::Unary { kind, src, ty, .. } => {
                        let expected = if *kind == UnOp::BoolNot {
                            ScalarType::Bool
                        } else {
                            *ty
                        };
                        check_val_type(&value_types, *src, Some(expected), &func.span, &mut errors);
                    }
                    SemanticOp::Cast { from, to, src, .. } => {
                        check_val_type(&value_types, *src, Some(*from), &func.span, &mut errors);
                        // Align with fission-dir::scalar_semantics: narrowing multi-bit -> Bool
                        // is ambiguous (truncate vs `!= 0`) and must be rejected explicitly.
                        if *to == ScalarType::Bool && from.bits() > 1 {
                            errors.push(Diagnostic::error(
                                "V0_AMBIGUOUS_BOOL_CAST",
                                "narrowing multi-bit integer to bool is ambiguous; compare with `!= 0`",
                                func.span.clone(),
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
                        check_val_type(
                            &value_types,
                            *cond,
                            Some(ScalarType::Bool),
                            &func.span,
                            &mut errors,
                        );
                        check_val_type(
                            &value_types,
                            *when_true,
                            Some(*ty),
                            &func.span,
                            &mut errors,
                        );
                        check_val_type(
                            &value_types,
                            *when_false,
                            Some(*ty),
                            &func.span,
                            &mut errors,
                        );
                    }
                    SemanticOp::Call {
                        dest,
                        ret_ty,
                        callee,
                        args,
                    } => {
                        let Some((param_tys, expected_ret)) = fn_sigs.get(callee.as_str()) else {
                            errors.push(Diagnostic::error(
                                "V0_UNKNOWN_CALLEE",
                                format!("call to unknown function `{callee}`"),
                                func.span.clone(),
                            ));
                            continue;
                        };
                        if args.len() != param_tys.len() {
                            errors.push(Diagnostic::error(
                                "V0_ARITY_MISMATCH",
                                format!(
                                    "call to `{callee}` expected {} args, got {}",
                                    param_tys.len(),
                                    args.len()
                                ),
                                func.span.clone(),
                            ));
                        } else {
                            for (&arg, &pty) in args.iter().zip(param_tys.iter()) {
                                check_val_type(
                                    &value_types,
                                    arg,
                                    Some(pty),
                                    &func.span,
                                    &mut errors,
                                );
                            }
                        }
                        if ret_ty != expected_ret {
                            errors.push(Diagnostic::error(
                                "V0_RET_TYPE_MISMATCH",
                                format!(
                                    "call to `{callee}` return type {ret_ty:?} != declared {expected_ret:?}"
                                ),
                                func.span.clone(),
                            ));
                        }
                        if *ret_ty == ScalarType::Void && dest.is_some() {
                            errors.push(Diagnostic::error(
                                "V0_VOID_DEST",
                                format!("void call `{callee}` cannot assign a value"),
                                func.span.clone(),
                            ));
                        }
                    }
                }
            }
            match &block.terminator {
                SemanticTerminator::Jump { target } => {
                    if !block_ids.contains(target) {
                        errors.push(Diagnostic::error(
                            "V0_BAD_TARGET",
                            format!("jump target {:?} does not exist", target),
                            func.span.clone(),
                        ));
                    }
                }
                SemanticTerminator::Branch {
                    cond,
                    then_block,
                    else_block,
                } => {
                    check_val_type(
                        &value_types,
                        *cond,
                        Some(ScalarType::Bool),
                        &func.span,
                        &mut errors,
                    );
                    if !block_ids.contains(then_block) || !block_ids.contains(else_block) {
                        errors.push(Diagnostic::error(
                            "V0_BAD_TARGET",
                            "branch target block does not exist",
                            func.span.clone(),
                        ));
                    }
                }
                SemanticTerminator::Return { value } => match (func.return_type, value) {
                    (ScalarType::Void, Some(_)) => {
                        errors.push(Diagnostic::error(
                            "V0_RET_MISMATCH",
                            format!("void function `{}` cannot return a value", func.name),
                            func.span.clone(),
                        ));
                    }
                    (ScalarType::Void, None) => {}
                    (expected, Some(v)) => {
                        check_val_type(&value_types, *v, Some(expected), &func.span, &mut errors);
                    }
                    (expected, None) => {
                        errors.push(Diagnostic::error(
                            "V0_RET_MISSING",
                            format!("function `{}` must return {:?}", func.name, expected),
                            func.span.clone(),
                        ));
                    }
                },
            }
        }

        // COMP-IR-01: forward must-definite-assignment analysis across reachable blocks.
        check_definite_assignment(func, &mut errors);
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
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
        SemanticOp::Const { .. } => {}
        SemanticOp::Copy { src, .. }
        | SemanticOp::Unary { src, .. }
        | SemanticOp::Cast { src, .. } => {
            check_value_defined(*src, defined, bb, span, errors);
        }
        SemanticOp::Binary { lhs, rhs, .. } => {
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
