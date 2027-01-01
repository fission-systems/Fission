//! Block-level, SSA-native Flat-PreHIR contract (ADR 0046).
//!
//! `FlatPreHirFunction` is the immutable hand-off boundary between the
//! SSA-native builder (`builder_v2`) and standalone CFG structuring (FCS).
//! Every binding carries a dense [`BindingId`] and [`StorageId`] so display
//! renaming cannot sever provenance, and all side metadata previously stored
//! in builder fields or per-thread channels travels explicitly on the value.
//!
//! Structured control statements (`If`, `While`, `DoWhile`, `For`, `Switch`,
//! `Label`, `Goto`, `Return`, `Break`, `Continue`) are forbidden inside
//! [`FlatBlock::stmts`]; see [`super::validate_flat_prehir`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use fission_core::CallingConvention;
pub use fission_midend_core::ir::BindingId;
use fission_midend_core::ir::{CallSummary, NirBindingOrigin, NirBuildStats, NirType, StmtOrigin};
use indexmap::IndexMap;

use super::{PreHirBinding, PreHirExpr, PreHirFunction, PreHirStmt};

/// Dense index into [`FlatPreHirFunction::blocks`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockId(pub u32);

impl BlockId {
    #[must_use]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Dense index into [`FlatPreHirFunction::storages`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageId(pub u32);

impl StorageId {
    #[must_use]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Backing storage class of a [`FlatBinding`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FlatStorage {
    Register {
        space_id: u64,
        offset: u64,
        size: u32,
    },
    Stack {
        offset: i64,
        size: u32,
        cfa_offset: Option<i64>,
    },
    Global {
        address: u64,
        size: u32,
    },
    Temp {
        size: u32,
    },
}

impl FlatStorage {
    #[must_use]
    pub const fn byte_size(&self) -> u32 {
        match *self {
            Self::Register { size, .. }
            | Self::Stack { size, .. }
            | Self::Global { size, .. }
            | Self::Temp { size } => size,
        }
    }
}

/// Storage table entry indexed by [`StorageId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatStorageEntry {
    pub id: StorageId,
    pub storage: FlatStorage,
}

/// Parameter or local binding with identity decoupled from its display name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatBinding {
    pub id: BindingId,
    pub name: String,
    pub ty: NirType,
    pub surface_type_name: Option<String>,
    pub storage: StorageId,
    pub origin: Option<NirBindingOrigin>,
    pub initializer: Option<PreHirExpr>,
    /// `(offset, size)` provenance that replaces thread-local `REGISTER_ORIGINS`.
    pub register_origin: Option<(u64, u32)>,
    /// Defining/recovered instruction addresses for debug and provenance reporting.
    pub instruction_addresses: Vec<u64>,
}

impl FlatBinding {
    #[must_use]
    pub fn to_prehir_binding(&self) -> PreHirBinding {
        PreHirBinding {
            name: self.name.clone(),
            ty: self.ty.clone(),
            surface_type_name: self.surface_type_name.clone(),
            origin: self.origin,
            initializer: self.initializer.clone(),
        }
    }

    /// Declared bit width of this binding, falling back to its storage size when
    /// `self.ty` is [`NirType::Unknown`].
    #[must_use]
    pub fn bit_width(&self, storages: &[FlatStorageEntry], pointer_bits: u32) -> Option<u32> {
        match &self.ty {
            NirType::Int { bits, .. } | NirType::Float { bits } => Some(*bits),
            NirType::Bool => Some(1),
            NirType::Ptr(_) => Some(pointer_bits),
            NirType::Aggregate { size, .. } if *size > 0 => size.checked_mul(8),
            NirType::Vector(vec_ty) => u32::try_from(vec_ty.bytes()).ok()?.checked_mul(8),
            NirType::Unknown | NirType::Aggregate { .. } => storages
                .get(self.storage.index())
                .and_then(|entry| entry.storage.byte_size().checked_mul(8)),
        }
    }
}

/// One arm of a [`FlatTerm::Switch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatSwitchCase {
    pub values: Vec<i64>,
    pub target: BlockId,
}

/// Explicit control-flow terminator of a [`FlatBlock`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlatTerm {
    Jump {
        target: BlockId,
    },
    Branch {
        cond: PreHirExpr,
        origin: StmtOrigin,
        then_target: BlockId,
        else_target: BlockId,
    },
    Switch {
        selector: PreHirExpr,
        origin: StmtOrigin,
        cases: Vec<FlatSwitchCase>,
        default: Option<BlockId>,
        /// Statement executed when an open jump table misses every known case
        /// (ADR 0038 §2.7). Mutually exclusive with `default`.
        fallback_stmt: Option<PreHirStmt>,
    },
    Return {
        value: Option<PreHirExpr>,
        origin: StmtOrigin,
    },
    /// Function-exiting transfer such as a tail call, noreturn call, or
    /// unresolved indirect transfer.
    Leave {
        stmt: PreHirStmt,
    },
    /// Successor-less leaf block (`Fallthrough(None)` / trap / split-stack exit).
    Trap {
        stmt: Option<PreHirStmt>,
    },
}

impl FlatTerm {
    /// Outgoing block targets in edge-slot order (may contain duplicates when
    /// both arms of a branch or multiple switch cases target the same block).
    #[must_use]
    pub fn edge_targets(&self) -> Vec<BlockId> {
        match self {
            Self::Jump { target } => vec![*target],
            Self::Branch {
                then_target,
                else_target,
                ..
            } => vec![*then_target, *else_target],
            Self::Switch { cases, default, .. } => {
                let mut targets = Vec::with_capacity(cases.len() + usize::from(default.is_some()));
                for case in cases {
                    targets.push(case.target);
                }
                if let Some(target) = default {
                    targets.push(*target);
                }
                targets
            }
            Self::Return { .. } | Self::Leave { .. } | Self::Trap { .. } => Vec::new(),
        }
    }

    /// Unique outgoing block targets in first-seen deterministic order.
    #[must_use]
    pub fn distinct_successors(&self) -> Vec<BlockId> {
        let mut out = Vec::new();
        for target in self.edge_targets() {
            if !out.contains(&target) {
                out.push(target);
            }
        }
        out
    }

    /// Whether this terminator exits or halts the function instead of jumping
    /// to another block.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Return { .. } | Self::Leave { .. } | Self::Trap { .. }
        )
    }
}

/// One basic block with flat statements and an explicit terminator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatBlock {
    pub id: BlockId,
    /// Stable block key used for label naming (matches `block_target_key`).
    pub target_key: u64,
    pub start_address: u64,
    /// Flat operations only (`Assign`, `Expr`, `VaStart`).
    pub stmts: Vec<PreHirStmt>,
    pub term: FlatTerm,
    /// True when the block performs no stores or calls (pure computation).
    pub only_computes: bool,
    /// True when introduced by critical-edge copy splitting.
    pub is_synthetic_edge_block: bool,
}

impl FlatBlock {
    #[must_use]
    pub fn is_empty_body(&self) -> bool {
        self.stmts.is_empty()
    }
}

/// Calling-convention and target layout metadata carried on [`FlatPreHirFunction`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatAbiContract {
    pub calling_convention: CallingConvention,
    pub int_param_offsets: Vec<u64>,
    pub float_param_offsets: Vec<u64>,
    pub float_param_regs: Vec<Vec<fission_midend_core::FloatParamReg>>,
    pub float_shares_int_slots: bool,
    pub abi_register_names: fission_midend_core::AbiRegisterNames,
    pub is_64bit: bool,
    pub is_big_endian: bool,
    pub suppress_entry_register_params: bool,
    pub variadic_fixed_arity: Option<usize>,
    pub debug_cfa_stack_offset_bias: Option<i64>,
}

impl Default for FlatAbiContract {
    fn default() -> Self {
        Self {
            calling_convention: CallingConvention::default(),
            int_param_offsets: Vec::new(),
            float_param_offsets: Vec::new(),
            float_param_regs: Vec::new(),
            float_shares_int_slots: false,
            abi_register_names: fission_midend_core::AbiRegisterNames::default(),
            is_64bit: true,
            is_big_endian: false,
            suppress_entry_register_params: false,
            variadic_fixed_arity: None,
            debug_cfa_stack_offset_bias: None,
        }
    }
}

impl FlatAbiContract {
    #[must_use]
    pub const fn pointer_bits(&self) -> u32 {
        if self.is_64bit { 64 } else { 32 }
    }
}

/// Side metadata emitted alongside flat blocks so downstream stages never read
/// builder fields or thread-local channels.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FlatSideMetadata {
    pub string_literal_addresses: BTreeMap<String, Option<u64>>,
    pub string_literal_alternates: BTreeMap<String, String>,
    pub refined_operand_metatype_names: BTreeSet<String>,
    pub callee_summaries: Arc<IndexMap<String, CallSummary>>,
}

/// Complete, immutable, block-level PreHIR representation of a function.
#[derive(Debug, Clone, PartialEq)]
pub struct FlatPreHirFunction {
    pub name: String,
    pub entry: BlockId,
    /// Additional function entries (for example LSDA catch/landing pads).
    pub landing_pads: Vec<BlockId>,
    pub blocks: Vec<FlatBlock>,
    pub storages: Vec<FlatStorageEntry>,
    pub bindings: Vec<FlatBinding>,
    /// Ordered subset of `bindings` representing formal parameters.
    pub param_ids: Vec<BindingId>,
    pub return_type: NirType,
    pub surface_return_type_name: Option<String>,
    pub abi: FlatAbiContract,
    pub metadata: FlatSideMetadata,
    pub stats: NirBuildStats,
}

impl Default for FlatPreHirFunction {
    fn default() -> Self {
        Self {
            name: String::new(),
            entry: BlockId(0),
            landing_pads: Vec::new(),
            blocks: Vec::new(),
            storages: Vec::new(),
            bindings: Vec::new(),
            param_ids: Vec::new(),
            return_type: NirType::Unknown,
            surface_return_type_name: None,
            abi: FlatAbiContract::default(),
            metadata: FlatSideMetadata::default(),
            stats: NirBuildStats::default(),
        }
    }
}

impl FlatPreHirFunction {
    #[must_use]
    pub fn block(&self, id: BlockId) -> Option<&FlatBlock> {
        self.blocks.get(id.index())
    }

    #[must_use]
    pub fn binding(&self, id: BindingId) -> Option<&FlatBinding> {
        self.bindings.get(id.0 as usize)
    }

    #[must_use]
    pub fn storage(&self, id: StorageId) -> Option<&FlatStorageEntry> {
        self.storages.get(id.index())
    }

    #[must_use]
    pub fn binding_by_name(&self, name: &str) -> Option<&FlatBinding> {
        self.bindings.iter().find(|binding| binding.name == name)
    }

    #[must_use]
    pub fn binding_bit_width(&self, name: &str) -> Option<u32> {
        self.binding_by_name(name)?
            .bit_width(&self.storages, self.abi.pointer_bits())
    }

    /// Primary entry followed by any landing-pad entries.
    #[must_use]
    pub fn entries(&self) -> Vec<BlockId> {
        let mut out = Vec::with_capacity(1 + self.landing_pads.len());
        out.push(self.entry);
        out.extend_from_slice(&self.landing_pads);
        out
    }

    /// Deterministic map replacing the legacy `REGISTER_ORIGINS` thread-local.
    #[must_use]
    pub fn register_origins(&self) -> BTreeMap<String, (u64, u32)> {
        self.bindings
            .iter()
            .filter_map(|binding| Some((binding.name.clone(), binding.register_origin?)))
            .collect()
    }

    /// Stack-slot `(name, offset)` pairs in deterministic binding order.
    #[must_use]
    pub fn stack_slot_offsets(&self) -> Vec<(String, i64)> {
        self.bindings
            .iter()
            .filter_map(|binding| match self.storage(binding.storage)?.storage {
                FlatStorage::Stack { offset, .. } => Some((binding.name.clone(), offset)),
                _ => None,
            })
            .collect()
    }

    /// Deterministic map of stack binding names to their CFA offsets.
    #[must_use]
    pub fn stack_slot_cfa_offsets(&self) -> BTreeMap<String, i64> {
        self.bindings
            .iter()
            .filter_map(|binding| match self.storage(binding.storage)?.storage {
                FlatStorage::Stack {
                    cfa_offset: Some(cfa_offset),
                    ..
                } => Some((binding.name.clone(), cfa_offset)),
                _ => None,
            })
            .collect()
    }

    /// Deterministic map of binding names to recovered instruction addresses.
    #[must_use]
    pub fn variable_instruction_addresses(&self) -> BTreeMap<String, Vec<u64>> {
        self.bindings
            .iter()
            .filter(|binding| !binding.instruction_addresses.is_empty())
            .map(|binding| (binding.name.clone(), binding.instruction_addresses.clone()))
            .collect()
    }

    /// Assemble a structured [`PreHirFunction`] from this function's metadata
    /// and a structured statement body produced by FCS.
    #[must_use]
    pub fn to_prehir_function(&self, body: Vec<PreHirStmt>) -> PreHirFunction {
        let param_set: BTreeSet<BindingId> = self.param_ids.iter().copied().collect();
        let params = self
            .param_ids
            .iter()
            .filter_map(|id| self.binding(*id).map(FlatBinding::to_prehir_binding))
            .collect();
        let locals = self
            .bindings
            .iter()
            .filter(|binding| !param_set.contains(&binding.id))
            .map(FlatBinding::to_prehir_binding)
            .collect();
        PreHirFunction {
            name: self.name.clone(),
            params,
            variadic_fixed_arity: self.abi.variadic_fixed_arity,
            locals,
            return_type: self.return_type.clone(),
            surface_return_type_name: self.surface_return_type_name.clone(),
            body,
            calling_convention: self.abi.calling_convention,
            int_param_offsets: self.abi.int_param_offsets.clone(),
            float_param_offsets: self.abi.float_param_offsets.clone(),
            float_param_regs: self.abi.float_param_regs.clone(),
            float_shares_int_slots: self.abi.float_shares_int_slots,
            abi_register_names: self.abi.abi_register_names.clone(),
            is_64bit: self.abi.is_64bit,
            is_big_endian: self.abi.is_big_endian,
            suppress_entry_register_params: self.abi.suppress_entry_register_params,
            callee_observed_max_arity: IndexMap::new(),
            callee_summaries: Arc::clone(&self.metadata.callee_summaries),
        }
    }
}
