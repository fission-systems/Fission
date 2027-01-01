//! Guarded scalar SSA and conservative out-of-SSA construction.
//!
//! This runs on the original lifted CFG, before structuring removes
//! irreducible edges. Register and unique varnodes are refined into disjoint
//! overlapping-storage pieces. Typed dynamic effects feed exact RAM/stack
//! promotion, and block/instruction covers guard speculative HighVariable
//! COPY/CAST congruence.

use super::call_effects::{self, CallSiteSpec};
use super::dynamic_guards;
use super::dynamic_guards::{PointerRange, PointerResolver};
use fission_cspec::RegisterNamer;
use fission_midend_core::ir::{
    MlilPreviewOptions, NirPhiNode, NirScalarSsa, PreviewTypeContext, ScalarSsaShapeError,
    SsaAccessPiece, SsaAddressSpaceGuard, SsaAddressSpaceKind, SsaCallSiteEffect, SsaCoverBlock,
    SsaDynamicGuard, SsaDynamicGuardKind, SsaGuardRangePrecision, SsaHighVariable,
    SsaHighVariableId, SsaMemoryAccessPiece, SsaMemoryHighVariable, SsaMemoryHighVariableId,
    SsaMemoryPhiNode, SsaMemoryPhiOperand, SsaMemoryRegion, SsaMemoryStorageKey, SsaMemoryValue,
    SsaMemoryValueId, SsaOpSite, SsaOutOfSsaCopy, SsaPhiOperand, SsaStorageKey, SsaUseSite,
    SsaValue, SsaValueDefinition, SsaValueId,
};
use fission_pcode_ir::space::{is_register_space_id, is_unique_space_id};
use fission_pcode_ir::{PcodeFunction, PcodeOpcode, Varnode};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub use super::dynamic_guards::resolve_lifted_direct_call_target;

use fission_midend_core::ir::{
    IrInvariant, IrInvariantSet, IrStage, SSA_ENTRY_PREDECESSOR, StructuralValidationReport,
    StructuralViolation, ValidationSite, scalar_ssa_shape_error_to_violation, validate_cfg_edges,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScalarSsaValidationError {
    Shape(ScalarSsaShapeError),
    CfgEdgeMismatch {
        block: u32,
        neighbor: u32,
        message: String,
    },
    AddressSpaceGuardsMismatch,
    StoragePartitionsMismatch,
    MissingOperationOutput(SsaOpSite),
    MissingOperationInput(SsaUseSite),
    OperationPieceCount {
        site: SsaOpSite,
        expected: usize,
        actual: usize,
    },
    UsePieceCount {
        site: SsaUseSite,
        expected: usize,
        actual: usize,
    },
    OperationStorageMismatch {
        site: SsaOpSite,
        expected: SsaStorageKey,
        actual: SsaStorageKey,
    },
    UseStorageMismatch {
        site: SsaUseSite,
        expected: SsaStorageKey,
        actual: SsaStorageKey,
    },
    PhiPredecessors {
        block: u32,
        expected: Vec<u32>,
        actual: Vec<u32>,
    },
    PhiStorageMismatch {
        block: u32,
        predecessor: u32,
        expected: SsaStorageKey,
        actual: SsaStorageKey,
    },
    MemoryPhiPredecessors {
        block: u32,
        expected: Vec<u32>,
        actual: Vec<u32>,
    },
    NonDominatingUse {
        site: SsaUseSite,
        value: SsaValueId,
    },
    NonDominatingPhiOperand {
        block: u32,
        predecessor: u32,
        value: SsaValueId,
    },
    InvalidDynamicGuardSite {
        site: SsaOpSite,
    },
    InvalidOutOfSsaCopyEdge {
        predecessor: u32,
        successor: u32,
    },
    DynamicGuardsMismatch,
    CallEffectsMismatch,
    InvalidCallEffectSite {
        site: SsaOpSite,
    },
    CallArgumentMismatch {
        site: SsaOpSite,
        argument: usize,
    },
    CallReturnMismatch {
        site: SsaOpSite,
        result: usize,
    },
    CallClobberMismatch {
        site: SsaOpSite,
    },
    NonDominatingCallArgument {
        site: SsaOpSite,
        argument: usize,
        value: SsaValueId,
    },
    OutOfSsaCopiesMismatch,
    HighVariablesMismatch,
}

impl ScalarSsaValidationError {
    pub(crate) fn into_structural_violation(
        &self,
        pass: &str,
        revision: u64,
    ) -> StructuralViolation {
        let repro = format!("{self:?}");
        match self {
            Self::Shape(shape_err) => {
                scalar_ssa_shape_error_to_violation(shape_err, pass, revision)
            }
            Self::CfgEdgeMismatch {
                block,
                neighbor,
                message,
            } => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::CfgEdgeSymmetry,
                ValidationSite::Edge {
                    from: *block,
                    to: *neighbor,
                },
                message.clone(),
                &repro,
            ),
            Self::AddressSpaceGuardsMismatch | Self::StoragePartitionsMismatch => {
                StructuralViolation::new(
                    IrStage::ScalarSsa,
                    pass,
                    revision,
                    IrInvariant::StorageAccessPieces,
                    ValidationSite::Function {
                        name: pass.to_string(),
                    },
                    format!("scalar SSA storage/guard mismatch: {self:?}"),
                    &repro,
                )
            }
            Self::MissingOperationOutput(site) => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::StorageAccessPieces,
                ValidationSite::SsaOp(*site),
                "missing operation output SSA pieces",
                &repro,
            ),
            Self::MissingOperationInput(site) => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::StorageAccessPieces,
                ValidationSite::SsaUse(*site),
                "missing operation input SSA pieces",
                &repro,
            ),
            Self::OperationPieceCount {
                site,
                expected,
                actual,
            } => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::StorageAccessPieces,
                ValidationSite::SsaOp(*site),
                format!("operation piece count mismatch: expected {expected}, got {actual}"),
                &repro,
            ),
            Self::UsePieceCount {
                site,
                expected,
                actual,
            } => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::StorageAccessPieces,
                ValidationSite::SsaUse(*site),
                format!("use piece count mismatch: expected {expected}, got {actual}"),
                &repro,
            ),
            Self::OperationStorageMismatch {
                site,
                expected,
                actual,
            } => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::StorageAccessPieces,
                ValidationSite::SsaOp(*site),
                format!("operation storage mismatch: expected {expected:?}, got {actual:?}"),
                &repro,
            ),
            Self::UseStorageMismatch {
                site,
                expected,
                actual,
            } => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::StorageAccessPieces,
                ValidationSite::SsaUse(*site),
                format!("use storage mismatch: expected {expected:?}, got {actual:?}"),
                &repro,
            ),
            Self::PhiPredecessors {
                block,
                expected,
                actual,
            }
            | Self::MemoryPhiPredecessors {
                block,
                expected,
                actual,
            } => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::PhiEdgeCoverage,
                ValidationSite::Block { block: *block },
                format!("phi predecessor coverage mismatch: expected {expected:?}, got {actual:?}"),
                &repro,
            ),
            Self::PhiStorageMismatch {
                block,
                predecessor,
                expected,
                actual,
            } => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::PhiEdgeCoverage,
                ValidationSite::Edge {
                    from: *predecessor,
                    to: *block,
                },
                format!("phi storage mismatch: expected {expected:?}, got {actual:?}"),
                &repro,
            ),
            Self::NonDominatingUse { site, value } => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::SsaShapeAndDominance,
                ValidationSite::SsaUse(*site),
                format!("value v{} does not dominate use", value.0),
                &repro,
            ),
            Self::NonDominatingPhiOperand {
                block,
                predecessor,
                value,
            } => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::SsaShapeAndDominance,
                ValidationSite::Edge {
                    from: *predecessor,
                    to: *block,
                },
                format!(
                    "phi operand v{} does not dominate predecessor block",
                    value.0
                ),
                &repro,
            ),
            Self::InvalidDynamicGuardSite { site } => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::EffectRepresentation,
                ValidationSite::SsaOp(*site),
                "dynamic guard refers to missing or unreachable p-code op",
                &repro,
            ),
            Self::InvalidOutOfSsaCopyEdge {
                predecessor,
                successor,
            } => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::ParallelCopySchedule,
                ValidationSite::Edge {
                    from: *predecessor,
                    to: *successor,
                },
                "out-of-SSA copy edge does not exist in CFG",
                &repro,
            ),
            Self::DynamicGuardsMismatch => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::EffectRepresentation,
                ValidationSite::Function {
                    name: pass.to_string(),
                },
                "dynamic guards diverged from canonical builder derivation",
                &repro,
            ),
            Self::CallEffectsMismatch => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::EffectRepresentation,
                ValidationSite::Function {
                    name: pass.to_string(),
                },
                "call effects diverged from canonical builder derivation",
                &repro,
            ),
            Self::InvalidCallEffectSite { site } => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::EffectRepresentation,
                ValidationSite::SsaOp(*site),
                "call effect refers to missing or unreachable p-code op",
                &repro,
            ),
            Self::CallArgumentMismatch { site, argument } => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::EffectRepresentation,
                ValidationSite::SsaOp(*site),
                format!("call argument {argument} pieces mismatch"),
                &repro,
            ),
            Self::CallReturnMismatch { site, result } => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::EffectRepresentation,
                ValidationSite::SsaOp(*site),
                format!("call return {result} pieces mismatch"),
                &repro,
            ),
            Self::CallClobberMismatch { site } => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::EffectRepresentation,
                ValidationSite::SsaOp(*site),
                "call clobber outputs mismatch",
                &repro,
            ),
            Self::NonDominatingCallArgument {
                site,
                argument,
                value,
            } => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::SsaShapeAndDominance,
                ValidationSite::SsaOp(*site),
                format!(
                    "call argument {argument} value v{} does not dominate call site",
                    value.0
                ),
                &repro,
            ),
            Self::OutOfSsaCopiesMismatch => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::ParallelCopySchedule,
                ValidationSite::Function {
                    name: pass.to_string(),
                },
                "out-of-SSA copy list diverged from canonical builder derivation",
                &repro,
            ),
            Self::HighVariablesMismatch => StructuralViolation::new(
                IrStage::ScalarSsa,
                pass,
                revision,
                IrInvariant::SsaShapeAndDominance,
                ValidationSite::Function {
                    name: pass.to_string(),
                },
                "HighVariable congruence sets diverged from canonical builder derivation",
                &repro,
            ),
        }
    }
}

/// Configuration selecting opt-in scalar SSA construction and validation features.
///
/// [`SsaBuildConfig::legacy`] reproduces the original single-root pipeline with
/// no synthetic call effects (used by `PreviewBuilder` and
/// `build_scalar_ssa_with_dominators`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsaBuildConfig {
    pub model_call_effects: bool,
    pub extra_roots: Vec<usize>,
}

impl SsaBuildConfig {
    pub fn legacy() -> Self {
        Self::default()
    }

    pub fn with_call_effects() -> Self {
        Self {
            model_call_effects: true,
            extra_roots: Vec::new(),
        }
    }

    pub fn with_extra_roots(mut self, extra_roots: impl IntoIterator<Item = usize>) -> Self {
        self.extra_roots = extra_roots.into_iter().collect();
        self
    }
}

pub(crate) fn validate_scalar_ssa_report(
    pcode: &PcodeFunction,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    ssa: &NirScalarSsa,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    pass: &str,
    revision: u64,
) -> Result<(), StructuralValidationReport> {
    validate_scalar_ssa_report_with_config(
        pcode,
        successors,
        predecessors,
        ssa,
        options,
        type_context,
        &SsaBuildConfig::legacy(),
        pass,
        revision,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn validate_scalar_ssa_report_with_config(
    pcode: &PcodeFunction,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    ssa: &NirScalarSsa,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    config: &SsaBuildConfig,
    pass: &str,
    revision: u64,
) -> Result<(), StructuralValidationReport> {
    validate_scalar_ssa_with_config(
        pcode,
        successors,
        predecessors,
        ssa,
        options,
        type_context,
        config,
    )
    .map_err(|err| {
        StructuralValidationReport::new(
            IrStage::ScalarSsa,
            pass,
            revision,
            IrInvariantSet::SCALAR_SSA_STAGE,
            vec![err.into_structural_violation(pass, revision)],
        )
    })
}

#[derive(Debug)]
struct Dominance {
    reachable: BTreeSet<usize>,
    reachable_mask: Vec<bool>,
    /// Entry root blocks: `{0}` union valid `extra_roots` when `block_count > 0`.
    entry_roots: BTreeSet<usize>,
    /// Subset of `entry_roots` that have at least one reachable CFG predecessor
    /// (so they also receive values along the virtual `SSA_ENTRY_PREDECESSOR` edge).
    roots_with_predecessors: BTreeSet<usize>,
    /// Reachable blocks with `idom[block].is_none()`, sorted ascending.
    root_children: Vec<usize>,
    /// Immediate dominator per block: `None` for roots / blocks directly under
    /// the synthetic multi-entry root and for unreachable blocks, `Some(parent)` otherwise.
    idom: Vec<Option<usize>>,
    children: Vec<Vec<usize>>,
    frontier: Vec<BTreeSet<usize>>,
}

/// Reverse postorder over `successors`, starting from a synthetic virtual root
/// (`block_count`) with outgoing edges to `roots` (iterative DFS).
fn compute_rpo_with_roots(
    roots: &[usize],
    successors: &[Vec<usize>],
    block_count: usize,
) -> Vec<usize> {
    let virtual_root = block_count;
    let mut visited = vec![false; block_count + 1];
    let mut post_order = Vec::with_capacity(block_count + 1);
    let mut stack: Vec<(usize, usize)> = vec![(virtual_root, 0)];
    visited[virtual_root] = true;
    while let Some(&mut (node, ref mut next_idx)) = stack.last_mut() {
        let next_edge = if node == virtual_root {
            roots.get(*next_idx).copied()
        } else {
            successors[node].get(*next_idx).copied()
        };
        if let Some(successor) = next_edge {
            *next_idx += 1;
            if successor < block_count && !visited[successor] {
                visited[successor] = true;
                stack.push((successor, 0));
            }
        } else {
            post_order.push(node);
            stack.pop();
        }
    }
    post_order.reverse();
    post_order
}

/// Cooper/Harvey/Kennedy "intersect": walk both candidates up the
/// (partially built) idom tree, using RPO number order as a cheap
/// ancestor/descendant test, until they meet at their nearest common
/// dominator.
fn cooper_intersect(mut a: usize, mut b: usize, idom: &[usize], rpo_number: &[usize]) -> usize {
    while a != b {
        while rpo_number[a] > rpo_number[b] {
            a = idom[a];
        }
        while rpo_number[b] > rpo_number[a] {
            b = idom[b];
        }
    }
    a
}

impl Dominance {
    fn analyze(successors: &[Vec<usize>], predecessors: &[Vec<usize>]) -> Self {
        Self::analyze_with_roots(successors, predecessors, &[])
    }

    fn analyze_with_roots(
        successors: &[Vec<usize>],
        predecessors: &[Vec<usize>],
        extra_roots: &[usize],
    ) -> Self {
        let block_count = successors.len();
        let mut entry_roots = BTreeSet::new();
        if block_count != 0 {
            entry_roots.insert(0);
            for &root in extra_roots {
                if root < block_count {
                    entry_roots.insert(root);
                }
            }
        }

        let roots: Vec<usize> = entry_roots.iter().copied().collect();
        let mut reachable = BTreeSet::new();
        if !roots.is_empty() {
            let mut queue: VecDeque<usize> = roots.iter().copied().collect();
            while let Some(block) = queue.pop_front() {
                if block >= block_count || !reachable.insert(block) {
                    continue;
                }
                for &successor in &successors[block] {
                    if successor < block_count {
                        queue.push_back(successor);
                    }
                }
            }
        }

        let virtual_root = block_count;
        let rpo_order = if block_count == 0 {
            Vec::new()
        } else {
            compute_rpo_with_roots(&roots, successors, block_count)
        };
        let mut rpo_number = vec![usize::MAX; block_count + 1];
        for (pos, &block) in rpo_order.iter().enumerate() {
            rpo_number[block] = pos;
        }
        const UNDEF: usize = usize::MAX;
        let mut idom_raw = vec![UNDEF; block_count + 1];
        if !rpo_order.is_empty() {
            idom_raw[virtual_root] = virtual_root;
            let mut changed = true;
            while changed {
                changed = false;
                for &block in rpo_order.iter().skip(1) {
                    let mut new_idom = if entry_roots.contains(&block) {
                        virtual_root
                    } else {
                        UNDEF
                    };
                    for &predecessor in &predecessors[block] {
                        if predecessor >= block_count || idom_raw[predecessor] == UNDEF {
                            continue;
                        }
                        new_idom = if new_idom == UNDEF {
                            predecessor
                        } else {
                            cooper_intersect(new_idom, predecessor, &idom_raw, &rpo_number)
                        };
                    }
                    if new_idom != UNDEF && idom_raw[block] != new_idom {
                        idom_raw[block] = new_idom;
                        changed = true;
                    }
                }
            }
        }

        let idom: Vec<Option<usize>> = (0..block_count)
            .map(|block| {
                (reachable.contains(&block) && idom_raw[block] < block_count)
                    .then_some(idom_raw[block])
            })
            .collect();

        let mut root_children = Vec::new();
        let mut children = vec![Vec::new(); block_count];
        for (block, parent) in idom.iter().copied().enumerate() {
            if !reachable.contains(&block) {
                continue;
            }
            if let Some(parent) = parent {
                children[parent].push(block);
            } else {
                root_children.push(block);
            }
        }
        for block_children in &mut children {
            block_children.sort_unstable();
        }

        let roots_with_predecessors: BTreeSet<usize> = entry_roots
            .iter()
            .copied()
            .filter(|&root| {
                predecessors
                    .get(root)
                    .is_some_and(|entry| entry.iter().any(|pred| reachable.contains(pred)))
            })
            .collect();

        let mut frontier = vec![BTreeSet::new(); block_count];
        for &join in &reachable {
            let join_predecessors: Vec<usize> = predecessors
                .get(join)
                .into_iter()
                .flatten()
                .copied()
                .filter(|predecessor| reachable.contains(predecessor))
                .collect();
            let effective_preds =
                join_predecessors.len() + usize::from(entry_roots.contains(&join));
            if effective_preds < 2 {
                continue;
            }
            for predecessor in join_predecessors {
                let mut runner = Some(predecessor);
                while runner != idom[join] {
                    let Some(block) = runner else {
                        break;
                    };
                    frontier[block].insert(join);
                    runner = idom[block];
                }
            }
        }

        Self {
            reachable_mask: (0..block_count).map(|b| reachable.contains(&b)).collect(),
            reachable,
            entry_roots,
            roots_with_predecessors,
            root_children,
            idom,
            children,
            frontier,
        }
    }

    #[inline]
    fn has_virtual_entry(&self) -> bool {
        self.entry_roots.len() > 1 || !self.roots_with_predecessors.is_empty()
    }

    #[inline]
    fn is_reachable(&self, block: usize) -> bool {
        self.reachable_mask.get(block).copied().unwrap_or(false)
    }

    fn dominates(&self, definition: usize, use_block: usize) -> bool {
        if !self.is_reachable(use_block) {
            return false;
        }
        let mut cur = use_block;
        loop {
            if cur == definition {
                return true;
            }
            match self.idom.get(cur).copied().flatten() {
                Some(parent) => cur = parent,
                None => return false,
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ScalarRange {
    kind: SsaAddressSpaceKind,
    space_id: u64,
    start: u64,
    end_exclusive: u64,
}

fn guarded_scalar_range(varnode: &Varnode) -> Option<ScalarRange> {
    if varnode.is_constant || varnode.size == 0 {
        return None;
    }
    let kind = if is_register_space_id(varnode.space_id) {
        SsaAddressSpaceKind::Register
    } else if is_unique_space_id(varnode.space_id) {
        SsaAddressSpaceKind::Unique
    } else {
        return None;
    };
    let end_exclusive = varnode.offset.checked_add(u64::from(varnode.size))?;
    Some(ScalarRange {
        kind,
        space_id: varnode.space_id,
        start: varnode.offset,
        end_exclusive,
    })
}

#[derive(Debug, Default)]
struct StorageLayout {
    guards: BTreeMap<u64, SsaAddressSpaceGuard>,
    partitions: BTreeMap<u64, Vec<SsaStorageKey>>,
    partition_base: BTreeMap<u64, usize>,
    storage_list: Vec<SsaStorageKey>,
}

impl StorageLayout {
    fn build_with_extra(
        pcode: &PcodeFunction,
        reachable: &BTreeSet<usize>,
        extra_varnodes: &[Varnode],
    ) -> Self {
        let mut ranges: BTreeMap<u64, (SsaAddressSpaceKind, Vec<(u64, u64)>)> = BTreeMap::new();
        let mut record = |varnode: &Varnode| {
            let Some(range) = guarded_scalar_range(varnode) else {
                return;
            };
            let entry = ranges
                .entry(range.space_id)
                .or_insert_with(|| (range.kind, Vec::new()));
            debug_assert_eq!(entry.0, range.kind);
            entry.1.push((range.start, range.end_exclusive));
        };
        for &block in reachable {
            let Some(pcode_block) = pcode.blocks.get(block) else {
                continue;
            };
            for op in &pcode_block.ops {
                for varnode in op.inputs.iter().chain(op.output.iter()) {
                    record(varnode);
                }
            }
        }
        for varnode in extra_varnodes {
            record(varnode);
        }

        let mut layout = Self::default();
        let mut boundaries: Vec<u64> = Vec::new();
        let mut covered_ranges: Vec<(u64, u64)> = Vec::new();
        for (space_id, (kind, mut space_ranges)) in ranges {
            space_ranges.sort_unstable();
            let observed_start = space_ranges[0].0;
            let observed_end_exclusive = space_ranges
                .iter()
                .map(|(_, end)| *end)
                .max()
                .expect("space has a range");
            layout.guards.insert(
                space_id,
                SsaAddressSpaceGuard {
                    kind,
                    observed_start,
                    observed_end_exclusive,
                },
            );

            boundaries.clear();
            boundaries.reserve(space_ranges.len() * 2);
            for &(start, end) in &space_ranges {
                boundaries.push(start);
                boundaries.push(end);
            }
            boundaries.sort_unstable();
            boundaries.dedup();

            covered_ranges.clear();
            for &(start, end) in &space_ranges {
                if let Some((_, covered_end)) = covered_ranges.last_mut()
                    && start <= *covered_end
                {
                    *covered_end = (*covered_end).max(end);
                } else {
                    covered_ranges.push((start, end));
                }
            }
            let base_idx = layout.storage_list.len();
            let mut partitions = Vec::new();
            let mut covered_index = 0;
            for boundary_pair in boundaries.windows(2) {
                let start = boundary_pair[0];
                let end = boundary_pair[1];
                while covered_index < covered_ranges.len()
                    && covered_ranges[covered_index].1 <= start
                {
                    covered_index += 1;
                }
                if covered_index == covered_ranges.len()
                    || covered_ranges[covered_index].0 > start
                    || end > covered_ranges[covered_index].1
                {
                    continue;
                }
                let size = u32::try_from(end - start)
                    .expect("partition is bounded by an observed u32-sized varnode");
                let key = SsaStorageKey {
                    space_id,
                    offset: start,
                    size,
                };
                partitions.push(key);
                layout.storage_list.push(key);
            }
            layout.partition_base.insert(space_id, base_idx);
            layout.partitions.insert(space_id, partitions);
        }
        layout
    }

    fn storages(&self) -> impl Iterator<Item = SsaStorageKey> + '_ {
        self.storage_list.iter().copied()
    }

    #[inline]
    fn storage_count(&self) -> usize {
        self.storage_list.len()
    }

    #[inline]
    fn storage_index(&self, storage: SsaStorageKey) -> usize {
        let base = self.partition_base[&storage.space_id];
        let partitions = &self.partitions[&storage.space_id];
        let pos = partitions
            .binary_search(&storage)
            .expect("eligible storage exists in layout");
        base + pos
    }

    #[inline]
    fn for_each_access_piece(
        &self,
        varnode: &Varnode,
        mut f: impl FnMut(u32, SsaStorageKey, usize),
    ) -> usize {
        let Some(range) = guarded_scalar_range(varnode) else {
            return 0;
        };
        let Some(partitions) = self.partitions.get(&range.space_id) else {
            return 0;
        };
        let base = self.partition_base[&range.space_id];
        let start_index = partitions.partition_point(|storage| storage.offset < range.start);
        let mut count = 0usize;
        for (rel_idx, storage) in partitions[start_index..].iter().enumerate() {
            if storage.offset >= range.end_exclusive {
                break;
            }
            let end = storage.offset + u64::from(storage.size);
            if range.start <= storage.offset && end <= range.end_exclusive {
                let byte_offset = u32::try_from(storage.offset - range.start)
                    .expect("piece lies within a u32-sized varnode");
                f(byte_offset, *storage, base + start_index + rel_idx);
                count += 1;
            }
        }
        count
    }

    fn access_pieces(&self, varnode: &Varnode) -> Vec<(u32, SsaStorageKey)> {
        let mut out = Vec::new();
        self.for_each_access_piece(varnode, |byte_offset, storage, _| {
            out.push((byte_offset, storage));
        });
        out
    }
}

fn allocate_value(
    ssa: &mut NirScalarSsa,
    storage: SsaStorageKey,
    definition: SsaValueDefinition,
) -> SsaValueId {
    let id = SsaValueId(ssa.values.len() as u32);
    ssa.values.push(SsaValue {
        id,
        storage,
        definition,
    });
    id
}

pub(crate) fn build_scalar_ssa(
    pcode: &PcodeFunction,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
) -> NirScalarSsa {
    build_scalar_ssa_with_context(
        pcode,
        successors,
        predecessors,
        &MlilPreviewOptions::default(),
        None,
    )
}

pub(crate) fn build_scalar_ssa_with_context(
    pcode: &PcodeFunction,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) -> NirScalarSsa {
    build_scalar_ssa_with_dominators(pcode, successors, predecessors, options, type_context).0
}

struct CallOutputPlan {
    return_outputs: Vec<Vec<(u32, SsaStorageKey)>>,
    clobber_outputs: Vec<SsaStorageKey>,
}

fn collect_call_extra_varnodes(call_specs: &BTreeMap<SsaOpSite, CallSiteSpec>) -> Vec<Varnode> {
    let mut out = Vec::new();
    for spec in call_specs.values() {
        out.extend(spec.forced_varnodes.iter().cloned());
        out.extend(spec.arg_varnodes.iter().cloned());
        out.extend(spec.return_varnodes.iter().cloned());
    }
    out
}

fn plan_call_site_outputs(
    pcode: &PcodeFunction,
    call_specs: &BTreeMap<SsaOpSite, CallSiteSpec>,
    layout: &StorageLayout,
    options: &MlilPreviewOptions,
) -> BTreeMap<SsaOpSite, CallOutputPlan> {
    let register_namer = RegisterNamer::from_options(options);
    let mut plans = BTreeMap::new();
    for (&site, spec) in call_specs {
        let mut explicit_out_storages = BTreeSet::new();
        if let Some(output) = pcode
            .blocks
            .get(site.block as usize)
            .and_then(|block| block.ops.get(site.op as usize))
            .and_then(|op| op.output.as_ref())
        {
            layout.for_each_access_piece(output, |_, storage, _| {
                explicit_out_storages.insert(storage);
            });
        }

        let mut return_storage_set = BTreeSet::new();
        let mut return_outputs = Vec::new();
        for vn in &spec.return_varnodes {
            let pieces = layout.access_pieces(vn);
            if pieces.is_empty() {
                continue;
            }
            if pieces.iter().any(|(_, storage)| {
                explicit_out_storages.contains(storage) || return_storage_set.contains(storage)
            }) {
                continue;
            }
            for &(_, storage) in &pieces {
                return_storage_set.insert(storage);
            }
            return_outputs.push(pieces);
        }

        let mut clobber_outputs = Vec::new();
        for &storage in &layout.storage_list {
            if layout
                .guards
                .get(&storage.space_id)
                .is_none_or(|guard| guard.kind != SsaAddressSpaceKind::Register)
            {
                continue;
            }
            if explicit_out_storages.contains(&storage) || return_storage_set.contains(&storage) {
                continue;
            }
            if call_effects::is_storage_preserved_at_call(storage, spec, &register_namer) {
                continue;
            }
            clobber_outputs.push(storage);
        }
        clobber_outputs.sort_unstable();
        clobber_outputs.dedup();

        plans.insert(
            site,
            CallOutputPlan {
                return_outputs,
                clobber_outputs,
            },
        );
    }
    plans
}

/// Scalar SSA together with the immediate dominators its phis were placed
/// on: `None` for the entry block and for a block the entry cannot reach.
///
/// A reader asking "does a phi sit between this write and that read" has to
/// walk the same tree the phis came from. The structuring dominator tree is
/// not it -- it follows a CFG with irreducible edges removed, and its
/// immediate-dominator form gives every block a parent, including the ones
/// nothing reaches, where the parents form cycles.
pub fn build_scalar_ssa_with_dominators(
    pcode: &PcodeFunction,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) -> (NirScalarSsa, Vec<Option<usize>>) {
    build_scalar_ssa_with_config(
        pcode,
        successors,
        predecessors,
        options,
        type_context,
        &SsaBuildConfig::legacy(),
    )
}

/// Build scalar SSA with explicit per-call-site ABI/supervisor effects enabled.
pub fn build_scalar_ssa_with_call_effects(
    pcode: &PcodeFunction,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) -> (NirScalarSsa, Vec<Option<usize>>) {
    build_scalar_ssa_with_config(
        pcode,
        successors,
        predecessors,
        options,
        type_context,
        &SsaBuildConfig::with_call_effects(),
    )
}

/// Build scalar SSA honoring `config` (explicit call effects and extra entry roots).
pub fn build_scalar_ssa_with_config(
    pcode: &PcodeFunction,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    config: &SsaBuildConfig,
) -> (NirScalarSsa, Vec<Option<usize>>) {
    let dominance = Dominance::analyze_with_roots(successors, predecessors, &config.extra_roots);
    if pcode.blocks.is_empty() || dominance.reachable.is_empty() {
        return (NirScalarSsa::default(), dominance.idom);
    }

    let call_specs = if config.model_call_effects {
        call_effects::derive_call_site_specs(pcode, &dominance.reachable, options, type_context)
    } else {
        BTreeMap::new()
    };
    let extra_varnodes = collect_call_extra_varnodes(&call_specs);
    let layout = StorageLayout::build_with_extra(pcode, &dominance.reachable, &extra_varnodes);
    let call_output_plans = if config.model_call_effects {
        plan_call_site_outputs(pcode, &call_specs, &layout, options)
    } else {
        BTreeMap::new()
    };
    let block_count = pcode.blocks.len();
    let storage_count = layout.storage_count();
    let mut definition_blocks: Vec<Vec<usize>> = vec![Vec::new(); storage_count];
    for &block in &dominance.reachable {
        let Some(pcode_block) = pcode.blocks.get(block) else {
            continue;
        };
        for (op_index, op) in pcode_block.ops.iter().enumerate() {
            if let Some(output) = op.output.as_ref() {
                layout.for_each_access_piece(output, |_, _, storage_idx| {
                    let blocks = &mut definition_blocks[storage_idx];
                    if blocks.last() != Some(&block) {
                        blocks.push(block);
                    }
                });
            }
            if config.model_call_effects {
                let site = SsaOpSite {
                    block: block as u32,
                    op: op_index as u32,
                };
                if let Some(plan) = call_output_plans.get(&site) {
                    for pieces in &plan.return_outputs {
                        for &(_, storage) in pieces {
                            let storage_idx = layout.storage_index(storage);
                            let blocks = &mut definition_blocks[storage_idx];
                            if blocks.last() != Some(&block) {
                                blocks.push(block);
                            }
                        }
                    }
                    for &storage in &plan.clobber_outputs {
                        let storage_idx = layout.storage_index(storage);
                        let blocks = &mut definition_blocks[storage_idx];
                        if blocks.last() != Some(&block) {
                            blocks.push(block);
                        }
                    }
                }
            }
        }
    }
    // Formal inputs are definitions at entry. When block 0 is a branch target
    // or there are multiple entry roots, they arrive from the virtual caller
    // predecessor instead of inside block 0 (which has `frontier == {}`), so
    // read-only inputs never seed spurious entry phis while loop-modified
    // storages still receive a phi at each loop-header root.
    if !dominance.has_virtual_entry() {
        for blocks in &mut definition_blocks {
            if blocks.first() != Some(&0) {
                blocks.insert(0, 0);
            }
        }
    }

    let mut phi_plan: BTreeMap<usize, Vec<(SsaStorageKey, usize)>> = BTreeMap::new();
    let mut work: Vec<usize> = Vec::new();
    let mut def_gen = vec![0u32; block_count];
    let mut placed_gen = vec![0u32; block_count];
    let mut idf_gen = 0u32;
    for (storage_idx, &storage) in layout.storage_list.iter().enumerate() {
        let defining = &definition_blocks[storage_idx];
        if defining.is_empty() {
            continue;
        }
        idf_gen = idf_gen.wrapping_add(1);
        if idf_gen == 0 {
            def_gen.fill(0);
            placed_gen.fill(0);
            idf_gen = 1;
        }
        work.clear();
        for &b in defining {
            def_gen[b] = idf_gen;
            work.push(b);
        }
        while let Some(block) = work.pop() {
            for &frontier_block in &dominance.frontier[block] {
                if placed_gen[frontier_block] == idf_gen {
                    continue;
                }
                placed_gen[frontier_block] = idf_gen;
                phi_plan
                    .entry(frontier_block)
                    .or_default()
                    .push((storage, storage_idx));
                if def_gen[frontier_block] != idf_gen {
                    work.push(frontier_block);
                }
            }
        }
    }

    let mut ssa = NirScalarSsa {
        address_spaces: layout.guards.clone(),
        ..NirScalarSsa::default()
    };
    let mut stacks: Vec<Vec<SsaValueId>> = Vec::with_capacity(storage_count);
    for &storage in &layout.storage_list {
        let input = allocate_value(&mut ssa, storage, SsaValueDefinition::Input);
        ssa.inputs.insert(storage, input);
        stacks.push(vec![input]);
    }

    let mut phi_outputs = rustc_hash::FxHashMap::<(usize, usize), SsaValueId>::default();
    for (&block, block_storages) in &phi_plan {
        for &(storage, storage_idx) in block_storages {
            let output = allocate_value(
                &mut ssa,
                storage,
                SsaValueDefinition::Phi {
                    block: block as u32,
                },
            );
            phi_outputs.insert((block, storage_idx), output);
        }
    }

    for &block in &dominance.reachable {
        let Some(pcode_block) = pcode.blocks.get(block) else {
            continue;
        };
        for (op_index, op) in pcode_block.ops.iter().enumerate() {
            let site = SsaOpSite {
                block: block as u32,
                op: op_index as u32,
            };
            if let Some(output_varnode) = op.output.as_ref() {
                let mut pieces = Vec::new();
                layout.for_each_access_piece(output_varnode, |byte_offset, storage, _| {
                    let output =
                        allocate_value(&mut ssa, storage, SsaValueDefinition::Operation(site));
                    pieces.push(SsaAccessPiece {
                        byte_offset,
                        value: output,
                    });
                });
                if !pieces.is_empty() {
                    ssa.operation_outputs.insert(site, pieces);
                }
            }
            if config.model_call_effects
                && let (Some(spec), Some(plan)) =
                    (call_specs.get(&site), call_output_plans.get(&site))
            {
                let mut return_outputs = Vec::with_capacity(plan.return_outputs.len());
                for pieces_plan in &plan.return_outputs {
                    let mut pieces = Vec::with_capacity(pieces_plan.len());
                    for &(byte_offset, storage) in pieces_plan {
                        let output =
                            allocate_value(&mut ssa, storage, SsaValueDefinition::Operation(site));
                        pieces.push(SsaAccessPiece {
                            byte_offset,
                            value: output,
                        });
                    }
                    return_outputs.push(pieces);
                }
                let mut clobber_outputs = Vec::with_capacity(plan.clobber_outputs.len());
                for &storage in &plan.clobber_outputs {
                    let output =
                        allocate_value(&mut ssa, storage, SsaValueDefinition::Operation(site));
                    clobber_outputs.push(output);
                }
                ssa.call_effects.insert(
                    site,
                    SsaCallSiteEffect {
                        site,
                        kind: spec.kind.clone(),
                        target: spec.target.clone(),
                        argument_inputs: Vec::new(),
                        return_outputs,
                        clobber_outputs,
                        memory_effect: spec.memory_effect,
                        noreturn: spec.noreturn,
                    },
                );
            }
        }
    }

    let mut phi_operands = rustc_hash::FxHashMap::<(usize, usize), Vec<SsaPhiOperand>>::default();
    for &root in &dominance.roots_with_predecessors {
        if let Some(entry_storages) = phi_plan.get(&root) {
            for &(storage, storage_idx) in entry_storages {
                let input = ssa.inputs[&storage];
                phi_operands
                    .entry((root, storage_idx))
                    .or_default()
                    .push(SsaPhiOperand {
                        predecessor: SSA_ENTRY_PREDECESSOR,
                        value: input,
                    });
            }
        }
    }
    for &root_child in &dominance.root_children {
        rename_block(
            root_child,
            pcode,
            successors,
            &dominance,
            &layout,
            &call_specs,
            &phi_plan,
            &phi_outputs,
            &mut stacks,
            &mut ssa,
            &mut phi_operands,
        );
    }

    for (block, block_storages) in phi_plan {
        let mut phis = Vec::with_capacity(block_storages.len());
        for (storage, storage_idx) in block_storages {
            let mut operands = phi_operands
                .remove(&(block, storage_idx))
                .unwrap_or_default();
            operands.sort_unstable_by_key(|operand| operand.predecessor);
            phis.push(NirPhiNode {
                storage,
                output: phi_outputs[&(block, storage_idx)],
                operands,
            });
        }
        ssa.phis.insert(block as u32, phis);
    }

    ssa.dynamic_guards = dynamic_guards::build_dynamic_guards_with_config(
        pcode,
        &dominance.reachable,
        &ssa,
        options,
        type_context,
        config.model_call_effects,
    );
    build_memory_ssa(pcode, successors, &dominance, options, &mut ssa);
    let (out_of_ssa_copies, high_variables, value_high_variables) =
        build_out_of_ssa_facts(pcode, &ssa, successors, predecessors, &dominance);
    ssa.out_of_ssa_copies = out_of_ssa_copies;
    ssa.high_variables = high_variables;
    ssa.value_high_variables = value_high_variables;
    let (memory_high_variables, value_memory_high_variables, memory_value_covers) =
        build_memory_out_of_ssa_facts(pcode, &ssa, predecessors, &dominance);
    ssa.memory_high_variables = memory_high_variables;
    ssa.value_memory_high_variables = value_memory_high_variables;
    ssa.memory_value_covers = memory_value_covers;

    (ssa, dominance.idom)
}

#[allow(clippy::too_many_arguments)]
fn rename_block(
    block: usize,
    pcode: &PcodeFunction,
    successors: &[Vec<usize>],
    dominance: &Dominance,
    layout: &StorageLayout,
    call_specs: &BTreeMap<SsaOpSite, CallSiteSpec>,
    phi_plan: &BTreeMap<usize, Vec<(SsaStorageKey, usize)>>,
    phi_outputs: &rustc_hash::FxHashMap<(usize, usize), SsaValueId>,
    stacks: &mut Vec<Vec<SsaValueId>>,
    ssa: &mut NirScalarSsa,
    phi_operands: &mut rustc_hash::FxHashMap<(usize, usize), Vec<SsaPhiOperand>>,
) {
    let mut pushed = Vec::new();
    if let Some(block_storages) = phi_plan.get(&block) {
        for &(_storage, storage_idx) in block_storages {
            stacks[storage_idx].push(phi_outputs[&(block, storage_idx)]);
            pushed.push(storage_idx);
        }
    }

    if let Some(pcode_block) = pcode.blocks.get(block) {
        let NirScalarSsa {
            values,
            operation_outputs,
            operation_inputs,
            call_effects,
            ..
        } = ssa;
        for (op_index, op) in pcode_block.ops.iter().enumerate() {
            for (input_index, input) in op.inputs.iter().enumerate() {
                let mut pieces = Vec::new();
                layout.for_each_access_piece(input, |byte_offset, _storage, storage_idx| {
                    let value = *stacks[storage_idx]
                        .last()
                        .expect("eligible storage has an input value");
                    pieces.push(SsaAccessPiece { byte_offset, value });
                });
                if !pieces.is_empty() {
                    operation_inputs.insert(
                        SsaUseSite {
                            block: block as u32,
                            op: op_index as u32,
                            input: input_index as u32,
                        },
                        pieces,
                    );
                }
            }

            let site = SsaOpSite {
                block: block as u32,
                op: op_index as u32,
            };
            if let (Some(spec), Some(effect)) = (call_specs.get(&site), call_effects.get_mut(&site))
            {
                let mut argument_inputs = Vec::with_capacity(spec.arg_varnodes.len());
                for arg in &spec.arg_varnodes {
                    let mut pieces = Vec::new();
                    layout.for_each_access_piece(arg, |byte_offset, _storage, storage_idx| {
                        let value = *stacks[storage_idx]
                            .last()
                            .expect("eligible call arg storage has an input value");
                        pieces.push(SsaAccessPiece { byte_offset, value });
                    });
                    if !pieces.is_empty() {
                        argument_inputs.push(pieces);
                    }
                }
                effect.argument_inputs = argument_inputs;
            }
            if let Some(outputs) = operation_outputs.get(&site) {
                for piece in outputs {
                    let storage = values
                        .get(piece.value.0 as usize)
                        .expect("allocated output")
                        .storage;
                    let storage_idx = layout.storage_index(storage);
                    stacks[storage_idx].push(piece.value);
                    pushed.push(storage_idx);
                }
            }
            if let Some(effect) = call_effects.get(&site) {
                for pieces in &effect.return_outputs {
                    for piece in pieces {
                        let storage = values
                            .get(piece.value.0 as usize)
                            .expect("allocated call return output")
                            .storage;
                        let storage_idx = layout.storage_index(storage);
                        stacks[storage_idx].push(piece.value);
                        pushed.push(storage_idx);
                    }
                }
                for &clobber_id in &effect.clobber_outputs {
                    let storage = values
                        .get(clobber_id.0 as usize)
                        .expect("allocated call clobber output")
                        .storage;
                    let storage_idx = layout.storage_index(storage);
                    stacks[storage_idx].push(clobber_id);
                    pushed.push(storage_idx);
                }
            }
        }
    }

    for &successor in successors.get(block).into_iter().flatten() {
        let Some(successor_storages) = phi_plan.get(&successor) else {
            continue;
        };
        for &(_storage, storage_idx) in successor_storages {
            let value = *stacks[storage_idx]
                .last()
                .expect("phi storage has a reaching value");
            phi_operands
                .entry((successor, storage_idx))
                .or_default()
                .push(SsaPhiOperand {
                    predecessor: block as u32,
                    value,
                });
        }
    }

    for &child in &dominance.children[block] {
        rename_block(
            child,
            pcode,
            successors,
            dominance,
            layout,
            call_specs,
            phi_plan,
            phi_outputs,
            stacks,
            ssa,
            phi_operands,
        );
    }

    for storage_idx in pushed.into_iter().rev() {
        let popped = stacks[storage_idx].pop();
        debug_assert!(popped.is_some());
    }
}

#[derive(Debug, Default)]
struct MemoryLayout {
    partitions: BTreeMap<(SsaMemoryRegion, u64), Vec<SsaMemoryStorageKey>>,
    /// Stack storage keys whose address provably escapes this function (used
    /// as a call argument, stored into another location, or returned).
    /// `write_effect`'s `Call` case only conservatively assumes a write to
    /// storages in this set -- a non-escaping local's address was never
    /// taken, so no callee can write through it. See
    /// `compute_escaping_stack_storages`.
    escaping: BTreeSet<SsaMemoryStorageKey>,
}

impl MemoryLayout {
    fn build(
        pcode: &PcodeFunction,
        ssa: &NirScalarSsa,
        options: &MlilPreviewOptions,
        guards: &BTreeMap<SsaOpSite, SsaDynamicGuard>,
    ) -> Self {
        let mut ranges = BTreeMap::<(SsaMemoryRegion, u64), Vec<(i128, i128)>>::new();
        for guard in guards.values() {
            if !matches!(
                guard.kind,
                SsaDynamicGuardKind::Load | SsaDynamicGuardKind::Store
            ) || guard.precision != SsaGuardRangePrecision::Exact
            {
                continue;
            }
            let (Some(region), Some(space_id), Some(end)) =
                (guard.region, guard.space_id, guard.maximum_offset_exclusive)
            else {
                continue;
            };
            ranges
                .entry((region, space_id))
                .or_default()
                .push((guard.minimum_offset, end));
        }

        let mut layout = Self::default();
        for (identity, space_ranges) in ranges {
            let mut boundaries = BTreeSet::new();
            for &(start, end) in &space_ranges {
                boundaries.insert(start);
                boundaries.insert(end);
            }
            let mut partitions = Vec::new();
            let boundaries = boundaries.into_iter().collect::<Vec<_>>();
            for pair in boundaries.windows(2) {
                let start = pair[0];
                let end = pair[1];
                if !space_ranges
                    .iter()
                    .any(|(range_start, range_end)| *range_start <= start && end <= *range_end)
                {
                    continue;
                }
                let Ok(size) = u32::try_from(end - start) else {
                    continue;
                };
                partitions.push(SsaMemoryStorageKey {
                    region: identity.0,
                    space_id: identity.1,
                    offset: start,
                    size,
                });
            }
            layout.partitions.insert(identity, partitions);
        }
        layout.escaping = compute_escaping_stack_storages(pcode, ssa, options, &layout);
        layout
    }

    fn storages(&self) -> impl Iterator<Item = SsaMemoryStorageKey> + '_ {
        self.partitions.values().flatten().copied()
    }

    fn exact_access(&self, guard: &SsaDynamicGuard) -> Vec<(u32, SsaMemoryStorageKey)> {
        if guard.precision != SsaGuardRangePrecision::Exact {
            return Vec::new();
        }
        let (Some(region), Some(space_id), Some(end)) =
            (guard.region, guard.space_id, guard.maximum_offset_exclusive)
        else {
            return Vec::new();
        };
        self.partitions
            .get(&(region, space_id))
            .into_iter()
            .flatten()
            .filter(|storage| {
                let storage_end = storage.offset + i128::from(storage.size);
                guard.minimum_offset <= storage.offset && storage_end <= end
            })
            .filter_map(|storage| {
                u32::try_from(storage.offset - guard.minimum_offset)
                    .ok()
                    .map(|offset| (offset, *storage))
            })
            .collect()
    }

    fn write_effect(&self, guard: &SsaDynamicGuard) -> Vec<SsaMemoryStorageKey> {
        if !guard.effect.writes() {
            return Vec::new();
        }
        if guard.kind == SsaDynamicGuardKind::Call {
            return self.escaping.iter().copied().collect();
        }
        let Some(space_id) = guard.space_id else {
            return self.storages().collect();
        };
        let candidates = match guard.region {
            Some(region) => self
                .partitions
                .get(&(region, space_id))
                .into_iter()
                .flatten()
                .copied()
                .collect::<Vec<_>>(),
            // Unresolved region (not "resolved to Ram", genuinely unresolved
            // -- the pointer resolver only ever returns `Some(Stack)` for
            // a chain provably rooted at the stack pointer): exclude Stack
            // partitions. A pointer whose def-use chain provably does not
            // trace back to the stack pointer cannot write to a stack local
            // that never had its address taken (the common case; escaping
            // locals participate in `crossing_guards` via the call/precision
            // machinery instead). Without this, every write through an
            // unrelated parameter/heap pointer (e.g. `out_array[i] = v` next
            // to an ordinary loop counter) fabricates a phantom write to
            // *every* promoted stack slot in the function, breaking the
            // memory-phi chain for that slot's real value (traced via a real
            // corpus false positive: `matrix_multiply`'s loop counter got a
            // spurious extra "definition" from an unrelated output-array
            // store, see `docs/proposals/2026-08-05-memory-ssa-stack-pointer-recognition-fix.md`).
            None => self
                .partitions
                .iter()
                .filter(|((region, candidate_space), _)| {
                    *candidate_space == space_id && *region != SsaMemoryRegion::Stack
                })
                .flat_map(|(_, storages)| storages.iter().copied())
                .collect::<Vec<_>>(),
        };
        let Some(end) = guard.maximum_offset_exclusive else {
            return candidates;
        };
        candidates
            .into_iter()
            .filter(|storage| {
                let storage_end = storage.offset + i128::from(storage.size);
                storage.offset < end && guard.minimum_offset < storage_end
            })
            .collect()
    }

    fn read_effect(&self, guard: &SsaDynamicGuard) -> Vec<(u32, SsaMemoryStorageKey)> {
        if !guard.effect.reads() {
            return Vec::new();
        }
        if guard.kind == SsaDynamicGuardKind::Call {
            return self.storages().map(|storage| (0, storage)).collect();
        }
        self.exact_access(guard)
    }
}

/// Stack storage keys whose address provably escapes this function: used as
/// a `Store`'s *value* operand (spilled/staged somewhere else -- covers the
/// x86-32 push-args-on-stack calling convention, where a `Call` op itself
/// carries no argument inputs at all), a `Return`'s operand, or ever
/// assigned into one of the calling convention's integer argument-passing
/// registers (covers register-ABI calling conventions -- x64/AArch64/etc.
/// A `Call` p-code op has exactly one input, the target; arguments are
/// register-resident by ABI convention, not data-flow-connected to the call
/// op itself, so this checks "was a stack address ever placed in an
/// argument register" rather than "is this specific call's argument a
/// stack address").
///
/// Deliberately coarse: a slot found escaping via *any* mechanism, at *any*
/// point in the function, is treated as escaping for *every* call in the
/// function (not just the one that plausibly received it). This trades
/// precision for simplicity and soundness -- the same posture as the rest
/// of this dynamic-guard machinery, which already only ever *narrows* a
/// default-conservative assumption when it has positive proof, never the
/// other way around.
fn compute_escaping_stack_storages(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    options: &MlilPreviewOptions,
    layout: &MemoryLayout,
) -> BTreeSet<SsaMemoryStorageKey> {
    let mut escaping = BTreeSet::new();
    let mut pointers = PointerResolver::new(pcode, ssa, options);
    for (block_idx, block) in pcode.blocks.iter().enumerate() {
        for (op_idx, op) in block.ops.iter().enumerate() {
            let site = SsaOpSite {
                block: block_idx as u32,
                op: op_idx as u32,
            };
            match op.opcode {
                PcodeOpcode::Store if op.inputs.len() >= 2 => {
                    let value_index = op.inputs.len() - 1;
                    if let Some(range) = pointers.input(site, value_index) {
                        mark_escaping_range(layout, &range, &mut escaping);
                    }
                }
                PcodeOpcode::Return => {
                    for input_index in 0..op.inputs.len() {
                        if let Some(range) = pointers.input(site, input_index) {
                            mark_escaping_range(layout, &range, &mut escaping);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    for effect in ssa.call_effects.values() {
        for pieces in &effect.argument_inputs {
            for piece in pieces {
                if let Some(range) = pointers.value(piece.value) {
                    mark_escaping_range(layout, &range, &mut escaping);
                }
            }
        }
    }
    let register_namer = RegisterNamer::from_options(options);
    for value in &ssa.values {
        if !is_register_space_id(value.storage.space_id)
            || !register_namer
                .int_param_offsets
                .contains(&value.storage.offset)
        {
            continue;
        }
        if let Some(range) = pointers.value(value.id) {
            mark_escaping_range(layout, &range, &mut escaping);
        }
    }
    escaping
}

fn mark_escaping_range(
    layout: &MemoryLayout,
    range: &PointerRange,
    escaping: &mut BTreeSet<SsaMemoryStorageKey>,
) {
    if range.region != SsaMemoryRegion::Stack {
        return;
    }
    let Some(escape_end) = range.maximum.checked_add(1) else {
        return;
    };
    for storage in layout.storages() {
        let storage_end = storage.offset + i128::from(storage.size);
        if range.minimum < storage_end && storage.offset < escape_end {
            escaping.insert(storage);
        }
    }
}

fn allocate_memory_value(
    ssa: &mut NirScalarSsa,
    storage: SsaMemoryStorageKey,
    definition: SsaValueDefinition,
) -> SsaMemoryValueId {
    let id = SsaMemoryValueId(ssa.memory_values.len() as u32);
    ssa.memory_values.push(SsaMemoryValue {
        id,
        storage,
        definition,
    });
    id
}

fn build_memory_ssa(
    pcode: &PcodeFunction,
    successors: &[Vec<usize>],
    dominance: &Dominance,
    options: &MlilPreviewOptions,
    ssa: &mut NirScalarSsa,
) {
    let layout = MemoryLayout::build(pcode, ssa, options, &ssa.dynamic_guards);
    if layout.partitions.is_empty() {
        return;
    }

    let mut definition_blocks = BTreeMap::<SsaMemoryStorageKey, BTreeSet<usize>>::new();
    if !dominance.has_virtual_entry() {
        for storage in layout.storages() {
            definition_blocks.entry(storage).or_default().insert(0);
        }
    }
    for (site, guard) in &ssa.dynamic_guards {
        if !dominance.reachable.contains(&(site.block as usize)) {
            continue;
        }
        for storage in layout.write_effect(guard) {
            definition_blocks
                .entry(storage)
                .or_default()
                .insert(site.block as usize);
        }
    }

    let mut phi_plan = BTreeMap::<usize, BTreeSet<SsaMemoryStorageKey>>::new();
    for (&storage, defining_blocks) in &definition_blocks {
        let mut work = defining_blocks.clone();
        let mut placed = BTreeSet::new();
        while let Some(block) = work.pop_first() {
            for &frontier in &dominance.frontier[block] {
                if !placed.insert(frontier) {
                    continue;
                }
                phi_plan.entry(frontier).or_default().insert(storage);
                if !defining_blocks.contains(&frontier) {
                    work.insert(frontier);
                }
            }
        }
    }

    let mut stacks = BTreeMap::<SsaMemoryStorageKey, Vec<SsaMemoryValueId>>::new();
    for storage in layout.storages() {
        let input = allocate_memory_value(ssa, storage, SsaValueDefinition::Input);
        ssa.memory_inputs.insert(storage, input);
        stacks.insert(storage, vec![input]);
    }

    let mut phi_outputs = BTreeMap::new();
    for (&block, storages) in &phi_plan {
        for &storage in storages {
            let output = allocate_memory_value(
                ssa,
                storage,
                SsaValueDefinition::Phi {
                    block: block as u32,
                },
            );
            phi_outputs.insert((block, storage), output);
        }
    }

    let write_sites = ssa
        .dynamic_guards
        .iter()
        .map(|(site, guard)| (*site, layout.write_effect(guard)))
        .filter(|(_, storages)| !storages.is_empty())
        .collect::<Vec<_>>();
    for (site, storages) in write_sites {
        let pieces = storages
            .into_iter()
            .map(|storage| SsaMemoryAccessPiece {
                byte_offset: 0,
                value: allocate_memory_value(ssa, storage, SsaValueDefinition::Operation(site)),
            })
            .collect();
        ssa.memory_operation_outputs.insert(site, pieces);
    }

    let mut phi_operands =
        BTreeMap::<(usize, SsaMemoryStorageKey), Vec<SsaMemoryPhiOperand>>::new();
    for &root in &dominance.roots_with_predecessors {
        if let Some(entry_storages) = phi_plan.get(&root) {
            for &storage in entry_storages {
                let input = ssa.memory_inputs[&storage];
                phi_operands
                    .entry((root, storage))
                    .or_default()
                    .push(SsaMemoryPhiOperand {
                        predecessor: SSA_ENTRY_PREDECESSOR,
                        value: input,
                    });
            }
        }
    }
    for &root_child in &dominance.root_children {
        rename_memory_block(
            root_child,
            pcode,
            successors,
            dominance,
            &layout,
            &phi_plan,
            &phi_outputs,
            &mut stacks,
            ssa,
            &mut phi_operands,
        );
    }
    for (block, storages) in phi_plan {
        let phis = storages
            .into_iter()
            .map(|storage| {
                let mut operands = phi_operands.remove(&(block, storage)).unwrap_or_default();
                operands.sort_unstable_by_key(|operand| operand.predecessor);
                SsaMemoryPhiNode {
                    storage,
                    output: phi_outputs[&(block, storage)],
                    operands,
                }
            })
            .collect();
        ssa.memory_phis.insert(block as u32, phis);
    }
}

#[allow(clippy::too_many_arguments)]
fn rename_memory_block(
    block: usize,
    pcode: &PcodeFunction,
    successors: &[Vec<usize>],
    dominance: &Dominance,
    layout: &MemoryLayout,
    phi_plan: &BTreeMap<usize, BTreeSet<SsaMemoryStorageKey>>,
    phi_outputs: &BTreeMap<(usize, SsaMemoryStorageKey), SsaMemoryValueId>,
    stacks: &mut BTreeMap<SsaMemoryStorageKey, Vec<SsaMemoryValueId>>,
    ssa: &mut NirScalarSsa,
    phi_operands: &mut BTreeMap<(usize, SsaMemoryStorageKey), Vec<SsaMemoryPhiOperand>>,
) {
    let mut pushed = Vec::new();
    if let Some(storages) = phi_plan.get(&block) {
        for &storage in storages {
            stacks
                .get_mut(&storage)
                .expect("memory phi storage has an input")
                .push(phi_outputs[&(block, storage)]);
            pushed.push(storage);
        }
    }

    if let Some(pcode_block) = pcode.blocks.get(block) {
        for (op, _) in pcode_block.ops.iter().enumerate() {
            let site = SsaOpSite {
                block: block as u32,
                op: op as u32,
            };
            if let Some(guard) = ssa.dynamic_guards.get(&site) {
                let pieces = layout
                    .read_effect(guard)
                    .into_iter()
                    .map(|(byte_offset, storage)| SsaMemoryAccessPiece {
                        byte_offset,
                        value: *stacks
                            .get(&storage)
                            .and_then(|stack| stack.last())
                            .expect("promoted memory has a reaching value"),
                    })
                    .collect::<Vec<_>>();
                if !pieces.is_empty() {
                    ssa.memory_operation_inputs.insert(site, pieces);
                }
            }
            if let Some(outputs) = ssa.memory_operation_outputs.get(&site).cloned() {
                for piece in outputs {
                    let storage = ssa.memory_values[piece.value.0 as usize].storage;
                    stacks
                        .get_mut(&storage)
                        .expect("memory output storage has an input")
                        .push(piece.value);
                    pushed.push(storage);
                }
            }
        }
    }

    for &successor in successors.get(block).into_iter().flatten() {
        let Some(storages) = phi_plan.get(&successor) else {
            continue;
        };
        for &storage in storages {
            phi_operands
                .entry((successor, storage))
                .or_default()
                .push(SsaMemoryPhiOperand {
                    predecessor: block as u32,
                    value: *stacks
                        .get(&storage)
                        .and_then(|stack| stack.last())
                        .expect("memory phi has a reaching value"),
                });
        }
    }
    for &child in &dominance.children[block] {
        rename_memory_block(
            child,
            pcode,
            successors,
            dominance,
            layout,
            phi_plan,
            phi_outputs,
            stacks,
            ssa,
            phi_operands,
        );
    }
    for storage in pushed.into_iter().rev() {
        stacks
            .get_mut(&storage)
            .expect("pushed memory storage remains present")
            .pop();
    }
}

fn build_out_of_ssa_facts(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    dominance: &Dominance,
) -> (
    Vec<SsaOutOfSsaCopy>,
    Vec<SsaHighVariable>,
    Vec<SsaHighVariableId>,
) {
    let mut copies = Vec::new();
    let mut parents = (0..ssa.values.len()).collect::<Vec<_>>();
    for (&successor, phis) in &ssa.phis {
        for phi in phis {
            for operand in &phi.operands {
                copies.push(SsaOutOfSsaCopy {
                    predecessor: operand.predecessor,
                    successor,
                    storage: phi.storage,
                    source: operand.value,
                    destination: phi.output,
                });
            }
        }
    }
    copies.sort_unstable();
    copies.dedup();

    // Covers must exist before phi congruence can be interference-checked
    // (moved ahead of where the adjacent Copy/Cast merge below already
    // needed them) -- see `coalesce_phi_congruence_class`.
    let uses = collect_value_uses_dense(ssa);
    let mut cover_scratch = CoverScratch::new(pcode.blocks.len());
    let value_covers = (0..ssa.values.len())
        .map(|index| {
            build_value_cover_with_scratch(
                pcode,
                ssa,
                SsaValueId(index as u32),
                &uses[index],
                predecessors,
                dominance,
                &mut cover_scratch,
            )
        })
        .collect::<Vec<_>>();

    // Phi congruence: coalesce a phi's output with each operand only when
    // proven non-interfering (Sreedhar et al., "Translating Out of Static
    // Single Assignment Form" -- see `coalesce_phi_congruence_class` for how
    // this differs from a literal port). Two members of one phi genuinely
    // CAN be simultaneously live (e.g. a loop-carried value's preheader
    // definition is still live at the header while the latch's back-edge
    // definition is also live, if something between the header and the
    // latch reads the preheader value again) -- forcing them into the same
    // high-variable regardless, as this used to do unconditionally, made
    // `SsaHighVariable` claim two genuinely-distinct-at-once values are "the
    // same variable", which is exactly the class of bug this session's
    // `materialize`/`cross_block.rs` merge-binding fixes were chasing by
    // hand at the PreHIR layer -- this closes the gap at the fact layer
    // those fixes should have been able to rely on.
    let mut group_covers: Vec<Vec<SsaCoverBlock>> = value_covers.clone();
    for phis in ssa.phis.values() {
        for phi in phis {
            let operand_values: Vec<SsaValueId> =
                phi.operands.iter().map(|operand| operand.value).collect();
            coalesce_phi_congruence_class(
                &mut parents,
                &mut group_covers,
                phi.output,
                &operand_values,
            );
        }
    }

    for (site, op) in pcode
        .blocks
        .iter()
        .enumerate()
        .flat_map(|(block, block_data)| {
            block_data
                .ops
                .iter()
                .enumerate()
                .map(move |(op, operation)| {
                    (
                        SsaOpSite {
                            block: block as u32,
                            op: op as u32,
                        },
                        operation,
                    )
                })
        })
    {
        if !matches!(op.opcode, PcodeOpcode::Copy | PcodeOpcode::Cast) {
            continue;
        }
        let Some(outputs) = ssa.operation_outputs.get(&site) else {
            continue;
        };
        let Some(inputs) = ssa.operation_inputs.get(&SsaUseSite {
            block: site.block,
            op: site.op,
            input: 0,
        }) else {
            continue;
        };
        if outputs.len() != inputs.len() {
            continue;
        }
        for (output, input) in outputs.iter().zip(inputs) {
            let output_value = ssa.value(output.value).expect("known output");
            let input_value = ssa.value(input.value).expect("known input");
            if output.byte_offset != input.byte_offset
                || output_value.storage.size != input_value.storage.size
                || matches!(input_value.definition, SsaValueDefinition::Input)
            {
                continue;
            }
            let left = find_root(&mut parents, output.value.0 as usize);
            let right = find_root(&mut parents, input.value.0 as usize);
            if left == right || groups_interfere(&group_covers, left, right) {
                continue;
            }
            union_values_with_covers(&mut parents, &mut group_covers, left, right);
        }
    }

    let mut root_to_group = vec![u32::MAX; ssa.values.len()];
    let mut member_groups: Vec<Vec<SsaValueId>> = Vec::new();
    for index in 0..ssa.values.len() {
        let root = find_root(&mut parents, index);
        let group_slot = &mut root_to_group[root];
        if *group_slot == u32::MAX {
            *group_slot = member_groups.len() as u32;
            member_groups.push(vec![SsaValueId(index as u32)]);
        } else {
            member_groups[*group_slot as usize].push(SsaValueId(index as u32));
        }
    }

    let reachability = guard_reachability(ssa, successors);
    // Collected once, not re-walked per congruence class. `dynamic_guards` is
    // a `BTreeMap` and the class loop below asks it for every guard, so the
    // tree traversal alone was 27% of a `bash` decompile -- more than any
    // analysis in the profile. Pairing each guard with its reachability set
    // here also lifts a second map lookup out of the same loop.
    let guards: Vec<(SsaOpSite, &BTreeSet<usize>)> = ssa
        .dynamic_guards
        .keys()
        .copied()
        .map(|guard| {
            let reachable = reachability
                .get(&guard.block)
                .expect("every guard block has a reachability set");
            (guard, reachable)
        })
        .collect();
    let guard_crossing = GuardCrossing::new(&guards, dominance);
    let mut crossing_marks = CrossingMarks::new(guards.len());
    let mut high_variables = Vec::with_capacity(member_groups.len());
    let mut value_high_variables = vec![SsaHighVariableId(0); ssa.values.len()];
    for members in member_groups {
        let id = SsaHighVariableId(high_variables.len() as u32);
        let mut storage_family = members
            .iter()
            .map(|member| ssa.value(*member).expect("known member").storage)
            .collect::<Vec<_>>();
        storage_family.sort_unstable();
        storage_family.dedup();
        for member in &members {
            guard_crossing.mark(ssa, *member, &uses[member.0 as usize], &mut crossing_marks);
        }
        let crossing_guards: Vec<SsaOpSite> = crossing_marks.drain_into_guards(&guards);
        debug_assert_eq!(
            crossing_guards,
            guards
                .iter()
                .filter(|(guard, reachable)| {
                    members.iter().any(|member| {
                        value_crosses_guard(
                            ssa,
                            dominance,
                            *member,
                            *guard,
                            &uses[member.0 as usize],
                            reachable,
                        )
                    })
                })
                .map(|(guard, _)| *guard)
                .collect::<Vec<_>>(),
            "block-wise guard crossing disagrees with the per-guard test"
        );
        let cover = merge_covers(
            members
                .iter()
                .flat_map(|member| value_covers[member.0 as usize].iter().copied()),
        );
        for member in &members {
            value_high_variables[member.0 as usize] = id;
        }
        high_variables.push(SsaHighVariable {
            id,
            members,
            storage_family,
            crossing_guards,
            cover,
        });
    }

    (copies, high_variables, value_high_variables)
}

/// Coalesce a phi's `output` with as many of its `operands` as can be
/// proven mutually non-interfering, anchored on `output`'s (evolving)
/// congruence class.
///
/// This is a greedy, not globally-optimal, resolution of Sreedhar et al.'s
/// candidate-interference step: their version additionally mints a fresh
/// value for whichever side of an interfering pair gets copied, then
/// updates that fresh value's (narrower) liveness so a *later* candidate in
/// the same phi can still coalesce with it. Fission's SSA facts are built
/// as one static batch rather than mutated incrementally, and
/// `out_of_ssa_copies` already carries a distinct, pre-existing
/// [`SsaValueId`] for every phi operand -- there is no copy destination
/// left to mint. So instead of choosing *which side* of an interfering pair
/// to isolate, this always keeps the phi output as the anchor and simply
/// declines to coalesce anything that would interfere with the group as
/// currently formed. Because each candidate is checked against the
/// *merged* cover of everything already folded into the anchor (via
/// `groups_interfere`, which unions covers across every current member of
/// both sides), an operand that only conflicts with an *earlier* operand
/// (not with `output` itself) is still correctly excluded -- interference
/// is transitive through the group, not just checked pairwise against the
/// original anchor.
///
/// This can occasionally leave one more member uncoalesced than an optimal
/// vertex-cover choice would (a missed cosmetic/representational
/// optimization), but it is never unsound: it only ever declines a merge
/// that could have been proven safe, never forces one that isn't.
fn coalesce_phi_congruence_class(
    parents: &mut [usize],
    group_covers: &mut [Vec<SsaCoverBlock>],
    output: SsaValueId,
    operands: &[SsaValueId],
) {
    for &operand in operands {
        let anchor_root = find_root(parents, output.0 as usize);
        let candidate_root = find_root(parents, operand.0 as usize);
        if anchor_root == candidate_root {
            continue;
        }
        if groups_interfere(group_covers, anchor_root, candidate_root) {
            continue;
        }
        union_values_with_covers(parents, group_covers, anchor_root, candidate_root);
    }
}

/// Whether the (already-current-root) groups `left` and `right` have
/// overlapping live covers, i.e. can't be coalesced into one high variable.
///
/// `group_covers` caches, for every node that is *currently* a union-find
/// root, the merged cover of every value folded into its group so far;
/// `union_values` keeps it up to date by merging the losing root's cover
/// into the winner's on every union. This makes each check O(cover size)
/// instead of the O(all SSA values in the function) rescan a naive
/// "walk every value and re-derive its current root" implementation would
/// need -- for a function with V values and roughly V copy/cast candidates
/// to check, that rescan was O(V^2), which dominated structuring time on
/// large real-world functions (multi-second single-function stalls).
fn groups_interfere(group_covers: &[Vec<SsaCoverBlock>], left: usize, right: usize) -> bool {
    group_covers[left].iter().any(|left| {
        group_covers[right].iter().any(|right| {
            left.block == right.block
                && left.start < right.end_exclusive
                && right.start < left.end_exclusive
        })
    })
}

fn merge_covers(cover: impl IntoIterator<Item = SsaCoverBlock>) -> Vec<SsaCoverBlock> {
    let mut by_block = BTreeMap::<u32, (u32, u32)>::new();
    for interval in cover {
        by_block
            .entry(interval.block)
            .and_modify(|(start, end)| {
                *start = (*start).min(interval.start);
                *end = (*end).max(interval.end_exclusive);
            })
            .or_insert((interval.start, interval.end_exclusive));
    }
    by_block
        .into_iter()
        .map(|(block, (start, end_exclusive))| SsaCoverBlock {
            block,
            start,
            end_exclusive,
        })
        .collect()
}

struct CoverScratch {
    visited_gen: Vec<(u32, u32)>,
    epoch: u32,
    queue: VecDeque<(u32, u32)>,
    cover: Vec<SsaCoverBlock>,
}

impl CoverScratch {
    fn new(block_count: usize) -> Self {
        Self {
            visited_gen: vec![(0, 0); block_count],
            epoch: 0,
            queue: VecDeque::new(),
            cover: Vec::new(),
        }
    }

    #[inline]
    fn begin(&mut self, block_count: usize) -> u32 {
        if self.visited_gen.len() < block_count {
            self.visited_gen.resize(block_count, (0, 0));
        }
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.visited_gen.fill((0, 0));
            self.epoch = 1;
        }
        self.queue.clear();
        self.cover.clear();
        self.epoch
    }
}

fn collect_value_cover(
    definition: SsaValueDefinition,
    use_spans: impl IntoIterator<Item = (u32, u32)>,
    block_end: impl Fn(u32) -> u32,
    predecessors: &[Vec<usize>],
    dominance: &Dominance,
) -> Vec<SsaCoverBlock> {
    let mut scratch = CoverScratch::new(predecessors.len());
    collect_value_cover_with_scratch(
        definition,
        use_spans,
        block_end,
        predecessors,
        dominance,
        &mut scratch,
    )
}

fn collect_value_cover_with_scratch(
    definition: SsaValueDefinition,
    use_spans: impl IntoIterator<Item = (u32, u32)>,
    block_end: impl Fn(u32) -> u32,
    predecessors: &[Vec<usize>],
    dominance: &Dominance,
    scratch: &mut CoverScratch,
) -> Vec<SsaCoverBlock> {
    let (definition_block, definition_start) = match definition {
        SsaValueDefinition::Input => {
            if dominance.has_virtual_entry() {
                (SSA_ENTRY_PREDECESSOR, 0)
            } else {
                (0, 0)
            }
        }
        SsaValueDefinition::Phi { block } => (block, 0),
        SsaValueDefinition::Operation(site) => {
            (site.block, site.op.saturating_mul(2).saturating_add(2))
        }
    };
    let mut uses_iter = use_spans.into_iter();
    let Some(first) = uses_iter.next() else {
        if definition_block == SSA_ENTRY_PREDECESSOR {
            return Vec::new();
        }
        return vec![SsaCoverBlock {
            block: definition_block,
            start: definition_start,
            end_exclusive: definition_start.saturating_add(1),
        }];
    };

    let mut same_block_max_end: Option<u32> = None;
    let mut overflow_span: Option<(u32, u32)> = None;
    for span in std::iter::once(first).chain(uses_iter.by_ref()) {
        if span.0 == SSA_ENTRY_PREDECESSOR {
            continue;
        }
        if span.0 == definition_block {
            same_block_max_end = Some(same_block_max_end.map_or(span.1, |m| m.max(span.1)));
        } else {
            overflow_span = Some(span);
            break;
        }
    }
    let Some(first_other) = overflow_span else {
        return match same_block_max_end {
            Some(end) if definition_start < end => vec![SsaCoverBlock {
                block: definition_block,
                start: definition_start,
                end_exclusive: end,
            }],
            _ => Vec::new(),
        };
    };

    let epoch = scratch.begin(predecessors.len());
    if let Some(end) = same_block_max_end {
        scratch.queue.push_back((definition_block, end));
    }
    scratch.queue.push_back(first_other);
    for (use_block, use_end) in uses_iter {
        if use_block != SSA_ENTRY_PREDECESSOR {
            scratch.queue.push_back((use_block, use_end));
        }
    }

    let is_input = matches!(definition, SsaValueDefinition::Input);
    while let Some((block, end)) = scratch.queue.pop_front() {
        let block_usize = block as usize;
        let first_visit = if let Some(slot) = scratch.visited_gen.get_mut(block_usize) {
            if slot.0 != epoch {
                *slot = (epoch, end);
                true
            } else if end > slot.1 {
                slot.1 = end;
                false
            } else {
                continue;
            }
        } else {
            false
        };
        if block == definition_block {
            if definition_start < end {
                scratch.cover.push(SsaCoverBlock {
                    block,
                    start: definition_start,
                    end_exclusive: end,
                });
            }
            continue;
        }
        let definition_can_reach = dominance.is_reachable(block_usize)
            && (is_input || dominance.dominates(definition_block as usize, block_usize));
        if !definition_can_reach {
            continue;
        }
        scratch.cover.push(SsaCoverBlock {
            block,
            start: 0,
            end_exclusive: end,
        });
        if first_visit {
            for &predecessor in predecessors.get(block_usize).into_iter().flatten() {
                scratch
                    .queue
                    .push_back((predecessor as u32, block_end(predecessor as u32)));
            }
        }
    }
    merge_covers(scratch.cover.drain(..))
}

fn build_value_cover_with_scratch(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    value_id: SsaValueId,
    uses: &[ValueUsePoint],
    predecessors: &[Vec<usize>],
    dominance: &Dominance,
    scratch: &mut CoverScratch,
) -> Vec<SsaCoverBlock> {
    let value = ssa.value(value_id).expect("known value");
    let block_end = |block: u32| {
        pcode.blocks.get(block as usize).map_or(1, |block| {
            (block.ops.len() as u32).saturating_mul(2).saturating_add(3)
        })
    };
    let spans = uses.iter().map(|use_point| {
        let end = use_point.op.map_or_else(
            || block_end(use_point.block),
            |op| op.saturating_mul(2).saturating_add(2),
        );
        (use_point.block, end)
    });
    collect_value_cover_with_scratch(
        value.definition,
        spans,
        block_end,
        predecessors,
        dominance,
        scratch,
    )
}

#[cfg(test)]
fn build_value_cover(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    value_id: SsaValueId,
    uses: &[ValueUsePoint],
    predecessors: &[Vec<usize>],
    dominance: &Dominance,
) -> Vec<SsaCoverBlock> {
    let mut scratch = CoverScratch::new(predecessors.len());
    build_value_cover_with_scratch(
        pcode,
        ssa,
        value_id,
        uses,
        predecessors,
        dominance,
        &mut scratch,
    )
}

/// The live cover of every SSA value, dense by `SsaValueId`, exactly as the
/// out-of-SSA facts compute it before merging covers per congruence class.
///
/// Positions within a block are doubled so that reads and writes of one
/// operation do not collide: operation `k` reads at `2k + 1` and its outputs
/// begin at `2k + 2`; a phi or an input begins at 0; a value used by a
/// successor's phi extends to the block's end, `2 * len + 3`.
pub(crate) fn scalar_ssa_value_covers(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
) -> Vec<Vec<SsaCoverBlock>> {
    let dominance = Dominance::analyze(successors, predecessors);
    let uses = collect_value_uses_dense(ssa);
    let mut scratch = CoverScratch::new(pcode.blocks.len());
    (0..ssa.values.len())
        .map(|index| {
            build_value_cover_with_scratch(
                pcode,
                ssa,
                SsaValueId(index as u32),
                &uses[index],
                predecessors,
                &dominance,
                &mut scratch,
            )
        })
        .collect()
}

/// [`scalar_ssa_value_covers`] for `values` only, keyed by value, counting
/// an operand of a phi as a use only when `phi_is_read(phi output)`: a phi
/// whose value no operation reads extends nothing.
pub(crate) fn scalar_ssa_value_covers_of(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    values: &BTreeSet<SsaValueId>,
    phi_is_read: &dyn Fn(SsaValueId) -> bool,
) -> BTreeMap<SsaValueId, Vec<SsaCoverBlock>> {
    if values.is_empty() {
        return BTreeMap::new();
    }
    let dominance = Dominance::analyze(successors, predecessors);
    let uses = collect_value_uses_dense_where(ssa, phi_is_read);
    let mut scratch = CoverScratch::new(pcode.blocks.len());
    values
        .iter()
        .filter(|value| (value.0 as usize) < ssa.values.len())
        .map(|&value| {
            let cover = build_value_cover_with_scratch(
                pcode,
                ssa,
                value,
                &uses[value.0 as usize],
                predecessors,
                &dominance,
                &mut scratch,
            );
            (value, cover)
        })
        .collect()
}

fn find_root(parents: &mut [usize], value: usize) -> usize {
    if parents[value] != value {
        parents[value] = find_root(parents, parents[value]);
    }
    parents[value]
}

fn union_values(parents: &mut [usize], left: usize, right: usize) {
    let left_root = find_root(parents, left);
    let right_root = find_root(parents, right);
    if left_root == right_root {
        return;
    }
    let (minimum, maximum) = if left_root < right_root {
        (left_root, right_root)
    } else {
        (right_root, left_root)
    };
    parents[maximum] = minimum;
}

fn union_values_with_covers(
    parents: &mut [usize],
    group_covers: &mut [Vec<SsaCoverBlock>],
    left: usize,
    right: usize,
) {
    let left_root = find_root(parents, left);
    let right_root = find_root(parents, right);
    if left_root == right_root {
        return;
    }
    let (minimum, maximum) = if left_root < right_root {
        (left_root, right_root)
    } else {
        (right_root, left_root)
    };
    parents[maximum] = minimum;
    // `minimum` is always the surviving root here, so fold `maximum`'s
    // cached group cover into it (see `groups_interfere`'s doc comment for
    // why this avoids re-scanning every value on each interference check).
    let (before, after) = group_covers.split_at_mut(maximum);
    let merged = merge_covers(before[minimum].drain(..).chain(after[0].drain(..)));
    before[minimum] = merged;
}

#[derive(Debug, Clone, Copy)]
struct ValueUsePoint {
    block: u32,
    op: Option<u32>,
}

#[cfg(test)]
fn collect_value_uses(ssa: &NirScalarSsa) -> BTreeMap<SsaValueId, Vec<ValueUsePoint>> {
    collect_value_uses_where(ssa, &|_| true)
}

#[cfg(test)]
fn collect_value_uses_where(
    ssa: &NirScalarSsa,
    phi_is_read: &dyn Fn(SsaValueId) -> bool,
) -> BTreeMap<SsaValueId, Vec<ValueUsePoint>> {
    let mut uses = BTreeMap::<SsaValueId, Vec<ValueUsePoint>>::new();
    for (site, pieces) in &ssa.operation_inputs {
        for piece in pieces {
            uses.entry(piece.value).or_default().push(ValueUsePoint {
                block: site.block,
                op: Some(site.op),
            });
        }
    }
    for (site, effect) in &ssa.call_effects {
        for pieces in &effect.argument_inputs {
            for piece in pieces {
                uses.entry(piece.value).or_default().push(ValueUsePoint {
                    block: site.block,
                    op: Some(site.op),
                });
            }
        }
    }
    for phis in ssa.phis.values() {
        for phi in phis.iter().filter(|phi| phi_is_read(phi.output)) {
            for operand in &phi.operands {
                uses.entry(operand.value).or_default().push(ValueUsePoint {
                    block: operand.predecessor,
                    op: None,
                });
            }
        }
    }
    uses
}

fn collect_value_uses_dense(ssa: &NirScalarSsa) -> Vec<Vec<ValueUsePoint>> {
    collect_value_uses_dense_where(ssa, &|_| true)
}

fn collect_value_uses_dense_where(
    ssa: &NirScalarSsa,
    phi_is_read: &dyn Fn(SsaValueId) -> bool,
) -> Vec<Vec<ValueUsePoint>> {
    let mut uses = vec![Vec::new(); ssa.values.len()];
    for (site, pieces) in &ssa.operation_inputs {
        for piece in pieces {
            if let Some(list) = uses.get_mut(piece.value.0 as usize) {
                list.push(ValueUsePoint {
                    block: site.block,
                    op: Some(site.op),
                });
            }
        }
    }
    for (site, effect) in &ssa.call_effects {
        for pieces in &effect.argument_inputs {
            for piece in pieces {
                if let Some(list) = uses.get_mut(piece.value.0 as usize) {
                    list.push(ValueUsePoint {
                        block: site.block,
                        op: Some(site.op),
                    });
                }
            }
        }
    }
    for phis in ssa.phis.values() {
        for phi in phis.iter().filter(|phi| phi_is_read(phi.output)) {
            for operand in &phi.operands {
                if let Some(list) = uses.get_mut(operand.value.0 as usize) {
                    list.push(ValueUsePoint {
                        block: operand.predecessor,
                        op: None,
                    });
                }
            }
        }
    }
    uses
}

/// Memory-side analog of `build_out_of_ssa_facts`. Unlike the scalar case,
/// there is no speculative-merge step: a `Store` never reads a prior value
/// at the address it writes, so there is no memory analog of a scalar
/// `Copy`/`Cast` congruence. `memory_phis` (control-flow-join merges) is the
/// *only* source of forced congruence between two `SsaMemoryValueId`s.
fn build_memory_out_of_ssa_facts(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    predecessors: &[Vec<usize>],
    dominance: &Dominance,
) -> (
    Vec<SsaMemoryHighVariable>,
    Vec<SsaMemoryHighVariableId>,
    Vec<Vec<SsaCoverBlock>>,
) {
    let mut parents: Vec<usize> = (0..ssa.memory_values.len()).collect();
    for phis in ssa.memory_phis.values() {
        for phi in phis {
            for operand in &phi.operands {
                union_values(
                    &mut parents,
                    phi.output.0 as usize,
                    operand.value.0 as usize,
                );
            }
        }
    }

    let uses = collect_memory_value_uses(ssa);
    let empty_uses: Vec<MemoryValueUsePoint> = Vec::new();
    let mut cover_scratch = CoverScratch::new(pcode.blocks.len());
    let covers: Vec<Vec<SsaCoverBlock>> = ssa
        .memory_values
        .iter()
        .map(|value| {
            let value_uses = uses.get(&value.id).unwrap_or(&empty_uses);
            build_memory_value_cover_with_scratch(
                pcode,
                ssa,
                value.id,
                value_uses,
                predecessors,
                dominance,
                &mut cover_scratch,
            )
        })
        .collect();

    let mut root_to_group = vec![u32::MAX; ssa.memory_values.len()];
    let mut member_groups: Vec<Vec<usize>> = Vec::new();
    for index in 0..ssa.memory_values.len() {
        let root = find_root(&mut parents, index);
        let group_slot = &mut root_to_group[root];
        if *group_slot == u32::MAX {
            *group_slot = member_groups.len() as u32;
            member_groups.push(vec![index]);
        } else {
            member_groups[*group_slot as usize].push(index);
        }
    }

    let mut high_variables = Vec::with_capacity(member_groups.len());
    let mut value_high_variables = vec![SsaMemoryHighVariableId(0); ssa.memory_values.len()];
    for (id, members) in member_groups.into_iter().enumerate() {
        let hv_id = SsaMemoryHighVariableId(id as u32);
        let cover = merge_covers(
            members
                .iter()
                .flat_map(|&member| covers[member].iter().copied()),
        );
        for &member in &members {
            value_high_variables[member] = hv_id;
        }
        high_variables.push(SsaMemoryHighVariable {
            id: hv_id,
            members: members
                .into_iter()
                .map(|index| ssa.memory_values[index].id)
                .collect(),
            cover,
        });
    }

    (high_variables, value_high_variables, covers)
}

fn build_memory_value_cover_with_scratch(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    value_id: SsaMemoryValueId,
    uses: &[MemoryValueUsePoint],
    predecessors: &[Vec<usize>],
    dominance: &Dominance,
    scratch: &mut CoverScratch,
) -> Vec<SsaCoverBlock> {
    let value = ssa.memory_value(value_id).expect("known memory value");
    let block_end = |block: u32| {
        pcode.blocks.get(block as usize).map_or(1, |block| {
            (block.ops.len() as u32).saturating_mul(2).saturating_add(3)
        })
    };
    let spans = uses.iter().map(|use_point| {
        let end = use_point.op.map_or_else(
            || block_end(use_point.block),
            |op| op.saturating_mul(2).saturating_add(2),
        );
        (use_point.block, end)
    });
    collect_value_cover_with_scratch(
        value.definition,
        spans,
        block_end,
        predecessors,
        dominance,
        scratch,
    )
}

#[derive(Debug, Clone, Copy)]
struct MemoryValueUsePoint {
    block: u32,
    op: Option<u32>,
}

fn collect_memory_value_uses(
    ssa: &NirScalarSsa,
) -> BTreeMap<SsaMemoryValueId, Vec<MemoryValueUsePoint>> {
    let mut uses = BTreeMap::<SsaMemoryValueId, Vec<MemoryValueUsePoint>>::new();
    for (site, pieces) in &ssa.memory_operation_inputs {
        for piece in pieces {
            uses.entry(piece.value)
                .or_default()
                .push(MemoryValueUsePoint {
                    block: site.block,
                    op: Some(site.op),
                });
        }
    }
    for phis in ssa.memory_phis.values() {
        for phi in phis {
            for operand in &phi.operands {
                uses.entry(operand.value)
                    .or_default()
                    .push(MemoryValueUsePoint {
                        block: operand.predecessor,
                        op: None,
                    });
            }
        }
    }
    uses
}

/// Blocks reachable after each guard.
///
/// Deliberately a `BTreeSet` and not a per-block bitmap: the set holds only
/// the blocks actually reachable, and swapping it for a `vec![false; blocks]`
/// per guard block measured *slower* on `bash` (93.9 s -> 97.8 s), because
/// allocating and filling a dense array per guard costs more than the tree
/// descents it saves.
fn guard_reachability(
    ssa: &NirScalarSsa,
    successors: &[Vec<usize>],
) -> BTreeMap<u32, BTreeSet<usize>> {
    let mut result = BTreeMap::new();
    for guard_block in ssa.dynamic_guards.keys().map(|site| site.block) {
        result.entry(guard_block).or_insert_with(|| {
            let mut reachable = BTreeSet::new();
            let mut queue = VecDeque::new();
            for successor in successors.get(guard_block as usize).into_iter().flatten() {
                queue.push_back(*successor);
            }
            while let Some(block) = queue.pop_front() {
                if !reachable.insert(block) {
                    continue;
                }
                for successor in successors.get(block).into_iter().flatten() {
                    queue.push_back(*successor);
                }
            }
            reachable
        });
    }
    result
}

/// Which guards a value's live range crosses, decided a guard *block* at a
/// time.
///
/// [`value_crosses_guard`] answers for one value and one guard, and asking
/// it for every pair walked the dominator chain once per pair: the largest
/// single cost of a decompile. Guards of one block share everything but
/// their position, so for a value and a block the crossed guards are a
/// contiguous run of the block's guards:
///
/// - the definition reaches every guard of a block it strictly dominates,
///   and the guards after it in its own block;
/// - a use lies after every guard of the block when the use's block is
///   reachable from the guard block, and otherwise after the guards that
///   precede the last use inside the block.
struct GuardCrossing<'a> {
    guards: &'a [(SsaOpSite, &'a BTreeSet<usize>)],
    /// Guard blocks in order: block, its guards' index range, and the blocks
    /// reachable after it.
    blocks: Vec<(u32, usize, usize, &'a BTreeSet<usize>)>,
    block_slot: BTreeMap<u32, usize>,
    /// For a block, the guard blocks it strictly dominates.
    strictly_dominated: BTreeMap<usize, Vec<usize>>,
}

impl<'a> GuardCrossing<'a> {
    fn new(guards: &'a [(SsaOpSite, &'a BTreeSet<usize>)], dominance: &Dominance) -> Self {
        let mut blocks: Vec<(u32, usize, usize, &'a BTreeSet<usize>)> = Vec::new();
        for (index, (guard, reachable)) in guards.iter().enumerate() {
            match blocks.last_mut() {
                Some(last) if last.0 == guard.block => last.2 = index + 1,
                _ => blocks.push((guard.block, index, index + 1, *reachable)),
            }
        }
        let block_slot = blocks
            .iter()
            .enumerate()
            .map(|(slot, block)| (block.0, slot))
            .collect();
        let mut strictly_dominated: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (slot, block) in blocks.iter().enumerate() {
            let block = block.0 as usize;
            if !dominance.reachable.contains(&block) {
                continue;
            }
            let mut dominator = dominance.idom.get(block).copied().flatten();
            while let Some(current) = dominator {
                strictly_dominated.entry(current).or_default().push(slot);
                dominator = dominance.idom.get(current).copied().flatten();
            }
        }
        Self {
            guards,
            blocks,
            block_slot,
            strictly_dominated,
        }
    }

    fn mark(
        &self,
        ssa: &NirScalarSsa,
        value_id: SsaValueId,
        uses: &[ValueUsePoint],
        marks: &mut CrossingMarks,
    ) {
        if uses.is_empty() || self.guards.is_empty() {
            return;
        }
        // Per block holding a use: one past the last guard position a use in
        // that block lies after. A use with no position lies after them all.
        let mut use_blocks: Vec<(u32, u64)> = Vec::new();
        for use_point in uses {
            let bound = use_point.op.map_or(u64::MAX, u64::from);
            match use_blocks
                .iter_mut()
                .find(|(block, _)| *block == use_point.block)
            {
                Some(entry) => entry.1 = entry.1.max(bound),
                None => use_blocks.push((use_point.block, bound)),
            }
        }
        let mut mark_block = |slot: usize, after: Option<u32>| {
            let (block, start, end, reachable) = self.blocks[slot];
            let before = if use_blocks
                .iter()
                .any(|(use_block, _)| reachable.contains(&(*use_block as usize)))
            {
                u64::MAX
            } else {
                match use_blocks.iter().find(|(use_block, _)| *use_block == block) {
                    Some((_, bound)) => *bound,
                    None => return,
                }
            };
            let run = &self.guards[start..end];
            let from = after.map_or(0, |after| {
                run.partition_point(|(guard, _)| guard.op <= after)
            });
            let to = run.partition_point(|(guard, _)| u64::from(guard.op) < before);
            if from < to {
                marks.set(start + from, start + to);
            }
        };
        match ssa.value(value_id).expect("known value").definition {
            SsaValueDefinition::Input => {
                for slot in 0..self.blocks.len() {
                    mark_block(slot, None);
                }
            }
            SsaValueDefinition::Operation(definition) => {
                if let Some(&slot) = self.block_slot.get(&definition.block) {
                    mark_block(slot, Some(definition.op));
                }
                for &slot in self
                    .strictly_dominated
                    .get(&(definition.block as usize))
                    .into_iter()
                    .flatten()
                {
                    mark_block(slot, None);
                }
            }
            SsaValueDefinition::Phi { block } => {
                if let Some(&slot) = self.block_slot.get(&block) {
                    mark_block(slot, None);
                }
                for &slot in self
                    .strictly_dominated
                    .get(&(block as usize))
                    .into_iter()
                    .flatten()
                {
                    mark_block(slot, None);
                }
            }
        }
    }
}

/// Guard indices marked for the high variable being built, reused across
/// variables.
struct CrossingMarks {
    marked: Vec<bool>,
    /// The index span touched since the last drain.
    span: Option<(usize, usize)>,
}

impl CrossingMarks {
    fn new(guard_count: usize) -> Self {
        Self {
            marked: vec![false; guard_count],
            span: None,
        }
    }

    fn set(&mut self, from: usize, to: usize) {
        self.marked[from..to].fill(true);
        self.span = Some(match self.span {
            Some((low, high)) => (low.min(from), high.max(to)),
            None => (from, to),
        });
    }

    /// The marked guards in guard order; clears the marks.
    fn drain_into_guards(&mut self, guards: &[(SsaOpSite, &BTreeSet<usize>)]) -> Vec<SsaOpSite> {
        let Some((low, high)) = self.span.take() else {
            return Vec::new();
        };
        let crossed = (low..high)
            .filter(|&index| self.marked[index])
            .map(|index| guards[index].0)
            .collect();
        self.marked[low..high].fill(false);
        crossed
    }
}

fn value_crosses_guard(
    ssa: &NirScalarSsa,
    dominance: &Dominance,
    value_id: SsaValueId,
    guard: SsaOpSite,
    uses: &[ValueUsePoint],
    reachable_after_guard: &BTreeSet<usize>,
) -> bool {
    let definition_reaches_guard = match ssa.value(value_id).expect("known value").definition {
        SsaValueDefinition::Input => true,
        SsaValueDefinition::Operation(definition) => {
            if definition.block == guard.block {
                definition.op < guard.op
            } else {
                dominance.dominates(definition.block as usize, guard.block as usize)
            }
        }
        SsaValueDefinition::Phi { block } => {
            block == guard.block || dominance.dominates(block as usize, guard.block as usize)
        }
    };
    definition_reaches_guard
        && uses.iter().any(|use_point| {
            if use_point.block == guard.block {
                use_point.op.is_none_or(|op| op > guard.op)
                    || reachable_after_guard.contains(&(guard.block as usize))
            } else {
                reachable_after_guard.contains(&(use_point.block as usize))
            }
        })
}

pub(crate) fn validate_scalar_ssa(
    pcode: &PcodeFunction,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    ssa: &NirScalarSsa,
) -> Result<(), ScalarSsaValidationError> {
    validate_scalar_ssa_with_context(
        pcode,
        successors,
        predecessors,
        ssa,
        &MlilPreviewOptions::default(),
        None,
    )
}

pub fn validate_scalar_ssa_with_context(
    pcode: &PcodeFunction,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    ssa: &NirScalarSsa,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) -> Result<(), ScalarSsaValidationError> {
    validate_scalar_ssa_with_config(
        pcode,
        successors,
        predecessors,
        ssa,
        options,
        type_context,
        &SsaBuildConfig::legacy(),
    )
}

pub fn validate_scalar_ssa_with_call_effects(
    pcode: &PcodeFunction,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    ssa: &NirScalarSsa,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) -> Result<(), ScalarSsaValidationError> {
    validate_scalar_ssa_with_config(
        pcode,
        successors,
        predecessors,
        ssa,
        options,
        type_context,
        &SsaBuildConfig::with_call_effects(),
    )
}

pub fn validate_scalar_ssa_with_config(
    pcode: &PcodeFunction,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    ssa: &NirScalarSsa,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    config: &SsaBuildConfig,
) -> Result<(), ScalarSsaValidationError> {
    if let Some(first) = validate_cfg_edges(
        pcode.blocks.len(),
        successors,
        predecessors,
        IrStage::ScalarSsa,
        "validate_scalar_ssa",
        0,
    )
    .into_iter()
    .next()
    {
        let (block, neighbor) = match first.site {
            ValidationSite::Edge { from, to } => (from, to),
            ValidationSite::Block { block } => (block, block),
            _ => (0, 0),
        };
        return Err(ScalarSsaValidationError::CfgEdgeMismatch {
            block,
            neighbor,
            message: first.message,
        });
    }
    ssa.validate_shape()
        .map_err(ScalarSsaValidationError::Shape)?;
    let dominance = Dominance::analyze_with_roots(successors, predecessors, &config.extra_roots);
    let call_specs = if config.model_call_effects {
        call_effects::derive_call_site_specs(pcode, &dominance.reachable, options, type_context)
    } else {
        BTreeMap::new()
    };
    let extra_varnodes = collect_call_extra_varnodes(&call_specs);
    let layout = StorageLayout::build_with_extra(pcode, &dominance.reachable, &extra_varnodes);
    if ssa.address_spaces != layout.guards {
        return Err(ScalarSsaValidationError::AddressSpaceGuardsMismatch);
    }
    if ssa.inputs.keys().copied().collect::<Vec<_>>() != layout.storages().collect::<Vec<_>>() {
        return Err(ScalarSsaValidationError::StoragePartitionsMismatch);
    }

    for &block in &dominance.reachable {
        let Some(pcode_block) = pcode.blocks.get(block) else {
            continue;
        };
        for (op_index, op) in pcode_block.ops.iter().enumerate() {
            let output_site = SsaOpSite {
                block: block as u32,
                op: op_index as u32,
            };
            if let Some(output) = op.output.as_ref() {
                let expected_pieces = layout.access_pieces(output);
                if !expected_pieces.is_empty() {
                    let actual_pieces = ssa.operation_outputs.get(&output_site).ok_or(
                        ScalarSsaValidationError::MissingOperationOutput(output_site),
                    )?;
                    if actual_pieces.len() != expected_pieces.len() {
                        return Err(ScalarSsaValidationError::OperationPieceCount {
                            site: output_site,
                            expected: expected_pieces.len(),
                            actual: actual_pieces.len(),
                        });
                    }
                    for ((expected_offset, expected), actual_piece) in
                        expected_pieces.into_iter().zip(actual_pieces)
                    {
                        let actual = ssa
                            .value(actual_piece.value)
                            .expect("shape validated")
                            .storage;
                        if actual != expected || actual_piece.byte_offset != expected_offset {
                            return Err(ScalarSsaValidationError::OperationStorageMismatch {
                                site: output_site,
                                expected,
                                actual,
                            });
                        }
                    }
                }
            }

            for (input_index, input) in op.inputs.iter().enumerate() {
                let expected_pieces = layout.access_pieces(input);
                if expected_pieces.is_empty() {
                    continue;
                }
                let use_site = SsaUseSite {
                    block: block as u32,
                    op: op_index as u32,
                    input: input_index as u32,
                };
                let actual_pieces = ssa
                    .operation_inputs
                    .get(&use_site)
                    .ok_or(ScalarSsaValidationError::MissingOperationInput(use_site))?;
                if actual_pieces.len() != expected_pieces.len() {
                    return Err(ScalarSsaValidationError::UsePieceCount {
                        site: use_site,
                        expected: expected_pieces.len(),
                        actual: actual_pieces.len(),
                    });
                }
                for ((expected_offset, expected), actual_piece) in
                    expected_pieces.into_iter().zip(actual_pieces)
                {
                    let actual = ssa
                        .value(actual_piece.value)
                        .expect("shape validated")
                        .storage;
                    if actual != expected || actual_piece.byte_offset != expected_offset {
                        return Err(ScalarSsaValidationError::UseStorageMismatch {
                            site: use_site,
                            expected,
                            actual,
                        });
                    }
                    if !value_dominates_use(ssa, &dominance, actual_piece.value, use_site) {
                        return Err(ScalarSsaValidationError::NonDominatingUse {
                            site: use_site,
                            value: actual_piece.value,
                        });
                    }
                }
            }
        }
    }

    if !config.model_call_effects {
        if !ssa.call_effects.is_empty() {
            return Err(ScalarSsaValidationError::CallEffectsMismatch);
        }
    } else {
        let call_output_plans = plan_call_site_outputs(pcode, &call_specs, &layout, options);
        if ssa.call_effects.keys().copied().collect::<Vec<_>>()
            != call_specs.keys().copied().collect::<Vec<_>>()
        {
            return Err(ScalarSsaValidationError::CallEffectsMismatch);
        }
        for (&site, spec) in &call_specs {
            let block_index = site.block as usize;
            let op_index = site.op as usize;
            if !dominance.reachable.contains(&block_index)
                || !pcode
                    .blocks
                    .get(block_index)
                    .is_some_and(|block| op_index < block.ops.len())
            {
                return Err(ScalarSsaValidationError::InvalidCallEffectSite { site });
            }
            let effect = ssa
                .call_effects
                .get(&site)
                .ok_or(ScalarSsaValidationError::CallEffectsMismatch)?;
            if effect.site != site
                || effect.kind != spec.kind
                || effect.target != spec.target
                || effect.memory_effect != spec.memory_effect
                || effect.noreturn != spec.noreturn
            {
                return Err(ScalarSsaValidationError::CallEffectsMismatch);
            }

            let expected_args: Vec<Vec<(u32, SsaStorageKey)>> = spec
                .arg_varnodes
                .iter()
                .map(|vn| layout.access_pieces(vn))
                .filter(|pieces| !pieces.is_empty())
                .collect();
            if effect.argument_inputs.len() != expected_args.len() {
                return Err(ScalarSsaValidationError::CallArgumentMismatch {
                    site,
                    argument: effect.argument_inputs.len(),
                });
            }
            let arg_use_site = SsaUseSite {
                block: site.block,
                op: site.op,
                input: 0,
            };
            for (arg_idx, (expected_pieces, actual_pieces)) in expected_args
                .iter()
                .zip(&effect.argument_inputs)
                .enumerate()
            {
                if expected_pieces.len() != actual_pieces.len() {
                    return Err(ScalarSsaValidationError::CallArgumentMismatch {
                        site,
                        argument: arg_idx,
                    });
                }
                for (&(expected_offset, expected_storage), actual_piece) in
                    expected_pieces.iter().zip(actual_pieces)
                {
                    let actual_storage = ssa
                        .value(actual_piece.value)
                        .expect("shape validated")
                        .storage;
                    if actual_storage != expected_storage
                        || actual_piece.byte_offset != expected_offset
                    {
                        return Err(ScalarSsaValidationError::CallArgumentMismatch {
                            site,
                            argument: arg_idx,
                        });
                    }
                    if !value_dominates_use(ssa, &dominance, actual_piece.value, arg_use_site) {
                        return Err(ScalarSsaValidationError::NonDominatingCallArgument {
                            site,
                            argument: arg_idx,
                            value: actual_piece.value,
                        });
                    }
                }
            }

            let plan = call_output_plans
                .get(&site)
                .ok_or(ScalarSsaValidationError::CallEffectsMismatch)?;
            if effect.return_outputs.len() != plan.return_outputs.len() {
                return Err(ScalarSsaValidationError::CallReturnMismatch {
                    site,
                    result: effect.return_outputs.len(),
                });
            }
            for (ret_idx, (expected_pieces, actual_pieces)) in plan
                .return_outputs
                .iter()
                .zip(&effect.return_outputs)
                .enumerate()
            {
                if expected_pieces.len() != actual_pieces.len() {
                    return Err(ScalarSsaValidationError::CallReturnMismatch {
                        site,
                        result: ret_idx,
                    });
                }
                for (&(expected_offset, expected_storage), actual_piece) in
                    expected_pieces.iter().zip(actual_pieces)
                {
                    let value = ssa.value(actual_piece.value).expect("shape validated");
                    if value.storage != expected_storage
                        || actual_piece.byte_offset != expected_offset
                        || value.definition != SsaValueDefinition::Operation(site)
                    {
                        return Err(ScalarSsaValidationError::CallReturnMismatch {
                            site,
                            result: ret_idx,
                        });
                    }
                }
            }

            let actual_clobbers: Vec<SsaStorageKey> = effect
                .clobber_outputs
                .iter()
                .map(|&id| ssa.value(id).expect("shape validated").storage)
                .collect();
            if actual_clobbers != plan.clobber_outputs {
                return Err(ScalarSsaValidationError::CallClobberMismatch { site });
            }
        }
    }

    for (&block, phis) in &ssa.phis {
        let block_index = block as usize;
        let mut expected: Vec<u32> = predecessors
            .get(block_index)
            .into_iter()
            .flatten()
            .copied()
            .filter(|predecessor| dominance.reachable.contains(predecessor))
            .map(|predecessor| predecessor as u32)
            .collect();
        if dominance.roots_with_predecessors.contains(&block_index) {
            expected.push(SSA_ENTRY_PREDECESSOR);
        }
        expected.sort_unstable();
        expected.dedup();
        for phi in phis {
            let actual: Vec<u32> = phi
                .operands
                .iter()
                .map(|operand| operand.predecessor)
                .collect();
            if actual != expected {
                return Err(ScalarSsaValidationError::PhiPredecessors {
                    block,
                    expected: expected.clone(),
                    actual,
                });
            }
            for operand in &phi.operands {
                let value = ssa.value(operand.value).expect("shape validated");
                if value.storage != phi.storage {
                    return Err(ScalarSsaValidationError::PhiStorageMismatch {
                        block,
                        predecessor: operand.predecessor,
                        expected: phi.storage,
                        actual: value.storage,
                    });
                }
                if !value_dominates_block_end(
                    ssa,
                    &dominance,
                    operand.value,
                    operand.predecessor as usize,
                ) {
                    return Err(ScalarSsaValidationError::NonDominatingPhiOperand {
                        block,
                        predecessor: operand.predecessor,
                        value: operand.value,
                    });
                }
            }
        }
    }

    for (&block, mem_phis) in &ssa.memory_phis {
        let block_index = block as usize;
        let mut expected: Vec<u32> = predecessors
            .get(block_index)
            .into_iter()
            .flatten()
            .copied()
            .filter(|predecessor| dominance.reachable.contains(predecessor))
            .map(|predecessor| predecessor as u32)
            .collect();
        if dominance.roots_with_predecessors.contains(&block_index) {
            expected.push(SSA_ENTRY_PREDECESSOR);
        }
        expected.sort_unstable();
        expected.dedup();
        for phi in mem_phis {
            let actual: Vec<u32> = phi
                .operands
                .iter()
                .map(|operand| operand.predecessor)
                .collect();
            if actual != expected {
                return Err(ScalarSsaValidationError::MemoryPhiPredecessors {
                    block,
                    expected: expected.clone(),
                    actual,
                });
            }
        }
    }

    for &site in ssa.dynamic_guards.keys() {
        let block_index = site.block as usize;
        let op_index = site.op as usize;
        let valid_op = dominance.reachable.contains(&block_index)
            && pcode
                .blocks
                .get(block_index)
                .is_some_and(|block| op_index < block.ops.len());
        if !valid_op {
            return Err(ScalarSsaValidationError::InvalidDynamicGuardSite { site });
        }
    }

    for copy in &ssa.out_of_ssa_copies {
        let valid_edge = (copy.predecessor == SSA_ENTRY_PREDECESSOR
            && dominance
                .roots_with_predecessors
                .contains(&(copy.successor as usize)))
            || successors
                .get(copy.predecessor as usize)
                .is_some_and(|targets| targets.contains(&(copy.successor as usize)));
        if !valid_edge {
            return Err(ScalarSsaValidationError::InvalidOutOfSsaCopyEdge {
                predecessor: copy.predecessor,
                successor: copy.successor,
            });
        }
    }

    // The rest rebuilds the derived facts -- dynamic guards, memory SSA,
    // out-of-SSA copies and high variables -- and compares them with the
    // ones stored. The builder built `ssa` from exactly these inputs and
    // nothing outside tests mutates it, so the rebuild can only reproduce
    // what is stored. Keep this expensive consistency check in ordinary
    // debug and test builds, but skip it in fuzz builds: the fuzz target runs
    // the real construction on adversarial graphs, and doing the same
    // multi-pass analysis a second time can turn a bounded input into a
    // timeout or an out-of-memory failure.
    #[cfg(all(debug_assertions, not(fuzzing)))]
    {
        if ssa.dynamic_guards
            != dynamic_guards::build_dynamic_guards_with_config(
                pcode,
                &dominance.reachable,
                ssa,
                options,
                type_context,
                config.model_call_effects,
            )
        {
            return Err(ScalarSsaValidationError::DynamicGuardsMismatch);
        }
        let mut expected_memory = NirScalarSsa {
            dynamic_guards: ssa.dynamic_guards.clone(),
            call_effects: ssa.call_effects.clone(),
            // `compute_escaping_stack_storages` (called from `build_memory_ssa`)
            // resolves pointer chains through `values`/`operation_inputs`/`phis`
            // to find stack addresses reaching a call/store/return -- carry
            // these over too, or this re-derivation sees an empty scalar SSA
            // and always concludes nothing escapes, diverging from the real
            // build and spuriously failing `StoragePartitionsMismatch`.
            values: ssa.values.clone(),
            operation_inputs: ssa.operation_inputs.clone(),
            operation_outputs: ssa.operation_outputs.clone(),
            phis: ssa.phis.clone(),
            ..NirScalarSsa::default()
        };
        build_memory_ssa(pcode, successors, &dominance, options, &mut expected_memory);
        if ssa.memory_values != expected_memory.memory_values
            || ssa.memory_inputs != expected_memory.memory_inputs
            || ssa.memory_operation_inputs != expected_memory.memory_operation_inputs
            || ssa.memory_operation_outputs != expected_memory.memory_operation_outputs
            || ssa.memory_phis != expected_memory.memory_phis
        {
            return Err(ScalarSsaValidationError::StoragePartitionsMismatch);
        }
        let (out_of_ssa_copies, high_variables, value_high_variables) =
            build_out_of_ssa_facts(pcode, ssa, successors, predecessors, &dominance);
        if ssa.out_of_ssa_copies != out_of_ssa_copies {
            return Err(ScalarSsaValidationError::OutOfSsaCopiesMismatch);
        }
        if ssa.high_variables != high_variables || ssa.value_high_variables != value_high_variables
        {
            return Err(ScalarSsaValidationError::HighVariablesMismatch);
        }
    }

    Ok(())
}

fn value_dominates_use(
    ssa: &NirScalarSsa,
    dominance: &Dominance,
    value_id: SsaValueId,
    use_site: SsaUseSite,
) -> bool {
    match ssa.value(value_id).expect("shape validated").definition {
        SsaValueDefinition::Input => true,
        SsaValueDefinition::Operation(definition) => {
            if definition.block == use_site.block {
                definition.op < use_site.op
            } else {
                dominance.dominates(definition.block as usize, use_site.block as usize)
            }
        }
        SsaValueDefinition::Phi { block } => {
            block == use_site.block || dominance.dominates(block as usize, use_site.block as usize)
        }
    }
}

fn value_dominates_block_end(
    ssa: &NirScalarSsa,
    dominance: &Dominance,
    value_id: SsaValueId,
    use_block: usize,
) -> bool {
    let definition = ssa.value(value_id).expect("shape validated").definition;
    if use_block == SSA_ENTRY_PREDECESSOR as usize {
        return matches!(definition, SsaValueDefinition::Input);
    }
    match definition {
        SsaValueDefinition::Input => true,
        SsaValueDefinition::Operation(definition) => {
            definition.block as usize == use_block
                || dominance.dominates(definition.block as usize, use_block)
        }
        SsaValueDefinition::Phi { block } => {
            block as usize == use_block || dominance.dominates(block as usize, use_block)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dynamic_guards::resolve_constant_input;
    use fission_midend_core::CallingConvention;
    use fission_midend_core::ir::{CallEffectSummarySource, NirCallEffectSummary, SsaMemoryEffect};
    use fission_pcode_ir::PcodeBasicBlock;
    use fission_pcode_ir::PcodeOp;
    use fission_pcode_ir::space::{REGISTER_SPACE_ID, UNIQUE_SPACE_ID};

    fn register(offset: u64) -> Varnode {
        register_sized(offset, 4)
    }

    fn register_sized(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: REGISTER_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn unique(offset: u64) -> Varnode {
        unique_sized(offset, 4)
    }

    fn unique_sized(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: UNIQUE_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn copy(address: u64, output: Varnode, input: Varnode) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Copy,
            address,
            output: Some(output),
            inputs: vec![input],
            asm_mnemonic: None,
        }
    }

    fn op(
        address: u64,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    fn function(ops: Vec<Vec<PcodeOp>>) -> PcodeFunction {
        PcodeFunction {
            blocks: ops
                .into_iter()
                .enumerate()
                .map(|(index, ops)| PcodeBasicBlock {
                    index: index as u32,
                    start_address: 0x1000 + index as u64 * 0x10,
                    successors: Vec::new(),
                    ops,
                })
                .collect(),
        }
    }

    #[test]
    fn diamond_places_phi_and_renames_join_use() {
        let pcode = function(vec![
            vec![],
            vec![copy(0x1010, register(0), Varnode::constant(1, 4))],
            vec![copy(0x1020, register(0), Varnode::constant(2, 4))],
            vec![copy(0x1030, unique(0), register(0))],
        ]);
        let successors = vec![vec![1, 2], vec![3], vec![3], vec![]];
        let predecessors = vec![vec![], vec![0], vec![0], vec![1, 2]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        let phi = &ssa.phis[&3][0];
        assert_eq!(
            phi.operands
                .iter()
                .map(|operand| operand.predecessor)
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(
            ssa.operation_inputs[&SsaUseSite {
                block: 3,
                op: 0,
                input: 0,
            }][0]
                .value,
            phi.output
        );
    }

    #[test]
    fn loop_header_phi_receives_entry_and_latch_values() {
        let pcode = function(vec![
            vec![copy(0x1000, register(0), Varnode::constant(0, 4))],
            vec![copy(0x1010, unique(0), register(0))],
            vec![copy(0x1020, register(0), Varnode::constant(1, 4))],
            vec![],
        ]);
        let successors = vec![vec![1], vec![2, 3], vec![1], vec![]];
        let predecessors = vec![vec![], vec![0, 2], vec![1], vec![1]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        let phi = &ssa.phis[&1][0];
        assert_eq!(
            phi.operands
                .iter()
                .map(|operand| operand.predecessor)
                .collect::<Vec<_>>(),
            vec![0, 2]
        );
        assert_eq!(
            ssa.operation_inputs[&SsaUseSite {
                block: 1,
                op: 0,
                input: 0,
            }][0]
                .value,
            phi.output
        );
    }

    #[test]
    fn loop_header_subregister_read_sees_the_latch_definition() {
        // Mirrors `check()` in the minimal loop case: the entry and the loop
        // latch both write the wide register, and the loop header reads only
        // its low byte.
        let pcode = function(vec![
            vec![copy(
                0x1000,
                register_sized(0, 4),
                Varnode::constant(0x70, 4),
            )],
            vec![copy(0x1010, unique_sized(0, 1), register_sized(0, 1))],
            vec![copy(
                0x1020,
                register_sized(0, 4),
                Varnode::constant(0x41, 4),
            )],
            vec![],
        ]);
        let successors = vec![vec![1], vec![2, 3], vec![1], vec![]];
        let predecessors = vec![vec![], vec![0, 2], vec![1], vec![1]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        let low = SsaStorageKey {
            space_id: REGISTER_SPACE_ID,
            offset: 0,
            size: 1,
        };
        let phi = ssa.phis[&1]
            .iter()
            .find(|phi| phi.storage == low)
            .expect("the low byte needs a header phi");
        assert_eq!(
            phi.operands
                .iter()
                .map(|operand| operand.predecessor)
                .collect::<Vec<_>>(),
            vec![0, 2],
            "the header phi must take both the entry and the latch value"
        );
        let entry_definition = &ssa.operation_outputs[&SsaOpSite { block: 0, op: 0 }];
        let latch_definition = &ssa.operation_outputs[&SsaOpSite { block: 2, op: 0 }];
        assert_ne!(
            phi.operands[0].value, phi.operands[1].value,
            "collapsing both arms onto one value is the defect"
        );
        assert_eq!(phi.operands[0].value, entry_definition[0].value);
        assert_eq!(phi.operands[1].value, latch_definition[0].value);
        assert_eq!(
            ssa.operation_inputs[&SsaUseSite {
                block: 1,
                op: 0,
                input: 0,
            }][0]
                .value,
            phi.output,
            "the header read must resolve to the phi, not to the entry value"
        );
    }

    #[test]
    fn same_block_uses_follow_each_redefinition() {
        let pcode = function(vec![vec![
            copy(0x1000, register(0), Varnode::constant(1, 4)),
            copy(0x1001, unique(0), register(0)),
            copy(0x1002, register(0), Varnode::constant(2, 4)),
            copy(0x1003, unique(4), register(0)),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        assert_eq!(
            ssa.operation_inputs[&SsaUseSite {
                block: 0,
                op: 1,
                input: 0,
            }][0]
                .value,
            ssa.operation_outputs[&SsaOpSite { block: 0, op: 0 }][0].value
        );
        assert_eq!(
            ssa.operation_inputs[&SsaUseSite {
                block: 0,
                op: 3,
                input: 0,
            }][0]
                .value,
            ssa.operation_outputs[&SsaOpSite { block: 0, op: 2 }][0].value
        );
    }

    #[test]
    fn unreachable_blocks_do_not_create_ssa_values() {
        let pcode = function(vec![
            vec![],
            vec![copy(0x1010, register(0), Varnode::constant(1, 4))],
        ]);
        let successors = vec![vec![], vec![]];
        let predecessors = vec![vec![], vec![]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        assert!(ssa.values.is_empty());
        assert!(ssa.operation_outputs.is_empty());
    }

    #[test]
    fn scalar_ssa_is_deterministic() {
        let pcode = function(vec![
            vec![],
            vec![copy(0x1010, register(0), Varnode::constant(1, 4))],
            vec![copy(0x1020, register(0), Varnode::constant(2, 4))],
            vec![copy(0x1030, unique(0), register(0))],
        ]);
        let successors = vec![vec![1, 2], vec![3], vec![3], vec![]];
        let predecessors = vec![vec![], vec![0], vec![0], vec![1, 2]];

        assert_eq!(
            build_scalar_ssa(&pcode, &successors, &predecessors),
            build_scalar_ssa(&pcode, &successors, &predecessors)
        );
    }

    #[test]
    fn validator_rejects_missing_phi_predecessor() {
        let pcode = function(vec![
            vec![],
            vec![copy(0x1010, register(0), Varnode::constant(1, 4))],
            vec![copy(0x1020, register(0), Varnode::constant(2, 4))],
            vec![copy(0x1030, unique(0), register(0))],
        ]);
        let successors = vec![vec![1, 2], vec![3], vec![3], vec![]];
        let predecessors = vec![vec![], vec![0], vec![0], vec![1, 2]];
        let mut ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        ssa.phis.get_mut(&3).unwrap()[0].operands.pop();

        assert!(matches!(
            validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa),
            Err(ScalarSsaValidationError::PhiPredecessors { .. })
        ));
    }

    /// Debug and test builds still rebuild the derived facts and catch a
    /// stored fact that no longer matches the SSA it was derived from.
    #[cfg(debug_assertions)]
    #[test]
    fn validator_rejects_a_stale_out_of_ssa_copy_in_debug_builds() {
        let pcode = function(vec![
            vec![],
            vec![copy(0x1010, register(0), Varnode::constant(1, 4))],
            vec![copy(0x1020, register(0), Varnode::constant(2, 4))],
            vec![copy(0x1030, unique(0), register(0))],
        ]);
        let successors = vec![vec![1, 2], vec![3], vec![3], vec![]];
        let predecessors = vec![vec![], vec![0], vec![0], vec![1, 2]];
        let mut ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        assert!(
            ssa.out_of_ssa_copies.pop().is_some(),
            "the diamond's phi must produce out-of-SSA copies"
        );

        assert!(matches!(
            validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa),
            Err(ScalarSsaValidationError::OutOfSsaCopiesMismatch)
        ));
    }

    #[test]
    fn validator_rejects_non_dominating_use() {
        let pcode = function(vec![
            vec![],
            vec![copy(0x1010, register(0), Varnode::constant(1, 4))],
            vec![copy(0x1020, register(0), Varnode::constant(2, 4))],
            vec![copy(0x1030, unique(0), register(0))],
        ]);
        let successors = vec![vec![1, 2], vec![3], vec![3], vec![]];
        let predecessors = vec![vec![], vec![0], vec![0], vec![1, 2]];
        let mut ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        let sibling_value = ssa.operation_outputs[&SsaOpSite { block: 1, op: 0 }][0].value;
        ssa.operation_inputs.insert(
            SsaUseSite {
                block: 3,
                op: 0,
                input: 0,
            },
            vec![SsaAccessPiece {
                byte_offset: 0,
                value: sibling_value,
            }],
        );

        assert!(matches!(
            validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa),
            Err(ScalarSsaValidationError::NonDominatingUse { .. })
        ));
    }

    #[test]
    fn partial_register_write_replaces_only_overlapping_piece() {
        let pcode = function(vec![vec![
            copy(0x1000, register_sized(0, 8), Varnode::constant(1, 8)),
            copy(0x1001, register_sized(0, 4), Varnode::constant(2, 4)),
            copy(0x1002, unique_sized(0, 8), register_sized(0, 8)),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        let wide_definition = &ssa.operation_outputs[&SsaOpSite { block: 0, op: 0 }];
        let low_definition = &ssa.operation_outputs[&SsaOpSite { block: 0, op: 1 }];
        let wide_read = &ssa.operation_inputs[&SsaUseSite {
            block: 0,
            op: 2,
            input: 0,
        }];
        assert_eq!(wide_definition.len(), 2);
        assert_eq!(low_definition.len(), 1);
        assert_eq!(wide_read.len(), 2);
        assert_eq!(
            ssa.address_spaces[&REGISTER_SPACE_ID].kind,
            SsaAddressSpaceKind::Register
        );
        assert_eq!(
            ssa.address_spaces[&UNIQUE_SPACE_ID].kind,
            SsaAddressSpaceKind::Unique
        );
        assert_eq!(wide_read[0].value, low_definition[0].value);
        assert_eq!(wide_read[1].value, wide_definition[1].value);
        assert_eq!(
            wide_read
                .iter()
                .map(|piece| ssa.value(piece.value).unwrap().storage)
                .collect::<Vec<_>>(),
            vec![
                SsaStorageKey {
                    space_id: REGISTER_SPACE_ID,
                    offset: 0,
                    size: 4,
                },
                SsaStorageKey {
                    space_id: REGISTER_SPACE_ID,
                    offset: 4,
                    size: 4,
                },
            ]
        );
    }

    #[test]
    fn one_arm_partial_write_merges_with_entry_piece() {
        let pcode = function(vec![
            vec![],
            vec![copy(0x1010, register_sized(0, 4), Varnode::constant(1, 4))],
            vec![],
            vec![copy(0x1030, unique_sized(0, 8), register_sized(0, 8))],
        ]);
        let successors = vec![vec![1, 2], vec![3], vec![3], vec![]];
        let predecessors = vec![vec![], vec![0], vec![0], vec![1, 2]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        let phis = &ssa.phis[&3];
        assert_eq!(phis.len(), 1, "only the overwritten low piece needs a phi");
        assert_eq!(phis[0].storage.offset, 0);
        assert_eq!(phis[0].storage.size, 4);
        let wide_read = &ssa.operation_inputs[&SsaUseSite {
            block: 3,
            op: 0,
            input: 0,
        }];
        assert_eq!(wide_read[0].value, phis[0].output);
        assert_eq!(
            wide_read[1].value,
            ssa.inputs[&SsaStorageKey {
                space_id: REGISTER_SPACE_ID,
                offset: 4,
                size: 4,
            }]
        );
    }

    #[test]
    fn shifted_overlaps_form_ordered_disjoint_cover() {
        let pcode = function(vec![vec![
            copy(0x1000, register_sized(0, 4), Varnode::constant(1, 4)),
            copy(0x1001, register_sized(2, 4), Varnode::constant(2, 4)),
            copy(0x1002, unique_sized(0, 6), register_sized(0, 6)),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        let wide_read = &ssa.operation_inputs[&SsaUseSite {
            block: 0,
            op: 2,
            input: 0,
        }];
        assert_eq!(
            wide_read
                .iter()
                .map(|piece| {
                    let storage = ssa.value(piece.value).unwrap().storage;
                    (piece.byte_offset, storage.offset, storage.size)
                })
                .collect::<Vec<_>>(),
            vec![(0, 0, 2), (2, 2, 2), (4, 4, 2)]
        );
    }

    #[test]
    fn disjoint_ranges_do_not_create_partition_across_hole() {
        let pcode = function(vec![vec![
            copy(0x1000, register_sized(0, 4), Varnode::constant(1, 4)),
            copy(0x1001, register_sized(8, 4), Varnode::constant(2, 4)),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        assert_eq!(
            ssa.inputs.keys().copied().collect::<Vec<_>>(),
            vec![
                SsaStorageKey {
                    space_id: REGISTER_SPACE_ID,
                    offset: 0,
                    size: 4,
                },
                SsaStorageKey {
                    space_id: REGISTER_SPACE_ID,
                    offset: 8,
                    size: 4,
                },
            ]
        );
    }

    #[test]
    fn address_space_guard_excludes_unsupported_and_invalid_ranges() {
        let unsupported = Varnode {
            space_id: 9,
            offset: 0x1000,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let zero_sized = register_sized(0, 0);
        let overflowing = register_sized(u64::MAX - 1, 4);
        let pcode = function(vec![vec![
            copy(0x1000, unsupported, Varnode::constant(1, 4)),
            copy(0x1001, zero_sized, Varnode::constant(2, 4)),
            copy(0x1002, overflowing, Varnode::constant(3, 4)),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        assert!(ssa.address_spaces.is_empty());
        assert!(ssa.values.is_empty());
        assert!(ssa.operation_outputs.is_empty());
    }

    #[test]
    fn affine_load_pointer_produces_exact_dynamic_guard() {
        let pointer = unique_sized(0, 8);
        let adjusted_pointer = unique_sized(8, 8);
        let pcode = function(vec![vec![
            copy(0x1000, pointer.clone(), Varnode::constant(0x2000, 8)),
            op(
                0x1001,
                PcodeOpcode::IntAdd,
                Some(adjusted_pointer.clone()),
                vec![pointer, Varnode::constant(0x10, 8)],
            ),
            op(
                0x1002,
                PcodeOpcode::Load,
                Some(unique_sized(0x20, 4)),
                vec![Varnode::constant(3, 8), adjusted_pointer],
            ),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        assert_eq!(
            ssa.dynamic_guards[&SsaOpSite { block: 0, op: 2 }],
            SsaDynamicGuard {
                site: SsaOpSite { block: 0, op: 2 },
                kind: SsaDynamicGuardKind::Load,
                effect: SsaMemoryEffect::Read,
                region: Some(SsaMemoryRegion::Ram),
                space_id: Some(3),
                minimum_offset: 0x2010,
                maximum_offset_exclusive: Some(0x2014),
                step: 0,
                precision: SsaGuardRangePrecision::Exact,
                call_target: None,
                call_effect_source: None,
            }
        );
    }

    #[test]
    fn materialized_ram_base_with_literal_offset_keeps_ram_guard() {
        let pointer = unique_sized(0x100, 4);
        let adjusted_pointer = unique_sized(0x104, 4);
        let pcode = function(vec![vec![
            copy(0x1000, pointer.clone(), Varnode::constant(0xe000_e000, 4)),
            op(
                0x1001,
                PcodeOpcode::IntAdd,
                Some(adjusted_pointer.clone()),
                vec![pointer, Varnode::constant(0x14, 4)],
            ),
            op(
                0x1002,
                PcodeOpcode::Load,
                Some(unique_sized(0x108, 4)),
                vec![Varnode::constant(3, 4), adjusted_pointer],
            ),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        let guard = &ssa.dynamic_guards[&SsaOpSite { block: 0, op: 2 }];
        assert_eq!(guard.region, Some(SsaMemoryRegion::Ram));
        assert_eq!(guard.space_id, Some(3));
        assert_eq!(guard.precision, SsaGuardRangePrecision::Exact);
        assert_eq!(guard.minimum_offset, 0xe000_e014);
        assert_eq!(guard.maximum_offset_exclusive, Some(0xe000_e018));
    }

    #[test]
    fn call_return_address_scaffold_does_not_shift_later_stack_loads() {
        let rsp = register_sized(0x20, 8);
        let saved = register_sized(0x28, 8);
        let call_rsp = rsp.clone();
        let pointer = unique_sized(0x100, 8);
        let pcode = function(vec![vec![
            // A real callee-saved push remains part of the frame.
            op(
                0x1000,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), Varnode::constant(8, 8)],
            ),
            op(
                0x1000,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(3, 8), rsp.clone(), saved],
            ),
            // SLEIGH's transient call return-address scaffold.
            op(
                0x1001,
                PcodeOpcode::IntSub,
                Some(call_rsp.clone()),
                vec![call_rsp.clone(), Varnode::constant(8, 8)],
            ),
            op(
                0x1001,
                PcodeOpcode::Store,
                None,
                vec![
                    Varnode::constant(3, 8),
                    call_rsp.clone(),
                    Varnode::constant(0x1006, 8),
                ],
            ),
            op(
                0x1001,
                PcodeOpcode::Call,
                None,
                vec![Varnode::constant(0x4000, 8)],
            ),
            op(
                0x1006,
                PcodeOpcode::IntAdd,
                Some(pointer.clone()),
                vec![call_rsp, Varnode::constant(0x10, 8)],
            ),
            op(
                0x100a,
                PcodeOpcode::Load,
                Some(unique_sized(0x108, 8)),
                vec![Varnode::constant(3, 8), pointer],
            ),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];
        let options = MlilPreviewOptions {
            is_64bit: true,
            pointer_size: 8,
            calling_convention: CallingConvention::SystemVAmd64,
            cspec_stack_pointer_offset: Some(0x20),
            ..MlilPreviewOptions::default()
        };

        let ssa = build_scalar_ssa_with_context(&pcode, &successors, &predecessors, &options, None);
        let load_site = SsaOpSite { block: 0, op: 6 };
        let guard = &ssa.dynamic_guards[&load_site];
        assert_eq!(guard.region, Some(SsaMemoryRegion::Stack));
        assert_eq!(guard.precision, SsaGuardRangePrecision::Exact);
        assert_eq!(guard.minimum_offset, 8);
        assert_eq!(guard.maximum_offset_exclusive, Some(16));
        assert!(
            !ssa.dynamic_guards
                .contains_key(&SsaOpSite { block: 0, op: 3 })
        );
    }

    #[test]
    fn phi_pointer_produces_bounded_guard_and_high_variable() {
        let pointer = register_sized(0, 8);
        let pcode = function(vec![
            vec![],
            vec![copy(0x1010, pointer.clone(), Varnode::constant(0x1000, 8))],
            vec![copy(0x1020, pointer.clone(), Varnode::constant(0x1100, 8))],
            vec![op(
                0x1030,
                PcodeOpcode::Load,
                Some(unique_sized(0, 4)),
                vec![Varnode::constant(3, 8), pointer],
            )],
        ]);
        let successors = vec![vec![1, 2], vec![3], vec![3], vec![]];
        let predecessors = vec![vec![], vec![0], vec![0], vec![1, 2]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        let guard = &ssa.dynamic_guards[&SsaOpSite { block: 3, op: 0 }];
        assert_eq!(guard.precision, SsaGuardRangePrecision::Bounded);
        assert_eq!(guard.minimum_offset, 0x1000);
        assert_eq!(guard.maximum_offset_exclusive, Some(0x1104));
        assert_eq!(guard.step, 0x100);

        let phi = &ssa.phis[&3][0];
        assert_eq!(ssa.out_of_ssa_copies.len(), 2);
        let high = ssa.value_high_variables[phi.output.0 as usize];
        assert!(
            phi.operands
                .iter()
                .all(|operand| { ssa.value_high_variables[operand.value.0 as usize] == high })
        );
        assert_eq!(ssa.high_variables[high.0 as usize].members.len(), 3);
    }

    #[test]
    fn unknown_store_and_call_guard_live_high_variable() {
        let value = register_sized(0, 4);
        let unknown_pointer = register_sized(8, 8);
        let pcode = function(vec![vec![
            copy(0x1000, value.clone(), Varnode::constant(7, 4)),
            op(
                0x1001,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(3, 8), unknown_pointer, value.clone()],
            ),
            op(
                0x1002,
                PcodeOpcode::Call,
                None,
                vec![Varnode::constant(0x4000, 8)],
            ),
            copy(0x1003, unique_sized(0, 4), value),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        let store_site = SsaOpSite { block: 0, op: 1 };
        let call_site = SsaOpSite { block: 0, op: 2 };
        assert_eq!(
            ssa.dynamic_guards[&store_site].precision,
            SsaGuardRangePrecision::Unknown
        );
        assert_eq!(
            ssa.dynamic_guards[&call_site],
            SsaDynamicGuard {
                site: call_site,
                kind: SsaDynamicGuardKind::Call,
                effect: SsaMemoryEffect::ReadWrite,
                region: None,
                space_id: None,
                minimum_offset: 0,
                maximum_offset_exclusive: None,
                step: 0,
                precision: SsaGuardRangePrecision::Unknown,
                call_target: None,
                call_effect_source: None,
            }
        );
        let definition = ssa.operation_outputs[&SsaOpSite { block: 0, op: 0 }][0].value;
        let high = ssa.value_high_variables[definition.0 as usize];
        assert_eq!(
            ssa.high_variables[high.0 as usize].crossing_guards,
            vec![store_site, call_site]
        );
    }

    #[test]
    fn validator_rejects_malformed_dynamic_guard() {
        let pcode = function(vec![vec![op(
            0x1000,
            PcodeOpcode::Call,
            None,
            vec![Varnode::constant(0x4000, 8)],
        )]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];
        let mut ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        ssa.dynamic_guards
            .get_mut(&SsaOpSite { block: 0, op: 0 })
            .unwrap()
            .region = Some(SsaMemoryRegion::Ram);

        assert!(matches!(
            validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa),
            Err(ScalarSsaValidationError::Shape(
                ScalarSsaShapeError::MalformedDynamicGuard { .. }
            ))
        ));
    }

    #[cfg(debug_assertions)]
    #[test]
    fn debug_validator_rejects_stale_dynamic_guard_facts() {
        let pcode = function(vec![vec![op(
            0x1000,
            PcodeOpcode::Call,
            None,
            vec![Varnode::constant(0x4000, 8)],
        )]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];
        let mut ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        ssa.dynamic_guards
            .get_mut(&SsaOpSite { block: 0, op: 0 })
            .unwrap()
            .call_target = Some("stale-target".to_string());

        let result = validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa);
        assert!(
            matches!(result, Err(ScalarSsaValidationError::DynamicGuardsMismatch)),
            "unexpected validation result: {result:?}"
        );
    }

    #[test]
    fn validator_rejects_malformed_high_variable_map() {
        let pcode = function(vec![vec![copy(
            0x1000,
            register(0),
            Varnode::constant(1, 4),
        )]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];
        let mut ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        ssa.value_high_variables.pop();

        assert!(matches!(
            validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa),
            Err(ScalarSsaValidationError::Shape(
                ScalarSsaShapeError::HighVariableMapLength { .. }
            ))
        ));
    }

    #[test]
    fn validator_rejects_reordered_access_pieces() {
        let pcode = function(vec![vec![
            copy(0x1000, register_sized(0, 8), Varnode::constant(1, 8)),
            copy(0x1001, register_sized(0, 4), Varnode::constant(2, 4)),
            copy(0x1002, unique_sized(0, 8), register_sized(0, 8)),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];
        let mut ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        ssa.operation_inputs
            .get_mut(&SsaUseSite {
                block: 0,
                op: 2,
                input: 0,
            })
            .unwrap()
            .reverse();

        assert!(matches!(
            validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa),
            Err(ScalarSsaValidationError::Shape(
                ScalarSsaShapeError::MalformedOperationInputPieces { .. }
            ))
        ));
    }

    #[test]
    fn typed_pure_call_has_no_memory_effect() {
        let pcode = function(vec![vec![op(
            0x1000,
            PcodeOpcode::Call,
            None,
            vec![Varnode::constant(0x4000, 8)],
        )]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];
        let mut context = PreviewTypeContext::default();
        context.call_targets.insert(0x4000, "pure_fn".to_string());
        context.call_effect_summaries.insert(
            "pure_fn".to_string(),
            NirCallEffectSummary {
                reads_memory: Some(false),
                writes_memory: Some(false),
                may_call_unknown: Some(false),
                source: Some(CallEffectSummarySource::FactStore),
                ..NirCallEffectSummary::default()
            },
        );
        let options = MlilPreviewOptions::default();

        let ssa = build_scalar_ssa_with_context(
            &pcode,
            &successors,
            &predecessors,
            &options,
            Some(&context),
        );
        validate_scalar_ssa_with_context(
            &pcode,
            &successors,
            &predecessors,
            &ssa,
            &options,
            Some(&context),
        )
        .unwrap();

        let guard = &ssa.dynamic_guards[&SsaOpSite { block: 0, op: 0 }];
        assert_eq!(guard.effect, SsaMemoryEffect::None);
        assert_eq!(guard.call_target.as_deref(), Some("pure_fn"));
        assert_eq!(
            guard.call_effect_source,
            Some(CallEffectSummarySource::FactStore)
        );
    }

    #[test]
    fn closed_call_summaries_narrow_read_and_write_effects() {
        let pcode = function(vec![vec![
            op(
                0x1000,
                PcodeOpcode::Call,
                None,
                vec![Varnode::constant(0x4000, 8)],
            ),
            op(
                0x1001,
                PcodeOpcode::Call,
                None,
                vec![Varnode::constant(0x4010, 8)],
            ),
            op(
                0x1002,
                PcodeOpcode::Call,
                None,
                vec![Varnode::constant(0x4020, 8)],
            ),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];
        let mut context = PreviewTypeContext::default();
        for (address, target) in [
            (0x4000, "reader"),
            (0x4010, "writer"),
            (0x4020, "open_world"),
        ] {
            context.call_targets.insert(address, target.to_string());
        }
        context.call_effect_summaries.insert(
            "reader".to_string(),
            NirCallEffectSummary {
                reads_memory: Some(true),
                writes_memory: Some(false),
                may_call_unknown: Some(false),
                ..NirCallEffectSummary::default()
            },
        );
        context.call_effect_summaries.insert(
            "writer".to_string(),
            NirCallEffectSummary {
                reads_memory: Some(false),
                writes_memory: Some(true),
                may_call_unknown: Some(false),
                ..NirCallEffectSummary::default()
            },
        );
        context.call_effect_summaries.insert(
            "open_world".to_string(),
            NirCallEffectSummary {
                reads_memory: Some(false),
                writes_memory: Some(false),
                may_call_unknown: None,
                ..NirCallEffectSummary::default()
            },
        );
        let ssa = build_scalar_ssa_with_context(
            &pcode,
            &successors,
            &predecessors,
            &MlilPreviewOptions::default(),
            Some(&context),
        );

        assert_eq!(
            ssa.dynamic_guards[&SsaOpSite { block: 0, op: 0 }].effect,
            SsaMemoryEffect::Read
        );
        assert_eq!(
            ssa.dynamic_guards[&SsaOpSite { block: 0, op: 1 }].effect,
            SsaMemoryEffect::Write
        );
        assert_eq!(
            ssa.dynamic_guards[&SsaOpSite { block: 0, op: 2 }].effect,
            SsaMemoryEffect::ReadWrite
        );
    }

    #[test]
    fn exact_ram_store_is_promoted_across_read_only_call_to_load() {
        let pcode = function(vec![vec![
            op(
                0x1000,
                PcodeOpcode::Store,
                None,
                vec![
                    Varnode::constant(3, 8),
                    Varnode::constant(0x2000, 8),
                    Varnode::constant(7, 4),
                ],
            ),
            op(
                0x1001,
                PcodeOpcode::Call,
                None,
                vec![Varnode::constant(0x4000, 8)],
            ),
            op(
                0x1002,
                PcodeOpcode::Load,
                Some(unique_sized(0, 4)),
                vec![Varnode::constant(3, 8), Varnode::constant(0x2000, 8)],
            ),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];
        let mut context = PreviewTypeContext::default();
        context.call_targets.insert(0x4000, "reader".to_string());
        context.call_effect_summaries.insert(
            "reader".to_string(),
            NirCallEffectSummary {
                reads_memory: Some(true),
                writes_memory: Some(false),
                may_call_unknown: Some(false),
                ..NirCallEffectSummary::default()
            },
        );
        let options = MlilPreviewOptions::default();
        let ssa = build_scalar_ssa_with_context(
            &pcode,
            &successors,
            &predecessors,
            &options,
            Some(&context),
        );

        let stored = ssa.memory_operation_outputs[&SsaOpSite { block: 0, op: 0 }][0].value;
        let loaded = ssa.memory_operation_inputs[&SsaOpSite { block: 0, op: 2 }][0].value;
        assert_eq!(stored, loaded);
        assert!(
            !ssa.memory_operation_outputs
                .contains_key(&SsaOpSite { block: 0, op: 1 })
        );
        assert_eq!(
            ssa.memory_values[stored.0 as usize].storage,
            SsaMemoryStorageKey {
                region: SsaMemoryRegion::Ram,
                space_id: 3,
                offset: 0x2000,
                size: 4,
            }
        );
    }

    #[test]
    fn unknown_store_kills_existing_promoted_location_without_inventing_one() {
        let pcode = function(vec![vec![
            op(
                0x1000,
                PcodeOpcode::Store,
                None,
                vec![
                    Varnode::constant(3, 8),
                    Varnode::constant(0x2000, 8),
                    Varnode::constant(1, 4),
                ],
            ),
            op(
                0x1001,
                PcodeOpcode::Store,
                None,
                vec![
                    Varnode::constant(3, 8),
                    register_sized(0, 8),
                    Varnode::constant(2, 4),
                ],
            ),
            op(
                0x1002,
                PcodeOpcode::Load,
                Some(unique(0)),
                vec![Varnode::constant(3, 8), Varnode::constant(0x2000, 8)],
            ),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];
        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        let unknown_store = SsaOpSite { block: 0, op: 1 };
        assert_eq!(
            ssa.dynamic_guards[&unknown_store].precision,
            SsaGuardRangePrecision::Unknown
        );
        assert_eq!(ssa.memory_inputs.len(), 1);
        assert_eq!(ssa.memory_operation_outputs[&unknown_store].len(), 1);
        assert_eq!(
            ssa.memory_operation_inputs[&SsaOpSite { block: 0, op: 2 }][0].value,
            ssa.memory_operation_outputs[&unknown_store][0].value
        );
    }

    #[test]
    fn signed_stack_location_is_promoted_and_unknown_call_does_not_kill_non_escaping_local() {
        // `address` (this local's address) is only ever used to directly
        // dereference it (Store's address operand, Load's address operand)
        // -- never passed to the call, stored elsewhere, or returned. A
        // non-escaping local's address was never taken by anything the
        // callee could have received, so an unrelated unknown call must not
        // conservatively kill it (`compute_escaping_stack_storages`).
        let stack_pointer = register_sized(0x20, 8);
        let address = unique_sized(0, 8);
        let pcode = function(vec![vec![
            op(
                0x1000,
                PcodeOpcode::IntAdd,
                Some(address.clone()),
                vec![stack_pointer, Varnode::constant(-8, 8)],
            ),
            op(
                0x1001,
                PcodeOpcode::Store,
                None,
                vec![
                    Varnode::constant(3, 8),
                    address.clone(),
                    Varnode::constant(7, 4),
                ],
            ),
            op(
                0x1002,
                PcodeOpcode::CallInd,
                None,
                vec![register_sized(0x30, 8)],
            ),
            op(
                0x1003,
                PcodeOpcode::Load,
                Some(unique_sized(0x10, 4)),
                vec![Varnode::constant(3, 8), address],
            ),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];
        let options = MlilPreviewOptions {
            cspec_stack_pointer_offset: Some(0x20),
            ..MlilPreviewOptions::default()
        };
        let ssa = build_scalar_ssa_with_context(&pcode, &successors, &predecessors, &options, None);
        validate_scalar_ssa_with_context(&pcode, &successors, &predecessors, &ssa, &options, None)
            .unwrap();

        let store = ssa.memory_operation_outputs[&SsaOpSite { block: 0, op: 1 }][0].value;
        let load = ssa.memory_operation_inputs[&SsaOpSite { block: 0, op: 3 }][0].value;
        assert!(
            !ssa.memory_operation_outputs
                .contains_key(&SsaOpSite { block: 0, op: 2 }),
            "unknown call must not fabricate a write to a non-escaping local"
        );
        assert_eq!(store, load);
        assert_eq!(
            ssa.memory_values[load.0 as usize].storage,
            SsaMemoryStorageKey {
                region: SsaMemoryRegion::Stack,
                space_id: 3,
                offset: -8,
                size: 4,
            }
        );
    }

    #[test]
    fn signed_stack_location_is_promoted_and_unknown_call_kills_escaping_local() {
        // Same shape as the non-escaping case above, except `address` is
        // also stored into an unrelated location (`Store [0x2000] <- address`)
        // before the call -- the classic "spilled to a global/out-param" or
        // x86-32 "pushed as a stack argument" escape shape. This local's
        // address genuinely could have reached the callee, so the unknown
        // call must still conservatively kill it.
        let stack_pointer = register_sized(0x20, 8);
        let address = unique_sized(0, 8);
        let pcode = function(vec![vec![
            op(
                0x1000,
                PcodeOpcode::IntAdd,
                Some(address.clone()),
                vec![stack_pointer, Varnode::constant(-8, 8)],
            ),
            op(
                0x1001,
                PcodeOpcode::Store,
                None,
                vec![
                    Varnode::constant(3, 8),
                    address.clone(),
                    Varnode::constant(7, 4),
                ],
            ),
            op(
                0x1002,
                PcodeOpcode::Store,
                None,
                vec![
                    Varnode::constant(3, 8),
                    Varnode::constant(0x2000, 8),
                    address.clone(),
                ],
            ),
            op(
                0x1003,
                PcodeOpcode::CallInd,
                None,
                vec![register_sized(0x30, 8)],
            ),
            op(
                0x1004,
                PcodeOpcode::Load,
                Some(unique_sized(0x10, 4)),
                vec![Varnode::constant(3, 8), address],
            ),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];
        let options = MlilPreviewOptions {
            cspec_stack_pointer_offset: Some(0x20),
            ..MlilPreviewOptions::default()
        };
        let ssa = build_scalar_ssa_with_context(&pcode, &successors, &predecessors, &options, None);
        validate_scalar_ssa_with_context(&pcode, &successors, &predecessors, &ssa, &options, None)
            .unwrap();

        let store = ssa.memory_operation_outputs[&SsaOpSite { block: 0, op: 1 }][0].value;
        let call = ssa.memory_operation_outputs[&SsaOpSite { block: 0, op: 3 }][0].value;
        let load = ssa.memory_operation_inputs[&SsaOpSite { block: 0, op: 4 }][0].value;
        assert_ne!(store, call);
        assert_eq!(call, load);
        assert_eq!(
            ssa.memory_values[load.0 as usize].storage,
            SsaMemoryStorageKey {
                region: SsaMemoryRegion::Stack,
                space_id: 3,
                offset: -8,
                size: 4,
            }
        );
    }

    #[test]
    fn bounded_store_kills_only_an_existing_overlapping_ram_partition() {
        let pointer = register_sized(0, 8);
        let pcode = function(vec![
            vec![op(
                0x1000,
                PcodeOpcode::Store,
                None,
                vec![
                    Varnode::constant(3, 8),
                    Varnode::constant(0x2000, 8),
                    Varnode::constant(1, 4),
                ],
            )],
            vec![copy(0x1010, pointer.clone(), Varnode::constant(0x2000, 8))],
            vec![copy(0x1020, pointer.clone(), Varnode::constant(0x2010, 8))],
            vec![
                op(
                    0x1030,
                    PcodeOpcode::Store,
                    None,
                    vec![Varnode::constant(3, 8), pointer, Varnode::constant(2, 4)],
                ),
                op(
                    0x1031,
                    PcodeOpcode::Load,
                    Some(unique(0)),
                    vec![Varnode::constant(3, 8), Varnode::constant(0x2000, 8)],
                ),
            ],
        ]);
        let successors = vec![vec![1, 2], vec![3], vec![3], vec![]];
        let predecessors = vec![vec![], vec![0], vec![0], vec![1, 2]];
        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        let bounded_site = SsaOpSite { block: 3, op: 0 };
        assert_eq!(
            ssa.dynamic_guards[&bounded_site].precision,
            SsaGuardRangePrecision::Bounded
        );
        assert_eq!(ssa.memory_operation_outputs[&bounded_site].len(), 1);
        assert_eq!(
            ssa.memory_operation_inputs[&SsaOpSite { block: 3, op: 1 }][0].value,
            ssa.memory_operation_outputs[&bounded_site][0].value
        );
        assert_eq!(ssa.memory_inputs.len(), 1);
    }

    #[test]
    fn promoted_memory_receives_phi_at_cfg_join() {
        let pcode = function(vec![
            vec![],
            vec![op(
                0x1010,
                PcodeOpcode::Store,
                None,
                vec![
                    Varnode::constant(3, 8),
                    Varnode::constant(0x2000, 8),
                    Varnode::constant(1, 4),
                ],
            )],
            vec![],
            vec![op(
                0x1030,
                PcodeOpcode::Load,
                Some(unique(0)),
                vec![Varnode::constant(3, 8), Varnode::constant(0x2000, 8)],
            )],
        ]);
        let successors = vec![vec![1, 2], vec![3], vec![3], vec![]];
        let predecessors = vec![vec![], vec![0], vec![0], vec![1, 2]];
        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        let phi = &ssa.memory_phis[&3][0];
        assert_eq!(phi.operands.len(), 2);
        assert_eq!(
            ssa.memory_operation_inputs[&SsaOpSite { block: 3, op: 0 }][0].value,
            phi.output
        );
    }

    #[test]
    fn copy_coalescing_requires_nonintersecting_value_covers() {
        let source = register(0);
        let destination = register(4);
        let noninterfering = function(vec![vec![
            copy(0x1000, source.clone(), Varnode::constant(1, 4)),
            copy(0x1001, destination.clone(), source.clone()),
            copy(0x1002, unique(0), destination.clone()),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];
        let merged = build_scalar_ssa(&noninterfering, &successors, &predecessors);
        let source_value = merged.operation_outputs[&SsaOpSite { block: 0, op: 0 }][0].value;
        let destination_value = merged.operation_outputs[&SsaOpSite { block: 0, op: 1 }][0].value;
        assert_eq!(
            merged.value_high_variables[source_value.0 as usize],
            merged.value_high_variables[destination_value.0 as usize]
        );

        let interfering = function(vec![vec![
            copy(0x1000, source.clone(), Varnode::constant(1, 4)),
            copy(0x1001, destination.clone(), source.clone()),
            copy(0x1002, unique(0), source),
            copy(0x1003, unique(4), destination),
        ]]);
        let separated = build_scalar_ssa(&interfering, &successors, &predecessors);
        let source_value = separated.operation_outputs[&SsaOpSite { block: 0, op: 0 }][0].value;
        let destination_value =
            separated.operation_outputs[&SsaOpSite { block: 0, op: 1 }][0].value;
        assert_ne!(
            separated.value_high_variables[source_value.0 as usize],
            separated.value_high_variables[destination_value.0 as usize]
        );
    }

    #[test]
    fn phi_congruence_coalesces_noninterfering_operands() {
        // Same loop-header shape as `loop_header_phi_receives_entry_and_latch_values`:
        // the phi's output and both its incoming values only ever meet at the
        // phi itself, so nothing here can interfere -- confirms the common
        // case still coalesces for free after switching from unconditional
        // union to interference-checked union.
        let pcode = function(vec![
            vec![copy(0x1000, register(0), Varnode::constant(0, 4))],
            vec![copy(0x1010, unique(0), register(0))],
            vec![copy(0x1020, register(0), Varnode::constant(1, 4))],
            vec![],
        ]);
        let successors = vec![vec![1], vec![2, 3], vec![1], vec![]];
        let predecessors = vec![vec![], vec![0, 2], vec![1], vec![1]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        let phi = &ssa.phis[&1][0];
        let output_group = ssa.value_high_variables[phi.output.0 as usize];
        for operand in &phi.operands {
            assert_eq!(
                ssa.value_high_variables[operand.value.0 as usize], output_group,
                "non-interfering phi operand from predecessor {} should coalesce with the phi output",
                operand.predecessor
            );
        }
    }

    #[test]
    fn coalesce_phi_congruence_class_declines_interfering_operand() {
        // Direct unit test of the coalescing helper: constructing a genuine
        // interfering phi (output vs. a same-phi operand) through hand-built
        // p-code is impractical -- within one block, straight-line SSA
        // renaming makes a later-defined operand value always start after
        // any earlier use of the phi output on the same storage ends, so
        // the two can never overlap that way. Exercising the helper
        // directly against hand-built covers isolates exactly the
        // interference-vs-coalesce decision this session's fix changes,
        // without fighting cover-derivation arithmetic that has nothing to
        // do with it.
        //
        // values: 0 = phi output, 1 = non-interfering operand, 2 = interfering operand
        let mut parents: Vec<usize> = (0..3).collect();
        let covers = vec![
            // output: live across block 5, positions [0, 10)
            vec![SsaCoverBlock {
                block: 5,
                start: 0,
                end_exclusive: 10,
            }],
            // non-interfering operand: block 5, [10, 20) -- disjoint from output
            vec![SsaCoverBlock {
                block: 5,
                start: 10,
                end_exclusive: 20,
            }],
            // interfering operand: block 5, [5, 15) -- overlaps output's [0, 10)
            vec![SsaCoverBlock {
                block: 5,
                start: 5,
                end_exclusive: 15,
            }],
        ];

        let mut group_covers = covers.clone();
        coalesce_phi_congruence_class(
            &mut parents,
            &mut group_covers,
            SsaValueId(0),
            &[SsaValueId(1), SsaValueId(2)],
        );

        assert_eq!(
            find_root(&mut parents, 0),
            find_root(&mut parents, 1),
            "non-interfering operand must coalesce with the phi output"
        );
        assert_ne!(
            find_root(&mut parents, 0),
            find_root(&mut parents, 2),
            "interfering operand must NOT be forced into the phi output's group"
        );
    }

    fn resolve_extension_delta(opcode: PcodeOpcode) -> Option<i64> {
        let extended = unique_sized(0x100, 4);
        let arithmetic_output = unique_sized(0x104, 4);
        let pcode = function(vec![vec![
            op(
                0x1000,
                opcode,
                Some(extended.clone()),
                vec![Varnode::constant(0xff, 1)],
            ),
            op(
                0x1001,
                PcodeOpcode::IntAdd,
                Some(arithmetic_output),
                vec![register(0x54), extended],
            ),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];
        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        resolve_constant_input(
            &pcode,
            &ssa,
            SsaOpSite { block: 0, op: 1 },
            1,
            &mut BTreeSet::new(),
            64,
        )
    }

    #[test]
    fn zero_extension_preserves_narrow_unsigned_constant_bits() {
        assert_eq!(
            resolve_extension_delta(PcodeOpcode::IntZExt),
            Some(255),
            "ZExt u8(0xff) to u32 must be +255, not -1"
        );
    }

    #[test]
    fn sign_extension_preserves_narrow_signed_constant_bits() {
        assert_eq!(
            resolve_extension_delta(PcodeOpcode::IntSExt),
            Some(-1),
            "SExt u8(0xff) to u32 must be -1"
        );
    }

    #[test]
    fn width_changing_cast_does_not_guess_pointer_delta() {
        let cast_output = unique_sized(0x108, 4);
        let arithmetic_output = unique_sized(0x10c, 4);
        let pcode = function(vec![vec![
            op(
                0x1000,
                PcodeOpcode::Cast,
                Some(cast_output.clone()),
                vec![Varnode::constant(0xff, 1)],
            ),
            op(
                0x1001,
                PcodeOpcode::IntAdd,
                Some(arithmetic_output),
                vec![register(0x54), cast_output],
            ),
        ]]);
        let successors = vec![vec![]];
        let predecessors = vec![vec![]];
        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        assert_eq!(
            resolve_constant_input(
                &pcode,
                &ssa,
                SsaOpSite { block: 0, op: 1 },
                1,
                &mut BTreeSet::new(),
                64,
            ),
            None,
            "a width-changing CAST does not encode its extension semantics"
        );
    }

    #[test]
    fn loop_back_edge_extends_value_cover_past_use_op_to_block_end() {
        let pcode = function(vec![
            vec![copy(0x1000, register(0), Varnode::constant(7, 4))],
            vec![
                copy(0x1010, unique(0), register(0)),
                copy(0x1014, unique(1), Varnode::constant(9, 4)),
            ],
        ]);
        let successors = vec![vec![1], vec![1]];
        let predecessors = vec![vec![], vec![0, 1]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();
        let dominance = Dominance::analyze(&successors, &predecessors);

        let def_value = ssa.operation_outputs[&SsaOpSite { block: 0, op: 0 }][0].value;
        let uses = collect_value_uses(&ssa);
        let cover = build_value_cover(
            &pcode,
            &ssa,
            def_value,
            uses.get(&def_value).map(Vec::as_slice).unwrap_or(&[]),
            &predecessors,
            &dominance,
        );
        let block1_span = cover
            .iter()
            .find(|entry| entry.block == 1)
            .expect("loop body block 1 must be covered");
        // Block 1 has 2 ops -> block_end = 2*2 + 3 = 7, whereas op 0 use_end = 2.
        assert_eq!(block1_span.end_exclusive, 7, "{cover:?}");

        let mem_uses: Vec<MemoryValueUsePoint> = vec![MemoryValueUsePoint {
            block: 1,
            op: Some(0),
        }];
        let mem_cover = collect_value_cover(
            SsaValueDefinition::Operation(SsaOpSite { block: 0, op: 0 }),
            mem_uses.iter().map(|use_pt| {
                let end = use_pt
                    .op
                    .map_or(7, |op_idx| op_idx.saturating_mul(2).saturating_add(2));
                (use_pt.block, end)
            }),
            |blk| if blk == 1 { 7 } else { 5 },
            &predecessors,
            &dominance,
        );
        assert_eq!(
            mem_cover
                .iter()
                .find(|entry| entry.block == 1)
                .map(|e| e.end_exclusive),
            Some(7),
            "{mem_cover:?}"
        );
    }

    #[test]
    fn scalar_ssa_report_rejects_all_malformed_mutants_and_accepts_valid_edge_cases() {
        let opts = MlilPreviewOptions::default();

        // 1. Valid overlapping storage + natural loop + irreducible two-entry CFG.
        let irred_pcode = function(vec![
            vec![copy(0x1000, register_sized(0, 8), Varnode::constant(10, 8))],
            vec![copy(0x1010, register_sized(0, 4), Varnode::constant(20, 4))],
            vec![
                copy(0x1020, unique(0), register_sized(0, 4)),
                copy(0x1024, unique_sized(8, 8), register_sized(0, 8)),
            ],
        ]);
        // Entry 0 reaches both 1 and 2; cycle between 1 <-> 2 forms an irreducible SCC.
        let irred_succs = vec![vec![1, 2], vec![2], vec![1]];
        let irred_preds = vec![vec![], vec![0, 2], vec![0, 1]];
        let irred_ssa = build_scalar_ssa(&irred_pcode, &irred_succs, &irred_preds);
        assert!(
            validate_scalar_ssa_report(
                &irred_pcode,
                &irred_succs,
                &irred_preds,
                &irred_ssa,
                &opts,
                None,
                "ssa_valid_irred",
                1,
            )
            .is_ok()
        );

        // 2. Mutant: CFG predecessor/successor asymmetry.
        let bad_preds = vec![vec![], vec![0], vec![0, 1]];
        let err = validate_scalar_ssa_report(
            &irred_pcode,
            &irred_succs,
            &bad_preds,
            &irred_ssa,
            &opts,
            None,
            "ssa_cfg_asym",
            2,
        )
        .unwrap_err();
        assert_eq!(err.violations[0].invariant, IrInvariant::CfgEdgeSymmetry);
        assert!(!err.proves_semantic_equivalence());

        // 3. Mutant: Out-of-bounds successor edge.
        let oob_succs = vec![vec![1, 9], vec![2], vec![1]];
        let err = validate_scalar_ssa_report(
            &irred_pcode,
            &oob_succs,
            &irred_preds,
            &irred_ssa,
            &opts,
            None,
            "ssa_cfg_oob",
            3,
        )
        .unwrap_err();
        assert_eq!(err.violations[0].invariant, IrInvariant::CfgEdgeSymmetry);

        // 4. Mutant: Memory phi predecessor mismatch.
        let mut mem_phi_mutant = irred_ssa.clone();
        mem_phi_mutant.memory_phis.insert(
            1,
            vec![fission_midend_core::ir::SsaMemoryPhiNode {
                storage: SsaMemoryStorageKey {
                    region: SsaMemoryRegion::Stack,
                    space_id: 2,
                    offset: -8,
                    size: 4,
                },
                output: SsaMemoryValueId(0),
                operands: Vec::new(),
            }],
        );
        let err = validate_scalar_ssa_report(
            &irred_pcode,
            &irred_succs,
            &irred_preds,
            &mem_phi_mutant,
            &opts,
            None,
            "ssa_mem_phi",
            4,
        )
        .unwrap_err();
        assert!(matches!(
            err.violations[0].invariant,
            IrInvariant::EffectRepresentation | IrInvariant::PhiEdgeCoverage
        ));

        // 5. Mutant: Invalid dynamic guard op site.
        let mut guard_mutant = irred_ssa.clone();
        let bad_site = SsaOpSite { block: 0, op: 99 };
        guard_mutant.dynamic_guards.insert(
            bad_site,
            fission_midend_core::ir::SsaDynamicGuard {
                site: bad_site,
                kind: SsaDynamicGuardKind::Load,
                effect: SsaMemoryEffect::Read,
                region: None,
                space_id: None,
                minimum_offset: 0,
                maximum_offset_exclusive: None,
                step: 1,
                precision: SsaGuardRangePrecision::Unknown,
                call_target: None,
                call_effect_source: None,
            },
        );
        let err = validate_scalar_ssa_report(
            &irred_pcode,
            &irred_succs,
            &irred_preds,
            &guard_mutant,
            &opts,
            None,
            "ssa_guard_site",
            5,
        )
        .unwrap_err();
        assert_eq!(
            err.violations[0].invariant,
            IrInvariant::EffectRepresentation
        );

        // 6. Mutant: Invalid out-of-SSA copy edge (not present in CFG).
        let mut copy_mutant = irred_ssa.clone();
        let some_val = copy_mutant.values[0].id;
        let some_storage = copy_mutant.values[0].storage;
        copy_mutant.out_of_ssa_copies.push(SsaOutOfSsaCopy {
            successor: 0,
            predecessor: 2,
            storage: some_storage,
            source: some_val,
            destination: some_val,
        });
        let err = validate_scalar_ssa_report(
            &irred_pcode,
            &irred_succs,
            &irred_preds,
            &copy_mutant,
            &opts,
            None,
            "ssa_copy_edge",
            6,
        )
        .unwrap_err();
        assert_eq!(
            err.violations[0].invariant,
            IrInvariant::ParallelCopySchedule
        );

        // 7. Mutant: Storage access piece size mismatch / missing address-space guard.
        let mut storage_mutant = irred_ssa;
        storage_mutant.address_spaces.clear();
        let err = validate_scalar_ssa_report(
            &irred_pcode,
            &irred_succs,
            &irred_preds,
            &storage_mutant,
            &opts,
            None,
            "ssa_storage_guard",
            7,
        )
        .unwrap_err();
        assert_eq!(
            err.violations[0].invariant,
            IrInvariant::StorageAccessPieces
        );
    }

    #[test]
    fn entry_block_single_back_edge_places_caller_phi_and_wraps_input_cover() {
        // b0: t0 = r0; r0 = r0 + 1; if r4 goto b0; b1: ret
        let pcode = function(vec![
            vec![
                copy(0x1000, unique(0), register(0)),
                op(
                    0x1004,
                    PcodeOpcode::IntAdd,
                    Some(register(0)),
                    vec![register(0), Varnode::constant(1, 4)],
                ),
                op(
                    0x1008,
                    PcodeOpcode::CBranch,
                    None,
                    vec![Varnode::constant(0x1000, 8), register_sized(4, 1)],
                ),
            ],
            vec![op(0x1010, PcodeOpcode::Return, None, vec![])],
        ]);
        let successors = vec![vec![0, 1], vec![]];
        let predecessors = vec![vec![0], vec![0]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        let phis = ssa.phis.get(&0).expect("block 0 should receive phi");
        assert!(
            !phis
                .iter()
                .any(|phi| is_register_space_id(phi.storage.space_id) && phi.storage.offset == 4),
            "read-only condition register must not get a phi: {phis:?}"
        );
        let r0_phi = phis
            .iter()
            .find(|phi| is_register_space_id(phi.storage.space_id) && phi.storage.offset == 0)
            .expect("written r0 must get a block-0 phi");
        assert_eq!(
            r0_phi
                .operands
                .iter()
                .map(|operand| operand.predecessor)
                .collect::<Vec<_>>(),
            vec![0, SSA_ENTRY_PREDECESSOR]
        );
        let r0_input = ssa
            .inputs
            .iter()
            .find(|(storage, _)| storage.offset == 0)
            .map(|(_, id)| *id)
            .unwrap();
        let r0_add = ssa.operation_outputs[&SsaOpSite { block: 0, op: 1 }][0].value;
        assert_eq!(
            r0_phi
                .operands
                .iter()
                .map(|operand| (operand.predecessor, operand.value))
                .collect::<Vec<_>>(),
            vec![(0, r0_add), (SSA_ENTRY_PREDECESSOR, r0_input)]
        );
        assert_eq!(
            ssa.operation_inputs[&SsaUseSite {
                block: 0,
                op: 0,
                input: 0
            }][0]
                .value,
            r0_phi.output
        );
        assert_eq!(
            ssa.operation_inputs[&SsaUseSite {
                block: 0,
                op: 1,
                input: 0
            }][0]
                .value,
            r0_phi.output
        );
    }

    #[test]
    fn entry_block_two_back_edges_include_caller_edge_and_reject_corrupted_caller_operand() {
        let pcode = function(vec![
            vec![
                copy(0x1000, unique(0), register(0)),
                copy(0x1004, register(0), Varnode::constant(5, 4)),
                op(
                    0x1008,
                    PcodeOpcode::CBranch,
                    None,
                    vec![Varnode::constant(0x1000, 8), register_sized(4, 1)],
                ),
            ],
            vec![op(
                0x1010,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(0x1000, 8), register_sized(8, 1)],
            )],
            vec![op(0x1020, PcodeOpcode::Return, None, vec![])],
        ]);
        let successors = vec![vec![0, 1], vec![0, 2], vec![]];
        let predecessors = vec![vec![0, 1], vec![0], vec![1]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();

        let phi = ssa.phis[&0]
            .iter()
            .find(|phi| phi.storage.offset == 0)
            .expect("phi in block 0");
        assert_eq!(
            phi.operands
                .iter()
                .map(|operand| operand.predecessor)
                .collect::<Vec<_>>(),
            vec![0, 1, SSA_ENTRY_PREDECESSOR]
        );

        let mut mutant = ssa.clone();
        let non_input = mutant.operation_outputs[&SsaOpSite { block: 0, op: 1 }][0].value;
        let caller_operand = mutant
            .phis
            .get_mut(&0)
            .unwrap()
            .iter_mut()
            .find(|phi| phi.storage.offset == 0)
            .unwrap()
            .operands
            .iter_mut()
            .find(|operand| operand.predecessor == SSA_ENTRY_PREDECESSOR)
            .unwrap();
        caller_operand.value = non_input;
        assert!(matches!(
            validate_scalar_ssa(&pcode, &successors, &predecessors, &mutant),
            Err(ScalarSsaValidationError::NonDominatingPhiOperand {
                block: 0,
                predecessor: SSA_ENTRY_PREDECESSOR,
                ..
            })
        ));
    }

    #[test]
    fn entry_loop_read_only_input_cover_reaches_back_edge_block() {
        // b0 reads r0 at op 0 (never writes r0); b0 -> b1 -> b0; b1 -> b2 (ret).
        // r0's live cover must span all of b0 and b1 because it returns to b0 along b1 -> b0.
        let pcode = function(vec![
            vec![copy(0x1000, unique(0), register(0))],
            vec![op(
                0x1010,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(0x1000, 8), register_sized(4, 1)],
            )],
            vec![op(0x1020, PcodeOpcode::Return, None, vec![])],
        ]);
        let successors = vec![vec![1], vec![0, 2], vec![]];
        let predecessors = vec![vec![1], vec![0], vec![1]];

        let ssa = build_scalar_ssa(&pcode, &successors, &predecessors);
        validate_scalar_ssa(&pcode, &successors, &predecessors, &ssa).unwrap();
        assert!(
            !ssa.phis
                .get(&0)
                .into_iter()
                .flatten()
                .any(|phi| { is_register_space_id(phi.storage.space_id) }),
            "read-only inputs in entry loop must not get a phi: {:?}",
            ssa.phis.get(&0)
        );

        let covers = scalar_ssa_value_covers(&pcode, &ssa, &successors, &predecessors);
        let r0_input = ssa
            .inputs
            .iter()
            .find(|(storage, _)| storage.offset == 0)
            .map(|(_, id)| *id)
            .unwrap();
        assert_eq!(
            covers[r0_input.0 as usize],
            vec![
                SsaCoverBlock {
                    block: 0,
                    start: 0,
                    end_exclusive: 5,
                },
                SsaCoverBlock {
                    block: 1,
                    start: 0,
                    end_exclusive: 5,
                },
            ]
        );
    }

    #[test]
    fn entry_loop_memory_ssa_includes_caller_predecessor() {
        // Stack slot RSP + (-8) (resolved from Copy RSP) written in block 0 loop gets a block-0
        // memory phi with SSA_ENTRY_PREDECESSOR.
        let stack_addr = unique_sized(0x200, 8);
        let rsp = register_sized(0x20, 8);
        let pcode = function(vec![
            vec![
                op(
                    0x1000,
                    PcodeOpcode::IntAdd,
                    Some(stack_addr.clone()),
                    vec![rsp.clone(), Varnode::constant(-8, 8)],
                ),
                op(
                    0x1004,
                    PcodeOpcode::Store,
                    None,
                    vec![Varnode::constant(3, 8), stack_addr, Varnode::constant(1, 4)],
                ),
                op(
                    0x1008,
                    PcodeOpcode::CBranch,
                    None,
                    vec![Varnode::constant(0x1000, 8), register_sized(4, 1)],
                ),
            ],
            vec![op(0x1010, PcodeOpcode::Return, None, vec![])],
        ]);
        let successors = vec![vec![0, 1], vec![]];
        let predecessors = vec![vec![0], vec![0]];
        let options = MlilPreviewOptions {
            is_64bit: true,
            pointer_size: 8,
            calling_convention: CallingConvention::SystemVAmd64,
            cspec_stack_pointer_offset: Some(0x20),
            ..MlilPreviewOptions::default()
        };

        let ssa = build_scalar_ssa_with_context(&pcode, &successors, &predecessors, &options, None);
        validate_scalar_ssa_with_context(&pcode, &successors, &predecessors, &ssa, &options, None)
            .unwrap();
        let mem_phis = ssa
            .memory_phis
            .get(&0)
            .expect("entry loop stack store should place memory phi in block 0");
        assert!(!mem_phis.is_empty());
        assert_eq!(
            mem_phis[0]
                .operands
                .iter()
                .map(|operand| operand.predecessor)
                .collect::<Vec<_>>(),
            vec![0, SSA_ENTRY_PREDECESSOR]
        );
    }

    #[test]
    fn cover_scratch_matches_reference_per_use_bfs_on_cyclic_cfg() {
        fn ref_collect_cover(
            definition: SsaValueDefinition,
            use_spans: &[(u32, u32)],
            block_end: impl Fn(u32) -> u32,
            predecessors: &[Vec<usize>],
            dominance: &Dominance,
        ) -> Vec<SsaCoverBlock> {
            let (definition_block, definition_start) = match definition {
                SsaValueDefinition::Input => {
                    if dominance.has_virtual_entry() {
                        (SSA_ENTRY_PREDECESSOR, 0)
                    } else {
                        (0, 0)
                    }
                }
                SsaValueDefinition::Phi { block } => (block, 0),
                SsaValueDefinition::Operation(site) => {
                    (site.block, site.op.saturating_mul(2).saturating_add(2))
                }
            };
            if use_spans.is_empty() {
                if definition_block == SSA_ENTRY_PREDECESSOR {
                    return Vec::new();
                }
                return vec![SsaCoverBlock {
                    block: definition_block,
                    start: definition_start,
                    end_exclusive: definition_start.saturating_add(1),
                }];
            }
            let is_input = matches!(definition, SsaValueDefinition::Input);
            let mut cover = Vec::new();
            for &(use_block, use_end) in use_spans {
                if use_block == SSA_ENTRY_PREDECESSOR {
                    continue;
                }
                let mut queue = VecDeque::from([(use_block, use_end)]);
                let mut visited_max_end: BTreeMap<u32, u32> = BTreeMap::new();
                while let Some((block, end)) = queue.pop_front() {
                    let first_visit = match visited_max_end.get(&block) {
                        None => true,
                        Some(&prev_max) if end > prev_max => false,
                        Some(_) => continue,
                    };
                    visited_max_end.insert(block, end);
                    if block == definition_block {
                        if definition_start < end {
                            cover.push(SsaCoverBlock {
                                block,
                                start: definition_start,
                                end_exclusive: end,
                            });
                        }
                        continue;
                    }
                    let definition_can_reach = dominance.reachable.contains(&(block as usize))
                        && (is_input
                            || dominance.dominates(definition_block as usize, block as usize));
                    if !definition_can_reach {
                        continue;
                    }
                    cover.push(SsaCoverBlock {
                        block,
                        start: 0,
                        end_exclusive: end,
                    });
                    if first_visit {
                        for &predecessor in predecessors.get(block as usize).into_iter().flatten() {
                            queue.push_back((predecessor as u32, block_end(predecessor as u32)));
                        }
                    }
                }
            }
            merge_covers(cover)
        }

        // Cyclic CFG: 0 -> 1 -> 2 -> 3, loop back 2 -> 1, block 4 unreachable -> 2.
        let successors = vec![vec![1], vec![2, 3], vec![1, 3], vec![], vec![2]];
        let predecessors = vec![vec![], vec![0, 2], vec![1, 4], vec![1, 2], vec![]];
        let dominance = Dominance::analyze(&successors, &predecessors);
        let block_end = |b: u32| 10 + b * 2;
        let defs = [
            SsaValueDefinition::Input,
            SsaValueDefinition::Phi { block: 1 },
            SsaValueDefinition::Operation(SsaOpSite { block: 0, op: 1 }),
            SsaValueDefinition::Operation(SsaOpSite { block: 1, op: 2 }),
        ];
        let span_sets: Vec<Vec<(u32, u32)>> = vec![
            vec![],
            vec![(1, 7), (1, 11)],
            vec![(1, 7), (2, 8), (3, 5)],
            vec![(0, 6), (2, 6), (2, 12)],
            vec![(SSA_ENTRY_PREDECESSOR, 4), (4, 8), (3, 6)],
        ];
        let mut scratch = CoverScratch::new(predecessors.len());
        for def in defs {
            for spans in &span_sets {
                let got = collect_value_cover_with_scratch(
                    def,
                    spans.iter().copied(),
                    block_end,
                    &predecessors,
                    &dominance,
                    &mut scratch,
                );
                let expected = ref_collect_cover(def, spans, block_end, &predecessors, &dominance);
                assert_eq!(got, expected, "def={def:?} spans={spans:?}");
            }
        }
    }
}
