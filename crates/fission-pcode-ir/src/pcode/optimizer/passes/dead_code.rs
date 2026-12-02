//! Dead code elimination for Pcode operations
//!
//! Removes operations whose outputs are never used, except for operations
//! with side effects (stores, calls, returns, branches).

use super::ReturnRegisterLiveness;
use crate::pcode::{
    CheckedIntrinsicOutcome, IntrinsicRegistry, IntrinsicScope, PcodeFunction, PcodeOpcode, Varnode,
};
use std::collections::HashMap;

/// Dead code eliminator
pub struct DeadCodeEliminator {
    // Can add configuration or statistics here later
}

fn is_varnode_used(used_ranges_by_space: &HashMap<u64, Vec<(u64, u64)>>, out: &Varnode) -> bool {
    if out.is_constant {
        return false;
    }
    let Some(ranges) = used_ranges_by_space.get(&out.space_id) else {
        return false;
    };
    let out_start = out.offset;
    let out_end = out.offset.saturating_add(u64::from(out.size.max(1)));
    let idx = ranges.partition_point(|&(start, _)| start < out_end);
    idx > 0 && ranges[idx - 1].1 > out_start
}

impl DeadCodeEliminator {
    pub fn new() -> Self {
        Self {}
    }

    /// Eliminate dead code (operations with unused outputs).
    ///
    /// Without an explicit [`IntrinsicRegistry`] + [`IntrinsicScope`], every
    /// `CallOther` stays a conservative barrier.
    pub fn eliminate(&self, func: &mut PcodeFunction, modified: &mut bool) {
        self.eliminate_with_intrinsics(func, modified, None);
    }

    /// Eliminate dead operations with unused outputs, consulting a version-scoped
    /// [`IntrinsicRegistry`] for `PcodeOpcode::CallOther`.
    ///
    /// A `CallOther` is eligible for elimination only when the registry checks out its
    /// scope, version, signature, and backend verification status AND proves it pure,
    /// total, non-trapping, and unused at its output.
    pub fn eliminate_with_intrinsics(
        &self,
        func: &mut PcodeFunction,
        modified: &mut bool,
        intrinsics: Option<(&IntrinsicRegistry, &IntrinsicScope)>,
    ) {
        self.eliminate_with_context(
            func,
            modified,
            intrinsics,
            &ReturnRegisterLiveness::ExplicitOnly,
        );
    }

    pub(in crate::pcode::optimizer) fn eliminate_with_context(
        &self,
        func: &mut PcodeFunction,
        modified: &mut bool,
        intrinsics: Option<(&IntrinsicRegistry, &IntrinsicScope)>,
        return_registers: &ReturnRegisterLiveness,
    ) {
        // Record half-open `[start, end)` byte intervals per address space so
        // reading a sub-register or super-register preserves the overlapping def.
        let mut used_ranges_by_space: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();

        for block in &func.blocks {
            for op in &block.ops {
                for input in &op.inputs {
                    if !input.is_constant {
                        let end = input.offset.saturating_add(u64::from(input.size.max(1)));
                        used_ranges_by_space
                            .entry(input.space_id)
                            .or_default()
                            .push((input.offset, end));
                    }
                }
            }
        }

        for ranges in used_ranges_by_space.values_mut() {
            ranges.sort_unstable_by_key(|&(start, end)| (start, end));
            let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
            for (start, end) in ranges.drain(..) {
                if let Some((_, prev_end)) = merged.last_mut()
                    && start <= *prev_end
                {
                    *prev_end = (*prev_end).max(end);
                    continue;
                }
                merged.push((start, end));
            }
            *ranges = merged;
        }

        let output_is_live = |out: &Varnode| {
            !out.is_constant
                && (return_registers.overlaps(out.space_id, out.offset, out.size)
                    || is_varnode_used(&used_ranges_by_space, out))
        };

        // Remove operations with unused outputs
        for block in &mut func.blocks {
            let original_len = block.ops.len();

            block.ops.retain(|op| match op.opcode {
                PcodeOpcode::CallOther => {
                    let eliminable = intrinsics.is_some_and(|(registry, scope)| {
                        matches!(
                            registry.check_pcode_op(scope, op),
                            CheckedIntrinsicOutcome::Resolved(call) if call.eliminable_when_unused
                        )
                    });
                    if eliminable && let Some(out) = &op.output {
                        return output_is_live(out);
                    }
                    true
                }
                // Keep operations with side effects
                PcodeOpcode::Store
                | PcodeOpcode::Call
                | PcodeOpcode::CallInd
                | PcodeOpcode::Return
                | PcodeOpcode::Branch
                | PcodeOpcode::CBranch
                | PcodeOpcode::BranchInd => true,
                _ => {
                    if let Some(out) = &op.output {
                        output_is_live(out)
                    } else {
                        true
                    }
                }
            });

            if block.ops.len() < original_len {
                *modified = true;
            }
        }
    }
}
