//! Dead code elimination for Pcode operations
//!
//! Removes operations whose outputs are never used, except for operations
//! with side effects (stores, calls, returns, branches).

use super::{function_unique_space_id, space_has_observable_storage};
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

        let unique_space_id = function_unique_space_id(func);

        let output_is_live = |out: &Varnode| {
            !out.is_constant
                && (space_has_observable_storage(out.space_id, unique_space_id)
                    || is_varnode_used(&used_ranges_by_space, out))
        };

        // Preserve observable writes and definitions with local uses.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::optimizer::driver::{PcodeOptimizer, PcodeOptimizerConfig};
    use crate::pcode::{
        ImplementationAvailability, IntrinsicDeclaration, IntrinsicEffects, IntrinsicIdentity,
        IntrinsicScope, IntrinsicSignature, IntrinsicValueKind, IntrinsicWidthConstraint,
        OperandDecl, PcodeBasicBlock, PcodeOp, SemanticProvenance,
    };
    use crate::space::{
        REGISTER_SPACE_ID, RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID,
        UNIQUE_SPACE_ID,
    };
    use std::collections::BTreeMap;

    const LEGACY_RAM_SPACE_ID: u64 = 0;
    const RUNTIME_RAM_SPACE_ID: u64 = 3;
    const USEROP_ID: u32 = 42;

    fn vn(space_id: u64, offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn op(
        seq_num: u32,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) -> PcodeOp {
        PcodeOp {
            seq_num,
            opcode,
            address: 0x1000 + u64::from(seq_num) * 4,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    fn func_with_ops(ops: Vec<PcodeOp>) -> PcodeFunction {
        PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                ops,
                successors: vec![],
            }],
        }
    }

    fn verified_pure_registry() -> IntrinsicRegistry {
        let scope = IntrinsicScope::new("x86:LE:64:default", "spec-1");
        let mut registry =
            IntrinsicRegistry::new(scope.clone(), BTreeMap::from([(USEROP_ID, "crc32".into())]));
        registry
            .register(IntrinsicDeclaration {
                identity: IntrinsicIdentity {
                    scope,
                    userop_id: USEROP_ID,
                    name: "crc32".into(),
                },
                signature: IntrinsicSignature {
                    inputs: vec![OperandDecl {
                        name: "x".into(),
                        kind: IntrinsicValueKind::BitVector,
                        width: IntrinsicWidthConstraint::ExactBytes(4),
                    }],
                    output: Some(OperandDecl {
                        name: "res".into(),
                        kind: IntrinsicValueKind::BitVector,
                        width: IntrinsicWidthConstraint::ExactBytes(4),
                    }),
                },
                effects: IntrinsicEffects::pure_total(),
                provenance: SemanticProvenance::VerifiedImplementation {
                    backend: "rust-sleigh".into(),
                    witness: "unit".into(),
                },
                availability: ImplementationAvailability::Verified {
                    backend: "rust-sleigh".into(),
                },
            })
            .expect("register pure intrinsic");
        registry
    }

    #[test]
    fn direct_ram_copy_without_local_reload_is_preserved_in_dce_and_optimizer() {
        let eax = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
        let global = vn(RUNTIME_RAM_SPACE_ID, 0x40_4000, 4);
        let mut func = func_with_ops(vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(global.clone()),
                vec![eax.clone()],
            ),
            op(1, PcodeOpcode::Return, None, vec![eax.clone()]),
        ]);

        let mut modified = false;
        DeadCodeEliminator::new().eliminate(&mut func, &mut modified);
        assert!(!modified);
        assert_eq!(func.blocks[0].ops.len(), 2);
        assert_eq!(func.blocks[0].ops[0].output, Some(global.clone()));

        let mut opt_func = func.clone();
        PcodeOptimizer::new(PcodeOptimizerConfig::default()).optimize(&mut opt_func);
        assert!(
            opt_func.blocks[0]
                .ops
                .iter()
                .any(|o| o.opcode == PcodeOpcode::Copy && o.output == Some(global.clone())),
            "default optimizer must retain direct RAM write without local reload: {:?}",
            opt_func.blocks[0].ops
        );
    }

    #[test]
    fn arithmetic_ram_write_without_local_reload_is_preserved_while_dead_unique_is_eliminated() {
        let eax = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
        let global = vn(RUNTIME_RAM_SPACE_ID, 0x40_4010, 4);
        let dead_temp = vn(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x100, 4);
        let mut func = func_with_ops(vec![
            op(
                0,
                PcodeOpcode::IntAdd,
                Some(dead_temp),
                vec![eax.clone(), Varnode::constant(1, 4)],
            ),
            op(
                1,
                PcodeOpcode::IntAdd,
                Some(global.clone()),
                vec![eax.clone(), Varnode::constant(2, 4)],
            ),
            op(2, PcodeOpcode::Return, None, vec![eax]),
        ]);

        let mut modified = false;
        DeadCodeEliminator::new().eliminate(&mut func, &mut modified);
        assert!(modified);
        assert_eq!(func.blocks[0].ops.len(), 2);
        assert_eq!(func.blocks[0].ops[0].output, Some(global));
    }

    #[test]
    fn pure_intrinsic_keeps_direct_ram_destination_and_drops_unused_unique() {
        let eax = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
        let global = vn(RUNTIME_RAM_SPACE_ID, 0x40_4020, 4);
        let dead_temp = vn(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x200, 4);
        let registry = verified_pure_registry();
        let scope = registry.scope().clone();

        let mut func = func_with_ops(vec![
            op(
                0,
                PcodeOpcode::CallOther,
                Some(dead_temp),
                vec![Varnode::constant(i64::from(USEROP_ID), 4), eax.clone()],
            ),
            op(
                1,
                PcodeOpcode::CallOther,
                Some(global.clone()),
                vec![Varnode::constant(i64::from(USEROP_ID), 4), eax.clone()],
            ),
            op(2, PcodeOpcode::Return, None, vec![eax]),
        ]);

        let mut modified = false;
        DeadCodeEliminator::new().eliminate_with_intrinsics(
            &mut func,
            &mut modified,
            Some((&registry, &scope)),
        );
        assert!(modified);
        assert_eq!(func.blocks[0].ops.len(), 2);
        assert_eq!(func.blocks[0].ops[0].output, Some(global));
    }

    #[test]
    fn explicit_store_preserved_and_legacy_numbering_respects_ram_vs_unique() {
        let reg = vn(REGISTER_SPACE_ID, 0, 4);
        let legacy_ram = vn(LEGACY_RAM_SPACE_ID, 0x50_0000, 4);
        let legacy_unique = vn(UNIQUE_SPACE_ID, 0x80, 4);
        let mut func = func_with_ops(vec![
            op(0, PcodeOpcode::Copy, Some(legacy_unique), vec![reg.clone()]),
            op(
                1,
                PcodeOpcode::Copy,
                Some(legacy_ram.clone()),
                vec![reg.clone()],
            ),
            op(
                2,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(0x1b1, 8), reg.clone(), reg.clone()],
            ),
            op(3, PcodeOpcode::Return, None, vec![reg]),
        ]);

        let mut modified = false;
        DeadCodeEliminator::new().eliminate(&mut func, &mut modified);
        assert!(modified);
        assert_eq!(func.blocks[0].ops.len(), 3);
        assert_eq!(func.blocks[0].ops[0].output, Some(legacy_ram));
        assert_eq!(func.blocks[0].ops[1].opcode, PcodeOpcode::Store);
    }

    #[test]
    fn ambiguous_space_numbering_preserves_potential_ram_write() {
        // Only space 3 output and constant input -> neither runtime nor legacy
        // numbering is proven, so DCE must not delete the write.
        let space3 = vn(RUNTIME_RAM_SPACE_ID, 0x40_4030, 4);
        let mut func = func_with_ops(vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(space3.clone()),
                vec![Varnode::constant(7, 4)],
            ),
            op(1, PcodeOpcode::Return, None, vec![]),
        ]);

        let mut modified = false;
        DeadCodeEliminator::new().eliminate(&mut func, &mut modified);
        assert!(!modified);
        assert_eq!(func.blocks[0].ops[0].output, Some(space3));
    }

    #[test]
    fn direct_ram_self_copy_preserves_its_accesses() {
        let ram = vn(RUNTIME_RAM_SPACE_ID, 0x40_4000, 4);
        let reg = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
        let mut func = func_with_ops(vec![
            op(0, PcodeOpcode::Copy, Some(ram.clone()), vec![ram.clone()]),
            op(1, PcodeOpcode::Copy, Some(reg.clone()), vec![reg.clone()]),
            op(2, PcodeOpcode::Return, None, vec![reg]),
        ]);

        PcodeOptimizer::new(PcodeOptimizerConfig::default()).optimize(&mut func);
        let ops = &func.blocks[0].ops;
        assert_eq!(ops.len(), 2, "{ops:?}");
        assert_eq!(ops[0].output.as_ref(), Some(&ram));
        assert_eq!(ops[0].inputs, [ram]);
    }

    #[test]
    fn repeated_direct_ram_writes_do_not_become_memory_reads_or_disappear() {
        let ram = vn(RUNTIME_RAM_SPACE_ID, 0x40_4000, 4);
        let reg = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
        let inputs = vec![reg.clone(), Varnode::constant(1, 4)];
        let mut func = func_with_ops(vec![
            op(0, PcodeOpcode::IntAdd, Some(ram.clone()), inputs.clone()),
            op(1, PcodeOpcode::IntAdd, Some(ram.clone()), inputs.clone()),
            op(2, PcodeOpcode::Return, None, vec![reg]),
        ]);

        PcodeOptimizer::new(PcodeOptimizerConfig::default()).optimize(&mut func);
        let writes: Vec<_> = func.blocks[0]
            .ops
            .iter()
            .filter(|op| op.output.as_ref() == Some(&ram))
            .collect();
        assert_eq!(writes.len(), 2, "{writes:?}");
        assert!(
            writes
                .iter()
                .all(|op| op.opcode == PcodeOpcode::IntAdd && op.inputs == inputs)
        );
    }

    #[test]
    fn a_direct_ram_write_consumes_bits_unused_by_local_reads() {
        let ram = vn(RUNTIME_RAM_SPACE_ID, 0x40_4000, 4);
        let reg = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
        let low_bit = vn(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x100, 4);
        let mut func = func_with_ops(vec![
            op(
                0,
                PcodeOpcode::IntAnd,
                Some(ram.clone()),
                vec![reg, Varnode::constant(0x100, 4)],
            ),
            op(
                1,
                PcodeOpcode::IntAnd,
                Some(low_bit.clone()),
                vec![ram.clone(), Varnode::constant(1, 4)],
            ),
            op(2, PcodeOpcode::Return, None, vec![low_bit]),
        ]);

        PcodeOptimizer::new(PcodeOptimizerConfig::default()).optimize(&mut func);
        assert!(
            func.blocks[0]
                .ops
                .iter()
                .any(|op| { op.output.as_ref() == Some(&ram) && op.opcode == PcodeOpcode::IntAnd }),
            "{:?}",
            func.blocks[0].ops
        );
    }
}
