//! Dead code elimination for Pcode operations
//!
//! Removes operations whose outputs are temporaries nothing reads, and keeps
//! operations with side effects (stores, calls, returns, branches).
//!
//! "Nothing in the function reads it" makes a definition dead only for
//! storage nothing outside the function can read: the function's unique
//! space. A register is also read by the caller after `RETURN` (the return
//! value, the stack pointer, callee-saved registers), by a callee at
//! `CALL`/`CALLIND` (register arguments) and by the target of a tail branch.
//! A raw lift names none of those reads -- its `RETURN` takes only the return
//! address and its `CALL` only the target -- so deleting unread register
//! writes turned x86-64 `mov eax, 5; ret` into `return;` and dropped the
//! `mov edi, 5` before `call`. The optimizer has no calling-convention model
//! to name those reads with, so register writes stay and the NIR builder,
//! which already sees un-optimized lifts on the default path, decides what is
//! dead.

use super::{function_unique_space_id, is_temp_varnode};
use crate::pcode::{
    CheckedIntrinsicOutcome, IntrinsicRegistry, IntrinsicScope, PcodeFunction, PcodeOpcode, Varnode,
};
use crate::space::{
    REGISTER_SPACE_ID, RUST_SLEIGH_ALT_REGISTER_SPACE_ID, RUST_SLEIGH_REGISTER_SPACE_ID,
    RUST_SLEIGH_UNIQUE_SPACE_ID, UNIQUE_SPACE_ID, is_register_space_id,
};
use std::collections::HashMap;

/// Dead code eliminator
pub struct DeadCodeEliminator {
    // Can add configuration or statistics here later
}

/// Whether a write to `out` can be read outside this function, so that no
/// reader inside it does not make the write dead.
///
/// Only temporaries of the function's unique space ([`function_unique_space_id`])
/// are private to it: registers and RAM are observable (see the module docs).
/// Space 3 is RAM under Rust-Sleigh numbering and unique under legacy
/// numbering, so when the numbering is ambiguous (`None`) every write is kept.
fn output_has_observable_effect(out: &Varnode, unique_space_id: Option<u64>) -> bool {
    if out.is_constant {
        return false;
    }
    unique_space_id.is_none_or(|unique| !is_temp_varnode(out, unique))
}

fn merge_ranges_by_space(ranges_by_space: &mut HashMap<u64, Vec<(u64, u64)>>) {
    for ranges in ranges_by_space.values_mut() {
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
}

pub(super) fn function_has_exit(func: &PcodeFunction) -> bool {
    func.blocks.iter().any(|block| {
        block.ops.iter().any(|op| op.opcode == PcodeOpcode::Return)
            || (block.successors.is_empty()
                && block.ops.last().is_some_and(|op| {
                    matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::BranchInd)
                }))
    })
}

pub(super) fn resolve_live_out_ranges(
    func: &PcodeFunction,
    live_out_varnodes: &[Varnode],
    unique_space_id: Option<u64>,
) -> HashMap<u64, Vec<(u64, u64)>> {
    let mut ranges_by_space: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
    if live_out_varnodes.is_empty() || !function_has_exit(func) {
        return ranges_by_space;
    }

    let mut has_runtime_reg = false;
    let mut has_runtime_alt_reg = false;
    for op in func.blocks.iter().flat_map(|block| &block.ops) {
        for vn in op.output.iter().chain(op.inputs.iter()) {
            if vn.is_constant {
                continue;
            }
            if vn.space_id == RUST_SLEIGH_REGISTER_SPACE_ID {
                has_runtime_reg = true;
            } else if vn.space_id == RUST_SLEIGH_ALT_REGISTER_SPACE_ID {
                has_runtime_alt_reg = true;
            }
        }
    }

    for vn in live_out_varnodes {
        if vn.is_constant {
            continue;
        }
        let end = vn.offset.saturating_add(u64::from(vn.size.max(1)));
        let range = (vn.offset, end);
        if is_register_space_id(vn.space_id) {
            match unique_space_id {
                Some(RUST_SLEIGH_UNIQUE_SPACE_ID) => {
                    if has_runtime_reg || !has_runtime_alt_reg {
                        ranges_by_space
                            .entry(RUST_SLEIGH_REGISTER_SPACE_ID)
                            .or_default()
                            .push(range);
                    }
                    if has_runtime_alt_reg || vn.space_id == RUST_SLEIGH_ALT_REGISTER_SPACE_ID {
                        ranges_by_space
                            .entry(RUST_SLEIGH_ALT_REGISTER_SPACE_ID)
                            .or_default()
                            .push(range);
                    }
                }
                Some(UNIQUE_SPACE_ID) => {
                    ranges_by_space
                        .entry(REGISTER_SPACE_ID)
                        .or_default()
                        .push(range);
                }
                _ => {
                    ranges_by_space.entry(vn.space_id).or_default().push(range);
                }
            }
        } else if vn.space_id == UNIQUE_SPACE_ID {
            // Never treat legacy x86 UNIQUE_SPACE_ID (3) return candidates as
            // runtime RAM (also space 3) under Rust-Sleigh numbering.
            if unique_space_id == Some(UNIQUE_SPACE_ID) {
                ranges_by_space
                    .entry(UNIQUE_SPACE_ID)
                    .or_default()
                    .push(range);
            }
        } else {
            ranges_by_space.entry(vn.space_id).or_default().push(range);
        }
    }

    merge_ranges_by_space(&mut ranges_by_space);
    ranges_by_space
}

pub(super) fn ranges_overlap(
    ranges_by_space: &HashMap<u64, Vec<(u64, u64)>>,
    space_id: u64,
    offset: u64,
    size: u32,
) -> bool {
    let Some(ranges) = ranges_by_space.get(&space_id) else {
        return false;
    };
    let end = offset.saturating_add(u64::from(size.max(1)));
    let idx = ranges.partition_point(|&(start, _)| start < end);
    idx > 0 && ranges[idx - 1].1 > offset
}

fn is_varnode_used(used_ranges_by_space: &HashMap<u64, Vec<(u64, u64)>>, out: &Varnode) -> bool {
    if out.is_constant {
        return false;
    }
    ranges_overlap(used_ranges_by_space, out.space_id, out.offset, out.size)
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
        self.eliminate_with_context(func, modified, intrinsics, &[]);
    }

    /// Eliminate dead operations while preserving `live_out_varnodes` (such as ABI
    /// return-value registers whose reads are implicit on `RETURN`).
    pub fn eliminate_with_context(
        &self,
        func: &mut PcodeFunction,
        modified: &mut bool,
        intrinsics: Option<(&IntrinsicRegistry, &IntrinsicScope)>,
        live_out_varnodes: &[Varnode],
    ) {
        let unique_space_id = function_unique_space_id(func);

        // Record half-open `[start, end)` byte intervals per address space so
        // reading a sub-register or super-register preserves the overlapping def.
        let mut used_ranges_by_space =
            resolve_live_out_ranges(func, live_out_varnodes, unique_space_id);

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

        merge_ranges_by_space(&mut used_ranges_by_space);

        // Remove unread temporaries; keep writes observable outside the function.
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
                        return output_has_observable_effect(out, unique_space_id)
                            || is_varnode_used(&used_ranges_by_space, out);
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
                        output_has_observable_effect(out, unique_space_id)
                            || is_varnode_used(&used_ranges_by_space, out)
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
        OperandDecl, PcodeBasicBlock, PcodeOp, SemanticBackend, SemanticProvenance,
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
        let mut registry = IntrinsicRegistry::new(
            SemanticBackend::Concrete,
            scope.clone(),
            BTreeMap::from([(USEROP_ID, "crc32".into())]),
        );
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
                    backend: SemanticBackend::Concrete,
                    witness: "unit".into(),
                },
                availability: ImplementationAvailability::Verified {
                    backend: SemanticBackend::Concrete,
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

    #[test]
    fn live_out_return_register_preserved_under_runtime_numbering_while_temp_dropped() {
        let eax = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
        let ecx = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 8, 4);
        let rip = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0x288, 8);
        let dead_temp = vn(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x100, 4);
        // cspec return slot spelled in legacy REGISTER_SPACE_ID (space 1) + a legacy
        // UNIQUE_SPACE_ID (space 3) candidate, just as RegisterNamer::return_registers() emits.
        let cspec_ret = vn(REGISTER_SPACE_ID, 0, 8);
        let legacy_x86_unique_candidate = vn(UNIQUE_SPACE_ID, 0, 8);
        let fake_ram_at_0 = vn(RUNTIME_RAM_SPACE_ID, 0, 8);

        let mut func = func_with_ops(vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(dead_temp),
                vec![Varnode::constant(1, 4)],
            ),
            op(
                1,
                PcodeOpcode::Copy,
                Some(ecx.clone()),
                vec![Varnode::constant(2, 4)],
            ),
            op(
                2,
                PcodeOpcode::Copy,
                Some(eax.clone()),
                vec![Varnode::constant(5, 4)],
            ),
            op(3, PcodeOpcode::Return, None, vec![rip]),
        ]);

        // Registers are caller-visible whether or not they are a return slot:
        // with or without live-out return slots only the unique temp is dropped.
        // (Before, DCE without live-outs dropped EAX: the old bug.)
        for live_outs in [
            Vec::new(),
            vec![cspec_ret.clone(), legacy_x86_unique_candidate.clone()],
        ] {
            let mut dce_only = func.clone();
            let mut modified = false;
            DeadCodeEliminator::new().eliminate_with_context(
                &mut dce_only,
                &mut modified,
                None,
                &live_outs,
            );
            assert!(modified);
            let outputs: Vec<_> = dce_only.blocks[0]
                .ops
                .iter()
                .map(|op| op.output.clone())
                .collect();
            assert_eq!(outputs, vec![Some(ecx.clone()), Some(eax.clone()), None]);
        }

        // Legacy UNIQUE_SPACE_ID (3) return candidate must NOT mark runtime RAM space 3 as live.
        let resolved = resolve_live_out_ranges(
            &func,
            &[cspec_ret.clone(), legacy_x86_unique_candidate],
            Some(RUST_SLEIGH_UNIQUE_SPACE_ID),
        );
        assert!(!is_varnode_used(&resolved, &fake_ram_at_0));

        // Full PcodeOptimizer preserves the return write when Return reads only RIP.
        PcodeOptimizer::new(PcodeOptimizerConfig::default())
            .with_live_out_varnodes(vec![cspec_ret])
            .optimize(&mut func);
        assert!(
            func.blocks[0]
                .ops
                .iter()
                .any(|o| o.output.as_ref() == Some(&eax)),
            "optimizer must retain EAX return write: {:?}",
            func.blocks[0].ops
        );
    }

    #[test]
    fn optimizer_preserves_upper_bits_of_live_out_return_register_when_low_byte_used_internally() {
        let rax = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
        let al = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 1);
        let rdx = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8);
        let rbx = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0x18, 8);
        let rip = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0x288, 8);
        let cspec_rax = vn(REGISTER_SPACE_ID, 0, 8);

        let mut func = func_with_ops(vec![
            op(
                0,
                PcodeOpcode::IntAnd,
                Some(rax.clone()),
                vec![rdx.clone(), Varnode::constant(0x1_0001, 8)],
            ),
            op(1, PcodeOpcode::Copy, Some(rbx), vec![al]),
            op(2, PcodeOpcode::Return, None, vec![rip]),
        ]);

        let mut tracker = crate::optimizer::DefUseTracker::new();
        tracker.build_with_live_outs(&func, std::slice::from_ref(&cspec_rax));
        assert_eq!(tracker.get_consume_mask(&rax), u64::MAX);

        PcodeOptimizer::new(PcodeOptimizerConfig::default())
            .with_live_out_varnodes(vec![cspec_rax])
            .optimize(&mut func);

        // The 0x1_0001 mask on RAX must NOT be narrowed to & 0x1 just because RBX is dead or reads AL.
        let int_and = func.blocks[0]
            .ops
            .iter()
            .find(|o| o.opcode == PcodeOpcode::IntAnd)
            .expect("IntAnd return def retained");
        assert_eq!(int_and.inputs[1].constant_val, 0x1_0001);
    }
}
