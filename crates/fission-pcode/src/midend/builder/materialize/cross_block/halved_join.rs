//! A join of an eight-byte register that scalar SSA holds as two halves.
//!
//! A read of `eax` beside reads of `rax` splits the register into two four-byte
//! storages, so a join gets one phi for each. Their operands are still the whole
//! writes of `rax`, and a variable made from one phi is four bytes wide: a read
//! of `rax` behind the join took the low one and zero-extended it, which cut a
//! pointer in half. Where every predecessor writes all eight bytes from memory
//! or from a constant, the value is chosen once at its whole width and the
//! halves are taken from it.

use super::*;

/// One eight-byte register joined as two halves.
pub(super) struct HalvedJoin {
    pub(super) whole: Varnode,
    /// The halves at the lower and the upper storage offset.
    pub(super) halves: [Varnode; 2],
}

impl<'a> PreviewBuilder<'a> {
    /// The pairs of `phis` at a block that are the halves of one eight-byte
    /// register, each predecessor writing the whole of it at once with a
    /// loaded or a constant value.
    pub(super) fn halved_joins(&self, phis: &[NirPhiNode]) -> Vec<HalvedJoin> {
        phis.iter()
            .filter_map(|low| {
                let storage = low.storage;
                if storage.size != 4 || !is_register_space_id(storage.space_id) {
                    return None;
                }
                let high = phis.iter().find(|phi| {
                    phi.storage.space_id == storage.space_id
                        && phi.storage.size == 4
                        && phi.storage.offset == storage.offset + 4
                })?;
                let whole = Varnode {
                    space_id: storage.space_id,
                    offset: storage.offset,
                    size: 8,
                    is_constant: false,
                    constant_val: 0,
                };
                let written_whole = low.operands.len() == high.operands.len()
                    && low.operands.iter().zip(&high.operands).all(|(low, high)| {
                        low.predecessor == high.predecessor
                            && self
                                .operation_defining(low.value)
                                .zip(self.operation_defining(high.value))
                                .is_some_and(|(low, high)| {
                                    low == high && self.writes_loaded_or_constant(low, &whole)
                                })
                    });
                written_whole.then(|| HalvedJoin {
                    halves: [0, 4].map(|at| Varnode {
                        offset: storage.offset + at,
                        size: 4,
                        ..whole.clone()
                    }),
                    whole,
                })
            })
            .collect()
    }

    /// Whether the operation at `site` writes exactly `whole`, from memory or
    /// from a constant. A computed value can be lowered narrower, or signed,
    /// which its halves do not show.
    fn writes_loaded_or_constant(
        &self,
        site: fission_midend_core::ir::SsaOpSite,
        whole: &Varnode,
    ) -> bool {
        let Some(ops) = (self.pcode.blocks.get(site.block as usize)).map(|block| &block.ops) else {
            return false;
        };
        let Some(op) = ops.get(site.op as usize) else {
            return false;
        };
        let is_written = |op: &PcodeOp, vn: &Varnode| {
            op.output.as_ref().map(VarnodeKey::from) == Some(vn.into())
        };
        if !is_written(op, whole) {
            return false;
        }
        match op.opcode {
            PcodeOpcode::Load => true,
            PcodeOpcode::Copy => op.inputs.first().is_some_and(|input| {
                input.is_constant
                    || (ops[..site.op as usize].iter().rev())
                        .find(|earlier| is_written(earlier, input))
                        .is_some_and(|earlier| earlier.opcode == PcodeOpcode::Load)
            }),
            _ => false,
        }
    }

    fn operation_defining(&self, value: SsaValueId) -> Option<fission_midend_core::ir::SsaOpSite> {
        match self.scalar_ssa.value(value)?.definition {
            SsaValueDefinition::Operation(site) => Some(site),
            SsaValueDefinition::Input | SsaValueDefinition::Phi { .. } => None,
        }
    }

    /// The variable for the whole value of `join` at `block_idx`, the same one
    /// each time the block is lowered.
    pub(super) fn halved_join_carrier(&mut self, block_idx: usize, join: &HalvedJoin) -> String {
        let key = (block_idx, VarnodeKey::from(&join.whole));
        if let Some(name) = self.halved_join_carriers.get(&key)
            && self.temps.contains_key(name)
        {
            return name.clone();
        }
        let name = self.new_register_temp(&join.whole).name;
        self.halved_join_carriers.insert(key, name.clone());
        name
    }

    /// A new local that holds the register bytes `vn`.
    fn new_register_temp(&mut self, vn: &Varnode) -> PreHirBinding {
        let ty = type_from_size(vn.size, false);
        let name = self.next_unused_temp_binding_name(&ty);
        self.record_register_origin(&name, vn.offset, vn.size);
        let binding = PreHirBinding {
            name: name.clone(),
            ty,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        };
        self.temps.insert(name, binding.clone());
        self.invalidate_materialization_dependent_caches();
        binding
    }

    /// Narrow `read` of `vn` where it names, by itself, a parameter that holds
    /// a halved join: the variable has all eight bytes of the register, so what
    /// is computed from the low ones has to take them first.
    pub(in crate::midend::builder) fn narrow_param_held_read(
        &self,
        vn: &Varnode,
        read: &mut PreHirExpr,
    ) {
        let PreHirExpr::Var(name) = read else {
            return;
        };
        if vn.is_constant || vn.size >= 8 || !is_register_space_id(vn.space_id) {
            return;
        }
        let Some(whole) = register_holding_low_bytes(vn, self.options.is_big_endian) else {
            return;
        };
        if !self.is_param_in(name, &whole) {
            return;
        }
        // Found from the phis, not from the joins lowered so far: a read can
        // be lowered before the join it follows.
        let joined = self.halved_join_registers.get_or_init(|| {
            (self.scalar_ssa.phis.values())
                .flat_map(|phis| self.halved_joins(phis))
                .map(|join| VarnodeKey::from(&join.whole))
                .collect()
        });
        if !joined.contains(&VarnodeKey::from(&whole)) {
            return;
        }
        *read = PreHirExpr::Cast {
            ty: type_from_size(vn.size, false),
            expr: Box::new(PreHirExpr::Var(std::mem::take(name))),
        };
    }

    /// The parameter the merge rules would name the half `vn` after at
    /// `block_idx`.
    ///
    /// Later code reads the whole register from that variable, so it takes the
    /// whole value, and the half gets a variable of its own.
    pub(super) fn param_beside_half(&mut self, block_idx: usize, vn: &Varnode) -> Option<String> {
        let separates_entry_value = self.merge_has_independent_incoming_definitions(block_idx, vn);
        self.merge_binding_param_name(vn, separates_entry_value)
            .filter(|name| self.params.values().any(|param| &param.name == name))
    }

    /// The four-byte variable of the half `vn` of a join whose whole value
    /// `param` takes, the same one each time the block is lowered.
    pub(super) fn half_binding_beside_param(
        &mut self,
        block_idx: usize,
        vn: &Varnode,
        param: &str,
    ) -> PreHirBinding {
        let key = (block_idx, VarnodeKey::from(vn));
        if let Some(name) = self.explicit_merge_bindings.get(&key)
            && name != param
            && let Some(binding) = self.temps.get(name)
        {
            return binding.clone();
        }
        let binding = self.new_register_temp(vn);
        self.explicit_merge_bindings
            .insert(key, binding.name.clone());
        binding
    }

    /// The half of the carrier `name` at `at` bytes into the register.
    pub(super) fn half_of_carrier(&self, name: &str, at: u64) -> PreHirExpr {
        // The half at the lower offset is the upper one on a big-endian machine.
        let shift = if self.options.is_big_endian {
            4 - at
        } else {
            at
        } * 8;
        let whole_ty = type_from_size(8, false);
        let mut value = PreHirExpr::Var(name.to_string());
        if shift != 0 {
            value = PreHirExpr::Binary {
                op: PreHirBinaryOp::Shr,
                lhs: Box::new(value),
                rhs: Box::new(PreHirExpr::Const(shift as i64, whole_ty.clone())),
                ty: whole_ty,
            };
        }
        PreHirExpr::Cast {
            ty: type_from_size(4, false),
            expr: Box::new(value),
        }
    }

    /// The carrier chosen at the head of `site`'s block for the register `vn`,
    /// unless a call before `site` may have left something else in it.
    pub(in crate::midend::builder) fn halved_join_at_head(
        &self,
        vn: &Varnode,
        site: LoweringSite,
    ) -> Option<&str> {
        let name = self
            .halved_join_carriers
            .get(&(site.block_idx, VarnodeKey::from(vn)))?;
        let before = self
            .pcode
            .blocks
            .get(site.block_idx)?
            .ops
            .get(..site.op_idx)?;
        (!before
            .iter()
            .any(|op| self.call_clobbers_register_varnode(vn, op)))
        .then_some(name.as_str())
    }
}

/// The eight-byte register whose low bytes `vn` is.
fn register_holding_low_bytes(vn: &Varnode, is_big_endian: bool) -> Option<Varnode> {
    // The low bytes are at the upper offsets on a big-endian machine.
    let offset = if is_big_endian {
        (vn.offset + u64::from(vn.size)).checked_sub(8)?
    } else {
        vn.offset
    };
    Some(Varnode {
        offset,
        size: 8,
        ..vn.clone()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::midend::builder::materialize::test_support::{pcode_function, test_options};

    /// The bits `half_of_carrier` shifts away before it takes four bytes.
    fn shift_of(half: &PreHirExpr) -> i64 {
        let PreHirExpr::Cast { expr, .. } = half else {
            panic!("a half is a narrowing of the carrier: {half:?}");
        };
        match expr.as_ref() {
            PreHirExpr::Var(_) => 0,
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Shr,
                rhs,
                ..
            } => match rhs.as_ref() {
                PreHirExpr::Const(shift, _) => *shift,
                other => panic!("a shift by {other:?}"),
            },
            other => panic!("a half made of {other:?}"),
        }
    }

    #[test]
    fn the_lower_offset_holds_the_low_half_only_on_a_little_endian_machine() {
        let pcode = pcode_function(Vec::new());
        for (is_big_endian, shifts) in [(false, [0, 32]), (true, [32, 0])] {
            let mut options = test_options();
            options.is_big_endian = is_big_endian;
            let builder = PreviewBuilder::new(&pcode, &options, None);
            assert_eq!(
                [0, 4].map(|at| shift_of(&builder.half_of_carrier("v", at))),
                shifts,
                "big endian: {is_big_endian}"
            );
        }
    }

    #[test]
    fn the_low_bytes_of_a_register_are_at_its_upper_offsets_on_a_big_endian_machine() {
        let at = |offset, size| Varnode {
            space_id: 4,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        for (vn, is_big_endian) in [
            (at(0x30, 4), false),
            (at(0x34, 4), true),
            (at(0x37, 1), true),
        ] {
            assert_eq!(
                register_holding_low_bytes(&vn, is_big_endian),
                Some(at(0x30, 8)),
                "{vn:?}, big endian: {is_big_endian}"
            );
        }
    }
}
