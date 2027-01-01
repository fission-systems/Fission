use super::*;
use fission_pcode_ir::block_cfg::signed_const_displacement;

mod arg_merges;
mod call_args;
mod passed_through;
mod reaching_defs;
mod stack_args;
mod store_classification;
#[cfg(test)]
mod tests;
mod unwalked;
mod x86_32_safety;
mod x86_32_staging;

pub(in crate::midend::builder) use passed_through::{is_argument_definition, overlaps};

fn resolve_add_op_stack_address(
    builder: &PreviewBuilder<'_>,
    add: &PcodeOp,
) -> Option<(StackBase, i64)> {
    // A lift can copy the displacement into a temporary reused by
    // successive stores. Only follow its reaching, same-instruction copy.
    let displacement = |vn: &Varnode| {
        signed_const_displacement(vn).or_else(|| {
            if !is_unique_space_id(vn.space_id) {
                return None;
            }
            let (_, def) = builder.lookup_def_site(vn)?;
            let src = def.inputs.first()?;
            if def.address != add.address || def.opcode != PcodeOpcode::Copy || src.size != vn.size
            {
                return None;
            }
            signed_const_displacement(src)
        })
    };
    let [lhs, rhs, ..] = add.inputs.as_slice() else {
        return None;
    };
    [(lhs, rhs), (rhs, lhs)]
        .into_iter()
        .find_map(|(ptr, delta)| {
            let delta = displacement(delta)?;
            let (base, offset) = builder.resolve_stack_address(ptr)?;
            Some((base, offset.checked_add(delta)?))
        })
}

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder) fn abi_state(&self) -> AbiState {
        AbiState::new_with_cspec(
            self.options.calling_convention,
            self.options.is_64bit,
            self.options.pointer_size,
            self.frame.stack_frame_size,
            self.options.cspec_param_offsets.clone(),
            self.options.cspec_stack_arg_base,
            self.options.cspec_extrapop,
        )
        .with_frame_pointer_established(self.frame.entry_frame_pointer_established)
        .with_big_endian(self.options.is_big_endian)
        .with_register_model(self.register_namer().model.clone())
    }

    /// Whether `name` is in the family of an integer parameter register
    /// (`AbiState::param_slot_for_name`). The answer reads only `options` and
    /// the register model built from them, neither of which changes while the
    /// function is built, and each uncached question builds an `AbiState` and
    /// a register namer, so it is kept per name.
    pub(in crate::midend::builder) fn names_integer_param_register(
        &self,
        name: &'static str,
    ) -> bool {
        if let Some(&known) = self.param_register_names.borrow().get(name) {
            return known;
        }
        let known = self.abi_state().param_slot_for_name(name).is_some();
        self.param_register_names.borrow_mut().insert(name, known);
        known
    }

    fn surface_call_carrier_name(&mut self, vn: &Varnode) -> Option<String> {
        if let Some(param) = self.register_param(vn) {
            return Some(param);
        }
        if vn.space_id == UNIQUE_SPACE_ID {
            return self
                .register_namer()
                .x86_unique_register_name(vn.offset, vn.size)
                .map(str::to_string);
        }
        if is_register_varnode(vn) {
            return Some(
                self.sla_hw_name(vn.offset, vn.size)
                    .unwrap_or_else(|| "reg".to_string())
                    .to_string(),
            );
        }
        None
    }

    fn param_index_for_varnode(
        &self,
        vn: &Varnode,
        include_rust_sleigh_space: bool,
    ) -> Option<usize> {
        if include_rust_sleigh_space {
            if !is_register_varnode(vn) {
                return None;
            }
        } else if vn.space_id != REGISTER_SPACE_ID {
            return None;
        }
        self.abi_state().param_slot_for_varnode(vn)
    }

    fn debug_call_recovery(&self, message: &str) {
        if preview_debug_enabled() {
            eprintln!("[mlil-preview] stage=call_arg_recovery {message}");
        }
    }

    pub(in crate::midend::builder) fn normalize_recovered_call_arg(
        &self,
        expr: PreHirExpr,
    ) -> PreHirExpr {
        let (value, fallback) = match expr {
            PreHirExpr::Const(value, ty) => (value, PreHirExpr::Const(value, ty)),
            PreHirExpr::Cast { ty, expr } => {
                let PreHirExpr::Const(value, _) = *expr else {
                    return PreHirExpr::Cast { ty, expr };
                };
                (value, PreHirExpr::Const(value, ty))
            }
            expr => return expr,
        };
        if value <= 0 {
            return fallback;
        }
        let Some(ctx) = self.type_context else {
            return fallback;
        };
        ctx.call_target_refs
            .get(&(value as u64))
            .map(|target_ref| PreHirExpr::Var(sanitize_c_identifier(&target_ref.symbol)))
            .unwrap_or(fallback)
    }

    pub(in crate::midend::builder) fn is_callee_saved_register_varnode(
        &self,
        vn: &Varnode,
    ) -> bool {
        is_callee_saved_register(self.options, self.register_namer(), vn)
    }

    fn call_preserves_argument_register(&self, vn: &Varnode, call: &PcodeOp) -> bool {
        let Some(param_slot) = self.param_index_for_varnode(vn, true) else {
            return false;
        };
        let written_slots = match super::super::resolve_lifted_direct_call_target(
            call,
            self.options,
            self.type_context,
        ) {
            Some(symbol) => self
                .type_context
                .and_then(|context| context.call_effect_summaries.get(&symbol))
                .and_then(|summary| summary.modified_argument_register_slots.as_ref()),
            // A local callee with no symbol: its proven writes by address.
            None => (call.opcode == PcodeOpcode::Call)
                .then(|| call.inputs.first())
                .flatten()
                .and_then(|target| {
                    self.type_context.and_then(|context| {
                        context.callee_argument_register_writes.get(&target.offset)
                    })
                }),
        };
        let Some(written_slots) = written_slots else {
            return false;
        };
        !written_slots.contains(&param_slot)
    }

    pub(in crate::midend) fn call_clobbers_register_varnode(
        &self,
        vn: &Varnode,
        op: &PcodeOp,
    ) -> bool {
        self.clobbers_call_registers(op)
            && !self.is_callee_saved_register_varnode(vn)
            && !self.call_preserves_argument_register(vn, op)
    }

    /// [`Self::call_clobbers_register_varnode`] for the scans that find what a
    /// call is passed: there every user operation ends the reach of a
    /// register, a classed one included.
    ///
    /// The argument registers are also where a function computes. Reaching
    /// back past a barrier, `p[0] = a * b; __sync_synchronize(); f();` passed
    /// the product to an `f` that takes nothing.
    pub(in crate::midend) fn ends_argument_reach(&self, vn: &Varnode, op: &PcodeOp) -> bool {
        op.opcode.is_call()
            && !self.is_callee_saved_register_varnode(vn)
            && !self.call_preserves_argument_register(vn, op)
    }

    /// The stack facts of the direct callee of call `op`, read off its body.
    pub(super) fn x86_32_callee_stack_frame(
        &self,
        op: &PcodeOp,
    ) -> Option<fission_midend_core::ir::NirCalleeStackFrame> {
        super::callee_stack_frame_of_call(self.type_context, op, self.pcode_space_numbering)
    }

    fn is_x86_32_frame_pointer(&self, vn: &Varnode) -> bool {
        self.options.calling_convention == CallingConvention::X86_32
            && is_register_space_id(vn.space_id)
            && self
                .register_namer()
                .hw_name_at(vn.offset, vn.size)
                .is_some_and(|name| name == "ebp")
    }

    pub(super) fn is_x86_32_esp(&self, vn: &Varnode) -> bool {
        self.options.calling_convention == CallingConvention::X86_32
            && is_register_space_id(vn.space_id)
            && self
                .register_namer()
                .hw_name_at(vn.offset, vn.size)
                .is_some_and(|name| name == "esp")
    }
}

pub(crate) use fission_midend_core::labels::UNRECOVERED_ARGUMENT;

/// The marker for an argument the call reads and the recovery cannot name.
pub(in crate::midend::builder) fn unrecovered_argument(size: u32) -> PreHirExpr {
    PreHirExpr::Call {
        origin: None,
        target: UNRECOVERED_ARGUMENT.to_string(),
        args: Vec::new(),
        ty: type_from_size(size, false),
    }
}

/// Whether the writes reaching a call carry more than one value, given how
/// many writes reach it and their distinct printed expressions.
///
/// Different expressions are different values. Several writes spelled alike
/// are one value only when the spelling reads nothing that can differ between
/// them -- a constant or a global's address: two `lea rsi, msg` agree, but a
/// loop's `rdi += 16` in the preheader and in the latch reads a different
/// `rdi` each time. Passing that expression counted the increment twice
/// (`pop_arg(p + 16)` where the call sees `p`).
fn writes_merge_at_call(reaching_writes: usize, path_values: &[PreHirExpr]) -> bool {
    let path_independent = |expr: &PreHirExpr| {
        let mut bare = expr;
        while let PreHirExpr::Cast { expr: inner, .. } = bare {
            bare = inner;
        }
        matches!(bare, PreHirExpr::Const(..) | PreHirExpr::AddressOfGlobal(_))
    };
    path_values.len() > 1 || (reaching_writes > 1 && !path_values.iter().all(path_independent))
}

/// Where each varnode of one block is written, and where its calls are, so
/// the definition reaching a read is found without scanning the block back
/// from the read: the def-use walks run once per pushed argument of every
/// call, and a scan per step made them quadratic in a long call-free block.
#[derive(Debug)]
pub(in crate::midend::builder) struct X86BlockDefinitions {
    /// Varnode -> the indices of the ops writing it, ascending.
    writes: HashMap<Varnode, Vec<usize>>,
    /// The indices of the block's `CALL` and `CALLIND` ops, ascending.
    calls: Vec<usize>,
}

impl X86BlockDefinitions {
    fn new(block: &crate::pcode::PcodeBasicBlock) -> Self {
        let mut writes: HashMap<Varnode, Vec<usize>> = HashMap::default();
        let mut calls = Vec::new();
        for (index, op) in block.ops.iter().enumerate() {
            if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                calls.push(index);
            }
            if let Some(output) = op.output.as_ref() {
                writes.entry(output.clone()).or_default().push(index);
            }
        }
        Self { writes, calls }
    }

    /// The op before `reader` that last writes `vn`, where no call lies
    /// between them (that op itself being no call): a call defines the
    /// result registers without saying so in p-code.
    fn reaching(&self, vn: &Varnode, reader: usize) -> Option<usize> {
        let writes = self.writes.get(vn)?;
        let def = *writes.get(
            writes
                .partition_point(|&index| index < reader)
                .checked_sub(1)?,
        )?;
        let first_call = self.calls.partition_point(|&index| index < def);
        let call_between = self
            .calls
            .get(first_call)
            .is_some_and(|&call| call < reader);
        (!call_between).then_some(def)
    }
}

/// Whether a call leaves `vn` as it found it: a register the cspec's
/// `<unaffected>` list names (at any width of the same general-purpose
/// register, and any bytes of it), or, where no list was loaded, one the
/// convention's own table names callee-saved. A call may clobber every other
/// register.
pub(in crate::midend::builder) fn is_callee_saved_register(
    options: &MlilPreviewOptions,
    namer: &crate::midend::cspec::RegisterNamer,
    vn: &Varnode,
) -> bool {
    if is_register_varnode(vn) && !options.cspec_unaffected_offsets.is_empty() {
        if options.cspec_unaffected_offsets.contains(&vn.offset) {
            return true;
        }
        // Some bytes of a register word have no name of their own (bytes 2 and
        // 3 of EBX): they are kept with the word that holds them.
        let word = u64::from(options.pointer_size.max(1));
        let start = vn.offset - vn.offset % word;
        let family = namer.gpr_family_index_at(vn.offset, vn.size).or_else(|| {
            (vn.offset + u64::from(vn.size) <= start + word)
                .then(|| namer.gpr_family_index_at(start, options.pointer_size))
                .flatten()
        });
        let Some(vn_family) = family else {
            return false;
        };
        return options.cspec_unaffected_offsets.iter().any(|&offset| {
            namer
                .gpr_family_index_at(offset, options.pointer_size)
                .is_some_and(|fam| fam == vn_family)
        });
    }
    let reg_name = if is_register_varnode(vn) {
        namer.hw_name_at(vn.offset, vn.size).unwrap_or_default()
    } else if vn.space_id == UNIQUE_SPACE_ID {
        namer
            .x86_unique_register_name(vn.offset, vn.size)
            .map(str::to_string)
            .unwrap_or_default()
    } else {
        return false;
    };
    // No cspec `<unaffected>` list was loaded: fall back to the
    // convention's own table (ISA data lives with the convention, not in
    // this builder).
    options
        .calling_convention
        .callee_saved_register_names()
        .contains(&reg_name.to_ascii_lowercase().as_str())
}
