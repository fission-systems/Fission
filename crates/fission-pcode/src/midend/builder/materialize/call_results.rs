//! ABI call-result observation and binding priming.
//!
//! This module owns the ABI-facing effect of calls: recognizing call
//! scaffolding and marker operations, proving that a primary return register
//! remains observed, and establishing stable call-result bindings before
//! ordinary materialization begins.

use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder) fn is_call_return_scaffold_store(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        op: &PcodeOp,
    ) -> bool {
        if op.inputs.len() < 3 {
            return false;
        }
        if self.is_constant_the_call_itself_pushes(block, op_idx, op) {
            return true;
        }
        if !op.inputs[2].is_constant {
            return false;
        }
        let Some((next_idx, next_call)) = block
            .ops
            .iter()
            .enumerate()
            .skip(op_idx + 1)
            .find(|(_, candidate)| self.clobbers_call_registers(candidate))
        else {
            return false;
        };
        if next_idx != op_idx + 1 {
            return false;
        }
        let ret_addr = op.inputs[2].constant_val as u64;
        ret_addr > next_call.address && ret_addr.saturating_sub(next_call.address) <= 0x10
    }

    /// A store through the stack pointer inside a call instruction, before it
    /// transfers control, whose value is made of constants only: the return
    /// address, or one byte of it on a machine that pushes byte by byte (AVR).
    fn is_constant_the_call_itself_pushes(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        op: &PcodeOp,
    ) -> bool {
        /// Whether the instruction that ends with `ops` made `value` of
        /// constants only.
        fn is_constant(ops: &[PcodeOp], address: u64, value: &Varnode) -> bool {
            if value.is_constant {
                return true;
            }
            let end = |vn: &Varnode| vn.offset.saturating_add(u64::from(vn.size));
            let writer = ops
                .iter()
                .enumerate()
                .rev()
                .take_while(|(_, op)| op.address == address)
                .find_map(|(idx, op)| {
                    let output = op.output.as_ref()?;
                    let overlaps = output.space_id == value.space_id
                        && output.offset < end(value)
                        && value.offset < end(output);
                    overlaps.then_some((idx, op, output))
                });
            writer.is_some_and(|(idx, op, output)| {
                is_unique_space_id(output.space_id)
                    && output.offset <= value.offset
                    && end(value) <= end(output)
                    && !matches!(op.opcode, PcodeOpcode::Load | PcodeOpcode::CallOther)
                    && op
                        .inputs
                        .iter()
                        .all(|input| is_constant(&ops[..idx], address, input))
            })
        }

        self.is_stack_pointer_operand(&op.inputs[1])
            && block.ops[op_idx + 1..]
                .iter()
                .take_while(|next| next.address == op.address)
                .any(|next| matches!(next.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd))
            && is_constant(&block.ops[..op_idx], op.address, &op.inputs[2])
    }

    pub(super) fn call_result_registers(&self) -> Vec<Varnode> {
        if !self.options.is_64bit
            && !matches!(
                self.options.calling_convention,
                CallingConvention::X86_32
                    | CallingConvention::Arm32
                    | CallingConvention::PowerPc32
                    | CallingConvention::LoongArch32
                    | CallingConvention::Mips32
                    | CallingConvention::RiscV32
                    | CallingConvention::Generic
            )
        {
            return Vec::new();
        }
        self.register_namer().return_registers()
    }

    /// The registers `op`, a call or a supervisor call, can leave its result
    /// in. The kernel preserves the float return register, so a read of it
    /// after a supervisor call is not that call's result.
    fn call_result_registers_of(&self, op: &PcodeOp) -> Vec<Varnode> {
        let mut registers = self.call_result_registers();
        if op.opcode == PcodeOpcode::CallOther {
            registers.retain(|register| !self.register_namer().is_float_return_register(register));
        }
        registers
    }

    pub(super) fn callother_is_same_instruction_call_marker(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        op.opcode == PcodeOpcode::CallOther
            && op.output.is_none()
            && op.inputs.len() == 1
            && block
                .ops
                .iter()
                .skip(op_idx + 1)
                .take_while(|candidate| candidate.address == op.address)
                .any(|candidate| {
                    matches!(candidate.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                })
    }

    pub(super) fn callother_is_guarded_trap_marker(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        if op.opcode != PcodeOpcode::CallOther || op.output.is_some() {
            return false;
        }
        let block_idx = self.lowering_block_index(block);
        let Some(preds) = self.predecessors.get(block_idx) else {
            return false;
        };
        preds.iter().any(|pred_idx| {
            let pred = self.pcode_block(*pred_idx);
            let Some(term_idx) = self.block_terminator_index(pred) else {
                return false;
            };
            let term = &pred.ops[term_idx];
            if term.opcode != PcodeOpcode::CBranch || term.address != op.address {
                return false;
            }
            let Some(target_seq) = term
                .inputs
                .first()
                .and_then(|target| instruction_local_branch_target_seq(term, target))
            else {
                return false;
            };
            block
                .ops
                .iter()
                .enumerate()
                .any(|(target_op_idx, candidate)| {
                    target_op_idx > op_idx && candidate.seq_num == target_seq
                })
        })
    }

    fn op_unconditionally_kills_any_return_reg(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        op: &PcodeOp,
        ret_regs: &[Varnode],
    ) -> bool {
        op.output.as_ref().is_some_and(|output| {
            ret_regs
                .iter()
                .any(|ret_reg| self.varnode_aliases_value(ret_reg, output))
                && !self.op_is_inside_same_block_forward_cmov_body(block, op_idx)
        })
    }

    /// Whether the function shows that a `ret` after `call` may hand the
    /// call's result on: it writes the return register somewhere, or jumps to
    /// the same callee elsewhere. Without either, a void call that merely
    /// precedes a `ret` would be turned into a value.
    fn call_result_can_be_returned(&self, call: &PcodeOp) -> bool {
        self.function_has_primary_return_def() || self.function_tail_calls_callee_of(call)
    }

    pub(super) fn call_result_is_observed(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let ret_regs = self.call_result_registers_of(&block.ops[op_idx]);
        if ret_regs.is_empty() {
            return false;
        }
        let mut redefined = false;
        for (candidate_idx, candidate) in block.ops.iter().enumerate().skip(op_idx + 1) {
            if candidate.inputs.iter().any(|input| {
                ret_regs
                    .iter()
                    .any(|ret_reg| self.varnode_aliases_value(ret_reg, input))
            }) {
                return true;
            }
            if self.op_unconditionally_kills_any_return_reg(
                block,
                candidate_idx,
                candidate,
                &ret_regs,
            ) {
                redefined = true;
                break;
            }
            // `call f; leave; ret` in one block. The `Return`'s p-code input
            // is the return address, so nothing above reads the result
            // register, but return recovery reads it whenever the function
            // returns a value -- and a call whose result has no binding is
            // then lowered again at the `return`, without its arguments
            // (`f(x); return f();`). Same evidence the successor scan below
            // requires; without it, the checks after the loop decide.
            if candidate.opcode == PcodeOpcode::Return {
                if self.call_result_can_be_returned(&block.ops[op_idx]) {
                    return true;
                }
                break;
            }
        }
        if redefined {
            return false;
        }
        // CALL is frequently a CFG block terminator. The classic save pattern
        // (`call f; mov reg, eax`) then lives in a **successor** block. Without
        // this scan, the call lowers as a bare expression and the successor
        // read reuses the pre-call argument temp in the return register.
        if self.call_result_observed_in_successors(block, &ret_regs) {
            return true;
        }
        // Some ABIs expose the return carrier only through the function's
        // epilogue: the shared successor contains `Return` with a control
        // input, while another predecessor writes an alternate return value.
        // A call feeding that join is still observed when one successor path
        // reaches `Return` without redefining the carrier.  Require
        // function-wide primary-return evidence so a genuinely void call is
        // not turned into a value merely because it happens to precede RET.
        if self.call_result_can_be_returned(&block.ops[op_idx])
            && self.call_result_reaches_return_in_successors(block, &ret_regs)
        {
            return true;
        }
        // CallInd often has no p-code use of RAX before an epilogue Return
        // (return address on the stack). The ABI still leaves the primary
        // return register live-out — materialize `ret = (*(fp))(…)` so return
        // recovery can read the call-result binding.
        matches!(
            block.ops.get(op_idx).map(|op| op.opcode),
            Some(PcodeOpcode::CallInd)
        )
    }

    /// True when a successor uses an ABI primary-return register (or alias)
    /// as an input before redefining it. Used when CALL is a block terminator
    /// (or the return value is otherwise live-out of the call block).
    fn call_result_observed_in_successors(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        ret_regs: &[Varnode],
    ) -> bool {
        for &succ_idx in &block.successors {
            if self.return_reg_used_before_redefinition_in_block(succ_idx as usize, ret_regs) {
                return true;
            }
        }
        false
    }

    fn call_result_reaches_return_in_successors(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        ret_regs: &[Varnode],
    ) -> bool {
        let mut visited = std::collections::BTreeSet::new();
        block.successors.iter().any(|successor| {
            self.call_result_reaches_return(*successor as usize, ret_regs, &mut visited)
        })
    }

    fn call_result_reaches_return(
        &self,
        block_idx: usize,
        ret_regs: &[Varnode],
        visited: &mut std::collections::BTreeSet<usize>,
    ) -> bool {
        if !visited.insert(block_idx) {
            return false;
        }
        let Some(block) = self.pcode.blocks.get(block_idx) else {
            return false;
        };
        for (candidate_idx, candidate) in block.ops.iter().enumerate() {
            if candidate.inputs.iter().any(|input| {
                ret_regs
                    .iter()
                    .any(|ret_reg| self.varnode_aliases_value(ret_reg, input))
            }) {
                return true;
            }
            if self.op_unconditionally_kills_any_return_reg(
                block,
                candidate_idx,
                candidate,
                ret_regs,
            ) {
                return false;
            }
            if candidate.opcode == PcodeOpcode::Return {
                return true;
            }
        }
        block.successors.iter().any(|successor| {
            self.call_result_reaches_return(*successor as usize, ret_regs, visited)
        })
    }

    fn return_reg_used_before_redefinition_in_block(
        &self,
        block_idx: usize,
        ret_regs: &[Varnode],
    ) -> bool {
        let Some(succ) = self.pcode.blocks.get(block_idx) else {
            return false;
        };
        for (candidate_idx, candidate) in succ.ops.iter().enumerate() {
            if candidate.inputs.iter().any(|input| {
                ret_regs
                    .iter()
                    .any(|ret_reg| self.varnode_aliases_value(ret_reg, input))
            }) {
                return true;
            }
            if self.op_unconditionally_kills_any_return_reg(
                succ,
                candidate_idx,
                candidate,
                ret_regs,
            ) {
                return false;
            }
        }
        false
    }

    fn call_result_register_used_by_op(
        &self,
        op: &PcodeOp,
        ret_regs: &[Varnode],
    ) -> Option<Varnode> {
        let matches: Vec<Varnode> = ret_regs
            .iter()
            .filter(|ret_reg| {
                op.inputs
                    .iter()
                    .any(|input| self.varnode_aliases_value(ret_reg, input))
            })
            .cloned()
            .collect();
        if matches.is_empty() {
            return None;
        }
        // A floating operation is the strongest available local evidence that
        // the call consumed the floating ABI carrier rather than the integer
        // one. Copy/Cast and untyped stores intentionally fall back to the
        // stable integer-first order, preserving the existing integer-call
        // behavior when both caller-saved carrier families are present.
        if matches!(
            op.opcode,
            PcodeOpcode::FloatAdd
                | PcodeOpcode::FloatSub
                | PcodeOpcode::FloatMult
                | PcodeOpcode::FloatDiv
                | PcodeOpcode::FloatNeg
                | PcodeOpcode::FloatAbs
                | PcodeOpcode::FloatSqrt
                | PcodeOpcode::FloatCeil
                | PcodeOpcode::FloatFloor
                | PcodeOpcode::FloatRound
                | PcodeOpcode::FloatFloat2Float
                | PcodeOpcode::FloatTrunc
                | PcodeOpcode::FloatEqual
                | PcodeOpcode::FloatNotEqual
                | PcodeOpcode::FloatLess
                | PcodeOpcode::FloatLessEqual
                | PcodeOpcode::FloatNan
        ) {
            return matches
                .into_iter()
                .find(|ret_reg| self.register_namer().is_float_return_register(ret_reg));
        }
        matches
            .into_iter()
            .find(|ret_reg| !self.register_namer().is_float_return_register(ret_reg))
            .or_else(|| {
                ret_regs.iter().find_map(|ret_reg| {
                    op.inputs
                        .iter()
                        .any(|input| self.varnode_aliases_value(ret_reg, input))
                        .then(|| ret_reg.clone())
                })
            })
    }

    fn observed_call_result_register(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        ret_regs: &[Varnode],
    ) -> Option<Varnode> {
        for (candidate_idx, candidate) in block.ops.iter().enumerate().skip(op_idx + 1) {
            if let Some(ret_reg) = self.call_result_register_used_by_op(candidate, ret_regs) {
                return Some(ret_reg);
            }
            if self.op_unconditionally_kills_any_return_reg(
                block,
                candidate_idx,
                candidate,
                ret_regs,
            ) {
                break;
            }
        }
        for &succ_idx in &block.successors {
            let Some(successor) = self.pcode.blocks.get(succ_idx as usize) else {
                continue;
            };
            for (candidate_idx, candidate) in successor.ops.iter().enumerate() {
                if let Some(ret_reg) = self.call_result_register_used_by_op(candidate, ret_regs) {
                    return Some(ret_reg);
                }
                if self.op_unconditionally_kills_any_return_reg(
                    successor,
                    candidate_idx,
                    candidate,
                    ret_regs,
                ) {
                    break;
                }
            }
        }
        None
    }

    fn set_call_result_binding_type(&mut self, name: &str, ty: &NirType) {
        if let Some(binding) = self.temps.get_mut(name) {
            binding.ty = ty.clone();
        }
        for binding in self.params.values_mut() {
            if binding.name == name {
                binding.ty = ty.clone();
            }
        }
        for slot in self.locals.values_mut() {
            if slot.name == name {
                slot.ty = ty.clone();
            }
        }
    }

    /// Prove the byte prefix actually observed before this call's carrier is
    /// replaced. A low-width first read alone is insufficient: another CFG
    /// successor can still consume the whole value or return it to our caller.
    pub(super) fn observed_call_result_use_width(
        &self,
        site: LoweringSite,
        carrier: &Varnode,
    ) -> u32 {
        if self.register_namer().is_float_return_register(carrier) {
            return carrier.size;
        }
        // Structuring dominance cannot prove a semantic lifetime after edges
        // have been pruned. Preserve the full carrier without that proof.
        if !self.irreducible_edges.is_empty() {
            return carrier.size;
        }
        let mut pending = vec![(site.block_idx, site.op_idx + 1)];
        let mut visited = std::collections::BTreeSet::new();
        let mut width = 0;
        while let Some((block_idx, start)) = pending.pop() {
            if !visited.insert((block_idx, start)) {
                continue;
            }
            if visited.len() > 1024 {
                return carrier.size;
            }
            let Some(block) = self.pcode.blocks.get(block_idx) else {
                return carrier.size;
            };
            // A separate call-site binding cannot represent a join with an
            // alternate carrier definition. Preserve the shared carrier until
            // explicit merge recovery can account for every predecessor.
            if block_idx != site.block_idx && !self.dom_tree.dominates(site.block_idx, block_idx) {
                return carrier.size;
            }
            let mut replaced = false;
            for (op_idx, op) in block.ops.iter().enumerate().skip(start) {
                for input in &op.inputs {
                    if !self.varnode_aliases_value(carrier, input) {
                        continue;
                    }
                    if input.offset != carrier.offset || input.size >= carrier.size {
                        return carrier.size;
                    }
                    // Admit an explicit projection into independent storage.
                    // A copy to another hardware register can participate in
                    // ABI argument recovery or a carrier merge; that needs the
                    // existing carrier binding and width-conversion policy.
                    if width == 0 {
                        if op.opcode != PcodeOpcode::Copy
                            || op.output.as_ref().is_none_or(|output| {
                                !is_unique_space_id(output.space_id) || output.size != input.size
                            })
                        {
                            return carrier.size;
                        }
                    }
                    width = width.max(input.size);
                }
                if matches!(
                    op.opcode,
                    PcodeOpcode::Return | PcodeOpcode::BranchInd | PcodeOpcode::CallOther
                ) {
                    return carrier.size;
                }
                if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                    // CALL operands omit implicit argument-carrier reads.
                    // Reuse the existing owner fact for CALL/RETURN pairs;
                    // those leave this function instead of clobbering a value.
                    if crate::midend::builder::init::op_is_lifted_return(block, op_idx)
                        || self
                            .register_namer()
                            .int_param_offsets
                            .contains(&carrier.offset)
                    {
                        return carrier.size;
                    }
                    replaced = true;
                    break;
                }
                if let Some(output) = &op.output
                    && self.varnode_aliases_value(carrier, output)
                    && !self.op_is_inside_same_block_forward_cmov_body(block, op_idx)
                {
                    // A partial write can preserve upper bytes from the call.
                    // Do not rely on ISA-specific zero-extension conventions.
                    if output.offset != carrier.offset || output.size < carrier.size {
                        return carrier.size;
                    }
                    replaced = true;
                    break;
                }
            }
            if !replaced {
                let Some(successors) = self.heritage_successors.get(block_idx) else {
                    return carrier.size;
                };
                if successors.is_empty() {
                    return carrier.size;
                }
                pending.extend(successors.iter().map(|successor| (*successor, 0)));
            }
        }
        if width == 0 { carrier.size } else { width }
    }

    pub(super) fn ensure_call_result_binding(
        &mut self,
        site: LoweringSite,
        op: &PcodeOp,
    ) -> String {
        if let Some(name) = self.call_result_bindings.get(&site) {
            return name.clone();
        }
        let ret_regs = self.call_result_registers_of(op);
        let Some(ret_reg) = self
            .observed_call_result_register(self.pcode_block(site.block_idx), site.op_idx, &ret_regs)
            .or_else(|| ret_regs.first().cloned())
        else {
            return self
                .ensure_temp_binding_for_output(
                    op,
                    &Varnode {
                        space_id: UNIQUE_SPACE_ID,
                        offset: u64::from(op.seq_num),
                        size: self.options.pointer_size,
                        is_constant: false,
                        constant_val: 0,
                    },
                    false,
                )
                .name;
        };
        let carrier_size = ret_reg.size;
        let observed_size = self.observed_call_result_use_width(site, &ret_reg);
        let result_ty = if self.register_namer().is_float_return_register(&ret_reg) {
            float_type_from_size(observed_size)
        } else {
            type_from_size(observed_size, false)
        };
        self.call_result_types.insert(site, result_ty.clone());
        self.call_result_carriers.insert(site, ret_reg.clone());
        // Prefer the ABI return surface (rax / r3 / …) so epilogue recovery and
        // CallInd result share one name. Temps (`xVarN`) break `return` join and
        // force undeclared-symbol noise when the call is a function pointer.
        // Hardware names intentionally unify subregister views. A proven
        // narrow call value is a separate value, not that entire carrier;
        // keep its type independent of a later pointer carried by the register.
        let surface_name = self.sla_hw_name(ret_reg.offset, ret_reg.size);
        let surface_used = surface_name
            .as_ref()
            .is_some_and(|name| self.call_result_bindings.values().any(|used| used == name));
        let hardware_name = surface_name.clone().filter(|_| !surface_used);
        let reused_hardware_surface = surface_used;
        if observed_size == carrier_size
            && let Some(name) = hardware_name
        {
            self.ensure_live_register_binding(&name, ret_reg.size);
            self.set_call_result_binding_type(&name, &result_ty);
            self.call_result_bindings.insert(site, name.clone());
            return name;
        }
        // A repeated call through the same ABI return register cannot reuse
        // the first call's variable name: it is a distinct value. Give it a
        // distinct hardware-derived binding so later passes keep each call
        // result materialized instead of folding it into a consumer argument.
        let name = if reused_hardware_surface {
            let base = surface_name.unwrap_or_else(|| "call_result".to_string());
            (1u32..)
                .map(|suffix| format!("{base}_{suffix}"))
                .find(|candidate| {
                    !self.binding_name_exists(candidate)
                        && !self
                            .call_result_bindings
                            .values()
                            .any(|used| used == candidate)
                })
                .expect("unbounded suffix search finds a free binding name")
        } else {
            self.next_unused_temp_binding_name(&result_ty)
        };
        let origin = if reused_hardware_surface {
            NirBindingOrigin::TempPreserved
        } else {
            NirBindingOrigin::Temp
        };
        self.temps.insert(
            name.clone(),
            PreHirBinding {
                name: name.clone(),
                ty: result_ty,
                surface_type_name: None,
                origin: Some(origin),
                initializer: None,
            },
        );
        self.call_result_bindings.insert(site, name.clone());
        name
    }

    /// Registers every observed call's result binding in one whole-function,
    /// program-order forward pass, before any expression lowering begins.
    ///
    /// Expression lowering resolves a register's value on demand and
    /// reentrantly (`lower_varnode_inner` -> `lookup_def_site` -> possibly
    /// back into lowering an earlier op) -- so which call's result binding
    /// exists in `call_result_bindings` at any given moment depends on
    /// visitation order, not program order. A register defined as `Copy dst
    /// <- <call-return-register>` right after a call reads that call's
    /// result via `live_call_result_binding_for_return_register`, which
    /// only succeeds if `ensure_call_result_binding` already ran for that
    /// specific call; `lookup_def_site`'s reaching-definition search can't
    /// see `Call`/`CallInd` ops as definitions at all (they carry no
    /// `.output` varnode), so a lazy miss doesn't retry -- it silently
    /// falls through to whatever definition dominates the read, which can
    /// be a stale pre-call value. Two reads of the identical call result at
    /// different points in the lowering process could therefore resolve to
    /// two different values depending purely on visitation order.
    ///
    /// Mirrors Ghidra's Heritage pass (`heritage.cc`'s `guardCalls`),
    /// which materializes every call's effect on the return register into
    /// the SSA graph in one synchronous, whole-function sweep before any
    /// read gets resolved -- eliminating this class of bug by construction
    /// rather than by fixing individual read sites. `ensure_call_result_binding`
    /// is idempotent (keyed by `LoweringSite`, short-circuits on a cache
    /// hit), so calling it here ahead of the normal per-block lowering pass
    /// changes nothing about *when* a binding is first requested from the
    /// caller's perspective -- only guarantees it already exists.
    pub(in crate::midend::builder) fn prime_call_result_bindings(&mut self) {
        for block_idx in 0..self.pcode.blocks.len() {
            let op_count = self.pcode.blocks[block_idx].ops.len();
            for op_idx in 0..op_count {
                let block = &self.pcode.blocks[block_idx];
                let op = &block.ops[op_idx];
                if !matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                    && !crate::midend::builder::init::op_is_supervisor_call(self.options, op)
                {
                    continue;
                }
                if op.output.is_some() {
                    continue;
                }
                if self.call_is_return_target_artifact(block, op_idx)
                    || self.call_is_terminal_branchind_artifact(block, op_idx)
                    || self.callother_is_same_instruction_call_marker(block, op_idx)
                    || self.callother_is_guarded_trap_marker(block, op_idx)
                {
                    continue;
                }
                if !self.call_result_is_observed(block, op_idx) {
                    continue;
                }
                let resolved_block_idx = self.lowering_block_index(block);
                let op_owned = op.clone();
                let site = LoweringSite {
                    block_idx: resolved_block_idx,
                    op_idx,
                };
                self.ensure_call_result_binding(site, &op_owned);
            }
        }
    }
}
