use super::Emulator;
use super::types::{MAX_SYMBOLIC_STDIN_BYTES, MAX_TAINT_MARKED_BYTES};

/// Taint inputs captured before the interpreter mutates output varnodes.
#[derive(Debug, Clone)]
pub(crate) struct TaintOpSnapshot {
    inputs: Vec<Vec<u32>>,
    loaded_bytes: Vec<Option<u32>>,
}

impl TaintOpSnapshot {
    /// Whether any input past the first (for `CALLOTHER`, the userop id) carried taint.
    pub(crate) fn any_argument_tainted(&self) -> bool {
        self.inputs.iter().skip(1).any(|bytes| !bytes.is_empty())
    }
}

impl Emulator {
    /// Declare a range of guest memory as untrusted input.
    ///
    /// Turns the shadow layer on if it is off: marking a source and then not
    /// propagating it would report nothing and look like a clean run, which is
    /// the worst answer available. Honors [`MAX_TAINT_MARKED_BYTES`] and checked
    /// guest-width address bounds.
    pub fn taint_range(&mut self, addr: u64, len: u64, label: impl Into<String>) {
        if !matches!(self.shadow_mode, crate::observe::ShadowMode::Taint) {
            self.set_shadow_mode(crate::observe::ShadowMode::Taint);
        }
        let budget = MAX_TAINT_MARKED_BYTES.saturating_sub(self.taint_marked_bytes);
        let span = crate::pcode::page_map::guest_addr_span(addr, self.state.page_map.is_64bit);
        let to_mark = len.min(budget).min(span);
        if to_mark == 0 {
            return;
        }
        let set = self.taint.add_source(crate::taint::TaintSource {
            label: label.into(),
            pc: self.pc,
            addr,
            len: to_mark,
        });
        let ram = self.state.ram_space();
        let mut marked = 0u64;
        for i in 0..to_mark {
            let Some(at) = addr.checked_add(i) else {
                break;
            };
            self.state.set_shadow_memory(ram, at, set);
            marked += 1;
        }
        self.taint_marked_bytes = self.taint_marked_bytes.saturating_add(marked);
    }

    /// Mark transferred stdin bytes in symbolic shadow memory (when not in
    /// pure taint mode, which owns shadow slots via [`Self::taint_range`]),
    /// honoring [`MAX_SYMBOLIC_STDIN_BYTES`] and guest address bounds. Each
    /// byte's variable is named `{prefix}_{address}`.
    pub(crate) fn mark_symbolic_stdin_range(&mut self, addr: u64, len: usize, prefix: &str) {
        if matches!(self.shadow_mode, crate::observe::ShadowMode::Taint) || len == 0 {
            return;
        }
        let budget = MAX_SYMBOLIC_STDIN_BYTES.saturating_sub(self.symbolic_stdin_bytes);
        let span = usize::try_from(crate::pcode::page_map::guest_addr_span(
            addr,
            self.state.page_map.is_64bit,
        ))
        .unwrap_or(usize::MAX);
        let to_mark = len.min(budget).min(span);
        if to_mark == 0 {
            return;
        }
        let ram = self.state.ram_space();
        let mut marked = 0usize;
        for i in 0..to_mark {
            let Some(at) = addr.checked_add(i as u64) else {
                break;
            };
            let position = self.symbolic_stdin_bytes.saturating_add(i);
            let node =
                self.symbolic_stdin
                    .variable(&mut self.solver, position, format!("{prefix}_{at}"));
            self.state.set_shadow_memory(ram, at, node);
            marked += 1;
        }
        self.symbolic_stdin_bytes = self.symbolic_stdin_bytes.saturating_add(marked);
    }

    /// The taint set on a register's first byte, if any.
    ///
    /// First byte, not all of them: a tainted value reaching a sink is the
    /// finding, and a register whose low byte is clean while a higher one is
    /// tainted is still a tainted register.
    pub fn register_taint(&mut self, name: &str) -> Option<u32> {
        let (space_id, offset, size) = self
            .register_map
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)?;
        (0..u64::from(size).min(8)).find_map(|i| self.state.get_shadow_memory(space_id, offset + i))
    }

    pub(crate) fn snapshot_taint_op(
        &self,
        op: &fission_pcode_ir::ir::PcodeOp,
        memory_address: Option<(u64, u64)>,
    ) -> Option<TaintOpSnapshot> {
        if !matches!(self.shadow_mode, crate::observe::ShadowMode::Taint) {
            return None;
        }
        let inputs = op
            .inputs
            .iter()
            .map(|input| {
                if input.is_constant {
                    Vec::new()
                } else {
                    (0..u64::from(input.size).min(64))
                        .filter_map(|byte| {
                            self.state
                                .get_shadow_memory(input.space_id, input.offset + byte)
                        })
                        .collect()
                }
            })
            .collect();
        let loaded_bytes = if op.opcode == fission_pcode_ir::ir::PcodeOpcode::Load {
            if let (Some((space, address)), Some(output)) = (memory_address, op.output.as_ref()) {
                (0..u64::from(output.size).min(64))
                    .map(|offset| self.state.get_shadow_memory(space, address + offset))
                    .collect()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        Some(TaintOpSnapshot {
            inputs,
            loaded_bytes,
        })
    }

    /// Start an implicit-flow scope only when the predicate is tainted and a
    /// bounded intraprocedural CFG proof identifies a concrete join.
    pub(crate) fn note_tainted_conditional_branch(
        &mut self,
        branch_pc: u64,
        condition_space: u64,
        condition_offset: u64,
        taken_pc: u64,
        fallthrough_pc: u64,
    ) {
        if !matches!(self.shadow_mode, crate::observe::ShadowMode::Taint)
            || taken_pc == fallthrough_pc
        {
            return;
        }
        let Some(predicate_set) = self
            .state
            .get_shadow_memory(condition_space, condition_offset)
        else {
            return;
        };
        let key = (branch_pc, taken_pc, fallthrough_pc);
        let join_pc = self
            .control_reconvergence_cache
            .get(&key)
            .copied()
            .unwrap_or_else(|| {
                let join = crate::control_flow::conditional_reconvergence(
                    &self.binary,
                    &self.state,
                    &self.sleigh,
                    self.decode_context,
                    branch_pc,
                    taken_pc,
                    fallthrough_pc,
                );
                if self.control_reconvergence_cache.len() >= 4096 {
                    self.control_reconvergence_cache.clear();
                }
                self.control_reconvergence_cache.insert(key, join);
                join
            });
        if let Some(join_pc) = join_pc {
            self.taint
                .begin_control_scope(branch_pc, join_pc, predicate_set);
        }
    }

    /// Propagate direct-data and active control provenance through this p-code operation.
    pub(crate) fn apply_taint_to_op_with_snapshot(
        &mut self,
        op: &fission_pcode_ir::ir::PcodeOp,
        memory_address: Option<(u64, u64)>,
        snapshot: Option<&TaintOpSnapshot>,
    ) {
        if !matches!(self.shadow_mode, crate::observe::ShadowMode::Taint) {
            return;
        }

        use fission_pcode_ir::ir::PcodeOpcode;
        if op.opcode == PcodeOpcode::CBranch {
            return;
        }

        if let Some(snapshot) = snapshot {
            self.apply_interpreter_taint_snapshot(op, memory_address, snapshot);
            return;
        }

        let input_sets = op
            .inputs
            .iter()
            .flat_map(|input| {
                (0..if input.is_constant {
                    0
                } else {
                    u64::from(input.size).min(64)
                })
                    .filter_map(|byte| {
                        self.state
                            .get_shadow_memory(input.space_id, input.offset + byte)
                    })
            })
            .collect::<Vec<_>>();
        let mut data_set = None;
        let mut control_set = self.taint.active_control_set();
        for input_set in input_sets {
            if let Some(projected) = self.taint.data_projection(input_set) {
                data_set = self.taint.union(data_set, Some(projected));
            }
            if let Some(projected) = self.taint.control_projection(input_set) {
                control_set = self.taint.union(control_set, Some(projected));
            }
        }

        match op.opcode {
            PcodeOpcode::Load => {
                let Some(out) = op.output.as_ref() else {
                    return;
                };
                let Some((space, addr)) = memory_address else {
                    return;
                };
                for offset in 0..u64::from(out.size).min(64) {
                    let memory_set = self.state.get_shadow_memory(space, addr + offset);
                    let memory_data = memory_set.and_then(|set| self.taint.data_projection(set));
                    let memory_control =
                        memory_set.and_then(|set| self.taint.control_projection(set));
                    let output_data = self
                        .state
                        .get_shadow_memory(out.space_id, out.offset + offset)
                        .and_then(|set| self.taint.data_projection(set));
                    let output_control = self
                        .state
                        .get_shadow_memory(out.space_id, out.offset + offset)
                        .and_then(|set| self.taint.control_projection(set));
                    let direct = self.taint.union(data_set, memory_data);
                    let direct = self.taint.union(direct, output_data);
                    let implicit = self.taint.union(control_set, memory_control);
                    let implicit = self.taint.union(implicit, output_control);
                    let propagated = self.taint.union(direct, implicit);
                    self.set_taint_shadow_byte(out.space_id, out.offset + offset, propagated);
                }
            }
            PcodeOpcode::Store => {
                let Some((space, addr)) = memory_address else {
                    return;
                };
                for offset in 0..u64::from(op.inputs.get(2).map_or(0, |input| input.size)).min(64) {
                    let value_set = self.state.get_shadow_memory(space, addr + offset);
                    let value_data = value_set.and_then(|set| self.taint.data_projection(set));
                    let value_control =
                        value_set.and_then(|set| self.taint.control_projection(set));
                    let direct = self.taint.union(data_set, value_data);
                    let implicit = self.taint.union(control_set, value_control);
                    let propagated = self.taint.union(direct, implicit);
                    self.set_taint_shadow_byte(space, addr + offset, propagated);
                }
                self.invalidate_control_reconvergence_for_write(
                    space,
                    addr,
                    op.inputs[2].size as u64,
                );
            }
            _ => {
                if let Some(out) = op.output.as_ref().filter(|output| !output.is_constant) {
                    let propagated = self.taint.union(data_set, control_set);
                    for offset in 0..u64::from(out.size).min(64) {
                        self.set_taint_shadow_byte(out.space_id, out.offset + offset, propagated);
                    }
                }
            }
        }
    }

    fn apply_interpreter_taint_snapshot(
        &mut self,
        op: &fission_pcode_ir::ir::PcodeOp,
        memory_address: Option<(u64, u64)>,
        snapshot: &TaintOpSnapshot,
    ) {
        use fission_pcode_ir::ir::PcodeOpcode;

        let mut data = None;
        let mut control = self.taint.active_control_set();
        for set in snapshot.inputs.iter().flatten().copied() {
            let direct = self.taint.data_projection(set);
            data = self.taint.union(data, direct);
            let implicit = self.taint.control_projection(set);
            control = self.taint.union(control, implicit);
        }

        match op.opcode {
            PcodeOpcode::Store => {
                if let Some((space, address)) = memory_address {
                    let propagated = self.taint.union(data, control);
                    let size = u64::from(op.inputs.get(2).map_or(0, |input| input.size)).min(64);
                    for offset in 0..size {
                        self.set_taint_shadow_byte(space, address + offset, propagated);
                    }
                    self.invalidate_control_reconvergence_for_write(space, address, size);
                }
            }
            PcodeOpcode::Load => {
                let Some(output) = op.output.as_ref().filter(|output| !output.is_constant) else {
                    return;
                };
                for offset in 0..u64::from(output.size).min(64) {
                    let memory_set = snapshot
                        .loaded_bytes
                        .get(offset as usize)
                        .copied()
                        .flatten();
                    let memory_data = memory_set.and_then(|set| self.taint.data_projection(set));
                    let memory_control =
                        memory_set.and_then(|set| self.taint.control_projection(set));
                    let byte_data = self.taint.union(data, memory_data);
                    let byte_control = self.taint.union(control, memory_control);
                    let propagated = self.taint.union(byte_data, byte_control);
                    self.set_taint_shadow_byte(output.space_id, output.offset + offset, propagated);
                }
            }
            _ => {
                if let Some(output) = op.output.as_ref().filter(|output| !output.is_constant) {
                    let propagated = self.taint.union(data, control);
                    for offset in 0..u64::from(output.size).min(64) {
                        self.set_taint_shadow_byte(
                            output.space_id,
                            output.offset + offset,
                            propagated,
                        );
                    }
                }
            }
        }
    }

    fn set_taint_shadow_byte(&mut self, space: u64, offset: u64, set: Option<u32>) {
        if let Some(set) = set {
            self.state.set_shadow_memory(space, offset, set);
        } else {
            self.state.clear_shadow_memory(space, offset);
        }
    }

    pub(crate) fn invalidate_control_reconvergence_for_write(
        &mut self,
        space: u64,
        address: u64,
        size: u64,
    ) {
        if space != self.state.ram_space() || size == 0 {
            return;
        }
        let write_end = address.saturating_add(size);
        let touches_code = self.binary.inner().sections.iter().any(|section| {
            if !section.is_executable {
                return false;
            }
            let section_end = section
                .virtual_address
                .saturating_add(section.virtual_size.max(section.file_size));
            address < section_end && section.virtual_address < write_end
        });
        if touches_code {
            self.control_reconvergence_cache.clear();
        }
    }
}

impl Emulator {
    /// Taint source labels on a register's bytes, sorted and deduplicated.
    pub fn register_taint_labels(&mut self, name: &str) -> Vec<String> {
        match self.register_taint(name) {
            Some(set) => {
                let mut labels = self.taint.labels(set);
                labels.sort();
                labels.dedup();
                labels
            }
            None => Vec::new(),
        }
    }

    /// Taint source labels on `[addr, addr + len)` in RAM, sorted and
    /// deduplicated. Reads shadow state only; unmapped bytes are clean.
    pub fn memory_taint_labels(&self, addr: u64, len: u64) -> Vec<String> {
        let ram = self.state.ram_space();
        let mut sets = std::collections::BTreeSet::new();
        for offset in 0..len {
            if let Some(at) = addr.checked_add(offset)
                && let Some(set) = self.state.get_shadow_memory(ram, at)
            {
                sets.insert(set);
            }
        }
        let mut labels = Vec::new();
        for set in sets {
            labels.extend(self.taint.labels(set));
        }
        labels.sort();
        labels.dedup();
        labels
    }
}
