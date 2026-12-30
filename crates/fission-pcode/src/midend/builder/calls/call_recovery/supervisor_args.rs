//! The registers a supervisor call hands to the kernel.
//!
//! `syscall` lifts to a user operation that names none of the registers the
//! kernel reads. What each one holds is found as an ordinary call's arguments
//! are: from the writes that reach the call with nothing overwriting the
//! register in between. No declaration says how many the call takes.

use super::passed_through::{is_argument_definition, overlaps};
use super::*;
use std::collections::BTreeSet;

/// What a register holds where the kernel reads it.
enum Held {
    /// The value parameter `slot` arrived with, on every path.
    Parameter(usize),
    /// What these writes left, or on some path what the register held when
    /// the function was entered.
    Written {
        writes: Vec<LoweringSite>,
        reaches_entry: bool,
    },
}

struct SupervisorArgument {
    register: Varnode,
    held: Held,
}

impl<'a> PreviewBuilder<'a> {
    /// The call number and arguments of the supervisor call at `site`, or
    /// None when `site` is not one or its call number is not known to be this
    /// function's.
    ///
    /// A register that merges values no emitted variable carries prints the
    /// marker an ordinary call prints for it. Its entry value alone is what
    /// it holds on the paths that did not write it, and only there.
    pub(in crate::midend::builder) fn recover_supervisor_call_args(
        &mut self,
        site: LoweringSite,
    ) -> Result<Option<Vec<PreHirExpr>>, MlilPreviewError> {
        let arguments = self.supervisor_call_arguments(site);
        let mut args = Vec::with_capacity(arguments.len());
        for SupervisorArgument { register, held } in arguments {
            let value = match held {
                Held::Parameter(slot) => Some(PreHirExpr::Var(
                    self.ensure_register_param_binding(&register, slot),
                )),
                Held::Written {
                    writes,
                    reaches_entry,
                } => self.with_lowering_site(site, |this| {
                    this.written_supervisor_argument(&register, site, writes, reaches_entry)
                })?,
            };
            args.push(value.unwrap_or_else(|| unrecovered_argument(register.size)));
        }
        self.debug_call_recovery(&format!("supervisor_args={}", args.len()));
        Ok((!args.is_empty()).then_some(args))
    }

    /// The registers the supervisor call at `site` is given, each with what
    /// it holds there.
    ///
    /// Arguments take registers in order, so the list stops at the first one
    /// that holds nothing of this function or its caller. Up to there, a
    /// register nothing wrote is an argument only below one that was loaded
    /// for the call: `mov r10, rcx; mov eax, 9; syscall` passes the first
    /// three parameters on untouched, while `mov eax, 39; syscall` says
    /// nothing about them.
    fn supervisor_call_arguments(&self, site: LoweringSite) -> Vec<SupervisorArgument> {
        let Some(userop) = self
            .pcode
            .blocks
            .get(site.block_idx)
            .and_then(|block| block.ops.get(site.op_idx))
            .and_then(|op| self.supervisor_userop(op))
        else {
            return Vec::new();
        };
        let mut arguments: Vec<SupervisorArgument> = self
            .register_namer()
            .supervisor_call_argument_registers(userop)
            .into_iter()
            .map_while(|register| {
                let held = self.held_at_supervisor_call(&register, site)?;
                Some(SupervisorArgument { register, held })
            })
            .collect();
        let loaded = arguments
            .iter()
            .rposition(|argument| self.loaded_for_supervisor_call(argument))
            .map_or(0, |top| top + 1);
        let written = arguments[loaded..]
            .iter()
            .take_while(|argument| matches!(argument.held, Held::Written { .. }))
            .count();
        arguments.truncate(loaded + written);
        arguments
    }

    /// The user operation `op` enters the kernel by.
    fn supervisor_userop(&self, op: &PcodeOp) -> Option<&'a str> {
        if !super::super::super::init::op_is_supervisor_call(self.options, op) {
            return None;
        }
        let index = super::super::super::expr::callother_index(op.inputs.first()?)?;
        self.options
            .userops
            .get(&u32::try_from(index).ok()?)
            .map(String::as_str)
    }

    /// The slot of the parameter `register` carries into the function.
    fn incoming_parameter_slot(&self, register: &Varnode) -> Option<usize> {
        let slot = self.abi_state().param_slot_for_varnode(register)?;
        (!self.suppress_entry_register_params
            && self
                .declared_variadic_fixed_arity
                .is_none_or(|fixed| slot < fixed))
        .then_some(slot)
    }

    fn held_at_supervisor_call(&self, register: &Varnode, site: LoweringSite) -> Option<Held> {
        let (writes, reaches_entry) =
            self.collect_reaching_writes_until(register, site.block_idx, site.op_idx, &|op| {
                self.supervisor_argument_lost_at(register, op)
            })?;
        if !writes.is_empty() {
            return Some(Held::Written {
                writes,
                reaches_entry,
            });
        }
        self.incoming_parameter_slot(register)
            .filter(|_| reaches_entry)
            .map(Held::Parameter)
    }

    /// Whether `op` leaves `register` without the value it held: a call, a
    /// supervisor call that does not hand this register back, or a write of
    /// some of its bytes that is not a view of the register.
    fn supervisor_argument_lost_at(&self, register: &Varnode, op: &PcodeOp) -> bool {
        if op.output.as_ref().is_some_and(|output| {
            overlaps(output, register)
                && !Self::varnode_covers_or_aliases_register(output, register)
        }) {
            return true;
        }
        let kernel_clobbers = self
            .supervisor_userop(op)
            .map(|userop| {
                self.register_namer()
                    .supervisor_call_clobbered_registers(userop)
            })
            .filter(|clobbered| !clobbered.is_empty());
        match kernel_clobbers {
            Some(clobbered) => clobbered.iter().any(|lost| overlaps(lost, register)),
            None => self.call_clobbers_register_varnode(register, op),
        }
    }

    /// Whether the register was loaded for this call: a write that reaches it
    /// puts a value there that nothing else in the function reads.
    fn loaded_for_supervisor_call(&self, argument: &SupervisorArgument) -> bool {
        let Held::Written { writes, .. } = &argument.held else {
            return false;
        };
        writes
            .iter()
            .any(|&write| self.write_is_read_by_no_operation(&argument.register, write))
    }

    /// A call the value reaches might read it, so it counts as a read, and so
    /// does leaving the function other than by returning.
    fn write_is_read_by_no_operation(&self, register: &Varnode, write: LoweringSite) -> bool {
        const MAX_BLOCKS: usize = 64;
        let writer = &self.pcode.blocks[write.block_idx].ops;
        if !is_argument_definition(writer, write.op_idx) {
            return false;
        }
        let address = writer[write.op_idx].address;
        let mut seen = BTreeSet::new();
        let mut work = vec![(write.block_idx, write.op_idx + 1)];
        while let Some((block_idx, start)) = work.pop() {
            let ops = &self.pcode_block(block_idx).ops;
            let mut replaced = false;
            for op in &ops[start..] {
                // A write's own instruction reads it back to set flags.
                if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                    || (op.address != address
                        && op.inputs.iter().any(|read| overlaps(read, register)))
                {
                    return false;
                }
                if op.output.as_ref().is_some_and(|output| {
                    output.size >= register.size && overlaps(output, register)
                }) {
                    replaced = true;
                    break;
                }
            }
            if replaced {
                continue;
            }
            let successors = self
                .successors
                .get(block_idx)
                .map_or(&[][..], Vec::as_slice);
            if successors.is_empty() && ops.last().is_none_or(|op| op.opcode != PcodeOpcode::Return)
            {
                return false;
            }
            for &successor in successors {
                if seen.insert(successor) {
                    work.push((successor, 0));
                }
            }
            if seen.len() > MAX_BLOCKS {
                return false;
            }
        }
        true
    }

    /// The value the `writes` of `register` leave at the supervisor call, or
    /// None when no expression is it on every path.
    fn written_supervisor_argument(
        &mut self,
        register: &Varnode,
        site: LoweringSite,
        writes: Vec<LoweringSite>,
        reaches_entry: bool,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        if let Some(expr) = self.ssa_emitted_read(register) {
            return Ok(Some(expr));
        }
        if !self.writes_leave_whole_register(register, site, &writes) {
            return Ok(None);
        }
        if reaches_entry {
            return Ok(self.promise_parameter_merge(register, site, writes));
        }
        if writes.len() == 1 {
            let expr = self.lower_varnode(register, &mut HashSet::default())?;
            return Ok(Some(self.normalize_recovered_call_arg(expr)));
        }
        Ok(self.recover_reaching_writes_arg(register, site.block_idx, writes))
    }

    /// Whether every byte of `register` was written: `mov dil, 3` leaves the
    /// upper bytes as they were. The call's own block may write the rest
    /// first (`xor eax, eax; mov al, 60`), which a read there puts together.
    fn writes_leave_whole_register(
        &self,
        register: &Varnode,
        site: LoweringSite,
        writes: &[LoweringSite],
    ) -> bool {
        let whole = |op: &PcodeOp| {
            op.output.as_ref().is_some_and(|output| {
                output.size >= register.size
                    && Self::varnode_covers_or_aliases_register(output, register)
            })
        };
        writes.iter().all(|write| {
            let ops = &self.pcode.blocks[write.block_idx].ops;
            whole(&ops[write.op_idx])
                || (write.block_idx == site.block_idx
                    && ops[..write.op_idx]
                        .iter()
                        .rev()
                        .take_while(|op| !self.supervisor_argument_lost_at(register, op))
                        .any(whole))
        })
    }

    /// The parameter variable that holds `register` at the call when its
    /// entry value merges there with `writes`, promised to have each of them
    /// emitted under it: the loop that advances a buffer after `write` is
    /// lowered after the call that reads it.
    fn promise_parameter_merge(
        &mut self,
        register: &Varnode,
        site: LoweringSite,
        writes: Vec<LoweringSite>,
    ) -> Option<PreHirExpr> {
        let slot = self.incoming_parameter_slot(register)?;
        let key = (site.block_idx, site.op_idx, slot);
        if !self.call_argument_merges.has_parameter_merges
            || !self.call_argument_merges.promises_allowed
            || self
                .call_argument_merges
                .refused_parameter_merges
                .contains(&key)
        {
            return None;
        }
        let name = self.ensure_register_param_binding(register, slot);
        self.call_argument_merges
            .parameter_merges
            .insert(key, (name.clone(), writes));
        Some(PreHirExpr::Var(name))
    }

    /// The promised parameter merges with a write that was not emitted under
    /// the parameter's variable: the call reads the entry value on a path
    /// that replaced it.
    pub(super) fn broken_parameter_merges(&self) -> BTreeSet<(usize, usize, usize)> {
        self.call_argument_merges
            .parameter_merges
            .iter()
            .filter(|(_, (name, writes))| {
                !writes.iter().all(|write| {
                    let op = &self.pcode.blocks[write.block_idx].ops[write.op_idx];
                    op.output.as_ref().is_some_and(|output| {
                        self.materialized_vns
                            .get(&MaterializedVarnodeKey::new(output, op))
                            == Some(name)
                    })
                })
            })
            .map(|(&key, _)| key)
            .collect()
    }

    /// Plan the merges a supervisor call reads as an exact call's are planned
    /// ([`Self::plan_exact_call_argument_merges`]).
    pub(super) fn plan_supervisor_call_argument_merges(
        &mut self,
        site: LoweringSite,
        groups: &mut Vec<Vec<LoweringSite>>,
    ) {
        for SupervisorArgument { register, held } in self.supervisor_call_arguments(site) {
            let Held::Written {
                writes,
                reaches_entry,
            } = held
            else {
                continue;
            };
            if reaches_entry {
                self.call_argument_merges.has_parameter_merges = true;
            } else if writes.len() >= 2
                && self.reaching_writes_need_a_merge_variable(&register, &writes, site.block_idx)
            {
                groups.push(writes);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PcodeBasicBlock;
    use crate::midend::orchestrate::builder_names::render_mlil_preview;
    use crate::midend::support::{RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID};

    const RAX: u64 = 0x00;
    const RCX: u64 = 0x08;
    const RDX: u64 = 0x10;
    const RSI: u64 = 0x30;
    const RDI: u64 = 0x38;
    const R8: u64 = 0x80;
    const R10: u64 = 0x90;

    type Op = (PcodeOpcode, Option<Varnode>, Vec<Varnode>);

    fn sized(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn register(offset: u64) -> Varnode {
        sized(offset, 8)
    }

    fn condition() -> Varnode {
        Varnode {
            space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
            ..sized(0x9000, 1)
        }
    }

    fn set(offset: u64, value: i64) -> Op {
        (
            PcodeOpcode::Copy,
            Some(register(offset)),
            vec![Varnode::constant(value, 8)],
        )
    }

    fn copy(to: u64, from: u64) -> Op {
        (PcodeOpcode::Copy, Some(register(to)), vec![register(from)])
    }

    fn call() -> Op {
        (PcodeOpcode::Call, None, vec![Varnode::constant(0x9000, 8)])
    }

    fn syscall() -> Op {
        (PcodeOpcode::CallOther, None, vec![Varnode::constant(5, 4)])
    }

    fn ret() -> Op {
        (PcodeOpcode::Return, None, vec![Varnode::constant(0, 8)])
    }

    fn branch(block: u64) -> Op {
        (
            PcodeOpcode::Branch,
            None,
            vec![Varnode::constant(0x1000 + block as i64 * 0x100, 8)],
        )
    }

    /// Go to `block` when `offset` is zero.
    fn branch_if_zero(offset: u64, block: u64) -> [Op; 2] {
        [
            (
                PcodeOpcode::IntEqual,
                Some(condition()),
                vec![register(offset), Varnode::constant(0, 8)],
            ),
            (
                PcodeOpcode::CBranch,
                None,
                vec![
                    Varnode::constant(0x1000 + block as i64 * 0x100, 8),
                    condition(),
                ],
            ),
        ]
    }

    /// Render the blocks, each with its successors, as one System V function.
    fn render(blocks: Vec<(Vec<Op>, Vec<u32>)>) -> String {
        let mut seq = 0;
        let blocks = (0u32..)
            .zip(blocks)
            .map(|(index, (ops, successors))| {
                let start = 0x1000 + u64::from(index) * 0x100;
                let ops = (0u64..)
                    .zip(ops)
                    .map(|(at, (opcode, output, inputs))| {
                        seq += 1;
                        PcodeOp {
                            seq_num: seq,
                            opcode,
                            address: start + at * 4,
                            output,
                            inputs,
                            asm_mnemonic: None,
                        }
                    })
                    .collect();
                PcodeBasicBlock {
                    index,
                    start_address: start,
                    successors,
                    ops,
                }
            })
            .collect();
        let mut options = MlilPreviewOptions {
            is_64bit: true,
            pointer_size: 8,
            format: "ELF64".to_string(),
            calling_convention: CallingConvention::SystemVAmd64,
            sections: vec![(0x1000, 0x2000)],
            ..Default::default()
        };
        crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
        options.userops.insert(5, "syscall".to_string());
        render_mlil_preview(&PcodeFunction { blocks }, "enters", 0x1000, &options).expect("render")
    }

    #[test]
    fn a_register_one_path_writes_is_not_printed_as_its_entry_value() {
        // if (rdi) rsi = f(); write(1, rsi, 3);
        let code = render(vec![
            (branch_if_zero(RDI, 2).to_vec(), vec![2, 1]),
            (vec![call(), copy(RSI, RAX)], vec![2]),
            (
                vec![set(RAX, 1), set(RDI, 1), set(RDX, 3), syscall(), ret()],
                vec![],
            ),
        ]);
        assert!(
            code.contains("syscall(1, 1, UNRECOVERED_ARG(), 3)"),
            "{code}"
        );
    }

    #[test]
    fn writes_on_every_path_reach_the_call_through_one_variable() {
        // rsi = rdi ? rdx + 8 : 77
        let code = render(vec![
            (branch_if_zero(RDI, 2).to_vec(), vec![2, 1]),
            (
                vec![
                    (
                        PcodeOpcode::IntAdd,
                        Some(register(RSI)),
                        vec![register(RDX), Varnode::constant(8, 8)],
                    ),
                    branch(3),
                ],
                vec![3],
            ),
            (vec![set(RSI, 77)], vec![3]),
            (
                vec![set(RAX, 1), set(RDI, 1), set(RDX, 3), syscall(), ret()],
                vec![],
            ),
        ]);
        let argument = code
            .split_once("syscall(1, 1, ")
            .and_then(|(_, rest)| rest.split_once(", 3)"))
            .map(|(argument, _)| argument)
            .unwrap_or_else(|| panic!("{code}"));
        assert!(
            code.contains(&format!("{argument} = 77;")) || argument.contains('?'),
            "{code}"
        );
        assert!(!argument.contains("param_2"), "{code}");
    }

    #[test]
    fn a_register_a_loop_advances_is_its_parameter() {
        // do { write(1, rsi, 3); rsi += 3; } while (!r8);
        let code = render(vec![
            (vec![set(RDX, 3)], vec![1]),
            (vec![set(RAX, 1), set(RDI, 1), syscall()], vec![2]),
            (
                [
                    vec![(
                        PcodeOpcode::IntAdd,
                        Some(register(RSI)),
                        vec![register(RSI), Varnode::constant(3, 8)],
                    )],
                    branch_if_zero(R8, 1).to_vec(),
                ]
                .concat(),
                vec![1, 3],
            ),
            (vec![ret()], vec![]),
        ]);
        assert!(code.contains("syscall(1, 1, param_2, "), "{code}");
        assert!(code.contains("param_2 += "), "{code}");
    }

    #[test]
    fn a_loop_back_to_the_first_block_also_brings_the_entry_value() {
        // do { close(rdi); rdi = rsi; } while (!rdx);
        let code = render(vec![
            (vec![set(RAX, 3), syscall(), branch(1)], vec![1]),
            (
                [vec![copy(RDI, RSI)], branch_if_zero(RDX, 0).to_vec()].concat(),
                vec![0, 2],
            ),
            (vec![ret()], vec![]),
        ]);
        assert!(!code.contains("syscall(3, param_2)"), "{code}");
        assert!(
            code.contains("syscall(3, UNRECOVERED_ARG())")
                || (code.contains("syscall(3, param_1)") && code.contains("param_1 = param_2")),
            "{code}"
        );
    }

    #[test]
    fn a_register_an_earlier_call_clobbered_is_no_argument() {
        let code = render(vec![(
            vec![
                set(RDI, 3),
                set(RSI, 5),
                call(),
                set(RAX, 39),
                syscall(),
                ret(),
            ],
            vec![],
        )]);
        assert!(code.contains("syscall(39)"), "{code}");
    }

    #[test]
    fn an_earlier_supervisor_call_hands_its_arguments_back() {
        let code = render(vec![(
            vec![
                set(RAX, 1),
                set(RDI, 1),
                set(RSI, 77),
                set(RDX, 3),
                syscall(),
                set(RAX, 1),
                set(RDI, 2),
                syscall(),
                ret(),
            ],
            vec![],
        )]);
        assert!(code.contains("syscall(1, 1, 77, 3)"), "{code}");
        assert!(code.contains("syscall(1, 2, 77, 3)"), "{code}");
    }

    #[test]
    fn untouched_registers_below_a_loaded_one_are_arguments() {
        let code = render(vec![(
            vec![copy(R10, RCX), set(RAX, 9), syscall(), ret()],
            vec![],
        )]);
        assert!(
            code.contains("syscall(9, param_1, param_2, param_3, param_4)"),
            "{code}"
        );
    }

    #[test]
    fn a_register_another_operation_reads_is_not_loaded_for_the_call() {
        // `rdx` is set early for the call after `getpid`.
        let code = render(vec![(
            vec![set(RDX, 3), set(RAX, 39), syscall(), call(), ret()],
            vec![],
        )]);
        assert!(code.contains("syscall(39)"), "{code}");
    }

    #[test]
    fn a_byte_of_a_register_is_not_the_register() {
        let code = render(vec![(
            vec![
                (
                    PcodeOpcode::Copy,
                    Some(sized(RDI, 1)),
                    vec![Varnode::constant(3, 1)],
                ),
                set(RAX, 60),
                syscall(),
                ret(),
            ],
            vec![],
        )]);
        assert!(code.contains("syscall(60, UNRECOVERED_ARG())"), "{code}");
    }
}
