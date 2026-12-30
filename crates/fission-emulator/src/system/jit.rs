//! Opt-in bridge wiring `fission-jit` into `fission-emulator` (ADR 0044).
//!
//! Keeps `fission-emulator` **100% `#![forbid(unsafe_code)]`** even when built
//! with `--features jit`: all W^X executable-memory management and native
//! dispatch live inside `fission-jit`'s safe [`JitEngine`] facade.
//!
//! Strictly bypassed whenever shadow/concolic mode or observers are active.

use std::collections::HashMap;

use fission_jit::context::{MAX_JIT_REGS, MAX_JIT_UNIQUES};
use fission_jit::{JitContext, JitEngine, JitEngineError, JitExitReason};
use fission_pcode_ir::ir::{PcodeOp, Varnode};

use crate::pcode::eval::Evaluator;
use crate::pcode::state::MachineState;

/// Compact sparse SLEIGH `unique` offsets (e.g. `0x10800`) into `0, 8, 16, ...`
/// so real lifted blocks fit inside `JitContext::uniques[0..MAX_JIT_UNIQUES]`.
/// Returns `(remapped_ops, compact_slot -> original_offset)`.
pub fn remap_unique_slots(unique_space: u64, ops: &[PcodeOp]) -> (Vec<PcodeOp>, Vec<u64>) {
    let mut map: HashMap<u64, u64> = HashMap::new();
    let mut reverse: Vec<u64> = Vec::new();
    let mut remapped = Vec::with_capacity(ops.len());

    let mut rewrite = |vn: &Varnode| -> Varnode {
        if vn.is_constant || vn.space_id != unique_space {
            return vn.clone();
        }
        let compact = if let Some(&slot) = map.get(&vn.offset) {
            slot
        } else if reverse.len() < MAX_JIT_UNIQUES {
            let slot = (reverse.len() * 8) as u64;
            map.insert(vn.offset, slot);
            reverse.push(vn.offset);
            slot
        } else {
            return vn.clone();
        };
        Varnode {
            space_id: vn.space_id,
            offset: compact,
            size: vn.size,
            is_constant: false,
            constant_val: 0,
        }
    };

    for op in ops {
        let inputs = op.inputs.iter().map(&mut rewrite).collect();
        let output = op.output.as_ref().map(&mut rewrite);
        remapped.push(PcodeOp {
            opcode: op.opcode,
            inputs,
            output,
            address: op.address,
            seq_num: op.seq_num,
            asm_mnemonic: op.asm_mnemonic.clone(),
        });
    }
    (remapped, reverse)
}

/// Per-vCPU opt-in JIT session paired with `fission-emulator`'s [`MachineState`].
pub struct JitSession {
    pub engine: JitEngine,
    pub hot_threshold: u32,
    hit_counts: HashMap<u64, u32>,
    reg_space: u64,
    unique_space: u64,
    unique_maps: HashMap<u64, Vec<u64>>,
    /// Cached `(fallthrough_pc, insn_count)` per compiled TB so hot loops skip SLEIGH re-lifting.
    tb_meta: HashMap<u64, (u64, u64)>,
    pub fallback_exits: u64,
    pub budget_exits: u64,
    pub branch_exits: u64,
    pub hybrid_ops_jit: u64,
    pub hybrid_ops_fallback: u64,
    pub relifts_skipped: u64,
}

impl JitSession {
    /// Construct a JIT session whose space IDs match `state` dynamically.
    pub fn from_machine_state(
        state: &MachineState,
        slab_bytes: usize,
        hot_threshold: u32,
    ) -> Result<Self, JitEngineError> {
        let reg_space = state.register_space();
        let unique_space = state.unique_space();
        let ram_space = state.ram_space();
        Ok(Self {
            engine: JitEngine::new(slab_bytes, reg_space, unique_space, ram_space)?,
            hot_threshold: hot_threshold.max(1),
            hit_counts: HashMap::new(),
            reg_space,
            unique_space,
            unique_maps: HashMap::new(),
            tb_meta: HashMap::new(),
            fallback_exits: 0,
            budget_exits: 0,
            branch_exits: 0,
            hybrid_ops_jit: 0,
            hybrid_ops_fallback: 0,
            relifts_skipped: 0,
        })
    }

    /// ADR 0044 safety gate: JIT runs only in pure concrete mode with no observers.
    #[inline]
    pub const fn can_accelerate(shadow_off: bool, observers_empty: bool) -> bool {
        shadow_off && observers_empty
    }

    /// Increment execution counter for `guest_pc` and return `true` once it reaches
    /// [`Self::hot_threshold`].
    pub fn record_hit(&mut self, guest_pc: u64) -> bool {
        let count = self.hit_counts.entry(guest_pc).or_insert(0);
        *count = count.saturating_add(1);
        *count >= self.hot_threshold
    }

    /// Copy the first [`MAX_JIT_REGS`] 8-byte register slots from `state` into `ctx`.
    pub fn sync_regs_to_ctx(&self, state: &mut MachineState, ctx: &mut JitContext) {
        for i in 0..MAX_JIT_REGS {
            ctx.regs[i] = state
                .read_space_u64(self.reg_space, (i * 8) as u64, 8)
                .unwrap_or(0);
        }
    }

    /// Copy the first [`MAX_JIT_REGS`] 8-byte register slots from `ctx` back into `state`.
    pub fn sync_ctx_to_regs(&self, ctx: &JitContext, state: &mut MachineState) {
        for i in 0..MAX_JIT_REGS {
            let _ = state.write_space(self.reg_space, (i * 8) as u64, &ctx.regs[i].to_le_bytes());
        }
    }

    /// Compile and run one translation block against `state`, updating exit stats.
    /// Automatically compacts sparse SLEIGH `unique` offsets and restores them
    /// into `state` on `Fallback` so hybrid interpreter resumption stays exact.
    /// Returns `(exit_reason, next_pc, exit_op_index, cycles_consumed)`.
    pub fn execute_block_with_cost(
        &mut self,
        state: &mut MachineState,
        entry_pc: u64,
        ops: &[PcodeOp],
        fallthrough_pc: u64,
        cycle_cost: i32,
        cycle_budget: i64,
    ) -> Result<(JitExitReason, u64, u32, u64), JitEngineError> {
        if !self.engine.has_block(entry_pc) {
            let (remapped, reverse) = remap_unique_slots(self.unique_space, ops);
            let cost = cycle_cost.max(1);
            self.engine
                .compile_and_install(entry_pc, &remapped, fallthrough_pc, cost)?;
            self.unique_maps.insert(entry_pc, reverse);
        }
        let mut ctx = JitContext::new();
        ctx.remaining_cycles = cycle_budget;
        self.sync_regs_to_ctx(state, &mut ctx);
        let reason = self.engine.run_block(entry_pc, &mut ctx)?;
        self.sync_ctx_to_regs(&ctx, state);
        if reason == JitExitReason::Fallback
            && let Some(reverse) = self.unique_maps.get(&entry_pc)
        {
            for (slot, &orig_off) in reverse.iter().enumerate() {
                let _ = state.write_space(
                    self.unique_space,
                    orig_off,
                    &ctx.uniques[slot].to_le_bytes(),
                );
            }
        }
        match reason {
            JitExitReason::Fallback => self.fallback_exits += 1,
            JitExitReason::BudgetExhausted => self.budget_exits += 1,
            JitExitReason::Branch | JitExitReason::Indirect => self.branch_exits += 1,
        }
        let consumed = cycle_budget.saturating_sub(ctx.remaining_cycles).max(0) as u64;
        Ok((reason, ctx.exit_pc, ctx.exit_op_index, consumed))
    }

    /// Compile and run one translation block against `state`, updating exit stats.
    /// Automatically compacts sparse SLEIGH `unique` offsets and restores them
    /// into `state` on `Fallback` so hybrid interpreter resumption stays exact.
    /// Returns `(exit_reason, next_pc, exit_op_index)`.
    pub fn execute_block(
        &mut self,
        state: &mut MachineState,
        entry_pc: u64,
        ops: &[PcodeOp],
        fallthrough_pc: u64,
        cycle_budget: i64,
    ) -> Result<(JitExitReason, u64, u32), JitEngineError> {
        let cost = ops.len().max(1) as i32;
        let (reason, next_pc, op_idx, _) =
            self.execute_block_with_cost(state, entry_pc, ops, fallthrough_pc, cost, cycle_budget)?;
        Ok((reason, next_pc, op_idx))
    }

    /// Execute a block using the ADR 0044 hybrid contract with an explicit
    /// per-block cycle cost (e.g. architectural instruction count).
    /// Returns `(next_pc, cycles_consumed, exit_reason)`.
    pub fn execute_block_hybrid_with_cost(
        &mut self,
        state: &mut MachineState,
        entry_pc: u64,
        ops: &[PcodeOp],
        fallthrough_pc: u64,
        cycle_cost: i32,
        cycle_budget: i64,
    ) -> Result<(u64, u64, JitExitReason), JitEngineError> {
        let (reason, next_pc, op_idx, consumed) = self.execute_block_with_cost(
            state,
            entry_pc,
            ops,
            fallthrough_pc,
            cycle_cost,
            cycle_budget,
        )?;
        if reason == JitExitReason::Fallback {
            let start = (op_idx as usize).min(ops.len());
            self.hybrid_ops_jit += start as u64;
            self.hybrid_ops_fallback += (ops.len() - start) as u64;
            let mut solver = fission_solver::Solver::new();
            let mut eval = Evaluator::new(state, &mut solver);
            for op in &ops[start..] {
                if eval.step(op).is_err() {
                    break;
                }
            }
            Ok((fallthrough_pc, cycle_cost.max(1) as u64, reason))
        } else {
            self.hybrid_ops_jit += ops.len() as u64;
            Ok((next_pc, consumed, reason))
        }
    }

    /// Execute a block using the ADR 0044 hybrid contract: run the compiled
    /// prefix on `fission-jit`, and on `Fallback` resume cleanly on the
    /// reference [`Evaluator`] from `exit_op_index`.
    pub fn execute_block_hybrid(
        &mut self,
        state: &mut MachineState,
        entry_pc: u64,
        ops: &[PcodeOp],
        fallthrough_pc: u64,
        cycle_budget: i64,
    ) -> Result<u64, JitEngineError> {
        let cost = ops.len().max(1) as i32;
        let (next_pc, _, _) = self.execute_block_hybrid_with_cost(
            state,
            entry_pc,
            ops,
            fallthrough_pc,
            cost,
            cycle_budget,
        )?;
        Ok(next_pc)
    }

    /// Record `(fallthrough_pc, insn_count)` for an installed translation block.
    pub fn record_tb_meta(&mut self, entry_pc: u64, fallthrough_pc: u64, insn_count: u64) {
        self.tb_meta.insert(entry_pc, (fallthrough_pc, insn_count));
    }

    /// Execute an already-compiled TB (including direct self-loops and chained
    /// successor TBs) without re-lifting guest bytes through SLEIGH.
    /// Returns `Some((exit_pc, cycles_consumed))` whenever at least one TB ran.
    pub fn try_run_cached_tb(
        &mut self,
        state: &mut MachineState,
        entry_pc: u64,
        cycle_budget: i64,
    ) -> Result<Option<(u64, u64)>, JitEngineError> {
        if !self.tb_meta.contains_key(&entry_pc) {
            return Ok(None);
        }
        if !self.engine.has_block(entry_pc) {
            self.tb_meta.remove(&entry_pc);
            return Ok(None);
        }
        let mut ctx = JitContext::new();
        ctx.remaining_cycles = cycle_budget;
        self.sync_regs_to_ctx(state, &mut ctx);
        let reason = self.engine.run_block(entry_pc, &mut ctx)?;
        self.sync_ctx_to_regs(&ctx, state);
        let consumed = cycle_budget.saturating_sub(ctx.remaining_cycles).max(0) as u64;
        if reason == JitExitReason::Fallback || consumed == 0 {
            if reason == JitExitReason::Fallback {
                self.fallback_exits += 1;
            } else {
                self.budget_exits += 1;
            }
            return Ok(None);
        }
        if reason == JitExitReason::BudgetExhausted {
            self.budget_exits += 1;
        } else {
            self.branch_exits += 1;
        }
        self.relifts_skipped = self.relifts_skipped.saturating_add(1);
        Ok(Some((ctx.exit_pc, consumed)))
    }

    /// Flush all compiled blocks, IBTC pointers, SoftTLB entries, and hit counts
    /// (e.g., on `CR3` switch or self-modifying code invalidation).
    pub fn flush_all(&mut self) -> Result<(), JitEngineError> {
        self.hit_counts.clear();
        self.unique_maps.clear();
        self.tb_meta.clear();
        self.engine.flush_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcode::eval::Evaluator;
    use fission_pcode_ir::ir::{PcodeOpcode, Varnode};

    fn make_op(opcode: PcodeOpcode, inputs: Vec<Varnode>, output: Option<Varnode>) -> PcodeOp {
        PcodeOp {
            opcode,
            inputs,
            output,
            address: 0x1000,
            seq_num: 0,
            asm_mnemonic: None,
        }
    }

    #[test]
    fn jit_matches_reference_interpreter_bit_for_bit() {
        if !JitEngine::is_supported_host() {
            return;
        }
        assert!(JitSession::can_accelerate(true, true));
        assert!(!JitSession::can_accelerate(false, true));
        assert!(!JitSession::can_accelerate(true, false));

        let mut interp_state = MachineState::new();
        let mut jit_state = MachineState::new();
        let reg_sp = interp_state.register_space();
        let r = |idx: u64| Varnode {
            space_id: reg_sp,
            offset: idx * 8,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let c = |v: u64| Varnode::constant(v as i64, 8);

        let ops = vec![
            make_op(PcodeOpcode::IntAdd, vec![r(0), c(7)], Some(r(0))),
            make_op(PcodeOpcode::IntXor, vec![r(0), r(1)], Some(r(2))),
            make_op(PcodeOpcode::IntLeft, vec![r(2), c(3)], Some(r(3))),
            make_op(PcodeOpcode::IntRight, vec![r(3), c(1)], Some(r(4))),
            make_op(
                PcodeOpcode::IntSDiv,
                vec![r(5), c((-1i64) as u64)],
                Some(r(6)),
            ),
            make_op(
                PcodeOpcode::IntSRem,
                vec![r(5), c((-1i64) as u64)],
                Some(r(7)),
            ),
            make_op(PcodeOpcode::IntDiv, vec![r(0), c(0)], Some(r(8))),
            make_op(PcodeOpcode::IntRem, vec![c(97), c(13)], Some(r(9))),
            make_op(PcodeOpcode::IntCarry, vec![r(10), c(1)], Some(r(11))),
            make_op(PcodeOpcode::IntLess, vec![r(1), r(0)], Some(r(12))),
            make_op(PcodeOpcode::LzCount, vec![c(0x0010_0000)], Some(r(13))),
        ];

        // Seed identical initial registers on both engines.
        let seeds = [
            (0, 0x1234_5678u64),
            (1, 0x00FF_00AA_5500_1122u64),
            (5, i64::MIN as u64),
            (10, u64::MAX),
        ];
        for (idx, val) in seeds {
            interp_state
                .write_space(reg_sp, idx * 8, &val.to_le_bytes())
                .unwrap();
            jit_state
                .write_space(reg_sp, idx * 8, &val.to_le_bytes())
                .unwrap();
        }

        // Run reference p-code interpreter.
        let mut solver = fission_solver::Solver::new();
        {
            let mut eval = Evaluator::new(&mut interp_state, &mut solver);
            for op in &ops {
                eval.step(op).unwrap();
            }
        }

        // Run opt-in native JIT via safe JitSession.
        let mut session = JitSession::from_machine_state(&jit_state, 128 * 1024, 1).unwrap();
        assert!(session.record_hit(0x1000));
        let (reason, next_pc, _) = session
            .execute_block(&mut jit_state, 0x1000, &ops, 0x1040, 100)
            .unwrap();
        assert_eq!(reason, JitExitReason::Branch);
        assert_eq!(next_pc, 0x1040);

        // Verify bit-for-bit parity across all 14 registers.
        for idx in 0..14u64 {
            let want = interp_state.read_space_u64(reg_sp, idx * 8, 8).unwrap();
            let got = jit_state.read_space_u64(reg_sp, idx * 8, 8).unwrap();
            assert_eq!(
                got, want,
                "register slot r{idx} diverged: got=0x{got:X} want=0x{want:X}"
            );
        }

        session.flush_all().unwrap();
        assert_eq!(session.engine.block_count(), 0);
    }

    #[test]
    fn sleigh_lifted_x64_block_matches_emulator_via_hybrid_jit() {
        use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
        use fission_sleigh::runtime::RuntimeSleighFrontend;

        if !JitEngine::is_supported_host() {
            return;
        }
        // Real x86-64 machine code:
        //   mov eax, 0x100
        //   add rax, 7
        //   xor rax, rbx
        //   shl rax, 1
        //   sub rax, rcx
        #[rustfmt::skip]
        let code: &[u8] = &[
            0xB8, 0x00, 0x01, 0x00, 0x00, // mov eax, 0x100
            0x48, 0x83, 0xC0, 0x07,       // add rax, 7
            0x48, 0x31, 0xD8,             // xor rax, rbx
            0x48, 0xD1, 0xE0,             // shl rax, 1
            0x48, 0x29, 0xC8,             // sub rax, rcx
        ];

        let binary = LoadedBinaryBuilder::new("lift.bin".into(), DataBuffer::Heap(code.to_vec()))
            .format("raw")
            .is_64bit(true)
            .image_base(0x10_0000)
            .entry_point(0x10_0000)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: 0x10_0000,
                virtual_size: code.len() as u64,
                file_offset: 0,
                file_size: code.len() as u64,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .arch_spec("x86:LE:64:default")
            .build()
            .unwrap();
        let load_spec = binary.load_spec().unwrap().clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();

        let mut ops = Vec::new();
        let mut pc = 0x10_0000u64;
        let mut off = 0usize;
        while off < code.len() {
            let (lifted, len, _) = sleigh
                .decode_and_lift_with_context_override(&code[off..], pc, None)
                .unwrap();
            assert!(len > 0);
            ops.extend(lifted);
            off += len as usize;
            pc += len;
        }
        assert!(!ops.is_empty());

        // Build two full x86-64 Emulators so SLA space IDs & register maps are 100% authentic.
        let make_emu = || {
            let machine = crate::system::machine::PcMachine::new(0x40_0000).unwrap();
            let env = crate::system::env::SystemEnv::from_shared(std::sync::Arc::new(
                std::sync::Mutex::new(machine),
            ));
            let s = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
                .unwrap()
                .into_iter()
                .next()
                .unwrap();
            let arch = crate::arch::ArchInfo::from_language_id("x86:LE:64:default", Some(&binary))
                .unwrap();
            crate::core::Emulator::new(MachineState::new(), binary.clone(), s, arch, Box::new(env))
                .unwrap()
        };
        let mut emu_interp = make_emu();
        let mut emu_jit = make_emu();

        emu_interp.write_register_u64("RBX", 0x00FF_1234).unwrap();
        emu_interp.write_register_u64("RCX", 0x42).unwrap();
        emu_jit.write_register_u64("RBX", 0x00FF_1234).unwrap();
        emu_jit.write_register_u64("RCX", 0x42).unwrap();

        // Reference pure interpreter execution.
        let mut solver = fission_solver::Solver::new();
        {
            let mut eval = Evaluator::new(&mut emu_interp.state, &mut solver);
            for op in &ops {
                eval.step(op).unwrap();
            }
        }

        // Hybrid JIT + interpreter execution (compacts SLEIGH unique offsets!).
        let mut session = JitSession::from_machine_state(&emu_jit.state, 128 * 1024, 1).unwrap();
        let next_pc = session
            .execute_block_hybrid(&mut emu_jit.state, 0x10_0000, &ops, pc, 256)
            .unwrap();
        assert_eq!(next_pc, pc);

        let want_rax = emu_interp.read_register_u64("RAX").unwrap();
        let got_rax = emu_jit.read_register_u64("RAX").unwrap();
        assert_eq!(
            got_rax, want_rax,
            "SLEIGH-lifted x64 RAX mismatch: got=0x{got_rax:X} want=0x{want_rax:X}"
        );
        assert_eq!(got_rax, (((0x100u64 + 7) ^ 0x00FF_1234) << 1) - 0x42);
        assert!(
            session.hybrid_ops_jit > 0,
            "expected native JIT prefix > 0 ops (jit={}, fallback={})",
            session.hybrid_ops_jit,
            session.hybrid_ops_fallback
        );
    }
}
