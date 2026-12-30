//! Opt-in bridge wiring `fission-jit` into `fission-emulator` (ADR 0044).
//!
//! Keeps `fission-emulator` **100% `#![forbid(unsafe_code)]`** even when built
//! with `--features jit`: all W^X executable-memory management and native
//! dispatch live inside `fission-jit`'s safe [`JitEngine`] facade.
//!
//! Strictly bypassed whenever shadow/concolic mode or observers are active.

use std::collections::HashMap;

use fission_jit::context::MAX_JIT_REGS;
use fission_jit::{JitContext, JitEngine, JitEngineError, JitExitReason};
use fission_pcode_ir::ir::PcodeOp;

use crate::pcode::state::MachineState;

/// Per-vCPU opt-in JIT session paired with `fission-emulator`'s [`MachineState`].
pub struct JitSession {
    pub engine: JitEngine,
    pub hot_threshold: u32,
    hit_counts: HashMap<u64, u32>,
    reg_space: u64,
    pub fallback_exits: u64,
    pub budget_exits: u64,
    pub branch_exits: u64,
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
            fallback_exits: 0,
            budget_exits: 0,
            branch_exits: 0,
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
    /// Returns `(exit_reason, next_pc, exit_op_index)`.
    pub fn execute_block(
        &mut self,
        state: &mut MachineState,
        entry_pc: u64,
        ops: &[PcodeOp],
        fallthrough_pc: u64,
        cycle_budget: i64,
    ) -> Result<(JitExitReason, u64, u32), JitEngineError> {
        if !self.engine.has_block(entry_pc) {
            let cost = ops.len().max(1) as i32;
            self.engine
                .compile_and_install(entry_pc, ops, fallthrough_pc, cost)?;
        }
        let mut ctx = JitContext::new();
        ctx.remaining_cycles = cycle_budget;
        self.sync_regs_to_ctx(state, &mut ctx);
        let reason = self.engine.run_block(entry_pc, &mut ctx)?;
        self.sync_ctx_to_regs(&ctx, state);
        match reason {
            JitExitReason::Fallback => self.fallback_exits += 1,
            JitExitReason::BudgetExhausted => self.budget_exits += 1,
            JitExitReason::Branch | JitExitReason::Indirect => self.branch_exits += 1,
        }
        Ok((reason, ctx.exit_pc, ctx.exit_op_index))
    }

    /// Flush all compiled blocks, IBTC pointers, SoftTLB entries, and hit counts
    /// (e.g., on `CR3` switch or self-modifying code invalidation).
    pub fn flush_all(&mut self) -> Result<(), JitEngineError> {
        self.hit_counts.clear();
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
}
