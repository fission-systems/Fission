//! Single-pass linear p-code → native x86-64 translation block compiler.
//!
//! Targets **Windows x86-64 (Win64 ABI)** first, with SysV ABI alongside.
//! Every unsupported opcode cleanly emits a `JitExitReason::Fallback` exit so
//! `fission-emulator`'s reference interpreter executes it with zero semantic loss.

use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};
use thiserror::Error;

use crate::chain::ChainSlot;
use crate::context::{JitExitReason, MAX_JIT_REGS, MAX_JIT_UNIQUES, offset};
use crate::ibtc::{IBTC_MASK, IbtcEntry};
use crate::tlb::{SOFT_TLB_MASK, TlbEntry};
use crate::x86_64::{Cond, Gpr, PatchOffset, X64Emitter};

/// Host calling convention used for compiled block entry and slow-path calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostAbi {
    /// Windows x86-64: args `(RCX, RDX, R8, R9)`, 32-byte shadow space,
    /// callee-saved `RBX, RBP, RDI, RSI, R12..R15`.
    Win64,
    /// System V AMD64: args `(RDI, RSI, RDX, RCX)`, no shadow space,
    /// callee-saved `RBX, RBP, R12..R15`.
    SysV,
}

impl HostAbi {
    pub const fn host_default() -> Self {
        if cfg!(windows) {
            Self::Win64
        } else {
            Self::SysV
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum CompileError {
    #[error("empty translation block at guest PC 0x{0:X}")]
    EmptyBlock(u64),
}

/// Result of compiling one guest translation block to native x86-64 bytes.
#[derive(Clone, Debug)]
pub struct CompiledBlock {
    pub entry_pc: u64,
    pub code: Vec<u8>,
    pub ops_compiled: usize,
    pub fell_back_at: Option<usize>,
    /// Outgoing patchable `jmp rel32` slots eligible for direct TB chaining.
    pub chain_slots: Vec<ChainSlot>,
    /// Byte offset right after the prologue (target for chained jumps).
    pub chain_entry_offset: usize,
}

const CACHE_GPRS: [Gpr; 4] = [Gpr::Rbx, Gpr::Rbp, Gpr::R12, Gpr::R13];

#[derive(Clone, Copy, Debug)]
struct CacheSlot {
    ctx_off: i32,
    dirty: bool,
    last_use: u32,
}

/// 4-entry LRU register cache mapping hot 8-byte `JitContext` slots onto
/// callee-saved host registers (`RBX`, `RBP`, `R12`, `R13`) already preserved
/// by both Win64 and SysV prologues.
#[derive(Clone, Copy, Debug, Default)]
struct RegCache {
    slots: [Option<CacheSlot>; 4],
    clock: u32,
}

impl RegCache {
    fn reset(&mut self) {
        self.slots = [None; 4];
        self.clock = 0;
    }

    fn find(&self, ctx_off: i32) -> Option<usize> {
        self.slots
            .iter()
            .position(|s| matches!(s, Some(slot) if slot.ctx_off == ctx_off))
    }

    fn next_stamp(&mut self) -> u32 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    fn pick_victim(&self) -> usize {
        if let Some(empty) = self.slots.iter().position(|s| s.is_none()) {
            return empty;
        }
        let mut best = 0usize;
        let mut best_stamp = self.slots[0].map_or(0, |s| s.last_use);
        for (i, slot) in self.slots.iter().enumerate().skip(1) {
            let stamp = slot.map_or(0, |s| s.last_use);
            if stamp < best_stamp {
                best = i;
                best_stamp = stamp;
            }
        }
        best
    }
}

/// Single-pass p-code → x86-64 block compiler reusing `fission-pcode-ir`.
pub struct BlockCompiler {
    abi: HostAbi,
    reg_space: u64,
    unique_space: u64,
    ram_space: u64,
    emitter: X64Emitter,
    reg_cache: RegCache,
    scratch_budget_exits: Vec<PatchOffset>,
    scratch_epilogue_jumps: Vec<PatchOffset>,
}

impl BlockCompiler {
    pub fn new(abi: HostAbi, reg_space: u64, unique_space: u64, ram_space: u64) -> Self {
        Self {
            abi,
            reg_space,
            unique_space,
            ram_space,
            emitter: X64Emitter::new(),
            reg_cache: RegCache::default(),
            scratch_budget_exits: Vec::with_capacity(4),
            scratch_epilogue_jumps: Vec::with_capacity(8),
        }
    }

    pub fn abi(&self) -> HostAbi {
        self.abi
    }

    /// Compile a slice of flattened p-code ops starting at `entry_pc`.
    /// `cycle_cost` is subtracted from `JitContext::remaining_cycles` on entry.
    pub fn compile(
        &mut self,
        entry_pc: u64,
        ops: &[PcodeOp],
        fallthrough_pc: u64,
        cycle_cost: i32,
    ) -> Result<CompiledBlock, CompileError> {
        let mut out = CompiledBlock {
            entry_pc,
            code: Vec::new(),
            ops_compiled: 0,
            fell_back_at: None,
            chain_slots: Vec::new(),
            chain_entry_offset: 0,
        };
        self.compile_into(entry_pc, ops, fallthrough_pc, cycle_cost, &mut out)?;
        Ok(out)
    }

    /// Compile into a caller-owned [`CompiledBlock`], reusing its buffers for
    /// **zero heap allocations per translation block** in steady state.
    pub fn compile_into(
        &mut self,
        entry_pc: u64,
        ops: &[PcodeOp],
        fallthrough_pc: u64,
        cycle_cost: i32,
        out: &mut CompiledBlock,
    ) -> Result<(), CompileError> {
        if ops.is_empty() {
            return Err(CompileError::EmptyBlock(entry_pc));
        }
        self.emitter.clear();
        self.reg_cache.reset();
        self.scratch_budget_exits.clear();
        self.scratch_epilogue_jumps.clear();
        let mut chain_slots = core::mem::take(&mut out.chain_slots);
        chain_slots.clear();
        let mut budget_exits = core::mem::take(&mut self.scratch_budget_exits);
        let mut epilogue_jumps = core::mem::take(&mut self.scratch_epilogue_jumps);

        // ── Prologue (Win64 / SysV) ──────────────────────────────────────────
        self.emitter.push_r64(Gpr::Rbx);
        self.emitter.push_r64(Gpr::Rbp);
        self.emitter.push_r64(Gpr::R12);
        self.emitter.push_r64(Gpr::R13);
        self.emitter.push_r64(Gpr::R14);
        self.emitter.push_r64(Gpr::R15);
        match self.abi {
            HostAbi::Win64 => {
                // Save Win64 callee-saved RDI/RSI (8 pushes = 64B, RSP % 16 == 8 -> sub 40 aligns to 16 + 32B shadow).
                self.emitter.push_r64(Gpr::Rdi);
                self.emitter.push_r64(Gpr::Rsi);
                self.emitter.sub_r64_imm32(Gpr::Rsp, 40);
                // R15 = ctx (RCX), R14 = tlb (RDX).
                self.emitter.mov_r64_r64(Gpr::R15, Gpr::Rcx);
                self.emitter.mov_r64_r64(Gpr::R14, Gpr::Rdx);
            }
            HostAbi::SysV => {
                // 6 pushes = 48B, RSP % 16 == 8 -> sub 8 aligns to 16.
                self.emitter.sub_r64_imm32(Gpr::Rsp, 8);
                // R15 = ctx (RDI), R14 = tlb (RSI).
                self.emitter.mov_r64_r64(Gpr::R15, Gpr::Rdi);
                self.emitter.mov_r64_r64(Gpr::R14, Gpr::Rsi);
            }
        }

        // Direct TB-chain target skips callee-saved register save/restore.
        let chain_entry_offset = self.emitter.position();

        // Cycle-budget preemption check at TB entry.
        if cycle_cost > 0 {
            self.emitter
                .sub_mem64_imm32(Gpr::R15, offset::REMAINING_CYCLES, cycle_cost);
            budget_exits.push(self.emitter.jcc_rel32_patchable(Cond::Le));
        }

        // ── Body ─────────────────────────────────────────────────────────────
        let mut ops_compiled = 0usize;
        let mut fell_back_at = None;
        let mut terminated = false;

        for (idx, op) in ops.iter().enumerate() {
            let op_start = self.emitter.position();
            let chains_start = chain_slots.len();
            let epilogue_start = epilogue_jumps.len();
            if !self.lower_op(op, idx, &mut chain_slots, &mut epilogue_jumps) {
                // Rewind any partially emitted instructions so unpatched jumps
                // can never survive in the slab on Fallback.
                self.emitter.truncate(op_start);
                chain_slots.truncate(chains_start);
                epilogue_jumps.truncate(epilogue_start);
                // Flush dirty cached slots before handing control back to the interpreter.
                self.flush_and_clear_cache();
                self.emit_exit_imm(entry_pc, JitExitReason::Fallback, idx as u32);
                epilogue_jumps.push(self.emitter.jmp_rel32_patchable());
                fell_back_at = Some(idx);
                terminated = true;
                break;
            }
            ops_compiled += 1;
            if matches!(
                op.opcode,
                PcodeOpcode::Branch
                    | PcodeOpcode::Call
                    | PcodeOpcode::BranchInd
                    | PcodeOpcode::CallInd
                    | PcodeOpcode::Return
            ) {
                terminated = true;
                break;
            }
        }

        if !terminated {
            // Flush dirty cached slots before fallthrough or chained entry into next TB.
            self.flush_and_clear_cache();
            let slot_pos = self.emitter.jmp_rel32_patchable();
            chain_slots.push(ChainSlot {
                from_pc: entry_pc,
                target_pc: fallthrough_pc,
                patch_offset: slot_pos.0,
            });
            let stub_pos = self.emitter.position();
            self.emitter.patch_rel32(slot_pos, stub_pos);
            self.emit_exit_imm(fallthrough_pc, JitExitReason::Branch, 0);
            epilogue_jumps.push(self.emitter.jmp_rel32_patchable());
        }

        // Budget-exhausted exit stub: restore unexecuted block's cycle cost so
        // `initial_budget - ctx.remaining_cycles` is exact across chained TBs.
        if !budget_exits.is_empty() {
            let budget_pos = self.emitter.position();
            for p in budget_exits.drain(..) {
                self.emitter.patch_rel32(p, budget_pos);
            }
            if cycle_cost > 0 {
                self.emitter
                    .add_mem64_imm32(Gpr::R15, offset::REMAINING_CYCLES, cycle_cost);
            }
            self.emit_exit_imm(entry_pc, JitExitReason::BudgetExhausted, 0);
        }

        // ── Shared Epilogue ──────────────────────────────────────────────────
        let epilogue_pos = self.emitter.position();
        for p in epilogue_jumps.drain(..) {
            self.emitter.patch_rel32(p, epilogue_pos);
        }
        match self.abi {
            HostAbi::Win64 => {
                self.emitter.add_r64_imm32(Gpr::Rsp, 40);
                self.emitter.pop_r64(Gpr::Rsi);
                self.emitter.pop_r64(Gpr::Rdi);
            }
            HostAbi::SysV => {
                self.emitter.add_r64_imm32(Gpr::Rsp, 8);
            }
        }
        self.emitter.pop_r64(Gpr::R15);
        self.emitter.pop_r64(Gpr::R14);
        self.emitter.pop_r64(Gpr::R13);
        self.emitter.pop_r64(Gpr::R12);
        self.emitter.pop_r64(Gpr::Rbp);
        self.emitter.pop_r64(Gpr::Rbx);
        self.emitter.ret();

        self.scratch_budget_exits = budget_exits;
        self.scratch_epilogue_jumps = epilogue_jumps;

        out.entry_pc = entry_pc;
        out.code.clear();
        out.code.extend_from_slice(self.emitter.as_bytes());
        out.ops_compiled = ops_compiled;
        out.fell_back_at = fell_back_at;
        out.chain_slots = chain_slots;
        out.chain_entry_offset = chain_entry_offset;
        Ok(())
    }

    fn slot_offset(&self, vn: &Varnode) -> Option<i32> {
        if vn.is_constant || vn.size == 0 || vn.size > 8 {
            return None;
        }
        let end = vn.offset.checked_add(u64::from(vn.size))?;
        if vn.space_id == self.reg_space && end <= (MAX_JIT_REGS * 8) as u64 {
            Some(offset::REGS + vn.offset as i32)
        } else if vn.space_id == self.unique_space && end <= (MAX_JIT_UNIQUES * 8) as u64 {
            Some(offset::UNIQUES + vn.offset as i32)
        } else {
            None
        }
    }

    /// Write back all dirty cached slots without altering cache metadata
    /// (used in taken-branch and cold slow-path stubs; clobbers no GPR/flags).
    fn emit_flush_dirty_non_mutating(&mut self) {
        for (i, entry) in self.reg_cache.slots.iter().enumerate() {
            if let Some(slot) = entry
                && slot.dirty
            {
                self.emitter
                    .mov_mem_r64(Gpr::R15, slot.ctx_off, CACHE_GPRS[i]);
            }
        }
    }

    /// Reload every currently cached slot from `JitContext` (used right after
    /// a cold slow-path callback in case it modified guest register state).
    fn emit_reload_cached_non_mutating(&mut self) {
        for (i, entry) in self.reg_cache.slots.iter().enumerate() {
            if let Some(slot) = entry {
                self.emitter
                    .mov_r64_mem(CACHE_GPRS[i], Gpr::R15, slot.ctx_off);
            }
        }
    }

    fn flush_and_clear_cache(&mut self) {
        self.emit_flush_dirty_non_mutating();
        self.reg_cache.reset();
    }

    fn flush_slot_if_cached(&mut self, ctx_off: i32, invalidate: bool) {
        if let Some(idx) = self.reg_cache.find(ctx_off)
            && let Some(slot) = &mut self.reg_cache.slots[idx]
        {
            if slot.dirty {
                self.emitter
                    .mov_mem_r64(Gpr::R15, slot.ctx_off, CACHE_GPRS[idx]);
                slot.dirty = false;
            }
            if invalidate {
                self.reg_cache.slots[idx] = None;
            }
        }
    }

    fn alloc_cache_slot(&mut self, ctx_off: i32) -> usize {
        if let Some(idx) = self.reg_cache.find(ctx_off) {
            let stamp = self.reg_cache.next_stamp();
            if let Some(slot) = &mut self.reg_cache.slots[idx] {
                slot.last_use = stamp;
            }
            return idx;
        }
        let victim = self.reg_cache.pick_victim();
        if let Some(old) = self.reg_cache.slots[victim]
            && old.dirty
        {
            self.emitter
                .mov_mem_r64(Gpr::R15, old.ctx_off, CACHE_GPRS[victim]);
        }
        victim
    }

    fn load_vn_to_cached(&mut self, vn: &Varnode) -> Option<Gpr> {
        if vn.size != 8 {
            return None;
        }
        let off = self.slot_offset(vn)?;
        if (off & 7) != 0 {
            return None;
        }
        if let Some(idx) = self.reg_cache.find(off) {
            let stamp = self.reg_cache.next_stamp();
            if let Some(slot) = &mut self.reg_cache.slots[idx] {
                slot.last_use = stamp;
            }
            return Some(CACHE_GPRS[idx]);
        }
        let idx = self.alloc_cache_slot(off);
        let gpr = CACHE_GPRS[idx];
        self.emitter.mov_r64_mem(gpr, Gpr::R15, off);
        let stamp = self.reg_cache.next_stamp();
        self.reg_cache.slots[idx] = Some(CacheSlot {
            ctx_off: off,
            dirty: false,
            last_use: stamp,
        });
        Some(gpr)
    }

    fn emit_shift(&mut self, op: &PcodeOp) -> bool {
        let (Some(out), Some(a), Some(b)) =
            (op.output.as_ref(), op.inputs.first(), op.inputs.get(1))
        else {
            return false;
        };
        if !matches!(a.size, 1 | 2 | 4 | 8) || !matches!(b.size, 1 | 2 | 4 | 8) {
            return false;
        }
        if !self.emit_load_vn(a, Gpr::Rax) {
            return false;
        }
        self.extend_for_shift(op.opcode, a.size, Gpr::Rax);
        if b.is_constant {
            let raw_sh = b.constant_val as u64;
            let sh = match b.size {
                1 => raw_sh & 0xFF,
                2 => raw_sh & 0xFFFF,
                4 => raw_sh & 0xFFFF_FFFF,
                _ => raw_sh,
            };
            if sh >= 64 {
                if op.opcode == PcodeOpcode::IntSRight {
                    self.emitter.sar_r64_imm8(Gpr::Rax, 63);
                } else {
                    self.emitter.xor_r32_r32(Gpr::Rax, Gpr::Rax);
                }
            } else {
                match op.opcode {
                    PcodeOpcode::IntLeft => self.emitter.shl_r64_imm8(Gpr::Rax, sh as u8),
                    PcodeOpcode::IntRight => self.emitter.shr_r64_imm8(Gpr::Rax, sh as u8),
                    _ => self.emitter.sar_r64_imm8(Gpr::Rax, sh as u8),
                }
            }
            return self.emit_store_vn(out, Gpr::Rax);
        }
        if !self.emit_load_vn(b, Gpr::Rcx) {
            return false;
        }
        self.emitter.cmp_r64_imm32(Gpr::Rcx, 64);
        let over_patch = self.emitter.jcc_rel32_patchable(Cond::Ae);
        match op.opcode {
            PcodeOpcode::IntLeft => self.emitter.shl_r64_cl(Gpr::Rax),
            PcodeOpcode::IntRight => self.emitter.shr_r64_cl(Gpr::Rax),
            _ => self.emitter.sar_r64_cl(Gpr::Rax),
        }
        let done_patch = self.emitter.jmp_rel32_patchable();
        let over_pos = self.emitter.position();
        self.emitter.patch_rel32(over_patch, over_pos);
        if op.opcode == PcodeOpcode::IntSRight {
            self.emitter.sar_r64_imm8(Gpr::Rax, 63);
        } else {
            self.emitter.xor_r32_r32(Gpr::Rax, Gpr::Rax);
        }
        let done_pos = self.emitter.position();
        self.emitter.patch_rel32(done_patch, done_pos);
        self.emit_store_vn(out, Gpr::Rax)
    }

    fn extend_for_shift(&mut self, opcode: PcodeOpcode, size: u32, reg: Gpr) {
        if opcode == PcodeOpcode::IntSRight {
            match size {
                1 => self.emitter.movsx_r64_r8(reg, reg),
                2 => self.emitter.movsx_r64_r16(reg, reg),
                4 => self.emitter.movsxd_r64_r32(reg, reg),
                _ => {}
            }
        } else if opcode == PcodeOpcode::IntRight {
            match size {
                1 => self.emitter.movzx_r64_r8(reg, reg),
                2 => self.emitter.movzx_r64_r16(reg, reg),
                4 => self.emitter.mov_r32_r32(reg, reg),
                _ => {}
            }
        }
    }

    fn emit_load_vn(&mut self, vn: &Varnode, dst: Gpr) -> bool {
        if vn.is_constant {
            self.emitter
                .mov_r64_imm64(dst, mask_const(vn.constant_val, vn.size));
            return true;
        }
        let Some(off) = self.slot_offset(vn) else {
            return false;
        };
        if vn.size == 8 && (off & 7) == 0 {
            if let Some(gpr) = self.load_vn_to_cached(vn) {
                self.emitter.mov_r64_r64(dst, gpr);
                return true;
            }
            return false;
        }
        self.flush_slot_if_cached(off & !7, false);
        match vn.size {
            1 => self.emitter.movzx_r64_mem8(dst, Gpr::R15, off),
            2 => self.emitter.movzx_r64_mem16(dst, Gpr::R15, off),
            4 => self.emitter.mov_r32_mem(dst, Gpr::R15, off),
            8 => self.emitter.mov_r64_mem(dst, Gpr::R15, off),
            _ => return false,
        }
        true
    }

    fn emit_store_vn(&mut self, vn: &Varnode, src: Gpr) -> bool {
        let Some(off) = self.slot_offset(vn) else {
            return false;
        };
        if vn.size == 8 && (off & 7) == 0 {
            let idx = self.alloc_cache_slot(off);
            let gpr = CACHE_GPRS[idx];
            self.emitter.mov_r64_r64(gpr, src);
            let stamp = self.reg_cache.next_stamp();
            self.reg_cache.slots[idx] = Some(CacheSlot {
                ctx_off: off,
                dirty: true,
                last_use: stamp,
            });
            return true;
        }
        self.flush_slot_if_cached(off & !7, true);
        match vn.size {
            1 => self.emitter.mov_mem_r8(Gpr::R15, off, src),
            2 => self.emitter.mov_mem_r16(Gpr::R15, off, src),
            4 => self.emitter.mov_mem_r32(Gpr::R15, off, src),
            8 => self.emitter.mov_mem_r64(Gpr::R15, off, src),
            _ => return false,
        }
        true
    }

    fn same_slot(a: &Varnode, b: &Varnode) -> bool {
        !a.is_constant
            && !b.is_constant
            && a.space_id == b.space_id
            && a.offset == b.offset
            && a.size == b.size
    }

    fn emit_exit_imm(&mut self, pc: u64, reason: JitExitReason, op_index: u32) {
        self.emitter.mov_r64_imm64(Gpr::Rax, pc);
        self.emitter
            .mov_mem_r64(Gpr::R15, offset::EXIT_PC, Gpr::Rax);
        self.emitter
            .mov_mem32_imm32(Gpr::R15, offset::EXIT_REASON, reason as u32);
        self.emitter
            .mov_mem32_imm32(Gpr::R15, offset::EXIT_OP_INDEX, op_index);
    }

    fn emit_exit_reg(&mut self, pc_reg: Gpr, reason: JitExitReason, op_index: u32) {
        self.emitter.mov_mem_r64(Gpr::R15, offset::EXIT_PC, pc_reg);
        self.emitter
            .mov_mem32_imm32(Gpr::R15, offset::EXIT_REASON, reason as u32);
        self.emitter
            .mov_mem32_imm32(Gpr::R15, offset::EXIT_OP_INDEX, op_index);
    }

    fn lower_op(
        &mut self,
        op: &PcodeOp,
        _idx: usize,
        chain_slots: &mut Vec<ChainSlot>,
        epilogue_jumps: &mut Vec<PatchOffset>,
    ) -> bool {
        match op.opcode {
            PcodeOpcode::Copy => {
                let (Some(out), Some(inp)) = (op.output.as_ref(), op.inputs.first()) else {
                    return false;
                };
                if Self::same_slot(out, inp) && self.slot_offset(out).is_some() {
                    return true;
                }
                self.emit_load_vn(inp, Gpr::Rax) && self.emit_store_vn(out, Gpr::Rax)
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
            | PcodeOpcode::BoolAnd
            | PcodeOpcode::BoolOr
            | PcodeOpcode::BoolXor => {
                let (Some(out), Some(a), Some(b)) =
                    (op.output.as_ref(), op.inputs.first(), op.inputs.get(1))
                else {
                    return false;
                };
                // Compile-time constant folding for `const op const`.
                if a.is_constant && b.is_constant {
                    let av = mask_const(a.constant_val, a.size);
                    let bv = mask_const(b.constant_val, b.size);
                    let folded = match op.opcode {
                        PcodeOpcode::IntAdd => av.wrapping_add(bv),
                        PcodeOpcode::IntSub => av.wrapping_sub(bv),
                        PcodeOpcode::IntMult => av.wrapping_mul(bv),
                        PcodeOpcode::IntAnd | PcodeOpcode::BoolAnd => av & bv,
                        PcodeOpcode::IntOr | PcodeOpcode::BoolOr => av | bv,
                        PcodeOpcode::IntXor | PcodeOpcode::BoolXor => av ^ bv,
                        _ => return false,
                    };
                    self.emitter.mov_r64_imm64(Gpr::Rax, folded);
                    return self.emit_store_vn(out, Gpr::Rax);
                }
                // Peephole identity elimination when `out == a`.
                let b_masked = b.is_constant.then(|| mask_const(b.constant_val, b.size));
                if Self::same_slot(out, a)
                    && let Some(bv) = b_masked
                    && self.slot_offset(out).is_some()
                {
                    let all_ones = mask_const(-1, out.size);
                    let is_noop = match op.opcode {
                        PcodeOpcode::IntAdd
                        | PcodeOpcode::IntSub
                        | PcodeOpcode::IntOr
                        | PcodeOpcode::IntXor
                        | PcodeOpcode::BoolOr
                        | PcodeOpcode::BoolXor => bv == 0,
                        PcodeOpcode::IntMult => bv == 1,
                        PcodeOpcode::IntAnd => (bv & all_ones) == all_ones,
                        _ => false,
                    };
                    if is_noop {
                        return true;
                    }
                }
                // Fast path: fold canonicalized signed-32-bit immediate directly onto
                // cached 64-bit register (never sign-extend narrow unsigned constants).
                let imm32 = b_masked.and_then(|bv| i32::try_from(bv as i64).ok());
                if let Some(imm) = imm32
                    && !matches!(op.opcode, PcodeOpcode::IntMult)
                {
                    if Self::same_slot(out, a)
                        && out.size == 8
                        && let Some(off) = self.slot_offset(out)
                        && let Some(gpr) = self.load_vn_to_cached(a)
                    {
                        match op.opcode {
                            PcodeOpcode::IntAdd => self.emitter.add_r64_imm32(gpr, imm),
                            PcodeOpcode::IntSub => self.emitter.sub_r64_imm32(gpr, imm),
                            PcodeOpcode::IntAnd | PcodeOpcode::BoolAnd => {
                                self.emitter.and_r64_imm32(gpr, imm)
                            }
                            PcodeOpcode::IntOr | PcodeOpcode::BoolOr => {
                                self.emitter.or_r64_imm32(gpr, imm)
                            }
                            PcodeOpcode::IntXor | PcodeOpcode::BoolXor => {
                                self.emitter.xor_r64_imm32(gpr, imm)
                            }
                            _ => return false,
                        }
                        if let Some(idx) = self.reg_cache.find(off)
                            && let Some(slot) = &mut self.reg_cache.slots[idx]
                        {
                            slot.dirty = true;
                        }
                        return true;
                    }
                    if !self.emit_load_vn(a, Gpr::Rax) {
                        return false;
                    }
                    match op.opcode {
                        PcodeOpcode::IntAdd => self.emitter.add_r64_imm32(Gpr::Rax, imm),
                        PcodeOpcode::IntSub => self.emitter.sub_r64_imm32(Gpr::Rax, imm),
                        PcodeOpcode::IntAnd | PcodeOpcode::BoolAnd => {
                            self.emitter.and_r64_imm32(Gpr::Rax, imm)
                        }
                        PcodeOpcode::IntOr | PcodeOpcode::BoolOr => {
                            self.emitter.or_r64_imm32(Gpr::Rax, imm)
                        }
                        PcodeOpcode::IntXor | PcodeOpcode::BoolXor => {
                            self.emitter.xor_r64_imm32(Gpr::Rax, imm)
                        }
                        _ => return false,
                    }
                    return self.emit_store_vn(out, Gpr::Rax);
                }
                if !self.emit_load_vn(a, Gpr::Rax) || !self.emit_load_vn(b, Gpr::Rcx) {
                    return false;
                }
                match op.opcode {
                    PcodeOpcode::IntAdd => self.emitter.add_r64_r64(Gpr::Rax, Gpr::Rcx),
                    PcodeOpcode::IntSub => self.emitter.sub_r64_r64(Gpr::Rax, Gpr::Rcx),
                    PcodeOpcode::IntMult => self.emitter.imul_r64_r64(Gpr::Rax, Gpr::Rcx),
                    PcodeOpcode::IntAnd | PcodeOpcode::BoolAnd => {
                        self.emitter.and_r64_r64(Gpr::Rax, Gpr::Rcx)
                    }
                    PcodeOpcode::IntOr | PcodeOpcode::BoolOr => {
                        self.emitter.or_r64_r64(Gpr::Rax, Gpr::Rcx)
                    }
                    PcodeOpcode::IntXor | PcodeOpcode::BoolXor => {
                        self.emitter.xor_r64_r64(Gpr::Rax, Gpr::Rcx)
                    }
                    _ => return false,
                }
                self.emit_store_vn(out, Gpr::Rax)
            }
            PcodeOpcode::IntCarry | PcodeOpcode::IntSCarry | PcodeOpcode::IntSBorrow => {
                let (Some(out), Some(a), Some(b)) =
                    (op.output.as_ref(), op.inputs.first(), op.inputs.get(1))
                else {
                    return false;
                };
                if a.size != b.size || !matches!(a.size, 1 | 2 | 4 | 8) {
                    return false;
                }
                if !self.emit_load_vn(a, Gpr::Rax) || !self.emit_load_vn(b, Gpr::Rcx) {
                    return false;
                }
                if a.size < 4 && op.opcode == PcodeOpcode::IntCarry {
                    self.emitter.add_r32_r32(Gpr::Rax, Gpr::Rcx);
                    self.emitter.shr_r64_imm8(Gpr::Rax, (a.size * 8) as u8);
                    self.emitter.and_r64_imm32(Gpr::Rax, 1);
                    return self.emit_store_vn(out, Gpr::Rax);
                }
                if a.size < 4 {
                    let shift = ((4 - a.size) * 8) as u8;
                    self.emitter.shl_r64_imm8(Gpr::Rax, shift);
                    self.emitter.shl_r64_imm8(Gpr::Rcx, shift);
                }
                let is_32 = a.size <= 4;
                let cond = match op.opcode {
                    PcodeOpcode::IntCarry => {
                        if is_32 {
                            self.emitter.add_r32_r32(Gpr::Rax, Gpr::Rcx);
                        } else {
                            self.emitter.add_r64_r64(Gpr::Rax, Gpr::Rcx);
                        }
                        Cond::B // CF=1
                    }
                    PcodeOpcode::IntSCarry => {
                        if is_32 {
                            self.emitter.add_r32_r32(Gpr::Rax, Gpr::Rcx);
                        } else {
                            self.emitter.add_r64_r64(Gpr::Rax, Gpr::Rcx);
                        }
                        Cond::O // OF=1
                    }
                    _ => {
                        if is_32 {
                            self.emitter.sub_r32_r32(Gpr::Rax, Gpr::Rcx);
                        } else {
                            self.emitter.sub_r64_r64(Gpr::Rax, Gpr::Rcx);
                        }
                        Cond::O // OF=1
                    }
                };
                self.emitter.setcc_bool_r64(cond, Gpr::Rax);
                self.emit_store_vn(out, Gpr::Rax)
            }
            PcodeOpcode::IntDiv
            | PcodeOpcode::IntRem
            | PcodeOpcode::IntSDiv
            | PcodeOpcode::IntSRem => {
                let (Some(out), Some(a), Some(b)) =
                    (op.output.as_ref(), op.inputs.first(), op.inputs.get(1))
                else {
                    return false;
                };
                if a.size != b.size || !matches!(a.size, 1 | 2 | 4 | 8) {
                    return false;
                }
                if !self.emit_load_vn(a, Gpr::Rax) || !self.emit_load_vn(b, Gpr::Rcx) {
                    return false;
                }
                let is_signed = matches!(op.opcode, PcodeOpcode::IntSDiv | PcodeOpcode::IntSRem);
                let is_rem = matches!(op.opcode, PcodeOpcode::IntRem | PcodeOpcode::IntSRem);
                // Widen narrow operands to 64 bits:
                // - Unsigned zero-extension preserves exact quotient/remainder in low N bytes.
                // - Signed sign-extension keeps `MIN_N / -1` non-trapping in 64-bit `idiv`
                //   with low N bytes equal to `MIN_N` (and remainder `0`).
                if is_signed {
                    match a.size {
                        1 => {
                            self.emitter.movsx_r64_r8(Gpr::Rax, Gpr::Rax);
                            self.emitter.movsx_r64_r8(Gpr::Rcx, Gpr::Rcx);
                        }
                        2 => {
                            self.emitter.movsx_r64_r16(Gpr::Rax, Gpr::Rax);
                            self.emitter.movsx_r64_r16(Gpr::Rcx, Gpr::Rcx);
                        }
                        4 => {
                            self.emitter.movsxd_r64_r32(Gpr::Rax, Gpr::Rax);
                            self.emitter.movsxd_r64_r32(Gpr::Rcx, Gpr::Rcx);
                        }
                        _ => {}
                    }
                } else {
                    match a.size {
                        1 => {
                            self.emitter.movzx_r64_r8(Gpr::Rax, Gpr::Rax);
                            self.emitter.movzx_r64_r8(Gpr::Rcx, Gpr::Rcx);
                        }
                        2 => {
                            self.emitter.movzx_r64_r16(Gpr::Rax, Gpr::Rax);
                            self.emitter.movzx_r64_r16(Gpr::Rcx, Gpr::Rcx);
                        }
                        4 => {
                            self.emitter.mov_r32_r32(Gpr::Rax, Gpr::Rax);
                            self.emitter.mov_r32_r32(Gpr::Rcx, Gpr::Rcx);
                        }
                        _ => {}
                    }
                }
                // Guard divide-by-zero cleanly (Fission policy returns 0).
                self.emitter.test_r64_r64(Gpr::Rcx, Gpr::Rcx);
                let zero_patch = self.emitter.jcc_rel32_patchable(Cond::E);
                let overflow_patch = if is_signed {
                    // Guard `i64::MIN / -1` so `idiv` never raises `#DE`; matches `wrapping_div`/`wrapping_rem`.
                    self.emitter.cmp_r64_imm32(Gpr::Rcx, -1);
                    let not_neg1 = self.emitter.jcc_rel32_patchable(Cond::Ne);
                    self.emitter.mov_r64_imm64(Gpr::Rdx, i64::MIN as u64);
                    self.emitter.cmp_r64_r64(Gpr::Rax, Gpr::Rdx);
                    let ovf = self.emitter.jcc_rel32_patchable(Cond::E);
                    let do_div = self.emitter.position();
                    self.emitter.patch_rel32(not_neg1, do_div);
                    self.emitter.cqo();
                    self.emitter.idiv_r64(Gpr::Rcx);
                    Some(ovf)
                } else {
                    self.emitter.xor_r32_r32(Gpr::Rdx, Gpr::Rdx);
                    self.emitter.div_r64(Gpr::Rcx);
                    None
                };
                if is_rem {
                    self.emitter.mov_r64_r64(Gpr::Rax, Gpr::Rdx);
                }
                let done_patch = self.emitter.jmp_rel32_patchable();
                if let Some(ovf) = overflow_patch {
                    let ovf_pos = self.emitter.position();
                    self.emitter.patch_rel32(ovf, ovf_pos);
                    if is_rem {
                        self.emitter.xor_r32_r32(Gpr::Rax, Gpr::Rax);
                    }
                    // For IntSDiv, RAX already holds i64::MIN.
                    let ovf_done = self.emitter.jmp_rel32_patchable();
                    let zero_pos = self.emitter.position();
                    self.emitter.patch_rel32(zero_patch, zero_pos);
                    self.emitter.xor_r32_r32(Gpr::Rax, Gpr::Rax);
                    let done_pos = self.emitter.position();
                    self.emitter.patch_rel32(done_patch, done_pos);
                    self.emitter.patch_rel32(ovf_done, done_pos);
                } else {
                    let zero_pos = self.emitter.position();
                    self.emitter.patch_rel32(zero_patch, zero_pos);
                    self.emitter.xor_r32_r32(Gpr::Rax, Gpr::Rax);
                    let done_pos = self.emitter.position();
                    self.emitter.patch_rel32(done_patch, done_pos);
                }
                self.emit_store_vn(out, Gpr::Rax)
            }
            PcodeOpcode::PopCount => {
                let (Some(out), Some(a)) = (op.output.as_ref(), op.inputs.first()) else {
                    return false;
                };
                if !self.emit_load_vn(a, Gpr::Rax) {
                    return false;
                }
                self.emitter.popcnt_r64_r64(Gpr::Rax, Gpr::Rax);
                self.emit_store_vn(out, Gpr::Rax)
            }
            PcodeOpcode::LzCount => {
                let (Some(out), Some(a)) = (op.output.as_ref(), op.inputs.first()) else {
                    return false;
                };
                if !matches!(a.size, 1 | 2 | 4 | 8) || !self.emit_load_vn(a, Gpr::Rax) {
                    return false;
                }
                self.emitter.lzcnt_r64_r64(Gpr::Rax, Gpr::Rax);
                let pad_bits = ((8 - a.size) * 8) as i32;
                if pad_bits > 0 {
                    self.emitter.sub_r64_imm32(Gpr::Rax, pad_bits);
                }
                self.emit_store_vn(out, Gpr::Rax)
            }
            PcodeOpcode::IntNegate => {
                let (Some(out), Some(a)) = (op.output.as_ref(), op.inputs.first()) else {
                    return false;
                };
                if !self.emit_load_vn(a, Gpr::Rax) {
                    return false;
                }
                self.emitter.not_r64(Gpr::Rax);
                self.emit_store_vn(out, Gpr::Rax)
            }
            PcodeOpcode::Int2Comp => {
                let (Some(out), Some(a)) = (op.output.as_ref(), op.inputs.first()) else {
                    return false;
                };
                if !self.emit_load_vn(a, Gpr::Rax) {
                    return false;
                }
                self.emitter.neg_r64(Gpr::Rax);
                self.emit_store_vn(out, Gpr::Rax)
            }
            PcodeOpcode::BoolNegate => {
                let (Some(out), Some(a)) = (op.output.as_ref(), op.inputs.first()) else {
                    return false;
                };
                if !self.emit_load_vn(a, Gpr::Rax) {
                    return false;
                }
                self.emitter.test_r64_r64(Gpr::Rax, Gpr::Rax);
                self.emitter.setcc_bool_r64(Cond::E, Gpr::Rax);
                self.emit_store_vn(out, Gpr::Rax)
            }
            PcodeOpcode::IntLeft | PcodeOpcode::IntRight | PcodeOpcode::IntSRight => {
                self.emit_shift(op)
            }
            PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
            | PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual => {
                let (Some(out), Some(a), Some(b)) =
                    (op.output.as_ref(), op.inputs.first(), op.inputs.get(1))
                else {
                    return false;
                };
                let is_signed = matches!(
                    op.opcode,
                    PcodeOpcode::IntSLess | PcodeOpcode::IntSLessEqual
                );
                if is_signed && (a.size != b.size || !matches!(a.size, 1 | 2 | 4 | 8)) {
                    return false;
                }
                if a.is_constant && b.is_constant && a.size == 8 && b.size == 8 {
                    let av = a.constant_val as u64;
                    let bv = b.constant_val as u64;
                    let res = match op.opcode {
                        PcodeOpcode::IntEqual => av == bv,
                        PcodeOpcode::IntNotEqual => av != bv,
                        PcodeOpcode::IntLess => av < bv,
                        PcodeOpcode::IntLessEqual => av <= bv,
                        PcodeOpcode::IntSLess => (av as i64) < (bv as i64),
                        PcodeOpcode::IntSLessEqual => (av as i64) <= (bv as i64),
                        _ => unreachable!(),
                    };
                    self.emitter.mov_r64_imm64(Gpr::Rax, u64::from(res));
                    return self.emit_store_vn(out, Gpr::Rax);
                }
                if !self.emit_load_vn(a, Gpr::Rax) {
                    return false;
                }
                let narrow_signed = is_signed && a.size < 8;
                // Mask constants to their declared width before checking imm32 encodability
                // so dirty high bits or negative sub-64-bit constants never leak into `cmp`.
                let cmp_imm32 = if !narrow_signed && b.is_constant {
                    i32::try_from(mask_const(b.constant_val, b.size) as i64).ok()
                } else {
                    None
                };
                if let Some(imm) = cmp_imm32 {
                    self.emitter.cmp_r64_imm32(Gpr::Rax, imm);
                } else {
                    if !self.emit_load_vn(b, Gpr::Rcx) {
                        return false;
                    }
                    if narrow_signed {
                        match a.size {
                            1 => {
                                self.emitter.movsx_r64_r8(Gpr::Rax, Gpr::Rax);
                                self.emitter.movsx_r64_r8(Gpr::Rcx, Gpr::Rcx);
                            }
                            2 => {
                                self.emitter.movsx_r64_r16(Gpr::Rax, Gpr::Rax);
                                self.emitter.movsx_r64_r16(Gpr::Rcx, Gpr::Rcx);
                            }
                            4 => {
                                self.emitter.movsxd_r64_r32(Gpr::Rax, Gpr::Rax);
                                self.emitter.movsxd_r64_r32(Gpr::Rcx, Gpr::Rcx);
                            }
                            _ => {}
                        }
                    }
                    self.emitter.cmp_r64_r64(Gpr::Rax, Gpr::Rcx);
                }
                let cond = match op.opcode {
                    PcodeOpcode::IntEqual => Cond::E,
                    PcodeOpcode::IntNotEqual => Cond::Ne,
                    PcodeOpcode::IntLess => Cond::B,
                    PcodeOpcode::IntLessEqual => Cond::Be,
                    PcodeOpcode::IntSLess => Cond::L,
                    PcodeOpcode::IntSLessEqual => Cond::Le,
                    _ => unreachable!(),
                };
                self.emitter.setcc_bool_r64(cond, Gpr::Rax);
                self.emit_store_vn(out, Gpr::Rax)
            }
            PcodeOpcode::IntZExt => {
                let (Some(out), Some(a)) = (op.output.as_ref(), op.inputs.first()) else {
                    return false;
                };
                if !self.emit_load_vn(a, Gpr::Rax) {
                    return false;
                }
                match a.size {
                    1 => self.emitter.movzx_r64_r8(Gpr::Rax, Gpr::Rax),
                    2 => self.emitter.movzx_r64_r16(Gpr::Rax, Gpr::Rax),
                    4 => self.emitter.mov_r32_r32(Gpr::Rax, Gpr::Rax),
                    8 => {}
                    _ => return false,
                }
                self.emit_store_vn(out, Gpr::Rax)
            }
            PcodeOpcode::IntSExt => {
                let (Some(out), Some(a)) = (op.output.as_ref(), op.inputs.first()) else {
                    return false;
                };
                if !self.emit_load_vn(a, Gpr::Rax) {
                    return false;
                }
                match a.size {
                    1 => self.emitter.movsx_r64_r8(Gpr::Rax, Gpr::Rax),
                    2 => self.emitter.movsx_r64_r16(Gpr::Rax, Gpr::Rax),
                    4 => self.emitter.movsxd_r64_r32(Gpr::Rax, Gpr::Rax),
                    8 => {}
                    _ => return false,
                }
                self.emit_store_vn(out, Gpr::Rax)
            }
            PcodeOpcode::SubPiece => {
                let (Some(out), Some(a), Some(skip)) =
                    (op.output.as_ref(), op.inputs.first(), op.inputs.get(1))
                else {
                    return false;
                };
                if !skip.is_constant
                    || !matches!(a.size, 1 | 2 | 4 | 8)
                    || !matches!(out.size, 1 | 2 | 4 | 8)
                {
                    return false;
                }
                let skip_bytes = mask_const(skip.constant_val, skip.size);
                if skip_bytes >= u64::from(a.size) {
                    self.emitter.xor_r32_r32(Gpr::Rax, Gpr::Rax);
                    return self.emit_store_vn(out, Gpr::Rax);
                }
                if !self.emit_load_vn(a, Gpr::Rax) {
                    return false;
                }
                let shift = (skip_bytes * 8) as u8;
                if shift > 0 {
                    self.emitter.shr_r64_imm8(Gpr::Rax, shift);
                }
                self.emit_store_vn(out, Gpr::Rax)
            }
            PcodeOpcode::Piece => {
                let (Some(out), Some(hi), Some(lo)) =
                    (op.output.as_ref(), op.inputs.first(), op.inputs.get(1))
                else {
                    return false;
                };
                if !matches!(hi.size, 1 | 2 | 4)
                    || !matches!(lo.size, 1 | 2 | 4)
                    || hi.size + lo.size > 8
                    || !matches!(out.size, 1 | 2 | 4 | 8)
                {
                    return false;
                }
                if !self.emit_load_vn(hi, Gpr::Rax) || !self.emit_load_vn(lo, Gpr::Rcx) {
                    return false;
                }
                self.emitter.shl_r64_imm8(Gpr::Rax, (lo.size * 8) as u8);
                self.emitter.or_r64_r64(Gpr::Rax, Gpr::Rcx);
                self.emit_store_vn(out, Gpr::Rax)
            }
            PcodeOpcode::Load => {
                let (Some(out), Some(space), Some(ptr_vn)) =
                    (op.output.as_ref(), op.inputs.first(), op.inputs.get(1))
                else {
                    return false;
                };
                if !space.is_constant
                    || space.constant_val as u64 != self.ram_space
                    || !matches!(out.size, 1 | 2 | 4 | 8)
                    || self.slot_offset(out).is_none()
                {
                    return false;
                }
                if !self.emit_load_vn(ptr_vn, Gpr::R8) {
                    return false;
                }
                // Reject unaligned accesses on the fast path so multi-byte loads can
                // never straddle a 4 KiB page boundary or run off the end of a page.
                let align_slow = if out.size > 1 {
                    self.emitter.test_r64_imm32(Gpr::R8, (out.size - 1) as i32);
                    Some(self.emitter.jcc_rel32_patchable(Cond::Ne))
                } else {
                    None
                };
                // 4-instruction inline direct-mapped SoftTLB fast path:
                //   R9  = va & !0xFFF
                //   R10 = ((va >> 12) & SOFT_TLB_MASK) << 5
                //   cmp [R14 + R10 + OFFSET_READ_TAG], R9
                //   jne slow_load
                self.emitter.mov_r64_r64(Gpr::R9, Gpr::R8);
                self.emitter.and_r64_imm32(Gpr::R9, !0x0FFF);
                self.emitter.mov_r64_r64(Gpr::R10, Gpr::R8);
                self.emitter.shr_r64_imm8(Gpr::R10, 12);
                self.emitter.and_r64_imm32(Gpr::R10, SOFT_TLB_MASK as i32);
                self.emitter.shl_r64_imm8(Gpr::R10, 5);
                self.emitter.cmp_mem64_bi_r64(
                    Gpr::R14,
                    Gpr::R10,
                    TlbEntry::OFFSET_READ_TAG,
                    Gpr::R9,
                );
                let slow_patch = self.emitter.jcc_rel32_patchable(Cond::Ne);

                // Fast hit: Rax = [hva_addend + guest_va]
                self.emitter.mov_r64_mem_bi(
                    Gpr::R9,
                    Gpr::R14,
                    Gpr::R10,
                    TlbEntry::OFFSET_HVA_ADDEND,
                );
                self.emitter.add_r64_r64(Gpr::R9, Gpr::R8);
                match out.size {
                    1 => self.emitter.movzx_r64_mem8(Gpr::Rax, Gpr::R9, 0),
                    2 => self.emitter.movzx_r64_mem16(Gpr::Rax, Gpr::R9, 0),
                    4 => self.emitter.mov_r32_mem(Gpr::Rax, Gpr::R9, 0),
                    8 => self.emitter.mov_r64_mem(Gpr::Rax, Gpr::R9, 0),
                    _ => return false,
                }
                let done_patch = self.emitter.jmp_rel32_patchable();

                // Slow path trampoline call (cold stub keeps fast hit path cache-resident).
                let slow_pos = self.emitter.position();
                if let Some(p) = align_slow {
                    self.emitter.patch_rel32(p, slow_pos);
                }
                self.emitter.patch_rel32(slow_patch, slow_pos);
                self.emit_flush_dirty_non_mutating();
                match self.abi {
                    HostAbi::Win64 => {
                        self.emitter.mov_r64_r64(Gpr::Rcx, Gpr::R15);
                        self.emitter.mov_r64_r64(Gpr::Rdx, Gpr::R8);
                        self.emitter.mov_r32_imm32(Gpr::R8, out.size);
                    }
                    HostAbi::SysV => {
                        self.emitter.mov_r64_r64(Gpr::Rdi, Gpr::R15);
                        self.emitter.mov_r64_r64(Gpr::Rsi, Gpr::R8);
                        self.emitter.mov_r32_imm32(Gpr::Rdx, out.size);
                    }
                }
                self.emitter
                    .mov_r64_mem(Gpr::Rax, Gpr::R15, offset::SLOW_LOAD);
                self.emitter.call_r64(Gpr::Rax);
                self.emit_reload_cached_non_mutating();

                let done_pos = self.emitter.position();
                self.emitter.patch_rel32(done_patch, done_pos);
                self.emit_store_vn(out, Gpr::Rax)
            }
            PcodeOpcode::Store => {
                let (Some(space), Some(ptr_vn), Some(val_vn)) =
                    (op.inputs.first(), op.inputs.get(1), op.inputs.get(2))
                else {
                    return false;
                };
                if !space.is_constant
                    || space.constant_val as u64 != self.ram_space
                    || !matches!(val_vn.size, 1 | 2 | 4 | 8)
                {
                    return false;
                }
                if !self.emit_load_vn(ptr_vn, Gpr::R8) || !self.emit_load_vn(val_vn, Gpr::R11) {
                    return false;
                }
                let align_slow = if val_vn.size > 1 {
                    self.emitter
                        .test_r64_imm32(Gpr::R8, (val_vn.size - 1) as i32);
                    Some(self.emitter.jcc_rel32_patchable(Cond::Ne))
                } else {
                    None
                };
                self.emitter.mov_r64_r64(Gpr::R9, Gpr::R8);
                self.emitter.and_r64_imm32(Gpr::R9, !0x0FFF);
                self.emitter.mov_r64_r64(Gpr::R10, Gpr::R8);
                self.emitter.shr_r64_imm8(Gpr::R10, 12);
                self.emitter.and_r64_imm32(Gpr::R10, SOFT_TLB_MASK as i32);
                self.emitter.shl_r64_imm8(Gpr::R10, 5);
                self.emitter.cmp_mem64_bi_r64(
                    Gpr::R14,
                    Gpr::R10,
                    TlbEntry::OFFSET_WRITE_TAG,
                    Gpr::R9,
                );
                let slow_patch = self.emitter.jcc_rel32_patchable(Cond::Ne);

                self.emitter.mov_r64_mem_bi(
                    Gpr::R9,
                    Gpr::R14,
                    Gpr::R10,
                    TlbEntry::OFFSET_HVA_ADDEND,
                );
                self.emitter.add_r64_r64(Gpr::R9, Gpr::R8);
                match val_vn.size {
                    1 => self.emitter.mov_mem_r8(Gpr::R9, 0, Gpr::R11),
                    2 => self.emitter.mov_mem_r16(Gpr::R9, 0, Gpr::R11),
                    4 => self.emitter.mov_mem_r32(Gpr::R9, 0, Gpr::R11),
                    8 => self.emitter.mov_mem_r64(Gpr::R9, 0, Gpr::R11),
                    _ => return false,
                }
                let done_patch = self.emitter.jmp_rel32_patchable();

                let slow_pos = self.emitter.position();
                if let Some(p) = align_slow {
                    self.emitter.patch_rel32(p, slow_pos);
                }
                self.emitter.patch_rel32(slow_patch, slow_pos);
                self.emit_flush_dirty_non_mutating();
                match self.abi {
                    HostAbi::Win64 => {
                        self.emitter.mov_r64_r64(Gpr::Rcx, Gpr::R15);
                        self.emitter.mov_r64_r64(Gpr::Rdx, Gpr::R8);
                        self.emitter.mov_r64_r64(Gpr::R8, Gpr::R11);
                        self.emitter.mov_r32_imm32(Gpr::R9, val_vn.size);
                    }
                    HostAbi::SysV => {
                        self.emitter.mov_r64_r64(Gpr::Rdi, Gpr::R15);
                        self.emitter.mov_r64_r64(Gpr::Rsi, Gpr::R8);
                        self.emitter.mov_r64_r64(Gpr::Rdx, Gpr::R11);
                        self.emitter.mov_r32_imm32(Gpr::Rcx, val_vn.size);
                    }
                }
                self.emitter
                    .mov_r64_mem(Gpr::Rax, Gpr::R15, offset::SLOW_STORE);
                self.emitter.call_r64(Gpr::Rax);
                self.emit_reload_cached_non_mutating();

                let done_pos = self.emitter.position();
                self.emitter.patch_rel32(done_patch, done_pos);
                true
            }
            PcodeOpcode::Branch | PcodeOpcode::Call => {
                let Some(target) = op.inputs.first() else {
                    return false;
                };
                if target.is_constant {
                    return false;
                }
                self.flush_and_clear_cache();
                let slot = self.emitter.jmp_rel32_patchable();
                chain_slots.push(ChainSlot {
                    from_pc: op.address,
                    target_pc: target.offset,
                    patch_offset: slot.0,
                });
                let stub = self.emitter.position();
                self.emitter.patch_rel32(slot, stub);
                self.emit_exit_imm(target.offset, JitExitReason::Branch, 0);
                epilogue_jumps.push(self.emitter.jmp_rel32_patchable());
                true
            }
            PcodeOpcode::CBranch => {
                let (Some(target), Some(cond)) = (op.inputs.first(), op.inputs.get(1)) else {
                    return false;
                };
                if target.is_constant || !self.emit_load_vn(cond, Gpr::Rax) {
                    return false;
                }
                self.emitter.test_r64_r64(Gpr::Rax, Gpr::Rax);
                let not_taken = self.emitter.jcc_rel32_patchable(Cond::E);
                // Taken path flushes dirty slots without invalidating the fallthrough cache.
                self.emit_flush_dirty_non_mutating();
                let slot = self.emitter.jmp_rel32_patchable();
                chain_slots.push(ChainSlot {
                    from_pc: op.address,
                    target_pc: target.offset,
                    patch_offset: slot.0,
                });
                let stub = self.emitter.position();
                self.emitter.patch_rel32(slot, stub);
                self.emit_exit_imm(target.offset, JitExitReason::Branch, 0);
                epilogue_jumps.push(self.emitter.jmp_rel32_patchable());
                let next_pos = self.emitter.position();
                self.emitter.patch_rel32(not_taken, next_pos);
                true
            }
            PcodeOpcode::BranchInd | PcodeOpcode::CallInd | PcodeOpcode::Return => {
                let Some(target) = op.inputs.first() else {
                    return false;
                };
                if !self.emit_load_vn(target, Gpr::Rax) {
                    return false;
                }
                // `flush_and_clear_cache` only emits `mov [R15+off], gpr`, preserving RAX.
                self.flush_and_clear_cache();
                // Inline direct-mapped IBTC lookup (bypasses Rust dispatcher on hot RET/CALL reg).
                // Jumps to target's post-prologue chain_entry_ptr (still budget-checked!).
                self.emitter
                    .mov_r64_mem(Gpr::R10, Gpr::R15, offset::IBTC_PTR);
                self.emitter.test_r64_r64(Gpr::R10, Gpr::R10);
                let miss_null = self.emitter.jcc_rel32_patchable(Cond::E);
                self.emitter.mov_r64_r64(Gpr::R9, Gpr::Rax);
                self.emitter.shr_r64_imm8(Gpr::R9, 1);
                self.emitter.and_r64_imm32(Gpr::R9, IBTC_MASK as i32);
                self.emitter.shl_r64_imm8(Gpr::R9, 4);
                self.emitter.cmp_mem64_bi_r64(
                    Gpr::R10,
                    Gpr::R9,
                    IbtcEntry::OFFSET_GUEST_PC,
                    Gpr::Rax,
                );
                let miss_tag = self.emitter.jcc_rel32_patchable(Cond::Ne);
                self.emitter.mov_r64_mem_bi(
                    Gpr::R11,
                    Gpr::R10,
                    Gpr::R9,
                    IbtcEntry::OFFSET_NATIVE_PTR,
                );
                self.emitter.jmp_r64(Gpr::R11);

                let miss_pos = self.emitter.position();
                self.emitter.patch_rel32(miss_null, miss_pos);
                self.emitter.patch_rel32(miss_tag, miss_pos);
                self.emit_exit_reg(Gpr::Rax, JitExitReason::Indirect, 0);
                epilogue_jumps.push(self.emitter.jmp_rel32_patchable());
                true
            }
            _ => false,
        }
    }
}

/// Zero-extend a p-code constant to its declared varnode byte width.
#[inline]
fn mask_const(val: i64, size: u32) -> u64 {
    let raw = val as u64;
    match size {
        1 => raw & 0xFF,
        2 => raw & 0xFFFF,
        4 => raw & 0xFFFF_FFFF,
        _ => raw,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg_vn(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: 2,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn const_vn(val: u64, size: u32) -> Varnode {
        Varnode::constant(val as i64, size)
    }

    fn op(opcode: PcodeOpcode, inputs: Vec<Varnode>, output: Option<Varnode>) -> PcodeOp {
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
    fn win64_compiler_lowers_alu_mem_and_chain_slot() {
        let mut compiler = BlockCompiler::new(HostAbi::Win64, 2, 1, 3);
        let ops = vec![
            op(
                PcodeOpcode::IntAdd,
                vec![reg_vn(0, 8), const_vn(7, 8)],
                Some(reg_vn(8, 8)),
            ),
            op(
                PcodeOpcode::Load,
                vec![const_vn(3, 8), reg_vn(8, 8)],
                Some(reg_vn(16, 8)),
            ),
            op(
                PcodeOpcode::Store,
                vec![const_vn(3, 8), reg_vn(8, 8), reg_vn(16, 8)],
                None,
            ),
            op(
                PcodeOpcode::Branch,
                vec![Varnode {
                    space_id: 3,
                    offset: 0x2000,
                    size: 8,
                    is_constant: false,
                    constant_val: 0,
                }],
                None,
            ),
        ];

        let compiled = compiler.compile(0x1000, &ops, 0x1008, 4).unwrap();
        assert_eq!(compiled.ops_compiled, 4);
        assert_eq!(compiled.fell_back_at, None);
        assert_eq!(compiled.chain_slots.len(), 1);
        assert_eq!(compiled.chain_slots[0].target_pc, 0x2000);
        // Verify Win64 prologue starts with callee-saved register pushes.
        assert_eq!(&compiled.code[0..2], &[0x53, 0x55]); // push rbx; push rbp
        assert!(compiled.chain_entry_offset > 0);

        // Verify the entire emitted Win64 translation block disassembles cleanly via llvm-mc.
        if let Ok(output) = std::process::Command::new("llvm-mc")
            .args(["-disassemble", "-triple=x86_64-pc-windows-msvc"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                let hex: Vec<String> = compiled.code.iter().map(|x| format!("0x{x:02x}")).collect();
                child
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(hex.join(" ").as_bytes())?;
                child.wait_with_output()
            })
        {
            assert!(
                output.status.success(),
                "llvm-mc rejected compiled Win64 block:\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let asm = String::from_utf8_lossy(&output.stdout);
            assert!(
                asm.contains("pushq\t%rbx") || asm.contains("push\trbx"),
                "{asm}"
            );
            assert!(asm.contains("retq") || asm.contains("ret"), "{asm}");
        }
    }

    #[test]
    fn unsupported_opcode_emits_clean_fallback_exit() {
        let mut compiler = BlockCompiler::new(HostAbi::Win64, 2, 1, 3);
        let ops = vec![
            op(PcodeOpcode::Copy, vec![const_vn(1, 8)], Some(reg_vn(0, 8))),
            op(
                PcodeOpcode::FloatAdd,
                vec![reg_vn(0, 8), reg_vn(8, 8)],
                Some(reg_vn(16, 8)),
            ),
        ];
        let compiled = compiler.compile(0x4000, &ops, 0x4008, 2).unwrap();
        assert_eq!(compiled.ops_compiled, 1);
        assert_eq!(compiled.fell_back_at, Some(1));
    }

    #[test]
    fn win64_compiler_lowers_flags_div_bitops_and_imm32_folding() {
        let mut compiler = BlockCompiler::new(HostAbi::Win64, 2, 1, 3);
        let ops = vec![
            op(
                PcodeOpcode::IntAdd,
                vec![reg_vn(0, 8), const_vn(123, 8)],
                Some(reg_vn(0, 8)),
            ),
            op(
                PcodeOpcode::IntSub,
                vec![reg_vn(0, 8), const_vn((-5i64) as u64, 8)],
                Some(reg_vn(0, 8)),
            ),
            op(
                PcodeOpcode::IntAnd,
                vec![reg_vn(0, 8), const_vn(0xFF, 8)],
                Some(reg_vn(0, 8)),
            ),
            op(
                PcodeOpcode::IntOr,
                vec![reg_vn(0, 8), const_vn(0x100, 8)],
                Some(reg_vn(0, 8)),
            ),
            op(
                PcodeOpcode::IntXor,
                vec![reg_vn(0, 8), const_vn(0x55, 8)],
                Some(reg_vn(0, 8)),
            ),
            op(
                PcodeOpcode::IntCarry,
                vec![reg_vn(0, 8), reg_vn(8, 8)],
                Some(reg_vn(16, 1)),
            ),
            op(
                PcodeOpcode::IntSCarry,
                vec![reg_vn(0, 8), reg_vn(8, 8)],
                Some(reg_vn(24, 1)),
            ),
            op(
                PcodeOpcode::IntSBorrow,
                vec![reg_vn(0, 8), reg_vn(8, 8)],
                Some(reg_vn(32, 1)),
            ),
            op(
                PcodeOpcode::IntDiv,
                vec![reg_vn(0, 8), reg_vn(8, 8)],
                Some(reg_vn(40, 8)),
            ),
            op(
                PcodeOpcode::IntRem,
                vec![reg_vn(0, 8), reg_vn(8, 8)],
                Some(reg_vn(48, 8)),
            ),
            op(
                PcodeOpcode::IntSDiv,
                vec![reg_vn(0, 8), reg_vn(8, 8)],
                Some(reg_vn(56, 8)),
            ),
            op(
                PcodeOpcode::IntSRem,
                vec![reg_vn(0, 8), reg_vn(8, 8)],
                Some(reg_vn(64, 8)),
            ),
            op(
                PcodeOpcode::PopCount,
                vec![reg_vn(0, 8)],
                Some(reg_vn(72, 8)),
            ),
            op(
                PcodeOpcode::LzCount,
                vec![reg_vn(0, 4)],
                Some(reg_vn(80, 8)),
            ),
            op(
                PcodeOpcode::IntLess,
                vec![reg_vn(0, 8), const_vn(42, 8)],
                Some(reg_vn(88, 1)),
            ),
        ];

        let compiled = compiler.compile(0x5000, &ops, 0x5040, 15).unwrap();
        assert_eq!(compiled.ops_compiled, ops.len());
        assert_eq!(compiled.fell_back_at, None);

        // Verify emitted Win64 sequence disassembles cleanly and contains expected instructions.
        if let Ok(output) = std::process::Command::new("llvm-mc")
            .args(["-disassemble", "-triple=x86_64-pc-windows-msvc"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                let hex: Vec<String> = compiled.code.iter().map(|x| format!("0x{x:02x}")).collect();
                child
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(hex.join(" ").as_bytes())?;
                child.wait_with_output()
            })
        {
            assert!(
                output.status.success(),
                "llvm-mc rejected compiled flags/div/bitops block:\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let asm = String::from_utf8_lossy(&output.stdout);
            assert!(asm.contains("popcnt"), "{asm}");
            assert!(asm.contains("lzcnt"), "{asm}");
            assert!(asm.contains("idiv"), "{asm}");
            assert!(asm.contains("divq") || asm.contains("div\t"), "{asm}");
            assert!(asm.contains("cqto") || asm.contains("cqo"), "{asm}");
            assert!(asm.contains("setb") && asm.contains("seto"), "{asm}");
            assert!(
                asm.contains("subq\t$32, %rax") || asm.contains("sub\trax, 32"),
                "{asm}"
            );
        }
    }

    #[test]
    fn sub64_carry_div_and_signed_cmp_fall_back_safely() {
        let mut compiler = BlockCompiler::new(HostAbi::Win64, 2, 1, 3);
        // Odd-width carry/overflow/borrow and odd/mismatched div/rem fall back cleanly.
        for (opcode, sz) in [
            (PcodeOpcode::IntCarry, 3),
            (PcodeOpcode::IntSCarry, 3),
            (PcodeOpcode::IntSBorrow, 3),
            (PcodeOpcode::IntDiv, 3),
            (PcodeOpcode::IntSDiv, 16),
        ] {
            let ops = vec![op(
                opcode,
                vec![reg_vn(0, sz), reg_vn(8, sz)],
                Some(reg_vn(16, sz)),
            )];
            let compiled = compiler.compile(0x6000, &ops, 0x6004, 1).unwrap();
            assert_eq!(compiled.ops_compiled, 0, "expected fallback for {opcode:?}");
            assert_eq!(
                compiled.fell_back_at,
                Some(0),
                "expected fallback for {opcode:?}"
            );
        }
        // Mismatched operand widths for div/rem fall back safely.
        let mismatch = vec![op(
            PcodeOpcode::IntDiv,
            vec![reg_vn(0, 4), reg_vn(8, 8)],
            Some(reg_vn(16, 4)),
        )];
        assert_eq!(
            compiler
                .compile(0x6010, &mismatch, 0x6014, 1)
                .unwrap()
                .fell_back_at,
            Some(0)
        );
        // Oversized shift operands (>8 bytes) fall back safely.
        let wide_shift = vec![op(
            PcodeOpcode::IntSRight,
            vec![reg_vn(0, 16), const_vn(1, 1)],
            Some(reg_vn(16, 16)),
        )];
        assert_eq!(
            compiler
                .compile(0x6020, &wide_shift, 0x6024, 1)
                .unwrap()
                .fell_back_at,
            Some(0)
        );
        // Sub-64-bit arithmetic right shift must emit sign-extension (`movsxd`/`movsx`).
        let sright32 = vec![op(
            PcodeOpcode::IntSRight,
            vec![reg_vn(0, 4), const_vn(1, 1)],
            Some(reg_vn(8, 4)),
        )];
        let sr_compiled = compiler.compile(0x6030, &sright32, 0x6034, 1).unwrap();
        assert_eq!(sr_compiled.fell_back_at, None);
        assert!(
            sr_compiled.code.windows(3).any(|w| w == [0x48, 0x63, 0xC0]),
            "expected movsxd rax, eax before sar for 32-bit IntSRight"
        );
        // Constant overshift >= 64 must zero result (IntLeft/IntRight), not mask by 63.
        let overshift = vec![op(
            PcodeOpcode::IntLeft,
            vec![reg_vn(0, 8), const_vn(64, 8)],
            Some(reg_vn(8, 8)),
        )];
        let ov_compiled = compiler.compile(0x6040, &overshift, 0x6044, 1).unwrap();
        assert_eq!(ov_compiled.fell_back_at, None);
        assert!(
            ov_compiled.code.windows(2).any(|w| w == [0x31, 0xC0]),
            "expected xor eax, eax for constant IntLeft >= 64"
        );
        // SubPiece skip >= a.size must emit zero (no & 0x3F wraparound).
        let sub_oob = vec![op(
            PcodeOpcode::SubPiece,
            vec![reg_vn(0, 8), const_vn(8, 4)],
            Some(reg_vn(8, 8)),
        )];
        let sp_compiled = compiler.compile(0x6050, &sub_oob, 0x6054, 1).unwrap();
        assert_eq!(sp_compiled.fell_back_at, None);
        assert!(
            sp_compiled.code.windows(2).any(|w| w == [0x31, 0xC0]),
            "expected xor eax, eax for SubPiece skip >= a.size"
        );
        // Piece(hi:4, lo:4) -> 8 compiles natively; oversized Piece falls back.
        let piece_ok = vec![op(
            PcodeOpcode::Piece,
            vec![reg_vn(0, 4), reg_vn(8, 4)],
            Some(reg_vn(16, 8)),
        )];
        assert_eq!(
            compiler
                .compile(0x6060, &piece_ok, 0x6064, 1)
                .unwrap()
                .fell_back_at,
            None
        );
        let piece_wide = vec![op(
            PcodeOpcode::Piece,
            vec![reg_vn(0, 8), reg_vn(8, 8)],
            Some(reg_vn(16, 16)),
        )];
        assert_eq!(
            compiler
                .compile(0x6070, &piece_wide, 0x6074, 1)
                .unwrap()
                .fell_back_at,
            Some(0)
        );
        // 1/2/4-byte carry/overflow/borrow and 1/2/4-byte signed compares now compile natively
        // (matching AArch64 backend parity).
        for (opcode, sz) in [
            (PcodeOpcode::IntCarry, 1),
            (PcodeOpcode::IntCarry, 2),
            (PcodeOpcode::IntCarry, 4),
            (PcodeOpcode::IntSCarry, 1),
            (PcodeOpcode::IntSCarry, 2),
            (PcodeOpcode::IntSCarry, 4),
            (PcodeOpcode::IntSBorrow, 1),
            (PcodeOpcode::IntSBorrow, 2),
            (PcodeOpcode::IntSBorrow, 4),
            (PcodeOpcode::IntSLess, 1),
            (PcodeOpcode::IntSLess, 2),
            (PcodeOpcode::IntSLess, 4),
            (PcodeOpcode::IntSLessEqual, 4),
        ] {
            let ops = vec![op(
                opcode,
                vec![reg_vn(0, sz), reg_vn(8, sz)],
                Some(reg_vn(16, 1)),
            )];
            let compiled = compiler.compile(0x6100, &ops, 0x6104, 1).unwrap();
            assert_eq!(
                compiled.ops_compiled, 1,
                "expected native lowering for {opcode:?} size={sz}"
            );
            assert_eq!(compiled.fell_back_at, None);
        }
        // 1/2/4/8-byte IntDiv/IntRem/IntSDiv/IntSRem now compile natively on both backends.
        for opcode in [
            PcodeOpcode::IntDiv,
            PcodeOpcode::IntRem,
            PcodeOpcode::IntSDiv,
            PcodeOpcode::IntSRem,
        ] {
            for sz in [1, 2, 4, 8] {
                let ops = vec![op(
                    opcode,
                    vec![reg_vn(0, sz), reg_vn(8, sz)],
                    Some(reg_vn(16, sz)),
                )];
                let compiled = compiler.compile(0x6200, &ops, 0x6204, 1).unwrap();
                assert_eq!(
                    compiled.ops_compiled, 1,
                    "expected native lowering for {opcode:?} size={sz}"
                );
                assert_eq!(compiled.fell_back_at, None);
            }
        }
    }

    #[test]
    fn win64_cmp_imm32_does_not_sign_extend_negative_sub64_const() {
        let mut compiler = BlockCompiler::new(HostAbi::Win64, 2, 1, 3);
        let ops = vec![op(
            PcodeOpcode::IntEqual,
            vec![reg_vn(0, 4), const_vn((-1i64) as u64, 4)],
            Some(reg_vn(8, 1)),
        )];
        let compiled = compiler.compile(0x7000, &ops, 0x7004, 1).unwrap();
        assert_eq!(compiled.ops_compiled, 1);
        assert_eq!(compiled.fell_back_at, None);
        // Must load constant into RCX and emit `cmp rax, rcx` (48 39 C8), NOT `cmp rax, -1` (48 83 F8 FF).
        assert!(
            compiled.code.windows(3).any(|w| w == [0x48, 0x39, 0xC8]),
            "expected cmp rax, rcx for sub-64 negative const"
        );
        assert!(
            !compiled
                .code
                .windows(4)
                .any(|w| w == [0x48, 0x83, 0xF8, 0xFF]),
            "unexpected sign-extended cmp rax, -1 for sub-64 const"
        );
    }

    #[test]
    fn win64_alu_and_cmp_folds_mask_constants_to_declared_width() {
        let mut compiler = BlockCompiler::new(HostAbi::Win64, 2, 1, 3);
        let r0 = || reg_vn(0, 8);

        // 1. const op const must mask 0x100 (1-byte) to 0, folding 0 + 1 == 1 (not 0x101).
        let fold_ops = vec![op(
            PcodeOpcode::IntAdd,
            vec![const_vn(0x100, 1), const_vn(1, 8)],
            Some(r0()),
        )];
        let folded = compiler.compile(0x7100, &fold_ops, 0x7104, 1).unwrap();
        assert_eq!(folded.ops_compiled, 1);
        assert!(
            !folded
                .code
                .windows(5)
                .any(|w| w == [0xB8, 0x01, 0x01, 0x00, 0x00]),
            "const fold leaked high byte from 1-byte constant 0x100"
        );
        assert!(
            folded
                .code
                .windows(5)
                .any(|w| w == [0xB8, 0x01, 0x00, 0x00, 0x00]),
            "expected masked const fold result `mov eax, 1`"
        );

        // 2. IntAnd(r0_64, const(-1, 4)) must NOT be elided as a noop (must zero upper 32 bits).
        let and_ops = vec![op(
            PcodeOpcode::IntAnd,
            vec![r0(), const_vn((-1i64) as u64, 4)],
            Some(r0()),
        )];
        let and_c = compiler.compile(0x7200, &and_ops, 0x7204, 1).unwrap();
        assert_eq!(and_c.ops_compiled, 1);
        assert!(
            and_c.code.windows(3).any(|w| w == [0x48, 0x21, 0xC8]),
            "expected `and rax, rcx` (upper-32 mask) instead of noop elision"
        );

        // 3. IntAdd(r0_64, const(-1, 4)) must NOT emit sign-extended `add reg, -1`.
        let add_ops = vec![op(
            PcodeOpcode::IntAdd,
            vec![r0(), const_vn((-1i64) as u64, 4)],
            Some(r0()),
        )];
        let add_c = compiler.compile(0x7300, &add_ops, 0x7304, 1).unwrap();
        assert_eq!(add_c.ops_compiled, 1);
        assert!(
            add_c.code.windows(3).any(|w| w == [0x48, 0x01, 0xC8]),
            "expected `add rax, rcx` with zero-extended 0xFFFF_FFFF"
        );

        // 4. IntEqual(r0_64, const(0x100, 1)) must compare against masked 0, not 0x100.
        let cmp_ops = vec![op(
            PcodeOpcode::IntEqual,
            vec![r0(), const_vn(0x100, 1)],
            Some(reg_vn(8, 1)),
        )];
        let cmp_c = compiler.compile(0x7400, &cmp_ops, 0x7404, 1).unwrap();
        assert_eq!(cmp_c.ops_compiled, 1);
        assert!(
            cmp_c.code.windows(4).any(|w| w == [0x48, 0x83, 0xF8, 0x00]),
            "expected `cmp rax, 0` for masked 1-byte constant 0x100"
        );
        assert!(
            !cmp_c
                .code
                .windows(6)
                .any(|w| w == [0x48, 0x81, 0xF8, 0x00, 0x01, 0x00]
                    || w == [0x48, 0x3D, 0x00, 0x01, 0x00, 0x00]),
            "unexpected unmasked cmp against 0x100"
        );
    }

    #[test]
    fn reg_cache_keeps_hot_64bit_updates_in_callee_saved_gpr() {
        let mut compiler = BlockCompiler::new(HostAbi::Win64, 2, 1, 3);
        let r0 = || reg_vn(0, 8);
        let ops = vec![
            op(PcodeOpcode::IntAdd, vec![r0(), const_vn(1, 8)], Some(r0())),
            op(PcodeOpcode::IntAdd, vec![r0(), const_vn(2, 8)], Some(r0())),
            op(
                PcodeOpcode::IntXor,
                vec![r0(), const_vn(0x55, 8)],
                Some(r0()),
            ),
        ];
        let compiled = compiler.compile(0x8000, &ops, 0x800C, 3).unwrap();
        assert_eq!(compiled.ops_compiled, 3);
        assert!(
            compiled
                .code
                .windows(4)
                .any(|w| w == [0x48, 0x83, 0xC3, 0x01])
        );
        assert!(
            compiled
                .code
                .windows(4)
                .any(|w| w == [0x48, 0x83, 0xC3, 0x02])
        );
        assert!(
            compiled
                .code
                .windows(4)
                .any(|w| w == [0x48, 0x83, 0xF3, 0x55])
        );
        // `mov rbx, [r15]` = 49 8B 1F ; `mov [r15], rbx` = 49 89 1F
        let loads = compiled
            .code
            .windows(3)
            .filter(|w| *w == [0x49, 0x8B, 0x1F])
            .count();
        let stores = compiled
            .code
            .windows(3)
            .filter(|w| *w == [0x49, 0x89, 0x1F])
            .count();
        assert_eq!(loads, 1, "expected single load of r0 into rbx");
        assert_eq!(
            stores, 1,
            "expected single flush of dirty rbx back to [r15+0]"
        );
    }

    #[test]
    fn peephole_eliminates_identity_ops() {
        let mut compiler = BlockCompiler::new(HostAbi::Win64, 2, 1, 3);
        let r0 = || reg_vn(0, 8);
        let ops = vec![
            op(PcodeOpcode::Copy, vec![r0()], Some(r0())),
            op(PcodeOpcode::IntAdd, vec![r0(), const_vn(0, 8)], Some(r0())),
            op(PcodeOpcode::IntSub, vec![r0(), const_vn(0, 8)], Some(r0())),
            op(PcodeOpcode::IntOr, vec![r0(), const_vn(0, 8)], Some(r0())),
            op(PcodeOpcode::IntXor, vec![r0(), const_vn(0, 8)], Some(r0())),
            op(PcodeOpcode::IntMult, vec![r0(), const_vn(1, 8)], Some(r0())),
            op(
                PcodeOpcode::IntAnd,
                vec![r0(), const_vn((-1i64) as u64, 8)],
                Some(r0()),
            ),
        ];
        let compiled = compiler.compile(0x8100, &ops, 0x8110, 0).unwrap();
        assert_eq!(compiled.ops_compiled, ops.len());
        assert!(!compiled.code.windows(3).any(|w| w == [0x49, 0x8B, 0x1F]));
        assert!(!compiled.code.windows(3).any(|w| w == [0x49, 0x89, 0x1F]));
    }

    #[test]
    fn partial_width_write_flushes_and_invalidates_cached_slot() {
        let mut compiler = BlockCompiler::new(HostAbi::Win64, 2, 1, 3);
        let r0_64 = || reg_vn(0, 8);
        let r0_32 = reg_vn(0, 4);
        let ops = vec![
            op(
                PcodeOpcode::IntAdd,
                vec![r0_64(), const_vn(1, 8)],
                Some(r0_64()),
            ),
            op(PcodeOpcode::Copy, vec![const_vn(9, 4)], Some(r0_32)),
            op(
                PcodeOpcode::IntAdd,
                vec![r0_64(), const_vn(2, 8)],
                Some(r0_64()),
            ),
        ];
        let compiled = compiler.compile(0x8200, &ops, 0x8210, 3).unwrap();
        assert_eq!(compiled.ops_compiled, 3);
        let loads = compiled
            .code
            .windows(3)
            .filter(|w| *w == [0x49, 0x8B, 0x1F])
            .count();
        let stores = compiled
            .code
            .windows(3)
            .filter(|w| *w == [0x49, 0x89, 0x1F])
            .count();
        assert_eq!(loads, 2, "expected reload after 32-bit partial write");
        assert_eq!(
            stores, 2,
            "expected flush before 32-bit partial write and at exit"
        );
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn x86_64_live_exec_matches_expected_alu_flags_div_and_tlb() {
        use crate::context::JitContext;
        use crate::exec_mem::CodeSlab;
        use crate::tlb::SoftTlb;

        let mut compiler = BlockCompiler::new(HostAbi::host_default(), 2, 1, 3);
        let r = |idx: u64| reg_vn(idx * 8, 8);
        let ops = vec![
            op(PcodeOpcode::IntAdd, vec![r(0), const_vn(1, 8)], Some(r(0))),
            op(PcodeOpcode::IntAdd, vec![r(0), const_vn(2, 8)], Some(r(0))),
            op(
                PcodeOpcode::IntXor,
                vec![r(0), const_vn(0x55, 8)],
                Some(r(0)),
            ),
            op(
                PcodeOpcode::IntSDiv,
                vec![r(1), const_vn((-1i64) as u64, 8)],
                Some(r(2)),
            ),
            op(
                PcodeOpcode::IntSRem,
                vec![r(1), const_vn((-1i64) as u64, 8)],
                Some(r(3)),
            ),
            op(PcodeOpcode::IntDiv, vec![r(0), const_vn(0, 8)], Some(r(4))),
            op(PcodeOpcode::PopCount, vec![const_vn(0xF0F0, 8)], Some(r(5))),
            op(PcodeOpcode::LzCount, vec![const_vn(1, 4)], Some(r(6))),
            op(PcodeOpcode::Load, vec![const_vn(3, 8), r(8)], Some(r(7))),
            op(PcodeOpcode::Store, vec![const_vn(3, 8), r(9), r(0)], None),
            op(
                PcodeOpcode::IntCarry,
                vec![const_vn(u64::MAX, 8), const_vn(1, 8)],
                Some(r(10)),
            ),
        ];

        let compiled = compiler.compile(0x1000, &ops, 0x1040, 11).unwrap();
        let mut slab = CodeSlab::allocate(64 * 1024).unwrap();
        let (off, _) = slab.append_aligned(&compiled.code).unwrap();
        slab.make_executable().unwrap();

        let mut page = vec![0u8; 4096];
        page[0..8].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        let mut tlb = SoftTlb::new();
        tlb.insert(0x2000, page.as_ptr() as usize, true, false);

        let mut ctx = JitContext::new();
        ctx.remaining_cycles = 100;
        ctx.regs[0] = 10;
        ctx.regs[1] = i64::MIN as u64;
        ctx.regs[8] = 0x2000;
        ctx.regs[9] = 0x2008;

        // SAFETY: `compiled` targets `HostAbi::host_default()` and `slab` is RX.
        unsafe { slab.call_block(off, &mut ctx, &mut tlb) }.unwrap();

        assert_eq!(ctx.regs[0], (10 + 1 + 2) ^ 0x55);
        assert_eq!(ctx.regs[2], i64::MIN as u64);
        assert_eq!(ctx.regs[3], 0);
        assert_eq!(ctx.regs[4], 0);
        assert_eq!(ctx.regs[5], 8);
        assert_eq!(ctx.regs[6], 31);
        assert_eq!(ctx.regs[7], 0x1122_3344_5566_7788);
        assert_eq!(
            u64::from_le_bytes(page[8..16].try_into().unwrap()),
            ctx.regs[0]
        );
        assert_eq!(ctx.regs[10], 1);
        assert_eq!(ctx.remaining_cycles, 89);
        assert_eq!(ctx.exit_pc, 0x1040);
        assert_eq!(ctx.last_exit_reason(), JitExitReason::Branch);
    }

    #[test]
    fn const_folding_and_inline_ibtc_emit_valid_win64_code() {
        let mut compiler = BlockCompiler::new(HostAbi::Win64, 2, 1, 3);
        let ops = vec![
            op(
                PcodeOpcode::IntAdd,
                vec![const_vn(40, 8), const_vn(2, 8)],
                Some(reg_vn(0, 8)),
            ),
            op(
                PcodeOpcode::IntSLess,
                vec![const_vn((-5i64) as u64, 8), const_vn(3, 8)],
                Some(reg_vn(8, 1)),
            ),
            op(PcodeOpcode::Return, vec![reg_vn(16, 8)], None),
        ];
        let compiled = compiler.compile(0x9000, &ops, 0x900C, 3).unwrap();
        assert_eq!(compiled.ops_compiled, 3);
        assert_eq!(compiled.fell_back_at, None);
        // Must contain folded immediate `mov eax, 42` (B8 2A 00 00 00).
        assert!(
            compiled
                .code
                .windows(5)
                .any(|w| w == [0xB8, 0x2A, 0x00, 0x00, 0x00]),
            "expected constant-folded mov eax, 42"
        );
        // Must contain indirect jump `jmp r11` (41 FF E3).
        assert!(
            compiled.code.windows(3).any(|w| w == [0x41, 0xFF, 0xE3]),
            "expected inline IBTC jmp r11"
        );

        if let Ok(output) = std::process::Command::new("llvm-mc")
            .args(["-disassemble", "-triple=x86_64-pc-windows-msvc"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                let hex: Vec<String> = compiled.code.iter().map(|x| format!("0x{x:02x}")).collect();
                child
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(hex.join(" ").as_bytes())?;
                child.wait_with_output()
            })
        {
            assert!(
                output.status.success(),
                "llvm-mc rejected IBTC/const-fold block:\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let asm = String::from_utf8_lossy(&output.stdout);
            assert!(
                asm.contains("jmpq\t*%r11") || asm.contains("jmp\tr11"),
                "{asm}"
            );
        }
    }
}
