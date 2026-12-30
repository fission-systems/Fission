//! Single-pass linear p-code → native x86-64 translation block compiler.
//!
//! Targets **Windows x86-64 (Win64 ABI)** first, with SysV ABI alongside.
//! Every unsupported opcode cleanly emits a `JitExitReason::Fallback` exit so
//! `fission-emulator`'s reference interpreter executes it with zero semantic loss.

use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};
use thiserror::Error;

use crate::chain::ChainSlot;
use crate::context::{JitExitReason, MAX_JIT_REGS, MAX_JIT_UNIQUES, offset};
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

/// Single-pass p-code → x86-64 block compiler reusing `fission-pcode-ir`.
pub struct BlockCompiler {
    abi: HostAbi,
    reg_space: u64,
    unique_space: u64,
    ram_space: u64,
    emitter: X64Emitter,
}

impl BlockCompiler {
    pub fn new(abi: HostAbi, reg_space: u64, unique_space: u64, ram_space: u64) -> Self {
        Self {
            abi,
            reg_space,
            unique_space,
            ram_space,
            emitter: X64Emitter::new(),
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
        if ops.is_empty() {
            return Err(CompileError::EmptyBlock(entry_pc));
        }
        self.emitter.clear();
        let mut chain_slots = Vec::new();
        let mut budget_exits: Vec<PatchOffset> = Vec::new();
        let mut epilogue_jumps: Vec<PatchOffset> = Vec::new();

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
            if !self.lower_op(op, idx, &mut chain_slots, &mut epilogue_jumps) {
                // Emit clean Fallback exit pointing to exact `(entry_pc, idx)`.
                self.emit_exit_imm(entry_pc, JitExitReason::Fallback, idx as u32);
                epilogue_jumps.push(self.emitter.jmp_rel32_patchable());
                fell_back_at = Some(idx);
                terminated = true;
                break;
            }
            ops_compiled += 1;
            if matches!(
                op.opcode,
                PcodeOpcode::Branch | PcodeOpcode::BranchInd | PcodeOpcode::Return
            ) {
                terminated = true;
                break;
            }
        }

        if !terminated {
            // Patchable fallthrough exit slot for direct TB chaining.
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

        // Budget-exhausted exit stub.
        if !budget_exits.is_empty() {
            let budget_pos = self.emitter.position();
            for p in budget_exits {
                self.emitter.patch_rel32(p, budget_pos);
            }
            self.emit_exit_imm(entry_pc, JitExitReason::BudgetExhausted, 0);
        }

        // ── Shared Epilogue ──────────────────────────────────────────────────
        let epilogue_pos = self.emitter.position();
        for p in epilogue_jumps {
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

        Ok(CompiledBlock {
            entry_pc,
            code: self.emitter.as_bytes().to_vec(),
            ops_compiled,
            fell_back_at,
            chain_slots,
            chain_entry_offset,
        })
    }

    fn slot_offset(&self, vn: &Varnode) -> Option<i32> {
        if vn.is_constant || vn.size == 0 || vn.size > 8 || !vn.offset.is_multiple_of(8) {
            return None;
        }
        let idx = (vn.offset / 8) as usize;
        if vn.space_id == self.reg_space && idx < MAX_JIT_REGS {
            Some(offset::REGS + (idx * 8) as i32)
        } else if vn.space_id == self.unique_space && idx < MAX_JIT_UNIQUES {
            Some(offset::UNIQUES + (idx * 8) as i32)
        } else {
            None
        }
    }

    fn emit_load_vn(&mut self, vn: &Varnode, dst: Gpr) -> bool {
        if vn.is_constant {
            self.emitter.mov_r64_imm64(dst, vn.constant_val as u64);
            return true;
        }
        let Some(off) = self.slot_offset(vn) else {
            return false;
        };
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
        match vn.size {
            1 => self.emitter.mov_mem_r8(Gpr::R15, off, src),
            2 => self.emitter.mov_mem_r16(Gpr::R15, off, src),
            4 => self.emitter.mov_mem_r32(Gpr::R15, off, src),
            8 => self.emitter.mov_mem_r64(Gpr::R15, off, src),
            _ => return false,
        }
        true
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
                if !self.emit_load_vn(a, Gpr::Rax) {
                    return false;
                }
                // Fast path: fold signed-32-bit immediate directly into ALU instruction.
                let imm32 = (b.is_constant
                    && b.constant_val >= i64::from(i32::MIN)
                    && b.constant_val <= i64::from(i32::MAX))
                .then_some(b.constant_val as i32);
                if let Some(imm) = imm32
                    && !matches!(op.opcode, PcodeOpcode::IntMult)
                {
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
                if !self.emit_load_vn(b, Gpr::Rcx) {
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
                if a.size != 8 || b.size != 8 {
                    return false;
                }
                if !self.emit_load_vn(a, Gpr::Rax) || !self.emit_load_vn(b, Gpr::Rcx) {
                    return false;
                }
                let cond = match op.opcode {
                    PcodeOpcode::IntCarry => {
                        self.emitter.add_r64_r64(Gpr::Rax, Gpr::Rcx);
                        Cond::B // CF=1
                    }
                    PcodeOpcode::IntSCarry => {
                        self.emitter.add_r64_r64(Gpr::Rax, Gpr::Rcx);
                        Cond::O // OF=1
                    }
                    _ => {
                        self.emitter.sub_r64_r64(Gpr::Rax, Gpr::Rcx);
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
                if a.size != 8 || b.size != 8 {
                    return false;
                }
                if !self.emit_load_vn(a, Gpr::Rax) || !self.emit_load_vn(b, Gpr::Rcx) {
                    return false;
                }
                // Guard divide-by-zero cleanly (Fission policy returns 0).
                self.emitter.test_r64_r64(Gpr::Rcx, Gpr::Rcx);
                let zero_patch = self.emitter.jcc_rel32_patchable(Cond::E);
                let is_signed = matches!(op.opcode, PcodeOpcode::IntSDiv | PcodeOpcode::IntSRem);
                let is_rem = matches!(op.opcode, PcodeOpcode::IntRem | PcodeOpcode::IntSRem);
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
                let (Some(out), Some(a), Some(b)) =
                    (op.output.as_ref(), op.inputs.first(), op.inputs.get(1))
                else {
                    return false;
                };
                if !self.emit_load_vn(a, Gpr::Rax) {
                    return false;
                }
                if b.is_constant {
                    let sh = (b.constant_val & 0x3F) as u8;
                    match op.opcode {
                        PcodeOpcode::IntLeft => self.emitter.shl_r64_imm8(Gpr::Rax, sh),
                        PcodeOpcode::IntRight => self.emitter.shr_r64_imm8(Gpr::Rax, sh),
                        _ => self.emitter.sar_r64_imm8(Gpr::Rax, sh),
                    }
                } else {
                    if !self.emit_load_vn(b, Gpr::Rcx) {
                        return false;
                    }
                    match op.opcode {
                        PcodeOpcode::IntLeft => self.emitter.shl_r64_cl(Gpr::Rax),
                        PcodeOpcode::IntRight => self.emitter.shr_r64_cl(Gpr::Rax),
                        _ => self.emitter.sar_r64_cl(Gpr::Rax),
                    }
                }
                self.emit_store_vn(out, Gpr::Rax)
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
                if matches!(
                    op.opcode,
                    PcodeOpcode::IntSLess | PcodeOpcode::IntSLessEqual
                ) && (a.size != 8 || b.size != 8)
                {
                    return false;
                }
                if !self.emit_load_vn(a, Gpr::Rax) {
                    return false;
                }
                // Only fold negative sign-extended imm32 when both operands are 64-bit,
                // because sub-64-bit values are zero-extended into RAX.
                let can_fold_imm32 = b.is_constant
                    && ((b.constant_val >= 0 && b.constant_val <= i64::from(i32::MAX))
                        || (a.size == 8
                            && b.size == 8
                            && b.constant_val >= i64::from(i32::MIN)
                            && b.constant_val <= i64::from(i32::MAX)));
                if can_fold_imm32 {
                    self.emitter.cmp_r64_imm32(Gpr::Rax, b.constant_val as i32);
                } else {
                    if !self.emit_load_vn(b, Gpr::Rcx) {
                        return false;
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
                if !skip.is_constant || !self.emit_load_vn(a, Gpr::Rax) {
                    return false;
                }
                let shift = ((skip.constant_val as u64).saturating_mul(8) & 0x3F) as u8;
                if shift > 0 {
                    self.emitter.shr_r64_imm8(Gpr::Rax, shift);
                }
                self.emit_store_vn(out, Gpr::Rax)
            }
            PcodeOpcode::Load => {
                let (Some(out), Some(space), Some(ptr_vn)) =
                    (op.output.as_ref(), op.inputs.first(), op.inputs.get(1))
                else {
                    return false;
                };
                if !space.is_constant || space.constant_val as u64 != self.ram_space {
                    return false;
                }
                if !self.emit_load_vn(ptr_vn, Gpr::R8) {
                    return false;
                }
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

                // Slow path trampoline call.
                let slow_pos = self.emitter.position();
                self.emitter.patch_rel32(slow_patch, slow_pos);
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
                if !space.is_constant || space.constant_val as u64 != self.ram_space {
                    return false;
                }
                if !self.emit_load_vn(ptr_vn, Gpr::R8) || !self.emit_load_vn(val_vn, Gpr::R11) {
                    return false;
                }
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
                self.emitter.patch_rel32(slow_patch, slow_pos);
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

                let done_pos = self.emitter.position();
                self.emitter.patch_rel32(done_patch, done_pos);
                true
            }
            PcodeOpcode::Branch => {
                let Some(target) = op.inputs.first() else {
                    return false;
                };
                if target.is_constant {
                    return false;
                }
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
            PcodeOpcode::BranchInd | PcodeOpcode::Return => {
                let Some(target) = op.inputs.first() else {
                    return false;
                };
                if !self.emit_load_vn(target, Gpr::Rax) {
                    return false;
                }
                self.emit_exit_reg(Gpr::Rax, JitExitReason::Indirect, 0);
                epilogue_jumps.push(self.emitter.jmp_rel32_patchable());
                true
            }
            _ => false,
        }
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
        for opcode in [
            PcodeOpcode::IntCarry,
            PcodeOpcode::IntSCarry,
            PcodeOpcode::IntSBorrow,
            PcodeOpcode::IntDiv,
            PcodeOpcode::IntRem,
            PcodeOpcode::IntSDiv,
            PcodeOpcode::IntSRem,
            PcodeOpcode::IntSLess,
            PcodeOpcode::IntSLessEqual,
        ] {
            let ops = vec![op(
                opcode,
                vec![reg_vn(0, 4), reg_vn(8, 4)],
                Some(reg_vn(16, 4)),
            )];
            let compiled = compiler.compile(0x6000, &ops, 0x6004, 1).unwrap();
            assert_eq!(compiled.ops_compiled, 0, "expected fallback for {opcode:?}");
            assert_eq!(
                compiled.fell_back_at,
                Some(0),
                "expected fallback for {opcode:?}"
            );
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
}
