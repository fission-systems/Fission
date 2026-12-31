//! Single-pass p-code → AArch64 translation block compiler.
//!
//! Uses `X19 = *mut JitContext`, `X20 = *mut TlbEntry`, direct-mapped L1
//! SoftTLB fast paths, direct-mapped L1 IBTC dispatch, cycle-budget preemption,
//! and exact zero-trap `UDIV`/`SDIV`/`MSUB` division/remainder semantics.

use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};

use crate::aarch64::emit::{A64Cond, A64Emitter, A64Patch, A64Reg};
use crate::chain::ChainSlot;
use crate::compiler::{CompileError, CompiledBlock};
use crate::context::{JitExitReason, MAX_JIT_REGS, MAX_JIT_UNIQUES, offset};
use crate::ibtc::{IBTC_MASK, IbtcEntry};
use crate::tlb::{SOFT_TLB_MASK, TlbEntry};

/// Single-pass p-code → AArch64 block compiler reusing `fission-pcode-ir`.
pub struct A64BlockCompiler {
    reg_space: u64,
    unique_space: u64,
    ram_space: u64,
    emitter: A64Emitter,
}

impl A64BlockCompiler {
    pub fn new(reg_space: u64, unique_space: u64, ram_space: u64) -> Self {
        Self {
            reg_space,
            unique_space,
            ram_space,
            emitter: A64Emitter::new(),
        }
    }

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
        let mut budget_exits: Vec<A64Patch> = Vec::new();
        let mut epilogue_jumps: Vec<A64Patch> = Vec::new();

        // AAPCS64 prologue (32B stack frame, 16-byte aligned).
        self.emitter
            .stp_pre(A64Reg::X29, A64Reg::X30, A64Reg::Sp, -32);
        self.emitter
            .stp_off(A64Reg::X19, A64Reg::X20, A64Reg::Sp, 16);
        self.emitter.mov_r64_r64(A64Reg::X19, A64Reg::X0);
        self.emitter.mov_r64_r64(A64Reg::X20, A64Reg::X1);

        let chain_entry_offset = self.emitter.position();

        // Cycle-budget preemption check (store deferred past b.le so
        // `initial_budget - ctx.remaining_cycles` stays exact across chained TBs).
        if cycle_cost > 0 {
            self.emitter
                .ldr_u64(A64Reg::X9, A64Reg::X19, offset::REMAINING_CYCLES as u32);
            if cycle_cost <= 0xFFF {
                self.emitter
                    .subs_imm12(A64Reg::X9, A64Reg::X9, cycle_cost as u32);
            } else {
                self.emitter.mov_r64_imm64(A64Reg::X10, cycle_cost as u64);
                self.emitter.subs_r64(A64Reg::X9, A64Reg::X9, A64Reg::X10);
            }
            budget_exits.push(self.emitter.b_cond_patchable(A64Cond::Le));
            self.emitter
                .str_u64(A64Reg::X9, A64Reg::X19, offset::REMAINING_CYCLES as u32);
        }

        let mut ops_compiled = 0usize;
        let mut fell_back_at = None;
        let mut terminated = false;

        for (idx, op) in ops.iter().enumerate() {
            let op_start = self.emitter.position();
            let chains_start = chain_slots.len();
            let epilogue_start = epilogue_jumps.len();
            if !self.lower_op(op, &mut chain_slots, &mut epilogue_jumps) {
                // Rewind any partially emitted instructions so unpatched branches
                // (e.g. `cbnz .+0` / `b.ne .+0`) can never survive in the slab.
                self.emitter.truncate(op_start);
                chain_slots.truncate(chains_start);
                epilogue_jumps.truncate(epilogue_start);
                self.emit_exit_imm(entry_pc, JitExitReason::Fallback, idx as u32);
                epilogue_jumps.push(self.emitter.b_patchable());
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
            let slot = self.emitter.b_patchable();
            chain_slots.push(ChainSlot {
                from_pc: entry_pc,
                target_pc: fallthrough_pc,
                patch_offset: slot.0,
            });
            let stub = self.emitter.position();
            self.emitter.patch_b(slot, stub);
            self.emit_exit_imm(fallthrough_pc, JitExitReason::Branch, 0);
            epilogue_jumps.push(self.emitter.b_patchable());
        }

        if !budget_exits.is_empty() {
            let budget_pos = self.emitter.position();
            for p in budget_exits {
                self.emitter.patch_cond_or_cbz(p, budget_pos);
            }
            self.emit_exit_imm(entry_pc, JitExitReason::BudgetExhausted, 0);
        }

        let epilogue_pos = self.emitter.position();
        for p in epilogue_jumps {
            self.emitter.patch_b(p, epilogue_pos);
        }
        self.emitter
            .ldp_off(A64Reg::X19, A64Reg::X20, A64Reg::Sp, 16);
        self.emitter
            .ldp_post(A64Reg::X29, A64Reg::X30, A64Reg::Sp, 32);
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

    fn slot_offset(&self, vn: &Varnode) -> Option<u32> {
        if vn.is_constant || vn.size == 0 || vn.size > 8 {
            return None;
        }
        let end = vn.offset.checked_add(u64::from(vn.size))?;
        if vn.space_id == self.reg_space && end <= (MAX_JIT_REGS * 8) as u64 {
            Some((offset::REGS as u32) + vn.offset as u32)
        } else if vn.space_id == self.unique_space && end <= (MAX_JIT_UNIQUES * 8) as u64 {
            Some((offset::UNIQUES as u32) + vn.offset as u32)
        } else {
            None
        }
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
        let load_a = |this: &mut Self, vn: &Varnode| -> bool {
            if vn.is_constant {
                let raw = vn.constant_val as u64;
                let val = if op.opcode == PcodeOpcode::IntSRight {
                    match vn.size {
                        1 => (raw as u8 as i8 as i64) as u64,
                        2 => (raw as u16 as i16 as i64) as u64,
                        4 => (raw as u32 as i32 as i64) as u64,
                        _ => raw,
                    }
                } else if op.opcode == PcodeOpcode::IntRight {
                    match vn.size {
                        1 => raw & 0xFF,
                        2 => raw & 0xFFFF,
                        4 => raw & 0xFFFF_FFFF,
                        _ => raw,
                    }
                } else {
                    raw
                };
                this.emitter.mov_r64_imm64(A64Reg::X9, val);
                return true;
            }
            if !this.load_vn(vn, A64Reg::X9) {
                return false;
            }
            if op.opcode == PcodeOpcode::IntSRight {
                match vn.size {
                    1 => this.emitter.sxtb(A64Reg::X9, A64Reg::X9),
                    2 => this.emitter.sxth(A64Reg::X9, A64Reg::X9),
                    4 => this.emitter.sxtw(A64Reg::X9, A64Reg::X9),
                    _ => {}
                }
            }
            true
        };
        if !load_a(self, a) {
            return false;
        }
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
                    self.emitter.asr_imm(A64Reg::X9, A64Reg::X9, 63);
                } else {
                    self.emitter.mov_r64_imm64(A64Reg::X9, 0);
                }
            } else {
                match op.opcode {
                    PcodeOpcode::IntLeft => self.emitter.lsl_imm(A64Reg::X9, A64Reg::X9, sh as u32),
                    PcodeOpcode::IntRight => {
                        self.emitter.lsr_imm(A64Reg::X9, A64Reg::X9, sh as u32)
                    }
                    _ => self.emitter.asr_imm(A64Reg::X9, A64Reg::X9, sh as u32),
                }
            }
            return self.store_vn(out, A64Reg::X9);
        }
        if !self.load_vn(b, A64Reg::X10) {
            return false;
        }
        self.emitter.mov_r64_imm64(A64Reg::X11, 64);
        self.emitter.cmp_r64(A64Reg::X10, A64Reg::X11);
        let over_patch = self.emitter.b_cond_patchable(A64Cond::Hs);
        match op.opcode {
            PcodeOpcode::IntLeft => self.emitter.lslv(A64Reg::X9, A64Reg::X9, A64Reg::X10),
            PcodeOpcode::IntRight => self.emitter.lsrv(A64Reg::X9, A64Reg::X9, A64Reg::X10),
            _ => self.emitter.asrv(A64Reg::X9, A64Reg::X9, A64Reg::X10),
        }
        let done_patch = self.emitter.b_patchable();
        let over_pos = self.emitter.position();
        self.emitter.patch_cond_or_cbz(over_patch, over_pos);
        if op.opcode == PcodeOpcode::IntSRight {
            self.emitter.asr_imm(A64Reg::X9, A64Reg::X9, 63);
        } else {
            self.emitter.mov_r64_imm64(A64Reg::X9, 0);
        }
        let done_pos = self.emitter.position();
        self.emitter.patch_b(done_patch, done_pos);
        self.store_vn(out, A64Reg::X9)
    }

    fn load_vn(&mut self, vn: &Varnode, dst: A64Reg) -> bool {
        if vn.is_constant {
            let raw = vn.constant_val as u64;
            let val = match vn.size {
                1 => raw & 0xFF,
                2 => raw & 0xFFFF,
                4 => raw & 0xFFFF_FFFF,
                _ => raw,
            };
            self.emitter.mov_r64_imm64(dst, val);
            return true;
        }
        let Some(off) = self.slot_offset(vn) else {
            return false;
        };
        if vn.size == 1 {
            self.emitter.ldr_u8(dst, A64Reg::X19, off);
            return true;
        }
        if off.is_multiple_of(vn.size) {
            match vn.size {
                2 => self.emitter.ldr_u16(dst, A64Reg::X19, off),
                4 => self.emitter.ldr_u32(dst, A64Reg::X19, off),
                8 => self.emitter.ldr_u64(dst, A64Reg::X19, off),
                _ => return false,
            }
            return true;
        }
        // Unaligned sub-register load: compute exact byte pointer in X14.
        self.emitter.mov_r64_imm64(A64Reg::X14, u64::from(off));
        self.emitter.add_r64(A64Reg::X14, A64Reg::X19, A64Reg::X14);
        match vn.size {
            2 => self.emitter.ldr_u16(dst, A64Reg::X14, 0),
            4 => self.emitter.ldr_u32(dst, A64Reg::X14, 0),
            8 => self.emitter.ldr_u64(dst, A64Reg::X14, 0),
            _ => return false,
        }
        true
    }

    fn store_vn(&mut self, vn: &Varnode, src: A64Reg) -> bool {
        let Some(off) = self.slot_offset(vn) else {
            return false;
        };
        if vn.size == 1 {
            self.emitter.str_u8(src, A64Reg::X19, off);
            return true;
        }
        if off.is_multiple_of(vn.size) {
            match vn.size {
                2 => self.emitter.str_u16(src, A64Reg::X19, off),
                4 => self.emitter.str_u32(src, A64Reg::X19, off),
                8 => self.emitter.str_u64(src, A64Reg::X19, off),
                _ => return false,
            }
            return true;
        }
        self.emitter.mov_r64_imm64(A64Reg::X14, u64::from(off));
        self.emitter.add_r64(A64Reg::X14, A64Reg::X19, A64Reg::X14);
        match vn.size {
            2 => self.emitter.str_u16(src, A64Reg::X14, 0),
            4 => self.emitter.str_u32(src, A64Reg::X14, 0),
            8 => self.emitter.str_u64(src, A64Reg::X14, 0),
            _ => return false,
        }
        true
    }

    fn emit_exit_imm(&mut self, pc: u64, reason: JitExitReason, op_index: u32) {
        self.emitter.mov_r64_imm64(A64Reg::X9, pc);
        self.emitter
            .str_u64(A64Reg::X9, A64Reg::X19, offset::EXIT_PC as u32);
        self.emitter.mov_r64_imm64(A64Reg::X9, reason as u64);
        self.emitter
            .str_u32(A64Reg::X9, A64Reg::X19, offset::EXIT_REASON as u32);
        self.emitter.mov_r64_imm64(A64Reg::X9, u64::from(op_index));
        self.emitter
            .str_u32(A64Reg::X9, A64Reg::X19, offset::EXIT_OP_INDEX as u32);
    }

    fn emit_exit_reg(&mut self, pc_reg: A64Reg, reason: JitExitReason, op_index: u32) {
        self.emitter
            .str_u64(pc_reg, A64Reg::X19, offset::EXIT_PC as u32);
        self.emitter.mov_r64_imm64(A64Reg::X10, reason as u64);
        self.emitter
            .str_u32(A64Reg::X10, A64Reg::X19, offset::EXIT_REASON as u32);
        self.emitter.mov_r64_imm64(A64Reg::X10, u64::from(op_index));
        self.emitter
            .str_u32(A64Reg::X10, A64Reg::X19, offset::EXIT_OP_INDEX as u32);
    }

    fn lower_op(
        &mut self,
        op: &PcodeOp,
        chain_slots: &mut Vec<ChainSlot>,
        epilogue_jumps: &mut Vec<A64Patch>,
    ) -> bool {
        match op.opcode {
            PcodeOpcode::Copy => {
                let (Some(out), Some(inp)) = (op.output.as_ref(), op.inputs.first()) else {
                    return false;
                };
                self.load_vn(inp, A64Reg::X9) && self.store_vn(out, A64Reg::X9)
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
                if !self.load_vn(a, A64Reg::X9) || !self.load_vn(b, A64Reg::X10) {
                    return false;
                }
                match op.opcode {
                    PcodeOpcode::IntAdd => {
                        self.emitter.add_r64(A64Reg::X9, A64Reg::X9, A64Reg::X10)
                    }
                    PcodeOpcode::IntSub => {
                        self.emitter.sub_r64(A64Reg::X9, A64Reg::X9, A64Reg::X10)
                    }
                    PcodeOpcode::IntMult => {
                        self.emitter.mul_r64(A64Reg::X9, A64Reg::X9, A64Reg::X10)
                    }
                    PcodeOpcode::IntAnd | PcodeOpcode::BoolAnd => {
                        self.emitter.and_r64(A64Reg::X9, A64Reg::X9, A64Reg::X10)
                    }
                    PcodeOpcode::IntOr | PcodeOpcode::BoolOr => {
                        self.emitter.orr_r64(A64Reg::X9, A64Reg::X9, A64Reg::X10)
                    }
                    PcodeOpcode::IntXor | PcodeOpcode::BoolXor => {
                        self.emitter.eor_r64(A64Reg::X9, A64Reg::X9, A64Reg::X10)
                    }
                    _ => return false,
                }
                self.store_vn(out, A64Reg::X9)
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
                if !self.load_vn(a, A64Reg::X9) || !self.load_vn(b, A64Reg::X10) {
                    return false;
                }
                if a.size < 4 && op.opcode == PcodeOpcode::IntCarry {
                    self.emitter.add_r64(A64Reg::X9, A64Reg::X9, A64Reg::X10);
                    self.emitter.lsr_imm(A64Reg::X9, A64Reg::X9, a.size * 8);
                    self.emitter.mov_r64_imm64(A64Reg::X10, 1);
                    self.emitter.and_r64(A64Reg::X9, A64Reg::X9, A64Reg::X10);
                    return self.store_vn(out, A64Reg::X9);
                }
                if a.size < 4 {
                    let shift = (4 - a.size) * 8;
                    self.emitter.lsl_imm(A64Reg::X9, A64Reg::X9, shift);
                    self.emitter.lsl_imm(A64Reg::X10, A64Reg::X10, shift);
                }
                let is_32 = a.size <= 4;
                let cond = match op.opcode {
                    PcodeOpcode::IntCarry => {
                        if is_32 {
                            self.emitter.adds_r32(A64Reg::X9, A64Reg::X9, A64Reg::X10);
                        } else {
                            self.emitter.adds_r64(A64Reg::X9, A64Reg::X9, A64Reg::X10);
                        }
                        A64Cond::Hs // C=1 on add carry
                    }
                    PcodeOpcode::IntSCarry => {
                        if is_32 {
                            self.emitter.adds_r32(A64Reg::X9, A64Reg::X9, A64Reg::X10);
                        } else {
                            self.emitter.adds_r64(A64Reg::X9, A64Reg::X9, A64Reg::X10);
                        }
                        A64Cond::Vs // V=1
                    }
                    _ => {
                        if is_32 {
                            self.emitter.subs_r32(A64Reg::X9, A64Reg::X9, A64Reg::X10);
                        } else {
                            self.emitter.subs_r64(A64Reg::X9, A64Reg::X9, A64Reg::X10);
                        }
                        A64Cond::Vs // V=1
                    }
                };
                self.emitter.cset(A64Reg::X9, cond);
                self.store_vn(out, A64Reg::X9)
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
                let is_signed = matches!(op.opcode, PcodeOpcode::IntSDiv | PcodeOpcode::IntSRem);
                let is_rem = matches!(op.opcode, PcodeOpcode::IntRem | PcodeOpcode::IntSRem);
                let load_operand = |this: &mut Self, vn: &Varnode, dst: A64Reg| -> bool {
                    if vn.is_constant {
                        let raw = vn.constant_val as u64;
                        let val = match (is_signed, vn.size) {
                            (true, 1) => (raw as u8 as i8 as i64) as u64,
                            (true, 2) => (raw as u16 as i16 as i64) as u64,
                            (true, 4) => (raw as u32 as i32 as i64) as u64,
                            (false, 1) => raw & 0xFF,
                            (false, 2) => raw & 0xFFFF,
                            (false, 4) => raw & 0xFFFF_FFFF,
                            _ => raw,
                        };
                        this.emitter.mov_r64_imm64(dst, val);
                        return true;
                    }
                    if !this.load_vn(vn, dst) {
                        return false;
                    }
                    if is_signed {
                        match vn.size {
                            1 => this.emitter.sxtb(dst, dst),
                            2 => this.emitter.sxth(dst, dst),
                            4 => this.emitter.sxtw(dst, dst),
                            _ => {}
                        }
                    }
                    true
                };
                if !load_operand(self, a, A64Reg::X9) || !load_operand(self, b, A64Reg::X10) {
                    return false;
                }
                // ARM64 UDIV/SDIV already return 0 on div-by-zero and i64::MIN on i64::MIN/-1;
                // for narrow signed widths, `sext(MIN_N) / -1` produces `+2^(N*8-1)`, whose low
                // N bytes equal `MIN_N` (and remainder `0`).
                if is_signed {
                    self.emitter.sdiv_r64(A64Reg::X11, A64Reg::X9, A64Reg::X10);
                } else {
                    self.emitter.udiv_r64(A64Reg::X11, A64Reg::X9, A64Reg::X10);
                }
                if is_rem {
                    // For b == 0, q == 0 so `a - 0 * 0 == a` — guard b == 0 -> 0.
                    let nonzero = self.emitter.cbnz_patchable(A64Reg::X10);
                    self.emitter.mov_r64_imm64(A64Reg::X9, 0);
                    let done = self.emitter.b_patchable();
                    let nz_pos = self.emitter.position();
                    self.emitter.patch_cond_or_cbz(nonzero, nz_pos);
                    self.emitter
                        .msub_r64(A64Reg::X9, A64Reg::X11, A64Reg::X10, A64Reg::X9);
                    let done_pos = self.emitter.position();
                    self.emitter.patch_b(done, done_pos);
                    self.store_vn(out, A64Reg::X9)
                } else {
                    self.store_vn(out, A64Reg::X11)
                }
            }
            PcodeOpcode::PopCount => {
                let (Some(out), Some(a)) = (op.output.as_ref(), op.inputs.first()) else {
                    return false;
                };
                if !self.load_vn(a, A64Reg::X9) {
                    return false;
                }
                self.emitter.popcnt_r64(A64Reg::X9, A64Reg::X9);
                self.store_vn(out, A64Reg::X9)
            }
            PcodeOpcode::LzCount => {
                let (Some(out), Some(a)) = (op.output.as_ref(), op.inputs.first()) else {
                    return false;
                };
                if !matches!(a.size, 1 | 2 | 4 | 8) || !self.load_vn(a, A64Reg::X9) {
                    return false;
                }
                self.emitter.clz_r64(A64Reg::X9, A64Reg::X9);
                let pad = (8 - a.size) * 8;
                if pad > 0 {
                    self.emitter.subs_imm12(A64Reg::X9, A64Reg::X9, pad);
                }
                self.store_vn(out, A64Reg::X9)
            }
            PcodeOpcode::IntNegate => {
                let (Some(out), Some(a)) = (op.output.as_ref(), op.inputs.first()) else {
                    return false;
                };
                if !self.load_vn(a, A64Reg::X9) {
                    return false;
                }
                self.emitter.mvn_r64(A64Reg::X9, A64Reg::X9);
                self.store_vn(out, A64Reg::X9)
            }
            PcodeOpcode::Int2Comp => {
                let (Some(out), Some(a)) = (op.output.as_ref(), op.inputs.first()) else {
                    return false;
                };
                if !self.load_vn(a, A64Reg::X9) {
                    return false;
                }
                self.emitter.mov_r64_imm64(A64Reg::X10, 0);
                self.emitter.sub_r64(A64Reg::X9, A64Reg::X10, A64Reg::X9);
                self.store_vn(out, A64Reg::X9)
            }
            PcodeOpcode::BoolNegate => {
                let (Some(out), Some(a)) = (op.output.as_ref(), op.inputs.first()) else {
                    return false;
                };
                if !self.load_vn(a, A64Reg::X9) {
                    return false;
                }
                self.emitter.mov_r64_imm64(A64Reg::X10, 0);
                self.emitter.cmp_r64(A64Reg::X9, A64Reg::X10);
                self.emitter.cset(A64Reg::X9, A64Cond::Eq);
                self.store_vn(out, A64Reg::X9)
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
                if !self.load_vn(a, A64Reg::X9) || !self.load_vn(b, A64Reg::X10) {
                    return false;
                }
                if is_signed {
                    match a.size {
                        1 => {
                            self.emitter.sxtb(A64Reg::X9, A64Reg::X9);
                            self.emitter.sxtb(A64Reg::X10, A64Reg::X10);
                        }
                        2 => {
                            self.emitter.sxth(A64Reg::X9, A64Reg::X9);
                            self.emitter.sxth(A64Reg::X10, A64Reg::X10);
                        }
                        4 => {
                            self.emitter.sxtw(A64Reg::X9, A64Reg::X9);
                            self.emitter.sxtw(A64Reg::X10, A64Reg::X10);
                        }
                        _ => {}
                    }
                }
                self.emitter.cmp_r64(A64Reg::X9, A64Reg::X10);
                let cond = match op.opcode {
                    PcodeOpcode::IntEqual => A64Cond::Eq,
                    PcodeOpcode::IntNotEqual => A64Cond::Ne,
                    PcodeOpcode::IntLess => A64Cond::Lo,
                    PcodeOpcode::IntLessEqual => A64Cond::Ls,
                    PcodeOpcode::IntSLess => A64Cond::Lt,
                    PcodeOpcode::IntSLessEqual => A64Cond::Le,
                    _ => unreachable!(),
                };
                self.emitter.cset(A64Reg::X9, cond);
                self.store_vn(out, A64Reg::X9)
            }
            PcodeOpcode::IntZExt => {
                let (Some(out), Some(a)) = (op.output.as_ref(), op.inputs.first()) else {
                    return false;
                };
                if !self.load_vn(a, A64Reg::X9) {
                    return false;
                }
                match a.size {
                    1 => self.emitter.uxtb(A64Reg::X9, A64Reg::X9),
                    2 => self.emitter.uxth(A64Reg::X9, A64Reg::X9),
                    4 => self.emitter.mov_r32_r32(A64Reg::X9, A64Reg::X9),
                    8 => {}
                    _ => return false,
                }
                self.store_vn(out, A64Reg::X9)
            }
            PcodeOpcode::IntSExt => {
                let (Some(out), Some(a)) = (op.output.as_ref(), op.inputs.first()) else {
                    return false;
                };
                if !self.load_vn(a, A64Reg::X9) {
                    return false;
                }
                match a.size {
                    1 => self.emitter.sxtb(A64Reg::X9, A64Reg::X9),
                    2 => self.emitter.sxth(A64Reg::X9, A64Reg::X9),
                    4 => self.emitter.sxtw(A64Reg::X9, A64Reg::X9),
                    8 => {}
                    _ => return false,
                }
                self.store_vn(out, A64Reg::X9)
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
                let raw_skip = skip.constant_val as u64;
                let skip_bytes = match skip.size {
                    1 => raw_skip & 0xFF,
                    2 => raw_skip & 0xFFFF,
                    4 => raw_skip & 0xFFFF_FFFF,
                    _ => raw_skip,
                };
                if skip_bytes >= u64::from(a.size) {
                    self.emitter.mov_r64_imm64(A64Reg::X9, 0);
                    return self.store_vn(out, A64Reg::X9);
                }
                if !self.load_vn(a, A64Reg::X9) {
                    return false;
                }
                let shift = (skip_bytes * 8) as u32;
                if shift > 0 {
                    self.emitter.lsr_imm(A64Reg::X9, A64Reg::X9, shift);
                }
                self.store_vn(out, A64Reg::X9)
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
                if !self.load_vn(hi, A64Reg::X9) || !self.load_vn(lo, A64Reg::X10) {
                    return false;
                }
                self.emitter.lsl_imm(A64Reg::X9, A64Reg::X9, lo.size * 8);
                self.emitter.orr_r64(A64Reg::X9, A64Reg::X9, A64Reg::X10);
                self.store_vn(out, A64Reg::X9)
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
                if !self.load_vn(ptr_vn, A64Reg::X9) {
                    return false;
                }
                // Route unaligned multi-byte loads through the slow path so they
                // never straddle a 4 KiB page boundary or run off the end of RAM.
                let align_slow = if out.size > 1 {
                    self.emitter
                        .mov_r64_imm64(A64Reg::X10, u64::from(out.size - 1));
                    self.emitter.and_r64(A64Reg::X10, A64Reg::X9, A64Reg::X10);
                    Some(self.emitter.cbnz_patchable(A64Reg::X10))
                } else {
                    None
                };
                // Direct-mapped L1 SoftTLB lookup: X11 = &tlb[(va >> 12) & mask]
                self.emitter.mov_r64_imm64(A64Reg::X10, !0x0FFFu64);
                self.emitter.and_r64(A64Reg::X10, A64Reg::X9, A64Reg::X10); // page tag
                self.emitter.lsr_imm(A64Reg::X11, A64Reg::X9, 12);
                self.emitter
                    .mov_r64_imm64(A64Reg::X12, SOFT_TLB_MASK as u64);
                self.emitter.and_r64(A64Reg::X11, A64Reg::X11, A64Reg::X12);
                self.emitter.lsl_imm(A64Reg::X11, A64Reg::X11, 5);
                self.emitter.add_r64(A64Reg::X11, A64Reg::X20, A64Reg::X11);
                self.emitter
                    .ldr_u64(A64Reg::X12, A64Reg::X11, TlbEntry::OFFSET_READ_TAG as u32);
                self.emitter.cmp_r64(A64Reg::X12, A64Reg::X10);
                let slow = self.emitter.b_cond_patchable(A64Cond::Ne);

                self.emitter
                    .ldr_u64(A64Reg::X12, A64Reg::X11, TlbEntry::OFFSET_HVA_ADDEND as u32);
                self.emitter.add_r64(A64Reg::X12, A64Reg::X12, A64Reg::X9);
                match out.size {
                    1 => self.emitter.ldr_u8(A64Reg::X0, A64Reg::X12, 0),
                    2 => self.emitter.ldr_u16(A64Reg::X0, A64Reg::X12, 0),
                    4 => self.emitter.ldr_u32(A64Reg::X0, A64Reg::X12, 0),
                    8 => self.emitter.ldr_u64(A64Reg::X0, A64Reg::X12, 0),
                    _ => return false,
                }
                let done = self.emitter.b_patchable();

                let slow_pos = self.emitter.position();
                if let Some(p) = align_slow {
                    self.emitter.patch_cond_or_cbz(p, slow_pos);
                }
                self.emitter.patch_cond_or_cbz(slow, slow_pos);
                self.emitter.mov_r64_r64(A64Reg::X0, A64Reg::X19);
                self.emitter.mov_r64_r64(A64Reg::X1, A64Reg::X9);
                self.emitter.mov_r64_imm64(A64Reg::X2, u64::from(out.size));
                self.emitter
                    .ldr_u64(A64Reg::X13, A64Reg::X19, offset::SLOW_LOAD as u32);
                self.emitter.blr(A64Reg::X13);

                let done_pos = self.emitter.position();
                self.emitter.patch_b(done, done_pos);
                self.store_vn(out, A64Reg::X0)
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
                if !self.load_vn(ptr_vn, A64Reg::X9) || !self.load_vn(val_vn, A64Reg::X14) {
                    return false;
                }
                let align_slow = if val_vn.size > 1 {
                    self.emitter
                        .mov_r64_imm64(A64Reg::X10, u64::from(val_vn.size - 1));
                    self.emitter.and_r64(A64Reg::X10, A64Reg::X9, A64Reg::X10);
                    Some(self.emitter.cbnz_patchable(A64Reg::X10))
                } else {
                    None
                };
                self.emitter.mov_r64_imm64(A64Reg::X10, !0x0FFFu64);
                self.emitter.and_r64(A64Reg::X10, A64Reg::X9, A64Reg::X10);
                self.emitter.lsr_imm(A64Reg::X11, A64Reg::X9, 12);
                self.emitter
                    .mov_r64_imm64(A64Reg::X12, SOFT_TLB_MASK as u64);
                self.emitter.and_r64(A64Reg::X11, A64Reg::X11, A64Reg::X12);
                self.emitter.lsl_imm(A64Reg::X11, A64Reg::X11, 5);
                self.emitter.add_r64(A64Reg::X11, A64Reg::X20, A64Reg::X11);
                self.emitter
                    .ldr_u64(A64Reg::X12, A64Reg::X11, TlbEntry::OFFSET_WRITE_TAG as u32);
                self.emitter.cmp_r64(A64Reg::X12, A64Reg::X10);
                let slow = self.emitter.b_cond_patchable(A64Cond::Ne);

                self.emitter
                    .ldr_u64(A64Reg::X12, A64Reg::X11, TlbEntry::OFFSET_HVA_ADDEND as u32);
                self.emitter.add_r64(A64Reg::X12, A64Reg::X12, A64Reg::X9);
                match val_vn.size {
                    1 => self.emitter.str_u8(A64Reg::X14, A64Reg::X12, 0),
                    2 => self.emitter.str_u16(A64Reg::X14, A64Reg::X12, 0),
                    4 => self.emitter.str_u32(A64Reg::X14, A64Reg::X12, 0),
                    8 => self.emitter.str_u64(A64Reg::X14, A64Reg::X12, 0),
                    _ => return false,
                }
                let done = self.emitter.b_patchable();

                let slow_pos = self.emitter.position();
                if let Some(p) = align_slow {
                    self.emitter.patch_cond_or_cbz(p, slow_pos);
                }
                self.emitter.patch_cond_or_cbz(slow, slow_pos);
                self.emitter.mov_r64_r64(A64Reg::X0, A64Reg::X19);
                self.emitter.mov_r64_r64(A64Reg::X1, A64Reg::X9);
                self.emitter.mov_r64_r64(A64Reg::X2, A64Reg::X14);
                self.emitter
                    .mov_r64_imm64(A64Reg::X3, u64::from(val_vn.size));
                self.emitter
                    .ldr_u64(A64Reg::X13, A64Reg::X19, offset::SLOW_STORE as u32);
                self.emitter.blr(A64Reg::X13);

                let done_pos = self.emitter.position();
                self.emitter.patch_b(done, done_pos);
                true
            }
            PcodeOpcode::Branch | PcodeOpcode::Call => {
                let Some(target) = op.inputs.first() else {
                    return false;
                };
                if target.is_constant {
                    return false;
                }
                let slot = self.emitter.b_patchable();
                chain_slots.push(ChainSlot {
                    from_pc: op.address,
                    target_pc: target.offset,
                    patch_offset: slot.0,
                });
                let stub = self.emitter.position();
                self.emitter.patch_b(slot, stub);
                self.emit_exit_imm(target.offset, JitExitReason::Branch, 0);
                epilogue_jumps.push(self.emitter.b_patchable());
                true
            }
            PcodeOpcode::CBranch => {
                let (Some(target), Some(cond)) = (op.inputs.first(), op.inputs.get(1)) else {
                    return false;
                };
                if target.is_constant || !self.load_vn(cond, A64Reg::X9) {
                    return false;
                }
                let not_taken = self.emitter.cbz_patchable(A64Reg::X9);
                let slot = self.emitter.b_patchable();
                chain_slots.push(ChainSlot {
                    from_pc: op.address,
                    target_pc: target.offset,
                    patch_offset: slot.0,
                });
                let stub = self.emitter.position();
                self.emitter.patch_b(slot, stub);
                self.emit_exit_imm(target.offset, JitExitReason::Branch, 0);
                epilogue_jumps.push(self.emitter.b_patchable());
                let next_pos = self.emitter.position();
                self.emitter.patch_cond_or_cbz(not_taken, next_pos);
                true
            }
            PcodeOpcode::BranchInd | PcodeOpcode::CallInd | PcodeOpcode::Return => {
                let Some(target) = op.inputs.first() else {
                    return false;
                };
                if !self.load_vn(target, A64Reg::X9) {
                    return false;
                }
                // Inline direct-mapped IBTC lookup.
                self.emitter
                    .ldr_u64(A64Reg::X10, A64Reg::X19, offset::IBTC_PTR as u32);
                let miss_null = self.emitter.cbz_patchable(A64Reg::X10);
                self.emitter.lsr_imm(A64Reg::X11, A64Reg::X9, 1);
                self.emitter.mov_r64_imm64(A64Reg::X12, IBTC_MASK as u64);
                self.emitter.and_r64(A64Reg::X11, A64Reg::X11, A64Reg::X12);
                self.emitter.lsl_imm(A64Reg::X11, A64Reg::X11, 4);
                self.emitter.add_r64(A64Reg::X11, A64Reg::X10, A64Reg::X11);
                self.emitter
                    .ldr_u64(A64Reg::X12, A64Reg::X11, IbtcEntry::OFFSET_GUEST_PC as u32);
                self.emitter.cmp_r64(A64Reg::X12, A64Reg::X9);
                let miss_tag = self.emitter.b_cond_patchable(A64Cond::Ne);
                self.emitter.ldr_u64(
                    A64Reg::X13,
                    A64Reg::X11,
                    IbtcEntry::OFFSET_NATIVE_PTR as u32,
                );
                self.emitter.br(A64Reg::X13);

                let miss_pos = self.emitter.position();
                self.emitter.patch_cond_or_cbz(miss_null, miss_pos);
                self.emitter.patch_cond_or_cbz(miss_tag, miss_pos);
                self.emit_exit_reg(A64Reg::X9, JitExitReason::Indirect, 0);
                epilogue_jumps.push(self.emitter.b_patchable());
                true
            }
            _ => false,
        }
    }
}

#[cfg(all(test, target_arch = "aarch64"))]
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
    fn live_aarch64_exec_verifies_alu_flags_div_tlb_chaining_and_ibtc() {
        use crate::context::JitContext;
        use crate::exec_mem::CodeSlab;
        use crate::ibtc::IbtcTable;
        use crate::tlb::SoftTlb;
        use std::sync::atomic::{AtomicU64, Ordering};

        static SLOW_LOAD_CALLS: AtomicU64 = AtomicU64::new(0);
        extern "C" fn test_slow_load(_ctx: *mut JitContext, addr: u64, _size: u32) -> u64 {
            SLOW_LOAD_CALLS.fetch_add(1, Ordering::Relaxed);
            addr ^ 0xDEAD_BEEF
        }

        let mut compiler = A64BlockCompiler::new(2, 1, 3);
        let r = |i: u64| reg_vn(i * 8, 8);

        // Block 1 (0x1000): ALU + flags + div/rem (incl. div0 & i64::MIN/-1) + LzCount + SoftTLB hit & miss + Branch to Block 2.
        let b1_ops = vec![
            op(PcodeOpcode::IntAdd, vec![r(0), const_vn(7, 8)], Some(r(0))),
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
            op(PcodeOpcode::IntRem, vec![r(0), const_vn(0, 8)], Some(r(5))),
            op(
                PcodeOpcode::IntRem,
                vec![const_vn(29, 8), const_vn(6, 8)],
                Some(r(6)),
            ),
            op(
                PcodeOpcode::PopCount,
                vec![const_vn(0xF0F0, 8)],
                Some(r(17)),
            ),
            op(PcodeOpcode::LzCount, vec![const_vn(1, 4)], Some(r(7))),
            op(
                PcodeOpcode::IntCarry,
                vec![const_vn(u64::MAX, 8), const_vn(1, 8)],
                Some(r(8)),
            ),
            op(PcodeOpcode::Load, vec![const_vn(3, 8), r(9)], Some(r(10))), // SoftTLB hit
            op(PcodeOpcode::Store, vec![const_vn(3, 8), r(11), r(0)], None), // SoftTLB hit
            op(PcodeOpcode::Load, vec![const_vn(3, 8), r(12)], Some(r(13))), // SoftTLB miss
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

        // Block 2 (0x2000): increments r(14), then indirect jump via IBTC to Block 3 (0x3000).
        let b2_ops = vec![
            op(
                PcodeOpcode::IntAdd,
                vec![r(14), const_vn(100, 8)],
                Some(r(14)),
            ),
            op(PcodeOpcode::Return, vec![r(15)], None),
        ];

        // Block 3 (0x3000): marks r(16) = 0xCAFE and falls through (exits Branch to 0x3010).
        let b3_ops = vec![op(
            PcodeOpcode::Copy,
            vec![const_vn(0xCAFE, 8)],
            Some(r(16)),
        )];

        let b1 = compiler.compile(0x1000, &b1_ops, 0x1040, 12).unwrap();
        let b2 = compiler.compile(0x2000, &b2_ops, 0x2010, 2).unwrap();
        let b3 = compiler.compile(0x3000, &b3_ops, 0x3010, 1).unwrap();

        let mut slab = CodeSlab::allocate(64 * 1024).unwrap();
        let (off1, _) = slab.append_aligned(&b1.code).unwrap();
        let (off2, _) = slab.append_aligned(&b2.code).unwrap();
        let (off3, _) = slab.append_aligned(&b3.code).unwrap();

        // Direct TB-chain b1 -> b2!
        slab.patch_b26(
            off1 + b1.chain_slots[0].patch_offset,
            off2 + b2.chain_entry_offset,
        )
        .unwrap();
        slab.make_executable().unwrap();

        // Populate IBTC entry for 0x3000 -> b3 chain_entry_ptr!
        let mut ibtc = IbtcTable::new();
        let b3_chain_ptr = slab.ptr_at(off3 + b3.chain_entry_offset).unwrap() as usize;
        ibtc.insert(0x3000, b3_chain_ptr);

        let mut page = vec![0u8; 4096];
        page[0..8].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        let mut tlb = SoftTlb::new();
        tlb.insert(0x4000, page.as_ptr() as usize, true, false);

        let mut ctx = crate::context::JitContext::new();
        ctx.remaining_cycles = 100;
        ctx.slow_load = test_slow_load;
        ctx.ibtc_ptr = ibtc.as_mut_ptr();
        ctx.regs[0] = 35;
        ctx.regs[1] = i64::MIN as u64;
        ctx.regs[9] = 0x4000;
        ctx.regs[11] = 0x4008;
        ctx.regs[12] = 0x9000; // unmapped -> slow_load!
        ctx.regs[15] = 0x3000; // IBTC target!

        SLOW_LOAD_CALLS.store(0, Ordering::Relaxed);
        // Execute b1 -> (chained b2) -> (IBTC b3) in a SINGLE native call!
        // SAFETY: compiled for AArch64 host ABI and slab is RX (MAP_JIT).
        unsafe { slab.call_block(off1, &mut ctx, &mut tlb) }.unwrap();

        assert_eq!(ctx.regs[0], 42);
        assert_eq!(ctx.regs[2], i64::MIN as u64);
        assert_eq!(ctx.regs[3], 0);
        assert_eq!(ctx.regs[4], 0);
        assert_eq!(ctx.regs[5], 0);
        assert_eq!(ctx.regs[6], 5);
        assert_eq!(ctx.regs[17], 8);
        assert_eq!(ctx.regs[7], 31);
        assert_eq!(ctx.regs[8], 1);
        assert_eq!(ctx.regs[10], 0x1122_3344_5566_7788);
        assert_eq!(u64::from_le_bytes(page[8..16].try_into().unwrap()), 42);
        assert_eq!(ctx.regs[13], 0x9000 ^ 0xDEAD_BEEF);
        assert_eq!(SLOW_LOAD_CALLS.load(Ordering::Relaxed), 1);
        assert_eq!(ctx.regs[14], 100);
        assert_eq!(ctx.regs[16], 0xCAFE);
        assert_eq!(ctx.remaining_cycles, 100 - 12 - 2 - 1);
        assert_eq!(ctx.exit_pc, 0x3010);
        assert_eq!(ctx.last_exit_reason(), JitExitReason::Branch);
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn live_aarch64_chained_loop_respects_cycle_budget_preemption() {
        use crate::exec_mem::CodeSlab;
        use crate::tlb::SoftTlb;

        // Hot counting loop: r0 += 1; branch 0x1000
        let mut compiler = A64BlockCompiler::new(2, 1, 3);
        let r0 = reg_vn(0, 8);
        let ops = vec![
            op(
                PcodeOpcode::IntAdd,
                vec![r0.clone(), const_vn(1, 8)],
                Some(r0),
            ),
            op(
                PcodeOpcode::Branch,
                vec![Varnode {
                    space_id: 3,
                    offset: 0x1000,
                    size: 8,
                    is_constant: false,
                    constant_val: 0,
                }],
                None,
            ),
        ];
        let b = compiler.compile(0x1000, &ops, 0x1008, 1).unwrap();
        let mut slab = CodeSlab::allocate(64 * 1024).unwrap();
        let (off, _) = slab.append_aligned(&b.code).unwrap();
        slab.patch_b26(
            off + b.chain_slots[0].patch_offset,
            off + b.chain_entry_offset,
        )
        .unwrap();
        slab.make_executable().unwrap();

        let mut ctx = crate::context::JitContext::new();
        let mut tlb = SoftTlb::new();
        let iters = 1_000_000i64;
        ctx.remaining_cycles = iters + 1;

        let t0 = std::time::Instant::now();
        // SAFETY: self-chained AArch64 block compiled for host ABI; slab is RX.
        unsafe { slab.call_block(off, &mut ctx, &mut tlb) }.unwrap();
        let dt = t0.elapsed();

        assert_eq!(ctx.regs[0], iters as u64);
        assert_eq!(ctx.last_exit_reason(), JitExitReason::BudgetExhausted);
        let m_tb_s = (iters as f64 / dt.as_secs_f64()) / 1e6;
        eprintln!(
            "live AArch64 self-chained loop: {iters} TBs in {:.2} ms ({m_tb_s:.1} M TBs/s)",
            dt.as_secs_f64() * 1e3
        );
    }

    #[test]
    fn live_aarch64_32bit_flags_and_narrow_signed_compares() {
        let mut engine = crate::engine::JitEngine::new(128 * 1024, 2, 1, 3).unwrap();
        let r4 = |off: u64| Varnode {
            space_id: 2,
            offset: off,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let r2 = |off: u64| Varnode {
            space_id: 2,
            offset: off,
            size: 2,
            is_constant: false,
            constant_val: 0,
        };
        let r1 = |off: u64| Varnode {
            space_id: 2,
            offset: off,
            size: 1,
            is_constant: false,
            constant_val: 0,
        };
        let c4 = |v: u32| Varnode::constant(v as i64, 4);
        let c2 = |v: u16| Varnode::constant(v as i64, 2);
        let c1 = |v: u8| Varnode::constant(v as i64, 1);
        let op = |opcode, inputs, output| PcodeOp {
            opcode,
            inputs,
            output,
            address: 0x4000,
            seq_num: 0,
            asm_mnemonic: None,
        };

        let ops = vec![
            op(
                PcodeOpcode::IntCarry,
                vec![c4(u32::MAX), c4(1)],
                Some(r1(0)),
            ),
            op(PcodeOpcode::IntCarry, vec![c4(10), c4(20)], Some(r1(8))),
            op(
                PcodeOpcode::IntSCarry,
                vec![c4(i32::MAX as u32), c4(1)],
                Some(r1(16)),
            ),
            op(
                PcodeOpcode::IntSBorrow,
                vec![c4(i32::MIN as u32), c4(1)],
                Some(r1(24)),
            ),
            op(
                PcodeOpcode::IntSLess,
                vec![c4(u32::MAX), c4(1)],
                Some(r1(32)),
            ),
            op(
                PcodeOpcode::IntSLessEqual,
                vec![c2(u16::MAX), c2(u16::MAX)],
                Some(r1(40)),
            ),
            op(
                PcodeOpcode::IntSLessEqual,
                vec![c2(5), c2(u16::MAX)],
                Some(r1(48)),
            ),
            op(
                PcodeOpcode::IntSLess,
                vec![c1(0x80), c1(0x7F)],
                Some(r1(56)),
            ),
            op(PcodeOpcode::IntCarry, vec![r4(64), c4(1)], Some(r1(72))),
            op(PcodeOpcode::IntSLess, vec![r2(80), c2(0)], Some(r1(88))),
        ];
        engine
            .compile_and_install(0x4000, &ops, 0x4040, 10)
            .unwrap();
        let mut ctx = crate::context::JitContext::new();
        ctx.remaining_cycles = 100;
        ctx.regs[8] = u64::from(u32::MAX); // offset 64
        ctx.regs[10] = 0xFFFF; // offset 80 (-1i16)
        assert_eq!(
            engine.run_block(0x4000, &mut ctx).unwrap(),
            JitExitReason::Branch
        );
        assert_eq!(ctx.regs[0] & 0xFF, 1);
        assert_eq!(ctx.regs[1] & 0xFF, 0);
        assert_eq!(ctx.regs[2] & 0xFF, 1);
        assert_eq!(ctx.regs[3] & 0xFF, 1);
        assert_eq!(ctx.regs[4] & 0xFF, 1);
        assert_eq!(ctx.regs[5] & 0xFF, 1);
        assert_eq!(ctx.regs[6] & 0xFF, 0);
        assert_eq!(ctx.regs[7] & 0xFF, 1);
        assert_eq!(ctx.regs[9] & 0xFF, 1);
        assert_eq!(ctx.regs[11] & 0xFF, 1);
    }

    #[test]
    fn live_aarch64_narrow_div_rem_matches_wrapping_semantics() {
        let mut engine = crate::JitEngine::new(256 * 1024, 2, 1, 3).unwrap();
        let reg = |off: u64, size: u32| Varnode {
            space_id: 2,
            offset: off,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let op = |opcode, inputs, output| PcodeOp {
            opcode,
            inputs,
            output,
            address: 0x5000,
            seq_num: 0,
            asm_mnemonic: None,
        };

        let ops = vec![
            // u32 div/rem with dirty upper bits on constant (-1i64 truncated to u32::MAX).
            op(
                PcodeOpcode::IntDiv,
                vec![Varnode::constant(-1i64, 4), Varnode::constant(2, 4)],
                Some(reg(0, 4)),
            ),
            op(
                PcodeOpcode::IntRem,
                vec![Varnode::constant(-1i64, 4), Varnode::constant(10, 4)],
                Some(reg(8, 4)),
            ),
            // u8/u16 div by zero -> 0.
            op(
                PcodeOpcode::IntDiv,
                vec![Varnode::constant(200, 1), Varnode::constant(0, 1)],
                Some(reg(16, 1)),
            ),
            op(
                PcodeOpcode::IntRem,
                vec![Varnode::constant(500, 2), Varnode::constant(0, 2)],
                Some(reg(24, 2)),
            ),
            // i32::MIN / -1 == i32::MIN (wrapping), i32::MIN % -1 == 0.
            op(
                PcodeOpcode::IntSDiv,
                vec![reg(64, 4), Varnode::constant(-1i64, 4)],
                Some(reg(32, 4)),
            ),
            op(
                PcodeOpcode::IntSRem,
                vec![reg(64, 4), Varnode::constant(-1i64, 4)],
                Some(reg(40, 4)),
            ),
            // i8::MIN / -1 == i8::MIN (0x80), i16 -7 % 3 == -1 (0xFFFF).
            op(
                PcodeOpcode::IntSDiv,
                vec![Varnode::constant(0x80, 1), Varnode::constant(0xFF, 1)],
                Some(reg(48, 1)),
            ),
            op(
                PcodeOpcode::IntSRem,
                vec![Varnode::constant(-7i64, 2), Varnode::constant(3, 2)],
                Some(reg(56, 2)),
            ),
        ];

        engine.compile_and_install(0x5000, &ops, 0x5040, 8).unwrap();
        let mut ctx = crate::context::JitContext::new();
        ctx.remaining_cycles = 100;
        ctx.regs[8] = u64::from(i32::MIN as u32); // offset 64
        assert_eq!(
            engine.run_block(0x5000, &mut ctx).unwrap(),
            JitExitReason::Branch
        );
        assert_eq!(ctx.regs[0] as u32, u32::MAX / 2);
        assert_eq!(ctx.regs[1] as u32, u32::MAX % 10);
        assert_eq!(ctx.regs[2] as u8, 0);
        assert_eq!(ctx.regs[3] as u16, 0);
        assert_eq!(ctx.regs[4] as u32, i32::MIN as u32);
        assert_eq!(ctx.regs[5] as u32, 0);
        assert_eq!(ctx.regs[6] as u8, i8::MIN as u8);
        assert_eq!(ctx.regs[7] as u16, (-1i16) as u16);
    }

    #[test]
    fn live_aarch64_narrow_sright_and_overshift_match_pcode_semantics() {
        let mut engine = crate::JitEngine::new(256 * 1024, 2, 1, 3).unwrap();
        let reg = |off: u64, size: u32| Varnode {
            space_id: 2,
            offset: off,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let op = |opcode, inputs, output| PcodeOp {
            opcode,
            inputs,
            output,
            address: 0x6000,
            seq_num: 0,
            asm_mnemonic: None,
        };

        let ops = vec![
            // Sub-64-bit arithmetic right shift must sign-extend before shifting.
            op(
                PcodeOpcode::IntSRight,
                vec![reg(64, 4), Varnode::constant(1, 1)],
                Some(reg(0, 4)),
            ),
            op(
                PcodeOpcode::IntSRight,
                vec![reg(72, 1), Varnode::constant(1, 1)],
                Some(reg(8, 1)),
            ),
            // Narrow logical right shift on dirty negative constant must zero-extend first.
            op(
                PcodeOpcode::IntRight,
                vec![Varnode::constant(-1i64, 4), Varnode::constant(4, 1)],
                Some(reg(16, 4)),
            ),
            // Constant overshifts >= 64.
            op(
                PcodeOpcode::IntLeft,
                vec![reg(80, 8), Varnode::constant(64, 8)],
                Some(reg(24, 8)),
            ),
            op(
                PcodeOpcode::IntRight,
                vec![reg(80, 8), Varnode::constant(100, 8)],
                Some(reg(32, 8)),
            ),
            op(
                PcodeOpcode::IntSRight,
                vec![reg(80, 8), Varnode::constant(64, 8)],
                Some(reg(40, 8)),
            ),
            // Dynamic overshifts >= 64.
            op(
                PcodeOpcode::IntLeft,
                vec![reg(80, 8), reg(88, 8)],
                Some(reg(48, 8)),
            ),
            op(
                PcodeOpcode::IntSRight,
                vec![reg(80, 8), reg(88, 8)],
                Some(reg(56, 8)),
            ),
        ];

        engine.compile_and_install(0x6000, &ops, 0x6040, 8).unwrap();
        let mut ctx = crate::context::JitContext::new();
        ctx.remaining_cycles = 100;
        ctx.regs[8] = u64::from((-8i32) as u32); // offset 64
        ctx.regs[9] = u64::from((-8i8) as u8); // offset 72
        ctx.regs[10] = (-5i64) as u64; // offset 80
        ctx.regs[11] = 64; // offset 88
        assert_eq!(
            engine.run_block(0x6000, &mut ctx).unwrap(),
            JitExitReason::Branch
        );
        assert_eq!(ctx.regs[0] as u32, (-4i32) as u32);
        assert_eq!(ctx.regs[1] as u8, (-4i8) as u8);
        assert_eq!(ctx.regs[2] as u32, 0x0FFF_FFFF);
        assert_eq!(ctx.regs[3], 0);
        assert_eq!(ctx.regs[4], 0);
        assert_eq!(ctx.regs[5], u64::MAX);
        assert_eq!(ctx.regs[6], 0);
        assert_eq!(ctx.regs[7], u64::MAX);
    }

    #[test]
    fn live_aarch64_subpiece_piece_and_narrow_const_cmp() {
        let mut engine = crate::JitEngine::new(256 * 1024, 2, 1, 3).unwrap();
        let reg = |off: u64, size: u32| Varnode {
            space_id: 2,
            offset: off,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let op = |opcode, inputs, output| PcodeOp {
            opcode,
            inputs,
            output,
            address: 0x7000,
            seq_num: 0,
            asm_mnemonic: None,
        };

        let ops = vec![
            // SubPiece skip >= a.size returns 0 (no & 0x3F wraparound).
            op(
                PcodeOpcode::SubPiece,
                vec![reg(64, 8), Varnode::constant(8, 4)],
                Some(reg(0, 8)),
            ),
            // SubPiece on narrow dirty negative constant masks to a.size first.
            op(
                PcodeOpcode::SubPiece,
                vec![Varnode::constant(-1i64, 4), Varnode::constant(2, 4)],
                Some(reg(8, 4)),
            ),
            // Piece(hi=0x12345678, lo=0x9ABCDEF0) -> 0x123456789ABCDEF0.
            op(
                PcodeOpcode::Piece,
                vec![reg(72, 4), reg(80, 4)],
                Some(reg(16, 8)),
            ),
            // Narrow IntEqual against negative constant must mask constant to 4 bytes.
            op(
                PcodeOpcode::IntEqual,
                vec![reg(88, 4), Varnode::constant(-1i64, 4)],
                Some(reg(24, 1)),
            ),
            op(
                PcodeOpcode::IntLess,
                vec![Varnode::constant(1, 4), Varnode::constant(-1i64, 4)],
                Some(reg(32, 1)),
            ),
        ];

        engine.compile_and_install(0x7000, &ops, 0x7040, 5).unwrap();
        let mut ctx = crate::context::JitContext::new();
        ctx.remaining_cycles = 100;
        ctx.regs[8] = 0xDEAD_BEEF_CAFE_BABE; // offset 64
        ctx.regs[9] = 0x1234_5678; // offset 72
        ctx.regs[10] = 0x9ABC_DEF0; // offset 80
        ctx.regs[11] = u64::from(u32::MAX); // offset 88
        assert_eq!(
            engine.run_block(0x7000, &mut ctx).unwrap(),
            JitExitReason::Branch
        );
        assert_eq!(ctx.regs[0], 0);
        assert_eq!(ctx.regs[1] as u32, 0xFFFF);
        assert_eq!(ctx.regs[2], 0x1234_5678_9ABC_DEF0);
        assert_eq!(ctx.regs[3] & 0xFF, 1);
        assert_eq!(ctx.regs[4] & 0xFF, 1);
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn live_aarch64_narrow_carry_scarry_sborrow_1_and_2_byte() {
        let mut engine = crate::JitEngine::new(256 * 1024, 2, 1, 3).unwrap();
        let reg = |off: u64, size: u32| Varnode {
            space_id: 2,
            offset: off,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let op = |opcode, inputs, output| PcodeOp {
            opcode,
            inputs,
            output,
            address: 0x7800,
            seq_num: 0,
            asm_mnemonic: None,
        };

        let cases: Vec<(PcodeOpcode, u32, u64, u64, u64)> = vec![
            // 1-byte IntCarry
            (PcodeOpcode::IntCarry, 1, 0xFF, 0x01, 1),
            (PcodeOpcode::IntCarry, 1, 0x7F, 0x01, 0),
            // 1-byte IntSCarry
            (PcodeOpcode::IntSCarry, 1, 0x7F, 0x01, 1),
            (PcodeOpcode::IntSCarry, 1, 0x80, 0xFF, 1),
            (PcodeOpcode::IntSCarry, 1, 0x80, 0x01, 0),
            // 1-byte IntSBorrow
            (PcodeOpcode::IntSBorrow, 1, 0x80, 0x01, 1),
            (PcodeOpcode::IntSBorrow, 1, 0x7F, 0xFF, 1),
            (PcodeOpcode::IntSBorrow, 1, 0x00, 0x01, 0),
            // 2-byte IntCarry / IntSCarry / IntSBorrow
            (PcodeOpcode::IntCarry, 2, 0xFFFF, 0x0001, 1),
            (PcodeOpcode::IntCarry, 2, 0x7FFF, 0x0001, 0),
            (PcodeOpcode::IntSCarry, 2, 0x7FFF, 0x0001, 1),
            (PcodeOpcode::IntSCarry, 2, 0x8000, 0xFFFF, 1),
            (PcodeOpcode::IntSBorrow, 2, 0x8000, 0x0001, 1),
            (PcodeOpcode::IntSBorrow, 2, 0x0000, 0x0001, 0),
        ];

        let mut ops = Vec::with_capacity(cases.len());
        let mut ctx = crate::context::JitContext::new();
        ctx.remaining_cycles = 100;
        for (i, &(opcode, sz, a, b, _)) in cases.iter().enumerate() {
            ctx.regs[16 + i] = a;
            ctx.regs[32 + i] = b;
            ops.push(op(
                opcode,
                vec![
                    reg(((16 + i) * 8) as u64, sz),
                    reg(((32 + i) * 8) as u64, sz),
                ],
                Some(reg((i * 8) as u64, 1)),
            ));
        }
        engine
            .compile_and_install(0x7800, &ops, 0x7880, ops.len() as i32)
            .unwrap();
        assert_eq!(
            engine.run_block(0x7800, &mut ctx).unwrap(),
            JitExitReason::Branch
        );
        for (i, &(opcode, sz, a, b, want)) in cases.iter().enumerate() {
            assert_eq!(
                ctx.regs[i] & 0xFF,
                want,
                "case {i}: {opcode:?} size={sz} a=0x{a:X} b=0x{b:X}"
            );
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn live_aarch64_cycle_cost_above_imm12_preempts_and_accounts_exactly() {
        let mut engine = crate::JitEngine::new(64 * 1024, 2, 1, 3).unwrap();
        let nop = PcodeOp {
            opcode: PcodeOpcode::Copy,
            inputs: vec![Varnode::constant(42, 8)],
            output: Some(Varnode {
                space_id: 2,
                offset: 0,
                size: 8,
                is_constant: false,
                constant_val: 0,
            }),
            address: 0x8000,
            seq_num: 0,
            asm_mnemonic: None,
        };
        // 4096 previously truncated to 0 in `subs_imm12`, never decrementing budget.
        engine
            .compile_and_install(0x8000, &[nop], 0x8004, 4096)
            .unwrap();

        let mut ctx = crate::context::JitContext::new();
        ctx.remaining_cycles = 5000;
        assert_eq!(
            engine.run_block(0x8000, &mut ctx).unwrap(),
            JitExitReason::Branch
        );
        assert_eq!(ctx.regs[0], 42);
        assert_eq!(ctx.remaining_cycles, 904);

        // Insufficient budget preempts cleanly without mutating remaining_cycles.
        ctx.remaining_cycles = 4096;
        assert_eq!(
            engine.run_block(0x8000, &mut ctx).unwrap(),
            JitExitReason::BudgetExhausted
        );
        assert_eq!(ctx.remaining_cycles, 4096);
    }

    #[test]
    fn live_aarch64_unsupported_wide_load_and_store_fallback_without_unpatched_loop() {
        // Reproduces Windows bootmgfw.efi `movdqu xmm0, [rbp + rax*8 - 0x19]`
        // (16-byte Load/Store): previously emitted unpatched `cbnz .+0` / `b.ne .+0`
        // before returning `false`, causing an infinite self-loop inside the slab.
        let mut engine = crate::JitEngine::new(64 * 1024, 2, 1, 3).unwrap();
        let wide_load = PcodeOp {
            opcode: PcodeOpcode::Load,
            inputs: vec![Varnode::constant(3, 4), Varnode::constant(0x1007, 8)],
            output: Some(Varnode {
                space_id: 1,
                offset: 0,
                size: 16,
                is_constant: false,
                constant_val: 0,
            }),
            address: 0x9000,
            seq_num: 0,
            asm_mnemonic: None,
        };
        let wide_store = PcodeOp {
            opcode: PcodeOpcode::Store,
            inputs: vec![
                Varnode::constant(3, 4),
                Varnode::constant(0x1007, 8),
                Varnode {
                    space_id: 1,
                    offset: 0,
                    size: 16,
                    is_constant: false,
                    constant_val: 0,
                },
            ],
            output: None,
            address: 0x9100,
            seq_num: 0,
            asm_mnemonic: None,
        };
        engine
            .compile_and_install(0x9000, &[wide_load], 0x9006, 1)
            .unwrap();
        engine
            .compile_and_install(0x9100, &[wide_store], 0x9106, 1)
            .unwrap();

        let mut ctx = crate::context::JitContext::new();
        ctx.remaining_cycles = 100;
        assert_eq!(
            engine.run_block(0x9000, &mut ctx).unwrap(),
            JitExitReason::Fallback
        );
        assert_eq!(ctx.exit_op_index, 0);
        assert_eq!(
            engine.run_block(0x9100, &mut ctx).unwrap(),
            JitExitReason::Fallback
        );
        assert_eq!(ctx.exit_op_index, 0);
    }
}
