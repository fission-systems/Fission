//! Opt-in bridge wiring `fission-jit` into `fission-emulator` (ADR 0044).
//!
//! Keeps `fission-emulator` **100% `#![forbid(unsafe_code)]`** even when built
//! with `--features jit`: all W^X executable-memory management and native
//! dispatch live inside `fission-jit`'s safe [`JitEngine`] facade.
//!
//! Strictly bypassed whenever shadow/concolic mode or observers are active.

use std::collections::{HashMap, HashSet};

use fission_jit::context::{MAX_JIT_REGS, MAX_JIT_UNIQUES};
use fission_jit::{JitContext, JitEngine, JitEngineError, JitExitReason, JitIoBus};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};

use crate::pcode::eval::Evaluator;
use crate::pcode::state::MachineState;
use crate::system::bus::SystemBus;
use crate::system::x86::{AccessType, PageWalkFault, X86Mmu, X86SystemState};

/// Outcome of running a paged (`CR0.PG=1`) JIT translation block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PagedJitOutcome {
    /// Block(s) executed cleanly without `#PF`.
    Completed { next_pc: u64, cycles: u64 },
    /// A `#PF` occurred mid-TB and all RAM writes + registers were rolled back
    /// so the caller can replay `start_pc` single-step on the reference interpreter
    /// to deliver the exact architectural `#PF` (`RIP`/`CR2`/error code).
    PageFaultRollback { fault: PageWalkFault },
    /// A `#PF` occurred after an irreversible MMIO write in the same TB;
    /// `cpu.cr2` is updated and the caller should deliver `fault` directly.
    PageFaultAfterMmio { fault: PageWalkFault },
    /// Block fell back or ran 0 cycles; caller should step via interpreter.
    Fallback,
}

/// Optional paging context attached to [`SystemBusJitIo`] for `CR0.PG=1` guests.
pub struct PagedJitState<'a> {
    pub cpu: &'a mut X86SystemState,
    pub mmu: &'a mut X86Mmu,
    pub current_rflags: u64,
    pub page_fault: Option<PageWalkFault>,
    pub mmio_written: bool,
    pub undo_log: &'a mut Vec<(u64, [u8; 8], u8)>,
}

/// Safe [`JitIoBus`] adapter routing out-of-RAM JIT MMIO accesses directly into
/// [`SystemBus`] (optionally translating linear addresses through [`X86Mmu`])
/// without ever caching them in `SoftTlb`.
pub struct SystemBusJitIo<'a> {
    pub bus: &'a mut SystemBus,
    code_bounds: Option<(u64, u64)>,
    code_pages: Option<&'a HashSet<u64>>,
    pending_range: Option<(u64, u64)>,
    pub smc_detected: bool,
    pub paging: Option<PagedJitState<'a>>,
    pub undo_log: Option<&'a mut Vec<(u64, [u8; 8], u8)>>,
    pub mmio_written: bool,
}

impl<'a> SystemBusJitIo<'a> {
    pub fn new(bus: &'a mut SystemBus) -> Self {
        Self {
            bus,
            code_bounds: None,
            code_pages: None,
            pending_range: None,
            smc_detected: false,
            paging: None,
            undo_log: None,
            mmio_written: false,
        }
    }

    pub fn with_code_bounds(bus: &'a mut SystemBus, code_bounds: Option<(u64, u64)>) -> Self {
        Self {
            bus,
            code_bounds,
            code_pages: None,
            pending_range: None,
            smc_detected: false,
            paging: None,
            undo_log: None,
            mmio_written: false,
        }
    }

    pub fn with_code_bounds_and_undo(
        bus: &'a mut SystemBus,
        code_bounds: Option<(u64, u64)>,
        undo_log: &'a mut Vec<(u64, [u8; 8], u8)>,
    ) -> Self {
        Self {
            bus,
            code_bounds,
            code_pages: None,
            pending_range: None,
            smc_detected: false,
            paging: None,
            undo_log: Some(undo_log),
            mmio_written: false,
        }
    }

    pub fn with_paging(
        bus: &'a mut SystemBus,
        code_bounds: Option<(u64, u64)>,
        paging: PagedJitState<'a>,
    ) -> Self {
        Self {
            bus,
            code_bounds,
            code_pages: None,
            pending_range: None,
            smc_detected: false,
            paging: Some(paging),
            undo_log: None,
            mmio_written: false,
        }
    }

    /// Attach an exact 4 KiB code-page filter (plus an optional range for the
    /// block being installed right now) so data writes inside a wide `[lo, hi)`
    /// bounding box do not trigger false SMC flushes.
    pub fn with_code_pages(
        mut self,
        pages: &'a HashSet<u64>,
        pending_range: Option<(u64, u64)>,
    ) -> Self {
        self.code_pages = Some(pages);
        self.pending_range = pending_range;
        self
    }

    #[inline]
    fn overlaps_code_page(
        bounds: Option<(u64, u64)>,
        pages: Option<&HashSet<u64>>,
        pending: Option<(u64, u64)>,
        phys_addr: u64,
        size: u8,
    ) -> bool {
        if size == 0 {
            return false;
        }
        let end = phys_addr.saturating_add(u64::from(size));
        if let Some((plo, phi)) = pending
            && phys_addr < phi
            && end > plo
        {
            return true;
        }
        let Some((lo, hi)) = bounds else {
            return false;
        };
        if phys_addr >= hi || end <= lo {
            return false;
        }
        let Some(page_set) = pages else {
            return true;
        };
        let first_page = phys_addr >> 12;
        let last_page = end.saturating_sub(1) >> 12;
        (first_page..=last_page).any(|p| page_set.contains(&p))
    }

    #[inline]
    fn check_smc(&mut self, phys_addr: u64, size: u8) {
        if Self::overlaps_code_page(
            self.code_bounds,
            self.code_pages,
            self.pending_range,
            phys_addr,
            size,
        ) {
            self.smc_detected = true;
        }
    }
}

impl JitIoBus for SystemBusJitIo<'_> {
    fn mmio_read(&mut self, addr: u64, size: u8) -> u64 {
        let Some(ref mut paging) = self.paging else {
            return match size {
                1 => u64::from(self.bus.read_phys_u8(addr)),
                2 => u64::from(self.bus.read_phys_u16(addr)),
                4 => u64::from(self.bus.read_phys_u32(addr)),
                8 => self.bus.read_phys_u64(addr),
                _ => 0,
            };
        };
        if paging.page_fault.is_some() {
            return 0;
        }
        let total = size.min(8) as usize;
        let mut buf = [0u8; 8];
        let mut off = 0usize;
        while off < total {
            let cur_va = addr.wrapping_add(off as u64);
            let tr = match paging.mmu.translate(
                paging.cpu,
                self.bus,
                cur_va,
                AccessType::Read,
                paging.current_rflags,
            ) {
                Ok(t) => t,
                Err(fault) => {
                    paging.cpu.cr2 = fault.linear_addr;
                    paging.page_fault = Some(fault);
                    return 0;
                }
            };
            let rem_in_page = (4096 - (cur_va & 0x0FFF)) as usize;
            let rem = (total - off).min(rem_in_page);
            let chunk = match rem {
                n if n >= 8 => 8,
                n if n >= 4 => 4,
                n if n >= 2 => 2,
                _ => 1,
            };
            let val = self.bus.read_phys(tr.phys_addr, chunk as u8).to_le_bytes();
            buf[off..off + chunk].copy_from_slice(&val[..chunk]);
            off += chunk;
        }
        u64::from_le_bytes(buf)
    }

    fn mmio_write(&mut self, addr: u64, size: u8, value: u64) {
        let Some(ref mut paging) = self.paging else {
            if !matches!(size, 1 | 2 | 4 | 8) {
                return;
            }
            self.check_smc(addr, size);
            if let Some(log) = self.undo_log.as_deref_mut() {
                if self.bus.is_ram_range(addr, u64::from(size)) {
                    let mut old = [0u8; 8];
                    if self
                        .bus
                        .read_phys_bytes(addr, &mut old[..size as usize])
                        .is_ok()
                    {
                        log.push((addr, old, size));
                    }
                } else {
                    self.mmio_written = true;
                }
            }
            match size {
                1 => self.bus.write_phys_u8(addr, value as u8),
                2 => self.bus.write_phys_u16(addr, value as u16),
                4 => self.bus.write_phys_u32(addr, value as u32),
                8 => self.bus.write_phys_u64(addr, value),
                _ => {}
            }
            return;
        };
        if paging.page_fault.is_some() {
            return;
        }
        let total = size.min(8) as usize;
        // Pre-translate every chunk before mutating RAM/MMIO so a cross-page
        // `#PF` on the second page never leaves the first page half-written.
        let mut plan: [(u64, u8, usize); 8] = [(0, 0, 0); 8];
        let mut plan_len = 0usize;
        let mut off = 0usize;
        while off < total {
            let cur_va = addr.wrapping_add(off as u64);
            let tr = match paging.mmu.translate(
                paging.cpu,
                self.bus,
                cur_va,
                AccessType::Write,
                paging.current_rflags,
            ) {
                Ok(t) => t,
                Err(fault) => {
                    paging.cpu.cr2 = fault.linear_addr;
                    paging.page_fault = Some(fault);
                    return;
                }
            };
            let rem_in_page = (4096 - (cur_va & 0x0FFF)) as usize;
            let rem = (total - off).min(rem_in_page);
            let chunk = match rem {
                n if n >= 8 => 8,
                n if n >= 4 => 4,
                n if n >= 2 => 2,
                _ => 1,
            };
            plan[plan_len] = (tr.phys_addr, chunk as u8, off);
            plan_len += 1;
            off += chunk;
        }

        let bytes = value.to_le_bytes();
        let mut smc = false;
        let bounds = self.code_bounds;
        let pages = self.code_pages;
        let pending = self.pending_range;
        for &(pa, chunk, src_off) in &plan[..plan_len] {
            if Self::overlaps_code_page(bounds, pages, pending, pa, chunk) {
                smc = true;
            }
            if self.bus.is_ram_range(pa, u64::from(chunk)) {
                let mut old = [0u8; 8];
                if self
                    .bus
                    .read_phys_bytes(pa, &mut old[..chunk as usize])
                    .is_ok()
                {
                    paging.undo_log.push((pa, old, chunk));
                }
            } else {
                paging.mmio_written = true;
            }
            let mut raw = [0u8; 8];
            raw[..chunk as usize].copy_from_slice(&bytes[src_off..src_off + chunk as usize]);
            self.bus.write_phys(pa, chunk, u64::from_le_bytes(raw));
        }
        if smc {
            self.smc_detected = true;
        }
    }
}

#[inline]
fn is_direct_ram_vn(vn: &Varnode, ram_space: u64) -> bool {
    !vn.is_constant && vn.space_id == ram_space && matches!(vn.size, 1 | 2 | 4 | 8)
}

#[inline]
fn is_code_target_operand(opcode: PcodeOpcode, idx: usize) -> bool {
    idx == 0
        && matches!(
            opcode,
            PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::Call
        )
}

#[inline]
fn note_varnode_for_direct_ram(
    vn: &Varnode,
    is_target: bool,
    unique_space: u64,
    ram_space: u64,
    max_unique_end: &mut u64,
    needs_rewrite: &mut bool,
) {
    if !vn.is_constant && vn.space_id == unique_space {
        *max_unique_end = (*max_unique_end).max(vn.offset.saturating_add(u64::from(vn.size)));
    }
    *needs_rewrite |= !is_target && is_direct_ram_vn(vn, ram_space);
}

fn scan_direct_ram_base_temp(unique_space: u64, ram_space: u64, ops: &[PcodeOp]) -> Option<u64> {
    let mut needs_rewrite = false;
    let mut max_unique_end = 0u64;
    for op in ops {
        for (i, inp) in op.inputs.iter().enumerate() {
            note_varnode_for_direct_ram(
                inp,
                is_code_target_operand(op.opcode, i),
                unique_space,
                ram_space,
                &mut max_unique_end,
                &mut needs_rewrite,
            );
        }
        if let Some(out) = op.output.as_ref() {
            note_varnode_for_direct_ram(
                out,
                false,
                unique_space,
                ram_space,
                &mut max_unique_end,
                &mut needs_rewrite,
            );
        }
    }
    needs_rewrite.then(|| (max_unique_end.saturating_add(7)) & !7u64)
}

fn try_lower_direct_ram_copy(op: &PcodeOp, ram_space: u64, ram_const: &Varnode) -> Option<PcodeOp> {
    if op.opcode != PcodeOpcode::Copy {
        return None;
    }
    let (out, inp) = (op.output.as_ref()?, op.inputs.first()?);
    let inp_ram = is_direct_ram_vn(inp, ram_space);
    let out_ram = is_direct_ram_vn(out, ram_space);
    if inp_ram && !out_ram {
        return Some(PcodeOp {
            opcode: PcodeOpcode::Load,
            inputs: vec![ram_const.clone(), Varnode::constant(inp.offset as i64, 8)],
            output: Some(out.clone()),
            address: op.address,
            seq_num: op.seq_num,
            asm_mnemonic: op.asm_mnemonic.clone(),
        });
    }
    if !inp_ram && out_ram {
        return Some(PcodeOp {
            opcode: PcodeOpcode::Store,
            inputs: vec![
                ram_const.clone(),
                Varnode::constant(out.offset as i64, 8),
                inp.clone(),
            ],
            output: None,
            address: op.address,
            seq_num: op.seq_num,
            asm_mnemonic: op.asm_mnemonic.clone(),
        });
    }
    None
}

fn alloc_temp_unique(unique_space: u64, cursor: &mut u64, size: u32) -> Varnode {
    let off = *cursor;
    *cursor = cursor.saturating_add(8);
    Varnode {
        space_id: unique_space,
        offset: off,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

#[allow(clippy::too_many_arguments)]
fn rewrite_direct_ram_input(
    op: &PcodeOp,
    idx: usize,
    inp: &Varnode,
    unique_space: u64,
    ram_space: u64,
    ram_const: &Varnode,
    cursor: &mut u64,
    out_ops: &mut Vec<PcodeOp>,
) -> Varnode {
    if is_code_target_operand(op.opcode, idx) || !is_direct_ram_vn(inp, ram_space) {
        return inp.clone();
    }
    let tmp = alloc_temp_unique(unique_space, cursor, inp.size);
    out_ops.push(PcodeOp {
        opcode: PcodeOpcode::Load,
        inputs: vec![ram_const.clone(), Varnode::constant(inp.offset as i64, 8)],
        output: Some(tmp.clone()),
        address: op.address,
        seq_num: op.seq_num,
        asm_mnemonic: None,
    });
    tmp
}

fn rewrite_direct_ram_output(
    op: &PcodeOp,
    unique_space: u64,
    ram_space: u64,
    ram_const: &Varnode,
    cursor: &mut u64,
) -> (Option<Varnode>, Option<PcodeOp>) {
    let Some(out) = op.output.as_ref() else {
        return (None, None);
    };
    if !is_direct_ram_vn(out, ram_space) {
        return (Some(out.clone()), None);
    }
    let tmp = alloc_temp_unique(unique_space, cursor, out.size);
    let st = PcodeOp {
        opcode: PcodeOpcode::Store,
        inputs: vec![
            ram_const.clone(),
            Varnode::constant(out.offset as i64, 8),
            tmp.clone(),
        ],
        output: None,
        address: op.address,
        seq_num: op.seq_num,
        asm_mnemonic: None,
    };
    (Some(tmp), Some(st))
}

fn lower_direct_ram_op(
    op: &PcodeOp,
    unique_space: u64,
    ram_space: u64,
    ram_const: &Varnode,
    base_temp: u64,
    out_ops: &mut Vec<PcodeOp>,
) {
    if let Some(fast) = try_lower_direct_ram_copy(op, ram_space, ram_const) {
        out_ops.push(fast);
        return;
    }

    // Synthetic temps are dead once this single PcodeOp completes, so reuse
    // the same 1..=4 slots per op and stay well inside MAX_JIT_UNIQUES.
    let mut cursor = base_temp;
    let new_inputs = op
        .inputs
        .iter()
        .enumerate()
        .map(|(i, inp)| {
            rewrite_direct_ram_input(
                op,
                i,
                inp,
                unique_space,
                ram_space,
                ram_const,
                &mut cursor,
                out_ops,
            )
        })
        .collect();
    let (new_output, trailing_store) =
        rewrite_direct_ram_output(op, unique_space, ram_space, ram_const, &mut cursor);

    out_ops.push(PcodeOp {
        opcode: op.opcode,
        inputs: new_inputs,
        output: new_output,
        address: op.address,
        seq_num: op.seq_num,
        asm_mnemonic: op.asm_mnemonic.clone(),
    });
    if let Some(st) = trailing_store {
        out_ops.push(st);
    }
}

/// Rewrite direct `ram_space` operand varnodes (e.g. SLEIGH RIP-relative and
/// absolute memory operands like `mov rax, [rip+disp]` or `and rax, [addr]`)
/// into explicit `Load`/`Store` ops using compacted `unique` temporaries so
/// both `fission-jit` backends lower them through SoftTLB / MMIO / `#PF` paths.
///
/// Code-target operands (`inputs[0]` of `Branch`/`CBranch`/`Call`) and widths
/// outside `1 | 2 | 4 | 8` are left untouched.
pub fn lower_direct_ram_varnodes(
    unique_space: u64,
    ram_space: u64,
    ops: &[PcodeOp],
) -> Vec<PcodeOp> {
    let Some(base_temp) = scan_direct_ram_base_temp(unique_space, ram_space, ops) else {
        return ops.to_vec();
    };
    let ram_const = Varnode::constant(ram_space as i64, 8);
    let mut out_ops = Vec::with_capacity(ops.len() + 8);
    for op in ops {
        lower_direct_ram_op(
            op,
            unique_space,
            ram_space,
            &ram_const,
            base_temp,
            &mut out_ops,
        );
    }
    out_ops
}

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
    ram_space: u64,
    unique_maps: HashMap<u64, Vec<u64>>,
    /// Cached `(fallthrough_pc, insn_count)` per compiled TB so hot loops skip SLEIGH re-lifting.
    tb_meta: HashMap<u64, (u64, u64)>,
    /// Bounding guest physical/virtual range `[lo, hi)` of installed TBs for O(1) SMC checks.
    code_bounds: Option<(u64, u64)>,
    /// Exact 4 KiB pages covered by `code_bounds` (eliminates false flushes on data writes).
    code_pages: HashSet<u64>,
    /// Bounding guest physical range `[lo, hi)` of installed paged TBs (catches aliased SMC).
    phys_code_bounds: Option<(u64, u64)>,
    /// Exact 4 KiB physical pages covered by `phys_code_bounds`.
    phys_code_pages: HashSet<u64>,
    /// Reusable per-burst undo buffer for rolling back RAM writes on a mid-TB `#PF`.
    undo_log: Vec<(u64, [u8; 8], u8)>,
    /// Entry PCs known to hit JIT `Fallback` (skipped until `flush_all()`).
    fallback_pcs: std::collections::HashSet<u64>,
    pub fallback_exits: u64,
    pub budget_exits: u64,
    pub branch_exits: u64,
    pub hybrid_ops_jit: u64,
    pub hybrid_ops_fallback: u64,
    pub relifts_skipped: u64,
    pub smc_flushes: u64,
    pub paged_pf_rollbacks: u64,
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
            ram_space,
            unique_maps: HashMap::new(),
            tb_meta: HashMap::new(),
            code_bounds: None,
            code_pages: HashSet::new(),
            phys_code_bounds: None,
            phys_code_pages: HashSet::new(),
            undo_log: Vec::new(),
            fallback_pcs: std::collections::HashSet::new(),
            fallback_exits: 0,
            budget_exits: 0,
            branch_exits: 0,
            hybrid_ops_jit: 0,
            hybrid_ops_fallback: 0,
            relifts_skipped: 0,
            smc_flushes: 0,
            paged_pf_rollbacks: 0,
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
        if self.fallback_pcs.contains(&guest_pc) {
            return false;
        }
        let count = self.hit_counts.entry(guest_pc).or_insert(0);
        *count = count.saturating_add(1);
        *count >= self.hot_threshold
    }

    /// Copy the first [`MAX_JIT_REGS`] 8-byte register slots from `state` into `ctx`
    /// in a single contiguous read (falling back per-slot only if unavailable).
    pub fn sync_regs_to_ctx(&self, state: &mut MachineState, ctx: &mut JitContext) {
        let mut buf = [0u8; MAX_JIT_REGS * 8];
        if state.read_into(self.reg_space, 0, &mut buf).is_ok() {
            for (slot, chunk) in ctx.regs.iter_mut().zip(buf.chunks_exact(8)) {
                *slot = u64::from_le_bytes(chunk.try_into().expect("8-byte chunk"));
            }
            return;
        }
        for i in 0..MAX_JIT_REGS {
            ctx.regs[i] = state
                .read_space_u64(self.reg_space, (i * 8) as u64, 8)
                .unwrap_or(0);
        }
    }

    /// Copy the first [`MAX_JIT_REGS`] 8-byte register slots from `ctx` back into `state`
    /// in a single contiguous write.
    pub fn sync_ctx_to_regs(&self, ctx: &JitContext, state: &mut MachineState) {
        let mut buf = [0u8; MAX_JIT_REGS * 8];
        for (chunk, &val) in buf.chunks_exact_mut(8).zip(ctx.regs.iter()) {
            chunk.copy_from_slice(&val.to_le_bytes());
        }
        let _ = state.write_space(self.reg_space, 0, &buf);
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
            let normalized = lower_direct_ram_varnodes(self.unique_space, self.ram_space, ops);
            let (remapped, reverse) = remap_unique_slots(self.unique_space, &normalized);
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

    fn insert_pages(pages: &mut HashSet<u64>, lo: u64, hi: u64) {
        if hi > lo {
            let first = lo >> 12;
            let last = hi.saturating_sub(1) >> 12;
            for p in first..=last {
                pages.insert(p);
            }
        }
    }

    /// Record `(fallthrough_pc, insn_count)` for an installed translation block.
    pub fn record_tb_meta(&mut self, entry_pc: u64, fallthrough_pc: u64, insn_count: u64) {
        self.tb_meta.insert(entry_pc, (fallthrough_pc, insn_count));
        if fallthrough_pc > entry_pc {
            self.code_bounds = Some(match self.code_bounds {
                Some((lo, hi)) => (lo.min(entry_pc), hi.max(fallthrough_pc)),
                None => (entry_pc, fallthrough_pc),
            });
            Self::insert_pages(&mut self.code_pages, entry_pc, fallthrough_pc);
        }
    }

    /// Expand the physical SMC bounding range `[lo, hi)` for paged translation blocks.
    pub fn record_phys_code_range(&mut self, phys_lo: u64, phys_hi: u64) {
        if phys_hi > phys_lo {
            self.phys_code_bounds = Some(match self.phys_code_bounds {
                Some((lo, hi)) => (lo.min(phys_lo), hi.max(phys_hi)),
                None => (phys_lo, phys_hi),
            });
            Self::insert_pages(&mut self.phys_code_pages, phys_lo, phys_hi);
        }
    }

    fn rollback_undo_log(bus: &mut SystemBus, undo_log: &mut Vec<(u64, [u8; 8], u8)>) {
        for &(pa, old, size) in undo_log.iter().rev() {
            let _ = bus.write_phys_bytes(pa, &old[..size as usize]);
        }
        undo_log.clear();
    }

    /// Execute an already-compiled TB against a **paged** (`CR0.PG=1`) guest
    /// via `X86Mmu` -> `SystemBus` with physical SMC detection and exact `#PF`
    /// RAM rollback.
    #[allow(clippy::too_many_arguments)]
    pub fn try_run_cached_tb_paged(
        &mut self,
        state: &mut MachineState,
        cpu: &mut X86SystemState,
        mmu: &mut X86Mmu,
        bus: &mut SystemBus,
        current_rflags: u64,
        entry_pc: u64,
        cycle_budget: i64,
    ) -> Result<PagedJitOutcome, JitEngineError> {
        if !self.tb_meta.contains_key(&entry_pc) {
            return Ok(PagedJitOutcome::Fallback);
        }
        if !self.engine.has_block(entry_pc) {
            self.tb_meta.remove(&entry_pc);
            return Ok(PagedJitOutcome::Fallback);
        }
        let mut ctx = JitContext::new();
        ctx.remaining_cycles = cycle_budget;
        self.sync_regs_to_ctx(state, &mut ctx);
        self.undo_log.clear();
        let paging = PagedJitState {
            cpu,
            mmu,
            current_rflags,
            page_fault: None,
            mmio_written: false,
            undo_log: &mut self.undo_log,
        };
        let mut io = SystemBusJitIo::with_paging(bus, self.phys_code_bounds, paging)
            .with_code_pages(&self.phys_code_pages, None);
        let reason = self
            .engine
            .run_block_with_ram_and_io(entry_pc, &mut ctx, &mut [], &mut io)?;
        let smc = io.smc_detected;
        let (pf, mmio_written) = match io.paging {
            Some(p) => (p.page_fault, p.mmio_written),
            None => (None, false),
        };
        if let Some(fault) = pf {
            if !mmio_written {
                Self::rollback_undo_log(bus, &mut self.undo_log);
                self.paged_pf_rollbacks = self.paged_pf_rollbacks.saturating_add(1);
                return Ok(PagedJitOutcome::PageFaultRollback { fault });
            }
            self.undo_log.clear();
            self.sync_ctx_to_regs(&ctx, state);
            if smc {
                self.smc_flushes = self.smc_flushes.saturating_add(1);
                self.flush_all()?;
            }
            return Ok(PagedJitOutcome::PageFaultAfterMmio { fault });
        }
        if reason == JitExitReason::Fallback {
            if !mmio_written {
                Self::rollback_undo_log(bus, &mut self.undo_log);
            } else {
                self.undo_log.clear();
            }
            self.fallback_exits += 1;
            self.fallback_pcs.insert(ctx.exit_pc);
            return Ok(PagedJitOutcome::Fallback);
        }
        self.undo_log.clear();
        self.sync_ctx_to_regs(&ctx, state);
        if smc {
            self.smc_flushes = self.smc_flushes.saturating_add(1);
            self.flush_all()?;
        }
        let consumed = cycle_budget.saturating_sub(ctx.remaining_cycles).max(0) as u64;
        if consumed == 0 {
            self.budget_exits += 1;
            return Ok(PagedJitOutcome::Fallback);
        }
        if reason == JitExitReason::BudgetExhausted {
            self.budget_exits += 1;
        } else {
            self.branch_exits += 1;
        }
        self.relifts_skipped = self.relifts_skipped.saturating_add(1);
        Ok(PagedJitOutcome::Completed {
            next_pc: ctx.exit_pc,
            cycles: consumed,
        })
    }

    fn ensure_complete_block(
        &mut self,
        entry_pc: u64,
        ops: &[PcodeOp],
        fallthrough_pc: u64,
        cycle_cost: i32,
    ) -> Result<bool, JitEngineError> {
        if self.engine.has_block(entry_pc) {
            return Ok(true);
        }
        let normalized = lower_direct_ram_varnodes(self.unique_space, self.ram_space, ops);
        let (remapped, reverse) = remap_unique_slots(self.unique_space, &normalized);
        let cost = cycle_cost.max(1);
        if self
            .engine
            .compile_and_install_complete(entry_pc, &remapped, fallthrough_pc, cost)?
            .is_none()
        {
            self.fallback_exits += 1;
            self.fallback_pcs.insert(entry_pc);
            return Ok(false);
        }
        self.unique_maps.insert(entry_pc, reverse);
        Ok(true)
    }

    fn handle_fallback_exit(&mut self, bus: &mut SystemBus, mmio_written: bool, exit_pc: u64) {
        if !mmio_written {
            Self::rollback_undo_log(bus, &mut self.undo_log);
        } else {
            self.undo_log.clear();
        }
        self.fallback_exits += 1;
        self.fallback_pcs.insert(exit_pc);
    }

    /// Compile and execute one TB against a **paged** (`CR0.PG=1`) guest via
    /// `X86Mmu` -> `SystemBus` with physical SMC detection and exact `#PF`
    /// RAM rollback.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_block_paged_with_cost(
        &mut self,
        state: &mut MachineState,
        cpu: &mut X86SystemState,
        mmu: &mut X86Mmu,
        bus: &mut SystemBus,
        current_rflags: u64,
        entry_pc: u64,
        ops: &[PcodeOp],
        fallthrough_pc: u64,
        phys_range: Option<(u64, u64)>,
        cycle_cost: i32,
        cycle_budget: i64,
    ) -> Result<PagedJitOutcome, JitEngineError> {
        if !self.ensure_complete_block(entry_pc, ops, fallthrough_pc, cycle_cost)? {
            return Ok(PagedJitOutcome::Fallback);
        }
        let mut ctx = JitContext::new();
        ctx.remaining_cycles = cycle_budget;
        self.sync_regs_to_ctx(state, &mut ctx);
        self.undo_log.clear();
        let paging = PagedJitState {
            cpu,
            mmu,
            current_rflags,
            page_fault: None,
            mmio_written: false,
            undo_log: &mut self.undo_log,
        };
        let mut io = SystemBusJitIo::with_paging(bus, self.phys_code_bounds, paging)
            .with_code_pages(
                &self.phys_code_pages,
                phys_range.filter(|&(lo, hi)| hi > lo),
            );
        let reason = self
            .engine
            .run_block_with_ram_and_io(entry_pc, &mut ctx, &mut [], &mut io)?;
        let smc = io.smc_detected;
        let (pf, mmio_written) = match io.paging {
            Some(p) => (p.page_fault, p.mmio_written),
            None => (None, false),
        };
        if let Some(fault) = pf {
            if !mmio_written {
                Self::rollback_undo_log(bus, &mut self.undo_log);
                self.paged_pf_rollbacks = self.paged_pf_rollbacks.saturating_add(1);
                return Ok(PagedJitOutcome::PageFaultRollback { fault });
            }
            self.undo_log.clear();
            self.sync_ctx_to_regs(&ctx, state);
            if smc {
                self.smc_flushes = self.smc_flushes.saturating_add(1);
                self.flush_all()?;
            }
            return Ok(PagedJitOutcome::PageFaultAfterMmio { fault });
        }
        if reason == JitExitReason::Fallback {
            // Never commit partial registers or RAM writes before single-step
            // interpreter replay — doing so double-executes the block prefix.
            self.handle_fallback_exit(bus, mmio_written, ctx.exit_pc);
            return Ok(PagedJitOutcome::Fallback);
        }
        self.undo_log.clear();
        self.sync_ctx_to_regs(&ctx, state);
        if smc {
            self.smc_flushes = self.smc_flushes.saturating_add(1);
            self.flush_all()?;
        }
        match reason {
            JitExitReason::Fallback => unreachable!(),
            JitExitReason::BudgetExhausted => {
                self.budget_exits += 1;
                let consumed = cycle_budget.saturating_sub(ctx.remaining_cycles).max(0) as u64;
                Ok(PagedJitOutcome::Completed {
                    next_pc: ctx.exit_pc,
                    cycles: consumed,
                })
            }
            JitExitReason::Branch | JitExitReason::Indirect => {
                self.branch_exits += 1;
                let consumed = cycle_budget.saturating_sub(ctx.remaining_cycles).max(0) as u64;
                Ok(PagedJitOutcome::Completed {
                    next_pc: ctx.exit_pc,
                    cycles: consumed,
                })
            }
        }
    }

    /// Execute an already-compiled TB over a live [`SystemBus`] (identity-mapped
    /// RAM + MMIO) with zero SLEIGH re-lifting and O(1) self-modifying-code checks.
    pub fn try_run_cached_tb_with_bus(
        &mut self,
        state: &mut MachineState,
        bus: &mut SystemBus,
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
        self.undo_log.clear();
        let mut io =
            SystemBusJitIo::with_code_bounds_and_undo(bus, self.code_bounds, &mut self.undo_log)
                .with_code_pages(&self.code_pages, None);
        let reason = self
            .engine
            .run_block_with_ram_and_io(entry_pc, &mut ctx, &mut [], &mut io)?;
        let smc = io.smc_detected;
        let mmio_written = io.mmio_written;
        if reason == JitExitReason::Fallback {
            if !mmio_written {
                Self::rollback_undo_log(bus, &mut self.undo_log);
            } else {
                self.undo_log.clear();
            }
            self.fallback_exits += 1;
            self.fallback_pcs.insert(ctx.exit_pc);
            return Ok(None);
        }
        self.undo_log.clear();
        self.sync_ctx_to_regs(&ctx, state);
        if smc {
            self.smc_flushes = self.smc_flushes.saturating_add(1);
            self.flush_all()?;
        }
        let consumed = cycle_budget.saturating_sub(ctx.remaining_cycles).max(0) as u64;
        if consumed == 0 {
            self.budget_exits += 1;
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

    /// Compile and run one TB with an explicit `cycle_cost` directly against a
    /// live [`SystemBus`] (no flat RAM copy required; every `Load`/`Store` sees
    /// live RAM/ROM/MMIO and triggers O(1) SMC flush on writes into compiled code).
    pub fn execute_block_with_bus_and_cost(
        &mut self,
        state: &mut MachineState,
        bus: &mut SystemBus,
        entry_pc: u64,
        ops: &[PcodeOp],
        fallthrough_pc: u64,
        cycle_cost: i32,
        cycle_budget: i64,
    ) -> Result<(JitExitReason, u64, u32, u64), JitEngineError> {
        if !self.ensure_complete_block(entry_pc, ops, fallthrough_pc, cycle_cost)? {
            return Ok((JitExitReason::Fallback, entry_pc, 0, 0));
        }
        let mut ctx = JitContext::new();
        ctx.remaining_cycles = cycle_budget;
        self.sync_regs_to_ctx(state, &mut ctx);
        self.undo_log.clear();
        let pending = (fallthrough_pc > entry_pc).then_some((entry_pc, fallthrough_pc));
        let mut io =
            SystemBusJitIo::with_code_bounds_and_undo(bus, self.code_bounds, &mut self.undo_log)
                .with_code_pages(&self.code_pages, pending);
        let reason = self
            .engine
            .run_block_with_ram_and_io(entry_pc, &mut ctx, &mut [], &mut io)?;
        let smc = io.smc_detected;
        let mmio_written = io.mmio_written;
        if reason == JitExitReason::Fallback {
            // Never commit partial registers or RAM writes before interpreter replay.
            self.handle_fallback_exit(bus, mmio_written, ctx.exit_pc);
            return Ok((reason, ctx.exit_pc, ctx.exit_op_index, 0));
        }
        self.undo_log.clear();
        self.sync_ctx_to_regs(&ctx, state);
        if smc {
            self.smc_flushes = self.smc_flushes.saturating_add(1);
            self.flush_all()?;
        }
        match reason {
            JitExitReason::Fallback => unreachable!(),
            JitExitReason::BudgetExhausted => self.budget_exits += 1,
            JitExitReason::Branch | JitExitReason::Indirect => self.branch_exits += 1,
        }
        let consumed = cycle_budget.saturating_sub(ctx.remaining_cycles).max(0) as u64;
        Ok((reason, ctx.exit_pc, ctx.exit_op_index, consumed))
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

    /// Compile and run one translation block against a scoped flat RAM window
    /// **and** a live [`SystemBus`] for out-of-RAM MMIO (`AHCI`/`NVMe`/`xHCI`/`LAPIC`/`ECAM`).
    /// Preserves `#![forbid(unsafe_code)]` across `fission-emulator`.
    pub fn execute_block_with_ram_and_bus(
        &mut self,
        state: &mut MachineState,
        ram: &mut [u8],
        bus: &mut SystemBus,
        entry_pc: u64,
        ops: &[PcodeOp],
        fallthrough_pc: u64,
        cycle_budget: i64,
    ) -> Result<(JitExitReason, u64, u32, u64), JitEngineError> {
        if !self.engine.has_block(entry_pc) {
            let normalized = lower_direct_ram_varnodes(self.unique_space, self.ram_space, ops);
            let (remapped, reverse) = remap_unique_slots(self.unique_space, &normalized);
            let cost = remapped.len().max(1) as i32;
            self.engine
                .compile_and_install(entry_pc, &remapped, fallthrough_pc, cost)?;
            self.unique_maps.insert(entry_pc, reverse);
        }
        let mut ctx = JitContext::new();
        ctx.remaining_cycles = cycle_budget;
        self.sync_regs_to_ctx(state, &mut ctx);
        let mut io = SystemBusJitIo::new(bus);
        let reason = self
            .engine
            .run_block_with_ram_and_io(entry_pc, &mut ctx, ram, &mut io)?;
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

    /// Flush all compiled blocks, IBTC pointers, SoftTLB entries, and hit counts
    /// (e.g., on `CR3` switch or self-modifying code invalidation).
    pub fn flush_all(&mut self) -> Result<(), JitEngineError> {
        self.hit_counts.clear();
        self.unique_maps.clear();
        self.tb_meta.clear();
        self.code_bounds = None;
        self.code_pages.clear();
        self.phys_code_bounds = None;
        self.phys_code_pages.clear();
        self.undo_log.clear();
        self.fallback_pcs.clear();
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

    #[test]
    fn jit_reads_live_modern_pc_mmio_and_ram_without_unsafe() {
        if !JitEngine::is_supported_host() {
            return;
        }
        use crate::system::devices::{
            AHCI_DEFAULT_BASE, LAPIC_DEFAULT_BASE, NVME_DEFAULT_BASE, PCIE_ECAM_BASE,
            XHCI_DEFAULT_BASE,
        };
        use crate::system::machine::PcMachine;

        let (mut m, _ids, _env, _fw) = PcMachine::standard_modern(0x80_0000, 2, 128).unwrap();
        let mut state = MachineState::new();
        let reg_sp = state.register_space();
        let ram_sp = state.ram_space();
        let r = |idx: u64| Varnode {
            space_id: reg_sp,
            offset: idx * 8,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let r4 = |idx: u64| Varnode {
            space_id: reg_sp,
            offset: idx * 8,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let ram_const = Varnode::constant(ram_sp as i64, 8);
        let mk = |opcode, inputs, output| make_op(opcode, inputs, output);

        // Probe 32-bit MMIO regs: AHCI VS, NVMe VS, xHCI CAPLENGTH/HCIVERSION, PCIe ECAM 00:03.0,
        // enable Local APIC SVR, deliver MSI 0x45, and echo NVMe VS into flat RAM[0x100].
        let ops = vec![
            mk(
                PcodeOpcode::Load,
                vec![ram_const.clone(), r(0)],
                Some(r4(1)),
            ), // AHCI VS
            mk(
                PcodeOpcode::Load,
                vec![ram_const.clone(), r(2)],
                Some(r4(3)),
            ), // NVMe VS
            mk(
                PcodeOpcode::Load,
                vec![ram_const.clone(), r(4)],
                Some(r4(5)),
            ), // xHCI CAP
            mk(
                PcodeOpcode::Load,
                vec![ram_const.clone(), r(6)],
                Some(r4(7)),
            ), // ECAM 00:03.0
            mk(
                PcodeOpcode::Store,
                vec![ram_const.clone(), r(8), Varnode::constant(0x1FF, 4)],
                None,
            ), // LAPIC SVR = enable
            mk(
                PcodeOpcode::Store,
                vec![ram_const.clone(), Varnode::constant(0x100, 8), r4(3)],
                None,
            ), // RAM[0x100] = NVMe VS
            mk(
                PcodeOpcode::Load,
                vec![ram_const, Varnode::constant(0x100, 8)],
                Some(r4(9)),
            ), // read back from SoftTLB-cached RAM
        ];

        let seeds = [
            (0, AHCI_DEFAULT_BASE + 0x10),
            (2, NVME_DEFAULT_BASE + 0x08),
            (4, XHCI_DEFAULT_BASE),
            (6, PCIE_ECAM_BASE + (3 << 15)),
            (8, LAPIC_DEFAULT_BASE + 0x0F0),
        ];
        for (idx, val) in seeds {
            state
                .write_space(reg_sp, idx * 8, &val.to_le_bytes())
                .unwrap();
        }

        let mut flat_ram = vec![0u8; 4096];
        let mut session = JitSession::from_machine_state(&state, 128 * 1024, 1).unwrap();
        let (reason, next_pc, _, _) = session
            .execute_block_with_ram_and_bus(
                &mut state,
                &mut flat_ram,
                &mut m.bus,
                0x4000,
                &ops,
                0x4020,
                64,
            )
            .unwrap();

        assert_eq!(reason, JitExitReason::Branch);
        assert_eq!(next_pc, 0x4020);
        assert_eq!(state.read_space_u64(reg_sp, 1 * 8, 8).unwrap(), 0x0001_0301); // AHCI 1.3.1
        assert_eq!(state.read_space_u64(reg_sp, 3 * 8, 8).unwrap(), 0x0001_0400); // NVMe 1.4.0
        assert_eq!(state.read_space_u64(reg_sp, 5 * 8, 8).unwrap(), 0x0110_0020); // xHCI 1.1
        assert_eq!(state.read_space_u64(reg_sp, 7 * 8, 8).unwrap(), 0x0010_1B36); // NVMe ECAM ID
        assert_eq!(state.read_space_u64(reg_sp, 9 * 8, 8).unwrap(), 0x0001_0400); // SoftTLB RAM echo
        // Confirm LAPIC SVR write took effect on the real device via MSI routing.
        assert!(m.deliver_msi(0xFEE0_0000, 0x45));
        let lapic = m
            .bus
            .device_mut::<crate::system::devices::LocalApic>(m.lapic)
            .unwrap();
        assert_eq!(lapic.highest_pending_vector(), Some(0x45));
    }

    #[test]
    fn system_bus_jit_io_mmio_write_ignores_invalid_sizes_without_panic() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 4096).unwrap();
        let mut undo_log = Vec::new();
        let mut io =
            SystemBusJitIo::with_code_bounds_and_undo(&mut bus, Some((0, 16)), &mut undo_log);
        io.mmio_write(0, 0, 0xAA);
        io.mmio_write(0, 3, 0xBB);
        io.mmio_write(0, 16, 0xCC);
        assert!(!io.smc_detected);
        assert!(undo_log.is_empty());
    }

    #[test]
    fn bulk_register_sync_roundtrips_all_jit_reg_slots() {
        let mut state = MachineState::new();
        let reg_sp = state.register_space();
        let session = JitSession::from_machine_state(&state, 64 * 1024, 1).unwrap();
        let mut src = JitContext::new();
        for i in 0..MAX_JIT_REGS {
            src.regs[i] = (i as u64).wrapping_mul(0x0123_4567_89AB_CDEF) ^ 0xA5A5_5A5A_1234_5678;
        }
        session.sync_ctx_to_regs(&src, &mut state);
        let mut dst = JitContext::new();
        session.sync_regs_to_ctx(&mut state, &mut dst);
        assert_eq!(dst.regs, src.regs);
        assert_eq!(
            state
                .read_space_u64(reg_sp, ((MAX_JIT_REGS - 1) * 8) as u64, 8)
                .unwrap(),
            src.regs[MAX_JIT_REGS - 1]
        );
    }

    #[test]
    fn unsupported_target_block_does_not_poison_healthy_caller() {
        if !JitEngine::is_supported_host() {
            return;
        }
        let mut state = MachineState::new();
        let reg_sp = state.register_space();
        let ram_sp = state.ram_space();
        let mut bus = SystemBus::new();
        bus.map_ram(0, 4096).unwrap();
        let mut session = JitSession::from_machine_state(&state, 128 * 1024, 1).unwrap();

        let bad_target = vec![PcodeOp {
            opcode: PcodeOpcode::Copy,
            inputs: vec![Varnode {
                space_id: reg_sp,
                offset: 0,
                size: 16,
                is_constant: false,
                constant_val: 0,
            }],
            output: Some(Varnode {
                space_id: reg_sp,
                offset: 16,
                size: 16,
                is_constant: false,
                constant_val: 0,
            }),
            address: 0x2000,
            seq_num: 0,
            asm_mnemonic: None,
        }];
        let (bad_reason, _, _, _) = session
            .execute_block_with_bus_and_cost(
                &mut state,
                &mut bus,
                0x2000,
                &bad_target,
                0x2008,
                1,
                64,
            )
            .unwrap();
        assert_eq!(bad_reason, JitExitReason::Fallback);
        assert!(!session.engine.has_block(0x2000));
        assert!(session.fallback_pcs.contains(&0x2000));

        let caller = vec![
            PcodeOp {
                opcode: PcodeOpcode::IntAdd,
                inputs: vec![
                    Varnode {
                        space_id: reg_sp,
                        offset: 0,
                        size: 8,
                        is_constant: false,
                        constant_val: 0,
                    },
                    Varnode::constant(5, 8),
                ],
                output: Some(Varnode {
                    space_id: reg_sp,
                    offset: 0,
                    size: 8,
                    is_constant: false,
                    constant_val: 0,
                }),
                address: 0x1000,
                seq_num: 0,
                asm_mnemonic: None,
            },
            PcodeOp {
                opcode: PcodeOpcode::Branch,
                inputs: vec![Varnode {
                    space_id: ram_sp,
                    offset: 0x2000,
                    size: 8,
                    is_constant: false,
                    constant_val: 0,
                }],
                output: None,
                address: 0x1004,
                seq_num: 0,
                asm_mnemonic: None,
            },
        ];
        state.write_space(reg_sp, 0, &37u64.to_le_bytes()).unwrap();
        let (reason, next_pc, _, cycles) = session
            .execute_block_with_bus_and_cost(&mut state, &mut bus, 0x1000, &caller, 0x1008, 2, 64)
            .unwrap();
        assert_eq!(reason, JitExitReason::Branch);
        assert_eq!(next_pc, 0x2000);
        assert_eq!(cycles, 2);
        assert_eq!(state.read_space_u64(reg_sp, 0, 8).unwrap(), 42);
        assert!(!session.fallback_pcs.contains(&0x1000));
    }

    #[test]
    fn direct_ram_varnodes_lower_to_load_and_store_and_run_natively() {
        if !JitEngine::is_supported_host() {
            return;
        }
        let mut state = MachineState::new();
        let reg_sp = state.register_space();
        let ram_sp = state.ram_space();
        let mut bus = SystemBus::new();
        bus.map_ram(0, 8192).unwrap();
        bus.write_phys_u64(0x1000, 0x0F0F_00FF);
        bus.write_phys_u64(0x1008, 100);
        state
            .write_space(reg_sp, 0, &0xFFFF_00F0u64.to_le_bytes())
            .unwrap();

        let ram_vn = |off: u64, size: u32| Varnode {
            space_id: ram_sp,
            offset: off,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let reg_vn = |off: u64, size: u32| Varnode {
            space_id: reg_sp,
            offset: off,
            size,
            is_constant: false,
            constant_val: 0,
        };

        // Simulates SLEIGH RIP-relative:
        //   r0 = r0 & [0x1000]
        //   [0x1008] = [0x1008] + 23
        //   r1 = [0x1008]
        //   branch 0x2000 (code label must NOT be rewritten!)
        let ops = vec![
            PcodeOp {
                opcode: PcodeOpcode::IntAnd,
                inputs: vec![reg_vn(0, 8), ram_vn(0x1000, 8)],
                output: Some(reg_vn(0, 8)),
                address: 0x100,
                seq_num: 0,
                asm_mnemonic: None,
            },
            PcodeOp {
                opcode: PcodeOpcode::IntAdd,
                inputs: vec![ram_vn(0x1008, 8), Varnode::constant(23, 8)],
                output: Some(ram_vn(0x1008, 8)),
                address: 0x107,
                seq_num: 0,
                asm_mnemonic: None,
            },
            PcodeOp {
                opcode: PcodeOpcode::Copy,
                inputs: vec![ram_vn(0x1008, 8)],
                output: Some(reg_vn(8, 8)),
                address: 0x10F,
                seq_num: 0,
                asm_mnemonic: None,
            },
            PcodeOp {
                opcode: PcodeOpcode::Branch,
                inputs: vec![ram_vn(0x2000, 8)],
                output: None,
                address: 0x116,
                seq_num: 0,
                asm_mnemonic: None,
            },
        ];

        let mut session = JitSession::from_machine_state(&state, 128 * 1024, 1).unwrap();
        let (reason, next_pc, _, _) = session
            .execute_block_with_bus_and_cost(&mut state, &mut bus, 0x100, &ops, 0x120, 4, 64)
            .unwrap();
        assert_eq!(reason, JitExitReason::Branch);
        assert_eq!(next_pc, 0x2000);
        assert_eq!(state.read_space_u64(reg_sp, 0, 8).unwrap(), 0x0F0F_00F0);
        assert_eq!(state.read_space_u64(reg_sp, 8, 8).unwrap(), 123);
        assert_eq!(bus.read_phys_u64(0x1008), 123);
        assert!(session.engine.has_block(0x100));
    }

    #[test]
    fn code_page_smc_filter_ignores_data_writes_inside_wide_bounding_box() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x10_000).unwrap();
        let mut pages = HashSet::new();
        // Code lives on page 0x1 (0x1000..0x2000) and page 0x8 (0x8000..0x9000).
        pages.insert(0x1);
        pages.insert(0x8);
        let mut undo_log = Vec::new();
        let mut io = SystemBusJitIo::with_code_bounds_and_undo(
            &mut bus,
            Some((0x1000, 0x9000)),
            &mut undo_log,
        )
        .with_code_pages(&pages, Some((0xA000, 0xA020)));

        // Writing data on page 0x4 (inside [0x1000, 0x9000)) must NOT trigger SMC.
        io.mmio_write(0x4000, 8, 0xDEAD_BEEF);
        assert!(!io.smc_detected);

        // Writing into a compiled code page MUST trigger SMC.
        io.mmio_write(0x8010, 4, 0x9090_9090);
        assert!(io.smc_detected);

        // Writing into the pending (not-yet-recorded) block range MUST trigger SMC.
        io.smc_detected = false;
        io.mmio_write(0xA004, 1, 0xCC);
        assert!(io.smc_detected);

        // Cross-page write ending inside a compiled code page MUST trigger SMC.
        io.smc_detected = false;
        io.mmio_write(0x0FFE, 4, 0x1234_5678);
        assert!(io.smc_detected);
    }
}
