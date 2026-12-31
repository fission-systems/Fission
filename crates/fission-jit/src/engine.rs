//! Safe high-level JIT engine facade so callers (including `fission-emulator`
//! with `#![forbid(unsafe_code)]`) never write a single line of `unsafe`.
//!
//! Owns the [`BlockRegistry`], [`IbtcTable`], [`SoftTlb`], and host compiler
//! together so slab flushes atomically invalidate every IBTC pointer before
//! reusing executable memory.

use fission_pcode_ir::ir::PcodeOp;
use thiserror::Error;

use crate::chain::{BlockRegistry, ChainEncoding};
use crate::compiler::CompileError;
use crate::context::{JitContext, JitExitReason};
use crate::exec_mem::ExecMemError;
use crate::ibtc::IbtcTable;
use crate::tlb::{SOFT_TLB_MASK, SoftTlb, TlbEntry};

/// Safe host MMIO callback invoked by [`JitEngine::run_block_with_ram_and_io`]
/// for guest physical/virtual accesses outside the flat RAM window.
///
/// MMIO addresses are **never** inserted into `SoftTlb`, so every device read
/// and write observes live hardware side effects (just like QEMU TCG `io_mem`).
pub trait JitIoBus {
    fn mmio_read(&mut self, addr: u64, size: u8) -> u64;
    fn mmio_write(&mut self, addr: u64, size: u8, value: u64);
}

extern "C" fn io_trampoline_read<B: JitIoBus>(
    io: *mut core::ffi::c_void,
    addr: u64,
    size: u32,
) -> u64 {
    // SAFETY: `io` points to a live `&mut B` exclusively scoped to
    // `JitEngine::run_block_with_ram_and_io` and cleared by `ScopedRamGuard::drop`.
    let bus = unsafe { &mut *(io as *mut B) };
    bus.mmio_read(addr, size as u8)
}

extern "C" fn io_trampoline_write<B: JitIoBus>(
    io: *mut core::ffi::c_void,
    addr: u64,
    value: u64,
    size: u32,
) {
    // SAFETY: `io` points to a live `&mut B` exclusively scoped to
    // `JitEngine::run_block_with_ram_and_io` and cleared by `ScopedRamGuard::drop`.
    let bus = unsafe { &mut *(io as *mut B) };
    bus.mmio_write(addr, size as u8, value);
}

extern "C" fn flat_ram_slow_load(ctx: *mut JitContext, addr: u64, size: u32) -> u64 {
    if ctx.is_null() || !matches!(size, 1 | 2 | 4 | 8) {
        return 0;
    }
    // SAFETY: `ctx`, `mem_base`, `tlb_ptr`, and optional `io_ptr` are valid and
    // exclusively scoped to `JitEngine::run_block_with_ram*` during `call_block`.
    unsafe {
        let ctx_ref = &mut *ctx;
        ctx_ref.tlb_misses = ctx_ref.tlb_misses.saturating_add(1);
        let mem_size = ctx_ref.mem_size;
        let len = u64::from(size);
        if ctx_ref.mem_base.is_null() || addr >= mem_size {
            if let Some(io_read) = ctx_ref.io_read
                && !ctx_ref.io_ptr.is_null()
            {
                return io_read(ctx_ref.io_ptr, addr, size);
            }
            return 0;
        }
        // Auto-fill SoftTLB when the full 4 KiB page lies inside flat RAM.
        let page = addr & !0x0FFFu64;
        if !ctx_ref.tlb_ptr.is_null() && page.checked_add(4096).is_some_and(|end| end <= mem_size) {
            let idx = ((page >> 12) as usize) & SOFT_TLB_MASK;
            let host_page = ctx_ref.mem_base.add(page as usize) as u64;
            *ctx_ref.tlb_ptr.add(idx) = TlbEntry {
                read_tag: page,
                write_tag: page,
                hva_addend: host_page.wrapping_sub(page),
                flags: 0,
            };
        }
        let avail = (mem_size - addr).min(len) as usize;
        let mut buf = [0u8; 8];
        core::ptr::copy_nonoverlapping(
            ctx_ref.mem_base.add(addr as usize),
            buf.as_mut_ptr(),
            avail,
        );
        u64::from_le_bytes(buf)
    }
}

extern "C" fn flat_ram_slow_store(ctx: *mut JitContext, addr: u64, value: u64, size: u32) {
    if ctx.is_null() || !matches!(size, 1 | 2 | 4 | 8) {
        return;
    }
    // SAFETY: `ctx`, `mem_base`, `tlb_ptr`, and optional `io_ptr` are valid and
    // exclusively scoped to `JitEngine::run_block_with_ram*` during `call_block`.
    unsafe {
        let ctx_ref = &mut *ctx;
        ctx_ref.tlb_misses = ctx_ref.tlb_misses.saturating_add(1);
        let mem_size = ctx_ref.mem_size;
        let len = u64::from(size);
        if ctx_ref.mem_base.is_null() || addr >= mem_size {
            if let Some(io_write) = ctx_ref.io_write
                && !ctx_ref.io_ptr.is_null()
            {
                io_write(ctx_ref.io_ptr, addr, value, size);
            }
            return;
        }
        let page = addr & !0x0FFFu64;
        if !ctx_ref.tlb_ptr.is_null() && page.checked_add(4096).is_some_and(|end| end <= mem_size) {
            let idx = ((page >> 12) as usize) & SOFT_TLB_MASK;
            let host_page = ctx_ref.mem_base.add(page as usize) as u64;
            *ctx_ref.tlb_ptr.add(idx) = TlbEntry {
                read_tag: page,
                write_tag: page,
                hva_addend: host_page.wrapping_sub(page),
                flags: 0,
            };
        }
        let avail = (mem_size - addr).min(len) as usize;
        let bytes = value.to_le_bytes();
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), ctx_ref.mem_base.add(addr as usize), avail);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum JitEngineError {
    #[error(transparent)]
    Compile(#[from] CompileError),
    #[error(transparent)]
    ExecMem(#[from] ExecMemError),
    #[error("no compiled block installed for guest PC 0x{0:X}")]
    BlockNotFound(u64),
    #[error("no native JIT backend available for this host architecture")]
    UnsupportedHost,
}

/// Self-contained, safe-API JIT execution engine for one guest vCPU.
pub struct JitEngine {
    registry: BlockRegistry,
    ibtc: IbtcTable,
    pub tlb: SoftTlb,
    reg_space: u64,
    unique_space: u64,
    ram_space: u64,
    pub blocks_executed: u64,
    #[cfg(target_arch = "x86_64")]
    compiler: crate::compiler::BlockCompiler,
    #[cfg(target_arch = "aarch64")]
    compiler: crate::aarch64::A64BlockCompiler,
}

impl JitEngine {
    pub fn new(
        slab_bytes: usize,
        reg_space: u64,
        unique_space: u64,
        ram_space: u64,
    ) -> Result<Self, ExecMemError> {
        let encoding = if cfg!(target_arch = "aarch64") {
            ChainEncoding::AArch64B26
        } else {
            ChainEncoding::X86Rel32
        };
        Ok(Self {
            registry: BlockRegistry::with_encoding(slab_bytes, encoding)?,
            ibtc: IbtcTable::new(),
            tlb: SoftTlb::new(),
            reg_space,
            unique_space,
            ram_space,
            blocks_executed: 0,
            #[cfg(target_arch = "x86_64")]
            compiler: crate::compiler::BlockCompiler::new(
                crate::compiler::HostAbi::host_default(),
                reg_space,
                unique_space,
                ram_space,
            ),
            #[cfg(target_arch = "aarch64")]
            compiler: crate::aarch64::A64BlockCompiler::new(reg_space, unique_space, ram_space),
        })
    }

    pub fn is_supported_host() -> bool {
        cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
    }

    pub fn block_count(&self) -> usize {
        self.registry.block_count()
    }

    pub fn links_patched(&self) -> u64 {
        self.registry.links_patched()
    }

    pub fn has_block(&self, guest_pc: u64) -> bool {
        self.registry.slab_offset(guest_pc).is_some()
    }

    pub fn spaces(&self) -> (u64, u64, u64) {
        (self.reg_space, self.unique_space, self.ram_space)
    }

    /// Compile and install one guest translation block, patching incoming/outgoing
    /// direct TB chains and updating the inline IBTC entry atomically.
    pub fn compile_and_install(
        &mut self,
        entry_pc: u64,
        ops: &[PcodeOp],
        fallthrough_pc: u64,
        cycle_cost: i32,
    ) -> Result<usize, JitEngineError> {
        Ok(self
            .compile_and_install_inner(entry_pc, ops, fallthrough_pc, cycle_cost, true)?
            .unwrap_or(0))
    }

    /// Compile and install a block **only** when every op lowers without
    /// emitting a `JitExitReason::Fallback` stub. Returns `Ok(None)` without
    /// polluting the slab, direct chain targets, or IBTC table so callers
    /// cannot chain into a fallback stub and roll back unrelated blocks.
    pub fn compile_and_install_complete(
        &mut self,
        entry_pc: u64,
        ops: &[PcodeOp],
        fallthrough_pc: u64,
        cycle_cost: i32,
    ) -> Result<Option<usize>, JitEngineError> {
        self.compile_and_install_inner(entry_pc, ops, fallthrough_pc, cycle_cost, false)
    }

    fn compile_and_install_inner(
        &mut self,
        entry_pc: u64,
        ops: &[PcodeOp],
        fallthrough_pc: u64,
        cycle_cost: i32,
        allow_partial: bool,
    ) -> Result<Option<usize>, JitEngineError> {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let compiled = self
                .compiler
                .compile(entry_pc, ops, fallthrough_pc, cycle_cost)?;
            if !allow_partial && compiled.fell_back_at.is_some() {
                return Ok(None);
            }
            let ops_compiled = compiled.ops_compiled;
            let offset = self.registry.install(&compiled)?;
            if let Some(chain_ptr) = self.registry.chain_entry_ptr(entry_pc) {
                self.ibtc.insert(entry_pc, chain_ptr as usize);
            }
            let _ = offset;
            Ok(Some(ops_compiled))
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            let _ = (entry_pc, ops, fallthrough_pc, cycle_cost, allow_partial);
            Err(JitEngineError::UnsupportedHost)
        }
    }

    /// Safely execute the compiled translation block at `guest_pc` (plus any
    /// directly chained or IBTC-linked successor blocks until budget/fallback/miss).
    pub fn run_block(
        &mut self,
        guest_pc: u64,
        ctx: &mut JitContext,
    ) -> Result<JitExitReason, JitEngineError> {
        let Some(offset) = self.registry.slab_offset(guest_pc) else {
            return Err(JitEngineError::BlockNotFound(guest_pc));
        };
        self.registry.finalize_executable()?;
        ctx.ibtc_ptr = self.ibtc.as_mut_ptr();
        // SAFETY:
        // - `offset` was produced by `self.registry.install` for a block compiled
        //   by `self.compiler` targeting the exact current host architecture and ABI.
        // - `self.registry.finalize_executable()` switched the slab to RX and flushed icache.
        // - `self.ibtc` stays alive and unmodified throughout `call_block`, and is cleared
        //   atomically on `flush_all()` so no dangling `chain_entry_ptr` can ever exist.
        // - `ctx.ibtc_ptr` is cleared immediately after returning.
        let res = unsafe { self.registry.slab().call_block(offset, ctx, &mut self.tlb) };
        ctx.ibtc_ptr = core::ptr::null_mut();
        res?;
        self.blocks_executed = self.blocks_executed.saturating_add(1);
        Ok(ctx.last_exit_reason())
    }

    /// Safely execute the compiled block against a scoped flat guest RAM slice
    /// mapped at guest address `0..ram.len()`.
    ///
    /// Aligned RAM accesses auto-populate the L1 [`SoftTlb`] on first touch per
    /// 4 KiB page; unaligned and cross-page accesses fall back to byte-safe
    /// little-endian helpers. All raw pointers and SoftTLB entries are cleared
    /// unconditionally before returning (including on unwind).
    pub fn run_block_with_ram(
        &mut self,
        guest_pc: u64,
        ctx: &mut JitContext,
        ram: &mut [u8],
    ) -> Result<JitExitReason, JitEngineError> {
        self.run_block_with_ram_and_io_raw(guest_pc, ctx, ram, core::ptr::null_mut(), None, None)
    }

    /// Safely execute the compiled block against a flat guest RAM slice (`0..ram.len()`)
    /// **and** a scoped [`JitIoBus`] handler for out-of-RAM MMIO addresses.
    ///
    /// RAM pages auto-populate [`SoftTlb`] for single-digit-cycle hits; MMIO
    /// accesses are never cached and always route through `io`.
    pub fn run_block_with_ram_and_io<B: JitIoBus>(
        &mut self,
        guest_pc: u64,
        ctx: &mut JitContext,
        ram: &mut [u8],
        io: &mut B,
    ) -> Result<JitExitReason, JitEngineError> {
        self.run_block_with_ram_and_io_raw(
            guest_pc,
            ctx,
            ram,
            (io as *mut B).cast::<core::ffi::c_void>(),
            Some(io_trampoline_read::<B>),
            Some(io_trampoline_write::<B>),
        )
    }

    fn run_block_with_ram_and_io_raw(
        &mut self,
        guest_pc: u64,
        ctx: &mut JitContext,
        ram: &mut [u8],
        io_ptr: *mut core::ffi::c_void,
        io_read: Option<extern "C" fn(io: *mut core::ffi::c_void, addr: u64, size: u32) -> u64>,
        io_write: Option<
            extern "C" fn(io: *mut core::ffi::c_void, addr: u64, value: u64, size: u32),
        >,
    ) -> Result<JitExitReason, JitEngineError> {
        let Some(offset) = self.registry.slab_offset(guest_pc) else {
            return Err(JitEngineError::BlockNotFound(guest_pc));
        };
        let has_ram = !ram.is_empty();
        self.registry.finalize_executable()?;
        if has_ram {
            self.tlb.flush_all();
        }

        struct ScopedRamGuard<'a> {
            ctx: &'a mut JitContext,
            tlb: &'a mut SoftTlb,
            flush_tlb: bool,
            prev_load: crate::context::SlowLoadFn,
            prev_store: crate::context::SlowStoreFn,
        }
        impl Drop for ScopedRamGuard<'_> {
            fn drop(&mut self) {
                self.ctx.ibtc_ptr = core::ptr::null_mut();
                self.ctx.tlb_ptr = core::ptr::null_mut();
                self.ctx.mem_base = core::ptr::null_mut();
                self.ctx.mem_size = 0;
                self.ctx.io_ptr = core::ptr::null_mut();
                self.ctx.io_read = None;
                self.ctx.io_write = None;
                self.ctx.slow_load = self.prev_load;
                self.ctx.slow_store = self.prev_store;
                if self.flush_tlb {
                    self.tlb.flush_all();
                }
            }
        }

        let guard = ScopedRamGuard {
            prev_load: ctx.slow_load,
            prev_store: ctx.slow_store,
            flush_tlb: has_ram,
            ctx,
            tlb: &mut self.tlb,
        };
        guard.ctx.ibtc_ptr = self.ibtc.as_mut_ptr();
        guard.ctx.tlb_ptr = guard.tlb.as_mut_ptr();
        guard.ctx.mem_base = ram.as_mut_ptr();
        guard.ctx.mem_size = ram.len() as u64;
        guard.ctx.io_ptr = io_ptr;
        guard.ctx.io_read = io_read;
        guard.ctx.io_write = io_write;
        guard.ctx.slow_load = flat_ram_slow_load;
        guard.ctx.slow_store = flat_ram_slow_store;

        // SAFETY:
        // - `offset` was produced by `self.registry.install` for the current host ABI.
        // - `self.registry.finalize_executable()` switched the slab to RX and flushed icache.
        // - `ram`, `self.tlb`, `self.ibtc`, and optional `io` remain alive and exclusively
        //   borrowed for the entire call (with disjoint aliasing: `io` never touches `ram`),
        //   and `ScopedRamGuard` clears every raw pointer and flushes `self.tlb` on return
        //   or unwind so no dangling pointer can escape.
        let res = unsafe {
            self.registry
                .slab()
                .call_block(offset, guard.ctx, guard.tlb)
        };
        let reason = guard.ctx.last_exit_reason();
        drop(guard);
        res?;
        self.blocks_executed = self.blocks_executed.saturating_add(1);
        Ok(reason)
    }

    /// Atomically drop all compiled blocks, clear IBTC pointers, and flush SoftTLB.
    /// Guarantees no dangling native target pointers can survive a slab reset.
    pub fn flush_all(&mut self) -> Result<(), ExecMemError> {
        self.ibtc.clear();
        self.tlb.flush_all();
        self.registry.flush_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_pcode_ir::ir::{PcodeOpcode, Varnode};

    fn reg_vn(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: 2,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    #[test]
    fn safe_jit_engine_compiles_chains_executes_and_flushes() {
        if !JitEngine::is_supported_host() {
            return;
        }
        let mut engine = JitEngine::new(128 * 1024, 2, 1, 3).unwrap();
        let b1 = vec![
            PcodeOp {
                opcode: PcodeOpcode::IntAdd,
                inputs: vec![reg_vn(0, 8), Varnode::constant(1, 8)],
                output: Some(reg_vn(0, 8)),
                address: 0x1000,
                seq_num: 0,
                asm_mnemonic: None,
            },
            PcodeOp {
                opcode: PcodeOpcode::Branch,
                inputs: vec![Varnode {
                    space_id: 3,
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
        let b2 = vec![PcodeOp {
            opcode: PcodeOpcode::IntAdd,
            inputs: vec![reg_vn(0, 8), Varnode::constant(10, 8)],
            output: Some(reg_vn(0, 8)),
            address: 0x2000,
            seq_num: 0,
            asm_mnemonic: None,
        }];
        assert_eq!(
            engine.compile_and_install(0x1000, &b1, 0x1008, 2).unwrap(),
            2
        );
        assert_eq!(
            engine.compile_and_install(0x2000, &b2, 0x2004, 1).unwrap(),
            1
        );
        assert_eq!(engine.links_patched(), 1);

        let mut ctx = JitContext::new();
        ctx.remaining_cycles = 50;
        ctx.regs[0] = 5;
        let reason = engine.run_block(0x1000, &mut ctx).unwrap();
        assert_eq!(reason, JitExitReason::Branch);
        assert_eq!(ctx.regs[0], 16);
        assert_eq!(ctx.exit_pc, 0x2004);
        assert!(ctx.ibtc_ptr.is_null());

        engine.flush_all().unwrap();
        assert_eq!(engine.block_count(), 0);
        assert!(matches!(
            engine.run_block(0x1000, &mut ctx),
            Err(JitEngineError::BlockNotFound(0x1000))
        ));
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn flat_ram_handles_cross_page_boundaries_and_soft_tlb_loop() {
        let mut engine = JitEngine::new(128 * 1024, 2, 1, 3).unwrap();
        let mut ram = vec![0u8; 8192];
        let ram_space = Varnode::constant(3, 8);
        let mk = |opcode, inputs, output| PcodeOp {
            opcode,
            inputs,
            output,
            address: 0x1000,
            seq_num: 0,
            asm_mnemonic: None,
        };

        // 1) Cross-page 8-byte store & load at 0x0FFC + end-of-RAM clamp at 0x1FFE.
        let boundary_ops = vec![
            mk(
                PcodeOpcode::Store,
                vec![ram_space.clone(), reg_vn(0, 8), reg_vn(8, 8)],
                None,
            ),
            mk(
                PcodeOpcode::Load,
                vec![ram_space.clone(), reg_vn(0, 8)],
                Some(reg_vn(16, 8)),
            ),
            mk(
                PcodeOpcode::Store,
                vec![ram_space.clone(), reg_vn(24, 8), reg_vn(8, 8)],
                None,
            ),
            mk(
                PcodeOpcode::Load,
                vec![ram_space.clone(), reg_vn(24, 8)],
                Some(reg_vn(32, 8)),
            ),
        ];
        engine
            .compile_and_install(0x1000, &boundary_ops, 0x1010, 4)
            .unwrap();
        let mut ctx = JitContext::new();
        ctx.remaining_cycles = 16;
        ctx.regs[0] = 0x0FFC; // straddles 4 KiB page boundary!
        ctx.regs[1] = 0x1122_3344_5566_7788;
        ctx.regs[3] = 0x1FFE; // only 2 bytes remain in 8192B RAM!
        assert_eq!(
            engine
                .run_block_with_ram(0x1000, &mut ctx, &mut ram)
                .unwrap(),
            JitExitReason::Branch
        );
        assert_eq!(ctx.regs[2], 0x1122_3344_5566_7788);
        assert_eq!(ctx.regs[4], 0x7788); // clamped cleanly, zero overread!
        assert!(ctx.tlb_ptr.is_null());
        assert!(ctx.mem_base.is_null());

        // 2) Self-chained aligned u64 array sum over 64 KiB RAM (8192 elements).
        let mut big_ram = vec![0u8; 64 * 1024];
        let mut expected_sum = 0u64;
        for i in 0..8192u64 {
            let v = i.wrapping_mul(3).wrapping_add(1);
            expected_sum = expected_sum.wrapping_add(v);
            let off = (i * 8) as usize;
            big_ram[off..off + 8].copy_from_slice(&v.to_le_bytes());
        }
        let loop_ops = vec![
            mk(
                PcodeOpcode::Load,
                vec![ram_space, reg_vn(0, 8)],
                Some(reg_vn(8, 8)),
            ),
            mk(
                PcodeOpcode::IntAdd,
                vec![reg_vn(16, 8), reg_vn(8, 8)],
                Some(reg_vn(16, 8)),
            ),
            mk(
                PcodeOpcode::IntAdd,
                vec![reg_vn(0, 8), Varnode::constant(8, 8)],
                Some(reg_vn(0, 8)),
            ),
            mk(
                PcodeOpcode::IntLess,
                vec![reg_vn(0, 8), Varnode::constant(64 * 1024, 8)],
                Some(reg_vn(24, 1)),
            ),
            mk(
                PcodeOpcode::CBranch,
                vec![
                    Varnode {
                        space_id: 3,
                        offset: 0x2000,
                        size: 8,
                        is_constant: false,
                        constant_val: 0,
                    },
                    reg_vn(24, 1),
                ],
                None,
            ),
        ];
        engine
            .compile_and_install(0x2000, &loop_ops, 0x2020, 1)
            .unwrap();
        let mut lctx = JitContext::new();
        lctx.remaining_cycles = 16_384;
        let t0 = std::time::Instant::now();
        assert_eq!(
            engine
                .run_block_with_ram(0x2000, &mut lctx, &mut big_ram)
                .unwrap(),
            JitExitReason::Branch
        );
        let dt = t0.elapsed();
        assert_eq!(lctx.regs[2], expected_sum);
        // 64 KiB = 16 pages -> only 16 cold SoftTLB misses across 8,192 loads!
        assert_eq!(lctx.tlb_misses, 16);
        let mb_s = (64.0 * 1024.0 / (1024.0 * 1024.0)) / dt.as_secs_f64();
        eprintln!(
            "live AArch64 SoftTLB sum (64 KiB, 8192 u64 loads): {:.3} ms ({mb_s:.0} MiB/s), misses={}",
            dt.as_secs_f64() * 1e3,
            lctx.tlb_misses
        );
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn mmio_bus_bypasses_soft_tlb_and_observes_every_read_and_write() {
        struct MockLapic {
            reads: u64,
            writes: Vec<(u64, u8, u64)>,
        }
        impl JitIoBus for MockLapic {
            fn mmio_read(&mut self, addr: u64, _size: u8) -> u64 {
                self.reads += 1;
                0xFEE0_0000 | (self.reads << 4) | (addr & 0xF)
            }
            fn mmio_write(&mut self, addr: u64, size: u8, value: u64) {
                self.writes.push((addr, size, value));
            }
        }

        let mut engine = JitEngine::new(128 * 1024, 2, 1, 3).unwrap();
        let ram_space = Varnode::constant(3, 8);
        let mk = |opcode, inputs, output| PcodeOp {
            opcode,
            inputs,
            output,
            address: 0x3000,
            seq_num: 0,
            asm_mnemonic: None,
        };
        let ops = vec![
            mk(
                PcodeOpcode::Load,
                vec![ram_space.clone(), reg_vn(0, 8)],
                Some(reg_vn(8, 8)),
            ),
            mk(
                PcodeOpcode::Load,
                vec![ram_space.clone(), reg_vn(0, 8)],
                Some(reg_vn(16, 8)),
            ),
            mk(
                PcodeOpcode::Store,
                vec![
                    ram_space.clone(),
                    reg_vn(24, 8),
                    Varnode::constant(0x1FF, 4),
                ],
                None,
            ),
            mk(
                PcodeOpcode::Load,
                vec![ram_space, Varnode::constant(0, 8)],
                Some(reg_vn(32, 8)),
            ),
        ];
        engine.compile_and_install(0x3000, &ops, 0x3010, 4).unwrap();
        let mut ram = vec![0x42u8; 4096];
        let mut io = MockLapic {
            reads: 0,
            writes: Vec::new(),
        };
        let mut ctx = JitContext::new();
        ctx.remaining_cycles = 16;
        ctx.regs[0] = 0xFEE0_0020;
        ctx.regs[3] = 0xFEE0_00F0;

        assert_eq!(
            engine
                .run_block_with_ram_and_io(0x3000, &mut ctx, &mut ram, &mut io)
                .unwrap(),
            JitExitReason::Branch
        );
        assert_eq!(io.reads, 2);
        assert_eq!(ctx.regs[1], 0xFEE0_0010);
        assert_eq!(ctx.regs[2], 0xFEE0_0020);
        assert_eq!(io.writes, vec![(0xFEE0_00F0, 4, 0x1FF)]);
        assert_eq!(ctx.regs[4], 0x4242_4242_4242_4242);
        assert!(ctx.io_ptr.is_null());
        assert!(ctx.io_read.is_none());
        assert!(ctx.io_write.is_none());
    }

    #[test]
    fn compile_and_install_complete_skips_partial_block_without_poisoning_caller() {
        if !JitEngine::is_supported_host() {
            return;
        }
        let mut engine = JitEngine::new(128 * 1024, 2, 1, 3).unwrap();
        // Target block starts with an unsupported 16-byte Copy.
        let bad_target = vec![PcodeOp {
            opcode: PcodeOpcode::Copy,
            inputs: vec![reg_vn(0, 16)],
            output: Some(reg_vn(16, 16)),
            address: 0x2000,
            seq_num: 0,
            asm_mnemonic: None,
        }];
        assert_eq!(
            engine
                .compile_and_install_complete(0x2000, &bad_target, 0x2008, 1)
                .unwrap(),
            None
        );
        assert!(!engine.has_block(0x2000));
        assert_eq!(engine.block_count(), 0);

        // Healthy caller branches to 0x2000; it must NOT chain into a Fallback stub.
        let caller = vec![
            PcodeOp {
                opcode: PcodeOpcode::IntAdd,
                inputs: vec![reg_vn(0, 8), Varnode::constant(7, 8)],
                output: Some(reg_vn(0, 8)),
                address: 0x1000,
                seq_num: 0,
                asm_mnemonic: None,
            },
            PcodeOp {
                opcode: PcodeOpcode::Branch,
                inputs: vec![Varnode {
                    space_id: 3,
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
        assert_eq!(
            engine
                .compile_and_install_complete(0x1000, &caller, 0x1008, 2)
                .unwrap(),
            Some(2)
        );
        assert_eq!(engine.links_patched(), 0);
        let mut ctx = JitContext::new();
        ctx.remaining_cycles = 16;
        ctx.regs[0] = 35;
        let reason = engine.run_block(0x1000, &mut ctx).unwrap();
        assert_eq!(reason, JitExitReason::Branch);
        assert_eq!(ctx.exit_pc, 0x2000);
        assert_eq!(ctx.regs[0], 42);
    }

    #[test]
    fn empty_ram_io_call_routes_all_loads_through_io_after_ram_call() {
        #[derive(Default)]
        struct CountingIo(u64);
        impl JitIoBus for CountingIo {
            fn mmio_read(&mut self, addr: u64, _size: u8) -> u64 {
                self.0 += 1;
                addr ^ 0xA5A5
            }
            fn mmio_write(&mut self, _addr: u64, _size: u8, _value: u64) {}
        }
        let mut engine = JitEngine::new(64 * 1024, 2, 1, 3).unwrap();
        let ops = vec![PcodeOp {
            opcode: PcodeOpcode::Load,
            inputs: vec![Varnode::constant(3, 4), Varnode::constant(0, 8)],
            output: Some(reg_vn(0, 8)),
            address: 0x4000,
            seq_num: 0,
            asm_mnemonic: None,
        }];
        engine.compile_and_install(0x4000, &ops, 0x4004, 1).unwrap();

        // First call uses non-empty RAM (populates and flushes SoftTlb on exit).
        let mut ram = vec![0x11u8; 4096];
        let mut io = CountingIo::default();
        let mut ctx = JitContext::new();
        ctx.remaining_cycles = 16;
        engine
            .run_block_with_ram_and_io(0x4000, &mut ctx, &mut ram, &mut io)
            .unwrap();
        assert_eq!(ctx.regs[0], 0x1111_1111_1111_1111);
        assert_eq!(io.0, 0);

        // Next call uses empty RAM (`SystemBusJitIo` path): must not hit stale SoftTlb.
        let mut empty = [];
        ctx.remaining_cycles = 16;
        engine
            .run_block_with_ram_and_io(0x4000, &mut ctx, &mut empty, &mut io)
            .unwrap();
        assert_eq!(ctx.regs[0], 0xA5A5);
        assert_eq!(io.0, 1);
    }

    #[test]
    fn high_unique_slot_above_64_compiles_and_executes() {
        if !JitEngine::is_supported_host() {
            return;
        }
        let mut engine = JitEngine::new(64 * 1024, 2, 1, 3).unwrap();
        let hi_unique = Varnode {
            space_id: 1,
            offset: ((crate::context::MAX_JIT_UNIQUES - 1) * 8) as u64,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let ops = vec![
            PcodeOp {
                opcode: PcodeOpcode::IntAdd,
                inputs: vec![reg_vn(0, 8), Varnode::constant(9, 8)],
                output: Some(hi_unique.clone()),
                address: 0x5000,
                seq_num: 0,
                asm_mnemonic: None,
            },
            PcodeOp {
                opcode: PcodeOpcode::Copy,
                inputs: vec![hi_unique],
                output: Some(reg_vn(8, 8)),
                address: 0x5004,
                seq_num: 0,
                asm_mnemonic: None,
            },
        ];
        assert_eq!(
            engine.compile_and_install(0x5000, &ops, 0x5008, 2).unwrap(),
            2
        );
        let mut ctx = JitContext::new();
        ctx.remaining_cycles = 16;
        ctx.regs[0] = 33;
        assert_eq!(
            engine.run_block(0x5000, &mut ctx).unwrap(),
            JitExitReason::Branch
        );
        assert_eq!(ctx.regs[1], 42);
    }
}
