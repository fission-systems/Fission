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
use crate::tlb::SoftTlb;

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
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let compiled = self
                .compiler
                .compile(entry_pc, ops, fallthrough_pc, cycle_cost)?;
            let ops_compiled = compiled.ops_compiled;
            let offset = self.registry.install(&compiled)?;
            if let Some(chain_ptr) = self.registry.chain_entry_ptr(entry_pc) {
                self.ibtc.insert(entry_pc, chain_ptr as usize);
            }
            let _ = offset;
            Ok(ops_compiled)
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            let _ = (entry_pc, ops, fallthrough_pc, cycle_cost);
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
}
