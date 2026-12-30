//! Translation-block registry and direct `jmp rel32` TB chaining manager.

use std::collections::HashMap;

use crate::compiler::CompiledBlock;
use crate::exec_mem::{CodeSlab, ExecMemError};

/// Patchable direct jump exit inside a compiled block targeting `target_pc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainSlot {
    pub from_pc: u64,
    pub target_pc: u64,
    /// Offset relative to the start of the **source block** bytes.
    pub patch_offset: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InstalledBlock {
    slab_offset: usize,
    chain_entry_offset: usize,
}

/// Encoding used to patch direct TB-chain jumps inside [`CodeSlab`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainEncoding {
    X86Rel32,
    AArch64B26,
}

/// Manages compiled translation blocks in a W^X [`CodeSlab`] and patches
/// direct branch links between hot blocks (eliminating dispatcher overhead).
pub struct BlockRegistry {
    slab: CodeSlab,
    encoding: ChainEncoding,
    blocks: HashMap<u64, InstalledBlock>,
    /// `target_pc` -> pending patch offsets waiting to link once compiled.
    pending_links: HashMap<u64, Vec<usize>>,
    links_patched: u64,
}

impl BlockRegistry {
    pub fn new(slab_bytes: usize) -> Result<Self, ExecMemError> {
        Self::with_encoding(slab_bytes, ChainEncoding::X86Rel32)
    }

    pub fn with_encoding(slab_bytes: usize, encoding: ChainEncoding) -> Result<Self, ExecMemError> {
        Ok(Self {
            slab: CodeSlab::allocate(slab_bytes)?,
            encoding,
            blocks: HashMap::new(),
            pending_links: HashMap::new(),
            links_patched: 0,
        })
    }

    fn patch_link(
        &mut self,
        patch_offset: usize,
        target_offset: usize,
    ) -> Result<(), ExecMemError> {
        match self.encoding {
            ChainEncoding::X86Rel32 => self.slab.patch_rel32(patch_offset, target_offset),
            ChainEncoding::AArch64B26 => self.slab.patch_b26(patch_offset, target_offset),
        }
    }

    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    pub fn links_patched(&self) -> u64 {
        self.links_patched
    }

    pub fn slab(&self) -> &CodeSlab {
        &self.slab
    }

    pub fn finalize_executable(&mut self) -> Result<(), ExecMemError> {
        self.slab.make_executable()
    }

    /// Install a compiled block into the W^X slab and patch both incoming and
    /// outgoing TB chains immediately where targets already exist.
    pub fn install(&mut self, block: &CompiledBlock) -> Result<usize, ExecMemError> {
        let (slab_offset, _) = self.slab.append_aligned(&block.code)?;
        let chain_entry = slab_offset + block.chain_entry_offset;
        self.blocks.insert(
            block.entry_pc,
            InstalledBlock {
                slab_offset,
                chain_entry_offset: chain_entry,
            },
        );

        // Link any earlier blocks waiting on `block.entry_pc`.
        if let Some(waiters) = self.pending_links.remove(&block.entry_pc) {
            for disp_off in waiters {
                self.patch_link(disp_off, chain_entry)?;
                self.links_patched = self.links_patched.saturating_add(1);
            }
        }

        // Link outgoing exits from this block (or enqueue if target not yet compiled).
        for slot in &block.chain_slots {
            let disp_off = slab_offset + slot.patch_offset;
            if let Some(target) = self.blocks.get(&slot.target_pc) {
                let target_entry = target.chain_entry_offset;
                self.patch_link(disp_off, target_entry)?;
                self.links_patched = self.links_patched.saturating_add(1);
            } else {
                self.pending_links
                    .entry(slot.target_pc)
                    .or_default()
                    .push(disp_off);
            }
        }

        Ok(slab_offset)
    }

    /// Byte offset inside the slab for direct execution of `guest_pc`.
    pub fn slab_offset(&self, guest_pc: u64) -> Option<usize> {
        self.blocks.get(&guest_pc).map(|b| b.slab_offset)
    }

    /// Entry pointer for calling block at `guest_pc` directly from Rust.
    pub fn entry_ptr(&self, guest_pc: u64) -> Option<*const u8> {
        let info = self.blocks.get(&guest_pc)?;
        self.slab.ptr_at(info.slab_offset)
    }

    /// Post-prologue entry pointer for direct TB chaining and IBTC population.
    pub fn chain_entry_ptr(&self, guest_pc: u64) -> Option<*const u8> {
        let info = self.blocks.get(&guest_pc)?;
        self.slab.ptr_at(info.chain_entry_offset)
    }

    /// Drop all compiled blocks and reset pending chains (e.g., on SMC / CR3 epoch reset).
    pub fn flush_all(&mut self) -> Result<(), ExecMemError> {
        self.blocks.clear();
        self.pending_links.clear();
        self.slab.clear()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::{BlockCompiler, HostAbi};
    use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};

    #[test]
    fn tb_chaining_patches_forward_and_backward_links() {
        let mut compiler = BlockCompiler::new(HostAbi::Win64, 2, 1, 3);
        let br = |addr: u64, to: u64| {
            vec![PcodeOp {
                opcode: PcodeOpcode::Branch,
                inputs: vec![Varnode {
                    space_id: 3,
                    offset: to,
                    size: 8,
                    is_constant: false,
                    constant_val: 0,
                }],
                output: None,
                address: addr,
                seq_num: 0,
                asm_mnemonic: None,
            }]
        };
        let b1 = compiler
            .compile(0x1000, &br(0x1000, 0x2000), 0x1004, 1)
            .unwrap();
        let b2 = compiler
            .compile(0x2000, &br(0x2000, 0x1000), 0x2004, 1)
            .unwrap();

        let mut reg = BlockRegistry::new(64 * 1024).unwrap();
        reg.install(&b1).unwrap();
        assert_eq!(reg.links_patched(), 0);
        reg.install(&b2).unwrap();
        // Both b1 -> b2 (incoming waiter) and b2 -> b1 (outgoing hit) patched!
        assert_eq!(reg.links_patched(), 2);
        reg.finalize_executable().unwrap();
        assert!(reg.slab().is_executable());
        assert!(reg.entry_ptr(0x1000).is_some());
        assert!(reg.entry_ptr(0x2000).is_some());
    }
}
