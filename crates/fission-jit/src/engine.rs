//! Compiled blocks by guest PC, and the jumps between them.

use std::collections::HashMap;

use crate::block::GuestBlock;
use crate::context::{JitContext, JitExit};
use crate::error::JitError;
use crate::exec_mem::{CodeSlab, HOST_SUPPORTED};
use crate::lower::{Assembler, HostAssembler, compile};

#[derive(Clone, Copy)]
struct Installed {
    entry: usize,
    chain_entry: usize,
}

/// Compiles guest blocks into one slab of executable memory and runs them.
///
/// Blocks that branch to each other's entry jump there directly. Nothing in
/// the engine notices guest code changing: the caller calls
/// [`Self::flush`] before it runs a block whose bytes may be different now,
/// including one it would only reach through another.
pub struct JitEngine {
    slab: CodeSlab,
    blocks: HashMap<u64, Installed>,
    /// Jumps to guest PCs with no block yet: PC to link sites.
    waiting: HashMap<u64, Vec<usize>>,
    links: u64,
}

impl JitEngine {
    /// Whether [`Self::new`] can succeed on this host.
    pub const fn is_supported_host() -> bool {
        HOST_SUPPORTED
    }

    /// An engine with room for at least `slab_bytes` of code.
    pub fn new(slab_bytes: usize) -> Result<Self, JitError> {
        Ok(Self {
            slab: CodeSlab::allocate(slab_bytes)?,
            blocks: HashMap::new(),
            waiting: HashMap::new(),
            links: 0,
        })
    }

    /// Compile `block` and link it with the blocks already here.
    ///
    /// Refuses a PC that has a block: others may already jump into that one.
    /// On an error nothing was installed, and if the host refused to change
    /// the slab's protection, every block is gone.
    pub fn install(&mut self, block: &GuestBlock) -> Result<(), JitError> {
        let entry_pc = block.entry_pc();
        if block.instructions() == 0 {
            return Err(JitError::EmptyBlock(entry_pc));
        }
        if self.contains(entry_pc) {
            return Err(JitError::AlreadyInstalled(entry_pc));
        }
        let compiled = compile::<HostAssembler>(block);
        let entry = self.slab.reserve(compiled.code.len())?;
        let installed = Installed {
            entry,
            chain_entry: entry + compiled.chain_entry,
        };

        let mut patches = Vec::new();
        let mut unresolved = Vec::new();
        for site in self.waiting.get(&entry_pc).into_iter().flatten() {
            patches.push((
                *site,
                HostAssembler::link_bytes(*site, installed.chain_entry),
            ));
        }
        for (target_pc, site) in compiled.links {
            let site = entry + site;
            let target = if target_pc == entry_pc {
                Some(installed)
            } else {
                self.blocks.get(&target_pc).copied()
            };
            match target {
                Some(target) => {
                    patches.push((site, HostAssembler::link_bytes(site, target.chain_entry)));
                }
                None => unresolved.push((target_pc, site)),
            }
        }

        if let Err(error) = self.slab.write(entry, &compiled.code, &patches) {
            self.flush();
            return Err(error);
        }
        self.links += patches.len() as u64;
        self.waiting.remove(&entry_pc);
        for (target_pc, site) in unresolved {
            self.waiting.entry(target_pc).or_default().push(site);
        }
        self.blocks.insert(entry_pc, installed);
        Ok(())
    }

    pub fn contains(&self, pc: u64) -> bool {
        self.blocks.contains_key(&pc)
    }

    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    /// How many direct jumps between blocks were made since the engine was
    /// created.
    pub fn links(&self) -> u64 {
        self.links
    }

    /// Bytes of the slab in use.
    pub fn code_bytes(&self) -> usize {
        self.slab.used()
    }

    /// Run from the block at `pc` until control leaves the installed blocks
    /// or the budget in `context` cannot cover the next one.
    ///
    /// Every block takes at least one instruction from the budget, so the
    /// run ends.
    #[allow(unsafe_code)]
    pub fn run(&self, pc: u64, context: &mut JitContext) -> Result<JitExit, JitError> {
        let block = self.blocks.get(&pc).ok_or(JitError::NotInstalled(pc))?;
        // SAFETY: `install` put a block compiled for this host at `entry`,
        // and wrote only links to blocks installed since the last flush.
        unsafe { self.slab.call(block.entry, context)? };
        Ok(context.exit())
    }

    /// Drop every block.
    pub fn flush(&mut self) {
        self.blocks.clear();
        self.waiting.clear();
        self.slab.clear();
    }
}
