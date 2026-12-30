//! Compiled code for hot loops of a full-system x86 guest (ADR 0044, feature
//! `jit`).
//!
//! [`SystemRunner`](crate::system::SystemRunner) offers every instruction to
//! its [`JitSession`] before it interprets it. The session counts how often a
//! PC comes up, compiles the block there once it is hot, and from then on
//! runs it, and the blocks linked to it, as machine code.
//!
//! **What is compiled.** Instructions whose p-code is integer arithmetic on
//! the general registers and the arithmetic flags, and direct branches.
//! `fission-jit` refuses the rest (memory, calls, user ops, floating point,
//! division). This module refuses the instructions the runner executes
//! itself, whose p-code knows no privilege and no exceptions, and other
//! registers: `IF` and `TF` change what the runner does between
//! instructions. A block ends before the first instruction refused, and the
//! interpreter runs that one. No instruction is ever run partly by each.
//!
//! **When it runs.** In 64-bit mode only, and never for a guest with system
//! RAM attached, whose instruction fetches go through its page tables. A guest
//! that can run compiled code therefore has no paging, no interrupts and no
//! exceptions either: they stop its run
//! ([`UnsupportedGuest`](crate::system::UnsupportedGuest)). Never with UEFI
//! firmware, whose services are called by address, nor while something watches
//! instructions, limits them, or carries a shadow
//! (`Emulator::runs_unobserved`). In all these cases a session does nothing.
//!
//! **What it leaves.** The machine the interpreter would: registers, PC,
//! instruction count, device time and the instruction an interrupt is due at.
//! Diagnostic counters (`metrics`, `pcode_ops`, the block cache) do not count
//! compiled instructions.
//!
//! **Code that changes.** A session holds a reference to every page its code
//! was decoded from. Guest memory is copy-on-write, so whoever writes such a
//! page, by whatever path, leaves the session's copy alone and puts another
//! page in its place; before each run the session compares the two and drops
//! all compiled code if one was replaced. Compiled code cannot store to
//! memory, so no page changes during a run.

use std::ops::Range;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use fission_jit::{GuestBlock, GuestSpaces, JitContext, JitEngine, JitError};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::{PackedContextOverride, RuntimeSleighFrontend};

use crate::block::GuestInsn;
use crate::block_cache::PcHashMap;
use crate::core::Emulator;
use crate::pcode::state::{MachineState, MemoryPage};
use crate::system::machine::PcMachine;
use crate::system::step::is_system_instruction;
use crate::system::x86::insn::MAX_INSTRUCTION_LEN;

/// What compiled code may read and write, as bytes of register space.
const REGISTERS: [Range<u64>; 7] = [
    0x00..0x40,   // RAX to RDI
    0x80..0xC0,   // R8 to R15
    0x200..0x201, // CF
    0x202..0x203, // PF
    0x204..0x205, // AF
    0x206..0x208, // ZF, SF
    0x20A..0x20C, // DF, OF
];

/// The most instructions run before the devices are given their time.
const MAX_BURST: u64 = 4096;

/// The most pages compared before a run. More code than this in use at once
/// starts over.
const MAX_CODE_PAGES: usize = 64;

/// The most PCs counted at once. More start over.
const MAX_TRACKED_PCS: usize = 1 << 16;

/// How often a PC has to come up before a block that was refused is tried
/// again: other code may have taken its place.
const RETRY_REFUSED_AFTER: u32 = 1 << 16;

/// How many bytes from an instruction's address its decoding may depend on.
const DECODE_WINDOW: u64 = 16;

/// What a [`JitSession`] has done.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JitStats {
    pub blocks_compiled: u64,
    /// Guest instructions run as compiled code.
    pub instructions: u64,
    /// How often all compiled code was dropped.
    pub flushes: u64,
}

/// Compiled code of one guest, and what decides whether it may still run.
pub struct JitSession {
    engine: JitEngine,
    hot_threshold: u32,
    /// `None` while nothing is compiled.
    basis: Option<CodeBasis>,
    /// How often a PC still has to come up before it is compiled.
    countdown: PcHashMap<u64, u32>,
    stats: JitStats,
}

impl JitSession {
    /// Whether [`Self::new`] can succeed on this host.
    pub const fn is_supported_host() -> bool {
        JitEngine::is_supported_host()
    }

    /// A session with `slab_bytes` for machine code, compiling a block when
    /// its first instruction comes up for the `hot_threshold`th time.
    pub fn new(slab_bytes: usize, hot_threshold: u32) -> Result<Self, JitError> {
        Ok(Self {
            engine: JitEngine::new(slab_bytes)?,
            hot_threshold,
            basis: None,
            countdown: PcHashMap::default(),
            stats: JitStats::default(),
        })
    }

    pub fn stats(&self) -> JitStats {
        self.stats
    }

    /// Drop all compiled code and start counting again.
    pub fn flush(&mut self) {
        self.engine.flush();
        self.basis = None;
        self.countdown.clear();
        self.stats.flushes += 1;
    }

    /// Run up to `limit` instructions from the PC, which is 64-bit code, as
    /// compiled code, giving the devices of `machine` their time for each, and stop where an
    /// interrupt is due. Returns how many ran; 0 leaves everything as it was,
    /// and the interpreter to run the next one.
    pub(crate) fn run_burst(
        &mut self,
        emu: &mut Emulator,
        machine: &Mutex<PcMachine>,
        cycles_per_instruction: u64,
        limit: u64,
    ) -> Result<u64> {
        if !applies_to(emu) || !self.is_ready(emu) {
            return Ok(0);
        }

        // Compiled code changes nothing but its context, so what it did can
        // be looked at before it counts.
        let mut burst = self.execute(emu, limit.min(MAX_BURST))?;
        let interruptible = emu.read_register_u64("IF").is_ok_and(|flag| flag != 0);
        let mut retired = 0;
        {
            let mut machine = machine.lock().expect("PcMachine lock poisoned");
            while retired < burst.instructions {
                machine.tick_and_route(cycles_per_instruction);
                retired += 1;
                if interruptible && machine.interrupt_pending() {
                    break;
                }
            }
        }

        // An interrupt is taken after the instruction it became due in.
        // Compiled code stops only between blocks, so it runs again up to
        // the block with that instruction, and the interpreter runs the rest.
        if retired < burst.instructions {
            burst = self.execute(emu, retired)?;
        }
        if burst.instructions > 0 {
            store_registers(&mut emu.state, &burst.context)?;
            emu.pc = burst.pc;
            emu.inst_count = emu.inst_count.saturating_add(burst.instructions);
            self.stats.instructions += burst.instructions;
        }
        for _ in burst.instructions..retired {
            emu.step_single_instruction()?;
        }
        Ok(retired)
    }

    /// Run compiled code from the PC on a copy of the registers.
    fn execute(&self, emu: &Emulator, limit: u64) -> Result<Burst> {
        let mut context = JitContext::new(limit);
        load_registers(&emu.state, &mut context)?;
        let exit = self.engine.run(emu.pc, &mut context)?;
        Ok(Burst {
            pc: exit.pc,
            instructions: limit - context.remaining(),
            context,
        })
    }

    /// Whether the block at the PC is compiled, and from the code that is
    /// there now. Compiles it when it has become hot.
    fn is_ready(&mut self, emu: &mut Emulator) -> bool {
        let compiled = self.engine.contains(emu.pc);
        if !compiled && !self.is_hot(emu.pc) {
            return false;
        }
        if self.basis.as_ref().is_some_and(|basis| !basis.holds(emu)) {
            // Compiled anew once it is hot again: code that keeps changing
            // is better interpreted.
            self.flush();
            return false;
        }
        compiled || self.compile(emu)
    }

    fn is_hot(&mut self, pc: u64) -> bool {
        if self.countdown.len() >= MAX_TRACKED_PCS {
            self.countdown.clear();
        }
        let left = self.countdown.entry(pc).or_insert(self.hot_threshold);
        *left = left.saturating_sub(1);
        if *left > 0 {
            return false;
        }
        self.countdown.remove(&pc);
        true
    }

    fn compile(&mut self, emu: &mut Emulator) -> bool {
        let compiled = self.try_compile(emu);
        if !compiled {
            self.countdown.insert(emu.pc, RETRY_REFUSED_AFTER);
        }
        compiled
    }

    fn try_compile(&mut self, emu: &mut Emulator) -> bool {
        // The interpreter's own fetch and decoder, so that both run the same
        // p-code.
        if emu.fetch_fault().is_some() {
            return false;
        }
        let Ok(decoded) = emu.collect_translation_block() else {
            return false;
        };
        let state = &emu.state;
        let mut block = GuestBlock::new(
            emu.pc,
            GuestSpaces {
                register: state.register_space(),
                unique: state.unique_space(),
                ram: state.ram_space(),
            },
        );
        let mut pages = Vec::new();
        for insn in &decoded.insns {
            let next_pc = insn.pc.wrapping_add(u64::from(insn.len));
            let is_ordinary = state
                .read_space_readonly(state.ram_space(), insn.pc, MAX_INSTRUCTION_LEN)
                .is_ok_and(|bytes| !is_system_instruction(&bytes));
            if !is_ordinary
                || !is_compilable(insn, state.register_space())
                || block.push_instruction(&insn.ops, next_pc).is_err()
            {
                break;
            }
            let Some(code) = code_pages(state, insn.pc) else {
                return false;
            };
            pages.extend(code);
        }

        if self.basis.as_ref().is_some_and(|basis| basis.is_full()) {
            self.flush();
        }
        let installed = match self.engine.install(&block) {
            Err(JitError::SlabFull { .. }) => {
                self.flush();
                self.engine.install(&block)
            }
            result => result,
        };
        if installed.is_err() {
            return false;
        }
        self.basis
            .get_or_insert_with(|| CodeBasis::new(emu))
            .watch(pages);
        self.stats.blocks_compiled += 1;
        true
    }
}

/// What a run of compiled code did, before any of it is the guest's.
struct Burst {
    context: JitContext,
    pc: u64,
    instructions: u64,
}

/// A page of guest memory, `None` if it was never written.
type CodePage = Option<Arc<Vec<u8>>>;

/// Everything the compiled code was decoded from.
struct CodeBasis {
    sleigh: Arc<RuntimeSleighFrontend>,
    decode_context: Option<PackedContextOverride>,
    enforce_page_faults: bool,
    /// [`PageMap::generation`](crate::pcode::page_map::PageMap::generation).
    mappings: u64,
    /// By page address. Holding the page is what makes comparing it cheap
    /// and sound: see the module docs.
    pages: PcHashMap<u64, CodePage>,
}

impl CodeBasis {
    fn new(emu: &Emulator) -> Self {
        Self {
            sleigh: Arc::clone(&emu.sleigh),
            decode_context: emu.decode_context,
            enforce_page_faults: emu.state.enforce_page_faults,
            mappings: emu.state.page_map.generation(),
            pages: PcHashMap::default(),
        }
    }

    fn watch(&mut self, pages: Vec<(u64, CodePage)>) {
        self.pages.extend(pages);
    }

    fn is_full(&self) -> bool {
        self.pages.len() >= MAX_CODE_PAGES
    }

    /// Whether decoding the same addresses now would give the same code.
    fn holds(&self, emu: &Emulator) -> bool {
        Arc::ptr_eq(&self.sleigh, &emu.sleigh)
            && self.decode_context == emu.decode_context
            && self.enforce_page_faults == emu.state.enforce_page_faults
            && self.mappings == emu.state.page_map.generation()
            && self.pages.iter().all(|(&address, page)| {
                match (page, concrete_page(&emu.state, address)) {
                    (Some(then), Some(Some(now))) => Arc::ptr_eq(then, &now),
                    (None, Some(None)) => true,
                    _ => false,
                }
            })
    }
}

/// The page at `address`, or `None` if its bytes are not plain values.
fn concrete_page(state: &MachineState, address: u64) -> Option<CodePage> {
    let ram = state.spaces.get(&state.ram_space());
    match ram.and_then(|ram| ram.pages.get(&address)) {
        None => Some(None),
        Some(MemoryPage::Concrete(bytes)) => Some(Some(Arc::clone(bytes))),
        Some(MemoryPage::Symbolic { .. } | MemoryPage::ArrayTheory { .. }) => None,
    }
}

/// The pages the instruction at `pc` was decoded from: one or two.
fn code_pages(state: &MachineState, pc: u64) -> Option<Vec<(u64, CodePage)>> {
    let page_size = state
        .spaces
        .get(&state.ram_space())
        .map_or(4096, |ram| ram.page_size);
    let first = pc & !(page_size - 1);
    let last = pc.wrapping_add(DECODE_WINDOW - 1) & !(page_size - 1);
    let mut addresses = vec![first];
    if last != first {
        addresses.push(last);
    }
    addresses
        .into_iter()
        .map(|address| Some((address, concrete_page(state, address)?)))
        .collect()
}

/// Whether compiled code can take the interpreter's place on this guest.
fn applies_to(emu: &Emulator) -> bool {
    emu.state.system_ram.is_none() && emu.runs_unobserved()
}

/// What this module asks of an instruction before `fission-jit` does.
fn is_compilable(insn: &GuestInsn, register_space: u64) -> bool {
    let allowed = |vn: &Varnode| {
        vn.is_constant
            || vn.space_id != register_space
            || REGISTERS.iter().any(|range| {
                range.contains(&vn.offset) && u64::from(vn.size) <= range.end - vn.offset
            })
    };
    insn.ops
        .iter()
        .all(|op| op.inputs.iter().chain(&op.output).all(allowed) && !branches_to(op, insn.pc))
}

/// `HLT` is lifted as a branch to itself, and is the runner's to handle.
fn branches_to(op: &PcodeOp, pc: u64) -> bool {
    matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
        && op.inputs.first().is_some_and(|target| target.offset == pc)
}

fn load_registers(state: &MachineState, context: &mut JitContext) -> Result<()> {
    for range in REGISTERS {
        let size = (range.end - range.start) as usize;
        let bytes = state.read_space_readonly(state.register_space(), range.start, size)?;
        for (offset, byte) in range.zip(bytes) {
            let (slot, shift) = slot_of(offset);
            context.regs[slot] |= u64::from(byte) << shift;
        }
    }
    Ok(())
}

fn store_registers(state: &mut MachineState, context: &JitContext) -> Result<()> {
    for range in REGISTERS {
        let start = range.start;
        let bytes: Vec<u8> = range
            .map(|offset| {
                let (slot, shift) = slot_of(offset);
                (context.regs[slot] >> shift) as u8
            })
            .collect();
        state.write_space(state.register_space(), start, &bytes)?;
    }
    Ok(())
}

/// Where [`JitContext::regs`] keeps the byte at `offset` of register space.
fn slot_of(offset: u64) -> (usize, u64) {
    ((offset / 8) as usize, offset % 8 * 8)
}
