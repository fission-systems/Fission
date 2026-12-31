//! One guest instruction of a full-system run.
//!
//! An instruction either completes or raises an exception with the machine as
//! it was before it. The two ways to run one keep that differently:
//!
//! - A system instruction ([`crate::system::x86::insn`]) is executed here
//!   directly. It checks everything first and changes state last.
//! - Any other runs from its p-code. The registers and the bytes it wrote are
//!   recorded, and put back when an access in it is refused.
//!
//! The guest's code and data go through its page tables only when guest memory
//! is the bus (`MachineState::system_ram`). Without that, as the JIT needs it
//! today, the bus cannot see the guest's descriptor tables and stacks, so
//! paging, segment loads, interrupts and exceptions stop the run.

use std::sync::MutexGuard;

use anyhow::Result;
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};

use crate::core::{Emulator, GuestTrap};
use crate::interp::PreparedBlock;
use crate::system::devices::{LocalApic, Ps2Controller};
use crate::system::env::{pack_live_rflags, unpack_live_rflags};
use crate::system::machine::PcMachine;
use crate::system::runner::{SystemRunStats, SystemRunner};
use crate::system::x86::insn::{
    self, CodeWidth, Decoded, MAX_INSTRUCTION_LEN, MemoryOperand, Operand, Port, Segment, SystemOp,
    Table,
};
use crate::system::x86::interrupts::{
    DeliveryError, Event, InterruptRegs, deliver_event, enter_level, iret, loaded_flags,
    unsupported_flags,
};
use crate::system::x86::linear::{LinearMemory, bytes_in_page};
use crate::system::x86::mmu::{AccessType, MemFault, Privilege, is_canonical};
use crate::system::x86::query_cpuid;
use crate::system::x86::regs::{
    DescriptorTableReg, SegmentCache, SegmentReg, X86Mode, X86SystemState, cr0, cr4, efer, msr,
    rflags,
};
use crate::system::x86::segments::{Abort, CodeEntry, Exception, LDT, TSS_AVAILABLE, vector};

/// The guest asked for something this machine does not model. The run stops
/// there instead of going on with a wrong result.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the system emulator does not support what the guest does at 0x{pc:X}: {what}")]
pub struct UnsupportedGuest {
    pub pc: u64,
    pub what: &'static str,
}

const NEEDS_BUS_MEMORY: &str = "paging, segment loads, interrupts and exceptions \
     need guest memory on the bus (SystemBusRamAdapter)";

const GPR64: [&str; 16] = [
    "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11", "R12", "R13",
    "R14", "R15",
];
const GPR32: [&str; 8] = ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"];
const RAX: u8 = 0;
const RCX: u8 = 1;
const RDX: u8 = 2;
const RBX: u8 = 3;
const RSP: u8 = 4;
const RSI: u8 = 6;
const RDI: u8 = 7;
const R11: u8 = 11;

/// Instruction bytes read so far.
#[derive(Clone, Copy, Default)]
struct Code {
    bytes: [u8; MAX_INSTRUCTION_LEN],
    len: usize,
}

impl Code {
    fn valid(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// An instruction lifted before, good for as long as the same bytes are there.
struct Lifted {
    pc: u64,
    code: Code,
    /// Whether it can fault after it changed something.
    needs_undo: bool,
    /// See [`writes_what_it_reads`].
    reads_to_write: bool,
    block: PreparedBlock,
}

const LIFTED_ENTRIES: usize = 1024;

/// What one run keeps from instruction to instruction.
pub(super) struct Stepper {
    lifted: Vec<Option<Lifted>>,
    /// The registers before the current instruction.
    saved_registers: Vec<u8>,
    /// How much of the register file the language uses.
    register_bytes: usize,
}

impl Stepper {
    pub(super) fn new(emu: &Emulator) -> Self {
        let register_space = emu.state.register_space();
        let used = emu
            .register_map
            .values()
            .filter(|(space, ..)| *space == register_space)
            .map(|&(_, offset, size)| offset + u64::from(size))
            .max()
            .unwrap_or(0) as usize;
        let mut lifted = Vec::new();
        lifted.resize_with(LIFTED_ENTRIES, || None);
        Self {
            lifted,
            saved_registers: Vec::new(),
            register_bytes: used.min(emu.state.host_reg_file.len()),
        }
    }
}

/// How an instruction that completed goes on.
enum Next {
    FallThrough,
    Jump(u64),
    /// The next iteration of a string instruction.
    Again,
    Interrupt(Event),
}

enum Outcome {
    Completed,
    Interrupt(Event),
    /// The emulator was asked to halt.
    Halted,
}

enum StepError {
    Abort(Abort),
    Host(anyhow::Error),
}

impl From<Abort> for StepError {
    fn from(abort: Abort) -> Self {
        Self::Abort(abort)
    }
}

impl SystemRunner {
    fn machine(&self) -> MutexGuard<'_, PcMachine> {
        self.machine.lock().expect("PcMachine lock poisoned")
    }

    /// How the code at the program counter is decoded, or an error for a
    /// processor mode that is not run: only 64-bit mode, protected mode with
    /// flat segments and no paging, and real mode with every segment at zero.
    pub(super) fn code_width(&self, emu: &Emulator) -> Result<CodeWidth> {
        let m = self.machine();
        let unsupported = |what| Err(UnsupportedGuest { pc: emu.pc, what }.into());
        let x86 = emu.arch.name.starts_with("x86:");
        match (m.cpu.mode(), emu.arch.pointer_size) {
            (X86Mode::Long64, 8) if x86 => {
                if emu.state.system_ram.is_none() && (m.cpu.cr0 & cr0::PG) != 0 {
                    return unsupported(NEEDS_BUS_MEMORY);
                }
                Ok(CodeWidth::Bits64)
            }
            (X86Mode::Real, 2) if x86 => {
                let cpu = &m.cpu;
                let bases = [cpu.cs, cpu.ds, cpu.es, cpu.ss, cpu.fs, cpu.gs].map(|s| s.base);
                if bases != [0; 6] || emu.pc > 0xFFFF {
                    return unsupported("real mode with a segment that is not at zero");
                }
                Ok(CodeWidth::Real16)
            }
            (X86Mode::Protected32, 4) if x86 => {
                let cpu = &m.cpu;
                let segments = [cpu.cs, cpu.ds, cpu.es, cpu.ss, cpu.fs, cpu.gs];
                let flat = segments.iter().all(|s| s.base == 0 && s.limit == u32::MAX);
                if !flat || emu.pc > u64::from(u32::MAX) {
                    return unsupported("protected mode with a segment that is not flat");
                }
                if (cpu.cr0 & cr0::PG) != 0 {
                    return unsupported("32-bit paging");
                }
                Ok(CodeWidth::Flat32)
            }
            (X86Mode::Protected32, _) => {
                unsupported("protected mode, which the emulator's SLEIGH language does not decode")
            }
            (X86Mode::Long64 | X86Mode::Real, _) => {
                unsupported("a processor mode the emulator's SLEIGH language does not decode")
            }
            (X86Mode::Protected16, _) => unsupported("16-bit protected mode"),
            (X86Mode::Compatibility, _) => unsupported("compatibility mode"),
        }
    }

    /// Run the instruction at the program counter, and enter the handler of
    /// what it raises. `false` ends the run.
    pub(super) fn step_instruction(
        &self,
        emu: &mut Emulator,
        width: CodeWidth,
        stepper: &mut Stepper,
        stats: &mut SystemRunStats,
    ) -> Result<bool> {
        let pc = emu.pc;
        let outcome = if emu.state.system_ram.is_some() {
            self.step_on_bus(emu, width, stepper)
        } else {
            self.step_in_page_map(emu, width)
        };
        let event = match outcome {
            Ok(outcome) => {
                stats.instructions = stats.instructions.saturating_add(1);
                match outcome {
                    Outcome::Completed => return Ok(true),
                    Outcome::Halted => return Ok(false),
                    Outcome::Interrupt(event) => event,
                }
            }
            Err(StepError::Abort(Abort::Exception(exception))) => Event::exception(exception),
            Err(StepError::Abort(Abort::Unsupported(what))) => {
                return Err(UnsupportedGuest { pc, what }.into());
            }
            Err(StepError::Host(error)) => return Err(error),
        };
        self.deliver(emu, event, stats)
    }

    /// Enter the guest's handler for `event`. `false` after a triple fault.
    pub(super) fn deliver(
        &self,
        emu: &mut Emulator,
        event: Event,
        stats: &mut SystemRunStats,
    ) -> Result<bool> {
        let pc = emu.pc;
        if emu.state.system_ram.is_none() {
            return Err(UnsupportedGuest {
                pc,
                what: NEEDS_BUS_MEMORY,
            }
            .into());
        }
        let regs = InterruptRegs {
            rip: pc,
            rsp: emu.read_stack_pointer(),
            rflags: pack_live_rflags(emu),
        };
        let mut guard = self.machine();
        let m = &mut *guard;
        match deliver_event(&mut m.cpu, &mut m.mmu, &mut m.bus, regs, event) {
            Ok(entered) => {
                emu.pc = entered.rip;
                emu.write_stack_pointer(entered.rsp)?;
                unpack_live_rflags(emu, entered.rflags);
                mirror_registers(emu, m);
                stats.interrupts_delivered = stats.interrupts_delivered.saturating_add(1);
                Ok(true)
            }
            Err(DeliveryError::TripleFault) => {
                mirror_registers(emu, m);
                stats.triple_faulted = true;
                Ok(false)
            }
            Err(DeliveryError::Unsupported(what)) => Err(UnsupportedGuest { pc, what }.into()),
        }
    }

    /// One instruction whose code and data are behind the guest's page tables.
    fn step_on_bus(
        &self,
        emu: &mut Emulator,
        width: CodeWidth,
        stepper: &mut Stepper,
    ) -> Result<Outcome, StepError> {
        let pc = emu.pc;
        let access_flag = emu.read_register_u64("AC").is_ok_and(|flag| flag != 0);
        let mut code = Code::default();
        let decoded = {
            let mut guard = self.machine();
            let m = &mut *guard;
            m.current_rflags = if access_flag { rflags::AC } else { 0 };
            m.pending_fault = None;
            m.journal.restart();
            fetch_page(m, pc, &mut code)?;
            let mut decoded = insn::decode(code.valid(), width);
            while decoded == Decoded::Truncated && code.len < MAX_INSTRUCTION_LEN {
                fetch_page(m, pc, &mut code)?;
                decoded = insn::decode(code.valid(), width);
            }
            decoded
        };
        if let Decoded::System { op, len } = decoded {
            return self.execute_system(emu, op, len, width);
        }

        let slot = ((pc ^ (pc >> 12)) as usize) & (LIFTED_ENTRIES - 1);
        let entry = &mut stepper.lifted[slot];
        let known = entry
            .as_ref()
            .is_some_and(|lifted| lifted.pc == pc && code.valid().starts_with(lifted.code.valid()));
        if !known {
            *entry = Some(self.lift(emu, &mut code)?);
        }
        let lifted = entry.as_ref().expect("filled above");
        if lifted.needs_undo {
            stepper.saved_registers.clear();
            stepper
                .saved_registers
                .extend_from_slice(&emu.state.host_reg_file[..stepper.register_bytes]);
        }

        if lifted.reads_to_write {
            self.machine().reads_to_write = true;
        }
        let result = emu.run_prepared_interpreted(&lifted.block);

        let mut guard = self.machine();
        let m = &mut *guard;
        m.reads_to_write = false;
        let raised = match (m.pending_fault.take(), &result) {
            (Some(fault), _) => {
                // The stack pointer before the instruction; `RBP` for `LEAVE`.
                let saved = |number: u8| saved_gpr(emu, &stepper.saved_registers, number);
                let stack = matches!(fault, MemFault::NonCanonical { linear_addr }
                    if is_stack_access(lifted.code.valid(), linear_addr, saved(RSP), saved(5)));
                Abort::from_access(fault, stack, 0)
            }
            (None, Err(error)) => match error.downcast_ref::<GuestTrap>() {
                Some(GuestTrap::InvalidInstruction { .. }) => Exception::invalid_opcode().into(),
                Some(GuestTrap::X86GeneralProtection { .. }) => {
                    Exception::general_protection(0).into()
                }
                Some(GuestTrap::X87FloatingPoint { .. }) if (m.cpu.cr0 & cr0::NE) != 0 => {
                    Exception::without_code(vector::X87_FP).into()
                }
                Some(GuestTrap::X87FloatingPoint { .. }) => {
                    Abort::Unsupported("reporting an x87 error through IRQ 13 (CR0.NE is clear)")
                }
                None => return result.map(|_| Outcome::Completed).map_err(StepError::Host),
            },
            // A branch checks its target before it completes. Running off the
            // end of the canonical range faults on the next fetch instead.
            (None, Ok(_))
                if width == CodeWidth::Bits64
                    && !is_canonical(emu.pc)
                    && emu.pc != pc.wrapping_add(lifted.code.len as u64) =>
            {
                Exception::general_protection(0).into()
            }
            (None, Ok(true)) => return Ok(Outcome::Completed),
            (None, Ok(false)) => return Ok(Outcome::Halted),
        };

        // Leave the machine as the instruction found it.
        emu.pc = pc;
        if lifted.needs_undo {
            emu.state.host_reg_file[..stepper.register_bytes]
                .copy_from_slice(&stepper.saved_registers);
        }
        if !m.journal.roll_back(&mut m.bus) {
            return Err(Abort::Unsupported(
                "a fault in an instruction that has already written to a device",
            )
            .into());
        }
        if emu.shadow_mode.is_on() {
            return Err(
                Abort::Unsupported("a fault while taint or symbols are being tracked").into(),
            );
        }
        Err(raised.into())
    }

    /// Lift the instruction `code` begins with, fetching the rest of it from
    /// the next page if it goes on there.
    fn lift(&self, emu: &mut Emulator, code: &mut Code) -> Result<Lifted, StepError> {
        let pc = emu.pc;
        let insn = loop {
            // Zeros stand for the bytes that were not fetched, or that lie past
            // the longest instruction: a result that used one is not taken.
            let mut window = [0; 2 * MAX_INSTRUCTION_LEN];
            window[..code.len].copy_from_slice(code.valid());
            match emu.lift_fetched_instruction(pc, &window) {
                Ok(insn) if insn.len as usize <= code.len => break insn,
                _ if code.len < MAX_INSTRUCTION_LEN => fetch_page(&mut self.machine(), pc, code)?,
                Ok(_) => return Err(Abort::from(Exception::general_protection(0)).into()),
                Err(error) => {
                    emu.metrics.decode_errors += 1;
                    return Err(StepError::Host(error));
                }
            }
        };
        code.len = insn.len as usize;
        let (register, unique) = (emu.state.register_space(), emu.state.unique_space());
        let branches = insn.ops.iter().any(|op| {
            use PcodeOpcode::*;
            matches!(
                op.opcode,
                Branch | CBranch | BranchInd | Call | CallInd | Return
            )
        });
        Ok(Lifted {
            pc,
            code: *code,
            needs_undo: branches || crate::block::insn_may_fault(&insn.ops, register, unique),
            reads_to_write: writes_what_it_reads(&insn.ops, emu.state.ram_space()),
            block: PreparedBlock::new(vec![insn], register, unique).map_err(StepError::Host)?,
        })
    }

    /// One instruction of a guest whose memory is the emulator's own.
    fn step_in_page_map(&self, emu: &mut Emulator, width: CodeWidth) -> Result<Outcome, StepError> {
        let ram = emu.state.ram_space();
        let bytes = emu
            .state
            .read_space_readonly(ram, emu.pc, MAX_INSTRUCTION_LEN)
            .unwrap_or_default();
        if let Decoded::System { op, len } = insn::decode(&bytes, width) {
            return self.execute_system(emu, op, len, width);
        }
        match emu.step_single_instruction() {
            Ok(true) => Ok(Outcome::Completed),
            Ok(false) => Ok(Outcome::Halted),
            Err(error) => Err(StepError::Host(error)),
        }
    }

    fn execute_system(
        &self,
        emu: &mut Emulator,
        op: SystemOp,
        len: u8,
        width: CodeWidth,
    ) -> Result<Outcome, StepError> {
        let pc = emu.pc;
        let mut next_pc = pc.wrapping_add(u64::from(len));
        match width {
            CodeWidth::Bits64 => {}
            CodeWidth::Flat32 => next_pc &= 0xFFFF_FFFF,
            CodeWidth::Real16 => next_pc &= 0xFFFF,
        }
        // An observer may read guest memory, so before the machine is locked.
        emu.note_direct_instruction(pc, u32::from(len));
        let rflags = pack_live_rflags(emu);
        let mut guard = self.machine();
        let m = &mut *guard;
        let mut instruction = Instruction {
            on_bus: emu.state.system_ram.is_some(),
            emu,
            m,
            width,
            rflags,
            len,
            next_pc,
        };
        let next = instruction.execute(op)?;
        mirror_registers(emu, m);
        drop(guard);
        emu.pc = match next {
            Next::FallThrough => next_pc,
            Next::Jump(target) => target,
            Next::Again | Next::Interrupt(_) => pc,
        };
        Ok(match next {
            Next::Interrupt(event) => Outcome::Interrupt(event),
            _ => Outcome::Completed,
        })
    }
}

/// Whether an instruction may write the memory operand it reads, as
/// `ADD [m], r` and `CMPXCHG [m], r` do. A processor checks such a read as a
/// write, even if nothing changes in the end.
fn writes_what_it_reads(ops: &[PcodeOp], ram: u64) -> bool {
    let overlap = |a: &Varnode, b: &Varnode| {
        a.space_id == b.space_id
            && (a.offset.wrapping_sub(b.offset) < b.size.into()
                || b.offset.wrapping_sub(a.offset) < a.size.into())
    };
    // An operand at a constant address is a varnode of the RAM space itself.
    let in_ram = |vn: &Varnode| !vn.is_constant && vn.space_id == ram;
    let mut read = Vec::new();
    // Pointers that were read through and are still what they were: `PUSH [RSP]`
    // reads and writes through the same register, at two addresses.
    let mut pointers: Vec<&Varnode> = Vec::new();
    for op in ops {
        match op.opcode {
            PcodeOpcode::Load => pointers.push(&op.inputs[1]),
            PcodeOpcode::Store if pointers.contains(&&op.inputs[1]) => return true,
            // The target of a branch is an address, not an operand.
            PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::Call => continue,
            _ => {}
        }
        read.extend(op.inputs.iter().filter(|&vn| in_ram(vn)));
        if let Some(out) = &op.output {
            if in_ram(out) && read.iter().any(|&vn| overlap(vn, out)) {
                return true;
            }
            pointers.retain(|&pointer| pointer.is_constant || !overlap(pointer, out));
        }
    }
    false
}

/// Whether the runner executes the instruction at the start of 64-bit code
/// `bytes` itself, so that no compiled block may contain it.
#[cfg(feature = "jit")]
pub(super) fn is_system_instruction(bytes: &[u8]) -> bool {
    insn::decode(bytes, CodeWidth::Bits64) != Decoded::Ordinary
}

/// Fetch on from where `code` ends, to the end of that page: at least one byte
/// while `code` is not full.
fn fetch_page(m: &mut PcMachine, pc: u64, code: &mut Code) -> Result<(), Abort> {
    let at = pc.wrapping_add(code.len as u64);
    let len = bytes_in_page(at, MAX_INSTRUCTION_LEN - code.len);
    let rflags = m.current_rflags;
    m.linear_memory(rflags)
        .read(
            at,
            &mut code.bytes[code.len..code.len + len],
            AccessType::Execute,
        )
        .map_err(|fault| Abort::from_access(fault, false, 0))?;
    code.len += len;
    Ok(())
}

/// Copy the processor state lifted code and debuggers read into the emulator's
/// registers. `PcMachine::cpu` is the original.
pub(super) fn mirror_registers(emu: &mut Emulator, m: &mut PcMachine) {
    let task_priority = task_priority(m);
    let cpu = &m.cpu;
    for (name, value) in [
        ("CR0", cpu.cr0),
        ("CR2", cpu.cr2),
        ("CR3", cpu.cr3),
        ("CR4", cpu.cr4),
        ("ES", u64::from(cpu.es.selector)),
        ("CS", u64::from(cpu.cs.selector)),
        ("SS", u64::from(cpu.ss.selector)),
        ("DS", u64::from(cpu.ds.selector)),
        ("FS", u64::from(cpu.fs.selector)),
        ("GS", u64::from(cpu.gs.selector)),
    ] {
        let _ = emu.write_register_u64(name, value);
    }
    if emu.arch.pointer_size == 8 {
        let _ = emu.write_register_u64("CR8", task_priority);
        emu.set_fs_base(cpu.msrs.fs_base);
        emu.set_gs_base(cpu.msrs.gs_base);
    }
}

/// `CR8`: the priority class of the local APIC's task-priority register.
fn task_priority(m: &mut PcMachine) -> u64 {
    m.bus
        .device::<LocalApic>(m.lapic)
        .map_or(0, |lapic| u64::from(lapic.task_priority() >> 4))
}

fn saved_gpr(emu: &Emulator, saved_registers: &[u8], number: u8) -> u64 {
    let Ok((_, offset, size)) = emu.register_location(GPR64[usize::from(number)]) else {
        return 0;
    };
    let mut raw = [0u8; 8];
    if let Some(bytes) = saved_registers.get(offset as usize..offset as usize + size as usize) {
        raw[..bytes.len()].copy_from_slice(bytes);
    }
    u64::from_le_bytes(raw)
}

/// Whether an instruction's access to `address` is a stack reference, which
/// raises `#SS` where any other raises `#GP`.
fn is_stack_access(code: &[u8], address: u64, rsp: u64, rbp: u64) -> bool {
    // A push or a pop is at most 8 bytes; `LEAVE` pops at `RBP`.
    let near = |pointer: u64| (address.wrapping_sub(pointer) as i64).unsigned_abs() <= 16;
    let found = insn::stack_use(code);
    found.operand || (found.implicit && (near(rsp) || near(rbp)))
}

fn mask(width: u8) -> u64 {
    u64::MAX >> (64 - 8 * u32::from(width.min(8)))
}

/// A system instruction while it executes. An exception is raised before any
/// state has changed.
struct Instruction<'a> {
    emu: &'a mut Emulator,
    m: &'a mut PcMachine,
    width: CodeWidth,
    /// Whether guest memory is the bus.
    on_bus: bool,
    /// `RFLAGS` before the instruction.
    rflags: u64,
    len: u8,
    next_pc: u64,
}

impl Instruction<'_> {
    fn cpu(&mut self) -> &mut X86SystemState {
        &mut self.m.cpu
    }

    fn cpl(&self) -> u8 {
        self.m.cpu.cpl()
    }

    /// Privileged instructions raise `#GP(0)` outside ring 0.
    fn kernel_only(&self) -> Result<(), Abort> {
        if self.cpl() == 0 {
            Ok(())
        } else {
            Err(Exception::general_protection(0).into())
        }
    }

    /// `CLI`, `STI` and port I/O without a permission bitmap.
    fn io_privileged(&self) -> bool {
        u64::from(self.cpl()) <= (self.rflags & rflags::IOPL_MASK) >> 12
    }

    fn gpr_name(&self, number: u8) -> &'static str {
        match self.width {
            CodeWidth::Bits64 => GPR64[usize::from(number & 15)],
            CodeWidth::Flat32 | CodeWidth::Real16 => GPR32[usize::from(number & 7)],
        }
    }

    fn gpr(&mut self, number: u8) -> u64 {
        let name = self.gpr_name(number);
        self.emu
            .read_register_u64(name)
            .expect("the x86 languages define every general register")
    }

    /// Write a register as an instruction with an operand of `width` bytes
    /// does: a 4-byte result clears the upper half, a shorter one keeps it.
    fn set_gpr(&mut self, number: u8, value: u64, width: u8) {
        // No register is wider than 4 bytes outside 64-bit mode.
        let width = match self.width {
            CodeWidth::Bits64 => width,
            CodeWidth::Flat32 | CodeWidth::Real16 => width.min(4),
        };
        let value = match width {
            4 | 8 => value & mask(width),
            _ => (self.gpr(number) & !mask(width)) | (value & mask(width)),
        };
        let name = self.gpr_name(number);
        self.emu
            .write_register_u64(name, value)
            .expect("the x86 languages define every general register");
    }

    fn set_flag(&mut self, name: &str, value: bool) {
        self.emu
            .write_register_u64(name, u64::from(value))
            .expect("the x86 languages define every flag");
    }

    fn address(&mut self, operand: &MemoryOperand) -> u64 {
        let mut offset = operand.displacement;
        if operand.rip_relative {
            offset = offset.wrapping_add(self.next_pc);
        }
        if let Some(base) = operand.base {
            offset = offset.wrapping_add(self.gpr(base));
        }
        if let Some((index, scale)) = operand.index {
            offset = offset.wrapping_add(self.gpr(index).wrapping_mul(u64::from(scale)));
        }
        if operand.narrow {
            offset &= 0xFFFF_FFFF;
        }
        self.linear(offset.wrapping_add(self.segment_base(operand.segment)))
    }

    /// A linear address, which has 32 bits outside 64-bit mode.
    fn linear(&self, address: u64) -> u64 {
        match self.width {
            CodeWidth::Bits64 => address,
            CodeWidth::Flat32 | CodeWidth::Real16 => address & 0xFFFF_FFFF,
        }
    }

    fn segment_base(&self, segment: Option<Segment>) -> u64 {
        match segment {
            Some(Segment::Fs) => self.m.cpu.msrs.fs_base,
            Some(Segment::Gs) => self.m.cpu.msrs.gs_base,
            None => 0,
        }
    }

    fn read_memory(&mut self, linear: u64, buf: &mut [u8], stack: bool) -> Result<(), Abort> {
        if self.on_bus {
            self.m
                .linear_memory(self.rflags)
                .read(linear, buf, AccessType::Read)
                .map_err(|fault| Abort::from_access(fault, stack, 0))
        } else {
            let ram = self.emu.state.ram_space();
            self.emu
                .state
                .read_into(ram, linear, buf)
                .map_err(|_| Abort::Unsupported(NEEDS_BUS_MEMORY))
        }
    }

    fn write_memory(&mut self, linear: u64, data: &[u8], stack: bool) -> Result<(), Abort> {
        if self.on_bus {
            self.m
                .linear_memory(self.rflags)
                .write(linear, data, None)
                .map_err(|fault| Abort::from_access(fault, stack, 0))
        } else {
            let ram = self.emu.state.ram_space();
            self.emu
                .state
                .write_space(ram, linear, data)
                .map_err(|_| Abort::Unsupported(NEEDS_BUS_MEMORY))
        }
    }

    fn read_value(&mut self, linear: u64, width: u8, stack: bool) -> Result<u64, Abort> {
        let mut raw = [0u8; 8];
        self.read_memory(linear, &mut raw[..usize::from(width)], stack)?;
        Ok(u64::from_le_bytes(raw))
    }

    /// Read `N` values of `width` bytes from the top of the stack.
    fn peek_stack<const N: usize>(&mut self, width: u8) -> Result<[u64; N], Abort> {
        let size = usize::from(width);
        let mut raw = [0u8; 32];
        let top = self.gpr(RSP);
        self.read_memory(top, &mut raw[..size * N], true)?;
        let mut words = [0u64; N];
        for (word, bytes) in words.iter_mut().zip(raw.chunks(size)) {
            let mut wide = [0u8; 8];
            wide[..size].copy_from_slice(bytes);
            *word = u64::from_le_bytes(wide);
        }
        Ok(words)
    }

    fn release_stack(&mut self, bytes: u64) {
        let rsp = self.gpr(RSP).wrapping_add(bytes);
        self.set_gpr(RSP, rsp, 8);
    }

    fn read_operand(&mut self, operand: &Operand, width: u8) -> Result<u64, Abort> {
        match operand {
            Operand::Register(number) => Ok(self.gpr(*number) & mask(width)),
            Operand::Memory(memory) => {
                let at = self.address(memory);
                self.read_value(at, width, memory.uses_stack_segment())
            }
        }
    }

    /// Store a system register: 2 bytes to memory, `width` to a register.
    fn store_word(&mut self, target: &Operand, value: u64, width: u8) -> Result<(), Abort> {
        match target {
            Operand::Register(number) => {
                self.set_gpr(*number, value, width);
                Ok(())
            }
            Operand::Memory(memory) => {
                let at = self.address(memory);
                let bytes = (value as u16).to_le_bytes();
                self.write_memory(at, &bytes, memory.uses_stack_segment())
            }
        }
    }

    /// The processor's own view of memory, for the descriptor tables.
    fn tables(&mut self) -> Result<LinearMemory<'_>, Abort> {
        if !self.on_bus {
            return Err(Abort::Unsupported(NEEDS_BUS_MEMORY));
        }
        let mut memory = self.m.linear_memory(self.rflags);
        memory.privilege = Privilege::Implicit;
        Ok(memory)
    }

    /// Refuse flags the guest just loaded that would need modelling.
    fn check_flags(&mut self) -> Result<(), Abort> {
        let flags = pack_live_rflags(self.emu);
        match unsupported_flags(&self.m.cpu, flags) {
            Some(what) => Err(Abort::Unsupported(what)),
            None => Ok(()),
        }
    }

    /// The time-stamp counter: 4 per instruction. Reading it adds nothing, or a
    /// guest that measures its rate in a loop would find too high a one.
    fn time_stamp(&self) -> u64 {
        self.emu
            .inst_count
            .wrapping_mul(4)
            .wrapping_add(self.m.cpu.msrs.tsc_offset)
    }

    fn set_edx_eax(&mut self, value: u64) {
        self.set_gpr(RAX, value & 0xFFFF_FFFF, 8);
        self.set_gpr(RDX, value >> 32, 8);
    }

    fn execute(&mut self, op: SystemOp) -> Result<Next, Abort> {
        match op {
            SystemOp::Undefined => return Err(Exception::invalid_opcode().into()),
            SystemOp::TooLong => return Err(Exception::general_protection(0).into()),
            SystemOp::Unsupported(what) => return Err(Abort::Unsupported(what)),
            SystemOp::Nop => {}
            SystemOp::Hlt => {
                self.kernel_only()?;
                self.cpu().halted = true;
            }
            SystemOp::Cli | SystemOp::Sti => {
                if !self.io_privileged() {
                    return Err(Exception::general_protection(0).into());
                }
                let enable = op == SystemOp::Sti;
                if enable && (self.rflags & rflags::IF) == 0 {
                    self.cpu().interrupt_shadow = true;
                }
                self.set_flag("IF", enable);
            }
            SystemOp::Clac | SystemOp::Stac => {
                if self.cpl() != 0 {
                    return Err(Exception::invalid_opcode().into());
                }
                self.set_flag("AC", op == SystemOp::Stac);
            }
            SystemOp::Clts => {
                self.kernel_only()?;
                self.cpu().cr0 &= !cr0::TS;
            }
            SystemOp::CacheFlush => self.kernel_only()?,
            SystemOp::Cpuid => {
                let (leaf, subleaf) = (self.gpr(RAX) as u32, self.gpr(RCX) as u32);
                let found = query_cpuid(&self.m.cpuid, leaf, subleaf);
                for (register, value) in [
                    (RAX, found.eax),
                    (RBX, found.ebx),
                    (RCX, found.ecx),
                    (RDX, found.edx),
                ] {
                    self.set_gpr(register, u64::from(value), 4);
                }
            }
            SystemOp::Rdtsc | SystemOp::Rdtscp => {
                if (self.m.cpu.cr4 & cr4::TSD) != 0 {
                    self.kernel_only()?;
                }
                let now = self.time_stamp();
                self.set_edx_eax(now);
                if op == SystemOp::Rdtscp {
                    let aux = self.m.cpu.msrs.tsc_aux;
                    self.set_gpr(RCX, aux, 4);
                }
            }
            // There is no performance counter to name.
            SystemOp::Rdpmc => return Err(Exception::general_protection(0).into()),
            SystemOp::Rdmsr => {
                self.kernel_only()?;
                let index = self.gpr(RCX) as u32;
                let value = self.read_msr(index)?;
                self.set_edx_eax(value);
            }
            SystemOp::Wrmsr => {
                self.kernel_only()?;
                let index = self.gpr(RCX) as u32;
                let value = (self.gpr(RDX) << 32) | (self.gpr(RAX) & 0xFFFF_FFFF);
                self.write_msr(index, value)?;
            }
            SystemOp::Swapgs => {
                self.kernel_only()?;
                self.cpu().swapgs();
            }
            SystemOp::Syscall => return self.syscall(),
            SystemOp::Sysret { wide } => return self.sysret(wide),
            SystemOp::Sysenter => return self.sysenter(),
            SystemOp::Sysexit { wide } => return self.sysexit(wide),
            SystemOp::Iret { width } => return self.iret(width),
            SystemOp::RetFar { width, release } => return self.return_far(width, release),
            SystemOp::CallFar { width, target } => {
                let (cs, rip) = self.far_target(width, &target)?;
                let size = usize::from(width);
                let mut frame = [0u8; 16];
                frame[..size].copy_from_slice(&self.next_pc.to_le_bytes()[..size]);
                let old_cs = u64::from(self.m.cpu.cs.selector).to_le_bytes();
                frame[size..2 * size].copy_from_slice(&old_cs[..size]);
                let rsp = self.gpr(RSP).wrapping_sub(2 * u64::from(width));
                self.write_memory(rsp, &frame[..2 * size], true)?;
                self.set_gpr(RSP, rsp, 8);
                self.cpu().cs = cs;
                return Ok(Next::Jump(rip));
            }
            SystemOp::JumpFar { width, target } => {
                let (cs, rip) = self.far_target(width, &target)?;
                self.cpu().cs = cs;
                return Ok(Next::Jump(rip));
            }
            SystemOp::JumpFarTo { selector, offset } => {
                let cs = self
                    .tables()?
                    .code_segment(selector, CodeEntry::Direct, 0)?;
                self.cpu().cs = cs;
                return Ok(Next::Jump(offset));
            }
            SystemOp::Int(vector) => {
                return Ok(Next::Interrupt(Event::software(vector, self.len)));
            }
            SystemOp::Int1 => return Ok(Next::Interrupt(Event::int1(self.len))),
            SystemOp::Pushf { width } => {
                let rsp = self.gpr(RSP).wrapping_sub(u64::from(width));
                let rsp = self.linear(rsp);
                let flags = self.rflags.to_le_bytes();
                self.write_memory(rsp, &flags[..usize::from(width)], true)?;
                self.set_gpr(RSP, rsp, 8);
            }
            SystemOp::Popf { width } => {
                let [value] = self.peek_stack(width)?;
                let flags = loaded_flags(self.rflags, value, self.cpl(), width);
                unpack_live_rflags(self.emu, flags);
                self.check_flags()?;
                self.release_stack(u64::from(width));
            }
            SystemOp::MovFromControl { control, register } => {
                let value = match control {
                    0 => self.m.cpu.cr0,
                    2 => self.m.cpu.cr2,
                    3 => self.m.cpu.cr3,
                    4 => self.m.cpu.cr4,
                    8 => task_priority(self.m),
                    _ => return Err(Exception::invalid_opcode().into()),
                };
                self.kernel_only()?;
                self.set_gpr(register, value, 8);
            }
            SystemOp::MovToControl { control, register } => {
                let value = self.gpr(register);
                self.write_control(control, value)?;
            }
            SystemOp::MovFromDebug { debug, register } => {
                let index = self.debug_register(debug)?;
                let value = self.m.cpu.dr[index];
                self.set_gpr(register, value, 8);
            }
            SystemOp::MovToDebug { debug, register } => {
                let index = self.debug_register(debug)?;
                let value = self.gpr(register);
                self.write_debug(index, value)?;
            }
            SystemOp::StoreTable { table, target } => {
                let register = match table {
                    Table::Global => self.m.cpu.gdtr,
                    Table::Interrupt => self.m.cpu.idtr,
                };
                let mut image = [0u8; 10];
                image[..2].copy_from_slice(&register.limit.to_le_bytes());
                image[2..].copy_from_slice(&register.base.to_le_bytes());
                let at = self.address(&target);
                self.write_memory(at, &image, target.uses_stack_segment())?;
            }
            SystemOp::LoadTable { table, source } => {
                self.kernel_only()?;
                self.tables()?;
                let at = self.address(&source);
                // A base of 4 bytes outside 64-bit mode.
                let size = match self.width {
                    CodeWidth::Bits64 => 10,
                    CodeWidth::Flat32 | CodeWidth::Real16 => 6,
                };
                let mut image = [0u8; 10];
                self.read_memory(at, &mut image[..size], source.uses_stack_segment())?;
                let [low, high, base @ ..] = image;
                let register = DescriptorTableReg {
                    base: u64::from_le_bytes(base),
                    limit: u16::from_le_bytes([low, high]),
                };
                if !is_canonical(register.base) {
                    return Err(Exception::general_protection(0).into());
                }
                match table {
                    Table::Global => self.cpu().gdtr = register,
                    Table::Interrupt => self.cpu().idtr = register,
                }
            }
            SystemOp::StoreSelector {
                task,
                width,
                target,
            } => {
                let register = if task { self.m.cpu.tr } else { self.m.cpu.ldtr };
                self.store_word(&target, u64::from(register.selector), width)?;
            }
            SystemOp::LoadSelector { task, source } => {
                self.kernel_only()?;
                let selector = self.read_operand(&source, 2)? as u16;
                let kind = if task { TSS_AVAILABLE } else { LDT };
                let segment = self.tables()?.system_segment(selector, kind)?;
                if task {
                    self.cpu().tr = segment;
                } else {
                    self.cpu().ldtr = segment;
                }
            }
            SystemOp::Smsw { width, target } => {
                let value = self.m.cpu.cr0;
                self.store_word(&target, value, width)?;
            }
            SystemOp::Lmsw(source) => {
                self.kernel_only()?;
                let value = self.read_operand(&source, 2)?;
                // Of PE, MP, EM and TS; PE can be set but not cleared.
                let kept = self.m.cpu.cr0 & !(cr0::MP | cr0::EM | cr0::TS);
                self.write_control(0, kept | (value & 0xF))?;
            }
            SystemOp::Invlpg(target) => {
                self.kernel_only()?;
                let linear = self.address(&target);
                if is_canonical(linear) {
                    self.m.mmu.invlpg(linear);
                }
            }
            SystemOp::LoadSegment { segment, source } => {
                let selector = self.read_operand(&source, 2)? as u16;
                self.load_segment(segment, selector)?;
                if segment == 2 {
                    self.cpu().interrupt_shadow = true;
                }
            }
            SystemOp::PopSegment { segment, width } => {
                let [value] = self.peek_stack(width)?;
                self.load_segment(segment, value as u16)?;
                self.release_stack(u64::from(width));
            }
            SystemOp::LoadFarPointer {
                segment,
                width,
                register,
                source,
            } => {
                let (selector, offset) = self.far_pointer(width, &source)?;
                self.load_segment(segment, selector)?;
                self.set_gpr(register, offset, width);
            }
            SystemOp::In { width, port } => {
                let port = self.port(port);
                self.check_port(port, width)?;
                let value = self.m.bus.read_pio(port, width);
                self.set_gpr(RAX, value, width);
            }
            SystemOp::Out { width, port } => {
                let port = self.port(port);
                self.check_port(port, width)?;
                let value = self.gpr(RAX) & mask(width);
                self.write_port(port, width, value);
            }
            SystemOp::InString {
                width,
                repeat,
                narrow,
            } => {
                return self.string_io(width, repeat, narrow, RDI, |this, linear, port| {
                    // The data must have somewhere to go before the device
                    // gives it up.
                    if this.on_bus {
                        this.m
                            .linear_memory(this.rflags)
                            .probe(linear, usize::from(width), AccessType::Write)
                            .map_err(|fault| Abort::from_access(fault, false, 0))?;
                    }
                    let value = this.m.bus.read_pio(port, width).to_le_bytes();
                    this.write_memory(linear, &value[..usize::from(width)], false)
                });
            }
            SystemOp::OutString {
                width,
                repeat,
                narrow,
                segment,
            } => {
                let base = self.segment_base(segment);
                return self.string_io(width, repeat, narrow, RSI, |this, offset, port| {
                    let value = this.read_value(offset.wrapping_add(base), width, false)?;
                    this.write_port(port, width, value);
                    Ok(())
                });
            }
            SystemOp::Divide {
                signed,
                width,
                source,
                rex,
            } => self.divide(signed, width, &source, rex)?,
            SystemOp::BitScan {
                reverse,
                width,
                register,
                source,
            } => {
                let value = self.read_operand(&source, width)?;
                // Without a bit to find the register keeps what it had. The SDM
                // calls it undefined, but AMD's manual (volume 3, BSF and BSR)
                // does not, and software counts on it: `fls(0)` of Linux.
                if value != 0 {
                    let index = if reverse {
                        value.ilog2()
                    } else {
                        value.trailing_zeros()
                    };
                    self.set_gpr(register, index.into(), width);
                }
                self.set_flag("ZF", value == 0);
            }
        }
        Ok(Next::FallThrough)
    }

    // ── Control registers and MSRs ──────────────────────────────────────────

    fn write_control(&mut self, control: u8, value: u64) -> Result<(), Abort> {
        if !matches!(control, 0 | 2 | 3 | 4 | 8) {
            return Err(Exception::invalid_opcode().into());
        }
        self.kernel_only()?;
        let cpu = &mut self.m.cpu;
        match control {
            0 => {
                let old = cpu.cr0;
                cpu.write_cr0(value)?;
                if ((old ^ cpu.cr0) & (cr0::PG | cr0::WP)) != 0 {
                    self.m.mmu.flush_tlb(true);
                }
            }
            2 => cpu.cr2 = value,
            // Loading the same value again is how a guest flushes the TLB.
            3 => {
                cpu.write_cr3(value)?;
                self.m.mmu.flush_tlb(false);
            }
            4 => {
                const PAGING: u64 = cr4::PSE | cr4::PAE | cr4::PGE | cr4::SMEP | cr4::SMAP;
                let old = cpu.cr4;
                cpu.write_cr4(value)?;
                if ((old ^ cpu.cr4) & PAGING) != 0 {
                    self.m.mmu.flush_tlb(true);
                }
            }
            _ => {
                if value > 0xF {
                    return Err(Exception::general_protection(0).into());
                }
                if let Some(lapic) = self.m.bus.device_mut::<LocalApic>(self.m.lapic) {
                    lapic.set_task_priority((value << 4) as u8);
                }
            }
        }
        Ok(())
    }

    /// The index of a debug register, `DR4` and `DR5` being aliases.
    fn debug_register(&self, number: u8) -> Result<usize, Abort> {
        let index = match number {
            0..=3 | 6 | 7 => number,
            4 | 5 if (self.m.cpu.cr4 & cr4::DE) == 0 => number + 2,
            _ => return Err(Exception::invalid_opcode().into()),
        };
        self.kernel_only()?;
        Ok(usize::from(index))
    }

    fn write_debug(&mut self, index: usize, value: u64) -> Result<(), Abort> {
        let value = match index {
            6 | 7 if (value >> 32) != 0 => {
                return Err(Exception::general_protection(0).into());
            }
            6 => (value & 0xE00F) | 0xFFFF_0FF0,
            // An enable bit of a breakpoint, or general detect.
            7 if (value & 0x20FF) != 0 => {
                return Err(Abort::Unsupported(
                    "hardware breakpoints in DR7 (no #DB is raised)",
                ));
            }
            7 => (value & 0xFFFF_0300) | 0x0400,
            _ => value,
        };
        self.cpu().dr[index] = value;
        Ok(())
    }

    fn read_msr(&mut self, index: u32) -> Result<u64, Abort> {
        if (msr::IA32_X2APIC_BASE..=msr::IA32_X2APIC_END).contains(&index) {
            return self.read_x2apic(index);
        }
        let now = self.time_stamp();
        Ok(self.m.cpu.read_msr(index, now)?)
    }

    fn write_msr(&mut self, index: u32, value: u64) -> Result<(), Abort> {
        if (msr::IA32_X2APIC_BASE..=msr::IA32_X2APIC_END).contains(&index) {
            return self.write_x2apic(index, value);
        }
        let now = self.time_stamp();
        let old_efer = self.m.cpu.msrs.efer;
        self.m.cpu.write_msr(index, value, now)?;
        if index == msr::IA32_APIC_BASE {
            let enabled = self.m.cpu.x2apic_enabled();
            if let Some(lapic) = self.m.bus.device_mut::<LocalApic>(self.m.lapic) {
                lapic.set_x2apic_mode(enabled);
            }
        }
        if ((old_efer ^ self.m.cpu.msrs.efer) & efer::NXE) != 0 {
            self.m.mmu.flush_tlb(true);
        }
        Ok(())
    }

    /// The local APIC's registers as MSRs (Intel SDM Vol. 3A table 10-6).
    fn read_x2apic(&mut self, index: u32) -> Result<u64, Abort> {
        let refused = Abort::from(Exception::general_protection(0));
        match index {
            0x802
            | 0x803
            | 0x808
            | 0x80A
            | 0x80D
            | 0x80F..=0x828
            | 0x830
            | 0x832..=0x839
            | 0x83E => self
                .m
                .bus
                .device::<LocalApic>(self.m.lapic)
                .and_then(|lapic| lapic.read_x2apic_msr(index))
                .ok_or(refused),
            _ => Err(refused),
        }
    }

    fn write_x2apic(&mut self, index: u32, value: u64) -> Result<(), Abort> {
        let allowed = match index {
            // EOI and ESR take nothing but zero.
            0x80B | 0x828 => value == 0,
            0x808 | 0x83F => value <= 0xFF,
            0x80F | 0x832..=0x838 | 0x83E => (value >> 32) == 0,
            0x830 => true,
            _ => false,
        };
        let written = allowed
            && self
                .m
                .bus
                .device_mut::<LocalApic>(self.m.lapic)
                .is_some_and(|lapic| lapic.write_x2apic_msr(index, value));
        if written {
            Ok(())
        } else {
            Err(Exception::general_protection(0).into())
        }
    }

    // ── Transfers that change the segment or the privilege level ────────────

    /// Load `ES`, `SS`, `DS`, `FS` or `GS`, numbered as in ModRM.
    fn load_segment(&mut self, number: u8, selector: u16) -> Result<(), Abort> {
        if self.width == CodeWidth::Real16 {
            return if selector == 0 {
                Ok(())
            } else {
                Err(Abort::Unsupported("a segment not at zero in real mode"))
            };
        }
        let cpl = self.cpl();
        let mut tables = self.tables()?;
        let (register, segment) = match number {
            0 => (SegmentReg::Es, tables.data_segment(selector)?),
            2 => (SegmentReg::Ss, tables.stack_segment(selector, cpl)?),
            3 => (SegmentReg::Ds, tables.data_segment(selector)?),
            4 => (SegmentReg::Fs, tables.data_segment(selector)?),
            _ => (SegmentReg::Gs, tables.data_segment(selector)?),
        };
        let cpu = self.cpu();
        *cpu.segment_mut(register) = segment;
        match register {
            SegmentReg::Fs => cpu.set_fs_base(segment.base),
            SegmentReg::Gs => cpu.set_gs_base(segment.base),
            _ => {}
        }
        Ok(())
    }

    /// A selector and an offset of `width` bytes in memory.
    fn far_pointer(&mut self, width: u8, source: &MemoryOperand) -> Result<(u16, u64), Abort> {
        let size = usize::from(width);
        let mut raw = [0u8; 10];
        let at = self.address(source);
        self.read_memory(at, &mut raw[..size + 2], source.uses_stack_segment())?;
        let selector = u16::from_le_bytes([raw[size], raw[size + 1]]);
        let mut offset = [0u8; 8];
        offset[..size].copy_from_slice(&raw[..size]);
        Ok((selector, u64::from_le_bytes(offset)))
    }

    fn far_target(
        &mut self,
        width: u8,
        target: &MemoryOperand,
    ) -> Result<(SegmentCache, u64), Abort> {
        let (selector, rip) = self.far_pointer(width, target)?;
        let cs = self
            .tables()?
            .code_segment(selector, CodeEntry::Direct, 0)?;
        if !is_canonical(rip) {
            return Err(Exception::general_protection(0).into());
        }
        Ok((cs, rip))
    }

    fn return_far(&mut self, width: u8, release: u16) -> Result<Next, Abort> {
        let [rip, cs] = self.peek_stack(width)?;
        let release = u64::from(release);
        let cpl = self.cpl();
        let cs = self
            .tables()?
            .code_segment(cs as u16, CodeEntry::Return, 0)?;
        if !is_canonical(rip) {
            return Err(Exception::general_protection(0).into());
        }
        let new_cpl = (cs.selector & 3) as u8;
        if new_cpl == cpl {
            self.cpu().cs = cs;
            self.release_stack(2 * u64::from(width) + release);
            return Ok(Next::Jump(rip));
        }
        // The outer stack is above the parameters.
        let at = self
            .gpr(RSP)
            .wrapping_add(2 * u64::from(width))
            .wrapping_add(release);
        let rsp = self.read_value(at, width, true)?;
        let ss = self.read_value(at.wrapping_add(u64::from(width)), width, true)?;
        let ss = self.tables()?.stack_segment(ss as u16, new_cpl)?;
        enter_level(self.cpu(), cs, ss);
        self.set_gpr(RSP, rsp.wrapping_add(release), 8);
        self.check_flags()?;
        Ok(Next::Jump(rip))
    }

    fn iret(&mut self, width: u8) -> Result<Next, Abort> {
        self.tables()?;
        let regs = InterruptRegs {
            rip: self.emu.pc,
            rsp: self.gpr(RSP),
            rflags: self.rflags,
        };
        let m = &mut *self.m;
        let back = iret(&mut m.cpu, &mut m.mmu, &mut m.bus, regs, width)?;
        self.set_gpr(RSP, back.rsp, 8);
        unpack_live_rflags(self.emu, back.rflags);
        self.check_flags()?;
        Ok(Next::Jump(back.rip))
    }

    fn syscall(&mut self) -> Result<Next, Abort> {
        let msrs = &self.m.cpu.msrs;
        if (msrs.efer & efer::SCE) == 0 {
            return Err(Exception::invalid_opcode().into());
        }
        let (target, clear) = (msrs.lstar, msrs.sfmask);
        let selector = (msrs.star >> 32) as u16;
        let cpu = self.cpu();
        cpu.cs = SegmentCache::flat_64_code(selector & !3, 0);
        cpu.ss = SegmentCache::flat_64_data(selector.wrapping_add(8), 0);
        self.set_gpr(RCX, self.next_pc, 8);
        self.set_gpr(R11, self.rflags, 8);
        unpack_live_rflags(self.emu, self.rflags & !clear);
        Ok(Next::Jump(target))
    }

    fn sysret(&mut self, wide: bool) -> Result<Next, Abort> {
        /// Everything but `RF`, `VM` and the reserved bits.
        const LOADED: u64 = 0x003C_7FD7;
        let msrs = &self.m.cpu.msrs;
        if (msrs.efer & efer::SCE) == 0 {
            return Err(Exception::invalid_opcode().into());
        }
        let selector = (msrs.star >> 48) as u16;
        self.kernel_only()?;
        if !wide {
            return Err(Abort::Unsupported("SYSRET to compatibility mode"));
        }
        let target = self.gpr(RCX);
        if !is_canonical(target) {
            return Err(Exception::general_protection(0).into());
        }
        let flags = self.gpr(R11) & LOADED;
        let cpu = self.cpu();
        cpu.cs = SegmentCache::flat_64_code(selector.wrapping_add(16) | 3, 3);
        cpu.ss = SegmentCache::flat_64_data(selector.wrapping_add(8) | 3, 3);
        unpack_live_rflags(self.emu, flags);
        self.check_flags()?;
        Ok(Next::Jump(target))
    }

    /// `IA32_SYSENTER_CS`, unless it is null.
    fn sysenter_selector(&self) -> Result<u16, Abort> {
        let selector = self.m.cpu.msrs.sysenter_cs as u16 & !3;
        if selector == 0 {
            return Err(Exception::general_protection(0).into());
        }
        Ok(selector)
    }

    /// `SYSENTER`. The return address is the guest's own business.
    fn sysenter(&mut self) -> Result<Next, Abort> {
        let selector = self.sysenter_selector()?;
        let cpu = self.cpu();
        cpu.cs = SegmentCache::flat_64_code(selector, 0);
        cpu.ss = SegmentCache::flat_64_data(selector.wrapping_add(8), 0);
        let (target, stack) = (cpu.msrs.sysenter_eip, cpu.msrs.sysenter_esp);
        self.set_gpr(RSP, stack, 8);
        self.set_flag("IF", false);
        Ok(Next::Jump(target))
    }

    fn sysexit(&mut self, wide: bool) -> Result<Next, Abort> {
        let selector = self.sysenter_selector()?;
        self.kernel_only()?;
        if !wide {
            return Err(Abort::Unsupported("SYSEXIT to compatibility mode"));
        }
        let (target, stack) = (self.gpr(RDX), self.gpr(RCX));
        if !is_canonical(target) || !is_canonical(stack) {
            return Err(Exception::general_protection(0).into());
        }
        let cpu = self.cpu();
        cpu.cs = SegmentCache::flat_64_code(selector.wrapping_add(32) | 3, 3);
        cpu.ss = SegmentCache::flat_64_data(selector.wrapping_add(40) | 3, 3);
        self.set_gpr(RSP, stack, 8);
        Ok(Next::Jump(target))
    }

    // ── Port I/O and division ───────────────────────────────────────────────

    fn port(&mut self, port: Port) -> u16 {
        match port {
            Port::Immediate(number) => u16::from(number),
            Port::Dx => self.gpr(RDX) as u16,
        }
    }

    /// The privilege check of port I/O: `IOPL`, then the permission bitmap of
    /// the TSS (Intel SDM Vol. 1 19.5).
    fn check_port(&mut self, port: u16, width: u8) -> Result<(), Abort> {
        const BITMAP_BASE: u64 = 0x66;
        if self.io_privileged() {
            return Ok(());
        }
        let refused = Abort::from(Exception::general_protection(0));
        let tss = self.m.cpu.tr;
        let mut read_word = |offset: u64| -> Result<u16, Abort> {
            if offset + 1 > u64::from(tss.limit) {
                return Err(refused);
            }
            let mut raw = [0u8; 2];
            self.tables()?
                .read(tss.base.wrapping_add(offset), &mut raw, AccessType::Read)
                .map_err(|fault| Abort::from_access(fault, false, 0))?;
            Ok(u16::from_le_bytes(raw))
        };
        let bitmap = u64::from(read_word(BITMAP_BASE)?);
        let bits = read_word(bitmap + u64::from(port / 8))? >> (port % 8);
        if (bits & ((1 << width) - 1)) != 0 {
            return Err(refused);
        }
        Ok(())
    }

    fn write_port(&mut self, port: u16, width: u8, value: u64) {
        self.m.bus.write_pio(port, width, value);
        // The A20 gate is the keyboard controller's.
        if let Some(ps2) = self.m.bus.device::<Ps2Controller>(self.m.ps2) {
            self.m.cpu.a20_enabled = ps2.a20_enabled();
        }
    }

    /// One element of `INS` or `OUTS`, whose memory operand is at `pointer`.
    fn string_io(
        &mut self,
        width: u8,
        repeat: bool,
        narrow: bool,
        pointer: u8,
        transfer: impl FnOnce(&mut Self, u64, u16) -> Result<(), Abort>,
    ) -> Result<Next, Abort> {
        let address_width = if narrow || self.width != CodeWidth::Bits64 {
            4
        } else {
            8
        };
        let count = self.gpr(RCX) & mask(address_width);
        if repeat && count == 0 {
            return Ok(Next::FallThrough);
        }
        let port = self.gpr(RDX) as u16;
        self.check_port(port, width)?;
        let at = self.gpr(pointer) & mask(address_width);
        transfer(self, at, port)?;
        let step = u64::from(width);
        let moved = if (self.rflags & (1 << 10)) != 0 {
            at.wrapping_sub(step)
        } else {
            at.wrapping_add(step)
        };
        self.set_gpr(pointer, moved, address_width);
        if repeat {
            self.set_gpr(RCX, count - 1, address_width);
            if count > 1 {
                return Ok(Next::Again);
            }
        }
        Ok(Next::FallThrough)
    }

    /// `DIV` and `IDIV`, with `#DE` for a zero divisor or a quotient that does
    /// not fit. The flags, undefined after either, stay as they are.
    fn divide(
        &mut self,
        signed: bool,
        width: u8,
        source: &Operand,
        rex: bool,
    ) -> Result<(), Abort> {
        let divisor = match source {
            // `AH`, `CH`, `DH`, `BH`.
            Operand::Register(number @ 4..=7) if width == 1 && !rex => {
                (self.gpr(number - 4) >> 8) & 0xFF
            }
            _ => self.read_operand(source, width)?,
        };
        let bits = 8 * u32::from(width);
        let (low, high) = if width == 1 {
            let ax = self.gpr(RAX);
            (ax & 0xFF, (ax >> 8) & 0xFF)
        } else {
            (self.gpr(RAX) & mask(width), self.gpr(RDX) & mask(width))
        };
        let dividend = (u128::from(high) << bits) | u128::from(low);
        let divided = if signed {
            // Sign-extend from twice the operand width, and from the width.
            let dividend = ((dividend << (128 - 2 * bits)) as i128) >> (128 - 2 * bits);
            let divisor = i128::from(((divisor << (64 - bits)) as i64) >> (64 - bits));
            let limit = 1i128 << (bits - 1);
            dividend
                .checked_div(divisor)
                .filter(|quotient| (-limit..limit).contains(quotient))
                .map(|quotient| (quotient as u64, (dividend % divisor) as u64))
        } else {
            let divisor = u128::from(divisor);
            dividend
                .checked_div(divisor)
                .filter(|quotient| (quotient >> bits) == 0)
                .map(|quotient| (quotient as u64, (dividend % divisor) as u64))
        };
        let Some((quotient, remainder)) = divided else {
            return Err(Exception::without_code(vector::DIVIDE_ERROR).into());
        };
        if width == 1 {
            self.set_gpr(RAX, (quotient & 0xFF) | ((remainder & 0xFF) << 8), 2);
        } else {
            self.set_gpr(RAX, quotient, width);
            self.set_gpr(RDX, remainder, width);
        }
        Ok(())
    }
}
