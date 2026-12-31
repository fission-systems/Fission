//! Decoder for the x86 instructions the system emulator executes itself.
//!
//! The SLEIGH p-code of a system instruction carries no privilege check, no
//! exception and no hidden processor state, so [`decode`] picks those
//! instructions out of the byte stream and `crate::system::step` runs them.
//! Everything else is [`Decoded::Ordinary`] and runs from its p-code. `DIV` and
//! `IDIV` are here too, because a divide error is an exception, and so are the
//! few instructions whose p-code gives another result than a processor: `BSF`,
//! `BSR` and hints are executed, the others refused.

/// General-purpose register operand or memory operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operand {
    Register(u8),
    Memory(MemoryOperand),
}

/// A memory operand before its address is computed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MemoryOperand {
    pub base: Option<u8>,
    /// Register number and scale.
    pub index: Option<(u8, u8)>,
    pub displacement: u64,
    /// Relative to the next instruction.
    pub rip_relative: bool,
    pub segment: Option<Segment>,
    /// 32-bit address size (`67h`).
    pub narrow: bool,
}

impl MemoryOperand {
    /// Whether the access is a stack reference, whose faults are `#SS`.
    pub(crate) fn uses_stack_segment(&self) -> bool {
        self.segment.is_none() && matches!(self.base, Some(4 | 5))
    }
}

/// The segment overrides that have a base in 64-bit mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Segment {
    Fs,
    Gs,
}

/// Where a port number comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Port {
    Immediate(u8),
    Dx,
}

/// A descriptor-table register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Table {
    Global,
    Interrupt,
}

/// A system instruction. Widths are in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SystemOp {
    /// `UD0`, `UD1`, `UD2`, an encoding 64-bit mode does not have, or an
    /// instruction whose feature CPUID does not report.
    Undefined,
    /// An instruction longer than 15 bytes.
    TooLong,
    /// Legal, but nothing here models it.
    Unsupported(&'static str),
    /// A hint that means nothing to this processor.
    Nop,
    Hlt,
    Cli,
    Sti,
    Clac,
    Stac,
    Clts,
    /// `INVD`, `WBINVD`: no cache is modelled, so only the privilege matters.
    CacheFlush,
    Cpuid,
    Rdtsc,
    Rdtscp,
    Rdpmc,
    Rdmsr,
    Wrmsr,
    Swapgs,
    Syscall,
    Sysenter,
    Sysexit {
        wide: bool,
    },
    Sysret {
        wide: bool,
    },
    Iret {
        width: u8,
    },
    RetFar {
        width: u8,
        release: u16,
    },
    CallFar {
        width: u8,
        target: MemoryOperand,
    },
    JumpFar {
        width: u8,
        target: MemoryOperand,
    },
    /// `JMP ptr16:32`, which 64-bit mode does not have.
    JumpFarTo {
        selector: u16,
        offset: u64,
    },
    /// `INT n` and `INT3`.
    Int(u8),
    Int1,
    Pushf {
        width: u8,
    },
    Popf {
        width: u8,
    },
    MovFromControl {
        control: u8,
        register: u8,
    },
    MovToControl {
        control: u8,
        register: u8,
    },
    MovFromDebug {
        debug: u8,
        register: u8,
    },
    MovToDebug {
        debug: u8,
        register: u8,
    },
    StoreTable {
        table: Table,
        target: MemoryOperand,
    },
    LoadTable {
        table: Table,
        source: MemoryOperand,
    },
    /// `SLDT` or `STR`.
    StoreSelector {
        task: bool,
        width: u8,
        target: Operand,
    },
    /// `LLDT` or `LTR`.
    LoadSelector {
        task: bool,
        source: Operand,
    },
    Smsw {
        width: u8,
        target: Operand,
    },
    Lmsw(Operand),
    Invlpg(MemoryOperand),
    /// `MOV Sreg, r/m16`; the register is numbered as in ModRM.
    LoadSegment {
        segment: u8,
        source: Operand,
    },
    /// `POP FS`, `POP GS`.
    PopSegment {
        segment: u8,
        width: u8,
    },
    /// `LSS`, `LFS`, `LGS`.
    LoadFarPointer {
        segment: u8,
        width: u8,
        register: u8,
        source: MemoryOperand,
    },
    In {
        width: u8,
        port: Port,
    },
    Out {
        width: u8,
        port: Port,
    },
    /// `INS`, one element at a time.
    InString {
        width: u8,
        repeat: bool,
        narrow: bool,
    },
    /// `OUTS`, one element at a time.
    OutString {
        width: u8,
        repeat: bool,
        narrow: bool,
        segment: Option<Segment>,
    },
    Divide {
        signed: bool,
        width: u8,
        source: Operand,
        /// Whether a REX prefix makes registers 4-7 `SPL`-`DIL`.
        rex: bool,
    },
    /// `BSF`, or `BSR` if `reverse`.
    BitScan {
        reverse: bool,
        width: u8,
        register: u8,
        source: Operand,
    },
}

/// What [`decode`] made of the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decoded {
    /// Not a system instruction.
    Ordinary,
    /// The bytes end before the instruction does.
    Truncated,
    System {
        op: SystemOp,
        len: u8,
    },
}

/// How the code is decoded: 64-bit mode, 32-bit protected mode with flat
/// segments, where some system instructions are not accepted, or 16-bit real
/// mode, where only those that need no segmentation are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CodeWidth {
    Bits64,
    /// Protected mode without paging and with flat segments: what a Multiboot
    /// loader enters a kernel in.
    Flat32,
    Real16,
}

/// The longest instruction the architecture allows.
pub(crate) const MAX_INSTRUCTION_LEN: usize = 15;

/// The instruction ended before the bytes did, or was too long.
enum Short {
    Truncated,
    TooLong,
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    width: CodeWidth,
    operand_16: bool,
    address_override: bool,
    lock: bool,
    /// The last of `F2h` and `F3h`.
    repeat: Option<u8>,
    segment: Option<Segment>,
    rex: Option<u8>,
}

impl Reader<'_> {
    /// The next byte, left to be read again. The only access to `bytes`: past
    /// the longest instruction there is no byte to wait for.
    fn peek(&self) -> Result<u8, Short> {
        if self.at >= MAX_INSTRUCTION_LEN {
            return Err(Short::TooLong);
        }
        self.bytes.get(self.at).copied().ok_or(Short::Truncated)
    }

    fn next(&mut self) -> Result<u8, Short> {
        let byte = self.peek()?;
        self.at += 1;
        Ok(byte)
    }

    fn little_endian(&mut self, len: usize) -> Result<u64, Short> {
        let mut value = 0;
        for shift in 0..len {
            value |= u64::from(self.next()?) << (8 * shift);
        }
        Ok(value)
    }

    /// Read the prefixes and return the first opcode byte.
    fn prefixes(&mut self) -> Result<u8, Short> {
        loop {
            let byte = self.next()?;
            match byte {
                0x66 => self.operand_16 = true,
                0x67 => self.address_override = true,
                0xF0 => self.lock = true,
                0xF2 | 0xF3 => self.repeat = Some(byte),
                0x64 if self.width == CodeWidth::Bits64 => self.segment = Some(Segment::Fs),
                0x65 if self.width == CodeWidth::Bits64 => self.segment = Some(Segment::Gs),
                // In 64-bit mode four of these have no effect. Outside it every
                // segment is at zero, so that none has.
                0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 => {}
                0x40..=0x4F if self.width == CodeWidth::Bits64 => {
                    self.rex = Some(byte);
                    continue;
                }
                _ => return Ok(byte),
            }
            // A REX prefix counts only directly before the opcode.
            self.rex = None;
        }
    }

    fn rex_bit(&self, bit: u8) -> bool {
        self.rex.is_some_and(|rex| (rex >> bit) & 1 != 0)
    }

    fn wide(&self) -> bool {
        self.rex_bit(3)
    }

    /// 2, 4 or 8 bytes.
    fn operand_width(&self) -> u8 {
        if self.wide() {
            8
        } else if self.operand_16 != (self.width == CodeWidth::Real16) {
            2
        } else {
            4
        }
    }

    /// The width of a stack operand: that of the mode unless `66h` makes it 2.
    fn stack_width(&self) -> u8 {
        if self.operand_16 && !self.wide() {
            2
        } else if self.width == CodeWidth::Bits64 {
            8
        } else {
            4
        }
    }

    /// The operand width of `IN`, `OUT`, `INS` and `OUTS`, which `REX.W` does
    /// not widen.
    fn port_width(&self, byte: bool) -> u8 {
        if byte { 1 } else { self.operand_width().min(4) }
    }

    fn modrm(&mut self) -> Result<ModRm, Short> {
        let byte = self.next()?;
        let mode = byte >> 6;
        let register = ((byte >> 3) & 7) | (u8::from(self.rex_bit(2)) << 3);
        let low = byte & 7;
        let high_base = u8::from(self.rex_bit(0)) << 3;
        // 16-bit addressing has other operand forms, which are not decoded.
        let sixteen = match self.width {
            CodeWidth::Bits64 => false,
            CodeWidth::Flat32 => self.address_override,
            CodeWidth::Real16 => true,
        };
        let operand = if mode == 3 {
            Some(Operand::Register(low | high_base))
        } else if sixteen {
            None
        } else {
            Some(Operand::Memory(self.memory(mode, low, high_base)?))
        };
        Ok(ModRm {
            operand,
            register,
            opcode: (byte >> 3) & 7,
        })
    }

    fn memory(&mut self, mode: u8, low: u8, high_base: u8) -> Result<MemoryOperand, Short> {
        let mut found = MemoryOperand {
            base: Some(low | high_base),
            index: None,
            displacement: 0,
            rip_relative: false,
            segment: self.segment,
            narrow: self.address_override,
        };
        let mut wide_displacement = mode == 2;
        if low == 4 {
            let sib = self.next()?;
            let index = ((sib >> 3) & 7) | (u8::from(self.rex_bit(1)) << 3);
            if index != 4 {
                found.index = Some((index, 1 << (sib >> 6)));
            }
            found.base = Some((sib & 7) | high_base);
            if (sib & 7) == 5 && mode == 0 {
                found.base = None;
                wide_displacement = true;
            }
        } else if low == 5 && mode == 0 {
            found.base = None;
            found.rip_relative = self.width == CodeWidth::Bits64;
            wide_displacement = true;
        }
        if mode == 1 {
            found.displacement = self.next()? as i8 as u64;
        } else if wide_displacement {
            found.displacement = self.little_endian(4)? as u32 as i32 as u64;
        }
        Ok(found)
    }
}

struct ModRm {
    /// `None` for a memory operand with a 16-bit address.
    operand: Option<Operand>,
    register: u8,
    /// The `/digit` of an opcode extension.
    opcode: u8,
}

impl ModRm {
    fn memory(&self) -> Option<MemoryOperand> {
        match self.operand {
            Some(Operand::Memory(memory)) => Some(memory),
            _ => None,
        }
    }
}

/// `BSF` (`0F BC`) and `BSR` (`0F BD`), whose opcode has been read. An `F3`
/// prefix changes nothing: CPUID reports neither `TZCNT` nor `LZCNT`.
fn bit_scan(reader: &mut Reader<'_>, reverse: bool) -> Result<SystemOp, Short> {
    let modrm = reader.modrm()?;
    Ok(match modrm.operand {
        Some(source) => SystemOp::BitScan {
            reverse,
            width: reader.operand_width(),
            register: modrm.register,
            source,
        },
        None => SystemOp::Unsupported("scanning the bits of memory at a 16-bit address"),
    })
}

/// `0F 19` to `0F 1E`: hints that do nothing on a processor without MPX, CET and
/// `CLDEMOTE`, and never access their operand. Their p-code does, or there is
/// none. `ENDBR32` and `ENDBR64`, which stand at every function of some guests,
/// have an empty one.
fn hint(reader: &mut Reader<'_>, opcode: u8) -> Result<Option<SystemOp>, Short> {
    if opcode == 0x1E && matches!(reader.peek()?, 0xFA | 0xFB) {
        return Ok(None);
    }
    Ok(Some(match reader.modrm()?.operand {
        Some(_) => SystemOp::Nop,
        None => SystemOp::Unsupported("a hint with an operand at a 16-bit address"),
    }))
}

/// Decode the instruction at the start of `bytes`.
pub(crate) fn decode(bytes: &[u8], width: CodeWidth) -> Decoded {
    let mut reader = Reader {
        bytes,
        at: 0,
        width,
        operand_16: false,
        address_override: false,
        lock: false,
        repeat: None,
        segment: None,
        rex: None,
    };
    let decoded = match width {
        CodeWidth::Bits64 => decode_64(&mut reader),
        CodeWidth::Flat32 | CodeWidth::Real16 => decode_legacy(&mut reader),
    };
    match decoded {
        Ok(None) => Decoded::Ordinary,
        Ok(Some(op)) => Decoded::System {
            // `LOCK` is valid only on a handful of memory read-modify-writes.
            op: if reader.lock { SystemOp::Undefined } else { op },
            len: reader.at as u8,
        },
        Err(Short::Truncated) => Decoded::Truncated,
        Err(Short::TooLong) => Decoded::System {
            op: SystemOp::TooLong,
            len: reader.at as u8,
        },
    }
}

/// Real mode and flat protected mode: what straight-line code needs, and in
/// protected mode the descriptor tables and interrupts of a kernel that stays
/// in ring 0. Whatever would load a segment that is not at zero, use the
/// real-mode interrupt table or change the mode is refused.
fn decode_legacy(reader: &mut Reader<'_>) -> Result<Option<SystemOp>, Short> {
    let opcode = reader.prefixes()?;
    let protected = reader.width == CodeWidth::Flat32;
    let op = match opcode {
        0x6C..=0x6F if protected && !reader.address_override => return one_byte(reader, opcode),
        0x9C | 0x9D | 0xCC | 0xCD | 0xCF | 0xF1 if protected => return one_byte(reader, opcode),
        0xCE if protected => SystemOp::Unsupported("INTO"),
        0xEA if protected => {
            let width = reader.operand_width();
            let offset = reader.little_endian(width.into())?;
            let selector = reader.little_endian(2)? as u16;
            SystemOp::JumpFarTo { selector, offset }
        }
        // Kernel code has no use for them, and their p-code was not compared
        // with a processor.
        0x06 | 0x0E | 0x16 | 0x1E if protected => {
            SystemOp::Unsupported("a segment register on the stack in 32-bit protected mode")
        }
        0xF4 | 0xFA | 0xFB | 0xE4..=0xE7 | 0xEC..=0xEF => return one_byte(reader, opcode),
        0xF6 | 0xF7 => {
            let modrm = reader.modrm()?;
            let Some(signed) = divide_kind(modrm.opcode) else {
                return Ok(None);
            };
            match modrm.operand {
                Some(source) => SystemOp::Divide {
                    signed,
                    width: if opcode == 0xF6 {
                        1
                    } else {
                        reader.operand_width()
                    },
                    source,
                    rex: false,
                },
                None => SystemOp::Unsupported("dividing by memory at a 16-bit address"),
            }
        }
        // In real mode loading zero keeps every segment where the rest of the
        // run needs it.
        0x8E => {
            let modrm = reader.modrm()?;
            match (modrm.opcode, modrm.operand) {
                (0 | 2..=5, Some(source)) => SystemOp::LoadSegment {
                    segment: modrm.opcode,
                    source,
                },
                (0 | 2..=5, None) => {
                    SystemOp::Unsupported("loading a segment from memory at a 16-bit address")
                }
                _ => SystemOp::Undefined,
            }
        }
        0x07 | 0x17 | 0x1F | 0x9A | 0xC4 | 0xC5 | 0xCA | 0xCB | 0xEA => {
            SystemOp::Unsupported("loading a segment from a far pointer or the stack")
        }
        0x62 | 0x9C | 0x9D | 0xCC..=0xCF | 0xD4 | 0xF1 | 0x6C..=0x6F => SystemOp::Unsupported(
            "interrupts in real mode, BOUND and AAM, and flags on the stack and string I/O with \
             16-bit addresses",
        ),
        0xFF => match reader.modrm()?.opcode {
            3 | 5 => SystemOp::Unsupported("a far transfer outside 64-bit mode"),
            _ => return Ok(None),
        },
        0xD9 if protected => return one_byte(reader, opcode),
        0x0F => match reader.next()? {
            0x01 if protected => match reader.modrm()? {
                ModRm {
                    operand: Some(Operand::Memory(source)),
                    opcode: opcode @ (2 | 3),
                    ..
                } if !reader.operand_16 => SystemOp::LoadTable {
                    table: if opcode == 2 {
                        Table::Global
                    } else {
                        Table::Interrupt
                    },
                    source,
                },
                _ => SystemOp::Unsupported("a system instruction outside 64-bit mode"),
            },
            opcode @ 0x19..=0x1E => return hint(reader, opcode),
            0x31 if protected => SystemOp::Rdtsc,
            0xA2 => SystemOp::Cpuid,
            opcode @ (0xBC | 0xBD) => bit_scan(reader, opcode == 0xBD)?,
            0x00..=0x03
            | 0x05..=0x09
            | 0x20..=0x23
            | 0x30..=0x35
            | 0xA1
            | 0xA9
            | 0xAA
            | 0xB2
            | 0xB4
            | 0xB5 => SystemOp::Unsupported("a system instruction outside 64-bit mode"),
            0x0B | 0xB9 | 0xFF => SystemOp::Undefined,
            _ => return Ok(None),
        },
        _ => return Ok(None),
    };
    Ok(Some(op))
}

fn decode_64(reader: &mut Reader<'_>) -> Result<Option<SystemOp>, Short> {
    let opcode = reader.prefixes()?;
    if opcode == 0x0F {
        two_byte(reader)
    } else {
        one_byte(reader, opcode)
    }
}

fn divide_kind(extension: u8) -> Option<bool> {
    match extension {
        6 => Some(false),
        7 => Some(true),
        _ => None,
    }
}

fn one_byte(reader: &mut Reader<'_>, opcode: u8) -> Result<Option<SystemOp>, Short> {
    let op = match opcode {
        // Encodings 64-bit mode does not have.
        0x06
        | 0x07
        | 0x0E
        | 0x16
        | 0x17
        | 0x1E
        | 0x1F
        | 0x27
        | 0x2F
        | 0x37
        | 0x3F
        | 0x60
        | 0x61
        | 0x82
        | 0x9A
        | 0xCE
        | 0xD4..=0xD6
        | 0xEA => SystemOp::Undefined,
        // VEX and EVEX need CR4.OSXSAVE, which cannot be set.
        0x62 | 0xC4 | 0xC5 => SystemOp::Undefined,
        0x6C | 0x6D => SystemOp::InString {
            width: reader.port_width(opcode == 0x6C),
            repeat: reader.repeat.is_some(),
            narrow: reader.address_override,
        },
        0x6E | 0x6F => SystemOp::OutString {
            width: reader.port_width(opcode == 0x6E),
            repeat: reader.repeat.is_some(),
            narrow: reader.address_override,
            segment: reader.segment,
        },
        0x8E => {
            let modrm = reader.modrm()?;
            match (modrm.opcode, modrm.operand) {
                (0 | 2..=5, Some(source)) => SystemOp::LoadSegment {
                    segment: modrm.opcode,
                    source,
                },
                _ => SystemOp::Undefined,
            }
        }
        0x9C => SystemOp::Pushf {
            width: reader.stack_width(),
        },
        0x9D => SystemOp::Popf {
            width: reader.stack_width(),
        },
        0xCA => SystemOp::RetFar {
            width: reader.operand_width(),
            release: reader.little_endian(2)? as u16,
        },
        0xCB => SystemOp::RetFar {
            width: reader.operand_width(),
            release: 0,
        },
        0xCC => SystemOp::Int(3),
        0xCD => SystemOp::Int(reader.next()?),
        0xCF => SystemOp::Iret {
            width: reader.operand_width(),
        },
        // Their p-code takes the integer quotient for a floating-point number
        // and leaves the condition codes alone.
        0xD9 => match reader.next()? {
            0xF5 | 0xF8 => SystemOp::Unsupported("FPREM and FPREM1"),
            _ => return Ok(None),
        },
        0xE4 | 0xE5 => SystemOp::In {
            width: reader.port_width(opcode == 0xE4),
            port: Port::Immediate(reader.next()?),
        },
        0xE6 | 0xE7 => SystemOp::Out {
            width: reader.port_width(opcode == 0xE6),
            port: Port::Immediate(reader.next()?),
        },
        0xEC | 0xED => SystemOp::In {
            width: reader.port_width(opcode == 0xEC),
            port: Port::Dx,
        },
        0xEE | 0xEF => SystemOp::Out {
            width: reader.port_width(opcode == 0xEE),
            port: Port::Dx,
        },
        0xF1 => SystemOp::Int1,
        0xF4 => SystemOp::Hlt,
        0xF6 | 0xF7 => {
            let modrm = reader.modrm()?;
            match (divide_kind(modrm.opcode), modrm.operand) {
                (Some(signed), Some(source)) => SystemOp::Divide {
                    signed,
                    width: if opcode == 0xF6 {
                        1
                    } else {
                        reader.operand_width()
                    },
                    source,
                    rex: reader.rex.is_some(),
                },
                _ => return Ok(None),
            }
        }
        0xFA => SystemOp::Cli,
        0xFB => SystemOp::Sti,
        0xFF => {
            let modrm = reader.modrm()?;
            let width = reader.operand_width();
            match (modrm.opcode, modrm.memory()) {
                (3, Some(target)) => SystemOp::CallFar { width, target },
                (5, Some(target)) => SystemOp::JumpFar { width, target },
                (3 | 5 | 7, _) => SystemOp::Undefined,
                _ => return Ok(None),
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(op))
}

fn two_byte(reader: &mut Reader<'_>) -> Result<Option<SystemOp>, Short> {
    let opcode = reader.next()?;
    let plain = !reader.operand_16 && reader.repeat.is_none();
    let op = match opcode {
        0x00 => {
            let modrm = reader.modrm()?;
            let Some(operand) = modrm.operand else {
                return Ok(None);
            };
            match modrm.opcode {
                0 | 1 => SystemOp::StoreSelector {
                    task: modrm.opcode == 1,
                    width: reader.operand_width(),
                    target: operand,
                },
                2 | 3 => SystemOp::LoadSelector {
                    task: modrm.opcode == 3,
                    source: operand,
                },
                4 | 5 => SystemOp::Unsupported("VERR and VERW"),
                _ => SystemOp::Undefined,
            }
        }
        0x01 => return group_7(reader, plain).map(Some),
        0x02 | 0x03 => {
            reader.modrm()?;
            SystemOp::Unsupported("LAR and LSL")
        }
        0x05 => SystemOp::Syscall,
        0x06 => SystemOp::Clts,
        0x07 => SystemOp::Sysret {
            wide: reader.wide(),
        },
        0x08 | 0x09 => SystemOp::CacheFlush,
        0x0B => SystemOp::Undefined,
        0x19..=0x1E => return hint(reader, opcode),
        0x34 => SystemOp::Sysenter,
        0x35 => SystemOp::Sysexit {
            wide: reader.wide(),
        },
        // GETSEC and RSM belong to features not reported.
        0x37 | 0xAA => SystemOp::Undefined,
        0xB9 | 0xFF => {
            reader.modrm()?;
            SystemOp::Undefined
        }
        0x20..=0x23 => {
            // `mod` is ignored: the operand is always a register.
            let byte = reader.next()?;
            let named = ((byte >> 3) & 7) | (u8::from(reader.rex_bit(2)) << 3);
            let register = (byte & 7) | (u8::from(reader.rex_bit(0)) << 3);
            match opcode {
                0x20 => SystemOp::MovFromControl {
                    control: named,
                    register,
                },
                0x21 => SystemOp::MovFromDebug {
                    debug: named,
                    register,
                },
                0x22 => SystemOp::MovToControl {
                    control: named,
                    register,
                },
                _ => SystemOp::MovToDebug {
                    debug: named,
                    register,
                },
            }
        }
        0x30 => SystemOp::Wrmsr,
        0x31 => SystemOp::Rdtsc,
        0x32 => SystemOp::Rdmsr,
        0x33 => SystemOp::Rdpmc,
        0x38 => {
            // INVEPT, INVVPID, INVPCID.
            if matches!(reader.next()?, 0x80..=0x82) && reader.operand_16 {
                reader.modrm()?;
                SystemOp::Undefined
            } else {
                return Ok(None);
            }
        }
        0xA1 | 0xA9 => SystemOp::PopSegment {
            segment: if opcode == 0xA1 { 4 } else { 5 },
            width: reader.stack_width(),
        },
        0xA2 => SystemOp::Cpuid,
        0xAE => {
            let modrm = reader.modrm()?;
            let undefined = if modrm.memory().is_some() {
                // XSAVE, XRSTOR and XSAVEOPT; with a prefix /6 is CLWB.
                plain && matches!(modrm.opcode, 4..=6)
            } else {
                // RDFSBASE, RDGSBASE, WRFSBASE, WRGSBASE.
                reader.repeat == Some(0xF3) && modrm.opcode < 4
            };
            if undefined {
                SystemOp::Undefined
            } else {
                return Ok(None);
            }
        }
        0xBC | 0xBD => bit_scan(reader, opcode == 0xBD)?,
        0xB2 | 0xB4 | 0xB5 => {
            let modrm = reader.modrm()?;
            match modrm.memory() {
                Some(source) => SystemOp::LoadFarPointer {
                    segment: match opcode {
                        0xB2 => 2,
                        0xB4 => 4,
                        _ => 5,
                    },
                    width: reader.operand_width(),
                    register: modrm.register,
                    source,
                },
                None => SystemOp::Undefined,
            }
        }
        // Its p-code takes the two registers for each other.
        0xD6 if reader.repeat == Some(0xF2) => SystemOp::Unsupported("MOVDQ2Q"),
        // XRSTORS, XSAVEC, XSAVES, the VMX pointers, RDRAND, RDSEED, RDPID.
        0xC7 => match reader.modrm()?.opcode {
            3..=7 => SystemOp::Undefined,
            _ => return Ok(None),
        },
        _ => return Ok(None),
    };
    Ok(Some(op))
}

/// `0F 01`: descriptor tables, `INVLPG`, and the fixed encodings behind them.
fn group_7(reader: &mut Reader<'_>, plain: bool) -> Result<SystemOp, Short> {
    let second = reader.peek()?;
    let modrm = reader.modrm()?;
    let Some(memory) = modrm.memory() else {
        let register = Operand::Register((second & 7) | (u8::from(reader.rex_bit(0)) << 3));
        return Ok(match second {
            0xCA if plain => SystemOp::Clac,
            0xCB if plain => SystemOp::Stac,
            0xE0..=0xE7 => SystemOp::Smsw {
                width: reader.operand_width(),
                target: register,
            },
            0xF0..=0xF7 => SystemOp::Lmsw(register),
            0xF8 => SystemOp::Swapgs,
            0xF9 => SystemOp::Rdtscp,
            _ => SystemOp::Undefined,
        });
    };
    Ok(match modrm.opcode {
        0 | 1 => SystemOp::StoreTable {
            table: if modrm.opcode == 0 {
                Table::Global
            } else {
                Table::Interrupt
            },
            target: memory,
        },
        2 | 3 => SystemOp::LoadTable {
            table: if modrm.opcode == 2 {
                Table::Global
            } else {
                Table::Interrupt
            },
            source: memory,
        },
        4 => SystemOp::Smsw {
            width: 2,
            target: Operand::Memory(memory),
        },
        6 => SystemOp::Lmsw(Operand::Memory(memory)),
        7 => SystemOp::Invlpg(memory),
        _ => SystemOp::Undefined,
    })
}

/// How an ordinary instruction reaches the stack, to tell `#SS` from `#GP` for
/// a non-canonical address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct StackUse {
    /// Pushes or pops at `RSP`.
    pub implicit: bool,
    /// Has a memory operand based on `RSP` or `RBP`.
    pub operand: bool,
}

/// [`StackUse`] of the legacy-encoded instruction at the start of `bytes`.
pub(crate) fn stack_use(bytes: &[u8]) -> StackUse {
    let mut reader = Reader {
        bytes,
        at: 0,
        width: CodeWidth::Bits64,
        operand_16: false,
        address_override: false,
        lock: false,
        repeat: None,
        segment: None,
        rex: None,
    };
    let mut found = StackUse::default();
    let mut classify = || -> Result<(), Short> {
        let opcode = reader.prefixes()?;
        let has_modrm = match opcode {
            0x0F => match reader.next()? {
                0x38 | 0x3A => {
                    reader.next()?;
                    true
                }
                0xA0 | 0xA8 => {
                    found.implicit = true;
                    false
                }
                0x05..=0x09
                | 0x0B
                | 0x30..=0x37
                | 0x77
                | 0x80..=0x8F
                | 0xA2
                | 0xAA
                | 0xC8..=0xCF => false,
                _ => true,
            },
            0x50..=0x5F | 0x68 | 0x6A | 0xC2 | 0xC3 | 0xC8 | 0xC9 | 0xE8 => {
                found.implicit = true;
                false
            }
            0x00..=0x3F => (opcode & 7) < 4,
            0x63
            | 0x69
            | 0x6B
            | 0x80..=0x8F
            | 0xC0
            | 0xC1
            | 0xC6
            | 0xC7
            | 0xD0..=0xD3
            | 0xD8..=0xDF
            | 0xF6
            | 0xF7
            | 0xFE
            | 0xFF => true,
            _ => false,
        };
        if has_modrm {
            let modrm = reader.modrm()?;
            found.implicit |= opcode == 0x8F || (opcode == 0xFF && matches!(modrm.opcode, 2 | 6));
            found.operand = modrm
                .memory()
                .is_some_and(|memory| memory.uses_stack_segment());
        }
        Ok(())
    };
    // Bytes that end early belong to no instruction that could have run.
    let _ = classify();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(bytes: &[u8]) -> (SystemOp, u8) {
        match decode(bytes, CodeWidth::Bits64) {
            Decoded::System { op, len } => (op, len),
            other => panic!("{bytes:02X?} decoded to {other:?}"),
        }
    }

    #[test]
    fn prefixes_and_operand_forms() {
        assert_eq!(op(&[0xCF]), (SystemOp::Iret { width: 4 }, 1));
        assert_eq!(op(&[0x48, 0xCF]), (SystemOp::Iret { width: 8 }, 2));
        assert_eq!(op(&[0x66, 0xCF]), (SystemOp::Iret { width: 2 }, 2));
        // A REX prefix that is not next to the opcode is ignored.
        assert_eq!(op(&[0x48, 0x66, 0xCF]), (SystemOp::Iret { width: 2 }, 3));
        // mov cr8, rax and mov r9, cr3
        assert_eq!(
            op(&[0x44, 0x0F, 0x22, 0xC0]),
            (
                SystemOp::MovToControl {
                    control: 8,
                    register: 0
                },
                4
            )
        );
        assert_eq!(
            op(&[0x41, 0x0F, 0x20, 0xD9]),
            (
                SystemOp::MovFromControl {
                    control: 3,
                    register: 9
                },
                4
            )
        );
        assert_eq!(op(&[0xF0, 0xF4]).0, SystemOp::Undefined, "LOCK HLT");
        assert_eq!(op(&[0x66; 16]).0, SystemOp::TooLong);
        assert_eq!(decode(&[0x90], CodeWidth::Bits64), Decoded::Ordinary);
        assert_eq!(decode(&[0x0F, 0x01], CodeWidth::Bits64), Decoded::Truncated);
    }

    /// `Truncated` asks for more bytes. With 15 there are none to give, and
    /// `0F 01` as the last two asked for them for ever.
    #[test]
    fn a_full_window_is_never_too_short() {
        for prefixes in 0..=MAX_INSTRUCTION_LEN {
            for pair in 0..=u16::MAX {
                let mut bytes = [0x66; MAX_INSTRUCTION_LEN];
                for (at, byte) in bytes.iter_mut().skip(prefixes).enumerate() {
                    *byte = pair.to_le_bytes().get(at).copied().unwrap_or(0);
                }
                for width in [CodeWidth::Bits64, CodeWidth::Flat32, CodeWidth::Real16] {
                    assert_ne!(decode(&bytes, width), Decoded::Truncated, "{bytes:02X?}");
                }
            }
        }
        let mut longest = [0x66; MAX_INSTRUCTION_LEN];
        longest[12..].copy_from_slice(&[0x0F, 0x01, 0xF8]);
        assert_eq!(op(&longest), (SystemOp::Swapgs, 15));
        longest[12..].copy_from_slice(&[0x66, 0x0F, 0x01]);
        assert_eq!(op(&longest), (SystemOp::TooLong, 15));
    }

    #[test]
    fn memory_operands() {
        let invlpg = |bytes: &[u8]| match op(bytes) {
            (SystemOp::Invlpg(memory), len) => (memory, usize::from(len) == bytes.len()),
            other => panic!("{other:?}"),
        };
        let plain = MemoryOperand {
            base: None,
            index: None,
            displacement: 0,
            rip_relative: false,
            segment: None,
            narrow: false,
        };
        // [rip-16]
        assert_eq!(
            invlpg(&[0x0F, 0x01, 0x3D, 0xF0, 0xFF, 0xFF, 0xFF]),
            (
                MemoryOperand {
                    displacement: -16i64 as u64,
                    rip_relative: true,
                    ..plain
                },
                true
            )
        );
        // gs:[r12 + r9*8 + 0x40]
        assert_eq!(
            invlpg(&[0x65, 0x43, 0x0F, 0x01, 0x7C, 0xCC, 0x40]),
            (
                MemoryOperand {
                    base: Some(12),
                    index: Some((9, 8)),
                    displacement: 0x40,
                    segment: Some(Segment::Gs),
                    ..plain
                },
                true
            )
        );
        // [0x200000], absolute through a SIB byte
        assert_eq!(
            invlpg(&[0x0F, 0x01, 0x3C, 0x25, 0, 0, 0x20, 0]),
            (
                MemoryOperand {
                    displacement: 0x20_0000,
                    ..plain
                },
                true
            )
        );
        // [r13]: r13 as a base always has a displacement
        assert_eq!(
            invlpg(&[0x41, 0x0F, 0x01, 0x7D, 0x00]),
            (
                MemoryOperand {
                    base: Some(13),
                    ..plain
                },
                true
            )
        );
    }

    #[test]
    fn hints_end_behind_their_operand() {
        // cldemote [rbx + rax*4 + 0x12345678]
        let hint = [0x0F, 0x1C, 0x84, 0x83, 0x78, 0x56, 0x34, 0x12];
        assert_eq!(op(&hint), (SystemOp::Nop, 8));
        let mut locked = vec![0xF0];
        locked.extend(hint);
        assert_eq!(op(&locked), (SystemOp::Undefined, 9));
        // ENDBR64 and the usual padding have no operand to look at.
        for bytes in [&[0xF3, 0x0F, 0x1E, 0xFA][..], &[0x0F, 0x1F, 0x03]] {
            assert_eq!(decode(bytes, CodeWidth::Bits64), Decoded::Ordinary);
        }
        // cldemote [ebx], and [bp + di] in real mode
        for (width, known) in [(CodeWidth::Flat32, true), (CodeWidth::Real16, false)] {
            let Decoded::System { op, .. } = decode(&[0x0F, 0x1C, 0x03], width) else {
                panic!("{width:?}");
            };
            assert_eq!(op == SystemOp::Nop, known, "{width:?}: {op:?}");
        }
    }

    #[test]
    fn unadvertised_instructions_are_undefined() {
        for bytes in [
            &[0x48, 0x0F, 0xAE, 0x23][..],   // xsave64 [rbx]
            &[0x48, 0x0F, 0xAE, 0x2B],       // xrstor64 [rbx]
            &[0x0F, 0x01, 0xD0],             // xgetbv
            &[0x0F, 0x01, 0xD1],             // xsetbv
            &[0xF3, 0x48, 0x0F, 0xAE, 0xC0], // rdfsbase rax
            &[0x66, 0x0F, 0x38, 0x82, 0x00], // invpcid rax, [rax]
            &[0x0F, 0x37],                   // getsec
            &[0x0F, 0x01, 0xC8],             // monitor
            &[0xC5, 0xF8, 0x77],             // vzeroupper
        ] {
            assert_eq!(op(bytes).0, SystemOp::Undefined, "{bytes:02X?}");
        }
        // FXSAVE, CLWB and FNINIT are not in that group.
        for bytes in [
            &[0x48, 0x0F, 0xAE, 0x03][..],
            &[0x66, 0x0F, 0xAE, 0x33],
            &[0xDB, 0xE3],
        ] {
            assert_eq!(decode(bytes, CodeWidth::Bits64), Decoded::Ordinary);
        }
    }

    #[test]
    fn real_mode_refuses_what_needs_segments_or_vectors() {
        for bytes in [&[0xCD, 0x10][..], &[0xEA, 0, 0, 0, 0], &[0x0F, 0x22, 0xC0]] {
            assert!(
                matches!(
                    decode(bytes, CodeWidth::Real16),
                    Decoded::System {
                        op: SystemOp::Unsupported(_),
                        ..
                    }
                ),
                "{bytes:02X?}"
            );
        }
        // 40h-4Fh are INC and DEC, not REX prefixes.
        assert_eq!(decode(&[0x40, 0xF4], CodeWidth::Real16), Decoded::Ordinary);
        assert_eq!(
            decode(&[0xEF], CodeWidth::Real16),
            Decoded::System {
                op: SystemOp::Out {
                    width: 2,
                    port: Port::Dx
                },
                len: 1
            }
        );
    }

    #[test]
    fn flat_protected_mode_decodes_32_bit_operands() {
        let op = |bytes: &[u8]| match decode(bytes, CodeWidth::Flat32) {
            Decoded::System { op, len } if usize::from(len) == bytes.len() => op,
            other => panic!("{bytes:02X?} decoded to {other:?}"),
        };
        let absolute = MemoryOperand {
            base: None,
            index: None,
            displacement: 0x10_0040,
            rip_relative: false,
            segment: None,
            narrow: false,
        };
        // div dword [0x100040], which is RIP-relative in 64-bit mode; an FS
        // override changes nothing while every segment is flat.
        for bytes in [
            &[0xF7, 0x35, 0x40, 0x00, 0x10, 0x00][..],
            &[0x64, 0xF7, 0x35, 0x40, 0x00, 0x10, 0x00],
        ] {
            assert_eq!(
                op(bytes),
                SystemOp::Divide {
                    signed: false,
                    width: 4,
                    source: Operand::Memory(absolute),
                    rex: false
                }
            );
        }
        assert_eq!(op(&[0x9C]), SystemOp::Pushf { width: 4 });
        assert_eq!(op(&[0x66, 0x9D]), SystemOp::Popf { width: 2 });
        assert_eq!(op(&[0xCD, 0x80]), SystemOp::Int(0x80));
        assert_eq!(op(&[0xCF]), SystemOp::Iret { width: 4 });
        assert_eq!(
            op(&[0xEA, 0x40, 0x00, 0x10, 0x00, 0x08, 0x00]), // jmp 8:0x100040
            SystemOp::JumpFarTo {
                selector: 8,
                offset: 0x10_0040
            }
        );
        assert_eq!(
            op(&[0x0F, 0x01, 0x1D, 0x40, 0x00, 0x10, 0x00]), // lidt [0x100040]
            SystemOp::LoadTable {
                table: Table::Interrupt,
                source: absolute
            }
        );
        // 48h is DEC EAX, not REX.W.
        assert_eq!(decode(&[0x48, 0x9C], CodeWidth::Flat32), Decoded::Ordinary);
        for bytes in [
            &[0x67, 0x8E, 0x1E, 0, 0][..],   // mov ds, [0] with a 16-bit address
            &[0x9A, 0, 0, 0, 0, 8, 0],       // call 8:0
            &[0x0F, 0x22, 0xC0],             // mov cr0, eax
            &[0x0F, 0x01, 0x05, 0, 0, 0, 0], // sgdt [0]
            &[0x66, 0x0F, 0x01, 0x15, 0, 0, 0, 0], // lgdt [0] with a 24-bit base
            &[0x0F, 0x01, 0xE0],             // smsw eax
            &[0x0F, 0x00, 0xD8],             // ltr ax
            &[0x0F, 0x30],                   // wrmsr
            &[0xCE],                         // into
            &[0x1E],                         // push ds
            &[0x67, 0xF7, 0x36, 0, 0],       // div dword [0] with a 16-bit address
            &[0x67, 0x6E],                   // outsb from SI
        ] {
            assert!(
                matches!(
                    decode(bytes, CodeWidth::Flat32),
                    Decoded::System {
                        op: SystemOp::Unsupported(_),
                        ..
                    }
                ),
                "{bytes:02X?}"
            );
        }
    }
}
