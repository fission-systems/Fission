//! What a FLIRT reference points at, told by decoding the function.
//!
//! A module's reference gives only the byte offset of a 4-byte operand. The
//! bytes before it do not say what that operand is: `81 e8 fa 01 00 00` is
//! `sub eax, 0x1fa`, its `E8` is a ModRM byte and not a `call`, and
//! `83 3d <disp32> 00` is a RIP-relative `cmp` whose address is one byte past
//! where the displacement's end suggests. So the function is decoded from its
//! first byte, instruction by instruction, and a reference is read only when
//! its operand lies in one decoded instruction and has the shape a call, an
//! indirect call or a variable access has there. Anything else, including a
//! function the decoder stops in, is [`ReferenceSite::Unknown`].

use fission_sleigh::runtime::{
    DecodedFlowKind, DecodedInstruction, DecodedReferenceKind, RuntimeSleighFrontend,
};
use std::cell::OnceCell;

/// What the 4-byte operand of a reference is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReferenceSite {
    /// The `rel32` of a `call` / `jmp`, which lands on `target`.
    Call {
        target: u64,
    },
    /// The operand of `call [mem]` / `jmp [mem]`: the import slot it goes through.
    Indirect {
        slot: u64,
    },
    /// An address the instruction reads or writes (a variable).
    Data {
        address: u64,
    },
    Unknown,
}

struct Decoded {
    offset: usize,
    instruction: DecodedInstruction,
}

/// The decoded instructions of one function, produced on first use: most
/// functions have no module with a reference to check.
pub(super) struct FunctionSites<'a> {
    frontend: Option<&'a RuntimeSleighFrontend>,
    code: &'a [u8],
    start: u64,
    is_64bit: bool,
    decoded: OnceCell<Vec<Decoded>>,
}

impl<'a> FunctionSites<'a> {
    pub(super) fn new(
        frontend: Option<&'a RuntimeSleighFrontend>,
        code: &'a [u8],
        start: u64,
        is_64bit: bool,
    ) -> Self {
        Self {
            frontend,
            code,
            start,
            is_64bit,
            decoded: OnceCell::new(),
        }
    }

    fn instructions(&self) -> &[Decoded] {
        self.decoded.get_or_init(|| {
            let Some(frontend) = self.frontend else {
                return Vec::new();
            };
            let mut out = Vec::new();
            let mut offset = 0usize;
            while offset < self.code.len() {
                let address = self.start.wrapping_add(offset as u64);
                match frontend.decode_single_no_pcode(&self.code[offset..], address, None) {
                    Ok(instruction) if instruction.length > 0 => {
                        let length = instruction.length;
                        out.push(Decoded {
                            offset,
                            instruction,
                        });
                        offset += length;
                    }
                    _ => break,
                }
            }
            out
        })
    }

    /// What the operand that starts `offset` bytes into the function is.
    pub(super) fn classify(&self, offset: u32) -> ReferenceSite {
        let offset = offset as usize;
        let instructions = self.instructions();
        let Some(index) = instructions
            .partition_point(|d| d.offset <= offset)
            .checked_sub(1)
        else {
            return ReferenceSite::Unknown;
        };
        let decoded = &instructions[index];
        let instruction = &decoded.instruction;
        let length = instruction.length;
        let within = offset - decoded.offset;
        let Some(operand) = decoded
            .offset
            .checked_add(length)
            .filter(|end| {
                offset
                    .checked_add(4)
                    .is_some_and(|operand_end| operand_end <= *end)
            })
            .and_then(|_| instruction.bytes.get(within..within + 4))
        else {
            return ReferenceSite::Unknown;
        };
        let operand: [u8; 4] = operand.try_into().expect("four bytes");
        let next = self.start.wrapping_add((decoded.offset + length) as u64);
        let first = instruction.bytes.first().copied();
        let second = instruction.bytes.get(1).copied();

        match instruction.flow_kind {
            DecodedFlowKind::Call | DecodedFlowKind::Jump => {
                // `call rel32` / `jmp rel32`: five bytes, the operand after the opcode.
                if matches!(first, Some(0xe8 | 0xe9)) && length == 5 && within == 1 {
                    return instruction
                        .direct_target
                        .map_or(ReferenceSite::Unknown, |target| ReferenceSite::Call {
                            target,
                        });
                }
                // `call [mem]` / `jmp [mem]` with a 32-bit displacement and no registers.
                if first == Some(0xff)
                    && matches!(second, Some(0x15 | 0x25))
                    && length == 6
                    && within == 2
                {
                    let slot = if self.is_64bit {
                        next.wrapping_add(i32::from_le_bytes(operand) as i64 as u64)
                    } else {
                        u64::from(u32::from_le_bytes(operand))
                    };
                    return ReferenceSite::Indirect { slot };
                }
                ReferenceSite::Unknown
            }
            DecodedFlowKind::None => {
                // A variable: the decoder itself must say the instruction touches
                // the address the operand spells (relative to the instruction's
                // real end in 64-bit code, as written in 32-bit code).
                let (address, kind) = if self.is_64bit {
                    (
                        next.wrapping_add(i32::from_le_bytes(operand) as i64 as u64),
                        DecodedReferenceKind::RipRelativeAddress,
                    )
                } else {
                    (
                        u64::from(u32::from_le_bytes(operand)),
                        DecodedReferenceKind::MemoryAddress,
                    )
                };
                let touched = instruction.references.iter().any(|r| {
                    r.target == address
                        && (r.kind == kind
                            || (!self.is_64bit && r.kind == DecodedReferenceKind::ImmediateAddress))
                });
                if touched {
                    ReferenceSite::Data { address }
                } else {
                    ReferenceSite::Unknown
                }
            }
            _ => ReferenceSite::Unknown,
        }
    }
}
