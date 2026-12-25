//! What a relocation's field in an instruction refers to.

use super::*;
use crate::loader::types::{RelocationOperand, RelocationOperandKind};

/// The instruction sets whose relocations are described.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Isa {
    I386,
    X86_64,
    RiscV32,
    RiscV64,
    PowerPc32,
}

impl Isa {
    /// The class and the language must agree: an x32 object is `ELF32` with a
    /// 64-bit language and x86-64 relocation numbers.
    fn of(format: &str, language: &str) -> Option<Self> {
        Some(match format {
            "ELF32" if language.starts_with("x86:LE:32") => Self::I386,
            "ELF32" if language.starts_with("RISCV:LE:32") => Self::RiscV32,
            "ELF32" if language.starts_with("PowerPC:BE:32") => Self::PowerPc32,
            "ELF64" if language.starts_with("x86:LE:64") => Self::X86_64,
            "ELF64" if language.starts_with("RISCV:LE:64") => Self::RiscV64,
            _ => return None,
        })
    }
}

/// The operand kind of a relocation type and the width of the field, for the
/// types whose field an instruction reads as data. The width is zero where the
/// value of the field says nothing. Branch relocations are not listed: call
/// targets are named from the relocation symbols.
fn operand_kind(isa: Isa, r_type: u32) -> Option<(RelocationOperandKind, usize)> {
    use RelocationOperandKind::{
        Absolute, GotBase, GotRelative, GotSlot, PcRelative, ThreadAccess, ThreadOffset,
        UnappliedLow,
    };
    Some(match isa {
        Isa::X86_64 => match r_type {
            R_X86_64_64 => (Absolute, 8),
            R_X86_64_32 | R_X86_64_32S => (Absolute, 4),
            R_X86_64_PC32 => (PcRelative, 4),
            R_X86_64_GOT32 | R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX => {
                (GotSlot, 4)
            }
            R_X86_64_TPOFF32 => (ThreadOffset, 4),
            R_X86_64_TPOFF64 => (ThreadOffset, 8),
            _ => return None,
        },
        Isa::I386 => match r_type {
            R_386_32 => (Absolute, 4),
            R_386_GOTOFF => (GotRelative, 4),
            // An initial-exec access reads the variable's offset from the
            // thread pointer out of its GOT slot.
            R_386_GOT32 | R_386_GOT32X | R_386_TLS_GOTIE => (GotSlot, 4),
            R_386_TLS_LE => (ThreadOffset, 4),
            R_386_GOTPC => (GotBase, 4),
            _ => return None,
        },
        // The loader applies no RV32 relocation.
        Isa::RiscV32 | Isa::RiscV64 => match r_type {
            R_RISCV_LO12_I | R_RISCV_LO12_S if isa == Isa::RiscV32 => (UnappliedLow, 0),
            R_RISCV_TPREL_LO12_I | R_RISCV_TPREL_LO12_S => (ThreadAccess, 0),
            _ => return None,
        },
        Isa::PowerPc32 => match r_type {
            R_PPC_TPREL16_LO => (ThreadAccess, 0),
            _ => return None,
        },
    })
}

/// [`LoadedBinary::relocation_operands`].
pub(crate) fn relocation_operands(
    binary: &LoadedBinary,
) -> impl Iterator<Item = (u64, RelocationOperand)> + '_ {
    let inner = binary.inner();
    let isa = binary
        .sleigh_language_id()
        .and_then(|language| Isa::of(&inner.format, language));
    // `e_type`, in either byte order.
    let linked = !matches!(
        inner.data.as_slice().get(16..18),
        Some([1, 0]) | Some([0, 1])
    );
    let code: Vec<&SectionInfo> = inner
        .sections
        .iter()
        .filter(|section| section.is_executable)
        .collect();
    inner.relocations.iter().filter_map(move |relocation| {
        let (kind, width) = operand_kind(isa?, relocation.r_type)?;
        // A linked image has applied every field. A linked i386 one also keeps
        // `SHT_REL` addends in fields that now hold the result, so only what
        // needs no addend, or had it recovered, is usable.
        let unusable = linked
            && (kind == RelocationOperandKind::UnappliedLow
                || (isa == Some(Isa::I386)
                    && matches!(
                        kind,
                        RelocationOperandKind::Absolute | RelocationOperandKind::GotRelative
                    )));
        if unusable {
            return None;
        }
        let (section, offset) = code.iter().find_map(|section| {
            let offset = relocation.address.checked_sub(section.virtual_address)?;
            (offset < section.file_size).then_some((section, offset))
        })?;
        let start = usize::try_from(section.file_offset.checked_add(offset)?).ok()?;
        let bytes = inner
            .data
            .as_slice()
            .get(start..start.checked_add(width)?)?;
        let value = match *bytes {
            [] => 0,
            [a, b, c, d] => i64::from(i32::from_le_bytes([a, b, c, d])),
            _ => i64::from_le_bytes(bytes.try_into().ok()?),
        };
        Some((
            relocation.address,
            RelocationOperand {
                kind,
                addend: relocation.addend,
                value,
            },
        ))
    })
}
