//! A template and the only code that places operands with one.

use std::borrow::Cow;

use crate::runtime::{Base, Operand};

/// Bits `from..from + len` of an encoded value go to the word from bit `to`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitRun {
    pub from: u8,
    pub to: u8,
    pub len: u8,
}

/// Every `stride`th number from `min` to `max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub min: i64,
    pub max: i64,
    pub stride: u64,
}

/// How one operand becomes bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Field {
    /// A register, by name, placed as its number.
    Register {
        names: Cow<'static, [(&'static str, u32)]>,
        runs: Cow<'static, [BitRun]>,
    },
    /// An immediate, stored as `value - bias`, complemented when `invert`.
    Integer {
        domain: Cow<'static, [Range]>,
        bias: i64,
        signed: bool,
        invert: bool,
        runs: Cow<'static, [BitRun]>,
    },
    /// A target, stored as the signed `target - base(address)`.
    Address {
        base: Base,
        domain: Cow<'static, [Range]>,
        runs: Cow<'static, [BitRun]>,
    },
}

/// An instruction: the bits every operand leaves alone, and a field for each
/// operand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstructionTemplate {
    pub word: u32,
    pub fields: Cow<'static, [Field]>,
}

/// Why operands have no word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateError {
    OperandCount {
        expected: usize,
        got: usize,
    },
    /// The operand is not of the field's kind, is outside its domain or does
    /// not fit its bits.
    Operand {
        index: usize,
    },
}

impl std::fmt::Display for TemplateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OperandCount { expected, got } => {
                write!(f, "{got} operands, not {expected}")
            }
            Self::Operand { index } => write!(f, "operand {index} does not fit its field"),
        }
    }
}

impl std::error::Error for TemplateError {}

impl InstructionTemplate {
    /// The word for `operands` in an instruction at `address`.
    pub fn encode(&self, operands: &[Operand], address: u64) -> Result<u32, TemplateError> {
        if operands.len() != self.fields.len() {
            return Err(TemplateError::OperandCount {
                expected: self.fields.len(),
                got: operands.len(),
            });
        }
        self.fields.iter().zip(operands).enumerate().try_fold(
            self.word,
            |word, (index, (field, operand))| {
                field
                    .place(operand, address)
                    .map(|bits| word | bits)
                    .ok_or(TemplateError::Operand { index })
            },
        )
    }
}

impl Field {
    /// The operand's bits of the word, or `None` when the field refuses it.
    pub(super) fn place(&self, operand: &Operand, address: u64) -> Option<u32> {
        match (self, operand) {
            (Self::Register { names, runs }, Operand::Register(name)) => {
                let number = u64::from(names.iter().find(|(known, _)| known == name)?.1);
                if runs.is_empty() {
                    return (names.len() == 1).then_some(0);
                }
                let bits = scatter(runs, number);
                (gather(runs, bits) == number).then_some(bits)
            }
            (
                Self::Integer {
                    domain,
                    bias,
                    signed,
                    invert,
                    runs,
                },
                Operand::Immediate(value),
            ) => place_integer(domain, *bias, *signed, *invert, runs, *value),
            (Self::Address { base, domain, runs }, Operand::Address(target)) => {
                let displacement = target.wrapping_sub(base.of(address)) as i64;
                place_integer(domain, 0, true, false, runs, displacement)
            }
            _ => None,
        }
    }
}

/// The bits of `value - bias`, when `value` is in `domain` and reads back from
/// them.
fn place_integer(
    domain: &[Range],
    bias: i64,
    signed: bool,
    invert: bool,
    runs: &[BitRun],
    value: i64,
) -> Option<u32> {
    if !domain.iter().any(|range| range.contains(value)) {
        return None;
    }
    if runs.is_empty() {
        let only = matches!(domain, [range] if range.min == range.max);
        return only.then_some(0);
    }
    let covered = runs.iter().fold(0, |all, r| all | mask(r.len) << r.from);
    let flip = if invert { u64::MAX } else { 0 };
    let bits = scatter(runs, value.wrapping_sub(bias) as u64 ^ flip);
    let read = (gather(runs, bits) ^ flip) & covered;
    // Above the highest covered bit the value repeats it, or is zero.
    let shift = covered.leading_zeros();
    let read = if signed {
        ((read << shift) as i64) >> shift
    } else {
        read as i64
    };
    (read.wrapping_add(bias) == value).then_some(bits)
}

impl Range {
    /// How many numbers the range names.
    pub(super) fn count(&self) -> u64 {
        self.max.wrapping_sub(self.min) as u64 / self.stride + 1
    }

    /// The number at `index`, below [`Range::count`].
    pub(super) fn nth(&self, index: u64) -> i64 {
        self.min.wrapping_add((index * self.stride) as i64)
    }

    pub(super) fn contains(&self, value: i64) -> bool {
        value >= self.min
            && value <= self.max
            && (value.wrapping_sub(self.min) as u64).checked_rem(self.stride) == Some(0)
    }
}

fn mask(len: u8) -> u64 {
    (1 << len) - 1
}

/// The bits of `value` at the places `runs` name in the word.
fn scatter(runs: &[BitRun], value: u64) -> u32 {
    runs.iter().fold(0, |word, r| {
        word | (((value >> r.from) & mask(r.len)) as u32) << r.to
    })
}

/// The bits of a value the word holds; the others are zero.
pub(super) fn gather(runs: &[BitRun], word: u32) -> u64 {
    runs.iter().fold(0, |value, r| {
        value | (u64::from(word >> r.to) & mask(r.len)) << r.from
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn run(from: u8, to: u8, len: u8) -> BitRun {
        BitRun { from, to, len }
    }

    const fn range(min: i64, max: i64, stride: u64) -> Range {
        Range { min, max, stride }
    }

    fn reg(name: &str) -> Operand {
        Operand::Register(name.to_string())
    }

    fn imm(value: i64) -> Operand {
        Operand::Immediate(value)
    }

    fn integer(domain: Range, bias: i64, signed: bool, invert: bool, runs: &[BitRun]) -> Field {
        Field::Integer {
            domain: Cow::Owned(vec![domain]),
            bias,
            signed,
            invert,
            runs: Cow::Owned(runs.to_vec()),
        }
    }

    fn template(word: u32, fields: Vec<Field>) -> InstructionTemplate {
        InstructionTemplate {
            word,
            fields: Cow::Owned(fields),
        }
    }

    fn one(field: Field, operand: Operand) -> Result<u32, TemplateError> {
        template(0, vec![field]).encode(&[operand], 0x1000)
    }

    const REFUSED: Result<u32, TemplateError> = Err(TemplateError::Operand { index: 0 });

    #[test]
    fn register_names_go_to_their_bits() {
        const NAMES: &[(&str, u32)] = &[("r0", 0), ("r1", 1), ("r31", 31)];
        let at = |to| Field::Register {
            names: Cow::Borrowed(NAMES),
            runs: Cow::Owned(vec![run(0, to, 5)]),
        };
        let add = template(0x1000_0000, vec![at(0), at(5)]);
        assert_eq!(
            add.encode(&[reg("r1"), reg("r31")], 0),
            Ok(0x1000_0000 | 1 | 31 << 5)
        );
        for wrong in [reg("q7"), imm(1)] {
            assert_eq!(
                add.encode(&[reg("r0"), wrong], 0),
                Err(TemplateError::Operand { index: 1 })
            );
        }
    }

    #[test]
    fn a_value_off_the_stride_is_refused() {
        let field = || integer(range(0, 56, 8), 0, false, false, &[run(3, 10, 3)]);
        assert_eq!(one(field(), imm(16)), Ok(2 << 10));
        assert_eq!(one(field(), imm(4)), REFUSED);
        assert_eq!(one(field(), imm(64)), REFUSED);
        assert_eq!(one(field(), imm(-8)), REFUSED);
        assert_eq!(one(field(), reg("r0")), REFUSED);
    }

    #[test]
    fn a_negative_value_round_trips_a_signed_field() {
        let field = || integer(range(-8, 7, 1), 0, true, false, &[run(0, 0, 4)]);
        assert_eq!(one(field(), imm(-1)), Ok(0xf));
        assert_eq!(one(field(), imm(-8)), Ok(0x8));
        assert_eq!(one(field(), imm(7)), Ok(0x7));
        assert_eq!(one(field(), imm(8)), REFUSED);
    }

    #[test]
    fn a_biased_field_stores_the_difference() {
        let field = || integer(range(1, 32, 1), 1, false, false, &[run(0, 0, 5)]);
        assert_eq!(one(field(), imm(1)), Ok(0));
        assert_eq!(one(field(), imm(32)), Ok(31));
        assert_eq!(one(field(), imm(0)), REFUSED);
    }

    #[test]
    fn an_inverted_field_stores_the_complement() {
        let field = || integer(range(0, 15, 1), 0, false, true, &[run(0, 0, 4)]);
        assert_eq!(one(field(), imm(5)), Ok(0b1010));
        assert_eq!(one(field(), imm(0)), Ok(0b1111));
    }

    #[test]
    fn a_field_split_into_runs_is_reassembled() {
        let field = || {
            integer(
                range(0, 0xff, 1),
                0,
                false,
                false,
                &[run(0, 20, 4), run(4, 0, 4)],
            )
        };
        assert_eq!(one(field(), imm(0xa5)), Ok(0x5 << 20 | 0xa));
    }

    #[test]
    fn a_value_the_runs_cannot_hold_is_refused() {
        let field = integer(range(0, 31, 1), 0, false, false, &[run(0, 0, 4)]);
        assert_eq!(one(field, imm(16)), REFUSED);
    }

    #[test]
    fn a_field_with_no_bits_takes_its_one_value() {
        let field = || integer(range(3, 3, 1), 0, false, false, &[]);
        assert_eq!(one(field(), imm(3)), Ok(0));
        assert_eq!(one(field(), imm(4)), REFUSED);
        // Two values and no bits to tell them apart.
        let two = integer(range(3, 4, 1), 0, false, false, &[]);
        assert_eq!(one(two, imm(3)), REFUSED);
    }

    fn address_field(base: Base) -> InstructionTemplate {
        template(
            0,
            vec![Field::Address {
                base,
                domain: Cow::Owned(vec![range(-0x10_0000, 0xf_f000, 0x1000)]),
                runs: Cow::Owned(vec![run(12, 0, 9)]),
            }],
        )
    }

    #[test]
    fn a_page_address_is_the_difference_of_pages() {
        let adrp = address_field(Base::Page);
        let at = |target| adrp.encode(&[Operand::Address(target)], 0x3abc);
        assert_eq!(at(0x5000), Ok(2));
        assert_eq!(at(0x1000), Ok(0x1fe));
        assert_eq!(at(0x5001), REFUSED);
    }

    #[test]
    fn an_address_difference_wraps() {
        let branch = address_field(Base::Instruction);
        assert_eq!(
            branch.encode(&[Operand::Address(0u64.wrapping_sub(0x1000))], 0),
            Ok(0x1ff)
        );
        assert_eq!(branch.encode(&[imm(0x1000)], 0), REFUSED);
    }

    #[test]
    fn a_wrong_operand_count_is_refused() {
        assert_eq!(
            template(0, Vec::new()).encode(&[imm(1)], 0),
            Err(TemplateError::OperandCount {
                expected: 0,
                got: 1
            })
        );
        assert_eq!(template(7, Vec::new()).encode(&[], 0), Ok(7));
    }
}
