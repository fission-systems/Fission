//! Instruction bytes under construction, and the token fields written into them.

use crate::compiler::CompiledPatternBlock;

/// Bytes under construction. A set bit of `fixed` marks a bit some requirement
/// has decided; the others are still free and read as zero.
#[derive(Debug, Clone, Default)]
pub(super) struct Bits {
    bytes: Vec<u8>,
    fixed: Vec<u8>,
}

impl Bits {
    /// Fix the bits of `mask` at `offset` to those of `value`. False, with
    /// nothing changed, when a bit is already fixed the other way.
    pub(super) fn require(&mut self, offset: usize, mask: u8, value: u8) -> bool {
        if offset >= self.bytes.len() {
            self.bytes.resize(offset + 1, 0);
            self.fixed.resize(offset + 1, 0);
        }
        if (self.bytes[offset] ^ value) & mask & self.fixed[offset] != 0 {
            return false;
        }
        self.bytes[offset] |= value & mask;
        self.fixed[offset] |= mask;
        true
    }

    /// Require what the decoder compares for `block` at `base`. On failure some
    /// of the block may already be applied, so try alternatives on a clone.
    pub(super) fn require_block(&mut self, base: usize, block: &CompiledPatternBlock) -> bool {
        // A negative size is the pattern that never matches.
        let Ok(size) = usize::try_from(block.nonzero_size) else {
            return false;
        };
        let Ok(start) = usize::try_from(i64::from(block.offset) + base as i64) else {
            return false;
        };
        for index in 0..size {
            let (Some(mask), Some(value)) = (
                block.mask_words.get(index / 4),
                block.value_words.get(index / 4),
            ) else {
                return false;
            };
            let shift = 24 - 8 * (index % 4);
            if !self.require(start + index, (mask >> shift) as u8, (value >> shift) as u8) {
                return false;
            }
        }
        true
    }

    pub(super) fn is_fixed(&self, offset: usize, mask: u8) -> bool {
        self.fixed
            .get(offset)
            .is_some_and(|fixed| fixed & mask == mask)
    }

    pub(super) fn get(&self, offset: usize) -> u8 {
        self.bytes.get(offset).copied().unwrap_or(0)
    }

    pub(super) fn bytes(&self, len: usize) -> Vec<u8> {
        (0..len).map(|offset| self.get(offset)).collect()
    }

    /// A mask of the bits nothing has decided.
    pub(super) fn undecided(&self, len: usize) -> Vec<u8> {
        (0..len)
            .map(|offset| !self.fixed.get(offset).copied().unwrap_or(0))
            .collect()
    }
}

/// A token field as the `.sla` describes it. Bit `i` of its value is bit
/// `shift + i` of the integer assembled from `byte_start..=byte_end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Field {
    pub(super) big_endian: bool,
    pub(super) signed: bool,
    pub(super) bit_start: u32,
    pub(super) bit_end: u32,
    pub(super) byte_start: u32,
    pub(super) byte_end: u32,
    pub(super) shift: i32,
}

impl Field {
    pub(super) fn width(&self) -> u32 {
        self.bit_end
            .saturating_sub(self.bit_start)
            .saturating_add(1)
    }

    /// Where bit `bit` of the value is stored: the byte after the field's base,
    /// and the mask within it. `None` when the instruction does not store it.
    pub(super) fn position(&self, bit: u32) -> Option<(usize, u8)> {
        let assembled = i64::from(self.shift) + i64::from(bit);
        let size = i64::from(self.byte_end) - i64::from(self.byte_start) + 1;
        if assembled < 0 || assembled >= 8 * size {
            return None;
        }
        let index = (assembled / 8) as usize;
        let byte = if self.big_endian {
            self.byte_end as usize - index
        } else {
            self.byte_start as usize + index
        };
        Some((byte, 1 << (assembled % 8)))
    }

    /// Store `raw` at `base`. False when a bit conflicts, or a set bit of `raw`
    /// has nowhere to go.
    pub(super) fn write(&self, bits: &mut Bits, base: usize, raw: u64) -> bool {
        (0..self.width().min(64)).all(|bit| {
            let set = (raw >> bit) & 1 != 0;
            match self.position(bit) {
                Some((byte, mask)) => bits.require(base + byte, mask, if set { mask } else { 0 }),
                None => !set,
            }
        })
    }

    /// The value the decoder reads at `base`, with free bits as zero.
    pub(super) fn read(&self, bits: &Bits, base: usize) -> i64 {
        let width = self.width().min(64);
        let mut value = 0u64;
        for bit in 0..width {
            if let Some((byte, mask)) = self.position(bit) {
                if bits.get(base + byte) & mask != 0 {
                    value |= 1 << bit;
                }
            }
        }
        if self.signed && width < 64 && (value >> (width - 1)) & 1 != 0 {
            value |= u64::MAX << width;
        }
        value as i64
    }

    /// The bits that read back as `value`, or `None` outside the field's range.
    pub(super) fn raw_of(&self, value: i64) -> Option<u64> {
        let width = self.width();
        if width >= 64 {
            return Some(value as u64);
        }
        let (low, high) = if self.signed {
            (-(1i64 << (width - 1)), (1i64 << (width - 1)) - 1)
        } else {
            (0, ((1u64 << width) - 1) as i64)
        };
        (low..=high)
            .contains(&value)
            .then(|| value as u64 & ((1u64 << width) - 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn le(byte_start: u32, byte_end: u32, shift: i32, width: u32, signed: bool) -> Field {
        Field {
            big_endian: false,
            signed,
            bit_start: 0,
            bit_end: width - 1,
            byte_start,
            byte_end,
            shift,
        }
    }

    #[test]
    fn a_field_writes_its_bits_and_reads_them_back() {
        let funct3 = le(1, 1, 4, 3, false);
        let mut bits = Bits::default();
        assert!(funct3.write(&mut bits, 0, 0b101));
        assert_eq!(bits.bytes(4), [0, 0b0101_0000, 0, 0]);
        assert_eq!(funct3.read(&bits, 0), 5);

        let imm12 = le(2, 3, 4, 12, true);
        let mut bits = Bits::default();
        assert!(imm12.write(&mut bits, 0, imm12.raw_of(-2047).unwrap()));
        assert_eq!(bits.bytes(4), [0, 0, 0x10, 0x80]);
        assert_eq!(imm12.read(&bits, 0), -2047);
        assert_eq!(imm12.raw_of(2047), Some(2047));
        assert_eq!(imm12.raw_of(2048), None);
        assert_eq!(imm12.raw_of(-2049), None);
        assert_eq!(le(0, 7, 0, 64, false).raw_of(-1), Some(u64::MAX));
        assert_eq!(funct3.raw_of(-1), None);
    }

    #[test]
    fn conflicting_requirements_are_reported() {
        let mut bits = Bits::default();
        assert!(bits.require(0, 0x0f, 0x03));
        assert!(bits.require(0, 0xf0, 0xb0));
        assert!(!bits.require(0, 0x01, 0x00));
        assert_eq!(bits.bytes(1), [0xb3]);
    }

    #[test]
    fn a_big_endian_field_starts_at_the_last_byte() {
        let field = Field {
            big_endian: true,
            ..le(0, 1, 0, 9, false)
        };
        assert_eq!(field.position(0), Some((1, 0x01)));
        assert_eq!(field.position(8), Some((0, 0x01)));
    }

    #[test]
    fn bits_a_field_does_not_store_must_be_zero() {
        // Shift -1: bit 0 of the value is not in the instruction.
        let scaled = le(0, 0, -1, 9, false);
        assert_eq!(scaled.position(0), None);
        let mut bits = Bits::default();
        assert!(scaled.write(&mut bits, 0, 0x1fe));
        assert_eq!(bits.bytes(1), [0xff]);
        assert_eq!(scaled.read(&bits, 0), 0x1fe);
        assert!(!scaled.write(&mut Bits::default(), 0, 0x001));
    }

    #[test]
    fn a_pattern_block_fixes_the_bytes_the_decoder_compares() {
        // Six bytes from offset 1: a word and a half, first byte in the high bits.
        let block = CompiledPatternBlock {
            offset: 1,
            nonzero_size: 6,
            mask_words: vec![0xff00_000f, 0x00ff_0000],
            value_words: vec![0x1300_0005, 0x00a0_0000],
        };
        let mut bits = Bits::default();
        assert!(bits.require_block(2, &block));
        assert_eq!(bits.bytes(9), [0, 0, 0, 0x13, 0, 0, 0x05, 0, 0xa0]);
        assert!(bits.is_fixed(3, 0xff) && bits.is_fixed(6, 0x0f) && !bits.is_fixed(6, 0x10));
        assert_eq!(bits.get(8), 0xa0);

        let mut taken = Bits::default();
        assert!(taken.require(3, 0xff, 0x14));
        assert!(!taken.require_block(2, &block));

        let never = CompiledPatternBlock {
            offset: 0,
            nonzero_size: -1,
            mask_words: Vec::new(),
            value_words: Vec::new(),
        };
        assert!(!Bits::default().require_block(0, &never));
    }
}
