//! Concrete scalar KVX userop semantics.

use crate::core::Emulator;
use crate::pcode::eval::Evaluator;
use fission_pcode_ir::ir::PcodeOp;

/// Word counts on the low 32 bits of a 64-bit KVX general register.
///
/// Reference: Kalray kv3 V2 VLIW Core Architecture Manual, KETD-62,
/// sections 6.6.101 (CBSW), 6.6.108 (CLZW), 6.6.124 (CTZW), and Table 10.
/// Kalray's Linux bitops implementation uses CBSW for 32-bit Hamming weight:
/// https://lkml.iu.edu/2407.2/05412.html
/// The zero result for CLZW is also required by Kalray's Linux bitops
/// implementation of `fls`. CTZW's all-zero case remains unsupported
/// until its instruction-level contract has been independently checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WordCount {
    Leading,
    Trailing,
    SetBits,
}

impl WordCount {
    pub(crate) fn from_userop(language: &str, name: &str) -> Option<Self> {
        if !matches!(language, "KVX:LE:64:kv3-1" | "KVX:LE:64:kv3-2") {
            return None;
        }
        match name {
            "kvx_clzw" => Some(Self::Leading),
            "kvx_ctzw" => Some(Self::Trailing),
            "kvx_cbsw" => Some(Self::SetBits),
            _ => None,
        }
    }

    pub(crate) fn evaluate(self, value: u64) -> Option<u64> {
        let word = value as u32;
        match self {
            Self::Leading => Some(u64::from(word.leading_zeros())),
            Self::Trailing if word != 0 => Some(u64::from(word.trailing_zeros())),
            Self::Trailing => None,
            Self::SetBits => Some(u64::from(word.count_ones())),
        }
    }
}

/// Attempt to answer a recognized KVX scalar userop before OS dispatch.
///
/// Return true for recognized names even if the operands are unsupported,
/// so the caller applies the unanswered policy rather than falling through.
pub(crate) fn answer_word_count(emu: &mut Emulator, name: &str, op: &PcodeOp) -> bool {
    let Some(count) = WordCount::from_userop(emu.arch.name, name) else {
        return false;
    };
    if let Some(value) = read_word_operand(emu, op).and_then(|value| count.evaluate(value)) {
        emu.callother_result = value;
    } else {
        emu.note_unanswered_userop(name);
    }
    true
}

fn read_word_operand(emu: &mut Emulator, op: &PcodeOp) -> Option<u64> {
    let [_, arg] = op.inputs.as_slice() else {
        return None;
    };
    // Both pinned KVX specs pass a 64-bit register to an 8-byte temporary.
    // Read it explicitly: the generic argument collection substitutes zero
    // on read failure, which is not an answer.
    let eight_bytes = op.output.as_ref()?.size == 8 && arg.size == 8;
    let register = !arg.is_constant && arg.space_id == emu.state.register_space();
    if !(eight_bytes && register) {
        return None;
    }
    Evaluator::concrete(&mut emu.state, &mut emu.solver)
        .read_varnode_u64(arg)
        .ok()
}

#[cfg(test)]
mod tests {
    use super::WordCount;

    #[test]
    fn kvx_scalar_word_count_matches_bit_scan() {
        for bit in 0..32 {
            let word = 1u64 << bit;
            for upper in [0, 0xFEDC_BA98_0000_0000, 0xFFFF_FFFF_0000_0000] {
                let value = upper | word;
                assert_eq!(WordCount::Leading.evaluate(value), Some(31 - bit));
                assert_eq!(WordCount::Trailing.evaluate(value), Some(bit));
                assert_eq!(WordCount::SetBits.evaluate(value), Some(1));
            }
        }
        assert_eq!(WordCount::Leading.evaluate(0), Some(32));
        assert_eq!(WordCount::Leading.evaluate(1 << 63), Some(32));
        assert_eq!(WordCount::Leading.evaluate(u64::MAX), Some(0));
        assert_eq!(WordCount::Trailing.evaluate(u64::MAX), Some(0));
        assert_eq!(WordCount::Trailing.evaluate(0), None);
        assert_eq!(WordCount::Trailing.evaluate(1 << 63), None);
        assert_eq!(WordCount::SetBits.evaluate(0), Some(0));
        assert_eq!(WordCount::SetBits.evaluate(1 << 63), Some(0));
        assert_eq!(WordCount::SetBits.evaluate(u64::MAX), Some(32));
        assert_eq!(WordCount::SetBits.evaluate(0xFFFF_FFFF_AAAA_5555), Some(16));
    }

    #[test]
    fn kvx_scalar_word_count_is_language_scoped() {
        for language in ["KVX:LE:64:kv3-1", "KVX:LE:64:kv3-2"] {
            assert_eq!(
                WordCount::from_userop(language, "kvx_clzw"),
                Some(WordCount::Leading)
            );
            assert_eq!(
                WordCount::from_userop(language, "kvx_ctzw"),
                Some(WordCount::Trailing)
            );
            assert_eq!(
                WordCount::from_userop(language, "kvx_cbsw"),
                Some(WordCount::SetBits)
            );
            assert_eq!(WordCount::from_userop(language, "kvx_clzwp"), None);
        }
        assert_eq!(
            WordCount::from_userop("x86:LE:64:default", "kvx_clzw"),
            None
        );
        assert_eq!(
            WordCount::from_userop("KVX:LE:64:unknown", "kvx_ctzw"),
            None
        );
    }
}
