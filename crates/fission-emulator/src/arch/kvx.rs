//! Concrete scalar KVX userop semantics.

/// Word counts on the low 32 bits of a 64-bit KVX general register.
///
/// Reference: Kalray kv3 V2 VLIW Core Architecture Manual, KETD-62,
/// sections 6.6.108 (CLZW) and 6.6.124 (CTZW), and Table 10.
/// The zero result for CLZW is also required by Kalray's Linux bitops
/// implementation of `fls`. CTZW's all-zero case remains unsupported
/// until its instruction-level contract has been independently checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WordCount {
    Leading,
    Trailing,
}

impl WordCount {
    pub(crate) fn from_userop(language: &str, name: &str) -> Option<Self> {
        if !matches!(language, "KVX:LE:64:kv3-1" | "KVX:LE:64:kv3-2") {
            return None;
        }
        match name {
            "kvx_clzw" => Some(Self::Leading),
            "kvx_ctzw" => Some(Self::Trailing),
            _ => None,
        }
    }

    pub(crate) fn evaluate(self, value: u64) -> Option<u64> {
        let word = value as u32;
        match self {
            Self::Leading => Some(u64::from(word.leading_zeros())),
            Self::Trailing if word != 0 => Some(u64::from(word.trailing_zeros())),
            Self::Trailing => None,
        }
    }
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
            }
        }
        assert_eq!(WordCount::Leading.evaluate(0), Some(32));
        assert_eq!(WordCount::Leading.evaluate(1 << 63), Some(32));
        assert_eq!(WordCount::Leading.evaluate(u64::MAX), Some(0));
        assert_eq!(WordCount::Trailing.evaluate(u64::MAX), Some(0));
        assert_eq!(WordCount::Trailing.evaluate(0), None);
        assert_eq!(WordCount::Trailing.evaluate(1 << 63), None);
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
