//! A seeded generator, so a case can be rebuilt from `(seed, case id)` alone.
//!
//! The same SplitMix64 and per-case derivation as the native differential
//! (`crates/fission-emulator/tests/native_differential/rng.rs`): a case's
//! bytes depend on the seed, the ISA and its index only, so a longer nightly
//! run replays every case a pull request ran.

/// SplitMix64: small, fast, and every output depends on the whole seed.
#[derive(Clone)]
pub struct Rng(u64);

impl Rng {
    /// A generator for one case, independent of how many cases ran before it.
    pub fn for_case(seed: u64, id: &str, index: u64) -> Self {
        let mut h = seed ^ 0x9E37_79B9_7F4A_7C15;
        for byte in id.bytes() {
            h = (h ^ u64::from(byte)).wrapping_mul(0x0100_0000_01B3);
        }
        let mut rng = Self(h ^ index.wrapping_mul(0xD1B5_4A32_D192_ED03));
        rng.next_u64();
        rng
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Rng;

    /// A case's bytes depend on its index alone, not on the cases before it:
    /// what lets a pull-request run be a prefix of the nightly run.
    #[test]
    fn a_case_does_not_depend_on_the_cases_before_it() {
        let bytes = |index| {
            let mut out = [0u8; 15];
            Rng::for_case(7, "x86_64", index).fill(&mut out);
            out
        };
        let first: Vec<_> = (0..4).map(bytes).collect();
        let again: Vec<_> = (0..4)
            .rev()
            .map(bytes)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        assert_eq!(first, again);
        assert_ne!(first[0], first[1]);
        let mut other = [0u8; 15];
        Rng::for_case(7, "i386", 0).fill(&mut other);
        assert_ne!(first[0], other, "the ISA name is part of the case");
    }
}
