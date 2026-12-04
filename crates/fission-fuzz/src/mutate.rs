//! Byte-level and dictionary mutations, stacked AFL "havoc" style.
//!
//! Every choice comes from the caller's [`Rng`], so a mutation is a pure
//! function of (input, corpus, dictionary, RNG state).

use crate::rng::Rng;

const INTERESTING_8: [u8; 9] = [0x00, 0x01, 0x10, 0x20, 0x40, 0x64, 0x7F, 0x80, 0xFF];
const INTERESTING_16: [u16; 10] = [
    0x0000, 0x0080, 0x00FF, 0x0100, 0x0200, 0x03E8, 0x0400, 0x1000, 0x7FFF, 0x8000,
];
const INTERESTING_32: [u32; 8] = [
    0x0000_0000,
    0x0000_7FFF,
    0x0000_8000,
    0x0000_FFFF,
    0x0001_0000,
    0x7FFF_FFFF,
    0x8000_0000,
    0xFFFF_FFFF,
];
const ARITH_MAX: u8 = 35;

/// How many mutation kinds [`mutate_once`] chooses among.
const KINDS: u64 = 13;

/// Mutate `input` in place: a stack of 2^(1..=4) single mutations.
pub fn havoc(
    rng: &mut Rng,
    input: &mut Vec<u8>,
    max_len: usize,
    dictionary: &[Vec<u8>],
    corpus: &[Vec<u8>],
) {
    let stack = 1u32 << (1 + rng.below(4));
    for _ in 0..stack {
        mutate_once(rng, input, max_len, dictionary, corpus);
    }
    input.truncate(max_len);
}

fn mutate_once(
    rng: &mut Rng,
    input: &mut Vec<u8>,
    max_len: usize,
    dictionary: &[Vec<u8>],
    corpus: &[Vec<u8>],
) {
    if input.is_empty() {
        // Nothing to flip: grow first.
        let n = 1 + rng.below_usize(8);
        input.extend((0..n).map(|_| rng.byte()));
        return;
    }
    let len = input.len();
    match rng.below(KINDS) {
        0 => {
            let bit = rng.below_usize(len * 8);
            input[bit / 8] ^= 0x80 >> (bit % 8);
        }
        1 => {
            let at = rng.below_usize(len);
            input[at] = INTERESTING_8[rng.below_usize(INTERESTING_8.len())];
        }
        2 if len >= 2 => {
            let at = rng.below_usize(len - 1);
            let v = INTERESTING_16[rng.below_usize(INTERESTING_16.len())];
            let bytes = if rng.one_in(2) {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            input[at..at + 2].copy_from_slice(&bytes);
        }
        3 if len >= 4 => {
            let at = rng.below_usize(len - 3);
            let v = INTERESTING_32[rng.below_usize(INTERESTING_32.len())];
            let bytes = if rng.one_in(2) {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            input[at..at + 4].copy_from_slice(&bytes);
        }
        4 => {
            let at = rng.below_usize(len);
            let delta = 1 + rng.below(u64::from(ARITH_MAX)) as u8;
            input[at] = if rng.one_in(2) {
                input[at].wrapping_add(delta)
            } else {
                input[at].wrapping_sub(delta)
            };
        }
        5 => {
            let at = rng.below_usize(len);
            input[at] = rng.byte();
        }
        6 if len > 1 => {
            // Delete a block.
            let n = 1 + rng.below_usize(len.min(16) - 1).min(len - 1);
            let at = rng.below_usize(len - n + 1);
            input.drain(at..at + n);
        }
        7 if len < max_len => {
            // Insert a block: copied from the input, or one repeated byte.
            let n = (1 + rng.below_usize(16)).min(max_len - len);
            let at = rng.below_usize(len + 1);
            let block: Vec<u8> = if rng.one_in(2) {
                let from = rng.below_usize(len);
                (0..n).map(|i| input[(from + i) % len]).collect()
            } else {
                vec![rng.byte(); n]
            };
            input.splice(at..at, block);
        }
        8 if len > 1 => {
            // Overwrite with a block from elsewhere in the input.
            let n = 1 + rng.below_usize(len.min(16));
            let from = rng.below_usize(len - n + 1);
            let to = rng.below_usize(len - n + 1);
            input.copy_within(from..from + n, to);
        }
        9 | 10 if !dictionary.is_empty() => {
            let token = &dictionary[rng.below_usize(dictionary.len())];
            if token.is_empty() {
                return;
            }
            let at = rng.below_usize(len + 1);
            if rng.one_in(2) || at + token.len() > len {
                // Insert.
                if len + token.len() <= max_len {
                    input.splice(at..at, token.iter().copied());
                }
            } else {
                input[at..at + token.len()].copy_from_slice(token);
            }
        }
        11 | 12 if !corpus.is_empty() => {
            // Splice: this input's head, another entry's tail.
            let other = &corpus[rng.below_usize(corpus.len())];
            if other.len() < 2 {
                return;
            }
            let cut_self = rng.below_usize(len + 1);
            let cut_other = rng.below_usize(other.len());
            input.truncate(cut_self);
            input.extend_from_slice(&other[cut_other..]);
        }
        _ => {
            let at = rng.below_usize(len);
            input[at] = rng.byte();
        }
    }
}

/// Uniform random bytes, for the no-feedback baseline.
pub fn random_input(rng: &mut Rng, max_len: usize) -> Vec<u8> {
    let len = 1 + rng.below_usize(max_len.max(1));
    (0..len).map(|_| rng.byte()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn havoc_is_deterministic_and_respects_the_length_cap() {
        let dict = vec![b"FUZZ".to_vec()];
        let corpus = vec![b"hello world".to_vec()];
        let mut a = Rng::new(3);
        let mut b = Rng::new(3);
        for _ in 0..500 {
            let mut x = b"seed input".to_vec();
            let mut y = x.clone();
            havoc(&mut a, &mut x, 32, &dict, &corpus);
            havoc(&mut b, &mut y, 32, &dict, &corpus);
            assert_eq!(x, y);
            assert!(x.len() <= 32);
        }
    }

    #[test]
    fn an_empty_input_grows() {
        let mut rng = Rng::new(9);
        let mut x = Vec::new();
        havoc(&mut rng, &mut x, 64, &[], &[]);
        assert!(!x.is_empty());
    }
}
