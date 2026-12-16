//! A bounds-checked LZMA (LZMA1) decoder.
//!
//! Written for UPX's `M_LZMA` streams, which carry no `.lzma` file header:
//! the literal/position parameters come from a two-byte UPX prefix and the
//! decoded size from UPX's own block header. The dictionary is the output
//! itself (UPX decompresses a whole block into one buffer), so a distance is
//! valid exactly when it points inside what has been produced so far.
//!
//! The decoder stops when it has produced `out_len` bytes or when it meets an
//! end-of-payload marker, whichever comes first; the caller decides whether a
//! short result is an error.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzmaProps {
    /// Literal context bits (0..=8).
    pub lc: u32,
    /// Literal position bits (0..=4).
    pub lp: u32,
    /// Position bits (0..=4).
    pub pb: u32,
}

impl LzmaProps {
    /// The classic one-byte encoding `(pb * 5 + lp) * 9 + lc`.
    pub fn from_byte(b: u8) -> Option<Self> {
        let b = u32::from(b);
        if b >= 9 * 5 * 5 {
            return None;
        }
        Some(Self {
            lc: b % 9,
            lp: (b / 9) % 5,
            pb: b / 45,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LzmaError {
    BadProperties,
    InputOverrun,
    /// The range coder's first byte must be zero.
    BadRangeCoderStart,
    LookBehindOverrun,
    ShortOutput {
        produced: usize,
        expected: usize,
    },
}

impl fmt::Display for LzmaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadProperties => write!(f, "LZMA properties out of range"),
            Self::InputOverrun => write!(f, "LZMA stream reads past its input"),
            Self::BadRangeCoderStart => write!(f, "LZMA range coder does not start with 0"),
            Self::LookBehindOverrun => write!(f, "LZMA distance before output start"),
            Self::ShortOutput { produced, expected } => write!(
                f,
                "LZMA stream ended after {produced} of {expected} declared bytes"
            ),
        }
    }
}

impl std::error::Error for LzmaError {}

const PROB_INIT: u16 = 1 << 10;
const NUM_MOVE_BITS: u32 = 5;
const TOP: u32 = 1 << 24;
const NUM_STATES: usize = 12;
const POS_STATES_MAX: usize = 1 << 4;
const END_POS_MODEL_INDEX: u32 = 14;
const NUM_FULL_DISTANCES: usize = 1 << (END_POS_MODEL_INDEX >> 1);
const NUM_ALIGN_BITS: u32 = 4;
const MATCH_MIN_LEN: usize = 2;

pub struct RangeDecoder<'a> {
    src: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    pub fn new(src: &'a [u8]) -> Result<Self, LzmaError> {
        if src.len() < 5 {
            return Err(LzmaError::InputOverrun);
        }
        if src[0] != 0 {
            return Err(LzmaError::BadRangeCoderStart);
        }
        let code = u32::from_be_bytes([src[1], src[2], src[3], src[4]]);
        Ok(Self {
            src,
            pos: 5,
            range: u32::MAX,
            code,
        })
    }

    fn normalize(&mut self) -> Result<(), LzmaError> {
        if self.range < TOP {
            let b = *self.src.get(self.pos).ok_or(LzmaError::InputOverrun)?;
            self.pos += 1;
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(b);
        }
        Ok(())
    }

    fn bit(&mut self, prob: &mut u16) -> Result<u32, LzmaError> {
        let bound = (self.range >> 11) * u32::from(*prob);
        let bit = if self.code < bound {
            self.range = bound;
            *prob += ((1 << 11) - *prob) >> NUM_MOVE_BITS;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *prob -= *prob >> NUM_MOVE_BITS;
            1
        };
        self.normalize()?;
        Ok(bit)
    }

    fn direct_bits(&mut self, count: u32) -> Result<u32, LzmaError> {
        let mut res = 0u32;
        for _ in 0..count {
            self.range >>= 1;
            let bit = u32::from(self.code >= self.range);
            if bit == 1 {
                self.code -= self.range;
            }
            res = (res << 1) | bit;
            self.normalize()?;
        }
        Ok(res)
    }

    fn tree(&mut self, probs: &mut [u16], num_bits: u32) -> Result<u32, LzmaError> {
        let mut m = 1usize;
        for _ in 0..num_bits {
            m = (m << 1) | self.bit(&mut probs[m])? as usize;
        }
        Ok((m - (1 << num_bits)) as u32)
    }

    fn reverse_tree(&mut self, probs: &mut [u16], num_bits: u32) -> Result<u32, LzmaError> {
        let mut m = 1usize;
        let mut sym = 0u32;
        for i in 0..num_bits {
            let bit = self.bit(&mut probs[m])?;
            m = (m << 1) | bit as usize;
            sym |= bit << i;
        }
        Ok(sym)
    }
}

struct LenDecoder {
    choice: u16,
    choice2: u16,
    low: Vec<[u16; 1 << 3]>,
    mid: Vec<[u16; 1 << 3]>,
    high: [u16; 1 << 8],
}

impl LenDecoder {
    fn new() -> Self {
        Self {
            choice: PROB_INIT,
            choice2: PROB_INIT,
            low: vec![[PROB_INIT; 8]; POS_STATES_MAX],
            mid: vec![[PROB_INIT; 8]; POS_STATES_MAX],
            high: [PROB_INIT; 256],
        }
    }

    fn decode(&mut self, rc: &mut RangeDecoder<'_>, pos_state: usize) -> Result<usize, LzmaError> {
        if rc.bit(&mut self.choice)? == 0 {
            return Ok(rc.tree(&mut self.low[pos_state], 3)? as usize);
        }
        if rc.bit(&mut self.choice2)? == 0 {
            return Ok(8 + rc.tree(&mut self.mid[pos_state], 3)? as usize);
        }
        Ok(16 + rc.tree(&mut self.high, 8)? as usize)
    }
}

/// The adaptive state of an LZMA decoder: probabilities, the state machine and
/// the four most recent distances. LZMA2 resets pieces of it between chunks, so
/// it lives apart from the range coder.
pub struct LzmaDecoder {
    props: LzmaProps,
    literal: Vec<u16>,
    is_match: [u16; NUM_STATES * POS_STATES_MAX],
    is_rep: [u16; NUM_STATES],
    is_rep_g0: [u16; NUM_STATES],
    is_rep_g1: [u16; NUM_STATES],
    is_rep_g2: [u16; NUM_STATES],
    is_rep0_long: [u16; NUM_STATES * POS_STATES_MAX],
    pos_slot: [[u16; 1 << 6]; 4],
    pos_special: [u16; 1 + NUM_FULL_DISTANCES - END_POS_MODEL_INDEX as usize],
    align: [u16; 1 << NUM_ALIGN_BITS],
    len_dec: LenDecoder,
    rep_len_dec: LenDecoder,
    state: usize,
    reps: [u32; 4],
}

impl LzmaDecoder {
    pub fn new(props: LzmaProps) -> Result<Self, LzmaError> {
        if props.lc > 8 || props.lp > 4 || props.pb > 4 {
            return Err(LzmaError::BadProperties);
        }
        let lit_states = 1usize << (props.lc + props.lp);
        Ok(Self {
            props,
            literal: vec![PROB_INIT; 0x300 * lit_states],
            is_match: [PROB_INIT; NUM_STATES * POS_STATES_MAX],
            is_rep: [PROB_INIT; NUM_STATES],
            is_rep_g0: [PROB_INIT; NUM_STATES],
            is_rep_g1: [PROB_INIT; NUM_STATES],
            is_rep_g2: [PROB_INIT; NUM_STATES],
            is_rep0_long: [PROB_INIT; NUM_STATES * POS_STATES_MAX],
            pos_slot: [[PROB_INIT; 1 << 6]; 4],
            pos_special: [PROB_INIT; 1 + NUM_FULL_DISTANCES - END_POS_MODEL_INDEX as usize],
            align: [PROB_INIT; 1 << NUM_ALIGN_BITS],
            len_dec: LenDecoder::new(),
            rep_len_dec: LenDecoder::new(),
            state: 0,
            reps: [0; 4],
        })
    }

    /// Back to the initial state, with new properties (LZMA2 chunk resets).
    pub fn reset(&mut self, props: LzmaProps) -> Result<(), LzmaError> {
        *self = Self::new(props)?;
        Ok(())
    }

    /// Reset the probabilities and state but keep the properties.
    pub fn reset_state(&mut self) {
        let props = self.props;
        *self = Self::new(props).expect("properties were valid");
    }

    /// Decode symbols, appending to `out`, until `out` holds `target` bytes or
    /// an end-of-payload marker is read (then `Ok(true)`). `dict_start` is
    /// where the dictionary begins in `out`: distances may not reach before it,
    /// and position-dependent contexts count from it.
    pub fn decode(
        &mut self,
        rc: &mut RangeDecoder<'_>,
        out: &mut Vec<u8>,
        dict_start: usize,
        target: usize,
    ) -> Result<bool, LzmaError> {
        let props = self.props;
        let pb_mask = (1usize << props.pb) - 1;
        let lp_mask = (1usize << props.lp) - 1;
        while out.len() < target {
            let pos = out.len() - dict_start;
            let pos_state = pos & pb_mask;

            if rc.bit(&mut self.is_match[(self.state << 4) + pos_state])? == 0 {
                let prev = if pos == 0 {
                    0
                } else {
                    out[out.len() - 1] as usize
                };
                let lit_state = ((pos & lp_mask) << props.lc) + (prev >> (8 - props.lc));
                let probs = &mut self.literal[0x300 * lit_state..0x300 * (lit_state + 1)];
                let mut sym = 1usize;
                if self.state >= 7 {
                    let back = self.reps[0] as usize + 1;
                    if back > pos {
                        return Err(LzmaError::LookBehindOverrun);
                    }
                    let mut match_byte = out[out.len() - back] as usize;
                    while sym < 0x100 {
                        let match_bit = (match_byte >> 7) & 1;
                        match_byte <<= 1;
                        let bit = rc.bit(&mut probs[((1 + match_bit) << 8) + sym])? as usize;
                        sym = (sym << 1) | bit;
                        if match_bit != bit {
                            break;
                        }
                    }
                }
                while sym < 0x100 {
                    sym = (sym << 1) | rc.bit(&mut probs[sym])? as usize;
                }
                out.push((sym - 0x100) as u8);
                self.state = if self.state < 4 {
                    0
                } else if self.state < 10 {
                    self.state - 3
                } else {
                    self.state - 6
                };
                continue;
            }

            let len;
            if rc.bit(&mut self.is_rep[self.state])? == 1 {
                if pos == 0 {
                    return Err(LzmaError::LookBehindOverrun);
                }
                if rc.bit(&mut self.is_rep_g0[self.state])? == 0 {
                    if rc.bit(&mut self.is_rep0_long[(self.state << 4) + pos_state])? == 0 {
                        self.state = if self.state < 7 { 9 } else { 11 };
                        let back = self.reps[0] as usize + 1;
                        if back > pos {
                            return Err(LzmaError::LookBehindOverrun);
                        }
                        out.push(out[out.len() - back]);
                        continue;
                    }
                } else {
                    let dist;
                    if rc.bit(&mut self.is_rep_g1[self.state])? == 0 {
                        dist = self.reps[1];
                    } else {
                        if rc.bit(&mut self.is_rep_g2[self.state])? == 0 {
                            dist = self.reps[2];
                        } else {
                            dist = self.reps[3];
                            self.reps[3] = self.reps[2];
                        }
                        self.reps[2] = self.reps[1];
                    }
                    self.reps[1] = self.reps[0];
                    self.reps[0] = dist;
                }
                len = self.rep_len_dec.decode(rc, pos_state)?;
                self.state = if self.state < 7 { 8 } else { 11 };
            } else {
                self.reps[3] = self.reps[2];
                self.reps[2] = self.reps[1];
                self.reps[1] = self.reps[0];
                len = self.len_dec.decode(rc, pos_state)?;
                self.state = if self.state < 7 { 7 } else { 10 };

                let len_state = len.min(3);
                let slot = rc.tree(&mut self.pos_slot[len_state], 6)?;
                let dist = if slot < 4 {
                    slot
                } else {
                    let direct = (slot >> 1) - 1;
                    let base = (2 | (slot & 1)) << direct;
                    if slot < END_POS_MODEL_INDEX {
                        let off = (base - slot) as usize;
                        base + rc.reverse_tree(&mut self.pos_special[off..], direct)?
                    } else {
                        let high = rc.direct_bits(direct - NUM_ALIGN_BITS)? << NUM_ALIGN_BITS;
                        base.wrapping_add(high)
                            .wrapping_add(rc.reverse_tree(&mut self.align, NUM_ALIGN_BITS)?)
                    }
                };
                if dist == u32::MAX {
                    // End-of-payload marker.
                    return Ok(true);
                }
                self.reps[0] = dist;
            }

            let back = self.reps[0] as usize + 1;
            if back > pos {
                return Err(LzmaError::LookBehindOverrun);
            }
            let count = (len + MATCH_MIN_LEN).min(target - out.len());
            let mut from = out.len() - back;
            for _ in 0..count {
                let b = out[from];
                out.push(b);
                from += 1;
            }
        }

        Ok(false)
    }
}

/// Decode a raw LZMA1 stream (range-coder bytes only, no `.lzma` header).
pub fn decompress_raw(src: &[u8], props: LzmaProps, out_len: usize) -> Result<Vec<u8>, LzmaError> {
    let mut decoder = LzmaDecoder::new(props)?;
    let mut rc = RangeDecoder::new(src)?;
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    decoder.decode(&mut rc, &mut out, 0, out_len)?;
    if out.len() != out_len {
        return Err(LzmaError::ShortOutput {
            produced: out.len(),
            expected: out_len,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors produced by Python's stdlib `lzma` (liblzma) in raw LZMA1 mode:
    //   lzma.compress(data, format=lzma.FORMAT_RAW,
    //                 filters=[{"id": lzma.FILTER_LZMA1, "lc": LC, "lp": LP, "pb": PB}])
    // liblzma writes an end-of-payload marker in this mode, so these also
    // exercise marker handling. Regenerate with
    // `tests/fixtures/upx/gen_lzma_vectors.py`.
    include!("lzma_vectors.rs");

    #[test]
    fn decodes_liblzma_raw_vectors() {
        for v in VECTORS {
            let props = LzmaProps {
                lc: v.lc,
                lp: v.lp,
                pb: v.pb,
            };
            let expected = v.plain.to_vec();
            let got = decompress_raw(v.packed, props, expected.len())
                .unwrap_or_else(|e| panic!("{}: {e}", v.name));
            assert_eq!(got, expected, "{}", v.name);
        }
    }

    #[test]
    fn truncated_stream_errors() {
        let v = &VECTORS[0];
        let props = LzmaProps {
            lc: v.lc,
            lp: v.lp,
            pb: v.pb,
        };
        let expected = v.plain.to_vec();
        let cut = &v.packed[..v.packed.len() / 2];
        assert!(decompress_raw(cut, props, expected.len()).is_err());
    }

    #[test]
    fn rejects_bad_props_and_start_byte() {
        assert_eq!(LzmaProps::from_byte(225), None);
        assert_eq!(
            LzmaProps::from_byte(0x5d),
            Some(LzmaProps {
                lc: 3,
                lp: 0,
                pb: 2
            })
        );
        assert_eq!(
            decompress_raw(
                &[1, 0, 0, 0, 0],
                LzmaProps {
                    lc: 3,
                    lp: 0,
                    pb: 2
                },
                1
            ),
            Err(LzmaError::BadRangeCoderStart)
        );
        assert_eq!(
            decompress_raw(
                &[0; 5],
                LzmaProps {
                    lc: 9,
                    lp: 0,
                    pb: 2
                },
                1
            ),
            Err(LzmaError::BadProperties)
        );
    }
}
