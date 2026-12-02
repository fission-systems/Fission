//! NRV2B / NRV2D / NRV2E decoders (the `_LE32` bit-buffer variants UPX uses).
//!
//! The three schemes share one shape: a bit stream, read most-significant bit
//! first out of little-endian 32-bit words, interleaved with literal and
//! offset-low bytes taken from the same input. Each decoded item is either a
//! literal byte or a back-reference `(offset, length)` into the output.
//! They differ only in how the high part of the offset and the length are
//! coded, so one decoder takes the variant as a parameter.
//!
//! Every read and every back-reference is bounds-checked: corrupt or hostile
//! input yields a [`NrvError`], never a panic or an out-of-range copy.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NrvVariant {
    B,
    D,
    E,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NrvError {
    /// The stream asked for more input than there is.
    InputOverrun,
    /// The stream would write past the declared output size.
    OutputOverrun,
    /// A back-reference points before the start of the output.
    LookBehindOverrun,
    /// The stream ended (end marker) before producing the declared size.
    ShortOutput { produced: usize, expected: usize },
}

impl fmt::Display for NrvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputOverrun => write!(f, "NRV stream reads past its input"),
            Self::OutputOverrun => write!(f, "NRV stream writes past the declared size"),
            Self::LookBehindOverrun => write!(f, "NRV back-reference before output start"),
            Self::ShortOutput { produced, expected } => write!(
                f,
                "NRV stream ended after {produced} of {expected} declared bytes"
            ),
        }
    }
}

impl std::error::Error for NrvError {}

struct BitReader<'a> {
    src: &'a [u8],
    pos: usize,
    word: u32,
    bits_left: u32,
}

impl<'a> BitReader<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self {
            src,
            pos: 0,
            word: 0,
            bits_left: 0,
        }
    }

    fn bit(&mut self) -> Result<u32, NrvError> {
        if self.bits_left == 0 {
            let bytes = self
                .src
                .get(self.pos..self.pos + 4)
                .ok_or(NrvError::InputOverrun)?;
            self.word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            self.pos += 4;
            self.bits_left = 32;
        }
        self.bits_left -= 1;
        Ok((self.word >> self.bits_left) & 1)
    }

    fn byte(&mut self) -> Result<u8, NrvError> {
        let b = *self.src.get(self.pos).ok_or(NrvError::InputOverrun)?;
        self.pos += 1;
        Ok(b)
    }
}

/// Decode an NRV stream that must produce exactly `out_len` bytes.
pub fn decompress(src: &[u8], out_len: usize, variant: NrvVariant) -> Result<Vec<u8>, NrvError> {
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    let mut r = BitReader::new(src);
    let mut last_off: u32 = 1;

    loop {
        while r.bit()? == 1 {
            if out.len() >= out_len {
                return Err(NrvError::OutputOverrun);
            }
            out.push(r.byte()?);
        }

        // High part of the offset: an Elias-gamma-like code. NRV2B ends the
        // code with a single stop bit per step; NRV2D/E interleave a second
        // data bit per step, which halves the code length for large values.
        let mut off: u32 = 1;
        match variant {
            NrvVariant::B => loop {
                off = off.wrapping_mul(2).wrapping_add(r.bit()?);
                if r.bit()? == 1 {
                    break;
                }
            },
            NrvVariant::D | NrvVariant::E => loop {
                off = off.wrapping_mul(2).wrapping_add(r.bit()?);
                if r.bit()? == 1 {
                    break;
                }
                off = (off.wrapping_sub(1)).wrapping_mul(2).wrapping_add(r.bit()?);
            },
        }

        // `len` is the low length bit(s) carried with the offset (D/E only).
        let mut len: u32;
        if off == 2 {
            off = last_off;
            len = match variant {
                NrvVariant::B => 0,
                NrvVariant::D | NrvVariant::E => r.bit()?,
            };
        } else {
            off = (off - 3)
                .wrapping_mul(256)
                .wrapping_add(u32::from(r.byte()?));
            if off == u32::MAX {
                break;
            }
            match variant {
                NrvVariant::B => {
                    len = 0;
                    off = off.wrapping_add(1);
                }
                NrvVariant::D | NrvVariant::E => {
                    len = (off ^ u32::MAX) & 1;
                    off = (off >> 1).wrapping_add(1);
                }
            }
            last_off = off;
        }

        match variant {
            NrvVariant::B => {
                len = r.bit()?;
                len = len * 2 + r.bit()?;
                if len == 0 {
                    len = 1;
                    loop {
                        len = len.wrapping_mul(2).wrapping_add(r.bit()?);
                        if r.bit()? == 1 {
                            break;
                        }
                    }
                    len += 2;
                }
                len += u32::from(off > 0xd00);
            }
            NrvVariant::D => {
                len = len * 2 + r.bit()?;
                if len == 0 {
                    len = 1;
                    loop {
                        len = len.wrapping_mul(2).wrapping_add(r.bit()?);
                        if r.bit()? == 1 {
                            break;
                        }
                    }
                    len += 2;
                }
                len += u32::from(off > 0x500);
            }
            NrvVariant::E => {
                if len != 0 {
                    len = 1 + r.bit()?;
                } else if r.bit()? == 1 {
                    len = 3 + r.bit()?;
                } else {
                    len = 1;
                    loop {
                        len = len.wrapping_mul(2).wrapping_add(r.bit()?);
                        if r.bit()? == 1 {
                            break;
                        }
                    }
                    len += 3;
                }
                len += u32::from(off > 0x500);
            }
        }

        // A match copies `len + 1` bytes, byte by byte, so an offset shorter
        // than the length repeats the overlapping run (RLE behaviour).
        let off = off as usize;
        let count = len as usize + 1;
        if off == 0 || off > out.len() {
            return Err(NrvError::LookBehindOverrun);
        }
        if out.len() + count > out_len {
            return Err(NrvError::OutputOverrun);
        }
        let mut from = out.len() - off;
        for _ in 0..count {
            let b = out[from];
            out.push(b);
            from += 1;
        }
    }

    if out.len() != out_len {
        return Err(NrvError::ShortOutput {
            produced: out.len(),
            expected: out_len,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bit-stream writer mirroring the reader: bits go MSB-first into LE32
    /// words, and a byte written between bits lands at the current input
    /// position (the word slot is reserved when its first bit is written).
    struct Writer {
        out: Vec<u8>,
        word_pos: Option<usize>,
        word: u32,
        bits: u32,
    }

    impl Writer {
        fn new() -> Self {
            Self {
                out: Vec::new(),
                word_pos: None,
                word: 0,
                bits: 0,
            }
        }
        fn bit(&mut self, b: u32) {
            if self.word_pos.is_none() || self.bits == 32 {
                self.flush();
                self.word_pos = Some(self.out.len());
                self.out.extend_from_slice(&[0; 4]);
                self.word = 0;
                self.bits = 0;
            }
            self.word |= b << (31 - self.bits);
            self.bits += 1;
        }
        fn byte(&mut self, b: u8) {
            self.out.push(b);
        }
        fn flush(&mut self) {
            if let Some(p) = self.word_pos {
                self.out[p..p + 4].copy_from_slice(&self.word.to_le_bytes());
            }
        }
        fn finish(mut self) -> Vec<u8> {
            self.flush();
            self.out
        }
    }

    /// Hand-encode the end marker for NRV2B: offset code value 0x1000002
    /// (gamma 2^24+2 -> after `-3` and `*256 + 0xff` wraps to u32::MAX).
    fn nrv2b_end(w: &mut Writer) {
        // gamma code for v = 0x1000002 (25 significant bits after the
        // leading 1): emit bits below the MSB, each followed by a stop flag.
        let v: u32 = 0x0100_0002;
        let nbits = 32 - v.leading_zeros();
        for i in (0..nbits - 1).rev() {
            w.bit((v >> i) & 1);
            w.bit(u32::from(i == 0));
        }
        w.byte(0xff);
    }

    #[test]
    fn nrv2b_literals_then_end_marker() {
        let mut w = Writer::new();
        for &b in b"abc" {
            w.bit(1);
            w.byte(b);
        }
        w.bit(0);
        nrv2b_end(&mut w);
        let src = w.finish();
        assert_eq!(decompress(&src, 3, NrvVariant::B).unwrap(), b"abc");
    }

    #[test]
    fn nrv2b_overlapping_match_repeats_run() {
        // "a" literal, then match off=1 len=4 -> "aaaaa".
        let mut w = Writer::new();
        w.bit(1);
        w.byte(b'a');
        w.bit(0);
        // offset gamma value 3 (bits "1", stop) -> off=(3-3)*256+0 then +1 = 1
        w.bit(1);
        w.bit(1);
        w.byte(0);
        // length: two bits "11" -> len=3 -> copies len+1 = 4
        w.bit(1);
        w.bit(1);
        w.bit(0);
        nrv2b_end(&mut w);
        let src = w.finish();
        assert_eq!(decompress(&src, 5, NrvVariant::B).unwrap(), b"aaaaa");
    }

    #[test]
    fn truncated_stream_is_an_error_not_a_panic() {
        assert_eq!(
            decompress(&[0xff], 4, NrvVariant::E),
            Err(NrvError::InputOverrun)
        );
        assert!(decompress(&[], 0, NrvVariant::D).is_err());
    }

    #[test]
    fn match_before_output_start_is_rejected() {
        let mut w = Writer::new();
        w.bit(0);
        w.bit(1);
        w.bit(1);
        w.byte(0);
        w.bit(1);
        w.bit(1);
        let src = w.finish();
        assert_eq!(
            decompress(&src, 8, NrvVariant::B),
            Err(NrvError::LookBehindOverrun)
        );
    }

    #[test]
    fn output_longer_than_declared_is_rejected() {
        let mut w = Writer::new();
        for &b in b"abcd" {
            w.bit(1);
            w.byte(b);
        }
        let src = w.finish();
        assert_eq!(
            decompress(&src, 2, NrvVariant::E),
            Err(NrvError::OutputOverrun)
        );
    }
}
