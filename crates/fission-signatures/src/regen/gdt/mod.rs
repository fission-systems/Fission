//! Ghidra Data Type archive (`.gdt`) readers for the regeneration tools.
//!
//! A `.gdt` is a Java `ObjectInputStream` header, a one-entry ZIP holding a raw
//! DEFLATE stream, and inside it Ghidra's `BufferFile` database. [`buffer_file`]
//! decompresses and walks that database; the extractors read its records.
//! [`enums`] is the enum-constant extractor (the retired
//! `scripts/gdt_extract_enums.py`) and [`structs`] the struct-layout extractor
//! (the retired `scripts/gdt_extract_structs.py`); [`signatures`] is the
//! function-signature scan (formerly the untracked `gdt_extract_signatures.py`).
//!
//! This module also holds the record helpers the extractors share: the
//! Data Type ID layout ([`split_kind`], `KIND_*`) and the key decoder
//! ([`keyint`]).

pub mod buffer_file;
pub mod enums;
pub mod signatures;
pub mod structs;

/// Why a `.gdt` archive or its buffer file could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GdtError {
    /// The archive does not start with a Java serialization stream header.
    #[error("not a Java serialization stream")]
    NotJavaStream,
    /// The Java header is not followed by a `TC_BLOCKDATA` block.
    #[error("expected TC_BLOCKDATA (0x77) after the Java header")]
    ExpectedBlockData,
    /// The Java header is not followed by a ZIP local file header.
    #[error("expected a ZIP local file header after the Java header")]
    ExpectedZipHeader,
    /// The input ends before a fixed-size field.
    #[error("truncated input: {0}")]
    Truncated(&'static str),
    /// The buffer file does not start with the Ghidra magic number.
    #[error("bad GBF magic: 0x{0:016x}")]
    BadMagic(u64),
    /// The buffer file's block size cannot hold a buffer.
    #[error("bad buffer file block size: {0}")]
    BadBlockSize(i32),
    /// The decompressed stream exceeded the maximum allowed size.
    #[error("inflated buffer file exceeds {limit}-byte limit")]
    InflatedTooLarge { limit: usize },
}

/// Data Type ID kinds: the top byte of an ID names its DB table
/// (`DataTypeManagerDB.DATA_TYPE_KIND_SHIFT` is 56).
pub const KIND_BUILT_IN: u8 = 0;
pub const KIND_COMPOSITE: u8 = 1;
pub const KIND_COMPONENT: u8 = 2;
pub const KIND_ARRAY: u8 = 3;
pub const KIND_POINTER: u8 = 4;
pub const KIND_TYPEDEF: u8 = 5;
pub const KIND_FUNCTION_DEF: u8 = 6;
pub const KIND_PARAMETER: u8 = 7;
pub const KIND_ENUM: u8 = 8;

/// Splits a Data Type ID into `(kind, table_key)`.
///
/// Python semantics on an unbounded int: the shift is arithmetic, so a
/// negative ID yields the kind byte of its two's complement.
pub fn split_kind(type_id: i128) -> (u8, i128) {
    (
        ((type_id >> 56) & 0xFF) as u8,
        type_id & 0x00FF_FFFF_FFFF_FFFF,
    )
}

/// Decodes a leaf key the way the Python extractors do: eight bytes are a
/// signed big-endian long, any other length an unsigned big-endian integer.
///
/// A 16-byte key at or above 2^127 wraps (it cannot equal any 64-bit ID in
/// either reading, so callers that compare with IDs must not trust it; see
/// [`enums::extract_enums`]).
pub fn keyint(key: &[u8]) -> i128 {
    if let Ok(eight) = <[u8; 8]>::try_from(key) {
        return i128::from(i64::from_be_bytes(eight));
    }
    key.iter().fold(0u128, |acc, &b| (acc << 8) | u128::from(b)) as i128
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_kind_reads_the_top_byte() {
        let id = (i128::from(KIND_ENUM) << 56) | 0x1234;
        assert_eq!(split_kind(id), (KIND_ENUM, 0x1234));
        assert_eq!(split_kind(0x1234), (KIND_BUILT_IN, 0x1234));
    }

    #[test]
    fn split_kind_of_a_negative_id_uses_twos_complement() {
        // Python: (-1 >> 56) & 0xFF == 255.
        assert_eq!(split_kind(-1).0, 255);
        let id = i128::from(i64::MIN | (8i64 << 56) | 5);
        assert_eq!(split_kind(id).0, 0x88);
    }

    #[test]
    fn keyint_is_signed_for_eight_bytes_and_unsigned_otherwise() {
        assert_eq!(keyint(&[0xFF; 8]), -1);
        assert_eq!(keyint(&[0, 0, 0, 0, 0, 0, 1, 0]), 256);
        assert_eq!(keyint(&[0xFF, 0xFF, 0xFF, 0xFF]), 0xFFFF_FFFF);
        let mut sixteen = [0u8; 16];
        sixteen[15] = 7;
        sixteen[8] = 8;
        assert_eq!(keyint(&sixteen), (8i128 << 56) | 7);
        assert_eq!(keyint(&[]), 0);
    }
}
