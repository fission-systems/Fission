//! Ghidra `BufferFile` reader: the `.gdt` container and its B-tree leaves.
//!
//! Port of `read_gdt_buffer_file`, `BufferFile`, `walk_all_leaves`,
//! `read_string`, `_i32` and `_i64` from the retired
//! `gdt_extract_signatures.py` (`git show 5c5d1e288^:scripts/gdt_extract_signatures.py`).
//! Layouts follow Ghidra's `LocalBufferFile` and `NodeMgr`/`VarRecNode`.
//!
//! The walk is the oracle's best-effort scan, kept as is: it does not find the
//! B-tree root, it visits every user buffer and reads only the two
//! variable-length leaf node types. A fixed-length leaf (`LONGKEY_FIXED_REC`)
//! cannot be sliced from its own bytes (its record length lives in the table
//! schema), so [`BufferFile::leaves`] never yields one; read those through
//! [`BufferFile::buffer`], as the struct extractor's pointer scan does.
//!
//! Every read is bounds-checked: a malformed buffer is skipped or reported as
//! a [`GdtError`], never a panic.

use std::io::Read;

use flate2::read::DeflateDecoder;

use super::GdtError;

/// `LocalBufferFile.MAGIC`.
pub const GBF_MAGIC: u64 = 0x2f30_312c_3429_2c2a;
/// Flags (1) and buffer id (4) in front of every block's data.
pub const BUFFER_PREFIX_SIZE: usize = 5;

/// `NodeMgr` node type bytes, the first byte of every buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeType {
    LongKeyInterior = 0,
    LongKeyVarRec = 1,
    LongKeyFixedRec = 2,
    VarKeyInterior = 3,
    VarKeyRec = 4,
    FixedKeyInterior = 5,
    FixedKeyVarRec = 6,
    FixedKeyFixedRec = 7,
    ChainedIndex = 8,
    ChainedData = 9,
}

impl NodeType {
    /// The node type a buffer's first byte names, if it is one.
    pub fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0 => Self::LongKeyInterior,
            1 => Self::LongKeyVarRec,
            2 => Self::LongKeyFixedRec,
            3 => Self::VarKeyInterior,
            4 => Self::VarKeyRec,
            5 => Self::FixedKeyInterior,
            6 => Self::FixedKeyVarRec,
            7 => Self::FixedKeyFixedRec,
            8 => Self::ChainedIndex,
            9 => Self::ChainedData,
            _ => return None,
        })
    }
}

/// Big-endian `i16` at `off`, if it is in range.
pub fn i16_at(buf: &[u8], off: usize) -> Option<i16> {
    let bytes = buf.get(off..off.checked_add(2)?)?;
    Some(i16::from_be_bytes(bytes.try_into().ok()?))
}

/// Big-endian `i32` at `off`, if it is in range (`_i32`).
pub fn i32_at(buf: &[u8], off: usize) -> Option<i32> {
    let bytes = buf.get(off..off.checked_add(4)?)?;
    Some(i32::from_be_bytes(bytes.try_into().ok()?))
}

/// Big-endian `i64` at `off`, if it is in range (`_i64`).
pub fn i64_at(buf: &[u8], off: usize) -> Option<i64> {
    let bytes = buf.get(off..off.checked_add(8)?)?;
    Some(i64::from_be_bytes(bytes.try_into().ok()?))
}

/// Reads a Ghidra DB string: an `i32` length and that many bytes, UTF-8, else
/// Latin-1. Returns the string (`None` for a short, negative or overlong
/// field) and the new offset, which advances past the length on every failure
/// except one that ran out of room for the length itself (`read_string`).
pub fn read_string(buf: &[u8], off: usize) -> (Option<String>, usize) {
    let Some(length) = i32_at(buf, off) else {
        return (None, off);
    };
    let off = off + 4;
    let Ok(length) = usize::try_from(length) else {
        return (None, off);
    };
    let Some(bytes) = off.checked_add(length).and_then(|end| buf.get(off..end)) else {
        return (None, off);
    };
    let text = match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
    };
    (Some(text), off + length)
}

/// Maximum decompressed `.gdt` buffer-file size (256 MiB) before aborting
/// inflation with [`GdtError::InflatedTooLarge`].
pub const MAX_INFLATED_SIZE: usize = 256 * 1024 * 1024;

/// Decompresses a `.gdt` archive into the raw `BufferFile` bytes
/// (`read_gdt_buffer_file`): skips the Java `ObjectInputStream` header and the
/// ZIP local file header, then inflates the raw DEFLATE stream up to
/// [`MAX_INFLATED_SIZE`] bytes.
///
/// A damaged or truncated stream yields what inflated before the damage, not
/// an error. This differs from the oracle on a mid-stream error: Rust keeps the
/// output already inflated, the oracle drops the failing 64 KiB chunk;
/// [`BufferFile::parse`] then rejects what is left.
pub fn read_gdt_buffer_file(data: &[u8]) -> Result<Vec<u8>, GdtError> {
    read_gdt_buffer_file_with_limit(data, MAX_INFLATED_SIZE)
}

fn read_gdt_buffer_file_with_limit(data: &[u8], limit: usize) -> Result<Vec<u8>, GdtError> {
    if data.get(..2) != Some(&[0xac, 0xed][..]) {
        return Err(GdtError::NotJavaStream);
    }
    if data.get(4) != Some(&0x77) {
        return Err(GdtError::ExpectedBlockData);
    }
    let block_len = usize::from(
        *data
            .get(5)
            .ok_or(GdtError::Truncated("Java block length"))?,
    );
    let zip_start = 6 + block_len;
    if data.get(zip_start..zip_start + 4) != Some(&b"PK\x03\x04"[..]) {
        return Err(GdtError::ExpectedZipHeader);
    }
    let le16 = |off: usize| {
        data.get(zip_start + off..zip_start + off + 2)
            .map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])))
            .ok_or(GdtError::Truncated("ZIP local file header"))
    };
    let data_start = zip_start + 30 + le16(26)? + le16(28)?;

    let mut decoder = DeflateDecoder::new(data.get(data_start..).unwrap_or(&[]));
    let mut out = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        match decoder.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > limit {
                    return Err(GdtError::InflatedTooLarge { limit });
                }
                out.extend_from_slice(&chunk[..n]);
            }
        }
    }
    Ok(out)
}

/// One leaf record: the key bytes and the record bytes of a variable-length
/// leaf node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leaf<'a> {
    /// Index of the user buffer the record sits in.
    pub buffer: usize,
    /// `LongKeyVarRec` or `FixedKeyVarRec`.
    pub node_type: NodeType,
    /// The key as stored: 8 bytes for a long-key node; 16, 8 or 4 for a
    /// fixed-key node (the first width that yields records).
    pub key_bytes: &'a [u8],
    /// The record bytes.
    pub bytes: &'a [u8],
}

impl Leaf<'_> {
    /// The key as a signed big-endian long. Exact for a long-key node; for a
    /// fixed-key node it is the low 64 bits of the key, so use
    /// [`super::keyint`] on [`Leaf::key_bytes`] when the full key matters.
    pub fn key(&self) -> i64 {
        let tail = &self.key_bytes[self.key_bytes.len().saturating_sub(8)..];
        let mut be = [0u8; 8];
        be[8 - tail.len()..].copy_from_slice(tail);
        i64::from_be_bytes(be)
    }
}

/// A decompressed Ghidra `BufferFile`: a header block followed by fixed-size
/// blocks, each a flags byte, a buffer id and the buffer data.
#[derive(Debug, Clone)]
pub struct BufferFile {
    raw: Vec<u8>,
    block_size: usize,
}

const HEADER: usize = 13;
const MAX_LEAF_KEYS: i32 = 5000;

impl BufferFile {
    /// Reads the buffer file header from the raw bytes, taking ownership
    /// without copying.
    pub fn parse(bytes: Vec<u8>) -> Result<Self, GdtError> {
        let header = bytes
            .get(..24)
            .ok_or(GdtError::Truncated("buffer file header"))?;
        let magic = u64::from_be_bytes(header[..8].try_into().expect("8 bytes"));
        if magic != GBF_MAGIC {
            return Err(GdtError::BadMagic(magic));
        }
        let block_size = i32::from_be_bytes(header[20..24].try_into().expect("4 bytes"));
        if block_size <= BUFFER_PREFIX_SIZE as i32 {
            return Err(GdtError::BadBlockSize(block_size));
        }
        Ok(Self {
            raw: bytes,
            block_size: block_size as usize,
        })
    }

    /// Decompresses a `.gdt` archive and parses its buffer file.
    pub fn from_gdt(archive: &[u8]) -> Result<Self, GdtError> {
        Self::parse(read_gdt_buffer_file(archive)?)
    }

    /// The block size, in bytes.
    pub fn block_size(&self) -> usize {
        self.block_size
    }

    /// Number of user buffers: every block but the header block.
    pub fn num_user_buffers(&self) -> usize {
        (self.raw.len() / self.block_size).saturating_sub(1)
    }

    /// A user buffer's data (without its prefix), or `None` if it is missing
    /// or flagged empty.
    pub fn buffer(&self, index: usize) -> Option<&[u8]> {
        let start = index.checked_add(1)?.checked_mul(self.block_size)?;
        let end = start.checked_add(self.block_size)?;
        let block = self.raw.get(start..end)?;
        if block[0] & 0x01 != 0 {
            return None;
        }
        Some(&block[BUFFER_PREFIX_SIZE..])
    }

    /// Every record of every `LONGKEY_VAR_REC` and `FIXEDKEY_VAR_REC` leaf, in
    /// buffer order (`walk_all_leaves`).
    pub fn leaves(&self) -> impl Iterator<Item = Leaf<'_>> {
        (0..self.num_user_buffers()).flat_map(move |index| self.buffer_leaves(index))
    }

    fn buffer_leaves(&self, index: usize) -> Vec<Leaf<'_>> {
        let Some(buf) = self.buffer(index) else {
            return Vec::new();
        };
        if buf.len() < HEADER {
            return Vec::new();
        }
        let node_type = match NodeType::from_byte(buf[0]) {
            Some(t @ (NodeType::LongKeyVarRec | NodeType::FixedKeyVarRec)) => t,
            _ => return Vec::new(),
        };
        let Some(count) = i32_at(buf, 1).filter(|n| (1..=MAX_LEAF_KEYS).contains(n)) else {
            return Vec::new();
        };
        let count = count as usize;
        let pairs = if node_type == NodeType::LongKeyVarRec {
            var_rec_leaf(buf, 8, count)
        } else {
            // The key width is not in the node; try UniversalID (16) first.
            [16, 8, 4]
                .into_iter()
                .map(|width| var_rec_leaf(buf, width, count))
                .find(|pairs| !pairs.is_empty())
                .unwrap_or_default()
        };
        pairs
            .into_iter()
            .map(|(key_bytes, bytes)| Leaf {
                buffer: index,
                node_type,
                key_bytes,
                bytes,
            })
            .collect()
    }
}

/// `(key, record)` pairs of a `VarRecNode`:
/// `NodeType(1) KeyCount(4) PrevLeaf(4) NextLeaf(4)`, then per entry
/// `key | data_offset(4) | indirect(1)` growing up, with the records growing
/// down from the end. A record runs from its offset to the previous entry's
/// offset (the buffer end for the first). Indirect (chained) records and
/// entries with an implausible offset are skipped.
fn var_rec_leaf(buf: &[u8], key_size: usize, count: usize) -> Vec<(&[u8], &[u8])> {
    let entry = key_size + 4 + 1;
    let mut records = Vec::new();
    for i in 0..count {
        let base = HEADER + i * entry;
        if base + entry > buf.len() {
            break;
        }
        let key = &buf[base..base + key_size];
        let Some(data_off) = i32_at(buf, base + key_size) else {
            break;
        };
        if buf[base + key_size + 4] != 0 {
            continue;
        }
        if !(0..buf.len() as i64).contains(&i64::from(data_off)) {
            continue;
        }
        let rec_end = if i == 0 {
            i64::try_from(buf.len()).unwrap_or(i64::MAX)
        } else {
            match i32_at(buf, HEADER + (i - 1) * entry + key_size) {
                Some(prev) => i64::from(prev),
                None => continue,
            }
        };
        if i64::from(data_off) >= rec_end {
            continue;
        }
        let end = usize::try_from(rec_end).map_or(buf.len(), |e| e.min(buf.len()));
        records.push((key, &buf[data_off as usize..end]));
    }
    records
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;

    pub const BLOCK: usize = 1024;
    pub const DATA: usize = BLOCK - BUFFER_PREFIX_SIZE;

    /// A leaf buffer (`DATA` bytes) holding `entries` in `VarRecNode` layout.
    pub fn leaf_buffer(node: u8, key_size: usize, entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut buf = vec![0u8; DATA];
        buf[0] = node;
        buf[1..5].copy_from_slice(&(entries.len() as i32).to_be_bytes());
        let entry = key_size + 5;
        let mut end = DATA;
        for (i, (key, rec)) in entries.iter().enumerate() {
            assert_eq!(key.len(), key_size);
            end -= rec.len();
            buf[end..end + rec.len()].copy_from_slice(rec);
            let base = 13 + i * entry;
            buf[base..base + key_size].copy_from_slice(key);
            buf[base + key_size..base + key_size + 4].copy_from_slice(&(end as i32).to_be_bytes());
        }
        buf
    }

    /// A buffer file: the header block, then one block per `(flags, data)`.
    pub fn buffer_file(buffers: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut raw = vec![0u8; BLOCK];
        raw[..8].copy_from_slice(&GBF_MAGIC.to_be_bytes());
        raw[20..24].copy_from_slice(&(BLOCK as i32).to_be_bytes());
        for (flags, data) in buffers {
            let mut block = vec![0u8; BLOCK];
            block[0] = *flags;
            block[BUFFER_PREFIX_SIZE..BUFFER_PREFIX_SIZE + data.len()].copy_from_slice(data);
            raw.extend_from_slice(&block);
        }
        raw
    }

    /// `i32` length, then the bytes.
    pub fn string(s: &str) -> Vec<u8> {
        let mut v = (s.len() as i32).to_be_bytes().to_vec();
        v.extend_from_slice(s.as_bytes());
        v
    }

    fn long_key(n: i64) -> [u8; 8] {
        n.to_be_bytes()
    }

    #[test]
    fn two_leaf_buffer_yields_both_node_types_in_order() {
        let key16: [u8; 16] = std::array::from_fn(|i| i as u8 + 1);
        let long_leaf = leaf_buffer(
            1,
            8,
            &[(&long_key(5), b"first-rec"), (&long_key(-9), b"second")],
        );
        let fixed_leaf = leaf_buffer(6, 16, &[(&key16, b"sixteen")]);
        let raw = buffer_file(&[(0, long_leaf), (0, fixed_leaf)]);
        let bf = BufferFile::parse(raw).unwrap();
        assert_eq!(bf.num_user_buffers(), 2);

        let leaves: Vec<_> = bf.leaves().collect();
        assert_eq!(leaves.len(), 3);

        assert_eq!(leaves[0].buffer, 0);
        assert_eq!(leaves[0].node_type, NodeType::LongKeyVarRec);
        assert_eq!(leaves[0].key(), 5);
        assert_eq!(leaves[0].bytes, b"first-rec");

        assert_eq!(leaves[1].node_type, NodeType::LongKeyVarRec);
        assert_eq!(leaves[1].key(), -9);
        assert_eq!(leaves[1].bytes, b"second");

        assert_eq!(leaves[2].buffer, 1);
        assert_eq!(leaves[2].node_type, NodeType::FixedKeyVarRec);
        assert_eq!(leaves[2].key_bytes, &key16);
        assert_eq!(
            leaves[2].key(),
            i64::from_be_bytes(key16[8..].try_into().unwrap())
        );
        assert_eq!(leaves[2].bytes, b"sixteen");
    }

    #[test]
    fn fixed_key_walk_tries_width_16_first_and_falls_back() {
        // The node does not record its key width, so the oracle reads it as
        // 16 first. On this 8-byte-key node that "works": the zero padding
        // after the entry reads as offset 0 and the record is the whole buffer.
        let leaf = leaf_buffer(6, 8, &[(&long_key(7), b"eight")]);
        let raw = buffer_file(&[(0, leaf.clone())]);
        let bf = BufferFile::parse(raw).unwrap();
        let leaves: Vec<_> = bf.leaves().collect();
        assert_eq!(leaves.len(), 1);
        assert_eq!(leaves[0].key_bytes.len(), 16);
        assert_eq!(leaves[0].bytes.len(), DATA);

        // Make the width-16 reading yield nothing (an indirect flag where its
        // entry ends): the walk then reads width 8.
        let mut leaf = leaf;
        leaf[13 + 16 + 4] = 1;
        let raw = buffer_file(&[(0, leaf)]);
        let bf = BufferFile::parse(raw).unwrap();
        let leaves: Vec<_> = bf.leaves().collect();
        assert_eq!(leaves.len(), 1);
        assert_eq!(leaves[0].key_bytes, &long_key(7));
        assert_eq!(leaves[0].bytes, b"eight");

        // Width 4 is the last resort.
        let leaf4 = leaf_buffer(6, 4, &[(&[0, 0, 0, 9], b"four")]);
        let mut leaf4 = leaf4;
        leaf4[13 + 16 + 4] = 1;
        leaf4[13 + 8 + 4] = 1;
        let raw = buffer_file(&[(0, leaf4)]);
        let bf = BufferFile::parse(raw).unwrap();
        let leaves: Vec<_> = bf.leaves().collect();
        assert_eq!(leaves.len(), 1);
        assert_eq!(leaves[0].key_bytes, &[0, 0, 0, 9]);
        assert_eq!(leaves[0].bytes, b"four");
    }

    #[test]
    fn walk_skips_what_the_oracle_skips() {
        let good = leaf_buffer(1, 8, &[(&long_key(1), b"keep")]);
        // LONGKEY_FIXED_REC is not a variable-length leaf.
        let fixed_rec = leaf_buffer(2, 8, &[(&long_key(2), b"fixed")]);
        // Flagged empty.
        let empty = leaf_buffer(1, 8, &[(&long_key(3), b"empty")]);
        // Key count above 5000.
        let mut huge = leaf_buffer(1, 8, &[(&long_key(4), b"huge")]);
        huge[1..5].copy_from_slice(&5001i32.to_be_bytes());
        // Key count zero.
        let mut zero = leaf_buffer(1, 8, &[(&long_key(5), b"zero")]);
        zero[1..5].copy_from_slice(&0i32.to_be_bytes());
        // Interior node.
        let interior = leaf_buffer(0, 8, &[(&long_key(6), b"interior")]);
        // Indirect (chained) record.
        let mut indirect = leaf_buffer(1, 8, &[(&long_key(7), b"indirect")]);
        indirect[13 + 8 + 4] = 1;
        // Offset outside the buffer.
        let mut wild = leaf_buffer(1, 8, &[(&long_key(8), b"wild")]);
        wild[13 + 8..13 + 12].copy_from_slice(&(DATA as i32).to_be_bytes());
        // Too short for a node header.
        let short = vec![1u8; 12];
        let raw = buffer_file(&[
            (0, good),
            (0, fixed_rec),
            (1, empty),
            (0, huge),
            (0, zero),
            (0, interior),
            (0, indirect),
            (0, wild),
            (0, short),
        ]);
        let bf = BufferFile::parse(raw).unwrap();
        let leaves: Vec<_> = bf.leaves().collect();
        assert_eq!(leaves.len(), 1);
        assert_eq!(leaves[0].bytes, b"keep");
    }

    #[test]
    fn a_record_ends_at_the_previous_entrys_offset() {
        // Entry 1's offset is not below entry 0's: no record for it.
        let mut leaf = leaf_buffer(1, 8, &[(&long_key(1), b"aaaa"), (&long_key(2), b"bb")]);
        let off0 = i32::from_be_bytes(leaf[21..25].try_into().unwrap());
        leaf[13 + 13 + 8..13 + 13 + 12].copy_from_slice(&off0.to_be_bytes());
        let raw = buffer_file(&[(0, leaf)]);
        let bf = BufferFile::parse(raw).unwrap();
        let keys: Vec<_> = bf.leaves().map(|l| l.key()).collect();
        assert_eq!(keys, [1]);
    }

    #[test]
    fn buffer_flagged_empty_or_beyond_the_file_is_none() {
        let raw = buffer_file(&[(1, vec![0; 4]), (0, vec![9; 4])]);
        let bf = BufferFile::parse(raw).unwrap();
        assert!(bf.buffer(0).is_none());
        assert_eq!(&bf.buffer(1).unwrap()[..4], &[9; 4]);
        assert_eq!(bf.buffer(1).unwrap().len(), DATA);
        assert!(bf.buffer(2).is_none());
        assert!(bf.buffer(usize::MAX).is_none());
    }

    #[test]
    fn truncated_or_wrong_buffer_file_is_an_error_not_a_panic() {
        let raw = buffer_file(&[(0, leaf_buffer(1, 8, &[(&long_key(1), b"x")]))]);
        for len in 0..24 {
            assert!(matches!(
                BufferFile::parse(raw[..len].to_vec()),
                Err(GdtError::Truncated(_))
            ));
        }
        let mut bad_magic = raw.clone();
        bad_magic[0] ^= 0xFF;
        assert!(matches!(
            BufferFile::parse(bad_magic),
            Err(GdtError::BadMagic(_))
        ));
        for size in [0i32, 5, -1] {
            let mut bad = raw.clone();
            bad[20..24].copy_from_slice(&size.to_be_bytes());
            assert_eq!(
                BufferFile::parse(bad).unwrap_err(),
                GdtError::BadBlockSize(size)
            );
        }
    }

    #[test]
    fn a_buffer_file_cut_mid_block_walks_the_whole_blocks_only() {
        let leaf = leaf_buffer(1, 8, &[(&long_key(1), b"x")]);
        let raw = buffer_file(&[(0, leaf.clone()), (0, leaf)]);
        let cut = BufferFile::parse(raw[..raw.len() - 1].to_vec()).unwrap();
        assert_eq!(cut.num_user_buffers(), 1);
        assert_eq!(cut.leaves().count(), 1);
        let header_only = BufferFile::parse(raw[..BLOCK - 1].to_vec()).unwrap();
        assert_eq!(header_only.num_user_buffers(), 0);
        assert_eq!(header_only.leaves().count(), 0);
    }

    #[test]
    fn read_string_cases() {
        assert_eq!(read_string(&string("abc"), 0), (Some("abc".into()), 7));
        assert_eq!(read_string(&string(""), 0), (Some(String::new()), 4));
        // Latin-1 fallback for invalid UTF-8.
        let mut latin = 2i32.to_be_bytes().to_vec();
        latin.extend_from_slice(&[0xE9, 0x41]);
        assert_eq!(read_string(&latin, 0), (Some("\u{e9}A".into()), 6));
        // Negative length: None, offset past the length.
        assert_eq!(read_string(&(-1i32).to_be_bytes(), 0), (None, 4));
        // Length beyond the buffer: None, offset past the length.
        let mut over = 9i32.to_be_bytes().to_vec();
        over.extend_from_slice(b"ab");
        assert_eq!(read_string(&over, 0), (None, 4));
        // No room for the length: offset unchanged.
        assert_eq!(read_string(&[0, 0, 1], 0), (None, 0));
        assert_eq!(read_string(&string("x"), 3), (None, 3));
        assert_eq!(read_string(&[], usize::MAX - 1), (None, usize::MAX - 1));
    }

    #[test]
    fn integer_reads_are_big_endian_and_checked() {
        let buf = [0xFF, 0xFF, 0xFF, 0xFE, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(i32_at(&buf, 0), Some(-2));
        assert_eq!(i64_at(&buf, 4), Some(1));
        assert_eq!(i64_at(&buf, 5), None);
        assert_eq!(i32_at(&buf, 9), None);
        assert_eq!(i32_at(&buf, usize::MAX), None);
    }

    fn gdt_archive(raw: &[u8], block_len: u8, name: &str, extra: usize) -> Vec<u8> {
        let mut deflate =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        deflate.write_all(raw).unwrap();
        let body = deflate.finish().unwrap();
        let mut out = vec![0xac, 0xed, 0x00, 0x05, 0x77, block_len];
        out.extend(std::iter::repeat_n(0u8, usize::from(block_len)));
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&[0u8; 22]);
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(extra as u16).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend(std::iter::repeat_n(0xEE, extra));
        out.extend_from_slice(&body);
        out.extend_from_slice(b"PK\x01\x02 central directory");
        out
    }

    #[test]
    fn gdt_container_round_trips_through_raw_deflate() {
        let raw = buffer_file(&[(0, leaf_buffer(1, 8, &[(&long_key(3), b"rec")]))]);
        let archive = gdt_archive(&raw, 3, "file.db", 5);
        assert_eq!(read_gdt_buffer_file(&archive).unwrap(), raw);
        let bf = BufferFile::from_gdt(&archive).unwrap();
        assert_eq!(bf.leaves().next().unwrap().bytes, b"rec");
    }

    #[test]
    fn gdt_container_header_errors() {
        let raw = buffer_file(&[]);
        let good = gdt_archive(&raw, 0, "n", 0);
        let mut not_java = good.clone();
        not_java[0] = 0;
        assert_eq!(
            read_gdt_buffer_file(&not_java),
            Err(GdtError::NotJavaStream)
        );
        let mut no_block = good.clone();
        no_block[4] = 0x70;
        assert_eq!(
            read_gdt_buffer_file(&no_block),
            Err(GdtError::ExpectedBlockData)
        );
        let mut no_zip = good.clone();
        no_zip[6] = b'X';
        assert_eq!(
            read_gdt_buffer_file(&no_zip),
            Err(GdtError::ExpectedZipHeader)
        );
        for len in 0..36 {
            assert!(read_gdt_buffer_file(&good[..len]).is_err(), "len {len}");
        }
    }

    #[test]
    fn truncated_deflate_keeps_the_prefix_and_parse_rejects_an_empty_one() {
        let archive = gdt_archive(&buffer_file(&[]), 0, "n", 0);
        // Header ends mid-way: nothing inflates, so there is no buffer file.
        let header_only = &archive[..30 + 1 + 6];
        let raw = read_gdt_buffer_file(header_only).unwrap();
        assert!(BufferFile::parse(raw).is_err());
    }

    #[test]
    fn deflate_bomb_fails_with_inflated_too_large() {
        let bomb = vec![0u8; 256 * 1024];
        let archive = gdt_archive(&bomb, 0, "n", 0);
        let err = read_gdt_buffer_file_with_limit(&archive, 1024).unwrap_err();
        assert_eq!(err, GdtError::InflatedTooLarge { limit: 1024 });
    }
}
