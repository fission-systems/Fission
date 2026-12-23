//! Reader for `.fpk`: a sparse index over independently compressed blocks.
//!
//! Written by [`crate::regen::text_pack`] and the packers beside it (the
//! retired `scripts/fpk_pack.py` wrote the same format). The point is lazy reads. Parsing
//! `win_api_signatures.txt` costs ~120ms of the ~160ms every process spends
//! loading resource data, and compressing the file whole would only add a
//! decompress in front of that same parse. Sorting the records into ~64KB
//! blocks and compressing each one separately means a lookup touches one block.
//!
//! Records inside a block are the original text, byte for byte, so whatever
//! parsed the file before parses a block unchanged. Only opening it differs.
//!
//! Layout (little-endian):
//! ```text
//! [0..4)    magic "FPK1"
//! [4..6)    kind          u16
//! [6..8)    codec         u16   1 = zlib
//! [8..16)   record_count  u64
//! [16..24)  block_count   u64
//! [24..32)  index_offset  u64
//! [32..40)  index_len     u64
//! [40..72)  payload sha256
//! [72..)    blocks, then index
//!
//! index entry: u32 key_len | key | u64 offset | u32 comp_len | u32 raw_len
//! ```

use memmap2::Mmap;
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

const MAGIC: &[u8; 4] = b"FPK1";
const HEADER_LEN: usize = 72;

/// The `codec` header field carries two things: compression in the low byte,
/// block layout in the high byte. The header has no spare space -- magic(4),
/// kind(2), codec(2), counts and offsets(32), sha256(32) fill all 72 bytes --
/// and a layout that the reader guessed wrong would decode records into the
/// wrong fields, so it has to be stated in the file.
const COMPRESS_ZLIB: u16 = 1;
const COMPRESS_ZSTD: u16 = 2;
const LAYOUT_ROW: u16 = 0 << 8;
const LAYOUT_COLUMNAR: u16 = 1 << 8;

pub const CODEC_ZLIB: u16 = COMPRESS_ZLIB | LAYOUT_ROW;
/// What the FID tables use: see [`pack_with`] for why.
pub const CODEC_ZSTD_COLUMNAR: u16 = COMPRESS_ZSTD | LAYOUT_COLUMNAR;
/// zstd over row blocks: the text tables queried by name.
pub const CODEC_ZSTD_ROW: u16 = COMPRESS_ZSTD | LAYOUT_ROW;

/// Separates one column from the next inside a columnar block.
const COLUMN_SEPARATOR: u8 = 0x1e;

/// Default block size. Bigger blocks compress better and cost more to decode
/// for a single lookup, so tables that are always loaded whole use more.
pub const BLOCK_TARGET_DEFAULT: usize = 64 * 1024;
pub const BLOCK_TARGET_BULK: usize = 1024 * 1024;

#[derive(Debug)]
pub enum FpkError {
    Io(std::io::Error),
    /// The file is not an `.fpk`, or its header does not describe its body.
    Malformed(&'static str),
    /// A block did not decompress, or came out the wrong length. Unlike a
    /// mis-parsed record this cannot pass silently.
    Corrupt(String),
}

impl std::fmt::Display for FpkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "fpk io: {e}"),
            Self::Malformed(m) => write!(f, "fpk malformed: {m}"),
            Self::Corrupt(m) => write!(f, "fpk corrupt: {m}"),
        }
    }
}

impl std::error::Error for FpkError {}

/// One block's location, read once from the index and kept in memory.
///
/// The block's `first_key` is stored as a byte range into the reader's
/// backing buffer (with UTF-8 validated at open time) so opening a pack
/// avoids allocating a `String` per block.
struct BlockRef {
    key_offset: usize,
    key_len: usize,
    offset: usize,
    comp_len: usize,
    raw_len: usize,
}

impl BlockRef {
    fn first_key<'a>(&self, map: &'a [u8]) -> &'a str {
        // Non-UTF-8 keys are rejected or stored lossily via `key_bytes` fallback below.
        // We validate UTF-8 when building `BlockRef`, so this only ever slices valid UTF-8.
        std::str::from_utf8(&map[self.key_offset..self.key_offset + self.key_len])
            .expect("validated UTF-8 block key")
    }
}

/// One immutable decoded payload, with optional random row access. Ordinary
/// block consumers keep their shared String without building the row index.
struct CachedPayloadBlock {
    text: Arc<String>,
    rows: OnceLock<Vec<std::ops::Range<usize>>>,
}

impl CachedPayloadBlock {
    fn new(text: String) -> Self {
        Self {
            text: Arc::new(text),
            rows: OnceLock::new(),
        }
    }

    fn rows(&self) -> &[std::ops::Range<usize>] {
        self.rows.get_or_init(|| {
            let mut offset = 0usize;
            self.text
                .split_inclusive('\n')
                .map(|raw| {
                    let content = raw
                        .strip_suffix('\n')
                        .map(|line| line.strip_suffix('\r').unwrap_or(line))
                        .unwrap_or(raw);
                    let range = offset..offset + content.len();
                    offset += raw.len();
                    range
                })
                .collect()
        })
    }

    fn line_at(&self, row: usize) -> Option<&str> {
        self.text.get(self.rows().get(row)?.clone())
    }
}

/// Where a reader's bytes live. Every check and every lookup sees the same
/// `&[u8]`; only the owner differs.
enum Backing {
    /// A file on disk: the bundle, an installed pack or a user's database.
    Mapped(Mmap),
    /// A pack compiled into the binary.
    Static(&'static [u8]),
    /// Verified bytes shared with the caller (avoids copying into a fresh box).
    Shared(Arc<[u8]>),
    /// Bytes handed over by a caller, such as a fuzzer or a test.
    Owned(Box<[u8]>),
}

impl std::ops::Deref for Backing {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Mapped(map) => map,
            Self::Static(bytes) => bytes,
            Self::Shared(bytes) => bytes,
            Self::Owned(bytes) => bytes,
        }
    }
}

pub struct FpkReader {
    map: Backing,
    blocks: Vec<BlockRef>,
    record_count: u64,
    codec: u16,
    /// Decompressed blocks, kept because lookups cluster: a function's calls
    /// resolve names that sort near each other, so the same block answers many
    /// of them. Without this a lazy database pays a decompress per lookup
    /// instead of per block.
    cache: Mutex<HashMap<usize, Arc<CachedPayloadBlock>>>,
    /// One immutable success per directory chunk, including chunks consulted
    /// only by absent keys. Bounded by this archive, not by the query domain.
    hash_index_cache: OnceLock<Vec<OnceLock<Box<[u8]>>>>,
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(buf)
}

impl FpkReader {
    pub fn open(path: &Path) -> Result<Self, FpkError> {
        let file = File::open(path).map_err(FpkError::Io)?;
        // SAFETY: the bundle is read-only data shipped alongside the binary.
        // A concurrent writer would be a packaging bug, not a runtime state.
        let map = unsafe { Mmap::map(&file) }.map_err(FpkError::Io)?;
        Self::from_backing(Backing::Mapped(map))
    }

    /// A resource that is either a file in a bundle or embedded in the binary.
    pub fn open_resource(file: &fission_core::resources::ResourceFile) -> Result<Self, FpkError> {
        match file {
            fission_core::resources::ResourceFile::File(path) => Self::open(path),
            fission_core::resources::ResourceFile::Embedded { bytes, .. } => {
                Self::from_static(bytes)
            }
            fission_core::resources::ResourceFile::Verified { bytes, .. } => {
                Self::from_backing(Backing::Shared(Arc::clone(bytes)))
            }
        }
    }

    /// A pack compiled into the binary, read where it lies.
    ///
    /// Held to the same checks as [`FpkReader::open`]: being embedded says
    /// where the bytes came from, not that they are well formed.
    pub fn from_static(bytes: &'static [u8]) -> Result<Self, FpkError> {
        Self::from_backing(Backing::Static(bytes))
    }

    /// A pack already in memory, owned by the reader.
    pub fn from_bytes(bytes: impl Into<Box<[u8]>>) -> Result<Self, FpkError> {
        Self::from_backing(Backing::Owned(bytes.into()))
    }

    fn from_backing(map: Backing) -> Result<Self, FpkError> {
        if map.len() < HEADER_LEN || &map[0..4] != MAGIC {
            return Err(FpkError::Malformed("bad magic"));
        }
        let codec = u16_at(&map, 6);
        if !matches!(codec & 0xff, COMPRESS_ZLIB | COMPRESS_ZSTD)
            || !matches!(codec & 0xff00, LAYOUT_ROW | LAYOUT_COLUMNAR)
        {
            return Err(FpkError::Malformed("unknown codec"));
        }
        let record_count = u64_at(&map, 8);
        let index_offset = u64_at(&map, 24) as usize;
        let index_len = u64_at(&map, 32) as usize;
        if index_offset
            .checked_add(index_len)
            .is_none_or(|end| end > map.len())
        {
            return Err(FpkError::Malformed("index out of range"));
        }

        let mut blocks = Vec::new();
        let mut pos = index_offset;
        let end = index_offset + index_len;
        // Where the next block must start. Both packers write blocks back to
        // back from the header to the index, so every compressed byte belongs
        // to exactly one block. Requiring that here is what keeps a small file
        // from decoding to a large one: entries that share a block, or a block
        // that claims far more than its bytes can hold, would otherwise let a
        // few KB of index name gigabytes of decoded text, all of it cached.
        let mut next_block = HEADER_LEN;
        while pos < end {
            if pos + 4 > end {
                return Err(FpkError::Malformed("truncated index entry"));
            }
            let key_len = u32_at(&map, pos) as usize;
            pos += 4;
            if pos + key_len + 16 > end {
                return Err(FpkError::Malformed("truncated index entry"));
            }
            let key_offset = pos;
            if std::str::from_utf8(&map[key_offset..key_offset + key_len]).is_err() {
                return Err(FpkError::Malformed("non-utf8 block key"));
            }
            pos += key_len;
            let offset = u64_at(&map, pos) as usize;
            let comp_len = u32_at(&map, pos + 8) as usize;
            let raw_len = u32_at(&map, pos + 12) as usize;
            pos += 16;
            if offset
                .checked_add(comp_len)
                .is_none_or(|e| e > index_offset)
            {
                return Err(FpkError::Malformed("block outside payload"));
            }
            if offset != next_block {
                return Err(FpkError::Malformed("blocks are not contiguous"));
            }
            if !within_expansion(comp_len, raw_len) {
                return Err(FpkError::Malformed(
                    "block expands beyond the format's ratio",
                ));
            }
            next_block = offset + comp_len;
            blocks.push(BlockRef {
                key_offset,
                key_len,
                offset,
                comp_len,
                raw_len,
            });
        }
        if next_block != index_offset {
            return Err(FpkError::Malformed("blocks do not fill the payload"));
        }
        let reader = Self {
            map,
            blocks,
            record_count,
            codec,
            cache: Mutex::new(HashMap::new()),
            hash_index_cache: OnceLock::new(),
        };
        reader.check_hash_directory(index_offset + index_len)?;
        Ok(reader)
    }

    /// The hash index's chunks must tile the space between the block index
    /// and the directory, each within the expansion bound, for the same
    /// reason the blocks must: a directory whose entries share one chunk
    /// would decode it once per entry and keep every copy.
    fn check_hash_directory(&self, chunks_start: usize) -> Result<(), FpkError> {
        let Some(directory) = self.hash_directory() else {
            return Ok(());
        };
        let mut next_chunk = chunks_start;
        for entry in directory.chunks_exact(HASH_DIR_LEN) {
            let offset = u64_at(entry, 8) as usize;
            let comp_len = u32_at(entry, 16) as usize;
            let count = u32_at(entry, 20) as usize;
            if offset != next_chunk {
                return Err(FpkError::Malformed("index chunks are not contiguous"));
            }
            if !within_expansion(comp_len, count.saturating_mul(HASH_ENTRY_LEN)) {
                return Err(FpkError::Malformed(
                    "index chunk expands beyond the format's ratio",
                ));
            }
            next_chunk = offset.saturating_add(comp_len);
        }
        let directory_offset = self.map.len() - HASH_TRAILER_LEN - directory.len();
        if next_chunk != directory_offset {
            return Err(FpkError::Malformed("index chunks do not fill their region"));
        }
        Ok(())
    }

    /// The header's `kind` field: what the records are (`1` pipe text).
    pub fn kind(&self) -> u16 {
        u16_at(&self.map, 4)
    }

    pub fn record_count(&self) -> u64 {
        self.record_count
    }

    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    /// The first key of each block, in block order: what the index holds.
    pub fn block_keys(&self) -> Vec<&str> {
        self.blocks.iter().map(|b| b.first_key(&self.map)).collect()
    }

    fn decode_bounded<R: Read>(
        reader: R,
        expected_len: usize,
        label: &str,
        source: &str,
        offset: usize,
    ) -> Result<Vec<u8>, FpkError> {
        if expected_len > MAX_RESERVED_BLOCK_BYTES {
            return Err(FpkError::Corrupt(format!(
                "{label} at {offset} declares {expected_len} bytes exceeding cap {MAX_RESERVED_BLOCK_BYTES}"
            )));
        }
        let mut out = Vec::with_capacity(expected_len.min(64 * 1024));
        reader
            .take((expected_len as u64).saturating_add(1))
            .read_to_end(&mut out)
            .map_err(|e| FpkError::Corrupt(format!("{label} at {offset}: {e}")))?;
        if out.len() != expected_len {
            return Err(FpkError::Corrupt(format!(
                "{label} at {offset} decoded to {} bytes, {source} {expected_len}",
                out.len()
            )));
        }
        Ok(out)
    }

    fn decompress(&self, block: &BlockRef) -> Result<String, FpkError> {
        let raw = &self.map[block.offset..block.offset + block.comp_len];
        let bytes = match self.codec & 0xff {
            COMPRESS_ZSTD => {
                let decoder = zstd::stream::read::Decoder::new(raw)
                    .map_err(|e| FpkError::Corrupt(format!("block at {}: {e}", block.offset)))?;
                Self::decode_bounded(decoder, block.raw_len, "block", "index says", block.offset)?
            }
            _ => {
                let decoder = flate2::read::ZlibDecoder::new(raw);
                Self::decode_bounded(decoder, block.raw_len, "block", "index says", block.offset)?
            }
        };
        let out = String::from_utf8(bytes)
            .map_err(|e| FpkError::Corrupt(format!("block at {}: {e}", block.offset)))?;
        if self.codec & 0xff00 == LAYOUT_COLUMNAR {
            return rows_from_columns(&out, block.offset);
        }
        Ok(out)
    }

    /// Lines of the one block that could hold `key`.
    ///
    /// Records are sorted, so the block whose first key is the last one at or
    /// before `key` is the only candidate; a key absent from that block is
    /// absent from the file.
    pub fn block_for(&self, key: &str) -> Result<Option<Arc<String>>, FpkError> {
        match self.block_index_for(key) {
            Some(index) => self.block_at(index).map(Some),
            None => Ok(None),
        }
    }

    fn block_index_for(&self, key: &str) -> Option<usize> {
        if self.blocks.is_empty() || key < self.blocks[0].first_key(&self.map) {
            return None;
        }
        match self
            .blocks
            .binary_search_by(|block| block.first_key(&self.map).cmp(key))
        {
            Ok(hit) => Some(hit),
            Err(0) => None,
            Err(after) => Some(after - 1),
        }
    }

    /// The first `key|...` record in the block that could hold `key`.
    ///
    /// The same answer as scanning [`FpkReader::block_for`]'s lines for the
    /// first one that starts with `key|`, found by binary search instead. A
    /// table queried by name answers mostly misses -- a caller probing every
    /// token of a demangled import asks for names no table holds -- and a
    /// scan pays for every line of a ~64KB block on each of them.
    ///
    /// Only for row-layout tables sorted by their first `|` field, which is
    /// what [`pack`] and [`crate::regen::text_pack::pack_text`] with pipe-text
    /// write: the search relies on that order inside the block.
    pub fn first_record_for(&self, key: &str) -> Result<Option<String>, FpkError> {
        let Some(index) = self.block_index_for(key) else {
            return Ok(None);
        };
        let block = self.cached_block_at(index)?;
        let rows = block.rows();
        let key_of = |row: &std::ops::Range<usize>| {
            let line = &block.text[row.clone()];
            line.split('|').next().unwrap_or(line)
        };
        let first = rows.partition_point(|row| key_of(row) < key);
        Ok(rows[first..]
            .iter()
            .take_while(|row| key_of(row) == key)
            .map(|row| &block.text[row.clone()])
            .find(|line| line.len() > key.len())
            .map(str::to_owned))
    }

    /// Every `key|...` record in the block that could hold `key`, in order.
    ///
    /// Complete only for a table packed with [`pack_keeping_key_runs`], whose
    /// runs never cross a block boundary; same search as
    /// [`FpkReader::first_record_for`].
    pub fn records_for(&self, key: &str) -> Result<Vec<String>, FpkError> {
        let Some(index) = self.block_index_for(key) else {
            return Ok(Vec::new());
        };
        let block = self.cached_block_at(index)?;
        let rows = block.rows();
        let key_of = |row: &std::ops::Range<usize>| {
            let line = &block.text[row.clone()];
            line.split('|').next().unwrap_or(line)
        };
        let first = rows.partition_point(|row| key_of(row) < key);
        Ok(rows[first..]
            .iter()
            .take_while(|row| key_of(row) == key)
            .map(|row| &block.text[row.clone()])
            .filter(|line| line.len() > key.len())
            .map(str::to_owned)
            .collect())
    }

    /// Decompressed block `index`, from the cache when it is already there.
    pub fn block_at(&self, index: usize) -> Result<Arc<String>, FpkError> {
        self.cached_block_at(index)
            .map(|block| Arc::clone(&block.text))
    }

    fn cached_block_at(&self, index: usize) -> Result<Arc<CachedPayloadBlock>, FpkError> {
        if let Ok(cache) = self.cache.lock()
            && let Some(hit) = cache.get(&index)
        {
            return Ok(Arc::clone(hit));
        }
        let block = Arc::new(CachedPayloadBlock::new(
            self.decompress(&self.blocks[index])?,
        ));
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(index, Arc::clone(&block));
        }
        Ok(block)
    }

    /// The index directory, or `None` when the file has none.
    fn hash_directory(&self) -> Option<&[u8]> {
        let len = self.map.len();
        if len < HASH_TRAILER_LEN {
            return None;
        }
        let trailer = len - HASH_TRAILER_LEN;
        if &self.map[trailer..trailer + 4] != HASH_INDEX_MAGIC {
            return None;
        }
        if u16_at(&self.map, trailer + 4) != 2 {
            return None; // an index this build does not know how to read
        }
        let directory_offset = u64_at(&self.map, trailer + 16) as usize;
        if directory_offset > trailer {
            return None;
        }
        Some(&self.map[directory_offset..trailer])
    }

    pub fn has_hash_index(&self) -> bool {
        self.hash_directory().is_some()
    }

    /// Check the payload against the SHA-256 in the header, and the hash
    /// index's chunks against the one in its trailer.
    ///
    /// Not done by [`FpkReader::open`]: it reads the whole file, and opening is
    /// meant to touch only the index. A zlib block carries its own checksum,
    /// but a zstd frame written by [`pack_with`] does not, so a flipped bit in
    /// a FID table can decode to the right length with a wrong hash or name.
    /// The digests are what catch that, and only if something compares them.
    pub fn verify_digests(&self) -> Result<(), FpkError> {
        let index_offset = u64_at(&self.map, 24) as usize;
        if sha256(&self.map[HEADER_LEN..index_offset]) != self.map[40..HEADER_LEN] {
            return Err(FpkError::Corrupt(
                "payload does not match its sha256".into(),
            ));
        }
        if let Some(directory) = self.hash_directory() {
            let chunks_start = index_offset + u64_at(&self.map, 32) as usize;
            let directory_offset = self.map.len() - HASH_TRAILER_LEN - directory.len();
            let trailer = self.map.len() - HASH_TRAILER_LEN;
            if chunks_start > directory_offset
                || sha256(&self.map[chunks_start..directory_offset])
                    != self.map[trailer + 24..trailer + HASH_TRAILER_LEN]
            {
                return Err(FpkError::Corrupt(
                    "hash index does not match its sha256".into(),
                ));
            }
        }
        Ok(())
    }

    /// Records whose index key is `key`, decoding only what it takes to find
    /// them.
    ///
    /// The directory is searched in place -- it is one entry per 512 keys, a
    /// few KB for the largest table -- and then a single index chunk and a
    /// single payload block are decoded. Decoded index chunks are reused for
    /// both hits and misses; a new absent key does not grow the cache.
    pub fn records_by_key(&self, key: u64) -> Result<Vec<String>, FpkError> {
        let Some(directory) = self.hash_directory() else {
            return Err(FpkError::Malformed("no hash index"));
        };
        let chunks = directory.len() / HASH_DIR_LEN;
        if chunks == 0 {
            return Ok(Vec::new());
        }
        let cached_chunks = self
            .hash_index_cache
            .get_or_init(|| (0..chunks).map(|_| OnceLock::new()).collect());
        let first_key_at = |i: usize| u64_at(directory, i * HASH_DIR_LEN);
        if key < first_key_at(0) {
            return Ok(Vec::new());
        }
        // A run of equal keys can span chunks in BOTH directions: the key may
        // be a chunk's first key while earlier copies sit at the end of the one
        // before. Find the leftmost chunk that could hold it and scan forward
        // from there.
        let mut lo = 0usize;
        let mut hi = chunks;
        while lo < hi {
            let mid = (lo + hi) / 2;
            if first_key_at(mid) < key {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        // `lo` is the first chunk whose first key is >= `key`. Anything earlier
        // in the run is in the preceding chunk, and only there, because a chunk
        // that started below `key` and does not end on it cannot contain it.
        let mut chunk = lo.saturating_sub(1);

        let mut out = Vec::new();
        while chunk < chunks {
            let base = chunk * HASH_DIR_LEN;
            let offset = u64_at(directory, base + 8) as usize;
            let comp_len = u32_at(directory, base + 16) as usize;
            let count = u32_at(directory, base + 20) as usize;
            if offset
                .checked_add(comp_len)
                .is_none_or(|e| e > self.map.len())
            {
                return Err(FpkError::Malformed("index chunk outside file"));
            }
            let cached = &cached_chunks[chunk];
            if cached.get().is_none() {
                let expected_len = count.checked_mul(HASH_ENTRY_LEN).ok_or_else(|| {
                    FpkError::Corrupt(format!("index chunk at {offset} entry count overflow"))
                })?;
                let decoder =
                    zstd::stream::read::Decoder::new(&self.map[offset..offset + comp_len])
                        .map_err(|e| FpkError::Corrupt(format!("index chunk at {offset}: {e}")))?;
                let raw = Self::decode_bounded(
                    decoder,
                    expected_len,
                    "index chunk",
                    "directory says",
                    offset,
                )?;
                // A racing successful decoder may have published first. Failed
                // decoding is never retained; subsequent callers still retry.
                let _ = cached.set(raw.into_boxed_slice());
            }
            let raw = cached.get().expect("successful index decoding published");
            if count == 0 {
                // A chunk that holds nothing has no last key to compare; it
                // can only come from a damaged index, and the next chunk may
                // still hold the key.
                chunk += 1;
                continue;
            }
            let mut found_here = false;
            for i in 0..count {
                if u64_at(raw, i * HASH_ENTRY_LEN) != key {
                    continue;
                }
                found_here = true;
                let locator = u32_at(raw, i * HASH_ENTRY_LEN + 8);
                let block = (locator >> LOCATOR_ROW_BITS) as usize;
                let row = (locator & LOCATOR_ROW_MASK) as usize;
                if block >= self.blocks.len() {
                    return Err(FpkError::Corrupt(format!(
                        "hash index points at block {block}, file has {}",
                        self.blocks.len()
                    )));
                }
                let text = self.cached_block_at(block)?;
                match text.line_at(row) {
                    Some(line) => out.push(line.to_owned()),
                    None => {
                        return Err(FpkError::Corrupt(format!(
                            "hash index points at row {row} of block {block}"
                        )));
                    }
                }
            }
            // Stop once a chunk has moved past the key. A chunk with no match
            // is only worth passing through when it ends below the key, which
            // is the "search landed one chunk early" case.
            let last_key = u64_at(raw, (count - 1) * HASH_ENTRY_LEN);
            if last_key > key {
                break;
            }
            let _ = found_here;
            chunk += 1;
        }
        Ok(out)
    }

    /// Every record, decompressing each block once. For callers that genuinely
    /// need the whole table; a lookup should use [`FpkReader::block_for`].
    pub fn read_all(&self) -> Result<Vec<String>, FpkError> {
        // `record_count` is a header field. Reserve a bounded start and let the
        // vector grow; a damaged header claiming 2^60 records would otherwise
        // abort the process before a single block was read.
        let reserve = usize::try_from(self.record_count).map_or(0, |n| n.min(MAX_RESERVED_RECORDS));
        let mut out = Vec::with_capacity(reserve);
        for block in &self.blocks {
            out.extend(self.decompress(block)?.lines().map(str::to_owned));
        }
        if out.len() as u64 != self.record_count {
            return Err(FpkError::Corrupt(format!(
                "read {} records, header says {}",
                out.len(),
                self.record_count
            )));
        }
        Ok(out)
    }
}

/// Rebuild rows from a columnar block.
///
/// A columnar block stores every record's first field, then every record's
/// second, and so on, each column terminated by [`COLUMN_SEPARATOR`]. Records
/// sorted so that neighbours are alike make each column nearly homogeneous,
/// which is what the compressor exploits -- on the FID function table this is
/// worth 25.47M against 32.96M for the same records stored row by row.
///
/// Every column must hold the same number of values. A block that decodes to
/// ragged columns is corrupt, and saying so here is what keeps a mis-decoded
/// block from silently producing records with fields shifted between them.
fn rows_from_columns(block: &str, offset: usize) -> Result<String, FpkError> {
    let mut columns: Vec<Vec<&str>> = Vec::new();
    for column in block.split(COLUMN_SEPARATOR as char) {
        if column.is_empty() {
            continue;
        }
        let values: Vec<&str> = column
            .strip_suffix('\n')
            .unwrap_or(column)
            .split('\n')
            .collect();
        columns.push(values);
    }
    let Some(rows) = columns.first().map(Vec::len) else {
        return Ok(String::new());
    };
    if let Some(bad) = columns.iter().position(|c| c.len() != rows) {
        return Err(FpkError::Corrupt(format!(
            "columnar block at {offset}: column {bad} has {} values, column 0 has {rows}",
            columns[bad].len()
        )));
    }
    let mut out = String::with_capacity(block.len());
    for row in 0..rows {
        for (index, column) in columns.iter().enumerate() {
            if index > 0 {
                out.push('|');
            }
            out.push_str(column[row]);
        }
        out.push('\n');
    }
    // `read_all`/`block_for` split on newlines, so drop the trailing one to
    // match how a row block is stored.
    out.pop();
    Ok(out)
}

/// Lay a group of records out column by column.
fn columns_from_rows(group: &[&String]) -> Vec<u8> {
    let columns = group.first().map(|r| r.split('|').count()).unwrap_or(0);
    let mut out = Vec::new();
    for column in 0..columns {
        for record in group {
            out.extend_from_slice(record.split('|').nth(column).unwrap_or("").as_bytes());
            out.push(b'\n');
        }
        out.push(COLUMN_SEPARATOR);
    }
    out
}

// ── Auxiliary hash index ────────────────────────────────────────────────────
//
// Appended after the block index, described by a trailer at EOF. The payload's
// bytes are untouched: the canonical records stay exactly what `pack_with`
// wrote, and this is derived data that lives outside them. `.fpk` already
// carried one index beside the payload -- the sparse per-block one -- so this
// is that idea extended to the key a caller actually queries by.
//
// It exists because payload order and lookup order are different problems. FID
// records are stored in symbol-name order, which is what compresses; matching
// asks for a `full_hash`. Without an index the only way to answer is to decode
// and parse everything, which measured 65ms per process.

const HASH_INDEX_MAGIC: &[u8; 4] = b"FIDX";
const HASH_TRAILER_LEN: usize = 56;
/// `u64` key plus a packed `u32` locator.
///
/// Block and row share one word because neither is large: across the FID
/// function tables the widest is 29 blocks and 9,399 rows in a block, 5 and 14
/// bits. Storing them as two `u32`s cost 28.0M over 1,834,901 entries where 21.0M
/// does.
const HASH_ENTRY_LEN: usize = 12;

/// Entries per compressed index chunk.
///
/// The index was stored flat and uncompressed so it could be binary-searched in
/// place, and at 21.0M it was the largest thing in the packed FID corpus after
/// the payload. Sorted 64-bit hashes compress well despite being random -- the
/// high bits advance slowly -- so the flat array of the largest table goes 2.48M
/// to 0.80M under zstd.
///
/// Chunking keeps the lookup: a directory of first keys is searched in place,
/// then one chunk is decoded. 512 entries costs 0.82M against 0.80M for the
/// whole array in one piece, and decodes 6KB instead of 2.5M to answer a query.
const HASH_CHUNK_ENTRIES: usize = 512;
const LOCATOR_ROW_BITS: u32 = 20;
const LOCATOR_ROW_MASK: u32 = (1 << LOCATOR_ROW_BITS) - 1;
/// The block number gets the bits the row leaves: 12 of the locator's 32.
const LOCATOR_BLOCK_MASK: u32 = u32::MAX >> LOCATOR_ROW_BITS;

/// One `key -> record` mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashEntry {
    pub key: u64,
    pub block: u32,
    pub row: u32,
}

/// Append a sorted `key -> locator` index to a packed image.
///
/// Duplicate keys are allowed and kept adjacent, because a full hash can name
/// several functions and dropping the extras would silently narrow matching.
pub fn append_hash_index(image: &mut Vec<u8>, mut entries: Vec<HashEntry>) {
    entries.sort_by_key(|e| (e.key, e.block, e.row));
    let chunks_offset = image.len() as u64;

    let mut payload: Vec<u8> = Vec::new();
    let mut directory: Vec<u8> = Vec::new();
    for chunk in entries.chunks(HASH_CHUNK_ENTRIES) {
        let mut raw = Vec::with_capacity(chunk.len() * HASH_ENTRY_LEN);
        for entry in chunk {
            assert!(
                entry.row <= LOCATOR_ROW_MASK,
                "row {} does not fit the locator; lower the block target",
                entry.row
            );
            // The block is shifted into the high bits, where anything past the
            // top is dropped without a trace and the entry then names some
            // other block. Fail here, at pack time, as the row check does.
            assert!(
                entry.block <= LOCATOR_BLOCK_MASK,
                "block {} does not fit the locator ({} blocks at most); raise the block target",
                entry.block,
                LOCATOR_BLOCK_MASK + 1
            );
            raw.extend_from_slice(&entry.key.to_le_bytes());
            raw.extend_from_slice(&((entry.block << LOCATOR_ROW_BITS) | entry.row).to_le_bytes());
        }
        let compressed = zstd::encode_all(&raw[..], 19).expect("zstd encode to Vec cannot fail");
        // first key | offset | compressed len | entry count
        directory.extend_from_slice(&chunk[0].key.to_le_bytes());
        directory
            .extend_from_slice(&((chunks_offset as usize + payload.len()) as u64).to_le_bytes());
        directory.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        directory.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        payload.extend_from_slice(&compressed);
    }

    let directory_offset = chunks_offset as usize + payload.len();
    let digest = sha256(&payload);
    image.extend_from_slice(&payload);
    image.extend_from_slice(&directory);
    image.extend_from_slice(HASH_INDEX_MAGIC);
    image.extend_from_slice(&2u16.to_le_bytes());
    image.extend_from_slice(&0u16.to_le_bytes());
    image.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    image.extend_from_slice(&(directory_offset as u64).to_le_bytes());
    image.extend_from_slice(&digest);
}

/// How many decoded bytes one compressed byte may claim.
///
/// zlib cannot exceed about 1032:1, and the shipped tables peak at 56.5:1 (a
/// Go typeinfo table); the FID hash-index chunks sit near 3:1. zstd has no
/// such ceiling -- a megabyte of one repeated byte compresses to a few dozen
/// bytes -- so the bound is stated here. With blocks required to tile the
/// payload it caps what a file can decode at this multiple of its own size.
const MAX_EXPANSION: usize = 1024;

/// A block of `comp_len` compressed bytes may decode to `raw_len` bytes. A
/// frame header alone is a few bytes, so tiny blocks get a small allowance.
fn within_expansion(comp_len: usize, raw_len: usize) -> bool {
    raw_len <= comp_len.saturating_add(64).saturating_mul(MAX_EXPANSION)
}

/// Largest up-front reservations made from counts stored in the file itself.
const MAX_RESERVED_RECORDS: usize = 1 << 20;
const MAX_RESERVED_BLOCK_BYTES: usize = 64 << 20;

/// Directory entry length: first key, offset, compressed length, entry count.
const HASH_DIR_LEN: usize = 24;

/// Whether two packs carry the same content, whatever bytes encode it.
///
/// Compared: kind, codec, record count, block count, each block's first key
/// and each block's decompressed text. Not compared: the compressed bytes and
/// the digest, which differ between zlib implementations at the same level.
/// The `Err` names the first difference.
pub fn content_matches(a: &FpkReader, b: &FpkReader) -> Result<(), String> {
    if a.kind() != b.kind() {
        return Err(format!("kind {} != {}", a.kind(), b.kind()));
    }
    if a.codec != b.codec {
        return Err(format!("codec {:#06x} != {:#06x}", a.codec, b.codec));
    }
    if a.record_count != b.record_count {
        return Err(format!(
            "record count {} != {}",
            a.record_count, b.record_count
        ));
    }
    if a.block_count() != b.block_count() {
        return Err(format!(
            "block count {} != {}",
            a.block_count(),
            b.block_count()
        ));
    }
    for (i, (ka, kb)) in a.block_keys().iter().zip(b.block_keys()).enumerate() {
        if *ka != kb {
            return Err(format!("block {i} first key {ka:?} != {kb:?}"));
        }
    }
    for i in 0..a.block_count() {
        let (ta, tb) = (
            a.block_at(i).map_err(|e| format!("block {i}: {e}"))?,
            b.block_at(i).map_err(|e| format!("block {i}: {e}"))?,
        );
        if ta != tb {
            return Err(format!("block {i} text differs"));
        }
    }
    Ok(())
}

/// Pack sorted records into an `.fpk` image.
///
/// The container the text tables and the FID databases share, so a table can
/// be produced by whichever step already holds the data. For text input,
/// [`crate::regen::text_pack::pack_text`] is this with the file filtering.
///
/// Records are sorted by their key here rather than by the caller: block
/// boundaries depend on the order, and a caller that sorted differently would
/// produce a file whose index does not describe it.
pub fn pack(records: &[String], kind: u16) -> Vec<u8> {
    pack_with(records, kind, CODEC_ZLIB, 0, BLOCK_TARGET_DEFAULT)
}

/// Pack with an explicit codec, sort column and block size.
///
/// `sort_field` is which `|`-separated column orders the records, and it is the
/// single biggest lever on size. The FID function table sorted by its database
/// key packs to 45.44M; the same records sorted by symbol name pack to 32.96M,
/// because neighbouring names share prefixes and drag their library and build
/// path along with them. Add columnar layout and it is 25.47M.
///
/// Sorting by a column other than the first means the block index no longer
/// answers lookups by the leading field. That is the right trade for a table
/// that is always read whole -- FID builds its own hash index after loading --
/// and the wrong one for a table queried by key.
pub fn pack_with(
    records: &[String],
    kind: u16,
    codec: u16,
    sort_field: usize,
    block_target: usize,
) -> Vec<u8> {
    pack_with_locators(records, kind, codec, sort_field, block_target).0
}

/// Where a record ended up, so a caller can build an index into the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Locator {
    pub block: u32,
    pub row: u32,
}

/// [`pack_with`], also reporting each input record's physical position.
///
/// `locators[i]` describes `records[i]`, in the caller's order rather than the
/// sorted one, so a caller that knows something else about record `i` -- FID
/// knows its `full_hash` -- can pair the two without redoing the sort.
///
/// This is what lets payload order and lookup order come apart. Sorting by name
/// is worth 25.47M against 32.96M on the FID function table, and hash lookup
/// wants a different order entirely; with locators the payload can keep the
/// order that compresses and an index can carry the order that answers queries.
pub fn pack_with_locators(
    records: &[String],
    kind: u16,
    codec: u16,
    sort_field: usize,
    block_target: usize,
) -> (Vec<u8>, Vec<Locator>) {
    pack_grouped(
        records,
        kind,
        codec,
        RecordKey::PipeField(sort_field),
        block_target,
        false,
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

/// [`pack_with`] sorted by the first field, never splitting a run of records
/// that share a key across two blocks.
///
/// For tables that hold several records per key -- one per version range, say
/// -- and are read with [`FpkReader::records_for`], which looks in the one
/// block that could hold the key. A run longer than `block_target` makes its
/// block longer instead of spilling into the next.
pub fn pack_keeping_key_runs(
    records: &[String],
    kind: u16,
    codec: u16,
    block_target: usize,
) -> Vec<u8> {
    pack_keyed(
        records,
        kind,
        codec,
        RecordKey::PipeField(0),
        block_target,
        true,
    )
}

/// How a record names itself for sorting and for the block index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKey {
    /// The n-th `|`-separated field (`""` when the record has fewer).
    PipeField(usize),
    /// The top-level `"name"` string member of a JSON-object record, or `""`
    /// when it is absent or not a string.
    JsonName,
}

impl RecordKey {
    /// A `JsonName` record that is not valid JSON has no key, so it is an error
    /// rather than a silent `""`: it would sort first and hide the bad line.
    fn of(self, record: &str) -> Result<String, FpkError> {
        match self {
            RecordKey::PipeField(n) => Ok(record.split('|').nth(n).unwrap_or("").to_owned()),
            RecordKey::JsonName => {
                let value: serde_json::Value = serde_json::from_str(record)
                    .map_err(|_| FpkError::Malformed("json-lines record is not valid JSON"))?;
                Ok(value
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned())
            }
        }
    }
}

/// Pack records into an `.fpk` image, ordered and indexed by `key`.
///
/// The sort is stable, so records with equal keys keep their input order, as
/// Python's `sorted` does. Panics when `key` is [`RecordKey::JsonName`] and a
/// record is not valid JSON; callers feeding untrusted text validate first.
pub fn pack_keyed(
    records: &[String],
    kind: u16,
    codec: u16,
    key: RecordKey,
    block_target: usize,
    keep_key_runs: bool,
) -> Vec<u8> {
    pack_grouped(records, kind, codec, key, block_target, keep_key_runs)
        .unwrap_or_else(|e| panic!("{e}"))
        .0
}

fn pack_grouped(
    records: &[String],
    kind: u16,
    codec: u16,
    key: RecordKey,
    block_target: usize,
    keep_key_runs: bool,
) -> Result<(Vec<u8>, Vec<Locator>), FpkError> {
    use std::io::Write;

    // Keys are computed once per record: `JsonName` parses JSON, and the
    // sort, run check and index all need them.
    let keys: Vec<String> = records
        .iter()
        .map(|r| key.of(r))
        .collect::<Result<_, _>>()?;
    // Indices into `records`, so the caller's ordering can be recovered.
    let mut order: Vec<usize> = (0..records.len()).collect();
    order.sort_by(|a, b| keys[*a].cmp(&keys[*b]));
    let sorted: Vec<&String> = order.iter().map(|i| &records[*i]).collect();

    let mut locators = vec![Locator { block: 0, row: 0 }; records.len()];
    let mut groups: Vec<Vec<&String>> = Vec::new();
    // The key of each group's first record, for the block index.
    let mut group_keys: Vec<&str> = Vec::new();
    let mut current: Vec<&String> = Vec::new();
    let mut size = 0usize;
    for (position, record) in sorted.iter().enumerate() {
        let continues_run =
            keep_key_runs && position > 0 && keys[order[position - 1]] == keys[order[position]];
        if size + record.len() + 1 > block_target && !current.is_empty() && !continues_run {
            groups.push(std::mem::take(&mut current));
            size = 0;
        }
        if current.is_empty() {
            group_keys.push(&keys[order[position]]);
        }
        locators[order[position]] = Locator {
            block: groups.len() as u32,
            row: current.len() as u32,
        };
        current.push(record);
        size += record.len() + 1;
    }
    if !current.is_empty() {
        groups.push(current);
    }

    let mut payload: Vec<u8> = Vec::new();
    let mut index: Vec<u8> = Vec::new();
    for (group, first_key) in groups.iter().zip(&group_keys) {
        let raw: Vec<u8> = if codec & 0xff00 == LAYOUT_COLUMNAR {
            columns_from_rows(group)
        } else {
            let mut buf = Vec::new();
            for record in group {
                buf.extend_from_slice(record.as_bytes());
                buf.push(b'\n');
            }
            buf
        };
        let compressed = if codec & 0xff == COMPRESS_ZSTD {
            zstd::encode_all(&raw[..], 19).expect("zstd encode to Vec cannot fail")
        } else {
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
            encoder
                .write_all(&raw)
                .expect("zlib write to Vec cannot fail");
            encoder.finish().expect("zlib finish on Vec cannot fail")
        };
        index.extend_from_slice(&(first_key.len() as u32).to_le_bytes());
        index.extend_from_slice(first_key.as_bytes());
        index.extend_from_slice(&((HEADER_LEN + payload.len()) as u64).to_le_bytes());
        index.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        index.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        payload.extend_from_slice(&compressed);
    }

    let mut out = Vec::with_capacity(HEADER_LEN + payload.len() + index.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&codec.to_le_bytes());
    out.extend_from_slice(&(sorted.len() as u64).to_le_bytes());
    out.extend_from_slice(&(groups.len() as u64).to_le_bytes());
    out.extend_from_slice(&((HEADER_LEN + payload.len()) as u64).to_le_bytes());
    out.extend_from_slice(&(index.len() as u64).to_le_bytes());
    out.extend_from_slice(&sha256(&payload));
    debug_assert_eq!(out.len(), HEADER_LEN);
    out.extend_from_slice(&payload);
    out.extend_from_slice(&index);
    Ok((out, locators))
}

/// SHA-256 of the payload, stored so a truncated or swapped body is caught.
fn sha256(data: &[u8]) -> [u8; 32] {
    fission_util::sha256::sha256(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Build a tiny archive by hand so the reader is tested against the format,
    /// not against whatever the packer happens to emit.
    fn pack(records: &[&str]) -> Vec<u8> {
        let mut sorted: Vec<&str> = records.to_vec();
        sorted.sort_by_key(|r| r.split('|').next().unwrap_or(""));
        // One record per block, so block boundaries are exercised.
        let mut payload = Vec::new();
        let mut index = Vec::new();
        for record in &sorted {
            let raw = format!("{record}\n").into_bytes();
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
            encoder.write_all(&raw).unwrap();
            let compressed = encoder.finish().unwrap();
            let key = record.split('|').next().unwrap_or("").as_bytes();
            index.extend_from_slice(&(key.len() as u32).to_le_bytes());
            index.extend_from_slice(key);
            index.extend_from_slice(&((HEADER_LEN + payload.len()) as u64).to_le_bytes());
            index.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            index.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            payload.extend_from_slice(&compressed);
        }
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&CODEC_ZLIB.to_le_bytes());
        out.extend_from_slice(&(sorted.len() as u64).to_le_bytes());
        out.extend_from_slice(&(sorted.len() as u64).to_le_bytes());
        out.extend_from_slice(&((HEADER_LEN + payload.len()) as u64).to_le_bytes());
        out.extend_from_slice(&(index.len() as u64).to_le_bytes());
        out.extend_from_slice(&[0u8; 32]);
        assert_eq!(out.len(), HEADER_LEN);
        out.extend_from_slice(&payload);
        out.extend_from_slice(&index);
        out
    }

    /// Append a hash index made of the given raw chunks, bypassing the writer's
    /// own invariants, so a test can hand the reader an index no honest packer
    /// would produce. `(first_key, entry_count, raw_entries)` per chunk.
    fn append_raw_index(image: &mut Vec<u8>, chunks: &[(u64, u32, Vec<u8>)]) {
        let chunks_offset = image.len();
        let mut payload = Vec::new();
        let mut directory = Vec::new();
        for (first_key, count, raw) in chunks {
            let compressed = zstd::encode_all(&raw[..], 3).unwrap();
            directory.extend_from_slice(&first_key.to_le_bytes());
            directory.extend_from_slice(&((chunks_offset + payload.len()) as u64).to_le_bytes());
            directory.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            directory.extend_from_slice(&count.to_le_bytes());
            payload.extend_from_slice(&compressed);
        }
        let directory_offset = chunks_offset + payload.len();
        let digest = sha256(&payload);
        image.extend_from_slice(&payload);
        image.extend_from_slice(&directory);
        image.extend_from_slice(HASH_INDEX_MAGIC);
        image.extend_from_slice(&2u16.to_le_bytes());
        image.extend_from_slice(&0u16.to_le_bytes());
        image.extend_from_slice(&0u64.to_le_bytes());
        image.extend_from_slice(&(directory_offset as u64).to_le_bytes());
        image.extend_from_slice(&digest);
    }

    /// A header that claims an absurd record count must be an error when the
    /// records are counted, not an allocation that aborts the process.
    #[test]
    fn an_absurd_header_record_count_is_corruption_not_an_abort() {
        let mut image = pack(&["alpha|1", "beta|2"]);
        image[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        let reader = FpkReader::open(&write_temp(&image)).unwrap();
        match reader.read_all() {
            Err(FpkError::Corrupt(message)) => {
                assert!(message.contains("header says"), "{message}")
            }
            other => panic!("expected a Corrupt error, got {other:?}"),
        }
    }

    /// An index chunk that says it holds nothing used to reach `count - 1`.
    #[test]
    fn an_empty_index_chunk_is_passed_over_not_a_panic() {
        let mut image = pack(&["alpha|1", "beta|2"]);
        let mut entry = Vec::new();
        entry.extend_from_slice(&7u64.to_le_bytes());
        entry.extend_from_slice(&0u32.to_le_bytes()); // locator: block 0, row 0
        append_raw_index(
            &mut image,
            &[
                (5, 0, Vec::new()), // damaged: no entries
                (7, 1, entry),      // key 7 -> block 0 row 0
            ],
        );
        let reader = FpkReader::open(&write_temp(&image)).unwrap();
        // Key 5 sits in the empty chunk: nothing there, and no panic.
        assert_eq!(reader.records_by_key(5).unwrap(), Vec::<String>::new());
        // The chunk after it is still searched.
        assert_eq!(reader.records_by_key(7).unwrap().len(), 1);
    }

    /// 4,096 blocks is all a locator can name; the 4,097th used to wrap to
    /// block 0 and the index then pointed at the wrong record.
    #[test]
    #[should_panic(expected = "does not fit the locator")]
    fn a_block_number_that_does_not_fit_the_locator_fails_at_pack_time() {
        let mut image = pack(&["alpha|1"]);
        append_hash_index(
            &mut image,
            vec![HashEntry {
                key: 1,
                block: LOCATOR_BLOCK_MASK + 1,
                row: 0,
            }],
        );
    }

    #[test]
    fn the_last_block_the_locator_can_name_still_packs() {
        let mut image = pack(&["alpha|1"]);
        append_hash_index(
            &mut image,
            vec![HashEntry {
                key: 1,
                block: LOCATOR_BLOCK_MASK,
                row: 0,
            }],
        );
    }

    /// A path per *call*, not per process.
    ///
    /// The reader mmaps what it opens, and `fs::write` truncates before it
    /// writes. Eleven tests share this helper and the harness runs them on
    /// threads, so one process-wide name meant a test could truncate the file
    /// another test still had mapped -- a SIGBUS that killed the whole binary
    /// and reported whichever tests had not finished as failures, a different
    /// set each run.
    fn write_temp(bytes: &[u8]) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fpk_test_{}_{}.fpk",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn lookup_reads_only_the_block_that_could_hold_the_key() {
        let path = write_temp(&pack(&["alpha|int|void", "mid|int|void", "zulu|int|void"]));
        let reader = FpkReader::open(&path).unwrap();
        assert_eq!(reader.block_count(), 3);
        assert!(reader.block_for("mid").unwrap().unwrap().contains("mid|"));
        // A key before every block cannot be in the file.
        assert!(reader.block_for("aaa").unwrap().is_none());
        // A key past the last block still lands in it, and is simply absent.
        let last = reader.block_for("zzz").unwrap().unwrap();
        assert!(last.contains("zulu|") && !last.contains("mid|"));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn read_all_returns_every_record() {
        let records = ["a|int|void", "b|int|void", "c|int|void"];
        let path = write_temp(&pack(&records));
        let reader = FpkReader::open(&path).unwrap();
        let mut all = reader.read_all().unwrap();
        all.sort();
        assert_eq!(all, records);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn a_wrong_block_offset_fails_instead_of_returning_garbage() {
        // The failure mode this format exists to avoid: Ghidra's tables were
        // read at the wrong stride and returned plausible wrong values.
        let mut bytes = pack(&["a|int|void", "b|int|void"]);
        let index_offset = u64_at(&bytes, 24) as usize;
        let index_len = u64_at(&bytes, 32) as usize;
        // Shift the first block's offset by one byte.
        let key_len = u32_at(&bytes, index_offset) as usize;
        let at = index_offset + 4 + key_len;
        let shifted = (u64_at(&bytes, at) + 1).to_le_bytes();
        bytes[at..at + 8].copy_from_slice(&shifted);
        assert!(index_len > 0);
        let path = write_temp(&bytes);
        // Caught at open now: the shifted block no longer starts where the
        // header ends, which the layout check requires. It used to surface
        // only when the block was decoded.
        assert!(matches!(
            FpkReader::open(&path),
            Err(FpkError::Malformed("blocks are not contiguous"))
        ));
        std::fs::remove_file(&path).ok();
    }

    /// Byte position of each index entry's `offset` field, which is followed
    /// by `comp_len` (u32) and `raw_len` (u32).
    fn index_entry_fields(image: &[u8]) -> Vec<usize> {
        let index_offset = u64_at(image, 24) as usize;
        let end = index_offset + u64_at(image, 32) as usize;
        let mut pos = index_offset;
        let mut fields = Vec::new();
        while pos < end {
            let key_len = u32_at(image, pos) as usize;
            pos += 4 + key_len;
            fields.push(pos);
            pos += 16;
        }
        fields
    }

    #[test]
    fn index_entries_that_share_a_block_are_rejected() {
        let records: Vec<String> = (0..8).map(|i| format!("k{i}|v{i}")).collect();
        let mut image = super::pack_with(&records, 1, CODEC_ZLIB, 0, 8);
        let fields = index_entry_fields(&image);
        assert!(fields.len() >= 4);
        // Point every entry at the first block, as a crafted file would to
        // decode one block many times over.
        let (first_offset, first_lens) = (
            image[fields[0]..fields[0] + 8].to_vec(),
            image[fields[0] + 8..fields[0] + 16].to_vec(),
        );
        for &field in &fields[1..] {
            image[field..field + 8].copy_from_slice(&first_offset);
            image[field + 8..field + 16].copy_from_slice(&first_lens);
        }
        let path = write_temp(&image);
        assert!(matches!(
            FpkReader::open(&path),
            Err(FpkError::Malformed("blocks are not contiguous"))
        ));
        std::fs::remove_file(&path).ok();
    }

    /// The shape that turned a 64 KB `.lib.fpk` in a `--signature-path`
    /// directory into 1.9 GB of RSS: one tiny zstd block of a repeated byte,
    /// declared at its true decoded size. Each entry is honest about its own
    /// bytes; the ratio is what gives it away.
    #[test]
    fn a_block_that_expands_beyond_the_format_ratio_is_rejected() {
        let raw = vec![b'a'; 8 << 20];
        let compressed = zstd::encode_all(&raw[..], 19).unwrap();
        assert!(compressed.len() * MAX_EXPANSION < raw.len());
        let mut index = Vec::new();
        index.extend_from_slice(&1u32.to_le_bytes());
        index.push(b'a');
        index.extend_from_slice(&(HEADER_LEN as u64).to_le_bytes());
        index.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        index.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        let mut image = Vec::new();
        image.extend_from_slice(MAGIC);
        image.extend_from_slice(&1u16.to_le_bytes());
        image.extend_from_slice(&(COMPRESS_ZSTD | LAYOUT_ROW).to_le_bytes());
        image.extend_from_slice(&1u64.to_le_bytes());
        image.extend_from_slice(&1u64.to_le_bytes());
        image.extend_from_slice(&((HEADER_LEN + compressed.len()) as u64).to_le_bytes());
        image.extend_from_slice(&(index.len() as u64).to_le_bytes());
        image.extend_from_slice(&sha256(&compressed));
        image.extend_from_slice(&compressed);
        image.extend_from_slice(&index);
        let path = write_temp(&image);
        assert!(matches!(
            FpkReader::open(&path),
            Err(FpkError::Malformed(
                "block expands beyond the format's ratio"
            ))
        ));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn hash_index_chunks_that_share_bytes_are_rejected() {
        let records: Vec<String> = (0..1500).map(|i| format!("f{i:05}|{i}")).collect();
        let (mut image, locators) =
            super::pack_with_locators(&records, 1, CODEC_ZSTD_COLUMNAR, 0, BLOCK_TARGET_DEFAULT);
        let entries = locators
            .iter()
            .enumerate()
            .map(|(i, l)| HashEntry {
                key: i as u64 * 7919,
                block: l.block,
                row: l.row,
            })
            .collect();
        append_hash_index(&mut image, entries);
        let path = write_temp(&image);
        assert!(FpkReader::open(&path).unwrap().has_hash_index());
        std::fs::remove_file(&path).ok();

        let trailer = image.len() - HASH_TRAILER_LEN;
        let directory_offset = u64_at(&image, trailer + 16) as usize;
        let chunks = (trailer - directory_offset) / HASH_DIR_LEN;
        assert!(chunks >= 3, "need several chunks, have {chunks}");
        let first = image[directory_offset + 8..directory_offset + 20].to_vec();
        for chunk in 1..chunks {
            let at = directory_offset + chunk * HASH_DIR_LEN + 8;
            image[at..at + 12].copy_from_slice(&first);
        }
        let path = write_temp(&image);
        assert!(matches!(
            FpkReader::open(&path),
            Err(FpkError::Malformed("index chunks are not contiguous"))
        ));
        std::fs::remove_file(&path).ok();
    }

    /// The layout `open` now insists on is the one both packers have always
    /// written, so every shipped pack must still open.
    #[test]
    fn every_shipped_pack_satisfies_the_layout_checks() {
        // A signatures tree on disk (a bundle, or the installed per-user one)
        // when there is one; the packs compiled in are walked below.
        let root = fission_core::PATHS.signatures_base.clone();
        // FID is installed rather than checked in (ADR 0022); walk it too.
        let fid = fission_core::test_inputs::installed_fid_dir();
        let mut stack: Vec<_> = root.iter().cloned().collect();
        if let Some(fid) = fid
            .as_ref()
            .filter(|fid| root.as_ref().is_none_or(|root| !fid.starts_with(root)))
        {
            stack.push(fid.clone());
        }
        let mut opened = 0usize;
        let mut fid_packs = 0usize;
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "fpk") {
                    if let Err(e) = FpkReader::open(&path) {
                        panic!("{}: {e}", path.display());
                    }
                    opened += 1;
                    fid_packs += usize::from(fid.as_ref().is_some_and(|f| path.starts_with(f)));
                }
            }
        }
        if fid.is_some() {
            assert!(
                fid_packs > 200,
                "only {fid_packs} installed FID packs ({opened} on disk)"
            );
        }
        let mut embedded = 0usize;
        for file in fission_core::resources::embedded_files() {
            if file.file_name().ends_with(".fpk") {
                if let Err(e) = FpkReader::open_resource(&file) {
                    panic!("{}: {e}", file.describe());
                }
                embedded += 1;
            }
        }
        assert!(embedded > 10, "only {embedded} embedded packs");
    }

    #[test]
    fn a_columnar_block_round_trips_through_zstd() {
        let records: Vec<String> = (0..500)
            .map(|i| format!("name{i:04}|{:016x}|lib{}|flag{}", i * 7919, i % 3, i % 2))
            .collect();
        let path = write_temp(&super::pack_with(&records, 1, CODEC_ZSTD_COLUMNAR, 0, 4096));
        let reader = FpkReader::open(&path).unwrap();
        assert!(reader.block_count() > 1, "test needs several blocks");
        let mut all = reader.read_all().unwrap();
        all.sort();
        let mut expected = records;
        expected.sort();
        assert_eq!(all, expected);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn a_ragged_columnar_block_is_rejected() {
        // Fields shifting between records is the failure this layout could
        // produce silently, so a column of the wrong length has to be an error.
        let err = rows_from_columns("a\nb\n\x1ec\n\x1e", 0);
        assert!(matches!(err, Err(FpkError::Corrupt(_))), "got {err:?}");
    }

    #[test]
    fn sorting_on_a_later_column_orders_by_that_column() {
        let records: Vec<String> = vec![
            "3|charlie".to_string(),
            "1|alpha".to_string(),
            "2|bravo".to_string(),
        ];
        let path = write_temp(&super::pack_with(&records, 1, CODEC_ZLIB, 1, 64 * 1024));
        let reader = FpkReader::open(&path).unwrap();
        assert_eq!(
            reader.read_all().unwrap(),
            vec!["1|alpha", "2|bravo", "3|charlie"]
        );
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn a_hash_index_finds_records_without_reading_the_rest() {
        // Sorted by column 1 so payload order and lookup order differ, which is
        // the whole point of carrying an index.
        let records: Vec<String> = (0..2000u64)
            .map(|i| format!("{:016x}|name{:04}|payload", i * 2654435761, i))
            .collect();
        let (mut image, locators) = super::pack_with_locators(&records, 1, CODEC_ZLIB, 1, 4096);
        let entries: Vec<HashEntry> = records
            .iter()
            .zip(&locators)
            .map(|(r, l)| HashEntry {
                key: u64::from_str_radix(r.split('|').next().unwrap(), 16).unwrap(),
                block: l.block,
                row: l.row,
            })
            .collect();
        super::append_hash_index(&mut image, entries);

        let path = write_temp(&image);
        let reader = FpkReader::open(&path).unwrap();
        assert!(reader.has_hash_index());
        assert!(reader.block_count() > 1, "test needs several blocks");

        for i in [0u64, 7, 1999] {
            let key = i * 2654435761;
            let found = reader.records_by_key(key).unwrap();
            assert_eq!(found.len(), 1, "key {key:x}");
            assert!(found[0].contains(&format!("name{i:04}")));
        }
        // A key no record holds returns nothing rather than a near miss.
        assert!(reader.records_by_key(0xdead_beef).unwrap().is_empty());
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn duplicate_keys_all_come_back() {
        // A full hash can name several functions; keeping only one would
        // silently narrow matching.
        let records: Vec<String> = (0..5).map(|i| format!("dup|name{i}|payload")).collect();
        let (mut image, locators) = super::pack_with_locators(&records, 1, CODEC_ZLIB, 1, 64);
        let entries: Vec<HashEntry> = locators
            .iter()
            .map(|l| HashEntry {
                key: 42,
                block: l.block,
                row: l.row,
            })
            .collect();
        super::append_hash_index(&mut image, entries);
        let path = write_temp(&image);
        let reader = FpkReader::open(&path).unwrap();
        assert_eq!(reader.records_by_key(42).unwrap().len(), 5);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn a_run_of_equal_keys_spanning_chunks_comes_back_whole() {
        // The index is chunked, and a repeated key can straddle a boundary in
        // both directions -- the key can be a chunk's first while earlier
        // copies sit at the end of the one before. Searching forward from the
        // chunk that starts with the key loses those. Enough entries here to
        // cross several 512-entry chunks with one key repeated across a
        // boundary.
        let records: Vec<String> = (0..1500u64)
            .map(|i| format!("{i:016x}|record{i:04}"))
            .collect();
        let (mut image, locators) = super::pack_with_locators(&records, 1, CODEC_ZLIB, 0, 4096);
        // Key 7 is carried by 40 records straddling the first chunk boundary.
        let entries: Vec<HashEntry> = locators
            .iter()
            .enumerate()
            .map(|(i, l)| HashEntry {
                key: if (492..532).contains(&i) {
                    7
                } else {
                    1000 + i as u64
                },
                block: l.block,
                row: l.row,
            })
            .collect();
        super::append_hash_index(&mut image, entries);

        let path = write_temp(&image);
        let reader = FpkReader::open(&path).unwrap();
        assert_eq!(
            reader.records_by_key(7).unwrap().len(),
            40,
            "run split across chunks"
        );
        assert_eq!(reader.records_by_key(1000).unwrap().len(), 1);
        assert!(reader.records_by_key(9_999_999).unwrap().is_empty());
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn cached_payload_rows_match_str_lines() {
        for text in [
            "",
            "\n",
            "\n\n",
            "\r",
            "\r\n",
            "a",
            "a\n",
            "a\r",
            "a\r\n",
            "a\n\nb",
            "a\r\n\r\nb\n",
            "\nlast",
            "a\r\rb\n",
            "값\r\n다음\n끝",
            "a\u{2028}b\u{0085}c",
        ] {
            let block = CachedPayloadBlock::new(text.to_owned());
            assert!(block.rows.get().is_none());
            let expected: Vec<_> = text.lines().collect();
            for row in 0..expected.len() + 3 {
                assert_eq!(
                    block.line_at(row),
                    expected.get(row).copied(),
                    "{text:?} row={row}"
                );
            }
            assert_eq!(block.line_at(usize::MAX), None);
        }
    }

    #[test]
    fn hash_rows_share_the_existing_payload_and_preserve_order_under_concurrency() {
        let records: Vec<_> = (0..80).map(|i| format!("key|row{i:04}|payload")).collect();
        let (mut image, locators) = pack_with_locators(&records, 1, CODEC_ZLIB, 1, 64 * 1024);
        append_hash_index(
            &mut image,
            locators
                .iter()
                .map(|l| HashEntry {
                    key: 42,
                    block: l.block,
                    row: l.row,
                })
                .collect(),
        );
        let path = write_temp(&image);
        let reader = FpkReader::open(&path).unwrap();
        assert_eq!(reader.block_count(), 1);
        let public = reader.block_at(0).unwrap();
        let cached = reader.cached_block_at(0).unwrap();
        assert!(
            cached.rows.get().is_none(),
            "ordinary reads must not index lines"
        );
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        for _ in 0..20 {
                            assert_eq!(reader.records_by_key(42).unwrap(), records);
                            assert!(reader.records_by_key(43).unwrap().is_empty());
                        }
                    })
                })
                .collect();
            for handle in handles {
                handle.join().unwrap();
            }
        });
        assert_eq!(cached.rows.get().unwrap().len(), records.len());
        assert!(Arc::ptr_eq(&public, &reader.block_at(0).unwrap()));
        assert!(Arc::ptr_eq(&cached, &reader.cached_block_at(0).unwrap()));
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn indexed_payload_keeps_invalid_locator_errors() {
        let records = vec!["key|one".to_owned()];
        let (mut image, _) = pack_with_locators(&records, 1, CODEC_ZLIB, 1, 4096);
        append_hash_index(
            &mut image,
            vec![HashEntry {
                key: 7,
                block: 0,
                row: 100,
            }],
        );
        let path = write_temp(&image);
        let reader = FpkReader::open(&path).unwrap();
        assert_eq!(
            reader.records_by_key(7).unwrap_err().to_string(),
            "fpk corrupt: hash index points at row 100 of block 0"
        );
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn index_chunks_are_lazy_and_reused_for_distinct_absent_keys() {
        let records: Vec<_> = (0..1500u64).map(|i| format!("record{i}")).collect();
        let (mut image, locators) = pack_with_locators(&records, 1, CODEC_ZLIB, 0, 4096);
        append_hash_index(
            &mut image,
            locators
                .iter()
                .enumerate()
                .map(|(i, l)| HashEntry {
                    key: i as u64 * 10,
                    block: l.block,
                    row: l.row,
                })
                .collect(),
        );
        let path = write_temp(&image);
        let reader = FpkReader::open(&path).unwrap();
        assert!(reader.hash_index_cache.get().is_none());
        assert!(reader.records_by_key(1).unwrap().is_empty());
        let chunks = reader.hash_index_cache.get().unwrap();
        assert_eq!(chunks.len(), 3);
        let first = chunks[0].get().unwrap().as_ptr();
        assert!(chunks[1].get().is_none());
        assert!(chunks[2].get().is_none());
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        for i in 0..1500u64 {
                            assert!(reader.records_by_key(i * 10 + 1).unwrap().is_empty());
                        }
                        assert_eq!(reader.records_by_key(14990).unwrap(), ["record1499"]);
                    })
                })
                .collect();
            for handle in handles {
                handle.join().unwrap();
            }
        });
        assert!(chunks.iter().all(|slot| slot.get().is_some()));
        assert_eq!(chunks[0].get().unwrap().as_ptr(), first);
        assert_eq!(reader.hash_index_cache.get().unwrap().len(), 3);
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn invalid_index_chunks_are_not_cached_and_keep_their_errors() {
        let records = vec!["record".to_owned()];
        let (mut image, locators) = pack_with_locators(&records, 1, CODEC_ZLIB, 0, 4096);
        append_hash_index(
            &mut image,
            vec![HashEntry {
                key: 7,
                block: locators[0].block,
                row: locators[0].row,
            }],
        );
        let trailer = image.len() - HASH_TRAILER_LEN;
        let directory = u64_at(&image, trailer + 16) as usize;
        // Valid compressed bytes with a mismatched directory length.
        let mut wrong_count = image.clone();
        wrong_count[directory + 20..directory + 24].copy_from_slice(&2u32.to_le_bytes());
        // Invalid compressed bytes with a valid directory and payload table.
        let offset = u64_at(&image, directory + 8) as usize;
        image[offset] ^= 0xff;
        for (image, expected) in [
            (wrong_count, "directory says 24"),
            (image, "index chunk at"),
        ] {
            let path = write_temp(&image);
            let reader = FpkReader::open(&path).unwrap();
            let first = reader.records_by_key(7).unwrap_err().to_string();
            assert!(first.contains(expected), "{first}");
            for _ in 0..3 {
                assert_eq!(reader.records_by_key(7).unwrap_err().to_string(), first);
                assert!(reader.hash_index_cache.get().unwrap()[0].get().is_none());
            }
            std::fs::remove_file(path).ok();
        }
    }

    #[test]
    fn a_file_without_a_hash_index_says_so() {
        let path = write_temp(&pack(&["a|1", "b|2"]));
        let reader = FpkReader::open(&path).unwrap();
        assert!(!reader.has_hash_index());
        assert!(matches!(
            reader.records_by_key(1),
            Err(FpkError::Malformed(_))
        ));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn verify_digests_catches_a_payload_flip_that_still_decodes() {
        // zstd frames are written without a checksum. Some single-bit flips in
        // a FID-shaped table decode cleanly to different records -- 437 of
        // 1,496 when this was written -- and only the digest notices.
        let records: Vec<String> = (0..64).map(|i| format!("name{i:03}|lib|{i}")).collect();
        let (mut image, locators) =
            super::pack_with_locators(&records, 1, CODEC_ZSTD_COLUMNAR, 0, BLOCK_TARGET_DEFAULT);
        let entries = locators
            .iter()
            .enumerate()
            .map(|(i, l)| HashEntry {
                key: i as u64,
                block: l.block,
                row: l.row,
            })
            .collect();
        append_hash_index(&mut image, entries);
        let path = write_temp(&image);
        let intact = FpkReader::open(&path).unwrap();
        intact.verify_digests().unwrap();
        let good = intact.read_all().unwrap();
        drop(intact);
        std::fs::remove_file(&path).ok();

        let index_offset = u64_at(&image, 24) as usize;
        let silent = (HEADER_LEN..index_offset)
            .flat_map(|at| (0..8).map(move |bit| (at, bit)))
            .find_map(|(at, bit)| {
                let mut flipped = image.clone();
                flipped[at] ^= 1 << bit;
                let path = write_temp(&flipped);
                let reader = FpkReader::open(&path).ok();
                let decoded_wrong = reader
                    .as_ref()
                    .and_then(|r| r.read_all().ok())
                    .is_some_and(|all| all != good);
                let verdict = decoded_wrong.then(|| reader.unwrap().verify_digests());
                std::fs::remove_file(&path).ok();
                verdict
            })
            .expect("some flip decodes to different records without an error");
        assert!(matches!(silent, Err(FpkError::Corrupt(_))));

        let chunks_start = index_offset + u64_at(&image, 32) as usize;
        let mut chunk_flipped = image.clone();
        chunk_flipped[chunks_start + 8] ^= 0x01;
        let path = write_temp(&chunk_flipped);
        assert!(matches!(
            FpkReader::open(&path).unwrap().verify_digests(),
            Err(FpkError::Corrupt(_))
        ));
        std::fs::remove_file(&path).ok();
    }

    /// The `.fpk` packs are committed binaries that nothing else checks: CI's
    /// setup step only counts them. A truncated, swapped or bit-flipped pack
    /// would load, or quietly answer fewer lookups, until this fails.
    #[test]
    fn every_shipped_pack_matches_its_digests_and_decodes() {
        // A signatures tree on disk (a bundle, or the installed per-user one)
        // when there is one; the packs compiled in are walked below.
        let root = fission_core::PATHS.signatures_base.clone();
        // FID is installed rather than checked in (ADR 0022); walk it too.
        let fid = fission_core::test_inputs::installed_fid_dir();
        let mut stack: Vec<_> = root.iter().cloned().collect();
        if let Some(fid) = fid
            .as_ref()
            .filter(|fid| root.as_ref().is_none_or(|root| !fid.starts_with(root)))
        {
            stack.push(fid.clone());
        }
        let mut checked = 0usize;
        let mut fid_packs = 0usize;
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().is_none_or(|e| e != "fpk") {
                    continue;
                }
                let reader =
                    FpkReader::open(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                reader
                    .verify_digests()
                    .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                reader
                    .read_all()
                    .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                checked += 1;
                fid_packs += usize::from(fid.as_ref().is_some_and(|f| path.starts_with(f)));
            }
        }
        if fid.is_some() {
            assert!(
                fid_packs > 200,
                "only {fid_packs} installed FID packs ({checked} on disk)"
            );
        }
        let mut embedded = 0usize;
        for file in fission_core::resources::embedded_files() {
            if !file.file_name().ends_with(".fpk") {
                continue;
            }
            let reader = FpkReader::open_resource(&file)
                .unwrap_or_else(|e| panic!("{}: {e}", file.describe()));
            reader
                .verify_digests()
                .unwrap_or_else(|e| panic!("{}: {e}", file.describe()));
            reader
                .read_all()
                .unwrap_or_else(|e| panic!("{}: {e}", file.describe()));
            embedded += 1;
        }
        assert!(embedded > 10, "only {embedded} embedded packs");
    }

    #[test]
    fn in_memory_readers_answer_like_a_mapped_one_and_are_checked_alike() {
        let records: Vec<String> = (0..300).map(|i| format!("k{i:03}|v{i}")).collect();
        let image = super::pack_with(&records, 1, CODEC_ZLIB, 0, 512);
        let path = write_temp(&image);
        let mapped = FpkReader::open(&path).unwrap();
        let leaked: &'static [u8] = Box::leak(image.clone().into_boxed_slice());
        let embedded = FpkReader::from_static(leaked).unwrap();
        let owned = FpkReader::from_bytes(image.clone()).unwrap();
        let all = mapped.read_all().unwrap();
        assert_eq!(embedded.read_all().unwrap(), all);
        assert_eq!(owned.read_all().unwrap(), all);
        for key in ["k000", "k150", "k299", "k300", "a"] {
            assert_eq!(
                embedded.block_for(key).unwrap(),
                mapped.block_for(key).unwrap()
            );
        }
        embedded.verify_digests().unwrap();
        std::fs::remove_file(&path).ok();

        let mut truncated = image.clone();
        truncated.truncate(image.len() - 3);
        assert!(FpkReader::from_bytes(truncated).is_err());
        assert!(matches!(
            FpkReader::from_bytes(b"FPK0 not a pack at all".to_vec()),
            Err(FpkError::Malformed("bad magic"))
        ));
    }

    #[test]
    fn key_runs_stay_in_one_block_and_records_for_returns_them_all() {
        let mut records: Vec<String> = Vec::new();
        for key in 0..40 {
            for version in 0..7 {
                records.push(format!("k{key:02}|{version}|{}", "x".repeat(20)));
            }
        }
        // A block target far below one run: without run-keeping every run
        // would straddle blocks.
        let image = super::pack_keeping_key_runs(&records, 1, CODEC_ZSTD_ROW, 64);
        let reader = FpkReader::from_bytes(image).unwrap();
        assert_eq!(reader.block_count(), 40, "one block per run");
        for key in 0..40 {
            let found = reader.records_for(&format!("k{key:02}")).unwrap();
            assert_eq!(found.len(), 7, "k{key:02}");
            assert!(
                found
                    .iter()
                    .enumerate()
                    .all(|(v, r)| r.starts_with(&format!("k{key:02}|{v}|")))
            );
        }
        assert!(reader.records_for("k99").unwrap().is_empty());
        assert!(reader.records_for("a").unwrap().is_empty());

        let split = super::pack_with(&records, 1, CODEC_ZSTD_ROW, 0, 64);
        let reader = FpkReader::from_bytes(split).unwrap();
        assert!(
            (0..40).any(|k| reader.records_for(&format!("k{k:02}")).unwrap().len() != 7),
            "the plain packer splits runs, which is why the run-keeping one exists"
        );
    }

    #[test]
    fn a_non_fpk_file_is_rejected() {
        let path = write_temp(b"not an fpk at all, just some bytes here to fill it out ok?...");
        assert!(matches!(
            FpkReader::open(&path),
            Err(FpkError::Malformed(_))
        ));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn oversized_decompressed_block_is_rejected_without_reading_unbounded() {
        // Pack a valid 64 KiB block, then patch index `raw_len` down to 4 bytes
        // so streaming decode stops at 5 bytes and reports corruption.
        let payload = "a".repeat(64 * 1024);
        let mut image = pack(&[payload.as_str()]);
        let index_offset = u64_at(&image, 24) as usize;
        // index entry: u32 key_len | key | u64 offset | u32 comp_len | u32 raw_len
        let key_len = u32_at(&image, index_offset) as usize;
        let raw_len_off = index_offset + 4 + key_len + 12;
        image[raw_len_off..raw_len_off + 4].copy_from_slice(&4u32.to_le_bytes());
        let path = write_temp(&image);
        let reader = FpkReader::open(&path).unwrap();
        let err = reader.read_all().unwrap_err();
        assert!(matches!(err, FpkError::Corrupt(_)));
        std::fs::remove_file(&path).ok();
    }

    /// What `ApiTypeDatabase::get` did before `first_record_for`: walk the
    /// candidate block and take the first line that starts with `key|`.
    fn first_record_by_scan(reader: &FpkReader, key: &str) -> Option<String> {
        let block = reader.block_for(key).unwrap()?;
        block
            .lines()
            .find(|line| {
                line.strip_prefix(key)
                    .is_some_and(|rest| rest.starts_with('|'))
            })
            .map(str::to_owned)
    }

    #[test]
    fn first_record_for_answers_what_a_block_scan_answers() {
        // Keys that share prefixes, a key repeated with different payloads, a
        // bare key with no `|`, and a block target small enough that runs of
        // one key and of one prefix straddle block boundaries.
        let mut records: Vec<String> = Vec::new();
        for stem in [
            "Create",
            "CreateFile",
            "CreateFileA",
            "CreateFileW",
            "Create_",
            "Z",
        ] {
            records.push(format!("{stem}|int|a:int"));
            records.push(format!("{stem}|long|b:char*"));
        }
        records.push("Bare".to_owned());
        records.push("Bare|void|".to_owned());
        records.push("Bare|int|x:int".to_owned());
        for i in 0..200 {
            records.push(format!("k{i:03}|int|p{i}:int"));
        }
        let image = super::pack_with(&records, 1, CODEC_ZLIB, 0, 96);
        let path = write_temp(&image);
        let reader = FpkReader::open(&path).unwrap();
        assert!(reader.block_count() > 20, "blocks must split the runs");

        let mut probes: Vec<String> = records
            .iter()
            .map(|r| r.split('|').next().unwrap().to_owned())
            .collect();
        for absent in [
            "",
            "A",
            "Bar",
            "Bare_",
            "CreateFil",
            "CreateFileX",
            "k",
            "k0",
            "k999",
            "zz",
            "~",
        ] {
            probes.push(absent.to_owned());
        }
        for probe in &probes {
            assert_eq!(
                reader.first_record_for(probe).unwrap(),
                first_record_by_scan(&reader, probe),
                "probe {probe:?}"
            );
        }
        // The bare line is skipped, not returned, and the first `Bare|` wins.
        assert_eq!(
            reader.first_record_for("Bare").unwrap().as_deref(),
            Some("Bare|void|")
        );
        std::fs::remove_file(&path).ok();
    }
}
