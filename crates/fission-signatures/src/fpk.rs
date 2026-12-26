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
//! [6..8)    codec         u16   1 = zlib, 2 = zstd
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

/// The `codec` header field names how each block is compressed. Records are
/// stored row by row, byte for byte.
pub const CODEC_ZLIB: u16 = 1;
/// zstd over row blocks: the text tables queried by name.
pub const CODEC_ZSTD_ROW: u16 = 2;

/// Default block size. Bigger blocks compress better and cost more to decode
/// for a single lookup.
pub const BLOCK_TARGET_DEFAULT: usize = 64 * 1024;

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
        if !matches!(codec, CODEC_ZLIB | CODEC_ZSTD_ROW) {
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
        Ok(Self {
            map,
            blocks,
            record_count,
            codec,
            cache: Mutex::new(HashMap::new()),
        })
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
        let bytes = match self.codec {
            CODEC_ZSTD_ROW => {
                let decoder = zstd::stream::read::Decoder::new(raw)
                    .map_err(|e| FpkError::Corrupt(format!("block at {}: {e}", block.offset)))?;
                Self::decode_bounded(decoder, block.raw_len, "block", "index says", block.offset)?
            }
            _ => {
                let decoder = flate2::read::ZlibDecoder::new(raw);
                Self::decode_bounded(decoder, block.raw_len, "block", "index says", block.offset)?
            }
        };
        String::from_utf8(bytes)
            .map_err(|e| FpkError::Corrupt(format!("block at {}: {e}", block.offset)))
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

    /// Check the payload against the SHA-256 in the header.
    ///
    /// Not done by [`FpkReader::open`]: it reads the whole file, and opening is
    /// meant to touch only the index. A zlib block carries its own checksum,
    /// but a zstd frame written by [`pack_with`] does not, so a flipped bit can
    /// decode to the right length with a wrong record. The digest is what
    /// catches that, and only if something compares it.
    pub fn verify_digests(&self) -> Result<(), FpkError> {
        let index_offset = u64_at(&self.map, 24) as usize;
        if sha256(&self.map[HEADER_LEN..index_offset]) != self.map[40..HEADER_LEN] {
            return Err(FpkError::Corrupt(
                "payload does not match its sha256".into(),
            ));
        }
        Ok(())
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

/// How many decoded bytes one compressed byte may claim.
///
/// zlib cannot exceed about 1032:1, and the shipped tables peak at 56.5:1 (a
/// Go typeinfo table). zstd has no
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
/// The container the text tables share, so a table can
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
/// `sort_field` is which `|`-separated column orders the records, and it has a
/// large effect on size: neighbouring names share prefixes. Sorting by a column
/// other than the first means the block index no longer answers lookups by the
/// leading field, which is only right for a table that is always read whole.
pub fn pack_with(
    records: &[String],
    kind: u16,
    codec: u16,
    sort_field: usize,
    block_target: usize,
) -> Vec<u8> {
    pack_keyed(
        records,
        kind,
        codec,
        RecordKey::PipeField(sort_field),
        block_target,
        false,
    )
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
}

fn pack_grouped(
    records: &[String],
    kind: u16,
    codec: u16,
    key: RecordKey,
    block_target: usize,
    keep_key_runs: bool,
) -> Result<Vec<u8>, FpkError> {
    use std::io::Write;

    // Keys are computed once per record: `JsonName` parses JSON, and the
    // sort, run check and index all need them.
    let keys: Vec<String> = records
        .iter()
        .map(|r| key.of(r))
        .collect::<Result<_, _>>()?;
    // Sorted indices, so each record stays paired with its key.
    let mut order: Vec<usize> = (0..records.len()).collect();
    order.sort_by(|a, b| keys[*a].cmp(&keys[*b]));
    let sorted: Vec<&String> = order.iter().map(|i| &records[*i]).collect();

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
        current.push(record);
        size += record.len() + 1;
    }
    if !current.is_empty() {
        groups.push(current);
    }

    let mut payload: Vec<u8> = Vec::new();
    let mut index: Vec<u8> = Vec::new();
    for (group, first_key) in groups.iter().zip(&group_keys) {
        let mut raw = Vec::new();
        for record in group {
            raw.extend_from_slice(record.as_bytes());
            raw.push(b'\n');
        }
        let compressed = if codec == CODEC_ZSTD_ROW {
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
    Ok(out)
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
        image.extend_from_slice(&CODEC_ZSTD_ROW.to_le_bytes());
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

    /// The layout `open` now insists on is the one both packers have always
    /// written, so every shipped pack must still open.
    #[test]
    fn every_shipped_pack_satisfies_the_layout_checks() {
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
            let rows: Vec<_> = block
                .rows()
                .iter()
                .map(|row| &block.text[row.clone()])
                .collect();
            assert_eq!(rows, expected, "{text:?}");
        }
    }

    #[test]
    fn verify_digests_catches_a_payload_flip_that_still_decodes() {
        // zstd frames are written without a checksum. Some single-bit flips
        // decode cleanly to different records, and only the digest notices.
        let records: Vec<String> = (0..64).map(|i| format!("name{i:03}|lib|{i}")).collect();
        let image = super::pack_with(&records, 1, CODEC_ZSTD_ROW, 0, BLOCK_TARGET_DEFAULT);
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
    }

    /// The `.fpk` packs are committed binaries that nothing else checks: CI's
    /// setup step only counts them. A truncated, swapped or bit-flipped pack
    /// would load, or quietly answer fewer lookups, until this fails.
    #[test]
    fn every_shipped_pack_matches_its_digests_and_decodes() {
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
