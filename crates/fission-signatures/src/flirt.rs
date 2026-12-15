//! Reader and matcher for IDA FLIRT signature files (`.sig`).
//!
//! A `.sig` file is a prefix tree over the first bytes of a library module,
//! followed at each leaf by a CRC-16 of the bytes after that prefix and the
//! names the module defines. Hex-Rays publishes no specification; the layout
//! below was established from the format as other open tools document it and
//! is written here independently. Nothing is executed and no `.sig` file
//! ships with Fission: they are IDA's or the user's own, read from
//! `--signature-path` (see `docs/CLI.md`).
//!
//! # Layout (all header integers little-endian, body integers big-endian)
//!
//! ```text
//! "IDASGN" version arch file_types os_types app_types features
//!   old_n_functions crc16 ctype[12] library_name_len ctypes_crc16
//!   [n_functions:u32 if v>=6] [pattern_size:u16 if v>=8] [unknown:u16 if v>=10]
//!   library_name
//! body (zlib for v>=7, raw deflate for v5-6, when `features & 0x10`)
//!   tree := count node*count | leaf          (count 0 means leaf)
//!   node := length variant_mask pattern_bytes tree
//!   leaf := (crc_length crc16 module+)+
//! ```
//!
//! # What matching does and does not check
//!
//! A module matches when the pattern prefix matches (variable bytes are
//! wildcards), the CRC over `crc_length` bytes after the prelude matches, and
//! every tail byte matches. A module that names *referenced functions*
//! (it can only be told apart from a sibling by what it calls) matches only
//! when the caller's resolver confirms each reference; with no resolver it
//! does not match, so the result is never a guess.
//! The CRC and tail bytes are checked against the bytes as given: a caller
//! that passes a relocated image sees fewer matches than IDA, never wrong ones.

use flate2::read::{DeflateDecoder, ZlibDecoder};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::io::Read;
use std::path::Path;

const MAGIC: &[u8; 6] = b"IDASGN";
const MIN_VERSION: u8 = 5;
const MAX_VERSION: u8 = 10;
/// Bytes of function prelude the pattern tree covers when the header does not say.
const DEFAULT_PRELUDE: usize = 32;
/// A pattern node is at most 64 bytes (its variant mask is a `u64`).
const MAX_NODE_LEN: usize = 64;
/// Tree depth that no real file reaches: a prelude is 32 bytes and a node at least one.
const MAX_DEPTH: usize = 64;
/// Longest name read from a file.
const MAX_NAME_LEN: usize = 1024;
/// Largest body accepted after inflating.
const MAX_BODY_BYTES: u64 = 256 * 1024 * 1024;

const FEATURE_COMPRESSED: u16 = 0x10;
const FUNCTION_LOCAL: u8 = 0x02;
const FUNCTION_COLLISION: u8 = 0x08;
const PARSE_MORE_PUBLIC_NAMES: u8 = 0x01;
const PARSE_READ_TAIL_BYTES: u8 = 0x02;
const PARSE_READ_REFERENCED: u8 = 0x04;
const PARSE_MORE_SAME_CRC: u8 = 0x08;
const PARSE_MORE_MODULES: u8 = 0x10;

/// Why a `.sig` file was refused.
#[derive(Debug, thiserror::Error)]
pub enum FlirtError {
    #[error("not a FLIRT signature file (missing IDASGN magic)")]
    BadMagic,
    #[error("unsupported FLIRT signature version {0} (supported: 5 to 10)")]
    UnsupportedVersion(u8),
    #[error("FLIRT signature file is truncated")]
    Truncated,
    #[error("FLIRT signature body could not be decompressed")]
    Decompress,
    #[error(
        "FLIRT signature file or body is larger than {MAX_BODY_BYTES} bytes (compressed, uncompressed or decompressed)"
    )]
    TooLarge,
    #[error("FLIRT signature file is malformed: {0}")]
    Malformed(&'static str),
    #[error("cannot read FLIRT signature file: {0}")]
    Io(#[from] std::io::Error),
}

/// What the header says about the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlirtHeader {
    pub version: u8,
    /// IDA's processor id (`0` is x86 including x86-64).
    pub arch: u8,
    pub file_types: u32,
    pub os_types: u16,
    pub app_types: u16,
    pub features: u16,
    pub library_name: String,
    /// Module count the header claims. Informational: it is not trusted.
    pub declared_modules: u32,
    /// Bytes of prelude the tree covers; the CRC starts after them.
    pub pattern_size: u16,
}

/// One name a module defines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlirtName {
    /// Offset from the module start. Offsets in the file are deltas; this is absolute.
    pub offset: u32,
    pub name: String,
    /// A `static` function.
    pub local: bool,
    /// The signature maker could not tell this name from another one.
    pub collision: bool,
}

/// A function a module calls, which must be named before the module can be told apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlirtReference {
    pub offset: u32,
    pub name: String,
    /// The reference points before the module start.
    pub negative_offset: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlirtModule {
    pub crc_length: u8,
    pub crc16: u16,
    /// Module length in bytes.
    pub length: u32,
    pub names: Vec<FlirtName>,
    /// `(offset after the CRC span, value)` pairs that must also match.
    pub tail_bytes: Vec<(u32, u8)>,
    pub references: Vec<FlirtReference>,
}

#[derive(Debug, Clone, Default)]
struct Node {
    bytes: Vec<u8>,
    /// `true` where `bytes[i]` must match; `false` for a variable byte.
    fixed: Vec<bool>,
    children: Vec<Node>,
    modules: Vec<FlirtModule>,
}

/// A module that matched, and where it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlirtMatch<'a> {
    pub module: &'a FlirtModule,
    pub library: &'a str,
}

/// A parsed `.sig` file.
#[derive(Debug, Clone)]
pub struct FlirtDatabase {
    header: FlirtHeader,
    root: Node,
    module_count: usize,
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn u8(&mut self) -> Result<u8, FlirtError> {
        let b = *self.data.get(self.pos).ok_or(FlirtError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], FlirtError> {
        let end = self.pos.checked_add(n).ok_or(FlirtError::Truncated)?;
        let slice = self.data.get(self.pos..end).ok_or(FlirtError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn le16(&mut self) -> Result<u16, FlirtError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn le32(&mut self) -> Result<u32, FlirtError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn be16(&mut self) -> Result<u16, FlirtError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    /// One byte, or two with the high bit of the first set (15 bits, big-endian).
    fn max_2_bytes(&mut self) -> Result<u32, FlirtError> {
        let first = u32::from(self.u8()?);
        if first & 0x80 != 0 {
            Ok(((first & 0x7f) << 8) | u32::from(self.u8()?))
        } else {
            Ok(first)
        }
    }

    /// 1, 2, 4 or 5 bytes; the leading bits of the first byte give the width.
    fn multiple_bytes(&mut self) -> Result<u32, FlirtError> {
        let first = u32::from(self.u8()?);
        if first & 0x80 == 0 {
            return Ok(first);
        }
        if first & 0xc0 != 0xc0 {
            return Ok(((first & 0x7f) << 8) | u32::from(self.u8()?));
        }
        if first & 0xe0 != 0xe0 {
            let rest = self.take(3)?;
            return Ok(((first & 0x3f) << 24)
                | (u32::from(rest[0]) << 16)
                | (u32::from(rest[1]) << 8)
                | u32::from(rest[2]));
        }
        let rest = self.take(4)?;
        Ok(u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]))
    }
}

/// CRC-16 as FLIRT uses it: CRC-16/X-25 with the two result bytes swapped.
pub fn flirt_crc16(data: &[u8]) -> u16 {
    if data.is_empty() {
        return 0;
    }
    let mut crc: u32 = 0xffff;
    for &byte in data {
        let mut bits = u32::from(byte);
        for _ in 0..8 {
            if (crc ^ bits) & 1 != 0 {
                crc = (crc >> 1) ^ 0x8408;
            } else {
                crc >>= 1;
            }
            bits >>= 1;
        }
    }
    let crc = !crc & 0xffff;
    (((crc & 0xff) << 8) | (crc >> 8)) as u16
}

struct ParseState {
    version: u8,
    /// Leaves read so far, bounding work on a file that lies about its size.
    nodes: usize,
    modules: usize,
}

impl ParseState {
    fn offset(&self, r: &mut Reader<'_>) -> Result<u32, FlirtError> {
        if self.version >= 9 {
            r.multiple_bytes()
        } else {
            r.max_2_bytes()
        }
    }

    /// Count of tail bytes or references: absent before v8, `max_2_bytes` for v8-9.
    fn count(&self, r: &mut Reader<'_>) -> Result<u32, FlirtError> {
        match self.version {
            ..=7 => Ok(1),
            8 | 9 => r.max_2_bytes(),
            _ => r.multiple_bytes(),
        }
    }
}

fn parse_names(
    state: &ParseState,
    r: &mut Reader<'_>,
    module: &mut FlirtModule,
) -> Result<u8, FlirtError> {
    let mut offset: u32 = 0;
    loop {
        offset = offset
            .checked_add(state.offset(r)?)
            .ok_or(FlirtError::Malformed("public name offset overflows"))?;
        let mut byte = r.u8()?;
        let (mut local, mut collision) = (false, false);
        if byte < 0x20 {
            local = byte & FUNCTION_LOCAL != 0;
            collision = byte & FUNCTION_COLLISION != 0;
            byte = r.u8()?;
        }
        let mut name = Vec::new();
        while byte >= 0x20 {
            if name.len() >= MAX_NAME_LEN {
                return Err(FlirtError::Malformed("public name is too long"));
            }
            name.push(byte);
            byte = r.u8()?;
        }
        module.names.push(FlirtName {
            offset,
            name: String::from_utf8_lossy(&name).into_owned(),
            local,
            collision,
        });
        if byte & PARSE_MORE_PUBLIC_NAMES == 0 {
            return Ok(byte);
        }
    }
}

fn parse_tail_bytes(
    state: &ParseState,
    r: &mut Reader<'_>,
    module: &mut FlirtModule,
) -> Result<(), FlirtError> {
    let count = state.count(r)?;
    // Each tail byte is at least two bytes in the file.
    if count as usize > r.remaining() / 2 + 1 {
        return Err(FlirtError::Malformed("tail byte count exceeds the file"));
    }
    for _ in 0..count {
        let offset = state.offset(r)?;
        let value = r.u8()?;
        module.tail_bytes.push((offset, value));
    }
    Ok(())
}

fn parse_references(
    state: &ParseState,
    r: &mut Reader<'_>,
    module: &mut FlirtModule,
) -> Result<(), FlirtError> {
    let count = state.count(r)?;
    if count as usize > r.remaining() / 2 + 1 {
        return Err(FlirtError::Malformed("reference count exceeds the file"));
    }
    for _ in 0..count {
        let offset = state.offset(r)?;
        let mut len = u32::from(r.u8()?);
        if len == 0 {
            len = r.multiple_bytes()?;
        }
        if len as usize > MAX_NAME_LEN {
            return Err(FlirtError::Malformed("referenced name is too long"));
        }
        let mut name = r.take(len as usize)?.to_vec();
        // A name that ends in NUL marks an offset before the module start.
        let negative_offset = name.last() == Some(&0);
        if negative_offset {
            name.pop();
        }
        module.references.push(FlirtReference {
            offset,
            name: String::from_utf8_lossy(&name).into_owned(),
            negative_offset,
        });
    }
    Ok(())
}

fn parse_leaf(
    state: &mut ParseState,
    r: &mut Reader<'_>,
    node: &mut Node,
) -> Result<(), FlirtError> {
    loop {
        let crc_length = r.u8()?;
        let crc16 = r.be16()?;
        loop {
            state.modules += 1;
            let mut module = FlirtModule {
                crc_length,
                crc16,
                length: state.offset(r)?,
                names: Vec::new(),
                tail_bytes: Vec::new(),
                references: Vec::new(),
            };
            let flags = parse_names(state, r, &mut module)?;
            if flags & PARSE_READ_TAIL_BYTES != 0 {
                parse_tail_bytes(state, r, &mut module)?;
            }
            if flags & PARSE_READ_REFERENCED != 0 {
                parse_references(state, r, &mut module)?;
            }
            node.modules.push(module);
            if flags & PARSE_MORE_SAME_CRC == 0 {
                if flags & PARSE_MORE_MODULES == 0 {
                    return Ok(());
                }
                break;
            }
        }
    }
}

fn parse_tree(
    state: &mut ParseState,
    r: &mut Reader<'_>,
    node: &mut Node,
    depth: usize,
) -> Result<(), FlirtError> {
    if depth > MAX_DEPTH {
        return Err(FlirtError::Malformed("pattern tree is too deep"));
    }
    let count = r.multiple_bytes()? as usize;
    if count == 0 {
        return parse_leaf(state, r, node);
    }
    // A child is at least three bytes (length, mask, subtree count).
    if count > r.remaining() / 3 + 1 {
        return Err(FlirtError::Malformed("child count exceeds the file"));
    }
    for _ in 0..count {
        state.nodes += 1;
        let len = usize::from(r.u8()?);
        if len > MAX_NODE_LEN {
            return Err(FlirtError::Malformed("pattern node longer than 64 bytes"));
        }
        let mask: u64 = if len < 0x10 {
            u64::from(r.max_2_bytes()?)
        } else if len <= 0x20 {
            u64::from(r.multiple_bytes()?)
        } else {
            let hi = u64::from(r.multiple_bytes()?);
            (hi << 32) | u64::from(r.multiple_bytes()?)
        };
        let mut child = Node::default();
        for i in 0..len {
            // The mask's most significant used bit belongs to the first byte.
            let variable = mask >> (len - 1 - i) & 1 != 0;
            if variable {
                child.bytes.push(0);
                child.fixed.push(false);
            } else {
                child.bytes.push(r.u8()?);
                child.fixed.push(true);
            }
        }
        parse_tree(state, r, &mut child, depth + 1)?;
        node.children.push(child);
    }
    Ok(())
}

fn inflate(version: u8, body: &[u8], max: u64) -> Result<Vec<u8>, FlirtError> {
    fn read_all(mut decoder: impl Read, max: u64) -> Result<Vec<u8>, FlirtError> {
        let mut out = Vec::new();
        (&mut decoder)
            .take(max + 1)
            .read_to_end(&mut out)
            .map_err(|_| FlirtError::Decompress)?;
        if out.len() as u64 > max {
            return Err(FlirtError::TooLarge);
        }
        Ok(out)
    }
    if version < 7 {
        read_all(DeflateDecoder::new(body), max)
    } else {
        read_all(ZlibDecoder::new(body), max)
    }
}

impl FlirtDatabase {
    /// Parse the bytes of a `.sig` file.
    pub fn parse(file: &[u8]) -> Result<Self, FlirtError> {
        Self::parse_limited(file, MAX_BODY_BYTES)
    }

    /// [`Self::parse`] where the file, an uncompressed body and a decompressed
    /// body may each be at most `max` bytes.
    fn parse_limited(file: &[u8], max: u64) -> Result<Self, FlirtError> {
        if file.len() as u64 > max {
            return Err(FlirtError::TooLarge);
        }
        let mut r = Reader::new(file);
        if r.take(6).map_err(|_| FlirtError::BadMagic)? != MAGIC {
            return Err(FlirtError::BadMagic);
        }
        let version = r.u8()?;
        if !(MIN_VERSION..=MAX_VERSION).contains(&version) {
            return Err(FlirtError::UnsupportedVersion(version));
        }
        let arch = r.u8()?;
        let file_types = r.le32()?;
        let os_types = r.le16()?;
        let app_types = r.le16()?;
        let features = r.le16()?;
        let old_n_functions = r.le16()?;
        let _tree_crc = r.le16()?;
        r.take(12)?; // ctype
        let name_len = usize::from(r.u8()?);
        let _ctypes_crc = r.le16()?;
        let declared_modules = if version >= 6 {
            r.le32()?
        } else {
            u32::from(old_n_functions)
        };
        let pattern_size = if version >= 8 { r.le16()? } else { 0 };
        if version >= 10 {
            r.le16()?;
        }
        let library_name = String::from_utf8_lossy(r.take(name_len)?).into_owned();

        let body = &file[r.pos..];
        let inflated;
        let body = if features & FEATURE_COMPRESSED != 0 {
            inflated = inflate(version, body, max)?;
            &inflated[..]
        } else if body.len() as u64 > max {
            return Err(FlirtError::TooLarge);
        } else {
            body
        };

        let mut state = ParseState {
            version,
            nodes: 0,
            modules: 0,
        };
        let mut root = Node::default();
        let mut body_reader = Reader::new(body);
        parse_tree(&mut state, &mut body_reader, &mut root, 0)?;
        if body_reader.remaining() != 0 {
            return Err(FlirtError::Malformed("bytes follow the pattern tree"));
        }

        Ok(Self {
            header: FlirtHeader {
                version,
                arch,
                file_types,
                os_types,
                app_types,
                features,
                library_name,
                declared_modules,
                pattern_size,
            },
            root,
            module_count: state.modules,
        })
    }

    /// Read and parse a `.sig` file from disk.
    ///
    /// The file is read through a bound, not in full: an oversized or sparse
    /// file (or one that is still growing) is refused instead of loaded.
    pub fn open(path: &Path) -> Result<Self, FlirtError> {
        Self::open_limited(path, MAX_BODY_BYTES)
    }

    fn open_limited(path: &Path, max: u64) -> Result<Self, FlirtError> {
        let file = std::fs::File::open(path)?;
        if file.metadata()?.len() > max {
            return Err(FlirtError::TooLarge);
        }
        let mut bytes = Vec::new();
        file.take(max + 1).read_to_end(&mut bytes)?;
        Self::parse_limited(&bytes, max)
    }

    pub fn header(&self) -> &FlirtHeader {
        &self.header
    }

    /// Modules actually present in the tree (the header's count is not trusted).
    pub fn module_count(&self) -> usize {
        self.module_count
    }

    /// Every module in the file, in tree order.
    pub fn modules(&self) -> impl Iterator<Item = &FlirtModule> {
        fn visit<'a>(node: &'a Node, out: &mut Vec<&'a FlirtModule>) {
            out.extend(node.modules.iter());
            for child in &node.children {
                visit(child, out);
            }
        }
        let mut all = Vec::with_capacity(self.module_count);
        visit(&self.root, &mut all);
        all.into_iter()
    }

    fn prelude(&self) -> usize {
        match self.header.pattern_size {
            0 => DEFAULT_PRELUDE,
            n => usize::from(n),
        }
    }

    /// Modules whose start matches `code`, with each referenced function
    /// confirmed by `reference_ok(reference)`. A module with no references
    /// never calls the resolver; with a resolver that always says no, a
    /// module that needs references never matches.
    pub fn identify<'a>(
        &'a self,
        code: &[u8],
        reference_ok: &dyn Fn(&FlirtReference) -> bool,
    ) -> Vec<FlirtMatch<'a>> {
        let mut out = Vec::new();
        self.walk(&self.root, code, 0, reference_ok, &mut out);
        out
    }

    /// [`Self::identify`] without a reference resolver.
    pub fn identify_unreferenced<'a>(&'a self, code: &[u8]) -> Vec<FlirtMatch<'a>> {
        self.identify(code, &|_| false)
    }

    fn walk<'a>(
        &'a self,
        node: &'a Node,
        code: &[u8],
        pos: usize,
        reference_ok: &dyn Fn(&FlirtReference) -> bool,
        out: &mut Vec<FlirtMatch<'a>>,
    ) {
        for module in &node.modules {
            if self.module_matches(module, code, reference_ok) {
                out.push(FlirtMatch {
                    module,
                    library: &self.header.library_name,
                });
            }
        }
        for child in &node.children {
            let end = pos + child.bytes.len();
            let Some(window) = code.get(pos..end) else {
                continue;
            };
            let matches = window
                .iter()
                .zip(child.bytes.iter().zip(&child.fixed))
                .all(|(have, (want, fixed))| !fixed || have == want);
            if matches {
                self.walk(child, code, end, reference_ok, out);
            }
        }
    }

    fn module_matches(
        &self,
        module: &FlirtModule,
        code: &[u8],
        reference_ok: &dyn Fn(&FlirtReference) -> bool,
    ) -> bool {
        let crc_start = self.prelude();
        let crc_end = crc_start + usize::from(module.crc_length);
        if module.crc_length != 0 {
            match code.get(crc_start..crc_end) {
                Some(span) if flirt_crc16(span) == module.crc16 => {}
                _ => return false,
            }
        }
        for &(offset, value) in &module.tail_bytes {
            match code.get(crc_end.saturating_add(offset as usize)) {
                Some(&have) if have == value => {}
                _ => return false,
            }
        }
        module.references.iter().all(reference_ok)
    }
}

/// Where the x86 `call rel32` / `jmp rel32` whose 4-byte operand starts
/// `offset` bytes into `code` lands, for a function whose first byte is at
/// `start`. `None` unless the byte before the operand is `E8` or `E9` and the
/// operand is inside `code`: every other way to reference a function (an
/// absolute address, a `call [mem]`) is left unresolved.
pub fn x86_rel32_target(code: &[u8], start: u64, offset: u32) -> Option<u64> {
    let operand_at = offset as usize;
    let opcode = *code.get(operand_at.checked_sub(1)?)?;
    if opcode != 0xe8 && opcode != 0xe9 {
        return None;
    }
    let operand = code.get(operand_at..operand_at.checked_add(4)?)?;
    let displacement = i32::from_le_bytes(operand.try_into().ok()?);
    Some(
        start
            .wrapping_add(u64::from(offset) + 4)
            .wrapping_add(displacement as i64 as u64),
    )
}

/// The import-table slot the x86 `call [mem]` / `jmp [mem]` whose 4-byte
/// operand starts `offset` bytes into `code` goes through. `None` unless the
/// two bytes before the operand are `FF 15` (`call`) or `FF 25` (`jmp`) with a
/// 32-bit displacement and no base or index register, and the operand is
/// inside `code`.
///
/// The same encoding means two things: in 32-bit code the operand is the
/// slot's address, in 64-bit code it is relative to the next instruction. The
/// caller says which it is analysing.
pub fn x86_indirect_slot(code: &[u8], start: u64, offset: u32, is_64bit: bool) -> Option<u64> {
    let operand_at = offset as usize;
    let opcode = code.get(operand_at.checked_sub(2)?..operand_at)?;
    if opcode != [0xff, 0x15] && opcode != [0xff, 0x25] {
        return None;
    }
    let operand: [u8; 4] = code
        .get(operand_at..operand_at.checked_add(4)?)?
        .try_into()
        .ok()?;
    if is_64bit {
        Some(
            start
                .wrapping_add(u64::from(offset) + 4)
                .wrapping_add(i32::from_le_bytes(operand) as i64 as u64),
        )
    } else {
        Some(u64::from(u32::from_le_bytes(operand)))
    }
}

/// The address of the variable an x86 instruction reads or writes through the
/// 4-byte operand that starts `offset` bytes into `code`, for a function whose
/// first byte is at `start`.
///
/// In 32-bit code the operand is the address itself (`mov eax, [addr]`, `push
/// addr`). In 64-bit code it is a `[rip+disp32]` displacement, and only that
/// form is read: the byte before the operand must be a ModRM byte with mod 00
/// and r/m 101, and the displacement must end the instruction (an instruction
/// with an immediate after it is not read, as its end is not known here).
/// `None` for anything else, or when the operand is outside `code`.
pub fn x86_data_operand(code: &[u8], start: u64, offset: u32, is_64bit: bool) -> Option<u64> {
    let operand_at = offset as usize;
    let operand: [u8; 4] = code
        .get(operand_at..operand_at.checked_add(4)?)?
        .try_into()
        .ok()?;
    if !is_64bit {
        return Some(u64::from(u32::from_le_bytes(operand)));
    }
    let modrm = *code.get(operand_at.checked_sub(1)?)?;
    if modrm & 0xc7 != 0x05 {
        return None;
    }
    Some(
        start
            .wrapping_add(u64::from(offset) + 4)
            .wrapping_add(i32::from_le_bytes(operand) as i64 as u64),
    )
}

/// Whether the name a module gives a referenced import (`GetLastError` in
/// 32-bit signatures, `__imp_GetLastError` in 64-bit ones) is the import
/// `symbol` names. `symbol` is a loader name, `KERNEL32.dll!GetLastError`; an
/// import by ordinal has no name of its own for a module to give.
pub fn flirt_import_name_matches(reference: &str, symbol: &str) -> bool {
    let name = symbol.rsplit_once('!').map_or(symbol, |(_, name)| name);
    if name.is_empty() || reference.is_empty() {
        return false;
    }
    reference == name || reference.strip_prefix("__imp_") == Some(name)
}

/// The name a set of `.sig` files gives one function, and why it is trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlirtNaming {
    /// Name the module gives the function's first byte.
    pub name: String,
    /// Library the `.sig` file names.
    pub library: String,
    /// Length of the module that matched.
    pub module_length: u32,
    /// Names the same module gives at later offsets: `(offset, name)`.
    pub also: Vec<(u32, String)>,
}

/// Every `.sig` file that applies to one program, tried together.
#[derive(Debug, Default)]
pub struct FlirtDatabaseSet {
    pub databases: Vec<FlirtDatabase>,
    /// Files that could not be read, with why. Never silently dropped.
    pub errors: Vec<(std::path::PathBuf, FlirtError)>,
}

impl FlirtDatabase {
    /// Whether the file's processor field covers x86 and x86-64 (IDA's `0`).
    /// Other processors are not recognised yet, so their files never apply.
    pub fn is_x86(&self) -> bool {
        self.header.arch == 0
    }
}

impl FlirtDatabaseSet {
    /// Open each path. `x86` keeps only files for x86 and x86-64 programs.
    /// A file that cannot be parsed is reported in `errors`, not skipped.
    pub fn open_all(paths: &[std::path::PathBuf], x86: bool) -> Self {
        let mut set = Self::default();
        for path in paths {
            match FlirtDatabase::open(path) {
                Ok(db) if db.is_x86() == x86 => set.databases.push(db),
                Ok(_) => {}
                Err(error) => set.errors.push((path.clone(), error)),
            }
        }
        set
    }

    pub fn is_empty(&self) -> bool {
        self.databases.is_empty()
    }

    /// Name the function whose first byte is `code[0]`.
    ///
    /// `extent` is how many bytes the function can occupy: the distance to
    /// the next function start, or to the end of the image. A prefix and a
    /// short CRC leave room for look-alikes, so a module is accepted only if
    /// - it fits in `extent`,
    /// - its CRC and tail bytes match (see [`FlirtDatabase::identify`]),
    /// - it has no references (a module that needs them is considered by
    ///   [`Self::name_function_with`]), and
    /// - every module that survives agrees on one name for the first byte.
    ///
    /// Two modules that disagree, a name the signature maker marked as an
    /// unresolved collision, and the placeholder name `?` yield `None`: an
    /// absent name is cheaper than a wrong one.
    pub fn name_function(&self, code: &[u8], extent: usize) -> Option<FlirtNaming> {
        self.name_function_with(code, extent, &|_| false)
    }

    /// [`Self::name_function`] where a module that names referenced functions
    /// matches only if `reference_ok` confirms each one. The caller knows what
    /// the function's bytes call and what those targets are named; this crate
    /// does not.
    ///
    /// A reference that is not confirmed is a failed one. A caller that also
    /// has references it can never check (a global variable) uses
    /// [`Self::name_function_checked`].
    pub fn name_function_with(
        &self,
        code: &[u8],
        extent: usize,
        reference_ok: &dyn Fn(&FlirtReference) -> bool,
    ) -> Option<FlirtNaming> {
        self.name_function_checked(code, extent, &|reference| {
            if reference_ok(reference) {
                ReferenceCheck::Holds
            } else {
                ReferenceCheck::Fails
            }
        })
    }

    /// [`Self::name_function_with`] where a reference can also be one the
    /// caller has no means to check ([`ReferenceCheck::Unverifiable`]).
    ///
    /// Such a module cannot be accepted: nothing confirms the name. It still
    /// counts as a rival, though. A module told apart from its siblings only
    /// by a global variable it reads is the very case a prefix and a CRC get
    /// wrong, and dropping it would let a sibling without references claim the
    /// function. So if a rival would give the first byte a different name than
    /// the confirmed modules do, the result is `None`.
    pub fn name_function_checked(
        &self,
        code: &[u8],
        extent: usize,
        check: &dyn Fn(&FlirtReference) -> ReferenceCheck,
    ) -> Option<FlirtNaming> {
        let confirmed = self.confirmed_naming(code, extent, &|reference| {
            check(reference) == ReferenceCheck::Holds
        })?;
        // Anything that would match if every unverifiable reference held.
        let rival_differs = self.databases.iter().any(|db| {
            db.identify(code, &|reference| check(reference) != ReferenceCheck::Fails)
                .into_iter()
                .any(|found| match module_answer(found.module, extent) {
                    ModuleAnswer::Unusable => false,
                    ModuleAnswer::Disagrees => true,
                    ModuleAnswer::Name(name) => name.name != confirmed.name,
                })
        });
        if rival_differs { None } else { Some(confirmed) }
    }

    fn confirmed_naming(
        &self,
        code: &[u8],
        extent: usize,
        reference_ok: &dyn Fn(&FlirtReference) -> bool,
    ) -> Option<FlirtNaming> {
        let mut chosen: Option<FlirtNaming> = None;
        // The other names modules give inside the function, by offset; `None`
        // once two modules (or two names of one) disagree about an offset.
        let mut inner: BTreeMap<u32, Option<String>> = BTreeMap::new();
        for db in &self.databases {
            for found in db.identify(code, reference_ok) {
                let module = found.module;
                let first = match module_answer(module, extent) {
                    ModuleAnswer::Unusable => continue,
                    // The module names its own entry two ways.
                    ModuleAnswer::Disagrees => return None,
                    ModuleAnswer::Name(first) => first,
                };
                match &chosen {
                    Some(existing) if existing.name == first.name => {}
                    Some(_) => return None,
                    None => {
                        chosen = Some(FlirtNaming {
                            name: first.name.clone(),
                            library: found.library.to_string(),
                            module_length: module.length,
                            also: Vec::new(),
                        });
                    }
                }
                for name in module
                    .names
                    .iter()
                    .filter(|n| n.offset != 0 && n.offset < module.length && is_usable_name(n))
                {
                    match inner.entry(name.offset) {
                        Entry::Vacant(slot) => {
                            slot.insert(Some(name.name.clone()));
                        }
                        Entry::Occupied(mut slot) => {
                            if slot.get().as_deref() != Some(name.name.as_str()) {
                                slot.insert(None);
                            }
                        }
                    }
                }
            }
        }
        let mut naming = chosen?;
        naming.also = inner
            .into_iter()
            .filter_map(|(offset, name)| name.map(|name| (offset, name)))
            .collect();
        Some(naming)
    }
}

/// What a caller can say about one reference of a module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceCheck {
    /// The reference points at what the module says it does.
    Holds,
    /// It points elsewhere, or at something that is not (yet) known to be it.
    Fails,
    /// The caller has no means to tell: the operand is a global variable's
    /// address, and nothing names the variable.
    Unverifiable,
}

/// A public name worth applying: not empty, not the placeholder `?`, and not
/// one the signature maker marked as an unresolved collision.
fn is_usable_name(name: &FlirtName) -> bool {
    !name.collision && !name.name.is_empty() && name.name != "?"
}

/// What a matching module says the function's first byte is called.
enum ModuleAnswer<'a> {
    /// It does not fit in the function, or it has no usable name there.
    Unusable,
    /// It names the first byte, but with more than one name.
    Disagrees,
    Name(&'a FlirtName),
}

/// The name `module` gives its first byte. A module can list several public
/// names at offset zero (the offsets in the file are deltas); they must all
/// say the same thing, or the module is no answer at all.
fn module_answer(module: &FlirtModule, extent: usize) -> ModuleAnswer<'_> {
    if module.length as usize > extent {
        return ModuleAnswer::Unusable;
    }
    let mut zero = module
        .names
        .iter()
        .filter(|n| n.offset == 0 && is_usable_name(n));
    let Some(first) = zero.next() else {
        return ModuleAnswer::Unusable;
    };
    if zero.any(|other| other.name != first.name) {
        return ModuleAnswer::Disagrees;
    }
    ModuleAnswer::Name(first)
}

#[cfg(test)]
mod tests;
