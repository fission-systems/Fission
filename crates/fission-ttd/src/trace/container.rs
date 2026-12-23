//! The `.fisstrace` container: a header, tagged checksummed sections, and a
//! footer that commits the file.
//!
//! Layout (all integers little-endian):
//!
//! ```text
//! magic "FISSTRCE" | version u16 | min_reader u16
//! section*:  tag [u8;4] | len u64 | payload | crc32(tag,len,payload) u32
//! footer:    the section "END\0" whose payload is the section count u64
//! ```
//!
//! Design points taken from record/replay systems, not their code:
//! * a file without a footer is *incomplete* (a crash mid-recording), never
//!   silently read as a shorter trace (rr's `incomplete` -> `version` rename;
//!   [`write_atomic`] does the same with a temp file);
//! * `min_reader` lets a newer writer add sections an old reader may skip,
//!   while refusing files that require something the reader lacks (rr's
//!   forward-compatibility version);
//! * every section is checksummed, so a flipped byte is an error naming the
//!   section, not a replay that quietly diverges.
//!
//! Sections are opaque here; what goes in them (manifest, input logs,
//! checkpoints) is owned by the modules that produce them.

use std::io::{self, Write};
use std::path::Path;

/// First eight bytes of every trace.
pub const MAGIC: [u8; 8] = *b"FISSTRCE";
/// The format version this crate writes.
pub const FORMAT_VERSION: u16 = 1;
/// The oldest reader that can make sense of what this crate writes.
pub const MIN_READER_VERSION: u16 = 1;
/// A section tag: four bytes, conventionally ASCII.
pub type SectionTag = [u8; 4];
/// The launch manifest section.
pub const TAG_MANIFEST: SectionTag = *b"MNFT";
const TAG_END: SectionTag = *b"END\0";
const HEADER_LEN: usize = 8 + 2 + 2;
const SECTION_OVERHEAD: usize = 4 + 8 + 4;

/// Why a trace could not be read.
#[derive(Debug, PartialEq, Eq)]
pub enum TraceError {
    /// Not a `.fisstrace` at all.
    BadMagic,
    /// Written by a format this reader is too old for.
    TooNew { min_reader: u16, reader: u16 },
    /// Ends before its footer: the recording never finished.
    Incomplete,
    /// A section's checksum does not match its bytes.
    Corrupt { tag: SectionTag },
    /// Bytes after the footer.
    TrailingBytes { left: u64 },
    /// The footer's section count disagrees with what was read.
    SectionCount { footer: u64, found: u64 },
    /// A section the caller required is absent.
    Missing { tag: SectionTag },
    /// A section that should appear once appears again.
    Duplicate { tag: SectionTag },
}

impl std::fmt::Display for TraceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = |t: &SectionTag| {
            String::from_utf8_lossy(t)
                .trim_end_matches('\0')
                .to_string()
        };
        match self {
            Self::BadMagic => f.write_str("not a .fisstrace file"),
            Self::TooNew { min_reader, reader } => write!(
                f,
                "trace needs reader version {min_reader}, this reader is {reader}"
            ),
            Self::Incomplete => f.write_str("trace is incomplete (no footer)"),
            Self::Corrupt { tag } => write!(f, "section {} failed its checksum", name(tag)),
            Self::TrailingBytes { left } => write!(f, "{left} bytes after the footer"),
            Self::SectionCount { footer, found } => {
                write!(f, "footer counts {footer} sections, found {found}")
            }
            Self::Missing { tag } => write!(f, "section {} is missing", name(tag)),
            Self::Duplicate { tag } => write!(f, "section {} appears twice", name(tag)),
        }
    }
}

impl std::error::Error for TraceError {}

/// CRC-32 (IEEE, reflected); small enough not to need a dependency.
fn crc32(parts: &[&[u8]]) -> u32 {
    let mut crc = !0u32;
    for part in parts {
        for &b in *part {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
    }
    !crc
}

/// Builds a trace in memory.
pub struct TraceWriter {
    out: Vec<u8>,
    sections: u64,
}

impl Default for TraceWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl TraceWriter {
    pub fn new() -> Self {
        let mut out = Vec::with_capacity(HEADER_LEN);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&MIN_READER_VERSION.to_le_bytes());
        Self { out, sections: 0 }
    }

    /// Append one section.
    pub fn section(&mut self, tag: SectionTag, payload: &[u8]) -> &mut Self {
        let len = (payload.len() as u64).to_le_bytes();
        let crc = crc32(&[&tag, &len, payload]);
        self.out.extend_from_slice(&tag);
        self.out.extend_from_slice(&len);
        self.out.extend_from_slice(payload);
        self.out.extend_from_slice(&crc.to_le_bytes());
        self.sections += 1;
        self
    }

    /// Write the footer and return the finished bytes.
    pub fn finish(mut self) -> Vec<u8> {
        let count = self.sections.to_le_bytes();
        self.section(TAG_END, &count);
        self.out
    }
}

/// A trace that was read completely and verified.
#[derive(Debug, PartialEq, Eq)]
pub struct Trace<P = Vec<u8>> {
    /// The writer's format version.
    pub version: u16,
    sections: Vec<(SectionTag, P)>,
}

/// A verified trace borrowing its payloads from an immutable input buffer.
pub type TraceView<'a> = Trace<&'a [u8]>;

impl Trace {
    /// Read and verify `bytes`, owning each payload. Unknown sections are kept.
    pub fn read(bytes: &[u8]) -> Result<Self, TraceError> {
        Self::read_with(bytes, |payload| payload.to_vec())
    }
}

impl<'a> TraceView<'a> {
    /// Read and verify `bytes` without copying section payloads.
    pub fn read_view(bytes: &'a [u8]) -> Result<Self, TraceError> {
        Self::read_with(bytes, |payload| payload)
    }
}

impl<P: AsRef<[u8]>> Trace<P> {
    fn read_with<'a>(
        bytes: &'a [u8],
        mut store: impl FnMut(&'a [u8]) -> P,
    ) -> Result<Self, TraceError> {
        if bytes.len() < HEADER_LEN || bytes[..8] != MAGIC {
            return Err(TraceError::BadMagic);
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        let min_reader = u16::from_le_bytes([bytes[10], bytes[11]]);
        if min_reader > FORMAT_VERSION {
            return Err(TraceError::TooNew {
                min_reader,
                reader: FORMAT_VERSION,
            });
        }
        let mut rest = &bytes[HEADER_LEN..];
        let mut sections = Vec::new();
        loop {
            if rest.len() < SECTION_OVERHEAD {
                return Err(TraceError::Incomplete);
            }
            let tag: SectionTag = rest[..4].try_into().expect("4 bytes");
            let len_bytes: [u8; 8] = rest[4..12].try_into().expect("8 bytes");
            let len = u64::from_le_bytes(len_bytes);
            // A length that cannot fit is a cut or corrupt file; either way
            // the commit never completed.
            if len > (rest.len() - SECTION_OVERHEAD) as u64 {
                return Err(TraceError::Incomplete);
            }
            let len = len as usize;
            let payload = &rest[12..12 + len];
            let stored = u32::from_le_bytes(rest[12 + len..16 + len].try_into().expect("4 bytes"));
            if crc32(&[&tag, &len_bytes, payload]) != stored {
                return Err(TraceError::Corrupt { tag });
            }
            rest = &rest[SECTION_OVERHEAD + len..];
            if tag == TAG_END {
                let footer = <[u8; 8]>::try_from(payload)
                    .map(u64::from_le_bytes)
                    .map_err(|_| TraceError::Corrupt { tag })?;
                let found = sections.len() as u64;
                if footer != found {
                    return Err(TraceError::SectionCount { footer, found });
                }
                if !rest.is_empty() {
                    return Err(TraceError::TrailingBytes {
                        left: rest.len() as u64,
                    });
                }
                return Ok(Self { version, sections });
            }
            sections.push((tag, store(payload)));
        }
    }

    /// The payload of the one section tagged `tag`.
    pub fn section(&self, tag: SectionTag) -> Result<&[u8], TraceError> {
        let mut found = self.sections.iter().filter(|(t, _)| *t == tag);
        let first = found.next().ok_or(TraceError::Missing { tag })?;
        if found.next().is_some() {
            return Err(TraceError::Duplicate { tag });
        }
        Ok(first.1.as_ref())
    }

    /// Every section in file order.
    pub fn sections(&self) -> impl Iterator<Item = (SectionTag, &[u8])> {
        self.sections.iter().map(|(t, p)| (*t, p.as_ref()))
    }
}

/// Write `bytes` to `path` so a reader sees either the whole trace or none:
/// a sibling `.incomplete` file is written, synced, then renamed over `path`.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".incomplete");
    let tmp = std::path::PathBuf::from(tmp);
    let result = (|| {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        std::fs::remove_file(&tmp).ok();
    }
    result
}
