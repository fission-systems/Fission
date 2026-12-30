//! The archive and compression formats a model file can come in, which are
//! recognized and not analyzed, and the ZIP end record.

use std::fmt;
use std::io;

use crate::source::Source;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wrapper {
    Zip,
    Gzip,
    Zlib,
    Xz,
    Bzip2,
    Tar,
}

impl fmt::Display for Wrapper {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Zip => "zip",
            Self::Gzip => "gzip",
            Self::Zlib => "zlib",
            Self::Xz => "xz",
            Self::Bzip2 => "bzip2",
            Self::Tar => "tar",
        })
    }
}

/// Where a tar header says it is one.
const TAR_MAGIC_AT: usize = 257;

/// The wrapper the first bytes say the input is. A ZIP is also told by its end
/// record ([`zip_end_record`]).
pub(crate) fn magic(source: &mut dyn Source) -> io::Result<Option<Wrapper>> {
    let mut start = [0; TAR_MAGIC_AT + 5];
    let count = usize::try_from(source.len()).map_or(start.len(), |len| len.min(start.len()));
    let start = &mut start[..count];
    source.read_exact_at(0, start)?;
    Ok(match start {
        [b'P', b'K', 3, 4, ..] => Some(Wrapper::Zip),
        [0x1f, 0x8b, ..] => Some(Wrapper::Gzip),
        // The four headers zlib writes. The general rule would also match
        // some text.
        [0x78, 0x01 | 0x5e | 0x9c | 0xda, ..] => Some(Wrapper::Zlib),
        [0xfd, b'7', b'z', b'X', b'Z', 0, ..] => Some(Wrapper::Xz),
        [b'B', b'Z', b'h', b'1'..=b'9', ..] => Some(Wrapper::Bzip2),
        _ if start.get(TAR_MAGIC_AT..) == Some(b"ustar") => Some(Wrapper::Tar),
        _ => None,
    })
}

/// The end-of-central-directory record: its signature, its length without the
/// comment, and where it has the size of the directory.
const END_SIGNATURE: &[u8] = b"PK\x05\x06";
const END_BYTES: usize = 22;
const DIRECTORY_SIZE_AT: usize = 12;
/// The ZIP64 locator that comes before the end record.
const LOCATOR_SIGNATURE: &[u8] = b"PK\x06\x07";
const LOCATOR_BYTES: u64 = 20;
/// The record and the longest comment it can have: how far from the end a
/// reader looks for it.
const END_SEARCH_BYTES: u64 = END_BYTES as u64 + u16::MAX as u64;

/// The offset of an end record that a ZIP reader could take: one near the end
/// whose directory fits before it, or that a ZIP64 locator points past.
pub(crate) fn zip_end_record(source: &mut dyn Source) -> io::Result<Option<u64>> {
    let count = source.len().min(END_SEARCH_BYTES);
    let tail_at = source.len() - count;
    let mut tail = vec![0; usize::try_from(count).unwrap_or(0)];
    source.read_exact_at(tail_at, &mut tail)?;
    // The last one first, as a reader searches.
    for (index, record) in tail.windows(END_BYTES).enumerate().rev() {
        if !record.starts_with(END_SIGNATURE) {
            continue;
        }
        let at = tail_at + index as u64;
        let mut size = [0; 4];
        size.copy_from_slice(&record[DIRECTORY_SIZE_AT..DIRECTORY_SIZE_AT + 4]);
        if u64::from(u32::from_le_bytes(size)) <= at || has_zip64_locator(source, at)? {
            return Ok(Some(at));
        }
    }
    Ok(None)
}

fn has_zip64_locator(source: &mut dyn Source, end_record: u64) -> io::Result<bool> {
    let Some(at) = end_record.checked_sub(LOCATOR_BYTES) else {
        return Ok(false);
    };
    let mut signature = [0; 4];
    source.read_exact_at(at, &mut signature)?;
    Ok(signature == LOCATOR_SIGNATURE)
}
