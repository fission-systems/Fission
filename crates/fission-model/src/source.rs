//! Ranged reading of a file or a byte slice.

use std::fs::{File, Metadata};
use std::io::{self, Seek};
#[cfg(not(unix))]
use std::io::{Read, SeekFrom};
use std::path::Path;

/// Bytes that can be read by range.
pub trait Source {
    /// Length in bytes.
    fn len(&self) -> u64;

    /// Whether there are no bytes.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Fill `buffer` from `offset`. A range past the end is an
    /// [`io::ErrorKind::UnexpectedEof`] error.
    fn read_exact_at(&mut self, offset: u64, buffer: &mut [u8]) -> io::Result<()>;
}

impl Source for &[u8] {
    fn len(&self) -> u64 {
        u64::try_from(<[u8]>::len(self)).unwrap_or(u64::MAX)
    }

    fn read_exact_at(&mut self, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
        let bytes = usize::try_from(offset)
            .ok()
            .and_then(|start| self.get(start..start.checked_add(buffer.len())?))
            .ok_or_else(past_end)?;
        buffer.copy_from_slice(bytes);
        Ok(())
    }
}

/// A regular file, read by range and never mapped.
pub struct FileSource {
    file: File,
    /// Where reading the file from its open position would start.
    start: u64,
    len: u64,
}

impl FileSource {
    /// Open a regular file. Anything else is an
    /// [`io::ErrorKind::InvalidInput`] error: a pipe would be consumed.
    ///
    /// The bytes are those a read of the whole path would give, and the file's
    /// position is left alone. On macOS `/dev/fd/N`, and so `/dev/stdin`, is the
    /// caller's own descriptor again: what moved it would take bytes from the
    /// read that follows.
    pub fn open(path: &Path) -> io::Result<Self> {
        // Asked before opening: opening a FIFO blocks until a writer comes.
        require_regular(&std::fs::metadata(path)?)?;
        let mut file = File::open(path)?;
        let metadata = file.metadata()?;
        require_regular(&metadata)?;
        let start = file.stream_position()?;
        Ok(Self {
            len: metadata.len().saturating_sub(start),
            start,
            file,
        })
    }
}

impl Source for FileSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&mut self, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
        let end = u64::try_from(buffer.len())
            .ok()
            .and_then(|count| offset.checked_add(count));
        if end.is_none_or(|end| end > self.len) {
            return Err(past_end());
        }
        read_at(&mut self.file, buffer, self.start + offset)
    }
}

/// Fill `buffer` from `offset` without moving the file's position.
#[cfg(unix)]
fn read_at(file: &mut File, buffer: &mut [u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buffer, offset)
}

/// Fill `buffer` from `offset`. No path here is another view of a descriptor,
/// so the position this moves is the source's own.
#[cfg(not(unix))]
fn read_at(file: &mut File, buffer: &mut [u8], offset: u64) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buffer)
}

fn require_regular(metadata: &Metadata) -> io::Result<()> {
    if metadata.is_file() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ))
    }
}

fn past_end() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "read past the end of the input",
    )
}

/// How many bytes [`Reader`] asks its source for at once.
const WINDOW: u64 = 64 * 1024;

/// The byte order of an integer in a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ByteOrder {
    Little,
    Big,
}

/// A position in a [`Source`], with a window of it buffered so that many small
/// reads do not cost a system call each.
pub(crate) struct Reader<'a> {
    source: &'a mut dyn Source,
    len: u64,
    /// Never past `len`.
    position: u64,
    window: Vec<u8>,
    window_start: u64,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(source: &'a mut dyn Source) -> Self {
        let len = source.len();
        Self {
            source,
            len,
            position: 0,
            window: Vec::new(),
            window_start: 0,
        }
    }

    pub(crate) fn position(&self) -> u64 {
        self.position
    }

    pub(crate) fn remaining(&self) -> u64 {
        self.len - self.position
    }

    /// The buffered bytes from the position on; empty only at the end.
    fn buffered(&mut self) -> io::Result<&[u8]> {
        let inside = self
            .position
            .checked_sub(self.window_start)
            .and_then(|at| usize::try_from(at).ok())
            .filter(|&at| at < self.window.len());
        let at = match inside {
            Some(at) => at,
            None => {
                let count = usize::try_from(self.remaining().min(WINDOW)).unwrap_or(0);
                self.window.resize(count, 0);
                self.window_start = self.position;
                if let Err(error) = self.source.read_exact_at(self.position, &mut self.window) {
                    self.window.clear();
                    return Err(error);
                }
                0
            }
        };
        Ok(&self.window[at..])
    }

    fn advance(&mut self, count: usize) {
        self.position += count as u64;
    }

    fn fill(&mut self, out: &mut [u8]) -> io::Result<()> {
        if out.len() as u64 > self.remaining() {
            return Err(past_end());
        }
        let mut written = 0;
        while written < out.len() {
            let available = self.buffered()?;
            let count = available.len().min(out.len() - written);
            out[written..written + count].copy_from_slice(&available[..count]);
            written += count;
            self.advance(count);
        }
        Ok(())
    }

    fn array<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let mut out = [0; N];
        self.fill(&mut out)?;
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> io::Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u16(&mut self, order: ByteOrder) -> io::Result<u16> {
        let bytes = self.array()?;
        Ok(match order {
            ByteOrder::Little => u16::from_le_bytes(bytes),
            ByteOrder::Big => u16::from_be_bytes(bytes),
        })
    }

    pub(crate) fn u32(&mut self, order: ByteOrder) -> io::Result<u32> {
        let bytes = self.array()?;
        Ok(match order {
            ByteOrder::Little => u32::from_le_bytes(bytes),
            ByteOrder::Big => u32::from_be_bytes(bytes),
        })
    }

    pub(crate) fn u64(&mut self, order: ByteOrder) -> io::Result<u64> {
        let bytes = self.array()?;
        Ok(match order {
            ByteOrder::Little => u64::from_le_bytes(bytes),
            ByteOrder::Big => u64::from_be_bytes(bytes),
        })
    }

    /// The next `count` bytes. A count past the end fails before allocating;
    /// the caller bounds a count that is within a large input.
    pub(crate) fn bytes(&mut self, count: u64) -> io::Result<Vec<u8>> {
        if count > self.remaining() {
            return Err(past_end());
        }
        let count = usize::try_from(count).map_err(|_| past_end())?;
        let mut out = vec![0; count];
        self.fill(&mut out)?;
        Ok(out)
    }

    /// Hand `each` the bytes up to `delimiter`, in pieces, and move past the
    /// delimiter. `false` when the input ends before one.
    pub(crate) fn until(&mut self, delimiter: u8, mut each: impl FnMut(&[u8])) -> io::Result<bool> {
        while self.remaining() > 0 {
            let available = self.buffered()?;
            let found = available.iter().position(|&byte| byte == delimiter);
            let count = found.unwrap_or(available.len());
            each(&available[..count]);
            self.advance(count);
            if found.is_some() {
                self.advance(1);
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Move past `count` bytes without reading them.
    pub(crate) fn skip(&mut self, count: u64) -> io::Result<()> {
        if count > self.remaining() {
            return Err(past_end());
        }
        self.position += count;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    #[test]
    fn bytes_past_the_end_fail_without_allocating() {
        let mut data: &[u8] = &[1, 0, 0];
        assert!(Reader::new(&mut data).bytes(u64::MAX).is_err());
    }

    #[test]
    fn integers_in_either_byte_order() {
        let mut data: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
        let mut reader = Reader::new(&mut data);
        assert_eq!(reader.u16(ByteOrder::Little).unwrap(), 0x0201);
        assert_eq!(reader.u32(ByteOrder::Big).unwrap(), 0x0304_0506);
        assert_eq!(
            reader.u64(ByteOrder::Little).unwrap(),
            0x0e0d_0c0b_0a09_0807
        );
        assert_eq!(reader.position(), 14);
        assert_eq!(reader.remaining(), 0);
        assert!(reader.u8().is_err());
    }

    #[test]
    fn reads_and_skips_cross_the_buffered_window() {
        let data: Vec<u8> = (0..200_000_u32).map(|i| (i % 251) as u8).collect();
        let mut slice: &[u8] = &data;
        let mut reader = Reader::new(&mut slice);
        assert_eq!(reader.bytes(70_000).unwrap(), data[..70_000]);
        reader.skip(100_000).unwrap();
        assert_eq!(reader.u8().unwrap(), data[170_000]);
        // A read or a skip that does not fit leaves the position where it was.
        assert!(reader.skip(40_000).is_err());
        assert!(reader.u64(ByteOrder::Little).is_ok());
        assert_eq!(reader.position(), 170_009);
    }

    #[test]
    fn a_slice_refuses_ranges_past_its_end() {
        let mut data: &[u8] = &[1, 2, 3];
        let mut out = [0_u8; 2];
        let error = data.read_exact_at(2, &mut out).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
        assert!(data.read_exact_at(u64::MAX, &mut out).is_err());
        data.read_exact_at(1, &mut out).unwrap();
        assert_eq!(out, [2, 3]);
    }
}
