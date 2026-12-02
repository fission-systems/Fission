//! Static UPX unpacking: parse UPX's own headers, decompress, and rebuild a
//! loadable image of the original program. Nothing here executes the packed
//! code; the input bytes are only read.

pub mod elf;
pub mod filter;
pub mod header;
pub mod lzma;
pub mod nrv;
pub mod pe;

pub use header::{LocatedHeader, PackHeader, locate_pack_header};

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpxError {
    /// No validated pack header in the file.
    NoPackHeader,
    /// The header names a target format Fission does not unpack.
    UnsupportedFormat(u8),
    /// The header names a compression method Fission does not decode.
    UnsupportedMethod(u8),
    /// The header names a filter Fission does not invert.
    UnsupportedFilter(u8),
    /// A structure is missing, truncated or inconsistent.
    Malformed(String),
    Nrv(nrv::NrvError),
    Lzma(lzma::LzmaError),
    /// The decompressed data does not match the checksum UPX recorded.
    ChecksumMismatch {
        expected: u32,
        actual: u32,
    },
}

impl fmt::Display for UpxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPackHeader => write!(f, "no valid UPX pack header"),
            Self::UnsupportedFormat(id) => write!(f, "UPX target format {id} is not supported"),
            Self::UnsupportedMethod(id) => write!(
                f,
                "UPX compression method {id} ({}) is not supported",
                header::method_label(*id)
            ),
            Self::UnsupportedFilter(id) => write!(f, "UPX filter {id:#04x} is not supported"),
            Self::Malformed(why) => write!(f, "malformed UPX data: {why}"),
            Self::Nrv(e) => write!(f, "{e}"),
            Self::Lzma(e) => write!(f, "{e}"),
            Self::ChecksumMismatch { expected, actual } => write!(
                f,
                "decompressed data checksum {actual:#010x} does not match recorded {expected:#010x}"
            ),
        }
    }
}

impl std::error::Error for UpxError {}

impl From<nrv::NrvError> for UpxError {
    fn from(e: nrv::NrvError) -> Self {
        Self::Nrv(e)
    }
}

impl From<lzma::LzmaError> for UpxError {
    fn from(e: lzma::LzmaError) -> Self {
        Self::Lzma(e)
    }
}

pub(crate) fn malformed(why: impl Into<String>) -> UpxError {
    UpxError::Malformed(why.into())
}

/// Decompress one UPX block of `method` into exactly `u_len` bytes.
pub fn decompress(method: u8, src: &[u8], u_len: usize) -> Result<Vec<u8>, UpxError> {
    use header::method as m;
    match method {
        m::NRV2B_LE32 => Ok(nrv::decompress(src, u_len, nrv::NrvVariant::B)?),
        m::NRV2D_LE32 => Ok(nrv::decompress(src, u_len, nrv::NrvVariant::D)?),
        m::NRV2E_LE32 => Ok(nrv::decompress(src, u_len, nrv::NrvVariant::E)?),
        m::LZMA => decompress_lzma(src, u_len),
        other => Err(UpxError::UnsupportedMethod(other)),
    }
}

/// UPX prefixes its raw LZMA stream with two property bytes:
/// `[(lc + lp) << 3 | pb, lp << 4 | lc]`. The first is redundant with the
/// second and is checked against it.
fn decompress_lzma(src: &[u8], u_len: usize) -> Result<Vec<u8>, UpxError> {
    let (&b0, rest) = src
        .split_first()
        .ok_or_else(|| malformed("empty LZMA block"))?;
    let (&b1, stream) = rest
        .split_first()
        .ok_or_else(|| malformed("LZMA block shorter than its header"))?;
    let props = lzma::LzmaProps {
        pb: u32::from(b0 & 7),
        lp: u32::from(b1 >> 4),
        lc: u32::from(b1 & 15),
    };
    if u32::from(b0 >> 3) != props.lc + props.lp {
        return Err(malformed(format!(
            "LZMA property bytes disagree ({b0:#04x}, {b1:#04x})"
        )));
    }
    Ok(lzma::decompress_raw(stream, props, u_len)?)
}

/// Largest original image Fission will rebuild from a `packed_len`-byte
/// input. UPX ratios on real executables are single digits; 64x leaves wide
/// room for zero-filled data while keeping a crafted header from turning a
/// few kilobytes into gigabytes. Never below 64 MiB, never above 1 GiB.
#[must_use]
pub fn max_unpacked_size(packed_len: usize) -> usize {
    packed_len.saturating_mul(64).clamp(64 << 20, 1 << 30)
}

/// Adler-32 as UPX records it for compressed and uncompressed data.
#[must_use]
pub fn adler32(data: &[u8], seed: u32) -> u32 {
    const MOD: u32 = 65521;
    let mut a = seed & 0xffff;
    let mut b = seed >> 16;
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

/// Whether Fission has a static unpacker for this header's format and
/// method (filters are checked during unpacking).
#[must_use]
pub fn can_unpack(h: &PackHeader) -> bool {
    use header::{format as f, method as m};
    matches!(
        h.format,
        f::LINUX_ELF64_AMD64 | f::LINUX_ELF_I386 | f::WIN32_PE | f::WIN64_PE_AMD64
    ) && matches!(
        h.method,
        m::NRV2B_LE32 | m::NRV2D_LE32 | m::NRV2E_LE32 | m::LZMA
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adler32_matches_reference_values() {
        assert_eq!(adler32(b"", 1), 1);
        assert_eq!(adler32(b"Wikipedia", 1), 0x11e6_0398);
    }

    #[test]
    fn lzma_property_bytes_must_agree() {
        // lc=3 lp=0 pb=2 -> b0 = 3<<3|2 = 0x1a, b1 = 0x03; corrupt b0.
        let err = decompress(header::method::LZMA, &[0x1b ^ 0x08, 0x03, 0, 0, 0, 0, 0], 1);
        assert!(matches!(err, Err(UpxError::Malformed(_))));
    }

    #[test]
    fn unknown_method_is_typed_error() {
        assert_eq!(
            decompress(header::method::ZSTD, &[], 0),
            Err(UpxError::UnsupportedMethod(header::method::ZSTD))
        );
    }
}

/// Rebuild the original image from a packed file whose pack header was
/// located at `found`. Returns the image and the list of things the rebuild
/// could not restore exactly.
pub fn unpack(packed: &[u8], found: &LocatedHeader) -> Result<(Vec<u8>, Vec<String>), UpxError> {
    use header::format as f;
    if !can_unpack(&found.header) {
        return match found.header.format {
            f::LINUX_ELF64_AMD64 | f::LINUX_ELF_I386 | f::WIN32_PE | f::WIN64_PE_AMD64 => {
                Err(UpxError::UnsupportedMethod(found.header.method))
            }
            other => Err(UpxError::UnsupportedFormat(other)),
        };
    }
    match found.header.format {
        f::LINUX_ELF64_AMD64 | f::LINUX_ELF_I386 => elf::unpack(packed, found),
        f::WIN32_PE | f::WIN64_PE_AMD64 => pe::unpack(packed, found),
        other => Err(UpxError::UnsupportedFormat(other)),
    }
}
