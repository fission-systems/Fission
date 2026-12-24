//! UPX's `PackHeader`: the `UPX!`-tagged record every UPX-packed file carries.
//!
//! Layout (little-endian formats, header version >= 10):
//!
//! | off | size | field |
//! |----:|-----:|-------|
//! |  0 | 4 | magic `UPX!` |
//! |  4 | 1 | header version |
//! |  5 | 1 | target format id |
//! |  6 | 1 | compression method id |
//! |  7 | 1 | compression level |
//! |  8 | 4 | adler32 of the uncompressed data |
//! | 12 | 4 | adler32 of the compressed data |
//! | 16 | 4 | uncompressed length |
//! | 20 | 4 | compressed length |
//! | 24 | 4 | original file size |
//! | 28 | 1 | filter id |
//! | 29 | 1 | filter call-trick offset |
//! | 30 | 1 | filter MRU count / reserved |
//! | 31 | 1 | header checksum |
//!
//! The checksum is the sum of bytes 4..31 modulo 251. A `UPX!` string alone
//! proves nothing (the stub prints it; programs embed it); the header is
//! accepted only when the checksum matches and every field is in range.

pub const UPX_MAGIC: &[u8; 4] = b"UPX!";
pub const PACK_HEADER_SIZE: usize = 32;

/// Compression method ids UPX records.
pub mod method {
    pub const NRV2B_LE32: u8 = 2;
    pub const NRV2B_8: u8 = 3;
    pub const NRV2B_LE16: u8 = 4;
    pub const NRV2D_LE32: u8 = 5;
    pub const NRV2D_8: u8 = 6;
    pub const NRV2D_LE16: u8 = 7;
    pub const NRV2E_LE32: u8 = 8;
    pub const NRV2E_8: u8 = 9;
    pub const NRV2E_LE16: u8 = 10;
    pub const LZMA: u8 = 14;
    pub const DEFLATE: u8 = 15;
    pub const ZSTD: u8 = 16;
}

/// Target format ids UPX records (those Fission names; others print as ids).
pub mod format {
    pub const WIN32_PE: u8 = 9;
    pub const LINUX_ELF_I386: u8 = 12;
    pub const WINCE_ARM: u8 = 21;
    pub const LINUX_ELF64_AMD64: u8 = 22;
    pub const LINUX_ELF32_ARM_LE: u8 = 23;
    pub const MACH_I386: u8 = 29;
    pub const MACH_ARM: u8 = 32;
    pub const DYLIB_I386: u8 = 33;
    pub const MACH_AMD64: u8 = 34;
    pub const DYLIB_AMD64: u8 = 35;
    pub const WIN64_PE_AMD64: u8 = 36;
    pub const MACH_ARM64: u8 = 37;
    pub const LINUX_ELF64_ARM64: u8 = 42;
    pub const WIN64_PE_ARM64: u8 = 43;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackHeader {
    pub version: u8,
    pub format: u8,
    pub method: u8,
    pub level: u8,
    pub u_adler: u32,
    pub c_adler: u32,
    pub u_len: u32,
    pub c_len: u32,
    pub u_file_size: u32,
    pub filter: u8,
    pub filter_cto: u8,
    pub n_mru: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocatedHeader {
    /// File offset of the `UPX!` magic.
    pub offset: usize,
    pub header: PackHeader,
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

impl PackHeader {
    /// Parse and validate a header starting at `bytes[0]` (the magic).
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let h = bytes.get(..PACK_HEADER_SIZE)?;
        if &h[..4] != UPX_MAGIC {
            return None;
        }
        let version = h[4];
        // Header versions below 10 use a shorter layout no current UPX
        // writes; big-endian formats (id >= 128) are out of scope.
        if !(10..=20).contains(&version) || h[5] >= 128 {
            return None;
        }
        let sum: u32 = h[4..PACK_HEADER_SIZE - 1]
            .iter()
            .map(|&b| u32::from(b))
            .sum();
        if (sum % 251) as u8 != h[PACK_HEADER_SIZE - 1] {
            return None;
        }
        let header = Self {
            version,
            format: h[5],
            method: h[6],
            level: h[7],
            u_adler: le32(h, 8),
            c_adler: le32(h, 12),
            u_len: le32(h, 16),
            c_len: le32(h, 20),
            u_file_size: le32(h, 24),
            filter: h[28],
            filter_cto: h[29],
            n_mru: h[30],
        };
        if header.method == 0 || header.level > 10 || header.c_len > header.u_len {
            return None;
        }
        Some(header)
    }

    #[must_use]
    pub fn method_label(&self) -> &'static str {
        method_label(self.method)
    }

    #[must_use]
    pub fn format_label(&self) -> &'static str {
        match self.format {
            format::WIN32_PE => "win32/pe",
            format::WIN64_PE_AMD64 => "win64/pe",
            format::WINCE_ARM => "wince/arm",
            format::WIN64_PE_ARM64 => "arm64/pe",
            format::LINUX_ELF_I386 => "linux/i386",
            format::LINUX_ELF64_AMD64 => "linux/amd64",
            format::LINUX_ELF32_ARM_LE => "linux/arm",
            format::LINUX_ELF64_ARM64 => "linux/arm64",
            format::MACH_I386 => "macos/i386",
            format::MACH_AMD64 => "macos/amd64",
            format::MACH_ARM64 => "macos/arm64",
            format::MACH_ARM => "macos/arm",
            format::DYLIB_I386 => "macos-dylib/i386",
            format::DYLIB_AMD64 => "macos-dylib/amd64",
            _ => "other",
        }
    }

    /// UPX does not record its own release in the header; the header
    /// version is the closest the file states.
    #[must_use]
    pub fn version_label(&self) -> String {
        format!("header v{}", self.version)
    }
}

#[must_use]
pub fn method_label(id: u8) -> &'static str {
    match id {
        method::NRV2B_LE32 | method::NRV2B_8 | method::NRV2B_LE16 => "nrv2b",
        method::NRV2D_LE32 | method::NRV2D_8 | method::NRV2D_LE16 => "nrv2d",
        method::NRV2E_LE32 | method::NRV2E_8 | method::NRV2E_LE16 => "nrv2e",
        method::LZMA => "lzma",
        method::DEFLATE => "deflate",
        method::ZSTD => "zstd",
        _ => "unknown",
    }
}

/// Find the last valid pack header in `data`. UPX may leave decoy or
/// partial `UPX!` strings earlier (the stub's banner, `l_info`'s magic), so
/// every occurrence is tried and the last one that validates wins: it is
/// the one written after packing finished.
#[must_use]
pub fn locate_pack_header(data: &[u8]) -> Option<LocatedHeader> {
    let mut found = None;
    let mut at = 0;
    while let Some(rel) = find(&data[at..], UPX_MAGIC) {
        let offset = at + rel;
        if let Some(header) = PackHeader::parse(&data[offset..]) {
            found = Some(LocatedHeader { offset, header });
        }
        at = offset + 1;
    }
    found
}

/// First position of `needle` in `hay`. This runs over the whole image on
/// every load, so blocks without the first byte are skipped with a loop the
/// compiler vectorizes, not compared window by window.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    const BLOCK: usize = 64;
    let first = *needle.first()?;
    hay.chunks(BLOCK).enumerate().find_map(|(index, block)| {
        if !block.iter().fold(false, |any, &byte| any | (byte == first)) {
            return None;
        }
        let start = index * BLOCK;
        (start..start + block.len()).find(|&at| hay[at..].starts_with(needle))
    })
}

#[cfg(test)]
pub(crate) fn synth_header(fields: [u8; 4], lens: [u32; 5], filter: [u8; 3]) -> Vec<u8> {
    let mut h = Vec::with_capacity(PACK_HEADER_SIZE);
    h.extend_from_slice(UPX_MAGIC);
    h.extend_from_slice(&fields);
    for l in lens {
        h.extend_from_slice(&l.to_le_bytes());
    }
    h.extend_from_slice(&filter);
    let sum: u32 = h[4..].iter().map(|&b| u32::from(b)).sum();
    h.push((sum % 251) as u8);
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_matches_a_window_scan_across_block_boundaries() {
        for len in [0, 3, 4, 63, 64, 65, 130] {
            for at in 0..len {
                // A lone first byte before the match, and a match that may be
                // cut off by the end of the input.
                let mut hay = vec![0u8; len];
                for (slot, byte) in hay[at..].iter_mut().zip(UPX_MAGIC) {
                    *slot = *byte;
                }
                if at >= 2 {
                    hay[at - 2] = UPX_MAGIC[0];
                }
                let expected = hay.windows(UPX_MAGIC.len()).position(|w| w == UPX_MAGIC);
                assert_eq!(find(&hay, UPX_MAGIC), expected, "len {len}, at {at}");
            }
        }
    }

    #[test]
    fn parses_valid_header_and_rejects_bad_checksum() {
        let h = synth_header(
            [13, format::LINUX_ELF64_AMD64, method::NRV2E_LE32, 8],
            [1, 2, 4096, 1000, 5000],
            [0x49, 0x12, 0],
        );
        let parsed = PackHeader::parse(&h).expect("valid header");
        assert_eq!(parsed.u_len, 4096);
        assert_eq!(parsed.c_len, 1000);
        assert_eq!(parsed.method_label(), "nrv2e");
        assert_eq!(parsed.format_label(), "linux/amd64");

        let mut bad = h.clone();
        bad[31] = bad[31].wrapping_add(1);
        assert!(PackHeader::parse(&bad).is_none());
    }

    #[test]
    fn bare_magic_string_is_not_a_header() {
        let mut data = b"prints UPX! in a banner".to_vec();
        data.extend_from_slice(&[0; 40]);
        assert!(locate_pack_header(&data).is_none());
    }

    #[test]
    fn a_bare_magic_after_a_header_does_not_hide_it() {
        let mut data = Vec::new();
        data.extend_from_slice(&synth_header(
            [13, 9, 2, 8],
            [1, 2, 100, 50, 300],
            [0, 0, 0],
        ));
        data.extend_from_slice(b"junk UPX! junk");
        data.extend_from_slice(&[0; 40]);
        assert_eq!(locate_pack_header(&data).map(|found| found.offset), Some(0));
    }

    #[test]
    fn last_valid_header_wins() {
        let a = synth_header([13, 9, 2, 8], [1, 2, 100, 50, 300], [0, 0, 0]);
        let b = synth_header([13, 9, 14, 8], [1, 2, 200, 60, 300], [0, 0, 0]);
        let mut data = vec![0u8; 8];
        data.extend_from_slice(&a);
        data.extend_from_slice(b"junk");
        let b_off = data.len();
        data.extend_from_slice(&b);
        let found = locate_pack_header(&data).unwrap();
        assert_eq!(found.offset, b_off);
        assert_eq!(found.header.method, method::LZMA);
    }
}
