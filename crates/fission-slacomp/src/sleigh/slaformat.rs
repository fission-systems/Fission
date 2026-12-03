//! Binary SLA headers, compression and the shared format-ID vocabulary.
//!
//! [`FormatDecode`] decompresses a `.sla` image into a packed decoder.
//! [`FormatEncode`] buffers a packed element stream and compresses it on flush.
//! XML callers use the same IDs through [`register_sla_ids`].

use crate::base::compression::{CompressBuffer};
use crate::base::error::{SlaError, SlaResult};
use crate::base::marshal::{
    IdRegistry, PackedEncode,
};
use std::io::Write;

/// C++ `sla::FORMAT_VERSION` — current version of the `.sla` file.
pub const FORMAT_VERSION: i32 = 4;

pub mod ids;
pub use ids::*;

/// Register the complete SLA vocabulary for an XML decoder's dedicated registry.
pub fn register_sla_ids(registry: &mut IdRegistry) {
    for attribute in ids::ATTRIBUTE_IDS {
        registry.register_attribute(attribute);
    }
    for element in ids::ELEMENT_IDS {
        registry.register_element(element);
    }
}


/// Write a valid header, including the format version number, to the writer.
pub fn write_sla_header<W: Write>(s: &mut W) -> std::io::Result<()> {
    // C++ `header[3] = FORMAT_VERSION`: int4 -> char truncation (version 4).
    let header = [b's', b'l', b'a', FORMAT_VERSION as u8];
    s.write_all(&header)
}

/// The encoder for the `.sla` file format (C++ `FormatEncode : PackedEncode`).
///
/// This provides the format header, does compression, and encodes the raw
/// data elements/attributes.  The C++ class layers a `PackedEncode` over a
/// `CompressBuffer` `streambuf`; the Rust composes a [`PackedEncode`] that
/// writes into a `Vec<u8>`, then compresses that buffer through a
/// [`CompressBuffer`] on `flush`.
pub struct FormatEncode<W: Write> {
    /// The uncompressed packed bytes accumulated so far.
    buffer: Vec<u8>,
    /// The backing writer that receives the header + compressed bytes.
    out: W,
    /// Compression level (`-1` = zlib default, matching the C++ tree).
    level: i32,
    /// Whether the header has been written to `out` yet.
    header_written: bool,
}

impl<W: Write> FormatEncode<W> {
    /// Initialize an encoder at a specific compression level (C++ writes the
    /// header to the backing stream in the constructor).
    pub fn new(out: W, level: i32) -> FormatEncode<W> {
        FormatEncode { buffer: Vec::new(), out, level, header_written: false }
    }

    /// Borrow the accumulating packed buffer as a [`PackedEncode`] for the
    /// duration of one encode pass.
    pub fn packed(&mut self) -> PackedEncode<'_> {
        PackedEncode::new(&mut self.buffer)
    }

    /// Flush any buffered bytes in the encoder to the backing stream
    /// (C++ `FormatEncode::flush` -> `compStream.flush()`).
    pub fn flush(&mut self) -> SlaResult<()> {
        if !self.header_written {
            write_sla_header(&mut self.out)
                .map_err(|e| SlaError::lowlevel(format!("Could not write sla header: {e}")))?;
            self.header_written = true;
        }
        let mut comp = CompressBuffer::new(&mut self.out, self.level)?;
        comp.write_all(&self.buffer)
            .map_err(|e| SlaError::lowlevel(format!("Error compressing sla stream: {e}")))?;
        comp.flush()
            .map_err(|e| SlaError::lowlevel(format!("Error flushing sla stream: {e}")))?;
        self.buffer.clear();
        Ok(())
    }
}






