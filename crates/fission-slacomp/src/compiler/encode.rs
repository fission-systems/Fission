// Modified for Fission from kuna's decompiler/crates/kuna-slacomp/src/encode.rs (Apache-2.0, kuna c6cf22c45f5eb608808e71d6f1e85ff59d243cfe); see the crate README.md.
//! Encode a compiled [`SleighBase`] as a binary `.sla` image or debug XML.
//!
//! The runtime types emit the element stream; [`FormatEncode`] supplies the
//! header, packed encoding and deflate compression used by Ghidra's compiler.

use std::io::Write;

use crate::base::error::SlaResult;
use crate::base::marshal::{PackedEncode, XmlEncode};

use crate::sleigh::slaformat::FormatEncode;
use crate::sleigh::sleighbase::SleighBase;

/// Write the `sla\x04` header and compressed packed element stream.
pub fn encode_to_sla_writer<W: Write>(base: &SleighBase, w: W) -> SlaResult<()> {
    let mut encoder = FormatEncode::new(w);
    {
        let mut packed = encoder.packed();
        base.encode(&mut packed)?;
    }
    encoder.flush()
}

/// Produce the complete binary `.sla` image in memory.
pub fn encode_to_sla_bytes(base: &SleighBase) -> SlaResult<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    encode_to_sla_writer(base, &mut out)?;
    Ok(out)
}

/// The packed element stream alone: what a `.sla` image holds after its
/// `sla\x04` header, before compression.
pub fn encode_to_stream_bytes(base: &SleighBase) -> SlaResult<Vec<u8>> {
    let mut out = Vec::new();
    base.encode(&mut PackedEncode::new(&mut out))?;
    Ok(out)
}

pub(crate) fn encode_to_xml_bytes(base: &SleighBase) -> SlaResult<Vec<u8>> {
    let mut out = Vec::new();
    base.encode(&mut XmlEncode::new(&mut out))?;
    Ok(out)
}
