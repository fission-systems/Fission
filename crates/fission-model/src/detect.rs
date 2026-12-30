//! Which model format bytes claim to be.
//!
//! A signature is cheap and bounded, skips over declared lengths, and works
//! when only the start of a file is there. It decides that a file is *claimed*:
//! a claimed file is never loaded as a program, however broken it is.

use std::fmt;
use std::io;

use serde::Serialize;

use crate::limits::{SAFETENSORS_HEADER_BYTES, SIGNATURE_FIELDS, SIGNATURE_OPCODES};
use crate::onnx;
use crate::pickle::walk::{Walk, WalkEnd, walk};
use crate::source::{ByteOrder, Reader, Source};

/// A model format that is told by its content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ModelFormat {
    Gguf,
    Safetensors,
    Pickle,
    /// The stream of pickles `torch.save` wrote before it used ZIP.
    #[serde(rename = "pytorch-legacy")]
    TorchLegacy,
    Onnx,
}

impl fmt::Display for ModelFormat {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Gguf => "gguf",
            Self::Safetensors => "safetensors",
            Self::Pickle => "pickle",
            Self::TorchLegacy => "pytorch-legacy",
            Self::Onnx => "onnx",
        })
    }
}

/// The format `bytes` claim to be.
pub fn sniff(mut bytes: &[u8]) -> Option<ModelFormat> {
    // A slice fails to read only past its end, which no signature does.
    sniff_source(&mut bytes).ok().flatten()
}

/// The format `source` claims to be.
///
/// # Errors
///
/// The source could not be read.
pub fn sniff_source(source: &mut dyn Source) -> io::Result<Option<ModelFormat>> {
    // As long as the longest fixed prefix, `torch.save`'s in protocol 0.
    let mut start = [0; 28];
    let count = usize::try_from(source.len()).map_or(start.len(), |len| len.min(start.len()));
    let start = &mut start[..count];
    source.read_exact_at(0, start)?;

    if start.starts_with(b"GGUF") {
        return Ok(Some(ModelFormat::Gguf));
    }
    if is_safetensors(source)? {
        return Ok(Some(ModelFormat::Safetensors));
    }
    if is_torch_legacy(start) {
        return Ok(Some(ModelFormat::TorchLegacy));
    }
    let walk = walk(source, SIGNATURE_OPCODES)?;
    if claims_as_binary_pickle(&walk) {
        return Ok(Some(ModelFormat::Pickle));
    }
    if onnx::matches(source, SIGNATURE_FIELDS)? {
        return Ok(Some(ModelFormat::Onnx));
    }
    Ok(claims_as_text_pickle(&walk).then_some(ModelFormat::Pickle))
}

/// A header length that the reference reader takes, then the start of a JSON
/// object. Without the limit, any file whose bytes 4 to 7 are zero passes for a
/// header length: a cabinet, which has its size at 8, reads as one that way.
fn is_safetensors(source: &mut dyn Source) -> io::Result<bool> {
    let mut reader = Reader::new(source);
    if reader.remaining() < 8 {
        return Ok(false);
    }
    let length = reader.u64(ByteOrder::Little)?;
    if length == 0 || length > SAFETENSORS_HEADER_BYTES {
        return Ok(false);
    }
    // JSON may start with whitespace, and the reference reader takes it. A
    // header that is whitespace as far as it is read is still claimed.
    for _ in 0..SAFETENSORS_HEADER_BYTES {
        if reader.remaining() == 0 {
            return Ok(true);
        }
        match reader.u8()? {
            byte if is_json_space(byte) => {}
            b'{' => {
                if reader.remaining() == 0 {
                    return Ok(true);
                }
                let next = reader.u8()?;
                return Ok(matches!(next, b'"' | b'}') || is_json_space(next));
            }
            _ => return Ok(false),
        }
    }
    Ok(true)
}

fn is_json_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

/// The first pickle of a legacy `torch.save` file is its magic number, and the
/// first three import nothing, so it is told by these bytes.
fn is_torch_legacy(start: &[u8]) -> bool {
    /// `LONG1`, ten bytes: `0x1950A86A20F9469CFC6C`.
    const BINARY: &[u8] = b"\x8a\x0a\x6c\xfc\x9c\x46\xf9\x20\x6a\xa8\x50\x19";
    const TEXT: &[u8] = b"L119547037146038801333356L\n.";
    match start {
        [0x80, 2 | 3, rest @ ..] => rest.starts_with(BINARY),
        // From protocol 4 the number is in a frame of 13 bytes.
        [0x80, 4 | 5, 0x95, 13, 0, 0, 0, 0, 0, 0, 0, rest @ ..] => rest.starts_with(BINARY),
        _ => start.starts_with(TEXT),
    }
}

/// From protocol 2 the stream starts with `PROTO`: anything it references
/// claims it, and so does being nothing but pickle as far as it goes.
fn claims_as_binary_pickle(walk: &Walk) -> bool {
    matches!(walk.protocol, Some(2..))
        && (walk.references()
            || walk.crossed_frame.is_some()
            || matches!(
                walk.end,
                WalkEnd::EndOfInput | WalkEnd::Truncated | WalkEnd::Budget
            ))
}

/// Protocols 0 and 1 are printable enough that text can start like them, so
/// only these claim one: a call, an import that is completed, a read across a
/// frame's end, or an import or a finished pickle before the walk runs out.
/// Running out alone is no evidence, as a run of one opcode byte, which padding
/// is, does that too.
fn claims_as_text_pickle(walk: &Walk) -> bool {
    !matches!(walk.protocol, Some(2..))
        && (walk.calls > 0
            || walk.completed_import
            || walk.crossed_frame.is_some()
            || (walk.end == WalkEnd::Budget
                && (walk.first_import_or_call.is_some() || walk.complete_pickles > 0)))
}

/// Whether input that no signature claims is still worth a report as a pickle.
///
/// From protocol 2 a complete pickle or a reference is enough. Before it, text
/// gets that far too, so a stream that claims nothing has to go on to the very
/// end of the input, as a complete pickle or with something imported by name,
/// or be longer than this walk, which is far longer than the signature's.
pub(crate) fn reads_as_a_pickle(walk: &Walk) -> bool {
    let pickle = walk.complete_pickles > 0 || walk.first_import_or_call.is_some();
    if matches!(walk.protocol, Some(2..)) {
        return pickle;
    }
    claims_as_text_pickle(walk)
        || walk.end == WalkEnd::Budget
        || (pickle && walk.end == WalkEnd::EndOfInput)
}
