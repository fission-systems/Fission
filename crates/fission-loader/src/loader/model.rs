//! Model files are not programs: the check every load makes first.
//!
//! `fission-model` owns what a model file is. This module owns which program
//! formats its signature gives way to. It reads by range, so
//! [`LoaderPipeline::route`](super::pipeline::LoaderPipeline::route) on bytes
//! and [`model_format_of_file`] on the file that holds them agree.

use std::io;
use std::path::Path;

use fission_model::{FileSource, Source, sniff_source};

use super::ModelFormat;
use super::coff::CoffLoader;
use super::formats::{dex, hex, uf2, wasm};
use super::pipeline::{PE_SIGNATURE, looks_like_macho, pe_signature_offset};
use crate::prelude::*;

/// How much of the start the checks below read: a UF2 block, the longest
/// structure they look at.
const HEAD: u64 = 512;
/// How long a first line is read to tell a HEX or S-record file. A longer one
/// is not a record: a real one is far shorter.
const RECORD_LINE: u64 = 64 * 1024;

/// The model format the regular file at `path` claims, as
/// [`LoaderPipeline::route`](super::pipeline::LoaderPipeline::route) finds it,
/// read by range. `Ok(None)` for anything that is not a regular file, which is
/// not opened: a pipe would be consumed before the load reads it.
///
/// # Errors
///
/// The file could not be looked at or read.
pub fn model_format_of_file(path: &Path) -> io::Result<Option<ModelFormat>> {
    if !std::fs::metadata(path)?.is_file() {
        return Ok(None);
    }
    model_format(&mut FileSource::open(path)?)
}

/// Refuse the file at `path` when it is a model file. For a caller that is
/// about to read a whole file as a program.
///
/// # Errors
///
/// [`FissionError::InputIsModel`] for a model file, and [`FissionError::Io`]
/// when the file cannot be read.
pub fn reject_model_file(path: &Path) -> Result<()> {
    match model_format_of_file(path)? {
        Some(format) => Err(model_refusal(format)),
        None => Ok(()),
    }
}

/// The error for a model file given where a program is loaded.
#[must_use]
pub fn model_refusal(format: ModelFormat) -> FissionError {
    FissionError::InputIsModel(format!(
        "input is a model file ({format}), not a program; inspect it with `fission_cli model <file>`"
    ))
}

/// [`model_refusal`] for a member of an archive or a compressed file, which
/// `model` does not read where it is.
pub(crate) fn model_member_refusal(format: ModelFormat) -> FissionError {
    FissionError::InputIsModel(format!(
        "the member is a model file ({format}), not a program; extract it and run `fission_cli model` on the extracted file"
    ))
}

/// [`model_format_of_file`] for bytes that are already read.
pub(crate) fn model_format_of_bytes(mut bytes: &[u8]) -> Option<ModelFormat> {
    // A slice fails to read only past its end, which no check does.
    model_format(&mut bytes).ok().flatten()
}

fn model_format(source: &mut dyn Source) -> io::Result<Option<ModelFormat>> {
    let head = start_of(source, HEAD)?;
    if is_program(source, &head)? {
        return Ok(None);
    }
    let format = sniff_source(source)?;
    if format == Some(ModelFormat::Safetensors) && is_coff_object(&head, source.len()) {
        return Ok(None);
    }
    Ok(format)
}

/// Whether a safetensors signature is in fact a COFF object. An object can
/// have a zero timestamp (`clang` writes one for MinGW targets), where a header
/// length has its top four bytes, so a real one can start like a safetensors
/// file.
///
/// An object also has no optional header. A safetensors file has JSON text in
/// that field, and without this a large one passes the structural check, its
/// text reading as a symbol table inside the file.
fn is_coff_object(head: &[u8], len: u64) -> bool {
    head.get(16..18) == Some(&[0, 0]) && CoffLoader::looks_like_coff_prefix(head, len)
}

/// Whether a program format with a verified magic or record syntax claims the
/// input. A model signature gives way to these and to no other format.
fn is_program(source: &mut dyn Source, head: &[u8]) -> io::Result<bool> {
    // ELF takes in MDT, and the universal Mach-O magic takes in Java classes.
    if head.starts_with(b"\x7fELF")
        || looks_like_macho(head)
        || wasm::WasmLoader::looks_like(head)
        || dex::DexLoader::looks_like(head)
        || uf2::Uf2Loader::looks_like(head)
        || is_record_text(source, head)?
    {
        return Ok(true);
    }
    let Some(offset) = pe_signature_offset(head).map(u64::from) else {
        return Ok(false);
    };
    let mut signature = [0; PE_SIGNATURE.len()];
    if offset + signature.len() as u64 > source.len() {
        return Ok(false);
    }
    source.read_exact_at(offset, &mut signature)?;
    Ok(&signature == PE_SIGNATURE)
}

/// Whether the first line is an Intel HEX or Motorola S-record one, as those
/// two loaders tell it.
fn is_record_text(source: &mut dyn Source, head: &[u8]) -> io::Result<bool> {
    if !matches!(head, [b':', ..] | [b'S' | b's', b'0'..=b'9', ..]) {
        return Ok(false);
    }
    let text = start_of(source, RECORD_LINE)?;
    let line_is_whole = text.len() as u64 == source.len()
        || text.iter().any(|&byte| byte == b'\n' || byte == b'\r');
    Ok(line_is_whole
        && (hex::IntelHexLoader::looks_like(&text)
            || (hex::MotorolaHexLoader::looks_like(&text) && goes_on_as_an_s_record(&text))))
}

/// Whether the first line has only hex digits after its `S` and type, as the
/// S-record loader reads one. `MotorolaHexLoader::looks_like` asks for the
/// start alone, which a safetensors header length can have (`0x3153` is `S1`).
fn goes_on_as_an_s_record(text: &[u8]) -> bool {
    let end = text.iter().position(|&byte| byte == b'\n' || byte == b'\r');
    text[..end.unwrap_or(text.len())]
        .trim_ascii_end()
        .get(2..)
        .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
}

/// The first `count` bytes, or all of a shorter input.
fn start_of(source: &mut dyn Source, count: u64) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; usize::try_from(source.len().min(count)).unwrap_or(0)];
    source.read_exact_at(0, &mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `start` followed by zeros up to `len` bytes, none of them held.
    struct Long {
        start: Vec<u8>,
        len: u64,
    }

    impl Source for Long {
        fn len(&self) -> u64 {
            self.len
        }

        fn read_exact_at(&mut self, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
            buffer.fill(0);
            let from = usize::try_from(offset).map_or(self.start.len(), |at| at);
            let held = self.start.get(from..).unwrap_or_default();
            let count = held.len().min(buffer.len());
            buffer[..count].copy_from_slice(&held[..count]);
            Ok(())
        }
    }

    /// A header of 99,940 bytes reads as an AMD64 COFF header with one section
    /// and a zero timestamp, and the JSON after it as a symbol table that a
    /// file of this size holds.
    #[test]
    fn a_large_safetensors_file_is_not_taken_for_a_coff_object() {
        let mut start = 0x1_8664_u64.to_le_bytes().to_vec();
        start.extend_from_slice(br#"{"__metadata__":{}}"#);
        start.resize(HEAD as usize, b' ');
        let mut shard = Long {
            start,
            len: 40 << 30,
        };
        assert_eq!(
            model_format(&mut shard).expect("reads"),
            Some(ModelFormat::Safetensors)
        );
    }
}
