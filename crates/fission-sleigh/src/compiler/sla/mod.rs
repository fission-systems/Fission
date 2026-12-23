use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use flate2::read::ZlibDecoder;

pub const GHIDRA_SLA_MAGIC: &[u8; 3] = b"sla";
pub const GHIDRA_SLA_FORMAT_VERSION: u8 = 4;

mod display;
mod native;
mod packed;
mod symbols;
mod templates;

pub use display::*;
pub use native::*;
pub use packed::*;
pub use symbols::*;
pub use templates::*;

#[cfg(test)]
mod tests;
pub fn load_compiled_sla(path: impl AsRef<Path>) -> Result<CompiledSlaArtifact> {
    let path = path.as_ref();
    let bytes = fission_core::resource_fs::read(path)
        .with_context(|| format!("failed to read compiled SLEIGH artifact {path:?}"))?;
    decode_compiled_sla(path.to_path_buf(), &bytes)
}

pub fn load_construct_templates_from_sla(
    path: impl AsRef<Path>,
) -> Result<CompiledSlaTemplateLibrary> {
    let artifact = load_compiled_sla(path)?;
    decode_construct_templates(&artifact)
}

/// Decode the construct templates from `.sla` bytes the caller already read, so a caller that also
/// fingerprints the file reads it from disk once.
pub fn load_construct_templates_from_sla_bytes(
    path: impl AsRef<Path>,
    bytes: &[u8],
) -> Result<CompiledSlaTemplateLibrary> {
    let artifact = decode_compiled_sla(path.as_ref().to_path_buf(), bytes)?;
    decode_construct_templates(&artifact)
}

/// Decode the construct templates from an uncompressed packed element stream:
/// the bytes a `.sla` image holds after its `sla\x04` header, inflated, as
/// `fission_slacomp::compile_slaspec_stream` produces them. `path` only names
/// the source in diagnostics.
pub fn load_construct_templates_from_sla_stream(
    path: impl AsRef<Path>,
    stream: Vec<u8>,
) -> Result<CompiledSlaTemplateLibrary> {
    let path = path.as_ref().to_path_buf();
    if stream.is_empty() {
        return Err(anyhow!("compiled SLEIGH stream is empty: {path:?}"));
    }
    decode_construct_templates(&CompiledSlaArtifact {
        path,
        version: GHIDRA_SLA_FORMAT_VERSION,
        payload: stream,
    })
}

/// Register and userop tables decoded from a `.sla` image without decoding
/// constructor templates or decision trees.
pub struct CompiledSlaRuntimeMaps {
    pub register_map:
        std::collections::BTreeMap<String, crate::compiler::ir::CompiledResolvedVarnode>,
    pub userops: std::collections::BTreeMap<u32, String>,
}

/// Decode only the register and userop tables from an already-inflated `.sla`
/// element stream (the bytes after `sla\x04`).
pub fn load_runtime_maps_from_sla_stream(
    path: impl AsRef<Path>,
    stream: &[u8],
) -> Result<CompiledSlaRuntimeMaps> {
    let path = path.as_ref();
    if stream.is_empty() {
        return Err(anyhow!("compiled SLEIGH stream is empty: {path:?}"));
    }
    decode_runtime_maps(path, GHIDRA_SLA_FORMAT_VERSION, stream)
}

/// Decode only the register and userop tables from raw `.sla` bytes.
pub fn load_runtime_maps_from_sla_bytes(
    path: impl AsRef<Path>,
    bytes: &[u8],
) -> Result<CompiledSlaRuntimeMaps> {
    let artifact = decode_compiled_sla(path.as_ref().to_path_buf(), bytes)?;
    decode_runtime_maps(&artifact.path, artifact.version, &artifact.payload)
}

/// The packed element stream of a `.sla` image: its bytes after the
/// `sla\x04` header, inflated.
pub(crate) fn inflate_sla_image(image: &[u8]) -> Result<Vec<u8>> {
    let artifact = decode_compiled_sla(PathBuf::from("<image>"), image)?;
    if artifact.version != GHIDRA_SLA_FORMAT_VERSION {
        bail!(
            "compiled SLEIGH image has format version {}, expected {GHIDRA_SLA_FORMAT_VERSION}",
            artifact.version
        );
    }
    Ok(artifact.payload)
}

pub fn load_native_language_from_sla(path: impl AsRef<Path>) -> Result<SlaLanguage> {
    Ok(load_construct_templates_from_sla(path)?.native)
}

fn decode_compiled_sla(path: PathBuf, bytes: &[u8]) -> Result<CompiledSlaArtifact> {
    if bytes.len() < 5 {
        return Err(anyhow!("compiled SLEIGH artifact is too short: {path:?}"));
    }
    if &bytes[..3] != GHIDRA_SLA_MAGIC {
        return Err(anyhow!(
            "compiled SLEIGH artifact missing sla magic: {path:?}"
        ));
    }
    let version = bytes[3];
    let mut decoder = ZlibDecoder::new(&bytes[4..]);
    let mut payload = Vec::new();
    decoder
        .read_to_end(&mut payload)
        .with_context(|| format!("failed to decompress compiled SLEIGH payload {path:?}"))?;
    if payload.is_empty() {
        return Err(anyhow!("compiled SLEIGH payload is empty: {path:?}"));
    }
    Ok(CompiledSlaArtifact {
        path,
        version,
        payload,
    })
}
