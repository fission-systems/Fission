//! Packed-binary detection and static unpacking.
//!
//! Detection ([`detect_packing`]) is a loader fact: it reads the file and the
//! parsed sections, never executes anything, and is recorded on every
//! [`crate::loader::LoadedBinary`] as `packing`. Unpacking
//! ([`unpack_static`]) is separate and opt-out at the CLI: it derives a new
//! image from the packed bytes and never modifies the input.

pub mod detect;
pub mod emulated;
pub mod upx;
pub mod vm;

pub use detect::{
    PACKING_SCHEMA_VERSION, PackerIdentity, PackingReport, PackingSignal, PackingSignalKind,
    PackingVerdict, SectionEntropyFact, UnpackSupport, detect_packing,
};
pub use emulated::{
    EMULATED_UNPACK_SCHEMA_VERSION, EmulatedRebuildError, EmulatedRegion, EmulatedUnpackResult,
    MAX_IMPORT_NAME_LEN, ObservedImport, OepEvidence, derived_from_emulated,
};
pub use vm::{
    HandlerPatternSite, HandlerSiteKind, VM_RECOGNITION_SCHEMA_VERSION, VirtualizedRange, VmFamily,
    VmRecognitionReport, VmRecognitionVerdict, VmSignal, VmSignalKind, detect_vm_protection,
};

use serde::Serialize;

/// Where a derived (unpacked) image came from. Carried on the
/// [`crate::loader::LoadedBinary`] built from that image, so every surface
/// can say which bytes it is analysing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnpackProvenance {
    /// Packer family that was undone, e.g. `UPX`.
    pub packer: String,
    /// Compression method that was decoded, e.g. `nrv2e`.
    pub method: String,
    /// The packer's target-format label, e.g. `linux/amd64`.
    pub target: String,
    /// BLAKE3 of the packed input file (the file on disk, unchanged).
    pub packed_hash: String,
    pub packed_size: u64,
    /// Size of the derived image Fission analyses instead.
    pub derived_size: u64,
    /// Entry point the emulated stub transferred control to, when unwrapped
    /// by emulation rather than statically.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oep: Option<u64>,
    /// Guest instructions executed before the emulated OEP was reached.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instructions_executed: Option<u64>,
    /// What the rebuild could not restore exactly (e.g. resources, overlay).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

/// A loadable image derived from a packed input.
#[derive(Debug, Clone)]
pub struct DerivedImage {
    pub bytes: Vec<u8>,
    pub provenance: UnpackProvenance,
}

/// Statically unpack `packed` if it carries a packer Fission can undo.
///
/// `Ok(None)` means there is nothing to unpack (no packer header). An error
/// means a packer header was found but the image could not be rebuilt; the
/// caller decides whether to fall back to analysing the packed bytes.
pub fn unpack_static(packed: &[u8]) -> Result<Option<DerivedImage>, upx::UpxError> {
    let Some(found) = upx::locate_pack_header(packed) else {
        return Ok(None);
    };
    let (bytes, limitations) = upx::unpack(packed, &found)?;
    let provenance = UnpackProvenance {
        packer: "UPX".to_string(),
        method: found.header.method_label().to_string(),
        target: found.header.format_label().to_string(),
        packed_hash: fission_util::blake3::hash(packed).to_hex().to_string(),
        packed_size: packed.len() as u64,
        derived_size: bytes.len() as u64,
        oep: None,
        instructions_executed: None,
        limitations,
    };
    Ok(Some(DerivedImage { bytes, provenance }))
}

impl crate::loader::LoadedBinary {
    /// Load an image derived by [`unpack_static`]. `path` names the packed
    /// input on disk; the returned binary records where its bytes came from
    /// in `unpacked_from`, so no surface mistakes them for the file.
    pub fn from_derived_image(derived: DerivedImage, path: String) -> crate::prelude::Result<Self> {
        let mut binary = Self::from_bytes(derived.bytes, path)?;
        binary.unpacked_from = Some(std::sync::Arc::new(derived.provenance));
        Ok(binary)
    }
}
