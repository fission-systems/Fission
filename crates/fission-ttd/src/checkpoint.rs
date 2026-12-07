//! Versioned, bounded persistence for opaque backend checkpoints.

use anyhow::Context;
use bincode::Options;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

const MAGIC: &[u8; 8] = b"FISSTDCP";
const FORMAT_VERSION: u16 = 1;
const HEADER_LEN: usize = 8 + 2 + 8 + 4;
const MAX_BACKEND_ID_BYTES: usize = 256;
const MAX_WIRE_BYTES: u64 = crate::MAX_ARCHIVE_BYTES + 4096;
static TEMP_ID: AtomicU64 = AtomicU64::new(0);

/// Opaque backend-owned checkpoint payload carried through the common TTD API.
///
/// The backend identifier and schema version must be checked before a backend
/// consumes the payload. The payload format remains owned by that backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendCheckpoint {
    backend_id: String,
    schema_version: u16,
    payload: Vec<u8>,
}

impl BackendCheckpoint {
    /// Wrap a backend checkpoint payload with its owner and wire version.
    pub fn new(
        backend_id: impl Into<String>,
        schema_version: u16,
        payload: Vec<u8>,
    ) -> anyhow::Result<Self> {
        let backend_id = backend_id.into();
        anyhow::ensure!(
            !backend_id.trim().is_empty(),
            "checkpoint backend id is empty"
        );
        anyhow::ensure!(
            backend_id.len() <= MAX_BACKEND_ID_BYTES,
            "checkpoint backend id exceeds {MAX_BACKEND_ID_BYTES} bytes"
        );
        anyhow::ensure!(
            schema_version > 0,
            "checkpoint schema version must be nonzero"
        );
        anyhow::ensure!(
            payload.len() as u64 <= crate::MAX_ARCHIVE_BYTES,
            "checkpoint payload exceeds the {} byte limit",
            crate::MAX_ARCHIVE_BYTES
        );
        Ok(Self {
            backend_id,
            schema_version,
            payload,
        })
    }

    /// Backend that owns the payload format.
    pub fn backend_id(&self) -> &str {
        &self.backend_id
    }

    /// Version of the backend-owned payload format.
    pub fn schema_version(&self) -> u16 {
        self.schema_version
    }

    /// Opaque backend payload.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Consume the wrapper and return its payload bytes.
    pub fn into_payload(self) -> Vec<u8> {
        self.payload
    }

    /// Encode a bounded, checksummed backend-neutral checkpoint envelope.
    pub fn to_bytes(&self) -> anyhow::Result<Vec<u8>> {
        let payload = checkpoint_options()
            .serialize(self)
            .context("serialize backend checkpoint")?;
        anyhow::ensure!(
            payload.len() as u64 <= MAX_WIRE_BYTES,
            "backend checkpoint envelope exceeds the {MAX_WIRE_BYTES} byte limit"
        );
        let mut bytes = Vec::with_capacity(HEADER_LEN + payload.len());
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&crc32fast::hash(&payload).to_le_bytes());
        bytes.extend_from_slice(&payload);
        Ok(bytes)
    }

    /// Atomically save the envelope; the parent directory must already exist.
    pub fn save_atomic(&self, path: impl AsRef<Path>) -> anyhow::Result<()> {
        let path = path.as_ref();
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = path
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("checkpoint path has no file name"))?
            .to_string_lossy();
        let id = TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), id));
        let result = (|| -> anyhow::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            file.write_all(&self.to_bytes()?)?;
            file.flush()?;
            file.sync_all()?;
            fs::rename(&temporary, path)?;
            #[cfg(unix)]
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    /// Load and validate a bounded checkpoint envelope from disk.
    pub fn load_from_disk(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let path = path.as_ref();
        let file = File::open(path)?;
        let size = file.metadata()?.len();
        anyhow::ensure!(
            size >= HEADER_LEN as u64 && size <= MAX_WIRE_BYTES + HEADER_LEN as u64,
            "backend checkpoint file size {size} is outside the supported range"
        );
        let mut bytes = Vec::with_capacity(usize::try_from(size)?);
        file.take(MAX_WIRE_BYTES + HEADER_LEN as u64 + 1)
            .read_to_end(&mut bytes)?;
        Self::from_bytes(&bytes)
    }

    /// Decode and validate a checkpoint envelope before exposing its payload.
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        anyhow::ensure!(
            bytes.len() >= HEADER_LEN,
            "truncated backend checkpoint header"
        );
        anyhow::ensure!(&bytes[..8] == MAGIC, "invalid backend checkpoint magic");
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        anyhow::ensure!(
            version == FORMAT_VERSION,
            "unsupported backend checkpoint format version {version}"
        );
        let payload_len = u64::from_le_bytes(bytes[10..18].try_into().expect("fixed header"));
        anyhow::ensure!(
            payload_len <= MAX_WIRE_BYTES,
            "backend checkpoint envelope too large"
        );
        let expected_len = HEADER_LEN
            .checked_add(usize::try_from(payload_len)?)
            .ok_or_else(|| anyhow::anyhow!("backend checkpoint length overflow"))?;
        anyhow::ensure!(
            bytes.len() == expected_len,
            "checkpoint length does not match header"
        );
        let payload = &bytes[HEADER_LEN..];
        let checksum = u32::from_le_bytes(bytes[18..22].try_into().expect("fixed header"));
        anyhow::ensure!(
            crc32fast::hash(payload) == checksum,
            "checkpoint checksum mismatch"
        );
        let checkpoint: Self = checkpoint_options()
            .deserialize(payload)
            .context("deserialize backend checkpoint")?;
        Self::new(
            checkpoint.backend_id,
            checkpoint.schema_version,
            checkpoint.payload,
        )
    }
}

fn checkpoint_options() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_WIRE_BYTES)
        .reject_trailing_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_checkpoint_envelope_round_trips_and_checks_integrity() {
        let checkpoint = BackendCheckpoint::new("fission-emulator", 2, vec![1, 2, 3]).unwrap();
        let bytes = checkpoint.to_bytes().unwrap();
        assert_eq!(BackendCheckpoint::from_bytes(&bytes).unwrap(), checkpoint);

        let mut corrupted = bytes.clone();
        *corrupted.last_mut().unwrap() ^= 0xff;
        assert!(
            BackendCheckpoint::from_bytes(&corrupted)
                .unwrap_err()
                .to_string()
                .contains("checksum")
        );
        assert!(BackendCheckpoint::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn backend_checkpoint_atomic_file_round_trip() {
        let path = std::env::temp_dir().join(format!(
            "fission-ttd-backend-checkpoint-{}-{}.bin",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let checkpoint = BackendCheckpoint::new("test-backend", 7, vec![9, 8, 7]).unwrap();
        checkpoint.save_atomic(&path).unwrap();
        assert_eq!(
            BackendCheckpoint::load_from_disk(&path).unwrap(),
            checkpoint
        );
        fs::remove_file(path).unwrap();
    }
}
