//! Versioned, bounded persistence for backend-neutral TTD snapshots.
//!
//! This archive preserves snapshot history for later inspection. It does not
//! contain a complete initial machine image or nondeterministic inputs, so it
//! is not by itself a deterministic replay.

use crate::{
    ExecutionSnapshot, MemoryDelta, RegisterState, RegisterValue, ShadowDelta, TTDRecorder,
};
use anyhow::{Context, ensure};
use bincode::Options;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

const MAGIC: &[u8; 8] = b"FISTRACE";
const FORMAT_VERSION: u16 = 1;
const HEADER_LEN: usize = 8 + 2 + 8 + 4;
/// Maximum on-disk archive size accepted by the reader and writer.
pub const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SNAPSHOTS: usize = 1_000_000;
static TEMP_ID: AtomicU64 = AtomicU64::new(0);

/// Identity metadata supplied by the recording backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceManifest {
    /// SHA-256 of the input image, when known.
    pub binary_sha256: Option<String>,
    /// Canonical processor/language identity, when known.
    pub architecture: Option<String>,
    /// Guest OS or execution environment, when known.
    pub operating_system: Option<String>,
    /// Backend that produced the snapshots, such as `fission-emulator`.
    pub backend: String,
}

/// A durable, backend-neutral copy of normalized execution snapshots.
///
/// Since snapshot timestamps use process-local [`Instant`] values, opening an
/// archive assigns fresh timestamps. Step indices and all recorded state are
/// preserved, but elapsed wall-clock timing is not. Backend adapters can use
/// [`TraceArchive::new`] to serialize snapshots without depending on
/// `TTDRecorder`; [`TraceArchive::from_recorder`] is a convenience for the
/// in-memory recorder implementation.
#[derive(Debug, Clone)]
pub struct TraceArchive {
    manifest: TraceManifest,
    snapshots: Vec<ExecutionSnapshot>,
}

impl TraceArchive {
    /// Build an archive from the snapshots still retained by `recorder`.
    pub fn from_recorder(manifest: TraceManifest, recorder: &TTDRecorder) -> anyhow::Result<Self> {
        Self::new(
            manifest,
            recorder.snapshots().into_iter().cloned().collect(),
        )
    }

    /// Build an archive from explicit snapshots, validating its ordering and
    /// memory-delta shape before it can be written.
    pub fn new(manifest: TraceManifest, snapshots: Vec<ExecutionSnapshot>) -> anyhow::Result<Self> {
        ensure!(
            snapshots.len() <= MAX_SNAPSHOTS,
            "trace archive has too many snapshots: {}",
            snapshots.len()
        );
        for pair in snapshots.windows(2) {
            ensure!(
                pair[0].step_index < pair[1].step_index,
                "trace snapshot steps must be strictly increasing"
            );
        }
        for snapshot in &snapshots {
            for delta in &snapshot.memory_deltas {
                ensure!(
                    delta.old_value.len() == delta.new_value.len(),
                    "memory delta at step {} has mismatched old/new widths",
                    snapshot.step_index
                );
            }
        }
        Ok(Self {
            manifest,
            snapshots,
        })
    }

    pub fn manifest(&self) -> &TraceManifest {
        &self.manifest
    }

    pub fn snapshots(&self) -> &[ExecutionSnapshot] {
        &self.snapshots
    }

    pub fn step_range(&self) -> Option<(u64, u64)> {
        Some((
            self.snapshots.first()?.step_index,
            self.snapshots.last()?.step_index,
        ))
    }

    /// Snapshot archives do not claim that replay can reconstruct a complete
    /// machine or reproduce external inputs.
    pub const fn supports_deterministic_replay(&self) -> bool {
        false
    }

    /// Write the archive to any byte sink.
    pub fn write_to(&self, mut writer: impl Write) -> anyhow::Result<()> {
        let wire = WireArchive::from(self);
        let payload = bincode_options()
            .serialize(&wire)
            .context("serialize TTD snapshot archive")?;
        ensure!(
            payload.len() as u64 <= MAX_ARCHIVE_BYTES,
            "TTD archive exceeds the {} byte limit",
            MAX_ARCHIVE_BYTES
        );

        writer.write_all(MAGIC).context("write TTD archive magic")?;
        writer
            .write_all(&FORMAT_VERSION.to_le_bytes())
            .context("write TTD archive version")?;
        writer
            .write_all(&(payload.len() as u64).to_le_bytes())
            .context("write TTD archive payload size")?;
        writer
            .write_all(&crc32fast::hash(&payload).to_le_bytes())
            .context("write TTD archive checksum")?;
        writer
            .write_all(&payload)
            .context("write TTD archive payload")?;
        Ok(())
    }

    /// Read an archive from a byte source, rejecting unsupported versions,
    /// corruption, truncation, trailing data, and oversized payloads.
    pub fn read_from(mut reader: impl Read) -> anyhow::Result<Self> {
        let mut header = [0u8; HEADER_LEN];
        reader
            .read_exact(&mut header)
            .context("read TTD archive header")?;
        ensure!(&header[..8] == MAGIC, "invalid TTD archive magic");
        let version = u16::from_le_bytes([header[8], header[9]]);
        ensure!(
            version == FORMAT_VERSION,
            "unsupported TTD archive version {version}"
        );
        let payload_len = u64::from_le_bytes(header[10..18].try_into().expect("fixed header"));
        ensure!(
            payload_len <= MAX_ARCHIVE_BYTES,
            "TTD archive payload exceeds the {} byte limit",
            MAX_ARCHIVE_BYTES
        );
        let expected_crc = u32::from_le_bytes(header[18..22].try_into().expect("fixed header"));
        let mut payload = vec![0u8; payload_len as usize];
        reader
            .read_exact(&mut payload)
            .context("read TTD archive payload")?;
        let mut trailing = [0u8; 1];
        ensure!(
            reader
                .read(&mut trailing)
                .context("check TTD archive end")?
                == 0,
            "unexpected trailing bytes after TTD archive payload"
        );
        ensure!(
            crc32fast::hash(&payload) == expected_crc,
            "TTD archive checksum mismatch"
        );
        let wire: WireArchive = bincode_options()
            .deserialize(&payload)
            .context("decode TTD archive payload")?;
        Self::new(
            wire.manifest,
            wire.snapshots.into_iter().map(Into::into).collect(),
        )
    }

    /// Atomically replace `path` with this archive using a sibling temporary
    /// file. The destination's parent directory must already exist.
    pub fn save_atomic(&self, path: impl AsRef<Path>) -> anyhow::Result<()> {
        let path = path.as_ref();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = path
            .file_name()
            .context("TTD archive destination has no file name")?
            .to_string_lossy();
        let id = TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), id));

        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
                .with_context(|| format!("create temporary TTD archive {}", temporary.display()))?;
            self.write_to(&mut file)?;
            file.flush().context("flush temporary TTD archive")?;
            file.sync_all().context("sync temporary TTD archive")?;
            fs::rename(&temporary, path)
                .with_context(|| format!("atomically replace TTD archive {}", path.display()))?;
            sync_directory(parent)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    /// Open and decode an archive, checking its file size before allocating.
    pub fn open(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let path = path.as_ref();
        let file =
            File::open(path).with_context(|| format!("open TTD archive {}", path.display()))?;
        let size = file.metadata().context("read TTD archive metadata")?.len();
        ensure!(
            size >= HEADER_LEN as u64 && size <= MAX_ARCHIVE_BYTES + HEADER_LEN as u64,
            "TTD archive file size {size} is outside the supported range"
        );
        Self::read_from(file)
    }
}

fn sync_directory(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    File::open(path)
        .with_context(|| format!("open TTD archive directory {}", path.display()))?
        .sync_all()
        .context("sync TTD archive directory")?;
    Ok(())
}

fn bincode_options() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(MAX_ARCHIVE_BYTES)
}

#[derive(Serialize, Deserialize)]
struct WireArchive {
    manifest: TraceManifest,
    snapshots: Vec<WireSnapshot>,
}

impl From<&TraceArchive> for WireArchive {
    fn from(archive: &TraceArchive) -> Self {
        Self {
            manifest: archive.manifest.clone(),
            snapshots: archive.snapshots.iter().map(Into::into).collect(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WireSnapshot {
    step_index: u64,
    registers: Vec<(String, WireRegisterValue)>,
    pc: u64,
    memory_deltas: Vec<WireMemoryDelta>,
    shadow_deltas: Vec<WireShadowDelta>,
    thread_id: u32,
}

impl From<&ExecutionSnapshot> for WireSnapshot {
    fn from(snapshot: &ExecutionSnapshot) -> Self {
        Self {
            step_index: snapshot.step_index,
            registers: snapshot
                .registers
                .iter_all()
                .map(|(name, value)| (name.to_owned(), value.into()))
                .collect(),
            pc: snapshot.registers.pc,
            memory_deltas: snapshot.memory_deltas.iter().map(Into::into).collect(),
            shadow_deltas: snapshot.shadow_deltas.iter().map(Into::into).collect(),
            thread_id: snapshot.thread_id,
        }
    }
}

impl From<WireSnapshot> for ExecutionSnapshot {
    fn from(snapshot: WireSnapshot) -> Self {
        let mut registers = RegisterState::at(snapshot.pc);
        for (name, value) in snapshot.registers {
            registers.set_value(&name, value.into());
        }
        Self {
            step_index: snapshot.step_index,
            timestamp: Instant::now(),
            registers,
            memory_deltas: snapshot.memory_deltas.into_iter().map(Into::into).collect(),
            shadow_deltas: snapshot.shadow_deltas.into_iter().map(Into::into).collect(),
            thread_id: snapshot.thread_id,
        }
    }
}

#[derive(Serialize, Deserialize)]
enum WireRegisterValue {
    Word(u64),
    Wide(Vec<u8>),
}

impl From<&RegisterValue> for WireRegisterValue {
    fn from(value: &RegisterValue) -> Self {
        match value {
            RegisterValue::Word(value) => Self::Word(*value),
            RegisterValue::Wide(bytes) => Self::Wide(bytes.to_vec()),
        }
    }
}

impl From<WireRegisterValue> for RegisterValue {
    fn from(value: WireRegisterValue) -> Self {
        match value {
            WireRegisterValue::Word(value) => Self::Word(value),
            WireRegisterValue::Wide(bytes) => Self::Wide(bytes.into_boxed_slice()),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WireMemoryDelta {
    address: u64,
    old_value: Vec<u8>,
    new_value: Vec<u8>,
}

impl From<&MemoryDelta> for WireMemoryDelta {
    fn from(delta: &MemoryDelta) -> Self {
        Self {
            address: delta.address,
            old_value: delta.old_value.clone(),
            new_value: delta.new_value.clone(),
        }
    }
}

impl From<WireMemoryDelta> for MemoryDelta {
    fn from(delta: WireMemoryDelta) -> Self {
        Self::new(delta.address, delta.old_value, delta.new_value)
    }
}

#[derive(Serialize, Deserialize)]
struct WireShadowDelta {
    space_id: u64,
    address: u64,
    old_node: Option<u32>,
    new_node: Option<u32>,
}

impl From<&ShadowDelta> for WireShadowDelta {
    fn from(delta: &ShadowDelta) -> Self {
        Self {
            space_id: delta.space_id,
            address: delta.address,
            old_node: delta.old_node,
            new_node: delta.new_node,
        }
    }
}

impl From<WireShadowDelta> for ShadowDelta {
    fn from(delta: WireShadowDelta) -> Self {
        Self {
            space_id: delta.space_id,
            address: delta.address,
            old_node: delta.old_node,
            new_node: delta.new_node,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn manifest() -> TraceManifest {
        TraceManifest {
            binary_sha256: Some("ab".repeat(32)),
            architecture: Some("x86:LE:64:default".into()),
            operating_system: Some("linux".into()),
            backend: "fission-emulator".into(),
        }
    }

    fn archive() -> TraceArchive {
        let mut registers = RegisterState::at(0x1234);
        registers.set("RAX", 7);
        registers.set_bytes("XMM0", &[0xA5; 16]);
        let mut first = ExecutionSnapshot::new(4, registers, 9);
        first.add_memory_delta(MemoryDelta::new(0x2000, vec![0; 2], vec![7; 2]));
        first.add_shadow_delta(ShadowDelta {
            space_id: 3,
            address: 0x2000,
            old_node: None,
            new_node: Some(17),
        });
        let second = ExecutionSnapshot::new(8, RegisterState::at(0x5678).with("RBX", 9), 9);
        TraceArchive::new(manifest(), vec![first, second]).unwrap()
    }

    #[test]
    fn archive_round_trips_manifest_register_widths_and_deltas() {
        let archive = archive();
        assert!(!archive.supports_deterministic_replay());
        let mut bytes = Vec::new();
        archive.write_to(&mut bytes).unwrap();
        let restored = TraceArchive::read_from(Cursor::new(bytes)).unwrap();

        assert_eq!(restored.manifest(), archive.manifest());
        assert_eq!(restored.step_range(), Some((4, 8)));
        assert_eq!(restored.snapshots()[0].registers.get("RAX"), Some(7));
        assert_eq!(
            restored.snapshots()[0].registers.get_bytes("XMM0"),
            Some(vec![0xA5; 16])
        );
        assert_eq!(
            restored.snapshots()[0].memory_deltas[0].new_value,
            vec![7; 2]
        );
        assert_eq!(restored.snapshots()[0].shadow_deltas[0].new_node, Some(17));
        assert_eq!(restored.snapshots()[1].thread_id, 9);
    }

    #[test]
    fn archive_rejects_truncation_checksum_damage_and_trailing_bytes() {
        let archive = archive();
        let mut bytes = Vec::new();
        archive.write_to(&mut bytes).unwrap();

        assert!(TraceArchive::read_from(Cursor::new(&bytes[..bytes.len() - 1])).is_err());
        let mut damaged = bytes.clone();
        *damaged.last_mut().unwrap() ^= 0x80;
        assert!(TraceArchive::read_from(Cursor::new(damaged)).is_err());
        bytes.push(0);
        assert!(TraceArchive::read_from(Cursor::new(bytes)).is_err());
    }

    #[test]
    fn archive_rejects_non_monotonic_steps_and_mismatched_memory_deltas() {
        let snapshots = archive().snapshots;
        let mut reversed = snapshots.clone();
        reversed.reverse();
        assert!(TraceArchive::new(manifest(), reversed).is_err());

        let mut invalid = snapshots;
        invalid[0].memory_deltas[0].new_value.pop();
        assert!(TraceArchive::new(manifest(), invalid).is_err());
    }

    #[test]
    fn archive_reopens_from_a_file_written_atomically() {
        let path = std::env::temp_dir().join(format!(
            "fission-ttd-archive-{}-{}.fisstrace",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let archive = archive();
        archive.save_atomic(&path).unwrap();
        let reopened = TraceArchive::open(&path).unwrap();
        assert_eq!(reopened.step_range(), Some((4, 8)));
        fs::remove_file(path).unwrap();
    }
}
