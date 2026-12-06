//! Versioned, bounded persistence for backend-neutral TTD snapshots.
//!
//! This archive preserves retained snapshots, external input events, and
//! optional opaque per-snapshot backend state for inspection or backend
//! restoration. It does not contain a complete initial machine image, so it
//! is not by itself a deterministic replay.

use crate::{
    ExecutionSnapshot, ExternalInputEvent, ExternalInputResult, MemoryDelta, RegisterState,
    RegisterValue, ShadowDelta, TTDRecorder, TimelinePositionKind, TraceCompleteness, TtdBackend,
    TtdCapabilities, TtdStatusReport,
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
const FORMAT_VERSION: u16 = 6;
const HEADER_LEN: usize = 8 + 2 + 8 + 4;
/// Maximum on-disk archive size accepted by the reader and writer.
pub const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_BACKEND_STATE_TYPE_BYTES: usize = 256;
const MAX_SNAPSHOTS: usize = 1_000_000;
const MAX_EXTERNAL_INPUTS: usize = 1_000_000;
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
    /// Position domain used by the backend, when the recorder reported it.
    pub position_kind: Option<TimelinePositionKind>,
    /// Schema version for the capability contract below, when present.
    pub capability_schema_version: Option<u16>,
    /// Operations and evidence the recording backend reported.
    pub capabilities: Option<TtdCapabilities>,
    /// Whether persisted shadow node IDs have a portable expression arena.
    pub shadow_node_ids_portable: Option<bool>,
}

impl TraceManifest {
    /// Attach the backend's versioned capability report to this recording.
    pub fn with_ttd_status(mut self, status: TtdStatusReport) -> Self {
        self.position_kind = Some(status.capabilities.position_kind);
        self.capability_schema_version = Some(status.schema_version);
        self.capabilities = Some(status.capabilities);
        self
    }
}

/// Opaque backend-owned state paired with one normalized instruction snapshot.
/// The backend and schema version define the payload format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendSnapshotState {
    pub step_index: u64,
    pub state_type: String,
    pub schema_version: u16,
    pub payload: Vec<u8>,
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
    external_inputs: Vec<ExternalInputEvent>,
    backend_states: Vec<BackendSnapshotState>,
    completeness: TraceCompleteness,
    recording_id: Option<u128>,
}

impl TraceArchive {
    /// Build an archive from the snapshots still retained by `recorder`.
    pub fn from_recorder(manifest: TraceManifest, recorder: &TTDRecorder) -> anyhow::Result<Self> {
        let manifest = manifest.with_ttd_status(recorder.ttd_status());
        let mut archive = Self::with_history(
            manifest,
            recorder.snapshots().into_iter().cloned().collect(),
            recorder.external_inputs().to_vec(),
            recorder.ttd_completeness(),
        )?;
        archive.recording_id = recorder.recording_id();
        Ok(archive)
    }

    /// Build an archive from explicit snapshots, validating its ordering and
    /// memory-delta shape before it can be written.
    pub fn new(manifest: TraceManifest, snapshots: Vec<ExecutionSnapshot>) -> anyhow::Result<Self> {
        let completeness = TraceCompleteness {
            retained_range: snapshot_range(&snapshots),
            retained_snapshots: Some(snapshots.len() as u64),
            evicted_snapshots: None,
            retained_external_inputs: Some(0),
            evicted_external_inputs: None,
            retained_backend_states: Some(0),
        };
        Self::with_history(manifest, snapshots, Vec::new(), completeness)
    }

    /// Build an archive from retained snapshots and external inputs, keeping
    /// the backend's reported retention counts alongside the serialized data.
    pub fn with_history(
        manifest: TraceManifest,
        snapshots: Vec<ExecutionSnapshot>,
        external_inputs: Vec<ExternalInputEvent>,
        completeness: TraceCompleteness,
    ) -> anyhow::Result<Self> {
        Self::with_history_and_backend_states(
            manifest,
            snapshots,
            external_inputs,
            Vec::new(),
            completeness,
        )
    }

    /// Build an archive with optional opaque state payloads aligned to its
    /// retained instruction snapshots.
    pub fn with_history_and_backend_states(
        manifest: TraceManifest,
        snapshots: Vec<ExecutionSnapshot>,
        external_inputs: Vec<ExternalInputEvent>,
        backend_states: Vec<BackendSnapshotState>,
        completeness: TraceCompleteness,
    ) -> anyhow::Result<Self> {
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
        ensure!(
            external_inputs.len() <= MAX_EXTERNAL_INPUTS,
            "trace archive has too many external input events: {}",
            external_inputs.len()
        );
        for event in &external_inputs {
            ensure!(
                !event.source.is_empty(),
                "external input source must not be empty"
            );
            let request_len = u64::try_from(event.request_len)
                .context("external input request length does not fit the archive format")?;
            ensure!(
                request_len <= MAX_ARCHIVE_BYTES,
                "external input request length exceeds the archive limit"
            );
            if let ExternalInputResult::Bytes(bytes) = &event.result {
                ensure!(
                    bytes.len() <= event.request_len,
                    "external input at step {} returned more bytes than requested",
                    event.step_index
                );
            }
        }
        for pair in external_inputs.windows(2) {
            ensure!(
                pair[0].step_index <= pair[1].step_index,
                "external input event steps must be nondecreasing"
            );
        }
        ensure!(
            completeness.retained_range == snapshot_range(&snapshots),
            "trace completeness range does not match archived snapshots"
        );
        ensure!(
            completeness
                .retained_snapshots
                .is_none_or(|count| count == snapshots.len() as u64),
            "trace completeness snapshot count does not match archived snapshots"
        );
        ensure!(
            completeness
                .retained_external_inputs
                .is_none_or(|count| count == external_inputs.len() as u64),
            "trace completeness input count does not match archived input events"
        );
        validate_backend_states(&snapshots, &backend_states)?;
        ensure!(
            completeness
                .retained_backend_states
                .is_none_or(|count| count == backend_states.len() as u64),
            "trace completeness backend-state count does not match archived states"
        );
        Ok(Self {
            manifest,
            snapshots,
            external_inputs,
            backend_states,
            completeness,
            recording_id: None,
        })
    }

    pub fn manifest(&self) -> &TraceManifest {
        &self.manifest
    }

    pub fn snapshots(&self) -> &[ExecutionSnapshot] {
        &self.snapshots
    }

    /// Borrow the external input events retained by this archive.
    pub fn external_inputs(&self) -> &[ExternalInputEvent] {
        &self.external_inputs
    }

    /// Borrow the opaque backend-state payloads paired with retained snapshots.
    pub fn backend_states(&self) -> &[BackendSnapshotState] {
        &self.backend_states
    }

    /// Retention facts captured when this archive was created.
    pub const fn completeness(&self) -> TraceCompleteness {
        self.completeness
    }

    /// Whether this archive carries opaque backend state for every retained
    /// execution snapshot.
    pub const fn backend_state_coverage_complete(&self) -> Option<bool> {
        self.completeness.backend_state_coverage_complete()
    }

    /// Opaque identity for the recording that produced this archive, if known.
    pub const fn recording_id(&self) -> Option<u128> {
        self.recording_id
    }

    /// Bind a caller-built archive to a recording identity.
    pub fn with_recording_id(mut self, recording_id: u128) -> Self {
        self.recording_id = Some(recording_id);
        self
    }

    pub fn step_range(&self) -> Option<(u64, u64)> {
        Some((
            self.snapshots.first()?.step_index,
            self.snapshots.last()?.step_index,
        ))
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
            (1..=FORMAT_VERSION).contains(&version),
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
        match version {
            1 => {
                let wire: WireArchiveV1 = bincode_options()
                    .deserialize(&payload)
                    .context("decode TTD archive v1 payload")?;
                let snapshots: Vec<ExecutionSnapshot> = wire
                    .snapshots
                    .into_iter()
                    .map(Into::<ExecutionSnapshot>::into)
                    .collect();
                let completeness = TraceCompleteness {
                    retained_range: snapshot_range(&snapshots),
                    retained_snapshots: Some(snapshots.len() as u64),
                    evicted_snapshots: None,
                    retained_external_inputs: Some(0),
                    evicted_external_inputs: None,
                    retained_backend_states: None,
                };
                Self::with_history(wire.manifest.into(), snapshots, Vec::new(), completeness)
            }
            2 => {
                let wire: WireArchiveV2 = bincode_options()
                    .deserialize(&payload)
                    .context("decode TTD archive v2 payload")?;
                let external_inputs = wire
                    .external_inputs
                    .into_iter()
                    .map(TryInto::try_into)
                    .collect::<anyhow::Result<Vec<_>>>()?;
                Self::with_history(
                    wire.manifest.into(),
                    wire.snapshots
                        .into_iter()
                        .map(Into::<ExecutionSnapshot>::into)
                        .collect(),
                    external_inputs,
                    wire.completeness.into(),
                )
            }
            3 => {
                let wire: WireArchiveV3 = bincode_options()
                    .deserialize(&payload)
                    .context("decode TTD archive v3 payload")?;
                let external_inputs = wire
                    .external_inputs
                    .into_iter()
                    .map(TryInto::try_into)
                    .collect::<anyhow::Result<Vec<_>>>()?;
                let mut archive = Self::with_history(
                    wire.manifest.into(),
                    wire.snapshots
                        .into_iter()
                        .map(Into::<ExecutionSnapshot>::into)
                        .collect(),
                    external_inputs,
                    wire.completeness.into(),
                )?;
                archive.recording_id = wire.recording_id;
                Ok(archive)
            }
            4 => {
                let wire: WireArchiveV4 = bincode_options()
                    .deserialize(&payload)
                    .context("decode TTD archive v4 payload")?;
                let external_inputs = wire
                    .external_inputs
                    .into_iter()
                    .map(TryInto::try_into)
                    .collect::<anyhow::Result<Vec<_>>>()?;
                let backend_states = wire
                    .backend_states
                    .into_iter()
                    .map(Into::into)
                    .collect::<Vec<_>>();
                let mut archive = Self::with_history_and_backend_states(
                    wire.manifest.into(),
                    wire.snapshots
                        .into_iter()
                        .map(Into::<ExecutionSnapshot>::into)
                        .collect(),
                    external_inputs,
                    backend_states,
                    wire.completeness.into(),
                )?;
                archive.recording_id = wire.recording_id;
                Ok(archive)
            }
            5 => {
                let wire: WireArchiveV5 = bincode_options()
                    .deserialize(&payload)
                    .context("decode TTD archive v5 payload")?;
                let external_inputs = wire
                    .external_inputs
                    .into_iter()
                    .map(TryInto::try_into)
                    .collect::<anyhow::Result<Vec<_>>>()?;
                let backend_states = wire
                    .backend_states
                    .into_iter()
                    .map(Into::into)
                    .collect::<Vec<_>>();
                let mut archive = Self::with_history_and_backend_states(
                    wire.manifest.into(),
                    wire.snapshots.into_iter().map(Into::into).collect(),
                    external_inputs,
                    backend_states,
                    wire.completeness.into(),
                )?;
                archive.recording_id = wire.recording_id;
                archive.mark_nonportable_shadow_history();
                Ok(archive)
            }
            6 => {
                let wire: WireArchive = bincode_options()
                    .deserialize(&payload)
                    .context("decode TTD archive v6 payload")?;
                let external_inputs = wire
                    .external_inputs
                    .into_iter()
                    .map(TryInto::try_into)
                    .collect::<anyhow::Result<Vec<_>>>()?;
                let backend_states = wire
                    .backend_states
                    .into_iter()
                    .map(Into::into)
                    .collect::<Vec<_>>();
                let mut archive = Self::with_history_and_backend_states(
                    wire.manifest,
                    wire.snapshots.into_iter().map(Into::into).collect(),
                    external_inputs,
                    backend_states,
                    wire.completeness.into(),
                )?;
                archive.recording_id = wire.recording_id;
                archive.mark_nonportable_shadow_history();
                Ok(archive)
            }
            _ => unreachable!("archive version was checked above"),
        }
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

    /// Solver node ids are local to the originating solver arena. An archive
    /// has no portable node arena yet, so do not advertise its shadow deltas
    /// as restorable after reopening.
    fn mark_nonportable_shadow_history(&mut self) {
        if self.manifest.shadow_node_ids_portable != Some(true)
            && self
                .snapshots
                .iter()
                .any(|snapshot| !snapshot.shadow_deltas.is_empty())
            && let Some(capabilities) = self.manifest.capabilities.as_mut()
        {
            capabilities.shadow_history = crate::CapabilitySupport::Unsupported;
        }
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

fn snapshot_range(snapshots: &[ExecutionSnapshot]) -> Option<(u64, u64)> {
    Some((snapshots.first()?.step_index, snapshots.last()?.step_index))
}

fn validate_backend_states(
    snapshots: &[ExecutionSnapshot],
    states: &[BackendSnapshotState],
) -> anyhow::Result<()> {
    let mut payload_bytes = 0u64;
    for state in states {
        ensure!(
            !state.state_type.is_empty() && state.state_type.len() <= MAX_BACKEND_STATE_TYPE_BYTES,
            "backend snapshot state type must be 1..={MAX_BACKEND_STATE_TYPE_BYTES} bytes"
        );
        ensure!(
            state.schema_version > 0,
            "backend snapshot state schema version must be nonzero"
        );
        ensure!(
            snapshots
                .binary_search_by_key(&state.step_index, |snapshot| snapshot.step_index)
                .is_ok(),
            "backend state at step {} has no matching execution snapshot",
            state.step_index
        );
        payload_bytes = payload_bytes
            .checked_add(state.payload.len() as u64)
            .context("backend snapshot state size overflow")?;
        ensure!(
            payload_bytes <= MAX_ARCHIVE_BYTES,
            "backend snapshot states exceed the archive byte limit"
        );
    }
    for pair in states.windows(2) {
        ensure!(
            pair[0].step_index < pair[1].step_index,
            "backend state steps must be strictly increasing"
        );
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct LegacyTraceManifest {
    binary_sha256: Option<String>,
    architecture: Option<String>,
    operating_system: Option<String>,
    backend: String,
}

impl From<&TraceManifest> for LegacyTraceManifest {
    fn from(manifest: &TraceManifest) -> Self {
        Self {
            binary_sha256: manifest.binary_sha256.clone(),
            architecture: manifest.architecture.clone(),
            operating_system: manifest.operating_system.clone(),
            backend: manifest.backend.clone(),
        }
    }
}

impl From<LegacyTraceManifest> for TraceManifest {
    fn from(manifest: LegacyTraceManifest) -> Self {
        Self {
            binary_sha256: manifest.binary_sha256,
            architecture: manifest.architecture,
            operating_system: manifest.operating_system,
            backend: manifest.backend,
            position_kind: None,
            capability_schema_version: None,
            capabilities: None,
            shadow_node_ids_portable: None,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct TraceManifestV5 {
    binary_sha256: Option<String>,
    architecture: Option<String>,
    operating_system: Option<String>,
    backend: String,
    position_kind: Option<TimelinePositionKind>,
    capability_schema_version: Option<u16>,
    capabilities: Option<TtdCapabilities>,
}

impl From<TraceManifestV5> for TraceManifest {
    fn from(manifest: TraceManifestV5) -> Self {
        Self {
            binary_sha256: manifest.binary_sha256,
            architecture: manifest.architecture,
            operating_system: manifest.operating_system,
            backend: manifest.backend,
            position_kind: manifest.position_kind,
            capability_schema_version: manifest.capability_schema_version,
            capabilities: manifest.capabilities,
            shadow_node_ids_portable: None,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WireArchiveV1 {
    manifest: LegacyTraceManifest,
    snapshots: Vec<WireSnapshotV4>,
}

#[derive(Serialize, Deserialize)]
struct WireArchive {
    manifest: TraceManifest,
    snapshots: Vec<WireSnapshot>,
    external_inputs: Vec<WireExternalInput>,
    backend_states: Vec<WireBackendSnapshotState>,
    completeness: WireTraceCompleteness,
    recording_id: Option<u128>,
}

#[derive(Serialize, Deserialize)]
struct WireArchiveV5 {
    manifest: TraceManifestV5,
    snapshots: Vec<WireSnapshot>,
    external_inputs: Vec<WireExternalInput>,
    backend_states: Vec<WireBackendSnapshotState>,
    completeness: WireTraceCompleteness,
    recording_id: Option<u128>,
}

#[derive(Serialize, Deserialize)]
struct WireArchiveV4 {
    manifest: LegacyTraceManifest,
    snapshots: Vec<WireSnapshotV4>,
    external_inputs: Vec<WireExternalInput>,
    backend_states: Vec<WireBackendSnapshotState>,
    completeness: WireTraceCompleteness,
    recording_id: Option<u128>,
}

#[derive(Serialize, Deserialize)]
struct WireArchiveV3 {
    manifest: LegacyTraceManifest,
    snapshots: Vec<WireSnapshotV4>,
    external_inputs: Vec<WireExternalInput>,
    completeness: WireTraceCompletenessV3,
    recording_id: Option<u128>,
}

#[derive(Serialize, Deserialize)]
struct WireArchiveV2 {
    manifest: LegacyTraceManifest,
    snapshots: Vec<WireSnapshotV4>,
    external_inputs: Vec<WireExternalInput>,
    completeness: WireTraceCompletenessV3,
}

impl From<&TraceArchive> for WireArchive {
    fn from(archive: &TraceArchive) -> Self {
        Self {
            manifest: archive.manifest.clone(),
            snapshots: archive.snapshots.iter().map(Into::into).collect(),
            external_inputs: archive.external_inputs.iter().map(Into::into).collect(),
            backend_states: archive.backend_states.iter().map(Into::into).collect(),
            completeness: archive.completeness.into(),
            recording_id: archive.recording_id,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WireBackendSnapshotState {
    step_index: u64,
    state_type: String,
    schema_version: u16,
    payload: Vec<u8>,
}

impl From<&BackendSnapshotState> for WireBackendSnapshotState {
    fn from(state: &BackendSnapshotState) -> Self {
        Self {
            step_index: state.step_index,
            state_type: state.state_type.clone(),
            schema_version: state.schema_version,
            payload: state.payload.clone(),
        }
    }
}

impl From<WireBackendSnapshotState> for BackendSnapshotState {
    fn from(state: WireBackendSnapshotState) -> Self {
        Self {
            step_index: state.step_index,
            state_type: state.state_type,
            schema_version: state.schema_version,
            payload: state.payload,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WireExternalInput {
    step_index: u64,
    source: String,
    request_len: u64,
    result: WireExternalInputResult,
}

#[derive(Serialize, Deserialize)]
enum WireExternalInputResult {
    Bytes(Vec<u8>),
    Eof,
    Error(i32),
}

impl From<&ExternalInputEvent> for WireExternalInput {
    fn from(event: &ExternalInputEvent) -> Self {
        let result = match &event.result {
            ExternalInputResult::Bytes(bytes) => WireExternalInputResult::Bytes(bytes.clone()),
            ExternalInputResult::Eof => WireExternalInputResult::Eof,
            ExternalInputResult::Error(code) => WireExternalInputResult::Error(*code),
        };
        Self {
            step_index: event.step_index,
            source: event.source.clone(),
            request_len: event.request_len as u64,
            result,
        }
    }
}

impl TryFrom<WireExternalInput> for ExternalInputEvent {
    type Error = anyhow::Error;

    fn try_from(event: WireExternalInput) -> Result<Self, Self::Error> {
        let request_len = usize::try_from(event.request_len)
            .context("external input request length does not fit this platform")?;
        let result = match event.result {
            WireExternalInputResult::Bytes(bytes) => ExternalInputResult::Bytes(bytes),
            WireExternalInputResult::Eof => ExternalInputResult::Eof,
            WireExternalInputResult::Error(code) => ExternalInputResult::Error(code),
        };
        Ok(Self {
            step_index: event.step_index,
            source: event.source,
            request_len,
            result,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct WireTraceCompleteness {
    retained_range: Option<(u64, u64)>,
    retained_snapshots: Option<u64>,
    evicted_snapshots: Option<u64>,
    retained_external_inputs: Option<u64>,
    evicted_external_inputs: Option<u64>,
    retained_backend_states: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct WireTraceCompletenessV3 {
    retained_range: Option<(u64, u64)>,
    retained_snapshots: Option<u64>,
    evicted_snapshots: Option<u64>,
    retained_external_inputs: Option<u64>,
    evicted_external_inputs: Option<u64>,
}

impl From<TraceCompleteness> for WireTraceCompleteness {
    fn from(completeness: TraceCompleteness) -> Self {
        Self {
            retained_range: completeness.retained_range,
            retained_snapshots: completeness.retained_snapshots,
            evicted_snapshots: completeness.evicted_snapshots,
            retained_external_inputs: completeness.retained_external_inputs,
            evicted_external_inputs: completeness.evicted_external_inputs,
            retained_backend_states: completeness.retained_backend_states,
        }
    }
}

impl From<TraceCompleteness> for WireTraceCompletenessV3 {
    fn from(completeness: TraceCompleteness) -> Self {
        Self {
            retained_range: completeness.retained_range,
            retained_snapshots: completeness.retained_snapshots,
            evicted_snapshots: completeness.evicted_snapshots,
            retained_external_inputs: completeness.retained_external_inputs,
            evicted_external_inputs: completeness.evicted_external_inputs,
        }
    }
}

impl From<WireTraceCompleteness> for TraceCompleteness {
    fn from(completeness: WireTraceCompleteness) -> Self {
        Self {
            retained_range: completeness.retained_range,
            retained_snapshots: completeness.retained_snapshots,
            evicted_snapshots: completeness.evicted_snapshots,
            retained_external_inputs: completeness.retained_external_inputs,
            evicted_external_inputs: completeness.evicted_external_inputs,
            retained_backend_states: completeness.retained_backend_states,
        }
    }
}

impl From<WireTraceCompletenessV3> for TraceCompleteness {
    fn from(completeness: WireTraceCompletenessV3) -> Self {
        Self {
            retained_range: completeness.retained_range,
            retained_snapshots: completeness.retained_snapshots,
            evicted_snapshots: completeness.evicted_snapshots,
            retained_external_inputs: completeness.retained_external_inputs,
            evicted_external_inputs: completeness.evicted_external_inputs,
            retained_backend_states: None,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WireSnapshot {
    step_index: u64,
    registers: Vec<(String, WireRegisterValue)>,
    pc: u64,
    raw_pc_register: bool,
    memory_deltas: Vec<WireMemoryDelta>,
    shadow_deltas: Vec<WireShadowDelta>,
    thread_id: u32,
}

/// v1-v4 did not preserve whether a named PC register held its captured raw
/// storage bytes. Keep this exact legacy layout for backward-compatible reads.
#[derive(Serialize, Deserialize)]
struct WireSnapshotV4 {
    step_index: u64,
    registers: Vec<(String, WireRegisterValue)>,
    pc: u64,
    memory_deltas: Vec<WireMemoryDelta>,
    shadow_deltas: Vec<WireShadowDelta>,
    thread_id: u32,
}

impl From<&ExecutionSnapshot> for WireSnapshotV4 {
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
            raw_pc_register: snapshot.registers.has_raw_pc_register(),
            memory_deltas: snapshot.memory_deltas.iter().map(Into::into).collect(),
            shadow_deltas: snapshot.shadow_deltas.iter().map(Into::into).collect(),
            thread_id: snapshot.thread_id,
        }
    }
}

impl From<WireSnapshot> for ExecutionSnapshot {
    fn from(snapshot: WireSnapshot) -> Self {
        let mut registers = if snapshot.raw_pc_register {
            RegisterState::from_register_storage(snapshot.pc)
        } else {
            RegisterState::at(snapshot.pc)
        };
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

impl From<WireSnapshotV4> for ExecutionSnapshot {
    fn from(snapshot: WireSnapshotV4) -> Self {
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
            position_kind: Some(TimelinePositionKind::InstructionCount),
            capability_schema_version: Some(TtdStatusReport::SCHEMA_VERSION),
            capabilities: Some(TtdCapabilities {
                position_kind: TimelinePositionKind::InstructionCount,
                recording: crate::CapabilitySupport::Available,
                checkpoint: crate::CapabilitySupport::Available,
                seek: crate::CapabilitySupport::Available,
                reverse_step: crate::CapabilitySupport::Partial,
                reverse_continue: crate::CapabilitySupport::Partial,
                state_restore: crate::CapabilitySupport::Partial,
                deterministic_replay: crate::CapabilitySupport::Partial,
                memory_history: crate::CapabilitySupport::Available,
                shadow_history: crate::CapabilitySupport::Available,
                external_inputs: crate::CapabilitySupport::Partial,
            }),
            shadow_node_ids_portable: Some(false),
        }
    }

    fn archive() -> TraceArchive {
        let mut registers = RegisterState::from_register_storage(0x1234);
        registers.set("RAX", 7);
        registers.set("RIP", 0xDEAD_BEEF);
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

    fn event(step_index: u64, result: ExternalInputResult) -> ExternalInputEvent {
        ExternalInputEvent {
            step_index,
            source: "host_stdin".into(),
            request_len: 4,
            result,
        }
    }

    #[test]
    fn archive_round_trips_manifest_register_widths_and_deltas() {
        let archive = archive();
        let mut bytes = Vec::new();
        archive.write_to(&mut bytes).unwrap();
        let restored = TraceArchive::read_from(Cursor::new(bytes)).unwrap();

        assert_eq!(
            restored.manifest().binary_sha256,
            archive.manifest().binary_sha256
        );
        assert_eq!(
            restored.manifest().architecture,
            archive.manifest().architecture
        );
        assert_eq!(
            restored.manifest().operating_system,
            archive.manifest().operating_system
        );
        assert_eq!(restored.manifest().backend, archive.manifest().backend);
        assert_eq!(
            restored.manifest().capability_schema_version,
            Some(TtdStatusReport::SCHEMA_VERSION)
        );
        assert_eq!(
            restored.manifest().position_kind,
            Some(TimelinePositionKind::InstructionCount)
        );
        assert_eq!(restored.step_range(), Some((4, 8)));
        assert_eq!(restored.snapshots()[0].registers.get("RAX"), Some(7));
        assert!(restored.snapshots()[0].registers.has_raw_pc_register());
        assert_eq!(
            restored.snapshots()[0].registers.get("RIP"),
            Some(0xDEAD_BEEF)
        );
        assert_eq!(
            restored.snapshots()[0].registers.get_bytes("XMM0"),
            Some(vec![0xA5; 16])
        );
        assert_eq!(
            restored.snapshots()[0].memory_deltas[0].new_value,
            vec![7; 2]
        );
        assert_eq!(restored.snapshots()[0].shadow_deltas[0].new_node, Some(17));
        assert_eq!(
            restored.manifest().capabilities.unwrap().shadow_history,
            crate::CapabilitySupport::Unsupported
        );
        assert_eq!(restored.snapshots()[1].thread_id, 9);
    }

    #[test]
    fn archive_round_trips_external_input_results_and_completeness() {
        let snapshots = archive().snapshots;
        let external_inputs = vec![
            event(4, ExternalInputResult::Bytes(vec![1, 2, 3])),
            event(4, ExternalInputResult::Eof),
            event(8, ExternalInputResult::Error(5)),
        ];
        let completeness = TraceCompleteness {
            retained_range: Some((4, 8)),
            retained_snapshots: Some(2),
            evicted_snapshots: Some(7),
            retained_external_inputs: Some(3),
            evicted_external_inputs: Some(2),
            retained_backend_states: None,
        };
        let archive = TraceArchive::with_history(
            manifest(),
            snapshots,
            external_inputs.clone(),
            completeness,
        )
        .unwrap()
        .with_recording_id(0x1122_3344_5566_7788);

        let mut bytes = Vec::new();
        archive.write_to(&mut bytes).unwrap();
        let restored = TraceArchive::read_from(Cursor::new(bytes)).unwrap();

        assert_eq!(restored.external_inputs(), external_inputs);
        assert_eq!(restored.completeness(), completeness);
        assert_eq!(restored.recording_id(), Some(0x1122_3344_5566_7788));
        assert_eq!(
            restored
                .completeness()
                .emitted_external_input_history_retained(),
            Some(false)
        );
    }

    #[test]
    fn archive_v4_round_trips_versioned_backend_snapshot_states() {
        let snapshots = archive().snapshots;
        let states = vec![
            BackendSnapshotState {
                step_index: 4,
                state_type: "test.backend-state".into(),
                schema_version: 1,
                payload: vec![1, 2, 3],
            },
            BackendSnapshotState {
                step_index: 8,
                state_type: "test.backend-state".into(),
                schema_version: 1,
                payload: vec![4, 5],
            },
        ];
        let archive = TraceArchive::with_history_and_backend_states(
            manifest(),
            snapshots,
            Vec::new(),
            states.clone(),
            TraceCompleteness {
                retained_range: Some((4, 8)),
                retained_snapshots: Some(2),
                evicted_snapshots: Some(0),
                retained_external_inputs: Some(0),
                evicted_external_inputs: Some(0),
                retained_backend_states: Some(2),
            },
        )
        .unwrap()
        .with_recording_id(0xAABB_CCDD);

        let mut bytes = Vec::new();
        archive.write_to(&mut bytes).unwrap();
        let restored = TraceArchive::read_from(Cursor::new(bytes)).unwrap();

        assert_eq!(restored.backend_states(), states);
        assert_eq!(restored.backend_state_coverage_complete(), Some(true));
        assert_eq!(restored.recording_id(), Some(0xAABB_CCDD));
    }

    #[test]
    fn archive_from_recorder_preserves_eviction_and_input_counts() {
        let mut recorder = TTDRecorder::with_max_snapshots(1);
        recorder.start_recording();
        recorder.record_step(4, RegisterState::at(0x1000), 0);
        recorder.record_step(8, RegisterState::at(0x2000), 0);
        assert!(recorder.record_external_input(event(8, ExternalInputResult::Eof)));

        let archive = TraceArchive::from_recorder(manifest(), &recorder).unwrap();
        assert_eq!(archive.step_range(), Some((8, 8)));
        assert_eq!(archive.completeness().evicted_snapshots, Some(1));
        assert_eq!(archive.completeness().retained_external_inputs, Some(1));
        assert_eq!(archive.completeness().evicted_external_inputs, Some(0));
        assert!(archive.recording_id().is_some());
        assert_eq!(
            archive.external_inputs(),
            &[event(8, ExternalInputResult::Eof)]
        );
    }

    #[test]
    fn archive_v1_opens_with_unknown_eviction_counts() {
        let original = archive();
        let wire = WireArchiveV1 {
            manifest: (&original.manifest).into(),
            snapshots: original
                .snapshots
                .iter()
                .map(WireSnapshotV4::from)
                .collect(),
        };
        let payload = bincode_options().serialize(&wire).unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&crc32fast::hash(&payload).to_le_bytes());
        bytes.extend_from_slice(&payload);

        let restored = TraceArchive::read_from(Cursor::new(bytes)).unwrap();
        assert_eq!(restored.step_range(), Some((4, 8)));
        assert!(restored.external_inputs().is_empty());
        assert_eq!(restored.completeness().evicted_snapshots, None);
        assert_eq!(restored.completeness().evicted_external_inputs, None);
    }

    #[test]
    fn archive_v2_opens_without_claiming_a_recording_identity() {
        let snapshot_archive = archive();
        let external_inputs = vec![event(4, ExternalInputResult::Eof)];
        let wire = WireArchiveV2 {
            manifest: (&snapshot_archive.manifest).into(),
            snapshots: snapshot_archive
                .snapshots
                .iter()
                .map(WireSnapshotV4::from)
                .collect(),
            external_inputs: external_inputs.iter().map(Into::into).collect(),
            completeness: TraceCompleteness {
                retained_range: Some((4, 8)),
                retained_snapshots: Some(2),
                evicted_snapshots: Some(0),
                retained_external_inputs: Some(1),
                evicted_external_inputs: Some(0),
                retained_backend_states: None,
            }
            .into(),
        };
        let payload = bincode_options().serialize(&wire).unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&crc32fast::hash(&payload).to_le_bytes());
        bytes.extend_from_slice(&payload);

        let restored = TraceArchive::read_from(Cursor::new(bytes)).unwrap();
        assert_eq!(restored.external_inputs(), external_inputs);
        assert_eq!(restored.recording_id(), None);
    }

    #[test]
    fn archive_v3_opens_with_backend_state_coverage_unknown() {
        let snapshot_archive = archive();
        let wire = WireArchiveV3 {
            manifest: (&snapshot_archive.manifest).into(),
            snapshots: snapshot_archive
                .snapshots
                .iter()
                .map(WireSnapshotV4::from)
                .collect(),
            external_inputs: Vec::new(),
            completeness: TraceCompleteness {
                retained_range: Some((4, 8)),
                retained_snapshots: Some(2),
                evicted_snapshots: Some(0),
                retained_external_inputs: Some(0),
                evicted_external_inputs: Some(0),
                retained_backend_states: None,
            }
            .into(),
            recording_id: Some(42),
        };
        let payload = bincode_options().serialize(&wire).unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&3u16.to_le_bytes());
        bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&crc32fast::hash(&payload).to_le_bytes());
        bytes.extend_from_slice(&payload);

        let restored = TraceArchive::read_from(Cursor::new(bytes)).unwrap();
        assert!(restored.backend_states().is_empty());
        assert_eq!(restored.backend_state_coverage_complete(), None);
        assert_eq!(restored.recording_id(), Some(42));
    }

    #[test]
    fn archive_v4_opens_with_legacy_manifest_and_pc_storage_defaults() {
        let original = archive();
        let wire = WireArchiveV4 {
            manifest: (&original.manifest).into(),
            snapshots: original
                .snapshots
                .iter()
                .map(WireSnapshotV4::from)
                .collect(),
            external_inputs: Vec::new(),
            backend_states: Vec::new(),
            completeness: original.completeness.into(),
            recording_id: Some(77),
        };
        let payload = bincode_options().serialize(&wire).unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&4u16.to_le_bytes());
        bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&crc32fast::hash(&payload).to_le_bytes());
        bytes.extend_from_slice(&payload);

        let restored = TraceArchive::read_from(Cursor::new(bytes)).unwrap();
        assert_eq!(restored.recording_id(), Some(77));
        assert_eq!(restored.manifest().position_kind, None);
        assert_eq!(restored.manifest().capabilities, None);
        assert!(!restored.snapshots()[0].registers.has_raw_pc_register());
    }

    #[test]
    fn archive_v5_opens_but_marks_shadow_ids_nonportable() {
        let original = archive();
        let manifest = TraceManifestV5 {
            binary_sha256: original.manifest.binary_sha256.clone(),
            architecture: original.manifest.architecture.clone(),
            operating_system: original.manifest.operating_system.clone(),
            backend: original.manifest.backend.clone(),
            position_kind: original.manifest.position_kind,
            capability_schema_version: original.manifest.capability_schema_version,
            capabilities: original.manifest.capabilities,
        };
        let wire = WireArchiveV5 {
            manifest,
            snapshots: original.snapshots.iter().map(Into::into).collect(),
            external_inputs: Vec::new(),
            backend_states: Vec::new(),
            completeness: original.completeness.into(),
            recording_id: Some(5),
        };
        let payload = bincode_options().serialize(&wire).unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&5u16.to_le_bytes());
        bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&crc32fast::hash(&payload).to_le_bytes());
        bytes.extend_from_slice(&payload);

        let restored = TraceArchive::read_from(Cursor::new(bytes)).unwrap();
        assert_eq!(restored.recording_id(), Some(5));
        assert_eq!(restored.manifest().shadow_node_ids_portable, None);
        assert_eq!(
            restored.manifest().capabilities.unwrap().shadow_history,
            crate::CapabilitySupport::Unsupported
        );
    }

    #[test]
    fn archive_rejects_invalid_external_input_history_and_completeness() {
        let snapshots = archive().snapshots;
        let completeness = TraceCompleteness {
            retained_range: Some((4, 8)),
            retained_snapshots: Some(2),
            evicted_snapshots: Some(0),
            retained_external_inputs: Some(2),
            evicted_external_inputs: Some(0),
            retained_backend_states: None,
        };

        assert!(
            TraceArchive::with_history(
                manifest(),
                snapshots.clone(),
                vec![
                    event(8, ExternalInputResult::Eof),
                    event(4, ExternalInputResult::Eof)
                ],
                completeness,
            )
            .is_err()
        );
        assert!(
            TraceArchive::with_history(
                manifest(),
                snapshots.clone(),
                vec![event(4, ExternalInputResult::Bytes(vec![0; 5])); 2],
                completeness,
            )
            .is_err()
        );
        assert!(
            TraceArchive::with_history(
                manifest(),
                snapshots,
                vec![ExternalInputEvent {
                    source: String::new(),
                    ..event(4, ExternalInputResult::Eof)
                }],
                completeness,
            )
            .is_err()
        );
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

    #[test]
    fn archive_atomic_save_failure_preserves_destination_and_cleans_temporary_file() {
        let parent = std::env::temp_dir().join(format!(
            "fission-ttd-archive-save-failure-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&parent).unwrap();
        let destination = parent.join("existing.fisstrace");
        fs::create_dir(&destination).unwrap();

        assert!(archive().save_atomic(&destination).is_err());
        assert!(destination.is_dir());
        let leftovers: Vec<_> = fs::read_dir(&parent)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temporary archive was not cleaned up");

        fs::remove_dir(destination).unwrap();
        fs::remove_dir(parent).unwrap();
    }
}
