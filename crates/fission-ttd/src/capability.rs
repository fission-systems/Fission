//! Shared contracts for backend TTD guarantees and retained-history coverage.

use crate::TraceArchive;

/// Opaque backend-owned checkpoint payload carried through the common TTD API.
///
/// The backend identifier and schema version must be checked before a backend
/// consumes the payload. The payload format remains owned by that backend.
#[derive(Debug, Clone, PartialEq, Eq)]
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
}

/// How much of a TTD operation a backend guarantees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilitySupport {
    /// The backend provides this operation for the described trace.
    Available,
    /// The backend provides only a narrower or conditional form.
    Partial,
    /// The backend does not provide this operation.
    Unsupported,
    /// The backend cannot determine or report this operation's guarantee.
    Unknown,
}

/// Meaning of the integer positions used by the current timeline API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimelinePositionKind {
    /// Retired guest instruction count.
    InstructionCount,
    /// Ordinal of debugger stop or snapshot events.
    TimelineEvent,
    /// Position interpreted by a native record/replay backend.
    NativeTrace,
    /// The backend defines the position domain.
    BackendDefined,
    /// The position domain is not known.
    Unknown,
}

/// Capabilities and guarantees reported by a TTD backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtdCapabilities {
    /// Position domain used by seek and navigation operations.
    pub position_kind: TimelinePositionKind,
    /// The backend can create a trace or snapshot history.
    pub recording: CapabilitySupport,
    /// The backend can capture a reusable checkpoint and restore from it.
    /// This is separate from seeking within an existing trace.
    pub checkpoint: CapabilitySupport,
    /// The backend can move to a recorded position.
    pub seek: CapabilitySupport,
    /// The backend can step backward through execution, rather than only move
    /// a snapshot cursor.
    pub reverse_step: CapabilitySupport,
    /// The backend can continue backward to a stop condition.
    pub reverse_continue: CapabilitySupport,
    /// The backend can restore execution state at a recorded position.
    pub state_restore: CapabilitySupport,
    /// The backend can deterministically reproduce execution from a trace.
    pub deterministic_replay: CapabilitySupport,
    /// The backend records memory write deltas or equivalent reconstructible
    /// memory history.
    pub memory_history: CapabilitySupport,
    /// The backend records shadow/taint history.
    pub shadow_history: CapabilitySupport,
    /// The backend records nondeterministic external inputs needed for replay.
    pub external_inputs: CapabilitySupport,
}

impl TtdCapabilities {
    /// Conservative report for a backend that has not implemented this
    /// contract yet.
    pub const fn unknown() -> Self {
        Self {
            position_kind: TimelinePositionKind::Unknown,
            recording: CapabilitySupport::Unknown,
            checkpoint: CapabilitySupport::Unknown,
            seek: CapabilitySupport::Unknown,
            reverse_step: CapabilitySupport::Unknown,
            reverse_continue: CapabilitySupport::Unknown,
            state_restore: CapabilitySupport::Unknown,
            deterministic_replay: CapabilitySupport::Unknown,
            memory_history: CapabilitySupport::Unknown,
            shadow_history: CapabilitySupport::Unknown,
            external_inputs: CapabilitySupport::Unknown,
        }
    }
}

/// Known retention facts about a backend's current recorded history.
///
/// This describes whether emitted snapshots remain available. It does not
/// claim that the backend captured every instruction, event, or external
/// input; see [`TtdCapabilities`] for those guarantees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceCompleteness {
    /// First and last retained position, when any snapshots are available.
    pub retained_range: Option<(u64, u64)>,
    /// Number of currently retained snapshots, when known.
    pub retained_snapshots: Option<u64>,
    /// Number of snapshots evicted from the front of a bounded history.
    /// `None` means the backend does not report this value.
    pub evicted_snapshots: Option<u64>,
    /// Number of currently retained external input events, when known.
    pub retained_external_inputs: Option<u64>,
    /// Number of external input events evicted from a bounded history.
    pub evicted_external_inputs: Option<u64>,
    /// Number of retained snapshots with opaque, versioned backend state.
    /// This is `None` when the backend does not report per-snapshot state.
    pub retained_backend_states: Option<u64>,
}

impl TraceCompleteness {
    /// A report for a backend that cannot expose retention details.
    pub const fn unknown() -> Self {
        Self {
            retained_range: None,
            retained_snapshots: None,
            evicted_snapshots: None,
            retained_external_inputs: None,
            evicted_external_inputs: None,
            retained_backend_states: None,
        }
    }

    /// Whether every retained instruction snapshot has a backend state payload.
    pub const fn backend_state_coverage_complete(&self) -> Option<bool> {
        match (self.retained_snapshots, self.retained_backend_states) {
            (Some(snapshots), Some(states)) => Some(snapshots == states),
            _ => None,
        }
    }

    /// Whether all snapshots emitted to the current in-memory history are
    /// still retained. This says nothing about execution events that were
    /// never captured.
    pub const fn emitted_snapshot_history_retained(&self) -> Option<bool> {
        match self.evicted_snapshots {
            Some(count) => Some(count == 0),
            None => None,
        }
    }

    /// Whether all externally supplied inputs emitted to this history remain.
    pub const fn emitted_external_input_history_retained(&self) -> Option<bool> {
        match self.evicted_external_inputs {
            Some(count) => Some(count == 0),
            None => None,
        }
    }
}

/// Common metadata interface implemented by concrete TTD backends.
pub trait TtdBackend {
    /// Report operations and evidence the backend can provide.
    fn ttd_capabilities(&self) -> TtdCapabilities;

    /// Report retention for the currently available history.
    fn ttd_completeness(&self) -> TraceCompleteness;

    /// Capture a backend-owned checkpoint through the common contract.
    fn create_checkpoint(&self) -> anyhow::Result<BackendCheckpoint> {
        anyhow::bail!("TTD backend does not expose checkpoint creation")
    }

    /// Restore a checkpoint produced by this backend.
    fn restore_checkpoint(&mut self, _checkpoint: &BackendCheckpoint) -> anyhow::Result<()> {
        anyhow::bail!("TTD backend does not expose checkpoint restoration")
    }

    /// Restore a checkpoint and replay an archived trace to `target_position`.
    fn replay_from_checkpoint(
        &mut self,
        _checkpoint: &BackendCheckpoint,
        _archive: &TraceArchive,
        _target_position: u64,
    ) -> anyhow::Result<()> {
        anyhow::bail!("TTD backend does not expose archive replay")
    }
}
