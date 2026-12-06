//! Shared contracts for backend TTD guarantees and retained-history coverage.

use crate::{BackendCheckpoint, ExternalInputEvent, ExternalInputRecordError, TraceArchive};
use serde::{Deserialize, Serialize};

/// How much of a TTD operation a backend guarantees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

/// Versioned, machine-readable report of backend support and retained history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TtdStatusReport {
    /// Version of this serialized report contract.
    pub schema_version: u16,
    /// Operations and data the backend supports.
    pub capabilities: TtdCapabilities,
    /// Retention facts for the current history.
    pub completeness: TraceCompleteness,
}

impl TtdStatusReport {
    /// Current schema version for the TTD status JSON contract.
    pub const SCHEMA_VERSION: u16 = 1;

    pub const fn new(capabilities: TtdCapabilities, completeness: TraceCompleteness) -> Self {
        Self {
            schema_version: Self::SCHEMA_VERSION,
            capabilities,
            completeness,
        }
    }
}

impl Default for TtdStatusReport {
    fn default() -> Self {
        Self::new(TtdCapabilities::unknown(), TraceCompleteness::unknown())
    }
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

    /// Return the retained backend-neutral external-input journal when this
    /// backend exposes events in the shared format. `None` means the backend
    /// either does not retain such a journal or keeps inputs only in a native
    /// trace format; inspect `ttd_capabilities().external_inputs` for its
    /// replay guarantee.
    fn ttd_external_inputs(&self) -> Option<&[ExternalInputEvent]> {
        None
    }

    /// Append an externally supplied input to the active recording.
    ///
    /// The event source is responsible for recording the observed result at
    /// the instruction position where it became available. Backends that do
    /// not own a recordable input journal reject this operation.
    fn try_record_external_input(
        &mut self,
        _event: ExternalInputEvent,
    ) -> Result<(), ExternalInputRecordError> {
        Err(ExternalInputRecordError::Unsupported)
    }

    /// Return a versioned report suitable for machine-readable consumers.
    fn ttd_status(&self) -> TtdStatusReport {
        TtdStatusReport::new(self.ttd_capabilities(), self.ttd_completeness())
    }

    /// Capture a backend-owned checkpoint through the common contract.
    fn create_checkpoint(&self) -> anyhow::Result<BackendCheckpoint> {
        anyhow::bail!("TTD backend does not expose checkpoint creation")
    }

    /// Restore a checkpoint produced by this backend.
    fn restore_checkpoint(&mut self, _checkpoint: &BackendCheckpoint) -> anyhow::Result<()> {
        anyhow::bail!("TTD backend does not expose checkpoint restoration")
    }

    /// Restore a checkpoint and replay to `target_position`.
    ///
    /// Backends whose trace is stored in `TraceArchive` require `archive`;
    /// native replay backends may use the trace identified by the checkpoint.
    fn replay_from_checkpoint(
        &mut self,
        _checkpoint: &BackendCheckpoint,
        _archive: Option<&TraceArchive>,
        _target_position: u64,
    ) -> anyhow::Result<()> {
        anyhow::bail!("TTD backend does not expose archive replay")
    }
}
