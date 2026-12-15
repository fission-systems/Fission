//! Time-travel debugging primitives shared across dynamic backends.

#![forbid(unsafe_code)]

// Existing primitives.
mod capability;
mod recorder;
mod snapshot;
mod types;

// Reserved homes for the RFC #1076 milestones; documented, empty until each
// slice lands. Public so a slice can grow without moving files again.
pub mod index;
pub mod provenance;
pub mod replay;
pub mod trace;

pub use capability::{
    CapabilitySupport, TimelinePositionKind, TraceCompleteness, TtdBackend, TtdCapabilities,
};
pub use recorder::{RecordingStatus, TTDRecorder};
pub use snapshot::{ExecutionSnapshot, MemoryDelta, ShadowDelta, SnapshotStats};
pub use types::{
    AARCH64_GP_REGISTERS, RegisterState, RegisterValue, X86_64_GP_REGISTERS, X86_GP_REGISTERS,
    aarch64_register_name, x86_64_register_name, x86_register_name,
};

/// Object-safe timeline interface for consumers that should not depend on a
/// concrete backend implementation.
pub trait TimelineDriver: Send + TtdBackend {
    /// Start a new recording session on this timeline.
    fn start_recording(&mut self);
    /// Stop recording on this timeline.
    fn stop_recording(&mut self);
    /// Switch this timeline into replay mode.
    fn enter_replay_mode(&mut self);
    /// Return whether this timeline is currently recording.
    fn is_recording(&self) -> bool;
    /// Return the recorded snapshot statistics.
    fn stats(&self) -> SnapshotStats;
    /// Return the recorded step range as `(min_step, max_step)`, if any.
    fn step_range(&self) -> Option<(u64, u64)>;
    /// Return the current position on the timeline, if one is set.
    fn current_position(&self) -> Option<u64>;
    /// Return an owned copy of the snapshot at the current position, if any.
    fn current_snapshot_owned(&self) -> Option<ExecutionSnapshot>;
    /// Record a step with the given register state and thread id.
    fn record_step(&mut self, step: u64, registers: RegisterState, thread_id: u32);
    /// Seek this timeline to the given step index.
    fn seek_to(&mut self, step_index: u64);
    /// Move this timeline back by the given number of steps.
    fn rewind(&mut self, steps: u64);
    /// Move this timeline forward by the given number of steps.
    fn forward(&mut self, steps: u64);
}
