//! Snapshot recorder primitives.

use crate::{
    CapabilitySupport, ExecutionSnapshot, MemoryDelta, RegisterState, SnapshotStats,
    TimelinePositionKind, TraceCompleteness, TtdBackend, TtdCapabilities,
};
use fission_core::CONFIG;
use std::collections::{HashMap, VecDeque};
use std::time::Instant;

/// Recording status
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordingStatus {
    /// Not recording
    Idle,
    /// Currently recording
    Recording,
    /// Recording paused
    Paused,
}

/// TTD Recorder - Records execution snapshots
///
/// Performance: Uses `VecDeque` for O(1) removal from front and `HashMap` for O(1) lookup.
#[derive(Debug)]
pub struct TTDRecorder {
    status: RecordingStatus,
    snapshots: VecDeque<ExecutionSnapshot>,
    snapshot_steps: HashMap<u64, ()>,
    current_step: u64,
    start_time: Option<Instant>,
    max_snapshots: Option<usize>,
    prev_registers: Option<RegisterState>,
    evicted_snapshots: u64,
}

impl TTDRecorder {
    /// Create a new recorder with default settings
    pub fn new() -> Self {
        Self {
            status: RecordingStatus::Idle,
            snapshots: VecDeque::new(),
            snapshot_steps: HashMap::new(),
            current_step: 0,
            start_time: None,
            // Resolved lazily on first snapshot so idle recorders do not touch `CONFIG`.
            max_snapshots: None,
            prev_registers: None,
            evicted_snapshots: 0,
        }
    }

    /// Create a new recorder with custom max snapshots
    pub fn with_max_snapshots(max_snapshots: usize) -> Self {
        Self {
            max_snapshots: Some(max_snapshots),
            ..Self::new()
        }
    }

    fn effective_max_snapshots(&self) -> usize {
        self.max_snapshots
            .unwrap_or_else(|| CONFIG.debug.max_snapshots)
    }

    /// Start recording
    pub fn start_recording(&mut self) {
        self.status = RecordingStatus::Recording;
        self.start_time = Some(Instant::now());
        self.current_step = 0;
        self.snapshots.clear();
        self.snapshot_steps.clear();
        self.prev_registers = None;
        self.evicted_snapshots = 0;
    }

    /// Stop recording
    pub fn stop_recording(&mut self) {
        self.status = RecordingStatus::Idle;
    }

    /// Pause recording
    pub fn pause_recording(&mut self) {
        if self.status == RecordingStatus::Recording {
            self.status = RecordingStatus::Paused;
        }
    }

    /// Resume recording
    pub fn resume_recording(&mut self) {
        if self.status == RecordingStatus::Paused {
            self.status = RecordingStatus::Recording;
        }
    }

    fn enforce_max_snapshots(&mut self) {
        let limit = self.effective_max_snapshots();
        if self.snapshots.len() >= limit
            && let Some(oldest) = self.snapshots.pop_front()
        {
            self.snapshot_steps.remove(&oldest.step_index);
            self.evicted_snapshots = self.evicted_snapshots.saturating_add(1);
        }
    }

    /// Drop the oldest retained snapshot, as the snapshot-count bound does
    /// when it makes room. For a caller that bounds what it keeps *beside*
    /// the snapshots (the emulator's runtime state, by bytes) and must evict
    /// both together. Returns whether one was dropped.
    pub fn evict_oldest(&mut self) -> bool {
        match self.snapshots.pop_front() {
            Some(oldest) => {
                self.snapshot_steps.remove(&oldest.step_index);
                self.evicted_snapshots = self.evicted_snapshots.saturating_add(1);
                true
            }
            None => false,
        }
    }

    /// Make room for a snapshot at `step_index`, or say there is none to make.
    ///
    /// Recording at a step at or before one already held means the run was
    /// rewound and is going on from there: the later steps belong to a timeline
    /// that no longer happened. Dropping them keeps `snapshots` strictly
    /// increasing, which `get_snapshot`'s binary search needs, and keeps
    /// `snapshot_steps` from losing a step that a newer snapshot still holds
    /// when an older duplicate is evicted.
    fn prepare_slot(&mut self, step_index: u64) -> bool {
        if self.effective_max_snapshots() == 0 {
            return false;
        }
        let mut popped = 0u64;
        while let Some(back) = self.snapshots.back() {
            if back.step_index < step_index {
                break;
            }
            let stale = back.step_index;
            self.snapshots.pop_back();
            self.snapshot_steps.remove(&stale);
            popped += 1;
        }
        self.current_step = self.current_step.saturating_sub(popped);
        self.enforce_max_snapshots();
        true
    }

    /// Record a step with the current register state.
    ///
    /// `step` is the position on the *guest's* timeline -- its retired
    /// instruction count -- and not the number of snapshots taken so far.
    /// Those were the same field once, which meant a seek to "step 200" found
    /// the two-hundredth snapshot and then told the emulator its instruction
    /// count was 200. rr keeps the two apart by construction: a position there
    /// is a `MarkKey` of trace time and tick count, never a bare integer that
    /// two layers are free to read differently.
    pub fn record_step(
        &mut self,
        step: u64,
        registers: RegisterState,
        thread_id: u32,
    ) -> Option<u64> {
        if self.status != RecordingStatus::Recording {
            return None;
        }

        let step_index = step;
        let snapshot = ExecutionSnapshot::new(step_index, registers.clone(), thread_id);

        if !self.prepare_slot(step_index) {
            return None;
        }
        self.snapshot_steps.insert(step_index, ());
        self.snapshots.push_back(snapshot);
        self.prev_registers = Some(registers);
        self.current_step += 1;

        Some(step_index)
    }

    /// Record a step with memory changes
    pub fn record_step_with_memory(
        &mut self,
        step: u64,
        registers: RegisterState,
        thread_id: u32,
        memory_deltas: Vec<MemoryDelta>,
        shadow_deltas: Vec<crate::ShadowDelta>,
    ) -> Option<u64> {
        if self.status != RecordingStatus::Recording {
            return None;
        }

        let step_index = step;
        let mut snapshot = ExecutionSnapshot::new(step_index, registers.clone(), thread_id);
        for delta in memory_deltas {
            snapshot.add_memory_delta(delta);
        }
        for delta in shadow_deltas {
            snapshot.add_shadow_delta(delta);
        }

        if !self.prepare_slot(step_index) {
            return None;
        }
        self.snapshot_steps.insert(step_index, ());
        self.snapshots.push_back(snapshot);
        self.prev_registers = Some(registers);
        self.current_step += 1;

        Some(step_index)
    }

    /// Get a snapshot by step index
    pub fn get_snapshot(&self, step_index: u64) -> Option<&ExecutionSnapshot> {
        if !self.snapshot_steps.contains_key(&step_index) {
            return None;
        }

        self.snapshots
            .binary_search_by_key(&step_index, |s| s.step_index)
            .ok()
            .and_then(|idx| self.snapshots.get(idx))
    }

    /// The latest snapshot taken at or before `step`.
    pub fn snapshot_at_or_before(&self, step: u64) -> Option<&ExecutionSnapshot> {
        let after = self.snapshots.partition_point(|s| s.step_index <= step);
        after.checked_sub(1).and_then(|idx| self.snapshots.get(idx))
    }

    /// The earliest snapshot taken at or after `step`.
    pub fn snapshot_at_or_after(&self, step: u64) -> Option<&ExecutionSnapshot> {
        let idx = self.snapshots.partition_point(|s| s.step_index < step);
        self.snapshots.get(idx)
    }

    /// The first step after `after` and up to `upto` whose snapshot holds a
    /// change ([`ExecutionSnapshot::changed`]).
    pub fn first_change_between(&self, after: u64, upto: u64) -> Option<u64> {
        let from = self.snapshots.partition_point(|s| s.step_index <= after);
        self.snapshots
            .range(from..)
            .take_while(|s| s.step_index <= upto)
            .find(|s| s.changed)
            .map(|s| s.step_index)
    }

    /// Get the latest snapshot
    pub fn latest_snapshot(&self) -> Option<&ExecutionSnapshot> {
        self.snapshots.back()
    }

    /// Get the first snapshot
    pub fn first_snapshot(&self) -> Option<&ExecutionSnapshot> {
        self.snapshots.front()
    }

    /// Get the step range (min_step, max_step) covered by recorded snapshots
    pub fn step_range(&self) -> Option<(u64, u64)> {
        let first = self.snapshots.front()?.step_index;
        let last = self.snapshots.back()?.step_index;
        Some((first, last))
    }

    /// Get all snapshots as borrowed references
    pub fn snapshots(&self) -> Vec<&ExecutionSnapshot> {
        self.snapshots.iter().collect()
    }

    /// Get an iterator over all snapshots
    pub fn snapshots_iter(&self) -> impl Iterator<Item = &ExecutionSnapshot> {
        self.snapshots.iter()
    }

    /// Return the current recording status.
    pub fn status(&self) -> RecordingStatus {
        self.status
    }

    /// Return whether the recorder is currently recording.
    pub fn is_recording(&self) -> bool {
        self.status == RecordingStatus::Recording
    }

    /// Return the current step count.
    pub fn step_count(&self) -> u64 {
        self.current_step
    }

    /// Return the number of recorded snapshots.
    pub fn snapshot_count(&self) -> usize {
        self.snapshots.len()
    }

    /// Number of snapshots evicted from the front of this bounded history.
    pub fn evicted_snapshot_count(&self) -> u64 {
        self.evicted_snapshots
    }

    /// Return the elapsed time since recording started, or `None` if there is no start time.
    pub fn duration(&self) -> Option<std::time::Duration> {
        self.start_time.map(|t| t.elapsed())
    }

    /// Return snapshot statistics aggregated over the recorded snapshots.
    pub fn stats(&self) -> SnapshotStats {
        let count = self.snapshots.len() as u64;
        let memory_bytes: usize = self.snapshots.iter().map(|s| s.memory_usage()).sum();
        let avg_deltas = if count > 0 {
            self.snapshots
                .iter()
                .map(|s| s.memory_deltas.len())
                .sum::<usize>() as f64
                / count as f64
        } else {
            0.0
        };

        SnapshotStats {
            count,
            memory_bytes,
            avg_deltas_per_snapshot: avg_deltas,
        }
    }

    /// Drop every snapshot after `step`: the timeline past it is one the
    /// machine has left (it was sought back to `step`, and may be changed
    /// before it runs on). Returns how many were dropped.
    pub fn truncate_after(&mut self, step: u64) -> usize {
        let mut dropped = 0usize;
        while let Some(back) = self.snapshots.back() {
            if back.step_index <= step {
                break;
            }
            let stale = back.step_index;
            self.snapshots.pop_back();
            self.snapshot_steps.remove(&stale);
            dropped += 1;
        }
        self.current_step = self.current_step.saturating_sub(dropped as u64);
        dropped
    }

    /// Record a change made to the machine by hand at `step` -- a debugger
    /// writing a register or memory -- so the timeline replays the changed
    /// machine and not the one before the change.
    ///
    /// The future past `step` is dropped (it is the unchanged machine's).
    /// A snapshot already at `step` takes the new registers and gains the
    /// change's memory deltas after its own: they are the writes between the
    /// previous snapshot and `step`, which a seek still needs, so replacing
    /// the snapshot would lose them. Without a snapshot at `step`, one is
    /// recorded. Either way a seek that restores this step restores the
    /// changed machine, and one that goes back past it undoes the change.
    pub fn record_change_at(
        &mut self,
        step: u64,
        registers: RegisterState,
        thread_id: u32,
        memory_deltas: Vec<MemoryDelta>,
        shadow_deltas: Vec<crate::ShadowDelta>,
    ) -> Option<u64> {
        if self.status != RecordingStatus::Recording {
            return None;
        }
        self.truncate_after(step);
        if self.get_snapshot(step).is_none() {
            self.record_step(step, registers.clone(), thread_id)?;
        }
        let snapshot = self.snapshots.back_mut()?;
        snapshot.registers = registers.clone();
        snapshot.thread_id = thread_id;
        snapshot.changed = true;
        for delta in memory_deltas {
            snapshot.add_memory_delta(delta);
        }
        for delta in shadow_deltas {
            snapshot.add_shadow_delta(delta);
        }
        self.prev_registers = Some(registers);
        Some(step)
    }

    /// Clear all recorded snapshots and reset the recorder to its idle state.
    pub fn clear(&mut self) {
        self.snapshots.clear();
        self.snapshot_steps.clear();
        self.current_step = 0;
        self.start_time = None;
        self.prev_registers = None;
        self.evicted_snapshots = 0;
        self.status = RecordingStatus::Idle;
    }
}

impl TtdBackend for TTDRecorder {
    fn ttd_capabilities(&self) -> TtdCapabilities {
        TtdCapabilities {
            position_kind: TimelinePositionKind::BackendDefined,
            recording: CapabilitySupport::Available,
            // The recorder can navigate snapshots, but cannot restore a
            // machine state without an execution backend.
            seek: CapabilitySupport::Partial,
            reverse_step: CapabilitySupport::Unsupported,
            reverse_continue: CapabilitySupport::Unsupported,
            state_restore: CapabilitySupport::Unsupported,
            deterministic_replay: CapabilitySupport::Unsupported,
            memory_history: CapabilitySupport::Available,
            shadow_history: CapabilitySupport::Available,
            external_inputs: CapabilitySupport::Unsupported,
        }
    }

    fn ttd_completeness(&self) -> TraceCompleteness {
        TraceCompleteness {
            retained_range: self.step_range(),
            retained_snapshots: Some(self.snapshot_count() as u64),
            evicted_snapshots: Some(self.evicted_snapshots),
        }
    }
}

impl Default for TTDRecorder {
    fn default() -> Self {
        Self::new()
    }
}
