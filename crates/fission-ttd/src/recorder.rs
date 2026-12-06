//! Snapshot recorder primitives.

use crate::{
    CapabilitySupport, ExecutionSnapshot, ExternalInputEvent, MemoryDelta, RegisterState,
    SnapshotStats, TimelinePositionKind, TraceArchive, TraceCompleteness, TtdBackend,
    TtdCapabilities,
};
use anyhow::{Context, ensure};
use fission_core::CONFIG;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_EXTERNAL_INPUT_BYTES: usize = 16 * 1024 * 1024;
static NEXT_RECORDING_SEQUENCE: AtomicU64 = AtomicU64::new(1);

fn new_recording_id() -> u128 {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    (timestamp << 64)
        | (u128::from(recording_process_id()) << 32)
        | u128::from(NEXT_RECORDING_SEQUENCE.fetch_add(1, Ordering::Relaxed) as u32)
}

// WASI does not expose process IDs. The timestamp and process-local sequence
// still distinguish recording identities there, while native targets retain
// the PID component that reduces collisions between processes.
#[cfg(not(target_os = "wasi"))]
fn recording_process_id() -> u32 {
    std::process::id()
}

#[cfg(target_os = "wasi")]
fn recording_process_id() -> u32 {
    0
}

fn external_input_size(event: &ExternalInputEvent) -> usize {
    std::mem::size_of::<ExternalInputEvent>()
        .saturating_add(event.source.len())
        .saturating_add(match &event.result {
            crate::ExternalInputResult::Bytes(bytes) => bytes.len(),
            crate::ExternalInputResult::Eof | crate::ExternalInputResult::Error(_) => 0,
        })
}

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

/// Why an external input event was not appended to its recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalInputRecordError {
    /// The recorder was not actively recording.
    NotRecording,
    /// Appending this event would make the input history go backwards in time.
    OutOfOrder,
}

impl std::fmt::Display for ExternalInputRecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotRecording => f.write_str("TTD recorder is not recording"),
            Self::OutOfOrder => f.write_str("external input event is out of order"),
        }
    }
}

impl std::error::Error for ExternalInputRecordError {}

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
    max_snapshots: usize,
    prev_registers: Option<RegisterState>,
    evicted_snapshots: u64,
    external_inputs: Vec<ExternalInputEvent>,
    external_input_bytes: usize,
    evicted_external_inputs: u64,
    recording_id: Option<u128>,
    imported_completeness: Option<TraceCompleteness>,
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
            max_snapshots: CONFIG.debug.max_snapshots,
            prev_registers: None,
            evicted_snapshots: 0,
            external_inputs: Vec::new(),
            external_input_bytes: 0,
            evicted_external_inputs: 0,
            recording_id: None,
            imported_completeness: None,
        }
    }

    /// Create a new recorder with custom max snapshots
    pub fn with_max_snapshots(max_snapshots: usize) -> Self {
        Self {
            max_snapshots,
            ..Self::new()
        }
    }

    /// Start recording
    pub fn start_recording(&mut self) {
        self.status = RecordingStatus::Recording;
        self.start_time = Some(Instant::now());
        self.current_step = 0;
        self.snapshots.clear();
        self.snapshot_steps.clear();
        self.imported_completeness = None;
        self.prev_registers = None;
        self.evicted_snapshots = 0;
        self.external_inputs.clear();
        self.external_input_bytes = 0;
        self.evicted_external_inputs = 0;
        self.recording_id = Some(new_recording_id());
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
        if self.snapshots.len() >= self.max_snapshots
            && let Some(oldest) = self.snapshots.pop_front()
        {
            self.snapshot_steps.remove(&oldest.step_index);
            self.evicted_snapshots = self.evicted_snapshots.saturating_add(1);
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
        if self.max_snapshots == 0 {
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
        self.imported_completeness = None;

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
        self.imported_completeness = None;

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

    /// Append an externally supplied input to this recording.
    pub fn record_external_input(&mut self, event: ExternalInputEvent) -> bool {
        self.try_record_external_input(event).is_ok()
    }

    /// Append an external input while preserving the reason it could not be
    /// recorded, so execution backends cannot silently claim a replayable run.
    pub fn try_record_external_input(
        &mut self,
        event: ExternalInputEvent,
    ) -> Result<(), ExternalInputRecordError> {
        if self.status != RecordingStatus::Recording {
            return Err(ExternalInputRecordError::NotRecording);
        }
        self.imported_completeness = None;
        if self
            .external_inputs
            .last()
            .is_some_and(|previous| previous.step_index > event.step_index)
        {
            return Err(ExternalInputRecordError::OutOfOrder);
        }
        let size = external_input_size(&event);
        self.external_inputs.push(event);
        self.external_input_bytes = self.external_input_bytes.saturating_add(size);
        while self.external_input_bytes > MAX_EXTERNAL_INPUT_BYTES {
            if self.external_inputs.is_empty() {
                break;
            }
            let evicted = self.external_inputs.remove(0);
            self.external_input_bytes = self
                .external_input_bytes
                .saturating_sub(external_input_size(&evicted));
            self.evicted_external_inputs = self.evicted_external_inputs.saturating_add(1);
        }
        Ok(())
    }

    /// Borrow all external inputs retained by this recording.
    pub fn external_inputs(&self) -> &[ExternalInputEvent] {
        &self.external_inputs
    }

    /// Opaque identity for this recording, used to prevent pairing a
    /// checkpoint with another run's input journal.
    pub fn recording_id(&self) -> Option<u128> {
        self.recording_id
    }

    /// Replace the retained input journal with a fully supplied history,
    /// typically loaded from a validated trace archive before replay.
    pub fn replace_external_input_history(
        &mut self,
        events: &[ExternalInputEvent],
        recording_id: u128,
    ) -> anyhow::Result<()> {
        for event in events {
            ensure!(
                !event.source.is_empty(),
                "external input source must not be empty"
            );
            if let crate::ExternalInputResult::Bytes(bytes) = &event.result {
                ensure!(
                    bytes.len() <= event.request_len,
                    "external input at step {} returned more bytes than requested",
                    event.step_index
                );
            }
        }
        for pair in events.windows(2) {
            ensure!(
                pair[0].step_index <= pair[1].step_index,
                "external input event steps must be nondecreasing"
            );
        }
        let bytes = events
            .iter()
            .map(external_input_size)
            .try_fold(0usize, |total, size| {
                total
                    .checked_add(size)
                    .context("external input journal size overflow")
            })?;
        ensure!(
            bytes <= MAX_EXTERNAL_INPUT_BYTES,
            "external input journal exceeds the {} byte retention limit",
            MAX_EXTERNAL_INPUT_BYTES
        );
        self.external_inputs = events.to_vec();
        self.external_input_bytes = bytes;
        self.evicted_external_inputs = 0;
        self.recording_id = Some(recording_id);
        Ok(())
    }

    /// Replace retained snapshots and external-input history with a validated
    /// archive, preserving the archive's completeness report for callers.
    pub fn replace_history_from_archive(&mut self, archive: &TraceArchive) -> anyhow::Result<()> {
        ensure!(
            archive.snapshots().len() <= self.max_snapshots,
            "trace archive has {} snapshots, exceeding this recorder's {} snapshot limit",
            archive.snapshots().len(),
            self.max_snapshots
        );
        let recording_id = archive
            .recording_id()
            .ok_or_else(|| anyhow::anyhow!("trace archive has no recording identity"))?;
        self.replace_external_input_history(archive.external_inputs(), recording_id)?;
        self.snapshots = archive.snapshots().iter().cloned().collect();
        self.snapshot_steps = self
            .snapshots
            .iter()
            .map(|snapshot| (snapshot.step_index, ()))
            .collect();
        self.current_step = self.snapshots.len() as u64;
        self.start_time = None;
        self.prev_registers = self
            .snapshots
            .back()
            .map(|snapshot| snapshot.registers.clone());
        self.evicted_snapshots = archive.completeness().evicted_snapshots.unwrap_or(0);
        self.evicted_external_inputs = archive.completeness().evicted_external_inputs.unwrap_or(0);
        self.status = RecordingStatus::Idle;
        self.imported_completeness = None;
        self.imported_completeness = Some(archive.completeness());
        Ok(())
    }

    /// Remove external inputs after `step`, keeping the recorded past aligned
    /// when execution branches from an earlier position.
    pub fn truncate_external_inputs_after(&mut self, step: u64) -> usize {
        self.imported_completeness = None;
        let keep = self
            .external_inputs
            .partition_point(|event| event.step_index <= step);
        let dropped = self.external_inputs.len() - keep;
        let removed = self.external_inputs.split_off(keep);
        self.external_input_bytes = self
            .external_input_bytes
            .saturating_sub(removed.iter().map(external_input_size).sum::<usize>());
        dropped
    }

    /// Drop external inputs at and after a retained-journal cursor.
    ///
    /// Unlike [`Self::truncate_external_inputs_after`], this preserves exact
    /// ordering between events that share one timeline position.
    pub fn truncate_external_inputs_from_cursor(&mut self, cursor: usize) -> usize {
        self.imported_completeness = None;
        let keep = cursor.min(self.external_inputs.len());
        let removed = self.external_inputs.split_off(keep);
        let dropped = removed.len();
        self.external_input_bytes = self
            .external_input_bytes
            .saturating_sub(removed.iter().map(external_input_size).sum::<usize>());
        dropped
    }

    /// Number of external input events evicted from the bounded journal.
    pub fn evicted_external_input_count(&self) -> u64 {
        self.evicted_external_inputs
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
        self.imported_completeness = None;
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
        self.truncate_external_inputs_after(step);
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
        self.imported_completeness = None;
        self.truncate_after(step);
        if let Some(snapshot) = self
            .snapshots
            .back_mut()
            .filter(|snapshot| snapshot.step_index == step)
        {
            snapshot.registers = registers.clone();
            snapshot.thread_id = thread_id;
            for delta in memory_deltas {
                snapshot.add_memory_delta(delta);
            }
            for delta in shadow_deltas {
                snapshot.add_shadow_delta(delta);
            }
            self.prev_registers = Some(registers);
            return Some(step);
        }
        self.record_step_with_memory(step, registers, thread_id, memory_deltas, shadow_deltas)
    }

    /// Clear all recorded snapshots and reset the recorder to its idle state.
    pub fn clear(&mut self) {
        self.snapshots.clear();
        self.snapshot_steps.clear();
        self.current_step = 0;
        self.start_time = None;
        self.prev_registers = None;
        self.evicted_snapshots = 0;
        self.external_inputs.clear();
        self.external_input_bytes = 0;
        self.evicted_external_inputs = 0;
        self.status = RecordingStatus::Idle;
        self.imported_completeness = None;
    }
}

impl TtdBackend for TTDRecorder {
    fn ttd_capabilities(&self) -> TtdCapabilities {
        TtdCapabilities {
            position_kind: TimelinePositionKind::BackendDefined,
            recording: CapabilitySupport::Available,
            checkpoint: CapabilitySupport::Unsupported,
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
        if let Some(completeness) = self.imported_completeness {
            return completeness;
        }
        TraceCompleteness {
            retained_range: self.step_range(),
            retained_snapshots: Some(self.snapshot_count() as u64),
            evicted_snapshots: Some(self.evicted_snapshots),
            retained_external_inputs: Some(self.external_inputs.len() as u64),
            evicted_external_inputs: Some(self.evicted_external_inputs),
            retained_backend_states: None,
        }
    }

    fn ttd_external_inputs(&self) -> Option<&[ExternalInputEvent]> {
        Some(&self.external_inputs)
    }
}

impl Default for TTDRecorder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ExternalInputResult;

    fn recording() -> TTDRecorder {
        let mut rec = TTDRecorder::new();
        rec.start_recording();
        rec
    }

    #[test]
    fn recording_ids_are_distinct_within_a_process() {
        assert_ne!(new_recording_id(), new_recording_id());
    }

    #[test]
    fn snapshot_recorder_does_not_claim_machine_checkpoints() {
        let recorder = TTDRecorder::new();
        assert_eq!(
            recorder.ttd_capabilities().checkpoint,
            CapabilitySupport::Unsupported
        );
        assert!(recorder.create_checkpoint().is_err());
    }

    fn record(rec: &mut TTDRecorder, step: u64) {
        rec.record_step(step, RegisterState::at(0x1000 + step), 0);
    }

    #[test]
    fn a_change_at_a_recorded_step_amends_it_and_keeps_its_earlier_writes() {
        // Step 10 recorded with one write since step 0; then a debugger
        // changes the machine at step 10 and writes again.
        let mut rec = recording();
        record(&mut rec, 0);
        rec.record_step_with_memory(
            10,
            RegisterState::at(0x1010),
            0,
            vec![MemoryDelta::new(0x2000, vec![0], vec![1])],
            Vec::new(),
        );
        record(&mut rec, 20);

        rec.record_change_at(
            10,
            RegisterState::at(0x4444),
            0,
            vec![MemoryDelta::new(0x3000, vec![0], vec![9])],
            Vec::new(),
        );

        // The future past the change is gone; step 10 is the changed machine
        // and still carries the write made before the change, then the change.
        assert!(
            rec.get_snapshot(20).is_none(),
            "the unchanged future stayed"
        );
        let at_ten = rec.get_snapshot(10).expect("step 10");
        assert_eq!(at_ten.pc(), 0x4444);
        let written: Vec<u64> = at_ten.memory_deltas.iter().map(|d| d.address).collect();
        assert_eq!(written, vec![0x2000, 0x3000]);
        assert_eq!(rec.snapshot_count(), 2);
    }

    #[test]
    fn a_change_between_snapshots_records_one_at_its_step() {
        let mut rec = recording();
        record(&mut rec, 0);
        record(&mut rec, 20);
        rec.record_change_at(5, RegisterState::at(0x5555), 0, Vec::new(), Vec::new());
        assert!(rec.get_snapshot(20).is_none());
        assert_eq!(rec.get_snapshot(5).map(|s| s.pc()), Some(0x5555));
        assert_eq!(rec.get_snapshot(0).map(|s| s.pc()), Some(0x1000));
    }

    #[test]
    fn recording_in_order_keeps_every_snapshot_reachable() {
        // Positive control for the test below: ordinary forward recording must
        // keep everything, so truncating on re-record cannot pass by dropping
        // history it should have kept.
        let mut rec = recording();
        for step in [0, 10, 20] {
            record(&mut rec, step);
        }
        assert_eq!(rec.snapshot_count(), 3);
        for step in [0, 10, 20] {
            assert!(rec.get_snapshot(step).is_some(), "step {step} lost");
        }
    }

    #[test]
    fn recording_again_after_a_rewind_replaces_the_later_history() {
        // Time travel back to step 10 and run on: the old steps 10 and 20 are
        // a timeline that no longer happened. Appending a second step 10 left
        // the list unsorted, which `get_snapshot`'s binary search requires.
        let mut rec = recording();
        for step in [0, 10, 20] {
            record(&mut rec, step);
        }
        record(&mut rec, 10);
        record(&mut rec, 15);

        let steps: Vec<u64> = rec.snapshots_iter().map(|s| s.step_index).collect();
        assert_eq!(steps, vec![0, 10, 15], "history is not strictly increasing");
        assert!(rec.get_snapshot(20).is_none(), "an abandoned step survived");
        for step in [0, 10, 15] {
            assert!(rec.get_snapshot(step).is_some(), "step {step} unreachable");
        }
    }

    #[test]
    fn eviction_cannot_make_a_duplicate_step_unreachable() {
        let mut rec = TTDRecorder::with_max_snapshots(2);
        rec.start_recording();
        record(&mut rec, 5);
        record(&mut rec, 5);
        record(&mut rec, 6);
        assert!(rec.get_snapshot(5).is_some() || rec.get_snapshot(6).is_some());
        let steps: Vec<u64> = rec.snapshots_iter().map(|s| s.step_index).collect();
        for step in steps {
            assert!(rec.get_snapshot(step).is_some(), "step {step} unreachable");
        }
    }

    #[test]
    fn a_zero_snapshot_budget_keeps_nothing() {
        let mut rec = TTDRecorder::with_max_snapshots(0);
        rec.start_recording();
        record(&mut rec, 1);
        assert_eq!(rec.snapshot_count(), 0);
        assert_eq!(rec.evicted_snapshot_count(), 0);
    }

    #[test]
    fn completeness_reports_front_evictions_and_retained_range() {
        let mut rec = TTDRecorder::with_max_snapshots(2);
        rec.start_recording();
        for step in [0, 4, 9] {
            record(&mut rec, step);
        }

        let completeness = rec.ttd_completeness();
        assert_eq!(completeness.retained_range, Some((4, 9)));
        assert_eq!(completeness.retained_snapshots, Some(2));
        assert_eq!(completeness.evicted_snapshots, Some(1));
        assert_eq!(
            completeness.emitted_snapshot_history_retained(),
            Some(false)
        );

        rec.start_recording();
        assert_eq!(rec.ttd_completeness().evicted_snapshots, Some(0));
    }

    #[test]
    fn snapshot_lookup_at_or_before_and_after_a_step() {
        let mut rec = recording();
        for step in [0, 4, 9, 15] {
            record(&mut rec, step);
        }
        assert_eq!(rec.snapshot_at_or_before(14).map(|s| s.step_index), Some(9));
        assert_eq!(rec.snapshot_at_or_before(9).map(|s| s.step_index), Some(9));
        assert_eq!(rec.snapshot_at_or_after(10).map(|s| s.step_index), Some(15));
        assert_eq!(rec.snapshot_at_or_after(15).map(|s| s.step_index), Some(15));
        assert!(rec.snapshot_at_or_after(16).is_none());
    }

    #[test]
    fn step_count_rolls_back_when_recording_rewound_steps() {
        let mut rec = recording();
        for step in [0, 10, 20] {
            record(&mut rec, step);
        }
        assert_eq!(rec.step_count(), 3);

        // Rewind to step 10 and record again (dropping old steps 10 and 20).
        record(&mut rec, 10);
        assert_eq!(rec.step_count(), 2);

        rec.record_step_with_memory(10, RegisterState::at(0x1010), 0, Vec::new(), Vec::new());
        assert_eq!(rec.step_count(), 2);
    }

    #[test]
    fn external_inputs_follow_the_recording_branch_when_truncated() {
        let mut rec = recording();
        for step in [3, 8, 12] {
            assert!(rec.record_external_input(ExternalInputEvent {
                step_index: step,
                source: "host_stdin".to_string(),
                request_len: 4,
                result: ExternalInputResult::Bytes(vec![step as u8]),
            }));
        }
        let completeness = rec.ttd_completeness();
        assert_eq!(completeness.retained_external_inputs, Some(3));
        assert_eq!(rec.ttd_external_inputs(), Some(rec.external_inputs()));
        assert_eq!(completeness.evicted_external_inputs, Some(0));
        assert_eq!(
            completeness.emitted_external_input_history_retained(),
            Some(true)
        );

        assert_eq!(rec.truncate_after(8), 0);
        assert_eq!(
            rec.external_inputs()
                .iter()
                .map(|event| event.step_index)
                .collect::<Vec<_>>(),
            vec![3, 8]
        );
        assert_eq!(rec.truncate_external_inputs_after(2), 2);
        assert!(rec.external_inputs().is_empty());
        assert_eq!(rec.ttd_external_inputs(), Some(&[][..]));
    }
}
