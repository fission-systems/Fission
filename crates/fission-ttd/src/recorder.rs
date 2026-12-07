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
        .saturating_add(event.source.capacity())
        .saturating_add(match &event.result {
            crate::ExternalInputResult::Bytes(bytes) => bytes.capacity(),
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
    /// Recording stopped because the configured retained-byte limit was hit.
    MemoryLimitReached,
}

/// Why an external input event was not appended to its recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalInputRecordError {
    /// The backend does not accept external-input events through the common
    /// recording contract.
    Unsupported,
    /// The recorder was not actively recording.
    NotRecording,
    /// Appending this event would make the input history go backwards in time.
    OutOfOrder,
    /// Recording stopped because the configured retained-byte limit was hit.
    MemoryLimitReached,
}

impl std::fmt::Display for ExternalInputRecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => f.write_str("TTD backend does not accept external input events"),
            Self::NotRecording => f.write_str("TTD recorder is not recording"),
            Self::OutOfOrder => f.write_str("external input event is out of order"),
            Self::MemoryLimitReached => {
                f.write_str("TTD recorder reached its configured memory limit")
            }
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
    max_retained_bytes: usize,
    retained_snapshot_bytes: usize,
    retained_auxiliary_bytes: usize,
    auxiliary_bytes: HashMap<u64, usize>,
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
            max_retained_bytes: CONFIG.debug.max_ttd_memory_bytes,
            retained_snapshot_bytes: 0,
            retained_auxiliary_bytes: 0,
            auxiliary_bytes: HashMap::new(),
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

    /// Create a recorder with explicit snapshot-count and retained-byte limits.
    pub fn with_limits(max_snapshots: usize, max_retained_bytes: usize) -> Self {
        Self {
            max_snapshots,
            max_retained_bytes,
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
        self.retained_snapshot_bytes = 0;
        self.retained_auxiliary_bytes = 0;
        self.auxiliary_bytes.clear();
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
        if self.status != RecordingStatus::MemoryLimitReached {
            self.status = RecordingStatus::Idle;
        }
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
        if self.snapshots.len() >= self.max_snapshots && self.pop_oldest_snapshot().is_some() {
            self.evicted_snapshots = self.evicted_snapshots.saturating_add(1);
        }
    }

    fn pop_oldest_snapshot(&mut self) -> Option<ExecutionSnapshot> {
        let oldest = self.snapshots.pop_front()?;
        self.snapshot_steps.remove(&oldest.step_index);
        self.retained_snapshot_bytes = self
            .retained_snapshot_bytes
            .saturating_sub(oldest.memory_usage());
        if let Some(bytes) = self.auxiliary_bytes.remove(&oldest.step_index) {
            self.retained_auxiliary_bytes = self.retained_auxiliary_bytes.saturating_sub(bytes);
        }
        Some(oldest)
    }

    fn evict_oldest_retained_entry(&mut self) -> bool {
        let snapshot_step = self.snapshots.front().map(|snapshot| snapshot.step_index);
        let input_step = self.external_inputs.first().map(|event| event.step_index);
        match (snapshot_step, input_step) {
            (None, None) => false,
            (Some(_), None) => {
                self.pop_oldest_snapshot();
                self.evicted_snapshots = self.evicted_snapshots.saturating_add(1);
                true
            }
            (None, Some(_)) => {
                let event = self.external_inputs.remove(0);
                self.external_input_bytes = self
                    .external_input_bytes
                    .saturating_sub(external_input_size(&event));
                self.evicted_external_inputs = self.evicted_external_inputs.saturating_add(1);
                true
            }
            (Some(snapshot_step), Some(input_step)) if input_step < snapshot_step => {
                let event = self.external_inputs.remove(0);
                self.external_input_bytes = self
                    .external_input_bytes
                    .saturating_sub(external_input_size(&event));
                self.evicted_external_inputs = self.evicted_external_inputs.saturating_add(1);
                true
            }
            (Some(_), Some(_)) => {
                self.pop_oldest_snapshot();
                self.evicted_snapshots = self.evicted_snapshots.saturating_add(1);
                true
            }
        }
    }

    fn retained_bytes(&self) -> usize {
        self.retained_snapshot_bytes
            .saturating_add(self.retained_auxiliary_bytes)
            .saturating_add(self.external_input_bytes)
    }

    fn make_room_for(&mut self, incoming_bytes: usize) -> bool {
        if incoming_bytes > self.max_retained_bytes {
            return false;
        }
        while self.retained_bytes().saturating_add(incoming_bytes) > self.max_retained_bytes {
            if !self.evict_oldest_retained_entry() {
                return false;
            }
        }
        true
    }

    fn stop_at_memory_limit(&mut self) {
        self.status = RecordingStatus::MemoryLimitReached;
    }

    /// Account for the opaque backend state retained beside one snapshot.
    /// The estimate should include its serialized payload and owned buffers.
    /// Returns `false` if the limit could not retain this snapshot and stopped
    /// recording.
    pub fn set_snapshot_auxiliary_bytes(&mut self, step: u64, bytes: usize) -> bool {
        let Some(snapshot) = self.get_snapshot(step) else {
            return false;
        };
        if snapshot.memory_usage().saturating_add(bytes) > self.max_retained_bytes {
            self.stop_at_memory_limit();
            return false;
        }
        let previous = self.auxiliary_bytes.insert(step, bytes).unwrap_or(0);
        self.retained_auxiliary_bytes = self
            .retained_auxiliary_bytes
            .saturating_sub(previous)
            .saturating_add(bytes);
        while self.retained_bytes() > self.max_retained_bytes {
            if !self.evict_oldest_retained_entry() {
                self.stop_at_memory_limit();
                return false;
            }
        }
        if !self.snapshot_steps.contains_key(&step) {
            self.stop_at_memory_limit();
            return false;
        }
        true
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
            let stale_snapshot = self.snapshots.pop_back().expect("back snapshot exists");
            self.retained_snapshot_bytes = self
                .retained_snapshot_bytes
                .saturating_sub(stale_snapshot.memory_usage());
            if let Some(bytes) = self.auxiliary_bytes.remove(&stale) {
                self.retained_auxiliary_bytes = self.retained_auxiliary_bytes.saturating_sub(bytes);
            }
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
        let snapshot_bytes = snapshot.memory_usage();

        if !self.prepare_slot(step_index) {
            return None;
        }
        if !self.make_room_for(snapshot_bytes) {
            self.stop_at_memory_limit();
            return None;
        }
        self.snapshot_steps.insert(step_index, ());
        self.snapshots.push_back(snapshot);
        self.retained_snapshot_bytes = self.retained_snapshot_bytes.saturating_add(snapshot_bytes);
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
        let snapshot_bytes = snapshot.memory_usage();

        if !self.prepare_slot(step_index) {
            return None;
        }
        if !self.make_room_for(snapshot_bytes) {
            self.stop_at_memory_limit();
            return None;
        }
        self.snapshot_steps.insert(step_index, ());
        self.snapshots.push_back(snapshot);
        self.retained_snapshot_bytes = self.retained_snapshot_bytes.saturating_add(snapshot_bytes);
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

    /// Number of snapshots evicted to enforce count or retained-byte limits.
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
        if size > self.max_retained_bytes {
            self.stop_at_memory_limit();
            return Err(ExternalInputRecordError::MemoryLimitReached);
        }
        if size > MAX_EXTERNAL_INPUT_BYTES {
            self.evicted_external_inputs = self.evicted_external_inputs.saturating_add(1);
            return Ok(());
        }
        while self.external_input_bytes.saturating_add(size) > MAX_EXTERNAL_INPUT_BYTES {
            if self.external_inputs.is_empty() {
                break;
            }
            let evicted = self.external_inputs.remove(0);
            self.external_input_bytes = self
                .external_input_bytes
                .saturating_sub(external_input_size(&evicted));
            self.evicted_external_inputs = self.evicted_external_inputs.saturating_add(1);
        }
        while self.retained_bytes().saturating_add(size) > self.max_retained_bytes {
            if !self.evict_oldest_retained_entry() {
                self.stop_at_memory_limit();
                return Err(ExternalInputRecordError::MemoryLimitReached);
            }
        }
        self.external_inputs.push(event);
        self.external_input_bytes = self.external_input_bytes.saturating_add(size);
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
        let projected = self
            .retained_snapshot_bytes
            .saturating_add(self.retained_auxiliary_bytes)
            .saturating_add(bytes);
        ensure!(
            projected <= self.max_retained_bytes,
            "external input journal exceeds the TTD retained-byte limit"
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
        let auxiliary_bytes: Vec<_> = archive
            .backend_states()
            .iter()
            .map(|state| (state.step_index, state.payload.len()))
            .collect();
        self.replace_history_from_archive_with_backend_state_bytes(archive, &auxiliary_bytes)
    }

    /// Like [`Self::replace_history_from_archive`], using decoded backend
    /// state estimates when the backend knows their retained in-memory size.
    /// Every supplied step must correspond to exactly one archive sidecar.
    pub fn replace_history_from_archive_with_backend_state_bytes(
        &mut self,
        archive: &TraceArchive,
        backend_state_bytes: &[(u64, usize)],
    ) -> anyhow::Result<()> {
        let snapshots = archive.snapshots();
        ensure!(
            snapshots.len() <= self.max_snapshots,
            "trace archive has {} snapshots, exceeding this recorder's {} snapshot limit",
            snapshots.len(),
            self.max_snapshots
        );
        let snapshot_bytes = snapshots
            .iter()
            .map(|snapshot| snapshot.memory_usage())
            .fold(0usize, usize::saturating_add);
        let mut auxiliary_bytes = HashMap::new();
        let mut total_auxiliary_bytes = 0usize;
        ensure!(
            backend_state_bytes.len() == archive.backend_states().len(),
            "backend state byte estimates do not match the archive sidecars"
        );
        for &(step_index, bytes) in backend_state_bytes {
            ensure!(
                snapshots
                    .iter()
                    .any(|snapshot| snapshot.step_index == step_index),
                "backend state byte estimate references missing snapshot {step_index}"
            );
            ensure!(
                auxiliary_bytes.insert(step_index, bytes).is_none(),
                "duplicate backend state byte estimate for step {step_index}"
            );
            total_auxiliary_bytes = total_auxiliary_bytes.saturating_add(bytes);
        }
        let external_input_bytes = archive
            .external_inputs()
            .iter()
            .map(external_input_size)
            .fold(0usize, usize::saturating_add);
        ensure!(
            snapshot_bytes
                .saturating_add(total_auxiliary_bytes)
                .saturating_add(external_input_bytes)
                <= self.max_retained_bytes,
            "trace archive exceeds this recorder's {} byte retention limit",
            self.max_retained_bytes
        );
        let recording_id = archive
            .recording_id()
            .ok_or_else(|| anyhow::anyhow!("trace archive has no recording identity"))?;

        self.snapshots.clear();
        self.snapshot_steps.clear();
        self.retained_snapshot_bytes = 0;
        self.retained_auxiliary_bytes = 0;
        self.auxiliary_bytes.clear();
        self.external_inputs.clear();
        self.external_input_bytes = 0;
        self.replace_external_input_history(archive.external_inputs(), recording_id)?;
        self.snapshots = snapshots.into_iter().cloned().collect();
        self.snapshot_steps = self
            .snapshots
            .iter()
            .map(|snapshot| (snapshot.step_index, ()))
            .collect();
        self.retained_snapshot_bytes = snapshot_bytes;
        self.retained_auxiliary_bytes = total_auxiliary_bytes;
        self.auxiliary_bytes = auxiliary_bytes;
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
        let memory_bytes = self.retained_bytes();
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
            let stale_snapshot = self.snapshots.pop_back().expect("back snapshot exists");
            self.retained_snapshot_bytes = self
                .retained_snapshot_bytes
                .saturating_sub(stale_snapshot.memory_usage());
            if let Some(bytes) = self.auxiliary_bytes.remove(&stale) {
                self.retained_auxiliary_bytes = self.retained_auxiliary_bytes.saturating_sub(bytes);
            }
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
            let previous_snapshot = snapshot.clone();
            let previous_bytes = snapshot.memory_usage();
            snapshot.registers = registers.clone();
            snapshot.thread_id = thread_id;
            for delta in memory_deltas {
                snapshot.add_memory_delta(delta);
            }
            for delta in shadow_deltas {
                snapshot.add_shadow_delta(delta);
            }
            let updated_bytes = snapshot.memory_usage();
            let auxiliary_bytes = self.auxiliary_bytes.get(&step).copied().unwrap_or(0);
            if updated_bytes.saturating_add(auxiliary_bytes) > self.max_retained_bytes {
                *self.snapshots.back_mut().expect("updated snapshot exists") = previous_snapshot;
                self.stop_at_memory_limit();
                return None;
            }
            self.retained_snapshot_bytes = self
                .retained_snapshot_bytes
                .saturating_sub(previous_bytes)
                .saturating_add(updated_bytes);
            while self.retained_bytes() > self.max_retained_bytes {
                if !self.evict_oldest_retained_entry() {
                    self.stop_at_memory_limit();
                    return None;
                }
                if !self.snapshot_steps.contains_key(&step) {
                    self.stop_at_memory_limit();
                    return None;
                }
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
        self.retained_snapshot_bytes = 0;
        self.retained_auxiliary_bytes = 0;
        self.auxiliary_bytes.clear();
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
            recording: if self.status == RecordingStatus::MemoryLimitReached {
                CapabilitySupport::Partial
            } else {
                CapabilitySupport::Available
            },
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
            // The recorder can retain input events, but cannot execute a
            // machine or guarantee that those events are sufficient to replay.
            external_inputs: CapabilitySupport::Partial,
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

    fn try_record_external_input(
        &mut self,
        event: ExternalInputEvent,
    ) -> Result<(), ExternalInputRecordError> {
        TTDRecorder::try_record_external_input(self, event)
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

    #[test]
    fn common_backend_contract_records_and_reports_external_inputs() {
        let mut recorder = recording();
        let event = ExternalInputEvent {
            step_index: 3,
            source: "test_input".to_string(),
            request_len: 2,
            result: crate::ExternalInputResult::Bytes(vec![0x41, 0x42]),
        };

        TtdBackend::try_record_external_input(&mut recorder, event.clone())
            .expect("common external-input recording");

        assert_eq!(recorder.ttd_external_inputs(), Some([event].as_slice()));
        assert_eq!(
            recorder.ttd_capabilities().external_inputs,
            CapabilitySupport::Partial
        );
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
    fn byte_budget_evicts_oldest_snapshot_and_counts_all_retained_bytes() {
        let state = RegisterState::at(0x1000);
        let per_snapshot = ExecutionSnapshot::new(0, state, 0).memory_usage();
        let mut rec = TTDRecorder::with_limits(10, per_snapshot.saturating_mul(2));
        rec.start_recording();
        for step in 0..3 {
            record(&mut rec, step);
        }

        assert_eq!(rec.step_range(), Some((1, 2)));
        assert_eq!(rec.evicted_snapshot_count(), 1);
        assert!(rec.stats().memory_bytes <= per_snapshot.saturating_mul(2));
        assert_eq!(rec.ttd_completeness().evicted_snapshots, Some(1));
    }

    #[test]
    fn an_entry_larger_than_the_byte_budget_stops_recording_explicitly() {
        let event = ExternalInputEvent {
            step_index: 0,
            source: "stdin".to_string(),
            request_len: 8,
            result: ExternalInputResult::Bytes(vec![1, 2, 3, 4]),
        };
        let event_size = external_input_size(&event);
        let mut rec = TTDRecorder::with_limits(10, event_size - 1);
        rec.start_recording();

        assert_eq!(
            rec.try_record_external_input(event),
            Err(ExternalInputRecordError::MemoryLimitReached)
        );
        assert_eq!(rec.status(), RecordingStatus::MemoryLimitReached);
        assert_eq!(rec.ttd_capabilities().recording, CapabilitySupport::Partial);
        assert_eq!(rec.external_inputs().len(), 0);
        assert_eq!(rec.stats().memory_bytes, 0);
    }

    #[test]
    fn an_unretainable_snapshot_stops_without_erasing_the_existing_history() {
        let base = RegisterState::at(0x1000);
        let budget = ExecutionSnapshot::new(0, base, 0).memory_usage() + 16;
        let mut large = RegisterState::at(0x2000);
        for index in 0..64 {
            large.set(&format!("r{index}"), index);
        }
        assert!(ExecutionSnapshot::new(1, large.clone(), 0).memory_usage() > budget);

        let mut rec = TTDRecorder::with_limits(10, budget);
        rec.start_recording();
        record(&mut rec, 0);
        assert_eq!(rec.record_step(1, large, 0), None);

        assert_eq!(rec.status(), RecordingStatus::MemoryLimitReached);
        assert_eq!(rec.step_range(), Some((0, 0)));
        assert_eq!(rec.evicted_snapshot_count(), 0);
        assert!(rec.stats().memory_bytes <= budget);
    }

    #[test]
    fn backend_sidecar_bytes_participate_in_oldest_first_retention() {
        let per_snapshot = ExecutionSnapshot::new(0, RegisterState::at(0x1000), 0).memory_usage();
        let mut rec = TTDRecorder::with_limits(10, per_snapshot.saturating_mul(2) + 8);
        rec.start_recording();
        record(&mut rec, 0);
        record(&mut rec, 1);
        assert!(rec.set_snapshot_auxiliary_bytes(0, 8));
        assert!(rec.set_snapshot_auxiliary_bytes(1, 8));

        assert!(rec.get_snapshot(0).is_none());
        assert!(rec.get_snapshot(1).is_some());
        assert_eq!(rec.ttd_completeness().evicted_snapshots, Some(1));
        assert!(rec.stats().memory_bytes <= per_snapshot.saturating_mul(2) + 8);
    }

    #[test]
    fn byte_budget_evicts_oldest_external_input_before_newer_snapshot() {
        let event = |step_index| ExternalInputEvent {
            step_index,
            source: "stdin".to_string(),
            request_len: 8,
            result: ExternalInputResult::Bytes(vec![1, 2, 3, 4]),
        };
        let input_size = external_input_size(&event(0));
        let snapshot_size = ExecutionSnapshot::new(1, RegisterState::at(0x1001), 0).memory_usage();
        let mut rec = TTDRecorder::with_limits(10, input_size + snapshot_size);
        rec.start_recording();
        rec.record_external_input(event(0));
        record(&mut rec, 1);
        rec.record_external_input(event(2));

        assert!(
            rec.external_inputs()
                .iter()
                .all(|input| input.step_index == 2)
        );
        assert!(rec.get_snapshot(1).is_some());
        assert_eq!(rec.ttd_completeness().evicted_external_inputs, Some(1));
        assert!(rec.stats().memory_bytes <= input_size + snapshot_size);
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
