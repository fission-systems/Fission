//! Execution timeline façade ([`Timeline`], [`TimelineDriver`] impl).
//!
//! Core recorder types and traits come from [`fission_ttd`](::fission_ttd).
//! Linux replay integrates Mozilla RR via [`crate::debug::rr`].

#[cfg(target_os = "linux")]
use crate::debug::rr::RRDebugger;
// The `Backend::RR` arms below call this trait's methods, and those arms only
// exist on Linux -- so this file has never compiled there, and a macOS or
// Windows build cannot tell.
#[cfg(target_os = "linux")]
use crate::debug::traits::TimeTravelDebugger;
use fission_ttd::{
    CapabilitySupport, RegisterState, SnapshotStats, TTDRecorder, TimelineDriver,
    TimelinePositionKind, TraceCompleteness, TtdBackend, TtdCapabilities,
};

pub use fission_ttd::{ExecutionSnapshot, MemoryDelta, RecordingStatus};

/// Timeline navigation result
#[derive(Debug, Clone)]
pub enum SeekResult {
    Success(ExecutionSnapshot),
    OutOfBounds { min: u64, max: u64, requested: u64 },
    Empty,
}

#[derive(Debug)]
pub enum Backend {
    Internal(TTDRecorder),
    #[cfg(target_os = "linux")]
    RR(RRDebugger),
}

impl Default for Backend {
    fn default() -> Self {
        Self::Internal(TTDRecorder::new())
    }
}

/// Timeline for navigating recorded execution history
#[derive(Debug, Default)]
pub struct Timeline {
    backend: Backend,
    current_position: Option<u64>,
    replay_mode: bool,
    current_snapshot: Option<Box<ExecutionSnapshot>>,
    /// How many events this timeline has recorded.
    ///
    /// A debugger's timeline is ordered by *events* -- one stop, one snapshot
    /// -- and has no instruction count to index by; an emulator's is ordered
    /// by retired instructions. rr keeps both in a position (`trace_time` and
    /// `ticks`) rather than picking one and hoping the other layer agrees.
    /// Here the driver supplies whichever it owns, and this is the counter for
    /// the event-ordered case.
    events_recorded: u64,
}

impl Timeline {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(target_os = "linux")]
    pub fn new_rr(rr: RRDebugger) -> Self {
        Self {
            backend: Backend::RR(rr),
            current_position: None,
            replay_mode: true,
            current_snapshot: None,
            events_recorded: 0,
        }
    }

    pub fn from_recorder(recorder: TTDRecorder) -> Self {
        let position = recorder.latest_snapshot().map(|s| s.step_index);
        Self {
            backend: Backend::Internal(recorder),
            current_position: position,
            replay_mode: false,
            current_snapshot: None,
            // The next event goes after what the recorder already holds.
            // Starting again at ordinal 0 records "step 0" into a recorder
            // that treats a step at or before its last one as a rewind, and
            // drops everything it had.
            events_recorded: position.map_or(0, |step| step.saturating_add(1)),
        }
    }

    pub fn start_recording(&mut self) {
        match &mut self.backend {
            Backend::Internal(rec) => {
                rec.start_recording();
                // The recorder starts a fresh timeline; the event ordinals that
                // index it start over with it.
                self.events_recorded = 0;
                self.current_position = None;
                self.replay_mode = false;
            }
            #[cfg(target_os = "linux")]
            Backend::RR(_) => {}
        }
    }

    pub fn stop_recording(&mut self) {
        match &mut self.backend {
            Backend::Internal(rec) => {
                rec.stop_recording();
                self.current_position = rec.latest_snapshot().map(|s| s.step_index);
            }
            #[cfg(target_os = "linux")]
            Backend::RR(_) => {}
        }
    }

    pub fn is_recording(&self) -> bool {
        match &self.backend {
            Backend::Internal(rec) => rec.is_recording(),
            #[cfg(target_os = "linux")]
            Backend::RR(_) => false,
        }
    }

    pub fn stats(&self) -> SnapshotStats {
        match &self.backend {
            Backend::Internal(rec) => rec.stats(),
            #[cfg(target_os = "linux")]
            Backend::RR(_) => SnapshotStats::default(),
        }
    }

    pub fn duration(&self) -> Option<std::time::Duration> {
        match &self.backend {
            Backend::Internal(rec) => rec.duration(),
            #[cfg(target_os = "linux")]
            Backend::RR(_) => None,
        }
    }

    pub fn latest_snapshot(&self) -> Option<&ExecutionSnapshot> {
        match &self.backend {
            Backend::Internal(rec) => rec.latest_snapshot(),
            #[cfg(target_os = "linux")]
            Backend::RR(_) => self.current_snapshot.as_deref(),
        }
    }

    pub fn enter_replay_mode(&mut self) {
        match &self.backend {
            Backend::Internal(rec) if rec.snapshot_count() > 0 => {
                self.replay_mode = true;
                if self.current_position.is_none() {
                    self.current_position = rec.latest_snapshot().map(|s| s.step_index);
                }
            }
            #[cfg(target_os = "linux")]
            Backend::RR(_) => {
                self.replay_mode = true;
            }
            _ => {}
        }
    }

    pub fn exit_replay_mode(&mut self) {
        self.replay_mode = false;
    }

    pub fn is_replay_mode(&self) -> bool {
        self.replay_mode
    }

    /// Record a snapshot at `step` on this timeline.
    pub fn record_step_internal(&mut self, step: u64, registers: RegisterState, thread_id: u32) {
        match &mut self.backend {
            Backend::Internal(rec) => {
                rec.record_step(step, registers, thread_id);
            }
            #[cfg(target_os = "linux")]
            Backend::RR(_) => {}
        }
    }

    /// Record the next event on an event-ordered timeline.
    ///
    /// For a debugger stopping on breakpoints and single steps there is no
    /// instruction count to use, so the position is the event ordinal.
    pub fn record_event(&mut self, registers: RegisterState, thread_id: u32) {
        let step = self.events_recorded;
        self.events_recorded = self.events_recorded.saturating_add(1);
        self.record_step_internal(step, registers, thread_id);
    }

    pub fn seek_to(&mut self, step_index: u64) -> SeekResult {
        match &mut self.backend {
            Backend::Internal(rec) => {
                let (min_step, max_step) = match rec.step_range() {
                    Some(range) => range,
                    None => return SeekResult::Empty,
                };

                if step_index < min_step || step_index > max_step {
                    return SeekResult::OutOfBounds {
                        min: min_step,
                        max: max_step,
                        requested: step_index,
                    };
                }

                // Snapshots sit at guest instruction counts, a block boundary
                // every N instructions, so most steps in range have none of
                // their own. Land on the latest one at or before the request,
                // the same rule `Emulator::ttd_seek` uses.
                if let Some(snapshot) = rec.snapshot_at_or_before(step_index) {
                    self.current_position = Some(snapshot.step_index);
                    self.replay_mode = true;
                    SeekResult::Success(snapshot.clone())
                } else {
                    SeekResult::OutOfBounds {
                        min: min_step,
                        max: max_step,
                        requested: step_index,
                    }
                }
            }
            #[cfg(target_os = "linux")]
            Backend::RR(rr) => match rr.seek_to(step_index) {
                Ok(snap) => {
                    self.current_position = Some(step_index);
                    self.current_snapshot = Some(Box::new(snap.clone()));
                    self.replay_mode = true;
                    SeekResult::Success(snap)
                }
                Err(_) => SeekResult::Empty,
            },
        }
    }

    pub fn rewind(&mut self, steps: u64) -> SeekResult {
        #[cfg(target_os = "linux")]
        if let Backend::RR(rr) = &mut self.backend {
            if steps == 1 {
                return match rr.reverse_step() {
                    Ok(snap) => {
                        self.current_position = Some(snap.step_index);
                        self.current_snapshot = Some(Box::new(snap.clone()));
                        SeekResult::Success(snap)
                    }
                    Err(_) => SeekResult::Empty,
                };
            }
        }

        if let Some(pos) = self.current_position {
            self.seek_to(pos.saturating_sub(steps))
        } else {
            SeekResult::Empty
        }
    }

    pub fn forward(&mut self, steps: u64) -> SeekResult {
        #[cfg(target_os = "linux")]
        if let Backend::RR(rr) = &mut self.backend {
            if steps == 1 {
                return match rr.forward_step() {
                    Ok(snap) => {
                        self.current_position = Some(snap.step_index);
                        self.current_snapshot = Some(Box::new(snap.clone()));
                        SeekResult::Success(snap)
                    }
                    Err(_) => SeekResult::Empty,
                };
            }
        }

        if let Some(pos) = self.current_position {
            let target = pos.saturating_add(steps);
            // Forward is the mirror of `seek_to`: the first snapshot at or
            // after the target, otherwise the step just reached would be the
            // one already held and `forward` would never move.
            let next = match &self.backend {
                Backend::Internal(rec) => rec.snapshot_at_or_after(target).map(|s| s.step_index),
                #[cfg(target_os = "linux")]
                Backend::RR(_) => None,
            };
            self.seek_to(next.unwrap_or(target))
        } else {
            SeekResult::Empty
        }
    }

    pub fn seek_start(&mut self) -> SeekResult {
        let target = match &self.backend {
            Backend::Internal(rec) => rec.first_snapshot().map(|s| s.step_index),
            #[cfg(target_os = "linux")]
            Backend::RR(_) => Some(0),
        };

        if let Some(t) = target {
            self.seek_to(t)
        } else {
            SeekResult::Empty
        }
    }

    pub fn seek_end(&mut self) -> SeekResult {
        let target = match &self.backend {
            Backend::Internal(rec) => rec.latest_snapshot().map(|s| s.step_index),
            #[cfg(target_os = "linux")]
            Backend::RR(rr) => Some(rr.step_count() as u64),
        };

        if let Some(t) = target {
            self.seek_to(t)
        } else {
            SeekResult::Empty
        }
    }

    pub fn current_position(&self) -> Option<u64> {
        self.current_position
    }

    pub fn current_snapshot(&self) -> Option<&ExecutionSnapshot> {
        match &self.backend {
            Backend::Internal(rec) => self.current_position.and_then(|pos| rec.get_snapshot(pos)),
            #[cfg(target_os = "linux")]
            Backend::RR(_) => self.current_snapshot.as_deref(),
        }
    }

    pub fn step_range(&self) -> Option<(u64, u64)> {
        match &self.backend {
            Backend::Internal(rec) => rec.step_range(),
            #[cfg(target_os = "linux")]
            Backend::RR(rr) => rr.timeline_range(),
        }
    }

    pub fn snapshot_count(&self) -> usize {
        match &self.backend {
            Backend::Internal(rec) => rec.snapshot_count(),
            #[cfg(target_os = "linux")]
            Backend::RR(rr) => rr.step_count(),
        }
    }

    pub fn clear(&mut self) {
        match &mut self.backend {
            Backend::Internal(rec) => rec.clear(),
            #[cfg(target_os = "linux")]
            Backend::RR(_) => {}
        }
        self.events_recorded = 0;
        self.current_position = None;
        self.replay_mode = false;
        self.current_snapshot = None;
    }
}

impl TimelineDriver for Timeline {
    fn start_recording(&mut self) {
        Timeline::start_recording(self);
    }

    fn stop_recording(&mut self) {
        Timeline::stop_recording(self);
    }

    fn enter_replay_mode(&mut self) {
        Timeline::enter_replay_mode(self);
    }

    fn is_recording(&self) -> bool {
        Timeline::is_recording(self)
    }

    fn stats(&self) -> SnapshotStats {
        Timeline::stats(self)
    }

    fn step_range(&self) -> Option<(u64, u64)> {
        Timeline::step_range(self)
    }

    fn current_position(&self) -> Option<u64> {
        Timeline::current_position(self)
    }

    fn current_snapshot_owned(&self) -> Option<ExecutionSnapshot> {
        Timeline::current_snapshot(self).cloned()
    }

    fn record_step(&mut self, step: u64, registers: RegisterState, thread_id: u32) {
        Timeline::record_step_internal(self, step, registers, thread_id);
    }

    fn seek_to(&mut self, step_index: u64) {
        let _ = Timeline::seek_to(self, step_index);
    }

    fn rewind(&mut self, steps: u64) {
        let _ = Timeline::rewind(self, steps);
    }

    fn forward(&mut self, steps: u64) {
        let _ = Timeline::forward(self, steps);
    }
}

impl TtdBackend for Timeline {
    fn ttd_capabilities(&self) -> TtdCapabilities {
        match &self.backend {
            Backend::Internal(_) => TtdCapabilities {
                position_kind: TimelinePositionKind::BackendDefined,
                recording: CapabilitySupport::Available,
                checkpoint: CapabilitySupport::Unsupported,
                // This backend moves among snapshots; it does not control or
                // restore the process that produced the stop events.
                seek: CapabilitySupport::Available,
                reverse_step: CapabilitySupport::Partial,
                reverse_continue: CapabilitySupport::Unsupported,
                state_restore: CapabilitySupport::Unsupported,
                deterministic_replay: CapabilitySupport::Unsupported,
                memory_history: CapabilitySupport::Unsupported,
                shadow_history: CapabilitySupport::Unsupported,
                external_inputs: CapabilitySupport::Unsupported,
            },
            #[cfg(target_os = "linux")]
            Backend::RR(rr) => rr.ttd_capabilities(),
        }
    }

    fn ttd_completeness(&self) -> TraceCompleteness {
        match &self.backend {
            Backend::Internal(recorder) => recorder.ttd_completeness(),
            #[cfg(target_os = "linux")]
            Backend::RR(rr) => rr.ttd_completeness(),
        }
    }

    fn ttd_external_inputs(&self) -> Option<&[fission_ttd::ExternalInputEvent]> {
        match &self.backend {
            Backend::Internal(recorder) => recorder.ttd_external_inputs(),
            #[cfg(target_os = "linux")]
            Backend::RR(rr) => rr.ttd_external_inputs(),
        }
    }

    fn create_checkpoint(&self) -> anyhow::Result<fission_ttd::BackendCheckpoint> {
        match &self.backend {
            Backend::Internal(recorder) => recorder.create_checkpoint(),
            #[cfg(target_os = "linux")]
            Backend::RR(rr) => rr.create_checkpoint(),
        }
    }

    fn restore_checkpoint(
        &mut self,
        checkpoint: &fission_ttd::BackendCheckpoint,
    ) -> anyhow::Result<()> {
        match &mut self.backend {
            Backend::Internal(recorder) => recorder.restore_checkpoint(checkpoint),
            #[cfg(target_os = "linux")]
            Backend::RR(rr) => rr.restore_checkpoint(checkpoint),
        }
    }

    fn replay_from_checkpoint(
        &mut self,
        checkpoint: &fission_ttd::BackendCheckpoint,
        archive: Option<&fission_ttd::TraceArchive>,
        target_position: u64,
    ) -> anyhow::Result<()> {
        match &mut self.backend {
            Backend::Internal(recorder) => {
                recorder.replay_from_checkpoint(checkpoint, archive, target_position)
            }
            #[cfg(target_os = "linux")]
            Backend::RR(rr) => rr.replay_from_checkpoint(checkpoint, archive, target_position),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Snapshots at guest instruction counts, which are sparse by nature: the
    /// emulator takes one at a block boundary every N instructions.
    fn sparse_timeline(steps: &[u64]) -> Timeline {
        let mut timeline = Timeline::new();
        timeline.start_recording();
        for &step in steps {
            timeline.record_step_internal(step, RegisterState::at(0x401000 + step), 1);
        }
        timeline
    }

    fn position(result: SeekResult) -> u64 {
        match result {
            SeekResult::Success(snapshot) => snapshot.step_index,
            other => panic!("expected a snapshot, got {other:?}"),
        }
    }

    #[test]
    fn rewind_one_step_lands_on_the_snapshot_before_it_on_a_sparse_timeline() {
        let mut timeline = sparse_timeline(&[0, 4, 9, 15]);
        assert_eq!(position(timeline.seek_to(15)), 15);
        assert_eq!(position(timeline.rewind(1)), 9);
        assert_eq!(timeline.current_position(), Some(9));
    }

    #[test]
    fn forward_one_step_lands_on_the_next_snapshot_on_a_sparse_timeline() {
        let mut timeline = sparse_timeline(&[0, 4, 9, 15]);
        assert_eq!(position(timeline.seek_to(9)), 9);
        assert_eq!(position(timeline.forward(1)), 15);
    }

    #[test]
    fn seeking_outside_the_recorded_range_is_still_out_of_bounds() {
        let mut timeline = sparse_timeline(&[4, 9, 15]);
        assert!(matches!(
            timeline.seek_to(20),
            SeekResult::OutOfBounds { .. }
        ));
        assert!(matches!(
            timeline.seek_to(2),
            SeekResult::OutOfBounds { .. }
        ));
    }

    #[test]
    fn test_timeline_basic() {
        let mut timeline = Timeline::new();
        timeline.start_recording();

        for i in 0..5 {
            timeline.record_event(RegisterState::at(0x401000 + i * 4), 1);
        }

        timeline.stop_recording();

        assert_eq!(timeline.step_range(), Some((0, 4)));
        assert_eq!(timeline.snapshot_count(), 5);

        if let SeekResult::Success(snap) = timeline.seek_to(2) {
            assert_eq!(snap.step_index, 2);
            assert_eq!(snap.registers.pc, 0x401008);
        } else {
            panic!("Seek failed");
        }

        if let SeekResult::Success(snap) = timeline.rewind(1) {
            assert_eq!(snap.step_index, 1);
        } else {
            panic!("Rewind failed");
        }

        if let SeekResult::Success(snap) = timeline.forward(2) {
            assert_eq!(snap.step_index, 3);
        } else {
            panic!("Forward failed");
        }

        if let SeekResult::Success(snap) = timeline.seek_start() {
            assert_eq!(snap.step_index, 0);
        } else {
            panic!("seek_start failed");
        }

        if let SeekResult::Success(snap) = timeline.seek_end() {
            assert_eq!(snap.step_index, 4);
        } else {
            panic!("seek_end failed");
        }
    }

    #[test]
    fn test_empty_timeline_range_and_seek() {
        let mut timeline = Timeline::new();
        assert_eq!(timeline.step_range(), None);
        assert!(matches!(timeline.seek_start(), SeekResult::Empty));
        assert!(matches!(timeline.seek_end(), SeekResult::Empty));
        assert!(matches!(timeline.seek_to(0), SeekResult::Empty));
    }

    #[test]
    fn internal_timeline_reports_snapshot_navigation_without_state_replay() {
        let mut recorder = TTDRecorder::with_max_snapshots(2);
        recorder.start_recording();
        for step in [0, 1, 2] {
            recorder.record_step(step, RegisterState::at(0x1000 + step), 1);
        }
        let timeline = Timeline::from_recorder(recorder);

        let capabilities = timeline.ttd_capabilities();
        assert_eq!(capabilities.recording, CapabilitySupport::Available);
        assert_eq!(capabilities.seek, CapabilitySupport::Available);
        assert_eq!(capabilities.state_restore, CapabilitySupport::Unsupported);
        assert_eq!(
            capabilities.deterministic_replay,
            CapabilitySupport::Unsupported
        );
        assert_eq!(capabilities.checkpoint, CapabilitySupport::Unsupported);
        let completeness = timeline.ttd_completeness();
        assert_eq!(completeness.retained_range, Some((1, 2)));
        assert_eq!(completeness.retained_snapshots, Some(2));
        assert_eq!(completeness.evicted_snapshots, Some(1));
    }

    #[test]
    fn timeline_forwards_common_ttd_operations_to_its_backend() {
        let mut timeline = Timeline::new();
        assert_eq!(timeline.ttd_external_inputs(), Some([].as_slice()));

        let checkpoint = fission_ttd::BackendCheckpoint::new("test", 1, Vec::new()).unwrap();
        assert!(timeline.create_checkpoint().is_err());
        assert!(timeline.restore_checkpoint(&checkpoint).is_err());
        assert!(
            timeline
                .replay_from_checkpoint(&checkpoint, None, 0)
                .is_err()
        );

        #[cfg(target_os = "linux")]
        {
            let mut rr_timeline = Timeline::new_rr(RRDebugger::new());
            assert!(rr_timeline.ttd_external_inputs().is_none());
            assert!(rr_timeline.create_checkpoint().is_err());
            assert!(rr_timeline.restore_checkpoint(&checkpoint).is_err());
            assert!(
                rr_timeline
                    .replay_from_checkpoint(&checkpoint, None, 0)
                    .is_err()
            );
        }
    }

    #[test]
    fn events_recorded_after_adopting_a_recorder_extend_its_history() {
        let mut recorder = TTDRecorder::new();
        recorder.start_recording();
        for step in 0..3u64 {
            recorder.record_step(step, RegisterState::at(0x1000 + step * 4), 1);
        }

        let mut timeline = Timeline::from_recorder(recorder);
        assert_eq!(timeline.snapshot_count(), 3);
        timeline.record_event(RegisterState::at(0x2000), 1);

        // The event is the fourth snapshot. Numbered 0, it read as a rewind
        // to the start and replaced the three that were there.
        assert_eq!(timeline.snapshot_count(), 4);
        assert_eq!(timeline.step_range(), Some((0, 3)));
        assert_eq!(timeline.latest_snapshot().map(|s| s.pc()), Some(0x2000));
    }

    #[test]
    fn adopting_an_empty_recorder_starts_at_ordinal_zero() {
        // Positive control: with nothing held, the first event is ordinal 0.
        let mut recorder = TTDRecorder::new();
        recorder.start_recording();
        let mut timeline = Timeline::from_recorder(recorder);
        timeline.record_event(RegisterState::at(0x2000), 1);
        assert_eq!(timeline.step_range(), Some((0, 0)));
    }

    #[test]
    fn restarting_a_recording_restarts_the_event_ordinals() {
        let mut timeline = Timeline::new();
        timeline.start_recording();
        for pc in [0x1000u64, 0x1004, 0x1008] {
            timeline.record_event(RegisterState::at(pc), 1);
        }
        assert_eq!(timeline.latest_snapshot().map(|s| s.step_index), Some(2));

        // A new recording is a new timeline; its first event is ordinal 0
        // again, not 3 carried over from the one that was discarded.
        timeline.start_recording();
        timeline.record_event(RegisterState::at(0x2000), 1);
        assert_eq!(timeline.latest_snapshot().map(|s| s.step_index), Some(0));
    }

    #[test]
    fn clearing_a_timeline_resets_event_ordinals() {
        let mut timeline = Timeline::new();
        timeline.start_recording();
        for pc in [0x1000u64, 0x1004, 0x1008] {
            timeline.record_event(RegisterState::at(pc), 1);
        }
        assert_eq!(timeline.latest_snapshot().map(|s| s.step_index), Some(2));
        assert_eq!(timeline.events_recorded, 3);

        // Clearing resets the event ordinal alongside the snapshots and replay state.
        timeline.clear();
        assert_eq!(timeline.events_recorded, 0);
        assert_eq!(timeline.snapshot_count(), 0);

        timeline.start_recording();
        timeline.record_event(RegisterState::at(0x2000), 1);
        assert_eq!(timeline.latest_snapshot().map(|s| s.step_index), Some(0));
    }
}
