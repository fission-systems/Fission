//! Public-API tests for the `recorder` module.

use fission_ttd::*;

fn recording() -> TTDRecorder {
    let mut rec = TTDRecorder::new();
    rec.start_recording();
    rec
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

/// A change made after a step was reached is told from a snapshot taken on
/// arrival, also where it was added to one.
#[test]
fn a_change_is_found_between_the_steps_around_it() {
    let mut rec = recording();
    for step in [0, 10, 20] {
        record(&mut rec, step);
    }
    assert_eq!(rec.first_change_between(0, 20), None);
    rec.record_change_at(20, RegisterState::at(0x1), 0, Vec::new(), Vec::new());
    rec.record_change_at(25, RegisterState::at(0x2), 0, Vec::new(), Vec::new());
    assert_eq!(rec.first_change_between(0, 30), Some(20));
    assert_eq!(rec.first_change_between(0, 20), Some(20));
    assert_eq!(rec.first_change_between(0, 19), None);
    assert_eq!(rec.first_change_between(20, 30), Some(25));
    assert_eq!(rec.first_change_between(25, 30), None);
}

#[test]
fn evicting_the_oldest_drops_it_from_every_index() {
    let mut rec = recording();
    for step in [0, 10, 20] {
        record(&mut rec, step);
    }
    assert_eq!(rec.evicted_snapshot_count(), 0);
    assert!(rec.evict_oldest());
    assert_eq!(rec.evicted_snapshot_count(), 1, "eviction not counted");
    assert_eq!(
        rec.ttd_completeness().emitted_snapshot_history_retained(),
        Some(false)
    );
    assert!(rec.get_snapshot(0).is_none());
    assert!(rec.get_snapshot(20).is_some(), "the newest must stay");
    assert_eq!(rec.step_range(), Some((10, 20)));
    assert!(rec.evict_oldest() && rec.evict_oldest());
    assert!(!rec.evict_oldest(), "nothing left to evict");
    assert_eq!(rec.evicted_snapshot_count(), 3, "a failed evict counted");
    assert_eq!(rec.step_range(), None);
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
