//! Public-API tests for the `trace` module: the first-observation memo of host
//! file answers.

use std::cell::Cell;
use std::path::Path;

use fission_ttd::trace::HostFileLog;

#[test]
fn the_first_read_is_the_answer_whatever_the_host_says_later() {
    let mut log = HostFileLog::new(64);
    let path = Path::new("/host/a.bin");
    let first = log.content(path, || Some(b"FIRST".to_vec()));
    assert_eq!(first.as_deref().map(|v| v.as_slice()), Some(&b"FIRST"[..]));
    let reads = Cell::new(0);
    let second = log.content(path, || {
        reads.set(reads.get() + 1);
        Some(b"CHANGED".to_vec())
    });
    assert_eq!(second.as_deref().map(|v| v.as_slice()), Some(&b"FIRST"[..]));
    assert_eq!(reads.get(), 0, "the host was asked again");
}

#[test]
fn a_failed_read_is_remembered_as_failed() {
    let mut log = HostFileLog::new(64);
    let path = Path::new("/host/gone");
    assert!(log.content(path, || None).is_none());
    // The file appears afterwards; the recording still saw it missing.
    assert!(log.content(path, || Some(b"late".to_vec())).is_none());
}

#[test]
fn existence_and_length_are_asked_once_each_and_independently() {
    let mut log = HostFileLog::new(64);
    let path = Path::new("/host/b");
    assert!(log.is_file(path, || true));
    assert!(
        log.is_file(path, || false),
        "existence changed under a replay"
    );
    assert_eq!(log.len(path, || Some(8)), Some(8));
    assert_eq!(log.len(path, || Some(99)), Some(8));
    // A path whose contents were never read is still answerable.
    assert!(log.content(path, || Some(vec![0; 8])).is_some());
}

#[test]
fn a_file_over_the_budget_is_served_but_not_kept_and_marks_the_log() {
    let mut log = HostFileLog::new(10);
    let small = Path::new("/host/small");
    let big = Path::new("/host/big");
    assert!(log.content(small, || Some(vec![1; 6])).is_some());
    assert!(!log.overflowed());
    // 6 + 8 > 10: served, not stored.
    let served = log.content(big, || Some(vec![2; 8])).expect("served");
    assert_eq!(served.len(), 8);
    assert!(log.overflowed());
    assert_eq!(log.held_bytes(), 6);
    // Not stored means asked again: the log does not pretend it kept it.
    let reads = Cell::new(0);
    log.content(big, || {
        reads.set(reads.get() + 1);
        Some(vec![3; 8])
    });
    assert_eq!(reads.get(), 1);
    // What it did keep stays the first answer.
    assert_eq!(log.content(small, || None).map(|v| v.len()), Some(6));
}
