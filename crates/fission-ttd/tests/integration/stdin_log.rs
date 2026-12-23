//! Public-API tests for the recorded host stdin stream (`trace::StdinLog`).

use fission_ttd::trace::{StdinLog, StdinOutcome, StdinPosition, StdinReplay};

fn at(bytes: u64, outcomes: u64) -> StdinPosition {
    StdinPosition { bytes, outcomes }
}

#[test]
fn data_replays_in_the_chunks_the_buffer_asks_for() {
    let mut log = StdinLog::new(64);
    log.record_data(at(0, 0), b"abcdefgh");
    assert_eq!(log.end(), at(8, 0));
    assert_eq!(log.replay(at(0, 0), 3), StdinReplay::Data(b"abc"));
    assert_eq!(log.replay(at(3, 0), 100), StdinReplay::Data(b"defgh"));
    // At the end there is nothing to replay: the next read is live.
    assert_eq!(log.replay(at(8, 0), 4), StdinReplay::Live);
}

#[test]
fn data_stops_at_an_outcome_whatever_the_buffer_size() {
    let mut log = StdinLog::new(64);
    log.record_data(at(0, 0), b"abcd");
    log.record_outcome(at(4, 0), StdinOutcome::WouldBlock);
    log.record_data(at(4, 1), b"ef");
    // A big buffer still gets only what came before the failure.
    assert_eq!(log.replay(at(1, 0), 100), StdinReplay::Data(b"bcd"));
    assert_eq!(
        log.replay(at(4, 0), 100),
        StdinReplay::Outcome(StdinOutcome::WouldBlock)
    );
    assert_eq!(log.replay(at(4, 1), 100), StdinReplay::Data(b"ef"));
}

/// Several no-byte reads at one offset are told apart by the outcome count,
/// which bytes alone could not do.
#[test]
fn repeated_outcomes_at_one_offset_replay_in_order() {
    let mut log = StdinLog::new(64);
    log.record_outcome(at(0, 0), StdinOutcome::WouldBlock);
    log.record_outcome(at(0, 1), StdinOutcome::Interrupted);
    log.record_outcome(at(0, 2), StdinOutcome::Eof);
    assert_eq!(
        log.replay(at(0, 0), 8),
        StdinReplay::Outcome(StdinOutcome::WouldBlock)
    );
    assert_eq!(
        log.replay(at(0, 1), 8),
        StdinReplay::Outcome(StdinOutcome::Interrupted)
    );
    assert_eq!(
        log.replay(at(0, 2), 8),
        StdinReplay::Outcome(StdinOutcome::Eof)
    );
    assert_eq!(log.replay(at(0, 3), 8), StdinReplay::Live);
}

#[test]
fn a_zero_byte_buffer_is_never_answered_from_the_log() {
    let mut log = StdinLog::new(8);
    log.record_data(at(0, 0), b"ab");
    assert_eq!(log.replay(at(0, 0), 0), StdinReplay::Live);
}

#[test]
fn a_read_over_the_limit_freezes_the_log_and_coverage_stops_there() {
    let mut log = StdinLog::new(4);
    log.record_data(at(0, 0), b"abc");
    assert!(!log.is_frozen());
    // 2 more bytes would pass the limit: dropped, not truncated.
    log.record_data(at(3, 0), b"de");
    assert!(log.is_frozen());
    assert_eq!(log.end(), at(3, 0));
    assert!(log.covers(at(3, 0)));
    assert!(!log.covers(at(5, 0)), "5 bytes were taken, 3 are held");
    // Frozen is permanent: a later read that would fit is still not recorded,
    // because the position it claims would not be the stream's.
    log.record_data(at(3, 0), b"x");
    assert_eq!(log.end(), at(3, 0));
}

#[test]
fn a_record_not_at_the_end_freezes_the_log() {
    let mut log = StdinLog::new(16);
    log.record_data(at(0, 0), b"ab");
    log.record_outcome(at(7, 0), StdinOutcome::Eof);
    assert!(log.is_frozen());
    assert_eq!(log.end(), at(2, 0));
}

/// What a replay needs is the same answers the live run was given, from every
/// position it can start at, with every buffer size.
#[test]
fn a_replay_from_every_position_reads_what_the_live_run_read() {
    // A live run: reads of assorted sizes against a stream with failures.
    let stream: Vec<u8> = (0..200u32).map(|i| (i * 7 + 3) as u8).collect();
    let mut log = StdinLog::new(1024);
    let mut seen = Vec::new(); // (position before, returned)
    let mut pos = at(0, 0);
    let mut cursor = 0usize;
    let mut seed = 0x2545_F491u32;
    for _ in 0..80 {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let want = (seed >> 24) as usize % 9 + 1;
        let live = match seed % 7 {
            0 => Err(StdinOutcome::WouldBlock),
            1 if cursor >= 150 => Err(StdinOutcome::Eof),
            _ => {
                let n = want.min(stream.len() - cursor);
                Ok(stream[cursor..cursor + n].to_vec())
            }
        };
        match &live {
            Ok(data) if data.is_empty() => log.record_outcome(pos, StdinOutcome::Eof),
            Ok(data) => log.record_data(pos, data),
            Err(outcome) => log.record_outcome(pos, *outcome),
        }
        seen.push((pos, want, live.clone()));
        match live {
            Ok(data) if data.is_empty() => pos.outcomes += 1,
            Ok(data) => {
                pos.bytes += data.len() as u64;
                cursor += data.len();
            }
            Err(_) => pos.outcomes += 1,
        }
    }
    assert!(!log.is_frozen());
    assert_eq!(log.end(), pos);
    for (position, want, live) in seen {
        match (log.replay(position, want), live) {
            (StdinReplay::Data(got), Ok(data)) => assert_eq!(got, &data[..]),
            (StdinReplay::Outcome(got), Err(want)) => assert_eq!(got, want),
            (StdinReplay::Outcome(StdinOutcome::Eof), Ok(data)) if data.is_empty() => {}
            (got, live) => panic!("at {position:?}: replay {got:?}, live {live:?}"),
        }
    }
}

/// A replayed read returns what the original read returned, not what two
/// short reads returned together.
#[test]
fn replay_keeps_the_boundaries_of_short_reads() {
    let mut log = StdinLog::new(64);
    log.record_data(at(0, 0), b"hello\n");
    log.record_data(at(6, 0), b"world\n");
    assert_eq!(log.replay(at(0, 0), 1024), StdinReplay::Data(b"hello\n"));
    assert_eq!(log.replay(at(6, 0), 1024), StdinReplay::Data(b"world\n"));
    // A small buffer lands mid-read; the rest of that read is what follows.
    assert_eq!(log.replay(at(2, 0), 1024), StdinReplay::Data(b"llo\n"));
    assert_eq!(log.replay(at(12, 0), 1024), StdinReplay::Live);
}

/// Bytes and outcomes are separate coordinates: fewer bytes with more
/// outcomes than the log holds is past its end.
#[test]
fn covers_compares_bytes_and_outcomes_independently() {
    let mut log = StdinLog::new(64);
    log.record_data(at(0, 0), b"0123456789");
    assert_eq!(log.end(), at(10, 0));
    assert!(!log.covers(at(5, 3)));
    assert!(log.covers(at(5, 0)));
    assert!(log.covers(at(10, 0)));
    assert!(!log.covers(at(11, 0)));

    log.record_outcome(at(10, 0), StdinOutcome::WouldBlock);
    assert!(log.covers(at(10, 1)));
    // The outcome came after 10 bytes, so 5 bytes with 1 outcome never happened.
    assert!(!log.covers(at(5, 1)));
    assert!(!log.covers(at(10, 2)));
}
