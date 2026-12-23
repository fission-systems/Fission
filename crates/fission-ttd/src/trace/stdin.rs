//! The host's standard input, recorded so a replay can read it again.
//!
//! Host stdin is a stream: a byte the guest took is gone, and re-running the
//! guest from an earlier snapshot would read the bytes that follow it, not the
//! machine a straight run had. Everything else the emulator hands a guest
//! (clocks, randomness, `rdtsc`, `cpuid`) is a function of the guest's own
//! progress, so this stream is the one external input a replay has to be fed.
//!
//! The log keeps what each host read returned, in order: bytes, and the
//! reads that returned no bytes (end of file, or a failure the guest saw as an
//! errno). A failure is an outcome too: a replay that asked the host again
//! might be handed data where the guest was told `EAGAIN`.
//!
//! Positions are `(bytes taken, non-data outcomes seen)`. Bytes alone cannot
//! say how many `EAGAIN`s at one offset a replay has already been through.
//!
//! The log is bounded. A read it cannot hold is dropped and the log is
//! *frozen*: it never claims coverage of anything past the point it stopped
//! (see [`StdinLog::covers`]), so a replay that would need the missing
//! reads is refused instead of reading the host again.

/// A point in the host stdin stream.
///
/// Ordered by bytes first, then outcomes, which is the order the reads
/// happened in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StdinPosition {
    /// Bytes the guest has taken from the stream.
    pub bytes: u64,
    /// Reads so far that returned no bytes: end of file or a failure.
    pub outcomes: u64,
}

/// A host read that returned no bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StdinOutcome {
    /// End of file.
    Eof,
    /// The read was interrupted (`EINTR` to the guest).
    Interrupted,
    /// The stream had nothing yet (`EAGAIN`).
    WouldBlock,
    /// Any other failure (`EIO`).
    Io,
}

/// What a replay is told for the read at some position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StdinReplay<'a> {
    /// Up to the requested number of the bytes the host returned there.
    Data(&'a [u8]),
    /// The host returned no bytes there.
    Outcome(StdinOutcome),
    /// The log holds nothing at this position: the read is a live one.
    Live,
}

/// The ordered record of what host stdin returned.
#[derive(Clone, Debug)]
pub struct StdinLog {
    bytes: Vec<u8>,
    /// Where each recorded data read ended, as a stream offset (strictly
    /// increasing). A replayed read never runs across one, so it returns what
    /// the original read returned, not what two reads returned together.
    chunk_ends: Vec<u64>,
    /// `(offset, outcome)`: the outcome came when `offset` bytes had been
    /// taken. Offsets never decrease.
    outcomes: Vec<(u64, StdinOutcome)>,
    limit: usize,
    frozen: bool,
}

impl StdinLog {
    /// An empty log that holds at most `limit` bytes of stream data.
    pub fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            chunk_ends: Vec::new(),
            outcomes: Vec::new(),
            limit,
            frozen: false,
        }
    }

    /// Where the log ends: the position of the next read it has no answer for.
    pub fn end(&self) -> StdinPosition {
        StdinPosition {
            bytes: self.bytes.len() as u64,
            outcomes: self.outcomes.len() as u64,
        }
    }

    /// Whether a read was dropped (the byte limit, or an out-of-order record).
    /// A frozen log answers for everything before [`Self::end`] and nothing
    /// after it.
    pub fn is_frozen(&self) -> bool {
        self.frozen
    }

    /// Whether every read up to `now` is in the log, so a replay that ends at
    /// `now` never has to ask the host.
    pub fn covers(&self, now: StdinPosition) -> bool {
        // The two coordinates are independent: ordering them lexicographically
        // would let a position with fewer bytes but more outcomes than the log
        // holds look covered.
        let end = self.end();
        if now.bytes > end.bytes || now.outcomes > end.outcomes {
            return false;
        }
        // The `n`th outcome has to have happened by `now.bytes`.
        now.outcomes == 0 || self.outcomes[now.outcomes as usize - 1].0 <= now.bytes
    }

    /// Record that the host returned `data` for the read at `at`.
    ///
    /// `at` has to be [`Self::end`]. Anything else, or data past the limit,
    /// is not recorded and freezes the log.
    pub fn record_data(&mut self, at: StdinPosition, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.frozen || at != self.end() || self.bytes.len() + data.len() > self.limit {
            self.frozen = true;
            return;
        }
        self.bytes.extend_from_slice(data);
        self.chunk_ends.push(self.bytes.len() as u64);
    }

    /// Record that the host returned no bytes for the read at `at`.
    pub fn record_outcome(&mut self, at: StdinPosition, outcome: StdinOutcome) {
        if self.frozen || at != self.end() {
            self.frozen = true;
            return;
        }
        self.outcomes.push((at.bytes, outcome));
    }

    /// What the read of up to `max` bytes at `at` returned.
    ///
    /// Data never runs across an outcome: a replayed read stops where the
    /// original one did, whatever size buffer asks.
    pub fn replay(&self, at: StdinPosition, max: usize) -> StdinReplay<'_> {
        let next = self.outcomes.get(at.outcomes as usize);
        if let Some(&(offset, outcome)) = next {
            if offset == at.bytes {
                return StdinReplay::Outcome(outcome);
            }
        }
        let stop = next.map_or(self.bytes.len() as u64, |&(offset, _)| offset);
        // Stop where the read that was running at `at.bytes` ended.
        let chunk = self.chunk_ends.partition_point(|&end| end <= at.bytes);
        let stop = self
            .chunk_ends
            .get(chunk)
            .map_or(stop, |&end| stop.min(end));
        if max == 0 || at.bytes >= stop {
            return StdinReplay::Live;
        }
        let from = at.bytes as usize;
        let to = (stop.min(at.bytes.saturating_add(max as u64))) as usize;
        StdinReplay::Data(&self.bytes[from..to])
    }
}
