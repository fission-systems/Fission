//! Reverse-continue: from a stop, run backwards to the last write to a
//! watched range.
//!
//! There is no backward execution. The TTD recording holds snapshots; the
//! search replays the stretch between consecutive snapshots, newest first,
//! with the watchpoints armed, and takes the last write it sees before the
//! step it started from. The machine then seeks to that write's step.
//!
//! The replays are the search's own business: when it returns, the machine is
//! exactly what a seek to the landed step (or, with no write found, back to
//! the starting step) gives -- registers, memory, call stack, guest output
//! and runtime state all come from the recording, and no snapshot is added.
//! Guest output written during a replay is never echoed to the host.

use crate::core::{Emulator, WatchHit};
use anyhow::Result;

/// Where [`Emulator::reverse_continue`] ended up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReverseOutcome {
    /// The last write before the starting step. The machine is at
    /// `hit.step`: the write has just happened (for a stub's write, the stub
    /// has returned), as a forward watch stop would leave it.
    Hit(WatchHit),
    /// The whole recording, from step 0 to `searched_from`, has no write to a
    /// watched range. The machine is back at `searched_from`.
    NoWrite { searched_from: u64 },
    /// No write in the recording, but the recording starts at `first_step`
    /// (older snapshots were evicted, or recording began there): a write
    /// before it cannot be ruled out. The machine is back where it started.
    HistoryTruncated { first_step: u64 },
}

/// Why [`Emulator::reverse_continue`] did not search. Carried in the `anyhow`
/// chain; `downcast_ref` it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReverseContinueRefused {
    /// No armed watchpoint watches writes: nothing says what to look for.
    #[error(
        "reverse-continue looks for the last write to a watched range, and no write watchpoint is armed"
    )]
    NoWriteWatch,
    /// Nothing was recorded, so there is no past to search.
    #[error("reverse-continue searches the time-travel recording, and nothing was recorded")]
    NoRecording,
    /// Searching further back would re-execute more than `budget`
    /// instructions. Steps from `searched_back_to` up to the start were
    /// searched and hold no write. The machine is back where it started.
    #[error(
        "reverse-continue would re-execute more than its budget of {budget} instructions; \
         no write between step {searched_back_to} and the stop"
    )]
    BudgetSpent { budget: u64, searched_back_to: u64 },
}

impl Emulator {
    /// Run backwards to the most recent write to an armed write watchpoint,
    /// strictly before the current step.
    ///
    /// The recording is searched newest snapshot first: seek to the snapshot,
    /// replay to the start of the stretch searched before it (the current
    /// step, for the first) with the watchpoints armed, and keep every write
    /// seen. The first stretch with a write holds the answer, its last write;
    /// the machine seeks to that write's step. Repeating the command walks
    /// back one write at a time.
    ///
    /// `budget` bounds the instructions the replays execute; `None` searches
    /// the whole recording. An error (a refusal, a seek the recording cannot
    /// make, the budget) seeks back to the starting step before it returns.
    pub fn reverse_continue(&mut self, budget: Option<u64>) -> Result<ReverseOutcome> {
        if !self.watchpoints().iter().any(|w| w.on_write) {
            return Err(ReverseContinueRefused::NoWriteWatch.into());
        }
        let Some((first_step, _)) = self.ttd.step_range() else {
            return Err(ReverseContinueRefused::NoRecording.into());
        };
        let now = self.inst_count;
        let mut starts: Vec<u64> = self
            .ttd
            .snapshots_iter()
            .map(|snapshot| snapshot.step_index)
            .filter(|&step| step < now)
            .collect();
        starts.sort_unstable();
        starts.dedup();

        let stop_hit = self.replace_watch_hit(None);
        let saved_quiet = std::mem::replace(&mut self.replay_quiet, true);
        let found = self.search_back(now, &starts, budget);
        // Back to the start, whatever the search did: an error must not
        // leave the machine in the middle of the recording.
        let target = match &found {
            Ok(Some(hit)) => hit.step,
            Ok(None) | Err(_) => now,
        };
        // The landing seek replays from a snapshot to a step that may lie
        // past watched writes, and a seek's replay stops at a watch hit.
        let watchpoints = self.swap_watchpoints(Vec::new());
        let landed = self.quiet_seek(target);
        self.swap_watchpoints(watchpoints);
        self.replay_quiet = saved_quiet;
        let found = match found.and_then(|found| landed.map(|()| found)) {
            Ok(found) => found,
            Err(error) => {
                self.replace_watch_hit(stop_hit);
                return Err(error);
            }
        };
        Ok(match found {
            Some(hit) => {
                self.replace_watch_hit(Some(hit.clone()));
                ReverseOutcome::Hit(hit)
            }
            None => {
                self.replace_watch_hit(stop_hit);
                if first_step > 0 {
                    ReverseOutcome::HistoryTruncated { first_step }
                } else {
                    ReverseOutcome::NoWrite { searched_from: now }
                }
            }
        })
    }

    /// The last write before `now` in the newest stretch of the recording
    /// that has one; `None` if no stretch does.
    fn search_back(
        &mut self,
        now: u64,
        starts: &[u64],
        budget: Option<u64>,
    ) -> Result<Option<WatchHit>> {
        let mut end = now;
        let mut spent = 0u64;
        for &start in starts.iter().rev() {
            let cost = end - start;
            if let Some(budget) = budget
                && spent.saturating_add(cost) > budget
            {
                return Err(ReverseContinueRefused::BudgetSpent {
                    budget,
                    searched_back_to: end,
                }
                .into());
            }
            spent = spent.saturating_add(cost);

            let mut hits = Vec::new();
            self.replace_watch_hit(None);
            // `start` is a snapshot's step, so the seek restores it and runs
            // no instruction. A snapshot whose program counter is on an HLE
            // stub is restored with the stub dispatched (the machine at that
            // step is the one after it), and a seek settling a stub does not
            // stop at a watch hit but records it: a write the stub made is
            // this stretch's first.
            self.quiet_seek(start)?;
            if let Some(hit) = self.replace_watch_hit(None)
                && hit.write
                && hit.step < now
            {
                hits.push(hit);
            }
            self.replay_collecting_writes(end, now, &mut hits)?;
            if let Some(last) = hits.pop() {
                return Ok(Some(last));
            }
            end = start;
        }
        Ok(None)
    }

    /// [`Self::ttd_seek`] adding no snapshot to the recording, even where it
    /// runs forward with no recorded future to replay.
    fn quiet_seek(&mut self, step: u64) -> Result<()> {
        let saved_interval = std::mem::replace(&mut self.ttd_snapshot_interval, 0);
        let result = self.ttd_seek(step);
        self.ttd_snapshot_interval = saved_interval;
        result.map(|_| ())
    }
}
