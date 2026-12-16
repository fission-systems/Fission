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
    /// The last write before the starting step; `hit.step` is the write's
    /// step. Where the machine lands depends on who wrote:
    /// - the guest's own store (`hit.procedure` is `None`): at `hit.step`,
    ///   the write just made, as a forward watch stop leaves it;
    /// - an HLE stub (`hit.procedure` names it): on the guest call that
    ///   entered the stub (`pc == hit.pc`), before that call runs, with the
    ///   stub's frame not yet pushed. A stub runs inside one step, so no
    ///   machine has its frame on top mid-write; the call is the last point
    ///   before the write that a run passes through.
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

/// How many steps before a stub's write [`Emulator::reverse_continue`]
/// looks for the call that entered the stub.
const STUB_CALL_SEARCH_STEPS: u64 = 64;

impl Emulator {
    /// Run backwards to the most recent write to an armed write watchpoint,
    /// strictly before the current step.
    ///
    /// The recording is searched newest snapshot first: seek to the snapshot,
    /// replay to the start of the stretch searched before it (the current
    /// step, for the first) with the watchpoints armed, and keep every write
    /// seen. The first stretch with a write holds the answer, its last write;
    /// the machine seeks to that write's step, or, for a write an HLE stub
    /// made, to the guest call that entered the stub, before it runs (see
    /// [`ReverseOutcome::Hit`]). Repeating the command walks back one write
    /// at a time.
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
        let mut landed = self.quiet_seek(target);
        if landed.is_ok()
            && let Ok(Some(hit)) = &found
            && hit.procedure.is_some()
        {
            landed = self.land_on_call(hit);
        }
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

    /// Move from a stub's write back to the guest call that entered the stub:
    /// the nearest step before the write whose program counter is the call
    /// site (`hit.pc`). Between the call and the stub there are at most a few
    /// jumps (a PLT stub), so the search is bounded by
    /// [`STUB_CALL_SEARCH_STEPS`]; past that the machine stays at the
    /// write's step.
    fn land_on_call(&mut self, hit: &WatchHit) -> Result<()> {
        for back in 1..=STUB_CALL_SEARCH_STEPS {
            let Some(step) = hit.step.checked_sub(back) else {
                break;
            };
            self.quiet_seek(step)?;
            if self.pc == hit.pc {
                return Ok(());
            }
        }
        self.quiet_seek(hit.step)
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
