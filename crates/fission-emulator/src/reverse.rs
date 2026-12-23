//! Reverse-continue: from a stop, run backwards to the last write to a
//! watched range.
//!
//! There is no backward execution. The TTD recording holds snapshots; the
//! search replays the stretch between consecutive snapshots, newest first,
//! with the watchpoints armed, and takes the last write it sees up to the
//! step it started from (that step's own write included, unless the stop
//! already reported it). The machine then seeks to that write's step.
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
    /// The last write up to the starting step, other than the one the stop
    /// reported; `hit.step` is the write's step. Where the machine lands
    /// depends on who wrote:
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

/// Whether `hit` is the write `stop_hit` already reported. The run loop
/// records one hit per step, so a write is its step, address and size; the
/// watch it names may differ (the search arms write-only copies).
fn is_same_write(hit: &WatchHit, stop_hit: Option<&WatchHit>) -> bool {
    stop_hit.is_some_and(|stop| {
        stop.write && (stop.step, stop.address, stop.size) == (hit.step, hit.address, hit.size)
    })
}

/// How many steps before a stub's write [`Emulator::reverse_continue`]
/// looks for the call that entered the stub.
const STUB_CALL_SEARCH_STEPS: u64 = 64;

impl Emulator {
    /// Run backwards to the most recent write to an armed write watchpoint,
    /// up to and including the current step, except the hit the current stop
    /// itself reported.
    ///
    /// The current step counts because a write belongs to the step of the
    /// instruction that made it: stopped at a callee's first instruction, the
    /// `call` that pushed the return address produced the current step. The
    /// stop's own hit does not count, so from a forward watch stop (or a
    /// landed write) the command goes to the write before.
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
    /// The call is looked for in the [`STUB_CALL_SEARCH_STEPS`] (64) steps
    /// before the write: the nearest step whose program counter is the call
    /// site. A call or a PLT jump reaches a stub in one or two steps; if no
    /// such step is in the window, the machine stays at the write's step and
    /// the outcome is still the hit, so a caller sees `pc != hit.pc`.
    ///
    /// `budget` bounds the instructions the replays execute; `None` searches
    /// the whole recording. An error (a refusal, a seek the recording cannot
    /// make, the budget) seeks back to the starting step before it returns.
    pub fn reverse_continue(&mut self, budget: Option<u64>) -> Result<ReverseOutcome> {
        self.reverse_continue_within(budget, STUB_CALL_SEARCH_STEPS)
    }

    /// [`Self::reverse_continue`] looking at most `call_search_steps` steps
    /// before a stub's write for the call that entered the stub.
    fn reverse_continue_within(
        &mut self,
        budget: Option<u64>,
        call_search_steps: u64,
    ) -> Result<ReverseOutcome> {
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
        // Writes only, for the whole search and the landing. The run loop
        // records one hit per step: with a read watch armed, the load of a
        // read-modify-write instruction (`addl $-1, (mem)`) would take the
        // step's hit and hide the store that follows it.
        let write_only: Vec<_> = self
            .watchpoints()
            .iter()
            .filter(|w| w.on_write)
            .map(|w| crate::core::Watchpoint {
                on_read: false,
                ..*w
            })
            .collect();
        let armed = self.swap_watchpoints(write_only);
        let found = self.search_back(now, stop_hit.as_ref(), &starts, budget);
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
            landed = self.land_on_call(hit, call_search_steps);
        }
        self.replay_quiet = saved_quiet;
        self.swap_watchpoints(armed);
        let found = match found.and_then(|found| landed.map(|()| found)) {
            Ok(found) => found,
            Err(error) => {
                self.replace_watch_hit(stop_hit);
                return Err(error);
            }
        };
        Ok(match found {
            Some(mut hit) => {
                // Name the watch the user armed, not the write-only copy.
                if let Some(watch) = self
                    .watchpoints()
                    .iter()
                    .find(|w| w.on_write && w.start == hit.watch.start && w.len == hit.watch.len)
                {
                    hit.watch = *watch;
                }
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

    /// The last write at or before `now`, other than `stop_hit`, in the
    /// newest stretch of the recording that has one; `None` if no stretch
    /// does.
    fn search_back(
        &mut self,
        now: u64,
        stop_hit: Option<&WatchHit>,
        starts: &[u64],
        budget: Option<u64>,
    ) -> Result<Option<WatchHit>> {
        let searched = |hit: &WatchHit| hit.step <= now && !is_same_write(hit, stop_hit);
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
                && searched(&hit)
            {
                hits.push(hit);
            }
            self.replay_collecting_writes(end, searched, &mut hits)?;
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
    /// jumps (a PLT stub), so the search is bounded by `window` steps; past
    /// that the machine stays at the write's step.
    fn land_on_call(&mut self, hit: &WatchHit, window: u64) -> Result<()> {
        for back in 1..=window {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os::linux::{ProcessArgs, loader};
    use crate::{MachineState, arch::ArchInfo, os::LinuxEnv};
    use fission_loader::loader::LoadedBinary;
    use fission_sleigh::runtime::RuntimeSleighFrontend;

    /// `strcpy@plt` call in the stripped compress fixture's `comprexx`
    /// (`tests/integration/compress_debug.rs` explains the address). The
    /// call reaches the stub through a PLT jump: two steps from the call to
    /// the stub's write.
    const STRCPY_CALL: u64 = 0x1002f01;

    /// The compress fixture with a 1,500-character name, run to its crash
    /// with a recording, and a write watch on the return slot `ret` popped.
    fn crashed_compress() -> Emulator {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/compress_o2_stripped.elf");
        let binary = LoadedBinary::from_file(&path).unwrap();
        let mut state = MachineState::new();
        let image = loader::load_elf_with_args(
            &mut state,
            &binary,
            &ProcessArgs {
                argv: vec!["compress".into(), "A".repeat(1500)],
                ..Default::default()
            },
        )
        .unwrap();
        let spec = binary.load_spec().unwrap().clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&spec)
            .unwrap()
            .remove(0);
        let arch =
            ArchInfo::from_language_id(spec.pair.language_id.as_str(), Some(&binary)).unwrap();
        let mut emu =
            Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new())).unwrap();
        emu.set_host_stdout_echo(false);
        emu.apply_linux_image(image).unwrap();
        emu = emu.with_ttd(4096);
        emu.record_ttd_snapshot();
        emu.max_inst = Some(5_000_000);
        emu.set_strict_hle(true);
        emu.run().unwrap();
        assert_eq!(emu.exit_signal, Some(11));
        let slot = emu.read_register_u64("RSP").unwrap() - 8;
        emu.set_watchpoint(slot, 8, false, true);
        emu
    }

    /// A look-back window that cannot reach the call: the machine stays at
    /// the write's step, the outcome still carries the hit, and a caller
    /// sees the landing is not the call (`pc != hit.pc`).
    #[test]
    fn a_call_out_of_the_look_back_window_leaves_the_machine_at_the_write() {
        let mut emu = crashed_compress();
        let outcome = emu.reverse_continue_within(None, 1).unwrap();
        let ReverseOutcome::Hit(hit) = outcome else {
            panic!("no write found: {outcome:?}");
        };
        assert_eq!(hit.procedure.as_deref(), Some("strcpy"));
        assert_eq!(hit.pc, STRCPY_CALL);
        assert_eq!(emu.inst_count, hit.step);
        assert_ne!(emu.pc, hit.pc);
        assert_eq!(emu.last_watch_hit(), Some(&hit));

        // A window that reaches it lands on the call, two steps back.
        let mut emu = crashed_compress();
        let ReverseOutcome::Hit(hit) = emu.reverse_continue_within(None, 2).unwrap() else {
            panic!("no write found");
        };
        assert_eq!(emu.pc, hit.pc);
        assert_eq!(emu.inst_count, hit.step - 2);
    }
}
