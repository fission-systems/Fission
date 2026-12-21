use super::Emulator;
use super::types::{RunOutcome, TtdSeekIncomplete, TtdSeekRefused};
use crate::concolic::GuestRuntimeState;
use crate::pcode::state::MachineState;
use anyhow::Result;
use fission_ttd::{
    CapabilitySupport, TimelinePositionKind, TraceCompleteness, TtdBackend, TtdCapabilities,
};
use std::sync::Arc;

/// Emulator-owned state that a TTD seek puts back together with the
/// registers and memory deltas of the snapshot it lands on.
///
/// This is [`GuestRuntimeState`] -- the same field list a concolic checkpoint
/// restores, including the OS layer's private state (Linux task scheduler,
/// Windows heap/threads/import table) -- plus the guest page map. A seek that
/// restored only some of it would report success for a machine no straight
/// run ever had: a rewound `brk` with a later allocator cursor hands a
/// replayed `malloc` another pointer.
///
/// When the OS layer cannot capture (several Linux tasks, active lazy PLT
/// binding) the entry records why, and a seek to it is refused.
///
/// Not captured, because it is analysis state and not guest state: the taint
/// hit log and control scopes, the solver's node history, metrics, observers.
/// Host standard input cannot be rewound: a seek replays it from the TTD
/// stdin log, and is refused when the log does not hold the reads
/// (`host_stdin_consumed`, `host_stdin_outcomes`).
pub(super) struct TtdRuntimeSnapshot {
    runtime: GuestRuntimeState,
    /// Shared with the previous snapshot while the guest has not touched it.
    stdin: Option<Arc<Vec<u8>>>,
    page_map: crate::pcode::page_map::PageMap,
    /// The heap buffers this snapshot keeps alive, by identity and length. A
    /// buffer shared copy-on-write with another snapshot is one buffer.
    buffers: Vec<(usize, usize)>,
    /// Bytes held that are not shared buffers (page map, tables), estimated.
    overhead: usize,
}

pub(super) type TtdRuntimeEntry = Result<Arc<TtdRuntimeSnapshot>, String>;

impl Emulator {
    /// Note, from the last snapshot taken, that a host file outgrew the log.
    fn note_host_file_loss(&mut self) {
        if self.host_files_lost_from.is_none() && self.vfs.host_files_overflowed() {
            self.host_files_lost_from = Some(self.ttd_last_snapshot_inst);
        }
    }

    /// Bring memory and its shadow from where the machine is (`came_from`) to
    /// the snapshot `snap`.
    ///
    /// - Back: undo the writes made after it -- those still pending in the
    ///   trace, then those in later snapshots, newest first -- shadow included.
    ///   The shadow was only cleared, so taint written after the target
    ///   survived the rewind.
    /// - Forward: replay the snapshots between the one the machine last passed
    ///   and `snap`, in order. Only `snap`'s own deltas were applied, which
    ///   are the writes since the snapshot before it -- a jump across several
    ///   left every write in between out.
    ///
    /// Then `snap`'s own deltas, either way.
    fn ttd_restore_memory(
        &mut self,
        snap: &fission_ttd::ExecutionSnapshot,
        came_from: u64,
    ) -> Result<()> {
        let ram = self.state.ram_space();
        let set_shadow =
            |state: &mut MachineState, space: u64, address: u64, node: Option<u32>| match node {
                Some(node) => state.set_shadow_memory(space, address, node),
                None => state.clear_shadow_memory(space, address),
            };

        if came_from > snap.step_index {
            let pending: Vec<(u64, Vec<u8>)> = self
                .state
                .trace_mem_writes
                .iter()
                .map(|(addr, old, _new)| (*addr, old.clone()))
                .collect();
            let pending_shadow: Vec<(u64, u64, Option<u32>)> = self
                .state
                .trace_shadow_writes
                .iter()
                .map(|(space, addr, old, _new)| (*space, *addr, *old))
                .collect();
            let later: Vec<&fission_ttd::ExecutionSnapshot> = self
                .ttd
                .snapshots()
                .into_iter()
                .filter(|s| s.step_index > snap.step_index)
                .collect();
            let later_memory: Vec<(u64, Vec<u8>)> = later
                .iter()
                .flat_map(|s| {
                    s.memory_deltas
                        .iter()
                        .map(|d| (d.address, d.old_value.clone()))
                })
                .collect();
            let later_shadow: Vec<(u64, u64, Option<u32>)> = later
                .iter()
                .flat_map(|s| {
                    s.shadow_deltas
                        .iter()
                        .map(|d| (d.space_id, d.address, d.old_node))
                })
                .collect();
            for (address, old) in pending.iter().rev().chain(later_memory.iter().rev()) {
                self.state.restore_space(ram, *address, old)?;
            }
            for (space, address, old) in
                pending_shadow.iter().rev().chain(later_shadow.iter().rev())
            {
                set_shadow(&mut self.state, *space, *address, *old);
            }
        } else if came_from < snap.step_index {
            let passed = self
                .ttd
                .snapshots()
                .iter()
                .map(|s| s.step_index)
                .filter(|step| *step <= came_from)
                .max();
            let between: Vec<fission_ttd::ExecutionSnapshot> = self
                .ttd
                .snapshots()
                .into_iter()
                .filter(|s| {
                    s.step_index < snap.step_index && passed.is_none_or(|p| s.step_index > p)
                })
                .cloned()
                .collect();
            for s in &between {
                for delta in &s.memory_deltas {
                    self.state
                        .restore_space(ram, delta.address, &delta.new_value)?;
                }
                for delta in &s.shadow_deltas {
                    set_shadow(
                        &mut self.state,
                        delta.space_id,
                        delta.address,
                        delta.new_node,
                    );
                }
            }
        }
        for delta in &snap.memory_deltas {
            self.state
                .restore_space(ram, delta.address, &delta.new_value)?;
        }
        for delta in &snap.shadow_deltas {
            set_shadow(
                &mut self.state,
                delta.space_id,
                delta.address,
                delta.new_node,
            );
        }
        // Shadow setters also trace writes. Drop the complete restore's
        // trace, including the target snapshot's own deltas.
        self.state.trace_mem_writes.clear();
        self.state.trace_shadow_writes.clear();
        Ok(())
    }

    /// Forget the recorded future: the snapshots taken after the current
    /// step. Call this when the machine is changed by hand -- a register or
    /// memory write from a debugger -- because what was recorded past this
    /// point is the future of the machine *before* the change. Without it, a
    /// seek forward replays that future, and a seek back undoes writes the
    /// changed machine never made.
    ///
    /// A machine that was only sought (not changed) keeps its future: the
    /// replay is then exact, which re-execution is not. Every snapshot also
    /// carries the emulator's runtime state (`TtdRuntimeSnapshot`: files,
    /// stdin, allocator cursor, OS-layer state, ...), so the replay starts
    /// from the machine the snapshot was taken of.
    pub fn ttd_discard_future(&mut self) {
        self.ttd.truncate_after(self.inst_count);
        self.ttd_furthest_step = self.inst_count;
        let inst_count = self.inst_count;
        self.prune_ttd_runtime(0, inst_count);
    }

    /// Bring the machine from the current step to `target_step` on its
    /// timeline: the part up to the furthest step the timeline has executed
    /// to ([`Self::ttd_furthest_step`]) is replayed as history, the rest is
    /// run anew. A target within history is one replay.
    fn ttd_advance_to(&mut self, target_step: u64) -> Result<RunOutcome> {
        if target_step <= self.ttd_furthest_step {
            return self.ttd_run_forward_to(target_step, true);
        }
        if self.inst_count < self.ttd_furthest_step {
            let furthest = self.ttd_furthest_step;
            self.ttd_run_forward_to(furthest, true)?;
            // History ended in the program's exit: nothing runs past it.
            if self.halt_requested {
                return Err(TtdSeekRefused::BeyondProgramExit {
                    halt_step: self.inst_count,
                    target_step,
                }
                .into());
            }
        }
        self.ttd_run_forward_to(target_step, false)
    }

    /// Run from the current state until `target_step` instructions have
    /// retired (or the program stops first). `pause_recording` is for a run
    /// over steps the timeline has already executed ([`Self::ttd_advance_to`]
    /// decides): it records no snapshot, and breakpoints and watchpoints do
    /// not stop it. Without, the run executes anew, recording as the run
    /// loop always does and stopping where a run would.
    fn ttd_run_forward_to(
        &mut self,
        target_step: u64,
        pause_recording: bool,
    ) -> Result<RunOutcome> {
        if target_step == self.inst_count {
            if self.halt_requested {
                return Ok(self.halted_outcome());
            }
            if !self.pc_is_hle_stub() && self.signals.peek_deliverable().is_none() {
                return Ok(RunOutcome::Stepped);
            }
            // At the target on a stub: the unbounded run dispatches it at
            // this step, so the machine at the step is the one after it.
            // With a signal deliverable: an unbounded run delivers it before
            // the next instruction, so the machine at the step is the one
            // after the delivery. Either way the run below settles it (it
            // retires no instruction: the budget is already spent).
        }
        let saved_max = self.max_inst;
        let saved_ttd_interval = self.ttd_snapshot_interval;
        let saved_halt = self.halt_requested;
        let saved_sym_stop = self.sym_stop_requested;
        self.max_inst = Some(target_step);
        if pause_recording {
            // Seeking between sparse snapshots re-executes instructions but
            // must not append snapshots to the timeline being restored.
            self.ttd_snapshot_interval = 0;
        }
        self.halt_requested = false;
        self.sym_stop_requested = false;
        self.ttd_seek_run = true;
        self.ttd_replaying = pause_recording;
        let result = self.resume();
        self.ttd_seek_run = false;
        self.ttd_replaying = false;
        self.max_inst = saved_max;
        self.ttd_snapshot_interval = saved_ttd_interval;
        if !self.halt_requested {
            self.halt_requested = saved_halt;
        }
        if !self.sym_stop_requested {
            self.sym_stop_requested = saved_sym_stop;
        }

        let outcome = result.map_err(|error| -> anyhow::Error {
            // A typed refusal from inside the run keeps its type.
            if error.downcast_ref::<TtdSeekRefused>().is_some() {
                return error;
            }
            TtdSeekIncomplete {
                requested_step: target_step,
                reached_step: self.inst_count,
                pc: self.pc,
                reason: format!("execution failed: {error:#}"),
                outcome: None,
            }
            .into()
        })?;
        if self.inst_count != target_step {
            return Err(TtdSeekIncomplete {
                requested_step: target_step,
                reached_step: self.inst_count,
                pc: self.pc,
                reason: format!("execution stopped with {outcome:?}"),
                outcome: Some(outcome),
            }
            .into());
        }

        // A Ctrl+C or a deadline is checked before the loop settles anything,
        // so it can end the run at the target with a stub undispatched or a
        // signal undelivered: not the machine a straight run has there.
        if outcome == RunOutcome::Interrupted
            && (self.pc_is_hle_stub() || self.signals.peek_deliverable().is_some())
        {
            return Err(TtdSeekIncomplete {
                requested_step: target_step,
                reached_step: self.inst_count,
                pc: self.pc,
                reason: format!(
                    "interrupted at the target before the machine settled ({}); \
                     the seek is not complete",
                    if self.pc_is_hle_stub() {
                        "an HLE call is yet to be dispatched"
                    } else {
                        "a signal is yet to be delivered"
                    }
                ),
                outcome: Some(outcome),
            }
            .into());
        }

        // The temporary instruction budget is how the run loop stops at an
        // exact seek target. To debugger clients that is a completed seek.
        Ok(if outcome == RunOutcome::HitBudget {
            RunOutcome::Stepped
        } else {
            outcome
        })
    }

    /// Whether the program counter is on a magic stub whose HLE the run loop
    /// has yet to dispatch.
    pub(super) fn pc_is_hle_stub(&self) -> bool {
        self.pc >= self.magic_range.0 && self.pc < self.magic_range.1
    }

    /// Whether a seek's run has spent its budget and stands on an HLE stub it
    /// still has to dispatch. Such a run settles the call before it stops for
    /// anything else: a breakpoint on the stub, a watchpoint the instruction
    /// that reached the stub tripped, or a symbolic-gate stop would otherwise
    /// end it at the target with the machine unsettled, and a second seek to
    /// the same step would settle it and answer with another machine. The
    /// watch hit and the gate request stay recorded
    /// ([`Self::last_watch_hit`], the gate flag) for the debugger to read.
    pub(super) fn seek_is_settling(&self) -> bool {
        self.ttd_seek_run
            && self.pc_is_hle_stub()
            && self.max_inst.is_some_and(|l| self.inst_count >= l)
    }

    /// How a halted machine reports its stop, the way `run_inner` does:
    /// `ProcessExited` if the guest exited (an exit code or a fatal signal),
    /// `Halted` otherwise.
    pub fn halted_outcome(&self) -> RunOutcome {
        if self.exit_code.is_some() || self.exit_signal.is_some() {
            RunOutcome::ProcessExited
        } else {
            RunOutcome::Halted
        }
    }

    /// Record a time-travel snapshot of the machine as it is now: the
    /// registers, and the memory writes since the previous snapshot. The run
    /// loop calls this every recording interval; a debugger calls it once at
    /// launch, so a session that only single-steps (and so never reaches the
    /// loop's check) still has a step to seek back to.
    pub fn record_ttd_snapshot(&mut self) {
        if !self.ttd.is_recording() {
            return;
        }
        self.note_host_file_loss();
        // A second snapshot at a step that has one would replace it, and the
        // replacement holds only the writes since the first: the ones the
        // first recorded would be lost, and a rewind across them would leave
        // them in memory. The recorder's way to add to a step is the hand-
        // change path, which keeps the snapshot's deltas.
        if self.ttd.get_snapshot(self.inst_count).is_some() {
            self.ttd_commit_hand_change();
            return;
        }
        self.ttd_last_snapshot_inst = self.inst_count;
        let regs = self.register_state();
        let (deltas, shadow_deltas) = self.take_traced_writes();
        self.ttd
            .record_step_with_memory(self.inst_count, regs, 0, deltas, shadow_deltas);
        self.record_ttd_runtime_state();
        tracing::trace!(
            "TTD: recorded step {} at PC=0x{:X}",
            self.inst_count,
            self.pc
        );
    }

    /// Pair the snapshot just recorded at the current step with the
    /// emulator's runtime state, and drop the state of snapshots the
    /// recorder no longer holds (evicted from the front, truncated from the
    /// back). Runtime state is also bounded by bytes: past
    /// [`Self::ttd_runtime_budget_bytes`] the oldest snapshots are evicted
    /// from the recorder too, so a rewind never lands on a snapshot whose
    /// state was dropped.
    fn record_ttd_runtime_state(&mut self) {
        if self.ttd.step_range().is_none() {
            self.prune_ttd_runtime(u64::MAX, 0);
            return;
        }
        if self.ttd.get_snapshot(self.inst_count).is_some() {
            let previous = self
                .ttd_runtime_snapshots
                .range(..self.inst_count)
                .next_back()
                .and_then(|(_, entry)| entry.as_ref().ok().cloned());
            let entry: TtdRuntimeEntry = self
                .capture_ttd_runtime(previous.as_deref())
                .map(Arc::new)
                .map_err(|error| format!("{error:#}"));
            if let Ok(snapshot) = &entry {
                self.account_ttd_runtime(snapshot, true);
            }
            if let Some(Ok(replaced)) = self.ttd_runtime_snapshots.insert(self.inst_count, entry) {
                self.account_ttd_runtime(&replaced, false);
            }
        }
        if let Some((first, last)) = self.ttd.step_range() {
            self.prune_ttd_runtime(first, last);
        }
        while self.ttd_runtime_bytes > self.ttd_runtime_budget
            && self.ttd.snapshot_count() > 1
            && self.ttd.evict_oldest()
        {
            if let Some((first, last)) = self.ttd.step_range() {
                self.prune_ttd_runtime(first, last);
            }
        }
    }

    /// Drop runtime state outside `first..=last`, the steps the recorder holds.
    fn prune_ttd_runtime(&mut self, first: u64, last: u64) {
        let doomed: Vec<u64> = self
            .ttd_runtime_snapshots
            .keys()
            .copied()
            .filter(|step| *step < first || *step > last)
            .collect();
        for step in doomed {
            if let Some(Ok(snapshot)) = self.ttd_runtime_snapshots.remove(&step) {
                self.account_ttd_runtime(&snapshot, false);
            }
        }
    }

    /// Count (`add`) or release a snapshot's bytes. A buffer several
    /// snapshots share counts once, while any of them is retained.
    pub(super) fn account_ttd_runtime(&mut self, snapshot: &TtdRuntimeSnapshot, add: bool) {
        for &(id, len) in &snapshot.buffers {
            if add {
                let held = self.ttd_runtime_buffers.entry(id).or_insert((len, 0));
                if held.1 == 0 {
                    self.ttd_runtime_bytes = self.ttd_runtime_bytes.saturating_add(len);
                }
                held.1 += 1;
            } else if let Some(held) = self.ttd_runtime_buffers.get_mut(&id) {
                held.1 -= 1;
                if held.1 == 0 {
                    self.ttd_runtime_bytes = self.ttd_runtime_bytes.saturating_sub(held.0);
                    self.ttd_runtime_buffers.remove(&id);
                }
            }
        }
        self.ttd_runtime_bytes = if add {
            self.ttd_runtime_bytes.saturating_add(snapshot.overhead)
        } else {
            self.ttd_runtime_bytes.saturating_sub(snapshot.overhead)
        };
    }

    /// Bytes of runtime state (file buffers, stdin, tables) the retained TTD
    /// snapshots hold; buffers shared between snapshots count once.
    pub fn ttd_runtime_retained_bytes(&self) -> usize {
        self.ttd_runtime_bytes
    }

    /// The bound on [`Self::ttd_runtime_retained_bytes`]. Recording past it
    /// evicts the oldest snapshots, as the snapshot-count bound does.
    pub fn ttd_runtime_budget_bytes(&self) -> usize {
        self.ttd_runtime_budget
    }

    pub fn set_ttd_runtime_budget_bytes(&mut self, bytes: usize) {
        self.ttd_runtime_budget = bytes;
    }

    /// The runtime state at this step, or the reason there is none.
    /// `previous` is the snapshot before, whose stdin buffer is shared when
    /// the guest has not touched it.
    pub(super) fn capture_ttd_runtime(
        &self,
        previous: Option<&TtdRuntimeSnapshot>,
    ) -> Result<TtdRuntimeSnapshot> {
        let stdin = match self.stdin_buffer.as_ref() {
            None => None,
            Some(now) => Some(
                match previous
                    .and_then(|p| p.stdin.as_ref())
                    .filter(|p| ***p == *now)
                {
                    Some(shared) => Arc::clone(shared),
                    None => Arc::new(now.clone()),
                },
            ),
        };
        let runtime = GuestRuntimeState::capture_with(self, None)?;
        let page_map = self.state.page_map.clone();
        // The seeded images (the loaded program, the files the guest may open)
        // are immutable and shared with the live VFS, so a snapshot does not
        // add to them: counting them charged every snapshot for the program
        // itself and left an image over the budget one snapshot of history.
        // A file buffer is charged only once the guest has written it and it
        // is no longer one of those.
        let seeded: std::collections::HashSet<usize> = self
            .vfs
            .path_seeds
            .values()
            .map(|seed| Arc::as_ptr(seed) as usize)
            .collect();
        let mut buffers: Vec<(usize, usize)> = runtime
            .vfs
            .files
            .values()
            .map(|file| (Arc::as_ptr(&file.content) as usize, file.content.len()))
            .filter(|(id, _)| !seeded.contains(id))
            .chain(
                stdin
                    .iter()
                    .map(|buffer| (Arc::as_ptr(buffer) as usize, buffer.len())),
            )
            .collect();
        // A path seed stored under two names is one buffer.
        buffers.sort_unstable();
        buffers.dedup();
        let overhead = 4096
            + runtime.approx_unshared_bytes(self)
            + page_map.mappings().len() * 64
            + runtime.vfs.files.len() * 128
            + runtime.vfs.path_seeds.len() * 64;
        Ok(TtdRuntimeSnapshot {
            runtime,
            stdin,
            page_map,
            buffers,
            overhead,
        })
    }

    /// Put a captured runtime state back. The OS layer goes first and can
    /// refuse; nothing has moved when it does.
    fn restore_ttd_runtime(&mut self, snapshot: &TtdRuntimeSnapshot) -> Result<()> {
        snapshot.runtime.restore(self)?;
        self.stdin_buffer = snapshot.stdin.as_deref().cloned();
        self.state.page_map = snapshot.page_map.clone();
        Ok(())
    }

    /// The memory and shadow writes traced since the last snapshot, as the
    /// deltas a snapshot records; the trace is emptied.
    fn take_traced_writes(
        &mut self,
    ) -> (Vec<fission_ttd::MemoryDelta>, Vec<fission_ttd::ShadowDelta>) {
        let deltas = self
            .state
            .trace_mem_writes
            .iter()
            .map(|(addr, old, new)| fission_ttd::MemoryDelta::new(*addr, old.clone(), new.clone()))
            .collect();
        let shadow_deltas = self
            .state
            .trace_shadow_writes
            .iter()
            .map(
                |(space_id, addr, old_node, new_node)| fission_ttd::ShadowDelta {
                    space_id: *space_id,
                    address: *addr,
                    old_node: *old_node,
                    new_node: *new_node,
                },
            )
            .collect();
        self.state.trace_mem_writes.clear();
        self.state.trace_mem_reads.clear();
        self.state.trace_shadow_writes.clear();
        (deltas, shadow_deltas)
    }

    /// Commit a change made to the machine by hand -- a debugger writing a
    /// register or memory -- to the recorded timeline.
    ///
    /// [`Self::ttd_discard_future`] alone is not enough: a seek back restores
    /// the nearest snapshot at or before the target and re-executes from it,
    /// and that snapshot was taken before the change. A debugger that set
    /// up a call (arguments, stack, program counter) and stepped once found
    /// `back-step` replaying from the unchanged launch state -- another
    /// program counter, another stack. This records the changed machine at
    /// the current step (see `TTDRecorder::record_change_at`), so the replay
    /// starts from what actually ran. Does nothing when not recording.
    pub fn ttd_commit_hand_change(&mut self) {
        if !self.ttd.is_recording() {
            return;
        }
        let regs = self.register_state();
        let (deltas, shadow_deltas) = self.take_traced_writes();
        self.ttd
            .record_change_at(self.inst_count, regs, 0, deltas, shadow_deltas);
        // `record_change_at` drops the future past this step.
        self.ttd_furthest_step = self.inst_count;
        self.record_ttd_runtime_state();
        self.ttd_last_snapshot_inst = self.inst_count;
    }

    /// Seek the TTD timeline to a given instruction step index.
    ///
    /// 1. Restore the nearest snapshot at or before `target_step` (registers +
    ///    forward memory/shadow deltas recorded with that snapshot, and the
    ///    runtime state captured with it: VFS, stdin, clocks, exit/halt
    ///    state, guest page map). Refusals -- no snapshot at or before the
    ///    target, no runtime state for it, a register the language does not
    ///    name -- are decided before anything is mutated.
    /// 2. If still short of `target_step`, **recompute** by running with
    ///    `max_inst` set to the remaining steps.
    ///
    /// A seek restores or reaches the one machine a straight run from the
    /// start has at `target_step`, or returns an error ([`TtdSeekRefused`],
    /// [`TtdSeekIncomplete`]); it never returns `Ok` with another machine. At
    /// a step where the guest halted or exited, the halted machine is
    /// restored from the snapshot the halting run recorded, and a halt leaves
    /// the program counter just past the halting instruction however the run
    /// was bounded. A target past that step is refused before anything moves
    /// ([`TtdSeekRefused::BeyondProgramExit`]); a replay that ends in a halt
    /// with no snapshot of it is refused ([`TtdSeekRefused::HaltedAtTarget`]).
    ///
    /// The machine "at step N" is the one after any zero-instruction HLE
    /// call at N has been dispatched (an unbounded run dispatches it on
    /// reaching N; a budget stops before it), so a forward seek, a replay and
    /// a restore whose snapshot sits on a stub all settle that call before
    /// returning. A seek that lands on the halted step returns what a run
    /// reports for it ([`RunOutcome::ProcessExited`] if the guest exited,
    /// [`RunOutcome::Halted`] otherwise), never `Stepped`.
    ///
    /// A signal is delivered at the instruction boundary after the
    /// instruction that made it deliverable (a guest `kill`/`tgkill`, an
    /// `rt_sigprocmask` that unblocks one, a task switch), on every path:
    /// the interpreter ends a block right there, so the delivery point does
    /// not depend on block layout, breakpoints, single steps, instruction
    /// budgets or the state of the block cache. The machine at step N
    /// therefore includes the delivery of a signal the N-th instruction
    /// raised, and a seek's budget stop can neither precede nor follow it.
    /// Every deliverable signal is delivered at that boundary, in Linux's
    /// `next_signal` order: synchronous signals first, then the lowest number
    /// ([`Self::deliver_pending_signals`]).
    ///
    /// No run except an [`RunOutcome::Interrupted`] one stops with a signal
    /// deliverable: a debugger step onto an HLE stub delivers what the stub
    /// left deliverable before it stops, and a seek whose target is the
    /// current step delivers, then answers. An interrupt or deadline that
    /// ends the seek at the target with a stub undispatched or a signal
    /// undelivered is [`TtdSeekIncomplete`], not Ok.
    ///
    /// The steps up to the furthest one the timeline has executed to are
    /// replayed as history: a watched access or a breakpoint the replay
    /// passes does not stop it, since neither is a new event. Steps past it
    /// run anew, recording, and stop where a run would. Watchpoints and
    /// breakpoints stay set either way. (A hand change discards the future,
    /// so the furthest step drops to the changed machine's.)
    ///
    /// A breakpoint, a watchpoint hit or a symbolic-gate stop never ends a
    /// seek with a stub at the target undispatched: the seek settles the
    /// call first (one dispatch bound for the whole chain) and answers with
    /// the settled machine, so a repeated seek to the step answers the same.
    /// The watch hit stays readable through [`Self::last_watch_hit`], but a
    /// seek that settled a stub answers [`RunOutcome::Stepped`] rather than
    /// the hit, since the hit's program counter is the stub it dispatched.
    ///
    /// Once its budget is spent a seek dispatches the HLE stub it stands on;
    /// a chain of more than [`SEEK_SETTLE_DISPATCH_LIMIT`] stubs with no
    /// instruction between is refused
    /// ([`TtdSeekRefused::HleSettleUnbounded`]) and the machine is left where
    /// the chain was cut.
    ///
    /// If recomputation stops early, the machine is left at the actual state
    /// it reached. The error is [`TtdSeekIncomplete`] and includes that step,
    /// PC, and stop or execution-error reason; the seek is not rolled back.
    ///
    /// A restore that fails after the preflight (a memory write the recorder
    /// cannot put back) likewise leaves the machine partly restored: the
    /// registers and runtime state are already the snapshot's and the memory
    /// is not. The machine is then not a state any run had; seek again, which
    /// restores from a snapshot afresh.
    pub fn ttd_seek(&mut self, target_step: u64) -> Result<RunOutcome> {
        // Forward with no recorded future to replay -- none was recorded yet,
        // or it was discarded because the machine was changed by hand
        // (`ttd_discard_future`): run from where the machine is. Restoring
        // the last snapshot and recomputing would undo the change.
        let has_recorded_future = self
            .ttd
            .snapshots()
            .iter()
            .any(|s| s.step_index > self.inst_count && s.step_index <= target_step);
        if target_step >= self.inst_count && !has_recorded_future {
            // A machine that already halted has no later step: running it on
            // would execute what the program never reached.
            if self.halt_requested && target_step > self.inst_count {
                return Err(TtdSeekRefused::BeyondProgramExit {
                    halt_step: self.inst_count,
                    target_step,
                }
                .into());
            }
            return self.ttd_advance_to(target_step);
        }
        // Preflight: everything that can refuse the seek is checked before
        // the machine is touched, so a refused seek leaves it where it was
        // (a half-applied restore is a state that never ran).
        let Some((oldest, _)) = self.ttd.step_range() else {
            return Err(TtdSeekRefused::NoSnapshotRetained { target_step }.into());
        };
        let snapshot = self
            .ttd
            .get_snapshot(target_step)
            .or_else(|| {
                // Find the closest snapshot at or before target_step
                self.ttd
                    .snapshots()
                    .into_iter()
                    .filter(|s| s.step_index <= target_step)
                    .next_back()
            })
            .cloned();

        let Some(snap) = snapshot else {
            return Err(TtdSeekRefused::BeforeRetainedHistory {
                target_step,
                oldest,
            }
            .into());
        };
        let runtime = match self.ttd_runtime_snapshots.get(&snap.step_index) {
            Some(Ok(runtime)) => Arc::clone(runtime),
            Some(Err(reason)) => {
                return Err(TtdSeekRefused::RuntimeStateNotCaptured {
                    step: snap.step_index,
                    reason: reason.clone(),
                }
                .into());
            }
            None => {
                return Err(TtdSeekRefused::RuntimeStateMissing {
                    step: snap.step_index,
                }
                .into());
            }
        };
        // A snapshot of the halted machine is the last step there is.
        if runtime.runtime.halt_requested && target_step > snap.step_index {
            return Err(TtdSeekRefused::BeyondProgramExit {
                halt_step: snap.step_index,
                target_step,
            }
            .into());
        }
        // The replay re-executes whatever the guest asked the host filesystem
        // from here; the log answers it, unless a file was too big to keep.
        self.note_host_file_loss();
        if let Some(lost_from) = self.host_files_lost_from {
            if snap.step_index <= lost_from {
                return Err(TtdSeekRefused::HostFilesNotLogged {
                    step: snap.step_index,
                    lost_from,
                }
                .into());
            }
        }
        // Host standard input is a stream, so a replay is fed from the log of
        // what it returned. A guest that has read more than the log holds
        // (the log is bounded) cannot be replayed: the host would hand it
        // the bytes that follow, not the ones it saw.
        let stdin_now = fission_ttd::trace::StdinPosition {
            bytes: self.host_stdin_consumed,
            outcomes: self.host_stdin_outcomes,
        };
        let covered = self.host_stdin_log_enabled && self.host_stdin_log.covers(stdin_now);
        let stdin_moved = self.host_stdin_consumed != runtime.runtime.host_stdin_consumed
            || self.host_stdin_outcomes != runtime.runtime.host_stdin_outcomes;
        if stdin_moved && !covered {
            return Err(TtdSeekRefused::HostStdinNotLogged {
                step: snap.step_index,
                bytes: self
                    .host_stdin_consumed
                    .saturating_sub(runtime.runtime.host_stdin_consumed),
            }
            .into());
        }
        // Every register the snapshot names, resolved once.
        let mut registers = Vec::with_capacity(snap.registers.len());
        for (name, value) in snap.registers.iter_all() {
            let Some(slot) = self.lookup_register(name) else {
                return Err(TtdSeekRefused::UnknownRegister {
                    step: snap.step_index,
                    register: name.to_string(),
                }
                .into());
            };
            registers.push((slot, value));
        }

        // Where the machine is now, before the restore moves the counter.
        let came_from = self.inst_count;
        // Bulk restore: drop register cache so restored values are authoritative.
        self.state.invalidate_reg_cache();
        self.restore_ttd_runtime(&runtime)?;
        // Back to where the guest was in the stdin stream; the replay reads
        // the log from there.
        self.host_stdin_consumed = runtime.runtime.host_stdin_consumed;
        self.host_stdin_outcomes = runtime.runtime.host_stdin_outcomes;

        // Restore registers
        // Whatever the snapshot recorded, and only that. This used to name
        // the sixteen x86-64 general-purpose registers, so on any other
        // architecture the first write failed and the seek returned an error
        // -- the recorder had stored snapshots that could never be restored.
        for ((space, offset, size), value) in registers {
            let mut bytes = value.to_bytes();
            bytes.resize(size as usize, 0);
            self.state.restore_space(space, offset, &bytes)?;
        }
        self.pc = snap.registers.pc;
        self.inst_count = snap.step_index;
        self.ttd_last_snapshot_inst = snap.step_index;

        // Restoring memory is the recorder putting back what it saw, not a
        // guest access: a page unmapped or made read-only after the target
        // still takes its old bytes. Any other failure is an error.
        let enforce = std::mem::replace(&mut self.state.enforce_page_faults, false);
        let restored = self.ttd_restore_memory(&snap, came_from);
        self.state.enforce_page_faults = enforce;
        // The rewind restored old bytes through `restore_space`, which does not
        // tell the block cache: a block decoded from self-modified code, a
        // different ISA mode or a mapping the page map no longer has would
        // run on. Flushed whether or not the memory restore succeeded -- the
        // machine has moved either way.
        self.block_cache.flush_all();
        restored.map_err(|error| {
            error.context(format!(
                "restoring memory for step {} failed after the registers and runtime \
                 state were restored: the machine is partly restored and is not at \
                 any recorded step",
                snap.step_index
            ))
        })?;

        tracing::info!(
            "TTD: Restored to step {} (PC=0x{:X})",
            snap.step_index,
            self.pc
        );

        // Recompute remaining guest instructions to reach target_step.
        // A snapshot taken at a step whose program counter is on a stub is
        // the machine before that stub's HLE; the machine at the step is the
        // one after it, so that is settled too.
        if self.inst_count < target_step || (!self.halt_requested && self.pc_is_hle_stub()) {
            let outcome = self.ttd_advance_to(target_step)?;
            if self.halt_requested {
                return Err(TtdSeekRefused::HaltedAtTarget {
                    step: target_step,
                    pc: self.pc,
                }
                .into());
            }
            tracing::info!(
                "TTD: recomputed to step {} (target {}, outcome {outcome:?}, PC=0x{:X})",
                self.inst_count,
                target_step,
                self.pc
            );
            return Ok(outcome);
        }
        // Restored onto the halted machine: report the halt as a run does.
        if self.halt_requested {
            return Ok(self.halted_outcome());
        }
        Ok(RunOutcome::Stepped)
    }
}

impl TtdBackend for Emulator {
    fn ttd_capabilities(&self) -> TtdCapabilities {
        TtdCapabilities {
            position_kind: TimelinePositionKind::InstructionCount,
            recording: CapabilitySupport::Available,
            seek: CapabilitySupport::Available,
            reverse_step: CapabilitySupport::Partial,
            reverse_continue: CapabilitySupport::Unsupported,
            // Registers, memory/shadow deltas, the guest runtime state and
            // the OS layer's state are restored, and a seek that cannot be
            // exact is refused. Partial because taint hit logs, solver node
            // history and metrics are analysis state that is not rewound.
            state_restore: CapabilitySupport::Partial,
            // The emulator can recompute deterministic instructions, but it
            // does not record arbitrary host/device inputs for exact replay.
            deterministic_replay: CapabilitySupport::Partial,
            memory_history: CapabilitySupport::Available,
            shadow_history: CapabilitySupport::Available,
            external_inputs: CapabilitySupport::Unsupported,
        }
    }

    fn ttd_completeness(&self) -> TraceCompleteness {
        self.ttd.ttd_completeness()
    }
}
