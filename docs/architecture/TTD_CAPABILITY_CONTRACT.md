# TTD backend capability contract

TTD consumers must distinguish a backend's operations from the evidence it
stores. `TtdCapabilities` describes operations and data types a backend can
provide. `TraceCompleteness` describes retention of snapshots already emitted
to the current history. Neither field silently upgrades a snapshot cursor to
machine-state restoration or deterministic replay.

## Shared types

- `CapabilitySupport` uses `Available`, `Partial`, `Unsupported`, and
  `Unknown`. Use `Unknown` when a backend cannot prove a guarantee; do not
  infer support from the existence of a method with a similar name.
- `TimelinePositionKind` distinguishes instruction counts, debugger event
  ordinals, native trace positions, backend-defined positions, and unknown
  position domains. Existing APIs still accept integer positions, so callers
  must check this field before comparing positions from different backends.
- `TraceCompleteness` reports the retained range, retained snapshot count, and
  known front-eviction count as optional values. A zero eviction count means
  all emitted snapshots remain in this recorder. It does not mean every
  instruction, event, memory access, or external input was captured.

## Current reports

| Backend | Position | Navigation and restore | Replay and inputs | Captured data |
|---|---|---|---|---|
| `TTDRecorder` | Backend-defined | Snapshot lookup only; no machine restore | No deterministic replay or external-input capture | Stores register snapshots and accepts memory/shadow deltas |
| Fission `Emulator` | Instruction count | Can seek: restores the nearest snapshot's registers and memory/shadow deltas and, kept per retained snapshot, the guest runtime state (`GuestRuntimeState`, the one field list a concolic checkpoint also uses: simulated files, stdin, allocator cursor, TLS bases, signals, clocks, exit/halt/fault state, ISA mode, interpreter bookkeeping, and the OS layer's private state: Linux task scheduler, Windows heap/imports/threads/CRT globals) plus the guest page map, then recomputes forward. The block cache is flushed. A seek that cannot be exact is refused with an error, never reported Ok: the OS layer cannot capture (several Linux tasks, lazy PLT binding), no runtime state is retained for the snapshot, or the guest has read host stdin since the snapshot and the bounded stdin log (16 MiB) does not hold those reads, or the target is past the step where the guest halted or exited, or the HLE stubs at the target never settle. `state_restore` stays Partial: taint hit logs, the solver's node history and metrics are analysis state and are not rewound (the symbolic-stdin byte budget is rewound, since a replay marks those bytes again) | Deterministic recomputation is partial; host stdin is recorded in a bounded log and replayed on a seek (reads, end of file and failures, in order), host files the guest reads (contents, existence, length) are kept by a first-observation memo (64 MiB of contents) and a seek from a snapshot at or before a file too big for it is refused (`HostFilesNotLogged`); the dynlink environment is not recorded | Registers, memory deltas, shadow deltas, and the runtime state above, bounded by a byte budget (default 256 MiB: distinct written file/stdin buffers plus a rough estimate of the per-snapshot clones of the OS layer's state and the interpreter tables; seeded images shared with the live VFS are not charged; the oldest snapshots are evicted past it, as past the snapshot-count bound, and the recorder's `evicted_snapshots` counts them, so `emitted_snapshot_history_retained()` is `Some(false)`) |
| Internal `fission-dynamic::Timeline` | Backend-defined | Snapshot cursor navigation only | No process-state restore or deterministic replay | Register snapshots in the current adapter |
| Linux Mozilla RR adapter | Native trace position | Native reverse-step and reverse-continue; seek and state restore Partial (the adapter now rejects GDB/MI `^error` replies and reports the event rr says it reached, tested against a scripted GDB; no run against a live rr yet) | Deterministic replay Partial for the same reason (no live-rr evidence); external inputs recorded natively | Current Fission adapter exposes register snapshots; memory/shadow delta and provenance queries are unsupported |

The RR adapter's native trace may contain more information than its normalized
`ExecutionSnapshot` view exposes. Capability reports describe the interface
available through Fission, not undocumented reach-through to the native trace.

## Debugger output after a seek

The emulator debug adapter reports guest stdout as `OutputString` events from
the simulated stdout buffer. Its cursor is a **high-water mark**: it is the
furthest stdout offset ever reported in this session and a seek never lowers
it. A rewind shortens the restored stdout and the replay regrows it, but bytes
already reported are never reported again (rewind then forward, or rewind then
continue). A seek forward past the mark reports the output on the way. The
mark resets only for a fresh machine (launch, detach). If a hand change makes
the replay print something different at an offset below the mark, that output
is not reported; the event stream is a log of what clients were told, not a
view of the current timeline.

## Seek failure modes

- Refused before anything moves: no retained snapshot reaches back to the
  target, no runtime state for the snapshot (including a snapshot whose OS
  state could not be captured; the error gives the reason), a register the
  language does not name, or host stdin read since the snapshot that the stdin log does not hold. These
  are the variants of `TtdSeekRefused` (`fission-emulator`), carried in the
  `anyhow` chain: a caller `downcast_ref`s it instead of matching text.
- Refused because the target is past the end of the program: the snapshot
  the seek would restore is the halted machine (the guest halted or exited at
  its step) and the target is later, or the live machine is halted and the
  target is later (`TtdSeekRefused::BeyondProgramExit`). A straight run stops
  at the halt, so no run has a machine at that target; running on from the
  halted machine would execute code the program never reached. Decided before
  anything moves.
- Refused after the replay: the replay reached the target by the guest
  halting or exiting there and no snapshot holds the halted machine
  (`TtdSeekRefused::HaltedAtTarget`). The machine left by a halt is the
  same however the run was cut: a halt leaves the program counter just past
  the halting instruction, whether the run was a whole block, an instruction
  budget (a seek's forward run) or a debugger's single step, so a forward run
  that ends in a halt returns that machine. A seek that restores is still
  stricter and does not accept a replayed halt in place of the recorded one:
  a run that records (interval > 0) takes a snapshot where it halts, merged
  into an interval snapshot already at that step (an exit the OS layer
  performs retires no instruction, so that snapshot was the machine before
  the exit), so a seek to the halted step restores the halted machine whatever
  the interval alignment; with that snapshot gone (evicted) the replay is
  refused, not answered. The machine is left at the replayed state.
- The machine "at step N" when the guest makes a zero-instruction HLE call
  there (a stub the OS layer services: `ExitProcess`, an import): it is the
  machine after the call is dispatched, which is what an unbounded straight
  run has when it reaches the step. A budgeted run stops on the stub before
  dispatching it, so a seek (a fresh forward run, a replay from a snapshot,
  or a restored snapshot taken with the program counter on the stub) settles
  the pending HLE before it returns, on every path. If that call halts the
  program, the machine is the halted one and follows the halt rules above: a
  replay is refused (`HaltedAtTarget`) unless a snapshot holds the halted
  machine. Plain `run` with an instruction budget is unchanged (it stops on
  the stub).
- A seek that lands on the halted step returns the outcome a run reports for
  it, `ProcessExited` when the guest exited (exit code or fatal signal),
  `Halted` otherwise, on every path (forward, replayed, restored), never
  `Stepped`. A debugger therefore treats the session as finished and refuses
  to resume it. A seek refused in the preflight does not change what a
  debugger session last reported: the machine did not move, so a session
  that had exited is still finished (the dynamic backend leaves its last stop
  untouched for every refusal decided before the machine moved; it records
  the halt for `HaltedAtTarget`, and for `HleSettleUnbounded`, which moved the
  machine to no run outcome, it clears the last stop, records the timeline
  stop and drains guest output, as for a replay that stopped early).
- Signals are delivered at one point, a property of the guest and not of how
  the run was cut. A signal a guest raises (`kill`, `tgkill`, a
  `rt_sigprocmask` or `rt_sigreturn` that unblocks one, a task switch that
  activates a thread with one pending) is delivered at the instruction
  boundary right after the instruction that made it deliverable, which is
  Linux's rule (delivery on return from the syscall, before the next user
  instruction). When a userop (a syscall) leaves a signal deliverable, the
  interpreter ends the block before the next instruction (the rest of that
  instruction's own p-code still runs), and the run loop
  delivers after every block and also before the next instruction when
  something that retires none (a zero-instruction HLE call, the host before a
  run) made one deliverable. So breakpoints, single steps, instruction
  budgets, watchpoints and what the block cache holds cannot move a
  delivery; the machine at step N is the one after the delivery of a signal
  the N-th instruction raised, whichever path produced it. Every deliverable
  signal is delivered at that boundary, in the order of Linux's
  `next_signal` (kernel/signal.c): the synchronous signals first
  (`SYNCHRONOUS_MASK`: `SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGTRAP`, `SIGFPE`,
  `SIGSYS`), then the lowest number; a later one is delivered before the
  first handler's first instruction (its frame returns to the handler's
  entry), as Linux does; none is left for a later boundary. The thread-private
  pending set is dequeued before the process-shared set; each uses the same
  synchronous-first ordering. No run
  except an `Interrupted` one (next bullet) stops with a signal deliverable:
  that includes a debugger's single step onto an HLE stub, which delivers what the stub left deliverable before it
  stops, and a seek whose target step is the current step (it delivers, then
  answers).
  Memory faults (`SIGSEGV`) are delivered at the faulting instruction itself
  and already did not depend on block layout. No other source of signals
  exists in the emulator (no timers, `alarm`, child exit, `SIGPIPE`, `SIGFPE`
  or `SIGILL` delivery). `TtdSeekRefused::SignalPendingAtTarget` (round 5)
  is removed: with delivery at the boundary no seek ends with a deliverable
  signal pending. A host that queues a signal (`signals.queue`) before a run
  has it delivered before that run's first instruction. Not a guest signal
  and not recorded: a signal the host queues is not part of any straight
  run, so a seek does not reproduce it.
- An interrupt (Ctrl+C) or a deadline that ends the seek's run at the target
  is a completed seek only if the machine is settled: no HLE stub yet to be
  dispatched at the program counter and no signal deliverable. The run loop
  checks for an interrupt before it dispatches or delivers, so one that
  fires at the target can leave either; the seek then returns
  `TtdSeekIncomplete` (outcome `Interrupted`), not Ok.
- A breakpoint, a watchpoint hit or a symbolic-gate stop does not end a seek
  with a stub undispatched at the target: the run settles the call first
  (one dispatch bound for the whole chain), so the seek answers with the
  settled machine and a second seek to the step answers the same. A watch
  hit stays readable (`last_watch_hit`); the seek answers `Stepped`, since
  the hit's program counter is the stub that was dispatched.
- Refused after the replay: the seek's budget is spent and the guest keeps
  handing control from one HLE stub to the next with no instruction between
  (`TtdSeekRefused::HleSettleUnbounded`, after
  `SEEK_SETTLE_DISPATCH_LIMIT` = 1024 consecutive dispatches;
  `Emulator::seek_settle_dispatch_limit` sets it). Reachable by a guest that
  passes a stub as `main` to `__libc_start_main`, a crafted `jmp_buf` for
  `longjmp`, or an `_initterm` table of stubs; the machine is left where the
  chain was cut. A legitimate chain (lazy PLT binding onto a stub) is a few
  dispatches. Every HLE that returns `JumpTo` (`__libc_start_main`, lazy PLT
  binding, `_initterm`, `longjmp`) takes its target from guest data, and the
  `Schedule` paths restore a saved program counter; none is proven unable to
  land on a stub, so the bound is the guard, not a proof that none loops.
- Fails after the preflight: a memory write the recorder cannot put back
  (`ttd_restore_memory`), or the forward recomputation stopping early
  (`TtdSeekIncomplete`). The registers and runtime state are then already the
  snapshot's and the machine is not a state any run had; the error says so and
  the next seek restores a snapshot afresh.

## Evolution rules

1. Backend adapters report `Unknown` rather than inventing completeness.
2. Snapshot retention, event coverage, full machine restoration, and
   deterministic replay remain separate claims.
3. A later persistent trace format should preserve position kind, retention
   state, capture completeness, backend identity, and capability versions.
4. Checkpoint restore and nondeterministic input recording are subsequent
   backend-specific implementations. They must not be inferred from this
   metadata contract.
