use crate::debug::timeline::Timeline;
use crate::debug::traits::ExecutionBackend;
use crate::debug::types::{ProcessInfo, RegisterState};
use fission_core::Result as FissionResult;
use fission_emulator::core::{
    Emulator, InstructionShape, RunOutcome, TtdSeekIncomplete, TtdSeekRefused,
};
use fission_ttd::RegisterValue;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// The handle the debug layer uses for "the emulated process".
///
/// An emulator has no OS process and therefore no pid; this is a constant
/// rather than a magic number repeated at five call sites.
pub const EMULATED_PID: u32 = 9999;

/// The one thread an emulated process has.
///
/// The emulator runs a single guest context: there is no `clone`, no
/// scheduler, and nothing for a second thread id to mean. A front end that
/// asks for this one gets it and any other gets an error saying so, which is
/// a better answer than pretending to switch.
pub const EMULATED_THREAD_ID: u32 = 1;

/// The emulator runs a single guest context. Register access names a thread
/// like every other thread-taking call (`set_current_thread`), so an id that
/// is not that context is an error rather than a silent read of thread 1.
fn check_thread(thread_id: u32) -> FissionResult<()> {
    if thread_id == EMULATED_THREAD_ID {
        return Ok(());
    }
    Err(fission_core::err!(
        debug,
        "No such thread {}: the emulator runs one guest context, which is thread {}",
        thread_id,
        EMULATED_THREAD_ID
    ))
}

/// Which loader a binary of this `format` goes through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuestKind {
    Pe,
    Elf,
}

fn guest_kind(format: &str) -> FissionResult<GuestKind> {
    match format {
        "PE" => Ok(GuestKind::Pe),
        "ELF" | "ELF64" => Ok(GuestKind::Elf),
        // Loading anything else as an ELF maps garbage and fails far from the
        // cause; the emulator has no loader for it, so say so.
        other => Err(fission_core::err!(
            debug,
            "a {:?} image cannot be emulated: the emulator loads PE and ELF images only",
            other
        )),
    }
}

/// The command line a Windows process is started with: the program, then each
/// argument, quoted when it contains whitespace or a quote (the `CommandLine`
/// string the guest's `GetCommandLineA` hands back).
fn windows_command_line(path: &str, args: &[String]) -> String {
    let quote = |arg: &str| {
        if arg.is_empty() || arg.contains([' ', '\t', '"']) {
            format!("\"{}\"", arg.replace('"', "\\\""))
        } else {
            arg.to_string()
        }
    };
    std::iter::once(path)
        .chain(args.iter().map(String::as_str))
        .map(quote)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The most instructions [`EmulatorBackend::reverse_continue`] re-executes
/// while searching the recording (100 million), so a search over a long
/// recording ends instead of running on unbounded. A search that needs more
/// stops, says how far back it looked, and leaves the machine where it was.
pub const REVERSE_CONTINUE_BUDGET: u64 = 100_000_000;

pub struct EmulatorBackend {
    pub emulator: Option<Emulator>,
    /// Session-owned timeline receiving one snapshot for each emulated stop.
    timeline: Option<Arc<Mutex<Timeline>>>,
    /// Why the last `continue` stopped. `run` discards this, and a front end
    /// that cannot tell a breakpoint from a finished program cannot drive a
    /// session.
    last_outcome: Option<RunOutcome>,
    /// What has happened, oldest first, waiting to be polled.
    events: std::collections::VecDeque<crate::debug::types::DebugEvent>,
    /// How much of the guest's standard output has already been reported as
    /// an `OutputString` event: a high-water mark that only a fresh machine
    /// (launch, detach) resets. A time-travel seek never lowers it.
    stdout_reported: usize,
    /// Execution deadline for bounded emulator runs.
    deadline: Option<std::time::Instant>,
    /// Record a time-travel snapshot every this many instructions, so the
    /// session can seek backwards; 0 records nothing.
    ttd_interval: u64,
    /// Bytes the guest reads from standard input, applied at the next launch.
    /// `None` leaves the machine's default (end-of-file); `Some` of an empty
    /// vector is an explicit, immediate end-of-file.
    stdin: Option<Vec<u8>>,
    /// Entry point PC recorded when the current guest was launched, so
    /// `ThreadInfo::start_address` stays fixed instead of following the PC.
    start_address: Option<u64>,
}

impl EmulatorBackend {
    pub fn new() -> Self {
        Self {
            emulator: None,
            timeline: None,
            last_outcome: None,
            events: std::collections::VecDeque::new(),
            stdout_reported: 0,
            deadline: None,
            ttd_interval: 0,
            stdin: None,
            start_address: None,
        }
    }

    /// Standard input for the next launch: the guest's `read(0, ..)` returns
    /// these bytes, then end-of-file. `None` keeps the default.
    pub fn set_stdin(&mut self, bytes: Option<Vec<u8>>) {
        self.stdin = bytes;
    }

    /// Record the launched machine's execution (a snapshot every `interval`
    /// instructions) so [`ExecutionBackend::seek_step`] can move it back.
    /// Applies to the next launch.
    pub fn set_ttd_recording(&mut self, interval: u64) {
        self.ttd_interval = interval;
    }

    /// Turn a stop into the events a front end polls for.
    ///
    /// Called after everything that runs the machine, so the queue says what
    /// happened in the order it happened: the guest's output first, because it
    /// was produced *during* the run, then why the run ended.
    fn record_stop(&mut self, outcome: RunOutcome) {
        use crate::debug::types::DebugEvent;
        self.last_outcome = Some(outcome.clone());
        self.record_timeline_stop();
        self.drain_guest_output();
        let event = match outcome {
            RunOutcome::HitBreakpoint(address) => Some(DebugEvent::BreakpointHit {
                address,
                thread_id: EMULATED_THREAD_ID,
            }),
            RunOutcome::HitWatchpoint(hit) => Some(DebugEvent::WatchpointHit {
                address: hit.address,
                size: hit.size,
                write: Some(hit.write),
                pc: hit.pc,
                procedure: hit.procedure,
                thread_id: EMULATED_THREAD_ID,
            }),
            RunOutcome::Stepped => Some(DebugEvent::SingleStep {
                thread_id: EMULATED_THREAD_ID,
            }),
            RunOutcome::ProcessExited | RunOutcome::Halted => Some(DebugEvent::ProcessExited {
                exit_code: self
                    .emulator
                    .as_ref()
                    .and_then(|emu| emu.exit_code)
                    .unwrap_or(0),
            }),
            RunOutcome::Unimplemented { name, call_site } => {
                // Through a PLT stub the last executed instruction is the
                // stub's `jmp`; the call stack holds the `call` the guest made.
                let address = self
                    .emulator
                    .as_ref()
                    .and_then(|emu| emu.call_stack().last())
                    .filter(|frame| frame.procedure.as_deref() == Some(name.as_str()))
                    .map_or(call_site, |frame| frame.call_site);
                Some(DebugEvent::UnimplementedCall { name, address })
            }
            RunOutcome::Returned
            | RunOutcome::SymGate
            | RunOutcome::HitBudget
            | RunOutcome::LoopExit
            | RunOutcome::Interrupted => None,
        };
        if let Some(event) = event {
            self.events.push_back(event);
        }
    }

    fn record_timeline_stop(&mut self) {
        let Some(timeline) = self.timeline.clone() else {
            return;
        };
        let recording = timeline
            .lock()
            .map(|timeline| timeline.is_recording())
            .unwrap_or(false);
        if !recording {
            return;
        }
        let Some(registers) = self.emulator.as_mut().map(Emulator::debug_register_state) else {
            return;
        };
        if let Ok(mut timeline) = timeline.lock() {
            if timeline.is_recording() {
                timeline.record_event(registers, EMULATED_THREAD_ID);
            }
        }
    }

    /// Anything the guest has written to its standard output since the last
    /// time this looked.
    ///
    /// The emulator's simulated filesystem accumulates writes to descriptor 1,
    /// so the bytes are already there -- they were simply never surfaced. For
    /// a sample under examination this is often the whole point.
    fn drain_guest_output(&mut self) {
        const GUEST_STDOUT: u64 = 1;
        let Some(emu) = &self.emulator else {
            return;
        };
        let Some(total) = emu.vfs.file_size(GUEST_STDOUT) else {
            return;
        };
        if total <= self.stdout_reported {
            return;
        }
        let Ok(bytes) = emu.vfs.peek(
            GUEST_STDOUT,
            self.stdout_reported,
            total - self.stdout_reported,
        ) else {
            return;
        };
        self.stdout_reported = total;
        self.events
            .push_back(crate::debug::types::DebugEvent::OutputString {
                message: String::from_utf8_lossy(&bytes).into_owned(),
            });
    }

    /// Launch an already loaded image, as [`ExecutionBackend::launch`] does
    /// with the file at a path: for a caller that holds the bytes and no file
    /// (an embedder without a filesystem). The program's name in its own
    /// `argv[0]` / command line is the binary's `path`.
    pub fn launch_loaded(
        &mut self,
        binary: fission_loader::loader::LoadedBinary,
        args: &[String],
    ) -> FissionResult<u32> {
        let path = binary.path.clone();
        let path = path.as_str();
        // The language comes from the image rather than being assumed to be
        // x86-64, and the OS layer and loader come with it -- an emulator
        // launched without them has no stack, no image mapped and no syscalls.
        let load_spec = binary
            .load_spec()
            .cloned()
            .ok_or_else(|| fission_core::err!(debug, "no load spec for {}", path))?;
        let sleigh = fission_sleigh::runtime::RuntimeSleighFrontend::new_for_load_spec(&load_spec)
            .map_err(|e| fission_core::err!(debug, "Sleigh init failed: {}", e))?;
        let arch = fission_emulator::arch::ArchInfo::from_language_id(
            load_spec.pair.language_id.as_str(),
            Some(&binary),
        )
        .map_err(|e| fission_core::err!(debug, "Unsupported architecture: {}", e))?;

        let mut state = fission_emulator::pcode::state::MachineState::new();
        let is_pe = guest_kind(&binary.format)? == GuestKind::Pe;
        let image = if is_pe {
            let pe_args = fission_emulator::os::windows::PeProcessArgs {
                command_line: windows_command_line(path, args),
                ..Default::default()
            };
            fission_emulator::os::windows::loader::load_pe_with_args(&mut state, &binary, &pe_args)
                .map(Ok)
                .map_err(|e| fission_core::err!(debug, "PE load failed: {}", e))?
        } else {
            // argv[0] is the program, then the caller's arguments: a program
            // reading `argc`/`argv` must see the invocation it was asked to
            // debug, not a bare one.
            let mut argv = vec![path.to_string()];
            argv.extend(args.iter().cloned());
            let elf_args = fission_emulator::os::linux::ProcessArgs {
                argv,
                ..Default::default()
            };
            fission_emulator::os::linux::loader::load_elf_with_args(&mut state, &binary, &elf_args)
                .map(Err)
                .map_err(|e| fission_core::err!(debug, "ELF load failed: {}", e))?
        };
        let os: Box<dyn fission_emulator::os::OsEnvironment> = if is_pe {
            Box::new(fission_emulator::os::WindowsEnv::new())
        } else {
            Box::new(fission_emulator::os::LinuxEnv::new())
        };

        let mut emu = Emulator::new(state, binary, sleigh, arch, os)
            .map_err(|e| fission_core::err!(debug, "Emulator init failed: {}", e))?;
        // Guest output is reported as OutputString events. Echoing it to the
        // host would corrupt machine-readable CLI output such as interactive
        // JSONL sessions.
        emu.set_host_stdout_echo(false);
        // A call no stub answers stops the session (`unimplemented:<name>`):
        // a made-up return value is a state the user would debug as the
        // program's own.
        emu.set_strict_hle(true);
        if let Some(stdin) = &self.stdin {
            emu.seed_stdin(stdin);
        }
        match image {
            Ok(pe) => emu
                .apply_windows_image(pe)
                .map_err(|e| fission_core::err!(debug, "PE image failed: {}", e))?,
            Err(elf) => emu
                .apply_linux_image(elf)
                .map_err(|e| fission_core::err!(debug, "ELF image failed: {}", e))?,
        }
        if let Some(deadline) = self.deadline {
            emu.set_deadline(Some(deadline));
        }
        if self.ttd_interval > 0 {
            emu = emu.with_ttd(self.ttd_interval);
            // Step 0, so there is always a snapshot at or before any step to
            // seek to: single steps never reach the run loop's recording.
            emu.record_ttd_snapshot();
        }
        self.start_address = Some(emu.pc);
        self.emulator = Some(emu);
        if let Some(timeline) = &self.timeline {
            if let Ok(mut timeline) = timeline.lock() {
                timeline.start_recording();
            }
        }
        // A fresh machine: nothing it did before this belongs to it.
        self.last_outcome = None;
        self.events.clear();
        self.stdout_reported = 0;
        self.events
            .push_back(crate::debug::types::DebugEvent::ProcessCreated {
                pid: EMULATED_PID,
                main_thread_id: EMULATED_THREAD_ID,
            });

        // There is no OS process, so there is no pid. This is the handle the
        // rest of the debug layer uses to refer to "the emulated process".
        Ok(EMULATED_PID)
    }

    /// Run backwards to the last write to a watched range
    /// ([`Emulator::reverse_continue`]), re-executing at most
    /// [`REVERSE_CONTINUE_BUDGET`] instructions of the recording. Works after
    /// the program has ended too: a crash is where this is most wanted.
    ///
    /// A write found is a stop like a forward watch hit (a `WatchpointHit`
    /// event, `stop` = `watchpoint:0x..`), and the session can run on from
    /// it. With no write found the machine is back where it was and the last
    /// stop stands. Output the replays produce is not reported again: guest
    /// output events only report past the furthest point ever reported.
    pub fn reverse_continue(&mut self) -> FissionResult<fission_emulator::reverse::ReverseOutcome> {
        self.reverse_continue_within(None)
    }

    /// [`Self::reverse_continue`] re-executing at most `budget` instructions
    /// (`None`: [`REVERSE_CONTINUE_BUDGET`]). A search that would need more is
    /// an error naming the budget, and the machine stays where it was.
    pub fn reverse_continue_within(
        &mut self,
        budget: Option<u64>,
    ) -> FissionResult<fission_emulator::reverse::ReverseOutcome> {
        use fission_emulator::reverse::ReverseOutcome;
        if self.ttd_interval == 0 {
            return Err(fission_core::err!(
                debug,
                "this session records no execution history; start it with --record to \
                 reverse-continue"
            ));
        }
        let emu = self
            .emulator
            .as_mut()
            .ok_or_else(|| fission_core::err!(debug, "Emulator not running"))?;
        let outcome = emu
            .reverse_continue(Some(budget.unwrap_or(REVERSE_CONTINUE_BUDGET)))
            .map_err(|error| fission_core::err!(debug, "reverse-continue: {error:#}"))?;
        if let ReverseOutcome::Hit(hit) = &outcome {
            self.record_stop(RunOutcome::HitWatchpoint(hit.clone()));
        }
        Ok(outcome)
    }

    /// Why execution last stopped, or `None` if it has not run yet.
    pub fn last_outcome(&self) -> Option<&RunOutcome> {
        self.last_outcome.as_ref()
    }

    /// Whether the machine has stopped for good.
    ///
    /// `LoopExit` belongs here with the two obvious ones: it is the run loop
    /// finding that there is nothing further to execute -- the fixture's
    /// `main` returning to a null return address, or a fatal signal. Leaving
    /// it out let a second `continue` walk into "Failed to fetch instruction
    /// bytes at 0x0", which is true and tells a reader nothing.
    fn has_finished(&self) -> bool {
        matches!(
            self.last_outcome,
            Some(RunOutcome::ProcessExited | RunOutcome::Halted | RunOutcome::LoopExit)
        )
    }

    /// The machine for a read-only query; it answers after the program has
    /// stopped for good, which is when its output is most wanted.
    fn running(&self) -> FissionResult<&Emulator> {
        self.emulator
            .as_ref()
            .ok_or_else(|| fission_core::err!(debug, "Emulator not running"))
    }

    /// The emulator to run, or an error if the program already ended.
    ///
    /// `run_inner` clears `halt_requested` on entry, so resuming an exited
    /// process dispatches its exit stub again -- and again. Stepping a
    /// finished program printed the same address and the same instruction
    /// count forever instead of saying it was over.
    fn runnable(&mut self) -> FissionResult<&mut Emulator> {
        if self.has_finished() {
            return Err(fission_core::err!(
                debug,
                "The program has stopped for good ({}); there is nothing left to run",
                self.stop_reason().unwrap_or_else(|| "exited".into())
            ));
        }
        self.emulator
            .as_mut()
            .ok_or_else(|| fission_core::err!(debug, "Emulator not running"))
    }
}

impl Default for EmulatorBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl ExecutionBackend for EmulatorBackend {
    fn capabilities(&self) -> crate::debug::capabilities::DebugBackendCapabilities {
        use crate::debug::capabilities::{
            BackendAvailability, DebugBackendCapabilities, DebugBackendKind, DebugOperation,
            RuntimeRequirement,
        };

        DebugBackendCapabilities::new(
            DebugBackendKind::Emulator,
            BackendAvailability::Available,
            &[
                DebugOperation::Launch,
                DebugOperation::Attach,
                DebugOperation::Detach,
                DebugOperation::ContinueExecution,
                DebugOperation::PollEvent,
                DebugOperation::SingleStep,
                DebugOperation::StepOver,
                DebugOperation::StepOut,
                DebugOperation::SoftwareBreakpoints,
                DebugOperation::MemoryWatchpoints,
                DebugOperation::RegisterRead,
                DebugOperation::RegisterWrite,
                DebugOperation::MemoryRead,
                DebugOperation::MemoryWrite,
                DebugOperation::ThreadList,
                DebugOperation::ThreadSwitch,
                DebugOperation::Backtrace,
                DebugOperation::ReverseContinue,
                DebugOperation::Output,
                DebugOperation::Maps,
                DebugOperation::MemBp,
            ],
        )
        .conditionally_supporting(
            DebugOperation::Attach,
            &[RuntimeRequirement::EmulatedMachineIsRunning],
        )
        .conditionally_supporting(
            DebugOperation::Launch,
            &[RuntimeRequirement::BinaryFormatAndArchitectureAreSupported],
        )
    }

    fn set_timeline(&mut self, timeline: Arc<Mutex<Timeline>>) {
        self.timeline = Some(timeline);
    }

    fn set_deadline(&mut self, deadline: Option<std::time::Instant>) {
        self.deadline = deadline;
        if let Some(emu) = &mut self.emulator {
            emu.set_deadline(deadline);
        }
    }

    fn enumerate_processes() -> Vec<ProcessInfo> {
        // Emulators don't have OS processes to enumerate
        Vec::new()
    }

    /// Attach to the emulated process this backend is already running.
    ///
    /// There is no OS process table to search: an emulated machine exists only
    /// inside this backend and only for as long as it does. So attaching means
    /// the one thing it can mean -- taking hold of the machine this backend
    /// launched -- and any other pid gets an error that says why rather than a
    /// blanket "not supported".
    fn attach(&mut self, pid: u32) -> FissionResult<()> {
        if self.emulator.is_none() {
            return Err(fission_core::err!(
                debug,
                "Nothing to attach to: an emulated process exists only inside this \
                 backend, so it has to be launched here first"
            ));
        }
        if pid != EMULATED_PID {
            return Err(fission_core::err!(
                debug,
                "No such emulated process {}: the one running here is {}",
                pid,
                EMULATED_PID
            ));
        }
        Ok(())
    }

    fn stop_reason(&self) -> Option<String> {
        // A guest a signal killed (SIGSEGV for an unhandled fault) did not
        // exit: it has no exit code, and "exited" would read as a normal end.
        let killed_by = self.emulator.as_ref().and_then(|emu| emu.exit_signal);
        let reason = match self.last_outcome.as_ref()? {
            RunOutcome::ProcessExited | RunOutcome::Halted if let Some(signo) = killed_by => {
                format!("signal:{signo}")
            }
            RunOutcome::HitBreakpoint(address) => format!("breakpoint:0x{address:x}"),
            RunOutcome::HitWatchpoint(hit) => format!("watchpoint:0x{:x}", hit.address),
            RunOutcome::Stepped => "stepped".into(),
            RunOutcome::ProcessExited => "exited".into(),
            RunOutcome::Halted => "halted".into(),
            RunOutcome::HitBudget => "instruction-budget".into(),
            RunOutcome::Returned => "returned".into(),
            RunOutcome::SymGate => "symbolic-gate".into(),
            RunOutcome::LoopExit => "no-more-code".into(),
            RunOutcome::Interrupted => "interrupted".into(),
            RunOutcome::Unimplemented { name, .. } => format!("unimplemented:{name}"),
        };
        Some(reason)
    }

    fn set_current_thread(&mut self, thread_id: u32) -> FissionResult<()> {
        if self.emulator.is_none() {
            return Err(fission_core::err!(debug, "Emulator not running"));
        }
        if thread_id != EMULATED_THREAD_ID {
            return Err(fission_core::err!(
                debug,
                "No such thread {}: the emulator runs one guest context, which is thread {}",
                thread_id,
                EMULATED_THREAD_ID
            ));
        }
        Ok(())
    }

    /// The next thing that happened, or `None` if nothing has.
    ///
    /// `timeout_ms` is ignored: an emulated machine only runs when this
    /// backend is running it, so there is nothing that could arrive while a
    /// caller waits. Returning immediately is the honest answer -- sleeping
    /// would only make a front end slower at learning the same thing.
    fn poll_event(
        &mut self,
        timeout_ms: u32,
    ) -> FissionResult<Option<crate::debug::types::DebugEvent>> {
        let _ = timeout_ms;
        if self.emulator.is_none() {
            return Err(fission_core::err!(debug, "Emulator not running"));
        }
        // Output the guest produced but nothing has asked about yet.
        self.drain_guest_output();
        Ok(self.events.pop_front())
    }

    fn detach(&mut self) -> FissionResult<()> {
        // The machine goes with it: an emulated process has nowhere else to
        // live, so detaching is the end of it and the leftover events and
        // output position belong to a process that no longer exists.
        if let Some(timeline) = &self.timeline {
            if let Ok(mut timeline) = timeline.lock() {
                timeline.stop_recording();
            }
        }
        self.emulator = None;
        self.start_address = None;
        self.last_outcome = None;
        self.events.clear();
        self.stdout_reported = 0;
        Ok(())
    }

    fn is_attached(&self) -> bool {
        self.emulator.is_some()
    }

    fn attached_pid(&self) -> Option<u32> {
        // Return a dummy PID to keep TUI happy if it requires one
        if self.emulator.is_some() {
            Some(9999)
        } else {
            None
        }
    }

    fn continue_execution(&mut self) -> FissionResult<()> {
        let emu = self.runnable()?;
        let outcome = emu.resume()?;
        self.record_stop(outcome);
        Ok(())
    }

    fn execution_step(&self) -> Option<u64> {
        self.emulator.as_ref().map(|emu| emu.inst_count)
    }

    fn backtrace(&self) -> FissionResult<Vec<fission_emulator::call_stack::CallFrame>> {
        self.emulator
            .as_ref()
            .map(|emu| emu.call_stack().to_vec())
            .ok_or_else(|| fission_core::err!(debug, "no emulated process is running"))
    }

    fn backtrace_dropped(&self) -> u64 {
        self.emulator
            .as_ref()
            .map_or(0, |emu| emu.call_stack_dropped())
    }

    fn loaded_binary(&self) -> Option<&fission_loader::loader::LoadedBinary> {
        self.emulator.as_ref().map(|emu| &emu.binary)
    }

    fn reverse_continue(&mut self) -> FissionResult<fission_emulator::reverse::ReverseOutcome> {
        EmulatorBackend::reverse_continue(self)
    }

    fn output(&self) -> FissionResult<(Vec<u8>, Vec<u8>)> {
        let emu = self.running()?;
        Ok((emu.guest_stdout_bytes(), emu.guest_stderr_bytes()))
    }

    fn maps(&self) -> FissionResult<Vec<fission_emulator::pcode::page_map::GuestMapping>> {
        // The page map keeps its mappings ordered by start; sorting here
        // makes the payload's order a promise of this method, not of a
        // field's current representation.
        let mut maps = self.running()?.state.page_map.mappings().to_vec();
        maps.sort_by_key(|m| m.start);
        Ok(maps)
    }

    fn read_memory_masked(
        &self,
        address: u64,
        size: usize,
    ) -> FissionResult<(Vec<u8>, Vec<(u64, u64)>)> {
        let emu = self.running()?;
        let end = address.saturating_add(size as u64);
        let mut bytes = Vec::with_capacity(size);
        let mut unmapped: Vec<(u64, u64)> = Vec::new();
        let mut cursor = address;
        while cursor < end {
            let want = usize::try_from(end - cursor).unwrap_or(usize::MAX);
            let available = emu.state.page_map.readable_extent(cursor, want);
            if available > 0 {
                let chunk = emu
                    .state
                    .read_space_readonly(emu.state.ram_space(), cursor, available)
                    .map_err(|e| {
                        fission_core::err!(debug, "Memory read failed at 0x{:x}: {}", cursor, e)
                    })?;
                bytes.extend_from_slice(&chunk);
                cursor += available as u64;
            } else {
                // Not readable here: skip to the page boundary, where
                // readability can change, and note the gap.
                let next = ((cursor | 0xfff).saturating_add(1)).min(end);
                match unmapped.last_mut() {
                    Some(last) if last.1 == cursor => last.1 = next,
                    _ => unmapped.push((cursor, next)),
                }
                bytes.resize(bytes.len() + (next - cursor) as usize, 0);
                cursor = next;
            }
        }
        Ok((bytes, unmapped))
    }

    fn seek_step(&mut self, step: u64) -> FissionResult<()> {
        if self.ttd_interval == 0 {
            return Err(fission_core::err!(
                debug,
                "this session records no execution history; start it with --record to seek"
            ));
        }
        let emu = self
            .emulator
            .as_mut()
            .ok_or_else(|| fission_core::err!(debug, "Emulator not running"))?;
        let result = emu.ttd_seek(step);
        // `stdout_reported` is a high-water mark and a seek does not move it.
        // Guest output lives in the VFS, which a seek puts back as it was at
        // the step reached; a rewind therefore shortens it and the replay
        // regrows it, but what an event client was already told stays told:
        // the replay's output is reported only past the furthest point ever
        // reported, so a rewind then a forward seek never repeats a byte.
        // (A seek forward past the mark reports the output on the way.)
        match result {
            Ok(outcome) => {
                self.record_stop(outcome);
                Ok(())
            }
            Err(error) => {
                if let Some(incomplete) = error.downcast_ref::<TtdSeekIncomplete>() {
                    if let Some(outcome) = incomplete.outcome.clone() {
                        self.record_stop(outcome);
                    } else {
                        self.last_outcome = None;
                        self.record_timeline_stop();
                        self.drain_guest_output();
                    }
                    Err(fission_core::err!(debug, "{incomplete}"))
                } else if let Some(refused) = error.downcast_ref::<TtdSeekRefused>() {
                    if matches!(refused, TtdSeekRefused::HaltedAtTarget { .. }) {
                        // The replay moved the machine and it is halted at
                        // the target: the session is over, as after a run.
                        let outcome = emu.halted_outcome();
                        self.record_stop(outcome);
                    } else if matches!(refused, TtdSeekRefused::HleSettleUnbounded { .. }) {
                        // The run dispatched stubs before it was cut: the
                        // machine moved and no run outcome describes it. Same
                        // bookkeeping as a replay that stopped early.
                        self.last_outcome = None;
                        self.record_timeline_stop();
                        self.drain_guest_output();
                    }
                    // Every other refusal was decided before anything moved:
                    // the machine, and what the session last reported (a
                    // process that already exited stays exited), are as they
                    // were. A seek past the exit is not a stop.
                    Err(fission_core::err!(debug, "seek to step {step}: {error}"))
                } else {
                    self.last_outcome = None;
                    Err(fission_core::err!(debug, "seek to step {step}: {error}"))
                }
            }
        }
    }

    fn single_step(&mut self) -> FissionResult<()> {
        let emu = self.runnable()?;
        // `run_instruction` runs a whole translation block; this used to call
        // it, so a "single step" advanced between one and eight instructions
        // depending on where the block boundaries fell.
        let outcome = emu.step_instruction()?;
        self.record_stop(outcome);
        Ok(())
    }

    /// Step one instruction, except that a call runs to completion.
    ///
    /// A temporary breakpoint on the call's fall-through, the way every
    /// debugger does it, plus the stack-pointer guard that makes it survive
    /// recursion: the same address is reached by the recursive call's own
    /// return, and only the frame that made the call has a stack pointer back
    /// at or above where it started.
    fn step_over(&mut self) -> FissionResult<()> {
        let emu = self.runnable()?;
        let shape = emu
            .instruction_at_pc()
            .map_err(|e| fission_core::err!(debug, "Cannot decode at 0x{:x}: {}", emu.pc, e))?;
        let outcome = if shape.is_call {
            run_past_call(emu, shape)?
        } else {
            emu.step_instruction()?
        };
        let returned = outcome == RunOutcome::Returned;
        self.record_stop(outcome);
        if returned {
            // The call came back to its fall-through: the step the caller
            // asked for is complete. `Returned` has no event of its own
            // (`continue` can end with it too), so without this a step over a
            // call was the one step that reported nothing.
            self.events
                .push_back(crate::debug::types::DebugEvent::SingleStep {
                    thread_id: EMULATED_THREAD_ID,
                });
        }
        Ok(())
    }

    /// Run until the current function returns.
    ///
    /// Stepping, except that every call inside is stepped *over* -- so the
    /// cost is the instruction count of this function's own body, and
    /// everything it calls runs compiled at full speed. That is gdb's
    /// `finish`, and it needs no unwind information, which is the point: there
    /// is none for a stripped binary.
    fn step_out(&mut self) -> FissionResult<()> {
        let emu = self.runnable()?;
        let outcome = step_out_of_frame(emu)?;
        self.record_stop(outcome);
        Ok(())
    }

    fn set_sw_breakpoint(&mut self, address: u64) -> FissionResult<()> {
        let Some(emu) = &mut self.emulator else {
            return Err(fission_core::err!(debug, "Emulator not running"));
        };
        // No int3 to patch in: the run loop compares the program counter
        // directly, which also means the guest cannot see the breakpoint the
        // way it can see a patched byte.
        emu.set_breakpoint(address);
        Ok(())
    }

    fn remove_sw_breakpoint(&mut self, address: u64) -> FissionResult<()> {
        let Some(emu) = &mut self.emulator else {
            return Err(fission_core::err!(debug, "Emulator not running"));
        };
        if !emu.clear_breakpoint(address) {
            return Err(fission_core::err!(
                debug,
                "No breakpoint at 0x{:x}",
                address
            ));
        }
        Ok(())
    }

    /// A watchpoint, which is what a memory breakpoint is here.
    ///
    /// The native backends implement this with guard pages; the emulator sees
    /// every guest access already, so it needs no page tricks and can watch a
    /// single byte without disturbing the rest of its page.
    fn set_memory_breakpoint(
        &mut self,
        address: u64,
        size: usize,
        kind: crate::debug::types::MemoryBpKind,
    ) -> FissionResult<()> {
        use crate::debug::types::MemoryBpKind;
        let Some(emu) = &mut self.emulator else {
            return Err(fission_core::err!(debug, "Emulator not running"));
        };
        let (on_read, on_write) = match kind {
            MemoryBpKind::Read => (true, false),
            MemoryBpKind::Write => (false, true),
            MemoryBpKind::Access => (true, true),
            // Execute is a code breakpoint wearing a memory breakpoint's name;
            // answering it with a data watch would stop on nothing.
            MemoryBpKind::Execute => {
                return Err(fission_core::err!(
                    debug,
                    "Execute memory breakpoints are code breakpoints here -- use a breakpoint at 0x{:x}",
                    address
                ));
            }
        };
        emu.set_watchpoint(address, size as u64, on_read, on_write);
        Ok(())
    }

    fn remove_memory_breakpoint(&mut self, address: u64) -> FissionResult<()> {
        let Some(emu) = &mut self.emulator else {
            return Err(fission_core::err!(debug, "Emulator not running"));
        };
        if emu.clear_watchpoint(address) == 0 {
            return Err(fission_core::err!(
                debug,
                "No memory breakpoint at 0x{:x}",
                address
            ));
        }
        Ok(())
    }

    fn read_memory(&self, address: u64, size: usize) -> FissionResult<Vec<u8>> {
        let Some(emu) = &self.emulator else {
            return Err(fission_core::err!(debug, "Emulator not running"));
        };
        // The emulator's memory is sparse and zero-fills on demand, which is
        // right for execution and a lie to a debugger: an address nothing ever
        // mapped read back as sixteen zero bytes. Ask the page map first, the
        // way `gdb` answers "Cannot access memory at address".
        use fission_emulator::pcode::page_map::AccessKind;
        emu.state
            .page_map
            .check_range(address, size, AccessKind::Read)
            .map_err(|e| {
                fission_core::err!(debug, "Cannot access memory at 0x{:x}: {}", address, e)
            })?;
        // `ram_space()`, not the literal 3: the RAM space index comes from the
        // language, and a hard-coded one is right until it is not. One read of
        // the whole range, not one per byte.
        emu.state
            .read_space_readonly(emu.state.ram_space(), address, size)
            .map_err(|e| fission_core::err!(debug, "Memory read failed at 0x{:x}: {}", address, e))
    }

    fn read_memory_partial(&self, address: u64, size: usize) -> FissionResult<Vec<u8>> {
        if size == 0 {
            return Ok(Vec::new());
        }
        let Some(emu) = &self.emulator else {
            return Err(fission_core::err!(debug, "Emulator not running"));
        };
        use fission_emulator::pcode::page_map::AccessKind;
        let available = emu.state.page_map.readable_extent(address, size);
        if available == 0 {
            emu.state
                .page_map
                .check_range(address, 1, AccessKind::Read)
                .map_err(|e| {
                    fission_core::err!(debug, "Cannot access memory at 0x{:x}: {}", address, e)
                })?;
        }
        emu.state
            .read_space_readonly(emu.state.ram_space(), address, available)
            .map_err(|e| fission_core::err!(debug, "Memory read failed at 0x{:x}: {}", address, e))
    }

    fn read_memory_sparse(
        &self,
        address: u64,
        size: usize,
        options: crate::debug::memory::SparseReadOptions,
    ) -> FissionResult<crate::debug::memory::SparseMemoryCapture> {
        use crate::debug::memory::{
            MemoryGap, MemoryGapReason, MemorySegment, ObservedMemoryRun, SparseMemoryCapture,
        };
        use fission_emulator::pcode::page_map::{AccessKind, PageFault};

        let Some(emu) = &self.emulator else {
            return Err(fission_core::err!(debug, "Emulator not running"));
        };
        let size_u64 = u64::try_from(size)
            .map_err(|_| fission_core::err!(debug, "sparse read size out of range"))?;
        let end = address.checked_add(size_u64).ok_or_else(|| {
            fission_core::err!(
                debug,
                "sparse read range overflows address space at 0x{address:x}"
            )
        })?;
        if options.page_size == 0 {
            return Err(fission_core::err!(
                debug,
                "sparse read page_size must be non-zero"
            ));
        }
        if size == 0 {
            return SparseMemoryCapture::from_segments(address, 0, Vec::new())
                .map_err(|e| fission_core::err!(debug, "{e}"));
        }

        let mut cursor = address;
        let mut observed_total = 0usize;
        let mut segments = Vec::new();
        let ram = emu.state.ram_space();

        while cursor < end {
            if observed_total >= options.max_bytes {
                segments.push(MemorySegment::Gap(MemoryGap {
                    start: cursor,
                    len: end - cursor,
                    reason: MemoryGapReason::Budget,
                }));
                break;
            }
            let remaining_req = usize::try_from(end - cursor).unwrap_or(usize::MAX);
            let remaining_obs = options.max_bytes.saturating_sub(observed_total);

            match emu.state.page_map.check_range(cursor, 1, AccessKind::Read) {
                Ok(()) => {
                    let max_chunk = remaining_req.min(remaining_obs);
                    let readable = emu.state.page_map.readable_extent(cursor, max_chunk);
                    if readable == 0 {
                        segments.push(MemorySegment::Gap(MemoryGap {
                            start: cursor,
                            len: 1,
                            reason: MemoryGapReason::Partial,
                        }));
                        cursor = cursor.saturating_add(1);
                        continue;
                    }
                    let bytes = emu
                        .state
                        .read_space_readonly(ram, cursor, readable)
                        .map_err(|e| {
                            fission_core::err!(debug, "Memory read failed at 0x{cursor:x}: {e}")
                        })?;
                    // An empty or mis-sized transfer would either stall the
                    // cursor or attribute bytes to the wrong addresses.
                    if bytes.len() != readable {
                        return Err(fission_core::err!(
                            debug,
                            "emulator returned {} bytes for a {readable}-byte readable extent at 0x{cursor:x}",
                            bytes.len()
                        ));
                    }
                    observed_total = observed_total.saturating_add(bytes.len());
                    cursor = cursor.saturating_add(bytes.len() as u64);
                    segments.push(MemorySegment::Observed(ObservedMemoryRun {
                        start: cursor - bytes.len() as u64,
                        bytes,
                    }));
                }
                Err(PageFault::NotMapped { .. }) => {
                    let next_mapping = emu
                        .state
                        .page_map
                        .mappings()
                        .iter()
                        .find(|m| m.end > cursor && m.start > cursor)
                        .map(|m| m.start)
                        .unwrap_or(end);
                    let gap_end = next_mapping.min(end);
                    let gap_len = gap_end.saturating_sub(cursor).max(1);
                    segments.push(MemorySegment::Gap(MemoryGap {
                        start: cursor,
                        len: gap_len,
                        reason: MemoryGapReason::Unmapped,
                    }));
                    cursor = cursor.saturating_add(gap_len);
                }
                Err(PageFault::Prot { .. }) => {
                    let mapping_end = emu
                        .state
                        .page_map
                        .mappings()
                        .iter()
                        .find(|m| m.contains(cursor))
                        .map(|m| m.end)
                        .unwrap_or_else(|| cursor.saturating_add(1));
                    let gap_end = mapping_end.min(end);
                    let gap_len = gap_end.saturating_sub(cursor).max(1);
                    segments.push(MemorySegment::Gap(MemoryGap {
                        start: cursor,
                        len: gap_len,
                        reason: MemoryGapReason::Denied,
                    }));
                    cursor = cursor.saturating_add(gap_len);
                }
            }
        }

        // A producer bug must surface as an error, never as a capture whose
        // coverage metadata overstates what was observed.
        SparseMemoryCapture::from_segments(address, size_u64, segments)
            .map_err(|e| fission_core::err!(debug, "sparse read at 0x{address:x}: {e}"))
    }

    fn write_memory(&mut self, address: u64, data: &[u8]) -> FissionResult<()> {
        let Some(emu) = &mut self.emulator else {
            return Err(fission_core::err!(debug, "Emulator not running"));
        };
        let ram = emu.state.ram_space();
        // The failure was discarded here, so a write to an unmapped address
        // reported success and the caller went on believing it had landed.
        emu.state.write_space(ram, address, data).map_err(|e| {
            fission_core::err!(debug, "Memory write failed at 0x{:x}: {}", address, e)
        })?;
        // Self-modifying code, and a debugger patching an instruction, are the
        // same thing to the block cache: what it compiled is no longer what is
        // there.
        emu.invalidate_translations(address, data.len());
        // The recorded future is the unchanged machine's, and the snapshot a
        // seek back replays from predates the write: record the changed
        // machine at this step.
        emu.ttd_commit_hand_change();
        Ok(())
    }

    fn set_registers(&mut self, thread_id: u32, regs: &RegisterState) -> FissionResult<()> {
        check_thread(thread_id)?;
        let Some(emu) = &mut self.emulator else {
            return Err(fission_core::err!(debug, "Emulator not running"));
        };
        // Validate every entry (including wide vector registers, exact byte
        // widths, overlapping aliases, and PC coherence) before mutating any
        // machine state, so an invalid batch cannot leave partial writes or a
        // stale TTD future behind.
        let planned = plan_register_writes(emu, regs)?;
        for write in planned.writes {
            if let Err(err) = emu
                .state
                .write_space(write.space_id, write.offset, &write.bytes)
            {
                emu.ttd_commit_hand_change();
                return Err(fission_core::err!(
                    debug,
                    "Cannot write {}: {}",
                    write.name,
                    err
                ));
            }
        }
        emu.pc = planned.pc;
        emu.ttd_commit_hand_change();
        Ok(())
    }

    fn fetch_registers(&mut self, thread_id: u32) -> FissionResult<RegisterState> {
        check_thread(thread_id)?;
        let Some(emu) = &mut self.emulator else {
            return Err(fission_core::err!(debug, "Emulator not running"));
        };
        // The emulator's own answer, so a front end sees the registers the
        // machine actually has. Naming the x86-64 sixteen here reported
        // sixteen zeroes for every aarch64, ARM and MIPS image.
        //
        // The *debugger's* view: the general-purpose registers, the stack
        // pointer and the program counter. `register_state` records every
        // register the language defines because a TTD snapshot must restore
        // them all, and a register dump of five hundred mostly-zero entries
        // is not a register dump.
        Ok(emu.debug_register_state())
    }

    fn launch(&mut self, path: &str, args: &[String]) -> FissionResult<u32> {
        let binary = fission_loader::loader::LoadedBinary::from_file(path)
            .map_err(|e| fission_core::err!(debug, "Loader error: {}", e))?;
        self.launch_loaded(binary, args)
    }

    fn get_state(&self) -> crate::debug::types::DebugState {
        let mut state = crate::debug::types::DebugState::default();
        if self.emulator.is_some() {
            state.attached_pid = Some(EMULATED_PID);
            state.main_thread_id = Some(EMULATED_THREAD_ID);
            // The machine ran to the end of the program; there is nothing
            // left to step or resume, and reporting `Suspended` made a
            // finished run look like one waiting at a breakpoint.
            state.status = if self.has_finished() {
                crate::debug::types::DebugStatus::Terminated
            } else {
                crate::debug::types::DebugStatus::Suspended
            };

            // Add a single dummy thread
            state.threads.insert(
                EMULATED_THREAD_ID,
                crate::debug::types::ThreadInfo {
                    thread_id: EMULATED_THREAD_ID,
                    start_address: self.start_address.unwrap_or(0),
                    suspended: true,
                    is_main: true,
                },
            );
        }
        state
    }
}

/// Resume until a call made at `shape` comes back to its fall-through.
///
/// The stack-pointer guard is what makes this right under recursion: the
/// fall-through address is also where a recursive call returns to, and only
/// the frame that made the outermost call is back at the stack pointer it had.
///
/// Reports `Returned` when its own temporary breakpoint did its job, and
/// `HitBreakpoint` only when the address was one the caller had set -- a
/// distinction `step_out` needs, since it calls this once per call
/// instruction and has to tell "the call came back" from "stop, the user
/// wanted to see this".
fn run_past_call(emu: &mut Emulator, shape: InstructionShape) -> FissionResult<RunOutcome> {
    let target = shape.fall_through();
    let sp_name = emu.arch.sp_reg;
    let sp_before = emu.read_register_u64(sp_name).unwrap_or(0);
    let user_breakpoint = emu.breakpoints().any(|address| address == target);
    if !user_breakpoint {
        emu.set_breakpoint(target);
    }

    let outcome = loop {
        let outcome = match emu.resume() {
            Ok(outcome) => outcome,
            // The run failed (the callee is not mapped, an instruction does
            // not decode). The temporary breakpoint is still this function's
            // to take back: left behind, it stops a later `continue` at an
            // address nobody asked for.
            Err(error) => break Err(error),
        };
        if outcome != RunOutcome::HitBreakpoint(target) {
            break Ok(outcome);
        }
        let sp_now = emu.read_register_u64(sp_name).unwrap_or(0);
        if sp_now >= sp_before {
            break Ok(if user_breakpoint {
                outcome
            } else {
                RunOutcome::Returned
            });
        }
        // A deeper frame returning to the same address: keep going.
    };

    if !user_breakpoint {
        emu.clear_breakpoint(target);
    }
    Ok(outcome?)
}

/// Run until the current function returns.
///
/// Stepping, except that every call inside is stepped *over* -- so the cost is
/// the instruction count of this function's own body, and everything it calls
/// runs compiled at full speed. That is gdb's `finish`, and it needs no unwind
/// information, which is the point: a stripped binary has none.
fn step_out_of_frame(emu: &mut Emulator) -> FissionResult<RunOutcome> {
    // A bound, because a function that never returns would otherwise hang the
    // front end with no way to tell whether it was working.
    const MAX_STEPS: u64 = 5_000_000;
    for _ in 0..MAX_STEPS {
        let shape = emu
            .instruction_at_pc()
            .map_err(|e| fission_core::err!(debug, "Cannot decode at 0x{:x}: {}", emu.pc, e))?;
        let outcome = if shape.is_call {
            run_past_call(emu, shape)?
        } else {
            emu.step_instruction()?
        };
        // Anything else means the machine stopped for a reason the caller has
        // to see: a breakpoint inside the function, the process exiting, the
        // budget running out.
        if !matches!(outcome, RunOutcome::Stepped | RunOutcome::Returned) {
            return Ok(outcome);
        }
        if shape.is_return {
            return Ok(outcome);
        }
    }
    Err(fission_core::err!(
        debug,
        "step_out gave up after {} instructions without returning",
        MAX_STEPS
    ))
}

struct PlannedRegisterWrite {
    name: String,
    space_id: u64,
    offset: u64,
    bytes: Vec<u8>,
}

struct PlannedRegisterBatch {
    writes: Vec<PlannedRegisterWrite>,
    pc: u64,
}

fn resolve_register_slot(emu: &Emulator, name: &str) -> Option<(u64, u64, u32)> {
    emu.register_map
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .map(|(_, &slot)| slot)
}

fn fits_unsigned_byte_width(val: u64, size: u32) -> bool {
    size >= 8 || (val >> (size * 8)) == 0
}

fn encode_register_bytes(name: &str, value: &RegisterValue, size: u32) -> FissionResult<Vec<u8>> {
    match value {
        RegisterValue::Word(val) => {
            if size > 8 {
                return Err(fission_core::err!(
                    debug,
                    "Cannot write {}: register is {} bytes wide; pass exact bytes via RegisterState::set_bytes",
                    name,
                    size
                ));
            }
            if !fits_unsigned_byte_width(*val, size) {
                return Err(fission_core::err!(
                    debug,
                    "Cannot write {}: value 0x{:x} exceeds {}-byte width",
                    name,
                    val,
                    size
                ));
            }
            Ok(val.to_le_bytes()[..size as usize].to_vec())
        }
        RegisterValue::Wide(raw) => {
            if raw.len() != size as usize {
                return Err(fission_core::err!(
                    debug,
                    "Cannot write {}: expected {} bytes, got {} bytes",
                    name,
                    size,
                    raw.len()
                ));
            }
            Ok(raw.to_vec())
        }
    }
}

fn plan_register_writes(
    emu: &Emulator,
    regs: &RegisterState,
) -> FissionResult<PlannedRegisterBatch> {
    let pc_slot = resolve_register_slot(emu, emu.arch.pc_reg);
    let pc_width = pc_slot
        .map(|(_, _, size)| size)
        .unwrap_or(u32::from(emu.arch.pointer_size));
    if !fits_unsigned_byte_width(regs.pc, pc_width) {
        return Err(fission_core::err!(
            debug,
            "Cannot write registers: pc 0x{:x} exceeds {}-byte width",
            regs.pc,
            pc_width
        ));
    }

    let ram_space = emu.state.ram_space();
    let mut planned_bytes: HashMap<(u64, u64), (u8, String)> = HashMap::new();
    let mut writes = Vec::with_capacity(regs.len() + 1);

    for (name, value) in regs.iter_all() {
        let (space_id, offset, size) = resolve_register_slot(emu, name).ok_or_else(|| {
            fission_core::err!(debug, "Cannot write {}: register not found", name)
        })?;
        if size == 0
            || space_id == 0
            || space_id == ram_space
            || offset.checked_add(u64::from(size)).is_none()
        {
            return Err(fission_core::err!(
                debug,
                "Cannot write {}: invalid register slot (space={}, offset=0x{:x}, size={})",
                name,
                space_id,
                offset,
                size
            ));
        }

        let bytes = encode_register_bytes(name, value, size)?;
        for (i, &b) in bytes.iter().enumerate() {
            let key = (space_id, offset + i as u64);
            if let Some((existing_byte, existing_name)) = planned_bytes.get(&key) {
                if *existing_byte != b {
                    return Err(fission_core::err!(
                        debug,
                        "Cannot write {}: byte at offset 0x{:x} (0x{:02x}) conflicts with {} (0x{:02x})",
                        name,
                        key.1,
                        b,
                        existing_name,
                        existing_byte
                    ));
                }
            } else {
                planned_bytes.insert(key, (b, name.to_string()));
            }
        }

        writes.push(PlannedRegisterWrite {
            name: name.to_string(),
            space_id,
            offset,
            bytes,
        });
    }

    // A raw snapshot's named PC is part of the captured register storage.
    // Its separate PC field selects where execution resumes.
    let target_pc = if regs.has_raw_pc_register() {
        regs.pc
    } else {
        reconcile_pc_write(
            emu,
            regs.pc,
            pc_slot,
            ram_space,
            &planned_bytes,
            &mut writes,
        )?
    };
    Ok(PlannedRegisterBatch {
        writes,
        pc: target_pc,
    })
}

fn reconcile_pc_write(
    emu: &Emulator,
    requested_pc: u64,
    pc_slot: Option<(u64, u64, u32)>,
    ram_space: u64,
    planned_bytes: &HashMap<(u64, u64), (u8, String)>,
    writes: &mut Vec<PlannedRegisterWrite>,
) -> FissionResult<u64> {
    let Some((pc_space, pc_offset, pc_size)) = pc_slot else {
        return Ok(requested_pc);
    };
    if !(1..=8).contains(&pc_size)
        || pc_space == 0
        || pc_space == ram_space
        || pc_offset.checked_add(u64::from(pc_size)).is_none()
    {
        return Ok(requested_pc);
    }

    let pc_len = pc_size as usize;
    let covered = (0..pc_len)
        .filter(|&i| planned_bytes.contains_key(&(pc_space, pc_offset + i as u64)))
        .count();

    if covered == 0 {
        writes.push(PlannedRegisterWrite {
            name: emu.arch.pc_reg.to_string(),
            space_id: pc_space,
            offset: pc_offset,
            bytes: requested_pc.to_le_bytes()[..pc_len].to_vec(),
        });
        return Ok(requested_pc);
    }

    if covered == pc_len {
        let mut buf = [0u8; 8];
        for (i, slot) in buf.iter_mut().enumerate().take(pc_len) {
            *slot = planned_bytes[&(pc_space, pc_offset + i as u64)].0;
        }
        let named_pc = u64::from_le_bytes(buf);
        if named_pc == requested_pc {
            return Ok(requested_pc);
        }
        if requested_pc == emu.pc {
            return Ok(named_pc);
        }
        if named_pc == emu.pc {
            writes.push(PlannedRegisterWrite {
                name: emu.arch.pc_reg.to_string(),
                space_id: pc_space,
                offset: pc_offset,
                bytes: requested_pc.to_le_bytes()[..pc_len].to_vec(),
            });
            return Ok(requested_pc);
        }
        return Err(fission_core::err!(
            debug,
            "Cannot write registers: conflicting PC values (pc=0x{:x} vs {}=0x{:x})",
            requested_pc,
            emu.arch.pc_reg,
            named_pc
        ));
    }

    let pc_bytes = requested_pc.to_le_bytes();
    for (i, &expected_byte) in pc_bytes.iter().enumerate().take(pc_len) {
        if let Some((actual_byte, existing_name)) =
            planned_bytes.get(&(pc_space, pc_offset + i as u64))
            && *actual_byte != expected_byte
        {
            return Err(fission_core::err!(
                debug,
                "Cannot write registers: partial PC alias {} conflicts with RegisterState.pc (0x{:x})",
                existing_name,
                requested_pc
            ));
        }
    }
    writes.push(PlannedRegisterWrite {
        name: emu.arch.pc_reg.to_string(),
        space_id: pc_space,
        offset: pc_offset,
        bytes: pc_bytes[..pc_len].to_vec(),
    });
    Ok(requested_pc)
}

#[cfg(test)]
mod hand_change_replay_tests {
    use super::*;

    /// `sum_bytes(const u8 *buf, size_t n)` in the checked-in fixture: the
    /// entry, an instruction two in, and `_start` (a self-loop) to return to.
    const SUM_BYTES: u64 = 0x201470;
    const AFTER_ZERO_TEST: u64 = 0x201475;
    const START: u64 = 0x201690;
    const BUFFER: u64 = 0x7fff_ffff_ec00;

    /// Launch the fixture recording, then set up `sum_bytes(BUFFER, 5)` by
    /// hand, as a debugger user does: the bytes, a return address, the
    /// argument registers and the program counter.
    fn called_by_hand() -> Option<EmulatorBackend> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-dir/fixtures/ground_truth_fixture.elf");
        let bytes = std::fs::read(&path).ok()?;
        let binary =
            fission_loader::loader::LoadedBinary::from_bytes(bytes, path.display().to_string())
                .expect("load fixture");
        let mut backend = EmulatorBackend::new();
        backend.set_ttd_recording(64);
        backend.launch_loaded(binary, &[]).expect("launch fixture");
        let thread = EMULATED_THREAD_ID;
        let mut regs = backend.fetch_registers(thread).unwrap();
        let sp = regs.get("RSP").unwrap() - 8;
        backend.write_memory(BUFFER, &[1, 2, 3, 4, 5]).unwrap();
        backend.write_memory(sp, &START.to_le_bytes()).unwrap();
        regs.set("RSP", sp);
        regs.set("RDI", BUFFER);
        regs.set("RSI", 5);
        regs.set("RIP", SUM_BYTES);
        backend.set_registers(thread, &regs).unwrap();
        Some(backend)
    }

    #[test]
    fn an_incomplete_seek_keeps_the_real_stop_reason() {
        let Some(mut backend) = called_by_hand() else {
            return;
        };
        let reached = backend.execution_step().expect("execution step");
        let target = reached + 100;
        backend
            .emulator
            .as_mut()
            .expect("launched emulator")
            .deadline = Some(std::time::Instant::now() - std::time::Duration::from_secs(1));

        let error = backend
            .seek_step(target)
            .expect_err("expired seek succeeded");

        assert!(
            error
                .to_string()
                .contains(&format!("requested step {target}"))
        );
        assert!(
            error
                .to_string()
                .contains(&format!("reached step {reached}"))
        );
        assert_eq!(backend.execution_step(), Some(reached));
        assert_eq!(backend.last_outcome(), Some(&RunOutcome::Interrupted));
    }

    /// A step back replays from the machine the debugger made, not from the
    /// launch snapshot taken before it: the program counter returns to where
    /// the step started, the arguments are still in place, and the call
    /// still computes 1+2+3+4+5.
    #[test]
    fn stepping_back_after_a_hand_made_call_replays_the_changed_machine() {
        let Some(mut backend) = called_by_hand() else {
            return;
        };
        let thread = EMULATED_THREAD_ID;
        backend.set_sw_breakpoint(AFTER_ZERO_TEST).unwrap();
        backend.continue_execution().unwrap();
        assert_eq!(backend.fetch_registers(thread).unwrap().pc, AFTER_ZERO_TEST);
        let at_breakpoint = backend.execution_step().unwrap();

        backend.single_step().unwrap();
        backend.seek_step(at_breakpoint).unwrap();
        let regs = backend.fetch_registers(thread).unwrap();
        assert_eq!(
            regs.pc, AFTER_ZERO_TEST,
            "step back left the hand-made call"
        );
        assert_eq!(regs.get("RDI"), Some(BUFFER));
        assert_eq!(backend.read_memory(BUFFER, 5).unwrap(), vec![1, 2, 3, 4, 5]);

        backend.remove_sw_breakpoint(AFTER_ZERO_TEST).unwrap();
        backend.set_sw_breakpoint(START).unwrap();
        backend.continue_execution().unwrap();
        let regs = backend.fetch_registers(thread).unwrap();
        assert_eq!(regs.pc, START);
        assert_eq!(regs.get("RAX"), Some(15));
    }

    /// Going back past the change undoes it: before the step the debugger
    /// changed the machine at, the memory it wrote holds what it held.
    #[test]
    fn seeking_before_a_hand_change_undoes_it() {
        let Some(mut backend) = called_by_hand() else {
            return;
        };
        backend.single_step().unwrap();
        backend.write_memory(BUFFER, &[9]).unwrap();
        backend.single_step().unwrap();
        backend.seek_step(1).unwrap();
        assert_eq!(backend.read_memory(BUFFER, 1).unwrap(), vec![9]);
        backend.seek_step(0).unwrap();
        assert_eq!(backend.read_memory(BUFFER, 1).unwrap(), vec![1]);
    }

    #[test]
    fn thread_start_address_stays_the_launch_entry_across_steps() {
        let Some(mut backend) = called_by_hand() else {
            return;
        };
        let initial = backend
            .get_state()
            .threads
            .get(&EMULATED_THREAD_ID)
            .expect("main thread")
            .start_address;
        assert_eq!(initial, START, "start_address must be the launch entry");
        backend.single_step().expect("step");
        let after_step = backend
            .get_state()
            .threads
            .get(&EMULATED_THREAD_ID)
            .expect("main thread")
            .start_address;
        assert_eq!(after_step, START, "start_address must not follow PC");
    }
}

#[cfg(test)]
mod stdout_cursor_tests {
    use super::*;
    use crate::debug::types::DebugEvent;

    fn printf_backend() -> Option<EmulatorBackend> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-emulator/fixtures/x64_static_printf_malloc.elf");
        let bytes = std::fs::read(&path).ok()?;
        let binary =
            fission_loader::loader::LoadedBinary::from_bytes(bytes, path.display().to_string())
                .expect("load fixture");
        let mut backend = EmulatorBackend::new();
        backend.set_ttd_recording(50);
        backend.launch_loaded(binary, &[]).expect("launch fixture");
        Some(backend)
    }

    /// Every guest-output event queued so far, in order.
    fn reported_output(backend: &mut EmulatorBackend) -> String {
        let mut out = String::new();
        while let Some(event) = backend.poll_event(0).expect("poll") {
            if let DebugEvent::OutputString { message } = event {
                out.push_str(&message);
            }
        }
        out
    }

    /// The reported-output cursor is a high-water mark. A seek back puts the
    /// guest's stdout back as it was at that step, but what an event client
    /// was already told stays told: the replay writes the same bytes again
    /// and none of them is reported a second time, whether the machine is
    /// continued or sought forward.
    #[test]
    fn a_rewind_then_forward_never_reports_output_twice() {
        let Some(mut backend) = printf_backend() else {
            return;
        };
        backend.continue_execution().expect("run to exit");
        let end = backend.execution_step().expect("a step");
        assert!(end > 500, "the program exits before the rewind target");
        assert_eq!(reported_output(&mut backend), "msg=hello n=5\n");
        let high_water = backend.stdout_reported;
        assert_eq!(high_water, "msg=hello n=5\n".len());

        backend.seek_step(500).expect("seek back");
        assert_eq!(
            reported_output(&mut backend),
            "",
            "a rewind reported output that had not been written yet"
        );
        assert_eq!(
            backend.stdout_reported, high_water,
            "the rewind lowered the high-water mark"
        );

        backend.continue_execution().expect("replay to exit");
        assert_eq!(
            reported_output(&mut backend),
            "",
            "the replayed output was reported a second time"
        );

        backend.seek_step(500).expect("seek back again");
        backend.seek_step(end).expect("seek forward past the write");
        assert_eq!(
            reported_output(&mut backend),
            "",
            "a rewind then a forward seek reported output again"
        );
        assert_eq!(backend.stdout_reported, high_water);
    }

    /// A seek forward leaves the cursor where it was, so the output on the
    /// way to the target is reported rather than skipped.
    ///
    /// The target is the exit step a first run reaches, not a fixed number.
    /// The exit step differs between hosts: Windows CI halted at step 5482,
    /// short of the fixed 5500 these tests used to seek to. The guest's
    /// argv[0] is the fixture's host path, the likeliest reason.
    #[test]
    fn a_seek_forward_reports_the_output_it_passes() {
        let Some(mut first) = printf_backend() else {
            return;
        };
        first.continue_execution().expect("run to exit");
        let end = first.execution_step().expect("a step");
        let mut backend = printf_backend().expect("fixture loaded once already");
        assert_eq!(reported_output(&mut backend), "");
        backend.seek_step(end).expect("seek forward");
        assert_eq!(reported_output(&mut backend), "msg=hello n=5\n");
    }

    /// A program that exited stays exited, whatever a seek does. A seek
    /// refused before anything moved (past the exit) must not un-finish the
    /// session -- the next `continue` would run code the program never
    /// reached -- and a seek that lands on the exit step is the exit, not a
    /// running machine.
    #[test]
    fn a_refused_seek_past_the_exit_leaves_the_session_finished() {
        let Some(mut backend) = printf_backend() else {
            return;
        };
        backend.continue_execution().expect("run to exit");
        let end = backend.execution_step().expect("a step");
        assert!(backend.has_finished());

        let error = backend.seek_step(end + 10).expect_err("past the exit");
        assert!(
            format!("{error}").contains("past the step where the guest halted"),
            "{error}"
        );
        assert!(
            backend.has_finished(),
            "a refused seek un-finished the session"
        );
        assert_eq!(backend.execution_step(), Some(end), "nothing moved");
        backend
            .continue_execution()
            .expect_err("the program has stopped for good");

        // Back, then onto the exit step itself: the exit again, not Stepped.
        backend.seek_step(500).expect("seek back");
        assert!(!backend.has_finished(), "step 500 is before the exit");
        backend.seek_step(end).expect("seek to the exit step");
        assert!(
            backend.has_finished(),
            "a seek onto the exit reported a running machine (outcome {:?})",
            backend.last_outcome
        );
        backend
            .continue_execution()
            .expect_err("the exit is still final after a seek onto it");
        backend
            .single_step()
            .expect_err("so is a step: no code after the exit runs");
    }

    /// A seek cut inside a chain of HLE stubs has moved the machine and no run
    /// outcome describes it: the session reports no stop, as after a replay
    /// that stopped early, and does not keep an earlier one (`Stepped`) that
    /// is no longer true.
    #[test]
    fn a_seek_cut_in_a_stub_chain_reports_no_stop() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-emulator/fixtures/win_x64_exit.exe");
        let Ok(bytes) = std::fs::read(&path) else {
            return;
        };
        let launch = || {
            let binary = fission_loader::loader::LoadedBinary::from_bytes(
                bytes.clone(),
                path.display().to_string(),
            )
            .expect("load fixture");
            let mut backend = EmulatorBackend::new();
            backend.set_ttd_recording(50);
            backend.launch_loaded(binary, &[]).expect("launch fixture");
            backend
        };
        // The step at which the guest first stands on an HLE stub.
        let mut probe = launch();
        let stub_step = loop {
            let emu = probe.emulator.as_ref().expect("emulator");
            if emu.pc >= 0xFFFF_FFF0_0000_0000 {
                break emu.inst_count;
            }
            assert!(emu.inst_count < 5_000, "the guest never reached a stub");
            probe.single_step().expect("step");
        };

        let mut backend = launch();
        backend.single_step().expect("one step");
        assert!(
            backend.last_outcome.is_some(),
            "premise: a stop is on record"
        );
        backend
            .emulator
            .as_mut()
            .expect("emulator")
            .seek_settle_dispatch_limit = 0;
        let error = backend
            .seek_step(stub_step)
            .expect_err("the stub does not settle within a bound of none");
        assert!(format!("{error}").contains("HLE stubs in a row"), "{error}");
        assert_eq!(
            backend.last_outcome, None,
            "the machine moved; the earlier stop no longer describes it"
        );
        assert!(!backend.has_finished());
    }

    /// A seek that replays onto the halt with no snapshot of the halted
    /// machine is refused (`HaltedAtTarget`) but the machine did move and it
    /// is halted: the session reports the exit, as after a run, and a
    /// continue is refused.
    #[test]
    fn a_replayed_halt_without_its_snapshot_finishes_the_session() {
        let Some(mut backend) = printf_backend() else {
            return;
        };
        backend.continue_execution().expect("run to exit");
        let end = backend.execution_step().expect("a step");
        backend.seek_step(2000).expect("seek back");
        assert!(!backend.has_finished(), "step 2000 is before the exit");
        // The halt snapshot is the only one past the last interval boundary.
        let dropped = backend
            .emulator
            .as_mut()
            .expect("emulator")
            .ttd
            .truncate_after(end - 1);
        assert!(dropped >= 1, "no snapshot was held at the halt");

        let error = backend
            .seek_step(end)
            .expect_err("a halt cannot be replayed exactly");
        assert!(
            format!("{error}").contains("no snapshot holds the halted machine"),
            "{error}"
        );
        assert!(
            backend.has_finished(),
            "the replay halted the machine but the session still looks live (outcome {:?})",
            backend.last_outcome
        );
        assert_eq!(
            backend.execution_step(),
            Some(end),
            "the replay reached the halt"
        );
        backend
            .continue_execution()
            .expect_err("the program has stopped for good");
    }
}

#[cfg(test)]
mod command_line_tests {
    use super::windows_command_line;

    #[test]
    fn the_program_alone_is_the_command_line() {
        assert_eq!(windows_command_line("C:\\a.exe", &[]), "C:\\a.exe");
    }

    #[test]
    fn plain_arguments_follow_separated_by_spaces() {
        let args = vec!["-v".to_string(), "file.txt".to_string()];
        assert_eq!(windows_command_line("a.exe", &args), "a.exe -v file.txt");
    }

    #[test]
    fn arguments_with_whitespace_or_quotes_or_nothing_are_quoted() {
        let args = vec![
            "two words".to_string(),
            "say \"hi\"".to_string(),
            String::new(),
        ];
        assert_eq!(
            windows_command_line("a.exe", &args),
            "a.exe \"two words\" \"say \\\"hi\\\"\" \"\""
        );
    }
}

#[cfg(test)]
mod guest_kind_tests {
    use super::{GuestKind, guest_kind};

    #[test]
    fn pe_and_elf_images_have_a_loader() {
        assert_eq!(guest_kind("PE").unwrap(), GuestKind::Pe);
        assert_eq!(guest_kind("ELF").unwrap(), GuestKind::Elf);
        assert_eq!(guest_kind("ELF64").unwrap(), GuestKind::Elf);
    }

    #[test]
    fn a_format_with_no_loader_is_refused_not_loaded_as_elf() {
        for format in ["Mach-O", "COFF", "Raw", ""] {
            let error = guest_kind(format).expect_err(format);
            assert!(
                error.to_string().contains("cannot be emulated"),
                "{format}: {error}"
            );
        }
    }
}
