//! One invocation, one live machine, a list of commands, structured output.
//!
//! Every other `debug` subcommand builds a session, attaches to a pid, does
//! one thing and exits. That works because the OS keeps a native process alive
//! between invocations -- and it cannot work for the emulator, whose machine
//! exists only inside the command that launched it. `debug --emulator bp
//! 0x401000` followed by `debug --emulator continue` is two different programs,
//! each at its entry point, and the second has never heard of the breakpoint.
//!
//! So the session is the command. The vocabulary is the same one the
//! subcommands use -- the strings are parsed by the same clap definitions, so
//! there is one spelling of `bp` and one of `read --size`, not two that can
//! drift.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};

use super::debug_provider::{ProviderChoice, ProviderRecord};
use crate::cli::args::{DebugCommand, DebugSessionArgs, MemoryBpKindArg};
use fission_debug_native::PlatformDebugger;
use fission_dynamic::debug::traits::ExecutionBackend;
use fission_dynamic::debug::types as debug_types_alias;
use fission_dynamic::debug::types::{DebugStatus, MemoryBpKind};
use fission_dynamic::debug::{DebugSession, DebugSessionBuilder};

/// A session over the emulator or this host's live debugger: the one place the
/// CLI names the live debugger.
pub(super) fn session_builder(emulator: bool) -> DebugSessionBuilder {
    if emulator {
        DebugSession::emulator()
    } else {
        DebugSession::with_backend(Box::new(PlatformDebugger::default()))
    }
}

/// Split a command line on whitespace, honouring double quotes.
///
/// Enough for this vocabulary: the only argument that can carry a space is a
/// hex byte string, and `write 0x1000 "CC 90"` should mean what it looks like.
fn split_command(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut any = false;
    for c in line.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any {
                    out.push(std::mem::take(&mut current));
                    any = false;
                }
            }
            c => {
                current.push(c);
                any = true;
            }
        }
    }
    if any {
        out.push(current);
    }
    out
}

/// The commands to run, from `-c` flags then `--script`, in that order.
fn collect_commands(args: &DebugSessionArgs) -> Result<Vec<String>> {
    let mut commands = args.commands.clone();
    if let Some(script) = &args.script {
        let text = if script == "-" {
            std::io::read_to_string(std::io::stdin())
                .context("read commands from standard input")?
        } else {
            std::fs::read_to_string(script)
                .map_err(crate::cli::contract::mark_input_read_error)
                .with_context(|| format!("read commands from {script}"))?
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            commands.push(line.to_string());
        }
    }
    if commands.is_empty() && args.rhai.is_none() {
        bail!("no commands: pass at least one -c/--command, --script, or --rhai");
    }
    Ok(commands)
}

/// A command line holding one of the `debug` subcommands and nothing else.
///
/// The point of routing through clap rather than hand-parsing is that the
/// session's vocabulary *is* the CLI's: one spelling of `bp`, one of
/// `read --size`, one hex parser, and no second definition to drift.
#[derive(clap::Parser, Debug)]
#[command(no_binary_name = true, disable_help_flag = true)]
struct SessionCommandLine {
    #[command(subcommand)]
    command: DebugCommand,
}

fn parse_command(line: &str) -> Result<DebugCommand> {
    let words = split_command(line);
    if words.is_empty() {
        bail!("empty command");
    }
    let parsed = <SessionCommandLine as clap::Parser>::try_parse_from(words)
        .map_err(|e| anyhow::anyhow!("{}", e.render()))
        .with_context(|| format!("in command {line:?}"))?;
    Ok(parsed.command)
}

pub(super) use fission_dynamic::debug::session_json::event_json;
use fission_dynamic::debug::session_json::{active_thread, registers_json, session_state_json};
use fission_provider::printable;

/// [`fission_dynamic::debug::session_json::execution_progress`], as an
/// `anyhow` result like every other command here.
fn execution_progress(
    backend: &mut dyn ExecutionBackend,
    thread_id: u32,
    action: &str,
) -> Result<Value> {
    Ok(fission_dynamic::debug::session_json::execution_progress(
        backend, thread_id, action,
    )?)
}

/// Run one command against the live session.
///
/// Commands that only make sense against an OS process -- attaching to a pid,
/// listing loaded modules, allocating memory in a foreign address space -- are
/// refused by name rather than silently doing nothing.
fn execute(
    backend: &mut dyn ExecutionBackend,
    thread_id: u32,
    command: DebugCommand,
) -> Result<Value> {
    let thread_id = active_thread(backend, thread_id);
    let value = match command {
        DebugCommand::Capabilities(_) => serde_json::to_value(backend.capabilities())?,
        DebugCommand::Bp(a) => {
            backend.set_sw_breakpoint(a.addr)?;
            json!({ "action": "set_breakpoint", "address": format!("0x{:x}", a.addr) })
        }
        DebugCommand::RmBp(a) => {
            backend.remove_sw_breakpoint(a.addr)?;
            json!({ "action": "remove_breakpoint", "address": format!("0x{:x}", a.addr) })
        }
        DebugCommand::MemBp(a) => {
            let kind = match a.kind {
                MemoryBpKindArg::Read => MemoryBpKind::Read,
                MemoryBpKindArg::Write => MemoryBpKind::Write,
                MemoryBpKindArg::Execute => MemoryBpKind::Execute,
                MemoryBpKindArg::Access => MemoryBpKind::Access,
            };
            backend.set_memory_breakpoint(a.addr, a.size, kind)?;
            fission_dynamic::debug::session_json::memory_breakpoint_json(a.addr, a.size, kind)
        }
        DebugCommand::RmMemBp(a) => {
            backend.remove_memory_breakpoint(a.addr)?;
            fission_dynamic::debug::session_json::remove_memory_breakpoint_json(a.addr)
        }
        DebugCommand::Continue => {
            backend.continue_execution()?;
            execution_progress(backend, thread_id, "continue")?
        }
        DebugCommand::Step => {
            backend.single_step()?;
            execution_progress(backend, thread_id, "step")?
        }
        DebugCommand::StepOver => {
            backend.step_over()?;
            execution_progress(backend, thread_id, "step_over")?
        }
        DebugCommand::StepOut => {
            backend.step_out()?;
            execution_progress(backend, thread_id, "step_out")?
        }
        DebugCommand::BackStep => {
            let now = backend
                .execution_step()
                .ok_or_else(|| anyhow::anyhow!("this backend does not count execution steps"))?;
            if now == 0 {
                bail!("already at the first instruction; there is no step before it");
            }
            backend.seek_step(now - 1)?;
            execution_progress(backend, thread_id, "back_step")?
        }
        DebugCommand::Backtrace(_) => {
            fission_dynamic::debug::session_json::backtrace_payload(backend)?
        }
        DebugCommand::Output(_) => fission_dynamic::debug::session_json::output_payload(backend)?,
        DebugCommand::Maps(_) => fission_dynamic::debug::session_json::maps_payload(backend)?,
        DebugCommand::ReverseContinue(_) => {
            let outcome = backend.reverse_continue()?;
            fission_dynamic::debug::session_json::reverse_continue_json(
                backend, thread_id, &outcome,
            )?
        }
        DebugCommand::Seek(a) => {
            backend.seek_step(a.step)?;
            execution_progress(backend, thread_id, "seek")?
        }
        DebugCommand::Regs => {
            let regs = backend.fetch_registers(thread_id)?;
            json!({ "action": "regs", "registers": registers_json(&regs) })
        }
        DebugCommand::SetReg(a) => {
            let mut regs = backend.fetch_registers(thread_id)?;
            if regs.get(&a.name).is_none() {
                bail!("this machine has no register {}", a.name);
            }
            regs.set(&a.name, a.value);
            backend.set_registers(thread_id, &regs)?;
            json!({ "action": "set_reg", "name": a.name, "value": format!("0x{:x}", a.value) })
        }
        DebugCommand::Read(a) => {
            fission_dynamic::debug::session_json::read_payload(backend, a.addr, a.size, a.partial)?
        }
        DebugCommand::Write(a) => {
            let bytes = super::debug::hex_bytes_from_str(&a.data)?;
            backend.write_memory(a.addr, &bytes)?;
            json!({
                "action": "write",
                "address": format!("0x{:x}", a.addr),
                "size": bytes.len(),
            })
        }
        DebugCommand::StackPeek(a) => {
            let value = backend.stack_peek(a.offset)?;
            json!({ "action": "stack_peek", "offset": a.offset, "value": format!("0x{value:x}") })
        }
        DebugCommand::Event(args) => match backend.poll_event(args.timeout_ms)? {
            Some(event) => json!({ "action": "event", "event": event_json(&event) }),
            None => json!({
                "action": "event",
                "event": Value::Null,
                "timeout_ms": args.timeout_ms,
            }),
        },
        DebugCommand::Modules(_) => serde_json::to_value(backend.list_modules()?)?,
        DebugCommand::Threads => {
            let state = backend.get_state();
            let threads: Vec<Value> = state
                .threads
                .values()
                .map(|t| {
                    json!({
                        "thread_id": t.thread_id,
                        "start_address": format!("0x{:x}", t.start_address),
                        "is_main": t.is_main,
                    })
                })
                .collect();
            json!({ "action": "threads", "threads": threads })
        }
        DebugCommand::SwitchThread(a) => {
            backend.set_current_thread(a.tid)?;
            json!({ "action": "switch_thread", "thread_id": a.tid })
        }
        DebugCommand::Stop | DebugCommand::Detach => {
            backend.detach()?;
            json!({ "action": "detach" })
        }
        other => {
            // Named the way the caller spelled it: clap renders the variant
            // `RmDllBp`, the command is `rm-dll-bp`, and an error naming the
            // wrong one sends a reader looking for a command that does not
            // exist.
            let variant = format!("{other:?}");
            let variant = variant.split(['(', ' ']).next().unwrap_or("that");
            let mut verb = String::new();
            for (i, c) in variant.chars().enumerate() {
                if c.is_uppercase() && i > 0 {
                    verb.push('-');
                }
                verb.extend(c.to_lowercase());
            }
            bail!(
                "`{verb}` needs an operating-system process and has no meaning inside a session; \
                 run it as its own subcommand against a native target"
            )
        }
    };
    Ok(value)
}

/// The bytes `--stdin FILE` names, or `None` without the flag.
///
/// Standard input is the guest's only on the emulator, and a session reads its
/// own commands from this process's stdin, so `-` cannot also be the guest's.
pub(super) fn read_guest_stdin(
    stdin: Option<&std::path::Path>,
    use_emulator: bool,
) -> Result<Option<Vec<u8>>> {
    let Some(path) = stdin else {
        return Ok(None);
    };
    if !use_emulator {
        bail!(
            "--stdin needs the emulator backend (`debug --emulator ...`); a native process reads the real standard input"
        );
    }
    if path == std::path::Path::new("-") {
        bail!(
            "--stdin - is not supported: give a file; standard input carries the session's own commands"
        );
    }
    std::fs::read(path)
        .map(Some)
        .with_context(|| format!("failed to read --stdin file {}", path.display()))
}

/// A session ready for its first command.
struct Started {
    session: DebugSession,
    /// `None` when a provider's target is not a process id.
    pid: Option<u32>,
    thread_id: u32,
    provider: Option<ProviderRecord>,
}

/// Attach through a third-party provider. Nothing is launched: the provider
/// is given a target.
fn start_provider_session(args: &DebugSessionArgs, choice: &ProviderChoice) -> Result<Started> {
    for (given, what) in [
        (
            args.attach.is_some(),
            "`--attach`; name the process in `--provider-target`",
        ),
        (args.path.is_some(), "a binary launch path"),
        (args.stdin.is_some(), "`--stdin`"),
        (args.rhai.is_some(), "`--rhai`"),
        (!args.args.is_empty(), "`--arg`"),
    ] {
        if given {
            bail!("`--provider` cannot be combined with {what}");
        }
    }
    let target = choice
        .target
        .clone()
        .context("`--provider` sessions need `--provider-target <json>`")?;
    if args.record {
        eprintln!(
            "warning: `--record` is accepted but ignored by provider sessions; \
             it records only with `debug --emulator session`"
        );
    }
    let (mut backend, record) = super::debug_provider::connect(&choice.selector)?;
    backend
        .attach_target(target)
        .context("failed to attach through the provider")?;
    let state = backend.get_state();
    Ok(Started {
        session: DebugSession {
            debugger: Box::new(backend),
            timeline: None,
        },
        pid: state.attached_pid,
        thread_id: state.selected_thread_id().unwrap_or(1),
        provider: Some(record),
    })
}

fn start_session(
    args: &DebugSessionArgs,
    use_emulator: bool,
    remote_target: Option<&fission_dynamic::debug::GdbRemoteTarget>,
    provider: Option<&ProviderChoice>,
) -> Result<Started> {
    if let Some(choice) = provider {
        return start_provider_session(args, choice);
    }
    if let Some(target) = remote_target {
        if args.attach.is_some() {
            bail!("--target cannot be combined with --attach");
        }
        if args.path.is_some() {
            bail!("--target cannot be combined with a binary launch path");
        }
        if args.stdin.is_some() {
            bail!("--stdin is only supported with `debug --emulator session`");
        }
        if args.rhai.is_some() {
            bail!("--rhai requires a launched binary path and cannot be used with --target");
        }
        if !args.args.is_empty() {
            bail!(
                "--arg launches a binary with arguments and cannot be used with --target; \
                 the remote stub already owns the program it debugs"
            );
        }
        if args.record {
            eprintln!(
                "warning: `--record` is accepted but ignored by gdb-remote sessions; \
                 it records only with `debug --emulator session`"
            );
        }
        let mut backend = fission_dynamic::debug::GdbRemoteBackend::new();
        backend
            .connect(target)
            .with_context(|| format!("failed to connect to {}", target.display_label()))?;
        let state = backend.get_state();
        let pid = state.attached_pid.unwrap_or(1);
        let thread_id = state.selected_thread_id().unwrap_or(1);
        return Ok(Started {
            session: fission_dynamic::debug::DebugSession {
                debugger: Box::new(backend),
                timeline: None,
            },
            pid: Some(pid),
            thread_id,
            provider: None,
        });
    }

    if use_emulator && args.attach.is_some() {
        bail!(
            "--attach requires a native debugger backend; it cannot attach to an emulator session"
        );
    }
    if args.rhai.is_some() && args.path.is_none() {
        bail!("--rhai requires a launched binary path and cannot be used with --attach");
    }

    let guest_stdin = read_guest_stdin(args.stdin.as_deref(), use_emulator)?;
    let mut builder = session_builder(use_emulator);
    if use_emulator {
        if let Some(bytes) = guest_stdin {
            builder = builder.with_emulator_stdin(bytes);
        }
        if args.record {
            builder = builder.with_emulator_recording(args.record_interval);
        }
    } else if args.record {
        // Native backends do not record; say so rather than run a session
        // whose `back-step` will fail for a reason the caller never saw.
        eprintln!(
            "warning: `--record` is accepted but ignored by native debugging; \
             it records only with `debug --emulator session`"
        );
    }
    let mut session = builder.build();
    let pid = if let Some(pid) = args.attach {
        session
            .debugger
            .attach(pid)
            .with_context(|| format!("failed to attach to PID {pid}"))?;
        pid
    } else {
        let path = args
            .path
            .as_deref()
            .context("a binary path is required unless --attach or --target is used")?;
        crate::cli::unpack::refuse_model_file(std::path::Path::new(path))?;
        session
            .debugger
            .launch(path, &args.args)
            .with_context(|| format!("failed to launch {path}"))?
    };
    let thread_id = session.debugger.get_state().main_thread_id.unwrap_or(pid);
    Ok(Started {
        session,
        pid: Some(pid),
        thread_id,
        provider: None,
    })
}

/// The `backend` a report names.
fn backend_name(use_emulator: bool, remote: bool, provider: bool) -> &'static str {
    if provider {
        "provider"
    } else if remote {
        "gdb_remote"
    } else if use_emulator {
        "emulator"
    } else {
        "native"
    }
}

/// A dead or unusable provider ends a session: every command after it would
/// fail the same way.
fn is_provider_failure(error: &anyhow::Error) -> bool {
    crate::cli::contract::provider_code(error).is_some()
}

/// The events queued since the last command, and the provider failure met while
/// reading them. Any other failed poll only means there are no more.
fn drain_events(backend: &mut dyn ExecutionBackend) -> (Vec<Value>, Option<anyhow::Error>) {
    let (events, error) = fission_dynamic::debug::session_json::drain_events(backend);
    let failure = error.map(anyhow::Error::new).filter(is_provider_failure);
    (events, failure)
}

/// Run one command line, then read the events it left.
fn run_command(
    backend: &mut dyn ExecutionBackend,
    thread_id: u32,
    line: &str,
) -> (Result<Value>, Vec<Value>) {
    let outcome = parse_command(line).and_then(|command| execute(backend, thread_id, command));
    let (events, failure) = drain_events(backend);
    (with_failure(outcome, failure), events)
}

/// What a command answers when the provider broke while its events were read:
/// the provider's failure, which ends the session.
fn with_failure(outcome: Result<Value>, failure: Option<anyhow::Error>) -> Result<Value> {
    match (outcome, failure) {
        (Ok(_), Some(failure)) => Err(failure),
        (Err(error), Some(failure)) if !is_provider_failure(&error) => {
            Err(failure.context(format!("{error:#}")))
        }
        (outcome, _) => outcome,
    }
}

/// Release the target, saying how that went. The second value is why the
/// session fails: the target could not be released, or the provider broke the
/// protocol while releasing it.
fn release(backend: &mut dyn ExecutionBackend) -> (Value, Option<anyhow::Error>) {
    let terminal = matches!(
        backend.get_state().status,
        DebugStatus::Terminated | DebugStatus::Detached
    );
    if terminal || !backend.is_attached() {
        return (json!({ "status": "not_needed" }), None);
    }
    let Err(error) = backend.detach() else {
        return (json!({ "status": "detached" }), None);
    };
    let (cleanup, error) = release_failed(error);
    if !backend.is_attached() && is_provider_failure(&error) {
        return (json!({ "status": "detached" }), Some(error));
    }
    (cleanup, Some(error.context("failed to release the target")))
}

fn release_failed(error: fission_core::FissionError) -> (Value, anyhow::Error) {
    // Its own text: through `anyhow`'s chain an I/O error would say its cause
    // twice.
    let cleanup = json!({ "status": "failed", "error": format!("{error:#}") });
    (cleanup, anyhow::Error::new(error))
}

/// Breakpoints and watchpoints someone recorded earlier, put back before the
/// first command runs. Finding an address worth stopping at is the expensive
/// part of a session; having to find it again next time is what makes a
/// debugger a thing you use once.
fn restore_saved_breakpoints(
    backend: &mut dyn ExecutionBackend,
    args: &DebugSessionArgs,
) -> Vec<Value> {
    if args.no_analysis_db {
        return Vec::new();
    }
    let project_path = match (&args.analysis_db, args.path.as_deref()) {
        (Some(db), _) => db.clone(),
        (None, Some(path)) => fission_project::Project::default_path(std::path::Path::new(path)),
        (None, None) => return Vec::new(),
    };
    let mut restored = Vec::new();
    if let Ok(Some(project)) = fission_project::Project::read(&project_path) {
        for address in &project.breakpoints {
            if backend.set_sw_breakpoint(*address).is_ok() {
                restored.push(json!({ "breakpoint": format!("0x{address:x}") }));
            }
        }
        for watch in &project.watchpoints {
            let kind = match (watch.on_read, watch.on_write) {
                (true, true) => debug_types_alias::MemoryBpKind::Access,
                (true, false) => debug_types_alias::MemoryBpKind::Read,
                _ => debug_types_alias::MemoryBpKind::Write,
            };
            if backend
                .set_memory_breakpoint(watch.address, watch.size as usize, kind)
                .is_ok()
            {
                restored.push(json!({ "watchpoint": format!("0x{:x}", watch.address) }));
            }
        }
    }
    restored
}

/// The thread a register read or write is about, asked of the backend at the
/// moment of the command rather than fixed when the session started.
///
/// A Windows launch learns its main thread only from the first debug event, so
/// a thread id taken at start-up was the fallback -- the process id -- and every
/// `regs` asked `OpenThread` for a thread that does not exist. `switch-thread`
/// changes the backend's selected thread, which a fixed id never saw either.
/// Which thread is selected after a new stop is the backend's contract
/// (`DebugState::selected_thread_id`): the thread that raised the newest
/// reported event, until `switch-thread` selects another. `fallback` is used
/// only while the backend knows no thread at all.
fn write_json_frame(writer: &mut impl Write, frame: &Value) -> Result<()> {
    serde_json::to_writer(&mut *writer, frame)
        .context("serialize interactive debugger response")?;
    writer
        .write_all(b"\n")
        .context("write interactive debugger response")?;
    writer
        .flush()
        .context("flush interactive debugger response")?;
    Ok(())
}

#[derive(Clone, Copy)]
enum InteractiveEndReason {
    InputEof,
    Detached,
    TargetExited,
}

impl InteractiveEndReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::InputEof => "input_eof",
            Self::Detached => "detached",
            Self::TargetExited => "target_exited",
        }
    }
}

fn interactive_command(
    backend: &mut dyn ExecutionBackend,
    thread_id: u32,
    command_index: usize,
    command_line: &str,
    session_id: &str,
    target: &Value,
    backend_name: &str,
    writer: &mut impl Write,
) -> Result<Option<InteractiveEndReason>> {
    let (outcome, events) = run_command(backend, thread_id, command_line);
    let state = session_state_json(backend, thread_id);
    let mut failure = None;
    let (status, result, error) = match outcome {
        Ok(result) => ("ok", result, Value::Null),
        Err(error) => {
            let text = json!(format!("{error:#}"));
            failure = Some(error).filter(is_provider_failure);
            ("error", Value::Null, text)
        }
    };
    let frame = json!({
        "schema_version": 1,
        "type": "command_result",
        "session_id": session_id,
        "target": target,
        "backend": backend_name,
        "command_index": command_index,
        "command": command_line,
        "status": status,
        "result": result,
        "error": error,
        "events": events,
        "state": state,
    });
    write_json_frame(writer, &frame)?;
    if let Some(error) = failure {
        return Err(error);
    }

    match state["status"].as_str() {
        Some("terminated") => Ok(Some(InteractiveEndReason::TargetExited)),
        Some("detached") => Ok(Some(InteractiveEndReason::Detached)),
        _ => Ok(None),
    }
}

fn interactive_end_frame(
    backend: &mut dyn ExecutionBackend,
    thread_id: u32,
    session_id: &str,
    target: &Value,
    backend_name: &str,
    reason: &str,
    cleanup: Value,
    events: Vec<Value>,
) -> Value {
    let mut state = session_state_json(backend, thread_id);
    if cleanup["status"] == "failed" {
        let observed = state["status"].clone();
        state["status"] = json!("unknown_after_cleanup_failure");
        state["last_observed_status"] = observed;
    }
    json!({
        "schema_version": 1,
        "type": "session_ended",
        "session_id": session_id,
        "target": target,
        "backend": backend_name,
        "reason": reason,
        "cleanup": cleanup,
        "events": events,
        "state": state,
    })
}

fn run_interactive_session(
    args: DebugSessionArgs,
    use_emulator: bool,
    remote_target: Option<fission_dynamic::debug::GdbRemoteTarget>,
    provider: Option<ProviderChoice>,
) -> Result<()> {
    if args.script.is_some() || args.rhai.is_some() || args.keep_going {
        bail!(
            "--interactive reads commands from stdin and cannot be combined with --script, --rhai, or --keep-going"
        );
    }
    let backend_name = backend_name(use_emulator, remote_target.is_some(), provider.is_some());
    let started = start_session(
        &args,
        use_emulator,
        remote_target.as_ref(),
        provider.as_ref(),
    );
    let Started {
        mut session,
        pid,
        thread_id,
        provider,
    } = match started {
        Ok(started) => started,
        Err(error) => {
            let stdout = std::io::stdout();
            let mut output = stdout.lock();
            let frame = json!({
                "schema_version": 1,
                "type": "session_start_failed",
                "backend": backend_name,
                "target": {
                    "path": args.path,
                    "pid": args.attach,
                    "url": remote_target.as_ref().map(|t| t.display_label()),
                },
                "status": "error",
                "error": format!("{error:#}"),
            });
            write_json_frame(&mut output, &frame)?;
            return Err(error);
        }
    };
    let session_id = match pid {
        Some(pid) => format!("{}-{pid}", std::process::id()),
        None => format!("{}-provider", std::process::id()),
    };
    let target = json!({
        "path": args.path,
        "pid": pid,
        "url": remote_target.as_ref().map(|t| t.display_label()),
    });
    let restored = restore_saved_breakpoints(session.debugger.as_mut(), &args);

    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    let mut run_result = (|| -> Result<InteractiveEndReason> {
        let (events, broken) = drain_events(session.debugger.as_mut());
        let mut started = json!({
            "schema_version": 1,
            "type": "session_started",
            "session_id": session_id,
            "target": target,
            "backend": backend_name,
            "restored": restored,
            "events": events,
            "state": session_state_json(session.debugger.as_mut(), thread_id),
        });
        if let Some(record) = &provider {
            started["provenance"] = record.provenance();
        }
        write_json_frame(&mut output, &started)?;
        if let Some(error) = broken {
            return Err(error);
        }

        let mut command_index = 0;
        for command_line in &args.commands {
            command_index += 1;
            if let Some(reason) = interactive_command(
                session.debugger.as_mut(),
                thread_id,
                command_index,
                command_line,
                &session_id,
                &target,
                backend_name,
                &mut output,
            )? {
                return Ok(reason);
            }
        }

        let stdin = std::io::stdin();
        let mut input = BufReader::new(stdin.lock());
        let mut line = String::new();
        loop {
            line.clear();
            if input
                .read_line(&mut line)
                .context("read interactive debugger command")?
                == 0
            {
                return Ok(InteractiveEndReason::InputEof);
            }
            let command_line = line.trim();
            if command_line.is_empty() || command_line.starts_with('#') {
                continue;
            }
            command_index += 1;
            if let Some(reason) = interactive_command(
                session.debugger.as_mut(),
                thread_id,
                command_index,
                command_line,
                &session_id,
                &target,
                backend_name,
                &mut output,
            )? {
                return Ok(reason);
            }
        }
    })();

    let mut reason = run_result
        .as_ref()
        .copied()
        .unwrap_or(InteractiveEndReason::InputEof);
    let mut end_events = Vec::new();
    if matches!(reason, InteractiveEndReason::InputEof) {
        // Check once for an exit that raced with stdin closing before deciding
        // whether there is a live process to detach.
        let (events, broken) = drain_events(session.debugger.as_mut());
        end_events = events;
        if let Some(error) = broken
            && run_result.is_ok()
        {
            run_result = Err(error);
        }
        if session.debugger.get_state().status == DebugStatus::Terminated {
            reason = InteractiveEndReason::TargetExited;
        }
    }

    let (cleanup, cleanup_failure) = release(session.debugger.as_mut());
    let mut end = interactive_end_frame(
        session.debugger.as_mut(),
        thread_id,
        &session_id,
        &target,
        backend_name,
        match (&run_result, &cleanup_failure) {
            (Err(error), _) | (Ok(_), Some(error)) if is_provider_failure(error) => {
                "provider_failed"
            }
            (Err(_), _) => "io_error",
            (Ok(_), _) => reason.as_str(),
        },
        cleanup,
        end_events,
    );
    if let Some(record) = &provider {
        end["provenance"] = record.provenance();
    }

    match run_result {
        Ok(_) => {
            write_json_frame(&mut output, &end)?;
            match cleanup_failure.filter(|_| provider.is_some()) {
                Some(error) => Err(error),
                None => Ok(()),
            }
        }
        Err(error) => {
            // A broken output pipe still must not leave a native target traced.
            let _ = write_json_frame(&mut output, &end);
            Err(error)
        }
    }
}

pub fn run_session(
    args: DebugSessionArgs,
    use_emulator: bool,
    remote_target: Option<fission_dynamic::debug::GdbRemoteTarget>,
    provider: Option<ProviderChoice>,
) -> Result<()> {
    if args.interactive {
        return run_interactive_session(args, use_emulator, remote_target, provider);
    }
    let backend_name = backend_name(use_emulator, remote_target.is_some(), provider.is_some());
    let target_url = remote_target.as_ref().map(|t| t.display_label());
    let commands = collect_commands(&args)?;
    let Started {
        mut session,
        pid,
        thread_id,
        provider,
    } = start_session(
        &args,
        use_emulator,
        remote_target.as_ref(),
        provider.as_ref(),
    )?;
    let restored = restore_saved_breakpoints(session.debugger.as_mut(), &args);

    let mut results: Vec<Value> = Vec::new();
    let mut failed = false;
    let mut provider_failure = None;
    for line in &commands {
        let (outcome, events) = run_command(session.debugger.as_mut(), thread_id, line);
        let mut entry = match outcome {
            Ok(mut value) => {
                if let Some(map) = value.as_object_mut() {
                    map.insert("status".into(), json!("ok"));
                }
                value
            }
            Err(error) => {
                failed = true;
                let entry = json!({ "status": "error", "error": format!("{error:#}") });
                provider_failure = Some(error).filter(is_provider_failure);
                entry
            }
        };
        if let Some(map) = entry.as_object_mut() {
            map.insert("command".into(), json!(line));
            if !events.is_empty() {
                map.insert("events".into(), json!(events));
            }
        }
        results.push(entry);
        if provider_failure.is_some() || (failed && !args.keep_going) {
            break;
        }
    }

    // A script, on the machine this session has been driving: the command
    // list has no loops and no conditions, and handing the script its own
    // freshly launched copy of the program would throw away everything the
    // commands above just set up.
    let mut script_result = None;
    if let Some(path) = &args.rhai {
        if failed && !args.keep_going {
            // The session already stopped; running a script on a machine in
            // an unknown state would report something nobody asked for.
        } else {
            let binary_path = args
                .path
                .as_deref()
                .context("--rhai requires a launched binary path")?;
            match run_rhai(&mut session, binary_path, path) {
                Ok(value) => script_result = Some(value),
                Err(error) => {
                    failed = true;
                    script_result =
                        Some(json!({ "status": "error", "error": format!("{error:#}") }));
                }
            }
        }
    }

    let state = session.debugger.get_state();
    let final_pc = session
        .debugger
        .fetch_registers(thread_id)
        .ok()
        .map(|r| format!("0x{:x}", r.pc));
    let mut report = json!({
        "binary": args.path,
        "pid": pid,
        "restored": restored,
        "backend": backend_name,
        "results": results,
        "final": {
            "status": format!("{:?}", state.status),
            "pc": final_pc,
            "stop": session.debugger.stop_reason(),
        },
    });
    if let (Some(url), Some(map)) = (target_url, report.as_object_mut()) {
        map.insert("target".into(), json!(url));
        // Detach cleanly so remote stubs (QEMU/gdbserver) are not left hung on a dead socket.
        let _ = session.debugger.detach();
    }
    let mut release_failure = None;
    if let Some(record) = &provider {
        // The target was not started here: leave it running.
        let (cleanup, failure) = release(session.debugger.as_mut());
        release_failure = failure;
        report["cleanup"] = cleanup;
        report["provenance"] = record.provenance();
    }

    if let (Some(script), Some(map)) = (script_result, report.as_object_mut()) {
        map.insert("script".into(), script);
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_human(&report);
    }

    if let Some(error) = provider_failure {
        return Err(error);
    }
    if let Some(error) = release_failure {
        return Err(error);
    }
    // A failed command is a failed session unless the caller asked to carry
    // on: an agent reading an exit code should not have to parse the JSON to
    // find out something went wrong.
    if failed && !args.keep_going {
        bail!("session stopped at a failed command");
    }
    Ok(())
}

fn print_human(report: &Value) {
    println!(
        "session: {} ({})",
        report["binary"].as_str().unwrap_or(""),
        report["backend"].as_str().unwrap_or("")
    );
    for entry in report["results"].as_array().into_iter().flatten() {
        let command = entry["command"].as_str().unwrap_or("");
        match entry["status"].as_str() {
            Some("ok") => {
                let detail: Vec<String> = entry
                    .as_object()
                    .into_iter()
                    .flatten()
                    .filter(|(k, _)| {
                        !matches!(k.as_str(), "status" | "command" | "action" | "events")
                    })
                    .map(|(k, v)| format!("{k}={}", compact(v)))
                    .collect();
                println!("  {command:<28} ok   {}", printable(&detail.join(" ")));
            }
            _ => println!(
                "  {command:<28} FAILED  {}",
                printable(entry["error"].as_str().unwrap_or(""))
            ),
        }
        for event in entry["events"].as_array().into_iter().flatten() {
            println!("      · {}", printable(&compact(event)));
        }
    }
    if let Some(script) = report.get("script") {
        println!("script: {}", script["status"].as_str().unwrap_or("error"));
        for finding in script["findings"].as_array().into_iter().flatten() {
            let kind = finding["kind"].as_str().unwrap_or("finding");
            let address = finding["address"].as_str().unwrap_or("");
            let message = finding["message"].as_str().unwrap_or("");
            let data = finding
                .get("data")
                .filter(|d| !d.is_null())
                .map(|d| d.to_string())
                .unwrap_or_default();
            println!("  {kind:<16} {address:<18} {message} {data}");
        }
        for d in script["diagnostics"].as_array().into_iter().flatten() {
            println!(
                "  [{}] {}",
                d["severity"].as_str().unwrap_or("error"),
                d["message"].as_str().unwrap_or("")
            );
        }
        if let Some(error) = script.get("error").and_then(|e| e.as_str()) {
            println!("  FAILED  {error}");
        }
    }
    println!(
        "final: {} at {}",
        report["final"]["status"].as_str().unwrap_or("?"),
        report["final"]["pc"].as_str().unwrap_or("?")
    );
    // A provider session's: whether the target was released, and by whom.
    if let Some(status) = report["cleanup"]["status"].as_str() {
        match report["cleanup"]["error"].as_str() {
            Some(error) => println!("cleanup: {status}: {}", printable(error)),
            None => println!("cleanup: {status}"),
        }
    }
    for provider in report["provenance"]["providers"]
        .as_array()
        .into_iter()
        .flatten()
    {
        println!(
            "provider: {} {}",
            provider["provider"].as_str().unwrap_or("?"),
            printable(provider["version"].as_str().unwrap_or("?"))
        );
    }
}

fn compact(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Hand the session's machine to a Rhai script and fold its findings in.
///
/// The backend is taken out of the session for the duration: the script owns
/// it while it runs, and gives it back so the report's closing state is the
/// real one.
fn run_rhai(
    session: &mut fission_dynamic::debug::DebugSession,
    binary_path: &str,
    script_path: &str,
) -> Result<Value> {
    let source = std::fs::read_to_string(script_path)
        .with_context(|| format!("read the script at {script_path}"))?;
    let binary = crate::cli::unpack::load_analysed(std::path::Path::new(binary_path))
        .with_context(|| format!("re-read {binary_path} for the script's view of it"))?;

    let placeholder: Box<dyn ExecutionBackend> =
        Box::new(fission_dynamic::debug::emulator_backend::EmulatorBackend::new());
    let backend = std::mem::replace(&mut session.debugger, placeholder);
    let machine = fission_script::MachineHost::adopt(backend, &binary);

    let limits = fission_script::ScriptLimits {
        max_runtime_ms: 30_000,
        max_operations: 100_000_000,
        ..fission_script::ScriptLimits::default()
    };
    let result = fission_script::run_script_on_machine(
        &binary,
        &source,
        script_path,
        limits,
        machine.clone(),
    );

    if let Some(backend) = machine.into_backend() {
        session.debugger = backend;
    }

    let value = serde_json::to_value(&result).context("serialise the script result")?;
    match result.status {
        fission_script::ScriptRunStatus::Ok => Ok(value),
        other => Err(anyhow::anyhow!(
            "script finished with status {other:?}: {}",
            result
                .diagnostics
                .first()
                .map(|d| d.message.as_str())
                .unwrap_or("no diagnostic")
        )),
    }
}

#[cfg(test)]
mod thread_selection_tests {
    //! The session's thread choice against a scripted two-thread target that
    //! follows the backend contract (`DebugState::observe_event_thread`), so
    //! it runs on every host. The Windows backend's own behaviour is covered
    //! by the `windows_native_` tests, which need Windows.
    use super::*;
    use fission_dynamic::debug::types::{
        DebugEvent, DebugState, RegisterState, ThreadInfo, stop_reason_for_event,
    };
    use std::collections::{BTreeMap, VecDeque};

    #[test]
    fn a_failed_detach_is_described_once() {
        let error = fission_core::FissionError::Io(std::io::Error::other("boom"));
        let (cleanup, _) = release_failed(error);
        assert_eq!(cleanup["error"], "I/O error: boom");
    }

    /// A provider that breaks the protocol is met while the events after a
    /// command are read, whatever the command itself answered.
    #[test]
    fn a_provider_failure_while_reading_events_ends_the_session() {
        let broken = || {
            fission_core::FissionError::Io(std::io::Error::other(fission_provider::ProviderError {
                provider: "fake".to_string(),
                class: fission_provider::ErrorClass::Failed,
                code: "transport".to_string(),
                message: "invalid `debug.stopped`".to_string(),
                stderr_tail: String::new(),
            }))
        };
        let step = || (MAIN, DebugEvent::SingleStep { thread_id: MAIN }, None);
        // The second command fails by itself first.
        for line in ["continue", "seek 1"] {
            let mut backend = ScriptedThreads::at_loader_breakpoint(vec![step()]);
            backend.poll_failure = Some(broken());
            let (outcome, events) = run_command(&mut backend, MAIN, line);
            let error = outcome.expect_err("the provider broke");
            assert!(is_provider_failure(&error), "{line}: {error:#}");
            assert_eq!(events.len(), usize::from(line == "continue"));

            let mut backend = ScriptedThreads::at_loader_breakpoint(vec![step()]);
            backend.poll_failure = Some(broken());
            let mut frame = Vec::new();
            let ended = interactive_command(
                &mut backend,
                MAIN,
                1,
                line,
                "session",
                &Value::Null,
                "provider",
                &mut frame,
            );
            let error = ended.err().expect("the session ends");
            assert!(is_provider_failure(&error), "{line}: {error:#}");
            let frame: Value = serde_json::from_slice(&frame).expect("one frame");
            assert_eq!(frame["status"], "error", "{frame:#}");
        }

        // Any other failed poll only means there are no more events.
        let mut backend = ScriptedThreads::at_loader_breakpoint(vec![step()]);
        backend.poll_failure = Some(fission_core::FissionError::debug("nothing to wait for"));
        let (outcome, events) = run_command(&mut backend, MAIN, "continue");
        outcome.expect("the command succeeded");
        assert_eq!(events.len(), 1);
    }

    const PID: u32 = 4242;
    const MAIN: u32 = 100;
    const WORKER: u32 = 200;

    struct ScriptedThreads {
        state: DebugState,
        registers: BTreeMap<u32, RegisterState>,
        /// Raised by each `continue`, one per call: (thread, event).
        script: VecDeque<(u32, DebugEvent, Option<u64>)>,
        pending: VecDeque<(u32, DebugEvent)>,
        last_stop: Option<String>,
        /// What the poll after the last pending event fails with, once.
        poll_failure: Option<fission_core::FissionError>,
    }

    impl ScriptedThreads {
        /// Stopped at the loader breakpoint on the main thread, a worker alive.
        fn at_loader_breakpoint(script: Vec<(u32, DebugEvent, Option<u64>)>) -> Self {
            let mut backend = Self {
                state: DebugState {
                    attached_pid: Some(PID),
                    status: DebugStatus::Running,
                    ..DebugState::default()
                },
                registers: BTreeMap::new(),
                script: script.into(),
                pending: VecDeque::new(),
                last_stop: None,
                poll_failure: None,
            };
            for (thread, pc, is_main) in [(MAIN, 0x1000, true), (WORKER, 0x2000, false)] {
                backend.state.threads.insert(
                    thread,
                    ThreadInfo {
                        thread_id: thread,
                        start_address: pc,
                        suspended: false,
                        is_main,
                    },
                );
                backend
                    .registers
                    .insert(thread, RegisterState::at(pc).with("RAX", thread as u64));
            }
            backend.raise(
                MAIN,
                DebugEvent::ProcessCreated {
                    pid: PID,
                    main_thread_id: MAIN,
                },
            );
            backend.raise(WORKER, DebugEvent::ThreadCreated { thread_id: WORKER });
            backend.raise(
                MAIN,
                DebugEvent::BreakpointHit {
                    address: 0x1000,
                    thread_id: MAIN,
                },
            );
            backend.pending.clear();
            backend
        }

        fn raise(&mut self, thread: u32, event: DebugEvent) {
            self.state.observe_event_thread(thread, Some(&event));
            self.last_stop = Some(stop_reason_for_event(&event));
            self.state.status = match event {
                DebugEvent::ProcessExited { .. } => DebugStatus::Terminated,
                _ => DebugStatus::Suspended,
            };
            self.pending.push_back((thread, event));
        }
    }

    impl ExecutionBackend for ScriptedThreads {
        fn enumerate_processes() -> Vec<fission_dynamic::debug::types::ProcessInfo> {
            Vec::new()
        }
        fn attach(&mut self, _pid: u32) -> fission_core::Result<()> {
            Ok(())
        }
        fn detach(&mut self) -> fission_core::Result<()> {
            self.state.status = DebugStatus::Detached;
            Ok(())
        }
        fn is_attached(&self) -> bool {
            true
        }
        fn attached_pid(&self) -> Option<u32> {
            Some(PID)
        }
        fn continue_execution(&mut self) -> fission_core::Result<()> {
            let (thread, event, pc) = self.script.pop_front().expect("scripted event");
            if let Some(pc) = pc {
                self.registers.get_mut(&thread).expect("live thread").pc = pc;
            }
            if let DebugEvent::ThreadExited { .. } = event {
                self.registers.remove(&thread);
            }
            self.raise(thread, event);
            Ok(())
        }
        fn single_step(&mut self) -> fission_core::Result<()> {
            unreachable!("not scripted")
        }
        fn stop_reason(&self) -> Option<String> {
            self.last_stop.clone()
        }
        fn poll_event(&mut self, _timeout_ms: u32) -> fission_core::Result<Option<DebugEvent>> {
            // A stopped target raises nothing new; a poll returns only what
            // the last resume produced, and never moves the selection.
            match self.pending.pop_front() {
                Some((_, event)) => Ok(Some(event)),
                None => self.poll_failure.take().map_or(Ok(None), Err),
            }
        }
        fn set_sw_breakpoint(&mut self, _address: u64) -> fission_core::Result<()> {
            Ok(())
        }
        fn remove_sw_breakpoint(&mut self, _address: u64) -> fission_core::Result<()> {
            Ok(())
        }
        fn read_memory(&self, _address: u64, size: usize) -> fission_core::Result<Vec<u8>> {
            Ok(vec![0; size])
        }
        fn write_memory(&mut self, _address: u64, _data: &[u8]) -> fission_core::Result<()> {
            Ok(())
        }
        fn fetch_registers(&mut self, thread_id: u32) -> fission_core::Result<RegisterState> {
            // Like `OpenThread` on a thread id that names no thread.
            self.registers
                .get(&thread_id)
                .cloned()
                .ok_or_else(|| fission_core::FissionError::debug(format!("no thread {thread_id}")))
        }
        fn set_registers(
            &mut self,
            thread_id: u32,
            regs: &RegisterState,
        ) -> fission_core::Result<()> {
            *self.registers.get_mut(&thread_id).ok_or_else(|| {
                fission_core::FissionError::debug(format!("no thread {thread_id}"))
            })? = regs.clone();
            Ok(())
        }
        fn set_current_thread(&mut self, thread_id: u32) -> fission_core::Result<()> {
            self.state
                .select_thread(thread_id)
                .map_err(fission_core::FissionError::debug)
        }
        fn get_state(&self) -> DebugState {
            self.state.clone()
        }
    }

    /// One interactive command, its frame parsed back. The session's start-up
    /// thread id is the process id, as on a Windows launch.
    fn run(backend: &mut ScriptedThreads, line: &str) -> Value {
        let mut out = Vec::new();
        interactive_command(
            backend,
            PID,
            0,
            line,
            "test",
            &Value::Null,
            "native",
            &mut out,
        )
        .expect("frame written");
        serde_json::from_slice(&out).expect("one JSON frame")
    }

    fn assert_state(frame: &Value, thread: u32, event_thread: u32, pc: &str, stop: &str) {
        let state = &frame["state"];
        assert_eq!(state["thread_id"], json!(thread), "{frame:#}");
        assert_eq!(state["event_thread_id"], json!(event_thread), "{frame:#}");
        assert_eq!(state["pc"], json!(pc), "{frame:#}");
        assert_eq!(state["stop"], json!(stop), "{frame:#}");
    }

    #[test]
    fn registers_follow_the_selected_thread_and_a_new_stop_reselects() {
        let mut backend = ScriptedThreads::at_loader_breakpoint(vec![
            (
                WORKER,
                DebugEvent::BreakpointHit {
                    address: 0x2008,
                    thread_id: WORKER,
                },
                Some(0x2008),
            ),
            (WORKER, DebugEvent::ThreadExited { thread_id: WORKER }, None),
            (MAIN, DebugEvent::ProcessExited { exit_code: 0 }, None),
        ]);

        // At the loader breakpoint: the main thread, not the start-up pid.
        let frame = run(&mut backend, "regs");
        assert_eq!(frame["status"], "ok", "{frame:#}");
        assert_eq!(frame["result"]["registers"]["pc"], "0x1000", "{frame:#}");
        assert_state(&frame, MAIN, MAIN, "0x1000", "breakpoint:0x1000");

        // An explicit switch moves registers and state to the worker; the
        // stop still names the main thread's breakpoint.
        let frame = run(&mut backend, "switch-thread 200");
        assert_eq!(frame["status"], "ok", "{frame:#}");
        assert_state(&frame, WORKER, MAIN, "0x2000", "breakpoint:0x1000");
        let frame = run(&mut backend, "regs");
        assert_eq!(frame["result"]["registers"]["pc"], "0x2000", "{frame:#}");

        // A register write lands on the selected thread only.
        let frame = run(&mut backend, "set-reg RAX 0x55");
        assert_eq!(frame["status"], "ok", "{frame:#}");
        assert_eq!(backend.registers[&WORKER].get("RAX"), Some(0x55));
        assert_eq!(backend.registers[&MAIN].get("RAX"), Some(MAIN as u64));

        // Polling a stopped target reports nothing and keeps the selection.
        let frame = run(&mut backend, "event --timeout-ms 0");
        assert_eq!(frame["result"]["event"], Value::Null, "{frame:#}");
        assert_state(&frame, WORKER, MAIN, "0x2000", "breakpoint:0x1000");

        // Select main, then the worker hits a breakpoint: the new stop wins.
        run(&mut backend, "switch-thread 100");
        let frame = run(&mut backend, "continue");
        assert_eq!(frame["status"], "ok", "{frame:#}");
        assert_eq!(frame["result"]["pc"], "0x2008", "{frame:#}");
        assert_eq!(frame["events"][0]["thread_id"], json!(WORKER), "{frame:#}");
        assert_state(&frame, WORKER, WORKER, "0x2008", "breakpoint:0x2008");

        // The worker exits: the selection is not left on a dead thread.
        let frame = run(&mut backend, "continue");
        assert_eq!(frame["status"], "ok", "{frame:#}");
        assert_state(&frame, MAIN, WORKER, "0x1000", "thread-exited");
        let frame = run(&mut backend, "regs");
        assert_eq!(frame["status"], "ok", "{frame:#}");

        // Process exit ends the session.
        let frame = run(&mut backend, "continue");
        assert_eq!(frame["state"]["status"], "terminated", "{frame:#}");
        assert_eq!(frame["state"]["stop"], "exited", "{frame:#}");
    }

    #[test]
    fn switching_to_an_unknown_thread_fails_and_keeps_the_selection() {
        let mut backend = ScriptedThreads::at_loader_breakpoint(Vec::new());
        let frame = run(&mut backend, "switch-thread 999");
        assert_eq!(frame["status"], "error", "{frame:#}");
        assert_state(&frame, MAIN, MAIN, "0x1000", "breakpoint:0x1000");
    }
}
