//! A live emulated machine, exposed to a script.
//!
//! The read-only half of this crate hands a script the binary's inventory --
//! functions, imports, sections, strings -- all of which the command line can
//! print just as well, so a script that only reads them is a longer way to
//! spell `fission functions --json | jq`.
//!
//! This half is the part that has no outside equivalent. An emulated process
//! exists only inside the command that launched it, so anything built out of
//! more than one step -- set a breakpoint on every import and see which ones
//! are reached, run until a buffer is written and read the stack, step until
//! the program counter leaves a range -- cannot be assembled from separate
//! invocations at any price. It needs a loop inside one process, and that is
//! what a script is.

use std::sync::{Arc, Mutex};

use fission_dynamic::debug::emulator_backend::EmulatorBackend;
use fission_dynamic::debug::traits::ExecutionBackend;
use fission_dynamic::debug::types::{DebugEvent, MemoryBpKind};
use fission_dynamic::decode::InstructionDecoder;
use rhai::{Array, Dynamic, EvalAltResult, Map};

/// The machine, shared with the Rhai engine.
///
/// `Arc<Mutex<..>>` because Rhai's registered methods take `&mut self` on a
/// value the engine owns and clones, and the machine has to be the same one
/// across every call.
#[derive(Clone)]
pub struct MachineHost(Arc<Mutex<Session>>);

/// The machine plus whatever it has reported and nobody has asked for yet.
///
/// The backend's queue is drained by whoever polls it first, so `output()`
/// reading until it saw a non-output event both stopped early *and* threw
/// that event away. Everything is pumped into here instead, and each accessor
/// takes only what it is about and leaves the rest.
struct Session {
    /// Any backend, not the emulator specifically: every method below is on
    /// the trait, so the same binding drives a native target the day one is
    /// worth driving from a script -- and so a caller that already owns a
    /// session can hand this one *its* machine rather than launching a second.
    backend: Box<dyn ExecutionBackend>,
    /// Reads the bytes the machine is about to execute. `None` when the
    /// language has no compiled SLEIGH frontend, which `disasm` then says
    /// rather than returning an empty listing.
    decoder: Option<Box<dyn InstructionDecoder>>,
    binary: Option<fission_loader::loader::LoadedBinary>,
    pending: Vec<DebugEvent>,
    deadline: Option<std::time::Instant>,
}

impl Session {
    fn pump(&mut self) {
        while let Ok(Some(event)) = self.backend.poll_event(0) {
            self.pending.push(event);
        }
    }
}

/// The one thread an emulated process has.
const THREAD: u32 = 1;

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn fail(message: impl std::fmt::Display) -> Box<EvalAltResult> {
    Box::new(EvalAltResult::ErrorRuntime(
        Dynamic::from(message.to_string()),
        rhai::Position::NONE,
    ))
}

impl MachineHost {
    /// Launch `path` under the emulator.
    pub fn launch(
        path: &str,
        binary: &fission_loader::loader::LoadedBinary,
    ) -> Result<Self, String> {
        let mut backend = EmulatorBackend::new();
        // The machine runs the file at `path`, not `binary`: that is the
        // analysis image, which for a packed input is the program rebuilt
        // from it and is not what runs.
        backend
            .launch(path, &[])
            .map_err(|e| format!("could not launch {path}: {e}"))?;
        Ok(Self::adopt(Box::new(backend), binary))
    }

    /// Launch `path` under the emulator, recording its execution.
    ///
    /// A snapshot is kept every `interval` instructions (the same knob as
    /// `debug --emulator session --record`), which is what lets [`Self::seek`]
    /// and [`Self::back_step`] move the machine backwards. Recording has to
    /// start at launch: the step-0 snapshot every seek can fall back to is
    /// taken there, so it cannot be switched on later. `interval == 0`
    /// records nothing, as [`Self::launch`] does.
    pub fn launch_recording(
        path: &str,
        binary: &fission_loader::loader::LoadedBinary,
        interval: u64,
    ) -> Result<Self, String> {
        let mut backend = EmulatorBackend::new();
        backend.set_ttd_recording(interval);
        backend
            .launch(path, &[])
            .map_err(|e| format!("could not launch {path}: {e}"))?;
        Ok(Self::adopt(Box::new(backend), binary))
    }

    /// Wrap a machine somebody else launched.
    pub fn adopt(
        backend: Box<dyn ExecutionBackend>,
        binary: &fission_loader::loader::LoadedBinary,
    ) -> Self {
        let decoder = binary.load_spec().and_then(|spec| {
            fission_dynamic::decode::SleighDecoder::from_load_spec(spec)
                .ok()
                .map(|d| Box::new(d) as Box<dyn InstructionDecoder>)
        });
        Self(Arc::new(Mutex::new(Session {
            backend,
            decoder,
            binary: Some(binary.clone()),
            pending: Vec::new(),
            deadline: None,
        })))
    }

    /// Set an execution deadline for machine execution operations.
    pub fn set_deadline(&mut self, deadline: Option<std::time::Instant>) {
        if let Ok(mut guard) = self.0.lock() {
            guard.backend.set_deadline(deadline);
            guard.deadline = deadline;
        }
    }

    /// Take the machine back out.
    ///
    /// `None` if the script kept a reference alive past its own run, which
    /// cannot happen for a script that has finished -- the engine and its
    /// scope are dropped with the thread.
    pub fn into_backend(self) -> Option<Box<dyn ExecutionBackend>> {
        Arc::into_inner(self.0)?
            .into_inner()
            .ok()
            .map(|session| session.backend)
    }

    fn with<T>(
        &self,
        what: &str,
        f: impl FnOnce(&mut dyn ExecutionBackend) -> ScriptResult<T>,
    ) -> ScriptResult<T> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| fail(format!("the machine is poisoned; cannot {what}")))?;
        if let Some(deadline) = guard.deadline {
            if std::time::Instant::now() >= deadline {
                return Err(fail("script exceeded max_runtime_ms"));
            }
        }
        let out = f(guard.backend.as_mut());
        // Whatever running produced, kept for whoever asks.
        guard.pump();
        if let Some(deadline) = guard.deadline {
            if std::time::Instant::now() >= deadline {
                return Err(fail("script exceeded max_runtime_ms"));
            }
        }
        out
    }

    fn with_session<T>(&self, what: &str, f: impl FnOnce(&mut Session) -> T) -> ScriptResult<T> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| fail(format!("the machine is poisoned; cannot {what}")))?;
        guard.pump();
        Ok(f(&mut guard))
    }

    // ── Stopping ────────────────────────────────────────────────────────────

    pub fn breakpoint(&mut self, address: i64) -> ScriptResult<()> {
        self.with("set a breakpoint", |b| {
            b.set_sw_breakpoint(address as u64).map_err(fail)
        })
    }

    pub fn remove_breakpoint(&mut self, address: i64) -> ScriptResult<()> {
        self.with("remove a breakpoint", |b| {
            b.remove_sw_breakpoint(address as u64).map_err(fail)
        })
    }

    /// Stop when `[address, address + size)` is written.
    pub fn watch_write(&mut self, address: i64, size: i64) -> ScriptResult<()> {
        self.watch(address, size, "write".into())
    }

    /// `kind` is `read`, `write` or `access`.
    pub fn watch(&mut self, address: i64, size: i64, kind: String) -> ScriptResult<()> {
        let kind = match kind.to_ascii_lowercase().as_str() {
            "read" => MemoryBpKind::Read,
            "write" => MemoryBpKind::Write,
            "access" => MemoryBpKind::Access,
            other => {
                return Err(fail(format!(
                    "watch kind must be read, write or access, not {other:?}"
                )));
            }
        };
        self.with("set a watchpoint", |b| {
            b.set_memory_breakpoint(address as u64, size.max(1) as usize, kind)
                .map_err(fail)
        })
    }

    pub fn unwatch(&mut self, address: i64) -> ScriptResult<()> {
        self.with("remove a watchpoint", |b| {
            b.remove_memory_breakpoint(address as u64).map_err(fail)
        })
    }

    // ── Running ─────────────────────────────────────────────────────────────

    /// Run until something stops the machine. Returns the reason, so a loop
    /// can decide what to do next without a second call. The reasons are the
    /// backend's `stop_reason` words (`breakpoint:0x401000`, `returned`,
    /// `exited`, `signal:11`, `instruction-budget`, ...; docs/CLI.md lists
    /// them).
    pub fn resume(&mut self) -> ScriptResult<String> {
        self.with("resume", |b| {
            b.continue_execution().map_err(fail)?;
            Ok(b.stop_reason().unwrap_or_else(|| "stopped".into()))
        })
    }

    pub fn step(&mut self) -> ScriptResult<String> {
        self.with("step", |b| {
            b.single_step().map_err(fail)?;
            Ok(b.stop_reason().unwrap_or_else(|| "stepped".into()))
        })
    }

    pub fn step_over(&mut self) -> ScriptResult<String> {
        self.with("step over", |b| {
            b.step_over().map_err(fail)?;
            Ok(b.stop_reason().unwrap_or_else(|| "stepped".into()))
        })
    }

    pub fn step_out(&mut self) -> ScriptResult<String> {
        self.with("step out", |b| {
            b.step_out().map_err(fail)?;
            Ok(b.stop_reason().unwrap_or_else(|| "stepped".into()))
        })
    }

    /// How many instructions the machine has executed since launch: the unit
    /// [`Self::seek`] takes. Fails on a backend that does not count them.
    pub fn step_count(&mut self) -> ScriptResult<i64> {
        self.with("read the step count", |b| {
            b.execution_step()
                .map(|n| n as i64)
                .ok_or_else(|| fail("this machine does not count execution steps"))
        })
    }

    /// Move the machine to execution step `step`, backwards or forwards, with
    /// registers and memory as they were there.
    ///
    /// The same backend call as the CLI session's `seek`, so it carries the
    /// same refusals: a machine launched without recording, a step the
    /// recorded history does not reach, or a replay that cannot be made exact
    /// is an error, never a quiet success. On success the result says what
    /// was asked and what was reached (`#{ requested, reached, reason }`); a
    /// caller compares the two rather than assuming a seek landed where it
    /// was sent.
    pub fn seek(&mut self, step: i64) -> ScriptResult<Map> {
        let requested = u64::try_from(step)
            .map_err(|_| fail(format!("cannot seek to a negative step ({step})")))?;
        self.with("seek", |b| seek_to(b, requested))
    }

    /// Move the machine back one instruction. An error at step 0, where there
    /// is nothing before it; otherwise as [`Self::seek`].
    pub fn back_step(&mut self) -> ScriptResult<Map> {
        self.with("step back", |b| {
            let now = b
                .execution_step()
                .ok_or_else(|| fail("this machine does not count execution steps"))?;
            let target = now.checked_sub(1).ok_or_else(|| {
                fail("already at the first instruction; there is no step before it")
            })?;
            seek_to(b, target)
        })
    }

    /// Whether the program has stopped for good, so a `while` loop has a
    /// condition that terminates.
    pub fn finished(&mut self) -> ScriptResult<bool> {
        self.with("ask whether the program finished", |b| {
            Ok(matches!(
                b.get_state().status,
                fission_dynamic::debug::types::DebugStatus::Terminated
            ))
        })
    }

    pub fn stop_reason(&mut self) -> ScriptResult<String> {
        self.with("read the stop reason", |b| {
            Ok(b.stop_reason().unwrap_or_else(|| "not-started".into()))
        })
    }

    // ── Looking ─────────────────────────────────────────────────────────────

    pub fn pc(&mut self) -> ScriptResult<i64> {
        self.with("read the program counter", |b| {
            Ok(b.fetch_registers(THREAD).map_err(fail)?.pc as i64)
        })
    }

    pub fn reg(&mut self, name: String) -> ScriptResult<i64> {
        self.with("read a register", |b| {
            let regs = b.fetch_registers(THREAD).map_err(fail)?;
            register_value(&regs, &name)
                .map(|v| v as i64)
                .ok_or_else(|| fail(format!("this machine has no register {name}")))
        })
    }

    pub fn regs(&mut self) -> ScriptResult<Map> {
        self.with("read the registers", |b| {
            let regs = b.fetch_registers(THREAD).map_err(fail)?;
            let mut map = Map::new();
            map.insert("pc".into(), Dynamic::from(regs.pc as i64));
            for (name, value) in regs.iter() {
                map.insert(
                    name.to_ascii_lowercase().into(),
                    Dynamic::from(value as i64),
                );
            }
            Ok(map)
        })
    }

    pub fn set_reg(&mut self, name: String, value: i64) -> ScriptResult<()> {
        self.with("write a register", |b| {
            let mut regs = b.fetch_registers(THREAD).map_err(fail)?;
            apply_register_write(&mut regs, &name, value as u64).map_err(fail)?;
            b.set_registers(THREAD, &regs).map_err(fail)
        })
    }

    /// Memory as an array of byte values, so a script can index it.
    pub fn read(&mut self, address: i64, size: i64) -> ScriptResult<Array> {
        self.with("read memory", |b| {
            let size = size.clamp(0, 64 * 1024) as usize;
            let bytes = b.read_memory(address as u64, size).map_err(fail)?;
            Ok(bytes.into_iter().map(|v| Dynamic::from(v as i64)).collect())
        })
    }

    /// Memory as a string, for the common case of looking at what a program
    /// wrote into a buffer.
    pub fn read_string(&mut self, address: i64, size: i64) -> ScriptResult<String> {
        self.with("read memory", |b| {
            let max_len = size.clamp(0, 64 * 1024) as usize;
            if max_len == 0 {
                return Ok(String::new());
            }

            // Fast path: try reading the entire window at once.
            if let Ok(bytes) = b.read_memory(address as u64, max_len) {
                let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
                return Ok(String::from_utf8_lossy(&bytes[..end]).into_owned());
            }

            // Boundary-resilient fallback: probe memory in page-bounded chunks
            // or byte-by-byte up to the unmapped boundary so that null-terminated
            // strings positioned near the end of mapped pages can still be read.
            let mut current_addr = address as u64;
            let mut remaining = max_len;
            let mut accumulated = Vec::new();

            while remaining > 0 {
                let page_offset = (current_addr % 4096) as usize;
                let page_remaining = 4096 - page_offset;
                let chunk_len = remaining.min(page_remaining);

                match b.read_memory(current_addr, chunk_len) {
                    Ok(bytes) => {
                        if let Some(pos) = bytes.iter().position(|&byte| byte == 0) {
                            accumulated.extend_from_slice(&bytes[..pos]);
                            return Ok(String::from_utf8_lossy(&accumulated).into_owned());
                        }
                        accumulated.extend_from_slice(&bytes);
                        let Some(next_addr) = current_addr.checked_add(chunk_len as u64) else {
                            break;
                        };
                        current_addr = next_addr;
                        remaining -= chunk_len;
                    }
                    Err(_) => {
                        let mut probed_any = false;
                        for offset in 0..chunk_len {
                            let Some(byte_addr) = current_addr.checked_add(offset as u64) else {
                                if accumulated.is_empty() && !probed_any {
                                    return Err(fail("address overflow while reading string"));
                                }
                                return Ok(String::from_utf8_lossy(&accumulated).into_owned());
                            };
                            match b.read_memory(byte_addr, 1) {
                                Ok(single) => {
                                    let byte = single[0];
                                    if byte == 0 {
                                        return Ok(
                                            String::from_utf8_lossy(&accumulated).into_owned()
                                        );
                                    }
                                    accumulated.push(byte);
                                    probed_any = true;
                                }
                                Err(e) => {
                                    if accumulated.is_empty() && !probed_any {
                                        return Err(fail(e));
                                    }
                                    return Ok(String::from_utf8_lossy(&accumulated).into_owned());
                                }
                            }
                        }
                        let Some(next_addr) = current_addr.checked_add(chunk_len as u64) else {
                            break;
                        };
                        current_addr = next_addr;
                        remaining -= chunk_len;
                    }
                }
            }
            Ok(String::from_utf8_lossy(&accumulated).into_owned())
        })
    }

    pub fn write(&mut self, address: i64, bytes: Array) -> ScriptResult<()> {
        let mut data = Vec::with_capacity(bytes.len());
        for value in bytes {
            let byte = value
                .as_int()
                .map_err(|_| fail("write takes an array of byte values"))?;
            data.push(u8::try_from(byte).map_err(|_| fail(format!("{byte} is not a byte")))?);
        }
        self.with("write memory", |b| {
            b.write_memory(address as u64, &data).map_err(fail)
        })
    }

    /// The instructions at `address`: what the machine is about to run.
    ///
    /// A debugger that can stop somewhere and not say what is there answers
    /// half the question. The bytes come from the machine's own memory, so
    /// this reads code the program wrote or unpacked at run time, which is
    /// the case a static listing of the file cannot cover.
    pub fn disasm(&mut self, address: i64, count: i64) -> ScriptResult<Array> {
        let count = count.clamp(1, 4096) as usize;
        // Long enough for `count` instructions of any length this decodes.
        let mut window = (count * 16).min(64 * 1024);
        let address_u64 = address as u64;

        if let Ok(guard) = self.0.lock() {
            if let Some(binary) = &guard.binary {
                if let Some(sec) = binary.section_containing_for_execution(address_u64) {
                    let end = sec.virtual_address.saturating_add(sec.virtual_size);
                    let avail =
                        usize::try_from(end.saturating_sub(address_u64)).unwrap_or(usize::MAX);
                    if avail == 0 {
                        return Err(fail(format!(
                            "address 0x{address:x} is beyond section bounds"
                        )));
                    }
                    window = window.min(avail);
                }
            }
        }

        let bytes = self.read_bytes_partial(address_u64, window)?;
        self.with_session("disassemble", |s| {
            let Some(decoder) = s.decoder.as_ref() else {
                return Err(fail(
                    "no disassembler for this binary's language, so there is nothing to show",
                ));
            };
            let decoded = decoder
                .decode_window(&bytes, address as u64, count)
                .map_err(|e| fail(format!("could not decode at 0x{address:x}: {e}")))?;
            Ok(decoded
                .iter()
                .map(|insn| {
                    let mut m = Map::new();
                    m.insert("address".into(), Dynamic::from(insn.address as i64));
                    m.insert("length".into(), Dynamic::from(insn.length as i64));
                    m.insert("text".into(), Dynamic::from(insn.text()));
                    m.insert("mnemonic".into(), Dynamic::from(insn.mnemonic.clone()));
                    m.insert("is_call".into(), Dynamic::from(insn.is_call));
                    m.insert("is_return".into(), Dynamic::from(insn.is_return));
                    m.insert("is_branch".into(), Dynamic::from(insn.is_branch));
                    m.insert(
                        "target".into(),
                        match insn.branch_target {
                            Some(t) => Dynamic::from(t as i64),
                            None => Dynamic::UNIT,
                        },
                    );
                    Dynamic::from_map(m)
                })
                .collect())
        })?
    }

    /// The instructions at the program counter.
    pub fn disasm_here(&mut self, count: i64) -> ScriptResult<Array> {
        let pc = self.pc()?;
        self.disasm(pc, count)
    }

    fn read_bytes_partial(&mut self, address: u64, size: usize) -> ScriptResult<Vec<u8>> {
        self.with("read memory", |b| {
            b.read_memory_partial(address, size).map_err(fail)
        })
    }

    /// Everything that has happened since this was last called.
    pub fn events(&mut self) -> ScriptResult<Array> {
        self.with_session("read events", |s| {
            s.pending
                .drain(..)
                .map(|event| Dynamic::from_map(event_map(&event)))
                .collect()
        })
    }

    /// What the program has written to its own output since this was last
    /// called.
    ///
    /// Takes only the output, so a later `events()` still sees everything
    /// else that happened.
    pub fn output(&mut self) -> ScriptResult<String> {
        self.with_session("read the program's output", |s| {
            let mut text = String::new();
            s.pending.retain(|event| match event {
                DebugEvent::OutputString { message } => {
                    text.push_str(message);
                    false
                }
                _ => true,
            });
            text
        })
    }
}

fn seek_to(b: &mut dyn ExecutionBackend, requested: u64) -> ScriptResult<Map> {
    b.seek_step(requested).map_err(fail)?;
    let mut out = Map::new();
    out.insert("requested".into(), Dynamic::from(requested as i64));
    out.insert(
        "reached".into(),
        b.execution_step()
            .map(|n| Dynamic::from(n as i64))
            .unwrap_or(Dynamic::UNIT),
    );
    out.insert(
        "reason".into(),
        Dynamic::from(b.stop_reason().unwrap_or_else(|| "stopped".into())),
    );
    Ok(out)
}

fn apply_register_write(
    regs: &mut fission_dynamic::debug::types::RegisterState,
    name: &str,
    raw: u64,
) -> Result<(), String> {
    let is_arm32_r15 = name.eq_ignore_ascii_case("r15")
        && regs.get("rip").is_none()
        && regs.get("eip").is_none()
        && regs.get("pc").is_none()
        && regs.get("r15").is_some();
    if name.eq_ignore_ascii_case("pc") {
        regs.pc = raw;
        if regs.get("pc").is_some() {
            regs.set("pc", raw);
        } else if regs.get("rip").is_some() {
            regs.set("rip", raw);
        } else if regs.get("eip").is_some() {
            regs.set("eip", raw);
        } else if regs.get("r15").is_some() {
            regs.set("r15", raw);
        }
        return Ok(());
    }
    if regs.get(name).is_none() {
        return Err(format!("this machine has no register {name}"));
    }
    if name.eq_ignore_ascii_case("rip") || name.eq_ignore_ascii_case("eip") || is_arm32_r15 {
        regs.pc = raw;
    }
    regs.set(name, raw);
    Ok(())
}

/// A register's value by name. `pc` is the program counter whatever the
/// architecture calls it (`rip`, `eip`, `pc`): `regs()` already reports it under
/// that name, but `reg("pc")` looked only at the named entries and failed on
/// any machine that does not list a register called `pc`.
fn register_value(regs: &fission_dynamic::debug::types::RegisterState, name: &str) -> Option<u64> {
    if name.eq_ignore_ascii_case("pc") {
        return Some(regs.pc);
    }
    regs.get(name)
}

fn event_map(event: &DebugEvent) -> Map {
    let mut m = Map::new();
    let mut set = |k: &str, v: Dynamic| {
        m.insert(k.into(), v);
    };
    match event {
        DebugEvent::ProcessCreated { pid, .. } => {
            set("event", Dynamic::from("process_created".to_string()));
            set("pid", Dynamic::from(*pid as i64));
        }
        DebugEvent::ProcessExited { exit_code } => {
            set("event", Dynamic::from("process_exited".to_string()));
            set("exit_code", Dynamic::from(*exit_code as i64));
        }
        DebugEvent::BreakpointHit { address, .. } => {
            set("event", Dynamic::from("breakpoint_hit".to_string()));
            set("address", Dynamic::from(*address as i64));
        }
        DebugEvent::WatchpointHit {
            address,
            size,
            write,
            pc,
            ..
        } => {
            set("event", Dynamic::from("watchpoint_hit".to_string()));
            set("address", Dynamic::from(*address as i64));
            set("size", Dynamic::from(*size as i64));
            set("write", write.map_or(Dynamic::UNIT, Dynamic::from));
            set("pc", Dynamic::from(*pc as i64));
        }
        DebugEvent::SingleStep { .. } => {
            set("event", Dynamic::from("single_step".to_string()));
        }
        DebugEvent::Interrupted { .. } => {
            set("event", Dynamic::from("interrupted".to_string()));
        }
        DebugEvent::OutputString { message } => {
            set("event", Dynamic::from("output".to_string()));
            set("message", Dynamic::from(message.clone()));
        }
        DebugEvent::Exception { code, address, .. } => {
            set("event", Dynamic::from("exception".to_string()));
            set("code", Dynamic::from(*code as i64));
            set("address", Dynamic::from(*address as i64));
        }
        DebugEvent::ThreadCreated { thread_id } | DebugEvent::ThreadExited { thread_id } => {
            // Still `"thread"`, which scripts already match on, with the
            // direction the two used to share one shape without.
            set("event", Dynamic::from("thread".to_string()));
            set("thread_id", Dynamic::from(*thread_id as i64));
            let state = if matches!(event, DebugEvent::ThreadCreated { .. }) {
                "created"
            } else {
                "exited"
            };
            set("state", Dynamic::from(state.to_string()));
        }
        DebugEvent::DllLoaded { base_address, name } => {
            set("event", Dynamic::from("dll_loaded".to_string()));
            set("base", Dynamic::from(*base_address as i64));
            set("name", Dynamic::from(name.clone()));
        }
        DebugEvent::DllUnloaded { base_address } => {
            set("event", Dynamic::from("dll_unloaded".to_string()));
            set("base", Dynamic::from(*base_address as i64));
        }
        DebugEvent::UnimplementedCall { name, address } => {
            set("event", Dynamic::from("unimplemented_call".to_string()));
            set("name", Dynamic::from(name.clone()));
            set("address", Dynamic::from(*address as i64));
        }
    }
    m
}

pub fn register(engine: &mut rhai::Engine) {
    engine
        .register_type_with_name::<MachineHost>("Machine")
        .register_fn("bp", MachineHost::breakpoint)
        .register_fn("rm_bp", MachineHost::remove_breakpoint)
        .register_fn("watch", MachineHost::watch_write)
        .register_fn("watch", MachineHost::watch)
        .register_fn("unwatch", MachineHost::unwatch)
        .register_fn("resume", MachineHost::resume)
        .register_fn("step", MachineHost::step)
        .register_fn("step_over", MachineHost::step_over)
        .register_fn("step_out", MachineHost::step_out)
        .register_fn("step_count", MachineHost::step_count)
        .register_fn("seek", MachineHost::seek)
        .register_fn("back_step", MachineHost::back_step)
        .register_fn("finished", MachineHost::finished)
        .register_fn("stop_reason", MachineHost::stop_reason)
        .register_fn("pc", MachineHost::pc)
        .register_fn("reg", MachineHost::reg)
        .register_fn("regs", MachineHost::regs)
        .register_fn("set_reg", MachineHost::set_reg)
        .register_fn("read", MachineHost::read)
        .register_fn("read_string", MachineHost::read_string)
        .register_fn("write", MachineHost::write)
        .register_fn("disasm", MachineHost::disasm)
        .register_fn("disasm", MachineHost::disasm_here)
        .register_fn("events", MachineHost::events)
        .register_fn("output", MachineHost::output);
}

#[cfg(test)]
mod reg_and_event_tests {
    use super::*;

    fn text(m: &Map, key: &str) -> String {
        m.get(key)
            .and_then(|v| v.clone().into_string().ok())
            .unwrap_or_default()
    }

    #[test]
    fn a_thread_event_says_whether_the_thread_was_created_or_exited() {
        let created = event_map(&DebugEvent::ThreadCreated { thread_id: 7 });
        let exited = event_map(&DebugEvent::ThreadExited { thread_id: 7 });
        assert_eq!(text(&created, "event"), "thread");
        assert_eq!(text(&exited, "event"), "thread");
        assert_eq!(text(&created, "state"), "created");
        assert_eq!(text(&exited, "state"), "exited");
    }

    #[test]
    fn pc_is_readable_on_a_machine_with_no_register_called_pc() {
        let regs = fission_dynamic::debug::types::RegisterState::at(0x401000).with("rax", 5);
        assert_eq!(register_value(&regs, "pc"), Some(0x401000));
        assert_eq!(register_value(&regs, "PC"), Some(0x401000));
        // Positive control: an ordinary register is unaffected, a missing one is missing.
        assert_eq!(register_value(&regs, "rax"), Some(5));
        assert_eq!(register_value(&regs, "nope"), None);
    }

    #[test]
    fn apply_register_write_handles_pc_rip_eip_and_preserves_x64_r15() {
        let mut x64 = fission_dynamic::debug::types::RegisterState::at(0x401000)
            .with("RIP", 0x401000)
            .with("R15", 0x1111);
        apply_register_write(&mut x64, "pc", 0x402000).expect("set pc on x64");
        assert_eq!(x64.pc, 0x402000);
        assert_eq!(x64.get("RIP"), Some(0x402000));
        assert!(x64.get("pc").is_none());

        // R15 on x86-64 is a GPR and must NOT overwrite regs.pc.
        apply_register_write(&mut x64, "R15", 0x2222).expect("set R15 GPR on x64");
        assert_eq!(x64.pc, 0x402000);
        assert_eq!(x64.get("R15"), Some(0x2222));

        let mut x86 = fission_dynamic::debug::types::RegisterState::at(0x1000).with("EIP", 0x1000);
        apply_register_write(&mut x86, "eip", 0x1234).expect("set eip on x86");
        assert_eq!(x86.pc, 0x1234);
        assert_eq!(x86.get("EIP"), Some(0x1234));

        let mut arm = fission_dynamic::debug::types::RegisterState::at(0x2000).with("r15", 0x2000);
        apply_register_write(&mut arm, "r15", 0x2400).expect("set r15 PC on ARM32");
        assert_eq!(arm.pc, 0x2400);
        assert_eq!(arm.get("r15"), Some(0x2400));

        assert!(apply_register_write(&mut x64, "no_such_reg", 1).is_err());
    }
}
