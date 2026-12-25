//! The JSON a debug session answers with.
//!
//! One vocabulary for every front end that drives an [`ExecutionBackend`]:
//! the CLI's `debug session` frames and the wasm module's emulator session
//! print the same objects for the same stop, so a reader of one can read the
//! other. Addresses and register values are `0x`-prefixed lowercase hex
//! strings; register names are lowercase.

use serde_json::{Value, json};

use super::traits::ExecutionBackend;
use super::types::{DebugEvent, DebugStatus, MemoryBpKind, RegisterState};
use fission_core::{FissionError, Result as FissionResult};
use fission_emulator::call_stack::{CallFrame, FrameOrigin};
use fission_emulator::reverse::ReverseOutcome;
use fission_loader::loader::LoadedBinary;

/// `{"pc": "0x..", "<name>": "0x..", ...}`.
pub fn registers_json(regs: &RegisterState) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("pc".into(), json!(format!("0x{:x}", regs.pc)));
    for (name, value) in regs.iter() {
        map.insert(name.to_ascii_lowercase(), json!(format!("0x{value:x}")));
    }
    Value::Object(map)
}

/// One event, tagged by `"event"`.
pub fn event_json(event: &DebugEvent) -> Value {
    match event {
        DebugEvent::ProcessCreated {
            pid,
            main_thread_id,
        } => json!({
            "event": "process_created", "pid": pid, "main_thread_id": main_thread_id,
        }),
        DebugEvent::ProcessExited { exit_code } => json!({
            "event": "process_exited", "exit_code": exit_code,
        }),
        DebugEvent::ThreadCreated { thread_id } => json!({
            "event": "thread_created", "thread_id": thread_id,
        }),
        DebugEvent::ThreadExited { thread_id } => json!({
            "event": "thread_exited", "thread_id": thread_id,
        }),
        DebugEvent::DllLoaded { base_address, name } => json!({
            "event": "dll_loaded", "base": format!("0x{base_address:x}"), "name": name,
        }),
        DebugEvent::DllUnloaded { base_address } => json!({
            "event": "dll_unloaded", "base": format!("0x{base_address:x}"),
        }),
        DebugEvent::BreakpointHit { address, thread_id } => json!({
            "event": "breakpoint_hit", "address": format!("0x{address:x}"), "thread_id": thread_id,
        }),
        DebugEvent::WatchpointHit {
            address,
            size,
            write,
            pc,
            procedure,
            thread_id,
        } => json!({
            "event": "watchpoint_hit",
            "address": format!("0x{address:x}"),
            "size": size,
            "write": write,
            "pc": format!("0x{pc:x}"),
            "procedure": procedure,
            "thread_id": thread_id,
        }),
        DebugEvent::SingleStep { thread_id } => json!({
            "event": "single_step", "thread_id": thread_id,
        }),
        DebugEvent::Exception {
            code,
            address,
            first_chance,
        } => json!({
            "event": "exception",
            "code": code,
            "address": format!("0x{address:x}"),
            "first_chance": first_chance,
        }),
        DebugEvent::Interrupted { thread_id } => json!({
            "event": "interrupted", "thread_id": thread_id,
        }),
        DebugEvent::OutputString { message } => json!({
            "event": "output", "message": message,
        }),
        DebugEvent::UnimplementedCall { name, address } => json!({
            "event": "unimplemented_call", "name": name, "address": format!("0x{address:x}"),
        }),
    }
}

/// The most frames [`backtrace_json`] lists. `total` still counts every live
/// call, so a deep recursion is shown as deep, not as short.
pub const MAX_BACKTRACE_FRAMES: usize = 256;

/// The calls a stopped program is inside, innermost first.
///
/// `frames` is the backend's call stack outermost first, as
/// [`ExecutionBackend::backtrace`] returns it; `dropped` is how many
/// outermost frames the backend no longer holds
/// ([`ExecutionBackend::backtrace_dropped`]). `total` is the real depth, held
/// plus dropped, so a capped or truncated stack is never presented as the
/// whole of it. `symbol` is a symbol that starts exactly at `callee`, else
/// null; `procedure` is the emulator's own stub, when the callee is one.
pub fn backtrace_json(frames: &[CallFrame], dropped: u64, binary: &LoadedBinary) -> Value {
    let total = (frames.len() as u64).saturating_add(dropped);
    let listed: Vec<Value> = frames
        .iter()
        .rev()
        .take(MAX_BACKTRACE_FRAMES)
        .enumerate()
        .map(|(index, frame)| {
            json!({
                "index": index,
                "callee": format!("0x{:x}", frame.callee),
                "call_site": format!("0x{:x}", frame.call_site),
                "return_address": format!("0x{:x}", frame.return_address),
                "symbol": exact_symbol(binary, frame.callee),
                "procedure": frame.procedure,
                "origin": match frame.origin {
                    FrameOrigin::Call => "call",
                    FrameOrigin::Start => "start",
                },
            })
        })
        .collect();
    json!({ "action": "backtrace", "total": total, "frames": listed })
}

/// The name of a function that starts exactly at `address`, if the loader
/// knows one. Never the function containing it.
fn exact_symbol(binary: &LoadedBinary, address: u64) -> Option<String> {
    let inner = binary.inner();
    inner
        .functions
        .iter()
        .find(|f| f.address == address && !f.name.is_empty() && !f.is_scan_inferred())
        .map(|f| f.name.clone())
        .or_else(|| inner.global_symbols.get(&address).cloned())
}

/// [`backtrace_json`] for whatever the backend is running.
pub fn backtrace_payload(backend: &dyn ExecutionBackend) -> FissionResult<Value> {
    let frames = backend.backtrace()?;
    let binary = backend.loaded_binary().ok_or_else(|| {
        fission_core::err!(
            debug,
            "this backend has no loaded program to name frames from"
        )
    })?;
    Ok(backtrace_json(&frames, backend.backtrace_dropped(), binary))
}

fn hex_string(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What `output` answers: both streams as lossy text for reading and as hex
/// for exactness (binary output survives the round trip), with byte counts.
pub fn output_json(stdout: &[u8], stderr: &[u8]) -> Value {
    let stream = |bytes: &[u8]| {
        json!({
            "text": String::from_utf8_lossy(bytes),
            "hex": hex_string(bytes),
            "bytes": bytes.len(),
        })
    };
    json!({ "action": "output", "stdout": stream(stdout), "stderr": stream(stderr) })
}

/// [`output_json`] for whatever the backend is running.
pub fn output_payload(backend: &dyn ExecutionBackend) -> FissionResult<Value> {
    let (stdout, stderr) = backend.output()?;
    Ok(output_json(&stdout, &stderr))
}

/// `r`/`w`/`x` or `-`, in that order, from a mapping's protection bits.
fn perms_string(prot: u8) -> String {
    use fission_emulator::pcode::page_map::prot as p;
    [(p::READ, 'r'), (p::WRITE, 'w'), (p::EXEC, 'x')]
        .iter()
        .map(|&(bit, c)| if prot & bit != 0 { c } else { '-' })
        .collect()
}

/// What `maps` answers: the mappings, sorted by start.
pub fn maps_json(maps: &[fission_emulator::pcode::page_map::GuestMapping]) -> Value {
    let mut sorted = maps.to_vec();
    sorted.sort_by_key(|m| m.start);
    let listed: Vec<Value> = sorted
        .iter()
        .map(|m| {
            json!({
                "start": format!("0x{:x}", m.start),
                "end": format!("0x{:x}", m.end),
                "perms": perms_string(m.prot),
                "anon": m.anon,
            })
        })
        .collect();
    json!({ "action": "maps", "mappings": listed })
}

/// [`maps_json`] for whatever the backend is running.
pub fn maps_payload(backend: &dyn ExecutionBackend) -> FissionResult<Value> {
    Ok(maps_json(&backend.maps()?))
}

/// What `read --partial` answers: the bytes as hex with `??` for each
/// unmapped byte, and the unmapped `[start, end)` ranges.
pub fn partial_read_json(
    address: u64,
    size: usize,
    bytes: &[u8],
    unmapped: &[(u64, u64)],
) -> Value {
    let hex: String = bytes
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let at = address.saturating_add(i as u64);
            if unmapped.iter().any(|&(s, e)| s <= at && at < e) {
                "??".to_string()
            } else {
                format!("{b:02x}")
            }
        })
        .collect();
    let ranges: Vec<Value> = unmapped
        .iter()
        .map(|&(s, e)| json!([format!("0x{s:x}"), format!("0x{e:x}")]))
        .collect();
    json!({
        "action": "read",
        "address": format!("0x{address:x}"),
        "size": size,
        "bytes": hex,
        "unmapped": ranges,
    })
}

/// The most bytes one `read` answers (1 MiB): the reply is hex, so it is
/// twice that in JSON. A memory view reads a screenful at a time. Shared by
/// the CLI session and the wasm module so both refuse the same requests.
pub const MAX_READ_BYTES: usize = 1 << 20;

/// What `read` answers: the bytes as hex, or with `partial` the bytes with
/// `??` for each unmapped byte and the unmapped ranges. Refuses a `size`
/// over [`MAX_READ_BYTES`] before anything is allocated or read.
pub fn read_payload(
    backend: &dyn ExecutionBackend,
    address: u64,
    size: usize,
    partial: bool,
) -> FissionResult<Value> {
    if size > MAX_READ_BYTES {
        return Err(fission_core::err!(
            debug,
            "a read is at most {MAX_READ_BYTES} bytes ({size} asked); read in pieces"
        ));
    }
    if partial {
        let (bytes, unmapped) = backend.read_memory_masked(address, size)?;
        return Ok(partial_read_json(address, size, &bytes, &unmapped));
    }
    let bytes = backend.read_memory(address, size)?;
    Ok(json!({
        "action": "read",
        "address": format!("0x{address:x}"),
        "size": bytes.len(),
        "bytes": hex_string(&bytes),
    }))
}

/// What `mem-bp` answers.
pub fn memory_breakpoint_json(address: u64, size: usize, kind: MemoryBpKind) -> Value {
    json!({
        "action": "set_memory_breakpoint",
        "address": format!("0x{address:x}"),
        "size": size,
        "kind": format!("{kind:?}").to_ascii_lowercase(),
    })
}

/// What `rm-mem-bp` answers.
pub fn remove_memory_breakpoint_json(address: u64) -> Value {
    json!({ "action": "remove_memory_breakpoint", "address": format!("0x{address:x}") })
}

/// Every event the backend has queued, oldest first, and the error that ended
/// the reading, if one did.
pub fn drain_events(backend: &mut dyn ExecutionBackend) -> (Vec<Value>, Option<FissionError>) {
    let mut out = Vec::new();
    loop {
        match backend.poll_event(0) {
            Ok(Some(event)) => out.push(event_json(&event)),
            Ok(None) => return (out, None),
            Err(error) => return (out, Some(error)),
        }
    }
}

/// The thread register and stack commands act on: the selected one, else
/// `fallback`.
pub fn active_thread(backend: &mut dyn ExecutionBackend, fallback: u32) -> u32 {
    backend.get_state().selected_thread_id().unwrap_or(fallback)
}

/// What a command that ran the machine (`continue`, `step`, `back_step`, ...)
/// answers: where it stopped, how many instructions in, and why.
///
/// Some native backends return from `continue` or `step` while the target is
/// still running. A register read at that point is unsupported by ptrace; the
/// PC is null until a stop event makes the register context readable.
pub fn execution_progress(
    backend: &mut dyn ExecutionBackend,
    thread_id: u32,
    action: &str,
) -> FissionResult<Value> {
    let thread_id = active_thread(backend, thread_id);
    let pc = if backend.get_state().status == DebugStatus::Running {
        Value::Null
    } else {
        json!(format!("0x{:x}", backend.fetch_registers(thread_id)?.pc))
    };
    Ok(json!({
        "action": action,
        "pc": pc,
        // Instructions executed since launch, where the backend counts them:
        // the position `seek` takes.
        "step": backend.execution_step(),
        // Why it stopped, which `Suspended` cannot say: a breakpoint and a
        // program that ran out of code look the same otherwise.
        "stop": backend.stop_reason(),
    }))
}

/// What `reverse_continue` answers: [`execution_progress`] for where the
/// machine is now, plus `outcome` (`hit`, `no_write`, `history_truncated`),
/// `hit` (the write landed on, else null), `first_step` (where the
/// recording starts, for `history_truncated`; else null) and `searched_from`
/// (the step the search started from, for `no_write`; else null).
pub fn reverse_continue_json(
    backend: &mut dyn ExecutionBackend,
    thread_id: u32,
    outcome: &ReverseOutcome,
) -> FissionResult<Value> {
    let mut value = execution_progress(backend, thread_id, "reverse_continue")?;
    let (name, hit, first_step, searched_from) = match outcome {
        ReverseOutcome::Hit(hit) => (
            "hit",
            json!({
                "address": format!("0x{:x}", hit.address),
                "size": hit.size,
                "value": format!("0x{:x}", hit.value),
                "pc": format!("0x{:x}", hit.pc),
                "step": hit.step,
                "procedure": hit.procedure,
            }),
            Value::Null,
            Value::Null,
        ),
        ReverseOutcome::NoWrite { searched_from } => {
            ("no_write", Value::Null, Value::Null, json!(searched_from))
        }
        ReverseOutcome::HistoryTruncated { first_step } => (
            "history_truncated",
            Value::Null,
            json!(first_step),
            Value::Null,
        ),
    };
    value["outcome"] = json!(name);
    value["hit"] = hit;
    value["first_step"] = first_step;
    value["searched_from"] = searched_from;
    Ok(value)
}

/// The session's state: status, selected thread, its PC and the last stop.
pub fn session_state_json(backend: &mut dyn ExecutionBackend, thread_id: u32) -> Value {
    let thread_id = active_thread(backend, thread_id);
    let state = backend.get_state();
    let pc = if state.status == DebugStatus::Running {
        Value::Null
    } else {
        backend
            .fetch_registers(thread_id)
            .ok()
            .map(|registers| json!(format!("0x{:x}", registers.pc)))
            .unwrap_or(Value::Null)
    };
    json!({
        "status": format!("{:?}", state.status).to_ascii_lowercase(),
        "attached_pid": state.attached_pid,
        // `thread_id` and `pc` are always the same thread: the selected one.
        // `event_thread_id` raised the stop `stop` describes; the two differ
        // only after `switch-thread`, until the next reported event.
        "thread_id": state.selected_thread_id(),
        "event_thread_id": state.last_thread_id,
        "pc": pc,
        "stop": backend.stop_reason(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_event_is_tagged_and_its_addresses_are_hex() {
        let hit = event_json(&DebugEvent::BreakpointHit {
            address: 0x201475,
            thread_id: 1,
        });
        assert_eq!(
            hit,
            json!({"event": "breakpoint_hit", "address": "0x201475", "thread_id": 1})
        );
    }

    /// A stub's write names the stub; the guest's own store names none.
    #[test]
    fn a_watchpoint_hit_names_its_procedure_or_null() {
        let hit = |procedure: Option<&str>| {
            event_json(&DebugEvent::WatchpointHit {
                address: 0x7ffd_0000,
                size: 1501,
                write: Some(true),
                pc: 0x1002f01,
                procedure: procedure.map(str::to_string),
                thread_id: 1,
            })
        };
        assert_eq!(
            hit(Some("strcpy")),
            json!({
                "event": "watchpoint_hit", "address": "0x7ffd0000", "size": 1501,
                "write": true, "pc": "0x1002f01", "procedure": "strcpy", "thread_id": 1,
            })
        );
        assert_eq!(hit(None)["procedure"], serde_json::Value::Null);
    }

    /// The cap is checked before anything is allocated or read: a session
    /// with no machine still answers the size error, so a huge `size` can
    /// never reach `read_memory_masked`'s up-front allocation.
    #[test]
    fn an_over_cap_read_is_refused_before_it_is_allocated() {
        let backend = crate::debug::EmulatorBackend::new();
        for partial in [false, true] {
            let error = read_payload(&backend, 0x1000, MAX_READ_BYTES + 1, partial)
                .expect_err("over the cap")
                .to_string();
            assert!(error.contains("a read is at most"), "{error}");
            let error = read_payload(&backend, 0, usize::MAX, partial)
                .expect_err("absurd size")
                .to_string();
            assert!(error.contains("a read is at most"), "{error}");
        }
    }

    /// A read at the cap passes the check (and then fails only because this
    /// backend has no machine).
    #[test]
    fn a_read_at_the_cap_passes_the_size_check() {
        let backend = crate::debug::EmulatorBackend::new();
        let error = read_payload(&backend, 0x1000, MAX_READ_BYTES, false)
            .expect_err("no machine")
            .to_string();
        assert!(!error.contains("a read is at most"), "{error}");
    }

    #[test]
    fn memory_breakpoint_payloads_name_kind_and_address() {
        assert_eq!(
            memory_breakpoint_json(0x7ffd_0000, 8, MemoryBpKind::Write),
            json!({
                "action": "set_memory_breakpoint",
                "address": "0x7ffd0000", "size": 8, "kind": "write",
            })
        );
        assert_eq!(
            memory_breakpoint_json(0x10, 1, MemoryBpKind::Access)["kind"],
            "access"
        );
        assert_eq!(
            remove_memory_breakpoint_json(0x7ffd_0000),
            json!({"action": "remove_memory_breakpoint", "address": "0x7ffd0000"})
        );
    }
}
