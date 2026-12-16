//! The JSON a debug session answers with.
//!
//! One vocabulary for every front end that drives an [`ExecutionBackend`]:
//! the CLI's `debug session` frames and the wasm module's emulator session
//! print the same objects for the same stop, so a reader of one can read the
//! other. Addresses and register values are `0x`-prefixed lowercase hex
//! strings; register names are lowercase.

use serde_json::{Value, json};

use super::traits::ExecutionBackend;
use super::types::{DebugEvent, DebugStatus, RegisterState};
use fission_core::Result as FissionResult;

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
            thread_id,
        } => json!({
            "event": "watchpoint_hit",
            "address": format!("0x{address:x}"),
            "size": size,
            "write": write,
            "pc": format!("0x{pc:x}"),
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
        DebugEvent::OutputString { message } => json!({
            "event": "output", "message": message,
        }),
        DebugEvent::UnimplementedCall { name, address } => json!({
            "event": "unimplemented_call", "name": name, "address": format!("0x{address:x}"),
        }),
    }
}

/// Every event the backend has queued, oldest first.
pub fn drain_events(backend: &mut dyn ExecutionBackend) -> Vec<Value> {
    let mut out = Vec::new();
    while let Ok(Some(event)) = backend.poll_event(0) {
        out.push(event_json(&event));
    }
    out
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
}
