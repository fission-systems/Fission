//! The `debug/1` adapter against the contract's transcripts
//! (`fixtures/debug1`): the test plays the provider's side.

#![cfg(feature = "provider")]

use std::collections::VecDeque;
use std::time::Duration;

use fission_core::FissionError;
use fission_dynamic::debug::provider::{ProviderChannel, ProviderExecutionBackend};
use fission_dynamic::debug::types::{DebugEvent, DebugStatus, MemoryBpKind};
use fission_dynamic::debug::{
    DebugBackendKind, DebugOperation, ExecutionBackend, OperationSupport,
};
use fission_plugin_protocol::{Error, NamespaceInfo, Notification};
use fission_provider::{CallError, ErrorClass, ProviderError};
use serde_json::{Value, json};

const SESSION: &str = include_str!("../../fixtures/debug1/session.jsonl");
const ERRORS: &str = include_str!("../../fixtures/debug1/errors.jsonl");
const BASE: u64 = 0x7ff7_1234_0000;

struct Turn {
    method: String,
    params: Value,
    answer: Result<Value, Error>,
    notes: Vec<Notification>,
    used: bool,
}

struct Replay {
    namespace: NamespaceInfo,
    turns: Vec<Turn>,
    pending: VecDeque<Notification>,
    /// Notifications read ahead of the last response.
    queued: VecDeque<Notification>,
    /// A method that finds the provider dead.
    broken: Option<&'static str>,
    /// `$/log` notifications sent whenever nothing else is there to read.
    chatter: usize,
}

fn stopped(params: Value) -> Notification {
    Notification {
        version: 1,
        method: "debug.stopped".to_string(),
        params,
    }
}

impl Replay {
    fn load(transcript: &str) -> Self {
        let mut namespace = None;
        let mut turns: Vec<Turn> = Vec::new();
        for line in transcript.lines() {
            let line: Value = serde_json::from_str(line).expect("transcript line");
            let expect = &line["expect"];
            let Some(send) = line.get("send") else {
                let note = serde_json::from_value(expect.clone()).expect("notification");
                turns.last_mut().expect("a request first").notes.push(note);
                continue;
            };
            let method = send["method"].as_str().expect("method");
            if method == "hello" {
                let served = expect["result"]["namespaces"][0].clone();
                namespace = Some(serde_json::from_value(served).expect("namespace"));
                continue;
            }
            let answer = match expect.get("error") {
                Some(error) => Err(serde_json::from_value(error.clone()).expect("error")),
                None => Ok(expect["result"].clone()),
            };
            turns.push(Turn {
                method: method.to_string(),
                params: send["params"].clone(),
                answer,
                notes: Vec::new(),
                used: false,
            });
        }
        Self {
            namespace: namespace.expect("hello"),
            turns,
            pending: VecDeque::new(),
            queued: VecDeque::new(),
            broken: None,
            chatter: 0,
        }
    }

    /// A turn that answers before the transcript's own.
    fn first(mut self, method: &str, params: Value, result: Value) -> Self {
        self.turns.insert(
            0,
            Turn {
                method: method.to_string(),
                params,
                answer: Ok(result),
                notes: Vec::new(),
                used: false,
            },
        );
        self
    }

    /// The first `debug.continue` brings this stop instead of its own.
    fn stops_with(mut self, params: Value) -> Self {
        let turn = self
            .turns
            .iter_mut()
            .find(|turn| turn.method == "debug.continue")
            .expect("a continue");
        turn.notes = vec![stopped(params)];
        self
    }

    fn feature(mut self, name: &str, value: Value) -> Self {
        self.namespace.features.insert(name.to_string(), value);
        self
    }
}

/// Every parameter sent is in the transcript's request with the same value.
fn covered(sent: &Value, scripted: &Value) -> bool {
    sent.as_object()
        .expect("params are an object")
        .iter()
        .all(|(key, value)| scripted.get(key) == Some(value))
}

impl ProviderChannel for Replay {
    fn provider_id(&self) -> &str {
        "replay"
    }

    fn namespace(&self) -> Option<&NamespaceInfo> {
        Some(&self.namespace)
    }

    fn call(&mut self, method: &str, params: Value) -> Result<Value, CallError> {
        if self.broken == Some(method) {
            return Err(CallError::Broken(ProviderError {
                provider: "replay".to_string(),
                class: ErrorClass::Failed,
                code: "transport".to_string(),
                message: "gone".to_string(),
                stderr_tail: String::new(),
            }));
        }
        self.queued.append(&mut self.pending);
        let matches = |turn: &Turn| turn.method == method && covered(&params, &turn.params);
        let found = self
            .turns
            .iter()
            .position(|turn| !turn.used && matches(turn))
            // The list of contexts may be asked for after every stop.
            .or_else(|| {
                (method == "debug.contexts.list")
                    .then(|| self.turns.iter().position(matches))
                    .flatten()
            });
        let Some(at) = found else {
            // A transcript that does not list contexts answers as a provider
            // that cannot: the adapter keeps the ones it has seen.
            if method == "debug.contexts.list" {
                return Err(CallError::Remote(Error::new("unsupported", "not scripted")));
            }
            panic!("the transcript has no turn for {method} {params}");
        };
        let turn = &mut self.turns[at];
        turn.used = true;
        self.pending.extend(turn.notes.iter().cloned());
        turn.answer.clone().map_err(CallError::Remote)
    }

    fn next_notification(
        &mut self,
        _timeout: Duration,
    ) -> Result<Option<Notification>, ProviderError> {
        if let Some(note) = self.queued.pop_front().or_else(|| self.pending.pop_front()) {
            return Ok(Some(note));
        }
        if self.chatter == 0 {
            return Ok(None);
        }
        self.chatter -= 1;
        assert!(self.chatter > 0, "the poll reads on past its deadline");
        Ok(Some(Notification {
            version: 1,
            method: "$/log".to_string(),
            params: json!({}),
        }))
    }

    fn queued_notification(&mut self) -> Option<Notification> {
        self.queued.pop_front()
    }

    fn shutdown(&mut self) -> Result<(), CallError> {
        Ok(())
    }
}

fn backend(replay: Replay) -> ProviderExecutionBackend {
    ProviderExecutionBackend::new(Box::new(replay)).expect("adapter")
}

fn attached(replay: Replay) -> ProviderExecutionBackend {
    let mut backend = backend(replay);
    backend.attach(4242).expect("attach");
    backend
}

#[test]
fn the_third_party_session_transcript_replays() {
    let mut backend = attached(Replay::load(SESSION));
    assert_eq!(backend.attached_pid(), Some(4242));
    assert_eq!(backend.get_state().status, DebugStatus::Suspended);
    assert_eq!(backend.get_state().selected_thread_id(), Some(4250));
    assert_eq!(backend.stop_reason().as_deref(), Some("interrupted"));

    let mut registers = backend.fetch_registers(4250).expect("registers");
    assert_eq!(registers.pc, BASE);
    assert_eq!(registers.get("rax"), Some(0x42));
    registers.set("rax", 1);
    backend.set_registers(4250, &registers).expect("write RAX");

    assert_eq!(
        backend.read_memory(BASE, 4).expect("read"),
        [0x48, 0x83, 0xec, 0x28]
    );
    backend.write_memory(BASE + 0x1000, &[0x90]).expect("write");
    backend
        .set_sw_breakpoint(BASE + 0x1010)
        .expect("breakpoint");

    backend.step_over().expect("step over");
    assert!(matches!(
        backend.poll_event(0).expect("poll"),
        Some(DebugEvent::SingleStep { thread_id: 4250 })
    ));

    backend.continue_execution().expect("continue");
    assert_eq!(backend.get_state().status, DebugStatus::Running);
    assert_eq!(backend.stop_reason(), None);
    assert!(matches!(
        backend.poll_event(100).expect("poll"),
        Some(DebugEvent::BreakpointHit { address, thread_id: 4250 }) if address == BASE + 0x1010
    ));
    assert_eq!(
        backend.stop_reason().as_deref(),
        Some("breakpoint:0x7ff712341010")
    );
    assert!(backend.poll_event(0).expect("poll").is_none());

    let modules = backend.list_modules().expect("modules");
    assert_eq!(modules.modules[0].name, "target.exe");
    assert_eq!(modules.modules[0].mappings[0].runtime_end, BASE + 28672);

    backend.remove_sw_breakpoint(BASE + 0x1010).expect("remove");
    backend.continue_execution().expect("continue again");
    backend.pause().expect("interrupt");
    assert!(matches!(
        backend.poll_event(100).expect("poll"),
        Some(DebugEvent::Interrupted { thread_id: 4250 })
    ));
    backend.detach().expect("detach");
    assert!(!backend.is_attached());
}

/// A stop the client never read belongs to the run before the next command:
/// it is reported, and does not end the run that came after it.
#[test]
fn a_stop_left_unread_does_not_stop_the_next_run() {
    let mut backend = attached(Replay::load(SESSION));
    backend.continue_execution().expect("continue");
    backend.continue_execution().expect("continue again");
    assert!(matches!(
        backend.poll_event(0).expect("poll"),
        Some(DebugEvent::BreakpointHit { address, .. }) if address == BASE + 0x1010
    ));
    assert!(backend.poll_event(0).expect("poll").is_none());
    assert_eq!(backend.get_state().status, DebugStatus::Running);
}

#[test]
fn a_stop_left_unread_is_reported_before_a_later_steps_own() {
    let mut backend = attached(Replay::load(SESSION));
    backend.continue_execution().expect("continue");
    backend.step_over().expect("step over");
    assert!(matches!(
        backend.poll_event(0).expect("poll"),
        Some(DebugEvent::BreakpointHit { .. })
    ));
    assert!(matches!(
        backend.poll_event(0).expect("poll"),
        Some(DebugEvent::SingleStep { .. })
    ));
    assert_eq!(backend.stop_reason().as_deref(), Some("stepped"));
}

#[test]
fn target_errors_keep_their_code_and_the_session_usable() {
    let mut backend = backend(Replay::load(ERRORS));
    let error = backend.read_memory(BASE, 4).expect_err("detached");
    assert!(error.to_string().contains("bad_state"), "{error}");
    backend.attach(4242).expect("attach");
    let error = backend.read_memory(0x10, 4).expect_err("unmapped");
    assert!(error.to_string().contains("unmapped"), "{error}");

    // A `timeout` answer to a step: the target runs on and stops later.
    backend.step_over().expect("step");
    assert_eq!(backend.get_state().status, DebugStatus::Running);
    assert!(matches!(
        backend.poll_event(100).expect("poll"),
        Some(DebugEvent::SingleStep { .. })
    ));

    let error = backend.detach().expect_err("the release failed");
    assert!(error.to_string().contains("target"), "{error}");
    assert!(backend.is_attached());
    backend.detach().expect("detach");
}

#[test]
fn a_broken_provider_is_told_apart_from_a_target_error() {
    let mut replay = Replay::load(SESSION);
    replay.broken = Some("debug.memory.read");
    let backend = attached(replay);
    match backend.read_memory(BASE, 4) {
        Err(FissionError::Io(io)) => assert!(
            io.get_ref()
                .is_some_and(|inner| inner.is::<ProviderError>()),
            "{io}"
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn capabilities_follow_the_advertised_methods() {
    let report = backend(Replay::load(SESSION)).capabilities();
    assert_eq!(report.backend, DebugBackendKind::Provider);
    let supported = |operation| {
        report.operation(operation).expect("listed").support == OperationSupport::Supported
    };
    use DebugOperation as Op;
    for operation in [
        Op::Attach,
        Op::Detach,
        Op::ContinueExecution,
        Op::PollEvent,
        Op::SingleStep,
        Op::StepOver,
        Op::Pause,
        Op::SoftwareBreakpoints,
        Op::RegisterRead,
        Op::RegisterWrite,
        Op::MemoryRead,
        Op::MemoryWrite,
        Op::ModuleList,
        Op::ThreadList,
        Op::ThreadSwitch,
        Op::StackPeek,
    ] {
        assert!(supported(operation), "{operation:?}");
    }
    for operation in [
        Op::Launch,
        Op::StepOut,
        Op::MemBp,
        Op::MemoryWatchpoints,
        Op::HardwareBreakpoints,
        Op::BreakpointList,
        Op::RemoteMemoryAllocate,
        Op::ModuleExports,
    ] {
        assert!(!supported(operation), "{operation:?}");
    }
}

#[test]
fn a_pulling_or_async_stepping_provider_is_refused() {
    for feature in ["pull_events", "async_step"] {
        let replay = Replay::load(SESSION).feature(feature, json!(true));
        let error = ProviderExecutionBackend::new(Box::new(replay))
            .err()
            .expect("refused");
        assert!(error.to_string().contains(feature), "{error}");
    }
}

#[test]
fn stops_without_a_process_exit_code_invent_none() {
    let replay = Replay::load(SESSION).stops_with(json!({
        "reason": "exception", "context": 4250, "pc": "0x10", "exception": 3221225477u32,
    }));
    let mut backend = attached(replay);
    backend.continue_execution().expect("continue");
    assert!(matches!(
        backend.poll_event(0).expect("poll"),
        Some(DebugEvent::Exception {
            code: 0xC000_0005,
            address: 0x10,
            first_chance: None
        })
    ));
}

#[test]
fn an_exit_is_reported_with_the_code_the_provider_gave() {
    for (params, expected) in [
        (json!({"reason": "exited", "exit_code": 3}), Some(3)),
        (json!({"reason": "exited"}), None),
    ] {
        let mut backend = attached(Replay::load(SESSION).stops_with(params));
        backend.continue_execution().expect("continue");
        let event = backend.poll_event(0).expect("poll");
        match expected {
            Some(code) => assert!(
                matches!(event, Some(DebugEvent::ProcessExited { exit_code }) if exit_code == code)
            ),
            None => assert!(event.is_none(), "{event:?}"),
        }
        assert_eq!(backend.get_state().status, DebugStatus::Terminated);
        assert_eq!(backend.stop_reason().as_deref(), Some("exited"));
    }
}

#[test]
fn a_watchpoint_stop_names_the_watched_range() {
    let replay = Replay::load(SESSION)
        .feature("breakpoint_kinds", json!(["software", "watch"]))
        .first(
            "debug.breakpoint.set",
            json!({"address": "0x2000", "kind": "watch", "access": "w", "size": 4}),
            json!({"id": 7}),
        );
    let replay = replay.stops_with(json!({
        "reason": "watchpoint", "context": 4250, "pc": "0x1000", "breakpoint": 7,
    }));
    let mut backend = attached(replay);
    backend
        .set_memory_breakpoint(0x2000, 4, MemoryBpKind::Write)
        .expect("watch");
    backend.continue_execution().expect("continue");
    assert!(matches!(
        backend.poll_event(0).expect("poll"),
        Some(DebugEvent::WatchpointHit {
            address: 0x2000,
            size: 4,
            write: Some(true),
            pc: 0x1000,
            thread_id: 4250,
            ..
        })
    ));
}

#[test]
fn stack_peek_reads_slots_above_the_stack_pointer() {
    let replay = Replay::load(SESSION)
        .first(
            "debug.registers.read",
            json!({"context": 4250}),
            json!([
                {"name": "RIP", "bits": 64, "value": "0x10"},
                {"name": "RSP", "bits": 64, "value": "0x1000"},
            ]),
        )
        .first(
            "debug.memory.read",
            json!({"address": "0x1010", "size": 8}),
            json!({"address": "0x1010", "bytes": "0100000000000000"}),
        );
    let backend = attached(replay);
    assert_eq!(backend.stack_peek(2).expect("peek"), 1);
}

#[test]
fn a_long_read_is_split_at_the_advertised_limit_and_a_short_answer_fails() {
    let replay = Replay::load(SESSION)
        .feature("max_read", json!(4))
        .first(
            "debug.memory.read",
            json!({"address": "0x100", "size": 4}),
            json!({"address": "0x100", "bytes": "01020304"}),
        )
        .first(
            "debug.memory.read",
            json!({"address": "0x104", "size": 2}),
            json!({"address": "0x104", "bytes": "0506"}),
        )
        .first(
            "debug.memory.read",
            json!({"address": "0x200", "size": 4}),
            json!({"address": "0x200", "bytes": "01"}),
        );
    let backend = attached(replay);
    assert_eq!(
        backend.read_memory(0x100, 6).expect("read"),
        [1, 2, 3, 4, 5, 6]
    );
    backend.read_memory(0x200, 4).expect_err("short answer");
}

fn is_provider_error(error: &FissionError) -> bool {
    matches!(error, FissionError::Io(io)
        if io.get_ref().is_some_and(|inner| inner.is::<ProviderError>()))
}

#[test]
fn a_malformed_stop_is_a_broken_provider_wherever_it_is_read() {
    for params in [
        json!({"reason": 5}),
        json!({"reason": "breakpoint"}),
        json!({"reason": "breakpoint", "context": 4250, "pc": "here"}),
    ] {
        let running = || {
            let mut backend = attached(Replay::load(SESSION).stops_with(params.clone()));
            backend.continue_execution().expect("continue");
            backend
        };
        let error = running().poll_event(0).expect_err("poll");
        assert!(is_provider_error(&error), "{error}");
        let error = running().continue_execution().expect_err("continue");
        assert!(is_provider_error(&error), "{error}");
        // Read with the answer to the detach, which did release the target.
        let mut backend = running();
        let error = backend.detach().expect_err("detach");
        assert!(is_provider_error(&error), "{error}");
        assert!(!backend.is_attached());
    }
}

#[test]
fn a_malformed_context_list_is_a_broken_provider() {
    let replay =
        Replay::load(SESSION).first("debug.contexts.list", json!({}), json!([{"id": 1.5}]));
    let error = attached(replay).step_over().expect_err("step");
    assert!(is_provider_error(&error), "{error}");
}

#[test]
fn chatter_does_not_hold_a_poll_past_its_deadline() {
    for timeout_ms in [0, 20] {
        let mut replay = Replay::load(SESSION).stops_with(json!({}));
        for turn in &mut replay.turns {
            turn.notes.clear();
        }
        replay.chatter = 5_000_000;
        let mut backend = attached(replay);
        backend.continue_execution().expect("continue");
        assert!(backend.poll_event(timeout_ms).expect("poll").is_none());
        assert_eq!(backend.get_state().status, DebugStatus::Running);
    }
}

/// The width is the provider's word, a few bytes of a frame: it must not size
/// an allocation.
#[test]
fn registers_wider_than_any_machine_are_refused() {
    let with = |registers: Value| {
        attached(Replay::load(SESSION).first(
            "debug.registers.read",
            json!({"context": 4250}),
            registers,
        ))
    };
    let pc = json!({"name": "RIP", "bits": 64, "value": "0x10"});
    let one = json!([pc, {"name": "ZMM0", "bits": u32::MAX, "value": "0x1"}]);
    // Each is no wider than a real one; together they are.
    let many: Vec<Value> = std::iter::once(pc.clone())
        .chain((0..1100).map(|n| json!({"name": format!("T{n}"), "bits": 8192, "value": "0x1"})))
        .collect();
    for registers in [one, json!(many)] {
        let error = with(registers).fetch_registers(4250).expect_err("refused");
        assert!(is_provider_error(&error), "{error}");
    }

    let state = with(json!([pc, {"name": "TMM0", "bits": 8192, "value": "0x102"}]))
        .fetch_registers(4250)
        .expect("a tile register");
    let bytes = state.get_bytes("TMM0").expect("TMM0");
    assert_eq!((bytes.len(), &bytes[..3]), (1024, &[2, 1, 0][..]));
}

#[test]
fn contexts_keep_distinct_ids() {
    let replay = Replay::load(SESSION).first(
        "debug.contexts.list",
        json!({}),
        json!([
            {"id": 4250, "kind": "thread"},
            {"id": "cpu:0", "kind": "cpu"},
            {"id": u32::MAX, "kind": "thread"},
            {"id": "cpu:1", "kind": "cpu"},
            {"id": 1u64 << 40, "kind": "thread"},
        ]),
    );
    let mut backend = attached(replay);
    backend.step_over().expect("step");
    let threads = backend.get_state().threads;
    assert_eq!(threads.len(), 5, "{threads:?}");
    assert!(threads.contains_key(&4250));
}

/// A `watchpoint` stop does not say which access it was.
#[test]
fn an_access_watchpoint_does_not_claim_a_write() {
    for (kind, access, write) in [
        (MemoryBpKind::Read, "r", json!(false)),
        (MemoryBpKind::Write, "w", json!(true)),
        (MemoryBpKind::Access, "rw", Value::Null),
    ] {
        let replay = watching(access, 7).stops_with(json!({
            "reason": "watchpoint", "context": 4250, "pc": "0x1000", "breakpoint": 7,
        }));
        let mut backend = attached(replay);
        backend
            .set_memory_breakpoint(0x2000, 4, kind)
            .expect("watch");
        backend.continue_execution().expect("continue");
        let event = backend.poll_event(0).expect("poll").expect("a stop");
        let event = fission_dynamic::debug::session_json::event_json(&event);
        assert_eq!(event["event"], "watchpoint_hit");
        assert_eq!(event["write"], write, "{access}");
    }
}

/// A provider that answers one `debug.breakpoint.set` for `0x2000`.
fn watching(access: &str, id: u64) -> Replay {
    Replay::load(SESSION)
        .feature("breakpoint_kinds", json!(["software", "watch"]))
        .first(
            "debug.breakpoint.set",
            json!({"address": "0x2000", "kind": "watch", "access": access, "size": 4}),
            json!({"id": id}),
        )
}

#[test]
fn a_second_watchpoint_does_not_lose_the_first() {
    let replay = watching("w", 7)
        .first(
            "debug.breakpoint.set",
            json!({"address": "0x2000", "kind": "watch", "access": "rw", "size": 8}),
            json!({"id": 8}),
        )
        .first("debug.breakpoint.remove", json!({"id": 7}), json!({}));
    let mut backend = attached(replay);
    backend
        .set_memory_breakpoint(0x2000, 4, MemoryBpKind::Write)
        .expect("watch");
    // The same one again is already there.
    backend
        .set_memory_breakpoint(0x2000, 4, MemoryBpKind::Write)
        .expect("watch again");
    let error = backend
        .set_memory_breakpoint(0x2000, 8, MemoryBpKind::Access)
        .expect_err("another one at that address");
    assert!(!is_provider_error(&error), "{error}");
    backend.remove_memory_breakpoint(0x2000).expect("remove 7");
}
