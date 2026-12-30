//! An [`ExecutionBackend`] over a `debug/1` provider (RFC 0001 section 7.1,
//! ADR 0041).
//!
//! The target and its debugger are in the provider's process. The adapter
//! keeps what a session reports (threads, status, why the target stopped) and
//! turns each method of the trait into requests. An operation the provider does
//! not advertise is reported as unsupported.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use fission_core::{FissionError, Result as FissionResult};
use fission_plugin_protocol::debug::{
    self as contract, AttachParams, AttachResult, BreakpointKind, BreakpointRemoveParams,
    BreakpointSetParams, BreakpointSetResult, Context, ContextId, ContinueParams, Event,
    EventsPollParams, EventsPollResult, MemoryReadParams, MemoryReadResult, MemoryWriteParams,
    Module, NoParams, NoResult, Register, RegistersReadParams, RegistersWriteParams, StepParams,
    StepResult, Stop, Target, WatchAccess,
};
use fission_plugin_protocol::{Error, NamespaceInfo, Notification, codes, parse_address};
use fission_provider::{CallError, ErrorClass, MAX_QUEUED_NOTIFICATIONS, ProviderError, Session};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::capabilities::{
    BackendAvailability, DebugBackendCapabilities, DebugBackendKind, DebugOperation,
};
use super::traits::ExecutionBackend;
use super::types::{
    DebugEvent, DebugState, DebugStatus, MemoryBpKind, ModuleAddressTransform,
    ModuleListCompleteness, ModuleListReport, ProcessInfo, ProcessMemoryMapping, ProcessModule,
    RegisterState, ThreadInfo, stop_reason_for_event,
};

/// The most bytes one memory request carries.
const MAX_CHUNK: u64 = 64 * 1024;

/// The most bytes the wide registers of one context take together. The largest
/// real sets (x86 with AVX-512 and AMX) need about 10 KiB.
const MAX_WIDE_REGISTER_BYTES: usize = 1 << 20;

/// The longest one `debug.events.poll` asks a provider to wait: the contract
/// lets it answer `timeout` past that.
const MAX_POLL_WAIT_MS: u64 = 30_000;

/// The requests the adapter needs from a running provider. [`Session`] is the
/// real one; tests answer from a transcript.
pub trait ProviderChannel: Send {
    fn provider_id(&self) -> &str;
    /// The `debug/1` namespace as `hello` described it.
    fn namespace(&self) -> Option<&NamespaceInfo>;
    fn call(&mut self, method: &str, params: Value) -> Result<Value, CallError>;
    /// A notification read before the last response, without reading more.
    fn queued_notification(&mut self) -> Option<Notification>;
    fn next_notification(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<Notification>, ProviderError>;
    fn shutdown(&mut self) -> Result<(), CallError>;
}

impl ProviderChannel for Session {
    fn provider_id(&self) -> &str {
        self.id()
    }

    fn namespace(&self) -> Option<&NamespaceInfo> {
        Session::namespace(self, contract::NAMESPACE, contract::VERSION)
    }

    fn call(&mut self, method: &str, params: Value) -> Result<Value, CallError> {
        Session::call(self, method, params)
    }

    fn queued_notification(&mut self) -> Option<Notification> {
        Session::queued_notification(self)
    }

    fn next_notification(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<Notification>, ProviderError> {
        Session::next_notification(self, timeout)
    }

    fn shutdown(&mut self) -> Result<(), CallError> {
        Session::shutdown(self)
    }
}

struct Watch {
    id: u64,
    size: usize,
    access: WatchAccess,
}

/// A live target behind a `debug/1` provider. Dropping it detaches a target it
/// still holds and shuts the provider down.
pub struct ProviderExecutionBackend {
    channel: Mutex<Box<dyn ProviderChannel>>,
    provider: String,
    methods: BTreeSet<String>,
    /// The provider sends `debug.stopped` by itself.
    pushes_stops: bool,
    features: BTreeMap<String, Value>,
    arch: String,
    state: DebugState,
    /// The provider's context ids, by the thread id the session shows.
    contexts: BTreeMap<u32, ContextId>,
    /// The same, the other way round.
    thread_ids: HashMap<ContextId, u32>,
    /// Where to look for a free id for a context that brings none.
    next_thread_id: u32,
    /// Software breakpoints: address to the provider's id.
    software: BTreeMap<u64, u64>,
    watches: BTreeMap<u64, Watch>,
    /// Registers read since the target last ran, to write only what changed.
    registers: BTreeMap<u32, RegisterState>,
    events: VecDeque<DebugEvent>,
    stop_reason: Option<String>,
}

fn hex(address: u64) -> String {
    format!("0x{address:x}")
}

fn call_error(error: CallError) -> FissionError {
    match error {
        CallError::Broken(error) => provider_error(error),
        remote @ CallError::Remote(_) => FissionError::debug(remote.to_string()),
    }
}

/// Carried as an I/O error so that a caller can tell a broken provider from a
/// failed target operation.
fn provider_error(error: ProviderError) -> FissionError {
    FissionError::Io(std::io::Error::other(error))
}

/// Whether `error` came from [`provider_error`].
fn is_provider_error(error: &FissionError) -> bool {
    matches!(error, FissionError::Io(io)
        if io.get_ref().is_some_and(|inner| inner.is::<ProviderError>()))
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
        .collect()
}

/// A register wider than 64 bits, written like an address, as `width`
/// little-endian bytes.
fn wide_register(value: &str, width: usize) -> Option<Vec<u8>> {
    let digits = value.strip_prefix("0x")?;
    let even = if digits.len() % 2 == 0 {
        digits.to_string()
    } else {
        format!("0{digits}")
    };
    let mut bytes = decode_hex(&even)?;
    bytes.reverse();
    if bytes.len() > width {
        return None;
    }
    bytes.resize(width, 0);
    Some(bytes)
}

fn register_text(value: &fission_ttd::RegisterValue) -> String {
    match value.as_u64() {
        Some(word) => hex(word),
        None => {
            let digits: String = value
                .to_bytes()
                .iter()
                .rev()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let trimmed = digits.trim_start_matches('0');
            format!("0x{}", if trimmed.is_empty() { "0" } else { trimmed })
        }
    }
}

fn is_program_counter(name: &str) -> bool {
    ["rip", "eip", "pc"]
        .iter()
        .any(|pc| name.eq_ignore_ascii_case(pc))
}

fn thread_info(thread_id: u32) -> ThreadInfo {
    ThreadInfo {
        thread_id,
        start_address: 0,
        suspended: false,
        is_main: false,
    }
}

impl ProviderExecutionBackend {
    /// An adapter over a provider that has answered `hello`.
    pub fn new(channel: Box<dyn ProviderChannel>) -> FissionResult<Self> {
        let provider = channel.provider_id().to_string();
        let name = provider.clone();
        let unusable = move |message: String| {
            provider_error(ProviderError {
                provider: name.clone(),
                class: ErrorClass::Unavailable,
                code: codes::UNSUPPORTED.to_string(),
                message,
                stderr_tail: String::new(),
            })
        };
        let Some(namespace) = channel.namespace() else {
            return Err(unusable("serves no debug/1 namespace".to_string()));
        };
        let methods = namespace.methods.iter().cloned().collect();
        let pushes_stops = namespace
            .notifications
            .iter()
            .any(|name| name == contract::STOPPED);
        let features = namespace.features.clone();
        Ok(Self {
            channel: Mutex::new(channel),
            provider,
            methods,
            pushes_stops,
            features,
            arch: String::new(),
            state: DebugState::default(),
            contexts: BTreeMap::new(),
            thread_ids: HashMap::new(),
            next_thread_id: u32::MAX,
            software: BTreeMap::new(),
            watches: BTreeMap::new(),
            registers: BTreeMap::new(),
            events: VecDeque::new(),
            stop_reason: None,
        })
    }

    /// The `features` the provider advertised.
    pub fn features(&self) -> &BTreeMap<String, Value> {
        &self.features
    }

    /// `debug.attach` with a target the provider defines.
    pub fn attach_target(&mut self, target: Value) -> FissionResult<()> {
        let target: Target = serde_json::from_value(target).map_err(|error| {
            FissionError::debug(format!(
                "a provider target is an object with a string `kind`: {error}"
            ))
        })?;
        let pid = (target.kind == "pid")
            .then(|| target.other.get("pid").and_then(Value::as_u64))
            .flatten()
            .and_then(|pid| u32::try_from(pid).ok());
        let result: AttachResult = self.request("debug.attach", &AttachParams { target })?;
        self.forget_target();
        self.arch = result.arch;
        self.state.status = DebugStatus::Running;
        self.state.attached_pid = pid;
        for context in &result.contexts {
            self.add_context(context);
        }
        if let Some(stop) = result.stop {
            self.apply_stop(stop)?;
            // Where the attach stopped is state, not an event still to report.
            self.events.clear();
        }
        Ok(())
    }

    fn channel(&self) -> MutexGuard<'_, Box<dyn ProviderChannel>> {
        self.channel.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn serves(&self, method: &str) -> bool {
        self.methods.contains(method)
    }

    fn flag(&self, feature: &str) -> bool {
        self.features.get(feature) == Some(&Value::Bool(true))
    }

    /// Whether the provider lists `value` under `feature`; `None` when it does
    /// not say.
    fn listed(&self, feature: &str, value: &str) -> Option<bool> {
        let list = self.features.get(feature)?.as_array()?;
        Some(list.iter().any(|item| item.as_str() == Some(value)))
    }

    fn software_breakpoints_allowed(&self) -> bool {
        self.listed("breakpoint_kinds", "software") != Some(false)
    }

    fn watches_allowed(&self) -> bool {
        self.listed("breakpoint_kinds", "watch") == Some(true)
    }

    fn violation(&self, message: impl Into<String>) -> FissionError {
        provider_error(ProviderError {
            provider: self.provider.clone(),
            class: ErrorClass::Failed,
            code: codes::TRANSPORT.to_string(),
            message: message.into(),
            stderr_tail: String::new(),
        })
    }

    fn send<P: Serialize>(&self, method: &str, params: &P) -> Result<Value, CallError> {
        if !self.serves(method) {
            return Err(CallError::Remote(Error::new(
                codes::UNSUPPORTED,
                format!("the provider `{}` does not serve `{method}`", self.provider),
            )));
        }
        let params = serde_json::to_value(params).map_err(|error| {
            CallError::Remote(Error::new(codes::INVALID_PARAMS, error.to_string()))
        })?;
        self.channel().call(method, params)
    }

    fn request<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: &P,
    ) -> FissionResult<R> {
        let result = self.send(method, params).map_err(call_error)?;
        serde_json::from_value(result)
            .map_err(|error| self.violation(format!("invalid `{method}` result: {error}")))
    }

    fn address(&self, text: &str) -> FissionResult<u64> {
        parse_address(text).map_err(|_| self.violation(format!("`{text}` is not an address")))
    }

    fn thread_id(&mut self, context: &ContextId) -> u32 {
        if let Some(id) = self.thread_ids.get(context) {
            return *id;
        }
        let own = match context {
            ContextId::Number(number) => u32::try_from(*number)
                .ok()
                .filter(|id| !self.contexts.contains_key(id)),
            ContextId::Name(_) => None,
        };
        // A context that is not a free 32-bit number gets an id from the top.
        let id = own.unwrap_or_else(|| {
            loop {
                let id = self.next_thread_id;
                self.next_thread_id = if id == 1 { u32::MAX } else { id - 1 };
                if !self.contexts.contains_key(&id) {
                    break id;
                }
            }
        });
        self.contexts.insert(id, context.clone());
        self.thread_ids.insert(context.clone(), id);
        id
    }

    /// The session's thread for a context named by an event or a stop.
    fn known_thread(&mut self, context: &ContextId) -> u32 {
        let id = self.thread_id(context);
        self.state
            .threads
            .entry(id)
            .or_insert_with(|| thread_info(id));
        id
    }

    fn context_of(&self, thread_id: u32) -> FissionResult<ContextId> {
        self.contexts
            .get(&thread_id)
            .cloned()
            .ok_or_else(|| FissionError::debug(format!("Thread {thread_id} not found")))
    }

    fn selected_context(&self) -> FissionResult<(u32, ContextId)> {
        let thread = self
            .state
            .selected_thread_id()
            .ok_or_else(|| FissionError::debug("Not attached to a process"))?;
        Ok((thread, self.context_of(thread)?))
    }

    fn add_context(&mut self, context: &Context) -> u32 {
        let id = self.thread_id(&context.id);
        let start_address = context
            .start_address
            .as_deref()
            .and_then(|address| parse_address(address).ok())
            .unwrap_or(0);
        self.state.threads.insert(
            id,
            ThreadInfo {
                thread_id: id,
                start_address,
                suspended: context.suspended.unwrap_or(false),
                is_main: context.is_main.unwrap_or(false),
            },
        );
        // The first context is the main one when the provider marks none.
        if context.is_main == Some(true) || self.state.main_thread_id.is_none() {
            self.state.main_thread_id = Some(id);
        }
        id
    }

    /// Bring the thread list up to date after a stop. A provider that cannot
    /// list them keeps the ones seen so far; only a broken one is an error.
    fn refresh_contexts(&mut self) -> FissionResult<()> {
        if self.state.status != DebugStatus::Suspended || !self.serves("debug.contexts.list") {
            return Ok(());
        }
        let list: Vec<Context> = match self.request("debug.contexts.list", &NoParams {}) {
            Ok(list) => list,
            Err(error) if is_provider_error(&error) => return Err(error),
            Err(_) => return Ok(()),
        };
        let live: BTreeSet<u32> = list
            .iter()
            .map(|context| self.add_context(context))
            .collect();
        let gone: Vec<u32> = self
            .state
            .threads
            .keys()
            .copied()
            .filter(|id| !live.contains(id))
            .collect();
        for id in gone {
            self.state.forget_thread(id);
            if let Some(context) = self.contexts.remove(&id) {
                self.thread_ids.remove(&context);
            }
        }
        Ok(())
    }

    fn forget_target(&mut self) {
        self.state = DebugState::default();
        self.contexts.clear();
        self.thread_ids.clear();
        self.software.clear();
        self.watches.clear();
        self.registers.clear();
        self.events.clear();
        self.stop_reason = None;
    }

    /// Apply a `debug.stopped`; other notifications say nothing about the
    /// target.
    fn apply_notification(&mut self, notification: Notification) -> FissionResult<bool> {
        if notification.method != contract::STOPPED {
            return Ok(false);
        }
        if self.flag("pull_events") {
            return Err(
                self.violation("`debug.stopped` from a provider with `features.pull_events`")
            );
        }
        let stop: Stop = serde_json::from_value(notification.params)
            .map_err(|error| self.violation(format!("invalid `debug.stopped`: {error}")))?;
        self.apply_stop(stop)?;
        Ok(true)
    }

    /// A stop read ahead of the answer that resumed the target belongs to the
    /// run before: report it before this run changes the state.
    fn report_unread_stops(&mut self) -> FissionResult<()> {
        loop {
            let queued = self.channel().queued_notification();
            let Some(notification) = queued else {
                return Ok(());
            };
            self.apply_notification(notification)?;
        }
    }

    fn resumed(&mut self) {
        self.registers.clear();
        self.state.status = DebugStatus::Running;
        self.stop_reason = None;
    }

    /// Record a stop: the state it leaves, why, and the event to report.
    fn apply_stop(&mut self, stop: Stop) -> FissionResult<()> {
        self.registers.clear();
        match stop.reason.as_str() {
            "exited" => {
                self.state.status = DebugStatus::Terminated;
                self.stop_reason = Some("exited".to_string());
                // No code, no event: an exit code is not Fission's to make up.
                if let Some(exit_code) = stop.exit_code {
                    self.events
                        .push_back(DebugEvent::ProcessExited { exit_code });
                }
                return Ok(());
            }
            "detached" => {
                self.state.status = DebugStatus::Detached;
                self.stop_reason = Some("detached".to_string());
                return Ok(());
            }
            _ => {}
        }
        let (Some(context), Some(pc)) = (&stop.context, &stop.pc) else {
            return Err(self.violation(format!(
                "a `{}` stop without `context` and `pc`",
                stop.reason
            )));
        };
        let pc = self.address(pc)?;
        let thread_id = self.known_thread(context);
        self.state.status = DebugStatus::Suspended;
        self.state.last_thread_id = Some(thread_id);
        self.state.current_thread_id = Some(thread_id);
        let event = match stop.reason.as_str() {
            "breakpoint" => Some(DebugEvent::BreakpointHit {
                address: pc,
                thread_id,
            }),
            "watchpoint" => Some(self.watch_event(stop.breakpoint, pc, thread_id)),
            "step" => Some(DebugEvent::SingleStep { thread_id }),
            "interrupt" => Some(DebugEvent::Interrupted { thread_id }),
            "signal" => stop.signal.map(|code| DebugEvent::Exception {
                code,
                address: pc,
                first_chance: stop.first_chance,
            }),
            "exception" => stop.exception.map(|code| DebugEvent::Exception {
                code,
                address: pc,
                first_chance: stop.first_chance,
            }),
            _ => None,
        };
        self.stop_reason = Some(match &event {
            Some(event) => stop_reason_for_event(event),
            None => stop.reason.clone(),
        });
        self.events.extend(event);
        Ok(())
    }

    /// Wait for the event of a provider that is asked for it
    /// (`features.pull_events`). Every event leaves the target stopped until it
    /// is continued, as a stop does.
    fn pull_event(&mut self, timeout_ms: u32) -> FissionResult<Option<DebugEvent>> {
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        let mut left = u64::from(timeout_ms);
        loop {
            let wait = left.min(MAX_POLL_WAIT_MS);
            let params = EventsPollParams { timeout_ms: wait };
            let result: EventsPollResult = self.request("debug.events.poll", &params)?;
            // Takes what the provider logged meanwhile, and refuses a stop it
            // was not to send.
            self.report_unread_stops()?;
            match result.event {
                None if left <= wait => return Ok(None),
                None => left -= wait,
                // A type this version does not know is passed over, and the
                // target it holds runs on.
                Some(Event::Unknown) => {
                    let NoResult {} =
                        self.request("debug.continue", &ContinueParams { context: None })?;
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    left = u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX);
                    if left == 0 {
                        return Ok(None);
                    }
                }
                Some(event) => {
                    self.apply_event(event)?;
                    return Ok(self.events.pop_front());
                }
            }
        }
    }

    /// Record a polled event: the state it leaves and the event to report.
    fn apply_event(&mut self, event: Event) -> FissionResult<()> {
        // The thread the event names, which becomes the selected one.
        let (event, thread) = match event {
            Event::Stop { stop } => {
                self.apply_stop(stop)?;
                return self.refresh_contexts();
            }
            Event::ProcessCreated { pid, context } => {
                let thread = self.known_thread(&context);
                self.state.attached_pid = Some(pid);
                let event = DebugEvent::ProcessCreated {
                    pid,
                    main_thread_id: thread,
                };
                (event, Some(thread))
            }
            Event::ThreadCreated { context } => {
                let thread = self.known_thread(&context);
                (
                    DebugEvent::ThreadCreated { thread_id: thread },
                    Some(thread),
                )
            }
            Event::ThreadExited { context } => {
                let thread = self.thread_id(&context);
                self.contexts.remove(&thread);
                self.thread_ids.remove(&context);
                (DebugEvent::ThreadExited { thread_id: thread }, Some(thread))
            }
            Event::ModuleLoaded { base, name } => {
                let base_address = self.address(&base)?;
                (DebugEvent::DllLoaded { base_address, name }, None)
            }
            Event::ModuleUnloaded { base } => {
                let base_address = self.address(&base)?;
                (DebugEvent::DllUnloaded { base_address }, None)
            }
            Event::Output { message } => (DebugEvent::OutputString { message }, None),
            Event::Unknown => return Ok(()),
        };
        self.registers.clear();
        self.state.status = DebugStatus::Suspended;
        self.stop_reason = Some(stop_reason_for_event(&event));
        if let Some(thread) = thread {
            self.state.observe_event_thread(thread, Some(&event));
        }
        self.events.push_back(event);
        Ok(())
    }

    fn watch_event(&self, breakpoint: Option<u64>, pc: u64, thread_id: u32) -> DebugEvent {
        let watched = breakpoint.and_then(|id| self.watches.iter().find(|(_, w)| w.id == id));
        match watched {
            Some((&address, watch)) => DebugEvent::WatchpointHit {
                address,
                size: u32::try_from(watch.size).unwrap_or(u32::MAX),
                // The stop does not say which access it was.
                write: match watch.access {
                    WatchAccess::R => Some(false),
                    WatchAccess::W => Some(true),
                    WatchAccess::Rw => None,
                },
                pc,
                procedure: None,
                thread_id,
            },
            None => DebugEvent::BreakpointHit {
                address: pc,
                thread_id,
            },
        }
    }

    fn step(&mut self, over: bool, out: bool) -> FissionResult<()> {
        for (asked, feature) in [(over, "step_over"), (out, "step_out")] {
            if asked && !self.flag(feature) {
                return Err(FissionError::debug(format!(
                    "the provider `{}` does not advertise `features.{feature}`",
                    self.provider
                )));
            }
        }
        let (_, context) = self.selected_context()?;
        let params = StepParams {
            context,
            over: over.then_some(true),
            out: out.then_some(true),
        };
        let answer = self.send("debug.step", &params);
        let ran = match &answer {
            Ok(_) => true,
            Err(CallError::Remote(error)) => error.code == codes::TIMEOUT,
            Err(CallError::Broken(_)) => false,
        };
        if ran {
            self.report_unread_stops()?;
        }
        match answer {
            Ok(value) => match serde_json::from_value(value) {
                Ok(StepResult::Stopped(stop)) => {
                    self.apply_stop(stop)?;
                    self.refresh_contexts()
                }
                // The stop arrives as after `continue`.
                Ok(StepResult::Running { running: true }) if self.flag("async_step") => {
                    self.resumed();
                    Ok(())
                }
                Ok(StepResult::Running { .. }) => {
                    Err(self
                        .violation("`debug.step` answered `running` without `features.async_step`"))
                }
                Err(error) => Err(self.violation(format!("invalid `debug.step` result: {error}"))),
            },
            // The target runs on; its stop arrives as after `continue`.
            Err(CallError::Remote(error)) if error.code == codes::TIMEOUT => {
                self.resumed();
                Ok(())
            }
            Err(error) => Err(call_error(error)),
        }
    }

    fn read_registers(&self, context: ContextId) -> FissionResult<RegisterState> {
        let params = RegistersReadParams {
            context,
            names: None,
        };
        let registers: Vec<Register> = self.request("debug.registers.read", &params)?;
        let pc = registers
            .iter()
            .find(|register| is_program_counter(&register.name))
            .ok_or_else(|| self.violation("no program counter among the registers"))?;
        let mut state = RegisterState::at(self.address(&pc.value)?);
        let mut wide_bytes = 0usize;
        for register in &registers {
            if register.bits <= 64 {
                state.set(&register.name, self.address(&register.value)?);
            } else {
                let width = usize::try_from(register.bits / 8).unwrap_or(usize::MAX);
                // The width is the provider's word: check it before it sizes
                // anything.
                wide_bytes = wide_bytes.saturating_add(width);
                if wide_bytes > MAX_WIDE_REGISTER_BYTES {
                    return Err(self.violation(format!(
                        "registers wider than {MAX_WIDE_REGISTER_BYTES} bytes together"
                    )));
                }
                let bytes = wide_register(&register.value, width).ok_or_else(|| {
                    self.violation(format!("`{}` is not a register value", register.value))
                })?;
                state.set_bytes(&register.name, &bytes);
            }
        }
        Ok(state)
    }

    fn write_register(&self, context: &ContextId, name: &str, value: String) -> FissionResult<()> {
        let params = RegistersWriteParams {
            context: context.clone(),
            name: name.to_string(),
            value,
        };
        let NoResult {} = self.request("debug.registers.write", &params)?;
        Ok(())
    }

    fn set_breakpoint(&self, params: &BreakpointSetParams) -> FissionResult<u64> {
        let result: BreakpointSetResult = self.request("debug.breakpoint.set", params)?;
        Ok(result.id)
    }

    fn remove_breakpoint(&self, id: u64) -> FissionResult<()> {
        let params = BreakpointRemoveParams { id };
        let NoResult {} = self.request("debug.breakpoint.remove", &params)?;
        Ok(())
    }
}

impl Drop for ProviderExecutionBackend {
    fn drop(&mut self) {
        if self.is_attached() {
            let _ = self.detach();
        }
        let _ = self.channel().shutdown();
    }
}

impl ExecutionBackend for ProviderExecutionBackend {
    fn capabilities(&self) -> DebugBackendCapabilities {
        use DebugOperation as Op;
        let serves = |method: &str| self.serves(method);
        let breakpoints = serves("debug.breakpoint.set") && serves("debug.breakpoint.remove");
        let step = serves("debug.step");
        let mut operations = Vec::new();
        for (supported, operation) in [
            (serves("debug.attach"), Op::Attach),
            (serves("debug.detach"), Op::Detach),
            (serves("debug.continue"), Op::ContinueExecution),
            (
                serves("debug.continue")
                    && (self.pushes_stops
                        || (self.flag("pull_events") && serves("debug.events.poll"))),
                Op::PollEvent,
            ),
            (step, Op::SingleStep),
            (step && self.flag("step_over"), Op::StepOver),
            (step && self.flag("step_out"), Op::StepOut),
            (serves("debug.interrupt"), Op::Pause),
            (serves("debug.terminate"), Op::Terminate),
            (
                breakpoints && self.software_breakpoints_allowed(),
                Op::SoftwareBreakpoints,
            ),
            (breakpoints && self.watches_allowed(), Op::MemoryWatchpoints),
            (breakpoints && self.watches_allowed(), Op::MemBp),
            (serves("debug.registers.read"), Op::RegisterRead),
            (
                serves("debug.registers.read") && serves("debug.registers.write"),
                Op::RegisterWrite,
            ),
            (serves("debug.memory.read"), Op::MemoryRead),
            (serves("debug.memory.write"), Op::MemoryWrite),
            (serves("debug.modules.list"), Op::ModuleList),
            (serves("debug.attach"), Op::ThreadList),
            (serves("debug.attach"), Op::ThreadSwitch),
            (
                serves("debug.registers.read") && serves("debug.memory.read"),
                Op::StackPeek,
            ),
        ] {
            if supported {
                operations.push(operation);
            }
        }
        DebugBackendCapabilities::new(
            DebugBackendKind::Provider,
            BackendAvailability::Available,
            &operations,
        )
    }

    fn enumerate_processes() -> Vec<ProcessInfo>
    where
        Self: Sized,
    {
        Vec::new()
    }

    fn attach(&mut self, pid: u32) -> FissionResult<()> {
        self.attach_target(json!({ "kind": "pid", "pid": pid }))
    }

    fn detach(&mut self) -> FissionResult<()> {
        let NoResult {} = self.request("debug.detach", &NoParams {})?;
        // The target is released whatever the provider sent before its answer,
        // but a malformed stop there is still a broken provider.
        let unread = self.report_unread_stops();
        self.forget_target();
        unread
    }

    fn terminate(&mut self) -> FissionResult<()> {
        let NoResult {} = self.request("debug.terminate", &NoParams {})?;
        self.state.status = DebugStatus::Terminated;
        Ok(())
    }

    fn is_attached(&self) -> bool {
        matches!(
            self.state.status,
            DebugStatus::Running | DebugStatus::Suspended
        )
    }

    fn attached_pid(&self) -> Option<u32> {
        self.state.attached_pid
    }

    fn continue_execution(&mut self) -> FissionResult<()> {
        let NoResult {} = self.request("debug.continue", &ContinueParams { context: None })?;
        self.report_unread_stops()?;
        self.resumed();
        Ok(())
    }

    fn pause(&mut self) -> FissionResult<()> {
        let NoResult {} = self.request("debug.interrupt", &NoParams {})?;
        Ok(())
    }

    fn poll_event(&mut self, timeout_ms: u32) -> FissionResult<Option<DebugEvent>> {
        if let Some(event) = self.events.pop_front() {
            return Ok(Some(event));
        }
        // Only a running target has a stop to report.
        if self.state.status != DebugStatus::Running {
            return Ok(None);
        }
        if self.flag("pull_events") {
            return self.pull_event(timeout_ms);
        }
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        // Past the deadline, look only through what the session may have read
        // ahead: other notifications must not keep the poll going.
        let mut late = 0;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let notification = self
                .channel()
                .next_notification(remaining)
                .map_err(provider_error)?;
            let Some(notification) = notification else {
                return Ok(None);
            };
            if !self.apply_notification(notification)? {
                if remaining.is_zero() {
                    late += 1;
                }
                if late > MAX_QUEUED_NOTIFICATIONS {
                    return Ok(None);
                }
                continue;
            }
            self.refresh_contexts()?;
            return Ok(self.events.pop_front());
        }
    }

    fn stop_reason(&self) -> Option<String> {
        self.stop_reason.clone()
    }

    fn single_step(&mut self) -> FissionResult<()> {
        self.step(false, false)
    }

    fn step_over(&mut self) -> FissionResult<()> {
        self.step(true, false)
    }

    fn step_out(&mut self) -> FissionResult<()> {
        self.step(false, true)
    }

    fn set_sw_breakpoint(&mut self, address: u64) -> FissionResult<()> {
        if !self.software_breakpoints_allowed() {
            return Err(FissionError::debug(format!(
                "the provider `{}` has no software breakpoints",
                self.provider
            )));
        }
        if self.software.contains_key(&address) {
            return Ok(());
        }
        let id = self.set_breakpoint(&BreakpointSetParams {
            address: hex(address),
            kind: BreakpointKind::Software,
            access: None,
            size: None,
            space: None,
        })?;
        self.software.insert(address, id);
        Ok(())
    }

    fn remove_sw_breakpoint(&mut self, address: u64) -> FissionResult<()> {
        let id = *self
            .software
            .get(&address)
            .ok_or_else(|| FissionError::debug(format!("no breakpoint at {address:#x}")))?;
        self.remove_breakpoint(id)?;
        self.software.remove(&address);
        Ok(())
    }

    fn set_memory_breakpoint(
        &mut self,
        address: u64,
        size: usize,
        kind: MemoryBpKind,
    ) -> FissionResult<()> {
        if !self.watches_allowed() {
            return Err(FissionError::debug(format!(
                "the provider `{}` does not advertise watch breakpoints",
                self.provider
            )));
        }
        let access = match kind {
            MemoryBpKind::Read => WatchAccess::R,
            MemoryBpKind::Write => WatchAccess::W,
            MemoryBpKind::Access => WatchAccess::Rw,
            MemoryBpKind::Execute => {
                return Err(FissionError::debug(
                    "debug/1 watch breakpoints do not stop on execution",
                ));
            }
        };
        // One id per address: a second watchpoint would lose the first one's.
        if let Some(watch) = self.watches.get(&address) {
            if watch.size == size && watch.access == access {
                return Ok(());
            }
            return Err(FissionError::debug(format!(
                "another watchpoint is set at {address:#x}; remove it first"
            )));
        }
        let id = self.set_breakpoint(&BreakpointSetParams {
            address: hex(address),
            kind: BreakpointKind::Watch,
            access: Some(access),
            size: Some(size as u64),
            space: None,
        })?;
        self.watches.insert(address, Watch { id, size, access });
        Ok(())
    }

    fn remove_memory_breakpoint(&mut self, address: u64) -> FissionResult<()> {
        let id = self
            .watches
            .get(&address)
            .map(|watch| watch.id)
            .ok_or_else(|| FissionError::debug(format!("no watchpoint at {address:#x}")))?;
        self.remove_breakpoint(id)?;
        self.watches.remove(&address);
        Ok(())
    }

    fn read_memory(&self, address: u64, size: usize) -> FissionResult<Vec<u8>> {
        let limit = self
            .features
            .get("max_read")
            .and_then(Value::as_u64)
            .unwrap_or(MAX_CHUNK)
            .clamp(1, MAX_CHUNK);
        let mut bytes = Vec::new();
        while bytes.len() < size {
            let at = address
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| FissionError::debug("the read passes the end of memory"))?;
            let chunk = limit.min((size - bytes.len()) as u64);
            let params = MemoryReadParams {
                address: hex(at),
                size: chunk,
                space: None,
                context: None,
                partial: None,
            };
            let result: MemoryReadResult = self.request("debug.memory.read", &params)?;
            let part = decode_hex(&result.bytes)
                .filter(|part| part.len() as u64 == chunk)
                .ok_or_else(|| {
                    self.violation(format!("did not answer the {chunk} bytes asked at {at:#x}"))
                })?;
            bytes.extend(part);
        }
        Ok(bytes)
    }

    fn write_memory(&mut self, address: u64, data: &[u8]) -> FissionResult<()> {
        // Two hex characters a byte: half a chunk keeps the frame small.
        let limit = (MAX_CHUNK / 2) as usize;
        for (index, chunk) in data.chunks(limit).enumerate() {
            let at = address
                .checked_add((index * limit) as u64)
                .ok_or_else(|| FissionError::debug("the write passes the end of memory"))?;
            let params = MemoryWriteParams {
                address: hex(at),
                bytes: chunk.iter().map(|byte| format!("{byte:02x}")).collect(),
                space: None,
                context: None,
            };
            let NoResult {} = self.request("debug.memory.write", &params)?;
        }
        Ok(())
    }

    fn fetch_registers(&mut self, thread_id: u32) -> FissionResult<RegisterState> {
        let context = self.context_of(thread_id)?;
        let registers = self.read_registers(context)?;
        self.registers.insert(thread_id, registers.clone());
        Ok(registers)
    }

    fn set_registers(&mut self, thread_id: u32, regs: &RegisterState) -> FissionResult<()> {
        let context = self.context_of(thread_id)?;
        let current = match self.registers.remove(&thread_id) {
            Some(current) => current,
            None => self.read_registers(context.clone())?,
        };
        let mut wrote_pc = false;
        for (name, value) in regs.iter_all() {
            if current.value(name) != Some(value) {
                self.write_register(&context, name, register_text(value))?;
                wrote_pc |= is_program_counter(name);
            }
        }
        if regs.pc != current.pc
            && !wrote_pc
            && let Some((name, _)) = current.iter().find(|(name, _)| is_program_counter(name))
        {
            self.write_register(&context, name, hex(regs.pc))?;
        }
        Ok(())
    }

    fn set_current_thread(&mut self, thread_id: u32) -> FissionResult<()> {
        self.state
            .select_thread(thread_id)
            .map_err(FissionError::debug)
    }

    fn stack_peek(&self, offset: isize) -> FissionResult<u64> {
        let (_, context) = self.selected_context()?;
        let registers = self.read_registers(context)?;
        let wide = self.arch.contains("64");
        let (pointer, width) = if let Some(rsp) = registers.get("rsp") {
            (rsp, 8u64)
        } else if let Some(esp) = registers.get("esp") {
            (esp, 4)
        } else if let Some(sp) = registers.get("sp") {
            (sp, if wide { 8 } else { 4 })
        } else {
            return Err(self.violation("no stack pointer among the registers"));
        };
        let mut at = pointer.wrapping_add((offset as i64 as u64).wrapping_mul(width));
        if width == 4 {
            at &= u64::from(u32::MAX);
        }
        let bytes = self.read_memory(at, width as usize)?;
        Ok(bytes
            .iter()
            .rev()
            .fold(0, |value, byte| (value << 8) | u64::from(*byte)))
    }

    fn get_state(&self) -> DebugState {
        self.state.clone()
    }

    fn list_modules(&mut self) -> FissionResult<ModuleListReport> {
        let modules: Vec<Module> = self.request("debug.modules.list", &NoParams {})?;
        let mut mapped = Vec::with_capacity(modules.len());
        for module in modules {
            let base = self.address(&module.base)?;
            let path = module.path.unwrap_or_else(|| module.name.clone());
            mapped.push(ProcessModule {
                path: path.clone(),
                name: module.name,
                device: None,
                inode: None,
                mappings: vec![ProcessMemoryMapping {
                    runtime_start: base,
                    runtime_end: base.saturating_add(module.size),
                    file_offset: None,
                    permissions: None,
                    path: Some(path),
                }],
                address_transform: ModuleAddressTransform::Unavailable {
                    reason: "debug.modules.list does not give file-offset address mapping"
                        .to_string(),
                },
            });
        }
        let mut diagnostics = vec!["module records are the provider's list".to_string()];
        if self.state.attached_pid.is_none() {
            diagnostics.push("the target has no process id; `pid` is 0".to_string());
        }
        Ok(ModuleListReport {
            schema_version: 1,
            pid: self.state.attached_pid.unwrap_or(0),
            completeness: ModuleListCompleteness::Partial,
            modules: mapped,
            other_mappings: Vec::new(),
            diagnostics,
        })
    }
}
