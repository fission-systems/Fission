//! `GdbRemoteBackend` — pure-Rust `ExecutionBackend` over GDB Remote Serial Protocol (RSP).
//!
//! Designed per ADR 0025 §4 to cover QEMU system/user mode, `gdbserver`,
//! `lldb-server gdbserver`, `kgdb`, OpenOCD/J-Link/pyOCD, and `rr replay -s`
//! with zero `unsafe` and zero new dependencies.

use super::protocol::{
    StopReply, SupportedFeatures, decode_hex, decode_hex_with_unavailable, encode_hex,
    escape_binary, parse_error_reply, parse_qsupported, parse_stop_reply, parse_thread_list,
};
use super::target_xml::{RegisterDesc, TargetDescription};
use super::transport::{GdbRemoteTarget, GdbRemoteTransport, RspStream};
use crate::debug::capabilities::{
    BackendAvailability, DebugBackendCapabilities, DebugBackendKind, DebugOperation,
};
use crate::debug::timeline::Timeline;
use crate::debug::traits::ExecutionBackend;
use crate::debug::types::{
    Breakpoint, BreakpointKind, DebugEvent, DebugState, DebugStatus, MemoryBpKind, ProcessInfo,
    RegisterState, ThreadInfo,
};
use fission_core::Result as FissionResult;
use fission_ttd::RegisterValue;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

const DEFAULT_PACKET_SIZE: usize = 0x1000;
const MAX_THREAD_PAGES: usize = 64;
const SIGTRAP: u8 = 5;
const SIGINT: u8 = 2;

/// Pure-Rust GDB Remote Serial Protocol debugger backend.
///
/// Transport-inserted breakpoints (`Z0`–`Z4`) are used, so the stub reports
/// stop PCs already rewound to the breakpoint address (ADR 0025 §3).
pub struct GdbRemoteBackend {
    transport: Mutex<Option<GdbRemoteTransport>>,
    target_label: Option<String>,
    features: SupportedFeatures,
    target_desc: TargetDescription,
    state: DebugState,
    events: VecDeque<DebugEvent>,
    last_stop_reason: Option<String>,
    last_resume_was_step: bool,
    pending_signal: Option<u32>,
    timeline: Option<Arc<Mutex<Timeline>>>,
    /// Tracks active memory watchpoints (`address -> (size, kind)`) for removal.
    watchpoints: BTreeMap<u64, (usize, MemoryBpKind)>,
    /// Registers the last `g` reply reported as unavailable (`xx` bytes).
    unavailable_registers: Vec<String>,
}

impl Default for GdbRemoteBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl GdbRemoteBackend {
    /// Create a disconnected `GdbRemoteBackend`.
    pub fn new() -> Self {
        Self {
            transport: Mutex::new(None),
            target_label: None,
            features: SupportedFeatures::default(),
            target_desc: TargetDescription::default(),
            state: DebugState::default(),
            events: VecDeque::new(),
            last_stop_reason: None,
            last_resume_was_step: false,
            pending_signal: None,
            timeline: None,
            watchpoints: BTreeMap::new(),
            unavailable_registers: Vec::new(),
        }
    }

    /// Connect to a `gdb-remote://host:port` or `gdb-remote+unix:///path` URL.
    pub fn connect_url(&mut self, url: &str) -> FissionResult<()> {
        let target = GdbRemoteTarget::parse_url(url)?;
        self.connect(&target)
    }

    /// Connect to a parsed [`GdbRemoteTarget`] and perform the RSP handshake.
    pub fn connect(&mut self, target: &GdbRemoteTarget) -> FissionResult<()> {
        let transport = GdbRemoteTransport::connect(target)?;
        self.initialize(transport, target.display_label())
    }

    /// Connect over an arbitrary bidirectional stream (for fake-stub tests or custom pipes).
    pub fn connect_stream(
        &mut self,
        stream: Box<dyn RspStream>,
        target_label: impl Into<String>,
    ) -> FissionResult<()> {
        let transport = GdbRemoteTransport::new(stream);
        self.initialize(transport, target_label.into())
    }

    /// Parsed target description obtained from `qXfer:features:read:target.xml`.
    pub fn target_description(&self) -> &TargetDescription {
        &self.target_desc
    }

    /// Registers the stub reported as unavailable in the last register read.
    /// They are absent from the returned `RegisterState`, not zero.
    pub fn unavailable_registers(&self) -> &[String] {
        &self.unavailable_registers
    }

    /// Display label of the connected endpoint, if any.
    pub fn target_label(&self) -> Option<&str> {
        self.target_label.as_deref()
    }

    /// Negotiated RSP maximum packet size.
    pub fn negotiated_packet_size(&self) -> usize {
        self.features
            .packet_size
            .unwrap_or(DEFAULT_PACKET_SIZE)
            .max(64)
    }

    /// Whether `QStartNoAckMode` was successfully negotiated.
    pub fn is_no_ack_mode(&self) -> bool {
        self.transport
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(GdbRemoteTransport::no_ack_mode))
            .unwrap_or(false)
    }

    /// Query the stub's current thread / vCPU list (`qfThreadInfo`/`qsThreadInfo`).
    pub fn query_threads(&mut self) -> FissionResult<Vec<ThreadInfo>> {
        let ids = {
            let mut guard = self.lock_transport_for_command()?;
            let transport = Self::require_transport(&mut guard)?;
            let mut all_ids = Vec::new();
            let mut reply = transport.send_command(b"qfThreadInfo")?;
            for _ in 0..MAX_THREAD_PAGES {
                if reply.is_empty() || parse_error_reply(&reply).is_some() {
                    break;
                }
                match parse_thread_list(&reply).map_err(|e| fission_core::err!(debug, "{e}"))? {
                    Some(page) => {
                        for id in page {
                            if !all_ids.contains(&id) {
                                all_ids.push(id);
                            }
                        }
                        reply = transport.send_command(b"qsThreadInfo")?;
                    }
                    None => break,
                }
            }
            all_ids
        };

        self.state.threads.clear();
        let mut out = Vec::with_capacity(ids.len());
        for (idx, tid) in ids.into_iter().enumerate() {
            let info = ThreadInfo {
                thread_id: tid,
                start_address: 0,
                suspended: self.state.status == DebugStatus::Suspended,
                is_main: idx == 0,
            };
            self.state.threads.insert(tid, info.clone());
            out.push(info);
        }
        if self.state.selected_thread_id().is_none()
            && let Some(first) = out.first()
        {
            self.state.main_thread_id = Some(first.thread_id);
            self.state.current_thread_id = Some(first.thread_id);
        }
        Ok(out)
    }

    /// Send a GDB monitor command (`qRcmd,<hex>`) and return decoded output text.
    ///
    /// A stub answers with any number of `O<hex>` console packets followed by
    /// `OK`; older stubs answer with the output as one hex string instead.
    pub fn monitor(&mut self, command: &str) -> FissionResult<String> {
        let payload = format!("qRcmd,{}", encode_hex(command.as_bytes()));
        // Console output queued before this command belongs to an earlier stop.
        self.drain_transport_output();
        let mut guard = self.lock_transport_for_command()?;
        let transport = Self::require_transport(&mut guard)?;
        let reply = transport.send_command(payload.as_bytes())?;
        let mut console = Vec::new();
        for chunk in transport.drain_output() {
            console.extend_from_slice(&chunk);
        }
        if let Some(err) = parse_error_reply(&reply) {
            return Err(fission_core::err!(
                debug,
                "RSP monitor command `{command}` failed: {err}"
            ));
        }
        if reply.is_empty() {
            return Err(fission_core::err!(
                debug,
                "RSP stub does not support monitor commands (`qRcmd`)"
            ));
        }
        if reply != b"OK" {
            let bytes = decode_hex(&reply).map_err(|e| fission_core::err!(debug, "{e}"))?;
            console.extend_from_slice(&bytes);
        }
        Ok(String::from_utf8_lossy(&console).into_owned())
    }

    fn initialize(
        &mut self,
        mut transport: GdbRemoteTransport,
        label: String,
    ) -> FissionResult<()> {
        // 1. Negotiate features.
        let qsup_reply = transport.send_command(
            b"qSupported:xmlRegisters=i386,arm,riscv;qXfer:features:read+;swbreak+;hwbreak+",
        )?;
        let features = parse_qsupported(&qsup_reply);

        // 2. Disable per-packet ACKs when supported (reduces round-trips cleanly).
        if features.no_ack_mode
            && let Ok(reply) = transport.send_command(b"QStartNoAckMode")
            && reply == b"OK"
        {
            transport.enable_no_ack_mode();
        }

        // 3. Query target XML description for architecture and register layout.
        let packet_size = features.packet_size.unwrap_or(DEFAULT_PACKET_SIZE);
        let target_desc = if features.qxfer_features_read {
            match transport.xfer_read("target.xml", packet_size.saturating_sub(32))? {
                Some(xml_bytes) => {
                    let root_xml = String::from_utf8_lossy(&xml_bytes).into_owned();
                    TargetDescription::parse_with_includes(&root_xml, |href| {
                        let bytes = transport
                            .xfer_read(href, packet_size.saturating_sub(32))
                            .map_err(|e| e.to_string())?;
                        Ok(bytes.map(|b| String::from_utf8_lossy(&b).into_owned()))
                    })
                    .map_err(|e| fission_core::err!(debug, "failed to parse target.xml: {e}"))?
                }
                None => TargetDescription::default(),
            }
        } else {
            TargetDescription::default()
        };

        // 4. Query initial stop reason.
        let initial_stop_raw = transport.send_command(b"?")?;
        let initial_stop = if initial_stop_raw.is_empty() {
            None
        } else {
            Some(
                parse_stop_reply(&initial_stop_raw)
                    .map_err(|e| fission_core::err!(debug, "{e}"))?,
            )
        };

        self.features = features;
        self.target_desc = target_desc;
        self.target_label = Some(label);
        self.state = DebugState {
            attached_pid: Some(1),
            status: DebugStatus::Suspended,
            ..DebugState::default()
        };
        self.events.clear();
        self.watchpoints.clear();
        self.pending_signal = None;
        self.last_resume_was_step = false;
        self.last_stop_reason = None;
        self.unavailable_registers.clear();
        *self.lock_transport()? = Some(transport);

        // Best-effort initial thread/vCPU enumeration.
        let _ = self.query_threads();

        if let Some(stop) = initial_stop {
            self.apply_stop_reply(stop, false);
        }
        Ok(())
    }

    /// Lock the transport for a command with a synchronous reply.
    ///
    /// While the target runs, the next packet from the stub is its stop reply.
    /// A command sent now would consume that stop as its own answer and leave
    /// every later reply one packet behind, so it is refused until the stop
    /// has been polled and applied.
    fn lock_transport_for_command(
        &self,
    ) -> FissionResult<std::sync::MutexGuard<'_, Option<GdbRemoteTransport>>> {
        if self.state.status == DebugStatus::Running {
            return Err(fission_core::err!(
                debug,
                "the target is running; wait for its stop (poll events) or pause it before sending this command"
            ));
        }
        self.lock_transport()
    }

    fn lock_transport(
        &self,
    ) -> FissionResult<std::sync::MutexGuard<'_, Option<GdbRemoteTransport>>> {
        self.transport
            .lock()
            .map_err(|_| fission_core::err!(debug, "gdb-remote transport lock poisoned"))
    }

    fn require_transport<'a>(
        guard: &'a mut Option<GdbRemoteTransport>,
    ) -> FissionResult<&'a mut GdbRemoteTransport> {
        guard
            .as_mut()
            .ok_or_else(|| fission_core::err!(debug, "gdb-remote backend is not connected"))
    }

    /// Drop a disabled breakpoint from the local tables. Disabling already sent
    /// its `z` packet, so removing it must not send another (and a disabled
    /// memory breakpoint is no longer in `watchpoints`). Returns whether the
    /// address held a disabled breakpoint.
    fn remove_disabled_breakpoint_locally(&mut self, address: u64) -> bool {
        if !self
            .state
            .breakpoints
            .get(&address)
            .is_some_and(|bp| !bp.enabled)
        {
            return false;
        }
        self.state.breakpoints.remove(&address);
        self.watchpoints.remove(&address);
        true
    }

    /// The signal the next resume must deliver, as the byte `C`/`S` packets
    /// and `vCont;C`/`S` carry.
    fn resume_signal(&self) -> FissionResult<Option<u8>> {
        self.pending_signal
            .map(|signal| {
                u8::try_from(signal).map_err(|_| {
                    fission_core::err!(
                        debug,
                        "pending signal {signal} does not fit an RSP resume packet"
                    )
                })
            })
            .transpose()
    }

    fn sw_breakpoint_kind(&self) -> u32 {
        let Some(arch) = self.target_desc.architecture.as_deref() else {
            return 0;
        };
        let lower = arch.to_ascii_lowercase();
        if lower.contains("i386") || lower.contains("x86") {
            1
        } else if lower.contains("aarch64") || lower.contains("arm64") || lower.contains("mips") {
            4
        } else {
            // 0 asks the stub to pick its default trap instruction size (e.g. RISC-V C vs non-C, Thumb).
            0
        }
    }

    fn select_thread_on_wire(
        transport: &mut GdbRemoteTransport,
        op: char,
        thread_id: u32,
    ) -> FissionResult<()> {
        if thread_id == 0 {
            return Ok(());
        }
        let cmd = format!("H{op}{thread_id:x}");
        let reply = transport.send_command(cmd.as_bytes())?;
        if let Some(err) = parse_error_reply(&reply) {
            return Err(fission_core::err!(
                debug,
                "RSP thread select `{cmd}` failed: {err}"
            ));
        }
        Ok(())
    }

    fn read_memory_chunk(&self, address: u64, size: usize) -> FissionResult<Vec<u8>> {
        let mut guard = self.lock_transport_for_command()?;
        let transport = Self::require_transport(&mut guard)?;
        let cmd = format!("m{address:x},{size:x}");
        let reply = transport.send_command(cmd.as_bytes())?;
        if let Some(err) = parse_error_reply(&reply) {
            return Err(fission_core::err!(
                debug,
                "RSP memory read at 0x{address:x} ({size} bytes) failed: {err}"
            ));
        }
        let bytes = decode_hex(&reply).map_err(|e| fission_core::err!(debug, "{e}"))?;
        if bytes.len() != size {
            return Err(fission_core::err!(
                debug,
                "RSP short memory read at 0x{address:x}: requested {size} bytes, got {}",
                bytes.len()
            ));
        }
        Ok(bytes)
    }

    /// Decode a `g` reply. A register with any `xx` (unavailable) byte is left
    /// out of the state and named in the returned list; the registers around
    /// it, the program counter included, still decode.
    fn decode_registers(&self, raw: &[Option<u8>]) -> (RegisterState, Vec<String>) {
        let big_endian = self.target_desc.is_big_endian();
        let mut state = RegisterState::default();
        let mut unavailable = Vec::new();
        for desc in &self.target_desc.registers {
            let end = desc.offset.saturating_add(desc.byte_size);
            if end > raw.len() {
                break;
            }
            let Some(slice) = raw[desc.offset..end]
                .iter()
                .copied()
                .collect::<Option<Vec<u8>>>()
            else {
                unavailable.push(desc.name.clone());
                continue;
            };
            if desc.byte_size <= 8 {
                let value = decode_word(&slice, big_endian);
                state.set(&desc.name, value);
            } else {
                // `RegisterState::Wide` stores little-endian bytes.
                let mut bytes = slice;
                if big_endian {
                    bytes.reverse();
                }
                state.set_bytes(&desc.name, &bytes);
            }
        }
        if let Some(pc_desc) = self.target_desc.pc_register()
            && let Some(pc) = state.get(&pc_desc.name)
        {
            state.pc = pc;
        }
        (state, unavailable)
    }

    fn encode_register_value(
        desc: &RegisterDesc,
        value: &RegisterValue,
        big_endian: bool,
    ) -> Vec<u8> {
        let mut out = match value {
            RegisterValue::Word(w) => {
                let mut le = w.to_le_bytes().to_vec();
                le.truncate(desc.byte_size);
                while le.len() < desc.byte_size {
                    le.push(0);
                }
                le
            }
            RegisterValue::Wide(bytes) => {
                let mut v = bytes.to_vec();
                v.resize(desc.byte_size, 0);
                v
            }
        };
        if big_endian {
            out.reverse();
        }
        out
    }

    fn drain_transport_output(&mut self) {
        let chunks = match self.lock_transport() {
            Ok(mut guard) => guard
                .as_mut()
                .map(GdbRemoteTransport::drain_output)
                .unwrap_or_default(),
            Err(_) => return,
        };
        for bytes in chunks {
            self.events.push_back(DebugEvent::OutputString {
                message: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
    }

    fn apply_stop_reply(&mut self, stop: StopReply, record_event: bool) {
        self.drain_transport_output();
        let active_tid = self.state.selected_thread_id().unwrap_or(1);

        match stop {
            StopReply::Signal {
                signal,
                thread,
                watchpoint,
                software_break,
                hardware_break,
                raw: _,
            } => {
                let tid = thread.filter(|&id| id != 0).unwrap_or(active_tid);
                self.state.status = DebugStatus::Suspended;
                if tid != 0 {
                    let is_main = self.state.threads.is_empty();
                    self.state.threads.entry(tid).or_insert(ThreadInfo {
                        thread_id: tid,
                        start_address: 0,
                        suspended: true,
                        is_main,
                    });
                }

                // Fetch current registers best-effort so PC and timeline reflect the stop.
                let pc = if !self.target_desc.registers.is_empty() {
                    self.fetch_registers(tid).ok().map(|r| r.pc).unwrap_or(0)
                } else {
                    0
                };

                let (reason, event) = if let Some(wp) = watchpoint {
                    let size = self
                        .watchpoints
                        .get(&wp.address)
                        .map(|(s, _)| *s as u32)
                        .unwrap_or(0);
                    (
                        "watchpoint",
                        DebugEvent::WatchpointHit {
                            address: wp.address,
                            size,
                            write: Some(wp.write),
                            pc,
                            procedure: None,
                            thread_id: tid,
                        },
                    )
                } else if software_break
                    || hardware_break
                    || (signal == SIGTRAP && !self.last_resume_was_step)
                {
                    if let Some(bp) = self.state.breakpoints.get_mut(&pc) {
                        bp.hits = bp.hits.saturating_add(1);
                    }
                    (
                        "breakpoint",
                        DebugEvent::BreakpointHit {
                            address: pc,
                            thread_id: tid,
                        },
                    )
                } else if signal == SIGTRAP && self.last_resume_was_step {
                    ("step", DebugEvent::SingleStep { thread_id: tid })
                } else if signal == SIGINT {
                    (
                        "interrupt",
                        DebugEvent::Exception {
                            code: u32::from(signal),
                            address: pc,
                            first_chance: Some(true),
                        },
                    )
                } else {
                    self.pending_signal = Some(u32::from(signal));
                    (
                        "signal",
                        DebugEvent::Exception {
                            code: u32::from(signal),
                            address: pc,
                            first_chance: Some(true),
                        },
                    )
                };

                self.last_stop_reason = Some(reason.to_string());
                self.last_resume_was_step = false;
                if matches!(reason, "breakpoint" | "step" | "watchpoint" | "interrupt") {
                    self.pending_signal = None;
                }
                if record_event {
                    self.state.event_count = self.state.event_count.saturating_add(1);
                    self.state.observe_event_thread(tid, Some(&event));
                    self.events.push_back(event);
                    self.record_timeline_stop(tid);
                } else {
                    self.state.observe_event_thread(tid, None);
                }
            }
            StopReply::Exited { code } => {
                self.state.status = DebugStatus::Terminated;
                self.state.attached_pid = None;
                self.last_stop_reason = Some("exited".to_string());
                self.last_resume_was_step = false;
                self.pending_signal = None;
                if record_event {
                    self.state.event_count = self.state.event_count.saturating_add(1);
                    self.events
                        .push_back(DebugEvent::ProcessExited { exit_code: code });
                }
            }
            StopReply::Terminated { signal } => {
                self.state.status = DebugStatus::Terminated;
                self.state.attached_pid = None;
                self.last_stop_reason = Some("terminated".to_string());
                self.last_resume_was_step = false;
                self.pending_signal = Some(u32::from(signal));
                if record_event {
                    self.state.event_count = self.state.event_count.saturating_add(1);
                    self.events.push_back(DebugEvent::ProcessExited {
                        exit_code: 128 + u32::from(signal),
                    });
                }
            }
        }
    }

    fn record_timeline_stop(&mut self, thread_id: u32) {
        let Some(timeline) = self.timeline.clone() else {
            return;
        };
        let is_recording = timeline.lock().map(|t| t.is_recording()).unwrap_or(false);
        if !is_recording {
            return;
        }
        let Some(registers) = self.state.registers.clone() else {
            return;
        };
        if let Ok(mut timeline) = timeline.lock()
            && timeline.is_recording()
        {
            timeline.record_event(registers, thread_id);
        }
    }
}

impl ExecutionBackend for GdbRemoteBackend {
    fn capabilities(&self) -> DebugBackendCapabilities {
        DebugBackendCapabilities::new(
            DebugBackendKind::GdbRemote,
            BackendAvailability::Available,
            &[
                DebugOperation::Attach,
                DebugOperation::Detach,
                DebugOperation::ContinueExecution,
                DebugOperation::PollEvent,
                DebugOperation::SingleStep,
                DebugOperation::Pause,
                DebugOperation::Terminate,
                DebugOperation::SoftwareBreakpoints,
                DebugOperation::HardwareBreakpoints,
                DebugOperation::MemoryWatchpoints,
                DebugOperation::BreakpointEnableDisable,
                DebugOperation::BreakpointList,
                DebugOperation::RegisterRead,
                DebugOperation::RegisterWrite,
                DebugOperation::MemoryRead,
                DebugOperation::MemoryWrite,
                DebugOperation::ThreadList,
                DebugOperation::ThreadSwitch,
                DebugOperation::MemBp,
            ],
        )
    }

    fn set_timeline(&mut self, timeline: Arc<Mutex<Timeline>>) {
        self.timeline = Some(timeline);
    }

    fn enumerate_processes() -> Vec<ProcessInfo>
    where
        Self: Sized,
    {
        Vec::new()
    }

    fn attach(&mut self, _pid: u32) -> FissionResult<()> {
        Err(fission_core::err!(
            debug,
            "use GdbRemoteBackend::connect or connect_url (`gdb-remote://host:port`) to attach to an RSP stub"
        ))
    }

    fn detach(&mut self) -> FissionResult<()> {
        // `D` cannot carry a signal, so a pending one could not be delivered
        // before the target is released. Refuse rather than drop it silently;
        // `discard_pending_signal` is the caller's explicit way to give it up.
        if let Some(signal) = self.pending_signal
            && self.state.status == DebugStatus::Suspended
        {
            return Err(fission_core::err!(
                debug,
                "signal {signal} is pending for the target and a gdb-remote detach cannot deliver it; \
                 resume to deliver it, or discard it first"
            ));
        }
        {
            let mut guard = self.lock_transport()?;
            if let Some(mut transport) = guard.take() {
                let _ = transport.send_command(b"D");
            }
        }
        self.state.status = DebugStatus::Detached;
        self.state.attached_pid = None;
        self.watchpoints.clear();
        Ok(())
    }

    fn is_attached(&self) -> bool {
        self.transport
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false)
            && self.state.status != DebugStatus::Detached
            && self.state.status != DebugStatus::Terminated
    }

    fn attached_pid(&self) -> Option<u32> {
        if self.is_attached() {
            self.state.attached_pid
        } else {
            None
        }
    }

    fn continue_execution(&mut self) -> FissionResult<()> {
        let tid = self.state.selected_thread_id().unwrap_or(0);
        let signal = self.resume_signal()?;
        let cmd = match (signal, self.features.vcont) {
            (Some(sig), true) if tid != 0 => format!("vCont;C{sig:02x}:{tid:x};c"),
            (Some(sig), true) => format!("vCont;C{sig:02x}"),
            (Some(sig), false) => format!("C{sig:02x}"),
            (None, true) => "vCont;c".to_string(),
            (None, false) => "c".to_string(),
        };
        {
            let mut guard = self.lock_transport()?;
            let transport = Self::require_transport(&mut guard)?;
            transport.send_packet_no_reply(cmd.as_bytes())?;
        }
        // The signal was sent with the resume; it is no longer owed.
        self.pending_signal = None;
        self.last_resume_was_step = false;
        self.state.status = DebugStatus::Running;
        Ok(())
    }

    fn single_step(&mut self) -> FissionResult<()> {
        let tid = self.state.selected_thread_id().unwrap_or(0);
        let signal = self.resume_signal()?;
        let cmd = match (signal, self.features.vcont) {
            (Some(sig), true) if tid != 0 => format!("vCont;S{sig:02x}:{tid:x}"),
            (Some(sig), true) => format!("vCont;S{sig:02x}"),
            (Some(sig), false) => format!("S{sig:02x}"),
            (None, true) if tid != 0 => format!("vCont;s:{tid:x}"),
            (None, true) => "vCont;s".to_string(),
            (None, false) => "s".to_string(),
        };
        {
            let mut guard = self.lock_transport()?;
            let transport = Self::require_transport(&mut guard)?;
            if !self.features.vcont && tid != 0 {
                Self::select_thread_on_wire(transport, 'c', tid)?;
            }
            transport.send_packet_no_reply(cmd.as_bytes())?;
        }
        self.pending_signal = None;
        self.last_resume_was_step = true;
        self.state.status = DebugStatus::Running;
        Ok(())
    }

    fn pending_signal(&self) -> Option<u32> {
        self.pending_signal
    }

    fn discard_pending_signal(&mut self) -> FissionResult<Option<u32>> {
        Ok(self.pending_signal.take())
    }

    fn stop_reason(&self) -> Option<String> {
        self.last_stop_reason.clone()
    }

    fn poll_event(&mut self, timeout_ms: u32) -> FissionResult<Option<DebugEvent>> {
        if let Some(ev) = self.events.pop_front() {
            return Ok(Some(ev));
        }
        if self.state.status != DebugStatus::Running {
            return Ok(None);
        }
        let stop = {
            let mut guard = self.lock_transport()?;
            let transport = Self::require_transport(&mut guard)?;
            transport.read_stop_reply(timeout_ms)?
        };
        self.drain_transport_output();
        if let Some(stop) = stop {
            self.apply_stop_reply(stop, true);
        }
        Ok(self.events.pop_front())
    }

    fn pause(&mut self) -> FissionResult<()> {
        let mut guard = self.lock_transport()?;
        let transport = Self::require_transport(&mut guard)?;
        transport.interrupt()
    }

    fn terminate(&mut self) -> FissionResult<()> {
        {
            let mut guard = self.lock_transport()?;
            if let Some(mut transport) = guard.take() {
                let _ = transport.send_packet_no_reply(b"k");
            }
        }
        self.state.status = DebugStatus::Terminated;
        self.state.attached_pid = None;
        self.watchpoints.clear();
        Ok(())
    }

    fn set_sw_breakpoint(&mut self, address: u64) -> FissionResult<()> {
        let kind = self.sw_breakpoint_kind();
        let cmd = format!("Z0,{address:x},{kind:x}");
        let mut guard = self.lock_transport_for_command()?;
        let transport = Self::require_transport(&mut guard)?;
        let reply = transport.send_command(cmd.as_bytes())?;
        if reply != b"OK" {
            return Err(fission_core::err!(
                debug,
                "RSP software breakpoint at 0x{address:x} failed: `{}`",
                String::from_utf8_lossy(&reply)
            ));
        }
        drop(guard);
        self.state.breakpoints.insert(
            address,
            Breakpoint {
                address,
                enabled: true,
                kind: BreakpointKind::Software,
                ..Breakpoint::default()
            },
        );
        Ok(())
    }

    fn remove_sw_breakpoint(&mut self, address: u64) -> FissionResult<()> {
        if self.remove_disabled_breakpoint_locally(address) {
            return Ok(());
        }
        let kind = self.sw_breakpoint_kind();
        let cmd = format!("z0,{address:x},{kind:x}");
        let mut guard = self.lock_transport_for_command()?;
        let transport = Self::require_transport(&mut guard)?;
        let reply = transport.send_command(cmd.as_bytes())?;
        if reply != b"OK" {
            return Err(fission_core::err!(
                debug,
                "RSP remove software breakpoint at 0x{address:x} failed: `{}`",
                String::from_utf8_lossy(&reply)
            ));
        }
        drop(guard);
        self.state.breakpoints.remove(&address);
        Ok(())
    }

    fn set_memory_breakpoint(
        &mut self,
        address: u64,
        size: usize,
        kind: MemoryBpKind,
    ) -> FissionResult<()> {
        let z_type = match kind {
            MemoryBpKind::Execute => 1,
            MemoryBpKind::Write => 2,
            MemoryBpKind::Read => 3,
            MemoryBpKind::Access => 4,
        };
        let cmd = format!("Z{z_type},{address:x},{size:x}");
        let mut guard = self.lock_transport_for_command()?;
        let transport = Self::require_transport(&mut guard)?;
        let reply = transport.send_command(cmd.as_bytes())?;
        if reply != b"OK" {
            return Err(fission_core::err!(
                debug,
                "RSP memory breakpoint at 0x{address:x} ({size} bytes, {kind:?}) failed: `{}`",
                String::from_utf8_lossy(&reply)
            ));
        }
        drop(guard);
        self.watchpoints.insert(address, (size, kind));
        self.state.breakpoints.insert(
            address,
            Breakpoint {
                address,
                enabled: true,
                kind: BreakpointKind::Memory { size, kind },
                ..Breakpoint::default()
            },
        );
        Ok(())
    }

    fn remove_memory_breakpoint(&mut self, address: u64) -> FissionResult<()> {
        if self.remove_disabled_breakpoint_locally(address) {
            return Ok(());
        }
        let (size, kind) =
            self.watchpoints.get(&address).copied().ok_or_else(|| {
                fission_core::err!(debug, "no memory breakpoint at 0x{address:x}")
            })?;
        let z_type = match kind {
            MemoryBpKind::Execute => 1,
            MemoryBpKind::Write => 2,
            MemoryBpKind::Read => 3,
            MemoryBpKind::Access => 4,
        };
        let cmd = format!("z{z_type},{address:x},{size:x}");
        let mut guard = self.lock_transport_for_command()?;
        let transport = Self::require_transport(&mut guard)?;
        let reply = transport.send_command(cmd.as_bytes())?;
        if reply != b"OK" {
            return Err(fission_core::err!(
                debug,
                "RSP remove memory breakpoint at 0x{address:x} failed: `{}`",
                String::from_utf8_lossy(&reply)
            ));
        }
        drop(guard);
        self.watchpoints.remove(&address);
        self.state.breakpoints.remove(&address);
        Ok(())
    }

    fn enable_breakpoint(&mut self, address: u64) -> FissionResult<bool> {
        let Some(bp) = self.state.breakpoints.get(&address).cloned() else {
            return Ok(false);
        };
        if bp.enabled {
            return Ok(true);
        }
        match bp.kind {
            BreakpointKind::Software => self.set_sw_breakpoint(address)?,
            BreakpointKind::Memory { size, kind } => {
                self.set_memory_breakpoint(address, size, kind)?;
            }
            _ => {
                return Err(fission_core::err!(
                    debug,
                    "breakpoint kind {:?} is not supported by gdb-remote",
                    bp.kind
                ));
            }
        }
        Ok(true)
    }

    fn disable_breakpoint(&mut self, address: u64) -> FissionResult<bool> {
        let Some(bp) = self.state.breakpoints.get(&address).cloned() else {
            return Ok(false);
        };
        if !bp.enabled {
            return Ok(true);
        }
        match bp.kind {
            BreakpointKind::Software => self.remove_sw_breakpoint(address)?,
            BreakpointKind::Memory { .. } => self.remove_memory_breakpoint(address)?,
            _ => {
                return Err(fission_core::err!(
                    debug,
                    "breakpoint kind {:?} is not supported by gdb-remote",
                    bp.kind
                ));
            }
        }
        let mut disabled = bp;
        disabled.enabled = false;
        self.state.breakpoints.insert(address, disabled);
        Ok(true)
    }

    fn list_breakpoints(&self) -> Vec<Breakpoint> {
        let mut list: Vec<Breakpoint> = self.state.breakpoints.values().cloned().collect();
        list.sort_by_key(|bp| bp.address);
        list
    }

    fn read_memory(&self, address: u64, size: usize) -> FissionResult<Vec<u8>> {
        if size == 0 {
            return Ok(Vec::new());
        }
        // Each byte takes 2 hex chars inside the reply packet.
        let max_bytes = ((self.negotiated_packet_size().saturating_sub(16)) / 2).max(16);
        let mut out = Vec::with_capacity(size);
        let mut remaining = size;
        let mut cur = address;
        while remaining > 0 {
            let chunk_len = remaining.min(max_bytes);
            let chunk = self.read_memory_chunk(cur, chunk_len)?;
            out.extend_from_slice(&chunk);
            cur = cur
                .checked_add(chunk_len as u64)
                .ok_or_else(|| fission_core::err!(debug, "address overflow reading memory"))?;
            remaining -= chunk_len;
        }
        Ok(out)
    }

    fn write_memory(&mut self, address: u64, data: &[u8]) -> FissionResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        let max_bytes = ((self.negotiated_packet_size().saturating_sub(64)) / 2).max(16);
        let mut use_binary = self.features.binary_write;
        let mut offset = 0usize;
        let mut guard = self.lock_transport_for_command()?;
        let transport = Self::require_transport(&mut guard)?;

        while offset < data.len() {
            let chunk_len = (data.len() - offset).min(max_bytes);
            let chunk = &data[offset..offset + chunk_len];
            let cur = address
                .checked_add(offset as u64)
                .ok_or_else(|| fission_core::err!(debug, "address overflow writing memory"))?;

            if use_binary {
                let mut payload = format!("X{cur:x},{chunk_len:x}:").into_bytes();
                payload.extend_from_slice(&escape_binary(chunk));
                let reply = transport.send_command(&payload)?;
                if reply == b"OK" {
                    offset += chunk_len;
                    continue;
                }
                if reply.is_empty() {
                    // Stub does not support binary `X`; fall back to hex `M`.
                    use_binary = false;
                } else {
                    return Err(fission_core::err!(
                        debug,
                        "RSP binary memory write at 0x{cur:x} failed: `{}`",
                        String::from_utf8_lossy(&reply)
                    ));
                }
            }

            let payload = format!("M{cur:x},{chunk_len:x}:{}", encode_hex(chunk));
            let reply = transport.send_command(payload.as_bytes())?;
            if reply != b"OK" {
                return Err(fission_core::err!(
                    debug,
                    "RSP hex memory write at 0x{cur:x} failed: `{}`",
                    String::from_utf8_lossy(&reply)
                ));
            }
            offset += chunk_len;
        }
        Ok(())
    }

    fn fetch_registers(&mut self, thread_id: u32) -> FissionResult<RegisterState> {
        if self.target_desc.registers.is_empty() {
            return Err(fission_core::err!(
                debug,
                "cannot decode RSP registers: stub provided no target.xml description"
            ));
        }
        let raw = {
            let mut guard = self.lock_transport_for_command()?;
            let transport = Self::require_transport(&mut guard)?;
            Self::select_thread_on_wire(transport, 'g', thread_id)?;
            let reply = transport.send_command(b"g")?;
            if let Some(err) = parse_error_reply(&reply) {
                return Err(fission_core::err!(
                    debug,
                    "RSP register read (`g`) failed: {err}"
                ));
            }
            decode_hex_with_unavailable(&reply).map_err(|e| fission_core::err!(debug, "{e}"))?
        };
        let (regs, unavailable) = self.decode_registers(&raw);
        self.unavailable_registers = unavailable;
        self.state.registers = Some(regs.clone());
        Ok(regs)
    }

    fn set_registers(&mut self, thread_id: u32, regs: &RegisterState) -> FissionResult<()> {
        let big_endian = self.target_desc.is_big_endian();
        let mut guard = self.lock_transport_for_command()?;
        let transport = Self::require_transport(&mut guard)?;
        Self::select_thread_on_wire(transport, 'g', thread_id)?;

        for (name, value) in regs.iter_all() {
            let Some(desc) = self.target_desc.find_by_name(name) else {
                return Err(fission_core::err!(
                    debug,
                    "unknown register `{name}` in target.xml"
                ));
            };
            let encoded = Self::encode_register_value(desc, value, big_endian);
            let cmd = format!("P{:x}={}", desc.regnum, encode_hex(&encoded));
            let reply = transport.send_command(cmd.as_bytes())?;
            if reply != b"OK" {
                return Err(fission_core::err!(
                    debug,
                    "RSP register write `{name}` failed: `{}`",
                    String::from_utf8_lossy(&reply)
                ));
            }
        }
        Ok(())
    }

    fn set_register(&mut self, thread_id: u32, name: &str, value: u64) -> FissionResult<()> {
        let mut state = RegisterState::default();
        state.set(name, value);
        self.set_registers(thread_id, &state)
    }

    fn set_current_thread(&mut self, thread_id: u32) -> FissionResult<()> {
        {
            let mut guard = self.lock_transport_for_command()?;
            let transport = Self::require_transport(&mut guard)?;
            Self::select_thread_on_wire(transport, 'g', thread_id)?;
            Self::select_thread_on_wire(transport, 'c', thread_id)?;
        }
        let is_main = self.state.threads.is_empty();
        self.state.threads.entry(thread_id).or_insert(ThreadInfo {
            thread_id,
            start_address: 0,
            suspended: self.state.status == DebugStatus::Suspended,
            is_main,
        });
        self.state.current_thread_id = Some(thread_id);
        Ok(())
    }

    fn get_state(&self) -> DebugState {
        self.state.clone()
    }
}

fn decode_word(slice: &[u8], big_endian: bool) -> u64 {
    let mut buf = [0u8; 8];
    if big_endian {
        let start = 8usize.saturating_sub(slice.len());
        buf[start..].copy_from_slice(&slice[..slice.len().min(8)]);
        u64::from_be_bytes(buf)
    } else {
        let len = slice.len().min(8);
        buf[..len].copy_from_slice(&slice[..len]);
        u64::from_le_bytes(buf)
    }
}
