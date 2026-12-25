//! RR Trace Management and Debugger Implementation
//!
//! Provides recording and replay of program execution using rr.

use std::collections::{HashSet, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Child;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

use super::gdb_mi::{GdbMiParser, MiResponse, MiValue};
use fission_core::{FissionError, Result as FissionResult};
use fission_dynamic::debug::timeline::ExecutionSnapshot;
use fission_dynamic::debug::traits::TimeTravelDebugger;
use fission_dynamic::debug::types::RegisterState;
use fission_ttd::{
    CapabilitySupport, TimelinePositionKind, TraceCompleteness, TtdBackend, TtdCapabilities,
};

/// One line of GDB/MI input: the token, then the command exactly as the caller
/// wrote it. GDB/MI takes both MI commands (`-exec-continue`) and CLI commands
/// (`reverse-stepi`) after a token, so nothing may be inserted between them --
/// a `-` there turns `-exec-continue` into the undefined `--exec-continue` and
/// `reverse-stepi` into the unknown MI command `-reverse-stepi`.
fn mi_input_line(token: u32, cmd: &str) -> String {
    format!("{}{}\n", token, cmd)
}

/// Does `resp` end the response to the command sent with `token`? A result
/// record does, except `^running` (for an execution command that only says the
/// target started; the state the caller wants exists once `*stopped` arrives)
/// and a result carrying a different token (the late answer to an earlier
/// command, which is not this command's answer).
fn response_ends_read(resp: &MiResponse, token: u32) -> bool {
    match resp {
        // A record with no token cannot be matched, so it is taken as ours.
        MiResponse::Result {
            token: result_token,
            class,
            ..
        } => class != "running" && result_token.is_none_or(|t| t == token),
        // A stop that names another command's token is that command's, still
        // in the pipe: it must not end this read.
        MiResponse::ExecAsync {
            token: stop_token,
            class,
            ..
        } => class == "stopped" && stop_token.is_none_or(|t| t == token),
        _ => false,
    }
}

/// Reject a command GDB answered with `^error`, or whose answer never
/// finished (GDB closed its output first). Both used to come back as `Ok` with
/// whatever records had arrived, so a seek that GDB refused was reported as a
/// seek that happened.
fn validate_command_response(
    responses: &[MiResponse],
    completed: bool,
    command_token: u32,
) -> Result<(), String> {
    if let Some(MiResponse::Result { results, .. }) = responses.iter().find(|response| {
        matches!(
            response,
            MiResponse::Result { token, class, .. }
                if class == "error" && token.is_none_or(|token| token == command_token)
        )
    }) {
        let message = match results.get("msg") {
            Some(MiValue::Const(message)) => message.as_str(),
            _ => "GDB/MI command failed",
        };
        return Err(message.to_string());
    }
    if !completed {
        return Err("GDB/MI closed its output before the command completed".to_string());
    }
    Ok(())
}

/// The rr event a navigation command's own records name (`when`), if any.
/// A result carrying another command's token is that command's answer.
fn event_position_from_responses(responses: &[MiResponse], command_token: u32) -> Option<u64> {
    responses.iter().rev().find_map(|response| {
        let results = match response {
            MiResponse::Result { token, results, .. }
                if token.is_none_or(|token| token == command_token) =>
            {
                results
            }
            MiResponse::ExecAsync { results, .. } => results,
            _ => return None,
        };
        match results.get("when") {
            Some(MiValue::Const(position)) => position.parse().ok(),
            _ => None,
        }
    })
}

/// The event number in the console output of rr's `when`: the number after the
/// last `=` (`$1 = 42`) or `:` (`Current event: 42`) on the last such line.
fn event_position_from_when_output(responses: &[MiResponse]) -> Option<u64> {
    responses.iter().rev().find_map(|response| {
        let MiResponse::ConsoleStream(output) = response else {
            return None;
        };
        output.lines().rev().find_map(|line| {
            let (_, position) = line.rsplit_once(['=', ':'])?;
            position.trim().parse().ok()
        })
    })
}

/// A seek is complete only where it was asked to land.
fn ensure_rr_seek_reached(requested: u64, actual: u64) -> Result<(), String> {
    if requested == actual {
        Ok(())
    } else {
        Err(format!(
            "RR reached event {actual} when seek requested event {requested}"
        ))
    }
}

/// RR debugger state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RRState {
    /// Not connected to any trace
    Disconnected,
    /// Recording a new trace
    Recording,
    /// Replaying an existing trace
    Replaying,
    /// Paused at a specific point
    Paused,
    /// Process has terminated
    Terminated,
}

/// Target architecture supported by RR
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RRArch {
    X86_64,
    X86,
    Aarch64,
}

impl Default for RRArch {
    fn default() -> Self {
        Self::X86_64
    }
}

/// Parse architecture name returned by GDB
pub fn parse_gdb_architecture(val: &str) -> Option<RRArch> {
    let lower = val.to_ascii_lowercase();
    if lower.contains("aarch64") || lower.contains("arm64") {
        Some(RRArch::Aarch64)
    } else if lower.contains("x86-64") || lower.contains("x86_64") || lower.contains("amd64") {
        Some(RRArch::X86_64)
    } else if lower.contains("i386") || lower.contains("i686") || lower.contains("x86") {
        Some(RRArch::X86)
    } else {
        None
    }
}

/// Candidate directories where RR traces or trace folders may be stored.
fn trace_search_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(dir) = std::env::var("_RR_TRACE_DIR") {
        let p = PathBuf::from(dir);
        if !roots.contains(&p) {
            roots.push(p);
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let p = PathBuf::from(xdg).join("rr");
        if !roots.contains(&p) {
            roots.push(p);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let p1 = PathBuf::from(&home).join(".local/share/rr");
        if !roots.contains(&p1) {
            roots.push(p1);
        }
        let p2 = PathBuf::from(&home).join(".rr");
        if !roots.contains(&p2) {
            roots.push(p2);
        }
    }
    roots
}

/// Information about an RR trace
#[derive(Debug, Clone)]
pub struct TraceInfo {
    /// Path to the trace directory
    pub path: PathBuf,
    /// Name of the recorded binary
    pub binary_name: String,
    /// Number of events in the trace
    pub event_count: u64,
    /// Recording timestamp
    pub timestamp: String,
}

/// RR Debugger - Integrates with Mozilla's Record and Replay debugger
///
/// # Linux Only
///
/// RR only works on Linux. On other platforms, this will return errors.
pub struct RRDebugger {
    /// Path to the trace directory
    trace_dir: Option<PathBuf>,
    /// GDB subprocess (rr replay runs under GDB)
    gdb_process: Option<Child>,
    /// GDB/MI protocol parser
    mi_parser: GdbMiParser,
    /// Current state
    state: RRState,
    /// Current position in timeline
    current_position: u64,
    /// Maximum position (total events)
    max_position: u64,
    /// Last known registers
    last_registers: RegisterState,
    /// Command token counter
    token_counter: u32,
    /// Records parsed after the one that ended a read. They belong to what
    /// gdb says next, so they are kept for the next read, not dropped.
    pending_responses: VecDeque<MiResponse>,
    /// Persistent reader for GDB/MI stdout
    gdb_reader: Option<BufReader<std::process::ChildStdout>>,
    /// Target architecture
    arch: RRArch,
}

impl std::fmt::Debug for RRDebugger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RRDebugger")
            .field("trace_dir", &self.trace_dir)
            .field("state", &self.state)
            .field("current_position", &self.current_position)
            .field("max_position", &self.max_position)
            .field("arch", &self.arch)
            .finish()
    }
}

impl RRDebugger {
    /// Create a new RR debugger (disconnected state)
    pub fn new() -> Self {
        Self {
            trace_dir: None,
            gdb_process: None,
            mi_parser: GdbMiParser::new(),
            state: RRState::Disconnected,
            current_position: 0,
            max_position: 0,
            last_registers: RegisterState::default(),
            token_counter: 0,
            pending_responses: VecDeque::new(),
            gdb_reader: None,
            arch: RRArch::default(),
        }
    }

    /// Get the target architecture
    pub fn arch(&self) -> RRArch {
        self.arch
    }

    /// Set the target architecture
    pub fn set_arch(&mut self, arch: RRArch) {
        self.arch = arch;
    }

    /// Check if rr is available on this system
    pub fn is_available() -> bool {
        #[cfg(target_os = "linux")]
        {
            Command::new("rr")
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Get the path to the latest RR trace
    pub fn latest_trace() -> Option<PathBuf> {
        for root in trace_search_roots() {
            let latest = root.join("latest-trace");
            if latest.exists() {
                return Some(latest);
            }
            if root.is_dir() && (root.join("version").exists() || root.join("events").exists()) {
                return Some(root);
            }
        }
        None
    }

    /// List all available traces
    pub fn list_traces() -> Vec<TraceInfo> {
        let mut traces = Vec::new();
        let mut seen = HashSet::new();

        for root in trace_search_roots() {
            if !root.is_dir() {
                continue;
            }

            if (root.join("version").exists() || root.join("events").exists())
                && seen.insert(root.clone())
            {
                let name = root
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_string();

                traces.push(TraceInfo {
                    path: root.clone(),
                    binary_name: name,
                    event_count: 0,
                    timestamp: String::new(),
                });
            }

            if let Ok(entries) = std::fs::read_dir(&root) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        let name = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("")
                            .to_string();

                        // Skip symlinks like "latest-trace"
                        if name.starts_with("latest") {
                            continue;
                        }

                        if seen.insert(path.clone()) {
                            traces.push(TraceInfo {
                                path,
                                binary_name: name,
                                event_count: 0, // Would need to parse trace
                                timestamp: String::new(),
                            });
                        }
                    }
                }
            }
        }

        traces
    }

    /// Record a new trace
    #[cfg(target_os = "linux")]
    pub fn record<P: AsRef<Path>>(binary: P, args: &[&str]) -> Result<PathBuf, String> {
        let mut cmd = Command::new("rr");
        cmd.arg("record").arg(binary.as_ref()).args(args);

        let status = cmd
            .status()
            .map_err(|e| format!("Failed to start rr record: {}", e))?;

        if status.success() {
            Self::latest_trace().ok_or_else(|| "No trace created".to_string())
        } else {
            Err(format!("rr record failed with status: {}", status))
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn record<P: AsRef<Path>>(_binary: P, _args: &[&str]) -> Result<PathBuf, String> {
        Err("RR is only available on Linux".to_string())
    }

    /// Start replaying a trace
    #[cfg(target_os = "linux")]
    pub fn replay<P: AsRef<Path>>(&mut self, trace_dir: P) -> Result<(), String> {
        let trace_path = trace_dir.as_ref().to_path_buf();

        if !trace_path.exists() {
            return Err(format!("Trace directory does not exist: {:?}", trace_path));
        }

        // A debugger may be reused for another trace. Retire the previous
        // replay process and its position and register state first, or the
        // new trace would start out at the old one's event and extent.
        self.disconnect();

        // Start rr replay with GDB in MI mode
        let mut child = Command::new("rr")
            .arg("replay")
            .arg("-i") // MI mode
            .arg(&trace_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to start rr replay: {}", e))?;

        // Send initial setup commands
        self.gdb_reader = child.stdout.take().map(BufReader::new);
        self.gdb_process = Some(child);
        self.trace_dir = Some(trace_path);
        self.state = RRState::Replaying;
        self.initialize_replay()
    }

    /// GDB setup once the replay process is installed. A setup command GDB
    /// refuses must not leave a half-connected child behind reporting itself
    /// as a replay.
    #[cfg(any(target_os = "linux", test))]
    fn initialize_replay(&mut self) -> Result<(), String> {
        let setup = self
            .send_command("set confirm off")
            .and_then(|_| self.send_command("set pagination off"));
        if let Err(error) = setup {
            self.disconnect();
            return Err(error);
        }
        self.detect_target_arch();
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn replay<P: AsRef<Path>>(&mut self, _trace_dir: P) -> Result<(), String> {
        Err("RR is only available on Linux".to_string())
    }

    /// Send a GDB/MI command
    fn send_command(&mut self, cmd: &str) -> Result<Vec<MiResponse>, String> {
        let gdb = self.gdb_process.as_mut().ok_or("No GDB process")?;

        let stdin = gdb.stdin.as_mut().ok_or("No stdin")?;

        self.token_counter += 1;
        let full_cmd = mi_input_line(self.token_counter, cmd);

        stdin
            .write_all(full_cmd.as_bytes())
            .map_err(|e| format!("Failed to write command: {}", e))?;
        stdin
            .flush()
            .map_err(|e| format!("Failed to flush: {}", e))?;

        // Read responses until we get a result
        self.read_until_result()
    }

    /// Feed one batch of parsed records into `responses`, stopping at the one
    /// that ends the read. Returns whether it was reached.
    fn consume_batch(&mut self, batch: Vec<MiResponse>, responses: &mut Vec<MiResponse>) -> bool {
        let token = self.token_counter;
        let mut batch = batch.into_iter();
        for resp in batch.by_ref() {
            let ends = response_ends_read(&resp, token);
            self.process_response_state(&resp);
            responses.push(resp);
            if ends {
                // Whatever the same chunk held after it is what gdb says next.
                self.pending_responses.extend(batch);
                return true;
            }
        }
        false
    }

    /// Read responses until we get a result record or a stop event
    fn read_until_result(&mut self) -> Result<Vec<MiResponse>, String> {
        let mut responses = Vec::new();

        // Records kept from the previous read come first.
        let carried: Vec<MiResponse> = self.pending_responses.drain(..).collect();
        if self.consume_batch(carried, &mut responses) {
            validate_command_response(&responses, true, self.token_counter)?;
            return Ok(responses);
        }

        let mut completed = false;
        loop {
            let mut line = String::new();
            let Some(reader) = self.gdb_reader.as_mut() else {
                return Err("No GDB reader".to_string());
            };
            match reader.read_line(&mut line) {
                Ok(0) => break, // EOF
                Ok(_) => {
                    self.mi_parser.feed(&line);
                    let parsed = self.mi_parser.parse();
                    if self.consume_batch(parsed, &mut responses) {
                        completed = true;
                        break;
                    }
                }
                Err(e) => return Err(format!("Read error: {}", e)),
            }
        }

        validate_command_response(&responses, completed, self.token_counter)?;
        Ok(responses)
    }

    fn process_response_state(&mut self, resp: &MiResponse) {
        match resp {
            MiResponse::Result { results, .. } | MiResponse::ExecAsync { results, .. } => {
                // Update RIP/position from 'frame' or 'when' if present
                if let Some(MiValue::Const(when)) = results.get("when") {
                    if let Ok(pos) = when.parse::<u64>() {
                        self.note_position(pos);
                    }
                }

                // If it's a register list response
                if results.contains_key("register-values") {
                    self.last_registers = self.parse_registers(results);
                }
            }
            _ => {}
        }
    }

    /// Where a navigation command left the replay, as rr says it.
    ///
    /// GDB/MI does not reliably put rr's event number in a stop record, so
    /// when the command's own records omit it rr is asked (`when`). A
    /// position that cannot be read is an error: the caller would otherwise
    /// label the snapshot with an event the replay may not be at.
    fn position_after_navigation(&mut self, responses: &[MiResponse]) -> Result<u64, String> {
        let position = match event_position_from_responses(responses, self.token_counter) {
            Some(position) => position,
            None => {
                let when = self.send_command("-interpreter-exec console \"when\"")?;
                event_position_from_when_output(&when).ok_or_else(|| {
                    "GDB/MI `when` response did not contain an RR event".to_string()
                })?
            }
        };
        self.note_position(position);
        Ok(position)
    }

    /// Read the registers at the position just reached. A reply with no
    /// register list leaves the previous position's registers in
    /// `last_registers`; reporting those as the new position's is a false
    /// success, so it is an error.
    fn refresh_registers(&mut self) -> Result<RegisterState, String> {
        let responses = self.send_command("-data-list-register-values x")?;
        let registers = responses.iter().find_map(|response| match response {
            MiResponse::Result { results, .. } if results.contains_key("register-values") => {
                Some(self.parse_registers(results))
            }
            _ => None,
        });
        let registers =
            registers.ok_or_else(|| "GDB/MI returned no register values".to_string())?;
        self.last_registers = registers.clone();
        Ok(registers)
    }

    /// Run a navigation command and report the snapshot where it left the
    /// replay: the event rr reports, and the registers read there.
    fn navigate(&mut self, command: &str) -> FissionResult<ExecutionSnapshot> {
        let responses = self.send_command(command)?;
        let position = self.position_after_navigation(&responses)?;
        let registers = self.refresh_registers()?;
        Ok(ExecutionSnapshot::new(position, registers, 0))
    }

    /// Record where the replay now stands.
    ///
    /// rr does not report a trace's length over GDB/MI, so the end of the
    /// timeline is the furthest position this session has stood at. It was
    /// never set at all, which left `timeline_range` empty and `step_count`
    /// zero however far a replay had gone.
    fn note_position(&mut self, position: u64) {
        self.current_position = position;
        self.max_position = self.max_position.max(position);
    }

    /// Detect target architecture from GDB session
    pub fn detect_target_arch(&mut self) {
        if let Ok(responses) = self.send_command("-gdb-show architecture") {
            for resp in responses {
                if let MiResponse::Result { results, .. } = resp {
                    if let Some(MiValue::Const(val)) = results.get("value") {
                        if let Some(arch) = parse_gdb_architecture(val) {
                            self.arch = arch;
                            return;
                        }
                    }
                }
            }
        }

        if let Ok(responses) = self.send_command("-data-evaluate-expression \"sizeof(void*)\"") {
            for resp in responses {
                if let MiResponse::Result { results, .. } = resp {
                    if let Some(MiValue::Const(val)) = results.get("value") {
                        if val.trim() == "4" && self.arch == RRArch::X86_64 {
                            self.arch = RRArch::X86;
                        }
                    }
                }
            }
        }
    }

    /// Parse register state from GDB/MI response
    pub fn parse_registers(
        &self,
        results: &std::collections::HashMap<String, MiValue>,
    ) -> RegisterState {
        let mut state = RegisterState::default();
        if let Some(MiValue::List(regs)) = results.get("register-values") {
            for reg in regs {
                if let MiValue::Tuple(map) = reg {
                    let num = map.get("number").and_then(|v| {
                        if let MiValue::Const(s) = v {
                            s.parse::<u32>().ok()
                        } else {
                            None
                        }
                    });
                    let val = map.get("value").and_then(|v| {
                        if let MiValue::Const(s) = v {
                            u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()
                        } else {
                            None
                        }
                    });

                    let name = match (num, self.arch) {
                        (Some(n), RRArch::X86_64) => fission_ttd::x86_64_register_name(n),
                        (Some(n), RRArch::X86) => fission_ttd::x86_register_name(n),
                        (Some(n), RRArch::Aarch64) => fission_ttd::aarch64_register_name(n),
                        _ => None,
                    };

                    if let (Some(name), Some(v)) = (name, val) {
                        state.set(name, v);
                        if name == "RIP" || name == "EIP" || name == "PC" {
                            state.pc = v;
                        }
                    }
                }
            }
        }
        state
    }

    /// Get current execution state
    pub fn state(&self) -> RRState {
        self.state
    }

    /// Stop replay and disconnect
    pub fn disconnect(&mut self) {
        self.gdb_reader = None;
        if let Some(mut process) = self.gdb_process.take() {
            let _ = process.kill();
            let _ = process.wait();
        }
        self.state = RRState::Disconnected;
        self.trace_dir = None;
        self.current_position = 0;
        self.max_position = 0;
        self.last_registers = RegisterState::default();
        self.token_counter = 0;
        self.pending_responses.clear();
        self.mi_parser = GdbMiParser::new();
    }
}

impl Default for RRDebugger {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for RRDebugger {
    fn drop(&mut self) {
        self.disconnect();
    }
}

impl TimeTravelDebugger for RRDebugger {
    fn start_recording(&mut self) -> FissionResult<()> {
        Err(FissionError::debug(
            "Use RRDebugger::record() static method to record a new trace",
        ))
    }

    fn stop_recording(&mut self) -> FissionResult<()> {
        Err(FissionError::debug("Recording is handled externally by rr"))
    }

    fn is_recording(&self) -> bool {
        self.state == RRState::Recording
    }

    fn is_replay_mode(&self) -> bool {
        matches!(self.state, RRState::Replaying | RRState::Paused)
    }

    fn seek_to(&mut self, position: u64) -> FissionResult<ExecutionSnapshot> {
        if !self.is_replay_mode() {
            return Err(FissionError::debug("Not in replay mode"));
        }

        // `run N` is a console (CLI) command of rr's gdb that jumps to event N;
        // the `mi` interpreter would try to parse it as an MI command. The
        // snapshot is labelled with the event rr reports having reached, and
        // landing anywhere but N is an error.
        let cmd = format!("-interpreter-exec console \"run {}\"", position);
        let responses = self.send_command(&cmd)?;
        let actual = self.position_after_navigation(&responses)?;
        if let Err(error) = ensure_rr_seek_reached(position, actual) {
            return Err(FissionError::debug(error));
        }
        let registers = self.refresh_registers()?;
        Ok(ExecutionSnapshot::new(actual, registers, 0))
    }

    fn reverse_step(&mut self) -> FissionResult<ExecutionSnapshot> {
        if !self.is_replay_mode() {
            return Err(FissionError::debug("Not in replay mode"));
        }
        self.navigate("reverse-stepi")
    }

    fn reverse_continue(&mut self) -> FissionResult<ExecutionSnapshot> {
        if !self.is_replay_mode() {
            return Err(FissionError::debug("Not in replay mode"));
        }
        self.navigate("reverse-continue")
    }

    fn forward_step(&mut self) -> FissionResult<ExecutionSnapshot> {
        if !self.is_replay_mode() {
            return Err(FissionError::debug("Not in replay mode"));
        }
        self.navigate("-exec-step-instruction")
    }

    fn forward_continue(&mut self) -> FissionResult<ExecutionSnapshot> {
        if !self.is_replay_mode() {
            return Err(FissionError::debug("Not in replay mode"));
        }
        self.navigate("-exec-continue")
    }

    fn current_position(&self) -> Option<u64> {
        if self.is_replay_mode() {
            Some(self.current_position)
        } else {
            None
        }
    }

    fn current_snapshot(&self) -> Option<&ExecutionSnapshot> {
        None // RR doesn't store snapshots in memory
    }

    fn timeline_range(&self) -> Option<(u64, u64)> {
        if self.is_replay_mode() && self.max_position > 0 {
            Some((0, self.max_position))
        } else {
            None
        }
    }

    fn step_count(&self) -> usize {
        self.max_position as usize
    }

    fn clear_timeline(&mut self) {
        // Cannot clear RR traces from here
    }
}

impl TtdBackend for RRDebugger {
    fn ttd_capabilities(&self) -> TtdCapabilities {
        TtdCapabilities {
            position_kind: TimelinePositionKind::NativeTrace,
            // rr creates traces through its external record command; this
            // debugger instance is used to replay an already-created trace.
            recording: CapabilitySupport::Partial,
            // seek, state_restore and deterministic_replay stay Partial. The
            // adapter now rejects GDB/MI `^error` replies and truncated
            // output, reports the event rr says it reached (and refuses a
            // seek that landed elsewhere), and refuses registers it did not
            // read -- all tested over a pipe against a scripted GDB. None of
            // it has run against a live rr (Linux only, not in CI), and how
            // rr words its `when` output is an assumption; Available waits
            // for that evidence.
            seek: CapabilitySupport::Partial,
            reverse_step: CapabilitySupport::Available,
            reverse_continue: CapabilitySupport::Available,
            state_restore: CapabilitySupport::Partial,
            deterministic_replay: CapabilitySupport::Partial,
            // The current adapter exposes register snapshots, not indexed
            // memory/shadow deltas or provenance queries.
            memory_history: CapabilitySupport::Unsupported,
            shadow_history: CapabilitySupport::Unsupported,
            external_inputs: CapabilitySupport::Available,
        }
    }

    fn ttd_completeness(&self) -> TraceCompleteness {
        TraceCompleteness::unknown()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_rr_availability() {
        // Just check the function works
        let _available = RRDebugger::is_available();
    }

    #[test]
    fn test_rr_new() {
        let rr = RRDebugger::new();
        assert_eq!(rr.state(), RRState::Disconnected);
        assert_eq!(rr.arch(), RRArch::X86_64);
    }

    #[test]
    fn rr_reports_native_replay_and_unknown_snapshot_retention() {
        let rr = RRDebugger::new();
        let capabilities = rr.ttd_capabilities();
        assert_eq!(
            capabilities.position_kind,
            TimelinePositionKind::NativeTrace
        );
        assert_eq!(capabilities.external_inputs, CapabilitySupport::Available);
        assert_eq!(capabilities.memory_history, CapabilitySupport::Unsupported);

        let completeness = rr.ttd_completeness();
        assert_eq!(completeness.evicted_snapshots, None);
        assert_eq!(completeness.emitted_snapshot_history_retained(), None);
    }

    /// The false-success paths are fixed and tested against a scripted GDB
    /// (`replay_with_fake_gdb`), but never against a live rr, so these three
    /// stay Partial. Move them to Available together with a live-rr run.
    #[test]
    fn rr_reports_seek_restore_replay_as_partial() {
        let capabilities = RRDebugger::new().ttd_capabilities();
        assert_eq!(capabilities.seek, CapabilitySupport::Partial);
        assert_eq!(capabilities.state_restore, CapabilitySupport::Partial);
        assert_eq!(
            capabilities.deterministic_replay,
            CapabilitySupport::Partial
        );
    }

    #[test]
    fn test_parse_gdb_architecture() {
        assert_eq!(parse_gdb_architecture("i386:x86-64"), Some(RRArch::X86_64));
        assert_eq!(parse_gdb_architecture("i386"), Some(RRArch::X86));
        assert_eq!(parse_gdb_architecture("i686"), Some(RRArch::X86));
        assert_eq!(parse_gdb_architecture("aarch64"), Some(RRArch::Aarch64));
        assert_eq!(parse_gdb_architecture("arm64"), Some(RRArch::Aarch64));
    }

    #[test]
    fn test_parse_registers_x86_64() {
        let mut rr = RRDebugger::new();
        rr.set_arch(RRArch::X86_64);

        let mut map = HashMap::new();
        let regs = vec![
            MiValue::Tuple({
                let mut m = HashMap::new();
                m.insert("number".to_string(), MiValue::Const("0".to_string()));
                m.insert("value".to_string(), MiValue::Const("0x1234".to_string()));
                m
            }),
            MiValue::Tuple({
                let mut m = HashMap::new();
                m.insert("number".to_string(), MiValue::Const("16".to_string()));
                m.insert("value".to_string(), MiValue::Const("0x401000".to_string()));
                m
            }),
        ];
        map.insert("register-values".to_string(), MiValue::List(regs));

        let state = rr.parse_registers(&map);
        assert_eq!(state.get("RAX"), Some(0x1234));
        assert_eq!(state.get("RIP"), Some(0x401000));
        assert_eq!(state.pc, 0x401000);
    }

    #[test]
    fn test_parse_registers_x86_32() {
        let mut rr = RRDebugger::new();
        rr.set_arch(RRArch::X86);

        let mut map = HashMap::new();
        let regs = vec![
            MiValue::Tuple({
                let mut m = HashMap::new();
                m.insert("number".to_string(), MiValue::Const("0".to_string()));
                m.insert("value".to_string(), MiValue::Const("0x1111".to_string()));
                m
            }),
            MiValue::Tuple({
                let mut m = HashMap::new();
                m.insert("number".to_string(), MiValue::Const("4".to_string()));
                m.insert(
                    "value".to_string(),
                    MiValue::Const("0xffffd000".to_string()),
                );
                m
            }),
            MiValue::Tuple({
                let mut m = HashMap::new();
                m.insert("number".to_string(), MiValue::Const("8".to_string()));
                m.insert("value".to_string(), MiValue::Const("0x8048000".to_string()));
                m
            }),
        ];
        map.insert("register-values".to_string(), MiValue::List(regs));

        let state = rr.parse_registers(&map);
        assert_eq!(state.get("EAX"), Some(0x1111));
        assert_eq!(state.get("ESP"), Some(0xffffd000));
        assert_eq!(state.get("EIP"), Some(0x8048000));
        assert_eq!(state.pc, 0x8048000);
    }

    #[test]
    fn test_parse_registers_aarch64() {
        let mut rr = RRDebugger::new();
        rr.set_arch(RRArch::Aarch64);

        let mut map = HashMap::new();
        let regs = vec![
            MiValue::Tuple({
                let mut m = HashMap::new();
                m.insert("number".to_string(), MiValue::Const("0".to_string()));
                m.insert("value".to_string(), MiValue::Const("0xaaaa".to_string()));
                m
            }),
            MiValue::Tuple({
                let mut m = HashMap::new();
                m.insert("number".to_string(), MiValue::Const("31".to_string()));
                m.insert(
                    "value".to_string(),
                    MiValue::Const("0x7ffffff0".to_string()),
                );
                m
            }),
            MiValue::Tuple({
                let mut m = HashMap::new();
                m.insert("number".to_string(), MiValue::Const("32".to_string()));
                m.insert("value".to_string(), MiValue::Const("0x400080".to_string()));
                m
            }),
        ];
        map.insert("register-values".to_string(), MiValue::List(regs));

        let state = rr.parse_registers(&map);
        assert_eq!(state.get("X0"), Some(0xaaaa));
        assert_eq!(state.get("SP"), Some(0x7ffffff0));
        assert_eq!(state.get("PC"), Some(0x400080));
        assert_eq!(state.pc, 0x400080);
    }

    fn result_record(class: &str) -> MiResponse {
        MiResponse::Result {
            token: None,
            class: class.to_string(),
            results: HashMap::new(),
        }
    }

    #[test]
    fn a_token_is_followed_by_the_command_as_written() {
        assert_eq!(mi_input_line(7, "-exec-continue"), "7-exec-continue\n");
        assert_eq!(
            mi_input_line(8, "-data-list-register-values x"),
            "8-data-list-register-values x\n"
        );
        // CLI commands stay CLI commands.
        assert_eq!(mi_input_line(9, "reverse-stepi"), "9reverse-stepi\n");
    }

    #[test]
    fn running_does_not_end_the_read_but_done_error_and_stopped_do() {
        assert!(!response_ends_read(&result_record("running"), 1));
        assert!(response_ends_read(&result_record("done"), 1));
        assert!(response_ends_read(&result_record("error"), 1));
        assert!(response_ends_read(
            &MiResponse::ExecAsync {
                token: None,
                class: "stopped".to_string(),
                results: HashMap::new(),
            },
            1
        ));
    }

    fn result_with_token(token: Option<u32>, class: &str) -> MiResponse {
        MiResponse::Result {
            token,
            class: class.to_string(),
            results: HashMap::new(),
        }
    }

    #[test]
    fn a_result_for_another_token_does_not_end_the_read() {
        let late = result_with_token(Some(3), "done");
        assert!(
            !response_ends_read(&late, 5),
            "answer to command 3, reading for 5"
        );
        assert!(response_ends_read(&late, 3));
        // gdb echoes the token it was given; a record without one still ends it.
        assert!(response_ends_read(&result_with_token(None, "done"), 5));
        // An error for this command ends it too.
        assert!(response_ends_read(&result_with_token(Some(5), "error"), 5));
    }

    #[test]
    fn a_stop_for_another_token_does_not_end_the_read() {
        let stop = |token| MiResponse::ExecAsync {
            token,
            class: "stopped".to_string(),
            results: HashMap::new(),
        };
        assert!(!response_ends_read(&stop(Some(3)), 5), "stale stop for 3");
        assert!(response_ends_read(&stop(Some(5)), 5));
        // gdb usually leaves exec records untokened; those still end the read.
        assert!(response_ends_read(&stop(None), 5));
    }

    fn stopped_at(when: &str) -> MiResponse {
        let mut results = HashMap::new();
        results.insert("when".to_string(), MiValue::Const(when.to_string()));
        MiResponse::ExecAsync {
            token: None,
            class: "stopped".to_string(),
            results,
        }
    }

    #[test]
    fn the_timeline_reaches_as_far_as_the_replay_has_been() {
        let mut rr = RRDebugger::new();
        rr.state = RRState::Replaying;
        // Nothing seen yet: there is no range to report.
        assert_eq!(rr.timeline_range(), None);
        assert_eq!(rr.step_count(), 0);

        rr.process_response_state(&stopped_at("42"));
        assert_eq!(rr.current_position(), Some(42));
        assert_eq!(rr.timeline_range(), Some((0, 42)));
        assert_eq!(rr.step_count(), 42);

        // Going back moves the position, not the end of what was seen.
        rr.process_response_state(&stopped_at("7"));
        assert_eq!(rr.current_position(), Some(7));
        assert_eq!(rr.timeline_range(), Some((0, 42)));
    }

    #[test]
    fn records_after_the_terminator_are_kept_for_the_next_read() {
        let mut rr = RRDebugger::new();
        rr.token_counter = 1;
        let mut responses = Vec::new();
        let batch = vec![
            MiResponse::ConsoleStream("before".to_string()),
            result_with_token(Some(1), "done"),
            MiResponse::ConsoleStream("after".to_string()),
        ];
        assert!(rr.consume_batch(batch, &mut responses));
        assert_eq!(responses.len(), 2, "up to and including the result");
        assert_eq!(
            rr.pending_responses.len(),
            1,
            "the trailing record survives"
        );

        // The next read starts from what was kept.
        let mut next = Vec::new();
        rr.token_counter = 2;
        let carried: Vec<MiResponse> = rr.pending_responses.drain(..).collect();
        assert!(!rr.consume_batch(carried, &mut next));
        assert_eq!(next.len(), 1);
    }

    fn error_record(token: u32, message: &str) -> MiResponse {
        let mut results = HashMap::new();
        results.insert("msg".to_string(), MiValue::Const(message.to_string()));
        MiResponse::Result {
            token: Some(token),
            class: "error".to_string(),
            results,
        }
    }

    #[test]
    fn command_response_validation_rejects_gdb_errors_and_unfinished_replies() {
        let refused = error_record(1, "cannot seek to requested event");
        assert_eq!(
            validate_command_response(&[refused], true, 1).unwrap_err(),
            "cannot seek to requested event"
        );
        assert_eq!(
            validate_command_response(&[result_record("running")], false, 1).unwrap_err(),
            "GDB/MI closed its output before the command completed"
        );
        assert!(validate_command_response(&[result_record("done")], true, 1).is_ok());

        // Another command's late error is not this command's answer.
        assert!(validate_command_response(&[error_record(0, "stale")], true, 1).is_ok());
    }

    #[test]
    fn navigation_position_is_the_current_commands_or_rrs_when_output() {
        let mut stale_results = HashMap::new();
        stale_results.insert("when".to_string(), MiValue::Const("42".to_string()));
        let stale = MiResponse::Result {
            token: Some(3),
            class: "done".to_string(),
            results: stale_results,
        };
        assert_eq!(event_position_from_responses(&[stale], 4), None);
        assert_eq!(
            event_position_from_responses(&[stopped_at("7")], 4),
            Some(7)
        );

        let mut parser = GdbMiParser::new();
        parser.feed("~\"$12 = 33818\\n\"\n");
        assert_eq!(
            event_position_from_when_output(&parser.parse()),
            Some(33_818)
        );
        parser.feed("~\"Current event: 91\\n\"\n");
        assert_eq!(event_position_from_when_output(&parser.parse()), Some(91));

        assert_eq!(ensure_rr_seek_reached(7, 7), Ok(()));
        assert_eq!(
            ensure_rr_seek_reached(8, 7).unwrap_err(),
            "RR reached event 7 when seek requested event 8"
        );
    }

    #[test]
    fn disconnect_clears_position_state_before_the_backend_is_reused() {
        let mut rr = RRDebugger::new();
        rr.state = RRState::Replaying;
        rr.process_response_state(&stopped_at("42"));
        assert_eq!(rr.timeline_range(), Some((0, 42)));
        assert_eq!(rr.step_count(), 42);

        rr.disconnect();
        rr.state = RRState::Replaying;
        assert_eq!(rr.timeline_range(), None);
        assert_eq!(rr.step_count(), 0);

        rr.process_response_state(&stopped_at("7"));
        assert_eq!(rr.timeline_range(), Some((0, 7)));
    }

    #[test]
    fn failed_replay_initialization_disconnects_the_partial_session() {
        let mut rr = RRDebugger::new();
        rr.state = RRState::Replaying;
        rr.trace_dir = Some(std::env::temp_dir());
        rr.current_position = 42;
        rr.max_position = 42;

        assert_eq!(rr.initialize_replay().unwrap_err(), "No GDB process");
        assert_eq!(rr.state(), RRState::Disconnected);
        assert!(rr.trace_dir.is_none());
        assert_eq!(rr.timeline_range(), None);
    }

    /// A stand-in for rr's gdb: answers GDB/MI lines on stdin by `mode`, so
    /// the adapter's handling of refusals, wrong landings and truncated
    /// replies is exercised end to end over a real pipe. It is the adapter's
    /// reading of the protocol that is under test, not rr's behaviour.
    #[cfg(unix)]
    const FAKE_GDB: &str = r#"
mode=$1
while IFS= read -r line; do
  tok=$(printf '%s' "$line" | sed 's/[^0-9].*//')
  case "$line" in
    *'"run '*)
      case "$mode" in
        error) printf '%s^error,msg="Invalid event"\n' "$tok" ;;
        eof) exit 0 ;;
        short) printf '*stopped,reason="signal-received",when="3"\n%s^done\n' "$tok" ;;
        silent) printf '%s^done\n' "$tok" ;;
        *) printf '*stopped,reason="signal-received",when="5"\n%s^done\n' "$tok" ;;
      esac ;;
    *'"when"'*)
      printf '~"Current event: 5\\n"\n%s^done\n' "$tok" ;;
    *data-list-register-values*)
      case "$mode" in
        noregs) printf '%s^done\n' "$tok" ;;
        *) printf '%s^done,register-values=[{number="16",value="0x1000"}]\n' "$tok" ;;
      esac ;;
    *reverse-stepi*)
      printf '*stopped,reason="end-stepping-range",when="9"\n%s^done\n' "$tok" ;;
    *) printf '%s^done\n' "$tok" ;;
  esac
done
"#;

    #[cfg(unix)]
    fn replay_with_fake_gdb(mode: &str) -> RRDebugger {
        use std::process::{Command, Stdio};
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(FAKE_GDB)
            .arg("fake-gdb")
            .arg(mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn sh");
        let mut rr = RRDebugger::new();
        rr.gdb_reader = child.stdout.take().map(BufReader::new);
        rr.gdb_process = Some(child);
        rr.trace_dir = Some(std::env::temp_dir());
        rr.state = RRState::Replaying;
        rr
    }

    #[cfg(unix)]
    #[test]
    fn a_seek_reports_the_event_and_registers_rr_reached() {
        let mut rr = replay_with_fake_gdb("ok");
        let snapshot = rr.seek_to(5).expect("seek");
        assert_eq!(snapshot.step_index, 5);
        assert_eq!(snapshot.registers.pc, 0x1000);
        assert_eq!(rr.current_position(), Some(5));
    }

    #[cfg(unix)]
    #[test]
    fn a_seek_gdb_refuses_is_an_error_not_a_success() {
        let mut rr = replay_with_fake_gdb("error");
        let error = rr.seek_to(5).expect_err("seek GDB refused");
        assert!(error.to_string().contains("Invalid event"), "{error}");
        assert_eq!(rr.current_position(), Some(0), "the position moved anyway");
    }

    #[cfg(unix)]
    #[test]
    fn a_seek_that_lands_elsewhere_is_an_error_naming_where() {
        let mut rr = replay_with_fake_gdb("short");
        let error = rr.seek_to(5).expect_err("seek landed at event 3");
        assert!(
            error
                .to_string()
                .contains("RR reached event 3 when seek requested event 5"),
            "{error}"
        );
        // The adapter reports where rr is, not where it was sent.
        assert_eq!(rr.current_position(), Some(3));
    }

    #[cfg(unix)]
    #[test]
    fn a_stop_with_no_event_is_resolved_by_asking_rr() {
        let mut rr = replay_with_fake_gdb("silent");
        let snapshot = rr.seek_to(5).expect("seek");
        assert_eq!(snapshot.step_index, 5);
    }

    #[cfg(unix)]
    #[test]
    fn registers_that_were_not_returned_are_not_reported_as_the_new_position() {
        let mut rr = replay_with_fake_gdb("noregs");
        let error = rr.seek_to(5).expect_err("seek with no registers");
        assert!(error.to_string().contains("no register values"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn a_gdb_that_goes_away_mid_command_is_an_error() {
        let mut rr = replay_with_fake_gdb("eof");
        rr.seek_to(5).expect_err("seek on a closed GDB");
    }

    #[cfg(unix)]
    #[test]
    fn a_step_is_labelled_with_the_event_rr_reports() {
        let mut rr = replay_with_fake_gdb("ok");
        assert_eq!(rr.current_position(), Some(0));
        let snapshot = rr.reverse_step().expect("reverse step");
        assert_eq!(snapshot.step_index, 9, "labelled with a stale position");
        assert_eq!(rr.current_position(), Some(9));
    }
}
