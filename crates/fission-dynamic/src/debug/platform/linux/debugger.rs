//! Linux-specific debugger implementation using ptrace.
//!
//! This module provides debugging capabilities on Linux using the ptrace system call.

use crate::debug::capabilities::DebugOperation;
use crate::debug::isa;
use crate::debug::platform::linux_host::{check_native_control, linux_ptrace_capabilities};
use crate::debug::platform::proc_identity::{
    LifetimeEvidence, lifetime_evidence, read_proc_start_time,
};
use crate::debug::platform::trap::{TrapCause, classify_trap, overlay_original_bytes};
use crate::debug::timeline::Timeline;
use crate::debug::traits::ExecutionBackend;
use crate::debug::types::{
    Breakpoint, DebugEvent, DebugState, DebugStatus, ModuleAddressTransform,
    ModuleListCompleteness, ModuleListReport, ProcessCaptureIdentity, ProcessInfo,
    ProcessMemoryMapping, ProcessModule, RegisterState, ThreadInfo,
};
use fission_core::{FissionError, Result as FissionResult};
use fission_loader::loader::elf::{ElfLoadSegment, ElfLoader};
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// `PTRACE_GETREGS` fills the host's `user_regs_struct`, whose layout is
/// per-architecture; this backend reads and writes the x86-64 one only. On any
/// other Linux host the register operations fail with this error rather than
/// the crate failing to build, which kept every non-x86-64 Linux release from
/// compiling with the (default) debugger feature.
#[cfg(not(target_arch = "x86_64"))]
fn unsupported_host_registers() -> FissionError {
    FissionError::debug(crate::debug::platform::linux_host::native_control_refusal(
        std::env::consts::ARCH,
        DebugOperation::RegisterRead,
    ))
}

/// Refuse `operation` up front on a host where the capability report lists it
/// as `unsupported` (`linux_host::check_native_control`): before a child is
/// started or the tracee is resumed, read or written. On x86-64 this is
/// `Ok(())`. A software breakpoint there would be x86 `INT3` (`0xCC`) in the
/// middle of the tracee's code (on AArch64, over the low byte of a 4-byte
/// instruction); everything else fails at the register read of the next stop.
fn ensure_native_control_host(operation: DebugOperation) -> FissionResult<()> {
    check_native_control(std::env::consts::ARCH, operation).map_err(FissionError::debug)
}

/// Linux debugger implementation using ptrace
pub struct LinuxDebugger {
    /// Current debug state
    state: DebugState,
    /// Target process ID
    target_pid: Option<u32>,
    /// `/proc/<pid>/stat` start time read when the target was attached or
    /// launched. A later read that differs means the PID now names another
    /// process.
    target_start_time: Option<u64>,
    /// Events produced synchronously while establishing the initial launch stop.
    pending_events: VecDeque<DebugEvent>,
    /// Session-owned timeline for snapshots at ptrace stop boundaries.
    ttd_timeline: Option<Arc<Mutex<Timeline>>>,
    /// The tracee was last resumed to execute one instruction, so the trap
    /// that follows is that step and not a breakpoint, wherever it lands.
    resumed_by_step: bool,
    /// The signal of the signal-delivery stop last reported, owed to the
    /// tracee. ptrace holds a signal back from its target until the tracer
    /// restarts it with that signal as the request's data; restarting with 0
    /// discards it. The next continue, step or detach passes it on, once,
    /// unless [`ExecutionBackend::discard_pending_signal`] withheld it.
    pending_signal: Option<nix::sys::signal::Signal>,
}

/// The one instruction set this backend controls (`linux_host`). Its
/// breakpoint is one byte, which the word-sized `PTRACE_POKEDATA` patches
/// below rely on.
const ISA: &isa::DebugIsa = &isa::X86_64;
const BREAKPOINT_BYTE: u8 = ISA.breakpoint[0];
const _: () = assert!(ISA.breakpoint.len() == 1);

impl LinuxDebugger {
    /// Create a new Linux debugger instance
    pub fn new() -> Self {
        Self {
            state: DebugState::default(),
            target_pid: None,
            target_start_time: None,
            pending_events: VecDeque::new(),
            ttd_timeline: None,
            resumed_by_step: false,
            pending_signal: None,
        }
    }

    /// Get current state
    pub fn state(&self) -> &DebugState {
        &self.state
    }

    /// Replace the byte at `address` in the tracee's memory.
    fn poke_byte(pid: u32, address: u64, byte: u8) -> FissionResult<()> {
        use nix::sys::ptrace;
        use nix::unistd::Pid;

        let pid = Pid::from_raw(pid as i32);
        let word = ptrace::read(pid, address as *mut std::ffi::c_void).map_err(|e| {
            FissionError::debug(format!("Failed to read memory at 0x{:x}: {}", address, e))
        })?;
        let patched = (word & !0xFF) | i64::from(byte);
        // SAFETY: `address` is an address in the tracee, written through ptrace.
        unsafe {
            ptrace::write(
                pid,
                address as *mut std::ffi::c_void,
                patched as *mut std::ffi::c_void,
            )
        }
        .map_err(|e| {
            FissionError::debug(format!("Failed to write memory at 0x{:x}: {}", address, e))
        })
    }

    /// Move the tracee's instruction pointer.
    #[cfg(not(target_arch = "x86_64"))]
    fn set_pc(_pid: u32, _pc: u64) -> FissionResult<()> {
        Err(unsupported_host_registers())
    }

    /// Move the tracee's instruction pointer.
    #[cfg(target_arch = "x86_64")]
    fn set_pc(pid: u32, pc: u64) -> FissionResult<()> {
        use nix::sys::ptrace;
        use nix::unistd::Pid;

        let pid = Pid::from_raw(pid as i32);
        let mut regs = ptrace::getregs(pid)
            .map_err(|e| FissionError::debug(format!("Failed to get registers: {}", e)))?;
        regs.rip = pc;
        ptrace::setregs(pid, regs)
            .map_err(|e| FissionError::debug(format!("Failed to set registers: {}", e)))
    }

    /// If an enabled software breakpoint sits at the instruction pointer,
    /// execute that one instruction with the original byte restored, then put
    /// the `INT3` back. Returns the wait status of the step, or `None` when
    /// there was nothing to step over.
    ///
    /// Without this, resuming from a breakpoint either re-executes the `INT3`
    /// (trapping forever) or, if the PC was left past it, runs from the middle
    /// of the instruction the breakpoint replaced.
    ///
    /// `signal` is delivered with the step, as `PTRACE_SINGLESTEP` does: the
    /// tracee then stops at the first instruction of the handler, the
    /// breakpoint goes back, and it is hit when the handler returns to it.
    fn step_over_breakpoint(
        &mut self,
        pid: u32,
        signal: Option<nix::sys::signal::Signal>,
    ) -> FissionResult<Option<nix::sys::wait::WaitStatus>> {
        use nix::sys::ptrace;
        use nix::sys::wait::waitpid;
        use nix::unistd::Pid;

        let pc = self.fetch_registers(pid)?.pc;
        let Some(original) = self
            .state
            .breakpoints
            .get(&pc)
            .filter(|bp| bp.enabled && bp.kind == crate::debug::types::BreakpointKind::Software)
            .map(|bp| bp.original_byte)
        else {
            return Ok(None);
        };

        // Only `set_sw_breakpoint` records a software breakpoint, and it
        // refuses on such a host; the write of `INT3` below is guarded here
        // as well, before the first byte is touched.
        ensure_native_control_host(DebugOperation::SoftwareBreakpoints)?;
        Self::poke_byte(pid, pc, original)?;
        let stepped = ptrace::step(Pid::from_raw(pid as i32), signal)
            .map_err(|e| FissionError::debug(format!("Step over breakpoint failed: {}", e)))
            .and_then(|()| {
                waitpid(Pid::from_raw(pid as i32), None)
                    .map_err(|e| FissionError::debug(format!("waitpid failed: {}", e)))
            });
        // Put the breakpoint back whether or not the step worked, unless the
        // process is gone and there is no memory left to write.
        if matches!(stepped, Ok(nix::sys::wait::WaitStatus::Stopped(..))) || stepped.is_err() {
            let _ = Self::poke_byte(pid, pc, BREAKPOINT_BYTE);
        }
        stepped.map(Some)
    }

    /// The tracee stopped for `signal`, which is not one of the debugger's own
    /// traps: report it, and keep it to deliver on the next resume when the
    /// stop is the signal on its way to the tracee.
    ///
    /// Without `PTRACE_SEIZE` a job-control group stop looks the same to
    /// `waitpid` as the delivery of the signal that caused it, and
    /// `PTRACE_GETSIGINFO` is what tells them apart: it fails with `EINVAL`
    /// in a group stop, where there is nothing left to deliver. `SIGSTOP` is
    /// reported and not passed on: delivering it would only stop the tracee
    /// again, and the debugger resuming from the stop is what lifts it.
    fn note_signal_stop(
        &mut self,
        pid: u32,
        signal: nix::sys::signal::Signal,
    ) -> FissionResult<DebugEvent> {
        use nix::sys::ptrace;
        use nix::sys::signal::Signal;
        use nix::unistd::Pid;

        let registers = self.note_stop(pid)?;
        let delivery = ptrace::getsiginfo(Pid::from_raw(pid as i32)).is_ok();
        self.pending_signal = (delivery && signal != Signal::SIGSTOP).then_some(signal);
        Ok(DebugEvent::Exception {
            code: signal as u32,
            address: registers.pc,
            first_chance: true,
        })
    }

    /// The process ended while we were stepping it: report it the way
    /// `poll_event` does.
    fn note_process_ended(&mut self, status: nix::sys::wait::WaitStatus) {
        use nix::sys::wait::WaitStatus;

        let exit_code = match status {
            WaitStatus::Exited(_, code) => code as u32,
            WaitStatus::Signaled(_, signal, _) => 128 + signal as u32,
            _ => return,
        };
        self.target_pid = None;
        self.pending_signal = None;
        self.state.attached_pid = None;
        self.state.status = DebugStatus::Terminated;
        self.state.event_count = self.state.event_count.saturating_add(1);
        self.stop_ttd_recording();
        self.pending_events
            .push_back(DebugEvent::ProcessExited { exit_code });
    }

    /// Put the program's own byte back under every software breakpoint.
    ///
    /// A tracee that is let go with `INT3` still in its code runs until it
    /// reaches one and dies of a `SIGTRAP` nobody is there to take.
    fn restore_breakpoint_bytes(&self, pid: u32) -> FissionResult<()> {
        for breakpoint in self.state.breakpoints.values() {
            if breakpoint.enabled
                && breakpoint.kind == crate::debug::types::BreakpointKind::Software
            {
                Self::poke_byte(pid, breakpoint.address, breakpoint.original_byte)?;
            }
        }
        Ok(())
    }

    /// Take the tracee's registers as the state of the stop just reached, and
    /// record them on the timeline.
    fn note_stop(&mut self, pid: u32) -> FissionResult<RegisterState> {
        self.state.status = DebugStatus::Suspended;
        self.state.last_thread_id = Some(pid);
        self.state.current_thread_id = Some(pid);
        let registers = self.fetch_registers(pid)?;
        self.state.registers = Some(registers.clone());
        self.record_ttd_snapshot(pid, registers.clone());
        Ok(registers)
    }

    fn record_ttd_snapshot(&mut self, thread_id: u32, registers: RegisterState) {
        let Some(timeline) = &self.ttd_timeline else {
            return;
        };
        if let Ok(mut timeline) = timeline.lock() {
            if timeline.is_recording() {
                timeline.record_event(registers, thread_id);
            }
        }
    }

    fn stop_ttd_recording(&self) {
        if let Some(timeline) = &self.ttd_timeline {
            if let Ok(mut timeline) = timeline.lock() {
                timeline.stop_recording();
            }
        }
    }
}

fn output_mapping(mapping: &super::memory::LinuxProcessMapping) -> ProcessMemoryMapping {
    ProcessMemoryMapping {
        runtime_start: mapping.start,
        runtime_end: mapping.end,
        file_offset: Some(mapping.file_offset),
        permissions: Some(mapping.permissions.clone()),
        path: mapping.path.clone(),
    }
}

fn derive_elf_load_bias(
    mappings: &[super::memory::LinuxProcessMapping],
    segments: &[ElfLoadSegment],
) -> Result<i64, String> {
    let mut candidates = std::collections::BTreeSet::new();
    for mapping in mappings {
        let mapping_file_end = mapping
            .file_offset
            .checked_add(mapping.end.saturating_sub(mapping.start))
            .ok_or_else(|| "mapping file range overflows".to_string())?;
        for segment in segments.iter().filter(|segment| segment.file_size > 0) {
            let segment_file_end = segment
                .file_offset
                .checked_add(segment.file_size)
                .ok_or_else(|| "ELF segment file range overflows".to_string())?;
            let overlap_start = mapping.file_offset.max(segment.file_offset);
            let overlap_end = mapping_file_end.min(segment_file_end);
            if overlap_start >= overlap_end {
                continue;
            }

            let runtime_address = mapping
                .start
                .checked_add(overlap_start - mapping.file_offset)
                .ok_or_else(|| "runtime mapping address overflows".to_string())?;
            let analysis_address = segment
                .virtual_address
                .checked_add(overlap_start - segment.file_offset)
                .ok_or_else(|| "ELF virtual address overflows".to_string())?;
            let bias = i64::try_from(i128::from(runtime_address) - i128::from(analysis_address))
                .map_err(|_| "ELF load bias is outside the supported signed range".to_string())?;
            candidates.insert(bias);
        }
    }

    match candidates.len() {
        0 => Err("no process mapping overlaps a file-backed PT_LOAD range".to_string()),
        1 => Ok(*candidates.first().expect("one load-bias candidate")),
        _ => Err("file-backed PT_LOAD mappings disagree on the ELF load bias".to_string()),
    }
}

fn linux_device_number(device: &str) -> Option<u64> {
    let (major, minor) = device.split_once(':')?;
    let major = u64::from_str_radix(major, 16).ok()?;
    let minor = u64::from_str_radix(minor, 16).ok()?;
    Some(
        ((major & 0x0000_0fff) << 8)
            | (minor & 0x0000_00ff)
            | ((minor & 0xffff_ff00) << 12)
            | ((major & 0xffff_f000) << 32),
    )
}

fn module_address_transform(
    path: &str,
    device: &str,
    inode: u64,
    mappings: &[super::memory::LinuxProcessMapping],
) -> ModuleAddressTransform {
    let file_path = path.strip_suffix(" (deleted)").unwrap_or(path);
    let unavailable = |reason: String| ModuleAddressTransform::Unavailable { reason };
    let mut file = match File::open(file_path) {
        Ok(file) => file,
        Err(error) => {
            return unavailable(format!("mapped file is unavailable: {error}"));
        }
    };

    let metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => return unavailable(format!("could not inspect mapped file: {error}")),
    };
    if metadata.ino() != inode || linux_device_number(device) != Some(metadata.dev()) {
        return unavailable(
            "mapped path no longer identifies the device/inode observed in procfs".to_string(),
        );
    }

    let mut magic = [0; 4];
    if let Err(error) = file.read_exact(&mut magic) {
        return unavailable(format!("could not read mapped-file signature: {error}"));
    }
    if magic != *b"\x7fELF" {
        return ModuleAddressTransform::NotApplicable {
            reason: "mapped file is not ELF; ELF VA conversion does not apply".to_string(),
        };
    }

    let segments = match ElfLoader::load_segments_from_reader(&mut file) {
        Ok(segments) => segments,
        Err(error) => return unavailable(format!("could not parse ELF load segments: {error}")),
    };
    match derive_elf_load_bias(mappings, &segments) {
        Ok(load_bias) => ModuleAddressTransform::Resolved {
            format: "elf".to_string(),
            analysis_address_domain: "elf_virtual_address".to_string(),
            runtime_address_domain: "process_virtual_address".to_string(),
            formula: "runtime_va = analysis_va + load_bias".to_string(),
            load_bias,
        },
        Err(reason) => unavailable(reason),
    }
}

fn module_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(path)
        .to_string()
}

impl Default for LinuxDebugger {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for LinuxDebugger {
    fn drop(&mut self) {
        // A debugger that goes away without detaching leaves its breakpoint
        // instructions in the tracee, and the tracee stopped until this
        // process exits. Best effort: the tracee may already be gone.
        if self.target_pid.is_some() {
            let _ = self.detach();
        }
    }
}

/// Enumerate running processes on Linux by reading /proc
pub fn enumerate_processes() -> Vec<ProcessInfo> {
    let mut processes = Vec::new();

    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.filter_map(|e| e.ok()) {
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if let Ok(pid) = name.parse::<u32>() {
                    // Read process name from /proc/[pid]/comm
                    let comm_path = path.join("comm");
                    let process_name = std::fs::read_to_string(&comm_path)
                        .map(|s| s.trim().to_string())
                        .unwrap_or_else(|_| "<unknown>".to_string());

                    // Read exe path from /proc/[pid]/exe
                    let exe_path = path.join("exe");
                    let exe = std::fs::read_link(&exe_path)
                        .ok()
                        .and_then(|p| p.to_str().map(String::from));

                    processes.push(ProcessInfo {
                        pid,
                        name: process_name,
                        exe_path: exe,
                    });
                }
            }
        }
    }

    // Sort by PID
    processes.sort_by_key(|p| p.pid);
    processes
}

impl ExecutionBackend for LinuxDebugger {
    fn capabilities(&self) -> crate::debug::capabilities::DebugBackendCapabilities {
        linux_ptrace_capabilities(std::env::consts::ARCH)
    }

    fn list_modules(&mut self) -> FissionResult<ModuleListReport> {
        let pid = self
            .target_pid
            .ok_or_else(|| FissionError::debug("Not attached to a process"))?;
        let (process_mappings, mut diagnostics) = super::memory::read_process_mappings(pid)
            .map_err(|error| {
                FissionError::debug(format!("Could not read /proc/{pid}/maps: {error}"))
            })?;

        let mut grouped: BTreeMap<(String, u64), Vec<super::memory::LinuxProcessMapping>> =
            BTreeMap::new();
        let mut other_mappings = Vec::new();
        for mapping in process_mappings {
            let file_backed = mapping.inode != 0
                && mapping
                    .path
                    .as_deref()
                    .is_some_and(|path| !path.starts_with('['));
            if file_backed {
                grouped
                    .entry((mapping.device.clone(), mapping.inode))
                    .or_default()
                    .push(mapping);
            } else {
                other_mappings.push(output_mapping(&mapping));
            }
        }

        let mut modules = Vec::with_capacity(grouped.len());
        for ((device, inode), mappings) in grouped {
            let path = mappings
                .iter()
                .find_map(|mapping| mapping.path.clone())
                .expect("file-backed mapping has a path");
            let address_transform = module_address_transform(&path, &device, inode, &mappings);
            if let ModuleAddressTransform::Unavailable { reason } = &address_transform {
                diagnostics.push(format!("{}: {reason}", path));
            }
            modules.push(ProcessModule {
                name: module_name(&path),
                path,
                device: Some(device),
                inode: Some(inode),
                mappings: mappings.iter().map(output_mapping).collect(),
                address_transform,
            });
        }
        modules.sort_by_key(|module| {
            module
                .mappings
                .iter()
                .map(|mapping| mapping.runtime_start)
                .min()
                .unwrap_or_default()
        });
        other_mappings.sort_by_key(|mapping| mapping.runtime_start);

        self.state.modules = modules
            .iter()
            .map(|module| {
                let base_address = module
                    .mappings
                    .iter()
                    .map(|mapping| mapping.runtime_start)
                    .min()
                    .unwrap_or_default();
                let end_address = module
                    .mappings
                    .iter()
                    .map(|mapping| mapping.runtime_end)
                    .max()
                    .unwrap_or(base_address);
                (
                    base_address,
                    crate::debug::types::ModuleInfo {
                        base_address,
                        size: end_address.saturating_sub(base_address),
                        path: module.path.clone(),
                        name: module.name.clone(),
                    },
                )
            })
            .collect();

        let partial = !diagnostics.is_empty()
            || modules.iter().any(|module| {
                matches!(
                    module.address_transform,
                    ModuleAddressTransform::Unavailable { .. }
                )
            });
        Ok(ModuleListReport {
            schema_version: 1,
            pid,
            completeness: if partial {
                ModuleListCompleteness::Partial
            } else {
                ModuleListCompleteness::Complete
            },
            modules,
            other_mappings,
            diagnostics,
        })
    }

    fn set_timeline(&mut self, timeline: Arc<Mutex<Timeline>>) {
        self.ttd_timeline = Some(timeline);
    }

    fn enumerate_processes() -> Vec<ProcessInfo> {
        enumerate_processes()
    }

    fn attach(&mut self, pid: u32) -> FissionResult<()> {
        use nix::sys::ptrace;
        use nix::unistd::Pid;

        self.state.status = DebugStatus::Attaching;

        let tracee = Pid::from_raw(pid as i32);
        ptrace::attach(tracee).map_err(|e| {
            self.state.status = DebugStatus::Detached;
            FissionError::debug(format!("Failed to attach to process {}: {}", pid, e))
        })?;

        // PTRACE_ATTACH only queues a SIGSTOP. Until waitpid reports the
        // stop the tracee is still running, and every register read or
        // memory write issued now fails with ESRCH. Report `Suspended` only
        // once the kernel says it is.
        match nix::sys::wait::waitpid(tracee, None) {
            Ok(nix::sys::wait::WaitStatus::Stopped(..)) => {}
            other => {
                // Not stopped (it exited, or waitpid failed): undo the attach
                // as far as it can be undone and do not claim a session.
                let _ = ptrace::detach(tracee, None);
                self.state.status = DebugStatus::Detached;
                return Err(FissionError::debug(format!(
                    "Process {} did not stop after attach: {:?}",
                    pid, other
                )));
            }
        }

        self.target_pid = Some(pid);
        self.target_start_time = read_proc_start_time(pid);
        // The attach stop is the debugger's own SIGSTOP: nothing is owed.
        self.pending_signal = None;
        self.state.attached_pid = Some(pid);
        self.state.status = DebugStatus::Suspended;
        self.state.last_event = Some(format!("Attached to PID {}", pid));
        if let Some(timeline) = &self.ttd_timeline {
            if let Ok(mut timeline) = timeline.lock() {
                timeline.start_recording();
            }
        }

        Ok(())
    }

    fn launch(&mut self, path: &str, args: &[String]) -> FissionResult<u32> {
        use nix::sys::ptrace;
        use nix::sys::signal::Signal;
        use nix::sys::wait::{WaitStatus, waitpid};
        use nix::unistd::Pid;
        use std::os::unix::process::CommandExt;
        use std::process::Command;

        // Refused before a child exists: the exec stop is taken by reading
        // its registers, so there is nothing to kill or detach afterwards.
        ensure_native_control_host(DebugOperation::Launch)?;

        if self.is_attached() {
            return Err(FissionError::debug(
                "Detach from the current process before launching another one",
            ));
        }

        let mut command = Command::new(path);
        command.args(args);
        // PTRACE_TRACEME makes the child stop with SIGTRAP after exec, before
        // it can execute its first user-space instruction. Keep the child-side
        // pre-exec hook limited to the ptrace syscall and error conversion.
        // SAFETY: `pre_exec` runs the closure in the forked child before `exec`, where only async-
        // signal-safe calls are allowed. The closure makes one `ptrace(PTRACE_TRACEME)` system
        // call, takes no locks and does not allocate: `io::Error::from_raw_os_error` stores the
        // errno and nothing else. It captures nothing from the parent.
        unsafe {
            command.pre_exec(|| {
                ptrace::traceme().map_err(|error| std::io::Error::from_raw_os_error(error as i32))
            });
        }

        let mut child = command.spawn().map_err(|error| {
            FissionError::debug(format!(
                "Failed to launch '{}' under ptrace: {}",
                path, error
            ))
        })?;
        let pid = child.id();
        let child_pid = Pid::from_raw(pid as i32);

        let initial_status = match waitpid(child_pid, None) {
            Ok(status) => status,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(FissionError::debug(format!(
                    "Failed waiting for '{}' to stop after exec: {}",
                    path, error
                )));
            }
        };

        if !matches!(
            initial_status,
            WaitStatus::Stopped(stopped_pid, Signal::SIGTRAP)
                if stopped_pid.as_raw() == child_pid.as_raw()
        ) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(FissionError::debug(format!(
                "Launched '{}' did not enter the expected ptrace exec stop: {:?}",
                path, initial_status
            )));
        }

        self.target_pid = Some(pid);
        self.target_start_time = read_proc_start_time(pid);
        self.pending_signal = None;
        let registers = match self.fetch_registers(pid) {
            Ok(registers) => registers,
            Err(error) => {
                self.target_pid = None;
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        };

        let mut state = DebugState {
            attached_pid: Some(pid),
            main_thread_id: Some(pid),
            last_thread_id: Some(pid),
            current_thread_id: Some(pid),
            status: DebugStatus::Suspended,
            registers: Some(registers.clone()),
            last_event: Some(format!("Launched PID {} and stopped after exec", pid)),
            ..DebugState::default()
        };
        state.threads.insert(
            pid,
            ThreadInfo {
                thread_id: pid,
                start_address: registers.pc,
                suspended: true,
                is_main: true,
            },
        );
        self.state = state;
        self.pending_events.push_back(DebugEvent::ProcessCreated {
            pid,
            main_thread_id: pid,
        });

        if let Some(timeline) = &self.ttd_timeline {
            if let Ok(mut timeline) = timeline.lock() {
                timeline.start_recording();
            }
        }
        self.record_ttd_snapshot(pid, registers);

        Ok(pid)
    }

    fn detach(&mut self) -> FissionResult<()> {
        use nix::sys::ptrace;
        use nix::unistd::Pid;

        let pid = self
            .target_pid
            .ok_or_else(|| FissionError::debug("Not attached to any process"))?;

        // Leave no breakpoint instruction behind in a process we let go of.
        self.restore_breakpoint_bytes(pid)?;
        // A signal the tracee stopped for goes with it: let go of, it would
        // have received it.
        ptrace::detach(Pid::from_raw(pid as i32), self.pending_signal).map_err(|e| {
            FissionError::debug(format!("Failed to detach from process {}: {}", pid, e))
        })?;

        self.state.breakpoints.clear();
        self.resumed_by_step = false;
        self.pending_signal = None;
        self.target_pid = None;
        self.state.attached_pid = None;
        self.state.status = DebugStatus::Detached;
        self.state.last_event = Some("Detached".to_string());
        self.stop_ttd_recording();

        Ok(())
    }

    fn is_attached(&self) -> bool {
        self.target_pid.is_some()
    }

    fn attached_pid(&self) -> Option<u32> {
        self.target_pid
    }

    /// Bind the identity to the process's procfs start time, read *now*.
    ///
    /// Reading it live (not replaying the value from attach) is what lets the
    /// pre/post comparison in `acquire_epoch_bound_memory` see a PID that was
    /// reused mid-acquisition. A token is issued only when the start time
    /// recorded at attach can be compared with the live one and they agree;
    /// when either is unreadable the identity carries no token (the capture is
    /// then `Partial` and unmergeable), and when they differ the process is not
    /// the one we attached to and no identity is returned.
    fn capture_identity(&self, session_id: &str) -> Option<ProcessCaptureIdentity> {
        let pid = self.target_pid?;
        let lifetime_token =
            match lifetime_evidence(pid, self.target_start_time, read_proc_start_time(pid)) {
                LifetimeEvidence::Token(token) => Some(token),
                LifetimeEvidence::Replaced => return None,
                LifetimeEvidence::Unverifiable => None,
            };
        Some(ProcessCaptureIdentity {
            host_id: None,
            session_id: session_id.to_string(),
            pid,
            lifetime_token,
            architecture: None,
        })
    }

    fn continue_execution(&mut self) -> FissionResult<()> {
        use nix::sys::ptrace;
        use nix::unistd::Pid;

        ensure_native_control_host(DebugOperation::ContinueExecution)?;

        let pid = self
            .target_pid
            .ok_or_else(|| FissionError::debug("Not attached"))?;

        // The signal goes with whichever restart comes first: the step off a
        // breakpoint, or the continue. Taken only once that restart worked.
        let signal = self.pending_signal;

        // Leaving a breakpoint: run its instruction first, with it lifted.
        let signal = match self.step_over_breakpoint(pid, signal)? {
            None => signal,
            Some(nix::sys::wait::WaitStatus::Stopped(_, nix::sys::signal::Signal::SIGTRAP)) => {
                self.pending_signal = None;
                None
            }
            Some(
                status @ (nix::sys::wait::WaitStatus::Exited(..)
                | nix::sys::wait::WaitStatus::Signaled(..)),
            ) => {
                self.note_process_ended(status);
                return Ok(());
            }
            Some(nix::sys::wait::WaitStatus::Stopped(_, other)) => {
                // A signal arrived during the step: that is the stop.
                self.pending_signal = None;
                let event = self.note_signal_stop(pid, other)?;
                self.pending_events.push_back(event);
                return Ok(());
            }
            Some(other) => {
                return Err(FissionError::debug(format!(
                    "Unexpected stop while stepping over a breakpoint: {:?}",
                    other
                )));
            }
        };

        ptrace::cont(Pid::from_raw(pid as i32), signal)
            .map_err(|e| FissionError::debug(format!("Continue failed: {}", e)))?;

        self.pending_signal = None;
        self.resumed_by_step = false;
        self.state.status = DebugStatus::Running;
        Ok(())
    }

    fn single_step(&mut self) -> FissionResult<()> {
        use nix::sys::ptrace;
        use nix::unistd::Pid;

        ensure_native_control_host(DebugOperation::SingleStep)?;

        let pid = self
            .target_pid
            .ok_or_else(|| FissionError::debug("Not attached"))?;

        let signal = self.pending_signal;

        // On a breakpoint the step is the breakpoint's own instruction, run
        // with it lifted; report it as the single-step event it is.
        match self.step_over_breakpoint(pid, signal)? {
            Some(nix::sys::wait::WaitStatus::Stopped(_, nix::sys::signal::Signal::SIGTRAP)) => {
                self.pending_signal = None;
                // The stop is already here, so its state is taken now: the
                // registers and the timeline otherwise still describe the
                // breakpoint that was just left.
                self.note_stop(pid)?;
                self.pending_events
                    .push_back(DebugEvent::SingleStep { thread_id: pid });
                return Ok(());
            }
            Some(
                status @ (nix::sys::wait::WaitStatus::Exited(..)
                | nix::sys::wait::WaitStatus::Signaled(..)),
            ) => {
                self.note_process_ended(status);
                return Ok(());
            }
            Some(nix::sys::wait::WaitStatus::Stopped(_, other)) => {
                self.pending_signal = None;
                let event = self.note_signal_stop(pid, other)?;
                self.pending_events.push_back(event);
                return Ok(());
            }
            Some(other) => {
                return Err(FissionError::debug(format!(
                    "Unexpected stop while stepping over a breakpoint: {:?}",
                    other
                )));
            }
            None => {}
        }

        ptrace::step(Pid::from_raw(pid as i32), signal)
            .map_err(|e| FissionError::debug(format!("Single step failed: {}", e)))?;

        self.pending_signal = None;
        self.resumed_by_step = true;
        self.state.status = DebugStatus::Running;
        Ok(())
    }

    fn pending_signal(&self) -> Option<u32> {
        self.pending_signal.map(|signal| signal as u32)
    }

    fn discard_pending_signal(&mut self) -> FissionResult<Option<u32>> {
        if self.target_pid.is_none() {
            return Err(FissionError::debug("Not attached"));
        }
        Ok(self.pending_signal.take().map(|signal| signal as u32))
    }

    fn poll_event(
        &mut self,
        timeout_ms: u32,
    ) -> FissionResult<Option<crate::debug::types::DebugEvent>> {
        use nix::sys::signal::Signal;
        use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
        use nix::unistd::Pid;

        ensure_native_control_host(DebugOperation::PollEvent)?;

        if let Some(event) = self.pending_events.pop_front() {
            self.state.event_count = self.state.event_count.saturating_add(1);
            return Ok(Some(event));
        }

        let pid = self
            .target_pid
            .ok_or_else(|| FissionError::debug("Not attached"))?;
        let start = Instant::now();
        let timeout = Duration::from_millis(u64::from(timeout_ms));

        loop {
            let status = waitpid(Pid::from_raw(pid as i32), Some(WaitPidFlag::WNOHANG))
                .map_err(|e| FissionError::debug(format!("waitpid failed: {}", e)))?;
            match status {
                WaitStatus::StillAlive => {
                    if timeout_ms == 0 || start.elapsed() >= timeout {
                        return Ok(None);
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                WaitStatus::Exited(_, code) => {
                    self.target_pid = None;
                    self.pending_signal = None;
                    self.state.attached_pid = None;
                    self.state.status = DebugStatus::Terminated;
                    self.state.event_count = self.state.event_count.saturating_add(1);
                    self.stop_ttd_recording();
                    return Ok(Some(crate::debug::types::DebugEvent::ProcessExited {
                        exit_code: code as u32,
                    }));
                }
                WaitStatus::Signaled(_, signal, _) => {
                    self.target_pid = None;
                    self.pending_signal = None;
                    self.state.attached_pid = None;
                    self.state.status = DebugStatus::Terminated;
                    self.state.event_count = self.state.event_count.saturating_add(1);
                    self.stop_ttd_recording();
                    return Ok(Some(crate::debug::types::DebugEvent::ProcessExited {
                        exit_code: 128 + signal as u32,
                    }));
                }
                WaitStatus::Stopped(_, signal) => {
                    let stepped = std::mem::take(&mut self.resumed_by_step);
                    self.state.status = DebugStatus::Suspended;
                    self.state.last_thread_id = Some(pid);
                    self.state.current_thread_id = Some(pid);
                    self.state.event_count = self.state.event_count.saturating_add(1);
                    let mut registers = self.fetch_registers(pid)?;

                    if signal == Signal::SIGTRAP {
                        let cause =
                            classify_trap(registers.pc, ISA.pc_advance, stepped, |address| {
                                self.state.breakpoints.contains_key(&address)
                            });
                        if let TrapCause::Breakpoint { address } = cause {
                            if let Some(breakpoint) = self.state.breakpoints.get_mut(&address) {
                                breakpoint.hits = breakpoint.hits.saturating_add(1);
                            }
                            // An INT3 leaves RIP one byte past itself. Put it back
                            // on the breakpoint so the stop, and the next resume,
                            // are at the instruction the breakpoint replaced.
                            Self::set_pc(pid, address)?;
                            registers = self.fetch_registers(pid)?;
                        }
                        // Recorded after the rewind: the timeline holds the
                        // stop that is reported, not the byte after it.
                        self.state.registers = Some(registers.clone());
                        self.record_ttd_snapshot(pid, registers);
                        return Ok(Some(match cause {
                            TrapCause::Breakpoint { address } => {
                                crate::debug::types::DebugEvent::BreakpointHit {
                                    address,
                                    thread_id: pid,
                                }
                            }
                            TrapCause::Step => {
                                crate::debug::types::DebugEvent::SingleStep { thread_id: pid }
                            }
                        }));
                    }

                    return self.note_signal_stop(pid, signal).map(Some);
                }
                _ => {}
            }
        }
    }

    fn set_sw_breakpoint(&mut self, address: u64) -> FissionResult<()> {
        use nix::sys::ptrace;
        use nix::unistd::Pid;

        ensure_native_control_host(DebugOperation::SoftwareBreakpoints)?;

        let pid = self
            .target_pid
            .ok_or_else(|| FissionError::debug("Not attached"))?;

        // Read original byte using ptrace PEEKDATA
        let original_word =
            ptrace::read(Pid::from_raw(pid as i32), address as *mut std::ffi::c_void).map_err(
                |e| FissionError::debug(format!("Failed to read memory at 0x{:x}: {}", address, e)),
            )?;

        let original_byte = (original_word & 0xFF) as u8;

        // A second breakpoint at the same address would read the first one's
        // INT3 as the program's byte, and removing it would then "restore"
        // an INT3 for good.
        if self.state.breakpoints.contains_key(&address) {
            return Err(FissionError::debug(format!(
                "A breakpoint already exists at 0x{address:x}"
            )));
        }
        if original_byte == BREAKPOINT_BYTE {
            return Err(FissionError::debug(format!(
                "0x{address:x} already holds a breakpoint instruction"
            )));
        }

        // Write INT3 (0xCC) using ptrace POKEDATA
        let new_word = (original_word & !0xFF) | i64::from(BREAKPOINT_BYTE);
        // SAFETY: `ptrace::write` is `unsafe` because its data argument is a pointer-typed word.
        // Here `new_word` is the integer word to poke (`PTRACE_POKEDATA`), cast to a pointer and
        // never dereferenced, and `address` is an address in the tracee, which the kernel checks.
        // `pid` is `target_pid`, the process this debugger is attached to; if it is gone or not
        // stopped the call returns an error, not undefined behaviour.
        unsafe {
            ptrace::write(
                Pid::from_raw(pid as i32),
                address as *mut std::ffi::c_void,
                new_word as *mut std::ffi::c_void,
            )
            .map_err(|e| {
                FissionError::debug(format!(
                    "Failed to write breakpoint at 0x{:x}: {}",
                    address, e
                ))
            })?;
        }

        let bp = Breakpoint {
            address,
            original_byte,
            enabled: true,
            temporary: false,
            kind: crate::debug::types::BreakpointKind::Software,
            hits: 0,
            condition: None,
        };
        self.state.breakpoints.insert(address, bp);
        self.state.last_event = Some(format!("Breakpoint set at 0x{:016x}", address));

        Ok(())
    }

    fn remove_sw_breakpoint(&mut self, address: u64) -> FissionResult<()> {
        use nix::sys::ptrace;
        use nix::unistd::Pid;

        let pid = self
            .target_pid
            .ok_or_else(|| FissionError::debug("Not attached"))?;

        let bp = self
            .state
            .breakpoints
            .get(&address)
            .ok_or_else(|| FissionError::debug("Breakpoint not found"))?;

        // Read current word
        let current_word =
            ptrace::read(Pid::from_raw(pid as i32), address as *mut std::ffi::c_void).map_err(
                |e| FissionError::debug(format!("Failed to read memory at 0x{:x}: {}", address, e)),
            )?;

        // Restore original byte
        let new_word = (current_word & !0xFF) | (bp.original_byte as i64);
        // SAFETY: As in `set_sw_breakpoint`: `new_word` is the integer word to poke, cast to a
        // pointer and never dereferenced; `address` is an address in the tracee, checked by the
        // kernel; `pid` is `target_pid`. A tracee that is gone or running makes the call return an
        // error.
        unsafe {
            ptrace::write(
                Pid::from_raw(pid as i32),
                address as *mut std::ffi::c_void,
                new_word as *mut std::ffi::c_void,
            )
            .map_err(|e| {
                FissionError::debug(format!(
                    "Failed to restore breakpoint at 0x{:x}: {}",
                    address, e
                ))
            })?;
        }

        self.state.breakpoints.remove(&address);
        self.state.last_event = Some(format!("Breakpoint removed at 0x{:016x}", address));

        Ok(())
    }

    fn read_memory(&self, address: u64, size: usize) -> FissionResult<Vec<u8>> {
        let pid = self
            .target_pid
            .ok_or_else(|| FissionError::debug("Not attached"))?;

        // Read from /proc/[pid]/mem
        use std::io::{Read, Seek, SeekFrom};

        let mem_path = format!("/proc/{}/mem", pid);
        let mut file = std::fs::File::open(&mem_path)
            .map_err(|e| FissionError::debug(format!("Failed to open {}: {}", mem_path, e)))?;

        file.seek(SeekFrom::Start(address)).map_err(|e| {
            FissionError::debug(format!("Failed to seek to 0x{:x}: {}", address, e))
        })?;

        let mut buffer = vec![0u8; size];
        file.read_exact(&mut buffer).map_err(|e| {
            FissionError::debug(format!(
                "Failed to read {} bytes at 0x{:x}: {}",
                size, address, e
            ))
        })?;

        // The tracee's memory shows our breakpoint instructions; callers want
        // the program's bytes.
        let originals: Vec<(u64, [u8; 1])> = self
            .state
            .breakpoints
            .values()
            .filter(|bp| bp.enabled && bp.kind == crate::debug::types::BreakpointKind::Software)
            .map(|bp| (bp.address, [bp.original_byte]))
            .collect();
        overlay_original_bytes(
            &mut buffer,
            address,
            originals
                .iter()
                .map(|(address, original)| (*address, original.as_slice())),
        );

        Ok(buffer)
    }

    fn list_breakpoints(&self) -> Vec<Breakpoint> {
        // A `BTreeMap` keyed by address: already in address order.
        self.state.breakpoints.values().cloned().collect()
    }

    fn write_memory(&mut self, address: u64, data: &[u8]) -> FissionResult<()> {
        let pid = self
            .target_pid
            .ok_or_else(|| FissionError::debug("Not attached"))?;

        // Write to /proc/[pid]/mem
        use std::fs::OpenOptions;
        use std::io::{Seek, SeekFrom, Write};

        let mem_path = format!("/proc/{}/mem", pid);
        let mut file = OpenOptions::new()
            .write(true)
            .open(&mem_path)
            .map_err(|e| {
                FissionError::debug(format!("Failed to open {} for writing: {}", mem_path, e))
            })?;

        file.seek(SeekFrom::Start(address)).map_err(|e| {
            FissionError::debug(format!("Failed to seek to 0x{:x}: {}", address, e))
        })?;

        file.write_all(data).map_err(|e| {
            FissionError::debug(format!(
                "Failed to write {} bytes at 0x{:x}: {}",
                data.len(),
                address,
                e
            ))
        })?;

        Ok(())
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn fetch_registers(&mut self, _thread_id: u32) -> FissionResult<RegisterState> {
        Err(unsupported_host_registers())
    }

    #[cfg(target_arch = "x86_64")]
    fn fetch_registers(&mut self, _thread_id: u32) -> FissionResult<RegisterState> {
        use nix::sys::ptrace;
        use nix::unistd::Pid;

        let pid = self
            .target_pid
            .ok_or_else(|| FissionError::debug("Not attached"))?;

        // Get registers using ptrace GETREGS
        let regs = ptrace::getregs(Pid::from_raw(pid as i32))
            .map_err(|e| FissionError::debug(format!("Failed to get registers: {}", e)))?;

        // `user_regs_struct` is the host's, so these names are correct here
        // by construction -- this backend only runs on an x86-64 Linux host.
        Ok(RegisterState::at(regs.rip)
            .with("RAX", regs.rax)
            .with("RBX", regs.rbx)
            .with("RCX", regs.rcx)
            .with("RDX", regs.rdx)
            .with("RSI", regs.rsi)
            .with("RDI", regs.rdi)
            .with("RBP", regs.rbp)
            .with("RSP", regs.rsp)
            .with("R8", regs.r8)
            .with("R9", regs.r9)
            .with("R10", regs.r10)
            .with("R11", regs.r11)
            .with("R12", regs.r12)
            .with("R13", regs.r13)
            .with("R14", regs.r14)
            .with("R15", regs.r15)
            .with("RIP", regs.rip)
            .with("RFLAGS", regs.eflags))
    }

    fn get_state(&self) -> DebugState {
        self.state.clone()
    }
}

#[cfg(all(test, target_os = "linux", feature = "interactive_runtime"))]
mod tests {
    use super::LinuxDebugger;
    use super::derive_elf_load_bias;
    use crate::debug::platform::linux::memory::LinuxProcessMapping;
    use crate::debug::traits::ExecutionBackend;
    #[cfg(target_arch = "x86_64")]
    use crate::debug::types::ModuleAddressTransform;

    fn mapping(start: u64, end: u64, file_offset: u64) -> LinuxProcessMapping {
        LinuxProcessMapping {
            start,
            end,
            permissions: "r-xp".to_string(),
            file_offset,
            device: "08:02".to_string(),
            inode: 42,
            path: Some("/tmp/fixture.so".to_string()),
        }
    }

    #[test]
    fn load_bias_requires_consistent_evidence_from_multiple_load_segments() {
        let segments = [
            fission_loader::loader::elf::ElfLoadSegment {
                file_offset: 0,
                virtual_address: 0,
                file_size: 0x1000,
                memory_size: 0x1000,
            },
            fission_loader::loader::elf::ElfLoadSegment {
                file_offset: 0x1000,
                virtual_address: 0x2000,
                file_size: 0x1000,
                memory_size: 0x1000,
            },
        ];
        let mappings = [
            mapping(0x7f00_0000, 0x7f00_1000, 0),
            mapping(0x7f00_2000, 0x7f00_3000, 0x1000),
        ];

        assert_eq!(derive_elf_load_bias(&mappings, &segments), Ok(0x7f00_0000));
    }

    #[test]
    fn non_pie_et_exec_keeps_its_analysis_addresses_at_runtime() {
        let segments = [
            fission_loader::loader::elf::ElfLoadSegment {
                file_offset: 0,
                virtual_address: 0x0040_0000,
                file_size: 0x1000,
                memory_size: 0x1000,
            },
            fission_loader::loader::elf::ElfLoadSegment {
                file_offset: 0x1000,
                virtual_address: 0x0040_1000,
                file_size: 0x1000,
                memory_size: 0x1000,
            },
        ];
        let mappings = [
            mapping(0x0040_0000, 0x0040_1000, 0),
            mapping(0x0040_1000, 0x0040_2000, 0x1000),
        ];

        let load_bias = derive_elf_load_bias(&mappings, &segments).expect("ET_EXEC mapping");
        assert_eq!(load_bias, 0);
    }

    #[test]
    fn load_bias_rejects_inconsistent_segment_evidence() {
        let segments = [
            fission_loader::loader::elf::ElfLoadSegment {
                file_offset: 0,
                virtual_address: 0x400000,
                file_size: 0x1000,
                memory_size: 0x1000,
            },
            fission_loader::loader::elf::ElfLoadSegment {
                file_offset: 0x1000,
                virtual_address: 0x402000,
                file_size: 0x1000,
                memory_size: 0x1000,
            },
        ];
        let mappings = [
            mapping(0x400000, 0x401000, 0),
            mapping(0x403000, 0x404000, 0x1000),
        ];

        assert!(derive_elf_load_bias(&mappings, &segments).is_err());
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn linux_launch_pc_correlates_to_a_mapped_elf_address() {
        use fission_loader::loader::elf::ElfLoader;

        let mut debugger = LinuxDebugger::new();
        let pid = debugger
            .launch("/bin/true", &[])
            .expect("launch a child under ptrace");

        let outcome = (|| {
            let registers = debugger
                .fetch_registers(pid)
                .map_err(|error| error.to_string())?;
            let report = debugger.list_modules().map_err(|error| error.to_string())?;
            let module = report
                .modules
                .iter()
                .find(|module| {
                    module.mappings.iter().any(|mapping| {
                        mapping.runtime_start <= registers.pc && registers.pc < mapping.runtime_end
                    })
                })
                .ok_or_else(|| {
                    format!(
                        "launch PC {:#x} was not in a file-backed module",
                        registers.pc
                    )
                })?;
            let ModuleAddressTransform::Resolved { load_bias, .. } = &module.address_transform
            else {
                return Err(format!(
                    "launch-PC module {} has no resolved ELF transform: {:?}",
                    module.path, module.address_transform
                ));
            };
            let analysis_pc = u64::try_from(i128::from(registers.pc) - i128::from(*load_bias))
                .map_err(|_| "runtime PC is outside the ELF VA domain".to_string())?;
            let mut file = std::fs::File::open(&module.path)
                .map_err(|error| format!("could not reopen {}: {error}", module.path))?;
            let segments = ElfLoader::load_segments_from_reader(&mut file)
                .map_err(|error| format!("could not read {} PT_LOADs: {error}", module.path))?;
            if !segments.iter().any(|segment| {
                segment.virtual_address <= analysis_pc
                    && analysis_pc < segment.virtual_address.saturating_add(segment.memory_size)
            }) {
                return Err(format!(
                    "translated launch PC {analysis_pc:#x} is outside {} PT_LOAD ranges",
                    module.path
                ));
            }
            Ok::<(), String>(())
        })();

        let child = nix::unistd::Pid::from_raw(pid as i32);
        let detach = debugger.detach();
        let cleanup = if detach.is_ok() {
            nix::sys::wait::waitpid(child, None).map(|_| ())
        } else {
            match nix::sys::ptrace::kill(child) {
                Ok(()) => nix::sys::wait::waitpid(child, None).map(|_| ()),
                Err(error) => Err(error),
            }
        };

        assert!(outcome.is_ok(), "{}", outcome.unwrap_err());
        assert!(detach.is_ok(), "could not detach test child: {detach:?}");
        assert!(cleanup.is_ok(), "could not reap test child: {cleanup:?}");
    }

    /// Run `debugger` until it reports an event, within about five seconds.
    /// `launch` queues a `ProcessCreated` for the stop it establishes; that is
    /// not an event of the run being tested, so it is skipped.
    #[cfg(target_arch = "x86_64")]
    fn next_event(debugger: &mut LinuxDebugger) -> Result<crate::debug::types::DebugEvent, String> {
        for _ in 0..50 {
            match debugger.poll_event(100).map_err(|e| e.to_string())? {
                Some(crate::debug::types::DebugEvent::ProcessCreated { .. }) => {}
                Some(event) => return Ok(event),
                None => {}
            }
        }
        Err("no debug event within 5 seconds".to_string())
    }

    /// Set a breakpoint on `/bin/true`'s entry point, run to it, and return the
    /// entry's runtime address.
    ///
    /// Break where the program will arrive, not where it is stopped: a
    /// breakpoint at the PC being continued from is stepped over (as in gdb).
    /// The launch stop is in the dynamic loader, so use the main executable's
    /// own entry point, which the loader jumps to.
    #[cfg(target_arch = "x86_64")]
    fn run_to_entry_breakpoint(debugger: &mut LinuxDebugger) -> Result<u64, String> {
        use crate::debug::types::DebugEvent;

        let exe = std::fs::canonicalize("/bin/true").map_err(|e| e.to_string())?;
        let image = std::fs::read(&exe).map_err(|e| e.to_string())?;
        let e_entry = u64::from_le_bytes(
            image
                .get(0x18..0x20)
                .ok_or("ELF header too short")?
                .try_into()
                .map_err(|_| "ELF header too short".to_string())?,
        );
        let report = debugger.list_modules().map_err(|e| e.to_string())?;
        let module = report
            .modules
            .iter()
            .find(|module| std::path::Path::new(&module.path) == exe)
            .ok_or_else(|| format!("{} is not in the module list", exe.display()))?;
        let ModuleAddressTransform::Resolved { load_bias, .. } = &module.address_transform else {
            return Err(format!(
                "no resolved ELF transform for {}: {:?}",
                module.path, module.address_transform
            ));
        };
        let entry = u64::try_from(i128::from(e_entry) + i128::from(*load_bias))
            .map_err(|_| "entry point is outside the address space".to_string())?;
        debugger
            .set_sw_breakpoint(entry)
            .map_err(|e| e.to_string())?;
        debugger.continue_execution().map_err(|e| e.to_string())?;

        match next_event(debugger)? {
            DebugEvent::BreakpointHit { address, .. } if address == entry => Ok(entry),
            other => Err(format!(
                "expected a breakpoint hit at {entry:#x}, got {other:?}"
            )),
        }
    }

    /// Kill and reap a tracee, whatever state the test left it in.
    #[cfg(target_arch = "x86_64")]
    fn kill_tracee(pid: u32) {
        let child = nix::unistd::Pid::from_raw(pid as i32);
        if nix::sys::ptrace::kill(child).is_ok() {
            let _ = nix::sys::wait::waitpid(child, None);
        }
    }

    /// An INT3 advances RIP past itself before the trap is reported. Reporting
    /// `BreakpointHit { address }` while leaving RIP at `address + 1` resumes
    /// the process in the middle of the instruction the breakpoint replaced.
    /// The stop has to leave RIP at the breakpoint, and continuing from it has
    /// to run the real instruction (with the breakpoint still set) rather than
    /// trap again or execute from the wrong byte.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_software_breakpoint_stop_leaves_pc_at_the_breakpoint_and_continuing_runs_on() {
        use crate::debug::types::DebugEvent;

        let mut debugger = LinuxDebugger::new();
        let pid = debugger
            .launch("/bin/true", &[])
            .expect("launch a child under ptrace");

        let outcome = (|| -> Result<(), String> {
            let entry = run_to_entry_breakpoint(&mut debugger)?;
            let pc = debugger.fetch_registers(pid).map_err(|e| e.to_string())?.pc;
            if pc != entry {
                return Err(format!(
                    "stopped at the breakpoint {entry:#x} but PC is {pc:#x}"
                ));
            }

            // The breakpoint is still set. Continuing must step over it.
            debugger.continue_execution().map_err(|e| e.to_string())?;
            match next_event(&mut debugger)? {
                DebugEvent::ProcessExited { exit_code: 0 } => Ok(()),
                other => Err(format!(
                    "expected a clean exit after continuing, got {other:?}"
                )),
            }
        })();

        // Whatever happened, do not leave the child behind.
        kill_tracee(pid);
        assert!(outcome.is_ok(), "{}", outcome.unwrap_err());
    }

    /// The timeline and the debugger's own register state describe the stop
    /// that was reported. The snapshot of a breakpoint stop was taken before
    /// RIP was put back, one byte past the breakpoint; a step off a breakpoint
    /// queued its event without reading the registers at all, so the state
    /// still showed the breakpoint that had just been left.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_timeline_and_the_state_follow_the_stop_that_is_reported() {
        use crate::debug::timeline::Timeline;
        use crate::debug::types::DebugEvent;
        use std::sync::{Arc, Mutex};

        let timeline = Arc::new(Mutex::new(Timeline::new()));
        let mut debugger = LinuxDebugger::new();
        debugger.set_timeline(timeline.clone());
        let pid = debugger
            .launch("/bin/true", &[])
            .expect("launch a child under ptrace");
        let recorded_pc = || {
            timeline
                .lock()
                .unwrap()
                .latest_snapshot()
                .map(|snapshot| snapshot.registers.pc)
        };

        let outcome = (|| -> Result<(), String> {
            // Positive control: the launch stop was recorded where it is.
            let launch_pc = debugger.fetch_registers(pid).map_err(|e| e.to_string())?.pc;
            if recorded_pc() != Some(launch_pc) {
                return Err(format!(
                    "the launch stop at {launch_pc:#x} was recorded as {:x?}",
                    recorded_pc()
                ));
            }

            let entry = run_to_entry_breakpoint(&mut debugger)?;
            if recorded_pc() != Some(entry) {
                return Err(format!(
                    "the breakpoint stop at {entry:#x} was recorded as {:x?}",
                    recorded_pc()
                ));
            }

            // One step off the breakpoint.
            debugger.single_step().map_err(|e| e.to_string())?;
            match next_event(&mut debugger)? {
                DebugEvent::SingleStep { .. } => {}
                other => return Err(format!("expected a single step, got {other:?}")),
            }
            let pc = debugger.fetch_registers(pid).map_err(|e| e.to_string())?.pc;
            if pc == entry {
                return Err("the step did not move the instruction pointer".to_string());
            }
            let state_pc = debugger.get_state().registers.map(|registers| registers.pc);
            if state_pc != Some(pc) {
                return Err(format!(
                    "after the step the PC is {pc:#x} but the state says {state_pc:x?}"
                ));
            }
            if recorded_pc() != Some(pc) {
                return Err(format!(
                    "the step to {pc:#x} was recorded as {:x?}",
                    recorded_pc()
                ));
            }

            // A second step, not from a breakpoint, is a step too.
            debugger.single_step().map_err(|e| e.to_string())?;
            match next_event(&mut debugger)? {
                DebugEvent::SingleStep { .. } => Ok(()),
                other => Err(format!("expected a second single step, got {other:?}")),
            }
        })();

        kill_tracee(pid);
        assert!(outcome.is_ok(), "{}", outcome.unwrap_err());
    }

    /// One byte of the tracee's memory as the kernel has it, without the
    /// debugger's view laid over it.
    fn raw_byte(pid: u32, address: u64) -> Result<u8, String> {
        use std::io::{Read, Seek, SeekFrom};

        let mut file =
            std::fs::File::open(format!("/proc/{pid}/mem")).map_err(|e| e.to_string())?;
        file.seek(SeekFrom::Start(address))
            .map_err(|e| e.to_string())?;
        let mut byte = [0u8; 1];
        file.read_exact(&mut byte).map_err(|e| e.to_string())?;
        Ok(byte[0])
    }

    /// Attach to a fresh `sleep`, run `body` with the debugger and an address
    /// in the tracee's code, then make sure the child is gone.
    #[cfg(target_arch = "x86_64")]
    fn with_attached_sleeper(
        body: impl FnOnce(&mut LinuxDebugger, u32, u64) -> Result<(), String>,
    ) {
        use std::process::{Command, Stdio};

        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn a child to attach to");
        let pid = child.id();
        let mut debugger = LinuxDebugger::new();
        let outcome = debugger
            .attach(pid)
            .map_err(|e| e.to_string())
            .and_then(|()| debugger.fetch_registers(pid).map_err(|e| e.to_string()))
            .and_then(|registers| body(&mut debugger, pid, registers.pc));
        drop(debugger);
        let _ = child.kill();
        let _ = child.wait();
        assert!(outcome.is_ok(), "{}", outcome.unwrap_err());
    }

    /// Detaching puts the program's bytes back. `detach` used to leave every
    /// `INT3` in the tracee, which then died on the first one it reached.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn detach_restores_the_byte_under_every_breakpoint() {
        with_attached_sleeper(|debugger, pid, pc| {
            let first = raw_byte(pid, pc)?;
            let second = raw_byte(pid, pc + 1)?;
            debugger.set_sw_breakpoint(pc).map_err(|e| e.to_string())?;
            debugger
                .set_sw_breakpoint(pc + 1)
                .map_err(|e| e.to_string())?;
            // Positive control: the breakpoints really are in the tracee.
            if raw_byte(pid, pc)? != 0xCC || raw_byte(pid, pc + 1)? != 0xCC {
                return Err("the breakpoint instructions were not written".to_string());
            }
            // And a reader of the debugger sees the program, not them.
            let seen = debugger.read_memory(pc, 2).map_err(|e| e.to_string())?;
            if seen != [first, second] {
                return Err(format!(
                    "read_memory shows {seen:02x?}, the program has {:02x?}",
                    [first, second]
                ));
            }
            if debugger.list_breakpoints().len() != 2 {
                return Err("two breakpoints were set and are not both listed".to_string());
            }

            debugger.detach().map_err(|e| e.to_string())?;
            let after = [raw_byte(pid, pc)?, raw_byte(pid, pc + 1)?];
            if after != [first, second] {
                return Err(format!(
                    "after detach the tracee holds {after:02x?} at {pc:#x}, not {:02x?}",
                    [first, second]
                ));
            }
            if !debugger.get_state().breakpoints.is_empty() {
                return Err("a detached debugger still lists breakpoints".to_string());
            }
            Ok(())
        });
    }

    /// Dropping the debugger lets the tracee go the same way.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn dropping_the_debugger_restores_the_bytes_too() {
        use std::process::{Command, Stdio};

        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn a child to attach to");
        let pid = child.id();
        let outcome = (|| -> Result<(), String> {
            let mut debugger = LinuxDebugger::new();
            debugger.attach(pid).map_err(|e| e.to_string())?;
            let pc = debugger.fetch_registers(pid).map_err(|e| e.to_string())?.pc;
            let original = raw_byte(pid, pc)?;
            debugger.set_sw_breakpoint(pc).map_err(|e| e.to_string())?;
            if raw_byte(pid, pc)? != 0xCC {
                return Err("the breakpoint instruction was not written".to_string());
            }
            drop(debugger);
            let after = raw_byte(pid, pc)?;
            if after != original {
                return Err(format!(
                    "after the drop the tracee holds {after:02x} at {pc:#x}, not {original:02x}"
                ));
            }
            Ok(())
        })();
        let _ = child.kill();
        let _ = child.wait();
        assert!(outcome.is_ok(), "{}", outcome.unwrap_err());
    }

    /// A second breakpoint at an address that has one is refused. It used to
    /// be accepted, read the first one's `INT3` as the program's byte, and
    /// "restore" that `INT3` when it was removed.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_second_breakpoint_at_the_same_address_is_refused() {
        with_attached_sleeper(|debugger, pid, pc| {
            let original = raw_byte(pid, pc)?;
            debugger.set_sw_breakpoint(pc).map_err(|e| e.to_string())?;
            if debugger.set_sw_breakpoint(pc).is_ok() {
                return Err("a second breakpoint at the same address was accepted".to_string());
            }
            let recorded = debugger
                .get_state()
                .breakpoints
                .get(&pc)
                .map(|bp| bp.original_byte);
            if recorded != Some(original) {
                return Err(format!(
                    "the breakpoint records {recorded:02x?} as the program's byte, not {original:02x}"
                ));
            }
            debugger
                .remove_sw_breakpoint(pc)
                .map_err(|e| e.to_string())?;
            let after = raw_byte(pid, pc)?;
            if after != original {
                return Err(format!(
                    "after removing the breakpoint the tracee holds {after:02x}, not {original:02x}"
                ));
            }
            // Positive control: with the breakpoint gone it can be set again.
            debugger.set_sw_breakpoint(pc).map_err(|e| e.to_string())?;
            Ok(())
        });
    }

    /// `attach` must not return until the tracee is in ptrace-stop: the
    /// SIGSTOP PTRACE_ATTACH queues is asynchronous, and a register read
    /// issued before waitpid reports it fails with ESRCH. Repeated because the
    /// race is only lost some of the time.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn linux_attach_returns_with_the_tracee_already_stopped() {
        use std::process::{Command, Stdio};

        for round in 0..20 {
            let mut child = Command::new("/bin/sleep")
                .arg("30")
                .stdin(Stdio::null())
                .spawn()
                .expect("spawn a child to attach to");
            let pid = child.id();

            let mut debugger = LinuxDebugger::new();
            let attached = debugger.attach(pid).map_err(|e| e.to_string());
            let registers = attached
                .is_ok()
                .then(|| debugger.fetch_registers(pid).map_err(|e| e.to_string()));
            let detached = if attached.is_ok() {
                debugger.detach().map_err(|e| e.to_string())
            } else {
                Ok(())
            };
            let _ = child.kill();
            let _ = child.wait();

            attached.unwrap_or_else(|e| panic!("round {round}: attach failed: {e}"));
            let registers = registers.expect("attached").unwrap_or_else(|e| {
                panic!("round {round}: registers right after attach failed: {e}")
            });
            assert_ne!(registers.pc, 0, "round {round}: a stopped tracee has a PC");
            detached.unwrap_or_else(|e| panic!("round {round}: detach failed: {e}"));
        }
    }

    /// On a host with no breakpoint instruction in this backend,
    /// `set_sw_breakpoint` refuses before it writes: the tracee's code keeps
    /// its bytes and no breakpoint is recorded. It used to write x86 `INT3`
    /// over the low byte of an AArch64 instruction. Registers cannot be read
    /// on such a host, so the address is the start of the program's code from
    /// `/proc/<pid>/maps`.
    #[cfg(not(target_arch = "x86_64"))]
    #[test]
    fn a_host_without_int3_refuses_a_software_breakpoint_without_writing() {
        use std::process::{Command, Stdio};

        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn a child to attach to");
        let pid = child.id();
        let outcome = (|| -> Result<(), String> {
            let mut debugger = LinuxDebugger::new();
            debugger.attach(pid).map_err(|e| e.to_string())?;
            let maps =
                std::fs::read_to_string(format!("/proc/{pid}/maps")).map_err(|e| e.to_string())?;
            let code = maps
                .lines()
                .find_map(|line| {
                    let mut fields = line.split_whitespace();
                    let range = fields.next()?;
                    let permissions = fields.next()?;
                    let path = fields.nth(3)?;
                    (permissions.contains('x') && path.starts_with('/'))
                        .then(|| u64::from_str_radix(range.split('-').next()?, 16).ok())
                        .flatten()
                })
                .ok_or_else(|| format!("no executable file mapping in:\n{maps}"))?;
            let before = (0..4)
                .map(|offset| raw_byte(pid, code + offset))
                .collect::<Result<Vec<_>, _>>()?;

            let refused = match debugger.set_sw_breakpoint(code) {
                Ok(()) => return Err(format!("a software breakpoint at {code:#x} was accepted")),
                Err(error) => error.to_string(),
            };
            if !refused.contains("software_breakpoints")
                || !refused.contains("native_debugger_not_implemented")
            {
                return Err(format!("refused for another reason: {refused}"));
            }
            let after = (0..4)
                .map(|offset| raw_byte(pid, code + offset))
                .collect::<Result<Vec<_>, _>>()?;
            if after != before {
                return Err(format!(
                    "the tracee holds {after:02x?} at {code:#x}, not {before:02x?}"
                ));
            }
            if !debugger.list_breakpoints().is_empty() {
                return Err("a refused breakpoint is listed".to_string());
            }
            Ok(())
        })();
        let _ = child.kill();
        let _ = child.wait();
        assert!(outcome.is_ok(), "{}", outcome.unwrap_err());
    }
}
