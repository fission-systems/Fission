//! Debug Module - Dynamic analysis and debugging functionality.
//!
//! Provides cross-platform debugging capabilities:
//! - Process attach/detach
//! - Breakpoint management
//! - Register/memory access
//! - Step execution
//! - Execution timeline (`timeline` → `fission-ttd`, optional RR on Linux)
//! - RR (Record and Replay) integration (Linux)
//!
//! # Architecture
//!
//! ```text
//! debug/
//! ├── mod.rs       # Re-exports; thin `windows`/`linux`/`macos` shims → `platform::*`
//! ├── platform/    # Per-OS memory PAL + debugger (`memory`, `debugger`)
//! ├── traits.rs    # Debugger + TimeTravelDebugger traits
//! ├── types.rs     # Shared types (DebugEvent, RegisterState, etc.)
//! ├── memory.rs    # Cross-platform memory helpers over PlatformMemory
//! ├── timeline.rs  # Timeline façade over `fission-ttd` or a replayer
//! └── rr/          # RR debugger integration (Linux only)
//! ```

// Core modules
pub mod capabilities;
pub mod forensics;
pub mod gdb_remote;
pub(crate) mod isa;
pub mod memory;
pub mod platform;
pub mod session_json;
pub mod timeline;
pub mod traits;
pub mod types;

// RR (Record and Replay) module - Linux only but types available everywhere
pub mod rr;

/// Compatibility shim — implementations live under [`platform::windows`](crate::debug::platform::windows).
#[cfg(all(feature = "interactive_runtime", target_os = "windows"))]
pub mod windows {
    pub use crate::debug::platform::windows::{
        WindowsDebugger, enumerate_processes, start_event_loop,
    };
}

/// Compatibility shim — implementations live under [`platform::linux`](crate::debug::platform::linux).
#[cfg(all(feature = "interactive_runtime", target_os = "linux"))]
pub mod linux {
    pub use crate::debug::platform::linux::{LinuxDebugger, enumerate_processes};
}

/// Compatibility shim — implementations live under [`platform::macos`](crate::debug::platform::macos).
#[cfg(all(feature = "interactive_runtime", target_os = "macos"))]
pub mod macos {
    pub use crate::debug::platform::macos::{MacOSDebugger, enumerate_processes};
}

// Re-export the Debugger trait and TimeTravelDebugger trait
pub use capabilities::{
    BackendAvailability, CapabilityReason, DEBUG_CAPABILITIES_SCHEMA_VERSION,
    DebugBackendCapabilities, DebugBackendKind, DebugOperation, OperationCapability,
    OperationSupport, RuntimeRequirement,
};
pub use traits::{ExecutionBackend, TimeTravelDebugger};

// Re-export commonly used types
pub use types::{
    Breakpoint, DebugEvent, DebugState, DebugStatus, ExceptionPolicy, ModuleInfo, ProcessInfo,
    RegisterState, ThreadInfo,
};

// ============================================================================
// Platform debugger / process list (canonical owner: `platform`)
// ============================================================================

#[cfg(all(
    feature = "interactive_runtime",
    any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android"
    )
))]
pub use platform::{PlatformDebugger, enumerate_processes};

/// Fallback for unsupported platforms - returns empty process list
#[cfg(not(all(
    feature = "interactive_runtime",
    any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android"
    )
)))]
pub fn enumerate_processes() -> Vec<ProcessInfo> {
    Vec::new()
}

// ============================================================================
// DebugSession — ergonomic session builder
// ============================================================================

#[cfg(feature = "interactive_runtime")]
use std::sync::{Arc, Mutex};
#[cfg(feature = "interactive_runtime")]
use timeline::Timeline;

/// High-level debug session wrapping an [`ExecutionBackend`] and an optional
/// [`Timeline`] for time-travel recording.
///
/// The session does not choose a live debugger: the caller passes one to
/// [`DebugSession::with_backend`], or asks for the emulator.
///
/// # Example
/// ```ignore
/// let mut session = DebugSession::with_backend(Box::new(PlatformDebugger::default()))
///     .with_timeline()
///     .build();
///
/// session.attach(pid)?;
/// session.debugger.poll_event(100)?;
/// session.detach()?;
/// ```
#[cfg(feature = "interactive_runtime")]
pub struct DebugSession {
    /// The platform-native or emulator debugger instance.
    pub debugger: Box<dyn ExecutionBackend>,
    /// Shared execution timeline (None if not requested at build time).
    pub timeline: Option<Arc<Mutex<Timeline>>>,
}

/// What a [`DebugSessionBuilder`] will drive.
#[cfg(feature = "interactive_runtime")]
enum Machine {
    Emulator,
    Given(Box<dyn ExecutionBackend>),
}

/// Builder for [`DebugSession`].
#[cfg(feature = "interactive_runtime")]
pub struct DebugSessionBuilder {
    machine: Machine,
    with_timeline: bool,
    /// Emulator only: record a snapshot every this many instructions.
    emulator_ttd_interval: u64,
    /// Emulator only: the bytes the guest reads from standard input.
    emulator_stdin: Option<Vec<u8>>,
}

#[cfg(feature = "interactive_runtime")]
impl DebugSessionBuilder {
    fn over(machine: Machine) -> Self {
        Self {
            machine,
            with_timeline: false,
            emulator_ttd_interval: 0,
            emulator_stdin: None,
        }
    }

    /// Enable automatic TTD timeline recording.
    pub fn with_timeline(mut self) -> Self {
        self.with_timeline = true;
        self
    }

    /// Emulator backend: record execution so the session can seek back to an
    /// earlier instruction (a snapshot every `interval` instructions; the
    /// seek re-executes from the nearest one).
    pub fn with_emulator_recording(mut self, interval: u64) -> Self {
        self.emulator_ttd_interval = interval;
        self
    }

    /// Emulator backend: the bytes the guest reads from standard input (an
    /// empty slice is an immediate end-of-file).
    pub fn with_emulator_stdin(mut self, bytes: Vec<u8>) -> Self {
        self.emulator_stdin = Some(bytes);
        self
    }

    /// Build the [`DebugSession`], wiring up the timeline if requested.
    pub fn build(self) -> DebugSession {
        let timeline = make_timeline(self.with_timeline);
        let mut debugger: Box<dyn ExecutionBackend> = match self.machine {
            Machine::Emulator => {
                let mut emulator = crate::debug::EmulatorBackend::new();
                emulator.set_ttd_recording(self.emulator_ttd_interval);
                emulator.set_stdin(self.emulator_stdin);
                Box::new(emulator)
            }
            Machine::Given(backend) => backend,
        };
        if let Some(arc) = &timeline {
            debugger.set_timeline(arc.clone());
        }
        DebugSession { debugger, timeline }
    }
}

#[cfg(feature = "interactive_runtime")]
fn make_timeline(enabled: bool) -> Option<Arc<Mutex<Timeline>>> {
    if !enabled {
        return None;
    }
    let timeline = Arc::new(Mutex::new(Timeline::new()));
    if let Ok(mut timeline_guard) = timeline.lock() {
        timeline_guard.start_recording();
    }
    Some(timeline)
}

#[cfg(feature = "interactive_runtime")]
impl DebugSession {
    /// A session over an emulated machine.
    pub fn emulator() -> DebugSessionBuilder {
        DebugSessionBuilder::over(Machine::Emulator)
    }

    /// A session over a debugger the caller built.
    pub fn with_backend(backend: Box<dyn ExecutionBackend>) -> DebugSessionBuilder {
        DebugSessionBuilder::over(Machine::Given(backend))
    }

    /// Convenience: attach to a PID.
    pub fn attach(&mut self, pid: u32) -> fission_core::Result<()> {
        self.debugger.attach(pid)
    }

    /// Convenience: detach from the current process.
    pub fn detach(&mut self) -> fission_core::Result<()> {
        self.debugger.detach()
    }

    /// Convenience: write registers to a thread.
    pub fn set_registers(
        &mut self,
        thread_id: u32,
        regs: &crate::debug::types::RegisterState,
    ) -> fission_core::Result<()> {
        self.debugger.set_registers(thread_id, regs)
    }

    /// Convenience: launch a new process under the debugger.
    pub fn launch(&mut self, path: &str, args: &[String]) -> fission_core::Result<u32> {
        self.debugger.launch(path, args)
    }
}

#[cfg(all(
    test,
    feature = "interactive_runtime",
    any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android"
    )
))]
mod tests {
    use super::*;

    #[test]
    fn with_timeline_exposes_a_recording_session_timeline() {
        let native = DebugSession::with_backend(Box::new(PlatformDebugger::default()))
            .with_timeline()
            .build();
        let native_timeline = native.timeline.expect("native timeline");
        assert!(native_timeline.lock().unwrap().is_recording());

        let emulator = DebugSession::emulator().with_timeline().build();
        let emulator_timeline = emulator.timeline.expect("emulator timeline");
        assert!(emulator_timeline.lock().unwrap().is_recording());
    }

    #[test]
    fn a_session_drives_the_backend_it_was_given() {
        let fixture = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-emulator/fixtures/x64_concolic_branch_sys.elf");
        let mut session =
            DebugSession::with_backend(Box::new(crate::debug::EmulatorBackend::new()))
                .with_timeline()
                .build();
        session
            .launch(fixture.to_str().expect("fixture path"), &[])
            .expect("launch emulator fixture");
        session.debugger.single_step().expect("single step");

        let timeline = session.timeline.expect("timeline");
        assert_eq!(timeline.lock().unwrap().snapshot_count(), 1);
    }

    #[test]
    fn emulator_backend_records_each_execution_stop() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-emulator/fixtures/x64_concolic_branch_sys.elf");
        let mut session = DebugSession::emulator().with_timeline().build();
        session
            .launch(path.to_str().expect("fixture path"), &[])
            .expect("launch emulator fixture");
        session
            .debugger
            .single_step()
            .expect("single-step emulator fixture");

        let timeline = session.timeline.expect("emulator timeline");
        assert_eq!(timeline.lock().unwrap().snapshot_count(), 1);
    }
}
pub mod emulator_backend;
pub use emulator_backend::EmulatorBackend;
pub use gdb_remote::{GdbRemoteBackend, GdbRemoteTarget};
