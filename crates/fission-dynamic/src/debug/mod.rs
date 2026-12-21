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
//! ├── timeline.rs  # Timeline façade over `fission-ttd` (+ RR on Linux)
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

#[cfg(all(
    feature = "interactive_runtime",
    any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android"
    )
))]
use std::sync::{Arc, Mutex};
#[cfg(all(
    feature = "interactive_runtime",
    any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android"
    )
))]
use timeline::Timeline;

/// High-level debug session wrapping a [`PlatformDebugger`] and an optional
/// [`Timeline`] for time-travel recording.
///
/// # Example
/// ```ignore
/// let mut session = DebugSession::new()
///     .with_timeline()
///     .build();
///
/// session.attach(pid)?;
/// session.debugger.poll_event(100)?;
/// session.detach()?;
/// ```
#[cfg(all(
    feature = "interactive_runtime",
    any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android"
    )
))]
pub struct DebugSession {
    /// The platform-native or emulator debugger instance.
    pub debugger: Box<dyn ExecutionBackend>,
    /// Shared execution timeline (None if not requested at build time).
    pub timeline: Option<Arc<Mutex<Timeline>>>,
}

/// Builder for [`DebugSession`].
#[cfg(all(
    feature = "interactive_runtime",
    any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android"
    )
))]
pub struct DebugSessionBuilder {
    with_timeline: bool,
    use_emulator: bool,
    /// Emulator only: record a snapshot every this many instructions.
    emulator_ttd_interval: u64,
    /// Emulator only: the bytes the guest reads from standard input.
    emulator_stdin: Option<Vec<u8>>,
    #[cfg(target_os = "linux")]
    rr: Option<crate::debug::rr::RRDebugger>,
}

#[cfg(all(
    feature = "interactive_runtime",
    any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android"
    )
))]
impl DebugSessionBuilder {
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

    /// Use the emulator backend instead of the native platform debugger.
    pub fn with_emulator(mut self) -> Self {
        self.use_emulator = true;
        #[cfg(target_os = "linux")]
        {
            self.rr = None;
        }
        self
    }

    /// Use an already-opened Mozilla RR replay as the session timeline.
    ///
    /// RR owns process replay rather than live ptrace execution, so selecting
    /// it also selects the native debugger session and cannot be combined with
    /// [`Self::with_emulator`].  Call [`crate::debug::rr::RRDebugger::replay`]
    /// before passing the debugger here so replay errors remain explicit.
    #[cfg(target_os = "linux")]
    pub fn with_rr(mut self, rr: crate::debug::rr::RRDebugger) -> Self {
        self.rr = Some(rr);
        self.use_emulator = false;
        self.with_timeline = true;
        self
    }

    /// Build the [`DebugSession`], wiring up the timeline if requested.
    pub fn build(self) -> DebugSession {
        if self.use_emulator {
            let timeline = make_timeline(self.with_timeline);
            let mut debugger = crate::debug::EmulatorBackend::new();
            debugger.set_ttd_recording(self.emulator_ttd_interval);
            debugger.set_stdin(self.emulator_stdin);
            if let Some(arc) = &timeline {
                debugger.set_timeline(arc.clone());
            }
            return DebugSession {
                debugger: Box::new(debugger),
                timeline,
            };
        }

        #[cfg(target_os = "linux")]
        let timeline = self
            .rr
            .map(|rr| Arc::new(Mutex::new(Timeline::new_rr(rr))))
            .or_else(|| make_timeline(self.with_timeline));
        #[cfg(not(target_os = "linux"))]
        let timeline = make_timeline(self.with_timeline);
        let mut debugger = PlatformDebugger::default();
        if let Some(arc) = &timeline {
            debugger.set_timeline(arc.clone());
        }
        DebugSession {
            debugger: Box::new(debugger),
            timeline,
        }
    }
}

#[cfg(all(
    feature = "interactive_runtime",
    any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android"
    )
))]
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

#[cfg(all(
    feature = "interactive_runtime",
    any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android"
    )
))]
impl DebugSession {
    /// Create a new session builder.
    pub fn new() -> DebugSessionBuilder {
        DebugSessionBuilder {
            with_timeline: false,
            use_emulator: false,
            emulator_ttd_interval: 0,
            emulator_stdin: None,
            #[cfg(target_os = "linux")]
            rr: None,
        }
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
        let native = DebugSession::new().with_timeline().build();
        let native_timeline = native.timeline.expect("native timeline");
        assert!(native_timeline.lock().unwrap().is_recording());

        let emulator = DebugSession::new().with_emulator().with_timeline().build();
        let emulator_timeline = emulator.timeline.expect("emulator timeline");
        assert!(emulator_timeline.lock().unwrap().is_recording());
    }

    #[test]
    fn emulator_backend_records_each_execution_stop() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-emulator/fixtures/x64_concolic_branch_sys.elf");
        let mut session = DebugSession::new().with_emulator().with_timeline().build();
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
