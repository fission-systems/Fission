//! Live debuggers for the host this crate is built on -- `ptrace` on Linux and
//! Android, the Mach task port on macOS, the Win32 debug API on Windows -- and
//! rr replay on Linux.
//!
//! The portable layer (traits, types, capability reports, the session, the
//! timeline, the emulator) is `fission-dynamic`; this crate holds what needs an
//! operating system. A caller constructs a `PlatformDebugger` and hands it to
//! `fission_dynamic::debug::DebugSession::with_backend` (ADR 0041).
//!
//! | Feature | Adds |
//! |---------|------|
//! | `windows_native_debugger` | The live Win32 debugger. Without it a Windows build reports `build_feature_disabled`. |

#![allow(
    clippy::style,
    clippy::complexity,
    clippy::perf,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]

// Pure functions of an architecture name and of procfs bytes, compiled on every
// host so their tests run everywhere.
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
mod linux_host;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod proc_identity;

pub mod rr;

#[cfg(target_os = "windows")]
pub mod windows;
#[cfg(target_os = "windows")]
pub use windows::{
    WindowsDebugger as PlatformDebugger, WindowsMemory as PlatformMemoryImpl, enumerate_processes,
};

#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod linux;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use linux::{
    LinuxDebugger as PlatformDebugger, LinuxMemory as PlatformMemoryImpl, enumerate_processes,
};

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "macos")]
pub use macos::{
    MacOSDebugger as PlatformDebugger, MacOSMemory as PlatformMemoryImpl, enumerate_processes,
};
