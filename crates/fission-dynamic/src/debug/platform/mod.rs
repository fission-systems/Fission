//! Platform-specific backends for dynamic debugging.
//!
//! Each OS subtree owns:
//! - **`memory`**: [`PlatformMemory`] implementation (process memory PAL).
//! - **`debugger`**: attach/breakpoints/registers (`Debugger` trait impl).
//!
//! # Architecture
//!
//! ```text
//! platform/
//! ├── mod.rs              - PlatformMemory trait + exports
//! ├── windows/
//! │   ├── memory.rs
//! │   └── debugger/       - Win32 Debug API (+ process enumeration)
//! ├── linux/
//! │   ├── memory.rs
//! │   └── debugger.rs     - ptrace
//! └── macos/
//!     ├── memory.rs
//!     └── debugger.rs     - stub
//! ```

use super::memory::{MemoryError, MemoryRegion};

// Shared by the `ptrace` backends; compiled everywhere so its tests run on
// every host.
#[cfg_attr(
    not(all(
        feature = "interactive_runtime",
        any(target_os = "linux", target_os = "macos")
    )),
    allow(dead_code)
)]
pub(crate) mod trap;

// Pure procfs start-time parsing and lifetime-token format for the Linux
// backends; compiled everywhere so its tests run on every host.
#[cfg_attr(
    not(all(feature = "interactive_runtime", target_os = "linux")),
    allow(dead_code)
)]
pub(crate) mod proc_identity;

// Which operations the Linux `ptrace` backend implements on each host
// architecture; compiled everywhere so its tests run on every host.
#[cfg_attr(
    not(all(
        feature = "interactive_runtime",
        any(target_os = "linux", target_os = "android")
    )),
    allow(dead_code)
)]
pub(crate) mod linux_host;

// The byte layouts the Windows backend reads; compiled everywhere so their
// tests run on every host.
#[cfg_attr(
    not(all(feature = "interactive_runtime", target_os = "windows")),
    allow(dead_code)
)]
pub(crate) mod windows_layout;

// The Mach thread-state layouts; compiled everywhere so their tests run on
// every host.
#[cfg_attr(
    not(all(feature = "interactive_runtime", target_os = "macos")),
    allow(dead_code)
)]
pub(crate) mod mach_layout;

// Platform-specific modules
#[cfg(all(feature = "interactive_runtime", target_os = "windows"))]
pub mod windows;
#[cfg(all(feature = "interactive_runtime", target_os = "windows"))]
pub use windows::{WindowsDebugger as PlatformDebugger, WindowsMemory, enumerate_processes};

#[cfg(all(
    feature = "interactive_runtime",
    any(target_os = "linux", target_os = "android")
))]
pub mod linux;
#[cfg(all(
    feature = "interactive_runtime",
    any(target_os = "linux", target_os = "android")
))]
pub use linux::{LinuxDebugger as PlatformDebugger, LinuxMemory, enumerate_processes};

#[cfg(all(feature = "interactive_runtime", target_os = "macos"))]
pub mod macos;
#[cfg(all(feature = "interactive_runtime", target_os = "macos"))]
pub use macos::{MacOSDebugger as PlatformDebugger, MacOSMemory, enumerate_processes};

/// Platform-agnostic trait for process memory operations
///
/// This trait defines the low-level byte-transfer primitive that all platform-specific
/// memory backends must provide. Callers use [`crate::debug::memory::MemoryManager`] to
/// enforce exact reads ([`read`](crate::debug::memory::MemoryManager::read)), explicit
/// partial prefix reads ([`read_partial`](crate::debug::memory::MemoryManager::read_partial)),
/// or gap-aware sparse acquisitions ([`read_sparse`](crate::debug::memory::MemoryManager::read_sparse)).
///
/// # Example
///
/// ```ignore
/// use crate::debug::memory::MemoryManager;
///
/// fn dump_memory(mem: &MemoryManager, address: u64) {
///     if let Ok(data) = mem.read_exact(address, 16) {
///         println!("{:?}", data);
///     }
/// }
/// ```
pub trait PlatformMemory: Send {
    /// Open a process for memory operations
    ///
    /// # Arguments
    /// * `pid` - The process ID to attach to
    ///
    /// # Errors
    /// Returns `MemoryError` if the process cannot be opened (access denied, not found, etc.)
    fn open_process(&mut self, pid: u32) -> Result<(), MemoryError>;

    /// Read memory from the target process into a buffer
    ///
    /// # Arguments
    /// * `address` - The virtual address to read from
    /// * `buffer` - The buffer to read into
    ///
    /// # Returns
    /// The number of contiguous leading bytes transferred into `buffer[..count]`.
    /// Implementations MUST return a count `<= buffer.len()` and MUST NOT expect
    /// callers to treat unread tail bytes in `buffer[count..]` as observed data.
    fn read_into(&self, address: u64, buffer: &mut [u8]) -> Result<usize, MemoryError>;

    /// Write memory to the target process
    ///
    /// # Arguments
    /// * `address` - The virtual address to write to
    /// * `data` - The data to write
    ///
    /// # Returns
    /// The number of bytes successfully written
    fn write(&self, address: u64, data: &[u8]) -> Result<usize, MemoryError>;

    /// Query memory regions of the target process
    ///
    /// # Returns
    /// A vector of `MemoryRegion` describing the process's memory layout
    fn query_regions(&self) -> Result<Vec<MemoryRegion>, MemoryError>;

    /// Check if a process is currently open
    fn is_open(&self) -> bool;
}

// ============================================================================
// Platform Type Alias
// ============================================================================

/// The platform-specific memory implementation for the current OS
#[cfg(all(feature = "interactive_runtime", target_os = "windows"))]
pub type PlatformMemoryImpl = WindowsMemory;

#[cfg(all(
    feature = "interactive_runtime",
    any(target_os = "linux", target_os = "android")
))]
pub type PlatformMemoryImpl = LinuxMemory;

#[cfg(all(feature = "interactive_runtime", target_os = "macos"))]
pub type PlatformMemoryImpl = MacOSMemory;

/// Where there is no live debugger -- a host the debugger does not support,
/// a build without `interactive_runtime`, or wasm -- there is no process to
/// open: every operation says so instead of the module failing to build.
#[cfg(not(all(
    feature = "interactive_runtime",
    any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android"
    )
)))]
pub type PlatformMemoryImpl = NoProcessMemory;

/// The memory backend of a build with no live debugger: there is never a
/// process, so every call reports [`MemoryError::NoProcess`].
#[derive(Debug, Default)]
pub struct NoProcessMemory;

impl NoProcessMemory {
    pub fn new() -> Self {
        Self
    }
}

impl PlatformMemory for NoProcessMemory {
    fn open_process(&mut self, _pid: u32) -> Result<(), MemoryError> {
        Err(MemoryError::NoProcess)
    }
    fn read_into(&self, _address: u64, _buffer: &mut [u8]) -> Result<usize, MemoryError> {
        Err(MemoryError::NoProcess)
    }
    fn write(&self, _address: u64, _data: &[u8]) -> Result<usize, MemoryError> {
        Err(MemoryError::NoProcess)
    }
    fn query_regions(&self) -> Result<Vec<MemoryRegion>, MemoryError> {
        Err(MemoryError::NoProcess)
    }
    fn is_open(&self) -> bool {
        false
    }
}

/// Create a new platform-specific memory manager
pub fn new_platform_memory() -> PlatformMemoryImpl {
    PlatformMemoryImpl::new()
}
