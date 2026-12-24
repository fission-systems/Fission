//! The process-memory abstraction, and the OS-independent pieces the live
//! debuggers share.
//!
//! The debuggers themselves are in `fission-debug-native` (ADR 0041). What
//! stays here needs no operating system, so it is compiled and tested on every
//! host:
//!
//! - [`PlatformMemory`]: the byte-transfer trait a memory backend implements.
//! - [`trap`]: what a `ptrace`-style stop means.
//! - [`windows_layout`]: the bytes the Win32 backend reads.
//! - [`mach_layout`]: the Mach thread-state layouts.

use super::memory::{MemoryError, MemoryRegion};

pub mod mach_layout;
pub mod trap;
pub mod windows_layout;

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
