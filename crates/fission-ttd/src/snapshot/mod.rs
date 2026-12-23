//! Execution snapshot primitives.

use crate::RegisterState;
use std::time::Instant;

/// Memory change record for delta compression
#[derive(Debug, Clone)]
pub struct MemoryDelta {
    /// Start address of the change
    pub address: u64,
    /// Original value before the change
    pub old_value: Vec<u8>,
    /// New value after the change
    pub new_value: Vec<u8>,
}

impl MemoryDelta {
    /// Create a new memory delta record
    pub fn new(address: u64, old_value: Vec<u8>, new_value: Vec<u8>) -> Self {
        Self {
            address,
            old_value,
            new_value,
        }
    }

    /// Size of the changed region
    pub fn size(&self) -> usize {
        self.new_value.len()
    }
}

/// Shadow state change record for Taint tracking
#[derive(Debug, Clone)]
pub struct ShadowDelta {
    /// Address space identifier for this shadow change.
    pub space_id: u64,
    /// Address of this shadow change.
    pub address: u64,
    /// Node id before the change, or `None` if there was none.
    pub old_node: Option<u32>,
    /// Node id after the change, or `None` if there is none.
    pub new_node: Option<u32>,
}

/// Complete execution snapshot at a specific point in time
#[derive(Debug, Clone)]
pub struct ExecutionSnapshot {
    /// Step index in the recording (0-based)
    pub step_index: u64,
    /// Timestamp when this snapshot was taken
    pub timestamp: Instant,
    /// CPU register state at this point
    pub registers: RegisterState,
    /// Memory changes that occurred at this step
    pub memory_deltas: Vec<MemoryDelta>,
    /// Shadow (Taint) changes that occurred at this step
    pub shadow_deltas: Vec<ShadowDelta>,
    /// Thread ID that was executing
    pub thread_id: u32,
    /// Whether the machine was changed at this step after it was reached: by
    /// hand, or by an exit that retires no instruction. A run that only
    /// arrives at the step does not have the change.
    pub changed: bool,
}

impl ExecutionSnapshot {
    /// Create a new snapshot
    pub fn new(step_index: u64, registers: RegisterState, thread_id: u32) -> Self {
        Self {
            step_index,
            timestamp: Instant::now(),
            registers,
            memory_deltas: Vec::new(),
            shadow_deltas: Vec::new(),
            thread_id,
            changed: false,
        }
    }

    /// Add a memory change to this snapshot
    pub fn add_memory_delta(&mut self, delta: MemoryDelta) {
        self.memory_deltas.push(delta);
    }

    /// Add a shadow (taint) change to this snapshot
    pub fn add_shadow_delta(&mut self, delta: ShadowDelta) {
        self.shadow_deltas.push(delta);
    }

    /// Where the machine was executing at this snapshot.
    pub fn pc(&self) -> u64 {
        self.registers.pc
    }

    /// Estimate memory usage of this snapshot in bytes
    pub fn memory_usage(&self) -> usize {
        std::mem::size_of::<Self>()
            // The registers' own heap, the bulk of a snapshot.
            + self.registers.heap_bytes()
            // The delta records' buffers, and the byte vectors inside them.
            + self.memory_deltas.capacity() * std::mem::size_of::<MemoryDelta>()
            + self
                .memory_deltas
                .iter()
                .map(|d| d.old_value.len() + d.new_value.len())
                .sum::<usize>()
            + self.shadow_deltas.capacity() * std::mem::size_of::<ShadowDelta>()
    }
}

/// Snapshot statistics for UI display
#[derive(Debug, Clone, Default)]
pub struct SnapshotStats {
    /// Total number of snapshots
    pub count: u64,
    /// Total memory usage in bytes
    pub memory_bytes: usize,
    /// Average memory deltas per snapshot
    pub avg_deltas_per_snapshot: f64,
}
