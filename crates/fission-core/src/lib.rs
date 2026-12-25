//! Fission Core
//!
//! Foundational utilities shared across crates.

#![cfg_attr(not(test), forbid(unsafe_code))]
#![allow(clippy::collapsible_if)]
#![allow(clippy::manual_pattern_char_comparison)]
#![allow(clippy::ptr_arg)]

// Feature unification only (ADR 0042).
use fission_workspace_hack as _;

pub mod architecture;
pub mod cancellation;
pub mod common;
pub mod constants;
pub mod core;
pub mod work_budget;
pub use crate::cancellation::{CancellationReason, CancellationScopeGuard, CancellationToken};
pub use crate::core::config;
pub use crate::core::config_store;
// Re-export core::constants as core_constants to avoid name collision
pub use crate::core::constants as core_constants;
pub use crate::core::errors;
pub use crate::core::logging;
pub use crate::core::models;
pub use crate::core::path_config;
pub use crate::core::prelude;

pub use crate::core::config::{LogConfig, LogLevel, WorkLimitOverrides};
pub use crate::core::{CONFIG, CallingConvention, FissionError, PATHS, Result};

pub use crate::core::path_config::find_sla_dir;

/// Identity / packed-score numeric thresholds (`EvidencePolicy::DEFAULT`).
pub mod evidence_policy {
    pub use crate::core::evidence_policy::*;
}

/// Release identity of the binary and of its resource bundle's manifest.
pub mod resource_manifest {
    pub use crate::core::resource_manifest::*;
}

/// Persistent cache for derived analysis results ([`crate::core::analysis_cache`]).
pub mod analysis_cache {
    pub use crate::core::analysis_cache::*;
}

/// Resource files read from disk or from memory ([`crate::core::resource_fs`]).
pub mod resource_fs {
    pub use crate::core::resource_fs::*;
}

/// Runtime resource bundle roots (`--resource-root`, `FISSION_RESOURCE_ROOT`, install layouts).
pub mod resource_roots {
    pub use crate::core::resource_roots::*;
}

/// Resolved resource paths ([`crate::core::resources::ResourceProvider`]).
pub mod resources {
    pub use crate::core::resources::*;
}

pub mod utils {
    pub use crate::core::utils::*;
}

pub mod test_inputs;

// Commonly used standalone utilities
pub use crate::core::utils::{
    format_addr, normalize_named_type_identity, parse_address, sanitize_symbol_name,
};
pub use crate::core_constants::{
    APP_DIR_NAME, CONFIG_FILENAME, DECOMP_CACHE_DIR_NAME, DEFAULT_COMPILER_ID,
    DEFAULT_DECOMP_MEMORY_LIMIT, DEFAULT_DECOMP_TIMEOUT_MS, DEFAULT_L1_CACHE_SIZE,
    DISASM_MAX_INSTRUCTION_BYTES, DISASM_MAX_READ_WINDOW, DISASM_READ_WINDOW, FISSION_VERSION,
    MAX_FUNCTION_SIZE, MAX_HEX_READ, MAX_INSTRUCTIONS_PER_FUNCTION, MAX_SCAN_PER_SECTION,
    MAX_XREF_DECODE, MAX_XREF_INCOMING, MAX_XREF_OUTGOING, MIN_STRING_LENGTH, PAGE_SIZE,
    PLUGIN_DIR_NAME, SETTINGS_FILENAME, UNKNOWN_LIBRARY,
};
