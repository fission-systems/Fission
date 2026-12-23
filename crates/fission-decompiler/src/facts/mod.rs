//! Decompiler facts integration — type context assembly, call target resolution,
//! and debug-info (DWARF) ingestion.

mod call_arity;
mod call_param_rules;
mod call_targets;
mod callee_cache;
mod callee_effects;
mod caller_returns;
mod forwarded_arity;
mod function_hints;
mod prototypes;
pub mod single_flight;
mod type_context;

#[cfg(test)]
mod tests;

// Re-export sibling module contents at this level so existing
// `crate::facts::build_nir_type_context` etc. paths continue to resolve.
use self::call_param_rules::*;
use self::call_targets::*;
use self::callee_cache::*;
use self::callee_effects::*;
use self::forwarded_arity::*;
use self::function_hints::*;
use self::prototypes::*;

// Preserve the exact crate-internal paths previously re-exported from `facts.rs`.
pub(crate) use self::call_arity::record_interprocedural_arity_facts;
pub(crate) use self::call_param_rules::sanitize_nir_symbol_name;
pub(crate) use self::callee_cache::refine_nir_type_context_with_callee_effect_summaries;
pub(crate) use self::type_context::build_nir_type_context;

pub use self::callee_cache::callee_summary_single_flight_metrics;
pub use self::single_flight::{
    ExecutionMode, FlightState, SingleFlightCache, SingleFlightError, SingleFlightMetricsSnapshot,
};

// Whole-program call-arity pre-analysis is the one entrypoint here meant to
// be driven from *outside* this crate (a caller's background
// discovery), so it needs a real `pub` re-export -- the blanket
// `pub(crate) use` above only reaches other modules within this crate.
pub use self::call_arity::seed_whole_program_call_arity_facts;

/// Exported for `bin/export_call_param_rules`: the static half of the call
/// parameter rules, which the runtime should load rather than rediscover.
pub use self::call_param_rules::{call_param_rules_file, name_keyed_call_param_rules_for_bitness};
