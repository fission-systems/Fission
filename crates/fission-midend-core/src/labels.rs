//! Shared label / sentinel strings used across structuring and print surfaces.
//!
//! Substrate-level constants (ADR 0008): owners must not invent divergent copies.

/// Switch-case fallthrough edge marker. Structuring emits `Goto` to this label;
/// the printer renders it as a fallthrough comment rather than a real jump.
pub const SWITCH_FALLTHROUGH_SENTINEL: &str = "__fallthrough";

/// Call target printed for a declared argument whose value the builder could
/// not name -- typically a merge of several writes it has no variable for:
/// visibly unrecovered, never a guess such as the register's entry value, and
/// never dropped together with the declared arguments after it.
///
/// It marks a value, not a call: no instruction calls it, so the printer does
/// not count it as a call when it maps a line to the call that line prints.
pub const UNRECOVERED_ARGUMENT: &str = "__fission_unrecovered_arg";
