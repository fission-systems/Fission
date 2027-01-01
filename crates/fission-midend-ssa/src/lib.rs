//! Scalar and memory SSA analyses over a lifted p-code function.
//!
//! Every analysis here reads a [`fission_pcode_ir::PcodeFunction`] and the SSA
//! form built from it ([`fission_midend_core::ir::NirScalarSsa`]); none of them
//! sees the NIR builder (`PreviewBuilder`), normalize or the printer. The builder
//! in `fission-pcode` calls them (ADR 0035).
//!
//! - [`scalar_ssa`]: SSA construction (`build_scalar_ssa_with_dominators`,
//!   `build_scalar_ssa_with_call_effects`, `build_scalar_ssa_with_config`) and
//!   its validators.
//! - [`call_effects`]: explicit ISA-agnostic ABI and supervisor-call effect
//!   specs (`derive_call_site_specs`, `is_storage_preserved_at_call`).
//! - [`dynamic_guards`]: guards on pointer-indexed memory accesses, and direct
//!   call-target resolution for lifted calls.
//! - [`ssa_value_numbering`], [`ssa_value_facts`], [`ssa_recurrences`],
//!   [`ssa_live_ranges`]: value numbering and availability, per-value facts,
//!   loop recurrences and trip counts, live ranges and interference.
//! - [`pointee_layout`]: field layout of a pointer's pointee from its accesses.
//! - [`varnode_key`] and [`call_target`]: two small helpers the analyses share
//!   with the builder.

#![forbid(unsafe_code)]

// Items marked `allow(dead_code)` outside tests have no production caller yet:
// only their own tests reach them. `fission-pcode`'s crate-wide
// `allow(dead_code)` hid that while these modules lived there (ADR 0035). The
// test build still reports dead code in them.
pub mod call_effects;
pub mod call_target;
pub mod dynamic_guards;
#[cfg_attr(not(test), allow(dead_code))]
pub mod pointee_layout;
#[cfg_attr(not(test), allow(dead_code))]
pub mod scalar_ssa;
#[cfg_attr(not(test), allow(dead_code))]
pub mod ssa_live_ranges;
#[cfg_attr(not(test), allow(dead_code))]
pub mod ssa_recurrences;
#[cfg(test)]
mod ssa_test_support;
#[cfg_attr(not(test), allow(dead_code))]
pub mod ssa_value_facts;
#[cfg_attr(not(test), allow(dead_code))]
pub mod ssa_value_numbering;
pub mod varnode_key;
