//! Structured IR substrate: `Hir*` surface types and canonical telemetry
//! ([`NirBuildStats`]).
//!
//! This is the shared midend tree language (not the HIR *print layer* —
//! that lives in [`crate::render`]). New counters or schema changes must
//! stay aligned with automation/reporting lanes.
//! Overview: `crates/fission-pcode/src/nir/AGENTS.md`.

use fission_loader::loader::LoadedBinary;
use indexmap::IndexMap;
use std::collections::{HashMap, HashSet};
use thiserror::Error;

use fission_core::CallingConvention;

mod build_stats;
mod decomp_facts;
mod frame_reach;
mod global_names;
mod hir;
pub mod inference;
mod metrics;
mod options;
mod procedure;
mod provenance;
mod resource_usage;
mod shared_map;
mod ssa;
mod stats_merge;
mod string_literal;
mod validation;

pub use build_stats::*;
pub use decomp_facts::*;
pub use frame_reach::*;
pub use global_names::{
    DerivedTables, FileScopeStorageNames, GlobalNameIndex, TableHandle, is_c_identifier,
};
pub use hir::*;
pub use metrics::*;
pub use options::*;
pub use procedure::*;
pub use provenance::*;
pub use resource_usage::*;
pub use shared_map::SharedMap;
pub use ssa::*;
pub use string_literal::*;
pub use validation::*;
