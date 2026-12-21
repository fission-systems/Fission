#![allow(clippy::all)]

//! Fission Signatures — loaders, parsers, providers, and matchers for
//! Ghidra-style Function ID and type/signature facts.
//!
//! **Data ownership:** canonical imported/generated WinAPI/type/FID/signature
//! files live under the repository signatures directory (see [`docs/RESOURCES.md`](../../../docs/RESOURCES.md)). This crate reads them at
//! runtime via [`fission_core::resources::ResourceProvider`] / [`fission_core::PATHS`]; do not add duplicate corpora under
//! `crates/fission-signatures/data/` (CI-enforced).

// This crate carries imported/generated signature and FIDBF data where exact
// constants, casts, relation names, and table-shaped code are often intentional.
// Keep CI clippy useful without making data-resource style noise fail the build.
#![allow(clippy::pedantic)]
#![allow(clippy::collapsible_if)]
#![allow(clippy::manual_contains)]
#![allow(clippy::redundant_closure_for_method_calls)]
#![allow(clippy::unnecessary_sort_by)]
#![allow(clippy::unwrap_or_default)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::must_use_candidate)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]

pub mod api_types;
pub mod fid;
pub mod fidbf;
pub mod flirt;
pub mod fpk;
pub mod functiondb;
pub mod ghidra_patterns;
pub mod golang_typeinfo;
pub mod import_flat;
pub mod ordinals;
pub mod provider;
pub mod regen;
pub mod typedb;
pub mod win_constants;
pub mod win_types;
mod xml_lite;

mod database;
mod msvc_sigs;
pub mod relation;
mod signature;

pub mod prelude;

// Re-export main types
pub use database::{IdentifyResult, SignatureDatabase};
pub use relation::{CallGraphView, RelationValidation, validate_relation};
pub use signature::{FunctionSignature, PatternByte, SignatureParseError};

pub static SIGNATURE_DB: std::sync::LazyLock<SignatureDatabase> =
    std::sync::LazyLock::new(SignatureDatabase::new);

pub use api_types::{
    ApiSignature, ApiTypeDatabase, ApiTypeError, ParamInfo, canonical_variadic_runtime_symbol,
    is_known_variadic_runtime_symbol, pointer_surface_type_name_is_specific,
    printf_style_format_string_arg_index, runtime_api_parameter_surface_type,
    type_name_is_informative,
};
pub use fid::{FidDatabase, FidDatabaseSet};
pub use fidbf::{
    FidbfDatabase, FidbfFunction, FidbfLibrary, FidbfMatch, FidbfRelation, discover_fidbf_paths,
    parse_all_fidbf_for_arch, parse_fidbf,
};
pub use flirt::{FlirtDatabase, FlirtDatabaseSet, FlirtError, FlirtMatch, FlirtNaming};
pub use ghidra_patterns::{GhidraFuncPattern, load_ghidra_patterns, parse_ghidra_pattern_xml};
pub use import_flat::symbol_for_win_api_database_lookup;
pub use ordinals::{OrdinalDatabase, OrdinalError};
pub use provider::{SIGNATURE_RESOURCES, SignatureResourceProvider};
pub use win_constants::WIN_CONSTANTS_DB;
