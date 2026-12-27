//! Lowering passes from L2 [`crate::semantic_ir::SemanticModule`] to L1
//! [`fission_pcode_ir::PcodeFunction`].

pub mod pcode;

pub use pcode::{LoweredFunction, LoweredModule, lower_module_to_pcode};
