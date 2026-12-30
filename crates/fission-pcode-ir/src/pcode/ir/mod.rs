//! Core lifted P-code IR and graph helpers.

pub mod extended;
pub mod graph;
pub mod intrinsic;
mod types;
pub mod userop_class;

pub use extended::{ExtendedOp, ExtendedOpError};
pub use intrinsic::*;
pub use types::*;
pub use userop_class::{
    UseropClass, clobbers_call_registers, is_ordered_userop, userop_class, userop_index,
};
