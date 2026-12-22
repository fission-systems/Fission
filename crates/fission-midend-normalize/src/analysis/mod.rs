//! Shared analysis utilities (def-use maps, pure-expression keys).

pub mod defuse;
pub mod entry_values;
pub(crate) mod exposure;
pub mod expr_key;
pub mod liveness;
pub mod preservation;
