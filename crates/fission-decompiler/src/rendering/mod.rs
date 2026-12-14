//! Decompiler rendering — NIR pseudocode generation, structuring recovery
//! strategies (linear fallback, region-linearized retry).

pub mod recovery;
pub mod render;

#[cfg(test)]
mod optimizer_exit_state_tests;
