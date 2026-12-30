//! Strict source frontends targeting [`crate::semantic_ir::SemanticModule`].

pub mod c;

pub use c::compile_c_to_ir;
