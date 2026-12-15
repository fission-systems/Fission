//! Decompiler-facing facts module.
//!
//! Fission decompiles through the Rust-only NIR/Rust-Sleigh pipeline
//! (see `fission-decompiler`). This module provides the safe, static-analysis
//! facts layer (`FactStore` and friends) consumed by that pipeline.

pub mod cache;
pub mod facts;
mod flirt_anchors;
mod flirt_decode;

pub use facts::{
    FactProvenance, FactStore, FlirtIdentification, FlirtScan, FunctionFacts, NameFact,
    ProgramPublicationDiagnostics, TypeFact, log_type_diag,
};
