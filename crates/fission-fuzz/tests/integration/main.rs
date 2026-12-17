//! The crate's integration tests, one binary with a module per concern
//! (ADR 0029). Shared fixture helpers live in `tests/common/`.

#[path = "../common/mod.rs"]
mod common;

mod gated;
mod hle_miss;
mod invariants;
mod pe_file;
mod planted;
mod winsnap;
mod winsnap_dynamic;
mod winsnap_minidump;
