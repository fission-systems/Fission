//! Third-party dependency features, unified across the workspace (ADR 0042).
//!
//! There is no code here; `Cargo.toml` is the whole crate.

#![forbid(unsafe_code)]

// Named so that neither Cargo nor cargo-machete reports them unused.
#[cfg(not(target_arch = "wasm32"))]
use aho_corasick as _;
#[cfg(not(target_arch = "wasm32"))]
use bitflags as _;
#[cfg(not(target_arch = "wasm32"))]
use crc32fast as _;
#[cfg(not(target_arch = "wasm32"))]
use fission_kb as _;
#[cfg(not(target_arch = "wasm32"))]
use indexmap as _;
#[cfg(not(target_arch = "wasm32"))]
use libc as _;
#[cfg(not(target_arch = "wasm32"))]
use object as _;
#[cfg(not(target_arch = "wasm32"))]
use once_cell as _;
#[cfg(not(target_arch = "wasm32"))]
use proc_macro2 as _;
#[cfg(not(target_arch = "wasm32"))]
use quote as _;
#[cfg(not(target_arch = "wasm32"))]
use regex_automata as _;
#[cfg(not(target_arch = "wasm32"))]
use regex_syntax as _;
#[cfg(not(target_arch = "wasm32"))]
use serde as _;
#[cfg(not(target_arch = "wasm32"))]
use serde_core as _;
#[cfg(not(target_arch = "wasm32"))]
use smallvec as _;
#[cfg(not(target_arch = "wasm32"))]
use syn as _;
#[cfg(not(target_arch = "wasm32"))]
use syn3 as _;
#[cfg(not(target_arch = "wasm32"))]
use tracing_core as _;
