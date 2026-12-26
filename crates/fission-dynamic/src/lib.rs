//! Fission dynamic analysis and runtime engine.
//!
//! ## Runtime smoke API
//!
//! Use [`runtime_status()`] / [`DynamicRuntimeStatus`] for a stable, dependency-light probe that does not touch OS debugger APIs.
//!
//! ## Feature matrix (quick reference)
//!
//! | Build | Purpose |
//! |-------|---------|
//! | `--no-default-features` | Baseline: [`runtime_status()`] and the portable [`debug`] layer -- the emulator backend, traits, types, timeline (builds for wasm32-wasip1). |
//! | `--features interactive_runtime` | Adds the runtime event bus, app context and `debug::DebugSession`. |
//!
//! This crate has no OS dependency and no `unsafe` code: debugging a live
//! process is `fission-debug-native` (ADR 0041).
//!
//! Canonical decompiler crates (`fission-pcode`, `fission-decompiler`, `fission-sleigh`) must not depend on this crate.

#![allow(clippy::style, clippy::complexity, clippy::perf)]
#![cfg_attr(not(test), forbid(unsafe_code))]

pub mod decode;
mod runtime_status;

#[cfg(feature = "interactive_runtime")]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub mod app;
#[allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub mod debug;
pub mod prelude;
pub use fission_core as core;
pub use fission_core::{config, constants, errors, logging, prelude as core_prelude};
pub use runtime_status::{DynamicRuntimeStatus, runtime_status};
