//! `fission-fuzz`: coverage-guided fuzzing inside Fission's emulator.
//!
//! Design: `docs/proposals/2026-12-04-fission-fuzz.md`. Every guest
//! instruction runs in `fission-emulator`'s interpreter; nothing fuzzed is
//! ever executed on the host. The crate depends on the dynamic side only
//! (emulator, loader, Sleigh);
//! `tests/integration/invariants/dependency_boundary.rs` keeps it that way.

#![forbid(unsafe_code)]

pub mod coverage;
pub mod engine;
pub mod harness;
pub mod minidump;
pub mod minimize;
pub mod mutate;
pub mod rng;
pub mod winpe;
pub mod winsnap;

pub use engine::{
    Feedback, FuzzConfig, FuzzReport, REPORT_SCHEMA, fuzz, fuzz_minidump, fuzz_snapshot,
};
pub use harness::{ArgSpec, CrashKind, FuzzTarget, HarnessSpec, ProgramInput, parse_u64};
pub use minidump::MinidumpOptions;
