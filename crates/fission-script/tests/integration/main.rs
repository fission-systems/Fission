//! The crate's integration tests, one binary with a module per concern
//! (ADR 0029): every top-level `tests/*.rs` file is a binary linked against
//! the loader, static analysis and (with `emulator`) the dynamic runtime, so
//! one binary links them once. nextest still runs each test in a process of
//! its own.
//!
//! - `address_helpers`: addresses crossing between the static views
//!   (`"0x401000"` strings) and the machine (integers);
//! - `machine_script`: a script driving a live machine (feature `emulator`).

mod address_helpers;
mod machine_script;
