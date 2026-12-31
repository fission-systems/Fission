//! The crate's integration tests in one binary (ADR 0029): the native backend
//! tests link the emulator and SLEIGH.

#[path = "../common/mod.rs"]
mod common;

mod boundary;
mod differential;
mod golden;
mod image;
mod native;
mod pipeline;
mod property;
