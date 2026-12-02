//! Plugin and runtime event subsystem for Fission.

#![allow(clippy::all)]

pub mod contracts;
#[cfg_attr(not(feature = "interactive_runtime"), allow(dead_code))]
mod dylib;
pub mod security;
pub mod worker;

#[cfg(feature = "interactive_runtime")]
pub mod events;
#[cfg(feature = "interactive_runtime")]
pub mod plugin;
