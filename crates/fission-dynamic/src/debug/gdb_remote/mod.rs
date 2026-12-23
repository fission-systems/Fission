//! Pure-Rust GDB Remote Serial Protocol (RSP) adapter (ADR 0025 §4).
//!
//! One `#![forbid(unsafe_code)]` client for QEMU (`-s -S`, `-g`), `gdbserver`,
//! `lldb-server gdbserver`, `kgdb`, OpenOCD/J-Link/pyOCD, and `rr replay -s`.
//! Windows kernel debugging (KD/KDNET) stays out of core behind external
//! `debug/1` providers (e.g. WinDbg/DbgEng).

#![forbid(unsafe_code)]

pub mod backend;
pub mod protocol;
pub mod target_xml;
pub mod transport;

pub use backend::GdbRemoteBackend;
pub use protocol::{StopReply, SupportedFeatures, WatchpointStop};
pub use target_xml::{RegisterDesc, TargetDescription};
pub use transport::{GdbRemoteTarget, GdbRemoteTransport, RspStream};
