//! Host side of the Fission extension protocol (RFC 0001).
//!
//! A provider is another process that serves part of Fission over the
//! protocol, for example a debugger behind `debug/1`. This crate reads its
//! manifest, starts it, negotiates, holds it to caps and deadlines, and
//! records where its answers came from.
//!
//! The process boundary contains crashes. It is not a sandbox: a provider is
//! trusted code.

#![forbid(unsafe_code)]

mod error;
mod manifest;

pub use error::{ErrorClass, ProviderError};
pub use manifest::{Exec, Filesystem, Manifest, ManifestLimits, ManifestNamespace, Permissions};
