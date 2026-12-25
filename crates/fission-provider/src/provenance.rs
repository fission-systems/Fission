//! Where a provider's answers came from (RFC 0001 section 6.7).

use serde::Serialize;

/// The record attached to anything Fission prints from a provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Provenance {
    /// The manifest's id.
    pub provider: String,
    /// The version the provider gave in `hello`.
    pub version: String,
    /// The digest of the executable that was started.
    pub sha256: String,
    /// Whether the manifest required that digest.
    pub pinned: bool,
    pub confinement: Confinement,
    /// Notifications over the rate cap.
    pub notifications_dropped: u64,
}

/// What was actually enforced on the provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Confinement {
    pub network: &'static str,
    pub filesystem: &'static str,
    pub processes: &'static str,
    pub environment: &'static str,
}

impl Confinement {
    /// No launcher is delegated to, so only the environment is restricted.
    pub(crate) const fn without_launcher() -> Self {
        Self {
            network: "unconfined",
            filesystem: "unconfined",
            processes: "unconfined",
            environment: "enforced",
        }
    }
}
