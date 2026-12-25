//! Why a provider could not be used.

use std::fmt;

/// Whether the provider never became usable, or broke while it was in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorClass {
    /// Manifest missing or invalid, digest mismatch, or a failed handshake.
    Unavailable,
    /// Crash, timeout, protocol violation or a cap.
    Failed,
}

/// A failure of the provider itself. A failed target operation is not one:
/// the provider answered, and the session goes on.
#[derive(Debug, Clone)]
pub struct ProviderError {
    /// The provider's id, or the manifest selector when none was read.
    pub provider: String,
    pub class: ErrorClass,
    /// A protocol error code (RFC 0001 section 5.6).
    pub code: String,
    pub message: String,
    /// The last bytes the provider wrote to stderr, when it was running.
    pub stderr_tail: String,
}

impl ProviderError {
    pub(crate) fn unavailable(
        provider: impl Into<String>,
        code: &str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            provider: provider.into(),
            class: ErrorClass::Unavailable,
            code: code.into(),
            message: message.into(),
            stderr_tail: String::new(),
        }
    }
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match self.class {
            ErrorClass::Unavailable => "is unavailable",
            ErrorClass::Failed => "failed",
        };
        write!(
            f,
            "provider `{}` {state} ({}): {}",
            self.provider, self.code, self.message
        )?;
        if !self.stderr_tail.is_empty() {
            write!(f, "; its stderr ends: {}", self.stderr_tail.trim_end())?;
        }
        Ok(())
    }
}

impl std::error::Error for ProviderError {}
