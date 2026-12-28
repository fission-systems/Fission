//! Evidence that a builder's scalar SSA was validated.
//!
//! The validation itself is `fission-midend-ssa`'s (ADR 0035). What a builder
//! may conclude from having run it once is the builder's, so it lives here.
use super::PreviewBuilder;
use super::scalar_ssa::{ScalarSsaValidationError, validate_scalar_ssa_with_context};

/// Evidence that a builder's scalar SSA passed
/// [`validate_scalar_ssa_with_context`] against the CFG it was built on.
///
/// Only [`PreviewBuilder::checked_scalar_ssa`] makes one. Everything that
/// check reads (the p-code, the heritage edges, the SSA, the options and the
/// type context) is fixed for a builder's lifetime, so a later step of the
/// same lowering that is handed this has nothing left to check.
#[derive(Debug, Clone, Copy)]
pub(super) struct ScalarSsaChecked(());

impl<'a> PreviewBuilder<'a> {
    /// Check this builder's scalar SSA against the CFG it was built on.
    pub(super) fn checked_scalar_ssa(&self) -> Result<ScalarSsaChecked, ScalarSsaValidationError> {
        validate_scalar_ssa_with_context(
            self.pcode,
            &self.analysis.heritage_successors,
            &self.analysis.heritage_predecessors,
            &self.scalar_ssa,
            self.options,
            self.type_context,
        )?;
        Ok(ScalarSsaChecked(()))
    }
}
