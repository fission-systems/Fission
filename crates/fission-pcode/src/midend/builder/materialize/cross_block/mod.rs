//! Cross-block merge-binding analysis, split by concern (paths, proofs, synthesis).

use super::contracts::*;
use super::*;
use fission_midend_core::ir::{NirPhiNode, SsaUseSite, SsaValueDefinition, SsaValueId};
use std::collections::BTreeSet;

mod halved_join;
mod missing_merge_proofs;
mod missing_pred_proofs;
mod paths;
mod restart_proof;
mod synthesize;
#[cfg(test)]
mod tests;

pub(in crate::midend::builder) use self::paths::ForwardDistances;
