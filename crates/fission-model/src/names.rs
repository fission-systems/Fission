//! Which names a file has already used.

use std::collections::BTreeSet;

use fission_util::sha256::sha256;

/// The names seen, each kept as its SHA-256 so that a file of long names costs
/// no more memory than one of short names.
#[derive(Default)]
pub(crate) struct Names(BTreeSet<[u8; 32]>);

impl Names {
    /// Remember `name`. `false` when it was used before.
    pub(crate) fn insert(&mut self, name: &[u8]) -> bool {
        self.0.insert(sha256(name))
    }
}
