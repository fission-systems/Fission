//! Per-thread operand-metatype binding names shared between builder and type flow.
//!
//! Why this lives in substrate (`fission-midend-core`) rather than `fission-midend-normalize`:
//! builder (`fission-pcode`) seeds operand-metatype evidence during lowering and may also
//! discard/restore a speculative rebuild (`join_web`), while `type_flow` (`fission-midend-normalize`)
//! reads those names at `EvidenceStrength::Semantic` across fixed-point iterations.
//! Putting the channel in substrate keeps `builder -> normalize` free of owner-to-owner calls,
//! matching [`crate::wave_stats`].

use std::cell::RefCell;

pub type MetatypeNameSet = std::collections::HashSet<String, rustc_hash::FxBuildHasher>;

thread_local! {
    static OPERAND_METATYPE_NAMES: RefCell<MetatypeNameSet> =
        RefCell::new(MetatypeNameSet::default());
}

/// Record the names seeded from operand metatypes for the next normalization pass.
pub fn set_operand_metatype_names(names: MetatypeNameSet) {
    OPERAND_METATYPE_NAMES.with(|slot| *slot.borrow_mut() = names);
}

/// Snapshot the currently recorded names so a discarded rebuild can restore them.
pub fn snapshot_operand_metatype_names() -> MetatypeNameSet {
    OPERAND_METATYPE_NAMES.with(|slot| slot.borrow().clone())
}

/// Borrow the recorded names for read-only inspection without cloning.
pub fn with_operand_metatype_names<R>(f: impl FnOnce(&MetatypeNameSet) -> R) -> R {
    OPERAND_METATYPE_NAMES.with(|slot| {
        let borrowed = slot.borrow();
        f(&borrowed)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_snapshot_and_restore_roundtrip() {
        let saved = snapshot_operand_metatype_names();
        let mut names = MetatypeNameSet::default();
        names.insert("uVar1".to_string());
        set_operand_metatype_names(names);

        let snap = snapshot_operand_metatype_names();
        assert!(snap.contains("uVar1"));
        assert!(with_operand_metatype_names(|set| set.contains("uVar1")));

        set_operand_metatype_names(saved);
    }
}
