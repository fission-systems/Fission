//! Stable binding identity and register-origin provenance table (BA-02).
//!
//! Tracks hardware register provenance by opaque [`BindingId`] rather than
//! keying origins directly on mutable surface variable names. Renaming a
//! binding updates only the name index, leaving its [`BindingId`] and
//! [`RegisterOrigin`] intact.

use rustc_hash::FxHashMap;
use std::collections::HashMap;

/// Stable per-function identifier for a recovered binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BindingId(pub u32);

/// Hardware register location `(offset, size)` that produced a binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RegisterOrigin {
    pub offset: u64,
    pub size: u32,
}

impl RegisterOrigin {
    pub const fn new(offset: u64, size: u32) -> Self {
        Self { offset, size }
    }

    pub const fn as_tuple(self) -> (u64, u32) {
        (self.offset, self.size)
    }
}

impl From<(u64, u32)> for RegisterOrigin {
    fn from((offset, size): (u64, u32)) -> Self {
        Self { offset, size }
    }
}

/// Name-decoupled provenance map owned per function/lowering context.
///
/// Replaces bare `HashMap<String, (u64, u32)>` tables so variable renames
/// preserve provenance and speculative forks merge cleanly without global or
/// thread-local state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProvenanceMap {
    next_id: u32,
    by_id: FxHashMap<BindingId, RegisterOrigin>,
    name_to_id: FxHashMap<String, BindingId>,
}

impl ProvenanceMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn clear(&mut self) {
        self.by_id.clear();
        self.name_to_id.clear();
        self.next_id = 0;
    }

    /// Record `origin` for `name` if it has no provenance yet, returning its
    /// stable [`BindingId`]. Preserves the first recorded origin, matching the
    /// existing `entry().or_insert()` provenance contract.
    pub fn record_register(&mut self, name: &str, origin: RegisterOrigin) -> BindingId {
        if let Some(&id) = self.name_to_id.get(name) {
            return id;
        }
        let id = self.alloc_id();
        self.by_id.insert(id, origin);
        self.name_to_id.insert(name.to_string(), id);
        id
    }

    /// Resolve the stable [`BindingId`] currently associated with `name`.
    pub fn id_of(&self, name: &str) -> Option<BindingId> {
        self.name_to_id.get(name).copied()
    }

    /// Resolve register provenance by stable [`BindingId`].
    pub fn origin_by_id(&self, id: BindingId) -> Option<RegisterOrigin> {
        self.by_id.get(&id).copied()
    }

    /// Resolve register provenance by the binding's current name.
    pub fn origin_of(&self, name: &str) -> Option<RegisterOrigin> {
        self.id_of(name).and_then(|id| self.origin_by_id(id))
    }

    /// Rebind provenance from `old` to `new` while keeping the same
    /// [`BindingId`] and [`RegisterOrigin`]. Returns `None` if `old` has no
    /// entry or if `new` already names a different tracked binding (leaving
    /// existing provenance untouched).
    pub fn rename(&mut self, old: &str, new: &str) -> Option<BindingId> {
        if old == new {
            return self.id_of(old);
        }
        if self.name_to_id.contains_key(new) {
            return None;
        }
        let id = self.name_to_id.remove(old)?;
        self.name_to_id.insert(new.to_string(), id);
        Some(id)
    }

    /// Merge entries from an accepted speculative fork without overwriting
    /// names already recorded in `self`.
    pub fn merge_from(&mut self, other: &Self) {
        for (name, &other_id) in &other.name_to_id {
            if self.name_to_id.contains_key(name) {
                continue;
            }
            if let Some(&origin) = other.by_id.get(&other_id) {
                self.record_register(name, origin);
            }
        }
    }

    /// Compatibility projection to the legacy name-keyed `(offset, size)` map.
    pub fn to_name_map(&self) -> HashMap<String, (u64, u32), rustc_hash::FxBuildHasher> {
        let mut out = HashMap::with_capacity_and_hasher(self.name_to_id.len(), Default::default());
        for (name, &id) in &self.name_to_id {
            if let Some(&origin) = self.by_id.get(&id) {
                out.insert(name.clone(), origin.as_tuple());
            }
        }
        out
    }

    fn alloc_id(&mut self) -> BindingId {
        let id = BindingId(self.next_id);
        self.next_id = self
            .next_id
            .checked_add(1)
            .expect("BindingId space exhausted");
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_is_idempotent_and_preserves_first_origin() {
        let mut map = ProvenanceMap::new();
        let id1 = map.record_register("uVar1", RegisterOrigin::new(0x10, 8));
        let id2 = map.record_register("uVar1", RegisterOrigin::new(0x20, 4));
        assert_eq!(id1, id2);
        assert_eq!(map.len(), 1);
        assert_eq!(map.origin_of("uVar1"), Some(RegisterOrigin::new(0x10, 8)));
        assert_eq!(map.origin_by_id(id1), Some(RegisterOrigin::new(0x10, 8)));
    }

    #[test]
    fn rename_preserves_binding_id_and_origin() {
        let mut map = ProvenanceMap::new();
        let id = map.record_register("uVar1", RegisterOrigin::new(0x38, 4));
        let renamed_id = map.rename("uVar1", "count");
        assert_eq!(renamed_id, Some(id));
        assert_eq!(map.id_of("uVar1"), None);
        assert_eq!(map.origin_of("uVar1"), None);
        assert_eq!(map.id_of("count"), Some(id));
        assert_eq!(map.origin_of("count"), Some(RegisterOrigin::new(0x38, 4)));
    }

    #[test]
    fn rename_refuses_to_clobber_existing_tracked_binding() {
        let mut map = ProvenanceMap::new();
        let id_a = map.record_register("a", RegisterOrigin::new(0x00, 8));
        let id_b = map.record_register("b", RegisterOrigin::new(0x08, 8));
        assert_eq!(map.rename("a", "b"), None);
        assert_eq!(map.id_of("a"), Some(id_a));
        assert_eq!(map.id_of("b"), Some(id_b));
        assert_eq!(map.origin_of("b"), Some(RegisterOrigin::new(0x08, 8)));
    }

    #[test]
    fn merge_from_keeps_parent_entries_and_adds_new_fork_entries() {
        let mut parent = ProvenanceMap::new();
        parent.record_register("parent_var", RegisterOrigin::new(0x10, 8));

        let mut fork = parent.clone();
        fork.record_register("parent_var", RegisterOrigin::new(0x99, 1));
        fork.record_register("fork_var", RegisterOrigin::new(0x40, 4));

        parent.merge_from(&fork);
        assert_eq!(
            parent.origin_of("parent_var"),
            Some(RegisterOrigin::new(0x10, 8))
        );
        assert_eq!(
            parent.origin_of("fork_var"),
            Some(RegisterOrigin::new(0x40, 4))
        );

        let legacy = parent.to_name_map();
        assert_eq!(legacy.get("parent_var"), Some(&(0x10, 8)));
        assert_eq!(legacy.get("fork_var"), Some(&(0x40, 4)));
    }
}
