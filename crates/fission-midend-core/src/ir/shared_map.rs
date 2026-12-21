//! A map that is shared until somebody writes to it.

use std::collections::HashMap;
use std::hash::Hash;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;

/// A `HashMap` whose clone is a reference-count increment.
///
/// The per-binary tables in [`super::NirRenderOptions`] hold one entry per
/// symbol, and the options are copied for every function, callee preview and
/// normalize context. Those copies only read the tables, so they share one
/// allocation; the first write through a shared handle copies the map for
/// that handle alone, which is what a plain `HashMap` clone did up front.
///
/// Reads and writes go through `Deref`/`DerefMut`, so a `SharedMap` is used
/// like the map it wraps. It serializes as that map.
pub struct SharedMap<K, V>(Arc<HashMap<K, V>>);

impl<K, V> SharedMap<K, V> {
    pub fn new() -> Self {
        Self(Arc::new(HashMap::new()))
    }

    /// Whether `self` and `other` are the same allocation, which implies
    /// equal content. Derived tables are cached under this identity.
    pub fn shares_storage_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// A handle that keeps the table alive without owning its content, for a
    /// cache entry that must not outlive the table it was derived from.
    pub fn downgrade(&self) -> std::sync::Weak<HashMap<K, V>> {
        Arc::downgrade(&self.0)
    }

    /// Whether `weak` was taken from this table.
    pub fn is_storage_of(&self, weak: &std::sync::Weak<HashMap<K, V>>) -> bool {
        std::ptr::eq(Arc::as_ptr(&self.0), weak.as_ptr())
    }

    /// Where the table is allocated: an identity while a handle to it lives.
    pub fn storage_address(&self) -> usize {
        Arc::as_ptr(&self.0) as usize
    }
}

impl<K: Clone, V: Clone> SharedMap<K, V> {
    /// The map itself, copied only when another handle still shares it.
    pub fn into_map(self) -> HashMap<K, V> {
        Arc::try_unwrap(self.0).unwrap_or_else(|shared| (*shared).clone())
    }
}

impl<K, V> Clone for SharedMap<K, V> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<K, V> Default for SharedMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> Deref for SharedMap<K, V> {
    type Target = HashMap<K, V>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<K: Clone, V: Clone> DerefMut for SharedMap<K, V> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        Arc::make_mut(&mut self.0)
    }
}

impl<K, V> From<HashMap<K, V>> for SharedMap<K, V> {
    fn from(map: HashMap<K, V>) -> Self {
        Self(Arc::new(map))
    }
}

impl<K: Eq + Hash, V, const N: usize> From<[(K, V); N]> for SharedMap<K, V> {
    fn from(entries: [(K, V); N]) -> Self {
        Self(Arc::new(HashMap::from(entries)))
    }
}

impl<K: Eq + Hash, V> FromIterator<(K, V)> for SharedMap<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        Self(Arc::new(iter.into_iter().collect()))
    }
}

impl<'m, K, V> IntoIterator for &'m SharedMap<K, V> {
    type Item = (&'m K, &'m V);
    type IntoIter = std::collections::hash_map::Iter<'m, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<K: Clone, V: Clone> IntoIterator for SharedMap<K, V> {
    type Item = (K, V);
    type IntoIter = std::collections::hash_map::IntoIter<K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.into_map().into_iter()
    }
}

impl<K: Eq + Hash, V: PartialEq> PartialEq for SharedMap<K, V> {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || *self.0 == *other.0
    }
}

impl<K: Eq + Hash, V: Eq> Eq for SharedMap<K, V> {}

impl<K: Eq + Hash, V: PartialEq> PartialEq<HashMap<K, V>> for SharedMap<K, V> {
    fn eq(&self, other: &HashMap<K, V>) -> bool {
        *self.0 == *other
    }
}

impl<K: std::fmt::Debug, V: std::fmt::Debug> std::fmt::Debug for SharedMap<K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl<K: serde::Serialize, V: serde::Serialize> serde::Serialize for SharedMap<K, V> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, K, V> serde::Deserialize<'de> for SharedMap<K, V>
where
    K: serde::Deserialize<'de> + Eq + Hash,
    V: serde::Deserialize<'de>,
{
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        HashMap::deserialize(deserializer).map(Self::from)
    }
}

#[cfg(test)]
mod tests {
    use super::SharedMap;
    use std::collections::HashMap;

    fn table() -> SharedMap<u64, String> {
        [
            (0x4000, "first".to_string()),
            (0x4008, "second".to_string()),
        ]
        .into_iter()
        .collect()
    }

    /// A clone is the same allocation, not a second copy of every entry.
    #[test]
    fn a_clone_shares_the_table() {
        let original = table();
        let copy = original.clone();
        assert!(copy.shares_storage_with(&original));
        assert_eq!(copy, original);
    }

    /// A write reaches only the handle it was made through.
    #[test]
    fn a_write_through_a_shared_handle_leaves_the_others_alone() {
        let original = table();
        let mut copy = original.clone();
        copy.insert(0x4010, "third".to_string());

        assert!(!copy.shares_storage_with(&original));
        assert_eq!(original.len(), 2);
        assert_eq!(copy.len(), 3);
        assert_eq!(original.get(&0x4010), None);
    }

    /// A handle nobody else shares is written in place.
    #[test]
    fn a_write_through_the_only_handle_keeps_its_table() {
        let mut only = table();
        let before = only.storage_address();
        only.insert(0x4010, "third".to_string());
        assert_eq!(only.storage_address(), before);
    }

    /// A table something holds weakly moves when it is written to, so a
    /// value derived from the old content can never be found under the new.
    #[test]
    fn a_write_to_a_weakly_held_table_moves_it() {
        let mut held = table();
        let before = held.downgrade();
        assert!(held.is_storage_of(&before));
        held.insert(0x4010, "third".to_string());
        assert!(!held.is_storage_of(&before));
        assert_eq!(before.strong_count(), 0);
    }

    /// The wire form is the map's: a reader of the JSON sees no wrapper.
    #[test]
    fn it_serializes_as_the_map_it_wraps() {
        let shared = table();
        let plain: HashMap<u64, String> = shared.iter().map(|(k, v)| (*k, v.clone())).collect();
        assert_eq!(
            serde_json::to_value(&shared).expect("shared map serializes"),
            serde_json::to_value(&plain).expect("plain map serializes"),
        );
        let back: SharedMap<u64, String> =
            serde_json::from_value(serde_json::to_value(&plain).expect("plain map serializes"))
                .expect("shared map deserializes");
        assert_eq!(back, shared);
        assert_eq!(back, plain);
    }
}
