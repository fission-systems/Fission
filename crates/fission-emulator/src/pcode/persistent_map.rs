//! A persistent (structurally shared) map keyed by guest addresses.
//!
//! The emulator snapshots and forks machine state constantly (TTD records,
//! `restore_from`, concolic exploration), and every snapshot clones the page
//! map of every address space. A plain `HashMap` would copy every page entry
//! on every clone; this map clones in O(1) and pays for a change only where it
//! is made.
//!
//! Layout: a power-of-two directory of buckets, the directory and each bucket
//! behind their own `Arc`. A clone shares the whole directory. The first write
//! through a clone copies the directory (one `Arc` bump per bucket); a write
//! to one entry then copies that one bucket (a handful of entries). Reads
//! never copy. Keys are placed with [`PcHasher`], as the maps this replaces
//! were: the keys are address-space ids and page bases, which a guest cannot
//! choose to collide any more than it chooses its own code layout.
//!
//! Safe Rust only, and no dependency: this replaced `im`, whose `sized-chunks`
//! is flagged unsound upstream with no fixed version.
//!
//! Iteration order is deterministic for a given history of operations but is
//! not canonical. Serialization is: entries are written in key order, so equal
//! maps encode to equal bytes however they were built. The wire format is a
//! plain serde map, the one `im` wrote, so older snapshots still decode.

use crate::block_cache::PcHasher;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::hash::Hasher;
use std::sync::Arc;

/// Buckets a map starts with once it holds anything.
const MIN_BUCKETS: usize = 4;
/// Entries per bucket, on average, above which the directory doubles.
const MAX_LOAD: usize = 4;

type Bucket<V> = Arc<Vec<(u64, V)>>;
type Slot<V> = Option<Bucket<V>>;

pub struct PersistentMap<V> {
    /// Empty (no allocation) until the first insert, then a power of two long.
    dir: Arc<Vec<Slot<V>>>,
    len: usize,
}

impl<V> Default for PersistentMap<V> {
    fn default() -> Self {
        Self {
            dir: Arc::new(Vec::new()),
            len: 0,
        }
    }
}

/// O(1): shares the directory.
impl<V> Clone for PersistentMap<V> {
    fn clone(&self) -> Self {
        Self {
            dir: Arc::clone(&self.dir),
            len: self.len,
        }
    }
}

#[inline]
fn slot_index(key: u64, buckets: usize) -> usize {
    let mut hasher = PcHasher::default();
    hasher.write_u64(key);
    (hasher.finish() as usize) & (buckets - 1)
}

impl<V> PersistentMap<V> {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn get(&self, key: &u64) -> Option<&V> {
        if self.len == 0 {
            return None;
        }
        let bucket = self.dir[slot_index(*key, self.dir.len())].as_ref()?;
        bucket.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn contains_key(&self, key: &u64) -> bool {
        self.get(key).is_some()
    }

    pub fn iter(&self) -> Iter<'_, V> {
        Iter {
            slots: self.dir.iter(),
            current: [].iter(),
            left: self.len,
        }
    }

    pub fn keys(&self) -> impl Iterator<Item = &u64> {
        self.iter().map(|(k, _)| k)
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.iter().map(|(_, v)| v)
    }
}

impl<V: Clone> PersistentMap<V> {
    /// Unshare the directory (if it is shared) and return it.
    fn dir_mut(&mut self) -> &mut Vec<Slot<V>> {
        Arc::make_mut(&mut self.dir)
    }

    pub fn get_mut(&mut self, key: &u64) -> Option<&mut V> {
        if self.len == 0 {
            return None;
        }
        let at = slot_index(*key, self.dir.len());
        let pos = self.dir[at].as_ref()?.iter().position(|(k, _)| k == key)?;
        let bucket = self.dir_mut()[at].as_mut().expect("bucket present");
        Some(&mut Arc::make_mut(bucket)[pos].1)
    }

    /// The value for `key`, inserting `make()` first when there is none: one
    /// lookup for the access every register and memory write goes through.
    pub fn get_or_insert_with(&mut self, key: u64, make: impl FnOnce() -> V) -> &mut V {
        if self.len != 0 {
            let at = slot_index(key, self.dir.len());
            let found = self.dir[at]
                .as_ref()
                .and_then(|bucket| bucket.iter().position(|(k, _)| *k == key));
            if let Some(pos) = found {
                let bucket = self.dir_mut()[at].as_mut().expect("bucket present");
                return &mut Arc::make_mut(bucket)[pos].1;
            }
        }
        let (at, pos) = self.push_new(key, make());
        let bucket = self.dir_mut()[at].as_mut().expect("bucket present");
        &mut Arc::make_mut(bucket)[pos].1
    }

    /// Insert or replace; returns the value it replaced.
    pub fn insert(&mut self, key: u64, value: V) -> Option<V> {
        if let Some(slot) = self.get_mut(&key) {
            return Some(std::mem::replace(slot, value));
        }
        self.push_new(key, value);
        None
    }

    /// Add an entry known to be absent, growing the directory first when it
    /// is full. Returns where it landed.
    fn push_new(&mut self, key: u64, value: V) -> (usize, usize) {
        if self.dir.is_empty() {
            self.dir = Arc::new(vec![None; MIN_BUCKETS]);
        } else if self.len + 1 > self.dir.len() * MAX_LOAD {
            self.rehash(self.dir.len() * 2);
        }
        let at = slot_index(key, self.dir.len());
        self.len += 1;
        let slot = &mut self.dir_mut()[at];
        let bucket = Arc::make_mut(slot.get_or_insert_with(|| Arc::new(Vec::new())));
        bucket.push((key, value));
        (at, bucket.len() - 1)
    }

    pub fn remove(&mut self, key: &u64) -> Option<V> {
        if self.len == 0 {
            return None;
        }
        let at = slot_index(*key, self.dir.len());
        let pos = self.dir[at].as_ref()?.iter().position(|(k, _)| k == key)?;
        let slot = &mut self.dir_mut()[at];
        let bucket = Arc::make_mut(slot.as_mut().expect("bucket present"));
        let (_, value) = bucket.swap_remove(pos);
        if bucket.is_empty() {
            *slot = None;
        }
        self.len -= 1;
        if self.len == 0 {
            // Give the directory back: an emptied map is a fresh one.
            *self = Self::default();
        } else if self.dir.len() > MIN_BUCKETS && self.len * MAX_LOAD < self.dir.len() {
            // Well under a quarter of an average bucket per slot: halve.
            self.rehash(self.dir.len() / 2);
        }
        Some(value)
    }

    /// Redistribute every entry over `buckets` buckets. Entries move out of
    /// buckets no clone shares and are cloned out of those some clone does.
    fn rehash(&mut self, buckets: usize) {
        debug_assert!(buckets.is_power_of_two());
        let old = std::mem::replace(&mut self.dir, Arc::new(vec![None; buckets]));
        let old = Arc::try_unwrap(old).unwrap_or_else(|shared| (*shared).clone());
        let dir = Arc::get_mut(&mut self.dir).expect("directory just made");
        for bucket in old.into_iter().flatten() {
            let entries = Arc::try_unwrap(bucket).unwrap_or_else(|shared| (*shared).clone());
            for (key, value) in entries {
                let at = slot_index(key, buckets);
                let target = dir[at].get_or_insert_with(|| Arc::new(Vec::new()));
                Arc::get_mut(target)
                    .expect("bucket just made")
                    .push((key, value));
            }
        }
    }
}

pub struct Iter<'a, V> {
    slots: std::slice::Iter<'a, Slot<V>>,
    current: std::slice::Iter<'a, (u64, V)>,
    left: usize,
}

impl<'a, V> Iterator for Iter<'a, V> {
    type Item = (&'a u64, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some((k, v)) = self.current.next() {
                self.left -= 1;
                return Some((k, v));
            }
            self.current = self
                .slots
                .next()?
                .as_deref()
                .map_or([].iter(), |b| b.iter());
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.left, Some(self.left))
    }
}

impl<V> ExactSizeIterator for Iter<'_, V> {}

impl<'a, V> IntoIterator for &'a PersistentMap<V> {
    type Item = (&'a u64, &'a V);
    type IntoIter = Iter<'a, V>;
    fn into_iter(self) -> Iter<'a, V> {
        self.iter()
    }
}

impl<V: Serialize> Serialize for PersistentMap<V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Key order, so equal maps encode to equal bytes.
        let mut entries: Vec<(&u64, &V)> = self.iter().collect();
        entries.sort_unstable_by_key(|(k, _)| **k);
        serializer.collect_map(entries)
    }
}

/// Never trusts the encoded length for allocation.
///
/// A deserializer that sizes a `Vec` from the length in the (untrusted) stream
/// aborts or panics on a crafted length before reading a single entry. Entries
/// are inserted one at a time here and `size_hint` is ignored, so a map costs
/// what the bytes actually present cost; the caller's byte limit bounds that.
impl<'de, V: Deserialize<'de> + Clone> Deserialize<'de> for PersistentMap<V> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MapVisitor<V>(std::marker::PhantomData<V>);
        impl<'de, V: Deserialize<'de> + Clone> Visitor<'de> for MapVisitor<V> {
            type Value = PersistentMap<V>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a map")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut map = PersistentMap::default();
                while let Some((k, v)) = access.next_entry::<u64, V>()? {
                    map.insert(k, v);
                }
                Ok(map)
            }
        }
        deserializer.deserialize_map(MapVisitor(std::marker::PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// A tiny deterministic generator: no `rand` dependency.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    fn contents(map: &PersistentMap<u64>) -> HashMap<u64, u64> {
        let out: HashMap<u64, u64> = map.iter().map(|(k, v)| (*k, *v)).collect();
        assert_eq!(out.len(), map.len(), "iteration visits each entry once");
        assert_eq!(map.iter().len(), map.len(), "size_hint is exact");
        out
    }

    /// Random insert / overwrite / remove / get_mut / clone sequences against
    /// a `HashMap` per live clone. A clone must never see a later write to its
    /// source (or the reverse), and every read must agree with the reference.
    #[test]
    fn matches_a_hashmap_under_random_operations_and_clones() {
        for seed in 1..=8u64 {
            let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ seed.wrapping_mul(0x1234_5677));
            // (map, reference) pairs: index 0 is written to, the rest are
            // frozen clones that must keep their contents.
            let mut live = (PersistentMap::<u64>::default(), HashMap::<u64, u64>::new());
            let mut frozen: Vec<(PersistentMap<u64>, HashMap<u64, u64>)> = Vec::new();
            // Page-like keys, and a key space small enough to collide and
            // revisit, large enough to grow and shrink the directory.
            let key_space = if seed % 2 == 0 { 40 } else { 3000 };
            for step in 0..6000u64 {
                let key = (rng.next() % key_space) * 0x1000;
                match rng.next() % 10 {
                    0..=3 => {
                        let v = rng.next();
                        assert_eq!(live.0.insert(key, v), live.1.insert(key, v));
                    }
                    4..=5 => assert_eq!(live.0.remove(&key), live.1.remove(&key)),
                    6 => {
                        let v = rng.next();
                        let got = *live.0.get_or_insert_with(key, || v);
                        assert_eq!(got, *live.1.entry(key).or_insert(v));
                    }
                    7 => {
                        let v = rng.next();
                        match (live.0.get_mut(&key), live.1.get_mut(&key)) {
                            (Some(a), Some(b)) => {
                                *a = v;
                                *b = v;
                            }
                            (None, None) => {}
                            _ => panic!("get_mut disagrees about {key:#x}"),
                        }
                    }
                    8 => {
                        if frozen.len() < 6 {
                            frozen.push((live.0.clone(), live.1.clone()));
                        } else {
                            // Continue from an old clone, dropping the live one.
                            let i = (rng.next() as usize) % frozen.len();
                            live = (frozen[i].0.clone(), frozen[i].1.clone());
                        }
                    }
                    _ => {
                        assert_eq!(live.0.get(&key), live.1.get(&key));
                        assert_eq!(live.0.contains_key(&key), live.1.contains_key(&key));
                    }
                }
                assert_eq!(live.0.len(), live.1.len());
                if step % 211 == 0 {
                    assert_eq!(contents(&live.0), live.1, "seed {seed} step {step}");
                    for (map, reference) in &frozen {
                        assert_eq!(&contents(map), reference, "a clone changed: seed {seed}");
                    }
                }
            }
            assert_eq!(contents(&live.0), live.1);
            for (map, reference) in &frozen {
                assert_eq!(&contents(map), reference);
            }
        }
    }

    /// Growing and shrinking the directory keeps every entry reachable, and an
    /// emptied map is usable again.
    #[test]
    fn grows_shrinks_and_empties() {
        let mut map = PersistentMap::<u64>::default();
        for i in 0..2000u64 {
            map.insert(i * 0x1000, i);
        }
        assert_eq!(map.len(), 2000);
        assert!(map.dir.len() >= 2000 / MAX_LOAD);
        for i in 0..2000u64 {
            assert_eq!(map.get(&(i * 0x1000)), Some(&i));
        }
        for i in 0..2000u64 {
            assert_eq!(map.remove(&(i * 0x1000)), Some(i));
        }
        assert!(map.is_empty());
        assert!(map.dir.is_empty(), "an emptied map releases its directory");
        assert_eq!(map.get(&0), None);
        map.insert(7, 70);
        assert_eq!(map.get(&7), Some(&70));
    }

    /// A clone shares storage until written, and a write to either side
    /// leaves the other alone.
    #[test]
    fn clone_is_cheap_and_isolated() {
        let mut a = PersistentMap::<u64>::default();
        for i in 0..64u64 {
            a.insert(i, i);
        }
        let b = a.clone();
        assert!(Arc::ptr_eq(&a.dir, &b.dir), "a clone shares the directory");
        *a.get_mut(&5).unwrap() = 500;
        a.remove(&6);
        a.insert(1000, 1);
        assert!(!Arc::ptr_eq(&a.dir, &b.dir));
        assert_eq!(b.get(&5), Some(&5));
        assert_eq!(b.get(&6), Some(&6));
        assert_eq!(b.get(&1000), None);
        assert_eq!(b.len(), 64);
        assert_eq!(a.get(&5), Some(&500));
        assert_eq!(a.get(&6), None);
        assert_eq!(a.len(), 64);
    }

    /// Equal contents encode to equal bytes whatever order they were built in,
    /// and decode back to the same map.
    #[test]
    fn serialization_is_canonical_and_round_trips() {
        let mut a = PersistentMap::<u64>::default();
        let mut b = PersistentMap::<u64>::default();
        for i in 0..300u64 {
            a.insert(i * 0x1000, i);
        }
        for i in (0..300u64).rev() {
            b.insert(i * 0x1000, i);
        }
        for i in 300..500u64 {
            b.insert(i * 0x1000, i);
            b.remove(&(i * 0x1000));
        }
        let bytes_a = bincode::serialize(&a).unwrap();
        assert_eq!(bytes_a, bincode::serialize(&b).unwrap());
        let back: PersistentMap<u64> = bincode::deserialize(&bytes_a).unwrap();
        assert_eq!(contents(&back), contents(&a));
    }

    /// The length at the front of the stream is not trusted: a crafted one
    /// must fail as a decode error, not abort on allocation.
    #[test]
    fn a_crafted_length_is_an_error_not_an_allocation() {
        for declared in [u64::MAX, 1 << 63, 1 << 40] {
            let bytes = declared.to_le_bytes().to_vec();
            assert!(bincode::deserialize::<PersistentMap<u64>>(&bytes).is_err());
        }
        // A short stream with a modest lie also fails, having built only what
        // was present.
        let mut bytes = 5u64.to_le_bytes().to_vec();
        bytes.extend_from_slice(&1u64.to_le_bytes());
        bytes.extend_from_slice(&2u64.to_le_bytes());
        assert!(bincode::deserialize::<PersistentMap<u64>>(&bytes).is_err());
    }
}
