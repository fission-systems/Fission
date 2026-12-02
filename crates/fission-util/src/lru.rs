//! A bounded least-recently-used cache.
//!
//! Entries live in a slab (`Vec`) linked into a doubly linked list ordered
//! from most to least recently used; a `HashMap` maps each key to its slot.
//! [`LruCache::get`] and [`LruCache::put`] are O(1) and both count as a use.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;
use std::num::NonZeroUsize;

const NIL: usize = usize::MAX;

struct Node<K, V> {
    key: K,
    value: V,
    prev: usize,
    next: usize,
}

pub struct LruCache<K, V> {
    map: HashMap<K, usize>,
    nodes: Vec<Node<K, V>>,
    /// Most recently used.
    head: usize,
    /// Least recently used.
    tail: usize,
    cap: NonZeroUsize,
}

impl<K, V> LruCache<K, V> {
    pub fn cap(&self) -> NonZeroUsize {
        self.cap
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.nodes.clear();
        self.head = NIL;
        self.tail = NIL;
    }
}

impl<K: Hash + Eq + Clone, V> LruCache<K, V> {
    /// An empty cache holding at most `cap` entries.
    pub fn new(cap: NonZeroUsize) -> Self {
        Self {
            map: HashMap::new(),
            nodes: Vec::new(),
            head: NIL,
            tail: NIL,
            cap,
        }
    }

    pub fn contains<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.map.contains_key(key)
    }

    /// The value for `key`, marking it most recently used.
    pub fn get<Q>(&mut self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let i = *self.map.get(key)?;
        self.move_to_front(i);
        Some(&self.nodes[i].value)
    }

    /// The value for `key` without changing its recency.
    pub fn peek<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.map.get(key).map(|&i| &self.nodes[i].value)
    }

    /// Insert or replace `key`, marking it most recently used. Returns the
    /// previous value for the same key. When a new key does not fit, the
    /// least recently used entry is evicted first.
    pub fn put(&mut self, key: K, value: V) -> Option<V> {
        if let Some(&i) = self.map.get(&key) {
            self.move_to_front(i);
            return Some(std::mem::replace(&mut self.nodes[i].value, value));
        }
        if self.nodes.len() == self.cap.get() {
            self.evict_lru();
        }
        let i = self.nodes.len();
        self.nodes.push(Node {
            key: key.clone(),
            value,
            prev: NIL,
            next: NIL,
        });
        self.map.insert(key, i);
        self.link_front(i);
        None
    }

    fn evict_lru(&mut self) {
        let victim = self.tail;
        debug_assert_ne!(victim, NIL);
        self.unlink(victim);
        self.map.remove(&self.nodes[victim].key);
        // Fill the hole with the last slot so the slab stays dense.
        let last = self.nodes.len() - 1;
        if victim != last {
            self.nodes.swap(victim, last);
            let (prev, next) = (self.nodes[victim].prev, self.nodes[victim].next);
            if prev == NIL {
                self.head = victim;
            } else {
                self.nodes[prev].next = victim;
            }
            if next == NIL {
                self.tail = victim;
            } else {
                self.nodes[next].prev = victim;
            }
            *self
                .map
                .get_mut(&self.nodes[victim].key)
                .expect("moved key is mapped") = victim;
        }
        self.nodes.pop();
    }

    fn unlink(&mut self, i: usize) {
        let (prev, next) = (self.nodes[i].prev, self.nodes[i].next);
        if prev == NIL {
            self.head = next;
        } else {
            self.nodes[prev].next = next;
        }
        if next == NIL {
            self.tail = prev;
        } else {
            self.nodes[next].prev = prev;
        }
        self.nodes[i].prev = NIL;
        self.nodes[i].next = NIL;
    }

    fn link_front(&mut self, i: usize) {
        self.nodes[i].prev = NIL;
        self.nodes[i].next = self.head;
        if self.head != NIL {
            self.nodes[self.head].prev = i;
        }
        self.head = i;
        if self.tail == NIL {
            self.tail = i;
        }
    }

    fn move_to_front(&mut self, i: usize) {
        if self.head != i {
            self.unlink(i);
            self.link_front(i);
        }
    }

    /// Keys from most to least recently used (for tests and debugging).
    pub fn keys_by_recency(&self) -> Vec<&K> {
        let mut out = Vec::with_capacity(self.nodes.len());
        let mut i = self.head;
        while i != NIL {
            out.push(&self.nodes[i].key);
            i = self.nodes[i].next;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cache(cap: usize) -> LruCache<u32, String> {
        LruCache::new(NonZeroUsize::new(cap).unwrap())
    }

    #[test]
    fn evicts_the_least_recently_used() {
        let mut c = cache(2);
        assert_eq!(c.put(1, "a".into()), None);
        assert_eq!(c.put(2, "b".into()), None);
        assert_eq!(c.get(&1).map(String::as_str), Some("a")); // 1 is now newest
        c.put(3, "c".into()); // evicts 2
        assert!(c.contains(&1) && c.contains(&3) && !c.contains(&2));
        assert_eq!(c.len(), 2);
        assert_eq!(c.keys_by_recency(), vec![&3, &1]);
    }

    #[test]
    fn put_on_an_existing_key_replaces_and_promotes() {
        let mut c = cache(2);
        c.put(1, "a".into());
        c.put(2, "b".into());
        assert_eq!(c.put(1, "A".into()).as_deref(), Some("a"));
        c.put(3, "c".into()); // evicts 2, not 1
        assert_eq!(c.peek(&1).map(String::as_str), Some("A"));
        assert!(!c.contains(&2));
    }

    #[test]
    fn peek_does_not_promote() {
        let mut c = cache(2);
        c.put(1, "a".into());
        c.put(2, "b".into());
        assert!(c.peek(&1).is_some());
        c.put(3, "c".into()); // 1 is still the oldest
        assert!(!c.contains(&1));
    }

    #[test]
    fn clear_empties_and_capacity_one_works() {
        let mut c = cache(1);
        c.put(1, "a".into());
        c.put(2, "b".into());
        assert_eq!(c.keys_by_recency(), vec![&2]);
        c.clear();
        assert!(c.is_empty());
        assert_eq!(c.get(&2), None);
        c.put(5, "e".into());
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn borrowed_lookup_with_string_keys() {
        let mut c: LruCache<String, u32> = LruCache::new(NonZeroUsize::new(4).unwrap());
        c.put("x".to_string(), 1);
        assert_eq!(c.get("x"), Some(&1));
    }

    /// Against a plain reference model: a Vec ordered newest-first.
    #[test]
    fn matches_a_reference_model_over_a_random_workload() {
        let mut s = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for cap in [1usize, 2, 3, 7, 16] {
            let mut c: LruCache<u8, u64> = LruCache::new(NonZeroUsize::new(cap).unwrap());
            let mut model: Vec<(u8, u64)> = Vec::new();
            for step in 0..20_000u64 {
                let key = (next() % 24) as u8;
                if next() % 3 == 0 {
                    let got = c.get(&key).copied();
                    let pos = model.iter().position(|(k, _)| *k == key);
                    let want = pos.map(|p| {
                        let e = model.remove(p);
                        model.insert(0, e);
                        e.1
                    });
                    assert_eq!(got, want, "cap {cap} step {step} get {key}");
                } else {
                    let got = c.put(key, step);
                    let want = match model.iter().position(|(k, _)| *k == key) {
                        Some(p) => {
                            let old = model.remove(p).1;
                            model.insert(0, (key, step));
                            Some(old)
                        }
                        None => {
                            if model.len() == cap {
                                model.pop();
                            }
                            model.insert(0, (key, step));
                            None
                        }
                    };
                    assert_eq!(got, want, "cap {cap} step {step} put {key}");
                }
                let order: Vec<u8> = c.keys_by_recency().into_iter().copied().collect();
                let want: Vec<u8> = model.iter().map(|(k, _)| *k).collect();
                assert_eq!(order, want, "cap {cap} step {step}");
            }
        }
    }
}
