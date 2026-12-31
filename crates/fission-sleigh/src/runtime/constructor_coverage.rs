//! Constructor identities: what a decode selected, every constructor a
//! compiled frontend has, and a search for an encoding of each, so that spec
//! checks can be measured and run per constructor rather than per mnemonic.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{anyhow, Result};

use super::spine::compiled_table;
use super::RuntimeSleighFrontend;
use crate::compiler::{
    CompiledDisjointPattern, CompiledExecutableConstructor, CompiledFrontend, CompiledPatternBlock,
};

/// One SLEIGH constructor: its table (`instruction` for the root table) and
/// its index in that table's `constructors`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConstructorKey {
    pub table: String,
    pub index: usize,
}

/// The name of SLEIGH's root table.
pub const ROOT_TABLE: &str = "instruction";

impl ConstructorKey {
    /// The constructor this key names in `compiled`.
    pub fn resolve<'a>(
        &self,
        compiled: &'a CompiledFrontend,
    ) -> Option<&'a CompiledExecutableConstructor> {
        compiled
            .subtables
            .get(&self.table)
            .and_then(|t| t.constructors.get(self.index).ok().flatten())
            .map(|c| c.as_ref())
    }
}

/// Every constructor of `compiled`, in table-name then index order.
pub fn all_constructors(
    compiled: &CompiledFrontend,
) -> impl Iterator<Item = (ConstructorKey, &CompiledExecutableConstructor)> {
    compiled.subtables.iter().flat_map(|(name, table)| {
        table
            .constructors
            .iter()
            .enumerate()
            .filter_map(move |(index, c)| {
                let key = ConstructorKey {
                    table: name.clone(),
                    index,
                };
                c.ok().map(|c| (key, c.as_ref()))
            })
    })
}

/// Names the constructors a decode selects. Holds the compiled frontend,
/// whose `Arc`s its index is keyed by.
pub struct ConstructorTracer {
    compiled: Arc<CompiledFrontend>,
    index: compiled_table::ConstructorIndex,
}

impl ConstructorTracer {
    pub fn new(frontend: &RuntimeSleighFrontend) -> Result<Self> {
        let compiled = frontend
            .compiled
            .clone()
            .ok_or_else(|| anyhow!("missing compiled frontend for {}", frontend.entry.entry_id))?;
        let index = compiled_table::ConstructorIndex::new(&compiled);
        Ok(Self { compiled, index })
    }

    pub fn compiled(&self) -> &CompiledFrontend {
        &self.compiled
    }

    /// The constructors the decode of `bytes` at `address` selects under
    /// the frontend's default context, each with the byte offset of its
    /// pattern from the instruction start: the root constructor first, then
    /// any prefix wrapper it replaced, then each operand's subtable
    /// constructor, depth first. Also the instruction's length. Decode
    /// only: no p-code is emitted.
    pub fn trace(
        &self,
        bytes: &[u8],
        address: u64,
    ) -> Result<(Vec<(ConstructorKey, usize)>, usize)> {
        compiled_table::constructor_trace(&self.compiled, &self.index, bytes, address)
    }

    /// The decode of `bytes` at `address` under the default context, with its
    /// text, bound constructors, address operands and how far it read.
    pub fn witness(&self, bytes: &[u8], address: u64) -> Result<compiled_table::Witness> {
        compiled_table::witness(&self.compiled, &self.index, bytes, address)
    }
}

/// A search for one encoding per constructor, directed by each
/// constructor's own pattern.
///
/// Random bytes reach a constructor with probability 2^-(its constrained
/// bits), which leaves most of a large ISA unexercised. Instead, for each
/// constructor not yet reached, take bytes that already reach its table (for
/// the root table: a prefix the caller supplies, then random bytes), write the
/// constructor's own pattern bits over them at the table's offset, keep the
/// other bits random, and decode. Every constructor any decode selects is
/// recorded, so subtables fill in as root constructors are found.
///
/// Context bits are not bytes, so a constructor that needs a context value
/// (an operand-size or VEX field) is reached through the caller's prefixes;
/// a prefix that reached one constructor is tried first for the others with
/// the same context pattern.
///
/// Each constructor's search draws from its own random stream, derived from
/// the run seed, the pass, and the constructor's [`constructor_identity`]
/// (its table, display and patterns: not its index, not its source line). A
/// spec edit that adds or removes one constructor therefore leaves every
/// other constructor's draws as they were; only what the edited
/// constructor's own decodes reached can move.
pub struct DirectedSearch {
    tracer: ConstructorTracer,
    address: u64,
    max_len: usize,
    /// Constructor -> its leaf patterns, in [`pattern_hash`] order so that a
    /// draw does not depend on where the decision tree put them.
    patterns: BTreeMap<ConstructorKey, Vec<Arc<CompiledDisjointPattern>>>,
    /// Constructor -> [`constructor_identity`].
    identity: BTreeMap<ConstructorKey, u64>,
    found: BTreeMap<ConstructorKey, Vec<u8>>,
    /// Constructor -> the constructor whose search first reached it (`None`:
    /// an encoding the caller added).
    found_by: BTreeMap<ConstructorKey, Option<ConstructorKey>>,
    /// The constructor being searched for, while its search runs.
    searching: Option<ConstructorKey>,
    /// Table -> encodings that reach it and the table's offset in them.
    table_seeds: BTreeMap<String, Vec<(Vec<u8>, usize)>>,
    /// Context pattern -> prefixes that reached a constructor with it.
    prefix_memo: BTreeMap<String, Vec<Vec<u8>>>,
    seed: u64,
    /// The current constructor search's stream state.
    rng: u64,
    decodes: u64,
}

const SEEDS_PER_TABLE: usize = 32;

impl DirectedSearch {
    /// `max_len`: bytes per candidate (the longest instruction plus room).
    pub fn new(
        frontend: &RuntimeSleighFrontend,
        address: u64,
        max_len: usize,
        seed: u64,
    ) -> Result<Self> {
        let tracer = ConstructorTracer::new(frontend)?;
        let compiled = tracer.compiled();
        let mut patterns = BTreeMap::new();
        let mut identity = BTreeMap::new();
        for (name, table) in &compiled.subtables {
            for (index, mut pats) in compiled_table::leaf_patterns(table) {
                let key = ConstructorKey {
                    table: name.clone(),
                    index,
                };
                pats.sort_by_cached_key(|p| pattern_hash(p));
                let display = key.resolve(compiled).map_or("", |c| c.display.as_str());
                identity.insert(key.clone(), constructor_identity(name, display, &pats));
                patterns.insert(key, pats);
            }
        }
        Ok(Self {
            tracer,
            address,
            max_len,
            patterns,
            identity,
            found: BTreeMap::new(),
            found_by: BTreeMap::new(),
            searching: None,
            table_seeds: BTreeMap::new(),
            prefix_memo: BTreeMap::new(),
            seed,
            rng: 0,
            decodes: 0,
        })
    }

    /// Constructor -> the first encoding found for it (exactly the
    /// instruction's bytes).
    pub fn found(&self) -> &BTreeMap<ConstructorKey, Vec<u8>> {
        &self.found
    }

    /// Decodes run so far.
    pub fn decodes(&self) -> u64 {
        self.decodes
    }

    /// Constructors no decision-tree leaf can select: the decoder never
    /// returns them, whatever the bytes.
    pub fn unselectable(&self) -> BTreeSet<ConstructorKey> {
        all_constructors(self.tracer.compiled())
            .map(|(k, _)| k)
            .filter(|k| !self.patterns.contains_key(k))
            .collect()
    }

    /// Decode `bytes`, record every constructor it selects; returns them.
    pub fn add(&mut self, bytes: &[u8]) -> Vec<ConstructorKey> {
        self.decodes += 1;
        let Ok((trace, len)) = self.tracer.trace(bytes, self.address) else {
            return Vec::new();
        };
        if len == 0 || len > bytes.len() {
            return Vec::new();
        }
        let insn = &bytes[..len];
        let mut keys = Vec::with_capacity(trace.len());
        for (key, offset) in trace {
            if !self.found.contains_key(&key) {
                self.found.insert(key.clone(), insn.to_vec());
                self.found_by.insert(key.clone(), self.searching.clone());
                let seeds = self.table_seeds.entry(key.table.clone()).or_default();
                if seeds.len() < SEEDS_PER_TABLE {
                    seeds.push((bytes.to_vec(), offset));
                }
            }
            keys.push(key);
        }
        keys
    }

    /// Search for every constructor not yet found, `attempts` candidates
    /// each, for `rounds` passes (a pass reaches subtables the previous one
    /// opened). `prefix` draws the bytes before a root-table pattern.
    pub fn search(
        &mut self,
        prefix: &mut dyn FnMut(&mut dyn FnMut() -> u64) -> Vec<u8>,
        attempts: usize,
        rounds: usize,
    ) {
        for round in 0..rounds {
            let before = self.found.len();
            let missing: Vec<ConstructorKey> = self
                .patterns
                .keys()
                .filter(|k| !self.found.contains_key(*k))
                .cloned()
                .collect();
            for key in missing {
                if self.found.contains_key(&key) {
                    continue;
                }
                self.rng = stream_seed(self.seed, self.identity[&key], round as u64);
                self.searching = Some(key.clone());
                if key.table == ROOT_TABLE {
                    self.search_root(&key, prefix, attempts);
                } else {
                    self.search_subtable(&key, attempts);
                }
                self.searching = None;
            }
            if self.found.len() == before {
                break;
            }
        }
    }

    fn next(&mut self) -> u64 {
        self.rng = self.rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
        mix64(self.rng)
    }

    fn random_bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }

    fn pick_pattern(&mut self, key: &ConstructorKey) -> Option<CompiledDisjointPattern> {
        let n = self.patterns.get(key)?.len() as u64;
        let i = (self.next() % n.max(1)) as usize;
        let mut p = (*self.patterns.get(key)?.get(i)?.clone()).clone();
        while let CompiledDisjointPattern::Or(alts) = p {
            if alts.is_empty() {
                return None;
            }
            let j = (self.next() % alts.len() as u64) as usize;
            p = alts[j].clone();
        }
        Some(p)
    }

    fn search_root(
        &mut self,
        key: &ConstructorKey,
        prefix: &mut dyn FnMut(&mut dyn FnMut() -> u64) -> Vec<u8>,
        attempts: usize,
    ) {
        let Some(first) = self.pick_pattern(key) else {
            return;
        };
        let context_key = context_key(&first);
        let memo = self
            .prefix_memo
            .get(&context_key)
            .cloned()
            .unwrap_or_default();
        for attempt in 0..attempts {
            let Some(pattern) = self.pick_pattern(key) else {
                return;
            };
            let pre = if attempt < memo.len() {
                memo[memo.len() - 1 - attempt].clone()
            } else {
                let mut draw = || self.next();
                prefix(&mut draw)
            };
            if pre.len() >= self.max_len {
                continue;
            }
            let mut bytes = pre.clone();
            let tail = self.random_bytes(self.max_len - pre.len());
            bytes.extend_from_slice(&tail);
            if !overlay(&mut bytes, &pattern, pre.len()) {
                continue;
            }
            if self.add(&bytes).contains(key) {
                let memo = self.prefix_memo.entry(context_key).or_default();
                if !memo.contains(&pre) && memo.len() < 64 {
                    memo.push(pre);
                }
                return;
            }
        }
    }

    fn search_subtable(&mut self, key: &ConstructorKey, attempts: usize) {
        let Some(seeds) = self.table_seeds.get(&key.table).cloned() else {
            return;
        };
        if seeds.is_empty() {
            return;
        }
        for attempt in 0..attempts {
            let Some(pattern) = self.pick_pattern(key) else {
                return;
            };
            let (seed, offset) = &seeds[attempt % seeds.len()];
            let mut bytes = seed.clone();
            // Half the time, fresh bytes after the table's offset: an
            // operand's own fields (a displacement after ModRM) can follow.
            if self.next() & 1 == 0 {
                for b in bytes.iter_mut().skip(*offset) {
                    *b = self.next() as u8;
                }
            }
            if !overlay(&mut bytes, &pattern, *offset) {
                continue;
            }
            if self.add(&bytes).contains(key) {
                return;
            }
        }
    }
}

/// FNV-1a over `bytes`, continuing from `hash`.
fn fnv1a(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash
}

const FNV_OFFSET: u64 = 0xCBF2_9CE4_8422_2325;

/// The splitmix64 finalizer: spreads every input bit over the output.
fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// A hash of a pattern's structure (offsets, sizes, mask and value words),
/// stable across builds and hosts.
fn pattern_hash(pattern: &CompiledDisjointPattern) -> u64 {
    fn block(h: u64, tag: u8, b: &CompiledPatternBlock) -> u64 {
        let mut h = fnv1a(h, &[tag]);
        h = fnv1a(h, &b.offset.to_le_bytes());
        h = fnv1a(h, &b.nonzero_size.to_le_bytes());
        h = fnv1a(h, &(b.mask_words.len() as u64).to_le_bytes());
        for w in b.mask_words.iter().chain(&b.value_words) {
            h = fnv1a(h, &w.to_le_bytes());
        }
        h
    }
    fn walk(h: u64, p: &CompiledDisjointPattern) -> u64 {
        match p {
            CompiledDisjointPattern::Instruction(b) => block(h, 1, b),
            CompiledDisjointPattern::Context(b) => block(h, 2, b),
            CompiledDisjointPattern::Combine {
                context,
                instruction,
            } => block(block(h, 3, context), 4, instruction),
            CompiledDisjointPattern::Or(alts) => {
                let h = fnv1a(h, &[5]);
                let h = fnv1a(h, &(alts.len() as u64).to_le_bytes());
                alts.iter().fold(h, walk)
            }
        }
    }
    walk(FNV_OFFSET, pattern)
}

/// What names a constructor across spec edits: its table, its display
/// template and its patterns. Not its index, which every constructor removed
/// before it in the table shifts, and not its source line, which every edit
/// above it in the file shifts; an edit to the constructor's own pattern or
/// display is an edit to the constructor and may move its draws.
/// `patterns` must be in [`pattern_hash`] order.
fn constructor_identity(
    table: &str,
    display: &str,
    patterns: &[Arc<CompiledDisjointPattern>],
) -> u64 {
    let mut h = fnv1a(FNV_OFFSET, table.as_bytes());
    h = fnv1a(h, &[0]);
    h = fnv1a(h, display.as_bytes());
    h = fnv1a(h, &[0]);
    for p in patterns {
        h = fnv1a(h, &pattern_hash(p).to_le_bytes());
    }
    h
}

/// The start of one constructor's stream in one pass of the search.
fn stream_seed(seed: u64, identity: u64, round: u64) -> u64 {
    mix64(mix64(mix64(seed) ^ identity) ^ round)
}

/// The context half of a (non-`Or`) pattern, as a memo key.
fn context_key(pattern: &CompiledDisjointPattern) -> String {
    match pattern {
        CompiledDisjointPattern::Context(c)
        | CompiledDisjointPattern::Combine { context: c, .. } => {
            format!("{:?}{:?}", c.mask_words, c.value_words)
        }
        _ => String::new(),
    }
}

/// Write `pattern`'s instruction bits into `bytes` at `at`; false when it
/// does not fit or can never match.
fn overlay(bytes: &mut [u8], pattern: &CompiledDisjointPattern, at: usize) -> bool {
    match pattern {
        CompiledDisjointPattern::Instruction(block)
        | CompiledDisjointPattern::Combine {
            instruction: block, ..
        } => overlay_block(bytes, block, at),
        CompiledDisjointPattern::Context(_) => true,
        CompiledDisjointPattern::Or(_) => false,
    }
}

/// A SLEIGH pattern block: `nonzero_size` bytes from `offset`, packed four to
/// a word, most significant byte first (Ghidra `PatternBlock`); a negative
/// size is the always-false pattern.
fn overlay_block(bytes: &mut [u8], block: &CompiledPatternBlock, at: usize) -> bool {
    if block.nonzero_size < 0 || block.offset < 0 {
        return false;
    }
    let start = at + block.offset as usize;
    for k in 0..block.nonzero_size as usize {
        let shift = 24 - 8 * (k % 4) as u32;
        let mask = block
            .mask_words
            .get(k / 4)
            .map_or(0, |w| (w >> shift) as u8);
        let value = block
            .value_words
            .get(k / 4)
            .map_or(0, |w| (w >> shift) as u8);
        let Some(b) = bytes.get_mut(start + k) else {
            return false;
        };
        *b = (*b & !mask) | (value & mask);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const PC: u64 = 0x1000;
    /// `add x0, x1, x2`
    const ADD: [u8; 4] = [0x20, 0x00, 0x02, 0x8b];

    fn aarch64() -> RuntimeSleighFrontend {
        RuntimeSleighFrontend::new_for_language("AARCH64").expect("AARCH64 frontend")
    }

    #[test]
    fn trace_names_the_root_constructor_first() {
        let frontend = aarch64();
        let tracer = ConstructorTracer::new(&frontend).unwrap();
        let (keys, len) = tracer.trace(&ADD, PC).unwrap();
        assert_eq!(len, 4);
        let (root, offset) = &keys[0];
        assert_eq!((root.table.as_str(), *offset), (ROOT_TABLE, 0));
        let c = root.resolve(tracer.compiled()).expect("root key resolves");
        assert_eq!(c.mnemonic.trim().to_ascii_uppercase(), "ADD");
        // The operands are subtable constructors.
        assert!(keys[1..].iter().any(|(k, _)| k.table != ROOT_TABLE));
    }

    /// Every encoding the search keeps selects the constructor it is kept
    /// for, and the search reaches far more of the frontend than its seed.
    #[test]
    fn directed_search_keeps_encodings_that_select_their_constructor() {
        let frontend = aarch64();
        let mut search = DirectedSearch::new(&frontend, PC, 4, 1).unwrap();
        search.add(&ADD);
        let seeded = search.found().len();
        search.search(&mut |_next: &mut dyn FnMut() -> u64| Vec::new(), 16, 2);
        let found = search.found().clone();
        let tracer = ConstructorTracer::new(&frontend).unwrap();
        for (key, bytes) in &found {
            let (keys, len) = tracer.trace(bytes, PC).unwrap();
            assert_eq!(
                len,
                bytes.len(),
                "{key:?}: {bytes:02x?} is not one instruction"
            );
            assert!(
                keys.iter().any(|(k, _)| k == key),
                "{key:?} is not selected by its encoding {bytes:02x?}"
            );
        }
        let roots = |it: &mut dyn Iterator<Item = &ConstructorKey>| {
            it.filter(|k| k.table == ROOT_TABLE).count()
        };
        let all: Vec<ConstructorKey> = all_constructors(tracer.compiled())
            .map(|(k, _)| k)
            .collect();
        let (found_roots, all_roots) = (roots(&mut found.keys()), roots(&mut all.iter()));
        assert!(
            found_roots * 2 > all_roots && found.len() > 10 * seeded,
            "search reached {found_roots} of {all_roots} root constructors ({} in all from {seeded} seeded)",
            found.len()
        );
    }

    /// Run a short search over `frontend` without searching for `exclude`.
    fn short_search(
        frontend: &RuntimeSleighFrontend,
        exclude: Option<&ConstructorKey>,
    ) -> DirectedSearch {
        let mut search = DirectedSearch::new(frontend, PC, 4, 1).unwrap();
        if let Some(key) = exclude {
            search.patterns.remove(key);
        }
        search.add(&ADD);
        search.search(&mut |_next: &mut dyn FnMut() -> u64| Vec::new(), 16, 2);
        search
    }

    /// A spec edit that adds or removes one constructor must not move the
    /// encodings found for the others (#1872 removed one AArch64 system
    /// register and re-drew registers across the whole ISA). Two searches
    /// whose constructor sets differ by one root constructor that reached
    /// nothing but itself find the same encoding for every other
    /// constructor, byte for byte. With one stream threaded through every
    /// constructor in key order, dropping the first such constructor shifts
    /// every later draw.
    #[test]
    fn dropping_an_unrelated_constructor_leaves_every_other_encoding() {
        let frontend = aarch64();
        let full = short_search(&frontend, None);
        // The first root constructor its own search found that reached no
        // other constructor first: nothing else's encoding came from it.
        let reached_by = |x: &ConstructorKey| {
            full.found_by
                .iter()
                .filter(|(k, by)| *k != x && by.as_ref() == Some(x))
                .count()
        };
        let unrelated = full
            .found_by
            .iter()
            .filter(|(k, by)| k.table == ROOT_TABLE && by.as_ref() == Some(*k))
            .map(|(k, _)| k)
            .find(|k| reached_by(k) == 0)
            .expect("a root constructor that reached only itself")
            .clone();
        let without = short_search(&frontend, Some(&unrelated));

        let mut moved = Vec::new();
        for (key, bytes) in full.found() {
            if *key == unrelated {
                continue;
            }
            match without.found().get(key) {
                Some(b) if b == bytes => {}
                other => moved.push((key.clone(), bytes.clone(), other.cloned())),
            }
        }
        let extra: Vec<_> = without
            .found()
            .keys()
            .filter(|k| **k != unrelated && !full.found().contains_key(*k))
            .collect();
        assert!(
            moved.is_empty() && extra.is_empty(),
            "dropping {unrelated:?} moved {} of {} encodings (first: {:02x?}) and added {extra:?}",
            moved.len(),
            full.found().len(),
            moved.first()
        );
        assert!(full.found().len() > 1000, "{} found", full.found().len());
    }
}
