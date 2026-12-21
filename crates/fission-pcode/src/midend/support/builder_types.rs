use super::*;

pub(crate) use fission_pcode_ir::space::{
    REGISTER_SPACE_ID, RUST_SLEIGH_ALT_REGISTER_SPACE_ID, RUST_SLEIGH_REGISTER_SPACE_ID,
    RUST_SLEIGH_UNIQUE_SPACE_ID, UNIQUE_SPACE_ID, is_register_space_id, is_register_varnode,
    is_unique_space_id,
};

/// Initial SESE recovery is a proof pass, not the final fallback renderer.
/// Once proof-oriented recovery exceeds this ceiling, callers should fail
/// closed and let the cheaper whole-function linear fallback render payloads.
pub(crate) use fission_midend_structuring::SESE_REGION_PROOF_BUDGET_CALLS;
pub(crate) use fission_midend_structuring::{
    CONDITION_RECOVERY_SUBCALL_LIMIT, ConditionalTailKey, IfLoweringBudget, LinearBodyCacheKey,
    LinearExit, LoweredTerminator, SWITCH_CHAIN_PARSE_BUDGET_MAX,
};
pub(crate) const BRANCH_CONDITION_RECOVERY_BUDGET_MIN: usize = 2048;
pub(crate) const BRANCH_CONDITION_RECOVERY_BUDGET_PER_BLOCK: usize = 32;
pub(crate) const BRANCH_CONDITION_RECOVERY_BUDGET_MAX: usize = 32768;
pub(crate) const PASSTHROUGH_PEEL_MAX_STEPS: usize = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StackBase {
    Rsp,
    Rbp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StackSlot {
    pub(crate) id: StackSlotId,
    pub(crate) name: String,
    pub(crate) ty: NirType,
    pub(crate) origin: NirBindingOrigin,
    /// The register the slot's offset is measured from: the steady-state
    /// stack pointer after the prologue, or the frame pointer.
    pub(crate) base: StackBase,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct VarnodeKey {
    pub(crate) space_id: u64,
    pub(crate) offset: u64,
    pub(crate) size: u32,
    pub(crate) is_constant: bool,
    pub(crate) constant_val: i64,
}

impl From<&Varnode> for VarnodeKey {
    fn from(value: &Varnode) -> Self {
        Self {
            space_id: value.space_id,
            offset: value.offset,
            size: value.size,
            is_constant: value.is_constant,
            constant_val: value.constant_val,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct MaterializedVarnodeKey {
    pub(crate) varnode: VarnodeKey,
    pub(crate) def_addr: u64,
    pub(crate) def_seq: u32,
}

impl MaterializedVarnodeKey {
    pub(crate) fn new(vn: &Varnode, op: &PcodeOp) -> Self {
        Self {
            varnode: VarnodeKey::from(vn),
            def_addr: op.address,
            def_seq: op.seq_num,
        }
    }
}

/// Byte size of the builder's opaque wide value: an aggregate without
/// fields that stands for the raw bytes of a 128-bit quantity.
pub(crate) const OPAQUE_AGGREGATE_BYTES: u32 = 16;

/// The name each materialized definition was emitted under, plus an index of
/// the definitions as wide as an opaque aggregate.
///
/// Reads go through `Deref`. Writes go through the methods here, which is
/// what keeps the index equal to the map: there is no `DerefMut`.
#[derive(Debug, Clone, Default)]
pub(crate) struct MaterializedVarnodeNames {
    names: HashMap<MaterializedVarnodeKey, String>,
    /// Non-constant keys of [`OPAQUE_AGGREGATE_BYTES`] bytes by
    /// `(space, offset)`. Almost always empty.
    wide: BTreeMap<(u64, u64), Vec<MaterializedVarnodeKey>>,
}

impl MaterializedVarnodeNames {
    fn is_wide(key: &MaterializedVarnodeKey) -> bool {
        !key.varnode.is_constant && key.varnode.size == OPAQUE_AGGREGATE_BYTES
    }

    fn index(&mut self, key: &MaterializedVarnodeKey) {
        if Self::is_wide(key) {
            self.wide
                .entry((key.varnode.space_id, key.varnode.offset))
                .or_default()
                .push(key.clone());
        }
    }

    pub(crate) fn insert(&mut self, key: MaterializedVarnodeKey, name: String) -> Option<String> {
        if !self.names.contains_key(&key) {
            self.index(&key);
        }
        self.names.insert(key, name)
    }

    /// Record `name` for `key` unless the key already has one.
    pub(crate) fn insert_if_absent(&mut self, key: MaterializedVarnodeKey, name: String) {
        if !self.names.contains_key(&key) {
            self.index(&key);
            self.names.insert(key, name);
        }
    }

    pub(crate) fn remove(&mut self, key: &MaterializedVarnodeKey) -> Option<String> {
        let removed = self.names.remove(key)?;
        if Self::is_wide(key) {
            let slot = (key.varnode.space_id, key.varnode.offset);
            if let Some(keys) = self.wide.get_mut(&slot) {
                keys.retain(|candidate| candidate != key);
                if keys.is_empty() {
                    self.wide.remove(&slot);
                }
            }
        }
        Some(removed)
    }

    /// The highest offset of a non-constant [`OPAQUE_AGGREGATE_BYTES`]-byte
    /// definition in `space_id` that is emitted as `name` and covers the
    /// bytes `[start, end)`.
    pub(crate) fn nearest_wide_cover(
        &self,
        name: &str,
        space_id: u64,
        start: u64,
        end: u64,
    ) -> Option<u64> {
        if self.wide.is_empty() {
            return None;
        }
        let lowest = end.saturating_sub(u64::from(OPAQUE_AGGREGATE_BYTES));
        if lowest > start {
            return None;
        }
        self.wide
            .range((space_id, lowest)..=(space_id, start))
            .rev()
            .find(|((_, offset), keys)| {
                offset
                    .checked_add(u64::from(OPAQUE_AGGREGATE_BYTES))
                    .is_some_and(|cover_end| end <= cover_end)
                    && keys
                        .iter()
                        .any(|key| self.names.get(key).is_some_and(|known| known == name))
            })
            .map(|((_, offset), _)| *offset)
    }
}

impl std::ops::Deref for MaterializedVarnodeNames {
    type Target = HashMap<MaterializedVarnodeKey, String>;

    fn deref(&self) -> &Self::Target {
        &self.names
    }
}

impl From<HashMap<MaterializedVarnodeKey, String>> for MaterializedVarnodeNames {
    fn from(names: HashMap<MaterializedVarnodeKey, String>) -> Self {
        let mut indexed = Self {
            names: HashMap::default(),
            wide: BTreeMap::new(),
        };
        for key in names.keys() {
            indexed.index(key);
        }
        indexed.names = names;
        indexed
    }
}

impl IntoIterator for MaterializedVarnodeNames {
    type Item = (MaterializedVarnodeKey, String);
    type IntoIter = std::collections::hash_map::IntoIter<MaterializedVarnodeKey, String>;

    fn into_iter(self) -> Self::IntoIter {
        self.names.into_iter()
    }
}

impl<'m> IntoIterator for &'m MaterializedVarnodeNames {
    type Item = (&'m MaterializedVarnodeKey, &'m String);
    type IntoIter = std::collections::hash_map::Iter<'m, MaterializedVarnodeKey, String>;

    fn into_iter(self) -> Self::IntoIter {
        self.names.iter()
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DefSite<'a> {
    pub(crate) block_idx: usize,
    pub(crate) op_idx: usize,
    pub(crate) _marker: std::marker::PhantomData<&'a PcodeOp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct LoweringSite {
    pub(crate) block_idx: usize,
    pub(crate) op_idx: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct SubpieceOrigin {
    pub(crate) base: VarnodeKey,
    pub(crate) base_vn: Varnode,
    pub(crate) base_size: u32,
    pub(crate) byte_offset: i64,
    pub(crate) piece_size: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPACE: u64 = 1;
    const OTHER_SPACE: u64 = 2;
    /// The last offset a definition as wide as the aggregate can start at.
    const LAST_START: u64 = u64::MAX - OPAQUE_AGGREGATE_BYTES as u64;

    fn key(space_id: u64, offset: u64, size: u32, def_seq: u32) -> MaterializedVarnodeKey {
        MaterializedVarnodeKey {
            varnode: VarnodeKey {
                space_id,
                offset,
                size,
                is_constant: false,
                constant_val: 0,
            },
            def_addr: 0x1000,
            def_seq,
        }
    }

    fn wide(offset: u64) -> MaterializedVarnodeKey {
        key(SPACE, offset, OPAQUE_AGGREGATE_BYTES, 0)
    }

    /// Definitions that overlap each other, under several names and in two
    /// spaces, with every shape the index leaves out standing where nothing
    /// else covers the same bytes.
    fn population() -> Vec<(MaterializedVarnodeKey, &'static str)> {
        let mut constant = wide(0x30);
        constant.varnode.is_constant = true;
        vec![
            (wide(0x00), "a"),
            // Overlaps the one above: bytes 0x08..0x10 have two covers.
            (wide(0x08), "a"),
            // The same storage, defined again under another name.
            (key(SPACE, 0x08, OPAQUE_AGGREGATE_BYTES, 1), "b"),
            (wide(0x20), "b"),
            (wide(0x28), "c"),
            (key(OTHER_SPACE, 0x00, OPAQUE_AGGREGATE_BYTES, 0), "a"),
            (key(OTHER_SPACE, 0x10, OPAQUE_AGGREGATE_BYTES, 0), "c"),
            // Narrower and wider than the aggregate, and a constant.
            (key(SPACE, 0x04, 8, 0), "a"),
            (key(SPACE, 0x50, 32, 0), "a"),
            (constant, "a"),
            // Ends at the top of the address space, and would end past it.
            (wide(LAST_START), "a"),
            (wide(u64::MAX - 7), "a"),
        ]
    }

    fn inserted(entries: &[(MaterializedVarnodeKey, &'static str)]) -> MaterializedVarnodeNames {
        let mut names = MaterializedVarnodeNames::default();
        for (key, name) in entries {
            assert_eq!(names.insert(key.clone(), name.to_string()), None);
        }
        names
    }

    /// The scan `nearest_wide_cover` replaced: every binding, one at a time.
    fn scanned_cover(
        names: &HashMap<MaterializedVarnodeKey, String>,
        name: &str,
        space_id: u64,
        start: u64,
        end: u64,
    ) -> Option<u64> {
        names
            .iter()
            .filter_map(|(key, known)| {
                let varnode = &key.varnode;
                if known != name
                    || varnode.space_id != space_id
                    || varnode.is_constant
                    || varnode.size != OPAQUE_AGGREGATE_BYTES
                {
                    return None;
                }
                let cover_end = varnode.offset.checked_add(u64::from(varnode.size))?;
                (varnode.offset <= start && end <= cover_end).then_some(varnode.offset)
            })
            .max()
    }

    /// Ask the index and the scan for every read of a grid of names, spaces,
    /// starts and lengths. Returns how many reads had a cover.
    fn assert_the_index_answers_as_the_scan(names: &MaterializedVarnodeNames) -> usize {
        let starts = (0..=0x60).chain(u64::MAX - 0x20..=u64::MAX - 1);
        let mut covered = 0;
        for start in starts {
            for length in [1, 2, 4, 8, 15, 16, 17, 32] {
                let Some(end) = start.checked_add(length) else {
                    continue;
                };
                for space_id in [SPACE, OTHER_SPACE, 3] {
                    for name in ["a", "b", "c", "d"] {
                        let indexed = names.nearest_wide_cover(name, space_id, start, end);
                        assert_eq!(
                            indexed,
                            scanned_cover(names, name, space_id, start, end),
                            "{name} in space {space_id} at {start:#x}..{end:#x}"
                        );
                        covered += usize::from(indexed.is_some());
                    }
                }
            }
        }
        covered
    }

    #[test]
    fn the_wide_cover_index_answers_as_the_scan_over_every_binding() {
        let names = inserted(&population());
        let covered = assert_the_index_answers_as_the_scan(&names);
        assert!(
            covered > 100,
            "only {covered} reads of the grid had a cover"
        );

        // Two definitions cover these bytes; the nearer one owns them.
        assert_eq!(names.nearest_wide_cover("a", SPACE, 0x08, 0x10), Some(0x08));
        assert_eq!(names.nearest_wide_cover("a", SPACE, 0x04, 0x10), Some(0x00));
        // A name is found among the definitions that share one storage.
        assert_eq!(names.nearest_wide_cover("b", SPACE, 0x0c, 0x10), Some(0x08));
        // The shapes that are not an aggregate's storage cover nothing.
        assert_eq!(names.nearest_wide_cover("a", SPACE, 0x30, 0x38), None);
        assert_eq!(names.nearest_wide_cover("a", SPACE, 0x50, 0x58), None);
        assert_eq!(names.nearest_wide_cover("a", SPACE, 0x10, 0x21), None);
        // The top of the address space: the definition that fits covers, the
        // one that would wrap does not.
        assert_eq!(
            names.nearest_wide_cover("a", SPACE, u64::MAX - 5, u64::MAX - 3),
            Some(LAST_START)
        );
    }

    #[test]
    fn a_map_taken_whole_is_indexed_as_one_filled_by_inserts() {
        let entries = population();
        let map: HashMap<MaterializedVarnodeKey, String> = entries
            .iter()
            .map(|(key, name)| (key.clone(), name.to_string()))
            .collect();
        let taken = MaterializedVarnodeNames::from(map);
        let filled = inserted(&entries);

        assert_eq!(*taken, *filled);
        assert_eq!(
            assert_the_index_answers_as_the_scan(&taken),
            assert_the_index_answers_as_the_scan(&filled)
        );
        let indexed = |names: &MaterializedVarnodeNames| -> Vec<((u64, u64), usize)> {
            names
                .wide
                .iter()
                .map(|(slot, keys)| (*slot, keys.len()))
                .collect()
        };
        assert_eq!(indexed(&taken), indexed(&filled));
        // Nine of the twelve definitions are as wide as the aggregate and
        // not constant, two of them at one storage.
        assert_eq!(
            indexed(&taken).iter().map(|(_, keys)| keys).sum::<usize>(),
            9
        );
        assert_eq!(indexed(&taken).len(), 8);
        assert_eq!(taken.wide[&(SPACE, 0x08)].len(), 2);
    }

    #[test]
    fn the_wide_cover_index_follows_every_write() {
        let mut names = inserted(&population());

        // Removing the nearer cover leaves the bytes to the one below it,
        // and the other name at that storage where it was.
        assert_eq!(names.remove(&wide(0x08)), Some("a".to_string()));
        assert_eq!(names.nearest_wide_cover("a", SPACE, 0x08, 0x10), Some(0x00));
        assert_eq!(names.nearest_wide_cover("b", SPACE, 0x08, 0x10), Some(0x08));
        assert_eq!(names.wide[&(SPACE, 0x08)].len(), 1);
        assert_the_index_answers_as_the_scan(&names);

        // Removing the last definition at a storage forgets the storage.
        let second = key(SPACE, 0x08, OPAQUE_AGGREGATE_BYTES, 1);
        assert_eq!(names.remove(&second), Some("b".to_string()));
        assert!(!names.wide.contains_key(&(SPACE, 0x08)));
        assert_eq!(names.nearest_wide_cover("b", SPACE, 0x08, 0x10), None);
        // Removing what is not there changes nothing.
        assert_eq!(names.remove(&second), None);
        assert_eq!(names.remove(&wide(0x40)), None);
        assert_the_index_answers_as_the_scan(&names);

        // A definition emitted again under another name is still one
        // definition, found under the new name only.
        assert_eq!(
            names.insert(wide(0x20), "c".to_string()),
            Some("b".to_string())
        );
        assert_eq!(names.wide[&(SPACE, 0x20)].len(), 1);
        assert_eq!(names.nearest_wide_cover("b", SPACE, 0x20, 0x28), None);
        assert_eq!(names.nearest_wide_cover("c", SPACE, 0x20, 0x28), Some(0x20));
        assert_the_index_answers_as_the_scan(&names);

        // The first name of a definition stays; a new definition is indexed.
        names.insert_if_absent(wide(0x20), "d".to_string());
        assert_eq!(names.get(&wide(0x20)).map(String::as_str), Some("c"));
        assert_eq!(names.wide[&(SPACE, 0x20)].len(), 1);
        names.insert_if_absent(wide(0x40), "d".to_string());
        assert_eq!(names.nearest_wide_cover("d", SPACE, 0x44, 0x48), Some(0x40));
        assert_the_index_answers_as_the_scan(&names);

        // A removed definition that comes back is indexed once.
        assert_eq!(names.remove(&wide(0x40)), Some("d".to_string()));
        names.insert_if_absent(wide(0x40), "a".to_string());
        assert_eq!(names.wide[&(SPACE, 0x40)].len(), 1);
        assert_eq!(names.nearest_wide_cover("a", SPACE, 0x40, 0x50), Some(0x40));
        assert_the_index_answers_as_the_scan(&names);
    }

    #[test]
    fn a_table_without_wide_definitions_covers_nothing() {
        let mut names = MaterializedVarnodeNames::default();
        assert_eq!(names.nearest_wide_cover("a", SPACE, 0, 8), None);
        names.insert(key(SPACE, 0, 8, 0), "a".to_string());
        names.insert(key(SPACE, 0, 32, 0), "a".to_string());
        assert!(names.wide.is_empty());
        assert_eq!(names.nearest_wide_cover("a", SPACE, 0, 8), None);
        assert_eq!(assert_the_index_answers_as_the_scan(&names), 0);
    }
}
