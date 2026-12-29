//! Per-binary views of the global symbol table, computed once and shared.
//!
//! `global_names` holds one entry per symbol of the binary. Every function
//! asks the same questions of it -- is this name a symbol, at which
//! addresses -- and answering by walking the table made each function cost
//! as much as the binary is large. The answers depend on the table alone,
//! so they are derived once per table and looked up afterwards.

use super::SharedMap;
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::{Arc, Mutex};

/// Whether `name` can be written as a C identifier.
pub fn is_c_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

/// One table a derived value was computed from, by allocation.
///
/// The weak handle keeps the allocation from being reused for another table
/// while the entry is kept, and writing to a table that has a weak handle
/// moves it to a new allocation, so an address that still matches is the
/// table the value was derived from, unchanged.
struct TableIdentity {
    address: usize,
    alive: Box<dyn Fn() -> bool + Send + Sync>,
}

/// A table that can key a [`DerivedTables`] entry.
pub trait TableHandle {
    #[doc(hidden)]
    fn table_address(&self) -> usize;
    #[doc(hidden)]
    fn table_liveness(&self) -> Box<dyn Fn() -> bool + Send + Sync>;
}

impl<K, V> TableHandle for SharedMap<K, V>
where
    K: Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    fn table_address(&self) -> usize {
        self.storage_address()
    }

    fn table_liveness(&self) -> Box<dyn Fn() -> bool + Send + Sync> {
        let weak = self.downgrade();
        Box::new(move || weak.strong_count() > 0)
    }
}

/// Values derived from shared tables, one per distinct set of tables.
///
/// A session works on one binary at a time and a few at most, so a handful
/// of entries is kept and the oldest goes first.
pub struct DerivedTables<T> {
    kept: Mutex<Vec<(Vec<TableIdentity>, Arc<T>)>>,
}

impl<T> DerivedTables<T> {
    const KEPT: usize = 8;

    pub const fn new() -> Self {
        Self {
            kept: Mutex::new(Vec::new()),
        }
    }

    /// The value derived from `tables`, built by `build` the first time
    /// these tables are asked about.
    pub fn get_or_build(&self, tables: &[&dyn TableHandle], build: impl FnOnce() -> T) -> Arc<T> {
        let find = |kept: &Vec<(Vec<TableIdentity>, Arc<T>)>| {
            kept.iter()
                .find(|(identities, _)| {
                    identities.len() == tables.len()
                        && identities.iter().zip(tables).all(|(identity, table)| {
                            identity.address == table.table_address() && (identity.alive)()
                        })
                })
                .map(|(_, value)| Arc::clone(value))
        };
        if let Some(known) = find(&self.kept.lock().expect("derived table cache poisoned")) {
            return known;
        }
        // Built outside the lock: two threads may both build for a new
        // table, and the first to finish is the one that is kept.
        let built = Arc::new(build());
        let mut kept = self.kept.lock().expect("derived table cache poisoned");
        if let Some(known) = find(&kept) {
            return known;
        }
        kept.retain(|(identities, _)| identities.iter().all(|identity| (identity.alive)()));
        if kept.len() >= Self::KEPT {
            kept.remove(0);
        }
        kept.push((
            tables
                .iter()
                .map(|table| TableIdentity {
                    address: table.table_address(),
                    alive: table.table_liveness(),
                })
                .collect(),
            Arc::clone(&built),
        ));
        built
    }
}

impl<T> Default for DerivedTables<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// The symbol table read by name.
#[derive(Debug, Default)]
pub struct GlobalNameIndex {
    /// Every address a name is given to, ascending.
    addresses: FxHashMap<String, Vec<u64>>,
}

impl GlobalNameIndex {
    /// The index of `names`, built the first time this table is asked about.
    pub fn of(names: &SharedMap<u64, String>) -> Arc<Self> {
        static INDEXES: DerivedTables<GlobalNameIndex> = DerivedTables::new();
        if names.is_empty() {
            static EMPTY: std::sync::OnceLock<Arc<GlobalNameIndex>> = std::sync::OnceLock::new();
            return Arc::clone(EMPTY.get_or_init(Arc::default));
        }
        INDEXES.get_or_build(&[names], || Self::build(names))
    }

    fn build(names: &SharedMap<u64, String>) -> Self {
        let mut addresses: FxHashMap<String, Vec<u64>> = FxHashMap::default();
        for (address, name) in names {
            match addresses.get_mut(name.as_str()) {
                Some(known) => known.push(*address),
                None => {
                    addresses.insert(name.clone(), vec![*address]);
                }
            }
        }
        for known in addresses.values_mut() {
            known.sort_unstable();
        }
        Self { addresses }
    }

    /// Whether some address carries `name`.
    pub fn contains(&self, name: &str) -> bool {
        self.addresses.contains_key(name)
    }

    /// The addresses that carry `name`, ascending; empty when none does.
    pub fn addresses(&self, name: &str) -> &[u64] {
        self.addresses.get(name).map_or(&[], Vec::as_slice)
    }
}

/// The names in one function that denote file-scope storage.
///
/// A symbol name the function does not bind itself is one, and there is a
/// symbol per global of the binary: this holds the shared index and the few
/// names that are the function's own, instead of a copy of every symbol name
/// for each function.
#[derive(Debug, Clone, Default)]
pub struct FileScopeStorageNames {
    symbols: Option<Arc<GlobalNameIndex>>,
    /// Names the function binds as a parameter or local, which are therefore
    /// not the symbol of that name inside it.
    shadowed: FxHashSet<String>,
    /// Names that denote storage whatever the symbol table says.
    listed: FxHashSet<String>,
    /// Names of memory the program cannot write, which no store or call
    /// changes.
    constant: FxHashSet<String>,
}

impl FileScopeStorageNames {
    /// The C-identifier symbols of `symbols` except `shadowed`, and `listed`.
    pub fn new(
        symbols: Arc<GlobalNameIndex>,
        shadowed: impl IntoIterator<Item = String>,
        listed: impl IntoIterator<Item = String>,
    ) -> Self {
        Self {
            shadowed: shadowed
                .into_iter()
                .filter(|name| symbols.contains(name))
                .collect(),
            listed: listed.into_iter().collect(),
            constant: FxHashSet::default(),
            symbols: Some(symbols),
        }
    }

    /// The same set without `names`, which read constant memory.
    pub fn without_constants(mut self, names: impl IntoIterator<Item = String>) -> Self {
        self.constant.extend(names);
        self
    }

    pub fn contains(&self, name: &str) -> bool {
        !self.constant.contains(name)
            && (self.listed.contains(name)
                || (!self.shadowed.contains(name)
                    && self
                        .symbols
                        .as_ref()
                        .is_some_and(|symbols| symbols.contains(name) && is_c_identifier(name))))
    }

    /// Every address the symbol table gives `name`; none without a table.
    pub fn symbol_addresses(&self, name: &str) -> &[u64] {
        self.symbols
            .as_ref()
            .map_or(&[], |symbols| symbols.addresses(name))
    }
}

impl FromIterator<String> for FileScopeStorageNames {
    /// Exactly the given names, with no symbol table behind them.
    fn from_iter<I: IntoIterator<Item = String>>(names: I) -> Self {
        Self {
            symbols: None,
            shadowed: FxHashSet::default(),
            listed: names.into_iter().collect(),
            constant: FxHashSet::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(entries: &[(u64, &str)]) -> SharedMap<u64, String> {
        entries
            .iter()
            .map(|(address, name)| (*address, name.to_string()))
            .collect()
    }

    /// One name on several addresses lists them all, lowest first.
    #[test]
    fn a_name_lists_every_address_it_is_given_to() {
        let names = table(&[(0x3000, "twice"), (0x1000, "twice"), (0x2000, "once")]);
        let index = GlobalNameIndex::of(&names);
        assert_eq!(index.addresses("twice"), &[0x1000, 0x3000]);
        assert_eq!(index.addresses("once"), &[0x2000]);
        assert!(index.addresses("absent").is_empty());
        assert!(index.contains("once") && !index.contains("absent"));
    }

    /// Asking again for the same table is a lookup, and a clone of the table
    /// is the same table.
    #[test]
    fn the_index_is_built_once_per_table() {
        let names = table(&[(0x1000, "symbol")]);
        let first = GlobalNameIndex::of(&names);
        let again = GlobalNameIndex::of(&names.clone());
        assert!(Arc::ptr_eq(&first, &again));
    }

    /// A table written to after it was indexed is a different table: the
    /// index kept for the old content must not answer for the new one.
    #[test]
    fn a_table_changed_after_indexing_is_indexed_again() {
        let mut names = table(&[(0x1000, "before")]);
        let stale = GlobalNameIndex::of(&names);
        names.insert(0x2000, "after".to_string());
        let fresh = GlobalNameIndex::of(&names);
        assert!(!stale.contains("after"));
        assert!(fresh.contains("after") && fresh.contains("before"));
    }

    /// Two tables alive at once have an index each, whichever is asked for
    /// first.
    #[test]
    fn two_live_tables_are_indexed_separately() {
        let first = table(&[(0x1000, "first")]);
        let second = table(&[(0x1000, "second")]);
        let first_index = GlobalNameIndex::of(&first);
        let second_index = GlobalNameIndex::of(&second);
        assert!(first_index.contains("first") && !first_index.contains("second"));
        assert!(second_index.contains("second") && !second_index.contains("first"));
        assert!(Arc::ptr_eq(&GlobalNameIndex::of(&first), &first_index));
        assert!(Arc::ptr_eq(&GlobalNameIndex::of(&second), &second_index));
    }

    /// A value derived from several tables is kept for that combination:
    /// the same table beside another one is another question.
    #[test]
    fn a_value_derived_from_several_tables_is_kept_per_combination() {
        let derived: DerivedTables<u64> = DerivedTables::new();
        let names = table(&[(0x1000, "symbol")]);
        let other_names = table(&[(0x1000, "other")]);
        let small: SharedMap<u64, u64> = [(0x1000, 4)].into();
        let large: SharedMap<u64, u64> = [(0x1000, 16)].into();
        assert_eq!(*derived.get_or_build(&[&names, &small], || 1), 1);
        assert_eq!(*derived.get_or_build(&[&names, &large], || 2), 2);
        assert_eq!(*derived.get_or_build(&[&other_names, &small], || 3), 3);
        // A table alone, and the pair the other way round.
        assert_eq!(*derived.get_or_build(&[&names], || 4), 4);
        assert_eq!(*derived.get_or_build(&[&small, &names], || 5), 5);
        // All of them are kept: nothing is built again.
        let kept = || -> u64 { panic!("built again") };
        assert_eq!(*derived.get_or_build(&[&names, &small], kept), 1);
        assert_eq!(*derived.get_or_build(&[&names, &large], kept), 2);
        assert_eq!(*derived.get_or_build(&[&other_names, &small], kept), 3);
        assert_eq!(*derived.get_or_build(&[&names], kept), 4);
        assert_eq!(*derived.get_or_build(&[&small, &names], kept), 5);
    }

    /// A handful of values is kept. The value of a table that is gone makes
    /// room first, then the oldest one.
    #[test]
    fn kept_values_are_bounded_and_a_dead_table_goes_first() {
        const KEPT: usize = DerivedTables::<usize>::KEPT;
        let derived: DerivedTables<usize> = DerivedTables::new();
        let oldest = table(&[(1, "oldest")]);
        let gone = table(&[(2, "gone")]);
        let others: Vec<SharedMap<u64, String>> = (0..KEPT as u64 - 2)
            .map(|index| table(&[(0x100 + index, "other")]))
            .collect();
        derived.get_or_build(&[&oldest], || 0);
        derived.get_or_build(&[&gone], || 0);
        for other in &others {
            derived.get_or_build(&[other], || 0);
        }
        let kept = || -> usize { panic!("built again") };

        // Full. One table goes away, and its value makes room for the next.
        drop(gone);
        let newcomer = table(&[(3, "newcomer")]);
        derived.get_or_build(&[&newcomer], || 1);
        derived.get_or_build(&[&oldest], kept);
        for other in &others {
            derived.get_or_build(&[other], kept);
        }

        // Full again with every table alive: the oldest value goes.
        let last = table(&[(4, "last")]);
        derived.get_or_build(&[&last], || 2);
        derived.get_or_build(&[&newcomer], kept);
        for other in &others {
            derived.get_or_build(&[other], kept);
        }
        let mut rebuilt = false;
        derived.get_or_build(&[&oldest], || {
            rebuilt = true;
            3
        });
        assert!(rebuilt, "the oldest value was still kept");
    }

    /// Membership is what the materialized set answered: unshadowed
    /// C-identifier symbols, and the listed names whatever they are.
    #[test]
    fn storage_names_answer_as_the_materialized_set_did() {
        let names = table(&[
            (0x1000, "counter"),
            (0x2000, "shadowed"),
            (0x3000, "not-an-identifier"),
        ]);
        let storage = FileScopeStorageNames::new(
            GlobalNameIndex::of(&names),
            ["shadowed".to_string(), "local_only".to_string()],
            ["tmp_4000".to_string()],
        );
        assert!(storage.contains("counter"));
        assert!(storage.contains("tmp_4000"));
        assert!(!storage.contains("shadowed"));
        assert!(!storage.contains("not-an-identifier"));
        assert!(!storage.contains("local_only"));
    }

    /// A listed name stays storage even when the function also binds it.
    #[test]
    fn a_listed_name_is_storage_even_when_shadowed() {
        let names = table(&[(0x1000, "tmp_1000")]);
        let storage = FileScopeStorageNames::new(
            GlobalNameIndex::of(&names),
            ["tmp_1000".to_string()],
            ["tmp_1000".to_string()],
        );
        assert!(storage.contains("tmp_1000"));
    }
}
