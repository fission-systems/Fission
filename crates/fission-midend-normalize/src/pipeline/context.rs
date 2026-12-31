//! Per-function context owned by the normalize pipeline.
//!
//! Cleanup and constant-pointer passes need a small amount of information
//! that belongs to the current function rather than to the process: global
//! symbol facts and exception landing-pad labels. The pass implementations
//! still consume the historical thread-local slots internally, but their
//! installation and restoration live here so callers do not depend on those
//! slots directly.

use fission_midend_core::ir::{FileScopeStorageNames, SharedMap};
use fission_midend_prehir::ir::PreHirStmt;
use std::cell::{Cell, RefCell};
use std::collections::HashSet;

pub type MetatypeNameSet = std::collections::HashSet<String, rustc_hash::FxBuildHasher>;

thread_local! {
    pub static GLOBAL_SYMBOL_CONTEXT: RefCell<Option<GlobalSymbolContext>> = RefCell::new(None);
    pub static PROTECTED_LSDA_LABELS: RefCell<HashSet<String>> =
        RefCell::new(HashSet::new());
    static CALLS_CHANGE_STORAGE: Cell<bool> = const { Cell::new(false) };
    static ENTRY_READS_IN_LOOPS: Cell<bool> = const { Cell::new(false) };
    static OPERAND_METATYPE_NAMES: RefCell<MetatypeNameSet> =
        RefCell::new(MetatypeNameSet::default());
}

/// Borrow the operand-metatype binding names installed for the current normalize
/// call without cloning.
pub(crate) fn with_operand_metatype_names<R>(f: impl FnOnce(&MetatypeNameSet) -> R) -> R {
    OPERAND_METATYPE_NAMES.with(|slot| {
        let borrowed = slot.borrow();
        f(&borrowed)
    })
}

/// Whether entry-parameter promotion also reads loop conditions, loop headers
/// and the bodies it otherwise passes over. False unless the installed context
/// sets [`NormalizeContext::entry_reads_in_loops`].
pub(crate) fn entry_reads_in_loops() -> bool {
    ENTRY_READS_IN_LOOPS.get()
}

/// Global symbol facts used by constant-pointer recovery.
#[derive(Clone, Default)]
pub struct GlobalSymbolContext {
    /// The binary's symbol table, shared with the render options it came
    /// from: installing a context does not copy it.
    pub names: SharedMap<u64, String>,
    pub sizes: SharedMap<u64, u64>,
    /// Names in this function that denote file-scope storage, whether
    /// spelled by symbol or by address. The builder declares an unnamed
    /// global among the locals, so nothing else tells a pass that writing
    /// it is observable outside the function, or that a call can change it.
    pub storage_names: FileScopeStorageNames,
    /// String literals in this function whose bytes are also a string of
    /// the other character width, mapped to that other spelling: `";"` ->
    /// `L";"` for `3b 00 00 00`, `L"AB"` -> `"A"` for `41 00 42 00 00 00`.
    /// The bytes alone cannot say which the code means; a prototype that
    /// reads the argument with one width can, and call-site type propagation
    /// is where prototypes are read.
    pub string_literal_alternates: std::collections::HashMap<String, String>,
}

/// The file-scope storage names of the function being normalized; empty
/// when no context is installed.
pub fn global_storage_names() -> FileScopeStorageNames {
    GLOBAL_SYMBOL_CONTEXT.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|context| context.storage_names.clone())
            .unwrap_or_default()
    })
}

/// The globals among `names` whose size in bytes the symbol table gives, each
/// with that size. A name several symbols of different sizes carry is left
/// out. Empty when no context is installed.
pub(crate) fn sized_globals<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<(&'a str, u64)> {
    GLOBAL_SYMBOL_CONTEXT.with(|slot| {
        let slot = slot.borrow();
        let Some(context) = slot.as_ref() else {
            return Vec::new();
        };
        let symbols = fission_midend_core::ir::GlobalNameIndex::of(&context.names);
        names
            .into_iter()
            .filter_map(|name| {
                let mut sizes = symbols
                    .addresses(name)
                    .iter()
                    .map(|address| context.sizes.get(address).copied());
                let size = sizes.next()??;
                sizes
                    .all(|other| other == Some(size))
                    .then_some((name, size))
            })
            .collect()
    })
}

/// The names in `stmts` that denote file-scope storage, which a condition fact
/// may not outlive a call or a store for. Empty unless the installed context
/// sets [`NormalizeContext::calls_change_storage`].
pub(crate) fn storage_calls_change(stmts: &[PreHirStmt]) -> Vec<String> {
    if !CALLS_CHANGE_STORAGE.get() {
        return Vec::new();
    }
    storage_named_in(stmts)
}

/// The names in `stmts` that denote file-scope storage.
pub(crate) fn storage_named_in(stmts: &[PreHirStmt]) -> Vec<String> {
    let storage = global_storage_names();
    let mut named = crate::HashSet::default();
    crate::recovery::collect_all_vars_in_stmts(stmts, &mut named);
    named
        .into_iter()
        .filter(|name| storage.contains(name))
        .map(str::to_owned)
        .collect()
}

/// Runs `run` as for a function whose only file-scope storage is `g`, or that
/// has none, with [`NormalizeContext::calls_change_storage`] as given.
#[cfg(test)]
pub(crate) fn with_storage_context<T>(
    g_is_global: bool,
    calls_change_storage: bool,
    run: impl FnOnce() -> T,
) -> T {
    let storage_names = g_is_global.then(|| "g".to_string());
    let context = NormalizeContext {
        global_symbols: Some(GlobalSymbolContext {
            storage_names: storage_names.into_iter().collect(),
            ..Default::default()
        }),
        calls_change_storage,
        ..Default::default()
    };
    let _guard = NormalizeContextGuard::install(&context);
    run()
}

/// The other-width spellings of this function's string literals; empty when
/// no context is installed. See
/// [`GlobalSymbolContext::string_literal_alternates`].
pub fn string_literal_alternates() -> std::collections::HashMap<String, String> {
    GLOBAL_SYMBOL_CONTEXT.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|context| context.string_literal_alternates.clone())
            .unwrap_or_default()
    })
}

/// Per-function inputs needed by normalize passes.
#[derive(Clone, Default)]
pub struct NormalizeContext {
    pub global_symbols: Option<GlobalSymbolContext>,
    pub protected_lsda_labels: HashSet<String>,
    /// The condition folds forget what they know about file-scope storage at
    /// a call or a store. Set for a body nested by FCS (`FISSION_FCS`), which
    /// can put two tests of one global into one nest. The default path does
    /// not set it, so its output does not depend on this.
    pub calls_change_storage: bool,
    /// Entry-parameter promotion counts a register read in a loop, a `switch`
    /// or a loop's condition or header like any other. Set for a body nested by
    /// FCS, which may hold a function's only read of an argument there. The
    /// other drivers' bodies keep the narrower walk, so default output does not
    /// depend on this; widening it for them changes what they print and is a
    /// change of its own.
    pub entry_reads_in_loops: bool,
    /// Binding names whose types were refined from p-code operand metatypes
    /// during lowering. Passed explicitly from Builder to Normalize (BA-02)
    /// so `type_flow` seeds them at `EvidenceStrength::Semantic` without a
    /// cross-crate thread-local channel.
    pub operand_metatype_names: MetatypeNameSet,
}

impl NormalizeContext {
    pub fn new(
        global_symbols: GlobalSymbolContext,
        protected_lsda_labels: impl IntoIterator<Item = String>,
    ) -> Self {
        Self {
            global_symbols: Some(global_symbols),
            protected_lsda_labels: protected_lsda_labels.into_iter().collect(),
            calls_change_storage: false,
            entry_reads_in_loops: false,
            operand_metatype_names: MetatypeNameSet::default(),
        }
    }
}

/// Scoped installation of a [`NormalizeContext`] for the existing leaf-pass
/// APIs. Nested renders restore their caller's context, and unwinding restores
/// it as well.
pub struct NormalizeContextGuard {
    previous_global: Option<GlobalSymbolContext>,
    previous_protected: HashSet<String>,
    previous_calls_change_storage: bool,
    previous_entry_reads_in_loops: bool,
    previous_operand_metatypes: MetatypeNameSet,
    active: bool,
}

impl NormalizeContextGuard {
    pub fn install(context: &NormalizeContext) -> Self {
        let previous_global = GLOBAL_SYMBOL_CONTEXT.with(|slot| {
            let next = context.global_symbols.clone();
            std::mem::replace(&mut *slot.borrow_mut(), next)
        });
        let previous_protected = PROTECTED_LSDA_LABELS.with(|slot| {
            std::mem::replace(
                &mut *slot.borrow_mut(),
                context.protected_lsda_labels.clone(),
            )
        });
        let previous_calls_change_storage =
            CALLS_CHANGE_STORAGE.replace(context.calls_change_storage);
        let previous_entry_reads_in_loops =
            ENTRY_READS_IN_LOOPS.replace(context.entry_reads_in_loops);
        let previous_operand_metatypes = OPERAND_METATYPE_NAMES.with(|slot| {
            std::mem::replace(
                &mut *slot.borrow_mut(),
                context.operand_metatype_names.clone(),
            )
        });
        Self {
            previous_global,
            previous_protected,
            previous_calls_change_storage,
            previous_entry_reads_in_loops,
            previous_operand_metatypes,
            active: true,
        }
    }

    pub fn clear(&mut self) {
        self.restore();
    }

    fn restore(&mut self) {
        if !self.active {
            return;
        }
        GLOBAL_SYMBOL_CONTEXT.with(|slot| {
            *slot.borrow_mut() = self.previous_global.take();
        });
        PROTECTED_LSDA_LABELS.with(|slot| {
            *slot.borrow_mut() = std::mem::take(&mut self.previous_protected);
        });
        CALLS_CHANGE_STORAGE.set(self.previous_calls_change_storage);
        ENTRY_READS_IN_LOOPS.set(self.previous_entry_reads_in_loops);
        OPERAND_METATYPE_NAMES.with(|slot| {
            *slot.borrow_mut() = std::mem::take(&mut self.previous_operand_metatypes);
        });
        self.active = false;
    }
}

impl Drop for NormalizeContextGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[test]
    fn restores_outer_context_when_normalization_unwinds() {
        let outer = NormalizeContext::new(
            GlobalSymbolContext {
                names: HashMap::from([(0x1000, "outer_global".to_string())]).into(),
                sizes: HashMap::from([(0x1000, 4)]).into(),
                storage_names: FileScopeStorageNames::default(),
                string_literal_alternates: HashMap::new(),
            },
            ["outer_landing_pad".to_string()],
        );
        let previous_global = GLOBAL_SYMBOL_CONTEXT
            .with(|slot| std::mem::replace(&mut *slot.borrow_mut(), outer.global_symbols.clone()));
        let previous_protected = PROTECTED_LSDA_LABELS.with(|slot| {
            std::mem::replace(&mut *slot.borrow_mut(), outer.protected_lsda_labels.clone())
        });

        let unwind = catch_unwind(AssertUnwindSafe(|| {
            let inner = NormalizeContext::new(
                GlobalSymbolContext {
                    names: HashMap::from([(0x2000, "inner_global".to_string())]).into(),
                    sizes: HashMap::from([(0x2000, 8)]).into(),
                    storage_names: FileScopeStorageNames::default(),
                    string_literal_alternates: HashMap::new(),
                },
                ["inner_landing_pad".to_string()],
            );
            let _guard = NormalizeContextGuard::install(&inner);
            assert_eq!(
                GLOBAL_SYMBOL_CONTEXT.with(|slot| {
                    slot.borrow()
                        .as_ref()
                        .and_then(|ctx| ctx.names.get(&0x2000))
                        .cloned()
                }),
                Some("inner_global".to_string())
            );
            panic!("synthetic normalize failure");
        }));
        assert!(unwind.is_err());

        assert_eq!(
            GLOBAL_SYMBOL_CONTEXT.with(|slot| {
                slot.borrow()
                    .as_ref()
                    .and_then(|ctx| ctx.names.get(&0x1000))
                    .cloned()
            }),
            Some("outer_global".to_string())
        );
        assert_eq!(
            PROTECTED_LSDA_LABELS.with(|slot| slot.borrow().clone()),
            outer.protected_lsda_labels
        );

        GLOBAL_SYMBOL_CONTEXT.with(|slot| {
            *slot.borrow_mut() = previous_global;
        });
        PROTECTED_LSDA_LABELS.with(|slot| {
            *slot.borrow_mut() = previous_protected;
        });
    }

    #[test]
    fn restores_operand_metatype_names_on_scope_exit_and_unwind() {
        let mut outer = NormalizeContext::default();
        outer.operand_metatype_names.insert("outer_var".to_string());
        let _outer_guard = NormalizeContextGuard::install(&outer);
        assert!(with_operand_metatype_names(|set| set.contains("outer_var")));

        let unwind = catch_unwind(AssertUnwindSafe(|| {
            let mut inner = NormalizeContext::default();
            inner.operand_metatype_names.insert("inner_var".to_string());
            let _inner_guard = NormalizeContextGuard::install(&inner);
            assert!(with_operand_metatype_names(|set| set.contains("inner_var")));
            assert!(with_operand_metatype_names(|set| !set.contains("outer_var")));
            panic!("synthetic unwind");
        }));
        assert!(unwind.is_err());

        assert!(with_operand_metatype_names(|set| set.contains("outer_var")));
        assert!(with_operand_metatype_names(|set| !set.contains("inner_var")));
    }
}
