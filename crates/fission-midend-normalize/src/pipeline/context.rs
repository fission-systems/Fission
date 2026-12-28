//! Per-function context owned by the normalize pipeline.
//!
//! Cleanup and constant-pointer passes need a small amount of information
//! that belongs to the current function rather than to the process: global
//! symbol facts and exception landing-pad labels. The pass implementations
//! still consume the historical thread-local slots internally, but their
//! installation and restoration live here so callers do not depend on those
//! slots directly.

use fission_midend_core::ir::{FileScopeStorageNames, SharedMap};
use fission_midend_prehir::ir::{PreHirExpr, PreHirLValue, PreHirStmt};
use std::cell::RefCell;
use std::collections::HashSet;

pub type MetatypeNameSet = std::collections::HashSet<String, rustc_hash::FxBuildHasher>;

thread_local! {
    pub static GLOBAL_SYMBOL_CONTEXT: RefCell<Option<GlobalSymbolContext>> = RefCell::new(None);
    pub static PROTECTED_LSDA_LABELS: RefCell<HashSet<String>> =
        RefCell::new(HashSet::new());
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

/// Whether `name` denotes file-scope storage in the function being
/// normalized. Such a name is memory: reading it is a load and assigning it
/// is a store, although it is spelled as a variable.
pub(crate) fn is_file_scope_storage(name: &str) -> bool {
    GLOBAL_SYMBOL_CONTEXT.with(|slot| {
        slot.borrow()
            .as_ref()
            .is_some_and(|context| context.storage_names.contains(name))
    })
}

/// Whether storing global `written` can change what `expr` reads. A load
/// through a pointer may read any object; a global read by name is changed
/// only by a store that overlaps it.
pub(crate) fn global_write_may_change(written: &str, expr: &PreHirExpr) -> bool {
    if crate::cleanup::expr_loads_memory(expr) {
        return true;
    }
    let mut names = crate::HashSet::default();
    crate::analysis::defuse::collect_expr_vars(expr, &mut names);
    names
        .iter()
        .any(|name| is_file_scope_storage(name) && globals_may_overlap(written, name))
}

/// The global a store to `lhs` writes when it can write no other one: assigned
/// by name, or stored to at a constant offset inside it, which is how the
/// builder spells a store to an absolute address.
pub(crate) fn global_stored_by(lhs: &PreHirLValue) -> Option<&str> {
    let (ptr, ty) = match lhs {
        PreHirLValue::Var(name) => return is_file_scope_storage(name).then_some(name.as_str()),
        PreHirLValue::Deref { ptr, ty } => (ptr, ty),
        _ => return None,
    };
    let (name, offset) = global_address(ptr)?;
    let end = offset.checked_add(u64::from(crate::recovery::type_byte_size(ty)?))?;
    let inside = is_file_scope_storage(name) && {
        let extents = global_extents(name);
        !extents.is_empty() && extents.iter().all(|&(_, size)| end <= size)
    };
    inside.then_some(name)
}

/// The global, and the constant offset into it, that `ptr` addresses.
fn global_address(ptr: &PreHirExpr) -> Option<(&str, u64)> {
    match ptr {
        PreHirExpr::AddressOfGlobal(name) => Some((name, 0)),
        PreHirExpr::Cast { expr, .. } => global_address(expr),
        PreHirExpr::PtrOffset { base, offset } => {
            let (name, at) = global_address(base)?;
            Some((name, at.checked_add(u64::try_from(*offset).ok()?)?))
        }
        _ => None,
    }
}

/// The `(address, size)` of each object `name` denotes. A symbol covers its
/// size; one of unknown size, and an address with no symbol, the widest access.
pub(crate) fn global_extents(name: &str) -> Vec<(u64, u64)> {
    const WIDEST_ACCESS: u64 = 16;
    GLOBAL_SYMBOL_CONTEXT.with(|slot| {
        let slot = slot.borrow();
        let Some(context) = slot.as_ref() else {
            return Vec::new();
        };
        let spelled = name
            .strip_prefix("tmp_")
            .or_else(|| name.strip_prefix("DAT_"))
            .and_then(|digits| u64::from_str_radix(digits, 16).ok());
        let addresses = match &spelled {
            Some(address) => std::slice::from_ref(address),
            None => context.storage_names.symbol_addresses(name),
        };
        addresses
            .iter()
            .map(|&address| {
                let size = context.sizes.get(&address).copied();
                (
                    address,
                    size.filter(|&size| size > 0).unwrap_or(WIDEST_ACCESS),
                )
            })
            .collect()
    })
}

/// Whether the two globals may share a byte.
fn globals_may_overlap(first: &str, second: &str) -> bool {
    if first == second {
        return true;
    }
    let (first, second) = (global_extents(first), global_extents(second));
    first.is_empty()
        || second.is_empty()
        || first.iter().any(|&(start, size)| {
            second.iter().any(|&(other, other_size)| {
                start < other.saturating_add(other_size) && other < start.saturating_add(size)
            })
        })
}

/// The names in `stmts` that denote file-scope storage, which a call or a
/// store through a pointer can change with no assignment to them.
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

/// Runs `run` as for a function whose file-scope storage is the symbols
/// `globals`, each `(address, name, size)`.
#[cfg(test)]
pub(crate) fn with_globals<T>(globals: &[(u64, &str, u64)], run: impl FnOnce() -> T) -> T {
    let names: SharedMap<u64, String> = globals
        .iter()
        .map(|(address, name, _)| (*address, name.to_string()))
        .collect();
    let sizes: SharedMap<u64, u64> = globals
        .iter()
        .map(|(address, _, size)| (*address, *size))
        .collect();
    let storage_names = FileScopeStorageNames::new(
        fission_midend_core::ir::GlobalNameIndex::of(&names),
        Vec::new(),
        Vec::new(),
    );
    let context = NormalizeContext {
        global_symbols: Some(GlobalSymbolContext {
            names,
            sizes,
            storage_names,
            ..Default::default()
        }),
        ..Default::default()
    };
    let _guard = NormalizeContextGuard::install(&context);
    run()
}

/// Runs `run` as for a function whose only file-scope storage is `g`, or that
/// has none.
#[cfg(test)]
pub(crate) fn with_storage_context<T>(g_is_global: bool, run: impl FnOnce() -> T) -> T {
    let storage_names = g_is_global.then(|| "g".to_string());
    let context = NormalizeContext {
        global_symbols: Some(GlobalSymbolContext {
            storage_names: storage_names.into_iter().collect(),
            ..Default::default()
        }),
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
            operand_metatype_names: MetatypeNameSet::default(),
        }
    }

    /// The file-scope storage, its names and sizes, and nothing else: what a
    /// normalize pass run on its own, after the pipeline, needs so it does not
    /// take a global for a local.
    pub fn storage_only(&self) -> Self {
        let global_symbols = self
            .global_symbols
            .as_ref()
            .map(|symbols| GlobalSymbolContext {
                sizes: symbols.sizes.clone(),
                storage_names: symbols.storage_names.clone(),
                ..Default::default()
            });
        Self {
            global_symbols,
            ..Default::default()
        }
    }
}

/// Scoped installation of a [`NormalizeContext`] for the existing leaf-pass
/// APIs. Nested renders restore their caller's context, and unwinding restores
/// it as well.
pub struct NormalizeContextGuard {
    previous_global: Option<GlobalSymbolContext>,
    previous_protected: HashSet<String>,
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
        let previous_operand_metatypes = OPERAND_METATYPE_NAMES.with(|slot| {
            std::mem::replace(
                &mut *slot.borrow_mut(),
                context.operand_metatype_names.clone(),
            )
        });
        Self {
            previous_global,
            previous_protected,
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
