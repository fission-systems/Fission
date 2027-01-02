//! Seeds canonical per-callee ABI/effect summaries from `PreviewTypeContext`
//! in deterministic symbol/address order.

use super::*;
use crate::fast_hash::FastMap;
use indexmap::IndexMap;

/// The call targets of a type context, indexed by symbol.
///
/// The context names every call target in the program, and a prototype is
/// looked up by symbol. Scanning the targets once per prototype made this
/// the product of the two on every builder; index them once instead.
#[derive(Default)]
struct CallTargetsBySymbol<'a> {
    targets: FastMap<&'a str, &'a CallTargetRef>,
    aliases: FastMap<&'a str, Vec<u64>>,
}

impl<'a> CallTargetsBySymbol<'a> {
    /// One symbol can name several addresses (an ARM PLT stub and the Thumb
    /// trampoline in front of it, a GOT slot). The context's maps are `HashMap`s
    /// whose order changes per process, so "the first one visited" made the
    /// summary's address, and with it every call that a later pass resolves by
    /// address, differ from run to run. Visit them in a fixed order instead:
    /// `call_target_refs` before `iat_target_refs`, each by ascending address.
    /// The first reference carrying a symbol is its `target`; every other
    /// address is kept as an alias so no call through one of them is lost.
    fn index(context: &'a PreviewTypeContext) -> Self {
        let mut index = Self::default();
        index
            .targets
            .reserve(context.call_target_refs.len() + context.iat_target_refs.len());
        // An address in both maps belongs to the program-target symbol, as
        // `resolve_call_target_by_address` reads it; an import-table entry
        // never takes it over. (`build_nir_type_context` merges the two maps
        // the other way round, import last, but only to key its symbol-named
        // prototype tables; the address-to-symbol read the builder and
        // `deindirect` share is this one, so the two are kept apart on purpose.)
        let program_targets = ordered_by_address(&context.call_target_refs);
        let import_targets = ordered_by_address(&context.iat_target_refs)
            .into_iter()
            .filter(|(address, _)| !context.call_target_refs.contains_key(address));
        for (&address, target) in program_targets.into_iter().chain(import_targets) {
            index.add(address, target);
        }
        for aliases in index.aliases.values_mut() {
            aliases.sort_unstable();
            aliases.dedup();
        }
        index
    }

    fn add(&mut self, address: u64, target: &'a CallTargetRef) {
        let first = self.targets.entry(target.symbol.as_str()).or_insert(target);
        if first.address.unwrap_or(address) != address {
            self.aliases
                .entry(target.symbol.as_str())
                .or_default()
                .push(address);
        }
    }

    fn target_of(&self, symbol: &str) -> CallTargetRef {
        self.targets
            .get(symbol)
            .map(|target| (*target).clone())
            .unwrap_or_else(|| CallTargetRef {
                address: None,
                symbol: symbol.to_string(),
                provenance: CallTargetProvenance::Reference,
                edge_kind: CallEdgeKind::Reference,
                confidence: 128,
            })
    }

    fn aliases_of(&self, symbol: &str) -> Vec<u64> {
        self.aliases.get(symbol).cloned().unwrap_or_default()
    }
}

fn ordered_by_address(
    refs: &std::collections::HashMap<u64, CallTargetRef>,
) -> Vec<(&u64, &CallTargetRef)> {
    let mut refs = refs.iter().collect::<Vec<_>>();
    refs.sort_unstable_by_key(|(address, _)| **address);
    refs
}

pub(in crate::midend) fn seed_callee_summaries_from_type_context(
    context: &PreviewTypeContext,
) -> IndexMap<String, CallSummary> {
    let call_targets = if context.call_prototype_summaries.is_empty() {
        CallTargetsBySymbol::default()
    } else {
        CallTargetsBySymbol::index(context)
    };
    // Prototype order is the order summaries are stored and hashed in, so it is
    // by symbol, not by whichever order the `HashMap` happens to yield.
    let mut prototypes = context.call_prototype_summaries.iter().collect::<Vec<_>>();
    prototypes.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
    let mut summaries = IndexMap::new();
    for (symbol, prototype) in prototypes {
        summaries.insert(
            symbol.clone(),
            CallSummary {
                alias_addresses: call_targets.aliases_of(symbol),
                target: call_targets.target_of(symbol),
                prototype: seeded_prototype(prototype),
                effect_summary: seeded_effects(context.call_effect_summaries.get(symbol)),
            },
        );
    }
    summaries
}

fn seeded_prototype(prototype: &NirCallPrototypeSummary) -> PrototypeSummary {
    let mut param_surface_type_names = prototype.param_surface_type_names.clone();
    param_surface_type_names.resize(prototype.max_arity, None);
    let mut param_pointer_contracts = prototype
        .param_pointer_pointees
        .iter()
        .map(Option::is_some)
        .collect::<Vec<_>>();
    param_pointer_contracts.resize(prototype.max_arity, false);
    PrototypeSummary {
        min_arity: prototype.min_arity,
        max_arity: prototype.max_arity,
        locked_exact_arity: prototype.locked_exact_arity,
        variadic_fixed_arity: prototype.variadic_fixed_arity,
        returns_void: prototype.returns_void,
        return_lattice: NirType::Unknown,
        param_lattices: param_lattices(prototype),
        param_surface_type_names,
        param_pointer_contracts,
        soundness: SummarySoundness::Optimistic,
    }
}

fn param_lattices(prototype: &NirCallPrototypeSummary) -> Vec<NirType> {
    let mut lattices = vec![NirType::Unknown; prototype.max_arity];
    for (slot, pointee) in lattices.iter_mut().zip(&prototype.param_pointer_pointees) {
        if let Some(pointee) = pointee {
            *slot = NirType::Ptr(Box::new(pointee_type(pointee)));
        }
    }
    lattices
}

fn pointee_type(pointee: &NirCallPointerPointee) -> NirType {
    match pointee {
        NirCallPointerPointee::Unknown => NirType::Unknown,
        NirCallPointerPointee::Int { bits, signed } => NirType::Int {
            bits: *bits,
            signed: *signed,
        },
    }
}

fn seeded_effects(effect: Option<&NirCallEffectSummary>) -> CallEffectSummary {
    CallEffectSummary {
        reads_memory: effect.and_then(|summary| summary.reads_memory),
        writes_memory: effect.and_then(|summary| summary.writes_memory),
        escapes_args: effect.and_then(|summary| summary.escapes_args),
        regions: Vec::new(),
        wrapper_class: WrapperClass::None,
        wrapper_of: None,
        confidence: 160,
    }
}
