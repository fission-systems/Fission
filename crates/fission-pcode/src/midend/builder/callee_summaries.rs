//! Seeds canonical per-callee ABI/effect summaries from `PreviewTypeContext`
//! in deterministic symbol/address order.

use super::*;

pub(super) fn seed_callee_summaries_from_type_context(
    context: &PreviewTypeContext,
) -> IndexMap<String, CallSummary> {
    // The context names every call target in the program, and a prototype is
    // looked up by symbol. Scanning the targets once per prototype made this
    // the product of the two on every builder; index them once instead.
    //
    // One symbol can name several addresses (an ARM PLT stub and the Thumb
    // trampoline in front of it, a GOT slot). The context's maps are `HashMap`s
    // whose order changes per process, so "the first one visited" made the
    // summary's address, and with it every call that a later pass resolves by
    // address, differ from run to run. Visit them in a fixed order instead:
    // `call_target_refs` before `iat_target_refs`, each by ascending address.
    // The first reference carrying a symbol is its `target`; every other address
    // is kept as an alias so no call through one of them is lost.
    let mut target_by_symbol: crate::fast_hash::FastMap<&str, &CallTargetRef> =
        crate::fast_hash::FastMap::default();
    let mut aliases_by_symbol: crate::fast_hash::FastMap<&str, Vec<u64>> =
        crate::fast_hash::FastMap::default();
    if !context.call_prototype_summaries.is_empty() {
        fn ordered(
            refs: &std::collections::HashMap<u64, CallTargetRef>,
        ) -> Vec<(&u64, &CallTargetRef)> {
            let mut refs = refs.iter().collect::<Vec<_>>();
            refs.sort_unstable_by_key(|(address, _)| **address);
            refs
        }
        target_by_symbol.reserve(context.call_target_refs.len() + context.iat_target_refs.len());
        // An address in both maps belongs to the program-target symbol, as
        // `resolve_call_target_by_address` reads it; an import-table entry
        // never takes it over. (`build_nir_type_context` merges the two maps
        // the other way round, import last, but only to key its symbol-named
        // prototype tables; the address-to-symbol read the builder and
        // `deindirect` share is this one, so the two are kept apart on purpose.)
        let program_targets = ordered(&context.call_target_refs);
        let import_targets = ordered(&context.iat_target_refs)
            .into_iter()
            .filter(|(address, _)| !context.call_target_refs.contains_key(address));
        for (&address, target) in program_targets.into_iter().chain(import_targets) {
            let first = target_by_symbol
                .entry(target.symbol.as_str())
                .or_insert(target);
            if first.address.unwrap_or(address) != address {
                aliases_by_symbol
                    .entry(target.symbol.as_str())
                    .or_default()
                    .push(address);
            }
        }
        for aliases in aliases_by_symbol.values_mut() {
            aliases.sort_unstable();
            aliases.dedup();
        }
    }
    // Prototype order is the order summaries are stored and hashed in, so it is
    // by symbol, not by whichever order the `HashMap` happens to yield.
    let mut prototypes = context.call_prototype_summaries.iter().collect::<Vec<_>>();
    prototypes.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
    let mut summaries = IndexMap::new();
    for (symbol, prototype) in prototypes {
        let mut param_lattices = vec![NirType::Unknown; prototype.max_arity];
        for (index, pointee) in prototype.param_pointer_pointees.iter().enumerate() {
            let Some(pointee) = pointee else {
                continue;
            };
            let pointee = match pointee {
                NirCallPointerPointee::Unknown => NirType::Unknown,
                NirCallPointerPointee::Int { bits, signed } => NirType::Int {
                    bits: *bits,
                    signed: *signed,
                },
            };
            if let Some(slot) = param_lattices.get_mut(index) {
                *slot = NirType::Ptr(Box::new(pointee));
            }
        }
        let mut param_surface_type_names = prototype.param_surface_type_names.clone();
        param_surface_type_names.resize(prototype.max_arity, None);
        let mut param_pointer_contracts = prototype
            .param_pointer_pointees
            .iter()
            .map(Option::is_some)
            .collect::<Vec<_>>();
        param_pointer_contracts.resize(prototype.max_arity, false);
        let target = target_by_symbol
            .get(symbol.as_str())
            .map(|target| (*target).clone())
            .unwrap_or_else(|| CallTargetRef {
                address: None,
                symbol: symbol.clone(),
                provenance: CallTargetProvenance::Reference,
                edge_kind: CallEdgeKind::Reference,
                confidence: 128,
            });
        let effect = context.call_effect_summaries.get(symbol);
        summaries.insert(
            symbol.clone(),
            CallSummary {
                alias_addresses: aliases_by_symbol
                    .get(symbol.as_str())
                    .cloned()
                    .unwrap_or_default(),
                target,
                prototype: PrototypeSummary {
                    min_arity: prototype.min_arity,
                    max_arity: prototype.max_arity,
                    locked_exact_arity: prototype.locked_exact_arity,
                    variadic_fixed_arity: prototype.variadic_fixed_arity,
                    returns_void: prototype.returns_void,
                    return_lattice: NirType::Unknown,
                    param_lattices,
                    param_surface_type_names,
                    param_pointer_contracts,
                    soundness: SummarySoundness::Optimistic,
                },
                effect_summary: CallEffectSummary {
                    reads_memory: effect.and_then(|summary| summary.reads_memory),
                    writes_memory: effect.and_then(|summary| summary.writes_memory),
                    escapes_args: effect.and_then(|summary| summary.escapes_args),
                    regions: Vec::new(),
                    wrapper_class: WrapperClass::None,
                    wrapper_of: None,
                    confidence: 160,
                },
            },
        );
    }
    summaries
}
