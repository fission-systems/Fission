use super::*;
use crate::decode_rust_sleigh_pcode;
use crate::pipeline::rust_sleigh::apply_spec_overrides;
use crate::{NirFunctionHints, NirTypeContext};
use fission_loader::loader::LoadedBinary;
use fission_signatures::is_known_variadic_runtime_symbol;
use fission_static::analysis::decomp::facts::FactStore;
use std::collections::HashMap;

/// Walk a raw (pre-normalize) PreHIR body and record, per callee name, the
/// highest `Call` argument count seen -- mirrors
/// `fission-midend-normalize`'s `apply_interproc_callsite_arity_pass`, but
/// deliberately re-implemented here rather than reused: that pass reads
/// `PreHirFunction::callee_observed_max_arity` *after* normalize's early
/// type-signature fixed point has already run
/// `apply_callsite_type_prop_pass`, which truncates each call's `args` down
/// to the callee's own body-inferred arity (`prune_known_api_call_args_stmts`
/// in `callsite_type_prop.rs`) -- so by the time it runs, a call site can
/// never be observed as wider than what the callee's own preview-inferred
/// signature already implied. Walking the *raw*, pre-normalize body from the
/// typed render result reads the builder's real, uncapped argument recovery
/// instead.
pub(super) fn collect_raw_call_arities(
    stmts: &[fission_pcode::PreHirStmt],
    out: &mut HashMap<String, usize>,
) {
    use fission_pcode::{PreHirExpr, PreHirStmt};

    fn visit_expr(expr: &PreHirExpr, out: &mut HashMap<String, usize>) {
        match expr {
            PreHirExpr::Call { target, args, .. } => {
                for arg in args {
                    visit_expr(arg, out);
                }
                out.entry(target.clone())
                    .and_modify(|max| *max = (*max).max(args.len()))
                    .or_insert(args.len());
            }
            PreHirExpr::Binary { lhs, rhs, .. } => {
                visit_expr(lhs, out);
                visit_expr(rhs, out);
            }
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. } => visit_expr(expr, out),
            PreHirExpr::Index { base, index, .. } => {
                visit_expr(base, out);
                visit_expr(index, out);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                visit_expr(cond, out);
                visit_expr(then_expr, out);
                visit_expr(else_expr, out);
            }
            PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(_, _) => {}
        }
    }

    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { rhs, .. }
            | PreHirStmt::Expr(rhs, _)
            | PreHirStmt::Return(Some(rhs), _) => {
                visit_expr(rhs, out);
            }
            PreHirStmt::VaStart { va_list, .. } => visit_expr(va_list, out),
            PreHirStmt::Block(body) => collect_raw_call_arities(body, out),
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
                visit_expr(cond, out);
                collect_raw_call_arities(body, out);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(i) = init {
                    collect_raw_call_arities(std::slice::from_ref(i.as_ref()), out);
                }
                if let Some(c) = cond {
                    visit_expr(c, out);
                }
                if let Some(u) = update {
                    collect_raw_call_arities(std::slice::from_ref(u.as_ref()), out);
                }
                collect_raw_call_arities(body, out);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                visit_expr(expr, out);
                for case in cases {
                    collect_raw_call_arities(&case.body, out);
                }
                collect_raw_call_arities(default, out);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                visit_expr(cond, out);
                collect_raw_call_arities(then_body, out);
                collect_raw_call_arities(else_body, out);
            }
            PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(None, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

/// Record real, observed call-site arity as a structuring hint for each
/// resolved callee of the function that was just built.
///
/// The highest argument count any real call site in this function passed
/// to a callee is a sound, structural fact. Feeding it forward into
/// `FactStore` lets a *later* decompile of that callee -- in this same
/// session -- widen its own rendered signature via
/// `ensure_missing_hinted_params` (`fission-pcode`'s `type_hints.rs`) when
/// the callee's own body doesn't clearly reveal all of its parameters (e.g.
/// a trailing register param it never reads). Recorded directly on the
/// `FactStore`, not via `DecompFacts::record_discovered_hints` -- that
/// trait method also flips `hints_changed` and rebuilds `type_context`
/// centered on whatever address is passed in, which is the right behavior
/// for the self-referential "rebuild the function I'm currently building"
/// round trip (see `render.rs`'s 3-round loop), not for recording facts
/// about a *different* function.
pub(super) fn unique_call_target_addrs_by_name(
    call_targets: &HashMap<u64, String>,
) -> HashMap<&str, u64> {
    let mut name_counts: HashMap<&str, usize> = HashMap::new();
    for name in call_targets.values() {
        *name_counts.entry(name.as_str()).or_default() += 1;
    }
    let mut name_to_addr: HashMap<&str, u64> = HashMap::new();
    for (addr, name) in call_targets {
        if name_counts.get(name.as_str()).copied() == Some(1) {
            name_to_addr.insert(name.as_str(), *addr);
        }
    }
    name_to_addr
}

pub(crate) fn record_interprocedural_arity_facts(
    fact_store: &mut FactStore,
    type_context: &NirTypeContext,
    raw_hir: &fission_pcode::PreHirFunction,
    self_address: u64,
) {
    let mut observed_arity = HashMap::new();
    collect_raw_call_arities(&raw_hir.body, &mut observed_arity);
    if observed_arity.is_empty() {
        return;
    }
    // Bounded by this one function's own direct call targets, not the
    // whole binary's call_target index.
    let name_to_addr = unique_call_target_addrs_by_name(&type_context.call_targets);

    let resolve_callee_addr = |callee_name: &str| -> Option<u64> {
        if let Some(&addr) = name_to_addr.get(callee_name) {
            return Some(addr);
        }
        if let Some(hex) = callee_name.strip_prefix("sub_") {
            if let Ok(addr) = u64::from_str_radix(hex, 16) {
                if type_context.call_targets.contains_key(&addr) {
                    return Some(addr);
                }
            }
        }
        None
    };

    for (callee_name, arity) in observed_arity {
        if arity == 0 {
            continue; // uninformative / can't distinguish from "not a real call"
        }
        if is_known_variadic_runtime_symbol(&callee_name) {
            continue; // an observed suffix is not a fixed-arity contract
        }
        let Some(callee_addr) = resolve_callee_addr(callee_name.as_str()) else {
            continue; // unresolved or ambiguous symbol (external import, indirect, etc.)
        };
        if callee_addr == self_address {
            continue; // recursive call carries no new arity info
        }
        // `nir_function_hints_are_empty` (this file, below) treats an
        // all-blank `param_names` as "no real hint" and
        // `merge_nir_function_hints` discards it before it ever reaches
        // `ensure_missing_hinted_params` -- so a pure arity signal needs
        // *some* non-empty name per slot to survive that gate. Using the
        // same `param_{index+1}` default `ensure_missing_hinted_params`
        // itself falls back to (`type_hints.rs`) makes this a no-op rename
        // for any slot a function's own body already reveals (matches its
        // own default naming exactly) and only has visible effect on the
        // slots this hint is actually widening arity for.
        let hints = NirFunctionHints {
            param_names: (1..=arity).map(|i| format!("param_{i}")).collect(),
            ..Default::default()
        };
        fact_store.record_structuring_hints(callee_addr, hints);
    }
}

/// The standard narrow-character C program-entry prototypes supported by the
/// runtime call-arity evidence. A two-argument call uses the hosted C form;
/// the third `envp` argument is the documented implementation-defined
/// environment extension used by common CRTs.
fn c_main_runtime_hints(arity: usize) -> Option<NirFunctionHints> {
    let (param_names, param_types) = match arity {
        2 => (vec!["argc", "argv"], vec![(0, "int"), (1, "char **")]),
        3 => (
            vec!["argc", "argv", "envp"],
            vec![(0, "int"), (1, "char **"), (2, "char **")],
        ),
        _ => return None,
    };
    Some(NirFunctionHints {
        param_names: param_names.into_iter().map(str::to_string).collect(),
        param_type_names: param_types
            .into_iter()
            .map(|(index, name)| (index, name.to_string()))
            .collect(),
        return_type_name: Some("int".to_string()),
        ..Default::default()
    })
}

/// Whole-program call-arity pre-analysis: decode every non-import function in
/// the binary once, harvest each one's own real (pre-normalize) call-site
/// argument counts via [`collect_raw_call_arities`], and record every
/// resolved callee's observed arity as a structuring hint on `fact_store` --
/// before any per-request decompile has happened.
///
/// This is what lets a *first-ever* decompile of a callee in a fresh session
/// already show a widened signature, which
/// [`record_interprocedural_arity_facts`] alone cannot: that helper only
/// records what it observes *during* a real decompile, so it requires the
/// caller to have already been rendered earlier in the same session. Meant
/// to run once during background discovery (mirrors the whole-binary,
/// bounded-per-function decode shape already used by Phase A's no-return
/// fixpoint), not per decompile request.
pub fn seed_whole_program_call_arity_facts(binary: &LoadedBinary, fact_store: &mut FactStore) {
    use rayon::prelude::*;

    let mut type_context = build_nir_type_context(binary, fact_store, 0);
    let mut options = crate::seed_nir_render_options(binary);
    apply_spec_overrides(binary, &mut options);
    crate::pipeline::rust_sleigh::set_userops(
        &mut options,
        crate::pipeline::rust_sleigh::language_userops(binary)
            .as_ref()
            .clone(),
    );

    let name_to_addr = unique_call_target_addrs_by_name(&type_context.call_targets);

    let resolve_callee_addr = |callee_name: &str| -> Option<u64> {
        if let Some(&addr) = name_to_addr.get(callee_name) {
            return Some(addr);
        }
        if let Some(hex) = callee_name.strip_prefix("sub_") {
            if let Ok(addr) = u64::from_str_radix(hex, 16) {
                if binary.function_at_exact(addr).is_some() {
                    return Some(addr);
                }
            }
        }
        None
    };

    let observations: Vec<_> = binary
        .functions
        .par_iter()
        .filter(|f| !f.is_import && f.address != 0)
        .filter_map(|f| {
            let max_bytes = direct_callee_max_bytes(binary, f.address)?;
            let instruction_limit = direct_callee_instruction_limit(max_bytes);
            let pcode = decode_rust_sleigh_pcode(
                binary,
                &f.name,
                f.address,
                max_bytes,
                instruction_limit,
                true,
                true,
            )
            .ok()?;
            let pcode = with_value_userops(binary, pcode);
            let raw_hir = fission_pcode::build_raw_hir(
                &pcode,
                &f.name,
                f.address,
                &options,
                Some(binary),
                Some(&type_context),
            )
            .ok()?;
            let mut arities = HashMap::new();
            collect_raw_call_arities(&raw_hir.body, &mut arities);
            (!arities.is_empty()).then(|| (f.address, arities, masked_callee_targets(&pcode)))
        })
        .collect();

    #[derive(Default)]
    struct Observed {
        direct: usize,
        masked: usize,
    }
    let mut merged: HashMap<u64, Observed> = HashMap::new();
    for (caller_addr, arities, masked) in &observations {
        for (callee_name, &arity) in arities {
            if arity == 0 {
                continue; // uninformative / can't distinguish from "not a real call"
            }
            if is_known_variadic_runtime_symbol(callee_name) {
                continue; // preserve the API's declared prefix and variadic tail
            }
            let Some(callee_addr) = resolve_callee_addr(callee_name.as_str()) else {
                continue; // unresolved or ambiguous symbol (external import, indirect, same-named conflict, etc.)
            };
            if callee_addr == *caller_addr {
                continue; // recursive call carries no new arity info
            }
            let observed = merged.entry(callee_addr).or_default();
            if masked.contains(&callee_addr) {
                observed.masked = observed.masked.max(arity);
            } else {
                observed.direct = observed.direct.max(arity);
            }
        }
    }

    for (callee_addr, observed) in merged {
        // A computed target reveals the callee, but a raw register prefix
        // may still include scratch values. Do not turn those into extra
        // formals when the same summary used at the call locks the arity.
        let mut arity = observed.direct.max(observed.masked);
        if observed.masked > observed.direct
            && let Some(function) = binary.function_at_exact(callee_addr)
        {
            let name = type_context
                .call_target_refs
                .get(&callee_addr)
                .map(|target| target.symbol.clone())
                .unwrap_or_else(|| function.display_name().into_owned());
            let exact = if let Some(summary) = type_context.call_prototype_summaries.get(&name) {
                summary.locked_exact_arity
            } else {
                build_preview_callee_summaries(
                    binary,
                    callee_addr,
                    &name,
                    &mut type_context,
                    CALLEE_SUMMARY_TRANSITIVE_DEPTH,
                    &mut vec![callee_addr],
                )
                .and_then(|facts| facts.summaries?.1?.locked_exact_arity)
            };
            if let Some(limit) = exact {
                arity = observed.direct.max(observed.masked.min(limit));
            }
        }
        if arity == 0 {
            continue;
        }
        let hints = binary
            .function_at_exact(callee_addr)
            .filter(|function| !function.is_import && function.name.eq_ignore_ascii_case("main"))
            .and_then(|_| c_main_runtime_hints(arity))
            .unwrap_or_else(|| NirFunctionHints {
                // See `record_interprocedural_arity_facts` above for why
                // `param_{i}` placeholders must remain non-empty.
                param_names: (1..=arity).map(|i| format!("param_{i}")).collect(),
                ..Default::default()
            });
        fact_store.record_structuring_hints(callee_addr, hints);
    }
}
