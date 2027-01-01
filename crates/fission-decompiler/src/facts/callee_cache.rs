use super::*;
use crate::pipeline::rust_sleigh::apply_spec_overrides;
use crate::pipeline::rust_sleigh::decode_rust_sleigh_pcode_with_completion;
use crate::{
    CallEdgeKind, CallEffectSummarySource, CallTargetProvenance, CallTargetRef,
    NirCallEffectSummary, NirCallPrototypeSummary, NirCalleeStackFrame, NirTypeContext,
    PcodeFunction, PcodeOpcode, RegisterNamer,
};
use fission_loader::loader::LoadedBinary;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, LazyLock, Mutex};

/// How many call-graph levels below a direct callee still contribute their
/// own summaries to the callee's typed preview.
///
/// A callee's pointer parameter is often proven only by what it hands on to
/// *its* callee (`f(p)` -> `g(p)` -> `*p`). Its preview is built from the
/// summaries in the context, so without this the proof stops one level short
/// and the caller keeps the integer. Bounded because every level is another
/// raw-HIR build; the single-flight cache below still dedups each distinct
/// (address, inner-summaries) pair across callers.
pub(super) const CALLEE_SUMMARY_TRANSITIVE_DEPTH: usize = 2;

/// A callee with more direct internal callees than this is not looked through.
///
/// Each callee looked through is another raw-HIR build per distinct callee below
/// it, so the work grows with the fan-out, and a function that calls many others
/// is rarely one that only hands its argument on. Measured on 2,597 sampled
/// functions (40 per binary, gcc O0/O2): looking through every callee turned 45
/// integer-printed pointers into pointers at +18 to +35% CPU; a limit of 8 keeps
/// 39 of them at +3 to +8%, and a limit of 4 keeps 34.
pub(super) const CALLEE_SUMMARY_TRANSITIVE_MAX_CALLEES: usize = 8;

pub(super) fn callee_fan_out_allows_transitive_summaries(direct_internal_callees: usize) -> bool {
    direct_internal_callees <= CALLEE_SUMMARY_TRANSITIVE_MAX_CALLEES
}

/// The context entries `refine_callee_summaries` overwrote while building one
/// callee's inner summaries, so the caller's context can be put back exactly
/// as it was once that callee's own summary is done. Without it the inner
/// levels' summaries would leak into the top-level function's context and make
/// its output depend on the order functions are decompiled in.
#[derive(Default)]
pub(super) struct ContextRestore {
    frames: Vec<(u64, Option<NirCalleeStackFrame>)>,
    register_writes: Vec<(u64, Option<Vec<usize>>)>,
    effects: Vec<(String, Option<NirCallEffectSummary>)>,
    prototypes: Vec<(String, Option<NirCallPrototypeSummary>)>,
}

impl ContextRestore {
    /// Undo in reverse so a key written twice ends on its first value.
    pub(super) fn restore(self, ctx: &mut NirTypeContext) {
        fn put<K: std::hash::Hash + Eq, V>(map: &mut HashMap<K, V>, entries: Vec<(K, Option<V>)>) {
            for (key, old) in entries.into_iter().rev() {
                match old {
                    Some(value) => {
                        map.insert(key, value);
                    }
                    None => {
                        map.remove(&key);
                    }
                }
            }
        }
        put(&mut ctx.callee_stack_frames, self.frames);
        put(
            &mut ctx.callee_argument_register_writes,
            self.register_writes,
        );
        put(&mut ctx.call_effect_summaries, self.effects);
        put(&mut ctx.call_prototype_summaries, self.prototypes);
    }
}

pub(crate) fn refine_nir_type_context_with_callee_effect_summaries(
    binary: &LoadedBinary,
    pcode: &PcodeFunction,
    type_context: &mut NirTypeContext,
) {
    let entry = pcode.blocks.first().map(|block| block.start_address);
    let mut stack: Vec<u64> = entry.into_iter().collect();
    refine_callee_summaries(
        binary,
        pcode,
        type_context,
        CALLEE_SUMMARY_TRANSITIVE_DEPTH,
        &mut stack,
        None,
    );
}

/// Summarise every direct internal callee of `pcode` into `type_context`.
///
/// `stack` holds the functions being summarised above this one (the function
/// under decompilation first), so a call cycle is cut where it closes.
/// `restore` is `Some` below the top level: those entries are scratch for one
/// callee's preview and are recorded for undoing.
pub(super) fn refine_callee_summaries(
    binary: &LoadedBinary,
    pcode: &PcodeFunction,
    type_context: &mut NirTypeContext,
    depth: usize,
    stack: &mut Vec<u64>,
    mut restore: Option<&mut ContextRestore>,
) {
    let direct_callees = collect_direct_internal_callee_targets(pcode);
    if std::env::var_os("FISSION_PREVIEW_DIAG").is_some() {
        let resolved_in_refs = direct_callees
            .iter()
            .filter(|a| type_context.call_target_refs.contains_key(a))
            .count();
        eprintln!(
            "[CALLEE-DIAG] fn_entry=0x{:x} blocks={} direct_callees={} resolved_in_refs={} call_target_refs_total={}",
            pcode.blocks.first().map(|b| b.start_address).unwrap_or(0),
            pcode.blocks.len(),
            direct_callees.len(),
            resolved_in_refs,
            type_context.call_target_refs.len(),
        );
    }
    for target_addr in direct_callees {
        if stack.contains(&target_addr) {
            continue;
        }
        let has_resolved_target_identity = type_context.call_target_refs.contains_key(&target_addr);
        let target_ref = type_context
            .call_target_refs
            .get(&target_addr)
            .cloned()
            .unwrap_or_else(|| CallTargetRef {
                address: Some(target_addr),
                symbol: format!("sub_{target_addr:x}"),
                provenance: CallTargetProvenance::Direct,
                edge_kind: CallEdgeKind::Direct,
                confidence: 160,
            });
        if matches!(target_ref.provenance, CallTargetProvenance::Import) {
            continue;
        }
        let Some(facts) = build_preview_callee_summaries(
            binary,
            target_addr,
            &target_ref.symbol,
            type_context,
            depth,
            stack,
        ) else {
            continue;
        };
        if facts.stack_frame != NirCalleeStackFrame::default() {
            if let Some(log) = restore.as_deref_mut() {
                log.frames.push((
                    target_addr,
                    type_context.callee_stack_frames.get(&target_addr).cloned(),
                ));
            }
            type_context
                .callee_stack_frames
                .insert(target_addr, facts.stack_frame);
        }
        let Some((effect_summary, prototype_summary)) = facts.summaries else {
            continue;
        };
        if !has_resolved_target_identity
            && let Some(written) = effect_summary.modified_argument_register_slots.clone()
        {
            // No symbol to key a summary by, and naming one here would give
            // the callee an identity elsewhere. Its argument-register writes
            // are still a fact about the call: record them by address.
            if let Some(log) = restore.as_deref_mut() {
                log.register_writes.push((
                    target_addr,
                    type_context
                        .callee_argument_register_writes
                        .get(&target_addr)
                        .cloned(),
                ));
            }
            type_context
                .callee_argument_register_writes
                .insert(target_addr, written);
        }
        if has_resolved_target_identity {
            let effect_summary = type_context
                .call_effect_summaries
                .get(&target_ref.symbol)
                .filter(|existing| {
                    existing.source == Some(CallEffectSummarySource::PreviewCalleeAnalysis)
                })
                .map(|existing| {
                    merge_preview_argument_register_writes(existing, effect_summary.clone())
                })
                .unwrap_or(effect_summary);
            if let Some(log) = restore.as_deref_mut() {
                log.effects.push((
                    target_ref.symbol.clone(),
                    type_context
                        .call_effect_summaries
                        .get(&target_ref.symbol)
                        .cloned(),
                ));
            }
            type_context
                .call_effect_summaries
                .insert(target_ref.symbol.clone(), effect_summary);
        }
        let had_existing_prototype = type_context
            .call_prototype_summaries
            .contains_key(&target_ref.symbol);
        // `build_nir_call_prototype_summaries` omits a non-void DWARF function
        // that has no parameters, so a missing prototype does not mean the
        // function has no declared return type. The definition keeps that type
        // (`build_nir_type_context`), and a call-site summary saying `void`
        // would contradict it.
        let target_returns_void = !had_existing_prototype
            && !function_has_declared_return_type(binary, target_addr)
            && caller_returns::internal_function_result_unobserved(binary, target_addr)
            && !call_name_is_shared(binary, type_context, target_addr);
        if let Some(prototype_summary) = prototype_summary {
            if let Some(log) = restore.as_deref_mut() {
                log.prototypes.push((
                    target_ref.symbol.clone(),
                    type_context
                        .call_prototype_summaries
                        .get(&target_ref.symbol)
                        .cloned(),
                ));
            }
            if let Some(existing) = type_context
                .call_prototype_summaries
                .get_mut(&target_ref.symbol)
            {
                // The binary-wide context may already carry declaration-level
                // evidence from DWARF or a user signature.  The bounded callee
                // preview is useful supplemental ABI-slot evidence, but its
                // raw-HIR path intentionally does not run the full function
                // type overlay and can therefore be less specific.  Preserve
                // the stronger surface facts and fill only missing pointer
                // evidence from the preview.
                merge_preview_pointer_evidence(existing, prototype_summary);
            } else {
                type_context
                    .call_prototype_summaries
                    .insert(target_ref.symbol.clone(), prototype_summary);
            }
        }
        if target_returns_void
            && let Some(existing) = type_context
                .call_prototype_summaries
                .get_mut(&target_ref.symbol)
        {
            existing.returns_void = true;
        }
    }
}

/// Call sites look a callee's prototype up by name, and names are cut at `(`:
/// `emit(int)` and `emit(long)` are both `emit`. A fact proven about the body
/// at `address` may be stored under its name only while no other function goes
/// by that name, and the definition follows the same rule so both agree.
pub(super) fn call_name_is_shared(
    binary: &LoadedBinary,
    context: &NirTypeContext,
    address: u64,
) -> bool {
    let refs = || {
        context
            .call_target_refs
            .iter()
            .chain(context.iat_target_refs.iter())
    };
    let functions = || {
        binary
            .functions
            .iter()
            .map(|function| (function.address, sanitize_nir_symbol_name(&function.name)))
    };
    let names: BTreeSet<String> = functions()
        .filter(|&(at, _)| at == address)
        .map(|(_, name)| name)
        .chain(
            refs()
                .filter(|&(&at, _)| at == address)
                .map(|(_, target)| target.symbol.clone()),
        )
        .filter(|name| !name.is_empty())
        .collect();
    refs().any(|(&at, target)| at != address && names.contains(&target.symbol))
        || functions().any(|(at, name)| at != address && names.contains(&name))
}

pub(super) fn collect_direct_internal_callee_targets(pcode: &PcodeFunction) -> BTreeSet<u64> {
    let mut callees = BTreeSet::new();
    let local_addresses: BTreeSet<u64> = pcode
        .blocks
        .iter()
        .flat_map(|block| {
            std::iter::once(block.start_address).chain(block.ops.iter().map(|op| op.address))
        })
        .collect();
    callees.extend(
        masked_callee_targets(pcode)
            .into_iter()
            .filter(|address| !local_addresses.contains(address)),
    );
    for block in &pcode.blocks {
        for op in &block.ops {
            let Some(target) = op.inputs.first() else {
                continue;
            };
            match op.opcode {
                PcodeOpcode::Call => {
                    callees.insert(target.offset);
                }
                // A direct jump leaving the function (`jmp target_fn`) is a
                // tail call; without collecting it here, the tail caller never
                // receives the target's prototype summary and drops forwarded
                // argument registers.
                PcodeOpcode::Branch
                    if !target.is_constant && !local_addresses.contains(&target.offset) =>
                {
                    callees.insert(target.offset);
                }
                _ => {}
            }
        }
    }
    callees
}

pub(super) fn masked_callee_targets(pcode: &PcodeFunction) -> BTreeSet<u64> {
    let mut targets = BTreeSet::new();
    let mut spaces = None;
    for block in &pcode.blocks {
        for (idx, op) in block.ops.iter().enumerate() {
            if op.opcode != PcodeOpcode::CallInd {
                continue;
            }
            let numbering = *spaces
                .get_or_insert_with(|| fission_pcode::space::PcodeSpaceNumbering::detect(pcode));
            if let Some(address) = fission_pcode::midend::masked_call_address(block, idx, numbering)
            {
                targets.insert(address);
            }
        }
    }
    targets
}

type CalleeSummary = Option<(NirCallEffectSummary, Option<NirCallPrototypeSummary>)>;

#[derive(Clone)]
pub(super) struct CachedCalleePcode {
    pub(super) pcode: Arc<PcodeFunction>,
    /// Sized, and every path inside the size was lifted.
    pub(super) complete_decode: bool,
    /// Unsized, but every path was lifted to its end. Enough to count which
    /// argument registers the body reads; the callee's stack facts still ask
    /// for `complete_decode`.
    pub(super) lifted_every_path: bool,
    pub(super) single_pass_instructions: Option<usize>,
    /// Read off the decoded body alone, so cached with it rather than with
    /// the context-keyed summary.
    pub(super) stack_frame: NirCalleeStackFrame,
}

/// What a caller learns from one direct callee's body.
pub(super) struct PreviewCalleeFacts {
    /// `None` when the summary ran out of its work budget.
    pub(super) summaries: CalleeSummary,
    pub(super) stack_frame: NirCalleeStackFrame,
}

/// The stack facts of a decoded callee body; nothing without the whole body.
fn callee_stack_frame(
    binary: &LoadedBinary,
    pcode: &PcodeFunction,
    complete_decode: bool,
) -> NirCalleeStackFrame {
    if !complete_decode {
        return NirCalleeStackFrame::default();
    }
    let (options, register_namer) = cached_preview_render_options_and_namer(binary);
    crate::summarize_callee_stack_frame(pcode, &register_namer, options.cspec_extrapop)
}

type PreviewRenderOptionsEntry = (
    std::sync::Weak<fission_loader::loader::types::LoadedBinaryInner>,
    Arc<crate::NirRenderOptions>,
    Arc<RegisterNamer>,
);

static PREVIEW_RENDER_OPTIONS: LazyLock<Mutex<Vec<PreviewRenderOptionsEntry>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

pub(super) fn cached_preview_render_options_and_namer(
    binary: &LoadedBinary,
) -> (Arc<crate::NirRenderOptions>, Arc<RegisterNamer>) {
    let selection_axis = fission_midend_core::ir::SelectionAxis::from_env();
    if let Ok(cache) = PREVIEW_RENDER_OPTIONS.lock()
        && let Some(hit) = cache
            .iter()
            .find(|(snapshot, opts, _)| {
                binary.is_inner_snapshot(snapshot) && opts.selection_axis == selection_axis
            })
            .map(|(_, opts, namer)| (Arc::clone(opts), Arc::clone(namer)))
    {
        return hit;
    }
    let mut options = crate::seed_nir_render_options(binary);
    apply_spec_overrides(binary, &mut options);
    crate::pipeline::rust_sleigh::set_userops(
        &mut options,
        crate::pipeline::rust_sleigh::language_userops(binary)
            .as_ref()
            .clone(),
    );
    options.force_linear_structuring = true;
    options.selection_axis = selection_axis;
    let arc_opts = Arc::new(options);
    let arc_namer = Arc::new(RegisterNamer::from_options(&arc_opts));
    if let Ok(mut cache) = PREVIEW_RENDER_OPTIONS.lock() {
        cache.retain(|(snapshot, _, _)| snapshot.strong_count() > 0);
        if cache.len() >= 4 {
            cache.remove(0);
        }
        cache.push((
            binary.inner_snapshot(),
            Arc::clone(&arc_opts),
            Arc::clone(&arc_namer),
        ));
    }
    (arc_opts, arc_namer)
}

/// Callee summaries already computed, keyed by what they can actually depend
/// on.
///
/// `refine_nir_type_context_with_callee_effect_summaries` runs for every
/// function being decompiled and summarises each of its direct callees, so a
/// popular callee is rebuilt once per caller: on `bash`, 8,331 summaries for
/// 2,307 distinct targets, with one callee rebuilt **442 times**. Each rebuild
/// decodes the callee and, for small ones, builds its raw HIR -- which is
/// 22-33% of a decompile (measured by disabling the prototype half: `bash`
/// 77.4 s -> 60.7 s, `ssh` 41.8 s -> 27.8 s).
///
/// The key is the address plus the prototype summaries of the callee's *own*
/// direct callees. Those are the only context entries that can reach the
/// result -- `build_raw_hir` uses the context to type the calls inside the
/// callee, and nothing else in it is consulted. Keying on the whole context
/// instead is sound but useless: it accumulates as the caller's loop runs, so
/// it hits 26% where this hits **69%**, against 72% for an address-only key
/// that would not be sound at all.
/// Entries kept. Both caches are bounded because a session can be long
/// lived and would otherwise hold every callee of every binary it ever opened;
/// the p-code cache is the smaller of the two because it stores decoded
/// bodies, not summaries.
const CALLEE_SUMMARY_CACHE_CAPACITY: usize = 8192;
const CALLEE_PCODE_CACHE_CAPACITY: usize = 2048;

/// Callee summaries coordinated through a generation-tagged single-flight
/// LRU cache so concurrent workers outside Rayon deduplicate identical misses
/// cleanly and unwind/panics abandon only the active generation while waking
/// waiters without caching partial state.
///
/// Only threads outside the Rayon pool wait: a Rayon worker blocked here can
/// be the one the computing thread's own nested Rayon work needs, so it uses
/// [`super::single_flight::ExecutionMode::NonBlockingPool`].
pub(super) static CALLEE_SUMMARY_SINGLE_FLIGHT: LazyLock<
    super::single_flight::SingleFlightCache<(String, u64, u64), CalleeSummary>,
> = LazyLock::new(|| {
    super::single_flight::SingleFlightCache::new(
        std::num::NonZeroUsize::new(CALLEE_SUMMARY_CACHE_CAPACITY).expect("non-zero capacity"),
    )
});

/// Snapshot of single-flight contention, deduplication, failure, and lock-hold
/// counters for [`CALLEE_SUMMARY_SINGLE_FLIGHT`].
pub fn callee_summary_single_flight_metrics() -> super::single_flight::SingleFlightMetricsSnapshot {
    CALLEE_SUMMARY_SINGLE_FLIGHT.metrics_snapshot()
}

/// Callee decodes, keyed by address alone.
///
/// The decode depends on the binary and the address and nothing else, so
/// unlike the summary above it needs no context in its key. It is cached
/// separately because the summary key cannot be built without it: the key
/// names the callee's own callees, which only the decoded body knows.
static CALLEE_PCODE_CACHE: LazyLock<
    Mutex<fission_util::lru::LruCache<(String, u64), CachedCalleePcode>>,
> = LazyLock::new(|| {
    Mutex::new(fission_util::lru::LruCache::new(
        std::num::NonZeroUsize::new(CALLEE_PCODE_CACHE_CAPACITY).expect("non-zero capacity"),
    ))
});

fn lock_disposable_pcode_cache()
-> std::sync::MutexGuard<'static, fission_util::lru::LruCache<(String, u64), CachedCalleePcode>> {
    match CALLEE_PCODE_CACHE.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            tracing::warn!(
                "callee pcode cache lock poisoned; clearing disposable cache and recovering"
            );
            let mut guard = poisoned.into_inner();
            guard.clear();
            CALLEE_PCODE_CACHE.clear_poison();
            guard
        }
    }
}

struct Fnv64(u64);

impl Default for Fnv64 {
    #[inline]
    fn default() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl std::hash::Hasher for Fnv64 {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        self.0 = h;
    }
}

fn hash_prototype_summary<H: std::hash::Hasher>(summary: &NirCallPrototypeSummary, state: &mut H) {
    use std::hash::Hash;
    summary.min_arity.hash(state);
    summary.max_arity.hash(state);
    summary.locked_exact_arity.hash(state);
    summary.variadic_fixed_arity.hash(state);
    summary.returns_void.hash(state);
    summary.param_pointer_pointees.len().hash(state);
    for pointee in &summary.param_pointer_pointees {
        match pointee {
            None => 0u8.hash(state),
            Some(fission_midend_core::ir::NirCallPointerPointee::Unknown) => 1u8.hash(state),
            Some(fission_midend_core::ir::NirCallPointerPointee::Int { bits, signed }) => {
                2u8.hash(state);
                bits.hash(state);
                signed.hash(state);
            }
        }
    }
    summary.param_surface_type_names.hash(state);
}

/// Hash of the context entries a callee's summary can depend on.
pub(super) fn callee_context_key(
    callee_pcode: &PcodeFunction,
    type_context: &NirTypeContext,
) -> u64 {
    use std::borrow::Cow;
    use std::hash::{Hash, Hasher};

    if type_context.call_prototype_summaries.is_empty() {
        return 0;
    }
    let targets = collect_direct_internal_callee_targets(callee_pcode);
    if targets.is_empty() {
        return 0;
    }

    let mut entries: Vec<(Cow<'_, str>, &NirCallPrototypeSummary)> =
        Vec::with_capacity(targets.len());
    for inner in targets {
        let symbol: Cow<'_, str> = match type_context.call_target_refs.get(&inner) {
            Some(reference) => Cow::Borrowed(reference.symbol.as_str()),
            None => Cow::Owned(format!("sub_{inner:x}")),
        };
        if let Some(summary) = type_context.call_prototype_summaries.get(symbol.as_ref()) {
            entries.push((symbol, summary));
        }
    }
    if entries.is_empty() {
        return 0;
    }
    if entries.len() > 1 {
        entries.sort_unstable_by(|(a, _), (b, _)| a.as_ref().cmp(b.as_ref()));
    }
    let mut hasher = Fnv64::default();
    entries.len().hash(&mut hasher);
    for (symbol, summary) in entries {
        symbol.as_ref().hash(&mut hasher);
        hash_prototype_summary(summary, &mut hasher);
    }
    hasher.finish()
}

/// A callee's lifted body as the call and ABI analyses must read it: a user
/// operation that only computes a value is not a call. Callee decodes leave
/// the language's userop names out, so they are looked up here.
pub(super) fn with_value_userops(binary: &LoadedBinary, pcode: PcodeFunction) -> PcodeFunction {
    let userops = crate::pipeline::rust_sleigh::language_userops(binary);
    fission_pcode::with_plain_pure_userops(&pcode, &userops).unwrap_or(pcode)
}

/// Decode a direct callee's whole body, through the process-wide p-code cache.
pub(super) fn decode_direct_callee_cached(
    binary: &LoadedBinary,
    target_addr: u64,
    target_name: &str,
) -> Option<CachedCalleePcode> {
    let function = binary.function_at_exact(target_addr)?;
    if function.is_import {
        return None;
    }
    let max_bytes = direct_callee_max_bytes(binary, target_addr)?;
    let instruction_limit = direct_callee_instruction_limit(max_bytes);
    let pcode_key = (binary.hash.clone(), target_addr);
    if let Some(hit) = lock_disposable_pcode_cache().get(&pcode_key).cloned() {
        return Some(hit);
    }
    // Decoded outside the lock: two callers racing on the same callee each
    // decode it and one copy is dropped, which is cheaper than serialising
    // every callee decode in the binary behind one mutex.
    let decoded = decode_rust_sleigh_pcode_with_completion(
        binary,
        target_name,
        target_addr,
        max_bytes,
        instruction_limit,
        function.size,
        true,
        true,
    )
    .ok()?;
    let pcode = with_value_userops(binary, decoded.pcode);
    let stack_frame = callee_stack_frame(binary, &pcode, decoded.complete);
    let decoded = CachedCalleePcode {
        pcode: Arc::new(pcode),
        complete_decode: decoded.complete,
        lifted_every_path: decoded.lifted_every_path,
        single_pass_instructions: decoded.single_pass_instructions,
        stack_frame,
    };
    lock_disposable_pcode_cache().put(pcode_key, decoded.clone());
    Some(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_pcode::{PcodeBasicBlock, PcodeOp, Varnode};

    #[test]
    fn direct_callee_targets_include_external_tail_jumps_only() {
        let addr_vn = |offset: u64| Varnode {
            space_id: 3,
            offset,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let pcode = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: vec![1],
                    ops: vec![
                        PcodeOp {
                            seq_num: 0,
                            opcode: PcodeOpcode::Call,
                            address: 0x1000,
                            output: None,
                            inputs: vec![addr_vn(0x2000)],
                            asm_mnemonic: Some("call".to_string()),
                        },
                        PcodeOp {
                            seq_num: 1,
                            opcode: PcodeOpcode::Branch,
                            address: 0x1005,
                            output: None,
                            inputs: vec![addr_vn(0x1010)],
                            asm_mnemonic: Some("jmp".to_string()),
                        },
                    ],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x1010,
                    successors: vec![],
                    ops: vec![PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1010,
                        output: None,
                        inputs: vec![addr_vn(0x3000)],
                        asm_mnemonic: Some("jmp".to_string()),
                    }],
                },
            ],
        };
        let targets = collect_direct_internal_callee_targets(&pcode);
        assert_eq!(targets, BTreeSet::from([0x2000, 0x3000]));
    }

    #[test]
    fn callee_summaries_follow_proven_masked_targets_only() {
        let tmp = Varnode {
            space_id: 2,
            offset: 0x80,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let op = |opcode, output, inputs| PcodeOp {
            seq_num: 0,
            opcode,
            address: 0x1000,
            output,
            inputs,
            asm_mnemonic: None,
        };
        let mask = op(
            PcodeOpcode::IntAnd,
            Some(tmp.clone()),
            vec![Varnode::constant(0x3001, 8), Varnode::constant(-2, 8)],
        );
        let call = op(PcodeOpcode::CallInd, None, vec![tmp.clone()]);
        let partial = op(
            PcodeOpcode::Copy,
            Some(Varnode {
                size: 1,
                ..tmp.clone()
            }),
            vec![Varnode::constant(0, 1)],
        );
        let barrier = op(PcodeOpcode::Call, None, vec![Varnode::constant(0x2000, 8)]);
        let skip = op(
            PcodeOpcode::CBranch,
            None,
            vec![Varnode::constant(2, 4), tmp],
        );
        for (ops, expected) in [
            (vec![mask.clone(), call.clone()], BTreeSet::from([0x3000])),
            (vec![mask.clone(), partial, call.clone()], BTreeSet::new()),
            (
                vec![mask.clone(), barrier, call.clone()],
                BTreeSet::from([0x2000]),
            ),
            (vec![skip, mask, call], BTreeSet::new()),
        ] {
            let pcode = PcodeFunction {
                blocks: vec![PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: vec![],
                    ops,
                }],
            };
            assert_eq!(collect_direct_internal_callee_targets(&pcode), expected);
        }
    }
}
