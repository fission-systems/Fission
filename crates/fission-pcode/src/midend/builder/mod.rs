//! Lowers lifted P-code into preview HIR under [`PreviewBuilder`]: control flow, calls,
//! memory surfaces, and unsupported stubs. Counters feed [`super::ir::NirBuildStats`];
//! do not invent parallel telemetry payloads.
//!
//! Guide: `crates/fission-pcode/src/nir/builder/AGENTS.md`.

pub(super) use super::support::*;
use super::*;
use indexmap::IndexMap;
mod state;
pub(super) use state::PreviewBuilder;
use state::RegisterParamWidthUndo;

mod calls;
mod control;
mod debug;
mod entry_analysis;
mod entry_float_reads;
mod expr;
mod init;
mod join_web;
mod materialize;
mod memory;
mod split_joins;
mod ssa_checked;
mod ssa_composed_reads;
mod ssa_dead_pieces;
mod ssa_emission;
mod ssa_input_pieces;
mod ssa_lane_webs;
mod ssa_observed_bytes;
#[cfg(test)]
mod ssa_test_support;
mod stale_reads;
mod userop_effects;
// SSA analyses live in `fission-midend-ssa` (ADR 0035); the builder reaches them under
// their historical module names.
use fission_midend_ssa::{scalar_ssa, ssa_live_ranges};
pub(in crate::midend) use scalar_ssa::resolve_lifted_direct_call_target;
mod stats;
pub(super) mod switch_table;
mod telemetry;
mod type_hints;
pub(in crate::midend) use type_hints::surface_scalar_type;

use self::debug::{
    preview_builder_diag_enabled, preview_debug_enabled, preview_debug_regdump_enabled,
};
use fission_midend_core::ir::sanitize_c_identifier;
pub(in crate::midend::builder) use memory::aggregate_recovery;
use tracing::trace_span;

// Register-origin side channel: materialization (`bind_materialized_output_to_fresh_temp`,
// `ensure_live_register_binding`) records which SLEIGH register `(offset, size)` produced
// each binding here. Register values almost never keep their hw register name once
// materialized -- most get a generic `uVarN`/`iVarN` name for readability, same as
// Ghidra -- so by the time `apply_preview_type_hints` runs, matching a DWARF register
// hint by binding *name* only catches the narrow case where the raw hw name survived
// (call-result registers). Carrying the real `(offset, size)` alongside lets the
// DWARF-register-local rename in `type_hints.rs` match by identity instead, without
// adding a field to `PreHirBinding` (constructed at ~300 call sites across the workspace).
// Explicit `take` + pass-as-parameter
// into `apply_preview_type_hints` (rather than reading the thread-local inside
// `type_hints.rs`) keeps that function's tests deterministic and thread-independent.
thread_local! {
    static REGISTER_ORIGINS: std::cell::RefCell<HashMap<String, (u64, u32)>> =
        std::cell::RefCell::new(HashMap::default());
}

pub(super) fn record_register_origin(name: &str, offset: u64, size: u32) {
    REGISTER_ORIGINS.with(|slot| {
        slot.borrow_mut()
            .entry(name.to_string())
            .or_insert((offset, size));
    });
}

pub(super) fn snapshot_register_origins() -> HashMap<String, (u64, u32)> {
    REGISTER_ORIGINS.with(|slot| slot.borrow().clone())
}

pub(super) fn take_register_origins() -> HashMap<String, (u64, u32)> {
    REGISTER_ORIGINS.with(|slot| std::mem::take(&mut *slot.borrow_mut()))
}

/// Run lowering with a private register-origin side channel. Origins produced
/// by a committed candidate are merged into the parent channel; rejected or
/// failed isolated lowering is discarded without restoring builder-global
/// state from a snapshot.
pub(in crate::midend) fn with_isolated_register_origins<T, E>(
    lower: impl FnOnce() -> Result<Option<T>, E>,
) -> Result<Option<T>, E> {
    let mut parent = REGISTER_ORIGINS.with(|slot| std::mem::take(&mut *slot.borrow_mut()));
    let result = lower();
    let isolated = REGISTER_ORIGINS.with(|slot| std::mem::take(&mut *slot.borrow_mut()));
    if matches!(&result, Ok(Some(_))) {
        for (name, origin) in isolated {
            parent.entry(name).or_insert(origin);
        }
    }
    REGISTER_ORIGINS.with(|slot| *slot.borrow_mut() = parent);
    result
}

/// Run read-only trial lowering with a private register-origin channel and
/// discard every origin it produces. The caller must also use a cloned host;
/// together those two boundaries make the trial observational only.
pub(in crate::midend) fn with_discarded_register_origins<T, E>(
    lower: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let parent = REGISTER_ORIGINS.with(|slot| std::mem::take(&mut *slot.borrow_mut()));
    let result = lower();
    REGISTER_ORIGINS.with(|slot| {
        let _ = std::mem::take(&mut *slot.borrow_mut());
        *slot.borrow_mut() = parent;
    });
    result
}

/// Runs after structuring finishes (see `orchestrate.rs`'s call order) --
/// operates on the real, final `HirFunction`, not `PreHirFunction`, despite
/// living under `builder/` (historical location, not a PreHIR/HIR statement).
/// A temp's name after retyping, if its prefix no longer matches.
///
/// `next_temp_name` derives the prefix from the type, so the name is a claim
/// about it. Keeps the numeric suffix so the rename stays traceable.
fn retemp_name(ty: &NirType, current: &str) -> Option<String> {
    let want = match ty {
        NirType::Bool => "bVar",
        NirType::Int {
            bits: 32,
            signed: true,
        } => "iVar",
        NirType::Int {
            bits: 32,
            signed: false,
        } => "uVar",
        _ => return None,
    };
    let suffix = current
        .strip_prefix("bVar")
        .or_else(|| current.strip_prefix("iVar"))
        .or_else(|| current.strip_prefix("uVar"))?;
    if current.starts_with(want) {
        return None;
    }
    Some(format!("{want}{suffix}"))
}

pub(super) fn apply_preview_type_hints(
    func: &mut HirFunction,
    context: &PreviewTypeContext,
    register_origins: &HashMap<String, (u64, u32)>,
) -> PreviewHintStats {
    apply_preview_type_hints_with_stack_bias_and_pointer_size(
        func,
        context,
        register_origins,
        None,
        8,
    )
}

#[cfg(test)]
pub(super) fn apply_preview_type_hints_with_stack_bias(
    func: &mut HirFunction,
    context: &PreviewTypeContext,
    register_origins: &HashMap<String, (u64, u32)>,
    debug_cfa_stack_offset_bias: Option<i64>,
) -> PreviewHintStats {
    apply_preview_type_hints_with_stack_bias_and_pointer_size(
        func,
        context,
        register_origins,
        debug_cfa_stack_offset_bias,
        8,
    )
}

pub(super) fn apply_preview_type_hints_with_stack_bias_and_pointer_size(
    func: &mut HirFunction,
    context: &PreviewTypeContext,
    register_origins: &HashMap<String, (u64, u32)>,
    debug_cfa_stack_offset_bias: Option<i64>,
    pointer_size: u32,
) -> PreviewHintStats {
    type_hints::apply_preview_type_hints(
        func,
        context,
        register_origins,
        debug_cfa_stack_offset_bias,
        pointer_size,
        type_hints::HintReach::Typedefs,
    )
}

/// [`apply_preview_type_hints_with_stack_bias_and_pointer_size`] using only
/// what a surface name itself spells.
pub(super) fn apply_declared_type_hints(
    func: &mut HirFunction,
    context: &PreviewTypeContext,
    register_origins: &HashMap<String, (u64, u32)>,
    debug_cfa_stack_offset_bias: Option<i64>,
    pointer_size: u32,
) -> PreviewHintStats {
    type_hints::apply_preview_type_hints(
        func,
        context,
        register_origins,
        debug_cfa_stack_offset_bias,
        pointer_size,
        type_hints::HintReach::Declared,
    )
}

#[cfg(test)]
pub(super) fn apply_pre_hir_debug_array_hints(
    func: &mut PreHirFunction,
    context: &PreviewTypeContext,
    debug_cfa_stack_offset_bias: Option<i64>,
) -> usize {
    apply_pre_hir_debug_array_hints_with_pointer_size(func, context, debug_cfa_stack_offset_bias, 8)
}

pub(super) fn apply_pre_hir_debug_array_hints_with_pointer_size(
    func: &mut PreHirFunction,
    context: &PreviewTypeContext,
    debug_cfa_stack_offset_bias: Option<i64>,
    pointer_size: u32,
) -> usize {
    type_hints::apply_pre_hir_debug_array_hints(
        func,
        context,
        debug_cfa_stack_offset_bias,
        pointer_size,
    )
}

fn seed_callee_summaries_from_type_context(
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

/// Use the address-resolved symbol identity for a function definition when
/// the same program context uses that identity at call sites. The original
/// loader name remains in builder state for name-based analysis; this only
/// selects the HIR symbol that the C renderer presents.
fn resolved_hir_function_name(
    name: &str,
    address: u64,
    type_context: Option<&PreviewTypeContext>,
) -> String {
    let raw_name = type_context
        .and_then(|context| context.call_target_refs.get(&address))
        .map(|target| target.symbol.as_str())
        .unwrap_or(name);
    sanitize_c_identifier(raw_name)
}

#[cfg(test)]
pub(super) fn collect_local_surface_hints(
    body: &[HirStmt],
    pointer_hints: &HashMap<String, PreviewCallParamRule>,
    func: &HirFunction,
    local_hints: &mut HashMap<String, String>,
) {
    let alias_collector = type_hints::StackAliasCollector::new(func, 8);
    type_hints::collect_local_surface_hints(
        body,
        pointer_hints,
        func,
        &alias_collector,
        8,
        local_hints,
    );
}

// TEMP DIAGNOSTIC: memory-buffered trace of temp-name allocation, gated by
// FISSION_TEMP_TRACE. Dumped once per build_hir call (not per-call
// eprintln, which perturbs timing enough to mask the bug it's meant to
// find). Used to locate where an ELF-format-specific temp-counter drift
// starts between a "good" and "bad" process run.
thread_local! {
    static TEMP_NAME_TRACE: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
}

fn temp_name_trace_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("FISSION_TEMP_TRACE").is_some())
}

/// Whether `FISSION_KEYDBG` asks for a line per minted name. Read once: the
/// check sits on the path of every materialized definition, and each read of
/// the environment takes the process-wide environment lock.
fn key_debug_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("FISSION_KEYDBG").is_some())
}

impl<'a> PreviewBuilder<'a> {
    /// Return the proven translation from a DWARF CFA-relative stack offset
    /// to the builder's canonical stack-slot coordinate.  The builder keeps
    /// this knowledge because the CFA relation depends on the entry prologue;
    /// the loader must not guess it from a raw debug offset.
    pub(super) fn debug_cfa_stack_offset_bias(&self) -> Option<i64> {
        let pointer_size = i64::from(self.options.pointer_size);
        match self.options.calling_convention {
            CallingConvention::WindowsX64
            | CallingConvention::SystemVAmd64
            | CallingConvention::X86_32 => {
                if self.entry_frame_pointer_established {
                    // The canonical RBP/RSP coordinate is one word below
                    // entry RSP, while the x86 CFA is one word above it.
                    Some(pointer_size.checked_mul(2)?)
                } else {
                    // Without a frame pointer, bindings are relative to the
                    // steady-state RSP established by the prologue.
                    self.stack_frame_size.checked_add(pointer_size)
                }
            }
            CallingConvention::Arm32 | CallingConvention::AArch64 => {
                // ARM-family calls keep the return address in a link
                // register, so CFA is entry SP rather than entry SP plus a
                // pushed return address.
                Some(self.stack_frame_size)
            }
            _ => None,
        }
    }

    /// Each stack slot's offset from the canonical frame address (the stack
    /// pointer before the call that entered the function), by binding name.
    ///
    /// A slot's own offset is measured from the register it was addressed
    /// through, and one frame can hold both kinds: `[rbp-0x110]` and the
    /// whole-frame backing, which counts from the steady-state stack pointer.
    /// So the relation is per slot, not per function. A slot whose base has
    /// no proven relation to the CFA (an ARM frame pointer) is left out.
    pub(super) fn stack_slot_cfa_offsets(&self) -> std::collections::BTreeMap<String, i64> {
        let pointer_size = i64::from(self.options.pointer_size);
        let (steady_to_cfa, frame_pointer_to_cfa) = match self.options.calling_convention {
            CallingConvention::WindowsX64
            | CallingConvention::SystemVAmd64
            | CallingConvention::X86_32 => (
                // The steady-state stack pointer sits the frame below entry,
                // and entry sits the pushed return address below the CFA.
                self.stack_frame_size.checked_add(pointer_size),
                // The frame pointer is one word (the saved one) below entry.
                self.entry_frame_pointer_established
                    .then(|| pointer_size.checked_mul(2))
                    .flatten(),
            ),
            // The return address stays in a link register: entry is the CFA.
            CallingConvention::Arm32 | CallingConvention::AArch64 => {
                (Some(self.stack_frame_size), None)
            }
            _ => (None, None),
        };
        self.locals
            .iter()
            .filter_map(|(offset, slot)| {
                let to_cfa = match slot.base {
                    StackBase::Rsp => steady_to_cfa,
                    StackBase::Rbp => frame_pointer_to_cfa,
                }?;
                Some((slot.name.clone(), offset.checked_sub(to_cfa)?))
            })
            .collect()
    }

    /// Each stack slot by the name the builder gave it, with its builder
    /// offset (the coordinate a binding's `StackOffset` origin uses).
    pub(super) fn stack_slot_offsets(&self) -> Vec<(String, i64)> {
        self.locals
            .iter()
            .map(|(offset, slot)| (slot.name.clone(), *offset))
            .collect()
    }

    fn binding_name_exists(&self, name: &str) -> bool {
        self.temps.contains_key(name) || self.used_param_local_names.contains(name)
    }

    fn next_unused_temp_binding_name(&mut self, ty: &NirType) -> String {
        loop {
            let before_id = self.temp_next_id;
            let candidate = next_temp_name(ty, &mut self.temp_next_id);
            if !self.binding_name_exists(&candidate) {
                if temp_name_trace_enabled() {
                    TEMP_NAME_TRACE
                        .with(|t| t.borrow_mut().push(format!("{before_id}->{candidate}")));
                }
                return candidate;
            }
        }
    }

    pub(super) fn bind_materialized_output_to_fresh_temp(
        &mut self,
        op: &PcodeOp,
        output: &Varnode,
        ty: NirType,
        preserve_materialization: bool,
    ) -> String {
        let name = self.next_unused_temp_binding_name(&ty);
        let origin = if preserve_materialization {
            NirBindingOrigin::TempPreserved
        } else {
            NirBindingOrigin::Temp
        };
        if is_register_space_id(output.space_id) {
            record_register_origin(&name, output.offset, output.size);
        }
        self.temps.insert(
            name.clone(),
            PreHirBinding {
                name: name.clone(),
                ty,
                surface_type_name: None,
                origin: Some(origin),
                initializer: None,
            },
        );
        if preserve_materialization {
            self.telemetry
                .materialization
                .materialization_stabilized_count += 1;
        }
        self.materialized_vns
            .insert(MaterializedVarnodeKey::new(output, op), name.clone());
        self.invalidate_materialization_dependent_caches();
        name
    }

    /// Resolve a block index (which may be a virtual split node) to the
    /// corresponding P-code block index.  Virtual blocks (index ≥ pcode.blocks.len())
    /// are created by node-splitting and share content with the original block.
    #[inline]
    pub(crate) fn pcode_block_idx(&self, idx: usize) -> usize {
        let original_count = self.pcode.blocks.len();
        if idx < original_count {
            idx
        } else {
            let v_idx = idx - original_count;
            self.virtual_block_map
                .get(v_idx)
                .copied()
                .unwrap_or(idx % original_count.max(1))
        }
    }

    #[inline]
    pub(crate) fn pcode_block(&self, idx: usize) -> &crate::pcode::PcodeBasicBlock {
        &self.pcode.blocks[self.pcode_block_idx(idx)]
    }

    #[inline]
    pub(crate) fn block_start_address(&self, idx: usize) -> u64 {
        self.pcode_block(idx).start_address
    }

    #[inline]
    pub(crate) fn block_count(&self) -> usize {
        self.pcode.blocks.len() + self.virtual_block_map.len()
    }

    /// Extend the emitted block-identity table for node-split clones.
    ///
    /// `virtual_block_map` preserves the p-code body source, while
    /// `block_target_keys` preserves the CFG-node identity. Keeping those two
    /// concerns separate is essential: two CFG nodes may intentionally share
    /// one p-code block after node splitting, but they must never share a
    /// label or branch target key in the emitted PreHIR.
    pub(crate) fn extend_virtual_block_target_keys(&mut self, originals: &[usize]) {
        for &original_idx in originals {
            let key = allocate_virtual_block_target_key(
                self.pcode,
                &self.block_target_keys,
                original_idx,
            );
            let virtual_idx = self.block_target_keys.len();
            self.block_target_keys.push(key);
            self.target_key_to_index.insert(key, virtual_idx);
        }
    }

    fn should_suppress_entry_register_params(&self, name: &str, address: u64) -> bool {
        let normalized_name = name.trim_start_matches('_');
        let is_cspec_alloca_probe_target =
            self.options
                .cspec_alloca_probe_targets
                .iter()
                .any(|target| {
                    target
                        .trim_start_matches('_')
                        .eq_ignore_ascii_case(normalized_name)
                });
        if is_compiler_runtime_param_suppressed_name(name) || is_cspec_alloca_probe_target {
            return true;
        }
        self.binary
            .is_some_and(|binary| binary.entry_point != 0 && binary.entry_point == address)
    }

    /// Build the function-level normalization context used to compare
    /// alternative structured bodies. The returned shell is detached from
    /// builder state; callers replace `body` on a clone for each candidate.
    /// Push operand-side metatype evidence onto the builder's own slots.
    fn apply_operand_metatypes_to_slots(&mut self, body: &mut [PreHirStmt]) {
        if self.operand_metatypes.is_empty() {
            fission_midend_core::operand_metatypes::set_operand_metatype_names(HashSet::default());
            return;
        }
        let evidence = std::mem::take(&mut self.operand_metatypes);
        let (mut matched, mut refined) = (0usize, 0usize);
        let (mut r_param, mut r_local, mut r_temp) = (0usize, 0usize, 0usize);
        let mut refined_names: HashSet<String> = HashSet::default();
        let diag = std::env::var_os("FISSION_METATYPE_DIAG").is_some();
        for binding in self.params.values_mut() {
            if let Some(meta) = evidence.get(&binding.name) {
                matched += 1;
                if let Some(ty) = type_hints::refine_with_operand_metatype(&binding.ty, *meta) {
                    binding.ty = ty;
                    refined += 1;
                    r_param += 1;
                    refined_names.insert(binding.name.clone());
                }
            }
        }
        for slot in self.locals.values_mut() {
            if let Some(meta) = evidence.get(&slot.name) {
                matched += 1;
                if let Some(ty) = type_hints::refine_with_operand_metatype(&slot.ty, *meta) {
                    slot.ty = ty;
                    refined += 1;
                    r_local += 1;
                    refined_names.insert(slot.name.clone());
                }
            }
        }
        // Temporaries carry their type in their name (`next_temp_name`:
        // `iVar`/`uVar`/`bVar`), and the name was chosen when the temp was
        // created -- before this evidence existed. Retyping without renaming
        // prints `int uVar57`, where the prefix contradicts the declaration.
        // Collect renames and apply them to the body in one pass.
        let mut renames: Vec<(String, String)> = Vec::new();
        let mut retyped: Vec<(String, PreHirBinding)> = Vec::new();
        for (key, binding) in self.temps.iter() {
            let Some(meta) = evidence.get(&binding.name) else {
                continue;
            };
            matched += 1;
            let Some(ty) = type_hints::refine_with_operand_metatype(&binding.ty, *meta) else {
                continue;
            };
            refined += 1;
            r_temp += 1;
            let mut updated = binding.clone();
            updated.ty = ty;
            let renamed = retemp_name(&updated.ty, &updated.name);
            if let Some(new_name) = renamed {
                renames.push((updated.name.clone(), new_name.clone()));
                updated.name = new_name;
            }
            refined_names.insert(updated.name.clone());
            retyped.push((key.clone(), updated));
        }
        for (key, updated) in retyped {
            let renamed_key = updated.name.clone();
            self.temps.remove(&key);
            self.temps.insert(renamed_key, updated);
        }
        if !renames.is_empty() {
            fission_midend_prehir::util::var_rename::rename_vars_in_stmts(body, &renames);
        }
        self.join_web.renamed_temps = renames.into_iter().collect();
        // Hand the refined names to the normalizer. Without this the seed
        // enters `type_flow` indistinguishable from a width guess and can never
        // propagate out of the temporary it landed on -- which is where 97.8%
        // of them land, and why seeding alone moved the type metric by one
        // variable across 24 binaries.
        // Always set, never conditionally: an empty set has to overwrite the
        // previous function's names, or a function with no evidence of its own
        // inherits them.
        fission_midend_core::operand_metatypes::set_operand_metatype_names(refined_names);
        if diag {
            eprintln!(
                "[METATYPE] evidence={} matched={} refined={} r_param={} r_local={} r_temp={}",
                evidence.len(),
                matched,
                refined,
                r_param,
                r_local,
                r_temp
            );
        }
    }

    pub(crate) fn quality_function_shell(&self) -> PreHirFunction {
        PreHirFunction {
            name: self.current_function_name.clone().unwrap_or_default(),
            params: self.params.values().cloned().collect(),
            variadic_fixed_arity: self
                .type_context
                .and_then(|context| context.function_hints.as_ref())
                .and_then(|hints| hints.variadic_fixed_arity),
            locals: self
                .locals
                .iter()
                .map(|(offset, slot)| PreHirBinding {
                    name: slot.name.clone(),
                    ty: slot.ty.clone(),
                    surface_type_name: None,
                    origin: Some(match slot.origin {
                        NirBindingOrigin::StackOffset(_)
                        | NirBindingOrigin::HomeSlot(_)
                        | NirBindingOrigin::OutgoingArgSlot(_)
                        | NirBindingOrigin::VaRegion
                        | NirBindingOrigin::ReturnScaffold => slot.origin,
                        _ => NirBindingOrigin::StackOffset(*offset),
                    }),
                    initializer: None,
                })
                .chain(self.temps.values().cloned())
                .collect(),
            body: Vec::new(),
            calling_convention: self.options.calling_convention,
            int_param_offsets: self.options.cspec_param_offsets.clone().unwrap_or_default(),
            float_param_offsets: self
                .options
                .cspec_float_param_offsets
                .clone()
                .unwrap_or_default(),
            float_param_regs: self
                .options
                .cspec_float_param_regs
                .clone()
                .unwrap_or_default(),
            float_shares_int_slots: self.options.cspec_float_shares_int_slots,
            abi_register_names: abi_register_names(self.register_namer(), self.options),
            is_64bit: self.options.is_64bit,
            is_big_endian: self.options.is_big_endian,
            suppress_entry_register_params: self.suppress_entry_register_params,
            ..PreHirFunction::default()
        }
    }

    /// Lower every block of the function into its statement list.
    pub(super) fn lower_function_body(&mut self) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
        let mut body = Vec::new();
        if self.pcode.blocks.len() == 1 {
            if preview_builder_diag_enabled() {
                eprintln!(
                    "[DIAG] build_hir single_block_start: block=0x{:x} ops={}",
                    self.pcode.blocks[0].start_address,
                    self.pcode.blocks[0].ops.len()
                );
            }
            let block = &self.pcode.blocks[0];
            let own_addr = block.start_address;
            let mut self_referencing = false;
            body.extend(self.lower_block_stmts(block)?);
            match self.lower_block_terminator(0)? {
                LoweredTerminator::Return(expr, origin) => {
                    body.push(PreHirStmt::Return(expr, origin))
                }
                LoweredTerminator::Fallthrough(None) => {}
                LoweredTerminator::Fallthrough(Some(target)) | LoweredTerminator::Goto(target) => {
                    self_referencing |= target == own_addr;
                    body.push(PreHirStmt::Goto(block_label(target)))
                }
                LoweredTerminator::Cond {
                    cond,
                    true_target,
                    false_target,
                    ..
                } => {
                    self_referencing |= true_target == own_addr || false_target == Some(own_addr);
                    body.push(PreHirStmt::If {
                        origin: Default::default(),
                        cond,
                        then_body: vec![PreHirStmt::Goto(block_label(true_target))].into(),
                        else_body: false_target
                            .map(block_label)
                            .map(PreHirStmt::Goto)
                            .into_iter()
                            .collect::<Vec<_>>()
                            .into(),
                    })
                }
                LoweredTerminator::Unsupported {
                    evidence,
                    target_expr,
                } => {
                    self.record_unsupported_inventory_event(
                        "build_hir_single_block_unsupported_terminator",
                        None,
                        None,
                        None,
                        Some(block.start_address),
                        None,
                        false,
                        "hir_unsupported_emit",
                    );
                    body.push(self.emit_unsupported_control_surface(evidence, target_expr));
                }
                LoweredTerminator::Switch {
                    expr,
                    targets,
                    default_target,
                    min_val,
                    proof,
                    ..
                } => {
                    self_referencing |=
                        targets.contains(&own_addr) || default_target == Some(own_addr);
                    let emit_ready =
                        crate::midend::structuring::EmitReadyDecision::from_dispatcher_proof(
                            proof.as_ref(),
                        );
                    if !emit_ready.emit_ready {
                        let evidence = UnsupportedControlEvidence {
                            opcode: "Switch".to_string(),
                            source_block: Some(block.start_address),
                            target_expr: Some(print_prehir_expr(&expr)),
                            successor_targets: targets.clone(),
                            failure_family: UnsupportedControlFamily::NonStructuralDispatcher,
                            surface: IndirectControlSurface::DispatcherLike,
                            confidence: 40,
                        };
                        body.push(self.emit_unsupported_control_surface(evidence, Some(expr)));
                    } else {
                        let (case_values, used_proof_payload) = recovered_switch_case_values(
                            &targets,
                            default_target,
                            min_val,
                            proof.as_ref(),
                        );
                        if used_proof_payload {
                            self.telemetry.dispatcher.proof_payload_direct_emit_count += 1;
                        }
                        let cases = case_values
                            .into_iter()
                            .map(|(value, target)| fission_midend_prehir::PreHirSwitchCase {
                                values: vec![value],
                                body: vec![PreHirStmt::Goto(block_label(target))].into(),
                            })
                            .collect();
                        body.push(PreHirStmt::Switch {
                            origin: Default::default(),
                            expr,
                            cases,
                            default: default_target
                                .map(block_label)
                                .map(PreHirStmt::Goto)
                                .into_iter()
                                .collect::<Vec<_>>()
                                .into(),
                        });
                    }
                }
            }
            // A single-block function's own block never gets an explicit
            // `Label` -- normal execution just falls into it. But a branch
            // back to `own_addr` is a genuine self-loop (there's no other
            // block it could target), and the `Goto`/`If`/`Switch` arms
            // above already emitted a reference to that address assuming
            // one exists. Backfill it so the goto isn't dangling.
            if self_referencing {
                body.insert(0, PreHirStmt::Label(block_label(own_addr)));
            }
            if preview_builder_diag_enabled() {
                eprintln!("[DIAG] build_hir single_block_done: stmts={}", body.len());
            }
        } else {
            if preview_builder_diag_enabled() {
                eprintln!(
                    "[DIAG] build_hir multiblock_start: blocks={} ops={}",
                    self.pcode.blocks.len(),
                    self.pcode
                        .blocks
                        .iter()
                        .map(|block| block.ops.len())
                        .sum::<usize>()
                );
            }
            let structuring_start = std::time::Instant::now();
            body = self.build_multiblock_body()?;
            self.telemetry.core.structuring_duration_ms +=
                structuring_start.elapsed().as_millis() as usize;
            // Structuring treats an exhausted budget like an exhausted
            // structuring limit and degrades; the function still fails closed.
            MlilPreviewError::work_budget_checkpoint()?;
            if preview_builder_diag_enabled() {
                eprintln!("[DIAG] build_hir multiblock_done: stmts={}", body.len());
            }
        }
        Ok(body)
    }

    fn build_hir_pass(
        &mut self,
        name: &str,
        address: u64,
    ) -> Result<PreHirFunction, MlilPreviewError> {
        self.build_hir_pass_with_checkpoint(name, address, &mut None)
    }

    /// One full lowering of the function. When the function can have a join
    /// web, `checkpoint` receives the builder as it stands once the prelude is
    /// done, so a rebuild can resume there.
    fn build_hir_pass_with_checkpoint(
        &mut self,
        name: &str,
        address: u64,
        checkpoint: &mut Option<join_web::JoinWebCheckpoint<'a>>,
    ) -> Result<PreHirFunction, MlilPreviewError> {
        let _build = trace_span!(
            "preview_build_hir",
            fn_name = name,
            address = address,
            blocks = self.pcode.blocks.len()
        )
        .entered();
        self.run_prelude(name, address)?;
        if self.join_web.seed.is_none()
            && !self.join_web.repair_disabled
            && self.join_web_may_apply()
        {
            let mut builder = self.clone();
            // A clone shares these two with its original. The rebuild
            // resumes from here as a fresh builder would, so it gets its own
            // counters at the values the prelude left.
            builder.structuring_total_work_units = std::rc::Rc::new(std::cell::Cell::new(
                self.structuring_total_work_units.get(),
            ));
            builder.resource_usage = std::rc::Rc::new((*self.resource_usage).clone());
            *checkpoint = Some(join_web::JoinWebCheckpoint {
                builder,
                origins: snapshot_register_origins(),
            });
        }
        self.build_hir_after_prelude(name, address)
    }

    /// Everything a lowering does before it plans join webs and lowers a body.
    fn run_prelude(&mut self, name: &str, address: u64) -> Result<(), MlilPreviewError> {
        self.current_function_name = Some(name.to_string());
        if self.should_suppress_entry_register_params(name, address) {
            self.register_param_aliases.clear();
            self.suppress_entry_register_params = true;
        }
        if self.pcode.blocks.is_empty() {
            return Err(MlilPreviewError::UnsupportedPattern("empty pcode"));
        }
        if fission_core::cancellation::is_current_cancelled() {
            return Err(MlilPreviewError::UnsupportedPattern("cancelled"));
        }
        MlilPreviewError::work_budget_checkpoint()?;

        let scalar_ssa_checked = self.run_incremental_heritage()?;
        if fission_core::cancellation::is_current_cancelled() {
            return Err(MlilPreviewError::UnsupportedPattern("cancelled"));
        }
        MlilPreviewError::work_budget_checkpoint()?;
        self.prime_call_result_bindings();
        self.prepare_checked_ssa_emission(scalar_ssa_checked);
        self.plan_composed_reads(scalar_ssa_checked);
        Ok(())
    }

    /// The part of a lowering that follows the prelude (heritage, call-result
    /// priming, SSA emission plan): the join-web plan, the body and the
    /// function surface.
    fn build_hir_after_prelude(
        &mut self,
        name: &str,
        address: u64,
    ) -> Result<PreHirFunction, MlilPreviewError> {
        if !self.prepare_join_web_emission() {
            return Err(MlilPreviewError::UnsupportedPattern(
                "join web repair declined",
            ));
        }
        self.plan_exact_call_argument_merges();
        if fission_core::cancellation::is_current_cancelled() {
            return Err(MlilPreviewError::UnsupportedPattern("cancelled"));
        }
        MlilPreviewError::work_budget_checkpoint()?;

        let mut body = self.lower_body_keeping_call_argument_promises()?;
        self.finish_composed_reads(&mut body);
        if self.join_web.seed.is_none() && !self.join_web.repair_disabled {
            self.detect_join_webs(address);
        }
        self.drop_return_values(&mut body);

        let (has_bare_return, has_value_return) = Self::return_surface_shape(&body);
        let return_type = body
            .iter()
            .rev()
            .find_map(|stmt| match stmt {
                PreHirStmt::Return(Some(expr), _) => Some(expr_type(expr)),
                PreHirStmt::Return(None, _) => Some(NirType::Unknown),
                _ => None,
            })
            .unwrap_or(NirType::Unknown);

        self.trace_materialize_owner_repartition_summary();

        if preview_builder_diag_enabled() {
            // Entry FP evidence is not yet a source-level prototype. Report
            // the carrier/lane facts without manufacturing scalar/vector types
            // or a source order for independent register-bank ABIs.
            if let Some(line) = self.entry_fp_reads_diag(name, address) {
                eprintln!("{line}");
            }
            let violations = self.scan_cover_violations();
            if !violations.is_empty() {
                eprintln!(
                    "[DIAG] cover_violations fn={name} addr=0x{address:x} count={}",
                    violations.len()
                );
                for violation in &violations {
                    eprintln!(
                        "[DIAG] cover_violation name={} high_a={} high_b={}",
                        violation.name, violation.high_a.0, violation.high_b.0
                    );
                }
            }
            let stack_ambiguities = self.scan_stack_slot_size_ambiguities();
            if !stack_ambiguities.is_empty() {
                eprintln!(
                    "[DIAG] stack_slot_size_ambiguities fn={name} addr=0x{address:x} count={}",
                    stack_ambiguities.len()
                );
                for ambiguity in &stack_ambiguities {
                    eprintln!(
                        "[DIAG] stack_slot_size_ambiguity name={} offset={} sizes={:?}",
                        ambiguity.name, ambiguity.offset, ambiguity.sizes
                    );
                }
            }
            let stack_cover_violations = self.scan_stack_slot_cover_violations();
            if !stack_cover_violations.is_empty() {
                eprintln!(
                    "[DIAG] stack_slot_cover_violations fn={name} addr=0x{address:x} count={}",
                    stack_cover_violations.len()
                );
                for violation in &stack_cover_violations {
                    eprintln!(
                        "[DIAG] stack_slot_cover_violation name={} offset={} high_a={} high_b={}",
                        violation.name, violation.offset, violation.high_a.0, violation.high_b.0
                    );
                }
            }
        }

        if temp_name_trace_enabled() {
            TEMP_NAME_TRACE.with(|t| {
                let mut trace = t.borrow_mut();
                eprintln!(
                    "[TEMP_TRACE] fn={name} addr=0x{address:x} count={} seq={}",
                    trace.len(),
                    trace.join(",")
                );
                trace.clear();
            });
        }

        self.apply_x86_32_stack_purge_arity_floor();
        // Operand-side metatypes, seeded during lowering. Applied here, on the
        // builder's own slots, because the p-code op-code they came from is
        // gone by the time the HIR reaches `apply_preview_type_hints`.
        self.apply_operand_metatypes_to_slots(&mut body);

        let callee_summaries = self
            .type_context
            .map(seed_callee_summaries_from_type_context)
            .unwrap_or_default();

        Ok(PreHirFunction {
            name: resolved_hir_function_name(name, address, self.type_context),
            params: self.params.values().cloned().collect(),
            variadic_fixed_arity: self
                .type_context
                .and_then(|context| context.function_hints.as_ref())
                .and_then(|hints| hints.variadic_fixed_arity),
            locals: self
                .locals
                .iter()
                .map(|(offset, slot)| PreHirBinding {
                    name: slot.name.clone(),
                    ty: slot.ty.clone(),
                    surface_type_name: None,
                    origin: Some(match slot.origin {
                        NirBindingOrigin::StackOffset(_)
                        | NirBindingOrigin::HomeSlot(_)
                        | NirBindingOrigin::OutgoingArgSlot(_)
                        | NirBindingOrigin::VaRegion
                        | NirBindingOrigin::ReturnScaffold => slot.origin,
                        _ => NirBindingOrigin::StackOffset(*offset),
                    }),
                    initializer: None,
                })
                .chain(self.temps.values().cloned())
                .collect(),
            return_type,
            surface_return_type_name: (has_bare_return && !has_value_return)
                .then(|| "void".to_string()),
            body,
            calling_convention: self.options.calling_convention,
            int_param_offsets: self.options.cspec_param_offsets.clone().unwrap_or_default(),
            float_param_offsets: self
                .options
                .cspec_float_param_offsets
                .clone()
                .unwrap_or_default(),
            float_param_regs: self
                .options
                .cspec_float_param_regs
                .clone()
                .unwrap_or_default(),
            float_shares_int_slots: self.options.cspec_float_shares_int_slots,
            abi_register_names: abi_register_names(self.register_namer(), self.options),
            is_64bit: self.options.is_64bit,
            is_big_endian: self.options.is_big_endian,
            suppress_entry_register_params: self.suppress_entry_register_params,
            callee_observed_max_arity: IndexMap::new(),
            callee_summaries: callee_summaries.into(),
        })
    }

    fn return_surface_shape(stmts: &[PreHirStmt]) -> (bool, bool) {
        let mut has_bare_return = false;
        let mut has_value_return = false;
        for stmt in stmts {
            match stmt {
                PreHirStmt::Return(None, _) => has_bare_return = true,
                PreHirStmt::Return(Some(_), _) => has_value_return = true,
                PreHirStmt::Block(body)
                | PreHirStmt::While { body, .. }
                | PreHirStmt::DoWhile { body, .. }
                | PreHirStmt::For { body, .. } => {
                    let (bare, value) = Self::return_surface_shape(body);
                    has_bare_return |= bare;
                    has_value_return |= value;
                }
                PreHirStmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    let (then_bare, then_value) = Self::return_surface_shape(then_body);
                    let (else_bare, else_value) = Self::return_surface_shape(else_body);
                    has_bare_return |= then_bare || else_bare;
                    has_value_return |= then_value || else_value;
                }
                PreHirStmt::Switch { cases, default, .. } => {
                    for case in cases {
                        let (bare, value) = Self::return_surface_shape(&case.body);
                        has_bare_return |= bare;
                        has_value_return |= value;
                    }
                    let (bare, value) = Self::return_surface_shape(default);
                    has_bare_return |= bare;
                    has_value_return |= value;
                }
                PreHirStmt::Assign { .. }
                | PreHirStmt::Expr(_, _)
                | PreHirStmt::VaStart { .. }
                | PreHirStmt::Label(_)
                | PreHirStmt::Goto(_)
                | PreHirStmt::Break
                | PreHirStmt::Continue => {}
            }
        }
        (has_bare_return, has_value_return)
    }

    pub(crate) fn build_unsupported_control_evidence(
        &mut self,
        opcode: PcodeOpcode,
        source_block: Option<u64>,
        target_expr: Option<&PreHirExpr>,
        successor_targets: Vec<u64>,
        failure_family: UnsupportedControlFamily,
        surface: IndirectControlSurface,
        confidence: u8,
    ) -> UnsupportedControlEvidence {
        match surface {
            IndirectControlSurface::CallInd => {
                self.telemetry
                    .indirect_control
                    .unsupported_indirect_call_count += 1;
            }
            IndirectControlSurface::BranchInd | IndirectControlSurface::SwitchLike => {
                self.telemetry
                    .indirect_control
                    .unsupported_indirect_control_count += 1;
            }
            IndirectControlSurface::DispatcherLike => {}
        }
        if matches!(failure_family, UnsupportedControlFamily::ExternalTarget) {
            self.telemetry
                .indirect_control
                .unsupported_external_target_count += 1;
        }
        UnsupportedControlEvidence {
            opcode: format!("{opcode:?}"),
            source_block,
            target_expr: target_expr.map(print_prehir_expr),
            successor_targets,
            failure_family,
            surface,
            confidence,
        }
    }

    pub(crate) fn emit_unsupported_control_surface(
        &mut self,
        evidence: UnsupportedControlEvidence,
        target_expr: Option<PreHirExpr>,
    ) -> PreHirStmt {
        // Whatever this becomes -- a tail call, its `return`, an indirect
        // jump -- stands for the transfer that ends the source block.
        let origin = evidence
            .source_block
            .and_then(|start| self.pcode.blocks.iter().find(|b| b.start_address == start))
            .and_then(|block| {
                self.block_terminator_index(block)
                    .and_then(|term_idx| block.ops.get(term_idx))
            })
            .map_or(StmtOrigin::NONE, |op| StmtOrigin::at(op.address));
        let mut stmt = self.emit_unsupported_control_surface_unstamped(evidence, target_expr);
        fill_stmt_origins(std::slice::from_mut(&mut stmt), origin);
        stmt
    }

    fn emit_unsupported_control_surface_unstamped(
        &mut self,
        evidence: UnsupportedControlEvidence,
        target_expr: Option<PreHirExpr>,
    ) -> PreHirStmt {
        if matches!(
            evidence.surface,
            IndirectControlSurface::BranchInd | IndirectControlSurface::SwitchLike
        ) && let Some(PreHirExpr::Call { .. }) = target_expr.as_ref()
        {
            // Every site that reaches here (`recover_known_external_tail_call_expr`,
            // `recover_tail_call_expr_from_target_expr`,
            // `recover_tail_call_expr_from_branchind_target`) only produces a
            // `Call` target_expr when it has recovered a genuine tail call --
            // control permanently leaves this function via an unconditional
            // jump into the callee. A value-bearing callee result is therefore
            // this function's return; an exact declared-void call remains an
            // expression followed by a bare return. That holds regardless of
            // whether the underlying p-code opcode was a real `BranchInd` (register-
            // indirect jump) or a direct `Branch` to a statically-known
            // address (`evidence.opcode` used to gate on the literal string
            // `"BranchInd"` here, which silently dropped the `return` for
            // every direct-address tail call -- `jmp known_func` rendered as
            // a bare `known_func();` statement with fallthrough implied,
            // instead of `return known_func();`).
            let result_is_proven_non_source = matches!(
                target_expr.as_ref(),
                Some(PreHirExpr::Call { target, .. })
                    if self.call_result_is_proven_non_source(target)
            );
            if result_is_proven_non_source {
                let call = target_expr.expect("call target was checked above");
                return PreHirStmt::Block(
                    vec![
                        PreHirStmt::Expr(call, Default::default()),
                        PreHirStmt::Return(None, Default::default()),
                    ]
                    .into(),
                );
            }
            return PreHirStmt::Return(target_expr, Default::default());
        }

        // A jump that leaves the function has to end the printed path too.
        // Callers print blocks in address order and let one run into the next
        // unless its last statement ends the path, so a bare expression here
        // put the next block's statements behind a tail jump that never comes
        // back (`jmp other_func` followed by an unrelated switch case).
        let leaves_function = matches!(
            evidence.surface,
            IndirectControlSurface::BranchInd | IndirectControlSurface::SwitchLike
        ) && self.transfer_leaves_function(evidence.source_block);
        // The jump's result is the function's result, under the same contract
        // as a recovered tail call above: return the call's value, unless the
        // callee is proven to produce none. A bare `return;` here would
        // make the function `void` whenever this is its last statement.
        let end_path = |this: &Self, stmt: PreHirStmt| {
            if !leaves_function {
                return stmt;
            }
            match stmt {
                PreHirStmt::Expr(call @ PreHirExpr::Call { .. }, _)
                    if !matches!(
                        &call,
                        PreHirExpr::Call { target, .. }
                            if this.call_result_is_proven_non_source(target)
                    ) =>
                {
                    PreHirStmt::Return(Some(call), Default::default())
                }
                stmt => PreHirStmt::Block(
                    vec![stmt, PreHirStmt::Return(None, Default::default())].into(),
                ),
            }
        };

        if matches!(
            evidence.surface,
            IndirectControlSurface::BranchInd | IndirectControlSurface::SwitchLike
        ) && let Some(PreHirExpr::Var(target_name)) = target_expr.as_ref()
            && let Some(resolved_target) = self.resolve_address_like_call_target_name(target_name)
        {
            return end_path(
                self,
                PreHirStmt::Expr(
                    PreHirExpr::Call {
                        origin: None,
                        target: resolved_target,
                        args: Vec::new(),
                        ty: NirType::Unknown,
                    },
                    Default::default(),
                ),
            );
        }

        let pseudo_target = match evidence.surface {
            IndirectControlSurface::BranchInd | IndirectControlSurface::SwitchLike => {
                "__fission_branchind"
            }
            IndirectControlSurface::DispatcherLike => "__fission_dispatcher_indirect",
            IndirectControlSurface::CallInd => "__fission_callind_opaque",
        };
        let can_preserve =
            target_expr.is_some() || matches!(evidence.surface, IndirectControlSurface::CallInd);
        if can_preserve {
            self.telemetry
                .indirect_control
                .indirect_surface_preserved_count += 1;
            return end_path(
                self,
                PreHirStmt::Expr(
                    PreHirExpr::Call {
                        origin: None,
                        target: pseudo_target.to_string(),
                        args: target_expr.into_iter().collect(),
                        ty: NirType::Unknown,
                    },
                    Default::default(),
                ),
            );
        }
        end_path(
            self,
            PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: None,
                    target: "__fission_indirect_cf_unsupported".to_string(),
                    args: Vec::new(),
                    ty: NirType::Unknown,
                },
                Default::default(),
            ),
        )
    }

    /// Whether the block starting at `source_block` ends in an unconditional
    /// transfer out of this function: a one-target `Branch` or a `BranchInd`
    /// with no successor in the lifted CFG -- a tail jump, or an indirect
    /// jump none of whose targets lies in this function. Nothing printed after
    /// such a transfer can run. A conditional branch keeps its fall-through
    /// edge and a call returns, so neither qualifies.
    fn transfer_leaves_function(&self, source_block: Option<u64>) -> bool {
        let Some(idx) = source_block.and_then(|start| self.address_to_index.get(&start).copied())
        else {
            return false;
        };
        if !self.heritage_successors.get(idx).is_some_and(Vec::is_empty) {
            return false;
        }
        let block = &self.pcode.blocks[self.pcode_block_idx(idx)];
        self.block_terminator_index(block)
            .and_then(|term_idx| block.ops.get(term_idx))
            .is_some_and(|op| match op.opcode {
                PcodeOpcode::Branch => op.inputs.len() == 1,
                PcodeOpcode::BranchInd => true,
                _ => false,
            })
    }

    pub(in crate::midend) fn with_lowering_site<T>(
        &mut self,
        site: LoweringSite,
        f: impl FnOnce(&mut Self) -> T,
    ) -> T {
        fission_core::work_budget::charge(fission_core::work_budget::WorkStage::NirBuild, 1);
        let prev = self.current_lowering_site;
        let prev_placement = self.placement_site;
        if self.lowering_site_depth == 0 && self.join_web.pin.is_none() {
            self.placement_site = Some(site);
        }
        self.lowering_site_depth += 1;
        self.current_lowering_site = Some(site);
        let result = f(self);
        self.current_lowering_site = prev;
        self.placement_site = prev_placement;
        self.lowering_site_depth = self.lowering_site_depth.saturating_sub(1);
        result
    }

    /// Branch-target key of CFG node `idx`'s fall-through edge: the p-code
    /// body's layout successor, resolved to the CFG successor that carries
    /// that body. Without node splitting the two are the same block. After
    /// splitting they can differ: a clone's edge, or an original's, may have
    /// been redirected to a clone of the layout successor, whose key is not
    /// the raw block's address.
    pub(super) fn pcode_fallthrough_address(&self, idx: usize) -> Option<u64> {
        let layout_idx = self.pcode_block_idx(idx);
        let raw_next = self.layout_fallthrough[layout_idx]?;
        let cfg_next = self.successors.get(idx).and_then(|succs| {
            succs
                .iter()
                .copied()
                .find(|&succ| self.pcode_block_idx(succ) == raw_next)
        });
        Some(self.block_target_key(cfg_next.unwrap_or(raw_next)))
    }

    pub(super) fn next_block_address(&self, idx: usize) -> Option<u64> {
        if idx >= self.pcode.blocks.len() {
            return None;
        }
        self.layout_fallthrough[idx].map(|next_idx| self.block_target_key(next_idx))
    }

    pub(super) fn block_target_key(&self, idx: usize) -> u64 {
        self.block_target_keys[idx]
    }

    pub(super) fn invalidate_materialization_dependent_caches(&mut self) {
        self.terminator_cache.clear();
        self.selector_representatives.clear();
        self.structuring.linear_body_cache.clear();
        self.x86_branch_recovery_attempts = 0;
    }

    pub(super) fn invalidate_scoped_materialization_caches(&mut self) {
        self.terminator_cache.clear();
        self.selector_representatives.clear();
        self.x86_branch_recovery_attempts = 0;
    }

    fn temp_hardware_name(&self, output: &Varnode) -> Option<String> {
        let namer = self.register_namer();
        let is_param_reg = namer
            .register_name_with_param_owned(output.offset, output.size)
            .is_some_and(|(_, idx)| idx.is_some());

        let is_ret_reg = namer.is_primary_return_register(output);

        if is_param_reg || is_ret_reg {
            return None;
        }
        self.sla_hw_name(output.offset, output.size)
    }

    pub(super) fn ensure_temp_binding_for_output(
        &mut self,
        op: &PcodeOp,
        output: &Varnode,
        preserve_materialization: bool,
    ) -> PreHirBinding {
        let key = MaterializedVarnodeKey::new(output, op);
        if let Some(name) = self.materialized_vns.get(&key)
            && let Some(binding) = self.temps.get_mut(name)
        {
            let mut stabilized = false;
            if preserve_materialization
                && !binding.preserves_materialization()
                && binding.is_temp_like()
            {
                binding.origin = Some(NirBindingOrigin::TempPreserved);
                stabilized = true;
            }
            let binding = binding.clone();
            if stabilized {
                self.telemetry
                    .materialization
                    .materialization_stabilized_count += 1;
            }
            return binding;
        }

        let ty = self
            .packed_callother_result_type(op)
            .filter(|_| op.output.as_ref().is_some_and(|out| out == output))
            .unwrap_or_else(|| pcode_output_type_from_size(op.opcode, output.size));

        // A merged read lowered first already printed this definition's
        // name (`merged_read_name_claim`).
        let mut name = self.merged_read_name_claims.get(&key).cloned();
        if name.is_none() && is_register_space_id(output.space_id) {
            if let Some(candidate) = self.temp_hardware_name(output) {
                let is_flag = Self::is_x86_status_flag_output(output);
                if !self.used_param_local_names.contains(&candidate)
                    && (is_flag
                        || (!self.temps.contains_key(&candidate)
                            && self.join_web_hardware_claim_allowed(
                                &candidate,
                                key.def_addr,
                                key.def_seq,
                            )))
                {
                    if !is_flag {
                        self.join_web_note_hardware_claim(&candidate, key.def_addr, key.def_seq);
                    }
                    name = Some(candidate);
                }
            }
        }
        let name = name.unwrap_or_else(|| self.next_unused_temp_binding_name(&ty));
        if is_register_space_id(output.space_id) {
            record_register_origin(&name, output.offset, output.size);
        }

        let origin = if preserve_materialization {
            NirBindingOrigin::TempPreserved
        } else {
            NirBindingOrigin::Temp
        };

        let binding = if let Some(existing) = self.temps.get(&name) {
            let mut updated = existing.clone();
            if preserve_materialization && !existing.preserves_materialization() {
                updated.origin = Some(NirBindingOrigin::TempPreserved);
            }
            // Shared XMM hw names: PXOR/zero of the full 16-byte register
            // materializes first as Aggregate, then FLOAT_ADD/MULT on the low
            // dword reuses the same name via sla_hw_name fallback. Keep the
            // float lane type so the accumulator is `float`/`double`, not
            // the opaque 16-byte aggregate (which cannot `+= float` in the harness).
            if matches!(&ty, NirType::Float { .. })
                && matches!(
                    &updated.ty,
                    NirType::Aggregate { .. } | NirType::Unknown | NirType::Int { .. }
                )
            {
                updated.ty = ty.clone();
            }
            updated
        } else {
            PreHirBinding {
                name: name.clone(),
                ty,
                surface_type_name: None,
                origin: Some(origin),
                initializer: None,
            }
        };

        if preserve_materialization {
            self.telemetry
                .materialization
                .materialization_stabilized_count += 1;
        }
        if key_debug_enabled() {
            eprintln!(
                "[MINT] def@{:#x}:{} <- {:?}  (prev={:?})",
                key.def_addr,
                key.def_seq,
                name,
                self.materialized_vns.get(&key)
            );
        }
        self.materialized_vns.insert(key, name.clone());
        self.invalidate_materialization_dependent_caches();
        self.temps.insert(name, binding.clone());
        binding
    }

    /// Reuse a compatible sequential storage carrier chosen at an earlier
    /// merge. Incoming formals are excluded when this join has its own seed.
    /// Choose deterministically when both entry and later carriers exist.
    fn existing_merge_binding_name_for_varnode(
        &self,
        output: &Varnode,
        separates_entry_value: bool,
    ) -> Option<String> {
        let want = VarnodeKey::from(output);
        self.explicit_merge_bindings
            .iter()
            .filter(|((_, vn), name)| {
                *vn == want
                    && self.temps.contains_key(*name)
                    && (!separates_entry_value || !self.used_param_local_names.contains(*name))
            })
            .min_by(
                |((left_block, _), left_name), ((right_block, _), right_name)| {
                    left_block
                        .cmp(right_block)
                        .then_with(|| left_name.cmp(right_name))
                },
            )
            .map(|(_, name)| name.clone())
    }

    pub(super) fn ensure_explicit_merge_binding_for_block(
        &mut self,
        block_idx: usize,
        output: &Varnode,
    ) -> PreHirBinding {
        let key = (block_idx, VarnodeKey::from(output));
        if let Some(name) = self.explicit_merge_bindings.get(&key)
            && let Some(binding) = self.temps.get(name)
        {
            return binding.clone();
        }

        let ty = type_from_size(output.size, false);
        // An ABI slot identifies the incoming value, not every later value
        // stored in that register. A completely initialized join can use its
        // own carrier without borrowing or narrowing the formal parameter.
        let separates_entry_value =
            self.merge_has_independent_incoming_definitions(block_idx, output);
        // For x86-64 loop headers: prefer the hardware register name over a fresh
        // temp for GPR-family varnodes. This prevents a RAX=ZExt(EAX) passthrough
        // in the loop body from being given an opaque temp name (e.g. xVar1) that
        // then propagates back into EAX bindings via loop_header_explicit_merge_binding_name.
        // We use SLA-first hardware naming for the narrow canonical name (EAX→"rax").
        let param_name = self
            .abi_state()
            .param_slot_for_varnode(output)
            .filter(|&index| index < self.named_entry_param_arity())
            .filter(|_| !separates_entry_value)
            .and_then(|_| self.register_param_for_write(output));
        let hw_name: Option<String> = if param_name.is_none()
            && !output.is_constant
            && is_register_space_id(output.space_id)
            && matches!(
                self.options.calling_convention,
                CallingConvention::WindowsX64
                    | CallingConvention::SystemVAmd64
                    | CallingConvention::X86_32
            ) {
            // Only promote when this block is a loop head and the output is a
            // known x86 GPR family member (xor-family check via gpr_family_index).
            let output_key = VarnodeKey::from(output);
            let is_gpr = self.gpr_family_index_for_key(&output_key).is_some();
            let is_loop_head = self.loop_bodies.iter().any(|lb| lb.head == block_idx);
            if is_gpr && is_loop_head {
                self.sla_hw_name(output.offset, output.size)
            } else {
                None
            }
        } else {
            None
        };
        let name = if let Some(param) = param_name {
            param
        } else if let Some(hw) = hw_name {
            // Reuse an existing binding with the same hardware name if present.
            if self.temps.contains_key(&hw) || self.used_param_local_names.contains(&hw) {
                hw
            } else {
                hw
            }
        } else if let Some(existing) =
            self.existing_merge_binding_name_for_varnode(output, separates_entry_value)
        {
            // The hardware-name promotion above only fires on a loop head, so the
            // *same* varnode merged again at a join block would otherwise mint a
            // second, different name for it. Return recovery lowers the primary
            // return register at the join and picks up whichever name is current,
            // and this path registers a name without emitting its assignment --
            // so the second name reaches the output undefined. `list_sum` at
            // gcc -O1 is the minimal case: RAX became "rax" at the loop head and
            // "xVar16" at the join, and the function returned xVar16.
            existing
        } else {
            self.next_unused_temp_binding_name(&ty)
        };
        if !output.is_constant && is_register_space_id(output.space_id) {
            record_register_origin(&name, output.offset, output.size);
        }
        let binding = PreHirBinding {
            name: name.clone(),
            ty,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        };
        self.explicit_merge_bindings.insert(key, name.clone());
        self.invalidate_materialization_dependent_caches();
        self.temps.insert(name, binding.clone());
        binding
    }

    /// The register-named local a read of `size` bytes goes through.
    ///
    /// The name may already be declared by a narrower definition of the same
    /// register: a 32-bit write (`xor ebx, ebx`) is named after the whole
    /// register, and which of the two is lowered first depends on block order.
    /// The declaration has to hold the value the read takes, so a narrower
    /// integer declaration is widened to the read (unsigned, register-sized,
    /// as `bind_materialized_output_to_existing_name` does for definitions).
    /// Kept narrow, the evaluator would truncate the wider value to the
    /// declared width. A scalar-SSA plan binding is left alone: it holds
    /// exactly one storage piece (`sil` named `rsi`), and a wider legacy read
    /// of the register does not make the piece wider.
    pub(super) fn ensure_live_register_binding(&mut self, name: &str, size: u32) -> String {
        if self.used_param_local_names.contains(name) {
            return name.to_string();
        }
        let read_bits = size.saturating_mul(8);
        let narrower = match self.temps.get(name).map(|binding| &binding.ty) {
            None => {
                self.temps.insert(
                    name.to_string(),
                    PreHirBinding {
                        name: name.to_string(),
                        ty: type_from_size(size, false),
                        surface_type_name: None,
                        origin: Some(NirBindingOrigin::TempPreserved),
                        initializer: None,
                    },
                );
                false
            }
            Some(NirType::Int { bits, .. }) => *bits < read_bits,
            Some(_) => false,
        };
        if narrower
            && !self
                .ssa_emission
                .bindings
                .values()
                .any(|bound| bound == name)
            && !self.ssa_emission.lane_webs.iter().any(|web| web == name)
            && let Some(binding) = self.temps.get_mut(name)
        {
            binding.ty = NirType::Int {
                bits: read_bits,
                signed: false,
            };
        }
        name.to_string()
    }

    /// Ghidra-style hardware register name lookup with SLA-first resolution.
    ///
    /// Queries `self.options.sla_register_map` (populated from SLA register model) first,
    /// then falls back to the checked-in `.slaspec` register model.
    ///
    /// Use this instead of ad-hoc ABI tables anywhere `self.options` is available.
    /// is available — it covers all architectures uniformly via the `.ldefs`/SLA map.
    #[inline]
    pub(crate) fn sla_hw_name(&self, offset: u64, size: u32) -> Option<String> {
        self.register_namer().hw_name_at(offset, size)
    }

    /// ABI-independent hardware register name with SLA-first resolution.
    #[inline]
    pub(crate) fn sla_reg_name(&self, offset: u64, size: u32) -> String {
        self.sla_hw_name(offset, size)
            .unwrap_or_else(|| "reg".to_string())
    }

    /// The `[DIAG] entry_fp_reads` line: entry FP-lane read evidence, or
    /// `None` when there is none or entry register params are suppressed.
    fn entry_fp_reads_diag(&self, name: &str, address: u64) -> Option<String> {
        if self.suppress_entry_register_params {
            return None;
        }
        let evidence = crate::midend::cspec::infer_entry_fp_reads(
            self.pcode,
            self.register_namer(),
            self.options.is_big_endian,
        );
        (!evidence.reads.is_empty()).then(|| {
            format!(
                "[DIAG] entry_fp_reads fn={name} addr=0x{address:x} positional_slots={} reads={:?}",
                evidence.positional_slots, evidence.reads
            )
        })
    }

    #[inline]
    pub(crate) fn register_namer(&self) -> &crate::midend::cspec::RegisterNamer {
        self.register_namer_cache
            .get_or_init(|| crate::midend::cspec::RegisterNamer::from_options(self.options))
    }
}

/// The convention's register roles by name, as normalize reads them
/// (`PreHirFunction::abi_register_names`): the convention table, the cspec
/// and the register model, lower case, sorted and deduplicated. The preserved
/// set names whole registers only; the pointer lists keep every view. A
/// convention with none of those facts gets empty lists, which normalize
/// reads as "unknown".
pub(crate) fn abi_register_names(
    namer: &crate::midend::cspec::RegisterNamer,
    options: &MlilPreviewOptions,
) -> fission_midend_core::AbiRegisterNames {
    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| (*name).to_owned()).collect()
    }
    fn finish(mut list: Vec<String>) -> Vec<String> {
        for name in &mut list {
            name.make_ascii_lowercase();
        }
        list.sort();
        list.dedup();
        list
    }
    let frame_pointer = names(namer.frame_pointer_names());
    let mut stack_pointer = names(namer.stack_pointer_names());
    stack_pointer.extend(
        options
            .cspec_stack_pointer_offset
            .and_then(|offset| namer.hw_name_at(offset, options.pointer_size)),
    );
    let mut preserved = names(options.calling_convention.callee_saved_register_names());
    preserved.extend(
        options
            .cspec_unaffected_offsets
            .iter()
            .filter_map(|&offset| namer.hw_name_at(offset, options.pointer_size)),
    );
    preserved.extend(namer.return_target_name());
    preserved.extend(frame_pointer.iter().cloned());
    // A prologue saves whole registers: a listed view of another listed
    // register (i386 `bh` of `ebx`, AArch64 `w19` of `x19`) is no save.
    let span = |name: &str| {
        namer
            .model
            .as_ref()
            .and_then(|model| model.lookup_name(name))
    };
    let spans: Vec<(u64, u32)> = preserved.iter().filter_map(|name| span(name)).collect();
    preserved.retain(|name| {
        span(name).is_none_or(|(offset, size)| {
            !spans.iter().any(|&(outer, outer_size)| {
                outer_size > size
                    && outer <= offset
                    && offset + u64::from(size) <= outer + u64::from(outer_size)
            })
        })
    });
    // A body names a return register by the width it writes: x86-64 `rax`
    // also returns through `eax`, `ax` and `al`, its low parts.
    let mut return_values = Vec::new();
    for register in namer.return_registers() {
        return_values.extend(namer.hw_name(&register));
        let Some(model) = namer.model.as_ref() else {
            continue;
        };
        let mut width = register.size / 2;
        while width > 0 {
            let offset = if options.is_big_endian {
                register.offset + u64::from(register.size - width)
            } else {
                register.offset
            };
            return_values.extend(model.exact_name_for(offset, width).map(str::to_owned));
            width /= 2;
        }
    }
    fission_midend_core::AbiRegisterNames {
        preserved: finish(preserved),
        stack_pointer: finish(stack_pointer),
        frame_pointer: finish(frame_pointer),
        return_values: finish(return_values),
    }
}

fn is_compiler_runtime_param_suppressed_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("crtstartup") || lower.contains("__dyn_tls_")
}

#[cfg(test)]
mod debug_cfa_bias_tests {
    use super::PreviewBuilder;
    use crate::midend::MlilPreviewOptions;
    use crate::midend::support::CallingConvention;
    use crate::pcode::PcodeFunction;

    /// GCC's AArch64 `-g` frame base is `DW_OP_call_frame_cfa`, and its
    /// `stp x29, x30, [sp, #-N]!; mov x29, sp` prologue sets the frame
    /// pointer. Slots are still named in steady-state stack-pointer
    /// coordinates, so the CFA is the frame size above them whether or not
    /// the frame pointer is set; without a bias every DWARF local lost its
    /// name.
    #[test]
    fn aarch64_cfa_bias_holds_with_a_frame_pointer() {
        let pcode = PcodeFunction { blocks: Vec::new() };
        let options = MlilPreviewOptions {
            is_64bit: true,
            pointer_size: 8,
            calling_convention: CallingConvention::AArch64,
            ..Default::default()
        };
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        builder.stack_frame_size = 0x40;
        builder.entry_frame_pointer_established = true;
        assert_eq!(builder.debug_cfa_stack_offset_bias(), Some(0x40));
    }
}

#[cfg(test)]
mod entry_param_suppression_tests {
    use super::PreviewBuilder;
    use crate::midend::MlilPreviewOptions;
    use crate::pcode::PcodeFunction;

    fn options_with_probe_targets(targets: &[&str]) -> MlilPreviewOptions {
        let mut options = MlilPreviewOptions::default();
        options.cspec_alloca_probe_targets =
            targets.iter().map(|target| target.to_string()).collect();
        options
    }

    #[test]
    fn cspec_stack_probe_target_suppresses_normal_entry_formals() {
        let pcode = PcodeFunction { blocks: Vec::new() };
        let options = options_with_probe_targets(&["chkstk_ms"]);
        let builder = PreviewBuilder::new(&pcode, &options, None);

        assert!(builder.should_suppress_entry_register_params("___chkstk_ms", 0x1000));
        assert!(!builder.should_suppress_entry_register_params("ordinary_helper", 0x2000));
    }

    #[test]
    fn entry_param_suppression_matches_cspec_targets_without_leading_underscores() {
        let pcode = PcodeFunction { blocks: Vec::new() };
        let options = options_with_probe_targets(&["___CHKSTK_MS"]);
        let builder = PreviewBuilder::new(&pcode, &options, None);

        assert!(builder.should_suppress_entry_register_params("chkstk_ms", 0x1000));
    }
}

#[cfg(test)]
mod entry_fp_diag_tests {
    use super::PreviewBuilder;
    use crate::midend::MlilPreviewOptions;
    use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
    use fission_pcode_ir::space::REGISTER_SPACE_ID;

    fn reg(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: REGISTER_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn negate_from(input: Varnode, output: Varnode) -> PcodeFunction {
        PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    address: 0x1000,
                    opcode: PcodeOpcode::FloatNeg,
                    output: Some(output),
                    inputs: vec![input],
                    asm_mnemonic: None,
                }],
            }],
        }
    }

    #[test]
    fn entry_fp_read_is_reported_unless_entry_params_are_suppressed() {
        let mut options = MlilPreviewOptions {
            calling_convention: crate::midend::CallingConvention::SystemVAmd64,
            is_64bit: true,
            pointer_size: 8,
            format: "ELF64".into(),
            ..Default::default()
        };
        crate::midend::cspec::test_maps::sync_preview_cspec(&mut options);
        let empty = PcodeFunction { blocks: Vec::new() };
        let probe = PreviewBuilder::new(&empty, &options, None);
        let xmm0 = probe.register_namer().float_param_offsets[0];
        let scratch = xmm0 + 0x10000;

        let pcode = negate_from(reg(xmm0, 8), reg(scratch, 8));
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        let line = builder.entry_fp_reads_diag("f", 0x1000).unwrap();
        assert!(
            line.starts_with("[DIAG] entry_fp_reads fn=f addr=0x1000"),
            "{line}"
        );
        assert!(line.contains("bank_index: 0"), "{line}");

        builder.suppress_entry_register_params = true;
        assert!(builder.entry_fp_reads_diag("f", 0x1000).is_none());

        // A value written before it is read is not entry evidence.
        let written = negate_from(reg(scratch, 8), reg(scratch + 8, 8));
        let builder = PreviewBuilder::new(&written, &options, None);
        assert!(builder.entry_fp_reads_diag("f", 0x1000).is_none());
    }
}

#[cfg(test)]
mod function_symbol_tests {
    use super::resolved_hir_function_name;
    use crate::midend::{CallEdgeKind, CallTargetProvenance, CallTargetRef, PreviewTypeContext};
    use fission_midend_core::ir::sanitize_c_identifier;

    #[test]
    fn function_definition_uses_the_address_resolved_call_symbol() {
        let address = 0x1100;
        let mut context = PreviewTypeContext::default();
        context.call_target_refs.insert(
            address,
            CallTargetRef {
                address: Some(address),
                symbol: "helper.part.0".to_string(),
                provenance: CallTargetProvenance::Fact,
                edge_kind: CallEdgeKind::Direct,
                confidence: 240,
            },
        );

        assert_eq!(
            resolved_hir_function_name("helper.part.0", address, Some(&context)),
            sanitize_c_identifier("helper.part.0")
        );
    }

    #[test]
    fn missing_address_identity_keeps_the_loader_name_for_rendering() {
        assert_eq!(
            resolved_hir_function_name("helper.part.0", 0x1000, None),
            sanitize_c_identifier("helper.part.0")
        );
    }
}

#[cfg(test)]
mod callee_summary_seed_tests {
    use super::seed_callee_summaries_from_type_context;
    use crate::midend::{CallEdgeKind, CallTargetProvenance, CallTargetRef, PreviewTypeContext};
    use fission_midend_core::ir::NirCallPrototypeSummary;

    fn target(address: u64, symbol: &str, provenance: CallTargetProvenance) -> CallTargetRef {
        CallTargetRef {
            address: Some(address),
            symbol: symbol.to_string(),
            provenance,
            edge_kind: CallEdgeKind::Direct,
            confidence: 255,
        }
    }

    /// A prototype is paired with the call target that carries its symbol. A
    /// symbol named both by the program and by its import table belongs to
    /// the program's own reference; one named by neither is a bare reference.
    #[test]
    fn a_prototype_takes_the_program_target_before_the_import_table_one() {
        let mut context = PreviewTypeContext::default();
        context
            .call_target_refs
            .insert(0x1000, target(0x1000, "both", CallTargetProvenance::Direct));
        context
            .iat_target_refs
            .insert(0x2000, target(0x2000, "both", CallTargetProvenance::Import));
        context.iat_target_refs.insert(
            0x3000,
            target(0x3000, "imported", CallTargetProvenance::Import),
        );
        for symbol in ["both", "imported", "unreferenced"] {
            context.call_prototype_summaries.insert(
                symbol.to_string(),
                NirCallPrototypeSummary {
                    max_arity: 1,
                    ..NirCallPrototypeSummary::default()
                },
            );
        }

        let summaries = seed_callee_summaries_from_type_context(&context);

        assert_eq!(summaries.len(), 3);
        assert_eq!(summaries["both"].target.address, Some(0x1000));
        assert_eq!(
            summaries["both"].target.provenance,
            CallTargetProvenance::Direct
        );
        assert_eq!(summaries["imported"].target.address, Some(0x3000));
        assert_eq!(summaries["unreferenced"].target.address, None);
        assert_eq!(
            summaries["unreferenced"].target.provenance,
            CallTargetProvenance::Reference
        );
    }

    /// A symbol at several addresses (an ARM PLT stub and the Thumb trampoline
    /// in front of it, plus its GOT slot) must seed the same summary in every
    /// process. The context's maps are `HashMap`s whose order is random per
    /// instance, so each iteration builds fresh ones: with "first one visited
    /// wins" the target address and the summary order flip between iterations.
    #[test]
    fn a_symbol_at_several_addresses_seeds_the_same_summary_every_time() {
        let build = || {
            let mut context = PreviewTypeContext::default();
            for address in [0x2814u64, 0x2818, 0x281c, 0x2820] {
                context.call_target_refs.insert(
                    address,
                    target(address, "printf", CallTargetProvenance::Import),
                );
            }
            context.iat_target_refs.insert(
                0x30020,
                target(0x30020, "printf", CallTargetProvenance::Import),
            );
            for index in 0..16u64 {
                let symbol = format!("fn_{index:02}");
                context.call_target_refs.insert(
                    0x4000 + index * 4,
                    target(0x4000 + index * 4, &symbol, CallTargetProvenance::Direct),
                );
                context.call_prototype_summaries.insert(
                    symbol,
                    NirCallPrototypeSummary {
                        max_arity: 1,
                        ..NirCallPrototypeSummary::default()
                    },
                );
            }
            context.call_prototype_summaries.insert(
                "printf".to_string(),
                NirCallPrototypeSummary {
                    max_arity: 1,
                    ..NirCallPrototypeSummary::default()
                },
            );
            seed_callee_summaries_from_type_context(&context)
        };

        let first = build();
        let printf = &first["printf"];
        assert_eq!(printf.target.address, Some(0x2814));
        assert_eq!(
            printf.alias_addresses,
            vec![0x2818, 0x281c, 0x2820, 0x30020]
        );
        let mut symbols = first.keys().cloned().collect::<Vec<_>>();
        let seeded_order = symbols.clone();
        symbols.sort();
        assert_eq!(
            seeded_order, symbols,
            "summaries are stored in symbol order"
        );

        for _ in 0..64 {
            let again = build();
            assert_eq!(again, first);
            assert!(
                again.keys().eq(first.keys()),
                "summary order must not follow the HashMap"
            );
        }
    }
}
