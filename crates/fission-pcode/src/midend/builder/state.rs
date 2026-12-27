use super::*;
use fission_loader::loader::LoadedBinary;
use std::cell::RefCell;

pub(super) type BuilderCacheMap<K, V> = rustc_hash::FxHashMap<K, V>;
pub(super) type BuilderCacheSet<T> = rustc_hash::FxHashSet<T>;

/// One logged change to a register parameter's width evidence and binding
/// type; see `PreviewBuilder::register_param_width_undo`.
#[derive(Debug, Clone)]
pub(crate) struct RegisterParamWidthUndo {
    pub(crate) param_index: usize,
    pub(crate) evidence_before: Option<u32>,
    pub(crate) ty_before: Option<NirType>,
}

#[derive(Debug, Clone)]
pub(crate) struct PreviewBuilder<'a> {
    pub(crate) pcode: &'a PcodeFunction,
    /// Space numbering derived once from `pcode` for branch-target address
    /// classification (legacy versus Rust-Sleigh).
    pub(crate) pcode_space_numbering: fission_pcode_ir::space::PcodeSpaceNumbering,
    /// Ops touching each address space, derived once from `pcode`.
    pub(in crate::midend::builder) space_op_index: std::rc::Rc<super::materialize::SpaceOpIndex>,
    pub(crate) options: &'a MlilPreviewOptions,
    pub(crate) binary: Option<&'a LoadedBinary>,
    pub(crate) type_context: Option<&'a PreviewTypeContext>,
    pub(crate) current_function_name: Option<String>,
    /// Operand-side metatype evidence, keyed by the name the operand lowered
    /// to. Filled during lowering because `map_binary_op` discards the
    /// distinction (`IntDiv`/`IntSDiv`/`FloatDiv` all become `Div`), so the
    /// op-code is the only place this is still knowable. Applied to bindings
    /// after the body is built -- see `apply_operand_metatypes`.
    pub(crate) operand_metatypes:
        HashMap<String, crate::midend::support::pcode_util::InputMetatype>,
    pub(crate) defs: HashMap<VarnodeKey, DefSite<'a>>,
    pub(crate) def_sites: HashMap<VarnodeKey, Vec<DefSite<'a>>>,
    /// How many op inputs across the whole function read each storage key.
    ///
    /// The symmetric counterpart to `def_sites`, and the fact Ghidra's
    /// `ActionMarkExplicit` decides on (`desccount > max_implied_ref`).
    /// Everything else here counts uses *within one block*
    /// (`output_use_sites_in_block`), which cannot see that a value used once
    /// where it is defined is read by twenty successors -- and it is exactly
    /// those that `lower_varnode` re-derives once per path.
    ///
    /// Keyed by storage, not by SSA value, so a register reused for many
    /// values over-counts. That direction is safe: it forces a name where a
    /// duplicate would otherwise be inlined.
    pub(crate) use_counts: HashMap<VarnodeKey, usize>,
    /// Name given to a definition that was materialized as its own statement,
    /// keyed by the exact def site that produced it.
    ///
    /// The other half of Ghidra's explicit/implied rule: marking a value
    /// explicit is only half of it, the uses have to *refer to* it. Keying on
    /// the def site rather than on storage means no reaching-definition
    /// analysis is needed here -- `lookup_def_site` has already resolved
    /// which definition reaches a given use, so a hit is by construction the
    /// name of that value.
    pub(crate) materialized_output_names: HashMap<(usize, usize, VarnodeKey), String>,
    /// The name a merged read or a guarded write gave a definition lowered
    /// after it: `merged_read_name_claim`.
    pub(crate) merged_read_name_claims: HashMap<MaterializedVarnodeKey, String>,
    pub(crate) block_defs: Vec<HashMap<VarnodeKey, Vec<usize>>>,
    /// Per (use site, storage): the definition the legacy scan settles on,
    /// whether it is the only one reaching the use, and whether a call may
    /// have overwritten it (global storage) before the use.
    pub(crate) lookup_site_cache: RefCell<
        BuilderCacheMap<(Option<LoweringSite>, VarnodeKey), Option<(LoweringSite, bool, bool)>>,
    >,
    pub(crate) peel_cache: RefCell<BuilderCacheMap<(Option<LoweringSite>, VarnodeKey), Varnode>>,
    /// `lookup_candidate_def_keys` per key; `def_sites` never changes.
    pub(crate) candidate_def_keys_cache:
        RefCell<BuilderCacheMap<VarnodeKey, std::rc::Rc<[VarnodeKey]>>>,
    pub(crate) terminator_cache: BuilderCacheMap<usize, LoweredTerminator>,
    pub(crate) x86_branch_recovery_attempts: usize,
    pub(crate) address_to_index: HashMap<u64, usize>,
    pub(crate) block_target_keys: Vec<u64>,
    pub(crate) target_key_to_index: HashMap<u64, usize>,
    pub(crate) layout_fallthrough: Vec<Option<usize>>,
    /// Original lifted CFG used by Heritage/SSA. Structuring may prune
    /// irreducible edges from `successors`/`predecessors`, but must not alter
    /// the semantic data-flow graph.
    pub(crate) heritage_successors: Vec<Vec<usize>>,
    pub(crate) heritage_predecessors: Vec<Vec<usize>>,
    /// Immediate dominators of the heritage CFG, as scalar SSA computed them
    /// to place its phis: `None` for the entry block and for a block the
    /// entry cannot reach. `dom_tree` below follows the structuring CFG,
    /// which has irreducible edges removed and so can call a block a
    /// dominator that the lifted program can go around.
    pub(crate) heritage_idom: Vec<Option<usize>>,
    /// Shared, not copied, by every trial fork: built once in `new` and only
    /// read afterwards, while structuring forks the builder once per region
    /// it tries.
    pub(crate) scalar_ssa: std::rc::Rc<NirScalarSsa>,
    pub(super) ssa_emission: super::ssa_emission::SsaEmissionPlan,
    pub(super) composed_reads: super::ssa_composed_reads::ComposedReads,
    /// Issue #2060: observation of join readers that took the hardware-name
    /// fallback (see `join_web.rs`).
    pub(super) join_web: super::join_web::JoinWebState,
    pub(crate) successors: Vec<Vec<usize>>,
    pub(crate) predecessors: Vec<Vec<usize>>,
    pub(crate) reachability_cache: RefCell<BuilderCacheMap<(usize, usize, usize), bool>>,
    /// Per block: the `(branch_idx, target_idx)` spans of its same-block
    /// forward branches -- the "cmov body" intervals. Answering whether one op
    /// sits inside one of them used to rescan the block's whole prefix, inside
    /// a loop that already scanned its suffix, from a caller that ran per op.
    pub(crate) cmov_body_spans: RefCell<BuilderCacheMap<usize, std::rc::Rc<Vec<(usize, usize)>>>>,
    /// Per varnode key: which general-purpose register family it belongs to.
    ///
    /// Answering it allocates a `String` for the register's hardware name and
    /// then looks that name up, and expression lowering asks per operand.
    pub(crate) gpr_family_cache: RefCell<BuilderCacheMap<VarnodeKey, Option<usize>>>,
    /// Per register view `(offset, size)`: its place in the float argument
    /// bank and the blocks that may see another value in it.
    pub(super) entry_float_registers: RefCell<
        BuilderCacheMap<
            (u64, u32),
            Option<std::rc::Rc<super::entry_float_reads::EntryFloatRegister>>,
        >,
    >,
    pub(crate) cfg_facts: crate::midend::structuring::CfgFactCache,
    pub(crate) dom_tree: crate::midend::structuring::DomTree,
    pub(crate) irreducible_edges: HashSet<(usize, usize)>,
    /// For virtual blocks created by node-splitting: maps virtual_idx → original pcode block idx.
    /// Empty when no splitting has been applied (all blocks are genuine pcode blocks).
    pub(crate) virtual_block_map: Vec<usize>,
    pub(crate) loop_bodies: Vec<crate::midend::structuring::loop_analysis::LoopBody>,
    /// Side channel for [`fission_midend_structuring::StructuringHost::record_extra_absorbed_member`].
    pub(crate) extra_absorbed_members: Vec<usize>,
    pub(crate) params: BTreeMap<usize, PreHirBinding>,
    pub(crate) locals: BTreeMap<i64, StackSlot>,
    pub(crate) stack_frame_backing: Option<StackFrameBacking>,
    pub(crate) locals_next_id: StackSlotId,
    /// Which `SsaMemoryHighVariable` group(s) currently "own" each
    /// `self.locals` offset's canonical name -- i.e. have already been
    /// proven (or assumed, absent proof otherwise) safe to share it. Consulted
    /// by `ensure_stack_slot_binding`'s live Cover-interference guard; see
    /// `cover_proves_stack_slot_reuse_unsafe`.
    pub(crate) stack_slot_memory_owners:
        BTreeMap<i64, Vec<fission_midend_core::ir::SsaMemoryHighVariableId>>,
    pub(crate) temps: BTreeMap<String, PreHirBinding>,
    /// Mirrors every name ever assigned into `params`/`locals` (NOT `temps`,
    /// which is already an O(log n) `BTreeMap<String, _>` lookup by name).
    /// `params`/`locals` are keyed by index/offset, not name, so checking
    /// "is this candidate name already taken by a param or local" used to be
    /// an O(params.len() + locals.len()) linear scan repeated for every
    /// candidate name -- and name generation itself retries in a loop, so a
    /// single fresh temp/local name could scan the whole builder state
    /// several times over. Kept in sync at every `params`/`locals`
    /// insertion site; safe to be over-inclusive (e.g. after a slot's name
    /// is superseded) since that only makes name generation skip an
    /// otherwise-free name, never reuse a taken one.
    pub(crate) used_param_local_names: HashSet<String>,
    pub(crate) temp_next_id: u32,
    pub(crate) materialized_vns: MaterializedVarnodeNames,
    /// Definitions named by a read that arrived before their statement did (a
    /// terminator is lowered ahead of its block); the statement keeps the name.
    pub(crate) early_named_definitions: HashSet<MaterializedVarnodeKey>,
    /// Def-sites currently being expanded by
    /// `try_lower_materialized_output_rhs`. Predecessor-value recovery can
    /// route from a join back through a loop predecessor to the same
    /// unmaterialized definition; that is a cyclic expression graph, so the
    /// nested attempt must fail closed instead of recursively expanding the
    /// same def-site until the thread stack is exhausted.
    pub(crate) active_materialized_rhs_keys: BuilderCacheSet<MaterializedVarnodeKey>,
    /// Memoized answer to "did the rust-sleigh runtime produce this p-code?".
    ///
    /// The two lifters number their address spaces differently and collide on
    /// 3: it is the legacy engine's unique space and the runtime's *ram*
    /// space. Nothing in a single varnode tells them apart, so this is decided
    /// once per function from the space ids the whole op stream uses.
    pub(crate) runtime_space_numbering: std::cell::Cell<Option<bool>>,
    /// Whether an address into the x86-32 frame reaches anything but a load
    /// or store's address; computed once. See
    /// `x86_32_frame_address_escapes`.
    pub(crate) x86_32_frame_address_escapes: std::cell::Cell<Option<bool>>,
    /// Each block's definitions, indexed on first use by the x86-32 def-use
    /// walks; keyed by (index, start address, op count).
    pub(in crate::midend::builder) x86_32_block_definitions: RefCell<
        HashMap<(u32, u64, usize), std::rc::Rc<super::calls::call_recovery::X86BlockDefinitions>>,
    >,
    /// The 16-byte globals `opaque_global_containing` can name, sorted by
    /// base address, then name. Built on first use from `options`, which
    /// never changes for a builder; a lookup was a scan of every global.
    pub(crate) opaque_global_index: std::sync::OnceLock<std::sync::Arc<Vec<(u64, String)>>>,
    /// Every named global with a known size, as `(base, size, name)` sorted
    /// by base: the objects `global_view_pointer` can place an access in.
    pub(crate) sized_global_index: std::sync::OnceLock<std::sync::Arc<Vec<(u64, u64, String)>>>,
    /// The binary's symbol table read by name, for
    /// `collect_global_read_addresses`. Held per builder so the per-binary
    /// lookup behind it is taken once, not once per name read.
    pub(crate) global_name_index:
        std::sync::OnceLock<std::sync::Arc<fission_midend_core::ir::GlobalNameIndex>>,
    pub(crate) load_address_bindings: HashSet<String>,
    pub(crate) load_value_bindings: HashSet<String>,
    pub(crate) explicit_merge_bindings: HashMap<(usize, VarnodeKey), String>,
    /// Writes that reach an exact call's argument register together with
    /// other writes, to be emitted under one variable. See
    /// [`CallArgumentMergePlan`].
    pub(crate) call_argument_merges: CallArgumentMergePlan,
    pub(crate) call_result_bindings: HashMap<LoweringSite, String>,
    /// ABI type selected for each output-less call. Raw p-code models calls as
    /// control transfers, so the result type is carried beside the binding
    /// name when a cspec return carrier is observed.
    pub(crate) call_result_types: HashMap<LoweringSite, NirType>,
    /// The return register each call's result binding was sized against.
    pub(crate) call_result_carriers: HashMap<LoweringSite, Varnode>,
    pub(crate) selector_representatives: BuilderCacheMap<(usize, u64, u64), PreHirExpr>,
    pub(crate) current_lowering_site: Option<LoweringSite>,
    /// Loops inside one instruction, by `(block, instruction address)`;
    /// `None` once an instruction has been found not to have one.
    pub(crate) instruction_loops:
        HashMap<(usize, u64), Option<super::materialize::InstructionLoop>>,
    /// Whether any instruction of the function loops internally.
    pub(crate) instruction_loops_present: Option<bool>,
    /// While lowering an instruction loop's body: the op a branch reaches to
    /// leave the loop.
    pub(crate) instruction_loop_exit: Option<usize>,
    pub(crate) register_param_aliases: HashMap<u64, usize>,
    /// Width evidence per register parameter index: the widest bit width any
    /// register *read* of that parameter proved (a read of at most 32 bits, or
    /// a wider read whose upper 32 bits reach a terminal consumer); writes to
    /// the register family (`register_param_for_write`) are not evidence. A parameter
    /// with no entry has no proof yet. The binding type follows the evidence,
    /// so a later sub-register read neither narrows an `edi`-sized parameter
    /// nor lets an unproven 64-bit read widen it.
    pub(crate) register_param_width_evidence: HashMap<usize, u32>,
    /// Undo log for `register_param_width_evidence` and the parameter
    /// binding types derived from it, so speculative lowering that is later
    /// discarded can restore both. Only real changes are logged.
    pub(crate) register_param_width_undo: Vec<RegisterParamWidthUndo>,
    /// Steps left for width-evidence walks, shared by every read of the
    /// function.
    pub(crate) register_param_walk_budget: std::cell::Cell<usize>,
    /// Memo of `register_read_upper_half_is_consumed`, keyed by the reading
    /// site and the register varnode.
    pub(crate) register_param_consumed_cache:
        std::cell::RefCell<HashMap<(usize, usize, u64, u64, u32), bool>>,
    /// Reverse def-use over `scalar_ssa`, built on first use and shared by
    /// forks.
    pub(crate) register_param_use_index: std::rc::Rc<
        std::cell::OnceCell<std::rc::Rc<super::memory::param_width_evidence::SsaUseIndex>>,
    >,
    /// `scalar_ssa.operation_inputs` laid out by position, for the inputs
    /// that read one whole value; built on first use and shared by forks.
    pub(in crate::midend::builder) sole_input_pieces:
        std::rc::Rc<std::cell::OnceCell<super::ssa_input_pieces::SoleInputPieces>>,
    /// What each call's callee can be handed of this function's stack, for
    /// the x86-32 argument walk; built on first use.
    pub(crate) x86_32_call_sights_cache:
        std::cell::OnceCell<std::rc::Rc<super::calls::stack_address_sight::CallSights>>,
    pub(crate) entry_arity: usize,
    /// Declaration-level fixed prefix for a variadic function, cached from
    /// the type context so register lowering does not repeatedly walk hints.
    pub(crate) declared_variadic_fixed_arity: Option<usize>,
    pub(crate) suppress_entry_register_params: bool,
    /// Varnodes some op reads for their value rather than to reach memory.
    ///
    /// Built once on first use; the p-code does not change after the build
    /// starts.
    pub(crate) value_used_varnodes: Option<crate::midend::HashSet<VarnodeKey>>,
    /// Set while lowering the pointer operand of a `Load`/`Store`.
    ///
    /// Frame arithmetic used as a *value* is the address of a local and is
    /// lowered as one. The same arithmetic used to reach memory is not: the
    /// access itself already resolves to the slot, and rewriting the pointer
    /// into `&local` only puts a dereference back around it.
    pub(crate) lowering_memory_pointer: bool,
    pub(crate) frame: FrameLayoutState,
    pub(crate) linear_exit_cache: BuilderCacheMap<usize, Option<LinearExit>>,
    pub(crate) linear_body_cache: BuilderCacheMap<LinearBodyCacheKey, LinearBodyCachedOutcome>,
    pub(crate) active_linear_body_keys: BuilderCacheSet<LinearBodyCacheKey>,
    pub(crate) active_conditional_tail_keys: BuilderCacheSet<ConditionalTailKey>,
    pub(crate) jump_targets_cache: Option<HashSet<u64>>,
    /// The table-load expression a jump-table dispatch was first lowered to,
    /// by block. Once the load is materialised into a variable, lowering the
    /// same `BranchInd` yields only that variable, which names no table.
    pub(crate) branchind_jump_table_exprs: HashMap<u64, PreHirExpr>,
    /// Where each string literal a constant was read as came from; `None` when
    /// one text sits at several addresses. A jump table whose first entry's
    /// bytes happen to spell a short string is lowered as that literal, and the
    /// table's address is then only recoverable from here.
    pub(crate) string_literal_addresses: HashMap<String, Option<u64>>,
    /// Names given to reads of global memory that no write in the function
    /// reaches (`tmp_<address>`). Memory holds a value on entry, so these are
    /// defined at the start of the function like a parameter.
    pub(crate) global_entry_read_names: HashSet<String>,
    /// What decoding that table gave, by block: the unique targets, the
    /// `(table position, target)` map, the selector cardinality and the decode
    /// mode. The bound that proves the table's length is the guard in front of
    /// the dispatch, which structuring has consumed by the time the dispatch is
    /// lowered again, so a second decode finds no bound and gives up.
    pub(crate) branchind_jump_table_targets:
        HashMap<u64, (Vec<u64>, Vec<(i64, u64)>, usize, &'static str)>,
    /// Constants every path into each block agrees on (conditional constant
    /// propagation over this function's p-code), computed on first use: only
    /// a dispatch whose own block does not name its table asks. `Some(None)`
    /// once the analysis ran and gave nothing usable.
    pub(crate) dispatch_entry_constants:
        Option<Option<fission_pcode_ir::pcode::optimizer::passes::ConditionalConstFacts>>,
    /// Dispatch blocks whose predecessors' terminators are being lowered to
    /// bound the selector; a re-entry for the same block gets no bound.
    pub(crate) branchind_bound_probes: HashSet<usize>,
    pub(crate) lowering: LoweringContext,
    pub(in crate::midend::builder) materialize_owner_repartition:
        RefCell<super::materialize::MaterializeOwnerRepartition>,
    pub(crate) current_stack_home_ptr: Option<Varnode>,
    pub(crate) active_switch_targets: HashSet<usize>,
    pub(crate) telemetry: super::telemetry::BuilderTelemetry,
    pub(crate) structuring_start: Option<std::time::Instant>,
    /// FAS-computed back-edges to virtualize as gotos when node-splitting is
    /// over budget. These edges are skipped during normal block terminator
    /// lowering and emitted as explicit `PreHirStmt::Goto` stmts instead.
    pub(crate) fas_virtual_edges: Vec<(usize, usize)>,
    /// Values are shared with trial forks and copied only when a fork edits
    /// one (`Rc::make_mut`), so forking does not copy every lowered block.
    pub(crate) lowered_block_stmts_cache: BuilderCacheMap<usize, std::rc::Rc<Vec<PreHirStmt>>>,
    pub(crate) partial_gpr_live_binding_cache: BuilderCacheMap<usize, bool>,
    pub(crate) follow_blocks: Vec<Option<usize>>,
    pub(crate) failed_loop_subgraphs: HashSet<(usize, usize)>,
    pub(crate) lower_varnode_cache: BuilderCacheMap<(Option<LoweringSite>, VarnodeKey), PreHirExpr>,
    pub(crate) structured_body: Option<Vec<PreHirStmt>>,
    /// Whether the cleanup after normalize may still move `structured_body`'s
    /// blocks.
    pub(crate) block_layout: fission_midend_structuring::cleanup::BlockLayout,
    /// `options` is fixed for the builder's lifetime, so the `RegisterNamer`
    /// it derives from (including a `sla_map` clone) only needs building
    /// once instead of on every `register_namer()` call — that call is on
    /// the hot varnode-lowering path (per-op, potentially per candidate
    /// region-proof attempt during structuring).
    pub(crate) register_namer_cache: std::cell::OnceCell<crate::midend::cspec::RegisterNamer>,
    /// Whether every write to a pspec `<incidentalcopy>` register in `pcode`
    /// only moves another such register's value (see
    /// `incidental_copy_registers_only_rotate`). Fixed for the builder's
    /// lifetime, like `register_namer_cache`.
    pub(crate) incidental_copy_rotation_cache: std::cell::OnceCell<bool>,
    /// Per varnode, the first op in each block of `pcode` that kills its
    /// definition (`first_output_redefinition_in_block_from(block, 0, ..)`).
    /// `pcode` is borrowed immutably for the builder's lifetime, so an entry
    /// never goes stale, and trial forks share the map.
    pub(crate) block_redefinition_index:
        std::rc::Rc<RefCell<BuilderCacheMap<VarnodeKey, std::rc::Rc<[Option<usize>]>>>>,
    /// Per storage key, every op of `pcode` whose output aliases it
    /// (`alias_writers`), in `(block, op)` order. Like the index above it
    /// depends only on `pcode` and `options`, so an entry never goes stale and
    /// trial forks share the map.
    pub(in crate::midend::builder) alias_writer_index:
        std::rc::Rc<RefCell<BuilderCacheMap<VarnodeKey, std::rc::Rc<[(usize, usize)]>>>>,
    /// `accessed_storages`: the `(space, offset, size)` of every non-constant
    /// varnode in `pcode`. Depends only on `pcode`; trial forks share it.
    pub(in crate::midend::builder) accessed_storage_set:
        std::rc::Rc<std::cell::OnceCell<std::rc::Rc<BuilderCacheSet<(u64, u64, u32)>>>>,
    /// Memo of `wider_output_has_independent_lane_access`, keyed by the wide
    /// and the lane storage. Depends only on `pcode`; trial forks share it.
    pub(in crate::midend::builder) independent_lane_access:
        std::rc::Rc<RefCell<BuilderCacheMap<(VarnodeKey, VarnodeKey), bool>>>,
    /// Memo of `names_integer_param_register`: whether a canonical register
    /// name is in an integer parameter register's family under the function's
    /// ABI. Depends only on `options`; trial forks share it.
    pub(in crate::midend::builder) param_register_names:
        std::rc::Rc<RefCell<BuilderCacheMap<&'static str, bool>>>,
    /// `(op.address, op.seq_num)` to the op's site, for
    /// `cover_proves_existing_name_claim_interferes`. Depends only on
    /// `pcode`; trial forks share it.
    pub(in crate::midend::builder) addr_seq_index:
        std::rc::Rc<std::cell::OnceCell<HashMap<(u64, u32), LoweringSite>>>,
    /// Per storage key, the readers each block has before it redefines the
    /// key (`collect_output_use_sites_outside_block`). Depends only on
    /// `pcode`; trial forks share the map.
    pub(in crate::midend::builder) outside_use_index: std::rc::Rc<
        RefCell<BuilderCacheMap<VarnodeKey, std::rc::Rc<super::materialize::OutsideUseSummary>>>,
    >,
    /// Per storage key, what each block does with it first and where it
    /// overwrites it last (`KeyBlockEvents`). Depends only on `pcode`; trial
    /// forks share the map.
    pub(in crate::midend::builder) key_block_events: std::rc::Rc<
        RefCell<BuilderCacheMap<VarnodeKey, std::rc::Rc<super::materialize::KeyBlockEvents>>>,
    >,
    /// Per storage key, the blocks a value of it is live into over the
    /// current `successors`. Trial forks share the index until one of them
    /// edits its successor lists, and `successors_changed` gives that one an
    /// empty index.
    pub(in crate::midend::builder) reaching_use_index:
        std::rc::Rc<super::materialize::ReachingUseIndex>,
    /// Per block, the shortest forward distance to it from every block that
    /// reaches it over the current `successors`. Shared and dropped as
    /// `reaching_use_index` is.
    pub(in crate::midend::builder) forward_distances:
        std::rc::Rc<super::materialize::ForwardDistances>,
    /// Deterministic proxy for `SESE_REGION_PROOF_BUDGET_MS`: counts
    /// `sese_region_proof_budget_exceeded()` calls since the last
    /// `reset_sese_region_proof_budget()` instead of measuring wall-clock
    /// elapsed time, so region-proof completion (and thus decompiled
    /// output) no longer depends on machine speed / load. See PROJECT.md.
    pub(crate) sese_region_proof_calls: std::cell::Cell<u64>,
    /// Memoizes `prove_loop_carried_register_update`: the pcode/loop_bodies
    /// this proof walks (a `VecDeque`-based BFS over the whole loop body,
    /// per call) are fixed for the builder's lifetime, but the SESE region
    /// search re-lowers overlapping candidate ranges many times, so without
    /// caching the same (block, op, varnode) triple gets re-proven
    /// repeatedly. Keyed by (block_idx, op_idx, output key).
    pub(in crate::midend::builder) loop_carried_proof_cache: RefCell<
        BuilderCacheMap<
            (usize, usize, VarnodeKey),
            Option<super::materialize::LoopCarriedDefinitionProof>,
        >,
    >,
    /// `block_key_scan` per block and storage key: what the loop-carried
    /// proof's walks see of the key in the block. Depends only on `pcode`;
    /// trial forks share the map (unlike the proofs above, which also read
    /// `loop_bodies` and `successors`).
    pub(in crate::midend::builder) block_key_scans: std::rc::Rc<
        RefCell<BuilderCacheMap<(usize, VarnodeKey), super::materialize::BlockKeyScan>>,
    >,
    /// Deterministic proxy for the old shared-5000ms `IfLoweringBudget`
    /// "total structuring" check and the matching inline wall-clock checks
    /// in `loops.rs` (`try_lower_while`, `try_lower_multiblock_dowhile`,
    /// `lower_loop_body_subgraph`). `Rc` so `IfLoweringBudget` instances
    /// (which don't hold a `&host` reference) can share a live handle. See
    /// PROJECT.md.
    pub(crate) structuring_total_work_units: std::rc::Rc<std::cell::Cell<u64>>,
    /// Observed use of the work limits. Shared with every clone and fork of
    /// this builder, and read only for telemetry.
    pub(crate) resource_usage: std::rc::Rc<fission_midend_core::ir::ResourceUsage>,
    /// Loop heads whose lowering is in progress on the current call path, innermost last. A plain
    /// `Vec` (not shared like the work counter): a builder cloned for an observation inherits the
    /// path it was cloned on, so the trial cannot re-enter a head either.
    pub(crate) active_loop_heads: Vec<usize>,
    /// The SSA values that are an operand of a phi some real op reads,
    /// directly or through other phis (`output_is_read_by_phi`). Read off the
    /// scalar SSA alone, so every fork of a builder shares the one set.
    pub(crate) phi_operand_values: std::rc::Rc<std::cell::OnceCell<BuilderCacheSet<SsaValueId>>>,
    /// Def sites whose SSA value is read more than `MAX_IMPLIED_REF` times.
    ///
    /// Ghidra's `ActionMarkExplicit` runs as a pass *before* printing
    /// (`coreaction.cc:5776`), so explicit/implied is settled for every
    /// varnode up front and each expression is built once. Deciding it during
    /// lowering, as this builder otherwise does, is too late -- the recursion
    /// has already started.
    ///
    /// Counted over `scalar_ssa.operation_inputs`, so this is per **SSA
    /// value**, not per storage. That distinction is the whole point: a
    /// register holding two hundred different values across a function reads
    /// as "used two hundred times" by storage and would force every
    /// definition explicit.
    pub(crate) explicit_def_sites:
        Option<std::collections::HashSet<fission_midend_core::ir::SsaOpSite>>,
}

/// Stack frame layout and per-site SP/FP facts recovered from the entry
/// prologue and CFG walk (BA-01).
///
/// Query methods live directly on this struct and take only `&self` (never
/// `&PreviewBuilder`) so frame math is independently testable and callers
/// declare their narrow dependency.
#[derive(Debug, Clone, Default)]
pub(crate) struct FrameLayoutState {
    pub(crate) stack_frame_size: i64,
    pub(crate) entry_frame_pointer_established: bool,
    /// Constant `K` when the prologue establishes `rbp`/`ebp` via
    /// `lea rbp, [rsp+K]` (`K != 0`) rather than plain `mov rbp, rsp`
    /// (`K == 0`, the default).
    pub(crate) rbp_frame_bias: i64,
    /// Per-op-site cumulative RSP delta (bytes subtracted from entry-rsp)
    /// for ops within the recognized entry-block prologue push/sub chain.
    pub(crate) rsp_prologue_delta_table: HashMap<LoweringSite, i64>,
    /// Exact per-op RSP byte offsets from the bottom of a fixed local frame,
    /// available only when CFG propagation proves every reachable stack
    /// adjustment and join.
    pub(crate) rsp_frame_coordinate_table: Option<HashMap<LoweringSite, i64>>,
    /// Past the entry block, the stack pointer's coordinate at each op where
    /// the walk proves one.
    pub(crate) block_stack_pointer_deltas: HashMap<LoweringSite, i64>,
    /// Whether a call whose pop is not proven reaches a stack-pointer read.
    pub(crate) stack_pointer_walk_gated: bool,
    /// Blocks two predecessors reach with the stack pointer proven at
    /// different depths, and the blocks past them.
    pub(crate) stack_pointer_join_conflicts: HashSet<usize>,
    /// Whether the frame pointer holds this function's frame wherever it is
    /// read, so `[ebp+k]` names a frame slot.
    pub(crate) frame_pointer_holds_frame: bool,
}

impl FrameLayoutState {
    pub(crate) fn debug_cfa_stack_offset_bias(
        &self,
        cc: CallingConvention,
        pointer_size: i64,
    ) -> Option<i64> {
        match cc {
            CallingConvention::WindowsX64
            | CallingConvention::SystemVAmd64
            | CallingConvention::X86_32 => {
                if self.entry_frame_pointer_established {
                    // The canonical RBP/RSP coordinate is one word below
                    // entry RSP, while the x86 CFA is one word above it.
                    pointer_size.checked_mul(2)
                } else {
                    self.stack_frame_size.checked_add(pointer_size)
                }
            }
            CallingConvention::Arm32 | CallingConvention::AArch64 => Some(self.stack_frame_size),
            _ => None,
        }
    }

    pub(crate) fn slot_to_cfa_biases(
        &self,
        cc: CallingConvention,
        pointer_size: i64,
    ) -> (Option<i64>, Option<i64>) {
        match cc {
            CallingConvention::WindowsX64
            | CallingConvention::SystemVAmd64
            | CallingConvention::X86_32 => (
                self.stack_frame_size.checked_add(pointer_size),
                self.entry_frame_pointer_established
                    .then(|| pointer_size.checked_mul(2))
                    .flatten(),
            ),
            CallingConvention::Arm32 | CallingConvention::AArch64 => {
                (Some(self.stack_frame_size), None)
            }
            _ => (None, None),
        }
    }

    pub(crate) fn fixed_frame_bounds(
        &self,
        backing: Option<&StackFrameBacking>,
    ) -> Option<(i64, i64)> {
        if let Some(frame) = backing {
            Some((frame.base_offset, i64::from(frame.size)))
        } else if self.rsp_frame_coordinate_table.is_some() && self.stack_frame_size > 0 {
            Some((0, self.stack_frame_size))
        } else {
            None
        }
    }

    pub(crate) fn fixed_frame_byte_offset(
        &self,
        backing: Option<&StackFrameBacking>,
        base: StackBase,
        offset: i64,
        pointer_size: u32,
    ) -> Option<i64> {
        let (base_offset, size) = self.fixed_frame_bounds(backing)?;
        let coordinate = match base {
            StackBase::Rsp => offset.checked_sub(base_offset)?,
            StackBase::Rbp => offset
                .checked_add(size)?
                .checked_sub(i64::from(pointer_size))?,
        };
        (0..=size).contains(&coordinate).then_some(coordinate)
    }

    pub(crate) fn fixed_frame_access_offset(
        &self,
        backing: Option<&StackFrameBacking>,
        base: StackBase,
        offset: i64,
        width: u32,
        pointer_size: u32,
    ) -> Option<i64> {
        let size = backing
            .map(|frame| i64::from(frame.size))
            .unwrap_or(self.stack_frame_size);
        let coordinate = self.fixed_frame_byte_offset(backing, base, offset, pointer_size)?;
        let end = coordinate.checked_add(i64::from(width))?;
        (width > 0 && end <= size).then_some(coordinate)
    }

    pub(crate) fn frame_pointer_offset(&self, displacement: i64) -> Option<i64> {
        self.rbp_frame_bias.checked_add(displacement)
    }

    pub(crate) fn rsp_coordinate_from_tables(
        &self,
        site: LoweringSite,
        has_backing: bool,
    ) -> Option<i64> {
        if has_backing && let Some(offsets) = &self.rsp_frame_coordinate_table {
            return offsets.get(&site).copied();
        }
        self.rsp_prologue_delta_table
            .get(&site)
            .map(|delta| delta + self.stack_frame_size)
    }

    pub(crate) fn block_stack_pointer_delta_at(&self, site: Option<LoweringSite>) -> i64 {
        site.and_then(|site| self.block_stack_pointer_deltas.get(&site))
            .copied()
            .unwrap_or(0)
    }

    pub(crate) fn is_stack_pointer_proven(
        &self,
        site: LoweringSite,
        has_backing: bool,
        block_writes_rsp: bool,
    ) -> bool {
        if self.stack_pointer_walk_gated {
            return false;
        }
        if has_backing && let Some(offsets) = &self.rsp_frame_coordinate_table {
            return offsets.contains_key(&site);
        }
        if site.block_idx == 0 {
            return self.rsp_prologue_delta_table.contains_key(&site);
        }
        !block_writes_rsp && self.block_stack_pointer_deltas.contains_key(&site)
    }

    pub(crate) fn has_join_conflict(&self, block_idx: usize) -> bool {
        self.stack_pointer_join_conflicts.contains(&block_idx)
    }

    pub(crate) fn remap_rsp_offset(&self, offset: i64) -> i64 {
        let below_entry = self.stack_frame_size.saturating_sub(offset);
        if below_entry >= 0 {
            below_entry
        } else {
            offset.saturating_add(self.stack_frame_size)
        }
    }
}

/// Token returned by [`LoweringContext::begin_trace`] so trace scopes cannot
/// accidentally forget whether they created the active trace.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TraceToken(bool);

/// Active expression-lowering trace state, placement tracking, and recursion
/// / work-budget guards (BA-01).
#[derive(Debug, Clone)]
pub(crate) struct LoweringContext {
    pub(crate) active_trace_id: Option<u64>,
    pub(crate) last_trace_id: Option<u64>,
    pub(crate) next_trace_id: u64,
    pub(crate) site_depth: usize,
    /// The outermost site being lowered: the site the lowered expression is
    /// placed at, whatever nested sites its operands are lowered at.
    pub(crate) placement_site: Option<LoweringSite>,
    pub(crate) varnode_redirect_depth: u32,
    pub(crate) diamond_select_depth: u32,
    pub(crate) varnode_lowering_work: u64,
}

impl Default for LoweringContext {
    fn default() -> Self {
        Self {
            active_trace_id: None,
            last_trace_id: None,
            next_trace_id: 1,
            site_depth: 0,
            placement_site: None,
            varnode_redirect_depth: 0,
            diamond_select_depth: 0,
            varnode_lowering_work: 0,
        }
    }
}

impl LoweringContext {
    pub(crate) fn next_trace_id(&mut self) -> u64 {
        let trace_id = self.next_trace_id;
        self.next_trace_id += 1;
        trace_id
    }

    pub(crate) fn inventory_trace_id(&self) -> Option<u64> {
        self.active_trace_id.or(self.last_trace_id)
    }

    pub(crate) fn begin_trace(&mut self, reset_work: bool) -> TraceToken {
        if self.active_trace_id.is_none() {
            let trace_id = self.next_trace_id();
            self.active_trace_id = Some(trace_id);
            if reset_work {
                self.varnode_lowering_work = 0;
            }
            TraceToken(true)
        } else {
            TraceToken(false)
        }
    }

    pub(crate) fn end_trace(&mut self, token: TraceToken) {
        if token.0 {
            self.last_trace_id = self.active_trace_id;
            self.active_trace_id = None;
        }
    }

    pub(crate) fn enter_site(
        &mut self,
        site: LoweringSite,
        pin_active: bool,
    ) -> Option<LoweringSite> {
        let prev_placement = self.placement_site;
        if self.site_depth == 0 && !pin_active {
            self.placement_site = Some(site);
        }
        self.site_depth += 1;
        prev_placement
    }

    pub(crate) fn exit_site(&mut self, prev_placement: Option<LoweringSite>) {
        self.placement_site = prev_placement;
        self.site_depth = self.site_depth.saturating_sub(1);
    }
}

/// The writes of an argument register that meet at an exact call, grouped
/// so that every group is emitted under one variable.
///
/// A call whose callee is proven to read a register reads it whatever number
/// of writes reaches it. With one write the argument is that write's value;
/// with several it is the register's value at the join, which has no
/// expression of its own: each write must assign one variable, and the call
/// reads that. Structuring may lower the call before some of the writes, so
/// the plan is settled before lowering starts, and a call that reads a
/// group's variable *promises* that every write of the group is emitted
/// under it; the promise is checked once the body is lowered (see
/// `lower_body_keeping_call_argument_promises`). Names are given when first
/// needed, so a plan that never fires renames nothing.
#[derive(Debug, Clone)]
pub(crate) struct CallArgumentMergePlan {
    /// Definition site `(block, op)` -> group.
    pub(crate) groups: HashMap<(usize, usize), usize>,
    /// The variable each group is emitted under, once one is needed.
    pub(crate) names: HashMap<usize, String>,
    /// Groups a call read through their variable.
    pub(crate) promised: std::collections::BTreeSet<usize>,
    /// Writes emitted under a name of their own and copied into their
    /// group's variable right after.
    pub(crate) copied: std::collections::BTreeSet<(usize, usize)>,
    /// Whether a call may read a group's variable before every write of the
    /// group has been emitted under it.
    pub(crate) promises_allowed: bool,
}

impl Default for CallArgumentMergePlan {
    fn default() -> Self {
        Self {
            groups: HashMap::default(),
            names: HashMap::default(),
            promised: std::collections::BTreeSet::new(),
            copied: std::collections::BTreeSet::new(),
            promises_allowed: true,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct StackFrameBacking {
    pub(crate) name: String,
    pub(crate) size: u32,
    /// Lowest `StackBase::Rsp` byte offset covered by this backing object
    /// (`0` for normal `sub rsp, N` frames, negative for red-zone buffers).
    pub(crate) base_offset: i64,
}

impl<'a> PreviewBuilder<'a> {
    /// Resolve a branch target varnode under this function's own space
    /// numbering, so legacy space 3 (temporary) and Rust-Sleigh space 3
    /// (RAM/code address) are never conflated.
    pub(crate) fn branch_target_address(&self, vn: &Varnode) -> Option<u64> {
        if let Some(addr) = branch_target_address(vn, self.pcode_space_numbering) {
            return Some(addr);
        }
        // No register/temporary evidence in this function leaves space 3
        // ambiguous (legacy unique vs Rust-Sleigh RAM). Use the function body:
        // an undefined space-3 operand is a minimal function's direct branch
        // target; a defined one is a computed temporary and must be recovered
        // through its defining operation.
        if self.pcode_space_numbering == fission_pcode_ir::space::PcodeSpaceNumbering::Unknown
            && !vn.is_constant
            && vn.space_id == 3
            && !self.defs.contains_key(&VarnodeKey::from(vn))
            && !self.def_sites.contains_key(&VarnodeKey::from(vn))
        {
            return Some(vn.offset);
        }
        None
    }
}

#[cfg(test)]
mod subcontext_tests {
    use super::*;

    #[test]
    fn frame_layout_state_computes_cfa_and_fixed_frame_offsets_standalone() {
        let mut frame = FrameLayoutState {
            stack_frame_size: 0x40,
            entry_frame_pointer_established: true,
            rbp_frame_bias: -8,
            rsp_frame_coordinate_table: Some(HashMap::default()),
            ..FrameLayoutState::default()
        };
        let site0 = LoweringSite {
            block_idx: 0,
            op_idx: 1,
        };
        frame.rsp_prologue_delta_table.insert(site0, -0x10);
        frame.stack_pointer_join_conflicts.insert(3);

        assert_eq!(
            frame.debug_cfa_stack_offset_bias(CallingConvention::SystemVAmd64, 8),
            Some(16)
        );
        assert_eq!(
            frame.slot_to_cfa_biases(CallingConvention::SystemVAmd64, 8),
            (Some(0x48), Some(16))
        );
        assert_eq!(frame.fixed_frame_bounds(None), Some((0, 0x40)));
        assert_eq!(
            frame.fixed_frame_access_offset(None, StackBase::Rsp, 0x10, 4, 8),
            Some(0x10)
        );
        assert_eq!(
            frame.fixed_frame_access_offset(None, StackBase::Rsp, 0x3e, 4, 8),
            None
        );
        assert_eq!(frame.frame_pointer_offset(0x18), Some(0x10));
        assert_eq!(frame.rsp_coordinate_from_tables(site0, false), Some(0x30));
        assert!(frame.is_stack_pointer_proven(site0, false, false));
        assert!(frame.has_join_conflict(3));
        assert_eq!(frame.remap_rsp_offset(0x10), 0x30);
        assert_eq!(frame.remap_rsp_offset(0x50), 0x90);
    }

    #[test]
    fn lowering_context_nests_traces_and_placement_sites() {
        let mut ctx = LoweringContext::default();
        ctx.varnode_lowering_work = 42;

        let outer = ctx.begin_trace(true);
        assert_eq!(ctx.active_trace_id, Some(1));
        assert_eq!(ctx.varnode_lowering_work, 0);

        let inner = ctx.begin_trace(false);
        assert_eq!(ctx.active_trace_id, Some(1));
        ctx.end_trace(inner);
        assert_eq!(ctx.active_trace_id, Some(1));

        ctx.end_trace(outer);
        assert_eq!(ctx.active_trace_id, None);
        assert_eq!(ctx.last_trace_id, Some(1));
        assert_eq!(ctx.inventory_trace_id(), Some(1));

        let site_a = LoweringSite {
            block_idx: 1,
            op_idx: 2,
        };
        let site_b = LoweringSite {
            block_idx: 1,
            op_idx: 3,
        };
        let prev_a = ctx.enter_site(site_a, false);
        assert_eq!(ctx.placement_site, Some(site_a));
        let prev_b = ctx.enter_site(site_b, false);
        assert_eq!(ctx.placement_site, Some(site_a));
        ctx.exit_site(prev_b);
        assert_eq!(ctx.placement_site, Some(site_a));
        ctx.exit_site(prev_a);
        assert_eq!(ctx.placement_site, None);
        assert_eq!(ctx.site_depth, 0);
    }
}
