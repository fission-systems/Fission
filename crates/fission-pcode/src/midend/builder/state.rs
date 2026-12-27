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
    /// Register provenance `(offset, size)` keyed by binding name.
    ///
    /// Owned per `PreviewBuilder` (not thread-local) so forked/discarded
    /// trial lowerings isolate and roll back provenance automatically, and
    /// `commit_isolated_semantic_identities` merges accepted origins back.
    /// Consumed by `apply_type_hints` via [`Self::take_register_origins`].
    pub(crate) register_origins: HashMap<String, (u64, u32)>,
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
    pub(crate) stack_frame_size: i64,
    pub(crate) entry_frame_pointer_established: bool,
    /// Constant `K` when the prologue establishes `rbp`/`ebp` via
    /// `lea rbp, [rsp+K]` (`K != 0`) rather than plain `mov rbp, rsp`
    /// (`K == 0`, the default). See `entry_analysis::infer_entry_stack_
    /// layout` and its use in `resolve_stack_address_inner`.
    pub(crate) rbp_frame_bias: i64,
    /// Per-op-site cumulative RSP delta (bytes subtracted from entry-rsp)
    /// for ops within the function's recognized entry-block prologue
    /// push/sub chain, keyed by `LoweringSite`. Lets
    /// `resolve_stack_address_inner`'s register-space branch resolve a
    /// bare RSP register-space varnode per-occurrence instead of returning
    /// the same static `(StackBase::Rsp, 0)` for every occurrence -- which
    /// previously collapsed a `push`-chain's distinct store targets onto
    /// the same stack-slot offset, since p-code doesn't SSA-rename
    /// registers. See `entry_analysis::infer_entry_stack_layout` and its
    /// use in `resolve_stack_address_inner`.
    pub(crate) rsp_prologue_delta_table: HashMap<LoweringSite, i64>,
    /// Exact per-op RSP byte offsets from the bottom of a fixed local frame,
    /// available only when CFG propagation proves every reachable stack
    /// adjustment and join.
    pub(crate) rsp_frame_coordinate_table: Option<HashMap<LoweringSite, i64>>,
    /// Past the entry block, the stack pointer's coordinate at each op where
    /// the walk proves one. See
    /// `entry_analysis::infer_block_stack_pointer_table`.
    pub(crate) block_stack_pointer_deltas: HashMap<LoweringSite, i64>,
    /// Whether a call whose pop is not proven reaches a stack-pointer read,
    /// so every site of the function keeps the old reading of the stack
    /// pointer. See `entry_analysis::unproven_call_pop_reaches_stack_pointer`.
    pub(crate) stack_pointer_walk_gated: bool,
    /// Blocks two predecessors reach with the stack pointer proven at
    /// different depths, and the blocks past them. See
    /// `entry_analysis::BlockStackPointerTable`.
    pub(crate) stack_pointer_join_conflicts: HashSet<usize>,
    /// Whether the frame pointer holds this function's frame wherever it is
    /// read, so `[ebp+k]` names a frame slot. See
    /// `entry_analysis::frame_pointer_holds_frame`.
    pub(crate) frame_pointer_holds_frame: bool,
    pub(crate) structuring: StructuringState,
    pub(crate) dispatch: DispatchState,
    pub(crate) jump_targets_cache: Option<HashSet<u64>>,
    /// Where each string literal a constant was read as came from; `None` when
    /// one text sits at several addresses. A jump table whose first entry's
    /// bytes happen to spell a short string is lowered as that literal, and the
    /// table's address is then only recoverable from here.
    pub(crate) string_literal_addresses: HashMap<String, Option<u64>>,
    /// Names given to reads of global memory that no write in the function
    /// reaches (`tmp_<address>`). Memory holds a value on entry, so these are
    /// defined at the start of the function like a parameter.
    pub(crate) global_entry_read_names: HashSet<String>,
    pub(crate) active_trace_id: Option<u64>,
    pub(crate) last_trace_id: Option<u64>,
    pub(crate) next_trace_id: u64,
    pub(crate) lowering_site_depth: usize,
    /// The outermost site being lowered: the site the lowered expression is
    /// placed at, whatever nested sites its operands are lowered at.
    pub(crate) placement_site: Option<LoweringSite>,
    pub(in crate::midend::builder) materialize_owner_repartition:
        RefCell<super::materialize::MaterializeOwnerRepartition>,
    pub(crate) current_stack_home_ptr: Option<Varnode>,
    pub(crate) telemetry: super::telemetry::BuilderTelemetry,
    /// Values are shared with trial forks and copied only when a fork edits
    /// one (`Rc::make_mut`), so forking does not copy every lowered block.
    pub(crate) lowered_block_stmts_cache: BuilderCacheMap<usize, std::rc::Rc<Vec<PreHirStmt>>>,
    pub(crate) partial_gpr_live_binding_cache: BuilderCacheMap<usize, bool>,
    pub(crate) lower_varnode_cache: BuilderCacheMap<(Option<LoweringSite>, VarnodeKey), PreHirExpr>,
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
    /// Hard cap on `lower_varnode_inner`'s "re-enter via a different lowering
    /// site" redirect (`expr/lower_expr.rs`). That redirect clones `visiting`
    /// rather than sharing it, on purpose (revisiting a key through a
    /// genuinely different site can be legitimate, not a cycle) -- but that
    /// means the clone resets `visiting`'s own cycle detection for the new
    /// call, so a pcode shape where the def-site keeps differing on each
    /// re-entry (observed on a real loop-heavy string-compare function,
    /// register reuse across iterations since pcode doesn't SSA-rename
    /// registers) recurses with no bound `visiting` alone can catch,
    /// overflowing the stack. This counts nesting through that specific
    /// path; past the cap, `lower_varnode_inner` falls back to the same
    /// synthetic `tmp_*` placeholder the immediate-cycle case already uses,
    /// same as `depth > 8` guards a different recursive walk in the same
    /// file.
    pub(crate) varnode_redirect_depth: u32,
    /// Hard cap on `try_lower_diamond_select_for_varnode`'s recursion
    /// (`expr/lower_expr.rs`). Its own `visiting` insert only blocks a
    /// varnode from recursing into itself; a long real-world function with
    /// many sequential two-predecessor if-diamonds each touching a
    /// different varnode (observed on `bash`'s option-parsing code, ~9GB
    /// RSS growth within minutes) chains through distinct keys with no
    /// bound on total depth. Past the cap, the function returns `Ok(None)`
    /// (its normal "not a diamond select" outcome) so callers fall back to
    /// `lower_varnode_inner`'s other resolution paths.
    pub(crate) diamond_select_depth: u32,
    /// Total `lower_varnode_inner` entries spent on the current top-level
    /// lowering.
    ///
    /// The two depth caps above bound how *deep* a chain may go; neither
    /// bounds how *wide* it gets. `visiting` is path-scoped -- a key is
    /// removed on the way back out -- so a value reachable by many paths is
    /// lowered once per path, and the work is exponential in the number of
    /// joins rather than linear in the ops. Measured on `coreutils/fmt`'s
    /// `put_line`, four blocks and 162 p-code ops in 201 bytes:
    /// `lower_varnode_inner` was entered more than 14 million times and the
    /// function never finished, holding 1.4GB.
    pub(crate) varnode_lowering_work: u64,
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

/// Control-flow structuring caches, virtualized edges, and layout outcome
/// owned separately from lowering/recovery state (BA-01).
#[derive(Debug, Clone, Default)]
pub(crate) struct StructuringState {
    pub(crate) linear_exit_cache: BuilderCacheMap<usize, Option<LinearExit>>,
    pub(crate) linear_body_cache: BuilderCacheMap<LinearBodyCacheKey, LinearBodyCachedOutcome>,
    pub(crate) active_linear_body_keys: BuilderCacheSet<LinearBodyCacheKey>,
    pub(crate) active_conditional_tail_keys: BuilderCacheSet<ConditionalTailKey>,
    pub(crate) start: Option<std::time::Instant>,
    /// FAS-computed back-edges to virtualize as gotos when node-splitting is
    /// over budget. These edges are skipped during normal block terminator
    /// lowering and emitted as explicit `PreHirStmt::Goto` stmts instead.
    pub(crate) fas_virtual_edges: Vec<(usize, usize)>,
    pub(crate) follow_blocks: Vec<Option<usize>>,
    pub(crate) structured_body: Option<Vec<PreHirStmt>>,
    /// Whether the cleanup after normalize may still move `structured_body`'s
    /// blocks.
    pub(crate) block_layout: fission_midend_structuring::cleanup::BlockLayout,
}

/// Indirect-dispatch / jump-table recovery caches and re-entry guards (BA-01).
#[derive(Debug, Clone, Default)]
pub(crate) struct DispatchState {
    /// The table-load expression a jump-table dispatch was first lowered to,
    /// by block. Once the load is materialised into a variable, lowering the
    /// same `BranchInd` yields only that variable, which names no table.
    pub(crate) jump_table_exprs: HashMap<u64, PreHirExpr>,
    /// What decoding that table gave, by block: the unique targets, the
    /// `(table position, target)` map, the selector cardinality and the decode
    /// mode. The bound that proves the table's length is the guard in front of
    /// the dispatch, which structuring has consumed by the time the dispatch is
    /// lowered again, so a second decode finds no bound and gives up.
    pub(crate) jump_table_targets: HashMap<u64, (Vec<u64>, Vec<(i64, u64)>, usize, &'static str)>,
    /// Constants every path into each block agrees on (conditional constant
    /// propagation over this function's p-code), computed on first use: only
    /// a dispatch whose own block does not name its table asks. `Some(None)`
    /// once the analysis ran and gave nothing usable.
    pub(crate) entry_constants:
        Option<Option<fission_pcode_ir::pcode::optimizer::passes::ConditionalConstFacts>>,
    /// Dispatch blocks whose predecessors' terminators are being lowered to
    /// bound the selector; a re-entry for the same block gets no bound.
    pub(crate) bound_probes: HashSet<usize>,
    pub(crate) active_switch_targets: HashSet<usize>,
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
    pub(super) fn record_register_origin(&mut self, name: &str, offset: u64, size: u32) {
        self.register_origins
            .entry(name.to_string())
            .or_insert((offset, size));
    }

    pub(crate) fn merge_register_origins(&mut self, other: HashMap<String, (u64, u32)>) {
        for (name, origin) in other {
            self.register_origins.entry(name).or_insert(origin);
        }
    }

    pub(crate) fn take_register_origins(&mut self) -> HashMap<String, (u64, u32)> {
        std::mem::take(&mut self.register_origins)
    }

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
