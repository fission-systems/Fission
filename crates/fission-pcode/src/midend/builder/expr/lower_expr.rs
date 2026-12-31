use super::*;
use fission_midend_core::ir::{SsaUseSite, SsaValueDefinition, is_string_literal_name};

/// Total `lower_varnode_inner` entries one top-level lowering may spend.
///
/// The two depth caps in this file bound how *deep* a chain may go; neither
/// bounds how *wide* it gets. `visiting` is path-scoped -- a key is removed on
/// the way back out -- so a value reachable by many paths is lowered once per
/// path, and the work is exponential in the number of joins rather than linear
/// in the ops. Measured on `coreutils/fmt`'s `put_line`, four blocks and 162
/// p-code ops in 201 bytes: `lower_varnode_inner` was entered more than 14
/// million times and the function never finished.
///
/// Ordinary functions stay far below this -- it does not fire anywhere in
/// `gzip`, `bzip2` or `coreutils/ls`. A 200,000-entry ceiling still allowed a
/// join-heavy value to expand into a 1.8-million-character expression before
/// normalization, so keep the fallback well below that measured output cliff.

/// Node ceiling for one lowered varnode expression.
///
/// The work budget above bounds how many times `lower_varnode_inner` is
/// *entered*; it does not bound how large the expression that comes back is.
/// Those are different quantities once `visiting` is path-scoped: a
/// loop-carried accumulator resolves through its own phi on every path, and
/// 20,000 units of work still produced a **31,522-node** right-hand side for
/// `lhblFlashWaitComplete` (4 source CFG nodes; every other decompiler scores
/// it perfectly) and a 201,839-character line for `coreutils/sort`'s `merge`.
/// Those two shapes are about a third of Fission's excess structure distance
/// on the full benchmark sweep.
///
/// So bound the output too, and fall back to the same named binding the work
/// budget already falls back to -- a variable reference is what the source had
/// there anyway.
const VARNODE_LOWERING_EXPR_NODE_CAP: usize = 256;

/// The value of the p-code constant `vn`.
///
/// A p-code constant is an unsigned 64-bit number that a wider varnode
/// zero-extends, but the IR holds a constant in an `i64` and reads a wider type
/// as its sign extension (`~0` folds to `-1`). One with bit 63 set is therefore
/// spelled as the zero extension of a 64-bit constant.
pub(super) fn constant_value(vn: &Varnode) -> PreHirExpr {
    if vn.size <= 8 || vn.constant_val >= 0 {
        return PreHirExpr::Const(vn.constant_val, type_from_size(vn.size, false));
    }
    let wide = match vn.size {
        16 => NirType::Int {
            bits: 128,
            signed: false,
        },
        size => NirType::Aggregate {
            size,
            fields: vec![],
        },
    };
    PreHirExpr::Cast {
        ty: wide,
        expr: Box::new(PreHirExpr::Const(vn.constant_val, type_from_size(8, false))),
    }
}

/// Whether `e` has more than `cap` nodes, counted with an early exit so the
/// check costs O(cap) rather than O(size of e).
fn expr_exceeds_node_cap(e: &PreHirExpr, cap: usize) -> bool {
    fn walk(e: &PreHirExpr, left: &mut usize) -> bool {
        if *left == 0 {
            return true;
        }
        *left -= 1;
        match e {
            PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(..) => false,
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. } => walk(expr, left),
            PreHirExpr::Binary { lhs, rhs, .. } => walk(lhs, left) || walk(rhs, left),
            PreHirExpr::Index { base, index, .. } => walk(base, left) || walk(index, left),
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => walk(cond, left) || walk(then_expr, left) || walk(else_expr, left),
            PreHirExpr::Call { args, .. } => args.iter().any(|a| walk(a, left)),
        }
    }
    let mut left = cap;
    walk(e, &mut left)
}

/// What a caller is going to do with a definition it looks up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DefinitionRole {
    /// Read its operation as the value at the use.
    Value,
    /// Find the name its storage is emitted under, or a loop's seed.
    Name,
}

/// The return register at a point in one block, seen from that block alone.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ReturnRegisterInBlock {
    /// A call earlier in the block left its result there.
    CallResult(LoweringSite, String),
    /// An operation earlier in the block wrote it.
    Redefined,
    /// Nothing in the block before the point touches it.
    Transparent,
}

impl<'a> PreviewBuilder<'a> {
    /// Whether `vn` is the stack pointer: the register namer's fact for a
    /// register, the x86 lifter's register alias for a UNIQUE-space one.
    pub(in crate::midend::builder) fn is_stack_pointer_operand(&self, vn: &Varnode) -> bool {
        match vn.space_id {
            UNIQUE_SPACE_ID => self
                .register_namer()
                .is_x86_unique_stack_pointer(vn.offset, vn.size),
            space_id if is_register_space_id(space_id) => {
                self.register_namer().is_stack_pointer_varnode(vn)
            }
            _ => false,
        }
    }

    /// Whether `vn` is the frame pointer, the same way as
    /// [`Self::is_stack_pointer_operand`].
    pub(in crate::midend::builder) fn is_frame_pointer_operand(&self, vn: &Varnode) -> bool {
        match vn.space_id {
            UNIQUE_SPACE_ID => self
                .register_namer()
                .is_x86_unique_frame_pointer(vn.offset, vn.size),
            space_id if is_register_space_id(space_id) => {
                self.register_namer().is_frame_pointer_varnode(vn)
            }
            _ => false,
        }
    }

    pub(in crate::midend::builder) fn stack_pointer_register_name(
        &self,
        vn: &Varnode,
    ) -> Option<String> {
        match vn.space_id {
            UNIQUE_SPACE_ID => self
                .register_namer()
                .x86_unique_register_name(vn.offset, vn.size)
                .map(str::to_string),
            space_id if is_register_space_id(space_id) => {
                if self.options.calling_convention == CallingConvention::X86_32 && vn.size == 4 {
                    match vn.offset {
                        0x10 => return Some("esp".to_string()),
                        0x14 => return Some("ebp".to_string()),
                        _ => {}
                    }
                }
                let namer = self.register_namer();
                namer
                    .register_name_with_param_owned(vn.offset, vn.size)
                    .and_then(|(name, idx)| {
                        if let Some(idx) = idx {
                            (idx < self.named_entry_param_arity()).then_some(name)
                        } else {
                            Some(name)
                        }
                    })
                    .or_else(|| self.sla_hw_name(vn.offset, vn.size))
                    .or_else(|| Some("reg".to_string()))
            }
            _ => None,
        }
    }

    fn canonical_stack_pointer_name(name: &str) -> Option<&'static str> {
        match name {
            "rsp" => Some("rsp"),
            "esp" => Some("esp"),
            "sp" => Some("sp"),
            _ => None,
        }
    }

    fn diamond_always_enabled() -> bool {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ENABLED.get_or_init(|| std::env::var_os("FISSION_DIAMOND_ALWAYS").is_some())
    }

    pub(in crate::midend::builder) fn stack_pointer_static_name(
        &self,
        vn: &Varnode,
    ) -> Option<&'static str> {
        match vn.space_id {
            UNIQUE_SPACE_ID => self
                .register_namer()
                .x86_unique_register_name(vn.offset, vn.size)
                .and_then(Self::canonical_stack_pointer_name),
            space_id if is_register_space_id(space_id) => {
                if self.options.calling_convention == CallingConvention::X86_32 && vn.size == 4 {
                    match vn.offset {
                        0x10 => return Some("esp"),
                        0x14 => return None,
                        _ => {}
                    }
                }
                let namer = self.register_namer();
                if let Some(sp_offset) = namer.stack_pointer_offset
                    && vn.offset != sp_offset
                {
                    return None;
                }
                self.stack_pointer_register_name(vn)
                    .as_deref()
                    .and_then(Self::canonical_stack_pointer_name)
            }
            _ => None,
        }
    }

    pub(in crate::midend::builder) fn live_call_result_binding_for_return_register(
        &self,
        vn: &Varnode,
    ) -> Option<String> {
        self.live_call_result_for_return_register(vn)
            .map(|(_, name)| name)
    }

    /// The call whose result the return register `vn` still holds at the
    /// current lowering site, and that result's binding.
    pub(in crate::midend::builder) fn live_call_result_for_return_register(
        &self,
        vn: &Varnode,
    ) -> Option<(LoweringSite, String)> {
        if !self.register_namer().is_primary_return_register(vn) {
            return None;
        }
        let site = self.current_lowering_site?;
        match self.return_register_in_block(vn, site.block_idx, site.op_idx) {
            ReturnRegisterInBlock::CallResult(call_site, name) => return Some((call_site, name)),
            // A write between the block start and this read is the value the
            // read sees; no call result from a predecessor reaches past it.
            ReturnRegisterInBlock::Redefined => return None,
            ReturnRegisterInBlock::Transparent => {}
        }
        let mut memo = HashMap::default();
        let (call_site, name) = self
            .live_call_result_binding_from_predecessors_for_return_register(
                vn,
                site.block_idx,
                &mut memo,
            )?;
        let def_site = self
            .lookup_def_site(vn)
            .or_else(|| self.lookup_dominating_def_site(vn))
            .map(|(site, _)| site);
        self.call_result_site_outranks_def_site(call_site, def_site)
            .then_some((call_site, name))
    }

    /// A read of the return register while it holds `call_site`'s result.
    ///
    /// The result binding is as wide as the widest read of it
    /// (`observed_call_result_use_width`), so a narrower read -- `eax` of a
    /// result also read as `rax` -- is the binding's low part, exactly as the
    /// p-code's narrower varnode is the register's low bytes. Without the
    /// truncation, `test eax, eax` would compare the bytes the machine
    /// ignores too.
    ///
    /// Only a read of the carrier's least-significant bytes is its low part:
    /// the same offset on a little-endian target and the same end on a
    /// big-endian one. Offsets are comparable only within one numbering: both
    /// in register space (whose ids share register offsets), or both in the
    /// same other space (the unique-space `rax`/`eax` spelling). A read and a
    /// carrier in different spaces are not compared, so the read is not
    /// claimed as a low part. Any read that is not a low part keeps the
    /// binding as before.
    fn call_result_read(&self, call_site: LoweringSite, name: String, vn: &Varnode) -> PreHirExpr {
        let read = PreHirExpr::Var(name);
        let is_low_part = self
            .call_result_carriers
            .get(&call_site)
            .is_some_and(|carrier| {
                let same_numbering = carrier.space_id == vn.space_id
                    || (is_register_space_id(carrier.space_id)
                        && is_register_space_id(vn.space_id));
                if !same_numbering {
                    return false;
                }
                if self.options.is_big_endian {
                    vn.offset.checked_add(u64::from(vn.size))
                        == carrier.offset.checked_add(u64::from(carrier.size))
                } else {
                    vn.offset == carrier.offset
                }
            });
        match self.call_result_types.get(&call_site) {
            Some(NirType::Int { bits, .. })
                if is_low_part && u64::from(vn.size) * 8 < u64::from(*bits) =>
            {
                PreHirExpr::Cast {
                    ty: type_from_size(vn.size, false),
                    expr: Box::new(read),
                }
            }
            _ => read,
        }
    }

    /// A read of the stack pointer at the current lowering site.
    ///
    /// A free `rsp` in the output is the stack pointer on entry: nothing
    /// else gives the bare name a single value, and it is what a reader and
    /// the verifier bind it to. Past a push or a `sub rsp`, the register
    /// holds that value minus the bytes reserved so far, so the read is
    /// `rsp - depth`, with the depth this function's stack-pointer
    /// coordinates prove for this exact site. Where they prove none (a
    /// dynamic adjustment, conflicting depths at a join), the read keeps the
    /// bare name as before.
    fn stack_pointer_read(&self, name: String, vn: &Varnode) -> PreHirExpr {
        let read = PreHirExpr::Var(name);
        let Some(entry_offset) = self.current_lowering_site.and_then(|site| {
            let coordinate = self.frame.rsp_frame_coordinate_table.as_ref()?.get(&site)?;
            coordinate.checked_sub(self.frame.stack_frame_size)
        }) else {
            return read;
        };
        let ty = type_from_size(vn.size, false);
        match entry_offset {
            0 => read,
            offset if offset < 0 => PreHirExpr::Binary {
                op: PreHirBinaryOp::Sub,
                lhs: Box::new(read),
                rhs: Box::new(PreHirExpr::Const(
                    i64::try_from(offset.unsigned_abs()).unwrap_or(i64::MAX),
                    ty.clone(),
                )),
                ty,
            },
            offset => PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(read),
                rhs: Box::new(PreHirExpr::Const(offset, ty.clone())),
                ty,
            },
        }
    }

    pub(super) fn live_call_result_binding_in_block_for_return_register(
        &self,
        vn: &Varnode,
        block_idx: usize,
        before_op_idx: usize,
    ) -> Option<String> {
        self.live_call_result_in_block_for_return_register(vn, block_idx, before_op_idx)
            .map(|(_, name)| name)
    }

    pub(super) fn live_call_result_in_block_for_return_register(
        &self,
        vn: &Varnode,
        block_idx: usize,
        before_op_idx: usize,
    ) -> Option<(LoweringSite, String)> {
        match self.return_register_in_block(vn, block_idx, before_op_idx) {
            ReturnRegisterInBlock::CallResult(site, name) => Some((site, name)),
            ReturnRegisterInBlock::Redefined | ReturnRegisterInBlock::Transparent => None,
        }
    }

    /// Recursive predecessor-graph walk for the "is the return register still
    /// holding a live call result" check. `memo` is scoped to a single call
    /// of `live_call_result_binding_for_return_register` (not cached across
    /// calls -- `self.call_result_bindings` grows as lowering proceeds, so a
    /// builder-lifetime cache could observe a stale answer from before a
    /// predecessor block was lowered).
    ///
    /// Within one walk, `memo` both memoizes finished subtree results (so a
    /// diamond-shaped predecessor structure -- common in real CFGs -- isn't
    /// re-explored once per incoming branch) and detects cycles: a block
    /// still `None`-valued while its own recursive call is on the stack
    /// means we looped back via a back-edge, matching the old `visited`
    /// set's early-return-on-revisit behavior. Replaces the previous
    /// per-branch `visited.clone()`, which gave every sibling predecessor
    /// its own independent copy and so re-walked shared ancestors from
    /// scratch -- worst-case exponential in CFGs with repeated diamonds
    /// (e.g. `_nl_load_domain`, ~40% of this function's own decompile time
    /// before this fix).
    ///
    /// Only a block that leaves the register untouched passes the question
    /// on to its own predecessors: one that writes it delivers that write,
    /// not an older call's result, on every path through it.
    fn live_call_result_binding_from_predecessors_for_return_register(
        &self,
        vn: &Varnode,
        block_idx: usize,
        memo: &mut HashMap<usize, Option<(LoweringSite, String)>>,
    ) -> Option<(LoweringSite, String)> {
        if let Some(cached) = memo.get(&block_idx) {
            return cached.clone();
        }
        memo.insert(block_idx, None);

        let result = (|| {
            let predecessors = self.predecessors.get(block_idx)?;
            if predecessors.is_empty() {
                return None;
            }

            let mut shared_binding: Option<(LoweringSite, String)> = None;
            for pred_idx in predecessors {
                let pred_block = self.pcode.blocks.get(*pred_idx)?;
                let candidate =
                    match self.return_register_in_block(vn, *pred_idx, pred_block.ops.len()) {
                        ReturnRegisterInBlock::CallResult(site, name) => (site, name),
                        ReturnRegisterInBlock::Redefined => return None,
                        ReturnRegisterInBlock::Transparent => self
                            .live_call_result_binding_from_predecessors_for_return_register(
                                vn, *pred_idx, memo,
                            )?,
                    };
                if shared_binding
                    .as_ref()
                    .is_some_and(|(_, name)| name != &candidate.1)
                {
                    return None;
                }
                shared_binding = Some(candidate);
            }
            shared_binding
        })();

        memo.insert(block_idx, result.clone());
        result
    }

    /// What the return register holds just before `before_op_idx` of
    /// `block_idx`, as far as this block alone can tell: a call's result, a
    /// write of the block's own, or whatever it held on entry.
    fn return_register_in_block(
        &self,
        vn: &Varnode,
        block_idx: usize,
        before_op_idx: usize,
    ) -> ReturnRegisterInBlock {
        let Some(block) = self.pcode.blocks.get(block_idx) else {
            return ReturnRegisterInBlock::Transparent;
        };
        for (prior_idx, op) in block.ops.iter().enumerate().take(before_op_idx).rev() {
            let prior_site = LoweringSite {
                block_idx,
                op_idx: prior_idx,
            };
            if op.output.is_none()
                && matches!(
                    op.opcode,
                    PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
                )
                && let Some(name) = self.call_result_bindings.get(&prior_site)
            {
                return ReturnRegisterInBlock::CallResult(prior_site, name.clone());
            }
            if let Some(output) = op.output.as_ref()
                && self.varnode_aliases_value(output, vn)
            {
                return ReturnRegisterInBlock::Redefined;
            }
        }
        ReturnRegisterInBlock::Transparent
    }

    fn call_result_site_outranks_def_site(
        &self,
        call_site: LoweringSite,
        def_site: Option<LoweringSite>,
    ) -> bool {
        let Some(def_site) = def_site else {
            return true;
        };
        if def_site.block_idx == call_site.block_idx {
            return def_site.op_idx < call_site.op_idx;
        }
        self.dom_tree
            .dominates(def_site.block_idx, call_site.block_idx)
    }

    pub(super) fn debug_preview_log(&self, message: &str) {
        if !preview_debug_enabled() {
            return;
        }
        eprint!("{message}");
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.preview_log_path())
            .and_then(|mut f| std::io::Write::write_all(&mut f, message.as_bytes()));
    }

    pub(in crate::midend) fn lookup_def_site(
        &self,
        vn: &Varnode,
    ) -> Option<(LoweringSite, &'a PcodeOp)> {
        let scope = self.current_lowering_site;
        self.lookup_def_site_at(vn, scope)
    }

    /// Resolve a varnode using an explicit use site.
    ///
    /// Recursive analyses must move this site to the operation that consumes
    /// each input. Reusing `current_lowering_site` after following a producer
    /// can select a later definition of a reused register instead of the value
    /// that producer actually read.
    pub(in crate::midend) fn lookup_def_site_at(
        &self,
        vn: &Varnode,
        scope: Option<LoweringSite>,
    ) -> Option<(LoweringSite, &'a PcodeOp)> {
        self.lookup_def_site_for(vn, scope, DefinitionRole::Value)
    }

    /// The nearest write of `vn` that dominates the current site, whether or
    /// not other writes reach it too.
    ///
    /// Two questions are answered by that and not by [`Self::lookup_def_site`]:
    /// what a read is *called* -- every write reaching a merge is emitted
    /// under one name, so any of them finds it -- and what a loop is *seeded*
    /// with, where the write before the loop is one of two reaching its head
    /// by definition. Its expression is the value on one path only, and must
    /// not be read as the value at the site.
    pub(in crate::midend::builder) fn lookup_dominating_def_site(
        &self,
        vn: &Varnode,
    ) -> Option<(LoweringSite, &'a PcodeOp)> {
        self.lookup_def_site_for(vn, self.current_lowering_site, DefinitionRole::Name)
    }

    fn lookup_def_site_for(
        &self,
        vn: &Varnode,
        scope: Option<LoweringSite>,
        role: DefinitionRole,
    ) -> Option<(LoweringSite, &'a PcodeOp)> {
        let key = VarnodeKey::from(vn);
        let cache_key = (scope, key.clone());
        if let Some(scope) = scope
            && let Some(value) = self.scalar_ssa_value_at_use(vn, scope)
            && self.ssa_emission.bindings.contains_key(&value)
            && let Some(site) = self.scalar_ssa_definition_at_use(vn, scope)
            && !self.stored_global_is_stale_at(vn, site, scope)
        {
            let op = &self.pcode.blocks[site.block_idx].ops[site.op_idx];
            return Some((site, op));
        }
        // `(site, sole, stale)`: a definition whose value memory no longer
        // holds is neither the value read nor its name -- the read is a load.
        let admit = |resolved: Option<(LoweringSite, bool, bool)>| {
            resolved
                .filter(|(_, sole, stale)| !stale && (*sole || role == DefinitionRole::Name))
                .map(|(site, _, _)| {
                    let op = &self.pcode.blocks[site.block_idx].ops[site.op_idx];
                    (site, op)
                })
        };
        if let Some(cached_site) = self.lookup_site_cache.borrow().get(&cache_key).copied() {
            return admit(cached_site);
        }

        let candidate_keys = self.lookup_candidate_def_keys(&key);
        let mut resolved_site: Option<LoweringSite> = None;
        if let Some(site) = scope {
            if let Some(defs_in_block) = self.block_defs.get(site.block_idx) {
                // Find the most recent definition among all candidate keys (exact and aliased) block-locally
                let mut best_def_idx: Option<usize> = None;
                for candidate_key in candidate_keys.iter() {
                    if let Some(def_indices) = defs_in_block.get(candidate_key) {
                        let prior_count = def_indices.partition_point(|idx| *idx < site.op_idx);
                        if prior_count > 0 {
                            let mut idx = prior_count - 1;
                            while idx < prior_count {
                                let def_idx = def_indices[idx];
                                let candidate_op = &self.pcode.blocks[site.block_idx].ops[def_idx];
                                if Self::is_identity_copy_def(candidate_op) {
                                    if idx == 0 {
                                        break;
                                    }
                                    idx -= 1;
                                    continue;
                                }
                                if best_def_idx.is_none_or(|best| def_idx > best) {
                                    best_def_idx = Some(def_idx);
                                }
                                break;
                            }
                        }
                    }
                }
                if let Some(def_idx) = best_def_idx {
                    resolved_site = Some(LoweringSite {
                        block_idx: site.block_idx,
                        op_idx: def_idx,
                    });
                }
            }
        }

        if resolved_site.is_none() {
            if let Some(scope_site) = scope {
                // Find the most dominating/recent definition among all candidate keys across blocks
                resolved_site = candidate_keys
                    .iter()
                    .filter_map(|candidate_key| self.def_sites.get(candidate_key))
                    .flat_map(|sites| sites.iter())
                    .filter_map(|site| {
                        let candidate = LoweringSite {
                            block_idx: site.block_idx,
                            op_idx: site.op_idx,
                        };
                        let candidate_op =
                            &self.pcode.blocks[candidate.block_idx].ops[candidate.op_idx];
                        if Self::is_identity_copy_def(candidate_op) {
                            return None;
                        }
                        if candidate.block_idx == scope_site.block_idx {
                            return (candidate.op_idx < scope_site.op_idx).then_some((
                                usize::MAX,
                                candidate.op_idx,
                                candidate,
                            ));
                        }
                        self.dom_tree
                            .dominates(candidate.block_idx, scope_site.block_idx)
                            .then_some((
                                self.dom_tree.dominance_depth(candidate.block_idx),
                                candidate.op_idx,
                                candidate,
                            ))
                    })
                    .max_by_key(|(dom_depth, op_idx, candidate)| {
                        (*dom_depth, candidate.block_idx, *op_idx)
                    })
                    .map(|(_, _, candidate)| candidate);
            } else {
                // Find the most recent definition when scope is None
                resolved_site = candidate_keys
                    .iter()
                    .filter_map(|candidate_key| self.defs.get(candidate_key))
                    .filter_map(|def| {
                        let site = LoweringSite {
                            block_idx: def.block_idx,
                            op_idx: def.op_idx,
                        };
                        let op = &self.pcode.blocks[site.block_idx].ops[site.op_idx];
                        (!Self::is_identity_copy_def(op)).then_some(site)
                    })
                    .max_by_key(|site| (site.block_idx, site.op_idx));
            }
        }

        // The scan above walks up the dominator tree, so what it finds
        // reaches the use on every path -- which is not the same as being the
        // only write that does.
        let resolved = resolved_site.map(|site| {
            let sole =
                scope.is_none_or(|use_site| self.definition_is_sole_reaching(vn, site, use_site));
            let stale =
                scope.is_some_and(|use_site| self.stored_global_is_stale_at(vn, site, use_site));
            (site, sole, stale)
        });
        self.lookup_site_cache
            .borrow_mut()
            .insert(cache_key, resolved);
        admit(resolved)
    }

    /// `key` and every defined key that aliases it.
    ///
    /// The answer depends on the definition table and the register model,
    /// neither of which changes after the builder is created, so it is kept
    /// per key: recomputing it walked every defined key on each lookup.
    pub(in crate::midend::builder) fn lookup_candidate_def_keys(
        &self,
        key: &VarnodeKey,
    ) -> std::rc::Rc<[VarnodeKey]> {
        if let Some(hit) = self.candidate_def_keys_cache.borrow().get(key) {
            debug_assert_eq!(
                hit.as_ref(),
                self.lookup_candidate_def_keys_uncached(key).as_slice(),
                "definition table changed under the candidate-key cache"
            );
            return std::rc::Rc::clone(hit);
        }
        let keys: std::rc::Rc<[VarnodeKey]> = self.lookup_candidate_def_keys_uncached(key).into();
        self.candidate_def_keys_cache
            .borrow_mut()
            .insert(key.clone(), std::rc::Rc::clone(&keys));
        keys
    }

    fn lookup_candidate_def_keys_uncached(&self, key: &VarnodeKey) -> Vec<VarnodeKey> {
        let mut candidates = vec![key.clone()];
        if key.is_constant {
            return candidates;
        }
        if is_register_space_id(key.space_id) {
            candidates.extend(
                self.def_sites
                    .keys()
                    .filter(|candidate| *candidate != key)
                    .filter(|candidate| {
                        Self::register_key_covers(candidate, key)
                            || self.register_key_zero_extends(candidate, key)
                            || self.register_key_cross_space_covers(candidate, key)
                            || self.register_key_cross_space_zero_extends(candidate, key)
                    })
                    .cloned(),
            );
        } else if is_unique_space_id(key.space_id) {
            candidates.extend(
                self.def_sites
                    .keys()
                    .filter(|candidate| *candidate != key)
                    .filter(|candidate| Self::unique_key_covers(candidate, key))
                    .cloned(),
            );
        }
        candidates
    }

    pub(in crate::midend::builder) fn has_prior_local_def_for_varnode(
        &self,
        vn: &Varnode,
        site: LoweringSite,
    ) -> bool {
        let key = VarnodeKey::from(vn);
        let candidate_keys = self.lookup_candidate_def_keys(&key);
        let Some(defs_in_block) = self.block_defs.get(site.block_idx) else {
            return false;
        };
        candidate_keys.iter().any(|candidate_key| {
            defs_in_block.get(candidate_key).is_some_and(|def_indices| {
                def_indices.iter().any(|def_idx| {
                    *def_idx < site.op_idx
                        && !Self::is_identity_copy_def(
                            &self.pcode.blocks[site.block_idx].ops[*def_idx],
                        )
                })
            })
        })
    }

    pub(in crate::midend::builder) fn is_identity_copy_def(op: &PcodeOp) -> bool {
        op.opcode == PcodeOpcode::Copy
            && op.output.as_ref().is_some_and(|output| {
                op.inputs
                    .first()
                    .is_some_and(|input| VarnodeKey::from(output) == VarnodeKey::from(input))
            })
    }

    pub(in crate::midend) fn lower_varnode(
        &mut self,
        vn: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        if self.join_web.aborted.get().is_some() {
            // A join-web rebuild that is already discarded: stop lowering.
            return Err(MlilPreviewError::UnsupportedPattern(
                "join web rebuild discarded",
            ));
        }
        self.with_lowering_trace(false, |this| {
            let mut result = this.lower_varnode_inner(vn, visiting);
            if let Ok(read) = &result {
                this.note_merged_register_read(vn, read);
            }
            if let Ok(read) = &mut result {
                this.note_named_read(vn, read);
            }
            if !this.join_web.applied_is_empty() {
                this.note_join_web_read_result(vn, &result);
            }
            result
        })
    }

    /// The name a merged read of `vn` takes from the write at `site`, which
    /// dominates it and has one.
    ///
    /// `Err` when no path from that write reaches the read -- every one of
    /// them overwrites the register first -- and none of the writes that do
    /// has been lowered: the read is the first to name them, so it returns
    /// them to claim the name it takes.
    fn merged_definition_name(
        &mut self,
        vn: &Varnode,
        site: LoweringSite,
        op: &PcodeOp,
    ) -> Option<Result<PreHirExpr, Vec<(LoweringSite, &'a PcodeOp)>>> {
        let dominating = self.name_emitted_for_definition(vn, site, op)?;
        let Some(writes) = self.writes_that_replace(vn, site) else {
            return Some(Ok(dominating));
        };
        let mut names = Vec::new();
        let mut unnamed = Vec::new();
        for write in writes {
            let op = &self.pcode.blocks[write.block_idx].ops[write.op_idx];
            match self.name_emitted_for_definition(vn, write, op) {
                Some(name) if !names.contains(&name) => names.push(name),
                Some(_) => {}
                // A block already lowered without naming this write will not
                // come back to it: nothing can make it carry the read's name.
                None if self
                    .lowered_block_stmts_cache
                    .contains_key(&write.block_idx) =>
                {
                    return Some(Ok(dominating));
                }
                None => unnamed.push((write, op)),
            }
        }
        match names.as_slice() {
            [] => Some(Err(unnamed)),
            [PreHirExpr::Var(name)] => {
                let name = name.clone();
                for (write, op) in unnamed {
                    self.merged_read_name_claim(write, op, &name);
                }
                Some(Ok(PreHirExpr::Var(name)))
            }
            [name] if unnamed.is_empty() => Some(Ok(name.clone())),
            // Writes under different names leave no name right on every path.
            _ => Some(Ok(dominating)),
        }
    }

    /// The writes of `vn` that reach the current read when the one at `site`,
    /// which dominates it, does not. `None` when that write still does, or
    /// when a call or the search's limit leaves the question open.
    fn writes_that_replace(&self, vn: &Varnode, site: LoweringSite) -> Option<Vec<LoweringSite>> {
        let read = self.current_lowering_site?;
        if !is_register_space_id(vn.space_id) {
            return None;
        }
        let (writes, reaches_entry) =
            self.collect_reaching_writes(vn, read.block_idx, read.op_idx)?;
        (!reaches_entry && !writes.is_empty() && !writes.contains(&site)).then_some(writes)
    }

    /// The variable a definition's value was emitted under, if it was.
    ///
    /// Only names: nothing here rebuilds the definition's expression, so the
    /// result is right for any read the definition's storage name is right
    /// for, merged or not.
    pub(in crate::midend::builder) fn name_emitted_for_definition(
        &self,
        vn: &Varnode,
        site: LoweringSite,
        op: &PcodeOp,
    ) -> Option<PreHirExpr> {
        if op.output.is_none()
            && matches!(
                op.opcode,
                PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
            )
            && self.register_namer().is_primary_return_register(vn)
            && let Some(name) = self.call_result_bindings.get(&site)
        {
            return Some(PreHirExpr::Var(name.clone()));
        }
        let materialized_key = MaterializedVarnodeKey::new(vn, op);
        if let Some(name) = self.materialized_vns.get(&materialized_key) {
            let expr = PreHirExpr::Var(name.clone());
            // `prove_same_block_register_join` intentionally lets an implicit
            // 32->64 widening op (`IntZExt`/`IntSExt`) share the narrow carrier
            // so 32-bit functions stay 32-bit. When a consumer reads that wider
            // `vn` (e.g. 64-bit `cmovneq %rdx, %rax`), returning a bare narrow
            // `Var` would sign-extend if the carrier is typed `int`; re-state
            // the widening cast over `Var` so PreHIR and normalize keep the
            // extension kind.
            if matches!(op.opcode, PcodeOpcode::IntZExt | PcodeOpcode::IntSExt)
                && let NirType::Int { bits, .. } = self.lookup_expr_source_type(&expr)
                && bits > 0
                && bits < vn.size.saturating_mul(8)
            {
                return Some(PreHirExpr::Cast {
                    ty: pcode_output_type_from_size(op.opcode, vn.size),
                    expr: Box::new(expr),
                });
            }
            return Some(expr);
        }
        // Look-through passthrough: when the best def op is a widening passthrough
        // (ZExt/SExt/Copy/Cast) that reads exactly `vn` (same space/offset/size), the
        // passthrough was only picked over the real narrow-register def because it has a
        // higher op_idx in the same block (x86-64 implicit zero-extension pattern).
        // Scan backwards to find the actual narrow-register definition and return its
        // materialized name, avoiding projection through the wider temp (e.g. "xVar27")
        // instead of the accumulated register name (e.g. "rax").
        if matches!(
            op.opcode,
            PcodeOpcode::IntZExt | PcodeOpcode::IntSExt | PcodeOpcode::Copy | PcodeOpcode::Cast
        ) && op.inputs.first().is_some_and(|input| {
            !input.is_constant
                && input.space_id == vn.space_id
                && input.offset == vn.offset
                && input.size == vn.size
        }) {
            {
                if let Some(block) = self.pcode.blocks.get(site.block_idx) {
                    for prior_idx in (0..site.op_idx).rev() {
                        let prior_op = &block.ops[prior_idx];
                        if let Some(prior_output) = prior_op.output.as_ref() {
                            if prior_output.space_id == vn.space_id
                                && prior_output.offset == vn.offset
                                && prior_output.size == vn.size
                            {
                                let narrow_key =
                                    MaterializedVarnodeKey::new(prior_output, prior_op);
                                if let Some(name) = self.materialized_vns.get(&narrow_key) {
                                    return Some(PreHirExpr::Var(name.clone()));
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
        if let Some(output) = op.output.as_ref()
            && self.varnode_aliases_value(output, vn)
        {
            let output_materialized_key = MaterializedVarnodeKey::new(output, op);
            if let Some(name) = self.materialized_vns.get(&output_materialized_key) {
                return Some(self.project_alias_def_expr(vn, op, PreHirExpr::Var(name.clone())));
            }
        }
        None
    }

    fn carried_register_overwritten(
        &self,
        carrier: LoweringSite,
        site: LoweringSite,
        carried: &Varnode,
    ) -> bool {
        let start = if carrier.block_idx == site.block_idx {
            carrier.op_idx + 1
        } else {
            0
        };
        self.pcode.blocks[site.block_idx].ops[start.min(site.op_idx)..site.op_idx]
            .iter()
            .any(|op| match &op.output {
                Some(written) => Self::register_storages_overlap(written, carried),
                None => {
                    (op.opcode == PcodeOpcode::CallOther && self.clobbers_call_registers(op))
                        || self.call_clobbers_register_varnode(carried, op)
                }
            })
    }

    /// The name of the value a merged read's unnamed dominating write
    /// carries on, or the writes that will carry it (`Err`), nearest first.
    ///
    /// Two kinds of dominating write only pass a value along: a guarded
    /// write (`cmov`'s copy behind a same-block forward branch), which is
    /// skipped on one path and leaves the value it replaces, and a widening
    /// of the register's own lower lane with no write of that lane in its
    /// block (`rcx = zext(ecx)` at a loop head), whose lane is the value that
    /// reached the block. Every write of the value they pass along is emitted
    /// under one name, so if any of them already has one, it is the read's.
    /// A widening's own name counts only when nothing behind it has one: it
    /// can be a fresh temp given to a cmov's default.
    fn name_of_value_carried_into(
        &mut self,
        vn: &Varnode,
        site: LoweringSite,
        op: &'a PcodeOp,
    ) -> Result<PreHirExpr, Vec<(LoweringSite, &'a PcodeOp)>> {
        const MAX_CARRIED_STEPS: usize = 8;
        let mut unnamed = vec![(site, op)];
        let mut fallback = None;
        let mut visited = vec![site];
        let (mut site, mut op) = (site, op);
        for _ in 0..MAX_CARRIED_STEPS {
            let Some(output) = op.output.as_ref() else {
                break;
            };
            if !is_register_space_id(output.space_id) {
                break;
            }
            let Some(block) = self.pcode.blocks.get(site.block_idx) else {
                break;
            };
            let carried = if self.op_is_inside_same_block_forward_cmov_body(block, site.op_idx) {
                output
            } else if let Some(lane) = Self::own_lane_widened_by(op, output)
                && !block.ops[..site.op_idx].iter().any(|prior| {
                    prior
                        .output
                        .as_ref()
                        .is_some_and(|written| Self::register_storages_overlap(written, lane))
                })
            {
                lane
            } else {
                break;
            };
            let saved_site = self.current_lowering_site.replace(site);
            let dominating = self.lookup_dominating_def_site(carried);
            self.current_lowering_site = saved_site;
            let Some((carrier_site, carrier_op)) = dominating else {
                break;
            };
            if self.carried_register_overwritten(carrier_site, site, carried) {
                break;
            }
            if visited.contains(&carrier_site) {
                break;
            }
            visited.push(carrier_site);
            // A widening that only passes on the lane that reached its block
            // may have been named on its own (a fresh temp for the default of
            // a cmov); the lane's own writes carry the variable's name.
            let carrier_passes_lane_on = self
                .pcode
                .blocks
                .get(carrier_site.block_idx)
                .zip(carrier_op.output.as_ref())
                .and_then(|(carrier_block, carrier_output)| {
                    Self::own_lane_widened_by(carrier_op, carrier_output).map(|lane| {
                        !carrier_block.ops[..carrier_site.op_idx]
                            .iter()
                            .any(|prior| {
                                prior.output.as_ref().is_some_and(|written| {
                                    Self::register_storages_overlap(written, lane)
                                })
                            })
                    })
                })
                .unwrap_or(false);
            if let Some(expr) = self.name_emitted_for_definition(vn, carrier_site, carrier_op) {
                if !carrier_passes_lane_on {
                    return Ok(expr);
                }
                fallback.get_or_insert(expr);
            } else {
                unnamed.push((carrier_site, carrier_op));
            }
            (site, op) = (carrier_site, carrier_op);
        }
        fallback.ok_or(unnamed)
    }

    /// The binding a register read with no definition to name it falls back
    /// to: the register's own name, or its parameter's where the register
    /// carries an entry parameter.
    pub(in crate::midend::builder) fn register_fallback_binding_name(
        &mut self,
        vn: &Varnode,
    ) -> String {
        let namer = self.register_namer();
        let name = if (!self.options.is_64bit
            && matches!(
                self.options.calling_convention,
                CallingConvention::WindowsX64 | CallingConvention::SystemVAmd64
            ))
            || self.suppress_entry_register_params
        {
            self.sla_hw_name(vn.offset, vn.size)
                .unwrap_or_else(|| format!("reg_{:x}", vn.offset))
        } else {
            namer
                .register_name_with_param_owned(vn.offset, vn.size)
                .and_then(|(name, idx)| {
                    if let Some(idx) = idx {
                        (idx < self.named_entry_param_arity()).then_some(name)
                    } else {
                        Some(name)
                    }
                })
                .unwrap_or_else(|| {
                    self.sla_hw_name(vn.offset, vn.size)
                        .unwrap_or_else(|| format!("reg_{:x}", vn.offset))
                })
        };
        self.ensure_live_register_binding(&name, vn.size)
    }

    /// The name a guarded write (`cmov`'s copy behind a same-block forward
    /// branch) must take: the name of the value it replaces. On the skipped
    /// path the register still holds that value, so every later read of the
    /// register names both under one variable; any other name leaves the
    /// write's own path read as the old value. `Err` carries the writes of
    /// the replaced value that have no name yet, nearest first, to claim the
    /// name this write ends up with (`merged_read_name_claim`); it is empty
    /// when the write is not a guarded register write.
    pub(in crate::midend::builder) fn guarded_write_carried_name(
        &mut self,
        block_idx: usize,
        op_idx: usize,
    ) -> Result<(String, Option<u32>), Vec<(LoweringSite, &'a PcodeOp)>> {
        let pcode = self.pcode;
        let Some(block) = pcode.blocks.get(block_idx) else {
            return Err(Vec::new());
        };
        let Some(op) = block.ops.get(op_idx) else {
            return Err(Vec::new());
        };
        let Some(output) = op.output.as_ref() else {
            return Err(Vec::new());
        };
        if !is_register_space_id(output.space_id)
            || !self.op_is_inside_same_block_forward_cmov_body(block, op_idx)
        {
            return Err(Vec::new());
        }
        let site = LoweringSite { block_idx, op_idx };
        // No write of the register reaches the guarded one: the skipped path
        // leaves the value the register had on entry, which every read with
        // no definition names by the register's fallback binding.
        let saved_site = self.current_lowering_site.replace(site);
        let reaching = self.lookup_dominating_def_site(output);
        self.current_lowering_site = saved_site;
        // A parameter register's entry value has its own rules (whether the
        // parameter is proven, which name it ships under); only the others
        // name their entry value by the register.
        if reaching.is_none() {
            let carries_parameter = self
                .register_namer()
                .register_name_with_param_owned(output.offset, output.size)
                .is_some_and(|(_, param)| param.is_some());
            if self.options.is_64bit && !carries_parameter {
                return Ok((self.register_fallback_binding_name(output), None));
            }
            return Err(Vec::new());
        }
        match self.name_of_value_carried_into(output, site, op) {
            Ok(PreHirExpr::Var(name)) => Ok((name, None)),
            // The replaced value is the low lane of a wider variable. The
            // write then joins that variable only where the register was
            // zero-extended from this lane just before it, so its bytes above
            // the write are zero on both paths and the write zero-extends
            // into the variable (`guarded_join_widen_to`).
            Ok(PreHirExpr::Cast {
                ty: NirType::Int { bits, .. },
                expr,
            }) if bits == output.size.saturating_mul(8) => {
                let PreHirExpr::Var(name) = *expr else {
                    return Err(Vec::new());
                };
                let variable_bytes = match self.temps.get(&name).map(|binding| &binding.ty) {
                    Some(NirType::Int { bits, .. }) => bits / 8,
                    _ => return Err(Vec::new()),
                };
                let zero_extended_to = block.ops[..op_idx]
                    .iter()
                    .rev()
                    .find(|prior| {
                        prior
                            .output
                            .as_ref()
                            .is_some_and(|written| Self::register_storages_overlap(written, output))
                    })
                    .filter(|prior| prior.opcode == PcodeOpcode::IntZExt)
                    .and_then(|prior| {
                        let lane = prior.inputs.first()?;
                        let wide = prior.output.as_ref()?;
                        (!lane.is_constant
                            && lane.space_id == output.space_id
                            && lane.offset == output.offset
                            && lane.size == output.size
                            && wide.offset == output.offset)
                            .then_some(wide.size)
                    });
                match zero_extended_to {
                    Some(wide_bytes)
                        if variable_bytes > output.size && variable_bytes <= wide_bytes =>
                    {
                        Ok((name, Some(variable_bytes)))
                    }
                    _ => Err(Vec::new()),
                }
            }
            Ok(_) => Err(Vec::new()),
            Err(mut unnamed) => {
                unnamed.retain(|(carrier, _)| *carrier != site);
                Err(unnamed)
            }
        }
    }

    /// The register lane `op` widens into `output` without changing its
    /// bytes: `output = zext/sext(lane)` or a copy, with `lane` the low part
    /// of `output`'s own storage.
    fn own_lane_widened_by<'o>(op: &'o PcodeOp, output: &Varnode) -> Option<&'o Varnode> {
        if !matches!(
            op.opcode,
            PcodeOpcode::IntZExt | PcodeOpcode::IntSExt | PcodeOpcode::Copy
        ) {
            return None;
        }
        op.inputs.first().filter(|lane| {
            !lane.is_constant
                && lane.space_id == output.space_id
                && lane.offset == output.offset
                && lane.size <= output.size
        })
    }

    fn register_storages_overlap(a: &Varnode, b: &Varnode) -> bool {
        a.space_id == b.space_id
            && a.offset < b.offset.saturating_add(u64::from(b.size))
            && b.offset < a.offset.saturating_add(u64::from(a.size))
    }

    /// Reserve `name`, the variable a merged read just printed (or a guarded
    /// write just took, `guarded_write_carried_name`), for the dominating
    /// definition that read stands for.
    ///
    /// A merged read names the variable every write reaching it is emitted
    /// under, and asks the dominating write for that name
    /// (`name_emitted_for_definition`). Structuring lowers a loop's body and
    /// exit test before its preheader, so the read can come first: the write
    /// has no name yet, the read falls back to the register's own variable,
    /// and the write, lowered later, finds that variable held and takes a
    /// fresh one. The read then sees no write on the path that skips the
    /// loop's guarded update, and the initial value is dead code. Recording
    /// the read's name here lets the write ship under it.
    ///
    /// A widening of the register's own lower lane (`rdi = zext(edi)`, which
    /// x86 writes after every 32-bit definition) is not the value's own
    /// write: the claim also goes to the lane's definition it reads.
    pub(in crate::midend::builder) fn merged_read_name_claim(
        &mut self,
        site: LoweringSite,
        op: &PcodeOp,
        name: &str,
    ) {
        let Some(output) = op.output.as_ref() else {
            return;
        };
        if !is_register_space_id(output.space_id) {
            return;
        }
        self.merged_read_name_claims
            .entry(MaterializedVarnodeKey::new(output, op))
            .or_insert_with(|| name.to_string());
        let Some(lane) = Self::own_lane_widened_by(op, output) else {
            return;
        };
        let Some(block) = self.pcode.blocks.get(site.block_idx) else {
            return;
        };
        // The nearest earlier write that touches the register: it must be the
        // lane itself, or the widening reads some other value.
        let lane_key = VarnodeKey::from(lane);
        let nearest = (0..site.op_idx).rev().find(|&idx| {
            block.ops[idx]
                .output
                .as_ref()
                .is_some_and(|prior| Self::register_storages_overlap(prior, output))
        });
        if let Some(lane_op) = nearest.map(|idx| &block.ops[idx]).filter(|prior| {
            prior
                .output
                .as_ref()
                .is_some_and(|prior| VarnodeKey::from(prior) == lane_key)
        }) {
            self.merged_read_name_claims
                .entry(MaterializedVarnodeKey::new(lane, lane_op))
                .or_insert_with(|| name.to_string());
        }
    }

    /// A load of the global `vn` names, spelled as a read with no reaching
    /// definition is: its symbol, else its address.
    fn global_memory_read(&mut self, vn: &Varnode) -> PreHirExpr {
        if let Some(ptr) = self.global_view_pointer(vn) {
            return PreHirExpr::Load {
                ptr: Box::new(ptr),
                ty: type_from_size(vn.size, false),
            };
        }
        if let Some(name) = self.options.indirect_global_names.get(&vn.offset) {
            return PreHirExpr::AddressOfGlobal(name.clone());
        }
        if let Some(name) = self.options.global_names.get(&vn.offset) {
            return PreHirExpr::Var(name.clone());
        }
        let name = format!("tmp_{:x}", vn.offset);
        let name = self.ensure_live_register_binding(&name, vn.size);
        self.global_entry_read_names.insert(name.clone());
        PreHirExpr::Var(name)
    }

    fn named_global_read(&self, vn: &Varnode) -> Option<PreHirExpr> {
        if self.output_is_mapped_global_memory(vn)
            && let Some(name) = self.options.indirect_global_names.get(&vn.offset)
        {
            return Some(PreHirExpr::AddressOfGlobal(name.clone()));
        }
        self.options
            .global_names
            .get(&vn.offset)
            .cloned()
            .map(PreHirExpr::Var)
    }

    /// Remember that the printed string literal `literal` stands for the
    /// bytes at `address`. The same text read from a second address makes
    /// it ambiguous: the printed code no longer says which copy it means.
    pub(in crate::midend::builder) fn record_string_literal_address(
        &mut self,
        literal: &str,
        address: u64,
    ) {
        self.string_literal_addresses
            .entry(literal.to_string())
            .and_modify(|known| {
                if *known != Some(address) {
                    *known = None;
                }
            })
            .or_insert(Some(address));
    }

    fn lower_constant_operand(&mut self, vn: &Varnode) -> PreHirExpr {
        let address = vn.constant_val as u64;
        // In a zero-based (PIE / relocatable) image, a link-time address
        // reaches a register at pointer width (e.g. RIP-relative lea or a
        // GOT load), not as a narrow immediate such as `mov ecx, 0x1000`.
        let narrow_pie_imm = self.options.image_base == 0
            && self.options.pointer_size > 0
            && vn.size < self.options.pointer_size;
        if narrow_pie_imm {
            return constant_value(vn);
        }
        if let Some(name) = self.options.global_names.get(&address) {
            // The loader names a scanned string by its text. Printed, the
            // literal no longer says where it is, so the address it was
            // read from is kept beside it, as for one read below.
            if is_string_literal_name(name) {
                self.record_string_literal_address(name, address);
            }
            return PreHirExpr::AddressOfGlobal(name.clone());
        }
        // Short strings the load-time scan is right to skip -- see
        // `read_string_literal_from_binary`.
        if let Some(literal) = self.read_string_literal_from_binary(address) {
            self.record_string_literal_address(&literal, address);
            return PreHirExpr::AddressOfGlobal(literal);
        }
        constant_value(vn)
    }

    fn lower_varnode_inner(
        &mut self,
        vn: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        if vn.is_constant {
            return Ok(self.lower_constant_operand(vn));
        }

        // A pointer can be materialized as arithmetic over a literal's base
        // (for example, `lea rdi, [literal]; add rdi, 5`). When the complete
        // definition chain resolves to an address in read-only string data,
        // use the NUL-terminated suffix at that address just as for a direct
        // constant pointer.
        if let Some(address) = self.resolve_global_address(vn, 16)
            && !self.options.global_names.contains_key(&address)
            && let Some(literal) = self.read_string_literal_from_binary(address)
        {
            self.record_string_literal_address(&literal, address);
            return Ok(PreHirExpr::AddressOfGlobal(literal));
        }

        // A temporary carried around a loop inside one instruction lives in a
        // variable; SSA, which cannot see that loop, would hand back the
        // definition before it in op order instead.
        if let Some(site) = self.current_lowering_site
            && let Some(address) = self
                .pcode
                .blocks
                .get(site.block_idx)
                .and_then(|block| block.ops.get(site.op_idx))
                .map(|op| op.address)
            && let Some(name) = self.instruction_loop_var(site.block_idx, address, vn)
        {
            return Ok(PreHirExpr::Var(name));
        }

        if self.stack_frame_backing.is_some()
            && let Some(address) = self.fixed_frame_address_for_varnode(vn)
        {
            return Ok(address);
        }

        if vn.space_id == REGISTER_SPACE_ID
            && vn.size >= 16
            && let Some(site) = self.current_lowering_site
        {
            let block = &self.pcode.blocks[site.block_idx];
            if let Some((source, earliest_idx)) =
                aggregate_recovery::recover_wide_register_source_from_block(block, site.op_idx, vn)
            {
                return self.with_lowering_site(
                    LoweringSite {
                        block_idx: site.block_idx,
                        op_idx: earliest_idx,
                    },
                    |this| this.lower_varnode(&source, visiting),
                );
            }
        }

        if let Some(argument) = self.entry_float_register_read(vn) {
            return Ok(argument);
        }

        let key = VarnodeKey::from(vn);
        // A passthrough register definition can be read from a successor before
        // the defining block has been materialized.  Seed the same binding that
        // the later materializer will reuse; otherwise lowering the Copy RHS
        // reuses the source register's ABI name even after that source has been
        // overwritten on the path to this use.
        if let Some(expr) = self.ssa_emitted_read(vn) {
            return Ok(expr);
        }
        // Every rule below follows one definition; a read that several writes
        // make up is rebuilt from all of them first.
        if let Some(expr) = self.composed_read(vn, &key, visiting)? {
            return Ok(expr);
        }
        if let Some(name) = self.register_web_variable_at_read(vn) {
            return Ok(PreHirExpr::Var(name));
        }
        if let Some(snapshot) = self.snapshot_name_for_loaded_register(vn) {
            return Ok(snapshot);
        }
        if let Some(use_site) = self.current_lowering_site
            && let Some((def_site, def_op)) = self.lookup_def_site(vn)
            && def_site.block_idx != use_site.block_idx
            && let Some(output) = def_op.output.as_ref()
            && VarnodeKey::from(output) == key
            && is_register_varnode(output)
        {
            if !self
                .materialized_vns
                .contains_key(&MaterializedVarnodeKey::new(output, def_op))
                && let Some(name) = self.same_block_cmov_entry_register_binding_name_at(
                    def_site.block_idx,
                    def_site.op_idx,
                    output,
                )
            {
                self.ensure_live_register_binding(&name, output.size);
                return Ok(PreHirExpr::Var(name));
            }
            if !self.register_namer().is_primary_return_register(output)
                && !self
                    .materialized_vns
                    .contains_key(&MaterializedVarnodeKey::new(output, def_op))
                && matches!(
                    def_op.opcode,
                    PcodeOpcode::Copy
                        | PcodeOpcode::Cast
                        | PcodeOpcode::IntZExt
                        | PcodeOpcode::IntSExt
                )
                && def_op.inputs.first().is_some_and(is_register_varnode)
                // A width-changing view of the same register storage is an
                // alias derivation, not an independently materialized value.
                // Seeding it here reserves a name before its narrow source is
                // lowered; the later identity/cast cleanup can then discard
                // the assignment and leave cross-block reads bound to an
                // uninitialized temporary. Let the normal alias recovery path
                // derive this value from the narrow definition instead.
                && !def_op.inputs.first().is_some_and(|input| {
                    input.space_id == output.space_id
                        && input.offset == output.offset
                        && input.size != output.size
                })
            {
                let def_op = def_op.clone();
                let binding = self.ensure_temp_binding_for_output(&def_op, output, true);
                return Ok(PreHirExpr::Var(binding.name));
            }
        }
        if let Some(expr) = self.try_lower_scalar_ssa_piece_reassembly(vn, &key, visiting)? {
            return Ok(expr);
        }
        if let Some(site) = self.current_lowering_site {
            if !self.has_prior_local_def_for_varnode(vn, site) {
                if let Some(name) = self
                    .explicit_merge_bindings
                    .get(&(site.block_idx, key.clone()))
                {
                    return Ok(PreHirExpr::Var(name.clone()));
                }
                if let Some(((_, candidate_key), name)) =
                    self.explicit_merge_bindings
                        .iter()
                        .find(|((block_idx, candidate_key), _)| {
                            *block_idx == site.block_idx
                                && (Self::register_key_covers(candidate_key, &key)
                                    || self.register_key_zero_extends(candidate_key, &key)
                                    || self.register_key_cross_space_covers(candidate_key, &key)
                                    || self
                                        .register_key_cross_space_zero_extends(candidate_key, &key))
                        })
                {
                    let expr = PreHirExpr::Var(name.clone());
                    if candidate_key.size == key.size {
                        return Ok(expr);
                    }
                    return Ok(PreHirExpr::Cast {
                        ty: type_from_size(vn.size, false),
                        expr: Box::new(expr),
                    });
                }
            }
        }
        // A global this function updated in place is read back from memory.
        // The update was emitted as its own store statement, so memory holds
        // its value; rebuilding the update's expression instead re-reads the
        // global at the use, after the store. `sub [g], 1; jnz` tests the new `g` against
        // zero, and rebuilding `g - 1` from the global printed `g--;
        // if (g != 1)`: the old value no longer exists by then.
        if self.output_is_mapped_global_memory(vn)
            && let Some((_, def_op)) = self.lookup_def_site(vn)
            && def_op
                .output
                .as_ref()
                .is_some_and(|output| VarnodeKey::from(output) == key)
            // Only a read-modify-write: a store of a constant or of a register
            // has inputs that still hold their value at the read, and
            // forwarding them is the existing (and better-named) answer.
            && def_op
                .inputs
                .iter()
                .any(|input| VarnodeKey::from(input) == key)
        {
            return Ok(self.global_memory_read(vn));
        }
        let def_site = self.lookup_def_site(vn);
        // A write that dominates this read without being the only one to
        // reach it: `x = 0; if (c) x = 1; use(x)`. Its name is this read's
        // name, because every write reaching a merge is emitted under one.
        // Its expression is the value on one path only.
        let naming_def_site = def_site.or_else(|| self.lookup_dominating_def_site(vn));
        let merged_read = def_site.is_none() && naming_def_site.is_some();
        if let Some((call_site, name)) = self.live_call_result_for_return_register(vn) {
            return Ok(self.call_result_read(call_site, name, vn));
        }
        // The definition reaching this use was settled as explicit before any
        // lowering began, so it ships as its own statement and this use is a
        // reference to it. Returning here is the point of the whole exercise:
        // rebuilding the definition is what duplicates a value once per path,
        // which is what Ghidra's explicit marking prevents and what Fission's
        // work budgets exist to survive without it.
        if let Some((site, def_op)) = naming_def_site.map(|(site, def)| (site, def.clone()))
            && let Some(output) = def_op.output.clone()
            && self.def_site_is_explicit(site.block_idx, site.op_idx)
        {
            let name = self.explicit_binding_name(site.block_idx, site.op_idx, &output);
            return Ok(PreHirExpr::Var(name));
        }
        if let Some((site, def)) = def_site.map(|(site, def)| (site, def.clone()))
            && let Some(expr) =
                self.lower_covering_passthrough_register_lane(vn, site, &def, visiting)?
        {
            return Ok(expr);
        }
        // Loop body: LOAD/use of a loop-carried register must share the binding
        // that the loop's self-update (e.g. INT_ADD stride) will use — not a
        // frozen preheader snapshot vs a distinct bare hardware name.
        // A loop-carried name is only a fallback for a bare register read.
        // If this use already has a same-block reaching definition, that local
        // write is the semantic value even when a later update of the same
        // physical register is carried around a nested loop. Without this
        // precedence, a byte load into an ABI parameter register can be
        // replaced by the entry parameter before its consumer is lowered.
        let has_prior_local_def = self
            .current_lowering_site
            .is_some_and(|site| self.has_prior_local_def_for_varnode(vn, site));
        if !has_prior_local_def && let Some(name) = self.loop_body_carried_register_read_name(vn) {
            return Ok(self.loop_register_read(vn, name));
        }
        // This rebuilds a merge at a loop's exit from the shape of the
        // blocks leading into it -- an entry seed on one edge, a carried
        // update or a copy into an alias on the other. A read that exactly
        // one write reaches has no merge to rebuild, and taking one edge's
        // copy for its value is wrong on the other edge.
        if def_site.is_none()
            && let Some(expr) = self.loop_exit_materialized_register_binding(vn)
        {
            return Ok(expr);
        }
        if let Some(expr) = self.try_lower_zero_extended_partial_register(vn, visiting)? {
            return Ok(expr);
        }
        if let Some(expr) = self.try_lower_observed_low_lane_partial_register(vn, visiting)? {
            return Ok(expr);
        }
        if let Some(expr) = self.try_lower_spliced_partial_register(vn, visiting)? {
            return Ok(expr);
        }
        // The diamond path reconstructs a merge from the CFG shape, and it
        // runs even when a definite reaching definition was already found
        // above. Probed on `TIM_OC4Init`: every input at the sites it fires
        // on resolves to `Operation(SsaOpSite { .. })` in the same block --
        // SSA has an answer and this rebuilds it anyway, once per use, which
        // is where the ternaries come from.
        if !(naming_def_site.is_some() && !Self::diamond_always_enabled())
            && let Some(expr) = self.try_lower_diamond_select_for_varnode(vn, visiting)?
        {
            return Ok(expr);
        }
        let mut unnamed_merged_defs = Vec::new();
        if merged_read && let Some((site, op)) = naming_def_site {
            if let Some(name) = self.stack_pointer_static_name(vn) {
                return Ok(self.stack_pointer_read(name.to_string(), vn));
            }
            let dominating_name = self.merged_definition_name(vn, site, op);
            if let Some(Ok(expr)) = dominating_name {
                return Ok(expr);
            }
            // A cmov's guarded write is read past its skip branch before its
            // block's statements have been named (a return reads it first).
            // When the write and the default it selects against are one
            // variable, name the default now, as its statement will; the
            // register's hardware name holds the default alone.
            if dominating_name.is_none()
                && let Some(output) = op.output.as_ref()
                && is_register_varnode(output)
                && op.opcode == PcodeOpcode::Copy
                && let Some(block) = self.pcode.blocks.get(self.pcode_block_idx(site.block_idx))
                && self.op_is_inside_same_block_forward_cmov_body(block, site.op_idx)
                && !self.block_is_in_loop(site.block_idx)
                && let Some(proof) =
                    self.prove_same_block_register_join_unnamed(block, site.op_idx, output)
                && let Some(default_op) = block.ops.get(proof.prior_op_idx)
                && let Some(default_out) = default_op.output.as_ref()
            {
                let (default_op, default_out) = (default_op.clone(), default_out.clone());
                let binding = self.ensure_temp_binding_for_output(&default_op, &default_out, true);
                // Both statements take this name when they are lowered.
                self.early_named_definitions
                    .insert(MaterializedVarnodeKey::new(&default_out, &default_op));
                self.early_named_definitions
                    .insert(MaterializedVarnodeKey::new(output, op));
                let (write_op, write_out) = (op.clone(), output.clone());
                self.bind_materialized_output_to_existing_name(
                    &write_op,
                    &write_out,
                    &binding.name,
                    true,
                );
                return Ok(PreHirExpr::Var(binding.name));
            }
            let carried = match dominating_name {
                Some(replaced) => replaced,
                None => self.name_of_value_carried_into(vn, site, op),
            };
            match carried {
                Ok(expr) => return Ok(expr),
                Err(unnamed) => unnamed_merged_defs = unnamed,
            }
        }
        if def_site.is_none() {
            // Processor-spec tracked registers are constants over the whole
            // function when no p-code writes them (SPARC DECOMPILE_MODE=1,
            // x86 DF=0). Without this the register-window save/restore
            // templates are emitted as dead `if (!DECOMPILE_MODE)` bodies.
            if is_register_space_id(vn.space_id)
                && let Some(name) = self.sla_hw_name(vn.offset, vn.size)
                && let Some(&(_, value)) = self
                    .options
                    .pspec_tracked_context
                    .iter()
                    .find(|(tracked, _)| tracked.eq_ignore_ascii_case(&name))
            {
                return Ok(PreHirExpr::Const(
                    value as i64,
                    type_from_size(vn.size, false),
                ));
            }
            // ELFv2 PowerPC64 global entry points receive their own address in
            // r12 and derive the TOC pointer from it (`addis r2,r12,ha`), so an
            // otherwise unread r12 is the function entry constant, not an
            // uninitialized local.
            if self.options.calling_convention == CallingConvention::PowerPc64
                && is_register_space_id(vn.space_id)
                && vn.size == 8
                && let Some(reg) = self.sla_hw_name(vn.offset, vn.size)
            {
                if !self.options.is_big_endian
                    && reg.eq_ignore_ascii_case("r12")
                    && let Some(entry) = self.pcode.blocks.first().map(|block| block.start_address)
                {
                    return Ok(PreHirExpr::Const(
                        entry as i64,
                        type_from_size(vn.size, false),
                    ));
                }
                if self.options.is_big_endian
                    && reg.eq_ignore_ascii_case("r2")
                    && let Some(&toc) = self.options.global_names.iter().find_map(|(addr, name)| {
                        (name == &fission_midend_core::ir::sanitize_c_identifier(".TOC."))
                            .then_some(addr)
                    })
                {
                    return Ok(PreHirExpr::Const(
                        toc as i64,
                        type_from_size(vn.size, false),
                    ));
                }
            }
            if !merged_read && !self.register_alias_written_before_site(vn) {
                if let Some(param) = self.register_param(vn) {
                    return Ok(PreHirExpr::Var(param));
                }
                if let Some(lane) = self.partial_register_param_expr(vn) {
                    return Ok(lane);
                }
            }
            if is_register_space_id(vn.space_id)
                && self.current_lowering_site.is_some_and(|site| {
                    self.predecessors
                        .get(site.block_idx)
                        .is_some_and(|preds| preds.len() > 1)
                })
                && let Some(name) = self.prior_materialized_same_register_output_name(vn)
                && self
                    .temps
                    .get(&name)
                    .is_some_and(|binding| binding.initializer.is_some())
            {
                return Ok(PreHirExpr::Var(name));
            }
            if is_register_space_id(vn.space_id)
                && self.current_store_value_read_at_join(vn)
                && let Some(name) = self.live_register_name_for_join_register_read(vn)
            {
                self.ensure_live_register_binding(&name, vn.size);
                self.note_join_register_fallback_read(vn, &name);
                return Ok(PreHirExpr::Var(name));
            }
            if is_register_space_id(vn.space_id)
                && self.current_join_register_update_reads_live_register(vn)
                && let Some(name) = self.live_register_name_for_join_register_read(vn)
            {
                self.ensure_live_register_binding(&name, vn.size);
                self.note_join_register_fallback_read(vn, &name);
                return Ok(PreHirExpr::Var(name));
            }
            // An entry alias (`mov ebx, edi`) names the register by the
            // parameter it was copied from, which is true until the first
            // other write. A merged read is past one.
            if !merged_read
                && !self.register_alias_written_before_site(vn)
                && let Some(param) = self.register_param(vn)
            {
                return Ok(PreHirExpr::Var(param));
            }
            if is_unique_space_id(vn.space_id)
                && let Some(name) = self
                    .register_namer()
                    .x86_unique_register_name(vn.offset, vn.size)
            {
                return Ok(PreHirExpr::Var(name.to_string()));
            }
            if !self.options.is_64bit
                && is_register_space_id(vn.space_id)
                && matches!(
                    self.options.calling_convention,
                    CallingConvention::WindowsX64 | CallingConvention::SystemVAmd64
                )
                && let Some(name) = self.sla_hw_name(vn.offset, vn.size)
            {
                let name = self.ensure_live_register_binding(&name, vn.size);
                self.note_join_register_fallback_read(vn, &name);
                for &(site, op) in &unnamed_merged_defs {
                    self.merged_read_name_claim(site, op, &name);
                }
                return Ok(PreHirExpr::Var(name));
            }
            if is_register_space_id(vn.space_id) {
                let name = self.register_fallback_binding_name(vn);
                self.note_join_register_fallback_read(vn, &name);
                for &(site, op) in &unnamed_merged_defs {
                    self.merged_read_name_claim(site, op, &name);
                }
                return Ok(PreHirExpr::Var(name));
            }
        }
        if let Some(name) = self.stack_pointer_static_name(vn) {
            return Ok(self.stack_pointer_read(name.to_string(), vn));
        }
        if let Some((site, op)) = def_site
            && let Some(expr) = self.name_emitted_for_definition(vn, site, op)
        {
            return Ok(expr);
        }
        const VARNODE_REDIRECT_DEPTH_CAP: u32 = 64;
        self.lowering.varnode_lowering_work += 1;
        fission_core::work_budget::charge(fission_core::work_budget::WorkStage::NirBuild, 1);
        let work_limit = self.options.resource_limits.varnode_lowering_work;
        self.resource_usage
            .varnode_lowering_work
            .observe(self.lowering.varnode_lowering_work, work_limit);
        let over_budget = self.lowering.varnode_lowering_work > work_limit;
        if over_budget || !visiting.insert(key.clone()) {
            if !over_budget
                && let Some((site, op)) = def_site
                && Some(site) != self.current_lowering_site
                && self.lowering.varnode_redirect_depth < VARNODE_REDIRECT_DEPTH_CAP
            {
                let mut prior_visiting = visiting.clone();
                self.lowering.varnode_redirect_depth += 1;
                let result = self
                    .lower_def_op_at(site, op, &mut prior_visiting)
                    .map(|expr| self.project_alias_def_expr(vn, op, expr))
                    .map_err(|err| {
                        let classified = self.classify_varnode_lowering_error(op, err);
                        if matches!(classified, MlilPreviewError::UnsupportedPattern("opcode")) {
                            self.record_unsupported_inventory_event(
                                "lower_varnode_prior_def_reentry",
                                Some(vn),
                                Some(op),
                                Some(op.opcode),
                                Some(self.pcode.blocks[site.block_idx].start_address),
                                Some(u64::from(op.seq_num)),
                                false,
                                "varnode_prior_def_reentry_failed",
                            );
                        }
                        classified
                    });
                self.lowering.varnode_redirect_depth -= 1;
                return result;
            }
            let cycle_name = if is_unique_space_id(vn.space_id) {
                let unique_name = self
                    .register_namer()
                    .x86_unique_register_name(vn.offset, vn.size);
                unique_name.map_or_else(
                    || {
                        let name = format!("tmp_{:x}", vn.offset);
                        self.ensure_live_register_binding(&name, vn.size)
                    },
                    ToString::to_string,
                )
            } else {
                let name = format!("tmp_{:x}", vn.offset);
                self.ensure_live_register_binding(&name, vn.size)
            };
            return Ok(PreHirExpr::Var(cycle_name));
        }

        let unique_register_name = if is_unique_space_id(vn.space_id) {
            self.register_namer()
                .x86_unique_register_name(vn.offset, vn.size)
        } else {
            None
        };
        let fallback_name = || -> Option<String> { unique_register_name.map(ToString::to_string) };

        // Part of a named object, or a different width than it: read
        // through its address, so the name keeps meaning the whole object.
        let global_view = if def_site.is_none() {
            self.global_view_pointer(vn)
        } else {
            None
        };
        let result = match def_site {
            None if global_view.is_some() => Ok(PreHirExpr::Load {
                ptr: Box::new(global_view.expect("checked by the guard")),
                ty: type_from_size(vn.size, false),
            }),
            Some((site, op)) => self
                .lower_def_op_at(site, op, visiting)
                .map(|expr| self.project_alias_def_expr(vn, op, expr))
                .map_err(|err| {
                    let classified = self.classify_varnode_lowering_error(op, err);
                    if matches!(classified, MlilPreviewError::UnsupportedPattern("opcode")) {
                        self.record_unsupported_inventory_event(
                            "lower_varnode",
                            Some(vn),
                            Some(op),
                            Some(op.opcode),
                            Some(self.pcode.blocks[site.block_idx].start_address),
                            Some(u64::from(op.seq_num)),
                            false,
                            "varnode_def_lowering_failed",
                        );
                    }
                    classified
                }),
            None if let Some(expr) = self.named_global_read(vn) => Ok(expr),
            None if is_unique_space_id(vn.space_id) => {
                let name = format!("tmp_{:x}", vn.offset);
                let name = self.ensure_live_register_binding(&name, vn.size);
                if self.output_is_mapped_global_memory(vn) {
                    self.global_entry_read_names.insert(name.clone());
                }
                Ok(PreHirExpr::Var(name))
            }
            None if self.options.is_mapped_global(vn.offset) => {
                Ok(PreHirExpr::Var(format!("DAT_{:x}", vn.offset)))
            }
            None => {
                let name = format!("var_{:x}", vn.offset);
                let name = self.ensure_live_register_binding(&name, vn.size);
                Ok(PreHirExpr::Var(name))
            }
        };
        visiting.remove(&key);
        // Bound the *output*, not just the work spent producing it. Anything
        // past the cap becomes the named binding for this storage, which is
        // what the register was called before it was inlined.
        if let Ok(expr) = &result
            && expr_exceeds_node_cap(expr, VARNODE_LOWERING_EXPR_NODE_CAP)
        {
            let name = fallback_name().unwrap_or_else(|| {
                let name = format!("tmp_{:x}", vn.offset);
                self.ensure_live_register_binding(&name, vn.size)
            });
            return Ok(PreHirExpr::Var(name));
        }
        result
    }

    /// Reconstruct a scalar register read whose reaching value is split across
    /// multiple exact partial-register definitions.
    ///
    /// Scalar Heritage has already partitioned overlapping storage and proven
    /// the reaching definition for every disjoint byte range. Consuming that
    /// cover here avoids the lossy exact-key fallback, which can otherwise pick
    /// only the latest overlapping lane for a wider read. Entry and phi values,
    /// incomplete covers, non-register storage, and values wider than the scalar
    /// expression model deliberately stay on the existing lowering paths.
    fn classify_varnode_lowering_error(
        &self,
        op: &PcodeOp,
        err: MlilPreviewError,
    ) -> MlilPreviewError {
        if !matches!(err, MlilPreviewError::LoweringFailed) {
            return err;
        }
        match op.opcode {
            PcodeOpcode::Load => MlilPreviewError::UnsupportedExprMemoryBackedVarnode,
            PcodeOpcode::Indirect => MlilPreviewError::UnsupportedExprIndirectValueSource,
            PcodeOpcode::Piece | PcodeOpcode::SubPiece => {
                MlilPreviewError::UnsupportedExprPieceShape
            }
            PcodeOpcode::PtrAdd | PcodeOpcode::PtrSub => {
                MlilPreviewError::UnsupportedExprPtrArithmetic
            }
            PcodeOpcode::Copy
            | PcodeOpcode::Cast
            | PcodeOpcode::IntZExt
            | PcodeOpcode::IntSExt
            | PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub => MlilPreviewError::UnsupportedExprAddressMaterialization,
            _ => MlilPreviewError::UnsupportedExprVarnodeLowering,
        }
    }
}

#[cfg(test)]
#[path = "lower_expr_tests.rs"]
mod tests;

#[cfg(test)]
mod lower_expr_perf_tests {
    use super::*;
    use crate::pcode::Varnode;

    #[test]
    fn stack_pointer_static_name_matches_owned_lookup_and_global_hit() {
        let pcode = crate::pcode::PcodeFunction { blocks: Vec::new() };
        let mut options = MlilPreviewOptions::default();
        options.calling_convention = CallingConvention::X86_32;
        options.cspec_stack_pointer_offset = Some(0x10);
        options.global_names.insert(0x4040, "g_counter".to_string());

        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        let mk_vn = |space_id, offset, size| Varnode {
            space_id,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let esp = mk_vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 4);
        let ebp = mk_vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0x14, 4);
        let eax = mk_vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0, 4);
        let global = mk_vn(3, 0x4040, 4);

        assert_eq!(builder.stack_pointer_static_name(&esp), Some("esp"));
        assert_eq!(builder.stack_pointer_static_name(&ebp), None);
        assert_eq!(builder.stack_pointer_static_name(&eax), None);

        let mut visiting = HashSet::default();
        let expr = builder
            .lower_varnode(&global, &mut visiting)
            .expect("global lookup succeeds");
        assert_eq!(expr, PreHirExpr::Var("g_counter".to_string()));
    }
}
