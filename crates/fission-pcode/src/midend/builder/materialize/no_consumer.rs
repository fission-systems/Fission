use super::contracts::*;
use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(super) fn no_consumer_suppression_enabled() -> bool {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ENABLED.get_or_init(|| {
            matches!(
                std::env::var("FISSION_ENABLE_NO_CONSUMER_SUPPRESSION"),
                Ok(value) if matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES")
            )
        })
    }

    pub(in crate::midend::builder) fn is_x86_status_flag_output(output: &Varnode) -> bool {
        is_register_varnode(output)
            && output.size == 1
            && matches!(
                output.offset,
                0x200 | 0x202 | 0x204 | 0x206 | 0x207 | 0x209 | 0x20a | 0x20b
            )
    }

    /// Whether `output` names one of the `.pspec`-declared hidden registers
    /// (e.g. ARM's `ISAModeSwitch`/`TB` interworking-mode bookkeeping): a
    /// SLEIGH register that only steers how the *next* instruction gets
    /// decoded, never real program-visible state, so a dead write to it is
    /// as safe to drop as a dead write to an x86 status flag -- generalizes
    /// `is_x86_status_flag_output` beyond the one architecture it was
    /// hardcoded for. `hw_name_at` always lowercases, so the comparison
    /// against the pspec's original-case register names is case-insensitive.
    pub(in crate::midend::builder) fn is_hidden_pspec_register_output(
        &self,
        output: &Varnode,
    ) -> bool {
        if !is_register_varnode(output) || self.options.pspec_hidden_registers.is_empty() {
            return false;
        }
        let Some(name) = self.sla_hw_name(output.offset, output.size) else {
            return false;
        };
        self.options
            .pspec_hidden_registers
            .iter()
            .any(|hidden| hidden.eq_ignore_ascii_case(&name))
    }

    fn no_consumer_flag_rhs_is_pure(expr: &PreHirExpr) -> bool {
        match expr {
            PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(..) => true,
            PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
                Self::no_consumer_flag_rhs_is_pure(expr)
            }
            PreHirExpr::FieldAccess { base, .. } => Self::no_consumer_flag_rhs_is_pure(base),
            PreHirExpr::Binary { lhs, rhs, .. } => {
                Self::no_consumer_flag_rhs_is_pure(lhs) && Self::no_consumer_flag_rhs_is_pure(rhs)
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                Self::no_consumer_flag_rhs_is_pure(cond)
                    && Self::no_consumer_flag_rhs_is_pure(then_expr)
                    && Self::no_consumer_flag_rhs_is_pure(else_expr)
            }
            PreHirExpr::Call { .. }
            | PreHirExpr::Load { .. }
            | PreHirExpr::PtrOffset { .. }
            | PreHirExpr::Index { .. }
            | PreHirExpr::AggregateCopy { .. } => false,
        }
    }

    pub(super) fn collect_output_use_sites_in_block_indexed<'b>(
        &self,
        block: &'b crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
    ) -> Vec<(usize, &'b PcodeOp)> {
        let Some(block_idx) = self.block_position(block) else {
            return Self::collect_output_use_sites_in_block(block, op_idx, output);
        };
        let key = VarnodeKey::from(output);
        let candidates = self.analysis.space_op_index.candidate_ops(&key);
        let in_block = SpaceOpIndex::candidates_in_block(&candidates, block_idx);
        let start = in_block.partition_point(|&(_, idx)| idx <= op_idx);
        let mut uses = Vec::new();
        for &(_, idx) in &in_block[start..] {
            let candidate = &block.ops[idx];
            if Self::op_kills_varnode_definition(candidate, &key) {
                break;
            }
            if candidate
                .inputs
                .iter()
                .any(|input| Self::varnode_matches_key(input, &key))
            {
                uses.push((idx, candidate));
            }
        }
        uses
    }

    pub(in crate::midend::builder::materialize) fn has_output_use_in_block_indexed(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
    ) -> bool {
        let Some(block_idx) = self.block_position(block) else {
            return !Self::collect_output_use_sites_in_block(block, op_idx, output).is_empty();
        };
        let key = VarnodeKey::from(output);
        let candidates = self.analysis.space_op_index.candidate_ops(&key);
        let in_block = SpaceOpIndex::candidates_in_block(&candidates, block_idx);
        let start = in_block.partition_point(|&(_, idx)| idx <= op_idx);
        for &(_, idx) in &in_block[start..] {
            let candidate = &block.ops[idx];
            if Self::op_kills_varnode_definition(candidate, &key) {
                break;
            }
            if candidate
                .inputs
                .iter()
                .any(|input| Self::varnode_matches_key(input, &key))
            {
                return true;
            }
        }
        false
    }

    pub(super) fn count_output_uses_in_block_indexed(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
    ) -> usize {
        let Some(block_idx) = self.block_position(block) else {
            return Self::collect_output_use_sites_in_block(block, op_idx, output).len();
        };
        let key = VarnodeKey::from(output);
        let candidates = self.analysis.space_op_index.candidate_ops(&key);
        let in_block = SpaceOpIndex::candidates_in_block(&candidates, block_idx);
        let start = in_block.partition_point(|&(_, idx)| idx <= op_idx);
        let mut count = 0usize;
        for &(_, idx) in &in_block[start..] {
            let candidate = &block.ops[idx];
            if Self::op_kills_varnode_definition(candidate, &key) {
                break;
            }
            if candidate
                .inputs
                .iter()
                .any(|input| Self::varnode_matches_key(input, &key))
            {
                count += 1;
            }
        }
        count
    }

    pub(super) fn analyze_no_consumer_materialization_profile(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> NoConsumerMaterializationProfile {
        let same_block_consumers = self.count_output_uses_in_block_indexed(block, op_idx, output);
        let (cross_block_consumers, has_phi_merge_use) =
            self.collect_output_use_sites_outside_block(block.start_address, output);
        NoConsumerMaterializationProfile {
            same_block_consumers,
            cross_block_consumers,
            has_later_block_use: cross_block_consumers > 0,
            has_phi_merge_use,
            has_debug_use: false,
            rhs_side_effectful: Self::expr_is_side_effectful_for_materialization_trace(rhs),
        }
    }

    pub(super) fn classify_no_consumer_materialization_decision(
        output: &Varnode,
        rhs: &PreHirExpr,
        legacy_inline_candidate: bool,
        plan: ReplacementValuePlan,
        hazard: Option<AliasUnsafeHazard>,
        profile: NoConsumerMaterializationProfile,
        is_hidden_pspec_register: bool,
    ) -> NoConsumerMaterializationDecision {
        if plan.rejection_reason() != Some(MaterializationRejectionReason::AliasUnsafe) {
            return NoConsumerMaterializationDecision::Keep(
                NoConsumerMaterializationKeepReason::NotUnknownNoConsumerFound,
            );
        }
        if hazard.map(|hazard| hazard.kind) != Some(AliasUnsafeHazardKind::UnknownNoConsumerFound) {
            return NoConsumerMaterializationDecision::Keep(
                NoConsumerMaterializationKeepReason::NotUnknownNoConsumerFound,
            );
        }
        if profile.same_block_consumers != 0 {
            return NoConsumerMaterializationDecision::Keep(
                NoConsumerMaterializationKeepReason::SameBlockConsumerPresent,
            );
        }
        if profile.cross_block_consumers != 0 {
            return NoConsumerMaterializationDecision::Keep(
                NoConsumerMaterializationKeepReason::CrossBlockConsumerPresent,
            );
        }
        if profile.has_later_block_use {
            return NoConsumerMaterializationDecision::Keep(
                NoConsumerMaterializationKeepReason::LaterBlockUsePresent,
            );
        }
        if profile.has_phi_merge_use {
            return NoConsumerMaterializationDecision::Keep(
                NoConsumerMaterializationKeepReason::PhiMergeUsePresent,
            );
        }
        if profile.has_debug_use {
            return NoConsumerMaterializationDecision::Keep(
                NoConsumerMaterializationKeepReason::DebugUsePresent,
            );
        }
        if (Self::is_x86_status_flag_output(output) || is_hidden_pspec_register)
            && Self::no_consumer_flag_rhs_is_pure(rhs)
        {
            return NoConsumerMaterializationDecision::SuppressAlways;
        }
        if legacy_inline_candidate {
            return NoConsumerMaterializationDecision::Keep(
                NoConsumerMaterializationKeepReason::LegacyInlineCandidate,
            );
        }
        if Self::should_preserve_materialized_expr(rhs) {
            return NoConsumerMaterializationDecision::Keep(
                NoConsumerMaterializationKeepReason::PreserveMaterialization,
            );
        }
        if profile.rhs_side_effectful {
            return NoConsumerMaterializationDecision::Keep(
                NoConsumerMaterializationKeepReason::RhsSideEffectful,
            );
        }
        if output.space_id != UNIQUE_SPACE_ID || output.is_constant {
            return NoConsumerMaterializationDecision::Keep(
                NoConsumerMaterializationKeepReason::StateVisibleOutput,
            );
        }
        NoConsumerMaterializationDecision::Suppress
    }

    pub(super) fn classify_no_consumer_suppression_rhs_kind(
        rhs: &PreHirExpr,
    ) -> NoConsumerSuppressionRhsKind {
        match rhs {
            PreHirExpr::Var(_) | PreHirExpr::AddressOfGlobal(_) | PreHirExpr::AddressOfLocal(_) => {
                NoConsumerSuppressionRhsKind::Var
            }
            PreHirExpr::Const(..) => NoConsumerSuppressionRhsKind::Const,
            PreHirExpr::Cast { .. } => NoConsumerSuppressionRhsKind::Cast,
            PreHirExpr::Unary { .. } => NoConsumerSuppressionRhsKind::Unary,
            PreHirExpr::Binary { .. } => NoConsumerSuppressionRhsKind::Binary,
            PreHirExpr::Load { .. } => NoConsumerSuppressionRhsKind::Load,
            PreHirExpr::Call { .. } => NoConsumerSuppressionRhsKind::Call,
            PreHirExpr::AggregateCopy { .. } => NoConsumerSuppressionRhsKind::Aggregate,
            PreHirExpr::PtrOffset { .. } => NoConsumerSuppressionRhsKind::PtrOffset,
            PreHirExpr::Index { .. } => NoConsumerSuppressionRhsKind::Index,
            PreHirExpr::Select { .. } => NoConsumerSuppressionRhsKind::Select,
            PreHirExpr::FieldAccess { .. } => NoConsumerSuppressionRhsKind::FieldAccess,
        }
    }

    pub(super) fn classify_no_consumer_suppression_output_kind(
        output: &Varnode,
    ) -> NoConsumerSuppressionOutputKind {
        if output.space_id == UNIQUE_SPACE_ID && !output.is_constant {
            NoConsumerSuppressionOutputKind::TempOnly
        } else if output.space_id == REGISTER_SPACE_ID {
            NoConsumerSuppressionOutputKind::RegisterVisible
        } else {
            NoConsumerSuppressionOutputKind::MemoryDerived
        }
    }

    pub(super) fn classify_no_consumer_suppression_block_position(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> NoConsumerSuppressionBlockPosition {
        if let Some(term_idx) = self.block_terminator_index(block) {
            let term = &block.ops[term_idx];
            if op_idx + 1 == term_idx {
                return match term.opcode {
                    PcodeOpcode::CBranch => NoConsumerSuppressionBlockPosition::PredicateAdjacent,
                    PcodeOpcode::Return => NoConsumerSuppressionBlockPosition::ReturnAdjacent,
                    _ => NoConsumerSuppressionBlockPosition::PreBranch,
                };
            }
            if op_idx < term_idx {
                return NoConsumerSuppressionBlockPosition::PreBranch;
            }
        }
        let Some(block_idx) = self.block_position(block) else {
            return NoConsumerSuppressionBlockPosition::Local;
        };
        if self.successors.get(block_idx).is_some_and(|succs| {
            succs.iter().any(|succ| {
                self.predecessors
                    .get(*succ)
                    .is_some_and(|preds| preds.len() > 1)
            })
        }) {
            return NoConsumerSuppressionBlockPosition::MergeAdjacent;
        }
        NoConsumerSuppressionBlockPosition::Local
    }

    /// How many ops outside the block at `current_block_addr` read `output`
    /// before their own block redefines it, and whether one of them is a phi.
    ///
    /// Each block's share of that count depends only on the p-code, so it is
    /// summed once per storage key (`outside_use_summary`) and a query only
    /// subtracts the share of the blocks at `current_block_addr`. Summing it
    /// per query walked every op that touches the key's storage for every
    /// definition lowered: for a register a large function writes thousands of
    /// times, the whole function each time.
    pub(super) fn collect_output_use_sites_outside_block(
        &self,
        current_block_addr: u64,
        output: &Varnode,
    ) -> (usize, bool) {
        self.outside_use_summary(&VarnodeKey::from(output))
            .outside(current_block_addr)
    }

    fn outside_use_summary(&self, key: &VarnodeKey) -> std::rc::Rc<OutsideUseSummary> {
        if let Some(found) = self.outside_use_index.borrow().get(key) {
            return std::rc::Rc::clone(found);
        }
        let summary = std::rc::Rc::new(OutsideUseSummary::build(
            &self.pcode.blocks,
            &self.analysis.space_op_index,
            key,
        ));
        self.outside_use_index
            .borrow_mut()
            .insert(key.clone(), std::rc::Rc::clone(&summary));
        summary
    }
}

/// Per storage key: the readers each block has before its first redefinition
/// of the key, grouped by the block's start address.
#[derive(Debug, Default)]
pub(in crate::midend::builder) struct OutsideUseSummary {
    readers: usize,
    phi_readers: usize,
    /// `(start address, readers, phi readers)` of the blocks that have any,
    /// ascending by address with one entry per address.
    by_block_addr: Vec<(u64, usize, usize)>,
}

impl OutsideUseSummary {
    fn build(
        blocks: &[crate::pcode::PcodeBasicBlock],
        space_op_index: &SpaceOpIndex,
        key: &VarnodeKey,
    ) -> Self {
        let mut by_block_addr: Vec<(u64, usize, usize)> = Vec::new();
        // Only ops that can match the key are visited, in (block, op) order;
        // `varnode_matches_key` below stays the sole judge of a match. A block
        // whose scan ended (it redefined the key) is skipped for its remaining
        // candidates.
        let mut finished_block = None;
        for &(block_idx, op_idx) in space_op_index.candidate_ops(key).iter() {
            if finished_block == Some(block_idx) {
                continue;
            }
            let block = &blocks[block_idx];
            let candidate = &block.ops[op_idx];
            if candidate.output.as_ref().is_some_and(|output| {
                output.is_constant == key.is_constant
                    && output.space_id == key.space_id
                    && PreviewBuilder::varnode_matches_key(output, key)
            }) {
                finished_block = Some(block_idx);
                continue;
            }
            if candidate.inputs.iter().any(|input| {
                input.is_constant == key.is_constant
                    && input.space_id == key.space_id
                    && PreviewBuilder::varnode_matches_key(input, key)
            }) {
                let phi = usize::from(candidate.opcode == PcodeOpcode::MultiEqual);
                by_block_addr.push((block.start_address, 1, phi));
            }
        }
        // One entry per start address: two blocks can share one, and a query
        // leaves out every block at its address.
        by_block_addr.sort_unstable_by_key(|&(addr, _, _)| addr);
        by_block_addr.dedup_by(|later, kept| {
            if later.0 != kept.0 {
                return false;
            }
            kept.1 += later.1;
            kept.2 += later.2;
            true
        });
        Self {
            readers: by_block_addr.iter().map(|&(_, readers, _)| readers).sum(),
            phi_readers: by_block_addr.iter().map(|&(_, _, phi)| phi).sum(),
            by_block_addr,
        }
    }

    /// The readers in blocks that do not start at `block_addr`, and whether
    /// one of them is a phi.
    fn outside(&self, block_addr: u64) -> (usize, bool) {
        let (own, own_phi) = self
            .by_block_addr
            .binary_search_by_key(&block_addr, |&(addr, _, _)| addr)
            .map_or((0, 0), |at| {
                let (_, readers, phi) = self.by_block_addr[at];
                (readers, phi)
            });
        (self.readers - own, self.phi_readers - own_phi > 0)
    }
}

/// Which ops of a function can read or write a given storage key, derived once
/// from the immutable p-code in `PreviewBuilder::new`.
///
/// A scan for the readers and writers of one key would otherwise visit every
/// op of every block per query. `varnode_matches_key` holds only between
/// varnodes of one address space whose byte ranges coincide or overlap, so
/// ops are filed under the fixed-size buckets of their varnodes' byte ranges
/// and a query visits just the ops sharing a bucket with its key. The result
/// is a superset of the true matches and the caller still applies
/// `varnode_matches_key`, so the index can only skip ops that could not match.
#[derive(Debug, Default)]
pub(in crate::midend::builder) struct SpaceOpIndex {
    /// Every op touching the space (constants included): the exact fallback
    /// for keys the buckets cannot bound.
    by_space: HashMap<u64, Vec<(usize, usize)>>,
    /// Non-constant varnodes, by `(space, offset >> BUCKET_SHIFT)`.
    by_bucket: HashMap<(u64, u64), Vec<(usize, usize)>>,
    /// Calls with no output varnode, in `(block, op)` order.
    call_ops: Vec<(usize, usize)>,
    /// Ops with a non-constant varnode too wide to bucket, per space.
    wide: HashMap<u64, Vec<(usize, usize)>>,
    /// `candidate_ops_with_calls` per key. Joining the calls to a key's
    /// candidates sorts the whole list, and every definition of a return
    /// register asks for it; the answer depends only on what `build` filed.
    with_calls: std::cell::RefCell<HashMap<VarnodeKey, std::rc::Rc<[(usize, usize)]>>>,
    /// `candidate_ops` per key that more than one stored list applies to: a
    /// key wider than a bucket (an x87, SSE or vector register), or one in a
    /// space with a varnode too wide to bucket. Merging its lists sorts all
    /// of them, and such a register is asked about at every one of its
    /// definitions; the answer depends only on what `build` filed.
    merged: std::cell::RefCell<MergedCandidates>,
}

/// The merged candidate lists `SpaceOpIndex` keeps, and how many `(block,
/// op)` pairs they hold together.
#[derive(Debug, Default)]
struct MergedCandidates {
    by_key: HashMap<VarnodeKey, std::rc::Rc<[(usize, usize)]>>,
    pairs: usize,
}

/// The ops that may hold a varnode matching a key (`SpaceOpIndex::candidate_ops`):
/// one stored list as it is, or the merge of several.
#[derive(Debug)]
pub(in crate::midend::builder) enum CandidateOps<'a> {
    Stored(&'a [(usize, usize)]),
    Merged(std::rc::Rc<[(usize, usize)]>),
}

impl std::ops::Deref for CandidateOps<'_> {
    type Target = [(usize, usize)];

    fn deref(&self) -> &[(usize, usize)] {
        match self {
            Self::Stored(ops) => ops,
            Self::Merged(ops) => ops,
        }
    }
}

impl SpaceOpIndex {
    const BUCKET_SHIFT: u32 = 3;
    const MAX_BUCKET_SPAN: u64 = 64;
    /// The `(block, op)` pairs the kept merged lists may hold together (16
    /// MiB of them). A key whose list would pass it is merged per question,
    /// as every such key was before the lists were kept.
    const MERGED_PAIRS_LIMIT: usize = 1 << 20;

    /// The inclusive bucket range a varnode's bytes fall in, or `None` when it
    /// spans too many buckets to enumerate. A zero-size varnode is placed at
    /// its offset: it can only match by exact equality.
    fn bucket_span(offset: u64, size: u32) -> Option<(u64, u64)> {
        let last = offset.saturating_add(u64::from(size.max(1)) - 1);
        let (low, high) = (offset >> Self::BUCKET_SHIFT, last >> Self::BUCKET_SHIFT);
        (high - low < Self::MAX_BUCKET_SPAN).then_some((low, high))
    }

    pub(in crate::midend::builder) fn build(blocks: &[crate::pcode::PcodeBasicBlock]) -> Self {
        fn push_op(list: &mut Vec<(usize, usize)>, site: (usize, usize)) {
            if list.last() != Some(&site) {
                list.push(site);
            }
        }
        let mut index = Self::default();
        for (block_idx, block) in blocks.iter().enumerate() {
            for (op_idx, op) in block.ops.iter().enumerate() {
                let site = (block_idx, op_idx);
                if op.output.is_none()
                    && matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                {
                    index.call_ops.push(site);
                }
                for vn in op.output.iter().chain(op.inputs.iter()) {
                    push_op(index.by_space.entry(vn.space_id).or_default(), site);
                    if vn.is_constant {
                        continue;
                    }
                    match Self::bucket_span(vn.offset, vn.size) {
                        Some((low, high)) => {
                            for bucket in low..=high {
                                push_op(
                                    index.by_bucket.entry((vn.space_id, bucket)).or_default(),
                                    site,
                                );
                            }
                        }
                        None => push_op(index.wide.entry(vn.space_id).or_default(), site),
                    }
                }
            }
        }
        index
    }

    /// The entries of `candidates` (as returned by `candidate_ops`) that lie in
    /// `block_idx`, in op order.
    pub(in crate::midend::builder) fn candidates_in_block(
        candidates: &[(usize, usize)],
        block_idx: usize,
    ) -> &[(usize, usize)] {
        let start = candidates.partition_point(|&(block, _)| block < block_idx);
        let len = candidates[start..].partition_point(|&(block, _)| block == block_idx);
        &candidates[start..start + len]
    }

    /// `candidate_ops` plus every output-less call, for a scan whose
    /// redefinition test is not only a varnode match: such a call clobbers a
    /// return register without naming it.
    pub(in crate::midend::builder) fn candidate_ops_with_calls(
        &self,
        key: &VarnodeKey,
    ) -> std::rc::Rc<[(usize, usize)]> {
        if let Some(found) = self.with_calls.borrow().get(key) {
            return std::rc::Rc::clone(found);
        }
        let candidates = self.candidate_ops(key);
        let merged: std::rc::Rc<[(usize, usize)]> = if self.call_ops.is_empty() {
            match candidates {
                CandidateOps::Stored(ops) => ops.into(),
                CandidateOps::Merged(ops) => ops,
            }
        } else {
            let mut merged = candidates.to_vec();
            merged.extend_from_slice(&self.call_ops);
            merged.sort_unstable();
            merged.dedup();
            merged.into()
        };
        self.with_calls
            .borrow_mut()
            .insert(key.clone(), std::rc::Rc::clone(&merged));
        merged
    }

    /// The ascending, repeat-free op lists that together hold every
    /// `(block, op)` that may carry a varnode matching `key`.
    fn candidate_lists<'s>(
        &'s self,
        key: &VarnodeKey,
    ) -> impl Iterator<Item = &'s [(usize, usize)]> {
        let span = (!key.is_constant)
            .then(|| Self::bucket_span(key.offset, key.size))
            .flatten();
        let (buckets, wide, whole_space) = match span {
            Some((low, high)) => (low..=high, self.wide.get(&key.space_id), None),
            None => (1..=0, None, self.by_space.get(&key.space_id)),
        };
        buckets
            .filter_map(move |bucket| self.by_bucket.get(&(key.space_id, bucket)))
            .chain(wide)
            .chain(whole_space)
            .map(Vec::as_slice)
            .filter(|ops| !ops.is_empty())
    }

    /// Every `(block, op)` that may hold a varnode matching `key`, in
    /// ascending order without repeats.
    ///
    /// Each stored list is already ascending and repeat-free, so when only one
    /// list applies (the common case: a key inside one bucket) it is borrowed
    /// as is. Several lists are merged into a sorted list that is kept for the
    /// key's next question.
    pub(in crate::midend::builder) fn candidate_ops(&self, key: &VarnodeKey) -> CandidateOps<'_> {
        self.candidate_ops_keeping(key, Self::MERGED_PAIRS_LIMIT)
    }

    /// `candidate_ops` with the kept lists bounded by `pairs_limit`.
    fn candidate_ops_keeping(&self, key: &VarnodeKey, pairs_limit: usize) -> CandidateOps<'_> {
        let mut lists = self.candidate_lists(key);
        let Some(first) = lists.next() else {
            return CandidateOps::Stored(&[]);
        };
        let Some(second) = lists.next() else {
            return CandidateOps::Stored(first);
        };
        if let Some(found) = self.merged.borrow().by_key.get(key) {
            debug_assert_eq!(
                **found,
                *Self::merge_lists(first, second, lists),
                "a kept candidate list is not the merge of its key's lists"
            );
            return CandidateOps::Merged(std::rc::Rc::clone(found));
        }
        let merged: std::rc::Rc<[(usize, usize)]> = Self::merge_lists(first, second, lists).into();
        let mut kept = self.merged.borrow_mut();
        if kept.pairs + merged.len() <= pairs_limit {
            kept.pairs += merged.len();
            kept.by_key.insert(key.clone(), std::rc::Rc::clone(&merged));
        }
        CandidateOps::Merged(merged)
    }

    /// The ascending, repeat-free union of two or more such lists.
    fn merge_lists<'s>(
        first: &[(usize, usize)],
        second: &[(usize, usize)],
        rest: impl Iterator<Item = &'s [(usize, usize)]>,
    ) -> Vec<(usize, usize)> {
        let mut merged = Vec::with_capacity(first.len() + second.len());
        merged.extend_from_slice(first);
        merged.extend_from_slice(second);
        for list in rest {
            merged.extend_from_slice(list);
        }
        merged.sort_unstable();
        merged.dedup();
        merged
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;

    #[test]
    fn no_consumer_materialization_profile_marks_deadish_local_output() {
        let output = varnode(0x10);
        let blocks = vec![block(vec![op(
            0,
            PcodeOpcode::Copy,
            Some(output.clone()),
            vec![constant(1)],
        )])];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        let profile = builder.analyze_no_consumer_materialization_profile(
            &blocks[0],
            0,
            &output,
            &PreHirExpr::Const(1, int(32)),
        );

        assert_eq!(profile.same_block_consumers, 0);
        assert_eq!(profile.cross_block_consumers, 0);
        assert!(!profile.has_later_block_use);
        assert!(!profile.has_phi_merge_use);
        assert!(!profile.has_debug_use);
        assert!(!profile.rhs_side_effectful);
    }

    #[test]
    fn no_consumer_materialization_profile_detects_cross_block_multiequal_use() {
        let output = varnode(0x10);
        let blocks = vec![
            block_at(
                0x1000,
                0,
                vec![op(
                    0,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(1)],
                )],
            ),
            block_at(
                0x2000,
                1,
                vec![op(
                    0,
                    PcodeOpcode::MultiEqual,
                    Some(varnode(0x20)),
                    vec![output.clone(), constant(2)],
                )],
            ),
        ];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        let profile = builder.analyze_no_consumer_materialization_profile(
            &blocks[0],
            0,
            &output,
            &PreHirExpr::Const(1, int(32)),
        );

        assert_eq!(profile.same_block_consumers, 0);
        assert_eq!(profile.cross_block_consumers, 1);
        assert!(profile.has_later_block_use);
        assert!(profile.has_phi_merge_use);
        assert!(!profile.has_debug_use);
    }

    #[test]
    fn no_consumer_materialization_decision_suppresses_dead_unique_const() {
        let decision = PreviewBuilder::classify_no_consumer_materialization_decision(
            &varnode(0x10),
            &PreHirExpr::Const(1, int(32)),
            false,
            ReplacementValuePlan::incomplete(
                ReplacementReadClass::SameBlockData,
                MaterializationRejectionReason::AliasUnsafe,
            ),
            Some(AliasUnsafeHazard::new(
                AliasUnsafeHazardKind::UnknownNoConsumerFound,
                None,
                None,
                None,
            )),
            NoConsumerMaterializationProfile {
                same_block_consumers: 0,
                cross_block_consumers: 0,
                has_later_block_use: false,
                has_phi_merge_use: false,
                has_debug_use: false,
                rhs_side_effectful: false,
            },
            false,
        );

        assert_eq!(decision, NoConsumerMaterializationDecision::Suppress);
    }

    #[test]
    fn no_consumer_materialization_decision_keeps_preserved_rhs() {
        let decision = PreviewBuilder::classify_no_consumer_materialization_decision(
            &varnode(0x10),
            &PreHirExpr::Binary {
                op: PreHirBinaryOp::Eq,
                lhs: Box::new(PreHirExpr::Var("x".to_string())),
                rhs: Box::new(PreHirExpr::Const(0, int(32))),
                ty: NirType::Bool,
            },
            false,
            ReplacementValuePlan::incomplete(
                ReplacementReadClass::SameBlockData,
                MaterializationRejectionReason::AliasUnsafe,
            ),
            Some(AliasUnsafeHazard::new(
                AliasUnsafeHazardKind::UnknownNoConsumerFound,
                None,
                None,
                None,
            )),
            NoConsumerMaterializationProfile {
                same_block_consumers: 0,
                cross_block_consumers: 0,
                has_later_block_use: false,
                has_phi_merge_use: false,
                has_debug_use: false,
                rhs_side_effectful: false,
            },
            false,
        );

        assert_eq!(
            decision,
            NoConsumerMaterializationDecision::Keep(
                NoConsumerMaterializationKeepReason::PreserveMaterialization
            )
        );
    }

    #[test]
    fn no_consumer_materialization_decision_keeps_non_unique_outputs() {
        let mut output = varnode(0x10);
        output.space_id = REGISTER_SPACE_ID;
        let decision = PreviewBuilder::classify_no_consumer_materialization_decision(
            &output,
            &PreHirExpr::Const(1, int(32)),
            false,
            ReplacementValuePlan::incomplete(
                ReplacementReadClass::SameBlockData,
                MaterializationRejectionReason::AliasUnsafe,
            ),
            Some(AliasUnsafeHazard::new(
                AliasUnsafeHazardKind::UnknownNoConsumerFound,
                None,
                None,
                None,
            )),
            NoConsumerMaterializationProfile {
                same_block_consumers: 0,
                cross_block_consumers: 0,
                has_later_block_use: false,
                has_phi_merge_use: false,
                has_debug_use: false,
                rhs_side_effectful: false,
            },
            false,
        );

        assert_eq!(
            decision,
            NoConsumerMaterializationDecision::Keep(
                NoConsumerMaterializationKeepReason::StateVisibleOutput
            )
        );
    }

    #[test]
    fn no_consumer_materialization_decision_suppresses_unused_x86_flags() {
        let mut output = varnode(0x206);
        output.space_id = REGISTER_SPACE_ID;
        output.size = 1;
        let decision = PreviewBuilder::classify_no_consumer_materialization_decision(
            &output,
            &PreHirExpr::Binary {
                op: PreHirBinaryOp::Eq,
                lhs: Box::new(PreHirExpr::Var("x".to_string())),
                rhs: Box::new(PreHirExpr::Const(0, int(32))),
                ty: NirType::Bool,
            },
            false,
            ReplacementValuePlan::incomplete(
                ReplacementReadClass::SameBlockData,
                MaterializationRejectionReason::AliasUnsafe,
            ),
            Some(AliasUnsafeHazard::new(
                AliasUnsafeHazardKind::UnknownNoConsumerFound,
                None,
                None,
                None,
            )),
            NoConsumerMaterializationProfile {
                same_block_consumers: 0,
                cross_block_consumers: 0,
                has_later_block_use: false,
                has_phi_merge_use: false,
                has_debug_use: false,
                rhs_side_effectful: false,
            },
            false,
        );

        assert_eq!(decision, NoConsumerMaterializationDecision::SuppressAlways);
    }

    /// The scan the space index replaced: every op of every other block.
    fn reference_outside_block_uses(
        blocks: &[crate::pcode::PcodeBasicBlock],
        current_block_addr: u64,
        output: &Varnode,
    ) -> (usize, bool) {
        let key = VarnodeKey::from(output);
        let mut consumer_count = 0usize;
        let mut has_phi_merge_use = false;
        for block in blocks {
            if block.start_address == current_block_addr {
                continue;
            }
            for candidate in &block.ops {
                if candidate
                    .output
                    .as_ref()
                    .is_some_and(|output| PreviewBuilder::varnode_matches_key(output, &key))
                {
                    break;
                }
                if candidate
                    .inputs
                    .iter()
                    .any(|input| PreviewBuilder::varnode_matches_key(input, &key))
                {
                    consumer_count += 1;
                    has_phi_merge_use |= candidate.opcode == PcodeOpcode::MultiEqual;
                }
            }
        }
        (consumer_count, has_phi_merge_use)
    }

    #[test]
    fn outside_block_use_scan_matches_exhaustive_scan() {
        let reg = |space, offset, size| Varnode {
            space_id: space,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let wide = reg(REGISTER_SPACE_ID, 0x10, 8);
        let low = reg(REGISTER_SPACE_ID, 0x10, 4);
        let high = reg(REGISTER_SPACE_ID, 0x14, 4);
        let far = reg(REGISTER_SPACE_ID, 0x40, 8);
        let other_space = reg(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8);
        let temp = varnode(0x30);
        // straddles the 16-byte bucket boundary at 0x20, sits inside one
        // bucket, spans more buckets than the index enumerates, and has no size
        let straddle = reg(REGISTER_SPACE_ID, 0x1e, 4);
        let inside = reg(REGISTER_SPACE_ID, 0x21, 1);
        let huge = reg(REGISTER_SPACE_ID, 0x100, 4096);
        let huge_inner = reg(REGISTER_SPACE_ID, 0x800, 8);
        let empty = reg(REGISTER_SPACE_ID, 0x10, 0);
        let blocks = vec![
            block_at(
                0x1000,
                0,
                vec![
                    op(0, PcodeOpcode::Copy, Some(wide.clone()), vec![constant(1)]),
                    op(1, PcodeOpcode::Copy, Some(temp.clone()), vec![wide.clone()]),
                ],
            ),
            // reads an overlapping half, then redefines the whole register:
            // the read counts, the later read does not.
            block_at(
                0x2000,
                1,
                vec![
                    op(0, PcodeOpcode::Copy, Some(far.clone()), vec![low.clone()]),
                    op(1, PcodeOpcode::Copy, Some(wide.clone()), vec![constant(2)]),
                    op(2, PcodeOpcode::Copy, Some(far.clone()), vec![wide.clone()]),
                ],
            ),
            block_at(
                0x3000,
                2,
                vec![
                    op(
                        0,
                        PcodeOpcode::MultiEqual,
                        Some(far.clone()),
                        vec![high.clone(), wide.clone()],
                    ),
                    op(1, PcodeOpcode::Copy, Some(far.clone()), vec![temp.clone()]),
                ],
            ),
            // a same-space-id read of a different register, and a different space
            block_at(
                0x4000,
                3,
                vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        Some(far.clone()),
                        vec![other_space.clone()],
                    ),
                    op(
                        1,
                        PcodeOpcode::IntAdd,
                        Some(far.clone()),
                        vec![far.clone(), constant(3)],
                    ),
                ],
            ),
            block_at(
                0x5000,
                4,
                vec![op(0, PcodeOpcode::Return, None, vec![constant(0)])],
            ),
            block_at(
                0x6000,
                5,
                vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        Some(far.clone()),
                        vec![straddle.clone()],
                    ),
                    op(
                        1,
                        PcodeOpcode::Copy,
                        Some(huge.clone()),
                        vec![inside.clone()],
                    ),
                    op(
                        2,
                        PcodeOpcode::Copy,
                        Some(far.clone()),
                        vec![huge_inner.clone()],
                    ),
                    op(
                        3,
                        PcodeOpcode::Copy,
                        Some(empty.clone()),
                        vec![empty.clone()],
                    ),
                ],
            ),
            block_at(
                0x7000,
                6,
                vec![
                    op(0, PcodeOpcode::Copy, Some(far.clone()), vec![huge.clone()]),
                    op(
                        1,
                        PcodeOpcode::Copy,
                        Some(inside.clone()),
                        vec![empty.clone()],
                    ),
                    op(
                        2,
                        PcodeOpcode::Copy,
                        Some(far.clone()),
                        vec![straddle.clone()],
                    ),
                ],
            ),
        ];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);
        let probes = [
            wide,
            low,
            high,
            far,
            other_space,
            temp,
            constant(2),
            straddle,
            inside,
            huge,
            huge_inner,
            empty,
        ];
        for block in &blocks {
            for probe in &probes {
                assert_eq!(
                    builder.collect_output_use_sites_outside_block(block.start_address, probe),
                    reference_outside_block_uses(&blocks, block.start_address, probe),
                    "block {:#x} probe {probe:?}",
                    block.start_address
                );
            }
        }
        assert_ne!(
            builder.collect_output_use_sites_outside_block(0x1000, &probes[0]),
            (0, false),
            "fixture must exercise a real consumer"
        );
    }

    #[test]
    fn indexed_same_block_use_site_scans_match_linear_reference() {
        let vn = |space_id, offset, size| Varnode {
            space_id,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let rax = vn(1, 0x0, 8);
        let eax = vn(1, 0x0, 4);
        let ah = vn(1, 0x1, 1);
        let rbx = vn(1, 0x8, 8);
        let wide = vn(2, 0x100, 128);
        let c = constant(7);

        let blocks = vec![block(vec![
            op(0, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(1)]),
            op(
                1,
                PcodeOpcode::IntAdd,
                Some(rbx.clone()),
                vec![eax.clone(), constant(2)],
            ),
            // Preserving Cast on rax does not kill rax's definition.
            op(2, PcodeOpcode::Cast, Some(rax.clone()), vec![rax.clone()]),
            op(3, PcodeOpcode::Copy, Some(rbx.clone()), vec![ah.clone()]),
            // Overwrite kills rax before op 5.
            op(4, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(9)]),
            op(5, PcodeOpcode::Copy, Some(wide.clone()), vec![rax.clone()]),
            op(6, PcodeOpcode::Copy, Some(rbx.clone()), vec![wide.clone()]),
            op(7, PcodeOpcode::Copy, Some(rbx.clone()), vec![c.clone()]),
        ])];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        for (op_idx, probe) in [(0, &rax), (0, &eax), (4, &rax), (5, &wide), (6, &c)] {
            let expected =
                PreviewBuilder::collect_output_use_sites_in_block(&pcode.blocks[0], op_idx, probe);
            assert_eq!(
                builder.collect_output_use_sites_in_block_indexed(&pcode.blocks[0], op_idx, probe),
                expected
            );
            assert_eq!(
                builder.has_output_use_in_block_indexed(&pcode.blocks[0], op_idx, probe),
                !expected.is_empty()
            );
            assert_eq!(
                builder.count_output_uses_in_block_indexed(&pcode.blocks[0], op_idx, probe),
                expected.len()
            );
        }
    }

    fn register_at(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: REGISTER_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    /// What `collect_output_use_sites_outside_block` counted before it read a
    /// per-key summary: every block not at `current_block_addr`, op by op,
    /// until the block redefines the key.
    fn outside_uses_by_scan(
        blocks: &[crate::pcode::PcodeBasicBlock],
        current_block_addr: u64,
        output: &Varnode,
    ) -> (usize, bool) {
        let key = VarnodeKey::from(output);
        let matches = |vn: &Varnode| {
            vn.is_constant == key.is_constant
                && vn.space_id == key.space_id
                && PreviewBuilder::varnode_matches_key(vn, &key)
        };
        let (mut readers, mut phi) = (0usize, false);
        for block in blocks {
            if block.start_address == current_block_addr {
                continue;
            }
            for candidate in &block.ops {
                if candidate.output.as_ref().is_some_and(matches) {
                    break;
                }
                if candidate.inputs.iter().any(matches) {
                    readers += 1;
                    phi |= candidate.opcode == PcodeOpcode::MultiEqual;
                }
            }
        }
        (readers, phi)
    }

    /// The per-key summary answers every query the scan answered: readers
    /// after a block's own redefinition do not count, an op that reads and
    /// writes the key ends its block's count, a phi reader is reported, and a
    /// query leaves out every block at its address, two of which share one.
    #[test]
    fn outside_use_summary_matches_the_scan_it_replaces() {
        let (rax, eax, rbx) = (register_at(0, 8), register_at(0, 4), register_at(0x18, 8));
        let (x, y) = (varnode(0x10), varnode(0x20));
        let copy = |seq, output: &Varnode, input: &Varnode| {
            op(
                seq,
                PcodeOpcode::Copy,
                Some(output.clone()),
                vec![input.clone()],
            )
        };
        let blocks = vec![
            block_at(
                0x1000,
                0,
                vec![copy(0, &x, &rax), copy(1, &rax, &x), copy(2, &rbx, &rax)],
            ),
            block_at(
                0x2000,
                1,
                vec![
                    op(
                        3,
                        PcodeOpcode::MultiEqual,
                        Some(y.clone()),
                        vec![x.clone(), x.clone()],
                    ),
                    copy(4, &rbx, &eax),
                    copy(5, &x, &rbx),
                    copy(6, &rbx, &x),
                ],
            ),
            block_at(
                0x3000,
                2,
                vec![
                    op(
                        7,
                        PcodeOpcode::IntAdd,
                        Some(x.clone()),
                        vec![x.clone(), constant(1)],
                    ),
                    copy(8, &rbx, &x),
                    copy(9, &y, &rax),
                ],
            ),
            // A second block at an address already used.
            block_at(0x2000, 3, vec![copy(10, &rbx, &x), copy(11, &y, &rax)]),
            block_at(0x4000, 4, vec![copy(12, &rbx, &x), copy(13, &rbx, &x)]),
        ];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        let mut answers = Vec::new();
        for output in [&x, &y, &rax, &eax, &rbx, &varnode(0x90)] {
            for address in [0x1000, 0x2000, 0x3000, 0x4000, 0x9000] {
                let expected = outside_uses_by_scan(&blocks, address, output);
                assert_eq!(
                    builder.collect_output_use_sites_outside_block(address, output),
                    expected,
                    "output {output:?} seen from the block at {address:#x}"
                );
                answers.push(expected);
            }
        }
        // The cases above are not all the same answer: a phi reader, no
        // reader at all, and counts that differ with the querying block.
        assert!(answers.contains(&(0, false)));
        assert!(answers.iter().any(|&(_, phi)| phi));
        assert!(answers.iter().any(|&(readers, _)| readers >= 3));
        assert_ne!(
            builder.collect_output_use_sites_outside_block(0x2000, &x),
            builder.collect_output_use_sites_outside_block(0x4000, &x)
        );

        // A fork reads the summary its original built.
        let fork = builder.clone();
        assert!(std::rc::Rc::ptr_eq(
            &builder.outside_use_summary(&VarnodeKey::from(&x)),
            &fork.outside_use_summary(&VarnodeKey::from(&x))
        ));
    }

    /// The calls joined to a key's candidates are the same list as before,
    /// built once per key.
    #[test]
    fn candidates_with_calls_are_merged_once_per_key() {
        let rax = register_at(0, 8);
        let call = |seq| op(seq, PcodeOpcode::Call, None, vec![constant(0x5000)]);
        let blocks = vec![
            block_at(
                0x1000,
                0,
                vec![
                    call(0),
                    op(1, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(1)]),
                ],
            ),
            block_at(
                0x2000,
                1,
                vec![
                    op(2, PcodeOpcode::Copy, Some(varnode(0x10)), vec![rax.clone()]),
                    call(3),
                    call(4),
                ],
            ),
        ];
        let index = SpaceOpIndex::build(&blocks);
        let key = VarnodeKey::from(&rax);
        let merged = index.candidate_ops_with_calls(&key);
        assert_eq!(&*merged, &[(0, 0), (0, 1), (1, 0), (1, 1), (1, 2)]);
        assert_eq!(&*index.candidate_ops(&key), &[(0, 1), (1, 0)]);
        assert!(std::rc::Rc::ptr_eq(
            &merged,
            &index.candidate_ops_with_calls(&key)
        ));

        // With no call in the function the candidates are the answer.
        let no_calls = SpaceOpIndex::build(
            &blocks[..1]
                .iter()
                .map(|block| {
                    let mut block = block.clone();
                    block.ops.remove(0);
                    block
                })
                .collect::<Vec<_>>(),
        );
        assert_eq!(&*no_calls.candidate_ops_with_calls(&key), &[(0, 0)]);
    }

    /// The candidates of `key` read off the ops themselves: an op is one when
    /// a varnode of it lies in a bucket of the key, or is too wide to bucket,
    /// or, for a key the buckets cannot bound, is in the key's space at all.
    fn candidates_by_scan(
        blocks: &[crate::pcode::PcodeBasicBlock],
        key: &VarnodeKey,
    ) -> Vec<(usize, usize)> {
        let key_span = (!key.is_constant)
            .then(|| SpaceOpIndex::bucket_span(key.offset, key.size))
            .flatten();
        let mut found = Vec::new();
        for (block_idx, block) in blocks.iter().enumerate() {
            for (op_idx, op) in block.ops.iter().enumerate() {
                let is_candidate = op.output.iter().chain(op.inputs.iter()).any(|vn| {
                    if vn.space_id != key.space_id {
                        return false;
                    }
                    let Some((low, high)) = key_span else {
                        return true;
                    };
                    if vn.is_constant {
                        return false;
                    }
                    match SpaceOpIndex::bucket_span(vn.offset, vn.size) {
                        Some((vn_low, vn_high)) => vn_low <= high && low <= vn_high,
                        None => true,
                    }
                });
                if is_candidate {
                    found.push((block_idx, op_idx));
                }
            }
        }
        found
    }

    /// Blocks over registers of one to thirty-two bytes at offsets that share
    /// buckets, temporaries, constants, calls, and sometimes a varnode too
    /// wide to bucket; with them the keys worth asking about.
    fn generated_bucket_blocks(
        rng: &mut Rng,
    ) -> (Vec<crate::pcode::PcodeBasicBlock>, Vec<VarnodeKey>) {
        const SIZES: [u32; 7] = [1, 2, 4, 8, 10, 16, 32];
        const OFFSETS: [u64; 8] = [0, 4, 6, 8, 12, 16, 24, 0x100];
        let too_wide = |space: bool| Varnode {
            size: 600,
            ..if space { reg(0, 1) } else { varnode(0) }
        };
        let has_wide = rng.below(3) == 0;
        let storage = |rng: &mut Rng| -> Varnode {
            match rng.below(12) {
                0 => constant(rng.below(4) as i64),
                1 | 2 => Varnode {
                    size: SIZES[rng.below(SIZES.len())],
                    ..varnode(OFFSETS[rng.below(OFFSETS.len())])
                },
                3 if has_wide => too_wide(rng.below(2) == 0),
                _ => reg(
                    OFFSETS[rng.below(OFFSETS.len())],
                    SIZES[rng.below(SIZES.len())],
                ),
            }
        };
        let mut seq = 0;
        let mut keys = Vec::new();
        let blocks: Vec<_> = (0..1 + rng.below(4))
            .map(|block_idx| {
                let ops = (0..1 + rng.below(12))
                    .map(|_| {
                        seq += 1;
                        if rng.below(9) == 0 {
                            return op(seq, PcodeOpcode::Call, None, vec![constant(0x5000)]);
                        }
                        let output = storage(rng);
                        let inputs: Vec<Varnode> =
                            (0..1 + rng.below(2)).map(|_| storage(rng)).collect();
                        keys.extend(inputs.iter().map(VarnodeKey::from));
                        if output.is_constant {
                            return op(seq, PcodeOpcode::Store, None, inputs);
                        }
                        keys.push(VarnodeKey::from(&output));
                        op(seq, PcodeOpcode::IntAdd, Some(output), inputs)
                    })
                    .collect();
                block_at(0x1000 * (block_idx as u64 + 1), block_idx as u32, ops)
            })
            .collect();
        // Keys no op names: other widths at offsets in use, and one of each
        // kind the buckets cannot bound.
        for _ in 0..4 {
            keys.push(VarnodeKey::from(&reg(
                OFFSETS[rng.below(OFFSETS.len())],
                SIZES[rng.below(SIZES.len())],
            )));
        }
        keys.push(VarnodeKey::from(&too_wide(true)));
        keys.push(VarnodeKey::from(&constant(1)));
        (blocks, keys)
    }

    /// A key that several stored lists apply to gets their merge, the ops a
    /// scan of the function finds, and the same list at its next question.
    #[test]
    fn a_key_over_several_lists_gets_one_merged_list_that_matches_a_scan() {
        let mut rng = Rng(0x5eed_0b0c_4e75);
        let (mut stored, mut merged, mut shared_ops, mut with_wide) =
            (0usize, 0usize, 0usize, 0usize);
        let (mut with_calls, mut merged_without_calls) = (0usize, 0usize);
        for _ in 0..400 {
            let (blocks, keys) = generated_bucket_blocks(&mut rng);
            let index = SpaceOpIndex::build(&blocks);
            for key in &keys {
                let by_scan = candidates_by_scan(&blocks, key);
                let first = index.candidate_ops(key);
                assert_eq!(&*first, &by_scan[..], "{key:?} in {blocks:#?}");
                let again = index.candidate_ops(key);
                assert_eq!(&*again, &by_scan[..], "{key:?}, asked again");
                match (&first, &again) {
                    (CandidateOps::Stored(_), CandidateOps::Stored(_)) => stored += 1,
                    (CandidateOps::Merged(first), CandidateOps::Merged(again)) => {
                        assert!(
                            std::rc::Rc::ptr_eq(first, again),
                            "{key:?} was merged twice"
                        );
                        merged += 1;
                        let lists: Vec<_> = index.candidate_lists(key).collect();
                        let listed: usize = lists.iter().map(|list| list.len()).sum();
                        shared_ops += usize::from(listed > by_scan.len());
                        with_wide += usize::from(index.wide.contains_key(&key.space_id));
                    }
                    other => panic!("{key:?} changed kind between questions: {other:?}"),
                }
                // The calls join either kind of answer.
                let mut expected = by_scan.clone();
                expected.extend_from_slice(&index.call_ops);
                expected.sort_unstable();
                expected.dedup();
                let joined = index.candidate_ops_with_calls(key);
                assert_eq!(&*joined, &expected[..], "{key:?} with the calls");
                with_calls += usize::from(expected.len() > by_scan.len());
                if let (CandidateOps::Merged(kept), true) = (&first, index.call_ops.is_empty()) {
                    // No call to join: the kept list is the answer, not a copy.
                    assert!(std::rc::Rc::ptr_eq(kept, &joined), "{key:?} was copied");
                    merged_without_calls += 1;
                }
            }
            let kept = index.merged.borrow();
            assert_eq!(
                kept.pairs,
                kept.by_key.values().map(|list| list.len()).sum::<usize>()
            );
        }
        assert!(stored >= 3_700, "keys inside one bucket: {stored}");
        assert!(merged >= 4_400, "keys over several lists: {merged}");
        assert!(
            shared_ops >= 4_000,
            "merges that dropped a repeat: {shared_ops}"
        );
        assert!(
            with_wide >= 1_500,
            "merges with an unbucketed list: {with_wide}"
        );
        assert!(with_calls >= 6_000, "keys the calls added to: {with_calls}");
        assert!(
            merged_without_calls >= 650,
            "merged keys of a function without calls: {merged_without_calls}"
        );
    }

    /// Past the limit a merged list is still the answer; it is not kept.
    #[test]
    fn merged_candidate_lists_are_kept_up_to_their_limit() {
        // Two sixteen-byte registers, each in two buckets, read by two ops each.
        let (xmm0, xmm1) = (reg(0x100, 16), reg(0x200, 16));
        let copy = |seq, vn: &Varnode| {
            op(
                seq,
                PcodeOpcode::Copy,
                Some(varnode(0x40)),
                vec![vn.clone()],
            )
        };
        let blocks = vec![block_at(
            0x1000,
            0,
            vec![
                copy(0, &xmm0),
                copy(1, &xmm1),
                copy(2, &xmm0),
                copy(3, &xmm1),
            ],
        )];
        let (key0, key1) = (VarnodeKey::from(&xmm0), VarnodeKey::from(&xmm1));

        let index = SpaceOpIndex::build(&blocks);
        let limit = 2;
        let first = index.candidate_ops_keeping(&key0, limit);
        assert_eq!(&*first, &[(0, 0), (0, 2)]);
        assert_eq!(index.merged.borrow().pairs, 2);
        // The second key's list would pass the limit: merged, not kept.
        let over = index.candidate_ops_keeping(&key1, limit);
        assert_eq!(&*over, &[(0, 1), (0, 3)]);
        let over_again = index.candidate_ops_keeping(&key1, limit);
        assert_eq!(&*over_again, &[(0, 1), (0, 3)]);
        match (&over, &over_again) {
            (CandidateOps::Merged(over), CandidateOps::Merged(again)) => {
                assert!(!std::rc::Rc::ptr_eq(over, again));
            }
            other => panic!("a key over two buckets is merged: {other:?}"),
        }
        let kept = index.merged.borrow();
        assert_eq!((kept.pairs, kept.by_key.len()), (2, 1));
        assert!(kept.by_key.contains_key(&key0));
        drop(kept);
        // The key kept before the limit is still served from what was kept.
        match (&first, &index.candidate_ops_keeping(&key0, limit)) {
            (CandidateOps::Merged(first), CandidateOps::Merged(again)) => {
                assert!(std::rc::Rc::ptr_eq(first, again));
            }
            other => panic!("a kept key is served as kept: {other:?}"),
        }

        // With room for both, both are kept.
        let roomy = SpaceOpIndex::build(&blocks);
        roomy.candidate_ops_keeping(&key0, 4);
        roomy.candidate_ops_keeping(&key1, 4);
        assert_eq!(roomy.merged.borrow().pairs, 4);
        assert_eq!(roomy.merged.borrow().by_key.len(), 2);
    }
}
