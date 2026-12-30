//! A function that returns in two registers does so at every `return`.
//!
//! The registers are read at the `ret` instructions, while a body has more
//! `return`s than these: one for each way into a shared `ret`, one for a tail
//! call. Each has to carry both halves, or the ones without print the first
//! register as the whole result.
use super::super::super::state::PairReturns;
use super::*;

impl<'a> PreviewBuilder<'a> {
    /// Whether every `return` of this function has to carry two registers.
    pub(super) fn returns_a_pair(&self) -> bool {
        match self.pair_returns {
            PairReturns::Yes | PairReturns::Incomplete => true,
            PairReturns::No => false,
            PairReturns::Undecided => {
                self.return_pair_layout()
                    .is_some_and(|(_, _, part_bytes, _)| {
                        !self.declared_return_is_no_pair(part_bytes)
                    })
                    && self.function_returns_consistent_pair()
            }
        }
    }

    /// Settle that before anything is lowered: which bytes a `ret` reads
    /// follows from it.
    pub(in crate::midend::builder) fn decide_pair_returns(&mut self) {
        self.pair_returns = match self.returns_a_pair() {
            true => PairReturns::Yes,
            false => PairReturns::No,
        };
    }

    /// Whether the caller reads `register`, or part of it, as the second half
    /// of the result.
    pub(in crate::midend::builder) fn is_in_second_return_half(&self, register: &Varnode) -> bool {
        self.pair_returns == PairReturns::Yes
            && self
                .return_pair_layout()
                .is_some_and(|(_, second, part_bytes, _)| {
                    let (offset, size) = (register.offset, register.size);
                    Self::varnode_ranges_overlap(offset, size, second, part_bytes)
                })
    }

    /// Lower the body, and once more with one-register returns if some
    /// `return` came out without its second half.
    pub(in crate::midend::builder) fn lower_body_with_uniform_returns(
        &mut self,
    ) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
        use fission_midend_core::wave_stats;
        if !self.returns_a_pair()
            || self.options.calling_convention != CallingConvention::SystemVAmd64
        {
            return self.lower_body_keeping_call_argument_promises();
        }
        let checkpoint = self.resume_point();
        let waves = wave_stats::snapshot_normalize_wave_stats();
        let body = self.lower_body_keeping_call_argument_promises()?;
        if self.pair_returns == PairReturns::Yes && self.returns_only_pairs(&body) {
            return Ok(body);
        }
        *self = checkpoint;
        wave_stats::set_normalize_wave_stats(waves);
        self.pair_returns = PairReturns::No;
        self.lower_body_keeping_call_argument_promises()
    }

    /// Whether no `return` in `body` has the value of one register. A bare one
    /// stands behind a call that does not return.
    fn returns_only_pairs(&self, body: &[PreHirStmt]) -> bool {
        body.iter().all(|stmt| match stmt {
            PreHirStmt::Return(Some(value), _) => {
                let bits = match expr_type(value) {
                    NirType::Int { bits, .. } => Some(bits),
                    _ => None,
                };
                bits == self.return_pair_layout().map(|(_, _, _, bits)| bits)
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => self.returns_only_pairs(body),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => self.returns_only_pairs(then_body) && self.returns_only_pairs(else_body),
            PreHirStmt::Switch { cases, default, .. } => {
                cases.iter().all(|case| self.returns_only_pairs(&case.body))
                    && self.returns_only_pairs(default)
            }
            _ => true,
        })
    }

    /// Whether some path leaves the function other than by its own `ret` or a
    /// call that does not come back: a jump into another function, one to
    /// nobody knows where, or code that runs on past the end.
    pub(super) fn hands_its_return_to_another_function(&self) -> bool {
        self.pcode.blocks.iter().enumerate().any(|(idx, block)| {
            let Some(term_idx) = self.block_terminator_index(block) else {
                return block.successors.is_empty()
                    && !block.ops.last().is_some_and(|last| {
                        matches!(
                            last.opcode,
                            PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
                        )
                    });
            };
            let op = &block.ops[term_idx];
            match op.opcode {
                PcodeOpcode::Return => false,
                PcodeOpcode::CBranch => {
                    block.successors.len() < 2
                        && op.inputs.first().is_none_or(|target| {
                            let known = &self.address_to_index;
                            resolve_branch_target_index(self.pcode, known, idx, op, target)
                                .is_none()
                        })
                }
                _ => block.successors.is_empty(),
            }
        })
    }

    /// The value of `half`, a whole return register, at the `return` at
    /// `term_idx`, or `None` where its bytes cannot be put together.
    pub(super) fn lower_return_half(
        &mut self,
        block_idx: usize,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
        half: &Varnode,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        let last = second_return_half::last_write(&block.ops[..term_idx], half)
            .and_then(|at| Some((at, block.ops[at].output.clone()?)))
            .filter(|(_, output)| !Self::varnode_covers(output, half));
        // `mov rax, rdi; mov al, cl` keeps seven bytes of `rdi`.
        let is_first = self
            .return_pair_layout()
            .is_some_and(|(first, ..)| first == half.offset);
        if let Some((at, output)) = &last
            && is_first
        {
            return self
                .lower_local_primary_return_value(block_idx, block, term_idx, *at, output)
                .map(Some);
        }
        let site = LoweringSite {
            block_idx,
            op_idx: term_idx,
        };
        self.with_lowering_site(site, |this| {
            let visiting = &mut HashSet::default();
            match last {
                Some(_) => this.try_lower_spliced_partial_register(half, visiting),
                None => this.lower_wrapped_varnode(half, visiting).map(Some),
            }
        })
    }

    /// The pair the way from `pred_idx` into the shared `return` gives back,
    /// when that block only moves the halves into place; it stays shared
    /// otherwise.
    pub(super) fn lower_return_pair_for_predecessor(
        &mut self,
        pred_idx: usize,
        return_block: &crate::pcode::PcodeBasicBlock,
        return_term_idx: usize,
    ) -> Option<PreHirExpr> {
        let (_, _, part_bytes, pair_bits) = self.return_pair_layout()?;
        let ((_, low), (_, high)) =
            self.return_pair_def_after_barrier(return_block, return_term_idx)?;
        let moves = &return_block.ops[..return_term_idx];
        let sources = [
            second_return_half::moved_from(moves, &low)?,
            second_return_half::moved_from(moves, &high)?,
        ];
        let pred_pcode_idx = self.pcode_block_idx(pred_idx);
        let pred = self.pcode.blocks.get(pred_pcode_idx)?;
        let site = LoweringSite {
            block_idx: pred_pcode_idx,
            op_idx: self.block_terminator_index(pred).unwrap_or(pred.ops.len()),
        };
        let halves = self.with_lowering_site(site, |this| {
            sources.map(|(source, extensions)| {
                let value = this.lower_wrapped_varnode(&source, &mut HashSet::default());
                // A cast extends by the sign of what it widens, so that is
                // named first.
                let mut width = source.size;
                value.map(|value| {
                    extensions.into_iter().fold(value, |value, (size, signed)| {
                        let widths = [std::mem::replace(&mut width, size), size];
                        widths
                            .into_iter()
                            .fold(value, |value, size| PreHirExpr::Cast {
                                ty: type_from_size(size, signed),
                                expr: Box::new(value),
                            })
                    })
                })
            })
        });
        let [Ok(low), Ok(high)] = halves else {
            return None;
        };
        Some(self.compose_return_pair(low, high, part_bytes, pair_bits))
    }
}
