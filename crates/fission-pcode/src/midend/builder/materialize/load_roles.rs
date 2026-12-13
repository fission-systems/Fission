use super::*;
use crate::midend::builder::dynamic_guards::GuardedSkips;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder) fn collect_var_names_in_expr(
        expr: &PreHirExpr,
        vars: &mut HashSet<String>,
    ) {
        match expr {
            PreHirExpr::Var(name) | PreHirExpr::AddressOfLocal(name) => {
                vars.insert(name.clone());
            }
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. } => {
                Self::collect_var_names_in_expr(expr, vars);
            }
            PreHirExpr::Binary { lhs, rhs, .. } => {
                Self::collect_var_names_in_expr(lhs, vars);
                Self::collect_var_names_in_expr(rhs, vars);
            }
            PreHirExpr::Call { args, .. } => {
                for arg in args {
                    Self::collect_var_names_in_expr(arg, vars);
                }
            }
            PreHirExpr::Index { base, index, .. } => {
                Self::collect_var_names_in_expr(base, vars);
                Self::collect_var_names_in_expr(index, vars);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                Self::collect_var_names_in_expr(cond, vars);
                Self::collect_var_names_in_expr(then_expr, vars);
                Self::collect_var_names_in_expr(else_expr, vars);
            }
            PreHirExpr::Const(_, _) | PreHirExpr::AddressOfGlobal(_) => {}
        }
    }

    fn rhs_is_load_derived_value(&self, expr: &PreHirExpr, by_name: bool) -> bool {
        match expr {
            PreHirExpr::Load { .. } => true,
            PreHirExpr::Var(name) => by_name && self.load_value_bindings.contains(name),
            PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
                self.rhs_is_load_derived_value(expr, by_name)
            }
            PreHirExpr::Binary { lhs, rhs, .. } => {
                self.rhs_is_load_derived_value(lhs, by_name)
                    || self.rhs_is_load_derived_value(rhs, by_name)
            }
            PreHirExpr::Call { args, .. } => args
                .iter()
                .any(|arg| self.rhs_is_load_derived_value(arg, by_name)),
            PreHirExpr::PtrOffset { base, .. }
            | PreHirExpr::FieldAccess { base, .. }
            | PreHirExpr::AggregateCopy { src: base, .. } => {
                self.rhs_is_load_derived_value(base, by_name)
            }
            PreHirExpr::Index { base, index, .. } => {
                self.rhs_is_load_derived_value(base, by_name)
                    || self.rhs_is_load_derived_value(index, by_name)
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                self.rhs_is_load_derived_value(cond, by_name)
                    || self.rhs_is_load_derived_value(then_expr, by_name)
                    || self.rhs_is_load_derived_value(else_expr, by_name)
            }
            PreHirExpr::Const(_, _)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_) => false,
        }
    }

    pub(super) fn record_load_value_roles(&mut self, lhs_name: &str, rhs: &PreHirExpr) {
        fn visit(this: &mut PreviewBuilder<'_>, expr: &PreHirExpr) {
            match expr {
                PreHirExpr::Load { ptr, .. } => {
                    let mut ptr_vars = HashSet::default();
                    PreviewBuilder::collect_var_names_in_expr(ptr, &mut ptr_vars);
                    this.load_address_bindings.extend(ptr_vars);
                    visit(this, ptr);
                }
                PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => visit(this, expr),
                PreHirExpr::Binary { lhs, rhs, .. } => {
                    visit(this, lhs);
                    visit(this, rhs);
                }
                PreHirExpr::Call { args, .. } => {
                    for arg in args {
                        visit(this, arg);
                    }
                }
                PreHirExpr::PtrOffset { base, .. }
                | PreHirExpr::FieldAccess { base, .. }
                | PreHirExpr::AggregateCopy { src: base, .. } => visit(this, base),
                PreHirExpr::Index { base, index, .. } => {
                    visit(this, base);
                    visit(this, index);
                }
                PreHirExpr::Select {
                    cond,
                    then_expr,
                    else_expr,
                    ..
                } => {
                    visit(this, cond);
                    visit(this, then_expr);
                    visit(this, else_expr);
                }
                PreHirExpr::Var(_)
                | PreHirExpr::Const(_, _)
                | PreHirExpr::AddressOfGlobal(_)
                | PreHirExpr::AddressOfLocal(_) => {}
            }
        }

        let is_load_derived = self.rhs_is_load_derived_value(rhs, true);
        visit(self, rhs);
        if is_load_derived {
            self.load_value_bindings.insert(lhs_name.to_string());
        }
    }

    /// Record the load role of the definition at `site`, once its right-hand
    /// side is lowered: whether it is load-derived is decided per definition
    /// (see `rhs_is_load_derived_by_definition`).
    pub(super) fn record_load_derived_definition(
        &mut self,
        site: Option<(usize, usize)>,
        rhs: &PreHirExpr,
    ) {
        let Some(site) = site.and_then(Self::ssa_op_site) else {
            return;
        };
        let derived = self.rhs_is_load_derived_by_definition(site, rhs);
        self.load_role_evaluated_defs.insert(site);
        if derived {
            self.load_derived_defs.insert(site);
        }
    }

    fn ssa_op_site((block, op): (usize, usize)) -> Option<SsaOpSite> {
        Some(SsaOpSite {
            block: u32::try_from(block).ok()?,
            op: u32::try_from(op).ok()?,
        })
    }

    /// Whether the lowered `rhs` of the operation at `site` is load-derived,
    /// decided on the *definitions* it reads, not on the names it spells.
    ///
    /// Two definitions of one register can share a variable name on purpose
    /// (join-web and partial-register naming), so "this name once held a
    /// loaded value" says nothing about the definition a given read
    /// resolves to: a movt's `rd & 0xffff` reads the movw just above it, yet
    /// shares `rd` with the preheader's load. A `Load` in the expression
    /// itself still counts. A read the SSA facts cannot resolve falls back to
    /// the name check, which is the refusing direction.
    fn rhs_is_load_derived_by_definition(&self, site: SsaOpSite, rhs: &PreHirExpr) -> bool {
        if self.rhs_is_load_derived_value(rhs, false) {
            return true;
        }
        let mut visited = HashSet::default();
        let mut skips = GuardedSkips::new(self.pcode);
        match self.definition_inputs_load_derived(site, &mut visited, &mut skips) {
            Some(derived) => derived,
            None => self.rhs_is_load_derived_value(rhs, true),
        }
    }

    /// `Some(true/false)` when every non-constant input of the operation
    /// resolves to SSA values; `None` when one does not.
    fn definition_inputs_load_derived(
        &self,
        site: SsaOpSite,
        visited: &mut HashSet<SsaValueId>,
        skips: &mut GuardedSkips<'_>,
    ) -> Option<bool> {
        let op = self
            .pcode
            .blocks
            .get(site.block as usize)?
            .ops
            .get(site.op as usize)?;
        let mut derived = false;
        for (input_idx, input) in op.inputs.iter().enumerate() {
            if !self.scalar_ssa.address_spaces.contains_key(&input.space_id) {
                continue;
            }
            let pieces = self.scalar_ssa.operation_inputs.get(&SsaUseSite {
                block: site.block,
                op: site.op,
                input: u32::try_from(input_idx).ok()?,
            })?;
            for piece in pieces {
                derived |= self.ssa_value_load_derived(piece.value, site, visited, skips);
            }
        }
        Some(derived)
    }

    /// A value written behind a same-block skip (a Thumb IT or cmov guarded
    /// write) holds at `use_site` on one path only: the other path brings the
    /// earlier value, which this walk does not see. It counts as load-derived,
    /// the refusing direction.
    ///
    /// Otherwise, a definition that went through the role check is as recorded. One that
    /// did not (inlined into its readers, or not lowered yet) is a load-derived
    /// value if it is a `Load`, and otherwise contributes what its own inputs
    /// contribute.
    fn ssa_value_load_derived(
        &self,
        id: SsaValueId,
        use_site: SsaOpSite,
        visited: &mut HashSet<SsaValueId>,
        skips: &mut GuardedSkips<'_>,
    ) -> bool {
        let Some(value) = self.scalar_ssa.value(id) else {
            return false;
        };
        // Depends on `use_site`, so it comes before the visited check.
        if skips.reaches_use_on_one_path_only(value, use_site) {
            return true;
        }
        if !visited.insert(id) {
            return false;
        }
        match value.definition {
            SsaValueDefinition::Input => false,
            SsaValueDefinition::Phi { block } => self
                .scalar_ssa
                .phis
                .get(&block)
                .and_then(|phis| phis.iter().find(|phi| phi.output == id))
                .is_some_and(|phi| {
                    phi.operands.iter().any(|operand| {
                        // The operand is read at its predecessor's exit.
                        let exit = SsaOpSite {
                            block: operand.predecessor,
                            op: self
                                .pcode
                                .blocks
                                .get(operand.predecessor as usize)
                                .map_or(0, |block| block.ops.len() as u32),
                        };
                        self.ssa_value_load_derived(operand.value, exit, visited, skips)
                    })
                }),
            SsaValueDefinition::Operation(site) => {
                if self.load_derived_defs.contains(&site) {
                    true
                } else if self.load_role_evaluated_defs.contains(&site) {
                    false
                } else if self
                    .pcode
                    .blocks
                    .get(site.block as usize)
                    .and_then(|block| block.ops.get(site.op as usize))
                    .is_none_or(|op| op.opcode == PcodeOpcode::Load)
                {
                    // Not seen by the role check (SSA-emitted, inlined, not
                    // lowered yet, or lowered in a fork): a load is a load.
                    true
                } else {
                    self.definition_inputs_load_derived(site, visited, skips)
                        .unwrap_or(false)
                }
            }
        }
    }

    /// A name that is read as a load address must not be repurposed for an
    /// unrelated loaded integer. The name decides the candidate set, as it
    /// always has. Within it, a definition is let through only when the SSA
    /// facts show the role check has nothing to protect:
    ///
    /// - the definition's own value is read as a load address (directly or
    ///   through the phi it feeds), so the pointer role is *its* role, not a
    ///   borrowed name's; and
    /// - nothing it reads is load-derived, judged on definitions
    ///   (`rhs_is_load_derived_by_definition`), so it is no loaded integer
    ///   taking a pointer's name.
    ///
    /// A loop latch's `movt` (`rd & 0xffff` over the movw just above it) is
    /// such a definition: the loop header reads it as an address through a
    /// phi, and the preheader's load that shares its name is not an input.
    /// Anything the SSA facts cannot resolve keeps the name-based verdict.
    ///
    /// `site` is the definition's (block, op) position; with no known position
    /// there is no exemption.
    pub(in crate::midend) fn materialized_lhs_conflicts_with_load_address_role(
        &self,
        lhs_name: &str,
        rhs: &PreHirExpr,
        site: Option<(usize, usize)>,
    ) -> bool {
        self.load_address_bindings.contains(lhs_name)
            && self.rhs_is_load_derived_value(rhs, true)
            && !matches!(expr_type(rhs), NirType::Ptr(_))
            && !site
                .and_then(Self::ssa_op_site)
                .is_some_and(|site| self.definition_is_address_role_without_load_input(site, rhs))
    }

    fn definition_is_address_role_without_load_input(
        &self,
        site: SsaOpSite,
        rhs: &PreHirExpr,
    ) -> bool {
        if self.rhs_is_load_derived_value(rhs, false) {
            return false;
        }
        let mut visited = HashSet::default();
        let mut skips = GuardedSkips::new(self.pcode);
        if self.definition_inputs_load_derived(site, &mut visited, &mut skips) != Some(false) {
            return false;
        }
        let Some([piece]) = self
            .scalar_ssa
            .operation_outputs
            .get(&site)
            .map(Vec::as_slice)
        else {
            return false;
        };
        piece.byte_offset == 0 && self.load_address_values().contains(&piece.value)
    }

    fn load_address_values(&self) -> &HashSet<SsaValueId> {
        self.load_address_values.get_or_init(|| {
            let mut values = HashSet::default();
            for (block_idx, block) in self.pcode.blocks.iter().enumerate() {
                for (op_idx, op) in block.ops.iter().enumerate() {
                    if op.opcode != PcodeOpcode::Load {
                        continue;
                    }
                    let (Ok(block), Ok(op), Ok(input)) = (
                        u32::try_from(block_idx),
                        u32::try_from(op_idx),
                        u32::try_from(1usize),
                    ) else {
                        continue;
                    };
                    // Only a whole, single-piece address is read as that value.
                    if let Some([piece]) = self
                        .scalar_ssa
                        .operation_inputs
                        .get(&SsaUseSite { block, op, input })
                        .map(Vec::as_slice)
                        && piece.byte_offset == 0
                    {
                        values.insert(piece.value);
                    }
                }
            }
            let mut work: Vec<SsaValueId> = values.iter().copied().collect();
            while let Some(value) = work.pop() {
                let Some(SsaValueDefinition::Phi { block }) =
                    self.scalar_ssa.value(value).map(|v| v.definition)
                else {
                    continue;
                };
                let Some(phi) = self
                    .scalar_ssa
                    .phis
                    .get(&block)
                    .and_then(|phis| phis.iter().find(|phi| phi.output == value))
                else {
                    continue;
                };
                for operand in &phi.operands {
                    if values.insert(operand.value) {
                        work.push(operand.value);
                    }
                }
            }
            values
        })
    }
}
