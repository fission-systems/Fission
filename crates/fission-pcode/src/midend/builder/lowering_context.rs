//! Active expression-lowering trace state, placement tracking, and recursion
//! / work-budget guards (BA-01).

use super::{LoweringSite, PreviewBuilder};

/// Token returned by [`LoweringContext::begin_trace`] so trace scopes cannot
/// accidentally forget whether they created the active trace.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TraceToken(bool);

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

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend) fn with_lowering_trace<T>(
        &mut self,
        reset_work: bool,
        f: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let token = self.lowering.begin_trace(reset_work);
        let result = f(self);
        self.lowering.end_trace(token);
        result
    }

    pub(in crate::midend) fn with_lowering_site<T>(
        &mut self,
        site: LoweringSite,
        f: impl FnOnce(&mut Self) -> T,
    ) -> T {
        fission_core::work_budget::charge(fission_core::work_budget::WorkStage::NirBuild, 1);
        let prev = self.current_lowering_site;
        let prev_placement = self.lowering.enter_site(site, self.join_web.pin.is_some());
        self.current_lowering_site = Some(site);
        let result = f(self);
        self.current_lowering_site = prev;
        self.lowering.exit_site(prev_placement);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
