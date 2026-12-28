//! Facts derived from the p-code alone when a [`PreviewBuilder`] is
//! constructed, and never written afterwards (BA-01).
//!
//! [`PreviewBuilder`](super::PreviewBuilder) holds these behind an `Rc` with no
//! mutable access, so trial forks share one copy and a later write does not
//! compile. Facts that lowering or structuring extends (virtual block keys, the
//! working CFG, caches) stay on the builder.

use super::materialize::SpaceOpIndex;
use super::{DefSite, HashMap, VarnodeKey};
use fission_pcode_ir::space::PcodeSpaceNumbering;

#[derive(Debug)]
pub(crate) struct AnalysisContext<'a> {
    /// Space numbering derived once from `pcode` for branch-target address
    /// classification (legacy versus Rust-Sleigh).
    pub(crate) pcode_space_numbering: PcodeSpaceNumbering,
    /// Ops touching each address space, derived once from `pcode`.
    pub(in crate::midend::builder) space_op_index: std::rc::Rc<SpaceOpIndex>,
    /// The last definition of each varnode in block order.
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
    pub(crate) block_defs: Vec<HashMap<VarnodeKey, Vec<usize>>>,
    pub(crate) address_to_index: HashMap<u64, usize>,
    pub(crate) layout_fallthrough: Vec<Option<usize>>,
    /// Original lifted CFG used by Heritage/SSA. Structuring may prune
    /// irreducible edges from the builder's `successors`/`predecessors`, but
    /// must not alter the semantic data-flow graph.
    pub(crate) heritage_successors: Vec<Vec<usize>>,
    pub(crate) heritage_predecessors: Vec<Vec<usize>>,
    /// Immediate dominators of the heritage CFG, as scalar SSA computed them
    /// to place its phis: `None` for the entry block and for a block the
    /// entry cannot reach. The builder's `dom_tree` follows the structuring
    /// CFG, which has irreducible edges removed and so can call a block a
    /// dominator that the lifted program can go around.
    pub(crate) heritage_idom: Vec<Option<usize>>,
}

#[cfg(test)]
mod tests {
    use crate::midend::builder::PreviewBuilder;
    use crate::midend::builder::materialize::test_support::test_options;
    use crate::{PcodeBasicBlock, PcodeFunction};

    #[test]
    fn forks_share_the_analysis_facts() {
        let pcode = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: Vec::new(),
                ops: Vec::new(),
            }],
        };
        let options = test_options();
        let builder = PreviewBuilder::new_with_binary(&pcode, &options, None, None);
        let fork = builder.clone();
        assert!(std::rc::Rc::ptr_eq(&builder.analysis, &fork.analysis));
    }
}
