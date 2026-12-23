//! Where a function's varnodes are defined and how often they are read.

use super::init::{
    call_result_definition_varnodes, call_result_read_as_float, op_is_lifted_return,
};
use super::*;

/// How often each varnode is read.
pub(super) fn count_uses(pcode: &PcodeFunction) -> HashMap<VarnodeKey, usize> {
    let mut use_counts = HashMap::default();
    let ops = pcode.blocks.iter().flat_map(|block| &block.ops);
    for input in ops.flat_map(|op| &op.inputs).filter(|vn| !vn.is_constant) {
        *use_counts.entry(VarnodeKey::from(input)).or_insert(0) += 1;
    }
    use_counts
}

/// Where each varnode is defined, a call's result registers included.
pub(super) struct DefinitionIndex<'a> {
    /// The last definition in block order.
    pub(super) defs: HashMap<VarnodeKey, DefSite<'a>>,
    pub(super) def_sites: HashMap<VarnodeKey, Vec<DefSite<'a>>>,
    pub(super) block_defs: Vec<HashMap<VarnodeKey, Vec<usize>>>,
}

impl DefinitionIndex<'_> {
    pub(super) fn of(pcode: &PcodeFunction, options: &MlilPreviewOptions) -> Self {
        // SLEIGH models a call as a transfer, not a definition: `Call` carries
        // the target and declares no output. Which register holds the result
        // is a fact of the calling convention, and until it is stated here a
        // read of that register after the call resolves to the last definition
        // *before* it.
        //
        // At `-O0` that is wrong in one specific, very common way. Arguments
        // are staged through the return register (`lea RAX, [..]; mov RSI,
        // RAX`), so the definition standing when the call returns is an
        // argument. Measured before this: `stat("/run/initctl", &s) < 0`
        // lowered to `if (__buf < 0)` and `unlink(p) < 0` to `if (__name <
        // 0)`, while an argument-less `getpid() < 0` was right -- there being
        // no earlier definition to find.
        let (primary, float) = call_result_definition_varnodes(pcode, options);
        let mut index = Self {
            defs: HashMap::default(),
            def_sites: HashMap::default(),
            block_defs: vec![HashMap::default(); pcode.blocks.len()],
        };
        for (block_idx, block) in pcode.blocks.iter().enumerate() {
            for (op_idx, op) in block.ops.iter().enumerate() {
                if let Some(output) = &op.output {
                    index.record(output, block_idx, op_idx);
                } else if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                    && !op_is_lifted_return(block, op_idx)
                {
                    let reads_float =
                        call_result_read_as_float(pcode, block_idx, op_idx, &float, &primary);
                    let float = if reads_float { float.as_slice() } else { &[] };
                    for vn in primary.iter().chain(float) {
                        index.record(vn, block_idx, op_idx);
                    }
                }
            }
        }
        index
    }

    fn record(&mut self, vn: &Varnode, block_idx: usize, op_idx: usize) {
        let key = VarnodeKey::from(vn);
        let site = DefSite {
            block_idx,
            op_idx,
            _marker: std::marker::PhantomData,
        };
        let in_block = &mut self.block_defs[block_idx];
        in_block.entry(key.clone()).or_default().push(op_idx);
        self.def_sites.entry(key.clone()).or_default().push(site);
        self.defs.insert(key, site);
    }
}
