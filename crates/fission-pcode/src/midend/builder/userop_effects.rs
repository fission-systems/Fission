use super::*;

impl PreviewBuilder<'_> {
    /// Whether `op` may overwrite the registers a call may overwrite, and so
    /// ends a scan for the value a `ret` hands back: every call, and every
    /// user operation that is not classed (`options.userop_classes`).
    ///
    /// What a call is passed is found as if nothing were classed
    /// ([`Self::ends_argument_reach`]).
    pub(in crate::midend) fn clobbers_call_registers(&self, op: &PcodeOp) -> bool {
        fission_pcode_ir::clobbers_call_registers(op, &self.options.userop_classes)
    }

    /// Whether `op` is a classed user operation of either class: it keeps
    /// every register but its output and control always continues. It stays a
    /// `CALLOTHER`, so every analysis that does not ask for this still takes
    /// it for a call.
    pub(in crate::midend) fn is_classed_userop(&self, op: &PcodeOp) -> bool {
        fission_pcode_ir::userop_class(op, &self.options.userop_classes).is_some()
    }

    /// Whether `op` is a user operation that may touch memory or order
    /// accesses, so a memory barrier is one for it.
    pub(in crate::midend) fn is_ordered_userop(&self, op: &PcodeOp) -> bool {
        fission_pcode_ir::is_ordered_userop(op, &self.options.userop_classes)
    }
}
