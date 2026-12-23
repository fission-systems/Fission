//! The symbol a direct call or jump target address resolves to.
//!
//! Shared by the CFG pre-passes and the builder's call/terminator lowering, so
//! neither depends on the other's internals.

use fission_midend_core::ir::PreviewTypeContext;
/// The symbol the loader, relocation or IAT tables name for `address`, or
/// `None` when nothing names it or the address is ambiguous.
pub fn resolve_call_target_address(
    address: u64,
    type_context: Option<&PreviewTypeContext>,
) -> Option<String> {
    let context = type_context?;
    if context.ambiguous_call_targets.contains(&address) {
        return None;
    }
    context
        .call_target_refs
        .get(&address)
        .or_else(|| context.iat_target_refs.get(&address))
        .map(|target| target.symbol.clone())
        .or_else(|| context.call_targets.get(&address).cloned())
}
