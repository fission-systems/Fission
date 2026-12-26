//! Shared label / sentinel strings used across structuring and print surfaces.
//!
//! Substrate-level constants (ADR 0008): owners must not invent divergent copies.

/// Switch-case fallthrough edge marker. Structuring emits `Goto` to this label;
/// the printer renders it as a fallthrough comment rather than a real jump.
pub const SWITCH_FALLTHROUGH_SENTINEL: &str = "__fallthrough";

/// Call target printed for a declared argument whose value the builder could
/// not name -- typically a merge of several writes it has no variable for:
/// visibly unrecovered, never a guess such as the register's entry value, and
/// never dropped together with the declared arguments after it.
///
/// It marks a value, not a call: no instruction calls it, so the printer does
/// not count it as a call when it maps a line to the call that line prints.
pub const UNRECOVERED_ARGUMENT: &str = "__fission_unrecovered_arg";

/// What [`UNRECOVERED_ARGUMENT`] prints as. The internal name keeps the
/// reserved `__fission_` prefix so it can never meet a program symbol inside
/// the tree; the output spells the placeholder for a reader instead.
pub const UNRECOVERED_ARGUMENT_SURFACE: &str = "UNRECOVERED_ARG";

/// Call target printed for a value the builder could not rebuild: a read
/// of bytes that several writes make up and that it has no expression for.
/// Visibly unrecovered, never one of the writes standing for the whole.
pub const UNRECOVERED_VALUE: &str = "__fission_unrecovered_value";

/// Call target for byte ranges joined into a value wider than any integer
/// type; the arguments are ordered from the most significant range down.
pub const CONCATENATION: &str = "__fission_concat";

/// What a call target that marks a value prints as, or `None` for any other
/// target. No instruction calls a marker.
pub fn value_marker_surface(target: &str) -> Option<&'static str> {
    match target {
        UNRECOVERED_ARGUMENT => Some(UNRECOVERED_ARGUMENT_SURFACE),
        UNRECOVERED_VALUE => Some("UNRECOVERED_VALUE"),
        CONCATENATION => Some("CONCAT"),
        _ => None,
    }
}

/// Call target for an indirect call whose callee the builder could not
/// resolve: `args[0]` is the callee pointer, the rest are the arguments.
pub const OPAQUE_INDIRECT_CALL: &str = "__fission_callind_opaque";

/// Call target for an indirect jump (`BRANCHIND`) whose target was not
/// resolved: `args[0]` is the target address. Under `return` it is a tail
/// jump; as a bare statement the jump does not provably leave the function.
pub const INDIRECT_JUMP: &str = "__fission_branchind";

/// Call target for an unresolved dispatcher-shaped indirect jump: `args[0]`
/// is the target address, as for [`INDIRECT_JUMP`].
pub const DISPATCHER_INDIRECT_JUMP: &str = "__fission_dispatcher_indirect";

/// Whether `target` names a transfer through the pointer in its first
/// argument rather than a function. The output prints such a call as a call
/// through that pointer and never declares the internal name.
pub fn is_transfer_through_pointer(target: &str) -> bool {
    matches!(
        target,
        OPAQUE_INDIRECT_CALL | INDIRECT_JUMP | DISPATCHER_INDIRECT_JUMP
    )
}

/// Whether `target` is an indirect jump rather than an indirect call.
pub fn is_indirect_jump(target: &str) -> bool {
    matches!(target, INDIRECT_JUMP | DISPATCHER_INDIRECT_JUMP)
}
