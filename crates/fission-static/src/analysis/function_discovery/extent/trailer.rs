//! The code right past an end: whether it is still the function's own.

use fission_sleigh::runtime::DecodedFlowKind;

use super::super::ranges::is_in_executable_ranges;
use super::super::targets::normalize_target;
use super::{Destinations, Walker, Wall};

/// Most instructions and padding steps read past an end.
const TRAILER_LIMIT: usize = 512;

/// What of the exception runtime only a landing pad calls, without the leading
/// underscores a symbol table gives it.
const LANDING_PAD_CALLS: &[&str] = &[
    "Unwind_Resume",
    "Unwind_SjLj_Resume",
    "cxa_begin_catch",
    "cxa_end_catch",
    "cxa_end_cleanup",
    "cxa_call_unexpected",
    "clang_call_terminate",
];

impl Walker<'_> {
    /// Whether the code past `end`, which no path read, is the function's own:
    /// it jumps back into the body, or makes a call only a landing pad makes.
    /// An extent ending before it would be short.
    ///
    /// The code is read straight on up to a return, an indirect jump, a firm
    /// start or bytes that do not decode: past those it is not this function's
    /// to claim. A start a scan inferred does not end the reading, since it may
    /// be where the function's own code goes on.
    pub(super) fn own_code_follows(&self, end: u64) -> bool {
        let mut at = end;
        for _ in 0..TRAILER_LIMIT {
            if matches!(self.wall_at(at), Some(Wall::Firm)) {
                return false;
            }
            if self.is_literal(at) {
                at = at.saturating_add(4);
            } else if let Some(length) = self.padding_length(at, self.isa.nops) {
                at = at.saturating_add(length);
            } else {
                let Some(instruction) = self.decode(at) else {
                    if !self.is_zero(at) {
                        return false;
                    }
                    at = at.saturating_add(1);
                    continue;
                };
                let next = at.saturating_add(u64::from(instruction.length));
                // Zero all through is fill; an instruction may begin with a
                // zero byte.
                if (at..next).all(|at| self.is_zero(at)) {
                    at = next;
                    continue;
                }
                match instruction.flow_kind {
                    DecodedFlowKind::Return => return false,
                    DecodedFlowKind::Call => {
                        let target = instruction.call_target();
                        if target.is_some_and(|target| self.is_landing_pad_call(target)) {
                            return true;
                        }
                    }
                    DecodedFlowKind::Jump | DecodedFlowKind::ConditionalJump => {
                        let conditional = instruction.flow_kind == DecodedFlowKind::ConditionalJump;
                        let Destinations::Known(targets) =
                            self.destinations(&instruction, at, conditional)
                        else {
                            return false;
                        };
                        // A jump to the entry is another function's tail call.
                        if targets.iter().any(|&target| {
                            target != self.entry && self.instructions.contains_key(&target)
                        }) {
                            return true;
                        }
                    }
                    _ => {}
                }
                at = next;
            }
        }
        false
    }

    fn is_landing_pad_call(&self, target: u64) -> bool {
        let target = normalize_target(self.cx.binary, target);
        // Only executable bytes can be a thunk.
        let may_be_thunk = is_in_executable_ranges(target, self.cx.executable_ranges);
        self.cx.decodes.call_reaches(
            self.cx.binary,
            self.cx.frontend,
            target,
            may_be_thunk,
            |name| {
                let name = name.split('@').next().unwrap_or(name);
                LANDING_PAD_CALLS.contains(&name.trim_start_matches('_'))
            },
        )
    }
}
