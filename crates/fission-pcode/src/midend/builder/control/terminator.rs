use super::*;
use fission_midend_core::ir::sanitize_c_identifier;

mod branch_condition;
mod callee_second_half;
mod dispatch;
mod pair_returns;
mod predicate_matching;
mod return_lowering;
mod return_values;
mod second_return_half;
mod switch_recovery;
mod tail_calls;

pub(super) use super::jump_table::{
    InferredJumpTableTargets, branchind_decode_modes, decode_jump_table_target,
    extract_selector_upper_bound_from_cond, is_safe_selector_provenance_opcode,
    merge_inferred_branchind_targets, same_family_varnode,
};

use tail_calls::is_mode_bit_mask;

#[derive(Debug, Clone, PartialEq, Eq)]
enum X86BranchPredicate {
    EqZero(Varnode),
    NeZero(Varnode),
    SLtZero(Varnode),
    SLeZero(Varnode),
    SGtZero(Varnode),
    SGeZero(Varnode),
    MaskEqZero { value: Varnode, mask: Varnode },
    MaskNeZero { value: Varnode, mask: Varnode },
    Eq(X86CompareOperands),
    Ne(X86CompareOperands),
    ULt(X86CompareOperands),
    ULe(X86CompareOperands),
    UGt(X86CompareOperands),
    UGe(X86CompareOperands),
    SLt(X86CompareOperands),
    SLe(X86CompareOperands),
    SGt(X86CompareOperands),
    SGe(X86CompareOperands),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct X86CompareOperands {
    lhs: Varnode,
    rhs: Varnode,
    /// Operation whose flags describe `lhs op rhs`. The operands must be
    /// lowered here so destructive outputs cannot replace their input values.
    site: LoweringSite,
    /// The difference `lhs - rhs` computed by the flag-producing instruction,
    /// when it is known. When it aliases an input (two-address `IntSub a, b
    /// -> a`), a later materialized high variable may represent the
    /// post-operation value even when queried under the producer site:
    /// equality predicates then test this difference against zero, and
    /// ordered predicates recover the input from it.
    result: Option<FlagDifference>,
}

/// The output of the `IntSub` whose inputs are a compare's operands, and the
/// operation that writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FlagDifference {
    value: Varnode,
    site: LoweringSite,
}

impl X86CompareOperands {
    fn destructive_result(&self) -> Option<&FlagDifference> {
        self.result
            .as_ref()
            .filter(|result| result.value == self.lhs || result.value == self.rhs)
    }
}

fn same_cmp_pair(lhs: &X86CompareOperands, rhs: &X86CompareOperands) -> bool {
    lhs.lhs == rhs.lhs && lhs.rhs == rhs.rhs
}

#[cfg(test)]
#[path = "terminator_tests.rs"]
mod tests;
