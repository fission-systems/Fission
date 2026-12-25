//! Expression and varnode lowering.

pub(super) use super::*;

mod call;
pub(super) use call::callother_index;
mod call_target;
mod guard_implication;
mod lower_expr;
mod op_lowering;
pub(super) use op_lowering::binary_op_folds_to_constant_zero;
mod register_alias;
mod value_recovery;
