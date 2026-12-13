//! Expression and varnode lowering.

pub(super) use super::*;

mod call;
mod call_target;
mod lower_expr;
mod op_lowering;
pub(super) use op_lowering::binary_op_folds_to_constant_zero;
mod register_alias;
mod value_recovery;
