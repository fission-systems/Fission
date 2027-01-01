//! MIPS user-operation classes.

/// Names of [`UseropClass::Ordered`](fission_pcode_ir::UseropClass::Ordered), sorted.
///
/// `trap` is what a conditional trap does when it fires: `teq $5, $0, 7`, the divisor check
/// compilers put after a division. The handler ends the program or returns with the registers as
/// they were, so what the function computed before the check is still there after it.
pub(super) const ORDERED: &[&str] = &["trap"];
