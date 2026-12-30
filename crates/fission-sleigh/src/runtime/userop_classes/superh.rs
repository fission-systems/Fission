//! SuperH-4 user-operation classes.

/// Names of [`UseropClass::Ordered`], sorted.
///
/// `exchangeFPRbanks` is what `LDS` to FPSCR does when it changes FPSCR.FR. The
/// ABI keeps FR 0 at every function boundary, so in compiled code it changes
/// nothing, and the `.cspec` files declare it a no-op (`<callotherfixup>`).
/// This class says the same to the analyses that read a callee's p-code
/// without its `.cspec`.
pub(super) const ORDERED: &[&str] = &["exchangeFPRbanks"];
