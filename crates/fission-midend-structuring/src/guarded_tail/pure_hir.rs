//! Pure HIR helpers for guarded-tail canonicalize / execution free-fn owners.
//! Extracted from PreviewBuilder pure methods (no host state).

#![allow(clippy::all)]
#![allow(dead_code)]

mod alias_refs;
mod guard_collapse;
mod guard_family;
mod read_effects;
mod sequence_rewrite;
mod suffix_tail;
#[cfg(test)]
mod tests;

pub use alias_refs::*;
pub use guard_collapse::*;
pub use guard_family::*;
pub use read_effects::*;
pub use sequence_rewrite::*;
pub use suffix_tail::*;

pub fn guarded_tail_diag_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("FISSION_GUARDED_TAIL_DIAG").is_some())
}
