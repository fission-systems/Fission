//! The execution contract: what the engine does when it meets something it
//! cannot model.
//!
//! The default engine is *permissive*: a p-code opcode the evaluator lacks, or
//! an HLE procedure with no model, is counted in
//! [`EmulatorMetrics`](crate::metrics::EmulatorMetrics) and the run goes on
//! with whatever value happens to be in the output. That keeps a sandbox run
//! useful on real malware and firmware, and it is wrong for a consumer that
//! treats the run as ground truth (decompiler verification): a value nothing
//! computed is indistinguishable from a computed one.
//!
//! [`ExecutionContract::Strict`] closes that gap. The run stops at the first
//! such event with an [`UnsupportedExecution`] error that names what was
//! missing, so a caller can report *Unsupported* (an explicit unknown) instead
//! of a verdict built on a fabricated value.
//!
//! A userop nothing answers is deliberately *not* part of this contract: it has
//! its own typed owner, [`UnansweredUseropPolicy`](crate::UnansweredUseropPolicy)
//! (default `Fail`, raising [`UnansweredUserop`](crate::UnansweredUserop)), and
//! a second switch for the same event would let the two drift apart. Unknown
//! Linux syscalls are not
//! such an event: they return `ENOSYS`, which is what the kernel does, and the
//! guest sees an honest failure.

use crate::metrics::EmulatorMetrics;

/// How the engine treats work it cannot model.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ExecutionContract {
    /// Count the event in the metrics and keep running (the historical
    /// behaviour; right for exploratory sandbox runs).
    #[default]
    Permissive,
    /// Stop with [`UnsupportedExecution`] at the first unmodelled event.
    Strict,
}

/// What kind of unmodelled event stopped a strict run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnsupportedKind {
    /// A p-code opcode the evaluator does not implement.
    Opcode,
    /// A libc / Win32 procedure with no model (a fake success otherwise).
    HleProcedure,
}

impl UnsupportedKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Opcode => "opcode",
            Self::HleProcedure => "hle_procedure",
        }
    }
}

/// A strict run met something the engine does not model.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unsupported {kind} `{name}` at {pc:#x}: the engine does not model it (strict contract)", kind = .kind.as_str())]
pub struct UnsupportedExecution {
    pub kind: UnsupportedKind,
    pub name: String,
    pub pc: u64,
}

/// The first unmodelled event recorded in `metrics`, if any.
///
/// Order is fixed (opcode, HLE; names sorted) so the report is
/// deterministic.
pub(crate) fn first_unsupported(metrics: &EmulatorMetrics) -> Option<(UnsupportedKind, String)> {
    if let Some(name) = metrics.unimplemented_opcodes.keys().next() {
        return Some((UnsupportedKind::Opcode, name.clone()));
    }
    if let Some(name) = metrics.hle_misses.keys().next() {
        return Some((UnsupportedKind::HleProcedure, name.clone()));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unanswered_userop_is_not_this_contracts_event() {
        let mut m = EmulatorMetrics::default();
        m.note_unhandled_userop("rdtsc");
        assert_eq!(first_unsupported(&m), None);
    }

    #[test]
    fn clean_metrics_have_no_unsupported_event() {
        assert_eq!(first_unsupported(&EmulatorMetrics::default()), None);
    }

    #[test]
    fn unsupported_events_are_reported_in_a_fixed_order() {
        let mut m = EmulatorMetrics::default();
        m.note_hle_miss("CreateFileW");
        m.unimplemented_opcodes.insert("zeta".into(), 1);
        m.unimplemented_opcodes.insert("alpha".into(), 1);
        assert_eq!(
            first_unsupported(&m),
            Some((UnsupportedKind::Opcode, "alpha".into()))
        );
        m.unimplemented_opcodes.clear();
        assert_eq!(
            first_unsupported(&m),
            Some((UnsupportedKind::HleProcedure, "CreateFileW".into()))
        );
    }
}
