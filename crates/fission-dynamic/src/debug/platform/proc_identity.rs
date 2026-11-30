//! Process-lifetime identity from procfs, for the Linux backends.
//!
//! A numeric PID is reused once its process is gone. What tells two
//! processes with the same PID apart is the start time the kernel records in
//! `/proc/<pid>/stat` (field 22, in clock ticks since boot). The parsing and
//! the token format are pure functions, compiled on every host so their tests
//! run everywhere; only reading `/proc` is Linux-specific.

/// Parse `starttime` (field 22) out of the bytes of `/proc/<pid>/stat`.
///
/// Takes bytes, not `&str`: `comm` (field 2) is whatever the target set with
/// `prctl(PR_SET_NAME)`, which need not be UTF-8, and a hostile target can
/// choose it. It is also parenthesised and may itself contain spaces and
/// parentheses, so the fields are counted from the *last* `)`.
pub(crate) fn parse_proc_stat_start_time(stat_content: &[u8]) -> Option<u64> {
    let close_paren = stat_content.iter().rposition(|&b| b == b')')?;
    let tail = stat_content.get(close_paren + 1..)?;
    // After `(comm)` index 0 is `state` (field 3), so field 22 is index 19.
    let field = tail
        .split(|b| b.is_ascii_whitespace())
        .filter(|f| !f.is_empty())
        .nth(19)?;
    std::str::from_utf8(field).ok()?.parse::<u64>().ok()
}

/// Read the live start time of `pid` from `/proc/<pid>/stat`.
///
/// `None` when the file is unreadable (no procfs, process gone, hidepid) or
/// malformed; callers must treat that as *unverified*, never as a match.
pub(crate) fn read_proc_start_time(pid: u32) -> Option<u64> {
    let content = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_start_time(&content)
}

/// The lifetime token recorded in a capture identity for a Linux process.
pub(crate) fn linux_lifetime_token(pid: u32, start_time: u64) -> String {
    format!("linux-proc-start:{pid}:{start_time}")
}

/// What a start time read now says about the process attached earlier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LifetimeEvidence {
    /// Both start times were read and agree: the token proves it is the same
    /// process.
    Token(String),
    /// Both were read and differ: the PID now names a different process.
    Replaced,
    /// One side is missing (unreadable at attach, or unreadable now). There is
    /// nothing to compare against, so no token is issued.
    Unverifiable,
}

/// Decide the lifetime evidence for `pid` from the start time recorded at
/// attach and the one read now. A token is issued only when there is a
/// recorded value to compare it with.
pub(crate) fn lifetime_evidence(
    pid: u32,
    at_attach: Option<u64>,
    live_now: Option<u64>,
) -> LifetimeEvidence {
    match (at_attach, live_now) {
        (Some(a), Some(l)) if a == l => LifetimeEvidence::Token(linux_lifetime_token(pid, l)),
        (Some(_), Some(_)) => LifetimeEvidence::Replaced,
        _ => LifetimeEvidence::Unverifiable,
    }
}

/// Whether a backend can tell this process from a later one with the same PID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessIdentityStatus {
    /// A start time was recorded; reads are checked against it.
    Verified { start_time: u64 },
    /// No start time could be read (`/proc/<pid>/stat` unreadable or
    /// malformed). Reads are *not* checked against PID reuse, and no lifetime
    /// token is available, so captures cannot be merged.
    Unverified,
}

impl ProcessIdentityStatus {
    pub(crate) fn from_start_time(start_time: Option<u64>) -> Self {
        match start_time {
            Some(start_time) => Self::Verified { start_time },
            None => Self::Unverified,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_time_parser_handles_spaces_and_nested_parens() {
        // Fields 1..=22 where comm contains spaces and parentheses.
        let stat = b"1234 (worker (v2) main) S 1 1234 1234 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 4 0 987654321 1000 10";
        assert_eq!(parse_proc_stat_start_time(stat), Some(987_654_321));
        assert_eq!(parse_proc_stat_start_time(b"1234 (short) S 1"), None);
        assert_eq!(parse_proc_stat_start_time(b"garbage"), None);
    }

    #[test]
    fn start_time_parser_accepts_a_non_utf8_comm() {
        // `prctl(PR_SET_NAME, "\xff...")` makes comm invalid UTF-8; the bytes
        // may also contain `)` and spaces. A `read_to_string` here would fail
        // with InvalidData and drop the process's identity.
        let mut stat = b"1234 (".to_vec();
        stat.extend_from_slice(b"\xff\xfe ) \x80(x) \xc0");
        stat.extend_from_slice(
            b") S 1 1234 1234 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 4 0 987654321 1000 10\n",
        );
        assert!(std::str::from_utf8(&stat).is_err());
        assert_eq!(parse_proc_stat_start_time(&stat), Some(987_654_321));
    }

    #[test]
    fn token_binds_pid_and_start_time() {
        assert_ne!(linux_lifetime_token(42, 100), linux_lifetime_token(42, 101));
        assert_ne!(linux_lifetime_token(42, 100), linux_lifetime_token(43, 100));
    }

    #[test]
    fn a_token_needs_a_start_time_recorded_at_attach_to_compare_with() {
        let token = linux_lifetime_token(7, 100);
        assert_eq!(
            lifetime_evidence(7, Some(100), Some(100)),
            LifetimeEvidence::Token(token)
        );
        assert_eq!(
            lifetime_evidence(7, Some(100), Some(101)),
            LifetimeEvidence::Replaced
        );
        // Unreadable at attach but readable later: nothing to compare against.
        assert_eq!(
            lifetime_evidence(7, None, Some(100)),
            LifetimeEvidence::Unverifiable
        );
        assert_eq!(
            lifetime_evidence(7, Some(100), None),
            LifetimeEvidence::Unverifiable
        );
        assert_eq!(
            lifetime_evidence(7, None, None),
            LifetimeEvidence::Unverifiable
        );
    }

    #[test]
    fn a_missing_start_time_is_unverified_not_silently_ok() {
        assert_eq!(
            ProcessIdentityStatus::from_start_time(None),
            ProcessIdentityStatus::Unverified
        );
        assert_eq!(
            ProcessIdentityStatus::from_start_time(Some(7)),
            ProcessIdentityStatus::Verified { start_time: 7 }
        );
    }
}
