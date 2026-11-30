//! Process-lifetime identity from procfs, for the Linux backends.
//!
//! A numeric PID is reused once its process is gone. What tells two
//! processes with the same PID apart is the start time the kernel records in
//! `/proc/<pid>/stat` (field 22, in clock ticks since boot). The parsing and
//! the token format are pure functions, compiled on every host so their tests
//! run everywhere; only reading `/proc` is Linux-specific.

/// Parse `starttime` (field 22) out of the contents of `/proc/<pid>/stat`.
///
/// `comm` (field 2) is parenthesised and may itself contain spaces and
/// parentheses, so the fields are counted from the *last* `)`.
pub(crate) fn parse_proc_stat_start_time(stat_content: &str) -> Option<u64> {
    let close_paren = stat_content.rfind(')')?;
    let tail = stat_content.get(close_paren + 1..)?;
    // After `(comm)` index 0 is `state` (field 3), so field 22 is index 19.
    tail.split_whitespace().nth(19)?.parse::<u64>().ok()
}

/// Read the live start time of `pid` from `/proc/<pid>/stat`.
///
/// `None` when the file is unreadable (no procfs, process gone, hidepid) or
/// malformed; callers must treat that as *unverified*, never as a match.
pub(crate) fn read_proc_start_time(pid: u32) -> Option<u64> {
    let content = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_start_time(&content)
}

/// The lifetime token recorded in a capture identity for a Linux process.
pub(crate) fn linux_lifetime_token(pid: u32, start_time: u64) -> String {
    format!("linux-proc-start:{pid}:{start_time}")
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
        let stat = "1234 (worker (v2) main) S 1 1234 1234 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 4 0 987654321 1000 10";
        assert_eq!(parse_proc_stat_start_time(stat), Some(987_654_321));
        assert_eq!(parse_proc_stat_start_time("1234 (short) S 1"), None);
        assert_eq!(parse_proc_stat_start_time("garbage"), None);
    }

    #[test]
    fn token_binds_pid_and_start_time() {
        assert_ne!(linux_lifetime_token(42, 100), linux_lifetime_token(42, 101));
        assert_ne!(linux_lifetime_token(42, 100), linux_lifetime_token(43, 100));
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
