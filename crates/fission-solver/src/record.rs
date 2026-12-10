//! Opt-in recording of the queries a process asks, as SMT-LIB files.
//!
//! Set `FISSION_SOLVER_RECORD=<dir>` and every `check_sat*` call -- the
//! queries behind `eval`, `min`, `max`, `is_true` and `is_false` included --
//! writes one file to `<dir>`: the assertions and the query's extra
//! conditions as a script [`crate::smtlib::parse_script`] reads back, under a
//! comment header saying what this solver answered and what it cost. A
//! query the printer cannot express (a float, a mixed-width signed
//! operation, an oversized script) still gets a file, `.unsupported`, with
//! the header and the reason, so a corpus counts every query asked rather
//! than the ones that were easy to print.
//!
//! This is a measurement tool: the corpus it collects is what solver
//! performance work is measured on, by this solver and by an external one
//! from the same files. Unset, it costs one `OnceLock` read per query.
//!
//! The header's `elapsed-us` and `conflicts` are what the query cost in the
//! process that asked it, where earlier assertions were already lowered and
//! learned clauses may carry over. Solving the file again from scratch is a
//! different measurement; both are worth having.
//!
//! `:status` is set only for a verdict the script alone determines: a query
//! answered through a memory oracle or memory bindings depends on memory the
//! script does not hold, and gets `unknown`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use crate::ast::SymExpr;
use crate::solver::{SatResult, UnknownReason};

/// The environment variable naming the directory to record into.
pub const RECORD_ENV: &str = "FISSION_SOLVER_RECORD";
/// The first header line of every recorded file.
pub const RECORD_FORMAT: &str = "fission-solver-record/1";
/// Scripts longer than this are recorded as `.unsupported`.
pub const MAX_SCRIPT_BYTES: usize = 16 << 20;

static DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
static SEQ: AtomicU64 = AtomicU64::new(0);
static WARNED: AtomicBool = AtomicBool::new(false);

fn dir() -> Option<&'static Path> {
    DIR.get_or_init(|| {
        std::env::var_os(RECORD_ENV)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    })
    .as_deref()
}

/// Whether this process records its queries.
pub fn enabled() -> bool {
    dir().is_some()
}

/// One query, as the solver saw it.
pub(crate) struct Query<'a> {
    pub assertions: &'a [SymExpr],
    pub extra: &'a [SymExpr],
    pub oracle: bool,
    pub bindings: usize,
    pub verdict: Result<SatResult, String>,
    pub unknown: Option<&'a UnknownReason>,
    pub elapsed: Duration,
    pub conflicts: u64,
    pub aig_nodes: usize,
}

/// The header lines and the `:status` a query's file carries.
fn header(query: &Query<'_>) -> (String, &'static str) {
    let verdict = match &query.verdict {
        Ok(SatResult::Sat) => "sat",
        Ok(SatResult::Unsat) => "unsat",
        Ok(SatResult::Unknown) => "unknown",
        Err(_) => "error",
    };
    let mut out = String::new();
    let _ = writeln!(out, "; {RECORD_FORMAT}");
    let _ = writeln!(out, "; verdict: {verdict}");
    if let Some(reason) = query.unknown {
        let _ = writeln!(
            out,
            "; unknown-reason: {}",
            one_line(&format!("{reason:?}"))
        );
    }
    if let Err(error) = &query.verdict {
        let _ = writeln!(out, "; error: {}", one_line(error));
    }
    let _ = writeln!(out, "; elapsed-us: {}", query.elapsed.as_micros());
    let _ = writeln!(out, "; conflicts: {}", query.conflicts);
    let _ = writeln!(out, "; aig-nodes: {}", query.aig_nodes);
    let _ = writeln!(out, "; oracle: {}", query.oracle);
    let _ = writeln!(out, "; memory-bindings: {}", query.bindings);
    let _ = writeln!(out, "; assertions: {}", query.assertions.len());
    let _ = writeln!(out, "; query-conditions: {}", query.extra.len());
    let self_contained = !query.oracle && query.bindings == 0;
    let status = match verdict {
        "sat" | "unsat" if self_contained => verdict,
        _ => "unknown",
    };
    (out, status)
}

fn one_line(text: &str) -> String {
    let flat: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if flat.len() > 4096 {
        let mut cut = 4096;
        while !flat.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}...", &flat[..cut])
    } else {
        flat
    }
}

/// The file a query records as: its name and its contents.
pub(crate) fn render(query: &Query<'_>) -> (&'static str, String) {
    let (mut text, status) = header(query);
    let all: Vec<SymExpr> = query
        .assertions
        .iter()
        .chain(query.extra)
        .cloned()
        .collect();
    match crate::smtlib::script(&all) {
        Ok(script) if script.len() <= MAX_SCRIPT_BYTES => {
            let _ = writeln!(text, "(set-info :status {status})");
            text.push_str(&script);
            ("smt2", text)
        }
        Ok(script) => {
            let _ = writeln!(
                text,
                "; unsupported: a script of {} bytes, over the {MAX_SCRIPT_BYTES}-byte cap",
                script.len()
            );
            ("unsupported", text)
        }
        Err(reason) => {
            let _ = writeln!(text, "; unsupported: {}", one_line(&reason.to_string()));
            ("unsupported", text)
        }
    }
}

/// Write `query` to the recording directory. A failure to write is
/// reported once and never reaches the caller: recording must not change
/// what a query answers.
pub(crate) fn record(query: &Query<'_>) {
    let Some(dir) = dir() else {
        return;
    };
    let (extension, text) = render(query);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = dir.join(format!("{}-{seq:07}.{extension}", std::process::id()));
    let written = std::fs::create_dir_all(dir).and_then(|()| std::fs::write(&path, text));
    if let Err(error) = written {
        if !WARNED.swap(true, Ordering::Relaxed) {
            tracing::warn!(path = %path.display(), %error, "could not record a solver query");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query<'a>(assertions: &'a [SymExpr], oracle: bool, verdict: SatResult) -> Query<'a> {
        Query {
            assertions,
            extra: &[],
            oracle,
            bindings: 0,
            verdict: Ok(verdict),
            unknown: None,
            elapsed: Duration::from_micros(12),
            conflicts: 3,
            aig_nodes: 40,
        }
    }

    /// A recorded query reads back as the same assertions, with the verdict
    /// as its `:status`.
    #[test]
    fn a_recorded_query_reads_back_with_its_verdict() {
        let x = SymExpr::new_var("x", 8);
        let assertion = SymExpr::new_ult(x, SymExpr::new_const(0, 8));
        let assertions = [assertion];
        let (extension, text) = render(&query(&assertions, false, SatResult::Unsat));
        assert_eq!(extension, "smt2");
        assert!(
            text.starts_with(&format!("; {RECORD_FORMAT}\n; verdict: unsat\n")),
            "{text}"
        );
        assert!(text.contains("; conflicts: 3\n"), "{text}");
        let script = crate::smtlib::parse_script(&text).expect("reads back");
        assert_eq!(script.info("status"), Some("unsat"));
        assert_eq!(script.assertions.len(), 1);
    }

    /// An oracle-backed verdict depends on memory the script does not hold.
    #[test]
    fn an_oracle_verdict_is_not_the_scripts_status() {
        let x = SymExpr::new_var("x", 8);
        let assertions = [SymExpr::new_eq(x, SymExpr::new_const(1, 8))];
        let (_, text) = render(&query(&assertions, true, SatResult::Sat));
        assert!(text.contains("; verdict: sat\n"), "{text}");
        let script = crate::smtlib::parse_script(&text).expect("reads back");
        assert_eq!(script.info("status"), Some("unknown"));
    }

    /// A query the printer cannot express is still recorded, with why.
    #[test]
    fn an_unprintable_query_is_recorded_as_unsupported() {
        let f = SymExpr::new_float_var("f", 24);
        let assertions = [SymExpr::new_eq(
            SymExpr::FAdd(Box::new(f.clone()), Box::new(f)),
            SymExpr::new_const(0, 24),
        )];
        let (extension, text) = render(&query(&assertions, false, SatResult::Unknown));
        assert_eq!(extension, "unsupported");
        assert!(text.contains("; unsupported: "), "{text}");
    }
}
