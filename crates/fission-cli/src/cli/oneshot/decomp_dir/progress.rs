//! What is in flight, and the line that says so.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::journal::Unit;
use crate::cli::oneshot::rust_decomp::hooks::Phase;

struct Running {
    file: String,
    unit: Unit,
    /// The function's name; empty for a stage.
    name: String,
    since: Instant,
}

/// One unit that has started and not ended.
pub(crate) struct InFlightUnit {
    pub(crate) file: String,
    pub(crate) unit: Unit,
    /// `0x4012a0 parse_header`, or the name of a stage.
    pub(crate) what: String,
    pub(crate) age: Duration,
}

#[derive(Default)]
pub(crate) struct InFlight {
    running: Mutex<Vec<Running>>,
    functions_done: AtomicU64,
    files_done: AtomicUsize,
}

impl InFlight {
    pub(crate) fn start(&self, file: &str, unit: Unit, name: &str) {
        self.running().push(Running {
            file: file.to_string(),
            unit,
            name: name.to_string(),
            since: Instant::now(),
        });
    }

    pub(crate) fn end(&self, file: &str, unit: Unit) {
        let mut running = self.running();
        if let Some(at) = running
            .iter()
            .position(|running| running.unit == unit && running.file == file)
        {
            running.remove(at);
            if matches!(unit, Unit::Function(_)) {
                self.functions_done.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn is_running(&self, file: &str, unit: Unit) -> bool {
        self.running()
            .iter()
            .any(|running| running.unit == unit && running.file == file)
    }

    pub(crate) fn is_idle(&self) -> bool {
        self.running().is_empty()
    }

    pub(crate) fn file_done(&self) {
        self.files_done.fetch_add(1, Ordering::Relaxed);
    }

    /// Everything running, the longest-running first.
    pub(crate) fn snapshot(&self) -> Vec<InFlightUnit> {
        self.running()
            .iter()
            .map(|running| InFlightUnit {
                file: running.file.clone(),
                unit: running.unit,
                what: match running.unit {
                    Unit::Function(address) => format!("{address:#x} {}", running.name),
                    Unit::Phase(phase) => phase_name(phase).to_string(),
                },
                age: running.since.elapsed(),
            })
            .collect()
    }

    pub(crate) fn line(&self, files_total: usize) -> String {
        let running = self.snapshot();
        progress_line(
            self.files_done.load(Ordering::Relaxed),
            files_total,
            self.functions_done.load(Ordering::Relaxed),
            running
                .first()
                .map(|unit| (unit.file.as_str(), unit.what.as_str(), unit.age)),
        )
    }

    fn running(&self) -> MutexGuard<'_, Vec<Running>> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) fn phase_name(phase: Phase) -> &'static str {
    match phase {
        Phase::Load => "load",
        Phase::Discover => "discover",
        Phase::Facts => "facts",
        Phase::Assemble => "assemble",
    }
}

/// `[files 3/214] [functions 1840] longest: lib/libx.so 0x4012a0 parse_header 94s`;
/// the last part names a function or a stage, and is left out when nothing is
/// running.
pub(crate) fn progress_line(
    files_done: usize,
    files_total: usize,
    functions_done: u64,
    longest: Option<(&str, &str, Duration)>,
) -> String {
    let mut line = format!("[files {files_done}/{files_total}] [functions {functions_done}]");
    if let Some((file, what, age)) = longest {
        let _ = write!(line, " longest: {file} {what} {}s", age.as_secs());
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_line_names_the_longest_running() {
        let longest = (
            "lib/libx.so",
            "0x4012a0 parse_header",
            Duration::from_secs(94),
        );
        assert_eq!(
            progress_line(3, 214, 1840, Some(longest)),
            "[files 3/214] [functions 1840] longest: lib/libx.so 0x4012a0 parse_header 94s"
        );
        assert_eq!(progress_line(0, 2, 0, None), "[files 0/2] [functions 0]");
    }

    #[test]
    fn ended_functions_are_counted_and_stages_are_not() {
        let in_flight = InFlight::default();
        in_flight.start("a", Unit::Phase(Phase::Discover), "");
        in_flight.start("b", Unit::Function(0x10), "f");
        assert_eq!(
            in_flight.line(2),
            "[files 0/2] [functions 0] longest: a discover 0s"
        );
        in_flight.end("a", Unit::Phase(Phase::Discover));
        assert_eq!(
            in_flight.line(2),
            "[files 0/2] [functions 0] longest: b 0x10 f 0s"
        );
        in_flight.end("b", Unit::Function(0x10));
        in_flight.file_done();
        assert_eq!(in_flight.line(2), "[files 1/2] [functions 1]");
    }
}
