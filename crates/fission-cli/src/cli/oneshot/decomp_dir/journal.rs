//! The record of the runs over one output folder: what started, what ended and
//! each file's result. Resume and crash suspects are read back from it.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::cli::oneshot::rust_decomp::hooks::Phase;

/// A piece of work a process can die inside.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Unit {
    Phase(Phase),
    Function(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Status {
    Ok,
    Partial,
    Failed,
    Crashed,
}

/// One file loading an input would read beside it, and what it held.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Beside {
    pub(crate) path: String,
    /// SHA-256 of its bytes; none when there was no such file.
    pub(crate) sha256: Option<String>,
}

/// One attempted file, as `summary.json` reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FileRow {
    pub(crate) path: String,
    pub(crate) status: Status,
    pub(crate) functions_total: u64,
    pub(crate) functions_failed: u64,
    pub(crate) functions_timed_out: u64,
    pub(crate) output: Option<String>,
    /// SHA-256 of the output as written; a result is reused only while the
    /// file still holds it.
    pub(crate) output_sha256: Option<String>,
    /// SHA-256 of the saved decisions applied, when there were any.
    pub(crate) database: Option<String>,
    /// The other files loading reads; none when that could not be noted, and
    /// then the result is never reused.
    pub(crate) beside: Option<Vec<Beside>>,
    pub(crate) hash: String,
    pub(crate) build: String,
    pub(crate) elapsed_ms: u64,
    pub(crate) error: Option<String>,
    pub(crate) crashed_functions: Vec<String>,
    pub(crate) reproduce: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RunEndReason {
    Done,
    Interrupted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "record", rename_all = "snake_case")]
pub(crate) enum Record {
    RunStart {
        build: String,
        options: String,
    },
    Start {
        file: String,
        hash: String,
        unit: Unit,
        /// Nothing else was in flight, so a death here is this unit's.
        solo: bool,
    },
    End {
        file: String,
        hash: String,
        unit: Unit,
    },
    Result(FileRow),
    RunEnd {
        reason: RunEndReason,
    },
}

/// The journal file, locked for as long as this is held.
pub(crate) struct Journal {
    file: Mutex<File>,
}

impl Journal {
    /// Open and lock the journal, and read what earlier runs wrote.
    pub(crate) fn open(path: &Path) -> Result<(Journal, Vec<Record>)> {
        let mut options = OpenOptions::new();
        options.create(true).read(true).append(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(0);
        }
        let mut file = options
            .open(path)
            .with_context(|| format!("cannot open the journal {}", path.display()))?;
        lock(&file, path)?;

        let mut text = Vec::new();
        // Only a regular file has an end to read to.
        if file.metadata()?.is_file() {
            file.read_to_end(&mut text)
                .with_context(|| format!("cannot read the journal {}", path.display()))?;
        }
        // A line a killed run left half written does not parse.
        let records = text
            .split(|&byte| byte == b'\n')
            .filter_map(|line| serde_json::from_slice(line).ok())
            .collect();
        // The next record must not join that line.
        if !text.is_empty() && !text.ends_with(b"\n") {
            file.write_all(b"\n")?;
        }
        let journal = Journal {
            file: Mutex::new(file),
        };
        Ok((journal, records))
    }

    /// Hand one record to the operating system before returning. It survives
    /// the process dying; a power loss is out of scope.
    pub(crate) fn append(&self, record: &Record) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(record).map_err(std::io::Error::other)?;
        line.push(b'\n');
        self.file().write_all(&line)
    }

    /// Forget every earlier run (`--force`).
    pub(crate) fn truncate(&self) -> std::io::Result<()> {
        self.file().set_len(0)
    }

    fn file(&self) -> MutexGuard<'_, File> {
        self.file.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(unix)]
fn lock(file: &File, path: &Path) -> Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: the descriptor stays open for as long as `file` is borrowed.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        anyhow::bail!(
            "another run is using {} ({})",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

/// Windows locks at open (`share_mode(0)`); elsewhere nothing does.
#[cfg(not(unix))]
fn lock(_file: &File, _path: &Path) -> Result<()> {
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnitRef {
    pub(crate) file: String,
    pub(crate) hash: String,
    pub(crate) unit: Unit,
}

/// What earlier runs of the same build and options leave for the next one.
#[derive(Debug, Default)]
pub(crate) struct History {
    /// In flight when a run was killed, along with other units.
    pub(crate) suspects: Vec<UnitRef>,
    /// In flight alone when a run was killed.
    pub(crate) crashed: Vec<UnitRef>,
    /// The last `ok` result of each (path, content hash).
    pub(crate) ok: BTreeMap<(String, String), FileRow>,
}

/// Read back the runs made with this `build` and these `options`.
pub(crate) fn replay(records: &[Record], build: &str, options: &str) -> History {
    let mut history = History::default();
    // The units open in the run being read, and whether each ran alone.
    let mut open: Vec<(UnitRef, bool)> = Vec::new();
    let mut counted = false;
    for record in records {
        match record {
            Record::RunStart {
                build: run_build,
                options: run_options,
            } => {
                // The run before never said it ended: it was killed.
                condemn(&mut history, &mut open);
                counted = run_build == build && run_options == options;
            }
            _ if !counted => {}
            Record::Start {
                file,
                hash,
                unit,
                solo,
            } => open.push((unit_ref(file, hash, *unit), *solo)),
            Record::End { file, hash, unit } => {
                let ended = unit_ref(file, hash, *unit);
                if let Some(at) = open.iter().position(|(unit, _)| *unit == ended) {
                    open.remove(at);
                }
                history.suspects.retain(|unit| *unit != ended);
            }
            Record::Result(row) => {
                let key = (row.path.clone(), row.hash.clone());
                if row.status == Status::Ok {
                    history
                        .suspects
                        .retain(|unit| unit.file != row.path || unit.hash != row.hash);
                    history.ok.insert(key, row.clone());
                } else {
                    history.ok.remove(&key);
                }
            }
            Record::RunEnd { reason } => {
                // What a run finished with still running did not end it. An
                // interrupted run proves nothing either way.
                if *reason == RunEndReason::Done {
                    history
                        .suspects
                        .retain(|suspect| !open.iter().any(|(unit, _)| unit == suspect));
                }
                open.clear();
            }
        }
    }
    condemn(&mut history, &mut open);
    history
}

fn unit_ref(file: &str, hash: &str, unit: Unit) -> UnitRef {
    UnitRef {
        file: file.to_string(),
        hash: hash.to_string(),
        unit,
    }
}

/// File the units a killed run left open.
fn condemn(history: &mut History, open: &mut Vec<(UnitRef, bool)>) {
    for (unit, alone) in open.drain(..) {
        let list = if alone {
            history.suspects.retain(|suspect| *suspect != unit);
            &mut history.crashed
        } else if history.crashed.contains(&unit) {
            continue;
        } else {
            &mut history.suspects
        };
        if !list.contains(&unit) {
            list.push(unit);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_util::tempdir::tempdir;

    fn run() -> Record {
        Record::RunStart {
            build: "b".into(),
            options: "o".into(),
        }
    }

    fn start(unit: Unit, solo: bool) -> Record {
        Record::Start {
            file: "a".into(),
            hash: "h".into(),
            unit,
            solo,
        }
    }

    fn end(unit: Unit) -> Record {
        Record::End {
            file: "a".into(),
            hash: "h".into(),
            unit,
        }
    }

    fn ended(reason: RunEndReason) -> Record {
        Record::RunEnd { reason }
    }

    fn row(status: Status) -> FileRow {
        FileRow {
            path: "a".into(),
            status,
            functions_total: 3,
            functions_failed: 0,
            functions_timed_out: 0,
            output: Some("files/a.c".into()),
            output_sha256: Some("s".into()),
            database: None,
            beside: Some(Vec::new()),
            hash: "h".into(),
            build: "b".into(),
            elapsed_ms: 5,
            error: None,
            crashed_functions: Vec::new(),
            reproduce: Vec::new(),
        }
    }

    /// (suspects, crashed)
    fn counts(records: &[Record]) -> (usize, usize) {
        let history = replay(records, "b", "o");
        (history.suspects.len(), history.crashed.len())
    }

    const F: Unit = Unit::Function(0x1000);

    #[test]
    fn an_unfinished_start_is_a_suspect() {
        let history = replay(&[run(), start(F, false)], "b", "o");
        assert_eq!(
            history.suspects,
            [UnitRef {
                file: "a".into(),
                hash: "h".into(),
                unit: F
            }]
        );
        assert!(history.crashed.is_empty());
    }

    #[test]
    fn an_unfinished_solo_start_is_proven() {
        let records = [run(), start(F, false), run(), start(F, true)];
        assert_eq!(counts(&records), (0, 1));
        // It stays proven however many runs follow.
        let records = [run(), start(F, true), run(), ended(RunEndReason::Done)];
        assert_eq!(counts(&records), (0, 1));
    }

    #[test]
    fn an_interrupted_run_condemns_nothing() {
        let records = [
            run(),
            start(F, false),
            start(Unit::Phase(Phase::Load), true),
            ended(RunEndReason::Interrupted),
        ];
        assert_eq!(counts(&records), (0, 0));
    }

    #[test]
    fn a_later_end_or_ok_result_clears_a_suspect() {
        let finished = [run(), start(F, false), run(), start(F, true), end(F)];
        assert_eq!(counts(&finished), (0, 0));
        let ok = [
            run(),
            start(F, false),
            run(),
            Record::Result(row(Status::Ok)),
        ];
        assert_eq!(counts(&ok), (0, 0));
        let partial = [
            run(),
            start(F, false),
            run(),
            Record::Result(row(Status::Partial)),
        ];
        assert_eq!(counts(&partial), (1, 0));
    }

    #[test]
    fn another_build_or_options_sees_no_history() {
        let records = [run(), Record::Result(row(Status::Ok)), start(F, false)];
        let same = replay(&records, "b", "o");
        assert_eq!(
            same.ok[&("a".to_string(), "h".to_string())],
            row(Status::Ok)
        );
        for (build, options) in [("other", "o"), ("b", "other")] {
            let history = replay(&records, build, options);
            assert!(history.ok.is_empty() && history.suspects.is_empty());
        }
    }

    /// A suspect still running (abandoned at its deadline) when a run
    /// completed did not end that run.
    #[test]
    fn a_completed_run_clears_what_was_open_in_it() {
        let killed = [run(), start(F, false)];
        for (reason, left) in [
            (RunEndReason::Done, (0, 0)),
            (RunEndReason::Interrupted, (1, 0)),
        ] {
            let mut records = killed.to_vec();
            records.extend([run(), start(F, true), ended(reason)]);
            assert_eq!(counts(&records), left, "{reason:?}");
        }
    }

    /// A crash proven against one executable says nothing about the next.
    #[test]
    fn a_rebuilt_binary_forgets_crashes() {
        let records = [run(), start(F, true)];
        assert_eq!(replay(&records, "b", "o").crashed.len(), 1);
        assert!(replay(&records, "rebuilt", "o").crashed.is_empty());
    }

    #[test]
    fn records_survive_a_reopen_and_a_half_written_last_line_is_ignored() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("journal.jsonl");
        let written = [run(), start(F, false), Record::Result(row(Status::Ok))];
        {
            let (journal, earlier) = Journal::open(&path).unwrap();
            assert!(earlier.is_empty());
            for record in &written {
                journal.append(record).unwrap();
            }
        }
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(b"{\"record\":\"start\",\"fi");
        std::fs::write(&path, bytes).unwrap();
        {
            let (journal, read) = Journal::open(&path).unwrap();
            assert_eq!(read, written);
            journal.append(&end(F)).unwrap();
        }
        let (journal, read) = Journal::open(&path).unwrap();
        assert_eq!(read.len(), written.len() + 1, "the next line is its own");
        journal.truncate().unwrap();
        journal.append(&run()).unwrap();
        drop(journal);
        assert_eq!(Journal::open(&path).unwrap().1, [run()]);
    }

    #[test]
    fn a_second_open_of_the_same_journal_is_refused() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("journal.jsonl");
        let _held = Journal::open(&path).unwrap();
        let refused = Journal::open(&path).err().expect("locked").to_string();
        assert!(
            refused.contains(&path.display().to_string()),
            "{refused:?} should name the journal"
        );
    }
}
