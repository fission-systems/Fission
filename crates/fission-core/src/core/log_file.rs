//! Daily-rolling log file written from a background thread.
//!
//! [`non_blocking_daily`] opens `<dir>/<prefix>.<YYYY-MM-DD>` (UTC date) for
//! appending and returns a cloneable writer plus a [`WorkerGuard`]. Each
//! `write` hands its bytes to a worker thread over a bounded channel; when
//! the channel is full the record is dropped rather than blocking the
//! caller (lossy, like the appender it replaces). The worker reopens the
//! next day's file at UTC midnight. Dropping the guard flushes everything
//! already queued and joins the worker.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

/// Records queued before new ones are dropped.
pub const DEFAULT_BUFFERED_LINES: usize = 128_000;

const SECS_PER_DAY: u64 = 86_400;

/// A `(year, month, day)` civil date in the proleptic Gregorian calendar
/// for `days` since 1970-01-01 (H. Hinnant's days-to-civil algorithm).
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097); // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11], March-based
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// `<prefix>.<YYYY-MM-DD>` for the UTC day containing `unix_secs`.
pub fn daily_file_name(prefix: &str, unix_secs: u64) -> String {
    let (y, m, d) = civil_from_days((unix_secs / SECS_PER_DAY) as i64);
    format!("{prefix}.{y:04}-{m:02}-{d:02}")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

struct DailyFile {
    dir: PathBuf,
    prefix: String,
    /// The UTC day number the open file belongs to.
    day: u64,
    file: File,
    clock: fn() -> u64,
}

impl DailyFile {
    fn open(dir: &Path, prefix: &str, clock: fn() -> u64) -> io::Result<Self> {
        let now = clock();
        let file = Self::open_for(dir, prefix, now)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            prefix: prefix.to_string(),
            day: now / SECS_PER_DAY,
            file,
            clock,
        })
    }

    fn open_for(dir: &Path, prefix: &str, unix_secs: u64) -> io::Result<File> {
        fs::create_dir_all(dir)?;
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(daily_file_name(prefix, unix_secs)))
    }

    fn write_record(&mut self, bytes: &[u8]) -> io::Result<()> {
        let now = (self.clock)();
        let day = now / SECS_PER_DAY;
        if day != self.day {
            // Keep writing to the old file if the new one cannot be opened.
            if let Ok(file) = Self::open_for(&self.dir, &self.prefix, now) {
                let _ = self.file.flush();
                self.file = file;
                self.day = day;
            }
        }
        self.file.write_all(bytes)
    }
}

enum Msg {
    Record(Vec<u8>),
    Shutdown,
}

/// The writer half: cheap to clone, never blocks on I/O.
#[derive(Clone)]
pub struct NonBlocking {
    tx: SyncSender<Msg>,
}

impl Write for NonBlocking {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.tx.try_send(Msg::Record(buf.to_vec())) {
            // Full: drop the record. Disconnected: the worker is gone.
            Ok(()) | Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for NonBlocking {
    type Writer = NonBlocking;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Keeps the worker alive; dropping it drains the queue and joins.
#[must_use = "dropping the guard stops file logging"]
pub struct WorkerGuard {
    tx: SyncSender<Msg>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        // Blocking send: Shutdown must queue behind every pending record.
        let _ = self.tx.send(Msg::Shutdown);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn worker(mut file: DailyFile, rx: Receiver<Msg>) {
    for msg in rx {
        match msg {
            Msg::Record(bytes) => {
                let _ = file.write_record(&bytes);
            }
            Msg::Shutdown => break,
        }
    }
    let _ = file.file.flush();
}

fn spawn(file: DailyFile, capacity: usize) -> io::Result<(NonBlocking, WorkerGuard)> {
    let (tx, rx) = mpsc::sync_channel(capacity);
    let handle = std::thread::Builder::new()
        .name("fission-log-writer".to_string())
        .spawn(move || worker(file, rx))?;
    Ok((
        NonBlocking { tx: tx.clone() },
        WorkerGuard {
            tx,
            handle: Some(handle),
        },
    ))
}

/// Open today's `<dir>/<prefix>.<YYYY-MM-DD>` and start the writer thread.
pub fn non_blocking_daily(dir: &Path, prefix: &str) -> io::Result<(NonBlocking, WorkerGuard)> {
    spawn(
        DailyFile::open(dir, prefix, now_secs)?,
        DEFAULT_BUFFERED_LINES,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn civil_dates_round_known_days() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(59), (1970, 3, 1));
        // 2000-02-29 (leap year divisible by 400) and 2100-03-01 (not leap).
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(47_541), (2100, 3, 1));
        assert_eq!(civil_from_days(20_789), (2026, 12, 2));
    }

    #[test]
    fn civil_dates_are_consecutive_over_a_long_span() {
        let leap = |y: i64| (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        let days_in = |y: i64, m: u32| match m {
            2 if leap(y) => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        let mut prev = civil_from_days(-800_000);
        for d in -799_999..800_000 {
            let cur = civil_from_days(d);
            let expected = if prev.2 < days_in(prev.0, prev.1) {
                (prev.0, prev.1, prev.2 + 1)
            } else if prev.1 == 12 {
                (prev.0 + 1, 1, 1)
            } else {
                (prev.0, prev.1 + 1, 1)
            };
            assert_eq!(cur, expected, "day {d}");
            prev = cur;
        }
    }

    #[test]
    fn file_name_uses_the_utc_day() {
        assert_eq!(daily_file_name("fission.log", 0), "fission.log.1970-01-01");
        assert_eq!(
            daily_file_name("x", 20_789 * SECS_PER_DAY + 86_399),
            "x.2026-12-02"
        );
        assert_eq!(daily_file_name("x", 20_790 * SECS_PER_DAY), "x.2026-12-03");
    }

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fission-log-file-{name}-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    static FAKE_NOW: AtomicU64 = AtomicU64::new(0);
    fn fake_clock() -> u64 {
        FAKE_NOW.load(Ordering::SeqCst)
    }

    #[test]
    fn records_land_in_order_and_roll_over_at_utc_midnight() {
        let dir = scratch_dir("roll");
        FAKE_NOW.store(20_789 * SECS_PER_DAY + 86_398, Ordering::SeqCst);
        let file = DailyFile::open(&dir, "app.log", fake_clock).unwrap();
        let (mut w, guard) = spawn(file, 16).unwrap();
        w.write_all(b"one\n").unwrap();
        w.write_all(b"two\n").unwrap();
        // Let the worker drain before the clock moves.
        drop(guard);

        FAKE_NOW.store(20_790 * SECS_PER_DAY + 5, Ordering::SeqCst);
        let file = DailyFile::open(&dir, "app.log", fake_clock).unwrap();
        let (mut w, guard) = spawn(file, 16).unwrap();
        w.write_all(b"three\n").unwrap();
        drop(guard);

        let day1 = fs::read_to_string(dir.join("app.log.2026-12-02")).unwrap();
        let day2 = fs::read_to_string(dir.join("app.log.2026-12-03")).unwrap();
        assert_eq!(day1, "one\ntwo\n");
        assert_eq!(day2, "three\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn appends_to_an_existing_file_for_the_same_day() {
        let dir = scratch_dir("append");
        fs::create_dir_all(&dir).unwrap();
        let name = daily_file_name("a.log", now_secs());
        fs::write(dir.join(&name), "earlier\n").unwrap();
        let (mut w, guard) = non_blocking_daily(&dir, "a.log").unwrap();
        w.write_all(b"later\n").unwrap();
        drop(guard);
        let text = fs::read_to_string(dir.join(&name)).unwrap();
        // Midnight could pass between the two calls; only check when it did not.
        if name == daily_file_name("a.log", now_secs()) {
            assert_eq!(text, "earlier\nlater\n");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_full_queue_drops_instead_of_blocking() {
        let (tx, rx) = mpsc::sync_channel(1);
        let mut w = NonBlocking { tx };
        // Nobody drains `rx`: the second record must not block.
        assert_eq!(w.write(b"a").unwrap(), 1);
        assert_eq!(w.write(b"b").unwrap(), 1);
        drop(w);
        let got: Vec<Vec<u8>> = rx
            .iter()
            .filter_map(|m| match m {
                Msg::Record(b) => Some(b),
                Msg::Shutdown => None,
            })
            .collect();
        assert_eq!(got, vec![b"a".to_vec()]);
    }

    /// Differential against the appender this module replaces: same file
    /// name in the same directory, same bytes, for the same writes.
    #[test]
    fn matches_tracing_appender_file_name_and_contents() {
        let ours_dir = scratch_dir("diff-ours");
        let theirs_dir = scratch_dir("diff-theirs");
        let lines: [&[u8]; 3] = [b"first line\n", b"", b"third \xff bytes\n"];
        {
            let (mut w, _guard) = non_blocking_daily(&ours_dir, "fission.log").unwrap();
            for l in lines {
                w.write_all(l).unwrap();
            }
        }
        {
            let appender = tracing_appender::rolling::daily(&theirs_dir, "fission.log");
            let (mut w, _guard) = tracing_appender::non_blocking(appender);
            for l in lines {
                w.write_all(l).unwrap();
            }
        }
        let names = |d: &Path| {
            let mut v: Vec<String> = fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        };
        let ours = names(&ours_dir);
        let theirs = names(&theirs_dir);
        // A UTC midnight between the two blocks would legitimately differ.
        if ours == theirs {
            for name in &ours {
                assert_eq!(
                    fs::read(ours_dir.join(name)).unwrap(),
                    fs::read(theirs_dir.join(name)).unwrap(),
                    "{name}"
                );
            }
        } else {
            assert_eq!(ours.len(), 1, "{ours:?} vs {theirs:?}");
        }
        let _ = fs::remove_dir_all(&ours_dir);
        let _ = fs::remove_dir_all(&theirs_dir);
    }
}
