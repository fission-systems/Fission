//! The evidence ledger on disk.
//!
//! One JSON file, replaced atomically. It holds claims only; analyst decisions
//! stay in `.fission.json`. Read-modify-write operations hold an exclusive
//! sidecar lock from the initial read to the atomic replacement.

use crate::KernelError;
use fission_evidence::EvidenceLedger;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

fn io_error(path: &Path) -> impl Fn(std::io::Error) -> KernelError {
    let path = path.to_path_buf();
    move |source| KernelError::Io {
        path: path.clone(),
        source,
    }
}

/// The ledger at `path`, or an empty one if no file exists yet.
pub fn load_or_empty(path: &Path) -> Result<EvidenceLedger, KernelError> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(EvidenceLedger::from_json(&text)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(EvidenceLedger::default()),
        Err(error) => Err(io_error(path)(error)),
    }
}

/// The ledger at `path`, which must exist.
pub fn load(path: &Path) -> Result<EvidenceLedger, KernelError> {
    let text = std::fs::read_to_string(path).map_err(io_error(path))?;
    Ok(EvidenceLedger::from_json(&text)?)
}

/// Lock a separate, persistent inode: the ledger itself is replaced by
/// rename, so locking that file would not exclude a reader of its successor.
/// Do not remove the lock file on release; waiters may already hold it open.
fn writer_lock(path: &Path) -> Result<File, KernelError> {
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    let path = Path::new(&name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(io_error(path))?;
    file.lock().map_err(io_error(path))?;
    Ok(file)
}

/// Read the latest ledger, apply an update, and commit it atomically while
/// excluding other writers. On an update error the file is left unchanged.
/// The lock is released by dropping the file, even on unwind.
pub fn update<T, E>(
    path: &Path,
    apply: impl FnOnce(&mut EvidenceLedger) -> Result<T, E>,
) -> Result<T, E>
where
    E: From<KernelError>,
{
    let _lock = writer_lock(path)?;
    let mut ledger = load_or_empty(path)?;
    let result = apply(&mut ledger)?;
    save_locked(path, &ledger)?;
    Ok(result)
}

/// Replace the file at `path` with an explicitly supplied ledger.
/// For read-modify-write use [`update`], not a separate load and save.
pub fn save(path: &Path, ledger: &EvidenceLedger) -> Result<(), KernelError> {
    let _lock = writer_lock(path)?;
    save_locked(path, ledger)
}

fn save_locked(path: &Path, ledger: &EvidenceLedger) -> Result<(), KernelError> {
    write_atomically(path, ledger.to_json()?.as_bytes())
}

/// Write `contents` to a unique temporary file beside `path`, then rename it
/// over. Distinct calls within one process must not share a temporary file.
pub fn write_atomically(path: &Path, contents: &[u8]) -> Result<(), KernelError> {
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
    let (temporary, mut file) = loop {
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        name.push(format!(".{}.{sequence}.tmp", std::process::id()));
        let temporary = path.with_file_name(name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
        {
            Ok(file) => break (temporary, file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(io_error(path)(error)),
        }
    };
    let written = file.write_all(contents).and_then(|()| file.sync_all());
    drop(file);
    written
        .and_then(|()| std::fs::rename(&temporary, path))
        .map_err(|error| {
            // Best effort: the original error is the one worth reporting.
            let _ = std::fs::remove_file(&temporary);
            io_error(path)(error)
        })
}
