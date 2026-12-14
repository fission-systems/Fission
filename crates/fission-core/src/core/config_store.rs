use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_FILE_SERIAL: AtomicU64 = AtomicU64::new(0);

/// Write `content` to `path` atomically via a sibling temp file and rename.
pub fn write_file_atomically(path: &Path, content: &[u8]) -> std::io::Result<()> {
    // A write to an in-memory tree is already atomic: readers take the same
    // lock the write does.
    if crate::core::resource_fs::is_in_memory(path) {
        if let Some(parent) = path.parent() {
            crate::core::resource_fs::create_dir_all(parent)?;
        }
        return crate::core::resource_fs::write(path, content);
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }

    let mut temp_name = path.as_os_str().to_os_string();
    temp_name.push(format!(
        ".{}.{}.tmp",
        crate::core::resource_fs::process_tag(),
        TEMP_FILE_SERIAL.fetch_add(1, Ordering::Relaxed)
    ));
    let temp_path = PathBuf::from(temp_name);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_path)?;
    let write_result = (|| -> std::io::Result<()> {
        file.write_all(content)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, path)
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_file_atomically_replaces_and_leaves_no_temp_files() {
        let dir = std::env::temp_dir().join(format!("fission_cfg_store_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("config.toml");

        write_file_atomically(&path, b"first").expect("initial write");
        write_file_atomically(&path, b"second").expect("overwrite");

        assert_eq!(fs::read(&path).expect("read back"), b"second");
        let entries: Vec<_> = fs::read_dir(&dir)
            .expect("read dir")
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["config.toml".to_string()]);
        let _ = fs::remove_dir_all(&dir);
    }
}
