// Modified for Fission from kuna's decompiler/crates/kuna-base/src/filemanage.rs (Apache-2.0, kuna c6cf22c45f5eb608808e71d6f1e85ff59d243cfe); see the crate README.md.
//! Port of `decompiler/cpp/filemanage.{hh,cc}` (W1): generic class for
//! searching files and managing paths — the path scanning / directory
//! listing used to find SLEIGH spec files (`sleigh_arch.cc`,
//! `slgh_compile.cc`, `consolemain.cc`, `test.cc`).
//!
//! Only the POSIX branch of the C++ `#ifdef _WINDOWS` pairs is ported (kuna
//! targets Linux); the Windows branches (`FindFirstFileA`,
//! `GetCurrentDirectoryA`, the `'\\'` separator) are intentionally dropped.
//! Implementation is `std::fs` based but keeps the C++ string-typed API
//! surface, including the out-parameter accumulation style (`res` vectors
//! are appended to across calls) and the "empty string means not found"
//! convention of [`FileManage::find_file`].
//!
//! Known deviations from the POSIX C++ (all unobservable to the in-tree
//! callers):
//! - `std::fs::read_dir` never yields the `.` and `..` entries that
//!   `readdir(3)` does.  `directoryList` filtered them explicitly anyway;
//!   `matchListDir` did not, so a C++ caller using `allowdot=true` could in
//!   principle match them (no in-tree caller passes `allowdot=true`).
//! - Directory entries whose names are not valid UTF-8 are skipped (C++
//!   strings carry raw bytes).  Spec trees are ASCII.
//! - `addCurrentDir` uses `std::env::current_dir()`, dropping the C++
//!   256-byte `getcwd` buffer cap.

use std::fs;

/// Path name separator (POSIX branch; C++ `FileManage::separator`).
const SEPARATOR: char = '/';

/// A list of paths to search for files, plus static path utilities
/// (C++ `FileManage`).
#[derive(Debug, Clone, Default)]
pub struct FileManage;

impl FileManage {
    /// Look through files in a directory for those matching `match_`,
    /// appending `dirfinal + name` for each hit.  (POSIX branch of C++
    /// `matchListDir`.)
    ///
    /// * `match_` is compared as a suffix when `is_suffix`, else as a prefix
    /// * names shorter than `match_` never match
    /// * names beginning with `'.'` are skipped unless `allowdot`
    /// * an unreadable directory contributes nothing
    pub fn match_list_dir(
        res: &mut Vec<String>,
        match_: &str,
        is_suffix: bool,
        dirname: &str,
        allowdot: bool,
    ) {
        let mut dirfinal = dirname.to_string();
        if !dirfinal.ends_with(SEPARATOR) {
            dirfinal.push(SEPARATOR);
        }
        let dir = match fs::read_dir(&dirfinal) {
            Ok(d) => d,
            Err(_) => return, // opendir failed
        };
        for entry in dir.flatten() {
            let name_os = entry.file_name();
            let fullname = match name_os.to_str() {
                Some(s) => s,
                None => continue, // non-UTF-8 name; see module docs
            };
            if match_.len() <= fullname.len() && (allowdot || !fullname.starts_with('.')) {
                if is_suffix {
                    if fullname.ends_with(match_) {
                        res.push(format!("{}{}", dirfinal, fullname));
                    }
                } else if fullname.starts_with(match_) {
                    res.push(format!("{}{}", dirfinal, fullname));
                }
            }
        }
    }

    /// List full pathnames of all directories under the directory `dirname`
    /// (POSIX branch of C++ `directoryList`; the C++ declares
    /// `allowdot=false` as a default argument).
    ///
    /// Symlinks (and `DT_UNKNOWN` entries) are resolved with `stat(2)`, so a
    /// symlink to a directory counts; `.`/`..` are excluded; dot-directories
    /// are excluded unless `allowdot`.
    pub fn directory_list(res: &mut Vec<String>, dirname: &str, allowdot: bool) {
        let mut dirfinal = dirname.to_string();
        if !dirfinal.ends_with(SEPARATOR) {
            dirfinal.push(SEPARATOR);
        }
        let dir = match fs::read_dir(&dirfinal) {
            Ok(d) => d,
            Err(_) => return, // opendir failed
        };
        for entry in dir.flatten() {
            // C++: d_type == DT_DIR is a directory; through DT_UNKNOWN or
            // DT_LNK it stat()s the full path (following symlinks).
            // DirEntry::file_type() already resolves DT_UNKNOWN via lstat, so
            // the symlink branch below is the only one needing a second look.
            let is_directory = match entry.file_type() {
                Ok(ft) => {
                    if ft.is_dir() {
                        true
                    } else if ft.is_symlink() {
                        // C++ ignores a stat failure, leaving stbuf garbage;
                        // practically a dangling link is "not a directory"
                        fs::metadata(entry.path())
                            .map(|m| m.is_dir())
                            .unwrap_or(false)
                    } else {
                        false
                    }
                }
                Err(_) => false,
            };
            if is_directory {
                let name_os = entry.file_name();
                let fullname = match name_os.to_str() {
                    Some(s) => s,
                    None => continue, // non-UTF-8 name; see module docs
                };
                // (read_dir never yields the "."/".." entries C++ filters here)
                if allowdot || !fullname.starts_with('.') {
                    res.push(format!("{}{}", dirfinal, fullname));
                }
            }
        }
    }
}
