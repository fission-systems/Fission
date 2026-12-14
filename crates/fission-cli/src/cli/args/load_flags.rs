//! The global flags that decide which program a command sees.
//!
//! `--language`, `--arch`, `--member`, `--base`, `--entry`, `--library-path`,
//! `--db` and `--no-db` are global, so clap takes them on every subcommand.
//! The canonical parser copies them into the invocation of each command that
//! loads a binary through `oneshot::load`, so `decomp`, `verify`, `call` and
//! `sandbox` build the same program from the same command line. The mapping
//! from these flags to a loaded program lives in `oneshot::load`, not here:
//! this is only the carrier.

use std::path::PathBuf;

/// What the global flags said about loading a binary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GlobalLoadFlags {
    /// `--language`: a SLEIGH language id (required with `--base`).
    pub language: Option<String>,
    /// `--arch`: the slice of a universal Mach-O (or universal `ar`).
    pub arch: Option<String>,
    /// `--member`: the member of an `ar` archive.
    pub member: Option<String>,
    /// `--base`: load the file as a raw image mapped here.
    pub raw_base: Option<u64>,
    /// `--entry`: the raw image's entry point.
    pub raw_entry: Option<u64>,
    /// `--library-path`: where a PE's imported DLLs are looked up.
    pub library_paths: Vec<PathBuf>,
    /// `--db`: the analysis database to read.
    pub analysis_db: Option<PathBuf>,
    /// `--no-db`: ignore the analysis database.
    pub no_analysis_db: bool,
}
