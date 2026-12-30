use super::GlobalLoadFlags;
use clap::Args;
use std::path::PathBuf;

/// `fission_cli decomp-dir`: every program under a folder, in one process.
#[derive(Args, Clone, Debug, PartialEq, Eq)]
#[command(
    long_about = "Decompile every program under a folder, recursively, in one process.\n\nEach program gets the output `decomp <file> --project` would print (`--json`: `decomp <file> --all --json`), written to `<OUT>/files/<relative path>.c` or `.json`. `<OUT>/summary.json` has one row per attempted file and the files that were skipped. A binary that fails does not stop the others.\n\n`<OUT>/journal.jsonl` records what is in flight. A second run over the same OUT reuses `ok` results while the input, its saved decisions, this build and the output options are unchanged; `--force` redoes everything.\n\nSymbolic links are not followed, containers (zip, ar, gzip, ...) are not expanded, and OUT must be outside DIR. `--language`, `--arch`, `--member`, `--base`, `--entry` and `--db` describe one program and are ignored with a warning.",
    after_help = "Examples:\n  fission_cli decomp-dir rootfs -o out\n  fission_cli decomp-dir rootfs -o out --jobs 8 --skip lib/huge.so\n  fission_cli decomp-dir rootfs -o out --json --no-stats"
)]
pub struct DecompDirArgs {
    /// Folder whose programs are decompiled, recursively
    #[arg(value_name = "DIR")]
    pub dir: PathBuf,

    /// Folder the outputs, summary.json and the journal are written to
    #[arg(short, long, value_name = "OUT")]
    pub output: PathBuf,

    /// Functions rendered at once across all binaries (default: all cores)
    #[arg(long, value_name = "N", value_parser = super::parse_nonzero_usize)]
    pub jobs: Option<usize>,

    /// Write JSON rows per binary and print the summary as JSON
    #[arg(short, long)]
    pub json: bool,

    /// Leave a file or folder, relative to DIR, out of the run (repeatable)
    #[arg(long, value_name = "PATH")]
    pub skip: Vec<PathBuf>,

    /// Redo every file, forgetting earlier results
    #[arg(long)]
    pub force: bool,

    /// Per-function watchdog in milliseconds (0 = none), as in `decomp`
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,

    /// Override a deterministic work limit (repeatable), as in `decomp`
    #[arg(long = "work-limit", value_name = "NAME=VALUE")]
    pub work_limit: Vec<super::WorkLimitFlag>,

    /// Suppress WARNING/NOTICE diagnostic lines in decompilation output
    #[arg(long)]
    pub no_warnings: bool,

    /// Include imported/runtime wrapper functions, as in `decomp`
    #[arg(long)]
    pub include_nonuser_functions: bool,

    /// Omit build and hint statistics from JSON output
    #[arg(long, alias = "brief")]
    pub no_stats: bool,

    /// The global load flags that can apply to every file, copied in by the
    /// canonical parser (never a flag of this command's own).
    #[arg(skip)]
    pub load: GlobalLoadFlags,

    /// The global `--no-unpack`, copied in likewise.
    #[arg(skip)]
    pub no_unpack: bool,
}
