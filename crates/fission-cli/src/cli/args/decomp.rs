use super::parse_hex_address;
use clap::Args;
use std::path::PathBuf;

#[derive(Args, Debug)]
#[command(group(
    clap::ArgGroup::new("decomp_target")
        .required(true)
        // `--project` names a target (every discovered function) and also
        // changes the shape of the output, so it has to be combinable with
        // `--addresses-file`, which names a different set of functions to
        // assemble.
        .multiple(true)
        .args(["addr", "name", "all", "addresses_file", "project"])
))]
// The batch selections `--jobs` can fan out over. A single-function target has
// nothing to parallelize, so `--jobs` with only `--addr`/`--name` is an error
// rather than a flag parsed and then ignored.
#[command(group(
    clap::ArgGroup::new("decomp_batch")
        .multiple(true)
        .args(["all", "addresses_file", "project"])
))]
#[command(
    long_about = "Decompile one function, an explicit address file, or all discovered functions.\n\nThis is the canonical human-facing decompilation entrypoint. Use `--addr` (or `--name` for a symbol the binary carries) for focused analysis and `--addresses-file` for benchmark/operator batches that should reuse one loaded binary. Use `--all` only for bounded batch-style local runs.\n\nBy default, batch selection filters imported functions and the zero-size `register_frame_ctor` runtime wrapper. Use `--include-nonuser-functions` to restore compatibility/forensics coverage.\n\nAn address given with `--addr` or `--addresses-file` that no discovered function starts at is decompiled as `sub_<addr>`. If it lies outside every executable section (`.rodata`, `.data`, a non-allocated section mapped at 0), it is still decompiled -- code in a writable section is real code -- but a `warning:` line on stderr says so, and under `--contract v1` the envelope's `warnings` carries `address_not_executable`. A binary that marks no section executable (a raw image without permissions) is not checked. An address in no section at all fails.",
    after_help = "Examples:\n  fission_cli decomp app.exe --addr 0x140001000\n  fission_cli decomp app.exe --name main\n  fission_cli decomp app.exe --addr 0x140001000 --ghidra-compat\n  fission_cli decomp app.exe --addresses-file addrs.txt --json\n  fission_cli decomp app.exe --all --limit 10 --json\n  fission_cli decomp app.exe --all --include-nonuser-functions --json"
)]
pub struct DecompArgs {
    /// Path to the binary file to analyze
    #[arg(required = true)]
    pub binary: PathBuf,

    /// Decompile function at specific address
    #[arg(long, value_parser = parse_hex_address)]
    pub addr: Option<u64>,

    /// Decompile the function with this exact name (see `list`); a name that
    /// is not found, or that stands for several addresses, is an error
    #[arg(long, value_name = "NAME", conflicts_with = "addr")]
    pub name: Option<String>,

    /// Decompile all discovered functions
    #[arg(long)]
    pub all: bool,

    /// File containing one hex function address per line
    #[arg(long, value_name = "FILE")]
    pub addresses_file: Option<PathBuf>,

    /// With --all, limit to first N functions
    #[arg(long, value_name = "N")]
    pub limit: Option<usize>,

    /// Worker thread count for batch decompilation; needs `--all`, `--project`
    /// or `--addresses-file`. Takes precedence over `FISSION_RUST_DECOMP_WORKERS`
    /// and is capped at the number of selected functions.
    #[arg(long, value_name = "N", value_parser = super::parse_nonzero_usize, requires = "decomp_batch")]
    pub jobs: Option<usize>,

    /// Include imported/runtime wrapper functions in batch selection
    #[arg(long)]
    pub include_nonuser_functions: bool,

    /// Language to print the code in: c (default), go, rust, python or
    /// llvm-ir (experimental textual LLVM IR, ADR 0037). Every language
    /// prints the same structured tree, so statements and their order are the
    /// same; only the syntax differs. JSON rows in a language other than C
    /// carry `code_language`. Python imports `fission_rt` (`fission_cli
    /// runtime python`); `llvm-ir` is a syntax-only view, not a
    /// semantic-equivalence claim.
    #[arg(long = "lang", value_name = "LANG", value_parser = ["c", "go", "rust", "python", "llvm-ir"], default_value = "c")]
    pub lang: String,

    /// Also emit the mutable PreHIR body captured before structuring.
    #[arg(long = "prehir")]
    pub prehir: bool,

    /// Per-function watchdog in milliseconds (0 = none). It only stops a
    /// stuck render, reported as an infrastructure timeout (`timed_out: true`,
    /// `job_status: timed_out`); work limits decide what is printed.
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,

    /// Override a deterministic work limit (repeatable). Limits count units of
    /// work, not time, so a value trips at the same point on any machine.
    /// Names: structuring_total_work, condition_recovery_subcalls,
    /// sese_region_proof_calls, varnode_lowering_work, nir_build_work,
    /// normalize_work, render_work. The last three fail the function closed
    /// (`analysis_status: budget_exhausted`). Overrides the
    /// `[decompiler.work_limits]` table of fission.toml.
    #[arg(long = "work-limit", value_name = "NAME=VALUE")]
    pub work_limit: Vec<super::WorkLimitFlag>,

    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,

    /// Output to file instead of stdout
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Verbose output
    #[arg(short, long)]
    pub verbose: bool,

    /// Suppress the '===...=== Function: ...' header comment in output
    #[arg(long)]
    pub no_header: bool,

    /// Emit one translation unit: shared declarations hoisted to a single
    /// prelude, then every function body. Implies --all. Conflicting global
    /// declarations are reported as JSON lines on stderr.
    #[arg(long)]
    pub project: bool,

    /// Suppress WARNING/NOTICE diagnostic lines in decompilation output
    #[arg(long)]
    pub no_warnings: bool,

    /// Ghidra-compatible output mode
    #[arg(long)]
    pub ghidra_compat: bool,

    /// Omit preview_build_stats and preview_hint_stats from JSON output (alias: --brief).
    /// Reduces output size for scripts and agents. Conflicts with --benchmark.
    #[arg(long, visible_alias = "brief", conflicts_with = "benchmark")]
    pub no_stats: bool,

    /// Benchmark mode: record per-function timing in JSON output
    #[arg(long)]
    pub benchmark: bool,

    /// Embed developer/benchmark debug bundle (`debug_decomp`) in JSON output (requires `--json` or `--benchmark`)
    #[arg(long)]
    pub debug_decomp: bool,

    /// Write debug bundle JSON to FILE (same payload as `debug_decomp`; does not require `--json`)
    #[arg(long, value_name = "FILE")]
    pub debug_decomp_bundle: Option<PathBuf>,
}
