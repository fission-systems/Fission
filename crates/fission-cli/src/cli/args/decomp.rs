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
#[command(
    long_about = "Decompile one function, an explicit address file, or all discovered functions.\n\nThis is the canonical human-facing decompilation entrypoint. Use `--addr` (or `--name` for a symbol the binary carries) for focused analysis and `--addresses-file` for benchmark/operator batches that should reuse one loaded binary. Use `--all` only for bounded batch-style local runs.\n\nBy default, batch selection filters imported functions and the zero-size `register_frame_ctor` runtime wrapper. Use `--include-nonuser-functions` to restore compatibility/forensics coverage.",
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

    /// Include imported/runtime wrapper functions in batch selection
    #[arg(long)]
    pub include_nonuser_functions: bool,

    /// Accepted for compatibility and ignored, with a warning: every decompile
    /// runs the CLI's one configuration. The value is only echoed into the
    /// output's metadata.
    #[arg(long, value_name = "PROFILE")]
    pub profile: Option<String>,

    /// Language to print the code in: c (default), go or rust. Every
    /// language prints the same structured tree, so statements and their
    /// order are the same; only the syntax differs. JSON rows in a language
    /// other than C carry `code_language`.
    #[arg(long = "lang", value_name = "LANG", value_parser = ["c", "go", "rust"], default_value = "c")]
    pub lang: String,

    /// Deprecated and ignored: there is a single output surface (HIR).
    #[arg(long = "layer", value_name = "LAYER", value_parser = ["nir", "hir", "both"], hide = true)]
    pub layer: Option<String>,

    /// Also emit the mutable PreHIR body captured before structuring.
    ///
    /// `--dir` remains a compatibility alias for the former, ambiguous name;
    /// product DIR is the independent P-code-rooted validation path.
    #[arg(long = "prehir", visible_alias = "dir")]
    pub prehir: bool,

    /// Decompilation engine (auto|nir|rust-sleigh; mlil-preview is a deprecated alias, legacy is a hidden compat mode)
    #[arg(long, value_name = "ENGINE")]
    pub engine: Option<String>,

    /// Override decompiler compiler ID (auto|windows|gcc|clang|default)
    #[arg(long, value_name = "ID")]
    pub compiler_id: Option<String>,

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

    /// Suppress the '// ===...=== Function: ...' header comment in output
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

    /// Benchmark mode: record per-function timing in JSON output
    #[arg(long)]
    pub benchmark: bool,

    /// Embed developer/benchmark debug bundle (`debug_decomp`) in JSON output (requires `--json` or `--benchmark`)
    #[arg(long)]
    pub debug_decomp: bool,

    /// Write debug bundle JSON to FILE (same payload as `debug_decomp`; does not require `--json`)
    #[arg(long, value_name = "FILE")]
    pub debug_decomp_bundle: Option<PathBuf>,

    /// Override binary format detection (auto|pe|elf|macho)
    #[arg(long, value_name = "FORMAT", hide = true)]
    pub format: Option<String>,
}
