//! `fission_cli fuzz`: coverage-guided fuzzing inside the emulator.
//!
//! Always parsed, so `--help`, `schema` and the docs describe one surface;
//! a build without the `fuzz` feature answers with an error saying so.

use super::{HostFilesArg, parse_call_argument, parse_hex_address};
use clap::{Args, ValueEnum};
use std::path::PathBuf;

/// What decides which inputs are kept.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum FuzzFeedbackArg {
    /// Inputs that reach new block edges join the corpus
    #[default]
    Coverage,
    /// Mutate the seeds only, keeping nothing new (a baseline)
    None,
    /// Fresh uniform random inputs, no mutation (a baseline)
    Random,
}

#[derive(Args, Clone, Debug, PartialEq, Eq)]
#[command(group(clap::ArgGroup::new("function").args(["addr", "name"])))]
#[command(group(clap::ArgGroup::new("target").args(["binary", "snapshot", "minidump"]).required(true)))]
#[command(
    long_about = "Fuzz a function or a whole program inside Fission's emulator, guided by block-edge coverage.\n\nWith --addr or --name one function is called per execution: the input is placed in guest memory with an unmapped page right after its last byte, and the function's integer arguments come from --arg (`ptr` the input's address, `len` its length, or a number; default `--arg ptr --arg len`). Without them the whole program runs from its entry point and reads the input from stdin, or from the guest file --file names.\n\nWith --snapshot the target is a Windows process captured just before a parser runs (a 32-bit PE process; crates/fission-fuzz/fixtures/src/snapimg.c writes the file): every execution restores it and binds the input to the file the parser opens, a system-DLL import is answered by a model of the Win32 calls a parser uses, and an API nobody modelled stops the run as an emulator stop, never as a crash.\n\nEach execution restores one checkpoint of the loaded (or --snapshot-at, or --snapshot) state, so executions do not see each other. Inputs that reach new edges join the corpus; the operands of the comparisons an admitted input made are tried in its bytes (cmp-log). A crash is a guest fault -- an access to unmapped or protected memory, an abort, a fatal signal or an undecodable instruction -- and is minimized and replayed. A timeout is an instruction budget (--max-inst), never wall-clock time; with one --seed every result is the same on every run.\n\nThe emulated program may open any existing host file unless `--host-files deny` is given (then only the binary and the `--file` input exist for it). This runs the binary's code (emulated, not on the host): use it only on binaries you are allowed to execute. Builds include it only with the `fuzz` cargo feature.",
    after_help = "Examples:\n  fission_cli fuzz app.elf --name parse --execs 50000 --out fuzz-out --json\n  fission_cli fuzz app.elf --addr 0x401000 --arg ptr --arg len --seed 7 --stop-on-crash --json\n  fission_cli fuzz app.elf --stdin --execs 20000 --json\n  fission_cli fuzz app.elf --file input.bin --argv input.bin --dict tokens.txt --json\n  fission_cli fuzz --snapshot parser.snap --corpus seeds --out fuzz-out --json"
)]
pub struct FuzzArgs {
    /// Path to the binary (ELF on x86-64, x86-32 or AArch64; PE on x86-64 or x86-32)
    pub binary: Option<PathBuf>,

    /// Fuzz a Windows process snapshot (FSNP, PE32) instead of a binary
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with_all = ["function", "stdin", "file", "argv", "snapshot_at", "binary", "minidump"]
    )]
    pub snapshot: Option<PathBuf>,

    /// Fuzz a 32-bit x86 Windows full-memory minidump (`MDMP`, `.dump /ma`)
    /// instead of a binary
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with_all = ["function", "stdin", "file", "argv", "snapshot_at", "binary", "snapshot"]
    )]
    pub minidump: Option<PathBuf>,

    /// Minidump: thread ID to enter from (default: first thread in the dump)
    #[arg(long, value_name = "TID", requires = "minidump")]
    pub thread_id: Option<u32>,

    /// Minidump: override entry address to call instead of the thread's EIP
    #[arg(long, value_name = "ADDR", value_parser = parse_hex_address, requires = "minidump")]
    pub minidump_entry: Option<u64>,

    /// Minidump: override stdcall dword arguments above ESP (repeatable)
    #[arg(
        long = "minidump-arg",
        value_name = "VALUE",
        value_parser = parse_call_argument,
        allow_hyphen_values = true,
        requires = "minidump"
    )]
    pub minidump_args: Vec<u64>,

    /// Minidump: address of the ANSI path string the parser opens (replaced by
    /// the fuzz input; 0 if supplied another way)
    #[arg(long, value_name = "ADDR", value_parser = parse_hex_address, requires = "minidump")]
    pub filespec_path: Option<u64>,

    /// Snapshot: a module whose own code is the target besides the one the
    /// snapshot enters (its imports of the other target modules stay as the
    /// process resolved them); repeatable
    #[arg(long = "target-module", value_name = "NAME", conflicts_with = "binary")]
    pub target_modules: Vec<String>,

    /// Snapshot: a directory of read-only files the target may open besides
    /// its input (its configuration and data files), by file name
    #[arg(long, value_name = "DIR", conflicts_with = "binary")]
    pub sibling_dir: Option<PathBuf>,

    /// Fuzz the function at this address instead of the whole program
    #[arg(long, value_parser = parse_hex_address, conflicts_with = "name")]
    pub addr: Option<u64>,

    /// Fuzz the function with this name (exact, as `list` prints it)
    #[arg(long)]
    pub name: Option<String>,

    /// A function argument, in order: `ptr` (the input's address), `len`
    /// (its length) or an integer; repeatable. Default `ptr`, `len`
    #[arg(
        long = "arg",
        value_name = "ptr|len|VALUE",
        requires = "function",
        allow_hyphen_values = true
    )]
    pub args: Vec<String>,

    /// Whole program: the input is the program's stdin (the default)
    #[arg(long, conflicts_with_all = ["file", "function"])]
    pub stdin: bool,

    /// Whole program: the input is the guest file at this path
    #[arg(long, value_name = "GUEST_PATH", conflicts_with = "function")]
    pub file: Option<String>,

    /// Whole program: an argument after argv[0]; repeatable
    #[arg(
        long = "argv",
        value_name = "ARG",
        conflicts_with = "function",
        allow_hyphen_values = true
    )]
    pub argv: Vec<String>,

    /// Seed of every random choice; the same seed gives the same result
    #[arg(long, default_value_t = 0, value_parser = parse_call_argument)]
    pub seed: u64,

    /// Search executions (seeds, cmp-log and minimization are counted apart)
    #[arg(long, default_value_t = 100_000)]
    pub execs: u64,

    /// Guest instructions one execution may retire before it is a timeout
    #[arg(long, default_value_t = 100_000)]
    pub max_inst: u64,

    /// Longest input generated
    #[arg(long, default_value_t = 4096)]
    pub max_len: usize,

    /// Directory of seed inputs, one per file (read in name order)
    #[arg(long, value_name = "DIR")]
    pub corpus: Option<PathBuf>,

    /// Dictionary: one token per line; `hex:` prefix for hex bytes; `#` comments
    #[arg(long, value_name = "FILE")]
    pub dict: Option<PathBuf>,

    /// Write corpus/, crashes/ and report.json here
    #[arg(long, value_name = "DIR")]
    pub out: Option<PathBuf>,

    /// What decides which inputs are kept
    #[arg(long, value_enum, default_value_t = FuzzFeedbackArg::Coverage)]
    pub feedback: FuzzFeedbackArg,

    /// Turn off the cmp-log (input-to-state) stage
    #[arg(long)]
    pub no_cmplog: bool,

    /// Stop the search at the first crash
    #[arg(long)]
    pub stop_on_crash: bool,

    /// Run the program to this address once, and checkpoint there
    #[arg(long, value_parser = parse_hex_address)]
    pub snapshot_at: Option<u64>,

    /// Executions each crash's minimization may spend
    #[arg(long, default_value_t = 4096)]
    pub minimize_execs: u64,

    /// Host filesystem the emulated program may open: `allow` (default: any
    /// existing host path, as dynamic-loader library search needs) or `deny`
    /// (only the binary and files this command was explicitly given)
    #[arg(long, value_enum, default_value_t = HostFilesArg::Allow)]
    pub host_files: HostFilesArg,

    /// Print the report as JSON
    #[arg(long)]
    pub json: bool,
}

impl FuzzArgs {
    /// Whether one function is the target (`--addr` or `--name`).
    pub fn is_function(&self) -> bool {
        self.addr.is_some() || self.name.is_some()
    }
}
