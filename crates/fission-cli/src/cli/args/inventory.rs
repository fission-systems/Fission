use super::{OneShotArgs, parse_hex_address};
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Args, Debug)]
#[command(
    long_about = "Operator-oriented inventory and batch emitters.\n\nThese commands are intended for automation, corpus curation, and offline report generation rather than the primary one-shot decompilation flow.",
    after_help = "Examples:\n  fission_cli inventory function-facts app.exe --output-jsonl rows.jsonl --summary-json summary.json\n  fission_cli inventory preview-candidates app.exe --inventory"
)]
pub struct InventoryArgs {
    #[command(subcommand)]
    pub command: InventoryCommand,
}

#[derive(Subcommand, Debug)]
pub enum InventoryCommand {
    /// Emit the typed whole-program metadata snapshot as JSON
    ProgramMetadata(InventoryProgramMetadataArgs),
    /// Emit whole-binary function facts inventory as JSONL plus summary JSON
    FunctionFacts(InventoryFunctionFactsArgs),
    /// Emit preview candidate inventory and batch scans
    PreviewCandidates(InventoryPreviewCandidatesArgs),
}

impl InventoryCommand {
    pub(super) fn into_oneshot(self) -> OneShotArgs {
        match self {
            Self::ProgramMetadata(metadata) => {
                let mut args = OneShotArgs::with_binary(metadata.binary);
                args.emit_program_metadata = true;
                args.reconstruction = metadata.reconstruction;
                args.output = metadata.output;
                args.json = true;
                args
            }
            Self::FunctionFacts(facts) => {
                let mut args = OneShotArgs::with_binary(facts.binary);
                args.emit_function_facts_inventory = true;
                args.address = facts.addr;
                args.addresses_file = facts.addresses_file;
                args.functions_limit = facts.functions_limit;
                args.include_nonuser_functions = facts.include_nonuser_functions;
                args.chunk_size = facts.chunk_size;
                args.output_jsonl = facts.output_jsonl;
                args.summary_json = facts.summary_json;
                args.resume_from = facts.resume_from;
                args.quiet_batch_errors = facts.quiet_batch_errors;
                args.timeout_ms = facts.timeout_ms;
                args.verbose = facts.verbose;
                args
            }
            Self::PreviewCandidates(preview) => {
                let mut args = OneShotArgs::with_binary(preview.binary);
                args.preview_candidate_inventory = preview.inventory || !preview.batch;
                args.preview_candidate_scan_batch = preview.batch;
                args.address = preview.addr;
                args.preview_candidate_limit = preview.preview_candidate_limit;
                args.include_nonuser_functions = preview.include_nonuser_functions;
                args.addresses_file = preview.addresses_file;
                args.functions_limit = preview.functions_limit;
                args.chunk_size = preview.chunk_size;
                args.output_jsonl = preview.output_jsonl;
                args.summary_json = preview.summary_json;
                args.resume_from = preview.resume_from;
                args.quiet_batch_errors = preview.quiet_batch_errors;
                args.timeout_ms = preview.timeout_ms;
                args.verbose = preview.verbose;
                args
            }
        }
    }
}

#[derive(Args, Debug)]
#[command(
    long_about = "Emit Fission's canonical typed program metadata snapshot.\n\nThe snapshot contains deterministic memory-block, function, symbol, and relocation tables with provenance. It is intended for analysis tooling and direct reference comparison.",
    after_help = "Examples:\n  fission_cli inventory program-metadata app.exe\n  fission_cli inventory program-metadata app.exe --output metadata.json"
)]
pub struct InventoryProgramMetadataArgs {
    /// Path to the binary file to analyze
    #[arg(required = true)]
    pub binary: PathBuf,

    /// Write JSON to a file instead of stdout
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Include address-based reconstruction evidence and coverage gaps
    #[arg(long)]
    pub reconstruction: bool,

    /// The snapshot is always JSON; accepted so the command runs under
    /// `--contract v1`, which needs every command's own `--json`
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Args, Debug)]
#[command(
    long_about = "Emit whole-binary function facts inventory as JSONL plus summary JSON.\n\nThis is an operator/batch surface used by automation and reporting lanes.\n\nWhole-binary selection filters imported functions and the zero-size `register_frame_ctor` runtime wrapper by default. Use `--include-nonuser-functions` to restore compatibility/forensics coverage.",
    after_help = "Examples:\n  fission_cli inventory function-facts app.exe --output-jsonl rows.jsonl --summary-json summary.json\n  fission_cli inventory function-facts app.exe --include-nonuser-functions --output-jsonl rows.jsonl --summary-json summary.json\n  fission_cli inventory function-facts app.exe --addr 0x140001000 --summary-json summary.json"
)]
pub struct InventoryFunctionFactsArgs {
    /// Path to the binary file to analyze
    #[arg(required = true)]
    pub binary: PathBuf,

    /// Restrict inventory emit to one function address
    #[arg(long, value_parser = parse_hex_address)]
    pub addr: Option<u64>,

    /// File containing one hex function address per line
    #[arg(long, value_name = "FILE")]
    pub addresses_file: Option<PathBuf>,

    /// Limit number of functions selected
    #[arg(long, value_name = "N")]
    pub functions_limit: Option<usize>,

    /// Include imported/runtime wrapper functions in batch selection
    #[arg(long)]
    pub include_nonuser_functions: bool,

    /// Batch chunk size
    #[arg(long, value_name = "N")]
    pub chunk_size: Option<usize>,

    /// Output JSONL path
    #[arg(long, value_name = "FILE")]
    pub output_jsonl: Option<PathBuf>,

    /// Output summary JSON path
    #[arg(long, value_name = "FILE")]
    pub summary_json: Option<PathBuf>,

    /// Resume from an existing JSONL file
    #[arg(long, value_name = "FILE")]
    pub resume_from: Option<PathBuf>,

    /// Suppress noisy per-address panic/log output
    #[arg(long)]
    pub quiet_batch_errors: bool,

    /// Decompilation timeout per function in milliseconds
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,

    /// Verbose output
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Args, Debug)]
#[command(
    long_about = "Emit preview candidate inventory rows or run preview candidate batch scans.\n\nThis surface exists for operator-grade corpus curation and candidate analysis, not normal interactive decompilation.\n\nWhole-binary selection filters imported functions and the zero-size `register_frame_ctor` runtime wrapper by default. Use `--include-nonuser-functions` to restore compatibility/forensics coverage.",
    after_help = "Examples:\n  fission_cli inventory preview-candidates app.exe --inventory\n  fission_cli inventory preview-candidates app.exe --batch --output-jsonl rows.jsonl --summary-json summary.json\n  fission_cli inventory preview-candidates app.exe --batch --include-nonuser-functions --output-jsonl rows.jsonl --summary-json summary.json"
)]
pub struct InventoryPreviewCandidatesArgs {
    /// Path to the binary file to analyze
    #[arg(required = true)]
    pub binary: PathBuf,

    /// Emit preview candidate inventory JSON
    #[arg(long)]
    pub inventory: bool,

    /// Run preview candidate scan in batch mode inside one process
    #[arg(long)]
    pub batch: bool,

    /// Restrict inventory emit to one function address
    #[arg(long, value_parser = parse_hex_address)]
    pub addr: Option<u64>,

    /// Limit functions included in preview candidate inventory
    #[arg(long, hide = true, value_name = "N")]
    pub preview_candidate_limit: Option<usize>,

    /// Include imported/runtime wrapper functions in batch selection
    #[arg(long)]
    pub include_nonuser_functions: bool,

    /// File containing one hex function address per line for batch preview scan
    #[arg(long, value_name = "FILE")]
    pub addresses_file: Option<PathBuf>,

    /// Limit number of functions selected for batch preview scan
    #[arg(long, value_name = "N")]
    pub functions_limit: Option<usize>,

    /// Batch chunk size for preview candidate scan
    #[arg(long, value_name = "N")]
    pub chunk_size: Option<usize>,

    /// Output JSONL path for batch preview candidate rows
    #[arg(long, value_name = "FILE")]
    pub output_jsonl: Option<PathBuf>,

    /// Output summary JSON path for batch preview candidate scan
    #[arg(long, value_name = "FILE")]
    pub summary_json: Option<PathBuf>,

    /// Resume batch preview candidate scan from an existing JSONL file
    #[arg(long, value_name = "FILE")]
    pub resume_from: Option<PathBuf>,

    /// Suppress noisy per-address panic/log output during batch preview candidate scans
    #[arg(long)]
    pub quiet_batch_errors: bool,

    /// Decompilation timeout per function in milliseconds
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,

    /// Verbose output
    #[arg(short, long)]
    pub verbose: bool,
}
