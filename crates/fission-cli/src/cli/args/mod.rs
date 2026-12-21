//! Common CLI argument parsing utilities

mod decomp;
mod fuzz;
pub(crate) mod ignored_flags;
mod inventory;
mod load_flags;
mod oneshot;
mod work_limit;

pub use decomp::DecompArgs;
pub use fuzz::FuzzArgs;
#[cfg(feature = "fuzz")]
pub use fuzz::FuzzFeedbackArg;
pub use inventory::{InventoryArgs, InventoryCommand};
pub use load_flags::GlobalLoadFlags;
pub use oneshot::OneShotArgs;
pub use work_limit::{WorkLimitFlag, overrides_with_flags};

use clap::{ArgMatches, Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use std::ffi::OsString;
use std::path::PathBuf;

/// Parse a strictly positive `usize`.
pub(super) fn parse_nonzero_usize(s: &str) -> Result<usize, String> {
    let n: usize = s
        .parse()
        .map_err(|e| format!("invalid positive integer `{s}`: {e}"))?;
    if n == 0 {
        return Err("value must be at least 1".to_string());
    }
    Ok(n)
}

/// Parse a strictly positive `u64`.
fn parse_nonzero_u64(s: &str) -> Result<u64, String> {
    let n: u64 = s
        .parse()
        .map_err(|e| format!("invalid positive integer `{s}`: {e}"))?;
    if n == 0 {
        return Err("value must be at least 1".to_string());
    }
    Ok(n)
}

/// `ADDR:SIZE`: a hex address and a decimal byte count.
pub fn parse_memory_range(s: &str) -> Result<(u64, usize), String> {
    let (address, size) = s
        .split_once(':')
        .ok_or_else(|| format!("expected ADDR:SIZE, got `{s}`"))?;
    let address = parse_hex_address(address)?;
    let size: usize = size
        .parse()
        .map_err(|_| format!("size `{size}` is not a number"))?;
    if size == 0 || size > 1 << 20 {
        return Err(format!("size must be 1..=1048576 bytes, got {size}"));
    }
    Ok((address, size))
}

/// Parse hexadecimal address string (supports 0x prefix)
pub fn parse_hex_address(s: &str) -> Result<u64, String> {
    let s = s.trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(s, 16).map_err(|e| format!("Invalid hex address: {}", e))
}

/// Parse boolean string for flag arguments
pub fn parse_bool_str(s: &str) -> Result<bool, String> {
    match s.to_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(format!("Invalid boolean value: {}", s)),
    }
}

/// Parsed top-level CLI invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedInvocation {
    OneShot(OneShotArgs),
    Script(ScriptInvocation),
    ResourcesStatus {
        json: bool,
        verbose: bool,
    },
    /// Licences and notices of Fission and of the data compiled into it
    ResourcesNotices {
        json: bool,
    },
    Debug(DebugArgs),
    /// The analysis database: names, notes and breakpoints that survive runs
    Db(DbArgs),
    /// Sandbox (emulator) execution
    Sandbox(SandboxArgs),
    /// Solver- and emulator-backed DIR/HIR correctness verification
    Verify(VerifyArgs),
    /// Machine-readable description of the CLI contract
    Schema(SchemaArgs),
    /// The agent usage guide for this CLI
    Skill(SkillArgs),
    /// The runtime module that `decomp --lang python` output imports
    Runtime(RuntimeArgs),
    /// A Model Context Protocol server on stdio
    Mcp(McpArgs),
    /// The SLEIGH language IDs this build can lift
    Languages(LanguagesArgs),
    /// Call one function in the emulator with chosen arguments
    Call(CallArgs),
    /// A known API's prototype from the bundled type library
    Api(ApiArgs),
    /// The minimal observable state machine of a step function (experimental)
    Quotient(QuotientArgs),
    /// Import runtime traces and explain what they say about a function
    Evidence(EvidenceArgs),
    /// Build FID databases from the user's own libraries
    Fid(FidArgs),
    /// Coverage-guided fuzzing in the emulator
    Fuzz(FuzzArgs),
}

/// `fission_cli call`: run one function of the binary in the emulator, from
/// the loaded image, with the arguments given, and report how it ended.
#[derive(Args, Clone, Debug, PartialEq, Eq)]
#[command(
    long_about = "Call one function in the emulator with chosen arguments and report how it ended.\n\nThe image is loaded as `sandbox` loads it, the function is entered with arguments in command-line order and a return address nothing maps, and the run ends when it returns there. `--arg` supplies an integer; `--arg-str` and `--arg-bytes` copy UTF-8 text (with a trailing NUL) or raw hexadecimal bytes into guest memory and pass a pointer. Every call starts from the same freshly loaded image, so one call cannot see another's writes.\n\nWith `--stub-calls VALUE` every call the function makes is stopped at the call instruction instead of run: its arguments are recorded, VALUE is put in the return register, and execution continues after the call. The report then lists those calls and every byte the function stored outside its own stack frame.\n\nThe emulated program may open any existing host file unless `--host-files deny` is given (then only the binary itself exists for it). This runs the binary's code (emulated, not on the host): use it only on binaries you are allowed to execute.",
    after_help = "Examples:\n  fission_cli call app.elf --name add --arg 2 --arg 3 --json\n  fission_cli call app.elf --name check --arg-str hunter2 --json\n  fission_cli call app.elf --name sum_bytes --arg-bytes 410042 --arg 3 --json\n  fission_cli call app.elf --addr 0x401130 --arg 0x10 --stub-calls 0 --json"
)]
pub struct CallArgs {
    /// Path to the binary (ELF or PE)
    pub binary: PathBuf,

    /// Address of the function to call
    #[arg(long, value_parser = parse_hex_address, required_unless_present = "name", conflicts_with = "name")]
    pub addr: Option<u64>,

    /// Name of the function to call (exact, as `list` prints it)
    #[arg(long)]
    pub name: Option<String>,

    /// An integer argument, in order: decimal, `0x` hex, or negative; repeatable
    #[arg(id = "args", long = "arg", value_name = "VALUE", value_parser = parse_call_argument, allow_hyphen_values = true)]
    pub args: Vec<u64>,

    /// UTF-8 string argument, copied to guest memory with a trailing NUL
    #[arg(id = "arg_strs", long = "arg-str", value_name = "TEXT")]
    pub arg_strs: Vec<String>,

    /// Raw byte argument, copied to guest memory (hexadecimal, no terminator)
    #[arg(id = "arg_bytes", long = "arg-bytes", value_name = "HEX", value_parser = parse_call_bytes)]
    pub arg_bytes: Vec<Vec<u8>>,

    /// Original command-line order across `--arg`, `--arg-str`, and `--arg-bytes`.
    #[arg(skip)]
    pub(crate) argument_order: Vec<CallArgumentPosition>,

    /// Stop at every call the function makes and return this value from it
    /// instead of running the callee
    #[arg(long, value_name = "VALUE", value_parser = parse_call_argument, allow_hyphen_values = true)]
    pub stub_calls: Option<u64>,

    /// Instruction budget for the call
    #[arg(long, default_value_t = 1_000_000)]
    pub max_inst: u64,

    /// Host filesystem the emulated program may open: `allow` (default: any
    /// existing host path, as dynamic-loader library search needs) or `deny`
    /// (only the binary and files this command was explicitly given)
    #[arg(long, value_enum, default_value_t = HostFilesArg::Allow)]
    pub host_files: HostFilesArg,

    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,

    /// The global load flags, copied in by the canonical parser (never a
    /// flag of this command's own).
    #[arg(skip)]
    pub load: GlobalLoadFlags,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CallArgumentKind {
    Integer,
    String,
    Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CallArgumentPosition {
    pub kind: CallArgumentKind,
    pub value_index: usize,
}

fn call_argument_order(matches: &ArgMatches) -> Vec<CallArgumentPosition> {
    let mut indexed = Vec::new();
    for (id, kind) in [
        ("args", CallArgumentKind::Integer),
        ("arg_strs", CallArgumentKind::String),
        ("arg_bytes", CallArgumentKind::Bytes),
    ] {
        if let Some(indices) = matches.indices_of(id) {
            indexed.extend(indices.enumerate().map(|(value_index, position)| {
                (position, CallArgumentPosition { kind, value_index })
            }));
        }
    }
    indexed.sort_by_key(|(position, _)| *position);
    indexed.into_iter().map(|(_, argument)| argument).collect()
}

/// Whether the emulated program may open host files (`--host-files`).
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum HostFilesArg {
    /// Any existing host path can be opened (library search, plain files)
    #[default]
    Allow,
    /// Only the binary itself and files given by an explicit flag exist
    Deny,
}

impl From<HostFilesArg> for fission_emulator::os::vfs::HostFiles {
    fn from(value: HostFilesArg) -> Self {
        match value {
            HostFilesArg::Allow => Self::Allow,
            HostFilesArg::Deny => Self::Deny,
        }
    }
}

/// `fission_cli evidence`: runtime observations kept apart from static
/// analysis, and read only when asked for.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
#[command(
    long_about = "Import runtime traces into an evidence file and explain what it says about a function.\n\nA trace comes from `sandbox --indirect-trace-out`. Importing attributes every address to the binary only when the observed bytes are the binary's; a trace of another image is refused. The evidence file only grows: importing the same trace again changes nothing.\n\n`explain` lists a function's indirect calls and jumps, the targets the static lift connected and the targets runs observed, each with its provenance. Observed targets are not all possible targets, so every target set is reported as open. Nothing here changes what `decomp` prints.",
    after_help = "Examples:\n  fission_cli sandbox app.elf --indirect-trace-out run1.json -- first\n  fission_cli evidence import app.elf run1.json --store app.evidence.json\n  fission_cli evidence explain app.elf --addr 0x401130 --store app.evidence.json --json"
)]
pub struct EvidenceArgs {
    #[command(subcommand)]
    pub command: EvidenceCommand,

    /// Output in JSON format
    #[arg(short, long, global = true)]
    pub json: bool,
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum EvidenceCommand {
    /// Add the observations of one or more runtime traces to an evidence file
    Import {
        /// Binary the traces were recorded from
        binary: PathBuf,
        /// Trace files written by `sandbox --indirect-trace-out`
        #[arg(required = true)]
        traces: Vec<PathBuf>,
        /// Evidence file to add to; created if it does not exist
        #[arg(long, value_name = "FILE")]
        store: PathBuf,
    },
    /// Show a function's indirect targets and where each is known from
    Explain {
        /// Binary to analyse
        binary: PathBuf,
        /// An address in the function
        #[arg(long, value_parser = parse_hex_address)]
        addr: u64,
        /// Evidence file to read
        #[arg(long, value_name = "FILE")]
        store: PathBuf,
    },
}

/// `fission_cli fid`: FID (Function ID) databases of the user's own.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct FidArgs {
    #[command(subcommand)]
    pub command: FidCommand,

    /// Output in JSON format
    #[arg(short, long, global = true)]
    pub json: bool,
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum FidCommand {
    /// Build a FID database from static libraries, objects or unstripped binaries
    #[command(
        long_about = "Build a FID database from static libraries, relocatable objects or unstripped executables and shared objects.\n\nEvery function a symbol table names is hashed the way `identify` hashes a function, and written as `<stem>.fn.fpk`, `.lib.fpk`, `.rel.fpk` and `.dom.fpk` in the output directory. `--signature-path <DIR>` then makes `identify` and `decomp` use it. An `ar` archive (`.a`, `.lib`) contributes each object member. A call between two recorded functions becomes a relation, resolved by symbol name across all inputs as a linker would.\n\nFID matches the code a binary contains, so it names functions of a library that was statically linked into it; a dynamically linked program calls its libraries instead and holds nothing of theirs to match. Build from the same library build the program was linked with: a different compiler, version or optimisation level changes the hashes. Nothing is executed.",
        after_help = "Examples:\n  fission_cli fid build /usr/lib/x86_64-linux-gnu/libc.a -o sigs --name glibc-2.41 --library glibc --version 2.41\n  fission_cli --signature-path sigs identify ./static_app --json"
    )]
    Build {
        /// Static libraries (`.a`), objects (`.o`) or unstripped binaries
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Directory to write the database into (created if missing)
        #[arg(short = 'o', long = "output", value_name = "DIR")]
        output: PathBuf,
        /// File stem of the database files; defaults to the first input's
        #[arg(long, value_name = "STEM")]
        name: Option<String>,
        /// Library name a match reports (`library_family`); defaults to the stem
        #[arg(long, value_name = "NAME")]
        library: Option<String>,
        /// Library version recorded in the database
        #[arg(long, value_name = "VERSION", default_value = "")]
        version: String,
        /// Replace database files that already exist under this stem
        #[arg(long)]
        force: bool,
    },
}

/// `fission_cli quotient`: the minimal observable state machine of one step
/// function (experimental, RFC #1093).
#[derive(Args, Clone, Debug, PartialEq, Eq)]
#[command(
    long_about = "Compute the minimal observable state machine of a step function (experimental).\n\nThe function is treated as one step of a protocol or state machine: each call receives fresh inputs in argument registers and a pointer to a context buffer that persists between calls. Instead of structuring its control-flow graph, the command learns the smallest machine with the same observable behaviour -- the result of every call, for every input sequence -- and asks the solver to certify it.\n\nThe lifted P-code is executed symbolically to get every feasible path of one call; branch sides no input or state can take (opaque predicates) are pruned. Context fields that reach a branch or the result become control state; the rest become data registers with symbolic updates. The emulator answers the learner's queries, and every pair of states comes with an input sequence the emulator re-ran to tell them apart. `status` says how far the result reaches: `proved_under_model` (the solver refuted every distinguishing word up to the reported horizon: --horizon, deepened for results towards states + --max-states), `empirically_consistent` (the solver could not decide; probes found no difference), `partial_frontier` (more than --max-states states), `refuted` (a data effect the control states cannot express) or `unsupported_semantics` (calls, user-defined operations, globals or other effects outside the model).\n\nThis runs the binary's code (emulated, not on the host): use it only on binaries you are allowed to execute.",
    after_help = "Examples:\n  fission_cli quotient proto.elf --name parser_step --json\n  fission_cli quotient proto.elf --addr 0x401130 --input cmd:1:8 --context-bytes 16 --horizon 6 --json"
)]
pub struct QuotientArgs {
    /// Path to the binary (ELF or PE)
    pub binary: PathBuf,

    /// Address of the step function
    #[arg(long, value_parser = parse_hex_address, required_unless_present = "name", conflicts_with = "name")]
    pub addr: Option<u64>,

    /// Name of the step function (exact, as `list` prints it)
    #[arg(long)]
    pub name: Option<String>,

    /// An input port, `NAME:ARG:BITS`: the low BITS of integer argument ARG
    /// (0-based), drawn afresh at every step; repeatable. Default `input:1:32`
    #[arg(long = "input", value_name = "NAME:ARG:BITS", value_parser = parse_input_port)]
    pub inputs: Vec<QuotientInputArg>,

    /// Integer argument (0-based) that carries the context pointer
    #[arg(long, default_value_t = 0)]
    pub context_arg: usize,

    /// Size of the context buffer, zero-filled at the start
    #[arg(long, default_value_t = 8, conflicts_with = "context_init")]
    pub context_bytes: usize,

    /// Initial context bytes as hex (e.g. `0100000000000000`); its length is
    /// the context size
    #[arg(long, value_name = "HEX", value_parser = parse_hex_bytes)]
    pub context_init: Option<HexBytes>,

    /// Bits of the return register that are observed
    #[arg(long, default_value_t = 32)]
    pub output_bits: u32,

    /// A context pointer field with a memory region of its own:
    /// `FIELD=HEX` (the region's initial bytes) or `FIELD:SIZE` (zeroed);
    /// repeatable. Fields the step dereferences without one are found and
    /// given a zeroed region automatically.
    #[arg(long = "region", value_name = "FIELD=HEX|FIELD:SIZE", value_parser = parse_region)]
    pub regions: Vec<QuotientRegionArg>,

    /// Shortest input words the certificate covers (H); the result check is
    /// deepened from here towards states + --max-states
    #[arg(long, default_value_t = 4)]
    pub horizon: u32,

    /// Largest machine to learn (K_max); past it the result is partial
    #[arg(long, default_value_t = 32)]
    pub max_states: usize,

    /// SAT conflicts per solver query; past it the query is undecided
    #[arg(long, default_value_t = 200_000)]
    pub conflict_budget: u64,

    /// Instruction budget for each emulated step
    #[arg(long, default_value_t = 1_000_000)]
    pub max_inst: u64,

    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

/// One `--region` of `quotient`: a context pointer field and its region's
/// initial bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotientRegionArg {
    pub field: u32,
    pub initial: Vec<u8>,
}

/// `FIELD=HEX` or `FIELD:SIZE`; FIELD and SIZE are decimal or `0x` hex.
pub fn parse_region(s: &str) -> Result<QuotientRegionArg, String> {
    let number = |text: &str| -> Result<u32, String> {
        let t = text.trim();
        match t.strip_prefix("0x") {
            Some(hex) => u32::from_str_radix(hex, 16),
            None => t.parse::<u32>(),
        }
        .map_err(|e| format!("`{s}`: {e}"))
    };
    let (field, initial) = if let Some((field, hex)) = s.split_once('=') {
        (number(field)?, parse_hex_bytes(hex)?.0)
    } else if let Some((field, size)) = s.split_once(':') {
        let size = number(size)?;
        if size == 0 || size > 1 << 16 {
            return Err(format!("`{s}`: a region holds 1 to 65536 bytes"));
        }
        (number(field)?, vec![0; size as usize])
    } else {
        return Err(format!(
            "`{s}`: expected FIELD=HEX or FIELD:SIZE, e.g. 8:256"
        ));
    };
    Ok(QuotientRegionArg { field, initial })
}

/// One `--input` port of `quotient`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotientInputArg {
    pub name: String,
    pub arg_index: usize,
    pub bits: u32,
}

/// `NAME:ARG:BITS`, e.g. `cmd:1:8`.
pub fn parse_input_port(s: &str) -> Result<QuotientInputArg, String> {
    let parts = s.split(':').collect::<Vec<_>>();
    let [name, arg, bits] = parts.as_slice() else {
        return Err(format!("`{s}`: expected NAME:ARG:BITS, e.g. cmd:1:8"));
    };
    if name.is_empty() {
        return Err(format!("`{s}`: the port needs a name"));
    }
    let arg_index = arg
        .parse::<usize>()
        .map_err(|e| format!("`{s}`: argument index: {e}"))?;
    let bits = bits
        .parse::<u32>()
        .map_err(|e| format!("`{s}`: bit width: {e}"))?;
    if bits == 0 || bits > 64 || bits % 8 != 0 {
        return Err(format!("`{s}`: the width must be 8, 16, ..., 64 bits"));
    }
    Ok(QuotientInputArg {
        name: (*name).to_string(),
        arg_index,
        bits,
    })
}

/// Bytes given on the command line as hex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HexBytes(pub Vec<u8>);

/// An even-length hex string as bytes.
pub fn parse_hex_bytes(s: &str) -> Result<HexBytes, String> {
    let t = s.trim().trim_start_matches("0x");
    if t.is_empty() || t.len() % 2 != 0 {
        return Err(format!("`{s}`: expected an even number of hex digits"));
    }
    (0..t.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&t[at..at + 2], 16).map_err(|e| format!("`{s}`: {e}")))
        .collect::<Result<_, _>>()
        .map(HexBytes)
}

/// An integer argument for `call`: decimal, `0x` hex, or a negative decimal
/// taken as its two's-complement 64-bit pattern.
pub fn parse_call_argument(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).map_err(|e| format!("`{s}`: {e}"));
    }
    if t.starts_with('-') {
        return t
            .parse::<i64>()
            .map(|v| v as u64)
            .map_err(|e| format!("`{s}`: {e}"));
    }
    t.parse::<u64>().map_err(|e| format!("`{s}`: {e}"))
}

/// Parse a byte argument written as an even number of hexadecimal digits.
pub fn parse_call_bytes(s: &str) -> Result<Vec<u8>, String> {
    let hex = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if hex.len() % 2 != 0 {
        return Err("byte arguments need an even number of hexadecimal digits".into());
    }
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => Ok(byte - b'0'),
                b'a'..=b'f' => Ok(byte - b'a' + 10),
                b'A'..=b'F' => Ok(byte - b'A' + 10),
                _ => Err(format!("invalid hexadecimal byte `{}`", char::from(byte))),
            };
            Ok(digit(pair[0])? * 16 + digit(pair[1])?)
        })
        .collect()
}

/// `fission_cli languages`: the lift-ready SLEIGH language IDs, i.e. the
/// values `--language` accepts.
#[derive(Args, Clone, Debug, Default, PartialEq, Eq)]
pub struct LanguagesArgs {
    /// Only languages whose processor name contains this (case-insensitive),
    /// e.g. `arm` or `x86`
    #[arg(long, value_name = "NAME")]
    pub processor: Option<String>,
    /// Include the SLA register table and return register info for each language
    #[arg(long)]
    pub registers: bool,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

/// `fission_cli skill`: print the agent guide, or install it where coding agents read skills.
#[derive(Args, Clone, Debug, Default, PartialEq, Eq)]
pub struct SkillArgs {
    /// Write the guide as fission/SKILL.md into the skill directory of each coding agent found (Claude Code, Codex, OpenCode)
    #[arg(long)]
    pub install: bool,
    /// Install into DIR/fission/SKILL.md instead of the agents' directories
    #[arg(long, value_name = "DIR", requires = "install")]
    pub dir: Option<PathBuf>,
    /// Report what would be written without writing anything
    #[arg(long = "dry-run", requires = "install")]
    pub dry_run: bool,
    /// Replace a SKILL.md that differs from this build's guide
    #[arg(long, requires = "install")]
    pub force: bool,
    /// Output the install report in JSON format
    #[arg(short, long, requires = "install")]
    pub json: bool,
}

/// The languages `fission_cli runtime` has a runtime module for.
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeLanguage {
    /// `fission_rt.py`, imported by `decomp --lang python` output
    Python,
}

impl RuntimeLanguage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Python => "python",
        }
    }
}

/// `fission_cli runtime`: print or write the runtime module printed code imports.
#[derive(Args, Clone, Debug, PartialEq, Eq)]
pub struct RuntimeArgs {
    /// The output language whose runtime module to print or write
    // `language` is taken by the global `--language` (SLEIGH language ID).
    #[arg(value_enum, id = "runtime_language", value_name = "LANGUAGE")]
    pub language: RuntimeLanguage,
    /// Write the module here instead of stdout: a directory gets fission_rt.py, any other path is the file itself
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,
    /// Replace a file that differs from this build's module
    #[arg(long, requires = "out")]
    pub force: bool,
    /// Output the write report in JSON format
    #[arg(short, long, requires = "out")]
    pub json: bool,
}

/// `fission_cli schema`: describe the `--contract v1` envelope and error codes.
#[derive(Args, Clone, Debug, Default, PartialEq, Eq)]
pub struct SchemaArgs {
    /// Command to describe (see `--list`); omit for the envelope schema or whole-CLI capabilities
    pub command: Option<String>,
    /// List the commands that have a contract schema
    #[arg(long, conflicts_with_all = ["command", "error_codes", "capabilities"])]
    pub list: bool,
    /// Print the registry of stable error codes and their exit-code kinds
    #[arg(long = "error-codes", conflicts_with_all = ["command", "capabilities"])]
    pub error_codes: bool,
    /// Print the machine-readable effective capability catalog for this build
    #[arg(long, conflicts_with_all = ["list", "error_codes"])]
    pub capabilities: bool,
    /// Restrict `--capabilities` output to a single topic (`command_surface`, `ignored_flags`, `resource_status`, `feature_gates`, `build_identity`, `schemas`)
    #[arg(long, requires = "capabilities", value_name = "TOPIC")]
    pub topic: Option<String>,
    /// Output in JSON format (accepted for consistency; `schema` always emits JSON)
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptInvocation {
    pub verbose: bool,
    pub cmd: ScriptCmd,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScriptCmd {
    Check {
        script: PathBuf,
    },
    Run {
        binary: PathBuf,
        script: PathBuf,
        json: bool,
        /// Launch the binary under the emulator and give the script a
        /// `machine` to drive.
        emulator: bool,
        /// Snapshot interval for a recorded machine; 0 records nothing.
        record_interval: u64,
        /// Wall-clock budget in milliseconds.
        timeout_ms: Option<u64>,
        /// Operation count budget for Rhai evaluation.
        max_ops: Option<u64>,
        /// Maximum captured stdout/output bytes from the script.
        max_output_bytes: Option<usize>,
        /// Maximum number of `emit` findings the script may record.
        max_findings: Option<usize>,
    },
}

#[derive(Args, Clone, Debug, Default)]
struct CommonBinaryOutputArgs {
    /// Output in JSON format
    #[arg(short, long)]
    json: bool,

    /// Verbose output
    #[arg(short, long)]
    verbose: bool,
}

#[derive(Parser, Debug)]
#[command(name = "fission_cli")]
#[command(author = "Fission Dev Team")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(long_version = crate::cli::build_identity::long_version())]
#[command(about = "Rust-native binary analysis and decompilation")]
#[command(
    long_about = "Fission is a headless-first binary analysis and decompilation tool with explicit one-shot subcommands.\n\nCanonical human-facing entrypoints:\n  fission_cli info binary.exe\n  fission_cli list binary.exe --json\n  fission_cli disasm binary.exe --addr 0x1400\n  fission_cli raw-pcode binary.exe --addr 0x1400\n  fission_cli pcode-stages binary.exe --addr 0x1400 --json\n  fission_cli nir-stats binary.exe --addr 0x1400 --json\n  fission_cli pcode-topology binary.exe --addr 0x1400 --json\n  fission_cli decomp binary.exe --addr 0x1400\n  fission_cli strings binary.exe --min-len 6\n  fission_cli xrefs binary.exe --json\n  fission_cli callgraph binary.exe --json\n\nOperator-oriented inventory lives under:\n  fission_cli inventory <SUBCOMMAND> ...\n"
)]
#[command(arg_required_else_help = true)]
struct CliArgs {
    /// Override resource bundle root (signatures, detectors). Also read from FISSION_RESOURCE_ROOT.
    #[arg(long = "resource-root", global = true, value_name = "DIR")]
    resource_root: Option<PathBuf>,

    /// Add a directory of FID signature databases (`*.fn.fpk` packs or `*.fidbf`)
    /// and IDA FLIRT signature files (`*.sig`), searched after the bundled ones.
    /// Repeatable. Also read from
    /// FISSION_SIGNATURE_PATH (a platform path list). A directory that does not
    /// exist is an error, not a silent no-op.
    #[arg(long = "signature-path", global = true, value_name = "DIR")]
    signature_path: Vec<PathBuf>,

    /// Directory searched for the DLLs a PE imports from, after the image's own
    /// directory and in the order given. A PE that imports by ordinal
    /// (`ISGDI32.DLL!ISGDI32.DLL:Ordinal_102`) carries no name for the import;
    /// the DLL's export table does, and a name found there is recorded with the
    /// file it came from. File names match case-insensitively. Repeatable. A
    /// directory that does not exist is an error, not a silent no-op.
    #[arg(long = "library-path", global = true, value_name = "DIR")]
    library_path: Vec<PathBuf>,

    /// Force a specific SLEIGH language ID (`processor:endian:size:variant`,
    /// e.g. `PIC:LE:16:default`) instead of auto-detecting one from the
    /// binary's container format. Every language Fission's own lifter can
    /// run is a candidate (see `fission-sleigh`'s runtime-readiness audit),
    /// but most describe raw-firmware/embedded targets with no ELF/PE/
    /// Mach-O header to auto-detect from -- same as in Ghidra itself,
    /// those need to be picked explicitly. Skips auto-detection entirely
    /// when given, even for formats that would otherwise resolve fine.
    #[arg(long = "language", global = true, value_name = "LANG_ID")]
    language: Option<String>,

    /// Which architecture of a Mach-O universal ("fat") binary to analyse
    ///
    /// A universal file holds several architectures and every command sees
    /// only one of them. Without this the loader picks by preference --
    /// `info` marks which -- and on an Apple Silicon system binary that is
    /// `arm64e` beside an `x86_64` slice. Named the way `arch(1)` names
    /// them: `x86_64`, `arm64`, `arm64e`, `i386`, `armv7`.
    #[arg(long = "arch", global = true, value_name = "ARCH")]
    arch: Option<String>,

    /// Which member of an `ar` archive (`.a`, `.rlib`, `.lib`) to analyse
    ///
    /// An archive holds object files, and every command sees one of them.
    /// `info` on the archive itself lists the members; without this, any
    /// other command refuses the archive. A name that several members share
    /// takes `NAME@N` for the N-th of them. In a universal archive the
    /// member is taken from the `--arch` slice (or the preferred one).
    #[arg(long = "member", global = true, value_name = "NAME")]
    member: Option<String>,

    /// Load the file as a raw image (firmware, shellcode, a memory dump)
    /// mapped at this address, instead of parsing a container format.
    ///
    /// A raw image says nothing about what it holds, so `--language` is
    /// required with it. The whole file becomes one executable section
    /// starting at the base, and one function is seeded at `--entry`.
    #[arg(long = "base", global = true, value_name = "ADDR", value_parser = parse_hex_address)]
    raw_base: Option<u64>,

    /// Entry point of a raw image (`--base`); defaults to the base address
    #[arg(long = "entry", global = true, value_name = "ADDR", value_parser = parse_hex_address)]
    raw_entry: Option<u64>,

    /// Read decisions from this analysis database instead of the default one.
    ///
    /// It holds what someone chose about a binary -- names, notes,
    /// breakpoints -- and is the only thing this tool produces that cannot be
    /// re-derived by running again. By default it is the binary's own path
    /// with `.fission.json` appended, so work accumulates without anyone
    /// naming a file. (`--db` rather than `--project`, which `decomp` already
    /// uses for "emit one buildable translation unit".)
    #[arg(long = "db", global = true, value_name = "FILE")]
    analysis_db: Option<PathBuf>,

    /// Ignore the analysis database: report the binary as it is on disk.
    #[arg(long = "no-db", global = true)]
    no_analysis_db: bool,

    /// Analyse a packed file's own bytes instead of the image unpacked from it.
    ///
    /// When the file carries a packer Fission can undo statically (UPX on
    /// ELF and PE), commands analyse the original program rebuilt from it;
    /// nothing is executed and the file on disk is never changed. `info`
    /// reports which image was analysed. This flag turns that off, so the
    /// unpacking stub itself is what gets listed and decompiled.
    #[arg(long = "no-unpack", global = true)]
    no_unpack: bool,

    /// Machine-contract mode: one JSON envelope on stdout, typed exit codes.
    ///
    /// Only `v1` exists. Requires the command's own `--json`. Also read from
    /// FISSION_CONTRACT. See `fission_cli schema`. (Handled before parsing, so
    /// the value never reaches a command.)
    #[arg(long = "contract", global = true, value_name = "VERSION")]
    _contract: Option<String>,

    /// With `--contract v1`: exit 4 when some items of a batch failed.
    ///
    /// Without it a batch that produced at least one result exits 0 and lists
    /// the failures in the envelope.
    #[arg(long = "fail-on-partial", global = true)]
    _fail_on_partial: bool,

    #[command(subcommand)]
    command: CliCommand,
}

#[derive(Subcommand, Debug)]
enum CliCommand {
    /// Show binary metadata and inventory views
    Info(InfoArgs),
    /// List discovered functions
    List(ListArgs),
    /// Disassemble instructions or a full function
    Disasm(DisasmArgs),
    /// Emit Rust-Sleigh raw p-code for a function
    RawPcode(RawPcodeArgs),
    /// Emit Rust-Sleigh decode/NIR/render stage diagnostics for a function
    PcodeStages(PcodeStagesArgs),
    /// Emit canonical NIR build telemetry for a function
    NirStats(NirStatsArgs),
    /// Emit raw p-code CFG/topology diagnostics for a function
    PcodeTopology(PcodeTopologyArgs),
    /// Decompile one function or all discovered functions
    Decomp(DecompArgs),
    /// Extract binary strings
    Strings(StringsArgs),
    /// Hex dump of the bytes at an address
    Hex(HexArgs),
    /// Find where a byte pattern, string, or value occurs
    Search(SearchArgs),
    /// Change bytes at an address and write the result to a new file
    Patch(PatchArgs),
    /// Canonical cross-reference index (loader seeds + optional disassembly layer)
    Xrefs(XrefsArgs),
    /// Call graph (caller/callee relationships from xref analysis)
    Callgraph(CallgraphArgs),
    /// Source-to-sink call leads with per-call-site argument provenance
    Leads(LeadsArgs),
    /// Identify functions against bundled Ghidra FID (Function ID) signature databases
    Identify(IdentifyArgs),
    /// List the types (classes, structs, enums) the loader recovered from metadata
    Types(TypesArgs),
    /// Say what is at an address: function, section, symbols, relocations, source line
    Whatis(WhatisArgs),
    /// Look up a known API's prototype in the bundled type library
    Api(ApiArgs),
    /// Fuzzy function similarity (structural, not exact-match -- a BSim-inspired analog)
    Similar(SimilarArgs),
    /// Operator-oriented inventory and batch emitters
    Inventory(InventoryArgs),
    /// Inspect resolved resource paths and bundle-root candidates
    Resources(ResourcesArgs),
    /// Names, notes and breakpoints that survive between runs
    Db(DbArgs),
    /// Rhai scripts over read-only binary inventory (`binary.*`, `emit`)
    Script(ScriptArgs),
    /// Headless emulation and platform-native debugger operations
    #[command(
        long_about = "Headless debugger commands for emulated and native targets.\n\nNative debugging uses Linux ptrace on Linux builds; Windows uses the Win32 debug API (the `windows_native_debugger` feature, on by default) for x86-64 and WOW64 x86 processes; macOS native process control is not implemented. Run `fission_cli debug capabilities --json` to inspect the selected backend and operation support before use. Reported support does not guarantee target availability or operating-system permissions.\n"
    )]
    Debug(DebugArgs),
    /// Sandbox (emulator) execution
    Sandbox(SandboxArgs),
    /// Check the decompiled code against the machine code (emulator) and the solver
    #[command(
        long_about = "Check that a function's decompiled code computes what its machine code computes.

Three tiers, each stronger and slower than the one before:
  concrete      evaluate PreHIR and HIR on fixed boundary inputs and compare (no emulator, no solver; blind to a bug both share)
  ground-truth  call the real machine code in the emulator with seeded inputs and compare its return value with both trees
  symbolic      ask the solver to prove PreHIR and HIR equal for every input, or return a counterexample (loop-free functions only)

Every non-equivalent result carries its inputs, so a divergence can be replayed with the same --seed. Under --json, `tiers.<tier>` holds the result as fields: counterexamples, sample counts, run denominators (`ground_truth.denominators`) and the symbolic assurance band (`symbolic.assurance.band`: proven, conditionally_proven, path_validated, trace_validated, unverified) with the assumptions it rests on. Batch lines (--all, --addresses-file) carry the same fields under each tier name.

Nothing runs natively: the ground-truth tier executes in the emulator only.",
        after_help = "Examples:\n  fission_cli verify ./a.out --addr 0x1139 --json\n  fission_cli verify ./a.out --addr 0x1139 --tier symbolic --return-mode bit-pattern --check-paths --json\n  fission_cli verify ./a.out --addr 0x1139 --tier ground-truth --runs 64 --seed 7 --json\n  fission_cli verify ./a.out --all --tier ground-truth > verify.jsonl\n  fission_cli verify ./a.out --addresses-file addrs.txt > verify.jsonl"
    )]
    Verify(VerifyArgs),
    /// Describe the machine-readable CLI contract (envelope, error codes)
    #[command(
        long_about = "Describe the machine-readable CLI contract used with `--contract v1`.

With no arguments it prints the JSON Schema of the response envelope. `--list` names the commands the contract covers and `--error-codes` prints the registry of stable error codes with their kinds and exit codes.

Exit codes under `--contract v1`: 0 ok, 1 failed, 2 usage, 3 input, 4 partial (only with --fail-on-partial), 5 timeout, 6 environment, 70 internal.
"
    )]
    Schema(SchemaArgs),
    /// List the SLEIGH language IDs this build can lift (values for `--language`)
    Languages(LanguagesArgs),
    /// Call one function in the emulator with chosen arguments
    Call(CallArgs),
    /// Minimal observable state machine of a step function (experimental)
    Quotient(QuotientArgs),
    /// Import runtime traces and explain indirect targets with their provenance
    Evidence(EvidenceArgs),
    /// Build FID (Function ID) databases from your own libraries
    Fid(FidArgs),
    /// Fuzz a function or program in the emulator, guided by edge coverage
    Fuzz(FuzzArgs),
    /// Print the agent usage guide (SKILL.md) built into this binary, or install it for coding agents
    #[command(
        long_about = "Print the usage guide an AI agent should read before driving this CLI: the --contract v1 envelope, exit codes, the command sequence, and the traps measured on this build.\n\nThe text is compiled into the binary, so it always matches the version you are running.\n\nWith --install, write it as fission/SKILL.md into the user skill directory of each coding agent found in your home directory: Claude Code (~/.claude/skills), Codex (~/.agents/skills) and OpenCode (~/.config/opencode/skills). --dir installs into DIR/fission/SKILL.md instead. Nothing is fetched from the network, and a SKILL.md that differs from this build's copy is left alone unless --force is given.",
        after_help = "Examples:\n  fission_cli skill\n  fission_cli skill --install\n  fission_cli skill --install --dry-run\n  fission_cli skill --install --dir .claude/skills\n  fission_cli --contract v1 skill --install --json"
    )]
    Skill(SkillArgs),
    /// Print or write the runtime module that `decomp --lang python` output imports
    #[command(
        long_about = "Print the runtime module that code printed with `decomp --lang python` imports (`from fission_rt import *`), or write it to a file.\n\nThe module is compiled into the binary and uses only the Python standard library (CPython 3.10+). Its first line names its API number (`# fission_rt api 1`), which is the number the printed header asks for. --out DIR writes DIR/fission_rt.py; --out FILE writes FILE. A file that differs from this build's module is left alone unless --force is given; an identical one is not rewritten. Nothing is fetched from the network and nothing is executed.",
        after_help = "Examples:\n  fission_cli runtime python > fission_rt.py\n  fission_cli runtime python --out .\n  fission_cli runtime python --out lib/fission_rt.py --force\n  fission_cli --contract v1 runtime python --out . --json"
    )]
    Runtime(RuntimeArgs),
    /// Serve a few commands to AI agents as a Model Context Protocol server on stdio
    #[command(
        long_about = "Run a Model Context Protocol (MCP) server on stdin/stdout for AI agents (Claude Code, Codex, Cursor and other MCP clients).\n\nIt offers 27 tools: the read-only views (info, list_functions, decompile, xrefs, verify, disassemble, read_bytes, strings, search, whatis, types, callgraph, leads, identify, similar, program_metadata, raw_pcode, pcode_stages, api, languages, resources_status, db_query, evidence_explain), the emulated runs (call, sandbox, fuzz: guest code runs only inside Fission's emulator, under an instruction budget) and patch (writes a new file, never overwrites one). `--tools static` offers only the 22 tools that inspect and decompile: verify, call, sandbox, fuzz and patch are left out, so no tool runs guest code, not even in the emulator, and none writes a file. Each tool call runs `fission_cli --contract v1 <command> ... --json` as a child process and returns that envelope as the result, so a tool answers exactly what the command answers. The decompile result leaves out the per-item `preview_build_stats` and `preview_hint_stats` telemetry objects.\n\nGlobal flags given here (`--resource-root`, `--no-db`, `--db`, ...) are passed to every call. debug, script, quotient, schema, skill, fid build and the editing db and evidence commands are not tools and stay on the command line; `fission_cli skill` is the guide to all of them.",
        after_help = "Examples:\n  claude mcp add fission -- fission_cli mcp\n  codex mcp add fission -- fission_cli mcp\n  claude mcp add fission-static -- fission_cli mcp --tools static\n  fission_cli --resource-root /opt/fission/share/fission mcp"
    )]
    Mcp(McpArgs),
}

/// Which tools `fission_cli mcp` offers.
#[derive(clap::ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum McpToolSet {
    /// Every tool
    #[default]
    All,
    /// Static inspection and decompilation only: no tool runs guest code, not even in Fission's emulator, and none writes a file (no verify, call, sandbox, fuzz or patch)
    Static,
}

/// `fission_cli mcp`: serve tools to AI agents over stdio.
#[derive(Args, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct McpArgs {
    /// Which tools to offer
    #[arg(long, value_enum, value_name = "SET", default_value_t = McpToolSet::All)]
    pub tools: McpToolSet,
}

// ── Verify subcommand types ────────────────────────────────────────────────

/// Which verification tier(s) to run -- see `fission-dir`'s crate doc.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum VerifyTierArg {
    /// Concrete PreHIR-vs-HIR transition diagnostic (no solver, no emulator).
    Concrete,
    /// Emulator-grounded ground truth (real machine code as oracle).
    GroundTruth,
    /// Solver-backed symbolic DIR/HIR equivalence (loop-free only).
    Symbolic,
    /// All three tiers.
    All,
}

/// How the symbolic tier compares the two return values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum VerifyReturnModeArg {
    /// Compare mathematical integer values; a width or signedness
    /// difference is allowed but recorded as an assumption.
    LanguageValue,
    /// Require the same width and signedness on both sides.
    ExactScalar,
    /// Require the same width and compare raw bits.
    BitPattern,
}

/// The analysis database: what someone decided about a binary.
///
/// Everything else this tool prints is derived -- run it again and you get it
/// again. A name chosen for `FUN_00401230`, a note about why a loop matters,
/// a breakpoint that took an hour to find: none of that can be re-derived,
/// and this is where it goes. Every other command reads it automatically, so
/// a name set here shows up in `list`, `disasm` and `decomp` from then on.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
#[command(
    after_help = "Examples:\n  fission_cli db sample.exe name 0x401230 parse_header\n  fission_cli db sample.exe note 0x401244 'bounds check is off by one'\n  fission_cli db sample.exe show --json\n  fission_cli db sample.exe history --json\n  fission_cli db sample.exe undo --json"
)]
pub struct DbArgs {
    /// Binary the decisions are about
    pub binary: PathBuf,

    #[command(subcommand)]
    pub command: DbCommand,

    /// Output in JSON format
    #[arg(short, long, global = true)]
    pub json: bool,

    /// Where the decisions live, from the global `--db`; beside the binary
    /// when absent. Filled in after parsing, not a flag of its own.
    #[arg(skip)]
    pub project_path: Option<PathBuf>,
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum DbCommand {
    /// Name the function at an address
    Name {
        #[arg(value_parser = parse_hex_address)]
        addr: u64,
        name: String,
    },
    /// Forget a name, so the binary's own is used again
    RmName {
        #[arg(value_parser = parse_hex_address)]
        addr: u64,
    },
    /// Give a function a signature, e.g. `"int (char *buf, int len)"`
    ///
    /// It outranks both DWARF and inference, and propagates: a parameter
    /// typed `char *` reads as a string inside the function and at every
    /// call site.
    Sig {
        #[arg(value_parser = parse_hex_address)]
        addr: u64,
        /// `<return> (<type> <name>, ...)`, or just `(...)` to leave the
        /// return type alone. `void` and `()` both mean no parameters.
        signature: String,
    },
    /// Forget a signature
    RmSig {
        #[arg(value_parser = parse_hex_address)]
        addr: u64,
    },
    /// Attach a note to an address
    Note {
        #[arg(value_parser = parse_hex_address)]
        addr: u64,
        text: String,
    },
    /// Remove a note
    RmNote {
        #[arg(value_parser = parse_hex_address)]
        addr: u64,
    },
    /// Remember a breakpoint for the next debug session
    Bp {
        #[arg(value_parser = parse_hex_address)]
        addr: u64,
    },
    /// Forget a breakpoint
    RmBp {
        #[arg(value_parser = parse_hex_address)]
        addr: u64,
    },
    /// Remember a data watchpoint for the next debug session
    Watch {
        #[arg(value_parser = parse_hex_address)]
        addr: u64,
        /// Bytes watched from the address
        #[arg(long, default_value_t = 1)]
        size: u64,
        /// Also stop when the bytes are read
        #[arg(long)]
        read: bool,
        /// Do not stop when the bytes are written (with --read: reads only)
        #[arg(long, requires = "read")]
        no_write: bool,
    },
    /// Forget a watchpoint
    RmWatch {
        #[arg(value_parser = parse_hex_address)]
        addr: u64,
    },
    /// Show everything recorded
    Show,
    /// Show reversible edits, including the redo branch
    History,
    /// Undo the most recent applied edit
    Undo,
    /// Reapply the next undone edit
    Redo,
    /// Compare current decisions to another project for the same binary
    Diff { other: PathBuf },
    /// Report what `apply` would attach to the binary (`ProjectApplyReport`)
    ApplyReport,
    /// Inspect crash-recovery state (locks, temp files) and clean abandoned temps
    Recover {
        /// Also remove a stale lock file (after confirming it is not held by
        /// this process) before cleaning temporary staging files
        #[arg(long)]
        remove_stale_lock: bool,
        /// Inspect recovery state without removing lock or temporary files
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct VerifyArgs {
    /// Path to the binary to verify
    #[arg(value_name = "BINARY")]
    pub binary: PathBuf,

    /// Function address (hex, e.g. 0x140001530)
    #[arg(
        long,
        value_parser = parse_hex_address,
        required_unless_present_any = ["addresses_file", "all"],
        conflicts_with_all = ["addresses_file", "all"]
    )]
    pub addr: Option<u64>,

    /// Verify every function named in this file (one hex address per line)
    /// and print one JSON line per function, then a summary on stderr.
    #[arg(long, value_name = "FILE", conflicts_with = "all")]
    pub addresses_file: Option<PathBuf>,

    /// Verify every discovered user function, as `--addresses-file` does.
    #[arg(long)]
    pub all: bool,

    /// Function name (used for decompilation; cosmetic if it doesn't match
    /// the binary's own symbol)
    #[arg(long, default_value = "")]
    pub name: String,

    /// Which verification tier(s) to run
    #[arg(long, value_enum, default_value = "all")]
    pub tier: VerifyTierArg,

    /// Instruction budget for the ground-truth emulator tier
    #[arg(long, default_value_t = 1_000_000)]
    pub max_inst: u64,

    /// Runs per function for the ground-truth tier, each from its own
    /// initial state (arguments, registers and memory drawn from a fixed
    /// seed and the run number)
    #[arg(long, default_value_t = fission_dir::DEFAULT_RUNS)]
    pub runs: usize,

    /// Seed for the ground-truth tier's initial states. Run `n` of a seed is
    /// always the same state, so a divergence reported with its seed and run
    /// can be replayed; a different seed draws different arguments, registers
    /// and memory.
    #[arg(long, default_value_t = fission_dir::DEFAULT_SEED)]
    pub seed: u64,

    /// How the symbolic tier compares return values
    #[arg(long, value_enum, default_value = "language-value")]
    pub return_mode: VerifyReturnModeArg,

    /// Symbolic tier: re-check with the solver that the lowered paths cover
    /// every input exactly once, instead of trusting the lowering. Slower;
    /// the result is in `tiers.symbolic.assurance.obligations`.
    #[arg(long)]
    pub check_paths: bool,

    /// Symbolic tier: ask the solver whether each return path is reachable
    #[arg(long)]
    pub check_reachability: bool,

    /// Measure the verifier instead of the decompiler: for every tier that
    /// calls a function equivalent, re-run it on deliberately broken copies
    /// of the printed tree and report how many it catches (`mutation` in the
    /// JSON; a kill table on stderr for a batch). Costs one tier run per
    /// mutant.
    #[arg(long)]
    pub mutate: bool,

    /// With `--mutate`: mutants per operator per function, spread evenly
    /// over the body
    #[arg(long, default_value_t = 2, requires = "mutate")]
    pub mutate_sites: usize,

    /// Check the oracle, not the decompiler: run each function's lifted
    /// p-code on the emulator and on an independent small interpreter from
    /// the same state, and compare the registers and memory each leaves
    /// (`oracle_cross` in the JSON; a summary on stderr for a batch). Uses
    /// `--runs` and `--seed`.
    #[arg(long)]
    pub cross_check_oracle: bool,

    /// Emit the result as JSON instead of human-readable text
    #[arg(long)]
    pub json: bool,

    /// The global load flags, copied in by the canonical parser (never a
    /// flag of this command's own).
    #[arg(skip)]
    pub load: GlobalLoadFlags,
}

// ── Sandbox subcommand types ──────────────────────────────────────────────────

#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct SandboxArgs {
    /// Path to binary to run in sandbox (optional when using --srd-diff only)
    #[arg(value_name = "BINARY")]
    pub binary: Option<PathBuf>,

    /// Take a snapshot when execution reaches this address (the start of a
    /// translated block); write it with `--snapshot-out`
    #[arg(long, value_parser = parse_hex_address)]
    pub snapshot_at: Option<u64>,

    /// Write the `--snapshot-at` snapshot to this file, for `--restore-snapshot`
    ///
    /// Fails if the run never reached the address, rather than leaving no
    /// file and no word about it.
    #[arg(long, value_name = "FILE", requires = "snapshot_at")]
    pub snapshot_out: Option<PathBuf>,

    /// Restore a snapshot file (written by `--snapshot-out`) before executing
    #[arg(long, value_name = "FILE")]
    pub restore_snapshot: Option<PathBuf>,

    /// Maximum number of instructions to execute (for infinite loop prevention)
    #[arg(long)]
    pub max_inst: Option<u64>,

    /// Mock UTF-8 standard input: the argument itself is the text the guest reads
    /// (`--stdin-mock -` feeds the one character `-`, not this process's stdin; use
    /// `--stdin-file -` to pipe)
    #[arg(long, conflicts_with = "stdin_file")]
    pub stdin_mock: Option<String>,

    /// Read raw stdin bytes from FILE (`-` reads this process's stdin); conflicts with --stdin-mock
    #[arg(long, value_name = "FILE", conflicts_with = "stdin_mock")]
    pub stdin_file: Option<PathBuf>,

    /// Host filesystem the emulated program may open: `allow` (default: any
    /// existing host path, as dynamic-loader library search needs) or `deny`
    /// (only the binary and files this command was explicitly given)
    #[arg(long, value_enum, default_value_t = HostFilesArg::Allow)]
    pub host_files: HostFilesArg,

    /// Write the emulator's event trace as JSON lines to this file
    ///
    /// The trace records decode errors and high-level-emulation dispatches,
    /// not every executed instruction; use `--coverage` for which code ran
    /// and `--ttd-record`/`--ttd-seek` for the machine at a given step.
    #[arg(long)]
    pub dump_trace: Option<PathBuf>,

    /// Record TTD snapshot every N instructions (0 = disable)
    #[arg(long)]
    pub ttd_record: Option<u64>,

    /// Seek to a specific instruction step (via TTD) after execution halts
    ///
    /// Needs `--ttd-record`. The machine at that step -- registers, and any
    /// `--ttd-read` ranges -- is reported under `ttd_state` with `--json`.
    #[arg(long)]
    pub ttd_seek: Option<u64>,

    /// Memory to report after `--ttd-seek`, as `ADDR:SIZE` (hex address,
    /// decimal size); repeatable
    #[arg(long, value_name = "ADDR:SIZE", value_parser = parse_memory_range, requires = "ttd_seek")]
    pub ttd_read: Vec<(u64, usize)>,

    /// Enable concolic/symbolic path exploration on TTD (fork on CBranch)
    ///
    /// Standard input is the symbolic input. With `--json` the report's
    /// `symbolic` section lists each finished and found path with the input
    /// bytes that drive execution down it.
    #[arg(long)]
    pub sym_explore: bool,

    /// Exploration target: a path reaching this address is `found` and stops there
    #[arg(long, value_name = "ADDR", value_parser = parse_hex_address, requires = "sym_explore")]
    pub find: Option<u64>,

    /// Exploration dead end: a path reaching this address is dropped; repeatable
    #[arg(long, value_name = "ADDR", value_parser = parse_hex_address, requires = "find")]
    pub avoid: Vec<u64>,

    /// Exploration bound: how many rounds of stepping every live path
    #[arg(long, value_name = "N", default_value_t = 64, requires = "sym_explore")]
    pub sym_max_steps: u64,

    /// Treat Linux ELF argv[1..] strings as symbolic inputs for --sym-explore
    #[arg(long, requires = "sym_explore")]
    pub sym_argv: bool,

    /// Mark a guest memory range ADDR:SIZE as symbolic input for --sym-explore
    /// (repeatable; e.g. a loaded file buffer at a known address)
    #[arg(
        long = "sym-range",
        value_name = "ADDR:SIZE",
        value_parser = parse_memory_range,
        requires = "sym_explore"
    )]
    pub sym_ranges: Vec<(u64, usize)>,

    /// Accepted and ignored: the emulator has only the p-code interpreter
    /// now, so there is no other engine to choose. Kept so existing command
    /// lines keep working.
    #[arg(long, hide = true)]
    pub interp: bool,

    /// Stop the run after this many milliseconds of wall-clock time
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,

    /// Linux ELF: map the guest's own dynamic loader (`PT_INTERP`) from the
    /// host and let it bind imports, instead of emulating them
    ///
    /// Same as `FISSION_ENABLE_DYNLINK=1`. Needs the loader on this host, at
    /// the guest's path or at `--ld-so`.
    #[arg(long)]
    pub dynlink: bool,

    /// Host path of the dynamic loader for `--dynlink` (`FISSION_LD_SO`)
    #[arg(long, value_name = "PATH", requires = "dynlink")]
    pub ld_so: Option<PathBuf>,

    /// Directory searched first for the guest's `DT_NEEDED` libraries;
    /// repeatable (`FISSION_LIB_PATH`)
    #[arg(long, value_name = "DIR")]
    pub lib_path: Vec<PathBuf>,

    /// Bind PLT slots on first call instead of at load (`FISSION_LAZY_BIND=1`)
    #[arg(long)]
    pub lazy_bind: bool,

    /// Track where untrusted input flows
    ///
    /// Marks what the run reads from outside (`read`, `recvfrom`,
    /// `getrandom`) and reports when that data reaches a syscall. Also reports
    /// bounded control dependence when a tainted branch selects a value before
    /// a proven control-flow reconvergence. Reports label the dependency kind.
    /// At most 128 control scopes are tracked at once. With `--json`,
    /// `behavior.taint.control_tracking_complete` is false and
    /// `control_scopes_dropped` counts omitted scope activations after overflow.
    /// A true value only means this bound was not exceeded; it does not claim
    /// that every execution semantic was modeled.
    #[arg(long)]
    pub taint: bool,

    /// Mark a guest memory range as an untrusted taint source (`ADDR:SIZE`,
    /// hex address and decimal byte count; repeatable). Implies `--taint`.
    #[arg(long = "taint-range", value_name = "ADDR:SIZE", value_parser = parse_memory_range, conflicts_with = "sym_explore")]
    pub taint_ranges: Vec<(u64, usize)>,

    /// Also report which code the run reached (blocks, instructions, bytes)
    ///
    /// Costs one callback per translation block. The behaviour log -- syscalls
    /// and HLE calls, with arguments -- is always on and costs nothing extra.
    #[arg(long)]
    pub coverage: bool,

    /// Record every indirect call and jump with its target to this file
    ///
    /// The runtime trace for `evidence import`. Costs one callback per
    /// indirect transfer, and nothing when not given. Not available with
    /// symbolic exploration, which forces paths, or a restored snapshot,
    /// whose inputs are unknown.
    #[arg(long, value_name = "FILE", conflicts_with_all = ["sym_explore", "restore_snapshot"])]
    pub indirect_trace_out: Option<PathBuf>,

    /// Print sandbox metrics report as JSON on stdout
    #[arg(long)]
    pub json: bool,

    /// Write sandbox metrics report JSON to this path
    #[arg(long, value_name = "PATH")]
    pub metrics_out: Option<PathBuf>,

    /// Write Semantic Replay Diff snapshot JSON (owner-native run facts) to this path
    #[arg(long, value_name = "PATH")]
    pub srd_out: Option<PathBuf>,

    /// Label stored inside the SRD snapshot (default: binary file name)
    #[arg(long, value_name = "LABEL")]
    pub srd_label: Option<String>,

    /// Include static musl mallocng BSS probes in the SRD snapshot (fixture layout)
    #[arg(long)]
    pub srd_mallocng: bool,

    /// Diff two existing SRD snapshot JSON files and print the structured delta
    #[arg(long, value_name = "PATH", num_args = 2, value_names = ["LEFT", "RIGHT"])]
    pub srd_diff: Option<Vec<PathBuf>>,

    /// Write SRD delta JSON to this path (use with --srd-diff)
    #[arg(long, value_name = "PATH")]
    pub srd_diff_out: Option<PathBuf>,

    /// Max unimplemented opcode events allowed (budget gate; requires --max-unimpl-kinds or defaults kinds=16)
    #[arg(long)]
    pub max_unimpl_events: Option<u64>,

    /// Max distinct unimplemented opcode kinds allowed
    #[arg(long)]
    pub max_unimpl_kinds: Option<usize>,

    /// Max missing HLE procedures allowed (fake-success returns 0)
    #[arg(long)]
    pub max_hle_misses: Option<u64>,

    /// Max unknown Linux syscalls allowed (fake RAX=0 path)
    #[arg(long)]
    pub max_unknown_syscalls: Option<u64>,

    /// Exit non-zero when quality budget is exceeded (implies opcode defaults 0/0 if unset;
    /// HLE/syscall defaults to unlimited unless --max-hle-misses / --max-unknown-syscalls set)
    #[arg(long)]
    pub fail_on_budget: bool,

    /// argv[1..] for the guest program (argv[0] is the binary's own path)
    ///
    /// Without this the guest always sees `argc=1`, so any program that reads
    /// its own arguments -- `if (argc != 2) return 2;`, a crackme's password
    /// taken as `argv[1]` -- takes the same "wrong invocation" branch every
    /// run, regardless of what's actually being tested. Everything after `--`
    /// (or after the binary, if unambiguous) is passed through verbatim,
    /// including values that look like flags: `fission_cli sandbox ./a.out --
    /// -x password1` gives the guest `argv = ["a.out", "-x", "password1"]`.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,

    /// The global load flags, copied in by the canonical parser (never a
    /// flag of this command's own).
    #[arg(skip)]
    pub load: GlobalLoadFlags,
}

// ── AI subcommand types ───────────────────────────────────────────────────────

#[derive(Args, Debug)]
#[command(
    long_about = "Show binary metadata plus optional section/import/export inventories.\n\nUse this command for quick facts about the loaded binary without entering the decompilation path.",
    after_help = "Examples:\n  fission_cli info app.exe\n  fission_cli info app.exe --sections\n  fission_cli info app.exe --imports --json\n  fission_cli info app.exe --detections --json\n  fission_cli info app.exe --identity --json\n  fission_cli info app.exe --xrefs --json"
)]
struct InfoArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// Run integrated detection (section/import/string rules plus Detect It Easy signatures)
    #[arg(long)]
    detections: bool,

    /// Attach structured loader identity report (entropy, overlay, PE hints with evidence)
    #[arg(long)]
    identity: bool,

    /// Show section information
    #[arg(short = 'S', long)]
    sections: bool,

    /// List imported functions
    #[arg(short = 'I', long)]
    imports: bool,

    /// List exported functions
    #[arg(short = 'E', long)]
    exports: bool,

    /// Attach canonical xref index summary (JSON adds `xrefs`; text mode prints a short section)
    #[arg(long)]
    xrefs: bool,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(
    long_about = "List discovered functions for a binary.\n\nThis is the canonical function inventory surface for humans and automation.",
    after_help = "Examples:\n  fission_cli list app.exe\n  fission_cli list app.exe --json"
)]
struct ListArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// Include validated executable thunks and other non-user function units
    #[arg(long)]
    include_nonuser_functions: bool,

    /// Include per-function control-flow facts, noreturn flags, and discovery provenance
    #[arg(long)]
    facts: bool,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(group(
    clap::ArgGroup::new("disasm_target")
        .required(true)
        .args(["addr", "name"])
))]
#[command(
    long_about = "Disassemble instructions at a specific address or decode the full containing function.\n\nUse `--function` when you want function boundaries rather than a fixed instruction window. `--name` selects a function by its exact name, as `list` prints it, the same way `decomp --name` does.",
    after_help = "Examples:\n  fission_cli disasm app.exe --addr 0x140001000\n  fission_cli disasm app.exe --addr 0x140001000 --count 64\n  fission_cli disasm app.exe --addr 0x140001000 --function --json\n  fission_cli disasm app.exe --name main --function"
)]
struct DisasmArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// Address to disassemble
    #[arg(long, value_parser = parse_hex_address)]
    addr: Option<u64>,

    /// Disassemble the function with this exact name (see `list`); a name
    /// that is not found, or that stands for several addresses, is an error
    #[arg(long, value_name = "NAME", conflicts_with = "addr")]
    name: Option<String>,

    /// Disassemble the full function instead of a fixed instruction count
    #[arg(long)]
    function: bool,

    /// Number of instructions to disassemble
    #[arg(short = 'n', long, default_value_t = 20)]
    count: usize,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(
    long_about = "Emit Rust-Sleigh raw p-code for the function starting at or containing an address.\n\nThis is a diagnostic surface for SLEIGH/runtime parity and NIR admission debugging.",
    after_help = "Examples:\n  fission_cli raw-pcode app.exe --addr 0x140001000\n  fission_cli raw-pcode app.exe --addr 0x140001000 --json\n  fission_cli raw-pcode app.exe --addr 0x140001000 --max-bytes 1024 --instruction-limit 128"
)]
struct RawPcodeArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// Function entry address or low-bit encoded code pointer
    #[arg(long, value_parser = parse_hex_address, required = true)]
    addr: u64,

    /// Maximum bytes to read from the containing executable section
    #[arg(long, default_value_t = 4096)]
    max_bytes: usize,

    /// Maximum instructions to decode
    #[arg(long, default_value_t = 512)]
    instruction_limit: usize,

    /// Continue past indirect branches while lifting
    #[arg(long)]
    continue_past_indirect: bool,

    /// Run `PcodeOptimizer` passes before printing the lifted p-code
    #[arg(long)]
    optimize: bool,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(
    long_about = "Emit Rust-Sleigh decode, raw p-code, NIR, normalization, structuring, and render stage diagnostics for one function.\n\nThis reuses the canonical debug_decomp bundle shape so automation can compare stage status and telemetry without parsing rendered C-like output.",
    after_help = "Examples:\n  fission_cli pcode-stages app.exe --addr 0x140001000\n  fission_cli pcode-stages app.exe --addr 0x140001000 --json\n  fission_cli pcode-stages app.exe --addr 0x140001000 --max-bytes 1024 --instruction-limit 128"
)]
struct PcodeStagesArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// Function entry address or an address inside the function
    #[arg(long, value_parser = parse_hex_address, required = true)]
    addr: u64,

    /// Maximum bytes to decode from the function body
    #[arg(long, default_value_t = 0x4000)]
    max_bytes: usize,

    /// Maximum instructions to decode
    #[arg(long, default_value_t = 512)]
    instruction_limit: usize,

    /// Stop at indirect branches instead of continuing through the function body
    #[arg(long)]
    strict_indirect_stop: bool,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(
    long_about = "Emit the canonical flat NirBuildStats telemetry for one Rust-Sleigh decompilation.\n\nJSON mode preserves the public NirBuildStats field names used by automation and benchmark artifacts.",
    after_help = "Examples:\n  fission_cli nir-stats app.exe --addr 0x140001000\n  fission_cli nir-stats app.exe --addr 0x140001000 --json\n  fission_cli nir-stats app.exe --addr 0x140001000 --max-bytes 1024 --instruction-limit 128"
)]
struct NirStatsArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// Function entry address or an address inside the function
    #[arg(long, value_parser = parse_hex_address, required = true)]
    addr: u64,

    /// Maximum bytes to decode from the function body
    #[arg(long, default_value_t = 0x4000)]
    max_bytes: usize,

    /// Maximum instructions to decode
    #[arg(long, default_value_t = 512)]
    instruction_limit: usize,

    /// Stop at indirect branches instead of continuing through the function body
    #[arg(long)]
    strict_indirect_stop: bool,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(
    long_about = "Emit raw p-code block topology from the Rust-Sleigh pipeline without dumping every p-code op.\n\nUse this to inspect block count, edges, terminal opcodes, and per-block successors before NIR materialization or structuring changes.",
    after_help = "Examples:\n  fission_cli pcode-topology app.exe --addr 0x140001000\n  fission_cli pcode-topology app.exe --addr 0x140001000 --json\n  fission_cli pcode-topology app.exe --addr 0x140001000 --max-bytes 1024 --instruction-limit 128"
)]
struct PcodeTopologyArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// Function entry address or an address inside the function
    #[arg(long, value_parser = parse_hex_address, required = true)]
    addr: u64,

    /// Maximum bytes to decode from the function body
    #[arg(long, default_value_t = 0x4000)]
    max_bytes: usize,

    /// Maximum instructions to decode
    #[arg(long, default_value_t = 512)]
    instruction_limit: usize,

    /// Stop at indirect branches instead of continuing through the function body
    #[arg(long)]
    strict_indirect_stop: bool,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(
    long_about = "Change bytes at an address and write the result to a new file.\n\nWithout --output nothing is written: the change is reported so it can be checked first. The input is never modified, and an address the file does not actually store bytes for (a .bss, say) is refused rather than silently redirected into the header.\n\nA patched PE keeps its old checksum and invalidates any signature it carried.",
    after_help = "Examples:\n  fission_cli patch app.exe --addr 0x140001760 --nop 5\n  fission_cli patch app.exe --addr 0x140001760 --bytes \"31 c0 c3\" --output patched.exe"
)]
struct PatchArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// Virtual address to change
    #[arg(long, value_parser = parse_hex_address, required = true)]
    addr: u64,

    /// Replacement bytes as hex (e.g. "31 c0 c3" or 31c0c3)
    #[arg(long, value_name = "HEX", conflicts_with = "nop")]
    bytes: Option<String>,

    /// Replace this many bytes with the architecture's NOP
    #[arg(long, value_name = "N", conflicts_with = "bytes")]
    nop: Option<usize>,

    /// Write the patched copy here; without it nothing is written
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Allow --output to overwrite a file that already exists
    #[arg(long)]
    force: bool,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(
    long_about = "Find where a byte pattern, a string, or a value occurs.\n\nEvery other command starts from an address; this is the one that finds it. A magic constant, a crypto table, a signature's bytes, or a pointer to an address you already know. `--crypto` looks for the constants of well-known ciphers, hashes and checksums for you.",
    after_help = "Examples:\n  fission_cli search app.exe --crypto --xrefs\n  fission_cli search app.exe --bytes \"48 8b ?? 24\"\n  fission_cli search app.exe --text \"password\"\n  fission_cli search app.exe --value 0x140004000 --xrefs\n  fission_cli search app.exe --bytes 4889e5 --section .text --limit 20"
)]
struct SearchArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// Hex bytes, `??` for any byte (e.g. "48 8b ?? 24" or 488b0424)
    #[arg(long, value_name = "HEX")]
    bytes: Option<String>,

    /// Literal ASCII text
    #[arg(long, value_name = "TEXT")]
    text: Option<String>,

    /// A value, matched as its little- and big-endian encodings
    #[arg(long, value_parser = parse_hex_address, value_name = "VALUE")]
    value: Option<u64>,

    /// Width in bytes for --value (default: try both 4 and 8)
    #[arg(long, value_name = "N")]
    value_size: Option<usize>,

    /// Restrict to these sections (repeatable)
    #[arg(long = "section", value_name = "NAME")]
    sections: Vec<String>,

    /// Stop after this many matches
    #[arg(long, default_value_t = 100)]
    limit: usize,

    /// Also report which functions reference each match (runs disassembly)
    #[arg(long)]
    xrefs: bool,

    /// Find the constants of well-known ciphers, hashes and checksums
    /// (AES, SHA-1/256, MD5, CRC-32, ChaCha, TEA, MT19937, Base64)
    #[arg(long)]
    crypto: bool,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(
    long_about = "Dump the bytes at a virtual address, with the section they belong to.\n\nEvery other command speaks virtual addresses; this is the one that shows what is actually there. Use it to read a table an instruction indexes into, check a struct's layout, or confirm what a data reference points at.",
    after_help = "Examples:\n  fission_cli hex app.exe --addr 0x140004000\n  fission_cli hex app.exe --addr 0x140004000 --count 64\n  fission_cli hex app.exe --addr 0x140004000 --json"
)]
struct HexArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// Virtual address to dump from
    #[arg(long, value_parser = parse_hex_address, required = true)]
    addr: u64,

    /// Number of bytes to show
    #[arg(long, default_value_t = 256)]
    count: usize,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(
    long_about = "Extract printable strings from the binary image.",
    after_help = "Examples:\n  fission_cli strings app.exe\n  fission_cli strings app.exe --min-len 8 --json\n  fission_cli strings app.exe --contains error --context --json"
)]
struct StringsArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// Minimum string length
    #[arg(long = "min-len", default_value_t = 4)]
    min_len: usize,

    /// Also report which functions reference each string (runs disassembly)
    #[arg(long)]
    xrefs: bool,

    /// Include reference evidence and one-hop callers/callees; JSON is an envelope
    #[arg(long)]
    context: bool,

    /// Keep strings containing this literal text (case-sensitive)
    #[arg(long, value_name = "TEXT")]
    contains: Option<String>,

    /// Keep only strings in these sections (repeatable, e.g. --section .rdata)
    #[arg(long = "section", value_name = "NAME")]
    sections: Vec<String>,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(
    long_about = "Emit canonical cross-reference records (`fission-static::xref_index`): loader-derived seeds plus optional Sleigh disassembly and bounded p-code value-set layers.\n\nDisassembly and p-code require a usable load spec. `--pcode` enables the more expensive, conservative p-code layer; only complete function lifts and targets proven to be mapped addresses are emitted. Use `--no-disassembly` for loader anchors plus any explicitly requested p-code records.",
    after_help = "Examples:\n  fission_cli xrefs app.exe --json\n  fission_cli xrefs app.exe --no-disassembly --json\n  fission_cli xrefs app.exe --pcode --json\n  fission_cli xrefs app.exe --function 0x140001000 --json"
)]
struct XrefsArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// Skip Sleigh xref extraction (loader seeds only)
    #[arg(long)]
    no_disassembly: bool,

    /// Add bounded p-code value-set references with operation-level evidence
    #[arg(long)]
    pcode: bool,

    /// Include per-function xref slice for this function entry VA in JSON output
    #[arg(long, value_parser = parse_hex_address)]
    function: Option<u64>,

    /// Only rows that point at this address: "who references X"
    ///
    /// The question an agent asks first -- which code uses this string, this
    /// global, this function -- and the one the index could answer but no
    /// command would.
    #[arg(long = "to", value_parser = parse_hex_address)]
    to: Option<u64>,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(
    long_about = "Build a call graph from cross-reference analysis.\n\nEdges are aggregated from call-type xrefs discovered in the binary. Output includes callers and callees per function.",
    after_help = "Examples:\n  fission_cli callgraph app.exe\n  fission_cli callgraph app.exe --json\n  fission_cli callgraph app.exe --function 0x140001000 --json"
)]
struct CallgraphArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// Only this discovered function entry and its immediate relationships
    #[arg(long, value_parser = parse_hex_address)]
    function: Option<u64>,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(
    long_about = "List calls to dangerous sink imports (system, popen, exec*, strcpy, sprintf, memcpy, ...) with where each relevant argument came from -- a string literal, a constant, the caller's parameter N, a call's return value, a local buffer and the calls that filled it, or an explicit unknown -- and follow parameters to their callers, up to input-source imports (recv, read, fgets, getenv, ...).\n\nThe output is a lead list for manual review, never a vulnerability verdict. Argument slots come from the language's calling convention (cspec); budgets end a flow as `truncated`, never silently.",
    after_help = "Examples:\n  fission_cli leads httpd --json\n  fission_cli leads httpd --source nvram_get --source websGetVar:ret --json\n  fission_cli leads httpd --no-default-sinks --sink doSystemCmd:0 --max-depth 6"
)]
struct LeadsArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// Add a sink: `NAME` (argument slot 0) or `NAME:SLOT[,SLOT...]`
    #[arg(long = "sink", value_name = "NAME[:SLOTS]")]
    sinks: Vec<String>,

    /// Add a source: `NAME` / `NAME:ret` (taints the return value) or `NAME:outN` (fills the buffer in slot N)
    #[arg(long = "source", value_name = "NAME[:ret|:outN]")]
    sources: Vec<String>,

    /// Do not include the built-in sink table
    #[arg(long)]
    no_default_sinks: bool,

    /// Do not include the built-in source table
    #[arg(long)]
    no_default_sources: bool,

    /// Caller hops followed from a parameter (and call-graph path length)
    #[arg(long, default_value_t = 4)]
    max_depth: usize,

    /// Flows reported per sink call site
    #[arg(long, default_value_t = 16)]
    max_flows: usize,

    /// Callers followed per hop
    #[arg(long, default_value_t = 16)]
    max_callers: usize,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(
    long_about = "Identify functions against Ghidra FID (Function ID) signature databases. The legacy packs are an optional install (scripts/install-resources.sh fid; release archives ship bin/fission-install-resources), or use --signature-path to add your own databases.\n\nHashes each function's decoded instructions the same way Ghidra's FID service does (see MessageDigestFidHasher) and looks the hash up. x86-64 only; the specific-hash bonus isn't supported yet, so short functions rarely clear the acceptance threshold on full hash alone -- that's a missed identification, not a wrong one.\n\nIDA FLIRT `.sig` files found in a `--signature-path` directory are read as well and reported in a separate `flirt` block (JSON) or `flirt:` lines (text): the name a `.sig` gives a function nothing else has named. The FID counts are unchanged; without a `.sig` there is no `flirt` output.",
    after_help = "Examples:\n  fission_cli identify app.exe\n  fission_cli identify app.exe --json\n  fission_cli identify app.exe --function 0x140001000"
)]
struct IdentifyArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// Identify only this function entry VA instead of every discovered function
    #[arg(long, value_parser = parse_hex_address)]
    function: Option<u64>,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(
    long_about = "List the types the loader recovered from the binary's own metadata: C++ RTTI classes, DWARF and PDB structs and enums, Go types, Objective-C classes, Swift types, Rust vtables, and the container's header structures.\n\nEach type says which analysis produced it (`source`). Objective-C, Swift and Rust-vtable recovery have no test coverage yet, so those types carry `\"verified\": false`.",
    after_help = "Examples:\n  fission_cli types app.elf --json\n  fission_cli types app.elf --source dwarf --name point"
)]
struct TypesArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// Only types from this analysis (`cpp_rtti`, `dwarf`, `pdb`, `go`,
    /// `rust_vtable`, `objc`, `swift`, `pe_header`, `elf_header`, `te_header`, `mz_header`)
    #[arg(long, value_name = "SOURCE")]
    source: Option<String>,

    /// Only types whose name contains this (case-insensitive)
    #[arg(long, value_name = "TEXT")]
    name: Option<String>,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(
    long_about = "Say what is at an address in one call: the function containing it, the section or memory block, the symbols and relocations there, and the DWARF source line. (Names and notes recorded with `db` are shown by `db show`.)",
    after_help = "Examples:\n  fission_cli whatis app.elf --addr 0x401130 --json"
)]
struct WhatisArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// The address to describe
    #[arg(long, value_parser = parse_hex_address)]
    addr: u64,

    /// Include control-flow facts, noreturn status, and discovery provenance for the containing function
    #[arg(long)]
    facts: bool,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Clone, Debug, PartialEq, Eq)]
#[command(
    long_about = "Look up a known API (Windows API, C runtime) in the bundled type library and print its prototype: return type, parameter names and types, and whether it is variadic. No binary is needed.",
    after_help = "Examples:\n  fission_cli api CreateFileW\n  fission_cli api memcpy --json"
)]
pub struct ApiArgs {
    /// The symbol, constant/enum group (or `GROUP:VALUE`), or struct name
    pub name: String,

    /// Use the 32-bit library/layout instead of the 64-bit one
    #[arg(long = "32")]
    pub bits32: bool,

    /// Look up a Windows constant or enum group (`NAME`, or `GROUP:VALUE` to decode a value)
    #[arg(long = "const", conflicts_with_all = ["structure", "bits32"])]
    pub constant: bool,

    /// Look up a Windows/macOS struct layout from the bundled typeinfo corpus
    #[arg(long = "struct", conflicts_with = "constant")]
    pub structure: bool,

    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Args, Debug)]
#[command(
    long_about = "Fuzzy function similarity: find functions that are structurally similar but not byte-identical (different compiler/optimization level, renamed duplicate helper, patched-but-related versions).\n\nA Fission-native, BSim-inspired analog -- NOT a byte-compatible clone of Ghidra's BSim. Without `--index`, functions are compared within the input binary. Build or update a portable offline feature index with `--update-index`, then query it with `--index`. Index identity is based on binary content hash and function entry; names and paths are result provenance.",
    after_help = "Examples:\n  fission_cli similar app.exe\n  fission_cli similar app.exe --function 0x140001000\n  fission_cli similar app.exe --update-index corpus.json\n  fission_cli similar query.exe --index corpus.json --function 0x140001000 --json"
)]
struct SimilarArgs {
    /// Path to the binary file to analyze
    binary: PathBuf,

    /// Report similarity for only this function entry VA instead of all-pairs
    #[arg(long, value_parser = parse_hex_address)]
    function: Option<u64>,

    /// Max similar matches to report per function
    #[arg(long, default_value_t = 5)]
    top: usize,

    /// Query this versioned cross-binary similarity index instead of the
    /// current binary's in-memory corpus.
    #[arg(long, conflicts_with = "update_index")]
    index: Option<PathBuf>,

    /// Upsert all lifted functions from this binary into the index and exit.
    #[arg(long, conflicts_with_all = ["index", "function"])]
    update_index: Option<PathBuf>,

    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(
    long_about = "Inspect bundled runtime resources (signatures, type corpora, detectors).\n\nUse `resources status` to see candidate bundle roots and paths resolved via `PATHS`, and `resources notices` for the licences and notices of Fission and of the third-party data compiled into it.",
    after_help = "Examples:\n  fission_cli resources status\n  fission_cli resources status --json\n  fission_cli --resource-root /opt/fission-data resources status --json\n  fission_cli resources notices"
)]
struct ResourcesArgs {
    #[command(subcommand)]
    command: ResourcesCommand,
}

#[derive(Subcommand, Debug)]
enum ResourcesCommand {
    /// Show candidate bundle roots and resolved resource paths
    Status(ResourcesStatusArgs),
    /// Print the licences and notices of Fission and of the third-party data compiled into it
    Notices(ResourcesNoticesArgs),
}

#[derive(Args, Debug)]
struct ResourcesNoticesArgs {
    /// Output in JSON format
    #[arg(short, long)]
    json: bool,
}

#[derive(Args, Debug)]
struct ResourcesStatusArgs {
    #[command(flatten)]
    common: CommonBinaryOutputArgs,
}

#[derive(Args, Debug)]
#[command(
    long_about = "Compile-check or run embedded Rhai scripts against a loaded binary.\n\nScripts receive `binary` (path, format, functions, imports, …) and may call `emit` to record structured findings. Without `--emulator` a script only reads the file; with it the script also gets `machine`, the binary running in the emulator (never natively).",
    after_help = "Examples:\n  fission_cli script check --script scan.rhai\n  fission_cli script run app.exe --script scan.rhai --json\n  fission_cli script run app.elf --script trace.rhai --emulator --json"
)]
struct ScriptArgs {
    #[command(subcommand)]
    command: ScriptCommand,
}

#[derive(Subcommand, Debug)]
enum ScriptCommand {
    /// Syntax-check a Rhai script (no binary load)
    Check(ScriptCheckArgs),
    /// Load a binary, run Balanced discovery, then evaluate the script
    Run(ScriptRunArgs),
}

#[derive(Args, Debug)]
struct ScriptCheckArgs {
    /// Path to the `.rhai` script
    #[arg(long, value_name = "FILE")]
    script: PathBuf,

    #[arg(short, long)]
    verbose: bool,
}

#[derive(Args, Debug, Clone, PartialEq, Eq)]
struct ScriptRunArgs {
    /// Binary to analyze
    binary: PathBuf,

    /// Path to the `.rhai` script
    #[arg(long, value_name = "FILE")]
    script: PathBuf,

    /// Launch the binary under the emulator and give the script a `machine`
    /// to drive: breakpoints, stepping, watchpoints, registers, memory.
    ///
    /// This runs the program's instructions, emulated. Without it a script
    /// only reads the file.
    #[arg(long)]
    emulator: bool,

    /// Record the machine's execution so the script can call
    /// `machine.seek(step)` and `machine.back_step()` (needs `--emulator`)
    ///
    /// A snapshot is kept every `--record-interval` instructions, as in
    /// `debug --emulator session --record`. Costs memory in proportion to
    /// the writes the program makes.
    #[arg(long, requires = "emulator")]
    record: bool,

    /// Instructions between recorded snapshots (with `--record`)
    #[arg(
        long,
        value_name = "N",
        default_value_t = 64,
        requires = "record",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    record_interval: u64,

    /// Wall-clock budget in milliseconds.
    ///
    /// The default suits reading a binary's inventory. Running one takes
    /// longer, so `--emulator` raises it unless this says otherwise.
    #[arg(long, value_name = "MS")]
    timeout_ms: Option<u64>,

    /// Maximum Rhai operations before stopping (`ScriptLimits::max_operations`).
    /// Overrides the 1,000,000 (or 100,000,000 with `--emulator`) default.
    #[arg(long = "max-ops", value_name = "N", value_parser = parse_nonzero_u64)]
    max_ops: Option<u64>,

    /// Maximum captured script output bytes (`ScriptLimits::max_output_bytes`).
    #[arg(long = "max-output-bytes", value_name = "BYTES", value_parser = parse_nonzero_usize)]
    max_output_bytes: Option<usize>,

    /// Maximum findings a script may emit (`ScriptLimits::max_findings`).
    #[arg(long = "max-findings", value_name = "N", value_parser = parse_nonzero_usize)]
    max_findings: Option<usize>,

    #[arg(short, long)]
    json: bool,

    #[arg(short, long)]
    verbose: bool,
}

/// The full clap command tree, for tests that compare documentation to the CLI.
#[cfg(test)]
pub(crate) fn command_tree() -> clap::Command {
    <CliArgs as clap::CommandFactory>::command()
}

pub(crate) const CANONICAL_SUBCOMMANDS: &[&str] = &[
    "info",
    "list",
    "disasm",
    "raw-pcode",
    "pcode-stages",
    "nir-stats",
    "pcode-topology",
    "decomp",
    "strings",
    "hex",
    "search",
    "patch",
    "xrefs",
    "callgraph",
    "leads",
    "identify",
    "similar",
    "inventory",
    "resources",
    "script",
    "sandbox",
    "verify",
    "debug",
    "db",
    "schema",
    "skill",
    "runtime",
    "mcp",
    "languages",
    "call",
    "quotient",
    "evidence",
    "fid",
    "fuzz",
    "types",
    "whatis",
    "api",
];

pub(crate) fn canonical_clap_command() -> clap::Command {
    <CliArgs as clap::CommandFactory>::command()
}

pub fn parse_oneshot_args() -> ParsedInvocation {
    parse_oneshot_args_from(std::env::args_os())
}

pub fn parse_oneshot_args_from<I, T>(iter: I) -> ParsedInvocation
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let argv: Vec<OsString> = iter.into_iter().map(Into::into).collect();
    let mut matches = CliArgs::command().get_matches_from(argv);
    let argument_order = matches
        .subcommand_matches("call")
        .map(call_argument_order)
        .unwrap_or_default();
    let mut cli = CliArgs::from_arg_matches_mut(&mut matches).unwrap_or_else(|error| error.exit());
    if let CliCommand::Call(call) = &mut cli.command {
        call.argument_order = argument_order;
    }
    let (invocation, warnings) = finish_canonical(cli);
    for warning in warnings {
        eprintln!("{warning}");
    }
    invocation
}

/// Which global flags the command line carried.
struct GlobalFlagUse {
    library_path: bool,
    language: bool,
    arch: bool,
    member: bool,
    db: bool,
    no_db: bool,
    base: bool,
    entry: bool,
}

/// Primes the process-wide resource roots, normalizes the parse, and returns
/// it with the warnings for every flag the chosen command ignores.
fn finish_canonical(cli: CliArgs) -> (ParsedInvocation, Vec<String>) {
    fission_core::resource_roots::set_cli_resource_bundle_root(cli.resource_root.clone());
    fission_core::resource_roots::set_cli_signature_paths(cli.signature_path.clone());
    let language_override = cli.language.clone();
    let arch = cli.arch.clone();
    let member = cli.member.clone();
    let raw_base = cli.raw_base;
    let raw_entry = cli.raw_entry;
    let analysis_db = cli.analysis_db.clone();
    let no_analysis_db = cli.no_analysis_db;
    // Read by every command that loads a binary (see `cli::unpack`), not
    // just the one-shot ones, so it is set process-wide here.
    let no_unpack = cli.no_unpack;
    crate::cli::unpack::set_no_unpack(no_unpack);
    let library_paths = cli.library_path.clone();
    let used = GlobalFlagUse {
        library_path: !library_paths.is_empty(),
        language: language_override.is_some(),
        arch: arch.is_some(),
        member: member.is_some(),
        db: analysis_db.is_some(),
        no_db: no_analysis_db,
        base: raw_base.is_some(),
        entry: raw_entry.is_some(),
    };
    let load_flags = GlobalLoadFlags {
        language: language_override.clone(),
        arch: arch.clone(),
        member: member.clone(),
        raw_base,
        raw_entry,
        library_paths: library_paths.clone(),
        analysis_db: analysis_db.clone(),
        no_analysis_db,
    };
    let invocation = normalize_canonical(cli);
    let invocation = match invocation {
        ParsedInvocation::OneShot(mut parsed) => {
            parsed.language_override = language_override;
            parsed.library_paths = library_paths;
            parsed.arch = arch;
            parsed.member = member;
            parsed.raw_base = raw_base;
            parsed.raw_entry = raw_entry;
            parsed.analysis_db = analysis_db.clone();
            parsed.no_analysis_db = no_analysis_db;
            parsed.no_unpack = no_unpack;
            ParsedInvocation::OneShot(parsed)
        }
        ParsedInvocation::Call(mut call) => {
            call.load = load_flags;
            ParsedInvocation::Call(call)
        }
        ParsedInvocation::Verify(mut verify) => {
            verify.load = load_flags;
            ParsedInvocation::Verify(verify)
        }
        ParsedInvocation::Sandbox(mut sandbox) => {
            sandbox.load = load_flags;
            ParsedInvocation::Sandbox(sandbox)
        }
        ParsedInvocation::Db(mut db) => {
            db.project_path = analysis_db.clone();
            ParsedInvocation::Db(db)
        }
        // A session restores the breakpoints saved for its binary; the
        // global `--db` / `--no-db` say from where, or not at all.
        ParsedInvocation::Debug(mut debug) => {
            if let crate::cli::args::DebugCommand::Session(session) = &mut debug.command {
                session.analysis_db = analysis_db.clone();
                session.no_analysis_db = no_analysis_db;
            }
            ParsedInvocation::Debug(debug)
        }
        other => other,
    };
    let warnings = ignored_flag_warnings(&invocation, &used);
    (invocation, warnings)
}

/// Options the command line accepted but the chosen command cannot honor.
///
/// `--language`, `--arch`, `--member`, `--db` and `--no-db` are global, so clap
/// takes them on every subcommand, but only the one-shot analysis commands
/// (and `db`, for `--db`) act on them; `--base`/`--entry` load a raw image,
/// which only the one-shot analysis commands do. Dropping them without a word
/// makes a command appear to have run with the setting the caller asked for.
///
/// Which flags each command ignores is the table in `ignored_flags`, the same
/// one `schema --capabilities` publishes; this only decides which were given.
fn ignored_flag_warnings(invocation: &ParsedInvocation, used: &GlobalFlagUse) -> Vec<String> {
    use crate::cli::args::ignored_flags::{ignored_flags_for, ignored_warning};
    // (table key, name shown in the warning)
    let (key, shown) = match invocation {
        // The one-shot analysis commands honor every global flag.
        ParsedInvocation::OneShot(_) => return Vec::new(),
        ParsedInvocation::Debug(debug)
            if matches!(debug.command, crate::cli::args::DebugCommand::Session(_)) =>
        {
            ("debug session", "debug")
        }
        ParsedInvocation::Debug(_) => ("debug", "debug"),
        ParsedInvocation::Script(_) => ("script", "script"),
        ParsedInvocation::Sandbox(_) => ("sandbox", "sandbox"),
        ParsedInvocation::Verify(_) => ("verify", "verify"),
        ParsedInvocation::Db(_) => ("db", "db"),
        ParsedInvocation::ResourcesStatus { .. } | ParsedInvocation::ResourcesNotices { .. } => {
            ("resources", "resources")
        }
        ParsedInvocation::Schema(_) => ("schema", "schema"),
        ParsedInvocation::Skill(_) => ("skill", "skill"),
        ParsedInvocation::Runtime(_) => ("runtime", "runtime"),
        ParsedInvocation::Mcp(_) => ("mcp", "mcp"),
        ParsedInvocation::Languages(_) => ("languages", "languages"),
        ParsedInvocation::Call(_) => ("call", "call"),
        ParsedInvocation::Quotient(_) => ("quotient", "quotient"),
        ParsedInvocation::Evidence(_) => ("evidence", "evidence"),
        ParsedInvocation::Fid(_) => ("fid", "fid build"),
        ParsedInvocation::Fuzz(_) => ("fuzz", "fuzz"),
        ParsedInvocation::Api(_) => ("api", "api"),
    };
    let given = |flag: &str| match flag {
        "--language" => used.language,
        "--library-path" => used.library_path,
        "--arch" => used.arch,
        "--member" => used.member,
        "--db" => used.db,
        "--no-db" => used.no_db,
        "--base" => used.base,
        "--entry" => used.entry,
        _ => false,
    };
    ignored_flags_for(key)
        .iter()
        .filter(|entry| given(entry.flag))
        .map(|entry| ignored_warning(entry.flag, shown))
        .collect()
}

/// Test seam: parse `command` with the global `flags` before it and return the
/// flags the parser warns are ignored.
#[cfg(test)]
pub(crate) fn runtime_ignored_flags_for_test(
    command: &str,
    flags: &[&str],
) -> std::collections::BTreeSet<String> {
    // The smallest valid argument tail per command; the first that parses wins.
    const TAILS: &[&[&str]] = &[
        &[],
        &["bin"],
        &["bin", "--addr", "0x1000"],
        &["bin", "show"],
        &["bin", "--addr", "0x1000", "--nop", "1"],
        &["status"],
        &["check", "--script", "s.rhai"],
        &[
            "function-facts",
            "bin",
            "--output-jsonl",
            "/dev/null",
            "--summary-json",
            "/dev/null",
        ],
        &["explain", "bin", "--addr", "0x1000", "--store", "s.json"],
        &["build", "lib.a", "-o", "out"],
        &["strlen"],
        &["capabilities"],
        &["python"],
    ];
    for tail in TAILS {
        let argv: Vec<&str> = ["fission_cli"]
            .into_iter()
            .chain(flags.iter().copied())
            .chain([command])
            .chain(tail.iter().copied())
            .collect();
        if let Ok(cli) = <CliArgs as clap::Parser>::try_parse_from(&argv) {
            let (_, warnings) = finish_canonical(cli);
            return warnings
                .iter()
                .filter_map(|w| w.split('`').nth(1).map(str::to_string))
                .collect();
        }
    }
    panic!("no argument tail parses `{command}`");
}

fn normalize_canonical(cli: CliArgs) -> ParsedInvocation {
    match cli.command {
        CliCommand::Script(script) => {
            let invocation = match script.command {
                ScriptCommand::Check(c) => ScriptInvocation {
                    verbose: c.verbose,
                    cmd: ScriptCmd::Check { script: c.script },
                },
                ScriptCommand::Run(r) => ScriptInvocation {
                    verbose: r.verbose,
                    cmd: ScriptCmd::Run {
                        binary: r.binary,
                        script: r.script,
                        json: r.json,
                        emulator: r.emulator,
                        record_interval: if r.record { r.record_interval } else { 0 },
                        timeout_ms: r.timeout_ms,
                        max_ops: r.max_ops,
                        max_output_bytes: r.max_output_bytes,
                        max_findings: r.max_findings,
                    },
                },
            };
            ParsedInvocation::Script(invocation)
        }
        CliCommand::Db(db) => ParsedInvocation::Db(db),
        CliCommand::Resources(resources) => match resources.command {
            ResourcesCommand::Status(s) => ParsedInvocation::ResourcesStatus {
                json: s.common.json,
                verbose: s.common.verbose,
            },
            ResourcesCommand::Notices(n) => ParsedInvocation::ResourcesNotices { json: n.json },
        },
        cmd => {
            let args = match cmd {
                CliCommand::Info(info) => {
                    let mut args = OneShotArgs::with_binary(info.binary);
                    args.json = info.common.json;
                    args.verbose = info.common.verbose;
                    args.sections = info.sections;
                    args.imports = info.imports;
                    args.exports = info.exports;
                    args.info_detections = info.detections;
                    args.info_identity = info.identity;
                    args.info_xrefs = info.xrefs;
                    args.info = !args.sections && !args.imports && !args.exports;
                    args
                }
                CliCommand::List(list) => {
                    let mut args = OneShotArgs::with_binary(list.binary);
                    args.list = true;
                    args.list_facts = list.facts;
                    args.json = list.common.json;
                    args.verbose = list.common.verbose;
                    args.include_nonuser_functions = list.include_nonuser_functions;
                    args
                }
                CliCommand::Disasm(disasm) => {
                    let mut args = OneShotArgs::with_binary(disasm.binary);
                    args.count = disasm.count;
                    args.json = disasm.common.json;
                    args.verbose = disasm.common.verbose;
                    // `--name` is resolved to an address once the binary is
                    // loaded (see `execute_command`); until then the target is
                    // carried in `function_name`, as `decomp --name` does.
                    args.function_name = disasm.name;
                    args.disasm_by_name = args.function_name.is_some();
                    args.disasm_whole_function = disasm.function;
                    match (disasm.addr, disasm.function) {
                        (Some(addr), true) => args.disasm_function = Some(addr),
                        (Some(addr), false) => args.disasm = Some(addr),
                        (None, _) => {}
                    }
                    args
                }
                CliCommand::RawPcode(raw_pcode) => {
                    let mut args = OneShotArgs::with_binary(raw_pcode.binary);
                    args.raw_pcode = Some(raw_pcode.addr);
                    args.raw_pcode_max_bytes = raw_pcode.max_bytes;
                    args.raw_pcode_instruction_limit = raw_pcode.instruction_limit;
                    args.raw_pcode_continue_past_indirect = raw_pcode.continue_past_indirect;
                    args.raw_pcode_optimize = raw_pcode.optimize;
                    args.json = raw_pcode.common.json;
                    args.verbose = raw_pcode.common.verbose;
                    args
                }
                CliCommand::PcodeStages(stages) => {
                    let mut args = OneShotArgs::with_binary(stages.binary);
                    args.pcode_stages = Some(stages.addr);
                    args.pcode_stages_max_bytes = stages.max_bytes;
                    args.pcode_stages_instruction_limit = stages.instruction_limit;
                    args.pcode_stages_strict_indirect_stop = stages.strict_indirect_stop;
                    args.json = stages.common.json;
                    args.verbose = stages.common.verbose;
                    args
                }
                CliCommand::NirStats(stats) => {
                    let mut args = OneShotArgs::with_binary(stats.binary);
                    args.nir_stats = Some(stats.addr);
                    args.nir_stats_max_bytes = stats.max_bytes;
                    args.nir_stats_instruction_limit = stats.instruction_limit;
                    args.nir_stats_strict_indirect_stop = stats.strict_indirect_stop;
                    args.json = stats.common.json;
                    args.verbose = stats.common.verbose;
                    args
                }
                CliCommand::PcodeTopology(topology) => {
                    let mut args = OneShotArgs::with_binary(topology.binary);
                    args.pcode_topology = Some(topology.addr);
                    args.pcode_topology_max_bytes = topology.max_bytes;
                    args.pcode_topology_instruction_limit = topology.instruction_limit;
                    args.pcode_topology_strict_indirect_stop = topology.strict_indirect_stop;
                    args.json = topology.common.json;
                    args.verbose = topology.common.verbose;
                    args
                }
                CliCommand::Decomp(decomp) => {
                    let mut args = OneShotArgs::with_binary(decomp.binary);
                    args.address = decomp.addr;
                    args.function_name = decomp.name;
                    args.project = decomp.project;
                    args.decomp_all =
                        decomp.all || decomp.project || decomp.addresses_file.is_some();
                    args.addresses_file = decomp.addresses_file;
                    args.decomp_limit = decomp.limit;
                    args.decomp_jobs = decomp.jobs;
                    args.include_nonuser_functions = decomp.include_nonuser_functions;
                    // clap's value_parser admits only the names `parse` knows.
                    args.output_language =
                        fission_decompiler::OutputLanguage::parse(&decomp.lang).unwrap_or_default();
                    args.prehir = decomp.prehir;
                    args.timeout_ms = decomp.timeout_ms;
                    args.work_limits = decomp.work_limit;
                    args.json = decomp.json;
                    args.output = decomp.output;
                    args.verbose = decomp.verbose;
                    args.no_header = decomp.no_header;
                    args.no_warnings = decomp.no_warnings;
                    args.ghidra_compat = decomp.ghidra_compat;
                    args.no_stats = decomp.no_stats;
                    args.benchmark = decomp.benchmark;
                    args.debug_decomp = decomp.debug_decomp;
                    args.debug_decomp_bundle = decomp.debug_decomp_bundle;
                    args
                }
                CliCommand::Patch(patch) => {
                    let mut args = OneShotArgs::with_binary(patch.binary);
                    args.patch = Some(crate::cli::oneshot::PatchRequest {
                        address: patch.addr,
                        bytes: patch.bytes,
                        nop: patch.nop,
                        output: patch.output,
                        force: patch.force,
                    });
                    args.json = patch.common.json;
                    args.verbose = patch.common.verbose;
                    args
                }
                CliCommand::Search(search) => {
                    let mut args = OneShotArgs::with_binary(search.binary);
                    args.search = Some(crate::cli::oneshot::SearchQuery {
                        bytes: search.bytes,
                        text: search.text,
                        value: search.value,
                        value_size: search.value_size.unwrap_or(0),
                        sections: search.sections,
                        limit: search.limit,
                        with_xrefs: search.xrefs,
                        crypto: search.crypto,
                    });
                    args.json = search.common.json;
                    args.verbose = search.common.verbose;
                    args
                }
                CliCommand::Hex(hex) => {
                    let mut args = OneShotArgs::with_binary(hex.binary);
                    args.hex_addr = Some(hex.addr);
                    args.hex_count = hex.count;
                    args.json = hex.common.json;
                    args.verbose = hex.common.verbose;
                    args
                }
                CliCommand::Strings(strings) => {
                    let mut args = OneShotArgs::with_binary(strings.binary);
                    args.strings = Some(strings.min_len);
                    args.strings_xrefs = strings.xrefs;
                    args.strings_context = strings.context;
                    args.strings_contains = strings.contains;
                    args.strings_sections = strings.sections;
                    args.json = strings.common.json;
                    args.verbose = strings.common.verbose;
                    args
                }
                CliCommand::Xrefs(xrefs) => {
                    let mut args = OneShotArgs::with_binary(xrefs.binary);
                    args.xrefs_cmd = true;
                    args.xref_no_disassembly = xrefs.no_disassembly;
                    args.xref_pcode = xrefs.pcode;
                    args.xref_function = xrefs.function;
                    args.xref_to = xrefs.to;
                    args.json = xrefs.common.json;
                    args.verbose = xrefs.common.verbose;
                    args
                }
                CliCommand::Callgraph(callgraph) => {
                    let mut args = OneShotArgs::with_binary(callgraph.binary);
                    args.callgraph_cmd = true;
                    args.callgraph_function = callgraph.function;
                    args.json = callgraph.common.json;
                    args.verbose = callgraph.common.verbose;
                    args
                }
                CliCommand::Leads(leads) => {
                    let mut args = OneShotArgs::with_binary(leads.binary);
                    args.leads = Some(crate::cli::oneshot::LeadsOptions {
                        sinks: leads.sinks,
                        sources: leads.sources,
                        no_default_sinks: leads.no_default_sinks,
                        no_default_sources: leads.no_default_sources,
                        max_depth: leads.max_depth,
                        max_flows: leads.max_flows,
                        max_callers: leads.max_callers,
                    });
                    args.json = leads.common.json;
                    args.verbose = leads.common.verbose;
                    args
                }
                CliCommand::Types(types) => {
                    let mut args = OneShotArgs::with_binary(types.binary);
                    args.lookup = Some(crate::cli::oneshot::LookupQuery::Types {
                        source: types.source,
                        name: types.name,
                    });
                    args.json = types.common.json;
                    args.verbose = types.common.verbose;
                    args
                }
                CliCommand::Whatis(whatis) => {
                    let mut args = OneShotArgs::with_binary(whatis.binary);
                    args.lookup = Some(crate::cli::oneshot::LookupQuery::Whatis {
                        address: whatis.addr,
                        facts: whatis.facts,
                    });
                    args.json = whatis.common.json;
                    args.verbose = whatis.common.verbose;
                    args
                }
                CliCommand::Api(api) => return ParsedInvocation::Api(api),
                CliCommand::Identify(identify) => {
                    let mut args = OneShotArgs::with_binary(identify.binary);
                    args.identify_cmd = true;
                    args.identify_function = identify.function;
                    args.json = identify.common.json;
                    args.verbose = identify.common.verbose;
                    args
                }
                CliCommand::Similar(similar) => {
                    let mut args = OneShotArgs::with_binary(similar.binary);
                    args.similar_cmd = true;
                    args.similar_function = similar.function;
                    args.similar_top_k = similar.top;
                    args.similar_index = similar.index;
                    args.similar_update_index = similar.update_index;
                    args.json = similar.common.json;
                    args.verbose = similar.common.verbose;
                    args
                }
                CliCommand::Inventory(inventory) => match inventory.command {
                    InventoryCommand::ProgramMetadata(metadata) => {
                        let mut args = OneShotArgs::with_binary(metadata.binary);
                        args.emit_program_metadata = true;
                        args.output = metadata.output;
                        args.json = true;
                        args
                    }
                    InventoryCommand::FunctionFacts(facts) => {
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
                    InventoryCommand::PreviewCandidates(preview) => {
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
                },
                CliCommand::Debug(debug) => {
                    return ParsedInvocation::Debug(debug);
                }
                CliCommand::Sandbox(sandbox) => return ParsedInvocation::Sandbox(sandbox),
                CliCommand::Verify(verify) => return ParsedInvocation::Verify(verify),
                CliCommand::Schema(schema) => return ParsedInvocation::Schema(schema),
                CliCommand::Skill(skill) => return ParsedInvocation::Skill(skill),
                CliCommand::Runtime(runtime) => return ParsedInvocation::Runtime(runtime),
                CliCommand::Mcp(mcp) => return ParsedInvocation::Mcp(mcp),
                CliCommand::Languages(languages) => {
                    return ParsedInvocation::Languages(languages);
                }
                CliCommand::Call(call) => return ParsedInvocation::Call(call),
                CliCommand::Quotient(quotient) => return ParsedInvocation::Quotient(quotient),
                CliCommand::Evidence(evidence) => return ParsedInvocation::Evidence(evidence),
                CliCommand::Fid(fid) => return ParsedInvocation::Fid(fid),
                CliCommand::Fuzz(fuzz) => return ParsedInvocation::Fuzz(fuzz),
                CliCommand::Script(_) => unreachable!("script branch handled above"),
                CliCommand::Resources(_) => unreachable!("resources branch handled above"),
                CliCommand::Db(_) => unreachable!("db branch handled above"),
            };
            ParsedInvocation::OneShot(args)
        }
    }
}

// Re-export debug CLI types so existing consumers don't change paths
mod debug;
#[allow(unused_imports)]
pub use debug::{
    DebugAllocArgs, DebugArgs, DebugAttachArgs, DebugBpArgs, DebugBpListArgs,
    DebugCapabilitiesArgs, DebugCommand, DebugDllBpArgs, DebugEventArgs, DebugExBpArgs,
    DebugFindArgs, DebugFlagArgs, DebugFreeArgs, DebugHwBpArgs, DebugInitArgs, DebugJsonArgs,
    DebugMemBpArgs, DebugModuleArgs, DebugModulesArgs, DebugProtectArgs, DebugReadArgs,
    DebugSessionArgs, DebugSetRegArgs, DebugStackPeekArgs, DebugStackPopArgs, DebugStackPushArgs,
    DebugSwitchThreadArgs, DebugWriteArgs, HwBpKindArg, MemoryBpKindArg,
};

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    /// `CANONICAL_SUBCOMMANDS` routes argv to this parser and is what
    /// `schema --list` advertises; it must name exactly the subcommands the
    /// parser has, or a removed command stays advertised (as `ai` did).
    #[test]
    fn canonical_subcommands_match_the_parser() {
        use clap::CommandFactory;
        let parser: std::collections::BTreeSet<String> = CliArgs::command()
            .get_subcommands()
            .map(|c| c.get_name().to_string())
            .collect();
        let listed: std::collections::BTreeSet<String> = CANONICAL_SUBCOMMANDS
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(listed, parser);
    }

    fn parse_canonical(args: &[&str]) -> OneShotArgs {
        match parse_oneshot_args_from(args.iter().copied()) {
            ParsedInvocation::OneShot(p) => p,
            ParsedInvocation::Script(_) => panic!("expected one-shot canonical parse"),
            ParsedInvocation::ResourcesStatus { .. }
            | ParsedInvocation::ResourcesNotices { .. } => {
                panic!("expected one-shot canonical parse")
            }
            ParsedInvocation::Debug(_) => panic!("expected one-shot canonical parse"),
            ParsedInvocation::Db(_) => panic!("expected one-shot canonical parse"),
            ParsedInvocation::Sandbox(_) => panic!("expected one-shot canonical parse"),
            ParsedInvocation::Verify(_) => panic!("expected one-shot canonical parse"),
            ParsedInvocation::Schema(_) => panic!("expected one-shot canonical parse"),
            ParsedInvocation::Skill(_) => panic!("expected one-shot canonical parse"),
            ParsedInvocation::Runtime(_) => panic!("expected one-shot canonical parse"),
            ParsedInvocation::Mcp(_) => panic!("expected one-shot canonical parse"),
            ParsedInvocation::Languages(_) => panic!("expected one-shot canonical parse"),
            ParsedInvocation::Call(_) => panic!("expected one-shot canonical parse"),
            ParsedInvocation::Api(_) => panic!("expected one-shot canonical parse"),
            ParsedInvocation::Quotient(_) => panic!("expected one-shot canonical parse"),
            ParsedInvocation::Evidence(_) => panic!("expected one-shot canonical parse"),
            ParsedInvocation::Fid(_) => panic!("expected one-shot canonical parse"),
            ParsedInvocation::Fuzz(_) => panic!("expected one-shot canonical parse"),
        }
    }

    #[test]
    fn call_argument_kinds_keep_their_command_line_order() {
        let ParsedInvocation::Call(args) = parse_oneshot_args_from([
            "fission_cli",
            "call",
            "binary",
            "--addr",
            "0x1000",
            "--arg-str",
            "text",
            "--arg",
            "7",
            "--arg-bytes",
            "00ff",
        ]) else {
            panic!("call invocation expected");
        };
        assert_eq!(args.args, vec![7]);
        assert_eq!(args.arg_strs, vec!["text"]);
        assert_eq!(args.arg_bytes, vec![vec![0, 255]]);
        assert_eq!(
            args.argument_order,
            vec![
                CallArgumentPosition {
                    kind: CallArgumentKind::String,
                    value_index: 0,
                },
                CallArgumentPosition {
                    kind: CallArgumentKind::Integer,
                    value_index: 0,
                },
                CallArgumentPosition {
                    kind: CallArgumentKind::Bytes,
                    value_index: 0,
                },
            ]
        );
    }

    #[test]
    fn call_byte_arguments_require_complete_hex_bytes() {
        assert_eq!(parse_call_bytes("0x410042"), Ok(vec![0x41, 0, 0x42]));
        assert!(parse_call_bytes("abc").is_err());
        assert!(parse_call_bytes("gg").is_err());
    }

    #[test]
    fn stdin_mock_help_says_it_is_literal_text_and_points_to_stdin_file_for_pipes() {
        let command = CliArgs::command();
        let sandbox = command
            .find_subcommand("sandbox")
            .expect("sandbox subcommand");
        let help = sandbox
            .get_arguments()
            .find(|arg| arg.get_id() == "stdin_mock")
            .and_then(|arg| arg.get_help())
            .expect("--stdin-mock help")
            .to_string();
        assert!(help.contains("--stdin-file -"), "{help}");
    }

    #[test]
    fn sandbox_stdin_sources_are_mutually_exclusive() {
        assert!(
            CliArgs::command()
                .try_get_matches_from([
                    "fission_cli",
                    "sandbox",
                    "binary",
                    "--stdin-file",
                    "input.bin",
                    "--stdin-mock",
                    "text",
                ])
                .is_err()
        );
    }

    #[test]
    fn quotient_ports_and_context_bytes_parse() {
        assert_eq!(
            parse_input_port("cmd:1:8"),
            Ok(QuotientInputArg {
                name: "cmd".to_string(),
                arg_index: 1,
                bits: 8,
            })
        );
        for bad in ["cmd:1:7", "cmd:1:72", "cmd:1", ":1:8", "cmd:-1:8"] {
            assert!(parse_input_port(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_hex_bytes("0x0102ff"), Ok(HexBytes(vec![1, 2, 0xff])));
        assert!(parse_hex_bytes("012").is_err());
        assert!(parse_hex_bytes("zz").is_err());

        let ParsedInvocation::Quotient(args) = parse_oneshot_args_from([
            "fission_cli",
            "quotient",
            "a.elf",
            "--addr",
            "0x1000",
            "--input",
            "cmd:1:8",
            "--input",
            "key:2:32",
            "--horizon",
            "6",
        ]) else {
            panic!("expected quotient");
        };
        assert_eq!(args.addr, Some(0x1000));
        assert_eq!(args.inputs.len(), 2);
        assert_eq!(args.horizon, 6);
        assert_eq!((args.context_arg, args.context_bytes), (0, 8));
    }

    #[test]
    fn decomp_work_limit_flags_reach_the_normalized_args_in_order() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "decomp",
            "bin.exe",
            "--addr",
            "0x401000",
            "--work-limit",
            "structuring_total_work=10",
            "--work-limit",
            "sese_region_proof_calls=5",
        ]);
        let overrides = overrides_with_flags(
            fission_core::WorkLimitOverrides::default(),
            &parsed.work_limits,
        );
        assert_eq!(parsed.work_limits.len(), 2);
        assert_eq!(overrides.structuring_total_work, Some(10));
        assert_eq!(overrides.sese_region_proof_calls, Some(5));
    }

    #[test]
    fn decomp_without_work_limit_flags_carries_none() {
        let parsed = parse_canonical(&["fission_cli", "decomp", "bin.exe", "--addr", "0x401000"]);
        assert!(parsed.work_limits.is_empty());
    }

    #[test]
    fn a_malformed_work_limit_is_rejected_at_parse_time() {
        for bad in [
            "structuring_total_work",
            "nope=3",
            "structuring_total_work=-4",
        ] {
            let err = CliArgs::try_parse_from([
                "fission_cli",
                "decomp",
                "bin.exe",
                "--addr",
                "0x401000",
                "--work-limit",
                bad,
            ])
            .expect_err(bad);
            assert_eq!(err.kind(), ErrorKind::ValueValidation, "{bad}");
        }
    }

    #[test]
    fn sandbox_trailing_args_reach_the_guest() {
        // Without this, `sandbox`'s guest process always saw `argc == 1`
        // (only its own path) regardless of what the user typed, so any
        // program that branches on its own arguments -- `if (argc != 2)
        // return 2;`, a crackme reading `argv[1]` as the candidate password
        // -- took the same "wrong invocation" path on every single run.
        let ParsedInvocation::Sandbox(args) =
            parse_oneshot_args_from(["fission_cli", "sandbox", "app.exe", "--", "pass1"])
        else {
            panic!("expected a sandbox invocation");
        };
        assert_eq!(args.args, vec!["pass1".to_string()]);

        // A value that looks like a flag must still reach argv verbatim
        // (`allow_hyphen_values`) rather than clap trying to parse it as one.
        let ParsedInvocation::Sandbox(args) =
            parse_oneshot_args_from(["fission_cli", "sandbox", "app.exe", "--", "-x", "pass1"])
        else {
            panic!("expected a sandbox invocation");
        };
        assert_eq!(args.args, vec!["-x".to_string(), "pass1".to_string()]);

        // No trailing args at all must still parse (the common, argv-less case).
        let ParsedInvocation::Sandbox(args) =
            parse_oneshot_args_from(["fission_cli", "sandbox", "app.exe"])
        else {
            panic!("expected a sandbox invocation");
        };
        assert!(args.args.is_empty());
    }

    #[test]
    fn canonical_similar_invocation_dispatches_correctly() {
        // `similar` reaches the one-shot path with its own fields set, not
        // just the binary.
        let parsed = parse_canonical(&[
            "fission_cli",
            "similar",
            "bin.exe",
            "--function",
            "0x1000",
            "--top",
            "3",
        ]);
        assert!(parsed.similar_cmd);
        assert_eq!(parsed.similar_function, Some(0x1000));
        assert_eq!(parsed.similar_top_k, 3);
        assert_eq!(parsed.binary.to_str(), Some("bin.exe"));

        let query = parse_canonical(&[
            "fission_cli",
            "similar",
            "query.exe",
            "--index",
            "corpus.json",
        ]);
        assert_eq!(
            query.similar_index.as_deref(),
            Some(std::path::Path::new("corpus.json"))
        );

        let update = parse_canonical(&[
            "fission_cli",
            "similar",
            "source.exe",
            "--update-index",
            "corpus.json",
        ]);
        assert_eq!(
            update.similar_update_index.as_deref(),
            Some(std::path::Path::new("corpus.json"))
        );
    }

    #[test]
    fn canonical_language_override_flows_into_oneshot_args() {
        // --language is `global = true` on CliArgs (like --resource-root),
        // so it must survive whichever CliCommand variant is chosen --
        // verified here via the post-match injection in
        // parse_oneshot_args_from, not a per-subcommand field.
        let parsed = parse_canonical(&[
            "fission_cli",
            "--language",
            "PIC-24E:LE:24:default",
            "info",
            "bin.exe",
        ]);
        assert_eq!(
            parsed.language_override.as_deref(),
            Some("PIC-24E:LE:24:default")
        );

        // Also works with --language placed after the subcommand (clap's
        // `global = true` recognizes it at any position).
        let parsed2 = parse_canonical(&[
            "fission_cli",
            "info",
            "bin.exe",
            "--language",
            "6502:LE:16:default",
        ]);
        assert_eq!(
            parsed2.language_override.as_deref(),
            Some("6502:LE:16:default")
        );

        // Omitted entirely: no override.
        let parsed3 = parse_canonical(&["fission_cli", "info", "bin.exe"]);
        assert_eq!(parsed3.language_override, None);
    }

    #[test]
    fn canonical_script_check_parsing() {
        let inv =
            parse_oneshot_args_from(["fission_cli", "script", "check", "--script", "rules.rhai"]);
        match inv {
            ParsedInvocation::Script(s) => {
                assert!(!s.verbose);
                match s.cmd {
                    ScriptCmd::Check { script } => {
                        assert_eq!(script, PathBuf::from("rules.rhai"));
                    }
                    _ => panic!("expected check"),
                }
            }
            _ => panic!("expected script invocation"),
        }
    }

    #[test]
    fn canonical_script_run_parsing() {
        let inv = parse_oneshot_args_from([
            "fission_cli",
            "script",
            "run",
            "app.exe",
            "--script",
            "scan.rhai",
            "--json",
            "--verbose",
        ]);
        match inv {
            ParsedInvocation::Script(s) => {
                assert!(s.verbose);
                match s.cmd {
                    ScriptCmd::Run {
                        binary,
                        script,
                        json,
                        ..
                    } => {
                        assert_eq!(binary, PathBuf::from("app.exe"));
                        assert_eq!(script, PathBuf::from("scan.rhai"));
                        assert!(json);
                    }
                    _ => panic!("expected run"),
                }
            }
            _ => panic!("expected script invocation"),
        }
    }

    #[test]
    fn canonical_resources_status_parsing() {
        let inv = parse_oneshot_args_from(["fission_cli", "resources", "status", "--json"]);
        match inv {
            ParsedInvocation::ResourcesStatus { json, verbose } => {
                assert!(json);
                assert!(!verbose);
            }
            _ => panic!("expected ResourcesStatus"),
        }
    }

    #[test]
    fn canonical_resources_notices_parsing() {
        assert_eq!(
            parse_oneshot_args_from(["fission_cli", "resources", "notices", "--json"]),
            ParsedInvocation::ResourcesNotices { json: true }
        );
        assert_eq!(
            parse_oneshot_args_from(["fission_cli", "resources", "notices"]),
            ParsedInvocation::ResourcesNotices { json: false }
        );
    }

    #[test]
    fn global_resource_root_sets_override() {
        let tmp = "/tmp/fission-res-root-test";
        let inv =
            parse_oneshot_args_from(["fission_cli", "--resource-root", tmp, "resources", "status"]);
        match &inv {
            ParsedInvocation::ResourcesStatus { json, verbose } => {
                assert!(!*json);
                assert!(!*verbose);
            }
            _ => panic!("expected ResourcesStatus, got {inv:?}"),
        }
        assert_eq!(
            fission_core::resource_roots::cli_resource_bundle_root(),
            Some(PathBuf::from(tmp))
        );

        let _cleanup = parse_oneshot_args_from(["fission_cli", "info", "app.exe"]);
        assert_eq!(
            fission_core::resource_roots::cli_resource_bundle_root(),
            None
        );
    }

    #[test]
    fn canonical_info_parsing_maps_to_info_command() {
        let parsed = parse_canonical(&["fission_cli", "info", "bin.exe"]);
        assert!(parsed.info);
        assert_eq!(parsed.binary, PathBuf::from("bin.exe"));
        assert!(!parsed.info_detections);
        assert!(!parsed.info_identity);
    }

    #[test]
    fn canonical_info_identity_flag_sets_info_identity() {
        let parsed = parse_canonical(&["fission_cli", "info", "bin.exe", "--identity", "--json"]);
        assert!(parsed.info);
        assert!(parsed.json);
        assert!(parsed.info_identity);
    }

    #[test]
    fn canonical_info_detections_flag_sets_info_detections() {
        let parsed = parse_canonical(&["fission_cli", "info", "bin.exe", "--detections", "--json"]);
        assert!(parsed.info);
        assert!(parsed.json);
        assert!(parsed.info_detections);
    }

    #[test]
    fn canonical_info_xrefs_sets_flag() {
        let parsed = parse_canonical(&["fission_cli", "info", "bin.exe", "--xrefs", "--json"]);
        assert!(parsed.info);
        assert!(parsed.info_xrefs);
        assert!(parsed.json);
    }

    #[test]
    fn canonical_xrefs_subcommand_maps_fields() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "xrefs",
            "bin.exe",
            "--no-disassembly",
            "--pcode",
            "--function",
            "0x140001000",
            "--json",
        ]);
        assert!(parsed.xrefs_cmd);
        assert!(parsed.xref_no_disassembly);
        assert!(parsed.xref_pcode);
        assert_eq!(parsed.xref_function, Some(0x140001000));
        assert!(parsed.json);
    }

    #[test]
    fn canonical_list_parsing_maps_to_list_command() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "list",
            "bin.exe",
            "--include-nonuser-functions",
            "--json",
        ]);
        assert!(parsed.list);
        assert!(parsed.json);
        assert!(parsed.include_nonuser_functions);
    }

    #[test]
    fn canonical_disasm_parsing_maps_to_instruction_mode() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "disasm",
            "bin.exe",
            "--addr",
            "0x1400",
            "--count",
            "32",
        ]);
        assert_eq!(parsed.disasm, Some(0x1400));
        assert_eq!(parsed.disasm_function, None);
        assert_eq!(parsed.count, 32);
        assert_eq!(parsed.function_name, None);
        assert!(!parsed.disasm_by_name);
    }

    #[test]
    fn disasm_name_is_carried_until_the_binary_is_loaded() {
        let parsed = parse_canonical(&["fission_cli", "disasm", "bin.exe", "--name", "main"]);
        // No address yet: the name is resolved once the binary is loaded,
        // so neither address field may hold a placeholder.
        assert_eq!(parsed.disasm, None);
        assert_eq!(parsed.disasm_function, None);
        assert_eq!(parsed.function_name.as_deref(), Some("main"));
        assert!(parsed.disasm_by_name);
        assert!(!parsed.disasm_whole_function);

        let whole = parse_canonical(&[
            "fission_cli",
            "disasm",
            "bin.exe",
            "--name",
            "main",
            "--function",
        ]);
        assert_eq!(whole.disasm, None);
        assert_eq!(whole.disasm_function, None);
        assert!(whole.disasm_by_name);
        assert!(whole.disasm_whole_function);
    }

    #[test]
    fn disasm_requires_exactly_one_of_addr_and_name() {
        let neither = CliArgs::try_parse_from(["fission_cli", "disasm", "bin.exe"])
            .expect_err("disasm with no target must be refused");
        assert_eq!(neither.kind(), ErrorKind::MissingRequiredArgument);

        let both = CliArgs::try_parse_from([
            "fission_cli",
            "disasm",
            "bin.exe",
            "--addr",
            "0x1400",
            "--name",
            "main",
        ])
        .expect_err("--addr and --name name two targets");
        assert_eq!(both.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn canonical_raw_pcode_parsing_maps_to_raw_pcode_command() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "raw-pcode",
            "bin.exe",
            "--addr",
            "0x1400",
            "--max-bytes",
            "1024",
            "--instruction-limit",
            "64",
            "--continue-past-indirect",
            "--json",
        ]);
        assert_eq!(parsed.raw_pcode, Some(0x1400));
        assert_eq!(parsed.raw_pcode_max_bytes, 1024);
        assert_eq!(parsed.raw_pcode_instruction_limit, 64);
        assert!(parsed.raw_pcode_continue_past_indirect);
        assert!(parsed.json);
    }

    #[test]
    fn canonical_pcode_stages_parsing_maps_to_pcode_stages_command() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "pcode-stages",
            "bin.exe",
            "--addr",
            "0x1400",
            "--max-bytes",
            "1024",
            "--instruction-limit",
            "64",
            "--strict-indirect-stop",
            "--json",
        ]);
        assert_eq!(parsed.pcode_stages, Some(0x1400));
        assert_eq!(parsed.pcode_stages_max_bytes, 1024);
        assert_eq!(parsed.pcode_stages_instruction_limit, 64);
        assert!(parsed.pcode_stages_strict_indirect_stop);
        assert!(parsed.json);
    }

    #[test]
    fn canonical_nir_stats_parsing_maps_to_nir_stats_command() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "nir-stats",
            "bin.exe",
            "--addr",
            "0x1400",
            "--max-bytes",
            "1024",
            "--instruction-limit",
            "64",
            "--strict-indirect-stop",
            "--json",
        ]);
        assert_eq!(parsed.nir_stats, Some(0x1400));
        assert_eq!(parsed.nir_stats_max_bytes, 1024);
        assert_eq!(parsed.nir_stats_instruction_limit, 64);
        assert!(parsed.nir_stats_strict_indirect_stop);
        assert!(parsed.json);
    }

    #[test]
    fn canonical_pcode_topology_parsing_maps_to_pcode_topology_command() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "pcode-topology",
            "bin.exe",
            "--addr",
            "0x1400",
            "--max-bytes",
            "2048",
            "--instruction-limit",
            "96",
            "--strict-indirect-stop",
            "--json",
        ]);
        assert_eq!(parsed.pcode_topology, Some(0x1400));
        assert_eq!(parsed.pcode_topology_max_bytes, 2048);
        assert_eq!(parsed.pcode_topology_instruction_limit, 96);
        assert!(parsed.pcode_topology_strict_indirect_stop);
        assert!(parsed.json);
    }

    #[test]
    fn canonical_decomp_parsing_maps_to_decomp_command() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "decomp",
            "bin.exe",
            "--addr",
            "0x1400",
            "--ghidra-compat",
            "--benchmark",
            "--json",
        ]);
        assert_eq!(parsed.address, Some(0x1400));
        assert!(parsed.ghidra_compat);
        assert!(parsed.benchmark);
        assert!(parsed.json);
    }

    #[test]
    fn canonical_decomp_accepts_no_stats_and_brief_alias() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "decomp",
            "bin.exe",
            "--addr",
            "0x1400",
            "--no-stats",
            "--json",
        ]);
        assert!(parsed.no_stats);
        assert!(parsed.json);

        let parsed = parse_canonical(&[
            "fission_cli",
            "decomp",
            "bin.exe",
            "--addr",
            "0x1400",
            "--brief",
            "--json",
        ]);
        assert!(parsed.no_stats);
        assert!(parsed.json);
    }

    #[test]
    fn decomp_no_stats_conflicts_with_benchmark() {
        let err = CliArgs::try_parse_from([
            "fission_cli",
            "decomp",
            "bin.exe",
            "--addr",
            "0x1400",
            "--no-stats",
            "--benchmark",
        ])
        .expect_err("--no-stats and --benchmark are mutually exclusive");
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn canonical_decomp_accepts_prehir() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "decomp",
            "bin.exe",
            "--addr",
            "0x1400",
            "--prehir",
        ]);
        assert!(parsed.prehir);
    }

    #[test]
    fn function_discovery_has_no_profile_to_choose() {
        // One discovery algorithm runs for every command; the profile flag that
        // used to select among three is gone rather than ignored, so a script
        // that passes it fails loudly instead of silently getting one profile.
        let err = CliArgs::try_parse_from([
            "fission_cli",
            "decomp",
            "bin.exe",
            "--addr",
            "0x1400",
            "--function-discovery-profile",
            "balanced",
        ])
        .expect_err("the profile flag was removed");
        assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    #[test]
    fn canonical_decomp_debug_flags_parse() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "decomp",
            "bin.exe",
            "--addr",
            "0x100",
            "--json",
            "--debug-decomp",
            "--debug-decomp-bundle",
            "/tmp/dbg.json",
        ]);
        assert!(parsed.debug_decomp);
        assert!(parsed.json);
        assert_eq!(
            parsed.debug_decomp_bundle,
            Some(PathBuf::from("/tmp/dbg.json"))
        );
    }

    #[test]
    fn canonical_decomp_all_limit_maps_to_batch_decomp() {
        let parsed =
            parse_canonical(&["fission_cli", "decomp", "bin.exe", "--all", "--limit", "10"]);
        assert!(parsed.decomp_all);
        assert_eq!(parsed.decomp_limit, Some(10));
    }

    #[test]
    fn canonical_decomp_addresses_file_maps_to_batch_decomp() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "decomp",
            "bin.exe",
            "--addresses-file",
            "/tmp/addrs.txt",
            "--json",
        ]);
        assert!(parsed.decomp_all);
        assert_eq!(parsed.addresses_file, Some(PathBuf::from("/tmp/addrs.txt")));
        assert!(parsed.json);
    }

    #[test]
    fn canonical_decomp_all_can_include_nonuser_functions() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "decomp",
            "bin.exe",
            "--all",
            "--include-nonuser-functions",
        ]);
        assert!(parsed.decomp_all);
        assert!(parsed.include_nonuser_functions);
    }

    #[test]
    fn canonical_inventory_function_facts_maps_to_inventory_surface() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "inventory",
            "function-facts",
            "bin.exe",
            "--output-jsonl",
            "rows.jsonl",
            "--summary-json",
            "summary.json",
        ]);
        assert!(parsed.emit_function_facts_inventory);
        assert_eq!(parsed.output_jsonl, Some(PathBuf::from("rows.jsonl")));
        assert_eq!(parsed.summary_json, Some(PathBuf::from("summary.json")));
        assert!(!parsed.include_nonuser_functions);
    }

    #[test]
    fn canonical_inventory_program_metadata_maps_to_snapshot_surface() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "inventory",
            "program-metadata",
            "bin.exe",
            "--output",
            "metadata.json",
        ]);
        assert!(parsed.emit_program_metadata);
        assert!(parsed.json);
        assert_eq!(parsed.output, Some(PathBuf::from("metadata.json")));
    }

    #[test]
    fn canonical_inventory_preview_candidates_maps_to_inventory_surface() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "inventory",
            "preview-candidates",
            "bin.exe",
            "--batch",
            "--output-jsonl",
            "rows.jsonl",
        ]);
        assert!(parsed.preview_candidate_scan_batch);
        assert!(!parsed.preview_candidate_inventory);
        assert_eq!(parsed.output_jsonl, Some(PathBuf::from("rows.jsonl")));
    }

    #[test]
    fn canonical_inventory_surfaces_accept_include_nonuser_functions() {
        let facts = parse_canonical(&[
            "fission_cli",
            "inventory",
            "function-facts",
            "bin.exe",
            "--include-nonuser-functions",
            "--output-jsonl",
            "rows.jsonl",
            "--summary-json",
            "summary.json",
        ]);
        assert!(facts.emit_function_facts_inventory);
        assert!(facts.include_nonuser_functions);

        let preview = parse_canonical(&[
            "fission_cli",
            "inventory",
            "preview-candidates",
            "bin.exe",
            "--batch",
            "--include-nonuser-functions",
            "--output-jsonl",
            "rows.jsonl",
        ]);
        assert!(preview.preview_candidate_scan_batch);
        assert!(preview.include_nonuser_functions);
    }

    /// The flat form (`fission_cli BINARY --info`, `--funcs`, `--asm ADDR`,
    /// `--decomp ADDR`, `--decomp-all`) was removed before 1.0: the binary
    /// is not a subcommand, so clap rejects it as a usage error.
    #[test]
    fn flat_invocations_are_rejected() {
        for argv in [
            &["fission_cli", "bin.exe", "--info"][..],
            &["fission_cli", "bin.exe", "--funcs"],
            &["fission_cli", "bin.exe", "--list"],
            &["fission_cli", "bin.exe", "--asm", "0x1400"],
            &["fission_cli", "bin.exe", "--decomp", "0x1400"],
            &["fission_cli", "bin.exe", "--decomp-all"],
            &["fission_cli", "--json", "bin.exe", "--info"],
        ] {
            let err = CliArgs::try_parse_from(argv).expect_err("flat syntax was removed");
            assert!(
                matches!(
                    err.kind(),
                    ErrorKind::InvalidSubcommand | ErrorKind::UnknownArgument
                ),
                "{argv:?}: {:?}",
                err.kind()
            );
        }
    }

    /// Flags that were accepted and ignored are gone, so a caller that still
    /// passes one gets a usage error instead of a run that silently did not
    /// do what it asked.
    #[test]
    fn removed_compatibility_flags_are_rejected() {
        let decomp = ["fission_cli", "decomp", "bin.exe", "--addr", "0x1400"];
        for extra in [
            &["--engine", "nir"][..],
            &["--engine", "mlil-preview"],
            &["--compiler-id", "gcc"],
            &["--format", "elf"],
            &["--profile", "balanced"],
            &["--layer", "hir"],
            &["--dir"],
        ] {
            let argv: Vec<&str> = decomp.iter().chain(extra).copied().collect();
            let err = CliArgs::try_parse_from(&argv).expect_err("flag was removed");
            assert_eq!(err.kind(), ErrorKind::UnknownArgument, "{extra:?}");
        }
        let facts = [
            "fission_cli",
            "inventory",
            "function-facts",
            "bin.exe",
            "--output-jsonl",
            "r.jsonl",
            "--summary-json",
            "s.json",
        ];
        for extra in [&["--compiler-id", "gcc"][..], &["--profile", "balanced"]] {
            let argv: Vec<&str> = facts.iter().chain(extra).copied().collect();
            let err = CliArgs::try_parse_from(&argv).expect_err("flag was removed");
            assert_eq!(err.kind(), ErrorKind::UnknownArgument, "{extra:?}");
        }
    }

    #[test]
    fn canonical_non_decomp_subcommands_reject_decomp_only_options() {
        let err = CliArgs::try_parse_from(["fission_cli", "info", "bin.exe", "--benchmark"])
            .expect_err("expected unknown flag on info subcommand");
        assert_eq!(err.kind(), ErrorKind::UnknownArgument);
    }

    // ============================================================================
    // Tests
    // ============================================================================

    #[test]
    fn canonical_non_inventory_subcommands_reject_inventory_only_options() {
        let err = CliArgs::try_parse_from([
            "fission_cli",
            "decomp",
            "bin.exe",
            "--addr",
            "0x1400",
            "--output-jsonl",
            "rows.jsonl",
        ])
        .expect_err("expected inventory-only flag rejection");
        assert_eq!(err.kind(), ErrorKind::UnknownArgument);
    }
    #[test]
    fn string_context_parsing_is_explicit() {
        let parsed = parse_canonical(&[
            "fission_cli",
            "strings",
            "bin.exe",
            "--context",
            "--contains",
            "hello",
            "--json",
        ]);
        assert!(parsed.strings_context);
        assert_eq!(parsed.strings_contains.as_deref(), Some("hello"));
        let plain = parse_canonical(&["fission_cli", "strings", "bin.exe"]);
        assert!(!plain.strings_context);
        let graph = parse_canonical(&[
            "fission_cli",
            "callgraph",
            "bin.exe",
            "--function",
            "0x1234",
        ]);
        assert_eq!(graph.callgraph_function, Some(0x1234));
    }

    /// `mcp` offers every tool by default; `--tools static` (before or after
    /// a global flag) selects the static set, and an unknown set is refused
    /// rather than read as "all".
    #[test]
    fn mcp_offers_every_tool_unless_asked_for_the_static_set() {
        let tool_set = |args: &[&str]| {
            let ParsedInvocation::Mcp(mcp) = parse_oneshot_args_from(args.iter().copied()) else {
                panic!("mcp invocation expected: {args:?}");
            };
            mcp.tools
        };
        assert_eq!(tool_set(&["fission_cli", "mcp"]), McpToolSet::All);
        assert_eq!(
            tool_set(&["fission_cli", "mcp", "--tools", "all"]),
            McpToolSet::All
        );
        assert_eq!(
            tool_set(&["fission_cli", "--no-db", "mcp", "--tools", "static"]),
            McpToolSet::Static
        );
        assert_eq!(
            tool_set(&["fission_cli", "mcp", "--tools=static", "--no-db"]),
            McpToolSet::Static
        );
        let err = CliArgs::try_parse_from(["fission_cli", "mcp", "--tools", "readonly"])
            .expect_err("unknown tool set");
        assert_eq!(err.kind(), ErrorKind::InvalidValue);
    }
}
