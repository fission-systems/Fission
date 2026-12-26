//! Debugger CLI argument definitions

use super::{parse_bool_str, parse_hex_address};
use clap::{Args, Subcommand};

// ============================================================================
// Debugger CLI surface
// ============================================================================

#[derive(Clone, Args, Debug, PartialEq, Eq)]
#[command(
    long_about = "Debugger commands.\n\nUse `--emulator` for emulated execution, or `--target gdb-remote://host:port` (or `gdb-remote+unix:///path`) for a remote GDB RSP stub (QEMU, gdbserver, lldb-server, OpenOCD, kgdb, rr replay -s). Native debugging uses Linux ptrace on Linux builds; Windows uses the Win32 debug API (the `windows_native_debugger` feature, on by default) for x86-64 and WOW64 x86 processes; macOS uses ptrace and the Mach task port (requires Developer Tools authorization). Query `debug capabilities` before selecting operations. Reported support does not guarantee target availability or operating-system permissions.\n",
    after_help = "Examples:\n  fission_cli debug attach 1234\n  fission_cli debug --target gdb-remote://127.0.0.1:1234 session -c regs --json\n  fission_cli debug regs\n  fission_cli debug step\n  fission_cli debug bp 0x401000\n  fission_cli debug read 0x401000 --size 32\n  fission_cli debug modules --json\n  fission_cli debug continue\n  fission_cli debug detach"
)]
pub struct DebugArgs {
    /// Use emulator backend instead of native OS debugger
    #[arg(long, global = true, conflicts_with = "target")]
    pub emulator: bool,

    /// Connect to a remote GDB RSP target (`gdb-remote://host:port` or `gdb-remote+unix:///path`)
    #[arg(long, global = true, conflicts_with = "emulator")]
    pub target: Option<String>,

    /// Debug through a third-party `debug/1` provider: an id in the Fission
    /// configuration directory (`providers/<id>.json`) or a manifest path
    #[arg(
        long,
        global = true,
        value_name = "ID",
        conflicts_with_all = ["emulator", "target"]
    )]
    pub provider: Option<String>,

    /// The provider's target, a JSON object with a string `kind`, for example
    /// `{"kind":"pid","pid":1234}`
    #[arg(long, global = true, value_name = "JSON", requires = "provider")]
    pub provider_target: Option<String>,

    #[command(subcommand)]
    pub command: DebugCommand,
}

#[derive(Clone, Subcommand, Debug, PartialEq, Eq)]
pub enum DebugCommand {
    /// Report selected backend availability and per-operation support
    Capabilities(DebugCapabilitiesArgs),
    /// Launch a new process under the debugger
    Init(DebugInitArgs),
    /// Attach to a running process by PID
    Attach(DebugAttachArgs),
    /// Detach from the current process
    Detach,
    /// Continue execution
    Continue,
    /// Pause execution
    Pause,
    /// Stop / terminate the debugged process
    Stop,
    /// Single-step one instruction (step into)
    Step,
    /// Step over a single instruction
    StepOver,
    /// Step out of the current function
    StepOut,
    /// Skip the current instruction (increment RIP)
    Skip,
    /// Set a software breakpoint at an address
    Bp(DebugBpArgs),
    /// Remove a software breakpoint at an address
    RmBp(DebugBpArgs),
    /// Enable a breakpoint by address
    BpEnable(DebugBpArgs),
    /// Disable a breakpoint by address
    BpDisable(DebugBpArgs),
    /// List all breakpoints
    BpList(DebugBpListArgs),
    /// Hardware breakpoints (not currently exposed by the native debugger)
    HwBp(DebugHwBpArgs),
    /// Memory breakpoints (not currently supported by the native debugger)
    MemBp(DebugMemBpArgs),
    /// Remove a memory breakpoint (not currently supported by the native debugger)
    RmMemBp(DebugBpArgs),
    /// DLL load breakpoints (not currently supported by the native debugger)
    DllBp(DebugDllBpArgs),
    /// Remove a DLL load breakpoint (not currently supported by the native debugger)
    RmDllBp(DebugDllBpArgs),
    /// Exception breakpoints (not currently supported by the native debugger)
    ExBp(DebugExBpArgs),
    /// Remove an exception breakpoint (not currently supported by the native debugger)
    RmExBp(DebugExBpArgs),
    /// Show CPU registers for the active thread
    Regs,
    /// Set a single register value (e.g. rax, rip)
    SetReg(DebugSetRegArgs),
    /// Get a CPU flag (e.g. zf, cf)
    GetFlag(DebugFlagArgs),
    /// Set a CPU flag (e.g. zf true)
    SetFlag(DebugFlagArgs),
    /// Read memory at an address
    Read(DebugReadArgs),
    /// Write hex bytes to memory at an address
    Write(DebugWriteArgs),
    /// Allocate memory in the target process
    Alloc(DebugAllocArgs),
    /// Free memory in the target process
    Free(DebugFreeArgs),
    /// Get page protection rights at an address
    GetProtect(DebugProtectArgs),
    /// Set page protection rights for a region
    SetProtect(DebugProtectArgs),
    /// Peek a value from the stack
    StackPeek(DebugStackPeekArgs),
    /// Pop a value from the stack
    StackPop(DebugStackPopArgs),
    /// Push a value onto the stack
    StackPush(DebugStackPushArgs),
    /// Find a byte pattern in target memory
    Find(DebugFindArgs),
    /// List exports from a module
    Exports(DebugModuleArgs),
    /// List imports from a module
    Imports(DebugModuleArgs),
    /// List loaded modules
    Modules(DebugModulesArgs),
    /// List active threads
    Threads,
    /// Switch active thread
    SwitchThread(DebugSwitchThreadArgs),
    /// Poll for the next debug event
    Event(DebugEventArgs),
    /// Step back one instruction (a recording emulator session only)
    BackStep,
    /// The calls the stopped program is inside, innermost first (an emulator session only)
    Backtrace(DebugJsonArgs),
    /// What the program wrote to stdout and stderr up to the current step (an emulator session only)
    Output(DebugJsonArgs),
    /// The emulated machine's memory mappings (an emulator session only)
    Maps(DebugJsonArgs),
    /// Run backwards to the last write to a watched range (a recording emulator session only)
    ReverseContinue(DebugJsonArgs),
    /// Move to an execution step, backwards or forwards (a recording emulator session only)
    Seek(DebugSeekArgs),
    /// Run a list of debugger commands against one live session
    Session(DebugSessionArgs),
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugSeekArgs {
    /// Instructions executed since launch, as `step` and `continue` report it
    pub step: u64,
}

/// Output controls for the side-effect-free capability query.
#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugCapabilitiesArgs {
    /// Emit the versioned machine-readable capability report
    #[arg(long)]
    pub json: bool,
}

/// A command whose answer is JSON in a session and in a one-shot refusal alike.
#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugJsonArgs {
    /// Accepted for symmetry with the other commands; a session always answers JSON
    #[arg(long)]
    pub json: bool,
}

/// One invocation, one live machine, a list or stream of commands.
///
/// The subcommands above each build a session, attach to a pid, do one thing
/// and exit -- which works because the OS keeps a native process alive between
/// invocations. An emulated machine has nowhere to live but this process, so
/// every one of them would get a fresh program at its entry point. This runs
/// them against a session that lasts as long as the command does.
#[derive(Clone, Args, Debug, PartialEq, Eq)]
#[command(
    long_about = "Run debugger commands against one live session.\n\nCommands use the same vocabulary as the subcommands above: `bp 0x401000`, `continue`, `regs`, `event --timeout-ms 1000`, `read 0x7ffe0000 --size 64`.\n\nThe emulator backend needs a session because an emulated process exists only inside the command that launched it. `--interactive` reads one command per stdin line and writes one JSON response per line, flushing each response before it reads the next command. EOF detaches the target.\n\nUse `--attach PID` instead of a binary path to keep an existing native process attached for the session.",
    after_help = "Examples:\n  fission_cli debug --emulator session sample.exe -c 'bp 0x140001016' -c continue -c regs --json\n  fission_cli debug --emulator session sample.exe --script plan.txt --json\n  fission_cli debug --emulator session sample.exe --interactive\n  fission_cli debug session --attach 1234 --interactive"
)]
pub struct DebugSessionArgs {
    /// Executable to launch (omit when using --attach or --target)
    #[arg(value_name = "BINARY", conflicts_with_all = ["attach", "target"])]
    pub path: Option<String>,
    /// Attach to an existing native process by PID instead of launching a binary
    #[arg(long, value_name = "PID", conflicts_with = "path")]
    pub attach: Option<u32>,
    /// Read commands incrementally from stdin and emit newline-delimited JSON
    ///
    /// EOF detaches the process. Each command error is returned in its own
    /// response and leaves the session available for the next command.
    #[arg(long, conflicts_with_all = ["script", "rhai", "keep_going"])]
    pub interactive: bool,
    /// A command to run, repeatable, in order
    #[arg(short = 'c', long = "command")]
    pub commands: Vec<String>,
    /// Read commands from a file, one per line (`-` for standard input).
    /// Blank lines and `#` comments are skipped.
    #[arg(long)]
    pub script: Option<String>,
    /// Run a Rhai script against the same machine, after any commands above.
    ///
    /// The command list has no loops and no conditions, which is the whole
    /// difference: "break on every import and report the ones reached" is a
    /// script, not a list. It runs on the machine this session already
    /// launched rather than starting a second copy of the program.
    #[arg(long, value_name = "FILE")]
    pub rhai: Option<String>,
    /// Carry on after a command fails instead of stopping there
    #[arg(long)]
    pub keep_going: bool,

    /// An argument for the launched program (after its `argv[0]`), repeatable,
    /// in order
    #[arg(long = "arg", value_name = "ARG", allow_hyphen_values = true)]
    pub args: Vec<String>,

    /// A file whose bytes the program reads from standard input (emulator
    /// only); an empty file is an immediate end-of-file
    ///
    /// Without it the program's standard input is empty. `-` is refused: a
    /// session already reads its commands from standard input.
    #[arg(long, value_name = "FILE")]
    pub stdin: Option<std::path::PathBuf>,

    /// The global `--db`: where the saved breakpoints and watchpoints are
    /// read from (default: beside the binary).
    #[arg(skip)]
    pub analysis_db: Option<std::path::PathBuf>,

    /// The global `--no-db`: restore nothing.
    #[arg(skip)]
    pub no_analysis_db: bool,

    /// Record the emulated execution so `back-step` and `seek <STEP>` can
    /// move backwards (emulator only)
    ///
    /// A snapshot is kept every `--record-interval` instructions, and a seek
    /// re-executes forward from the nearest one, so registers and memory are
    /// exact at every step. Costs memory in proportion to the writes made.
    #[arg(long)]
    pub record: bool,

    /// Instructions between recorded snapshots (with `--record`)
    #[arg(
        long,
        value_name = "N",
        default_value_t = 64,
        requires = "record",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub record_interval: u64,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugEventArgs {
    /// Maximum time to wait for an event, in milliseconds
    #[arg(long, default_value_t = 5000)]
    pub timeout_ms: u32,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugInitArgs {
    /// Executable path to launch
    pub path: String,
    /// Arguments to pass to the executable
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,
    /// A file whose bytes the program reads from standard input (emulator
    /// only); an empty file is an immediate end-of-file
    #[arg(long, value_name = "FILE")]
    pub stdin: Option<std::path::PathBuf>,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugAttachArgs {
    /// Target process ID
    pub pid: u32,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugSwitchThreadArgs {
    /// Thread ID to switch to
    pub tid: u32,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugBpArgs {
    /// Breakpoint address (hex)
    #[arg(value_parser = parse_hex_address)]
    pub addr: u64,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugHwBpArgs {
    /// Breakpoint address (hex)
    #[arg(value_parser = parse_hex_address)]
    pub addr: u64,
    /// Breakpoint kind: execute, write, read-write
    #[arg(short, long, value_enum, default_value_t = HwBpKindArg::Execute)]
    pub kind: HwBpKindArg,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum HwBpKindArg {
    Execute,
    Write,
    ReadWrite,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugBpListArgs {
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugMemBpArgs {
    /// Breakpoint address (hex)
    #[arg(value_parser = parse_hex_address)]
    pub addr: u64,
    /// Size of the memory region to guard
    #[arg(short, long, default_value_t = 1)]
    pub size: usize,
    /// Access kind: read, write, execute, access
    #[arg(short, long, value_enum, default_value_t = MemoryBpKindArg::Access)]
    pub kind: MemoryBpKindArg,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum MemoryBpKindArg {
    Read,
    Write,
    Execute,
    Access,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugDllBpArgs {
    /// DLL name to break on (e.g. kernel32.dll)
    pub name: String,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugExBpArgs {
    /// Exception code (hex, e.g. 0xC0000005)
    #[arg(value_parser = parse_hex_address)]
    pub code: u64,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugSetRegArgs {
    /// Register name (e.g. rax, rbx, rip, rsp)
    pub name: String,
    /// Value (hex)
    #[arg(value_parser = parse_hex_address)]
    pub value: u64,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugFlagArgs {
    /// Flag name (e.g. zf, cf, of, sf, df, if, pf, af, tf)
    pub name: String,
    /// Value for set-flag (true/false)
    #[arg(value_parser = parse_bool_str)]
    pub value: Option<bool>,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugAllocArgs {
    /// Number of bytes to allocate
    pub size: usize,
    /// Preferred address (hex, 0 for any)
    #[arg(short, long, default_value_t = 0, value_parser = parse_hex_address)]
    pub addr: u64,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugFreeArgs {
    /// Address to free (hex)
    #[arg(value_parser = parse_hex_address)]
    pub addr: u64,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugProtectArgs {
    /// Address (hex)
    #[arg(value_parser = parse_hex_address)]
    pub addr: u64,
    /// Size of the region
    pub size: usize,
    /// Protection flags as raw u32 (e.g. 64 for PAGE_EXECUTE_READWRITE)
    #[arg(required = false)]
    pub protect: Option<u32>,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugStackPeekArgs {
    /// Stack offset in slots (0 = top, 1 = next, -1 = previous)
    #[arg(default_value_t = 0)]
    pub offset: isize,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugStackPopArgs {
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugStackPushArgs {
    /// Value to push (hex)
    #[arg(value_parser = parse_hex_address)]
    pub value: u64,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugFindArgs {
    /// Start address (hex)
    #[arg(value_parser = parse_hex_address)]
    pub start: u64,
    /// Search size in bytes
    pub size: usize,
    /// Hex byte pattern to search (e.g. 4889 or 48,89)
    pub pattern: String,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugModuleArgs {
    /// Module base address (hex)
    #[arg(value_parser = parse_hex_address)]
    pub base: u64,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugModulesArgs {
    /// Emit structured mapping and address-transform evidence
    #[arg(long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugReadArgs {
    /// Memory address (hex)
    #[arg(value_parser = parse_hex_address)]
    pub addr: u64,
    /// Number of bytes to read
    #[arg(short, long, default_value_t = 32)]
    pub size: usize,
    /// Read what is mapped and name the unmapped ranges instead of failing (an emulator session only)
    #[arg(long)]
    pub partial: bool,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}

#[derive(Clone, Args, Debug, PartialEq, Eq)]
pub struct DebugWriteArgs {
    /// Memory address (hex)
    #[arg(value_parser = parse_hex_address)]
    pub addr: u64,
    /// Hex bytes to write (e.g. CC90 or CC,90)
    pub data: String,
    /// Output in JSON format
    #[arg(short, long)]
    pub json: bool,
}
