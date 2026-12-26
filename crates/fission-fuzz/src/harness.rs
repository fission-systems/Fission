//! Where a fuzz input goes, and one execution of the guest with it.
//!
//! Two harnesses, one machine:
//!
//! - **Program**: the image runs from its entry point (or from a later
//!   snapshot point) and reads the input through the OS layer (the Linux HLE
//!   for ELF, the Windows HLE for PE), as standard input or as the contents
//!   of a named file.
//! - **Function**: one function is called with typed arguments; the input
//!   is a buffer in guest memory, placed so that its last byte is the last
//!   byte of a mapped page and the next page is unmapped, so a read or write
//!   one past the end faults instead of landing in whatever follows.
//!
//! Every execution starts from the same [`ConcolicPathState`] checkpoint,
//! restored with [`ConcolicPathState::restore_keeping_translations`]: the
//! machine, the open files, signal dispositions, the heap cursor, exit status
//! and the OS layer's task table go back, the decoded blocks stay.
//!
//! Calls go through [`Emulator::set_call_frame`], which places arguments and
//! the return address where the guest's calling convention (the emulator's
//! `arch.cc`, chosen from the Sleigh language id) says; nothing here names a
//! register or an ISA.

use crate::coverage::{Cmp, CmpLogObserver, EdgeObserver};
use anyhow::{Context, Result, bail};
use fission_emulator::ConcolicPathState;
use fission_emulator::pcode::page_map::{AccessKind, prot};
use fission_emulator::{
    ArchInfo, Emulator, LinuxEnv, MachineState, OsEnvironment, RunOutcome, WindowsEnv,
};
use fission_loader::loader::LoadedBinary;
use serde::Serialize;
use std::path::Path;

const PAGE: u64 = 0x1000;

/// How a program reads its input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "path")]
pub enum ProgramInput {
    /// File descriptor 0.
    Stdin,
    /// The contents of the file the guest opens at this path.
    File(String),
}

/// One argument of a function harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "value")]
pub enum ArgSpec {
    /// A fixed integer.
    Int(u64),
    /// The address of the input buffer.
    InputPtr,
    /// The input's length in bytes.
    InputLen,
}

impl std::str::FromStr for ArgSpec {
    type Err = anyhow::Error;

    /// `ptr`, `len`, or an integer (decimal, or hex with `0x`).
    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        Ok(match s {
            "ptr" | "input" | "buf" => Self::InputPtr,
            "len" | "size" => Self::InputLen,
            _ => Self::Int(
                parse_u64(s)
                    .with_context(|| format!("argument {s:?} is not `ptr`, `len` or an integer"))?,
            ),
        })
    }
}

/// Parse a decimal or `0x` hex integer; a leading `-` wraps.
pub fn parse_u64(s: &str) -> Result<u64> {
    let (neg, body) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let value = match body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16)?,
        None => body.parse::<u64>()?,
    };
    Ok(if neg { value.wrapping_neg() } else { value })
}

/// What to fuzz.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum HarnessSpec {
    Program {
        input: ProgramInput,
        /// `argv[1..]`; `argv[0]` is the binary's path.
        args: Vec<String>,
    },
    Function {
        address: u64,
        args: Vec<ArgSpec>,
    },
    /// A restored Windows process image
    /// ([`crate::winsnap::WinSnapHarness`]): the parser entered at `entry`
    /// reads the input as the file it opens. `target_modules` are the
    /// modules whose own code runs; every other import is modelled.
    Snapshot {
        entry: u64,
        target_modules: Vec<String>,
    },
}

/// How one execution ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecStatus {
    /// Returned (function) or exited (program) normally.
    Ok,
    /// Spent its instruction budget.
    Timeout,
    /// The guest died the way it would on hardware.
    Crash(CrashSignature),
    /// The emulator stopped for a reason of its own: an unimplemented
    /// operation, a p-code fuse. Not a finding about the target, and never
    /// reported as one.
    EmulatorStop(String),
}

/// What kind of crash, and where: two crashes with the same signature are
/// one finding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct CrashSignature {
    pub kind: CrashKind,
    /// The instruction that faulted, or the PC the guest died at.
    pub pc: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CrashKind {
    /// A memory access the page map refused (`SIGSEGV`).
    MemoryFault,
    /// `SIGABRT`: `abort`, a failed `assert`, a libc integrity check.
    Abort,
    /// Another fatal signal the guest's default action terminated on.
    FatalSignal,
    /// The bytes at the PC do not decode. A CPU raises `SIGILL` here; it can
    /// also be a gap in Fission's lifting, which is why it is its own kind.
    UndecodableInstruction,
}

/// A fault's details, for the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FaultDetail {
    pub signal: Option<i32>,
    pub address: Option<u64>,
    pub access: Option<&'static str>,
    pub mapped: Option<bool>,
}

/// The guest's state when a crash was replayed.
#[derive(Debug, Clone, Serialize)]
pub struct CrashContext {
    pub fault: FaultDetail,
    /// The last block entry PCs before the crash, oldest first.
    pub pc_trace: Vec<u64>,
    pub registers: Vec<(String, u64)>,
    pub stack_pointer: u64,
    /// Pointer-sized words from the stack pointer up.
    pub stack: Vec<u64>,
}

/// One loaded target, ready to run inputs.
pub struct Harness {
    emu: Emulator,
    checkpoint: ConcolicPathState,
    spec: HarnessSpec,
    /// Instruction count at the checkpoint; the per-exec budget is added.
    base_inst: u64,
    max_inst_per_exec: u64,
    /// Function harness: the input region's end (exclusive) and capacity.
    input_end: u64,
    input_capacity: usize,
    /// Function harness: where the callee returns to. Never mapped.
    sentinel: u64,
    /// Load bias applied to a PIE ELF image (guest VA minus loader VA).
    image_bias: u64,
    /// Instructions retired by the last execution.
    pub last_instructions: u64,
}

/// Harness construction options.
#[derive(Debug, Clone)]
pub struct HarnessOptions {
    pub max_inst_per_exec: u64,
    /// Largest input the harness must accept (function harness buffer size).
    pub max_input_len: usize,
    /// Run the program from its entry point to here before taking the
    /// checkpoint, so every execution starts after the code before it
    /// (dynamic loader, libc start-up) instead of re-running it.
    pub snapshot_at: Option<u64>,
    pub map_size_log2: u32,
    /// Register the edge observer. Off only to measure what it costs; the
    /// engine always turns it on.
    pub edge_coverage: bool,
    /// Keep the comparison observer registered on every run, instead of
    /// only for [`Harness::exec_cmplog`]. Off except to measure its cost.
    pub cmplog: bool,
    /// Host-filesystem policy for the guest.
    pub host_files: fission_emulator::os::vfs::HostFiles,
}

impl Default for HarnessOptions {
    fn default() -> Self {
        Self {
            max_inst_per_exec: 100_000,
            max_input_len: 4096,
            snapshot_at: None,
            map_size_log2: 16,
            edge_coverage: true,
            cmplog: false,
            host_files: fission_emulator::os::vfs::HostFiles::Allow,
        }
    }
}

/// A mapped image and the OS layer that runs it: the Linux HLE for ELF, the
/// Windows HLE for PE.
enum GuestImage {
    Elf(Box<fission_emulator::os::linux::ImageInfo>),
    Pe(fission_emulator::os::windows::image_info::PeImageInfo),
}

impl GuestImage {
    fn load(state: &mut MachineState, binary: &LoadedBinary, argv: Vec<String>) -> Result<Self> {
        if binary.format.starts_with("ELF") {
            let args = fission_emulator::os::linux::ProcessArgs {
                argv,
                ..fission_emulator::os::linux::ProcessArgs::default()
            };
            return Ok(Self::Elf(Box::new(
                fission_emulator::os::linux::loader::load_elf_with_args(state, binary, &args)?,
            )));
        }
        if binary.format == "PE" {
            let args = fission_emulator::os::windows::image_info::PeProcessArgs {
                command_line: windows_command_line(&argv),
                ..Default::default()
            };
            return Ok(Self::Pe(
                fission_emulator::os::windows::loader::load_pe_with_args(state, binary, &args)?,
            ));
        }
        bail!(
            "fission-fuzz runs ELF (Linux HLE) and PE (Windows HLE) guests; this is {}",
            binary.format
        )
    }

    fn os(&self) -> Box<dyn OsEnvironment> {
        match self {
            Self::Elf(_) => Box::new(LinuxEnv::new()),
            Self::Pe(_) => Box::new(WindowsEnv::new()),
        }
    }

    fn load_bias(&self, binary: &LoadedBinary) -> u64 {
        match self {
            Self::Elf(info) => info.load_addr.wrapping_sub(binary.inner().image_base),
            Self::Pe(_) => 0,
        }
    }

    fn apply(self, emu: &mut Emulator) -> Result<()> {
        match self {
            Self::Elf(info) => emu.apply_linux_image(*info),
            Self::Pe(info) => emu.apply_windows_image(info),
        }
    }
}

/// `argv` as one Windows command line: arguments with a space, a tab or a
/// quote are quoted, and their quotes escaped, the way `CommandLineToArgvW`
/// splits them back (backslashes are left alone outside that case).
fn windows_command_line(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| {
            if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
                return arg.clone();
            }
            let mut quoted = String::from('"');
            let mut backslashes = 0;
            for c in arg.chars() {
                match c {
                    '\\' => backslashes += 1,
                    '"' => {
                        quoted.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                        quoted.push('"');
                        backslashes = 0;
                        continue;
                    }
                    _ => {}
                }
                if c != '\\' {
                    quoted.extend(std::iter::repeat_n('\\', backslashes));
                    backslashes = 0;
                    quoted.push(c);
                }
            }
            quoted.extend(std::iter::repeat_n('\\', backslashes * 2));
            quoted.push('"');
            quoted
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Candidates for the function harness's return address: high, page
/// aligned, and checked against the guest's pointer width and its page map
/// before use.
const SENTINEL_CANDIDATES: [u64; 3] = [0x0000_7FF0_F155_0000, 0x0000_0000_F155_0000, 0x0F15_5000];

impl Harness {
    pub fn build(binary_path: &Path, spec: HarnessSpec, opts: &HarnessOptions) -> Result<Self> {
        let binary = LoadedBinary::from_file(binary_path)
            .with_context(|| format!("failed to read binary at {}", binary_path.display()))?;
        let mut argv = vec![binary_path.display().to_string()];
        match &spec {
            HarnessSpec::Program { args, .. } => argv.extend(args.iter().cloned()),
            HarnessSpec::Function { .. } => {}
            HarnessSpec::Snapshot { .. } => {
                bail!("a snapshot is not a binary; it is run by `fuzz_snapshot`")
            }
        }
        let mut state = MachineState::new();
        let image = GuestImage::load(&mut state, &binary, argv)
            .with_context(|| format!("failed to map {}", binary_path.display()))?;
        let load_spec = binary
            .load_spec()
            .context("binary has no load spec (cannot choose a Sleigh language)")?;
        let sleigh = fission_sleigh::runtime::RuntimeSleighFrontend::new_for_load_spec(load_spec)
            .context("failed to create a Sleigh frontend")?;
        let lang_id = load_spec.pair.language_id.as_str().to_string();
        let arch = ArchInfo::from_language_id(&lang_id, Some(&binary))
            .with_context(|| format!("unsupported architecture: {lang_id}"))?;
        let os = image.os();
        let image_bias = image.load_bias(&binary);
        let mut emu = Emulator::new(state, binary, sleigh, arch, os)?.with_host_stdin(false);
        emu.set_host_stdout_echo(false);
        emu.vfs.host_files = opts.host_files;
        image.apply(&mut emu)?;
        // Registered before the run to the snapshot point, so the blocks
        // decoded on the way are decoded with the hooks the search needs.
        if opts.edge_coverage {
            emu.add_observer(Box::new(EdgeObserver::new(opts.map_size_log2)));
        }
        if opts.cmplog {
            emu.add_observer(Box::new(CmpLogObserver::new()));
        }

        if let Some(stop) = opts.snapshot_at {
            emu.max_inst = Some(
                emu.inst_count
                    .saturating_add(opts.max_inst_per_exec.max(1) * 16),
            );
            let outcome = emu
                .run_until_pc(stop.wrapping_add(image_bias))
                .context("the run to the snapshot point failed")?;
            if outcome != RunOutcome::Returned {
                bail!("the run to the snapshot point 0x{stop:x} stopped first: {outcome:?}");
            }
        }

        let mut input_end = 0;
        let mut input_capacity = 0;
        let mut sentinel = 0;
        if let HarnessSpec::Function { .. } = &spec {
            // The buffer, then one page that is unmapped again: an access
            // one past the input's end faults.
            let capacity = (opts.max_input_len.max(1) as u64).div_ceil(PAGE) * PAGE;
            let base = emu
                .state
                .page_map
                .mmap_anon(capacity + PAGE, prot::READ | prot::WRITE);
            emu.state.page_map.unmap_region(base + capacity, PAGE);
            input_end = base + capacity;
            input_capacity = capacity as usize;
            let pointer_bits = u32::from(emu.arch.pointer_size).min(8) * 8;
            sentinel = SENTINEL_CANDIDATES
                .into_iter()
                .filter(|&a| pointer_bits == 64 || a >> pointer_bits == 0)
                .find(|&a| !emu.state.page_map.is_mapped(a))
                .context("no unmapped address left for the return sentinel")?;
        }

        // A function is entered without the startup code that fills these; a
        // whole program, or a run to a snapshot point, runs it.
        if matches!(spec, HarnessSpec::Function { .. }) && opts.snapshot_at.is_none() {
            fission_emulator::os::linux::irelative::fill_irelative_slots(&mut emu)?;
        }

        let checkpoint = ConcolicPathState::capture(&emu)
            .context("this guest's state cannot be checkpointed")?;
        let base_inst = emu.inst_count;
        Ok(Self {
            emu,
            checkpoint,
            spec,
            base_inst,
            max_inst_per_exec: opts.max_inst_per_exec,
            input_end,
            input_capacity,
            sentinel,
            image_bias,
            last_instructions: 0,
        })
    }

    pub fn spec(&self) -> &HarnessSpec {
        &self.spec
    }

    fn signature_for_signal(&self, signal: i32) -> CrashSignature {
        use fission_emulator::os::linux::signal::sig;
        let kind = match signal {
            s if s == sig::SIGSEGV || s == sig::SIGBUS => CrashKind::MemoryFault,
            s if s == sig::SIGABRT => CrashKind::Abort,
            _ => CrashKind::FatalSignal,
        };
        let pc = match (kind, self.emu.last_fault) {
            (CrashKind::MemoryFault, Some(fault)) => fault.pc,
            _ => self.emu.pc,
        };
        CrashSignature { kind, pc }
    }

    /// Put `input` at the end of the input region and set up the call.
    fn bind_call(&mut self, address: u64, args: &[ArgSpec], input: &[u8]) -> Result<()> {
        let input = &input[..input.len().min(self.input_capacity)];
        let ptr = self.input_end - input.len() as u64;
        let ram = self.emu.state.ram_space();
        self.emu.state.write_space(ram, ptr, input)?;
        let values: Vec<u64> = args
            .iter()
            .map(|arg| match arg {
                ArgSpec::Int(v) => *v,
                ArgSpec::InputPtr => ptr,
                ArgSpec::InputLen => input.len() as u64,
            })
            .collect();
        // Room below the current stack for the frame, aligned the way a
        // call leaves it: 16 at the call, minus the return address a
        // stack-return architecture pushes.
        let sp_reg = self.emu.arch.sp_reg;
        let sp = self.emu.read_register_u64(sp_reg)?;
        let ptr_size = u64::from(self.emu.arch.pointer_size);
        let stack_args = values
            .len()
            .saturating_sub(self.emu.arch.cc.arg_regs().len()) as u64;
        let frame = 256 + (stack_args * ptr_size).div_ceil(16) * 16;
        let mut new_sp = (sp - frame) & !0xF;
        if self.emu.arch.cc.return_addr_reg().is_none() {
            new_sp -= ptr_size;
        }
        self.emu.write_register_u64(sp_reg, new_sp)?;
        self.emu.set_call_frame(&values, self.sentinel)?;
        self.emu.pc = address.wrapping_add(self.image_bias);
        Ok(())
    }
}

/// What the search needs from a loaded target: run one input, read the edge
/// map it left, and (for a crash report) read the machine afterwards.
///
/// [`Harness`] runs an ELF under the Linux HLE and
/// [`crate::winsnap::WinSnapHarness`] a Windows process image. The engine
/// knows neither: everything that differs between them is behind `exec`.
pub trait FuzzTarget: Sized {
    /// The emulator the target runs in.
    fn emulator(&mut self) -> &mut Emulator;

    /// Run the guest once on `input`, from the checkpoint.
    fn exec(&mut self, input: &[u8]) -> Result<ExecStatus>;

    /// Guest instructions the last execution retired.
    fn last_instructions(&self) -> u64;

    /// The largest input this target can bind, when it has a limit.
    fn input_capacity(&self) -> Option<usize> {
        None
    }

    /// The observer of type `T` registered on the emulator, if any.
    fn observer<T: 'static>(&mut self) -> Option<&mut T> {
        self.emulator()
            .observers_mut()
            .iter_mut()
            .find_map(|obs| obs.as_any_mut().and_then(|any| any.downcast_mut::<T>()))
    }

    /// The edge map of the last execution.
    ///
    /// # Panics
    /// When the target was built without edge coverage.
    fn edges(&mut self) -> &mut EdgeObserver {
        self.observer::<EdgeObserver>()
            .expect("the target was built with edge coverage")
    }

    /// Run `input` and return the comparisons it made.
    ///
    /// The comparison observer is registered for this one run: idle, it
    /// would still make the interpreter read both operands of every
    /// comparison in every run (measured: +40% on a compare-heavy loop).
    /// Registering it does not flush decoded blocks.
    fn exec_cmplog(&mut self, input: &[u8]) -> Result<(ExecStatus, Vec<Cmp>)> {
        let mut cmplog = CmpLogObserver::new();
        cmplog.active = true;
        self.emulator().add_observer(Box::new(cmplog));
        let status = self.exec(input);
        let mut removed = self
            .emulator()
            .remove_observers(|o| o.as_any().is::<CmpLogObserver>());
        let cmps = removed
            .iter_mut()
            .find_map(|o| {
                o.as_any_mut()
                    .and_then(|a| a.downcast_mut::<CmpLogObserver>())
            })
            .map(CmpLogObserver::take)
            .unwrap_or_default();
        Ok((status?, cmps))
    }

    /// Run `input` again and read the machine where it crashed.
    fn replay_context(&mut self, input: &[u8]) -> Result<(ExecStatus, CrashContext)> {
        let status = self.exec(input)?;
        let trail = self.edges().trail();
        let context = crash_context(self.emulator(), &status, trail);
        Ok((status, context))
    }
}

impl FuzzTarget for Harness {
    fn emulator(&mut self) -> &mut Emulator {
        &mut self.emu
    }

    fn last_instructions(&self) -> u64 {
        self.last_instructions
    }

    /// The largest input this harness can bind (function harness only;
    /// a program reads whatever it is given).
    fn input_capacity(&self) -> Option<usize> {
        matches!(self.spec, HarnessSpec::Function { .. }).then_some(self.input_capacity)
    }

    /// Run the guest once on `input`.
    fn exec(&mut self, input: &[u8]) -> Result<ExecStatus> {
        self.checkpoint
            .restore_keeping_translations(&mut self.emu)?;
        if let Some(edges) = self.observer::<EdgeObserver>() {
            edges.reset();
        }
        self.emu.metrics.exit_reason = None;
        self.emu.last_fault = None;
        self.emu.max_inst = Some(self.base_inst.saturating_add(self.max_inst_per_exec));
        let decode_errors_before = self.emu.metrics.decode_errors;
        // Empty for a static target, so cloning it costs nothing there.
        let hle_misses_before = self.emu.metrics.hle_misses.clone();

        let run = match self.spec.clone() {
            HarnessSpec::Program { input: source, .. } => {
                match source {
                    ProgramInput::Stdin => self.emu.seed_stdin(input),
                    ProgramInput::File(path) => {
                        self.emu
                            .vfs
                            .path_seeds
                            .insert(path, std::sync::Arc::new(input.to_vec()));
                    }
                }
                self.emu.resume()
            }
            HarnessSpec::Function { address, args } => {
                self.bind_call(address, &args, input)?;
                self.emu.run_until_pc(self.sentinel)
            }
            HarnessSpec::Snapshot { .. } => unreachable!("`build` refuses a snapshot spec"),
        };
        self.last_instructions = self.emu.inst_count.saturating_sub(self.base_inst);

        // A call the emulator does not model was answered with a synthetic
        // 0. Whatever the run did next -- crash, hang or exit -- may be that
        // answer's doing rather than the target's, so it is not evidence
        // about the target: the run is an emulator stop naming the calls.
        let missed: Vec<&str> = self
            .emu
            .metrics
            .hle_misses
            .iter()
            .filter(|(name, count)| hle_misses_before.get(*name).copied().unwrap_or(0) < **count)
            .map(|(name, _)| name.as_str())
            .collect();
        if !missed.is_empty() && !matches!(run, Ok(RunOutcome::Interrupted)) {
            return Ok(ExecStatus::EmulatorStop(format!(
                "called functions the emulator does not model ({}); each was answered with a \
                 synthetic 0",
                missed.join(", ")
            )));
        }

        Ok(match run {
            Ok(RunOutcome::HitBudget) => ExecStatus::Timeout,
            Ok(RunOutcome::Interrupted) => bail!("interrupted"),
            Ok(_) => match self.emu.exit_signal {
                Some(signal) => ExecStatus::Crash(self.signature_for_signal(signal)),
                None => ExecStatus::Ok,
            },
            Err(error) => {
                if let Some(fault) = self.emu.last_fault {
                    // An OS layer that delivers no fault signals (Windows:
                    // no SEH dispatch is modelled) stops the run at the
                    // fault, as an unhandled access violation ends the
                    // process.
                    ExecStatus::Crash(CrashSignature {
                        kind: CrashKind::MemoryFault,
                        pc: fault.pc,
                    })
                } else if self.emu.metrics.decode_errors > decode_errors_before {
                    ExecStatus::Crash(CrashSignature {
                        kind: CrashKind::UndecodableInstruction,
                        pc: self.emu.pc,
                    })
                } else {
                    ExecStatus::EmulatorStop(format!("{error:#}"))
                }
            }
        })
    }
}

/// The machine as it is after a run: the fault, the last blocks, the
/// registers and the top of the stack.
fn crash_context(emu: &mut Emulator, status: &ExecStatus, trail: Vec<u64>) -> CrashContext {
    let signal = emu.exit_signal;
    let fault = match emu.last_fault {
        Some(f) if matches!(status, ExecStatus::Crash(c) if c.kind == CrashKind::MemoryFault) => {
            FaultDetail {
                signal,
                address: Some(f.addr),
                access: Some(match f.access {
                    AccessKind::Read => "read",
                    AccessKind::Write => "write",
                    AccessKind::Execute => "execute",
                }),
                mapped: Some(f.mapped),
            }
        }
        _ => FaultDetail {
            signal,
            address: None,
            access: None,
            mapped: None,
        },
    };
    let names: Vec<&'static str> = emu.arch.gp_regs.to_vec();
    let mut registers = Vec::new();
    for name in names {
        if let Ok(v) = emu.read_register_u64(name) {
            registers.push((name.to_string(), v));
        }
    }
    let pc_reg = emu.arch.pc_reg;
    registers.push((pc_reg.to_string(), emu.pc));
    let sp = emu.read_register_u64(emu.arch.sp_reg).unwrap_or_default();
    let ptr_size = usize::from(emu.arch.pointer_size).clamp(1, 8);
    let mut stack = Vec::new();
    let ram = emu.state.ram_space();
    for i in 0..16u64 {
        let at = sp.wrapping_add(i * ptr_size as u64);
        if emu
            .state
            .page_map
            .check_access(at, AccessKind::Read)
            .is_err()
        {
            break;
        }
        let Ok(bytes) = emu.state.read_space(ram, at, ptr_size) else {
            break;
        };
        let mut word = [0u8; 8];
        match emu.arch.endian {
            fission_emulator::Endianness::Little => word[..ptr_size].copy_from_slice(&bytes),
            fission_emulator::Endianness::Big => word[8 - ptr_size..].copy_from_slice(&bytes),
        }
        stack.push(match emu.arch.endian {
            fission_emulator::Endianness::Little => u64::from_le_bytes(word),
            fission_emulator::Endianness::Big => u64::from_be_bytes(word),
        });
    }
    CrashContext {
        fault,
        pc_trace: trail,
        registers,
        stack_pointer: sp,
        stack,
    }
}

#[cfg(test)]
mod tests {
    use super::windows_command_line;

    fn line(argv: &[&str]) -> String {
        windows_command_line(&argv.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    /// Each case is how `CommandLineToArgvW` reads the line back into the
    /// same arguments.
    #[test]
    fn windows_command_lines_quote_what_would_split() {
        assert_eq!(line(&["app.exe", "in.bin"]), "app.exe in.bin");
        assert_eq!(line(&["app.exe", "a b"]), r#"app.exe "a b""#);
        assert_eq!(line(&["app.exe", ""]), r#"app.exe """#);
        assert_eq!(line(&["app.exe", r#"say "hi""#]), r#"app.exe "say \"hi\"""#);
        // Backslashes count only before a quote: doubled at the closing one.
        assert_eq!(line(&["app.exe", r"C:\dir x\"]), r#"app.exe "C:\dir x\\""#);
        assert_eq!(line(&["app.exe", r"C:\dir\file"]), r"app.exe C:\dir\file");
        assert_eq!(line(&["app.exe", r#"a\"b c"#]), r#"app.exe "a\\\"b c""#);
    }
}
