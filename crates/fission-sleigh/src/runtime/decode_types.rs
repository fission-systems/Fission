//! Decode contract, decoded-instruction and runtime error types shared across the runtime.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use anyhow::{anyhow, Result};
use fission_pcode_ir::{PcodeFunction, PcodeOpcode};
use serde::{Deserialize, Serialize};

pub(super) const DEFAULT_FUNCTION_INSTRUCTION_LIMIT: usize = 512;

pub const UNIQUE_SPACE_ID: u64 = 3;

pub(super) fn checked_instruction_fallthrough(address: u64, length: u64) -> Result<u64> {
    address
        .checked_add(length)
        .ok_or_else(|| anyhow!("instruction address overflow at 0x{address:x} length {length}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeFrontendStatus {
    RegisteredCompileOnly,
    ExecutableCandidate,
}

impl RuntimeFrontendStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RegisteredCompileOnly => "registered_compile_only",
            Self::ExecutableCandidate => "executable_candidate",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeSleighError {
    DecodeNoMatch {
        language: String,
        address: u64,
    },
    UnsupportedGeneratedSemantic {
        language: String,
        status: RuntimeFrontendStatus,
    },
    UnsupportedPcodeTemplate {
        language: String,
        reason: String,
    },
    InvalidPcodeShape {
        language: String,
        reason: String,
    },
    /// A constructor of a validated runtime artifact did not decode at first
    /// use: an internal error, never a constructor silently left out.
    CorruptRuntimeArtifact {
        table: String,
        reason: String,
    },
    /// The instruction decodes, but its SLEIGH constructor (or one it builds)
    /// is `unimpl`: there is no p-code for what it does.
    UnimplementedPcode {
        language: String,
        address: u64,
        mnemonic: String,
    },
}

impl fmt::Display for RuntimeSleighError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DecodeNoMatch { language, address } => {
                write!(f, "DecodeNoMatch: {language} has no match at 0x{address:x}")
            }
            Self::UnsupportedGeneratedSemantic { language, status } => write!(
                f,
                "UnsupportedGeneratedSemantic: {language} runtime status is {}",
                status.as_str()
            ),
            Self::UnsupportedPcodeTemplate { language, reason } => {
                write!(f, "UnsupportedPcodeTemplate: {language}: {reason}")
            }
            Self::InvalidPcodeShape { language, reason } => {
                write!(f, "InvalidPcodeShape: {language}: {reason}")
            }
            Self::CorruptRuntimeArtifact { table, reason } => {
                write!(f, "CorruptRuntimeArtifact: table {table}: {reason}")
            }
            Self::UnimplementedPcode {
                language,
                address,
                mnemonic,
            } => write!(
                f,
                "UnimplementedPcode: {language}: `{mnemonic}` at 0x{address:x} has no p-code \
                 semantics (SLEIGH unimpl)"
            ),
        }
    }
}

impl std::error::Error for RuntimeSleighError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeExecutionDetails {
    pub template_source: Option<crate::compiler::CompiledTemplateSource>,
    /// Resolved ContextCommit entries emitted while binding this instruction.
    /// Each entry: (target_address, word_index, mask, value).
    #[serde(default)]
    pub pending_context_commits: Vec<(u64, u32, u32, u32)>,
    /// User-defined P-Code operation table: userop_id → name.
    /// Populated from the compiled frontend's `.sla` `<userop_head>` table.
    /// `Arc`, matching `CompiledFrontend::userops` -- see its doc comment.
    #[serde(default)]
    pub userops: std::sync::Arc<std::collections::BTreeMap<u32, String>>,
    /// Bytes of the delay-slot instructions whose p-code this instruction's
    /// p-code includes (SLEIGH `delayslot`: MIPS, SH, MicroBlaze, SPARC...).
    /// The instruction falls through to `address + length + delay_slot_bytes`,
    /// as Ghidra's fall-through offset does; 0 without a delay slot.
    #[serde(default)]
    pub delay_slot_bytes: u32,
    /// Mnemonic of an `unimpl` constructor this instruction reached. Its
    /// effects are missing from the ops, so the lift APIs fail with
    /// [`RuntimeSleighError::UnimplementedPcode`] instead of returning them.
    #[serde(default)]
    pub unimplemented_pcode: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecodeStopReason {
    TerminalControlFlow,
    IndirectBranchHalt,
    InputExhausted,
    InstructionLimit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedPcodeFunction {
    pub function: PcodeFunction,
    /// Decoded instructions that contributed to the reachable function graph.
    pub instructions: Vec<DecodedInstruction>,
    pub decoded_instructions: usize,
    pub stop_reason: DecodeStopReason,
    pub template_source_counts: BTreeMap<String, usize>,
    /// Reachable instruction start addresses in ascending order (includes zero-pcode nops).
    pub reachable_instruction_addresses: Vec<u64>,
    /// Decoded byte length per reachable instruction address.
    pub instruction_lengths: BTreeMap<u64, u64>,
    /// Indirect branch targets inferred during lift, keyed by branch site address.
    pub inferred_indirect_edges: BTreeMap<u64, Vec<u64>>,
    /// Union of inferred and jump-table indirect branch targets.
    pub indirect_targets: BTreeSet<u64>,
}

/// Supervisor-call numbers that never return on the binary's target OS
/// (for example Linux x86-64 `exit` = 60 and `exit_group` = 231).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NoreturnSyscallSpec {
    /// Register-space offset of the syscall-number register.
    pub nr_reg_offset: u64,
    /// Size in bytes of the syscall-number register.
    pub nr_reg_size: u32,
    /// Sorted syscall numbers that never return.
    pub numbers: Vec<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DecodeMemoryContext {
    pub relative_address_bases: Vec<u64>,
    pub jump_table_targets: Vec<u64>,
    /// Loader-provided label addresses (for example COFF `.l_startw`) within the lifted function.
    pub block_entry_hints: Vec<u64>,
    /// Flow-reference targets (jump/jcc destinations) promoted to block leaders.
    pub flow_leaders: Vec<u64>,
    /// Explicit non-call flow edges `(from_instruction, to)` within the lifted function.
    pub flow_edges: Vec<(u64, u64)>,
    /// Call instruction addresses whose callee is known to never return.
    pub noreturn_callsites: Vec<u64>,
    /// Entries of the functions known to never return, ascending. A decode
    /// failure reached only by falling through a call to one is not a failure
    /// of the lift.
    pub noreturn_targets: std::sync::Arc<Vec<u64>>,
    /// OS-supplied supervisor-call numbers that never return when the syscall
    /// number register is statically known to hold a listed constant.
    pub noreturn_syscall: Option<NoreturnSyscallSpec>,
    /// `[start, end)` ranges the object file marks as data. A decode failure
    /// inside one is not a failure of the lift.
    pub mapped_data: Vec<(u64, u64)>,
    /// Extra addresses to actively decode from, even when nothing in the
    /// naturally-decoded flow (`Branch`/`CBranch`/`Call` targets) ever
    /// reaches them -- e.g. a C++ exception-handling landing pad, which the
    /// personality routine unwinds into directly at runtime, never via an
    /// ordinary jump/call instruction the decode worklist would otherwise
    /// discover. Unlike `block_entry_hints`/`flow_leaders` (which only
    /// affect how *already-decoded* instructions get grouped into blocks),
    /// these seed the decode worklist itself, and the separate reachability
    /// pass that runs after it -- both are required for a block to survive
    /// into the final `PcodeFunction`.
    pub additional_decode_entries: Vec<u64>,
    /// Read-only image windows the jump-table reader may consult, as
    /// `(virtual address, bytes)`.
    ///
    /// A switch table does not have to live inside the function that jumps
    /// through it. On x86-64 GCC at `-O0` it sits in `.rodata` as signed
    /// 32-bit displacements from the table's own address, and the function
    /// only holds the `lea`/`jmp` that reads it. The jump-table reader used
    /// to look for the table in the decoded function's own bytes and give up
    /// when it was not there, which left every case of every such `switch`
    /// undecoded -- `bzip2`'s `BZ2_decompress` reached 232 of its ~6,000
    /// instructions.
    ///
    /// Shared rather than copied: these are whole sections, and a decode
    /// context is built per function.
    pub readonly_windows: Vec<(u64, std::sync::Arc<[u8]>)>,
}

/// Merged instruction-level CFG hints consumed by `build_instruction_cfg_snapshot`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstructionCfgHints {
    pub block_leaders: BTreeSet<u64>,
    pub flow_edges: Vec<(u64, u64)>,
    pub noreturn_callsites: BTreeSet<u64>,
}

impl InstructionCfgHints {
    pub fn from_memory_context(ctx: &DecodeMemoryContext) -> Self {
        let mut block_leaders = BTreeSet::new();
        block_leaders.extend(ctx.block_entry_hints.iter().copied());
        block_leaders.extend(ctx.flow_leaders.iter().copied());
        Self {
            block_leaders,
            flow_edges: ctx.flow_edges.clone(),
            noreturn_callsites: ctx.noreturn_callsites.iter().copied().collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecodedFlowKind {
    None,
    Jump,
    ConditionalJump,
    Call,
    Return,
    Interrupt,
    Syscall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecodedReferenceKind {
    BranchTarget,
    CallTarget,
    MemoryAddress,
    ImmediateAddress,
    RipRelativeAddress,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedReference {
    pub target: u64,
    pub kind: DecodedReferenceKind,
    pub operand_index: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedInstruction {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub length: usize,
    pub mnemonic: String,
    pub operands_text: String,
    pub flow_kind: DecodedFlowKind,
    pub direct_target: Option<u64>,
    pub references: Vec<DecodedReference>,
    /// Resolved ContextCommit entries from Ghidra's `globalset` directive.
    /// Each entry: (target_address, word_index, mask, value).
    /// Multi-instruction decoders should apply these to the context before
    /// decoding the instruction at `target_address`.
    #[serde(default)]
    pub pending_context_commits: Vec<(u64, u32, u32, u32)>,
    /// A `CALL` op this instruction emits executes only part-way through its
    /// p-code (parallel packet, named flow section, ...): earlier ops of the
    /// same instruction are real work that must run before a call stub
    /// intercepts the transfer.
    #[serde(default)]
    pub deferred_call_prefix: bool,
}

impl DecodedInstruction {
    pub fn instruction_text(&self) -> String {
        if self.operands_text.is_empty() {
            self.mnemonic.clone()
        } else {
            format!("{} {}", self.mnemonic, self.operands_text)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeContract {
    pub instruction_limit: usize,
    pub stop_at_indirect_branch: bool,
}

impl DecodeContract {
    pub const fn strict_function(instruction_limit: usize) -> Self {
        Self {
            instruction_limit,
            stop_at_indirect_branch: true,
        }
    }

    pub const fn decomp_function(instruction_limit: usize) -> Self {
        Self {
            instruction_limit,
            stop_at_indirect_branch: false,
        }
    }

    pub const fn is_terminal_control_flow(self, opcode: PcodeOpcode) -> bool {
        matches!(opcode, PcodeOpcode::Return)
            || (self.stop_at_indirect_branch && matches!(opcode, PcodeOpcode::BranchInd))
    }
}

pub fn is_terminal_control_flow(opcode: PcodeOpcode) -> bool {
    DecodeContract::strict_function(DEFAULT_FUNCTION_INSTRUCTION_LIMIT)
        .is_terminal_control_flow(opcode)
}
