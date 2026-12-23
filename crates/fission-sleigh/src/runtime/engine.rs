use anyhow::Result;
use fission_pcode_ir::PcodeOp;

use crate::compiler::{CompiledFrontend, EntrySpec};
use crate::runtime::spine::compiled_table;
use crate::runtime::{
    DecodedInstruction, ExecutionEngineKey, PackedContextOverride, RuntimeExecutionDetails,
    RuntimeSleighError,
};

pub(crate) fn decode_and_lift_with_details(
    entry: &EntrySpec,
    engine: Option<ExecutionEngineKey>,
    compiled: &CompiledFrontend,
    bytes: &[u8],
    address: u64,
    context_override: Option<PackedContextOverride>,
) -> Result<(Vec<PcodeOp>, u64, RuntimeExecutionDetails)> {
    match engine {
        Some(ExecutionEngineKey::CompiledTable) => {
            compiled_table::decode_and_lift_with_context_override(
                compiled,
                bytes,
                address,
                context_override,
            )
        }
        _ => Err(RuntimeSleighError::UnsupportedPcodeTemplate {
            language: entry.entry_id.clone(),
            reason: format!(
                "{} runtime status is executable, but no shared execution engine is registered",
                entry.entry_id
            ),
        }
        .into()),
    }
}

pub(crate) fn decode_instruction_and_lift_with_details(
    entry: &EntrySpec,
    engine: Option<ExecutionEngineKey>,
    compiled: &CompiledFrontend,
    bytes: &[u8],
    address: u64,
    context_override: Option<PackedContextOverride>,
) -> Result<(
    DecodedInstruction,
    Vec<PcodeOp>,
    u64,
    RuntimeExecutionDetails,
)> {
    match engine {
        Some(ExecutionEngineKey::CompiledTable) => {
            compiled_table::decode_instruction_and_lift_with_context_override(
                compiled,
                bytes,
                address,
                context_override,
            )
        }
        _ => Err(RuntimeSleighError::UnsupportedPcodeTemplate {
            language: entry.entry_id.clone(),
            reason: format!(
                "{} runtime status is executable, but no shared execution engine is registered",
                entry.entry_id
            ),
        }
        .into()),
    }
}

/// [`decode_instruction_and_lift_with_details`], recording into `reads` what
/// the lift read.
pub(crate) fn decode_instruction_and_lift_tracked<'a>(
    entry: &EntrySpec,
    engine: Option<ExecutionEngineKey>,
    compiled: &CompiledFrontend,
    bytes: &'a [u8],
    address: u64,
    context_override: Option<PackedContextOverride>,
    reads: &'a compiled_table::LiftReads,
) -> Result<(
    DecodedInstruction,
    Vec<PcodeOp>,
    u64,
    RuntimeExecutionDetails,
)> {
    match engine {
        Some(ExecutionEngineKey::CompiledTable) => {
            compiled_table::decode_instruction_and_lift_tracked(
                compiled,
                bytes,
                address,
                context_override,
                Some(reads),
            )
        }
        _ => Err(RuntimeSleighError::UnsupportedPcodeTemplate {
            language: entry.entry_id.clone(),
            reason: format!(
                "{} runtime status is executable, but no shared execution engine is registered",
                entry.entry_id
            ),
        }
        .into()),
    }
}

/// [`decode_instruction_and_lift_tracked`], with a wider memory window than
/// the instruction slice itself (for crossbuild targets earlier in a packet).
#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_instruction_and_lift_in_window_tracked<'a>(
    entry: &EntrySpec,
    engine: Option<ExecutionEngineKey>,
    compiled: &'a CompiledFrontend,
    instruction_bytes: &'a [u8],
    address: u64,
    window_bytes: &'a [u8],
    window_base: u64,
    context_override: Option<PackedContextOverride>,
    reads: Option<&'a compiled_table::LiftReads>,
    crossbuild_contexts: Option<&'a std::collections::BTreeMap<u64, PackedContextOverride>>,
) -> Result<(
    DecodedInstruction,
    Vec<PcodeOp>,
    u64,
    RuntimeExecutionDetails,
)> {
    match engine {
        Some(ExecutionEngineKey::CompiledTable) => {
            compiled_table::decode_instruction_and_lift_in_window_tracked(
                compiled,
                instruction_bytes,
                address,
                window_bytes,
                window_base,
                context_override,
                reads,
                crossbuild_contexts,
            )
        }
        _ => Err(RuntimeSleighError::UnsupportedPcodeTemplate {
            language: entry.entry_id.clone(),
            reason: format!(
                "{} runtime status is executable, but no shared execution engine is registered",
                entry.entry_id
            ),
        }
        .into()),
    }
}

pub(crate) fn decode_instruction(
    entry: &EntrySpec,
    engine: Option<ExecutionEngineKey>,
    compiled: &CompiledFrontend,
    bytes: &[u8],
    address: u64,
) -> Result<DecodedInstruction> {
    match engine {
        Some(ExecutionEngineKey::CompiledTable) => {
            compiled_table::decode_instruction(compiled, bytes, address)
        }
        _ => Err(RuntimeSleighError::UnsupportedPcodeTemplate {
            language: entry.entry_id.clone(),
            reason: format!(
                "{} runtime status is executable, but no shared execution engine is registered",
                entry.entry_id
            ),
        }
        .into()),
    }
}

pub(crate) fn decode_instruction_with_context(
    entry: &EntrySpec,
    engine: Option<ExecutionEngineKey>,
    compiled: &CompiledFrontend,
    bytes: &[u8],
    address: u64,
    context_override: Option<PackedContextOverride>,
) -> Result<DecodedInstruction> {
    match engine {
        Some(ExecutionEngineKey::CompiledTable) => compiled_table::decode_instruction_with_context(
            compiled,
            bytes,
            address,
            context_override,
        ),
        _ => Err(RuntimeSleighError::UnsupportedPcodeTemplate {
            language: entry.entry_id.clone(),
            reason: format!(
                "{} runtime status is executable, but no shared execution engine is registered",
                entry.entry_id
            ),
        }
        .into()),
    }
}

/// Like [`decode_instruction_with_context`] but never emits p-code -- see
/// `compiled_table::decode_instruction_no_pcode`'s doc comment for why a
/// decode-only caller wants this instead.
pub(crate) fn decode_instruction_no_pcode(
    entry: &EntrySpec,
    engine: Option<ExecutionEngineKey>,
    compiled: &CompiledFrontend,
    bytes: &[u8],
    address: u64,
    context_override: Option<PackedContextOverride>,
    read_end: Option<&std::cell::Cell<usize>>,
) -> Result<DecodedInstruction> {
    match engine {
        Some(ExecutionEngineKey::CompiledTable) => compiled_table::decode_instruction_no_pcode(
            compiled,
            bytes,
            address,
            context_override,
            read_end,
        ),
        _ => Err(RuntimeSleighError::UnsupportedPcodeTemplate {
            language: entry.entry_id.clone(),
            reason: format!(
                "{} runtime status is executable, but no shared execution engine is registered",
                entry.entry_id
            ),
        }
        .into()),
    }
}
