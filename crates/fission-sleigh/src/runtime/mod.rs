mod address_state;
mod constructor_coverage;
mod decode;
#[cfg(test)]
mod decode_depth_tests;
#[cfg(test)]
mod decode_parallel_tests;
mod decode_types;
mod diagnostics;
mod engine;
mod frontend;
mod frontend_artifact;
mod function;
mod instruction_reuse;
mod intrinsics;
mod lift;
mod packed_decode;
pub use decode::{Resync, ResyncSweep, UndecodedRange};
pub use instruction_reuse::{InstructionRecords, InstructionReuse};
pub use lift::{
    attach_inferred_indirect_edges, confirm_cfg_dependent_dispatches,
    confirm_cfg_dependent_dispatches_with_callee_saved, detach_indirect_edges,
    resolve_indirect_branch_dispatches, resolve_indirect_branch_dispatches_with_callee_saved,
    resolve_indirect_branch_targets, unresolved_indirect_branches, FunctionLiftError,
    ResolvedDispatch,
};
pub use packed_decode::PackedDecodedPcodeFunction;
#[cfg(test)]
mod arm_state_semantics_tests;
mod registry;
mod sla_maps;
mod spine;
#[cfg(test)]
mod table_failure_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod thumb_semantics_tests;
#[cfg(test)]
mod unlace_processor_smoke_tests;
mod userop_classes;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use anyhow::{anyhow, bail, Context, Result};
use fission_core::architecture::BinaryLoadSpec;
use fission_pcode_ir::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use serde::{Deserialize, Serialize};

use crate::compiler::{
    compile_frontend_for_entry_spec, discover_all_entry_specs, CompiledFrontend, EntrySpec,
};
pub use crate::packed_context::PackedContextOverride;
pub use constructor_coverage::{
    all_constructors, ConstructorKey, ConstructorTracer, DirectedSearch, ROOT_TABLE,
};

static RUNTIME_ARTIFACT_FAILURE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Record that a lazily held constructor of a validated runtime artifact did
/// not decode. Callers that treat any decode error as "not code" (function
/// discovery's sweeps do) would otherwise turn it into silently missing code;
/// [`runtime_artifact_failure`] lets a command fail on it instead. A
/// supervisor also records the failure a worker process reports, so it is not
/// lost with the worker.
pub fn record_runtime_artifact_failure(reason: String) {
    if RUNTIME_ARTIFACT_FAILURE.set(reason.clone()).is_ok() {
        tracing::error!("SLEIGH runtime artifact constructor did not decode: {reason}");
    }
}

/// The first runtime artifact decode failure of this process, if any. A
/// command whose results came through such a frontend may be missing code
/// and should fail rather than report them.
pub fn runtime_artifact_failure() -> Option<&'static str> {
    RUNTIME_ARTIFACT_FAILURE.get().map(String::as_str)
}
pub use address_state::{is_low_bit_code_context_field, RuntimeAddressState};
use decode_types::{checked_instruction_fallthrough, DEFAULT_FUNCTION_INSTRUCTION_LIMIT};
pub use decode_types::{
    is_terminal_control_flow, DecodeContract, DecodeMemoryContext, DecodeStopReason,
    DecodedFlowKind, DecodedInstruction, DecodedPcodeFunction, DecodedReference,
    DecodedReferenceKind, InstructionCfgHints, NoreturnSyscallSpec, RuntimeExecutionDetails,
    RuntimeFrontendStatus, RuntimeSleighError, UNIQUE_SPACE_ID,
};
use function::build_cfg_blocks_with_hosts;
pub use function::{
    build_cfg_blocks, build_cfg_blocks_from_ops, build_cfg_blocks_with_hints,
    build_instruction_cfg_snapshot,
};
pub use intrinsics::{
    build_default_intrinsic_registry, is_supervisor_call_userop, AARCH64_CRC32C_POLY,
    AARCH64_CRC32_POLY, X86_CRC32_POLY,
};
pub use registry::{
    CompiledRuntimeRegistry, ExecutionEngineKey, ProcessorDescriptor, RuntimeEntrySelection,
    RuntimeEntrySelectionError, RuntimeEntrySelectionSource, RuntimeFrontendDescriptor,
    RuntimeSupportLevel, RuntimeVariantDescriptor,
};
#[cfg(test)]
use sla_maps::SLA_RUNTIME_MAP_PARSES;
use sla_maps::{compute_sla_spec_version, sla_runtime_maps_for_language};
pub use sla_maps::{
    intrinsic_registry_for_language, intrinsic_registry_for_load_spec, register_map_for_load_spec,
    sla_spec_version_for_load_spec, try_register_map_for_load_spec,
    try_sla_runtime_maps_for_load_spec, try_userop_map_for_load_spec, userop_map_for_load_spec,
    SlaRuntimeMaps,
};
pub use spine::compiled_table::encode::{
    reads_as, Alias, EncodeError, Encoded, Encoder, InstructionRequest, Operand, ReadsAs, Required,
};
pub use spine::compiled_table::{Base, Witness};
pub use spine::{LanguageRuntime, ProcessorRuntimeProfile, RuntimeAttemptReport, RuntimeEndian};
pub use userop_classes::{classed_userop_names, userop_class_of, userop_classes};

#[derive(Debug, Clone)]
pub struct RuntimeSleighFrontend {
    language: String,
    entry: EntrySpec,
    status: RuntimeFrontendStatus,
    /// The registry's execution engine for `entry`, resolved once here: the
    /// registry is immutable, and looking it up by entry id on every decode
    /// cost a string-keyed map walk per instruction.
    engine: Option<ExecutionEngineKey>,
    compiled: Option<std::sync::Arc<CompiledFrontend>>,
}
