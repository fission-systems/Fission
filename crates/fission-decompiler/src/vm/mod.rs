//! Experimental VM handler semantic extraction and devirtualization slice.
//!
//! This is a bounded research track for small x86/x86-64 stack VMs: discover a
//! handler table from the VM recognition fact, lift each handler stub to
//! p-code, extract its semantics by symbolic effect matching, decode a
//! control-flow bytecode stream, and lower it to p-code basic blocks/NIR.
//!
//! It is deliberately narrow: a caller-supplied context-pointer convention,
//! absolute call/jump-table dispatch, straight-line handlers, 64-bit VM stack
//! slots and a balanced-stack bytecode model where branches and calls are
//! handled at basic-block boundaries. Unknown handlers/shapes return typed
//! errors instead of guessing. There is no production CLI surface yet.

mod bytecode;
mod lift;
mod lower;
mod reg_handler;
mod symbolic;
mod table;
mod threaded;

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::PcodeFunction;
use fission_loader::loader::LoadedBinary;
use fission_loader::loader::packers::{HandlerSiteKind, VmRecognitionReport, VmRecognitionVerdict};

pub use bytecode::{
    DecodedVmInstruction, DecodedVmStream, TransformOp, VmEntryRegSlot, VmEntryState, VmExpr,
    VmOpcodeFetch, VmOperandTransform, decode_register_vm_bytecode, extract_opcode_fetch,
    extract_vm_entry,
};
pub use lift::{
    StackBinOp, StackSym, VmBlockTerminator, VmExitRegEffect, VmLiftedBlock, VmLiftedCfg,
    VmMemEffect, VmVregEffect, lower_lifted_cfg_to_pcode, trace_register_vm_cfg,
};
pub use lower::{
    VmInstruction, VmInstructionOp, decode_vm_bytecode, lower_vm_instructions_to_pcode,
    render_vm_nir,
};
pub use reg_handler::{
    VmExitRegSlot, VmJumpSemantics, VmRegisterAnalysis, VmRegisterHandlerOp,
    VmRegisterHandlerSemantics, VmRegisterLayout, analyze_register_vm_handlers,
};
pub use threaded::{
    DecodedThreadedStep, DecodedThreadedStream, VmDispatchShapeCounts, VmEntryHop,
    VmThreadedDeltaInfo, VmThreadedDeltaProgram, VmThreadedDispatchReport, VmThreadedDispatchSite,
    VmThreadedEntryState, VmThreadedHandlerOp, VmThreadedHandlerSummary,
    decode_threaded_delta_stream, discover_threaded_dispatch, extract_threaded_delta_program,
    extract_threaded_vm_entry, trace_threaded_handler_block,
};

/// Bump when a public field changes meaning.
pub const VM_DEVIRT_SCHEMA_VERSION: u32 = 1;

/// The context layout a VM handler family uses (all offsets are byte offsets
/// from the context pointer register).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmContextLayout {
    pub ctx_register: String,
    pub vsp_offset: u64,
    pub vip_offset: u64,
    pub vreg_offset: u64,
}

impl Default for VmContextLayout {
    fn default() -> Self {
        Self {
            ctx_register: "RBP".to_string(),
            vsp_offset: 0,
            vip_offset: 8,
            vreg_offset: 0x10,
        }
    }
}

/// Limits and context convention for handler analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmDevirtConfig {
    pub context: VmContextLayout,
    /// Maximum bytes decoded for one handler stub.
    pub max_handler_bytes: usize,
    /// Maximum handler-table entries accepted.
    pub max_handlers: usize,
}

impl Default for VmDevirtConfig {
    fn default() -> Self {
        Self {
            context: VmContextLayout::default(),
            max_handler_bytes: 192,
            max_handlers: 256,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmDevirtError {
    Unsupported(String),
    UnsupportedDispatchShape { site: u64, reason: String },
    InvalidHandlerTable { table: u64, reason: String },
    HandlerAnalysis { entry: u64, reason: String },
    UnsupportedBytecode { offset: usize, reason: String },
    InvalidPcode(String),
    Render(String),
}

impl fmt::Display for VmDevirtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(why) => write!(f, "unsupported VM devirtualization target: {why}"),
            Self::UnsupportedDispatchShape { site, reason } => write!(
                f,
                "unsupported VM handler-table dispatch at {site:#x}: {reason}"
            ),
            Self::InvalidHandlerTable { table, reason } => {
                write!(f, "invalid VM handler table at {table:#x}: {reason}")
            }
            Self::HandlerAnalysis { entry, reason } => {
                write!(f, "VM handler {entry:#x} could not be analyzed: {reason}")
            }
            Self::UnsupportedBytecode { offset, reason } => {
                write!(f, "unsupported VM bytecode at +{offset:#x}: {reason}")
            }
            Self::InvalidPcode(why) => write!(f, "invalid devirtualized p-code: {why}"),
            Self::Render(why) => write!(f, "VM NIR render failed: {why}"),
        }
    }
}

impl std::error::Error for VmDevirtError {}

/// A discovered absolute handler-table dispatch and its handler entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmHandlerLayout {
    pub dispatcher_site: u64,
    pub handler_table: u64,
    /// Handler entries in opcode order (index = opcode byte).
    pub handler_entries: Vec<u64>,
    pub pointer_size: u8,
}

/// Semantics of one handler stub, extracted from the lifted p-code of the
/// stub itself rather than from a per-handler-address table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VmHandlerOp {
    /// Pop a `width`-byte immediate from the bytecode stream and push it.
    PushImm {
        width: u8,
    },
    /// Push the VM scratch virtual register.
    PushVreg,
    /// Pop the VM stack top into the VM scratch virtual register.
    PopVreg,
    Add,
    Sub,
    Xor,
    /// Pop an address, read 64 bits from guest memory, and push it.
    Load64,
    /// Pop a value then an address, and store 64 bits into guest memory.
    Store64,
    /// Advance the VM instruction pointer by a width-byte signed relative
    /// offset read from the bytecode stream (unconditional relative jump).
    JumpRel {
        width: u8,
    },
    /// Pop a condition from the VM stack and advance the VM instruction
    /// pointer by `is_zero(condition) * relative_offset`, where the signed
    /// offset is a width-byte operand read from the bytecode stream.
    JumpIfZeroRel {
        width: u8,
    },
    /// Read a width-byte signed relative offset from the bytecode stream,
    /// advance the instruction pointer past it, and call that guest address.
    CallRel {
        width: u8,
    },
    /// Pop the VM stack top into the return register and return.
    Return,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmHandlerSemantics {
    pub entry: u64,
    pub op: VmHandlerOp,
    /// Number of lifted p-code operations inspected in the handler body.
    pub lifted_op_count: usize,
}

/// Handler analysis result for one image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmAnalysis {
    pub schema_version: u32,
    pub layout: VmHandlerLayout,
    pub context: VmContextLayout,
    /// Indexed by opcode (the byte read from the VM bytecode stream).
    pub handlers: Vec<VmHandlerSemantics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

pub(super) fn is_executable_addr(binary: &LoadedBinary, address: u64) -> bool {
    binary.sections.iter().any(|section| {
        section.is_executable
            && address >= section.virtual_address
            && address
                < section
                    .virtual_address
                    .saturating_add(section.virtual_size.max(section.file_size))
    })
}

/// Decode an absolute x86/x86-64 `jmp qword ptr [index*8 + disp32]`
/// (`FF 24 C5 disp32`) or 32-bit equivalent from the bytes at `site`.
fn decode_table_dispatch_target(binary: &LoadedBinary, site: u64) -> Result<u64, String> {
    let bytes = binary
        .get_bytes(site, 12)
        .ok_or_else(|| "dispatch instruction bytes are not readable".to_string())?;
    if bytes.len() < 7 || bytes[0] != 0xFF {
        return Err("dispatch does not start with FF /4".to_string());
    }
    let modrm = bytes[1];
    if modrm & 0x38 != 0x20 {
        return Err(format!("dispatch ModRM {modrm:#04x} is not FF /4"));
    }
    let mod_bits = modrm >> 6;
    let rm = modrm & 7;
    if mod_bits != 0 || rm != 4 {
        return Err(format!(
            "only absolute SIB jump-table dispatch is modeled (mod={mod_bits}, rm={rm})"
        ));
    }
    let sib = bytes[2];
    let scale = sib >> 6;
    let index = (sib >> 3) & 7;
    let base = sib & 7;
    if index == 4 {
        return Err("dispatch SIB has no index register".to_string());
    }
    if scale != 3 {
        return Err(format!("dispatch SIB scale is {scale}, expected 8"));
    }
    if base != 5 {
        return Err(
            "dispatch uses a base register; only absolute disp32 tables are modeled".to_string(),
        );
    }
    let disp = i32::from_le_bytes([bytes[3], bytes[4], bytes[5], bytes[6]]) as i64;
    if disp < 0 {
        return Err(format!(
            "negative absolute handler table displacement {disp}"
        ));
    }
    Ok(disp as u64)
}

pub(super) fn read_pointer_le(
    binary: &LoadedBinary,
    address: u64,
    pointer_size: usize,
) -> Option<u64> {
    // A pointer the section end cuts short is not a pointer: zero-padding it
    // could turn the leftover bytes into a plausible handler address.
    let bytes = binary.view_bytes_exact(address, pointer_size)?;
    let mut raw = [0u8; 8];
    raw.get_mut(..pointer_size)?.copy_from_slice(bytes);
    Some(u64::from_le_bytes(raw))
}

/// Find the first supported absolute handler table in the VM recognition
/// report. `Ok(None)` means no table-dispatch site was recorded.
pub fn discover_handler_layout(
    binary: &LoadedBinary,
    config: &VmDevirtConfig,
) -> Result<Option<VmHandlerLayout>, VmDevirtError> {
    let Some(report) = binary.vm_protection.as_ref() else {
        return Ok(None);
    };
    discover_layout_from_report(binary, report, config)
}

fn discover_layout_from_report(
    binary: &LoadedBinary,
    report: &VmRecognitionReport,
    config: &VmDevirtConfig,
) -> Result<Option<VmHandlerLayout>, VmDevirtError> {
    if report.verdict == VmRecognitionVerdict::NotProtected {
        return Ok(None);
    }
    let table_sites: Vec<u64> = report
        .handler_patterns
        .iter()
        .filter(|site| site.kind == HandlerSiteKind::TableDispatch)
        .map(|site| site.address)
        .collect();
    let processor = binary
        .architecture
        .as_ref()
        .map(|arch| arch.processor.as_str())
        .or_else(|| binary.arch_spec.split(':').next());
    let x86 = processor.is_some_and(|name| name.eq_ignore_ascii_case("x86"));
    if table_sites.is_empty() {
        if x86 {
            return table::discover_register_table_layout(binary, config);
        }
        return Ok(None);
    }
    if !x86 {
        return Err(VmDevirtError::Unsupported(format!(
            "handler analysis requires x86/x86-64 (got {:?})",
            processor
        )));
    }
    let pointer_size = if binary.is_64bit { 8usize } else { 4usize };
    let mut last_error = None;
    for site in table_sites {
        let table = match decode_table_dispatch_target(binary, site) {
            Ok(table) => table,
            Err(reason) => {
                last_error = Some(VmDevirtError::UnsupportedDispatchShape { site, reason });
                continue;
            }
        };
        let mut entries = Vec::new();
        for index in 0..config.max_handlers {
            let Some(address) = table.checked_add((index * pointer_size) as u64) else {
                break;
            };
            let Some(value) = read_pointer_le(binary, address, pointer_size) else {
                break;
            };
            if value == 0 || !is_executable_addr(binary, value) {
                break;
            }
            entries.push(value);
        }
        if entries.len() < 2 {
            last_error = Some(VmDevirtError::InvalidHandlerTable {
                table,
                reason: format!(
                    "found {} executable handler entr{} (need at least 2)",
                    entries.len(),
                    if entries.len() == 1 { "y" } else { "ies" }
                ),
            });
            continue;
        }
        return Ok(Some(VmHandlerLayout {
            dispatcher_site: site,
            handler_table: table,
            handler_entries: entries,
            pointer_size: pointer_size as u8,
        }));
    }
    match table::discover_register_table_layout(binary, config) {
        Ok(Some(layout)) => Ok(Some(layout)),
        Ok(None) => Err(last_error.unwrap_or_else(|| {
            VmDevirtError::Unsupported(
                "no handler-table dispatch shape could be decoded".to_string(),
            )
        })),
        Err(error) => match last_error {
            Some(last_error) => Err(last_error),
            None => Err(error),
        },
    }
}

fn handler_max_bytes(
    binary: &LoadedBinary,
    layout: &VmHandlerLayout,
    entry: u64,
    config: &VmDevirtConfig,
) -> usize {
    let cap = config.max_handler_bytes.max(1);
    if let Some(function) = binary.function_at(entry) {
        if function.size > 0 {
            return (function.size as usize).clamp(1, cap);
        }
    }
    let next = layout
        .handler_entries
        .iter()
        .copied()
        .filter(|address| *address > entry)
        .min();
    next.map(|next| (next - entry) as usize)
        .filter(|bytes| *bytes > 0)
        .unwrap_or(cap)
        .min(cap)
}

/// Analyze the discovered handler table and extract one semantic operation per
/// handler entry. Returns `Ok(None)` when the image has no supported VM
/// handler table.
pub fn analyze_vm_handlers(
    binary: &LoadedBinary,
    config: &VmDevirtConfig,
) -> Result<Option<VmAnalysis>, VmDevirtError> {
    let Some(layout) = discover_handler_layout(binary, config)? else {
        return Ok(None);
    };
    let Some(load_spec) = binary.load_spec() else {
        return Err(VmDevirtError::Unsupported(
            "handler analysis requires a load spec".to_string(),
        ));
    };
    let register_map = fission_sleigh::runtime::try_register_map_for_load_spec(load_spec)
        .map_err(|e| VmDevirtError::Unsupported(format!("register map: {e}")))?
        .ok_or_else(|| {
            VmDevirtError::Unsupported("language has no compiled register map".to_string())
        })?;
    let mut handlers = Vec::with_capacity(layout.handler_entries.len());
    let mut cache = std::collections::BTreeMap::new();
    for entry in &layout.handler_entries {
        if let Some(existing) = cache.get(entry).copied() {
            handlers.push(existing);
            continue;
        }
        let max_bytes = handler_max_bytes(binary, &layout, *entry, config);
        let pcode = crate::decode_rust_sleigh_pcode(
            binary,
            &format!("vm_handler_{entry:x}"),
            *entry,
            max_bytes,
            config.max_handlers.max(16),
            false,
            false,
        )
        .map_err(|reason| VmDevirtError::HandlerAnalysis {
            entry: *entry,
            reason,
        })?;
        let lifted_op_count = pcode.blocks.iter().map(|block| block.ops.len()).sum();
        let op = symbolic::extract_handler_op(&pcode, &register_map, &config.context).map_err(
            |reason| VmDevirtError::HandlerAnalysis {
                entry: *entry,
                reason,
            },
        )?;
        let semantics = VmHandlerSemantics {
            entry: *entry,
            op,
            lifted_op_count,
        };
        cache.insert(*entry, semantics);
        handlers.push(semantics);
    }
    let limitations = vec![
        "context layout is supplied by the caller; only absolute SIB handler-table dispatch and straight-line x86/x86-64 handler stubs are modeled".to_string(),
        "handler semantics are extracted by symbolic p-code effect matching; virtualized code is represented in the VM's own stack-machine model before p-code lowering".to_string(),
        "bytecode control flow is lowered with a balanced VM stack at basic-block boundaries; the VM stack is not carried across blocks".to_string(),
        "register-base table fetch/jump sites resolve the base register to a static definition and evaluate the calc-jmp transform on table entries; an uninitialized register added as a relocation delta is evaluated as zero at the image's preferred base".to_string(),
    ];
    Ok(Some(VmAnalysis {
        schema_version: VM_DEVIRT_SCHEMA_VERSION,
        layout,
        context: config.context.clone(),
        handlers,
        limitations,
    }))
}

/// Convenience: analyze with default config.
pub fn analyze_vm(binary: &LoadedBinary) -> Result<Option<VmAnalysis>, VmDevirtError> {
    analyze_vm_handlers(binary, &VmDevirtConfig::default())
}

/// Convenience: decode and lower with default analysis already in hand.
pub fn devirtualize_vm_bytecode(
    binary: &LoadedBinary,
    analysis: &VmAnalysis,
    bytecode_address: u64,
    bytecode: &[u8],
) -> Result<(Vec<VmInstruction>, PcodeFunction), VmDevirtError> {
    let instructions = decode_vm_bytecode(analysis, bytecode_address, bytecode)?;
    let pcode = lower_vm_instructions_to_pcode(binary, &instructions)?;
    Ok((instructions, pcode))
}

#[cfg(test)]
mod tests;
