//! Executable-section xref scanning shared by the flow projection and full index.

use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::{
    DecodedFlowKind, DecodedInstruction, DecodedReferenceKind, InstructionReuse,
    PackedContextOverride, RuntimeSleighFrontend,
};
use rustc_hash::FxHashSet;

/// What the executable-section scan covered.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(in crate::analysis) struct CodeScanCoverage {
    /// Sections decoded end to end with no undecodable bytes.
    pub(super) completed: usize,
    /// One reason per section that was not.
    pub(super) omitted: Vec<XrefOmissionReason>,
    /// Stretches of executable bytes the sweep stepped over undecoded.
    pub(super) undecoded_ranges: usize,
    pub(super) undecoded_bytes: u64,
}

use super::{OPERAND_INDEX_MNEMONIC, Xref, XrefType};
use crate::analysis::xref_coverage::XrefOmissionReason;

/// Project calls and jumps from the same executable-section decode as the xref index.
pub(in crate::analysis) fn visit_code_flow_xrefs(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    visit: impl FnMut(Xref),
) {
    visit_code_flow_xrefs_reusing(binary, frontend, None, visit);
}

/// [`visit_code_flow_xrefs`], taking already-lifted instructions from `reuse`
/// where it holds them. The xrefs are the same.
pub(in crate::analysis) fn visit_code_flow_xrefs_reusing(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    reuse: Option<&InstructionReuse>,
    mut visit: impl FnMut(Xref),
) {
    scan_executable_code_reusing(binary, frontend, reuse, |instruction| {
        visit_instruction_xrefs(&instruction, None, None, &mut visit);
    });
}

/// The references the full index takes from the executable sections, read by
/// the sweep that projects the flow edges, for
/// [`super::XrefDatabase::from_collected`].
pub(in crate::analysis) struct CollectedReferences {
    /// In the order the index adds them.
    pub(super) xrefs: Vec<Xref>,
    pub(super) scanned: CodeScanCoverage,
}

/// [`visit_code_flow_xrefs_reusing`], also keeping what the full index reads
/// from the same instructions, so that building it needs no second decode.
pub(in crate::analysis) fn visit_code_flow_xrefs_collecting(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    reuse: Option<&InstructionReuse>,
    mut visit: impl FnMut(Xref),
) -> CollectedReferences {
    let scope = IndexScope::of(binary);
    let mut xrefs = Vec::new();
    let scanned = scan_executable_code_reusing(binary, frontend, reuse, |instruction| {
        visit_instruction_xrefs(&instruction, None, None, &mut visit);
        scope.visit(&instruction, |xref| xrefs.push(xref));
    });
    CollectedReferences { xrefs, scanned }
}

/// What the full index judges an instruction's references by.
pub(super) struct IndexScope {
    /// Every address the image maps, so a data reference can be judged by
    /// whether it lands *in the binary* rather than by whether it lands in
    /// the code section being decoded.
    mapped: Vec<(u64, u64)>,
    /// Entries of the functions the binary defines (see
    /// [`is_call_to_function_behind`]).
    entries: FxHashSet<u64>,
}

impl IndexScope {
    pub(super) fn of(binary: &LoadedBinary) -> Self {
        Self {
            mapped: binary
                .sections
                .iter()
                .filter(|section| section.is_addressable())
                .filter_map(|section| {
                    let size = section.virtual_size.max(section.file_size);
                    let end = section.virtual_address.checked_add(size)?;
                    (size > 0).then_some((section.virtual_address, end))
                })
                .collect(),
            entries: binary
                .functions
                .iter()
                .filter(|f| !f.is_import)
                .map(|f| f.address)
                .collect(),
        }
    }

    /// The xrefs the full index holds for `instruction`, in the order it adds
    /// them.
    pub(super) fn visit(&self, instruction: &DecodedInstruction, visit: impl FnMut(Xref)) {
        visit_instruction_xrefs(instruction, Some(&self.mapped), Some(&self.entries), visit);
    }
}

#[cfg(test)]
thread_local! {
    /// Lifted instructions the last sweep this thread started was offered.
    pub(in crate::analysis) static SWEEP_OFFERED: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    /// Sweeps of the executable sections this thread started.
    pub(super) static SWEEPS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

pub(super) fn scan_executable_code_reusing(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    reuse: Option<&InstructionReuse>,
    visit: impl FnMut(DecodedInstruction),
) -> CodeScanCoverage {
    scan_executable_code_with_gaps(binary, frontend, reuse, visit, |_, _, _, _| {})
}

/// Also report the section and extent of each gap observed by the xref sweep.
pub(in crate::analysis) fn scan_executable_code_with_gaps(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    reuse: Option<&InstructionReuse>,
    mut visit: impl FnMut(DecodedInstruction),
    mut gap: impl FnMut(&str, u64, u64, XrefOmissionReason),
) -> CodeScanCoverage {
    #[cfg(test)]
    SWEEP_OFFERED.with(|offered| offered.set(reuse.map_or(0, InstructionReuse::len)));
    #[cfg(test)]
    SWEEPS.with(|sweeps| sweeps.set(sweeps.get() + 1));
    let mut coverage = CodeScanCoverage::default();
    for section in binary.executable_sections() {
        if section.file_size == 0 {
            continue;
        }
        let Some(code) = usize::try_from(section.file_offset)
            .ok()
            .and_then(|start| {
                usize::try_from(section.file_size)
                    .ok()
                    .and_then(|sz| start.checked_add(sz))
                    .map(|end| (start, end))
            })
            .and_then(|(start, end)| binary.data.as_slice().get(start..end))
        else {
            gap(
                &section.name,
                section.virtual_address,
                section.file_size,
                XrefOmissionReason::SectionBytesUnavailable,
            );
            coverage
                .omitted
                .push(XrefOmissionReason::SectionBytesUnavailable);
            continue;
        };
        let address_state = frontend.normalize_low_bit_code_address(section.virtual_address);
        let base_addr = address_state.address;
        let context_override = crate::analysis::decode_context_for_address(
            binary,
            frontend,
            section.virtual_address,
            address_state.context_override,
        );
        decode_code(
            frontend,
            code,
            base_addr,
            context_override,
            reuse,
            &mut visit,
            &mut coverage,
            &mut |address, length, reason| gap(&section.name, address, length, reason),
        );
    }
    coverage
}

/// Sweep one section, resyncing past bytes nothing decodes from: an ARM
/// literal pool after a function must not end the scan of every function
/// after it. The bytes stepped over are counted, not guessed at.
fn decode_code(
    frontend: &RuntimeSleighFrontend,
    code: &[u8],
    base_addr: u64,
    context_override: Option<PackedContextOverride>,
    reuse: Option<&InstructionReuse>,
    visit: &mut impl FnMut(DecodedInstruction),
    coverage: &mut CodeScanCoverage,
    gap: &mut impl FnMut(u64, u64, XrefOmissionReason),
) {
    let Ok(sweep) = frontend.decode_window_resyncing(code, base_addr, context_override, reuse)
    else {
        gap(
            base_addr,
            code.len() as u64,
            XrefOmissionReason::InstructionDecodeFailed,
        );
        coverage
            .omitted
            .push(XrefOmissionReason::InstructionDecodeFailed);
        return;
    };
    if sweep.instructions.is_empty() && !code.is_empty() {
        coverage
            .omitted
            .push(XrefOmissionReason::InstructionDecodeFailed);
    } else if sweep.undecoded.is_empty() {
        coverage.completed += 1;
    } else {
        coverage
            .omitted
            .push(XrefOmissionReason::UndecodedExecutableRanges);
    }
    coverage.undecoded_ranges += sweep.undecoded.len();
    coverage.undecoded_bytes += sweep
        .undecoded
        .iter()
        .map(|range| range.length)
        .sum::<u64>();
    for range in sweep.undecoded {
        gap(
            range.address,
            range.length,
            XrefOmissionReason::UndecodedExecutableRanges,
        );
    }
    sweep.instructions.into_iter().for_each(visit);
}

/// A `call` whose destination is the next instruction.
///
/// The x86 spec lifts `call +0` as a branch so the get-PC idiom
/// (`call .+5; pop reg`) is not read as a call. That is right for the idiom and
/// wrong when the next instruction is the entry of a real function (a call
/// to a cold or noreturn callee laid out right behind its caller): the flow is
/// then a call. A known function entry at the fall-through address is the
/// evidence that tells the two apart; without `entries` the lifted flow stands.
fn is_call_to_function_behind(
    instruction: &DecodedInstruction,
    entries: Option<&FxHashSet<u64>>,
) -> bool {
    instruction.flow_kind == DecodedFlowKind::Jump
        && instruction.mnemonic.eq_ignore_ascii_case("call")
        && instruction.address.checked_add(instruction.length as u64) == instruction.direct_target
        && instruction
            .direct_target
            .is_some_and(|t| entries.is_some_and(|e| e.contains(&t)))
}

pub(super) fn visit_instruction_xrefs(
    instruction: &DecodedInstruction,
    mapped: Option<&[(u64, u64)]>,
    entries: Option<&FxHashSet<u64>>,
    mut visit: impl FnMut(Xref),
) {
    let call_behind = is_call_to_function_behind(instruction, entries);
    let flow_kind = if call_behind {
        DecodedFlowKind::Call
    } else {
        instruction.flow_kind
    };
    let mut emitted_direct_target = false;
    for reference in &instruction.references {
        let mut xref_type = xref_type_from_sleigh_kind(reference.kind);
        if call_behind && xref_type == XrefType::Jump {
            xref_type = XrefType::Call;
        }
        let is_flow = matches!(xref_type, XrefType::Call | XrefType::Jump);
        // Keep data references into any mapped section, including .rodata and .data.
        if !is_flow
            && !mapped.is_some_and(|ranges| {
                ranges
                    .iter()
                    .any(|(start, end)| (*start..*end).contains(&reference.target))
            })
        {
            continue;
        }
        emitted_direct_target |= is_flow && Some(reference.target) == instruction.direct_target;
        visit(Xref {
            from_addr: instruction.address,
            to_addr: reference.target,
            xref_type,
            operand_index: usize_to_operand_index(reference.operand_index),
            sleigh_kind: Some(reference.kind),
            flow_kind: is_flow.then_some(flow_kind),
        });
    }

    if let Some(target) = instruction.direct_target
        && !emitted_direct_target
    {
        let xref_type = match flow_kind {
            DecodedFlowKind::Call => XrefType::Call,
            DecodedFlowKind::Jump | DecodedFlowKind::ConditionalJump => XrefType::Jump,
            _ => return,
        };
        visit(Xref {
            from_addr: instruction.address,
            to_addr: target,
            xref_type,
            operand_index: OPERAND_INDEX_MNEMONIC,
            sleigh_kind: None,
            flow_kind: Some(flow_kind),
        });
    }
}

#[inline]
fn xref_type_from_sleigh_kind(kind: DecodedReferenceKind) -> XrefType {
    match kind {
        DecodedReferenceKind::CallTarget => XrefType::Call,
        DecodedReferenceKind::BranchTarget => XrefType::Jump,
        DecodedReferenceKind::MemoryAddress
        | DecodedReferenceKind::ImmediateAddress
        | DecodedReferenceKind::RipRelativeAddress => XrefType::Data,
    }
}

#[inline]
fn usize_to_operand_index(op: usize) -> i32 {
    i32::try_from(op).unwrap_or(i32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call_to_next(mnemonic: &str, flow: DecodedFlowKind) -> DecodedInstruction {
        DecodedInstruction {
            address: 0x1180,
            bytes: vec![0xe8, 0, 0, 0, 0],
            length: 5,
            mnemonic: mnemonic.to_string(),
            operands_text: "0x1185".to_string(),
            flow_kind: flow,
            direct_target: Some(0x1185),
            references: vec![sleigh_ref(0x1185)],
            pending_context_commits: Vec::new(),
            deferred_call_prefix: false,
        }
    }

    fn sleigh_ref(target: u64) -> fission_sleigh::runtime::DecodedReference {
        fission_sleigh::runtime::DecodedReference {
            target,
            kind: DecodedReferenceKind::BranchTarget,
            operand_index: 0,
        }
    }

    fn collect(i: &DecodedInstruction, entries: Option<&FxHashSet<u64>>) -> Vec<Xref> {
        let mut out = Vec::new();
        visit_instruction_xrefs(i, None, entries, |x| out.push(x));
        out
    }

    #[test]
    fn call_to_next_instruction_is_a_call_when_a_function_starts_there() {
        let entries: FxHashSet<u64> = [0x1185].into_iter().collect();
        let xs = collect(&call_to_next("CALL", DecodedFlowKind::Jump), Some(&entries));
        assert_eq!(xs.len(), 1);
        assert_eq!(xs[0].xref_type, XrefType::Call);
        assert_eq!(xs[0].flow_kind, Some(DecodedFlowKind::Call));
    }

    #[test]
    fn call_to_next_instruction_stays_a_jump_for_the_get_pc_idiom() {
        let entries: FxHashSet<u64> = [0x2000].into_iter().collect();
        for e in [Some(&entries), None] {
            let xs = collect(&call_to_next("CALL", DecodedFlowKind::Jump), e);
            assert_eq!(xs[0].xref_type, XrefType::Jump);
        }
        // A plain jump to the next function is not a call.
        let entries: FxHashSet<u64> = [0x1185].into_iter().collect();
        let xs = collect(&call_to_next("JMP", DecodedFlowKind::Jump), Some(&entries));
        assert_eq!(xs[0].xref_type, XrefType::Jump);
    }
}
