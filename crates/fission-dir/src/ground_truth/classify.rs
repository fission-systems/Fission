use fission_emulator::GuestTrap;
use fission_emulator::pcode::page_map::PageFault;
use fission_midend_core::ir::NirType;
use std::collections::BTreeMap;

use super::types::{
    AdmissibleCase, ConcreteWitness, GroundTruthDenominators, Grounding, MAX_SAMPLE_WITNESSES,
    TerminationKind, WitnessKind,
};
use crate::emu_driver::{
    FrameExclusionAudit, FrameExclusionJustification, MemoryAccessAudit, ObservedCall,
};
use crate::eval::UndefinedRead;
use crate::initial_state::{InitialStatePolicy, RunPlan, StateAdmissibility};
use crate::product::{AssumptionKind, ValidationAssumption};
use crate::report::Divergence;

/// Why a run that went past something nothing answers says nothing about the
/// function, naming what it went past.
pub(super) fn unanswered_reason(unanswered: &BTreeMap<String, u64>) -> String {
    let named: Vec<String> = unanswered
        .iter()
        .map(|(name, count)| format!("{name} x{count}"))
        .collect();
    format!(
        "the machine ran past something nothing in the environment answers ({}); each ran as a \
         no-op returning 0, so what the run computed after it is not evidence about the function",
        named.join(", ")
    )
}

pub(super) enum RunSuiteKind<'a> {
    SyntheticPlan(&'a RunPlan),
    NativeCase(&'a AdmissibleCase<'a>),
}

pub(super) fn push_witness_bounded(
    witnesses: &mut Vec<ConcreteWitness>,
    non_error_samples: &mut usize,
    witness: ConcreteWitness,
) {
    match witness.kind {
        WitnessKind::Divergence | WitnessKind::Suspect | WitnessKind::AsymmetricFault => {
            witnesses.push(witness);
        }
        _ => {
            if *non_error_samples < MAX_SAMPLE_WITNESSES {
                *non_error_samples += 1;
                witnesses.push(witness);
            }
        }
    }
}

fn is_interp_runtime_trap(msg: &str) -> bool {
    is_interp_arithmetic_trap(msg) || msg.contains("load from unmapped address")
}

/// Explicit C types can survive as annotations even when the tree stores
/// their values as integers or has not recovered the return value.
pub(super) fn is_floating_abi_type(ty: &NirType, declared: Option<&str>) -> bool {
    matches!(ty, NirType::Float { .. })
        || matches!(
            declared.map(str::trim),
            Some("float" | "double" | "long double")
        )
}

/// An integer division or remainder by zero in the tree. Natively the
/// machine's divide instruction traps too (x86 `#DE`), but the emulator's
/// p-code division does not raise it, so the machine side of such a run is
/// not evidence either way.
fn is_interp_arithmetic_trap(msg: &str) -> bool {
    msg.contains("division by zero") || msg.contains("modulo by zero")
}

/// The interpreter's own step or call budget ran out: a resource limit, not a
/// termination behaviour of the tree.
fn is_interp_budget(msg: &str) -> bool {
    msg.contains("did not finish within") || msg.contains("more than ")
}

pub(super) fn classify_interp_err(err: &anyhow::Error) -> TerminationKind {
    if let Some(undef) = err.downcast_ref::<UndefinedRead>() {
        return TerminationKind::UndefinedRead(undef.to_string());
    }
    let msg = err.to_string();
    if is_interp_budget(&msg) {
        TerminationKind::HitBudget
    } else if is_interp_runtime_trap(&msg) {
        TerminationKind::Trap(msg)
    } else {
        TerminationKind::Unsupported(msg)
    }
}

pub(super) fn classify_machine_err(
    err: &anyhow::Error,
    strict_native: bool,
) -> (TerminationKind, bool) {
    if let Some(trap) = err.downcast_ref::<GuestTrap>() {
        return (TerminationKind::Trap(trap.to_string()), true);
    }
    if let Some(fault) = err.downcast_ref::<PageFault>() {
        // In strict native mode every mapping/permission fault is a genuine
        // fault event; in synthetic mode a PageFault reflects the emulator
        // page map's unmappable boundary (such as the top page) unless the
        // tree also trapped.
        return (TerminationKind::Fault(fault.to_string()), strict_native);
    }
    let msg = err.to_string();
    if msg.contains("p-code budget") {
        // A step budget is a resource limit, not a fault of the code.
        return (TerminationKind::HitBudget, true);
    }
    let is_arith_or_fault =
        msg.contains("divide") || msg.contains("division") || msg.contains("fault");
    (
        TerminationKind::Fault(msg),
        strict_native || is_arith_or_fault,
    )
}

/// Why a run whose two sides ended as `machine` and `hir` is neither agreement
/// nor a counterexample, or `None` when the endings can be compared.
///
/// A step budget on either side is a resource limit, not a termination
/// behaviour. An integer division by zero traps natively on the machine as
/// well, but the emulator's p-code division does not raise it, so a tree trap
/// there has no machine counterpart to compare against.
pub(super) fn unknown_termination_reason(
    machine: &TerminationKind,
    hir: &TerminationKind,
) -> Option<String> {
    if machine.is_trap_or_fault() && hir.is_trap_or_fault() {
        return Some(format!(
            "both sides trapped/terminated abnormally: machine={machine:?}, hir={hir:?}"
        ));
    }
    if *machine == TerminationKind::HitBudget {
        return Some(format!(
            "the machine did not finish within the emulator budget (hir={hir:?}); a budget \
             is not a termination difference"
        ));
    }
    if *hir == TerminationKind::HitBudget {
        return Some(format!(
            "the tree did not finish within the interpreter budget (machine={machine:?}); a \
             budget is not a termination difference"
        ));
    }
    if let TerminationKind::Trap(msg) = hir
        && is_interp_arithmetic_trap(msg)
    {
        return Some(format!(
            "hir trapped ({msg}); the emulator does not raise the machine's divide trap, so \
             machine={machine:?} is not comparable"
        ));
    }
    None
}

pub(super) fn build_report_assumptions(
    policy: &InitialStatePolicy,
    grounding: &Grounding,
) -> Vec<ValidationAssumption> {
    let mut assumptions = vec![ValidationAssumption {
        kind: AssumptionKind::CallingConvention,
        description: "Integer argument slots and return register follow target ABI calling \
                      convention; floating-point/vector ABI functions are refused."
            .to_string(),
    }];
    if grounding.debug_info_declares_int {
        assumptions.push(ValidationAssumption {
            kind: AssumptionKind::CallingConvention,
            description: "The binary declares an int return. On 32/64-bit targets a matching \
                          32-bit integer result is compared independently of unused upper bits."
                .to_string(),
        });
    }
    if policy.lazy_memory_enabled {
        assumptions.push(ValidationAssumption {
            kind: AssumptionKind::Memory,
            description: "Unmapped memory reads/writes use deterministic `InitialState` lazy \
                          pages, and the image's writable zero-initialized memory (`.bss`, up \
                          to 256 KiB) holds pseudo-random bytes in odd-numbered runs \
                          (`SyntheticModel` unless accesses stay strictly inside mapped \
                          image/stack/scratch and leave that memory untouched)."
                .to_string(),
        });
    } else {
        assumptions.push(ValidationAssumption {
            kind: AssumptionKind::Memory,
            description: "Strict `PageMap` permissions enforced (`lazy_memory = None`); only \
                          mapped image, stack, and explicit scratch buffers are accessible."
                .to_string(),
        });
    }
    if policy.stubbed_calls_enabled
        && grounding.flow.as_ref().is_some_and(|f| {
            !f.calls.is_empty() || !f.tail_jumps.is_empty() || !f.fallthrough_exits.is_empty()
        })
    {
        assumptions.push(ValidationAssumption {
            kind: AssumptionKind::ExternalCall,
            description: "Direct calls and tail jumps are intercepted by deterministic `CallStub` \
                          models rather than executing callee machine code."
                .to_string(),
        });
    }
    assumptions
}

pub(super) fn classify_run_admissibility(
    strict_native: bool,
    calls: &[ObservedCall],
    memory_audit: &MemoryAccessAudit,
    frame_audit: &FrameExclusionAudit,
    interp_used_synthetic: bool,
    machine_undefined_read: bool,
) -> (StateAdmissibility, Vec<String>) {
    let mut synthetic_reasons = Vec::new();
    if memory_audit.used_synthetic_memory() {
        synthetic_reasons.push(format!(
            "emulator accessed {} synthetic/unmapped page(s)",
            memory_audit.total_synthetic_pages
        ));
    }
    if interp_used_synthetic {
        synthetic_reasons.push(
            "run used bytes from the synthetic InitialState: lazy memory, or the seeded zeros \
             of the image's zero-initialized data"
                .to_string(),
        );
    }
    if !calls.is_empty() {
        synthetic_reasons.push(format!(
            "{} call(s) intercepted via deterministic CallStub",
            calls.len()
        ));
    }
    if !frame_audit.aliased_input_addrs.is_empty() {
        synthetic_reasons.push(format!(
            "input pointer(s) {:#x?} designate storage below the entry stack pointer, where no \
             live caller object can be natively",
            frame_audit.aliased_input_addrs
        ));
    }
    if machine_undefined_read {
        synthetic_reasons.push("machine read undefined private frame bytes".to_string());
    }

    if !synthetic_reasons.is_empty() {
        return (StateAdmissibility::SyntheticModel, synthetic_reasons);
    }
    let mut notes = vec![if strict_native {
        "strict native run: mapped pages only, no lazy memory, no call stubs, balanced SP/ABI"
            .to_string()
    } else {
        "run accessed mapped image/stack only with no stubbed calls or lazy unmapped pages"
            .to_string()
    }];
    if let FrameExclusionJustification::RequiresObjectBounds { count } = frame_audit.justification {
        notes.push(format!(
            "{count} private-frame pointer escape(s), each compared over its bounding object"
        ));
    }
    (StateAdmissibility::NativeAdmissible, notes)
}

/// What the suite held before a run that handed the machine unextended
/// narrow arguments, to withdraw that run's difference if it ends in one.
pub(super) struct UnextendedRun {
    pub(super) denominators: GroundTruthDenominators,
    pub(super) divergences: usize,
    pub(super) witnesses: usize,
}

/// A run whose narrow arguments carried unextended high bits ends in a
/// difference: a tree that wrongly narrows a parameter the machine reads
/// whole, and a callee that is right but relies on the caller extending a
/// narrow argument to 32 bits (an x86-64 and AArch64 convention some
/// toolchains assume, the ABI document does not promise), look the same.
/// The difference is not called a divergence and the run is unresolved, so
/// the function cannot be Equivalent on the strength of the extended runs
/// alone. The runs that extend the arguments still decide Diverged.
pub(super) fn demote_unextended_run(
    pending: UnextendedRun,
    divergences: &mut Vec<Divergence>,
    witnesses: &mut [ConcreteWitness],
    denominators: &mut GroundTruthDenominators,
    first_unknown: &mut Option<String>,
) {
    if divergences.len() == pending.divergences {
        return;
    }
    let why = divergences
        .get(pending.divergences)
        .and_then(|d| d.detail.clone())
        .unwrap_or_else(|| "the return value differed".to_string());
    let msg = format!(
        "with the high bits of a narrow argument left as the caller had them the machine and \
         the tree differ ({why}); a tree that narrows a parameter the machine reads whole and a \
         callee that relies on the caller's 32-bit extension are indistinguishable, so the \
         argument width is unresolved"
    );
    divergences.truncate(pending.divergences);
    *denominators = pending.denominators;
    denominators.unknown_runs += 1;
    first_unknown.get_or_insert_with(|| msg.clone());
    for witness in witnesses.iter_mut().skip(pending.witnesses) {
        if matches!(
            witness.kind,
            WitnessKind::Divergence | WitnessKind::AsymmetricFault
        ) {
            witness.kind = WitnessKind::Unknown;
            witness.initial_state.admissibility = StateAdmissibility::Unknown;
            witness.initial_state.admissibility_reasons = vec![msg.clone()];
            witness.detail = Some(msg.clone());
        }
    }
}

/// Whether the return register `raw` holds a value the tree's `return_bits`
/// width covers, as a caller that reads only that many bits sees it: the bits
/// above the result are all zero or all copies of the result's top bit.
///
/// The tree's declared width decides what the comparison reads, so a tree
/// that wrongly narrows a 64-bit return to `int` would otherwise agree with
/// every run: both sides are masked to 32 bits before they are compared.
/// Garbage above the result is legitimate for a genuine `int` function (it
/// is the caller's input left in the register), so it cannot be a divergence
/// either; it makes the width undecided instead.
///
/// Only a result of at least 32 bits is checked: a 32-bit write defines the
/// whole low half of the register, but a narrower result (`setcc %al`,
/// `movb`) may be written alone and leaves the rest as the caller had it, so
/// nothing can be said about those bits. A tree at least as wide as the slot
/// has nothing above to read.
pub(super) fn return_register_extends_cleanly(raw: u64, return_bits: u32, slot_bits: u32) -> bool {
    if return_bits < 32 || slot_bits <= return_bits || slot_bits > 64 {
        return true;
    }
    let slot_mask = if slot_bits == 64 {
        u64::MAX
    } else {
        (1u64 << slot_bits) - 1
    };
    let above = (raw & slot_mask) >> return_bits;
    let all_ones = (1u64 << (slot_bits - return_bits)) - 1;
    let sign = (raw >> (return_bits - 1)) & 1;
    above == 0 || (sign == 1 && above == all_ones)
}

/// Truncate `raw` to its low `bits` bits (unsigned) before handing off to
/// [`normalize`] for sign-extension per the function's declared return
/// type -- the emulator's return register can carry garbage in the high
/// bits above the function's actual declared return width.
pub(super) fn mask_to_width(raw: u64, bits: u32) -> i64 {
    if bits >= 64 {
        raw as i64
    } else {
        (raw & ((1u64 << bits) - 1)) as i64
    }
}
