use fission_midend_core::ir::{NirBindingOrigin, NirType};
use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::classify::mask_to_width;
use super::types::Grounding;
use crate::emu_driver::{
    EscapedFramePointer, FrameExclusionAudit, FrameExclusionSpec, ObservedCall, read_pointer,
};
use crate::eval::{CallEvent, Run as InterpRun, normalize, width_of};
use crate::initial_state::InitialState;

/// The first difference between the calls the machine made *before* it reached
/// anything nothing answers (`machine`, already cut to that prefix) and the
/// same calls of either tree. Only those calls are the function's own
/// computation: the count of calls after the made-up value, and every value
/// computed from it, are not compared.
pub(super) fn prefix_call_difference(
    hir: &Result<InterpRun, anyhow::Error>,
    prehir: &Result<InterpRun, anyhow::Error>,
    machine: &[ObservedCall],
    declared: &BTreeSet<String>,
    tail_jumps: &BTreeSet<u64>,
    repeated_tail_call_unknown: &mut Option<String>,
    suspect: &mut Option<String>,
    prototype_uncertainty: &mut Option<String>,
) -> Option<String> {
    [("hir", hir), ("prehir", prehir)]
        .into_iter()
        .find_map(|(side, run)| {
            let run = run.as_ref().ok()?;
            compare_calls(
                side,
                &run.calls[..machine.len().min(run.calls.len())],
                machine,
                declared,
                tail_jumps,
                repeated_tail_call_unknown,
                suspect,
                prototype_uncertainty,
            )
        })
}

/// An object whose extent is known: declared by an explicit case's caller
/// memory, or inferred by the decompiler (an addressed local where it placed
/// it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct KnownObject {
    pub(super) extent: std::ops::Range<u64>,
    pub(super) declared: bool,
}

/// Frame storage an escaped frame address can reach, bounded by objects of
/// known extent.
#[derive(Debug, Default)]
pub(super) struct EscapedFrameObservation {
    /// The full extent of every frame object an escaped address designates,
    /// directly or through pointers stored inside such an object. Both sides'
    /// final bytes there are compared.
    pub(super) observable: Vec<KnownObject>,
    /// Escaped frame addresses no known object bounds. Their reach into the
    /// frame cannot be derived, so a run with any is not agreement.
    pub(super) unbounded: Vec<String>,
    /// Machine-only writes inside a bounded object whose extent was inferred
    /// by the decompiler. These prevent agreement, but do not make the escape
    /// itself unbounded or the frame exclusion unjustified.
    pub(super) unknown_memory: Vec<String>,
    /// Escapes to a callee (or arriving as an input) bounded only by extents
    /// the decompiler inferred. The extent may be too small, so agreement
    /// needs the whole private frame to agree; see
    /// [`frame_wide_difference`].
    pub(super) inferred_only: Vec<String>,
}

/// Bound every frame address in `audit`'s escapes by the objects in
/// `known_objects` that contain it (an interior pointer reaches the whole
/// object, negative offsets included; a one-past-the-end pointer reaches the
/// object it ends). Pointers the machine left inside a bounded object are
/// followed too: whoever receives the object receives them.
///
/// No fixed window is assumed after an address: without a known object the
/// address is reported unbounded instead.
pub(super) fn bound_escaped_frame_objects(
    audit: &FrameExclusionAudit,
    known_objects: &[KnownObject],
    machine_all_writes: &BTreeMap<u64, u8>,
) -> EscapedFrameObservation {
    let spec = &audit.spec;
    let mut out = EscapedFrameObservation::default();
    let mut pending: Vec<(String, u64)> = audit
        .escaped_frame_pointers
        .iter()
        .map(|esc| {
            let how = match esc {
                EscapedFramePointer::Returned(_) => "returned",
                EscapedFramePointer::StoredExternally { .. } => "stored",
                EscapedFramePointer::PassedToCall { .. } => "callee-argument",
                EscapedFramePointer::AliasedInput { .. } => "input-argument",
            };
            (how.to_string(), esc.pointer())
        })
        .collect();
    let mut seen_pointers = BTreeSet::new();
    let mut seen_objects = BTreeSet::new();
    while let Some((how, ptr)) = pending.pop() {
        if !seen_pointers.insert(ptr) {
            continue;
        }
        let containing: Vec<&KnownObject> = known_objects
            .iter()
            .filter(|object| object.extent.contains(&ptr) || object.extent.end == ptr)
            .collect();
        if containing.is_empty() {
            out.unbounded.push(format!(
                "{how} frame address {ptr:#x} lies in no frame object of known extent"
            ));
            continue;
        }
        // Returned and stored escapes never count as agreement anyway.
        if how != "returned" && how != "stored" && !containing.iter().any(|o| o.declared) {
            out.inferred_only
                .push(format!("{how} frame address {ptr:#x}"));
        }
        for object in containing {
            let extent = &object.extent;
            if !seen_objects.insert((extent.start, extent.end)) {
                continue;
            }
            out.observable.push(object.clone());
            // Only pointers wholly inside the object: bytes past its end
            // belong to something else and only make up a spurious value.
            if extent.end - extent.start < spec.pointer_size {
                continue;
            }
            let last_start = extent.end - spec.pointer_size;
            for (&at, _) in machine_all_writes.range(extent.start..=last_start) {
                if let Some(target) = read_pointer(
                    machine_all_writes,
                    at,
                    spec.pointer_size as u8,
                    audit.endian,
                ) && spec.in_private_frame(target)
                    && !extent.contains(&target)
                {
                    pending.push((format!("held-in-object@{at:#x}"), target));
                }
            }
        }
    }
    out
}

/// The first private-frame byte whose final value differs between the tree
/// and the machine, either side's untouched bytes read from `baseline`.
pub(super) fn frame_wide_difference(
    side: &str,
    spec: &FrameExclusionSpec,
    tree_writes: &BTreeMap<u64, u8>,
    machine_all_writes: &BTreeMap<u64, u8>,
    baseline: impl Fn(u64) -> Option<u8>,
) -> Option<String> {
    for region in [spec.private_below.clone(), spec.abi_home_space.clone()] {
        for (&addr, &value) in machine_all_writes.range(region.clone()) {
            if !spec.in_private_frame(addr) {
                continue;
            }
            let tree_value = tree_writes.get(&addr).copied().or_else(|| baseline(addr));
            if tree_value != Some(value) {
                return Some(format!(
                    "{side}: frame byte at {addr:#x} is {} in the tree, machine stored \
                     {value:#04x}",
                    tree_value.map_or("unmapped".to_string(), |v| format!("{v:#04x}"))
                ));
            }
        }
        for (&addr, &value) in tree_writes.range(region) {
            if !spec.in_private_frame(addr) || machine_all_writes.contains_key(&addr) {
                continue;
            }
            let machine_value = baseline(addr);
            if machine_value != Some(value) {
                return Some(format!(
                    "{side}: tree stored {value:#04x} at frame byte {addr:#x}, machine left {}",
                    machine_value.map_or("unmapped".to_string(), |v| format!("{v:#04x}"))
                ));
            }
        }
    }
    None
}

/// Contiguous runs of caller memory an explicit case declares: each is an
/// object whose extent the case states.
pub(super) fn declared_objects(initial_memory: &[(u64, u8)]) -> Vec<std::ops::Range<u64>> {
    let addrs: BTreeSet<u64> = initial_memory.iter().map(|(addr, _)| *addr).collect();
    let mut out: Vec<std::ops::Range<u64>> = Vec::new();
    for addr in addrs {
        match out.last_mut() {
            Some(run) if run.end == addr => run.end = addr.saturating_add(1),
            _ => out.push(addr..addr.saturating_add(1)),
        }
    }
    out
}

pub(super) fn observable_tree_writes(
    spec: &FrameExclusionSpec,
    run: &InterpRun,
) -> BTreeMap<u64, u8> {
    run.writes
        .iter()
        .filter(|(addr, _)| !spec.is_excluded(**addr))
        .map(|(addr, val)| (*addr, *val))
        .collect()
}

/// Compare both sides' final bytes over every escaped frame object.
///
/// A byte the tree stored that differs from the machine's is a divergence:
/// the decompiled program writes its own object, whose address escaped,
/// differently. A byte only the machine stored is a divergence when the
/// object's extent was declared by the caller; inside an extent the
/// decompiler inferred it may equally be machine-private state (a saved
/// register, a spill) the inferred extent over-covers, so it is recorded in
/// `unknown` and the run cannot count as agreement.
pub(super) fn compare_escaped_objects(
    side: &str,
    tree_writes: &BTreeMap<u64, u8>,
    machine_all_writes: &BTreeMap<u64, u8>,
    objects: &[KnownObject],
    baseline: impl Fn(u64) -> Option<u8>,
    unknown_memory: &mut Vec<String>,
) -> Option<String> {
    let declared = |addr: u64| {
        objects
            .iter()
            .any(|object| object.declared && object.extent.contains(&addr))
    };
    let mut reported_machine_only = false;
    for object in objects {
        let range = object.extent.clone();
        for (&addr, &value) in machine_all_writes.range(range.clone()) {
            match tree_writes.get(&addr) {
                Some(&tree_value) if tree_value != value => {
                    return Some(format!(
                        "{side}: escaped frame object byte at {addr:#x} is {tree_value:#04x} in \
                         the tree, machine stored {value:#04x}"
                    ));
                }
                Some(_) => {}
                None => {
                    let untouched = baseline(addr);
                    if untouched == Some(value) {
                        continue;
                    }
                    let msg = format!(
                        "{side}: escaped frame object byte at {addr:#x}: machine stored \
                         {value:#04x}, the tree left it {}",
                        untouched.map_or("unmapped".to_string(), |v| format!("{v:#04x}"))
                    );
                    if declared(addr) {
                        return Some(msg);
                    }
                    if !reported_machine_only {
                        reported_machine_only = true;
                        unknown_memory.push(format!(
                            "{msg} (could be a missing tree write or machine-private state inside \
                             the inferred object extent)"
                        ));
                    }
                }
            }
        }
        for (&addr, &value) in tree_writes.range(range) {
            if machine_all_writes.contains_key(&addr) {
                continue;
            }
            let untouched = baseline(addr);
            if untouched != Some(value) {
                return Some(format!(
                    "{side}: tree stored {value:#04x} in escaped frame object at {addr:#x}, \
                     machine left {}",
                    untouched.map_or("unmapped".to_string(), |v| format!("{v:#04x}"))
                ));
            }
        }
    }
    None
}

/// A matching dynamic event requests a bounded number of observations,
/// never the values to compare against. A multi-word argument could shift
/// every following slot, so the one-word model cannot infer that layout.
pub(super) fn requested_call_slots(call: Option<&CallEvent>, site: u64, word_bits: u32) -> usize {
    let Some(call) = call.filter(|call| call.site == Some(site)) else {
        return 0;
    };
    if call.arg_bits.iter().any(|&bits| bits > word_bits) {
        return 0;
    }
    call.args.len().min(MAX_PARAM_SLOT)
}

/// Why a partial call observation cannot establish argument agreement.
pub(super) fn unobserved_call_arguments(
    side: &str,
    calls: &[CallEvent],
    machine: &[ObservedCall],
) -> Option<String> {
    for (n, (call, observed)) in calls.iter().zip(machine).enumerate() {
        if observed.args.is_empty() || call.args.len() > observed.args.len() {
            return Some(format!(
                "{side}: call #{n} ({}) at {:#x} has unobserved stack arguments \
                 ({} tree arguments, {} observed integer slots); call arity and stack values are unresolved",
                call.target,
                observed.site,
                call.args.len(),
                observed.args.len(),
            ));
        }
    }
    None
}

/// The first way `calls` (what one tree did) differs from `machine`'s, or
/// `None`. Both sides stop at a call that does not return, so the sequences
/// are compared whole.
///
/// An argument that differs at a call whose callee is not in `declared` is
/// not a difference by itself: the decompiler recovered that prototype, and
/// it may be the prototype that is wrong. The first such one goes to
/// `suspect`, and the comparison goes on.
pub(super) fn compare_calls(
    side: &str,
    calls: &[CallEvent],
    machine: &[ObservedCall],
    declared: &BTreeSet<String>,
    tail_jumps: &BTreeSet<u64>,
    repeated_tail_call_unknown: &mut Option<String>,
    suspect: &mut Option<String>,
    prototype_uncertainty: &mut Option<String>,
) -> Option<String> {
    for (n, observed) in machine.iter().enumerate() {
        let Some(call) = calls.get(n) else {
            if tail_jumps.contains(&observed.site)
                && machine[..n].iter().any(|prior| prior.site == observed.site)
            {
                // A tail jump is stubbed as a return using the current stack.
                // If that returns into this function, it may execute the same
                // tail jump again. An unmatched repeat is not evidence that
                // the tree omitted a call; the external call's return path is
                // unresolved for this stack shape.
                repeated_tail_call_unknown.get_or_insert_with(|| {
                    format!(
                        "{side}: machine repeated tail jump at {:#x} beyond the tree's {} call(s); \
                         the return stub may re-enter this function through an internal stack address, \
                         so the call sequence is unknown",
                        observed.site,
                        calls.len()
                    )
                });
                return None;
            }
            return Some(format!(
                "{side}: machine call #{n} at {:#x} is missing from the tree",
                observed.site
            ));
        };
        if call.site.is_some_and(|site| site != observed.site) {
            return Some(format!(
                "{side}: call #{n} is {} at {:#x}, machine called at {:#x}",
                call.target,
                call.site.unwrap_or_default(),
                observed.site
            ));
        }
        let declared_callee = declared.contains(&call.target);
        for (i, (value, bits)) in call.args.iter().zip(&call.arg_bits).enumerate() {
            let Some(raw) = observed.args.get(i) else {
                break;
            };
            let bits = (*bits).clamp(1, 64);
            let exact = argument_matches_exact(*value, bits, *raw);
            let extension_matched = argument_abi_extension_matches(*value, bits, *raw);
            // A declared prototype is compared strictly at the argument's
            // declared width. A recovered prototype may have the wrong
            // parameter type, so the ABI width-extension allowance remains,
            // but any match that relies on it is recorded as unresolved.
            let matched = if declared_callee {
                exact
            } else {
                if !exact && extension_matched {
                    prototype_uncertainty.get_or_insert_with(|| {
                        format!(
                            "{side}: call #{n} ({}) argument {i} is {:#x} at {} bits, machine passed {:#x}; matched only by the recovered-prototype ABI extension allowance",
                            call.target,
                            mask_to_width(*value as u64, bits),
                            bits,
                            mask_to_width(*raw, bits),
                        )
                    });
                }
                exact || extension_matched
            };
            if !matched {
                let difference = format!(
                    "{side}: call #{n} ({}) argument {i} is {:#x}, machine passed {:#x}",
                    call.target,
                    mask_to_width(*value as u64, bits),
                    mask_to_width(*raw, bits)
                );
                if declared_callee {
                    return Some(difference);
                }
                suspect.get_or_insert(difference);
            }
        }
    }
    if calls.len() > machine.len() {
        let extra = &calls[machine.len()];
        return Some(format!(
            "{side}: tree calls {} ({} calls) where the machine made {}",
            extra.target,
            calls.len(),
            machine.len()
        ));
    }
    None
}

/// Exact agreement at the argument's declared width (`bits`).
fn argument_matches_exact(value: i64, bits: u32, raw: u64) -> bool {
    mask_to_width(value as u64, bits) == mask_to_width(raw, bits)
}

/// The ABI allowance for a recovered prototype: a 32-bit value the machine
/// wrote with a 32-bit move has its upper half zeroed, while the tree may
/// carry the same int sign- or zero-extended to 64 bits. A callee taking an
/// `int` sees the same argument either way, but a 64-bit callee would not.
fn argument_abi_extension_matches(value: i64, bits: u32, raw: u64) -> bool {
    if argument_matches_exact(value, bits, raw) {
        return false;
    }
    let low = value as u64 & 0xffff_ffff;
    bits > 32
        && raw >> 32 == 0
        && raw == low
        && (value as u64 == low || value == i64::from(low as u32 as i32))
}

/// The first byte stored differently, or `None`. A byte one side stored and
/// the other did not is compared against what the other holds there.
pub(super) fn compare_writes(
    side: &str,
    tree: &BTreeMap<u64, u8>,
    machine: &BTreeMap<u64, u8>,
    placed: &HashMap<u64, u8>,
    baseline: impl Fn(u64) -> Option<u8>,
) -> Option<String> {
    let untouched = |addr: u64| placed.get(&addr).copied().or_else(|| baseline(addr));
    for (addr, value) in machine {
        let tree_value = tree.get(addr).copied().or_else(|| untouched(*addr));
        if tree_value != Some(*value) {
            return Some(format!(
                "{side}: byte at {addr:#x} is {} in the tree, machine stored {value:#04x}",
                tree_value.map_or("unmapped".to_string(), |v| format!("{v:#04x}"))
            ));
        }
    }
    for (addr, value) in tree {
        if machine.contains_key(addr) {
            continue;
        }
        let machine_value = untouched(*addr);
        if machine_value != Some(*value) {
            return Some(format!(
                "{side}: tree stored {value:#04x} at {addr:#x}, machine left {}",
                machine_value.map_or("unmapped".to_string(), |v| format!("{v:#04x}"))
            ));
        }
    }
    None
}

/// The longest run of bytes a stub writes from one argument.
const MAX_STUB_OBJECT: u64 = 256;

/// How far past an argument that points at no known object a stub writes.
const STUB_WINDOW: u64 = 16;

/// Bytes a value of `ty` occupies, when its declaration says.
pub(super) fn type_bytes(ty: &NirType) -> Option<u64> {
    match ty {
        NirType::Aggregate { size, .. } => Some(u64::from(*size)),
        NirType::Unknown => None,
        other => Some(u64::from(width_of(other).div_ceil(8))),
    }
}

/// What a stand-in for a callee writes, the same on both sides of a check.
///
/// A callee may write the image's writable data and the memory it was given
/// pointers to. So each call rewrites every printed global in writable data,
/// the object an argument points at when the tree knows it (a local whose
/// address is passed, a global), and a small window behind an argument that
/// points elsewhere outside the image, the frame and thread-local storage.
/// Never the frame beyond a known object: the function's other locals live
/// there, and a callee writing them would be a broken program, not a model
/// of one. Never the thread block: the stack canary is there.
///
/// A value the decompiled code keeps from before a call that the machine
/// reloads after it then differs.
pub(super) struct CallEffects<'a> {
    pub(super) state: &'a InitialState,
    pub(super) objects: &'a BTreeMap<u64, u64>,
    pub(super) frame: &'a std::ops::Range<u64>,
    pub(super) tls: Option<&'a std::ops::Range<u64>>,
    pub(super) grounding: &'a Grounding,
}

impl CallEffects<'_> {
    fn off_limits(&self, addr: u64) -> bool {
        self.frame.contains(&addr)
            || self.tls.is_some_and(|tls| tls.contains(&addr))
            || self.grounding.image.iter().any(|r| r.contains(&addr))
    }

    pub(super) fn writes(&self, n: usize, args: &[u64]) -> Vec<(u64, u8)> {
        let mut out = Vec::new();
        let mut write = |addr: u64| out.push((addr, self.state.call_memory_byte(n, addr)));
        for (name, addr) in &self.grounding.globals {
            let writable = self.grounding.writable.iter().any(|r| r.contains(addr));
            if let (true, Some(size)) = (
                writable,
                self.grounding.global_types.get(name).and_then(type_bytes),
            ) {
                (0..size.min(MAX_STUB_OBJECT)).for_each(|i| write(addr.wrapping_add(i)));
            }
        }
        for &arg in args {
            if let Some(&size) = self.objects.get(&arg) {
                let in_image = self.grounding.image.iter().any(|r| r.contains(&arg));
                let writable = self.grounding.writable.iter().any(|r| r.contains(&arg));
                if !in_image || writable {
                    (0..size.min(MAX_STUB_OBJECT)).for_each(|i| write(arg.wrapping_add(i)));
                }
                continue;
            }
            for i in 0..STUB_WINDOW {
                let addr = arg.wrapping_add(i);
                if self.off_limits(addr) {
                    break;
                }
                write(addr);
            }
        }
        out
    }
}

/// The locals of a tree that live in the machine's frame: those whose address
/// it takes and, when a pointer derived from one can reach the slots beside it
/// (`&local_18 + i * 4`), every declared local with a placed slot. A pointer
/// into the frame reads and writes the same bytes the tree's other names stand
/// for, so none of them can be a private variable.
pub(super) fn frame_resident_locals<'a>(
    mut addressed: Vec<String>,
    pointers_reach_frame: bool,
    declared: impl Iterator<Item = &'a str>,
    slots: &BTreeMap<String, i64>,
) -> Vec<String> {
    if pointers_reach_frame {
        for name in declared {
            if slots.contains_key(name) && !addressed.iter().any(|a| a == name) {
                addressed.push(name.to_string());
            }
        }
    }
    addressed
}

/// The placed frame slot of each of `names` that has one.
pub(super) fn frame_slots_of(
    names: Vec<String>,
    slots: &BTreeMap<String, i64>,
) -> Vec<(String, i64)> {
    names
        .into_iter()
        .filter_map(|name| {
            let offset = *slots.get(&name)?;
            Some((name, offset))
        })
        .collect()
}

/// The offset from the canonical frame address of each local in
/// `addressed`, as the decompiler placed its stack slot; or why one of them
/// has no place in the frame.
pub(super) fn frame_offsets(
    addressed: &[String],
    slots: &BTreeMap<String, i64>,
) -> Result<Vec<(String, i64)>, String> {
    addressed
        .iter()
        .map(|name| {
            slots
                .get(name)
                .map(|offset| (name.clone(), *offset))
                .ok_or_else(|| {
                    format!("the address of '{name}' is taken, and it has no placed stack slot")
                })
        })
        .collect()
}

/// Slots past this are not a parameter list the decompiler means; such a
/// tree is checked with its parameters in order.
const MAX_PARAM_SLOT: usize = 16;

/// The argument slot (0-based: registers, then stack words) each parameter
/// of `params` arrives in. A tree that drops a parameter its body never
/// reads keeps the rest where the ABI put them: `f(param_1, param_3)` reads
/// its second parameter from the third slot, not the second. The slot is
/// the binding's `ParamIndex` origin, else the 1-based slot the decompiler
/// names it after (`param_3`); a list where either is missing or repeats,
/// or reaches past [`MAX_PARAM_SLOT`], is taken in order.
pub(super) fn param_slots<'a>(
    params: impl ExactSizeIterator<Item = (&'a str, Option<NirBindingOrigin>)>,
) -> Vec<usize> {
    let count = params.len();
    let slot_of = |(name, origin): (&str, Option<NirBindingOrigin>)| match origin {
        Some(NirBindingOrigin::ParamIndex(i)) => Some(i),
        _ => name
            .strip_prefix("param_")
            .and_then(|n| n.parse::<usize>().ok())
            .and_then(|n| n.checked_sub(1)),
    };
    let slots: Option<Vec<usize>> = params.map(slot_of).collect();
    let mut seen = [false; MAX_PARAM_SLOT];
    match slots {
        Some(slots)
            if slots.iter().all(|&slot| {
                seen.get_mut(slot)
                    .is_some_and(|used| !std::mem::replace(used, true))
            }) =>
        {
            slots
        }
        _ => (0..count).collect(),
    }
}

/// The register word `raw` as a tree parameter of type `ty` receives it, by
/// C conversion: an integer is truncated to its width; a `bool` is the byte
/// the ABI gives it (a byte compared with zero, as a callee that tests the
/// whole byte does), so a byte the caller left at 2..255 is true.
pub(super) fn tree_argument(raw: u64, ty: &NirType) -> i64 {
    match ty {
        NirType::Bool => i64::from(raw & 0xff != 0),
        _ => normalize(raw as i64, ty),
    }
}
