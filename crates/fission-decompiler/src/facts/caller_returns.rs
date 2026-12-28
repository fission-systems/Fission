//! Caller-side evidence that an internal function's return value is dead.
//!
//! Stripped binaries often leave arbitrary register values in the ABI return
//! carrier of source-`void` functions: the first argument on AArch64/ARM, a
//! scratch address, or the result of an ignored call on x86. The callee body
//! alone cannot prove those are not source return values. When every direct
//! call site to a non-exported internal function is decoded and its caller
//! never reads that result before it is overwritten or control returns, the
//! existing `return_type_name = "void"` hint can drop the fabricated return
//! without a new IR pass.
//!
//! A call result that reaches a caller's `ret` without being read is treated
//! as forwarded: the caller's own callers are checked recursively so a
//! wrapper returning another function's value is not mistaken for a void
//! function. Unknown paths, indirect branches, exports, and decode gaps fail
//! closed, and so do three things the callers alone cannot show:
//!
//! - a function whose address may be held somewhere (it can have callers no
//!   scan lists). Only linked x86-64 ELF can be shown free of that; nothing is
//!   inferred on other formats or ISAs.
//! - a result in another register than the primary one (`RDX`, `r1`, the high
//!   lanes): a callee that may leave something there needs every caller to
//!   ignore that too.
//! - a callee that may return something it read from memory: dropping the
//!   return would drop the read.
//!
//! A later call does not by itself end a result's life. GCC's `-fipa-ra` keeps
//! a value in a call-clobbered register across a direct call to a function of
//! the same program that leaves the register alone, and a retpoline thunk is a
//! direct call that reads `RAX`. A direct call inside the program ends the
//! value only where that callee is shown to write over it before reading it.

use super::{
    CachedCalleePcode, cached_preview_render_options_and_namer, decode_direct_callee_cached,
};
use crate::pipeline::rust_sleigh::decode_rust_sleigh_pcode_with_completion;
use crate::{PcodeFunction, PcodeOp, PcodeOpcode, RegisterNamer, Varnode};
use fission_loader::loader::LoadedBinary;
use fission_pcode::ir::clobbers_call_registers;
use fission_pcode::midend::cspec::apply::return_output_registers;
use fission_pcode::space::PcodeSpaceNumbering;
use fission_pcode::{PcodeBasicBlock, UseropClass};
use fission_static::analysis::xrefs::address_taken::{
    functions_with_unrecorded_address, reference_scan_sees_every_address_formation,
};
use fission_static::analysis::{XrefDatabase, XrefType, resolve_enclosing_function};
use fission_util::lru::LruCache;
use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::num::NonZeroUsize;
use std::sync::{Arc, LazyLock, Mutex};

/// The language's classed user operations, by index.
type UseropClasses = std::collections::HashMap<u32, UseropClass>;

const XREF_CACHE_CAPACITY: usize = 8;
const CALLER_PCODE_CACHE_CAPACITY: usize = 4096;
const RETURN_HINT_CACHE_CAPACITY: usize = 4096;
const CALLER_WINDOW_MAX_BYTES: usize = 0x4000;
const CALLER_WINDOW_INSTRUCTION_LIMIT: usize = 512;
/// How many calls deep a callee is read to show that it writes over a register
/// before anything reads it.
const CLOBBER_DEPTH: usize = 4;

/// The reference scan of one binary, kept only when it can list every way into
/// a function.
struct ReferenceFacts {
    xrefs: XrefDatabase,
    /// Functions whose address is also held where the scan records nothing.
    unrecorded: HashSet<u64>,
}

static REFERENCE_CACHE: LazyLock<Mutex<LruCache<String, Option<Arc<ReferenceFacts>>>>> =
    LazyLock::new(|| {
        Mutex::new(LruCache::new(
            NonZeroUsize::new(XREF_CACHE_CAPACITY).expect("non-zero xref cache capacity"),
        ))
    });

static CALLER_PCODE_CACHE: LazyLock<Mutex<LruCache<(String, u64), Arc<PcodeFunction>>>> =
    LazyLock::new(|| {
        Mutex::new(LruCache::new(
            NonZeroUsize::new(CALLER_PCODE_CACHE_CAPACITY)
                .expect("non-zero caller pcode cache capacity"),
        ))
    });

/// Summary of how direct callers use an internal function's return register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CallerReturnStatus {
    /// Every direct caller is decoded and proven not to observe any possible
    /// return carrier.
    Unobserved,
    /// At least one direct caller (directly or through a forwarding wrapper)
    /// reads a live return carrier before overwriting it.
    Observed,
    /// Neither proven unobserved nor observed.
    Unknown,
}

static RETURN_HINT_CACHE: LazyLock<Mutex<LruCache<(String, u64), CallerReturnStatus>>> =
    LazyLock::new(|| {
        Mutex::new(LruCache::new(
            NonZeroUsize::new(RETURN_HINT_CACHE_CAPACITY)
                .expect("non-zero return hint cache capacity"),
        ))
    });

fn binary_cache_key(binary: &LoadedBinary) -> Option<String> {
    if binary.hash.is_empty() {
        return None;
    }
    let spec = binary.load_spec();
    let (language, compiler, image_base) = spec
        .map(|spec| {
            (
                spec.pair.language_id.as_str(),
                spec.pair.compiler_spec_id.as_str(),
                spec.image_base,
            )
        })
        .unwrap_or((binary.arch_spec.as_str(), "", binary.image_base));
    Some(format!(
        "{}|{}|{}|{language}|{compiler}|{image_base:x}",
        binary.hash, binary.format, binary.arch_spec,
    ))
}

fn build_reference_facts(binary: &LoadedBinary) -> Option<Arc<ReferenceFacts>> {
    if !reference_scan_sees_every_address_formation(binary) {
        return None;
    }
    let (xrefs, coverage) = XrefDatabase::build_from_binary_with_coverage(binary);
    // Missing any executable or pointer-data scan unit means a hidden
    // reference (in particular an address-taken function pointer) could be
    // absent from the database; fail closed instead of treating the xrefs as
    // the complete reference set.
    let complete = coverage.omissions.is_empty()
        && coverage.undecoded_ranges == 0
        && coverage.omitted_units == 0;
    complete.then(|| {
        let unrecorded = functions_with_unrecorded_address(binary, &xrefs)
            .into_iter()
            .collect();
        Arc::new(ReferenceFacts { xrefs, unrecorded })
    })
}

fn reference_facts(binary: &LoadedBinary) -> Option<Arc<ReferenceFacts>> {
    let Some(key) = binary_cache_key(binary) else {
        return build_reference_facts(binary);
    };
    // Hold the lock across the build. Decompiling one binary runs many worker
    // threads; releasing the lock to build makes every first worker build the
    // same whole-binary xref database and keeps only the last copy.
    let Ok(mut cache) = REFERENCE_CACHE.lock() else {
        return build_reference_facts(binary);
    };
    if let Some(hit) = cache.get(&key) {
        return hit.clone();
    }
    let built = build_reference_facts(binary);
    cache.put(key, built.clone());
    built
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallResultUse {
    /// The caller reads a live return carrier before overwriting it.
    Observed,
    /// Every decoded path overwrites every live carrier or calls another
    /// function without reading the call result.
    Unobserved,
    /// A live return carrier reaches a caller `ret` without being read; the
    /// call result may be forwarded to that caller's own callers.
    Forwarded,
    /// The call site or a path after it could not be resolved completely.
    Unknown,
}

/// Decode a bounded p-code window starting at a direct call instruction.
///
/// The full caller function can be large or contain an unresolved switch
/// before the call; decoding from the call site itself keeps the question
/// local and bounded. Paths leaving the window, missing successor blocks, and
/// indirect branches are reported as unknown by the observer below.
fn caller_window_pcode(binary: &LoadedBinary, call_site: u64) -> Option<(u64, Arc<PcodeFunction>)> {
    let caller_addr = resolve_enclosing_function(&binary.functions, call_site, 0x40)?;
    let caller = binary.function_at_exact(caller_addr)?;
    if caller.is_import {
        return None;
    }
    let end = caller.address.checked_add(caller.size)?;
    let remaining = end.checked_sub(call_site)?;
    if remaining == 0 {
        return None;
    }
    let max_bytes = usize::try_from(remaining)
        .ok()?
        .min(CALLER_WINDOW_MAX_BYTES);
    if max_bytes == 0 {
        return None;
    }
    let key = binary_cache_key(binary);
    if let Some(key) = key.as_ref() {
        let cache_key = (key.clone(), call_site);
        if let Ok(mut cache) = CALLER_PCODE_CACHE.lock()
            && let Some(hit) = cache.get(&cache_key).cloned()
        {
            return Some((caller_addr, hit));
        }
    }
    let decode_entry = if binary.runs_in_low_bit_mode(caller_addr) {
        call_site | 1
    } else {
        call_site
    };
    let decoded = decode_rust_sleigh_pcode_with_completion(
        binary,
        &format!("sub_{caller_addr:x}"),
        decode_entry,
        max_bytes,
        CALLER_WINDOW_INSTRUCTION_LIMIT,
        caller.size,
        true,
        true,
    )
    .ok()?;
    let pcode = Arc::new(decoded.pcode);
    if let Some(key) = key {
        let cache_key = (key, call_site);
        if let Ok(mut cache) = CALLER_PCODE_CACHE.lock() {
            cache.put(cache_key, Arc::clone(&pcode));
        }
    }
    Some((caller_addr, pcode))
}

fn is_float_return_carrier(vn: &Varnode, namer: &RegisterNamer) -> bool {
    if namer.is_float_return_register(vn) {
        return true;
    }
    if vn.is_constant || vn.size == 0 {
        return false;
    }
    // `is_float_return_register` only accepts scalar float/double widths so the
    // builder does not mistake a full vector register for a scalar return. For
    // return-use observation a 16-byte vector view at the same ABI return slot
    // (e.g. XMM0/Q0) is still a live return carrier and must be tracked. Probe
    // the same space/offset with a scalar width through the register namer so
    // the register-space checks stay in the ABI owner.
    let mut scalar_probe = vn.clone();
    scalar_probe.size = 4;
    namer.is_float_return_register(&scalar_probe)
}

fn return_carrier_kinds(vn: &Varnode, namer: &RegisterNamer) -> (bool, bool) {
    if vn.is_constant || !namer.is_architectural_register_varnode(vn) {
        return (false, false);
    }
    let is_float = is_float_return_carrier(vn, namer);
    // `is_primary_return_register` includes the float return register too;
    // the two classes are separated here so overwriting the integer carrier
    // does not hide a later read of a live float carrier.
    let is_int = !is_float && namer.is_primary_return_register(vn);
    (is_int, is_float)
}

/// A register range a callee may hand its result back in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Carrier {
    base: u64,
    width: u32,
    /// The range also carries an argument, so a later call may read it:
    /// AArch64 and ARM return in the register of the first argument, SysV AMD64
    /// returns a float in the register of the first float argument.
    is_arg: bool,
    /// The callee may leave a result here.
    possible: bool,
    /// The floating return register. It is watched after a call even when the
    /// callee was not seen to write it (an optimized identity returns its
    /// argument untouched).
    float: bool,
}

/// The carriers of an ABI whose outputs are `outputs`. Index 0 is the primary
/// integer one; the float one follows when there is one; the rest are the
/// other halves and lanes of a result. Only the primary one is `possible`
/// until the callee is read.
fn return_carriers(namer: &RegisterNamer, outputs: &[(u64, u32)]) -> Option<Vec<Carrier>> {
    let primary = namer.primary_return_registers().into_iter().next()?;
    let float = namer.float_return_registers().into_iter().next();
    let mut ranges: Vec<(u64, u64)> = outputs
        .iter()
        .copied()
        .chain(
            [Some(&primary), float.as_ref()]
                .into_iter()
                .flatten()
                .map(|vn| (vn.offset, vn.size)),
        )
        .map(|(offset, size)| (offset, offset + u64::from(size)))
        .collect();
    ranges.sort_unstable();
    // Registers that overlap (`XMM0_Qa` in `XMM0`) are one carrier.
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in ranges {
        match merged.last_mut() {
            Some(last) if start < last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    let holds = |&(start, end): &(u64, u64), vn: &Varnode| start <= vn.offset && vn.offset < end;
    let rank = |range: &(u64, u64)| {
        if holds(range, &primary) {
            0
        } else if float.as_ref().is_some_and(|float| holds(range, float)) {
            1
        } else {
            2
        }
    };
    merged.sort_by_key(rank);
    Some(
        merged
            .into_iter()
            .map(|range| Carrier {
                base: range.0,
                width: (range.1 - range.0).min(32) as u32,
                is_arg: namer
                    .int_param_offsets
                    .iter()
                    .chain(namer.float_param_offsets.iter())
                    .any(|&param| range.0 <= param && param < range.1),
                possible: rank(&range) == 0,
                float: rank(&range) == 1,
            })
            .collect(),
    )
}

fn byte_mask(lo: u32, hi: u32) -> u32 {
    if hi <= lo {
        return 0;
    }
    let upto = |n: u32| (1u64 << n) - 1;
    (upto(hi) ^ upto(lo)) as u32
}

fn full_mask(width: u32) -> u32 {
    byte_mask(0, width)
}

/// The carriers `vn` covers: index, covered bytes, and whether those bytes are
/// exact. A register the model calls a return register but that lies outside
/// its carrier (a legacy alias) reads as the whole carrier and writes no byte.
fn carrier_access(
    vn: &Varnode,
    namer: &RegisterNamer,
    carriers: &[Carrier],
) -> Vec<(usize, u32, bool)> {
    if vn.is_constant || !namer.is_architectural_register_varnode(vn) {
        return Vec::new();
    }
    let end = vn.offset + u64::from(vn.size);
    let mut hits: Vec<_> = carriers
        .iter()
        .enumerate()
        .filter_map(|(index, carrier)| {
            let lo = vn.offset.max(carrier.base);
            let hi = end.min(carrier.base + u64::from(carrier.width));
            (lo < hi).then(|| {
                let mask = byte_mask((lo - carrier.base) as u32, (hi - carrier.base) as u32);
                (index, mask, true)
            })
        })
        .collect();
    if hits.is_empty() {
        let (is_int, is_float) = return_carrier_kinds(vn, namer);
        let alias = carriers
            .iter()
            .position(|carrier| is_float && carrier.float)
            .or_else(|| is_int.then_some(0));
        hits.extend(alias.map(|index| (index, full_mask(carriers[index].width), false)));
    }
    hits
}

/// Whether control can leave the body from `block` other than by `ret`: a tail
/// jump, an indirect jump, or running off the end.
fn block_leaves(block: &PcodeBasicBlock) -> bool {
    match block.ops.last().map(|op| op.opcode) {
        Some(PcodeOpcode::Return) => false,
        // The CFG builder drops an edge that leaves the body.
        Some(PcodeOpcode::Branch) => block.successors.len() != 1,
        Some(PcodeOpcode::CBranch) => block.successors.len() != 2,
        Some(PcodeOpcode::BranchInd) => true,
        _ => block.successors.is_empty(),
    }
}

fn leaves_without_returning(callee: &PcodeFunction) -> bool {
    callee.blocks.iter().any(block_leaves)
}

/// Marks the carriers `callee` may leave a result in: those it writes, and all
/// of them when it calls on or leaves without returning, where other code
/// decides. The float carrier also counts when the body only reads it.
fn mark_possible_carriers(
    carriers: &mut [Carrier],
    callee: &PcodeFunction,
    namer: &RegisterNamer,
    userop_classes: &UseropClasses,
) {
    let ops = || callee.blocks.iter().flat_map(|block| block.ops.iter());
    let hands_on = leaves_without_returning(callee)
        || ops().any(|op| clobbers_call_registers(op, userop_classes));
    let layout = carriers.to_vec();
    for (index, carrier) in carriers.iter_mut().enumerate().skip(1) {
        let covers = |vn: &Varnode| {
            carrier_access(vn, namer, &layout)
                .iter()
                .any(|&(hit, ..)| hit == index)
        };
        carrier.possible = hands_on
            || ops().any(|op| {
                op.output.iter().any(&covers) || (carrier.float && op.inputs.iter().any(&covers))
            });
    }
}

/// A callee's whole body, or nothing: part of one proves nothing.
fn whole_callee(binary: &LoadedBinary, target: u64) -> Option<CachedCalleePcode> {
    decode_direct_callee_cached(binary, target, &format!("sub_{target:x}")).filter(|decoded| {
        (decoded.complete_decode || decoded.lifted_every_path) && !decoded.pcode.blocks.is_empty()
    })
}

/// The function of this program a direct call enters. `None` for a call
/// through a register or a pointer and for one into an import or its stub.
fn internal_call_target(binary: &LoadedBinary, op: &PcodeOp) -> Option<u64> {
    if op.opcode != PcodeOpcode::Call {
        return None;
    }
    // A call naming no target is one nothing can be proven about.
    let target = op.inputs.first().map_or(0, |to| {
        if to.is_constant {
            to.constant_val as u64
        } else {
            to.offset
        }
    });
    let imported = binary.function_at_exact(target).is_some_and(|function| {
        function.is_import
            || (function.is_thunk_like
                && !function.is_export
                && function
                    .thunk_target
                    .is_some_and(|slot| binary.iat_symbols.contains_key(&slot)))
    });
    (!imported).then_some(target)
}

fn every_byte(carriers: &[Carrier]) -> Vec<u32> {
    carriers
        .iter()
        .map(|carrier| full_mask(carrier.width))
        .collect()
}

/// Per carrier, the bytes a call is known to write over without having read
/// what they held.
type Overwritten<'a> = dyn Fn(&PcodeOp) -> Vec<u32> + 'a;

/// Reads callees to tell what a call does to a value its caller holds in a
/// return carrier.
struct Clobbers<'a> {
    binary: &'a LoadedBinary,
    namer: &'a RegisterNamer,
    carriers: &'a [Carrier],
    userop_classes: &'a UseropClasses,
}

impl Clobbers<'_> {
    fn overwritten(&self, op: &PcodeOp) -> Vec<u32> {
        match internal_call_target(self.binary, op) {
            // Only the ABI's clobber can be assumed of it.
            None => every_byte(self.carriers),
            Some(target) => self.by_body(target, &mut Vec::new()),
        }
    }

    fn by_body(&self, target: u64, visiting: &mut Vec<u64>) -> Vec<u32> {
        let nothing = vec![0; self.carriers.len()];
        if visiting.len() >= CLOBBER_DEPTH || visiting.contains(&target) {
            return nothing;
        }
        let Some(callee) = whole_callee(self.binary, target) else {
            return nothing;
        };
        visiting.push(target);
        let kept = self.read_or_kept(&callee.pcode, visiting);
        visiting.pop();
        every_byte(self.carriers)
            .into_iter()
            .zip(kept)
            .map(|(all, kept)| all & !kept)
            .collect()
    }

    /// Per carrier, the bytes that some path through `body` reads before
    /// writing, or leaves unwritten.
    fn read_or_kept(&self, body: &PcodeFunction, visiting: &mut Vec<u64>) -> Vec<u32> {
        let all = every_byte(self.carriers);
        let Some(entry) = body.blocks.first() else {
            return all;
        };
        let keep = |kept: &mut [u32], pending: &[u32]| {
            for (kept, pending) in kept.iter_mut().zip(pending) {
                *kept |= pending;
            }
        };
        let mut kept = vec![0; self.carriers.len()];
        // The bytes not yet written on some path to each block.
        let mut at_entry = HashMap::from([(entry.index, all.clone())]);
        let mut work = vec![entry.index];
        while let Some(index) = work.pop() {
            let Some(block) = body.blocks.iter().find(|block| block.index == index) else {
                return all;
            };
            let mut pending = at_entry[&index].clone();
            for op in &block.ops {
                for input in &op.inputs {
                    for (carrier, mask, _) in carrier_access(input, self.namer, self.carriers) {
                        kept[carrier] |= mask & pending[carrier];
                    }
                }
                match op.opcode {
                    PcodeOpcode::Call | PcodeOpcode::CallInd => {
                        if pending.iter().all(|&bytes| bytes == 0) {
                            continue;
                        }
                        let written = match internal_call_target(self.binary, op) {
                            Some(target) => self.by_body(target, visiting),
                            // By the ABI, but a pending argument register
                            // may be one of its arguments.
                            None => self
                                .carriers
                                .iter()
                                .map(|c| if c.is_arg { 0 } else { full_mask(c.width) })
                                .collect(),
                        };
                        for ((kept, pending), written) in
                            kept.iter_mut().zip(&mut pending).zip(written)
                        {
                            *kept |= *pending & !written;
                            *pending = 0;
                        }
                    }
                    // A system call reads registers its inputs do not name.
                    // A classed user operation reads only its inputs.
                    PcodeOpcode::CallOther if clobbers_call_registers(op, self.userop_classes) => {
                        keep(&mut kept, &pending);
                        pending.fill(0);
                    }
                    PcodeOpcode::Return => {
                        keep(&mut kept, &pending);
                        pending.fill(0);
                    }
                    _ => {}
                }
                if let Some(output) = op.output.as_ref() {
                    for (carrier, mask, exact) in carrier_access(output, self.namer, self.carriers)
                    {
                        if exact {
                            pending[carrier] &= !mask;
                        }
                    }
                }
            }
            if block_leaves(block) {
                keep(&mut kept, &pending);
            }
            for &successor in &block.successors {
                let changed = match at_entry.entry(successor) {
                    Entry::Vacant(slot) => {
                        slot.insert(pending.clone());
                        true
                    }
                    Entry::Occupied(mut slot) => {
                        let before = slot.get().clone();
                        keep(slot.get_mut(), &pending);
                        *slot.get() != before
                    }
                };
                if changed {
                    work.push(successor);
                }
            }
        }
        kept
    }
}

/// Bytes of registers and temporaries, as `(space, offset)`.
type Bytes = BTreeSet<(u64, u64)>;

/// What a point in the callee knows about where values came from.
#[derive(Debug, Clone, Default)]
struct Origins {
    /// Bytes holding the stack pointer or an address derived from it, on every
    /// path here.
    stack: Bytes,
    /// Bytes holding something read from memory outside the frame, on some
    /// path here.
    read: Bytes,
    /// Such a value has been stored to the stack, so a reload is one too.
    spilled: bool,
}

fn bytes_of(vn: &Varnode) -> impl Iterator<Item = (u64, u64)> {
    let space = vn.space_id;
    (vn.offset..vn.offset + u64::from(vn.size)).map(move |byte| (space, byte))
}

impl Origins {
    /// Merges another path in. Returns whether anything changed.
    fn join(&mut self, other: &Self) -> bool {
        let before = (self.stack.len(), self.read.len(), self.spilled);
        self.stack.retain(|byte| other.stack.contains(byte));
        self.read.extend(other.read.iter().copied());
        self.spilled |= other.spilled;
        before != (self.stack.len(), self.read.len(), self.spilled)
    }

    fn step(
        &mut self,
        op: &PcodeOp,
        namer: &RegisterNamer,
        numbering: PcodeSpaceNumbering,
        carriers: &[Carrier],
        overwritten: &Overwritten<'_>,
    ) {
        let is_storage = |vn: &Varnode| {
            !vn.is_constant
                && (numbering.is_register_space(vn.space_id)
                    || numbering.is_temporary_space(vn.space_id))
        };
        // A non-constant operand that is neither is a memory operand.
        let holds_read = |vn: &Varnode| {
            !vn.is_constant && (!is_storage(vn) || bytes_of(vn).any(|b| self.read.contains(&b)))
        };
        let holds_stack = |vn: &Varnode| {
            namer.is_stack_pointer_varnode(vn)
                || (is_storage(vn) && bytes_of(vn).all(|b| self.stack.contains(&b)))
        };
        let same_varnode = |a: &Varnode, b: &Varnode| {
            !a.is_constant
                && !b.is_constant
                && a.space_id == b.space_id
                && a.offset == b.offset
                && a.size == b.size
        };
        let is_zero_const = |v: &Varnode| v.is_constant && v.constant_val == 0;
        // `x ^ x`, `x - x`, `x & 0`, `x * 0` evaluate to constant 0 and never
        // carry a memory read through to their output (e.g. `xor eax, eax`).
        let folds_to_zero = matches!(
            op.inputs.as_slice(),
            [lhs, rhs]
                if (matches!(op.opcode, PcodeOpcode::IntXor | PcodeOpcode::IntSub)
                    && same_varnode(lhs, rhs))
                    || (matches!(op.opcode, PcodeOpcode::IntAnd | PcodeOpcode::IntMult)
                        && (is_zero_const(lhs) || is_zero_const(rhs)))
        );
        let (read, stack) = match op.opcode {
            _ if folds_to_zero => (false, false),
            PcodeOpcode::Call | PcodeOpcode::CallInd => {
                let replaced = |(space, byte): (u64, u64), written: &[u32]| {
                    numbering.is_register_space(space)
                        && carriers.iter().zip(written).any(|(carrier, &mask)| {
                            carrier.base <= byte
                                && byte < carrier.base + u64::from(carrier.width)
                                && mask & (1 << (byte - carrier.base)) != 0
                        })
                };
                // The callee's result replaces a value read from memory only
                // where the callee writes over it.
                if !self.read.is_empty() {
                    let written = overwritten(op);
                    self.read.retain(|&byte| !replaced(byte, &written));
                }
                // Forgetting a stack address makes a load through it a read,
                // so every carrier can lose it.
                let all = every_byte(carriers);
                self.stack.retain(|&byte| !replaced(byte, &all));
                return;
            }
            PcodeOpcode::Store => {
                let to_stack = op.inputs.get(1).is_some_and(holds_stack);
                let spills = to_stack && op.inputs.get(2).is_some_and(holds_read);
                self.spilled |= spills;
                return;
            }
            PcodeOpcode::Load => {
                let outside = op
                    .inputs
                    .get(1)
                    .is_none_or(|at| !holds_stack(at) || holds_read(at));
                (outside || self.spilled, false)
            }
            PcodeOpcode::CallOther => (true, false),
            PcodeOpcode::Copy
            | PcodeOpcode::Cast
            | PcodeOpcode::IntZExt
            | PcodeOpcode::SubPiece
            | PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::PtrAdd
            | PcodeOpcode::PtrSub => (
                op.inputs.iter().any(holds_read),
                op.inputs.iter().any(holds_stack),
            ),
            _ => (op.inputs.iter().any(holds_read), false),
        };
        let Some(output) = op.output.as_ref().filter(|vn| is_storage(vn)) else {
            return;
        };
        for byte in bytes_of(output) {
            if read {
                self.read.insert(byte);
            } else {
                self.read.remove(&byte);
            }
            if stack {
                self.stack.insert(byte);
            } else {
                self.stack.remove(&byte);
            }
        }
    }
}

/// Whether the callee can return a value it read from memory outside its
/// frame. Dropping that return would drop the read (`return counter;`).
fn may_return_a_memory_read(
    callee: &PcodeFunction,
    namer: &RegisterNamer,
    carriers: &[Carrier],
    overwritten: &Overwritten<'_>,
) -> bool {
    let Some(entry) = callee.blocks.first() else {
        return true;
    };
    let numbering = PcodeSpaceNumbering::detect(callee);
    let returns_a_read = |origins: &Origins| {
        origins.read.iter().any(|&(space, byte)| {
            numbering.is_register_space(space)
                && carriers.iter().enumerate().any(|(index, carrier)| {
                    (index == 0 || carrier.float)
                        && carrier.base <= byte
                        && byte < carrier.base + u64::from(carrier.width)
                })
        })
    };
    let mut at_entry = HashMap::from([(entry.index, Origins::default())]);
    let mut work = vec![entry.index];
    while let Some(index) = work.pop() {
        let Some(block) = callee.blocks.iter().find(|block| block.index == index) else {
            return true;
        };
        let mut origins = at_entry[&index].clone();
        for op in &block.ops {
            if op.opcode == PcodeOpcode::Return && returns_a_read(&origins) {
                return true;
            }
            origins.step(op, namer, numbering, carriers, overwritten);
        }
        // A tail jump (`jmp __x86_return_thunk`) hands the carriers on without
        // a `ret` here. A resolved jump table stays inside the body.
        let resolved_table = !block.successors.is_empty()
            && block.ops.last().map(|op| op.opcode) == Some(PcodeOpcode::BranchInd);
        if block_leaves(block) && !resolved_table && returns_a_read(&origins) {
            return true;
        }
        for &successor in &block.successors {
            let changed = match at_entry.entry(successor) {
                Entry::Vacant(slot) => {
                    slot.insert(origins.clone());
                    true
                }
                Entry::Occupied(mut slot) => slot.get_mut().join(&origins),
            };
            if changed {
                work.push(successor);
            }
        }
    }
    // A `ret` or a tail jump the walk never reached (behind an unresolved
    // jump) was not checked.
    callee.blocks.iter().any(|block| {
        let jumps_out = block_leaves(block)
            && matches!(
                block.ops.last().map(|op| op.opcode),
                Some(PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::BranchInd)
            );
        !at_entry.contains_key(&block.index)
            && (jumps_out || block.ops.iter().any(|op| op.opcode == PcodeOpcode::Return))
    })
}

fn is_sysv_variadic_import_call(binary: &LoadedBinary, op: &PcodeOp) -> bool {
    if op.opcode != PcodeOpcode::Call {
        return false;
    }
    let Some(target) = op.inputs.first().map(|to| {
        if to.is_constant {
            to.constant_val as u64
        } else {
            to.offset
        }
    }) else {
        return false;
    };
    let Some(function) = binary.function_at_exact(target) else {
        return false;
    };
    let thunk_name = function
        .thunk_target
        .and_then(|slot| binary.iat_symbols.get(&slot))
        .map(String::as_str);
    let is_import = function.is_import
        || (function.is_thunk_like && !function.is_export && thunk_name.is_some());
    if !is_import {
        return false;
    }
    let raw_name = thunk_name.unwrap_or(&function.name);
    let name = raw_name.strip_suffix("@plt").unwrap_or(raw_name);
    matches!(
        name,
        "printf"
            | "fprintf"
            | "sprintf"
            | "snprintf"
            | "dprintf"
            | "asprintf"
            | "scanf"
            | "fscanf"
            | "sscanf"
            | "syslog"
            | "error"
            | "error_at_line"
            | "__printf_chk"
            | "__fprintf_chk"
            | "__sprintf_chk"
            | "__snprintf_chk"
            | "__dprintf_chk"
            | "__asprintf_chk"
            | "__syslog_chk"
            | "__isoc99_scanf"
            | "__isoc99_fscanf"
            | "__isoc99_sscanf"
            | "__isoc23_scanf"
            | "__isoc23_fscanf"
            | "__isoc23_sscanf"
    )
}

/// On SysV AMD64, `%al` bounds the number of vector (`XMM`) registers used by
/// a variadic call. Prove that byte 0 of the primary return register is zero
/// right before `block.ops[call_idx]`.
fn sysv_al_is_zero_before_call(
    block: &fission_pcode::PcodeBasicBlock,
    call_idx: usize,
    namer: &RegisterNamer,
) -> bool {
    let Some(primary_offset) = namer.primary_return_registers().first().map(|v| v.offset) else {
        return false;
    };
    for op in block.ops[..call_idx].iter().rev() {
        if op.opcode.is_call() || op.opcode == PcodeOpcode::CallOther {
            return false;
        }
        let Some(output) = op.output.as_ref() else {
            continue;
        };
        if output.is_constant {
            continue;
        }
        let out_end = output.offset.saturating_add(u64::from(output.size));
        if !(output.offset <= primary_offset && primary_offset < out_end) {
            continue;
        }
        // Look through `RAX = IntZExt(EAX)` / `RAX = Copy(EAX)` emitted by
        // `movl $0, %eax` or `xorl %eax, %eax`.
        if matches!(op.opcode, PcodeOpcode::IntZExt | PcodeOpcode::Copy)
            && op.inputs.len() == 1
            && !op.inputs[0].is_constant
            && op.inputs[0].offset == primary_offset
            && op.inputs[0].size >= 1
        {
            continue;
        }
        if op.opcode == PcodeOpcode::Copy
            && op.inputs.len() == 1
            && op.inputs[0].is_constant
            && output.offset == primary_offset
        {
            return (op.inputs[0].constant_val as u8) == 0;
        }
        if op.opcode == PcodeOpcode::IntXor
            && op.inputs.len() == 2
            && !op.inputs[0].is_constant
            && op.inputs[0].space_id == op.inputs[1].space_id
            && op.inputs[0].offset == op.inputs[1].offset
            && op.inputs[0].size == op.inputs[1].size
            && output.offset == primary_offset
        {
            return true;
        }
        return false;
    }
    false
}

#[cfg(test)]
fn call_result_use_in_caller_pcode(
    pcode: &PcodeFunction,
    namer: &RegisterNamer,
    call_site: u64,
    carriers: &[Carrier],
    overwritten: &Overwritten<'_>,
    userop_classes: &UseropClasses,
) -> CallResultUse {
    let never = |_: &fission_pcode::PcodeBasicBlock, _: usize, _: &PcodeOp| false;
    call_result_use_in_caller_pcode_with(
        pcode,
        namer,
        call_site,
        carriers,
        overwritten,
        userop_classes,
        &never,
    )
}

fn call_result_use_in_caller_pcode_with(
    pcode: &PcodeFunction,
    namer: &RegisterNamer,
    call_site: u64,
    carriers: &[Carrier],
    overwritten: &Overwritten<'_>,
    userop_classes: &UseropClasses,
    no_float_arg_read: &dyn Fn(&fission_pcode::PcodeBasicBlock, usize, &PcodeOp) -> bool,
) -> CallResultUse {
    let mut calls = pcode.blocks.iter().flat_map(|block| {
        block.ops.iter().enumerate().filter_map(move |(idx, op)| {
            (op.opcode == PcodeOpcode::Call && op.address == call_site)
                .then_some((block.index, idx))
        })
    });
    let found = calls.next();
    if calls.next().is_some() {
        return CallResultUse::Unknown;
    }
    let Some((block_id, op_idx)) = found else {
        return CallResultUse::Unknown;
    };

    // A caller reading the floating return carrier after a call is observing
    // the call result even when the callee body did not reveal a floating
    // return. The other carriers are watched only when the callee may leave a
    // result there; reaching a return with one untouched depends on that too.
    //
    // Liveness is per carrier byte: a write kills only the bytes it covers, so
    // `call f; mov al, 0; use rax` still reads the upper bytes `f` returned.
    let initial: Vec<u32> = carriers
        .iter()
        .enumerate()
        .map(|(index, carrier)| {
            if index == 0 || carrier.float || carrier.possible {
                full_mask(carrier.width)
            } else {
                0
            }
        })
        .collect();

    let Some(blocks) = caller_blocks(pcode) else {
        return CallResultUse::Unknown;
    };
    let mut work = vec![(block_id, op_idx + 1, initial)];
    let mut visited = HashSet::new();
    let mut saw_forwarded = false;
    while let Some((block_id, start_op, mut live)) = work.pop() {
        if !visited.insert((block_id, start_op, live.clone())) {
            // This exact block/offset/liveness state was already explored;
            // its successors are queued, so skipping a diamond or loop re-entry
            // cannot hide an observation or forwarding path.
            continue;
        }
        let Some(block) = blocks.get(&block_id) else {
            return CallResultUse::Unknown;
        };
        match scan_caller_block(
            block,
            start_op,
            &mut live,
            namer,
            carriers,
            overwritten,
            userop_classes,
            no_float_arg_read,
        ) {
            Some(CallResultUse::Forwarded) => {
                saw_forwarded = true;
                continue;
            }
            Some(CallResultUse::Unobserved) => continue,
            Some(verdict) => return verdict,
            None => {}
        }
        let Some(next_blocks) = complete_successors(block) else {
            return CallResultUse::Unknown;
        };
        for &successor in next_blocks {
            work.push((successor, 0, live.clone()));
        }
    }
    if saw_forwarded {
        CallResultUse::Forwarded
    } else {
        CallResultUse::Unobserved
    }
}

struct CallerReturnResolver<'a> {
    binary: &'a LoadedBinary,
    namer: &'a RegisterNamer,
    carriers: &'a [Carrier],
    is_sysv_amd64: bool,
    userop_classes: &'a UseropClasses,
}

impl CallerReturnResolver<'_> {
    fn function_caller_return_status(
        &self,
        target: u64,
        visiting: &mut HashSet<u64>,
    ) -> CallerReturnStatus {
        if !visiting.insert(target) {
            return CallerReturnStatus::Unknown;
        }
        let result = self.compute_target(target, visiting);
        visiting.remove(&target);
        result
    }

    fn compute_target(&self, target: u64, visiting: &mut HashSet<u64>) -> CallerReturnStatus {
        let Some(function) = self.binary.function_at_exact(target) else {
            return CallerReturnStatus::Unknown;
        };
        if function.is_import || function.is_thunk_like {
            return CallerReturnStatus::Unknown;
        }
        let Some(facts) = reference_facts(self.binary) else {
            return CallerReturnStatus::Unknown;
        };
        let mut can_be_unobserved = !function.is_export && !facts.unrecorded.contains(&target);
        let refs = facts.xrefs.get_refs_to(target);
        if refs.is_empty() {
            return CallerReturnStatus::Unknown;
        }
        let mut call_sites = BTreeSet::new();
        for xref in refs {
            if xref.xref_type != XrefType::Call {
                can_be_unobserved = false;
                continue;
            }
            call_sites.insert(xref.from_addr);
        }
        if call_sites.is_empty() {
            return CallerReturnStatus::Unknown;
        }
        // The whole callee: it decides which registers the callers must ignore
        // and whether its own return may be dropped.
        let Some(callee) = whole_callee(self.binary, target) else {
            return CallerReturnStatus::Unknown;
        };
        let mut carriers = self.carriers.to_vec();
        mark_possible_carriers(
            &mut carriers,
            &callee.pcode,
            self.namer,
            self.userop_classes,
        );
        let clobbers = Clobbers {
            binary: self.binary,
            namer: self.namer,
            carriers: &carriers,
            userop_classes: self.userop_classes,
        };
        let overwritten = |op: &PcodeOp| clobbers.overwritten(op);
        if may_return_a_memory_read(&callee.pcode, self.namer, &carriers, &overwritten) {
            can_be_unobserved = false;
        }
        for call_site in call_sites {
            let Some((caller_addr, pcode)) = caller_window_pcode(self.binary, call_site) else {
                can_be_unobserved = false;
                continue;
            };
            let no_float_arg_read =
                |block: &fission_pcode::PcodeBasicBlock, call_idx: usize, op: &PcodeOp| {
                    self.is_sysv_amd64
                        && is_sysv_variadic_import_call(self.binary, op)
                        && sysv_al_is_zero_before_call(block, call_idx, self.namer)
                };
            let use_kind = call_result_use_in_caller_pcode_with(
                &pcode,
                self.namer,
                call_site,
                &carriers,
                &overwritten,
                self.userop_classes,
                &no_float_arg_read,
            );
            match use_kind {
                CallResultUse::Unobserved => {}
                CallResultUse::Observed => return CallerReturnStatus::Observed,
                CallResultUse::Unknown => can_be_unobserved = false,
                CallResultUse::Forwarded => {
                    match self.function_caller_return_status(caller_addr, visiting) {
                        CallerReturnStatus::Unobserved => {}
                        CallerReturnStatus::Observed => return CallerReturnStatus::Observed,
                        CallerReturnStatus::Unknown => can_be_unobserved = false,
                    }
                }
            }
        }
        if can_be_unobserved {
            CallerReturnStatus::Unobserved
        } else {
            CallerReturnStatus::Unknown
        }
    }
}

/// Summarize how direct callers use an internal function's return register,
/// recursively following wrappers that forward the result to their own callers.
pub(super) fn internal_function_caller_return_status(
    binary: &LoadedBinary,
    target: u64,
) -> CallerReturnStatus {
    let cache_key = binary_cache_key(binary).map(|key| (key, target));
    if let Some(key) = cache_key.as_ref()
        && let Ok(mut cache) = RETURN_HINT_CACHE.lock()
        && let Some(hit) = cache.get(key).copied()
    {
        return hit;
    }
    let (options, namer) = cached_preview_render_options_and_namer(binary);
    // Without the ABI's output registers no result can be proven unused or observed.
    let value = return_output_registers(&options)
        .and_then(|outputs| return_carriers(&namer, &outputs))
        .map_or(CallerReturnStatus::Unknown, |carriers| {
            CallerReturnResolver {
                binary,
                namer: namer.as_ref(),
                carriers: &carriers,
                is_sysv_amd64: options.calling_convention
                    == fission_core::CallingConvention::SystemVAmd64,
                userop_classes: &options.userop_classes,
            }
            .function_caller_return_status(target, &mut HashSet::new())
        });
    if let Some(key) = cache_key
        && let Ok(mut cache) = RETURN_HINT_CACHE.lock()
    {
        cache.put(key, value);
    }
    value
}

/// Whether every direct caller of an internal function at `target` can be
/// decoded from its call site and proven not to observe the call result,
/// recursively through wrappers that only forward the result to their own
/// callers.
pub(super) fn internal_function_result_unobserved(binary: &LoadedBinary, target: u64) -> bool {
    internal_function_caller_return_status(binary, target) == CallerReturnStatus::Unobserved
}

#[cfg(test)]
mod soundness_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NirRenderOptions;
    use fission_core::CallingConvention;
    use fission_pcode::{PcodeBasicBlock, PcodeOp, Varnode};

    fn reg(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: 4,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn cst(value: i64, size: u32) -> Varnode {
        Varnode {
            space_id: 0,
            offset: 0,
            size,
            is_constant: true,
            constant_val: value,
        }
    }

    fn op(
        address: u64,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            address,
            opcode,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    /// The register namer and return carriers of an ELF target.
    fn abi(convention: CallingConvention, pointer_size: u32) -> (RegisterNamer, Vec<Carrier>) {
        let mut options = NirRenderOptions {
            calling_convention: convention,
            is_64bit: pointer_size == 8,
            pointer_size,
            format: if pointer_size == 8 {
                "ELF64".into()
            } else {
                "ELF32".into()
            },
            ..Default::default()
        };
        fission_pcode::midend::cspec::test_maps::apply_preview_cspec(&mut options);
        let namer = RegisterNamer::from_options(&options);
        let outputs = return_output_registers(&options).expect("cspec output registers");
        let carriers = return_carriers(&namer, &outputs).expect("primary return register");
        (namer, carriers)
    }

    fn namer() -> RegisterNamer {
        abi(CallingConvention::SystemVAmd64, 8).0
    }

    /// The SysV carriers of a callee that writes RAX only, or XMM0 as well.
    fn sysv(float_possible: bool) -> Vec<Carrier> {
        let mut carriers = abi(CallingConvention::SystemVAmd64, 8).1;
        assert!(carriers[1].float, "{carriers:?}");
        carriers[1].possible = float_possible;
        carriers
    }

    fn one_block(ops: Vec<PcodeOp>) -> PcodeFunction {
        PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops,
            }],
        }
    }

    fn call_op(address: u64) -> PcodeOp {
        op(address, PcodeOpcode::Call, None, vec![cst(0x2000, 8)])
    }

    /// A later call that clobbers every return carrier, as an import does.
    fn by_abi(_: &PcodeOp) -> Vec<u32> {
        vec![u32::MAX; 16]
    }

    #[test]
    fn call_result_read_before_overwrite_is_observed() {
        let namer = namer();
        let rax = reg(0x00, 8);
        let result = reg(0x08, 8);
        let pcode = one_block(vec![
            call_op(0x1000),
            op(
                0x1002,
                PcodeOpcode::IntAdd,
                Some(result),
                vec![rax.clone(), cst(1, 8)],
            ),
            op(0x1005, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ]);
        assert_eq!(
            call_result_use_in_caller_pcode(
                &pcode,
                &namer,
                0x1000,
                &sysv(false),
                &by_abi,
                &Default::default()
            ),
            CallResultUse::Observed
        );
    }

    #[test]
    fn overwritten_or_clobber_after_call_is_unobserved() {
        let namer = namer();
        let rax = reg(0x00, 8);
        let overwritten = one_block(vec![
            call_op(0x1000),
            op(0x1002, PcodeOpcode::Copy, Some(rax), vec![cst(0, 8)]),
            op(0x1005, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ]);
        assert_eq!(
            call_result_use_in_caller_pcode(
                &overwritten,
                &namer,
                0x1000,
                &sysv(false),
                &by_abi,
                &Default::default()
            ),
            CallResultUse::Unobserved
        );
        let clobbered = one_block(vec![
            call_op(0x1000),
            call_op(0x1005),
            op(0x100a, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ]);
        assert_eq!(
            call_result_use_in_caller_pcode(
                &clobbered,
                &namer,
                0x1000,
                &sysv(false),
                &by_abi,
                &Default::default()
            ),
            CallResultUse::Unobserved
        );
        // A second call shown to leave `RAX` alone does not end the result.
        let preserves = |_: &PcodeOp| vec![0; 16];
        assert_eq!(
            call_result_use_in_caller_pcode(
                &clobbered,
                &namer,
                0x1000,
                &sysv(false),
                &preserves,
                &Default::default()
            ),
            CallResultUse::Unknown
        );
    }

    #[test]
    fn narrow_write_keeps_the_untouched_result_bytes_live() {
        let namer = namer();
        let rax = reg(0x00, 8);
        let read_rax = op(
            0x1008,
            PcodeOpcode::IntAdd,
            Some(reg(0x08, 8)),
            vec![rax.clone(), cst(1, 8)],
        );
        // `call f; mov al, 0; use rax`: bytes 1..8 are still f's result.
        let byte_write = one_block(vec![
            call_op(0x1000),
            op(
                0x1002,
                PcodeOpcode::Copy,
                Some(reg(0x00, 1)),
                vec![cst(0, 1)],
            ),
            read_rax.clone(),
            op(0x100c, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ]);
        assert_eq!(
            call_result_use_in_caller_pcode(
                &byte_write,
                &namer,
                0x1000,
                &sysv(false),
                &by_abi,
                &Default::default()
            ),
            CallResultUse::Observed
        );
        // `mov eax, 0` is `EAX = 0; RAX = zext(EAX)` in p-code: the 4-byte
        // write plus the zero extension rewrite every byte, and the zext's
        // read of EAX is the new value, not the call result.
        let zero_extended = one_block(vec![
            call_op(0x1000),
            op(
                0x1002,
                PcodeOpcode::Copy,
                Some(reg(0x00, 4)),
                vec![cst(0, 4)],
            ),
            op(0x1002, PcodeOpcode::IntZExt, Some(rax), vec![reg(0x00, 4)]),
            read_rax,
            op(0x100c, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ]);
        assert_eq!(
            call_result_use_in_caller_pcode(
                &zero_extended,
                &namer,
                0x1000,
                &sysv(false),
                &by_abi,
                &Default::default()
            ),
            CallResultUse::Unobserved
        );
    }

    #[test]
    fn later_call_may_read_a_live_carrier_that_is_an_argument_register() {
        // AArch64 returns in x0, which is also the first argument register:
        // `consume(produce())` is two calls with the value left in x0.
        let (aarch64, carriers) = abi(CallingConvention::AArch64, 8);
        let x0 = aarch64
            .primary_return_registers()
            .into_iter()
            .next()
            .expect("x0 return register");
        assert!(aarch64.int_param_offsets.contains(&x0.offset));
        let two_calls = one_block(vec![
            call_op(0x1000),
            call_op(0x1004),
            op(0x1008, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ]);
        assert_eq!(
            call_result_use_in_caller_pcode(
                &two_calls,
                &aarch64,
                0x1000,
                &carriers,
                &by_abi,
                &Default::default()
            ),
            CallResultUse::Observed
        );
        // Overwriting x0 first leaves nothing for the second call to read.
        let rewritten = one_block(vec![
            call_op(0x1000),
            op(
                0x1004,
                PcodeOpcode::Copy,
                Some(reg(x0.offset, 8)),
                vec![cst(0, 8)],
            ),
            call_op(0x1008),
            op(0x100c, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ]);
        assert_eq!(
            call_result_use_in_caller_pcode(
                &rewritten,
                &aarch64,
                0x1000,
                &carriers,
                &by_abi,
                &Default::default()
            ),
            CallResultUse::Unobserved
        );
    }

    #[test]
    fn a_conditional_branch_missing_one_outcome_is_unknown() {
        let namer = namer();
        let rax = reg(0x00, 8);
        let block = |index, start_address, successors, ops| PcodeBasicBlock {
            index,
            start_address,
            successors,
            ops,
        };
        // The fallthrough overwrites the result; the taken edge (a branch back
        // to an earlier caller block that reads it) lies outside the window
        // and was dropped by the CFG builder, leaving only the fallthrough.
        let pcode = |successors| PcodeFunction {
            blocks: vec![
                block(
                    0,
                    0x1000,
                    successors,
                    vec![
                        call_op(0x1000),
                        op(0x1002, PcodeOpcode::CBranch, None, vec![cst(0x0f00, 8)]),
                    ],
                ),
                block(
                    1,
                    0x1010,
                    vec![],
                    vec![
                        op(
                            0x1010,
                            PcodeOpcode::Copy,
                            Some(rax.clone()),
                            vec![cst(0, 8)],
                        ),
                        op(0x1015, PcodeOpcode::Return, None, vec![cst(0, 8)]),
                    ],
                ),
            ],
        };
        assert_eq!(
            call_result_use_in_caller_pcode(
                &pcode(vec![1]),
                &namer,
                0x1000,
                &sysv(false),
                &by_abi,
                &Default::default()
            ),
            CallResultUse::Unknown
        );
    }

    #[test]
    fn overwriting_one_return_carrier_keeps_the_other_live() {
        let namer = namer();
        let rax = reg(0x00, 8);
        let float_ret = namer
            .float_return_registers()
            .into_iter()
            .next()
            .expect("SysV XMM0 float return register");
        let xmm = reg(float_ret.offset, 8);
        let pcode = one_block(vec![
            call_op(0x1000),
            op(0x1002, PcodeOpcode::Copy, Some(rax), vec![cst(0, 8)]),
            op(
                0x1004,
                PcodeOpcode::FloatAdd,
                Some(reg(0x1208, 8)),
                vec![xmm.clone(), cst(1, 4)],
            ),
        ]);
        assert_eq!(
            call_result_use_in_caller_pcode(
                &pcode,
                &namer,
                0x1000,
                &sysv(true),
                &by_abi,
                &Default::default()
            ),
            CallResultUse::Observed
        );
        // Direct reads of the float carrier are observed even when the callee
        // body itself did not show a float result (e.g. optimized identity).
        assert_eq!(
            call_result_use_in_caller_pcode(
                &pcode,
                &namer,
                0x1000,
                &sysv(false),
                &by_abi,
                &Default::default()
            ),
            CallResultUse::Observed
        );
    }

    #[test]
    fn diamond_join_with_dead_result_is_unobserved() {
        let namer = namer();
        let rax = reg(0x00, 8);
        let block = |index, start_address, successors, ops| PcodeBasicBlock {
            index,
            start_address,
            successors,
            ops,
        };
        let pcode = PcodeFunction {
            blocks: vec![
                block(
                    0,
                    0x1000,
                    vec![1, 2],
                    vec![
                        call_op(0x1000),
                        op(0x1002, PcodeOpcode::CBranch, None, vec![cst(0x2000, 8)]),
                    ],
                ),
                block(
                    1,
                    0x1010,
                    vec![3],
                    vec![op(0x1010, PcodeOpcode::Branch, None, vec![cst(0x1030, 8)])],
                ),
                block(
                    2,
                    0x1020,
                    vec![3],
                    vec![op(0x1020, PcodeOpcode::Branch, None, vec![cst(0x1030, 8)])],
                ),
                block(
                    3,
                    0x1030,
                    vec![],
                    vec![
                        op(0x1030, PcodeOpcode::Copy, Some(rax), vec![cst(0, 8)]),
                        op(0x1035, PcodeOpcode::Return, None, vec![cst(0, 8)]),
                    ],
                ),
            ],
        };
        assert_eq!(
            call_result_use_in_caller_pcode(
                &pcode,
                &namer,
                0x1000,
                &sysv(false),
                &by_abi,
                &Default::default()
            ),
            CallResultUse::Unobserved
        );
    }

    #[test]
    fn full_vector_view_of_float_return_slot_is_tracked() {
        let namer = namer();
        let float_ret = namer
            .float_return_registers()
            .into_iter()
            .next()
            .expect("SysV XMM0 float return register");
        let vector_ret = reg(float_ret.offset, 16);
        assert_eq!(
            return_carrier_kinds(&vector_ret, &namer),
            (false, true),
            "16-byte view at the float return slot is still a return carrier"
        );
    }

    #[test]
    fn live_result_at_return_is_forwarded_and_successor_read_is_observed() {
        let namer = namer();
        let rax = reg(0x00, 8);
        let forwarded = one_block(vec![
            call_op(0x1000),
            op(0x1005, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ]);
        assert_eq!(
            call_result_use_in_caller_pcode(
                &forwarded,
                &namer,
                0x1000,
                &sysv(false),
                &by_abi,
                &Default::default()
            ),
            CallResultUse::Forwarded
        );
        let read = op(
            0x1020,
            PcodeOpcode::IntAdd,
            Some(reg(0x08, 8)),
            vec![rax, cst(1, 8)],
        );
        let mut pcode = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: vec![1],
                    ops: vec![
                        call_op(0x1000),
                        op(0x1002, PcodeOpcode::Branch, None, vec![cst(0x1020, 8)]),
                    ],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x1020,
                    successors: vec![],
                    ops: vec![read, op(0x1025, PcodeOpcode::Return, None, vec![cst(0, 8)])],
                },
            ],
        };
        assert_eq!(
            call_result_use_in_caller_pcode(
                &pcode,
                &namer,
                0x1000,
                &sysv(false),
                &by_abi,
                &Default::default()
            ),
            CallResultUse::Observed
        );

        pcode.blocks[0].successors.clear();
        assert_eq!(
            call_result_use_in_caller_pcode(
                &pcode,
                &namer,
                0x1000,
                &sysv(false),
                &by_abi,
                &Default::default()
            ),
            CallResultUse::Unknown
        );

        let indirect = one_block(vec![
            call_op(0x1000),
            op(0x1002, PcodeOpcode::BranchInd, None, vec![cst(0, 8)]),
        ]);
        assert_eq!(
            call_result_use_in_caller_pcode(
                &indirect,
                &namer,
                0x1000,
                &sysv(false),
                &by_abi,
                &Default::default()
            ),
            CallResultUse::Unknown
        );
        let userop = one_block(vec![
            call_op(0x1000),
            op(0x1002, PcodeOpcode::CallOther, None, vec![cst(1, 4)]),
        ]);
        assert_eq!(
            call_result_use_in_caller_pcode(
                &userop,
                &namer,
                0x1000,
                &sysv(false),
                &by_abi,
                &Default::default()
            ),
            CallResultUse::Unknown
        );
    }

    #[test]
    fn an_ordered_user_operation_does_not_hide_the_use_of_a_call_result() {
        let namer = namer();
        let pcode = one_block(vec![
            call_op(0x1000),
            op(0x1002, PcodeOpcode::CallOther, None, vec![cst(1, 4)]),
            op(
                0x1005,
                PcodeOpcode::IntAdd,
                Some(reg(0x08, 8)),
                vec![reg(0x00, 8), cst(1, 8)],
            ),
            op(0x1008, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ]);
        let use_of = |classes: &UseropClasses| {
            call_result_use_in_caller_pcode(&pcode, &namer, 0x1000, &sysv(false), &by_abi, classes)
        };

        let ordered = UseropClasses::from([(1, UseropClass::Ordered)]);
        assert_eq!(use_of(&ordered), CallResultUse::Observed);
        assert_eq!(use_of(&Default::default()), CallResultUse::Unknown);
    }

    #[test]
    fn the_other_half_of_a_register_pair_is_part_of_the_result() {
        // `(x86-64, rdx)`, `(x86-32, edx)`, `(ARM, r1)`: a caller that reads
        // only the high half still reads the callee's result.
        for (convention, pointer_size) in [
            (CallingConvention::SystemVAmd64, 8),
            (CallingConvention::X86_32, 4),
            (CallingConvention::Arm32, 4),
            (CallingConvention::AArch64, 8),
        ] {
            let (namer, mut carriers) = abi(convention, pointer_size);
            let low = namer
                .primary_return_registers()
                .into_iter()
                .next()
                .expect("primary return register");
            let high = match convention {
                CallingConvention::SystemVAmd64 => reg(0x10, 8),
                CallingConvention::X86_32 => reg(0x08, 4),
                _ => reg(low.offset + u64::from(pointer_size), pointer_size),
            };
            let pair = carriers
                .iter()
                .position(|carrier| carrier.base == high.offset)
                .unwrap_or_else(|| panic!("{convention:?} has no pair carrier: {carriers:?}"));
            // `call f; low = 0; use high; ret`
            let pcode = one_block(vec![
                call_op(0x1000),
                op(
                    0x1002,
                    PcodeOpcode::Copy,
                    Some(reg(low.offset, pointer_size)),
                    vec![cst(0, pointer_size)],
                ),
                op(
                    0x1004,
                    PcodeOpcode::IntAdd,
                    Some(reg(0x80, pointer_size)),
                    vec![high, cst(1, pointer_size)],
                ),
                op(
                    0x1008,
                    PcodeOpcode::Return,
                    None,
                    vec![cst(0, pointer_size)],
                ),
            ]);
            carriers[pair].possible = true;
            assert_eq!(
                call_result_use_in_caller_pcode(
                    &pcode,
                    &namer,
                    0x1000,
                    &carriers,
                    &by_abi,
                    &Default::default()
                ),
                CallResultUse::Observed,
                "{convention:?}"
            );
            // A callee that never writes it leaves the caller's own value.
            carriers[pair].possible = false;
            assert_eq!(
                call_result_use_in_caller_pcode(
                    &pcode,
                    &namer,
                    0x1000,
                    &carriers,
                    &by_abi,
                    &Default::default()
                ),
                CallResultUse::Unobserved,
                "{convention:?}"
            );
        }
    }

    #[test]
    fn sysv_al_zero_before_variadic_call_ignores_live_float_carrier() {
        let namer = namer();
        let mut carriers = sysv(true);
        for c in &mut carriers {
            c.possible = true;
        }
        let make_block = |al_val: Option<i64>| {
            let mut ops = vec![call_op(0x1000)];
            // Overwrite RAX and RDX before the second call.
            if let Some(al) = al_val {
                ops.push(op(
                    0x1004,
                    PcodeOpcode::Copy,
                    Some(reg(0x00, 4)),
                    vec![cst(al, 4)],
                ));
                ops.push(op(
                    0x1004,
                    PcodeOpcode::IntZExt,
                    Some(reg(0x00, 8)),
                    vec![reg(0x00, 4)],
                ));
            } else {
                ops.push(op(
                    0x1004,
                    PcodeOpcode::Copy,
                    Some(reg(0x00, 8)),
                    vec![reg(0x20, 8)],
                ));
            }
            ops.push(op(
                0x1008,
                PcodeOpcode::Copy,
                Some(reg(0x10, 8)),
                vec![cst(0, 8)],
            ));
            ops.push(call_op(0x1010));
            ops.push(op(0x1015, PcodeOpcode::Return, None, vec![cst(0, 8)]));
            one_block(ops)
        };
        let by_abi = |_: &PcodeOp| every_byte(&carriers);
        let al_zero = |block: &PcodeBasicBlock, idx: usize, _: &PcodeOp| {
            sysv_al_is_zero_before_call(block, idx, &namer)
        };

        assert!({
            let b = make_block(Some(0));
            sysv_al_is_zero_before_call(&b.blocks[0], b.blocks[0].ops.len() - 2, &namer)
        });
        assert!(!{
            let b = make_block(Some(1));
            sysv_al_is_zero_before_call(&b.blocks[0], b.blocks[0].ops.len() - 2, &namer)
        });
        assert!(!{
            let b = make_block(None);
            sysv_al_is_zero_before_call(&b.blocks[0], b.blocks[0].ops.len() - 2, &namer)
        });

        let userop_classes = UseropClasses::default();
        assert_eq!(
            call_result_use_in_caller_pcode_with(
                &make_block(Some(0)),
                &namer,
                0x1000,
                &carriers,
                &by_abi,
                &userop_classes,
                &al_zero,
            ),
            CallResultUse::Unobserved
        );
        assert_eq!(
            call_result_use_in_caller_pcode_with(
                &make_block(Some(1)),
                &namer,
                0x1000,
                &carriers,
                &by_abi,
                &userop_classes,
                &al_zero,
            ),
            CallResultUse::Observed
        );
    }
}

fn kills_last_carrier(
    op: &PcodeOp,
    namer: &RegisterNamer,
    carriers: &[Carrier],
    live: &mut [u32],
) -> bool {
    let Some(output) = op.output.as_ref() else {
        return false;
    };
    let mut wrote_carrier = false;
    for (index, mask, exact) in carrier_access(output, namer, carriers) {
        if exact {
            live[index] &= !mask;
            wrote_carrier = true;
        }
    }
    wrote_carrier && live.iter().all(|&bytes| bytes == 0)
}

fn has_live_result(
    carriers: &[Carrier],
    live: &[u32],
    namer: &RegisterNamer,
    arg_only: bool,
    ignore_float_args: bool,
) -> bool {
    carriers.iter().zip(live).any(|(carrier, &bytes)| {
        bytes != 0
            && carrier.possible
            && (carrier.is_arg || !arg_only)
            && !(ignore_float_args
                && (carrier.float
                    || namer.float_param_offsets.iter().any(|&param| {
                        carrier.base <= param && param < carrier.base + u64::from(carrier.width)
                    })))
    })
}

fn caller_blocks(pcode: &PcodeFunction) -> Option<HashMap<u32, &fission_pcode::PcodeBasicBlock>> {
    let mut blocks = HashMap::with_capacity(pcode.blocks.len());
    for block in &pcode.blocks {
        if blocks.insert(block.index, block).is_some() {
            return None;
        }
    }

    for block in &pcode.blocks {
        if block
            .successors
            .iter()
            .any(|successor| !blocks.contains_key(successor))
        {
            return None;
        }
    }

    Some(blocks)
}

fn complete_successors(block: &fission_pcode::PcodeBasicBlock) -> Option<&[u32]> {
    let next_blocks = &block.successors;
    if next_blocks.is_empty() {
        return None;
    }
    // A caller window starts at the call, so a branch back to an
    // earlier caller block leaves it and the CFG builder silently
    // drops that edge. Both outcomes of a conditional branch (and the
    // one target of a jump) must be present, or the path set is
    // incomplete and no proof can rest on it.
    let expected = match block.ops.last().map(|op| op.opcode) {
        Some(PcodeOpcode::CBranch) => Some(2),
        Some(PcodeOpcode::Branch) => Some(1),
        _ => None,
    };
    if expected.is_some_and(|expected| next_blocks.len() != expected) {
        return None;
    }
    Some(next_blocks)
}

fn reads_live_carrier(
    op: &PcodeOp,
    namer: &RegisterNamer,
    carriers: &[Carrier],
    live: &[u32],
) -> bool {
    op.inputs.iter().any(|input| {
        carrier_access(input, namer, carriers)
            .iter()
            .any(|&(index, mask, _)| mask & live[index] != 0)
    })
}

fn scan_caller_block(
    block: &fission_pcode::PcodeBasicBlock,
    start_op: usize,
    live: &mut [u32],
    namer: &RegisterNamer,
    carriers: &[Carrier],
    overwritten: &Overwritten<'_>,
    userop_classes: &UseropClasses,
    no_float_arg_read: &dyn Fn(&fission_pcode::PcodeBasicBlock, usize, &PcodeOp) -> bool,
) -> Option<CallResultUse> {
    let mut op_idx = start_op;

    while op_idx < block.ops.len() {
        let op = &block.ops[op_idx];
        if reads_live_carrier(op, namer, carriers, live) {
            return Some(CallResultUse::Observed);
        }
        // Something may still be in a register the callee left it in.
        if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
            // A later call's raw inputs name only the target: its
            // arguments are implicit. A live carrier that is also an
            // argument register may be read by that call, so the earlier
            // result may be consumed. Under SysV AMD64, a variadic call
            // with proven `%al == 0` consumes no vector argument register.
            let ignore_float = no_float_arg_read(block, op_idx, op);
            if has_live_result(carriers, live, namer, true, ignore_float) {
                return Some(CallResultUse::Observed);
            }
            // The path ends here only if the call writes over whatever
            // may still hold the result; a preserved register stays live
            // past it.
            let written = overwritten(op);
            if carriers
                .iter()
                .zip(live.iter())
                .zip(written)
                .any(|((carrier, &bytes), written)| carrier.possible && bytes & !written != 0)
            {
                return Some(CallResultUse::Unknown);
            }
            return Some(CallResultUse::Unobserved);
        }
        if op.opcode == PcodeOpcode::CallOther && clobbers_call_registers(op, userop_classes) {
            return Some(CallResultUse::Unknown);
        }
        if op.opcode == PcodeOpcode::Return {
            if has_live_result(carriers, live, namer, false, false) {
                return Some(CallResultUse::Forwarded);
            }
            return Some(CallResultUse::Unobserved);
        }
        if matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
            if op_idx + 1 != block.ops.len() {
                return Some(CallResultUse::Unknown);
            }

            break;
        }
        if op.opcode == PcodeOpcode::BranchInd {
            return Some(CallResultUse::Unknown);
        }
        if kills_last_carrier(op, namer, carriers, live) {
            return Some(CallResultUse::Unobserved);
        }
        op_idx += 1;
    }
    None
}
