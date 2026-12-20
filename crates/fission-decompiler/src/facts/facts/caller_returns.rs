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
//! function. Unknown paths, indirect branches, address-taken functions,
//! exports, and decode gaps fail closed.

use super::cached_preview_render_options_and_namer;
use crate::pipeline::rust_sleigh::decode_rust_sleigh_pcode_with_completion;
use crate::{PcodeFunction, PcodeOpcode, RegisterNamer, Varnode};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::{XrefDatabase, XrefType, resolve_enclosing_function};
use fission_util::lru::LruCache;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::num::NonZeroUsize;
use std::sync::{Arc, LazyLock, Mutex};

const XREF_CACHE_CAPACITY: usize = 8;
const CALLER_PCODE_CACHE_CAPACITY: usize = 4096;
const RETURN_HINT_CACHE_CAPACITY: usize = 4096;
const CALLER_WINDOW_MAX_BYTES: usize = 0x4000;
const CALLER_WINDOW_INSTRUCTION_LIMIT: usize = 512;

static XREF_CACHE: LazyLock<Mutex<LruCache<String, (Arc<XrefDatabase>, bool)>>> =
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

static RETURN_HINT_CACHE: LazyLock<Mutex<LruCache<(String, u64), bool>>> = LazyLock::new(|| {
    Mutex::new(LruCache::new(
        NonZeroUsize::new(RETURN_HINT_CACHE_CAPACITY).expect("non-zero return hint cache capacity"),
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

fn build_xrefs(binary: &LoadedBinary) -> (Arc<XrefDatabase>, bool) {
    let (db, coverage) = XrefDatabase::build_from_binary_with_coverage(binary);
    // Missing any executable or pointer-data scan unit means a hidden
    // reference (in particular an address-taken function pointer) could be
    // absent from the database; fail closed instead of treating the xrefs as
    // the complete reference set.
    let complete = coverage.omissions.is_empty()
        && coverage.undecoded_ranges == 0
        && coverage.omitted_units == 0;
    (Arc::new(db), complete)
}

fn xrefs_for_binary(binary: &LoadedBinary) -> Option<Arc<XrefDatabase>> {
    let Some(key) = binary_cache_key(binary) else {
        let (db, complete) = build_xrefs(binary);
        return complete.then_some(db);
    };
    // Hold the lock across the build. Decompiling one binary runs many worker
    // threads; releasing the lock to build makes every first worker build the
    // same whole-binary xref database and keeps only the last copy.
    let Ok(mut cache) = XREF_CACHE.lock() else {
        let (db, complete) = build_xrefs(binary);
        return complete.then_some(db);
    };
    if let Some((hit, complete)) = cache.get(&key).cloned() {
        return complete.then_some(hit);
    }
    let built = build_xrefs(binary);
    cache.put(key, built.clone());
    built.1.then_some(built.0)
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

/// Which ABI return-carrier classes the function at `function_addr` can
/// produce. Integer returns are always possible (an untouched first argument
/// is a valid integer/pointer return). A floating-point return carrier is
/// considered possible when the decoded body touches it or makes a call that
/// could forward a callee's floating result. An incomplete decode keeps both
/// carriers live conservatively.
fn function_return_carrier_mask(
    binary: &LoadedBinary,
    function_addr: u64,
    namer: &RegisterNamer,
) -> (bool, bool) {
    let primary = !namer.primary_return_registers().is_empty();
    let float_available = !namer.float_return_registers().is_empty();
    if !float_available {
        return (primary, false);
    }
    let Some(decoded) = super::decode_direct_callee_cached(
        binary,
        function_addr,
        &format!("sub_{function_addr:x}"),
    ) else {
        return (primary, true);
    };
    if !(decoded.complete_decode || decoded.lifted_every_path) || decoded.pcode.blocks.is_empty() {
        return (primary, true);
    }
    let float_possible = decoded.pcode.blocks.iter().any(|block| {
        block.ops.iter().any(|op| {
            matches!(
                op.opcode,
                PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
            ) || op
                .inputs
                .iter()
                .chain(op.output.iter())
                .any(|vn| return_carrier_kinds(vn, namer).1)
        })
    });
    (primary, float_possible)
}

/// Where the integer and floating return carriers sit in REGISTER space, and
/// whether each is also an argument register of the same ABI (AArch64 and ARM
/// return in the register that carries the first argument, SysV AMD64 returns
/// a float in the register that carries the first float argument). A call that
/// follows an unread result then reads the live carrier as an argument.
struct CarrierLayout {
    int_base: u64,
    int_width: u32,
    int_is_arg: bool,
    float_base: u64,
    float_width: u32,
    float_is_arg: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CarrierClass {
    Int,
    Float,
}

fn carrier_layout(namer: &RegisterNamer) -> CarrierLayout {
    let int = namer.primary_return_registers().into_iter().next();
    let float = namer.float_return_registers().into_iter().next();
    let int_base = int.as_ref().map_or(0, |vn| vn.offset);
    let float_base = float.as_ref().map_or(0, |vn| vn.offset);
    CarrierLayout {
        int_base,
        int_width: int.map_or(0, |vn| vn.size.min(32)),
        int_is_arg: namer.int_param_offsets.contains(&int_base),
        float_base,
        float_width: float.map_or(0, |vn| vn.size.min(32)),
        float_is_arg: namer.float_param_offsets.contains(&float_base),
    }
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

/// The carrier class `vn` belongs to and the carrier bytes it covers, plus
/// whether that byte range is exact. A varnode the register model calls a
/// carrier but that does not sit inside the carrier's byte range covers the
/// whole carrier for a read and no byte for a write.
fn carrier_access(
    vn: &Varnode,
    namer: &RegisterNamer,
    layout: &CarrierLayout,
) -> Option<(CarrierClass, u32, bool)> {
    let (is_int, is_float) = return_carrier_kinds(vn, namer);
    let (class, base, width) = if is_float {
        (CarrierClass::Float, layout.float_base, layout.float_width)
    } else if is_int {
        (CarrierClass::Int, layout.int_base, layout.int_width)
    } else {
        return None;
    };
    let size = vn.size.min(32);
    let offset_in_carrier = vn
        .offset
        .checked_sub(base)
        .and_then(|delta| u32::try_from(delta).ok())
        .filter(|&lo| lo < width);
    let Some(lo) = offset_in_carrier else {
        // The register model calls this a carrier but its address is outside
        // the carrier's byte range (a legacy alias): read it as the whole
        // carrier, and never let a write to it kill any byte.
        return Some((class, full_mask(width), false));
    };
    Some((
        class,
        byte_mask(lo, lo.saturating_add(size).min(width)),
        true,
    ))
}

fn call_result_use_in_caller_pcode(
    pcode: &PcodeFunction,
    namer: &RegisterNamer,
    call_site: u64,
    carrier_mask: (bool, bool),
) -> CallResultUse {
    let mut found = None;
    for block in &pcode.blocks {
        for (op_idx, op) in block.ops.iter().enumerate() {
            if op.opcode == PcodeOpcode::Call && op.address == call_site {
                if found.is_some() {
                    return CallResultUse::Unknown;
                }
                found = Some((block.index, op_idx));
            }
        }
    }
    let Some((block_id, op_idx)) = found else {
        return CallResultUse::Unknown;
    };

    let (initial_int_live, float_forward_possible) = carrier_mask;
    if !initial_int_live && !float_forward_possible {
        return CallResultUse::Unknown;
    }
    let layout = carrier_layout(namer);
    // A caller reading the floating return carrier after a call is observing
    // the call result even when the callee body did not reveal a floating
    // return (for example an optimized identity forwarding its entry value).
    // Reads are tracked for every available float carrier; only reaching a
    // return with an untouched float carrier depends on the callee mask.
    //
    // Liveness is per carrier byte: a write kills only the bytes it covers, so
    // `call f; mov al, 0; use rax` still reads the upper bytes `f` returned.
    let initial_int = if initial_int_live {
        full_mask(layout.int_width)
    } else {
        0
    };
    let initial_float = full_mask(layout.float_width);

    let mut blocks = HashMap::with_capacity(pcode.blocks.len());
    for block in &pcode.blocks {
        if blocks.insert(block.index, block).is_some() {
            return CallResultUse::Unknown;
        }
    }
    let mut successors = HashMap::with_capacity(pcode.blocks.len());
    for block in &pcode.blocks {
        if block
            .successors
            .iter()
            .any(|successor| !blocks.contains_key(successor))
        {
            return CallResultUse::Unknown;
        }
        successors.insert(block.index, block.successors.clone());
    }

    let mut work = vec![(block_id, op_idx + 1, initial_int, initial_float)];
    let mut visited = HashSet::new();
    let mut saw_forwarded = false;
    while let Some((block_id, start_op, mut int_live, mut float_live)) = work.pop() {
        if !visited.insert((block_id, start_op, int_live, float_live)) {
            // This exact block/offset/liveness state was already explored;
            // its successors are queued, so skipping a diamond or loop re-entry
            // cannot hide an observation or forwarding path.
            continue;
        }
        let Some(block) = blocks.get(&block_id) else {
            return CallResultUse::Unknown;
        };
        let mut op_idx = start_op;
        let mut path_ended = false;
        let mut follow_successors = false;
        while op_idx < block.ops.len() {
            let op = &block.ops[op_idx];
            let reads_live_carrier = op.inputs.iter().any(|input| {
                carrier_access(input, namer, &layout).is_some_and(|(class, mask, _)| match class {
                    CarrierClass::Int => mask & int_live != 0,
                    CarrierClass::Float => mask & float_live != 0,
                })
            });
            if reads_live_carrier {
                return CallResultUse::Observed;
            }
            if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                // A later call clobbers every return carrier, but its raw
                // inputs name only the target: its arguments are implicit. A
                // live carrier that is also an argument register may be read
                // by that call, so the earlier result may be consumed.
                let may_read_int = int_live != 0 && layout.int_is_arg;
                let may_read_float =
                    float_live != 0 && float_forward_possible && layout.float_is_arg;
                if may_read_int || may_read_float {
                    return CallResultUse::Observed;
                }
                path_ended = true;
                break;
            }
            if op.opcode == PcodeOpcode::CallOther {
                return CallResultUse::Unknown;
            }
            if op.opcode == PcodeOpcode::Return {
                if int_live != 0 || (float_live != 0 && float_forward_possible) {
                    saw_forwarded = true;
                }
                path_ended = true;
                break;
            }
            if matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
                if op_idx + 1 != block.ops.len() {
                    return CallResultUse::Unknown;
                }
                follow_successors = true;
                break;
            }
            if op.opcode == PcodeOpcode::BranchInd {
                return CallResultUse::Unknown;
            }
            if let Some((class, mask, exact)) = op
                .output
                .as_ref()
                .and_then(|output| carrier_access(output, namer, &layout))
                && exact
            {
                match class {
                    CarrierClass::Int => int_live &= !mask,
                    CarrierClass::Float => float_live &= !mask,
                }
                if int_live == 0 && float_live == 0 {
                    path_ended = true;
                    break;
                }
            }
            op_idx += 1;
        }
        if path_ended {
            continue;
        }
        if !follow_successors && op_idx >= block.ops.len() {
            follow_successors = true;
        }
        if follow_successors {
            let Some(next_blocks) = successors.get(&block_id) else {
                return CallResultUse::Unknown;
            };
            if next_blocks.is_empty() {
                return CallResultUse::Unknown;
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
                return CallResultUse::Unknown;
            }
            for &successor in next_blocks {
                work.push((successor, 0, int_live, float_live));
            }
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
}

impl CallerReturnResolver<'_> {
    fn function_unobserved_by_callers(&self, target: u64, visiting: &mut HashSet<u64>) -> bool {
        if !visiting.insert(target) {
            return false;
        }
        let result = self.compute_target(target, visiting);
        visiting.remove(&target);
        result
    }

    fn compute_target(&self, target: u64, visiting: &mut HashSet<u64>) -> bool {
        let Some(function) = self.binary.function_at_exact(target) else {
            return false;
        };
        if function.is_import || function.is_export || function.is_thunk_like {
            return false;
        }
        let Some(xrefs) = xrefs_for_binary(self.binary) else {
            return false;
        };
        let refs = xrefs.get_refs_to(target);
        if refs.is_empty() {
            return false;
        }
        let mut call_sites = BTreeSet::new();
        for xref in refs {
            if xref.xref_type != XrefType::Call {
                return false;
            }
            call_sites.insert(xref.from_addr);
        }
        if call_sites.is_empty() {
            return false;
        }
        let carrier_mask = function_return_carrier_mask(self.binary, target, self.namer);
        for call_site in call_sites {
            let Some((caller_addr, pcode)) = caller_window_pcode(self.binary, call_site) else {
                return false;
            };
            let use_kind =
                call_result_use_in_caller_pcode(&pcode, self.namer, call_site, carrier_mask);
            match use_kind {
                CallResultUse::Unobserved => {}
                CallResultUse::Observed | CallResultUse::Unknown => return false,
                CallResultUse::Forwarded => {
                    if !self.function_unobserved_by_callers(caller_addr, visiting) {
                        return false;
                    }
                }
            }
        }
        true
    }
}

/// Whether every direct caller of an internal function at `target` can be
/// decoded from its call site and proven not to observe the call result,
/// recursively through wrappers that only forward the result to their own
/// callers.
pub(super) fn internal_function_result_unobserved(binary: &LoadedBinary, target: u64) -> bool {
    let cache_key = binary_cache_key(binary).map(|key| (key, target));
    if let Some(key) = cache_key.as_ref()
        && let Ok(mut cache) = RETURN_HINT_CACHE.lock()
        && let Some(hit) = cache.get(key).copied()
    {
        return hit;
    }
    let (_, namer) = cached_preview_render_options_and_namer(binary);
    let resolver = CallerReturnResolver {
        binary,
        namer: namer.as_ref(),
    };
    let value = resolver.function_unobserved_by_callers(target, &mut HashSet::new());
    if let Some(key) = cache_key
        && let Ok(mut cache) = RETURN_HINT_CACHE.lock()
    {
        cache.put(key, value);
    }
    value
}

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

    fn namer() -> RegisterNamer {
        let mut options = NirRenderOptions {
            calling_convention: CallingConvention::SystemVAmd64,
            is_64bit: true,
            pointer_size: 8,
            format: "ELF64".into(),
            ..Default::default()
        };
        fission_pcode::midend::cspec::test_maps::apply_preview_cspec(&mut options);
        RegisterNamer::from_options(&options)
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
            call_result_use_in_caller_pcode(&pcode, &namer, 0x1000, (true, false)),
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
            call_result_use_in_caller_pcode(&overwritten, &namer, 0x1000, (true, false)),
            CallResultUse::Unobserved
        );
        let clobbered = one_block(vec![
            call_op(0x1000),
            call_op(0x1005),
            op(0x100a, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ]);
        assert_eq!(
            call_result_use_in_caller_pcode(&clobbered, &namer, 0x1000, (true, false)),
            CallResultUse::Unobserved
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
            call_result_use_in_caller_pcode(&byte_write, &namer, 0x1000, (true, false)),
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
            call_result_use_in_caller_pcode(&zero_extended, &namer, 0x1000, (true, false)),
            CallResultUse::Unobserved
        );
    }

    #[test]
    fn later_call_may_read_a_live_carrier_that_is_an_argument_register() {
        // AArch64 returns in x0, which is also the first argument register:
        // `consume(produce())` is two calls with the value left in x0.
        let mut options = NirRenderOptions {
            calling_convention: CallingConvention::AArch64,
            is_64bit: true,
            pointer_size: 8,
            format: "ELF64".into(),
            ..Default::default()
        };
        fission_pcode::midend::cspec::test_maps::apply_preview_cspec(&mut options);
        let aarch64 = RegisterNamer::from_options(&options);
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
            call_result_use_in_caller_pcode(&two_calls, &aarch64, 0x1000, (true, false)),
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
            call_result_use_in_caller_pcode(&rewritten, &aarch64, 0x1000, (true, false)),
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
            call_result_use_in_caller_pcode(&pcode(vec![1]), &namer, 0x1000, (true, false)),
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
            call_result_use_in_caller_pcode(&pcode, &namer, 0x1000, (true, true)),
            CallResultUse::Observed
        );
        // Direct reads of the float carrier are observed even when the callee
        // body itself did not show a float result (e.g. optimized identity).
        assert_eq!(
            call_result_use_in_caller_pcode(&pcode, &namer, 0x1000, (true, false)),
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
            call_result_use_in_caller_pcode(&pcode, &namer, 0x1000, (true, false)),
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
            call_result_use_in_caller_pcode(&forwarded, &namer, 0x1000, (true, false)),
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
            call_result_use_in_caller_pcode(&pcode, &namer, 0x1000, (true, false)),
            CallResultUse::Observed
        );

        pcode.blocks[0].successors.clear();
        assert_eq!(
            call_result_use_in_caller_pcode(&pcode, &namer, 0x1000, (true, false)),
            CallResultUse::Unknown
        );

        let indirect = one_block(vec![
            call_op(0x1000),
            op(0x1002, PcodeOpcode::BranchInd, None, vec![cst(0, 8)]),
        ]);
        assert_eq!(
            call_result_use_in_caller_pcode(&indirect, &namer, 0x1000, (true, false)),
            CallResultUse::Unknown
        );
        let userop = one_block(vec![
            call_op(0x1000),
            op(0x1002, PcodeOpcode::CallOther, None, vec![cst(1, 4)]),
        ]);
        assert_eq!(
            call_result_use_in_caller_pcode(&userop, &namer, 0x1000, (true, false)),
            CallResultUse::Unknown
        );
    }
}
