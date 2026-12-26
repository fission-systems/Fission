//! Jump-table targets for static facts and cross-references.
//!
//! The lifter already infers where a table-driven `switch` goes while it
//! decodes a function (`DecodedPcodeFunction::inferred_indirect_edges`); until
//! now only the decompiler saw the result. This pass collects it, so the
//! dispatch instruction has outgoing edges and every case has an incoming one.
//!
//! It deliberately reads no [`super::control_flow_facts`]: those facts are an
//! input of decoding (and are built under a `OnceLock`), so a decode that
//! needed them would recurse. The memory context is built from the loader
//! alone -- section bases and the read-only windows the table reader consults.
//! Design: `docs/audits/2026-12-16-jump-table-facts-design.md`.
//!
//! [`resolve_function_dispatches`] is the same pass over one function, for
//! callers that also ask which of its unresolved jumps may be tail calls.

mod indexed_load;

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::ops::Range;
use std::sync::{Arc, Mutex, OnceLock};

use fission_cspec::RegisterNamer;
use fission_loader::loader::LoadedBinary;
use fission_pcode_ir::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode};
use fission_sleigh::runtime::{
    DecodeContract, DecodeMemoryContext, DecodeStopReason, DecodedPcodeFunction,
    InstructionRecords, InstructionReuse, RuntimeSleighFrontend, confirm_cfg_dependent_dispatches,
    resolve_indirect_branch_dispatches,
};
use fission_util::lru::LruCache;

use super::control_flow_facts::{readonly_windows_for, relative_address_bases};
use super::noreturn::no_return_scan_max_bytes_indexed;
use super::noreturn::scoped_decode::collect_scoped;

/// Per-function instruction budget. A switch-heavy function is far larger than
/// the structural no-return check needs; still bounded, and a function that
/// exhausts it is reported as omitted rather than guessed at.
const INSTRUCTION_LIMIT: usize = 16_384;
/// Window for a function with no known size, up to the next function entry.
const UNSIZED_WINDOW: usize = 0x10000;
const CACHE_CAPACITY: usize = 8;

/// Dispatching instruction -> sorted, deduplicated case targets.
pub type JumpTableEdges = BTreeMap<u64, Vec<u64>>;

/// What the pass looked at, for coverage reporting.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JumpTableScan {
    pub edges: JumpTableEdges,
    /// Distinct non-import function entries considered.
    pub candidate_functions: usize,
    /// Functions whose bytes were unavailable or whose decode failed.
    pub omitted_functions: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    binary_hash: String,
    functions_digest: u64,
}

struct Cached {
    storage: fission_loader::loader::LoadedBinaryStorageToken,
    scan: Arc<JumpTableScan>,
}

static CACHE: OnceLock<Mutex<LruCache<CacheKey, Cached>>> = OnceLock::new();

fn cache_key(binary: &LoadedBinary) -> CacheKey {
    use std::hash::{Hash, Hasher};
    let mut hasher = rustc_hash::FxHasher::default();
    binary.functions.len().hash(&mut hasher);
    for f in &binary.functions {
        f.address.hash(&mut hasher);
        f.size.hash(&mut hasher);
        f.is_import.hash(&mut hasher);
    }
    CacheKey {
        binary_hash: binary.hash.clone(),
        functions_digest: hasher.finish(),
    }
}

/// Jump-table dispatch edges of every discovered function, cached per
/// `(binary.hash, function list)` and validated against storage.
pub fn jump_table_scan_for(binary: &LoadedBinary) -> Arc<JumpTableScan> {
    scan_for(binary, false).0
}

/// [`jump_table_scan_for`], and the instructions the scan lifted when this
/// call is the one that ran it. A sweep of the same image made right after
/// takes them instead of decoding the functions' bytes again; a scan that was
/// already cached has none to give.
pub(in crate::analysis) fn jump_table_scan_recording(
    binary: &LoadedBinary,
) -> (Arc<JumpTableScan>, Option<InstructionReuse>) {
    scan_for(binary, true)
}

fn scan_for(binary: &LoadedBinary, record: bool) -> (Arc<JumpTableScan>, Option<InstructionReuse>) {
    let key = cache_key(binary);
    let cache = CACHE.get_or_init(|| {
        Mutex::new(LruCache::new(
            NonZeroUsize::new(CACHE_CAPACITY).expect("non-zero cache capacity"),
        ))
    });
    if let Ok(mut guard) = cache.lock()
        && let Some(hit) = guard.get(&key)
        && hit.storage.matches(binary)
    {
        return (hit.scan.clone(), None);
    }
    let (scan, lifted) = compute(binary, record);
    let scan = Arc::new(scan);
    if let Ok(mut guard) = cache.lock() {
        guard.put(
            key,
            Cached {
                storage: binary.storage_token(),
                scan: scan.clone(),
            },
        );
    }
    (scan, lifted)
}

/// Convenience: just the edges.
pub fn jump_table_edges_for(binary: &LoadedBinary) -> JumpTableEdges {
    jump_table_scan_for(binary).edges.clone()
}

/// Case targets of every dispatch whose instruction lies in `[start, end)`.
pub fn targets_in_range(edges: &JumpTableEdges, start: u64, end: u64) -> Vec<u64> {
    let mut out: Vec<u64> = edges
        .range(start..end)
        .flat_map(|(_, targets)| targets.iter().copied())
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The scan; with `record`, also the instructions its lifts decoded, in
/// function order. The scan does not depend on whether they are kept.
fn compute(binary: &LoadedBinary, record: bool) -> (JumpTableScan, Option<InstructionReuse>) {
    let entries = super::distinct_code_entries(binary);
    let mut scan = JumpTableScan {
        candidate_functions: entries.len(),
        ..Default::default()
    };
    let Some(load_spec) = binary.load_spec() else {
        scan.omitted_functions = entries.len();
        return (scan, None);
    };
    let Ok(frontend) = RuntimeSleighFrontend::new_for_load_spec(load_spec) else {
        scan.omitted_functions = entries.len();
        return (scan, None);
    };
    let windows = readonly_windows_for(binary);
    let mut sorted_func_addrs: Vec<u64> = binary.functions.iter().map(|f| f.address).collect();
    sorted_func_addrs.sort_unstable();
    sorted_func_addrs.dedup();

    let decode = |slot: usize| -> Option<(Vec<(u64, Vec<u64>)>, Vec<InstructionRecords>)> {
        let f = &binary.functions[entries[slot]];
        let decode_address = frontend.normalize_low_bit_code_address(f.address).address;
        let max_bytes = no_return_scan_max_bytes_indexed(
            binary,
            &sorted_func_addrs,
            decode_address,
            UNSIZED_WINDOW,
        );
        // Every round's lift: a later one decodes the cases the earlier ones
        // could not reach yet.
        let mut lifted: Vec<InstructionRecords> = Vec::new();
        let resolution = resolve(
            binary,
            &frontend,
            &windows,
            f.address,
            max_bytes,
            record.then_some(&mut lifted),
        )?;
        Some((resolution.edges.into_iter().collect(), lifted))
    };
    let workers = rayon::current_num_threads();
    let rows: Vec<Option<(Vec<(u64, Vec<u64>)>, Vec<InstructionRecords>)>> = if workers > 1 {
        // `collect_scoped` drops `None` rows, so wrap to keep the count.
        collect_scoped(entries.len(), workers, |i| Some(decode(i)))
    } else {
        (0..entries.len())
            .map(|i| Some(decode(i)))
            .flatten()
            .collect()
    };
    scan.omitted_functions = rows.iter().filter(|r| r.is_none()).count();
    let mut lifted: Vec<InstructionRecords> = Vec::new();
    for (edges, records) in rows.into_iter().flatten() {
        scan.edges.extend(edges);
        lifted.extend(records);
    }
    let reuse = record.then(|| {
        let mut reuse = InstructionReuse::new(&frontend);
        reuse.absorb(lifted);
        reuse
    });
    (scan, reuse)
}

/// What the dispatch resolver says about one function's indirect jumps.
#[derive(Debug, Clone, Default)]
pub(crate) struct FunctionDispatches {
    /// Indirect-jump site -> resolved targets.
    pub targets: BTreeMap<u64, Vec<u64>>,
    /// Sites whose target comes from an indexed load: table dispatches, whether
    /// or not their tables were read.
    pub table_like: BTreeSet<u64>,
    /// The sites the lift reached. The other sets say nothing of any other.
    pub sites: BTreeSet<u64>,
    /// Sites whose target is loaded from a stack or frame slot, where the
    /// function may have put one of its own labels.
    pub frame_slot: BTreeSet<u64>,
}

impl FunctionDispatches {
    /// Whether the jump at `site` may be taken for a tail call: it is known to
    /// be no table dispatch, and its target comes from no stack slot.
    pub(crate) fn is_tail_call(&self, site: u64) -> bool {
        self.sites.contains(&site)
            && !self.table_like.contains(&site)
            && !self.frame_slot.contains(&site)
    }
}

/// The dispatches of the function at `entry_address`, lifted from at most
/// `max_bytes`. `registers` names the image's stack and frame registers. `None`
/// when the function does not lift.
pub(crate) fn resolve_function_dispatches(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    registers: &RegisterNamer,
    entry_address: u64,
    max_bytes: usize,
) -> Option<FunctionDispatches> {
    let windows = readonly_windows_for(binary);
    let resolution = resolve(binary, frontend, &windows, entry_address, max_bytes, None)?;
    // A lift cut short by its budget has not seen all that leads to the sites
    // it did reach.
    let sites = if resolution.decoded.stop_reason == DecodeStopReason::InstructionLimit {
        Default::default()
    } else {
        indexed_load::classify(&resolution.decoded.function, &resolution.edges, registers)
    };
    Some(FunctionDispatches {
        targets: resolution.edges,
        table_like: sites.table_like,
        sites: sites.reached,
        frame_slot: sites.frame_slot,
    })
}

/// A table dispatch read by [`read_dispatch_alone`].
pub(crate) struct DispatchAlone {
    pub targets: Vec<u64>,
    /// Whether they rest on more than the jump's own block.
    pub beyond_its_block: bool,
    /// The code it was read from.
    pub ops: Vec<PcodeOp>,
}

/// The targets of the table dispatch at `jump`, which ends `block`, read from
/// that block and from `guard`, the only one that leads to it. Nothing is known
/// where the first of the two starts. The function is the one at
/// `entry_address`, of at most `max_bytes`. `None` when the table is not read
/// so, or lies in the code: where one of those ends depends on what else is.
pub(crate) fn read_dispatch_alone(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    entry_address: u64,
    max_bytes: usize,
    guard: Option<Range<u64>>,
    block: Range<u64>,
    jump: u64,
) -> Option<DispatchAlone> {
    let address_state = frontend.normalize_low_bit_code_address(entry_address);
    let context_override = super::decode_context_for_address(
        binary,
        frontend,
        entry_address,
        address_state.context_override,
    );
    let lift = |code: Range<u64>| {
        let size = usize::try_from(code.end.checked_sub(code.start)?).ok()?;
        frontend
            .lift_raw_pcode_function_with_context_and_memory_context(
                binary.view_bytes(code.start, size)?.get(..size)?,
                code.start,
                DecodeContract::decomp_function(INSTRUCTION_LIMIT),
                &DecodeMemoryContext::default(),
                context_override,
            )
            .ok()
            .map(|decoded| decoded.function)
    };
    let function = match guard {
        None => lift(block)?,
        Some(guard) if guard.end == block.start => lift(guard.start..block.end)?,
        Some(guard) => {
            let elsewhere = guard.end;
            branched_apart(lift(guard)?, elsewhere, lift(block)?)
        }
    };
    let memory_context = DecodeMemoryContext {
        readonly_windows: readonly_windows_for(binary),
        ..Default::default()
    };
    let mut dispatch = resolve_indirect_branch_dispatches(
        &function,
        address_state.address,
        binary.view_bytes(address_state.address, max_bytes)?,
        &memory_context,
        binary.is_little_endian(),
    )
    .remove(&jump)?;
    dispatch.targets.sort_unstable();
    dispatch.targets.dedup();
    let ops: Vec<PcodeOp> = function
        .blocks
        .into_iter()
        .flat_map(|block| block.ops)
        .collect();
    let in_code = |target: &u64| ops.iter().any(|op| op.address == *target);
    if dispatch.targets.iter().all(in_code) {
        return None;
    }
    Some(DispatchAlone {
        targets: dispatch.targets,
        beyond_its_block: dispatch.depends_on_cfg,
        ops,
    })
}

/// `from` and the code `to` it branches to as one function. Where `from` goes
/// otherwise, `elsewhere`, is a block that only returns, so that falling through
/// does not lead to `to`.
fn branched_apart(mut from: PcodeFunction, elsewhere: u64, mut to: PcodeFunction) -> PcodeFunction {
    let ops = |function: &PcodeFunction| -> usize {
        function.blocks.iter().map(|block| block.ops.len()).sum()
    };
    let (first_seq, first_index) = (ops(&from) as u32, from.blocks.len() as u32);
    from.blocks.push(PcodeBasicBlock {
        index: first_index,
        start_address: elsewhere,
        successors: Vec::new(),
        ops: vec![PcodeOp {
            seq_num: first_seq,
            opcode: PcodeOpcode::Return,
            address: elsewhere,
            output: None,
            inputs: Vec::new(),
            asm_mnemonic: None,
        }],
    });
    for block in &mut to.blocks {
        block.index += first_index + 1;
        for successor in &mut block.successors {
            *successor += first_index + 1;
        }
        for op in &mut block.ops {
            op.seq_num += first_seq + 1;
        }
    }
    from.blocks.append(&mut to.blocks);
    from
}

/// One function lifted until its tables add nothing.
struct Resolution {
    /// The last lift that succeeded.
    decoded: DecodedPcodeFunction,
    /// Dispatching instruction -> sorted, deduplicated targets.
    edges: BTreeMap<u64, Vec<u64>>,
}

/// Lift the function at `entry_address` and read its tables. `records` takes
/// the instructions each lift decoded.
fn resolve(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    windows: &[(u64, Arc<[u8]>)],
    entry_address: u64,
    max_bytes: usize,
    mut records: Option<&mut Vec<InstructionRecords>>,
) -> Option<Resolution> {
    let little_endian = binary.is_little_endian();
    let address_state = frontend.normalize_low_bit_code_address(entry_address);
    let decode_address = address_state.address;
    let context_override = super::decode_context_for_address(
        binary,
        frontend,
        entry_address,
        address_state.context_override,
    );
    let bytes = binary.view_bytes(decode_address, max_bytes)?;
    let mut memory_context = DecodeMemoryContext {
        relative_address_bases: relative_address_bases(binary, decode_address),
        readonly_windows: windows.to_vec(),
        ..Default::default()
    };
    let mut lift = |memory_context: &DecodeMemoryContext| {
        let contract = DecodeContract::decomp_function(INSTRUCTION_LIMIT);
        if let Some(records) = records.as_deref_mut() {
            frontend
                .lift_raw_pcode_function_recording(
                    bytes,
                    decode_address,
                    contract,
                    memory_context,
                    context_override,
                )
                .map(|(decoded, lifted)| {
                    records.push(lifted);
                    decoded
                })
        } else {
            frontend.lift_raw_pcode_function_with_context_and_memory_context(
                bytes,
                decode_address,
                contract,
                memory_context,
                context_override,
            )
        }
    };
    let mut result = lift(&memory_context).ok()?;
    // Whether `result` decodes every target found so far.
    let mut decodes_every_target = true;
    // The decompiler's decode/analyse fixed point, for the same reason: a
    // computed jump's cases are not reachable until its table is read, and
    // a table inside a case is not visible until the outer one is wired.
    // Each round only adds decode entries and a round that adds none ends
    // the loop, so the bound is a guard, not the usual exit.
    const MAX_ROUNDS: usize = 8;
    let mut edges: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut cfg_dependent: BTreeSet<u64> = Default::default();
    for _ in 0..MAX_ROUNDS {
        let dispatches = resolve_indirect_branch_dispatches(
            &result.function,
            decode_address,
            bytes,
            &memory_context,
            little_endian,
        );
        cfg_dependent.extend(
            dispatches
                .iter()
                .filter(|(_, d)| d.depends_on_cfg)
                .map(|(site, _)| *site),
        );
        let fresh: BTreeSet<u64> = dispatches
            .values()
            .flat_map(|d| d.targets.iter().copied())
            .filter(|t| !memory_context.additional_decode_entries.contains(t))
            .collect();
        for (site, dispatch) in dispatches {
            edges.entry(site).or_default().extend(dispatch.targets);
        }
        if fresh.is_empty() {
            break;
        }
        memory_context.additional_decode_entries.extend(fresh);
        match lift(&memory_context) {
            Ok(next) => result = next,
            Err(_) => {
                decodes_every_target = false;
                break;
            }
        }
    }
    // Facts that came from outside the dispatch block held for a CFG that
    // was still missing edges; drop the ones the complete CFG disagrees
    // with, and all of them when a round failed and there is none.
    if !cfg_dependent.is_empty() {
        confirm_cfg_dependent_dispatches(
            decodes_every_target.then_some(&result.function),
            &mut edges,
            &cfg_dependent,
            decode_address,
            bytes,
            &memory_context,
            little_endian,
        );
    }
    edges.retain(|_, targets| !targets.is_empty());
    for targets in edges.values_mut() {
        targets.sort_unstable();
        targets.dedup();
    }
    Some(Resolution {
        decoded: result,
        edges,
    })
}
