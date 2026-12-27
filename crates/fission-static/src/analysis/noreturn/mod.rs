//! Transitive no-return function propagation (Ghidra's `FindNoReturnFunctionsAnalyzer`
//! / `NoReturnFunctionAnalyzer` counterpart).
//!
//! `control_flow_facts` only *consumes* a static by-name no-return list
//! (`fission_core::core::ghidra_no_return`) for call sites whose target is a
//! well-known external (`abort`, `ExitProcess`, ...). It never computes that
//! a *local* function is transitively no-return -- e.g. `static void
//! die(void) { log(...); abort(); }` is obviously no-return itself, but
//! nothing propagates that, so calls to `die()` elsewhere still get a
//! spurious fall-through edge.
//!
//! This module closes that gap with a whole-binary fixpoint: seed the
//! by-name-known set, then repeatedly check each remaining function's own
//! p-code CFG for whether every path is terminated by either an infinite
//! loop or a call/tail-branch to an *already-known* no-return function --
//! newly-found no-return functions can make their own callers provably
//! no-return in the next round, so this iterates rather than running once
//! (same shape kuna's own `noreturn_propagate` fixpoint uses).

pub(crate) mod scoped_decode;

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::sync::{Mutex, OnceLock};

use fission_core::core::ghidra_no_return::{
    binary_format_to_ghidra_format, ghidra_no_return_index,
};
use fission_loader::loader::LoadedBinary;
use fission_pcode_ir::{PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::{
    DecodeContract, DecodeMemoryContext, InstructionRecords, InstructionReuse,
    RuntimeSleighFrontend,
};
use fission_util::lru::LruCache;
use rayon::prelude::*;

use super::control_flow_facts::ghidra_no_return_compiler_key;

/// Deliberately loader-only, *not* `control_flow_facts::function_max_bytes`:
/// that helper (like `decode_memory_context_for`) calls back into
/// `control_flow_facts_for`, which is what calls into this module in the
/// first place (see the wire-up in `control_flow_facts::assemble`) -- using
/// either here would recurse `assemble` -> this module -> `assemble` -> ...
/// for every function, forever. A plain next-function-in-`binary.functions`
/// bound is slightly less precise (no `control_flow_facts`-refined
/// `function_extents`) but is all the structural no-return check needs.
pub(super) fn no_return_scan_max_bytes(
    binary: &LoadedBinary,
    entry_address: u64,
    fallback: usize,
) -> usize {
    let inner = binary.inner();
    if let Some(&idx) = inner.function_addr_index.get(&entry_address) {
        if let Some(info) = inner.functions.get(idx) {
            if info.size > 0 {
                return info.size as usize;
            }
        }
    }
    let mut next = entry_address.saturating_add(fallback as u64);
    for info in &inner.functions {
        if info.address > entry_address && info.address < next {
            next = info.address;
        }
    }
    next.saturating_sub(entry_address).max(1) as usize
}

pub(crate) fn no_return_scan_max_bytes_indexed(
    binary: &LoadedBinary,
    sorted_func_addrs: &[u64],
    entry_address: u64,
    fallback: usize,
) -> usize {
    let inner = binary.inner();
    if let Some(&idx) = inner.function_addr_index.get(&entry_address)
        && let Some(info) = inner.functions.get(idx)
        && info.size > 0
    {
        return info.size as usize;
    }
    let fallback_end = entry_address.saturating_add(fallback as u64);
    let pos = sorted_func_addrs.partition_point(|&addr| addr <= entry_address);
    let next = sorted_func_addrs
        .get(pos)
        .copied()
        .map_or(fallback_end, |addr| addr.min(fallback_end));
    next.saturating_sub(entry_address).max(1) as usize
}

/// Generous per-function instruction budget for the structural CFG check --
/// a decode safety valve, not a tuning knob.
const NORETURN_INSTRUCTION_LIMIT: usize = 4000;

const CACHE_CAPACITY: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct NoReturnCacheKey {
    binary_hash: String,
    functions_digest: u64,
}

struct CachedNoReturn {
    storage: fission_loader::loader::LoadedBinaryStorageToken,
    set: BTreeSet<u64>,
}

static NORETURN_CACHE: OnceLock<Mutex<LruCache<NoReturnCacheKey, CachedNoReturn>>> =
    OnceLock::new();

fn noreturn_cache() -> &'static Mutex<LruCache<NoReturnCacheKey, CachedNoReturn>> {
    NORETURN_CACHE.get_or_init(|| {
        Mutex::new(LruCache::new(
            NonZeroUsize::new(CACHE_CAPACITY).expect("non-zero cache capacity"),
        ))
    })
}

fn noreturn_cache_key(binary: &LoadedBinary) -> NoReturnCacheKey {
    use std::hash::{Hash, Hasher};

    let mut hasher = rustc_hash::FxHasher::default();
    binary.functions.len().hash(&mut hasher);
    for func in &binary.functions {
        func.address.hash(&mut hasher);
        func.size.hash(&mut hasher);
        func.is_import.hash(&mut hasher);
        func.name.hash(&mut hasher);
        func.external_library.hash(&mut hasher);
    }
    NoReturnCacheKey {
        binary_hash: binary.hash.clone(),
        functions_digest: hasher.finish(),
    }
}

/// Return the set of function entry addresses known (by name) or computed
/// (structurally, transitively) to never return, for `binary`.
///
/// Cached per `(binary.hash, functions_digest)` and validated against storage,
/// mirroring `control_flow_facts_for`'s cache.
pub fn no_return_functions_for(binary: &LoadedBinary) -> BTreeSet<u64> {
    no_return_functions_reusing(binary, None)
}

/// `reuse`, when given, also collects the instructions a cold computation
/// lifted, for the control-flow-facts sweep that follows it. A warm cache hit
/// lifts nothing and leaves it empty.
pub(crate) fn no_return_functions_reusing(
    binary: &LoadedBinary,
    reuse: Option<&mut InstructionReuse>,
) -> BTreeSet<u64> {
    no_return_functions_in(fission_core::analysis_cache::active(), binary, reuse)
}

/// Namespace and payload layout of the set kept between processes.
const PERSISTED: (&str, u32) = ("no-return-functions", 2);

/// [`no_return_functions_reusing`] against a given persistent store.
///
/// A set read from the store is a warm hit like one from the in-process
/// cache: nothing is lifted, and `reuse` stays empty.
fn no_return_functions_in(
    store: Option<std::sync::Arc<fission_core::analysis_cache::Store>>,
    binary: &LoadedBinary,
    reuse: Option<&mut InstructionReuse>,
) -> BTreeSet<u64> {
    let key = noreturn_cache_key(binary);
    // Keying on `functions_digest` and validating `LoadedBinaryStorageToken`
    // ensures pre-discovery or pre-patch state cannot shadow post-discovery
    // noreturn sets.
    if let Ok(mut cache) = noreturn_cache().lock()
        && let Some(cached) = cache.get(&key)
        && cached.storage.matches(binary)
    {
        return cached.set.clone();
    }

    let entry = store.and_then(|store| {
        crate::analysis::persisted::slot_in(store, binary, PERSISTED.0, PERSISTED.1)
    });
    let restored = entry.as_ref().and_then(|entry| {
        entry.load(|input| {
            Some(
                crate::analysis::persisted::decode_addresses(input)?
                    .into_iter()
                    .collect::<BTreeSet<u64>>(),
            )
        })
    });
    let set = match restored {
        Some(set) => set,
        None => {
            let set = compute_no_return_functions(binary, reuse);
            if let Some(entry) = &entry {
                entry.store(|out| crate::analysis::persisted::encode_addresses(out, set.iter()));
            }
            set
        }
    };

    if let Ok(mut cache) = noreturn_cache().lock() {
        cache.put(
            key,
            CachedNoReturn {
                storage: binary.storage_token(),
                set: set.clone(),
            },
        );
    }
    set
}

fn compute_no_return_functions(
    binary: &LoadedBinary,
    mut reuse: Option<&mut InstructionReuse>,
) -> BTreeSet<u64> {
    let mut no_return: BTreeSet<u64> = BTreeSet::new();

    let Some(ghidra_format) = binary_format_to_ghidra_format(&binary.format) else {
        return no_return;
    };
    let compiler_key = ghidra_no_return_compiler_key(binary);
    let no_return_idx = ghidra_no_return_index();

    // Seed: any function (including imports) whose own resolved name/library
    // is already known no-return.
    for f in &binary.functions {
        if f.name.trim().is_empty() {
            continue;
        }
        if no_return_idx.is_no_return(
            ghidra_format,
            compiler_key,
            f.external_library.as_deref(),
            &f.name,
        ) {
            no_return.insert(f.address);
        }
    }

    let Some(load_spec) = binary.load_spec() else {
        return no_return;
    };
    let Ok(frontend) = RuntimeSleighFrontend::new_for_load_spec(load_spec) else {
        return no_return;
    };

    // Control-flow facts can initialize under a OnceLock. A Rayon wait
    // there could steal another caller waiting on the same slot. Use the
    // bounded scoped queue:
    // its workers decode immutable inputs and its joins cannot steal jobs.
    // Records only from a frontend that decodes as the sweep's does.
    reuse = reuse.filter(|reuse| reuse.serves(&frontend));
    let record = reuse.is_some();
    let mut sorted_func_addrs: Vec<u64> = binary.functions.iter().map(|f| f.address).collect();
    sorted_func_addrs.sort_unstable();
    sorted_func_addrs.dedup();
    let entries = crate::analysis::distinct_code_entries(binary);
    let decode = |slot: usize| {
        let f = &binary.functions[entries[slot]];
        let address_state = frontend.normalize_low_bit_code_address(f.address);
        let decode_address = address_state.address;
        let context_override = crate::analysis::decode_context_for_address(
            binary,
            &frontend,
            f.address,
            address_state.context_override,
        );
        let max_bytes =
            no_return_scan_max_bytes_indexed(binary, &sorted_func_addrs, decode_address, 4096);
        let bytes = binary.view_bytes(decode_address, max_bytes)?;
        let memory_context = DecodeMemoryContext::default();
        let contract = DecodeContract::decomp_function(NORETURN_INSTRUCTION_LIMIT);
        let (decoded, records) = if record {
            frontend
                .lift_raw_pcode_function_recording(
                    bytes,
                    decode_address,
                    contract,
                    &memory_context,
                    context_override,
                )
                .ok()?
        } else {
            let decoded = frontend
                .lift_raw_pcode_function_with_context_and_memory_context(
                    bytes,
                    decode_address,
                    contract,
                    &memory_context,
                    context_override,
                )
                .ok()?;
            (decoded, InstructionRecords::default())
        };
        Some((
            f.address,
            NoReturnFlow::from_function(&decoded.function),
            records,
        ))
    };
    let workers = rayon::current_num_threads();
    let rows = if workers > 1 {
        scoped_decode::collect_scoped(entries.len(), workers, decode)
    } else {
        (0..entries.len()).filter_map(decode).collect()
    };
    let mut decoded: Vec<(u64, NoReturnFlow)> = Vec::with_capacity(rows.len());
    let mut callers_of: rustc_hash::FxHashMap<u64, Vec<usize>> = rustc_hash::FxHashMap::default();
    let mut lifted = Vec::with_capacity(if record { rows.len() } else { 0 });
    let mut row_targets: Vec<u64> = Vec::new();
    for (address, flow, records) in rows {
        let row_idx = decoded.len();
        row_targets.clear();
        for block in &flow.blocks {
            for event in &block.events {
                if let NoReturnEvent::Target(target) | NoReturnEvent::MayLeave(target) = *event {
                    row_targets.push(target);
                }
            }
        }
        if row_targets.len() > 1 {
            row_targets.sort_unstable();
            row_targets.dedup();
        }
        for &target in &row_targets {
            callers_of.entry(target).or_default().push(row_idx);
        }
        decoded.push((address, flow));
        if record {
            lifted.push(records);
        }
    }
    if let Some(reuse) = reuse.as_deref_mut() {
        reuse.absorb(lifted);
    }

    propagate_no_return_worklist(&decoded, &callers_of, &mut no_return);

    no_return
}

#[derive(Default)]
struct NoReturnScratch {
    visited_epoch: Vec<u32>,
    epoch: u32,
    stack: Vec<u32>,
}

impl NoReturnScratch {
    #[inline]
    fn begin(&mut self, block_count: usize) -> u32 {
        if self.visited_epoch.len() < block_count {
            self.visited_epoch.resize(block_count, 0);
        }
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.visited_epoch.fill(0);
            self.epoch = 1;
        }
        self.stack.clear();
        self.stack.push(0);
        self.epoch
    }
}

fn propagate_no_return_worklist(
    decoded: &[(u64, NoReturnFlow)],
    callers_of: &rustc_hash::FxHashMap<u64, Vec<usize>>,
    no_return: &mut BTreeSet<u64>,
) {
    let mut scratch = NoReturnScratch::default();
    let mut worklist: Vec<u64> = Vec::new();
    for (addr, flow) in decoded {
        if no_return.contains(addr) {
            continue;
        }
        if flow.is_no_return_with_scratch(no_return, &mut scratch) {
            no_return.insert(*addr);
            worklist.push(*addr);
        }
    }
    while let Some(newly_noreturn) = worklist.pop() {
        let Some(caller_indices) = callers_of.get(&newly_noreturn) else {
            continue;
        };
        for &idx in caller_indices {
            let (addr, flow) = &decoded[idx];
            if !no_return.contains(addr) && flow.is_no_return_with_scratch(no_return, &mut scratch)
            {
                no_return.insert(*addr);
                worklist.push(*addr);
            }
        }
    }
}

/// Whether every reachable path through `pcode`'s own CFG (from its entry
/// block) is terminated by either an infinite loop or a call/tail-branch to
/// an address already in `no_return` -- i.e. no real `Return` op is
/// reachable. Deliberately conservative: an indirect call/branch (target not
/// a resolvable constant) or a branch outside this function's own decoded
/// blocks never counts as no-return evidence, so this can under-detect but
/// must never mark an actually-returning function as no-return.
/// The address of the memory slot an indirect call/branch target is read from,
/// when the block makes that plain: the operand is itself a memory varnode (how
/// `jmp qword ptr [IAT]` is lifted), or a temporary copied or loaded from one.
///
/// This is the same shape the decompiler resolves as an import-table slot
/// (`resolves_to_import_slot_before`). A PE import is called through its slot or
/// through a thunk that jumps through it, and the loader gives an import the
/// slot's address, so this lets a seeded import be seen as a call target.
/// Registers, constants and temporaries with no definition in the block are
/// declined: those are the "target not resolvable" cases that must never count
/// as evidence.
fn memory_slot_before(
    ops: &[PcodeOp],
    before: usize,
    value: &Varnode,
    depth: usize,
) -> Option<u64> {
    use fission_pcode_ir::space::{RUST_SLEIGH_UNIQUE_SPACE_ID, is_register_space_id};

    // These ops come from the Rust-Sleigh lifter, where the temporary space is
    // 2 and memory is whatever is left (3 for x86): the legacy numbering that
    // `is_unique_space_id` also accepts would call that memory a temporary.
    if value.is_constant || value.space_id == 0 || is_register_space_id(value.space_id) {
        return None;
    }
    if value.space_id != RUST_SLEIGH_UNIQUE_SPACE_ID {
        return Some(value.offset);
    }
    if depth == 0 {
        return None;
    }
    let (index, definition) = ops[..before]
        .iter()
        .enumerate()
        .rev()
        .find(|(_, candidate)| {
            candidate.output.as_ref().is_some_and(|out| {
                out.space_id == value.space_id
                    && out.offset == value.offset
                    && out.size == value.size
            })
        })?;
    match definition.opcode {
        PcodeOpcode::Copy | PcodeOpcode::Cast => {
            memory_slot_before(ops, index, definition.inputs.first()?, depth - 1)
        }
        PcodeOpcode::Load => {
            let pointer = definition.inputs.get(1)?;
            (pointer.is_constant && pointer.space_id == 0).then_some(pointer.offset)
        }
        _ => None,
    }
}

#[derive(Debug)]
struct NoReturnFlow {
    blocks: Vec<NoReturnBlock>,
}
#[derive(Debug)]
struct NoReturnBlock {
    events: Vec<NoReturnEvent>,
    successors: Vec<u32>,
}
#[derive(Debug)]
enum NoReturnEvent {
    Return,
    /// An unconditional call or branch: the path ends here when the target
    /// never returns.
    Target(u64),
    /// A branch out of the function taken only sometimes: a way back unless
    /// the target never returns.
    MayLeave(u64),
    /// A conditional indirect branch: nothing says where it goes.
    MayLeaveUnknown,
}

/// The address `vn` names as a branch target; `None` for a target inside the
/// instruction's own p-code.
fn branch_address(vn: &Varnode) -> Option<u64> {
    (!vn.is_constant && vn.space_id != 0).then_some(vn.offset)
}

/// Whether the op at `index` runs only sometimes: an earlier conditional
/// branch of the same instruction skips past it, as a predicated call's does.
fn is_guarded(ops: &[PcodeOp], index: usize) -> bool {
    let address = ops[index].address;
    ops[..index]
        .iter()
        .enumerate()
        .rev()
        .take_while(|(_, op)| op.address == address)
        .any(|(from, op)| {
            op.opcode == PcodeOpcode::CBranch
                && op.inputs.first().is_some_and(|target| {
                    // A relative target counts ops; an address leaves the
                    // instruction altogether.
                    branch_address(target).is_some()
                        || (target.offset as i64) > (index - from) as i64
                })
        })
}

impl NoReturnFlow {
    fn from_function(function: &PcodeFunction) -> Self {
        let inside: BTreeSet<u64> = function
            .blocks
            .iter()
            .flat_map(|block| {
                std::iter::once(block.start_address).chain(block.ops.iter().map(|op| op.address))
            })
            .collect();
        let may_leave = |target: Option<u64>| {
            target
                .filter(|to| !inside.contains(to))
                .map(NoReturnEvent::MayLeave)
        };
        Self {
            blocks: function
                .blocks
                .iter()
                .map(|block| NoReturnBlock {
                    events: block
                        .ops
                        .iter()
                        .enumerate()
                        .filter_map(|(index, op)| {
                            let guarded = is_guarded(&block.ops, index);
                            match op.opcode {
                                PcodeOpcode::Return => Some(NoReturnEvent::Return),
                                PcodeOpcode::CBranch => {
                                    may_leave(op.inputs.first().and_then(branch_address))
                                }
                                PcodeOpcode::Branch if guarded => {
                                    may_leave(op.inputs.first().and_then(branch_address))
                                }
                                PcodeOpcode::BranchInd if guarded => {
                                    Some(NoReturnEvent::MayLeaveUnknown)
                                }
                                PcodeOpcode::Call | PcodeOpcode::CallInd if guarded => None,
                                PcodeOpcode::Call | PcodeOpcode::Branch => {
                                    op.inputs.first().map(|v| NoReturnEvent::Target(v.offset))
                                }
                                PcodeOpcode::CallInd | PcodeOpcode::BranchInd => op
                                    .inputs
                                    .first()
                                    .and_then(|target| {
                                        memory_slot_before(&block.ops, index, target, 4)
                                    })
                                    .map(NoReturnEvent::Target),
                                _ => None,
                            }
                        })
                        .collect(),
                    successors: block.successors.clone(),
                })
                .collect(),
        }
    }
    #[cfg(test)]
    fn is_no_return(&self, no_return: &BTreeSet<u64>) -> bool {
        let mut scratch = NoReturnScratch::default();
        self.is_no_return_with_scratch(no_return, &mut scratch)
    }

    fn is_no_return_with_scratch(
        &self,
        no_return: &BTreeSet<u64>,
        scratch: &mut NoReturnScratch,
    ) -> bool {
        if self.blocks.is_empty() {
            return false;
        }
        let epoch = scratch.begin(self.blocks.len());
        while let Some(idx) = scratch.stack.pop() {
            let Some(block) = self.blocks.get(idx as usize) else {
                continue;
            };
            if scratch.visited_epoch[idx as usize] == epoch {
                continue;
            }
            scratch.visited_epoch[idx as usize] = epoch;
            let mut terminated = false;
            for event in &block.events {
                match event {
                    NoReturnEvent::Return | NoReturnEvent::MayLeaveUnknown => return false,
                    NoReturnEvent::MayLeave(target) if !no_return.contains(target) => return false,
                    NoReturnEvent::Target(target) if no_return.contains(target) => {
                        terminated = true;
                        break;
                    }
                    _ => {}
                }
            }
            if terminated {
                continue;
            }
            if block.successors.is_empty() {
                return false;
            }
            scratch.stack.extend(block.successors.iter().copied());
        }
        true
    }
}

#[cfg(test)]
fn function_is_structurally_no_return(pcode: &PcodeFunction, no_return: &BTreeSet<u64>) -> bool {
    NoReturnFlow::from_function(pcode).is_no_return(no_return)
}

// Independent pre-change predicate retained only for differential regression checks.
#[cfg(test)]
fn original_no_return_predicate(pcode: &PcodeFunction, no_return: &BTreeSet<u64>) -> bool {
    if pcode.blocks.is_empty() {
        return false;
    }

    let mut visited = vec![false; pcode.blocks.len()];
    let mut stack: Vec<u32> = vec![0];

    while let Some(idx) = stack.pop() {
        let idx_usize = idx as usize;
        if idx_usize >= pcode.blocks.len() || visited[idx_usize] {
            continue;
        }
        visited[idx_usize] = true;
        let block = &pcode.blocks[idx_usize];

        let mut terminal_no_continue = false;
        for op in &block.ops {
            match op.opcode {
                PcodeOpcode::Return => return false,
                PcodeOpcode::Call | PcodeOpcode::Branch => {
                    if let Some(target) = op.inputs.first() {
                        if no_return.contains(&target.offset) {
                            terminal_no_continue = true;
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
        if terminal_no_continue {
            continue;
        }
        // A path that leaves without a `Return` and without a proven
        // no-return terminator has left this analysis, not the program: an
        // unresolved indirect branch has no successors to walk, so the loop
        // simply ends and every remaining block looks accounted for. That
        // silently promoted a PLT stub -- `endbr64; jmp qword ptr [GOT]`,
        // which is how every imported call is reached -- into the no-return
        // set, and `__strcat_chk` is not a function that fails to return.
        // Under-detecting is the documented tradeoff; this is the
        // over-detection the same paragraph forbids.
        if block.successors.is_empty() {
            return false;
        }
        stack.extend(block.successors.iter().copied());
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_pcode_ir::{PcodeBasicBlock, PcodeOp, Varnode};

    fn op(seq_num: u32, opcode: PcodeOpcode) -> PcodeOp {
        PcodeOp {
            seq_num,
            opcode,
            address: 0x1000 + seq_num as u64,
            output: None,
            inputs: Vec::new(),
            asm_mnemonic: None,
        }
    }

    fn call_op(seq_num: u32, target: u64) -> PcodeOp {
        PcodeOp {
            seq_num,
            opcode: PcodeOpcode::Call,
            address: 0x1000 + seq_num as u64,
            output: None,
            inputs: vec![Varnode::constant(target as i64, 8)],
            asm_mnemonic: None,
        }
    }

    fn block(
        index: u32,
        start_address: u64,
        successors: Vec<u32>,
        ops: Vec<PcodeOp>,
    ) -> PcodeBasicBlock {
        PcodeBasicBlock {
            index,
            start_address,
            successors,
            ops,
        }
    }

    #[test]
    fn scoped_no_return_preparation_matches_serial_facts() {
        use fission_loader::loader::{DataBuffer, FunctionInfo, LoadedBinaryBuilder, SectionInfo};
        let base = 0x401000u64;
        let abort = base + 0x1000;
        let mut bytes = vec![0x90; 256];
        let mut functions = Vec::new();
        for i in 0..16usize {
            let offset = i * 16;
            let address = base + offset as u64;
            let code = match i % 3 {
                0 => {
                    let mut v = vec![0xe8];
                    v.extend_from_slice(
                        &((abort as i64 - address as i64 - 5) as i32).to_le_bytes(),
                    );
                    v.push(0xc3);
                    v
                }
                1 => vec![0xeb, 0xfe],
                _ => vec![0xc3],
            };
            bytes[offset..offset + code.len()].copy_from_slice(&code);
            functions.push(FunctionInfo {
                name: format!("fixture_{i}"),
                address,
                size: code.len() as u64,
                ..Default::default()
            });
        }
        let mut builder =
            LoadedBinaryBuilder::new("scoped-no-return.bin".into(), DataBuffer::Heap(bytes))
                .format("ELF")
                .arch_spec("x86:LE:64:default")
                .is_64bit(true)
                .image_base(0x400000)
                .add_section(SectionInfo {
                    name: ".text".into(),
                    virtual_address: base,
                    virtual_size: 256,
                    file_offset: 0,
                    file_size: 256,
                    is_executable: true,
                    is_readable: true,
                    is_writable: false,
                });
        for function in functions {
            builder = builder.add_function(function);
        }
        let binary = builder
            .add_function(FunctionInfo {
                name: "abort".into(),
                address: abort,
                is_import: true,
                ..Default::default()
            })
            .build()
            .unwrap();
        let serial_pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap();
        let parallel_pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap();
        let serial = serial_pool.install(|| compute_no_return_functions(&binary, None));
        assert!(serial.contains(&abort));
        assert_eq!(
            parallel_pool.install(|| compute_no_return_functions(&binary, None)),
            serial
        );
    }

    #[test]
    fn compact_no_return_flow_matches_original_across_ordered_paths_and_known_subsets() {
        let mut rng = 0x1345_abcdu64;
        for _case in 0..600 {
            let mut next = || {
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                rng >> 32
            };
            let count = (next() % 7) as usize;
            let mut blocks = Vec::new();
            for i in 0..count {
                let mut ops = Vec::new();
                for seq in 0..next() % 9 {
                    let opcode = [
                        PcodeOpcode::Return,
                        PcodeOpcode::Call,
                        PcodeOpcode::Branch,
                        PcodeOpcode::CallInd,
                        PcodeOpcode::BranchInd,
                        PcodeOpcode::Copy,
                    ][(next() % 6) as usize];
                    let mut op = op(seq as u32, opcode);
                    if next() % 4 != 0 {
                        let mut target = Varnode::constant((next() % 4) as i64, 8);
                        target.is_constant = next() % 2 == 0;
                        op.inputs.push(target);
                    }
                    ops.push(op);
                }
                let successors = (0..next() % 4).map(|_| (next() % 9) as u32).collect();
                blocks.push(block(i as u32 + 7, 0x1000 + i as u64 * 16, successors, ops));
            }
            let function = PcodeFunction { blocks };
            let compact = NoReturnFlow::from_function(&function);
            for bits in 0..16 {
                let known = (0..4u64).filter(|i| bits & (1 << i) != 0).collect();
                assert_eq!(
                    compact.is_no_return(&known),
                    original_no_return_predicate(&function, &known)
                );
            }
        }
    }

    const IAT_EXIT: u64 = 0x1_4000_8268;

    fn memory_slot(offset: u64) -> Varnode {
        Varnode {
            space_id: 3,
            offset,
            size: 8,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn temporary(offset: u64) -> Varnode {
        Varnode {
            space_id: fission_pcode_ir::space::RUST_SLEIGH_UNIQUE_SPACE_ID,
            offset,
            size: 8,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn indirect(seq: u32, opcode: PcodeOpcode, target: Varnode) -> PcodeOp {
        let mut op = op(seq, opcode);
        op.inputs = vec![target];
        op
    }

    fn copy(seq: u32, to: Varnode, from: Varnode) -> PcodeOp {
        let mut op = op(seq, PcodeOpcode::Copy);
        op.output = Some(to);
        op.inputs = vec![from];
        op
    }

    fn single_block(ops: Vec<PcodeOp>) -> PcodeFunction {
        PcodeFunction {
            blocks: vec![block(0, 0x1000, vec![], ops)],
        }
    }

    #[test]
    fn a_call_through_a_known_no_return_iat_slot_ends_the_function() {
        // `call qword ptr [IAT]` as Rust-Sleigh lifts it: the slot is copied
        // into a temporary and the temporary is called.
        let known: BTreeSet<u64> = [IAT_EXIT].into();
        let via_copy = single_block(vec![
            copy(0, temporary(0x79600), memory_slot(IAT_EXIT)),
            indirect(1, PcodeOpcode::CallInd, temporary(0x79600)),
        ]);
        assert!(function_is_structurally_no_return(&via_copy, &known));
        // The same shape with a slot that is not known no-return returns.
        assert!(!function_is_structurally_no_return(
            &via_copy,
            &BTreeSet::from([IAT_EXIT + 8])
        ));
    }

    #[test]
    fn an_import_thunk_that_jumps_through_a_no_return_slot_is_itself_no_return() {
        // `jmp qword ptr [IAT]`: BranchInd whose operand is the slot.
        let thunk = single_block(vec![indirect(
            0,
            PcodeOpcode::BranchInd,
            memory_slot(IAT_EXIT),
        )]);
        assert!(function_is_structurally_no_return(
            &thunk,
            &BTreeSet::from([IAT_EXIT])
        ));
        assert!(!function_is_structurally_no_return(
            &thunk,
            &BTreeSet::new()
        ));
    }

    #[test]
    fn a_caller_of_such_a_thunk_is_no_return_by_the_fixpoint() {
        // die() { thunk(); }  with thunk -> [IAT_EXIT]. Seeds hold the slot
        // only; the thunk joins the set, then its caller.
        let thunk_addr = 0x1_4000_2000u64;
        let thunk = single_block(vec![indirect(
            0,
            PcodeOpcode::BranchInd,
            memory_slot(IAT_EXIT),
        )]);
        let caller = single_block(vec![call_op(0, thunk_addr)]);
        let mut known: BTreeSet<u64> = [IAT_EXIT].into();
        assert!(!function_is_structurally_no_return(&caller, &known));
        assert!(function_is_structurally_no_return(&thunk, &known));
        known.insert(thunk_addr);
        assert!(function_is_structurally_no_return(&caller, &known));
    }

    #[test]
    fn an_indirect_call_that_is_not_a_slot_is_not_evidence() {
        let known: BTreeSet<u64> = [IAT_EXIT, 0x79600, 0x20].into();
        // Through a register or a temporary with no resolvable definition.
        let unresolved = single_block(vec![indirect(0, PcodeOpcode::CallInd, temporary(0x79600))]);
        assert!(!function_is_structurally_no_return(&unresolved, &known));
        let register = Varnode {
            space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 0x20,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let through_register = single_block(vec![indirect(0, PcodeOpcode::CallInd, register)]);
        assert!(!function_is_structurally_no_return(
            &through_register,
            &known
        ));
        // A constant operand is a direct target, not a slot.
        let constant = single_block(vec![indirect(
            0,
            PcodeOpcode::CallInd,
            Varnode::constant(IAT_EXIT as i64, 8),
        )]);
        assert!(!function_is_structurally_no_return(&constant, &known));
    }

    #[test]
    fn function_ending_in_return_is_not_no_return() {
        let pcode = PcodeFunction {
            blocks: vec![block(0, 0x1000, vec![], vec![op(0, PcodeOpcode::Return)])],
        };
        assert!(!function_is_structurally_no_return(
            &pcode,
            &BTreeSet::new()
        ));
    }

    #[test]
    fn function_ending_in_call_to_known_no_return_is_no_return() {
        let no_return = BTreeSet::from([0x9999]);
        let pcode = PcodeFunction {
            blocks: vec![block(0, 0x1000, vec![], vec![call_op(0, 0x9999)])],
        };
        assert!(function_is_structurally_no_return(&pcode, &no_return));
    }

    #[test]
    fn function_calling_unknown_target_then_returning_is_not_no_return() {
        let pcode = PcodeFunction {
            blocks: vec![block(
                0,
                0x1000,
                vec![],
                vec![call_op(0, 0x1234), op(1, PcodeOpcode::Return)],
            )],
        };
        assert!(!function_is_structurally_no_return(
            &pcode,
            &BTreeSet::new()
        ));
    }

    #[test]
    fn diamond_with_one_branch_returning_is_not_no_return() {
        // block 0 -> {1, 2}; block 1 calls known-no-return (terminal);
        // block 2 returns normally -> overall NOT no-return.
        let no_return = BTreeSet::from([0x9999]);
        let pcode = PcodeFunction {
            blocks: vec![
                block(0, 0x1000, vec![1, 2], vec![op(0, PcodeOpcode::CBranch)]),
                block(1, 0x1010, vec![], vec![call_op(1, 0x9999)]),
                block(2, 0x1020, vec![], vec![op(2, PcodeOpcode::Return)]),
            ],
        };
        assert!(!function_is_structurally_no_return(&pcode, &no_return));
    }

    #[test]
    fn infinite_loop_with_no_return_op_is_no_return() {
        // block 0 -> block 0 (self-loop), never reaches a Return.
        let pcode = PcodeFunction {
            blocks: vec![block(0, 0x1000, vec![0], vec![op(0, PcodeOpcode::Branch)])],
        };
        assert!(function_is_structurally_no_return(&pcode, &BTreeSet::new()));
    }

    #[test]
    fn empty_function_is_not_no_return() {
        let pcode = PcodeFunction { blocks: vec![] };
        assert!(!function_is_structurally_no_return(
            &pcode,
            &BTreeSet::new()
        ));
    }

    #[test]
    fn unresolved_indirect_tail_branch_is_not_no_return() {
        // A PLT stub: `endbr64; jmp qword ptr [GOT]`. No `Return` op, and
        // the indirect branch resolves to nothing, so the block has no
        // successors to walk. Reading that as "no path returns" makes every
        // imported call look like it never comes back.
        let pcode = PcodeFunction {
            blocks: vec![block(
                0,
                0x1150,
                vec![],
                vec![op(0, PcodeOpcode::BranchInd)],
            )],
        };
        assert!(!function_is_structurally_no_return(
            &pcode,
            &BTreeSet::new()
        ));
    }

    #[test]
    fn direct_branch_to_unknown_target_is_not_no_return() {
        // Same shape, direct: a tail call whose target this function's own
        // decode never covered. Not evidence either way, so not no-return.
        let pcode = PcodeFunction {
            blocks: vec![block(0, 0x1000, vec![], vec![call_op(0, 0x9999)])],
        };
        assert!(!function_is_structurally_no_return(
            &pcode,
            &BTreeSet::new()
        ));
    }

    #[test]
    fn cache_invalidates_when_functions_or_storage_change() {
        use fission_loader::loader::{DataBuffer, FunctionInfo, LoadedBinaryBuilder, SectionInfo};

        let make_binary = |opcodes: &[u8], funcs: Vec<FunctionInfo>| {
            let mut code = vec![0u8; 0x100];
            code[..opcodes.len()].copy_from_slice(opcodes);
            let mut bin =
                LoadedBinaryBuilder::new("noreturn_cache.elf".to_string(), DataBuffer::Heap(code))
                    .format("ELF")
                    .arch_spec("x86:LE:64:default")
                    .is_64bit(true)
                    .add_section(SectionInfo {
                        name: ".text".to_string(),
                        virtual_address: 0x1000,
                        virtual_size: 0x100,
                        file_offset: 0,
                        file_size: 0x100,
                        is_executable: true,
                        is_readable: true,
                        is_writable: false,
                    })
                    .add_functions(funcs)
                    .build()
                    .expect("build");
            bin.hash = "noreturn-cache-test-hash".to_string();
            bin
        };

        // 1. Pre-discovery warm call with empty functions must not poison post-discovery
        //    noreturn analysis.
        let bin_empty = make_binary(&[0xc3, 0x90], Vec::new());
        assert!(no_return_functions_for(&bin_empty).is_empty());

        let post_discovery_funcs = vec![
            FunctionInfo {
                name: "abort".to_string(),
                address: 0x2000,
                size: 8,
                is_import: true,
                ..Default::default()
            },
            FunctionInfo {
                name: "normal_ret".to_string(),
                address: 0x1000,
                size: 2,
                is_import: false,
                ..Default::default()
            },
        ];
        let bin_with_funcs = make_binary(&[0xc3, 0x90], post_discovery_funcs.clone());
        let frontend =
            RuntimeSleighFrontend::new_for_load_spec(bin_with_funcs.load_spec().unwrap()).unwrap();
        let mut reuse = InstructionReuse::new(&frontend);
        let detected = no_return_functions_reusing(&bin_with_funcs, Some(&mut reuse));
        assert!(detected.contains(&0x2000));
        assert!(!detected.contains(&0x1000));
        assert!(!reuse.is_empty(), "a cold computation lifted");

        // 2. Identical hash and function table but mutated underlying storage (ret -> self-loop
        //    `jmp 0x1000`) must invalidate the cache via `LoadedBinaryStorageToken`.
        let bin_patched = make_binary(&[0xeb, 0xfe], post_discovery_funcs);
        let detected_patched = no_return_functions_for(&bin_patched);
        assert!(detected_patched.contains(&0x1000));
    }

    /// `cmp r0,#0; blne abort; bx lr; abort: b .`: the call runs only when
    /// `r0` is not zero, so the function returns and its callers go on.
    #[test]
    fn a_conditional_call_does_not_end_the_function() {
        use fission_loader::loader::{DataBuffer, FunctionInfo, LoadedBinaryBuilder, SectionInfo};
        let words: [u32; 4] = [0xe350_0000, 0x1b00_0000, 0xe12f_ff1e, 0xeaff_fffe];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let load_spec = fission_core::architecture::BinaryLoadSpec::new(
            "ELF",
            0x1000,
            "ARM:LE:32:v8",
            "default",
            "test",
        );
        let function = |name: &str, address: u64, size: u64| FunctionInfo {
            name: name.to_string(),
            address,
            size,
            ..Default::default()
        };
        let binary = LoadedBinaryBuilder::new("blne.elf".into(), DataBuffer::Heap(code.clone()))
            .format("ELF")
            .load_spec(load_spec)
            .add_function(function("check", 0x1000, 0xc))
            .add_function(function("abort", 0x100c, 4))
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: 0x1000,
                virtual_size: code.len() as u64,
                file_offset: 0,
                file_size: code.len() as u64,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("fixture");

        let no_return = compute_no_return_functions(&binary, None);
        assert!(no_return.contains(&0x100c), "{no_return:x?}");
        assert!(!no_return.contains(&0x1000), "{no_return:x?}");
    }

    /// `cmp r0,#0; bne other; bl abort; other: bx lr; abort: b .`: one path
    /// leaves for a function that returns.
    #[test]
    fn a_conditional_branch_to_a_function_that_returns_is_a_way_back() {
        use fission_loader::loader::{DataBuffer, FunctionInfo, LoadedBinaryBuilder, SectionInfo};
        let words: [u32; 5] = [
            0xe350_0000,
            0x1a00_0000,
            0xeb00_0000,
            0xe12f_ff1e,
            0xeaff_fffe,
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let load_spec = fission_core::architecture::BinaryLoadSpec::new(
            "ELF",
            0x1000,
            "ARM:LE:32:v8",
            "default",
            "test",
        );
        let function = |name: &str, address: u64, size: u64| FunctionInfo {
            name: name.to_string(),
            address,
            size,
            ..Default::default()
        };
        let binary = LoadedBinaryBuilder::new("bne.elf".into(), DataBuffer::Heap(code.clone()))
            .format("ELF")
            .load_spec(load_spec)
            .add_function(function("check", 0x1000, 0xc))
            .add_function(function("other", 0x100c, 4))
            .add_function(function("abort", 0x1010, 4))
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: 0x1000,
                virtual_size: code.len() as u64,
                file_offset: 0,
                file_size: code.len() as u64,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("fixture");

        let no_return = compute_no_return_functions(&binary, None);
        assert!(no_return.contains(&0x1010), "{no_return:x?}");
        assert!(!no_return.contains(&0x1000), "{no_return:x?}");
    }

    #[test]
    fn indexed_scan_bounds_and_worklist_fixpoint_match_reference() {
        use fission_loader::loader::{DataBuffer, FunctionInfo, LoadedBinaryBuilder, SectionInfo};
        let funcs = vec![
            FunctionInfo {
                name: "sized".to_string(),
                address: 0x1000,
                size: 24,
                ..Default::default()
            },
            FunctionInfo {
                name: "unsized_a".to_string(),
                address: 0x1040,
                size: 0,
                ..Default::default()
            },
            FunctionInfo {
                name: "unsized_b".to_string(),
                address: 0x1090,
                size: 0,
                ..Default::default()
            },
        ];
        let mut bin = LoadedBinaryBuilder::new(
            "scan_bounds.elf".to_string(),
            DataBuffer::Heap(vec![0; 256]),
        )
        .format("ELF")
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x1000,
            virtual_size: 0x100,
            file_offset: 0,
            file_size: 0x100,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_functions(funcs.clone())
        .build()
        .expect("build");
        bin.hash = "scan-bounds-test".to_string();
        let mut sorted: Vec<u64> = funcs.iter().map(|f| f.address).collect();
        sorted.sort_unstable();
        sorted.dedup();
        for addr in [0x1000u64, 0x1040, 0x1090, 0x1050] {
            assert_eq!(
                no_return_scan_max_bytes_indexed(&bin, &sorted, addr, 4096),
                no_return_scan_max_bytes(&bin, addr, 4096)
            );
        }

        // 4-hop chain (0x400 -> 0x300 -> 0x200 -> 0x100 -> abort 0x900),
        // mutual recursion cycle (0x500 <-> 0x600), and returning fn (0x700).
        let decoded = vec![
            (
                0x400u64,
                NoReturnFlow::from_function(&PcodeFunction {
                    blocks: vec![block(0, 0x400, vec![], vec![call_op(0, 0x300)])],
                }),
            ),
            (
                0x300,
                NoReturnFlow::from_function(&PcodeFunction {
                    blocks: vec![block(0, 0x300, vec![], vec![call_op(0, 0x200)])],
                }),
            ),
            (
                0x200,
                NoReturnFlow::from_function(&PcodeFunction {
                    blocks: vec![block(0, 0x200, vec![], vec![call_op(0, 0x100)])],
                }),
            ),
            (
                0x100,
                NoReturnFlow::from_function(&PcodeFunction {
                    blocks: vec![block(0, 0x100, vec![], vec![call_op(0, 0x900)])],
                }),
            ),
            (
                0x500,
                NoReturnFlow::from_function(&PcodeFunction {
                    blocks: vec![block(0, 0x500, vec![], vec![call_op(0, 0x600)])],
                }),
            ),
            (
                0x600,
                NoReturnFlow::from_function(&PcodeFunction {
                    blocks: vec![block(0, 0x600, vec![], vec![call_op(0, 0x500)])],
                }),
            ),
            (
                0x700,
                NoReturnFlow::from_function(&PcodeFunction {
                    blocks: vec![
                        block(0, 0x700, vec![1, 2], vec![op(0, PcodeOpcode::CBranch)]),
                        block(1, 0x710, vec![], vec![call_op(1, 0x400)]),
                        block(2, 0x720, vec![], vec![op(2, PcodeOpcode::Return)]),
                    ],
                }),
            ),
        ];
        let mut callers_of: rustc_hash::FxHashMap<u64, Vec<usize>> =
            rustc_hash::FxHashMap::default();
        for (idx, (_, flow)) in decoded.iter().enumerate() {
            for b in &flow.blocks {
                for ev in &b.events {
                    if let NoReturnEvent::Target(t) = *ev {
                        callers_of.entry(t).or_default().push(idx);
                    }
                }
            }
        }
        let mut worklist_set = BTreeSet::from([0x900u64]);
        propagate_no_return_worklist(&decoded, &callers_of, &mut worklist_set);

        let mut naive_set = BTreeSet::from([0x900u64]);
        loop {
            let mut changed = false;
            for (addr, flow) in &decoded {
                if !naive_set.contains(addr) && flow.is_no_return(&naive_set) {
                    naive_set.insert(*addr);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        assert_eq!(worklist_set, naive_set);
        assert!(worklist_set.contains(&0x400));
        assert!(!worklist_set.contains(&0x500));
        assert!(!worklist_set.contains(&0x700));
    }

    /// `wrapper` calls `abort` and nothing else, so it does not return
    /// either; `plain` returns.
    fn abort_wrapper_program(label: &str) -> LoadedBinary {
        use fission_loader::loader::{DataBuffer, FunctionInfo, LoadedBinaryBuilder, SectionInfo};
        let base = 0x401000u64;
        let abort = base + 0x40;
        let mut bytes = vec![0x90u8; 0x80];
        // wrapper: call abort
        bytes[0] = 0xe8;
        bytes[1..5].copy_from_slice(&((abort as i64 - base as i64 - 5) as i32).to_le_bytes());
        // plain: ret
        bytes[0x10] = 0xc3;
        let function = |name: &str, address: u64, size: u64| FunctionInfo {
            name: name.into(),
            address,
            size,
            ..Default::default()
        };
        let mut binary =
            LoadedBinaryBuilder::new("abort-wrapper.elf".into(), DataBuffer::Heap(bytes))
                .format("ELF")
                .arch_spec("x86:LE:64:default")
                .is_64bit(true)
                .image_base(0x400000)
                .add_section(SectionInfo {
                    name: ".text".into(),
                    virtual_address: base,
                    virtual_size: 0x80,
                    file_offset: 0,
                    file_size: 0x80,
                    is_executable: true,
                    is_readable: true,
                    is_writable: false,
                })
                .add_function(function("wrapper", base, 5))
                .add_function(function("plain", base + 0x10, 1))
                .add_function(function("abort", abort, 1))
                .build()
                .expect("fixture");
        binary.hash = label.into();
        binary
    }

    #[test]
    fn the_no_return_set_is_restored_for_the_same_program_state_only() {
        use crate::analysis::persisted::{encode_addresses, slot_in, test_support::temp_store};

        let label = "persisted-no-return-fixture";
        let computed = no_return_functions_in(None, &abort_wrapper_program(label), None);
        assert!(computed.contains(&0x401040), "abort is no-return by name");

        let (_dir, store) = temp_store();
        let first = abort_wrapper_program(label);
        assert_eq!(
            no_return_functions_in(Some(store.clone()), &first, None),
            computed
        );
        assert_eq!(store.counters().stores, 1);

        // Replace the stored set with one no computation would produce, so a
        // set read from the store cannot be mistaken for a recomputed one.
        let mut planted = computed.clone();
        planted.insert(0xdead_0000);
        slot_in(store.clone(), &first, PERSISTED.0, PERSISTED.1)
            .expect("slot")
            .store(|out| encode_addresses(out, planted.iter()));

        // A fresh load of the same program, as another process holds it.
        let second = abort_wrapper_program(label);
        let hits = store.counters().hits;
        assert_eq!(
            no_return_functions_in(Some(store.clone()), &second, None),
            planted,
            "read from the store, not computed"
        );
        assert_eq!(store.counters().hits, hits + 1);

        // One more function: another program state, so another entry.
        let mut grown = abort_wrapper_program(label);
        grown.functions.push(fission_loader::loader::FunctionInfo {
            name: "later".into(),
            address: 0x401020,
            size: 1,
            ..Default::default()
        });
        grown.rebuild_function_indices();
        let fresh = no_return_functions_in(Some(store.clone()), &grown, None);
        assert!(!fresh.contains(&0xdead_0000));
        assert_eq!(fresh, computed);
    }
}
