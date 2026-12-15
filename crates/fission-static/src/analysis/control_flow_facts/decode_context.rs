//! Shared decode-memory-context helper used by decompiler and benchmark harnesses.

use std::collections::HashMap;

use fission_loader::loader::{LoadedBinary, LoadedBinaryInner};
use fission_sleigh::runtime::DecodeMemoryContext;

use super::{FunctionControlFlowFacts, with_control_flow_facts};

/// Build the production `DecodeMemoryContext` slice for one function entry.
pub fn decode_memory_context_for(
    binary: &LoadedBinary,
    entry_address: u64,
    max_bytes: usize,
) -> DecodeMemoryContext {
    with_control_flow_facts(binary, |facts| {
        facts.decode_context_for(binary, entry_address, max_bytes)
    })
}

/// Slice per-function control-flow facts for many functions under one cache lock.
///
/// Matches calling [`super::ControlFlowFacts::facts_for_function`] with
/// [`function_max_bytes`] per entry while avoiding repeated cache locking, linear
/// scans over `functions`/fact tables, and `DecodeMemoryContext` auxiliary builds.
pub fn function_control_flow_facts_batch(
    binary: &LoadedBinary,
    entry_addresses: &[u64],
    fallback: usize,
) -> Vec<FunctionControlFlowFacts> {
    if entry_addresses.is_empty() {
        return Vec::new();
    }
    let inner = binary.inner();
    let mut sorted_func_addrs: Option<Vec<u64>> = None;
    with_control_flow_facts(binary, |assembled| {
        entry_addresses
            .iter()
            .map(|&entry_address| {
                let limit_addr = batch_limit_addr(
                    inner,
                    &assembled.facts.function_extents,
                    &mut sorted_func_addrs,
                    entry_address,
                    fallback,
                );
                assembled.facts_for_function_with_limit(binary, entry_address, limit_addr)
            })
            .collect()
    })
}

fn batch_limit_addr(
    inner: &LoadedBinaryInner,
    function_extents: &HashMap<u64, u64>,
    sorted_func_addrs: &mut Option<Vec<u64>>,
    entry_address: u64,
    fallback: usize,
) -> u64 {
    if let Some(&idx) = inner.function_addr_index.get(&entry_address)
        && let Some(info) = inner.functions.get(idx)
        && info.size > 0
    {
        return entry_address.saturating_add(info.size as u64);
    }

    let mut upper = match function_extents.get(&entry_address).copied() {
        Some(end) if end > entry_address => {
            let max_bytes = end.saturating_sub(entry_address) as usize;
            entry_address.saturating_add(max_bytes as u64)
        }
        _ => entry_address.saturating_add(fallback as u64),
    };

    let addrs = sorted_func_addrs.get_or_insert_with(|| {
        let mut addrs: Vec<u64> = inner.functions.iter().map(|f| f.address).collect();
        addrs.sort_unstable();
        addrs
    });
    let idx = addrs.partition_point(|&addr| addr <= entry_address);
    if let Some(&next) = addrs.get(idx)
        && next < upper
    {
        upper = next;
    }
    upper
}

/// Compute a conservative byte window for `entry_address`.
pub fn function_max_bytes(binary: &LoadedBinary, entry_address: u64, fallback: usize) -> usize {
    let inner = binary.inner();
    if let Some(&idx) = inner.function_addr_index.get(&entry_address) {
        if let Some(info) = inner.functions.get(idx) {
            if info.size > 0 {
                return info.size as usize;
            }
        }
    }

    if let Some(end) = with_control_flow_facts(binary, |facts| {
        facts.facts.function_extents.get(&entry_address).copied()
    }) {
        if end > entry_address {
            return end.saturating_sub(entry_address) as usize;
        }
    }

    let mut next = entry_address.saturating_add(fallback as u64);
    for info in &inner.functions {
        if info.address > entry_address && info.address < next {
            next = info.address;
        }
    }
    next.saturating_sub(entry_address) as usize
}
