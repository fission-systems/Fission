use fission_loader::LoadedBinary;
use fission_sleigh::runtime::{PackedContextOverride, RuntimeSleighFrontend};

use super::coverage_decode::{
    COVERAGE_WINDOW_BYTES, DecodeCache, MAX_RUN_BYTES, MAX_SWEPT_ROWS, SweptInstruction, SweptRun,
};
use super::discovery_diag_enabled;
use super::targets::{SectionIndex, collect_instruction_targets_with_sections};
use super::thumb::image_decode_context;

pub(super) struct ControlFlowReferences {
    pub(super) decoded_instruction_count: usize,
    pub(super) call_targets: Vec<u64>,
    pub(super) jump_targets: Vec<u64>,
    pub(super) jump_edges: Vec<(u64, u64)>,
    pub(super) decodes: DecodeCache,
}

/// Bytes per parallel sweep chunk.
///
/// Every chunk starts its own linear sweep at its first byte, so where the
/// chunks begin is part of what the sweep finds: an instruction straddling a
/// boundary is decoded from both sides. The partition must therefore be a
/// function of the image alone. It used to be `total / (4 * threads)`, which
/// made `RAYON_NUM_THREADS` change the discovered functions, and on a Thumb
/// image could start a chunk at an odd address: the sweep steps by the
/// 2-byte instruction alignment, so such a chunk never decodes one real
/// instruction. A 460 KiB Cortex-M firmware lost a third of its function
/// candidates that way at one thread.
///
/// The size is a power of two, so every boundary keeps any instruction
/// alignment its section start has. 64 KiB gives a multi-megabyte image
/// hundreds of chunks, plenty for the pool, while a small image stays one
/// chunk per section.
const DISCOVERY_CHUNK_SIZE: usize = 64 * 1024;
const _: () = assert!(DISCOVERY_CHUNK_SIZE <= MAX_RUN_BYTES);

pub(super) fn scan_executable_sections(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
) -> ControlFlowReferences {
    // A stripped Cortex-M image is all Thumb and says so nowhere in its
    // addresses; without this the sweep below decodes ARM-mode nonsense over
    // it and finds no targets at all.
    let sweep_context = image_decode_context(binary, frontend);
    if discovery_diag_enabled() && sweep_context.is_some() {
        eprintln!("DISCOVERY_DIAG: sweeping in thumb mode");
    }

    struct ScanChunk<'a> {
        bytes: &'a [u8],
        virtual_address: u64,
    }

    // Collect each executable section's usable byte range first so the chunk
    // size below can be sized against the *total* executable footprint, not
    // decided per-section in isolation.
    let mut section_ranges: Vec<(&[u8], u64)> = Vec::new();
    let mut total_executable_bytes = 0usize;
    for section in binary
        .sections
        .iter()
        .filter(|section| section.is_executable)
    {
        let file_start = section.file_offset as usize;
        let size = section.file_size.min(section.virtual_size) as usize;
        if size == 0 || file_start >= binary.data.as_slice().len() {
            continue;
        }
        let file_end = file_start
            .saturating_add(size)
            .min(binary.data.as_slice().len());
        if file_end <= file_start {
            continue;
        };
        let bytes = &binary.data.as_slice()[file_start..file_end];
        total_executable_bytes += bytes.len();
        section_ranges.push((bytes, section.virtual_address));
    }

    let discovery_chunk_size = DISCOVERY_CHUNK_SIZE;

    let mut chunks = Vec::new();
    for (bytes, virtual_address) in section_ranges {
        let mut offset = 0;
        while offset < bytes.len() {
            let chunk_end = (offset + discovery_chunk_size).min(bytes.len());
            let chunk_bytes = &bytes[offset..chunk_end];
            let chunk_va = virtual_address + offset as u64;
            chunks.push(ScanChunk {
                bytes: chunk_bytes,
                virtual_address: chunk_va,
            });
            offset = chunk_end;
        }
    }
    if discovery_diag_enabled() {
        eprintln!(
            "DISCOVERY_DIAG: chunks={} total_bytes={} chunk_size={}",
            chunks.len(),
            chunks.iter().map(|c| c.bytes.len()).sum::<usize>(),
            discovery_chunk_size,
        );
    }

    use rayon::prelude::*;
    let stage_start = std::time::Instant::now();
    let sections = SectionIndex::from_binary(binary);

    // Every later pass decodes these instructions again; keep them, within a
    // bound spread across the chunks by size.
    let chunk_results: Vec<_> = chunks
        .into_par_iter()
        .map(|chunk| {
            let mut local_calls = Vec::with_capacity(4096);
            let mut local_jumps = Vec::with_capacity(4096);
            let mut local_edges = Vec::with_capacity(1024);
            let mut run = SweptRun::new(chunk.virtual_address, chunk.bytes);
            let row_budget =
                chunk.bytes.len().saturating_mul(MAX_SWEPT_ROWS) / total_executable_bytes;
            let (count, issued) = scan_section_references(
                binary,
                &sections,
                frontend,
                chunk.bytes,
                chunk.virtual_address,
                sweep_context,
                &mut local_calls,
                &mut local_jumps,
                &mut local_edges,
                &mut run,
                row_budget,
            );
            run.finish();
            local_calls.sort_unstable();
            local_calls.dedup();
            local_jumps.sort_unstable();
            local_jumps.dedup();
            local_edges.sort_unstable();
            local_edges.dedup();
            (count, issued, local_calls, local_jumps, local_edges, run)
        })
        .collect();

    let (total_decoded, issued, call_targets, jump_targets, jump_edges, runs) =
        merge_chunk_scan_results(chunk_results);

    let decodes = DecodeCache::new(sweep_context, runs, issued);
    if discovery_diag_enabled() {
        eprintln!(
            "DISCOVERY_DIAG: scan_stage={:?} decoded={} calls={} jumps={}",
            stage_start.elapsed(),
            total_decoded,
            call_targets.len(),
            jump_targets.len()
        );
        let (targets, bytes) = decodes.footprint();
        eprintln!(
            "DISCOVERY_DIAG: coverage_records={} with_target={targets} bytes={bytes}",
            decodes.len()
        );
    }

    ControlFlowReferences {
        decoded_instruction_count: total_decoded,
        call_targets,
        jump_targets,
        jump_edges,
        decodes,
    }
}

fn merge_chunk_scan_results(
    chunks: Vec<(usize, usize, Vec<u64>, Vec<u64>, Vec<(u64, u64)>, SweptRun)>,
) -> (
    usize,
    usize,
    Vec<u64>,
    Vec<u64>,
    Vec<(u64, u64)>,
    Vec<SweptRun>,
) {
    let mut total_decoded = 0usize;
    let mut total_issued = 0usize;
    let mut calls_cap = 0usize;
    let mut jumps_cap = 0usize;
    let mut edges_cap = 0usize;
    for (count, issued, calls, jumps, edges, _) in &chunks {
        total_decoded += count;
        total_issued += issued;
        calls_cap += calls.len();
        jumps_cap += jumps.len();
        edges_cap += edges.len();
    }

    let mut call_targets = Vec::with_capacity(calls_cap);
    let mut jump_targets = Vec::with_capacity(jumps_cap);
    let mut jump_edges = Vec::with_capacity(edges_cap);
    let mut runs = Vec::with_capacity(chunks.len());
    for (_, _, calls, jumps, edges, run) in chunks {
        call_targets.extend(calls);
        jump_targets.extend(jumps);
        jump_edges.extend(edges);
        runs.push(run);
    }
    call_targets.sort_unstable();
    call_targets.dedup();
    jump_targets.sort_unstable();
    jump_targets.dedup();
    jump_edges.sort_unstable();
    jump_edges.dedup();
    (
        total_decoded,
        total_issued,
        call_targets,
        jump_targets,
        jump_edges,
        runs,
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_section_references(
    binary: &LoadedBinary,
    sections: &SectionIndex,
    frontend: &RuntimeSleighFrontend,
    bytes: &[u8],
    base_address: u64,
    sweep_context: Option<PackedContextOverride>,
    call_targets: &mut Vec<u64>,
    jump_targets: &mut Vec<u64>,
    jump_edges: &mut Vec<(u64, u64)>,
    run: &mut SweptRun,
    row_budget: usize,
) -> (usize, usize) {
    let mut decoded_count = 0usize;
    // Decodes issued: one per instruction a window returned, one per window
    // that failed outright, one per single decode.
    let mut issued = 0usize;
    let mut offset = 0usize;
    let mut current = base_address;

    while offset < bytes.len() {
        let remaining = &bytes[offset..];
        let collect_rows = run.len() < row_budget;
        let window = frontend.decode_window_no_pcode_with_read_prefixes(
            remaining,
            current,
            remaining.len().min(4096),
            sweep_context,
            collect_rows,
        );
        issued += window
            .as_ref()
            .map_or(1, |instructions| instructions.len().max(1));
        if let Ok(instructions) = window {
            if !instructions.is_empty() {
                let mut batch_bytes = 0;
                for (instruction, prefix) in &instructions {
                    if let Some(prefix) = *prefix
                        && prefix <= COVERAGE_WINDOW_BYTES
                        && run.len() < row_budget
                        && let Some(swept) = SweptInstruction::from_decoded(instruction)
                    {
                        let input = remaining.as_ptr() as usize + batch_bytes;
                        run.push(instruction.address, input, prefix, &swept);
                    }
                    batch_bytes += instruction.length;
                    collect_instruction_targets_with_sections(
                        binary,
                        Some(sections),
                        instruction,
                        call_targets,
                        jump_targets,
                        jump_edges,
                    );
                    decoded_count += 1;
                }
                offset = offset.saturating_add(batch_bytes);
                current = current.saturating_add(batch_bytes as u64);
                continue;
            }
        }

        issued += 1;
        match frontend.decode_single_no_pcode(remaining, current, sweep_context) {
            Ok(instruction) if instruction.length > 0 && instruction.length <= remaining.len() => {
                let step = instruction.length;
                collect_instruction_targets_with_sections(
                    binary,
                    Some(sections),
                    &instruction,
                    call_targets,
                    jump_targets,
                    jump_edges,
                );
                decoded_count += 1;
                offset = offset.saturating_add(step);
                current = current.saturating_add(step as u64);
            }
            _ => {
                // Thumb instructions are 2-byte aligned, so resyncing a byte
                // at a time only produces misaligned decodes of the same
                // bytes; step by the architecture's own alignment instead.
                let step = if sweep_context.is_some() { 2 } else { 1 };
                offset = offset.saturating_add(step);
                current = current.saturating_add(step as u64);
            }
        }
    }

    (decoded_count, issued)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_chunk_scan_results_sorts_and_dedups_deterministically() {
        let chunks = vec![
            (
                10,
                12,
                vec![0x3000, 0x1000, 0x3000],
                vec![0x2000],
                vec![(0x1004, 0x2000)],
                SweptRun::new(0x1000, &[]),
            ),
            (
                5,
                6,
                vec![0x2000, 0x1000],
                vec![0x1000, 0x2000],
                vec![(0x1004, 0x2000), (0x1000, 0x1500)],
                SweptRun::new(0x2000, &[]),
            ),
        ];

        let (decoded, issued, calls, jumps, edges, runs) = merge_chunk_scan_results(chunks);
        assert_eq!(decoded, 15);
        assert_eq!(issued, 18);
        assert_eq!(calls, vec![0x1000, 0x2000, 0x3000]);
        assert_eq!(jumps, vec![0x1000, 0x2000]);
        assert_eq!(edges, vec![(0x1000, 0x1500), (0x1004, 0x2000)]);
        assert_eq!(runs.len(), 2);
    }
}
