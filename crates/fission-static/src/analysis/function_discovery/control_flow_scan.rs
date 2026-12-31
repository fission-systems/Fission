use fission_loader::LoadedBinary;
use fission_sleigh::runtime::{
    DecodedFlowKind, DecodedInstruction, DecodedReferenceKind, PackedContextOverride, Resync,
    RuntimeSleighFrontend,
};

use super::coverage_decode::{
    COVERAGE_WINDOW_BYTES, DecodeCache, MAX_RUN_BYTES, MAX_SWEPT_ROWS, SweptInstruction, SweptRun,
    literal_words,
};
use super::discovery_diag_enabled;
use super::ranges::{executable_ranges, is_in_executable_ranges};
use super::targets::{collect_instruction_targets, normalize_target, same_section};
use super::thumb::image_decode_context;

pub(super) struct ControlFlowReferences {
    pub(super) decoded_instruction_count: usize,
    pub(super) call_targets: Vec<u64>,
    pub(super) direct_call_targets: Vec<u64>,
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

/// What the sweep's instructions say about addresses other than their own
/// flow targets.
#[derive(Default)]
pub(super) struct SweptDataFacts {
    direct_call_targets: Vec<u64>,
    /// Executable-section addresses an instruction reads as data through a
    /// PC-relative operand: literal-pool slots.
    pub(super) literal_slots: Vec<u64>,
    /// Further words of literal pools that loads read
    /// ([`literal_words`]), for the extent walk.
    pub(super) literal_words: Vec<u64>,
    /// Conditional branches as `(destination, branch address)`.
    pub(super) conditional_branches: Vec<(u64, u64)>,
    /// Direct unconditional jumps as `(end of the jump, destination)`.
    pub(super) jumps: Vec<(u64, u64)>,
}

impl SweptDataFacts {
    fn append(&mut self, other: &mut Self) {
        self.direct_call_targets
            .append(&mut other.direct_call_targets);
        self.literal_slots.append(&mut other.literal_slots);
        self.literal_words.append(&mut other.literal_words);
        self.conditional_branches
            .append(&mut other.conditional_branches);
        self.jumps.append(&mut other.jumps);
    }

    /// Record the literal-pool words `instruction`, at the start of `bytes`,
    /// reads beyond its slot.
    fn collect_literal_words(
        &mut self,
        binary: &LoadedBinary,
        frontend: &RuntimeSleighFrontend,
        instruction: &DecodedInstruction,
        bytes: &[u8],
        context: Option<PackedContextOverride>,
        executable_ranges: &[(u64, u64)],
    ) {
        self.literal_words.extend(
            literal_words(binary, frontend, instruction, bytes, context)
                .into_iter()
                .filter(|&word| is_in_executable_ranges(word, executable_ranges)),
        );
    }

    /// Record what `instruction` says. A branch names its destination; a
    /// conditional branch to the next instruction (a skip over one
    /// instruction) is no edge. A `RipRelativeAddress` operand that lands in
    /// an executable section names a literal slot, whatever the instruction's
    /// flow. The decoder gives that kind only to instructions with no flow
    /// target: a jump, conditional branch or call labels a PC-relative
    /// operand as its `BranchTarget`/`CallTarget`, which cannot be told from
    /// a destination here. So a pool word loaded only by a predicated load
    /// that decodes as a conditional branch, or by `ldr pc, [pc, #x]`, is not
    /// a slot here; predication that is not control flow decodes flow-free.
    pub(super) fn collect(
        &mut self,
        binary: &LoadedBinary,
        instruction: &DecodedInstruction,
        executable_ranges: &[(u64, u64)],
    ) {
        let fall_through = instruction.address.wrapping_add(instruction.length as u64);
        match (instruction.flow_kind, instruction.direct_target) {
            (DecodedFlowKind::Call, Some(target)) => {
                let target = normalize_target(binary, target);
                if is_in_executable_ranges(target, executable_ranges) {
                    self.direct_call_targets.push(target);
                }
            }
            (DecodedFlowKind::ConditionalJump, Some(target)) if target != fall_through => {
                self.conditional_branches
                    .push((normalize_target(binary, target), instruction.address));
            }
            (DecodedFlowKind::Jump, Some(target)) => {
                self.jumps
                    .push((fall_through, normalize_target(binary, target)));
            }
            _ => {}
        }
        for reference in &instruction.references {
            // `MemoryAddress` is also a base-plus-displacement operand
            // (`[r1, #0x20]`), whose displacement alone names no address.
            if reference.kind != DecodedReferenceKind::RipRelativeAddress {
                continue;
            }
            let target = normalize_target(binary, reference.target);
            if is_in_executable_ranges(target, executable_ranges) {
                self.literal_slots.push(target);
            }
        }
    }
}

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
    let executable_ranges = executable_ranges(binary);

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

    // Every later pass decodes these instructions again; keep them, within a
    // bound spread across the chunks by size.
    let (total_decoded, issued, call_targets, jump_targets, jump_edges, runs, mut facts) = chunks
        .into_par_iter()
        .map(|chunk| {
            let mut local_calls = Vec::with_capacity(4096);
            let mut local_jumps = Vec::with_capacity(4096);
            let mut local_edges = Vec::with_capacity(1024);
            let mut local_facts = SweptDataFacts::default();
            let mut run = SweptRun::new(chunk.virtual_address, chunk.bytes);
            let row_budget =
                chunk.bytes.len().saturating_mul(MAX_SWEPT_ROWS) / total_executable_bytes;
            let (count, issued) = scan_section_references(
                binary,
                frontend,
                chunk.bytes,
                chunk.virtual_address,
                sweep_context,
                &mut local_calls,
                &mut local_jumps,
                &mut local_edges,
                &mut local_facts,
                &executable_ranges,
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
            (
                count,
                issued,
                local_calls,
                local_jumps,
                local_edges,
                vec![run],
                local_facts,
            )
        })
        .reduce(
            || {
                (
                    0usize,
                    0usize,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    SweptDataFacts::default(),
                )
            },
            |(
                count_a,
                issued_a,
                mut calls_a,
                mut jumps_a,
                mut edges_a,
                mut runs_a,
                mut facts_a,
            ),
             (
                count_b,
                issued_b,
                mut calls_b,
                mut jumps_b,
                mut edges_b,
                mut runs_b,
                mut facts_b,
            )| {
                calls_a.append(&mut calls_b);
                calls_a.sort_unstable();
                calls_a.dedup();

                jumps_a.append(&mut jumps_b);
                jumps_a.sort_unstable();
                jumps_a.dedup();

                edges_a.append(&mut edges_b);
                edges_a.sort_unstable();
                edges_a.dedup();

                runs_a.append(&mut runs_b);
                facts_a.append(&mut facts_b);
                (
                    count_a + count_b,
                    issued_a + issued_b,
                    calls_a,
                    jumps_a,
                    edges_a,
                    runs_a,
                    facts_a,
                )
            },
        );

    let decodes = DecodeCache::new(sweep_context, runs, issued)
        .with_literal_slots(facts.literal_slots)
        .with_literal_words(facts.literal_words)
        .with_branches(facts.conditional_branches, facts.jumps);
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
            "DISCOVERY_DIAG: coverage_records={} with_target={targets} bytes={bytes} literal_slots={}",
            decodes.len(),
            decodes.literal_slot_count()
        );
    }

    facts.direct_call_targets.sort_unstable();
    facts.direct_call_targets.dedup();
    ControlFlowReferences {
        decoded_instruction_count: total_decoded,
        call_targets,
        direct_call_targets: facts.direct_call_targets,
        jump_targets,
        jump_edges,
        decodes,
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_section_references(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    bytes: &[u8],
    base_address: u64,
    sweep_context: Option<PackedContextOverride>,
    call_targets: &mut Vec<u64>,
    jump_targets: &mut Vec<u64>,
    jump_edges: &mut Vec<(u64, u64)>,
    facts: &mut SweptDataFacts,
    executable_ranges: &[(u64, u64)],
    run: &mut SweptRun,
    row_budget: usize,
) -> (usize, usize) {
    let mut decoded_count = 0usize;
    // Decodes issued: one per instruction a window returned, one per window
    // that failed outright, one per single decode.
    let mut issued = 0usize;
    let mut offset = 0usize;
    let mut current = base_address;
    let mut resync = Resync::new(frontend.instruction_alignment());
    let mut last_auipc: Option<Auipc> = None;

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
                    facts.collect_literal_words(
                        binary,
                        frontend,
                        instruction,
                        remaining.get(batch_bytes..).unwrap_or_default(),
                        sweep_context,
                        executable_ranges,
                    );
                    batch_bytes += instruction.length;
                    resync.absorb(instruction.length);
                    collect_instruction_targets(
                        binary,
                        instruction,
                        call_targets,
                        jump_targets,
                        jump_edges,
                    );
                    collect_pc_rel_pair_target(
                        binary,
                        instruction,
                        &mut last_auipc,
                        executable_ranges,
                        call_targets,
                        jump_targets,
                        jump_edges,
                    );
                    facts.collect(binary, instruction, executable_ranges);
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
                resync.absorb(step);
                collect_instruction_targets(
                    binary,
                    &instruction,
                    call_targets,
                    jump_targets,
                    jump_edges,
                );
                collect_pc_rel_pair_target(
                    binary,
                    &instruction,
                    &mut last_auipc,
                    executable_ranges,
                    call_targets,
                    jump_targets,
                    jump_edges,
                );
                facts.collect(binary, &instruction, executable_ranges);
                facts.collect_literal_words(
                    binary,
                    frontend,
                    &instruction,
                    remaining,
                    sweep_context,
                    executable_ranges,
                );
                decoded_count += 1;
                offset = offset.saturating_add(step);
                current = current.saturating_add(step as u64);
            }
            _ => {
                // Step by the stream's own grain, never below the language's
                // instruction alignment. A byte at a time decoded A32 words
                // from the middle, and the branch targets of those decodes
                // point into the middle of real instructions, where candidate
                // validation's offcut check then rejects real functions.
                let step = resync.step();
                offset = offset.saturating_add(step);
                current = current.saturating_add(step as u64);
            }
        }
    }

    (decoded_count, issued)
}

/// Accumulate the target of a two-instruction PC-relative call or jump that
/// `instruction` completes, by the rules
/// [`collect_instruction_targets`] applies to one-instruction flow.
fn collect_pc_rel_pair_target(
    binary: &LoadedBinary,
    instruction: &DecodedInstruction,
    last_auipc: &mut Option<Auipc>,
    executable_ranges: &[(u64, u64)],
    call_targets: &mut Vec<u64>,
    jump_targets: &mut Vec<u64>,
    jump_edges: &mut Vec<(u64, u64)>,
) {
    let Some((target, is_call)) = resolve_pc_rel_pair_target(instruction, last_auipc) else {
        return;
    };
    let target = normalize_target(binary, target);
    if !is_in_executable_ranges(target, executable_ranges) {
        return;
    }
    if is_call {
        call_targets.push(target);
        return;
    }
    jump_edges.push((instruction.address, target));
    if instruction.address.abs_diff(target) > 512
        || !same_section(binary, instruction.address, target)
    {
        jump_targets.push(target);
    }
}

/// An `auipc` the sweep has just read.
#[derive(Clone, Copy)]
pub(super) struct Auipc {
    address: u64,
    rd: u32,
    value: u64,
}

/// Pair an adjacent RISC-V `auipc rd, imm20` with a following `jalr rd, rs1, imm12`
/// (including `jr imm12(rs1)`) so two-instruction PC-relative calls and tail
/// jumps surface in linear discovery even when `operands_text` is empty (as in
/// the fast no-pcode sweep) and when section headers are stripped.
///
/// A pair whose target is its own `auipc` is refused: that is what the two
/// zero immediates of a call still waiting for its relocation spell, in a
/// relocatable object, and the address is inside the calling function.
pub(super) fn resolve_pc_rel_pair_target(
    instruction: &DecodedInstruction,
    last_auipc: &mut Option<Auipc>,
) -> Option<(u64, bool)> {
    // Any instruction ends the previous `auipc`'s turn.
    let auipc = last_auipc.take();
    let word = u32::from_le_bytes(instruction.bytes.as_slice().try_into().ok()?);
    match instruction.mnemonic.as_str() {
        "auipc" if (word & 0x7f) == 0x17 => {
            let upper = i64::from((word & 0xffff_f000) as i32);
            *last_auipc = Some(Auipc {
                address: instruction.address,
                rd: (word >> 7) & 0x1f,
                value: instruction.address.wrapping_add_signed(upper),
            });
            None
        }
        "jalr" | "jr" if (word & 0x7f) == 0x67 && ((word >> 12) & 0x7) == 0 => {
            let auipc = auipc?;
            // Bytes that did not decode may lie between the two.
            let adjacent = auipc.address.checked_add(4) == Some(instruction.address);
            if !adjacent || (word >> 15) & 0x1f != auipc.rd {
                return None;
            }
            let lower = i64::from((word as i32) >> 20);
            let target = auipc.value.wrapping_add_signed(lower) & !1;
            let links = (word >> 7) & 0x1f != 0;
            (target != auipc.address).then_some((target, links))
        }
        _ => None,
    }
}
