use std::collections::HashSet;

use fission_loader::LoadedBinary;
use fission_sleigh::runtime::{DecodedFlowKind, PackedContextOverride, RuntimeSleighFrontend};

use super::coverage_decode::{
    COVERAGE_WINDOW_BYTES, CoverageFlow, CoverageInstruction, DecodeCache,
};
use super::ranges::is_in_executable_ranges;
use super::targets::{SectionIndex, normalize_target};
use super::thumb::{decode_context_for_address, image_decode_context};

fn merge_intervals(mut intervals: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    if intervals.is_empty() {
        return intervals;
    }
    intervals.sort_unstable_by_key(|&(start, _)| start);
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if start >= end {
            continue;
        }
        if let Some(last) = merged.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

pub(super) struct InstructionCoverage {
    intervals: Vec<(u64, u64)>,
    known_functions: HashSet<u64>,
    /// Direct call targets the walks decoded, sorted and deduplicated. A
    /// function found after the sweep (a Thumb start a code pointer names in
    /// an ARM image) has calls the sweep never decoded in its mode.
    call_targets: Vec<u64>,
}

impl InstructionCoverage {
    pub(super) fn build(
        binary: &LoadedBinary,
        frontend: &RuntimeSleighFrontend,
        known_functions: &HashSet<u64>,
        executable_ranges: &[(u64, u64)],
        decodes: &DecodeCache,
    ) -> Self {
        use rayon::prelude::*;
        let walks = walk_functions(
            binary,
            frontend,
            known_functions.par_iter(),
            known_functions,
            executable_ranges,
            decodes,
        );
        let mut coverage = Self {
            intervals: Vec::new(),
            known_functions: known_functions.clone(),
            call_targets: Vec::new(),
        };
        coverage.absorb(walks);
        coverage
    }

    /// Merge walks in any order: intervals are sorted and coalesced, call
    /// targets sorted and deduplicated, so how the walks were grouped across
    /// workers does not show in the result.
    fn absorb(&mut self, walks: Vec<FunctionWalk>) {
        let mut all_intervals = std::mem::take(&mut self.intervals);
        for walk in walks {
            all_intervals.extend(walk.boundaries);
            self.call_targets.extend(walk.call_targets);
        }
        self.intervals = merge_intervals(all_intervals);
        self.call_targets.sort_unstable();
        self.call_targets.dedup();
    }

    pub(super) fn call_targets(&self) -> &[u64] {
        &self.call_targets
    }

    /// Walk each new start in parallel against the same set of known
    /// functions, then merge the newly covered instruction ranges once.
    pub(super) fn add_function_starts(
        &mut self,
        binary: &LoadedBinary,
        frontend: &RuntimeSleighFrontend,
        addrs: &[u64],
        executable_ranges: &[(u64, u64)],
        decodes: &DecodeCache,
    ) {
        if addrs.is_empty() {
            return;
        }
        self.known_functions.extend(addrs.iter().copied());
        use rayon::prelude::*;
        let known = &self.known_functions;
        let walks = walk_functions(
            binary,
            frontend,
            addrs.par_iter(),
            known,
            executable_ranges,
            decodes,
        );
        self.absorb(walks);
    }

    pub(super) fn covers(&self, addr: u64) -> bool {
        match self.intervals.binary_search_by(|&(start, end)| {
            if addr < start {
                std::cmp::Ordering::Greater
            } else if addr >= end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        }) {
            Ok(_) => true,
            Err(_) => false,
        }
    }
}

#[cfg(test)]
impl InstructionCoverage {
    pub(super) fn from_raw_boundaries(
        boundaries: Vec<(u64, u64)>,
        known_functions: HashSet<u64>,
    ) -> Self {
        let intervals = merge_intervals(boundaries);
        Self {
            intervals,
            known_functions,
            call_targets: Vec::new(),
        }
    }

    pub(super) fn intervals(&self) -> &[(u64, u64)] {
        &self.intervals
    }
}

/// One walk from `addr` with fresh buffers, as the parallel walks see it.
#[cfg(test)]
pub(super) fn walk_function_boundaries(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    addr: u64,
    known_functions: &HashSet<u64>,
    executable_ranges: &[(u64, u64)],
    decodes: &DecodeCache,
) -> Vec<(u64, u64)> {
    walk_function_boundaries_reusing(
        binary,
        frontend,
        addr,
        known_functions,
        executable_ranges,
        decodes,
        &mut WalkScratch::default(),
    )
}

/// One walk from `addr` with buffers an earlier walk may have used.
#[cfg(test)]
pub(super) fn walk_function_boundaries_reusing(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    addr: u64,
    known_functions: &HashSet<u64>,
    executable_ranges: &[(u64, u64)],
    decodes: &DecodeCache,
    scratch: &mut WalkScratch,
) -> Vec<(u64, u64)> {
    let mut walk = FunctionWalk::default();
    walk_function(
        binary,
        frontend,
        addr,
        known_functions,
        executable_ranges,
        &SectionIndex::from_binary(binary),
        decodes,
        scratch,
        &mut walk,
    );
    walk.boundaries
}

/// What walks from function starts decoded: the instruction ranges they
/// covered and the direct call targets they passed.
#[derive(Default)]
struct FunctionWalk {
    boundaries: Vec<(u64, u64)>,
    call_targets: Vec<u64>,
}

/// Buffers a worker reuses from one walk to the next, emptied at the start
/// of each walk, so a walk allocates only when it outgrows the last one.
#[derive(Default)]
pub(super) struct WalkScratch {
    visited: HashSet<u64>,
    worklist: Vec<u64>,
}

/// Walk every start in parallel. Each rayon fold group shares one
/// [`WalkScratch`] and one [`FunctionWalk`] accumulator, so the result holds
/// one walk per group rather than per start; [`InstructionCoverage::absorb`]
/// does not depend on that grouping.
fn walk_functions<'a>(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    starts: impl rayon::iter::ParallelIterator<Item = &'a u64>,
    known_functions: &HashSet<u64>,
    executable_ranges: &[(u64, u64)],
    decodes: &DecodeCache,
) -> Vec<FunctionWalk> {
    use rayon::prelude::*;
    let sections = SectionIndex::from_binary(binary);
    starts
        .fold(
            || (WalkScratch::default(), FunctionWalk::default()),
            |(mut scratch, mut walk), &addr| {
                walk_function(
                    binary,
                    frontend,
                    addr,
                    known_functions,
                    executable_ranges,
                    &sections,
                    decodes,
                    &mut scratch,
                    &mut walk,
                );
                (scratch, walk)
            },
        )
        .map(|(_, walk)| walk)
        .collect()
}

/// Walk one function from `addr`, appending what it covers to `walk`.
#[allow(clippy::too_many_arguments)]
fn walk_function(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    addr: u64,
    known_functions: &HashSet<u64>,
    executable_ranges: &[(u64, u64)],
    sections: &SectionIndex,
    decodes: &DecodeCache,
    scratch: &mut WalkScratch,
    walk: &mut FunctionWalk,
) {
    let FunctionWalk {
        boundaries,
        call_targets,
    } = walk;
    // The mode the function runs in: the image's, or its own when the loader
    // or a pattern said so.
    let mode_context = decode_context_for_address(binary, frontend, addr, None);
    {
        let WalkScratch { visited, worklist } = scratch;
        visited.clear();
        worklist.clear();
        worklist.push(addr);

        while let Some(curr) = worklist.pop() {
            if visited.contains(&curr) {
                continue;
            }
            if curr != addr
                && (known_functions.contains(&curr)
                    || binary.function_addr_index.contains_key(&curr))
            {
                continue;
            }

            let mut ip = curr;
            let mut covered_end = curr;
            let mut count = 0;
            while count < 4000 {
                if !visited.insert(ip) {
                    break;
                }
                if !is_in_executable_ranges(ip, executable_ranges) {
                    break;
                }
                let Some(bytes) = binary.view_bytes(ip, COVERAGE_WINDOW_BYTES) else {
                    break;
                };
                let instruction = match decodes.get(ip, bytes, mode_context) {
                    Some(swept) => swept.coverage(),
                    None => (|| {
                        let decoded = decodes
                            .decode_single(frontend, bytes, ip, mode_context)
                            .ok()?;
                        if decoded.length == 0 || decoded.length > bytes.len() {
                            return None;
                        }
                        // The single decoder leaves pending commit validation to its caller.
                        if !decoded.pending_context_commits.is_empty() {
                            decodes.decode_one_checked(frontend, bytes, ip, mode_context)?;
                        }
                        CoverageInstruction::from_decoded(&decoded)
                    })(),
                };
                let Some(instruction) = instruction else {
                    break;
                };
                let Some(next_ip) = ip.checked_add(instruction.length) else {
                    break;
                };
                covered_end = next_ip;
                count += 1;

                match instruction.flow {
                    CoverageFlow::Stop => break,
                    CoverageFlow::Call(target) => {
                        let target = normalize_target(binary, target);
                        call_targets.push(target);
                        if decodes.is_no_return_target(binary, target) {
                            break;
                        }
                    }
                    CoverageFlow::ConditionalJump(target) => {
                        let target = normalize_target(binary, target);
                        let in_same_section =
                            binary.sections.is_empty() || sections.same_section(ip, target);
                        if is_in_executable_ranges(target, executable_ranges)
                            && !known_functions.contains(&target)
                            && !binary.function_addr_index.contains_key(&target)
                            && in_same_section
                        {
                            worklist.push(target);
                        }
                    }
                    CoverageFlow::Fallthrough => {}
                }
                ip = next_ip;
            }
            // Keep the union of the contiguous run, leaving branch gaps clear.
            if covered_end > curr {
                boundaries.push((curr, covered_end));
            }
        }
    }
}

fn is_x86(binary: &LoadedBinary) -> bool {
    binary
        .architecture
        .as_ref()
        .is_some_and(|arch| arch.processor == "x86")
}

/// Most literal-pool slots walked back over before a start. An A32 `ldr rX,
/// [pc, #imm12]` reaches 4 KiB, so a pool its function loads from holds at
/// most 1024 words.
const MAX_LITERAL_POOL_SLOTS: usize = 1024;

/// Whether code can end right before `addr`, so a function can start there.
///
/// It can when the instruction ending at `addr` leaves no fall-through: a
/// return, an unconditional jump, or a call to a function that does not
/// return. A function also often starts right after the literal pool of the
/// one before it -- data words that function's own instructions load
/// PC-relatively, which decode as arbitrary instructions. Each word the sweep
/// saw loaded that way is stepped over, and the code before the pool must end
/// in the same way. When a frontend is unavailable, only the architecture's
/// alignment is checked.
///
/// Limit: the walk steps over whole slots only. A Thumb pool is word-aligned,
/// so code ending on a halfword boundary is followed by a 2-byte pad no
/// instruction loads; a start behind such a pad is not proven here.
fn non_x86_function_boundary(
    binary: &LoadedBinary,
    decoder: Option<(&RuntimeSleighFrontend, &DecodeCache)>,
    decode_context: Option<PackedContextOverride>,
    addr: u64,
) -> bool {
    let Some(alignment) = instruction_alignment(binary) else {
        return true;
    };
    if addr % alignment != 0 {
        return false;
    }
    let Some((frontend, decodes)) = decoder else {
        return true;
    };
    // A word an instruction loads as data is data, whatever it decodes as.
    if decodes.is_literal_slot(addr) {
        return false;
    }
    let mut end = addr;
    for _ in 0..=MAX_LITERAL_POOL_SLOTS {
        if ends_without_fallthrough(binary, frontend, decodes, decode_context, alignment, end) {
            return true;
        }
        // A slot is a word, or a doubleword whose first word is the one loaded.
        let Some(slot) = [4u64, 8].into_iter().find_map(|size| {
            end.checked_sub(size)
                .filter(|&slot| decodes.is_literal_slot(slot))
        }) else {
            return false;
        };
        end = slot;
    }
    false
}

/// Whether an instruction ending exactly at `end` stops straight-line flow.
fn ends_without_fallthrough(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    decodes: &DecodeCache,
    decode_context: Option<PackedContextOverride>,
    alignment: u64,
    end: u64,
) -> bool {
    // Widths an instruction of this architecture can have, smallest first.
    let widths: &[u64] = if alignment == 2 { &[2, 4] } else { &[4] };
    widths.iter().any(|width| {
        let Some(start) = end.checked_sub(*width) else {
            return false;
        };
        let Some(bytes) = binary.view_bytes(start, *width as usize) else {
            return false;
        };
        let Some(instruction) = decodes.instruction(frontend, start, bytes, decode_context) else {
            return false;
        };
        if u64::from(instruction.length) != *width {
            return false;
        }
        match instruction.flow_kind {
            DecodedFlowKind::Return | DecodedFlowKind::Jump => true,
            DecodedFlowKind::Call => instruction.call_target().is_some_and(|target| {
                decodes.is_no_return_target(binary, normalize_target(binary, target))
            }),
            _ => false,
        }
    })
}

/// Byte alignment every instruction of this architecture starts on, where it
/// has a fixed one. `None` for a variable-length architecture, whose
/// instructions may begin anywhere.
fn instruction_alignment(binary: &LoadedBinary) -> Option<u64> {
    let arch = binary.architecture.as_ref()?;
    match arch.processor.as_str() {
        // Thumb is 2-byte aligned and ARM mode 4; take the weaker of the two
        // rather than guess the mode, since a Thumb image's addresses do not
        // say which they are.
        "ARM" => Some(2),
        "AARCH64" | "MIPS" | "PowerPC" | "Sparc" | "RISCV" | "Loongarch" => Some(4),
        _ => None,
    }
}

/// Check for evidence of an instruction boundary before a possible function start.
/// The x86 path recognizes padding and terminating opcodes. Other processors
/// use the architecture's alignment and, when available, its SLEIGH decoder.
pub(super) fn is_plausible_function_boundary(
    binary: &LoadedBinary,
    decoder: Option<(&RuntimeSleighFrontend, &DecodeCache)>,
    addr: u64,
) -> bool {
    if !is_x86(binary) {
        let decode_context = decoder.and_then(|(f, _)| image_decode_context(binary, f));
        return non_x86_function_boundary(binary, decoder, decode_context, addr);
    }
    // Look back up to 16 bytes to find a boundary
    let mut check_addr = addr;
    let mut skipped = 0;
    while skipped < 16 && check_addr > 0 {
        check_addr -= 1;
        let Some(byte_slice) = binary.view_bytes(check_addr, 1) else {
            break;
        };
        let b = byte_slice[0];
        if b == 0xcc || b == 0x90 {
            skipped += 1;
            continue;
        }

        // We found a non-padding byte `b` at `check_addr`.
        // Check if the instruction ending at `check_addr` is a terminator.

        // 1. RET (0xc3)
        if b == 0xc3 {
            return true;
        }

        // 2. RET imm16 (0xc2 xx xx): last byte at check_addr, opcode at check_addr-2
        if check_addr >= 2 {
            if let Some(op) = binary.view_bytes(check_addr - 2, 1) {
                if op[0] == 0xc2 {
                    return true;
                }
            }
        }

        // 3. JMP short (0xeb xx): opcode at check_addr-1
        if check_addr >= 1 {
            if let Some(op) = binary.view_bytes(check_addr - 1, 1) {
                if op[0] == 0xeb {
                    return true;
                }
            }
        }

        // 4. JMP near (0xe9 xx xx xx xx): opcode at check_addr-4
        if check_addr >= 4 {
            if let Some(op) = binary.view_bytes_exact(check_addr - 4, 5) {
                if op[0] == 0xe9
                    && let Some(next_ip) = check_addr.checked_add(1)
                {
                    let rel32 = i32::from_le_bytes([op[1], op[2], op[3], op[4]]);
                    if let Some(target) = next_ip.checked_add_signed(i64::from(rel32)) {
                        let exec_ranges = super::ranges::executable_ranges(binary);
                        if is_in_executable_ranges(target, &exec_ranges) {
                            return true;
                        }
                    }
                }
            }
        }

        // 5. CALL near (0xe8 xx xx xx xx): opcode at check_addr-4
        //    CALL-terminated code is a valid boundary: the callee returns to
        //    the following byte, but the compiler may place a new subroutine there.
        if check_addr >= 4 {
            if let Some(op) = binary.view_bytes_exact(check_addr - 4, 5) {
                if op[0] == 0xe8
                    && let Some(next_ip) = check_addr.checked_add(1)
                {
                    let rel32 = i32::from_le_bytes([op[1], op[2], op[3], op[4]]);
                    if let Some(target) = next_ip.checked_add_signed(i64::from(rel32)) {
                        let exec_ranges = super::ranges::executable_ranges(binary);
                        if is_in_executable_ranges(target, &exec_ranges) {
                            return true;
                        }
                    }
                }
            }
        }

        // 6. JMP/CALL indirect via ModRM ff/2, ff/4, ff/d0..ff/d3 etc.
        //    These encode as: FF /4 (JMP [mem]) or FF /2 (CALL [mem])
        //    Min 2 bytes (FF D0), max 6 bytes (FF 15 addr32) before check_addr.
        // FF D0..FF D3 (CALL r/m32 with register operand), 2 bytes: opcode at check_addr-1
        if check_addr >= 1 {
            if let Some(op) = binary.view_bytes_exact(check_addr - 1, 2) {
                if op[0] == 0xff {
                    let modrm = op[1];
                    let reg = (modrm >> 3) & 0x7;
                    // /2 = CALL r/m, /4 = JMP r/m
                    if (reg == 2 || reg == 4) && (modrm >> 6) == 3 {
                        return true;
                    }
                }
            }
        }
        // FF /2 or FF /4 with ModRM+SIB (3-6 bytes): check a few offsets
        for back in [2usize, 5, 6] {
            if check_addr >= back as u64 {
                let op_addr = check_addr - back as u64;
                if let Some(op) = binary.view_bytes(op_addr, 1) {
                    if op[0] == 0xff
                        && let Some(mrm_addr) = op_addr.checked_add(1)
                        && let Some(mrm) = binary.view_bytes(mrm_addr, 1)
                    {
                        let reg = (mrm[0] >> 3) & 0x7;
                        if reg == 2 || reg == 4 {
                            return true;
                        }
                    }
                }
            }
        }

        break;
    }

    // If we skipped at least 4 bytes of padding, accept it even if we couldn't
    // resolve the preceding terminator opcode.
    if skipped >= 4 {
        return true;
    }

    false
}
