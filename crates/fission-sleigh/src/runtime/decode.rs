use super::*;

/// How a [`RuntimeSleighFrontend::decode_run`] stretch ended.
pub(crate) enum DecodeRunEnd {
    /// The offset reached the stop offset (or the window end).
    Reached,
    /// A decode error after the first instruction: the sweep ends here.
    Stopped,
    /// An error that fails the whole window.
    Failed(anyhow::Error),
}

/// Instructions decoded by one [`RuntimeSleighFrontend::decode_run`].
pub(crate) struct DecodeRun {
    pub(crate) instructions: Vec<DecodedInstruction>,
    /// Window offset of each instruction, ascending.
    pub(crate) offsets: Vec<usize>,
    /// Offset of the first byte not consumed.
    pub(crate) end_offset: usize,
    pub(crate) end: DecodeRunEnd,
    /// Context commits queued by this run, for the next one.
    pub(crate) pending: std::collections::BTreeMap<u64, PackedContextOverride>,
    /// The flowing context (`.sla` `flow` bits a commit set along the linear
    /// stream) after this run, for the next one: like `pending`, state the
    /// stream carries across a seam.
    pub(crate) flowing: Option<PackedContextOverride>,
    /// Whether any instruction in the run queued a context commit.
    pub(crate) saw_commits: bool,
    /// Speculative runs only: offsets where decoding failed and was resumed
    /// one byte on. `Some` is an error that fails the whole window if the real
    /// stream reaches it; `None` ends the sweep there.
    pub(crate) errors: Vec<(usize, Option<anyhow::Error>)>,
    /// The run stopped because it reached an offset in its `join` set.
    pub(crate) joined: bool,
    /// Resyncing runs only: `[start, end)` window offsets nothing decoded
    /// from, ascending. `end` is where the run went on (or stopped).
    pub(crate) gaps: Vec<(usize, usize)>,
    /// The resync state after this run, for the next one.
    pub(crate) resync: Option<Resync>,
}

/// How a resyncing sweep steps over bytes nothing decodes from.
///
/// A linear sweep that meets bytes no constructor matches (an ARM literal
/// pool, a jump table, padding) used to end there, losing the rest of the
/// section. A resyncing sweep records the bytes as a gap and goes on.
///
/// It never steps by less than the language's instruction alignment, and,
/// once it has decoded instructions, by the greatest common divisor of their
/// lengths: every instruction start the stream has produced lies on that
/// lattice, so a resync stays on it rather than decoding from the middle of
/// what the stream's own grain says is one unit. That is 4 for a stream of
/// A32 or A64 code, 2 for Thumb, 1 for x86, read from the instructions
/// themselves rather than from a per-ISA table. Nothing is guessed: each
/// probe is an ordinary decode, and a probe that matches nothing extends the
/// gap.
#[derive(Clone, Copy, Debug)]
pub struct Resync {
    alignment: usize,
    /// GCD of the lengths decoded so far; 0 before the first instruction.
    grain: usize,
}

impl Resync {
    /// A sweep of a language with this instruction alignment (see
    /// [`RuntimeSleighFrontend::instruction_alignment`]).
    pub fn new(alignment: usize) -> Self {
        Self {
            alignment: alignment.max(1),
            grain: 0,
        }
    }

    /// Bytes to step past an offset nothing decodes from.
    pub fn step(self) -> usize {
        if self.grain == 0 {
            self.alignment
        } else {
            self.grain / gcd(self.grain, self.alignment) * self.alignment
        }
    }

    /// Record a decoded instruction of `length` bytes.
    pub fn absorb(&mut self, length: usize) {
        self.grain = gcd(self.grain, length);
    }
}

fn gcd(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// Append `more` to `gaps`, joining a gap that continues the last one.
fn extend_gaps(gaps: &mut Vec<(usize, usize)>, more: Vec<(usize, usize)>) {
    for (start, end) in more {
        match gaps.last_mut() {
            Some(last) if last.1 >= start => last.1 = last.1.max(end),
            _ => gaps.push((start, end)),
        }
    }
}

/// Bytes a resyncing sweep could not decode, as one address range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UndecodedRange {
    pub address: u64,
    pub length: u64,
}

/// The result of [`RuntimeSleighFrontend::decode_window_resyncing`].
#[derive(Debug, Clone, PartialEq)]
pub struct ResyncSweep {
    pub instructions: Vec<DecodedInstruction>,
    /// Stretches no instruction was decoded from, ascending and disjoint.
    pub undecoded: Vec<UndecodedRange>,
}

impl ResyncSweep {
    fn from_offsets(
        address: u64,
        instructions: Vec<DecodedInstruction>,
        gaps: Vec<(usize, usize)>,
    ) -> Self {
        Self {
            instructions,
            undecoded: gaps
                .into_iter()
                .map(|(start, end)| UndecodedRange {
                    address: address.wrapping_add(start as u64),
                    length: (end - start) as u64,
                })
                .collect(),
        }
    }
}

/// State of one speculative piece while workers and the merge overlap.
enum DecodePiece {
    Pending,
    Skipped,
    Done(DecodeRun),
    Taken,
}

/// Why one decode step produced no instruction.
enum DecodeStepError {
    /// The decoder matched nothing (or could not lift): the end of a sweep.
    NoMatch(anyhow::Error),
    /// Anything that fails the whole window.
    Fail(anyhow::Error),
}

/// Merge a baseline context override with a pending per-address `globalset` commit.
///
/// Pending bits override the baseline bits they mask while preserving any
/// uncommitted baseline mode bits (such as ARM Thumb `TMode`).
fn merge_base_and_pending_override(
    base: Option<PackedContextOverride>,
    pending: Option<PackedContextOverride>,
) -> Option<PackedContextOverride> {
    match (base, pending) {
        (Some(base), Some(pending)) => Some(base.merge_override(pending)),
        (Some(base), None) => Some(base),
        (None, Some(pending)) => Some(pending),
        (None, None) => None,
    }
}

/// Queue the instruction's context commits, update the flowing stream context,
/// and step past it.
fn advance_after(
    flow_masks: &[u32],
    pending_overrides: &mut std::collections::BTreeMap<u64, PackedContextOverride>,
    flowing_override: &mut Option<PackedContextOverride>,
    saw_commits: &mut bool,
    instruction: &DecodedInstruction,
    current: u64,
    offset: usize,
) -> Result<(u64, usize)> {
    apply_decode_step_context_commits(
        flow_masks,
        pending_overrides,
        flowing_override,
        saw_commits,
        &instruction.pending_context_commits,
        current,
    )?;
    let step = instruction.length;
    let next_current = checked_instruction_fallthrough(current, step as u64)?;
    let next_offset = offset
        .checked_add(step)
        .ok_or_else(|| anyhow!("decode byte offset overflowed at 0x{next_current:x}"))?;
    Ok((next_current, next_offset))
}

/// Merge target-specific `pending_at_current` and `flowing_override` at `current`,
/// promoting any flowing bits from `pending_at_current` into `flowing_override`.
fn effective_decode_step_override(
    flow_masks: &[u32],
    base_context: Option<PackedContextOverride>,
    flowing_override: &mut Option<PackedContextOverride>,
    pending_at_current: Option<PackedContextOverride>,
) -> Option<PackedContextOverride> {
    if let Some(pending_flow) = pending_at_current.and_then(|p| p.retain_flow_mask(flow_masks)) {
        *flowing_override = merge_base_and_pending_override(*flowing_override, Some(pending_flow));
    }
    merge_base_and_pending_override(
        merge_base_and_pending_override(base_context, *flowing_override),
        pending_at_current,
    )
}

/// Record commits from decoding `current`, flowing self-targeted commits forward
/// when their context bits are marked `flow` in `.sla`.
fn apply_decode_step_context_commits(
    flow_masks: &[u32],
    pending_overrides: &mut std::collections::BTreeMap<u64, PackedContextOverride>,
    flowing_override: &mut Option<PackedContextOverride>,
    saw_commits: &mut bool,
    pending_commits: &[(u64, u32, u32, u32)],
    current: u64,
) -> Result<()> {
    for &(target_addr, word_index, mask_u32, value_u32) in pending_commits {
        let flow_word = flow_masks.get(word_index as usize).copied().unwrap_or(0);
        let flow_mask = mask_u32 & flow_word;
        if target_addr == current {
            if flow_mask != 0 {
                *saw_commits = true;
                let entry = flowing_override.get_or_insert_with(PackedContextOverride::default);
                entry.merge_commit_word(word_index, flow_mask, value_u32)?;
            }
        } else {
            *saw_commits = true;
            let entry = pending_overrides.entry(target_addr).or_default();
            entry.merge_commit_word(word_index, mask_u32, value_u32)?;
        }
    }
    Ok(())
}

impl DecodeRun {
    fn empty() -> Self {
        Self {
            instructions: Vec::new(),
            offsets: Vec::new(),
            end_offset: 0,
            end: DecodeRunEnd::Reached,
            pending: std::collections::BTreeMap::new(),
            flowing: None,
            saw_commits: false,
            errors: Vec::new(),
            joined: false,
            gaps: Vec::new(),
            resync: None,
        }
    }
}

const MAX_DECODE_THREADS: usize = 16;
/// Below this a piece costs more to hand off than to decode.
const MIN_DECODE_CHUNK_BYTES: usize = 16 * 1024;
/// A decode worker must not get less stack than the thread that used to do
/// the whole sweep; the pages are only committed when touched.
const DECODE_WORKER_STACK_BYTES: usize = 64 * 1024 * 1024;

impl RuntimeSleighFrontend {
    pub fn decode_and_lift(&self, bytes: &[u8], address: u64) -> Result<Vec<PcodeOp>> {
        let (ops, _) = self.decode_and_lift_with_len(bytes, address)?;
        Ok(ops)
    }

    pub fn decode_and_lift_with_details(
        &self,
        bytes: &[u8],
        address: u64,
    ) -> Result<(Vec<PcodeOp>, u64, RuntimeExecutionDetails)> {
        self.decode_and_lift_with_context_override(bytes, address, None)
    }

    pub fn decode_and_lift_with_context_override(
        &self,
        bytes: &[u8],
        address: u64,
        context_override: Option<PackedContextOverride>,
    ) -> Result<(Vec<PcodeOp>, u64, RuntimeExecutionDetails)> {
        if bytes.is_empty() {
            return Err(RuntimeSleighError::DecodeNoMatch {
                language: self.entry.entry_id.clone(),
                address,
            }
            .into());
        }
        match self.status {
            RuntimeFrontendStatus::RegisteredCompileOnly => {
                Err(RuntimeSleighError::UnsupportedGeneratedSemantic {
                    language: self.entry.entry_id.clone(),
                    status: self.status,
                }
                .into())
            }
            RuntimeFrontendStatus::ExecutableCandidate => engine::decode_and_lift_with_details(
                &self.entry,
                self.engine,
                self.compiled.as_ref().ok_or_else(|| {
                    anyhow!("missing compiled frontend for {}", self.entry.entry_id)
                })?,
                bytes,
                address,
                context_override,
            ),
        }
    }

    pub fn decode_instruction_and_lift_with_context_override(
        &self,
        bytes: &[u8],
        address: u64,
        context_override: Option<PackedContextOverride>,
    ) -> Result<(
        DecodedInstruction,
        Vec<PcodeOp>,
        u64,
        RuntimeExecutionDetails,
    )> {
        self.decode_instruction_and_lift_reading(bytes, address, context_override, None)
    }

    /// [`Self::decode_instruction_and_lift_with_context_override`], recording
    /// into `reads` (when given) what the lift read.
    pub(super) fn decode_instruction_and_lift_reading<'a>(
        &self,
        bytes: &'a [u8],
        address: u64,
        context_override: Option<PackedContextOverride>,
        reads: Option<&'a spine::compiled_table::LiftReads>,
    ) -> Result<(
        DecodedInstruction,
        Vec<PcodeOp>,
        u64,
        RuntimeExecutionDetails,
    )> {
        if bytes.is_empty() {
            return Err(RuntimeSleighError::DecodeNoMatch {
                language: self.entry.entry_id.clone(),
                address,
            }
            .into());
        }
        match self.status {
            RuntimeFrontendStatus::RegisteredCompileOnly => {
                Err(RuntimeSleighError::UnsupportedGeneratedSemantic {
                    language: self.entry.entry_id.clone(),
                    status: self.status,
                }
                .into())
            }
            RuntimeFrontendStatus::ExecutableCandidate => {
                let compiled = self.compiled.as_ref().ok_or_else(|| {
                    anyhow!("missing compiled frontend for {}", self.entry.entry_id)
                })?;
                match reads {
                    Some(reads) => engine::decode_instruction_and_lift_tracked(
                        &self.entry,
                        self.engine,
                        compiled,
                        bytes,
                        address,
                        context_override,
                        reads,
                    ),
                    None => engine::decode_instruction_and_lift_with_details(
                        &self.entry,
                        self.engine,
                        compiled,
                        bytes,
                        address,
                        context_override,
                    ),
                }
            }
        }
    }

    /// Decode the instruction at `address` starting at byte 0 of
    /// `instruction_bytes`, while p-code emission may read the wider
    /// `window_bytes` rooted at `window_base` (for example a packet's earlier
    /// words in a CROSSBUILD target). Returns only the p-code, length and
    /// execution details.
    pub fn decode_and_lift_in_window_with_context_override(
        &self,
        instruction_bytes: &[u8],
        address: u64,
        window_bytes: &[u8],
        window_base: u64,
        context_override: Option<PackedContextOverride>,
    ) -> Result<(Vec<PcodeOp>, u64, RuntimeExecutionDetails)> {
        let (_instruction, ops, len, details) = self
            .decode_instruction_and_lift_reading_in_window(
                instruction_bytes,
                address,
                window_bytes,
                window_base,
                context_override,
                None,
                None,
            )?;
        Ok((ops, len, details))
    }

    /// [`Self::decode_and_lift_in_window_with_context_override`], with the
    /// decoded instruction-start context override by address for the enclosing
    /// block, so a CROSSBUILD target earlier in the same packet binds under its
    /// own context.
    #[allow(clippy::too_many_arguments)]
    pub fn decode_and_lift_in_window_with_context_history(
        &self,
        instruction_bytes: &[u8],
        address: u64,
        window_bytes: &[u8],
        window_base: u64,
        context_override: Option<PackedContextOverride>,
        crossbuild_contexts: &std::collections::BTreeMap<u64, PackedContextOverride>,
    ) -> Result<(Vec<PcodeOp>, u64, RuntimeExecutionDetails)> {
        let (_instruction, ops, len, details) = self
            .decode_instruction_and_lift_reading_in_window(
                instruction_bytes,
                address,
                window_bytes,
                window_base,
                context_override,
                None,
                Some(crossbuild_contexts),
            )?;
        Ok((ops, len, details))
    }

    /// Decode the instruction at `address` starting at byte 0 of
    /// `instruction_bytes`, while p-code emission may read the wider
    /// `window_bytes` rooted at `window_base` (CROSSBUILD packet targets and
    /// delay-slot instructions earlier than the current instruction).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn decode_instruction_and_lift_reading_in_window<'a>(
        &self,
        instruction_bytes: &'a [u8],
        address: u64,
        window_bytes: &'a [u8],
        window_base: u64,
        context_override: Option<PackedContextOverride>,
        reads: Option<&'a spine::compiled_table::LiftReads>,
        crossbuild_contexts: Option<&'a std::collections::BTreeMap<u64, PackedContextOverride>>,
    ) -> Result<(
        DecodedInstruction,
        Vec<PcodeOp>,
        u64,
        RuntimeExecutionDetails,
    )> {
        if instruction_bytes.is_empty() {
            return Err(RuntimeSleighError::DecodeNoMatch {
                language: self.entry.entry_id.clone(),
                address,
            }
            .into());
        }
        match self.status {
            RuntimeFrontendStatus::RegisteredCompileOnly => {
                Err(RuntimeSleighError::UnsupportedGeneratedSemantic {
                    language: self.entry.entry_id.clone(),
                    status: self.status,
                }
                .into())
            }
            RuntimeFrontendStatus::ExecutableCandidate => {
                let compiled = self.compiled.as_ref().ok_or_else(|| {
                    anyhow!("missing compiled frontend for {}", self.entry.entry_id)
                })?;
                engine::decode_instruction_and_lift_in_window_tracked(
                    &self.entry,
                    self.engine,
                    compiled,
                    instruction_bytes,
                    address,
                    window_bytes,
                    window_base,
                    context_override,
                    reads,
                    crossbuild_contexts,
                )
            }
        }
    }

    pub fn decode_and_lift_with_len(
        &self,
        bytes: &[u8],
        address: u64,
    ) -> Result<(Vec<PcodeOp>, u64)> {
        let (ops, len, _) = self.decode_and_lift_with_details(bytes, address)?;
        Ok((ops, len))
    }

    /// Ghidra-compatible FID (Function ID) full and specific hashes for a
    /// function's instruction extent (e.g. `DecodedPcodeFunction.instructions`).
    ///
    /// See `compiled_table::fid_hash` for the algorithm and its current
    /// limitations (no relocation-awareness yet).
    /// `resolve_register_offset` resolves a Ghidra-style register name (as
    /// carried by a decoded `BoundOperand::NamedVarnode`) to its SLEIGH
    /// register-space offset -- typically
    /// `fission_pcode_ir::midend::cspec::RegisterModel::lookup_name`, supplied
    /// by the caller rather than depended on directly (`fission-pcode`
    /// depends on `fission-sleigh`, not the other way around).
    ///
    /// Returns `None` if the extent is too short to hash reliably (fewer
    /// than `compiled_table::fid_hash::FID_SHORT_CODE_UNIT_LIMIT` code
    /// units after skipping alignment padding) or if this frontend has no
    /// compiled-table engine available. On success, returns
    /// `(full_count, full_hash, specific_count, specific_hash)` mirroring
    /// Ghidra's `FidHashQuad` field order.
    pub fn fid_hashes(
        &self,
        extent: &[DecodedInstruction],
        resolve_register_offset: &dyn Fn(&str) -> Option<i64>,
    ) -> Option<(u16, u64, u8, u64)> {
        let compiled = self.compiled.as_ref()?;
        let _binding_scope = spine::compiled_table::FidBindingScope::enter(compiled);
        let hashes = spine::compiled_table::fid_hash::compute_fid_hashes(
            compiled,
            extent,
            resolve_register_offset,
        )?;
        Some((
            hashes.full_count,
            hashes.full_hash,
            hashes.specific_count,
            hashes.specific_hash,
        ))
    }

    pub fn decode_window(
        &self,
        bytes: &[u8],
        address: u64,
        limit: usize,
    ) -> Result<Vec<DecodedInstruction>> {
        self.decode_window_with_context_override(bytes, address, limit, None)
    }

    pub fn decode_window_with_context_override(
        &self,
        bytes: &[u8],
        address: u64,
        limit: usize,
        initial_context_override: Option<PackedContextOverride>,
    ) -> Result<Vec<DecodedInstruction>> {
        self.decode_window_reusing(bytes, address, limit, initial_context_override, None)
    }

    /// [`Self::decode_window_with_context_override`], taking an instruction
    /// from `reuse` wherever it holds one lifted from the same bytes at the
    /// same address and context. The result is the same `Vec`.
    pub fn decode_window_reusing(
        &self,
        bytes: &[u8],
        address: u64,
        limit: usize,
        initial_context_override: Option<PackedContextOverride>,
        reuse: Option<&InstructionReuse>,
    ) -> Result<Vec<DecodedInstruction>> {
        let reuse = reuse.filter(|reuse| reuse.serves(self));
        if limit == 0 || bytes.is_empty() {
            return Ok(Vec::new());
        }
        let run = self.decode_run(
            bytes,
            address,
            0,
            bytes.len(),
            limit,
            initial_context_override,
            std::collections::BTreeMap::new(),
            None,
            true,
            false,
            None,
            reuse,
            None,
        );
        match run.end {
            DecodeRunEnd::Failed(err) => Err(err),
            DecodeRunEnd::Reached | DecodeRunEnd::Stopped => Ok(run.instructions),
        }
    }

    /// Instruction alignment of this language in bytes (`define alignment`),
    /// 1 when the frontend carries no compiled tables.
    pub fn instruction_alignment(&self) -> usize {
        self.compiled.as_ref().map_or(1, |compiled| {
            usize::try_from(compiled.sla_alignment).unwrap_or(1).max(1)
        })
    }

    /// Linear sweep of a whole executable window that does not end at the
    /// first bytes nothing decodes from.
    ///
    /// [`Self::decode_window`] stops at the first undecodable instruction,
    /// which in a section that interleaves code and data (an ARM literal pool
    /// after nearly every function) means the first function. This sweep
    /// records such bytes in [`ResyncSweep::undecoded`] and resumes, stepping
    /// as [`Resync`] describes. Every instruction it returns is a real decode
    /// of the bytes at its address; where a stretch is data that happens to
    /// decode, it is an instruction here as in any linear sweep.
    ///
    /// With no `context_override` the sweep runs on threads like
    /// [`Self::decode_window_parallel`]; the result is the same either way.
    pub fn decode_window_resyncing(
        &self,
        bytes: &[u8],
        address: u64,
        context_override: Option<PackedContextOverride>,
        reuse: Option<&InstructionReuse>,
    ) -> Result<ResyncSweep> {
        let resync = Resync::new(self.instruction_alignment());
        let (instructions, gaps) = if context_override.is_some() {
            self.decode_resyncing_sequential(bytes, address, context_override, reuse, resync)?
        } else {
            let threads = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .min(MAX_DECODE_THREADS);
            let chunk_len = (bytes.len() / (threads * 4).max(1)).max(MIN_DECODE_CHUNK_BYTES);
            self.decode_window_chunked_impl(
                bytes,
                address,
                chunk_len,
                threads,
                reuse,
                Some(resync),
            )?
        };
        Ok(ResyncSweep::from_offsets(address, instructions, gaps))
    }

    #[allow(clippy::type_complexity)]
    fn decode_resyncing_sequential(
        &self,
        bytes: &[u8],
        address: u64,
        context_override: Option<PackedContextOverride>,
        reuse: Option<&InstructionReuse>,
        resync: Resync,
    ) -> Result<(Vec<DecodedInstruction>, Vec<(usize, usize)>)> {
        let reuse = reuse.filter(|reuse| reuse.serves(self));
        let run = self.decode_run(
            bytes,
            address,
            0,
            bytes.len(),
            usize::MAX,
            context_override,
            std::collections::BTreeMap::new(),
            None,
            true,
            false,
            None,
            reuse,
            Some(resync),
        );
        match run.end {
            DecodeRunEnd::Failed(err) => Err(err),
            DecodeRunEnd::Reached | DecodeRunEnd::Stopped => Ok((run.instructions, run.gaps)),
        }
    }

    /// [`Self::decode_window_resyncing`] forced onto one thread, for tests
    /// that compare it with the chunked sweep.
    #[cfg(test)]
    pub(crate) fn decode_window_resyncing_sequential(
        &self,
        bytes: &[u8],
        address: u64,
    ) -> Result<ResyncSweep> {
        let (instructions, gaps) = self.decode_resyncing_sequential(
            bytes,
            address,
            None,
            None,
            Resync::new(self.instruction_alignment()),
        )?;
        Ok(ResyncSweep::from_offsets(address, instructions, gaps))
    }

    /// One stretch of the linear decode loop: decode from `start_offset` while
    /// the offset is below `stop_offset`, carrying `pending` context commits.
    ///
    /// This is the single body of the sweep. [`Self::decode_window`] runs it
    /// over the whole window; [`Self::decode_window_parallel`] runs it over
    /// pieces and stitches them, so both walk the identical loop.
    ///
    /// * `window_start`: the run begins the window, so a decode failure on its
    ///   first instruction is the window's error rather than the end of sweep.
    /// * `speculative`: the run starts at an offset nobody has shown to be an
    ///   instruction boundary. A failure there is not the end of the sweep, it
    ///   is a bad guess: the failure is recorded and decoding resumes one byte
    ///   on (one [`Resync`] step when resyncing), looking for the boundary the
    ///   real stream will land on.
    /// * `join`: ascending offsets at which to stop (once past the start),
    ///   because another run already holds the stream from there.
    /// * `resync`: on the real stream, bytes nothing decodes from (including a
    ///   final instruction cut off by the window end) are recorded as a gap and
    ///   stepped over instead of ending the sweep; see [`Resync`].
    #[allow(clippy::too_many_arguments)]
    fn decode_run(
        &self,
        bytes: &[u8],
        address: u64,
        start_offset: usize,
        stop_offset: usize,
        limit: usize,
        initial_context_override: Option<PackedContextOverride>,
        mut pending_overrides: std::collections::BTreeMap<u64, PackedContextOverride>,
        mut flowing_override: Option<PackedContextOverride>,
        window_start: bool,
        speculative: bool,
        join: Option<&[usize]>,
        reuse: Option<&InstructionReuse>,
        mut resync: Option<Resync>,
    ) -> DecodeRun {
        let mut run = DecodeRun {
            instructions: Vec::with_capacity(limit.min(64)),
            offsets: Vec::new(),
            end_offset: start_offset,
            end: DecodeRunEnd::Reached,
            pending: std::collections::BTreeMap::new(),
            flowing: None,
            saw_commits: false,
            errors: Vec::new(),
            joined: false,
            gaps: Vec::new(),
            resync,
        };
        let flow_masks = self.flowing_context_masks();
        // A speculative piece steps by a fixed amount: it is only ever used up
        // to its first failure, so its stepping never reaches the result.
        let speculative_step = resync.map_or(1, Resync::step);
        let mut gap_start: Option<usize> = None;
        let mut crossbuild_contexts: std::collections::BTreeMap<u64, PackedContextOverride> =
            std::collections::BTreeMap::new();
        let mut offset = start_offset;
        let mut current = match checked_instruction_fallthrough(address, start_offset as u64) {
            Ok(current) => current,
            Err(err) => {
                run.end = DecodeRunEnd::Failed(err);
                return run;
            }
        };
        while offset < bytes.len() && offset < stop_offset && run.instructions.len() < limit {
            if let Some(join) = join {
                if offset > start_offset && join.binary_search(&offset).is_ok() {
                    run.joined = true;
                    break;
                }
            }
            let remaining = &bytes[offset..];

            // Apply flowing commits along the linear stream and any pending target commit.
            let pending = if pending_overrides.is_empty() {
                None
            } else {
                pending_overrides.get(&current).copied()
            };
            let ctx_override = effective_decode_step_override(
                flow_masks,
                initial_context_override,
                &mut flowing_override,
                pending,
            );

            crossbuild_contexts.insert(current, ctx_override.unwrap_or_default());
            let lifted = match reuse.and_then(|reuse| reuse.get(current, ctx_override, remaining)) {
                Some(instruction) => Ok(instruction),
                None => self
                    .decode_instruction_and_lift_reading_in_window(
                        remaining,
                        current,
                        bytes,
                        address,
                        ctx_override,
                        None,
                        Some(&crossbuild_contexts),
                    )
                    .map(|(instruction, _, _, _)| instruction),
            };
            let decoded = match lifted {
                Ok(instruction) if instruction.length == 0 => Err(DecodeStepError::Fail(anyhow!(
                    "decoder returned zero length at 0x{:x}",
                    current
                ))),
                Ok(instruction) if instruction.length > remaining.len() => {
                    let err = anyhow!(
                        "decoded length {} exceeds available bytes {} at 0x{:x}",
                        instruction.length,
                        remaining.len(),
                        current
                    );
                    // No instruction fits in what is left: to a resyncing
                    // sweep that is undecodable bytes like any other.
                    if resync.is_some() {
                        Err(DecodeStepError::NoMatch(err))
                    } else {
                        Err(DecodeStepError::Fail(err))
                    }
                }
                Ok(instruction) => Ok(instruction),
                Err(err) => Err(DecodeStepError::NoMatch(err)),
            };
            let instruction = match decoded {
                Ok(instruction) => instruction,
                Err(DecodeStepError::NoMatch(_)) if speculative => {
                    run.errors.push((offset, None));
                    offset += speculative_step;
                    current = current.wrapping_add(speculative_step as u64);
                    continue;
                }
                Err(DecodeStepError::NoMatch(_)) if resync.is_some() => {
                    let step = resync.map_or(1, Resync::step);
                    gap_start.get_or_insert(offset);
                    offset = offset.saturating_add(step);
                    current = current.wrapping_add(step as u64);
                    run.end_offset = offset;
                    continue;
                }
                Err(DecodeStepError::NoMatch(err))
                    if window_start && run.instructions.is_empty() =>
                {
                    run.end = DecodeRunEnd::Failed(err);
                    break;
                }
                Err(DecodeStepError::NoMatch(err)) => {
                    drop(err);
                    run.end = DecodeRunEnd::Stopped;
                    break;
                }
                Err(DecodeStepError::Fail(err)) => {
                    if speculative {
                        run.errors.push((offset, Some(err)));
                        offset += speculative_step;
                        current = current.wrapping_add(speculative_step as u64);
                        continue;
                    }
                    run.end = DecodeRunEnd::Failed(err);
                    break;
                }
            };

            let length = instruction.length;
            match advance_after(
                flow_masks,
                &mut pending_overrides,
                &mut flowing_override,
                &mut run.saw_commits,
                &instruction,
                current,
                offset,
            ) {
                Ok((next_current, next_offset)) => {
                    if let Some(start) = gap_start.take() {
                        run.gaps.push((start, offset));
                    }
                    if !speculative {
                        if let Some(state) = resync.as_mut() {
                            state.absorb(length);
                        }
                    }
                    run.offsets.push(offset);
                    run.instructions.push(instruction);
                    current = next_current;
                    offset = next_offset;
                    run.end_offset = offset;
                }
                Err(err) => {
                    if speculative {
                        run.errors.push((offset, Some(err)));
                        offset += speculative_step;
                        current = current.wrapping_add(speculative_step as u64);
                        continue;
                    }
                    run.end = DecodeRunEnd::Failed(err);
                    break;
                }
            }
        }
        if let Some(start) = gap_start {
            run.gaps.push((start, offset.min(bytes.len())));
        }
        run.pending = pending_overrides;
        run.flowing = flowing_override;
        run.resync = resync;
        run
    }

    /// [`Self::decode_window`] over the whole window with `limit` unbounded,
    /// split across threads. The result is the same `Vec`, instruction for
    /// instruction, as the sequential sweep.
    ///
    /// A linear sweep cannot be cut anywhere: where an instruction starts
    /// depends on the one before it. So each piece after the first is decoded
    /// speculatively from its nominal start, and the pieces are stitched in
    /// order against the real boundary the previous piece ended on. A piece is
    /// used only from an offset the real stream actually lands on (from there
    /// the two streams are the same bytes at the same addresses and so decode
    /// the same) and only if no context commit can have carried state across
    /// the seam. Where the real stream does not land on the piece, it is
    /// decoded sequentially until it does. Wrong speculation costs time, never
    /// a different result.
    pub fn decode_window_parallel(
        &self,
        bytes: &[u8],
        address: u64,
    ) -> Result<Vec<DecodedInstruction>> {
        self.decode_window_parallel_reusing(bytes, address, None)
    }

    /// [`Self::decode_window_parallel`] with an [`InstructionReuse`], as in
    /// [`Self::decode_window_reusing`].
    pub fn decode_window_parallel_reusing(
        &self,
        bytes: &[u8],
        address: u64,
        reuse: Option<&InstructionReuse>,
    ) -> Result<Vec<DecodedInstruction>> {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(MAX_DECODE_THREADS);
        let chunk_len = (bytes.len() / (threads * 4).max(1)).max(MIN_DECODE_CHUNK_BYTES);
        self.decode_window_chunked(bytes, address, chunk_len, threads, reuse)
    }

    pub(crate) fn decode_window_chunked(
        &self,
        bytes: &[u8],
        address: u64,
        chunk_len: usize,
        threads: usize,
        reuse: Option<&InstructionReuse>,
    ) -> Result<Vec<DecodedInstruction>> {
        self.decode_window_chunked_impl(bytes, address, chunk_len, threads, reuse, None)
            .map(|(instructions, _)| instructions)
    }

    /// [`Self::decode_window_resyncing`] cut into `chunk_len` pieces on
    /// `threads`, for tests that put the seams in chosen places.
    #[cfg(test)]
    pub(crate) fn decode_window_resyncing_chunked(
        &self,
        bytes: &[u8],
        address: u64,
        chunk_len: usize,
        threads: usize,
    ) -> Result<ResyncSweep> {
        let resync = Resync::new(self.instruction_alignment());
        let (instructions, gaps) = self.decode_window_chunked_impl(
            bytes,
            address,
            chunk_len,
            threads,
            None,
            Some(resync),
        )?;
        Ok(ResyncSweep::from_offsets(address, instructions, gaps))
    }

    /// The chunked sweep, resyncing when `resync` is given. Returns the
    /// instructions and, when resyncing, the gaps as window offsets.
    #[allow(clippy::type_complexity)]
    fn decode_window_chunked_impl(
        &self,
        bytes: &[u8],
        address: u64,
        chunk_len: usize,
        threads: usize,
        reuse: Option<&InstructionReuse>,
        resync: Option<Resync>,
    ) -> Result<(Vec<DecodedInstruction>, Vec<(usize, usize)>)> {
        let reuse = reuse.filter(|reuse| reuse.serves(self));
        let chunks = if chunk_len == 0 {
            1
        } else {
            bytes.len().div_ceil(chunk_len)
        };
        let addresses_are_plain = address.checked_add(bytes.len() as u64).is_some();
        if threads < 2 || chunks < 2 || !addresses_are_plain {
            let run = self.decode_run(
                bytes,
                address,
                0,
                bytes.len(),
                usize::MAX,
                None,
                std::collections::BTreeMap::new(),
                None,
                true,
                false,
                None,
                reuse,
                resync,
            );
            return match run.end {
                DecodeRunEnd::Failed(err) => Err(err),
                DecodeRunEnd::Reached | DecodeRunEnd::Stopped => Ok((run.instructions, run.gaps)),
            };
        }

        let stop_of = |k: usize| ((k + 1) * chunk_len).min(bytes.len());

        // The first piece is the real stream, so it is decoded on its own
        // before anything speculative starts. If the sweep already ended
        // there (a binary whose code does not decode from its first byte
        // stops after a handful of instructions), or if the architecture
        // queues context commits (speculation is unusable), there is nothing
        // to gain from other threads and no reason to start them.
        let first = self.decode_run(
            bytes,
            address,
            0,
            stop_of(0),
            usize::MAX,
            None,
            std::collections::BTreeMap::new(),
            None,
            true,
            false,
            None,
            reuse,
            resync,
        );
        if let DecodeRunEnd::Failed(err) = first.end {
            return Err(err);
        }
        let stopped = matches!(first.end, DecodeRunEnd::Stopped);
        if stopped || first.end_offset >= bytes.len() || first.saw_commits {
            let mut out = first.instructions;
            let mut gaps = first.gaps;
            if !stopped && first.end_offset < bytes.len() {
                let rest = self.decode_run(
                    bytes,
                    address,
                    first.end_offset,
                    bytes.len(),
                    usize::MAX,
                    None,
                    first.pending,
                    first.flowing,
                    false,
                    false,
                    None,
                    reuse,
                    first.resync,
                );
                if let DecodeRunEnd::Failed(err) = rest.end {
                    return Err(err);
                }
                out.extend(rest.instructions);
                extend_gaps(&mut gaps, rest.gaps);
            }
            return Ok((out, gaps));
        }
        // Speculative pieces step by the real stream's grain so far, which is
        // usually the grain it keeps: their offsets then line up with it.
        let speculative_resync = first.resync;

        let next = std::sync::atomic::AtomicUsize::new(1);
        // Set when the merge below no longer needs pieces (the sweep ended or
        // finished) or once a piece queues a context commit: pieces not yet
        // started are then skipped rather than decoded for nothing.
        let stop_work = std::sync::atomic::AtomicBool::new(false);
        let slots = std::sync::Mutex::new(
            (0..chunks)
                .map(|_| DecodePiece::Pending)
                .collect::<Vec<_>>(),
        );
        let ready = std::sync::Condvar::new();
        // A worker that panics would leave its piece `Pending` for ever and the
        // merge waiting on it: say so instead, so the scope reports the panic.
        let worker_panicked = std::sync::atomic::AtomicBool::new(false);
        struct PanicGuard<'a> {
            panicked: &'a std::sync::atomic::AtomicBool,
            slots: &'a std::sync::Mutex<Vec<DecodePiece>>,
            ready: &'a std::sync::Condvar,
        }
        impl Drop for PanicGuard<'_> {
            fn drop(&mut self) {
                if std::thread::panicking() {
                    self.panicked
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    // Taking the lock orders this store before the merge's
                    // next check-then-wait.
                    drop(self.slots.lock());
                    self.ready.notify_all();
                }
            }
        }
        let work_loop = || loop {
            let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if k >= chunks {
                break;
            }
            let piece = if stop_work.load(std::sync::atomic::Ordering::Relaxed) {
                DecodePiece::Skipped
            } else {
                let run = self.decode_run(
                    bytes,
                    address,
                    k * chunk_len,
                    stop_of(k),
                    usize::MAX,
                    None,
                    std::collections::BTreeMap::new(),
                    None,
                    false,
                    true,
                    None,
                    reuse,
                    speculative_resync,
                );
                if run.saw_commits {
                    stop_work.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                DecodePiece::Done(run)
            };
            slots.lock().expect("decode slots poisoned")[k] = piece;
            ready.notify_all();
        };
        let work = || {
            let _guard = PanicGuard {
                panicked: &worker_panicked,
                slots: &slots,
                ready: &ready,
            };
            work_loop()
        };
        // The piece for `k`, waiting for a worker to finish it.
        let take_piece = |k: usize| -> Option<DecodeRun> {
            let mut guard = slots.lock().expect("decode slots poisoned");
            loop {
                match std::mem::replace(&mut guard[k], DecodePiece::Taken) {
                    DecodePiece::Pending => {
                        guard[k] = DecodePiece::Pending;
                        assert!(
                            !worker_panicked.load(std::sync::atomic::Ordering::SeqCst),
                            "a decode worker panicked"
                        );
                        guard = ready.wait(guard).expect("decode slots poisoned");
                    }
                    DecodePiece::Done(run) => return Some(run),
                    DecodePiece::Skipped | DecodePiece::Taken => return None,
                }
            }
        };

        std::thread::scope(|scope| {
            let mut spawned = 0;
            for _ in 0..threads.min(chunks - 1) {
                // Out of threads just means fewer workers.
                if std::thread::Builder::new()
                    .stack_size(DECODE_WORKER_STACK_BYTES)
                    .spawn_scoped(scope, work)
                    .is_ok()
                {
                    spawned += 1;
                }
            }
            if spawned == 0 {
                work();
            }

            #[allow(clippy::type_complexity)]
            let result = (|| -> Result<(Vec<DecodedInstruction>, Vec<(usize, usize)>)> {
                let mut stopped = false;
                let mut pos = first.end_offset;
                let mut pending = first.pending;
                let mut flowing = first.flowing;
                let mut out = first.instructions;
                let mut gaps = first.gaps;
                let mut state = first.resync;

                // Plain sums throughout: `address + bytes.len()` was checked not
                // to overflow. No commit queued for an address at or after `pos`
                // and no flowing context means no earlier instruction can change
                // how a later one decodes. A piece is decoded with neither, so
                // either one in flight rules its stream out.
                let future_commits =
                    |pending: &std::collections::BTreeMap<u64, PackedContextOverride>,
                     flowing: &Option<PackedContextOverride>,
                     pos: usize| {
                        flowing.is_some() || pending.range(address + pos as u64..).next().is_some()
                    };

                for k in 1..chunks {
                    if stopped || pos >= bytes.len() {
                        break;
                    }
                    let stop = stop_of(k);
                    if pos >= stop {
                        continue;
                    }
                    // A piece that was skipped (speculation judged unusable) or
                    // that queued commits contributes nothing; the real stream
                    // decodes it.
                    let mut spec_run = take_piece(k).filter(|spec| !spec.saw_commits);

                    // Each pass puts the real stream on an instruction start of
                    // this piece and takes the piece's stream from there. A
                    // resyncing sweep comes back here at each failure in the
                    // piece, where the real stream takes over again.
                    while !stopped && pos < stop {
                        if !(!future_commits(&pending, &flowing, pos)
                            && spec_run
                                .as_ref()
                                .is_some_and(|spec| spec.offsets.binary_search(&pos).is_ok()))
                        {
                            let join = spec_run.as_ref().map(|spec| spec.offsets.as_slice());
                            let redo = self.decode_run(
                                bytes,
                                address,
                                pos,
                                stop,
                                usize::MAX,
                                None,
                                std::mem::take(&mut pending),
                                flowing.take(),
                                false,
                                false,
                                join,
                                reuse,
                                state,
                            );
                            if let DecodeRunEnd::Failed(err) = redo.end {
                                return Err(err);
                            }
                            stopped = matches!(redo.end, DecodeRunEnd::Stopped);
                            pos = redo.end_offset;
                            pending = redo.pending;
                            flowing = redo.flowing;
                            state = redo.resync;
                            out.extend(redo.instructions);
                            extend_gaps(&mut gaps, redo.gaps);
                            if stopped || !redo.joined {
                                break;
                            }
                            if future_commits(&pending, &flowing, pos) {
                                // A commit reaches past the join: the piece's own
                                // decode did not see it, so finish this stretch
                                // sequentially.
                                let rest = self.decode_run(
                                    bytes,
                                    address,
                                    pos,
                                    stop,
                                    usize::MAX,
                                    None,
                                    std::mem::take(&mut pending),
                                    flowing.take(),
                                    false,
                                    false,
                                    None,
                                    reuse,
                                    state,
                                );
                                if let DecodeRunEnd::Failed(err) = rest.end {
                                    return Err(err);
                                }
                                stopped = matches!(rest.end, DecodeRunEnd::Stopped);
                                pos = rest.end_offset;
                                pending = rest.pending;
                                flowing = rest.flowing;
                                state = rest.resync;
                                out.extend(rest.instructions);
                                extend_gaps(&mut gaps, rest.gaps);
                                break;
                            }
                        }

                        // `pos` is now an instruction start of the piece, with no
                        // state in flight the piece did not see: take its stream
                        // from there, up to the first place that stream fails.
                        let spec = spec_run
                            .as_mut()
                            .expect("a piece is only joined when it was decoded");
                        let j = spec
                            .offsets
                            .binary_search(&pos)
                            .expect("pos is an instruction start of the piece");
                        let first_error = spec.errors.partition_point(|(at, _)| *at < pos);
                        let failed_at = match spec.errors.get_mut(first_error) {
                            Some((at, kind)) => {
                                if let Some(err) = kind.take() {
                                    return Err(err);
                                }
                                Some(*at)
                            }
                            None => None,
                        };
                        let end = failed_at.map_or(spec.offsets.len(), |at| {
                            spec.offsets.partition_point(|offset| *offset < at)
                        });
                        // Everything before `end` is used or behind the stream.
                        spec.offsets.drain(..end);
                        for instruction in spec.instructions.drain(..end).skip(j) {
                            if let Some(state) = state.as_mut() {
                                state.absorb(instruction.length);
                            }
                            out.push(instruction);
                        }
                        match failed_at {
                            // Not resyncing: the sweep ends where the piece failed.
                            Some(at) if state.is_none() => {
                                pos = at;
                                stopped = true;
                            }
                            // Resyncing: the real stream decodes from the failure,
                            // with its own grain, until it meets the piece again.
                            Some(at) => pos = at,
                            None => {
                                pos = spec.end_offset;
                                pending = std::mem::take(&mut spec.pending);
                                break;
                            }
                        }
                    }
                }
                Ok((out, gaps))
            })();
            // The merge is done with pieces: let workers drop what they have
            // not started so the scope can end.
            stop_work.store(true, std::sync::atomic::Ordering::Relaxed);
            result
        })
    }

    pub fn discover_direct_call_targets(
        &self,
        bytes: &[u8],
        base_address: u64,
    ) -> Result<Vec<u64>> {
        let mut targets = std::collections::BTreeSet::new();
        let mut offset = 0usize;
        let mut current = base_address;
        while offset < bytes.len() {
            let remaining = &bytes[offset..];
            let instruction = match self.decode_instruction_with_len(remaining, current) {
                Ok(instruction) => instruction,
                Err(err) if offset == 0 => return Err(err),
                Err(_) => break,
            };
            if instruction.flow_kind == DecodedFlowKind::Call {
                if let Some(target) = instruction.direct_target {
                    targets.insert(target);
                }
            }
            if instruction.length == 0 || instruction.length > remaining.len() {
                break;
            }
            current = checked_instruction_fallthrough(current, instruction.length as u64)?;
            offset = offset.checked_add(instruction.length).ok_or_else(|| {
                anyhow!("direct-call discovery byte offset overflowed at 0x{current:x}")
            })?;
        }
        Ok(targets.into_iter().collect())
    }

    pub fn decode_instruction_with_context_override(
        &self,
        bytes: &[u8],
        address: u64,
        context_override: Option<PackedContextOverride>,
    ) -> Result<DecodedInstruction> {
        if bytes.is_empty() {
            return Err(RuntimeSleighError::DecodeNoMatch {
                language: self.entry.entry_id.clone(),
                address,
            }
            .into());
        }
        match self.status {
            RuntimeFrontendStatus::RegisteredCompileOnly => {
                Err(RuntimeSleighError::UnsupportedGeneratedSemantic {
                    language: self.entry.entry_id.clone(),
                    status: self.status,
                }
                .into())
            }
            RuntimeFrontendStatus::ExecutableCandidate => engine::decode_instruction_with_context(
                &self.entry,
                self.engine,
                self.compiled.as_ref().ok_or_else(|| {
                    anyhow!("missing compiled frontend for {}", self.entry.entry_id)
                })?,
                bytes,
                address,
                context_override,
            ),
        }
    }

    /// Decode a single instruction without emitting p-code. For callers that
    /// only need the disassembly-level view (mnemonic, length, flow kind,
    /// references) -- e.g. function-discovery candidate validation, which
    /// can call this thousands of times per candidate across hundreds of
    /// thousands of candidates -- this skips a full, and then immediately
    /// discarded, p-code lift per instruction. See
    /// `compiled_table::decode_instruction_no_pcode`'s doc comment for the
    /// full rationale.
    pub fn decode_single_no_pcode(
        &self,
        bytes: &[u8],
        address: u64,
        context_override: Option<PackedContextOverride>,
    ) -> Result<DecodedInstruction> {
        self.decode_single_no_pcode_impl(bytes, address, context_override, None)
    }

    fn decode_single_no_pcode_impl(
        &self,
        bytes: &[u8],
        address: u64,
        context_override: Option<PackedContextOverride>,
        read_end: Option<&std::cell::Cell<usize>>,
    ) -> Result<DecodedInstruction> {
        if bytes.is_empty() {
            return Err(RuntimeSleighError::DecodeNoMatch {
                language: self.entry.entry_id.clone(),
                address,
            }
            .into());
        }
        match self.status {
            RuntimeFrontendStatus::RegisteredCompileOnly => {
                Err(RuntimeSleighError::UnsupportedGeneratedSemantic {
                    language: self.entry.entry_id.clone(),
                    status: self.status,
                }
                .into())
            }
            RuntimeFrontendStatus::ExecutableCandidate => engine::decode_instruction_no_pcode(
                &self.entry,
                self.engine,
                self.compiled.as_ref().ok_or_else(|| {
                    anyhow!("missing compiled frontend for {}", self.entry.entry_id)
                })?,
                bytes,
                address,
                context_override,
                read_end,
            ),
        }
    }

    /// [`decode_window`](Self::decode_window), but without emitting p-code
    /// per instruction -- see [`decode_single_no_pcode`](Self::decode_single_no_pcode)'s
    /// doc comment. Same multi-instruction/context-commit-propagation loop
    /// as `decode_window_with_context_override`, just calling the no-pcode
    /// primitive per step.
    pub fn decode_window_no_pcode(
        &self,
        bytes: &[u8],
        address: u64,
        limit: usize,
    ) -> Result<Vec<DecodedInstruction>> {
        self.decode_window_no_pcode_in_context(bytes, address, limit, None)
    }

    /// [`decode_window_no_pcode`], starting from a known processor context.
    ///
    /// A caller sweeping an image whose mode is not recoverable from the
    /// addresses themselves needs to say what the mode is. The clearest case
    /// is a stripped Cortex-M image: every address in it is even, because the
    /// ABI's bit-0 Thumb marker lives on function symbols and there are none
    /// left, yet every instruction in it is Thumb.
    ///
    /// `base_context` seeds the decode; any pending context commits from
    /// preceding instructions merge over it so committed fields win while
    /// uncommitted baseline mode bits (such as ARM Thumb `TMode`) remain
    /// intact.
    ///
    /// [`decode_window_no_pcode`]: Self::decode_window_no_pcode
    pub fn decode_window_no_pcode_in_context(
        &self,
        bytes: &[u8],
        address: u64,
        limit: usize,
        base_context: Option<PackedContextOverride>,
    ) -> Result<Vec<DecodedInstruction>> {
        self.decode_no_pcode_run(bytes, address, limit, base_context, false, |inst, _| inst)
    }

    /// Report the byte prefix needed to reproduce an instruction with the
    /// same frontend and address, starting in `base_context`. A missing bound
    /// means the decode attempted an out-of-window read, started in a context
    /// that earlier instructions' commits had changed, or (with a
    /// `base_context`) queued context commits of its own.
    pub fn decode_window_no_pcode_with_read_prefixes(
        &self,
        bytes: &[u8],
        address: u64,
        limit: usize,
        base_context: Option<PackedContextOverride>,
        track_reads: bool,
    ) -> Result<Vec<(DecodedInstruction, Option<usize>)>> {
        self.decode_no_pcode_run(
            bytes,
            address,
            limit,
            base_context,
            track_reads,
            |inst, prefix| (inst, prefix),
        )
    }

    fn decode_no_pcode_run<T>(
        &self,
        bytes: &[u8],
        address: u64,
        limit: usize,
        base_context: Option<PackedContextOverride>,
        track_reads: bool,
        project: impl Fn(DecodedInstruction, Option<usize>) -> T,
    ) -> Result<Vec<T>> {
        if limit == 0 || bytes.is_empty() {
            return Ok(Vec::new());
        }

        let flow_masks = self.flowing_context_masks();
        let mut pending_overrides: std::collections::BTreeMap<u64, PackedContextOverride> =
            std::collections::BTreeMap::new();
        let mut flowing_override: Option<PackedContextOverride> = None;
        let mut decoded = Vec::with_capacity(limit.min(64));
        let mut offset = 0usize;
        let mut current = address;
        while offset < bytes.len() && decoded.len() < limit {
            let remaining = &bytes[offset..];

            let pending = if pending_overrides.is_empty() {
                None
            } else {
                pending_overrides.get(&current).copied()
            };
            let had_flowing = flowing_override.is_some();
            let ctx_override = effective_decode_step_override(
                flow_masks,
                base_context,
                &mut flowing_override,
                pending,
            );

            // A prefix is reported only for a decode that started in
            // `base_context` itself, which is all a caller can key it on.
            let read_end = std::cell::Cell::new(0);
            let capture =
                track_reads && pending.is_none() && !had_flowing && flowing_override.is_none();
            let instruction = match self.decode_single_no_pcode_impl(
                remaining,
                current,
                ctx_override,
                capture.then_some(&read_end),
            ) {
                Ok(instruction) => instruction,
                Err(err) if decoded.is_empty() => return Err(err),
                Err(_) => break,
            };
            if instruction.length == 0 {
                bail!("decoder returned zero length at 0x{:x}", current);
            }
            let step = instruction.length;
            if step > remaining.len() {
                bail!(
                    "decoded length {} exceeds available bytes {} at 0x{:x}",
                    step,
                    remaining.len(),
                    current
                );
            }

            let mut _saw_commits = false;
            apply_decode_step_context_commits(
                flow_masks,
                &mut pending_overrides,
                &mut flowing_override,
                &mut _saw_commits,
                &instruction.pending_context_commits,
                current,
            )?;

            current = checked_instruction_fallthrough(current, step as u64)?;
            offset = offset
                .checked_add(step)
                .ok_or_else(|| anyhow!("decode byte offset overflowed at 0x{current:x}"))?;
            let prefix = read_end.get().max(step);
            // In a base context, an instruction that queues context commits
            // is decoded again by any reuser, which checks the commits itself.
            let reusable_prefix = (capture
                && prefix <= remaining.len()
                && (base_context.is_none()
                    || (instruction.pending_context_commits.is_empty()
                        && flowing_override.is_none())))
            .then_some(prefix);
            decoded.push(project(instruction, reusable_prefix));
        }
        Ok(decoded)
    }

    pub(super) fn decode_instruction_with_len(
        &self,
        bytes: &[u8],
        address: u64,
    ) -> Result<DecodedInstruction> {
        if bytes.is_empty() {
            return Err(RuntimeSleighError::DecodeNoMatch {
                language: self.entry.entry_id.clone(),
                address,
            }
            .into());
        }
        match self.status {
            RuntimeFrontendStatus::RegisteredCompileOnly => {
                Err(RuntimeSleighError::UnsupportedGeneratedSemantic {
                    language: self.entry.entry_id.clone(),
                    status: self.status,
                }
                .into())
            }
            RuntimeFrontendStatus::ExecutableCandidate => engine::decode_instruction(
                &self.entry,
                self.engine,
                self.compiled.as_ref().ok_or_else(|| {
                    anyhow!("missing compiled frontend for {}", self.entry.entry_id)
                })?,
                bytes,
                address,
            ),
        }
    }
}

#[cfg(test)]
mod decode_context_merge_tests {
    use super::*;

    /// The engine is resolved when the frontend is built. Looking it up in
    /// the registry on every decode walked a string-keyed map and compared
    /// three strings per instruction, a measurable share of a decode sweep.
    #[test]
    fn decoding_does_not_consult_the_registry() {
        let frontend = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
        let lookups = || registry::VARIANT_LOOKUPS.with(std::cell::Cell::get);
        let before = lookups();
        // push rbp; mov rbp, rsp; ret
        let bytes = [0x55, 0x48, 0x89, 0xe5, 0xc3];
        frontend.decode_and_lift(&bytes, 0x1000).unwrap();
        frontend
            .decode_instruction_with_context_override(&bytes, 0x1000, None)
            .unwrap();
        frontend
            .decode_single_no_pcode(&bytes, 0x1000, None)
            .unwrap();
        frontend.decode_window(&bytes, 0x1000, 3).unwrap();
        frontend.decode_window_no_pcode(&bytes, 0x1000, 3).unwrap();
        frontend
            .decode_instruction_and_lift_with_context_override(&bytes, 0x1000, None)
            .unwrap();
        assert_eq!(lookups(), before);
    }

    #[test]
    fn no_pcode_read_prefix_replays_the_same_instruction_at_the_same_address() {
        let frontend = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
        // ENDBR64, a RIP-relative read, a relative call, and a return.
        let bytes = [
            0xf3, 0x0f, 0x1e, 0xfa, 0x48, 0x8b, 0x05, 0x01, 0, 0, 0, 0xe8, 0x0a, 0, 0, 0, 0xc3,
            0x90, 0x90,
        ];
        let decoded = frontend
            .decode_window_no_pcode_with_read_prefixes(&bytes, 0x1000, 5, None, true)
            .unwrap();
        assert_eq!(decoded.len(), 5);
        for (instruction, prefix) in decoded {
            let start = (instruction.address - 0x1000) as usize;
            let end = start + prefix.expect("all reads in the original window");
            let replay = frontend
                .decode_single_no_pcode(&bytes[start..end], instruction.address, None)
                .unwrap();
            assert_eq!(replay, instruction);
        }
    }

    #[test]
    fn decode_window_no_pcode_in_context_merges_pending_commits_with_base_context() {
        let frontend = RuntimeSleighFrontend::new_for_language("ARM8m_le").unwrap();
        let address = frontend.normalize_low_bit_code_address(0x1001);
        assert!(
            address.context_override.is_some(),
            "Thumb odd entry address must yield TMode base_context"
        );
        // Thumb stream:
        //   0x1000: 88 bf  it hi         (globalset commits condit at 0x1002 without re-setting TMode)
        //   0x1002: 08 44  add r0, r1    (must still see TMode=1 merged with IT pending override)
        //   0x1004: 70 47  bx lr
        let bytes = [0x88u8, 0xbf, 0x08, 0x44, 0x70, 0x47];

        let no_pcode = frontend
            .decode_window_no_pcode_in_context(
                &bytes,
                address.address,
                10,
                address.context_override,
            )
            .expect("decode Thumb IT window without pcode");
        let with_prefixes = frontend
            .decode_window_no_pcode_with_read_prefixes(
                &bytes,
                address.address,
                10,
                address.context_override,
                true,
            )
            .unwrap();
        assert_eq!(with_prefixes.len(), no_pcode.len());
        for ((instruction, _), expected) in with_prefixes.iter().zip(&no_pcode) {
            assert_eq!(instruction, expected);
        }
        // A prefix is reported only for a decode that started in the base
        // context and queued no commits: not `it hi` (it commits), not the
        // `add` it governs (decoded under the committed context), but `bx lr`.
        let prefixes: Vec<Option<usize>> = with_prefixes.iter().map(|(_, p)| *p).collect();
        assert_eq!(prefixes, vec![None, None, Some(2)]);
        let (bx, _) = &with_prefixes[2];
        let replay = frontend
            .decode_single_no_pcode(&bytes[4..6], bx.address, address.context_override)
            .unwrap();
        assert_eq!(
            &replay, bx,
            "the prefix reproduces the instruction in the base context"
        );
        let with_pcode = frontend
            .decode_window_with_context_override(
                &bytes,
                address.address,
                10,
                address.context_override,
            )
            .expect("decode Thumb IT window with pcode");

        assert_eq!(no_pcode.len(), 3, "decoded={no_pcode:?}");
        let no_pcode_summary: Vec<(&str, usize, u64)> = no_pcode
            .iter()
            .map(|ins| (ins.mnemonic.as_str(), ins.length, ins.address))
            .collect();
        let with_pcode_summary: Vec<(&str, usize, u64)> = with_pcode
            .iter()
            .map(|ins| (ins.mnemonic.as_str(), ins.length, ins.address))
            .collect();
        assert_eq!(no_pcode_summary, with_pcode_summary);
    }
}
