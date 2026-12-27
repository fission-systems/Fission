//! Stack frame layout and per-site SP/FP facts recovered from the entry
//! prologue and CFG walk (BA-01).
//!
//! Query methods live directly on [`FrameLayoutState`] and take only `&self`
//! (never `&PreviewBuilder`) so frame math is independently testable and
//! callers declare their narrow dependency.

use super::state::StackFrameBacking;
use super::{CallingConvention, HashMap, HashSet, LoweringSite, StackBase};

/// One fixed-frame coordinate lookup request.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FixedFrameOffset {
    pub(crate) base: StackBase,
    pub(crate) offset: i64,
    pub(crate) pointer_size: u32,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct FrameLayoutState {
    pub(crate) stack_frame_size: i64,
    pub(crate) entry_frame_pointer_established: bool,
    /// Constant `K` when the prologue establishes `rbp`/`ebp` via
    /// `lea rbp, [rsp+K]` (`K != 0`) rather than plain `mov rbp, rsp`
    /// (`K == 0`, the default).
    pub(crate) rbp_frame_bias: i64,
    /// Per-op-site cumulative RSP delta (bytes subtracted from entry-rsp)
    /// for ops within the recognized entry-block prologue push/sub chain.
    pub(crate) rsp_prologue_delta_table: HashMap<LoweringSite, i64>,
    /// Exact per-op RSP byte offsets from the bottom of a fixed local frame,
    /// available only when CFG propagation proves every reachable stack
    /// adjustment and join.
    pub(crate) rsp_frame_coordinate_table: Option<HashMap<LoweringSite, i64>>,
    /// Past the entry block, the stack pointer's coordinate at each op where
    /// the walk proves one.
    pub(crate) block_stack_pointer_deltas: HashMap<LoweringSite, i64>,
    /// Whether a call whose pop is not proven reaches a stack-pointer read.
    pub(crate) stack_pointer_walk_gated: bool,
    /// Blocks two predecessors reach with the stack pointer proven at
    /// different depths, and the blocks past them.
    pub(crate) stack_pointer_join_conflicts: HashSet<usize>,
    /// Whether the frame pointer holds this function's frame wherever it is
    /// read, so `[ebp+k]` names a frame slot.
    pub(crate) frame_pointer_holds_frame: bool,
}

impl FrameLayoutState {
    pub(crate) fn debug_cfa_stack_offset_bias(
        &self,
        cc: CallingConvention,
        pointer_size: i64,
    ) -> Option<i64> {
        match cc {
            CallingConvention::WindowsX64
            | CallingConvention::SystemVAmd64
            | CallingConvention::X86_32 => {
                if self.entry_frame_pointer_established {
                    // The canonical RBP/RSP coordinate is one word below
                    // entry RSP, while the x86 CFA is one word above it.
                    pointer_size.checked_mul(2)
                } else {
                    self.stack_frame_size.checked_add(pointer_size)
                }
            }
            CallingConvention::Arm32 | CallingConvention::AArch64 => Some(self.stack_frame_size),
            _ => None,
        }
    }

    pub(crate) fn slot_to_cfa_biases(
        &self,
        cc: CallingConvention,
        pointer_size: i64,
    ) -> (Option<i64>, Option<i64>) {
        match cc {
            CallingConvention::WindowsX64
            | CallingConvention::SystemVAmd64
            | CallingConvention::X86_32 => (
                self.stack_frame_size.checked_add(pointer_size),
                self.entry_frame_pointer_established
                    .then(|| pointer_size.checked_mul(2))
                    .flatten(),
            ),
            CallingConvention::Arm32 | CallingConvention::AArch64 => {
                (Some(self.stack_frame_size), None)
            }
            _ => (None, None),
        }
    }

    pub(crate) fn fixed_frame_bounds(
        &self,
        backing: Option<&StackFrameBacking>,
    ) -> Option<(i64, i64)> {
        if let Some(frame) = backing {
            Some((frame.base_offset, i64::from(frame.size)))
        } else if self.rsp_frame_coordinate_table.is_some() && self.stack_frame_size > 0 {
            Some((0, self.stack_frame_size))
        } else {
            None
        }
    }

    pub(crate) fn fixed_frame_byte_offset(
        &self,
        backing: Option<&StackFrameBacking>,
        query: FixedFrameOffset,
    ) -> Option<i64> {
        let (base_offset, size) = self.fixed_frame_bounds(backing)?;
        let coordinate = match query.base {
            StackBase::Rsp => query.offset.checked_sub(base_offset)?,
            StackBase::Rbp => query
                .offset
                .checked_add(size)?
                .checked_sub(i64::from(query.pointer_size))?,
        };
        (0..=size).contains(&coordinate).then_some(coordinate)
    }

    pub(crate) fn fixed_frame_access_offset(
        &self,
        backing: Option<&StackFrameBacking>,
        query: FixedFrameOffset,
        width: u32,
    ) -> Option<i64> {
        let size = backing
            .map(|frame| i64::from(frame.size))
            .unwrap_or(self.stack_frame_size);
        let coordinate = self.fixed_frame_byte_offset(backing, query)?;
        let end = coordinate.checked_add(i64::from(width))?;
        (width > 0 && end <= size).then_some(coordinate)
    }

    pub(crate) fn frame_pointer_offset(&self, displacement: i64) -> Option<i64> {
        self.rbp_frame_bias.checked_add(displacement)
    }

    pub(crate) fn rsp_coordinate_from_tables(
        &self,
        site: LoweringSite,
        has_backing: bool,
    ) -> Option<i64> {
        if has_backing && let Some(offsets) = &self.rsp_frame_coordinate_table {
            return offsets.get(&site).copied();
        }
        self.rsp_prologue_delta_table
            .get(&site)
            .map(|delta| delta + self.stack_frame_size)
    }

    pub(crate) fn block_stack_pointer_delta_at(&self, site: Option<LoweringSite>) -> i64 {
        site.and_then(|site| self.block_stack_pointer_deltas.get(&site))
            .copied()
            .unwrap_or(0)
    }

    pub(crate) fn is_stack_pointer_proven(
        &self,
        site: LoweringSite,
        has_backing: bool,
        block_writes_rsp: bool,
    ) -> bool {
        if self.stack_pointer_walk_gated {
            return false;
        }
        if has_backing && let Some(offsets) = &self.rsp_frame_coordinate_table {
            return offsets.contains_key(&site);
        }
        if site.block_idx == 0 {
            return self.rsp_prologue_delta_table.contains_key(&site);
        }
        !block_writes_rsp && self.block_stack_pointer_deltas.contains_key(&site)
    }

    pub(crate) fn has_join_conflict(&self, block_idx: usize) -> bool {
        self.stack_pointer_join_conflicts.contains(&block_idx)
    }

    pub(crate) fn remap_rsp_offset(&self, offset: i64) -> i64 {
        let below_entry = self.stack_frame_size.saturating_sub(offset);
        if below_entry >= 0 {
            below_entry
        } else {
            offset.saturating_add(self.stack_frame_size)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_layout_state_computes_cfa_and_fixed_frame_offsets_standalone() {
        let mut frame = FrameLayoutState {
            stack_frame_size: 0x40,
            entry_frame_pointer_established: true,
            rbp_frame_bias: -8,
            rsp_frame_coordinate_table: Some(HashMap::default()),
            ..FrameLayoutState::default()
        };
        let site0 = LoweringSite {
            block_idx: 0,
            op_idx: 1,
        };
        frame.rsp_prologue_delta_table.insert(site0, -0x10);
        frame.stack_pointer_join_conflicts.insert(3);

        assert_eq!(
            frame.debug_cfa_stack_offset_bias(CallingConvention::SystemVAmd64, 8),
            Some(16)
        );
        assert_eq!(
            frame.slot_to_cfa_biases(CallingConvention::SystemVAmd64, 8),
            (Some(0x48), Some(16))
        );
        assert_eq!(frame.fixed_frame_bounds(None), Some((0, 0x40)));
        assert_eq!(
            frame.fixed_frame_access_offset(
                None,
                FixedFrameOffset {
                    base: StackBase::Rsp,
                    offset: 0x10,
                    pointer_size: 8,
                },
                4,
            ),
            Some(0x10)
        );
        assert_eq!(
            frame.fixed_frame_access_offset(
                None,
                FixedFrameOffset {
                    base: StackBase::Rsp,
                    offset: 0x3e,
                    pointer_size: 8,
                },
                4,
            ),
            None
        );
        assert_eq!(frame.frame_pointer_offset(0x18), Some(0x10));
        assert_eq!(frame.rsp_coordinate_from_tables(site0, false), Some(0x30));
        assert!(frame.is_stack_pointer_proven(site0, false, false));
        assert!(frame.has_join_conflict(3));
        assert_eq!(frame.remap_rsp_offset(0x10), 0x30);
        assert_eq!(frame.remap_rsp_offset(0x50), 0x90);
    }
}
