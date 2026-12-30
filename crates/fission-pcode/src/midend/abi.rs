use crate::midend::cspec::{RegisterNamer, register_namer_for_abi};

use super::support::{StackBase, is_register_varnode};
use super::{CallingConvention, NirBindingOrigin, UNIQUE_SPACE_ID, Varnode};

/// Defensive ceiling on recovered, contiguous formal parameter slots.
/// Large aligned stack accesses alone are not evidence of thousands of formals.
pub(crate) const MAX_RECOVERED_STACK_PARAMS: usize = 1024;

/// `index` if it is below [`MAX_RECOVERED_STACK_PARAMS`]. A refusal is logged:
/// an index this large usually means the stack coordinate itself is wrong (an
/// unsigned displacement, an untracked frame allocation), and the slot is then
/// kept as a plain stack slot.
fn bounded_stack_param_index(index: usize) -> Option<usize> {
    if index < MAX_RECOVERED_STACK_PARAMS {
        return Some(index);
    }
    tracing::debug!(
        index,
        limit = MAX_RECOVERED_STACK_PARAMS,
        "stack parameter index refused; keeping a stack slot"
    );
    None
}

fn param_namer(abi: CallingConvention, int_param_offsets: &[u64]) -> RegisterNamer {
    let mut namer = register_namer_for_abi(abi);
    namer.int_param_offsets = int_param_offsets.to_vec();
    namer
}

fn param_slot_for_name_family(
    namer: &RegisterNamer,
    name: &str,
    param_offsets: &[u64],
) -> Option<usize> {
    let name_family = namer.gpr_family_index_for_name(name)?;
    param_offsets.iter().position(|&off| {
        namer
            .hw_name_at(off, namer.param_slot_size())
            .and_then(|hw| namer.gpr_family_index_for_name(&hw))
            == Some(name_family)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct CarrierResource {
    pub(crate) class: super::CarrierClass,
    pub(crate) slot: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CarrierAssignment {
    pub(crate) resource: CarrierResource,
    pub(crate) coverage_penalty: usize,
    pub(crate) hole_penalty: usize,
    pub(crate) mismatch_penalty: usize,
    pub(crate) duplication_penalty: usize,
    pub(crate) use_after_call_penalty: usize,
    pub(crate) stack_role_conflict_penalty: usize,
}

impl CarrierAssignment {
    pub(crate) fn total_cost(&self) -> usize {
        self.coverage_penalty
            + self.hole_penalty
            + self.mismatch_penalty
            + self.duplication_penalty
            + self.use_after_call_penalty
            + self.stack_role_conflict_penalty
    }
}

pub(crate) trait AbiProvider {
    fn abi(&self) -> CallingConvention;
    fn classify_stack_slot_origin(
        &self,
        is_64bit: bool,
        stack_frame_size: i64,
        base: StackBase,
        offset: i64,
    ) -> NirBindingOrigin;
}

#[derive(Debug, Clone)]
pub(crate) struct AbiState {
    pub(crate) abi: CallingConvention,
    pub(crate) is_64bit: bool,
    pub(crate) pointer_size: u32,
    pub(crate) stack_frame_size: i64,
    /// Ghidra-style .cspec-resolved integer param register offsets (REGISTER-space).
    pub(crate) cspec_param_offsets: Option<Vec<u64>>,
    /// Stack argument base offset from .cspec (overrides ABI-specific default).
    pub(crate) cspec_stack_arg_base: Option<i64>,
    /// Return-address stack size from .cspec prototype (`extrapop`).
    pub(crate) cspec_extrapop: Option<i64>,
    pub(crate) frame_pointer_established: bool,
    /// Byte order of the target: where a value narrower than its stack slot
    /// sits in that slot.
    pub(crate) is_big_endian: bool,
    pub(crate) register_model: Option<std::sync::Arc<crate::midend::cspec::RegisterModel>>,
}

impl AbiState {
    pub(crate) fn new(
        abi: CallingConvention,
        is_64bit: bool,
        pointer_size: u32,
        stack_frame_size: i64,
    ) -> Self {
        Self {
            abi,
            is_64bit,
            pointer_size,
            stack_frame_size,
            cspec_param_offsets: None,
            cspec_stack_arg_base: None,
            cspec_extrapop: None,
            frame_pointer_established: false,
            is_big_endian: false,
            register_model: None,
        }
    }

    /// Creates an `AbiState` with Ghidra-style .cspec overrides applied.
    pub(crate) fn new_with_cspec(
        abi: CallingConvention,
        is_64bit: bool,
        pointer_size: u32,
        stack_frame_size: i64,
        cspec_param_offsets: Option<Vec<u64>>,
        cspec_stack_arg_base: Option<i64>,
        cspec_extrapop: Option<i64>,
    ) -> Self {
        Self {
            abi,
            is_64bit,
            pointer_size,
            stack_frame_size,
            cspec_param_offsets,
            cspec_stack_arg_base,
            cspec_extrapop,
            frame_pointer_established: false,
            is_big_endian: false,
            register_model: None,
        }
    }

    pub(crate) fn with_frame_pointer_established(mut self, established: bool) -> Self {
        self.frame_pointer_established = established;
        self
    }

    pub(crate) fn with_big_endian(mut self, is_big_endian: bool) -> Self {
        self.is_big_endian = is_big_endian;
        self
    }

    /// The start, from the first stack slot, of the slot an access of `size`
    /// bytes at `relative` reads or writes. A slot-aligned access names its
    /// slot. A narrower value promoted to a slot sits at the slot's end on a
    /// big-endian target (`lbz r3, 11(r1)` reads the low byte of the slot at
    /// 8), so an access that ends exactly at the end of a slot names that
    /// slot there. Anything else names none.
    fn stack_slot_start_of_access(&self, relative: i64, size: u32) -> Option<i64> {
        let slot = i64::from(self.pointer_size);
        if relative < 0 || slot == 0 {
            return None;
        }
        let within = relative % slot;
        if within == 0 {
            return Some(relative);
        }
        let size = i64::from(size);
        (self.is_big_endian && size < slot && within + size == slot).then_some(relative - within)
    }

    pub(crate) fn with_register_model(
        mut self,
        model: Option<std::sync::Arc<crate::midend::cspec::RegisterModel>>,
    ) -> Self {
        self.register_model = model;
        self
    }

    fn register_namer(&self) -> RegisterNamer {
        let mut namer = register_namer_for_abi(self.abi);
        namer.int_param_offsets = self.effective_param_offsets().to_vec();
        namer.pointer_size = self.pointer_size;
        if self.register_model.is_some() {
            namer.model = self.register_model.clone();
        }
        namer
    }

    /// Integer parameter register offsets from `.cspec` (empty when not loaded).
    pub(crate) fn effective_param_offsets(&self) -> &[u64] {
        self.cspec_param_offsets.as_deref().unwrap_or(&[])
    }

    /// `(offset, size)` slots derived from `.cspec` integer params.
    pub(crate) fn effective_param_reg_slots(&self) -> Vec<(u64, u32)> {
        self.effective_param_offsets()
            .iter()
            .map(|&off| (off, self.pointer_size))
            .collect()
    }

    pub(crate) fn provider(&self) -> AbiKind {
        AbiKind::for_calling_convention(self.abi)
    }

    pub(crate) fn param_slot_for_varnode(&self, vn: &Varnode) -> Option<usize> {
        if !self.is_64bit
            && !(self.abi == CallingConvention::X86_32
                && !self.effective_param_offsets().is_empty())
            && !matches!(
                self.abi,
                CallingConvention::Arm32
                    | CallingConvention::PowerPc32
                    | CallingConvention::LoongArch32
                    | CallingConvention::Mips32
                    | CallingConvention::RiscV32
                    | CallingConvention::Generic
            )
        {
            return None;
        }
        let offsets = self.effective_param_offsets();
        if is_register_varnode(vn) {
            return offsets
                .iter()
                .position(|&off| off == vn.offset)
                .or_else(|| {
                    (!self.abi.is_x86())
                        .then(|| self.register_namer().integer_param_slot_for_varnode(vn))
                        .flatten()
                });
        }
        if vn.space_id == UNIQUE_SPACE_ID
            && let Some(name) = self
                .register_namer()
                .x86_unique_register_name(vn.offset, vn.size)
        {
            return self.param_slot_for_name(name);
        }
        None
    }

    pub(crate) fn param_slot_for_name(&self, name: &str) -> Option<usize> {
        if !self.is_64bit
            && !(self.abi == CallingConvention::X86_32
                && !self.effective_param_offsets().is_empty())
            && !matches!(
                self.abi,
                CallingConvention::Arm32
                    | CallingConvention::PowerPc32
                    | CallingConvention::LoongArch32
                    | CallingConvention::Mips32
                    | CallingConvention::RiscV32
                    | CallingConvention::Generic
            )
        {
            return None;
        }
        param_slot_for_name_family(&self.register_namer(), name, self.effective_param_offsets())
    }

    pub(crate) fn param_name(&self, slot: usize) -> String {
        format!("param_{}", slot + 1)
    }

    pub(crate) fn param_hw_name(&self, slot: usize) -> Option<String> {
        let offset = *self.effective_param_offsets().get(slot)?;
        self.register_namer()
            .hw_name_at(offset, self.register_namer().param_slot_size())
    }

    /// Outgoing stack-argument slot for a store `offset` bytes above the
    /// stack pointer a call starts with, from the cspec's stack parameter
    /// base and `extrapop`; `None` without a cspec base. x86-32 arguments
    /// belong to `recover_x86_32_stack_args_from_block` instead.
    pub(crate) fn stack_argument_index(&self, offset: i64) -> Option<usize> {
        self.stack_argument_index_of_access(offset, self.pointer_size)
    }

    /// [`Self::stack_argument_index`] for a store of `size` bytes, which on a
    /// big-endian target may write only the end of its slot.
    pub(crate) fn stack_argument_index_of_access(&self, offset: i64, size: u32) -> Option<usize> {
        if self.abi == CallingConvention::X86_32 || self.pointer_size == 0 {
            return None;
        }
        let base = self.cspec_stack_arg_base?;
        let shift = self.cspec_extrapop.unwrap_or(0);
        let start = self.stack_slot_start_of_access(offset + shift - base, size)?;
        Some((start / i64::from(self.pointer_size)) as usize)
    }

    pub(crate) fn incoming_stack_argument_index(
        &self,
        base: StackBase,
        offset: i64,
    ) -> Option<usize> {
        if self.abi != CallingConvention::X86_32 || self.pointer_size == 0 {
            return None;
        }

        let slot_size = i64::from(self.pointer_size);
        let entry_arg_base = self.cspec_stack_arg_base.unwrap_or(slot_size);
        let first_arg_offset = match base {
            // EBP points below the saved frame pointer, so translate the cspec's
            // entry-ESP-relative argument base across that saved word.
            StackBase::Rbp if self.frame_pointer_established => {
                entry_arg_base.checked_add(slot_size)?
            }
            StackBase::Rbp => return None,
            // The tracked frame size is the distance from entry ESP to the current
            // frame ESP, including a saved EBP when one exists.
            StackBase::Rsp => self.stack_frame_size.checked_add(entry_arg_base)?,
        };
        let relative = offset.checked_sub(first_arg_offset)?;
        if relative < 0 || relative % slot_size != 0 {
            return None;
        }
        usize::try_from(relative / slot_size)
            .ok()
            .and_then(bounded_stack_param_index)
    }

    /// Formal-parameter index for a proven entry-stack value. The caller
    /// supplies `entry_offset` in the ABI's entry-SP-relative coordinate;
    /// stack-frame translation belongs to the memory-SSA proof that owns that
    /// coordinate, not to a frame-size estimate here.
    pub(crate) fn incoming_stack_parameter_index_from_entry_offset(
        &self,
        entry_offset: i64,
    ) -> Option<usize> {
        self.incoming_stack_parameter_index_of_access(entry_offset, self.pointer_size)
    }

    /// [`Self::incoming_stack_parameter_index_from_entry_offset`] for a load
    /// of `size` bytes, which on a big-endian target may read only the end
    /// of its slot.
    pub(crate) fn incoming_stack_parameter_index_of_access(
        &self,
        entry_offset: i64,
        size: u32,
    ) -> Option<usize> {
        let slot_size = i64::from(self.pointer_size);
        if slot_size == 0 {
            return None;
        }
        let entry_arg_base = self.cspec_stack_arg_base?;
        let relative = entry_offset.checked_sub(entry_arg_base)?;
        let start = self.stack_slot_start_of_access(relative, size)?;
        let stack_index = usize::try_from(start / slot_size).ok()?;
        self.effective_param_offsets()
            .len()
            .checked_add(stack_index)
            .and_then(bounded_stack_param_index)
    }

    pub(crate) fn classify_stack_slot_origin(
        &self,
        base: StackBase,
        offset: i64,
    ) -> NirBindingOrigin {
        if let Some(index) = self.incoming_stack_argument_index(base, offset) {
            return NirBindingOrigin::ParamIndex(index);
        }
        self.provider().classify_stack_slot_origin(
            self.is_64bit,
            self.stack_frame_size,
            base,
            offset,
        )
    }

    pub(crate) fn assign_carriers<'a, I>(&self, carriers: I) -> Vec<CarrierAssignment>
    where
        I: IntoIterator<Item = &'a Varnode>,
    {
        let mut assignments = Vec::new();
        let mut seen_slots = std::collections::BTreeSet::new();
        let mut expected_next = 0usize;
        for carrier in carriers {
            let Some(slot) = self.param_slot_for_varnode(carrier) else {
                continue;
            };
            let duplication_penalty = usize::from(!seen_slots.insert(slot));
            let hole_penalty = slot.saturating_sub(expected_next);
            expected_next = expected_next.max(slot.saturating_add(1));
            let class = if is_register_varnode(carrier) || carrier.space_id == UNIQUE_SPACE_ID {
                super::CarrierClass::Gpr
            } else {
                super::CarrierClass::LocalSlot
            };
            assignments.push(CarrierAssignment {
                resource: CarrierResource { class, slot },
                coverage_penalty: 0,
                hole_penalty,
                mismatch_penalty: 0,
                duplication_penalty,
                use_after_call_penalty: 0,
                stack_role_conflict_penalty: 0,
            });
        }
        assignments.sort_by(|lhs, rhs| {
            lhs.total_cost()
                .cmp(&rhs.total_cost())
                .then_with(|| lhs.resource.slot.cmp(&rhs.resource.slot))
        });
        assignments
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum AbiKind {
    WindowsX64(WindowsX64AbiProvider),
    Generic(GenericAbiProvider),
}

impl AbiKind {
    pub(crate) fn for_calling_convention(abi: CallingConvention) -> Self {
        match abi {
            CallingConvention::WindowsX64 => Self::WindowsX64(WindowsX64AbiProvider),
            _ => Self::Generic(GenericAbiProvider { abi }),
        }
    }
}

impl AbiProvider for AbiKind {
    fn abi(&self) -> CallingConvention {
        match self {
            Self::WindowsX64(provider) => provider.abi(),
            Self::Generic(provider) => provider.abi(),
        }
    }

    fn classify_stack_slot_origin(
        &self,
        is_64bit: bool,
        stack_frame_size: i64,
        base: StackBase,
        offset: i64,
    ) -> NirBindingOrigin {
        match self {
            Self::WindowsX64(provider) => {
                provider.classify_stack_slot_origin(is_64bit, stack_frame_size, base, offset)
            }
            Self::Generic(provider) => {
                provider.classify_stack_slot_origin(is_64bit, stack_frame_size, base, offset)
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct WindowsX64AbiProvider;

impl AbiProvider for WindowsX64AbiProvider {
    fn abi(&self) -> CallingConvention {
        CallingConvention::WindowsX64
    }

    fn classify_stack_slot_origin(
        &self,
        is_64bit: bool,
        stack_frame_size: i64,
        base: StackBase,
        offset: i64,
    ) -> NirBindingOrigin {
        match base {
            StackBase::Rsp if is_64bit && offset >= stack_frame_size => {
                NirBindingOrigin::HomeSlot(offset)
            }
            _ => NirBindingOrigin::StackOffset(offset),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct GenericAbiProvider {
    abi: CallingConvention,
}

impl AbiProvider for GenericAbiProvider {
    fn abi(&self) -> CallingConvention {
        self.abi
    }

    fn classify_stack_slot_origin(
        &self,
        _is_64bit: bool,
        _stack_frame_size: i64,
        _base: StackBase,
        offset: i64,
    ) -> NirBindingOrigin {
        NirBindingOrigin::StackOffset(offset)
    }
}

#[cfg(test)]
mod stack_parameter_bounds_tests {
    use super::*;

    #[test]
    fn large_ebp_displacement_is_not_a_formal_parameter() {
        let abi = AbiState::new(CallingConvention::X86_32, false, 4, 0)
            .with_frame_pointer_established(true);
        assert_eq!(
            abi.incoming_stack_argument_index(StackBase::Rbp, 8),
            Some(0)
        );
        let last = 8 + (MAX_RECOVERED_STACK_PARAMS as i64 - 1) * 4;
        assert_eq!(
            abi.incoming_stack_argument_index(StackBase::Rbp, last),
            Some(MAX_RECOVERED_STACK_PARAMS - 1)
        );
        for offset in [last + 4, 0x4000_0000] {
            assert_eq!(
                abi.incoming_stack_argument_index(StackBase::Rbp, offset),
                None
            );
            assert_eq!(
                abi.classify_stack_slot_origin(StackBase::Rbp, offset),
                NirBindingOrigin::StackOffset(offset)
            );
        }
    }

    /// `[ebp-0x42c]` encodes its displacement as the four-byte `0xfffffbd4`.
    /// Offsets reach this layer already sign-extended at the operand's width
    /// (#2162), so the slot is the local 0x42c bytes below EBP, never a slot
    /// four gigabytes up the caller's frame.
    #[test]
    fn negative_ebp_displacement_is_a_local_slot() {
        let abi = AbiState::new(CallingConvention::X86_32, false, 4, 0)
            .with_frame_pointer_established(true);
        let offset = i64::from(0xffff_fbd4_u32 as i32);
        assert_eq!(offset, -0x42c);
        assert_eq!(
            abi.incoming_stack_argument_index(StackBase::Rbp, offset),
            None
        );
        assert_eq!(
            abi.classify_stack_slot_origin(StackBase::Rbp, offset),
            NirBindingOrigin::StackOffset(-0x42c)
        );
    }

    #[test]
    fn proven_entry_offset_is_also_bounded() {
        let mut abi = AbiState::new(CallingConvention::X86_32, false, 4, 0);
        abi.cspec_stack_arg_base = Some(4);
        assert_eq!(
            abi.incoming_stack_parameter_index_from_entry_offset(4),
            Some(0)
        );
        assert_eq!(
            abi.incoming_stack_parameter_index_from_entry_offset(0x4000_0004),
            None
        );
    }
}
