use super::*;
use fission_midend_core::ir::{
    FormatFamily, SelectionAxis, StringLiteralWidth, Utf16LiteralPrefix, narrow_string_literal,
    sanitize_c_identifier, string_literal_width, utf16_string_literal,
};
use fission_midend_core::ir::{
    SsaGuardRangePrecision, SsaMemoryRegion, SsaMemoryValueId, SsaOpSite, SsaValueDefinition,
};
use fission_midend_ssa::dynamic_guards::PointerResolver;
use fission_pcode_ir::block_cfg::signed_const_displacement;
use std::collections::BTreeSet;

mod fixed_frame;
mod globals_and_literals;
mod params;
mod relocated_operand;
mod slot_bindings;
mod stack_address;
mod thread_context;

pub(in crate::midend::builder) use fixed_frame::FixedFrameWalkMemo;

#[cfg(test)]
use slot_bindings::is_slot_param_name;
use slot_bindings::stack_slot_byte_size;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::midend::builder) struct ResolvedGlobalPointer {
    pub name: String,
    pub byte_offset: i64,
    pub global_size: Option<u64>,
}

#[cfg(test)]
mod tests;
