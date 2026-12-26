//! Stack, aggregate, and memory-surface recovery helpers.

pub(super) use super::*;

pub(in crate::midend::builder) mod aggregate_recovery;
pub(in crate::midend::builder) mod param_width_evidence;
mod stack_slot_diagnostics;
mod stack_slots;

#[cfg(test)]
pub(in crate::midend::builder) use stack_slots::FixedFrameWalkMemo;
