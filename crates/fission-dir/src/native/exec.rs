//! Concrete execution of regions, expression evaluation, sampling and verdict helpers.

use super::*;

pub(super) enum RegionExecError {
    AliasedMemorySample(String),
    Backend(String),
}

pub(super) fn execute_foundation_region(
    foundation: &PcodeFoundation,
    region: &PcodeNativeRegion,
    sample: &[u64],
) -> Result<u64, RegionExecError> {
    if sample.len() != region.inputs.len() {
        return Err(RegionExecError::Backend(format!(
            "sample has {} values for {} live-ins",
            sample.len(),
            region.inputs.len()
        )));
    }
    let raw = foundation.pcode().as_raw();
    let block = raw
        .blocks
        .iter()
        .find(|block| block.index == region.selection.block_index)
        .ok_or_else(|| {
            RegionExecError::Backend(format!(
                "block {} disappeared",
                region.selection.block_index
            ))
        })?;
    let end = region
        .selection
        .first_op
        .checked_add(region.selection.op_count)
        .ok_or_else(|| RegionExecError::Backend("region end overflowed".to_string()))?;
    let ops = block
        .ops
        .get(region.selection.first_op..end)
        .ok_or_else(|| {
            RegionExecError::Backend("region no longer fits its foundation block".to_string())
        })?;

    let mut state = MachineState::new();
    // Static locations first: a load's address expression is built from
    // values computed before it, so it can only reference inputs already
    // seeded here or earlier in this same pass.
    for (input, value) in region.inputs.iter().zip(sample) {
        if let PcodeNativeInputOrigin::Location(location) = &input.origin {
            write_location(&mut state, *location, *value).map_err(RegionExecError::Backend)?;
        }
    }
    let mut seeded_bytes = HashMap::<(u64, u64), u8>::new();
    for (input, value) in region.inputs.iter().zip(sample) {
        if let PcodeNativeInputOrigin::Memory {
            space_id,
            address,
            size,
        } = &input.origin
        {
            let resolved = evaluate_expression(address, sample);
            if resolved
                .checked_add(u64::from(*size).saturating_sub(1))
                .is_none()
            {
                return Err(RegionExecError::AliasedMemorySample(format!(
                    "load of {size} bytes at space {space_id} offset 0x{resolved:x} wraps 64-bit address space"
                )));
            }
            for offset in 0..*size {
                let byte_addr = resolved.wrapping_add(u64::from(offset));
                let byte = ((value >> (offset * 8)) & 0xff) as u8;
                if let Some(&prev) = seeded_bytes.get(&(*space_id, byte_addr))
                    && prev != byte
                {
                    return Err(RegionExecError::AliasedMemorySample(format!(
                        "distinct loads collided at space {space_id} offset 0x{byte_addr:x} \
                         with conflicting bytes 0x{prev:02x} vs 0x{byte:02x}"
                    )));
                }
                seeded_bytes.insert((*space_id, byte_addr), byte);
            }
            write_location(
                &mut state,
                ObservedLocation {
                    space_id: *space_id,
                    offset: resolved,
                    size: *size,
                },
                *value,
            )
            .map_err(RegionExecError::Backend)?;
        }
    }
    let mut solver = Solver::new();
    let mut evaluator = Evaluator::new(&mut state, &mut solver);
    for op in ops {
        match evaluator
            .step(op)
            .map_err(|error| RegionExecError::Backend(error.to_string()))?
        {
            StepResult::Next => {}
            _ => {
                return Err(RegionExecError::Backend(format!(
                    "opcode {:?} changed control flow",
                    op.opcode
                )));
            }
        }
    }
    read_location(&mut state, region.selection.output).map_err(RegionExecError::Backend)
}

fn write_location(
    state: &mut MachineState,
    location: ObservedLocation,
    value: u64,
) -> Result<(), String> {
    let bytes = value.to_le_bytes();
    state
        .write_space(
            location.space_id,
            location.offset,
            &bytes[..location.size as usize],
        )
        .map_err(|error| error.to_string())
}

fn read_location(state: &mut MachineState, location: ObservedLocation) -> Result<u64, String> {
    let bytes = state
        .read_space(location.space_id, location.offset, location.size as usize)
        .map_err(|error| error.to_string())?;
    Ok(bytes
        .iter()
        .enumerate()
        .fold(0_u64, |value, (index, byte)| {
            value | (u64::from(*byte) << (index * 8))
        }))
}

pub(super) fn evaluate_expression(expression: &PcodeNativeExpr, inputs: &[u64]) -> u64 {
    match expression {
        PcodeNativeExpr::Input { index, bits } => inputs
            .get(*index)
            .copied()
            .map_or(0, |value| mask_value(value, *bits)),
        PcodeNativeExpr::Constant { value, bits } => mask_value(*value, *bits),
        PcodeNativeExpr::Binary {
            op,
            left,
            right,
            bits,
        } => {
            let lhs_expr = left.as_ref();
            let left = evaluate_expression(left, inputs);
            let right = evaluate_expression(right, inputs);
            let value = match op {
                PcodeNativeBinaryOp::Add => left.wrapping_add(right),
                PcodeNativeBinaryOp::Subtract => left.wrapping_sub(right),
                PcodeNativeBinaryOp::BitAnd => left & right,
                PcodeNativeBinaryOp::BitOr => left | right,
                PcodeNativeBinaryOp::BitXor => left ^ right,
                PcodeNativeBinaryOp::Equal => u64::from(left == right),
                PcodeNativeBinaryOp::NotEqual => u64::from(left != right),
                PcodeNativeBinaryOp::UnsignedLess => u64::from(left < right),
                PcodeNativeBinaryOp::UnsignedLessEqual => u64::from(left <= right),
                // The operands carry the *operand* width, not the result's, so
                // sign-extend from there before comparing.
                PcodeNativeBinaryOp::SignedLess => {
                    let w = expression_bits(lhs_expr);
                    u64::from(sign_extend(left, w) < sign_extend(right, w))
                }
                PcodeNativeBinaryOp::SignedLessEqual => {
                    let w = expression_bits(lhs_expr);
                    u64::from(sign_extend(left, w) <= sign_extend(right, w))
                }
                PcodeNativeBinaryOp::Multiply => left.wrapping_mul(right),
                PcodeNativeBinaryOp::ShiftLeft => {
                    shift(ShiftKind::Left, left, expression_bits(lhs_expr), right)
                }
                PcodeNativeBinaryOp::ShiftRightLogical => shift(
                    ShiftKind::LogicalRight,
                    left,
                    expression_bits(lhs_expr),
                    right,
                ),
            };
            mask_value(value, *bits)
        }
        PcodeNativeExpr::Convert { op, value, bits } => {
            let from = expression_bits(value);
            let raw = evaluate_expression(value, inputs);
            let converted = match op {
                PcodeNativeConvertOp::ZeroExtend => mask_value(raw, from),
                PcodeNativeConvertOp::SignExtend => sign_extend(mask_value(raw, from), from) as u64,
                PcodeNativeConvertOp::Truncate { lsb_bits } => {
                    if *lsb_bits >= 64 {
                        0
                    } else {
                        mask_value(raw, from) >> lsb_bits
                    }
                }
            };
            mask_value(converted, *bits)
        }
        PcodeNativeExpr::Unary { op, value, bits } => {
            let from = expression_bits(value);
            let raw = mask_value(evaluate_expression(value, inputs), from);
            let result = match op {
                PcodeNativeUnaryOp::PopCount => u64::from(raw.count_ones()),
            };
            mask_value(result, *bits)
        }
    }
}

pub(super) fn deterministic_samples(inputs: &[PcodeNativeInput], limit: u64) -> Vec<Vec<u64>> {
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    if limit == 0 {
        return Vec::new();
    }
    if inputs.is_empty() {
        return vec![Vec::new()];
    }

    let mut samples = Vec::new();
    let mem_input_count = inputs
        .iter()
        .filter(|input| matches!(input.origin, PcodeNativeInputOrigin::Memory { .. }))
        .count();
    if mem_input_count > 1 {
        let base_for = |idx: usize, bits: u32| -> u64 {
            mask_value(((idx as u64) + 1).wrapping_mul(0x1000), bits)
        };
        for (mem_idx, input) in inputs.iter().enumerate() {
            if !matches!(input.origin, PcodeNativeInputOrigin::Memory { .. }) {
                continue;
            }
            let bits = bits_for_size(input.size());
            let max = mask_value(u64::MAX, bits);
            for value in [1, max, 0xaaaa_aaaa_aaaa_aaaa & max] {
                let mut sample: Vec<u64> = inputs
                    .iter()
                    .enumerate()
                    .map(|(i, inp)| {
                        let w = bits_for_size(inp.size());
                        match inp.origin {
                            PcodeNativeInputOrigin::Location(_) => base_for(i, w),
                            PcodeNativeInputOrigin::Memory { .. } => mask_value(0x1111_2222, w),
                        }
                    })
                    .collect();
                sample[mem_idx] = value;
                push_unique_sample(&mut samples, sample, limit);
            }
        }
    }
    let patterns = [0_u64, 1, u64::MAX, 0xaaaaaaaaaaaaaaaa, 0x5555555555555555];
    for pattern in patterns {
        push_unique_sample(
            &mut samples,
            inputs
                .iter()
                .map(|input| mask_value(pattern, bits_for_size(input.size())))
                .collect(),
            limit,
        );
    }
    for (index, input) in inputs.iter().enumerate() {
        let bits = bits_for_size(input.size());
        let max = mask_value(u64::MAX, bits);
        let sign = 1_u64 << (bits - 1);
        for value in [1, max, max.saturating_sub(1), sign, sign.saturating_sub(1)] {
            let mut sample = vec![0; inputs.len()];
            sample[index] = value;
            push_unique_sample(&mut samples, sample, limit);
        }
    }
    samples.truncate(limit);
    samples
}

fn push_unique_sample(samples: &mut Vec<Vec<u64>>, sample: Vec<u64>, limit: usize) {
    if samples.len() < limit && !samples.contains(&sample) {
        samples.push(sample);
    }
}

pub(super) fn counterexample_evidence(
    budget: ValidationBudget,
    executed_traces: u64,
    region: &PcodeNativeRegion,
    sample: &[u64],
    foundation_value: u64,
    candidate_value: u64,
    detail: &str,
) -> (ValidationVerdict, ValidationEvidence) {
    (
        ValidationVerdict::Counterexample,
        ValidationEvidence {
            strength: EvidenceStrength::None,
            budget,
            explored_paths: 1,
            executed_traces,
            assumptions: Vec::new(),
            unresolved_effects: Vec::new(),
            counterexample: Some(DirCounterexample {
                inputs: region
                    .inputs
                    .iter()
                    .zip(sample)
                    .map(|(input, value)| (input.name.clone(), *value))
                    .collect(),
                foundation_observation: format!(
                    "{} = 0x{foundation_value:x}",
                    render_location(region.selection.output)
                ),
                candidate_observation: format!(
                    "{} = 0x{candidate_value:x}",
                    render_location(region.selection.output)
                ),
            }),
            detail: detail.to_string(),
        },
    )
}

pub(super) fn unsupported(
    budget: ValidationBudget,
    kind: UnresolvedEffectKind,
    detail: &str,
) -> (ValidationVerdict, ValidationEvidence) {
    let mut evidence = ValidationEvidence::none(detail);
    evidence.budget = budget;
    evidence.unresolved_effects.push(UnresolvedEffect {
        kind,
        description: detail.to_string(),
    });
    (ValidationVerdict::Unsupported, evidence)
}

pub(super) fn inconclusive_budget(
    budget: ValidationBudget,
    detail: &str,
) -> (ValidationVerdict, ValidationEvidence) {
    let mut evidence = ValidationEvidence::none(detail);
    evidence.budget = budget;
    evidence.unresolved_effects.push(UnresolvedEffect {
        kind: UnresolvedEffectKind::PathBudget,
        description: detail.to_string(),
    });
    (ValidationVerdict::Inconclusive, evidence)
}

pub(super) fn inconclusive_backend(
    budget: ValidationBudget,
    executed_traces: u64,
    detail: impl Into<String>,
) -> (ValidationVerdict, ValidationEvidence) {
    let detail = detail.into();
    let mut evidence = ValidationEvidence::none(detail.clone());
    evidence.budget = budget;
    evidence.executed_traces = executed_traces;
    evidence.unresolved_effects.push(UnresolvedEffect {
        kind: UnresolvedEffectKind::Other,
        description: detail,
    });
    (ValidationVerdict::Inconclusive, evidence)
}
