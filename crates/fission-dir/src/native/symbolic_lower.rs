//! Symbolic lowering of regions and candidates to solver expressions.

use super::*;

pub(super) enum SymbolicOutcome {
    Equivalent,
    Counterexample(Vec<u64>),
    Unknown,
}

pub(super) fn prove_symbolically(
    foundation: &PcodeFoundation,
    region: &PcodeNativeRegion,
) -> Result<SymbolicOutcome, String> {
    let mut solver = Solver::new();
    let mut symbolic_inputs = Vec::with_capacity(region.inputs.len());
    for input in &region.inputs {
        let bits = bits_for_size(input.size());
        let expression = SymExpr::new_var(&input.name, bits);
        if let SymExpr::Var { id, .. } = expression {
            solver
                .insert_node(id, expression.clone())
                .map_err(|error| error.to_string())?;
        }
        symbolic_inputs.push(expression);
    }

    let foundation_expression =
        lower_foundation_symbolically(foundation, region, &symbolic_inputs)?;
    let candidate_expression = lower_candidate_symbolically(&region.expression, &symbolic_inputs)?;
    solver.assert(SymExpr::new_neq(
        foundation_expression,
        candidate_expression,
    ));

    match classify_solver_result(solver.check_sat().map_err(|error| error.to_string())?) {
        SolverVerdict::Equivalent => Ok(SymbolicOutcome::Equivalent),
        SolverVerdict::Unknown => Ok(SymbolicOutcome::Unknown),
        SolverVerdict::Counterexample => {
            // A value the model cannot give is not a counterexample.
            let sample: Option<Vec<u64>> = symbolic_inputs
                .iter()
                .map(|expression| {
                    solver
                        .eval_in_model(expression)
                        .map(|value| value.raw_value())
                })
                .collect();
            Ok(sample.map_or(SymbolicOutcome::Unknown, SymbolicOutcome::Counterexample))
        }
    }
}

fn lower_foundation_symbolically(
    foundation: &PcodeFoundation,
    region: &PcodeNativeRegion,
    inputs: &[SymExpr],
) -> Result<SymExpr, String> {
    let raw = foundation.pcode().as_raw();
    let block = raw
        .blocks
        .iter()
        .find(|block| block.index == region.selection.block_index)
        .ok_or_else(|| format!("block {} disappeared", region.selection.block_index))?;
    let end = region
        .selection
        .first_op
        .checked_add(region.selection.op_count)
        .ok_or_else(|| "region end overflowed".to_string())?;
    let ops = block
        .ops
        .get(region.selection.first_op..end)
        .ok_or_else(|| "region no longer fits its foundation block".to_string())?;

    let input_map = region
        .inputs
        .iter()
        .zip(inputs)
        .filter_map(|(input, expression)| Some((input.location()?, expression.clone())))
        .collect::<HashMap<_, _>>();
    let mut values = HashMap::<ObservedLocation, SymExpr>::new();

    for op in ops {
        let output = op
            .output
            .as_ref()
            .ok_or_else(|| format!("opcode {:?} lost its output", op.opcode))?;
        let output_location = location_of(output);
        let get = |varnode: &Varnode| -> Result<SymExpr, String> {
            if varnode.is_constant {
                return Ok(SymExpr::new_const(
                    mask_value(varnode.constant_val as u64, bits_for_size(varnode.size)),
                    bits_for_size(varnode.size),
                ));
            }
            let location = location_of(varnode);
            if let Some(expr) = values.get(&location) {
                return Ok(expr.clone());
            }
            let wide_prefix = values
                .iter()
                .filter(|(candidate, _)| {
                    candidate.space_id == location.space_id
                        && candidate.offset == location.offset
                        && candidate.size > location.size
                })
                .max_by_key(|(candidate, _)| candidate.size)
                .map(|(_, expr)| expr.clone());
            if let Some(wide) = wide_prefix {
                return Ok(SymExpr::Extract {
                    expr: Box::new(wide),
                    lsb: 0,
                    size: bits_for_size(location.size),
                });
            }
            if values.keys().any(|candidate| {
                candidate.space_id == location.space_id
                    && candidate.offset == location.offset
                    && candidate.size < location.size
            }) {
                return Err(format!(
                    "partial overwrite of narrower value before reading {location:?}"
                ));
            }
            input_map
                .get(&location)
                .cloned()
                .ok_or_else(|| format!("missing symbolic live-in {location:?}"))
        };
        let expression = match op.opcode {
            PcodeOpcode::Copy => get(&op.inputs[0])?,
            PcodeOpcode::IntAdd => {
                SymExpr::Add(Box::new(get(&op.inputs[0])?), Box::new(get(&op.inputs[1])?))
            }
            PcodeOpcode::IntSub => {
                SymExpr::Sub(Box::new(get(&op.inputs[0])?), Box::new(get(&op.inputs[1])?))
            }
            PcodeOpcode::IntAnd => {
                SymExpr::And(Box::new(get(&op.inputs[0])?), Box::new(get(&op.inputs[1])?))
            }
            PcodeOpcode::IntOr => {
                SymExpr::Or(Box::new(get(&op.inputs[0])?), Box::new(get(&op.inputs[1])?))
            }
            PcodeOpcode::IntXor => {
                SymExpr::Xor(Box::new(get(&op.inputs[0])?), Box::new(get(&op.inputs[1])?))
            }
            PcodeOpcode::BoolNegate => widen_boolean(
                SymExpr::Eq(
                    Box::new(get(&op.inputs[0])?),
                    Box::new(SymExpr::new_const(0, bits_for_size(op.inputs[0].size))),
                ),
                bits_for_size(output.size),
            ),
            PcodeOpcode::BoolAnd => {
                let input_bits = bits_for_size(op.inputs[0].size);
                let a = SymExpr::Neq(
                    Box::new(get(&op.inputs[0])?),
                    Box::new(SymExpr::new_const(0, input_bits)),
                );
                let b = SymExpr::Neq(
                    Box::new(get(&op.inputs[1])?),
                    Box::new(SymExpr::new_const(0, input_bits)),
                );
                widen_boolean(
                    SymExpr::And(Box::new(a), Box::new(b)),
                    bits_for_size(output.size),
                )
            }
            PcodeOpcode::BoolOr => {
                let input_bits = bits_for_size(op.inputs[0].size);
                let a = SymExpr::Neq(
                    Box::new(get(&op.inputs[0])?),
                    Box::new(SymExpr::new_const(0, input_bits)),
                );
                let b = SymExpr::Neq(
                    Box::new(get(&op.inputs[1])?),
                    Box::new(SymExpr::new_const(0, input_bits)),
                );
                widen_boolean(
                    SymExpr::Or(Box::new(a), Box::new(b)),
                    bits_for_size(output.size),
                )
            }
            PcodeOpcode::IntEqual => widen_boolean(
                SymExpr::Eq(Box::new(get(&op.inputs[0])?), Box::new(get(&op.inputs[1])?)),
                bits_for_size(output.size),
            ),
            PcodeOpcode::IntNotEqual => widen_boolean(
                SymExpr::Neq(Box::new(get(&op.inputs[0])?), Box::new(get(&op.inputs[1])?)),
                bits_for_size(output.size),
            ),
            PcodeOpcode::IntLess => widen_boolean(
                SymExpr::Ult(Box::new(get(&op.inputs[0])?), Box::new(get(&op.inputs[1])?)),
                bits_for_size(output.size),
            ),
            PcodeOpcode::IntLessEqual => widen_boolean(
                SymExpr::Ule(Box::new(get(&op.inputs[0])?), Box::new(get(&op.inputs[1])?)),
                bits_for_size(output.size),
            ),
            PcodeOpcode::IntLeft => {
                let left = get(&op.inputs[0])?;
                let right = get(&op.inputs[1])?;
                lower_shift_symbolically(
                    left,
                    bits_for_size(op.inputs[0].size),
                    right,
                    bits_for_size(op.inputs[1].size),
                    true,
                )
            }
            PcodeOpcode::IntRight => {
                let left = get(&op.inputs[0])?;
                let right = get(&op.inputs[1])?;
                lower_shift_symbolically(
                    left,
                    bits_for_size(op.inputs[0].size),
                    right,
                    bits_for_size(op.inputs[1].size),
                    false,
                )
            }
            opcode => return Err(format!("unsupported symbolic P-code opcode {opcode:?}")),
        };
        if values.keys().any(|known| {
            known.space_id == output_location.space_id
                && known.offset == output_location.offset
                && known.size > output_location.size
        }) {
            return Err("symbolic partial overwrite of wider value is not modeled".to_string());
        }
        values.retain(|known, _| {
            !(known.space_id == output_location.space_id
                && known.offset == output_location.offset
                && known.size < output_location.size)
        });
        values.insert(output_location, expression);
    }

    if let Some(expr) = values.get(&region.selection.output) {
        return Ok(expr.clone());
    }
    if let Some(wide) = values
        .iter()
        .filter(|(candidate, _)| {
            candidate.space_id == region.selection.output.space_id
                && candidate.offset == region.selection.output.offset
                && candidate.size > region.selection.output.size
        })
        .max_by_key(|(candidate, _)| candidate.size)
        .map(|(_, expr)| expr.clone())
    {
        return Ok(SymExpr::Extract {
            expr: Box::new(wide),
            lsb: 0,
            size: bits_for_size(region.selection.output.size),
        });
    }
    Err("symbolic region did not define its selected output".to_string())
}

fn lower_candidate_symbolically(
    expression: &PcodeNativeExpr,
    inputs: &[SymExpr],
) -> Result<SymExpr, String> {
    match expression {
        PcodeNativeExpr::Input { index, .. } => inputs
            .get(*index)
            .cloned()
            .ok_or_else(|| format!("candidate input index {index} is out of bounds")),
        PcodeNativeExpr::Constant { value, bits } => {
            Ok(SymExpr::new_const(mask_value(*value, *bits), *bits))
        }
        PcodeNativeExpr::Binary {
            op,
            left,
            right,
            bits,
        } => {
            let left_bits = expression_bits(left);
            let right_bits = expression_bits(right);
            let left = lower_candidate_symbolically(left, inputs)?;
            let right = lower_candidate_symbolically(right, inputs)?;
            Ok(match op {
                PcodeNativeBinaryOp::Add => SymExpr::Add(Box::new(left), Box::new(right)),
                PcodeNativeBinaryOp::Subtract => SymExpr::Sub(Box::new(left), Box::new(right)),
                PcodeNativeBinaryOp::BitAnd => SymExpr::And(Box::new(left), Box::new(right)),
                PcodeNativeBinaryOp::BitOr => SymExpr::Or(Box::new(left), Box::new(right)),
                PcodeNativeBinaryOp::BitXor => SymExpr::Xor(Box::new(left), Box::new(right)),
                PcodeNativeBinaryOp::Equal => {
                    widen_boolean(SymExpr::Eq(Box::new(left), Box::new(right)), *bits)
                }
                PcodeNativeBinaryOp::NotEqual => {
                    widen_boolean(SymExpr::Neq(Box::new(left), Box::new(right)), *bits)
                }
                PcodeNativeBinaryOp::UnsignedLess => {
                    widen_boolean(SymExpr::Ult(Box::new(left), Box::new(right)), *bits)
                }
                PcodeNativeBinaryOp::UnsignedLessEqual => {
                    widen_boolean(SymExpr::Ule(Box::new(left), Box::new(right)), *bits)
                }
                PcodeNativeBinaryOp::SignedLess => {
                    widen_boolean(SymExpr::Slt(Box::new(left), Box::new(right)), *bits)
                }
                PcodeNativeBinaryOp::SignedLessEqual => {
                    widen_boolean(SymExpr::Sle(Box::new(left), Box::new(right)), *bits)
                }
                PcodeNativeBinaryOp::Multiply => SymExpr::Mul(Box::new(left), Box::new(right)),
                PcodeNativeBinaryOp::ShiftLeft => {
                    lower_shift_symbolically(left, left_bits, right, right_bits, true)
                }
                PcodeNativeBinaryOp::ShiftRightLogical => {
                    lower_shift_symbolically(left, left_bits, right, right_bits, false)
                }
            })
        }
        PcodeNativeExpr::Convert { op, value, bits } => {
            let from = expression_bits(value);
            let inner = lower_candidate_symbolically(value, inputs)?;
            Ok(match op {
                PcodeNativeConvertOp::ZeroExtend => {
                    if *bits == from {
                        inner
                    } else if *bits < from {
                        SymExpr::Extract {
                            expr: Box::new(inner),
                            lsb: 0,
                            size: *bits,
                        }
                    } else {
                        SymExpr::Concat(
                            Box::new(SymExpr::new_const(0, *bits - from)),
                            Box::new(inner),
                        )
                    }
                }
                PcodeNativeConvertOp::SignExtend => {
                    if *bits == from {
                        inner
                    } else if *bits < from {
                        SymExpr::Extract {
                            expr: Box::new(inner),
                            lsb: 0,
                            size: *bits,
                        }
                    } else {
                        let width = *bits - from;
                        let sign = SymExpr::Slt(
                            Box::new(inner.clone()),
                            Box::new(SymExpr::new_const(0, from)),
                        );
                        SymExpr::Concat(
                            Box::new(SymExpr::Ite {
                                cond: Box::new(sign),
                                t: Box::new(SymExpr::new_const(mask_value(u64::MAX, width), width)),
                                f: Box::new(SymExpr::new_const(0, width)),
                            }),
                            Box::new(inner),
                        )
                    }
                }
                PcodeNativeConvertOp::Truncate { lsb_bits } => SymExpr::Extract {
                    expr: Box::new(inner),
                    lsb: *lsb_bits,
                    size: *bits,
                },
            })
        }
        PcodeNativeExpr::Unary { op, value, bits } => {
            let from = expression_bits(value);
            let inner = lower_candidate_symbolically(value, inputs)?;
            Ok(match op {
                // No solver primitive counts bits, so it expands to the sum of
                // its extracted bits -- exact, and the operand widths here are
                // small enough for that to stay tractable.
                PcodeNativeUnaryOp::PopCount => {
                    let mut sum: Option<SymExpr> = None;
                    for bit in 0..from {
                        let one = SymExpr::Concat(
                            Box::new(SymExpr::new_const(0, bits.saturating_sub(1).max(1))),
                            Box::new(SymExpr::Extract {
                                expr: Box::new(inner.clone()),
                                lsb: bit,
                                size: 1,
                            }),
                        );
                        sum = Some(match sum {
                            None => one,
                            Some(acc) => SymExpr::Add(Box::new(acc), Box::new(one)),
                        });
                    }
                    sum.unwrap_or_else(|| SymExpr::new_const(0, *bits))
                }
            })
        }
    }
}

fn widen_boolean(boolean: SymExpr, bits: u32) -> SymExpr {
    if bits == 1 {
        boolean
    } else {
        SymExpr::Ite {
            cond: Box::new(boolean),
            t: Box::new(SymExpr::new_const(1, bits)),
            f: Box::new(SymExpr::new_const(0, bits)),
        }
    }
}

/// P-code `INT_LEFT`/`INT_RIGHT` on bit-vectors: the shared shift contract
/// in [`crate::scalar_semantics`] (full unsigned count, saturating at the
/// value width), which the PreHIR/HIR lowering uses as well.
fn lower_shift_symbolically(
    left: SymExpr,
    value_bits: u32,
    right: SymExpr,
    amount_bits: u32,
    is_left: bool,
) -> SymExpr {
    let kind = if is_left {
        ShiftKind::Left
    } else {
        ShiftKind::LogicalRight
    };
    shift_sym(kind, left, value_bits, right, amount_bits)
}
