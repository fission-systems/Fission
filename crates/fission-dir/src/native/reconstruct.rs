//! Region reconstruction: P-code region to native expression, with width/overlap validation.

use super::*;

/// Reconstructs one explicitly selected P-code region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcodeNativeReconstructor {
    selection: PcodeRegionSelection,
    value_space_ids: Vec<u64>,
}

impl PcodeNativeReconstructor {
    #[must_use]
    pub fn new(
        selection: PcodeRegionSelection,
        value_space_ids: impl IntoIterator<Item = u64>,
    ) -> Self {
        let mut value_space_ids = value_space_ids.into_iter().collect::<Vec<_>>();
        value_space_ids.sort_unstable();
        value_space_ids.dedup();
        Self {
            selection,
            value_space_ids,
        }
    }

    #[must_use]
    pub fn selection(&self) -> PcodeRegionSelection {
        self.selection
    }

    #[must_use]
    pub fn value_space_ids(&self) -> &[u64] {
        &self.value_space_ids
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PcodeNativeReconstructError {
    #[error("P-code block {block_index} does not exist")]
    MissingBlock { block_index: u32 },
    #[error("P-code block index {block_index} is ambiguous")]
    AmbiguousBlock { block_index: u32 },
    #[error(
        "region [{first_op}, {end_op}) is outside block {block_index} with {block_ops} operations"
    )]
    RegionOutOfBounds {
        block_index: u32,
        first_op: usize,
        end_op: usize,
        block_ops: usize,
    },
    #[error("empty P-code regions are not reconstructable")]
    EmptyRegion,
    #[error("operation {op_index} uses unsupported opcode {opcode:?}")]
    UnsupportedOpcode {
        op_index: usize,
        opcode: PcodeOpcode,
    },
    #[error("operation {op_index} has a missing output")]
    MissingOutput { op_index: usize },
    #[error("operation {op_index} has unsupported {size}-byte varnode")]
    UnsupportedWidth { op_index: usize, size: u32 },
    #[error(
        "operation {op_index} accesses space {space_id}, which is not admitted as a non-memory value space"
    )]
    UnadmittedAddressSpace { op_index: usize, space_id: u64 },
    #[error(
        "operation {op_index} has incompatible widths: inputs {input_sizes:?}, output {output_size}"
    )]
    WidthMismatch {
        op_index: usize,
        input_sizes: Vec<u32>,
        output_size: u32,
    },
    #[error(
        "region contains overlapping non-identical varnodes in space {space_id}: \
         [0x{left_offset:x}, +{left_size}) and [0x{right_offset:x}, +{right_size})"
    )]
    OverlappingVarnodes {
        space_id: u64,
        left_offset: u64,
        left_size: u32,
        right_offset: u64,
        right_size: u32,
    },
    #[error("selected output {output:?} is not defined by the region")]
    OutputNotDefined { output: ObservedLocation },
    #[error(
        "operation {op_index} overwrites the low {size} bytes of a {existing_size}-byte value \
         at space {space_id} offset 0x{offset:x}; splicing a partial write is not modeled"
    )]
    PartialOverwrite {
        op_index: usize,
        space_id: u64,
        offset: u64,
        size: u32,
        existing_size: u32,
    },
}

impl DirReconstructor for PcodeNativeReconstructor {
    type Error = PcodeNativeReconstructError;

    fn reconstruct(&self, foundation: &PcodeFoundation) -> Result<Vec<DirCandidate>, Self::Error> {
        let raw = foundation.pcode().as_raw();
        let mut matching_blocks = raw
            .blocks
            .iter()
            .filter(|block| block.index == self.selection.block_index);
        let block = matching_blocks
            .next()
            .ok_or(PcodeNativeReconstructError::MissingBlock {
                block_index: self.selection.block_index,
            })?;
        if matching_blocks.next().is_some() {
            return Err(PcodeNativeReconstructError::AmbiguousBlock {
                block_index: self.selection.block_index,
            });
        }
        if self.selection.op_count == 0 {
            return Err(PcodeNativeReconstructError::EmptyRegion);
        }
        let end = self
            .selection
            .first_op
            .checked_add(self.selection.op_count)
            .ok_or(PcodeNativeReconstructError::RegionOutOfBounds {
                block_index: block.index,
                first_op: self.selection.first_op,
                end_op: usize::MAX,
                block_ops: block.ops.len(),
            })?;
        let Some(ops) = block.ops.get(self.selection.first_op..end) else {
            return Err(PcodeNativeReconstructError::RegionOutOfBounds {
                block_index: block.index,
                first_op: self.selection.first_op,
                end_op: end,
                block_ops: block.ops.len(),
            });
        };

        reject_overlapping_varnodes(ops, self.selection.output)?;

        let mut values = HashMap::<ObservedLocation, PcodeNativeExpr>::new();
        let mut inputs = Vec::<PcodeNativeInput>::new();

        for (relative_index, op) in ops.iter().enumerate() {
            let op_index = self.selection.first_op + relative_index;
            let output = op
                .output
                .as_ref()
                .ok_or(PcodeNativeReconstructError::MissingOutput { op_index })?;
            validate_width(op_index, output.size)?;
            validate_value_space(op_index, output, &self.value_space_ids)?;
            let output_location = location_of(output);
            let expression =
                reconstruct_op(op, op_index, &self.value_space_ids, &values, &mut inputs)?;
            // Entries are keyed by (space, offset, size), so a write at one width
            // does not touch the entries at another. `AL`/`AX`/`EAX`/`RAX` share
            // a start, so they overlap and the map has to be kept consistent:
            if let Some(existing) = values
                .keys()
                .filter(|known| {
                    known.space_id == output_location.space_id
                        && known.offset == output_location.offset
                        && known.size > output_location.size
                })
                .map(|known| known.size)
                .max()
            {
                // a narrower write over a wider value splices into it, which the
                // region model does not do -- say so instead of answering with
                // the wide value as though the write had not happened;
                return Err(PcodeNativeReconstructError::PartialOverwrite {
                    op_index,
                    space_id: output_location.space_id,
                    offset: output_location.offset,
                    size: output_location.size,
                    existing_size: existing,
                });
            }
            // a wider write replaces every narrower prefix recorded before it.
            values.retain(|known, _| {
                !(known.space_id == output_location.space_id
                    && known.offset == output_location.offset
                    && known.size < output_location.size)
            });
            values.insert(output_location, expression);
        }

        let expression = values.get(&self.selection.output).cloned().ok_or(
            PcodeNativeReconstructError::OutputNotDefined {
                output: self.selection.output,
            },
        )?;
        let region = PcodeNativeRegion {
            selection: self.selection,
            value_space_ids: self.value_space_ids.clone(),
            inputs,
            expression,
        };
        let pseudocode = render_region_pseudocode(&region);
        let candidate_id = format!(
            "pcode-native-b{}-{}-{}-s{}-o{:x}-n{}",
            self.selection.block_index,
            self.selection.first_op,
            end,
            self.selection.output.space_id,
            self.selection.output.offset,
            self.selection.output.size
        );

        Ok(vec![DirCandidate {
            candidate_id,
            source: CandidateSource::PcodeNative,
            pseudocode,
            semantics: CandidateSemantics::PcodeNativeRegion(region),
        }])
    }
}

fn reconstruct_op(
    op: &PcodeOp,
    op_index: usize,
    value_space_ids: &[u64],
    values: &HashMap<ObservedLocation, PcodeNativeExpr>,
    inputs: &mut Vec<PcodeNativeInput>,
) -> Result<PcodeNativeExpr, PcodeNativeReconstructError> {
    let output = op
        .output
        .as_ref()
        .ok_or(PcodeNativeReconstructError::MissingOutput { op_index })?;
    match op.opcode {
        PcodeOpcode::Copy => {
            require_widths(op, op_index, &[output.size])?;
            value_for(&op.inputs[0], op_index, value_space_ids, values, inputs)
        }
        PcodeOpcode::IntAdd
        | PcodeOpcode::IntSub
        | PcodeOpcode::IntAnd
        | PcodeOpcode::IntOr
        | PcodeOpcode::IntXor
        | PcodeOpcode::IntMult => {
            require_widths(op, op_index, &[output.size, output.size])?;
            let left = value_for(&op.inputs[0], op_index, value_space_ids, values, inputs)?;
            let right = value_for(&op.inputs[1], op_index, value_space_ids, values, inputs)?;
            let op = match op.opcode {
                PcodeOpcode::IntAdd => PcodeNativeBinaryOp::Add,
                PcodeOpcode::IntSub => PcodeNativeBinaryOp::Subtract,
                PcodeOpcode::IntAnd => PcodeNativeBinaryOp::BitAnd,
                PcodeOpcode::IntOr => PcodeNativeBinaryOp::BitOr,
                PcodeOpcode::IntXor => PcodeNativeBinaryOp::BitXor,
                PcodeOpcode::IntMult => PcodeNativeBinaryOp::Multiply,
                _ => unreachable!(),
            };
            Ok(PcodeNativeExpr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
                bits: bits_for_size(output.size),
            })
        }
        PcodeOpcode::IntEqual
        | PcodeOpcode::IntNotEqual
        | PcodeOpcode::IntLess
        | PcodeOpcode::IntLessEqual
        | PcodeOpcode::IntSLess
        | PcodeOpcode::IntSLessEqual => {
            let input_size = op.inputs[0].size;
            validate_width(op_index, input_size)?;
            require_widths(op, op_index, &[input_size, input_size])?;
            let left = value_for(&op.inputs[0], op_index, value_space_ids, values, inputs)?;
            let right = value_for(&op.inputs[1], op_index, value_space_ids, values, inputs)?;
            let op = match op.opcode {
                PcodeOpcode::IntEqual => PcodeNativeBinaryOp::Equal,
                PcodeOpcode::IntNotEqual => PcodeNativeBinaryOp::NotEqual,
                PcodeOpcode::IntLess => PcodeNativeBinaryOp::UnsignedLess,
                PcodeOpcode::IntLessEqual => PcodeNativeBinaryOp::UnsignedLessEqual,
                PcodeOpcode::IntSLess => PcodeNativeBinaryOp::SignedLess,
                PcodeOpcode::IntSLessEqual => PcodeNativeBinaryOp::SignedLessEqual,
                _ => unreachable!(),
            };
            Ok(PcodeNativeExpr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
                bits: bits_for_size(output.size),
            })
        }
        // Flags and boolean negation are not new algebra: each is an identity
        // over operations already modelled, so representing them as a
        // composition keeps evaluation, symbolic lowering and rendering in
        // step automatically -- there is no second definition to get wrong.
        PcodeOpcode::IntCarry
        | PcodeOpcode::IntSCarry
        | PcodeOpcode::IntSBorrow
        | PcodeOpcode::BoolNegate
        | PcodeOpcode::BoolAnd
        | PcodeOpcode::BoolOr => {
            let bits = bits_for_size(output.size);
            if op.opcode == PcodeOpcode::BoolNegate {
                let input_size = op.inputs[0].size;
                validate_width(op_index, input_size)?;
                require_widths(op, op_index, &[input_size])?;
                let value = value_for(&op.inputs[0], op_index, value_space_ids, values, inputs)?;
                let width = bits_for_size(input_size);
                // `!a` on a p-code boolean is `a == 0`.
                return Ok(PcodeNativeExpr::Binary {
                    op: PcodeNativeBinaryOp::Equal,
                    left: Box::new(value),
                    right: Box::new(PcodeNativeExpr::Constant {
                        value: 0,
                        bits: width,
                    }),
                    bits,
                });
            }
            let input_size = op.inputs[0].size;
            validate_width(op_index, input_size)?;
            require_widths(op, op_index, &[input_size, input_size])?;
            let a = value_for(&op.inputs[0], op_index, value_space_ids, values, inputs)?;
            let b = value_for(&op.inputs[1], op_index, value_space_ids, values, inputs)?;
            let width = bits_for_size(input_size);
            let bin = |op, left, right, bits| PcodeNativeExpr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
                bits,
            };
            let zero = PcodeNativeExpr::Constant {
                value: 0,
                bits: width,
            };
            Ok(match op.opcode {
                // Unsigned add overflows exactly when the sum wraps below an operand.
                PcodeOpcode::IntCarry => bin(
                    PcodeNativeBinaryOp::UnsignedLess,
                    bin(PcodeNativeBinaryOp::Add, a.clone(), b, width),
                    a,
                    bits,
                ),
                // Signed add overflows iff `(a + b) <s a` disagrees with `b <s 0`.
                // The comparisons are p-code booleans, one byte wide like the flag
                // they compose into, not a 1-bit value: the verifier admits only
                // whole-byte widths and refused every region built from a 1.
                PcodeOpcode::IntSCarry => bin(
                    PcodeNativeBinaryOp::NotEqual,
                    bin(
                        PcodeNativeBinaryOp::SignedLess,
                        bin(PcodeNativeBinaryOp::Add, a.clone(), b.clone(), width),
                        a,
                        bits,
                    ),
                    bin(PcodeNativeBinaryOp::SignedLess, b, zero, bits),
                    bits,
                ),
                // Signed subtract overflows iff `a <s b` disagrees with `(a - b) <s 0`.
                PcodeOpcode::IntSBorrow => bin(
                    PcodeNativeBinaryOp::NotEqual,
                    bin(PcodeNativeBinaryOp::SignedLess, a.clone(), b.clone(), bits),
                    bin(
                        PcodeNativeBinaryOp::SignedLess,
                        bin(PcodeNativeBinaryOp::Subtract, a, b, width),
                        zero,
                        bits,
                    ),
                    bits,
                ),
                // On p-code booleans (non-zero is true, result is 0 or 1), normalize
                // operands via `!= 0` before combining rather than raw bitwise ops.
                PcodeOpcode::BoolAnd => bin(
                    PcodeNativeBinaryOp::BitAnd,
                    bin(PcodeNativeBinaryOp::NotEqual, a, zero.clone(), bits),
                    bin(PcodeNativeBinaryOp::NotEqual, b, zero, bits),
                    bits,
                ),
                PcodeOpcode::BoolOr => bin(
                    PcodeNativeBinaryOp::BitOr,
                    bin(PcodeNativeBinaryOp::NotEqual, a, zero.clone(), bits),
                    bin(PcodeNativeBinaryOp::NotEqual, b, zero, bits),
                    bits,
                ),
                _ => unreachable!(),
            })
        }
        PcodeOpcode::IntZExt | PcodeOpcode::IntSExt | PcodeOpcode::SubPiece => {
            let input_size = op.inputs[0].size;
            validate_width(op_index, input_size)?;
            let bits = bits_for_size(output.size);
            let value = value_for(&op.inputs[0], op_index, value_space_ids, values, inputs)?;
            let convert = match op.opcode {
                PcodeOpcode::IntZExt => PcodeNativeConvertOp::ZeroExtend,
                PcodeOpcode::IntSExt => PcodeNativeConvertOp::SignExtend,
                PcodeOpcode::SubPiece => {
                    // input1 is the byte offset from the least significant end.
                    let offset = op.inputs.get(1).filter(|vn| vn.is_constant).ok_or(
                        PcodeNativeReconstructError::UnsupportedOpcode {
                            op_index,
                            opcode: op.opcode,
                        },
                    )?;
                    let bytes = u32::try_from(offset.constant_val.max(0)).map_err(|_| {
                        PcodeNativeReconstructError::UnsupportedOpcode {
                            op_index,
                            opcode: op.opcode,
                        }
                    })?;
                    PcodeNativeConvertOp::Truncate {
                        lsb_bits: bytes.saturating_mul(8),
                    }
                }
                _ => unreachable!(),
            };
            Ok(PcodeNativeExpr::Convert {
                op: convert,
                value: Box::new(value),
                bits,
            })
        }
        PcodeOpcode::PopCount => {
            let input_size = op.inputs[0].size;
            validate_width(op_index, input_size)?;
            require_widths(op, op_index, &[input_size])?;
            let value = value_for(&op.inputs[0], op_index, value_space_ids, values, inputs)?;
            Ok(PcodeNativeExpr::Unary {
                op: PcodeNativeUnaryOp::PopCount,
                value: Box::new(value),
                bits: bits_for_size(output.size),
            })
        }
        PcodeOpcode::IntLeft | PcodeOpcode::IntRight => {
            let value_size = op.inputs[0].size;
            let amount_size = op.inputs[1].size;
            validate_width(op_index, value_size)?;
            validate_width(op_index, amount_size)?;
            let bits = bits_for_size(output.size);
            if bits != bits_for_size(value_size) {
                return Err(PcodeNativeReconstructError::UnsupportedWidth {
                    op_index,
                    size: output.size,
                });
            }
            let value = value_for(&op.inputs[0], op_index, value_space_ids, values, inputs)?;
            let amount = value_for(&op.inputs[1], op_index, value_space_ids, values, inputs)?;
            // A shift amount narrower than the shifted value is zero-extended;
            // wider shift amounts must keep their full width because p-code
            // shifts yield 0 whenever `amount >= bit_width` (never masked mod width).
            let amount_bits = bits_for_size(amount_size);
            let amount = if amount_bits < bits {
                PcodeNativeExpr::Convert {
                    op: PcodeNativeConvertOp::ZeroExtend,
                    value: Box::new(amount),
                    bits,
                }
            } else {
                amount
            };
            Ok(PcodeNativeExpr::Binary {
                op: if op.opcode == PcodeOpcode::IntLeft {
                    PcodeNativeBinaryOp::ShiftLeft
                } else {
                    PcodeNativeBinaryOp::ShiftRightLogical
                },
                left: Box::new(value),
                right: Box::new(amount),
                bits,
            })
        }
        PcodeOpcode::Load => {
            // input0 names the space, input1 is the address.
            let Some(space) = op.inputs.first().filter(|vn| vn.is_constant) else {
                return Err(PcodeNativeReconstructError::UnsupportedOpcode {
                    op_index,
                    opcode: op.opcode,
                });
            };
            let space_id = u64::try_from(space.constant_val.max(0)).map_err(|_| {
                PcodeNativeReconstructError::UnsupportedOpcode {
                    op_index,
                    opcode: op.opcode,
                }
            })?;
            let address =
                op.inputs
                    .get(1)
                    .ok_or(PcodeNativeReconstructError::UnsupportedOpcode {
                        op_index,
                        opcode: op.opcode,
                    })?;
            validate_width(op_index, address.size)?;
            validate_width(op_index, output.size)?;
            let address = value_for(address, op_index, value_space_ids, values, inputs)?;
            let bits = bits_for_size(output.size);
            // Two loads are the same value exactly when their addresses are the
            // same expression. Distinct expressions may still alias; that is
            // reported as an assumption rather than assumed away silently.
            if let Some(index) = inputs.iter().position(|input| {
                matches!(
                    &input.origin,
                    PcodeNativeInputOrigin::Memory { space_id: s, address: a, size }
                        if *s == space_id && **a == address && *size == output.size
                )
            }) {
                return Ok(PcodeNativeExpr::Input { index, bits });
            }
            let index = inputs.len();
            inputs.push(PcodeNativeInput {
                name: format!("mem_{index}"),
                origin: PcodeNativeInputOrigin::Memory {
                    space_id,
                    address: Box::new(address),
                    size: output.size,
                },
            });
            Ok(PcodeNativeExpr::Input { index, bits })
        }
        opcode => Err(PcodeNativeReconstructError::UnsupportedOpcode { op_index, opcode }),
    }
}

/// The width an expression produces, for operators whose semantics depend on
/// the *operand* width rather than the result's — a signed comparison yields
/// one bit but must sign-extend from the operands, and a shift count past the
/// operand width yields zero.
pub(super) fn expression_bits(expr: &PcodeNativeExpr) -> u32 {
    match expr {
        PcodeNativeExpr::Input { bits, .. }
        | PcodeNativeExpr::Constant { bits, .. }
        | PcodeNativeExpr::Binary { bits, .. }
        | PcodeNativeExpr::Convert { bits, .. }
        | PcodeNativeExpr::Unary { bits, .. } => *bits,
    }
}

/// `value`, whose meaningful width is `bits`, as a signed 64-bit integer.
pub(super) fn sign_extend(value: u64, bits: u32) -> i64 {
    if bits == 0 || bits >= 64 {
        return value as i64;
    }
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// The value recorded at `location`'s offset under a *wider* size, if any.
///
/// Only a shared start counts: `AL`/`AX`/`EAX`/`RAX` all begin at the same
/// offset, so a narrow read of one is a prefix of the wide value. A varnode
/// that starts elsewhere and merely overlaps (x86's `AH`) is not a prefix and
/// stays rejected -- across the sample set every overlap the reconstructor met
/// was a prefix, and none straddled.
fn widest_containing_prefix(
    values: &HashMap<ObservedLocation, PcodeNativeExpr>,
    location: ObservedLocation,
) -> Option<PcodeNativeExpr> {
    values
        .iter()
        .filter(|(candidate, _)| {
            candidate.space_id == location.space_id
                && candidate.offset == location.offset
                && candidate.size > location.size
        })
        .max_by_key(|(candidate, _)| candidate.size)
        .map(|(_, expression)| expression.clone())
}

fn narrowest_contained_prefix_size(
    values: &HashMap<ObservedLocation, PcodeNativeExpr>,
    location: ObservedLocation,
) -> Option<u32> {
    values
        .keys()
        .filter(|candidate| {
            candidate.space_id == location.space_id
                && candidate.offset == location.offset
                && candidate.size < location.size
        })
        .map(|candidate| candidate.size)
        .min()
}

fn require_widths(
    op: &PcodeOp,
    op_index: usize,
    expected_inputs: &[u32],
) -> Result<(), PcodeNativeReconstructError> {
    let output_size = op.output.as_ref().map_or(0, |output| output.size);
    let actual_inputs = op.inputs.iter().map(|input| input.size).collect::<Vec<_>>();
    for input in &op.inputs {
        validate_width(op_index, input.size)?;
    }
    if actual_inputs != expected_inputs {
        return Err(PcodeNativeReconstructError::WidthMismatch {
            op_index,
            input_sizes: actual_inputs,
            output_size,
        });
    }
    Ok(())
}

fn validate_width(op_index: usize, size: u32) -> Result<(), PcodeNativeReconstructError> {
    if (1..=8).contains(&size) {
        Ok(())
    } else {
        Err(PcodeNativeReconstructError::UnsupportedWidth { op_index, size })
    }
}

fn value_for(
    varnode: &Varnode,
    op_index: usize,
    value_space_ids: &[u64],
    values: &HashMap<ObservedLocation, PcodeNativeExpr>,
    inputs: &mut Vec<PcodeNativeInput>,
) -> Result<PcodeNativeExpr, PcodeNativeReconstructError> {
    validate_width(op_index, varnode.size)?;
    let bits = bits_for_size(varnode.size);
    if varnode.is_constant {
        return Ok(PcodeNativeExpr::Constant {
            value: mask_value(varnode.constant_val as u64, bits),
            bits,
        });
    }

    validate_value_space(op_index, varnode, value_space_ids)?;
    let location = location_of(varnode);
    if let Some(expression) = values.get(&location) {
        return Ok(expression.clone());
    }
    // A narrower read at the same offset is a sub-register view (`EAX` of
    // `RAX`), not a separate location. SLEIGH emits the machine's own
    // upper-bits rule as explicit ops -- an `IntZExt` back to the wide varnode
    // after a 32-bit write -- so this only has to *see through* the view, never
    // to reproduce the rule.
    if let Some(wide) = widest_containing_prefix(values, location) {
        let from = expression_bits(&wide);
        if from > bits {
            return Ok(PcodeNativeExpr::Convert {
                op: PcodeNativeConvertOp::Truncate { lsb_bits: 0 },
                value: Box::new(wide),
                bits,
            });
        }
    }
    if let Some(narrow_size) = narrowest_contained_prefix_size(values, location) {
        return Err(PcodeNativeReconstructError::PartialOverwrite {
            op_index,
            space_id: location.space_id,
            offset: location.offset,
            size: narrow_size,
            existing_size: location.size,
        });
    }
    if let Some(index) = inputs
        .iter()
        .position(|input| input.location() == Some(location))
    {
        return Ok(PcodeNativeExpr::Input { index, bits });
    }

    let index = inputs.len();
    inputs.push(PcodeNativeInput {
        name: input_name(location),
        origin: PcodeNativeInputOrigin::Location(location),
    });
    Ok(PcodeNativeExpr::Input { index, bits })
}

fn validate_value_space(
    op_index: usize,
    varnode: &Varnode,
    value_space_ids: &[u64],
) -> Result<(), PcodeNativeReconstructError> {
    if !varnode.is_constant
        && varnode.space_id != 0
        && value_space_ids.binary_search(&varnode.space_id).is_ok()
    {
        Ok(())
    } else {
        Err(PcodeNativeReconstructError::UnadmittedAddressSpace {
            op_index,
            space_id: varnode.space_id,
        })
    }
}

fn reject_overlapping_varnodes(
    ops: &[PcodeOp],
    selected_output: ObservedLocation,
) -> Result<(), PcodeNativeReconstructError> {
    let mut locations = vec![selected_output];
    for op in ops {
        if let Some(output) = &op.output
            && !output.is_constant
        {
            locations.push(location_of(output));
        }
        locations.extend(
            op.inputs
                .iter()
                .filter(|input| !input.is_constant)
                .map(location_of),
        );
    }
    locations.sort_by_key(|location| (location.space_id, location.offset, location.size));
    locations.dedup();

    for (index, left) in locations.iter().enumerate() {
        for right in &locations[index + 1..] {
            if left.space_id != right.space_id {
                break;
            }
            // A shared start is a sub-register view, which `value_for`
            // resolves by truncating the wider value. Only a genuine straddle
            // -- different starts, overlapping extents -- is still unmodelled.
            if left.offset == right.offset {
                continue;
            }
            let left_end = left.offset.saturating_add(u64::from(left.size));
            let right_end = right.offset.saturating_add(u64::from(right.size));
            if left.offset < right_end && right.offset < left_end {
                return Err(PcodeNativeReconstructError::OverlappingVarnodes {
                    space_id: left.space_id,
                    left_offset: left.offset,
                    left_size: left.size,
                    right_offset: right.offset,
                    right_size: right.size,
                });
            }
        }
    }
    Ok(())
}
