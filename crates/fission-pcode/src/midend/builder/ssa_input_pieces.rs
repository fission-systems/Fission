//! The SSA value an operation input reads, by position.
//!
//! `NirScalarSsa::operation_inputs` is an ordered map keyed by use site, and
//! lowering looks an input up in it for nearly every varnode it reads
//! (`scalar_ssa_value_at_use`), descending the tree each time. A use site is
//! a position in the p-code, so the inputs that read one whole SSA value are
//! laid out here in the p-code's own shape and found by indexing.

use super::*;

/// The piece of each operation input that `operation_inputs` lists with
/// exactly one, laid out by block, op and input.
///
/// The scalar SSA of a builder does not change once the builder exists, so
/// the layout is built once and shared by every fork.
#[derive(Debug)]
pub(in crate::midend::builder) struct SoleInputPieces {
    /// `block_ops[b]..block_ops[b + 1]` are the ops of block `b` in
    /// `op_inputs`.
    block_ops: Vec<usize>,
    /// `op_inputs[o]..op_inputs[o + 1]` are the inputs of that op in
    /// `pieces`.
    op_inputs: Vec<usize>,
    pieces: Vec<Option<SsaAccessPiece>>,
}

impl SoleInputPieces {
    pub(in crate::midend::builder) fn build(
        blocks: &[crate::pcode::PcodeBasicBlock],
        ssa: &NirScalarSsa,
    ) -> Self {
        let mut block_ops = Vec::with_capacity(blocks.len() + 1);
        let mut op_inputs =
            Vec::with_capacity(blocks.iter().map(|block| block.ops.len()).sum::<usize>() + 1);
        let mut inputs = 0usize;
        for block in blocks {
            block_ops.push(op_inputs.len());
            for op in &block.ops {
                op_inputs.push(inputs);
                inputs += op.inputs.len();
            }
        }
        block_ops.push(op_inputs.len());
        op_inputs.push(inputs);
        let mut laid_out = Self {
            block_ops,
            op_inputs,
            pieces: vec![None; inputs],
        };
        for (site, listed) in &ssa.operation_inputs {
            let [piece] = listed.as_slice() else {
                continue;
            };
            // A site the p-code has no input at stays with the map.
            if let Some(at) =
                laid_out.slot(site.block as usize, site.op as usize, site.input as usize)
            {
                laid_out.pieces[at] = Some(*piece);
            }
        }
        laid_out
    }

    fn slot(&self, block: usize, op: usize, input: usize) -> Option<usize> {
        let first_op = *self.block_ops.get(block)?;
        let end_op = *self.block_ops.get(block.checked_add(1)?)?;
        let op_at = first_op.checked_add(op).filter(|at| *at < end_op)?;
        // `op_at` is before the last entry, the end of the last op.
        let (first_input, end_input) = (self.op_inputs[op_at], self.op_inputs[op_at + 1]);
        first_input.checked_add(input).filter(|at| *at < end_input)
    }

    /// The piece `operation_inputs` lists for the input at this position
    /// when it lists exactly one, and `Some(None)` when it lists none or
    /// several. `None` when the p-code has no input at this position: only
    /// the map can say what is listed there.
    #[inline]
    pub(in crate::midend::builder) fn get(
        &self,
        block: usize,
        op: usize,
        input: usize,
    ) -> Option<Option<SsaAccessPiece>> {
        Some(self.pieces[self.slot(block, op, input)?])
    }
}

impl<'a> PreviewBuilder<'a> {
    /// The one piece `scalar_ssa.operation_inputs` lists for the input at
    /// this position; `None` when it lists none or several.
    pub(in crate::midend::builder) fn sole_input_piece(
        &self,
        block: usize,
        op: usize,
        input: usize,
    ) -> Option<SsaAccessPiece> {
        let piece = self
            .sole_input_pieces
            .get_or_init(|| SoleInputPieces::build(&self.pcode.blocks, &self.scalar_ssa))
            .get(block, op, input)
            .unwrap_or_else(|| sole_input_piece_by_map(&self.scalar_ssa, block, op, input));
        #[cfg(any(test, debug_assertions))]
        debug_assert_eq!(
            piece,
            sole_input_piece_by_map(&self.scalar_ssa, block, op, input),
            "the layout must hold what the use-site map lists"
        );
        piece
    }
}

/// [`PreviewBuilder::sole_input_piece`] by its definition: one lookup in the
/// use-site map.
fn sole_input_piece_by_map(
    ssa: &NirScalarSsa,
    block: usize,
    op: usize,
    input: usize,
) -> Option<SsaAccessPiece> {
    let listed = ssa.operation_inputs.get(&SsaUseSite {
        block: u32::try_from(block).ok()?,
        op: u32::try_from(op).ok()?,
        input: u32::try_from(input).ok()?,
    })?;
    match listed.as_slice() {
        [piece] => Some(*piece),
        _ => None,
    }
}

#[cfg(test)]
#[path = "ssa_input_pieces_tests.rs"]
mod tests;
