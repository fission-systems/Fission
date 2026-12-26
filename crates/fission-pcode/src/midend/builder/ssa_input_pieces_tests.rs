use super::*;
use crate::midend::builder::ssa_test_support::{c, op, random_function};

struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

/// Blocks whose op `o` of block `b` has `shape[b][o]` inputs.
fn blocks_of_shape(shape: &[Vec<usize>]) -> Vec<crate::pcode::PcodeBasicBlock> {
    shape
        .iter()
        .enumerate()
        .map(|(index, ops)| crate::pcode::PcodeBasicBlock {
            index: index as u32,
            start_address: 0x1000 + 0x100 * index as u64,
            successors: Vec::new(),
            ops: ops
                .iter()
                .map(|&inputs| op(PcodeOpcode::Copy, None, vec![c(0, 8); inputs]))
                .collect(),
        })
        .collect()
}

fn piece(byte_offset: u32, value: u32) -> SsaAccessPiece {
    SsaAccessPiece {
        byte_offset,
        value: SsaValueId(value),
    }
}

fn site(block: u32, op: u32, input: u32) -> SsaUseSite {
    SsaUseSite { block, op, input }
}

#[test]
fn an_input_is_laid_out_with_its_piece_when_the_map_lists_one() {
    // Block 0: an op of two inputs and one of none. Block 1: no ops.
    // Block 2: an op of one input.
    let blocks = blocks_of_shape(&[vec![2, 0], Vec::new(), vec![1]]);
    let mut ssa = NirScalarSsa::default();
    ssa.operation_inputs
        .insert(site(0, 0, 0), vec![piece(0, 7)]);
    ssa.operation_inputs
        .insert(site(0, 0, 1), vec![piece(0, 8), piece(4, 9)]);
    ssa.operation_inputs
        .insert(site(2, 0, 0), vec![piece(2, 10)]);
    // Listed where the p-code has no input.
    ssa.operation_inputs
        .insert(site(0, 1, 0), vec![piece(0, 11)]);
    ssa.operation_inputs
        .insert(site(1, 0, 0), vec![piece(0, 12)]);
    ssa.operation_inputs
        .insert(site(2, 0, 1), vec![piece(0, 13)]);
    ssa.operation_inputs
        .insert(site(3, 0, 0), vec![piece(0, 14)]);

    let laid_out = SoleInputPieces::build(&blocks, &ssa);

    assert_eq!(laid_out.get(0, 0, 0), Some(Some(piece(0, 7))));
    assert_eq!(laid_out.get(0, 0, 1), Some(None), "two pieces are not one");
    assert_eq!(laid_out.get(2, 0, 0), Some(Some(piece(2, 10))));
    for (block, op, input) in [
        (0, 0, 2),
        (0, 1, 0),
        (0, 2, 0),
        (1, 0, 0),
        (2, 0, 1),
        (2, 1, 0),
        (3, 0, 0),
        (usize::MAX, 0, 0),
        (0, usize::MAX, 0),
        (0, 0, usize::MAX),
    ] {
        assert_eq!(
            laid_out.get(block, op, input),
            None,
            "the p-code has no input at block {block} op {op} input {input}"
        );
    }
}

#[test]
fn every_input_of_generated_shapes_is_laid_out_with_what_the_map_lists() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let (mut one, mut none, mut several, mut outside) = (0usize, 0usize, 0usize, 0usize);
    for case in 0..300 {
        let shape: Vec<Vec<usize>> = (0..rng.below(7))
            .map(|_| (0..rng.below(6)).map(|_| rng.below(5)).collect())
            .collect();
        let blocks = blocks_of_shape(&shape);
        // Sites in and around the shape, listed with no piece, one or two.
        let (block_span, op_span, input_span) = (shape.len() + 2, 7, 6);
        let mut ssa = NirScalarSsa::default();
        let mut value = 0u32;
        for block in 0..block_span {
            for op in 0..op_span {
                for input in 0..input_span {
                    let pieces = match rng.below(8) {
                        0 | 1 => continue,
                        2 => 0,
                        3..=5 => 1,
                        _ => 2,
                    };
                    let listed = (0..pieces)
                        .map(|at| {
                            value += 1;
                            piece(4 * at, value)
                        })
                        .collect();
                    ssa.operation_inputs
                        .insert(site(block as u32, op as u32, input as u32), listed);
                }
            }
        }

        let laid_out = SoleInputPieces::build(&blocks, &ssa);

        for block in 0..block_span {
            for op in 0..op_span {
                for input in 0..input_span {
                    let listed =
                        ssa.operation_inputs
                            .get(&site(block as u32, op as u32, input as u32));
                    let in_the_pcode = shape
                        .get(block)
                        .and_then(|ops| ops.get(op))
                        .is_some_and(|&inputs| input < inputs);
                    let expected = in_the_pcode.then(|| match listed.map(Vec::as_slice) {
                        Some([sole]) => Some(*sole),
                        _ => None,
                    });
                    assert_eq!(
                        laid_out.get(block, op, input),
                        expected,
                        "case {case}, block {block} op {op} input {input}, shape {shape:?}"
                    );
                    match (in_the_pcode, listed.map(Vec::len)) {
                        (false, _) => outside += 1,
                        (true, Some(1)) => one += 1,
                        (true, Some(2)) => several += 1,
                        (true, _) => none += 1,
                    }
                }
            }
        }
    }
    // About half of what the generator gives.
    assert!(
        one > 800 && none > 800 && several > 500 && outside > 30_000,
        "the generated shapes no longer cover one={one} none={none} several={several} \
         outside={outside}"
    );
}

/// `scalar_ssa_value_at_use` with the use-site map read directly.
fn value_at_use_by_map(
    builder: &PreviewBuilder,
    vn: &Varnode,
    site: LoweringSite,
) -> Option<SsaValueId> {
    let op = builder
        .pcode
        .blocks
        .get(site.block_idx)?
        .ops
        .get(site.op_idx)?;
    let key = VarnodeKey::from(vn);
    let input_idx = op
        .inputs
        .iter()
        .position(|input| VarnodeKey::from(input) == key)?;
    let piece =
        sole_input_piece_by_map(&builder.scalar_ssa, site.block_idx, site.op_idx, input_idx)?;
    let value = builder.scalar_ssa.value(piece.value)?;
    (piece.byte_offset == 0
        && value.storage.space_id == vn.space_id
        && value.storage.offset == vn.offset
        && value.storage.size == vn.size)
        .then_some(value.id)
}

#[test]
fn the_builder_reads_every_input_of_generated_functions_as_the_map_lists_it() {
    let options = MlilPreviewOptions::default();
    let (mut one, mut not_one, mut whole_values, mut other_reads) =
        (0usize, 0usize, 0usize, 0usize);
    for seed in 0..200u64 {
        let pcode = random_function(seed);
        let builder = PreviewBuilder::new(&pcode, &options, None);
        // One block, op and input past the p-code as well.
        for block_idx in 0..=pcode.blocks.len() {
            let ops = pcode
                .blocks
                .get(block_idx)
                .map_or(&[][..], |block| &block.ops);
            for op_idx in 0..=ops.len() {
                let inputs = ops.get(op_idx).map_or(&[][..], |op| &op.inputs);
                for input_idx in 0..=inputs.len() {
                    let listed =
                        sole_input_piece_by_map(&builder.scalar_ssa, block_idx, op_idx, input_idx);
                    assert_eq!(
                        builder.sole_input_piece(block_idx, op_idx, input_idx),
                        listed,
                        "seed {seed}, block {block_idx} op {op_idx} input {input_idx}"
                    );
                    *(if listed.is_some() {
                        &mut one
                    } else {
                        &mut not_one
                    }) += 1;
                }
                for input in inputs {
                    let site = LoweringSite { block_idx, op_idx };
                    let expected = value_at_use_by_map(&builder, input, site);
                    assert_eq!(
                        builder.scalar_ssa_value_at_use(input, site),
                        expected,
                        "seed {seed}, {input:?} at block {block_idx} op {op_idx}"
                    );
                    *(if expected.is_some() {
                        &mut whole_values
                    } else {
                        &mut other_reads
                    }) += 1;
                }
            }
        }
    }
    // About half of what the generator gives.
    assert!(
        one > 1300 && not_one > 6000 && whole_values > 1300 && other_reads > 3000,
        "the generated functions no longer cover one={one} not_one={not_one} \
         whole_values={whole_values} other_reads={other_reads}"
    );
}

#[test]
fn a_site_the_pcode_has_no_input_at_is_read_from_the_map() {
    let options = MlilPreviewOptions::default();
    let pcode = random_function(1);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let past_the_pcode = pcode.blocks.len() as u32;
    let mut ssa = builder.scalar_ssa.as_ref().clone();
    ssa.operation_inputs
        .insert(site(past_the_pcode, 0, 0), vec![piece(0, 3)]);
    builder.scalar_ssa = std::rc::Rc::new(ssa);

    assert_eq!(
        builder.sole_input_piece(past_the_pcode as usize, 0, 0),
        Some(piece(0, 3))
    );
}

#[test]
fn forks_of_a_builder_share_one_layout() {
    let options = MlilPreviewOptions::default();
    let pcode = random_function(1);
    let builder = PreviewBuilder::new(&pcode, &options, None);
    assert!(
        builder.sole_input_pieces.get().is_none(),
        "built on first use"
    );

    let fork = builder.clone();
    let _ = fork.sole_input_piece(0, 0, 0);

    assert!(std::rc::Rc::ptr_eq(
        &fork.sole_input_pieces,
        &builder.sole_input_pieces
    ));
    assert!(
        builder.sole_input_pieces.get().is_some(),
        "the fork's first read laid the inputs out for its parent too"
    );
}
