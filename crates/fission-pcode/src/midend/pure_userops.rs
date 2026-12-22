//! The user operations that only compute a value (Fission's extended p-code
//! set, fused arithmetic, rounding), in a form the builder takes for
//! computation.

use super::*;
use fission_pcode_ir::ExtendedOp;
use fission_pcode_ir::block_cfg::instruction_local_branch_target_seq;
use fission_pcode_ir::space::{RUST_SLEIGH_UNIQUE_SPACE_ID, UNIQUE_SPACE_ID, is_register_space_id};

/// Whether the user operation `name` rounds its operand to an integral value
/// of the same float format.
pub(super) fn rounds_to_integral(name: &str) -> bool {
    matches!(name, "roundeven" | "round_to_integral")
}

#[derive(Clone, Copy)]
enum Rewrite {
    /// `a * b` combined with `c` by this opcode, then converted if `narrows`.
    MultiplyAdd { combine: PcodeOpcode, narrows: bool },
    /// The result goes to a temporary first.
    ThroughTemporary,
}

impl Rewrite {
    fn of(op: &PcodeOp, options: &MlilPreviewOptions) -> Option<Self> {
        let (index, out) = (op.inputs.first()?, op.output.as_ref()?);
        if op.opcode != PcodeOpcode::CallOther || !index.is_constant {
            return None;
        }
        let index = u32::try_from(index.constant_val).ok()?;
        let combine = match options.userops.get(&index)?.as_str() {
            "fused_multiply_add" => PcodeOpcode::FloatAdd,
            "fused_multiply_sub" => PcodeOpcode::FloatSub,
            name if (rounds_to_integral(name) || ExtendedOp::from_name(name).is_some())
                && is_register_space_id(out.space_id) =>
            {
                return Some(Self::ThroughTemporary);
            }
            _ => return None,
        };
        (op.inputs.len() == 4).then(|| Self::MultiplyAdd {
            combine,
            narrows: out.size != op.inputs[1].size,
        })
    }

    fn added_ops(self) -> u32 {
        match self {
            Self::MultiplyAdd { narrows: true, .. } => 2,
            _ => 1,
        }
    }

    /// The operations that replace `op`, which writes `out`.
    fn operations(
        self,
        op: &PcodeOp,
        out: &Varnode,
        mut temporary: impl FnMut(u32) -> Varnode,
    ) -> Vec<(PcodeOpcode, Varnode, Vec<Varnode>)> {
        let (combine, narrows) = match self {
            Self::MultiplyAdd { combine, narrows } => (combine, narrows),
            Self::ThroughTemporary => {
                let value = temporary(out.size);
                return vec![
                    (op.opcode, value.clone(), op.inputs.clone()),
                    (PcodeOpcode::Copy, out.clone(), vec![value]),
                ];
            }
        };
        let [a, b, c] = [1, 2, 3].map(|i| op.inputs[i].clone());
        let size = a.size;
        let product = temporary(size);
        let mut ops = vec![(PcodeOpcode::FloatMult, product.clone(), vec![a, b])];
        if narrows {
            // PowerPC's single forms round a sum of doubles to single.
            let sum = temporary(size);
            ops.push((combine, sum.clone(), vec![product, c]));
            ops.push((PcodeOpcode::FloatFloat2Float, out.clone(), vec![sum]));
        } else {
            ops.push((combine, out.clone(), vec![product, c]));
        }
        ops
    }
}

/// Where each op's sequence number goes once the new ops are in. Relative
/// branches count ops by it.
struct Renumbering {
    /// The old numbers, in order, each with the ops its rewrite adds.
    sequence: Vec<(u32, u32)>,
    /// How many new ops come before the n-th old one.
    added: Vec<u32>,
}

impl Renumbering {
    fn of(pcode: &PcodeFunction, options: &MlilPreviewOptions) -> Self {
        let ops = pcode.blocks.iter().flat_map(|block| &block.ops);
        let mut sequence: Vec<(u32, u32)> = ops
            .map(|op| {
                let added = Rewrite::of(op, options).map_or(0, Rewrite::added_ops);
                (op.seq_num, added)
            })
            .collect();
        sequence.sort_unstable();
        let mut added = vec![0];
        for (n, (_, here)) in sequence.iter().enumerate() {
            added.push(added[n] + here);
        }
        Self { sequence, added }
    }

    fn moved(&self, seq: u32) -> u32 {
        seq + self.added[self.sequence.partition_point(|&(other, _)| other < seq)]
    }

    /// Point the relative branch `op`, still under its old number, at the new
    /// number of its target.
    fn retarget(&self, op: &mut PcodeOp) {
        if !matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
            return;
        }
        let Some(target) = op.inputs.first() else {
            return;
        };
        if let Some(target_seq) = instruction_local_branch_target_seq(op, target) {
            let delta = i64::from(self.moved(target_seq)) - i64::from(self.moved(op.seq_num));
            op.inputs[0] = Varnode::constant(delta, target.size);
        }
    }
}

/// `pcode` with every `fused_multiply_add(a, b, c)` and
/// `fused_multiply_sub(a, b, c)` spelled `a * b + c` and `a * b - c`, and the
/// value of any other pure operation copied to its register from a temporary;
/// `None` when it has none.
///
/// The builder ends argument and return-value recovery at a `CallOther` as at
/// a real call, so a value one writes straight to a return register is lost.
/// C spells the fused operation with the two operators: a compiler that emits
/// a fused instruction for them contracts them the same way.
pub(super) fn with_plain_pure_userops(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
) -> Option<PcodeFunction> {
    let ops = || pcode.blocks.iter().flat_map(|block| &block.ops);
    if !ops().any(|op| Rewrite::of(op, options).is_some()) {
        return None;
    }

    let mut unique = ops()
        .flat_map(|op| op.inputs.iter().chain(&op.output))
        .filter(|vn| matches!(vn.space_id, UNIQUE_SPACE_ID | RUST_SLEIGH_UNIQUE_SPACE_ID))
        .map(|vn| vn.offset + u64::from(vn.size))
        .max()
        .unwrap_or(0)
        .next_multiple_of(16);
    let mut temporary = |size| {
        unique += 16;
        Varnode {
            space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
            offset: unique,
            size,
            is_constant: false,
            constant_val: 0,
        }
    };

    let numbers = Renumbering::of(pcode, options);
    let mut plain = pcode.clone();
    for block in &mut plain.blocks {
        let old = std::mem::take(&mut block.ops);
        for mut op in old {
            let seq_num = numbers.moved(op.seq_num);
            numbers.retarget(&mut op);
            let rewrite = Rewrite::of(&op, options).zip(op.output.as_ref());
            let Some((rewrite, out)) = rewrite else {
                op.seq_num = seq_num;
                block.ops.push(op);
                continue;
            };
            let replacement = rewrite.operations(&op, out, &mut temporary);
            for (seq_num, (opcode, output, inputs)) in (seq_num..).zip(replacement) {
                block.ops.push(PcodeOp {
                    seq_num,
                    opcode,
                    address: op.address,
                    output: Some(output),
                    inputs,
                    asm_mnemonic: op.asm_mnemonic.clone(),
                });
            }
        }
    }
    Some(plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn double(offset: u64) -> Varnode {
        Varnode {
            space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size: 8,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn op(
        seq_num: u32,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) -> PcodeOp {
        PcodeOp {
            seq_num,
            opcode,
            address: 0x1000 + u64::from(seq_num) * 4,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    fn function(name: &str, output: Varnode) -> (PcodeFunction, MlilPreviewOptions) {
        let ops = vec![
            // Over the fused operation, to the copy; and a branch back to it.
            op(
                0,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(2, 4), double(0x80)],
            ),
            op(
                1,
                PcodeOpcode::CallOther,
                Some(output),
                vec![Varnode::constant(3, 4), double(0), double(8), double(16)],
            ),
            op(2, PcodeOpcode::Copy, Some(double(0x40)), vec![double(24)]),
            op(
                3,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(-2, 4), double(0x80)],
            ),
        ];
        let func = PcodeFunction {
            blocks: vec![crate::pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops,
            }],
        };
        let mut options = MlilPreviewOptions::default();
        options.userops.insert(3, name.to_string());
        (func, options)
    }

    #[test]
    fn a_fused_subtraction_is_a_product_and_a_difference() {
        let (func, options) = function("fused_multiply_sub", double(24));
        let plain = with_plain_pure_userops(&func, &options).expect("a fused operation");
        let ops = &plain.blocks[0].ops;
        let product = ops[1].output.clone().expect("the product");
        assert_eq!(
            ops.iter()
                .map(|op| (op.seq_num, op.opcode))
                .collect::<Vec<_>>(),
            [
                (0, PcodeOpcode::CBranch),
                (1, PcodeOpcode::FloatMult),
                (2, PcodeOpcode::FloatSub),
                (3, PcodeOpcode::Copy),
                (4, PcodeOpcode::CBranch),
            ]
        );
        assert_eq!(ops[1].inputs, [double(0), double(8)]);
        assert_eq!(ops[2].inputs, [product, double(16)]);
        assert_eq!(ops[2].output, Some(double(24)));
        // Both branches still name the ops they named.
        let target = |op: &PcodeOp| instruction_local_branch_target_seq(op, &op.inputs[0]);
        assert_eq!((target(&ops[0]), target(&ops[4])), (Some(3), Some(1)));
    }

    #[test]
    fn a_single_result_of_doubles_is_converted_last() {
        let mut single = double(24);
        single.size = 4;
        let (func, options) = function("fused_multiply_add", single.clone());
        let plain = with_plain_pure_userops(&func, &options).expect("a fused operation");
        let ops = &plain.blocks[0].ops;
        assert_eq!(ops[2].opcode, PcodeOpcode::FloatAdd);
        assert_eq!(ops[3].opcode, PcodeOpcode::FloatFloat2Float);
        assert_eq!(ops[3].inputs, [ops[2].output.clone().expect("the sum")]);
        assert_eq!(ops[3].output, Some(single));
        assert_eq!(ops[5].seq_num, 5);
    }

    #[test]
    fn a_pure_value_reaches_its_register_by_a_copy() {
        for name in ["roundeven", "lane_add"] {
            reaches_its_register_by_a_copy(name);
        }
    }

    fn reaches_its_register_by_a_copy(name: &str) {
        let (func, options) = function(name, double(24));
        let plain = with_plain_pure_userops(&func, &options).expect("a pure operation");
        let ops = &plain.blocks[0].ops;
        assert_eq!(ops[1].opcode, PcodeOpcode::CallOther);
        assert_eq!(ops[2].opcode, PcodeOpcode::Copy);
        assert_eq!(ops[2].inputs, [ops[1].output.clone().expect("the value")]);
        assert_eq!(ops[2].output, Some(double(24)));
    }

    #[test]
    fn other_user_operations_are_left_alone() {
        let (func, options) = function("sqrt_estimate", double(24));
        assert!(with_plain_pure_userops(&func, &options).is_none());
    }
}
