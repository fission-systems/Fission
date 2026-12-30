//! The user operations that only compute a value (Fission's extended p-code
//! set, fused arithmetic, rounding, vector configuration), in a form no
//! analysis takes for a call.

use std::collections::HashMap;

use super::*;
use fission_pcode_ir::ExtendedOp;
use fission_pcode_ir::block_cfg::instruction_local_branch_target_seq;
use fission_pcode_ir::space::{RUST_SLEIGH_UNIQUE_SPACE_ID, UNIQUE_SPACE_ID, is_register_space_id};

/// Whether the user operation `name` rounds its operand to an integral value
/// of the same float format.
pub(super) fn rounds_to_integral(name: &str) -> bool {
    matches!(name, "roundeven" | "round_to_integral")
}

/// PowerPC's single-precision load and store formats (`lfs`, `stfs`): a float
/// conversion to C, which has no other spelling for them.
fn converts_format(name: &str) -> bool {
    matches!(name, "ppc_double_from_single" | "ppc_single_from_double")
}

/// The negation inside a fused `-(a * b + c)` or `c - a * b`: it leaves a NaN's
/// sign alone, which C does not say of its `-` either way.
fn negates(name: &str) -> bool {
    name == "negate_unless_nan"
}

/// SPARC's 32-bit divides: the low word of this quotient. The instruction
/// gives the nearest word to a quotient that does not fit in one, which is a
/// division C leaves undefined.
fn divides(name: &str) -> Option<PcodeOpcode> {
    match name {
        "saturating_divide" => Some(PcodeOpcode::IntDiv),
        "signed_saturating_divide" => Some(PcodeOpcode::IntSDiv),
        _ => None,
    }
}

/// Whether the user operation `name` only computes a value from its operands
/// (and, for a vector configuration, from the hart's fixed vector length).
/// It touches no memory, status or register but its output, and transfers no
/// control. Any other user operation may do what a call does.
fn computes_only_a_value(name: &str) -> bool {
    rounds_to_integral(name)
        // The RISC-V spec's `vset{i}vl{i}`: the granted length and the `vtype`
        // read back. The spec writes `vl`, `vtype` and `rd` itself.
        || matches!(name, "vsetvl" | "vsetvl_vtype")
        || matches!(name, "fused_multiply_add" | "fused_multiply_sub")
        || converts_format(name)
        || negates(name)
        || divides(name).is_some()
        || ExtendedOp::from_name(name).is_some()
}

/// Whether the user operation `name` only writes memory through its operands:
/// it changes no register or status and transfers no control, so no register
/// value is lost across it. It is still a memory effect.
pub(super) fn writes_only_memory(name: &str) -> bool {
    matches!(name, "masked_store" | "compress_store")
}

#[derive(Clone, Copy)]
enum Rewrite {
    /// `a * b` combined with `c` by this opcode, then converted if `narrows`.
    MultiplyAdd { combine: PcodeOpcode, narrows: bool },
    /// This float operation of the one operand.
    Unary(PcodeOpcode),
    /// The low part of this quotient of the two operands.
    Divide(PcodeOpcode),
    /// The same operation as a [`PcodeOpcode::ValueUserOp`]; a register takes
    /// its result from a temporary.
    Value { through_temporary: bool },
}

impl Rewrite {
    fn of(op: &PcodeOp, userops: &HashMap<u32, String>) -> Option<Self> {
        let (index, out) = (op.inputs.first()?, op.output.as_ref()?);
        if op.opcode != PcodeOpcode::CallOther || !index.is_constant {
            return None;
        }
        let index = u32::try_from(index.constant_val).ok()?;
        let name = userops.get(&index)?.as_str();
        if !computes_only_a_value(name) {
            return None;
        }
        if let (Some(opcode), 3) = (divides(name), op.inputs.len()) {
            return Some(Self::Divide(opcode));
        }
        let combine = match name {
            "fused_multiply_add" if op.inputs.len() == 4 => PcodeOpcode::FloatAdd,
            "fused_multiply_sub" if op.inputs.len() == 4 => PcodeOpcode::FloatSub,
            _ if converts_format(name) && op.inputs.len() == 2 => {
                return Some(Self::Unary(PcodeOpcode::FloatFloat2Float));
            }
            _ if negates(name) && op.inputs.len() == 2 => {
                return Some(Self::Unary(PcodeOpcode::FloatNeg));
            }
            _ => {
                return Some(Self::Value {
                    through_temporary: is_register_space_id(out.space_id),
                });
            }
        };
        Some(Self::MultiplyAdd {
            combine,
            narrows: out.size != op.inputs[1].size,
        })
    }

    fn added_ops(self) -> u32 {
        match self {
            Self::MultiplyAdd { narrows: true, .. } => 2,
            Self::MultiplyAdd { .. } => 1,
            Self::Unary(_) => 0,
            Self::Divide(_) => 1,
            Self::Value { through_temporary } => u32::from(through_temporary),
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
            Self::Unary(opcode) => {
                return vec![(opcode, out.clone(), vec![op.inputs[1].clone()])];
            }
            Self::Divide(opcode) => {
                let quotient = temporary(op.inputs[1].size);
                let low = vec![quotient.clone(), Varnode::constant(0, 4)];
                return vec![
                    (opcode, quotient, op.inputs[1..].to_vec()),
                    (PcodeOpcode::SubPiece, out.clone(), low),
                ];
            }
            Self::MultiplyAdd { combine, narrows } => (combine, narrows),
            Self::Value { through_temporary } => {
                let value = |output| (PcodeOpcode::ValueUserOp, output, op.inputs.clone());
                if !through_temporary {
                    return vec![value(out.clone())];
                }
                let result = temporary(out.size);
                return vec![
                    value(result.clone()),
                    (PcodeOpcode::Copy, out.clone(), vec![result]),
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
    fn of(pcode: &PcodeFunction, userops: &HashMap<u32, String>) -> Self {
        let ops = pcode.blocks.iter().flat_map(|block| &block.ops);
        let mut sequence: Vec<(u32, u32)> = ops
            .map(|op| {
                let added = Rewrite::of(op, userops).map_or(0, Rewrite::added_ops);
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
/// `fused_multiply_sub(a, b, c)` spelled `a * b + c` and `a * b - c`, and
/// every other user operation that only computes a value as a
/// [`PcodeOpcode::ValueUserOp`], whose result a register takes from a
/// temporary; `None` when it has none.
///
/// Call recovery and the ABI analyses take a `CallOther` for a call: it
/// clobbers the caller-saved registers, ends the argument scan and hides the
/// return value set before it. They must be given this form instead, with
/// `userops` naming the language's user operations.
/// C spells the fused operation with the two operators: a compiler that emits
/// a fused instruction for them contracts them the same way.
pub fn with_plain_pure_userops(
    pcode: &PcodeFunction,
    userops: &HashMap<u32, String>,
) -> Option<PcodeFunction> {
    let ops = || pcode.blocks.iter().flat_map(|block| &block.ops);
    if !ops().any(|op| Rewrite::of(op, userops).is_some()) {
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

    let numbers = Renumbering::of(pcode, userops);
    let mut plain = pcode.clone();
    for block in &mut plain.blocks {
        let old = std::mem::take(&mut block.ops);
        for mut op in old {
            let seq_num = numbers.moved(op.seq_num);
            numbers.retarget(&mut op);
            let rewrite = Rewrite::of(&op, userops).zip(op.output.as_ref());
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

    fn function(name: &str, output: Varnode) -> (PcodeFunction, HashMap<u32, String>) {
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
        (func, HashMap::from([(3, name.to_string())]))
    }

    #[test]
    fn a_fused_subtraction_is_a_product_and_a_difference() {
        let (func, userops) = function("fused_multiply_sub", double(24));
        let plain = with_plain_pure_userops(&func, &userops).expect("a fused operation");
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
        let (func, userops) = function("fused_multiply_add", single.clone());
        let plain = with_plain_pure_userops(&func, &userops).expect("a fused operation");
        let ops = &plain.blocks[0].ops;
        assert_eq!(ops[2].opcode, PcodeOpcode::FloatAdd);
        assert_eq!(ops[3].opcode, PcodeOpcode::FloatFloat2Float);
        assert_eq!(ops[3].inputs, [ops[2].output.clone().expect("the sum")]);
        assert_eq!(ops[3].output, Some(single));
        assert_eq!(ops[5].seq_num, 5);
    }

    #[test]
    fn a_userop_c_has_an_operator_for_is_that_operation() {
        for (name, opcode) in [
            ("ppc_double_from_single", PcodeOpcode::FloatFloat2Float),
            ("ppc_single_from_double", PcodeOpcode::FloatFloat2Float),
            ("negate_unless_nan", PcodeOpcode::FloatNeg),
        ] {
            let (mut func, userops) = function(name, double(24));
            func.blocks[0].ops[1].inputs.truncate(2);
            let plain = with_plain_pure_userops(&func, &userops).expect("a float operation");
            let ops = &plain.blocks[0].ops;
            assert_eq!(ops[1].opcode, opcode, "{name}");
            assert_eq!(ops[1].inputs, [double(0)]);
            assert_eq!(ops[1].output, Some(double(24)));
            assert_eq!(ops.len(), 4);
        }
    }

    #[test]
    fn a_saturating_divide_is_the_low_word_of_the_quotient() {
        for (name, opcode) in [
            ("saturating_divide", PcodeOpcode::IntDiv),
            ("signed_saturating_divide", PcodeOpcode::IntSDiv),
        ] {
            let mut word = double(24);
            word.size = 4;
            let (mut func, userops) = function(name, word.clone());
            func.blocks[0].ops[1].inputs.truncate(3);
            let plain = with_plain_pure_userops(&func, &userops).expect("a divide");
            let ops = &plain.blocks[0].ops;
            let quotient = ops[1].output.clone().expect("the quotient");
            assert_eq!((ops[1].opcode, quotient.size), (opcode, 8), "{name}");
            assert_eq!(ops[1].inputs, [double(0), double(8)]);
            assert_eq!(ops[2].opcode, PcodeOpcode::SubPiece);
            assert_eq!(ops[2].inputs, [quotient, Varnode::constant(0, 4)]);
            assert_eq!(ops[2].output, Some(word));
            assert_eq!(ops.len(), 5);
        }
    }

    #[test]
    fn a_pure_value_is_no_longer_a_call() {
        for name in ["roundeven", "round_to_integral", "lane_add"] {
            is_a_value(name);
        }
    }

    #[test]
    fn a_vector_configuration_is_no_longer_a_call() {
        for name in ["vsetvl", "vsetvl_vtype"] {
            is_a_value(name);
        }
    }

    fn is_a_value(name: &str) {
        // A register takes the value by a copy.
        let (func, userops) = function(name, double(24));
        let plain = with_plain_pure_userops(&func, &userops).expect("a pure operation");
        let ops = &plain.blocks[0].ops;
        assert_eq!(ops[1].opcode, PcodeOpcode::ValueUserOp);
        assert!(!ops[1].opcode.is_call() && !ops[1].opcode.is_control_flow());
        assert_eq!(ops[1].inputs, func.blocks[0].ops[1].inputs);
        assert_eq!(ops[2].opcode, PcodeOpcode::Copy);
        assert_eq!(ops[2].inputs, [ops[1].output.clone().expect("the value")]);
        assert_eq!(ops[2].output, Some(double(24)));
        ops[1].validate_shape().expect("a value op");

        // Any other output keeps its op: only the opcode changes.
        let unique = Varnode {
            space_id: UNIQUE_SPACE_ID,
            ..double(0x900)
        };
        let (func, userops) = function(name, unique);
        let plain = with_plain_pure_userops(&func, &userops).expect("a pure operation");
        let (old, new) = (&func.blocks[0].ops, &plain.blocks[0].ops);
        let mut renamed = old[1].clone();
        renamed.opcode = PcodeOpcode::ValueUserOp;
        assert_eq!(new[1], renamed);
        assert_eq!((&new[0], &new[2..]), (&old[0], &old[2..]));
    }

    #[test]
    fn other_user_operations_are_left_alone() {
        let (func, userops) = function("sqrt_estimate", double(24));
        assert!(with_plain_pure_userops(&func, &userops).is_none());
    }
}
