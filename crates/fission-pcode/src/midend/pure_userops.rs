//! The user operations that only compute a value (Fission's extended p-code
//! set, fused arithmetic, rounding, vector configuration), in a form no
//! analysis takes for a call.

use std::collections::HashMap;

use super::*;
use fission_midend_core::rounds_to_integral;
use fission_pcode_ir::block_cfg::instruction_local_branch_target_seq;
use fission_pcode_ir::pcode::optimizer::passes::{ByteOrder, KnownBitsAnalysis, KnownBitsConfig};
use fission_pcode_ir::space::{RUST_SLEIGH_UNIQUE_SPACE_ID, UNIQUE_SPACE_ID, is_register_space_id};
use fission_pcode_ir::{ExtendedOp, userop_index};

/// PowerPC's single-precision load and store formats (`lfs`, `stfs`) and the
/// m68k's memory format of an extended value: a float conversion to C, which
/// has no other spelling for them.
fn converts_format(name: &str) -> bool {
    matches!(
        name,
        "ppc_double_from_single"
            | "ppc_single_from_double"
            | "m68k_memory_from_extended"
            | "m68k_extended_from_memory"
    )
}

/// The m68k's `FMOVE FPn,<integer>`, `__m68k_fround(x, FPCR)`: `x` rounded to
/// an integer in the direction bits 5 and 4 of FPCR give, 1 toward zero.
const M68K_ROUND_TO_INTEGER: &str = "__m68k_fround";
const M68K_ROUNDING_MASK: u64 = 0x30;
const M68K_ROUNDS_TOWARD_ZERO: u64 = 0x10;

/// The m68k's `division_result(overflow, old, new)`: the destination of a
/// divide, which keeps its old value when the quotient does not fit. C leaves
/// that division undefined, so to C the value is `new`.
const M68K_DIVISION_RESULT: &str = "division_result";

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
        || matches!(name, M68K_ROUND_TO_INTEGER | M68K_DIVISION_RESULT)
        || negates(name)
        || divides(name).is_some()
        // The FT32 spec's `bins` and `flip`: a bit-field insert, and a swap of
        // adjacent bit groups.
        || matches!(name, "bit_insert" | "flip")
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
    /// A [`PcodeOpcode::Copy`] of the last operand.
    LastOperand,
    /// The same operation as a [`PcodeOpcode::ValueUserOp`]; a register takes
    /// its result from a temporary. The operand is copied first if `keeps`,
    /// so that [`use_truncations`] can name it after its register changed.
    Value {
        through_temporary: bool,
        keeps: bool,
    },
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
            M68K_DIVISION_RESULT if op.inputs.len() == 4 => return Some(Self::LastOperand),
            _ => {
                return Some(Self::Value {
                    through_temporary: is_register_space_id(out.space_id),
                    keeps: rounds_to_integral(name)
                        && userops.values().any(|name| name == M68K_ROUND_TO_INTEGER),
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
            Self::Unary(_) | Self::LastOperand => 0,
            Self::Divide(_) => 1,
            Self::Value {
                through_temporary,
                keeps,
            } => u32::from(through_temporary) + u32::from(keeps),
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
            Self::LastOperand => {
                let operand = op.inputs.last().cloned().into_iter().collect();
                return vec![(PcodeOpcode::Copy, out.clone(), operand)];
            }
            Self::Value {
                through_temporary,
                keeps,
            } => {
                let mut ops = Vec::new();
                let mut inputs = op.inputs.clone();
                if keeps {
                    let operand = temporary(inputs[1].size);
                    let register = std::mem::replace(&mut inputs[1], operand.clone());
                    ops.push((PcodeOpcode::Copy, operand, vec![register]));
                }
                if !through_temporary {
                    ops.push((PcodeOpcode::ValueUserOp, out.clone(), inputs));
                    return ops;
                }
                let result = temporary(out.size);
                ops.push((PcodeOpcode::ValueUserOp, result.clone(), inputs));
                ops.push((PcodeOpcode::Copy, out.clone(), vec![result]));
                return ops;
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
/// temporary, or in C's terms where it has some ([`Rewrite`]); `None` when it
/// has none.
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
    use_truncations(&mut plain, userops);
    Some(plain)
}

/// Turn each `__m68k_fround(x, FPCR)` of `plain` into a truncation, which is
/// C's cast, where it is one: `x` is already integral, or FPCR is proven to
/// round toward zero. The m68k has no instruction for the cast. A compiler
/// rounds with `FINTRZ` first, or changes FPCR around the move.
fn use_truncations(plain: &mut PcodeFunction, userops: &HashMap<u32, String>) {
    let name = |op: &PcodeOp| Some(userops.get(&userop_index(op)?)?.as_str());
    let rounds = |op: &PcodeOp| name(op) == Some(M68K_ROUND_TO_INTEGER) && op.inputs.len() == 3;
    let mut truncated: Vec<(usize, usize, Varnode)> = Vec::new();
    let mut by_mode: Vec<(usize, usize)> = Vec::new();
    for (at, block) in plain.blocks.iter().enumerate() {
        for (index, op) in block.ops.iter().enumerate().filter(|(_, op)| rounds(op)) {
            match integral_source(&block.ops[..index], &op.inputs[1], &name) {
                Some(source) => truncated.push((at, index, source)),
                None => by_mode.push((at, index)),
            }
        }
    }
    if !by_mode.is_empty() {
        // The only processor with the operation is big-endian.
        let facts = KnownBitsAnalysis::new(KnownBitsConfig {
            byte_order: ByteOrder::Big,
            ..KnownBitsConfig::default()
        })
        .analyze(plain);
        for (at, index) in by_mode {
            let (known, bits) = facts.last_operand_bits(at, index);
            if known & M68K_ROUNDING_MASK == M68K_ROUNDING_MASK
                && bits & M68K_ROUNDING_MASK == M68K_ROUNDS_TOWARD_ZERO
            {
                let source = plain.blocks[at].ops[index].inputs[1].clone();
                truncated.push((at, index, source));
            }
        }
    }
    for (at, index, source) in truncated {
        let op = &mut plain.blocks[at].ops[index];
        op.opcode = PcodeOpcode::FloatTrunc;
        op.inputs = vec![source];
    }
}

/// When `x` after `before` holds a value rounded to an integral one, what to
/// truncate for it: the value before that rounding if it was toward zero (the
/// copy [`Rewrite::Value`] kept), else `x`.
fn integral_source<'a>(
    before: &[PcodeOp],
    x: &Varnode,
    name: &impl Fn(&PcodeOp) -> Option<&'a str>,
) -> Option<Varnode> {
    let mut value = x.clone();
    for (at, op) in before.iter().enumerate().rev() {
        if op.opcode.is_control_flow() {
            return None;
        }
        let Some(out) = op.output.as_ref().filter(|out| overlap(out, &value)) else {
            continue;
        };
        // Nothing in its instruction may branch around the definition.
        let own = before[..at].iter().rev();
        let mut own = own.take_while(|earlier| earlier.address == op.address);
        if *out != value || own.any(|earlier| earlier.opcode.is_control_flow()) {
            return None;
        }
        if op.opcode == PcodeOpcode::Copy {
            value = op.inputs.first()?.clone();
        } else if op.opcode == PcodeOpcode::ValueUserOp && rounds_to_integral(name(op)?) {
            let mode = op.inputs.get(2).filter(|mode| mode.is_constant);
            let toward_zero = mode.is_some_and(|mode| mode.constant_val == 1);
            return Some(if toward_zero {
                op.inputs[1].clone()
            } else {
                x.clone()
            });
        } else {
            return None;
        }
    }
    None
}

fn overlap(a: &Varnode, b: &Varnode) -> bool {
    !a.is_constant
        && !b.is_constant
        && a.space_id == b.space_id
        && a.offset < b.offset + u64::from(b.size)
        && b.offset < a.offset + u64::from(a.size)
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
            ("m68k_memory_from_extended", PcodeOpcode::FloatFloat2Float),
            ("m68k_extended_from_memory", PcodeOpcode::FloatFloat2Float),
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

    #[test]
    fn a_bit_field_insert_or_flip_is_no_longer_a_call() {
        for name in ["bit_insert", "flip"] {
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

    /// A divide whose quotient does not fit is undefined in C, so the value of
    /// the destination is the quotient.
    #[test]
    fn a_division_result_is_the_quotient() {
        let (func, userops) = function(M68K_DIVISION_RESULT, double(24));
        let plain = with_plain_pure_userops(&func, &userops).expect("a pure operation");
        let ops = &plain.blocks[0].ops;
        assert_eq!(ops.len(), 4);
        assert_eq!(ops[1].opcode, PcodeOpcode::Copy);
        assert_eq!(ops[1].inputs, [double(16)]);
        assert_eq!(ops[1].output, Some(double(24)));
    }

    const FP0: u64 = 0x180;
    const FPCR: u64 = 0xb0;

    fn register(offset: u64, size: u32) -> Varnode {
        Varnode {
            size,
            ..double(offset)
        }
    }

    /// The last op of `plain` that has the output `D0`: the value of the cast.
    fn cast(ops: Vec<PcodeOp>) -> PcodeOp {
        let func = PcodeFunction {
            blocks: vec![crate::pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops,
            }],
        };
        let userops = HashMap::from([
            (3, M68K_ROUND_TO_INTEGER.to_string()),
            (4, "round_to_integral".to_string()),
        ]);
        let plain = with_plain_pure_userops(&func, &userops).expect("a rounding");
        let ops = &plain.blocks[0].ops;
        let mut found = ops
            .iter()
            .filter(|op| op.output.as_ref().is_some_and(|out| out.size == 4))
            .filter(|op| op.output != Some(register(FPCR, 4)));
        let mut value = found.next().expect("the cast").clone();
        // Name the operand by the register the copy in front of it read.
        for op in ops.iter().rev().filter(|op| op.opcode == PcodeOpcode::Copy) {
            if op.output.as_ref() == value.inputs.first() {
                value.inputs[0] = op.inputs[0].clone();
            }
        }
        value
    }

    /// `FMOVE.L FP0,D0`.
    fn to_integer(seq_num: u32) -> PcodeOp {
        op(
            seq_num,
            PcodeOpcode::CallOther,
            Some(Varnode {
                space_id: UNIQUE_SPACE_ID,
                ..register(0x900, 4)
            }),
            vec![
                Varnode::constant(3, 4),
                register(FP0, 10),
                register(FPCR, 4),
            ],
        )
    }

    /// `round_to_integral(from, mode)` to FP0.
    fn to_integral(seq_num: u32, from: Varnode, mode: i64) -> PcodeOp {
        op(
            seq_num,
            PcodeOpcode::CallOther,
            Some(register(FP0, 10)),
            vec![Varnode::constant(4, 4), from, Varnode::constant(mode, 4)],
        )
    }

    /// `FMOVE.L #value,FPCR`.
    fn set_fpcr(seq_num: u32, value: i64) -> PcodeOp {
        op(
            seq_num,
            PcodeOpcode::Copy,
            Some(register(FPCR, 4)),
            vec![Varnode::constant(value, 4)],
        )
    }

    /// `FINTRZ` and `FMOVE.L` are C's cast of the value before `FINTRZ`, also
    /// when `FINTRZ` replaced it.
    #[test]
    fn a_move_of_a_truncated_value_is_a_cast() {
        for from in [register(FP0, 10), register(FP0 + 0x10, 10)] {
            let value = cast(vec![to_integral(0, from.clone(), 1), to_integer(1)]);
            assert_eq!(value.opcode, PcodeOpcode::FloatTrunc);
            assert_eq!(value.inputs, [from]);
        }
    }

    /// `FINT` to nearest is not part of a cast: the cast is of its result.
    #[test]
    fn a_move_of_a_rounded_value_keeps_the_rounding() {
        let value = cast(vec![
            to_integral(0, register(FP0 + 0x10, 10), 0),
            to_integer(1),
        ]);
        assert_eq!(value.opcode, PcodeOpcode::FloatTrunc);
        assert_ne!(value.inputs, [register(FP0 + 0x10, 10)]);
    }

    /// Without `FINTRZ` the direction is FPCR's, a cast only when it is proven
    /// toward zero.
    #[test]
    fn a_move_is_a_cast_when_fpcr_rounds_toward_zero() {
        let value = cast(vec![set_fpcr(0, 0x10), to_integer(1)]);
        assert_eq!(value.opcode, PcodeOpcode::FloatTrunc);
        assert_eq!(value.inputs, [register(FP0, 10)]);
        for before in [vec![], vec![set_fpcr(0, 0)], vec![set_fpcr(0, 0x20)]] {
            let mut ops = before.clone();
            ops.push(to_integer(1));
            assert_eq!(
                cast(ops).opcode,
                PcodeOpcode::ValueUserOp,
                "after {before:?}"
            );
        }
    }

    /// FP0 is not the truncated value any more, or need not be.
    #[test]
    fn a_move_of_another_value_is_not_a_cast() {
        let load = op(
            1,
            PcodeOpcode::IntAdd,
            Some(register(FP0, 10)),
            vec![register(FP0, 10), register(FP0, 10)],
        );
        let half = op(
            1,
            PcodeOpcode::Copy,
            Some(register(FP0 + 2, 8)),
            vec![double(0)],
        );
        let call = op(1, PcodeOpcode::Call, None, vec![Varnode::constant(0, 4)]);
        // A branch of FINTRZ's own instruction that may skip it.
        let mut skip = op(
            0,
            PcodeOpcode::CBranch,
            None,
            vec![Varnode::constant(2, 4), double(0x80)],
        );
        let truncated = |seq_num| to_integral(seq_num, register(FP0, 10), 1);
        let mut skipped = truncated(1);
        skipped.address = 0x1000;
        skip.address = 0x1000;
        for (ops, why) in [
            (vec![truncated(0), load, to_integer(2)], "another value"),
            (vec![truncated(0), half, to_integer(2)], "half replaced"),
            (vec![truncated(0), call, to_integer(2)], "after a call"),
            (vec![skip, skipped, to_integer(2)], "a skipped rounding"),
        ] {
            assert_eq!(cast(ops).opcode, PcodeOpcode::ValueUserOp, "{why}");
        }
    }
}
