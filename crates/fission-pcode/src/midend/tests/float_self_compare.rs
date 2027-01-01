//! `x == x` is a NaN test when the operands are floats and constant when they
//! are integers. The p-code operation tells which; the text of a comparison
//! of one variable with itself does not.

use super::*;

/// `return x op x;` for the 8 bytes of the first floating-point argument.
fn compared_with_itself(opcode: PcodeOpcode) -> String {
    let first = reg(0x1200, 8);
    let result = uniq(0x200, 1);
    let op = |seq_num, opcode, output, inputs| PcodeOp {
        seq_num,
        opcode,
        address: 0x2000 + u64::from(seq_num),
        output,
        inputs,
        asm_mnemonic: None,
    };
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x2000,
            successors: vec![],
            ops: vec![
                op(0, opcode, Some(result.clone()), vec![first.clone(), first]),
                op(1, PcodeOpcode::Return, None, vec![cst(0, 8), result]),
            ],
        }],
    };
    render_mlil_preview(&func, "itself", 0x2000, &preview_options()).expect("render")
}

#[test]
fn a_float_compared_with_itself_tests_for_a_nan() {
    let equal = compared_with_itself(PcodeOpcode::FloatEqual);
    assert!(equal.contains("return !__isnan("), "{equal}");
    let not_equal = compared_with_itself(PcodeOpcode::FloatNotEqual);
    assert!(not_equal.contains("return __isnan("), "{not_equal}");
    for (opcode, value) in [
        (PcodeOpcode::IntEqual, "return 1;"),
        (PcodeOpcode::IntNotEqual, "return 0;"),
    ] {
        let code = compared_with_itself(opcode);
        assert!(code.contains(value), "{opcode:?}: {code}");
    }
}
