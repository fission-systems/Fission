//! ARM branch arms that write a parameter register one path keeps as it
//! entered: one arm by a predicated instruction, the other by an update of the
//! register itself. Both write the parameter's variable, so the merge must read
//! that variable, not compute the update again from its new value.

use super::unrolled_remainder_loop::lift_code;
use super::*;

const BASE: u64 = 0x1000;

fn render_arm(words: &[u32]) -> String {
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let pcode = lift_code("ARM:LE:32:v8", &code, BASE);
    let mut options = preview_options_for(CallingConvention::Arm32);
    options.image_base = 0;
    options.sections = vec![(BASE, BASE + 0x1000)];
    render_mlil_preview(&pcode, "merged", BASE, &options).expect("renders")
}

/// Asserts that `update` (`x -= y;`) is a statement of `code` and that nothing
/// prints `again`, the expression it computes, a second time.
fn assert_updated_once(code: &str, update: &str, again: &str) {
    let updates = code.lines().filter(|line| line.trim() == update).count();
    assert_eq!(updates, 1, "expected one `{update}`:\n{code}");
    assert!(
        !code.contains(again),
        "`{again}` applies `{update}` a second time:\n{code}"
    );
}

/// `if (a <= 2) { if (b > c) c = 33; y = b; } else { c -= a; y = 5; }
/// return c * 17 + y;`
#[test]
fn a_parameter_updated_in_one_arm_is_read_not_recomputed_at_the_merge() {
    let code = render_arm(&[
        0xe350_0002, // cmp   r0, #2
        0xca00_0003, // bgt   1f
        0xe151_0002, // cmp   r1, r2
        0xc300_2021, // movwgt r2, #33
        0xe1a0_3001, // mov   r3, r1
        0xea00_0001, // b     2f
        0xe042_2000, // 1: sub r2, r2, r0
        0xe3a0_3005, // mov   r3, #5
        0xe082_1202, // 2: add r1, r2, r2, lsl #4
        0xe081_0003, // add   r0, r1, r3
        0xe12f_ff1e, // bx    lr
    ]);
    assert_updated_once(&code, "param_3 -= param_1;", "param_3 - param_1");
}

/// The same with `y = c + 1` ahead of `c -= a`: once `c` is updated in place,
/// the merge cannot compute `y` from it any more, so `y` is a variable written
/// before the update.
#[test]
fn a_value_computed_from_the_parameter_before_its_update_is_kept_in_a_variable() {
    let code = render_arm(&[
        0xe350_0002, // cmp   r0, #2
        0xca00_0003, // bgt   1f
        0xe151_0002, // cmp   r1, r2
        0xc300_2021, // movwgt r2, #33
        0xe1a0_3001, // mov   r3, r1
        0xea00_0001, // b     2f
        0xe282_3001, // 1: add r3, r2, #1
        0xe042_2000, // sub   r2, r2, r0
        0xe082_1202, // 2: add r1, r2, r2, lsl #4
        0xe081_0003, // add   r0, r1, r3
        0xe12f_ff1e, // bx    lr
    ]);
    assert_updated_once(&code, "param_3 -= param_1;", "param_3 - param_1");
    let update = code.find("param_3 -= param_1;").expect("checked above");
    let old_value = code
        .find("param_3 + 1")
        .unwrap_or_else(|| panic!("the arm's other value is gone:\n{code}"));
    assert!(
        old_value < update && !code[update..].contains("param_3 + 1"),
        "`param_3 + 1` is computed after `param_3` changed:\n{code}"
    );
}
