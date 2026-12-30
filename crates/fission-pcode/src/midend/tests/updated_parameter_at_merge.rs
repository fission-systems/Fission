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

/// Asserts that `code` computes `value` ahead of `update`, which assigns a
/// variable `value` reads, and nowhere after it.
fn assert_computed_only_before(code: &str, value: &str, update: &str) {
    let updated = code
        .find(update)
        .unwrap_or_else(|| panic!("no `{update}`:\n{code}"));
    assert!(
        code[..updated].contains(value),
        "`{value}` is not computed before `{update}`:\n{code}"
    );
    assert!(
        !code[updated..].contains(value),
        "`{value}` is computed after `{update}`:\n{code}"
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
    assert_computed_only_before(&code, "param_3 + 1", "param_3 -= param_1;");
}

/// `t = d ^ b; if (a > 3) { b = 5 - (b ^ a); t = c + 1; c = 255 - c; }
/// else { b = 255; if (d == 5) c &= d; } return (b ^ c) + t;`
#[test]
fn a_select_at_the_merge_does_not_compute_an_arm_value_from_the_updated_parameter() {
    let code = render_arm(&[
        0xe023_c001, // eor   r12, r3, r1
        0xe350_0003, // cmp   r0, #3
        0x9a00_0004, // bls   1f
        0xe021_1000, // eor   r1, r1, r0
        0xe261_1005, // rsb   r1, r1, #5
        0xe282_c001, // add   r12, r2, #1
        0xe262_20ff, // rsb   r2, r2, #255
        0xea00_0002, // b     2f
        0xe3a0_10ff, // 1: mov r1, #255
        0xe353_0005, // cmp   r3, #5
        0x0002_2003, // andeq r2, r2, r3
        0xe021_0002, // 2: eor r0, r1, r2
        0xe080_000c, // add   r0, r0, r12
        0xe12f_ff1e, // bx    lr
    ]);
    assert_computed_only_before(&code, "param_3 + 1", "param_3 = 255 - param_3;");
}

/// `if (a > 19) { t = c + 1; c = c + a; } else { if ((a ^ c) > b) c = 7 - c;
/// t = b + 3; } return t + c;`: the update is computed in another register and
/// copied into the parameter's after `t`.
#[test]
fn an_arm_value_is_kept_when_the_parameter_is_updated_through_a_copy() {
    let code = render_arm(&[
        0xe350_0013, // cmp   r0, #19
        0xca00_0004, // bgt   1f
        0xe022_0000, // eor   r0, r2, r0
        0xe150_0001, // cmp   r0, r1
        0xe281_0003, // add   r0, r1, #3
        0xc262_2007, // rsbgt r2, r2, #7
        0xea00_0002, // b     2f
        0xe082_1000, // 1: add r1, r2, r0
        0xe282_0001, // add   r0, r2, #1
        0xe1a0_2001, // mov   r2, r1
        0xe080_0002, // 2: add r0, r0, r2
        0xe12f_ff1e, // bx    lr
    ]);
    assert_updated_once(&code, "param_3 += param_1;", "param_3 + param_1");
    assert_computed_only_before(&code, "param_3 + 1", "param_3 += param_1;");
}

/// `if (a >= 6) { if (c & 7) d -= c; t = d; u = c; } else { t = 255 - d;
/// if (b & 4) b |= c; u = d; } return (t ^ b) + u;` with `t` in the register
/// `a` arrives in. A select at the merge would compute `a >= 6` from `t`.
#[test]
fn a_select_at_the_merge_does_not_compute_its_condition_from_the_updated_parameter() {
    let code = render_arm(&[
        0xe350_0006, // cmp   r0, #6
        0xba00_0003, // blt   1f
        0xe312_0007, // tst   r2, #7
        0x1043_3002, // subne r3, r3, r2
        0xe1a0_0003, // mov   r0, r3
        0xea00_0003, // b     2f
        0xe311_0004, // 1: tst r1, #4
        0xe263_00ff, // rsb   r0, r3, #255
        0x1181_1002, // orrne r1, r1, r2
        0xe1a0_2003, // mov   r2, r3
        0xe020_0001, // 2: eor r0, r0, r1
        0xe080_0002, // add   r0, r0, r2
        0xe12f_ff1e, // bx    lr
    ]);
    assert!(
        code.contains("255 - param_4"),
        "the value of the short arm is gone:\n{code}"
    );
    let (_, after_branch) = code
        .split_once("if (")
        .and_then(|(_, rest)| rest.split_once('\n'))
        .unwrap_or_else(|| panic!("no branch:\n{code}"));
    assert!(
        !after_branch.contains("param_1"),
        "`param_1` is read after its register changed:\n{code}"
    );
}
