//! ARM predicated calls: a read past `blne` sees the call's result on the path
//! that made the call, and on the path that skipped it the value the return
//! register already held. Both must be one variable.

use super::unrolled_remainder_loop::lift_code;
use super::*;

const BASE: u64 = 0x1000;
const CALLEE: &str = "sub_1060(";

fn render_arm(words: &[u32]) -> String {
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let pcode = lift_code("ARM:LE:32:v8", &code, BASE);
    let mut options = preview_options_for(CallingConvention::Arm32);
    options.image_base = 0;
    options.sections = vec![(BASE, BASE + 0x1000)];
    render_mlil_preview(&pcode, "guarded_call", BASE, &options).expect("renders")
}

fn assigned_name<'c>(line: &'c str, code: &str) -> &'c str {
    line.split_once(" = ")
        .unwrap_or_else(|| panic!("`{line}` assigns nothing:\n{code}"))
        .0
}

/// The variable `subne r0, r0, #3` reads and writes.
fn guarded_update_variable(code: &str) -> &str {
    let update = code
        .lines()
        .map(str::trim)
        .find(|line| line.contains("= 3;") || line.contains("- 3;"))
        .unwrap_or_else(|| panic!("no guarded update:\n{code}"));
    if let Some(variable) = update.strip_suffix(" -= 3;") {
        return variable;
    }
    let variable = assigned_name(update, code);
    assert_eq!(
        update,
        format!("{variable} = {variable} - 3;"),
        "the skipped update keeps another variable than the one it writes:\n{code}"
    );
    variable
}

/// Every call of the function assigns `variable`, and the return reads it.
fn assert_calls_and_return_use(variable: &str, calls: usize, code: &str) {
    let call_results: Vec<&str> = code
        .lines()
        .map(str::trim)
        .filter(|line| line.contains(CALLEE) && !line.starts_with("extern"))
        .map(|line| assigned_name(line, code))
        .collect();
    assert_eq!(call_results, vec![variable; calls], "{code}");
    assert!(
        code.lines()
            .map(str::trim)
            .any(|line| line.starts_with("return") && line.contains(variable)),
        "the return does not read `{variable}`:\n{code}"
    );
}

/// `int f(int a, int b) { int r = 50; if (b & 4) r = h(b); if (b & 7) r = h(b);
/// if (a & 4) r -= 3; return r ^ a; }`: the second call is predicated, and the
/// path that skips it keeps either the 50 or the first call's result. The
/// return is lowered before the block, so the update between them must already
/// know the call's name; it used to fall back to the parameter that entered the
/// function in `r0`.
#[test]
fn an_update_past_a_guarded_call_keeps_the_variable_of_the_call() {
    let code = render_arm(&[
        0xe92d_4070, // push  {r4, r5, r6, lr}
        0xe1a0_4000, // mov   r4, r0
        0xe1a0_5001, // mov   r5, r1
        0xe311_0004, // tst   r1, #4
        0xe3a0_0032, // mov   r0, #50
        0x0a00_0001, // beq   1f
        0xe1a0_0005, // mov   r0, r5
        0xeb00_000f, // bl    h
        0xe315_0007, // 1: tst r5, #7
        0x11a0_0005, // movne r0, r5
        0x1b00_000c, // blne  h
        0xe314_0004, // tst   r4, #4
        0x1240_0003, // subne r0, r0, #3
        0xe020_0004, // eor   r0, r0, r4
        0xe8bd_8070, // pop   {r4, r5, r6, pc}
    ]);
    let variable = guarded_update_variable(&code);
    assert_calls_and_return_use(variable, 2, &code);
    let defaults: Vec<&str> = code
        .lines()
        .map(str::trim)
        .filter(|line| line.contains("50;"))
        .map(|line| assigned_name(line, &code))
        .collect();
    assert_eq!(defaults, vec![variable], "{code}");
}

/// `int f(int a, int b, unsigned c) { int r = a - b; if (c & 7) r = h(7);
/// if (a != b) r = b; return r; }`: the last write replaces the register
/// without reading it. It must still write the variable the call and the
/// difference share, or the path that skips it returns something else.
#[test]
fn a_guarded_move_past_a_guarded_call_writes_the_variable_of_the_call() {
    let code = render_arm(&[
        0xe92d_4070, // push  {r4, r5, r6, lr}
        0xe1a0_4000, // mov   r4, r0
        0xe1a0_5001, // mov   r5, r1
        0xe040_0001, // sub   r0, r0, r1
        0xe312_0007, // tst   r2, #7
        0x13a0_0007, // movne r0, #7
        0x1b00_0010, // blne  h
        0xe154_0005, // cmp   r4, r5
        0x11a0_0005, // movne r0, r5
        0xe8bd_8070, // pop   {r4, r5, r6, pc}
    ]);
    let lines: Vec<&str> = code.lines().map(str::trim).collect();
    let call = lines
        .iter()
        .find(|line| line.contains(CALLEE) && !line.starts_with("extern"))
        .unwrap_or_else(|| panic!("no call:\n{code}"));
    let variable = assigned_name(call, &code);
    assert_calls_and_return_use(variable, 1, &code);
    let replaced = lines
        .iter()
        .find(|line| line.ends_with("= param_2;") && !line.starts_with('*'))
        .unwrap_or_else(|| panic!("no guarded move:\n{code}"));
    assert_eq!(assigned_name(replaced, &code), variable, "{code}");
}

/// `int f(int a, int b) { if (b & 7) a = h(7); if (b & 4) a -= 3; return a ^ b; }`
/// with the call predicated: the path that skips it keeps the argument.
#[test]
fn a_guarded_call_that_replaces_the_argument_register_is_that_parameter() {
    let code = render_arm(&[
        0xe92d_4010, // push  {r4, lr}
        0xe1a0_4001, // mov   r4, r1
        0xe311_0007, // tst   r1, #7
        0x13a0_0007, // movne r0, #7
        0x1b00_0012, // blne  h
        0xe314_0004, // tst   r4, #4
        0x1240_0003, // subne r0, r0, #3
        0xe020_0004, // eor   r0, r0, r4
        0xe8bd_8010, // pop   {r4, pc}
    ]);
    let variable = guarded_update_variable(&code);
    assert_eq!(variable, "param_1", "{code}");
    assert_calls_and_return_use(variable, 1, &code);
}

/// `void f(int a, unsigned b) { if (b & 7) h(33); g = b; }` with the call
/// predicated: the register held an argument before the guarded load of the
/// call's own argument, so nothing shows that the function returns a value.
#[test]
fn a_guarded_call_past_an_argument_load_does_not_make_the_function_return_it() {
    let code = render_arm(&[
        0xe92d_4010, // push  {r4, lr}
        0xe1a0_4001, // mov   r4, r1
        0xe311_0007, // tst   r1, #7
        0x13a0_0021, // movne r0, #33
        0x1b00_0012, // blne  h
        0xe59f_3004, // ldr   r3, [pc, #4]
        0xe583_4000, // str   r4, [r3]
        0xe8bd_8010, // pop   {r4, pc}
    ]);
    assert!(
        !code.lines().any(|line| line.trim().starts_with("return ")),
        "{code}"
    );
}

/// `float f(int a) { float r = 1.0f; if (a > 5) r = h(3); return r + r; }` on a
/// hard-float target: the 3 set up in `r0` ahead of the predicated call is its
/// argument, not the value `r` keeps when the call is skipped. A default this
/// function does not have must not be printed.
#[test]
fn a_guarded_call_returning_a_float_does_not_keep_the_integer_register() {
    let code = render_arm(&[
        0xe92d_4010, // push  {r4, lr}
        0xe350_0005, // cmp   r0, #5
        0xeeb7_0a00, // vmov.f32 s0, #1.0
        0xe3a0_0003, // mov   r0, #3
        0xcb00_0012, // blgt  h
        0xee30_0a00, // vadd.f32 s0, s0, s0
        0xe8bd_8010, // pop   {r4, pc}
    ]);
    let result = code
        .lines()
        .map(str::trim)
        .find(|line| line.contains("sub_1060(3)"))
        .unwrap_or_else(|| panic!("no call:\n{code}"));
    let variable = assigned_name(result, &code);
    let writes = code
        .lines()
        .filter(|line| line.trim().starts_with(&format!("{variable} = ")))
        .count();
    assert!(writes == 1 && !result.contains('?'), "{code}");
}

/// The same function returning `r` itself: both return registers hold a value
/// at the call, so which one the function returns is not known.
#[test]
fn a_float_kept_past_a_guarded_call_does_not_make_its_argument_a_return_value() {
    let code = render_arm(&[
        0xe92d_4010, // push  {r4, lr}
        0xe350_0005, // cmp   r0, #5
        0xeeb7_0a00, // vmov.f32 s0, #1.0
        0xe3a0_0003, // mov   r0, #3
        0xcb00_0012, // blgt  h
        0xe8bd_8010, // pop   {r4, pc}
    ]);
    assert!(
        !code.lines().any(|line| line.trim().starts_with("return ")),
        "{code}"
    );
}
