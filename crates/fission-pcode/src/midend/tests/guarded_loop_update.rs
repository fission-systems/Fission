use super::unrolled_remainder_loop::lift_x86_64;
use super::*;

/// The Csmith `lost-loop-store` reproducer, reduced: two flags zeroed before
/// a loop, each set by a `cmove` inside it (one at the loop head, one behind
/// a branch in the body), and each tested after the loop to guard a store.
///
/// ```text
/// func_1: mov  edx, [c]          ; c @ 0x404010
///         xor  edi, edi
///         xor  ecx, ecx
///         mov  esi, 1
/// head:   test dx, dx
///         cmove ecx, esi
///         cmp  dx, 0x3f
///         ja   cont
///         test dl, 1
///         cmove edi, esi
/// cont:   add  edx, 4
///         test edx, edx
///         jle  head
///         test dil, dil
///         je   no_f
///         mov  qword [f], 7      ; f @ 0x404014
/// no_f:   test cl, cl
///         je   out
///         mov  dword [g], 0      ; g @ 0x40401c
/// out:    mov  eax, 2
///         ret
/// ```
const TWO_GUARDED_FLAGS: [u8; 76] = [
    0x8b, 0x15, 0x04, 0x2f, 0x00, 0x00, 0x31, 0xff, 0x31, 0xc9, 0xbe, 0x01, 0x00, 0x00, 0x00, 0x66,
    0x85, 0xd2, 0x0f, 0x44, 0xce, 0x66, 0x83, 0xfa, 0x3f, 0x77, 0x06, 0xf6, 0xc2, 0x01, 0x0f, 0x44,
    0xfe, 0x83, 0xc2, 0x04, 0x85, 0xd2, 0x7e, 0xe7, 0x40, 0x84, 0xff, 0x74, 0x0b, 0x48, 0xc7, 0x05,
    0xd6, 0x2e, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x84, 0xc9, 0x74, 0x0a, 0xc7, 0x05, 0xd0, 0x2e,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3,
];

/// The variable an `if` guarding the store to `global` tests.
fn guard_variable_of_store<'c>(code: &'c str, global: &str) -> &'c str {
    let lines: Vec<&str> = code.lines().map(str::trim).collect();
    let store = lines
        .iter()
        .position(|line| line.contains(global) && line.contains(" = "))
        .unwrap_or_else(|| panic!("no store to {global}:\n{code}"));
    let guard = lines[..store]
        .iter()
        .rev()
        .find(|line| line.starts_with("if ("))
        .unwrap_or_else(|| panic!("the store to {global} is not guarded:\n{code}"));
    guard
        .trim_start_matches("if (")
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .find(|word| {
            word.chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && !matches!(*word, "uchar" | "uint" | "ushort" | "int" | "char")
        })
        .unwrap_or_else(|| panic!("no variable in `{guard}`:\n{code}"))
}

/// Each flag tested after the loop is the variable zeroed before it and set
/// inside it. The loop is lowered before its preheader, so the post-loop test
/// and the loop's guarded update named the register before the `xor` that
/// zeroes it had a name; the `xor` then took a fresh one, and the test read a
/// variable nothing before the loop assigns (or the update wrote one nothing
/// after the loop reads), dropping the stores to `f` and `g`.
#[test]
fn a_flag_set_by_a_guarded_update_in_a_loop_is_the_variable_zeroed_before_it() {
    let pcode = lift_x86_64(&TWO_GUARDED_FLAGS, 0x401106);
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    // An ELF image with the text and data sections the reproducer used, so
    // the stores to `f` and `g` are stores to known globals.
    options.format = "ELF".to_string();
    options.image_base = 0x40_0000;
    options.sections = vec![(0x40_1000, 0x40_2000), (0x40_4000, 0x40_5000)];
    let code = render_mlil_preview(&pcode, "func_1", 0x401106, &options).expect("renders");
    let (before_loop, rest) = code
        .split_once("do {")
        .unwrap_or_else(|| panic!("no loop:\n{code}"));
    let (loop_body, _) = rest
        .split_once("} while")
        .unwrap_or_else(|| panic!("no loop condition:\n{code}"));
    for global in ["404014", "40401c"] {
        let flag = guard_variable_of_store(&code, global);
        assert!(
            before_loop.contains(&format!("{flag} = 0;")),
            "the flag `{flag}` guarding the store to {global} is not zeroed before the loop:\n{code}"
        );
        assert!(
            loop_body.contains(&format!("{flag} = ")),
            "the flag `{flag}` guarding the store to {global} is not set in the loop:\n{code}"
        );
    }
}
