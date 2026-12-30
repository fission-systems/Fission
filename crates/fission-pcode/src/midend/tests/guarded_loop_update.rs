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

/// A counted loop as `clang -O2` (x86-64 ELF) emits it: `eax` is scratch for the compare (`lea eax, [rdx+rcx]; cmp eax, 1`)
/// before it is the value the loop hands on (`mov eax, 0; cmove eax, esi`).
const SCRATCH_BEFORE_GUARDED_UPDATE: [u8; 74] = [
    0x55, 0x48, 0x89, 0xe5, // push rbp; mov rbp, rsp
    0x83, 0xe7, 0x07, // and edi, 7
    0xf7, 0xdf, // neg edi
    0x45, 0x31, 0xc0, // xor r8d, r8d
    0xb9, 0x01, 0x00, 0x00, 0x00, // mov ecx, 1
    0x45, 0x31, 0xd2, // xor r10d, r10d
    0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00, // nop
    0x66, 0x90, // nop
    0x45, 0x89, 0xd1, // head: mov r9d, r10d
    0x8d, 0x04, 0x0a, // lea eax, [rdx+rcx]
    0x83, 0xf8, 0x01, // cmp eax, 1
    0xb8, 0x00, 0x00, 0x00, 0x00, // mov eax, 0
    0x0f, 0x44, 0xc6, // cmove eax, esi
    0x47, 0x8d, 0x14, 0x08, // lea r10d, [r8+r9]
    0x41, 0x01, 0xc2, // add r10d, eax
    0x41, 0x83, 0xc0, 0x01, // add r8d, 1
    0x83, 0xc1, 0xff, // add ecx, -1
    0x39, 0xcf, // cmp edi, ecx
    0x75, 0xdd, // jne head
    0x44, 0x01, 0xc8, // add eax, r9d
    0x29, 0xc8, // sub eax, ecx
    0x5d, 0xc3, // pop rbp; ret
];

/// The value a guarded update keeps is the one the register held just before
/// it, not an unrelated value the same register held earlier in the block. The
/// variable of the update must not be the variable of the scratch use: that
/// made the skipped path keep the compared sum instead of the zero.
#[test]
fn a_guarded_loop_update_keeps_the_value_written_before_it_not_a_scratch_use() {
    let pcode = lift_x86_64(&SCRATCH_BEFORE_GUARDED_UPDATE, 0x1000);
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.format = "ELF".to_string();
    options.image_base = 0;
    options.sections = vec![(0x1000, 0x2000)];
    let code = render_mlil_preview(&pcode, "func", 0x1000, &options).expect("renders");
    let lines: Vec<&str> = code.lines().map(str::trim).collect();
    let update = lines
        .iter()
        .position(|line| line.contains("param_2") && line.contains(" = "))
        .unwrap_or_else(|| panic!("no guarded update:\n{code}"));
    let (variable, value) = lines[update].split_once(" = ").expect("an assignment");
    // Printed as one conditional value, or as a write before the `if`.
    let kept = match value.rsplit_once(" : ") {
        Some((_, kept)) => kept.trim_end_matches(';'),
        None => lines[..update]
            .iter()
            .rev()
            .find_map(|line| line.strip_prefix(&format!("{variable} = ")))
            .unwrap_or_else(|| panic!("`{variable}` has no value to keep:\n{code}"))
            .trim_end_matches(';'),
    };
    assert_eq!(kept, "0", "{code}");
}
