use super::unrolled_remainder_loop::{lift_code, lift_x86_64};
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

/// A counted loop as `clang -O2` (x86-64 ELF) emits it: `eax` is scratch for
/// the compare (`lea eax, [rdx+rcx]; cmp eax, 1`) before it is the value the
/// loop hands on (`mov eax, 0; cmove eax, esi`).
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

/// `int f(int a, int b, int c) { int s = 5; for (int i = 0; i < (a & 7) + 1;
/// i++) { if (c & 8) s = 0; if (a == 50) s += 50; } return s * 5; }` as
/// `gcc -O2` (ARM) emits it.
const SEED_READ_BY_A_SKIPPED_WRITE: [u32; 14] = [
    0xe200_c007, // and   ip, r0, #7
    0xe202_2008, // and   r2, r2, #8
    0xe3a0_3000, // mov   r3, #0
    0xe28c_c001, // add   ip, ip, #1
    0xe3a0_1005, // mov   r1, #5
    0xe352_0000, // head: cmp r2, #0
    0xe283_3001, // add   r3, r3, #1
    0x13a0_1000, // movne r1, #0
    0xe350_0032, // cmp   r0, #50
    0x0281_1032, // addeq r1, r1, #50
    0xe15c_0003, // cmp   ip, r3
    0x1aff_fff8, // bne   head
    0xe081_0101, // add   r0, r1, r1, lsl #2
    0xe12f_ff1e, // bx    lr
];

/// The first write in the loop replaces the register whole, so no operation of
/// the loop reads the seed or the value of the previous pass: only the path
/// that skips the write does. They are the loop's variable all the same.
#[test]
fn a_seed_only_a_skipped_write_keeps_is_the_variable_of_the_loop() {
    let bytes: Vec<u8> = SEED_READ_BY_A_SKIPPED_WRITE
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    let pcode = lift_code("ARM:LE:32:v8", &bytes, 0x1000);
    let mut options = preview_options_for(CallingConvention::Arm32);
    options.image_base = 0;
    options.sections = vec![(0x1000, 0x2000)];
    let code = render_mlil_preview(&pcode, "func", 0x1000, &options).expect("renders");
    let (before_loop, rest) = code
        .split_once("do {")
        .unwrap_or_else(|| panic!("no loop:\n{code}"));
    let variable = rest
        .lines()
        .find_map(|line| line.trim().strip_suffix(" += 50;"))
        .unwrap_or_else(|| panic!("no guarded update:\n{code}"));
    assert!(rest.contains(&format!("{variable} = 0;")), "{code}");
    assert!(
        before_loop.contains(&format!("{variable} = 5;")),
        "`{variable}` has no value on the first pass:\n{code}"
    );
}

fn render_arm(words: &[u32]) -> String {
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let pcode = lift_code("ARM:LE:32:v8", &bytes, 0x1000);
    let mut options = preview_options_for(CallingConvention::Arm32);
    options.image_base = 0;
    options.sections = vec![(0x1000, 0x2000)];
    render_mlil_preview(&pcode, "func", 0x1000, &options).expect("renders")
}

/// The body of the only `do ... while` of `code`, and the text before it.
fn before_and_in_loop(code: &str) -> (&str, &str) {
    let (before, rest) = code
        .split_once("do {")
        .unwrap_or_else(|| panic!("no loop:\n{code}"));
    let (body, _) = rest
        .rsplit_once("} while")
        .unwrap_or_else(|| panic!("no loop condition:\n{code}"));
    (before, body)
}

/// The variable whose name ends where `text` ends.
fn last_variable(text: &str) -> &str {
    let start = text
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |at| at + 1);
    &text[start..]
}

/// `for (i = 0; i < 6; i++) { if ((b & s) > s) s = 50; else s = s + a;
/// s = s + 7; }` with `s` in the register `a` arrives in, as `gcc -O1` (ARM)
/// emits it. The head of the loop reads `r0`: the parameter on the first
/// pass, the sum of the last one afterwards.
#[test]
fn a_loop_value_that_starts_as_a_parameter_stays_in_the_parameter() {
    let code = render_arm(&[
        0xe52d_e004, // push  {lr}
        0xe1a0_c000, // mov   ip, r0
        0xe3a0_3006, // mov   r3, #6
        0xe3a0_e032, // mov   lr, #50
        0xe001_2000, // head: and r2, r1, r0
        0xe152_0000, // cmp   r2, r0
        0xd08c_0000, // addle r0, ip, r0
        0xc1a0_000e, // movgt r0, lr
        0xe280_0007, // add   r0, r0, #7
        0xe253_3001, // subs  r3, r3, #1
        0x1aff_fff8, // bne   head
        0xe49d_f004, // pop   {pc}
    ]);
    let (_, body) = before_and_in_loop(&code);
    let returned = code
        .lines()
        .find_map(|line| line.trim().strip_prefix("return "))
        .unwrap_or_else(|| panic!("no return:\n{code}"))
        .trim_end_matches(';');
    assert!(
        body.contains(&format!("param_2 & {returned}")),
        "a pass does not read `{returned}`, the value the last one left:\n{code}"
    );
}

/// `s = t` behind a condition (`moveq r4, lr`) and `r4 = r3` at the end of the
/// pass write the same register, which the next pass reads. The guarded write
/// is named first; the copy at the end must take its variable.
#[test]
fn a_write_after_a_guarded_loop_update_is_seen_by_the_next_pass() {
    let code = render_arm(&[
        0xe92d_4830, // push  {r4, r5, fp, lr}
        0xe3a0_e001, // mov   lr, #1
        0xe3a0_c000, // mov   ip, #0
        0xe1a0_4001, // mov   r4, r1
        0xe311_0007, // head: tst r1, #7
        0xe1a0_3000, // mov   r3, r0
        0x0084_300c, // addeq r3, r4, ip
        0xe08e_5002, // add   r5, lr, r2
        0xe355_0001, // cmp   r5, #1
        0x01a0_400e, // moveq r4, lr
        0xe353_0032, // cmp   r3, #50
        0xe3a0_e032, // mov   lr, #50
        0x0204_e003, // andeq lr, r4, #3
        0xe24c_c001, // sub   ip, ip, #1
        0xe37c_0004, // cmn   ip, #4
        0xe1a0_4003, // mov   r4, r3
        0x1aff_fff2, // bne   head
        0xe08e_0003, // add   r0, lr, r3
        0xe8bd_8830, // pop   {r4, r5, fp, pc}
    ]);
    let (before, body) = before_and_in_loop(&code);
    let (masked, _) = body
        .split_once(" % 4")
        .unwrap_or_else(|| panic!("the masked value is gone:\n{code}"));
    let kept = last_variable(masked);
    assert!(
        before.contains(&format!("{kept} = param_2;")),
        "`{kept}` has no value on the first pass:\n{code}"
    );
    let writes = body.matches(&format!(" {kept} = ")).count();
    assert_eq!(
        writes, 2,
        "`{kept}` is written by the guarded move and at the end of the pass:\n{code}"
    );
}

/// `for (i = 0; i < (b & 3) + 1; i++) { t |= c; if ((i & c) == b) t = b; }
/// return b + t;`, unrolled by `clang -O2` (x86-64). Each `cmove eax, esi`
/// follows a 32-bit write of `eax`, which also writes `rax`; the return reads
/// `rax`. The guarded value has to reach the variable the return reads.
#[test]
fn a_guarded_write_of_a_lane_reaches_the_variable_of_the_whole_register() {
    let pcode = lift_x86_64(
        &[
            0x89, 0xf8, // mov eax, edi
            0x09, 0xd0, // or eax, edx
            0x85, 0xf6, // test esi, esi
            0x0f, 0x44, 0xc6, // cmove eax, esi
            0x89, 0xf1, // mov ecx, esi
            0x83, 0xe1, 0x03, // and ecx, 3
            0x74, 0x2c, // je out
            0x09, 0xd0, // or eax, edx
            0x89, 0xd7, // mov edi, edx
            0x83, 0xe7, 0x01, // and edi, 1
            0x39, 0xf7, // cmp edi, esi
            0x0f, 0x44, 0xc6, // cmove eax, esi
            0x83, 0xf9, 0x01, // cmp ecx, 1
            0x74, 0x1b, // je out
            0x09, 0xd0, // or eax, edx
            0x89, 0xd7, // mov edi, edx
            0x83, 0xe7, 0x02, // and edi, 2
            0x39, 0xf7, // cmp edi, esi
            0x0f, 0x44, 0xc6, // cmove eax, esi
            0x83, 0xf9, 0x02, // cmp ecx, 2
            0x74, 0x0a, // je out
            0x09, 0xd0, // or eax, edx
            0x83, 0xe2, 0x03, // and edx, 3
            0x39, 0xf2, // cmp edx, esi
            0x0f, 0x44, 0xc6, // cmove eax, esi
            0x01, 0xf0, // out: add eax, esi
            0xc3, // ret
        ],
        0x1000,
    );
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.format = "ELF".to_string();
    options.image_base = 0;
    options.sections = vec![(0x1000, 0x2000)];
    let code = render_mlil_preview(&pcode, "func", 0x1000, &options).expect("renders");
    let (returned, _) = code
        .split_once("return ")
        .and_then(|(_, rest)| rest.split_once(" + param_2"))
        .unwrap_or_else(|| panic!("no returned sum:\n{code}"));
    let returned = last_variable(returned);
    // Printed as one conditional value, or as a write behind an `if`.
    let guarded: Vec<&str> = code
        .lines()
        .filter_map(|line| line.trim().split_once(" = "))
        .filter(|(_, value)| value.contains("param_2 : ") || *value == "param_2;")
        .map(|(variable, _)| variable)
        .collect();
    assert_eq!(guarded, [returned; 4], "{code}");
}

/// `s = b; do { if (c & 1) s = a; else s += b + 3; } while (++i < n); return
/// s + a;` as `gcc -O1` (ARM) emits it. `movne ip, r0` copies `a` into the loop
/// variable on some passes only, so the `a` added after the loop is not `s`.
#[test]
fn a_parameter_a_guarded_copy_reads_is_not_the_copy_after_the_loop() {
    let code = render_arm(&[
        0xe52d_e004, // push  {lr}
        0xe201_e003, // and   lr, r1, #3
        0xe28e_e001, // add   lr, lr, #1
        0xe1a0_c001, // mov   ip, r1
        0xe3a0_3000, // mov   r3, #0
        0xe202_2001, // and   r2, r2, #1
        0xe281_1003, // add   r1, r1, #3
        0xe352_0000, // head: cmp r2, #0
        0x008c_c001, // addeq ip, ip, r1
        0x11a0_c000, // movne ip, r0
        0xe283_3001, // add   r3, r3, #1
        0xe153_000e, // cmp   r3, lr
        0xbaff_fff9, // blt   head
        0xe08c_0000, // add   r0, ip, r0
        0xe49d_f004, // pop   {pc}
    ]);
    let (_, body) = before_and_in_loop(&code);
    let (copied, _) = body
        .split_once(" = param_1;")
        .unwrap_or_else(|| panic!("the guarded copy is gone:\n{code}"));
    let variable = last_variable(copied);
    assert!(
        code.contains(&format!("return {variable} + param_1;")),
        "the sum is not of `{variable}` and the parameter:\n{code}"
    );
}

/// `s = a + b; for (i = a & 7; i; i--) { if ((i | 0x1234) >= a) s |= b;
/// s = (s & i) - 1; }`. The guarded write and the last write of a pass are one
/// loop variable: the next pass reads what the last one left.
#[test]
fn the_last_write_of_a_pass_is_to_the_variable_a_guarded_write_updates() {
    let code = render_arm(&[
        0xe210_2007, // ands  r2, r0, #7
        0xe080_3001, // add   r3, r0, r1
        0x0a00_000b, // beq   1f
        0xe52d_e004, // push  {lr}
        0xe301_e234, // movw  lr, #0x1234
        0xe182_c00e, // head: orr ip, r2, lr
        0xe15c_0000, // cmp   ip, r0
        0xa183_3001, // orrge r3, r3, r1
        0xe003_3002, // and   r3, r3, r2
        0xe252_2001, // subs  r2, r2, #1
        0xe243_3001, // sub   r3, r3, #1
        0x1aff_fff8, // bne   head
        0xe283_0003, // add   r0, r3, #3
        0xe080_0100, // add   r0, r0, r0, lsl #2
        0xe49d_f004, // pop   {pc}
        0xe283_0003, // 1: add r0, r3, #3
        0xe080_0100, // add   r0, r0, r0, lsl #2
        0xe12f_ff1e, // bx    lr
    ]);
    let (_, body) = before_and_in_loop(&code);
    let updated = body
        .lines()
        .map(str::trim)
        .find(|line| line.ends_with("| param_2;") || line.ends_with("|= param_2;"))
        .and_then(|line| line.split_whitespace().next())
        .unwrap_or_else(|| panic!("the guarded update is gone:\n{code}"));
    let last_write = body.lines().map(str::trim).any(|line| {
        line == format!("{updated} -= 1;")
            || (line.starts_with(&format!("{updated} = ")) && line.ends_with(" - 1;"))
    });
    assert!(
        last_write,
        "the next pass does not read `{updated}`:\n{code}"
    );
}

/// `if (d < 64) a = 255 - a; do { if (c < d) a &= 255; a |= t; } while (--i);`
/// with `a` in the register it arrives in. The first write is skipped when
/// `d >= 64`, so the loop starts from the parameter; a guarded write in the
/// loop must not read another variable, which holds nothing on the first pass.
#[test]
fn a_loop_that_a_skipped_write_enters_with_the_parameter_reads_the_parameter() {
    let code = render_arm(&[
        0xe92d_41f0, // push  {r4, r5, r6, r7, r8, lr}
        0xe1a0_4002, // mov   r4, r2
        0xe1a0_5003, // mov   r5, r3
        0xe1a0_6000, // mov   r6, r0
        0xe353_0040, // cmp   r3, #64
        0xb260_00ff, // rsblt r0, r0, #255
        0xe3a0_7003, // mov   r7, #3
        0xe6ff_2072, // head: uxth r2, r2
        0xe154_0003, // cmp   r4, r3
        0xb200_00ff, // andlt r0, r0, #255
        0xe180_0006, // orr   r0, r0, r6
        0xe257_7001, // subs  r7, r7, #1
        0x1aff_fff9, // bne   head
        0xe153_0004, // cmp   r3, r4
        0xda00_0004, // ble   1f
        0xe244_40ff, // sub   r4, r4, #255
        0xe184_4000, // orr   r4, r4, r0
        0xe151_0000, // cmp   r1, r0
        0x03a0_1001, // moveq r1, #1
        0xea00_0000, // b     2f
        0xe1a0_0006, // 1: mov r0, r6
        0xe060_0003, // 2: rsb r0, r0, r3
        0xe020_0005, // eor   r0, r0, r5
        0xe8bd_81f0, // pop   {r4, r5, r6, r7, r8, pc}
    ]);
    let (_, body) = before_and_in_loop(&code);
    let (masked, _) = body
        .split_once(" % 256")
        .unwrap_or_else(|| panic!("the masked value is gone:\n{code}"));
    assert_eq!(last_variable(masked), "param_1", "{code}");
}
