//! A register written in pieces and then read whole.
//!
//! Scalar SSA splits such a register at every access boundary, so the whole
//! read has several reaching definitions, one per byte range. Every one of
//! those ranges must reach the output: a read lowered as one of the writes
//! alone silently loses the others.

use super::unrolled_remainder_loop::{lift_code, lift_x86_64, locals_never_assigned};
use super::*;

const BASE: u64 = 0x1000;

fn render(pcode: &PcodeFunction, abi: CallingConvention) -> String {
    let mut options = preview_options_for(abi);
    options.image_base = 0;
    let code = render_mlil_preview(pcode, "lanes", BASE, &options).expect("renders");
    eprintln!("{code}");
    code
}

fn render_x86_64(code: &[u8]) -> String {
    render(&lift_x86_64(code, BASE), CallingConvention::SystemVAmd64)
}

/// Which reads the composed-read plan takes over: how many it composes and
/// how many it gives up on. The printed code cannot show this where another
/// owner answers the read first.
fn planned_x86_64(code: &[u8]) -> (usize, usize) {
    let pcode = lift_x86_64(code, BASE);
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.image_base = 0;
    PreviewBuilder::new(&pcode, &options, None)
        .composed_read_counts()
        .expect("plans")
}

/// The statement that stores through the pointer, which is the whole read.
fn store_line<'a>(code: &'a str) -> &'a str {
    code.lines()
        .map(str::trim)
        .find(|line| (line.starts_with('*') || line.contains("->")) && line.contains(" = "))
        .unwrap_or_else(|| panic!("no store through a pointer:\n{code}"))
}

fn assert_fully_recovered(code: &str) {
    // A function with no locals has no declaration block to check.
    let has_locals = code
        .split_once("\n{\n")
        .is_some_and(|(_, body)| body.contains("\n\n"));
    let undefined = if has_locals {
        locals_never_assigned(code)
    } else {
        Vec::new()
    };
    assert!(
        undefined.is_empty(),
        "locals read but never assigned: {undefined:?}\n{code}"
    );
    assert!(!code.contains("UNRECOVERED"), "{code}");
}

/// `movsd xmm0, [rsi]; movhps xmm0, [rsi+8]; movdqu [rdi], xmm0` copies 16
/// bytes. The store used to print only one half.
#[test]
fn a_vector_loaded_in_halves_is_stored_whole() {
    let code = render_x86_64(&[
        0xf2, 0x0f, 0x10, 0x06, // movsd xmm0, qword ptr [rsi]
        0x0f, 0x16, 0x46, 0x08, // movhps xmm0, qword ptr [rsi + 8]
        0xf3, 0x0f, 0x7f, 0x07, // movdqu xmmword ptr [rdi], xmm0
        0xc3,
    ]);
    assert_fully_recovered(&code);
    let store = store_line(&code);
    assert!(store.contains("<< 64") && store.contains('|'), "{code}");
    assert!(
        code.contains("+ 8") || code.contains("[1]"),
        "the upper half is loaded from rsi + 8:\n{code}"
    );
}

/// `movq xmm0, rdi; movq xmm1, rsi; punpcklqdq xmm0, xmm1` puts both integer
/// arguments in one vector.
#[test]
fn a_vector_built_from_two_integers_keeps_both() {
    let code = render_x86_64(&[
        0x66, 0x48, 0x0f, 0x6e, 0xc7, // movq xmm0, rdi
        0x66, 0x48, 0x0f, 0x6e, 0xce, // movq xmm1, rsi
        0x66, 0x0f, 0x6c, 0xc1, // punpcklqdq xmm0, xmm1
        0xf3, 0x0f, 0x7f, 0x02, // movdqu xmmword ptr [rdx], xmm0
        0xc3,
    ]);
    assert_fully_recovered(&code);
    let store = store_line(&code);
    assert!(store.contains("<< 64") && store.contains('|'), "{code}");
    assert!(
        store.contains("param_1") && store.contains("param_2"),
        "{code}"
    );
}

/// The halves are written in different blocks, so the read merges them across
/// a branch.
#[test]
fn a_vector_half_written_on_each_arm_of_a_branch_keeps_both_halves() {
    let code = render_x86_64(&[
        0x31, 0xc0, // xor eax, eax
        0x66, 0x48, 0x0f, 0x6e, 0xc7, // movq xmm0, rdi
        0x48, 0x85, 0xf6, // test rsi, rsi
        0x74, 0x05, // je else
        0x0f, 0x16, 0x06, // movhps xmm0, qword ptr [rsi]
        0xeb, 0x03, // jmp done
        0x0f, 0x16, 0x02, // else: movhps xmm0, qword ptr [rdx]
        0xf3, 0x0f, 0x7f, 0x02, // done: movdqu xmmword ptr [rdx], xmm0
        0xc3,
    ]);
    assert_fully_recovered(&code);
    let store = store_line(&code);
    assert!(store.contains("<< 64") && store.contains('|'), "{code}");
}

/// Each iteration rewrites both halves through different instructions.
#[test]
fn a_vector_rewritten_in_halves_inside_a_loop_keeps_both() {
    let code = render_x86_64(&[
        0x66, 0x0f, 0xef, 0xc0, // pxor xmm0, xmm0
        0x0f, 0x16, 0x06, // loop: movhps xmm0, qword ptr [rsi]
        0xf2, 0x0f, 0x10, 0x4e, 0x08, // movsd xmm1, qword ptr [rsi + 8]
        0xf2, 0x0f, 0x10, 0xc1, // movsd xmm0, xmm1
        0xf3, 0x0f, 0x7f, 0x07, // movdqu xmmword ptr [rdi], xmm0
        0x48, 0x83, 0xc6, 0x10, // add rsi, 16
        0x48, 0x83, 0xc7, 0x10, // add rdi, 16
        0x48, 0xff, 0xca, // dec rdx
        0x75, 0xe3, // jne loop
        0xc3,
    ]);
    assert_fully_recovered(&code);
    let store = store_line(&code);
    assert!(store.contains("<< 64") && store.contains('|'), "{code}");
}

/// `mov eax, [rdi]; and ah, 0x0f` changes byte 1 only. The store used to
/// print the `and` of byte 1 as the whole 32-bit value.
#[test]
fn a_byte_updated_inside_a_loaded_word_keeps_the_other_bytes() {
    let code = render_x86_64(&[
        0x8b, 0x07, // mov eax, dword ptr [rdi]
        0x80, 0xe4, 0x0f, // and ah, 0x0f
        0x89, 0x06, // mov dword ptr [rsi], eax
        0xc3,
    ]);
    assert_fully_recovered(&code);
    let store = store_line(&code);
    for part in ["<< 8", "<< 16"] {
        assert!(store.contains(part), "byte range missing ({part}):\n{code}");
    }
}

/// `mov rax, rsi; test rdi, rdi; je done; mov al, 5` merges the low byte only.
/// A guard: the builder already kept the other bytes here.
#[test]
fn a_byte_overwritten_on_one_path_keeps_the_rest_of_the_register() {
    let code = render_x86_64(&[
        0x48, 0x89, 0xf0, // mov rax, rsi
        0x48, 0x85, 0xff, // test rdi, rdi
        0x74, 0x02, // je done
        0xb0, 0x05, // mov al, 5
        0x48, 0x89, 0x02, // done: mov qword ptr [rdx], rax
        0xc3,
    ]);
    assert_fully_recovered(&code);
    let store = store_line(&code);
    assert!(store.contains("<< 8"), "{code}");
}

/// AArch64 `fmov d0, x0; mov v0.d[1], x1; str q0, [x2]`.
#[test]
fn a_neon_vector_filled_per_lane_is_stored_whole() {
    let code = render(
        &lift_code(
            "AARCH64:LE:64:v8A",
            &[
                0x00, 0x00, 0x67, 0x9e, // fmov d0, x0
                0x20, 0x1c, 0x18, 0x4e, // mov v0.d[1], x1
                0x40, 0x00, 0x80, 0x3d, // str q0, [x2]
                0xc0, 0x03, 0x5f, 0xd6, // ret
            ],
            BASE,
        ),
        CallingConvention::AArch64,
    );
    assert_fully_recovered(&code);
    let store = store_line(&code);
    assert!(store.contains("<< 64") && store.contains('|'), "{code}");
}

/// AArch64 `add v0.4s, v0.4s, v1.4s` updates `v0` in place, lane by lane, so
/// each lane is read after the lanes below it were written. Every lane adds the
/// two loaded values; none may add to the sum of the lane below.
#[test]
fn a_vector_updated_in_place_per_lane_reads_the_loaded_lanes() {
    let code = render(
        &lift_code(
            "AARCH64:LE:64:v8A",
            &[
                0x20, 0x00, 0xc0, 0x3d, // ldr q0, [x1]
                0x41, 0x00, 0xc0, 0x3d, // ldr q1, [x2]
                0x00, 0x84, 0xa1, 0x4e, // add v0.4s, v0.4s, v1.4s
                0x00, 0x00, 0x80, 0x3d, // str q0, [x0]
                0xc0, 0x03, 0x5f, 0xd6, // ret
            ],
            BASE,
        ),
        CallingConvention::AArch64,
    );
    assert_fully_recovered(&code);
    let store = store_line(&code);
    for lane in ["<< 32", "<< 64", "<< 96"] {
        assert!(store.contains(lane), "lane missing ({lane}):\n{code}");
    }
    // A lane sum is 32 bits: taking a higher lane out of one is the chain.
    let sums = code.lines().filter_map(|line| {
        let (name, value) = line.trim().split_once(" = ")?;
        (value.contains(" + ") && !name.contains(['*', '-'])).then_some(name)
    });
    for sum in sums {
        for shifted in [format!("{sum} >> "), format!("{sum} / ")] {
            assert!(!code.contains(&shifted), "lane read from a sum:\n{code}");
        }
    }
}

/// `addps xmm0, xmm1; movups [rdi], xmm0` writes four float lanes. PreHIR has
/// no way to read the bits of a float-typed lane back into the whole value, so
/// the store says it could not be recovered instead of printing one lane.
#[test]
fn a_vector_of_float_lanes_that_cannot_be_reassembled_says_so() {
    let code = render_x86_64(&[
        0x0f, 0x10, 0x06, // movups xmm0, xmmword ptr [rsi]
        0x0f, 0x10, 0x0a, // movups xmm1, xmmword ptr [rdx]
        0x0f, 0x58, 0xc1, // addps xmm0, xmm1
        0x0f, 0x11, 0x07, // movups xmmword ptr [rdi], xmm0
        0xc3,
    ]);
    assert!(store_line(&code).contains("UNRECOVERED_VALUE"), "{code}");
}

/// `mov rax, rsi; test rdi, rdi; je done; mov rax, rdx; done: mov [rcx], rax;
/// mov [rdi], ah`. The `ah` read splits RAX into byte ranges everywhere, but
/// each path still brings all of them from one write: the store is the joined
/// value, not an assembly of its bytes.
#[test]
fn a_join_of_whole_values_is_not_taken_apart() {
    let function = [
        0x48, 0x89, 0xf0, // mov rax, rsi
        0x48, 0x85, 0xff, // test rdi, rdi
        0x74, 0x03, // je done
        0x48, 0x89, 0xd0, // mov rax, rdx
        0x48, 0x89, 0x01, // done: mov qword ptr [rcx], rax
        0x88, 0x27, // mov byte ptr [rdi], ah
        0xc3,
    ];
    assert_eq!(planned_x86_64(&function), (0, 0));
    let code = render_x86_64(&function);
    assert_fully_recovered(&code);
    assert!(!code.contains("<< 8"), "{code}");
}

/// `fld tbyte ptr [rsi]; fstp tbyte ptr [rdi]`. The x87 stack-fault path
/// builds its 10-byte indefinite value from two writes inside the same guarded
/// region as the read, so both have run whenever it is read.
#[test]
fn a_value_built_inside_a_guarded_region_is_read_there() {
    let function = [
        0xdb, 0x2e, // fld tbyte ptr [rsi]
        0xdb, 0x3f, // fstp tbyte ptr [rdi]
        0xc3,
    ];
    assert_eq!(planned_x86_64(&function).1, 0, "no read is given up on");
    let code = render_x86_64(&function);
    assert!(!code.contains("UNRECOVERED"), "{code}");
}

/// `pxor xmm0, xmm0; cvtsi2sd xmm0, rdi; movdqa xmm1, xmm0; movsd [rsi], xmm1`.
/// Only one write put a value into the register, so copying it whole loses
/// nothing and must not be reported as unrecovered.
#[test]
fn a_cleared_register_holding_one_scalar_is_copied_whole() {
    let function = [
        0x66, 0x0f, 0xef, 0xc0, // pxor xmm0, xmm0
        0xf2, 0x48, 0x0f, 0x2a, 0xc7, // cvtsi2sd xmm0, rdi
        0x66, 0x0f, 0x6f, 0xc8, // movdqa xmm1, xmm0
        0xf2, 0x0f, 0x11, 0x0e, // movsd qword ptr [rsi], xmm1
        0xc3,
    ];
    assert_eq!(planned_x86_64(&function).1, 0, "no read is given up on");
    let code = render_x86_64(&function);
    assert!(!code.contains("UNRECOVERED"), "{code}");
    assert!(code.contains("param_1"), "{code}");
}

/// `vmovdqu xmm0, [rdi]; pinsrq xmm0, rsi, 0; movhps [rdx], xmm0`. The VEX
/// load zero-extends to the full 64-byte register, so the upper half of XMM0
/// is read out of an extension no integer holds: it is the loaded value's.
#[test]
fn the_upper_half_of_a_vex_load_survives_a_write_to_the_lower_half() {
    let code = render_x86_64(&[
        0xc5, 0xfa, 0x6f, 0x07, // vmovdqu xmm0, xmmword ptr [rdi]
        0x66, 0x48, 0x0f, 0x3a, 0x22, 0xc6, 0x00, // pinsrq xmm0, rsi, 0
        0x0f, 0x17, 0x02, // movhps qword ptr [rdx], xmm0
        0xc3,
    ]);
    assert_fully_recovered(&code);
    let store = store_line(&code);
    assert!(
        store.contains(">> 64"),
        "the upper half is the load's:\n{code}"
    );
}

/// The same register then stored whole: both the inserted lower half and the
/// loaded upper half.
#[test]
fn a_vex_load_with_one_half_replaced_is_stored_whole() {
    let code = render_x86_64(&[
        0xc5, 0xfa, 0x6f, 0x07, // vmovdqu xmm0, xmmword ptr [rdi]
        0x66, 0x48, 0x0f, 0x3a, 0x22, 0xc6, 0x00, // pinsrq xmm0, rsi, 0
        0xf3, 0x0f, 0x7f, 0x02, // movdqu xmmword ptr [rdx], xmm0
        0xc3,
    ]);
    assert_fully_recovered(&code);
    let store = store_line(&code);
    assert!(
        store.contains("<< 64") && store.contains(">> 64") && store.contains("param_2"),
        "{code}"
    );
}

/// `movups xmm6, [rdi]; movups xmm7, [rdi+16]; addps xmm6, xmm7;
/// movlps xmm6, [rdi]; movdqa xmm1, xmm6; movq [rsi+32], xmm1;
/// pshuflw xmm2, xmm2, 0; movups [rsi], xmm1`. The float lanes of XMM1 reach a
/// store after a user operation. Taken for dead there, they were written as
/// zeros.
#[test]
fn lanes_read_after_a_user_operation_are_still_observed() {
    let code = render_x86_64(&[
        0x0f, 0x10, 0x37, // movups xmm6, xmmword ptr [rdi]
        0x0f, 0x10, 0x7f, 0x10, // movups xmm7, xmmword ptr [rdi + 16]
        0x0f, 0x58, 0xf7, // addps xmm6, xmm7
        0x0f, 0x12, 0x37, // movlps xmm6, qword ptr [rdi]
        0x66, 0x0f, 0x6f, 0xce, // movdqa xmm1, xmm6
        0x66, 0x0f, 0xd6, 0x4e, 0x20, // movq qword ptr [rsi + 32], xmm1
        0xf2, 0x0f, 0x70, 0xd2, 0x00, // pshuflw xmm2, xmm2, 0
        0x0f, 0x11, 0x0e, // movups xmmword ptr [rsi], xmm1
        0xc3,
    ]);
    let whole_store = code
        .lines()
        .rfind(|line| line.trim_start().starts_with('*'))
        .unwrap_or_else(|| panic!("no store:\n{code}"));
    assert!(whole_store.contains("UNRECOVERED_VALUE"), "{code}");
}

/// `mov rax, 0xc000000000000000; movq mm0, rax; fstp tbyte [rdi]`. An MMX
/// write sets the sign and exponent word above it to all ones, so the ten
/// bytes read back are two constants. Their type is wider than a register: with
/// no type of their own they printed as `.. | 65535 << 64`, a shift past the
/// width of `int`.
#[test]
fn ten_bytes_of_two_constants_are_composed_in_a_wide_type() {
    let code = render_x86_64(&[
        0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, // mov rax, imm64
        0x48, 0x0f, 0x6e, 0xc0, // movq mm0, rax
        0xdb, 0x3f, // fstp tbyte ptr [rdi]
        0xc3,
    ]);
    assert!(code.contains("(unsigned __int128)65535 << 64"), "{code}");
}

/// The signature line of the printed function.
fn signature(code: &str) -> &str {
    code.lines()
        .find(|line| line.contains("lanes(") && !line.ends_with(';'))
        .unwrap_or_else(|| panic!("no signature:\n{code}"))
}

/// `movq rax, xmm0; movdqa xmm1, xmm0; shufps xmm1, xmm1, 0x55; mov [rdi], eax;
/// movd [rdi+4], xmm1` stores the two lanes of a float argument. No expression
/// here takes the bytes of what a float register held on entry, so the reads
/// stay with the single-definition rules and the argument stays in the
/// signature.
#[test]
fn lanes_of_an_entry_float_register_keep_the_parameter() {
    let code = render_x86_64(&[
        0x66, 0x48, 0x0f, 0x7e, 0xc0, // movq rax, xmm0
        0x66, 0x0f, 0x6f, 0xc8, // movdqa xmm1, xmm0
        0x0f, 0xc6, 0xc9, 0x55, // shufps xmm1, xmm1, 0x55
        0x89, 0x07, // mov dword ptr [rdi], eax
        0x66, 0x0f, 0x7e, 0x4f, 0x04, // movd dword ptr [rdi + 4], xmm1
        0xc3,
    ]);
    let signature = signature(&code);
    assert!(
        signature.contains("float ") || signature.contains("double "),
        "the float argument is gone:\n{code}"
    );
}

/// `mulsd xmm0, xmm0; mulsd xmm1, xmm1; unpcklpd xmm0, xmm1; movups [rdi],
/// xmm0` stores two squares of the float arguments. Rebuilding the store would
/// need their bytes; giving it up instead would drop both arguments and all
/// the arithmetic.
#[test]
fn arithmetic_on_entry_float_registers_is_not_given_up() {
    let code = render_x86_64(&[
        0xf2, 0x0f, 0x59, 0xc0, // mulsd xmm0, xmm0
        0xf2, 0x0f, 0x59, 0xc9, // mulsd xmm1, xmm1
        0x66, 0x0f, 0x14, 0xc1, // unpcklpd xmm0, xmm1
        0x0f, 0x11, 0x07, // movups xmmword ptr [rdi], xmm0
        0xc3,
    ]);
    assert!(!code.contains("UNRECOVERED"), "{code}");
    assert!(signature(&code).contains("double "), "{code}");
    assert!(store_line(&code).contains(" * "), "{code}");
}

/// `movq xmm0, rdx; call; movdqa xmm1, xmm0; shufps xmm1, xmm1, 0x55; movd
/// [rbx+4], xmm1`. The call leaves its result in XMM0, which scalar SSA does
/// not model, so the value moved in before it must not be rebuilt and cut into
/// lanes: the reads stay with the single-definition rules.
#[test]
fn lanes_read_after_a_call_are_not_rebuilt_from_before_it() {
    let function = [
        0x53, // push rbx
        0x48, 0x89, 0xfb, // mov rbx, rdi
        0x66, 0x48, 0x0f, 0x6e, 0xc2, // movq xmm0, rdx
        0xe8, 0x00, 0x01, 0x00, 0x00, // call +0x100
        0x66, 0x0f, 0x6f, 0xc8, // movdqa xmm1, xmm0
        0x0f, 0xc6, 0xc9, 0x55, // shufps xmm1, xmm1, 0x55
        0x66, 0x0f, 0x7e, 0x4b, 0x04, // movd dword ptr [rbx + 4], xmm1
        0x5b, // pop rbx
        0xc3,
    ];
    assert_eq!(planned_x86_64(&function), (0, 0));
    let code = render_x86_64(&function);
    assert!(!code.contains("/ 4294967296"), "{code}");
}

/// `movups xmm0, [rsi]; movups xmm1, [rdx]; addps xmm0, xmm1; shufps xmm0,
/// xmm0, 0x1b; movups [rdi], xmm0`. The shuffle is written with integer
/// operations, but the lanes it moves are float sums: taking their bytes with
/// integer casts converts the numbers.
#[test]
fn shuffled_float_lanes_are_not_converted_to_integers() {
    let code = render_x86_64(&[
        0x0f, 0x10, 0x06, // movups xmm0, xmmword ptr [rsi]
        0x0f, 0x10, 0x0a, // movups xmm1, xmmword ptr [rdx]
        0x0f, 0x58, 0xc1, // addps xmm0, xmm1
        0x0f, 0xc6, 0xc0, 0x1b, // shufps xmm0, xmm0, 0x1b
        0x0f, 0x11, 0x07, // movups xmmword ptr [rdi], xmm0
        0xc3,
    ]);
    assert!(store_line(&code).contains("UNRECOVERED_VALUE"), "{code}");
}

/// `test rdi, rdi; je; mov ecx, 1; test esi, esi; sete dl; cmovne edx, ecx;
/// test dl, 1; je; mov byte ptr [rdi], 1`. Only the low byte of EDX is used.
/// The caller's upper bytes stay in RDX at the return, where no caller reads
/// them: they are not an argument.
#[test]
fn caller_bytes_left_in_a_register_add_no_parameter() {
    let code = render_x86_64(&[
        0x48, 0x85, 0xff, // test rdi, rdi
        0x74, 0x14, // je done
        0xb9, 0x01, 0x00, 0x00, 0x00, // mov ecx, 1
        0x85, 0xf6, // test esi, esi
        0x0f, 0x94, 0xc2, // sete dl
        0x0f, 0x45, 0xd1, // cmovne edx, ecx
        0xf6, 0xc2, 0x01, // test dl, 1
        0x74, 0x03, // je done
        0xc6, 0x07, 0x01, // mov byte ptr [rdi], 1
        0xc3,
    ]);
    assert!(!signature(&code).contains("param_3"), "{code}");
}

/// `movups xmm1, [rdx]; pcmpeqd xmm0, xmm0; pxor xmm1, xmm0; movups [rdi],
/// xmm1` inverts 16 bytes. The all-ones vector compares a register with
/// itself, so it is not made from what that register held on entry.
#[test]
fn a_register_compared_with_itself_is_not_an_entry_value() {
    let code = render_x86_64(&[
        0x0f, 0x10, 0x0a, // movups xmm1, xmmword ptr [rdx]
        0x66, 0x0f, 0x76, 0xc0, // pcmpeqd xmm0, xmm0
        0x66, 0x0f, 0xef, 0xc8, // pxor xmm1, xmm0
        0x0f, 0x11, 0x0f, // movups xmmword ptr [rdi], xmm1
        0xc3,
    ]);
    assert_fully_recovered(&code);
    assert!(code.contains("4294967295"), "{code}");
}
