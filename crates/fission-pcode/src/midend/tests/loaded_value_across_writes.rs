//! A register loaded from memory and read again after memory was written
//! keeps the loaded value: the read is printed as the load's own binding, so
//! that binding has to be assigned where the load happens.
//!
//! Every byte string is x86 machine code, so the p-code has the SLEIGH shape
//! (`Load` into a temporary, then `Copy` into the register).

use super::unrolled_remainder_loop::{lift_code, locals_never_assigned};
use super::*;

fn render(language: &str, convention: CallingConvention, code: &[u8]) -> String {
    let pcode = lift_code(language, code, 0x1000);
    let mut options = preview_options_for(convention);
    options.image_base = 0;
    if convention == CallingConvention::X86_32 {
        options.is_64bit = false;
        options.pointer_size = 4;
    }
    render_mlil_preview(&pcode, "kept", 0x1000, &options).expect("renders")
}

/// The parameter names, in order, as the signature prints them.
fn parameters(code: &str) -> Vec<String> {
    let signature = code
        .lines()
        .find(|line| line.contains(" kept("))
        .unwrap_or_else(|| panic!("no signature:\n{code}"));
    let inside = signature.split_once('(').expect("(").1;
    let inside = inside.rsplit_once(')').expect(")").0;
    inside
        .split(',')
        .filter_map(|parameter| parameter.trim().rsplit([' ', '*']).next())
        .map(str::to_string)
        .collect()
}

/// The function assigns every local it reads, and loads from its parameter
/// `from` before the first statement matching `write`, which names the memory
/// write (or call) the machine code performs after the load.
fn assert_loads_before(code: &str, from: usize, write: impl Fn(&[String]) -> String) {
    // A body without locals has no declaration block for the scan to split at.
    let undefined = if code.contains("\n\n") {
        locals_never_assigned(code)
    } else {
        Vec::new()
    };
    assert!(
        undefined.is_empty(),
        "locals read but never assigned: {undefined:?}\n{code}"
    );
    let names = parameters(code);
    let (_, body) = code.split_once("{\n").expect("function body");
    let load = body
        .find(&format!("= *{};", names[from]))
        .unwrap_or_else(|| panic!("no load of *{} kept in a local:\n{code}", names[from]));
    let write = write(&names);
    let written = body
        .find(&write)
        .unwrap_or_else(|| panic!("no `{write}` in:\n{code}"));
    assert!(load < written, "the load moved past `{write}`:\n{code}");
}

/// The first call the body makes.
fn first_call(_: &[String]) -> String {
    "sub_".to_string()
}

fn render_x86_64(code: &[u8]) -> String {
    render("x86:LE:64:default", CallingConvention::SystemVAmd64, code)
}

#[test]
fn load_into_a_preserved_register_survives_a_call() {
    // push rbx; mov rbx, [rdi]; call; mov rax, rbx; pop rbx; ret
    let code = render_x86_64(&[
        0x53, 0x48, 0x8b, 0x1f, 0xe8, 0x9b, 0x00, 0x00, 0x00, 0x48, 0x89, 0xd8, 0x5b, 0xc3,
    ]);
    assert_loads_before(&code, 0, first_call);
}

#[test]
fn load_into_r12_survives_a_call() {
    // push r12; mov r12, [rdi]; call; mov rax, r12; pop r12; ret
    let code = render_x86_64(&[
        0x41, 0x54, 0x4c, 0x8b, 0x27, 0xe8, 0x75, 0x00, 0x00, 0x00, 0x4c, 0x89, 0xe0, 0x41, 0x5c,
        0xc3,
    ]);
    assert_loads_before(&code, 0, first_call);
}

#[test]
fn loaded_value_used_in_arithmetic_after_a_call_is_assigned() {
    // push rbx; mov rbx, [rdi]; call; lea rax, [rbx+1]; pop rbx; ret
    let code = render_x86_64(&[
        0x53, 0x48, 0x8b, 0x1f, 0xe8, 0x4a, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x43, 0x01, 0x5b, 0xc3,
    ]);
    assert_loads_before(&code, 0, first_call);
}

#[test]
fn loaded_value_passed_to_a_later_call_is_assigned() {
    // push rbx; mov rbx, [rdi]; call; mov rdi, rbx; call; pop rbx; ret
    let code = render_x86_64(&[
        0x53, 0x48, 0x8b, 0x1f, 0xe8, 0x2d, 0x00, 0x00, 0x00, 0x48, 0x89, 0xdf, 0xe8, 0x35, 0x00,
        0x00, 0x00, 0x5b, 0xc3,
    ]);
    assert_loads_before(&code, 0, first_call);
}

#[test]
fn loaded_value_survives_two_calls() {
    // push rbx; mov rbx, [rdi]; call; call; mov rax, rbx; pop rbx; ret
    let code = render_x86_64(&[
        0x53, 0x48, 0x8b, 0x1f, 0xe8, 0x0b, 0x00, 0x00, 0x00, 0xe8, 0x06, 0x00, 0x00, 0x00, 0x48,
        0x89, 0xd8, 0x5b, 0xc3,
    ]);
    assert_loads_before(&code, 0, first_call);
}

#[test]
fn loaded_value_survives_a_store_to_the_same_address() {
    // mov rbx, [rdi]; mov qword [rdi], 0; mov rax, rbx; ret
    let code = render_x86_64(&[
        0x48, 0x8b, 0x1f, 0x48, 0xc7, 0x07, 0x00, 0x00, 0x00, 0x00, 0x48, 0x89, 0xd8, 0xc3,
    ]);
    assert_loads_before(&code, 0, |names| format!("*{} = 0;", names[0]));
}

#[test]
fn loaded_value_survives_a_store_through_another_pointer() {
    // mov rcx, [rdi]; mov qword [rsi], 0; mov rax, rcx; ret
    let code = render_x86_64(&[
        0x48, 0x8b, 0x0f, 0x48, 0xc7, 0x06, 0x00, 0x00, 0x00, 0x00, 0x48, 0x89, 0xc8, 0xc3,
    ]);
    assert_loads_before(&code, 0, |names| format!("*{} = 0;", names[1]));
}

#[test]
fn x86_32_loaded_value_survives_a_store() {
    // mov eax, [esp+4]; mov ecx, [eax]; mov dword [eax], 0; mov eax, ecx; ret
    let code = render(
        "x86:LE:32:default",
        CallingConvention::X86_32,
        &[
            0x8b, 0x44, 0x24, 0x04, 0x8b, 0x08, 0xc7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x89, 0xc8,
            0xc3,
        ],
    );
    assert_loads_before(&code, 0, |names| format!("*{} = 0;", names[0]));
}

#[test]
fn loaded_byte_register_survives_a_store() {
    // mov bl, [rdi]; mov byte [rdi], 0; movzx eax, bl; ret
    let code = render_x86_64(&[0x8a, 0x1f, 0xc6, 0x07, 0x00, 0x0f, 0xb6, 0xc3, 0xc3]);
    assert_loads_before(&code, 0, |names| format!("*{} = 0;", names[0]));
}

#[test]
fn high_half_of_a_loaded_register_survives_a_store() {
    // mov rbx, [rdi]; mov qword [rdi], 0; mov rax, rbx; shr rax, 32; ret
    let code = render_x86_64(&[
        0x48, 0x8b, 0x1f, 0x48, 0xc7, 0x07, 0x00, 0x00, 0x00, 0x00, 0x48, 0x89, 0xd8, 0x48, 0xc1,
        0xe8, 0x20, 0xc3,
    ]);
    assert_loads_before(&code, 0, |names| format!("*{} = 0;", names[0]));
}

#[test]
fn loaded_value_survives_a_call_followed_by_a_store() {
    // mov rbx, [rsi]; call; mov qword [rsi], 0; mov rax, rbx; ret
    let code = render_x86_64(&[
        0x48, 0x8b, 0x1e, 0xe8, 0x27, 0x00, 0x00, 0x00, 0x48, 0xc7, 0x06, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x89, 0xd8, 0xc3,
    ]);
    assert_loads_before(&code, 0, first_call);
}

#[test]
fn loaded_value_tested_after_a_store_is_assigned() {
    // mov rbx, [rdi]; mov qword [rdi], 0; test rbx, rbx; je +6;
    // mov eax, 1; ret; xor eax, eax; ret
    let code = render_x86_64(&[
        0x48, 0x8b, 0x1f, 0x48, 0xc7, 0x07, 0x00, 0x00, 0x00, 0x00, 0x48, 0x85, 0xdb, 0x74, 0x06,
        0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x31, 0xc0, 0xc3,
    ]);
    assert_loads_before(&code, 0, |names| format!("*{} = 0;", names[0]));
}

/// The machine tests the register before the store, but the condition is
/// printed at the branch, after it: the tested value needs its own binding
/// there too.
#[test]
fn loaded_value_tested_before_a_store_is_assigned() {
    // mov rbx, [rdi]; test rbx, rbx; mov qword [rdi], 0; je +6;
    // mov eax, 1; ret; xor eax, eax; ret
    let code = render_x86_64(&[
        0x48, 0x8b, 0x1f, 0x48, 0x85, 0xdb, 0x48, 0xc7, 0x07, 0x00, 0x00, 0x00, 0x00, 0x74, 0x06,
        0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x31, 0xc0, 0xc3,
    ]);
    assert_loads_before(&code, 0, |names| format!("*{} = 0;", names[0]));
}

/// The loop assigns the loaded value to the register a parameter arrived in,
/// so the binding it is read back under is the parameter's name.
#[test]
fn loaded_value_bound_to_a_parameter_is_read_back_under_that_name() {
    // mov [rsi], rdx; mov rdx, [rdi]; mov qword [rdi], 0; test rdx, rdx;
    // jne -18; ret
    let code = render_x86_64(&[
        0x48, 0x89, 0x16, 0x48, 0x8b, 0x17, 0x48, 0xc7, 0x07, 0x00, 0x00, 0x00, 0x00, 0x48, 0x85,
        0xd2, 0x75, 0xee, 0xc3,
    ]);
    assert_loads_before(&code, 0, |names| format!("*{} = 0;", names[0]));
}

/// Which functions get a scalar-SSA plan is not decided by these assignments:
/// a plan admitted only because of them has been checked for nothing else.
#[test]
fn assigning_a_named_load_does_not_admit_an_ssa_plan() {
    // A list reversal: xor eax, eax; test rdi, rdi; je +14; mov rdx, [rdi];
    // mov [rdi], rax; mov rax, rdi; mov rdi, rdx; jmp -19; ret
    let pcode = lift_code(
        "x86:LE:64:default",
        &[
            0x31, 0xc0, 0x48, 0x85, 0xff, 0x74, 0x0e, 0x48, 0x8b, 0x17, 0x48, 0x89, 0x07, 0x48,
            0x89, 0xf8, 0x48, 0x89, 0xd7, 0xeb, 0xed, 0xc3,
        ],
        0x1000,
    );
    let options = preview_options_for(CallingConvention::SystemVAmd64);
    let planned = |assign_named_loads: bool| {
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        builder.assign_named_loads = assign_named_loads;
        builder.planned_ssa_storages()
    };
    assert_eq!(planned(true), planned(false));
}

/// Nothing writes memory between the load and its use, so the load is still
/// printed where it is used, without a local of its own.
#[test]
fn loaded_value_with_no_intervening_write_stays_inline() {
    // mov rbx, [rdi]; mov rax, rbx; ret
    let code = render_x86_64(&[0x48, 0x8b, 0x1f, 0x48, 0x89, 0xd8, 0xc3]);
    let expected = format!("return *{};", parameters(&code)[0]);
    assert!(code.contains(&expected), "{code}");
}
