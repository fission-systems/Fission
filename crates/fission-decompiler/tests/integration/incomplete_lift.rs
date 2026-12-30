//! A decompile that could not lift the whole function says so. The partial
//! body is kept, headed by a warning, and the result carries the reason.

use fission_decompiler::{
    IncompleteLiftCause, RustSleighDecompileConfig, decompile_with_rust_sleigh, lift_function_pcode,
};
use fission_loader::loader::{
    DataBuffer, FunctionInfo, LoadedBinary, LoadedBinaryBuilder, SectionInfo,
};

const WARNING: &str = "// WARNING: incomplete function: ";
const BASE: u64 = 0x1000;

/// `mov eax,edi; add eax,1; (invalid 0f 04); mov [rsi],eax; add eax,41; ret`
const X86_INVALID_OPCODE: &[u8] = &[
    0x89, 0xf8, 0x83, 0xc0, 0x01, 0x0f, 0x04, 0x89, 0x06, 0x83, 0xc0, 0x29, 0xc3,
];
/// The same without the invalid opcode.
const X86_WHOLE: &[u8] = &[
    0x89, 0xf8, 0x83, 0xc0, 0x01, 0x89, 0x06, 0x83, 0xc0, 0x29, 0xc3,
];
/// `add w0,w0,#1; udf-like 0xe7ffdeff (SLEIGH unimpl); str w0,[x1];
/// add w0,w0,#41; ret`
const A64_UNIMPL: [u32; 5] = [
    0x1100_0400,
    0xe7ff_deff,
    0xb900_0020,
    0x1100_a400,
    0xd65f_03c0,
];

fn binary(language: &str, compiler: &str, code: &[u8]) -> LoadedBinary {
    let load_spec =
        fission_core::architecture::BinaryLoadSpec::new("ELF", BASE, language, compiler, "test");
    let mut data = code.to_vec();
    data.resize(0x40, 0);
    LoadedBinaryBuilder::new("incomplete.elf".to_string(), DataBuffer::Heap(data))
        .format("ELF")
        .is_64bit(true)
        .entry_point(BASE)
        .load_spec(load_spec)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: BASE,
            virtual_size: code.len() as u64,
            file_offset: 0,
            file_size: code.len() as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("fixture")
}

fn x86(code: &[u8]) -> LoadedBinary {
    binary("x86:LE:64:default", "gcc", code)
}

fn a64(words: &[u32]) -> LoadedBinary {
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    binary("AARCH64:LE:64:v8A", "default", &code)
}

fn decompile(binary: &LoadedBinary) -> fission_decompiler::RustSleighDecompileResult {
    let config = RustSleighDecompileConfig::cli_defaults();
    decompile_with_rust_sleigh(binary, BASE, "f", &config, None, None).expect("decompile")
}

/// `test edi,edi; je 0x1008; nop; (invalid at 0x1005); ret; (invalid at
/// 0x1008)`: the branch target fails first, the fall-through path fails at a
/// lower address once the window is cut there.
const X86_TWO_INVALID: &[u8] = &[0x85, 0xff, 0x74, 0x04, 0x90, 0x0f, 0x04, 0xc3, 0x0f, 0x04];

#[test]
fn a_decode_error_heads_the_code_with_a_warning() {
    let result = decompile(&x86(X86_INVALID_OPCODE));
    assert!(result.code.starts_with(WARNING), "{}", result.code);
    let incomplete = result.incomplete_lift.expect("incomplete");
    assert_eq!(incomplete.cause, IncompleteLiftCause::DecodeError);
    assert_eq!(incomplete.address, Some(0x1005));
    assert!(result.code.contains(&incomplete.message), "{}", result.code);
    // The line mappings still point at the lines they describe.
    let output = result.render_output.expect("render output");
    assert_eq!(output.code, result.code);
    for mapping in &output.line_mappings {
        assert!(mapping.line_number > 1, "{mapping:?}");
    }
}

#[test]
fn each_earlier_failure_cuts_the_window_again() {
    let result = decompile(&x86(X86_TWO_INVALID));
    let incomplete = result.incomplete_lift.expect("incomplete");
    assert_eq!(incomplete.address, Some(0x1005), "{}", result.code);
}

#[test]
fn an_instruction_limit_is_reported() {
    let config = RustSleighDecompileConfig::cli_defaults();
    let result = decompile_with_rust_sleigh(&x86(X86_WHOLE), BASE, "f", &config, None, Some(2))
        .expect("decompile");
    let incomplete = result.incomplete_lift.expect("incomplete");
    assert_eq!(incomplete.cause, IncompleteLiftCause::DecodeLimit);
}

#[test]
fn the_lifted_function_reports_what_it_leaves_out() {
    let lifted = lift_function_pcode(&x86(X86_INVALID_OPCODE), BASE).expect("lift");
    assert_eq!(lifted.incomplete.expect("incomplete").address, Some(0x1005));
    let whole = lift_function_pcode(&x86(X86_WHOLE), BASE).expect("lift");
    assert_eq!(whole.incomplete, None);
}

#[test]
fn an_unimpl_instruction_heads_the_code_with_a_warning() {
    let result = decompile(&a64(&A64_UNIMPL));
    assert!(result.code.starts_with(WARNING), "{}", result.code);
    let incomplete = result.incomplete_lift.expect("incomplete");
    assert_eq!(
        incomplete.cause,
        IncompleteLiftCause::UnimplementedInstruction
    );
    assert_eq!(incomplete.address, Some(0x1004));
    assert!(incomplete.message.contains("unimpl"), "{incomplete:?}");
}

/// `lea rbx,[table]; cmp edi,1; ja default; mov eax,edi;
/// movsxd rax,[rbx+rax*4]; add rax,rbx; jmp rax; case0: (invalid at 0x1017);
/// case1: ret; default: ret`
const X86_SWITCH_INVALID_CASE: &[u8] = &[
    0x48, 0x8d, 0x1d, 0xf9, 0x0f, 0x00, 0x00, 0x83, 0xff, 0x01, 0x77, 0x0d, 0x89, 0xf8, 0x48, 0x63,
    0x04, 0x83, 0x48, 0x01, 0xd8, 0xff, 0xe0, 0x06, 0xc3, 0xc3,
];

/// The table base is set outside the dispatch block, so the table is checked
/// again on the finished CFG and dropped when there is none. The cases are
/// then missing from the output.
#[test]
fn a_case_that_does_not_lift_is_reported() {
    let table: Vec<u8> = [0x1017_i32, 0x1018]
        .iter()
        .flat_map(|case| (case - 0x2000).to_le_bytes())
        .collect();
    let load_spec = fission_core::architecture::BinaryLoadSpec::new(
        "ELF",
        BASE,
        "x86:LE:64:default",
        "gcc",
        "test",
    );
    let mut data = X86_SWITCH_INVALID_CASE.to_vec();
    data.resize(0x40, 0);
    data.extend_from_slice(&table);
    let binary = LoadedBinaryBuilder::new("switch.elf".to_string(), DataBuffer::Heap(data))
        .format("ELF")
        .is_64bit(true)
        .entry_point(BASE)
        .load_spec(load_spec)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: BASE,
            virtual_size: X86_SWITCH_INVALID_CASE.len() as u64,
            file_offset: 0,
            file_size: X86_SWITCH_INVALID_CASE.len() as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_section(SectionInfo {
            name: ".rodata".to_string(),
            virtual_address: 0x2000,
            virtual_size: table.len() as u64,
            file_offset: 0x40,
            file_size: table.len() as u64,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("fixture");

    let result = decompile(&binary);
    let incomplete = result
        .incomplete_lift
        .unwrap_or_else(|| panic!("incomplete:\n{}", result.code));
    assert_eq!(incomplete.cause, IncompleteLiftCause::DecodeError);
    assert_eq!(incomplete.address, Some(0x1017), "{incomplete:?}");
    assert!(result.code.starts_with(WARNING), "{}", result.code);
}

#[test]
fn a_whole_function_has_no_warning() {
    let result = decompile(&x86(X86_WHOLE));
    assert!(!result.code.contains("WARNING"), "{}", result.code);
    assert_eq!(result.incomplete_lift, None);
}

/// An ARM function whose literal pool sits where a call that never returns
/// would fall through to. `0x1018` is both read by the `ldr` at `0x1000` and
/// no instruction.
///
/// `ldr r1,[pc,#16]; cmp r0,#0; bne 1f; mov r0,r1; bx lr; 1: bl 0x101c;
/// .word 0xffffffff; 0x101c: <callee>`
const ARM_LOADED_POOL: [u32; 7] = [
    0xe59f_1010,
    0xe350_0000,
    0x1a00_0001,
    0xe1a0_0001,
    0xe12f_ff1e,
    0xeb00_0000,
    0xffff_ffff,
];
/// `0x1020: cmp r0,#0; beq 2f; bl 0x101c; .word 0xffffffff;
/// 2: mov r0,#42; bx lr`: nothing reads the word, and the code after it is
/// reached by the branch.
const ARM_MIDDLE_POOL: [u32; 6] = [
    0xe350_0000,
    0x0a00_0001,
    0xebff_fffb,
    0xffff_ffff,
    0xe3a0_002a,
    0xe12f_ff1e,
];
const ARM_RETURNS: u32 = 0xe12f_ff1e; // bx lr
const ARM_SPINS: u32 = 0xeaff_fffe; // b .

/// Both functions, with the callee at `0x101c` between them.
fn arm(callee: u32, callee_name: &str) -> LoadedBinary {
    arm_with_data(callee, callee_name, &[])
}

/// The same image, with `data` marked as `$d` mapping symbols would.
fn arm_with_data(callee: u32, callee_name: &str, data: &[(u64, u64)]) -> LoadedBinary {
    let code: Vec<u8> = ARM_LOADED_POOL
        .iter()
        .chain([callee].iter())
        .chain(ARM_MIDDLE_POOL.iter())
        .flat_map(|word| word.to_le_bytes())
        .collect();
    let load_spec = fission_core::architecture::BinaryLoadSpec::new(
        "ELF",
        BASE,
        "ARM:LE:32:v8",
        "default",
        "test",
    );
    let function = |name: &str, address: u64, size: u64| FunctionInfo {
        name: name.to_string(),
        address,
        size,
        ..Default::default()
    };
    LoadedBinaryBuilder::new("pool.elf".to_string(), DataBuffer::Heap(code.clone()))
        .format("ELF")
        .is_64bit(false)
        .entry_point(BASE)
        .load_spec(load_spec)
        .add_function(function("loaded_pool", 0x1000, 0x1c))
        .add_function(function(callee_name, 0x101c, 4))
        .add_function(function("middle_pool", 0x1020, 0x18))
        .mapped_data_ranges(data.iter().copied())
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: BASE,
            virtual_size: code.len() as u64,
            file_offset: 0,
            file_size: code.len() as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("fixture")
}

fn decompile_at(
    binary: &LoadedBinary,
    address: u64,
) -> fission_decompiler::RustSleighDecompileResult {
    let config = RustSleighDecompileConfig::cli_defaults();
    decompile_with_rust_sleigh(binary, address, "f", &config, None, None).expect("decompile")
}

/// The word the lifted code loads is data: falling into it is not a lost
/// instruction, whatever the callee before it does.
#[test]
fn a_literal_pool_the_code_loads_from_is_not_a_missing_instruction() {
    let result = decompile_at(&arm(ARM_RETURNS, "helper"), 0x1000);
    assert_eq!(result.incomplete_lift, None, "{}", result.code);
}

/// Nothing runs past a call that never returns, known by name or by its body.
#[test]
fn what_follows_a_call_that_never_returns_is_not_lifted_code() {
    for (callee, name) in [(ARM_RETURNS, "abort"), (ARM_SPINS, "spin")] {
        let result = decompile_at(&arm(callee, name), 0x1020);
        assert_eq!(result.incomplete_lift, None, "{name}: {}", result.code);
        // The code past the pool, reached by the branch, is kept.
        assert!(
            result.code.contains("42") || result.code.contains("0x2a"),
            "{}",
            result.code
        );
    }
}

/// A `$d` mapping symbol says the word is data even when nothing lifted
/// loads it.
#[test]
fn a_word_a_mapping_symbol_marks_as_data_is_not_a_missing_instruction() {
    let binary = arm_with_data(ARM_RETURNS, "helper", &[(0x102c, 0x1030)]);
    let result = decompile_at(&binary, 0x1020);
    assert_eq!(result.incomplete_lift, None, "{}", result.code);
}

/// The same bytes after a call that returns are reached, and are reported.
#[test]
fn an_undecodable_word_after_a_call_that_returns_is_reported() {
    let result = decompile_at(&arm(ARM_RETURNS, "helper"), 0x1020);
    let incomplete = result.incomplete_lift.expect("incomplete");
    assert_eq!(incomplete.address, Some(0x102c), "{incomplete:?}");
}

/// `mov rax,rdi; nop * 5; add qword ptr [rsi+0x11223344],0x55 (x3);
/// mov [rsi],rax; ret`, in a stripped image: no symbol gives the size.
fn stripped_long_function() -> LoadedBinary {
    let mut code = vec![0x48, 0x89, 0xf8, 0x90, 0x90, 0x90, 0x90, 0x90];
    for _ in 0..3 {
        code.extend_from_slice(&[0x48, 0x83, 0x86, 0x44, 0x33, 0x22, 0x11, 0x55]);
    }
    code.extend_from_slice(&[0x48, 0x89, 0x06, 0xc3]);
    x86(&code)
}

fn decompile_with_window(bytes: usize) -> fission_decompiler::RustSleighDecompileResult {
    let mut config = RustSleighDecompileConfig::cli_defaults();
    config.default_decode_bytes = bytes;
    decompile_with_rust_sleigh(&stripped_long_function(), BASE, "f", &config, None, None)
        .expect("decompile")
}

/// A window that ends between two instructions of a function of unknown size
/// cuts it short without any decode error.
#[test]
fn a_decode_window_the_function_runs_past_is_reported() {
    let result = decompile_with_window(16);
    let incomplete = result
        .incomplete_lift
        .unwrap_or_else(|| panic!("incomplete:\n{}", result.code));
    assert_eq!(incomplete.cause, IncompleteLiftCause::DecodeLimit);
    assert!(result.code.starts_with(WARNING), "{}", result.code);
}

/// A window that ends inside an instruction reports the window, not the
/// instruction it cut.
#[test]
fn an_instruction_cut_by_the_decode_window_is_a_limit_not_a_decode_error() {
    let result = decompile_with_window(20);
    let incomplete = result
        .incomplete_lift
        .unwrap_or_else(|| panic!("incomplete:\n{}", result.code));
    assert_eq!(
        incomplete.cause,
        IncompleteLiftCause::DecodeLimit,
        "{incomplete:?}"
    );
}

#[test]
fn a_function_that_ends_inside_the_window_has_no_warning() {
    let result = decompile_with_window(36);
    assert_eq!(result.incomplete_lift, None, "{}", result.code);
}

/// An ARM image of `code` at `BASE`, with the given `(name, address, size)`
/// functions and `$d` ranges.
fn arm_image(code: &[u32], functions: &[(&str, u64, u64)], data: &[(u64, u64)]) -> LoadedBinary {
    let code: Vec<u8> = code.iter().flat_map(|word| word.to_le_bytes()).collect();
    let load_spec = fission_core::architecture::BinaryLoadSpec::new(
        "ELF",
        BASE,
        "ARM:LE:32:v8",
        "default",
        "test",
    );
    let mut builder =
        LoadedBinaryBuilder::new("arm.elf".to_string(), DataBuffer::Heap(code.clone()))
            .format("ELF")
            .is_64bit(false)
            .entry_point(BASE)
            .load_spec(load_spec)
            .mapped_data_ranges(data.iter().copied())
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: BASE,
                virtual_size: code.len() as u64,
                file_offset: 0,
                file_size: code.len() as u64,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            });
    for &(name, address, size) in functions {
        builder = builder.add_function(FunctionInfo {
            name: name.to_string(),
            address,
            size,
            ..Default::default()
        });
    }
    builder.build().expect("fixture")
}

/// `push {lr}; ldr r1,[pc,#16]; bl panic; mov r3,#123; str r3,[r1]; mov r0,#0;
/// bl helper; .word 0xffffffff; panic: bx lr; helper: bx lr`
///
/// The literal pool makes the lift meet a failure. `panic` only shares its
/// name with a function that never returns, and nothing after the call to it
/// runs into data, so the code after it stays.
#[test]
fn code_after_a_call_named_like_a_noreturn_one_is_kept() {
    let image = arm_image(
        &[
            0xe52d_e004,
            0xe59f_1010,
            0xeb00_0004,
            0xe3a0_307b,
            0xe581_3000,
            0xe3a0_0000,
            0xeb00_0001,
            0xffff_ffff,
            ARM_RETURNS,
            ARM_RETURNS,
        ],
        &[
            ("f", 0x1000, 0x20),
            ("panic", 0x1020, 4),
            ("helper", 0x1024, 4),
        ],
        &[],
    );
    let result = decompile_at(&image, 0x1000);
    assert!(
        result.code.contains("123") || result.code.contains("0x7b"),
        "the code after the call is gone: {}",
        result.code
    );
}

/// `ldr r1,[pc,#20]; cmp r0,#0; bne 1f; mov r0,r1; bx lr; 1: bl abort; nop;
/// .word 0xffffffff; abort: b .` -- a compiler may align the pool behind the
/// call with a `nop`. Without the `ldr` nothing says the word is data, and it
/// still cannot run: only padding lies between it and the call.
#[test]
fn padding_between_a_noreturn_call_and_its_pool_is_not_a_failure() {
    for first in [0xe59f_1014_u32, 0xe3a0_1000] {
        let image = arm_image(
            &[
                first,
                0xe350_0000,
                0x1a00_0001,
                0xe1a0_0001,
                ARM_RETURNS,
                0xeb00_0001,
                0xe320_f000,
                0xffff_ffff,
                ARM_SPINS,
            ],
            &[("f", 0x1000, 0x20), ("abort", 0x1020, 4)],
            &[],
        );
        let result = decompile_at(&image, 0x1000);
        assert_eq!(result.incomplete_lift, None, "{first:x}: {}", result.code);
    }
}

/// `ldr r1,[pc,#20]; cmp r0,#0; bne 1f; mov r0,r1; bx lr; 1: bl abort;
/// .word 0xe1a00001; .word 0xffffffff; abort: b .` -- the first pool word is
/// read by no instruction here and decodes as `mov r0,r1`. It runs straight
/// into the word the `ldr` reads, so it is no code either.
#[test]
fn a_pool_word_that_decodes_behind_a_noreturn_call_is_not_lifted_code() {
    let image = arm_image(
        &[
            0xe59f_1014,
            0xe350_0000,
            0x1a00_0001,
            0xe1a0_0001,
            ARM_RETURNS,
            0xeb00_0001,
            0xe1a0_0001,
            0xffff_ffff,
            ARM_SPINS,
        ],
        &[("f", 0x1000, 0x20), ("abort", 0x1020, 4)],
        &[],
    );
    let result = decompile_at(&image, 0x1000);
    assert_eq!(result.incomplete_lift, None, "{}", result.code);
}

/// `mov r3,#123; .word 0xffffffff; str r3,[r1]; bx lr`, with the word marked
/// `$d` as an instruction written with `.word` is. Straight-line code runs
/// into it, so it is an instruction, and it did not lift.
#[test]
fn an_instruction_marked_as_data_that_code_runs_into_is_reported() {
    let image = arm_image(
        &[0xe3a0_307b, 0xffff_ffff, 0xe581_3000, ARM_RETURNS],
        &[("f", 0x1000, 0x10)],
        &[(0x1004, 0x1008)],
    );
    let result = decompile_at(&image, 0x1000);
    let incomplete = result
        .incomplete_lift
        .unwrap_or_else(|| panic!("incomplete:\n{}", result.code));
    assert_eq!(incomplete.address, Some(0x1004), "{incomplete:?}");
}

/// `bl abort; (unimpl); ret; abort: b .` -- the word after the call decodes,
/// so it is an instruction with no p-code and not data.
#[test]
fn an_unimpl_instruction_after_a_call_that_never_returns_is_reported() {
    let words: [u32; 4] = [0x9400_0003, 0xe7ff_deff, 0xd65f_03c0, 0x1400_0000];
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let load_spec = fission_core::architecture::BinaryLoadSpec::new(
        "ELF",
        BASE,
        "AARCH64:LE:64:v8A",
        "default",
        "test",
    );
    let function = |name: &str, address: u64, size: u64| FunctionInfo {
        name: name.to_string(),
        address,
        size,
        ..Default::default()
    };
    let image = LoadedBinaryBuilder::new("trap.elf".to_string(), DataBuffer::Heap(code.clone()))
        .format("ELF")
        .is_64bit(true)
        .entry_point(BASE)
        .load_spec(load_spec)
        .add_function(function("f", 0x1000, 0xc))
        .add_function(function("abort", 0x100c, 4))
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: BASE,
            virtual_size: code.len() as u64,
            file_offset: 0,
            file_size: code.len() as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("fixture");
    let result = decompile_at(&image, 0x1000);
    let incomplete = result
        .incomplete_lift
        .unwrap_or_else(|| panic!("incomplete:\n{}", result.code));
    assert_eq!(incomplete.address, Some(0x1004), "{incomplete:?}");
}

/// `set_and_add: mov rsi, 100` (size 7) falling straight into
/// `add2: lea rax, [rdi + rsi]; ret` leaves `add2` out of `set_and_add`'s lift.
/// Reporting it as incomplete stops `verify` from certifying the empty body
/// as `Equivalent`.
#[test]
fn a_function_that_falls_through_into_the_next_is_reported() {
    let code: &[u8] = &[
        0x48, 0xc7, 0xc6, 0x64, 0x00, 0x00, 0x00, // 0x1000: mov rsi, 100
        0x48, 0x8d, 0x04, 0x37, // 0x1007: lea rax, [rdi + rsi]
        0xc3, // 0x100b: ret
    ];
    let load_spec = fission_core::architecture::BinaryLoadSpec::new(
        "ELF",
        BASE,
        "x86:LE:64:default",
        "gcc",
        "test",
    );
    let function = |name: &str, address: u64, size: u64| FunctionInfo {
        name: name.to_string(),
        address,
        size,
        ..Default::default()
    };
    let image = LoadedBinaryBuilder::new("fall.elf".to_string(), DataBuffer::Heap(code.to_vec()))
        .format("ELF")
        .is_64bit(true)
        .entry_point(BASE)
        .load_spec(load_spec)
        .add_function(function("set_and_add", 0x1000, 7))
        .add_function(function("add2", 0x1007, 5))
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: BASE,
            virtual_size: code.len() as u64,
            file_offset: 0,
            file_size: code.len() as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("fixture");
    let result = decompile_at(&image, 0x1000);
    let incomplete = result
        .incomplete_lift
        .unwrap_or_else(|| panic!("expected incomplete:\n{}", result.code));
    assert_eq!(incomplete.cause, IncompleteLiftCause::DecodeLimit);
    assert_eq!(incomplete.address, Some(0x1007), "{incomplete:?}");
    assert!(result.code.starts_with(WARNING), "{}", result.code);
    assert!(
        result.code.contains("add2(") && result.code.contains("100"),
        "expected fall-through tail call preserving setup write:\n{}",
        result.code
    );
}

/// `code` as the function `f` at [`BASE`] of `len` bytes, running straight on into
/// the function `next`.
fn falls_into_next(language: &str, compiler: &str, code: &[u8], len: u64) -> LoadedBinary {
    let load_spec =
        fission_core::architecture::BinaryLoadSpec::new("ELF", BASE, language, compiler, "test");
    let function = |name: &str, address: u64, size: u64| FunctionInfo {
        name: name.to_string(),
        address,
        size,
        ..Default::default()
    };
    LoadedBinaryBuilder::new("fall.elf".to_string(), DataBuffer::Heap(code.to_vec()))
        .format("ELF")
        .is_64bit(language.contains(":64:"))
        .entry_point(BASE)
        .load_spec(load_spec)
        .add_function(function("f", BASE, len))
        .add_function(function("next", BASE + len, code.len() as u64 - len))
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: BASE,
            virtual_size: code.len() as u64,
            file_offset: 0,
            file_size: code.len() as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("fixture")
}

/// The code of `f`, which reports that it falls through into `next`.
fn code_falling_into_next(image: &LoadedBinary) -> String {
    let result = decompile_at(image, BASE);
    let incomplete = result
        .incomplete_lift
        .unwrap_or_else(|| panic!("expected incomplete:\n{}", result.code));
    assert_eq!(incomplete.cause, IncompleteLiftCause::DecodeLimit);
    assert!(result.code.starts_with(WARNING), "{}", result.code);
    result.code
}

/// A function whose last instruction is a conditional branch falls into the
/// next one on one edge only. The tail call ended the branch's own block once,
/// which left the taken edge out: the guard and its `return 77` were gone and
/// `f` read as an unconditional `return next(a1, 100);`.
#[test]
fn a_guard_before_the_next_function_keeps_its_taken_path() {
    let code: &[u8] = &[
        0xeb, 0x06, // 0x1000: jmp 0x1008
        0xb8, 0x4d, 0x00, 0x00, 0x00, // 0x1002: mov eax, 77
        0xc3, // 0x1007: ret
        0x48, 0x85, 0xff, // 0x1008: test rdi, rdi
        0x48, 0xc7, 0xc6, 0x64, 0x00, 0x00, 0x00, // 0x100b: mov rsi, 100
        0x74, 0xee, // 0x1012: je 0x1002
        0x48, 0x8d, 0x04, 0x37, // 0x1014: next: lea rax, [rdi + rsi]
        0xc3, // 0x1018: ret
    ];
    let code = code_falling_into_next(&falls_into_next("x86:LE:64:default", "gcc", code, 0x14));
    assert!(code.contains("if ("), "{code}");
    assert!(code.contains("return 77;"), "{code}");
    assert!(code.contains("next(a1, 100)"), "{code}");
}

/// The same where the taken edge is a loop's back edge, on two ISAs.
#[test]
fn a_loop_before_the_next_function_stays_a_loop() {
    let x86: &[u8] = &[
        0x89, 0x74, 0xb7, 0xfc, // 0x1000: mov [rdi + rsi*4 - 4], esi
        0x48, 0xff, 0xce, // 0x1004: dec rsi
        0x75, 0xf7, // 0x1007: jne 0x1000
        0x31, 0xc0, // 0x1009: next: xor eax, eax
        0xc3, // 0x100b: ret
    ];
    let a64: Vec<u8> = [
        0xb800_4401_u32, // 0x1000: str w1, [x0], #4
        0xf100_0421,     // 0x1004: subs x1, x1, #1
        0x54ff_ffc1,     // 0x1008: b.ne 0x1000
        0x5280_0020,     // 0x100c: next: mov w0, #1
        0xd65f_03c0,     // 0x1010: ret
    ]
    .iter()
    .flat_map(|word| word.to_le_bytes())
    .collect();
    for image in [
        falls_into_next("x86:LE:64:default", "gcc", x86, 9),
        falls_into_next("AARCH64:LE:64:v8A", "default", &a64, 0xc),
    ] {
        let code = code_falling_into_next(&image);
        assert!(
            ["for (", "while ("].iter().any(|kw| code.contains(kw)),
            "the loop is gone:\n{code}"
        );
        assert!(code.contains("next("), "{code}");
    }
}

/// A conditional move is an instruction with a branch too: `next` gets the
/// merged value of its first argument, not the moved one, and is called on both
/// paths. x86 skips the move by address, MIPS by a count of operations.
#[test]
fn a_conditional_move_before_the_next_function_guards_only_itself() {
    let x86: &[u8] = &[
        0x48, 0xc7, 0xc6, 0x64, 0x00, 0x00, 0x00, // 0x1000: mov rsi, 100
        0x48, 0x85, 0xff, // 0x1007: test rdi, rdi
        0x48, 0x0f, 0x44, 0xfe, // 0x100a: cmove rdi, rsi
        0x48, 0x8d, 0x04, 0x37, // 0x100e: next: lea rax, [rdi + rsi]
        0xc3, // 0x1012: ret
    ];
    let mips: &[u8] = &[
        0x24, 0x05, 0x00, 0x64, // 0x1000: li a1, 100
        0x00, 0xa4, 0x20, 0x0a, // 0x1004: movz a0, a1, a0
        0x03, 0xe0, 0x00, 0x08, // 0x1008: next: jr ra
        0x00, 0x85, 0x10, 0x21, // 0x100c: addu v0, a0, a1
    ];
    for image in [
        falls_into_next("x86:LE:64:default", "gcc", x86, 0xe),
        falls_into_next("MIPS:BE:32:default", "default", mips, 8),
    ] {
        let code = code_falling_into_next(&image);
        assert!(code.contains("return next("), "{code}");
        assert!(code.contains(", 100)"), "{code}");
        assert!(!code.contains("next(100"), "{code}");
    }
}

/// `cmp r0,#0; blt 1f; add r0,r0,r1; bx lr; 1: bl die; .word 0x00012344;
/// next: mov r0,#1; bx lr; die: bx r3` -- the pool word behind the call decodes
/// as a conditional `and` and seems to run on into `next`. Nothing proves that
/// `die` does not return, but the word is only code if it does: the body once
/// read `if (a1 < 0) { die(); return next(a1); }`, and with a merged tail the
/// call and the branch were gone altogether.
#[test]
fn a_literal_pool_behind_a_call_does_not_run_into_the_next_function() {
    let image = arm_image(
        &[
            0xe350_0000,
            0xba00_0001,
            0xe080_0001,
            ARM_RETURNS,
            0xeb00_0002,
            0x0001_2344,
            0xe3a0_0001,
            ARM_RETURNS,
            0xe12f_ff13,
        ],
        &[("f", BASE, 0x18), ("next", 0x1018, 8), ("die", 0x1020, 4)],
        &[],
    );
    let code = code_falling_into_next(&image);
    assert!(!code.contains("next("), "{code}");
    assert!(code.contains("die("), "{code}");
}

/// `cmp r0,#0; blne log; mov r1,#100; next: add r0,r0,r1; bx lr; log: bx r3` --
/// a call that is skipped on one path does not put the code behind it in doubt.
#[test]
fn a_conditional_call_before_the_next_function_does_not_hide_the_fall_through() {
    let image = arm_image(
        &[
            0xe350_0000,
            0x1b00_0002,
            0xe3a0_1064,
            0xe080_0001,
            ARM_RETURNS,
            0xe12f_ff13,
        ],
        &[("f", BASE, 0xc), ("next", 0x100c, 8), ("log", 0x1014, 4)],
        &[],
    );
    let code = code_falling_into_next(&image);
    assert!(code.contains("log("), "{code}");
    assert!(code.contains("next("), "{code}");
}
