//! A decompile that could not lift the whole function says so. The partial
//! body is kept, headed by a warning, and the result carries the reason.

use fission_decompiler::{
    IncompleteLiftCause, RustSleighDecompileConfig, decompile_with_rust_sleigh, lift_function_pcode,
};
use fission_loader::loader::{DataBuffer, LoadedBinary, LoadedBinaryBuilder, SectionInfo};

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
