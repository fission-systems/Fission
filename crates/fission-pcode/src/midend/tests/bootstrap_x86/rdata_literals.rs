//! Bootstrap x86 preview tests: constants read from mapped and unmapped sections, UTF-16 literals.

use super::*;

/// A small integer is a small integer, even when an unmapped section's bytes
/// spell a word at that offset.
///
/// An ELF's `.shstrtab`, `.strtab` and `.comment` are never mapped, and every
/// one of them reports a virtual address of zero -- so any small constant
/// "lands" in whichever the loader lists first. Constant folding read it back
/// as a C string and rendered `raise(11)` as `raise(".interp")`: offset 11 of
/// the section-name table is where the name `.interp` happens to sit.
///
/// Rejecting only writable and executable sections was not enough. A section
/// with no permissions at all is neither, and that is exactly what these are.
#[test]
fn a_constant_is_not_read_out_of_an_unmapped_section() {
    let mut options = preview_options_win64();
    options.calling_convention = CallingConvention::WindowsX64;
    let runtime_reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140001000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140001000,
                    output: Some(runtime_reg(0x00, 8)),
                    inputs: vec![cst(11, 8)],
                    asm_mnemonic: Some("MOV RAX,11".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x140001008,
                    output: None,
                    inputs: vec![cst(0, 8), runtime_reg(0x00, 8)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    // Byte 11 onward spells `.interp`, preceded by a NUL so the run looks
    // like the start of a literal rather than a suffix pointer.
    let mut image = vec![0u8; 64];
    image[11..19].copy_from_slice(b".interp\0");
    let binary = LoadedBinaryBuilder::new("names.elf".to_string(), DataBuffer::Heap(image))
        .format("ELF64")
        .entry_point(0x140001000)
        .image_base(0x140000000)
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".shstrtab".to_string(),
            virtual_address: 0,
            virtual_size: 64,
            file_offset: 0,
            file_size: 64,
            is_executable: false,
            is_readable: false,
            is_writable: false,
        })
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x140001000,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: 0,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("test binary builds");

    let code = render_mlil_preview_with_binary_and_context(
        &func,
        "signal_it",
        0x140001000,
        &options,
        Some(&binary),
        None,
        None,
    )
    .expect("preview render");
    assert!(!code.contains(".interp"), "{code}");
    assert!(code.contains("11"), "{code}");
}

/// The function `return <address>;`, rendered against an image whose
/// read-only `.rdata` holds `rdata`, with `address` at `offset` into it.
fn render_pointer_into_rdata(rdata: &[u8], offset: u64, format: &str) -> String {
    const RDATA: u64 = 0x140002000;
    let mut options = preview_options_win64();
    options.calling_convention = CallingConvention::WindowsX64;
    let runtime_reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140001000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140001000,
                    output: Some(runtime_reg(0x00, 8)),
                    inputs: vec![cst((RDATA + offset) as i64, 8)],
                    asm_mnemonic: Some("LEA RAX,[rdata]".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x140001008,
                    output: None,
                    inputs: vec![cst(0, 8), runtime_reg(0x00, 8)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let binary =
        LoadedBinaryBuilder::new("strings.bin".to_string(), DataBuffer::Heap(rdata.to_vec()))
            .format(format)
            .entry_point(0x140001000)
            .image_base(0x140000000)
            .is_64bit(true)
            .add_section(SectionInfo {
                name: ".rdata".to_string(),
                virtual_address: RDATA,
                virtual_size: rdata.len() as u64,
                file_offset: 0,
                file_size: rdata.len() as u64,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            })
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x140001000,
                virtual_size: 0x1000,
                file_offset: 0,
                file_size: 0,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("test binary builds");
    render_mlil_preview_with_binary_and_context(
        &func,
        "string_ref",
        0x140001000,
        &options,
        Some(&binary),
        None,
        None,
    )
    .expect("preview render")
}

/// `text` as UTF-16LE code units, preceded and followed by a zero unit.
fn utf16le_cell(text: &str) -> Vec<u8> {
    let mut bytes = vec![0, 0];
    bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    bytes.extend([0, 0]);
    bytes
}

/// A pointer to UTF-16LE text is that text. Read a byte at a time, `L"path"`
/// (`70 00 61 00 ...`) stops at the first high byte: the call printed as
/// `GetEnvironmentVariableW("p")`, a different string from the program's.
#[test]
fn a_pointer_to_utf16_text_is_a_wide_literal_not_its_first_character() {
    let code = render_pointer_into_rdata(&utf16le_cell("path"), 2, "PE64");
    assert!(code.contains("L\"path\""), "{code}");
    assert!(!code.contains("\"p\""), "{code}");

    // Control characters the `strings` extractor accepts stay in the text.
    let code = render_pointer_into_rdata(&utf16le_cell("=\t "), 2, "PE64");
    assert!(code.contains("L\"=\\t \""), "{code}");

    // Where `wchar_t` is not 16 bits the bytes alone are not evidence for
    // UTF-16: a run of one-character byte strings is the likelier reading.
    let code = render_pointer_into_rdata(&utf16le_cell("path"), 2, "ELF64");
    assert!(code.contains("\"p\""), "{code}");
    assert!(!code.contains("u\""), "{code}");
    assert!(!code.contains("L\""), "{code}");
}

/// A UTF-16 string laid right after a byte string, with no padding, follows
/// that string's NUL rather than a zero code unit: `"...ExW"` then
/// `L"USER32.DLL"` is `45 78 57 00 | 55 00 53 00 ...`. It is still a whole
/// string -- the units before it pair printable ASCII bytes, never text.
/// Requiring a zero unit before it printed `LoadLibraryW("U")`.
#[test]
fn a_utf16_string_right_after_a_byte_string_is_whole() {
    // 18 bytes: the byte string ends on an even boundary, so the UTF-16 array
    // after it is 2-aligned with no padding, as in the binary this came from.
    let mut rdata = b"\0\0RegDeleteKeyExW\0".to_vec();
    let start = rdata.len() as u64;
    assert_eq!(start % 2, 0);
    rdata.extend("USER32.DLL".encode_utf16().flat_map(u16::to_le_bytes));
    rdata.extend([0, 0, 0, 0]);
    let code = render_pointer_into_rdata(&rdata, start, "PE64");
    assert!(code.contains("L\"USER32.DLL\""), "{code}");

    // Control: a pointer into the middle of `L"xpath"` reaches the zero unit
    // before `x` through text units only, so it is a tail, not `L"path"`.
    let rdata = utf16le_cell("xpath");
    let code = render_pointer_into_rdata(&rdata, 4, "PE64");
    assert!(!code.contains("L\"path\""), "{code}");
}

/// Negative controls: a real one-character byte string stays one./// Negative controls: a real one-character byte string stays one. Read as
/// UTF-16, `"p"` followed by the string `"abc"` would be `L"p\u{6261}..."`,
/// and a lone `70 00 00 00` is `"p"` and `L"p"` alike -- the bytes do not say
/// which, so the narrow reading the code already had stands.
#[test]
fn a_one_character_byte_string_is_not_read_as_utf16() {
    let code = render_pointer_into_rdata(b"\0\0p\0abc\0", 2, "PE64");
    assert!(code.contains("\"p\""), "{code}");
    assert!(!code.contains("L\""), "{code}");

    let code = render_pointer_into_rdata(b"\0\0p\0\0\0", 2, "PE64");
    assert!(code.contains("\"p\""), "{code}");
    assert!(!code.contains("L\""), "{code}");

    // Two adjacent one-character byte strings, `"A"` then `"B"`, at an odd
    // address: a UTF-16 array is 2-aligned, so this cannot be `L"AB"`.
    let code = render_pointer_into_rdata(b"\0A\0B\0\0\0", 1, "PE64");
    assert!(code.contains("\"A\""), "{code}");
    assert!(!code.contains("L\""), "{code}");

    // Byte data reads as Latin Extended-A: `01 01` is `U+0101`. With no ASCII
    // unit anywhere it is not text, and the constant stays a number.
    let code = render_pointer_into_rdata(b"\0\0\x01\x01\x01\x01\x01\x01\0\0", 2, "PE64");
    assert!(!code.contains("L\""), "{code}");

    // A longer byte string is never consulted as UTF-16 at all.
    let code = render_pointer_into_rdata(b"\0\0ol\0\0\0\0", 2, "PE64");
    assert!(code.contains("\"ol\""), "{code}");
    assert!(!code.contains("L\""), "{code}");
}
