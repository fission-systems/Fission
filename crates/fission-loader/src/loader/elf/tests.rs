use super::header_types::generate_elf_header_types;
use super::headers::resolve_extended_numbers_64;
use super::relocations::{
    is_elf_import_reloc_type, parse_relocation_symbols_32, parse_relocation_symbols_64,
    plt_instruction_endian, resolve_elf_plt_stub_imports,
};
use super::symbols::{
    elf32_symbol_entry_address, entry_offset, ppc64_local_entry_offset, symbol_string_table_32,
};
use super::*;
use std::path::PathBuf;

/// `sh_type` of a string table; only the test headers need it.
const SHT_STRTAB: u32 = 3;

fn shdr32(sh_offset: u32, sh_size: u32) -> Elf32Shdr {
    Elf32Shdr {
        sh_name: 0,
        sh_type: SHT_STRTAB,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset,
        sh_size,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    }
}

fn shdr64(sh_offset: u64, sh_size: u64) -> Elf64Shdr {
    Elf64Shdr {
        sh_name: 0,
        sh_type: SHT_STRTAB,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset,
        sh_size,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    }
}

/// A symbol table whose string table starts past the end of the file is
/// malformed input, not a reason to panic: `then_some(&data[start..end])`
/// sliced before it checked the bounds (found by `fuzz_elf_parser`).
#[test]
fn symbol_string_table_rejects_a_range_outside_the_file() {
    let data = [0u8; 191];

    // sh_link = 0, so the section is its own string table.
    let past_end32 = shdr32(1_560_281_088, 16);
    assert!(symbol_string_table_32(&data, &[past_end32.clone()], &past_end32).is_none());
    let past_end64 = shdr64(1_560_281_088, 16);
    assert!(symbol_string_table_64(&data, &[past_end64.clone()], &past_end64).is_none());

    // Starts inside the file, ends outside it.
    let straddles32 = shdr32(180, 100);
    assert!(symbol_string_table_32(&data, &[straddles32.clone()], &straddles32).is_none());
    let straddles64 = shdr64(180, 100);
    assert!(symbol_string_table_64(&data, &[straddles64.clone()], &straddles64).is_none());

    // The in-range case still resolves.
    let inside32 = shdr32(100, 50);
    assert_eq!(
        symbol_string_table_32(&data, &[inside32.clone()], &inside32).map(<[u8]>::len),
        Some(50)
    );
    let inside64 = shdr64(100, 50);
    assert_eq!(
        symbol_string_table_64(&data, &[inside64.clone()], &inside64).map(<[u8]>::len),
        Some(50)
    );
}

/// `start + index * entry_size` is attacker-controlled arithmetic.
#[test]
fn entry_offset_rejects_overflow_and_out_of_file_entries() {
    // In range: the third 24-byte entry of a table at 100 in a 200-byte file.
    assert_eq!(entry_offset(200, 100, 2, 24), Some(148));
    // Entry runs past the end of the file.
    assert_eq!(entry_offset(200, 100, 4, 24), None);
    // The multiplication overflows.
    assert_eq!(entry_offset(200, 0, usize::MAX, 24), None);
    // The addition overflows.
    assert_eq!(entry_offset(200, usize::MAX - 8, 1, 24), None);
    // The final `+ entry_size` overflows.
    assert_eq!(entry_offset(usize::MAX, usize::MAX - 8, 0, 24), None);
    // Zero-sized entries never go out of range.
    assert_eq!(entry_offset(200, 100, 5, 0), Some(100));
}

#[test]
fn relocatable_elf64_skips_eh_frame_phantoms() {
    // Minimal ET_REL x86-64 object with .text (1 byte `ret`), .eh_frame
    // (1 CIE + 1 FDE with unrelocated pc_begin = 0 -> inside .eh_frame),
    // and .shstrtab.
    let shstrtab = b"\0.text\0.eh_frame\0.shstrtab\0";
    let eh_frame: [u8; 48] = [
        // CIE (length 20)
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, b'z', b'R', 0x00, 0x01, 0x78, 0x10,
        0x01, 0x1b, 0x0c, 0x07, 0x08, 0x90, 0x01, 0x00, 0x00,
        // FDE (length 20, pc_begin = 0 relative to FDE field)
        0x14, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let text_off = 64usize;
    let eh_off = 80usize;
    let shstr_off = eh_off + eh_frame.len();
    let shoff = (shstr_off + shstrtab.len() + 7) & !7;
    let total = shoff + 4 * 64;
    let mut elf = vec![0u8; total];

    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // LE
    elf[6] = 1;
    elf[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    elf[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum
    elf[62..64].copy_from_slice(&3u16.to_le_bytes()); // e_shstrndx

    elf[text_off] = 0xc3;
    elf[eh_off..eh_off + eh_frame.len()].copy_from_slice(&eh_frame);
    elf[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(shstrtab);

    let write_shdr =
        |buf: &mut [u8], idx: usize, name: u32, ty: u32, flags: u64, off: u64, sz: u64| {
            let base = shoff + idx * 64;
            buf[base..base + 4].copy_from_slice(&name.to_le_bytes());
            buf[base + 4..base + 8].copy_from_slice(&ty.to_le_bytes());
            buf[base + 8..base + 16].copy_from_slice(&flags.to_le_bytes());
            buf[base + 24..base + 32].copy_from_slice(&off.to_le_bytes());
            buf[base + 32..base + 40].copy_from_slice(&sz.to_le_bytes());
        };
    write_shdr(&mut elf, 1, 1, 1, 6, text_off as u64, 1); // .text (SHF_ALLOC | SHF_EXECINSTR)
    write_shdr(&mut elf, 2, 7, 1, 2, eh_off as u64, eh_frame.len() as u64); // .eh_frame (SHF_ALLOC)
    write_shdr(
        &mut elf,
        3,
        17,
        3,
        0,
        shstr_off as u64,
        shstrtab.len() as u64,
    ); // .shstrtab

    let loaded =
        ElfLoader::parse(DataBuffer::Heap(elf), "reloc_eh.o".to_string()).expect("parse ET_REL");
    assert!(
        loaded
            .functions
            .iter()
            .all(|f| f.origin.as_deref() != Some("elf-eh_frame")),
        "unexpected .eh_frame phantom function in ET_REL: {:?}",
        loaded.functions
    );
}

#[test]
fn elf_nobits_sections_have_no_file_bytes() {
    assert_eq!(elf_section_file_size(SHT_NOBITS, 0x158), 0);
    assert_eq!(elf_section_file_size(SHT_SYMTAB, 0x158), 0x158);
}

#[test]
fn non_allocated_sections_do_not_claim_runtime_access() {
    for flags in [SHF_WRITE, SHF_EXECINSTR, SHF_WRITE | SHF_EXECINSTR] {
        assert_eq!(elf_section_runtime_access(flags), (false, false, false));
    }

    assert_eq!(elf_section_runtime_access(SHF_ALLOC), (false, true, false));
    assert_eq!(
        elf_section_runtime_access(SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR),
        (true, true, true)
    );
}

#[test]
fn load_segments_exposes_file_and_va_coordinates_for_exec_and_pie() {
    let exec_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_lsda_test.elf");
    let pie_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_lsda_pie_test.elf");
    let exec_bytes = std::fs::read(exec_path).expect("read ET_EXEC fixture");
    let pie_bytes = std::fs::read(pie_path).expect("read ET_DYN fixture");

    let exec = ElfLoader::load_segments(&exec_bytes).expect("parse ET_EXEC PT_LOADs");
    let pie = ElfLoader::load_segments(&pie_bytes).expect("parse ET_DYN PT_LOADs");

    assert!(
        exec.len() >= 2,
        "expected multiple ET_EXEC PT_LOAD segments"
    );
    assert!(pie.len() >= 2, "expected multiple ET_DYN PT_LOAD segments");
    assert!(exec.iter().all(|segment| segment.memory_size > 0));
    assert!(pie.iter().all(|segment| segment.memory_size > 0));
    assert!(
        exec.iter()
            .any(|segment| segment.virtual_address >= 0x400000)
    );
    assert_eq!(
        pie.iter().map(|segment| segment.virtual_address).min(),
        Some(0),
        "PIE fixture should use the conventional ET_DYN zero-based VA domain"
    );
}

#[test]
fn riscv_relocation_patch_encodes_hi20_and_lo12_fields() {
    let lui_a4_zero = 0x0000_0737;
    let ld_a4_a4_zero = 0x0007_3703;
    let sd_a4_a5_zero = 0x00e7_b023;

    assert_eq!(
        apply_riscv_relocation_to_word(lui_a4_zero, R_RISCV_HI20, 0x100098, 0).expect("HI20 patch"),
        0x0010_0737
    );
    assert_eq!(
        apply_riscv_relocation_to_word(ld_a4_a4_zero, R_RISCV_LO12_I, 0x100098, 0)
            .expect("LO12_I patch"),
        0x0987_3703
    );
    assert_eq!(
        apply_riscv_relocation_to_word(sd_a4_a5_zero, R_RISCV_LO12_S, 0x1000a0, 0)
            .expect("LO12_S patch"),
        0x0ae7_b023
    );
}

#[test]
fn arm_call_relocation_patch_encodes_pc_relative_branch_field() {
    let bl_self_loop = 0xebff_fffe;

    assert_eq!(
        arm_branch_addend(bl_self_loop),
        -8,
        "REL addend is encoded in the ARM branch immediate"
    );
    assert_eq!(
        apply_arm_relocation_to_word(
            bl_self_loop,
            R_ARM_CALL,
            0x100000,
            0x100018,
            None,
            Endian::Big,
        )
        .expect("ARM CALL patch"),
        0xebff_fff8
    );
}

#[test]
fn arm_thumb_state_bit_is_not_part_of_a_function_address() {
    // Odd function symbol on ARM: the Thumb bit, not the address.
    assert_eq!(elf32_symbol_entry_address(0x8001, true, STT_FUNC), 0x8000);
    // Even one is already the address.
    assert_eq!(elf32_symbol_entry_address(0x8040, true, STT_FUNC), 0x8040);
    // Data keeps bit 0 -- an odd datum is genuinely at an odd address.
    assert_eq!(elf32_symbol_entry_address(0x9001, true, STT_OBJECT), 0x9001);
    // Every other machine addresses code bytewise; nothing is masked.
    assert_eq!(elf32_symbol_entry_address(0x8001, false, STT_FUNC), 0x8001);
}

#[test]
fn arm_thumb_movw_movt_relocations_patch_symbol_address() {
    let movw_r1_zero_le_file_word = 0x0100_f240;
    let movt_r1_zero_le_file_word = 0x0100_f2c0;

    assert_eq!(
        apply_arm_relocation_to_word(
            movw_r1_zero_le_file_word,
            R_ARM_THM_MOVW_ABS_NC,
            0x100054,
            0x100044,
            None,
            Endian::Little,
        )
        .expect("THM MOVW patch"),
        0x0154_f240
    );
    assert_eq!(
        apply_arm_relocation_to_word(
            movt_r1_zero_le_file_word,
            R_ARM_THM_MOVT_ABS,
            0x100054,
            0x100048,
            None,
            Endian::Little,
        )
        .expect("THM MOVT patch"),
        0x0110_f2c0
    );
}

/// A relocatable object built from `fixtures/reloc_arches.c` (build lines
/// in its header). These tests read a `benchmark/binary/...` tree that no
/// checkout has, and returned without loading anything.
fn reloc_fixture(name: &str) -> LoadedBinary {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name);
    LoadedBinary::from_file(&path)
        .unwrap_or_else(|e| panic!("load committed fixture {}: {e}", path.display()))
}

fn function_address(binary: &LoadedBinary, name: &str) -> u64 {
    binary
        .functions
        .iter()
        .find(|function| function.name == name)
        .unwrap_or_else(|| panic!("{name} symbol"))
        .address
}

#[test]
fn elf32_arm_relocatable_call_relocations_patch_loaded_image() {
    let binary = reloc_fixture("armv4t_be_reloc_arches.o");
    assert_eq!(function_address(&binary, "recursive_fib"), 0x100008);
    let call = binary
        .view_bytes(0x100020, 4)
        .expect("recursive_fib call bytes");
    // BL with imm24 = -8: 0x100020 + 8 - 32 = 0x100008.
    assert_eq!(
        call,
        [0xeb, 0xff, 0xff, 0xf8],
        "R_ARM_CALL should retarget recursive_fib's BL to itself at 0x100008"
    );
}

#[test]
fn elf32_arm_thumb_movw_movt_relocations_patch_loaded_image() {
    let binary = reloc_fixture("armv8m_reloc_arches.o");
    let movw = binary
        .view_bytes(0x100044, 4)
        .expect("math_sink MOVW bytes");
    let movt = binary
        .view_bytes(0x100048, 4)
        .expect("math_sink MOVT bytes");
    // T3 MOVW/MOVT: imm16 = imm4:i:imm3:imm8 across the two halfwords.
    let imm16 = |w: &[u8]| -> u32 {
        let hw1 = u32::from(u16::from_le_bytes([w[0], w[1]]));
        let hw2 = u32::from(u16::from_le_bytes([w[2], w[3]]));
        ((hw1 & 0xf) << 12) | (((hw1 >> 10) & 1) << 11) | (((hw2 >> 12) & 7) << 8) | (hw2 & 0xff)
    };
    let address = u64::from(imm16(&movw) | (imm16(&movt) << 16));
    assert_eq!(
        binary.inner().global_symbols.get(&address),
        Some(&"math_sink".to_string()),
        "R_ARM_THM_MOVW_ABS_NC/MOVT_ABS should materialize math_sink, got 0x{address:x}"
    );
    assert_eq!(
        [movw, movt].concat(),
        [0x40, 0xf2, 0xc8, 0x01, 0xc0, 0xf2, 0x10, 0x01]
    );
}

#[test]
fn loongarch_branch_relocation_patch_encodes_split_immediates() {
    let bltu_a0_a1_self = 0x6800_0085;
    let bl_self = 0x5400_0000;

    assert_eq!(
        apply_loongarch_relocation_to_word(bltu_a0_a1_self, R_LARCH_B16, 0x100048, 0x100020, 0)
            .expect("B16 patch"),
        0x6800_2885
    );
    assert_eq!(
        apply_loongarch_relocation_to_word(bl_self, R_LARCH_B26, 0x100000, 0x100034, 0)
            .expect("B26 patch"),
        0x57ff_cfff
    );
}

#[test]
fn elf64_loongarch_relocatable_branch_relocations_patch_loaded_image() {
    let binary = reloc_fixture("loongarch64_reloc_arches.o");
    let first_branch = binary
        .view_bytes(0x100040, 4)
        .expect("recursive_fib first branch bytes");
    let loop_branch = binary
        .view_bytes(0x100064, 4)
        .expect("recursive_fib loop branch bytes");
    // B16: offs16 in bits 25:10, in words.
    assert_eq!(
        first_branch,
        [0xd8, 0x2a, 0x00, 0x60],
        "R_LARCH_B16 should retarget the base-case branch to 0x100068"
    );
    assert_eq!(
        loop_branch,
        [0xd8, 0xee, 0xff, 0x67],
        "R_LARCH_B16 should retarget the loop branch to 0x100050"
    );
}

#[test]
fn elf32_loongarch_relocatable_branch_relocations_patch_loaded_image() {
    let binary = reloc_fixture("loongarch32_reloc_arches.o");
    assert_eq!(function_address(&binary, "recursive_fib"), 0x100020);
    let recursive_call = binary
        .view_bytes(0x100054, 4)
        .expect("recursive_fib call bytes");
    assert_eq!(
        recursive_call,
        [0xff, 0xcf, 0xff, 0x57],
        "R_LARCH_B26 should retarget recursive_fib BL to 0x100020"
    );
}

#[test]
fn elf64_ppc_be_relocatable_opd_symbols_resolve_to_text_addresses() {
    let binary = reloc_fixture("ppc64_be_reloc_arches.o");
    // Each `.opd` descriptor holds 0 plus an addend into `.text`, so only
    // an applied R_PPC64_ADDR64 puts these where their code is.
    assert_eq!(
        function_address(&binary, "recursive_fib"),
        0x100018,
        "ELFv1 .opd function descriptor must resolve to relocated .text entry"
    );
    assert_eq!(function_address(&binary, "dispatch"), 0x10010c);
    assert_eq!(
        binary.view_bytes(0x100018, 4).expect("recursive_fib bytes"),
        [0x7c, 0x08, 0x02, 0xa6],
        "recursive_fib starts with mflr r0"
    );
}

#[test]
fn elf64_x86_64_relocatable_jump_table_patch_loaded_image() {
    let binary = reloc_fixture("x64_reloc_arches.o");
    let rodata = binary
        .sections
        .iter()
        .find(|section| section.name == ".rodata")
        .expect(".rodata section")
        .virtual_address;
    let dispatch = function_address(&binary, "dispatch");
    assert_eq!(dispatch, 0x100090);
    // `.rela.rodata`: five R_X86_64_64 against `.text` + the case offsets.
    for (slot, text_offset) in [0x9e_u64, 0xe8, 0xbe, 0xce, 0xae].into_iter().enumerate() {
        let entry = binary
            .view_bytes(rodata + 8 * slot as u64, 8)
            .expect("jump table entry");
        let target = u64::from_le_bytes(entry.try_into().expect("8 bytes"));
        assert_eq!(target, 0x100000 + text_offset, "jump table slot {slot}");
        assert!(
            (dispatch..dispatch + 113).contains(&target),
            "slot {slot} must land inside dispatch, got 0x{target:x}"
        );
    }
}

/// A call to a symbol the object does not define used to keep its zero
/// displacement, which x86 SLEIGH decodes as a branch to the next
/// instruction rather than a call. It now lands on the symbol's external
/// slot, the address its import entry carries.
#[test]
fn elf64_x86_64_relocatable_calls_to_undefined_symbols_reach_their_external_slot() {
    let binary = reloc_fixture("x64_reloc_object.o");
    let import = binary
        .functions
        .iter()
        .find(|function| function.is_import && function.name == "external_sink")
        .expect("external_sink import");
    let text_end = binary
        .sections
        .iter()
        .filter(|section| section.virtual_address != 0)
        .map(|section| section.virtual_address + section.virtual_size)
        .max()
        .expect("allocated sections");
    assert!(
        import.address >= text_end && import.address < text_end + 0x2000,
        "slot 0x{:x} follows the image (ends 0x{text_end:x})",
        import.address
    );
    let (&site, _) = binary
        .inner()
        .relocation_symbols
        .iter()
        .find(|(_, name)| name.as_str() == "external_sink")
        .expect("relocation against external_sink");
    let displacement = binary.view_bytes(site, 4).expect("rel32 bytes");
    let displacement = i32::from_le_bytes(displacement.try_into().expect("4 bytes"));
    let target = (site + 4).wrapping_add_signed(i64::from(displacement));
    assert_eq!(target, import.address, "rel32 at 0x{site:x}");
}

/// `function_alias.c`: four FUNC symbols at one address. The function
/// keeps the name it always got (the first in the table, a local); the
/// other three used to be dropped and are now loader symbols, each with
/// its own binding.
#[test]
fn elf_function_aliases_are_kept_as_loader_symbols() {
    let binary = reloc_fixture("x64_function_alias.o");
    let functions: Vec<_> = binary
        .functions
        .iter()
        .filter(|f| !f.is_import && f.address == 0x100000)
        .collect();
    assert_eq!(functions.len(), 1, "{functions:?}");
    assert_eq!(functions[0].name, "alias_local");
    let mut aliases: Vec<(&str, LoaderSymbolKind)> = binary
        .loader_symbols
        .iter()
        .filter(|s| s.address == 0x100000)
        .map(|s| (s.name.as_str(), s.kind))
        .collect();
    aliases.sort();
    let exported = LoaderSymbolKind::FunctionAlias { exported: true };
    assert_eq!(
        aliases,
        [
            ("alias_hidden", exported),
            ("alias_target", exported),
            ("alias_weak", exported)
        ]
    );
}

#[test]
fn test_parse_elf_relro_and_symbol_versions() {
    let mut data = vec![0u8; 4096];

    // 1. ELF Identification
    data[0..4].copy_from_slice(&[0x7f, 0x45, 0x4c, 0x46]); // \x7fELF
    data[4] = 2; // Class 64-bit
    data[5] = 1; // Little Endian
    data[6] = 1; // Version 1

    // 2. ELF Header
    // e_type = ET_EXEC (2)
    data[16..18].copy_from_slice(&2u16.to_le_bytes());
    // e_machine = EM_X86_64 (62)
    data[18..20].copy_from_slice(&62u16.to_le_bytes());
    // e_version = 1
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    // e_entry = 0x1000
    data[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
    // e_phoff = 64
    data[32..40].copy_from_slice(&64u64.to_le_bytes());
    // e_shoff = 176 (64 + 2 * 56)
    data[40..48].copy_from_slice(&176u64.to_le_bytes());
    // e_ehsize = 64
    data[52..54].copy_from_slice(&64u16.to_le_bytes());
    // e_phentsize = 56
    data[54..56].copy_from_slice(&56u16.to_le_bytes());
    // e_phnum = 2
    data[56..58].copy_from_slice(&2u16.to_le_bytes());
    // e_shentsize = 64
    data[58..60].copy_from_slice(&64u16.to_le_bytes());
    // e_shnum = 7
    data[60..62].copy_from_slice(&7u16.to_le_bytes());
    // e_shstrndx = 6
    data[62..64].copy_from_slice(&6u16.to_le_bytes());

    // 3. Program Headers (at 64, size 56)
    // Program Header 0 (PT_LOAD)
    // p_type = 1
    data[64..68].copy_from_slice(&1u32.to_le_bytes());
    // p_flags = PF_R | PF_X (5)
    data[68..72].copy_from_slice(&5u32.to_le_bytes());
    // p_offset = 0
    data[72..80].copy_from_slice(&0u64.to_le_bytes());
    // p_vaddr = 0x1000
    data[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
    // p_filesz = 1024
    data[96..104].copy_from_slice(&1024u64.to_le_bytes());
    // p_memsz = 1024
    data[104..112].copy_from_slice(&1024u64.to_le_bytes());

    // Program Header 1 (PT_GNU_RELRO)
    // p_type = 0x6474e552
    data[120..124].copy_from_slice(&0x6474e552u32.to_le_bytes());
    // p_flags = 4 (R)
    data[124..128].copy_from_slice(&4u32.to_le_bytes());
    // p_offset = 0x300
    data[128..136].copy_from_slice(&0x300u64.to_le_bytes());
    // p_vaddr = 0x2000
    data[136..144].copy_from_slice(&0x2000u64.to_le_bytes());
    // p_filesz = 0x100
    data[152..160].copy_from_slice(&0x100u64.to_le_bytes());
    // p_memsz = 0x100
    data[160..168].copy_from_slice(&0x100u64.to_le_bytes());

    // 4. Section Headers (at 176, size 64 each)
    // Section 0 (NULL) - stays all 0s

    // Section 1 (.data.rel.ro) - at 240
    // sh_name = 1 (offset into shstrtab)
    data[240..244].copy_from_slice(&1u32.to_le_bytes());
    // sh_type = 1 (SHT_PROGBITS)
    data[244..248].copy_from_slice(&1u32.to_le_bytes());
    // sh_flags = SHF_WRITE | SHF_ALLOC (3)
    data[248..256].copy_from_slice(&3u64.to_le_bytes());
    // sh_addr = 0x2000
    data[256..264].copy_from_slice(&0x2000u64.to_le_bytes());
    // sh_offset = 0x300
    data[264..272].copy_from_slice(&0x300u64.to_le_bytes());
    // sh_size = 0x100
    data[272..280].copy_from_slice(&0x100u64.to_le_bytes());

    // Section 2 (.dynsym) - at 304
    // sh_name = 14
    data[304..308].copy_from_slice(&14u32.to_le_bytes());
    // sh_type = 11 (SHT_DYNSYM)
    data[308..312].copy_from_slice(&11u32.to_le_bytes());
    // sh_flags = SHF_ALLOC (2)
    data[312..320].copy_from_slice(&2u64.to_le_bytes());
    // sh_addr = 0x2100
    data[320..328].copy_from_slice(&0x2100u64.to_le_bytes());
    // sh_offset = 0x400
    data[328..336].copy_from_slice(&0x400u64.to_le_bytes());
    // sh_size = 48 (2 entries of 24 bytes)
    data[336..344].copy_from_slice(&48u64.to_le_bytes());
    // sh_link = 3 (link to .dynstr)
    data[344..348].copy_from_slice(&3u32.to_le_bytes());
    // sh_entsize = 24
    data[360..368].copy_from_slice(&24u64.to_le_bytes());

    // Section 3 (.dynstr) - at 368
    // sh_name = 23
    data[368..372].copy_from_slice(&23u32.to_le_bytes());
    // sh_type = 3 (SHT_STRTAB)
    data[372..376].copy_from_slice(&3u32.to_le_bytes());
    // sh_flags = SHF_ALLOC (2)
    data[376..384].copy_from_slice(&2u64.to_le_bytes());
    // sh_addr = 0x2200
    data[384..392].copy_from_slice(&0x2200u64.to_le_bytes());
    // sh_offset = 0x500
    data[392..400].copy_from_slice(&0x500u64.to_le_bytes());
    // sh_size = 100
    data[400..408].copy_from_slice(&100u64.to_le_bytes());

    // Section 4 (.gnu.version) - at 432
    // sh_name = 31
    data[432..436].copy_from_slice(&31u32.to_le_bytes());
    // sh_type = 0x6fffffff (SHT_GNU_versym)
    data[436..440].copy_from_slice(&0x6fffffffu32.to_le_bytes());
    // sh_flags = SHF_ALLOC (2)
    data[440..448].copy_from_slice(&2u64.to_le_bytes());
    // sh_addr = 0x2300
    data[448..456].copy_from_slice(&0x2300u64.to_le_bytes());
    // sh_offset = 0x600
    data[456..464].copy_from_slice(&0x600u64.to_le_bytes());
    // sh_size = 4 (2 entries of 2 bytes)
    data[464..472].copy_from_slice(&4u64.to_le_bytes());
    // sh_link = 2 (link to .dynsym)
    data[472..476].copy_from_slice(&2u32.to_le_bytes());

    // Section 5 (.gnu.version_d) - at 496
    // sh_name = 45
    data[496..500].copy_from_slice(&45u32.to_le_bytes());
    // sh_type = 0x6ffffffd (SHT_GNU_verdef)
    data[500..504].copy_from_slice(&0x6ffffffdu32.to_le_bytes());
    // sh_flags = SHF_ALLOC (2)
    data[504..512].copy_from_slice(&2u64.to_le_bytes());
    // sh_addr = 0x2400
    data[512..520].copy_from_slice(&0x2400u64.to_le_bytes());
    // sh_offset = 0x700
    data[520..528].copy_from_slice(&0x700u64.to_le_bytes());
    // sh_size = 32
    data[528..536].copy_from_slice(&32u64.to_le_bytes());
    // sh_link = 3 (link to .dynstr)
    data[536..540].copy_from_slice(&3u32.to_le_bytes());

    // Section 6 (.shstrtab) - at 560
    // sh_name = 60
    data[560..564].copy_from_slice(&60u32.to_le_bytes());
    // sh_type = 3 (SHT_STRTAB)
    data[564..568].copy_from_slice(&3u32.to_le_bytes());
    // sh_offset = 0x800
    data[584..592].copy_from_slice(&0x800u64.to_le_bytes());
    // sh_size = 100
    data[592..600].copy_from_slice(&100u64.to_le_bytes());

    // 5. Dynsym content (at 0x400)
    // Entry 0: all zeroes
    // Entry 1: symbol name = 0, address = 0x2020 (st_value is at offset 8, size 8)
    data[0x400 + 24 + 8..0x400 + 24 + 16].copy_from_slice(&0x2020u64.to_le_bytes());
    // shndx = 1 (offset 6, 2 bytes)
    data[0x400 + 24 + 6..0x400 + 24 + 8].copy_from_slice(&1u16.to_le_bytes());

    // 6. Dynstr content (at 0x500)
    // Strtab index 0 starts with name: "GLIBC_2.2.5\0"
    data[0x500..0x50c].copy_from_slice(b"GLIBC_2.2.5\0");

    // 7. Versym content (at 0x600)
    // Entry 0: 0
    // Entry 1: 2
    data[0x600..0x602].copy_from_slice(&0u16.to_le_bytes());
    data[0x602..0x604].copy_from_slice(&2u16.to_le_bytes());

    // 8. Verdef content (at 0x700)
    // vd_version = 1
    data[0x700..0x702].copy_from_slice(&1u16.to_le_bytes());
    // vd_ndx = 2
    data[0x704..0x706].copy_from_slice(&2u16.to_le_bytes());
    // vd_cnt = 1
    data[0x706..0x708].copy_from_slice(&1u16.to_le_bytes());
    // vd_aux = 20
    data[0x70C..0x710].copy_from_slice(&20u32.to_le_bytes());
    // Aux structure (at 0x714): vda_name = 0
    data[0x714..0x718].copy_from_slice(&0u32.to_le_bytes());

    // 9. Shstrtab content (at 0x800)
    // Section names
    let shstr_data = b"\0.data.rel.ro\0.dynsym\0.dynstr\0.gnu.version\0.gnu.version_d\0.shstrtab\0";
    data[0x800..0x800 + shstr_data.len()].copy_from_slice(shstr_data);

    let result = ElfLoader::parse(DataBuffer::Heap(data), "synthetic_elf".to_string());
    assert!(result.is_ok());
    let bin = result.expect("synthetic elf should parse");

    // Verify PT_GNU_RELRO marked writable = false
    let relro_sec = bin
        .sections
        .iter()
        .find(|s| s.name == ".data.rel.ro")
        .expect("find .data.rel.ro");
    assert_eq!(
        relro_sec.is_writable, false,
        ".data.rel.ro should be marked read-only by RELRO"
    );

    // Verify GNU Version parsed
    let ver = bin
        .symbol_versions
        .get(&0x2020)
        .expect("should find version for address 0x2020");
    assert_eq!(ver, "GLIBC_2.2.5");
}

#[test]
fn dynamic_elf_populates_iat_symbols_from_got_plt() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_puts.elf");
    assert!(
        path.is_file(),
        "missing fixture {} (rebuild with zig if needed)",
        path.display()
    );
    let bin = LoadedBinary::from_file(&path).expect("load dynamic ELF");
    assert!(
        !bin.inner().iat_symbols.is_empty(),
        "expected JUMP_SLOT/GLOB_DAT iat_symbols, got empty"
    );
    let names: Vec<_> = bin.inner().iat_symbols.values().cloned().collect();
    assert!(
        names.iter().any(|n| n == "puts" || n.starts_with("puts")),
        "expected puts in iat_symbols, got {names:?}"
    );
    // Addresses must look like guest VAs (not zero).
    assert!(
        bin.inner().iat_symbols.keys().all(|&a| a > 0x1000),
        "iat keys look invalid: {:?}",
        bin.inner().iat_symbols.keys().collect::<Vec<_>>()
    );
}

/// Regression test for a real sample-set finding: a `call`/`jmp` to a
/// dynamically-imported function always lands on its `.plt`/`.plt.sec`
/// stub address, never on the synthetic address the dynsym-derived
/// `FunctionInfo` entries above use -- so without PLT stub resolution,
/// `binary.function_at(<the address a real call instruction targets>)`
/// can never find the import, and every PLT-indirected call falls back
/// to a generic `sub_<addr>` name regardless of how good FID/symbol
/// matching is elsewhere. Confirmed on bin_000.elf from the benchmark
/// sample-set: `select`/`read`/`close`/`pause` (106 dynamic imports
/// total) all called through `.plt.sec`, none resolved to a name.
#[test]
fn dynamic_elf_resolves_plt_stub_to_import_name_at_its_real_address() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_puts.elf");
    assert!(
        path.is_file(),
        "missing fixture {} (rebuild with zig if needed)",
        path.display()
    );
    let bin = LoadedBinary::from_file(&path).expect("load dynamic ELF");
    let plt_puts =
        bin.inner().functions.iter().find(|f| {
            f.is_import && f.name.starts_with("puts") && f.address < ELF_EXTERNAL_IMAGE_BASE
        });
    let Some(plt_puts) = plt_puts else {
        panic!(
            "expected a PLT-stub-address FunctionInfo for puts (real address, not the \
             synthetic dynsym-entry address), got imports: {:?}",
            bin.inner()
                .functions
                .iter()
                .filter(|f| f.is_import)
                .map(|f| (f.name.clone(), f.address))
                .collect::<Vec<_>>()
        );
    };
    assert!(
        plt_puts.is_thunk_like,
        "PLT stub entry should be marked thunk-like"
    );
    assert!(
        plt_puts.address > 0x1000,
        "PLT stub address should be a real guest VA"
    );
}

/// `fixtures/arm_dyn_plt.c`: an ARM image's GOT slots carry
/// `R_ARM_JUMP_SLOT` (22), not x86's 7. Read with x86's numbers the image
/// had no import slot at all, so nothing downstream could name a PLT call.
#[test]
fn arm_jump_slot_relocations_are_import_slots() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/arm_dyn_plt_arm.elf");
    let bin = LoadedBinary::from_file(&path).expect("load ARM dynamic ELF");
    // `llvm-objdump -R`: the slot each JUMP_SLOT relocation patches.
    let expected = [
        (0x200c, "strcpy"),
        (0x2010, "puts"),
        (0x2018, "system"),
        (0x201c, "__stack_chk_fail"),
        (0x2028, "strlen"),
    ];
    for (slot, name) in expected {
        assert_eq!(
            bin.inner().iat_symbols.get(&slot).map(String::as_str),
            Some(name),
            "slot {slot:#x}: {:?}",
            bin.inner().iat_symbols
        );
    }
}

/// `fixtures/s390x_dyn_plt.elf` (`readelf -r`: `R_390_JMP_SLOT` slots at
/// 0x1002840/48/50): the s390 import slot types are 10 and 11, so every
/// PLT stub the s390x decoder finds can be named, and a call through it
/// resolves to the import instead of a generic `sub_<addr>`.
#[test]
fn s390x_jump_slot_relocations_name_plt_stubs() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/s390x_dyn_plt.elf");
    let bin = LoadedBinary::from_file(&path).expect("load s390x dynamic ELF");
    for (slot, name) in [(0x1002848, "puts"), (0x1002850, "system")] {
        let named = bin.inner().iat_symbols.get(&slot).map(String::as_str);
        assert!(
            named.is_some_and(|n| n.starts_with(name)),
            "slot {slot:#x}: {named:?} in {:?}",
            bin.inner().iat_symbols
        );
    }
    for name in ["puts", "system"] {
        let stub = bin
            .inner()
            .functions
            .iter()
            .find(|f| {
                f.is_import
                    && f.name.starts_with(name)
                    && f.origin.as_deref() == Some("elf-plt-stub")
            })
            .unwrap_or_else(|| panic!("no PLT stub named {name}"));
        // `.plt` is 0x1001670..0x16f0; PLT0 is the resolver, not an import.
        assert!((0x1001670..0x10016f0).contains(&stub.address), "{stub:?}");
    }
}

/// An ARM BE8 image stores its data big-endian but its instructions
/// little-endian, so its `.plt` must be decoded little-endian even though
/// `EI_DATA` says big-endian.
#[test]
fn arm_be8_plt_stubs_are_decoded_in_instruction_byte_order() {
    let code: Vec<u8> = [0xe28f_c600u32, 0xe28c_ca01, 0xe28c_ca02, 0xe53c_f010]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let plt = SectionInfo {
        name: ".plt".to_string(),
        virtual_address: 0x4000,
        virtual_size: code.len() as u64,
        file_offset: 0,
        file_size: code.len() as u64,
        is_executable: true,
        is_readable: true,
        is_writable: false,
    };
    let slots = HashMap::from([(0x6ff8u64, "puts".to_string())]);
    let stubs = |e_flags: u32| {
        resolve_elf_plt_stub_imports(
            &code,
            std::slice::from_ref(&plt),
            EM_ARM,
            plt_instruction_endian(EM_ARM, e_flags, Endian::Big),
            &slots,
        )
    };
    let be8 = stubs(EF_ARM_BE8);
    assert_eq!(be8.len(), 1, "{be8:?}");
    assert_eq!((be8[0].name.as_str(), be8[0].address), ("puts", 0x4000));
    // Plain big-endian ARM (BE32) reads the same bytes big-endian: no stub.
    assert!(stubs(0).is_empty());
}

/// Relocation type numbers belong to their machine: x86's `JUMP_SLOT` (7)
/// is RISC-V's `TLS_DTPMOD64`, and ARM's `JUMP_SLOT` (22) means nothing
/// to x86.
#[test]
fn import_slot_relocation_types_are_read_per_machine() {
    assert!(is_elf_import_reloc_type(EM_X86_64, R_X86_64_JUMP_SLOT));
    assert!(is_elf_import_reloc_type(EM_386, R_386_JMP_SLOT));
    assert!(is_elf_import_reloc_type(EM_ARM, R_ARM_JUMP_SLOT));
    assert!(is_elf_import_reloc_type(EM_ARM, R_ARM_GLOB_DAT));
    assert!(is_elf_import_reloc_type(EM_AARCH64, R_AARCH64_JUMP_SLOT));
    assert!(is_elf_import_reloc_type(EM_RISCV, R_RISCV_JUMP_SLOT));
    assert!(!is_elf_import_reloc_type(EM_RISCV, 7));
    assert!(!is_elf_import_reloc_type(EM_ARM, 7));
    assert!(!is_elf_import_reloc_type(EM_X86_64, R_ARM_JUMP_SLOT));
    assert!(!is_elf_import_reloc_type(0xffff, R_X86_64_JUMP_SLOT));
    // `elf.h`: these two machines' slots; each is its own machine's number.
    assert!(is_elf_import_reloc_type(EM_S390, R_390_JMP_SLOT));
    assert!(is_elf_import_reloc_type(EM_S390, R_390_GLOB_DAT));
    assert!(is_elf_import_reloc_type(EM_MIPS, R_MIPS_JUMP_SLOT));
    assert!(is_elf_import_reloc_type(EM_MIPS, R_MIPS_GLOB_DAT));
    assert!(!is_elf_import_reloc_type(EM_S390, R_MIPS_JUMP_SLOT));
    assert!(!is_elf_import_reloc_type(EM_MIPS, R_390_JMP_SLOT));
}

/// `fixtures/self_plt.c`: the library calls its own export through the
/// PLT. That stub is a thunk to the definition; the stub for the symbol
/// it really imports stays an import.
#[test]
fn plt_stub_for_a_symbol_the_object_defines_is_a_thunk_not_an_import() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_self_plt.so");
    let bin = LoadedBinary::from_file(&path).expect("load shared object");
    let stub = |name: &str| {
        bin.inner()
            .functions
            .iter()
            .find(|f| f.origin.as_deref() == Some("elf-plt-stub") && f.name == name)
            .unwrap_or_else(|| panic!("no PLT stub for {name}"))
            .clone()
    };
    let definition = bin
        .inner()
        .functions
        .iter()
        .find(|f| f.name == "self_plt_callee" && f.origin.as_deref() == Some("elf-dynsym"))
        .expect("the exported definition")
        .address;

    let own = stub("self_plt_callee");
    assert!(!own.is_import, "{own:?}");
    assert_eq!(own.kind.as_deref(), Some("plt_thunk"));
    assert_eq!(own.thunk_target, Some(definition));
    assert_ne!(own.address, definition);

    let external = stub("external_helper");
    assert!(external.is_import);
    assert_eq!(external.kind.as_deref(), Some("import_thunk"));
    assert_eq!(external.thunk_target, None);

    let imports: Vec<_> = crate::loader::function_view::canonical_imports_sorted(&bin)
        .into_iter()
        .map(|f| f.name.as_str())
        .collect();
    assert!(!imports.contains(&"self_plt_callee"), "{imports:?}");
    assert!(imports.contains(&"external_helper"), "{imports:?}");
}

#[test]
fn elf64_extended_numbering_shnum_zero_and_shstrndx_xindex() {
    let mut data = vec![0u8; 1024];
    // 1. Identification
    data[0..4].copy_from_slice(b"\x7fELF");
    data[4] = 2; // 64-bit
    data[5] = 1; // Little-endian
    data[6] = 1; // Version
    data[7] = 0; // System V ABI

    // 2. ELF Header
    data[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    data[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    data[20..24].copy_from_slice(&1u32.to_le_bytes()); // Version 1
    data[24..32].copy_from_slice(&0x401000u64.to_le_bytes()); // entry
    data[32..40].copy_from_slice(&0u64.to_le_bytes()); // phoff
    data[40..48].copy_from_slice(&64u64.to_le_bytes()); // shoff = 64
    data[48..52].copy_from_slice(&0u32.to_le_bytes()); // flags
    data[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
    data[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
    data[56..58].copy_from_slice(&0u16.to_le_bytes()); // phnum
    data[58..60].copy_from_slice(&64u16.to_le_bytes()); // shentsize = 64
    data[60..62].copy_from_slice(&0u16.to_le_bytes()); // e_shnum = 0 (extended numbering!)
    data[62..64].copy_from_slice(&SHN_XINDEX.to_le_bytes()); // e_shstrndx = 0xffff (extended numbering!)

    // Section 0 (NULL) at offset 64:
    // sh_size = 3 (real section count), sh_link = 2 (real shstrndx)
    data[64 + 32..64 + 40].copy_from_slice(&3u64.to_le_bytes()); // sh_size
    data[64 + 40..64 + 44].copy_from_slice(&2u32.to_le_bytes()); // sh_link

    // Section 1 (.text) at offset 128:
    data[128..132].copy_from_slice(&1u32.to_le_bytes()); // sh_name = 1
    data[132..136].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
    data[136..144].copy_from_slice(&(SHF_ALLOC | SHF_EXECINSTR).to_le_bytes()); // flags
    data[144..152].copy_from_slice(&0x401000u64.to_le_bytes()); // sh_addr
    data[152..160].copy_from_slice(&0x200u64.to_le_bytes()); // sh_offset
    data[160..168].copy_from_slice(&0x100u64.to_le_bytes()); // sh_size

    // Section 2 (.shstrtab) at offset 192:
    data[192..196].copy_from_slice(&7u32.to_le_bytes()); // sh_name = 7
    data[196..200].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
    data[192 + 24..192 + 32].copy_from_slice(&0x300u64.to_le_bytes()); // sh_offset = 0x300
    data[192 + 32..192 + 40].copy_from_slice(&32u64.to_le_bytes()); // sh_size = 32

    // String table at 0x300: "\0.text\0.shstrtab\0" (17 bytes)
    data[0x300..0x311].copy_from_slice(b"\0.text\0.shstrtab\0");

    let binary = ElfLoader::parse(DataBuffer::Heap(data), "test_ext_shnum".to_string())
        .expect("parse ELF with extended section numbering");
    assert_eq!(binary.sections.len(), 3);
    let text_sec = binary
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .expect("found .text section");
    assert_eq!(text_sec.virtual_address, 0x401000);
    assert!(text_sec.is_executable);
    assert!(binary.sections.iter().any(|s| s.name == ".shstrtab"));
}

#[test]
fn elf64_extended_numbering_bounds_corrupt_section_count_by_file_size() {
    let mut data = vec![0u8; 1024];
    data[0..4].copy_from_slice(b"\x7fELF");
    data[4] = 2; // 64-bit
    data[5] = 1; // Little-endian
    data[6] = 1;
    data[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    data[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[40..48].copy_from_slice(&64u64.to_le_bytes()); // shoff = 64
    data[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
    data[58..60].copy_from_slice(&64u16.to_le_bytes()); // shentsize
    data[60..62].copy_from_slice(&0u16.to_le_bytes()); // e_shnum = 0 -> read sh0.sh_size
    // sh0.sh_size claims 2^40 section headers in a 1 KiB file.
    data[64 + 32..64 + 40].copy_from_slice(&(1u64 << 40).to_le_bytes());

    let reader = ByteReader::new(&data, Endian::Little);
    let header = Elf64Header::parse(&data, &reader).expect("ELF64 header");
    let ext = resolve_extended_numbers_64(&data, &header, Endian::Little);
    assert_eq!(ext.shnum, (1024 - 64) / 64);
}

#[test]
fn elf64_extended_numbering_pn_xnum() {
    let mut data = vec![0u8; 1024];
    // 1. Identification
    data[0..4].copy_from_slice(b"\x7fELF");
    data[4] = 2; // 64-bit
    data[5] = 1; // Little-endian
    data[6] = 1; // Version
    data[7] = 0; // System V ABI

    // 2. ELF Header
    data[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    data[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    data[20..24].copy_from_slice(&1u32.to_le_bytes()); // Version 1
    data[24..32].copy_from_slice(&0x400000u64.to_le_bytes()); // entry
    data[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff = 64
    data[40..48].copy_from_slice(&120u64.to_le_bytes()); // shoff = 120 (64 + 56)
    data[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
    data[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize = 56
    data[56..58].copy_from_slice(&PN_XNUM.to_le_bytes()); // e_phnum = 0xffff (PN_XNUM!)
    data[58..60].copy_from_slice(&64u16.to_le_bytes()); // shentsize = 64
    data[60..62].copy_from_slice(&1u16.to_le_bytes()); // e_shnum = 1
    data[62..64].copy_from_slice(&0u16.to_le_bytes()); // e_shstrndx = 0

    // Program Header 0 at offset 64: PT_LOAD
    data[64..68].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
    data[68..72].copy_from_slice(&5u32.to_le_bytes()); // p_flags = R + X
    data[72..80].copy_from_slice(&0u64.to_le_bytes()); // p_offset = 0
    data[80..88].copy_from_slice(&0x400000u64.to_le_bytes()); // p_vaddr
    data[96..104].copy_from_slice(&0x1000u64.to_le_bytes()); // p_filesz
    data[104..112].copy_from_slice(&0x1000u64.to_le_bytes()); // p_memsz

    // Section Header 0 at offset 120:
    // sh_info = 1 (real phnum = 1!)
    data[120 + 44..120 + 48].copy_from_slice(&1u32.to_le_bytes()); // sh_info

    let segments = ElfLoader::load_segments(&data).expect("load segments with PN_XNUM");
    assert_eq!(segments.len(), 1);
    assert_eq!(segments[0].virtual_address, 0x400000);
    assert_eq!(segments[0].memory_size, 0x1000);

    let binary = ElfLoader::parse(DataBuffer::Heap(data), "test_ext_phnum".to_string())
        .expect("parse ELF with PN_XNUM");
    assert_eq!(binary.image_base, 0x400000);
}

#[test]
fn elf64_stripped_binary_synthesizes_sections_from_pt_load() {
    let mut data = vec![0u8; 4096];
    // 1. Identification
    data[0..4].copy_from_slice(b"\x7fELF");
    data[4] = 2; // 64-bit
    data[5] = 1; // Little-endian
    data[6] = 1; // Version
    data[7] = 0; // System V ABI

    // 2. ELF Header
    data[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    data[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    data[20..24].copy_from_slice(&1u32.to_le_bytes()); // Version 1
    data[24..32].copy_from_slice(&0x401000u64.to_le_bytes()); // entry
    data[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff = 64
    data[40..48].copy_from_slice(&0u64.to_le_bytes()); // shoff = 0 (stripped! no section headers)
    data[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
    data[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize = 56
    data[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum = 2
    data[58..60].copy_from_slice(&0u16.to_le_bytes()); // shentsize = 0
    data[60..62].copy_from_slice(&0u16.to_le_bytes()); // shnum = 0
    data[62..64].copy_from_slice(&0u16.to_le_bytes()); // shstrndx = 0

    // Program Header 0 (PT_LOAD R+X) at offset 64:
    data[64..68].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
    data[68..72].copy_from_slice(&5u32.to_le_bytes()); // p_flags = PF_R | PF_X (5)
    data[72..80].copy_from_slice(&0u64.to_le_bytes()); // p_offset = 0
    data[80..88].copy_from_slice(&0x400000u64.to_le_bytes()); // p_vaddr
    data[96..104].copy_from_slice(&0x1000u64.to_le_bytes()); // p_filesz
    data[104..112].copy_from_slice(&0x1000u64.to_le_bytes()); // p_memsz

    // Program Header 1 (PT_LOAD R+W) at offset 120 (64 + 56):
    data[120..124].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
    data[124..128].copy_from_slice(&6u32.to_le_bytes()); // p_flags = PF_R | PF_W (6)
    data[128..136].copy_from_slice(&0x1000u64.to_le_bytes()); // p_offset
    data[136..144].copy_from_slice(&0x402000u64.to_le_bytes()); // p_vaddr
    data[152..160].copy_from_slice(&0x500u64.to_le_bytes()); // p_filesz
    data[160..168].copy_from_slice(&0x800u64.to_le_bytes()); // p_memsz

    let binary = ElfLoader::parse(DataBuffer::Heap(data), "test_stripped".to_string())
        .expect("parse stripped ELF");
    assert_eq!(binary.sections.len(), 2);
    assert_eq!(binary.sections[0].name, "PT_LOAD_0");
    assert_eq!(binary.sections[0].virtual_address, 0x400000);
    assert_eq!(binary.sections[0].virtual_size, 0x1000);
    assert!(binary.sections[0].is_readable);
    assert!(binary.sections[0].is_executable);
    assert!(!binary.sections[0].is_writable);

    assert_eq!(binary.sections[1].name, "PT_LOAD_1");
    assert_eq!(binary.sections[1].virtual_address, 0x402000);
    assert_eq!(binary.sections[1].virtual_size, 0x800);
    assert!(binary.sections[1].is_readable);
    assert!(!binary.sections[1].is_executable);
    assert!(binary.sections[1].is_writable);

    assert_eq!(binary.image_base, 0x400000);
    assert_eq!(binary.entry_point, 0x401000);
}

#[test]
fn parse_relocation_symbols_preserves_va_on_non_relocatable_and_adds_base_on_relocatable() {
    let mut data = vec![0u8; 512];
    // Strtab at 0x80: "\0_ZTV3Foo\0puts\0"
    let strtab = b"\0_ZTV3Foo\0puts\0";
    data[0x80..0x80 + strtab.len()].copy_from_slice(strtab);

    // 64-bit symtab at 0x100 (2 entries * 24 bytes):
    // sym 1: st_name = 1 ("_ZTV3Foo")
    data[0x100 + 24..0x100 + 28].copy_from_slice(&1u32.to_le_bytes());
    // 64-bit rela at 0x160 (1 entry * 24 bytes):
    // r_offset = 0x404018, r_info = (1 << 32) | 7
    data[0x160..0x168].copy_from_slice(&0x404018u64.to_le_bytes());
    data[0x168..0x170].copy_from_slice(&((1u64 << 32) | 7).to_le_bytes());

    let shdrs_64 = vec![
        Elf64Shdr {
            sh_name: 0,
            sh_type: 0,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: 0,
            sh_size: 0,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 0,
            sh_entsize: 0,
        },
        // Section 1: .got.plt at 0x404000
        Elf64Shdr {
            sh_name: 0,
            sh_type: 1,
            sh_flags: SHF_ALLOC | SHF_WRITE,
            sh_addr: 0x404000,
            sh_offset: 0x20,
            sh_size: 0x40,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 8,
            sh_entsize: 0,
        },
        // Section 2: .dynsym
        Elf64Shdr {
            sh_name: 0,
            sh_type: SHT_DYNSYM,
            sh_flags: SHF_ALLOC,
            sh_addr: 0,
            sh_offset: 0x100,
            sh_size: 48,
            sh_link: 3,
            sh_info: 0,
            sh_addralign: 8,
            sh_entsize: 24,
        },
        // Section 3: .dynstr
        Elf64Shdr {
            sh_name: 0,
            sh_type: 3,
            sh_flags: SHF_ALLOC,
            sh_addr: 0,
            sh_offset: 0x80,
            sh_size: strtab.len() as u64,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 1,
            sh_entsize: 0,
        },
        // Section 4: .rela.plt (sh_info = 1 -> .got.plt at 0x404000)
        Elf64Shdr {
            sh_name: 0,
            sh_type: SHT_RELA,
            sh_flags: SHF_ALLOC,
            sh_addr: 0,
            sh_offset: 0x160,
            sh_size: 24,
            sh_link: 2,
            sh_info: 1,
            sh_addralign: 8,
            sh_entsize: 24,
        },
    ];
    let section_addrs_64 = vec![0, 0x404000, 0, 0, 0];

    // Non-relocatable (ET_EXEC / ET_DYN): r_offset (0x404018) is already VA, must NOT double to 0x808018
    let mut out_exec = HashMap::new();
    parse_relocation_symbols_64(
        &data,
        &shdrs_64,
        &section_addrs_64,
        false,
        &mut out_exec,
        Endian::Little,
    );
    assert_eq!(out_exec.get(&0x404018), Some(&"_ZTV3Foo".to_string()));
    assert!(!out_exec.contains_key(&0x808018));

    // Relocatable (ET_REL): section_base (0x404000) + r_offset (0x404018) = 0x808018
    let mut out_rel = HashMap::new();
    parse_relocation_symbols_64(
        &data,
        &shdrs_64,
        &section_addrs_64,
        true,
        &mut out_rel,
        Endian::Little,
    );
    assert_eq!(out_rel.get(&0x808018), Some(&"_ZTV3Foo".to_string()));

    // 32-bit symtab at 0x190 (2 entries * 16 bytes):
    // sym 1: st_name = 10 ("puts")
    data[0x190 + 16..0x190 + 20].copy_from_slice(&10u32.to_le_bytes());
    // 32-bit rel at 0x1c0 (1 entry * 8 bytes):
    // r_offset = 0x0804a010, r_info = (1 << 8) | 7
    data[0x1c0..0x1c4].copy_from_slice(&0x0804_a010u32.to_le_bytes());
    data[0x1c4..0x1c8].copy_from_slice(&((1u32 << 8) | 7).to_le_bytes());

    let shdrs_32 = vec![
        Elf32Shdr {
            sh_name: 0,
            sh_type: 0,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: 0,
            sh_size: 0,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 0,
            sh_entsize: 0,
        },
        Elf32Shdr {
            sh_name: 0,
            sh_type: 1,
            sh_flags: (SHF_ALLOC | SHF_WRITE) as u32,
            sh_addr: 0x0804_a000,
            sh_offset: 0x20,
            sh_size: 0x40,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 4,
            sh_entsize: 0,
        },
        Elf32Shdr {
            sh_name: 0,
            sh_type: SHT_DYNSYM,
            sh_flags: SHF_ALLOC as u32,
            sh_addr: 0,
            sh_offset: 0x190,
            sh_size: 32,
            sh_link: 3,
            sh_info: 0,
            sh_addralign: 4,
            sh_entsize: 16,
        },
        Elf32Shdr {
            sh_name: 0,
            sh_type: 3,
            sh_flags: SHF_ALLOC as u32,
            sh_addr: 0,
            sh_offset: 0x80,
            sh_size: strtab.len() as u32,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 1,
            sh_entsize: 0,
        },
        Elf32Shdr {
            sh_name: 0,
            sh_type: SHT_REL,
            sh_flags: SHF_ALLOC as u32,
            sh_addr: 0,
            sh_offset: 0x1c0,
            sh_size: 8,
            sh_link: 2,
            sh_info: 1,
            sh_addralign: 4,
            sh_entsize: 8,
        },
    ];
    let section_addrs_32 = vec![0, 0x0804_a000, 0, 0, 0];

    let mut out32_exec = HashMap::new();
    parse_relocation_symbols_32(
        &data,
        &shdrs_32,
        &section_addrs_32,
        false,
        &mut out32_exec,
        Endian::Little,
    );
    assert_eq!(out32_exec.get(&0x0804_a010), Some(&"puts".to_string()));
    assert!(!out32_exec.contains_key(&0x1009_4010));
}

#[test]
fn symbol_value_resolves_shn_abs_and_relocatable_symtab_synthesizes_imports() {
    let mut data = vec![0u8; 128];
    // Symbol 0 (24 bytes): null
    // Symbol 1 (offset 24, 24 bytes): st_name=1 ("printf"), st_info=(STB_GLOBAL<<4)|STT_FUNC, st_shndx=SHN_UNDEF
    data[24..28].copy_from_slice(&1u32.to_le_bytes());
    data[28] = (STB_GLOBAL << 4) | STT_FUNC;
    data[30..32].copy_from_slice(&SHN_UNDEF.to_le_bytes());
    // Symbol 2 (offset 48, 24 bytes): st_name=8 ("abs_sym"), st_info=(STB_GLOBAL<<4)|STT_NOTYPE, st_shndx=SHN_ABS, st_value=0xdead_beef
    data[48..52].copy_from_slice(&8u32.to_le_bytes());
    data[52] = (STB_GLOBAL << 4) | STT_NOTYPE;
    data[54..56].copy_from_slice(&SHN_ABS.to_le_bytes());
    data[56..64].copy_from_slice(&0xdead_beef_u64.to_le_bytes());

    // String table at offset 72: "\0printf\0abs_sym\0"
    let strtab_bytes = b"\0printf\0abs_sym\0";
    data[72..72 + strtab_bytes.len()].copy_from_slice(strtab_bytes);

    let symtab_shdr = Elf64Shdr {
        sh_name: 0,
        sh_type: SHT_SYMTAB,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: 0,
        sh_size: 72,
        sh_link: 1,
        sh_info: 0,
        sh_addralign: 8,
        sh_entsize: 24,
    };
    let strtab_shdr = Elf64Shdr {
        sh_name: 0,
        sh_type: 3,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: 72,
        sh_size: strtab_bytes.len() as u64,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    };
    let shdrs = vec![symtab_shdr, strtab_shdr];
    let section_addresses = vec![0u64, 0u64];
    let section_names = vec![".symtab".to_string(), ".strtab".to_string()];

    assert_eq!(
        symbol_value_64(&data, &shdrs[0], &section_addresses, 2, Endian::Little),
        Some(0xdead_beef)
    );

    let mut funcs = Vec::new();
    let mut addrs = HashSet::new();
    let mut imports = HashSet::new();
    let mut globals = HashMap::new();
    let mut global_sizes = HashMap::new();
    ElfLoader::parse_symbols_64(
        &data,
        0,
        72,
        24,
        1,
        &shdrs,
        &section_addresses,
        &section_names,
        true,
        false,
        &mut funcs,
        &mut addrs,
        &mut imports,
        &mut globals,
        &mut global_sizes,
        &mut Vec::new(),
        &HashMap::new(),
        &ExternalSlots::default(),
        &mut Vec::new(),
        Endian::Little,
        EM_X86_64,
    );
    assert!(
        funcs.iter().any(|f| f.is_import && f.name == "printf"),
        "relocatable symtab should synthesize import FunctionInfo for undefined external function: {funcs:?}"
    );

    // Also check 32-bit SHN_ABS
    let mut data32 = vec![0u8; 32];
    // Elf32Sym at offset 0: st_name=0, st_value=0x1234_5678, st_size=0, st_info=0, st_other=0, st_shndx=SHN_ABS
    data32[4..8].copy_from_slice(&0x1234_5678_u32.to_le_bytes());
    data32[14..16].copy_from_slice(&SHN_ABS.to_le_bytes());
    let symtab32 = Elf32Shdr {
        sh_name: 0,
        sh_type: SHT_SYMTAB,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: 0,
        sh_size: 16,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 4,
        sh_entsize: 16,
    };
    assert_eq!(
        symbol_value_32(&data32, &symtab32, &[0], 0, Endian::Little),
        Some(0x1234_5678)
    );
}

#[test]
fn dynamic_elf_populates_symbol_versions_for_imported_symbols() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_enum_test.elf");
    if !path.is_file() {
        return;
    }
    let bin = LoadedBinary::from_file(&path).expect("load dynamic ELF");
    assert!(
        !bin.inner().symbol_version_names.is_empty(),
        "expected non-empty symbol_version_names for ELF with .gnu.version_r"
    );
    assert_eq!(
        bin.inner().symbol_version_names.get("__libc_start_main"),
        Some(&"GLIBC_2.34".to_string())
    );
    assert!(
        bin.inner()
            .symbol_versions
            .values()
            .any(|v| v == "GLIBC_2.34"),
        "expected GOT slot address to map to GLIBC_2.34"
    );
}
#[test]
fn relocations_of_an_executable_are_at_their_r_offset_not_offset_by_a_section_base() {
    // In ET_EXEC/ET_DYN `r_offset` is already a virtual address. `.rela.plt`
    // carries a non-zero `sh_info` (the section it patches), and adding that
    // section's address on top moved every PLT relocation out of the image.
    for name in [
        "x64_dyn_lsda_test.elf",
        "x64_dyn_puts.elf",
        "x64_dyn_lsda_pie_test.elf",
    ] {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(name);
        if !path.is_file() {
            continue;
        }
        let bin = LoadedBinary::from_file(&path).expect("load ELF");
        let inner = bin.inner();
        assert!(
            !inner.relocations.is_empty(),
            "{name}: expected relocations"
        );
        for reloc in &inner.relocations {
            let in_image = inner.sections.iter().any(|section| {
                let end = section
                    .virtual_address
                    .saturating_add(section.virtual_size.max(section.file_size));
                reloc.address >= section.virtual_address && reloc.address < end
            });
            assert!(
                in_image,
                "{name}: relocation at {:#x} (type {}) is outside every section",
                reloc.address, reloc.r_type
            );
        }
    }
}
#[test]
fn thumb_functions_of_a_mixed_arm_image_are_recorded_by_their_symbols() {
    // arm_a, arm_b, arm_c are ARM; thumb_a, thumb_b, thumb_c, thumb_d are Thumb.
    // The ABI marks a Thumb function by bit 0 of its symbol value, which
    // the loader strips from the address, so the mode is kept separately.
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/arm_mixed_mode.elf");
    let bin = LoadedBinary::from_file(&path).expect("load mixed ELF");
    assert_eq!(
        bin.inner().low_bit_mode_starts,
        vec![0x20188, 0x201d0, 0x201f4, 0x20248]
    );
    for thumb in [0x20188, 0x201d0, 0x201f4, 0x20248] {
        assert!(bin.runs_in_low_bit_mode(thumb), "{thumb:#x}");
        assert!(
            bin.runs_in_low_bit_mode(thumb | 1),
            "{thumb:#x} with the bit"
        );
    }
    for arm in [0x20140, 0x201b0, 0x20214, 0x2026c] {
        assert!(!bin.runs_in_low_bit_mode(arm), "{arm:#x}");
    }
    // No symbols, no information: the stripped image says nothing.
    let stripped =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/arm_mixed_mode_stripped.elf");
    let bin = LoadedBinary::from_file(&stripped).expect("load stripped mixed ELF");
    assert!(bin.inner().low_bit_mode_starts.is_empty());
}

#[test]
fn an_x86_64_elf_has_no_low_bit_mode_functions() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_enum_test.elf");
    let bin = LoadedBinary::from_file(&path).expect("load ELF");
    assert!(bin.inner().low_bit_mode_starts.is_empty());
}

#[test]
fn generate_elf_header_types_handles_high_image_base_without_overflow() {
    let (types, _) =
        generate_elf_header_types(true, u64::MAX - 0x10, 0x40, 1, 0x80, usize::MAX / 64);
    // Header type at `image_base` still emits, while overflowing phdr/shdr VAs are skipped.
    assert_eq!(types.len(), 1);
    assert_eq!(types[0].name, "Elf64_Ehdr");

    let (types, _) = generate_elf_header_types(true, 0x40_0000, 0x40, 2, 0x100, 3);
    assert_eq!(types.len(), 3);
    assert_eq!(types[1].metadata_address, 0x40_0040);
    assert_eq!(types[2].metadata_address, 0x40_0100);
}

#[test]
fn parse_symbols_64_maps_ppc64_elfv2_local_entry_and_toc_symbols() {
    let mut data = vec![0u8; 160];
    // Symbol 1 (offset 24): func, st_other=0x60 (local entry +8), .text
    data[24..28].copy_from_slice(&1u32.to_le_bytes());
    data[28] = (STB_GLOBAL << 4) | STT_FUNC;
    data[29] = 0x60;
    data[30..32].copy_from_slice(&1u16.to_le_bytes());
    data[32..40].copy_from_slice(&0x1000u64.to_le_bytes());
    data[40..48].copy_from_slice(&0x20u64.to_le_bytes());
    // Symbol 2 (offset 48): .TOC. in .got
    data[48..52].copy_from_slice(&6u32.to_le_bytes());
    data[52] = STT_NOTYPE;
    data[54..56].copy_from_slice(&3u16.to_le_bytes());
    data[56..64].copy_from_slice(&0x3000u64.to_le_bytes());
    let strtab = b"\0func\0.TOC.\0";
    data[72..72 + strtab.len()].copy_from_slice(strtab);
    let shdr =
        |_name: &str, typ: u32, flags: u64, off: u64, size: u64, link: u32, ent: u64| Elf64Shdr {
            sh_name: 0,
            sh_type: typ,
            sh_flags: flags,
            sh_addr: 0,
            sh_offset: off,
            sh_size: size,
            sh_link: link,
            sh_info: 0,
            sh_addralign: 8,
            sh_entsize: ent,
        };
    let shdrs = vec![
        shdr(".symtab", SHT_SYMTAB, 0, 0, 72, 2, 24),
        shdr(".text", 1, SHF_ALLOC | SHF_EXECINSTR, 0, 0x20, 0, 0),
        shdr(".strtab", SHT_STRTAB, 0, 72, strtab.len() as u64, 0, 0),
        shdr(".got", 1, SHF_ALLOC | SHF_WRITE, 0, 0x100, 0, 0),
    ];
    let mut funcs = Vec::new();
    let mut addrs = HashSet::new();
    let mut imports = HashSet::new();
    let mut globals = HashMap::new();
    let mut global_sizes = HashMap::new();
    ElfLoader::parse_symbols_64(
        &data,
        0,
        72,
        24,
        2,
        &shdrs,
        &[0, 0x1000, 0, 0x3000],
        &[
            ".symtab".into(),
            ".text".into(),
            ".strtab".into(),
            ".got".into(),
        ],
        false,
        false,
        &mut funcs,
        &mut addrs,
        &mut imports,
        &mut globals,
        &mut global_sizes,
        &mut Vec::new(),
        &HashMap::new(),
        &ExternalSlots::default(),
        &mut Vec::new(),
        Endian::Little,
        EM_PPC64,
    );
    assert!(
        funcs
            .iter()
            .any(|f| f.name == "func" && f.address == 0x1000)
    );
    assert_eq!(globals.get(&0x1008).map(String::as_str), Some("func"));
    assert_eq!(globals.get(&0x3000).map(String::as_str), Some(".TOC."));
}

#[test]
fn ppc64_elfv2_local_entry_offsets_follow_st_other_encoding() {
    assert_eq!(ppc64_local_entry_offset(0x00), 0);
    assert_eq!(ppc64_local_entry_offset(0x20), 1);
    assert_eq!(ppc64_local_entry_offset(0x40), 4);
    assert_eq!(ppc64_local_entry_offset(0x60), 8);
    assert_eq!(ppc64_local_entry_offset(0x80), 16);
    assert_eq!(ppc64_local_entry_offset(0xa0), 32);
    assert_eq!(ppc64_local_entry_offset(0xc0), 64);
    assert_eq!(ppc64_local_entry_offset(0xe0), 0);
}

#[test]
fn linked_ppc64_be_opd_entry_maps_to_text() {
    // Minimal linked big-endian ELFv1 PowerPC64 image: a `.opd` descriptor
    // at 0x1000_0120 points into executable `.text` at 0x1000_0100.
    let mut elf = vec![0u8; 0x280];
    let put16 = |buf: &mut [u8], at: usize, v: u16| {
        buf[at..at + 2].copy_from_slice(&v.to_be_bytes());
    };
    let put32 = |buf: &mut [u8], at: usize, v: u32| {
        buf[at..at + 4].copy_from_slice(&v.to_be_bytes());
    };
    let put64 = |buf: &mut [u8], at: usize, v: u64| {
        buf[at..at + 8].copy_from_slice(&v.to_be_bytes());
    };
    elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    elf[4] = 2; // ELFCLASS64
    elf[5] = 2; // ELFDATA2MSB
    elf[6] = 1; // EV_CURRENT
    put16(&mut elf, 16, 2); // ET_EXEC
    put16(&mut elf, 18, EM_PPC64);
    put32(&mut elf, 20, 1);
    put64(&mut elf, 24, 0x1000_0120); // e_entry names the .opd descriptor
    put64(&mut elf, 32, 0x40); // e_phoff
    put64(&mut elf, 40, 0x180); // e_shoff
    put16(&mut elf, 52, 64); // e_ehsize
    put16(&mut elf, 54, 56); // e_phentsize
    put16(&mut elf, 56, 1); // e_phnum
    put16(&mut elf, 58, 64); // e_shentsize
    put16(&mut elf, 60, 4); // e_shnum
    put16(&mut elf, 62, 3); // e_shstrndx

    // One PT_LOAD covering the image at 0x1000_0000.
    let ph = 0x40;
    put32(&mut elf, ph, PT_LOAD);
    put32(&mut elf, ph + 4, PF_R | PF_X);
    put64(&mut elf, ph + 8, 0);
    put64(&mut elf, ph + 16, 0x1000_0000);
    put64(&mut elf, ph + 24, 0x1000_0000);
    let file_len = elf.len() as u64;
    put64(&mut elf, ph + 32, file_len);
    put64(&mut elf, ph + 40, file_len);
    put64(&mut elf, ph + 48, 0x1000);

    // .text code bytes (any non-empty instruction words).
    elf[0x100..0x110].copy_from_slice(&[0x7c, 0x08, 0x02, 0xa6, 0x4e, 0x80, 0x00, 0x20].repeat(2));
    // .opd: {code, TOC, env} for main.
    put64(&mut elf, 0x120, 0x1000_0100);
    put64(&mut elf, 0x128, 0x1000_2000);
    put64(&mut elf, 0x130, 0);
    // .shstrtab
    let shstrtab = b"\0.text\0.opd\0.shstrtab\0";
    elf[0x140..0x140 + shstrtab.len()].copy_from_slice(shstrtab);

    let write_shdr = |buf: &mut [u8],
                      index: usize,
                      name: u32,
                      sh_type: u32,
                      flags: u64,
                      addr: u64,
                      offset: u64,
                      size: u64| {
        let at = 0x180 + index * 64;
        put32(buf, at, name);
        put32(buf, at + 4, sh_type);
        put64(buf, at + 8, flags);
        put64(buf, at + 16, addr);
        put64(buf, at + 24, offset);
        put64(buf, at + 32, size);
        put32(buf, at + 40, 0);
        put32(buf, at + 44, 0);
        put64(buf, at + 48, 1);
        put64(buf, at + 56, 0);
    };
    // Section 0 is the mandatory null header.
    write_shdr(
        &mut elf,
        1,
        1,
        1,
        SHF_ALLOC | SHF_EXECINSTR,
        0x1000_0100,
        0x100,
        16,
    );
    write_shdr(&mut elf, 2, 7, 1, SHF_ALLOC, 0x1000_0120, 0x120, 24);
    write_shdr(
        &mut elf,
        3,
        12,
        SHT_STRTAB,
        0,
        0,
        0x140,
        shstrtab.len() as u64,
    );

    let loaded = ElfLoader::parse(DataBuffer::Heap(elf), "linked-ppc64be.elf".to_string())
        .expect("parse linked ELFv1 PPC64");
    assert_eq!(
        loaded.entry_point, 0x1000_0100,
        "entry descriptor must map to the .text code address"
    );
}

#[test]
fn parse_with_language_allows_explicit_language_on_unsupported_elf_machine() {
    // Minimal ELF32 little-endian header with e_machine = 0x00a4 (EM_HEXAGON),
    // which auto-selection currently rejects, plus one PT_LOAD segment.
    let mut elf = vec![0u8; 0x100];
    elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    elf[4] = 1; // ELFCLASS32
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&0x00a4u16.to_le_bytes()); // EM_HEXAGON
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    elf[24..28].copy_from_slice(&0x10080u32.to_le_bytes()); // e_entry
    elf[28..32].copy_from_slice(&52u32.to_le_bytes()); // e_phoff
    elf[40..42].copy_from_slice(&52u16.to_le_bytes()); // e_ehsize
    elf[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
    elf[44..46].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // One PT_LOAD at offset 52 covering 0x10000..0x10100.
    let ph = 52;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[ph + 4..ph + 8].copy_from_slice(&0u32.to_le_bytes()); // p_offset
    elf[ph + 8..ph + 12].copy_from_slice(&0x10000u32.to_le_bytes()); // p_vaddr
    elf[ph + 12..ph + 16].copy_from_slice(&0x10000u32.to_le_bytes()); // p_paddr
    elf[ph + 16..ph + 20].copy_from_slice(&0x100u32.to_le_bytes()); // p_filesz
    elf[ph + 20..ph + 24].copy_from_slice(&0x100u32.to_le_bytes()); // p_memsz
    elf[ph + 24..ph + 28].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X

    assert!(
        ElfLoader::parse(DataBuffer::Heap(elf.clone()), "hexagon.elf".to_string()).is_err(),
        "auto-detection should still reject unpromoted EM_HEXAGON"
    );

    let explicit = crate::loader::pipeline::ExplicitLanguage {
        language_id: "Hexagon:LE:32:default".to_string(),
        architecture: fission_core::architecture::ArchitectureDescriptor::new(
            "Hexagon", "little", 32, "default", None, "Hexagon",
        ),
        source: "cli-language".to_string(),
    };
    let loaded = ElfLoader::parse_with_language(
        DataBuffer::Heap(elf),
        "hexagon.elf".to_string(),
        Some(&explicit),
    )
    .expect("explicit --language should bypass ELF opinion rejection");
    assert_eq!(loaded.sleigh_language_id(), Some("Hexagon:LE:32:default"));
    assert_eq!(loaded.entry_point, 0x10080);
}

#[test]
fn kernel_pfx_padding_symbols_are_not_listed_as_functions() {
    // 64-bit relocatable object with:
    //   sym 1: __pfx_foo @ 0x00, size 16, STT_FUNC (prefix padding)
    //   sym 2: foo       @ 0x10, size 32, STT_FUNC (real function)
    //   sym 3: __pfx_bar @ 0x40, size 0,  STT_FUNC (unsized prefix padding)
    //   sym 4: bar       @ 0x50, size 24, STT_FUNC (real function)
    //   sym 5: __pfx_own @ 0x80, size 64, STT_FUNC (ordinary function, no `own` after it)
    let mut data = vec![0u8; 256];
    let strtab = b"\0__pfx_foo\0foo\0__pfx_bar\0bar\0__pfx_own\0";
    let strtab_off = 160usize;
    data[strtab_off..strtab_off + strtab.len()].copy_from_slice(strtab);

    let write_sym = |buf: &mut [u8], idx: usize, name_off: u32, addr: u64, size: u64| {
        let off = idx * 24;
        buf[off..off + 4].copy_from_slice(&name_off.to_le_bytes());
        buf[off + 4] = (STB_GLOBAL << 4) | STT_FUNC;
        buf[off + 6..off + 8].copy_from_slice(&1u16.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&addr.to_le_bytes());
        buf[off + 16..off + 24].copy_from_slice(&size.to_le_bytes());
    };
    write_sym(&mut data, 1, 1, 0x00, 16);
    write_sym(&mut data, 2, 11, 0x10, 32);
    write_sym(&mut data, 3, 15, 0x40, 0);
    write_sym(&mut data, 4, 25, 0x50, 24);
    write_sym(&mut data, 5, 29, 0x80, 64);

    let shdrs = vec![
        Elf64Shdr {
            sh_name: 0,
            sh_type: SHT_SYMTAB,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: 0,
            sh_size: 6 * 24,
            sh_link: 2,
            sh_info: 0,
            sh_addralign: 8,
            sh_entsize: 24,
        },
        Elf64Shdr {
            sh_name: 0,
            sh_type: 1, // SHT_PROGBITS
            sh_flags: SHF_EXECINSTR,
            sh_addr: 0,
            sh_offset: 0,
            sh_size: 0x100,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 16,
            sh_entsize: 0,
        },
        Elf64Shdr {
            sh_name: 0,
            sh_type: 3, // SHT_STRTAB
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: strtab_off as u64,
            sh_size: strtab.len() as u64,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 1,
            sh_entsize: 0,
        },
    ];
    let mut funcs = Vec::new();
    let mut existing_addrs = HashSet::new();
    ElfLoader::parse_symbols_64(
        &data,
        0,
        6 * 24,
        24,
        2,
        &shdrs,
        &[0, 0x1000, 0],
        &[".symtab".into(), ".text".into(), ".strtab".into()],
        true,
        false,
        &mut funcs,
        &mut existing_addrs,
        &mut HashSet::new(),
        &mut HashMap::new(),
        &mut HashMap::new(),
        &mut Vec::new(),
        &HashMap::new(),
        &ExternalSlots::default(),
        &mut Vec::new(),
        Endian::Little,
        EM_X86_64,
    );
    let names: Vec<&str> = funcs.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, vec!["foo", "bar", "__pfx_own"]);
    assert!(!existing_addrs.contains(&0x1000));
    assert!(!existing_addrs.contains(&0x1040));
    assert!(existing_addrs.contains(&0x1010));
    assert!(existing_addrs.contains(&0x1050));
    assert!(existing_addrs.contains(&0x1080));
}

#[test]
fn abs_zero_size_object_symbols_are_not_recorded_as_globals() {
    // 64-bit: sym 0 null, sym 1 version-def (SHN_ABS, value 0, size 0),
    // sym 2 real data object in section 1, sym 3 sized SHN_ABS object.
    let mut data64 = vec![0u8; 256];
    let strtab64 = b"\0VL_1.0\0real_var\0mmio_reg\0";
    let strtab64_off = 120usize;
    data64[strtab64_off..strtab64_off + strtab64.len()].copy_from_slice(strtab64);
    // sym 1: VL_1.0 @ 0, size 0, SHN_ABS, STT_OBJECT
    data64[24..28].copy_from_slice(&1u32.to_le_bytes());
    data64[28] = (STB_GLOBAL << 4) | STT_OBJECT;
    data64[30..32].copy_from_slice(&SHN_ABS.to_le_bytes());
    // sym 2: real_var @ 0x4040, size 4, shndx 1, STT_OBJECT
    data64[48..52].copy_from_slice(&8u32.to_le_bytes());
    data64[52] = (STB_GLOBAL << 4) | STT_OBJECT;
    data64[54..56].copy_from_slice(&1u16.to_le_bytes());
    data64[56..64].copy_from_slice(&0x4040u64.to_le_bytes());
    data64[64..72].copy_from_slice(&4u64.to_le_bytes());
    // sym 3: mmio_reg @ 0x1000, size 4, SHN_ABS, STT_OBJECT
    data64[72..76].copy_from_slice(&17u32.to_le_bytes());
    data64[76] = (STB_GLOBAL << 4) | STT_OBJECT;
    data64[78..80].copy_from_slice(&SHN_ABS.to_le_bytes());
    data64[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
    data64[88..96].copy_from_slice(&4u64.to_le_bytes());

    let shdrs64 = vec![
        Elf64Shdr {
            sh_name: 0,
            sh_type: SHT_SYMTAB,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: 0,
            sh_size: 96,
            sh_link: 1,
            sh_info: 0,
            sh_addralign: 8,
            sh_entsize: 24,
        },
        Elf64Shdr {
            sh_name: 0,
            sh_type: 3,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: strtab64_off as u64,
            sh_size: strtab64.len() as u64,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 1,
            sh_entsize: 0,
        },
    ];
    let mut globals64 = HashMap::new();
    let mut global_sizes64 = HashMap::new();
    ElfLoader::parse_symbols_64(
        &data64,
        0,
        96,
        24,
        1,
        &shdrs64,
        &[0, 0],
        &[".dynsym".into(), ".dynstr".into()],
        false,
        true,
        &mut Vec::new(),
        &mut HashSet::new(),
        &mut HashSet::new(),
        &mut globals64,
        &mut global_sizes64,
        &mut Vec::new(),
        &HashMap::new(),
        &ExternalSlots::default(),
        &mut Vec::new(),
        Endian::Little,
        EM_X86_64,
    );
    assert!(
        !globals64.contains_key(&0),
        "ELF64 SHN_ABS version symbol must not be a global: {globals64:?}"
    );
    assert_eq!(globals64.get(&0x4040).map(String::as_str), Some("real_var"));
    assert_eq!(globals64.get(&0x1000).map(String::as_str), Some("mmio_reg"));

    // 32-bit: sym 0 null, sym 1 version-def (SHN_ABS, value 0, size 0),
    // sym 2 real data object in section 1.
    let mut data32 = vec![0u8; 128];
    let strtab32 = b"\0VL_1.0\0real_var\0";
    let strtab32_off = 64usize;
    data32[strtab32_off..strtab32_off + strtab32.len()].copy_from_slice(strtab32);
    // sym 1: VL_1.0 @ 0, size 0, SHN_ABS, STT_OBJECT
    data32[16..20].copy_from_slice(&1u32.to_le_bytes());
    data32[28] = (STB_GLOBAL << 4) | STT_OBJECT;
    data32[30..32].copy_from_slice(&SHN_ABS.to_le_bytes());
    // sym 2: real_var @ 0x8040, size 4, shndx 1, STT_OBJECT
    data32[32..36].copy_from_slice(&8u32.to_le_bytes());
    data32[36..40].copy_from_slice(&0x8040u32.to_le_bytes());
    data32[40..44].copy_from_slice(&4u32.to_le_bytes());
    data32[44] = (STB_GLOBAL << 4) | STT_OBJECT;
    data32[46..48].copy_from_slice(&1u16.to_le_bytes());

    let shdrs32 = vec![
        Elf32Shdr {
            sh_name: 0,
            sh_type: SHT_SYMTAB,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: 0,
            sh_size: 48,
            sh_link: 1,
            sh_info: 0,
            sh_addralign: 4,
            sh_entsize: 16,
        },
        Elf32Shdr {
            sh_name: 0,
            sh_type: 3,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: strtab32_off as u32,
            sh_size: strtab32.len() as u32,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 1,
            sh_entsize: 0,
        },
    ];
    let mut globals32 = HashMap::new();
    let mut global_sizes32 = HashMap::new();
    ElfLoader::parse_symbols_32(
        &data32,
        0,
        48,
        16,
        1,
        &shdrs32,
        &[0, 0],
        &[".dynsym".into(), ".dynstr".into()],
        false,
        true,
        &mut Vec::new(),
        &mut HashSet::new(),
        &mut HashSet::new(),
        &mut globals32,
        &mut global_sizes32,
        &mut Vec::new(),
        &mut Vec::new(),
        &mut Vec::new(),
        Endian::Little,
        false,
    );
    assert!(
        !globals32.contains_key(&0),
        "ELF32 SHN_ABS version symbol must not be a global: {globals32:?}"
    );
    assert_eq!(globals32.get(&0x8040).map(String::as_str), Some("real_var"));
}

/// A section only part of which is sealed can still be written: a `.tbss`
/// range, which takes no address space, runs over the sections after it, and
/// without section headers one `PT_LOAD` holds both sealed and plain data.
#[test]
fn relro_seals_only_the_sections_it_covers_whole() {
    let section = |name: &str, virtual_address, virtual_size| SectionInfo {
        name: name.to_string(),
        virtual_address,
        virtual_size,
        file_offset: 0,
        file_size: 0,
        is_executable: false,
        is_readable: true,
        is_writable: true,
    };
    let mut sections = [
        section(".data.rel.ro", 0x3000, 0x100),
        section(".got", 0x3f00, 0x100),
        section(".tbss", 0x3000, 0x4000),
        section("PT_LOAD_1", 0x3000, 0x2000),
        section(".data", 0x4000, 0x100),
    ];
    seal_relro(&mut sections, 0x3000, 0x1000);
    assert_eq!(
        sections.map(|section| section.is_writable),
        [false, false, true, true, true]
    );
}
