//! A COFF object's `IMAGE_RELOCATION` records are read, recorded in the
//! relocation database, and applied, so a call or a pointer in the object
//! names the symbol it refers to.
//!
//! `tests/fixtures/coff/reloc_*.obj` are real clang (LLVM) objects, one per
//! Windows target. Each expected table below is `llvm-objdump -r` on that file
//! (section, offset, record type, symbol), an independent reader of the format.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/coff")
            .join(name),
    )
    .expect("read fixture")
}

fn load(bytes: Vec<u8>) -> LoadedBinary {
    LoadedBinary::from_bytes(bytes, "reloc.obj".into()).expect("load COFF object")
}

/// `(section, offset, type, symbol)` of every relocation of the binary.
fn relocation_table(binary: &LoadedBinary) -> Vec<(String, u64, u32, String)> {
    binary
        .relocations
        .iter()
        .map(|relocation| {
            let section = binary
                .sections
                .iter()
                .find(|s| {
                    (s.virtual_address..s.virtual_address + s.virtual_size.max(1))
                        .contains(&relocation.address)
                })
                .expect("a relocation lies in a section");
            (
                section.name.clone(),
                relocation.address - section.virtual_address,
                relocation.r_type,
                relocation.symbol_name.clone().unwrap_or_default(),
            )
        })
        .collect()
}

fn expected(rows: &[(&str, u64, u32, &str)]) -> Vec<(String, u64, u32, String)> {
    rows.iter()
        .map(|&(section, offset, kind, symbol)| (section.into(), offset, kind, symbol.into()))
        .collect()
}

fn function_address(binary: &LoadedBinary, name: &str) -> u64 {
    binary
        .functions
        .iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("function {name}"))
        .address
}

fn section_bytes<'a>(binary: &'a LoadedBinary, name: &str) -> (u64, &'a [u8]) {
    let section = binary.sections.iter().find(|s| s.name == name).expect(name);
    let start = section.file_offset as usize;
    (
        section.virtual_address,
        &binary.data.as_slice()[start..start + section.file_size as usize],
    )
}

fn u32_at(bytes: &[u8], offset: u64) -> u32 {
    let at = offset as usize;
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], offset: u64) -> u64 {
    let at = offset as usize;
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

const AMD64_TABLE: &[(&str, u64, u32, &str)] = &[
    (".text", 0x08, 4, "ext_fn"),
    (".text", 0x0e, 4, "ext_data"),
    (".text", 0x18, 4, "local_tab"),
    (".text", 0x21, 4, "g_val"),
    (".data", 0x08, 1, "ext_fn"),
    (".pdata", 0x00, 3, ".text"),
    (".pdata", 0x04, 3, ".text"),
    (".pdata", 0x08, 3, ".xdata"),
];

const I386_TABLE: &[(&str, u64, u32, &str)] = &[
    (".text", 0x07, 0x14, "_ext_fn"),
    (".text", 0x10, 6, "_ext_data"),
    (".text", 0x1a, 6, "_local_tab"),
    (".text", 0x20, 6, "_g_val"),
    (".data", 0x04, 6, "_ext_fn"),
];

const ARM64_TABLE: &[(&str, u64, u32, &str)] = &[
    (".text", 0x0c, 3, "ext_fn"),
    (".text", 0x10, 4, "ext_data"),
    (".text", 0x18, 4, "local_tab"),
    (".text", 0x1c, 6, "local_tab"),
    (".text", 0x20, 4, "g_val"),
    (".text", 0x24, 7, "ext_data"),
    (".text", 0x2c, 7, "g_val"),
    (".data", 0x08, 0xe, "ext_fn"),
    (".pdata", 0x00, 2, ".text"),
    (".pdata", 0x04, 2, ".xdata"),
];

const ARMNT_TABLE: &[(&str, u64, u32, &str)] = &[
    (".text", 0x0a, 0x14, "ext_fn"),
    (".text", 0x12, 0x11, "g_val"),
    (".text", 0x1a, 0x11, "ext_data"),
    (".text", 0x24, 0x11, "local_tab"),
    (".data", 0x04, 1, "ext_fn"),
    (".pdata", 0x00, 2, ".text"),
    (".pdata", 0x04, 2, ".xdata"),
];

#[test]
fn every_relocation_record_is_read_for_each_machine() {
    for (file, table) in [
        ("reloc_armnt.obj", ARMNT_TABLE),
        ("reloc_amd64.obj", AMD64_TABLE),
        ("reloc_i386.obj", I386_TABLE),
        ("reloc_arm64.obj", ARM64_TABLE),
    ] {
        let binary = load(fixture(file));
        assert_eq!(relocation_table(&binary), expected(table), "{file}");
    }
}

#[test]
fn a_relocation_to_a_defined_symbol_carries_its_address_and_an_undefined_one_does_not() {
    let binary = load(fixture("reloc_amd64.obj"));
    let (data_base, _) = section_bytes(&binary, ".data");
    let (rdata_base, _) = section_bytes(&binary, ".rdata");
    let by_symbol = |name: &str| {
        binary
            .relocations
            .iter()
            .find(|r| r.symbol_name.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("relocation of {name}"))
    };
    assert_eq!(by_symbol("g_val").symbol_address, Some(data_base));
    assert_eq!(by_symbol("local_tab").symbol_address, Some(rdata_base));
    assert_eq!(by_symbol("ext_fn").symbol_address, None);
    assert_eq!(by_symbol("ext_data").symbol_address, None);
}

#[test]
fn amd64_rel32_and_addr64_fields_hold_the_linked_values() {
    let binary = load(fixture("reloc_amd64.obj"));
    let (text, bytes) = section_bytes(&binary, ".text");
    let (_, data) = section_bytes(&binary, ".data");
    let (data_base, _) = section_bytes(&binary, ".data");
    let (rdata_base, _) = section_bytes(&binary, ".rdata");
    // REL32: the field holds target - (field address + 4).
    for (offset, target) in [
        (0x08u64, function_address(&binary, "ext_fn")),
        (0x0e, function_address(&binary, "ext_data")),
        (0x18, rdata_base),
        (0x21, data_base),
    ] {
        let field = text + offset;
        let displacement = u32_at(bytes, offset) as i32;
        assert_eq!(
            (field + 4).wrapping_add_signed(i64::from(displacement)),
            target,
            "REL32 at .text+{offset:#x}"
        );
    }
    // ADDR64 in `.data`: the pointer is the external's address.
    assert_eq!(u64_at(data, 0x08), function_address(&binary, "ext_fn"));
}

#[test]
fn undefined_externals_get_distinct_slots_a_rel32_can_reach() {
    let binary = load(fixture("reloc_amd64.obj"));
    let (text, _) = section_bytes(&binary, ".text");
    let ext_fn = function_address(&binary, "ext_fn");
    let ext_data = function_address(&binary, "ext_data");
    assert_ne!(ext_fn, ext_data);
    for address in [ext_fn, ext_data] {
        assert!(
            i32::try_from(address.abs_diff(text)).is_ok(),
            "{address:#x} is out of a 32-bit displacement's reach from {text:#x}"
        );
    }
}

#[test]
fn i386_dir32_and_rel32_fields_hold_the_linked_values() {
    let binary = load(fixture("reloc_i386.obj"));
    let (text, bytes) = section_bytes(&binary, ".text");
    let (_, data) = section_bytes(&binary, ".data");
    let (data_base, _) = section_bytes(&binary, ".data");
    let (rdata_base, _) = section_bytes(&binary, ".rdata");
    let ext_fn = function_address(&binary, "_ext_fn");
    let field = text + 0x07;
    assert_eq!(
        (field + 4).wrapping_add_signed(i64::from(u32_at(bytes, 0x07) as i32)),
        ext_fn
    );
    assert_eq!(
        u64::from(u32_at(bytes, 0x10)),
        function_address(&binary, "_ext_data")
    );
    assert_eq!(u64::from(u32_at(bytes, 0x1a)), rdata_base);
    assert_eq!(u64::from(u32_at(bytes, 0x20)), data_base);
    assert_eq!(u64::from(u32_at(data, 0x04)), ext_fn);
}

fn sign_extend(value: u32, bits: u32) -> i64 {
    (i64::from(value) << (64 - bits)) >> (64 - bits)
}

#[test]
fn arm64_branch_adrp_add_and_ldr_fields_hold_the_linked_values() {
    let binary = load(fixture("reloc_arm64.obj"));
    let (text, bytes) = section_bytes(&binary, ".text");
    let (_, data) = section_bytes(&binary, ".data");
    let (data_base, _) = section_bytes(&binary, ".data");
    let (rdata_base, _) = section_bytes(&binary, ".rdata");
    let ext_fn = function_address(&binary, "ext_fn");
    let ext_data = function_address(&binary, "ext_data");

    // BRANCH26 (`bl`): target = place + imm26 * 4.
    let bl = u32_at(bytes, 0x0c);
    assert_eq!(bl >> 26, 0b100101, "a bl");
    assert_eq!(
        (text + 0x0c).wrapping_add_signed(sign_extend(bl & 0x03ff_ffff, 26) << 2),
        ext_fn
    );

    // PAGEBASE_REL21 (`adrp`): the page of the place plus imm21 pages.
    let adrp_page = |offset: u64| {
        let insn = u32_at(bytes, offset);
        assert_eq!(insn & 0x9f00_0000, 0x9000_0000, "an adrp at {offset:#x}");
        let imm = ((insn >> 5) & 0x7_ffff) << 2 | ((insn >> 29) & 3);
        ((text + offset) & !0xfff).wrapping_add_signed(sign_extend(imm, 21) << 12)
    };
    assert_eq!(adrp_page(0x10), ext_data & !0xfff);
    assert_eq!(adrp_page(0x18), rdata_base & !0xfff);
    assert_eq!(adrp_page(0x20), data_base & !0xfff);

    // PAGEOFFSET_12A (`add`): imm12 is the low 12 bits of the symbol.
    assert_eq!(
        u64::from((u32_at(bytes, 0x1c) >> 10) & 0xfff),
        rdata_base & 0xfff
    );
    // PAGEOFFSET_12L (32-bit `ldr`): imm12 is that offset divided by 4.
    assert_eq!(
        u64::from((u32_at(bytes, 0x24) >> 10) & 0xfff) * 4,
        ext_data & 0xfff
    );
    assert_eq!(
        u64::from((u32_at(bytes, 0x2c) >> 10) & 0xfff) * 4,
        data_base & 0xfff
    );

    // ADDR64 in `.data`.
    assert_eq!(u64_at(data, 0x08), ext_fn);
}

/// Rewrite a plain COFF object as a bigobj (`ANON_OBJECT_HEADER_BIGOBJ`): a
/// 56-byte header, 20-byte symbol records with 32-bit section numbers.
fn to_bigobj(plain: &[u8]) -> Vec<u8> {
    const OLD_HEADER: usize = 20;
    const NEW_HEADER: usize = 56;
    let delta = (NEW_HEADER - OLD_HEADER) as u32;
    let u16_at = |at: usize| u16::from_le_bytes(plain[at..at + 2].try_into().unwrap());
    let u32_of = |at: usize| u32::from_le_bytes(plain[at..at + 4].try_into().unwrap());
    let machine = u16_at(0);
    let sections = u16_at(2) as usize;
    let symtab = u32_of(8) as usize;
    let symbols = u32_of(12) as usize;
    assert_eq!(u16_at(16), 0, "no optional header");

    let mut out = vec![0u8; NEW_HEADER];
    out[2..4].copy_from_slice(&0xffffu16.to_le_bytes());
    out[4..6].copy_from_slice(&2u16.to_le_bytes());
    out[6..8].copy_from_slice(&machine.to_le_bytes());
    out[12..28].copy_from_slice(&[
        0xC7, 0xA1, 0xBA, 0xD1, 0xEE, 0xBA, 0xA9, 0x4B, 0xAF, 0x20, 0xFA, 0xF6, 0x6A, 0xA4, 0xDC,
        0xB8,
    ]);
    out[44..48].copy_from_slice(&(sections as u32).to_le_bytes());
    out[48..52].copy_from_slice(&(symtab as u32 + delta).to_le_bytes());
    out[52..56].copy_from_slice(&(symbols as u32).to_le_bytes());

    // Section headers and everything up to the symbol table, shifted by the
    // larger header; the file pointers inside the headers shift with them.
    out.extend_from_slice(&plain[OLD_HEADER..symtab]);
    for index in 0..sections {
        let header = NEW_HEADER + index * 40;
        for pointer in [20usize, 24, 28] {
            let at = header + pointer;
            let value = u32::from_le_bytes(out[at..at + 4].try_into().unwrap());
            if value != 0 {
                out[at..at + 4].copy_from_slice(&(value + delta).to_le_bytes());
            }
        }
    }

    // Symbols: 18 -> 20 bytes; the 16-bit section number becomes 32-bit.
    let mut at = symtab;
    let mut index = 0;
    while index < symbols {
        let aux = plain[at + 17] as usize;
        out.extend_from_slice(&plain[at..at + 12]);
        let section = i32::from(i16::from_le_bytes([plain[at + 12], plain[at + 13]]));
        out.extend_from_slice(&section.to_le_bytes());
        out.extend_from_slice(&plain[at + 14..at + 18]);
        for record in 0..aux {
            let aux_at = at + 18 + record * 18;
            out.extend_from_slice(&plain[aux_at..aux_at + 18]);
            out.extend_from_slice(&[0, 0]);
        }
        at += 18 * (1 + aux);
        index += 1 + aux;
    }
    out.extend_from_slice(&plain[at..]);
    out
}

#[test]
fn a_bigobj_loads_exactly_like_the_plain_object_it_was_made_from() {
    for (file, table) in [
        ("reloc_amd64.obj", AMD64_TABLE),
        ("reloc_arm64.obj", ARM64_TABLE),
    ] {
        let plain = load(fixture(file));
        let big = load(to_bigobj(&fixture(file)));
        assert_eq!(relocation_table(&big), expected(table), "{file}");
        assert_eq!(
            big.functions
                .iter()
                .map(|f| (&f.name, f.address, f.is_import))
                .collect::<Vec<_>>(),
            plain
                .functions
                .iter()
                .map(|f| (&f.name, f.address, f.is_import))
                .collect::<Vec<_>>(),
            "{file}"
        );
        assert_eq!(
            section_bytes(&big, ".text").1,
            section_bytes(&plain, ".text").1,
            "{file}: relocated code differs"
        );
    }
}

#[test]
fn a_truncated_relocation_table_is_read_as_far_as_the_file_goes() {
    let plain = fixture("reloc_amd64.obj");
    // Cut inside the relocation records (they sit between the section data and
    // the symbol table); the loader must not read past the end.
    let symtab = u32::from_le_bytes(plain[8..12].try_into().unwrap()) as usize;
    for cut in (symtab - 30..symtab).step_by(3) {
        let mut broken = plain.clone();
        broken.truncate(cut);
        // May load or be refused; it must not panic or invent records.
        if let Ok(binary) = LoadedBinary::from_bytes(broken, "t.obj".into()) {
            assert!(binary.relocations.len() <= AMD64_TABLE.len());
        }
    }
}

/// A Thumb-2 (`ARMNT`) object was refused as an unknown format. Its code is
/// Thumb throughout, and its data relocations are applied.
#[test]
fn a_thumb2_object_loads_as_thumb_and_its_data_pointer_is_relocated() {
    let binary = load(fixture("reloc_armnt.obj"));
    assert_eq!(
        binary.arch_spec, "ARM:LE:32:v8T",
        "language of an ARMNT object"
    );
    let caller = function_address(&binary, "caller");
    assert!(binary.decodes_in_low_bit_mode(caller));
    assert!(!binary.runs_in_low_bit_mode(function_address(&binary, "ext_fn")));
    let (_, data) = section_bytes(&binary, ".data");
    assert_eq!(
        u64::from(u32_at(data, 0x04)),
        function_address(&binary, "ext_fn"),
        "ADDR32 in .data"
    );
}
