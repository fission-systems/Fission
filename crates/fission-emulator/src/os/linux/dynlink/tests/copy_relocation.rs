use super::*;

use super::super::reloc::{R_X86_64_COPY, apply_rela_x86_64_strict_with_copy_scope};

fn copy_fixture() -> Vec<u8> {
    let mut elf = vec![0u8; 0x600];
    // Minimal ELF64 ET_EXEC x86-64 with PT_DYNAMIC at 0x100.
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

    let dyn_off = 0x100u64;
    let symtab_off = 0x200u64;
    let strtab_off = 0x300u64;
    let rela_off = 0x380u64;

    // PT_LOAD covering 0x0..0x600 so dynamic tables are file-backed.
    elf[64..68].copy_from_slice(&1u32.to_le_bytes());
    elf[96..104].copy_from_slice(&0x600u64.to_le_bytes());
    elf[104..112].copy_from_slice(&0x600u64.to_le_bytes());

    // PT_DYNAMIC header covering 0x100..0x200.
    let pd = 64 + 56;
    elf[pd..pd + 4].copy_from_slice(&2u32.to_le_bytes());
    elf[pd + 8..pd + 16].copy_from_slice(&dyn_off.to_le_bytes());
    elf[pd + 16..pd + 24].copy_from_slice(&dyn_off.to_le_bytes());
    elf[pd + 32..pd + 40].copy_from_slice(&0x100u64.to_le_bytes());
    elf[pd + 40..pd + 48].copy_from_slice(&0x100u64.to_le_bytes());

    let entries = [
        (DT_SYMTAB, symtab_off),
        (DT_SYMENT, 24),
        (DT_STRTAB, strtab_off),
        (DT_STRSZ, 16),
        (DT_RELA, rela_off),
        (DT_RELASZ, 24),
        (DT_RELAENT, 24),
        (DT_NULL, 0),
    ];
    for (i, &(tag, val)) in entries.iter().enumerate() {
        let off = dyn_off as usize + i * 16;
        elf[off..off + 8].copy_from_slice(&tag.to_le_bytes());
        elf[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
    }

    // strtab: "\0stdout\0"
    elf[strtab_off as usize..strtab_off as usize + 8].copy_from_slice(b"\0stdout\0");
    // sym 1: st_name=1, GLOBAL|OBJECT, shndx=1 (defined in <main> BSS), st_value=0x404000, st_size=8
    let sym1 = symtab_off as usize + 24;
    elf[sym1..sym1 + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[sym1 + 4] = 0x11;
    elf[sym1 + 6..sym1 + 8].copy_from_slice(&1u16.to_le_bytes());
    elf[sym1 + 8..sym1 + 16].copy_from_slice(&0x404000u64.to_le_bytes());
    elf[sym1 + 16..sym1 + 24].copy_from_slice(&8u64.to_le_bytes());

    // R_X86_64_COPY at slot 0x404000 referencing sym 1.
    let r0 = rela_off as usize;
    elf[r0..r0 + 8].copy_from_slice(&0x404000u64.to_le_bytes());
    elf[r0 + 8..r0 + 16].copy_from_slice(&((1u64 << 32) | R_X86_64_COPY as u64).to_le_bytes());
    elf[r0 + 16..r0 + 24].copy_from_slice(&0i64.to_le_bytes());

    elf
}

#[test]
fn x86_64_copy_relocation_copies_bytes_from_dependency_and_defers_for_hle() {
    let elf = copy_fixture();
    // Case 1: dependency defines `stdout` at 0x7f00_0100 with value 0x1122334455667788.
    let mut state = MachineState::new();
    state.page_map.map_region(0x404000, 0x1000, prot::RW, true);
    state
        .page_map
        .map_region(0x7f00_0000, 0x1000, prot::RW, true);
    let expected = 0x1122_3344_5566_7788u64;
    state
        .write_ram_unwatched(0x7f00_0100, &expected.to_le_bytes())
        .unwrap();

    // Even when `resolve` returns `<main>`'s own BSS slot, `resolve_copy_source`
    // supplies the dependency's object and copies its bytes.
    let stats = apply_rela_x86_64_strict_with_copy_scope(
        &mut state,
        &elf,
        0,
        "<main>",
        |_| false,
        |name| (name == "stdout").then_some(0x404000),
        |name| (name == "stdout").then_some(0x7f00_0100),
    )
    .expect("R_X86_64_COPY should succeed");
    assert_eq!(stats.absolute, 1);
    let copied = u64::from_le_bytes(
        state
            .read_space(state.ram_space(), 0x404000, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(copied, expected);

    // Case 2: without a loaded dependency, a required COPY relocation fails
    // strict closure even if `allow_hle_slot` matches (data copies have no GOT
    // trampoline), letting callers fall back cleanly to HleGot.
    let mut hle_state = MachineState::new();
    hle_state
        .page_map
        .map_region(0x404000, 0x1000, prot::RW, true);
    let err = apply_rela_x86_64_strict_with_copy_scope(
        &mut hle_state,
        &elf,
        0,
        "<main>",
        |slot| slot == 0x404000,
        |name| (name == "stdout").then_some(0x404000),
        |_| None,
    )
    .expect_err("unresolved required R_X86_64_COPY must fail strict closure");
    assert!(err.to_string().contains("R_X86_64_COPY"));
}
