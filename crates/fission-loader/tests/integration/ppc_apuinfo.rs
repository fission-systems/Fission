//! A PowerPC ELF's `.PPC.EMB.apuinfo` note chooses the language variant.

use fission_loader::loader::LoadedBinary;

/// A big-endian ELF32 PowerPC relocatable with an APUinfo note naming `units`.
fn elf_with_apuinfo(units: &[u32]) -> Vec<u8> {
    const NAMES: &[u8] = b"\0.PPC.EMB.apuinfo\0.shstrtab\0";
    let mut note = Vec::new();
    for word in [8, 4 * units.len() as u32, 2] {
        note.extend_from_slice(&word.to_be_bytes());
    }
    note.extend_from_slice(b"APUinfo\0");
    for unit in units {
        note.extend_from_slice(&unit.to_be_bytes());
    }
    let note_at = 52u32;
    let names_at = note_at + note.len() as u32;
    let headers_at = (names_at + NAMES.len() as u32).next_multiple_of(4);

    let mut elf = b"\x7fELF\x01\x02\x01".to_vec();
    elf.resize(16, 0);
    elf.extend_from_slice(&1u16.to_be_bytes()); // ET_REL
    elf.extend_from_slice(&20u16.to_be_bytes()); // EM_PPC
    for word in [1, 0, 0, headers_at, 0] {
        elf.extend_from_slice(&u32::to_be_bytes(word));
    }
    for half in [52u16, 0, 0, 40, 3, 2] {
        elf.extend_from_slice(&half.to_be_bytes());
    }
    elf.extend_from_slice(&note);
    elf.extend_from_slice(NAMES);
    elf.resize(headers_at as usize, 0);
    // name, type, flags, address, offset, size, link, info, align, entry size
    for header in [
        [0; 10],
        [1, 7, 0, 0, note_at, note.len() as u32, 0, 0, 4, 0],
        [18, 3, 0, 0, names_at, NAMES.len() as u32, 0, 0, 1, 0],
    ] {
        for word in header {
            elf.extend_from_slice(&u32::to_be_bytes(word));
        }
    }
    elf
}

fn language(units: &[u32]) -> String {
    let binary = LoadedBinary::from_bytes(elf_with_apuinfo(units), "apu.o".to_string())
        .expect("load PowerPC ELF");
    binary.arch_spec.clone()
}

#[test]
fn apuinfo_selects_the_e500_languages() {
    // `powerpc-linux-gnu-gcc -mcpu=e500mc` records isel alone.
    assert_eq!(language(&[0x0040_0001]), "PowerPC:BE:32:e500mc");
    assert_eq!(language(&[0x0040_0001, 0x0100_0001]), "PowerPC:BE:32:e500");
    assert_eq!(language(&[0x0041_0001]), "PowerPC:BE:32:default");
}
