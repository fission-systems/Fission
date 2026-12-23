//! The two ELF shapes the differential needs: `.text` out of the object
//! llvm-mc writes, and a static executable around it.

use super::isa::Isa;

/// Where the guest program is linked: code, then the state records.
pub const CODE_BASE: u64 = 0x1000_0000;
pub const DATA_BASE: u64 = 0x2000_0000;

const PAGE: u64 = 0x1_0000;

fn uint(image: &[u8], at: usize, len: usize, big_endian: bool) -> Option<u64> {
    let bytes = image.get(at..at.checked_add(len)?)?;
    let fold = |acc: u64, b: &u8| (acc << 8) | u64::from(*b);
    Some(if big_endian {
        bytes.iter().fold(0, fold)
    } else {
        bytes.iter().rev().fold(0, fold)
    })
}

/// The contents of `.text` in an ELF64 object. An object with relocations
/// against it is refused: nothing links the harness's program.
pub fn text_section(object: &[u8], big_endian: bool) -> Result<Vec<u8>, String> {
    let get = |at: usize, len: usize| {
        uint(object, at, len, big_endian).ok_or_else(|| "truncated object".to_string())
    };
    if object.get(..5) != Some(b"\x7fELF\x02") {
        return Err("not an ELF64 object".into());
    }
    let (shoff, shnum) = (get(0x28, 8)? as usize, get(0x3c, 2)? as usize);
    let header = |i: usize| shoff + i * 64;
    let names = get(header(get(0x3e, 2)? as usize) + 24, 8)? as usize;
    let mut text = None;
    for i in 0..shnum {
        let h = header(i);
        let name = names + get(h, 4)? as usize;
        let name = object
            .get(name..)
            .and_then(|s| s.split(|b| *b == 0).next())
            .unwrap_or_default();
        let (offset, size) = (get(h + 24, 8)? as usize, get(h + 32, 8)? as usize);
        match name {
            b".text" => text = object.get(offset..offset + size).map(<[u8]>::to_vec),
            b".rela.text" | b".rel.text" if size > 0 => {
                return Err("the assembled program needs relocations".into());
            }
            _ => {}
        }
    }
    text.ok_or_else(|| "no .text section".into())
}

/// A static executable: `text` at [`CODE_BASE`], where it starts, and the
/// writable `data` at [`DATA_BASE`].
pub fn executable(isa: &Isa, text: &[u8], data: &[u8]) -> Vec<u8> {
    let int = |value: u64, len: usize| {
        let bytes = value.to_be_bytes()[8 - len..].to_vec();
        if isa.big_endian {
            bytes
        } else {
            bytes.into_iter().rev().collect()
        }
    };
    let data_offset = (PAGE + text.len() as u64).next_multiple_of(PAGE);
    let mut out = b"\x7fELF\x02".to_vec();
    out.extend([if isa.big_endian { 2 } else { 1 }, 1, 0]);
    out.extend([0; 8]);
    let header: [(u64, usize); 13] = [
        (2, 2), // ET_EXEC
        (isa.elf_machine, 2),
        (1, 4),
        (CODE_BASE, 8),
        (64, 8), // program headers follow this header
        (0, 8),
        (isa.elf_flags, 4),
        (64, 2),
        (56, 2),
        (2, 2),
        (64, 2),
        (0, 2),
        (0, 2),
    ];
    out.extend(header.iter().flat_map(|&(v, n)| int(v, n)));
    const RX: u64 = 5;
    const RW: u64 = 6;
    for (flags, offset, address, size) in [
        (RX, PAGE, CODE_BASE, text.len() as u64),
        (RW, data_offset, DATA_BASE, data.len() as u64),
    ] {
        out.extend(int(1, 4)); // PT_LOAD
        out.extend(int(flags, 4));
        for v in [offset, address, address, size, size, PAGE] {
            out.extend(int(v, 8));
        }
    }
    out.resize(PAGE as usize, 0);
    out.extend_from_slice(text);
    out.resize(data_offset as usize, 0);
    out.extend_from_slice(data);
    out
}
