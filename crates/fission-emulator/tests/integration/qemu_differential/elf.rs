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

/// The contents of `.text` in an object. One with relocations against it is
/// refused: nothing links the harness's program.
pub fn text_section(object: &[u8], big_endian: bool) -> Result<Vec<u8>, String> {
    let get = |at: usize, len: usize| {
        uint(object, at, len, big_endian).ok_or_else(|| "truncated object".to_string())
    };
    // Where the two classes keep a field: e_shoff, e_shnum, the size of a
    // section header, and its sh_offset and sh_size.
    let (word, shoff, shnum, entry, at) = match object.get(..5) {
        Some(b"\x7fELF\x02") => (8, 0x28, 0x3c, 64, (24, 32)),
        Some(b"\x7fELF\x01") => (4, 0x20, 0x30, 40, (16, 20)),
        _ => return Err("not an ELF object".into()),
    };
    let names = get(shnum + 2, 2)? as usize;
    let (shoff, shnum) = (get(shoff, word)? as usize, get(shnum, 2)? as usize);
    let header = |i: usize| shoff + i * entry;
    let names = get(header(names) + at.0, word)? as usize;
    let mut text = None;
    for i in 0..shnum {
        let h = header(i);
        let name = names + get(h, 4)? as usize;
        let name = object
            .get(name..)
            .and_then(|s| s.split(|b| *b == 0).next())
            .unwrap_or_default();
        let (offset, size) = (get(h + at.0, word)? as usize, get(h + at.1, word)? as usize);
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
    let wide = isa.word_bytes == 8;
    let word = isa.word_bytes;
    let (header_size, entry) = if wide { (64, 56) } else { (52, 32) };
    let mut out = b"\x7fELF".to_vec();
    out.extend([1 + u8::from(wide), 1 + u8::from(isa.big_endian), 1, 0]);
    out.extend([0; 8]);
    let header: [(u64, usize); 13] = [
        (2, 2), // ET_EXEC
        (isa.elf_machine, 2),
        (1, 4),
        (CODE_BASE, word),
        (header_size, word), // program headers follow this header
        (0, word),
        (isa.elf_flags, 4),
        (header_size, 2),
        (entry, 2),
        (2, 2),
        (if wide { 64 } else { 40 }, 2),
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
        if wide {
            out.extend(int(flags, 4));
        }
        for v in [offset, address, address, size, size] {
            out.extend(int(v, word));
        }
        if !wide {
            out.extend(int(flags, 4));
        }
        out.extend(int(PAGE, word));
    }
    out.resize(PAGE as usize, 0);
    out.extend_from_slice(text);
    out.resize(data_offset as usize, 0);
    out.extend_from_slice(data);
    out
}
