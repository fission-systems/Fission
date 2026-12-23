//! Decoding the lazy-binding `.plt` entries of a linked ELF image: for each
//! entry, the address a call lands on and the GOT slot the entry jumps
//! through. Naming the entry (the slot's `JUMP_SLOT` relocation names the
//! symbol) is shared and lives with the caller; only the instruction
//! encodings differ per machine, and each is decoded from its own manual:
//!
//! - x86 / x86-64: `jmp *slot` (`ff 25`), 16-byte entries. A position-independent
//!   i386 entry is `jmp *disp32(%ebx)` (`ff a3`), `%ebx` holding the start of
//!   `.got.plt`.
//! - AArch64: `adrp x16, page; ldr x17, [x16, #off]; add x16, x16, #off;
//!   br x17`, optionally led by `bti c`.
//! - ARM: `add ip, pc, #a; add ip, ip, #b [; add ip, ip, #c];
//!   ldr pc, [ip, #off]!`.
//! - Thumb-2: `movw ip, #lo16; movt ip, #hi16; add ip, pc; ldr.w pc, [ip]`.
//! - RISC-V: `auipc t3, hi; ld|lw t3, lo(t3); jalr t1, t3`.
//! - LoongArch: `pcalau12i $t3, hi; ld.d|ld.w $t3, $t3, lo; jirl $t1, $t3, 0`.
//! - MIPS: `lui $t7, hi; lw|ld $t9, lo($t7); jr $t9`.
//! - s390x: `larl %r1, slot; lg %r1, disp(%r1); br %r1`.
//!
//! The resolver stub at the head of `.plt` (PLT0) jumps through a reserved GOT
//! slot no relocation names, so it never resolves to an import.

use super::*;

/// One `.plt` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PltEntry {
    /// Where a call to the entry lands.
    pub address: u64,
    /// The GOT slot the entry jumps through.
    pub got_slot: u64,
    pub size: u64,
}

/// The entries of the `.plt` section whose bytes are `bytes`, loaded at
/// `base`, for an image of `machine`. `got_plt` is the address of the image's
/// `.got.plt` (the i386 PIC base register's value). Empty for a machine with
/// no decoder.
pub(super) fn decode_entries(
    machine: u16,
    base: u64,
    bytes: &[u8],
    got_plt: Option<u64>,
    endian: Endian,
) -> Vec<PltEntry> {
    match machine {
        EM_X86_64 => decode_x86(base, bytes, true, None),
        EM_386 => decode_x86(base, bytes, false, got_plt),
        EM_AARCH64 => decode_aarch64(base, bytes),
        EM_ARM => {
            let mut entries = decode_arm(base, bytes, endian);
            entries.extend(decode_thumb2(base, bytes, endian));
            entries.sort_by_key(|e| e.address);
            entries.dedup_by_key(|e| e.address);
            entries
        }
        EM_RISCV => decode_riscv(base, bytes),
        EM_LOONGARCH => decode_loongarch(base, bytes),
        EM_MIPS => decode_mips(base, bytes, endian),
        EM_S390 => decode_s390x(base, bytes),
        _ => Vec::new(),
    }
}

fn word(bytes: &[u8], index: usize) -> Option<u32> {
    word_with_endian(bytes, index, Endian::Little)
}

fn word_with_endian(bytes: &[u8], index: usize, endian: Endian) -> Option<u32> {
    let at = index.checked_mul(4)?;
    let raw: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u32::from_le_bytes(raw),
        Endian::Big => u32::from_be_bytes(raw),
    })
}

fn halfword_with_endian(bytes: &[u8], offset: usize, endian: Endian) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(offset..offset + 2)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u16::from_le_bytes(raw),
        Endian::Big => u16::from_be_bytes(raw),
    })
}

/// `jmp *disp32(%ebx)` anywhere in an entry: `ff a3` and a signed 32-bit
/// displacement from the GOT base held in `%ebx`.
fn decode_pic_slot(entry: &[u8], got_plt: u64) -> Option<u64> {
    let at = entry.windows(2).position(|w| w == [0xff, 0xa3])?;
    let disp = i32::from_le_bytes(entry.get(at + 2..at + 6)?.try_into().ok()?);
    Some(got_plt.wrapping_add_signed(i64::from(disp)))
}

fn decode_x86(base: u64, bytes: &[u8], rip_relative: bool, got_plt: Option<u64>) -> Vec<PltEntry> {
    const ENTRY_SIZE: usize = 16;
    bytes
        .chunks_exact(ENTRY_SIZE)
        .enumerate()
        .filter_map(|(index, entry)| {
            let address = base.wrapping_add((index * ENTRY_SIZE) as u64);
            Some(PltEntry {
                address,
                got_slot: decode_plt_stub_got_slot(address, entry, rip_relative)
                    .or_else(|| decode_pic_slot(entry, got_plt?))?,
                size: ENTRY_SIZE as u64,
            })
        })
        .collect()
}

fn sign_extend(value: u32, bits: u32) -> i64 {
    (i64::from(value) << (64 - bits)) >> (64 - bits)
}

/// `adrp xD, page` / `ldr xT, [xN, #imm]` (64-bit, unsigned offset) / `bti c`.
fn decode_aarch64(base: u64, bytes: &[u8]) -> Vec<PltEntry> {
    const BTI_C: u32 = 0xd503_245f;
    let mut entries = Vec::new();
    for index in 0..bytes.len() / 4 {
        let (Some(adrp), Some(ldr)) = (word(bytes, index), word(bytes, index + 1)) else {
            continue;
        };
        if adrp & 0x9f00_0000 != 0x9000_0000 || ldr & 0xffc0_0000 != 0xf940_0000 {
            continue;
        }
        let page_register = adrp & 0x1f;
        if (ldr >> 5) & 0x1f != page_register {
            continue;
        }
        // The entry ends in `br` of the register the `ldr` filled.
        let target_register = ldr & 0x1f;
        let ends_in_br = (index + 2..index + 4)
            .filter_map(|at| word(bytes, at))
            .any(|insn| insn == (0xd61f_0000 | (target_register << 5)));
        if !ends_in_br {
            continue;
        }
        let adrp_address = base.wrapping_add((index * 4) as u64);
        let immediate = (((adrp >> 5) & 0x7_ffff) << 2) | ((adrp >> 29) & 3);
        let page = (adrp_address & !0xfff).wrapping_add_signed(sign_extend(immediate, 21) << 12);
        let got_slot = page.wrapping_add(u64::from((ldr >> 10) & 0xfff) << 3);
        // A call lands on a leading `bti c`, when the linker emitted one.
        let has_bti = index > 0 && word(bytes, index - 1) == Some(BTI_C);
        let lead = if has_bti { 4 } else { 0 };
        entries.push(PltEntry {
            address: adrp_address - lead,
            got_slot,
            size: 16 + lead,
        });
    }
    entries
}

/// An ARM data-processing immediate: an 8-bit value rotated right by twice
/// the 4-bit rotation field.
fn arm_immediate(insn: u32) -> u64 {
    u64::from((insn & 0xff).rotate_right(((insn >> 8) & 0xf) * 2))
}

fn decode_arm(base: u64, bytes: &[u8], endian: Endian) -> Vec<PltEntry> {
    const AL: u32 = 0xe000_0000;
    let mut entries = Vec::new();
    for index in 0..bytes.len() / 4 {
        let Some(first) = word_with_endian(bytes, index, endian) else {
            continue;
        };
        // `add Rd, pc, #imm`, condition always.
        if first & 0xffff_0000 != AL | 0x028f_0000 {
            continue;
        }
        let register = (first >> 12) & 0xf;
        let add_to_self = AL | 0x0280_0000 | (register << 16) | (register << 12);
        let mut offset = arm_immediate(first);
        let mut cursor = index + 1;
        // One or two `add Rd, Rd, #imm`, then the `ldr pc, [Rd, #off]!`.
        let mut adds = 0;
        while adds < 2
            && word_with_endian(bytes, cursor, endian)
                .is_some_and(|insn| insn & 0xffff_f000 == add_to_self)
        {
            offset = offset.wrapping_add(arm_immediate(
                word_with_endian(bytes, cursor, endian).unwrap_or(0),
            ));
            cursor += 1;
            adds += 1;
        }
        let Some(load) = word_with_endian(bytes, cursor, endian) else {
            continue;
        };
        // `ldr pc, [Rd, #+-imm12]!`: P=1, B=0, W=1, L=1, Rt=pc.
        if adds == 0 || load & 0xff70_f000 != AL | 0x0530_f000 || (load >> 16) & 0xf != register {
            continue;
        }
        let displacement = u64::from(load & 0xfff);
        let address = base.wrapping_add((index * 4) as u64);
        // `pc` reads as the instruction's address plus 8.
        let from = address.wrapping_add(8).wrapping_add(offset);
        let got_slot = if load & (1 << 23) != 0 {
            from.wrapping_add(displacement)
        } else {
            from.wrapping_sub(displacement)
        };
        entries.push(PltEntry {
            address,
            got_slot,
            size: ((cursor - index + 1) * 4) as u64,
        });
    }
    entries
}

/// `auipc rd, hi; ld|lw rd, lo(rd); jalr x, rd`.
fn decode_riscv(base: u64, bytes: &[u8]) -> Vec<PltEntry> {
    let mut entries = Vec::new();
    for index in 0..bytes.len() / 4 {
        let (Some(auipc), Some(load), Some(jump)) = (
            word(bytes, index),
            word(bytes, index + 1),
            word(bytes, index + 2),
        ) else {
            continue;
        };
        let register = (auipc >> 7) & 0x1f;
        let is_auipc = auipc & 0x7f == 0x17;
        // `lw` (funct3 2) or `ld` (funct3 3) from the register `auipc` set,
        // into the same register.
        let is_load = load & 0x7f == 0x03
            && matches!((load >> 12) & 7, 2 | 3)
            && (load >> 15) & 0x1f == register
            && (load >> 7) & 0x1f == register;
        // `jalr rd', 0(register)`.
        let is_jump = jump & 0x7f == 0x67
            && (jump >> 12) & 7 == 0
            && (jump >> 15) & 0x1f == register
            && (jump >> 20) == 0;
        if !(is_auipc && is_load && is_jump) {
            continue;
        }
        let address = base.wrapping_add((index * 4) as u64);
        let high = i64::from((auipc & 0xffff_f000) as i32);
        let low = sign_extend(load >> 20, 12);
        entries.push(PltEntry {
            address,
            got_slot: address.wrapping_add_signed(high).wrapping_add_signed(low),
            size: 16,
        });
    }
    entries
}

/// `pcalau12i rd, si20; ld.d|ld.w rd, rd, si12; jirl rd', rd, 0`.
fn decode_loongarch(base: u64, bytes: &[u8]) -> Vec<PltEntry> {
    let mut entries = Vec::new();
    for index in 0..bytes.len() / 4 {
        let (Some(pcala), Some(load), Some(jump)) = (
            word(bytes, index),
            word(bytes, index + 1),
            word(bytes, index + 2),
        ) else {
            continue;
        };
        // `pcalau12i rd, si20` (op25_31 = 0x0d)
        if pcala & 0xfe00_0000 != 0x1a00_0000 {
            continue;
        }
        let register = pcala & 0x1f;
        // `ld.w` (op22_31 = 0xa2) or `ld.d` (op22_31 = 0xa3) with rj == rd == register
        let load_op = load >> 22;
        let is_load = matches!(load_op, 0xa2 | 0xa3)
            && (load & 0x1f) == register
            && ((load >> 5) & 0x1f) == register;
        // `jirl rd', register, 0` (op26_31 = 0x13, rj = register, offs16 = 0)
        let is_jump = jump & 0xfc00_0000 == 0x4c00_0000
            && ((jump >> 5) & 0x1f) == register
            && ((jump >> 10) & 0xffff) == 0;
        if !(is_load && is_jump) {
            continue;
        }
        let address = base.wrapping_add((index * 4) as u64);
        let page =
            (address & !0xfff).wrapping_add_signed(sign_extend((pcala >> 5) & 0xf_ffff, 20) << 12);
        let low = sign_extend((load >> 10) & 0xfff, 12);
        entries.push(PltEntry {
            address,
            got_slot: page.wrapping_add_signed(low),
            size: 16,
        });
    }
    entries
}

/// Decode Thumb-2 `movw Rd, #lo16; movt Rd, #hi16; add Rd, pc; ldr.w pc, [Rd]`.
fn decode_thumb_mov_imm16(hw1: u16, hw2: u16) -> Option<(u16, u16, bool)> {
    let is_movw = (hw1 & 0xfbf0) == 0xf240;
    let is_movt = (hw1 & 0xfbf0) == 0xf2c0;
    if !(is_movw || is_movt) || (hw2 & 0x8000) != 0 {
        return None;
    }
    let imm4 = u32::from(hw1 & 0x000f);
    let i = u32::from((hw1 >> 10) & 0x1);
    let imm3 = u32::from((hw2 >> 12) & 0x7);
    let rd = (hw2 >> 8) & 0xf;
    let imm8 = u32::from(hw2 & 0x00ff);
    let imm16 = ((imm4 << 12) | (i << 11) | (imm3 << 8) | imm8) as u16;
    Some((rd, imm16, is_movt))
}

fn decode_thumb2(base: u64, bytes: &[u8], endian: Endian) -> Vec<PltEntry> {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    while offset + 14 <= bytes.len() {
        let (Some(w0), Some(w1), Some(t0), Some(t1), Some(add), Some(l0), Some(l1)) = (
            halfword_with_endian(bytes, offset, endian),
            halfword_with_endian(bytes, offset + 2, endian),
            halfword_with_endian(bytes, offset + 4, endian),
            halfword_with_endian(bytes, offset + 6, endian),
            halfword_with_endian(bytes, offset + 8, endian),
            halfword_with_endian(bytes, offset + 10, endian),
            halfword_with_endian(bytes, offset + 12, endian),
        ) else {
            break;
        };
        let (Some((rd_w, lo16, false)), Some((rd_t, hi16, true))) = (
            decode_thumb_mov_imm16(w0, w1),
            decode_thumb_mov_imm16(t0, t1),
        ) else {
            offset += 2;
            continue;
        };
        if rd_w != rd_t {
            offset += 2;
            continue;
        }
        // `add Rd, pc` (T2 16-bit encoding: 01000100 D 1111 Rd)
        let expected_add = 0x4478 | ((rd_w & 0x8) << 4) | (rd_w & 0x7);
        // `ldr.w pc, [Rd, #imm12]`
        let expected_ldr0 = 0xf8d0 | rd_w;
        if add != expected_add || l0 != expected_ldr0 || (l1 & 0xf000) != 0xf000 {
            offset += 2;
            continue;
        }
        let add_addr = base.wrapping_add((offset + 8) as u64);
        let disp = u32::from(hi16) << 16 | u32::from(lo16);
        let ldr_off = u64::from(l1 & 0x0fff);
        // On Thumb-2, `add Rd, pc` reads `add_addr + 4`.
        let got_slot = add_addr
            .wrapping_add(4)
            .wrapping_add_signed(i64::from(disp as i32))
            .wrapping_add(ldr_off);
        entries.push(PltEntry {
            address: base.wrapping_add(offset as u64),
            got_slot,
            size: 16,
        });
        offset += 14;
    }
    entries
}

/// `lui rd, hi; lw|ld t9, lo(rd); jr t9`.
fn decode_mips(base: u64, bytes: &[u8], endian: Endian) -> Vec<PltEntry> {
    let mut entries = Vec::new();
    for index in 0..bytes.len() / 4 {
        let (Some(lui), Some(load), Some(jump)) = (
            word_with_endian(bytes, index, endian),
            word_with_endian(bytes, index + 1, endian),
            word_with_endian(bytes, index + 2, endian),
        ) else {
            continue;
        };
        // `lui rt, imm16`: opcode 0x0f, rs = 0
        if (lui >> 21) != (0x0f << 5) {
            continue;
        }
        let page_reg = (lui >> 16) & 0x1f;
        // `lw` (0x23) or `ld` (0x37) from page_reg into target_reg
        let load_op = load >> 26;
        if !matches!(load_op, 0x23 | 0x37) || ((load >> 21) & 0x1f) != page_reg {
            continue;
        }
        let target_reg = (load >> 16) & 0x1f;
        // `jr rs`: SPECIAL (0), rs = target_reg, rt = 0, rd = 0, funct = 8
        let expected_jr = (target_reg << 21) | 0x08;
        if jump != expected_jr {
            continue;
        }
        let high = i64::from(((lui & 0xffff) << 16) as i32);
        let low = sign_extend(load & 0xffff, 16);
        entries.push(PltEntry {
            address: base.wrapping_add((index * 4) as u64),
            got_slot: (high.wrapping_add(low)) as u64,
            size: 16,
        });
    }
    entries
}

/// s390x 64-bit big-endian `.plt`: `larl %r1, slot; lg %r1, disp(%r1); br %r1`.
fn decode_s390x(base: u64, bytes: &[u8]) -> Vec<PltEntry> {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    while offset + 14 <= bytes.len() {
        let Some(chunk) = bytes.get(offset..offset + 14) else {
            break;
        };
        // `larl %r1, ri32`: C0 10 <ri32_be>
        // `lg %r1, disp(%r1)`: E3 10 1 <dl12> <dh8> 04 (with base=%r1, index=0)
        // `br %r1`: 07 F1
        if chunk[0] == 0xc0
            && chunk[1] == 0x10
            && chunk[6] == 0xe3
            && chunk[7] == 0x10
            && (chunk[8] & 0xf0) == 0x10
            && chunk[11] == 0x04
            && chunk[12] == 0x07
            && chunk[13] == 0xf1
        {
            let ri32 = i32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            let dl = u32::from(chunk[8] & 0x0f) << 8 | u32::from(chunk[9]);
            let dh = u32::from(chunk[10]) << 12;
            let disp20 = sign_extend(dh | dl, 20);
            let address = base.wrapping_add(offset as u64);
            let target = address
                .wrapping_add_signed(i64::from(ri32).wrapping_mul(2))
                .wrapping_add_signed(disp20);
            entries.push(PltEntry {
                address,
                got_slot: target,
                size: 14,
            });
            offset += 14;
        } else {
            offset += 2;
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    /// A linker that emits `bti c` first makes the call land on it: the entry
    /// starts there and is four bytes longer.
    #[test]
    fn an_aarch64_entry_led_by_bti_starts_at_the_bti() {
        // bti c; adrp x16, +1 page; ldr x17, [x16, #8]; add x16, x16, #8; br x17
        let code = words(&[
            0xd503_245f,
            0xb000_0010,
            0xf940_0611,
            0x9100_2210,
            0xd61f_0220,
        ]);
        // adrp x16 with immlo=1: 0x9000_0010 | (1 << 29) = 0xb000_0010.
        let entries = decode_entries(EM_AARCH64, 0x1000, &code, None, Endian::Little);
        assert_eq!(
            entries,
            vec![PltEntry {
                address: 0x1000,
                // page(0x1004) = 0x1000, + 1 page, + imm12 (1) * 8.
                got_slot: 0x2008,
                size: 20,
            }]
        );
    }

    /// An `adrp`/`ldr` pair that does not end in `br` of the loaded register is
    /// ordinary code, not an entry.
    #[test]
    fn an_aarch64_adrp_ldr_pair_without_a_branch_is_not_an_entry() {
        let code = words(&[0x9000_0010, 0xf940_0611, 0x9100_2210, 0xd503_201f]);
        assert!(decode_entries(EM_AARCH64, 0x1000, &code, None, Endian::Little).is_empty());
    }

    /// `ldr pc, [ip, #-imm]!` (U clear) subtracts, and a second `add` adds a
    /// further term (the long ARM PLT form).
    #[test]
    fn an_arm_entry_with_two_adds_and_a_negative_offset_is_decoded() {
        let code = words(&[
            0xe28f_c600, // add ip, pc, #0, #12   (imm 0)
            0xe28c_ca01, // add ip, ip, #0x1000   (imm8=1 ror 20)
            0xe28c_ca02, // add ip, ip, #0x2000   (imm8=2 ror 20)
            0xe53c_f010, // ldr pc, [ip, #-0x10]!
        ]);
        let entries = decode_entries(EM_ARM, 0x4000, &code, None, Endian::Little);
        assert_eq!(
            entries,
            vec![PltEntry {
                address: 0x4000,
                // 0x4000 + 8 + 0x1000 + 0x2000 - 0x10
                got_slot: 0x6ff8,
                size: 16,
            }]
        );
    }

    #[test]
    fn a_machine_without_a_decoder_has_no_entries() {
        assert!(decode_entries(EM_PPC64, 0x1000, &[0u8; 64], None, Endian::Big).is_empty());
    }

    /// i386 PIC entry `jmp *0xc(%ebx); push $0; jmp plt0` and the resolver
    /// stub `push 4(%ebx); jmp *8(%ebx)`: only the first names a slot a
    /// relocation can fill, but both decode against the `.got.plt` base.
    #[test]
    fn an_i386_pic_entry_jumps_through_the_got_base_register() {
        let mut code = vec![
            0xff, 0xa3, 0x0c, 0, 0, 0, 0x68, 0, 0, 0, 0, 0xe9, 0xe0, 0xff, 0xff, 0xff,
        ];
        code.extend_from_slice(&[
            0xff, 0xa3, 0xfc, 0xff, 0xff, 0xff, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
            0x90, 0x90,
        ]);
        let entries = decode_entries(EM_386, 0x1cb0, &code, Some(0x5ec0), Endian::Little);
        assert_eq!(
            entries
                .iter()
                .map(|e| (e.address, e.got_slot))
                .collect::<Vec<_>>(),
            vec![(0x1cb0, 0x5ecc), (0x1cc0, 0x5ebc)]
        );
        // Without a known GOT base a PIC entry is not guessed at.
        assert!(decode_entries(EM_386, 0x1cb0, &code, None, Endian::Little).is_empty());
    }

    #[test]
    fn loongarch_plt_stub_decodes_ld_d_and_ld_w_got_slots() {
        // pcalau12i $t3 (r15), +2 pages; ld.d $t3, $t3, 0x20; jirl $t1 (r13), $t3, 0; nop
        let la64 = words(&[
            0x1a00_0000 | (2 << 5) | 15,
            0x28c0_0000 | (0x20 << 10) | (15 << 5) | 15,
            0x4c00_0000 | (15 << 5) | 13,
            0x0340_0000,
        ]);
        assert_eq!(
            decode_entries(EM_LOONGARCH, 0x12000_0400, &la64, None, Endian::Little),
            vec![PltEntry {
                address: 0x12000_0400,
                got_slot: 0x12000_2020,
                size: 16,
            }]
        );

        // Negative lo12: ld.w $t3, $t3, -8 from page +1 -> 0x10ff8
        let neg_lo = (-8i32 as u32) & 0xfff;
        let la32 = words(&[
            0x1a00_0000 | (1 << 5) | 15,
            0x2880_0000 | (neg_lo << 10) | (15 << 5) | 15,
            0x4c00_0000 | (15 << 5) | 13,
            0x0340_0000,
        ]);
        assert_eq!(
            decode_entries(EM_LOONGARCH, 0x10020, &la32, None, Endian::Little),
            vec![PltEntry {
                address: 0x10020,
                got_slot: 0x10ff8,
                size: 16,
            }]
        );
    }

    #[test]
    fn thumb2_mips_and_s390x_plt_stubs_decode() {
        // Thumb-2 from `llvm-mc -triple=thumbv7-linux-gnueabihf`:
        // movw r12, #0x1234; movt r12, #0x0001; add r12, pc; ldr.w pc, [r12]
        let thumb2 = [
            0x41, 0xf2, 0x34, 0x2c, 0xc0, 0xf2, 0x01, 0x0c, 0xfc, 0x44, 0xdc, 0xf8, 0x00, 0xf0,
            0x00, 0xbf,
        ];
        assert_eq!(
            decode_entries(EM_ARM, 0x1000, &thumb2, None, Endian::Little),
            vec![PltEntry {
                address: 0x1000,
                // add_addr (0x1008) + 4 + 0x0001_1234
                got_slot: 0x12240,
                size: 16,
            }]
        );

        // MIPS big-endian from `llvm-mc -triple=mips-linux-gnu`:
        // lui $15, 1; lw $25, 0x20($15); jr $25; nop
        let mips_be: Vec<u8> = [0x3c0f_0001u32, 0x8df9_0020, 0x0320_0008, 0x0000_0000]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect();
        assert_eq!(
            decode_entries(EM_MIPS, 0x400500, &mips_be, None, Endian::Big),
            vec![PltEntry {
                address: 0x400500,
                got_slot: 0x10020,
                size: 16,
            }]
        );

        // s390x big-endian from `llvm-mc -triple=s390x-linux-gnu`:
        // larl %r1, .+0x100 (ri32=0x80); lg %r1, 0(%r1); br %r1
        let s390x = [
            0xc0, 0x10, 0x00, 0x00, 0x00, 0x80, 0xe3, 0x10, 0x10, 0x00, 0x00, 0x04, 0x07, 0xf1,
        ];
        assert_eq!(
            decode_entries(EM_S390, 0x1000, &s390x, None, Endian::Big),
            vec![PltEntry {
                address: 0x1000,
                got_slot: 0x1100,
                size: 14,
            }]
        );
    }
}
