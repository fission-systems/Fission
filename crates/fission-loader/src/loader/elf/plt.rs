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
//! - RISC-V: `auipc t3, hi; ld|lw t3, lo(t3); jalr t1, t3`.
//! - LoongArch: `pcalau12i $t3, hi; ld.d|ld.w $t3, $t3, lo; jirl $t1, $t3, 0`.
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
) -> Vec<PltEntry> {
    match machine {
        EM_X86_64 => decode_x86(base, bytes, true, None),
        EM_386 => decode_x86(base, bytes, false, got_plt),
        EM_AARCH64 => decode_aarch64(base, bytes),
        EM_ARM => decode_arm(base, bytes),
        EM_RISCV => decode_riscv(base, bytes),
        EM_LOONGARCH => decode_loongarch(base, bytes),
        _ => Vec::new(),
    }
}

fn word(bytes: &[u8], index: usize) -> Option<u32> {
    let at = index.checked_mul(4)?;
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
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

fn decode_arm(base: u64, bytes: &[u8]) -> Vec<PltEntry> {
    const AL: u32 = 0xe000_0000;
    let mut entries = Vec::new();
    for index in 0..bytes.len() / 4 {
        let Some(first) = word(bytes, index) else {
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
        while adds < 2 && word(bytes, cursor).is_some_and(|insn| insn & 0xffff_f000 == add_to_self)
        {
            offset = offset.wrapping_add(arm_immediate(word(bytes, cursor).unwrap_or(0)));
            cursor += 1;
            adds += 1;
        }
        let Some(load) = word(bytes, cursor) else {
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
        let entries = decode_entries(EM_AARCH64, 0x1000, &code, None);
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
        assert!(decode_entries(EM_AARCH64, 0x1000, &code, None).is_empty());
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
        let entries = decode_entries(EM_ARM, 0x4000, &code, None);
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
        assert!(decode_entries(EM_PPC64, 0x1000, &[0u8; 64], None).is_empty());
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
        let entries = decode_entries(EM_386, 0x1cb0, &code, Some(0x5ec0));
        assert_eq!(
            entries
                .iter()
                .map(|e| (e.address, e.got_slot))
                .collect::<Vec<_>>(),
            vec![(0x1cb0, 0x5ecc), (0x1cc0, 0x5ebc)]
        );
        // Without a known GOT base a PIC entry is not guessed at.
        assert!(decode_entries(EM_386, 0x1cb0, &code, None).is_empty());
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
            decode_entries(EM_LOONGARCH, 0x12000_0400, &la64, None),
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
            decode_entries(EM_LOONGARCH, 0x10020, &la32, None),
            vec![PltEntry {
                address: 0x10020,
                got_slot: 0x10ff8,
                size: 16,
            }]
        );
    }
}
