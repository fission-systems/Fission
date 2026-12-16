//! `inst_start` and `inst_next` in a pattern expression are addresses in the
//! default space's addressable words (Ghidra: the instruction address's
//! addressable word offset), not bytes. For a byte-addressed default space
//! that is the same number; for the three executable families whose default
//! space has `wordsize=2` it is half, and every PC-relative target they
//! compute depends on it. Each expected target below follows the
//! architecture manual's formula, worked in the manual's PC units and then
//! read back as the byte offset Fission's varnodes carry.

use fission_pcode_ir::PcodeOpcode;
use fission_sleigh::runtime::RuntimeSleighFrontend;

/// The byte offset of the instruction's branch target (first input of its
/// final BRANCH or CBRANCH) and its display text.
fn branch_target(language: &str, bytes: &[u8], address: u64) -> (u64, String) {
    let frontend = RuntimeSleighFrontend::new_for_language(language).expect(language);
    let (ops, len) = frontend
        .decode_and_lift_with_len(bytes, address)
        .unwrap_or_else(|e| panic!("{language}: lift failed: {e:#}"));
    assert_eq!(len as usize, bytes.len(), "{language}: length");
    let branch = ops
        .iter()
        .rev()
        .find(|op| matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch))
        .unwrap_or_else(|| panic!("{language}: no branch in {ops:?}"));
    let text = frontend
        .decode_window(bytes, address, 1)
        .expect("decode")
        .remove(0)
        .instruction_text();
    (branch.inputs[0].offset, text)
}

/// AVR8 (`code` wordsize 2, PC counts 16-bit words). AVR Instruction Set
/// Manual, RJMP: `PC <- PC + k + 1`; BREQ (BRBS 1): `PC <- PC + k + 1` if Z.
#[test]
fn avr8_relative_branches_count_program_words() {
    // At byte 0x100, PC = 0x80 words; k = 8: target PC 0x89 = byte 0x112.
    // rjmp .+16: 1100 kkkk kkkk kkkk
    assert_eq!(
        branch_target("avr8:LE:16:default", &[0x08, 0xc0], 0x100),
        (0x112, "rjmp 0x112".to_string())
    );
    // breq .+16: 1111 00kk kkkk k001
    assert_eq!(
        branch_target("avr8:LE:16:default", &[0x41, 0xf0], 0x100).0,
        0x112
    );
}

/// PIC24 and dsPIC (`rom` wordsize 2, PC advances by 2 per 24-bit
/// instruction word). 16-bit MCU and DSC Programmer's Reference Manual, BRA
/// Expr: `PC + 2 + 2 * Slit16 -> PC`.
#[test]
fn pic24_and_dspic_bra_counts_program_counter_units() {
    // At byte 0x200, PC = 0x100; Slit16 = 8: target PC 0x112 = byte 0x224.
    for language in ["PIC-24F:LE:24:default", "dsPIC33F:LE:24:default"] {
        assert_eq!(
            branch_target(language, &[0x08, 0x00, 0x37, 0x00], 0x200),
            (0x224, "bra 0x112".to_string()),
            "{language}"
        );
    }
}

/// CP1600 (`ram` wordsize 2, 16-bit words). A branch is two words, the
/// opcode then the displacement, and a forward branch lands at the word
/// after the displacement plus the displacement (CP1600 manual; the
/// `branchdest16` constructor computes `inst_start + 2 + imm16`).
#[test]
fn cp1600_branch_counts_words() {
    // At byte 0x1000, word 0x800; displacement 8: target word 0x80a = byte 0x1014.
    assert_eq!(
        branch_target("CP1600:BE:16:default", &[0x02, 0x00, 0x00, 0x08], 0x1000),
        (0x1014, "b 0x80a".to_string())
    );
}
