//! Xtensa instructions the spec or the runtime lifted wrongly, against the Xtensa ISA
//! Reference Manual. The spec rows are `scripts/sleigh/apply_xtensa_constants_and_special_registers.py`;
//! the L32R row is the runtime wrapping a computed address at the space's width. Encodings are
//! the manual's RRR, RSR, BRI8 and RI16 formats, little endian.

use fission_pcode_ir::{PcodeOp, PcodeOpcode};
use fission_sleigh::runtime::RuntimeSleighFrontend;

fn lift(bytes: [u8; 3], address: u64) -> Vec<PcodeOp> {
    let mut window = bytes.to_vec();
    window.extend_from_slice(&[0u8; 13]);
    RuntimeSleighFrontend::new_for_language("Xtensa:LE:32:default")
        .expect("Xtensa frontend")
        .decode_and_lift_with_len(&window, address)
        .unwrap_or_else(|err| panic!("lift {bytes:02x?}: {err:#}"))
        .0
}

fn constants(ops: &[PcodeOp]) -> Vec<u64> {
    ops.iter()
        .flat_map(|op| &op.inputs)
        .filter(|input| input.is_constant)
        .map(|input| input.offset)
        .collect()
}

#[test]
fn bgeui_compares_with_65536() {
    // bgeui a5, 65536, .+8
    let ops = lift([0xf6, 0x15, 0x04], 0x1000);
    assert!(constants(&ops).contains(&0x10000), "{ops:#?}");
}

#[test]
fn nsa_counts_the_redundant_sign_bits() {
    // nsa a5, a6
    let ops = lift([0x50, 0xe6, 0x40], 0x1000);
    let opcodes: Vec<PcodeOpcode> = ops.iter().map(|op| op.opcode).collect();
    for wanted in [
        PcodeOpcode::IntSRight,
        PcodeOpcode::IntXor,
        PcodeOpcode::IntSub,
    ] {
        assert!(opcodes.contains(&wanted), "{wanted:?} missing: {ops:#?}");
    }
}

#[test]
fn rsr_reads_the_sar_register_wsr_writes() {
    // wsr.sar a5 ; rsr.sar a5
    let written = lift([0x50, 0x03, 0x13], 0x1000);
    let read = lift([0x50, 0x03, 0x03], 0x1000);
    assert!(
        written
            .iter()
            .chain(&read)
            .all(|op| op.opcode != PcodeOpcode::CallOther),
        "{written:#?}\n{read:#?}"
    );
    let sar = written
        .last()
        .and_then(|op| op.output.clone())
        .expect("SAR");
    assert!(
        read.iter().any(|op| op
            .inputs
            .iter()
            .any(|input| (input.space_id, input.offset) == (sar.space_id, sar.offset))),
        "{read:#?}"
    );
}

#[test]
fn l32r_literal_address_wraps_at_32_bits() {
    // l32r a2, .-4: ((inst_start + 3) & ~3) + (0xffffffff << 2), a sum that relies on wrapping.
    let ops = lift([0x21, 0xff, 0xff], 0x0040_0004);
    let addresses: Vec<u64> = ops
        .iter()
        .flat_map(|op| &op.inputs)
        .filter(|input| !input.is_constant)
        .map(|input| input.offset)
        .collect();
    assert!(addresses.contains(&0x0040_0000), "{ops:#?}");
}
