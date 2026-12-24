//! The p-code of EVEX memory destinations under an opmask. Each element is
//! stored only when its mask bit is set and no element is read (Intel SDM
//! Vol. 1, 15.6.1). Each test fails against the spec without
//! `scripts/sleigh/apply_x86_evex_masked_stores.py`.
//!
//! What the stores do to memory is checked by execution in
//! `fission-emulator`'s `evex_masked_store` tests; these check the shape of the
//! p-code where execution cannot (a userop's result).

use fission_pcode_ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::RuntimeSleighFrontend;

fn lift(bytes: &[u8]) -> Vec<PcodeOp> {
    let mut window = bytes.to_vec();
    window.extend_from_slice(&[0u8; 16]);
    RuntimeSleighFrontend::new_for_language("x86:LE:64:default")
        .expect("x86-64 frontend")
        .decode_and_lift_with_len(&window, 0x1000)
        .unwrap_or_else(|err| panic!("lift {bytes:02x?}: {err:#}"))
        .0
}

fn count(ops: &[PcodeOp], opcode: PcodeOpcode) -> usize {
    ops.iter().filter(|op| op.opcode == opcode).count()
}

fn same_storage(a: &Varnode, b: &Varnode) -> bool {
    (a.space_id, a.offset) == (b.space_id, b.offset)
}

#[test]
fn a_masked_store_guards_each_element_and_reads_no_memory() {
    for (bytes, elements) in [
        // vmovdqu32 [rdi]{k1}, zmm0
        (&[0x62, 0xf1, 0x7e, 0x49, 0x7f, 0x07][..], 16),
        // vmovupd [rdi]{k1}, ymm0
        (&[0x62, 0xf1, 0xfd, 0x29, 0x11, 0x07][..], 4),
        // vpcompressq [rdi]{k1}, ymm0
        (&[0x62, 0xf2, 0xfd, 0x29, 0x8b, 0x07][..], 4),
        // vpmovwb [rdi]{k1}, xmm0
        (&[0x62, 0xf2, 0x7e, 0x09, 0x30, 0x07][..], 8),
    ] {
        let ops = lift(bytes);
        assert_eq!(count(&ops, PcodeOpcode::Store), elements, "{bytes:02x?}");
        assert_eq!(count(&ops, PcodeOpcode::CBranch), elements, "{bytes:02x?}");
        assert_eq!(count(&ops, PcodeOpcode::Load), 0, "{bytes:02x?}");
    }
}

/// An unmasked EVEX move is still one unconditional store.
#[test]
fn an_unmasked_store_stays_one_store() {
    // vmovdqu32 [rdi], zmm0 (EVEX.512, k0)
    let ops = lift(&[0x62, 0xf1, 0x7e, 0x48, 0x7f, 0x07]);
    assert_eq!(count(&ops, PcodeOpcode::Store), 1);
    assert_eq!(count(&ops, PcodeOpcode::CBranch), 0);
}

/// `VPMOVUSQD m64` with no mask stored a stale pseudo register over the
/// userop's result.
#[test]
fn an_unmasked_truncating_store_stores_the_userops_result() {
    // {evex} vpmovusqd [rdi], xmm0
    let ops = lift(&[0x62, 0xf2, 0x7e, 0x08, 0x15, 0x07]);
    let result = ops
        .iter()
        .find(|op| op.opcode == PcodeOpcode::CallOther)
        .and_then(|op| op.output.clone())
        .expect("a userop with a result");
    let stores: Vec<&PcodeOp> = ops
        .iter()
        .filter(|op| op.opcode == PcodeOpcode::Store)
        .collect();
    assert_eq!(stores.len(), 1);
    // The stored value is the low half of the userop's result.
    let value = stores[0].inputs.last().expect("stored value");
    assert!(
        same_storage(value, &result)
            || ops.iter().any(|op| op
                .output
                .as_ref()
                .is_some_and(|out| same_storage(out, value))
                && op.inputs.first().is_some_and(|i| same_storage(i, &result))),
        "stored {value:?}, userop wrote {result:?}: {ops:#?}"
    );
}
