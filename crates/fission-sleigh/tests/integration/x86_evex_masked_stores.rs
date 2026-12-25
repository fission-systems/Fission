//! The p-code of EVEX instructions under an opmask. A memory destination is
//! written where a mask bit is set and is never read (Intel SDM Vol. 1,
//! 15.6.1): one element under a branch, more as one `masked_store` or
//! `compress_store` user operation. Each test fails against the spec without
//! `scripts/sleigh/apply_x86_evex_masked_stores.py`.
//!
//! What the stores do to memory is checked by execution in
//! `fission-emulator`'s `evex_masked_store` tests; these check the shape of the
//! p-code, and what execution cannot (a userop's operands and result).

use std::collections::BTreeMap;
use std::sync::Arc;

use fission_pcode_ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::RuntimeSleighFrontend;

fn lift_with_userops(bytes: &[u8]) -> (Vec<PcodeOp>, Arc<BTreeMap<u32, String>>) {
    let mut window = bytes.to_vec();
    window.extend_from_slice(&[0u8; 16]);
    let (ops, _, details) = RuntimeSleighFrontend::new_for_language("x86:LE:64:default")
        .expect("x86-64 frontend")
        .decode_and_lift_with_details(&window, 0x1000)
        .unwrap_or_else(|err| panic!("lift {bytes:02x?}: {err:#}"));
    (ops, details.userops)
}

fn lift(bytes: &[u8]) -> Vec<PcodeOp> {
    lift_with_userops(bytes).0
}

/// The name of the user operation `op` calls.
fn userop<'a>(op: &PcodeOp, userops: &'a BTreeMap<u32, String>) -> Option<&'a str> {
    if op.opcode != PcodeOpcode::CallOther {
        return None;
    }
    let index = u32::try_from(op.inputs.first()?.constant_val).ok()?;
    userops.get(&index).map(String::as_str)
}

fn count(ops: &[PcodeOp], opcode: PcodeOpcode) -> usize {
    ops.iter().filter(|op| op.opcode == opcode).count()
}

fn same_storage(a: &Varnode, b: &Varnode) -> bool {
    (a.space_id, a.offset) == (b.space_id, b.offset)
}

#[test]
fn a_masked_vector_store_is_one_operation_over_its_elements() {
    for (bytes, operation, elements, element_bytes) in [
        // vmovdqu32 [rdi]{k1}, zmm0
        (
            &[0x62, 0xf1, 0x7e, 0x49, 0x7f, 0x07][..],
            "masked_store",
            16,
            4,
        ),
        // vmovdqu8 [rdi]{k1}, zmm0
        (
            &[0x62, 0xf1, 0x7f, 0x49, 0x7f, 0x07][..],
            "masked_store",
            64,
            1,
        ),
        // vmovupd [rdi]{k1}, ymm0
        (
            &[0x62, 0xf1, 0xfd, 0x29, 0x11, 0x07][..],
            "masked_store",
            4,
            8,
        ),
        // vpcompressq [rdi]{k1}, ymm0
        (
            &[0x62, 0xf2, 0xfd, 0x29, 0x8b, 0x07][..],
            "compress_store",
            4,
            8,
        ),
        // vpmovwb [rdi]{k1}, xmm0
        (
            &[0x62, 0xf2, 0x7e, 0x09, 0x30, 0x07][..],
            "masked_store",
            8,
            1,
        ),
    ] {
        let (ops, userops) = lift_with_userops(bytes);
        let stores: Vec<&PcodeOp> = ops
            .iter()
            .filter(|op| userop(op, &userops) == Some(operation))
            .collect();
        let [store] = stores.as_slice() else {
            panic!("{bytes:02x?}: one {operation}: {ops:#?}");
        };
        assert!(store.output.is_none(), "{bytes:02x?}");
        let [_, _, value, mask, lane] = store.inputs.as_slice() else {
            panic!("{bytes:02x?}: {store:?}");
        };
        assert_eq!(lane.constant_val, element_bytes, "{bytes:02x?}");
        assert_eq!(
            i64::from(value.size),
            elements * element_bytes,
            "{bytes:02x?}"
        );
        assert!(!mask.is_constant && mask.size == 8, "{bytes:02x?}: K1");
        for opcode in [PcodeOpcode::Store, PcodeOpcode::Load, PcodeOpcode::CBranch] {
            assert_eq!(count(&ops, opcode), 0, "{bytes:02x?} {opcode:?}");
        }
    }
}

#[test]
fn a_masked_scalar_store_is_one_guarded_store() {
    // vmovsd [rdi]{k1}, xmm0
    let ops = lift(&[0x62, 0xf1, 0xff, 0x09, 0x11, 0x07]);
    assert_eq!(count(&ops, PcodeOpcode::Store), 1);
    assert_eq!(count(&ops, PcodeOpcode::CBranch), 1);
    assert_eq!(count(&ops, PcodeOpcode::Load), 0);
}

/// Merging keeps the destination's old elements, so the userop of a byte or
/// word compress or expand has to take it.
#[test]
fn a_masked_byte_compress_or_expand_takes_its_destination() {
    for (bytes, operation) in [
        // vpcompressb xmm1{k1}, xmm0
        (
            &[0x62, 0xf2, 0x7d, 0x09, 0x63, 0xc1][..],
            "vpcompressb_avx512_vbmi2",
        ),
        // vpcompressw ymm1{k1}, ymm0
        (
            &[0x62, 0xf2, 0xfd, 0x29, 0x63, 0xc1][..],
            "vpcompressw_avx512_vbmi2",
        ),
        // vpexpandb xmm1{k1}, xmm0
        (
            &[0x62, 0xf2, 0x7d, 0x09, 0x62, 0xc8][..],
            "vpexpandb_avx512_vbmi2",
        ),
        // vpexpandw zmm1{k1}, zmm0
        (
            &[0x62, 0xf2, 0xfd, 0x49, 0x62, 0xc8][..],
            "vpexpandw_avx512_vbmi2",
        ),
    ] {
        let (ops, userops) = lift_with_userops(bytes);
        let call = ops
            .iter()
            .find(|op| userop(op, &userops) == Some(operation))
            .unwrap_or_else(|| panic!("{bytes:02x?}: {operation}: {ops:#?}"));
        let [_, source, _, merge] = call.inputs.as_slice() else {
            panic!("{bytes:02x?}: source, mask and merge value: {call:?}");
        };
        // The destination is the register the result is written to.
        let destination = ops
            .last()
            .and_then(|op| op.output.as_ref())
            .expect("a result");
        assert!(!same_storage(source, destination), "{bytes:02x?}");
        assert!(
            ops.iter().any(|op| op.opcode == PcodeOpcode::Copy
                && op.output.as_ref().is_some_and(|o| same_storage(o, merge))
                && same_storage(&op.inputs[0], destination)),
            "{bytes:02x?}: the merge value is the destination: {ops:#?}"
        );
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
