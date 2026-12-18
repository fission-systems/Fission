//! A SIMD instruction whose memory operand cannot be read faults, as a CPU
//! does; it is not an op "nothing answered".
//!
//! `pmulhuw xmm0, [rip+disp]` lifts to a `CALLOTHER` whose second input is a
//! direct RAM varnode. The vector handler used to turn a failed read into
//! "not handled", which the interpreter counts as an unanswered userop and
//! runs past: the guest kept going with the destination unwritten instead of
//! taking the #PF a real CPU raises. Seen as `unhandled userop ["pmulhuw"]` on
//! out-of-buffer encodings in the native differential run. The same holds for
//! a userop whose *output* is memory (`vmovhps [mem], xmm`): a failed store is
//! a fault, not an op nothing answered.

use crate::userop_dispatch::x64_machine;

/// `pmulhuw xmm0, [rip+0x7fff0000]`: far from every mapped page.
const PMULHUW_UNMAPPED: [u8; 8] = [0x66, 0x0f, 0xe4, 0x05, 0x00, 0x00, 0xff, 0x7f];
/// `pmulhuw xmm0, [rip+0x20]`: inside the code page the machine maps.
const PMULHUW_MAPPED: [u8; 8] = [0x66, 0x0f, 0xe4, 0x05, 0x20, 0x00, 0x00, 0x00];

/// `vmovhps [rip+0x7fff0000], xmm0`: a store through a userop output.
const VMOVHPS_STORE_UNMAPPED: [u8; 8] = [0xc5, 0xf8, 0x17, 0x05, 0x00, 0x00, 0xff, 0x7f];
/// `vmovhps [rsp], xmm0`: the stack the Linux image maps.
const VMOVHPS_STORE_MAPPED: [u8; 5] = [0xc5, 0xf8, 0x17, 0x04, 0x24];

#[test]
fn an_unwritable_vector_store_is_a_guest_fault() {
    let mut emu = x64_machine(&VMOVHPS_STORE_UNMAPPED, 1);
    let outcome = emu.run();
    assert!(
        emu.metrics.unhandled_userops.is_empty(),
        "a store fault must not be counted as an unanswered userop: {:?}",
        emu.metrics.unhandled_userops
    );
    assert!(
        emu.last_fault.is_some() || emu.exit_signal.is_some(),
        "the store to an unmapped address was not a fault: outcome={outcome:?}"
    );
}

#[test]
fn a_writable_vector_store_still_runs() {
    let mut emu = x64_machine(&VMOVHPS_STORE_MAPPED, 1);
    emu.run().expect("a store inside the mapped page runs");
    assert!(emu.metrics.unhandled_userops.is_empty());
    assert_eq!(emu.inst_count, 1);
}

#[test]
fn an_unreadable_vector_memory_operand_is_a_guest_fault() {
    let mut emu = x64_machine(&PMULHUW_UNMAPPED, 1);
    let outcome = emu.run();
    assert!(
        emu.metrics.unhandled_userops.is_empty(),
        "a fault must not be counted as an unanswered userop: {:?}",
        emu.metrics.unhandled_userops
    );
    let faulted = outcome.is_err() || emu.last_fault.is_some() || emu.exit_signal.is_some();
    assert!(
        faulted,
        "the run went past an unreadable operand: inst_count={} outcome={outcome:?}",
        emu.inst_count
    );
}

#[test]
fn a_readable_vector_memory_operand_still_runs() {
    let mut emu = x64_machine(&PMULHUW_MAPPED, 1);
    emu.run().expect("readable operand runs");
    assert!(emu.metrics.unhandled_userops.is_empty());
    assert_eq!(emu.inst_count, 1);
    assert!(emu.last_fault.is_none() && emu.exit_signal.is_none());
}
