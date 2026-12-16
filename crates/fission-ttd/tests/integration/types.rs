//! Public-API tests for the `types` module.

use fission_ttd::*;

#[test]
fn a_vector_register_survives_a_round_trip() {
    let mut state = RegisterState::at(0);
    let zmm: Vec<u8> = (0..64u8).collect();
    state.set_bytes("ZMM0", &zmm);
    state.set("RAX", 7);
    assert_eq!(state.get_bytes("ZMM0").as_deref(), Some(&zmm[..]));
    // Too wide for the `u64` accessor, and it says so rather than
    // truncating to the low eight bytes.
    assert_eq!(state.get("ZMM0"), None);
    // And it is skipped by the word iterator for the same reason.
    assert_eq!(
        state.iter().collect::<Vec<_>>(),
        vec![("RAX", 7)],
        "a vector register leaked into the machine-word view"
    );
    assert_eq!(state.iter_all().count(), 2);
}

/// The distinction the old struct could not make.
#[test]
fn a_register_the_machine_does_not_have_is_absent_not_zero() {
    let aarch64 = RegisterState::at(0x401018).with("X0", 0x1f).with("SP", 0);
    assert_eq!(aarch64.get("RAX"), None);
    assert_eq!(aarch64.get("X0"), Some(0x1f));
    // Present and zero is its own answer.
    assert_eq!(aarch64.get("SP"), Some(0));
}

#[test]
fn names_are_matched_without_regard_to_case() {
    let state = RegisterState::at(0).with("RAX", 7);
    assert_eq!(state.get("rax"), Some(7));
    let mut state = state;
    state.set("rAx", 9);
    assert_eq!(state.len(), 1, "a re-set must not add a second entry");
    assert_eq!(state.get("RAX"), Some(9));
}

#[test]
fn gdb_numbering_does_not_invent_a_register() {
    assert_eq!(x86_64_register_name(0), Some("RAX"));
    assert_eq!(x86_64_register_name(16), Some("RIP"));
    assert_eq!(x86_64_register_name(18), None);

    assert_eq!(x86_register_name(0), Some("EAX"));
    assert_eq!(x86_register_name(4), Some("ESP"));
    assert_eq!(x86_register_name(5), Some("EBP"));
    assert_eq!(x86_register_name(8), Some("EIP"));
    assert_eq!(x86_register_name(16), None);

    assert_eq!(aarch64_register_name(0), Some("X0"));
    assert_eq!(aarch64_register_name(30), Some("X30"));
    assert_eq!(aarch64_register_name(31), Some("SP"));
    assert_eq!(aarch64_register_name(32), Some("PC"));
    assert_eq!(aarch64_register_name(34), None);
}

#[test]
fn equality_ignores_register_name_casing_and_insertion_order() {
    let a = RegisterState::at(0x401000).with("RAX", 7).with("RBX", 9);
    let b = RegisterState::at(0x401000).with("rbx", 9).with("rax", 7);
    assert_eq!(a, b);

    let mut c = a.clone();
    c.set("rAx", 8);
    assert_ne!(a, c);

    let diff_pc = RegisterState::at(0x401004).with("RAX", 7).with("RBX", 9);
    assert_ne!(a, diff_pc);

    let mut w1 = RegisterState::at(0);
    w1.set_bytes("XMM0", &[1, 2, 3, 4]);
    let mut w2 = RegisterState::at(0);
    w2.set_bytes("xmm0", &[1, 2, 3, 4]);
    assert_eq!(w1, w2);
}
