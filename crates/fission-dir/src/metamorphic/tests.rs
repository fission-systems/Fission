use super::*;

fn vn(space_id: u64, offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn op(seq_num: u32, opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num,
        opcode,
        address: 0x1000,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

/// A lifted `mov rax, [0x2000]; mov [0x3000], eax; ret` in Rust-Sleigh's
/// numbering, where space 3 is RAM. The tiny model once read space 3 as a
/// temporary (Ghidra's legacy numbering), so the load returned 0 and the
/// store vanished; the emulator cross-check caught it on a global read.
#[test]
fn rust_sleigh_space_3_is_ram_not_a_temporary() {
    let rax = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let eax = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![
                op(0, PcodeOpcode::Copy, Some(rax), vec![vn(3, 0x2000, 8)]),
                op(1, PcodeOpcode::Copy, Some(vn(3, 0x3000, 4)), vec![eax]),
                op(2, PcodeOpcode::Return, None, vec![Varnode::constant(0, 8)]),
            ],
        }],
    };
    let backing = |addr: u64| Some(if addr == 0x2000 { 7 } else { 0 });
    let run = run_pcode_tiny_model(
        &pcode,
        &[],
        &[],
        &TinyModelOptions {
            backing: Some(&backing),
            ..TinyModelOptions::default()
        },
    )
    .expect("runs");
    assert_eq!(run.register(0, 8), 7, "the global was read from memory");
    assert_eq!(
        run.stores.get(&0x3000),
        Some(&7),
        "the store to a direct memory operand is recorded"
    );
}

/// A 16-byte copy (an XMM register, `movdqu`) does not fit the tiny
/// model's `u64` arithmetic. It once stored the low 8 bytes and dropped the
/// rest; it must refuse instead.
#[test]
fn a_wide_value_is_refused_not_truncated() {
    let xmm = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0x1200, 16);
    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![
                op(0, PcodeOpcode::Copy, Some(vn(3, 0x3000, 16)), vec![xmm]),
                op(1, PcodeOpcode::Return, None, vec![Varnode::constant(0, 8)]),
            ],
        }],
    };
    let backing = |_: u64| Some(0u8);
    let result = run_pcode_tiny_model(
        &pcode,
        &[],
        &[],
        &TinyModelOptions {
            backing: Some(&backing),
            ..TinyModelOptions::default()
        },
    );
    assert_eq!(result, Err(PcodeEvalError::WideValue(16)));
}

/// The same space number in a legacy-numbered fixture is a temporary.
#[test]
fn legacy_space_3_stays_a_temporary() {
    let rax = vn(REGISTER_SPACE_ID, 0, 8);
    let tmp = vn(UNIQUE_SPACE_ID, 0x10, 8);
    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![
                op(
                    0,
                    PcodeOpcode::Copy,
                    Some(tmp.clone()),
                    vec![Varnode::constant(5, 8)],
                ),
                op(1, PcodeOpcode::Copy, Some(rax), vec![tmp]),
                op(2, PcodeOpcode::Return, None, vec![Varnode::constant(0, 8)]),
            ],
        }],
    };
    let run = run_pcode_tiny_model(&pcode, &[], &[], &TinyModelOptions::default()).expect("runs");
    assert_eq!(run.register(0, 8), 5);
    assert!(run.stores.is_empty(), "a temporary is not memory");
}

#[test]
fn sha256_matches_nist_abc_vector() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn precondition_rejects_address_sensitive_layout_shift() {
    assert!(
        check_binary_relation_precondition(
            RelationKind::BinaryOptLevel,
            &FixtureProperties::ADDRESS_SENSITIVE,
        )
        .is_ok()
    );
    assert!(
        check_binary_relation_precondition(
            RelationKind::BinaryLayoutShift,
            &FixtureProperties::ADDRESS_SENSITIVE,
        )
        .is_err()
    );
    assert!(
        check_binary_relation_precondition(
            RelationKind::BinaryOptLevel,
            &FixtureProperties {
                defined_unsigned_only: false,
                bounded_loops: true,
                address_sensitive: false,
            },
        )
        .is_err()
    );
}
