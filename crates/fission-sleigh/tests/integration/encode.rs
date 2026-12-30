//! Encoding instructions from the compiled `.sla` data. Expected bytes are
//! `llvm-mc`'s.

use fission_sleigh::runtime::{
    reads_as, Alias, EncodeError, Encoder, InstructionRequest, Operand, ReadsAs, Required,
    RuntimeSleighFrontend,
};

/// AArch64 prints an `add` of `#0` to or from `sp` as `mov`.
const MOV_FROM_ADD: Alias<'static> = Alias {
    mnemonic: "mov",
    syntax: "{0}, {1}",
    requires: &[(2, Required::Immediate(0))],
};
/// AArch64 prints an offset of zero as no offset.
const LDR_BARE: Alias<'static> = Alias {
    mnemonic: "ldr",
    syntax: "{0}, [{1}]",
    requires: &[(2, Required::Immediate(0))],
};
const MV: Alias<'static> = Alias {
    mnemonic: "mv",
    syntax: "{0}, {1}",
    requires: &[(2, Required::Immediate(0))],
};
const LI: Alias<'static> = Alias {
    mnemonic: "li",
    syntax: "{0}, {2}",
    requires: &[(1, Required::Register("zero"))],
};

fn request<'a>(
    mnemonic: &'a str,
    syntax: &'a str,
    operands: &'a [Operand],
    accept_aliases: &'a [Alias<'a>],
) -> InstructionRequest<'a> {
    InstructionRequest {
        mnemonic,
        syntax,
        operands,
        accept_aliases,
    }
}

/// The word `request` encodes to at `0x1000`.
fn word(encoder: &Encoder, request: &InstructionRequest<'_>) -> Result<u32, EncodeError> {
    encoder
        .encode(request, 0x1000)
        .map(|encoded| u32::from_le_bytes(encoded.bytes.try_into().expect("one word")))
}

fn reg(name: &str) -> Operand {
    Operand::Register(name.into())
}

fn imm(value: i64) -> Operand {
    Operand::Immediate(value)
}

fn at(target: u64) -> Operand {
    Operand::Address(target)
}

fn encoder(language: &str) -> Encoder {
    Encoder::new(&RuntimeSleighFrontend::new_for_language(language).unwrap()).unwrap()
}

fn riscv() -> Encoder {
    encoder("RISCV:LE:64:default")
}

#[track_caller]
fn check(encoder: &Encoder, mnemonic: &str, syntax: &str, operands: &[Operand], bytes: [u8; 4]) {
    let request = InstructionRequest {
        mnemonic,
        syntax,
        operands,
        accept_aliases: &[],
    };
    let got = encoder.encode(&request, 0x1000).map(|e| e.bytes);
    assert_eq!(got, Ok(bytes.to_vec()), "{mnemonic} {syntax}");
}

#[test]
fn riscv_instructions_match_llvm() {
    let e = riscv();
    let three = "{}, {}, {}";
    check(
        &e,
        "add",
        three,
        &[reg("t0"), reg("t1"), reg("t2")],
        [0xb3, 0x02, 0x73, 0x00],
    );
    check(
        &e,
        "addi",
        three,
        &[reg("sp"), reg("sp"), imm(-16)],
        [0x13, 0x01, 0x01, 0xff],
    );
    check(
        &e,
        "ld",
        "{}, {}({})",
        &[reg("t0"), imm(16), reg("sp")],
        [0x83, 0x32, 0x01, 0x01],
    );
    check(
        &e,
        "sd",
        "{}, {}({})",
        &[reg("ra"), imm(8), reg("sp")],
        [0x23, 0x34, 0x11, 0x00],
    );
    check(
        &e,
        "slli",
        three,
        &[reg("t0"), reg("t0"), imm(12)],
        [0x93, 0x92, 0xc2, 0x00],
    );
    check(
        &e,
        "addiw",
        three,
        &[reg("t0"), reg("t0"), imm(-1)],
        [0x9b, 0x82, 0xf2, 0xff],
    );
    check(
        &e,
        "lui",
        "{}, {}",
        &[reg("t0"), imm(0x12)],
        [0xb7, 0x22, 0x01, 0x00],
    );
    check(
        &e,
        "beq",
        three,
        &[reg("t0"), reg("t1"), at(0x1010)],
        [0x63, 0x88, 0x62, 0x00],
    );
    check(
        &e,
        "jal",
        "{}, {}",
        &[reg("ra"), at(0x0ff8)],
        [0xef, 0xf0, 0x9f, 0xff],
    );
    check(&e, "ebreak", "", &[], [0x73, 0x00, 0x10, 0x00]);
}

/// The sweep passes the decoder's own operand text as the syntax.
#[test]
fn operands_may_be_written_in_the_syntax() {
    check(&riscv(), "ld", "t0,0x10(sp)", &[], [0x83, 0x32, 0x01, 0x01]);
}

#[test]
fn values_outside_a_field_are_refused_at_its_edge() {
    let e = riscv();
    let run = |mnemonic, syntax, operands: &[Operand]| {
        let request = InstructionRequest {
            mnemonic,
            syntax,
            operands,
            accept_aliases: &[],
        };
        e.encode(&request, 0x1000)
    };
    let addi = |value| run("addi", "{}, {}, {}", &[reg("t0"), reg("t1"), imm(value)]);
    assert!(addi(2047).is_ok() && addi(-2048).is_ok());
    assert_eq!(
        addi(2048).unwrap_err(),
        EncodeError::NotRepresentable { operand: 2 }
    );
    assert_eq!(
        addi(-2049).unwrap_err(),
        EncodeError::NotRepresentable { operand: 2 }
    );
    for target in [0x1011, 0x2000] {
        let error = run("beq", "{}, {}, {}", &[reg("t0"), reg("t1"), at(target)]).unwrap_err();
        assert_eq!(error, EncodeError::NotRepresentable { operand: 2 });
    }
    assert_eq!(
        run("frob", "", &[]).unwrap_err(),
        EncodeError::UnknownMnemonic("frob".into())
    );
    assert_eq!(
        run("add", "{}, {}, {}", &[reg("t0"), reg("t1"), reg("q7")]).unwrap_err(),
        EncodeError::NoMatchingSyntax
    );
}

#[test]
fn a_branch_that_wraps_below_zero_encodes() {
    let operands = [reg("ra"), at(0u64.wrapping_sub(8))];
    let request = InstructionRequest {
        mnemonic: "jal",
        syntax: "{}, {}",
        operands: &operands,
        accept_aliases: &[],
    };
    assert_eq!(
        riscv().encode(&request, 0).map(|e| e.bytes),
        Ok(vec![0xef, 0xf0, 0x9f, 0xff])
    );
}

#[test]
fn a_more_specific_reading_is_an_error_unless_listed() {
    let e = riscv();
    let operands = [reg("t0"), reg("t1"), imm(0)];
    let mut request = InstructionRequest {
        mnemonic: "addi",
        syntax: "{}, {}, {}",
        operands: &operands,
        accept_aliases: &[],
    };
    assert_eq!(
        e.encode(&request, 0).unwrap_err(),
        EncodeError::Shadowed {
            decoded_as: "mv".into()
        }
    );
    request.accept_aliases = &[MV];
    let encoded = e.encode(&request, 0).unwrap();
    assert_eq!(
        (encoded.bytes, encoded.decoded.mnemonic.as_str()),
        (vec![0x93, 0x02, 0x03, 0x00], "mv")
    );
}

fn aarch64() -> Encoder {
    encoder("AARCH64:LE:64:v8A")
}

/// AArch64 reaches its instructions through a root constructor that sets
/// context and recurses into the root table.
#[test]
fn aarch64_instructions_match_llvm() {
    let e = aarch64();
    let three = "{}, {}, {}";
    check(
        &e,
        "add",
        three,
        &[reg("x9"), reg("x10"), reg("x11")],
        [0x49, 0x01, 0x0b, 0x8b],
    );
    check(
        &e,
        "add",
        "{}, {}, #{}",
        &[reg("sp"), reg("sp"), imm(16)],
        [0xff, 0x43, 0x00, 0x91],
    );
    check(
        &e,
        "ldr",
        "{}, [{}, #{}]",
        &[reg("x9"), reg("sp"), imm(16)],
        [0xe9, 0x0b, 0x40, 0xf9],
    );
    check(
        &e,
        "str",
        "{}, [{}, #{}]",
        &[reg("x30"), reg("sp"), imm(8)],
        [0xfe, 0x07, 0x00, 0xf9],
    );
    check(
        &e,
        "mov",
        "{}, #{}",
        &[reg("x9"), imm(0x1234)],
        [0x89, 0x46, 0x82, 0xd2],
    );
    let movk = "{}, #{}, LSL #16";
    check(
        &e,
        "movk",
        movk,
        &[reg("x9"), imm(0x5678)],
        [0x09, 0xcf, 0xaa, 0xf2],
    );
    check(&e, "b", "{}", &[at(0x1010)], [0x04, 0x00, 0x00, 0x14]);
    check(&e, "bl", "{}", &[at(0x0ff8)], [0xfe, 0xff, 0xff, 0x97]);
    check(
        &e,
        "cbz",
        "{}, {}",
        &[reg("x9"), at(0x1010)],
        [0x89, 0x00, 0x00, 0xb4],
    );
    check(&e, "brk", "#{}", &[imm(1)], [0x20, 0x00, 0x20, 0xd4]);
    check(&e, "ret", "", &[], [0xc0, 0x03, 0x5f, 0xd6]);
    check(&e, "cset", "{}, eq", &[reg("x9")], [0xe9, 0x17, 0x9f, 0x9a]);
    check(
        &e,
        "sdiv",
        three,
        &[reg("x9"), reg("x10"), reg("x11")],
        [0x49, 0x0d, 0xcb, 0x9a],
    );
}

#[test]
fn aarch64_forms_that_cannot_be_encoded_are_errors() {
    let e = aarch64();
    let sp_in_sdiv = [reg("x9"), reg("sp"), reg("x11")];
    let request = InstructionRequest {
        mnemonic: "sdiv",
        syntax: "{}, {}, {}",
        operands: &sp_in_sdiv,
        accept_aliases: &[],
    };
    assert_eq!(
        e.encode(&request, 0).unwrap_err(),
        EncodeError::NoMatchingSyntax
    );

    let zero = [reg("x9"), reg("sp"), imm(0)];
    let mut request = InstructionRequest {
        mnemonic: "ldr",
        syntax: "{}, [{}, #{}]",
        operands: &zero,
        accept_aliases: &[],
    };
    assert!(matches!(
        e.encode(&request, 0),
        Err(EncodeError::Shadowed { .. })
    ));
    request.accept_aliases = &[LDR_BARE];
    assert_eq!(
        e.encode(&request, 0).map(|x| x.bytes),
        Ok(vec![0xe9, 0x03, 0x40, 0xf9])
    );
}

/// Register 31 as a base is `sp`, so no bytes mean `[xzr]`.
#[test]
fn a_zero_register_base_is_refused() {
    let e = aarch64();
    for mnemonic in ["ldr", "str"] {
        let operands = [reg("x1"), reg("xzr")];
        assert_eq!(
            word(&e, &request(mnemonic, "{}, [{}]", &operands, &[])),
            Err(EncodeError::Shadowed {
                decoded_as: mnemonic.into()
            })
        );
    }
}

#[test]
fn an_alias_must_show_the_operands_asked_for() {
    let e = aarch64();
    for (rd, rn) in [("x1", "xzr"), ("sp", "xzr"), ("xzr", "sp")] {
        let operands = [reg(rd), reg(rn), imm(0)];
        assert_eq!(
            word(
                &e,
                &request("add", "{}, {}, #{}", &operands, &[MOV_FROM_ADD])
            ),
            Err(EncodeError::Shadowed {
                decoded_as: "mov".into()
            }),
            "add {rd}, {rn}, #0"
        );
    }
    let operands = [reg("x1"), reg("xzr"), imm(0)];
    assert_eq!(
        word(&e, &request("ldr", "{}, [{}, #{}]", &operands, &[LDR_BARE])),
        Err(EncodeError::Shadowed {
            decoded_as: "ldr".into()
        })
    );
}

#[test]
fn a_declared_alias_is_accepted() {
    let e = aarch64();
    let add = [reg("x9"), reg("sp"), imm(0)];
    assert_eq!(
        word(&e, &request("add", "{}, {}, #{}", &add, &[MOV_FROM_ADD])),
        Ok(0x9100_03e9)
    );
    let ldr = [reg("x1"), reg("x2"), imm(0)];
    assert_eq!(
        word(&e, &request("ldr", "{}, [{}, #{}]", &ldr, &[LDR_BARE])),
        Ok(0xf940_0041)
    );
}

/// Constructors other than the requested ones print these exactly.
#[test]
fn a_same_text_reading_is_accepted() {
    let e = aarch64();
    let add = [reg("x1"), reg("sp"), reg("xzr")];
    assert_eq!(
        word(&e, &request("add", "{}, {}, {}", &add, &[])),
        Ok(0x8b3f_63e1)
    );
    let ubfx = [reg("x0"), reg("xzr"), imm(0), imm(8)];
    assert_eq!(
        word(&e, &request("ubfx", "{}, {}, #{}, #{}", &ubfx, &[])),
        Ok(0xd340_1fe0)
    );
}

/// The bytes of `cmp xzr, x1` read as `negs`, and those that read as `cmp`
/// compare `sp`.
#[test]
fn another_mnemonic_is_still_refused() {
    let e = aarch64();
    let operands = [reg("xzr"), reg("x1")];
    let got = word(&e, &request("cmp", "{}, {}", &operands, &[]));
    assert!(matches!(got, Err(EncodeError::Shadowed { .. })), "{got:x?}");
}

#[test]
fn an_alias_cannot_drop_an_operand_silently() {
    const DROPS_THE_IMMEDIATE: Alias<'static> = Alias {
        mnemonic: "mv",
        syntax: "{0}, {1}",
        requires: &[],
    };
    let addi = "{}, {}, {}";
    let five = [reg("a0"), reg("a1"), imm(5)];
    for aliases in [[DROPS_THE_IMMEDIATE], [MV]] {
        assert_eq!(
            reads_as(&request("addi", addi, &five, &aliases), "mv", "a0,a1"),
            None,
            "{aliases:?}"
        );
    }
    let zero = [reg("a0"), reg("a1"), imm(0)];
    let moved = request("addi", addi, &zero, &[MV]);
    assert_eq!(reads_as(&moved, "mv", "a0,a1"), Some(ReadsAs::Alias));
    assert_eq!(
        reads_as(&moved, "addi", "a0,a1,0x0"),
        Some(ReadsAs::Request)
    );
    let loaded = [reg("a0"), reg("zero"), imm(5)];
    assert_eq!(
        reads_as(&request("addi", addi, &loaded, &[LI]), "li", "a0,0x5"),
        Some(ReadsAs::Alias)
    );
    assert_eq!(
        reads_as(&request("addi", addi, &five, &[LI]), "li", "a0,0x5"),
        None
    );
}

/// Hexagon's duplex form prints the root table inside an operand. Parsed once
/// per parent branch, that is exponential in the nesting depth.
#[test]
fn a_table_that_prints_the_root_table_again_is_encoded_in_bounded_time() {
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let encoder = encoder("hexagon");
        let request = InstructionRequest {
            mnemonic: "add",
            syntax: "R28,R14,#0xffffffffffffe0cd ",
            operands: &[],
            accept_aliases: &[],
        };
        let _ = send.send(
            encoder
                .encode(&request, 0x1000)
                .map(|encoded| encoded.bytes),
        );
    });
    // Hexagon's packet context is not modelled, so the answer is an error
    // today. What matters here is that there is one.
    receive
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("the encoder did not finish")
        .ok();
}

/// The decoder's own text for `bytes`, asked for again, gives `bytes`.
#[track_caller]
fn round_trip(language: &str, bytes: &[u8]) {
    let frontend = RuntimeSleighFrontend::new_for_language(language).unwrap();
    let mut window = bytes.to_vec();
    window.resize(32, 0);
    let decoded = frontend
        .decode_instruction_with_context_override(&window, 0x1000, None)
        .unwrap();
    let request = InstructionRequest {
        mnemonic: &decoded.mnemonic,
        syntax: &decoded.operands_text,
        operands: &[],
        accept_aliases: &[],
    };
    let got = Encoder::new(&frontend)
        .unwrap()
        .encode(&request, 0x1000)
        .map(|encoded| encoded.bytes);
    assert_eq!(
        got,
        Ok(bytes.to_vec()),
        "{language}: `{} {}`",
        decoded.mnemonic,
        decoded.operands_text
    );
}

/// The bytes found for the decoder's own text of `bytes` read as that text,
/// though they need not be `bytes`.
#[track_caller]
fn reads_back(language: &str, bytes: &[u8]) {
    let frontend = RuntimeSleighFrontend::new_for_language(language).unwrap();
    let text = |bytes: &[u8]| {
        let mut window = bytes.to_vec();
        window.resize(32, 0);
        let decoded = frontend
            .decode_instruction_with_context_override(&window, 0x1000, None)
            .unwrap();
        (decoded.mnemonic, decoded.operands_text)
    };
    let (mnemonic, operands_text) = text(bytes);
    let request = InstructionRequest {
        mnemonic: &mnemonic,
        syntax: &operands_text,
        operands: &[],
        accept_aliases: &[],
    };
    let encoded = Encoder::new(&frontend)
        .unwrap()
        .encode(&request, 0x1000)
        .unwrap();
    assert_eq!(
        text(&encoded.bytes),
        (mnemonic, operands_text),
        "{language}"
    );
}

#[test]
fn a_caret_the_display_prints_is_part_of_the_request() {
    // unSP `r1 = r2`, not `r1 ^= r2`.
    reads_back("unsp:LE:16:default", &[0x02, 0x93]);
    // ARM `ldmia sp!,{pc}^` returns from an exception, without `^` it does not.
    round_trip("ARM:LE:32:v7", &[0x00, 0x80, 0xfd, 0xe8]);
}

#[test]
fn a_negation_the_display_prints_is_not_a_negative_number() {
    // `v_cmpx_nlg_f16_e64 v37.h, -0xd` negates the constant 13.
    reads_back(
        "amdgcn_gfx11",
        &[0x7e, 0x4c, 0x8a, 0xd4, 0x25, 0x1b, 0x11, 0x5c],
    );
}

#[test]
fn a_number_is_encoded_the_way_it_is_written_when_the_tables_print_it_so() {
    // `li s1, 0` is a move from `zero`; `li s1, 0x0` adds an immediate to it.
    reads_back("allegrex", &[0x21, 0x88, 0x00, 0x00]);
    reads_back("allegrex", &[0x00, 0x00, 0x11, 0x24]);
}

#[test]
fn registers_that_differ_only_in_case_are_different() {
    // ST9 `ld R14,#0x5` writes register file 0x14, `ld r14` a working register.
    round_trip("ST9:BE:16:default", &[0xf5, 0x14, 0x05]);
}

#[test]
fn an_arm_register_list_reaching_the_low_registers_is_encoded() {
    // stmdb sp!,{r4,lr} and ldmia sp!,{r4,pc}
    round_trip("ARM:LE:32:v7", &[0x10, 0x40, 0x2d, 0xe9]);
    round_trip("ARM:LE:32:v7", &[0x10, 0x80, 0xbd, 0xe8]);
}

#[test]
fn a_written_number_wider_than_64_bits_is_not_truncated() {
    let encoder = riscv();
    for syntax in ["t0, t1, 0x10000000000000001", "t0, t1, -0xffffffffffffffff"] {
        let request = InstructionRequest {
            mnemonic: "addi",
            syntax,
            operands: &[],
            accept_aliases: &[],
        };
        let got = encoder
            .encode(&request, 0x1000)
            .map(|encoded| encoded.bytes);
        assert!(got.is_err(), "{syntax}: {got:?}");
    }
}

#[test]
fn bits_the_request_does_not_decide_are_reported() {
    let encoder = encoder("AARCH64:LE:64:v8A");
    let unspecified = |register: &str| {
        let operands = [reg(register), reg("x1")];
        let request = InstructionRequest {
            mnemonic: "ldar",
            syntax: "{}, [{}]",
            operands: &operands,
            accept_aliases: &[],
        };
        encoder.encode(&request, 0x1000).unwrap().unspecified
    };
    // The tables leave the should-be-one fields Rs and Rt2 of the Xt form
    // unconstrained, and fix those of the Wt form.
    assert_eq!(unspecified("x0"), [0x00, 0x7c, 0x1f, 0x00]);
    assert_eq!(unspecified("w0"), [0x00; 4]);
}
