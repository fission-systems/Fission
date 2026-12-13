//! `movw rd,#lo; movt rd,#hi` (#2060): the pair must reach every reader as the
//! one 32-bit constant, never as the movw half and never as a narrower type.
use super::*;
use crate::midend::support::RUST_SLEIGH_REGISTER_SPACE_ID;

fn rd() -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x18,
        size: 4,
        is_constant: false,
        constant_val: 0,
    }
}

fn pcode_op(
    seq: u32,
    opcode: PcodeOpcode,
    output: Option<Varnode>,
    inputs: Vec<Varnode>,
) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode,
        address: 0x1000 + u64::from(seq),
        output,
        inputs,
        asm_mnemonic: None,
    }
}

/// `rd = zext(lo)` then `rd = (zext(hi) << 16) | (rd & 0xffff)` as lifted from
/// the SLEIGH `movw`/`movt`, starting at sequence number `seq`.
fn movw_movt(seq: u32, lo: i64, hi: i64) -> Vec<PcodeOp> {
    let t = |offset| uniq(offset, 4);
    let (hi_t, shifted, low_t) = (t(0x100), t(0x108), t(0x110));
    vec![
        pcode_op(seq, PcodeOpcode::IntZExt, Some(rd()), vec![cst(lo, 2)]),
        pcode_op(
            seq + 1,
            PcodeOpcode::IntZExt,
            Some(hi_t.clone()),
            vec![cst(hi, 2)],
        ),
        pcode_op(
            seq + 2,
            PcodeOpcode::IntLeft,
            Some(shifted.clone()),
            vec![hi_t, cst(16, 4)],
        ),
        pcode_op(
            seq + 3,
            PcodeOpcode::IntAnd,
            Some(low_t.clone()),
            vec![rd(), cst(0xffff, 4)],
        ),
        pcode_op(
            seq + 4,
            PcodeOpcode::IntOr,
            Some(rd()),
            vec![shifted, low_t],
        ),
    ]
}

/// `push {rd}`: the entry value of a callee-saved register is read by a store,
/// which keeps the register out of SSA emission (it is not a formal parameter).
fn spill_entry_value() -> PcodeOp {
    pcode_op(
        100,
        PcodeOpcode::Store,
        None,
        vec![cst(0, 8), cst(0x7000, 8), rd()],
    )
}

/// A later block reads the register, as `ldr rX, [rd, #0x10]` does.
#[test]
fn movw_movt_value_reaches_a_reader_in_a_later_block() {
    let mut ops0 = vec![spill_entry_value()];
    ops0.extend(movw_movt(0, 0x835c, 0x6));
    ops0.push(pcode_op(5, PcodeOpcode::Branch, None, vec![cst(0x2000, 8)]));
    let addr = uniq(0x118, 4);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1],
                ops: ops0,
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x2000,
                successors: vec![],
                ops: vec![
                    pcode_op(
                        6,
                        PcodeOpcode::IntAdd,
                        Some(addr.clone()),
                        vec![rd(), cst(0x10, 4)],
                    ),
                    pcode_op(7, PcodeOpcode::Return, None, vec![cst(0, 8), addr]),
                ],
            },
        ],
    };
    let code = render_mlil_preview(&func, "movw_movt", 0x1000, &preview_options())
        .expect("preview render");
    // 0x6835c + 0x10 = 0x6836c = 426860. The movw half alone is 33628 + 16.
    // Mechanical guard only (accepts the folded or the unfolded, still
    // value-correct form): the hand-built p-code renders correctly on the
    // base too (the failing rows are real binaries, see the PR), so this
    // is not the regression test for the name sharing. That is the
    // `partial_update_through_temps_*` test in materialize/mod_tests.rs.
    assert!(
        code.contains("426860") || code.contains("(393216 | 33628 % 65536) + 16"),
        "reader must see 0x6835c (+0x10), got:\n{code}"
    );
}

/// A returned movw/movt pair is a 32-bit value: the function must not be typed
/// from the 16-bit movw constant.
#[test]
fn returned_movw_movt_pair_is_not_narrowed_to_its_movw_half() {
    let mut ops0 = vec![spill_entry_value()];
    ops0.extend(movw_movt(0, 0x4104, 0x6));
    ops0.push(pcode_op(5, PcodeOpcode::Branch, None, vec![cst(0x2000, 8)]));
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1],
                ops: ops0,
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x2000,
                successors: vec![],
                ops: vec![pcode_op(
                    6,
                    PcodeOpcode::Return,
                    None,
                    vec![cst(0, 8), rd()],
                )],
            },
        ],
    };
    let code = render_mlil_preview(&func, "movw_movt_ret", 0x1000, &preview_options())
        .expect("preview render");
    assert!(
        code.contains("409860"),
        "expected 0x64104 (mechanical guard; passes on base too):\n{code}"
    );
    assert!(
        !code.contains("short"),
        "return value was typed from the 16-bit half:\n{code}"
    );
}

/// preheader `rd = load`, header reads `rd` as a load address, latch `movw/movt rd`.
fn latch_function() -> PcodeFunction {
    latch_function_with(false)
}

/// `latch_function`, optionally with the latch's first write a `Load` instead
/// of the movw (so the movt's input is load-derived).
fn latch_function_with(first_write_is_load: bool) -> PcodeFunction {
    let r = rd();
    let x = uniq(0x900, 4);
    let c = uniq(0x980, 1);
    let mut latch = movw_movt(20, 0x3e8, 0x6);
    if first_write_is_load {
        latch[0] = pcode_op(
            20,
            PcodeOpcode::Load,
            Some(rd()),
            vec![cst(0, 8), cst(0x7000, 8)],
        );
    }
    latch.push(pcode_op(
        25,
        PcodeOpcode::Branch,
        None,
        vec![cst(0x2000, 8)],
    ));
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1],
                ops: vec![
                    spill_entry_value(),
                    pcode_op(
                        1,
                        PcodeOpcode::Load,
                        Some(r.clone()),
                        vec![cst(0, 8), cst(0x5000, 8)],
                    ),
                    pcode_op(2, PcodeOpcode::Branch, None, vec![cst(0x2000, 8)]),
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x2000,
                successors: vec![3, 2],
                ops: vec![
                    pcode_op(
                        10,
                        PcodeOpcode::Load,
                        Some(x.clone()),
                        vec![cst(0, 8), r.clone()],
                    ),
                    pcode_op(
                        11,
                        PcodeOpcode::Store,
                        None,
                        vec![cst(0, 8), cst(0x6000, 8), x.clone()],
                    ),
                    pcode_op(
                        12,
                        PcodeOpcode::IntEqual,
                        Some(c.clone()),
                        vec![x, cst(0, 4)],
                    ),
                    pcode_op(13, PcodeOpcode::CBranch, None, vec![cst(0x4000, 8), c]),
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x3000,
                successors: vec![1],
                ops: latch,
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x4000,
                successors: vec![],
                ops: vec![pcode_op(30, PcodeOpcode::Return, None, vec![cst(0, 8)])],
            },
        ],
    };
    func
}

/// #2060: the pair sits in a loop LATCH and the loop HEADER reads the
/// register as a load address. The latch's `movt` input is `rd & 0xffff`, which
/// reads the movw half defined just above it, not the preheader's load that
/// shares the name `rd`. The load-address role check used to key "load-derived"
/// on that name, took the movt for a loaded integer and moved it to a fresh
/// temp nothing reads, so the latch printed the movw half alone.
#[test]
fn movw_movt_pair_in_a_loop_latch_reaches_the_header_reader() {
    let func = latch_function();
    let code = render_mlil_preview(&func, "latch", 0x1000, &preview_options()).expect("render");
    // 0x603e8 = 394216; the movw half alone is 1000, the movt half 393216.
    assert!(
        code.contains("394216"),
        "the latch's full value 0x603e8 must reach the header's read, got:\n{code}"
    );
}

/// The load-address role check keeps protecting what it exists for. The loop
/// header reads `rd` as a load address and the latch's movt is a definition of
/// that same web, so it is let through when nothing it reads is load-derived.
/// Each of the three conditions must be able to refuse on its own:
/// (a) the definition's own value is read as an address, (b) the lowered rhs
/// holds no `Load`, (c) nothing the definition reads is load-derived on SSA
/// definitions.
#[test]
fn load_address_role_exempts_only_the_definition_that_is_not_load_derived() {
    let options = preview_options();
    let int = NirType::Int {
        bits: 32,
        signed: false,
    };
    let movt_rhs = PreHirExpr::Var("rd".to_string());
    // block 2 (latch), op 4: the movt `rd = hi:16 | (rd & 0xffff)`.
    let movt = Some((2, 4));
    fn new_builder<'a>(
        func: &'a PcodeFunction,
        options: &'a MlilPreviewOptions,
    ) -> PreviewBuilder<'a> {
        let mut builder = PreviewBuilder::new(func, options, None);
        builder.load_address_bindings.insert("rd".to_string());
        builder.load_value_bindings.insert("rd".to_string());
        builder
    }

    let func = latch_function();
    let builder = new_builder(&func, &options);
    assert!(
        !builder.materialized_lhs_conflicts_with_load_address_role("rd", &movt_rhs, movt),
        "the movt reads the movw above it, not the loaded value that shares its name"
    );
    // no known position, no exemption.
    assert!(
        builder.materialized_lhs_conflicts_with_load_address_role("rd", &movt_rhs, None),
        "a definition at an unknown position is not exempt"
    );

    // (a): the latch's `hi` zero-extension is not read as an address, nor is
    // anything it feeds (the movt's shifted input is not the web).
    assert!(
        builder.materialized_lhs_conflicts_with_load_address_role("rd", &movt_rhs, Some((2, 1))),
        "a definition whose own value is not read as an address is not exempt"
    );

    // (b): a rhs that holds a `Load` is a loaded integer.
    let load_rhs = PreHirExpr::Load {
        ptr: Box::new(PreHirExpr::Const(0x5000, int.clone())),
        ty: int,
    };
    assert!(
        builder.materialized_lhs_conflicts_with_load_address_role("rd", &load_rhs, Some((0, 1))),
        "a loaded integer taking the pointer's name must still be refused"
    );

    // (c), a definition the role check already judged load-derived.
    let mut builder = new_builder(&func, &options);
    let movw = SsaOpSite { block: 2, op: 0 };
    builder.load_role_evaluated_defs.insert(movw);
    builder.load_derived_defs.insert(movw);
    assert!(
        builder.materialized_lhs_conflicts_with_load_address_role("rd", &movt_rhs, movt),
        "the movt now reads a load-derived value: refused"
    );

    // (c), a definition the role check has not seen, which is a `Load`.
    let func = latch_function_with(true);
    let builder = new_builder(&func, &options);
    assert!(
        builder.materialized_lhs_conflicts_with_load_address_role("rd", &movt_rhs, movt),
        "an unseen Load feeding the movt counts as load-derived"
    );
}

/// A write behind a same-block skip (a Thumb IT guarded write) holds on the
/// path that did not take the skip only; the other path still brings the
/// loaded value above it. Such an input counts as load-derived, so the movt
/// that reads it is not exempt.
#[test]
fn load_address_role_is_not_lifted_for_an_input_written_behind_a_skip() {
    let options = preview_options();
    let movt_rhs = PreHirExpr::Var("rd".to_string());
    for guarded in [false, true] {
        let mut func = latch_function();
        let ops = &mut func.blocks[2].ops;
        ops.insert(
            0,
            pcode_op(
                19,
                PcodeOpcode::Load,
                Some(rd()),
                vec![cst(0, 8), cst(0x7000, 8)],
            ),
        );
        if guarded {
            // Skips the movw: same instruction address, target the next one.
            ops.insert(
                1,
                pcode_op(
                    20,
                    PcodeOpcode::CBranch,
                    None,
                    vec![cst(0x1000 + 21, 8), uniq(0x990, 1)],
                ),
            );
        }
        let movt = ops
            .iter()
            .position(|op| op.opcode == PcodeOpcode::IntOr)
            .expect("movt write");
        let mut builder = PreviewBuilder::new(&func, &options, None);
        builder.load_address_bindings.insert("rd".to_string());
        builder.load_value_bindings.insert("rd".to_string());
        assert_eq!(
            builder.materialized_lhs_conflicts_with_load_address_role(
                "rd",
                &movt_rhs,
                Some((2, movt))
            ),
            guarded,
            "guarded={guarded}"
        );
    }
}
