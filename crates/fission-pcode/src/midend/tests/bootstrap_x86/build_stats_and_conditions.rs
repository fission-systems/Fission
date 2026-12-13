//! Bootstrap x86 preview tests: build-stats telemetry and compare/test condition recovery.

use super::*;

#[test]
fn preview_build_stats_records_structuring_duration() {
    let cond = uniq(0x361, 1);
    let direct_target = Varnode {
        space_id: 1,
        offset: 0x5020,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x5000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x5000,
                        output: Some(cond.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x5001,
                        output: None,
                        inputs: vec![direct_target, cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x5010,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x5010,
                    output: None,
                    inputs: vec![cst(0, 4), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x5020,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x5020,
                    output: None,
                    inputs: vec![cst(0, 4), cst(1, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let output = render_nir_with_context_output(
        &func,
        "x86_structuring_stats",
        0x5000,
        &preview_options_x86(),
        None,
        None,
    )
    .expect("preview render");
    let stats = output.build_stats.expect("preview build stats");
    assert_eq!(stats.max_structuring_scc_component_size, 1);
    assert!(stats.structuring_scc_component_count >= 1);
    assert!(stats.structuring_duration_ms <= stats.build_duration_ms);
}

#[test]
fn preview_build_stats_records_render_duration() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x503000,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Return,
                address: 0x503000,
                output: None,
                inputs: vec![cst(0, 4), cst(7, 4)],
                asm_mnemonic: None,
            }],
        }],
    };

    let start = std::time::Instant::now();
    let output = render_nir_with_context_output(
        &func,
        "x86_render_duration",
        0x503000,
        &preview_options_x86(),
        None,
        None,
    )
    .expect("preview render");
    let elapsed_ms = start.elapsed().as_millis() as usize;
    let stats = output.build_stats.expect("preview build stats");
    assert!(stats.render_duration_ms <= elapsed_ms);
}

#[test]
fn preview_build_stats_records_rendered_code_len() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x504000,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Return,
                address: 0x504000,
                output: None,
                inputs: vec![cst(0, 4), cst(9, 4)],
                asm_mnemonic: None,
            }],
        }],
    };

    let output = render_nir_with_context_output(
        &func,
        "x86_render_len",
        0x504000,
        &preview_options_x86(),
        None,
        None,
    )
    .expect("preview render");
    let stats = output.build_stats.expect("preview build stats");
    assert_eq!(stats.rendered_code_len, output.code.len());
}

#[test]
fn preview_build_stats_records_max_structuring_scc_component_size() {
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x505000,
                successors: vec![1, 2],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x505000,
                    output: None,
                    inputs: vec![cst(0x505020, 4), reg(0x206, 1)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x505010,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x505010,
                    output: None,
                    inputs: vec![cst(0, 4), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x505020,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x505020,
                    output: None,
                    inputs: vec![cst(0, 4), cst(1, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let output = render_nir_with_context_output(
        &func,
        "x86_scc_size",
        0x505000,
        &preview_options_x86(),
        None,
        None,
    )
    .expect("preview render");
    let stats = output.build_stats.expect("preview build stats");
    assert_eq!(stats.max_structuring_scc_component_size, 1);
}

/// Lower the condition of a single-block `cmp`/`jcc` fixture.
///
/// The fixtures carry only the compare block, so the `CBranch` target has no
/// block of its own. A branch target that lands outside the function no longer
/// collapses onto the nearest block below it, so give the fixture the landing
/// block a real function would have -- otherwise the terminator is `Unsupported`
/// and there is no condition to inspect.
fn lower_x86_cond_expr(func: &PcodeFunction) -> PreHirExpr {
    let mut func = func.clone();
    if let Some(target) = func.blocks[0]
        .ops
        .iter()
        .find(|op| op.opcode == PcodeOpcode::CBranch)
        .and_then(|op| op.inputs.first())
        .map(|vn| {
            if vn.is_constant {
                vn.constant_val as u64
            } else {
                vn.offset
            }
        })
        && !func.blocks.iter().any(|b| b.start_address == target)
    {
        func.blocks.push(PcodeBasicBlock {
            index: func.blocks.len() as u32,
            start_address: target,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Return,
                address: target,
                output: None,
                inputs: vec![cst(0, 4)],
                asm_mnemonic: None,
            }],
        });
    }
    let func = &func;
    let options = preview_options_for(CallingConvention::X86_32);
    let mut builder = PreviewBuilder::new(func, &options, None);
    match builder
        .lower_block_terminator(0)
        .expect("terminator lowering")
    {
        LoweredTerminator::Cond { cond, .. } => cond,
        other => panic!("expected conditional terminator, got {other:?}"),
    }
}

#[test]
fn preview_recovers_test_reg_reg_jz_as_eq_zero() {
    let tmp = uniq(0x300, 4);
    let zf = reg(0x206, 1);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x403000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAnd,
                    address: 0x403000,
                    output: Some(tmp.clone()),
                    inputs: vec![reg(0x00, 4), reg(0x00, 4)],
                    asm_mnemonic: Some("TEST EAX,EAX".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntEqual,
                    address: 0x403000,
                    output: Some(zf.clone()),
                    inputs: vec![tmp, cst(0, 4)],
                    asm_mnemonic: Some("TEST EAX,EAX".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x403001,
                    output: None,
                    inputs: vec![cst(0x403100, 4), zf],
                    asm_mnemonic: Some("JZ 0x403100".to_string()),
                },
            ],
        }],
    };

    let cond = lower_x86_cond_expr(&func);
    assert_eq!(print_prehir_expr(&cond), "eax == 0");
}

#[test]
fn preview_recovers_test_reg_reg_jg_as_gt_zero() {
    let tmp = uniq(0x310, 4);
    let of = reg(0x20b, 1);
    let sf = reg(0x207, 1);
    let zf = reg(0x206, 1);
    let not_zf = uniq(0x311, 1);
    let of_eq_sf = uniq(0x312, 1);
    let cond_vn = uniq(0x313, 1);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x404000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x404000,
                    output: Some(of.clone()),
                    inputs: vec![cst(0, 1)],
                    asm_mnemonic: Some("TEST ECX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntAnd,
                    address: 0x404000,
                    output: Some(tmp.clone()),
                    inputs: vec![reg(0x04, 4), reg(0x04, 4)],
                    asm_mnemonic: Some("TEST ECX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::IntSLess,
                    address: 0x404000,
                    output: Some(sf.clone()),
                    inputs: vec![tmp.clone(), cst(0, 4)],
                    asm_mnemonic: Some("TEST ECX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::IntEqual,
                    address: 0x404000,
                    output: Some(zf.clone()),
                    inputs: vec![tmp, cst(0, 4)],
                    asm_mnemonic: Some("TEST ECX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::BoolNegate,
                    address: 0x404001,
                    output: Some(not_zf.clone()),
                    inputs: vec![zf],
                    asm_mnemonic: Some("JG 0x404100".to_string()),
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::IntEqual,
                    address: 0x404001,
                    output: Some(of_eq_sf.clone()),
                    inputs: vec![of, sf],
                    asm_mnemonic: Some("JG 0x404100".to_string()),
                },
                PcodeOp {
                    seq_num: 6,
                    opcode: PcodeOpcode::BoolAnd,
                    address: 0x404001,
                    output: Some(cond_vn.clone()),
                    inputs: vec![not_zf, of_eq_sf],
                    asm_mnemonic: Some("JG 0x404100".to_string()),
                },
                PcodeOp {
                    seq_num: 7,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x404001,
                    output: None,
                    inputs: vec![cst(0x404100, 4), cond_vn],
                    asm_mnemonic: Some("JG 0x404100".to_string()),
                },
            ],
        }],
    };

    let cond = lower_x86_cond_expr(&func);
    assert_eq!(print_prehir_expr(&cond), "0 < (int)ecx");
}

#[test]
fn preview_recovers_cmp_je_as_eq() {
    let diff = uniq(0x320, 4);
    let zf = reg(0x206, 1);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x405000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntSub,
                    address: 0x405000,
                    output: Some(diff.clone()),
                    inputs: vec![reg(0x00, 4), reg(0x04, 4)],
                    asm_mnemonic: Some("CMP EAX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntEqual,
                    address: 0x405000,
                    output: Some(zf.clone()),
                    inputs: vec![diff, cst(0, 4)],
                    asm_mnemonic: Some("CMP EAX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x405001,
                    output: None,
                    inputs: vec![cst(0x405100, 4), zf],
                    asm_mnemonic: Some("JE 0x405100".to_string()),
                },
            ],
        }],
    };

    let cond = lower_x86_cond_expr(&func);
    assert_eq!(print_prehir_expr(&cond), "eax == ecx");
}

#[test]
fn preview_recovers_cmp_jb_as_unsigned_lt() {
    let cf = reg(0x200, 1);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x406000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntLess,
                    address: 0x406000,
                    output: Some(cf.clone()),
                    inputs: vec![reg(0x00, 4), reg(0x04, 4)],
                    asm_mnemonic: Some("CMP EAX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x406001,
                    output: None,
                    inputs: vec![cst(0x406100, 4), cf],
                    asm_mnemonic: Some("JB 0x406100".to_string()),
                },
            ],
        }],
    };

    let cond = lower_x86_cond_expr(&func);
    assert_eq!(print_prehir_expr(&cond), "eax < ecx");
}

#[test]
fn preview_recovers_cmp_jb_with_unsigned_compound_difference() {
    let diff = uniq(0x340, 4);
    let cf = reg(0x210, 1);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x406100,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntSub,
                    address: 0x406100,
                    output: Some(diff.clone()),
                    inputs: vec![reg(0x00, 4), cst(400, 4)],
                    asm_mnemonic: Some("SUB EAX,0x190".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntLess,
                    address: 0x406100,
                    output: Some(cf.clone()),
                    inputs: vec![diff, cst(100, 4)],
                    asm_mnemonic: Some("CMP EAX,0x64".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x406101,
                    output: None,
                    inputs: vec![cst(0x406200, 4), cf],
                    asm_mnemonic: Some("JB 0x406200".to_string()),
                },
            ],
        }],
    };

    let cond = lower_x86_cond_expr(&func);
    assert_eq!(print_prehir_expr(&cond), "(uint)(eax - 400) < 100");
}

#[test]
fn preview_recovers_cmp_jl_as_signed_lt() {
    let diff = uniq(0x330, 4);
    let sf = reg(0x207, 1);
    let of = reg(0x20b, 1);
    let cond_vn = uniq(0x331, 1);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x407000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntSub,
                    address: 0x407000,
                    output: Some(diff.clone()),
                    inputs: vec![reg(0x00, 4), reg(0x04, 4)],
                    asm_mnemonic: Some("CMP EAX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntSLess,
                    address: 0x407000,
                    output: Some(sf.clone()),
                    inputs: vec![diff, cst(0, 4)],
                    asm_mnemonic: Some("CMP EAX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::IntSBorrow,
                    address: 0x407000,
                    output: Some(of.clone()),
                    inputs: vec![reg(0x00, 4), reg(0x04, 4)],
                    asm_mnemonic: Some("CMP EAX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::IntNotEqual,
                    address: 0x407001,
                    output: Some(cond_vn.clone()),
                    inputs: vec![sf, of],
                    asm_mnemonic: Some("JL 0x407100".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x407001,
                    output: None,
                    inputs: vec![cst(0x407100, 4), cond_vn],
                    asm_mnemonic: Some("JL 0x407100".to_string()),
                },
            ],
        }],
    };

    let cond = lower_x86_cond_expr(&func);
    assert_eq!(print_prehir_expr(&cond), "(int)eax < (int)ecx");
}

#[test]
fn preview_leaves_non_exact_branch_shape_as_generic_value() {
    let weird = uniq(0x340, 1);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x408000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::BoolXor,
                    address: 0x408000,
                    output: Some(weird.clone()),
                    inputs: vec![reg(0x206, 1), reg(0x207, 1)],
                    asm_mnemonic: Some("JCC".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x408001,
                    output: None,
                    inputs: vec![cst(0x408100, 4), weird],
                    asm_mnemonic: Some("JCC 0x408100".to_string()),
                },
            ],
        }],
    };

    let cond = lower_x86_cond_expr(&func);
    // Non-exact Jcc shape (BoolXor of flag bits) stays generic — but the
    // register-space flag bits must still keep distinct SLA names.
    assert_eq!(print_prehir_expr(&cond), "zf ^ sf");
}
