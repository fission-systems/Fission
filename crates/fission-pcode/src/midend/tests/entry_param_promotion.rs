//! Tests for entry-block `tmp = <param reg>` → `param_k` promotion.

use super::*;
use crate::midend::ir::{NirBindingOrigin, NirType};
use crate::midend::normalize::normalize_hir_function;
use fission_core::CallingConvention;
use fission_midend_prehir::{PreHirBinding, PreHirExpr, PreHirFunction, PreHirLValue, PreHirStmt};

fn binding_temp(name: &str) -> PreHirBinding {
    PreHirBinding {
        name: name.to_string(),
        ty: NirType::Int {
            bits: 64,
            signed: true,
        },
        surface_type_name: None,
        origin: Some(NirBindingOrigin::Temp),
        initializer: None,
    }
}

#[test]
fn entry_spill_sysv_rsi_becomes_param_2() {
    // System V AMD64: rsi is the second integer parameter register.
    let mut func = PreHirFunction {
        name: "spill".into(),
        int_param_offsets: int_params_for(CallingConvention::SystemVAmd64),
        params: vec![],
        locals: vec![binding_temp("tmp_x")],
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("tmp_x".into()),
                rhs: PreHirExpr::Var("rsi".into()),
            },
            PreHirStmt::Return(Some(PreHirExpr::Var("tmp_x".into())), Default::default()),
        ],
        calling_convention: CallingConvention::SystemVAmd64,
        is_64bit: true,
        ..Default::default()
    };
    normalize_hir_function(&mut func);
    let rendered = print_prehir_function(&func);
    assert!(
        rendered.contains("param_2"),
        "expected param_2 promotion, got:\n{rendered}"
    );
}

#[test]
fn entry_spill_win64_ecx_alias_becomes_param_1() {
    let mut func = PreHirFunction {
        name: "spill".into(),
        int_param_offsets: int_params_for(CallingConvention::WindowsX64),
        params: vec![],
        locals: vec![binding_temp("saved_n")],
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("saved_n".into()),
                rhs: PreHirExpr::Var("ecx".into()),
            },
            PreHirStmt::Return(Some(PreHirExpr::Var("saved_n".into())), Default::default()),
        ],
        calling_convention: CallingConvention::WindowsX64,
        is_64bit: true,
        ..Default::default()
    };

    normalize_hir_function(&mut func);
    let rendered = print_prehir_function(&func);
    assert!(
        rendered.contains("param_1"),
        "expected Win64 ecx alias spill to promote to param_1, got:\n{rendered}"
    );
    assert!(
        !rendered.contains("ecx"),
        "expected ecx alias to be replaced by param_1, got:\n{rendered}"
    );
}

#[test]
fn win64_variadic_shape_trims_unused_tail_params() {
    let int64 = NirType::Int {
        bits: 64,
        signed: true,
    };
    let mut func = PreHirFunction {
        name: "variadic".into(),
        int_param_offsets: int_params_for(CallingConvention::WindowsX64),
        params: (0..4)
            .map(|slot| PreHirBinding {
                name: format!("param_{}", slot + 1),
                ty: int64.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(slot)),
                initializer: None,
            })
            .collect(),
        locals: vec![],
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        body: vec![PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: "sub_1400c05e8".into(),
                args: vec![
                    PreHirExpr::Var("param_1".into()),
                    PreHirExpr::Var("param_2".into()),
                    PreHirExpr::Const(-1, int64.clone()),
                    PreHirExpr::Var("param_2".into()),
                    PreHirExpr::Const(0, int64.clone()),
                    PreHirExpr::Var("va_cursor".into()),
                ],
                ty: NirType::Unknown,
            },
            Default::default(),
        )],
        calling_convention: CallingConvention::WindowsX64,
        is_64bit: true,
        ..Default::default()
    };

    normalize_hir_function(&mut func);
    assert_eq!(
        func.params.len(),
        2,
        "expected variadic Win64 wrapper to keep two fixed params, got:\n{}",
        print_prehir_function(&func)
    );
}

#[test]
fn loongarch32_existing_param_local_becomes_function_param_before_self_call_prune() {
    let int32 = NirType::Int {
        bits: 32,
        signed: true,
    };
    let mut func = PreHirFunction {
        name: "recursive_fib".into(),
        int_param_offsets: int_params_for(CallingConvention::LoongArch32),
        params: vec![],
        locals: vec![PreHirBinding {
            name: "param_1".into(),
            ty: int32.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }],
        return_type: int32.clone(),
        surface_return_type_name: None,
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Call {
                origin: None,
                target: "recursive_fib".into(),
                args: vec![PreHirExpr::Var("param_1".into())],
                ty: int32,
            }),
            Default::default(),
        )],
        calling_convention: CallingConvention::LoongArch32,
        is_64bit: false,
        ..Default::default()
    };

    normalize_hir_function(&mut func);
    let rendered = print_prehir_function(&func);
    assert!(
        rendered.contains("recursive_fib(int param_1)"),
        "expected LoongArch32 param_1 to become a function parameter:\n{rendered}"
    );
    assert!(
        rendered.contains("recursive_fib(param_1)"),
        "expected self-call argument to survive arity pruning:\n{rendered}"
    );
}

/// Win64 `<group>` makes `XMM1_Qa` the *second* parameter, not the second
/// float: it is the alternative storage for the slot `RDX` also serves. A
/// read the builder found to see the caller's value is that parameter.
#[test]
fn win64_xmm_slot_becomes_the_param_at_its_group_index() {
    let rendered = render_win64_xmm1_read(
        "in_xmm1_qa",
        NirBindingOrigin::EntryFloatRegister {
            position: 1,
            bits: 64,
        },
    );
    assert!(
        rendered.contains("(double param_2)") && rendered.contains("return param_2;"),
        "expected XMM1_Qa to promote to slot 2's param, got:\n{rendered}"
    );
}

/// The register's name alone is no evidence on a shared-slot ABI either: an
/// unrecovered read is not the parameter of the same slot.
#[test]
fn a_win64_float_register_name_is_no_evidence_of_a_parameter() {
    let rendered = render_win64_xmm1_read("xmm1_qa", NirBindingOrigin::TempPreserved);
    assert!(!rendered.contains("param_"), "{rendered}");
}

/// `v = <name>; return v;` in a Win64 function without integer formals.
fn render_win64_xmm1_read(name: &str, origin: NirBindingOrigin) -> String {
    let (float_offsets, shares) = float_params_for(CallingConvention::WindowsX64);
    assert!(shares, "Win64 must report shared slots");
    let mut func = PreHirFunction {
        name: "scaled".into(),
        int_param_offsets: int_params_for(CallingConvention::WindowsX64),
        float_param_offsets: float_offsets,
        float_shares_int_slots: shares,
        params: vec![],
        locals: vec![
            binding_temp("v"),
            PreHirBinding {
                name: name.into(),
                ty: NirType::Float { bits: 64 },
                surface_type_name: None,
                origin: Some(origin),
                initializer: None,
            },
        ],
        return_type: NirType::Float { bits: 64 },
        surface_return_type_name: None,
        body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("v".into()),
                rhs: PreHirExpr::Var(name.into()),
            },
            PreHirStmt::Return(Some(PreHirExpr::Var("v".into())), Default::default()),
        ],
        calling_convention: CallingConvention::WindowsX64,
        is_64bit: true,
        ..Default::default()
    };
    normalize_hir_function(&mut func);
    print_prehir_function(&func)
}

/// The p-code of `movups (%rdx),%xmm0; movups %xmm0,(%rcx); ret`: XMM0 holds
/// what was loaded, not an argument, and RCX is the destination. Naming XMM0's
/// read by its slot printed `*param_1 = param_1;`.
#[test]
fn a_win64_vector_copy_does_not_store_the_destination_pointer() {
    let register = |offset, size| Varnode {
        space_id: REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let temporary = |offset, size| Varnode {
        space_id: fission_pcode_ir::space::UNIQUE_SPACE_ID,
        ..register(offset, size)
    };
    let (rcx, rdx, xmm0) = (0x08, 0x10, 0x1200);
    let loaded = temporary(0xd600, 16);
    let lanes = temporary(0x169c00, 16);
    let mut ops = vec![
        (
            PcodeOpcode::Load,
            Some(loaded.clone()),
            vec![cst(3, 4), register(rdx, 8)],
        ),
        (PcodeOpcode::Copy, Some(lanes.clone()), vec![loaded.clone()]),
    ];
    ops.extend((0..4).map(|lane| {
        (
            PcodeOpcode::Copy,
            Some(register(xmm0 + 4 * lane, 4)),
            vec![temporary(lanes.offset + 4 * lane, 4)],
        )
    }));
    ops.extend([
        (
            PcodeOpcode::Copy,
            Some(loaded.clone()),
            vec![register(xmm0, 16)],
        ),
        (
            PcodeOpcode::Store,
            None,
            vec![cst(3, 4), register(rcx, 8), loaded],
        ),
        (PcodeOpcode::Return, None, vec![cst(0, 8)]),
    ]);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1400_1000,
            successors: vec![],
            ops: ops
                .into_iter()
                .enumerate()
                .map(|(seq_num, (opcode, output, inputs))| PcodeOp {
                    seq_num: seq_num as u32,
                    opcode,
                    address: 0x1400_1000,
                    output,
                    inputs,
                    asm_mnemonic: None,
                })
                .collect(),
        }],
    };
    let code = render_mlil_preview(&func, "copy16", 0x1400_1000, &preview_options_win64())
        .expect("preview render");
    let parameters: Vec<&str> = code
        .lines()
        .find_map(|line| line.strip_prefix("void copy16(")?.strip_suffix(')'))
        .unwrap_or_else(|| panic!("no signature:\n{code}"))
        .split(", ")
        .filter_map(|parameter| parameter.split_whitespace().last())
        .collect();
    let stored = code
        .lines()
        .find_map(|line| Some(line.trim().strip_prefix('*')?.split_once(" = ")?.1))
        .unwrap_or_else(|| panic!("no store through a pointer:\n{code}"))
        .trim_end_matches(';');
    assert!(!parameters.contains(&stored), "{code}");
}

/// The integer side gives every register slot before a stack parameter a
/// formal to reach it. A formal the body never mentions holds nothing: the
/// float argument read from that slot's register is the parameter.
#[test]
fn a_win64_float_argument_before_a_stack_parameter_is_still_a_formal() {
    let register = |offset, size| Varnode {
        space_id: REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let temporary = |offset, size| Varnode {
        space_id: fission_pcode_ir::space::UNIQUE_SPACE_ID,
        ..register(offset, size)
    };
    let (rsp, xmm0, xmm1, xmm2, xmm3) = (0x20, 0x1200, 0x1240, 0x1280, 0x12c0);
    let lane = |offset| register(offset, 4);
    let address = temporary(0x9c00, 8);
    let fifth = temporary(0xd400, 4);
    // `mulss %xmm1,%xmm0; mulss %xmm3,%xmm2; addss %xmm2,%xmm0;
    // addss 0x28(%rsp),%xmm0; ret` is `a * b + c * d + e`.
    let ops = [
        (
            PcodeOpcode::FloatMult,
            Some(lane(xmm0)),
            vec![lane(xmm0), lane(xmm1)],
        ),
        (
            PcodeOpcode::FloatMult,
            Some(lane(xmm2)),
            vec![lane(xmm2), lane(xmm3)],
        ),
        (
            PcodeOpcode::FloatAdd,
            Some(lane(xmm0)),
            vec![lane(xmm0), lane(xmm2)],
        ),
        (
            PcodeOpcode::IntAdd,
            Some(address.clone()),
            vec![register(rsp, 8), cst(0x28, 8)],
        ),
        (
            PcodeOpcode::Load,
            Some(fifth.clone()),
            vec![cst(3, 4), address],
        ),
        (
            PcodeOpcode::FloatAdd,
            Some(lane(xmm0)),
            vec![lane(xmm0), fifth],
        ),
        (PcodeOpcode::Return, None, vec![cst(0, 8)]),
    ];
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1400_1000,
            successors: vec![],
            ops: ops
                .into_iter()
                .enumerate()
                .map(|(seq_num, (opcode, output, inputs))| PcodeOp {
                    seq_num: seq_num as u32,
                    opcode,
                    address: 0x1400_1000 + 4 * seq_num as u64,
                    output,
                    inputs,
                    asm_mnemonic: None,
                })
                .collect(),
        }],
    };
    let code = render_mlil_preview(&func, "sum5", 0x1400_1000, &preview_options_win64())
        .expect("preview render");
    let signature = code
        .lines()
        .find(|line| line.contains(" sum5("))
        .unwrap_or_else(|| panic!("no signature:\n{code}"));
    assert!(
        signature.ends_with(
            "sum5(float param_1, float param_2, float param_3, float param_4, float param_5)"
        ),
        "{code}"
    );
}

/// `movd %xmm0, %eax; ret` takes the low lane out of the whole register: the
/// bits of the float argument, not an unknown 16-byte value.
#[test]
fn a_win64_lane_taken_out_of_the_whole_register_is_the_float_argument() {
    let register = |offset, size| Varnode {
        space_id: REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let (rax, eax, xmm0) = (register(0, 8), register(0, 4), register(0x1200, 16));
    let ops = [
        (
            PcodeOpcode::SubPiece,
            Some(eax.clone()),
            vec![xmm0, cst(0, 4)],
        ),
        (PcodeOpcode::IntZExt, Some(rax), vec![eax]),
        (PcodeOpcode::Return, None, vec![cst(0, 8)]),
    ];
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1400_1000,
            successors: vec![],
            ops: ops
                .into_iter()
                .enumerate()
                .map(|(seq_num, (opcode, output, inputs))| PcodeOp {
                    seq_num: seq_num as u32,
                    opcode,
                    address: 0x1400_1000 + 4 * seq_num as u64,
                    output,
                    inputs,
                    asm_mnemonic: None,
                })
                .collect(),
        }],
    };
    let code = render_mlil_preview(&func, "bits", 0x1400_1000, &preview_options_win64())
        .expect("preview render");
    assert!(code.contains(" bits(float param_1)"), "{code}");
    assert!(code.contains("return *(uint *)(&param_1);"), "{code}");
    assert!(!code.contains("undefined16"), "{code}");
}

/// A Win64 function of the given blocks, each with its successors; the first
/// of two successors is the taken one.
fn win64_blocks(blocks: Vec<(Vec<usize>, Vec<PcodeSpec>)>) -> String {
    let address = |block: usize| 0x1400_1000 + 0x10 * block as u64;
    let func = PcodeFunction {
        blocks: blocks
            .into_iter()
            .enumerate()
            .map(|(index, (successors, ops))| PcodeBasicBlock {
                index: index as u32,
                start_address: address(index),
                successors: successors.iter().map(|&block| block as u32).collect(),
                ops: ops
                    .into_iter()
                    .enumerate()
                    .map(|(seq_num, (opcode, output, inputs))| PcodeOp {
                        seq_num: seq_num as u32,
                        opcode,
                        address: address(index) + seq_num as u64,
                        output,
                        inputs,
                        asm_mnemonic: None,
                    })
                    .collect(),
            })
            .collect(),
    };
    render_mlil_preview(&func, "f", 0x1400_1000, &preview_options_win64()).expect("preview render")
}

type PcodeSpec = (PcodeOpcode, Option<Varnode>, Vec<Varnode>);

fn win64_register(offset: u64) -> Varnode {
    Varnode {
        space_id: REGISTER_SPACE_ID,
        offset,
        size: 8,
        is_constant: false,
        constant_val: 0,
    }
}

/// `if (a <= b) goto join;` on XMM0 and XMM1.
fn win64_compare_and_branch(join: i64) -> Vec<PcodeSpec> {
    let flag = Varnode {
        space_id: fission_pcode_ir::space::UNIQUE_SPACE_ID,
        offset: 0x9000,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    vec![
        (
            PcodeOpcode::FloatLessEqual,
            Some(flag.clone()),
            vec![win64_register(0x1200), win64_register(0x1240)],
        ),
        (PcodeOpcode::CBranch, None, vec![cst(join, 8), flag]),
    ]
}

/// `comisd; jbe 1f; subsd %xmm1,%xmm0; movapd %xmm0,%xmm1; 1: movapd
/// %xmm1,%xmm0; ret` is `return a > b ? a - b : b`. The path that did not
/// subtract returns XMM1 as the caller left it.
#[test]
fn a_win64_float_register_returned_on_the_untouched_path_is_the_argument() {
    let (xmm0, xmm1) = (win64_register(0x1200), win64_register(0x1240));
    let code = win64_blocks(vec![
        (vec![2, 1], win64_compare_and_branch(0x1400_1020)),
        (
            vec![2],
            vec![
                (
                    PcodeOpcode::FloatSub,
                    Some(xmm0.clone()),
                    vec![xmm0.clone(), xmm1.clone()],
                ),
                (PcodeOpcode::Copy, Some(xmm1.clone()), vec![xmm0.clone()]),
            ],
        ),
        (
            vec![],
            vec![
                (PcodeOpcode::Copy, Some(xmm0), vec![xmm1]),
                (PcodeOpcode::Return, None, vec![cst(0, 8)]),
            ],
        ),
    ]);
    assert!(
        code.contains("double f(double param_1, double param_2)"),
        "{code}"
    );
    assert!(code.contains("return param_2;"), "{code}");
    assert!(!code.contains("xmm1"), "{code}");
}

/// Both paths return a float argument and the shared `ret` block is left
/// behind them, reading a register no statement assigns. The statement is
/// unreachable and says nothing about the return type: C would convert the
/// arguments to an integer.
#[test]
fn a_win64_function_that_returns_a_float_argument_on_two_paths_is_not_an_integer_one() {
    let (xmm0, xmm1) = (win64_register(0x1200), win64_register(0x1240));
    let code = win64_blocks(vec![
        (vec![2, 1], win64_compare_and_branch(0x1400_1020)),
        (
            vec![3],
            vec![
                (PcodeOpcode::Copy, Some(xmm0.clone()), vec![xmm0.clone()]),
                (PcodeOpcode::Branch, None, vec![cst(0x1400_1030, 8)]),
            ],
        ),
        (vec![3], vec![(PcodeOpcode::Copy, Some(xmm0), vec![xmm1])]),
        (vec![], vec![(PcodeOpcode::Return, None, vec![cst(0, 8)])]),
    ]);
    assert!(
        code.contains("double f(double param_1, double param_2)"),
        "{code}"
    );
}

/// SysV groups nothing, so a float register's bank index is not its integer
/// slot position. A read the builder found to see the caller's value is an
/// entry parameter; the independent float bank is appended after any existing
/// formals instead of claiming integer slot 2. The bank is filled in order, so
/// a caller that passes XMM1 passes XMM0 too, and the signature says so.
#[test]
fn sysv_xmm_read_is_not_claimed_as_integer_slot_2() {
    let rendered = render_sysv_xmm1_read(
        "in_xmm1_qa",
        NirBindingOrigin::EntryFloatRegister {
            position: 1,
            bits: 64,
        },
    );
    assert!(
        rendered.contains("(uint param_1, double param_2, double param_3)"),
        "expected XMM0 and XMM1 after the integer formal, got:\n{rendered}"
    );
    assert!(
        rendered.contains("return param_3;"),
        "SysV XMM1 must not claim integer slot 2 or stay a raw register, got:\n{rendered}"
    );
}

/// The register's name alone says nothing about where its value came from: a
/// read behind a call or a lost write has the same spelling, and calling it a
/// parameter would print a value the caller never passed.
#[test]
fn a_float_register_name_is_no_evidence_of_a_parameter() {
    let rendered = render_sysv_xmm1_read("xmm1_qa", NirBindingOrigin::TempPreserved);
    assert!(!rendered.contains("param_2"), "{rendered}");
}

/// `v = <name>; return v;` in a SysV function with one integer formal.
fn render_sysv_xmm1_read(name: &str, origin: NirBindingOrigin) -> String {
    let (float_offsets, shares) = float_params_for(CallingConvention::SystemVAmd64);
    assert!(
        !shares,
        "SysV must not report shared slots; its classes are independent"
    );
    let mut func = PreHirFunction {
        name: "sse".into(),
        int_param_offsets: int_params_for(CallingConvention::SystemVAmd64),
        float_param_offsets: float_offsets,
        float_shares_int_slots: shares,
        params: vec![PreHirBinding {
            name: "param_1".into(),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        locals: vec![
            binding_temp("v"),
            PreHirBinding {
                name: name.into(),
                ty: NirType::Float { bits: 64 },
                surface_type_name: None,
                origin: Some(origin),
                initializer: None,
            },
        ],
        body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("v".into()),
                rhs: PreHirExpr::Var(name.into()),
            },
            PreHirStmt::Return(Some(PreHirExpr::Var("v".into())), Default::default()),
        ],
        calling_convention: CallingConvention::SystemVAmd64,
        is_64bit: true,
        ..Default::default()
    };
    normalize_hir_function(&mut func);
    print_prehir_function(&func)
}

/// The ARM32 `push {rN, lr}` padding idiom: a register spilled once to the
/// *frame* and never read back is alignment padding, not an argument.
#[test]
fn arm32_frame_spilled_register_is_still_not_a_param() {
    let mut func = PreHirFunction {
        name: "pad".into(),
        int_param_offsets: int_params_for(CallingConvention::Arm32),
        params: vec![],
        locals: vec![],
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::Var("sp".into())),
                    ty: NirType::Unknown,
                },
                rhs: PreHirExpr::Var("r3".into()),
            },
            PreHirStmt::Return(None, Default::default()),
        ],
        calling_convention: CallingConvention::Arm32,
        is_64bit: false,
        ..Default::default()
    };
    normalize_hir_function(&mut func);
    let rendered = print_prehir_function(&func);
    assert!(
        !rendered.contains("param_"),
        "frame-spilled padding must not promote, got:\n{rendered}"
    );
}

/// ... but the same one-store-no-read shape through an *incoming pointer* is
/// `void store(T *out, T v)`, whose stored value is a genuine argument.
#[test]
fn arm32_store_through_param_pointer_is_a_param() {
    let mut func = PreHirFunction {
        name: "out".into(),
        int_param_offsets: int_params_for(CallingConvention::Arm32),
        params: vec![],
        locals: vec![],
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::Var("r0".into())),
                    ty: NirType::Unknown,
                },
                rhs: PreHirExpr::Var("r1".into()),
            },
            PreHirStmt::Return(None, Default::default()),
        ],
        calling_convention: CallingConvention::Arm32,
        is_64bit: false,
        ..Default::default()
    };
    normalize_hir_function(&mut func);
    let rendered = print_prehir_function(&func);
    assert!(
        rendered.contains("param_2"),
        "value stored through an incoming pointer is a param, got:\n{rendered}"
    );
}
