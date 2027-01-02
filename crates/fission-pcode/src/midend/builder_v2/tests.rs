use super::edge_copies::serialize_parallel_copies;
use super::liveness::LiveSlice;
use super::storage::{ControlRegs, V2Tables, uint_type};
use super::*;
use fission_core::CallingConvention;
use fission_cspec::apply::apply_cspec_for_options;
use fission_cspec::register_model::{apply_register_model_for_options, register_model_for_abi};
use fission_midend_core::ir::{NirBindingOrigin, NirType, SsaDynamicGuardKind, StmtOrigin};
use fission_midend_prehir::{
    FlatPreHirFunction, FlatStorage, FlatTerm, PreHirBinaryOp, PreHirExpr, PreHirLValue,
    PreHirStmt, validate_flat_prehir,
};
use fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID;
use fission_pcode_ir::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

const RAM: u64 = 3;
const UNIQUE: u64 = fission_pcode_ir::space::RUST_SLEIGH_UNIQUE_SPACE_ID;

fn abi_options(
    abi: CallingConvention,
    format: &str,
    is_64bit: bool,
    is_big_endian: bool,
) -> MlilPreviewOptions {
    let mut options = MlilPreviewOptions {
        calling_convention: abi,
        is_64bit,
        is_big_endian,
        pointer_size: if is_64bit { 8 } else { 4 },
        format: format.to_string(),
        ..MlilPreviewOptions::default()
    };
    assert!(
        apply_register_model_for_options(&mut options),
        "register model must load for {abi:?}"
    );
    let model = register_model_for_abi(abi).expect("register model for abi");
    assert!(
        apply_cspec_for_options(&mut options, &model.to_sla_register_map()),
        "cspec must load for {abi:?}"
    );
    options
}

fn reg_vn(options: &MlilPreviewOptions, name: &str, size: u32) -> Varnode {
    let (&(offset, _), _) = options
        .sla_register_map
        .as_ref()
        .expect("sla register map")
        .iter()
        .find(|((_, sz), candidate)| *sz == size && candidate.eq_ignore_ascii_case(name))
        .unwrap_or_else(|| panic!("register {name} ({size}B) not found"));
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn uniq(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: UNIQUE,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn ram_target(addr: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RAM,
        offset: addr,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn call_target(addr: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RAM,
        offset: addr,
        size,
        is_constant: true,
        constant_val: addr as i64,
    }
}

fn op(addr: u64, opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode,
        address: addr,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn make_func(blocks: Vec<(u64, Vec<PcodeOp>)>) -> PcodeFunction {
    let mut seq = 0u32;
    let blocks = blocks
        .into_iter()
        .enumerate()
        .map(|(i, (addr, mut ops))| {
            for o in &mut ops {
                o.seq_num = seq;
                seq += 1;
            }
            PcodeBasicBlock {
                index: i as u32,
                start_address: addr,
                successors: Vec::new(),
                ops,
            }
        })
        .collect();
    let f = PcodeFunction { blocks };
    f.validate().expect("synthetic pcode must be valid");
    f
}

fn build_and_validate(
    pcode: &PcodeFunction,
    name: &str,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) -> FlatPreHirFunction {
    let flat = build_flat_prehir(pcode, name, 0x1000, options, None, type_context)
        .expect("build_flat_prehir must succeed");
    validate_flat_prehir(&flat).expect("flat prehir must validate");
    flat
}

#[test]
fn sysv_x64_straight_line_arithmetic_and_return() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rsi = reg_vn(&opts, "rsi", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::IntAdd, Some(rax), vec![rdi, rsi]),
            op(0x1004, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "add_pair", &opts, None);
    assert_eq!(flat.param_ids.len(), 2);
    assert_eq!(
        flat.return_type,
        NirType::Int {
            bits: 64,
            signed: false
        }
    );
    assert!(matches!(
        flat.blocks.last().map(|b| &b.term),
        Some(FlatTerm::Return { value: Some(_), .. })
    ));
}

#[test]
fn big_endian_ppc64_subregister_param_and_low_word_return() {
    let opts = abi_options(CallingConvention::PowerPc64, "ELF", true, true);
    let r3 = reg_vn(&opts, "r3", 8);
    let r4 = reg_vn(&opts, "r4", 8);
    // Low 32-bit word of a 64-bit big-endian register sits at offset + 4.
    let r3_lo = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: r3.offset + 4,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let r4_lo = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: r4.offset + 4,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::IntAdd,
                Some(r3_lo.clone()),
                vec![r3_lo.clone(), r4_lo],
            ),
            op(0x1004, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "ppc_add32", &opts, None);
    assert_eq!(flat.param_ids.len(), 2);
    assert_eq!(
        flat.return_type,
        NirType::Int {
            bits: 32,
            signed: false
        }
    );
    // On BE, the low 32-bit word of 64-bit r3 needs NO right shift (byte_off 4 -> shift_bytes 0).
    let has_shifted_extract = flat.blocks[0].stmts.iter().any(|stmt| {
        matches!(
            stmt,
            PreHirStmt::Assign {
                rhs: PreHirExpr::Cast {
                    expr,
                    ..
                },
                ..
            } if matches!(expr.as_ref(), PreHirExpr::Binary { op: PreHirBinaryOp::Shr, .. })
        )
    });
    assert!(
        !has_shifted_extract,
        "BE low 32-bit sub-register must not shift right: {:?}",
        flat.blocks[0].stmts
    );

    // High 32-bit word on BE (offset + 0) MUST shift right by 32 bits.
    let r3_hi = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: r3.offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let pcode_hi = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::Copy, Some(r3_lo), vec![r3_hi]),
            op(0x1004, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat_hi = build_and_validate(&pcode_hi, "ppc_hi32", &opts, None);
    let hi_shifts_32 = flat_hi.blocks[0].stmts.iter().any(|stmt| {
        format!("{stmt:?}").contains("op: Shr") && format!("{stmt:?}").contains("Const(32,")
    }) || matches!(
        &flat_hi.blocks[0].term,
        FlatTerm::Return {
            value: Some(val),
            ..
        } if format!("{val:?}").contains("op: Shr") && format!("{val:?}").contains("Const(32,")
    );
    assert!(
        hi_shifts_32,
        "BE high 32-bit sub-register must shift right by 32: {:?}",
        flat_hi.blocks[0]
    );
}

#[test]
fn x86_32_stack_passed_arguments_become_formal_parameters() {
    let opts = abi_options(CallingConvention::X86_32, "ELF", false, false);
    let esp = reg_vn(&opts, "esp", 4);
    let eax = reg_vn(&opts, "eax", 4);
    let addr1 = uniq(0x10, 4);
    let addr2 = uniq(0x20, 4);
    let a = uniq(0x30, 4);
    let b = uniq(0x40, 4);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::IntAdd,
                Some(addr1.clone()),
                vec![esp.clone(), Varnode::constant(4, 4)],
            ),
            op(
                0x1004,
                PcodeOpcode::Load,
                Some(a.clone()),
                vec![Varnode::constant(RAM as i64, 4), addr1],
            ),
            op(
                0x1008,
                PcodeOpcode::IntAdd,
                Some(addr2.clone()),
                vec![esp, Varnode::constant(8, 4)],
            ),
            op(
                0x100c,
                PcodeOpcode::Load,
                Some(b.clone()),
                vec![Varnode::constant(RAM as i64, 4), addr2],
            ),
            op(0x1010, PcodeOpcode::IntAdd, Some(eax), vec![a, b]),
            op(0x1014, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "cdecl_add", &opts, None);
    assert_eq!(
        flat.param_ids.len(),
        2,
        "stack args at +4 and +8 become param_1/param_2"
    );
    assert!(matches!(
        flat.storage(flat.binding(flat.param_ids[0]).unwrap().storage)
            .unwrap()
            .storage,
        FlatStorage::Stack {
            offset: 4,
            size: 4,
            ..
        }
    ));
    assert!(matches!(
        flat.storage(flat.binding(flat.param_ids[1]).unwrap().storage)
            .unwrap()
            .storage,
        FlatStorage::Stack {
            offset: 8,
            size: 4,
            ..
        }
    ));
}

#[test]
fn mid_block_forward_cbranch_splits_into_clean_diamond() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let edi = reg_vn(&opts, "edi", 4);
    let eax = reg_vn(&opts, "eax", 4);
    let cond = uniq(0x10, 1);
    // Simulates cmov-style skip inside one basic block:
    //   eax = edi; cond = (edi <s 0); if (cond) goto 0x1010; eax = 0; 0x1010: return
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::Copy,
                Some(eax.clone()),
                vec![edi.clone()],
            ),
            op(
                0x1004,
                PcodeOpcode::IntSLess,
                Some(cond.clone()),
                vec![edi, Varnode::constant(0, 4)],
            ),
            op(
                0x1008,
                PcodeOpcode::CBranch,
                None,
                vec![ram_target(0x1010, 8), cond],
            ),
            op(
                0x100c,
                PcodeOpcode::Copy,
                Some(eax),
                vec![Varnode::constant(0, 4)],
            ),
            op(0x1010, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "clamp_zero", &opts, None);
    assert!(
        flat.blocks.len() >= 3,
        "mid-block CBranch must split into sub-blocks"
    );
    assert!(
        flat.blocks
            .iter()
            .any(|b| matches!(b.term, FlatTerm::Branch { .. }))
    );
}

#[test]
fn counted_loop_and_entry_header_loop_validate_cleanly() {
    let opts = abi_options(CallingConvention::AArch64, "ELF", true, false);
    let x0 = reg_vn(&opts, "x0", 8);
    let x1 = reg_vn(&opts, "x1", 8);
    let cond = uniq(0x10, 1);

    // Entry-header loop: b0 increments x0 and loops back to b0 while x0 < x1.
    let pcode = make_func(vec![
        (
            0x1000,
            vec![
                op(
                    0x1000,
                    PcodeOpcode::IntAdd,
                    Some(x0.clone()),
                    vec![x0.clone(), Varnode::constant(1, 8)],
                ),
                op(
                    0x1004,
                    PcodeOpcode::IntLess,
                    Some(cond.clone()),
                    vec![x0, x1],
                ),
                op(
                    0x1008,
                    PcodeOpcode::CBranch,
                    None,
                    vec![ram_target(0x1000, 8), cond],
                ),
            ],
        ),
        (0x1010, vec![op(0x1010, PcodeOpcode::Return, None, vec![])]),
    ]);
    let flat = build_and_validate(&pcode, "entry_loop", &opts, None);
    assert!(
        flat.blocks[0].is_synthetic_edge_block,
        "entry-header loop must insert synthetic pre-entry BlockId(0)"
    );
}

#[test]
fn irreducible_two_entry_cycle_builds_valid_flat_prehir() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rax = reg_vn(&opts, "rax", 8);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rsi = reg_vn(&opts, "rsi", 8);
    let cond = uniq(0x10, 1);

    let pcode = make_func(vec![
        (
            0x1000,
            vec![
                op(
                    0x1000,
                    PcodeOpcode::Copy,
                    Some(rax.clone()),
                    vec![Varnode::constant(0, 8)],
                ),
                op(
                    0x1004,
                    PcodeOpcode::IntNotEqual,
                    Some(cond.clone()),
                    vec![rdi.clone(), Varnode::constant(0, 8)],
                ),
                op(
                    0x1008,
                    PcodeOpcode::CBranch,
                    None,
                    vec![ram_target(0x1020, 8), cond.clone()],
                ),
            ],
        ),
        (
            0x1010,
            vec![
                op(
                    0x1010,
                    PcodeOpcode::IntAdd,
                    Some(rax.clone()),
                    vec![rax.clone(), rdi],
                ),
                op(
                    0x1014,
                    PcodeOpcode::CBranch,
                    None,
                    vec![ram_target(0x1020, 8), cond.clone()],
                ),
                op(
                    0x1018,
                    PcodeOpcode::Branch,
                    None,
                    vec![ram_target(0x1030, 8)],
                ),
            ],
        ),
        (
            0x1020,
            vec![
                op(
                    0x1020,
                    PcodeOpcode::IntAdd,
                    Some(rax.clone()),
                    vec![rax.clone(), rsi],
                ),
                op(
                    0x1024,
                    PcodeOpcode::CBranch,
                    None,
                    vec![ram_target(0x1010, 8), cond],
                ),
            ],
        ),
        (0x1030, vec![op(0x1030, PcodeOpcode::Return, None, vec![])]),
    ]);
    let flat = build_and_validate(&pcode, "irred_cycle", &opts, None);
    assert!(flat.blocks.len() >= 4);
}

#[test]
fn pointer_deref_stack_local_and_direct_call_work_via_call_effects() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rsp = reg_vn(&opts, "rsp", 8);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rsi = reg_vn(&opts, "rsi", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let slot_addr = uniq(0x10, 8);
    let tmp = uniq(0x20, 4);

    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::IntSub,
                Some(slot_addr.clone()),
                vec![rsp, Varnode::constant(8, 8)],
            ),
            op(
                0x1004,
                PcodeOpcode::Store,
                None,
                vec![
                    Varnode::constant(RAM as i64, 8),
                    slot_addr.clone(),
                    Varnode::constant(7, 4),
                ],
            ),
            op(
                0x1008,
                PcodeOpcode::Copy,
                Some(rdi.clone()),
                vec![slot_addr.clone()],
            ),
            op(
                0x100c,
                PcodeOpcode::Copy,
                Some(rsi),
                vec![Varnode::constant(3, 4)],
            ),
            op(
                0x1010,
                PcodeOpcode::Call,
                None,
                vec![call_target(0x4000, 8)],
            ),
            op(
                0x1014,
                PcodeOpcode::Load,
                Some(tmp.clone()),
                vec![Varnode::constant(RAM as i64, 8), slot_addr],
            ),
            op(
                0x1018,
                PcodeOpcode::IntAdd,
                Some(rax.clone()),
                vec![rax, tmp],
            ),
            op(0x101c, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let mut ctx = PreviewTypeContext::default();
    ctx.call_targets.insert(0x4000, "helper".to_string());

    let flat = build_and_validate(&pcode, "caller_local", &opts, Some(&ctx));
    assert!(
        flat.blocks[0].stmts.iter().any(|s| matches!(
            s,
            PreHirStmt::Assign {
                rhs: PreHirExpr::Call { target, .. },
                ..
            } if target == "helper"
        )),
        "expected call to helper: {:?}",
        flat.blocks[0].stmts
    );
    assert!(
        flat.blocks[0].stmts.iter().any(|s| matches!(
            s,
            PreHirStmt::Assign {
                rhs: PreHirExpr::AddressOfLocal(_),
                ..
            }
        )) || flat.blocks[0].stmts.iter().any(|s| {
            matches!(
                s,
                PreHirStmt::Assign {
                    rhs: PreHirExpr::Call { args, .. },
                    ..
                } if args.iter().any(|a| matches!(a, PreHirExpr::AddressOfLocal(_)))
            )
        }),
        "expected &local for stack slot address: {:?}",
        flat.blocks[0].stmts
    );
}

#[test]
fn parallel_copy_serializer_breaks_swap_cycle_with_temp() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let namer = RegisterNamer::from_options(&opts);
    let control = ControlRegs::from_options(&opts, 0);
    let pcode = make_func(vec![(
        0x1000,
        vec![op(0x1000, PcodeOpcode::Return, None, vec![])],
    )]);
    let ssa = fission_midend_core::ir::NirScalarSsa::default();
    let liveness = LiveSlice::default();
    let mut tables = V2Tables::build(
        &pcode,
        &ssa,
        &std::collections::BTreeMap::new(),
        &liveness,
        &opts,
        None,
        &namer,
        &control,
        0,
        false,
    );
    let ty = uint_type(8);
    let a = tables.alloc_temp(8, ty.clone());
    let b = tables.alloc_temp(8, ty.clone());
    let stmts = serialize_parallel_copies(
        &[(a, b, ty.clone()), (b, a, ty)],
        &mut tables,
        StmtOrigin::NONE,
    );
    assert_eq!(
        stmts.len(),
        3,
        "swap cycle requires 3 assignments using a temp"
    );
    assert!(
        matches!(&stmts[0], PreHirStmt::Assign { lhs: PreHirLValue::Var(name), .. } if name.starts_with("t_"))
    );
    // Suppress unused imports warning check when cfg(test) compiles.
    let _ = (SsaDynamicGuardKind::Call, NirBindingOrigin::Temp);
}

#[test]
fn dead_prologue_spill_is_eliminated_while_demanded_spill_stays_live() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rsp = reg_vn(&opts, "rsp", 8);
    let rbp = reg_vn(&opts, "rbp", 8);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let tmp = uniq(0x10, 8);
    let reload = uniq(0x20, 8);

    // Dead save/restore of callee-saved rbp across entry/exit.
    let pcode_dead = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::Copy,
                Some(tmp.clone()),
                vec![rbp.clone()],
            ),
            op(
                0x1000,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), Varnode::constant(8, 8)],
            ),
            op(
                0x1000,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(RAM as i64, 8), rsp.clone(), tmp],
            ),
            op(
                0x1004,
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![rdi.clone()],
            ),
            op(
                0x1008,
                PcodeOpcode::Load,
                Some(rbp.clone()),
                vec![Varnode::constant(RAM as i64, 8), rsp.clone()],
            ),
            op(0x100c, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat_dead = build_and_validate(&pcode_dead, "dead_spill", &opts, None);
    assert_eq!(flat_dead.param_ids.len(), 1);
    assert!(
        flat_dead
            .bindings
            .iter()
            .all(|b| !matches!(b.origin, Some(NirBindingOrigin::StackOffset(_)))),
        "dead prologue spill must not create stack locals: {:?}",
        flat_dead.bindings
    );

    // Companion case: the spilled slot IS reloaded and returned, so it stays live.
    let pcode_live = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), Varnode::constant(8, 8)],
            ),
            op(
                0x1000,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(RAM as i64, 8), rsp.clone(), rbp],
            ),
            op(
                0x1004,
                PcodeOpcode::Load,
                Some(reload.clone()),
                vec![Varnode::constant(RAM as i64, 8), rsp],
            ),
            op(0x1008, PcodeOpcode::IntAdd, Some(rax), vec![rdi, reload]),
            op(0x100c, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat_live = build_and_validate(&pcode_live, "demanded_spill", &opts, None);
    assert!(
        flat_live
            .bindings
            .iter()
            .any(|b| matches!(b.origin, Some(NirBindingOrigin::StackOffset(-8)))),
        "demanded spill slot must remain live: {:?}",
        flat_live.bindings
    );
}

#[test]
fn non_param_register_input_keeps_canonical_sla_name() {
    let opts = abi_options(CallingConvention::PowerPc64, "ELF", true, true);
    let r3 = reg_vn(&opts, "r3", 8);
    let xer_so = reg_vn(&opts, "xer_so", 1);
    let ext = uniq(0x10, 8);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::IntZExt,
                Some(ext.clone()),
                vec![xer_so],
            ),
            op(0x1004, PcodeOpcode::IntAdd, Some(r3.clone()), vec![r3, ext]),
            op(0x1008, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "ppc_xer_so_read", &opts, None);
    assert!(
        flat.bindings.iter().any(|b| b.name == "xer_so"),
        "non-parameter register Input must keep canonical SLA name 'xer_so': {:?}",
        flat.bindings.iter().map(|b| &b.name).collect::<Vec<_>>()
    );
}

#[test]
fn popcount_lzcount_indirect_and_return_target_callother_artifact() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let pc = uniq(0x10, 1);
    let pc_ext = uniq(0x14, 8);
    let lz = uniq(0x20, 8);
    let ind = uniq(0x30, 8);
    let sum = uniq(0x40, 8);

    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::PopCount,
                Some(pc.clone()),
                vec![rdi.clone()],
            ),
            op(0x1000, PcodeOpcode::IntZExt, Some(pc_ext.clone()), vec![pc]),
            op(0x1004, PcodeOpcode::LzCount, Some(lz.clone()), vec![rdi]),
            op(
                0x1008,
                PcodeOpcode::Indirect,
                Some(ind.clone()),
                vec![lz, Varnode::constant(0, 8)],
            ),
            op(
                0x100c,
                PcodeOpcode::IntAdd,
                Some(sum.clone()),
                vec![pc_ext, ind],
            ),
            op(0x1010, PcodeOpcode::Copy, Some(rax), vec![sum]),
            // Return-address mode bookkeeping artifact sharing address with Return.
            op(
                0x1014,
                PcodeOpcode::CallOther,
                None,
                vec![Varnode::constant(7, 4)],
            ),
            op(0x1014, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "bit_intrinsics", &opts, None);
    let stmts = &flat.blocks[0].stmts;
    let body_dbg = format!("{:?}", flat.blocks[0]);
    assert!(
        body_dbg.contains("\"__popcount\""),
        "expected __popcount call in {body_dbg}"
    );
    assert!(
        body_dbg.contains("\"__lzcnt\""),
        "expected __lzcnt call in {body_dbg}"
    );
    assert!(
        !stmts.iter().any(|s| matches!(
            s,
            PreHirStmt::Expr(PreHirExpr::Call { target, .. }, _) if target.starts_with("__userop_")
        )),
        "return-target CallOther artifact must be skipped: {stmts:?}"
    );
}

#[test]
fn constant_folded_stack_offset_spill_is_filtered_when_dead() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rsp = reg_vn(&opts, "rsp", 8);
    let rbx = reg_vn(&opts, "rbx", 8);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let base = uniq(0x10, 8);
    let t1 = uniq(0x20, 8);
    let t2 = uniq(0x28, 8);
    let t3 = uniq(0x30, 8);
    let t4 = uniq(0x38, 8);
    let addr = uniq(0x40, 8);

    // Mirrors s390x stmg arithmetic: ((0x10 + 0xb - 0xb) & 0xf) * 8 + (sp + 0x58).
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::IntAdd,
                Some(base.clone()),
                vec![rsp, Varnode::constant(0x58, 8)],
            ),
            op(
                0x1000,
                PcodeOpcode::IntAdd,
                Some(t1.clone()),
                vec![Varnode::constant(0x10, 8), Varnode::constant(0xb, 8)],
            ),
            op(
                0x1000,
                PcodeOpcode::IntSub,
                Some(t2.clone()),
                vec![t1, Varnode::constant(0xb, 8)],
            ),
            op(
                0x1000,
                PcodeOpcode::IntAnd,
                Some(t3.clone()),
                vec![t2, Varnode::constant(0xf, 8)],
            ),
            op(
                0x1000,
                PcodeOpcode::IntMult,
                Some(t4.clone()),
                vec![t3, Varnode::constant(8, 8)],
            ),
            op(
                0x1000,
                PcodeOpcode::IntAdd,
                Some(addr.clone()),
                vec![base, t4],
            ),
            op(
                0x1000,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(RAM as i64, 8), addr, rbx],
            ),
            op(0x1004, PcodeOpcode::Copy, Some(rax), vec![rdi]),
            op(0x1008, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "folded_spill", &opts, None);
    assert!(
        flat.blocks[0].stmts.iter().all(|s| !matches!(
            s,
            PreHirStmt::Assign {
                lhs: PreHirLValue::Deref { .. },
                ..
            }
        )),
        "dead constant-folded entry spill must be filtered: {:?}",
        flat.blocks[0].stmts
    );
}

#[test]
fn big_endian_partial_low_word_write_does_not_shift_by_32() {
    let opts = abi_options(CallingConvention::PowerPc64, "ELF", true, true);
    let r3 = reg_vn(&opts, "r3", 8);
    let r4 = reg_vn(&opts, "r4", 8);
    let r3_lo = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: r3.offset + 4,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let r3_hi_dead = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: r3.offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    // Establish a lane boundary on r3_lo/r3_hi_dead via an initial low-word read
    // and then perform an 8-byte IntAdd into r3 where only r3_lo reaches Return.
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::Copy,
                Some(r3_lo.clone()),
                vec![r3_lo.clone()],
            ),
            op(
                0x1004,
                PcodeOpcode::IntAdd,
                Some(r3.clone()),
                vec![r3.clone(), r4],
            ),
            op(0x1008, PcodeOpcode::IntSExt, Some(r3), vec![r3_lo.clone()]),
            op(0x100c, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let _ = r3_hi_dead;
    let flat = build_and_validate(&pcode, "be_low_word_only", &opts, None);
    let has_bad_shr32 = flat.blocks.iter().flat_map(|b| &b.stmts).any(|s| match s {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs: PreHirExpr::Cast { expr, .. },
            ..
        } => {
            flat.bindings
                .iter()
                .find(|b| &b.name == name)
                .is_some_and(|b| b.register_origin == Some((r3_lo.offset, 4)))
                && matches!(
                    expr.as_ref(),
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shr,
                        rhs,
                        ..
                    } if matches!(rhs.as_ref(), PreHirExpr::Const(32, _))
                )
        }
        _ => false,
    });
    assert!(
        !has_bad_shr32,
        "BE low 32-bit half of 64-bit write must not shift right by 32 when high half is dead: {:?}",
        flat.blocks[0].stmts
    );
}

#[test]
fn wide_128bit_mul_high_preserves_128bit_type() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rsi = reg_vn(&opts, "rsi", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let a128 = uniq(0x10, 16);
    let b128 = uniq(0x30, 16);
    let prod = uniq(0x50, 16);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::IntZExt, Some(a128.clone()), vec![rdi]),
            op(0x1004, PcodeOpcode::IntZExt, Some(b128.clone()), vec![rsi]),
            op(
                0x1008,
                PcodeOpcode::IntMult,
                Some(prod.clone()),
                vec![a128, b128],
            ),
            op(
                0x100c,
                PcodeOpcode::SubPiece,
                Some(rax),
                vec![prod, Varnode::constant(8, 4)],
            ),
            op(0x1010, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "mul128_hi", &opts, None);
    let block_dbg = format!("{:?}", flat.blocks[0]);
    assert!(
        flat.bindings.iter().any(|b| b.ty
            == NirType::Int {
                bits: 128,
                signed: false
            })
            || block_dbg.contains("bits: 128, signed: false"),
        "16-byte IntMult product must preserve Int{{128, false}} type: bindings={:?} block={block_dbg}",
        flat.bindings
            .iter()
            .map(|b| (&b.name, &b.ty))
            .collect::<Vec<_>>()
    );
}

#[test]
fn aarch64_stack_arg_at_zero_offset_becomes_formal_param() {
    let opts = abi_options(CallingConvention::AArch64, "ELF", true, false);
    let sp = reg_vn(&opts, "sp", 8);
    let x0 = reg_vn(&opts, "x0", 8);
    let loaded = uniq(0x10, 4);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::Load,
                Some(loaded.clone()),
                vec![Varnode::constant(RAM as i64, 8), sp],
            ),
            op(0x1004, PcodeOpcode::IntZExt, Some(x0), vec![loaded]),
            op(0x1008, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "stack_arg0", &opts, None);
    // AArch64 has 8 int register slots (0..8), so the first stack argument is param_9.
    assert_eq!(
        flat.param_ids.len(),
        9,
        "stack load at [sp + 0] must fill contiguous register slots 0..8 and become param_9"
    );
    assert!(matches!(
        flat.storage(flat.binding(flat.param_ids[8]).unwrap().storage)
            .unwrap()
            .storage,
        FlatStorage::Stack {
            offset: 0,
            size: 4,
            ..
        }
    ));
}

fn build_with_binary_and_validate(
    pcode: &PcodeFunction,
    name: &str,
    options: &MlilPreviewOptions,
    binary: Option<&LoadedBinary>,
    type_context: Option<&PreviewTypeContext>,
) -> FlatPreHirFunction {
    let flat = build_flat_prehir(pcode, name, 0x1000, options, binary, type_context)
        .expect("build_flat_prehir must succeed");
    validate_flat_prehir(&flat).expect("flat prehir must validate");
    flat
}

fn make_rodata_binary(arch_spec: &str, is_64bit: bool, va: u64, bytes: Vec<u8>) -> LoadedBinary {
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
    LoadedBinaryBuilder::new("jt-test".to_string(), DataBuffer::Heap(bytes.clone()))
        .format("ELF")
        .arch_spec(arch_spec)
        .is_64bit(is_64bit)
        .image_base(0x1000)
        .add_section(SectionInfo {
            name: ".rodata".to_string(),
            virtual_address: va,
            virtual_size: bytes.len() as u64,
            file_offset: 0,
            file_size: bytes.len() as u64,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("synthetic jump-table binary must build")
}

#[test]
fn le_absolute_jump_table_recovers_flat_switch() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let edi = reg_vn(&opts, "edi", 4);
    let eax = reg_vn(&opts, "eax", 4);
    let rcx = reg_vn(&opts, "rcx", 8);
    let ecx = reg_vn(&opts, "ecx", 4);
    let cf = uniq(0x10, 1);
    let sub = uniq(0x14, 4);
    let zf = uniq(0x18, 1);
    let bor = uniq(0x1c, 1);
    let cond = uniq(0x20, 1);
    let scaled = uniq(0x30, 8);
    let addr = uniq(0x38, 8);
    let target = uniq(0x40, 8);

    let table_va = 0x2000u64;
    let mut table_bytes = Vec::new();
    for dst in [0x1100u64, 0x1110, 0x1100, 0x1120, 0x1110] {
        table_bytes.extend_from_slice(&dst.to_le_bytes());
    }
    let binary = make_rodata_binary("x86:LE:64:default", true, table_va, table_bytes);

    let mut pcode = make_func(vec![
        (
            0x1000,
            vec![
                op(
                    0x1000,
                    PcodeOpcode::IntLess,
                    Some(cf.clone()),
                    vec![edi.clone(), Varnode::constant(4, 4)],
                ),
                op(
                    0x1000,
                    PcodeOpcode::IntSub,
                    Some(sub.clone()),
                    vec![edi.clone(), Varnode::constant(4, 4)],
                ),
                op(
                    0x1000,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![sub, Varnode::constant(0, 4)],
                ),
                op(0x1004, PcodeOpcode::BoolOr, Some(bor.clone()), vec![cf, zf]),
                op(
                    0x1004,
                    PcodeOpcode::BoolNegate,
                    Some(cond.clone()),
                    vec![bor],
                ),
                op(
                    0x1004,
                    PcodeOpcode::CBranch,
                    None,
                    vec![ram_target(0x1130, 8), cond],
                ),
            ],
        ),
        (
            0x1010,
            vec![
                op(0x1010, PcodeOpcode::Copy, Some(ecx.clone()), vec![edi]),
                op(0x1010, PcodeOpcode::IntZExt, Some(rcx.clone()), vec![ecx]),
                op(
                    0x1014,
                    PcodeOpcode::IntMult,
                    Some(scaled.clone()),
                    vec![rcx, Varnode::constant(8, 8)],
                ),
                op(
                    0x1014,
                    PcodeOpcode::IntAdd,
                    Some(addr.clone()),
                    vec![Varnode::constant(table_va as i64, 8), scaled],
                ),
                op(
                    0x1018,
                    PcodeOpcode::Load,
                    Some(target.clone()),
                    vec![Varnode::constant(RAM as i64, 4), addr],
                ),
                op(0x101c, PcodeOpcode::BranchInd, None, vec![target]),
            ],
        ),
        (
            0x1100,
            vec![
                op(
                    0x1100,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![Varnode::constant(10, 4)],
                ),
                op(0x1104, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x1110,
            vec![
                op(
                    0x1110,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![Varnode::constant(20, 4)],
                ),
                op(0x1114, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x1120,
            vec![
                op(
                    0x1120,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![Varnode::constant(30, 4)],
                ),
                op(0x1124, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x1130,
            vec![
                op(
                    0x1130,
                    PcodeOpcode::Copy,
                    Some(eax),
                    vec![Varnode::constant(99, 4)],
                ),
                op(0x1134, PcodeOpcode::Return, None, vec![]),
            ],
        ),
    ]);
    pcode.blocks[1].successors = vec![2, 3, 4];

    let flat = build_with_binary_and_validate(&pcode, "switch_le", &opts, Some(&binary), None);
    let sw = flat
        .blocks
        .iter()
        .find_map(|b| match &b.term {
            FlatTerm::Switch {
                selector,
                cases,
                default,
                fallback_stmt,
                ..
            } => Some((selector, cases, default, fallback_stmt)),
            _ => None,
        })
        .expect("expected FlatTerm::Switch");
    assert!(sw.2.is_some(), "fallthrough block 0x1100 becomes default");
    assert!(sw.3.is_none());
    assert!(matches!(sw.0, PreHirExpr::Var(_)));
    let total_cases: usize = sw.1.iter().map(|c| c.values.len()).sum();
    assert_eq!(
        total_cases, 3,
        "non-default cases 1, 3, 4 must all be recovered: {:?}",
        sw.1
    );
}

#[test]
fn scaled_relative_and_be_jump_tables_recover_flat_switch() {
    // 1. Thumb-style 1-byte relative scaled table (`0x11150 + zext(load(1B)) * 2`)
    //    with `bhi` De Morgan guard and same-address mode-switch CallOther artifact.
    let thumb_opts = abi_options(CallingConvention::Arm32, "ELF", false, false);
    let r0 = reg_vn(&thumb_opts, "r0", 4);
    let cf = uniq(0x10, 1);
    let sub = uniq(0x14, 4);
    let zf = uniq(0x18, 1);
    let not_zf = uniq(0x1c, 1);
    let cond = uniq(0x20, 1);
    let tbl_addr = uniq(0x30, 4);
    let entry_b = uniq(0x34, 1);
    let entry_w = uniq(0x38, 4);
    let scaled = uniq(0x3c, 4);
    let dst_pc = uniq(0x40, 4);
    let base_va = 0x11150u64;
    // Deltas * 2 from 0x11150 -> 0x11160, 0x11170, 0x11180, 0x11160, 0x11170.
    let thumb_bin = make_rodata_binary("ARM:LE:32:v7", false, base_va, vec![8, 16, 24, 8, 16]);

    let mut thumb_pcode = make_func(vec![
        (
            0x11148,
            vec![
                op(
                    0x11148,
                    PcodeOpcode::IntLessEqual,
                    Some(cf.clone()),
                    vec![Varnode::constant(4, 4), r0.clone()],
                ),
                op(
                    0x11148,
                    PcodeOpcode::IntSub,
                    Some(sub.clone()),
                    vec![r0.clone(), Varnode::constant(4, 4)],
                ),
                op(
                    0x11148,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![sub, Varnode::constant(0, 4)],
                ),
                op(
                    0x1114a,
                    PcodeOpcode::BoolNegate,
                    Some(not_zf.clone()),
                    vec![zf],
                ),
                op(
                    0x1114a,
                    PcodeOpcode::BoolAnd,
                    Some(cond.clone()),
                    vec![cf, not_zf],
                ),
                op(
                    0x1114a,
                    PcodeOpcode::CBranch,
                    None,
                    vec![ram_target(0x11190, 4), cond],
                ),
            ],
        ),
        (
            0x1114c,
            vec![
                op(
                    0x1114c,
                    PcodeOpcode::IntAdd,
                    Some(tbl_addr.clone()),
                    vec![Varnode::constant(base_va as i64, 4), r0.clone()],
                ),
                op(
                    0x1114c,
                    PcodeOpcode::Load,
                    Some(entry_b.clone()),
                    vec![Varnode::constant(RAM as i64, 4), tbl_addr],
                ),
                op(
                    0x1114c,
                    PcodeOpcode::IntZExt,
                    Some(entry_w.clone()),
                    vec![entry_b],
                ),
                op(
                    0x1114c,
                    PcodeOpcode::CallOther,
                    None,
                    vec![Varnode::constant(0x3e, 4), Varnode::constant(1, 1)],
                ),
                op(
                    0x1114c,
                    PcodeOpcode::IntMult,
                    Some(scaled.clone()),
                    vec![entry_w, Varnode::constant(2, 4)],
                ),
                op(
                    0x1114c,
                    PcodeOpcode::IntAdd,
                    Some(dst_pc.clone()),
                    vec![Varnode::constant(base_va as i64, 4), scaled],
                ),
                op(0x1114c, PcodeOpcode::BranchInd, None, vec![dst_pc]),
            ],
        ),
        (
            0x11160,
            vec![
                op(
                    0x11160,
                    PcodeOpcode::Copy,
                    Some(r0.clone()),
                    vec![Varnode::constant(1, 4)],
                ),
                op(0x11164, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x11170,
            vec![
                op(
                    0x11170,
                    PcodeOpcode::Copy,
                    Some(r0.clone()),
                    vec![Varnode::constant(2, 4)],
                ),
                op(0x11174, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x11180,
            vec![
                op(
                    0x11180,
                    PcodeOpcode::Copy,
                    Some(r0.clone()),
                    vec![Varnode::constant(3, 4)],
                ),
                op(0x11184, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x11190,
            vec![
                op(
                    0x11190,
                    PcodeOpcode::Copy,
                    Some(r0),
                    vec![Varnode::constant(9, 4)],
                ),
                op(0x11194, PcodeOpcode::Return, None, vec![]),
            ],
        ),
    ]);
    thumb_pcode.blocks[1].successors = vec![2, 3, 4];

    let thumb_flat = build_with_binary_and_validate(
        &thumb_pcode,
        "switch_thumb_rel",
        &thumb_opts,
        Some(&thumb_bin),
        None,
    );
    let (thumb_cases, thumb_default): (usize, Option<BlockId>) = thumb_flat
        .blocks
        .iter()
        .find_map(|b| match &b.term {
            FlatTerm::Switch { cases, default, .. } => {
                Some((cases.iter().map(|c| c.values.len()).sum(), *default))
            }
            _ => None,
        })
        .expect("Thumb relative scaled table must recover FlatTerm::Switch");
    assert!(thumb_default.is_some());
    assert_eq!(thumb_cases, 3);
    assert!(
        !thumb_flat.blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(
            s,
            PreHirStmt::Expr(PreHirExpr::Call { target, .. }, _) if target.starts_with("__userop_")
        )),
        "mode-switch CallOther at BranchInd address must be skipped"
    );

    // 2. BE 4-byte absolute table with two-stage constant pointer addition,
    //    `IntEqual(IntZExt(IntLess(a0, 5)), 0)` guard, and `IntAnd(Int2Comp(2), raw)`.
    let be_opts = abi_options(CallingConvention::Mips32, "ELF", false, true);
    let a0 = reg_vn(&be_opts, "a0", 4);
    let v0 = reg_vn(&be_opts, "v0", 4);
    let lt = uniq(0x10, 1);
    let ext = uniq(0x14, 4);
    let eqz = uniq(0x18, 1);
    let shl = uniq(0x20, 4);
    let hi = uniq(0x24, 4);
    let mid = uniq(0x28, 4);
    let ptr = uniq(0x2c, 4);
    let raw = uniq(0x30, 4);
    let mask = uniq(0x34, 4);
    let masked = uniq(0x38, 4);
    let mut be_bytes = Vec::new();
    for dst in [0x20100u32, 0x20110, 0x20120, 0x20110, 0x20100] {
        be_bytes.extend_from_slice(&dst.to_be_bytes());
    }
    let be_bin = make_rodata_binary("MIPS:BE:32:default", false, 0x10168, be_bytes);

    let mut be_pcode = make_func(vec![
        (
            0x20000,
            vec![
                op(
                    0x20000,
                    PcodeOpcode::IntLess,
                    Some(lt.clone()),
                    vec![a0.clone(), Varnode::constant(5, 4)],
                ),
                op(0x20000, PcodeOpcode::IntZExt, Some(ext.clone()), vec![lt]),
                op(
                    0x20004,
                    PcodeOpcode::IntEqual,
                    Some(eqz.clone()),
                    vec![ext, Varnode::constant(0, 4)],
                ),
                op(
                    0x20004,
                    PcodeOpcode::CBranch,
                    None,
                    vec![ram_target(0x20130, 4), eqz],
                ),
            ],
        ),
        (
            0x20010,
            vec![
                op(
                    0x20010,
                    PcodeOpcode::IntLeft,
                    Some(shl.clone()),
                    vec![a0, Varnode::constant(2, 4)],
                ),
                op(
                    0x20014,
                    PcodeOpcode::IntLeft,
                    Some(hi.clone()),
                    vec![Varnode::constant(1, 4), Varnode::constant(0x10, 4)],
                ),
                op(
                    0x20018,
                    PcodeOpcode::IntAdd,
                    Some(mid.clone()),
                    vec![shl, hi],
                ),
                op(
                    0x2001c,
                    PcodeOpcode::IntAdd,
                    Some(ptr.clone()),
                    vec![mid, Varnode::constant(0x168, 4)],
                ),
                op(
                    0x20020,
                    PcodeOpcode::Load,
                    Some(raw.clone()),
                    vec![Varnode::constant(RAM as i64, 4), ptr],
                ),
                op(
                    0x20024,
                    PcodeOpcode::Int2Comp,
                    Some(mask.clone()),
                    vec![Varnode::constant(2, 4)],
                ),
                op(
                    0x20024,
                    PcodeOpcode::IntAnd,
                    Some(masked.clone()),
                    vec![mask, raw],
                ),
                op(0x20024, PcodeOpcode::BranchInd, None, vec![masked]),
            ],
        ),
        (
            0x20100,
            vec![
                // Delay-slot op emitted at 0x20104 ahead of Branch at 0x20100;
                // block entry remains 0x20100.
                op(
                    0x20104,
                    PcodeOpcode::Copy,
                    Some(v0.clone()),
                    vec![Varnode::constant(1, 4)],
                ),
                op(
                    0x20100,
                    PcodeOpcode::Branch,
                    None,
                    vec![ram_target(0x20140, 4)],
                ),
            ],
        ),
        (
            0x20110,
            vec![
                op(
                    0x20110,
                    PcodeOpcode::Copy,
                    Some(v0.clone()),
                    vec![Varnode::constant(2, 4)],
                ),
                op(0x20114, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x20120,
            vec![
                op(
                    0x20120,
                    PcodeOpcode::Copy,
                    Some(v0.clone()),
                    vec![Varnode::constant(3, 4)],
                ),
                op(0x20124, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x20130,
            vec![
                op(
                    0x20130,
                    PcodeOpcode::Copy,
                    Some(v0),
                    vec![Varnode::constant(9, 4)],
                ),
                op(0x20134, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x20140,
            vec![op(0x20140, PcodeOpcode::Return, None, vec![])],
        ),
    ]);
    be_pcode.blocks[1].successors = vec![2, 3, 4];

    let be_flat =
        build_with_binary_and_validate(&be_pcode, "switch_be", &be_opts, Some(&be_bin), None);
    let (be_cases, be_default): (usize, Option<BlockId>) = be_flat
        .blocks
        .iter()
        .find_map(|b| match &b.term {
            FlatTerm::Switch { cases, default, .. } => {
                Some((cases.iter().map(|c| c.values.len()).sum(), *default))
            }
            _ => None,
        })
        .expect("BE two-stage jump table must recover FlatTerm::Switch");
    assert!(be_default.is_some());
    assert_eq!(be_cases, 3);
}

#[test]
fn constant_target_branch_ind_recovers_tail_call_with_args_and_origin() {
    let opts = abi_options(CallingConvention::RiscV64, "ELF", true, false);
    let a0 = reg_vn(&opts, "a0", 8);
    let a1 = reg_vn(&opts, "a1", 8);
    let t1 = reg_vn(&opts, "t1", 8);
    let add_tmp = uniq(0x10, 8);
    let neg_one = uniq(0x18, 8);
    let target = uniq(0x20, 8);

    // Simulates RISC-V `auipc t1, 0; jr -0x54(t1)` forwarding a0 and writing a1 = a0 + 1.
    let pcode = make_func(vec![(
        0x10011ac,
        vec![
            op(
                0x10011ac,
                PcodeOpcode::IntAdd,
                Some(a1),
                vec![a0, Varnode::constant(1, 8)],
            ),
            op(
                0x10011ac,
                PcodeOpcode::IntAdd,
                Some(t1.clone()),
                vec![Varnode::constant(0, 8), Varnode::constant(0x10011ac, 8)],
            ),
            op(
                0x10011b0,
                PcodeOpcode::IntAdd,
                Some(add_tmp.clone()),
                vec![t1, Varnode::constant(-0x54, 8)],
            ),
            op(
                0x10011b0,
                PcodeOpcode::IntNegate,
                Some(neg_one.clone()),
                vec![Varnode::constant(1, 8)],
            ),
            op(
                0x10011b0,
                PcodeOpcode::IntAnd,
                Some(target.clone()),
                vec![add_tmp, neg_one],
            ),
            op(0x10011b0, PcodeOpcode::BranchInd, None, vec![target]),
        ],
    )]);
    let mut ctx = PreviewTypeContext::default();
    ctx.call_targets
        .insert(0x1001158, "callee_tail".to_string());

    let flat = build_and_validate(&pcode, "tail_ind", &opts, Some(&ctx));
    match &flat.blocks.last().unwrap().term {
        FlatTerm::Leave {
            stmt:
                PreHirStmt::Return(
                    Some(PreHirExpr::Call {
                        origin,
                        target,
                        args,
                        ..
                    }),
                    _,
                ),
        } => {
            assert_eq!(target, "callee_tail");
            assert_eq!(origin.map(|o| o.instruction_address), Some(0x10011b0));
            assert_eq!(
                args.len(),
                2,
                "expected pass-through a0 and written a1: {args:?}"
            );
        }
        other => panic!("expected tail-call Leave(Return(Call)), got {other:?}"),
    }
}

#[test]
fn multi_piece_stack_address_lowers_to_address_of_local() {
    let opts = abi_options(CallingConvention::AArch64, "ELF", true, false);
    let sp = reg_vn(&opts, "sp", 8);
    let x0 = reg_vn(&opts, "x0", 8);
    let w0 = reg_vn(&opts, "w0", 4);
    let slot_addr = uniq(0x10, 8);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            // Establish a 4-byte lane boundary on x0 before writing the 8-byte stack address.
            op(
                0x1000,
                PcodeOpcode::Copy,
                Some(w0),
                vec![Varnode::constant(0, 4)],
            ),
            op(
                0x1004,
                PcodeOpcode::IntSub,
                Some(slot_addr.clone()),
                vec![sp, Varnode::constant(8, 8)],
            ),
            op(
                0x1008,
                PcodeOpcode::Store,
                None,
                vec![
                    Varnode::constant(RAM as i64, 8),
                    slot_addr.clone(),
                    Varnode::constant(42, 4),
                ],
            ),
            op(0x100c, PcodeOpcode::Copy, Some(x0), vec![slot_addr]),
            op(
                0x1010,
                PcodeOpcode::Call,
                None,
                vec![call_target(0x4000, 8)],
            ),
            op(0x1014, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let mut ctx = PreviewTypeContext::default();
    ctx.call_targets.insert(0x4000, "take_ptr".to_string());
    let flat = build_and_validate(&pcode, "multi_piece_addr", &opts, Some(&ctx));
    assert!(
        flat.blocks[0].stmts.iter().any(|s| match s {
            PreHirStmt::Assign {
                rhs: PreHirExpr::AddressOfLocal(_),
                ..
            } => true,
            PreHirStmt::Assign {
                rhs: PreHirExpr::Cast { expr, .. },
                ..
            } => {
                matches!(expr.as_ref(), PreHirExpr::AddressOfLocal(_))
                    || matches!(
                        expr.as_ref(),
                        PreHirExpr::Call { args, .. }
                            if args.iter().any(|a| matches!(a, PreHirExpr::AddressOfLocal(_)))
                    )
            }
            PreHirStmt::Assign {
                rhs: PreHirExpr::Call { args, .. },
                ..
            }
            | PreHirStmt::Expr(PreHirExpr::Call { args, .. }, _) => {
                args.iter()
                    .any(|a| matches!(a, PreHirExpr::AddressOfLocal(_)))
            }
            _ => false,
        }) && flat.blocks[0].stmts.iter().any(|s| {
            let rhs = match s {
                PreHirStmt::Assign { rhs, .. } | PreHirStmt::Expr(rhs, _) => rhs,
                _ => return false,
            };
            let call = match rhs {
                PreHirExpr::Cast { expr, .. } => expr.as_ref(),
                other => other,
            };
            matches!(
                call,
                PreHirExpr::Call { target, args, .. }
                    if target == "take_ptr"
                        && matches!(args.first(), Some(PreHirExpr::AddressOfLocal(_)))
            )
        }),
        "multi-piece stack address must lower to AddressOfLocal: {:?}",
        flat.blocks[0].stmts
    );
}

#[test]
fn constant_resolved_call_ind_resolves_target_and_respects_arity() {
    let opts = abi_options(CallingConvention::RiscV64, "ELF", true, false);
    let ra = reg_vn(&opts, "ra", 8);
    let a0 = reg_vn(&opts, "a0", 8);
    let a1 = reg_vn(&opts, "a1", 8);
    let sum = uniq(0x10, 8);
    let mask = uniq(0x18, 8);
    let target = uniq(0x20, 8);

    let pcode = make_func(vec![(
        0x100123a,
        vec![
            op(
                0x100123a,
                PcodeOpcode::IntAdd,
                Some(ra.clone()),
                vec![Varnode::constant(0, 8), Varnode::constant(0x100123a, 8)],
            ),
            op(
                0x100123e,
                PcodeOpcode::IntAdd,
                Some(sum.clone()),
                vec![ra.clone(), Varnode::constant(-0xce, 8)],
            ),
            op(
                0x100123e,
                PcodeOpcode::IntNegate,
                Some(mask.clone()),
                vec![Varnode::constant(1, 8)],
            ),
            op(
                0x100123e,
                PcodeOpcode::IntAnd,
                Some(target.clone()),
                vec![sum, mask],
            ),
            op(
                0x100123e,
                PcodeOpcode::Copy,
                Some(ra),
                vec![Varnode::constant(0x1001242, 8)],
            ),
            op(0x100123e, PcodeOpcode::CallInd, None, vec![target]),
            op(
                0x1001242,
                PcodeOpcode::IntAdd,
                Some(a0.clone()),
                vec![a0, a1],
            ),
            op(0x1001246, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let mut ctx = PreviewTypeContext::default();
    ctx.call_targets.insert(0x100116c, "rv_helper".to_string());
    ctx.call_prototype_summaries.insert(
        "rv_helper".to_string(),
        fission_midend_core::ir::NirCallPrototypeSummary {
            min_arity: 1,
            max_arity: 1,
            locked_exact_arity: Some(1),
            ..Default::default()
        },
    );

    let flat = build_and_validate(&pcode, "rv_call_ind", &opts, Some(&ctx));
    let call_args = flat.blocks[0]
        .stmts
        .iter()
        .find_map(|s| match s {
            PreHirStmt::Assign {
                rhs: PreHirExpr::Call { target, args, .. },
                ..
            }
            | PreHirStmt::Expr(PreHirExpr::Call { target, args, .. }, _)
                if target == "rv_helper" =>
            {
                Some(args.len())
            }
            _ => None,
        })
        .expect("resolved CallInd must emit call to rv_helper");
    assert_eq!(call_args, 1, "locked_exact_arity=1 must be respected");
    assert!(
        flat.bindings.iter().all(|b| b.name != "ra"),
        "resolved CallInd must not keep control register ra live"
    );
}

#[test]
fn private_frame_dummy_alignment_push_is_eliminated_when_dead() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rsp = reg_vn(&opts, "rsp", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let rdi = reg_vn(&opts, "rdi", 8);
    let tmp = uniq(0x10, 8);
    let reload = uniq(0x20, 8);

    let pcode_dead = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::Copy,
                Some(tmp.clone()),
                vec![rax.clone()],
            ),
            op(
                0x1000,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), Varnode::constant(8, 8)],
            ),
            op(
                0x1000,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(RAM as i64, 8), rsp.clone(), tmp],
            ),
            op(
                0x1004,
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![rdi.clone()],
            ),
            op(0x1008, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat_dead = build_and_validate(&pcode_dead, "dummy_push_dead", &opts, None);
    assert!(
        flat_dead
            .bindings
            .iter()
            .all(|b| !matches!(b.origin, Some(NirBindingOrigin::StackOffset(_)))),
        "dead private-frame dummy push rax must not create stack locals: {:?}",
        flat_dead.bindings
    );
    assert!(
        flat_dead.bindings.iter().all(|b| b.name != "rax"),
        "dead private-frame dummy push rax must not keep entry rax live"
    );

    let pcode_live = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), Varnode::constant(8, 8)],
            ),
            op(
                0x1000,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(RAM as i64, 8), rsp.clone(), rax.clone()],
            ),
            op(
                0x1004,
                PcodeOpcode::Load,
                Some(reload.clone()),
                vec![Varnode::constant(RAM as i64, 8), rsp],
            ),
            op(0x1008, PcodeOpcode::IntAdd, Some(rax), vec![rdi, reload]),
            op(0x100c, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat_live = build_and_validate(&pcode_live, "dummy_push_live", &opts, None);
    assert!(
        flat_live
            .bindings
            .iter()
            .any(|b| matches!(b.origin, Some(NirBindingOrigin::StackOffset(-8)))),
        "reloaded private-frame slot must remain live"
    );
}

#[test]
fn multi_lane_constant_table_base_recovers_flat_switch() {
    // Mirrors s390x `clijh r2l, 4; llgfr r0, r2l; sllg r1, r0, 3; larl r2, table; lg r1, 0(r2, r1); br r1`,
    // where reading the 32-bit low half splits a 64-bit BE register into two 4-byte SSA lanes.
    let opts = abi_options(CallingConvention::PowerPc64, "ELF", true, true);
    let r2 = reg_vn(&opts, "r3", 8);
    let r2l = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: r2.offset + 4,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let r0 = reg_vn(&opts, "r4", 8);
    let r1 = reg_vn(&opts, "r5", 8);
    let cond = uniq(0x10, 1);
    let ptr1 = uniq(0x20, 8);
    let ptr2 = uniq(0x28, 8);

    let table_va = 0x1000158u64;
    let mut table_bytes = Vec::new();
    for dst in [0x1001318u64, 0x1001328, 0x1001318, 0x1001330, 0x1001328] {
        table_bytes.extend_from_slice(&dst.to_be_bytes());
    }
    let binary = make_rodata_binary("PowerPC:BE:64:default", true, table_va, table_bytes);

    let mut pcode = make_func(vec![
        (
            0x10012fa,
            vec![
                op(
                    0x10012fa,
                    PcodeOpcode::IntLess,
                    Some(cond.clone()),
                    vec![Varnode::constant(4, 4), r2l.clone()],
                ),
                op(
                    0x10012fa,
                    PcodeOpcode::CBranch,
                    None,
                    vec![ram_target(0x100133c, 8), cond],
                ),
            ],
        ),
        (
            0x1001300,
            vec![
                op(0x1001300, PcodeOpcode::IntZExt, Some(r0.clone()), vec![r2l]),
                op(
                    0x1001304,
                    PcodeOpcode::IntLeft,
                    Some(r1.clone()),
                    vec![r0, Varnode::constant(3, 8)],
                ),
                op(
                    0x100130a,
                    PcodeOpcode::Copy,
                    Some(r2.clone()),
                    vec![Varnode::constant(table_va as i64, 8)],
                ),
                op(
                    0x1001310,
                    PcodeOpcode::IntAdd,
                    Some(ptr1.clone()),
                    vec![r2.clone(), r1.clone()],
                ),
                op(
                    0x1001310,
                    PcodeOpcode::IntAdd,
                    Some(ptr2.clone()),
                    vec![ptr1, Varnode::constant(0, 8)],
                ),
                op(
                    0x1001310,
                    PcodeOpcode::Load,
                    Some(r1.clone()),
                    vec![Varnode::constant(RAM as i64, 8), ptr2],
                ),
                op(0x1001316, PcodeOpcode::BranchInd, None, vec![r1]),
            ],
        ),
        (
            0x1001318,
            vec![
                op(
                    0x1001318,
                    PcodeOpcode::Copy,
                    Some(r2.clone()),
                    vec![Varnode::constant(10, 8)],
                ),
                op(0x100131a, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x1001328,
            vec![
                op(
                    0x1001328,
                    PcodeOpcode::Copy,
                    Some(r2.clone()),
                    vec![Varnode::constant(20, 8)],
                ),
                op(0x100132a, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x1001330,
            vec![
                op(
                    0x1001330,
                    PcodeOpcode::Copy,
                    Some(r2.clone()),
                    vec![Varnode::constant(30, 8)],
                ),
                op(0x1001332, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x100133c,
            vec![
                op(
                    0x100133c,
                    PcodeOpcode::Copy,
                    Some(r2),
                    vec![Varnode::constant(99, 8)],
                ),
                op(0x100133e, PcodeOpcode::Return, None, vec![]),
            ],
        ),
    ]);
    pcode.blocks[1].successors = vec![2, 3, 4];

    let flat = build_with_binary_and_validate(
        &pcode,
        "switch_s390x_split_base",
        &opts,
        Some(&binary),
        None,
    );
    let (total_cases, default): (usize, Option<BlockId>) = flat
        .blocks
        .iter()
        .find_map(|b| match &b.term {
            FlatTerm::Switch { cases, default, .. } => {
                Some((cases.iter().map(|c| c.values.len()).sum(), *default))
            }
            _ => None,
        })
        .expect("multi-lane constant table base must recover FlatTerm::Switch");
    assert!(default.is_some());
    assert_eq!(total_cases, 3);
}

#[test]
fn supervisor_callother_lowers_abi_args_and_assigns_return_output() {
    let mut opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    opts.userops.insert(1, "syscall".to_string());
    let rax = reg_vn(&opts, "rax", 8);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rsi = reg_vn(&opts, "rsi", 8);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![Varnode::constant(60, 8)],
            ),
            op(
                0x1004,
                PcodeOpcode::Copy,
                Some(rdi),
                vec![Varnode::constant(7, 8)],
            ),
            op(
                0x1008,
                PcodeOpcode::Copy,
                Some(rsi),
                vec![Varnode::constant(42, 8)],
            ),
            op(
                0x100c,
                PcodeOpcode::CallOther,
                None,
                vec![Varnode::constant(1, 4)],
            ),
            op(0x100e, PcodeOpcode::Return, None, vec![]),
        ],
    )]);

    let flat = build_and_validate(&pcode, "do_syscall", &opts, None);
    let mut saw_syscall_assign = false;
    for stmt in &flat.blocks[0].stmts {
        if let PreHirStmt::Assign {
            rhs: PreHirExpr::Call { target, args, .. },
            ..
        } = stmt
            && target == "syscall"
        {
            assert_eq!(
                args.len(),
                3,
                "syscall must carry syscall nr + contiguous rdi, rsi args: {args:?}"
            );
            saw_syscall_assign = true;
        }
    }
    assert!(
        saw_syscall_assign,
        "syscall CallOther must assign primary return register: {:?}",
        flat.blocks[0].stmts
    );
    assert!(matches!(
        flat.blocks[0].term,
        FlatTerm::Return { value: Some(_), .. }
    ));
}

#[test]
fn stale_clobbered_and_gapped_call_args_are_excluded() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rsi = reg_vn(&opts, "rsi", 8);
    let rcx = reg_vn(&opts, "rcx", 8);
    let mut ctx = PreviewTypeContext::default();
    ctx.call_targets.insert(0x2000, "first_fn".to_string());
    ctx.call_targets.insert(0x2100, "second_fn".to_string());

    // After first_fn clobbers rsi (and rdx is unobserved/gapped), writing only
    // rdi and rcx before second_fn must pass ONLY 1 arg (rdi) — never stale rsi
    // or gapped rcx.
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::Copy,
                Some(rsi),
                vec![Varnode::constant(11, 8)],
            ),
            op(
                0x1004,
                PcodeOpcode::Copy,
                Some(rcx),
                vec![Varnode::constant(99, 8)],
            ),
            op(
                0x1008,
                PcodeOpcode::Call,
                None,
                vec![call_target(0x2000, 8)],
            ),
            op(
                0x100d,
                PcodeOpcode::Copy,
                Some(rdi),
                vec![Varnode::constant(1, 8)],
            ),
            op(
                0x1011,
                PcodeOpcode::Call,
                None,
                vec![call_target(0x2100, 8)],
            ),
            op(0x1016, PcodeOpcode::Return, None, vec![]),
        ],
    )]);

    let flat = build_and_validate(&pcode, "no_stale_args", &opts, Some(&ctx));
    let second_args = flat.blocks[0]
        .stmts
        .iter()
        .find_map(|stmt| match stmt {
            PreHirStmt::Expr(PreHirExpr::Call { target, args, .. }, _)
            | PreHirStmt::Assign {
                rhs: PreHirExpr::Call { target, args, .. },
                ..
            } if target == "second_fn" => Some(args.len()),
            _ => None,
        })
        .expect("second_fn call must exist");
    assert_eq!(
        second_args, 1,
        "clobbered rsi and gapped rcx must be excluded: {:?}",
        flat.blocks[0].stmts
    );
}

#[test]
fn private_frame_scratch_spill_is_not_activated_by_subslot_escape() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rsp = reg_vn(&opts, "rsp", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let edi = reg_vn(&opts, "edi", 4);
    let rdi = reg_vn(&opts, "rdi", 8);
    let slot_m8 = uniq(0x10, 8);
    let slot_m4 = uniq(0x20, 4);
    let mut ctx = PreviewTypeContext::default();
    ctx.call_targets.insert(0x3000, "bump".to_string());

    // Prologue alignment push writes uninitialized caller-saved rax to [rsp - 8..0).
    // Body writes int x = edi at [rsp - 4..0) and escapes &(rsp - 4) to bump().
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::IntSub,
                Some(slot_m8.clone()),
                vec![rsp.clone(), Varnode::constant(8, 8)],
            ),
            op(
                0x1000,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(RAM as i64, 8), slot_m8, rax],
            ),
            op(
                0x1004,
                PcodeOpcode::IntSub,
                Some(slot_m4.clone()),
                vec![rsp, Varnode::constant(4, 8)],
            ),
            op(
                0x1004,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(RAM as i64, 8), slot_m4.clone(), edi],
            ),
            op(0x1008, PcodeOpcode::Copy, Some(rdi), vec![slot_m4]),
            op(
                0x100c,
                PcodeOpcode::Call,
                None,
                vec![call_target(0x3000, 8)],
            ),
            op(0x1011, PcodeOpcode::Return, None, vec![]),
        ],
    )]);

    let flat = build_and_validate(&pcode, "pass_local_shape", &opts, Some(&ctx));
    assert!(
        !flat.bindings.iter().any(|b| b.name == "rax"),
        "scratch push rax must not be resurrected by sub-slot escape: {:?}",
        flat.bindings.iter().map(|b| &b.name).collect::<Vec<_>>()
    );
}

#[test]
fn escaped_positive_stack_offset_and_raw_sp_read_bind_cleanly() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rsp = reg_vn(&opts, "rsp", 8);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rsi = reg_vn(&opts, "rsi", 8);
    let escaped = uniq(0x10, 8);
    let mut ctx = PreviewTypeContext::default();
    ctx.call_targets.insert(0x4000, "entry_callee".to_string());

    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::IntAdd,
                Some(escaped.clone()),
                vec![rsp.clone(), Varnode::constant(0xf8, 8)],
            ),
            op(0x1004, PcodeOpcode::Copy, Some(rdi), vec![rsp]),
            op(0x1008, PcodeOpcode::Copy, Some(rsi), vec![escaped]),
            op(
                0x100c,
                PcodeOpcode::Call,
                None,
                vec![call_target(0x4000, 8)],
            ),
            op(0x1011, PcodeOpcode::Return, None, vec![]),
        ],
    )]);

    let flat = build_and_validate(&pcode, "raw_sp_and_high_escape", &opts, Some(&ctx));
    assert!(
        flat.bindings.iter().any(|b| b.name == "rsp"),
        "demand-live raw SP input must bind canonically to rsp: {:?}",
        flat.bindings.iter().map(|b| &b.name).collect::<Vec<_>>()
    );
    assert!(
        flat.storages
            .iter()
            .any(|s| matches!(s.storage, FlatStorage::Stack { offset: 0xf8, .. })),
        "escaped stack offset 0xf8 (>= stack_arg_base) must get a stack slot: {:?}",
        flat.storages
    );
}

#[test]
fn dynamic_callind_and_empty_branchind_emit_opaque_indirect_transfers() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rsi = reg_vn(&opts, "rsi", 8);

    // Dynamic CallInd: call rdi with arg rsi.
    let call_pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::CallInd, None, vec![rdi.clone()]),
            op(
                0x1004,
                PcodeOpcode::Copy,
                Some(rsi),
                vec![Varnode::constant(3, 8)],
            ),
            op(0x1008, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let call_flat = build_and_validate(&call_pcode, "dyn_callind", &opts, None);
    let saw_opaque_call = call_flat.blocks[0].stmts.iter().any(|stmt| {
        matches!(
            stmt,
            PreHirStmt::Expr(PreHirExpr::Call { target, args, .. }, _)
                | PreHirStmt::Assign {
                    rhs: PreHirExpr::Call { target, args, .. },
                    ..
                } if target == fission_midend_core::labels::OPAQUE_INDIRECT_CALL && !args.is_empty()
        )
    });
    assert!(
        saw_opaque_call,
        "dynamic CallInd must lower to OPAQUE_INDIRECT_CALL: {:?}",
        call_flat.blocks[0].stmts
    );

    // Unresolved indirect tail jump (`targets.is_empty()`): jmp rdi.
    let jmp_pcode = make_func(vec![(
        0x1000,
        vec![op(0x1000, PcodeOpcode::BranchInd, None, vec![rdi])],
    )]);
    let jmp_flat = build_and_validate(&jmp_pcode, "dyn_tailjmp", &opts, None);
    assert!(
        matches!(
            &jmp_flat.blocks[0].term,
            FlatTerm::Leave {
                stmt: PreHirStmt::Return(
                    Some(PreHirExpr::Call { target, args, .. }),
                    _
                )
            } if target == fission_midend_core::labels::OPAQUE_INDIRECT_CALL && !args.is_empty()
        ),
        "unresolved empty BranchInd must lower to FlatTerm::Leave(OPAQUE_INDIRECT_CALL): {:?}",
        jmp_flat.blocks[0].term
    );
}

#[test]
fn successor_bounded_jump_table_recovers_without_matching_guard() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rdi = reg_vn(&opts, "rdi", 8);
    let r15 = reg_vn(&opts, "r15", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let scaled = uniq(0x10, 8);
    let ptr = uniq(0x18, 8);
    let target = uniq(0x20, 8);

    let table_va = 0x1000_0000u64;
    let mut table_bytes = Vec::new();
    for addr in [0x1020u64, 0x1030u64, 0x1040u64] {
        table_bytes.extend_from_slice(&addr.to_le_bytes());
    }
    let binary = make_rodata_binary("x86:LE:64:default", true, table_va, table_bytes);

    let mut pcode = make_func(vec![
        (
            0x1000,
            vec![
                op(
                    0x1000,
                    PcodeOpcode::IntLeft,
                    Some(scaled.clone()),
                    vec![r15, Varnode::constant(3, 8)],
                ),
                op(
                    0x1004,
                    PcodeOpcode::IntAdd,
                    Some(ptr.clone()),
                    vec![scaled, Varnode::constant(table_va as i64, 8)],
                ),
                op(
                    0x1008,
                    PcodeOpcode::Load,
                    Some(target.clone()),
                    vec![Varnode::constant(RAM as i64, 8), ptr],
                ),
                op(0x100c, PcodeOpcode::BranchInd, None, vec![target]),
            ],
        ),
        (
            0x1020,
            vec![
                op(
                    0x1020,
                    PcodeOpcode::Copy,
                    Some(rax.clone()),
                    vec![rdi.clone()],
                ),
                op(0x1024, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x1030,
            vec![
                op(
                    0x1030,
                    PcodeOpcode::Copy,
                    Some(rax.clone()),
                    vec![Varnode::constant(2, 8)],
                ),
                op(0x1034, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x1040,
            vec![
                op(
                    0x1040,
                    PcodeOpcode::Copy,
                    Some(rax),
                    vec![Varnode::constant(3, 8)],
                ),
                op(0x1044, PcodeOpcode::Return, None, vec![]),
            ],
        ),
    ]);
    pcode.blocks[0].successors = vec![1, 2, 3];

    let flat =
        build_with_binary_and_validate(&pcode, "succ_bounded_switch", &opts, Some(&binary), None);
    let (total_cases, default) = match &flat.blocks[0].term {
        FlatTerm::Switch { cases, default, .. } => (
            cases.iter().map(|c| c.values.len()).sum::<usize>(),
            *default,
        ),
        other => panic!("expected FlatTerm::Switch, got {other:?}"),
    };
    assert!(default.is_some());
    assert_eq!(total_cases, 2);
}

#[test]
fn float_opcodes_preserve_ieee_types_including_80bit_extended() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let edi = reg_vn(&opts, "edi", 4);
    let rax = reg_vn(&opts, "rax", 8);
    let rsi = reg_vn(&opts, "rsi", 8);
    let rdx = reg_vn(&opts, "rdx", 8);
    let rcx = reg_vn(&opts, "rcx", 8);
    let xmm0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: opts.cspec_float_return_offset.unwrap_or(0x1200),
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let f64_a = uniq(0x10, 8);
    let f64_b = uniq(0x18, 8);
    let f64_c = uniq(0x20, 8);
    let f80_a = uniq(0x30, 10);
    let f80_b = uniq(0x40, 10);
    let f32_a = uniq(0x50, 4);
    let is_nan = uniq(0x60, 1);
    let lt = uniq(0x64, 1);
    let trunc_i = uniq(0x70, 4);

    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::FloatInt2Float,
                Some(f64_a.clone()),
                vec![edi],
            ),
            op(
                0x1004,
                PcodeOpcode::FloatNeg,
                Some(f64_b.clone()),
                vec![f64_a.clone()],
            ),
            op(
                0x1008,
                PcodeOpcode::FloatAdd,
                Some(f64_c.clone()),
                vec![f64_a, f64_b],
            ),
            op(
                0x100c,
                PcodeOpcode::FloatSqrt,
                Some(xmm0.clone()),
                vec![f64_c.clone()],
            ),
            op(
                0x100e,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(RAM as i64, 8), rsi.clone(), xmm0],
            ),
            op(
                0x1010,
                PcodeOpcode::FloatFloat2Float,
                Some(f80_a.clone()),
                vec![f64_c.clone()],
            ),
            op(
                0x1014,
                PcodeOpcode::FloatAbs,
                Some(f80_b.clone()),
                vec![f80_a],
            ),
            op(
                0x1018,
                PcodeOpcode::FloatFloat2Float,
                Some(f32_a.clone()),
                vec![f80_b],
            ),
            op(
                0x101a,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(RAM as i64, 8), rdx, f32_a],
            ),
            op(
                0x101c,
                PcodeOpcode::FloatNan,
                Some(is_nan.clone()),
                vec![f64_c.clone()],
            ),
            op(
                0x1020,
                PcodeOpcode::FloatLess,
                Some(lt.clone()),
                vec![f64_c.clone(), Varnode::constant(0, 8)],
            ),
            op(
                0x1022,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(RAM as i64, 8), rcx, is_nan],
            ),
            op(
                0x1023,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(RAM as i64, 8), rsi, lt],
            ),
            op(
                0x1024,
                PcodeOpcode::FloatTrunc,
                Some(trunc_i.clone()),
                vec![f64_c],
            ),
            op(0x1028, PcodeOpcode::IntZExt, Some(rax), vec![trunc_i]),
            op(0x102c, PcodeOpcode::Return, None, vec![]),
        ],
    )]);

    let flat = build_and_validate(&pcode, "float_ops", &opts, None);
    let saw_f80 = flat
        .bindings
        .iter()
        .any(|b| b.ty == NirType::Float { bits: 80 });
    assert!(
        saw_f80,
        "10-byte extended float binding must be NirType::Float {{ bits: 80 }}: {:?}",
        flat.bindings
            .iter()
            .map(|b| (&b.name, &b.ty))
            .collect::<Vec<_>>()
    );
    let saw_sqrt = flat.blocks[0].stmts.iter().any(|stmt| {
        matches!(
            stmt,
            PreHirStmt::Assign {
                rhs: PreHirExpr::Call { target, ty, .. },
                ..
            } if target == "sqrt" && *ty == NirType::Float { bits: 64 }
        )
    });
    assert!(
        saw_sqrt,
        "FloatSqrt(8B) must call sqrt with double return type"
    );
}

#[test]
fn string_literal_resolution_populates_metadata_and_rejects_metadata_sections() {
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
    let mut data = Vec::new();
    let ro_va = 0x2000u64;
    let ro_bytes = b"hello\0";
    let ro_off = data.len() as u64;
    data.extend_from_slice(ro_bytes);
    let meta_va = 0x3000u64;
    let meta_bytes = b".interp\0";
    let meta_off = data.len() as u64;
    data.extend_from_slice(meta_bytes);

    let binary = LoadedBinaryBuilder::new("str-test".to_string(), DataBuffer::Heap(data))
        .format("ELF")
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .image_base(0x1000)
        .add_section(SectionInfo {
            name: ".rodata".to_string(),
            virtual_address: ro_va,
            virtual_size: ro_bytes.len() as u64,
            file_offset: ro_off,
            file_size: ro_bytes.len() as u64,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        })
        .add_section(SectionInfo {
            name: ".shstrtab".to_string(),
            virtual_address: meta_va,
            virtual_size: meta_bytes.len() as u64,
            file_offset: meta_off,
            file_size: meta_bytes.len() as u64,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("synthetic literal binary must build");

    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rsi = reg_vn(&opts, "rsi", 8);
    let mut ctx = PreviewTypeContext::default();
    ctx.call_targets.insert(0x5000, "sink".to_string());
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::Copy,
                Some(rdi),
                vec![Varnode::constant(ro_va as i64, 8)],
            ),
            op(
                0x1004,
                PcodeOpcode::Copy,
                Some(rsi),
                vec![Varnode::constant(meta_va as i64, 8)],
            ),
            op(
                0x1008,
                PcodeOpcode::Call,
                None,
                vec![call_target(0x5000, 8)],
            ),
            op(0x100d, PcodeOpcode::Return, None, vec![]),
        ],
    )]);

    let flat = build_with_binary_and_validate(&pcode, "str_meta", &opts, Some(&binary), Some(&ctx));
    assert_eq!(
        flat.metadata.string_literal_addresses.get("\"hello\""),
        Some(&Some(ro_va)),
        "read-only .rodata literal address must be recorded in FlatSideMetadata: {:?}",
        flat.metadata.string_literal_addresses
    );
    assert!(
        !flat
            .metadata
            .string_literal_addresses
            .contains_key("\".interp\""),
        "ELF metadata section .shstrtab must never be resolved as a string literal"
    );
}

#[test]
fn aarch64_pc_copy_indirect_call_and_branch_peel_to_register_target() {
    let opts = abi_options(CallingConvention::AArch64, "ELF", true, false);
    let x8 = reg_vn(&opts, "x8", 8);
    let x2 = reg_vn(&opts, "x2", 8);
    let x0 = reg_vn(&opts, "x0", 8);
    let x1 = reg_vn(&opts, "x1", 8);
    let pc = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let mut opts = opts;
    opts.pspec_programcounter = Some("pc".to_string());
    opts.sla_register_map
        .as_mut()
        .expect("sla register map")
        .insert((0, 8), "pc".to_string());

    let call_pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::Copy, Some(pc.clone()), vec![x8]),
            op(0x1000, PcodeOpcode::CallInd, None, vec![pc.clone()]),
            op(0x1004, PcodeOpcode::Copy, Some(x0), vec![x1]),
            op(0x1008, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let call_flat = build_and_validate(&call_pcode, "a64_blr_pc", &opts, None);
    let saw_call = call_flat.blocks[0].stmts.iter().any(|s| {
        matches!(
            s,
            PreHirStmt::Expr(PreHirExpr::Call { target, args, .. }, _)
                | PreHirStmt::Assign {
                    rhs: PreHirExpr::Call { target, args, .. },
                    ..
                } if target == fission_midend_core::labels::OPAQUE_INDIRECT_CALL && !args.is_empty()
        )
    });
    assert!(
        saw_call,
        "blr via Copy pc <- x8 must lower to OPAQUE_INDIRECT_CALL"
    );

    let br_pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::Copy, Some(pc.clone()), vec![x2]),
            op(0x1000, PcodeOpcode::BranchInd, None, vec![pc]),
        ],
    )]);
    let br_flat = build_and_validate(&br_pcode, "a64_br_pc", &opts, None);
    assert!(matches!(
        &br_flat.blocks[0].term,
        FlatTerm::Leave {
            stmt: PreHirStmt::Return(Some(PreHirExpr::Call { target, args, .. }), _)
        } if target == fission_midend_core::labels::OPAQUE_INDIRECT_CALL && !args.is_empty()
    ));
}

#[test]
fn aarch64_secondary_return_register_is_treated_as_clobbered() {
    let opts = abi_options(CallingConvention::AArch64, "ELF", true, false);
    let x0 = reg_vn(&opts, "x0", 8);
    let x1 = reg_vn(&opts, "x1", 8);
    let w1 = Varnode {
        space_id: x1.space_id,
        offset: x1.offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let mut ctx = PreviewTypeContext::default();
    ctx.call_targets.insert(0x2000, "first_fn".to_string());
    ctx.call_targets.insert(0x2100, "second_fn".to_string());

    // Read w1 before first_fn to force x1 into two 32-bit lanes; after first_fn,
    // unassigned secondary return register x1 must NOT leak into second_fn(x0, x1).
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::IntZExt, Some(x0), vec![w1]),
            op(
                0x1004,
                PcodeOpcode::Call,
                None,
                vec![call_target(0x2000, 8)],
            ),
            op(
                0x1008,
                PcodeOpcode::Call,
                None,
                vec![call_target(0x2100, 8)],
            ),
            op(0x100c, PcodeOpcode::Return, None, vec![]),
        ],
    )]);

    let flat = build_and_validate(&pcode, "no_x1_return_leak", &opts, Some(&ctx));
    let second_args = flat.blocks[0]
        .stmts
        .iter()
        .find_map(|s| match s {
            PreHirStmt::Expr(PreHirExpr::Call { target, args, .. }, _)
            | PreHirStmt::Assign {
                rhs: PreHirExpr::Call { target, args, .. },
                ..
            } if target == "second_fn" => Some(args.len()),
            _ => None,
        })
        .expect("second_fn must be emitted");
    let second_origin = flat.blocks[0].stmts.iter().find_map(|s| match s {
        PreHirStmt::Expr(PreHirExpr::Call { target, origin, .. }, _)
        | PreHirStmt::Assign {
            rhs: PreHirExpr::Call { target, origin, .. },
            ..
        } if target == "second_fn" => Some(*origin),
        _ => None,
    });
    assert!(
        matches!(second_origin, Some(Some(_))),
        "direct Call must preserve CallOrigin: {second_origin:?}"
    );
    assert_eq!(
        second_args, 1,
        "secondary return register x1 must not leak as stale arg: {:?}",
        flat.blocks[0].stmts
    );
}

#[test]
fn overwritten_scratch_spill_stays_dead_on_subslot_load() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rsp = reg_vn(&opts, "rsp", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let eax = reg_vn(&opts, "eax", 4);
    let edi = reg_vn(&opts, "edi", 4);
    let slot_m8 = uniq(0x10, 8);
    let slot_m4 = uniq(0x20, 8);
    let loaded = uniq(0x30, 4);

    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::IntSub,
                Some(slot_m8.clone()),
                vec![rsp.clone(), Varnode::constant(8, 8)],
            ),
            op(
                0x1000,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(RAM as i64, 8), slot_m8, rax],
            ),
            op(
                0x1004,
                PcodeOpcode::IntSub,
                Some(slot_m4.clone()),
                vec![rsp, Varnode::constant(4, 8)],
            ),
            op(
                0x1004,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(RAM as i64, 8), slot_m4.clone(), edi],
            ),
            op(
                0x1008,
                PcodeOpcode::Load,
                Some(loaded.clone()),
                vec![Varnode::constant(RAM as i64, 8), slot_m4],
            ),
            op(0x100c, PcodeOpcode::Copy, Some(eax), vec![loaded]),
            op(0x1010, PcodeOpcode::Return, None, vec![]),
        ],
    )]);

    let flat = build_and_validate(&pcode, "overwritten_scratch_spill", &opts, None);
    assert!(
        !flat.bindings.iter().any(|b| b.name == "rax"),
        "scratch push rax overwritten by non-spill Store edi must stay dead: {:?}",
        flat.bindings.iter().map(|b| &b.name).collect::<Vec<_>>()
    );
}

#[test]
fn supervisor_callother_emits_no_call_origin() {
    let mut opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    opts.userops.insert(1, "syscall".to_string());
    let rax = reg_vn(&opts, "rax", 8);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::Copy,
                Some(rax),
                vec![Varnode::constant(60, 8)],
            ),
            op(
                0x1004,
                PcodeOpcode::CallOther,
                None,
                vec![Varnode::constant(1, 4)],
            ),
            op(0x1006, PcodeOpcode::Return, None, vec![]),
        ],
    )]);

    let flat = build_and_validate(&pcode, "syscall_no_origin", &opts, None);
    let origin = flat.blocks[0].stmts.iter().find_map(|stmt| match stmt {
        PreHirStmt::Assign {
            rhs: PreHirExpr::Call { target, origin, .. },
            ..
        }
        | PreHirStmt::Expr(PreHirExpr::Call { target, origin, .. }, _)
            if target == "syscall" =>
        {
            Some(*origin)
        }
        _ => None,
    });
    assert_eq!(
        origin,
        Some(None),
        "CallOther syscall must emit origin: None"
    );
    assert!(
        flat.blocks[0].stmts.iter().all(|s| match s {
            PreHirStmt::Assign {
                rhs: PreHirExpr::Call { target, origin, .. },
                ..
            } if target != "syscall" => origin.is_some(),
            _ => true,
        }),
        "non-CallOther calls must keep CallOrigin"
    );
}

#[test]
fn sysv_stack_param_keeps_abi_slot_and_narrow_stack_load_extracts_subview() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rsp = reg_vn(&opts, "rsp", 8);
    let edi = reg_vn(&opts, "edi", 4);
    let eax = reg_vn(&opts, "eax", 4);
    let sp_p16 = uniq(0x10, 8);
    let sp_m8 = uniq(0x20, 8);
    let arg_byte = uniq(0x30, 1);
    let local_byte = uniq(0x34, 1);
    let arg_ext = uniq(0x38, 4);
    let loc_ext = uniq(0x3c, 4);

    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::IntAdd,
                Some(sp_p16.clone()),
                vec![rsp.clone(), Varnode::constant(16, 8)],
            ),
            op(
                0x1004,
                PcodeOpcode::Load,
                Some(arg_byte.clone()),
                vec![Varnode::constant(RAM as i64, 8), sp_p16],
            ),
            op(
                0x1008,
                PcodeOpcode::IntSub,
                Some(sp_m8.clone()),
                vec![rsp, Varnode::constant(8, 8)],
            ),
            op(
                0x100c,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(RAM as i64, 8), sp_m8.clone(), edi],
            ),
            op(
                0x1010,
                PcodeOpcode::Load,
                Some(local_byte.clone()),
                vec![Varnode::constant(RAM as i64, 8), sp_m8],
            ),
            op(
                0x1014,
                PcodeOpcode::IntZExt,
                Some(arg_ext.clone()),
                vec![arg_byte],
            ),
            op(
                0x1018,
                PcodeOpcode::IntZExt,
                Some(loc_ext.clone()),
                vec![local_byte],
            ),
            op(
                0x101c,
                PcodeOpcode::IntAdd,
                Some(eax),
                vec![arg_ext, loc_ext],
            ),
            op(0x1020, PcodeOpcode::Return, None, vec![]),
        ],
    )]);

    let flat = build_and_validate(&pcode, "stack_abi_and_subview", &opts, None);
    let stack_param = flat
        .param_ids
        .iter()
        .filter_map(|&bid| flat.binding(bid))
        .find(|b| b.name == "param_8")
        .expect("SysV [rsp + 16] must bind to param_8 (ABI slot 7)");
    assert_eq!(stack_param.origin, Some(NirBindingOrigin::ParamIndex(7)));
    assert!(
        !flat.bindings.iter().any(|b| b.name == "local_m8_1"),
        "1B load at offset of 4B local_m8 must share local_m8 rather than creating local_m8_1: {:?}",
        flat.bindings.iter().map(|b| &b.name).collect::<Vec<_>>()
    );
}

#[test]
fn cfa_stack_offset_bias_honors_call_pushes_return_address() {
    // x86-64: entry_SP = CFA - 8, so [entry_SP - 4] is CFA - 12.
    let x64_opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rsp = reg_vn(&x64_opts, "rsp", 8);
    let edi = reg_vn(&x64_opts, "edi", 4);
    let eax = reg_vn(&x64_opts, "eax", 4);
    let sp_m4 = uniq(0x10, 8);
    let pcode_x64 = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::IntSub,
                Some(sp_m4.clone()),
                vec![rsp, Varnode::constant(4, 8)],
            ),
            op(
                0x1004,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(RAM as i64, 8), sp_m4.clone(), edi],
            ),
            op(
                0x1008,
                PcodeOpcode::Load,
                Some(eax),
                vec![Varnode::constant(RAM as i64, 8), sp_m4],
            ),
            op(0x100c, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat_x64 = build_and_validate(&pcode_x64, "cfa_x64", &x64_opts, None);
    assert_eq!(flat_x64.abi.debug_cfa_stack_offset_bias, Some(8));
    assert_eq!(
        flat_x64.stack_slot_cfa_offsets().get("local_m4"),
        Some(&-12)
    );

    // AArch64 (link register): entry_SP == CFA, so [entry_SP - 4] is CFA - 4.
    let a64_opts = abi_options(CallingConvention::AArch64, "ELF", true, false);
    let sp = reg_vn(&a64_opts, "sp", 8);
    let w0 = reg_vn(&a64_opts, "w0", 4);
    let sp_m4_a64 = uniq(0x20, 8);
    let pcode_a64 = make_func(vec![(
        0x2000,
        vec![
            op(
                0x2000,
                PcodeOpcode::IntSub,
                Some(sp_m4_a64.clone()),
                vec![sp, Varnode::constant(4, 8)],
            ),
            op(
                0x2004,
                PcodeOpcode::Store,
                None,
                vec![
                    Varnode::constant(RAM as i64, 8),
                    sp_m4_a64.clone(),
                    w0.clone(),
                ],
            ),
            op(
                0x2008,
                PcodeOpcode::Load,
                Some(w0),
                vec![Varnode::constant(RAM as i64, 8), sp_m4_a64],
            ),
            op(0x200c, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat_a64 = build_and_validate(&pcode_a64, "cfa_a64", &a64_opts, None);
    assert_eq!(flat_a64.abi.debug_cfa_stack_offset_bias, Some(0));
    assert_eq!(flat_a64.stack_slot_cfa_offsets().get("local_m4"), Some(&-4));
}

#[test]
fn link_register_redefined_as_scratch_lowers_while_entry_spill_stays_preserved() {
    let opts = abi_options(CallingConvention::Arm32, "ELF", false, false);
    let sp = reg_vn(&opts, "sp", 4);
    let lr = reg_vn(&opts, "lr", 4);
    let r0 = reg_vn(&opts, "r0", 4);
    let r1 = reg_vn(&opts, "r1", 4);
    let sp_m4 = uniq(0x10, 4);
    let saved_lr = uniq(0x20, 4);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            // Prologue saves entry lr into [sp - 4] (must stay Preserved, not data).
            op(
                0x1000,
                PcodeOpcode::IntSub,
                Some(sp_m4.clone()),
                vec![sp.clone(), Varnode::constant(4, 4)],
            ),
            op(
                0x1004,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(RAM as i64, 4), sp_m4.clone(), lr.clone()],
            ),
            // Function reuses lr as a scratch register for arithmetic, then returns it in r0.
            op(
                0x1008,
                PcodeOpcode::IntAdd,
                Some(lr.clone()),
                vec![r0.clone(), r1],
            ),
            op(0x100c, PcodeOpcode::Copy, Some(r0), vec![lr.clone()]),
            // Epilogue restores entry lr.
            op(
                0x1010,
                PcodeOpcode::Load,
                Some(saved_lr.clone()),
                vec![Varnode::constant(RAM as i64, 4), sp_m4],
            ),
            op(0x1014, PcodeOpcode::Copy, Some(lr), vec![saved_lr]),
            op(0x1018, PcodeOpcode::Return, None, vec![]),
        ],
    )]);

    let flat = build_and_validate(&pcode, "arm32_lr_scratch", &opts, None);
    let block_dbg = format!("{:?}", flat.blocks[0]);
    assert!(
        block_dbg.contains("Add"),
        "expected scratch lr Add: {block_dbg}"
    );
    assert!(
        !flat
            .bindings
            .iter()
            .any(|b| b.name.eq_ignore_ascii_case("lr")),
        "entry lr must not become a data binding: {:?}",
        flat.bindings.iter().map(|b| &b.name).collect::<Vec<_>>()
    );
}

#[test]
fn whole_output_and_whole_param_elide_redundant_piece_reassembly() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rdi = reg_vn(&opts, "rdi", 8);
    let edi = reg_vn(&opts, "edi", 4);
    let rax = reg_vn(&opts, "rax", 8);
    let al = reg_vn(&opts, "al", 1);
    let t_ext = uniq(0x10, 8);
    let t_sum = uniq(0x20, 8);

    // Block 0 defines 64-bit rax from rdi + 1, reads low byte `al` (forcing
    // piece refinement on rax), and reads full 64-bit rdi + rax (must read
    // whole param_1 / w_0_0 directly without `|`/`<<` reassembly).
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::IntAdd,
                Some(rax.clone()),
                vec![rdi.clone(), Varnode::constant(1, 8)],
            ),
            op(0x1004, PcodeOpcode::IntZExt, Some(t_ext.clone()), vec![al]),
            op(
                0x1008,
                PcodeOpcode::IntAdd,
                Some(t_sum.clone()),
                vec![rax.clone(), t_ext],
            ),
            op(0x100c, PcodeOpcode::IntAdd, Some(rax), vec![t_sum, rdi]),
            op(0x1010, PcodeOpcode::Copy, Some(edi.clone()), vec![edi]),
            op(0x1014, PcodeOpcode::Return, None, vec![]),
        ],
    )]);

    let flat = build_and_validate(&pcode, "whole_piece_elision", &opts, None);
    let has_or_reassembly = flat.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
        matches!(
            s,
            PreHirStmt::Assign {
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Or,
                    ..
                },
                ..
            }
        )
    });
    assert!(
        !has_or_reassembly,
        "whole-output/whole-param reads must avoid `|` reassembly: {:?}",
        flat.blocks[0].stmts
    );
    assert!(
        flat.bindings.iter().any(|b| b.name.starts_with("w_")),
        "expected pre-allocated whole-output binding: {:?}",
        flat.bindings.iter().map(|b| &b.name).collect::<Vec<_>>()
    );
}

#[test]
fn loop_with_call_preserves_exact_stack_offsets() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rsp = reg_vn(&opts, "rsp", 8);
    let edi = reg_vn(&opts, "edi", 4);
    let eax = reg_vn(&opts, "eax", 4);
    let pre_ptr = uniq(0x10, 8);
    let post_ptr = uniq(0x20, 8);
    let cond = uniq(0x30, 1);

    let pcode = make_func(vec![
        (
            0x1000,
            vec![
                op(
                    0x1000,
                    PcodeOpcode::IntSub,
                    Some(rsp.clone()),
                    vec![rsp.clone(), Varnode::constant(0x28, 8)],
                ),
                op(
                    0x1004,
                    PcodeOpcode::IntAdd,
                    Some(pre_ptr.clone()),
                    vec![rsp.clone(), Varnode::constant(0x0c, 8)],
                ),
                op(
                    0x1008,
                    PcodeOpcode::Store,
                    None,
                    vec![Varnode::constant(RAM as i64, 8), pre_ptr, edi],
                ),
            ],
        ),
        (
            0x1010,
            vec![
                // SLEIGH-style x86-64 call scaffold sharing instruction address 0x1010.
                op(
                    0x1010,
                    PcodeOpcode::IntSub,
                    Some(rsp.clone()),
                    vec![rsp.clone(), Varnode::constant(8, 8)],
                ),
                op(
                    0x1010,
                    PcodeOpcode::Store,
                    None,
                    vec![
                        Varnode::constant(RAM as i64, 8),
                        rsp.clone(),
                        Varnode::constant(0x1018, 8),
                    ],
                ),
                op(
                    0x1010,
                    PcodeOpcode::Call,
                    None,
                    vec![call_target(0x2000, 8)],
                ),
                op(
                    0x1018,
                    PcodeOpcode::IntEqual,
                    Some(cond.clone()),
                    vec![eax.clone(), Varnode::constant(0, 4)],
                ),
                op(
                    0x1018,
                    PcodeOpcode::CBranch,
                    None,
                    vec![ram_target(0x1010, 8), cond],
                ),
            ],
        ),
        (
            0x1020,
            vec![
                op(
                    0x1020,
                    PcodeOpcode::IntAdd,
                    Some(post_ptr.clone()),
                    vec![rsp.clone(), Varnode::constant(0x0c, 8)],
                ),
                op(
                    0x1024,
                    PcodeOpcode::Load,
                    Some(eax),
                    vec![Varnode::constant(RAM as i64, 8), post_ptr],
                ),
                op(0x1028, PcodeOpcode::Return, None, vec![]),
            ],
        ),
    ]);

    let flat = build_and_validate(&pcode, "loop_with_call_stack", &opts, None);
    let dbg = format!("{flat:#?}");
    assert!(
        flat.bindings.iter().any(|b| b.name == "local_m28"),
        "expected pre-loop store and post-loop load to share local_m28, got bindings: {:?}",
        flat.bindings.iter().map(|b| &b.name).collect::<Vec<_>>()
    );
    assert!(
        !flat.blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(
            s,
            PreHirStmt::Assign {
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Sub,
                    rhs,
                    ..
                },
                ..
            } if matches!(rhs.as_ref(), PreHirExpr::Const(8, _))
        )),
        "call scaffold `sp -= 8` must not remain in lowered loop body: {dbg}"
    );
    let reads_local_m28 = flat.blocks.iter().any(|b| {
        matches!(
            &b.term,
            FlatTerm::Return {
                value: Some(val),
                ..
            } if format!("{val:?}").contains("local_m28")
        ) || b.stmts.iter().any(|s| {
            matches!(
                s,
                PreHirStmt::Assign { rhs, .. } if format!("{rhs:?}").contains("local_m28")
            )
        })
    });
    assert!(
        reads_local_m28,
        "post-loop return/load must read local_m28 directly: {dbg}"
    );
}

#[test]
fn fold_single_use_temps_folds_pure_chains_and_respects_barriers() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::Copy, Some(rax), vec![rdi]),
            op(0x1004, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let opts = MlilPreviewOptions::default();
    let split = cfg_split::split_and_normalize_cfg(&pcode, &opts, None, None);
    let (ssa, _) = fission_midend_ssa::scalar_ssa::build_scalar_ssa_with_config(
        &split.pcode,
        &split.successors,
        &split.predecessors,
        &opts,
        None,
        &fission_midend_ssa::scalar_ssa::SsaBuildConfig::with_call_effects(),
    );
    let register_namer = RegisterNamer::from_options(&opts);
    let control = ControlRegs::from_options(&opts, 0);
    let mut tables = V2Tables::build(
        &split.pcode,
        &ssa,
        &std::collections::BTreeMap::new(),
        &LiveSlice::default(),
        &opts,
        None,
        &register_namer,
        &control,
        0,
        false,
    );

    let t_a = tables.alloc_temp(8, uint_type(8));
    let t_b = tables.alloc_temp(8, uint_type(8));
    let t_c = tables.alloc_temp(1, NirType::Bool);
    let t_mut_src = tables.alloc_temp(8, uint_type(8));
    let t_mut_copy = tables.alloc_temp(8, uint_type(8));
    let t_load_blocked = tables.alloc_temp(4, uint_type(4));
    let t_load_short_circuit = tables.alloc_temp(4, uint_type(4));
    let t_narrow = tables.alloc_temp(4, uint_type(4));
    let t_wide_src = tables.alloc_temp(8, uint_type(8));
    let t_out_mut = tables.alloc_temp(8, uint_type(8));
    let t_out_load = tables.alloc_temp(4, uint_type(4));
    let t_out_sc = tables.alloc_temp(1, NirType::Bool);
    let t_out_narrow = tables.alloc_temp(8, uint_type(8));
    let t_dead = tables.alloc_temp(8, uint_type(8));
    let n = |tables: &V2Tables, id| tables.binding_name(id).to_string();

    let (
        na,
        nb,
        nc,
        n_mut_src,
        n_mut_copy,
        n_load_blocked,
        n_load_sc,
        n_narrow,
        n_wide_src,
        n_out_mut,
        n_out_load,
        n_out_sc,
        n_out_narrow,
        n_dead,
    ) = (
        n(&tables, t_a),
        n(&tables, t_b),
        n(&tables, t_c),
        n(&tables, t_mut_src),
        n(&tables, t_mut_copy),
        n(&tables, t_load_blocked),
        n(&tables, t_load_short_circuit),
        n(&tables, t_narrow),
        n(&tables, t_wide_src),
        n(&tables, t_out_mut),
        n(&tables, t_out_load),
        n(&tables, t_out_sc),
        n(&tables, t_out_narrow),
        n(&tables, t_dead),
    );
    let u64_ty = uint_type(8);
    let u32_ty = uint_type(4);

    let mut blocks = vec![FlatBlock {
        id: BlockId(0),
        target_key: 0x1000,
        start_address: 0x1000,
        stmts: vec![
            // (a) Pure chain t_a -> t_b -> t_c -> Branch cond.
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(na.clone()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var(n_wide_src.clone())),
                    rhs: Box::new(PreHirExpr::Const(1, u64_ty.clone())),
                    ty: u64_ty.clone(),
                },
                origin: StmtOrigin::NONE,
            },
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(nb.clone()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Xor,
                    lhs: Box::new(PreHirExpr::Var(na.clone())),
                    rhs: Box::new(PreHirExpr::Const(3, u64_ty.clone())),
                    ty: u64_ty.clone(),
                },
                origin: StmtOrigin::NONE,
            },
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(nc.clone()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Ne,
                    lhs: Box::new(PreHirExpr::Var(nb.clone())),
                    rhs: Box::new(PreHirExpr::Const(0, u64_ty.clone())),
                    ty: NirType::Bool,
                },
                origin: StmtOrigin::NONE,
            },
            // Dead pure assign (must be dropped + binding pruned).
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(n_dead.clone()),
                rhs: PreHirExpr::Const(42, u64_ty.clone()),
                origin: StmtOrigin::NONE,
            },
            // (b) Free-var mutation barrier: t_mut_copy reads t_mut_src, then
            //     t_mut_src is reassigned before t_mut_copy is consumed.
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(n_mut_copy.clone()),
                rhs: PreHirExpr::Var(n_mut_src.clone()),
                origin: StmtOrigin::NONE,
            },
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(n_mut_src.clone()),
                rhs: PreHirExpr::Const(99, u64_ty.clone()),
                origin: StmtOrigin::NONE,
            },
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(n_out_mut.clone()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var(n_mut_copy.clone())),
                    rhs: Box::new(PreHirExpr::Var(n_mut_src.clone())),
                    ty: u64_ty.clone(),
                },
                origin: StmtOrigin::NONE,
            },
            // (c) Memory-write barrier: load must NOT fold across a store.
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(n_load_blocked.clone()),
                rhs: PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var(n_wide_src.clone())),
                    ty: u32_ty.clone(),
                },
                origin: StmtOrigin::NONE,
            },
            PreHirStmt::Assign {
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::Var(n_wide_src.clone())),
                    ty: u32_ty.clone(),
                },
                rhs: PreHirExpr::Const(7, u32_ty.clone()),
                origin: StmtOrigin::NONE,
            },
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(n_out_load.clone()),
                rhs: PreHirExpr::Var(n_load_blocked.clone()),
                origin: StmtOrigin::NONE,
            },
            // (d) Short-circuit RHS barrier: load must NOT fold into `&&` rhs.
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(n_load_sc.clone()),
                rhs: PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var(n_wide_src.clone())),
                    ty: u32_ty.clone(),
                },
                origin: StmtOrigin::NONE,
            },
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(n_out_sc.clone()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::LogicalAnd,
                    lhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Ne,
                        lhs: Box::new(PreHirExpr::Var(n_wide_src.clone())),
                        rhs: Box::new(PreHirExpr::Const(0, u64_ty.clone())),
                        ty: NirType::Bool,
                    }),
                    rhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Ne,
                        lhs: Box::new(PreHirExpr::Var(n_load_sc.clone())),
                        rhs: Box::new(PreHirExpr::Const(0, u32_ty.clone())),
                        ty: NirType::Bool,
                    }),
                    ty: NirType::Bool,
                },
                origin: StmtOrigin::NONE,
            },
            // (e) Narrow u32 temp holding u64 Var preserves `(uint)` cast.
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(n_narrow.clone()),
                rhs: PreHirExpr::Var(n_wide_src.clone()),
                origin: StmtOrigin::NONE,
            },
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(n_out_narrow.clone()),
                rhs: PreHirExpr::Cast {
                    ty: u64_ty.clone(),
                    expr: Box::new(PreHirExpr::Var(n_narrow.clone())),
                },
                origin: StmtOrigin::NONE,
            },
            // Keep all 4 output temps live with use_count == 2 so none is dead-pruned.
            PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: None,
                    target: "sink".to_string(),
                    args: vec![
                        PreHirExpr::Var(n_out_mut.clone()),
                        PreHirExpr::Var(n_out_mut.clone()),
                        PreHirExpr::Var(n_out_load.clone()),
                        PreHirExpr::Var(n_out_load.clone()),
                        PreHirExpr::Var(n_out_sc.clone()),
                        PreHirExpr::Var(n_out_sc.clone()),
                        PreHirExpr::Var(n_out_narrow.clone()),
                        PreHirExpr::Var(n_out_narrow.clone()),
                    ],
                    ty: NirType::Unknown,
                },
                StmtOrigin::NONE,
            ),
        ],
        term: FlatTerm::Branch {
            cond: PreHirExpr::Var(nc.clone()),
            origin: StmtOrigin::NONE,
            then_target: BlockId(0),
            else_target: BlockId(0),
        },
        only_computes: false,
        is_synthetic_edge_block: false,
    }];

    fold::fold_single_use_temps(&mut tables, &mut blocks, &MlilPreviewOptions::default());

    let names: BTreeSet<&str> = tables.bindings.iter().map(|b| b.name.as_str()).collect();
    // (a) Pure chain folded and bindings pruned.
    assert!(
        !names.contains(na.as_str()),
        "t_a should be pruned: {names:?}"
    );
    assert!(
        !names.contains(nb.as_str()),
        "t_b should be pruned: {names:?}"
    );
    assert!(
        !names.contains(nc.as_str()),
        "t_c should be pruned: {names:?}"
    );
    assert!(
        !names.contains(n_dead.as_str()),
        "t_dead should be pruned: {names:?}"
    );
    assert!(
        matches!(
            &blocks[0].term,
            FlatTerm::Branch {
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Ne,
                    ..
                },
                ..
            }
        ),
        "branch condition should receive folded pure chain: {:?}",
        blocks[0].term
    );
    // (b) Mutation barrier preserved.
    assert!(
        names.contains(n_mut_copy.as_str()),
        "t_mut_copy must stay across mutation of {n_mut_src}: {names:?}"
    );
    // (c) Memory barrier preserved.
    assert!(
        names.contains(n_load_blocked.as_str()),
        "t_load_blocked must stay across Deref store: {names:?}"
    );
    // (d) Short-circuit RHS barrier preserved.
    assert!(
        names.contains(n_load_sc.as_str()),
        "t_load_sc must stay when only use is inside LogicalAnd rhs: {names:?}"
    );
    // (e) Narrow cast preserved when folded into u64 Cast.
    let narrow_stmt = blocks[0]
        .stmts
        .iter()
        .find(|s| {
            matches!(
                s,
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(lhs),
                    ..
                } if lhs == &n_out_narrow
            )
        })
        .expect("t_out_narrow stmt must exist");
    let narrow_dbg = format!("{narrow_stmt:?}");
    assert!(
        narrow_dbg.contains("bits: 32, signed: false"),
        "narrow u32 temp cast must be preserved when folded: {narrow_dbg}"
    );
    assert!(
        !names.contains(n_narrow.as_str()),
        "t_narrow binding should be pruned after fold: {names:?}"
    );
    // Also confirm references stay valid for the out_mut/out_load/out_sc stmts.
    let _ = (n_out_mut, n_out_load, n_out_sc);
}

#[test]
fn work_budget_metering_charges_nir_build_and_fails_closed() {
    use fission_core::work_budget::{
        BudgetExhausted, StageWorkLimits, WorkMeter, WorkStage, with_work_scope,
    };
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::Copy, Some(rax), vec![rdi]),
            op(0x1004, PcodeOpcode::Return, None, vec![]),
        ],
    )]);

    let unlimited = WorkMeter::new(StageWorkLimits::UNLIMITED);
    let flat = with_work_scope(unlimited.clone(), || {
        build_flat_prehir(&pcode, "metered", 0x1000, &opts, None, None)
    })
    .expect("unlimited build must succeed");
    validate_flat_prehir(&flat).expect("valid flat prehir");
    let need = unlimited.usage().nir_build;
    assert!(need > 0, "builder_v2 must charge WorkStage::NirBuild");

    let tight = WorkMeter::new(StageWorkLimits {
        nir_build: need - 1,
        ..StageWorkLimits::UNLIMITED
    });
    let err = with_work_scope(tight.clone(), || {
        build_flat_prehir(&pcode, "metered", 0x1000, &opts, None, None)
    });
    let expected = BudgetExhausted {
        stage: WorkStage::NirBuild,
        limit: need - 1,
    };
    assert_eq!(
        err.unwrap_err(),
        MlilPreviewError::BudgetExhausted(expected)
    );
    assert_eq!(tight.exhausted(), Some(expected));
}

#[test]
fn primary_return_register_fallback_recovers_return_without_cspec_override() {
    let mut opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rax = reg_vn(&opts, "rax", 8);
    opts.cspec_return_offset = None;
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::Copy, Some(rax), vec![rdi]),
            op(0x1004, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "ret_fallback", &opts, None);
    assert!(
        matches!(
            flat.blocks.last().map(|b| &b.term),
            Some(FlatTerm::Return { value: Some(_), .. })
        ),
        "return register must fall back to RegisterNamer::primary_return_registers(): {:?}",
        flat.blocks
    );
}

#[test]
fn non_param_partial_path_return_register_yields_void() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let cond = uniq(0x100, 1);
    let one = Varnode {
        space_id: 0,
        offset: 1,
        size: 8,
        is_constant: true,
        constant_val: 1,
    };
    let zero = Varnode {
        space_id: 0,
        offset: 0,
        size: 8,
        is_constant: true,
        constant_val: 0,
    };
    let pcode = make_func(vec![
        (
            0x1000,
            vec![
                op(
                    0x1000,
                    PcodeOpcode::IntNotEqual,
                    Some(cond.clone()),
                    vec![rdi, zero],
                ),
                op(
                    0x1004,
                    PcodeOpcode::CBranch,
                    None,
                    vec![call_target(0x1010, 8), cond],
                ),
            ],
        ),
        (
            0x1008,
            vec![op(
                0x1008,
                PcodeOpcode::Branch,
                None,
                vec![call_target(0x1020, 8)],
            )],
        ),
        (
            0x1010,
            vec![
                op(0x1010, PcodeOpcode::Copy, Some(rax), vec![one]),
                op(
                    0x1014,
                    PcodeOpcode::Branch,
                    None,
                    vec![call_target(0x1020, 8)],
                ),
            ],
        ),
        (0x1020, vec![op(0x1020, PcodeOpcode::Return, None, vec![])]),
    ]);
    let flat = build_and_validate(&pcode, "partial_ret", &opts, None);
    for b in &flat.blocks {
        if let FlatTerm::Return { value, .. } = &b.term {
            assert!(
                value.is_none(),
                "non-param return register unwritten on one path must yield void: {value:?}"
            );
        }
    }
    assert!(
        !flat.bindings.iter().any(|b| b.name == "rax"),
        "entry rax must not leak into bindings: {:?}",
        flat.bindings
    );
    assert_eq!(flat.surface_return_type_name.as_deref(), Some("void"));
}

#[test]
fn assemble_pieces_casts_narrow_pieces_unsigned_before_widening() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rsi = reg_vn(&opts, "rsi", 8);
    let eax = reg_vn(&opts, "eax", 4);
    let rax = reg_vn(&opts, "rax", 8);
    let edi = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: rdi.offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let esi = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: rsi.offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let rax_hi = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: rax.offset + 4,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let rdi_hi = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: rdi.offset + 4,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let rdx = reg_vn(&opts, "rdx", 8);
    let ram_space = Varnode {
        space_id: 0,
        offset: RAM,
        size: 8,
        is_constant: true,
        constant_val: RAM as i64,
    };
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::IntAdd,
                Some(eax.clone()),
                vec![edi, esi],
            ),
            // Keep `eax` multi-use so `fold_single_use_temps` leaves `Var` in `assemble_pieces`.
            op(
                0x1002,
                PcodeOpcode::Store,
                None,
                vec![ram_space, rdx.clone(), eax],
            ),
            op(0x1004, PcodeOpcode::Copy, Some(rax_hi), vec![rdi_hi]),
            // Read full 64-bit `rax` assembled from two distinct 32-bit defs.
            op(
                0x1008,
                PcodeOpcode::IntAdd,
                Some(rax.clone()),
                vec![rax, rdx],
            ),
            op(0x100c, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "join_halves", &opts, None);
    fn has_u64_of_u32_cast_var(expr: &PreHirExpr) -> bool {
        match expr {
            PreHirExpr::Cast {
                ty:
                    NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                expr: inner,
            } => {
                matches!(
                    inner.as_ref(),
                    PreHirExpr::Cast {
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                        expr: leaf,
                    } if matches!(leaf.as_ref(), PreHirExpr::Var(_))
                ) || has_u64_of_u32_cast_var(inner)
            }
            PreHirExpr::Cast { expr: inner, .. } | PreHirExpr::Unary { expr: inner, .. } => {
                has_u64_of_u32_cast_var(inner)
            }
            PreHirExpr::Binary { lhs, rhs, .. } => {
                has_u64_of_u32_cast_var(lhs) || has_u64_of_u32_cast_var(rhs)
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                has_u64_of_u32_cast_var(cond)
                    || has_u64_of_u32_cast_var(then_expr)
                    || has_u64_of_u32_cast_var(else_expr)
            }
            _ => false,
        }
    }
    let found = flat.blocks.iter().any(|b| {
        b.stmts.iter().any(|s| match s {
            PreHirStmt::Assign { rhs, .. } | PreHirStmt::Expr(rhs, _) => {
                has_u64_of_u32_cast_var(rhs)
            }
            PreHirStmt::Return(Some(rhs), _) => has_u64_of_u32_cast_var(rhs),
            _ => false,
        }) || matches!(
            &b.term,
            FlatTerm::Return { value: Some(rhs), .. } if has_u64_of_u32_cast_var(rhs)
        )
    });
    assert!(
        found,
        "narrow 32-bit pieces widened to 64-bit must cast Var to u32 before u64: {:?}",
        flat.blocks
    );
}

#[test]
fn proven_noreturn_call_terminates_block_and_drops_fallthrough() {
    use fission_midend_core::ir::{
        CallEdgeKind, CallEffectSummarySource, CallTargetProvenance, CallTargetRef,
        NirCallEffectSummary,
    };
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let eax = reg_vn(&opts, "eax", 4);
    let forty_two = Varnode {
        space_id: 0,
        offset: 42,
        size: 4,
        is_constant: true,
        constant_val: 42,
    };
    let mut ctx = PreviewTypeContext::default();
    ctx.call_target_refs.insert(
        0x2000,
        CallTargetRef {
            address: Some(0x2000),
            symbol: "die".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 100,
        },
    );
    ctx.call_effect_summaries.insert(
        "die".to_string(),
        NirCallEffectSummary {
            may_exit: Some(true),
            source: Some(CallEffectSummarySource::GhidraNoReturnData),
            ..NirCallEffectSummary::default()
        },
    );
    let pcode = make_func(vec![
        (
            0x1000,
            vec![op(
                0x1000,
                PcodeOpcode::Call,
                None,
                vec![ram_target(0x2000, 8)],
            )],
        ),
        (
            0x1008,
            vec![
                op(0x1008, PcodeOpcode::Copy, Some(eax), vec![forty_two]),
                op(0x100c, PcodeOpcode::Return, None, vec![]),
            ],
        ),
    ]);
    let flat = build_and_validate(&pcode, "call_die", &opts, Some(&ctx));
    assert_eq!(flat.blocks.len(), 1, "fallthrough block must be dropped");
    assert!(
        matches!(flat.blocks[0].term, FlatTerm::Trap { .. }),
        "proven noreturn call block must terminate with Trap: {:?}",
        flat.blocks[0].term
    );
}

#[test]
fn independent_float_bank_param_and_bits_origin() {
    let opts = abi_options(CallingConvention::AArch64, "ELF", true, false);
    assert!(
        !opts.cspec_float_shares_int_slots,
        "AArch64 must use independent float bank"
    );
    let s0 = reg_vn(&opts, "s0", 4);
    let s1 = reg_vn(&opts, "s1", 4);
    let w0 = reg_vn(&opts, "w0", 4);

    // Float arithmetic consumer -> EntryFloatRegister + Float type (`in_s0`).
    let float_pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::FloatAdd,
                Some(s0.clone()),
                vec![s0.clone(), s1],
            ),
            op(0x1004, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let float_flat = build_and_validate(&float_pcode, "fadd_s", &opts, None);
    let in_s0 = float_flat
        .bindings
        .iter()
        .find(|b| b.name == "in_s0")
        .unwrap_or_else(|| panic!("expected in_s0 binding: {:?}", float_flat.bindings));
    assert_eq!(
        in_s0.origin,
        Some(NirBindingOrigin::EntryFloatRegister {
            position: 0,
            bits: 32
        })
    );
    assert_eq!(in_s0.ty, NirType::Float { bits: 32 });

    // Integer/bit consumer -> EntryFloatRegister + Int type (`in_s0_bits`).
    let bits_pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::Copy, Some(w0), vec![s0]),
            op(0x1004, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let bits_flat = build_and_validate(&bits_pcode, "fbits_s", &opts, None);
    let in_s0_bits = bits_flat
        .bindings
        .iter()
        .find(|b| b.name == "in_s0_bits")
        .unwrap_or_else(|| panic!("expected in_s0_bits binding: {:?}", bits_flat.bindings));
    assert_eq!(
        in_s0_bits.origin,
        Some(NirBindingOrigin::EntryFloatRegister {
            position: 0,
            bits: 32
        })
    );
    assert_eq!(
        in_s0_bits.ty,
        NirType::Int {
            bits: 32,
            signed: false
        }
    );
}

#[test]
fn call_ind_resolves_iat_target_refs_and_drops_dead_load() {
    use fission_midend_core::ir::{
        CallEdgeKind, CallTargetProvenance, CallTargetRef, sanitize_c_identifier,
    };
    let opts = abi_options(CallingConvention::WindowsX64, "PE", true, false);
    let rax = reg_vn(&opts, "rax", 8);
    let iat_addr = 0x1400082b8u64;
    let iat_ptr = Varnode {
        space_id: 0,
        offset: iat_addr,
        size: 8,
        is_constant: true,
        constant_val: iat_addr as i64,
    };
    let ram_space = Varnode {
        space_id: 0,
        offset: RAM,
        size: 8,
        is_constant: true,
        constant_val: RAM as i64,
    };
    let mut ctx = PreviewTypeContext::default();
    ctx.iat_target_refs.insert(
        iat_addr,
        CallTargetRef {
            address: Some(iat_addr),
            symbol: "kernel32.CreateFileA".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 100,
        },
    );
    let pcode = make_func(vec![(
        0x140001000,
        vec![
            op(
                0x140001000,
                PcodeOpcode::Load,
                Some(rax.clone()),
                vec![ram_space, iat_ptr],
            ),
            op(0x140001007, PcodeOpcode::CallInd, None, vec![rax]),
            op(0x140001009, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "iat_call", &opts, Some(&ctx));
    let expected = sanitize_c_identifier("kernel32.CreateFileA");
    let dbg = format!("{:#?}", flat.blocks);
    assert!(
        dbg.contains(&format!("target: \"{expected}\"")),
        "CallInd via IAT must resolve to {expected}: {dbg}"
    );
    assert!(
        !dbg.contains("Load {"),
        "dead IAT pointer Load must drop out of live slice: {dbg}"
    );
}

#[test]
fn call_ind_resolves_ram_copy_iat_target_refs() {
    use fission_midend_core::ir::{
        CallEdgeKind, CallTargetProvenance, CallTargetRef, sanitize_c_identifier,
    };
    let opts = abi_options(CallingConvention::WindowsX64, "PE", true, false);
    let tmp = uniq(0x79600, 8);
    let iat_addr = 0x140008328u64;
    let mut ctx = PreviewTypeContext::default();
    ctx.iat_target_refs.insert(
        iat_addr,
        CallTargetRef {
            address: Some(iat_addr),
            symbol: "kernel32.InitializeCriticalSection".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );
    let pcode = make_func(vec![(
        0x140001450,
        vec![
            op(
                0x140001458,
                PcodeOpcode::Copy,
                Some(tmp.clone()),
                vec![ram_target(iat_addr, 8)],
            ),
            op(0x140001458, PcodeOpcode::CallInd, None, vec![tmp]),
            op(0x14000145f, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "setup_sync", &opts, Some(&ctx));
    let expected = sanitize_c_identifier("kernel32.InitializeCriticalSection");
    let dbg = format!("{:#?}", flat.blocks);
    assert!(
        dbg.contains(&format!("target: \"{expected}\"")),
        "CallInd via RAM-space Copy from IAT must resolve to {expected}: {dbg}"
    );
}

#[test]
fn indirect_tail_call_in_void_function_emits_expr_and_void_surface_type() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let cond = uniq(0x200, 1);
    let zero = Varnode {
        space_id: 0,
        offset: 0,
        size: 8,
        is_constant: true,
        constant_val: 0,
    };
    let pcode = make_func(vec![
        (
            0x1000,
            vec![
                op(
                    0x1000,
                    PcodeOpcode::IntNotEqual,
                    Some(cond.clone()),
                    vec![rdi.clone(), zero],
                ),
                op(
                    0x1004,
                    PcodeOpcode::CBranch,
                    None,
                    vec![call_target(0x1010, 8), cond],
                ),
            ],
        ),
        (0x1008, vec![op(0x1008, PcodeOpcode::Return, None, vec![])]),
        (
            0x1010,
            vec![
                op(
                    0x1010,
                    PcodeOpcode::Load,
                    Some(rax.clone()),
                    vec![
                        Varnode {
                            space_id: 0,
                            offset: RAM,
                            size: 8,
                            is_constant: true,
                            constant_val: RAM as i64,
                        },
                        rdi,
                    ],
                ),
                op(0x1014, PcodeOpcode::BranchInd, None, vec![rax]),
            ],
        ),
    ]);
    let flat = build_and_validate(&pcode, "void_ind_tail", &opts, None);
    assert_eq!(flat.surface_return_type_name.as_deref(), Some("void"));
    assert!(
        flat.blocks.iter().any(|b| matches!(
            &b.term,
            FlatTerm::Leave {
                stmt: PreHirStmt::Expr(PreHirExpr::Call { .. }, _)
            }
        )),
        "indirect tail call inside void function must emit PreHirStmt::Expr: {:?}",
        flat.blocks
    );
    assert!(
        !flat.blocks.iter().any(|b| matches!(
            &b.term,
            FlatTerm::Leave {
                stmt: PreHirStmt::Return(Some(_), _)
            }
        )),
        "indirect tail call inside void function must not emit Return(Some): {:?}",
        flat.blocks
    );
}

#[test]
fn unwritten_xmm_after_earlier_call_does_not_fabricate_float_param() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rdi = reg_vn(&opts, "rdi", 8);
    let xmm0 = reg_vn(&opts, "xmm0", 16);
    let ram_space = Varnode {
        space_id: 0,
        offset: RAM,
        size: 8,
        is_constant: true,
        constant_val: RAM as i64,
    };
    let global_addr = Varnode {
        space_id: 0,
        offset: 0x4000,
        size: 8,
        is_constant: true,
        constant_val: 0x4000,
    };
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::Call, None, vec![ram_target(0x2000, 8)]),
            op(
                0x1005,
                PcodeOpcode::Load,
                Some(xmm0.clone()),
                vec![ram_space.clone(), global_addr],
            ),
            op(0x100c, PcodeOpcode::Store, None, vec![ram_space, rdi, xmm0]),
            op(0x1010, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "no_bogus_xmm_param", &opts, None);
    assert!(
        !flat
            .bindings
            .iter()
            .any(|b| matches!(b.origin, Some(NirBindingOrigin::EntryFloatRegister { .. }))),
        "unwritten xmm0 read after earlier call must not fabricate EntryFloatRegister: {:?}",
        flat.bindings
    );
    let has_float_call_arg = flat.blocks.iter().any(|b| {
        b.stmts.iter().any(|s| match s {
            PreHirStmt::Expr(PreHirExpr::Call { target, args, .. }, _)
            | PreHirStmt::Assign {
                rhs: PreHirExpr::Call { target, args, .. },
                ..
            } if target == "sub_2000" => {
                args.len() != 1 || format!("{args:?}") != "[Var(\"param_1\")]"
            }
            _ => false,
        })
    });
    assert!(
        !has_float_call_arg,
        "earlier non-float call must receive only integer param_1 and zero float args: {:?}",
        flat.blocks
    );
}

#[test]
fn direct_ram_copy_of_resolved_global_emits_deref_store() {
    let mut opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    opts.global_names.insert(0x1002c00, "g_tls_val".to_string());
    let rax = reg_vn(&opts, "rax", 8);
    let ram_dst = ram_target(0x1002da8, 8);
    let val_const = Varnode {
        space_id: 0,
        offset: 0x1002c00,
        size: 8,
        is_constant: true,
        constant_val: 0x1002c00,
    };
    let pcode = make_func(vec![(
        0x1001768,
        vec![
            op(
                0x1001765,
                PcodeOpcode::Copy,
                Some(rax),
                vec![val_const.clone()],
            ),
            op(0x1001768, PcodeOpcode::Copy, Some(ram_dst), vec![val_const]),
            op(0x1001773, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "ram_copy_global", &opts, None);
    let has_deref_store = flat.blocks.iter().any(|b| {
        b.stmts.iter().any(|s| {
            matches!(
                s,
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Deref { ptr, .. },
                    rhs,
                    ..
                } if matches!(ptr.as_ref(), PreHirExpr::Const(0x1002da8, _))
                    && (matches!(
                        rhs,
                        PreHirExpr::AddressOfGlobal(name) if name == "g_tls_val"
                    ) || matches!(
                        rhs,
                        PreHirExpr::Cast { expr, .. }
                            if matches!(expr.as_ref(), PreHirExpr::AddressOfGlobal(name) if name == "g_tls_val")
                    ))
            )
        })
    });
    assert!(
        has_deref_store,
        "direct RAM-space Copy of constant global must emit Deref store to 0x1002da8 with g_tls_val: {:?}",
        flat.blocks
    );
}

#[test]
fn gapped_stack_param_read_fills_contiguous_abi_param_slots() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rsp = reg_vn(&opts, "rsp", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let ptr = uniq(0x310, 8);
    let off_20 = Varnode {
        space_id: 0,
        offset: 0x20,
        size: 8,
        is_constant: true,
        constant_val: 0x20,
    };
    let ram_space = Varnode {
        space_id: 0,
        offset: RAM,
        size: 8,
        is_constant: true,
        constant_val: RAM as i64,
    };
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::IntAdd,
                Some(ptr.clone()),
                vec![rsp, off_20],
            ),
            op(0x1004, PcodeOpcode::Load, Some(rax), vec![ram_space, ptr]),
            op(0x1008, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "gapped_stack_param", &opts, None);
    // SysV AMD64 has 6 int register slots (0..6); stack base=8, offset 0x20 -> slot_delta=3 -> ParamIndex(9).
    let indices: Vec<usize> = flat
        .param_ids
        .iter()
        .filter_map(|pid| match flat.bindings[pid.0 as usize].origin {
            Some(NirBindingOrigin::ParamIndex(i)) => Some(i),
            _ => None,
        })
        .collect();
    assert_eq!(
        indices,
        (0..=9).collect::<Vec<_>>(),
        "stack parameter slots must be contiguous with no gaps: {:?}",
        flat.bindings
    );
}

#[test]
fn reloaded_preserved_register_respill_does_not_leak_entry_reg() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rsp = reg_vn(&opts, "rsp", 8);
    let rbx = reg_vn(&opts, "rbx", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let ram_space = Varnode {
        space_id: 0,
        offset: RAM,
        size: 8,
        is_constant: true,
        constant_val: RAM as i64,
    };
    let eight = Varnode {
        space_id: 0,
        offset: 8,
        size: 8,
        is_constant: true,
        constant_val: 8,
    };
    let zero = Varnode {
        space_id: 0,
        offset: 0,
        size: 8,
        is_constant: true,
        constant_val: 0,
    };
    let pcode = make_func(vec![(
        0x1000,
        vec![
            // push rbx
            op(
                0x1000,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), eight.clone()],
            ),
            op(
                0x1001,
                PcodeOpcode::Store,
                None,
                vec![ram_space.clone(), rsp.clone(), rbx.clone()],
            ),
            // pop rbx
            op(
                0x1002,
                PcodeOpcode::Load,
                Some(rbx.clone()),
                vec![ram_space.clone(), rsp.clone()],
            ),
            op(
                0x1003,
                PcodeOpcode::IntAdd,
                Some(rsp.clone()),
                vec![rsp.clone(), eight.clone()],
            ),
            // push rbx (re-spill of reloaded preserved spill)
            op(
                0x1004,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), eight],
            ),
            op(0x1005, PcodeOpcode::Store, None, vec![ram_space, rsp, rbx]),
            op(0x1006, PcodeOpcode::Copy, Some(rax), vec![zero]),
            op(0x1007, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "respill_preserved", &opts, None);
    assert!(
        !flat
            .bindings
            .iter()
            .any(|b| b.name.eq_ignore_ascii_case("rbx")),
        "reloaded preserved register re-spill must not leak entry rbx: {:?}",
        flat.bindings
    );
}

#[test]
fn self_cancelling_int_xor_and_sub_lower_to_zero_without_entry_param() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rcx = reg_vn(&opts, "rcx", 8);
    let ecx = reg_vn(&opts, "ecx", 4);
    let rax = reg_vn(&opts, "rax", 8);
    let eax = reg_vn(&opts, "eax", 4);
    for (label, opcode) in [
        ("xor_zero", PcodeOpcode::IntXor),
        ("sub_zero", PcodeOpcode::IntSub),
    ] {
        let pcode = make_func(vec![(
            0x1000,
            vec![
                op(
                    0x1000,
                    opcode,
                    Some(eax.clone()),
                    vec![ecx.clone(), ecx.clone()],
                ),
                op(
                    0x1002,
                    PcodeOpcode::IntZExt,
                    Some(rax.clone()),
                    vec![eax.clone()],
                ),
                op(0x1004, PcodeOpcode::Return, None, vec![]),
            ],
        )]);
        let _ = &rcx;
        let flat = build_and_validate(&pcode, label, &opts, None);
        assert!(
            flat.param_ids.is_empty(),
            "{label} must not fabricate a parameter for self-cancelling op: {:?}",
            flat.bindings
        );
        let ret_zero = flat.blocks.iter().any(|b| {
            matches!(
                &b.term,
                FlatTerm::Return { value: Some(expr), .. } if format!("{expr:?}").contains("Const(0,")
            )
        });
        assert!(
            ret_zero,
            "{label} must return constant 0: {:?}",
            flat.blocks
        );
    }
}

#[test]
fn variadic_fixed_arity_forces_passthrough_arg_and_keeps_trailing_args() {
    use fission_midend_core::ir::{
        CallEdgeKind, CallTargetProvenance, CallTargetRef, NirCallPrototypeSummary,
    };
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rsi = reg_vn(&opts, "rsi", 8);
    let rdx = reg_vn(&opts, "rdx", 8);
    let rcx = reg_vn(&opts, "rcx", 8);
    let zero = Varnode {
        space_id: 0,
        offset: 0,
        size: 8,
        is_constant: true,
        constant_val: 0,
    };
    let fmt = Varnode {
        space_id: 0,
        offset: 0x415,
        size: 8,
        is_constant: true,
        constant_val: 0x415,
    };
    let mut ctx = PreviewTypeContext::default();
    ctx.call_target_refs.insert(
        0x2000,
        CallTargetRef {
            address: Some(0x2000),
            symbol: "error".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 100,
        },
    );
    ctx.call_prototype_summaries.insert(
        "error".to_string(),
        NirCallPrototypeSummary {
            variadic_fixed_arity: Some(3),
            min_arity: 3,
            max_arity: 3,
            ..NirCallPrototypeSummary::default()
        },
    );
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::Copy, Some(rcx), vec![rsi.clone()]),
            op(0x1002, PcodeOpcode::Copy, Some(rdx), vec![fmt]),
            op(0x1005, PcodeOpcode::Copy, Some(rsi), vec![zero]),
            op(0x1008, PcodeOpcode::Call, None, vec![ram_target(0x2000, 8)]),
            op(0x100d, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "call_error", &opts, Some(&ctx));
    let args_len = flat.blocks.iter().find_map(|b| {
        b.stmts.iter().find_map(|s| match s {
            PreHirStmt::Expr(PreHirExpr::Call { target, args, .. }, _)
            | PreHirStmt::Assign {
                rhs: PreHirExpr::Call { target, args, .. },
                ..
            } if target == "error" => Some(args.len()),
            _ => None,
        })
    });
    assert_eq!(
        args_len,
        Some(4),
        "variadic_fixed_arity=3 must force pass-through arg0 and preserve trailing args: {:?}",
        flat.blocks
    );
}

#[test]
fn resolved_hir_function_name_uses_call_target_refs_and_sanitizes() {
    use fission_midend_core::ir::{CallEdgeKind, CallTargetProvenance, CallTargetRef};
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let mut ctx = PreviewTypeContext::default();
    ctx.call_target_refs.insert(
        0x40125c,
        CallTargetRef {
            address: Some(0x40125c),
            symbol: "ns.guarded".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    let pcode = make_func(vec![(
        0x40125c,
        vec![op(0x40125c, PcodeOpcode::Return, None, vec![])],
    )]);
    let flat = build_flat_prehir(&pcode, "guarded(int)", 0x40125c, &opts, None, Some(&ctx))
        .expect("build_flat_prehir must succeed");
    assert_eq!(
        flat.name,
        fission_midend_core::ir::sanitize_c_identifier("ns.guarded")
    );
}

#[test]
fn written_gap_and_mutated_stack_param_slots_use_stack_offset_locals() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rsp = reg_vn(&opts, "rsp", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let rbx = reg_vn(&opts, "rbx", 8);
    let rcx = reg_vn(&opts, "rcx", 8);
    let rdi = reg_vn(&opts, "rdi", 8);
    let r8d = reg_vn(&opts, "r8d", 4);
    let r9d = reg_vn(&opts, "r9d", 4);
    let ptr_10_a = uniq(0x410, 8);
    let ptr_10_b = uniq(0x418, 8);
    let ptr_10_c = uniq(0x420, 8);
    let ptr_18_a = uniq(0x428, 8);
    let ptr_18_b = uniq(0x430, 8);
    let ptr_20 = uniq(0x438, 8);
    let ram_space = Varnode {
        space_id: 0,
        offset: RAM,
        size: 8,
        is_constant: true,
        constant_val: RAM as i64,
    };
    let const_i64 = |v: i64| Varnode {
        space_id: 0,
        offset: v as u64,
        size: 8,
        is_constant: true,
        constant_val: v,
    };
    let pcode = make_func(vec![(
        0x1000,
        vec![
            // [rsp + 0x10]: entry 8B read (param_8), then 4B store, then 4B read.
            op(
                0x1000,
                PcodeOpcode::IntAdd,
                Some(ptr_10_a.clone()),
                vec![rsp.clone(), const_i64(0x10)],
            ),
            op(
                0x1004,
                PcodeOpcode::Load,
                Some(rbx.clone()),
                vec![ram_space.clone(), ptr_10_a],
            ),
            op(
                0x1008,
                PcodeOpcode::IntAdd,
                Some(ptr_10_b.clone()),
                vec![rsp.clone(), const_i64(0x10)],
            ),
            op(
                0x100c,
                PcodeOpcode::Store,
                None,
                vec![ram_space.clone(), ptr_10_b, r8d],
            ),
            op(
                0x1010,
                PcodeOpcode::IntAdd,
                Some(ptr_10_c.clone()),
                vec![rsp.clone(), const_i64(0x10)],
            ),
            op(
                0x1014,
                PcodeOpcode::Load,
                Some(r9d.clone()),
                vec![ram_space.clone(), ptr_10_c],
            ),
            // [rsp + 0x18]: gap slot never read at entry; 8B store then 8B read.
            op(
                0x1018,
                PcodeOpcode::IntAdd,
                Some(ptr_18_a.clone()),
                vec![rsp.clone(), const_i64(0x18)],
            ),
            op(
                0x101c,
                PcodeOpcode::Store,
                None,
                vec![ram_space.clone(), ptr_18_a, rdi],
            ),
            op(
                0x1020,
                PcodeOpcode::IntAdd,
                Some(ptr_18_b.clone()),
                vec![rsp.clone(), const_i64(0x18)],
            ),
            op(
                0x1024,
                PcodeOpcode::Load,
                Some(rcx.clone()),
                vec![ram_space.clone(), ptr_18_b],
            ),
            // [rsp + 0x20]: read-only entry 8B read (param_10).
            op(
                0x1028,
                PcodeOpcode::IntAdd,
                Some(ptr_20.clone()),
                vec![rsp, const_i64(0x20)],
            ),
            op(
                0x102c,
                PcodeOpcode::Load,
                Some(rax.clone()),
                vec![ram_space, ptr_20],
            ),
            // Combine all reads so every load/store remains live.
            op(
                0x1030,
                PcodeOpcode::IntAdd,
                Some(rax.clone()),
                vec![rax.clone(), rbx],
            ),
            op(
                0x1034,
                PcodeOpcode::IntAdd,
                Some(rax.clone()),
                vec![rax.clone(), rcx.clone()],
            ),
            op(0x1038, PcodeOpcode::IntZExt, Some(rcx.clone()), vec![r9d]),
            op(
                0x103c,
                PcodeOpcode::IntAdd,
                Some(rax.clone()),
                vec![rax, rcx],
            ),
            op(0x1040, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "gap_and_mutated_stack_params", &opts, None);

    let indices: Vec<usize> = flat
        .param_ids
        .iter()
        .filter_map(|pid| match flat.bindings[pid.0 as usize].origin {
            Some(NirBindingOrigin::ParamIndex(i)) => Some(i),
            _ => None,
        })
        .collect();
    assert_eq!(
        indices,
        (0..=9).collect::<Vec<_>>(),
        "param_ids must be contiguous ParamIndex(0..=9): {:?}",
        flat.bindings
    );

    let param_name_for = |slot: usize| {
        flat.param_ids
            .iter()
            .map(|pid| &flat.bindings[pid.0 as usize])
            .find(|b| b.origin == Some(NirBindingOrigin::ParamIndex(slot)))
            .map(|b| b.name.clone())
            .expect("param slot must exist")
    };
    let param8 = param_name_for(7);
    let param9 = param_name_for(8);
    let param10 = param_name_for(9);

    let local_10 = flat
        .bindings
        .iter()
        .find(|b| b.origin == Some(NirBindingOrigin::StackOffset(0x10)))
        .expect("mutated stack param [rsp + 0x10] must have a StackOffset(0x10) local");
    assert_eq!(
        local_10.ty,
        NirType::Int {
            bits: 32,
            signed: false,
        },
        "mutated stack param 4B store must keep an exact 32-bit StackOffset(0x10) local: {local_10:?}"
    );
    let local_18 = flat
        .bindings
        .iter()
        .find(|b| b.origin == Some(NirBindingOrigin::StackOffset(0x18)))
        .expect("written gap slot [rsp + 0x18] must have a StackOffset(0x18) local");
    assert!(
        !flat
            .bindings
            .iter()
            .any(|b| b.origin == Some(NirBindingOrigin::StackOffset(0x20))),
        "read-only stack param [rsp + 0x20] must not allocate a StackOffset(0x20) local: {:?}",
        flat.bindings
    );

    let stmts = &flat.blocks[0].stmts;
    assert!(
        !stmts.iter().any(|s| matches!(
            s,
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(lhs),
                rhs: PreHirExpr::Var(rhs),
                ..
            } if lhs == &local_10.name && rhs == &param8
        )),
        "dominated post-store read of mutated stack param must not emit fabricated {local_name} = {param8} entry store: {stmts:?}",
        local_name = local_10.name
    );
    assert!(
        format!("{stmts:?}").contains(&format!("Var(\"{param8}\")")),
        "entry 8B read of [rsp + 0x10] must read {param8} directly: {stmts:?}"
    );
    assert!(
        !stmts.iter().any(|s| matches!(
            s,
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(lhs),
                ..
            } if lhs == &param8 || lhs == &param9
        )),
        "mutated/gap stack writes must not overwrite {param8} or {param9}: {stmts:?}"
    );
    assert!(
        stmts.iter().any(|s| matches!(
            s,
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(lhs),
                rhs,
                ..
            } if lhs == &local_10.name && !matches!(rhs, PreHirExpr::Binary { .. })
        )),
        "4B store must write directly to 32-bit {} without 64-bit bit-masking: {stmts:?}",
        local_10.name
    );
    assert!(
        stmts.iter().any(|s| match s {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(lhs),
                rhs,
                ..
            } if lhs == &local_18.name => match rhs {
                PreHirExpr::Var(name) => name == "param_1",
                PreHirExpr::Cast { expr, .. } => {
                    matches!(expr.as_ref(), PreHirExpr::Var(name) if name == "param_1")
                }
                _ => false,
            },
            _ => false,
        }),
        "8B store to gap slot must write to {}: {stmts:?}",
        local_18.name
    );
    assert!(
        format!("{:?}", &flat.blocks[0]).contains(&format!("Var(\"{param10}\")")),
        "read-only [rsp + 0x20] must read directly from {param10}: {:?}",
        flat.blocks[0]
    );
}

#[test]
fn hidden_shadow_and_live_pc_registers_lower_without_varnode_error() {
    let mut opts = abi_options(CallingConvention::Arm32, "ELF", false, false);
    let r0 = reg_vn(&opts, "r0", 4);
    let r1 = reg_vn(&opts, "r1", 4);
    let r0_new = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x100,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let ip = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x200,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let map = opts.sla_register_map.as_mut().expect("sla register map");
    map.insert((0x100, 4), "r0_new".to_string());
    map.insert((0x200, 4), "ip".to_string());
    opts.pspec_hidden_registers.insert("r0_new".to_string());
    opts.pspec_programcounter = Some("ip".to_string());
    opts.userops.insert(7, "segment".to_string());

    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::Copy, Some(r0_new.clone()), vec![r1]),
            op(0x1004, PcodeOpcode::Copy, Some(ip.clone()), vec![r0_new]),
            op(
                0x1008,
                PcodeOpcode::CallOther,
                Some(r0),
                vec![Varnode::constant(7, 4), ip],
            ),
            op(0x100c, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "hidden_and_live_pc", &opts, None);
    assert_eq!(
        flat.param_ids.len(),
        1,
        "hidden shadow register, PC, and unread leading slot must not become formal parameters: {:?}",
        flat.bindings
    );
    assert_eq!(
        flat.bindings[flat.param_ids[0].0 as usize].origin,
        Some(NirBindingOrigin::ParamIndex(1))
    );
    let calls_segment = format!("{:?}", flat.blocks[0]).contains("segment");
    assert!(
        calls_segment,
        "CallOther segment reading live PC must be lowered: {:?}",
        flat.blocks[0]
    );
}

#[test]
fn signed_borrow_flag_emits_sborrow_intrinsic_without_uchar_cast() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let edi = reg_vn(&opts, "edi", 4);
    let esi = reg_vn(&opts, "esi", 4);
    let eax = reg_vn(&opts, "eax", 4);
    let sub = uniq(0x10, 4);
    let of = uniq(0x14, 1);
    let sf = uniq(0x18, 1);
    let lt = uniq(0x1c, 1);
    let pcode = make_func(vec![
        (
            0x1000,
            vec![
                op(
                    0x1000,
                    PcodeOpcode::IntSub,
                    Some(sub.clone()),
                    vec![edi.clone(), esi.clone()],
                ),
                op(
                    0x1000,
                    PcodeOpcode::IntSBorrow,
                    Some(of.clone()),
                    vec![edi, esi],
                ),
                op(
                    0x1000,
                    PcodeOpcode::IntSLess,
                    Some(sf.clone()),
                    vec![sub, Varnode::constant(0, 4)],
                ),
                op(
                    0x1004,
                    PcodeOpcode::IntNotEqual,
                    Some(lt.clone()),
                    vec![of, sf],
                ),
                op(
                    0x1008,
                    PcodeOpcode::CBranch,
                    None,
                    vec![ram_target(0x1020, 8), lt],
                ),
            ],
        ),
        (
            0x1010,
            vec![
                op(
                    0x1010,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![Varnode::constant(1, 4)],
                ),
                op(0x1014, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x1020,
            vec![
                op(
                    0x1020,
                    PcodeOpcode::Copy,
                    Some(eax),
                    vec![Varnode::constant(2, 4)],
                ),
                op(0x1024, PcodeOpcode::Return, None, vec![]),
            ],
        ),
    ]);
    let flat = build_and_validate(&pcode, "sborrow_flag", &opts, None);
    let term_dbg = format!("{:?}", flat.blocks[0].term);
    assert!(
        term_dbg.contains("__sborrow"),
        "IntSBorrow must emit canonical __sborrow intrinsic folded into branch cond: {term_dbg}"
    );
    assert!(
        !term_dbg.contains("Cast { ty: Int { bits: 8, signed: false }"),
        "Bool flag comparison must not insert (uchar) casts: {term_dbg}"
    );
}

#[test]
fn zero_extended_multi_piece_return_trims_provably_zero_upper_half() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let edi = reg_vn(&opts, "edi", 4);
    let esi = reg_vn(&opts, "esi", 4);
    let edx = reg_vn(&opts, "edx", 4);
    let eax = reg_vn(&opts, "eax", 4);
    let rax = reg_vn(&opts, "rax", 8);
    let cond = uniq(0x10, 1);
    let pcode = make_func(vec![
        (
            0x1000,
            vec![
                op(
                    0x1000,
                    PcodeOpcode::IntEqual,
                    Some(cond.clone()),
                    vec![edi, Varnode::constant(0, 4)],
                ),
                op(
                    0x1004,
                    PcodeOpcode::CBranch,
                    None,
                    vec![ram_target(0x1020, 8), cond],
                ),
            ],
        ),
        (
            0x1010,
            vec![
                op(0x1010, PcodeOpcode::IntZExt, Some(rax.clone()), vec![esi]),
                op(
                    0x1014,
                    PcodeOpcode::Branch,
                    None,
                    vec![ram_target(0x1030, 8)],
                ),
            ],
        ),
        (
            0x1020,
            vec![
                op(0x1020, PcodeOpcode::IntZExt, Some(rax), vec![edx]),
                op(
                    0x1024,
                    PcodeOpcode::Branch,
                    None,
                    vec![ram_target(0x1030, 8)],
                ),
            ],
        ),
        (
            0x1030,
            vec![
                // Read low 32-bit lane so SSA refines rax into [0..4] and [4..8].
                op(0x1030, PcodeOpcode::Copy, Some(eax.clone()), vec![eax]),
                op(0x1034, PcodeOpcode::Return, None, vec![]),
            ],
        ),
    ]);
    let flat = build_and_validate(&pcode, "zext_ret_trim", &opts, None);
    assert_eq!(
        flat.return_type,
        NirType::Int {
            bits: 32,
            signed: false,
        },
        "provably-zero upper half of IntZExt return must trim return_type to 32-bit: {flat:?}"
    );
    let blocks_dbg = format!("{:?}", flat.blocks);
    assert!(
        !blocks_dbg.contains("Shl"),
        "trimmed 32-bit return must not assemble a dead `<< 32` high half: {blocks_dbg}"
    );
}

#[test]
fn narrow_only_register_param_binds_directly_without_widening_entry_copy() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let edi = reg_vn(&opts, "edi", 4);
    let esi = reg_vn(&opts, "esi", 4);
    let eax = reg_vn(&opts, "eax", 4);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::IntAdd, Some(eax), vec![edi, esi]),
            op(0x1004, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "narrow_params", &opts, None);
    assert_eq!(flat.param_ids.len(), 2);
    for pid in &flat.param_ids {
        let b = flat.binding(*pid).expect("param binding");
        assert_eq!(
            b.ty,
            NirType::Int {
                bits: 32,
                signed: false,
            },
            "narrow-only register param {} must have 32-bit type: {b:?}",
            b.name
        );
    }
    assert!(
        flat.blocks[0].stmts.is_empty(),
        "narrow-only register params must bind directly with zero entry cast copies: {:?}",
        flat.blocks[0]
    );
}

#[test]
fn zext_multi_piece_with_whole_consumer_assigns_matched_whole_and_zeros_high_piece() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let edi = reg_vn(&opts, "edi", 4);
    let eax = reg_vn(&opts, "eax", 4);
    let ecx = reg_vn(&opts, "ecx", 4);
    let rax = reg_vn(&opts, "rax", 8);
    let rax_hi = Varnode {
        space_id: rax.space_id,
        offset: rax.offset + 4,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let rsi = reg_vn(&opts, "rsi", 8);
    let rdx = reg_vn(&opts, "rdx", 8);
    let cond = uniq(0x10, 1);
    let ram = 0i64;
    let pcode = make_func(vec![
        (
            0x1000,
            vec![
                op(0x1000, PcodeOpcode::IntZExt, Some(rax.clone()), vec![edi]),
                op(
                    0x1004,
                    PcodeOpcode::IntEqual,
                    Some(cond.clone()),
                    vec![rsi.clone(), Varnode::constant(0, 8)],
                ),
                op(
                    0x1008,
                    PcodeOpcode::CBranch,
                    None,
                    vec![ram_target(0x1020, 8), cond],
                ),
            ],
        ),
        (
            0x1010,
            vec![
                // Read low 32-bit lane so SSA splits rax into [0..4] and [4..8],
                // and read whole 64-bit rax so `whole_op_outputs` creates `w_0_0`.
                op(
                    0x1010,
                    PcodeOpcode::Store,
                    None,
                    vec![Varnode::constant(ram, 4), rsi.clone(), eax.clone()],
                ),
                op(
                    0x1014,
                    PcodeOpcode::IntAdd,
                    Some(rdx.clone()),
                    vec![rax.clone(), rsi.clone()],
                ),
                op(
                    0x1018,
                    PcodeOpcode::Store,
                    None,
                    vec![Varnode::constant(ram, 4), rsi.clone(), rdx],
                ),
                op(0x101c, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x1020,
            vec![
                op(0x1020, PcodeOpcode::Copy, Some(ecx.clone()), vec![rax_hi]),
                op(
                    0x1024,
                    PcodeOpcode::Store,
                    None,
                    vec![Varnode::constant(ram, 4), rsi, ecx],
                ),
                op(0x1028, PcodeOpcode::Return, None, vec![]),
            ],
        ),
    ]);
    let flat = build_and_validate(&pcode, "zext_whole_and_split", &opts, None);
    let whole_names: Vec<String> = flat
        .bindings
        .iter()
        .filter(|b| b.name.starts_with("w_"))
        .map(|b| b.name.clone())
        .collect();
    assert!(
        !whole_names.is_empty(),
        "test must trigger whole_op_outputs (`w_*`) on IntZExt: {:?}",
        flat.bindings
    );
    let mut assigned = std::collections::BTreeSet::new();
    let mut saw_zero_piece = false;
    for stmt in &flat.blocks[0].stmts {
        if let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } = stmt
        {
            assigned.insert(name.clone());
            if matches!(
                rhs,
                PreHirExpr::Const(
                    0,
                    NirType::Int {
                        bits: 32,
                        signed: false
                    }
                )
            ) {
                saw_zero_piece = true;
            }
        }
    }
    for w in &whole_names {
        assert!(
            assigned.contains(w),
            "matched_whole binding {w} must be assigned in entry block before use: {:?}",
            flat.blocks[0].stmts
        );
    }
    assert!(
        saw_zero_piece,
        "high 4B piece of IntZExt must be assigned Const(0): {:?}",
        flat.blocks[0].stmts
    );
}

#[test]
fn narrowed_register_param_honors_signed_scalar_hint_and_float_slot_skipping() {
    let mut opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    opts.cspec_float_shares_int_slots = false;
    let edi = reg_vn(&opts, "edi", 4);
    let esi = reg_vn(&opts, "esi", 4);
    let eax = reg_vn(&opts, "eax", 4);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::IntAdd, Some(eax), vec![edi, esi]),
            op(0x1004, PcodeOpcode::Return, None, vec![]),
        ],
    )]);

    // Direct signed int hint on slot 0 and unsigned hint on slot 1.
    let mut ctx = PreviewTypeContext::default();
    let mut hints = fission_midend_core::ir::PreviewFunctionHints::default();
    hints.param_names = vec!["n".to_string(), "u".to_string()];
    hints.param_type_names.insert(0, "int".to_string());
    hints.param_type_names.insert(1, "unsigned int".to_string());
    ctx.function_hints = Some(hints);
    let flat = build_and_validate(&pcode, "signed_hint_params", &opts, Some(&ctx));
    assert_eq!(
        flat.binding(flat.param_ids[0]).expect("param 0").ty,
        NirType::Int {
            bits: 32,
            signed: true,
        },
        "narrowed param with 'int' hint must be signed 32-bit"
    );
    assert_eq!(
        flat.binding(flat.param_ids[1]).expect("param 1").ty,
        NirType::Int {
            bits: 32,
            signed: false,
        },
        "narrowed param with 'unsigned int' hint must stay unsigned 32-bit"
    );

    // Separate float/int banks: leading `double` must be skipped when mapping int slot 0.
    let mut float_ctx = PreviewTypeContext::default();
    let mut float_hints = fission_midend_core::ir::PreviewFunctionHints::default();
    float_hints.param_names = vec!["x".to_string(), "n".to_string(), "u".to_string()];
    float_hints.param_type_names.insert(0, "double".to_string());
    float_hints.param_type_names.insert(1, "int".to_string());
    float_hints
        .param_type_names
        .insert(2, "unsigned int".to_string());
    float_ctx.function_hints = Some(float_hints);
    let flat_float = build_and_validate(&pcode, "float_bank_hint_params", &opts, Some(&float_ctx));
    assert_eq!(
        flat_float
            .binding(flat_float.param_ids[0])
            .expect("int slot 0")
            .ty,
        NirType::Int {
            bits: 32,
            signed: true,
        },
        "int slot 0 must skip leading double hint and bind to declared param 1 ('int')"
    );
    assert_eq!(
        flat_float
            .binding(flat_float.param_ids[1])
            .expect("int slot 1")
            .ty,
        NirType::Int {
            bits: 32,
            signed: false,
        },
        "int slot 1 must skip leading double hint and bind to declared param 2 ('unsigned int')"
    );
}

#[test]
fn extract_and_insert_bitfield_opcodes_lower_without_error() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let edi = reg_vn(&opts, "edi", 4);
    let esi = reg_vn(&opts, "esi", 4);
    let ecx = reg_vn(&opts, "ecx", 4);
    let eax = reg_vn(&opts, "eax", 4);
    let byte = uniq(0x20, 1);
    let ext = uniq(0x24, 4);
    let ins_const = uniq(0x28, 4);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::Extract,
                Some(byte.clone()),
                vec![
                    edi.clone(),
                    Varnode::constant(8, 4),
                    Varnode::constant(5, 4),
                ],
            ),
            op(0x1004, PcodeOpcode::IntZExt, Some(ext.clone()), vec![byte]),
            op(
                0x1008,
                PcodeOpcode::Insert,
                Some(ins_const.clone()),
                vec![
                    ext,
                    esi.clone(),
                    Varnode::constant(8, 4),
                    Varnode::constant(8, 4),
                ],
            ),
            op(
                0x100c,
                PcodeOpcode::Insert,
                Some(eax),
                vec![ins_const, esi, ecx, Varnode::constant(8, 4)],
            ),
            op(0x1010, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "bitfield_ops", &opts, None);
    let dbg = format!("{:?}", flat.blocks[0]);
    assert!(dbg.contains("Shr"), "Extract must emit right shift: {dbg}");
    assert!(
        dbg.contains("Const(31,"),
        "5-bit Extract must mask to 0x1f: {dbg}"
    );
    assert!(
        dbg.contains("BitNot") && dbg.contains("Shl"),
        "runtime Insert must emit clear-mask and shift: {dbg}"
    );
    assert!(
        dbg.contains("Const(255,"),
        "8-bit Insert must mask source with 0xff: {dbg}"
    );
}

#[test]
fn segment_cpoolref_and_new_opcodes_lower_to_canonical_intrinsics() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rdi = reg_vn(&opts, "rdi", 8);
    let rsi = reg_vn(&opts, "rsi", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let seg = uniq(0x30, 8);
    let cp = uniq(0x38, 8);
    let nw = uniq(0x40, 8);
    let sum = uniq(0x48, 8);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::SegmentOp,
                Some(seg.clone()),
                vec![Varnode::constant(3, 4), rdi.clone(), rsi.clone()],
            ),
            op(
                0x1004,
                PcodeOpcode::CPoolRef,
                Some(cp.clone()),
                vec![rdi, Varnode::constant(1, 8)],
            ),
            op(
                0x1008,
                PcodeOpcode::New,
                Some(nw.clone()),
                vec![Varnode::constant(16, 8)],
            ),
            op(
                0x100c,
                PcodeOpcode::IntAdd,
                Some(sum.clone()),
                vec![seg, cp],
            ),
            op(0x1010, PcodeOpcode::IntAdd, Some(rax), vec![sum, nw]),
            op(0x1014, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "managed_seg_ops", &opts, None);
    let dbg = format!("{:?}", flat.blocks[0]);
    for name in ["__segment", "__cpoolref", "__new"] {
        assert!(dbg.contains(name), "missing intrinsic {name}: {dbg}");
    }
}

#[test]
fn semantics_registry_dispatches_family_universal_and_wide_ops() {
    // 1. Hexagon `min` / `minu` -> Select (no Call)
    let mut hex_opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    hex_opts.language_id = Some("Hexagon:LE:32:default".to_string());
    hex_opts.userops.insert(1, "min".to_string());
    let edi = reg_vn(&hex_opts, "edi", 4);
    let esi = reg_vn(&hex_opts, "esi", 4);
    let eax = reg_vn(&hex_opts, "eax", 4);
    let hex_pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::ValueUserOp,
                Some(eax.clone()),
                vec![Varnode::constant(1, 4), edi.clone(), esi.clone()],
            ),
            op(0x1004, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let hex_flat = build_and_validate(&hex_pcode, "hexagon_min", &hex_opts, None);
    let hex_dbg = format!("{:?}", hex_flat.blocks[0]);
    assert!(
        hex_dbg.contains("Select") && !hex_dbg.contains("Call {"),
        "Hexagon min must lower to Select without Call: {hex_dbg}"
    );

    // 2. AArch64 `NEON_fpmuladd` -> float Add(Mul) (no Call)
    let mut a64_opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    a64_opts.language_id = Some("AARCH64:LE:64:v8A".to_string());
    a64_opts.userops.insert(2, "NEON_fpmuladd".to_string());
    let a = uniq(0x10, 4);
    let b = uniq(0x14, 4);
    let c = uniq(0x18, 4);
    let a64_pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::Copy,
                Some(a.clone()),
                vec![edi.clone()],
            ),
            op(
                0x1004,
                PcodeOpcode::Copy,
                Some(b.clone()),
                vec![esi.clone()],
            ),
            op(
                0x1008,
                PcodeOpcode::Copy,
                Some(c.clone()),
                vec![edi.clone()],
            ),
            op(
                0x100c,
                PcodeOpcode::ValueUserOp,
                Some(eax),
                vec![Varnode::constant(2, 4), a, b, c],
            ),
            op(0x1010, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let a64_flat = build_and_validate(&a64_pcode, "neon_fma", &a64_opts, None);
    let a64_dbg = format!("{:?}", a64_flat.blocks[0]);
    assert!(
        a64_dbg.contains("Mul") && a64_dbg.contains("Add") && !a64_dbg.contains("Call {"),
        "NEON_fpmuladd must lower to float Add(Mul) without Call: {a64_dbg}"
    );
    assert_eq!(
        a64_flat.return_type,
        NirType::Float { bits: 32 },
        "NEON_fpmuladd must propagate float return type"
    );

    // 3. x86 AVX-512 `vaddps_avx512vl` (32B) and `vdivpd_avx512f` (64B) -> Vector types
    let mut x86_opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    x86_opts.language_id = Some("x86:LE:64:default".to_string());
    x86_opts.userops.insert(3, "vaddps_avx512vl".to_string());
    x86_opts.userops.insert(4, "vdivpd_avx512f".to_string());
    let va = uniq(0x100, 32);
    let vb = uniq(0x120, 32);
    let vo = uniq(0x140, 32);
    let za = uniq(0x200, 64);
    let zb = uniq(0x240, 64);
    let zo = uniq(0x280, 64);
    let x86_pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::CallOther,
                Some(vo.clone()),
                vec![Varnode::constant(3, 4), va, vb],
            ),
            op(
                0x1004,
                PcodeOpcode::CallOther,
                Some(zo.clone()),
                vec![Varnode::constant(4, 4), za, zb],
            ),
            op(
                0x1008,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(0, 4), reg_vn(&x86_opts, "rdi", 8), vo],
            ),
            op(
                0x100c,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(0, 4), reg_vn(&x86_opts, "rsi", 8), zo],
            ),
            op(0x1010, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let x86_flat = build_and_validate(&x86_pcode, "avx512_vec", &x86_opts, None);
    let x86_dbg = format!("{:?}", x86_flat.blocks[0]);
    assert!(
        x86_dbg.contains("Vector(VectorType { lane: F32, lanes: 8 })")
            && x86_dbg.contains("Vector(VectorType { lane: F64, lanes: 8 })"),
        "AVX-512 packed FP userops must carry Vector types: {x86_dbg}"
    );

    // 4. ADR 0036 `ExtendedOp` (`lane_add` on 32B) + `rounds_to_integral` (`roundeven`)
    let mut univ_opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    univ_opts.userops.insert(5, "lane_add".to_string());
    univ_opts.userops.insert(6, "roundeven".to_string());
    let la = uniq(0x300, 32);
    let lb = uniq(0x320, 32);
    let lo = uniq(0x340, 32);
    let ro = uniq(0x380, 8);
    let univ_pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::ValueUserOp,
                Some(lo.clone()),
                vec![Varnode::constant(5, 4), la, lb, Varnode::constant(4, 1)],
            ),
            op(
                0x1004,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(0, 4), reg_vn(&univ_opts, "rdi", 8), lo],
            ),
            op(
                0x1008,
                PcodeOpcode::ValueUserOp,
                Some(ro.clone()),
                vec![Varnode::constant(6, 4), reg_vn(&univ_opts, "rsi", 8)],
            ),
            op(
                0x100c,
                PcodeOpcode::Copy,
                Some(reg_vn(&univ_opts, "rax", 8)),
                vec![ro],
            ),
            op(0x1010, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let univ_flat = build_and_validate(&univ_pcode, "universal_userops", &univ_opts, None);
    let univ_dbg = format!("{:?}", univ_flat.blocks[0]);
    assert!(
        univ_dbg.contains("lane_add") && univ_dbg.contains("Int { bits: 256, signed: false }"),
        "32B lane_add must carry 256-bit integer type: {univ_dbg}"
    );
    assert!(
        univ_flat.blocks[0].stmts.len() == 1,
        "pure lane_add must fold directly into Store without call-barrier temp: {:?}",
        univ_flat.blocks[0].stmts
    );
    assert_eq!(
        univ_flat.return_type,
        NirType::Float { bits: 64 },
        "roundeven must return Float(64)"
    );
}

#[test]
fn arch_state_write_value_userop_stays_live_while_dead_pure_userop_drops() {
    let mut opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    opts.userops.insert(1, "vsetvl".to_string());
    opts.userops.insert(2, "lane_add".to_string());
    let edi = reg_vn(&opts, "edi", 4);
    let esi = reg_vn(&opts, "esi", 4);
    let dead_vl = uniq(0x50, 8);
    let dead_lane = uniq(0x60, 8);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::ValueUserOp,
                Some(dead_vl),
                vec![
                    Varnode::constant(1, 4),
                    edi.clone(),
                    Varnode::constant(208, 4),
                ],
            ),
            op(
                0x1004,
                PcodeOpcode::ValueUserOp,
                Some(dead_lane),
                vec![Varnode::constant(2, 4), edi, esi, Varnode::constant(4, 1)],
            ),
            op(0x1008, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "arch_state_liveness", &opts, None);
    let dbg = format!("{:?}", flat.blocks[0]);
    assert!(
        dbg.contains("vsetvl"),
        "ArchStateWrite vsetvl must stay observable even with dead output: {dbg}"
    );
    assert!(
        !dbg.contains("lane_add"),
        "dead pure lane_add must be eliminated by demand liveness: {dbg}"
    );
    assert!(
        !flat.blocks[0].only_computes,
        "block containing ArchStateWrite must not be marked only_computes"
    );
}

#[test]
fn suppress_entry_register_params_omits_reg_params_and_float_promotion() {
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
    let mut opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    opts.cspec_alloca_probe_targets = vec!["__chkstk_ms".to_string()];
    let binary = LoadedBinaryBuilder::new("ep-test".to_string(), DataBuffer::Heap(vec![0xc3; 16]))
        .format("ELF")
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .image_base(0x1000)
        .entry_point(0x1000)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x1000,
            virtual_size: 16,
            file_offset: 0,
            file_size: 16,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("entry binary must build");

    assert!(storage::should_suppress_entry_register_params(
        "_mainCRTStartup",
        0x2000,
        &opts,
        Some(&binary)
    ));
    assert!(storage::should_suppress_entry_register_params(
        "__dyn_tls_init",
        0x2000,
        &opts,
        Some(&binary)
    ));
    assert!(storage::should_suppress_entry_register_params(
        "___chkstk_ms",
        0x2000,
        &opts,
        Some(&binary)
    ));
    assert!(storage::should_suppress_entry_register_params(
        "entry_fn",
        0x1000,
        &opts,
        Some(&binary)
    ));
    assert!(!storage::should_suppress_entry_register_params(
        "ordinary_helper",
        0x2000,
        &opts,
        Some(&binary)
    ));

    let edi = reg_vn(&opts, "edi", 4);
    let eax = reg_vn(&opts, "eax", 4);
    let xmm0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: opts.cspec_float_return_offset.unwrap_or(0x1200),
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let xmm1 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: opts.cspec_float_return_offset.unwrap_or(0x1200) + 0x40,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::Copy, Some(eax), vec![edi]),
            op(
                0x1002,
                PcodeOpcode::FloatAdd,
                Some(xmm1),
                vec![xmm0.clone(), xmm0],
            ),
            op(0x1006, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_flat_prehir(&pcode, "entry_fn", 0x1000, &opts, Some(&binary), None)
        .expect("entry function builds");
    assert!(flat.abi.suppress_entry_register_params);
    assert!(
        flat.param_ids.is_empty(),
        "entry-suppressed function must not synthesize register params: {:?}",
        flat.param_ids
    );
    assert!(
        !flat
            .bindings
            .iter()
            .any(|b| matches!(b.origin, Some(NirBindingOrigin::EntryFloatRegister { .. }))),
        "entry-suppressed function must not promote float entry registers: {:?}",
        flat.bindings
    );
}

#[test]
fn unread_leading_register_param_slots_are_omitted_preserving_abi_index() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rsi = reg_vn(&opts, "rsi", 8);
    let rdx = reg_vn(&opts, "rdx", 8);
    let rax = reg_vn(&opts, "rax", 8);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::IntAdd, Some(rax), vec![rsi, rdx]),
            op(0x1004, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "skip_leading_slot", &opts, None);
    let params: Vec<_> = flat
        .param_ids
        .iter()
        .map(|bid| {
            let b = &flat.bindings[bid.0 as usize];
            (b.name.as_str(), b.origin)
        })
        .collect();
    assert_eq!(
        params,
        vec![
            ("param_2", Some(NirBindingOrigin::ParamIndex(1))),
            ("param_3", Some(NirBindingOrigin::ParamIndex(2))),
        ]
    );
}

#[test]
fn copy_of_constant_narrows_provably_zero_upper_return_half() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let edi = reg_vn(&opts, "edi", 4);
    let eax = reg_vn(&opts, "eax", 4);
    let rax = reg_vn(&opts, "rax", 8);
    let cond = uniq(0x10, 1);
    let mut pcode = make_func(vec![
        (
            0x1000,
            vec![
                op(
                    0x1000,
                    PcodeOpcode::IntEqual,
                    Some(cond.clone()),
                    vec![edi, Varnode::constant(0, 4)],
                ),
                op(
                    0x1004,
                    PcodeOpcode::CBranch,
                    None,
                    vec![ram_target(0x1020, 8), cond],
                ),
            ],
        ),
        (
            0x1010,
            vec![
                op(
                    0x1010,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![Varnode::constant(11, 4)],
                ),
                op(0x1014, PcodeOpcode::IntZExt, Some(rax.clone()), vec![eax]),
                op(
                    0x1018,
                    PcodeOpcode::Branch,
                    None,
                    vec![ram_target(0x1030, 8)],
                ),
            ],
        ),
        (
            0x1020,
            vec![
                op(
                    0x1020,
                    PcodeOpcode::Copy,
                    Some(rax),
                    vec![Varnode::constant(22, 8)],
                ),
                op(
                    0x1028,
                    PcodeOpcode::Branch,
                    None,
                    vec![ram_target(0x1030, 8)],
                ),
            ],
        ),
        (0x1030, vec![op(0x1030, PcodeOpcode::Return, None, vec![])]),
    ]);
    pcode.blocks[0].successors = vec![2, 1];
    pcode.blocks[1].successors = vec![3];
    pcode.blocks[2].successors = vec![3];
    let flat = build_and_validate(&pcode, "const_copy_zext_ret", &opts, None);
    assert_eq!(
        flat.return_type,
        NirType::Int {
            bits: 32,
            signed: false
        },
        "Copy rax(8) <- const(22, 8) upper half is provably zero and must narrow return to 32-bit"
    );
    // Pure empty return-Phi epilogue block must be inlined into both arms and compacted.
    assert_eq!(
        flat.blocks.len(),
        3,
        "shared empty return-Phi epilogue should be compacted away: {:?}",
        flat.blocks
    );
    assert!(
        matches!(flat.blocks[1].term, FlatTerm::Return { .. })
            && matches!(flat.blocks[2].term, FlatTerm::Return { .. }),
        "both arms should return directly: {:?}",
        flat.blocks
    );
    for (idx, block) in flat.blocks.iter().enumerate() {
        assert_eq!(block.id.index(), idx);
    }
}

#[test]
fn switch_keeps_slot_numbers_selects_guard_default_and_unwraps_zext_phi() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let edi = reg_vn(&opts, "edi", 4);
    let eax = reg_vn(&opts, "eax", 4);
    let rax = reg_vn(&opts, "rax", 8);
    let idx = uniq(0x10, 4);
    let cond = uniq(0x14, 1);
    let scaled = uniq(0x20, 8);
    let addr = uniq(0x28, 8);
    let target = uniq(0x30, 8);

    // Table with 4 slots targeting 0x1100, 0x1110, 0x1120, and 0x1130 (also the guard exit).
    let table_va = 0x2000u64;
    let mut table_bytes = Vec::new();
    for dst in [0x1100u64, 0x1110, 0x1120, 0x1130] {
        table_bytes.extend_from_slice(&dst.to_le_bytes());
    }
    let binary = make_rodata_binary("x86:LE:64:default", true, table_va, table_bytes);

    let mut pcode = make_func(vec![
        (
            0x1000,
            vec![
                op(
                    0x1000,
                    PcodeOpcode::IntSub,
                    Some(idx.clone()),
                    vec![edi, Varnode::constant(43, 4)],
                ),
                op(
                    0x1004,
                    PcodeOpcode::IntLessEqual,
                    Some(cond.clone()),
                    vec![Varnode::constant(4, 4), idx.clone()],
                ),
                op(
                    0x1008,
                    PcodeOpcode::CBranch,
                    None,
                    vec![ram_target(0x1130, 8), cond],
                ),
            ],
        ),
        (
            0x1010,
            vec![
                op(0x1010, PcodeOpcode::IntZExt, Some(rax.clone()), vec![idx]),
                op(
                    0x1014,
                    PcodeOpcode::IntMult,
                    Some(scaled.clone()),
                    vec![rax, Varnode::constant(8, 8)],
                ),
                op(
                    0x1018,
                    PcodeOpcode::IntAdd,
                    Some(addr.clone()),
                    vec![Varnode::constant(table_va as i64, 8), scaled],
                ),
                op(
                    0x101c,
                    PcodeOpcode::Load,
                    Some(target.clone()),
                    vec![Varnode::constant(RAM as i64, 8), addr],
                ),
                op(0x1020, PcodeOpcode::BranchInd, None, vec![target]),
            ],
        ),
        (
            0x1100,
            vec![
                op(
                    0x1100,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![Varnode::constant(11, 4)],
                ),
                op(0x1104, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x1110,
            vec![
                op(
                    0x1110,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![Varnode::constant(22, 4)],
                ),
                op(0x1114, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x1120,
            vec![
                op(
                    0x1120,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![Varnode::constant(33, 4)],
                ),
                op(0x1124, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x1130,
            vec![
                op(
                    0x1130,
                    PcodeOpcode::Copy,
                    Some(eax),
                    vec![Varnode::constant(99, 4)],
                ),
                op(0x1134, PcodeOpcode::Return, None, vec![]),
            ],
        ),
    ]);
    pcode.blocks[0].successors = vec![5, 1];
    pcode.blocks[1].successors = vec![2, 3, 4, 5];
    let flat =
        build_with_binary_and_validate(&pcode, "switch_slots_default", &opts, Some(&binary), None);
    let FlatTerm::Switch { cases, default, .. } = &flat.blocks[1].term else {
        panic!("expected FlatTerm::Switch, got {:?}", flat.blocks[1].term);
    };
    assert_eq!(
        *default,
        Some(BlockId(5)),
        "guard exit block 5 inside table must become default"
    );
    let labels: Vec<i64> = cases
        .iter()
        .flat_map(|c| c.values.iter().copied())
        .collect();
    assert_eq!(
        labels,
        vec![0, 1, 2],
        "guarded shifted index must keep slot numbers 0..=2 (not 43..=45)"
    );

    // Case 2: Multi-piece zero-extended Phi index (`[lo(4), provably-zero hi(4)]`).
    let phi_edi = reg_vn(&opts, "edi", 4);
    let phi_eax = reg_vn(&opts, "eax", 4);
    let phi_rax = reg_vn(&opts, "rax", 8);
    let phi_cond = uniq(0x50, 1);
    let phi_scaled = uniq(0x60, 8);
    let phi_addr = uniq(0x68, 8);
    let phi_target = uniq(0x70, 8);
    let mut phi_pcode = make_func(vec![
        (
            0x1000,
            vec![
                op(
                    0x1000,
                    PcodeOpcode::IntEqual,
                    Some(phi_cond.clone()),
                    vec![phi_edi, Varnode::constant(0, 4)],
                ),
                op(
                    0x1004,
                    PcodeOpcode::CBranch,
                    None,
                    vec![ram_target(0x1020, 8), phi_cond],
                ),
            ],
        ),
        (
            0x1010,
            vec![
                op(
                    0x1010,
                    PcodeOpcode::Copy,
                    Some(phi_eax.clone()),
                    vec![Varnode::constant(0, 4)],
                ),
                op(
                    0x1014,
                    PcodeOpcode::IntZExt,
                    Some(phi_rax.clone()),
                    vec![phi_eax.clone()],
                ),
                op(
                    0x1018,
                    PcodeOpcode::Branch,
                    None,
                    vec![ram_target(0x1030, 8)],
                ),
            ],
        ),
        (
            0x1020,
            vec![
                op(
                    0x1020,
                    PcodeOpcode::Copy,
                    Some(phi_rax.clone()),
                    vec![Varnode::constant(1, 8)],
                ),
                op(
                    0x1028,
                    PcodeOpcode::Branch,
                    None,
                    vec![ram_target(0x1030, 8)],
                ),
            ],
        ),
        (
            0x1030,
            vec![
                op(
                    0x1030,
                    PcodeOpcode::IntMult,
                    Some(phi_scaled.clone()),
                    vec![phi_rax, Varnode::constant(8, 8)],
                ),
                op(
                    0x1034,
                    PcodeOpcode::IntAdd,
                    Some(phi_addr.clone()),
                    vec![Varnode::constant(table_va as i64, 8), phi_scaled],
                ),
                op(
                    0x1038,
                    PcodeOpcode::Load,
                    Some(phi_target.clone()),
                    vec![Varnode::constant(RAM as i64, 8), phi_addr],
                ),
                op(0x103c, PcodeOpcode::BranchInd, None, vec![phi_target]),
            ],
        ),
        (
            0x1100,
            vec![
                op(
                    0x1100,
                    PcodeOpcode::Copy,
                    Some(phi_eax.clone()),
                    vec![Varnode::constant(10, 4)],
                ),
                op(0x1104, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x1110,
            vec![
                op(
                    0x1110,
                    PcodeOpcode::Copy,
                    Some(phi_eax.clone()),
                    vec![Varnode::constant(20, 4)],
                ),
                op(0x1114, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x1120,
            vec![
                op(
                    0x1120,
                    PcodeOpcode::Copy,
                    Some(phi_eax.clone()),
                    vec![Varnode::constant(30, 4)],
                ),
                op(0x1124, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x1130,
            vec![
                op(
                    0x1130,
                    PcodeOpcode::Copy,
                    Some(phi_eax),
                    vec![Varnode::constant(40, 4)],
                ),
                op(0x1134, PcodeOpcode::Return, None, vec![]),
            ],
        ),
    ]);
    phi_pcode.blocks[0].successors = vec![2, 1];
    phi_pcode.blocks[1].successors = vec![3];
    phi_pcode.blocks[2].successors = vec![3];
    phi_pcode.blocks[3].successors = vec![4, 5, 6, 7];
    let phi_flat = build_with_binary_and_validate(
        &phi_pcode,
        "switch_zext_phi_idx",
        &opts,
        Some(&binary),
        None,
    );
    assert!(
        phi_flat
            .blocks
            .iter()
            .any(|b| matches!(b.term, FlatTerm::Switch { .. })),
        "multi-piece zero-extended Phi index must recover FlatTerm::Switch: {:?}",
        phi_flat.blocks
    );
}

#[test]
fn split_entry_suppressed_register_input_binds_enclosing_sla_register() {
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let binary = LoadedBinaryBuilder::new("ep-split".to_string(), DataBuffer::Heap(vec![0xc3; 16]))
        .format("ELF")
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .image_base(0x1000)
        .entry_point(0x1000)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x1000,
            virtual_size: 16,
            file_offset: 0,
            file_size: 16,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("entry binary must build");

    let edi = reg_vn(&opts, "edi", 4);
    let rdi = reg_vn(&opts, "rdi", 8);
    let eax = reg_vn(&opts, "eax", 4);
    let rax = reg_vn(&opts, "rax", 8);
    let zext_edi = uniq(0x10, 8);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(0x1000, PcodeOpcode::Copy, Some(eax), vec![edi]),
            op(
                0x1004,
                PcodeOpcode::IntZExt,
                Some(zext_edi.clone()),
                vec![reg_vn(&opts, "eax", 4)],
            ),
            op(0x1008, PcodeOpcode::IntAdd, Some(rax), vec![rdi, zext_edi]),
            op(0x100c, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_with_binary_and_validate(&pcode, "entry_split", &opts, Some(&binary), None);
    assert!(flat.abi.suppress_entry_register_params);
    assert!(flat.param_ids.is_empty());
    let rdi_binding = flat
        .bindings
        .iter()
        .find(|b| b.name == "rdi")
        .expect("enclosing 8B SLA register `rdi` must be declared");
    assert_eq!(
        rdi_binding.register_origin,
        Some((reg_vn(&opts, "rdi", 8).offset, 8))
    );
    assert!(
        !flat.bindings.iter().any(|b| b.name.starts_with("v_")),
        "no split anonymous `v_N` input binding may remain: {:?}",
        flat.bindings
    );
    let dbg = format!("{:?}", flat.blocks[0]);
    assert!(
        dbg.contains("Var(\"rdi\")"),
        "8B read of split `rdi` must read `rdi` directly: {dbg}"
    );

    // PPC64 big-endian: `hw_name_at` falls back to `"r3"` for both 4B halves of
    // `(r3.offset, 8)`. Exact `sla_register_map` lookup must still recover one
    // enclosing 8B `"r3"` binding without colliding into an anonymous `v_N`.
    let be_opts = abi_options(CallingConvention::PowerPc64, "ELF", true, true);
    let be_bin = LoadedBinaryBuilder::new("ep-ppc64".to_string(), DataBuffer::Heap(vec![0; 16]))
        .format("ELF")
        .arch_spec("PowerPC:BE:64:default")
        .is_64bit(true)
        .image_base(0x1000)
        .entry_point(0x1000)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x1000,
            virtual_size: 16,
            file_offset: 0,
            file_size: 16,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("ppc64 entry binary must build");
    let r3 = reg_vn(&be_opts, "r3", 8);
    let r3_lo = Varnode {
        space_id: r3.space_id,
        offset: r3.offset + 4,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let be_zext = uniq(0x20, 8);
    let be_pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::IntZExt,
                Some(be_zext.clone()),
                vec![r3_lo],
            ),
            op(
                0x1004,
                PcodeOpcode::IntAdd,
                Some(r3.clone()),
                vec![r3.clone(), be_zext],
            ),
            op(0x1008, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let be_flat = build_with_binary_and_validate(
        &be_pcode,
        "entry_split_ppc64",
        &be_opts,
        Some(&be_bin),
        None,
    );
    let r3_binding = be_flat
        .bindings
        .iter()
        .find(|b| b.name == "r3")
        .expect("enclosing 8B SLA register `r3` must be declared");
    assert_eq!(r3_binding.register_origin, Some((r3.offset, 8)));
    assert!(
        !be_flat.bindings.iter().any(|b| b.name.starts_with("v_")),
        "no split anonymous `v_N` input binding may remain on PPC64BE: {:?}",
        be_flat.bindings
    );
    let be_dbg = format!("{:?}", be_flat.blocks[0]);
    assert!(
        be_dbg.contains("Var(\"r3\")"),
        "8B read of split PPC64BE `r3` must read `r3` directly: {be_dbg}"
    );
}

#[test]
fn suppressed_entry_tail_call_keeps_pass_through_param_slot() {
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let binary = LoadedBinaryBuilder::new("ep-tail".to_string(), DataBuffer::Heap(vec![0xc3; 16]))
        .format("ELF")
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .image_base(0x1000)
        .entry_point(0x1000)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x1000,
            virtual_size: 16,
            file_offset: 0,
            file_size: 16,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("entry binary must build");

    let rsi = reg_vn(&opts, "rsi", 8);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::Copy,
                Some(rsi),
                vec![Varnode::constant(100, 8)],
            ),
            op(
                0x1008,
                PcodeOpcode::Branch,
                None,
                vec![ram_target(0x1020, 8)],
            ),
        ],
    )]);
    let mut ctx = PreviewTypeContext::default();
    ctx.call_targets.insert(0x1020, "add2".to_string());
    ctx.call_prototype_summaries.insert(
        "add2".to_string(),
        fission_midend_core::ir::NirCallPrototypeSummary {
            locked_exact_arity: Some(2),
            ..Default::default()
        },
    );
    let flat =
        build_with_binary_and_validate(&pcode, "entry_tail", &opts, Some(&binary), Some(&ctx));
    assert!(flat.abi.suppress_entry_register_params);
    assert_eq!(
        flat.param_ids.len(),
        1,
        "pass-through tail-call slot 0 must keep param_1 even when entry params are suppressed: {:?}",
        flat.bindings
    );
    assert_eq!(
        flat.bindings[flat.param_ids[0].0 as usize].origin,
        Some(NirBindingOrigin::ParamIndex(0))
    );
    let dbg = format!("{:?}", flat.blocks[0].term);
    assert!(
        dbg.contains("add2") && dbg.contains("param_1") && dbg.contains("100"),
        "tail call must pass param_1 and 100: {dbg}"
    );
}

#[test]
fn fold_handles_two_use_sub_with_casted_zero_and_guarded_cross_block_bool() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let namer = RegisterNamer::from_options(&opts);
    let control = ControlRegs::from_options(&opts, 0);
    let pcode = make_func(vec![(
        0x1000,
        vec![op(0x1000, PcodeOpcode::Return, None, vec![])],
    )]);
    let ssa = fission_midend_core::ir::NirScalarSsa::default();
    let mut tables = V2Tables::build(
        &pcode,
        &ssa,
        &std::collections::BTreeMap::new(),
        &LiveSlice::default(),
        &opts,
        None,
        &namer,
        &control,
        0,
        false,
    );
    let u32_ty = uint_type(4);
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let a = tables.alloc_temp(4, u32_ty.clone());
    let b = tables.alloc_temp(4, u32_ty.clone());
    let sub_t = tables.alloc_temp(4, u32_ty.clone());
    let zf_t = tables.alloc_temp(1, NirType::Bool);
    let sf_t = tables.alloc_temp(1, NirType::Bool);
    let cb_ok = tables.alloc_temp(1, NirType::Bool);
    let cb_blocked = tables.alloc_temp(1, NirType::Bool);
    let dep_ok = tables.alloc_temp(4, u32_ty.clone());
    let dep_blocked = tables.alloc_temp(4, u32_ty.clone());

    let a_name = tables.binding_name(a).to_string();
    let b_name = tables.binding_name(b).to_string();
    let sub_name = tables.binding_name(sub_t).to_string();
    let zf_name = tables.binding_name(zf_t).to_string();
    let sf_name = tables.binding_name(sf_t).to_string();
    let cb_ok_name = tables.binding_name(cb_ok).to_string();
    let cb_blocked_name = tables.binding_name(cb_blocked).to_string();
    let dep_ok_name = tables.binding_name(dep_ok).to_string();
    let dep_blocked_name = tables.binding_name(dep_blocked).to_string();

    let mut blocks = vec![
        FlatBlock {
            id: BlockId(0),
            target_key: 0x1000,
            start_address: 0x1000,
            stmts: vec![
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(dep_ok_name.clone()),
                    rhs: PreHirExpr::Const(1, u32_ty.clone()),
                    origin: StmtOrigin::NONE,
                },
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(dep_blocked_name.clone()),
                    rhs: PreHirExpr::Const(1, u32_ty.clone()),
                    origin: StmtOrigin::NONE,
                },
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(sub_name.clone()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Sub,
                        lhs: Box::new(PreHirExpr::Cast {
                            ty: u32_ty.clone(),
                            expr: Box::new(PreHirExpr::Var(a_name)),
                        }),
                        rhs: Box::new(PreHirExpr::Cast {
                            ty: u32_ty.clone(),
                            expr: Box::new(PreHirExpr::Var(b_name)),
                        }),
                        ty: u32_ty.clone(),
                    },
                    origin: StmtOrigin::NONE,
                },
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(zf_name.clone()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Eq,
                        lhs: Box::new(PreHirExpr::Cast {
                            ty: u32_ty.clone(),
                            expr: Box::new(PreHirExpr::Var(sub_name.clone())),
                        }),
                        rhs: Box::new(PreHirExpr::Const(0, u32_ty.clone())),
                        ty: NirType::Bool,
                    },
                    origin: StmtOrigin::NONE,
                },
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(sf_name.clone()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::SLt,
                        lhs: Box::new(PreHirExpr::Cast {
                            ty: i32_ty.clone(),
                            expr: Box::new(PreHirExpr::Var(sub_name.clone())),
                        }),
                        rhs: Box::new(PreHirExpr::Cast {
                            ty: i32_ty,
                            expr: Box::new(PreHirExpr::Const(0, u32_ty.clone())),
                        }),
                        ty: NirType::Bool,
                    },
                    origin: StmtOrigin::NONE,
                },
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(cb_ok_name.clone()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Eq,
                        lhs: Box::new(PreHirExpr::Var(dep_ok_name)),
                        rhs: Box::new(PreHirExpr::Const(1, u32_ty.clone())),
                        ty: NirType::Bool,
                    },
                    origin: StmtOrigin::NONE,
                },
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(cb_blocked_name.clone()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Eq,
                        lhs: Box::new(PreHirExpr::Var(dep_blocked_name.clone())),
                        rhs: Box::new(PreHirExpr::Const(2, u32_ty.clone())),
                        ty: NirType::Bool,
                    },
                    origin: StmtOrigin::NONE,
                },
            ],
            term: FlatTerm::Branch {
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::LogicalOr,
                    lhs: Box::new(PreHirExpr::Var(zf_name)),
                    rhs: Box::new(PreHirExpr::Var(sf_name)),
                    ty: NirType::Bool,
                },
                origin: StmtOrigin::NONE,
                then_target: BlockId(1),
                else_target: BlockId(2),
            },
            only_computes: true,
            is_synthetic_edge_block: false,
        },
        FlatBlock {
            id: BlockId(1),
            target_key: 0x1010,
            start_address: 0x1010,
            stmts: vec![],
            term: FlatTerm::Return {
                value: Some(PreHirExpr::Var(cb_ok_name.clone())),
                origin: StmtOrigin::NONE,
            },
            only_computes: true,
            is_synthetic_edge_block: false,
        },
        FlatBlock {
            id: BlockId(2),
            target_key: 0x1020,
            start_address: 0x1020,
            stmts: vec![PreHirStmt::Assign {
                lhs: PreHirLValue::Var(dep_blocked_name),
                rhs: PreHirExpr::Const(9, u32_ty),
                origin: StmtOrigin::NONE,
            }],
            term: FlatTerm::Return {
                value: Some(PreHirExpr::Var(cb_blocked_name.clone())),
                origin: StmtOrigin::NONE,
            },
            only_computes: true,
            is_synthetic_edge_block: false,
        },
    ];

    fold::fold_single_use_temps(&mut tables, &mut blocks, &MlilPreviewOptions::default());

    let b0_dbg = format!("{:?}", blocks[0].stmts);
    let b0_term = format!("{:?}", blocks[0].term);
    assert!(
        !b0_dbg.contains(&sub_name) && b0_term.contains("Sub"),
        "2-use Sub with casted zero must fold into branch condition: stmts={b0_dbg} term={b0_term}"
    );
    let b1_term = format!("{:?}", blocks[1].term);
    assert!(
        !b1_term.contains(&cb_ok_name),
        "single-use dominating Bool temp with immutable dep must fold across block: {b1_term}"
    );
    let b2_term = format!("{:?}", blocks[2].term);
    assert!(
        b2_term.contains(&cb_blocked_name),
        "Bool temp whose dep is reassigned on intervening path must not fold: {b2_term}"
    );
}

#[test]
fn multiword_32bit_stack_param_allocates_one_wide_slot_and_advances_index() {
    let opts = abi_options(CallingConvention::X86_32, "ELF", false, false);
    let esp = reg_vn(&opts, "esp", 4);
    let eax = reg_vn(&opts, "eax", 4);
    let ram = Varnode::constant(RAM as i64, 4);
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::IntAdd,
                Some(uniq(0x10, 4)),
                vec![esp.clone(), Varnode::constant(4, 4)],
            ),
            op(
                0x1004,
                PcodeOpcode::Load,
                Some(uniq(0x20, 8)),
                vec![ram.clone(), uniq(0x10, 4)],
            ),
            op(
                0x1008,
                PcodeOpcode::IntAdd,
                Some(uniq(0x30, 4)),
                vec![esp, Varnode::constant(12, 4)],
            ),
            op(
                0x100c,
                PcodeOpcode::Load,
                Some(uniq(0x40, 4)),
                vec![ram, uniq(0x30, 4)],
            ),
            op(
                0x1010,
                PcodeOpcode::FloatTrunc,
                Some(uniq(0x50, 4)),
                vec![uniq(0x20, 8)],
            ),
            op(
                0x1014,
                PcodeOpcode::IntAdd,
                Some(eax),
                vec![uniq(0x50, 4), uniq(0x40, 4)],
            ),
            op(0x1018, PcodeOpcode::Return, None, vec![]),
        ],
    )]);

    let flat = build_and_validate(&pcode, "mw_stack", &opts, None);
    let params: Vec<_> = flat
        .param_ids
        .iter()
        .map(|id| &flat.bindings[id.0 as usize])
        .collect();
    assert_eq!(params.len(), 2, "expected 2 stack params: {params:?}");
    assert_eq!(params[0].origin, Some(NirBindingOrigin::ParamIndex(0)));
    assert_eq!(params[0].ty, NirType::Float { bits: 64 });
    assert_eq!(params[1].origin, Some(NirBindingOrigin::ParamIndex(1)));
    assert!(
        matches!(
            flat.storages[params[1].storage.0 as usize].storage,
            FlatStorage::Stack {
                offset: 12,
                size: 4,
                ..
            }
        ),
        "unexpected storage for second param: {:?}",
        flat.storages[params[1].storage.0 as usize].storage
    );
}

#[test]
fn split_independent_float_entry_pieces_coalesce_without_shift_inits() {
    let opts = abi_options(CallingConvention::AArch64, "ELF", true, false);
    assert!(!opts.cspec_float_shares_int_slots);
    let d0 = reg_vn(&opts, "d0", 8);
    let d0_lo = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: d0.offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let d1 = reg_vn(&opts, "d1", 8);
    let flag = reg_vn(&opts, "zr", 1);
    // Partition d0 into two 4-byte entry `Input` pieces via a partial write on
    // an alternate branch so `FloatAdd` reads `d0` as a contiguous 2-piece span.
    let pcode = make_func(vec![
        (
            0x1000,
            vec![op(
                0x1000,
                PcodeOpcode::CBranch,
                None,
                vec![ram_target(0x1010, 8), flag],
            )],
        ),
        (
            0x1004,
            vec![
                op(
                    0x1004,
                    PcodeOpcode::FloatAdd,
                    Some(d0.clone()),
                    vec![d0.clone(), d1],
                ),
                op(0x1008, PcodeOpcode::Return, None, vec![]),
            ],
        ),
        (
            0x1010,
            vec![
                op(
                    0x1010,
                    PcodeOpcode::Copy,
                    Some(d0_lo),
                    vec![Varnode::constant(0, 4)],
                ),
                op(0x1014, PcodeOpcode::Return, None, vec![]),
            ],
        ),
    ]);

    let flat = build_and_validate(&pcode, "split_d0", &opts, None);
    let entry_floats: Vec<_> = flat
        .bindings
        .iter()
        .filter(|b| {
            matches!(
                b.origin,
                Some(NirBindingOrigin::EntryFloatRegister {
                    position: 0,
                    bits: 64
                })
            )
        })
        .collect();
    assert_eq!(
        entry_floats.len(),
        1,
        "split d0 entry pieces must coalesce into one 64-bit EntryFloatRegister: {:?}",
        flat.bindings
    );
    assert_eq!(entry_floats[0].ty, NirType::Float { bits: 64 });
    let entry_dbg = format!("{:?}", flat.blocks[0].stmts);
    assert!(
        !entry_dbg.contains("Shr"),
        "coalesced float entry param must not emit shift-extract init: {entry_dbg}"
    );
}

#[test]
fn select_call_return_slots_trims_float_lane_and_respects_live_primary() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let namer = RegisterNamer::from_options(&opts);
    let rax = reg_vn(&opts, "rax", 8);
    let xmm0 = reg_vn(&opts, "xmm0", 16);
    let xmm0_lo = Varnode {
        size: 4,
        ..xmm0.clone()
    };
    let xmm0_hi = Varnode {
        offset: xmm0.offset + 4,
        size: 4,
        ..xmm0.clone()
    };
    let xmm1_lo = Varnode {
        size: 4,
        ..reg_vn(&opts, "xmm1", 16)
    };
    let xmm2_lo = Varnode {
        size: 4,
        ..reg_vn(&opts, "xmm2", 16)
    };
    let rdx = reg_vn(&opts, "rdx", 8);

    // Positive: rax unused, xmm0[0..4] consumed by FloatMult, xmm0[4..8] only copied/unused -> trim to 4B float.
    let float_pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::Call,
                None,
                vec![call_target(0x2000, 8)],
            ),
            op(
                0x1005,
                PcodeOpcode::FloatMult,
                Some(xmm0_lo.clone()),
                vec![xmm0_lo.clone(), xmm1_lo.clone()],
            ),
            op(
                0x100a,
                PcodeOpcode::Copy,
                Some(xmm2_lo.clone()),
                vec![xmm0_hi.clone()],
            ),
            op(0x100f, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let split_f = cfg_split::split_and_normalize_cfg(&float_pcode, &opts, None, None);
    let (ssa_f, _) = fission_midend_ssa::scalar_ssa::build_scalar_ssa_with_config(
        &split_f.pcode,
        &split_f.successors,
        &split_f.predecessors,
        &opts,
        None,
        &fission_midend_ssa::scalar_ssa::SsaBuildConfig::with_call_effects(),
    );
    let sel_f = calls::select_call_return_slots(&split_f.pcode, &ssa_f, &opts, &namer);
    let call_site = SsaOpSite { block: 0, op: 0 };
    let chosen_f = sel_f
        .get(&call_site)
        .expect("float call return must be selected");
    assert_eq!(
        chosen_f.len(),
        1,
        "must trim to 4B float lane: {chosen_f:?}"
    );
    let chosen_val = ssa_f.value(chosen_f[0].value).unwrap();
    assert_eq!(chosen_val.storage.offset, xmm0.offset);
    assert_eq!(chosen_val.storage.size, 4);

    // Negative control: when primary integer return (rax) IS consumed, keep primary slot 0.
    let int_pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::Call,
                None,
                vec![call_target(0x2000, 8)],
            ),
            op(
                0x1005,
                PcodeOpcode::IntAdd,
                Some(rdx),
                vec![rax.clone(), Varnode::constant(1, 8)],
            ),
            op(
                0x1009,
                PcodeOpcode::FloatMult,
                Some(xmm0_lo.clone()),
                vec![xmm0_lo, xmm1_lo],
            ),
            op(0x100e, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let split_i = cfg_split::split_and_normalize_cfg(&int_pcode, &opts, None, None);
    let (ssa_i, _) = fission_midend_ssa::scalar_ssa::build_scalar_ssa_with_config(
        &split_i.pcode,
        &split_i.successors,
        &split_i.predecessors,
        &opts,
        None,
        &fission_midend_ssa::scalar_ssa::SsaBuildConfig::with_call_effects(),
    );
    let sel_i = calls::select_call_return_slots(&split_i.pcode, &ssa_i, &opts, &namer);
    let chosen_i = sel_i.get(&call_site).expect("int call return selected");
    assert_eq!(
        ssa_i.value(chosen_i[0].value).unwrap().storage.offset,
        rax.offset,
        "live primary rax return must beat float slot: {chosen_i:?}"
    );
}

#[test]
fn cfg_split_resolves_external_cbranch_only_to_existing_tail_branch() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let flag = reg_vn(&opts, "zf", 1);
    let rax = reg_vn(&opts, "rax", 8);

    // Positive: CBranch resolves to an existing external Branch sub-block for 0x9000.
    let with_tail = make_func(vec![
        (
            0x1000,
            vec![op(
                0x1000,
                PcodeOpcode::CBranch,
                None,
                vec![ram_target(0x9000, 8), flag.clone()],
            )],
        ),
        (
            0x1004,
            vec![op(
                0x1004,
                PcodeOpcode::Copy,
                Some(rax),
                vec![Varnode::constant(1, 8)],
            )],
        ),
        (
            0x1008,
            vec![op(
                0x1008,
                PcodeOpcode::Branch,
                None,
                vec![ram_target(0x9000, 8)],
            )],
        ),
    ]);
    let split_ok = cfg_split::split_and_normalize_cfg(&with_tail, &opts, None, None);
    let taken = match split_ok.term_targets[0] {
        SplitTermTarget::Branch { taken, .. } => taken,
        ref other => panic!("expected Branch to existing tail target, got {other:?}"),
    };
    assert_eq!(
        split_ok.term_targets[taken],
        SplitTermTarget::TailBranch { addr: 0x9000 }
    );

    // Negative control: without an explicit external Branch(0x9000), do not fabricate one.
    let without_tail = make_func(vec![
        (
            0x1000,
            vec![op(
                0x1000,
                PcodeOpcode::CBranch,
                None,
                vec![ram_target(0x9000, 8), flag],
            )],
        ),
        (0x1004, vec![op(0x1004, PcodeOpcode::Return, None, vec![])]),
    ]);
    let split_no_tail = cfg_split::split_and_normalize_cfg(&without_tail, &opts, None, None);
    assert!(
        split_no_tail
            .term_targets
            .iter()
            .all(|t| !matches!(t, SplitTermTarget::TailBranch { addr: 0x9000 })),
        "must not synthesize TailBranch without an existing lifted external Branch: {:?}",
        split_no_tail.term_targets
    );
    assert!(matches!(
        split_no_tail.term_targets[0],
        SplitTermTarget::Fallthrough(Some(_))
    ));
}

#[test]
fn thread_redundant_branch_jumps_threads_acyclic_only_and_guards_loops_and_stmts() {
    let empty_block = |id: u32, term: FlatTerm| FlatBlock {
        id: BlockId(id),
        target_key: 0x1000 + u64::from(id) * 0x10,
        start_address: 0x1000 + u64::from(id) * 0x10,
        stmts: vec![],
        term,
        only_computes: true,
        is_synthetic_edge_block: false,
    };
    let cond = PreHirExpr::Var("c".to_string());

    // Positive: acyclic empty join block `1` whose condition matches block `0`'s edge.
    let mut acyclic = vec![
        empty_block(
            0,
            FlatTerm::Branch {
                cond: cond.clone(),
                origin: StmtOrigin::NONE,
                then_target: BlockId(1),
                else_target: BlockId(3),
            },
        ),
        empty_block(
            1,
            FlatTerm::Branch {
                cond: cond.clone(),
                origin: StmtOrigin::NONE,
                then_target: BlockId(2),
                else_target: BlockId(3),
            },
        ),
        empty_block(
            2,
            FlatTerm::Return {
                value: Some(PreHirExpr::Const(1, uint_type(4))),
                origin: StmtOrigin::NONE,
            },
        ),
        empty_block(
            3,
            FlatTerm::Return {
                value: Some(PreHirExpr::Const(0, uint_type(4))),
                origin: StmtOrigin::NONE,
            },
        ),
    ];
    assert!(edge_copies::thread_redundant_branch_jumps(
        &mut acyclic,
        &[]
    ));
    assert!(matches!(
        acyclic[0].term,
        FlatTerm::Branch {
            then_target: BlockId(2),
            else_target: BlockId(3),
            ..
        }
    ));

    // Negative control 1: target block `1` has statements -> must not thread past it.
    let mut with_stmt = acyclic.clone();
    with_stmt[0].term = FlatTerm::Branch {
        cond: cond.clone(),
        origin: StmtOrigin::NONE,
        then_target: BlockId(1),
        else_target: BlockId(3),
    };
    with_stmt[1].stmts.push(PreHirStmt::Assign {
        lhs: PreHirLValue::Var("x".to_string()),
        rhs: PreHirExpr::Const(7, uint_type(4)),
        origin: StmtOrigin::NONE,
    });
    assert!(!edge_copies::thread_redundant_branch_jumps(
        &mut with_stmt,
        &[]
    ));
    assert!(matches!(
        with_stmt[0].term,
        FlatTerm::Branch {
            then_target: BlockId(1),
            ..
        }
    ));

    // Negative control 2: target block `1` lies on a cycle (`1 -> 2 -> 1`) -> must not bypass loop header.
    let mut cyclic = vec![
        empty_block(
            0,
            FlatTerm::Branch {
                cond: cond.clone(),
                origin: StmtOrigin::NONE,
                then_target: BlockId(1),
                else_target: BlockId(3),
            },
        ),
        empty_block(
            1,
            FlatTerm::Branch {
                cond,
                origin: StmtOrigin::NONE,
                then_target: BlockId(2),
                else_target: BlockId(3),
            },
        ),
        empty_block(2, FlatTerm::Jump { target: BlockId(1) }),
        empty_block(
            3,
            FlatTerm::Return {
                value: Some(PreHirExpr::Const(0, uint_type(4))),
                origin: StmtOrigin::NONE,
            },
        ),
    ];
    assert!(!edge_copies::thread_redundant_branch_jumps(
        &mut cyclic,
        &[]
    ));
    assert!(matches!(
        cyclic[0].term,
        FlatTerm::Branch {
            then_target: BlockId(1),
            ..
        }
    ));
}

#[test]
fn cfg_split_evaluates_indirect_ownership_on_unpruned_cfg_and_positional_switch_fallback() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rax = reg_vn(&opts, "rax", 8);
    let mk_branch_ind = |id: u32, addr: u64, succs: Vec<u32>| PcodeBasicBlock {
        index: id,
        start_address: addr,
        successors: succs,
        ops: vec![op(addr, PcodeOpcode::BranchInd, None, vec![rax.clone()])],
    };

    // Negative control: unreachable block 3 overlaps block 0's indirect successors -> not owned.
    let overlapping = PcodeFunction {
        blocks: vec![
            mk_branch_ind(0, 0x1000, vec![1, 2]),
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1010,
                successors: vec![],
                ops: vec![op(0x1010, PcodeOpcode::Return, None, vec![])],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x1020,
                successors: vec![],
                ops: vec![op(0x1020, PcodeOpcode::Return, None, vec![])],
            },
            mk_branch_ind(3, 0x1030, vec![1, 2]),
        ],
    };
    let split_overlap = cfg_split::split_and_normalize_cfg(&overlapping, &opts, None, None);
    assert!(
        !split_overlap.indirect_dispatch_owns_successors[0],
        "unpruned overlapping indirect branch must disable sole-owner claim"
    );
    // Unresolved multi-target indirect branch must fall back to a positional Switch.
    let flat = build_and_validate(&overlapping, "fallback_sw", &opts, None);
    assert!(
        matches!(&flat.blocks[0].term, FlatTerm::Switch { cases, default: None, .. } if cases.len() == 2 && cases[0].values == vec![0] && cases[1].values == vec![1]),
        "expected positional fallback switch, got {:?}",
        flat.blocks[0].term
    );

    // Positive: disjoint indirect branch targets own their successors.
    let disjoint = PcodeFunction {
        blocks: vec![
            mk_branch_ind(0, 0x1000, vec![1, 2]),
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1010,
                successors: vec![],
                ops: vec![op(0x1010, PcodeOpcode::Return, None, vec![])],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x1020,
                successors: vec![],
                ops: vec![op(0x1020, PcodeOpcode::Return, None, vec![])],
            },
            mk_branch_ind(3, 0x1030, vec![4]),
            PcodeBasicBlock {
                index: 4,
                start_address: 0x1040,
                successors: vec![],
                ops: vec![op(0x1040, PcodeOpcode::Return, None, vec![])],
            },
        ],
    };
    let split_disjoint = cfg_split::split_and_normalize_cfg(&disjoint, &opts, None, None);
    assert!(
        split_disjoint.indirect_dispatch_owns_successors[0],
        "disjoint indirect branch targets must own their successors"
    );
}

#[test]
fn nan_boxed_float_entry_and_return_preserve_float_type_without_int_cast() {
    let mut opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    // Synthetic 64-bit float register with no 4-byte SLA alias (mirrors NaN-boxing ISAs).
    let fa0_off = 0x2000u64;
    opts.sla_register_map
        .get_or_insert_with(Default::default)
        .retain(|&(off, _), _| off != fa0_off);
    opts.sla_register_map
        .as_mut()
        .unwrap()
        .insert((fa0_off, 8), "fa0".to_string());
    opts.cspec_float_return_offset = Some(fa0_off);
    opts.cspec_float_param_offsets = Some(vec![fa0_off]);
    opts.cspec_float_shares_int_slots = false;

    let fa0_lo = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: fa0_off,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let fa0_hi = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: fa0_off + 4,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let cval = |v: u64, size: u32| Varnode {
        space_id: 0,
        offset: v,
        size,
        is_constant: true,
        constant_val: v as i64,
    };
    let tmp4 = uniq(0x100, 4);
    let tmp4_sub = uniq(0x104, 4);

    // Positive: 4B float read from 8B-only `fa0`, SubPiece(0) stays float, NaN-box 0xffffffff trimmed.
    let nan_boxed = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::FloatAdd,
                Some(tmp4.clone()),
                vec![fa0_lo.clone(), fa0_lo.clone()],
            ),
            op(
                0x1004,
                PcodeOpcode::SubPiece,
                Some(tmp4_sub.clone()),
                vec![tmp4.clone(), cval(0, 4)],
            ),
            op(
                0x1008,
                PcodeOpcode::Copy,
                Some(fa0_lo.clone()),
                vec![tmp4_sub],
            ),
            op(
                0x100c,
                PcodeOpcode::Copy,
                Some(fa0_hi.clone()),
                vec![cval(0xffff_ffff, 4)],
            ),
            op(0x1010, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&nan_boxed, "nan_boxed_fadd", &opts, None);
    let float_names: BTreeSet<&str> = flat
        .bindings
        .iter()
        .filter(|b| matches!(b.ty, NirType::Float { .. }))
        .map(|b| b.name.as_str())
        .collect();
    let has_int_cast_to_float = flat.blocks.iter().flat_map(|b| b.stmts.iter()).any(|s| {
        matches!(
            s,
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(lhs_name),
                rhs: PreHirExpr::Cast { ty: NirType::Int { .. }, .. },
                ..
            } if float_names.contains(lhs_name.as_str())
        )
    });
    assert!(
        !has_int_cast_to_float,
        "float entry binding must not receive an integer cast init: {:?}",
        flat.blocks
    );
    assert_eq!(
        flat.return_type,
        NirType::Float { bits: 32 },
        "NaN-boxed 0xffffffff upper half must trim to f32 return: {:?} {:?}",
        flat.return_type,
        flat.blocks[0].term
    );
    let ret_dbg = format!("{:?}", flat.blocks[0].term);
    assert!(
        !ret_dbg.contains("4294967295") && !ret_dbg.contains("Shl"),
        "trimmed NaN-boxed float return must not reassemble upper bits: {ret_dbg}"
    );
    let subpiece_cast_dbg = format!("{:?}", flat.blocks[0].stmts);
    assert!(
        !subpiece_cast_dbg.contains("Cast { ty: Int"),
        "SubPiece(0) on matching-width float must preserve float without int cast: {subpiece_cast_dbg}"
    );

    // Negative control: non-all-ones upper half (0x3ff00000) must NOT be trimmed.
    let real_wide = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::FloatAdd,
                Some(tmp4.clone()),
                vec![fa0_lo.clone(), fa0_lo.clone()],
            ),
            op(0x1004, PcodeOpcode::Copy, Some(fa0_lo), vec![tmp4]),
            op(
                0x1008,
                PcodeOpcode::Copy,
                Some(fa0_hi),
                vec![cval(0x3ff0_0000, 4)],
            ),
            op(0x100c, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat_wide = build_and_validate(&real_wide, "wide_float_bits", &opts, None);
    assert_ne!(
        flat_wide.return_type,
        NirType::Float { bits: 32 },
        "non-all-ones upper 32 bits must never be trimmed as NaN-boxing: {:?}",
        flat_wide.blocks[0].term
    );
}

#[test]
fn pure_value_userop_folds_while_ordered_userop_does_not() {
    let cval = |v: u64, size: u32| Varnode {
        space_id: 0,
        offset: v,
        size,
        is_constant: true,
        constant_val: v as i64,
    };
    let make_case = |class: crate::UseropClass, name: &str| {
        let mut opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
        opts.userops.insert(7, name.to_string());
        opts.userop_classes.insert(7, class);
        let rdi = reg_vn(&opts, "RDI", 8);
        let rsi = reg_vn(&opts, "RSI", 8);
        let tmp = uniq(0x200, 8);
        let pcode = make_func(vec![(
            0x1000,
            vec![
                op(
                    0x1000,
                    PcodeOpcode::ValueUserOp,
                    Some(tmp.clone()),
                    vec![cval(7, 4), rsi],
                ),
                op(
                    0x1004,
                    PcodeOpcode::Store,
                    None,
                    vec![cval(RAM, 8), rdi, tmp],
                ),
                op(0x1008, PcodeOpcode::Return, None, vec![]),
            ],
        )]);
        build_and_validate(&pcode, "userop_fold", &opts, None)
    };

    let pure_flat = make_case(crate::UseropClass::Value, "SYNTH_pure_vec");
    assert_eq!(
        pure_flat.blocks[0].stmts.len(),
        1,
        "pure UseropClass::Value call must fold into single-use store: {:?}",
        pure_flat.blocks[0].stmts
    );
    assert!(
        matches!(
            &pure_flat.blocks[0].stmts[0],
            PreHirStmt::Assign {
                lhs: PreHirLValue::Deref { .. },
                rhs,
                ..
            } if matches!(
                match rhs {
                    PreHirExpr::Cast { expr, .. } => expr.as_ref(),
                    other => other,
                },
                PreHirExpr::Call { target, .. } if target == "SYNTH_pure_vec"
            )
        ),
        "folded store rhs must be the pure userop call: {:?}",
        pure_flat.blocks[0].stmts[0]
    );

    // Negative control: UseropClass::Ordered must remain a separate barrier statement.
    let ordered_flat = make_case(crate::UseropClass::Ordered, "SYNTH_ordered_vec");
    assert_eq!(
        ordered_flat.blocks[0].stmts.len(),
        2,
        "UseropClass::Ordered call must not fold across statements: {:?}",
        ordered_flat.blocks[0].stmts
    );
}

#[test]
fn load_and_store_do_not_wrap_pointer_in_redundant_ptr_cast() {
    let opts = abi_options(CallingConvention::SystemVAmd64, "ELF", true, false);
    let rdi = reg_vn(&opts, "RDI", 8);
    let rsi = reg_vn(&opts, "RSI", 8);
    let tmp = uniq(0x300, 4);
    let cval = |v: u64, size: u32| Varnode {
        space_id: 0,
        offset: v,
        size,
        is_constant: true,
        constant_val: v as i64,
    };
    let pcode = make_func(vec![(
        0x1000,
        vec![
            op(
                0x1000,
                PcodeOpcode::Load,
                Some(tmp.clone()),
                vec![cval(RAM, 8), rsi],
            ),
            op(
                0x1004,
                PcodeOpcode::Store,
                None,
                vec![cval(RAM, 8), rdi, tmp],
            ),
            op(0x1008, PcodeOpcode::Return, None, vec![]),
        ],
    )]);
    let flat = build_and_validate(&pcode, "no_ptr_cast", &opts, None);
    assert_eq!(flat.blocks[0].stmts.len(), 1, "{:?}", flat.blocks[0].stmts);
    match &flat.blocks[0].stmts[0] {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Deref { ptr: store_ptr, .. },
            rhs,
            ..
        } => {
            let load = match rhs {
                PreHirExpr::Cast { expr, .. } => expr.as_ref(),
                other => other,
            };
            let PreHirExpr::Load { ptr: load_ptr, .. } = load else {
                panic!("expected Deref = Load (optionally cast), got {rhs:?}");
            };
            assert!(
                !matches!(
                    store_ptr.as_ref(),
                    PreHirExpr::Cast {
                        ty: NirType::Ptr(_),
                        ..
                    }
                ),
                "Deref ptr must not carry a redundant pointer cast: {store_ptr:?}"
            );
            assert!(
                !matches!(
                    load_ptr.as_ref(),
                    PreHirExpr::Cast {
                        ty: NirType::Ptr(_),
                        ..
                    }
                ),
                "Load ptr must not carry a redundant pointer cast: {load_ptr:?}"
            );
        }
        other => panic!("expected Deref = Load, got {other:?}"),
    }
}
