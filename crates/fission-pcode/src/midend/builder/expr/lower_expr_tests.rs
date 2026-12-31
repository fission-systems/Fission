use super::*;
use crate::midend::orchestrate::builder_names::render_mlil_preview;

fn varnode(offset: u64) -> Varnode {
    Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset,
        size: 8,
        is_constant: false,
        constant_val: 0,
    }
}

fn register(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn constant(value: i64) -> Varnode {
    Varnode::constant(value, 8)
}

fn constant_sized(value: i64, size: u32) -> Varnode {
    Varnode::constant(value, size)
}

fn op(seq_num: u32, opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num,
        opcode,
        address: 0x1000 + u64::from(seq_num),
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn block_at(start_address: u64, index: u32, ops: Vec<PcodeOp>) -> crate::pcode::PcodeBasicBlock {
    crate::pcode::PcodeBasicBlock {
        index,
        start_address,
        successors: Vec::new(),
        ops,
    }
}

fn pcode_function(blocks: Vec<crate::pcode::PcodeBasicBlock>) -> crate::pcode::PcodeFunction {
    crate::pcode::PcodeFunction { blocks }
}

fn test_options() -> MlilPreviewOptions {
    MlilPreviewOptions {
        pe_x64_only: true,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "PE".to_string(),
        image_base: 0x1400_0000,
        sections: vec![(0x1400_1000, 0x1400_2000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        global_names: Default::default(),
        global_sizes: Default::default(),
        relocation_names: Default::default(),
        calling_convention: crate::midend::support::CallingConvention::WindowsX64,
        ..Default::default()
    }
}

#[test]
fn narrow_immediate_in_pie_image_does_not_resolve_as_symbol_name() {
    let pcode = pcode_function(vec![block_at(0x1000, 0, vec![])]);
    let mut options = test_options();
    options.image_base = 0;
    options.pointer_size = 8;
    options.global_names.insert(0x1000, "_init".to_string());
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let narrow = Varnode::constant(0x1000, 4);
    assert_eq!(
        builder
            .lower_varnode(&narrow, &mut HashSet::default())
            .expect("lower narrow immediate"),
        PreHirExpr::Const(0x1000, type_from_size(4, false))
    );

    // Positive control: a pointer-sized constant still resolves.
    let wide = Varnode::constant(0x1000, 8);
    assert_eq!(
        builder
            .lower_varnode(&wide, &mut HashSet::default())
            .expect("lower wide constant"),
        PreHirExpr::AddressOfGlobal("_init".to_string())
    );
}

/// A wider varnode zero-extends a p-code constant, while the IR reads a
/// negative constant of a wide type as sign-extended: `vinsgr2vr.d` cleared the
/// whole register with a mask meant for one lane.
#[test]
fn a_wide_constant_with_bit_63_set_is_zero_extended() {
    let pcode = pcode_function(vec![block_at(0x1000, 0, Vec::new())]);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let mut lower = |value, size| {
        builder
            .lower_varnode(&constant_sized(value, size), &mut HashSet::default())
            .expect("a constant")
    };
    let u64_ty = NirType::Int {
        bits: 64,
        signed: false,
    };
    let u128_ty = NirType::Int {
        bits: 128,
        signed: false,
    };
    let extended = |ty: NirType| PreHirExpr::Cast {
        ty,
        expr: Box::new(PreHirExpr::Const(-1, u64_ty.clone())),
    };
    assert_eq!(lower(-1, 16), extended(u128_ty));
    assert_eq!(
        lower(-1, 32),
        extended(NirType::Aggregate {
            size: 32,
            fields: Vec::new(),
        })
    );
    assert!(matches!(lower(5, 16), PreHirExpr::Const(5, _)));
    assert_eq!(lower(-1, 8), PreHirExpr::Const(-1, u64_ty.clone()));
}

/// The same rule for the low half of a register that a wider constant was
/// copied into.
#[test]
fn a_wide_constant_register_lane_is_zero_extended() {
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![op(
            0,
            PcodeOpcode::Copy,
            Some(register(0x1000, 32)),
            vec![constant_sized(-1, 32)],
        )],
    )]);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let lane = builder
        .lower_covering_passthrough_register_lane(
            &register(0x1000, 16),
            LoweringSite {
                block_idx: 0,
                op_idx: 0,
            },
            &pcode.blocks[0].ops[0],
            &mut HashSet::default(),
        )
        .expect("lower the lane");
    assert_eq!(
        lane,
        Some(PreHirExpr::Cast {
            ty: NirType::Int {
                bits: 128,
                signed: false,
            },
            expr: Box::new(PreHirExpr::Const(
                -1,
                NirType::Int {
                    bits: 64,
                    signed: false,
                },
            )),
        })
    );
}

#[test]
fn scalar_ssa_read_keeps_the_exact_redefinition_identity() {
    let carrier = register(0x38, 8);
    let copy = varnode(0x9000);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(carrier.clone()),
                vec![constant(7)],
            ),
            op(1, PcodeOpcode::Copy, Some(copy), vec![carrier.clone()]),
            op(
                2,
                PcodeOpcode::Copy,
                Some(carrier.clone()),
                vec![constant(11)],
            ),
            op(3, PcodeOpcode::Return, None, vec![carrier.clone()]),
        ],
    )]);
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let first = LoweringSite {
        block_idx: 0,
        op_idx: 1,
    };
    let later = LoweringSite {
        block_idx: 0,
        op_idx: 3,
    };
    assert_ne!(
        builder.scalar_ssa_value_at_use(&carrier, first),
        builder.scalar_ssa_value_at_use(&carrier, later)
    );
    assert_eq!(
        builder.scalar_ssa_definition_at_use(&carrier, first),
        Some(LoweringSite {
            block_idx: 0,
            op_idx: 0
        })
    );
    assert_eq!(
        builder.scalar_ssa_definition_at_use(&carrier, later),
        Some(LoweringSite {
            block_idx: 0,
            op_idx: 2
        })
    );
}

#[test]
fn scalar_ssa_read_does_not_extrapolate_a_partial_storage_piece() {
    let wide = register(0x38, 8);
    let narrow = register(0x38, 4);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(wide.clone()), vec![constant(7)]),
            op(
                1,
                PcodeOpcode::Copy,
                Some(narrow),
                vec![constant_sized(11, 4)],
            ),
            op(2, PcodeOpcode::Return, None, vec![wide.clone()]),
        ],
    )]);
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);
    assert_eq!(
        builder.scalar_ssa_value_at_use(
            &wide,
            LoweringSite {
                block_idx: 0,
                op_idx: 2
            }
        ),
        None
    );
}

#[test]
fn wide_register_subpiece_projects_covering_passthrough_input_lane() {
    let mut source = varnode(0x9000);
    source.size = 8;
    let wide = register(0x1200, 16);
    let lane = register(0x10, 4);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(source.clone()),
                vec![constant_sized(0x5566_7788, 8)],
            ),
            op(1, PcodeOpcode::IntZExt, Some(wide.clone()), vec![source]),
            op(
                2,
                PcodeOpcode::SubPiece,
                Some(lane.clone()),
                vec![wide, constant_sized(0, 4)],
            ),
            op(3, PcodeOpcode::Return, None, vec![lane]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "wide_passthrough_lane", 0x1000, &test_options())
        .expect("render wide passthrough lane");

    assert!(
        code.contains("return 1432778632;"),
        "expected the low scalar lane, not an aggregate cast:\n{code}"
    );
    assert!(
        !code.contains("undefined16") && !code.contains("struct s16"),
        "unexpected aggregate:\n{code}"
    );
}

#[test]
fn wide_register_subpiece_projects_exact_partial_lane_definition() {
    let wide = register(0x1200, 16);
    let written_lane = register(0x1204, 4);
    let result = register(0x10, 4);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(written_lane),
                vec![constant_sized(7, 4)],
            ),
            op(
                1,
                PcodeOpcode::SubPiece,
                Some(result.clone()),
                vec![wide, constant_sized(4, 4)],
            ),
            op(2, PcodeOpcode::Return, None, vec![result]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "wide_partial_lane", 0x1000, &test_options())
        .expect("render exact partial lane");

    assert!(
        code.contains("return 7;"),
        "expected the exact prior lane definition:\n{code}"
    );
    assert!(
        !code.contains("undefined16") && !code.contains("struct s16"),
        "unexpected aggregate:\n{code}"
    );
}

#[test]
fn wide_integer_op_uses_scalar_surface_type() {
    let lhs = register(0x1200, 16);
    let rhs = register(0x1300, 16);
    let result = register(0x1400, 16);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::IntAnd, Some(result.clone()), vec![lhs, rhs]),
            op(1, PcodeOpcode::Return, None, vec![result]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "wide_integer_op", 0x1000, &test_options())
        .expect("render wide integer op");

    assert!(
        code.contains("typedef unsigned __int128 undefined16") && code.contains(" & "),
        "opaque 128-bit operands must have a scalar bit-vector representation:\n{code}"
    );
    assert!(
        !code.contains("typedef struct undefined16") && !code.contains("struct s16"),
        "opaque 128-bit storage was still declared as a struct:\n{code}"
    );
    assert!(
        !code
            .lines()
            .any(|line| line.contains("undefined16") && line.contains(" & ")),
        "aggregate value used as an integer operand:\n{code}"
    );
}

#[test]
fn wide_register_lane_add_does_not_use_aggregate_rhs() {
    let wide = register(0x1200, 16);
    let lane = register(0x1200, 4);
    let source = register(0x1300, 16);
    let result = register(0x1500, 4);
    let ram = |offset| Varnode {
        space_id: 3,
        offset,
        size: 16,
        is_constant: false,
        constant_val: 0,
    };
    let mut options = test_options();
    options
        .global_names
        .insert(0x1400_1000, "wide_source_a".to_string());
    options.global_sizes.insert(0x1400_1000, 16);
    options
        .global_names
        .insert(0x1400_1010, "wide_source_b".to_string());
    options.global_sizes.insert(0x1400_1010, 16);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(wide), vec![ram(0x1400_1000)]),
            op(1, PcodeOpcode::Copy, Some(source), vec![ram(0x1400_1010)]),
            op(
                2,
                PcodeOpcode::IntAdd,
                Some(result.clone()),
                vec![lane, register(0x1300, 4)],
            ),
            op(3, PcodeOpcode::Return, None, vec![result]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "wide_lane_add", 0x1000, &options)
        .expect("render wide lane add");

    assert!(
        code.lines().any(|line| {
            line.contains(" + ")
                && line.contains("(int)")
                && line.contains("wide_source_a")
                && line.contains("wide_source_b")
        }),
        "narrow integer aliases must be cast from the opaque 128-bit value at their use width:\n{code}"
    );
    assert!(
        !code.contains("typedef struct undefined16") && !code.contains("struct s16"),
        "opaque 128-bit storage was still declared as a struct:\n{code}"
    );
}

#[test]
fn wide_register_lane_projection_respects_target_endianness() {
    for (is_big_endian, lane_offset, expected_shift) in [(false, 4, 32), (true, 0, 96)] {
        let wide_a = register(0x1200, 16);
        let wide_b = register(0x1300, 16);
        let result = register(0x1500, 4);
        let ram = |offset| Varnode {
            space_id: 3,
            offset,
            size: 16,
            is_constant: false,
            constant_val: 0,
        };
        let mut options = test_options();
        options.is_big_endian = is_big_endian;
        options
            .global_names
            .insert(0x1400_1000, "wide_source_a".to_string());
        options.global_sizes.insert(0x1400_1000, 16);
        options
            .global_names
            .insert(0x1400_1010, "wide_source_b".to_string());
        options.global_sizes.insert(0x1400_1010, 16);
        let pcode = pcode_function(vec![block_at(
            0x1000,
            0,
            vec![
                op(0, PcodeOpcode::Copy, Some(wide_a), vec![ram(0x1400_1000)]),
                op(1, PcodeOpcode::Copy, Some(wide_b), vec![ram(0x1400_1010)]),
                op(
                    2,
                    PcodeOpcode::IntAdd,
                    Some(result.clone()),
                    vec![
                        register(0x1200 + lane_offset, 4),
                        register(0x1300 + lane_offset, 4),
                    ],
                ),
                op(3, PcodeOpcode::Return, None, vec![result]),
            ],
        )]);

        let code = render_mlil_preview(&pcode, "wide_lane_endian", 0x1000, &options)
            .expect("render endian-aware wide lane add");

        assert!(
            code.contains(&format!(">> {expected_shift}")),
            "expected {expected_shift}-bit projection for big_endian={is_big_endian}:\n{code}"
        );
        assert!(
            code.contains("wide_source_a") && code.contains("wide_source_b"),
            "lane projection must preserve each source object:\n{code}"
        );
    }
}

/// `int pair[2]` known only as an 8-byte object `pair`: a name is the whole
/// object, so `pair = v` writes 8 bytes and `pair` reads 8. The function
/// below copies the second `int` into the first. Printed as `pair = tmp_1004`
/// it wrote the high half too, and the second `int` became a variable of its
/// own that nothing else knows aliases `pair`.
#[test]
fn a_part_of_a_named_global_is_accessed_through_its_address() {
    let ram = |offset, size| Varnode {
        space_id: 3,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let eax = register(0, 4);
    let render = |sized: bool| {
        let mut options = test_options();
        options.global_names.insert(0x1400_1000, "pair".to_string());
        if sized {
            options.global_sizes.insert(0x1400_1000, 8);
        }
        let pcode = pcode_function(vec![block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![ram(0x1400_1004, 4)],
                ),
                op(
                    1,
                    PcodeOpcode::Copy,
                    Some(ram(0x1400_1000, 4)),
                    vec![eax.clone()],
                ),
                op(
                    2,
                    PcodeOpcode::Copy,
                    Some(ram(0x1400_1000, 8)),
                    vec![constant(-1)],
                ),
                op(3, PcodeOpcode::Return, None, vec![register(0x288, 8)]),
            ],
        )]);
        render_mlil_preview(&pcode, "copy_half", 0x1000, &options).expect("render")
    };

    let code = render(true);
    assert!(
        code.contains("*(uint *)((uint8_t *)(&pair) + 4)"),
        "the second half is read through the object's address:\n{code}"
    );
    assert!(
        code.contains("*(uint *)(&pair) = "),
        "the first half is written through the object's address:\n{code}"
    );
    assert!(!code.contains("tmp_14001004"), "{code}");
    // A whole-object access keeps its name.
    assert!(code.contains("pair = -1;"), "{code}");

    // Control: with no known size there is no object to place the access in.
    let code = render(false);
    assert!(!code.contains("(&pair) + 4"), "{code}");
}

/// Reading a GOT/IAT slot (`indirect_global_names`) yields `&symbol`, not
/// `symbol`, while a direct global (`global_names` only) still yields the
/// object itself.
#[test]
fn indirect_global_slot_read_yields_address_of_global() {
    let got_slot = Varnode {
        space_id: 3,
        offset: 0x2470,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let direct_global = Varnode {
        space_id: 3,
        offset: 0x3478,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let rax = register(0, 8);
    let eax = register(0, 4);
    let tmp = Varnode {
        space_id: fission_pcode_ir::space::RUST_SLEIGH_UNIQUE_SPACE_ID,
        offset: 0x100,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = pcode_function(vec![block_at(
        0x1390,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![got_slot.clone()],
            ),
            op(
                1,
                PcodeOpcode::Load,
                Some(tmp.clone()),
                vec![constant_sized(3, 4), rax.clone()],
            ),
            op(2, PcodeOpcode::Copy, Some(eax), vec![tmp]),
            op(
                3,
                PcodeOpcode::Copy,
                Some(register(0x18, 4)),
                vec![direct_global.clone()],
            ),
        ],
    )]);
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    options.global_names.insert(0x2470, "g".to_string());
    options.global_names.insert(0x3478, "g".to_string());
    options.global_names.insert(0x347c, "h".to_string());
    options
        .indirect_global_names
        .insert(0x2470, "g".to_string());
    options.sections = vec![(0x1000, 0x4000)];
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 0,
    });
    assert_eq!(
        builder
            .lower_varnode(&got_slot, &mut HashSet::default())
            .expect("lower GOT slot"),
        PreHirExpr::AddressOfGlobal("g".to_string())
    );
    let direct_h = Varnode {
        offset: 0x347c,
        ..direct_global
    };
    assert_eq!(
        builder
            .lower_varnode(&direct_h, &mut HashSet::default())
            .expect("lower direct global"),
        PreHirExpr::Var("h".to_string())
    );
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 1,
    });
    let resolved = builder
        .resolve_relocated_pointer(&rax, 8)
        .expect("resolve GOT pointer for stores");
    assert_eq!(resolved.name, "g");
    assert_eq!(resolved.byte_offset, 0);
}

/// The object index behind a partial access is kept per pair of symbol
/// tables. Option sets that share the names and differ in the sizes, or the
/// other way round, describe different objects, and each render has to place
/// its access in its own.
#[test]
fn the_global_object_index_follows_both_symbol_tables() {
    let ram = |offset, size| Varnode {
        space_id: 3,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let eax = register(0, 4);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(eax.clone()),
                vec![ram(0x1400_1004, 4)],
            ),
            op(1, PcodeOpcode::Copy, Some(ram(0x1400_1000, 4)), vec![eax]),
            op(2, PcodeOpcode::Return, None, vec![register(0x288, 8)]),
        ],
    )]);
    let mut sized = test_options();
    sized.global_names.insert(0x1400_1000, "pair".to_string());
    sized.global_sizes.insert(0x1400_1000, 8);
    let mut without_size = sized.clone();
    without_size.global_sizes = Default::default();
    let mut renamed = sized.clone();
    renamed.global_names = [(0x1400_1000, "other".to_string())].into();
    assert!(
        without_size
            .global_names
            .shares_storage_with(&sized.global_names)
    );
    assert!(
        renamed
            .global_sizes
            .shares_storage_with(&sized.global_sizes)
    );

    let render = |options: &MlilPreviewOptions| {
        render_mlil_preview(&pcode, "copy_half", 0x1000, options).expect("render")
    };
    for round in 0..2 {
        let code = render(&sized);
        assert!(
            code.contains("*(uint *)((uint8_t *)(&pair) + 4)"),
            "round {round}:\n{code}"
        );
        let code = render(&without_size);
        assert!(!code.contains("(&pair) + 4"), "round {round}:\n{code}");
        let code = render(&renamed);
        assert!(
            code.contains("*(uint *)((uint8_t *)(&other) + 4)"),
            "round {round}:\n{code}"
        );
    }
}

/// Regression test for #1980: pointer-based `PcodeOpcode::Store` of 4 bytes at
/// offset 0 of a 16-byte named global must stay a 4-byte dereference
/// (`*(uint *)(&g_data) = ...`) rather than assigning the whole 16-byte global
/// and overwriting trailing bytes 4..15.
#[test]
fn sub_object_pointer_store_at_global_base_preserves_store_width() {
    let page = register(0x4000, 8);
    let ptr = varnode(0x9000);
    let val = register(0x0, 4);
    let render = |global_size: Option<u64>| {
        let mut options = test_options();
        options.calling_convention = CallingConvention::AArch64;
        options.format = "ELF64".to_string();
        options.pe_x64_only = false;
        options.global_names.insert(0x2201d4, "g_data".to_string());
        if let Some(size) = global_size {
            options.global_sizes.insert(0x2201d4, size);
        }
        let pcode = pcode_function(vec![block_at(
            0x210178,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::Copy,
                    Some(page.clone()),
                    vec![constant(0x220000)],
                ),
                op(
                    1,
                    PcodeOpcode::IntAdd,
                    Some(ptr.clone()),
                    vec![page.clone(), constant(0x1d4)],
                ),
                op(
                    2,
                    PcodeOpcode::Store,
                    None,
                    vec![constant_sized(3, 8), ptr.clone(), val.clone()],
                ),
                op(3, PcodeOpcode::Return, None, vec![constant(0)]),
            ],
        )]);
        render_nir_with_context_output(&pcode, "store_data", 0x210178, &options, None, None)
            .expect("render sub-object global store")
            .code
    };

    let narrow_into_16b = render(Some(16));
    assert!(
        narrow_into_16b.contains("*(uint *)(&g_data) = "),
        "4-byte store into 16-byte global must keep 4-byte pointer cast:\n{narrow_into_16b}"
    );
    assert!(
        !narrow_into_16b.contains("g_data = "),
        "4-byte store must not assign whole 16-byte global:\n{narrow_into_16b}"
    );

    // Controls: exact-size (4-byte) and unsized globals still assign directly.
    let exact_4b = render(Some(4));
    assert!(
        exact_4b.contains("g_data = "),
        "matching 4-byte global should assign directly:\n{exact_4b}"
    );
    let unknown_size = render(None);
    assert!(
        unknown_size.contains("g_data = "),
        "unsized global should assign directly:\n{unknown_size}"
    );
}

#[test]
fn opaque_wide_store_does_not_create_integer_lane_projection() {
    let source = Varnode {
        space_id: 3,
        offset: 0x1400_1000,
        size: 16,
        is_constant: false,
        constant_val: 0,
    };
    let value = register(0x1200, 16);
    let mut options = test_options();
    options
        .global_names
        .insert(0x1400_1000, "wide_source".to_string());
    options.global_sizes.insert(0x1400_1000, 16);
    options
        .global_names
        .insert(0x1400_1020, "wide_destination".to_string());
    options.global_sizes.insert(0x1400_1020, 16);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(value.clone()), vec![source]),
            op(
                1,
                PcodeOpcode::Store,
                None,
                vec![constant_sized(3, 4), constant_sized(0x1400_1020, 8), value],
            ),
            op(2, PcodeOpcode::Return, None, vec![]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "opaque_wide_store", 0x1000, &options)
        .expect("render aggregate-only store");

    assert!(
        code.contains("wide_destination = wide_source"),
        "opaque wide copy/store should remain a whole-value transfer:\n{code}"
    );
    assert!(
        !code.contains(">>") && !code.contains("(int)"),
        "a whole-value store must not gain an integer lane projection:\n{code}"
    );
}

#[test]
fn scalar_ssa_piece_reassembly_preserves_adjacent_partial_register_definitions() {
    let low = register(0x1200, 4);
    let high = register(0x1204, 4);
    let wide = register(0x1200, 8);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(low), vec![constant_sized(1, 4)]),
            op(1, PcodeOpcode::Copy, Some(high), vec![constant_sized(2, 4)]),
            op(2, PcodeOpcode::Return, None, vec![wide]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "piece_reassembly", 0x1000, &test_options())
        .expect("render adjacent partial register definitions");

    assert!(
        code.contains("8589934593"),
        "expected both 32-bit pieces in the 64-bit return value:\n{code}"
    );
    assert!(
        !code
            .lines()
            .any(|line| line.trim() == "return 1;" || line.trim() == "return 2;"),
        "must not retain only one reaching piece:\n{code}"
    );
}

/// `xorps xmm0,xmm0` lifts to four 4-byte `IntXor lane,lane`; the 16-byte read
/// that follows has four definitions and none covers it.
fn xmm_lane_ops(first_seq: u32, clear_lane: impl Fn(u32) -> bool) -> Vec<PcodeOp> {
    (0..4u32)
        .map(|lane| {
            let reg = register(0x1200 + u64::from(lane) * 4, 4);
            if clear_lane(lane) {
                op(
                    first_seq + lane,
                    PcodeOpcode::IntXor,
                    Some(reg.clone()),
                    vec![reg.clone(), reg],
                )
            } else {
                op(
                    first_seq + lane,
                    PcodeOpcode::Copy,
                    Some(reg),
                    vec![register(0x20 + u64::from(lane) * 4, 4)],
                )
            }
        })
        .collect()
}

#[test]
fn scalar_ssa_piece_reassembly_folds_cleared_xmm_lanes_to_zero() {
    let mut ops = xmm_lane_ops(0, |_| true);
    ops.push(op(4, PcodeOpcode::Return, None, vec![register(0x1200, 16)]));
    let pcode = pcode_function(vec![block_at(0x1000, 0, ops)]);

    let code = render_mlil_preview(&pcode, "xmm_zero_lanes", 0x1000, &test_options())
        .expect("render a 16-byte read of four cleared lanes");

    assert!(
        code.lines().any(|line| line.trim() == "return 0;"),
        "a 16-byte read of four `xor lane,lane` lanes is zero:\n{code}"
    );
}

#[test]
fn scalar_ssa_piece_reassembly_keeps_xmm_read_when_a_lane_is_not_cleared() {
    let mut ops = xmm_lane_ops(0, |lane| lane != 3);
    ops.push(op(4, PcodeOpcode::Return, None, vec![register(0x1200, 16)]));
    let pcode = pcode_function(vec![block_at(0x1000, 0, ops)]);

    let code = render_mlil_preview(&pcode, "xmm_partial_zero_lanes", 0x1000, &test_options())
        .expect("render a 16-byte read with one live lane");

    assert!(
        !code.lines().any(|line| line.trim() == "return 0;"),
        "a lane copied from another register must keep the read from folding to zero:\n{code}"
    );
}

#[test]
fn scalar_ssa_piece_reassembly_zero_extends_signed_narrow_pieces() {
    let low = register(0x1200, 4);
    let high = register(0x1204, 4);
    let wide = register(0x1200, 8);
    let low_input = register(0x20, 4);
    let high_input = register(0x24, 4);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntSub,
                Some(low),
                vec![low_input, constant_sized(1, 4)],
            ),
            op(1, PcodeOpcode::Copy, Some(high), vec![high_input]),
            op(2, PcodeOpcode::Return, None, vec![wide]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "signed_piece_reassembly", 0x1000, &test_options())
        .expect("render signed adjacent partial register definitions");

    assert!(
        code.contains("(uint)(rsp - 1)") && !code.contains("(unsigned long long)(rsp - 1)"),
        "expected each signed 32-bit piece to be zero-extended before reassembly:\n{code}"
    );
}

#[test]
fn unsigned_compare_zero_extends_signed_arithmetic_operand() {
    let code = register(0x08, 4);
    let diff = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x900,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let comparison = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x910,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntSub,
                Some(diff.clone()),
                vec![code, constant_sized(1, 4)],
            ),
            op(
                1,
                PcodeOpcode::IntLess,
                Some(comparison.clone()),
                vec![diff, constant_sized(98, 4)],
            ),
            op(2, PcodeOpcode::Return, None, vec![comparison]),
        ],
    )]);

    let output = render_mlil_preview(&pcode, "unsigned_range_compare", 0x1000, &test_options())
        .expect("render unsigned comparison");

    assert!(
        output.contains("(uint)(rcx - 1)") && !output.contains("(int)(rcx - 1)"),
        "unsigned comparison must preserve the subtraction's bit pattern:\n{output}"
    );
}

#[test]
fn unsigned_branch_predicate_zero_extends_signed_arithmetic_operand() {
    let code = register(0x08, 4);
    let diff = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x920,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let carry = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x930,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = pcode_function(vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntSub,
                    Some(diff.clone()),
                    vec![code, constant_sized(1, 4)],
                ),
                op(
                    1,
                    PcodeOpcode::IntLess,
                    Some(carry.clone()),
                    vec![diff, constant_sized(98, 4)],
                ),
                op(2, PcodeOpcode::CBranch, None, vec![constant(0x1020), carry]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(3, PcodeOpcode::Return, None, vec![constant_sized(0, 4)])],
        ),
        block_at(
            0x1020,
            2,
            vec![op(4, PcodeOpcode::Return, None, vec![constant_sized(1, 4)])],
        ),
    ]);

    let output = render_mlil_preview(&pcode, "unsigned_branch_compare", 0x1000, &test_options())
        .expect("render unsigned branch comparison");

    assert!(
        output.contains("(uint)(rcx - 1)") && !output.contains("(int)(rcx - 1)"),
        "unsigned branch predicate must preserve the subtraction's bit pattern:\n{output}"
    );
}

#[test]
fn diamond_join_lowers_branch_local_register_defs_as_select() {
    let cond = varnode(0x80);
    let rax = register(0, 8);
    let pcode = pcode_function(vec![
        block_at(
            0x1000,
            0,
            vec![op(
                1,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1020), cond],
            )],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(2, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(10)]),
                op(3, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(4, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(20)]),
                op(5, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
            ],
        ),
        block_at(0x1030, 3, vec![op(6, PcodeOpcode::Return, None, vec![rax])]),
    ]);
    let options = test_options();

    let code = crate::midend::render_mechanical_preview(&pcode, "diamond_select", 0x1000, &options)
        .expect("render");

    // The diamond select *is* built, but structuring copies the join's return
    // into both arms, so the select survives only in the exit block behind
    // them -- which nothing reaches. This used to assert on that dead text and
    // passed on output no reader ever saw; it now asserts on the reachable
    // form, which must still pair the branch-target arm's value with the true
    // condition: `tmp_80` true takes the `else` here, and the `else` yields 20.
    assert!(
        code.contains("return tmp_80 ? 20 : 10;")
            || (code.contains("if (!tmp_80)")
                && code.contains("return 10;")
                && code.contains("return 20;")),
        "expected branch-target arm to be the true arm:\n{code}"
    );
    assert!(
        !code.contains("}\n    return tmp_80 ?"),
        "the select must not be emitted where nothing reaches it:\n{code}"
    );
}

/// A diamond select evaluates `branch_idx`'s condition at the join block,
/// after one of the two arms has already run. When an arm overwrites a
/// variable read by that condition (for example `test`/`xor` clobbering
/// `of`/`sf` after a `jge` branch), emitting the select at the join reads
/// the arm's clobbered flags instead of the branch's.
#[test]
fn diamond_select_declines_when_arm_overwrites_branch_condition_var() {
    let of = register(0x20b, 1);
    let sf = register(0x207, 1);
    let cond = Varnode {
        size: 1,
        ..varnode(0x80)
    };
    let rax = register(0x00, 8);
    let pcode = pcode_function(vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntEqual,
                    Some(cond.clone()),
                    vec![of.clone(), sf.clone()],
                ),
                op(1, PcodeOpcode::CBranch, None, vec![constant(0x1020), cond]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(2, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(100)]),
                op(3, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![
                // Clobber the flags read by block 0's branch condition.
                op(
                    4,
                    PcodeOpcode::Copy,
                    Some(of.clone()),
                    vec![constant_sized(0, 1)],
                ),
                op(
                    5,
                    PcodeOpcode::Copy,
                    Some(sf.clone()),
                    vec![constant_sized(1, 1)],
                ),
                op(6, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(300)]),
                op(7, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
            ],
        ),
        block_at(0x1030, 3, vec![op(8, PcodeOpcode::Return, None, vec![rax])]),
    ]);
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let _ = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("branch block");
    let _ = builder
        .lower_block_stmts(&pcode.blocks[1])
        .expect("then block");
    let _ = builder
        .lower_block_stmts(&pcode.blocks[2])
        .expect("else block");
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 3,
        op_idx: 0,
    });
    let result = builder
        .try_lower_diamond_select_for_varnode(&register(0x00, 8), &mut HashSet::default())
        .expect("diamond select check");
    assert_eq!(
        result, None,
        "must not emit a join-block select whose condition reads flags overwritten by an arm"
    );
}

#[test]
fn diamond_join_returns_copy_through_join_value_for_each_condition_arm() {
    let cond = varnode(0x80);
    let rax = register(0, 8);
    let rcx = register(8, 8);
    let pcode = pcode_function(vec![
        block_at(
            0x1000,
            0,
            vec![
                op(1, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(10)]),
                op(2, PcodeOpcode::CBranch, None, vec![constant(0x1020), cond]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(3, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(20)]),
                op(4, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(5, PcodeOpcode::Copy, Some(rcx.clone()), vec![rax]),
                op(6, PcodeOpcode::Return, None, vec![rcx]),
            ],
        ),
    ]);
    let options = test_options();

    let code =
        crate::midend::render_mechanical_preview(&pcode, "diamond_copy_select", 0x1000, &options)
            .expect("render");

    // Structuring may preserve this diamond as an early-return instead of a
    // select. In either form, a true condition must return 10 and false 20.
    let has_select = code.contains("return tmp_80 ? 10 : 20;");
    let has_equivalent_branch = code
        .split_once("if (!tmp_80) {")
        .and_then(|(_, branch_and_fallthrough)| {
            let (false_arm, fallthrough) = branch_and_fallthrough.split_once('}')?;
            Some(false_arm.contains("return 20;") && fallthrough.contains("return 10;"))
        })
        .unwrap_or(false);
    assert!(
        has_select || has_equivalent_branch,
        "expected true -> 10 and false -> 20, as a select or equivalent branch:\n{code}"
    );
}

#[test]
fn same_block_partial_register_write_with_zeroed_upper_replaces_stale_wide_def() {
    let mut options = test_options();
    options.calling_convention = CallingConvention::AArch64;
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;

    let s0 = register(0x5000, 4);
    let h0 = register(0x5000, 2);
    let upper_h0 = register(0x5002, 2);
    let w8 = register(0x4040, 4);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(s0.clone()),
                vec![constant(0x1234_5678)],
            ),
            op(1, PcodeOpcode::Copy, Some(h0.clone()), vec![h0.clone()]),
            op(
                2,
                PcodeOpcode::IntAdd,
                Some(h0.clone()),
                vec![constant_sized(1, 2), constant_sized(2, 2)],
            ),
            op(
                3,
                PcodeOpcode::Copy,
                Some(upper_h0),
                vec![constant_sized(0, 2)],
            ),
            op(4, PcodeOpcode::Copy, Some(w8.clone()), vec![s0]),
            op(5, PcodeOpcode::Return, None, vec![w8]),
        ],
    )]);

    let output =
        render_nir_with_context_output(&pcode, "partial_zero_extend", 0x1000, &options, None, None)
            .expect("render partial zero-extend");
    let code = output.code;

    assert!(
        code.contains("return 3;"),
        "expected low partial write to replace stale wide definition:\n{code}"
    );
    assert!(
        !code.contains("305419896"),
        "stale full-width definition should not feed the return:\n{code}"
    );
}

#[test]
fn partial_flag_register_is_recovered_when_only_low_lane_is_observed() {
    let options = test_options();
    let r8b = register(0x80, 1);
    let r8 = register(0x80, 8);
    let r8d = register(0x80, 4);
    let edx = register(0x10, 4);
    let rcx = register(0x08, 8);
    let flag = Varnode {
        size: 1,
        ..varnode(0x8f00)
    };
    let first = varnode(0x9000);
    let second = varnode(0x9010);
    let combined = varnode(0x9020);
    let low = Varnode {
        size: 1,
        ..varnode(0x9030)
    };
    let ret_addr = register(0x288, 8);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            // setcc's boolean result is copied into R8B; the upper bytes of R8
            // remain unspecified.
            op(
                0,
                PcodeOpcode::IntSLess,
                Some(flag.clone()),
                vec![edx, constant_sized(100, 4)],
            ),
            op(1, PcodeOpcode::Copy, Some(r8b), vec![flag]),
            // The wide arithmetic is eventually observed only through its low
            // byte, so the flag's low lane is the complete relevant value.
            op(
                2,
                PcodeOpcode::IntAdd,
                Some(first.clone()),
                vec![constant_sized(1, 8), r8.clone()],
            ),
            op(
                3,
                PcodeOpcode::IntAdd,
                Some(second.clone()),
                vec![first, r8.clone()],
            ),
            op(
                4,
                PcodeOpcode::IntMult,
                Some(combined.clone()),
                vec![second, constant_sized(1, 8)],
            ),
            op(
                5,
                PcodeOpcode::SubPiece,
                Some(r8d.clone()),
                vec![combined, constant_sized(0, 4)],
            ),
            op(6, PcodeOpcode::IntZExt, Some(r8.clone()), vec![r8d.clone()]),
            op(
                7,
                PcodeOpcode::IntOr,
                Some(r8d.clone()),
                vec![r8d.clone(), constant_sized(0, 4)],
            ),
            op(8, PcodeOpcode::IntZExt, Some(r8.clone()), vec![r8d]),
            op(
                9,
                PcodeOpcode::Copy,
                Some(low.clone()),
                vec![register(0x80, 1)],
            ),
            op(
                10,
                PcodeOpcode::Store,
                None,
                vec![constant_sized(3, 4), rcx, low],
            ),
            op(11, PcodeOpcode::Return, None, vec![ret_addr]),
        ],
    )]);

    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 2,
    });
    let lowered = builder
        .lower_varnode(&r8, &mut HashSet::default())
        .expect("lower wide partial-register read");
    assert!(
        !matches!(&lowered, PreHirExpr::Var(name) if name == "r8"),
        "a wide read whose only observable path is low-lane must not fall back to bare r8: {lowered:?}"
    );

    let code = render_mlil_preview(&pcode, "partial_flag_low_lane", 0x1000, &options)
        .expect("render partial flag low lane");

    assert!(
        !code.contains("long long r8;"),
        "must not declare an uninitialized wide flag carrier:\n{code}"
    );
    assert!(
        code.contains("param_2") || code.contains("rdx"),
        "the low-lane expression should retain the comparison input:\n{code}"
    );
}

#[test]
fn partial_flag_register_is_not_recovered_for_wide_condition_use() {
    let options = test_options();
    let r8b = register(0x80, 1);
    let r8 = register(0x80, 8);
    let edx = register(0x10, 4);
    let flag = Varnode {
        size: 1,
        ..varnode(0x8f00)
    };
    let ret_addr = register(0x288, 8);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntSLess,
                Some(flag.clone()),
                vec![edx, constant_sized(100, 4)],
            ),
            op(1, PcodeOpcode::Copy, Some(r8b), vec![flag]),
            // A wide branch condition observes the unknown upper bytes and
            // must keep the original register read conservative.
            op(
                2,
                PcodeOpcode::CBranch,
                None,
                vec![constant_sized(0x1010, 8), r8],
            ),
            op(3, PcodeOpcode::Return, None, vec![ret_addr]),
        ],
    )]);

    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 2,
    });
    let lowered = builder
        .lower_varnode(&register(0x80, 8), &mut HashSet::default())
        .expect("lower wide branch condition");
    assert!(
        matches!(&lowered, PreHirExpr::Var(name) if name == "r8"),
        "a wide condition must not be reconstructed from a partial write: {lowered:?}"
    );
}

/// classify_range / setcc high path: `xor eax,eax; setnz al; add eax,2; ret`
/// must compose to `return (!zf) + 2`, not constant-fold through the pre-setcc zero.
#[test]
fn x86_32_xor_setnz_add_composes_partial_into_full_return() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;
    use crate::midend::support::CallingConvention;

    let eax4 = register(0, 4);
    let eax1 = register(0, 1);
    let zf = register(0x206, 1);
    let setnz_tmp = varnode(0x17c00); // unique; resize to 1 below
    let setnz_tmp = Varnode {
        size: 1,
        ..setnz_tmp
    };
    let mut options = test_options();
    options.pe_x64_only = false;
    options.is_64bit = false;
    options.pointer_size = 4;
    options.format = "PE32".to_string();
    options.image_base = 0x401000;
    options.sections = vec![(0x401000, 0x402000)];
    options.calling_convention = CallingConvention::X86_32;
    apply_preview_cspec(&mut options);

    // junk return address (epilogue-style RET)
    let ret_addr = register(0x284, 4);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            // xor eax, eax
            op(
                0,
                PcodeOpcode::IntXor,
                Some(eax4.clone()),
                vec![eax4.clone(), eax4.clone()],
            ),
            // setnz al  (zf already live-in for the test)
            op(
                1,
                PcodeOpcode::BoolNegate,
                Some(setnz_tmp.clone()),
                vec![zf.clone()],
            ),
            op(2, PcodeOpcode::Copy, Some(eax1), vec![setnz_tmp]),
            // add eax, 2
            op(
                3,
                PcodeOpcode::IntAdd,
                Some(eax4.clone()),
                vec![eax4.clone(), constant_sized(2, 4)],
            ),
            op(4, PcodeOpcode::Return, None, vec![ret_addr]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "xor_setnz_add", 0x1000, &options).expect("render");
    // Must not collapse to bare `return 2` (ignoring setnz).
    assert!(
        !code.lines().any(|l| l.trim() == "return 2;"),
        "setnz low-byte must feed add/return, got:\n{code}"
    );
    assert!(
        code.contains("return")
            && (code.contains("+ 2")
                || code.contains("+2")
                || code.contains("+= 2")
                || code.contains("eax")),
        "expected composed setnz+add return, got:\n{code}"
    );
}

/// x64 signum O2 shape: after `xor eax,eax` SLEIGH emits `IntZExt rax←eax`.
/// That zext must not block composing a later `setnz al` into full EAX for
/// `neg eax` (Int2Comp). Otherwise Int2Comp reads the pre-setnz zero and the
/// cmovg default path loses -1.
#[test]
fn x64_xor_zext_setnz_neg_composes_partial_into_full_return() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let eax4 = register(0, 4);
    let eax1 = register(0, 1);
    let rax8 = register(0, 8);
    let zf = register(0x206, 1);
    let setnz_tmp = Varnode {
        size: 1,
        ..varnode(0x17c00)
    };
    // Default options are PE/Windows x64 (matches gcc -O2 PE signum shape).
    let mut options = test_options();
    apply_preview_cspec(&mut options);

    let ret_addr = register(0x288, 8);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            // xor eax, eax
            op(
                0,
                PcodeOpcode::IntXor,
                Some(eax4.clone()),
                vec![eax4.clone(), eax4.clone()],
            ),
            // SLEIGH: IntZExt rax ← eax (blocks naive reverse scan)
            op(
                1,
                PcodeOpcode::IntZExt,
                Some(rax8.clone()),
                vec![eax4.clone()],
            ),
            // setnz al
            op(
                2,
                PcodeOpcode::BoolNegate,
                Some(setnz_tmp.clone()),
                vec![zf.clone()],
            ),
            op(3, PcodeOpcode::Copy, Some(eax1), vec![setnz_tmp]),
            // neg eax
            op(
                4,
                PcodeOpcode::Int2Comp,
                Some(eax4.clone()),
                vec![eax4.clone()],
            ),
            op(5, PcodeOpcode::Return, None, vec![ret_addr]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "xor_zext_setnz_neg", 0x1000, &options).expect("render");
    eprintln!("xor_zext_setnz_neg:\n{code}");
    // Must not collapse to `return 0` (Int2Comp of stale xor zero).
    assert!(
        !code.lines().any(|l| {
            let t = l.trim();
            t == "return 0;" || t == "return 0x0;"
        }),
        "setnz low-byte must feed Int2Comp/return, got:\n{code}"
    );
    // Expect a negated setcc / bool form, not a constant zero.
    let has_neg = code.contains("-")
        || code.contains("neg")
        || code.contains("!zf")
        || code.contains("! zf")
        || code.contains("== 0")
        || code.contains("!= 0");
    assert!(
        code.contains("return") && has_neg,
        "expected composed setnz+neg return, got:\n{code}"
    );
}

/// checksum O2 loop shape: `add al, [mem]; movzx eax, al` must stay a single
/// truncated accumulator update — not re-add the loaded byte after zext.
#[test]
fn x64_byte_add_movzx_does_not_double_add_load() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let eax4 = register(0, 4);
    let eax1 = register(0, 1);
    let rax8 = register(0, 8);
    let rcx = register(8, 8);
    let mut options = test_options();
    apply_preview_cspec(&mut options);

    let ret_addr = register(0x288, 8);
    let loaded = Varnode {
        size: 1,
        ..varnode(0x23b00)
    };
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            // xor eax,eax ; zext rax
            op(
                0,
                PcodeOpcode::IntXor,
                Some(eax4.clone()),
                vec![eax4.clone(), eax4.clone()],
            ),
            op(
                1,
                PcodeOpcode::IntZExt,
                Some(rax8.clone()),
                vec![eax4.clone()],
            ),
            // load byte
            op(
                2,
                PcodeOpcode::Load,
                Some(loaded.clone()),
                vec![constant_sized(3, 4), rcx],
            ),
            // add al, loaded
            op(
                3,
                PcodeOpcode::IntAdd,
                Some(eax1.clone()),
                vec![eax1.clone(), loaded],
            ),
            // movzx eax, al ; zext rax
            op(4, PcodeOpcode::IntZExt, Some(eax4.clone()), vec![eax1]),
            op(
                5,
                PcodeOpcode::IntZExt,
                Some(rax8.clone()),
                vec![eax4.clone()],
            ),
            op(6, PcodeOpcode::Return, None, vec![ret_addr]),
        ],
    )]);

    let code = crate::midend::render_mechanical_preview(&pcode, "byte_add_movzx", 0x1000, &options)
        .expect("render");
    eprintln!("byte_add_movzx:\n{code}");
    // The accumulator starts at zero, so this preview can keep the one byte
    // load/add in the return expression. Count the operation across the whole
    // body rather than requiring it to appear in an assignment statement.
    let body = code
        .split_once('{')
        .map(|(_, body)| body)
        .expect("rendered function body");
    let return_line = body
        .lines()
        .find(|line| line.trim().starts_with("return"))
        .expect("rendered return");
    let compact_body: String = body.chars().filter(|ch| !ch.is_whitespace()).collect();
    let parameter_uses = compact_body.matches("param_1").count();
    let byte_reads =
        compact_body.matches("*param_1").count() + compact_body.matches("param_1[").count();
    let additions = body.matches('+').count();
    let return_uses_byte = return_line.contains("*param_1") || return_line.contains("param_1[");
    assert!(
        parameter_uses == 1 && byte_reads == 1 && return_uses_byte && additions <= 1,
        "expected the return to use the one byte-source read with at most one add; got {parameter_uses} source uses, {byte_reads} reads, {additions} adds:\n{code}"
    );
}

#[test]
fn partial_register_zero_extend_ignores_stale_virtual_lowering_site_bound() {
    let mut options = test_options();
    options.calling_convention = CallingConvention::AArch64;
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;

    let w0 = register(0x5000, 4);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![op(
            0,
            PcodeOpcode::Copy,
            Some(w0.clone()),
            vec![constant(1)],
        )],
    )]);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 12,
    });
    let mut visiting = HashSet::default();

    let lowered = builder
        .try_lower_zero_extended_partial_register(&w0, &mut visiting)
        .expect("stale lowering-site op index should not panic");

    assert!(lowered.is_none());
}

#[test]
fn join_register_read_uses_edge_zero_as_carried_initializer() {
    let mut options = test_options();
    options.calling_convention = CallingConvention::AArch64;
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;

    let cond = varnode(0x80);
    let x0 = register(0x4000, 8);
    let w0 = register(0x4000, 4);
    let cond_def = op(
        0,
        PcodeOpcode::IntEqual,
        Some(cond.clone()),
        vec![w0.clone(), constant_sized(0, 4)],
    );
    let carried_def = op(
        1,
        PcodeOpcode::Copy,
        Some(x0.clone()),
        vec![constant_sized(7, 4)],
    );
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                cond_def,
                op(2, PcodeOpcode::CBranch, None, vec![constant(0x1020), cond]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                carried_def.clone(),
                op(3, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![op(4, PcodeOpcode::Return, None, vec![w0.clone()])],
        ),
    ];
    blocks[0].successors = vec![2, 1];
    blocks[1].successors = vec![2];
    let pcode = pcode_function(blocks);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(&x0, &carried_def),
        "carried".to_string(),
    );
    builder.temps.insert(
        "carried".to_string(),
        PreHirBinding {
            name: "carried".to_string(),
            ty: type_from_size(8, false),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        },
    );
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 2,
        op_idx: 0,
    });
    let mut visiting = HashSet::default();

    let lowered = builder
        .lower_varnode(&w0, &mut visiting)
        .expect("join register read lowers");

    assert_eq!(
        lowered,
        PreHirExpr::Cast {
            ty: type_from_size(4, false),
            expr: Box::new(PreHirExpr::Var("carried".to_string())),
        }
    );
    assert_eq!(
        builder
            .temps
            .get("carried")
            .and_then(|binding| binding.initializer.as_ref()),
        Some(&PreHirExpr::Const(0, type_from_size(4, false)))
    );
}

#[test]
fn loop_exit_register_read_uses_predecessor_path_zero_seed() {
    let r10d = register(0x90, 4);
    let r10 = register(0x90, 8);
    let cond = varnode(0x80);
    let loop_def = op(
        4,
        PcodeOpcode::IntZExt,
        Some(r10.clone()),
        vec![r10d.clone()],
    );
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::Copy,
                    Some(r10d.clone()),
                    vec![constant_sized(0, 4)],
                ),
                op(
                    1,
                    PcodeOpcode::IntZExt,
                    Some(r10.clone()),
                    vec![r10d.clone()],
                ),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(
                3,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1020), cond],
            )],
        ),
        block_at(
            0x1020,
            2,
            vec![op(6, PcodeOpcode::Return, None, vec![r10.clone()])],
        ),
        block_at(
            0x1030,
            3,
            vec![
                loop_def.clone(),
                op(5, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        ),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![2, 3];
    blocks[2].successors = Vec::new();
    blocks[3].successors = vec![2];
    let pcode = pcode_function(blocks);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(&r10, &loop_def),
        "loop_acc".to_string(),
    );
    builder.temps.insert(
        "loop_acc".to_string(),
        PreHirBinding {
            name: "loop_acc".to_string(),
            ty: type_from_size(8, false),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        },
    );
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 2,
        op_idx: 0,
    });
    let mut visiting = HashSet::default();

    let lowered = builder
        .lower_varnode(&r10, &mut visiting)
        .expect("loop-exit register read lowers");

    assert_eq!(lowered, PreHirExpr::Var("loop_acc".to_string()));
    assert_eq!(
        builder
            .temps
            .get("loop_acc")
            .and_then(|binding| binding.initializer.as_ref()),
        Some(&PreHirExpr::Const(0, type_from_size(8, false)))
    );
    assert!(
        builder.params.is_empty(),
        "must not promote the accumulator to a parameter"
    );
}

/// Byte accumulator shape: 1-byte `add al, mem`; `movzx eax, al`.
/// Must recompile as zero-extend (not `char al; eax = al & -1`).
#[test]
fn movzx_after_byte_add_zero_extends_unsigned() {
    let options = test_options();
    let eax = register(0, 4);
    let al = register(0, 1);
    let edx = register(0x10, 4);

    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(eax.clone()),
                vec![constant_sized(0, 4)],
            ),
            // ADD AL, byte ptr [EDX]  (1-byte add into AL)
            op(
                1,
                PcodeOpcode::Load,
                Some(register(0x200, 1)),
                vec![constant_sized(3, 4), edx.clone()],
            ),
            op(
                2,
                PcodeOpcode::IntAdd,
                Some(al.clone()),
                vec![al.clone(), register(0x200, 1)],
            ),
            // movzx EAX, AL
            op(3, PcodeOpcode::IntZExt, Some(eax.clone()), vec![al]),
            op(4, PcodeOpcode::Return, None, vec![eax]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "byte_add_movzx", 0x1000, &options)
        .expect("render byte add + movzx");

    let return_line = code
        .lines()
        .find(|line| line.trim().starts_with("return"))
        .expect("rendered return");
    let return_uses_byte = return_line.contains("*rdx") || return_line.contains("rdx[");
    let promoted_unsigned_byte = code.contains("uchar * rdx")
        && return_uses_byte
        && (return_line.contains("0 + *rdx") || return_line.trim() == "return *rdx;");
    let explicit_low_byte = return_uses_byte
        && (return_line.contains("(uchar)")
            || return_line.contains("& 0xff")
            || return_line.contains("& 255")
            || return_line.contains("% 256")
            || return_line.contains("%256"));

    // AL starts at zero and the load is unsigned. Thus 0 + uchar promotes to
    // int in [0, 255] and already equals the zero-extended byte; a mask/cast is
    // not required. On x64, `narrow_zero_extended_primary_return_source` may
    // narrow `movzx eax, al` to `uchar`. Keep explicit truncation forms valid.
    assert!(
        (code.contains("\nuint byte_add_movzx(") || code.contains("\nuchar byte_add_movzx("))
            && (promoted_unsigned_byte || explicit_low_byte),
        "expected an unsigned zero-extended result with unsigned-byte promotion or explicit low-byte conversion:\n{code}"
    );
    assert!(
        !return_line.contains("& -1"),
        "ZExt must not become an identity mask on a signed byte:\n{code}"
    );
}

/// RC4 keystream index pattern: `add EAX, ECX; movzx EDX, AL; … use EDX`.
/// Truncation must apply to the *destination* register (EDX), not only when
/// movzx rewrites EAX in place.
#[test]
fn movzx_al_into_edx_after_int_add_preserves_low_byte_truncation() {
    let options = test_options();
    // Register-space layout matches rust-sleigh x86-64 (RAX@0, RCX@8, RDX@0x10).
    let eax = register(0, 4);
    let al = register(0, 1);
    let ecx = register(8, 4);
    let edx = register(0x10, 4);

    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(eax.clone()),
                vec![constant_sized(200, 4)],
            ),
            op(
                1,
                PcodeOpcode::Copy,
                Some(ecx.clone()),
                vec![constant_sized(100, 4)],
            ),
            // EAX = 200 + 100 = 300
            op(2, PcodeOpcode::IntAdd, Some(eax.clone()), vec![eax, ecx]),
            // movzx EDX, AL  →  EDX = 300 & 0xff == 44
            op(3, PcodeOpcode::IntZExt, Some(edx.clone()), vec![al]),
            // Move truncated value into the return register so ABI return is EDX's value.
            op(4, PcodeOpcode::Copy, Some(register(0, 4)), vec![edx]),
            op(5, PcodeOpcode::Return, None, vec![register(0, 4)]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "movzx_al_edx_trunc", 0x1000, &options)
        .expect("render movzx AL→EDX truncation");

    assert!(
        code.contains("= 44")
            || code.contains("return 44")
            || code.contains("return (uchar)300")
            || code.contains("(uchar)rax")
            || code.contains("rdx = (uchar)")
            || code.contains("& 0xff")
            || code.contains("& 255")
            // Truncation preserved as cast of the sum temp (AL low-byte zext to return).
            || code.contains("return (uchar)uVar")
            || code.contains("return (uchar)iVar")
            || code.contains("return (uchar)xVar"),
        "expected low-byte truncation of 200+100=300 → 44 via EDX:\n{code}"
    );
    assert!(
        !code.contains("= 300") && !code.contains("return 300;") && !code.contains("return 0x12c;"),
        "must not keep untruncated sum 300:\n{code}"
    );
}

/// Exact RC4 keystream p-code shape:
///   INT_ADD eax, ecx; INT_ZEXT rax <- eax; …flags…;
///   INT_ZEXT edx <- al; INT_ZEXT rdx <- edx; INT_ADD rax, rdx
#[test]
fn rc4_keystream_movzx_sequence_truncates_index() {
    let options = test_options();
    let eax = register(0, 4);
    let al = register(0, 1);
    let rax = register(0, 8);
    let ecx = register(8, 4);
    let edx = register(0x10, 4);
    let rdx = register(0x10, 8);
    let base = register(0x30, 8);
    let cf = register(0x200, 1); // flag-like unique-ish offset in reg space

    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(eax.clone()),
                vec![constant_sized(200, 4)],
            ),
            op(
                1,
                PcodeOpcode::Copy,
                Some(ecx.clone()),
                vec![constant_sized(100, 4)],
            ),
            op(
                2,
                PcodeOpcode::Copy,
                Some(base.clone()),
                vec![constant(0x1000)],
            ),
            // INT_ADD eax, ecx
            op(
                3,
                PcodeOpcode::IntAdd,
                Some(eax.clone()),
                vec![eax.clone(), ecx],
            ),
            // INT_ZEXT rax <- eax  (full-width widen after ADD)
            op(
                4,
                PcodeOpcode::IntZExt,
                Some(rax.clone()),
                vec![eax.clone()],
            ),
            // flag noise: INT_AND unique = eax & 0xff for PF (must not steal data path)
            op(
                5,
                PcodeOpcode::IntAnd,
                Some(register(0x58300, 4)),
                vec![eax.clone(), constant_sized(0xff, 4)],
            ),
            // movzx edx, al
            op(6, PcodeOpcode::IntZExt, Some(edx.clone()), vec![al]),
            // zext rdx <- edx
            op(7, PcodeOpcode::IntZExt, Some(rdx.clone()), vec![edx]),
            // rax = base + rdx  (should be 0x1000 + 44, not 0x1000 + 300)
            op(8, PcodeOpcode::IntAdd, Some(rax.clone()), vec![base, rdx]),
            // copy address into return reg
            op(9, PcodeOpcode::Copy, Some(register(0, 8)), vec![rax]),
            op(10, PcodeOpcode::Return, None, vec![register(0, 8)]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "rc4_ks_idx", 0x1000, &options).expect("render");
    // 0x1000 + (300 & 0xff) = 0x1000 + 44 = 4140, or `rdx = 44; return base + rdx`,
    // or `4096 + (uchar)sum` (decimal base with byte cast — still truncates).
    let has_trunc = code.contains("4140")
        || code.contains("0x102c")
        || code.contains("= 44")
        || code.contains("(uchar)rax")
        || code.contains("rdx = (uchar)")
        || code.contains("(uchar)")
        || code.contains("& 0xff")
        || code.contains("& 255")
        || code.contains("% 256");
    let has_base = code.contains("0x1000") || code.contains("4096");
    assert!(
        has_trunc
            && (has_base
                || code.contains("4140")
                || code.contains("0x102c")
                || code.contains("= 44")),
        "expected base+truncated index (4140) or rdx=44:\n{code}"
    );
    assert!(
        !code.contains("4300") && !code.contains("0x10cc") && !code.contains("= 300"),
        "must not add untruncated 300 to base (0x1000+300=4300):\n{code}"
    );
    let _ = cf;
}

/// Non-constant form: loads + add + movzx EDX,AL + pointer index (RC4 keystream).
#[test]
fn movzx_al_index_after_byte_loads_truncates_before_ptr_add() {
    let options = test_options();
    let eax = register(0, 4);
    let al = register(0, 1);
    let ecx = register(8, 4);
    let edx = register(0x10, 4);
    let rdx = register(0x10, 8);
    let rax = register(0, 8);
    let base = register(0x30, 8); // rsi-like holder for array base
    let unique_byte = |off| Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: off,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };

    // base in RSI-like reg; two byte loads into EAX/ECX; add; movzx edx,al; add base,rdx; load; return
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            // base = param-like constant address 0x1000 (treated as pointer value)
            op(
                0,
                PcodeOpcode::Copy,
                Some(base.clone()),
                vec![constant(0x1000)],
            ),
            // load byte -> EAX via zext of load
            op(
                1,
                PcodeOpcode::Load,
                Some(unique_byte(0x10)),
                vec![constant_sized(3, 4), base.clone()],
            ),
            op(
                2,
                PcodeOpcode::IntZExt,
                Some(eax.clone()),
                vec![unique_byte(0x10)],
            ),
            // second load byte -> ECX
            op(
                3,
                PcodeOpcode::Load,
                Some(unique_byte(0x20)),
                vec![
                    constant_sized(3, 4),
                    // base+1
                    {
                        // use IntAdd into unique then load - simplify: load from base again
                        base.clone()
                    },
                ],
            ),
            op(
                4,
                PcodeOpcode::IntZExt,
                Some(ecx.clone()),
                vec![unique_byte(0x20)],
            ),
            // EAX = EAX + ECX
            op(
                5,
                PcodeOpcode::IntAdd,
                Some(eax.clone()),
                vec![eax.clone(), ecx],
            ),
            // movzx EDX, AL
            op(6, PcodeOpcode::IntZExt, Some(edx.clone()), vec![al]),
            // RDX = zext EDX
            op(7, PcodeOpcode::IntZExt, Some(rdx.clone()), vec![edx]),
            // RAX = base + RDX
            op(8, PcodeOpcode::IntAdd, Some(rax.clone()), vec![base, rdx]),
            // load result byte and return as int
            op(
                9,
                PcodeOpcode::Load,
                Some(unique_byte(0x30)),
                vec![constant_sized(3, 4), rax],
            ),
            op(
                10,
                PcodeOpcode::IntZExt,
                Some(register(0, 4)),
                vec![unique_byte(0x30)],
            ),
            op(11, PcodeOpcode::Return, None, vec![register(0, 4)]),
        ],
    )]);

    let code =
        render_mlil_preview(&pcode, "movzx_index", 0x1000, &options).expect("render movzx index");

    // Truncation must appear on the index path: (uchar), & 0xff, or % 256.
    let has_trunc = code.contains("(uchar)")
        || code.contains("& 0xff")
        || code.contains("& 255")
        || code.contains("% 256")
        || code.contains("% 0x100");
    assert!(
        has_trunc,
        "expected low-byte truncation on keystream-style index path:\n{code}"
    );
}

/// A same-block byte load may write an ABI parameter register before a later
/// nested-loop update reuses that physical register as a counter. The local
/// load definition must win for the consumer; the loop-carried name is only a
/// fallback for a read with no closer reaching definition.
#[test]
fn local_register_write_precedes_loop_carried_read_fallback() {
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;

    let rdx = register(0x10, 8);
    let edx = register(0x10, 4);
    let carried_edx = Varnode {
        space_id: REGISTER_SPACE_ID,
        offset: 0x10,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let rax = register(0x00, 8);
    let base = register(0x30, 8);
    let byte = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x900,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let entry_cond = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x910,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };

    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                // Establish that RDX is an entry-owned ABI slot without
                // defining it before the loop's local byte load.
                op(
                    0,
                    PcodeOpcode::IntEqual,
                    Some(entry_cond.clone()),
                    vec![carried_edx.clone(), constant_sized(0, 4)],
                ),
                op(1, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(
                    2,
                    PcodeOpcode::Load,
                    Some(byte.clone()),
                    vec![constant_sized(3, 4), base.clone()],
                ),
                op(3, PcodeOpcode::IntZExt, Some(edx.clone()), vec![byte]),
                op(
                    4,
                    PcodeOpcode::IntZExt,
                    Some(rdx.clone()),
                    vec![edx.clone()],
                ),
                // This is the consumer whose input must remain load-derived.
                op(
                    5,
                    PcodeOpcode::IntXor,
                    Some(rax),
                    vec![register(0x00, 8), edx.clone()],
                ),
                // Keep the carried alias live so the synthetic loop proof
                // selects the same register family as the real lift.
                op(
                    6,
                    PcodeOpcode::Copy,
                    Some(Varnode {
                        space_id: UNIQUE_SPACE_ID,
                        offset: 0x920,
                        size: 4,
                        is_constant: false,
                        constant_val: 0,
                    }),
                    vec![carried_edx.clone()],
                ),
                op(7, PcodeOpcode::Copy, Some(rdx.clone()), vec![constant(8)]),
                op(8, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![
                // A later loop-carried update of the same physical register
                // must not shadow the local definition above.
                op(
                    8,
                    PcodeOpcode::IntSub,
                    Some(carried_edx.clone()),
                    vec![carried_edx.clone(), constant_sized(1, 4)],
                ),
                op(9, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![2];
    blocks[2].successors = vec![1];
    let pcode = pcode_function(blocks);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let lowered = builder
        .with_lowering_site(
            LoweringSite {
                block_idx: 1,
                op_idx: 3,
            },
            |this| this.lower_varnode(&edx, &mut HashSet::default()),
        )
        .expect("lower local register definition");
    let debug = format!("{lowered:?}");

    assert!(
        debug.contains("Load"),
        "same-block register consumer must retain the loaded byte, got {debug}"
    );
    assert!(
        !debug.contains("param_2") && !debug.contains("Var(\"edx\")"),
        "loop-carried fallback must not replace the local load definition: {debug}"
    );
}

#[test]
fn cross_block_wide_alias_derives_from_narrow_definition() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let r8d = register(0x80, 4);
    let r8 = register(0x80, 8);
    let rcx = register(0x08, 8);
    let loaded = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x9000,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let condition = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x9100,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    apply_preview_cspec(&mut options);

    let mut entry = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(rcx.clone()),
                vec![constant_sized(0x1400_1000, 8)],
            ),
            op(
                1,
                PcodeOpcode::Branch,
                None,
                vec![constant_sized(0x1010, 8)],
            ),
        ],
    );
    entry.successors = vec![1];
    let mut header = block_at(
        0x1010,
        1,
        vec![
            op(
                2,
                PcodeOpcode::Load,
                Some(loaded.clone()),
                vec![constant_sized(3, 4), rcx],
            ),
            op(3, PcodeOpcode::IntZExt, Some(r8d.clone()), vec![loaded]),
            // x86-64 SLEIGH emits this wide alias after the 32-bit write.
            op(4, PcodeOpcode::IntZExt, Some(r8.clone()), vec![r8d]),
            op(
                5,
                PcodeOpcode::Branch,
                None,
                vec![constant_sized(0x1020, 8)],
            ),
        ],
    );
    header.successors = vec![2];
    let consumer = block_at(
        0x1020,
        2,
        vec![
            op(
                6,
                PcodeOpcode::IntEqual,
                Some(condition.clone()),
                vec![r8.clone(), constant_sized(0, 8)],
            ),
            op(7, PcodeOpcode::Return, None, vec![r8.clone()]),
        ],
    );
    let pcode = pcode_function(vec![entry, header, consumer]);

    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 2,
        op_idx: 0,
    });
    let lowered = builder
        .lower_varnode(&r8, &mut HashSet::default())
        .expect("lower wide alias read");
    let wide_def_key = MaterializedVarnodeKey::new(&r8, &pcode.blocks[1].ops[2]);
    assert!(
        !builder.materialized_vns.contains_key(&wide_def_key),
        "a cross-block wide alias must be derived from its narrow definition, not reserve an unassigned temp"
    );
    assert!(
        format!("{lowered:?}").contains("Load"),
        "wide alias should retain its narrow load provenance: {lowered:?}"
    );
}

#[test]
fn join_register_update_read_stays_live_register_instead_of_abi_param() {
    let mut options = test_options();
    options.calling_convention = CallingConvention::AArch64;
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;

    let w0 = register(0x4000, 4);
    let x0 = register(0x4000, 8);
    let w8 = register(0x4040, 4);
    let sum = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x200,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![op(0, PcodeOpcode::Branch, None, vec![constant(0x1020)])],
        ),
        block_at(
            0x1010,
            1,
            vec![op(1, PcodeOpcode::Branch, None, vec![constant(0x1020)])],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(
                    2,
                    PcodeOpcode::IntAdd,
                    Some(sum.clone()),
                    vec![w0.clone(), w8],
                ),
                op(3, PcodeOpcode::IntZExt, Some(x0), vec![sum]),
            ],
        ),
    ];
    blocks[0].successors = vec![2];
    blocks[1].successors = vec![2];
    let pcode = pcode_function(blocks);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 2,
        op_idx: 0,
    });
    let mut visiting = HashSet::default();

    let lowered = builder
        .lower_varnode(&w0, &mut visiting)
        .expect("join register update read lowers");

    assert_eq!(lowered, PreHirExpr::Var("w0".to_string()));
}

/// x64 `call r8` after loading args into rcx/rdx: CallInd through a register
/// must print as `(*(fp))(…)` (not an undeclared symbol) and bind the result
/// into the return path.
#[test]
fn x64_register_callind_emits_function_pointer_call() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    // Win64: RCX=arg0, RDX=arg1, R8=function pointer for `call r8`.
    let rcx = register(0x8, 8);
    let rdx = register(0x10, 8);
    let r8 = register(0x80, 8);
    let eax = register(0, 4);
    let ret_addr = register(0x288, 8);
    let mut options = test_options();
    apply_preview_cspec(&mut options);

    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            // arg0 = 3, arg1 = 4; call target is r8 (no constant fold path).
            op(
                0,
                PcodeOpcode::Copy,
                Some(eax.clone()),
                vec![constant_sized(3, 4)],
            ),
            op(
                1,
                PcodeOpcode::IntZExt,
                Some(rcx.clone()),
                vec![eax.clone()],
            ),
            op(
                2,
                PcodeOpcode::Copy,
                Some(eax.clone()),
                vec![constant_sized(4, 4)],
            ),
            op(
                3,
                PcodeOpcode::IntZExt,
                Some(rdx.clone()),
                vec![eax.clone()],
            ),
            op(4, PcodeOpcode::CallInd, None, vec![r8]),
            op(5, PcodeOpcode::Return, None, vec![ret_addr]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "reg_callind", 0x1000, &options).expect("render");
    eprintln!("reg_callind:\n{code}");
    assert!(
        code.contains("(*)()") || code.contains("(*") || code.contains("*)("),
        "expected function-pointer call form, got:\n{code}"
    );
    assert!(
        !code.contains("sub_"),
        "must not invent sub_XXXX for a live register fp:\n{code}"
    );
    assert!(code.contains("return"), "expected a return:\n{code}");
}

#[test]
fn x64_call_float_return_uses_xmm0_carrier_and_type() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let xmm0 = register(0x1200, 8);
    let xmm1 = register(0x1210, 8);
    let eax = register(0, 4);
    let rax = register(0, 8);
    let ret_addr = register(0x288, 8);
    let mut options = test_options();
    apply_preview_cspec(&mut options);

    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            // Raw p-code calls have no output; the following FLOAT_DIV is the
            // first semantic use of the ABI floating return carrier.
            op(0, PcodeOpcode::Call, None, vec![constant(0x2000)]),
            op(
                1,
                PcodeOpcode::FloatDiv,
                Some(xmm0.clone()),
                vec![xmm0.clone(), xmm1],
            ),
            op(2, PcodeOpcode::FloatTrunc, Some(eax.clone()), vec![xmm0]),
            op(3, PcodeOpcode::IntZExt, Some(rax), vec![eax]),
            op(4, PcodeOpcode::Return, None, vec![ret_addr]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "float_call", 0x1000, &options).expect("render");
    eprintln!("float_call:\n{code}");
    // The call result is a value of its own and gets its own name; the type
    // comes from the floating carrier it was returned in.
    let result = code
        .lines()
        .find_map(|line| line.trim().strip_suffix(" = sub_2000();"))
        .unwrap_or_else(|| {
            panic!("the call result must be assigned through XMM0 rather than discarded:\n{code}")
        });
    assert!(
        code.contains(&format!("double {result};")),
        "the floating ABI carrier must retain its scalar type:\n{code}"
    );
    assert!(
        code.contains("extern double sub_2000(void);") || code.contains("extern double callee();"),
        "the selected call carrier must type the external declaration:\n{code}"
    );
}

/// `mov rdi, [g]; test rdi, rdi; je skip; call f; skip: ret` tests `g`. The
/// tested register's copy had no binding of its own, and the test fell back
/// to the register's name, which nothing assigned: `if (rdi)`, then
/// `if (param_1)` once entry-parameter promotion named it.
#[test]
fn a_test_of_a_register_loaded_from_a_global_tests_the_global() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let rdi = register(0x38, 8);
    let tested = varnode(0xd5700);
    let zf = register(0x206, 1);
    let ret_addr = register(0x288, 8);
    let rsp = register(0x20, 8);
    let global = Varnode {
        space_id: 3,
        offset: 0x1400_1000,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    options
        .global_names
        .insert(0x1400_1000, "prompt".to_string());
    options.global_sizes.insert(0x1400_1000, 8);
    apply_preview_cspec(&mut options);

    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(0, PcodeOpcode::Copy, Some(rdi.clone()), vec![global]),
                op(
                    1,
                    PcodeOpcode::IntAnd,
                    Some(tested.clone()),
                    vec![rdi.clone(), rdi],
                ),
                op(
                    2,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![tested, constant(0)],
                ),
                op(3, PcodeOpcode::CBranch, None, vec![constant(0x1020), zf]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(4, PcodeOpcode::Call, None, vec![constant(0x2000)])],
        ),
        // ret
        block_at(
            0x1020,
            2,
            vec![
                op(
                    5,
                    PcodeOpcode::Load,
                    Some(ret_addr.clone()),
                    vec![constant(3), rsp.clone()],
                ),
                op(
                    6,
                    PcodeOpcode::IntAdd,
                    Some(rsp.clone()),
                    vec![rsp, constant(8)],
                ),
                op(7, PcodeOpcode::Return, None, vec![ret_addr]),
            ],
        ),
    ];
    blocks[0].successors = vec![1, 2];
    blocks[1].successors = vec![2];
    let mut pcode = pcode_function(blocks);
    let code = render_mlil_preview(&pcode, "test_global", 0x1000, &options).expect("render");
    assert!(code.contains("if (prompt)"), "{code}");
    assert!(!code.contains("param_1"), "{code}");

    // `mov rdi, [g]; mov qword [g], 0; test rdi, rdi` tests the old value:
    // reading `g` at the test would read the store.
    pcode.blocks[0].ops.insert(
        1,
        op(
            9,
            PcodeOpcode::Copy,
            Some(Varnode {
                space_id: 3,
                offset: 0x1400_1000,
                size: 8,
                is_constant: false,
                constant_val: 0,
            }),
            vec![constant(0)],
        ),
    );
    let code = render_mlil_preview(&pcode, "test_after_store", 0x1000, &options).expect("render");
    assert!(!code.contains("if (prompt)"), "{code}");
}

/// The calls to `sub_2000` printed in the function body (not its declaration).
fn printed_calls_of_sub_2000(code: &str) -> Vec<&str> {
    code.lines()
        .filter(|line| !line.trim_start().starts_with("extern"))
        .filter(|line| line.contains("sub_2000("))
        .collect()
}

/// `if (x) { return 7; } return f(x);` compiled as `call f; leave; ret` in one
/// block. The `Return` reads the result register only through return
/// recovery, so the call used to be emitted bare and lowered a second time at
/// the return, without its arguments: `sub_2000(x); return sub_2000();`.
/// (The fixture gives the callee no recoverable arity, so neither call has
/// arguments here; the count is what distinguishes the two outputs.)
#[test]
fn a_call_returned_from_its_own_block_is_printed_once() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let rdi = register(0x38, 8);
    let eax = register(0, 4);
    let rax = register(0, 8);
    let ret_addr = register(0x288, 8);
    let rsp = register(0x20, 8);
    // `ret`: the return address comes off the stack, as SLEIGH lifts it.
    let ret = |seq: u32| {
        vec![
            op(
                seq,
                PcodeOpcode::Load,
                Some(ret_addr.clone()),
                vec![constant(3), rsp.clone()],
            ),
            op(
                seq + 1,
                PcodeOpcode::IntAdd,
                Some(rsp.clone()),
                vec![rsp.clone(), constant(8)],
            ),
            op(seq + 2, PcodeOpcode::Return, None, vec![ret_addr.clone()]),
        ]
    };
    let zf = register(0x206, 1);
    let mut options = test_options();
    apply_preview_cspec(&mut options);

    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![rdi.clone(), constant(0)],
                ),
                op(1, PcodeOpcode::CBranch, None, vec![constant(0x1020), zf]),
            ],
        ),
        // x != 0: return 7
        block_at(
            0x1010,
            1,
            vec![
                op(
                    2,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![constant_sized(7, 4)],
                ),
                op(3, PcodeOpcode::IntZExt, Some(rax), vec![eax]),
            ]
            .into_iter()
            .chain(ret(4))
            .collect(),
        ),
        // x == 0: return f(x)
        block_at(
            0x1020,
            2,
            vec![
                op(7, PcodeOpcode::Copy, Some(rdi.clone()), vec![constant(5)]),
                op(8, PcodeOpcode::Call, None, vec![constant(0x2000)]),
            ]
            .into_iter()
            .chain(ret(9))
            .collect(),
        ),
    ];
    blocks[0].successors = vec![1, 2];
    let pcode = pcode_function(blocks);
    let code = render_mlil_preview(&pcode, "tail_call", 0x1000, &options).expect("render");
    let calls = printed_calls_of_sub_2000(&code);
    assert_eq!(calls.len(), 1, "the call runs once:\n{code}");
    assert!(
        calls[0].contains("return"),
        "its result is returned:\n{code}"
    );
}

/// `ret` as SLEIGH lifts it: the return address comes off the stack.
fn x64_ret_ops(seq: u32) -> Vec<PcodeOp> {
    let ret_addr = register(0x288, 8);
    let rsp = register(0x20, 8);
    vec![
        op(
            seq,
            PcodeOpcode::Load,
            Some(ret_addr.clone()),
            vec![constant(3), rsp.clone()],
        ),
        op(
            seq + 1,
            PcodeOpcode::IntAdd,
            Some(rsp.clone()),
            vec![rsp, constant(8)],
        ),
        op(seq + 2, PcodeOpcode::Return, None, vec![ret_addr]),
    ]
}

/// `f(5); if (x) f(6); return;` with the `ret` in a block of its own that
/// both paths reach. Nothing gives the function a return value, so the calls
/// are emitted without one -- and return recovery then lowered the call that
/// last wrote the result register a second time, as `return sub_2000();`: a
/// call the machine never makes, without its arguments.
#[test]
fn a_return_after_a_call_in_another_block_does_not_call_again() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let rdi = register(0x38, 8);
    let rbx = register(0x18, 8);
    let rax = register(0, 8);
    let zf = register(0x206, 1);
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    apply_preview_cspec(&mut options);

    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(0, PcodeOpcode::Copy, Some(rdi.clone()), vec![constant(5)]),
                // `xor eax, eax`: no vector registers to a variadic callee.
                op(20, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(0)]),
                op(1, PcodeOpcode::Call, None, vec![constant(0x2000)]),
                op(
                    2,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![rbx.clone(), constant(0)],
                ),
                op(
                    3,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(0x1030), zf.clone()],
                ),
            ],
        ),
        // do { f(6); rbx = *rbx; } while (rbx);
        block_at(
            0x1020,
            1,
            vec![
                op(4, PcodeOpcode::Copy, Some(rdi), vec![constant(6)]),
                op(21, PcodeOpcode::Copy, Some(rax), vec![constant(0)]),
                op(5, PcodeOpcode::Call, None, vec![constant(0x2000)]),
                op(
                    6,
                    PcodeOpcode::Load,
                    Some(rbx.clone()),
                    vec![constant(3), rbx.clone()],
                ),
                op(
                    7,
                    PcodeOpcode::IntNotEqual,
                    Some(zf.clone()),
                    vec![rbx, constant(0)],
                ),
                op(8, PcodeOpcode::CBranch, None, vec![constant(0x1020), zf]),
            ],
        ),
        block_at(0x1030, 2, x64_ret_ops(9)),
    ];
    blocks[0].successors = vec![1, 2];
    blocks[1].successors = vec![2, 1];
    let pcode = pcode_function(blocks);
    let code = render_mlil_preview(&pcode, "two_calls", 0x1000, &options).expect("render");
    let calls = printed_calls_of_sub_2000(&code);
    assert_eq!(calls.len(), 2, "two call instructions, two calls:\n{code}");
    assert!(
        calls.iter().all(|call| !call.contains("sub_2000()")),
        "every call carries its argument:\n{code}"
    );
}

/// `if (x) return 7; return f(5);` with the call made by `jmp f` after the
/// epilogue. The arguments are staged in the jumping block, which is a fact
/// about that block; they were recovered only when the whole function had
/// two blocks or fewer, so any branch elsewhere printed `return sub_3000();`.
#[test]
fn a_jump_to_a_function_keeps_its_arguments_in_a_branching_function() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let rdi = register(0x38, 8);
    let edi = register(0x38, 4);
    let eax = register(0, 4);
    let rax = register(0, 8);
    let zf = register(0x206, 1);
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    apply_preview_cspec(&mut options);

    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![rdi.clone(), constant(0)],
                ),
                op(1, PcodeOpcode::CBranch, None, vec![constant(0x1020), zf]),
            ],
        ),
        // x == 0: tail call f(5)
        block_at(
            0x1010,
            1,
            vec![
                op(
                    2,
                    PcodeOpcode::Copy,
                    Some(edi.clone()),
                    vec![constant_sized(5, 4)],
                ),
                op(3, PcodeOpcode::IntZExt, Some(rdi), vec![edi]),
                // A lifted `jmp f` names its target as a code address.
                op(
                    4,
                    PcodeOpcode::Branch,
                    None,
                    vec![Varnode {
                        space_id: 3,
                        offset: 0x3000,
                        size: 8,
                        is_constant: false,
                        constant_val: 0,
                    }],
                ),
            ],
        ),
        // x != 0: return 7
        block_at(
            0x1020,
            2,
            vec![
                op(
                    5,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![constant_sized(7, 4)],
                ),
                op(6, PcodeOpcode::IntZExt, Some(rax), vec![eax]),
            ]
            .into_iter()
            .chain(x64_ret_ops(7))
            .collect(),
        ),
    ];
    blocks[0].successors = vec![2, 1];
    let pcode = pcode_function(blocks);
    let code = render_mlil_preview(&pcode, "tail_jump", 0x1000, &options).expect("render");
    assert!(code.contains("sub_3000(5)"), "{code}");
}

/// A lifted `jmp f`: its target is a code address.
fn code_address(address: u64) -> Varnode {
    Varnode {
        space_id: 3,
        offset: address,
        size: 8,
        is_constant: false,
        constant_val: 0,
    }
}

/// Options for an x86-64 System V function.
fn sysv_options() -> MlilPreviewOptions {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    apply_preview_cspec(&mut options);
    options
}

/// `xor edi, edi; jmp f` passes 0. The tail-call scan prefers the source a
/// copy reads (`mov edi, ebx` passes what `ebx` held), and took the first
/// input of any definition for one: `edi ^ edi` gave `edi`, named `param_1`.
#[test]
fn a_jump_after_zeroing_an_argument_register_passes_zero() {
    let rdi = register(0x38, 8);
    let edi = register(0x38, 4);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntXor,
                Some(edi.clone()),
                vec![edi.clone(), edi.clone()],
            ),
            op(1, PcodeOpcode::IntZExt, Some(rdi), vec![edi]),
            op(2, PcodeOpcode::Branch, None, vec![code_address(0x3000)]),
        ],
    )]);
    let code = render_mlil_preview(&pcode, "tail_zero", 0x1000, &sysv_options()).expect("render");
    assert!(code.contains("sub_3000(0)"), "{code}");

    // `lea rdi, [rsi + 1]; jmp f` passes `rsi + 1`, not `rsi`.
    let rsi = register(0x30, 8);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntAdd,
                Some(register(0x38, 8)),
                vec![rsi, constant(1)],
            ),
            op(1, PcodeOpcode::Branch, None, vec![code_address(0x3000)]),
        ],
    )]);
    let code = render_mlil_preview(&pcode, "tail_add", 0x1000, &sysv_options()).expect("render");
    assert!(!code.contains("sub_3000(param_2)"), "{code}");
    assert!(code.contains("sub_3000(param_2 + 1)"), "{code}");
}

/// `mov rbx, rdx; sub rbx, 8; ...; mov rdi, rbx; pop rbx; jmp f` passes
/// `rdx - 8`. The tail-call scan prefers the register a copy reads, and named
/// it by its entry alias (`param_3`) although it had been written since, or
/// read it at the jump, after the `pop` restored the caller's value.
#[test]
fn a_jump_passes_a_register_copied_before_it_is_restored() {
    let rbx = register(0x18, 8);
    let rdi = register(0x38, 8);
    let rdx = register(0x10, 8);
    let rsp = register(0x20, 8);
    let zf = register(0x206, 1);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(0, PcodeOpcode::Copy, Some(rbx.clone()), vec![rdx.clone()]),
                op(
                    1,
                    PcodeOpcode::IntSub,
                    Some(rbx.clone()),
                    vec![rbx.clone(), constant(8)],
                ),
                op(
                    2,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![rdx, constant(0)],
                ),
                op(3, PcodeOpcode::CBranch, None, vec![constant(0x1020), zf]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(4, PcodeOpcode::Copy, Some(rdi), vec![rbx.clone()]),
                // pop rbx
                op(
                    5,
                    PcodeOpcode::Load,
                    Some(rbx),
                    vec![constant(3), rsp.clone()],
                ),
                op(
                    6,
                    PcodeOpcode::IntAdd,
                    Some(rsp.clone()),
                    vec![rsp, constant(8)],
                ),
                op(7, PcodeOpcode::Branch, None, vec![code_address(0x3000)]),
            ],
        ),
        block_at(0x1020, 2, x64_ret_ops(8)),
    ];
    blocks[0].successors = vec![2, 1];
    let pcode = pcode_function(blocks);
    let code =
        render_mlil_preview(&pcode, "tail_restore", 0x1000, &sysv_options()).expect("render");
    assert!(code.contains("sub_3000(param_3 - 8)"), "{code}");
}

/// `xor esi, esi; call g; mov edi, 7; jmp f`: the call clobbers `esi`, so
/// it is not an argument of `f`. Carriers written anywhere in the block were
/// counted, and `f(7, 0)` passed `g`'s second argument along.
#[test]
fn an_argument_written_before_an_earlier_call_is_not_passed_to_a_later_one() {
    let rdi = register(0x38, 8);
    let rsi = register(0x30, 8);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(rsi), vec![constant(0)]),
            op(1, PcodeOpcode::Call, None, vec![constant(0x2000)]),
            op(2, PcodeOpcode::Copy, Some(rdi), vec![constant(7)]),
            op(3, PcodeOpcode::Branch, None, vec![code_address(0x3000)]),
        ],
    )]);
    let code =
        render_mlil_preview(&pcode, "tail_after_call", 0x1000, &sysv_options()).expect("render");
    assert!(code.contains("sub_3000(7)"), "{code}");
}

/// `push rbp` before a call stores where a first stack argument would go
/// when nothing else moves the stack pointer, but it saves the caller's
/// register: `fcntl(fd, 3, 0)` printed with `rbp`'s value appended.
#[test]
fn a_callee_saved_push_is_not_a_stack_argument() {
    let rbp = register(0x28, 8);
    let rsp = register(0x20, 8);
    let rdi = register(0x38, 8);
    let saved = varnode(0x4f900);
    let at = |address: u64, mut op: PcodeOp| {
        op.address = address;
        op
    };
    let mut options = sysv_options();
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            // push rbp: one instruction
            at(
                0x1000,
                op(0, PcodeOpcode::Copy, Some(saved.clone()), vec![rbp]),
            ),
            at(
                0x1000,
                op(
                    1,
                    PcodeOpcode::IntSub,
                    Some(rsp.clone()),
                    vec![rsp.clone(), constant(8)],
                ),
            ),
            at(
                0x1000,
                op(2, PcodeOpcode::Store, None, vec![constant(3), rsp, saved]),
            ),
            op(3, PcodeOpcode::Copy, Some(rdi), vec![constant(5)]),
            op(4, PcodeOpcode::Call, None, vec![constant(0x2000)]),
        ]
        .into_iter()
        .chain(x64_ret_ops(5))
        .collect(),
    )]);
    let code = render_mlil_preview(&pcode, "push_save", 0x1000, &options).expect("render");
    assert!(code.contains("sub_2000(5)"), "{code}");
    // Control: a push of a register the convention does not preserve is
    // still read as an argument -- the seventh, once all six register
    // slots are filled (a stack slot never stands in for an empty one).
    options.cspec_unaffected_offsets.clear();
    let mut blocks = pcode.blocks.clone();
    let call = blocks[0]
        .ops
        .iter()
        .position(|op| op.opcode == PcodeOpcode::Call)
        .expect("call");
    let more_registers = [0x30, 0x10, 0x08, 0x80, 0x88]
        .into_iter()
        .zip(6_i64..)
        .map(|(offset, value)| {
            let mut copy = op(
                3,
                PcodeOpcode::Copy,
                Some(register(offset, 8)),
                vec![constant(value)],
            );
            copy.address = blocks[0].ops[call - 1].address;
            copy
        })
        .collect::<Vec<_>>();
    blocks[0].ops.splice(call..call, more_registers);
    let pcode = pcode_function(blocks);
    let code = render_mlil_preview(&pcode, "push_save", 0x1000, &options).expect("render");
    assert!(!code.contains("sub_2000(5, 6, 7, 8, 9, 10)"), "{code}");
    assert!(code.contains("sub_2000(5, 6, 7, 8, 9, 10, "), "{code}");
}

/// `if (n == 0) n = 1; return f(p, n);` -- one arm writes the result register
/// (`mov rax, [n]` to copy `n`), and both arms reach a join holding the call
/// and the `ret`. A call gives the join no p-code output, so the join was
/// taken for a frame-only epilogue whose return value comes from the arms:
/// that arm printed `return 1;` and the call vanished from its path.
#[test]
fn a_join_that_calls_does_not_return_the_value_an_arm_left_in_the_register() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let rdi = register(0x38, 8);
    let rsi = register(0x30, 8);
    let rax = register(0, 8);
    let ret_addr = register(0x288, 8);
    let rsp = register(0x20, 8);
    // `ret`: the return address comes off the stack, as SLEIGH lifts it.
    let ret = |seq: u32| {
        vec![
            op(
                seq,
                PcodeOpcode::Load,
                Some(ret_addr.clone()),
                vec![constant(3), rsp.clone()],
            ),
            op(
                seq + 1,
                PcodeOpcode::IntAdd,
                Some(rsp.clone()),
                vec![rsp.clone(), constant(8)],
            ),
            op(seq + 2, PcodeOpcode::Return, None, vec![ret_addr.clone()]),
        ]
    };
    let zf = register(0x206, 1);
    let mut options = test_options();
    apply_preview_cspec(&mut options);

    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![rsi.clone(), constant(0)],
                ),
                op(
                    1,
                    PcodeOpcode::BoolNegate,
                    Some(zf.clone()),
                    vec![zf.clone()],
                ),
                op(2, PcodeOpcode::CBranch, None, vec![constant(0x1020), zf]),
            ],
        ),
        // n == 0: n = 1, by way of rax
        block_at(
            0x1010,
            1,
            vec![
                op(3, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(1)]),
                op(4, PcodeOpcode::Copy, Some(rsi.clone()), vec![rax]),
            ],
        ),
        // join: return f(p, n)
        block_at(
            0x1020,
            2,
            vec![
                op(5, PcodeOpcode::Copy, Some(rdi.clone()), vec![rsi.clone()]),
                op(6, PcodeOpcode::Call, None, vec![constant(0x2000)]),
            ]
            .into_iter()
            .chain(ret(7))
            .collect(),
        ),
    ];
    blocks[0].successors = vec![1, 2];
    blocks[1].successors = vec![2];
    let pcode = pcode_function(blocks);
    let code = render_mlil_preview(&pcode, "join_call", 0x1000, &options).expect("render");
    assert!(
        !code.contains("return 1;"),
        "the arm's register value is not the return value:\n{code}"
    );
    let calls = printed_calls_of_sub_2000(&code);
    assert!(!calls.is_empty(), "the call is on every path:\n{code}");
    assert!(
        calls.iter().all(|call| call.contains("return")),
        "each path returns the call's result:\n{code}"
    );
}

/// `f(c ? 5 : 6)` returned: each arm leaves a different value in the result
/// register, and the join passes it to a call before `ret`. The join was
/// taken for a frame-only epilogue (the call gives it no p-code output) whose
/// return value comes from the arms, so each arm printed `return 5;` /
/// `return 6;` and the call vanished.
#[test]
fn a_join_that_calls_does_not_return_what_each_arm_left_in_the_register() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let rdi = register(0x38, 8);
    let rax = register(0, 8);
    let ret_addr = register(0x288, 8);
    let rsp = register(0x20, 8);
    let zf = register(0x206, 1);
    let mut options = test_options();
    apply_preview_cspec(&mut options);
    let arm = |seq: u32, start: u64, index: u32, value: i64| {
        block_at(
            start,
            index,
            vec![
                op(
                    seq,
                    PcodeOpcode::Copy,
                    Some(rax.clone()),
                    vec![constant(value)],
                ),
                op(seq + 1, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
            ],
        )
    };

    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![rdi.clone(), constant(0)],
                ),
                op(1, PcodeOpcode::CBranch, None, vec![constant(0x1020), zf]),
            ],
        ),
        arm(2, 0x1010, 1, 5),
        arm(4, 0x1020, 2, 6),
        block_at(
            0x1030,
            3,
            vec![
                op(7, PcodeOpcode::Copy, Some(rdi.clone()), vec![rax.clone()]),
                op(8, PcodeOpcode::Call, None, vec![constant(0x2000)]),
                op(
                    9,
                    PcodeOpcode::Load,
                    Some(ret_addr.clone()),
                    vec![constant(3), rsp.clone()],
                ),
                op(
                    10,
                    PcodeOpcode::IntAdd,
                    Some(rsp.clone()),
                    vec![rsp, constant(8)],
                ),
                op(11, PcodeOpcode::Return, None, vec![ret_addr]),
            ],
        ),
    ];
    blocks[0].successors = vec![1, 2];
    blocks[1].successors = vec![3];
    blocks[2].successors = vec![3];
    let pcode = pcode_function(blocks);
    let code = render_mlil_preview(&pcode, "agreed_arms", 0x1000, &options).expect("render");
    let calls = printed_calls_of_sub_2000(&code);
    assert!(
        !calls.is_empty() && calls.iter().all(|call| call.contains("return")),
        "the call's result is returned:\n{code}"
    );
}

/// Diamond: null → eax=0; non-null → CallInd result in rax. Join return must
/// prefer the call-result binding over the pre-call arg write to EAX.
#[test]
fn x64_callind_diamond_return_uses_call_result() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let rcx = register(0x8, 8);
    let rdx = register(0x10, 8);
    let r8 = register(0x80, 8);
    let eax = register(0, 4);
    let rax = register(0, 8);
    let ret_addr = register(0x288, 8);
    let zf = register(0x206, 1);
    let mut options = test_options();
    apply_preview_cspec(&mut options);

    let mut blocks = vec![
        // 0: test fp; branch
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![rcx.clone(), constant(0)],
                ),
                op(
                    1,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(0x1020), zf.clone()],
                ),
            ],
        ),
        // 1: non-null: set args, CallInd r8 (fp in r8)
        block_at(
            0x1010,
            1,
            vec![
                op(2, PcodeOpcode::Copy, Some(r8.clone()), vec![rcx.clone()]),
                op(
                    3,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![constant_sized(3, 4)],
                ),
                op(
                    4,
                    PcodeOpcode::IntZExt,
                    Some(rcx.clone()),
                    vec![eax.clone()],
                ),
                op(
                    5,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![constant_sized(4, 4)],
                ),
                op(
                    6,
                    PcodeOpcode::IntZExt,
                    Some(rdx.clone()),
                    vec![eax.clone()],
                ),
                op(7, PcodeOpcode::CallInd, None, vec![r8]),
                op(8, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
            ],
        ),
        // 2: null: eax = 0
        block_at(
            0x1020,
            2,
            vec![
                op(
                    9,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![constant_sized(0, 4)],
                ),
                op(
                    10,
                    PcodeOpcode::IntZExt,
                    Some(rax.clone()),
                    vec![eax.clone()],
                ),
                op(11, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
            ],
        ),
        // 3: return
        block_at(
            0x1030,
            3,
            vec![op(12, PcodeOpcode::Return, None, vec![ret_addr])],
        ),
    ];
    blocks[0].successors = vec![1, 2];
    blocks[1].successors = vec![3];
    blocks[2].successors = vec![3];
    let pcode = pcode_function(blocks);
    let code = render_mlil_preview(&pcode, "callind_join", 0x1000, &options).expect("render");
    eprintln!("callind_join:\n{code}");
    // Must not return the staged argument (3) as the call result path.
    assert!(
        !code.contains("return 3") && !code.contains("return 0x3"),
        "must not return staged arg as call result:\n{code}"
    );
    assert!(
        code.contains("(*)()") || code.contains("(*"),
        "expected fp call form:\n{code}"
    );
}

/// x64 O2 shape: test fp; jmp rax (BranchInd tail-call) with args in rcx/rdx.
/// Matches gcc-O2 apply_binop: `mov rax,rcx; mov ecx,edx; test rax; mov edx,r8d; jmp rax`.
#[test]
fn x64_branchind_register_fp_tail_call() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let rcx = register(0x8, 8);
    let ecx = register(0x8, 4);
    let rdx = register(0x10, 8);
    let edx = register(0x10, 4);
    let r8 = register(0x80, 8);
    let r8d = register(0x80, 4);
    let rax = register(0, 8);
    let eax = register(0, 4);
    let zf = register(0x206, 1);
    let ret_addr = register(0x288, 8);
    // SLEIGH test-reg temp (unique space) holding `rax & rax`.
    let test_tmp = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0xe0500,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let mut options = test_options();
    apply_preview_cspec(&mut options);

    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                // rax = fp (rcx); stage arg0 into ecx from edx (do not clobber rax via eax)
                op(0, PcodeOpcode::Copy, Some(rax.clone()), vec![rcx.clone()]),
                op(1, PcodeOpcode::Copy, Some(ecx.clone()), vec![edx.clone()]),
                op(
                    2,
                    PcodeOpcode::IntZExt,
                    Some(rcx.clone()),
                    vec![ecx.clone()],
                ),
                // real SLEIGH: TEST r/m64 → IntAnd tmp,reg,reg; IntEqual ZF,tmp,0
                op(
                    3,
                    PcodeOpcode::IntAnd,
                    Some(test_tmp.clone()),
                    vec![rax.clone(), rax.clone()],
                ),
                op(
                    4,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![test_tmp, constant(0)],
                ),
                op(5, PcodeOpcode::CBranch, None, vec![constant(0x1020), zf]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(6, PcodeOpcode::Copy, Some(edx.clone()), vec![r8d.clone()]),
                op(7, PcodeOpcode::IntZExt, Some(rdx.clone()), vec![edx]),
                op(8, PcodeOpcode::BranchInd, None, vec![rax]),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(9, PcodeOpcode::Copy, Some(eax), vec![constant_sized(0, 4)]),
                op(10, PcodeOpcode::Return, None, vec![ret_addr]),
            ],
        ),
    ];
    blocks[0].successors = vec![1, 2];
    let pcode = pcode_function(blocks);
    let code = render_mechanical_preview(&pcode, "tail_fp", 0x1000, &options).expect("render");
    eprintln!("tail_fp:\n{code}");
    assert!(
        !code.contains("__fission_branchind"),
        "must not leave opaque branchind:\n{code}"
    );
    assert!(
        code.contains("(*)()") || code.contains("(*"),
        "expected fp tail-call form:\n{code}"
    );
    // Null-check must be on the fp (param_1), not the staged arg (param_2).
    assert!(
        code.contains("if (param_1)")
            || code.contains("if(param_1)")
            || code.contains("if (!param_1)")
            || code.contains("if(!param_1)"),
        "expected null-check on param_1 fp after rcx clobber:\n{code}"
    );
    assert!(
        !code.contains("if (param_2)") && !code.contains("if(param_2)"),
        "must not null-check staged arg param_2:\n{code}"
    );
    // Args must be the staged sources (param_2, param_3), not the ABI slot
    // names of the destinations (param_1 / overwritten rcx). `edx` is
    // written again after the copy, so the first argument is read through
    // `rcx`, the zero-extension of the copied `edx`.
    assert!(
        code.contains("param_2, param_3)"),
        "expected first staged arg param_2:\n{code}"
    );
    assert!(
        code.contains("param_3)"),
        "expected second staged arg param_3:\n{code}"
    );
    // Target is original rcx (param_1).
    assert!(
        code.contains("(*)())(param_1)")
            || code.contains("(*)(param_1)")
            || code.contains(")(param_1))("),
        "expected call through param_1 fp:\n{code}"
    );
}

/// m32-O0 shape: stage cdecl args at [esp]/[esp+4], CallInd through unique fp,
/// then return EAX which must bind the call result.
#[test]
fn x86_32_callind_esp_staged_args_and_eax_result() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;
    use crate::midend::support::CallingConvention;

    let eax = register(0x0, 4);
    let esp = register(0x10, 4);
    let mut options = test_options();
    options.calling_convention = CallingConvention::X86_32;
    options.is_64bit = false;
    options.pointer_size = 4;
    options.format = "PE32".to_string();
    options.pe_x64_only = false;
    apply_preview_cspec(&mut options);

    let tmp_ptr = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x7600,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let tmp_val = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0xa300,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let target = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x63500,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    // Same instruction address for micro-ops (real SLEIGH), distinct across insns.
    let ops = vec![
        // insn 0x1010: mov [esp+4], 4
        PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::IntAdd,
            address: 0x1010,
            output: Some(tmp_ptr.clone()),
            inputs: vec![esp.clone(), constant_sized(4, 4)],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 1,
            opcode: PcodeOpcode::Copy,
            address: 0x1010,
            output: Some(tmp_val.clone()),
            inputs: vec![constant_sized(4, 4)],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 2,
            opcode: PcodeOpcode::Store,
            address: 0x1010,
            output: None,
            inputs: vec![constant_sized(3, 4), tmp_ptr.clone(), tmp_val.clone()],
            asm_mnemonic: None,
        },
        // insn 0x1020: mov [esp], 3
        PcodeOp {
            seq_num: 3,
            opcode: PcodeOpcode::Copy,
            address: 0x1020,
            output: Some(tmp_val.clone()),
            inputs: vec![constant_sized(3, 4)],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 4,
            opcode: PcodeOpcode::Store,
            address: 0x1020,
            output: None,
            inputs: vec![constant_sized(3, 4), esp.clone(), tmp_val.clone()],
            asm_mnemonic: None,
        },
        // insn 0x1030: callind eax (target unique ← eax)
        PcodeOp {
            seq_num: 5,
            opcode: PcodeOpcode::Copy,
            address: 0x1030,
            output: Some(target.clone()),
            inputs: vec![eax.clone()],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 6,
            opcode: PcodeOpcode::CallInd,
            address: 0x1030,
            output: None,
            inputs: vec![target],
            asm_mnemonic: None,
        },
        // insn 0x1040: ret
        PcodeOp {
            seq_num: 7,
            opcode: PcodeOpcode::Return,
            address: 0x1040,
            output: None,
            inputs: vec![register(0x288, 4)],
            asm_mnemonic: None,
        },
    ];
    let pcode = pcode_function(vec![block_at(0x1000, 0, ops)]);
    let code = render_mlil_preview(&pcode, "callind32", 0x1000, &options).expect("render");
    eprintln!("callind32:\n{code}");
    assert!(
        code.contains("(*)()") || code.contains("(*"),
        "expected fp call form:\n{code}"
    );
    assert!(
        code.contains("3") && code.contains("4"),
        "expected staged stack args 3,4:\n{code}"
    );
    assert!(
        code.contains(" = ((uint (*)())(eax))(3, 4);") || code.contains("return (("),
        "expected the call result bound to a variable or returned:\n{code}"
    );
    assert!(
        !code.contains("local_0 ="),
        "esp staged stores must not materialize as local_0:\n{code}"
    );
}

/// PE base-relocation use-sites can be recorded without a symbol name.  Such
/// an empty marker must not turn a dynamic constructor-table load into the
/// invalid `&` expression; the loaded pointer stays an opaque indirect-call
/// target with its table lookup intact.
#[test]
fn x86_32_callind_constructor_table_ignores_unnamed_relocation_marker() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;
    use crate::midend::support::CallingConvention;

    let ebx = register(0x0c, 4);
    let scaled = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x3000,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let table_ptr = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x3100,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let loaded_target = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x3200,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let call_target = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x3300,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let mut options = test_options();
    options.calling_convention = CallingConvention::X86_32;
    options.is_64bit = false;
    options.pointer_size = 4;
    options.format = "PE32".to_string();
    options.pe_x64_only = false;
    options
        .global_names
        .insert(0x2000, "ctor_table".to_string());
    options.global_sizes.insert(0x2000, 0x20);
    // The PE loader retains unnamed base-relocation use-sites as empty
    // strings so they remain available as relocation markers.
    options.relocation_names.insert(0x1005, String::new());
    apply_preview_cspec(&mut options);

    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntMult,
                Some(scaled.clone()),
                vec![ebx, constant_sized(4, 4)],
            ),
            op(
                1,
                PcodeOpcode::IntAdd,
                Some(table_ptr.clone()),
                vec![constant_sized(0x2000, 4), scaled],
            ),
            PcodeOp {
                seq_num: 5,
                opcode: PcodeOpcode::Load,
                address: 0x1005,
                output: Some(loaded_target.clone()),
                inputs: vec![constant_sized(3, 4), table_ptr],
                asm_mnemonic: None,
            },
            op(
                6,
                PcodeOpcode::Copy,
                Some(call_target.clone()),
                vec![loaded_target],
            ),
            op(7, PcodeOpcode::CallInd, None, vec![call_target]),
            op(8, PcodeOpcode::Return, None, vec![register(0x288, 4)]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "callind_ctor_table", 0x1000, &options)
        .expect("render constructor-table callind");
    eprintln!("callind_ctor_table:\n{code}");
    assert!(
        code.contains("ctor_table"),
        "the indirect target must retain the table expression:\n{code}"
    );
    assert!(
        !code.contains("= &;") && !code.contains("((uint (*)(...))(&))()"),
        "an unnamed relocation marker must not become an empty address:\n{code}"
    );
    assert!(
        code.contains("(*") || code.contains("__fission_callind_opaque"),
        "the loaded target must remain an indirect call surface:\n{code}"
    );
}

/// m32-O0 residual: stage via EAX from [ebp+c]/[ebp+10], then reload EAX with
/// the fp from [ebp+8] before CallInd. Args must stay param_2/param_3, not
/// rewrite through live EAX to param_1.
#[test]
fn x86_32_callind_staged_args_prefer_stack_param_not_live_eax() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;
    use crate::midend::support::CallingConvention;

    let eax = register(0x0, 4);
    let esp = register(0x10, 4);
    let ebp = register(0x14, 4);
    let mut options = test_options();
    options.calling_convention = CallingConvention::X86_32;
    options.is_64bit = false;
    options.pointer_size = 4;
    options.format = "PE32".to_string();
    options.pe_x64_only = false;
    apply_preview_cspec(&mut options);

    let addr = |off| Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: off,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let tmp_addr = addr(0x6600);
    let tmp_load = addr(0x17200);
    let tmp_val = addr(0xa300);
    let tmp_ptr = addr(0x7600);
    let target = addr(0x63500);
    let space = constant_sized(3, 4);

    let ops = vec![
        // prologue: push ebp; mov ebp, esp → frame pointer established.
        // The `push ebp` matters, not just cosmetically: `resolve_stack_
        // address_inner`'s bare-`ebp` shortcut derives its bias from
        // `infer_entry_stack_layout`'s tracked `rsp_delta` at the point
        // `mov ebp, esp` runs, calibrated so the *real* x86-32 `push ebp;
        // mov ebp, esp` idiom this test's own doc comment claims to model
        // ("m32-O0 residual") reproduces `ebp+0x8`/`0xc`/`0x10` resolving
        // to the same param indices as before that bias tracking existed.
        // Omitting the push (rsp_delta==0 at the `mov`) shifts every
        // offset below by one pointer-size and breaks the param_2/param_3
        // assertions -- not a bug in the bias fix, just this test's
        // synthetic prologue skipping a real instruction its own comment
        // says it's modeling.
        PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::IntSub,
            address: 0x0ffc,
            output: Some(esp.clone()),
            inputs: vec![esp.clone(), constant_sized(4, 4)],
            asm_mnemonic: Some("PUSH EBP".into()),
        },
        PcodeOp {
            seq_num: 1,
            opcode: PcodeOpcode::Copy,
            address: 0x1000,
            output: Some(ebp.clone()),
            inputs: vec![esp.clone()],
            asm_mnemonic: Some("MOV EBP,ESP".into()),
        },
        // mov eax, [ebp+0x10] ; mov [esp+4], eax   → arg1 = param_3
        PcodeOp {
            seq_num: 2,
            opcode: PcodeOpcode::IntAdd,
            address: 0x1010,
            output: Some(tmp_addr.clone()),
            inputs: vec![ebp.clone(), constant_sized(0x10, 4)],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 3,
            opcode: PcodeOpcode::Load,
            address: 0x1010,
            output: Some(tmp_load.clone()),
            inputs: vec![space.clone(), tmp_addr.clone()],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 4,
            opcode: PcodeOpcode::Copy,
            address: 0x1010,
            output: Some(eax.clone()),
            inputs: vec![tmp_load.clone()],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 5,
            opcode: PcodeOpcode::IntAdd,
            address: 0x1014,
            output: Some(tmp_ptr.clone()),
            inputs: vec![esp.clone(), constant_sized(4, 4)],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 6,
            opcode: PcodeOpcode::Copy,
            address: 0x1014,
            output: Some(tmp_val.clone()),
            inputs: vec![eax.clone()],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 7,
            opcode: PcodeOpcode::Store,
            address: 0x1014,
            output: None,
            inputs: vec![space.clone(), tmp_ptr.clone(), tmp_val.clone()],
            asm_mnemonic: None,
        },
        // mov eax, [ebp+0xc] ; mov [esp], eax   → arg0 = param_2
        PcodeOp {
            seq_num: 8,
            opcode: PcodeOpcode::IntAdd,
            address: 0x1020,
            output: Some(tmp_addr.clone()),
            inputs: vec![ebp.clone(), constant_sized(0xc, 4)],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 9,
            opcode: PcodeOpcode::Load,
            address: 0x1020,
            output: Some(tmp_load.clone()),
            inputs: vec![space.clone(), tmp_addr.clone()],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 10,
            opcode: PcodeOpcode::Copy,
            address: 0x1020,
            output: Some(eax.clone()),
            inputs: vec![tmp_load.clone()],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 11,
            opcode: PcodeOpcode::Copy,
            address: 0x1024,
            output: Some(tmp_val.clone()),
            inputs: vec![eax.clone()],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 12,
            opcode: PcodeOpcode::Store,
            address: 0x1024,
            output: None,
            inputs: vec![space.clone(), esp.clone(), tmp_val.clone()],
            asm_mnemonic: None,
        },
        // mov eax, [ebp+8] ; call eax   → fp = param_1
        PcodeOp {
            seq_num: 13,
            opcode: PcodeOpcode::IntAdd,
            address: 0x1030,
            output: Some(tmp_addr.clone()),
            inputs: vec![ebp.clone(), constant_sized(0x8, 4)],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 14,
            opcode: PcodeOpcode::Load,
            address: 0x1030,
            output: Some(tmp_load.clone()),
            inputs: vec![space.clone(), tmp_addr.clone()],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 15,
            opcode: PcodeOpcode::Copy,
            address: 0x1030,
            output: Some(eax.clone()),
            inputs: vec![tmp_load.clone()],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 16,
            opcode: PcodeOpcode::Copy,
            address: 0x1034,
            output: Some(target.clone()),
            inputs: vec![eax.clone()],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 17,
            opcode: PcodeOpcode::CallInd,
            address: 0x1034,
            output: None,
            inputs: vec![target],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 18,
            opcode: PcodeOpcode::Return,
            address: 0x1040,
            output: None,
            inputs: vec![register(0x288, 4)],
            asm_mnemonic: None,
        },
    ];
    let pcode = pcode_function(vec![block_at(0x1000, 0, ops)]);
    let code = render_mlil_preview(&pcode, "callind32_params", 0x1000, &options).expect("render");
    eprintln!("callind32_params:\n{code}");
    assert!(
        code.contains("(*)()") || code.contains("(*"),
        "expected fp call form:\n{code}"
    );
    // Frozen stack-param surface: arg0=param_2, arg1=param_3 (not live EAX/param_1).
    assert!(
        code.contains("(param_2, param_3)")
            || code.contains("(param_2,param_3)")
            || (code.contains("param_2")
                && code.contains("param_3)")
                && !code.contains("(param_1, param_3)")),
        "expected staged args param_2,param_3:\n{code}"
    );
    assert!(
        !code.contains("(param_1, param_3)") && !code.contains("(param_1,param_3)"),
        "must not rewrite arg0 to param_1 after EAX reload:\n{code}"
    );
}

/// x86 CDQ + IDIV remainder: Piece(sign_fill, low) then IntSRem → low % div (signed).
#[test]
fn cdq_piece_int_srem_uses_low_half_only() {
    use crate::PcodeFunction;
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let eax = register(0x0, 4);
    let edx = register(0x8, 4);
    let wide = varnode(0x500);
    let mut wide = wide;
    wide.size = 8;
    let mut rem = varnode(0x508);
    rem.size = 4;
    let divisor = register(0x10, 4);
    let mut options = crate::midend::MlilPreviewOptions::default();
    options.is_64bit = true;
    options.pointer_size = 8;
    apply_preview_cspec(&mut options);

    let block = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntSRight,
                Some(edx.clone()),
                vec![eax.clone(), constant_sized(31, 4)],
            ),
            op(
                1,
                PcodeOpcode::Piece,
                Some(wide.clone()),
                vec![edx.clone(), eax.clone()],
            ),
            op(
                2,
                PcodeOpcode::IntSRem,
                Some(rem.clone()),
                vec![wide, divisor],
            ),
            op(3, PcodeOpcode::Return, None, vec![constant(0), rem]),
        ],
    );
    let pcode = PcodeFunction {
        blocks: vec![block],
    };
    let code = render_mlil_preview(&pcode, "srem_cdq", 0x1000, &options).expect("preview");
    assert!(code.contains('%'), "expected remainder form:\n{code}");
    assert!(
        !code.contains("<< 32") && !code.contains("<<32"),
        "CDQ piece dividend must collapse:\n{code}"
    );
}

/// `IntSExt` must state its sign extension in the tree: a cast to a wider signed
/// type extends by the *operand's* signedness, so the operand is viewed at its
/// own signed width first. A `uint` (or a `u32` constant with bit 31 set) cast
/// straight to `long long` would zero-extend.
#[test]
fn int_sext_views_its_source_as_signed_at_the_input_width() {
    let eax = register(0x0, 4);
    let low = unique_sized(0x500, 4);
    let mut wide = varnode(0x510);
    wide.size = 8;
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntOr,
                Some(low.clone()),
                vec![eax, constant_sized(0x9249_2493, 4)],
            ),
            op(1, PcodeOpcode::IntSExt, Some(wide.clone()), vec![low]),
            op(
                2,
                PcodeOpcode::Return,
                None,
                vec![constant(0), wide.clone()],
            ),
        ],
    )]);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 2,
    });
    let lowered = builder
        .lower_varnode(&wide, &mut HashSet::default())
        .expect("lower the sign-extended value");
    let i64_ty = NirType::Int {
        bits: 64,
        signed: true,
    };
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let PreHirExpr::Cast { ty, expr } = &lowered else {
        panic!("expected the widening cast: {lowered:?}");
    };
    assert_eq!(*ty, i64_ty, "{lowered:?}");
    assert!(
        matches!(expr.as_ref(), PreHirExpr::Cast { ty, .. } if *ty == i32_ty),
        "the operand must be viewed as a signed 32-bit value before widening: {lowered:?}"
    );
}

/// A SUBPIECE of a sign extension has the upper sign bits, but INT_ZEXT
/// must discard anything outside that SUBPIECE's own width.
#[test]
fn int_zext_views_signed_subpiece_as_unsigned_at_its_own_width() {
    let wide = unique_sized(0x500, 8);
    let high = unique_sized(0x510, 4);
    let result = unique_sized(0x520, 8);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntSExt,
                Some(wide.clone()),
                vec![register(0x38, 4)],
            ),
            op(
                1,
                PcodeOpcode::SubPiece,
                Some(high.clone()),
                vec![wide, constant_sized(4, 4)],
            ),
            op(2, PcodeOpcode::IntZExt, Some(result.clone()), vec![high]),
            op(
                3,
                PcodeOpcode::Return,
                None,
                vec![constant(0), result.clone()],
            ),
        ],
    )]);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 3,
    });
    let lowered = builder
        .lower_varnode(&result, &mut HashSet::default())
        .expect("lower the zero-extended subpiece");
    let PreHirExpr::Cast { ty, expr } = &lowered else {
        panic!("expected widening cast: {lowered:?}");
    };
    assert_eq!(*ty, type_from_size(8, false));
    assert!(
        matches!(expr.as_ref(), PreHirExpr::Cast { ty, .. } if *ty == type_from_size(4, false)),
        "zero-extension needs the unsigned source-width view: {lowered:?}"
    );
}

/// `rax = zext(eax)` widens a register into itself: the storage already has
/// the lane's width, and a source-width cast there would hide the idiom from
/// the register-width merge (a CMOV's untaken path then reads a signed lane
/// without its zero extension).
#[test]
fn int_zext_of_a_register_into_itself_stays_a_plain_widening() {
    let rax = register(0x0, 8);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntXor,
                Some(register(0x0, 4)),
                vec![register(0x38, 4), constant_sized(0x55, 4)],
            ),
            op(
                1,
                PcodeOpcode::IntZExt,
                Some(rax.clone()),
                vec![register(0x0, 4)],
            ),
            op(2, PcodeOpcode::Return, None, vec![constant(0), rax.clone()]),
        ],
    )]);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 2,
    });
    let lowered = builder
        .lower_varnode(&rax, &mut HashSet::default())
        .expect("lower the widened register");
    let PreHirExpr::Cast { ty, expr } = &lowered else {
        panic!("expected widening cast: {lowered:?}");
    };
    assert_eq!(*ty, type_from_size(8, false));
    assert!(
        !matches!(expr.as_ref(), PreHirExpr::Cast { .. }),
        "a register widened into itself needs no source-width cast: {lowered:?}"
    );
}

fn render_x64(ops: Vec<PcodeOp>, name: &str) -> String {
    let pcode = pcode_function(vec![block_at(0x1000, 0, ops)]);
    render_mlil_preview(&pcode, name, 0x1000, &test_options()).expect("preview")
}

/// The real `smull` / one-operand `imul r32` shape, end to end: a 32-bit
/// constant with bit 31 set, sign-extended and multiplied at 64 bits, prints
/// as the negative constant the p-code extends it to.
#[test]
fn signed_widening_multiply_prints_its_sign_extended_constant() {
    let c = unique_sized(0x500, 4);
    let a_wide = unique_sized(0x510, 8);
    let c_wide = unique_sized(0x520, 8);
    let prod = unique_sized(0x530, 8);
    let code = render_x64(
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(c.clone()),
                vec![constant_sized(0x9249_2493, 4)],
            ),
            op(
                1,
                PcodeOpcode::IntSExt,
                Some(a_wide.clone()),
                vec![register(0x38, 4)],
            ),
            op(2, PcodeOpcode::IntSExt, Some(c_wide.clone()), vec![c]),
            op(
                3,
                PcodeOpcode::IntMult,
                Some(prod.clone()),
                vec![a_wide, c_wide],
            ),
            op(4, PcodeOpcode::Return, None, vec![constant(0), prod]),
        ],
        "smull_shape",
    );
    assert!(code.contains("-1840700269"), "{code}");
    assert!(!code.contains("2454267027"), "{code}");
}

/// Negative control: `INT_ZEXT` of a folded 32-bit result with bit 31 set stays
/// the zero-extended value.
#[test]
fn zero_extension_of_a_folded_constant_stays_unsigned() {
    let low = unique_sized(0x500, 4);
    let wide = unique_sized(0x510, 8);
    let code = render_x64(
        vec![
            op(
                0,
                PcodeOpcode::IntAdd,
                Some(low.clone()),
                vec![constant_sized(0x7fff_ffff, 4), constant_sized(1, 4)],
            ),
            op(1, PcodeOpcode::IntZExt, Some(wide.clone()), vec![low]),
            op(
                2,
                PcodeOpcode::Store,
                None,
                vec![constant_sized(3, 4), register(0x08, 8), wide],
            ),
            op(3, PcodeOpcode::Return, None, vec![constant(0)]),
        ],
        "zext_fold",
    );
    assert!(code.contains("= 2147483648"), "{code}");
    assert!(!code.contains("-2147483648"), "{code}");
}

/// SLEIGH idiv form: IntSExt → SubPiece(hi) → (ZExt(hi)<<32)|ZExt(lo) → IntSRem.
#[test]
fn cdq_sext_subpiece_or_int_srem_uses_low_half_only() {
    use crate::PcodeFunction;
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let eax = register(0x0, 4);
    let edx = register(0x8, 4);
    let mut sext = varnode(0x510);
    sext.size = 8;
    let mut hi_z = varnode(0x518);
    hi_z.size = 8;
    let mut lo_z = varnode(0x520);
    lo_z.size = 8;
    let mut shifted = varnode(0x528);
    shifted.size = 8;
    let mut wide = varnode(0x530);
    wide.size = 8;
    let mut rem = varnode(0x538);
    rem.size = 8;
    let mut div_sext = varnode(0x540);
    div_sext.size = 8;
    let divisor = register(0x10, 4);

    let mut options = crate::midend::MlilPreviewOptions::default();
    options.is_64bit = true;
    options.pointer_size = 8;
    apply_preview_cspec(&mut options);

    let block = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntSExt,
                Some(sext.clone()),
                vec![eax.clone()],
            ),
            op(
                1,
                PcodeOpcode::SubPiece,
                Some(edx.clone()),
                vec![sext, constant_sized(4, 4)],
            ),
            op(
                2,
                PcodeOpcode::IntZExt,
                Some(hi_z.clone()),
                vec![edx.clone()],
            ),
            op(
                3,
                PcodeOpcode::IntLeft,
                Some(shifted.clone()),
                vec![hi_z, constant_sized(0x20, 4)],
            ),
            op(
                4,
                PcodeOpcode::IntZExt,
                Some(lo_z.clone()),
                vec![eax.clone()],
            ),
            op(
                5,
                PcodeOpcode::IntOr,
                Some(wide.clone()),
                vec![shifted, lo_z],
            ),
            op(
                6,
                PcodeOpcode::IntSExt,
                Some(div_sext.clone()),
                vec![divisor],
            ),
            op(
                7,
                PcodeOpcode::IntSRem,
                Some(rem.clone()),
                vec![wide, div_sext],
            ),
            op(8, PcodeOpcode::Return, None, vec![constant(0), rem]),
        ],
    );
    let pcode = PcodeFunction {
        blocks: vec![block],
    };
    let code = render_mlil_preview(&pcode, "srem_cdq_or", 0x1000, &options).expect("preview");
    assert!(code.contains('%'), "expected remainder form:\n{code}");
    assert!(
        !code.contains("<< 32") && !code.contains("<<32") && !code.contains("|"),
        "CDQ Or/Shl dividend must collapse:\n{code}"
    );
}

/// Real SLEIGH path: register edx high half + Copy of wide before SRem.
#[test]
fn cdq_or_via_copy_of_wide_still_collapses_srem() {
    use crate::PcodeFunction;
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let eax = register(0x0, 4);
    let edx = register(0x8, 4);
    let mut sext = varnode(0x610);
    sext.size = 8;
    let mut hi_z = varnode(0x618);
    hi_z.size = 8;
    let mut lo_z = varnode(0x620);
    lo_z.size = 8;
    let mut shifted = varnode(0x628);
    shifted.size = 8;
    let mut wide = varnode(0x630);
    wide.size = 8;
    let mut wide_copy = varnode(0x638);
    wide_copy.size = 8;
    let mut rem = varnode(0x640);
    rem.size = 8;
    let mut div_sext = varnode(0x648);
    div_sext.size = 8;
    let divisor = register(0x10, 4);

    let mut options = crate::midend::MlilPreviewOptions::default();
    options.is_64bit = true;
    options.pointer_size = 8;
    apply_preview_cspec(&mut options);

    let block = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntSExt,
                Some(sext.clone()),
                vec![eax.clone()],
            ),
            op(
                1,
                PcodeOpcode::SubPiece,
                Some(edx.clone()),
                vec![sext, constant_sized(4, 4)],
            ),
            op(
                2,
                PcodeOpcode::IntZExt,
                Some(hi_z.clone()),
                vec![edx.clone()],
            ),
            op(
                3,
                PcodeOpcode::IntLeft,
                Some(shifted.clone()),
                vec![hi_z, constant_sized(0x20, 4)],
            ),
            op(
                4,
                PcodeOpcode::IntZExt,
                Some(lo_z.clone()),
                vec![eax.clone()],
            ),
            op(
                5,
                PcodeOpcode::IntOr,
                Some(wide.clone()),
                vec![shifted, lo_z],
            ),
            op(6, PcodeOpcode::Copy, Some(wide_copy.clone()), vec![wide]),
            op(
                7,
                PcodeOpcode::IntSExt,
                Some(div_sext.clone()),
                vec![divisor],
            ),
            op(
                8,
                PcodeOpcode::IntSRem,
                Some(rem.clone()),
                vec![wide_copy, div_sext],
            ),
            op(9, PcodeOpcode::Return, None, vec![constant(0), rem]),
        ],
    );
    let pcode = PcodeFunction {
        blocks: vec![block],
    };
    let code = render_mlil_preview(&pcode, "srem_cdq_copy", 0x1000, &options).expect("preview");
    assert!(code.contains('%'), "expected remainder form:\n{code}");
    assert!(
        !code.contains("<< 32") && !code.contains("<<32") && !code.contains('|'),
        "Copy-of-wide CDQ dividend must collapse:\n{code}"
    );
}

/// Windows TEB access via the `gs:` segment (x64): `mov reg, gs:0x60` lifts
/// as `IntAdd(GS_OFFSET, const(0x60))` then `Load` of that address --
/// confirmed against a real `x86_64-w64-mingw32-gcc` build compiling
/// `movq %gs:0x60, %rax` (the classic `TEB.ProcessEnvironmentBlock`
/// access, the first hop of the `PEB.BeingDebugged` anti-debug check).
/// `GS_OFFSET` is a real SLEIGH register at register-space offset `0x118`
/// (`crates/fission-sleigh/specs/languages/x86/ia.sinc`: `FS_OFFSET`/`GS_OFFSET`
/// declared as a 2-entry array starting at `0x110`, `GS_OFFSET` = second
/// entry = `0x110 + 8` on a 64-bit build).
#[test]
fn gs_relative_teb_field_gets_descriptive_name() {
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;

    let gs_offset = register(0x118, 8);
    let teb_field_addr = varnode(0x9200);
    let loaded = varnode(0x9300);

    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntAdd,
                Some(teb_field_addr.clone()),
                vec![gs_offset, constant_sized(0x60, 8)],
            ),
            op(
                1,
                PcodeOpcode::Load,
                Some(loaded.clone()),
                vec![constant_sized(3, 8), teb_field_addr],
            ),
            op(2, PcodeOpcode::Return, None, vec![constant(0), loaded]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "gs_teb_access", 0x1000, &options).expect("render");
    eprintln!("gs_teb_access:\n{code}");
    assert!(
        code.contains("teb_ProcessEnvironmentBlock"),
        "expected a descriptive TEB field name, not raw gs_offset arithmetic:\n{code}"
    );
    assert!(
        !code.contains("undefined"),
        "TEB field access must not degrade return-type inference to `undefined`:\n{code}"
    );
}

/// The classic anti-debug check chain doesn't stop at
/// `TEB.ProcessEnvironmentBlock` -- it dereferences that pointer and reads
/// `PEB.BeingDebugged` two bytes in: `gs:0x60` (load the PEB pointer),
/// `+ 0x2` (address of `BeingDebugged`), then a byte `Load`. Confirmed
/// this is exactly how a real `x86_64-w64-mingw32-gcc`-compiled
/// `NtCurrentTeb()->ProcessEnvironmentBlock->BeingDebugged` lowers.
#[test]
fn gs_relative_peb_being_debugged_gets_descriptive_name() {
    let mut options = test_options();
    options.calling_convention = CallingConvention::WindowsX64;

    let gs_offset = register(0x118, 8);
    let teb_field_addr = varnode(0x9200);
    let peb_ptr = varnode(0x9300);
    let being_debugged_addr = varnode(0x9400);
    let loaded = varnode(0x9500);

    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntAdd,
                Some(teb_field_addr.clone()),
                vec![gs_offset, constant_sized(0x60, 8)],
            ),
            op(
                1,
                PcodeOpcode::Load,
                Some(peb_ptr.clone()),
                vec![constant_sized(3, 8), teb_field_addr],
            ),
            op(
                2,
                PcodeOpcode::IntAdd,
                Some(being_debugged_addr.clone()),
                vec![peb_ptr, constant_sized(0x2, 8)],
            ),
            op(
                3,
                PcodeOpcode::Load,
                Some(loaded.clone()),
                vec![constant_sized(3, 8), being_debugged_addr],
            ),
            op(4, PcodeOpcode::Return, None, vec![constant(0), loaded]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "is_debugged", 0x1000, &options).expect("render");
    eprintln!("is_debugged:\n{code}");
    assert!(
        code.contains("peb_BeingDebugged"),
        "expected a descriptive PEB.BeingDebugged name, not raw pointer-chasing arithmetic:\n{code}"
    );
    assert!(
        !code.contains("undefined"),
        "PEB field access must not degrade return-type inference to `undefined`:\n{code}"
    );
}

/// `FLOAT_NEG`/`FLOAT_SQRT`/`FLOAT_CEIL`/`FLOAT_FLOOR`/`FLOAT_ROUND`/
/// `FLOAT_TRUNC` previously had no lowering handler at all, hitting the
/// generic "unsupported pcode pattern" fallback and failing the *whole
/// function's* decompilation outright -- confirmed via a real
/// `i686-w64-mingw32-gcc -mfpmath=387` fixture using `fabs()` (a sibling
/// opcode in the same previously-unhandled group, added alongside these)
/// that a hard crash became a real, working decompile once these were
/// added. `FLOAT_TRUNC` is specifically *not* `trunc()`: Ghidra's own
/// `TypeOpFloatTrunc` declares output metatype `TYPE_INT`, input
/// `TYPE_FLOAT` (a truncating float-to-int conversion, i.e. `(int)x`),
/// unlike `CEIL`/`FLOOR`/`ROUND`, which stay float-to-float and are
/// rendered under their real `<math.h>` names.
#[test]
fn float_unary_opcodes_all_lower_without_falling_back_to_unsupported() {
    let options = test_options();

    let x = varnode(0x9000);
    let neg = varnode(0x9100);
    let sqrt_v = varnode(0x9200);
    let ceil_v = varnode(0x9300);
    let floor_v = varnode(0x9400);
    let round_v = varnode(0x9500);
    let trunc_v = varnode(0x9600);

    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::FloatNeg, Some(neg.clone()), vec![x]),
            op(1, PcodeOpcode::FloatSqrt, Some(sqrt_v.clone()), vec![neg]),
            op(
                2,
                PcodeOpcode::FloatCeil,
                Some(ceil_v.clone()),
                vec![sqrt_v],
            ),
            op(
                3,
                PcodeOpcode::FloatFloor,
                Some(floor_v.clone()),
                vec![ceil_v],
            ),
            op(
                4,
                PcodeOpcode::FloatRound,
                Some(round_v.clone()),
                vec![floor_v],
            ),
            op(
                5,
                PcodeOpcode::FloatTrunc,
                Some(trunc_v.clone()),
                vec![round_v],
            ),
            op(6, PcodeOpcode::Return, None, vec![constant(0), trunc_v]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "float_unary_ops", 0x1000, &options).expect("render");
    eprintln!("float_unary_ops:\n{code}");
    assert!(
        !code.to_lowercase().contains("unsupported"),
        "every FLOAT_* unary opcode should lower cleanly, not fall back to \
         an unsupported-pattern marker:\n{code}"
    );
    assert!(code.contains("sqrt("), "{code}");
    assert!(code.contains("ceil("), "{code}");
    assert!(code.contains("floor("), "{code}");
    assert!(code.contains("round("), "{code}");
    assert!(
        !code.contains("trunc("),
        "FLOAT_TRUNC is a float-to-int conversion, not a call to trunc():\n{code}"
    );
}

#[test]
fn single_precision_operations_take_the_single_precision_names() {
    for (opcode, name) in [
        (PcodeOpcode::FloatAbs, "fabs"),
        (PcodeOpcode::FloatSqrt, "sqrt"),
        (PcodeOpcode::FloatCeil, "ceil"),
        (PcodeOpcode::FloatFloor, "floor"),
        (PcodeOpcode::FloatRound, "round"),
    ] {
        for (size, suffix) in [(4, "f("), (8, "(")] {
            let sized = |offset| Varnode {
                size,
                ..varnode(offset)
            };
            let pcode = pcode_function(vec![block_at(
                0x1000,
                0,
                vec![
                    op(0, opcode, Some(sized(0x9100)), vec![sized(0x9000)]),
                    op(
                        1,
                        PcodeOpcode::Return,
                        None,
                        vec![constant(0), sized(0x9100)],
                    ),
                ],
            )]);
            let code = render_mlil_preview(&pcode, "float_unary", 0x1000, &test_options())
                .expect("render");
            let expected = format!("{name}{suffix}");
            assert!(code.contains(&expected), "{size} bytes: {expected}\n{code}");
        }
    }
}

#[test]
fn comparison_storage_view_preserves_read_width_without_narrowing_carrier() {
    let pcode = pcode_function(vec![]);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    for (name, ty) in [
        (
            "carrier",
            NirType::Int {
                bits: 64,
                signed: false,
            },
        ),
        ("address_carrier", NirType::Ptr(Box::new(NirType::Unknown))),
        (
            "narrow",
            NirType::Int {
                bits: 32,
                signed: false,
            },
        ),
    ] {
        builder.temps.insert(
            name.into(),
            PreHirBinding {
                name: name.into(),
                ty,
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
        );
    }
    for name in ["carrier", "address_carrier"] {
        for signed in [false, true] {
            let expr =
                builder.coerce_integer_storage_view(PreHirExpr::Var(name.into()), 32, signed);
            assert!(
                matches!(expr, PreHirExpr::Cast { ty: NirType::Int { bits: 32, signed: s }, .. } if s == signed)
            );
        }
    }
    assert!(matches!(
        builder.temps["carrier"].ty,
        NirType::Int { bits: 64, .. }
    ));
    assert!(matches!(
        builder.temps["address_carrier"].ty,
        NirType::Ptr(_)
    ));
    for name in ["carrier", "address_carrier", "unknown"] {
        let input = PreHirExpr::Var(name.into());
        assert_eq!(
            builder.coerce_integer_storage_view(input.clone(), 64, false),
            input
        );
    }
    let input = PreHirExpr::Var("narrow".into());
    assert_eq!(
        builder.coerce_integer_storage_view(input.clone(), 32, false),
        input
    );
    assert!(matches!(
        builder.coerce_integer_storage_view(input, 32, true),
        PreHirExpr::Cast {
            ty: NirType::Int {
                bits: 32,
                signed: true
            },
            ..
        }
    ));
}

#[test]
fn comparison_storage_view_survives_future_carrier_widening() {
    let pcode = pcode_function(vec![]);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let low = register(0, 4);
    let wide = register(0, 8);
    let name = builder
        .sla_hw_name(wide.offset, wide.size)
        .expect("carrier model");
    builder.temps.insert(
        name.clone(),
        PreHirBinding {
            name: name.clone(),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
            surface_type_name: None,
            origin: None,
            initializer: None,
        },
    );
    let input = PreHirExpr::Var(name.clone());
    let read = builder.coerce_varnode_storage_view(input.clone(), &low, false);
    builder.temps.get_mut(&name).unwrap().ty = NirType::Int {
        bits: 64,
        signed: false,
    };
    assert!(matches!(
        read,
        PreHirExpr::Cast {
            ty: NirType::Int {
                bits: 32,
                signed: false
            },
            ..
        }
    ));
    assert_eq!(
        builder.coerce_varnode_storage_view(input.clone(), &wide, false),
        input
    );
}

#[test]
fn narrow_subtraction_reads_integer_view_of_full_register_carrier() {
    for width in [1, 4] {
        let input = register(0x98, width);
        let mut output = varnode(0x600);
        output.size = width;
        let subtraction = op(
            0,
            PcodeOpcode::IntSub,
            Some(output),
            vec![input.clone(), constant_sized(1, width)],
        );
        let pcode = pcode_function(vec![block_at(0x1000, 0, vec![subtraction.clone()])]);
        let options = test_options();
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        let name = builder
            .sla_hw_name(input.offset, options.pointer_size)
            .expect("hardware carrier");
        builder.temps.insert(
            name.clone(),
            PreHirBinding {
                name,
                ty: NirType::Ptr(Box::new(NirType::Unknown)),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
        );
        let expr = builder
            .lower_binary_op(&subtraction, &mut HashSet::default())
            .expect("integer subtraction");
        let PreHirExpr::Binary { lhs, .. } = expr else {
            panic!("binary expected")
        };
        assert!(
            matches!(lhs.as_ref(), PreHirExpr::Cast { ty: NirType::Int { bits, signed: false }, .. } if *bits==width*8),
            "subtraction must consume the narrow integer storage: {lhs:?}"
        );
    }
}

/// x86 `xor dl,dl; add eax,edx` on an incoming third argument: the `xor`
/// clears only DL, so the wide read is the entry value of EDX with its low
/// byte zeroed. Rebuilding the read from the entry parameter alone drops the
/// clear; dropping the parameter loses the untouched upper bytes.
#[test]
fn partial_register_xor_preserves_unwritten_entry_bytes_in_wide_read() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;
    use crate::midend::support::CallingConvention;

    let (edi, esi, eax, dl, edx) = (
        register(0x38, 4),
        register(0x30, 4),
        register(0x00, 4),
        register(0x10, 1),
        register(0x10, 4),
    );
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(eax.clone()), vec![edi]),
            op(
                1,
                PcodeOpcode::IntAdd,
                Some(eax.clone()),
                vec![eax.clone(), esi],
            ),
            op(
                2,
                PcodeOpcode::IntXor,
                Some(dl.clone()),
                vec![dl.clone(), dl],
            ),
            op(
                3,
                PcodeOpcode::IntAdd,
                Some(eax.clone()),
                vec![eax.clone(), edx],
            ),
            op(4, PcodeOpcode::Return, None, vec![eax]),
        ],
    )]);
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;
    apply_preview_cspec(&mut options);

    let code = crate::midend::render_mechanical_preview(&pcode, "partial_dl", 0x1000, &options)
        .expect("render");
    assert!(
        code.contains("param_3")
            && (code.contains("4294967040")
                || code.contains("0xffffff00")
                || code.contains("% 16777216 << 8")),
        "the low-byte clear must retain the incoming upper bytes of EDX:\n{code}"
    );
}

/// x86 `xor edx,edx; cmp dil,sil; setz dl; add rax,rdx` -- the standard
/// branchless "count matches" idiom. `setz dl` writes only the low byte of a
/// register the `xor` just zeroed, and the add reads all of RDX. Losing the
/// narrow write folds the add to `rax + 0`: the decompiled function counted
/// nothing, and `verify` reported the divergence against the emulator.
#[test]
fn setcc_into_low_byte_after_zeroing_xor_reaches_the_wide_read() {
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;

    let rax = register(0x0, 8);
    let rdx = register(0x10, 8);
    let edx = register(0x10, 4);
    let dl = register(0x10, 1);
    let dil = register(0x38, 1);
    let sil = register(0x30, 1);
    let zf = Varnode {
        size: 1,
        ..varnode(0x9000)
    };
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(5)]),
            op(
                1,
                PcodeOpcode::IntXor,
                Some(edx.clone()),
                vec![edx.clone(), edx.clone()],
            ),
            op(2, PcodeOpcode::IntZExt, Some(rdx.clone()), vec![edx]),
            op(3, PcodeOpcode::IntEqual, Some(zf.clone()), vec![dil, sil]),
            op(4, PcodeOpcode::Copy, Some(dl), vec![zf]),
            op(
                5,
                PcodeOpcode::IntAdd,
                Some(rax.clone()),
                vec![rax.clone(), rdx],
            ),
            op(6, PcodeOpcode::Return, None, vec![rax]),
        ],
    )]);

    let output =
        render_nir_with_context_output(&pcode, "count_match", 0x1000, &options, None, None)
            .expect("render setcc low-byte write");
    let code = output.code;

    assert!(
        code.contains("=="),
        "the comparison setz wrote into DL must reach the add:\n{code}"
    );
    assert!(
        !code.contains("return 5;"),
        "the add must not fold to rax + 0:\n{code}"
    );
}

fn high_byte_update_pcode() -> (crate::pcode::PcodeFunction, MlilPreviewOptions) {
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;

    let rdi = register(0x38, 8);
    let rax = register(0x0, 8);
    let eax = register(0x0, 4);
    let ah = register(0x1, 1);
    let loaded = Varnode {
        size: 4,
        ..varnode(0x9000)
    };
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Load,
                Some(loaded.clone()),
                vec![constant_sized(3, 4), rdi.clone()],
            ),
            op(1, PcodeOpcode::Copy, Some(eax.clone()), vec![loaded]),
            op(
                2,
                PcodeOpcode::IntZExt,
                Some(rax.clone()),
                vec![eax.clone()],
            ),
            op(
                3,
                PcodeOpcode::IntAnd,
                Some(ah.clone()),
                vec![ah, constant_sized(0xdf, 1)],
            ),
            op(
                4,
                PcodeOpcode::Store,
                None,
                vec![constant_sized(3, 4), rdi, eax],
            ),
            op(5, PcodeOpcode::Return, None, vec![rax]),
        ],
    )]);
    (pcode, options)
}

/// x86 `mov eax, [p]; and ah, 0xdf; mov [p], eax` clears one bit of a
/// stored word. The read of EAX is three lanes: AL and bytes 2..4 from the
/// load, AH from the `and`. Materialization binds the load and the `and` to
/// one variable, so that variable no longer holds the load's bytes by the
/// time EAX is read; rebuilding EAX from it put the `and` result in every
/// lane. Each lane must come from its own write.
#[test]
fn high_byte_update_is_not_rebuilt_from_a_shared_variable() {
    let (pcode, options) = high_byte_update_pcode();
    let code = render_nir_with_context_output(&pcode, "clear_bit", 0x1000, &options, None, None)
        .expect("render high-byte update")
        .code;

    let store = code
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with('*') && line.contains(" = "))
        .unwrap_or_else(|| panic!("no store:\n{code}"));
    let and_result = code.lines().find_map(|line| {
        let trimmed = line.trim();
        let (name, value) = trimmed.split_once(" = ")?;
        (!name.starts_with('*') && value.contains("& 223")).then_some(name)
    });
    if let Some(and_result) = and_result {
        let lanes_from_and = store
            .split(|c: char| !c.is_alphanumeric())
            .filter(|word| *word == and_result)
            .count();
        assert_eq!(
            lanes_from_and, 1,
            "the and's result is one byte of the stored word, not every lane:\n{code}"
        );
    } else {
        // When the byte `and` is inlined directly instead of sharing the
        // load's variable, verify it still appears in exactly one lane.
        assert_eq!(
            store.matches("& 223").count(),
            1,
            "the and's result is one byte of the stored word, not every lane:\n{code}"
        );
    }
}

/// What the same function should produce: the loaded word with bit 13
/// cleared. The store used to keep only the high byte's new value
/// (`*rdi = (uchar)(*rdi / 256) & 223`); the other bytes are read from the
/// load's value, not from the variable the `and` reuses (#2124).
#[test]
fn high_byte_update_keeps_the_other_bytes_of_the_loaded_word() {
    let (pcode, options) = high_byte_update_pcode();
    let code = render_nir_with_context_output(&pcode, "clear_bit", 0x1000, &options, None, None)
        .expect("render high-byte update")
        .code;

    assert!(
        ["4294959103", "0xffffdfff", "-8193", "<< 8"]
            .iter()
            .any(|form| code.contains(form)),
        "the stored value must keep the loaded word's other bytes:\n{code}"
    );
}

fn setcc_after_call_pcode() -> (crate::pcode::PcodeFunction, MlilPreviewOptions) {
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;

    let rdx = register(0x10, 8);
    let edx = register(0x10, 4);
    let dl = register(0x10, 1);
    let edi = register(0x38, 4);
    let rax = register(0x0, 8);
    let eax = register(0x0, 4);
    let flag = Varnode {
        size: 1,
        ..varnode(0x9000)
    };
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(edx.clone()),
                vec![constant_sized(0x1200, 4)],
            ),
            op(
                1,
                PcodeOpcode::IntZExt,
                Some(rdx.clone()),
                vec![edx.clone()],
            ),
            op(2, PcodeOpcode::Call, None, vec![constant(0x2000)]),
            op(
                3,
                PcodeOpcode::IntSLess,
                Some(flag.clone()),
                vec![constant_sized(0, 4), edi],
            ),
            op(4, PcodeOpcode::Copy, Some(dl), vec![flag]),
            op(
                5,
                PcodeOpcode::IntAnd,
                Some(eax.clone()),
                vec![eax.clone(), edx],
            ),
            op(6, PcodeOpcode::IntZExt, Some(rax.clone()), vec![eax]),
            op(7, PcodeOpcode::Return, None, vec![rax]),
        ],
    )]);

    (pcode, options)
}

/// `mov edx, 0x1200; call f; setg dl; ...; and eax, edx`: the call
/// clobbers EDX, so its upper bytes at the `and` are not the 0x1200 written
/// before the call. Scalar SSA does not kill lanes at a call, so lane
/// reassembly must not stitch a pre-call definition into a post-call read.
#[test]
fn lane_reassembly_does_not_reach_across_a_call() {
    let (pcode, options) = setcc_after_call_pcode();
    let code = render_nir_with_context_output(&pcode, "after_call", 0x1000, &options, None, None)
        .expect("render lane read after a call")
        .code;

    assert!(
        !code.contains("| 4608"),
        "the setcc lane must not be stitched onto the register's pre-call value:\n{code}"
    );
}

/// The whole answer: the `and` reads DL from the setcc and unknown upper
/// bytes. Fission resolves EDX to its pre-call definition and drops the
/// setcc (`return rax & 4608`); reaching definitions do not treat a call as
/// clobbering caller-saved registers. Predates lane reassembly.
#[test]
#[ignore = "#2124: reaching definitions cross a call without clobbering caller-saved registers"]
fn setcc_after_a_call_reads_the_post_call_register() {
    let (pcode, options) = setcc_after_call_pcode();
    let code = render_nir_with_context_output(&pcode, "after_call", 0x1000, &options, None, None)
        .expect("render lane read after a call")
        .code;

    assert!(
        !code.contains("4608") && code.contains('>'),
        "the post-call setcc must reach the and, not the pre-call constant:\n{code}"
    );
}

/// `sete dl` keeps the ZF of the compare before it; a later instruction
/// rewrites ZF before EDX is read whole. Lane reassembly rebuilt DL from the
/// `sete`'s input and so read the *later* ZF at the wide read (compiler-rt's
/// `__floatunsisf`: `sete %dl; shr; xor; not %edx` computed `~ZF(shr)`).
#[test]
fn setcc_lane_keeps_the_flag_it_captured() {
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;

    let rax = register(0x0, 8);
    let eax = register(0x0, 4);
    let rdx = register(0x10, 8);
    let edx = register(0x10, 4);
    let dl = register(0x10, 1);
    let edi = register(0x38, 4);
    let esi = register(0x30, 4);
    let zf = register(0x206, 1);
    let diff = Varnode {
        size: 4,
        ..varnode(0x9000)
    };
    let shift_zero = Varnode {
        size: 1,
        ..varnode(0x9100)
    };
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            // xor edx, edx
            op(
                0,
                PcodeOpcode::IntXor,
                Some(edx.clone()),
                vec![edx.clone(), edx.clone()],
            ),
            op(
                1,
                PcodeOpcode::IntZExt,
                Some(rdx.clone()),
                vec![edx.clone()],
            ),
            // cmp edi, esi ; sete dl
            op(
                2,
                PcodeOpcode::IntSub,
                Some(diff.clone()),
                vec![edi.clone(), esi.clone()],
            ),
            op(
                3,
                PcodeOpcode::IntEqual,
                Some(zf.clone()),
                vec![diff, constant_sized(0, 4)],
            ),
            op(4, PcodeOpcode::Copy, Some(dl), vec![zf.clone()]),
            // shr edi, 1 -- rewrites ZF
            op(
                5,
                PcodeOpcode::IntRight,
                Some(eax.clone()),
                vec![edi, constant_sized(1, 4)],
            ),
            // A shift by a register count keeps the old ZF when the count
            // is zero, so its ZF reads the previous one.
            op(
                6,
                PcodeOpcode::IntEqual,
                Some(shift_zero.clone()),
                vec![eax.clone(), constant_sized(0, 4)],
            ),
            op(
                13,
                PcodeOpcode::BoolAnd,
                Some(zf.clone()),
                vec![zf.clone(), shift_zero],
            ),
            op(7, PcodeOpcode::IntZExt, Some(rax.clone()), vec![eax]),
            // a branch reads the new ZF, so it is materialized
            op(
                8,
                PcodeOpcode::CBranch,
                None,
                vec![
                    Varnode {
                        space_id: 3,
                        offset: 0x2000,
                        size: 8,
                        is_constant: false,
                        constant_val: 0,
                    },
                    zf,
                ],
            ),
            // not edx ; add rax, rdx
            op(
                9,
                PcodeOpcode::IntNegate,
                Some(edx.clone()),
                vec![edx.clone()],
            ),
            op(10, PcodeOpcode::IntZExt, Some(rdx.clone()), vec![edx]),
            op(
                11,
                PcodeOpcode::IntAdd,
                Some(rax.clone()),
                vec![rax.clone(), rdx],
            ),
            op(12, PcodeOpcode::Return, None, vec![rax]),
        ],
    )]);

    let code =
        render_nir_with_context_output(&pcode, "captured_flag", 0x1000, &options, None, None)
            .expect("render setcc lane after a flag rewrite")
            .code;

    // The `not` must take the compare of the two arguments alone. Reading the
    // later ZF gives `~(rdi == rsi && shifted == 0)`: the shift's flag, which
    // folds the old one in.
    let not_at = code
        .find('~')
        .unwrap_or_else(|| panic!("no `not` in the output:\n{code}"));
    // Skip casts like `(uint)`, then take one balanced group.
    let mut rest = &code[not_at + 1..];
    while let Some(after) = rest
        .strip_prefix('(')
        .and_then(|inner| inner.split_once(')'))
        .filter(|(ty, _)| {
            ty.chars()
                .all(|c| c.is_alphanumeric() || c == ' ' || c == '_')
        })
        .map(|(_, after)| after)
    {
        rest = after;
    }
    let mut depth = 0usize;
    let mut end = rest.len();
    for (i, c) in rest.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    end = i + 1;
                    break;
                }
            }
            _ => {}
        }
    }
    let operand = &rest[..end];
    assert!(
        operand.matches("==").count() == 1 && !operand.contains("&&") && !operand.contains(">>"),
        "the setcc lane must keep the flag it captured, not the later one \
         (operand {operand:?}):\n{code}"
    );
}

/// A SLEIGH-lifted `BSR`: the scan loop is inside one instruction, closed by
/// a branch back to an earlier op of it.
fn bit_scan_reverse_pcode() -> (crate::pcode::PcodeFunction, MlilPreviewOptions) {
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;

    let rax = register(0x0, 8);
    let eax = register(0x0, 4);
    let edi = register(0x38, 4);
    let idx = Varnode {
        size: 4,
        ..varnode(0x9100)
    };
    let zero = Varnode {
        size: 1,
        ..varnode(0x9200)
    };
    let shifted = Varnode {
        size: 4,
        ..varnode(0x9300)
    };
    let found = Varnode {
        size: 1,
        ..varnode(0x9400)
    };
    let at = |seq: u32, opcode, output, inputs| PcodeOp {
        address: 0x1000,
        ..op(seq, opcode, output, inputs)
    };
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            at(
                0,
                PcodeOpcode::Copy,
                Some(idx.clone()),
                vec![constant_sized(31, 4)],
            ),
            at(
                1,
                PcodeOpcode::IntEqual,
                Some(zero.clone()),
                vec![edi.clone(), constant_sized(0, 4)],
            ),
            // zero input: skip the scan
            at(
                2,
                PcodeOpcode::CBranch,
                None,
                vec![constant_sized(6, 4), zero],
            ),
            // loop head
            at(
                3,
                PcodeOpcode::IntRight,
                Some(shifted.clone()),
                vec![edi, idx.clone()],
            ),
            at(
                4,
                PcodeOpcode::IntNotEqual,
                Some(found.clone()),
                vec![shifted, constant_sized(0, 4)],
            ),
            at(
                5,
                PcodeOpcode::CBranch,
                None,
                vec![constant_sized(3, 4), found],
            ),
            at(
                6,
                PcodeOpcode::IntSub,
                Some(idx.clone()),
                vec![idx.clone(), constant_sized(1, 4)],
            ),
            // back edge
            at(
                7,
                PcodeOpcode::Branch,
                None,
                vec![constant_sized(-4_i64 as u32 as i64, 4)],
            ),
            at(8, PcodeOpcode::Copy, Some(eax.clone()), vec![idx]),
            PcodeOp {
                address: 0x1004,
                ..op(9, PcodeOpcode::IntZExt, Some(rax.clone()), vec![eax])
            },
            PcodeOp {
                address: 0x1005,
                ..op(10, PcodeOpcode::Return, None, vec![rax])
            },
        ],
    )]);
    (pcode, options)
}

#[test]
fn bit_scan_loop_inside_one_instruction_is_a_loop() {
    let (pcode, options) = bit_scan_reverse_pcode();
    let code = render_nir_with_context_output(&pcode, "highest_bit", 0x1000, &options, None, None)
        .expect("render bit scan")
        .code;

    // The old lowering ran the body once: `if (x) idx = 30;`.
    assert!(
        !code.contains("30"),
        "the scan must not fold to one step of the loop:\n{code}"
    );
    assert!(
        code.contains("while") || code.contains("for ("),
        "the scan must stay a loop:\n{code}"
    );
    assert!(
        code.contains(">>"),
        "the loop must test the shifted input:\n{code}"
    );
}

/// `rbx = 0; if (!c) rbx = 7; <read rbx>` -- two writes reach the read and
/// the first of them dominates it.
fn one_arm_overwrite_then_read() -> (crate::pcode::PcodeFunction, Varnode) {
    let rbx = register(0x18, 8);
    let rax = register(0, 8);
    let cond = varnode(0x80);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(0, PcodeOpcode::Copy, Some(rbx.clone()), vec![constant(0)]),
                op(1, PcodeOpcode::CBranch, None, vec![constant(0x1020), cond]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(2, PcodeOpcode::Copy, Some(rbx.clone()), vec![constant(7)]),
                op(3, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(4, PcodeOpcode::Copy, Some(rax.clone()), vec![rbx.clone()]),
                op(5, PcodeOpcode::Return, None, vec![rax]),
            ],
        ),
    ];
    blocks[0].successors = vec![1, 2];
    blocks[1].successors = vec![2];
    (pcode_function(blocks), rbx)
}

#[test]
fn a_dominating_write_joined_by_another_is_not_the_value_read() {
    let (pcode, rbx) = one_arm_overwrite_then_read();
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let read = LoweringSite {
        block_idx: 2,
        op_idx: 0,
    };
    builder.current_lowering_site = Some(read);

    assert_eq!(
        builder.lookup_def_site(&rbx).map(|(site, _)| site),
        None,
        "the entry write is one of two reaching the join"
    );
    assert_eq!(
        builder
            .lookup_dominating_def_site(&rbx)
            .map(|(site, _)| site),
        Some(LoweringSite {
            block_idx: 0,
            op_idx: 0
        }),
        "it is still the write a name or a seed is looked up by"
    );
    let lowered = builder
        .lower_varnode(&rbx, &mut HashSet::default())
        .expect("merged read lowers");
    assert!(
        !matches!(lowered, PreHirExpr::Const(..)),
        "the read is not the constant one path assigns: {lowered:?}"
    );
}

#[test]
fn a_join_above_the_read_counts_as_much_as_one_at_it() {
    // The same two writes, but the join only branches on and the read sits
    // in the block below it -- which has one predecessor and no merge of its
    // own.
    let (mut pcode, rbx) = one_arm_overwrite_then_read();
    let read_block = pcode.blocks.pop().expect("read block");
    pcode.blocks.push(block_at(
        0x1020,
        2,
        vec![op(6, PcodeOpcode::Branch, None, vec![constant(0x1030)])],
    ));
    pcode.blocks[2].successors = vec![3];
    pcode.blocks.push(crate::pcode::PcodeBasicBlock {
        index: 3,
        start_address: 0x1030,
        ..read_block
    });
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 3,
        op_idx: 0,
    });

    assert_eq!(builder.lookup_def_site(&rbx).map(|(site, _)| site), None);
}

#[test]
fn a_dominating_write_nothing_joins_is_still_the_value_read() {
    let rbx = register(0x18, 8);
    let rcx = register(0x8, 8);
    let rax = register(0, 8);
    let cond = varnode(0x80);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(0, PcodeOpcode::Copy, Some(rbx.clone()), vec![constant(5)]),
                op(1, PcodeOpcode::CBranch, None, vec![constant(0x1020), cond]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                // Another register is written on the arm; `rbx` is not.
                op(2, PcodeOpcode::Copy, Some(rcx), vec![constant(7)]),
                op(3, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(4, PcodeOpcode::Copy, Some(rax.clone()), vec![rbx.clone()]),
                op(5, PcodeOpcode::Return, None, vec![rax]),
            ],
        ),
    ];
    blocks[0].successors = vec![1, 2];
    blocks[1].successors = vec![2];
    let pcode = pcode_function(blocks);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 2,
        op_idx: 0,
    });

    assert_eq!(
        builder.lookup_def_site(&rbx).map(|(site, _)| site),
        Some(LoweringSite {
            block_idx: 0,
            op_idx: 0
        })
    );
}

/// `ebx = 0; while (c) { ebx = esi; if (!d) break; } <test bl>` -- the write
/// before the loop dominates everything after it, and the loop's own write
/// reaches there too. The loop does not update the register from itself, so
/// nothing treats it as an accumulator and names it.
fn scan_loop_then_branch_on_what_it_read() -> (crate::pcode::PcodeFunction, Varnode) {
    let rbx = register(0x18, 8);
    let ebx = register(0x18, 4);
    let bl = register(0x18, 1);
    let esi = register(0x30, 4);
    let rax = register(0, 8);
    let more = varnode(0x80);
    let again = varnode(0x88);
    let anded = Varnode {
        size: 1,
        ..varnode(0x90)
    };
    let zf = register(0x206, 1);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                // `mov ebx, 0` lifts as one write of the whole register.
                op(0, PcodeOpcode::Copy, Some(rbx.clone()), vec![constant(0)]),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(
                3,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1030), more],
            )],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(4, PcodeOpcode::Copy, Some(ebx.clone()), vec![esi]),
                op(
                    5,
                    PcodeOpcode::IntZExt,
                    Some(rbx.clone()),
                    vec![ebx.clone()],
                ),
                op(6, PcodeOpcode::CBranch, None, vec![constant(0x1010), again]),
            ],
        ),
        block_at(
            0x1030,
            3,
            vec![
                // `test bl, bl; je`
                op(
                    7,
                    PcodeOpcode::IntAnd,
                    Some(anded.clone()),
                    vec![bl.clone(), bl.clone()],
                ),
                op(
                    13,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![anded, constant_sized(0, 1)],
                ),
                op(8, PcodeOpcode::CBranch, None, vec![constant(0x1050), zf]),
            ],
        ),
        block_at(
            0x1040,
            4,
            vec![
                op(9, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(111)]),
                op(10, PcodeOpcode::Return, None, vec![rax.clone()]),
            ],
        ),
        block_at(
            0x1050,
            5,
            vec![
                op(
                    11,
                    PcodeOpcode::Copy,
                    Some(rax.clone()),
                    vec![constant(222)],
                ),
                op(12, PcodeOpcode::Return, None, vec![rax]),
            ],
        ),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![2, 3];
    blocks[2].successors = vec![1, 3];
    blocks[3].successors = vec![4, 5];
    (pcode_function(blocks), bl)
}

#[test]
fn a_write_before_a_loop_is_not_the_value_read_after_it() {
    let (pcode, bl) = scan_loop_then_branch_on_what_it_read();
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 3,
        op_idx: 0,
    });

    assert_eq!(
        builder.lookup_def_site(&bl).map(|(site, _)| site),
        None,
        "the loop's own write reaches the exit as well"
    );
    assert_eq!(
        builder
            .lookup_dominating_def_site(&bl)
            .map(|(site, _)| site.block_idx),
        Some(0),
        "the loop is still seeded by the write before it"
    );
}

#[test]
fn a_branch_on_what_a_loop_read_keeps_both_of_its_arms() {
    let (pcode, _) = scan_loop_then_branch_on_what_it_read();
    let options = test_options();

    let code = crate::midend::render_mechanical_preview(&pcode, "scan_then_test", 0x1000, &options)
        .expect("render");

    // Read as the `0` written before the loop, the test is always true and
    // the arm returning 111 is deleted as unreachable.
    assert!(
        code.contains("111") && code.contains("222"),
        "both outcomes of the test after the loop are reachable:\n{code}"
    );
}

/// `cursor = p; limit = p + n; while (c) { cursor = limit; if (!d) break; }
/// if (cursor < limit) ...` -- `limit` is written once and read after the
/// loop, where one of the two edges coming in has just copied it into
/// `cursor`, a register the function was entered with.
#[test]
fn a_copy_on_one_edge_does_not_rename_a_register_one_write_reaches() {
    let rdi = register(0x38, 8);
    let rsi = register(0x30, 8);
    let r15 = register(0xb8, 8);
    let rbp = register(0x28, 8);
    let rax = register(0, 8);
    let more = varnode(0x80);
    let again = varnode(0x88);
    let below = Varnode {
        size: 1,
        ..varnode(0x90)
    };
    let copy_in_loop = op(4, PcodeOpcode::Copy, Some(r15.clone()), vec![rbp.clone()]);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(0, PcodeOpcode::Copy, Some(r15.clone()), vec![rdi.clone()]),
                op(1, PcodeOpcode::IntAdd, Some(rbp.clone()), vec![rdi, rsi]),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(
                3,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1030), more],
            )],
        ),
        block_at(
            0x1020,
            2,
            vec![
                copy_in_loop.clone(),
                op(5, PcodeOpcode::CBranch, None, vec![constant(0x1010), again]),
            ],
        ),
        block_at(
            0x1030,
            3,
            vec![
                op(
                    6,
                    PcodeOpcode::IntLess,
                    Some(below.clone()),
                    vec![r15.clone(), rbp.clone()],
                ),
                op(7, PcodeOpcode::CBranch, None, vec![constant(0x1050), below]),
            ],
        ),
        block_at(
            0x1040,
            4,
            vec![
                op(8, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(111)]),
                op(9, PcodeOpcode::Return, None, vec![rax.clone()]),
            ],
        ),
        block_at(
            0x1050,
            5,
            vec![
                op(
                    10,
                    PcodeOpcode::Copy,
                    Some(rax.clone()),
                    vec![constant(222)],
                ),
                op(11, PcodeOpcode::Return, None, vec![rax]),
            ],
        ),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![2, 3];
    blocks[2].successors = vec![1, 3];
    blocks[3].successors = vec![4, 5];
    let pcode = pcode_function(blocks);
    let options = test_options();

    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    // What the heuristic looks for: the copy's destination is a register the
    // function was entered with, and it already has a name.
    builder.register_param_aliases.insert(r15.offset, 0);
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(&r15, &copy_in_loop),
        "cursor".to_string(),
    );
    builder.temps.insert(
        "cursor".to_string(),
        PreHirBinding {
            name: "cursor".to_string(),
            ty: type_from_size(8, false),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        },
    );
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 3,
        op_idx: 0,
    });

    let lowered = builder
        .lower_varnode(&rbp, &mut HashSet::default())
        .expect("limit lowers");

    assert_ne!(
        lowered,
        PreHirExpr::Var("cursor".to_string()),
        "`limit` is `cursor` on the edge that copied it and not on the other"
    );
}

/// Blocks the entry cannot reach have no dominators and no SSA values. A
/// loop among them used to send the walk up the dominator chain round it
/// for ever; what is asked there is answered as it always was.
#[test]
fn a_read_the_entry_cannot_reach_keeps_the_write_found_for_it() {
    let rbx = register(0x18, 8);
    let rax = register(0, 8);
    let again = varnode(0x80);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![op(0, PcodeOpcode::Return, None, vec![rax.clone()])],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(1, PcodeOpcode::Copy, Some(rbx.clone()), vec![constant(5)]),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(3, PcodeOpcode::Copy, Some(rax), vec![rbx.clone()]),
                op(4, PcodeOpcode::CBranch, None, vec![constant(0x1010), again]),
            ],
        ),
        block_at(
            0x1030,
            3,
            vec![op(5, PcodeOpcode::Branch, None, vec![constant(0x1010)])],
        ),
    ];
    blocks[1].successors = vec![2];
    blocks[2].successors = vec![1, 3];
    blocks[3].successors = vec![1];
    let pcode = pcode_function(blocks);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 2,
        op_idx: 0,
    });

    assert_eq!(
        builder.lookup_def_site(&rbx).map(|(site, _)| site),
        Some(LoweringSite {
            block_idx: 1,
            op_idx: 0
        })
    );
}

/// `g = 5; f(); return g;` with `g` the global at 0x1400_1800: the callee can
/// write `g`, so the read after the call loads it again. Forwarding the store
/// across the call made the function return the constant it stored on entry
/// (bash `print_group_command`'s indentation counter read back as the value
/// it held before six calls).
#[test]
fn a_global_read_after_a_call_is_a_load_not_the_value_stored_before_it() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let global = Varnode {
        space_id: 3,
        offset: 0x1400_1800,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let eax = register(0, 4);
    let rax = register(0, 8);
    let rsp = register(0x20, 8);
    let ret_addr = register(0x288, 8);
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    options.global_names.insert(0x1400_1800, "g".to_string());
    options.global_sizes.insert(0x1400_1800, 4);
    apply_preview_cspec(&mut options);
    let ret = |seq: u32| {
        vec![
            op(
                seq,
                PcodeOpcode::Load,
                Some(ret_addr.clone()),
                vec![constant(3), rsp.clone()],
            ),
            op(
                seq + 1,
                PcodeOpcode::IntAdd,
                Some(rsp.clone()),
                vec![rsp.clone(), constant(8)],
            ),
            op(seq + 2, PcodeOpcode::Return, None, vec![ret_addr.clone()]),
        ]
    };
    let store = |seq: u32, address: u64| {
        vec![
            PcodeOp {
                seq_num: seq,
                opcode: PcodeOpcode::Copy,
                address,
                output: Some(eax.clone()),
                inputs: vec![constant_sized(5, 4)],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: seq + 1,
                opcode: PcodeOpcode::Copy,
                address: address + 5,
                output: Some(global.clone()),
                inputs: vec![eax.clone()],
                asm_mnemonic: None,
            },
        ]
    };
    let call = |seq: u32, address: u64| PcodeOp {
        seq_num: seq,
        opcode: PcodeOpcode::Call,
        address,
        output: None,
        inputs: vec![constant(0x2000)],
        asm_mnemonic: None,
    };
    let load = |seq: u32, address: u64| {
        vec![
            PcodeOp {
                seq_num: seq,
                opcode: PcodeOpcode::Copy,
                address,
                output: Some(eax.clone()),
                inputs: vec![global.clone()],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: seq + 1,
                opcode: PcodeOpcode::IntZExt,
                address,
                output: Some(rax.clone()),
                inputs: vec![eax.clone()],
                asm_mnemonic: None,
            },
        ]
    };

    // One block: store, call, load, return.
    let mut ops = store(0, 0x1000);
    ops.push(call(2, 0x1010));
    ops.extend(load(3, 0x1015));
    ops.extend(ret(5));
    let one_block = pcode_function(vec![block_at(0x1000, 0, ops)]);
    // The store and the load in different blocks, the call between them.
    let mut first = block_at(0x1000, 0, store(0, 0x1000));
    first.successors = vec![1];
    let mut middle = block_at(0x1010, 1, vec![call(2, 0x1010)]);
    middle.successors = vec![2];
    let mut last_ops = load(3, 0x1015);
    last_ops.extend(ret(5));
    let last = block_at(0x1015, 2, last_ops);
    let three_blocks = pcode_function(vec![first, middle, last]);

    for (shape, pcode) in [("one block", one_block), ("three blocks", three_blocks)] {
        let code = render_mlil_preview(&pcode, "reads_g", 0x1000, &options).expect("render");
        assert!(
            code.contains("sub_2000("),
            "{shape}: the call stays:\n{code}"
        );
        assert!(
            !code.contains("return 5;"),
            "{shape}: the read after the call is a load of g:\n{code}"
        );
        assert!(code.contains("return g;"), "{shape}:\n{code}");
    }
}

/// Global `g` at a mapped address, under the runtime's space numbering.
fn mapped_global(size: u32) -> Varnode {
    Varnode {
        space_id: 3,
        offset: 0x1400_1800,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn global_test_options() -> MlilPreviewOptions {
    use crate::midend::cspec::test_maps::apply_preview_cspec;
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    options.global_names.insert(0x1400_1800, "g".to_string());
    options.global_sizes.insert(0x1400_1800, 4);
    apply_preview_cspec(&mut options);
    options
}

fn ret_ops(seq: u32, address: u64) -> Vec<PcodeOp> {
    let rsp = register(0x20, 8);
    let ret_addr = register(0x288, 8);
    let at = |seq, opcode, output, inputs| PcodeOp {
        seq_num: seq,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    vec![
        at(
            seq,
            PcodeOpcode::Load,
            Some(ret_addr.clone()),
            vec![constant(3), rsp.clone()],
        ),
        at(
            seq + 1,
            PcodeOpcode::IntAdd,
            Some(rsp.clone()),
            vec![rsp, constant(8)],
        ),
        at(seq + 2, PcodeOpcode::Return, None, vec![ret_addr]),
    ]
}

/// `x = g; f(); return x;` held in a callee-saved register:
/// `mov ebx, [g]; call f; mov eax, ebx; ret`. The value is the one read before
/// the call. Inlining the read at the return, after the call, printed
/// `f(); return g;` -- a load the callee may have changed.
#[test]
fn a_global_read_before_a_call_is_kept_as_a_snapshot() {
    let g = mapped_global(4);
    let ebx = register(0x18, 4);
    let eax = register(0, 4);
    let rax = register(0, 8);
    let at = |seq, address, opcode, output, inputs| PcodeOp {
        seq_num: seq,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let mut ops = vec![
        at(0, 0x1000, PcodeOpcode::Copy, Some(ebx.clone()), vec![g]),
        at(1, 0x1006, PcodeOpcode::Call, None, vec![constant(0x2000)]),
        at(2, 0x100b, PcodeOpcode::Copy, Some(eax.clone()), vec![ebx]),
        at(3, 0x100b, PcodeOpcode::IntZExt, Some(rax), vec![eax]),
    ];
    ops.extend(ret_ops(4, 0x1010));
    let pcode = pcode_function(vec![block_at(0x1000, 0, ops)]);
    let code = render_mlil_preview(&pcode, "read_before_call", 0x1000, &global_test_options())
        .expect("render");
    assert!(code.contains("sub_2000("), "the call stays:\n{code}");
    assert!(
        !code.contains("return g;"),
        "the value read before the call is returned:\n{code}"
    );
}

/// `--g; return g;` spelled `sub [g], 1; mov eax, [g]; ret`: the read after
/// the store is the stored value, a load of `g`. Rebuilding the store's
/// expression `g - 1` there re-read `g` after it had been decremented.
#[test]
fn a_global_read_after_storing_it_reads_memory_not_the_stored_expression() {
    let g = mapped_global(4);
    let eax = register(0, 4);
    let rax = register(0, 8);
    let at = |seq, address, opcode, output, inputs| PcodeOp {
        seq_num: seq,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let mut ops = vec![
        at(
            0,
            0x1000,
            PcodeOpcode::IntSub,
            Some(g.clone()),
            vec![g.clone(), constant_sized(1, 4)],
        ),
        at(1, 0x1007, PcodeOpcode::Copy, Some(eax.clone()), vec![g]),
        at(2, 0x1007, PcodeOpcode::IntZExt, Some(rax), vec![eax]),
    ];
    ops.extend(ret_ops(3, 0x1010));
    let pcode = pcode_function(vec![block_at(0x1000, 0, ops)]);
    let code = render_mlil_preview(&pcode, "pre_decrement", 0x1000, &global_test_options())
        .expect("render");
    assert!(
        code.contains("g--") || code.contains("g = "),
        "the store stays:\n{code}"
    );
    assert!(
        code.contains("return g;"),
        "the read is the stored value:\n{code}"
    );
}

/// Renders `ops; eax = [g]; ret`, one instruction per operation, with `h` the
/// global after `g`.
fn render_then_read_g(ops: Vec<(PcodeOpcode, Option<Varnode>, Vec<Varnode>)>) -> String {
    let (eax, rax) = (register(0, 4), register(0, 8));
    let read = [
        (PcodeOpcode::Copy, Some(eax.clone()), vec![mapped_global(4)]),
        (PcodeOpcode::IntZExt, Some(rax), vec![eax]),
    ];
    let mut ops: Vec<PcodeOp> = (0u32..)
        .zip(ops.into_iter().chain(read))
        .map(|(seq_num, (opcode, output, inputs))| PcodeOp {
            seq_num,
            opcode,
            address: 0x1000 + 4 * u64::from(seq_num),
            output,
            inputs,
            asm_mnemonic: None,
        })
        .collect();
    ops.extend(ret_ops(ops.len() as u32, 0x1040));
    let mut options = global_test_options();
    options.global_names.insert(0x1400_1804, "h".to_string());
    options.global_sizes.insert(0x1400_1804, 4);
    let pcode = pcode_function(vec![block_at(0x1000, 0, ops)]);
    render_mlil_preview(&pcode, "reads_g", 0x1000, &options).expect("render")
}

/// `g = a; *p = 1; return g;`: `p` may point at `g`, so the read is a load of
/// it. A store into the frame is not one of `g`, and `a` still is its value.
#[test]
fn a_global_read_after_a_store_through_a_pointer_is_a_load() {
    let stored = |pointer: Vec<Varnode>| {
        let to = register(0x90, 8);
        render_then_read_g(vec![
            (
                PcodeOpcode::Copy,
                Some(mapped_global(4)),
                vec![register(0x38, 4)],
            ),
            (PcodeOpcode::IntAdd, Some(to.clone()), pointer),
            (
                PcodeOpcode::Store,
                None,
                vec![constant(3), to, constant_sized(1, 4)],
            ),
        ])
    };
    let through_argument = stored(vec![register(0x30, 8), constant(8)]);
    assert!(through_argument.contains("return g;"), "{through_argument}");
    let into_frame = stored(vec![register(0x20, 8), constant(-8)]);
    assert!(into_frame.contains("g = "), "{into_frame}");
    assert!(!into_frame.contains("return g;"), "{into_frame}");
}

/// `g = h; h = a; return g;`: `g` holds what `h` held, which `h` no longer
/// does.
#[test]
fn a_global_stored_from_a_global_written_since_is_read_from_memory() {
    let h = Varnode {
        offset: 0x1400_1804,
        ..mapped_global(4)
    };
    let ecx = register(0x8, 4);
    let code = render_then_read_g(vec![
        (PcodeOpcode::Copy, Some(ecx.clone()), vec![h.clone()]),
        (PcodeOpcode::Copy, Some(mapped_global(4)), vec![ecx]),
        (PcodeOpcode::Copy, Some(h), vec![register(0x38, 4)]),
    ]);
    assert!(code.contains("g = h;"), "{code}");
    assert!(code.contains("return g;"), "{code}");
}

#[test]
fn systemv_amd64_call_clobbers_rdi_and_rsi_unlike_win64() {
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![op(0, PcodeOpcode::Call, None, vec![constant(0x2000)])],
    )]);
    let call_op = &pcode.blocks[0].ops[0];
    let rdi = register(0x38, 8);
    let rsi = register(0x30, 8);
    let rbx = register(0x18, 8);

    let mut sysv_opts = test_options();
    sysv_opts.pe_x64_only = false;
    sysv_opts.format = "ELF64".to_string();
    sysv_opts.calling_convention = CallingConvention::SystemVAmd64;
    let sysv = PreviewBuilder::new(&pcode, &sysv_opts, None);
    assert!(sysv.call_clobbers_register_varnode(&rdi, call_op));
    assert!(sysv.call_clobbers_register_varnode(&rsi, call_op));
    assert!(!sysv.call_clobbers_register_varnode(&rbx, call_op));

    let mut win_opts = test_options();
    win_opts.calling_convention = CallingConvention::WindowsX64;
    let win = PreviewBuilder::new(&pcode, &win_opts, None);
    assert!(!win.call_clobbers_register_varnode(&rdi, call_op));
    assert!(!win.call_clobbers_register_varnode(&rsi, call_op));
}

#[test]
fn x86_32_esp_staged_args_recover_constants_above_0x1000() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let mut options = test_options();
    options.pe_x64_only = false;
    options.is_64bit = false;
    options.pointer_size = 4;
    options.calling_convention = CallingConvention::X86_32;
    apply_preview_cspec(&mut options);

    let esp = register(0x10, 4);
    let addr_tmp = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x300,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let at = |seq, address, opcode, output, inputs| PcodeOp {
        seq_num: seq,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let block = block_at(
        0x1000,
        0,
        vec![
            at(
                0,
                0x1000,
                PcodeOpcode::Store,
                None,
                vec![
                    constant_sized(3, 4),
                    esp.clone(),
                    constant_sized(0x402000, 4),
                ],
            ),
            at(
                1,
                0x1004,
                PcodeOpcode::IntAdd,
                Some(addr_tmp.clone()),
                vec![esp.clone(), constant_sized(4, 4)],
            ),
            at(
                2,
                0x1004,
                PcodeOpcode::Store,
                None,
                vec![constant_sized(3, 4), addr_tmp, constant_sized(7, 4)],
            ),
            // Simulated CALL return-address store at call.address = 0x1008.
            at(
                3,
                0x1008,
                PcodeOpcode::Store,
                None,
                vec![constant_sized(3, 4), esp, constant_sized(0x100d, 4)],
            ),
            at(
                4,
                0x1008,
                PcodeOpcode::Call,
                None,
                vec![constant_sized(0x2000, 4)],
            ),
        ],
    );
    let pcode = pcode_function(vec![block]);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let blk = &pcode.blocks[0];
    assert!(builder.x86_32_store_is_esp_staged_call_arg(blk, 0));
    assert!(builder.x86_32_store_is_esp_staged_call_arg(blk, 2));
    assert!(!builder.x86_32_store_is_esp_staged_call_arg(blk, 3));

    let args = builder
        .recover_x86_32_esp_staged_args_from_block(blk, 4)
        .expect("recover staged args");
    assert_eq!(args.len(), 2, "{args:?}");
    assert!(
        matches!(args[0], PreHirExpr::Const(0x402000, _)),
        "expected arg0 == 0x402000, got {:?}",
        args[0]
    );
    assert!(
        matches!(args[1], PreHirExpr::Const(7, _)),
        "expected arg1 == 7, got {:?}",
        args[1]
    );
}

#[test]
fn call_result_definition_varnodes_registers_both_int_and_float_return_slots() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let mut options = test_options();
    options.pe_x64_only = false;
    options.format = "ELF64".to_string();
    options.calling_convention = CallingConvention::SystemVAmd64;
    apply_preview_cspec(&mut options);

    let namer = crate::midend::cspec::RegisterNamer::from_options(&options);
    let xmm0_model = namer
        .float_return_registers()
        .into_iter()
        .next()
        .expect("xmm0");
    let xmm0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        ..xmm0_model
    };
    let rax = register(0, 8);
    let out_xmm = varnode(0x400);
    let out_rax = varnode(0x408);

    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(xmm0.clone()), vec![constant(1)]),
            op(1, PcodeOpcode::Call, None, vec![constant(0x2000)]),
            op(2, PcodeOpcode::Copy, Some(out_xmm), vec![xmm0.clone()]),
            op(3, PcodeOpcode::Copy, Some(out_rax), vec![rax]),
        ],
    )]);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let use_xmm_after_call = LoweringSite {
        block_idx: 0,
        op_idx: 2,
    };
    builder.current_lowering_site = Some(use_xmm_after_call);
    assert_eq!(
        builder.lookup_def_site(&xmm0).map(|(site, _)| site),
        Some(LoweringSite {
            block_idx: 0,
            op_idx: 1,
        }),
        "post-call XMM0 read must resolve to Call op (1), not pre-call staging op (0)"
    );
}

#[test]
fn integer_call_result_does_not_define_the_float_return_register() {
    // call f; mov [out], rax; ... read xmm0: `f` returns through rax (its
    // result is read there first), so the call is not a definition of
    // xmm0. Declaring every call a definition of both families made an
    // integer call's result the function's float return value (AArch64
    // `return s0` printed `return x0`).
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let mut options = test_options();
    options.pe_x64_only = false;
    options.format = "ELF64".to_string();
    options.calling_convention = CallingConvention::SystemVAmd64;
    apply_preview_cspec(&mut options);

    let namer = crate::midend::cspec::RegisterNamer::from_options(&options);
    let xmm0_model = namer
        .float_return_registers()
        .into_iter()
        .next()
        .expect("xmm0");
    let xmm0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        ..xmm0_model
    };
    let rax = register(0, 8);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(xmm0.clone()), vec![constant(1)]),
            op(1, PcodeOpcode::Call, None, vec![constant(0x2000)]),
            op(
                2,
                PcodeOpcode::Copy,
                Some(varnode(0x408)),
                vec![rax.clone()],
            ),
            op(
                3,
                PcodeOpcode::Copy,
                Some(varnode(0x400)),
                vec![xmm0.clone()],
            ),
        ],
    )]);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 2,
    });
    assert_eq!(
        builder.lookup_def_site(&rax).map(|(site, _)| site.op_idx),
        Some(1),
        "the call defines its integer result"
    );
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 3,
    });
    assert_ne!(
        builder.lookup_def_site(&xmm0).map(|(site, _)| site.op_idx),
        Some(1),
        "a call whose result is read through rax does not define xmm0"
    );
}

#[test]
fn lower_register_subpiece_lane_returns_none_across_clobbering_call() {
    let rax = register(0, 8);
    let eax_sub = register(0, 4);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![constant(0x55)],
            ),
            op(1, PcodeOpcode::Call, None, vec![constant(0x2000)]),
            op(
                2,
                PcodeOpcode::SubPiece,
                Some(eax_sub.clone()),
                vec![rax.clone(), constant(0)],
            ),
        ],
    )]);
    let mut options = test_options();
    options.pe_x64_only = false;
    options.format = "ELF64".to_string();
    options.calling_convention = CallingConvention::SystemVAmd64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 2,
    });
    let mut visiting = HashSet::default();
    let res = builder
        .lower_register_subpiece_lane(&rax, &eax_sub, 0, &mut visiting)
        .expect("subpiece lookup");
    assert_eq!(
        res, None,
        "intervening clobbering call must block pre-call lane reuse"
    );
}

#[test]
fn systemv_join_restaged_rdi_recovers_after_dominating_call_and_rejects_unrestaged_arm() {
    let rdi = register(0x38, 8);
    let cond = varnode(0x500);
    let mut options = test_options();
    options.pe_x64_only = false;
    options.format = "ELF64".to_string();
    options.calling_convention = CallingConvention::SystemVAmd64;

    let make_fn = |restage_arm2: bool| {
        let arm2_ops = if restage_arm2 {
            vec![
                op(
                    0,
                    PcodeOpcode::Copy,
                    Some(rdi.clone()),
                    vec![constant(0x22)],
                ),
                op(1, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
            ]
        } else {
            vec![op(0, PcodeOpcode::Branch, None, vec![constant(0x1030)])]
        };
        let mut blocks = vec![
            block_at(
                0x1000,
                0,
                vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        Some(rdi.clone()),
                        vec![constant(0x11)],
                    ),
                    op(1, PcodeOpcode::Call, None, vec![constant(0x2000)]),
                    op(
                        2,
                        PcodeOpcode::CBranch,
                        None,
                        vec![constant(0x1020), cond.clone()],
                    ),
                ],
            ),
            block_at(
                0x1010,
                1,
                vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        Some(rdi.clone()),
                        vec![constant(0x22)],
                    ),
                    op(1, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
                ],
            ),
            block_at(0x1020, 2, arm2_ops),
            block_at(
                0x1030,
                3,
                vec![op(0, PcodeOpcode::Call, None, vec![constant(0x3000)])],
            ),
        ];
        blocks[0].successors = vec![1, 2];
        blocks[1].successors = vec![3];
        blocks[2].successors = vec![3];
        pcode_function(blocks)
    };

    let pcode_both = make_fn(true);
    let mut builder_both = PreviewBuilder::new(&pcode_both, &options, None);
    builder_both.current_lowering_site = Some(LoweringSite {
        block_idx: 3,
        op_idx: 0,
    });
    assert!(
        matches!(
            builder_both.recover_unclobbered_predecessor_arg(&rdi, 3, 0),
            Some(PreHirExpr::Const(0x22, _))
        ),
        "all join predecessors restaging rdi after dominating call must recover 0x22"
    );

    let pcode_partial = make_fn(false);
    let mut builder_partial = PreviewBuilder::new(&pcode_partial, &options, None);
    builder_partial.current_lowering_site = Some(LoweringSite {
        block_idx: 3,
        op_idx: 0,
    });
    assert_eq!(
        builder_partial.recover_unclobbered_predecessor_arg(&rdi, 3, 0),
        None,
        "an unrestaged arm falling back to a clobbering call must reject rdi"
    );
}

fn sysv_x64_test_options() -> MlilPreviewOptions {
    let mut options = test_options();
    options.pe_x64_only = false;
    options.format = "ELF64".to_string();
    options.calling_convention = CallingConvention::SystemVAmd64;
    options.cspec_param_offsets = Some(vec![0x38, 0x30, 0x10, 0x08, 0x80, 0x88]);
    options
}

#[test]
fn register_param_preserves_max_width_when_subregister_read_follows_wide_read() {
    let edi = register(0x38, 4);
    let dil = register(0x38, 1);
    let pcode = pcode_function(vec![block_at(0x1000, 0, vec![])]);
    let options = sysv_x64_test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.entry_arity = 1;

    assert_eq!(builder.register_param(&edi).as_deref(), Some("param_1"));
    assert_eq!(
        builder.params[&0].ty,
        NirType::Int {
            bits: 32,
            signed: false
        }
    );

    assert_eq!(builder.register_param(&dil).as_deref(), Some("param_1"));
    assert_eq!(
        builder.params[&0].ty,
        NirType::Int {
            bits: 32,
            signed: false
        },
        "later sub-register %dil read must not narrow 32-bit param_1 to uchar"
    );
}

#[test]
fn register_param_widens_when_wide_read_follows_subregister_read() {
    let dil = register(0x38, 1);
    let edi = register(0x38, 4);
    let pcode = pcode_function(vec![block_at(0x1000, 0, vec![])]);
    let options = sysv_x64_test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.entry_arity = 1;

    assert_eq!(builder.register_param(&dil).as_deref(), Some("param_1"));
    assert_eq!(
        builder.params[&0].ty,
        NirType::Int {
            bits: 8,
            signed: false
        }
    );

    assert_eq!(builder.register_param(&edi).as_deref(), Some("param_1"));
    assert_eq!(
        builder.params[&0].ty,
        NirType::Int {
            bits: 32,
            signed: false
        },
        "subsequent 32-bit %edi read must widen earlier 8-bit param_1"
    );
}

#[test]
fn register_param_replaces_unconfirmed_stack_placeholder_then_widens_only() {
    let edi = register(0x38, 4);
    let dil = register(0x38, 1);
    let pcode = pcode_function(vec![block_at(0x1000, 0, vec![])]);
    let options = sysv_x64_test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.entry_arity = 7;

    builder.ensure_incoming_stack_param_binding(
        6,
        NirType::Int {
            bits: 32,
            signed: false,
        },
    );
    assert_eq!(
        builder.params[&0].ty,
        NirType::Int {
            bits: 64,
            signed: false
        }
    );

    assert_eq!(builder.register_param(&edi).as_deref(), Some("param_1"));
    assert_eq!(
        builder.params[&0].ty,
        NirType::Int {
            bits: 32,
            signed: false
        },
        "first observed register read must replace unconfirmed pointer_size placeholder"
    );

    assert_eq!(builder.register_param(&dil).as_deref(), Some("param_1"));
    assert_eq!(
        builder.params[&0].ty,
        NirType::Int {
            bits: 32,
            signed: false
        },
        "later 8-bit read must not narrow confirmed 32-bit param_1"
    );
}

fn unique_sized(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

/// Width of SysV `param_1` (`rdi`) after the entry reads `edi` at op 0 and
/// then reads all of `rdi` as an input of op `rdi_read_op`.
fn rdi_param_bits_after_edi_then_rdi_read(ops: Vec<PcodeOp>, rdi_read_op: usize) -> u32 {
    let edi = register(0x38, 4);
    let rdi = register(0x38, 8);
    let pcode = pcode_function(vec![block_at(0x1000, 0, ops)]);
    let options = sysv_x64_test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.entry_arity = 1;
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 0,
    });
    assert_eq!(builder.register_param(&edi).as_deref(), Some("param_1"));
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: rdi_read_op,
    });
    assert_eq!(builder.register_param(&rdi).as_deref(), Some("param_1"));
    match builder.params[&0].ty {
        NirType::Int { bits, .. } => bits,
        ref other => panic!("param_1 is not an integer: {other:?}"),
    }
}

fn edi_entry_read() -> PcodeOp {
    op(
        0,
        PcodeOpcode::Copy,
        Some(unique_sized(0x9000, 4)),
        vec![register(0x38, 4)],
    )
}

#[test]
fn register_param_stays_32_bit_when_wide_read_only_feeds_a_32_bit_result() {
    // `lea eax, [rdi + 1]`: all of `rdi` is read, the low 32 bits are kept.
    let wide = unique_sized(0x9100, 8);
    let eax = register(0x00, 4);
    let ops = vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::IntAdd,
            Some(wide.clone()),
            vec![register(0x38, 8), constant(1)],
        ),
        op(
            2,
            PcodeOpcode::SubPiece,
            Some(eax.clone()),
            vec![wide, constant_sized(0, 4)],
        ),
        op(3, PcodeOpcode::IntZExt, Some(register(0x00, 8)), vec![eax]),
    ];
    assert_eq!(
        rdi_param_bits_after_edi_then_rdi_read(ops, 1),
        32,
        "a 64-bit read that only feeds a truncated result is not 64-bit evidence"
    );
}

#[test]
fn register_param_stays_32_bit_when_upper_half_is_masked_before_the_compare() {
    let masked = unique_sized(0x9100, 8);
    let ops = vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::IntAnd,
            Some(masked.clone()),
            vec![register(0x38, 8), constant(0xffff_ffff)],
        ),
        op(
            2,
            PcodeOpcode::IntLess,
            Some(unique_sized(0x9200, 1)),
            vec![masked, constant(5)],
        ),
        op(
            3,
            PcodeOpcode::CBranch,
            None,
            vec![constant_sized(0x2000, 8), unique_sized(0x9200, 1)],
        ),
    ];
    assert_eq!(rdi_param_bits_after_edi_then_rdi_read(ops, 1), 32);
}

#[test]
fn register_param_widens_to_64_bit_when_the_upper_half_reaches_a_compare() {
    // `rdi + 1` carried through a multiply into a full-width compare.
    let sum = unique_sized(0x9100, 8);
    let scaled = unique_sized(0x9200, 8);
    let ops = vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::IntAdd,
            Some(sum.clone()),
            vec![register(0x38, 8), constant(1)],
        ),
        op(
            2,
            PcodeOpcode::IntMult,
            Some(scaled.clone()),
            vec![sum, constant(3)],
        ),
        op(
            3,
            PcodeOpcode::IntLess,
            Some(unique_sized(0x9300, 1)),
            vec![scaled, constant(0x1_0000_0000)],
        ),
        op(
            4,
            PcodeOpcode::CBranch,
            None,
            vec![constant_sized(0x2000, 8), unique_sized(0x9300, 1)],
        ),
    ];
    assert_eq!(
        rdi_param_bits_after_edi_then_rdi_read(ops, 1),
        64,
        "an upper half that reaches a compare is genuine 64-bit use"
    );
}

#[test]
fn register_param_widens_to_64_bit_when_subpiece_reads_the_upper_bytes() {
    let high = unique_sized(0x9100, 4);
    let ops = vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::SubPiece,
            Some(high.clone()),
            vec![register(0x38, 8), constant_sized(4, 4)],
        ),
        op(
            2,
            PcodeOpcode::IntEqual,
            Some(unique_sized(0x9200, 1)),
            vec![high, constant_sized(0, 4)],
        ),
        op(
            3,
            PcodeOpcode::CBranch,
            None,
            vec![constant_sized(0x2000, 8), unique_sized(0x9200, 1)],
        ),
    ];
    assert_eq!(rdi_param_bits_after_edi_then_rdi_read(ops, 1), 64);
}

#[test]
fn register_param_unproven_wide_read_with_no_explicit_use_does_not_widen() {
    let ops = vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::Copy,
            Some(unique_sized(0x9100, 8)),
            vec![register(0x38, 8)],
        ),
    ];
    assert_eq!(rdi_param_bits_after_edi_then_rdi_read(ops, 1), 32);
}

#[test]
fn register_param_width_rollback_restores_binding_type_and_observed_width() {
    let sum = unique_sized(0x9100, 8);
    let ops = vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::IntAdd,
            Some(sum.clone()),
            vec![register(0x38, 8), constant(1)],
        ),
        op(
            2,
            PcodeOpcode::IntLess,
            Some(unique_sized(0x9300, 1)),
            vec![sum, constant(0x1_0000_0000)],
        ),
        op(
            3,
            PcodeOpcode::CBranch,
            None,
            vec![constant_sized(0x2000, 8), unique_sized(0x9300, 1)],
        ),
    ];
    let pcode = pcode_function(vec![block_at(0x1000, 0, ops)]);
    let options = sysv_x64_test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.entry_arity = 1;
    let int = |bits| NirType::Int {
        bits,
        signed: false,
    };

    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 0,
    });
    builder.register_param(&register(0x38, 4));
    assert_eq!(builder.params[&0].ty, int(32));

    // A speculative lowering widens `param_1`, then is discarded.
    let mark = builder.register_param_width_checkpoint();
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 1,
    });
    builder.register_param(&register(0x38, 8));
    assert_eq!(builder.params[&0].ty, int(64), "precondition: proven widen");
    builder.rollback_register_param_widths(mark);
    assert_eq!(
        builder.params[&0].ty,
        int(32),
        "rollback must restore the binding type, not only the observed width"
    );
    assert_eq!(builder.register_param_width_evidence[&0], 32);

    // The same read, kept this time, widens again: the evidence was undone,
    // not lost.
    builder.register_param(&register(0x38, 8));
    assert_eq!(builder.params[&0].ty, int(64));
}

#[test]
fn register_param_unproven_wide_first_read_keeps_its_width_alone() {
    let ops = vec![op(
        0,
        PcodeOpcode::Copy,
        Some(unique_sized(0x9100, 8)),
        vec![register(0x38, 8)],
    )];
    let pcode = pcode_function(vec![block_at(0x1000, 0, ops)]);
    let options = sysv_x64_test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.entry_arity = 1;
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 0,
    });
    assert_eq!(
        builder.register_param(&register(0x38, 8)).as_deref(),
        Some("param_1")
    );
    assert_eq!(
        builder.params[&0].ty,
        NirType::Int {
            bits: 64,
            signed: false
        },
        "no read proves a width: the first read's own width stands"
    );
}

#[test]
fn register_param_unproven_wide_first_read_is_narrowed_by_a_later_32_bit_read() {
    // `lea eax, [rdi + 1]` first, then `mov [rsp + 8], edi`: the 32-bit read
    // is the only evidence, as it was before the evidence rule.
    let wide = unique_sized(0x9100, 8);
    let eax = register(0x00, 4);
    let ops = vec![
        op(
            0,
            PcodeOpcode::IntAdd,
            Some(wide.clone()),
            vec![register(0x38, 8), constant(1)],
        ),
        op(
            1,
            PcodeOpcode::SubPiece,
            Some(eax),
            vec![wide, constant_sized(0, 4)],
        ),
        op(
            2,
            PcodeOpcode::Copy,
            Some(unique_sized(0x9000, 4)),
            vec![register(0x38, 4)],
        ),
    ];
    let pcode = pcode_function(vec![block_at(0x1000, 0, ops)]);
    let options = sysv_x64_test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.entry_arity = 1;
    let int = |bits| NirType::Int {
        bits,
        signed: false,
    };
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 0,
    });
    builder.register_param(&register(0x38, 8));
    assert_eq!(builder.params[&0].ty, int(64));
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 2,
    });
    builder.register_param(&register(0x38, 4));
    assert_eq!(builder.params[&0].ty, int(32));
}

#[test]
fn register_param_proven_wide_read_is_not_narrowed_by_a_later_32_bit_read() {
    let sum = unique_sized(0x9100, 8);
    let ops = vec![
        op(
            0,
            PcodeOpcode::IntAdd,
            Some(sum.clone()),
            vec![register(0x38, 8), constant(1)],
        ),
        op(
            1,
            PcodeOpcode::IntLess,
            Some(unique_sized(0x9300, 1)),
            vec![sum, constant(0x1_0000_0000)],
        ),
        op(
            2,
            PcodeOpcode::CBranch,
            None,
            vec![constant_sized(0x2000, 8), unique_sized(0x9300, 1)],
        ),
        op(
            2,
            PcodeOpcode::Copy,
            Some(unique_sized(0x9000, 4)),
            vec![register(0x38, 4)],
        ),
    ];
    let pcode = pcode_function(vec![block_at(0x1000, 0, ops)]);
    let options = sysv_x64_test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.entry_arity = 1;
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 0,
    });
    builder.register_param(&register(0x38, 8));
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 2,
    });
    builder.register_param(&register(0x38, 4));
    assert_eq!(
        builder.params[&0].ty,
        NirType::Int {
            bits: 64,
            signed: false
        }
    );
}

#[test]
fn register_param_stays_32_bit_when_the_full_register_is_spilled_to_the_stack() {
    // `mov [rsp], rdi` spills an `int` argument at full width and the reload
    // reads only the low half; the ABI leaves the upper half undefined, so
    // the stored value is not a 64-bit use.
    let ops = vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::Store,
            None,
            vec![
                constant_sized(3, 4),
                unique_sized(0x9400, 8),
                register(0x38, 8),
            ],
        ),
    ];
    assert_eq!(rdi_param_bits_after_edi_then_rdi_read(ops, 1), 32);
}

#[test]
fn register_param_widens_to_64_bit_when_the_register_is_a_memory_address() {
    let ops = vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::Load,
            Some(unique_sized(0x9500, 4)),
            vec![constant_sized(3, 4), register(0x38, 8)],
        ),
    ];
    assert_eq!(
        rdi_param_bits_after_edi_then_rdi_read(ops, 1),
        64,
        "an address is read in full"
    );
}

fn cbranch_on(seq: u32, flag: Varnode) -> PcodeOp {
    op(
        seq,
        PcodeOpcode::CBranch,
        None,
        vec![constant_sized(0x2000, 8), flag],
    )
}

/// `rdi` stays 32-bit when read as an input of each of `read_ops`.
fn assert_rdi_stays_32_bit_at_every_read(ops: &[PcodeOp], read_ops: &[usize]) {
    for &read_op in read_ops {
        assert_eq!(
            rdi_param_bits_after_edi_then_rdi_read(ops.to_vec(), read_op),
            32,
            "the read at op {read_op} must not widen the parameter"
        );
    }
}

#[test]
fn register_param_stays_32_bit_for_the_sbfiz_shape() {
    // `sbfiz x13, x1, #2, #32` and its sign test, as the AArch64 lifter emits
    // them: `x1` is copied to a temporary, the shift amount is `0x40 - 0x3e`
    // (an op over constants, not a literal) and one mask is a `COPY` of a
    // constant. `(x >> 62 | x << 2) & 0x3fffffffc & mask` and `(x >> 31) & 1`
    // keep only bits 0..33 of the low half; every path is branched on, so any
    // leaked taint would be consumed.
    let copy = unique_sized(0xb100, 8);
    let right = unique_sized(0xb200, 8);
    let amount = unique_sized(0xb300, 8);
    let left = unique_sized(0xb400, 8);
    let joined = unique_sized(0xb500, 8);
    let masked = unique_sized(0xb600, 8);
    let sign_shift = unique_sized(0xb700, 8);
    let sign = unique_sized(0xb800, 8);
    let mask_copy = unique_sized(0xb900, 8);
    let both = unique_sized(0xba00, 8);
    let ops = vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::Copy,
            Some(mask_copy.clone()),
            vec![constant(0x3_ffff_ffff)],
        ),
        op(
            2,
            PcodeOpcode::Copy,
            Some(copy.clone()),
            vec![register(0x38, 8)],
        ),
        op(
            3,
            PcodeOpcode::IntRight,
            Some(right.clone()),
            vec![copy.clone(), constant(0x3e)],
        ),
        op(
            4,
            PcodeOpcode::IntSub,
            Some(amount.clone()),
            vec![constant(0x40), constant(0x3e)],
        ),
        op(
            5,
            PcodeOpcode::IntLeft,
            Some(left.clone()),
            vec![copy.clone(), amount],
        ),
        op(
            6,
            PcodeOpcode::IntOr,
            Some(joined.clone()),
            vec![right, left],
        ),
        op(
            7,
            PcodeOpcode::IntAnd,
            Some(masked.clone()),
            vec![joined, constant(0x3_ffff_fffc)],
        ),
        op(
            8,
            PcodeOpcode::IntRight,
            Some(sign_shift.clone()),
            vec![copy, constant(0x1f)],
        ),
        op(
            9,
            PcodeOpcode::IntAnd,
            Some(sign.clone()),
            vec![sign_shift, constant(1)],
        ),
        op(
            10,
            PcodeOpcode::IntAnd,
            Some(both.clone()),
            vec![masked, mask_copy],
        ),
        op(
            11,
            PcodeOpcode::IntLess,
            Some(unique_sized(0xbb00, 1)),
            vec![both, constant(5)],
        ),
        cbranch_on(12, unique_sized(0xbb00, 1)),
        op(
            13,
            PcodeOpcode::IntNotEqual,
            Some(unique_sized(0xbc00, 1)),
            vec![sign, constant(0)],
        ),
        cbranch_on(14, unique_sized(0xbc00, 1)),
    ];
    assert_rdi_stays_32_bit_at_every_read(&ops, &[2]);
}

#[test]
fn register_param_stays_32_bit_when_only_dead_flags_read_the_full_register() {
    // `mov eax, edi; sub rdi, 1; add eax, edi`: `sub` computes carry,
    // overflow and zero flags from all 64 bits on every execution, and
    // nothing reads them.
    let carry = register(0x200, 1);
    let overflow = register(0x201, 1);
    let zero = register(0x202, 1);
    let ops = vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::IntLess,
            Some(carry),
            vec![register(0x38, 8), constant(1)],
        ),
        op(
            2,
            PcodeOpcode::IntSBorrow,
            Some(overflow),
            vec![register(0x38, 8), constant(1)],
        ),
        op(
            3,
            PcodeOpcode::IntEqual,
            Some(zero),
            vec![register(0x38, 8), constant(1)],
        ),
        op(
            4,
            PcodeOpcode::IntSub,
            Some(register(0x38, 8)),
            vec![register(0x38, 8), constant(1)],
        ),
        op(
            5,
            PcodeOpcode::IntAdd,
            Some(register(0x00, 4)),
            vec![register(0x00, 4), register(0x38, 4)],
        ),
    ];
    assert_rdi_stays_32_bit_at_every_read(&ops, &[1, 2, 3, 4]);
}

#[test]
fn register_param_widens_to_64_bit_when_a_flag_of_the_full_register_is_branched_on() {
    let ops = vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::IntEqual,
            Some(unique_sized(0xa800, 1)),
            vec![register(0x38, 8), constant(0)],
        ),
        cbranch_on(2, unique_sized(0xa800, 1)),
    ];
    assert_eq!(rdi_param_bits_after_edi_then_rdi_read(ops, 1), 64);
}

#[test]
fn register_param_widens_to_64_bit_when_a_right_shift_then_mask_keeps_upper_bits() {
    // `(rdi >> 32) & 0xff` is the high word's low byte: an upper-half use.
    let shifted = unique_sized(0xa900, 8);
    let masked = unique_sized(0xaa00, 8);
    let ops = vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::IntRight,
            Some(shifted.clone()),
            vec![register(0x38, 8), constant_sized(32, 1)],
        ),
        op(
            2,
            PcodeOpcode::IntAnd,
            Some(masked.clone()),
            vec![shifted, constant(0xff)],
        ),
        op(
            3,
            PcodeOpcode::IntLess,
            Some(unique_sized(0xab00, 1)),
            vec![masked, constant(5)],
        ),
        cbranch_on(4, unique_sized(0xab00, 1)),
    ];
    assert_eq!(rdi_param_bits_after_edi_then_rdi_read(ops, 1), 64);
}

#[test]
fn register_param_stays_32_bit_when_a_right_shift_then_mask_keeps_only_the_low_half() {
    // `(rdi >> 8) & 0xff` is byte 1 of the register: no upper-half bit.
    let shifted = unique_sized(0xa900, 8);
    let masked = unique_sized(0xaa00, 8);
    let ops = vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::IntRight,
            Some(shifted.clone()),
            vec![register(0x38, 8), constant_sized(8, 1)],
        ),
        op(
            2,
            PcodeOpcode::IntAnd,
            Some(masked.clone()),
            vec![shifted, constant(0xff)],
        ),
        op(
            3,
            PcodeOpcode::IntLess,
            Some(unique_sized(0xab00, 1)),
            vec![masked, constant(5)],
        ),
        cbranch_on(4, unique_sized(0xab00, 1)),
    ];
    assert_rdi_stays_32_bit_at_every_read(&ops, &[1]);
}

#[test]
fn register_param_proof_is_withheld_once_the_function_walk_budget_is_spent() {
    // The same branch-on-flag shape that proves 64 bits, with no steps left:
    // exhausting the budget is "not proved", never a widening.
    let edi = register(0x38, 4);
    let rdi = register(0x38, 8);
    let ops = vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::IntEqual,
            Some(unique_sized(0xa800, 1)),
            vec![rdi.clone(), constant(0)],
        ),
        cbranch_on(2, unique_sized(0xa800, 1)),
    ];
    let pcode = pcode_function(vec![block_at(0x1000, 0, ops)]);
    let options = sysv_x64_test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.entry_arity = 1;
    builder.register_param_walk_budget.set(0);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 0,
    });
    builder.register_param(&edi);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 1,
    });
    builder.register_param(&rdi);
    assert_eq!(
        builder.params[&0].ty,
        NirType::Int {
            bits: 32,
            signed: false
        }
    );
}

/// `shl`'s carry and sign/zero flags as the lifter builds them: a compare of
/// the shifted value, multiplied and or-ed into the flag register, which the
/// next arithmetic instruction overwrites.
fn shl_dead_flag_ops(amount: Varnode) -> Vec<PcodeOp> {
    let shifted = unique_sized(0xc000, 8);
    let carry = register(0x200, 1);
    let zero = register(0x202, 1);
    vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::IntLeft,
            Some(shifted.clone()),
            vec![register(0x38, 8), amount],
        ),
        op(
            2,
            PcodeOpcode::IntSLess,
            Some(unique_sized(0xc100, 1)),
            vec![shifted.clone(), constant(0)],
        ),
        op(
            3,
            PcodeOpcode::IntMult,
            Some(unique_sized(0xc200, 1)),
            vec![unique_sized(0xc100, 1), constant_sized(1, 1)],
        ),
        op(
            4,
            PcodeOpcode::IntOr,
            Some(carry.clone()),
            vec![unique_sized(0xc200, 1), unique_sized(0xc300, 1)],
        ),
        op(
            5,
            PcodeOpcode::IntEqual,
            Some(unique_sized(0xc400, 1)),
            vec![shifted, constant(0)],
        ),
        op(
            6,
            PcodeOpcode::IntAnd,
            Some(unique_sized(0xc500, 1)),
            vec![unique_sized(0xc400, 1), constant_sized(1, 1)],
        ),
        op(
            7,
            PcodeOpcode::IntOr,
            Some(zero),
            vec![unique_sized(0xc500, 1), unique_sized(0xc600, 1)],
        ),
        // The next `add eax, edi` overwrites carry from its own operands.
        op(
            8,
            PcodeOpcode::IntCarry,
            Some(carry),
            vec![register(0x00, 4), register(0x38, 4)],
        ),
    ]
}

#[test]
fn register_param_stays_32_bit_when_shl_by_an_immediate_only_builds_dead_flags() {
    assert_rdi_stays_32_bit_at_every_read(&shl_dead_flag_ops(constant_sized(2, 1)), &[1]);
}

#[test]
fn register_param_stays_32_bit_when_sal_by_one_only_builds_dead_flags() {
    assert_rdi_stays_32_bit_at_every_read(&shl_dead_flag_ops(constant_sized(0, 1)), &[1]);
}

#[test]
fn register_param_stays_32_bit_when_shl_by_cl_only_builds_dead_flags() {
    assert_rdi_stays_32_bit_at_every_read(&shl_dead_flag_ops(register(0x08, 1)), &[1]);
}

#[test]
fn register_param_widens_to_64_bit_when_a_flag_chain_reaches_a_branch() {
    // The same carry chain, branched on instead of overwritten.
    let mut ops = shl_dead_flag_ops(constant_sized(2, 1));
    ops.truncate(5);
    ops.push(cbranch_on(5, register(0x200, 1)));
    assert_eq!(rdi_param_bits_after_edi_then_rdi_read(ops, 1), 64);
}

/// `rdi` is 64-bit when the value `ops` build from its read at op 1 is
/// finally tested at bit 63 and branched on.
fn assert_taint_reaches_the_top_bit(mut ops: Vec<PcodeOp>, last: Varnode) {
    let seq = ops.len() as u32;
    ops.push(op(
        seq,
        PcodeOpcode::IntAnd,
        Some(unique_sized(0xd800, 8)),
        vec![last, constant(i64::MIN)],
    ));
    ops.push(op(
        seq + 1,
        PcodeOpcode::IntNotEqual,
        Some(unique_sized(0xd900, 1)),
        vec![unique_sized(0xd800, 8), constant(0)],
    ));
    ops.push(cbranch_on(seq + 2, unique_sized(0xd900, 1)));
    assert_eq!(rdi_param_bits_after_edi_then_rdi_read(ops, 1), 64);
}

#[test]
fn register_param_widens_to_64_bit_when_a_carry_spreads_the_taint_upward() {
    // `(rdi >> 32) + 1` taints bits 0..31, and the add's carry can reach bit
    // 63: an identity transfer would lose it at the `& 1 << 63`.
    let shifted = unique_sized(0xd000, 8);
    let sum = unique_sized(0xd100, 8);
    let ops = vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::IntRight,
            Some(shifted.clone()),
            vec![register(0x38, 8), constant_sized(32, 1)],
        ),
        op(
            2,
            PcodeOpcode::IntAdd,
            Some(sum.clone()),
            vec![shifted, constant(1)],
        ),
    ];
    assert_taint_reaches_the_top_bit(ops, sum);
}

#[test]
fn register_param_widens_to_64_bit_when_a_sign_extension_fills_the_top_bits() {
    // `sext((rdi >> 32):4)`: bit 31 of the low word is tainted, so every
    // extension bit up to 63 is too.
    let shifted = unique_sized(0xd000, 8);
    let low = unique_sized(0xd100, 4);
    let extended = unique_sized(0xd200, 8);
    let ops = vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::IntRight,
            Some(shifted.clone()),
            vec![register(0x38, 8), constant_sized(32, 1)],
        ),
        op(
            2,
            PcodeOpcode::SubPiece,
            Some(low.clone()),
            vec![shifted, constant_sized(0, 4)],
        ),
        op(3, PcodeOpcode::IntSExt, Some(extended.clone()), vec![low]),
    ];
    assert_taint_reaches_the_top_bit(ops, extended);
}

#[test]
fn register_param_widens_to_64_bit_when_an_arithmetic_right_shift_fills_the_sign() {
    // `rdi >> 4` (arithmetic): bit 63 is tainted, so bits 60..63 of the
    // result are too.
    let shifted = unique_sized(0xd000, 8);
    let ops = vec![
        edi_entry_read(),
        op(
            1,
            PcodeOpcode::IntSRight,
            Some(shifted.clone()),
            vec![register(0x38, 8), constant_sized(4, 1)],
        ),
    ];
    assert_taint_reaches_the_top_bit(ops, shifted);
}

#[test]
fn register_param_widens_to_64_bit_through_a_loop_phi() {
    // `rax = rdi` before a loop that increments `rax` and branches back on a
    // compare: the upper half reaches the compare only through the phi at
    // the loop head. The CFG comes from the branch target and layout
    // fall-through, as the builder derives it.
    let rax = register(0x00, 8);
    let flag = unique_sized(0xe100, 1);
    let entry = block_at(
        0x1000,
        0,
        vec![
            edi_entry_read(),
            op(
                1,
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![register(0x38, 8)],
            ),
        ],
    );
    let body = block_at(
        0x1010,
        1,
        vec![
            op(
                2,
                PcodeOpcode::IntAdd,
                Some(rax.clone()),
                vec![rax.clone(), constant(1)],
            ),
            op(
                3,
                PcodeOpcode::IntLess,
                Some(flag.clone()),
                vec![rax, constant(5)],
            ),
            op(4, PcodeOpcode::CBranch, None, vec![constant(0x1010), flag]),
        ],
    );
    let pcode = pcode_function(vec![entry, body]);
    let options = sysv_x64_test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.entry_arity = 1;
    assert!(
        builder
            .scalar_ssa
            .phis
            .values()
            .any(|phis| !phis.is_empty()),
        "the loop head must have a phi for this test to mean anything"
    );
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 0,
    });
    builder.register_param(&register(0x38, 4));
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 1,
    });
    builder.register_param(&register(0x38, 8));
    assert_eq!(
        builder.params[&0].ty,
        NirType::Int {
            bits: 64,
            signed: false
        }
    );
}

#[test]
fn register_param_write_target_is_not_width_evidence() {
    // A write into the parameter's register family names the parameter but
    // is not a read of the incoming value.
    let pcode = pcode_function(vec![block_at(0x1000, 0, vec![])]);
    let options = sysv_x64_test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.entry_arity = 7;
    builder.ensure_incoming_stack_param_binding(
        6,
        NirType::Int {
            bits: 32,
            signed: false,
        },
    );
    let placeholder = NirType::Int {
        bits: 64,
        signed: false,
    };
    assert_eq!(builder.params[&0].ty, placeholder);

    assert_eq!(
        builder
            .register_param_for_write(&register(0x38, 4))
            .as_deref(),
        Some("param_1")
    );
    assert_eq!(builder.params[&0].ty, placeholder);
    assert!(!builder.register_param_width_evidence.contains_key(&0));

    assert_eq!(
        builder.register_param(&register(0x38, 4)).as_deref(),
        Some("param_1")
    );
    assert_eq!(
        builder.params[&0].ty,
        NirType::Int {
            bits: 32,
            signed: false
        },
        "the same register as a read is evidence"
    );
}

#[test]
fn int_right_on_wider_signed_carrier_coerces_to_unsigned_lane_view() {
    let ecx_in_rcx = register(0x08, 4);
    let out = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x9100,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let shift_op = op(
        0,
        PcodeOpcode::IntRight,
        Some(out),
        vec![ecx_in_rcx.clone(), constant_sized(3, 4)],
    );
    let pcode = pcode_function(vec![block_at(0x1000, 0, vec![shift_op.clone()])]);
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.temps.insert(
        "rcx".to_string(),
        PreHirBinding {
            name: "rcx".to_string(),
            ty: NirType::Int {
                bits: 64,
                signed: true,
            },
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        },
    );
    let key = VarnodeKey::from(&register(0x08, 4));
    builder
        .explicit_merge_bindings
        .insert((0, key), "rcx".to_string());
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 0,
    });

    let lowered = builder
        .lower_binary_op(&shift_op, &mut HashSet::default())
        .expect("lower IntRight");
    assert_eq!(
        lowered,
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(PreHirExpr::Cast {
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                expr: Box::new(PreHirExpr::Var("rcx".to_string())),
            }),
            rhs: Box::new(PreHirExpr::Const(
                3,
                NirType::Int {
                    bits: 32,
                    signed: false,
                }
            )),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
        }
    );
}

/// `opcode(in0, in1)` lowered with `rcx`/`rdx` as the 64-bit carriers of the
/// two inputs, whose declared signedness is given.
fn lower_signedness_sensitive_op(
    opcode: PcodeOpcode,
    in0: Varnode,
    in1: Varnode,
    carrier_signed: bool,
) -> PreHirExpr {
    let out = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x9100,
        size: in0.size,
        is_constant: false,
        constant_val: 0,
    };
    let operation = op(0, opcode, Some(out), vec![in0.clone(), in1.clone()]);
    let pcode = pcode_function(vec![block_at(0x1000, 0, vec![operation.clone()])]);
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    for (name, vn) in [("rcx", &in0), ("rdx", &in1)] {
        if vn.is_constant {
            continue;
        }
        builder.temps.insert(
            name.to_string(),
            PreHirBinding {
                name: name.to_string(),
                ty: NirType::Int {
                    bits: 64,
                    signed: carrier_signed,
                },
                surface_type_name: None,
                origin: Some(NirBindingOrigin::TempPreserved),
                initializer: None,
            },
        );
        builder
            .explicit_merge_bindings
            .insert((0, VarnodeKey::from(vn)), name.to_string());
    }
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 0,
    });
    builder
        .lower_binary_op(&operation, &mut HashSet::default())
        .expect("lower op")
}

fn viewed(name: &str, bits: u32, signed: bool) -> PreHirExpr {
    PreHirExpr::Cast {
        ty: NirType::Int { bits, signed },
        expr: Box::new(PreHirExpr::Var(name.to_string())),
    }
}

fn operands(expr: PreHirExpr) -> (PreHirBinaryOp, PreHirExpr, PreHirExpr) {
    match expr {
        PreHirExpr::Binary { op, lhs, rhs, .. } => (op, *lhs, *rhs),
        other => panic!("expected a binary op, got {other:?}"),
    }
}

#[test]
fn int_sright_reads_a_signed_lane_of_an_unsigned_carrier() {
    let (op, lhs, _) = operands(lower_signedness_sensitive_op(
        PcodeOpcode::IntSRight,
        register(0x08, 4),
        constant_sized(3, 4),
        false,
    ));
    assert_eq!(op, PreHirBinaryOp::Sar);
    assert_eq!(lhs, viewed("rcx", 32, true));
}

#[test]
fn int_div_and_rem_read_unsigned_lanes_of_a_signed_carrier() {
    for (opcode, expected) in [
        (PcodeOpcode::IntDiv, PreHirBinaryOp::Div),
        (PcodeOpcode::IntRem, PreHirBinaryOp::Mod),
    ] {
        let (op, lhs, rhs) = operands(lower_signedness_sensitive_op(
            opcode,
            register(0x08, 4),
            register(0x10, 4),
            true,
        ));
        assert_eq!(op, expected);
        assert_eq!(lhs, viewed("rcx", 32, false), "{opcode:?} lhs");
        assert_eq!(rhs, viewed("rdx", 32, false), "{opcode:?} rhs");
    }
}

#[test]
fn int_sdiv_and_srem_read_signed_lanes_of_an_unsigned_carrier() {
    for (opcode, expected) in [
        (PcodeOpcode::IntSDiv, PreHirBinaryOp::Div),
        (PcodeOpcode::IntSRem, PreHirBinaryOp::Mod),
    ] {
        let (op, lhs, rhs) = operands(lower_signedness_sensitive_op(
            opcode,
            register(0x08, 4),
            register(0x10, 4),
            false,
        ));
        assert_eq!(op, expected);
        assert_eq!(lhs, viewed("rcx", 32, true), "{opcode:?} lhs");
        assert_eq!(rhs, viewed("rdx", 32, true), "{opcode:?} rhs");
    }
}

#[test]
fn full_width_unsigned_ops_get_an_unsigned_view_of_a_signed_binding() {
    // Same width, so there is no lane to take: the view is the whole point.
    let (_, lhs, rhs) = operands(lower_signedness_sensitive_op(
        PcodeOpcode::IntDiv,
        register(0x08, 8),
        register(0x10, 8),
        true,
    ));
    assert_eq!(lhs, viewed("rcx", 64, false));
    assert_eq!(rhs, viewed("rdx", 64, false));
}

#[test]
fn signedness_view_wraps_signed_computed_operand() {
    // `(rcx + 3) >> k`: a signed computed operand feeding a logical shift or
    // unsigned divide gets an explicit unsigned view, while an already-unsigned
    // computed operand needs no duplicate cast.
    let pcode = pcode_function(vec![block_at(0x1000, 0, vec![])]);
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let signed_64 = NirType::Int {
        bits: 64,
        signed: true,
    };
    let unsigned_64 = NirType::Int {
        bits: 64,
        signed: false,
    };
    let signed_sum = PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(PreHirExpr::Var("rcx".to_string())),
        rhs: Box::new(PreHirExpr::Const(3, signed_64.clone())),
        ty: signed_64,
    };
    assert_eq!(
        builder.coerce_signedness_sensitive_operand(signed_sum.clone(), &register(0x08, 8), false),
        PreHirExpr::Cast {
            ty: unsigned_64.clone(),
            expr: Box::new(signed_sum),
        }
    );

    let unsigned_sum = PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(PreHirExpr::Var("rcx".to_string())),
        rhs: Box::new(PreHirExpr::Const(3, unsigned_64.clone())),
        ty: unsigned_64,
    };
    assert_eq!(
        builder.coerce_signedness_sensitive_operand(
            unsigned_sum.clone(),
            &register(0x08, 8),
            false
        ),
        unsigned_sum
    );
}

#[test]
fn float_ops_retype_constant_operands_as_float_while_int2float_keeps_int() {
    use crate::midend::orchestrate::builder_names::render_mlil_preview;
    use crate::midend::print_prehir_function;

    let xmm0 = register(0x5000, 8);
    let xmm1 = register(0x5020, 8);
    let cmp_out = register(0x200, 1);
    let bound_bits = (2147483648.0_f64).to_bits() as i64;
    let rax = register(0x0, 8);
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    let pcode = pcode_function(vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::FloatLess,
                    Some(cmp_out.clone()),
                    vec![xmm0.clone(), Varnode::constant(bound_bits, 8)],
                ),
                op(
                    1,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(0x1020), cmp_out],
                ),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(
                    2,
                    PcodeOpcode::Copy,
                    Some(rax.clone()),
                    vec![Varnode::constant(0, 8)],
                ),
                op(3, PcodeOpcode::Return, None, vec![rax.clone()]),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(
                    4,
                    PcodeOpcode::FloatAdd,
                    Some(xmm0.clone()),
                    vec![
                        xmm0.clone(),
                        Varnode::constant((1.5_f64).to_bits() as i64, 8),
                    ],
                ),
                op(
                    5,
                    PcodeOpcode::FloatInt2Float,
                    Some(xmm1.clone()),
                    vec![Varnode::constant(42, 4)],
                ),
                op(
                    6,
                    PcodeOpcode::FloatAdd,
                    Some(xmm0.clone()),
                    vec![xmm0.clone(), xmm1],
                ),
                op(7, PcodeOpcode::FloatTrunc, Some(rax.clone()), vec![xmm0]),
                op(8, PcodeOpcode::Return, None, vec![rax]),
            ],
        ),
    ]);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let func = builder
        .build_hir("float_const_test", 0x1000)
        .expect("build prehir");
    let prehir = print_prehir_function(&func);
    assert!(
        prehir.contains("2147483648.0"),
        "expected float literal 2147483648.0 in PreHIR:\n{prehir}"
    );
    assert!(
        prehir.contains("1.5"),
        "expected float literal 1.5 in PreHIR:\n{prehir}"
    );
    assert!(
        prehir.contains("(double)42"),
        "FloatInt2Float input must remain an integer literal in PreHIR:\n{prehir}"
    );
    assert!(
        !prehir.contains("4746794007248502784"),
        "integer bit pattern leaked into PreHIR:\n{prehir}"
    );

    let rendered =
        render_mlil_preview(&pcode, "float_const_test", 0x1000, &options).expect("render");
    assert!(
        rendered.contains("2147483648.0") || rendered.contains("1.5"),
        "expected rendered float literals:\n{rendered}"
    );
    assert!(
        !rendered.contains("4746794007248502784"),
        "integer bit pattern leaked into rendered C:\n{rendered}"
    );
}

#[test]
fn copy_from_rsp_resolves_to_stack_local_address() {
    let rsp = register(0x20, 8);
    let rdx = register(0x10, 8);
    let rdi = register(0x38, 8);
    let ops = vec![
        op(
            0,
            PcodeOpcode::IntSub,
            Some(rsp.clone()),
            vec![rsp.clone(), constant(0x28)],
        ),
        op(
            1,
            PcodeOpcode::Store,
            None,
            vec![constant(3), rsp.clone(), rdi.clone()],
        ),
        op(2, PcodeOpcode::Copy, Some(rdx.clone()), vec![rsp.clone()]),
        op(
            3,
            PcodeOpcode::Store,
            None,
            vec![constant(3), rdi.clone(), rdx.clone()],
        ),
        op(4, PcodeOpcode::Return, None, vec![constant(0)]),
    ];
    let pcode = pcode_function(vec![block_at(0x1000, 0, ops)]);
    let options = test_options();
    let code = crate::midend::render_mlil_preview(&pcode, "copy_rsp", 0x1000, &options)
        .expect("preview render");
    assert!(
        code.contains('&') && !code.contains("- 40") && !code.contains("- 0x28"),
        "mov rdx, rsp must resolve to the stack local's address instead of entry_rsp - 40:\n{code}"
    );
}

/// `push rbp; mov rbp, rsp; sub rsp, 0x90; lea rsi, [rbp-0x90]`: a free `rsp`
/// in the output is the stack pointer on entry -- the value a reader, and the
/// verifier, bind it to -- so a stack-pointer read past the push is that
/// value minus 8, not a second, unmarked meaning of the same name. Without
/// the offset, `rbp - 0x90` lowers to `rsp - 0x90`, eight bytes above the
/// buffer the machine passes.
#[test]
fn a_stack_pointer_read_is_offset_from_its_entry_value() {
    let rsp = register(0x20, 8);
    let rbp = register(0x28, 8);
    let rsi = register(0x30, 8);
    let rax = register(0x00, 8);
    let lea = varnode(0x100);
    let lower_rsi = |adjust: Vec<PcodeOp>| {
        let mut ops = vec![
            op(
                0,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), constant(8)],
            ),
            op(
                1,
                PcodeOpcode::Store,
                None,
                vec![constant(3), rsp.clone(), rbp.clone()],
            ),
            op(2, PcodeOpcode::Copy, Some(rbp.clone()), vec![rsp.clone()]),
        ];
        ops.extend(adjust);
        let at = ops.len() as u32;
        ops.push(op(
            at,
            PcodeOpcode::IntAdd,
            Some(lea.clone()),
            vec![rbp.clone(), constant(-0x90)],
        ));
        ops.push(op(
            at + 1,
            PcodeOpcode::Copy,
            Some(rsi.clone()),
            vec![lea.clone()],
        ));
        let use_site = ops.len();
        ops.push(op(
            use_site as u32,
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![rsi.clone()],
        ));
        let pcode = pcode_function(vec![block_at(0x1000, 0, ops)]);
        let options = test_options();
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        builder.current_lowering_site = Some(LoweringSite {
            block_idx: 0,
            op_idx: use_site,
        });
        builder
            .lower_varnode(&rsi, &mut HashSet::default())
            .expect("lowers")
    };
    let u64_ty = NirType::Int {
        bits: 64,
        signed: false,
    };
    let rbp_at = |entry_depth: Option<i64>| match entry_depth {
        Some(depth) => PreHirExpr::Binary {
            op: PreHirBinaryOp::Sub,
            lhs: Box::new(PreHirExpr::Var("rsp".to_string())),
            rhs: Box::new(PreHirExpr::Const(depth, u64_ty.clone())),
            ty: u64_ty.clone(),
        },
        None => PreHirExpr::Var("rsp".to_string()),
    };
    let lea_of = |base: PreHirExpr| PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(base),
        rhs: Box::new(PreHirExpr::Const(-0x90, u64_ty.clone())),
        ty: NirType::Int {
            bits: 64,
            signed: true,
        },
    };

    // A fixed frame: the read sits 8 + 0x90 bytes below entry.
    let fixed = lower_rsi(vec![op(
        3,
        PcodeOpcode::IntSub,
        Some(rsp.clone()),
        vec![rsp.clone(), constant(0x90)],
    )]);
    // `rbp` took `rsp` after the push: entry minus 8.
    assert_eq!(fixed, lea_of(rbp_at(Some(8))));

    // A dynamic adjustment proves no depth: the read keeps the bare name,
    // exactly as before.
    let dynamic = lower_rsi(vec![op(
        3,
        PcodeOpcode::IntSub,
        Some(rsp.clone()),
        vec![rsp.clone(), register(0x10, 8)],
    )]);
    assert_eq!(dynamic, lea_of(rbp_at(None)));
}

/// Lower the stack-pointer read `sp` at `site` of `blocks`.
fn stack_pointer_read_at(
    blocks: Vec<crate::pcode::PcodeBasicBlock>,
    options: &MlilPreviewOptions,
    sp: &Varnode,
    site: LoweringSite,
) -> PreHirExpr {
    let pcode = pcode_function(blocks);
    let mut builder = PreviewBuilder::new(&pcode, options, None);
    builder.current_lowering_site = Some(site);
    builder
        .lower_varnode(sp, &mut HashSet::default())
        .expect("lowers")
}

/// `name - depth` (or `name + depth` for a negative depth) at `bytes` wide.
fn entry_relative(name: &str, below_entry: i64, bytes: u32) -> PreHirExpr {
    let ty = NirType::Int {
        bits: bytes * 8,
        signed: false,
    };
    PreHirExpr::Binary {
        op: if below_entry > 0 {
            PreHirBinaryOp::Sub
        } else {
            PreHirBinaryOp::Add
        },
        lhs: Box::new(PreHirExpr::Var(name.to_string())),
        rhs: Box::new(PreHirExpr::Const(below_entry.abs(), ty.clone())),
        ty,
    }
}

/// `push rbp; sub rsp, 0x20` as p-code, from `seq` on.
fn push_rbp_and_reserve(seq: u32) -> Vec<PcodeOp> {
    let rsp = register(0x20, 8);
    vec![
        op(
            seq,
            PcodeOpcode::IntSub,
            Some(rsp.clone()),
            vec![rsp.clone(), constant(8)],
        ),
        op(
            seq + 1,
            PcodeOpcode::Store,
            None,
            vec![constant(3), rsp.clone(), register(0x28, 8)],
        ),
        op(
            seq + 2,
            PcodeOpcode::IntSub,
            Some(rsp.clone()),
            vec![rsp, constant(0x20)],
        ),
    ]
}

/// Two paths reach a join at different depths: no single depth holds there,
/// so the read keeps the bare name, and so does every other read of the
/// function (the coordinates fail closed as a whole). At equal depths the
/// read is `rsp - 0x28`.
#[test]
fn a_stack_pointer_read_after_a_join_of_different_depths_keeps_the_bare_name() {
    let rsp = register(0x20, 8);
    let read_at_join = |extra_push: bool| {
        let mut entry = push_rbp_and_reserve(0);
        entry.push(op(
            3,
            PcodeOpcode::CBranch,
            None,
            vec![constant(0x1020), varnode(0x80)],
        ));
        let side = if extra_push {
            op(
                4,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), constant(8)],
            )
        } else {
            op(
                4,
                PcodeOpcode::Copy,
                Some(register(0, 8)),
                vec![constant(0)],
            )
        };
        stack_pointer_read_at(
            vec![
                block_at(0x1000, 0, entry),
                block_at(0x1010, 1, vec![side]),
                block_at(
                    0x1020,
                    2,
                    vec![
                        op(
                            5,
                            PcodeOpcode::Copy,
                            Some(register(0, 8)),
                            vec![rsp.clone()],
                        ),
                        op(6, PcodeOpcode::Return, None, vec![constant(0)]),
                    ],
                ),
            ],
            &test_options(),
            &rsp,
            LoweringSite {
                block_idx: 2,
                op_idx: 0,
            },
        )
    };

    assert_eq!(read_at_join(false), entry_relative("rsp", 0x28, 8));
    assert_eq!(read_at_join(true), PreHirExpr::Var("rsp".to_string()));
}

/// A loop that pushes reaches its header at a new depth on every iteration;
/// the read after it keeps the bare name. The same loop without the push
/// keeps `rsp - 0x28`.
#[test]
fn a_stack_pointer_read_after_a_loop_that_pushes_keeps_the_bare_name() {
    let rsp = register(0x20, 8);
    let read_after_loop = |push_in_loop: bool| {
        let body = if push_in_loop {
            op(
                3,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), constant(8)],
            )
        } else {
            op(
                3,
                PcodeOpcode::Copy,
                Some(register(0, 8)),
                vec![constant(0)],
            )
        };
        stack_pointer_read_at(
            vec![
                block_at(0x1000, 0, push_rbp_and_reserve(0)),
                block_at(
                    0x1010,
                    1,
                    vec![
                        body,
                        op(
                            4,
                            PcodeOpcode::CBranch,
                            None,
                            vec![constant(0x1010), varnode(0x80)],
                        ),
                    ],
                ),
                block_at(
                    0x1020,
                    2,
                    vec![
                        op(
                            5,
                            PcodeOpcode::Copy,
                            Some(register(0, 8)),
                            vec![rsp.clone()],
                        ),
                        op(6, PcodeOpcode::Return, None, vec![constant(0)]),
                    ],
                ),
            ],
            &test_options(),
            &rsp,
            LoweringSite {
                block_idx: 2,
                op_idx: 0,
            },
        )
    };

    assert_eq!(read_after_loop(false), entry_relative("rsp", 0x28, 8));
    assert_eq!(read_after_loop(true), PreHirExpr::Var("rsp".to_string()));
}

/// A call pushes its return address and, on a caller-clean x86-64 ABI,
/// returns with the stack pointer where it was. On x86-32 the callee may pop
/// its arguments (stdcall), and no call-site fact says it does not: the
/// read after the call keeps the bare name. On x86-64 it is `rsp - 0x28`.
#[test]
fn a_stack_pointer_read_after_an_x86_32_call_keeps_the_bare_name() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;
    use crate::midend::support::CallingConvention;
    let read_after_call = |x86_32: bool| {
        let (bytes, sp, fp, ret) = if x86_32 {
            (4, register(0x10, 4), register(0x14, 4), register(0, 4))
        } else {
            (8, register(0x20, 8), register(0x28, 8), register(0, 8))
        };
        let word = |value: i64| constant_sized(value, bytes);
        let at = |seq: u32, address: u64, opcode, output, inputs| PcodeOp {
            seq_num: seq,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        };
        let ops = vec![
            // push ebp / push rbp
            at(
                0,
                0x1000,
                PcodeOpcode::IntSub,
                Some(sp.clone()),
                vec![sp.clone(), word(i64::from(bytes))],
            ),
            at(
                1,
                0x1000,
                PcodeOpcode::Store,
                None,
                vec![constant(3), sp.clone(), fp],
            ),
            // sub esp, 0x20
            at(
                2,
                0x1001,
                PcodeOpcode::IntSub,
                Some(sp.clone()),
                vec![sp.clone(), word(0x20)],
            ),
            // call 0x1800: push the return address, then transfer
            at(
                3,
                0x1005,
                PcodeOpcode::IntSub,
                Some(sp.clone()),
                vec![sp.clone(), word(i64::from(bytes))],
            ),
            at(
                4,
                0x1005,
                PcodeOpcode::Store,
                None,
                vec![constant(3), sp.clone(), word(0x100a)],
            ),
            at(5, 0x1005, PcodeOpcode::Call, None, vec![word(0x1800)]),
            at(6, 0x100a, PcodeOpcode::Copy, Some(ret), vec![sp.clone()]),
            at(7, 0x100c, PcodeOpcode::Return, None, vec![word(0)]),
        ];
        let mut options = test_options();
        if x86_32 {
            options.pe_x64_only = false;
            options.is_64bit = false;
            options.pointer_size = 4;
            options.format = "PE32".to_string();
            options.calling_convention = CallingConvention::X86_32;
        } else {
            options.calling_convention = CallingConvention::SystemVAmd64;
        }
        apply_preview_cspec(&mut options);
        stack_pointer_read_at(
            vec![block_at(0x1000, 0, ops)],
            &options,
            &sp,
            LoweringSite {
                block_idx: 0,
                op_idx: 6,
            },
        )
    };

    assert_eq!(read_after_call(false), entry_relative("rsp", 0x28, 8));
    assert_eq!(read_after_call(true), PreHirExpr::Var("esp".to_string()));
}

/// A read after the stack pointer is raised past its entry value (an
/// epilogue that also pops the caller's slot, as before a tail jump) sits
/// above entry: `rsp + 8`, not `rsp - 8` and not the bare name.
#[test]
fn a_stack_pointer_read_past_entry_is_offset_upward() {
    let rsp = register(0x20, 8);
    let mut ops = push_rbp_and_reserve(0);
    ops.push(op(
        3,
        PcodeOpcode::IntAdd,
        Some(rsp.clone()),
        vec![rsp.clone(), constant(0x30)],
    ));
    ops.push(op(
        4,
        PcodeOpcode::Copy,
        Some(register(0, 8)),
        vec![rsp.clone()],
    ));
    ops.push(op(5, PcodeOpcode::Return, None, vec![constant(0)]));
    let read = stack_pointer_read_at(
        vec![block_at(0x1000, 0, ops)],
        &test_options(),
        &rsp,
        LoweringSite {
            block_idx: 0,
            op_idx: 4,
        },
    );
    assert_eq!(read, entry_relative("rsp", -8, 8));
}

#[test]
fn join_block_untouched_param_read_before_return_write_stays_param() {
    let r2 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x10,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let r2l = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x14,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let r3l = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x1c,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let r14 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x70,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let cond = varnode(0x100);
    let sum = varnode(0x104);
    let make_op = |seq_num: u32,
                   addr: u64,
                   opcode: PcodeOpcode,
                   output: Option<Varnode>,
                   inputs: Vec<Varnode>| PcodeOp {
        seq_num,
        opcode,
        address: addr,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let pcode = pcode_function(vec![
        crate::pcode::PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![1, 2],
            ops: vec![
                make_op(
                    0,
                    0x1000,
                    PcodeOpcode::IntSLessEqual,
                    Some(cond.clone()),
                    vec![r2l.clone(), r3l.clone()],
                ),
                make_op(
                    1,
                    0x1000,
                    PcodeOpcode::CBranch,
                    None,
                    vec![Varnode::constant(0x100c, 8), cond],
                ),
            ],
        },
        crate::pcode::PcodeBasicBlock {
            index: 1,
            start_address: 0x1006,
            successors: vec![2],
            ops: vec![make_op(
                2,
                0x1006,
                PcodeOpcode::Int2Comp,
                Some(r3l.clone()),
                vec![r3l.clone()],
            )],
        },
        crate::pcode::PcodeBasicBlock {
            index: 2,
            start_address: 0x100c,
            successors: vec![],
            ops: vec![
                make_op(
                    3,
                    0x100c,
                    PcodeOpcode::IntAdd,
                    Some(sum.clone()),
                    vec![r3l, r2l.clone()],
                ),
                make_op(4, 0x100e, PcodeOpcode::IntSExt, Some(r2), vec![sum]),
                make_op(5, 0x1012, PcodeOpcode::Return, None, vec![r14]),
            ],
        },
    ]);
    let mut options = test_options();
    options.calling_convention = CallingConvention::Generic;
    options.is_64bit = true;
    options.pointer_size = 8;
    options.language_id = Some("s390x:BE:64:default".to_string());
    options.compiler_spec_id = Some("default".to_string());
    options.cspec_param_offsets = Some(vec![0x10, 0x18, 0x20, 0x28, 0x30]);
    let s390x_model = crate::midend::cspec::register_model_for_language("s390x:BE:64:default")
        .expect("s390x register model");
    options.sla_register_map = Some(s390x_model.to_offset_map().into_iter().collect());

    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let mut visiting = HashSet::default();
    let expr = builder
        .with_lowering_site(
            LoweringSite {
                block_idx: 2,
                op_idx: 0,
            },
            |b| b.lower_varnode(&r2l, &mut visiting),
        )
        .expect("lower r2l in join block");
    assert_eq!(expr, PreHirExpr::Var("param_1".to_string()));
}

#[test]
fn s390x_cmov_pick_false_arm_preserves_join_addition() {
    let r2 = register(0x10, 8);
    let r2l = register(0x14, 4);
    let r3l = register(0x1c, 4);
    let r14 = register(0x70, 8);
    let sized_unique = |off: u64, size: u32| Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: off,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let cond = sized_unique(0x100, 1);
    let u2 = sized_unique(0x38700, 4);
    let u3 = sized_unique(0x38900, 4);
    let u38c = sized_unique(0x38c00, 1);
    let u38d = sized_unique(0x38d00, 1);
    let u38f = sized_unique(0x38f00, 1);
    let u390 = sized_unique(0x39000, 1);
    let u8_vn = sized_unique(0xf600, 4);
    let u9_vn = sized_unique(0xf700, 4);
    let i10 = sized_unique(0xf900, 4);
    let ue = sized_unique(0xe00, 1);
    let uf = sized_unique(0xf00, 1);
    let u11 = sized_unique(0x1100, 1);
    let u12 = sized_unique(0x1200, 1);
    let u14 = sized_unique(0x1400, 1);
    let u15 = sized_unique(0x1500, 1);
    let cc0 = register(0x220, 1);
    let cc1 = register(0x221, 1);
    let cc2 = register(0x222, 1);
    let cc3 = register(0x223, 1);
    let cca = register(0x224, 1);
    let ccb = register(0x225, 1);
    let make_op = |seq_num: u32,
                   addr: u64,
                   opcode: PcodeOpcode,
                   output: Option<Varnode>,
                   inputs: Vec<Varnode>| PcodeOp {
        seq_num,
        opcode,
        address: addr,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let pcode = pcode_function(vec![
        crate::pcode::PcodeBasicBlock {
            index: 0,
            start_address: 0x1001270,
            successors: vec![1, 2],
            ops: vec![
                make_op(
                    0,
                    0x1001270,
                    PcodeOpcode::IntSLessEqual,
                    Some(cond.clone()),
                    vec![r2l.clone(), r3l.clone()],
                ),
                make_op(
                    1,
                    0x1001270,
                    PcodeOpcode::CBranch,
                    None,
                    vec![Varnode::constant(0x1001278, 8), cond],
                ),
            ],
        },
        crate::pcode::PcodeBasicBlock {
            index: 1,
            start_address: 0x1001276,
            successors: vec![2],
            ops: vec![
                make_op(
                    2,
                    0x1001276,
                    PcodeOpcode::Copy,
                    Some(u2.clone()),
                    vec![r3l.clone()],
                ),
                make_op(
                    3,
                    0x1001276,
                    PcodeOpcode::Int2Comp,
                    Some(u3.clone()),
                    vec![u2.clone()],
                ),
                make_op(
                    4,
                    0x1001276,
                    PcodeOpcode::IntSBorrow,
                    Some(cc3.clone()),
                    vec![Varnode::constant(0, 4), u2],
                ),
                make_op(
                    5,
                    0x1001276,
                    PcodeOpcode::IntEqual,
                    Some(cc0.clone()),
                    vec![u3.clone(), Varnode::constant(0, 4)],
                ),
                make_op(
                    6,
                    0x1001276,
                    PcodeOpcode::IntSLess,
                    Some(u38c.clone()),
                    vec![u3.clone(), Varnode::constant(0, 4)],
                ),
                make_op(
                    7,
                    0x1001276,
                    PcodeOpcode::BoolNegate,
                    Some(u38d.clone()),
                    vec![cc3.clone()],
                ),
                make_op(
                    8,
                    0x1001276,
                    PcodeOpcode::BoolAnd,
                    Some(cc1.clone()),
                    vec![u38c, u38d],
                ),
                make_op(
                    9,
                    0x1001276,
                    PcodeOpcode::IntSLess,
                    Some(u38f.clone()),
                    vec![Varnode::constant(0, 4), u3.clone()],
                ),
                make_op(
                    10,
                    0x1001276,
                    PcodeOpcode::BoolNegate,
                    Some(u390.clone()),
                    vec![cc3.clone()],
                ),
                make_op(
                    11,
                    0x1001276,
                    PcodeOpcode::BoolAnd,
                    Some(cc2.clone()),
                    vec![u38f, u390],
                ),
                make_op(
                    12,
                    0x1001276,
                    PcodeOpcode::BoolOr,
                    Some(cca.clone()),
                    vec![cc2.clone(), cc3.clone()],
                ),
                make_op(
                    13,
                    0x1001276,
                    PcodeOpcode::BoolOr,
                    Some(ccb.clone()),
                    vec![cc1.clone(), cc3.clone()],
                ),
                make_op(
                    14,
                    0x1001276,
                    PcodeOpcode::Copy,
                    Some(r3l.clone()),
                    vec![u3],
                ),
            ],
        },
        crate::pcode::PcodeBasicBlock {
            index: 2,
            start_address: 0x1001278,
            successors: vec![],
            ops: vec![
                make_op(
                    15,
                    0x1001278,
                    PcodeOpcode::Copy,
                    Some(u8_vn.clone()),
                    vec![r3l.clone()],
                ),
                make_op(
                    16,
                    0x1001278,
                    PcodeOpcode::Copy,
                    Some(u9_vn.clone()),
                    vec![r2l],
                ),
                make_op(
                    17,
                    0x1001278,
                    PcodeOpcode::IntAdd,
                    Some(i10.clone()),
                    vec![u8_vn.clone(), u9_vn.clone()],
                ),
                make_op(
                    18,
                    0x1001278,
                    PcodeOpcode::IntSCarry,
                    Some(cc3.clone()),
                    vec![u8_vn, u9_vn],
                ),
                make_op(
                    19,
                    0x1001278,
                    PcodeOpcode::IntEqual,
                    Some(ue.clone()),
                    vec![i10.clone(), Varnode::constant(0, 4)],
                ),
                make_op(
                    20,
                    0x1001278,
                    PcodeOpcode::BoolNegate,
                    Some(uf.clone()),
                    vec![cc3.clone()],
                ),
                make_op(21, 0x1001278, PcodeOpcode::BoolAnd, Some(cc0), vec![ue, uf]),
                make_op(
                    22,
                    0x1001278,
                    PcodeOpcode::IntSLess,
                    Some(u11.clone()),
                    vec![i10.clone(), Varnode::constant(0, 4)],
                ),
                make_op(
                    23,
                    0x1001278,
                    PcodeOpcode::BoolNegate,
                    Some(u12.clone()),
                    vec![cc3.clone()],
                ),
                make_op(
                    24,
                    0x1001278,
                    PcodeOpcode::BoolAnd,
                    Some(cc1.clone()),
                    vec![u11, u12],
                ),
                make_op(
                    25,
                    0x1001278,
                    PcodeOpcode::IntSLess,
                    Some(u14.clone()),
                    vec![Varnode::constant(0, 4), i10.clone()],
                ),
                make_op(
                    26,
                    0x1001278,
                    PcodeOpcode::BoolNegate,
                    Some(u15.clone()),
                    vec![cc3.clone()],
                ),
                make_op(
                    27,
                    0x1001278,
                    PcodeOpcode::BoolAnd,
                    Some(cc2.clone()),
                    vec![u14, u15],
                ),
                make_op(
                    28,
                    0x1001278,
                    PcodeOpcode::BoolOr,
                    Some(cca),
                    vec![cc2, cc3.clone()],
                ),
                make_op(
                    29,
                    0x1001278,
                    PcodeOpcode::BoolOr,
                    Some(ccb),
                    vec![cc1, cc3],
                ),
                make_op(
                    30,
                    0x1001278,
                    PcodeOpcode::Copy,
                    Some(r3l.clone()),
                    vec![i10],
                ),
                make_op(31, 0x100127a, PcodeOpcode::IntSExt, Some(r2), vec![r3l]),
                make_op(32, 0x100127e, PcodeOpcode::Return, None, vec![r14]),
            ],
        },
    ]);
    let mut options = test_options();
    options.pe_x64_only = false;
    options.format = "ELF".to_string();
    options.image_base = 0x100_0000;
    options.sections = vec![(0x100_1000, 0x100_2000)];
    options.calling_convention = CallingConvention::Generic;
    options.is_64bit = true;
    options.is_big_endian = true;
    options.pointer_size = 8;
    options.language_id = Some("s390x:BE:64:default".to_string());
    options.compiler_spec_id = Some("default".to_string());
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);

    let mechanical = crate::midend::orchestrate::render_mechanical_preview(
        &pcode,
        "cmov_pick",
        0x1001270,
        &options,
    )
    .expect("render mechanical cmov_pick");
    let code =
        render_mlil_preview(&pcode, "cmov_pick", 0x1001270, &options).expect("render cmov_pick");
    assert!(
        !code.contains("return -param_2;"),
        "false arm must not skip join addition (+ param_1):\nMECHANICAL:\n{}\nCODE:\n{}",
        mechanical,
        code
    );
}

#[test]
fn guarded_write_does_not_skip_intervening_subregister_write() {
    let rax = register(0x00, 8);
    let al = register(0x00, 1);
    let cf = register(0x200, 1);
    let init_zero = op(0, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(0)]);
    let setb_al = op(1, PcodeOpcode::Copy, Some(al.clone()), vec![cf]);
    let guard_skip = PcodeOp {
        address: 0x1004,
        ..op(
            2,
            PcodeOpcode::CBranch,
            None,
            vec![constant_sized(2, 8), register(0x206, 1)],
        )
    };
    let cmov_write = PcodeOp {
        address: 0x1004,
        ..op(
            3,
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![constant(0xff)],
        )
    };
    let ret = PcodeOp {
        address: 0x1008,
        ..op(4, PcodeOpcode::Return, None, vec![rax.clone()])
    };

    // With an intervening sub-register write (`setb al`), `guarded_write_carried_name`
    // must NOT walk past it to reuse `mov eax, 0`'s binding.
    let pcode_with_setb = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            init_zero.clone(),
            setb_al,
            guard_skip.clone(),
            cmov_write.clone(),
            ret.clone(),
        ],
    )]);
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    let mut builder = PreviewBuilder::new(&pcode_with_setb, &options, None);
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(&rax, &init_zero),
        "zero_init".to_string(),
    );
    assert!(
        builder.op_is_inside_same_block_forward_cmov_body(&pcode_with_setb.blocks[0], 3),
        "test setup must place cmov_write inside a same-block forward cmov body"
    );
    assert_eq!(
        builder.guarded_write_carried_name(0, 3),
        Err(Vec::new()),
        "must not bypass intervening sub-register write `al`"
    );

    // Negative control: without the intervening sub-register write, the guarded
    // write reuses `zero_init`.
    let pcode_direct = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![init_zero.clone(), guard_skip, cmov_write, ret],
    )]);
    let mut clean_builder = PreviewBuilder::new(&pcode_direct, &options, None);
    clean_builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(&rax, &init_zero),
        "zero_init".to_string(),
    );
    assert_eq!(
        clean_builder.guarded_write_carried_name(0, 2),
        Ok(("zero_init".to_string(), None))
    );
}

#[test]
fn spliced_partial_register_preserves_big_and_little_endian_writes() {
    // 1) Big-Endian (s390x): Copy r1l (0xc, 4) <- r3l (0x1c, 4), then read r1 (0x8, 8) in IntRight
    let r1 = register(0x8, 8);
    let r1l = register(0xc, 4);
    let r3l = register(0x1c, 4);
    let tmp = varnode(0x100);
    let be_pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(r1l), vec![r3l]),
            op(
                1,
                PcodeOpcode::IntRight,
                Some(tmp),
                vec![r1.clone(), constant_sized(0, 4)],
            ),
        ],
    )]);
    let mut be_options = test_options();
    be_options.pe_x64_only = false;
    be_options.calling_convention = CallingConvention::Generic;
    be_options.is_64bit = true;
    be_options.is_big_endian = true;
    be_options.pointer_size = 8;
    be_options.language_id = Some("s390x:BE:64:default".to_string());
    be_options.compiler_spec_id = Some("default".to_string());
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut be_options);

    let mut be_builder = PreviewBuilder::new(&be_pcode, &be_options, None);
    let be_expr = be_builder
        .with_lowering_site(
            LoweringSite {
                block_idx: 0,
                op_idx: 1,
            },
            |b| b.lower_varnode(&r1, &mut HashSet::default()),
        )
        .expect("splice BE partial register write");
    assert_eq!(
        be_expr,
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::And,
                lhs: Box::new(PreHirExpr::Var("r1".to_string())),
                rhs: Box::new(PreHirExpr::Const(
                    0xffff_ffff_0000_0000_u64 as i64,
                    type_from_size(8, false)
                )),
                ty: type_from_size(8, false),
            }),
            rhs: Box::new(PreHirExpr::Cast {
                ty: type_from_size(8, false),
                expr: Box::new(PreHirExpr::Cast {
                    ty: type_from_size(4, false),
                    expr: Box::new(PreHirExpr::Var("param_2".to_string())),
                }),
            }),
            ty: type_from_size(8, false),
        }
    );

    // 2) Little-Endian: Copy ah (0x1, 1) <- dil (0x38, 1), then read rax (0x0, 8) preserving untouched bytes
    let rax = register(0x0, 8);
    let ah = register(0x1, 1);
    let dil = register(0x38, 1);
    let le_tmp = varnode(0x200);
    let le_pcode = pcode_function(vec![block_at(
        0x2000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(ah), vec![dil]),
            op(
                1,
                PcodeOpcode::IntAdd,
                Some(le_tmp),
                vec![rax.clone(), constant_sized(1, 8)],
            ),
        ],
    )]);
    let mut le_options = test_options();
    le_options.pe_x64_only = false;
    le_options.calling_convention = CallingConvention::SystemVAmd64;
    le_options.cspec_param_offsets = Some(vec![0x38]);
    let mut le_builder = PreviewBuilder::new(&le_pcode, &le_options, None);
    let le_expr = le_builder
        .with_lowering_site(
            LoweringSite {
                block_idx: 0,
                op_idx: 1,
            },
            |b| b.lower_varnode(&rax, &mut HashSet::default()),
        )
        .expect("splice LE partial register write");
    assert_eq!(
        le_expr,
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::And,
                lhs: Box::new(PreHirExpr::Var("rax".to_string())),
                rhs: Box::new(PreHirExpr::Const(
                    0xffff_ffff_ffff_00ff_u64 as i64,
                    type_from_size(8, false)
                )),
                ty: type_from_size(8, false),
            }),
            rhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: Box::new(PreHirExpr::Cast {
                    ty: type_from_size(8, false),
                    expr: Box::new(PreHirExpr::Cast {
                        ty: type_from_size(1, false),
                        expr: Box::new(PreHirExpr::Var("param_1".to_string())),
                    }),
                }),
                rhs: Box::new(PreHirExpr::Const(8, type_from_size(8, false))),
                ty: type_from_size(8, false),
            }),
            ty: type_from_size(8, false),
        }
    );
}

/// `test edi, 0xf; je L; add rdi, rdx; L: mov rax, [rdi]`. The `edi` read cuts
/// `rdi` into a low and an upper lane; the upper lane's entry value is not an
/// ABI parameter slot of its own, so it used to be left out of the register
/// join at `L`, which then read `rdi` as the parameter and lost the add that
/// only one path performs (the shape of a memset tail that aligns a pointer).
#[test]
fn a_register_redefined_on_one_path_keeps_the_definition_at_the_join() {
    let code = render_one_path_register_add(register(0x38, 4), &sysv_x64_test_options());

    let body = &code[code.find('{').expect("a function body")..];
    assert!(
        body.contains("param_3"),
        "the added `rdx` is read on the path that performs the add:\n{code}"
    );
}

/// `test <low half of rdi>, 0xf; je L; add rdi, rdx; L: mov rax, [rdi]`.
fn render_one_path_register_add(low_half: Varnode, options: &MlilPreviewOptions) -> String {
    let rdi = register(0x38, 8);
    let rdx = register(0x10, 8);
    let rax = register(0x00, 8);
    let masked = unique_sized(0x9000, 4);
    let zf = unique_sized(0x9100, 1);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntAnd,
                    Some(masked.clone()),
                    vec![low_half, constant_sized(0xf, 4)],
                ),
                op(
                    1,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![masked, constant_sized(0, 4)],
                ),
                op(
                    2,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant_sized(0x1020, 8), zf],
                ),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(
                3,
                PcodeOpcode::IntAdd,
                Some(rdi.clone()),
                vec![rdi.clone(), rdx],
            )],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(4, PcodeOpcode::Load, Some(rax), vec![constant(3), rdi]),
                op(5, PcodeOpcode::Return, None, vec![]),
            ],
        ),
    ];
    blocks[0].successors = vec![1, 2];
    blocks[1].successors = vec![2];
    let pcode = pcode_function(blocks);

    render_mlil_preview(&pcode, "one_path_add", 0x1000, options)
        .expect("render a register redefined on one path")
}

/// `mov rax, rdi; cmp rdx, 3; ja L; mov [rax], cl; ret; L: ...; ret`: `rax`
/// is the store's *address* on the path with the store, and still the value
/// the function returns on that path, as on the path without a store. The
/// store used to make that `ret` bare while the other kept `return ptr`.
#[test]
fn a_store_through_the_return_register_does_not_drop_the_return_value() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let rax = register(0x00, 8);
    let rdi = register(0x38, 8);
    let rdx = register(0x10, 8);
    let rsp = register(0x20, 8);
    let ret_addr = register(0x288, 8);
    let cond = unique_sized(0x9100, 1);
    let mut options = sysv_x64_test_options();
    apply_preview_cspec(&mut options);

    let epilogue = |first_seq: u32| {
        vec![
            op(
                first_seq,
                PcodeOpcode::Load,
                Some(ret_addr.clone()),
                vec![constant_sized(3, 8), rsp.clone()],
            ),
            op(
                first_seq + 1,
                PcodeOpcode::IntAdd,
                Some(rsp.clone()),
                vec![rsp.clone(), constant(8)],
            ),
            op(
                first_seq + 2,
                PcodeOpcode::Return,
                None,
                vec![ret_addr.clone()],
            ),
        ]
    };
    let mut store_path = vec![op(
        3,
        PcodeOpcode::Store,
        None,
        vec![constant_sized(3, 4), rax.clone(), register(0x08, 1)],
    )];
    store_path.extend(epilogue(4));
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(0, PcodeOpcode::Copy, Some(rax), vec![rdi]),
                op(
                    1,
                    PcodeOpcode::IntLess,
                    Some(cond.clone()),
                    vec![constant(3), rdx],
                ),
                op(
                    2,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant_sized(0x1020, 8), cond],
                ),
            ],
        ),
        block_at(0x1010, 1, store_path),
        block_at(0x1020, 2, epilogue(8)),
    ];
    blocks[0].successors = vec![1, 2];
    let pcode = pcode_function(blocks);

    let code = render_mlil_preview(&pcode, "store_then_return", 0x1000, &options)
        .expect("render a store through the return register");

    assert!(
        !code.lines().any(|line| line.trim() == "return;"),
        "every path returns the destination; none is bare:\n{code}"
    );
}

/// `ldr q0, [x0]; ldr q1, [x1]; fadd v0.2d, v0.2d, v1.2d; str q0, [x2]; ret`
/// as SLEIGH lifts it, one `FloatAdd` per lane: the stored vector is also what
/// `v0` holds at the `ret`, so the function returns a value.
#[test]
fn a_computed_vector_stored_and_left_in_the_return_register_is_returned() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let q0 = register(0x5000, 16);
    let pc = register(0x0, 8);
    let mut options = test_options();
    options.calling_convention = CallingConvention::AArch64;
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;
    apply_preview_cspec(&mut options);
    let load = |seq, out: Varnode, address| {
        op(
            seq,
            PcodeOpcode::Load,
            Some(out),
            vec![constant_sized(3, 8), register(address, 8)],
        )
    };
    let add = |seq, offset| {
        op(
            seq,
            PcodeOpcode::FloatAdd,
            Some(register(offset, 8)),
            vec![register(offset, 8), register(offset + 0x20, 8)],
        )
    };
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            load(0, q0.clone(), 0x4000),
            load(1, register(0x5020, 16), 0x4008),
            add(2, 0x5000),
            add(3, 0x5008),
            op(
                4,
                PcodeOpcode::Store,
                None,
                vec![constant_sized(3, 8), register(0x4010, 8), q0],
            ),
            op(
                5,
                PcodeOpcode::Copy,
                Some(pc.clone()),
                vec![register(0x40f0, 8)],
            ),
            op(6, PcodeOpcode::Return, None, vec![pc]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "store_vector", 0x1000, &options).expect("render");

    assert!(
        !code.contains("void store_vector("),
        "the vector in v0 is the result:\n{code}"
    );
}

/// `mov rax, rcx; mov ecx, edx; shl r8d, cl; mov [rax], r8d; ret` is a `void`
/// Win64 store: `rax` only holds the address while `rcx` is the shift count.
#[test]
fn a_store_through_a_copy_of_the_first_argument_returns_nothing() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let rax = register(0x00, 8);
    let ecx = register(0x08, 4);
    let edx = register(0x10, 4);
    let rsp = register(0x20, 8);
    let r8d = register(0x80, 4);
    let ret_addr = register(0x288, 8);
    let mut options = test_options();
    apply_preview_cspec(&mut options);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![register(0x08, 8)],
            ),
            op(1, PcodeOpcode::Copy, Some(ecx.clone()), vec![edx]),
            op(
                2,
                PcodeOpcode::IntLeft,
                Some(r8d.clone()),
                vec![r8d.clone(), ecx],
            ),
            op(
                3,
                PcodeOpcode::Store,
                None,
                vec![constant_sized(3, 4), rax, r8d],
            ),
            op(
                4,
                PcodeOpcode::Load,
                Some(ret_addr.clone()),
                vec![constant_sized(3, 8), rsp.clone()],
            ),
            op(
                5,
                PcodeOpcode::IntAdd,
                Some(rsp.clone()),
                vec![rsp, constant(8)],
            ),
            op(6, PcodeOpcode::Return, None, vec![ret_addr]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "shift_store", 0x1000, &options).expect("render");

    assert!(
        code.contains("void shift_store("),
        "a store gives the function no result:\n{code}"
    );
}

#[test]
fn ppc64_entry_registers_resolve_toc_setup_operands() {
    let mut options = test_options();
    options.calling_convention = CallingConvention::PowerPc64;
    options.is_64bit = true;
    options.pointer_size = 8;
    options.pe_x64_only = false;
    options.format = "ELF64".to_string();
    options.sections = vec![(0x1400_1000, 0x1400_2000)];
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);

    let r12 = register(0x60, 8);
    let pcode = pcode_function(vec![block_at(
        0x1400_1000,
        0,
        vec![op(0, PcodeOpcode::Return, None, vec![constant(0)])],
    )]);
    options.is_big_endian = false;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 0,
    });
    let expr = builder
        .lower_varnode(&r12, &mut HashSet::default())
        .expect("lower r12");
    assert_eq!(
        expr,
        PreHirExpr::Const(0x1400_1000, type_from_size(8, false)),
        "ELFv2 global entry r12 is the function address"
    );

    // ELFv1 reads its TOC base directly from r2; the sanitized `.TOC.`
    // global symbol carries that address.
    let toc_name = fission_midend_core::ir::sanitize_c_identifier(".TOC.");
    options.is_big_endian = true;
    options.global_names.insert(0x1400_3456, toc_name);
    let r2 = register(0x10, 8);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 0,
    });
    let expr = builder
        .lower_varnode(&r2, &mut HashSet::default())
        .expect("lower r2");
    assert_eq!(
        expr,
        PreHirExpr::Const(0x1400_3456, type_from_size(8, false)),
        "ELFv1 r2 is the .TOC. address"
    );
}

#[test]
fn distinct_unnamed_registers_do_not_collide_on_reg() {
    let pcode = PcodeFunction {
        blocks: vec![crate::pcode::PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            ops: vec![],
            successors: vec![],
        }],
    };
    let options = MlilPreviewOptions {
        is_64bit: false,
        pointer_size: 2,
        calling_convention: CallingConvention::Generic,
        ..Default::default()
    };
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let r24 = Varnode {
        space_id: RUST_SLEIGH_ALT_REGISTER_SPACE_ID,
        offset: 0x18,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let z = Varnode {
        space_id: RUST_SLEIGH_ALT_REGISTER_SPACE_ID,
        offset: 0x1e,
        size: 2,
        is_constant: false,
        constant_val: 0,
    };
    let n1 = builder.register_fallback_binding_name(&r24);
    let n2 = builder.register_fallback_binding_name(&z);
    assert_ne!(
        n1, n2,
        "unnamed registers at different offsets must not alias"
    );
}

#[test]
fn pspec_tracked_register_resolves_as_constant() {
    let mut options = test_options();
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let reg_map = options.sla_register_map.as_ref().expect("sla_register_map");
    let (&(off, size), _) = reg_map
        .iter()
        .find(|(_, name)| name.eq_ignore_ascii_case("DF"))
        .expect("DF register");
    options.pspec_tracked_context = vec![("DF".to_string(), 0)];
    let rdi = register(off, size);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![op(0, PcodeOpcode::Return, None, vec![constant(0)])],
    )]);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 0,
    });
    let expr = builder
        .lower_varnode(&rdi, &mut HashSet::default())
        .expect("lower tracked register");
    assert_eq!(expr, PreHirExpr::Const(0, type_from_size(size, false)));
}

/// A partial read of a big-endian 64-bit parameter register (SPARC64 `%o0`'s
/// low 32-bit half at offset +4) names the parameter with the lane cast
/// instead of creating an uninitialized hardware-named local.
#[test]
fn partial_big_endian_register_param_read_names_the_parameter_lane() {
    let pcode = pcode_function(vec![block_at(0x1000, 0, vec![])]);
    let mut options = test_options();
    options.pe_x64_only = false;
    options.format = "ELF64".to_string();
    options.is_big_endian = true;
    options.calling_convention = CallingConvention::Generic;
    options.cspec_param_offsets = Some(vec![0x40]);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.entry_arity = 1;

    let low = builder
        .partial_register_param_expr(&register(0x44, 4))
        .expect("low half of %o0 maps to the parameter");
    assert_eq!(
        low,
        PreHirExpr::Cast {
            ty: type_from_size(4, false),
            expr: Box::new(PreHirExpr::Var("param_1".to_string())),
        }
    );

    let high = builder
        .partial_register_param_expr(&register(0x40, 4))
        .expect("high half of %o0 maps to the parameter");
    assert_eq!(
        high,
        PreHirExpr::Cast {
            ty: type_from_size(4, false),
            expr: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Shr,
                lhs: Box::new(PreHirExpr::Var("param_1".to_string())),
                rhs: Box::new(PreHirExpr::Const(
                    32,
                    NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                )),
                ty: type_from_size(8, false),
            }),
        }
    );
}

/// `eax = rbx - 4; if (c) eax = 7; else eax = -3; return eax;`: blocks 0 to 3.
fn rax_overwritten_on_both_arms() -> PcodeFunction {
    let rax = register(0x00, 8);
    let rbx = register(0x18, 8);
    let cnd = varnode(0x100);
    PcodeFunction {
        blocks: vec![
            // block 0: rax_1 = rbx - 4 (dominates block 3, killed on both arms)
            crate::pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                ops: vec![
                    PcodeOp {
                        asm_mnemonic: None,
                        seq_num: 1,
                        opcode: PcodeOpcode::IntSub,
                        address: 0x1000,
                        output: Some(rax.clone()),
                        inputs: vec![rbx, constant(4)],
                    },
                    PcodeOp {
                        asm_mnemonic: None,
                        seq_num: 2,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x1004,
                        output: None,
                        inputs: vec![constant(0x1020), cnd],
                    },
                ],
                successors: vec![0x1010, 0x1020],
            },
            // block 1: rax = 7 -> block 3
            crate::pcode::PcodeBasicBlock {
                index: 1,
                start_address: 0x1010,
                ops: vec![
                    PcodeOp {
                        asm_mnemonic: None,
                        seq_num: 3,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1010,
                        output: Some(rax.clone()),
                        inputs: vec![constant(7)],
                    },
                    PcodeOp {
                        asm_mnemonic: None,
                        seq_num: 4,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1014,
                        output: None,
                        inputs: vec![constant(0x1030)],
                    },
                ],
                successors: vec![0x1030],
            },
            // block 2: rax = -3 -> block 3
            crate::pcode::PcodeBasicBlock {
                index: 2,
                start_address: 0x1020,
                ops: vec![
                    PcodeOp {
                        asm_mnemonic: None,
                        seq_num: 5,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1020,
                        output: Some(rax.clone()),
                        inputs: vec![constant(-3)],
                    },
                    PcodeOp {
                        asm_mnemonic: None,
                        seq_num: 6,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1024,
                        output: None,
                        inputs: vec![constant(0x1030)],
                    },
                ],
                successors: vec![0x1030],
            },
            // block 3: return
            crate::pcode::PcodeBasicBlock {
                index: 3,
                start_address: 0x1030,
                ops: vec![PcodeOp {
                    asm_mnemonic: None,
                    seq_num: 7,
                    opcode: PcodeOpcode::Return,
                    address: 0x1030,
                    output: None,
                    inputs: vec![constant(0)],
                }],
                successors: vec![],
            },
        ],
    }
}

/// `eax = a; if (c) eax = 0; else eax = -3; return eax;`: both arms overwrite
/// the write that dominates the return, so the return reads the variable the
/// arms are emitted under, whether or not they have been lowered yet.
#[test]
fn merged_read_takes_the_name_of_the_writes_that_replace_the_dominating_one() {
    let rax = register(0x00, 8);
    let pcode = rax_overwritten_on_both_arms();
    let mut options = MlilPreviewOptions::default();
    options.is_64bit = true;
    options.pointer_size = 8;
    options.calling_convention = CallingConvention::SystemVAmd64;
    crate::midend::cspec::test_maps::sync_preview_cspec(&mut options);
    let key = |block: usize| MaterializedVarnodeKey::new(&rax, &pcode.blocks[block].ops[0]);
    let read_with = |arms: [Option<&str>; 2], lowered: bool| {
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        builder.materialized_vns.insert(key(0), "first".to_string());
        for (block, name) in [1, 2].into_iter().zip(arms) {
            if let Some(name) = name {
                builder
                    .materialized_vns
                    .insert(key(block), name.to_string());
            }
            if lowered {
                builder
                    .lowered_block_stmts_cache
                    .insert(block, Default::default());
            }
        }
        builder.current_lowering_site = Some(LoweringSite {
            block_idx: 3,
            op_idx: 0,
        });
        let read = builder
            .lower_varnode(&rax, &mut HashSet::default())
            .expect("the read lowers");
        let claims = [1, 2].map(|block| builder.merged_read_name_claims.get(&key(block)).cloned());
        (read, claims)
    };
    let var = |name: &str| PreHirExpr::Var(name.to_string());
    let claim = |name: &str| Some(name.to_string());

    assert_eq!(
        read_with([Some("rax"), Some("rax")], true),
        (var("rax"), [None, None])
    );
    // The arm lowered later is told the name the read has printed.
    assert_eq!(
        read_with([Some("result"), None], false),
        (var("result"), [None, claim("result")])
    );
    assert_eq!(
        read_with([None, None], false),
        (var("rax"), [claim("rax"), claim("rax")])
    );
    // No one name holds the value on every path: the read keeps the answer it
    // had, and claims nothing.
    assert_eq!(
        read_with([Some("rax"), Some("other")], true),
        (var("first"), [None, None])
    );
    assert_eq!(
        read_with([Some("rax"), None], true),
        (var("first"), [None, None])
    );
}

/// The structurer lowers a branch's arms on a fork and commits it when it takes
/// the shape. A read there names writes of blocks lowered after the commit, so
/// the claim must reach them: without it the write took a name of its own, and
/// the read's variable was never assigned.
#[test]
fn an_accepted_isolated_lowering_keeps_the_names_its_reads_gave() {
    use fission_midend_structuring::StructuringHost;
    let rax = register(0x00, 8);
    let pcode = rax_overwritten_on_both_arms();
    let mut options = MlilPreviewOptions::default();
    options.is_64bit = true;
    options.pointer_size = 8;
    options.calling_convention = CallingConvention::SystemVAmd64;
    crate::midend::cspec::test_maps::sync_preview_cspec(&mut options);
    let key = |block: usize| MaterializedVarnodeKey::new(&rax, &pcode.blocks[block].ops[0]);
    let claims_after = |accepted: bool| {
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        builder.materialized_vns.insert(key(0), "first".to_string());
        let read = builder
            .lower_isolated(|fork| {
                fork.current_lowering_site = Some(LoweringSite {
                    block_idx: 3,
                    op_idx: 0,
                });
                let read = fork.lower_varnode(&rax, &mut HashSet::default())?;
                Ok(accepted.then_some(read))
            })
            .expect("the read lowers");
        assert_eq!(
            read,
            accepted.then(|| PreHirExpr::Var("rax".to_string())),
            "the read names the writes that reach it"
        );
        [1, 2].map(|block| builder.merged_read_name_claims.get(&key(block)).cloned())
    };
    assert_eq!(
        claims_after(true),
        [Some("rax".to_string()), Some("rax".to_string())]
    );
    assert_eq!(claims_after(false), [None, None]);
}

/// `u.w = 0x44332211; return u.b[1];` reads a byte of the stored dword, not a
/// variable of its own that nothing assigns.
#[test]
fn a_byte_load_inside_a_stack_store_reads_the_stored_value() {
    let rsp = register(0x20, 8);
    let slot = unique_sized(0x100, 8);
    let second = unique_sized(0x108, 8);
    let byte = register(0x0, 1);
    let space = constant_sized(3, 4);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntAdd,
                Some(slot.clone()),
                vec![rsp.clone(), constant_sized(-8, 8)],
            ),
            op(
                1,
                PcodeOpcode::Store,
                None,
                vec![space.clone(), slot, constant_sized(0x4433_2211, 4)],
            ),
            op(
                2,
                PcodeOpcode::IntAdd,
                Some(second.clone()),
                vec![rsp, constant_sized(-7, 8)],
            ),
            op(
                3,
                PcodeOpcode::Load,
                Some(byte.clone()),
                vec![space, second],
            ),
            op(4, PcodeOpcode::Return, None, vec![byte]),
        ],
    )]);

    let code = render_mlil_preview(&pcode, "narrow_stack_load", 0x1000, &test_options())
        .expect("render narrow stack load");

    assert!(
        code.contains("return 34;"),
        "expected the second byte of the stored dword:\n{code}"
    );
}
