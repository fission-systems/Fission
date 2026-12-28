use super::*;

#[cfg(test)]
mod thread_context_tests {
    use super::*;
    use crate::pcode::PcodeFunction;

    #[test]
    fn teb_fields_require_the_windows_segment_base() {
        let pcode = PcodeFunction { blocks: vec![] };
        for (format, abi, size, expected) in [
            ("ELF64", CallingConvention::SystemVAmd64, 8, [false, false]),
            ("ELF32", CallingConvention::X86_32, 4, [false, false]),
            ("PE", CallingConvention::WindowsX64, 8, [false, true]),
            ("PE", CallingConvention::X86_32, 4, [true, false]),
        ] {
            let fs = 0x110;
            let gs = fs + u64::from(size);
            let options = NirRenderOptions {
                format: format.into(),
                calling_convention: abi,
                pointer_size: size,
                is_64bit: size == 8,
                sla_register_map: Some(
                    [
                        ((fs, size), "FS_OFFSET".into()),
                        ((gs, size), "GS_OFFSET".into()),
                    ]
                    .into_iter()
                    .collect(),
                ),
                ..NirRenderOptions::default()
            };
            let builder = PreviewBuilder::new(&pcode, &options, None);
            let actual = [fs, gs].map(|offset| {
                builder
                    .try_teb_field_var(&Varnode {
                        space_id: fission_pcode_ir::space::REGISTER_SPACE_ID,
                        offset,
                        size,
                        is_constant: false,
                        constant_val: 0,
                    })
                    .is_some()
            });
            assert_eq!(actual, expected, "{format} / {abi:?}");
        }
    }
}

#[cfg(test)]
mod slot_param_name_tests {
    use super::is_slot_param_name;

    #[test]
    fn only_decimal_param_names_are_slot_indexed() {
        assert!(is_slot_param_name("param_10"));
        assert!(is_slot_param_name("param_1"));
        assert!(!is_slot_param_name("param_18"));
        assert!(!is_slot_param_name("param_0"));
        assert!(!is_slot_param_name("param_1c"));
        assert!(!is_slot_param_name("param_10_3"));
        assert!(!is_slot_param_name("param_"));
        assert!(!is_slot_param_name("local_10"));
    }

    /// The builder, not just the helper: a stack slot local at hex offset
    /// 0x10 (`rbp+0x10`, no parameter classification) must never be named
    /// `param_10`, which is the tenth parameter's name. Without the
    /// reservation both exist in one function and the body redeclares it.
    #[test]
    fn builder_never_names_a_slot_local_after_a_slot_indexed_param() {
        use crate::midend::builder::*;
        use crate::pcode::PcodeFunction;
        let pcode = PcodeFunction { blocks: vec![] };
        let options = NirRenderOptions::default();
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        let (name, _) = builder
            .ensure_stack_slot_binding(StackBase::Rbp, 0x10, NirType::Unknown)
            .expect("slot binding");
        assert_ne!(name, "param_10", "slot local took a parameter's name");
        assert!(name.starts_with("param_10_"), "unexpected name {name}");
    }
}

#[cfg(test)]
mod incoming_stack_param_bounds_tests {
    use super::*;

    #[test]
    fn large_aligned_frame_access_does_not_allocate_formal_parameter_holes() {
        let pcode = PcodeFunction { blocks: vec![] };
        let options = MlilPreviewOptions {
            is_64bit: false,
            pointer_size: 4,
            calling_convention: CallingConvention::X86_32,
            ..Default::default()
        };
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        builder.frame.entry_frame_pointer_established = true;
        let ty = type_from_size(4, false);
        let offset = 0x1_0008;
        let binding = builder.ensure_stack_slot_binding(StackBase::Rbp, offset, ty);
        assert!(binding.is_some());
        assert!(builder.params.is_empty());
        assert!(builder.locals.contains_key(&offset));
    }
}

#[cfg(test)]
mod signed_global_displacement_tests {
    use super::*;

    fn resolve_global(opcode: PcodeOpcode, inputs: Vec<Varnode>) -> Option<u64> {
        let target = Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 0x100,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let pcode = PcodeFunction {
            blocks: vec![crate::pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: Vec::new(),
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode,
                    address: 0x1000,
                    output: Some(target.clone()),
                    inputs,
                    asm_mnemonic: None,
                }],
            }],
        };
        let options = MlilPreviewOptions::default();
        let builder = PreviewBuilder::new(&pcode, &options, None);
        builder.resolve_global_address(&target, 16)
    }

    #[test]
    fn global_address_arithmetic_sign_extends_width_four_offsets() {
        let base = Varnode::constant(0x4000_0000, 4);
        let negative = Varnode::constant(0xffff_fbd4, 4);
        assert_eq!(
            resolve_global(PcodeOpcode::IntAdd, vec![base.clone(), negative.clone()]),
            Some(0x3fff_fbd4)
        );
        assert_eq!(
            resolve_global(PcodeOpcode::IntSub, vec![base.clone(), negative]),
            Some(0x4000_042c)
        );
        assert_eq!(
            resolve_global(
                PcodeOpcode::PtrAdd,
                vec![base, Varnode::constant(-1, 4), Varnode::constant(4, 4)],
            ),
            Some(0x3fff_fffc)
        );
    }

    #[test]
    fn relocated_pointer_retains_negative_width_four_byte_offset() {
        let base = 0x0040_1000_u64;
        let target = Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 0x100,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let pcode = PcodeFunction {
            blocks: vec![crate::pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: Vec::new(),
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x1000,
                    output: Some(target.clone()),
                    inputs: vec![
                        Varnode::constant(base as i64, 4),
                        Varnode::constant(0xffff_fbd4, 4),
                    ],
                    asm_mnemonic: None,
                }],
            }],
        };
        let mut options = MlilPreviewOptions::default();
        options
            .relocation_names
            .insert(base, "global_object".to_string());
        let builder = PreviewBuilder::new(&pcode, &options, None);

        assert_eq!(
            builder.resolve_relocated_pointer(&target, 16),
            Some(ResolvedGlobalPointer {
                name: "global_object".to_string(),
                byte_offset: -0x42c,
                global_size: None,
            })
        );
    }

    #[test]
    fn relocated_pointer_signed_displacements_cover_sub_and_scaled_add() {
        fn resolve(opcode: PcodeOpcode, inputs: Vec<Varnode>, base: u64) -> Option<i64> {
            let target = Varnode {
                space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
                offset: 0x100,
                size: 4,
                is_constant: false,
                constant_val: 0,
            };
            let pcode = PcodeFunction {
                blocks: vec![crate::pcode::PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: Vec::new(),
                    ops: vec![PcodeOp {
                        seq_num: 0,
                        opcode,
                        address: 0x1000,
                        output: Some(target.clone()),
                        inputs,
                        asm_mnemonic: None,
                    }],
                }],
            };
            let mut options = MlilPreviewOptions::default();
            options
                .relocation_names
                .insert(base, "global_object".to_string());
            let builder = PreviewBuilder::new(&pcode, &options, None);
            builder
                .resolve_relocated_pointer(&target, 16)
                .map(|pointer| pointer.byte_offset)
        }

        let base = 0x0040_1000_u64;
        let negative = Varnode::constant(0xffff_fbd4, 4);
        assert_eq!(
            resolve(
                PcodeOpcode::IntSub,
                vec![Varnode::constant(base as i64, 4), negative.clone()],
                base,
            ),
            Some(0x42c)
        );
        assert_eq!(
            resolve(
                PcodeOpcode::PtrSub,
                vec![Varnode::constant(base as i64, 4), negative],
                base,
            ),
            Some(-0x42c)
        );
        assert_eq!(
            resolve(
                PcodeOpcode::PtrAdd,
                vec![
                    Varnode::constant(base as i64, 4),
                    Varnode::constant(-1, 4),
                    Varnode::constant(16, 4),
                ],
                base,
            ),
            Some(-16)
        );
    }

    #[test]
    fn interior_byte_load_from_integer_stack_slot_extracts_shifted_lane() {
        let rsp = Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 0x20,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let ptr = Varnode {
            space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
            offset: 0x100,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let loaded = Varnode {
            space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
            offset: 0x108,
            size: 1,
            is_constant: false,
            constant_val: 0,
        };
        let add_op = PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::IntAdd,
            address: 0x1000,
            output: Some(ptr.clone()),
            inputs: vec![rsp, Varnode::constant(-7, 8)],
            asm_mnemonic: None,
        };
        let load_op = PcodeOp {
            seq_num: 1,
            opcode: PcodeOpcode::Load,
            address: 0x1000,
            output: Some(loaded),
            inputs: vec![Varnode::constant(3, 4), ptr],
            asm_mnemonic: None,
        };
        let pcode = PcodeFunction {
            blocks: vec![crate::pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: Vec::new(),
                ops: vec![add_op, load_op.clone()],
            }],
        };
        let mut options = MlilPreviewOptions::default();
        options.is_64bit = true;
        options.pointer_size = 8;
        options.calling_convention = CallingConvention::SystemVAmd64;
        options.sla_register_map = Some([((0x20, 8), "RSP".into())].into_iter().collect());
        let make_builder = |big_endian: bool| {
            let mut opts = options.clone();
            opts.is_big_endian = big_endian;
            opts
        };
        let le_opts = make_builder(false);
        let mut le_builder = PreviewBuilder::new(&pcode, &le_opts, None);
        le_builder.locals.insert(
            -8,
            StackSlot {
                id: 0,
                name: "local_8".to_string(),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                origin: NirBindingOrigin::StackOffset(-8),
                base: StackBase::Rsp,
            },
        );
        let byte_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let le_expr = le_builder
            .with_lowering_site(
                LoweringSite {
                    block_idx: 0,
                    op_idx: 1,
                },
                |this| this.try_covering_stack_slot_load(&load_op, &byte_ty),
            )
            .expect("expected LE shifted extract");
        assert_eq!(
            format!("{le_expr:?}"),
            format!(
                "{:?}",
                PreHirExpr::Cast {
                    ty: byte_ty.clone(),
                    expr: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shr,
                        lhs: Box::new(PreHirExpr::Cast {
                            ty: NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                            expr: Box::new(PreHirExpr::Var("local_8".to_string())),
                        }),
                        rhs: Box::new(PreHirExpr::Const(
                            8,
                            NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                        )),
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    }),
                }
            )
        );
        let be_opts = make_builder(true);
        let mut be_builder = PreviewBuilder::new(&pcode, &be_opts, None);
        be_builder.locals.insert(
            -8,
            StackSlot {
                id: 0,
                name: "local_8".to_string(),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                origin: NirBindingOrigin::StackOffset(-8),
                base: StackBase::Rsp,
            },
        );
        let be_expr = be_builder
            .with_lowering_site(
                LoweringSite {
                    block_idx: 0,
                    op_idx: 1,
                },
                |this| this.try_covering_stack_slot_load(&load_op, &byte_ty),
            )
            .expect("expected BE shifted extract");
        let PreHirExpr::Cast { expr: inner, .. } = be_expr else {
            panic!("expected Cast");
        };
        let PreHirExpr::Binary { rhs, .. } = *inner else {
            panic!("expected Shr");
        };
        assert_eq!(
            *rhs,
            PreHirExpr::Const(
                16,
                NirType::Int {
                    bits: 32,
                    signed: false,
                }
            )
        );
    }

    #[test]
    fn global_ptr_sub_sign_extends_width_four_negative_displacement() {
        assert_eq!(
            resolve_global(
                PcodeOpcode::PtrSub,
                vec![
                    Varnode::constant(0x4000_0000, 4),
                    Varnode::constant(0xffff_fbd4, 4),
                ],
            ),
            Some(0x3fff_fbd4)
        );
    }
}

#[test]
fn sp_copy_lowers_to_address_of_covering_local_but_skips_frame_pointer() {
    use crate::pcode::PcodeFunction;

    let reg = |offset: u64| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let rsp = reg(0x20);
    let rbp = reg(0x28);
    let rsi = reg(0x30);
    let r10 = reg(0x90);

    let sub_rsp = PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::IntSub,
        address: 0x1000,
        output: Some(rsp.clone()),
        inputs: vec![rsp.clone(), Varnode::constant(8, 8)],
        asm_mnemonic: None,
    };
    let copy_to_rsi = PcodeOp {
        seq_num: 1,
        opcode: PcodeOpcode::Copy,
        address: 0x1004,
        output: Some(rsi.clone()),
        inputs: vec![rsp.clone()],
        asm_mnemonic: None,
    };
    let load_via_rsi = PcodeOp {
        seq_num: 2,
        opcode: PcodeOpcode::Load,
        address: 0x1007,
        output: Some(r10),
        inputs: vec![Varnode::constant(3, 4), rsi],
        asm_mnemonic: None,
    };
    let copy_to_rbp = PcodeOp {
        seq_num: 3,
        opcode: PcodeOpcode::Copy,
        address: 0x100a,
        output: Some(rbp),
        inputs: vec![rsp],
        asm_mnemonic: None,
    };
    let pcode = PcodeFunction {
        blocks: vec![crate::pcode::PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                sub_rsp,
                copy_to_rsi.clone(),
                load_via_rsi,
                copy_to_rbp.clone(),
            ],
        }],
    };
    let mut options = NirRenderOptions {
        format: "ELF64".into(),
        calling_convention: CallingConvention::SystemVAmd64,
        pointer_size: 8,
        is_64bit: true,
        ..NirRenderOptions::default()
    };
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 1,
    });
    let (_, slot_offset) = builder
        .resolve_stack_address_of_op(
            &copy_to_rsi,
            builder.current_lowering_site,
            &mut HashSet::default(),
        )
        .expect("copy from rsp resolves to a stack offset");
    builder
        .ensure_stack_slot_binding(StackBase::Rsp, slot_offset, type_from_size(4, false))
        .expect("register slot covering rsp");

    assert!(
        matches!(
            builder.stack_local_address_expr(&copy_to_rsi),
            Some(PreHirExpr::AddressOfLocal(_))
        ),
        "Copy rsi <- rsp (zero-disp lea) must take the address of the covering local even when only dereferenced as a Load pointer"
    );
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 3,
    });
    assert!(
        builder.stack_local_address_expr(&copy_to_rbp).is_none(),
        "frame-pointer setup copy (mov rbp, rsp) must not rewrite to AddressOfLocal"
    );
}
